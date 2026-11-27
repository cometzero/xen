/******************************************************************************
 * xsm/silo.c
 *
 * SILO module for XSM (Xen Security Modules)
 *
 * Copyright (c) 2018 Citrix Systems Ltd.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program; If not, see <http://www.gnu.org/licenses/>.
 */
#define XSM_NO_WRAPPERS
#include <xsm/dummy.h>
#include <xsm/silo-ioreq.h>
#ifdef XSM_SILO_IOREQ
#include <xen/domain.h>
#include <xen/dm.h>
#include <xen/guest_access.h>
#include <xen/hypercall.h>
#include <xen/ioreq.h>
#include <public/xsm/silo.h>
#endif
#ifdef XSM_SILO_IOREQ
/*
 * One pair per machine. Readers may hold event or grant locks. Never take
 * another lock while holding pair_lock; updates serialize with domain_kill.
 */
static DEFINE_SPINLOCK(pair_lock);
static struct xen_silo_ioreq binding;

static bool pair_matches(const struct domain *backend,
                         const struct domain *frontend)
{
    return binding.cmd && !backend->is_dying && !frontend->is_dying &&
           backend->domain_id == binding.backend_domid &&
           frontend->domain_id == binding.frontend_domid &&
           backend->unique_id == binding.backend_unique_id &&
           frontend->unique_id == binding.frontend_unique_id;
}

bool silo_ioreq_pair(const struct domain *backend, const struct domain *frontend)
{
    bool permitted;

    spin_lock(&pair_lock);
    permitted = pair_matches(backend, frontend);
    spin_unlock(&pair_lock);
    return permitted;
}

bool silo_ioreq_dm_op(const struct domain *backend, const struct domain *frontend,
                      const struct xen_dm_op *op)
{
    const struct xen_dm_op_ioreq_server_range *range;
    bool permitted = false;

    spin_lock(&pair_lock);
    if ( !pair_matches(backend, frontend) )
        goto out;

    switch ( op->op )
    {
    case XEN_DMOP_create_ioreq_server:
    case XEN_DMOP_get_ioreq_server_info:
    case XEN_DMOP_set_ioreq_server_state:
    case XEN_DMOP_destroy_ioreq_server:
    case XEN_DMOP_nr_vcpus:
        permitted = true;
        break;

    case XEN_DMOP_map_io_range_to_ioreq_server:
    case XEN_DMOP_unmap_io_range_from_ioreq_server:
        range = &op->u.map_io_range_to_ioreq_server;
        permitted = range->type == XEN_DMOP_IO_RANGE_MEMORY &&
                    range->start >= binding.mmio_start &&
                    range->end >= range->start && range->end <= binding.mmio_end;
        break;

    case XEN_DMOP_set_irq_level:
        permitted = op->u.set_irq_level.irq >= binding.irq_first &&
                    op->u.set_irq_level.irq <= binding.irq_last;
        break;
    }

 out:
    spin_unlock(&pair_lock);
    return permitted;
}

static bool old_endpoint_exists(domid_t id, uint64_t expected_id)
{
    struct domain *d;
    bool alive = false;

    if ( !expected_id )
        return false;
    d = rcu_lock_domain_by_id(id);
    if ( d )
    {
        alive = d->unique_id == expected_id && d->is_dying != DOMDYING_dead;
        rcu_unlock_domain(d);
    }
    return alive;
}

static bool eligible_endpoint(const struct domain *d)
{
    return is_hvm_domain(d) && !d->is_dying && !is_control_domain(d) &&
           !is_hardware_domain(d) && !is_xenstore_domain(d);
}

static long cf_check silo_do_xsm_op(XEN_GUEST_HANDLE_PARAM(void) arg)
{
    struct xen_silo_ioreq op;
    struct domain *backend, *frontend;
    int rc;

    if ( !is_control_domain(current->domain) )
        return -EPERM;
    if ( copy_from_guest(&op, guest_handle_cast(arg, xen_silo_ioreq_t), 1) )
        return -EFAULT;
    if ( op.cmd != XEN_SILO_BIND_IOREQ || op.version != XEN_SILO_IOREQ_VERSION )
        return -EOPNOTSUPP;
    if ( op.reserved || op.backend_domid == op.frontend_domid ||
         op.backend_domid >= DOMID_FIRST_RESERVED ||
         op.frontend_domid >= DOMID_FIRST_RESERVED ||
         !op.backend_unique_id || !op.frontend_unique_id ||
         op.mmio_start > op.mmio_end || op.irq_first < 32 ||
         op.irq_first > op.irq_last || op.irq_last > 1019 )
        return -EINVAL;

    if ( !domctl_lock_acquire() )
        return hypercall_create_continuation(__HYPERVISOR_xsm_op, "h", arg);

    backend = rcu_lock_domain_by_id(op.backend_domid);
    frontend = rcu_lock_domain_by_id(op.frontend_domid);
    rc = -ESRCH;
    if ( !backend || !frontend || backend->unique_id != op.backend_unique_id ||
         frontend->unique_id != op.frontend_unique_id )
        goto out;
    rc = -EPERM;
    if ( !eligible_endpoint(backend) || !eligible_endpoint(frontend) ||
         backend->target || frontend->target )
        goto out;

    /* Only binding writers hold domctl_lock. No pointer outlives its domain. */
    rc = -EBUSY;
    if ( binding.cmd )
    {
        if ( binding.backend_unique_id == op.backend_unique_id &&
             binding.frontend_unique_id == op.frontend_unique_id )
        {
            rc = memcmp(&binding, &op, sizeof(op)) ? -EBUSY : 0;
            goto out;
        }
        if ( (binding.backend_unique_id != op.backend_unique_id &&
              old_endpoint_exists(binding.backend_domid, binding.backend_unique_id)) ||
             (binding.frontend_unique_id != op.frontend_unique_id &&
              old_endpoint_exists(binding.frontend_domid, binding.frontend_unique_id)) )
            goto out;
        if ( binding.frontend_unique_id == op.frontend_unique_id )
        {
            rc = ioreq_reap_dead_emulator(frontend, binding.backend_unique_id);
            if ( rc )
                goto out;
        }
    }

    spin_lock(&pair_lock);
    binding = op;
    spin_unlock(&pair_lock);
    rc = 0;

 out:
    if ( frontend )
        rcu_unlock_domain(frontend);
    if ( backend )
        rcu_unlock_domain(backend);
    domctl_lock_release();
    return rc;
}
#endif


/*
 * Check if inter-domain communication is allowed.
 * Return true when pass check.
 */
static bool silo_mode_dom_check(const struct domain *ldom,
                                const struct domain *rdom)
{
    const struct domain *currd = current->domain;

    return (is_control_domain(currd) || is_control_domain(ldom) ||
            is_control_domain(rdom) || ldom == rdom);
}

static int cf_check silo_evtchn_unbound(
    struct domain *d1, struct evtchn *chn, domid_t id2)
{
    int rc = -EPERM;
    struct domain *d2 = rcu_lock_domain_by_any_id(id2);

    if ( d2 == NULL )
        rc = -ESRCH;
    else
    {
        if ( silo_mode_dom_check(d1, d2) )
            rc = xsm_evtchn_unbound(d1, chn, id2);
        rcu_unlock_domain(d2);
    }

    return rc;
}

static int cf_check silo_evtchn_interdomain(
    struct domain *d1, struct evtchn *chan1,
    struct domain *d2, struct evtchn *chan2)
{
    if ( silo_mode_dom_check(d1, d2) ||
         (chan2->ioreq && silo_ioreq_pair(d1, d2)) )
        return xsm_evtchn_interdomain(d1, chan1, d2, chan2);
    return -EPERM;
}

static int cf_check silo_grant_mapref(
    struct domain *d1, struct domain *d2, uint32_t flags)
{
    if ( silo_mode_dom_check(d1, d2) || silo_ioreq_pair(d1, d2) )
        return xsm_grant_mapref(d1, d2, flags);
    return -EPERM;
}

static int cf_check silo_grant_transfer(struct domain *d1, struct domain *d2)
{
    if ( silo_mode_dom_check(d1, d2) )
        return xsm_grant_transfer(d1, d2);
    return -EPERM;
}

static int cf_check silo_grant_copy(struct domain *d1, struct domain *d2)
{
    if ( silo_mode_dom_check(d1, d2) )
        return xsm_grant_copy(d1, d2);
    return -EPERM;
}

#ifdef CONFIG_ARGO

static int cf_check silo_argo_register_single_source(
    const struct domain *d1, const struct domain *d2)
{
    if ( silo_mode_dom_check(d1, d2) )
        return xsm_argo_register_single_source(d1, d2);
    return -EPERM;
}

static int cf_check silo_argo_send(
    const struct domain *d1, const struct domain *d2)
{
    if ( silo_mode_dom_check(d1, d2) )
        return xsm_argo_send(d1, d2);
    return -EPERM;
}

#endif

static const struct xsm_ops __initconst_cf_clobber silo_xsm_ops = {
#ifdef XSM_SILO_IOREQ
    .do_xsm_op = silo_do_xsm_op,
#endif
    .evtchn_unbound = silo_evtchn_unbound,
    .evtchn_interdomain = silo_evtchn_interdomain,
    .grant_mapref = silo_grant_mapref,
    .grant_transfer = silo_grant_transfer,
    .grant_copy = silo_grant_copy,
#ifdef CONFIG_ARGO
    .argo_register_single_source = silo_argo_register_single_source,
    .argo_send = silo_argo_send,
#endif
};

const struct xsm_ops *__init silo_init(void)
{
    printk("Initialising XSM SILO mode\n");

    return &silo_xsm_ops;
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * tab-width: 4
 * indent-tabs-mode: nil
 * End:
 */
