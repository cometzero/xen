/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __XSM_SILO_IOREQ_H__
#define __XSM_SILO_IOREQ_H__

#include <xen/types.h>

struct domain;
struct xen_dm_op;

#if defined(CONFIG_XSM_SILO) && defined(CONFIG_ARM_64) && defined(CONFIG_IOREQ_SERVER)
#define XSM_SILO_IOREQ
bool silo_ioreq_pair(const struct domain *backend, const struct domain *frontend);
bool silo_ioreq_dm_op(const struct domain *backend, const struct domain *frontend,
                      const struct xen_dm_op *op);
#else
static inline bool silo_ioreq_pair(const struct domain *backend,
                                   const struct domain *frontend)
{
    return false;
}
static inline bool silo_ioreq_dm_op(const struct domain *backend,
                                    const struct domain *frontend,
                                    const struct xen_dm_op *op)
{
    return false;
}
#endif
#endif
