/* SPDX-License-Identifier: MIT */
#ifndef __XEN_PUBLIC_XSM_SILO_H__
#define __XEN_PUBLIC_XSM_SILO_H__

#include "../xen.h"

/* Arm64 SILO XSM operation. Bind one grant-based device model to one guest. */
#define XEN_SILO_BIND_IOREQ 0x53494f50U
#define XEN_SILO_IOREQ_VERSION 1

struct xen_silo_ioreq {
    uint32_t cmd, version;
    domid_t backend_domid, frontend_domid;
    uint32_t reserved;
    /* XEN_DOMCTL_get_domain_state identities. Neither domain is pinned. */
    uint64_aligned_t backend_unique_id, frontend_unique_id;
    /* Inclusive emulated MMIO and virtual SPI ranges. */
    uint64_aligned_t mmio_start, mmio_end;
    uint32_t irq_first, irq_last;
};
typedef struct xen_silo_ioreq xen_silo_ioreq_t;
DEFINE_XEN_GUEST_HANDLE(xen_silo_ioreq_t);

#endif
