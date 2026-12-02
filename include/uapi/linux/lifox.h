/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_LIFOX_H
#define _UAPI_LINUX_LIFOX_H

#include <linux/types.h>

struct lifox_mem_status {
	__u64 held_pages;
	__u64 budget_pages;
	__u32 ring;
	__u32 weight;
	__u32 node_count;
	__u32 mode;
	__u32 reserved[2];
};

#endif /* _UAPI_LINUX_LIFOX_H */
