/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_LIFOX_SECURITY_H
#define _LINUX_LIFOX_SECURITY_H

#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/mm_types.h>

#ifdef CONFIG_LIFOX_SECURITY
#include "../../lifox-lib-security/kernel/lifox_security.h"
#ifdef CONFIG_LIFOX_ENCRYPTED_SWAP
void lifox_swap_drain(void);
#endif
#else
struct file;
static inline int lifox_mm_init(struct mm_struct *mm, struct task_struct *owner)
{ return 0; }
static inline void lifox_mm_exit(struct mm_struct *mm) { }
static inline int lifox_mmap_admit(struct mm_struct *mm, struct file *file,
				   unsigned long len, unsigned long flags)
{ return 0; }
static inline unsigned long lifox_brk_admit(struct mm_struct *mm,
					    unsigned long oldbrk,
					    unsigned long newbrk)
{ return newbrk; }
static inline bool lifox_ring0_admit(gfp_t gfp, unsigned int order)
{ return true; }
static inline long lifox_mem_set_weight(struct mm_struct *mm, unsigned long weight)
{ return -EOPNOTSUPP; }
static inline long lifox_mem_get_status(struct mm_struct *mm, unsigned long status)
{ return -EOPNOTSUPP; }
#endif

#endif /* _LINUX_LIFOX_SECURITY_H */
