/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_LIFOX_MATH_H
#define _LINUX_LIFOX_MATH_H

#ifdef CONFIG_LIFOX_MATH
#include "../../lifox-lib-math/kernel/lifox_math.h"
#else
#include <linux/errno.h>
#include <linux/types.h>
static inline int lifox_math_random_bytes(void *out, size_t len)
{
	return -EOPNOTSUPP;
}
#endif

#endif /* _LINUX_LIFOX_MATH_H */
