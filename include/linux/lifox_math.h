/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_LIFOX_MATH_H
#define _LINUX_LIFOX_MATH_H

#include <linux/types.h>

/*
 * Checked arithmetic used by Lifox allocation callers. These are independent
 * kernel-native implementations of the small, declared arithmetic surface
 * differential-tested against Armadillo in fusion/fusion_verify.cpp.
 */
int lifox_math_page_round_u64(u64 request, u64 page_size, u64 *result);
int lifox_math_grow_capacity_u64(u64 required, u64 initial, u64 maximum,
				 unsigned int *expansions, u64 *result);
bool lifox_math_retry_allowed(unsigned int attempt);

#endif /* _LINUX_LIFOX_MATH_H */
