// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel-native checked allocation arithmetic.
 *
 * This is not a userspace C++ runtime port. The arithmetic semantics mirror
 * the declared Armadillo differential vectors without C++ exceptions, malloc,
 * floating point, threads or userspace ABI dependencies.
 */
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/lifox_math.h>
#include <linux/overflow.h>

int lifox_math_page_round_u64(u64 request, u64 page_size, u64 *result)
{
	u64 rounded;

	if (!result)
		return -EINVAL;
	*result = 0;
	if (!page_size || (page_size & (page_size - 1)))
		return -EINVAL;
	if (check_add_overflow(request, page_size - 1, &rounded))
		return -EOVERFLOW;
	*result = rounded & ~(page_size - 1);
	return 0;
}
EXPORT_SYMBOL_NS_GPL(lifox_math_page_round_u64, "LIFOX_MATH");

int lifox_math_grow_capacity_u64(u64 required, u64 initial, u64 maximum,
				 unsigned int *expansions, u64 *result)
{
	u64 capacity = initial;
	unsigned int attempts = 0;

	if (!expansions || !result)
		return -EINVAL;
	*expansions = 0;
	*result = 0;
	if (!initial || initial > maximum || required > maximum)
		return -EINVAL;

	while (capacity < required && attempts < 2) {
		if (capacity > maximum / 2) {
			if (capacity == maximum)
				break;
			capacity = maximum;
		} else {
			capacity *= 2;
		}
		++attempts;
	}
	*expansions = attempts;
	if (capacity < required)
		return -ERANGE;
	*result = capacity;
	return 0;
}
EXPORT_SYMBOL_NS_GPL(lifox_math_grow_capacity_u64, "LIFOX_MATH");

bool lifox_math_retry_allowed(unsigned int attempt)
{
	return attempt == 1 || attempt == 2;
}
EXPORT_SYMBOL_NS_GPL(lifox_math_retry_allowed, "LIFOX_MATH");
