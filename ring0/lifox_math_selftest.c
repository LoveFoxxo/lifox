// SPDX-License-Identifier: GPL-2.0-only
/* Test-only consumer of the built-in Lifox arithmetic exports. */
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/limits.h>
#include <linux/lifox_math.h>
#include <linux/module.h>

struct page_case {
	u64 request;
	u64 page_size;
	u64 result;
	int error;
};

struct growth_case {
	u64 required;
	u64 initial;
	u64 maximum;
	u64 result;
	unsigned int expansions;
	int error;
};

static const struct page_case page_cases[] = {
	{ 0, 4096, 0, 0 },
	{ 1, 4096, 4096, 0 },
	{ 4097, 4096, 8192, 0 },
	{ 1, 0, 0, -EINVAL },
	{ 1, 3, 0, -EINVAL },
	{ U64_MAX, 4096, 0, -EOVERFLOW },
};

static const struct growth_case growth_cases[] = {
	{ 4097, 4096, 65536, 8192, 1, 0 },
	{ 8193, 4096, 65536, 16384, 2, 0 },
	{ 16385, 4096, 65536, 0, 2, -ERANGE },
	{ 9000, 5000, 9000, 9000, 1, 0 },
	{ 1, 0, 4096, 0, 0, -EINVAL },
	{ U64_MAX, U64_MAX - 4095, U64_MAX, U64_MAX, 1, 0 },
};

static int __init lifox_math_selftest_init(void)
{
	u64 result;
	unsigned int expansions;
	int ret;
	int i;

	for (i = 0; i < ARRAY_SIZE(page_cases); ++i) {
		const struct page_case *test = &page_cases[i];

		ret = lifox_math_page_round_u64(test->request, test->page_size, &result);
		if (ret != test->error || result != test->result) {
			pr_err("lifox_math_selftest: page case %d ret=%d result=%llu\n",
			       i, ret, result);
			return -EINVAL;
		}
	}
	for (i = 0; i < ARRAY_SIZE(growth_cases); ++i) {
		const struct growth_case *test = &growth_cases[i];

		ret = lifox_math_grow_capacity_u64(test->required, test->initial,
						   test->maximum, &expansions, &result);
		if (ret != test->error || result != test->result ||
		    expansions != test->expansions) {
			pr_err("lifox_math_selftest: growth case %d ret=%d result=%llu expansions=%u\n",
			       i, ret, result, expansions);
			return -EINVAL;
		}
	}
	if (lifox_math_retry_allowed(0) || !lifox_math_retry_allowed(1) ||
	    !lifox_math_retry_allowed(2) || lifox_math_retry_allowed(3) ||
	    lifox_math_retry_allowed(UINT_MAX)) {
		pr_err("lifox_math_selftest: retry budget failed\n");
		return -EINVAL;
	}
	pr_info("lifox_math_selftest: ALL PASS (built-in ring0 exports)\n");
	return 0;
}

static void __exit lifox_math_selftest_exit(void)
{
	pr_info("lifox_math_selftest: unloaded\n");
}

module_init(lifox_math_selftest_init);
module_exit(lifox_math_selftest_exit);
MODULE_IMPORT_NS("LIFOX_MATH");
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Lifox test-only built-in arithmetic known-answer consumer");
