// SPDX-License-Identifier: GPL-2.0-only
/*
 * Lifox ring-0 integration test for the pinned wolfSSL LinuxKM module.
 * This module is test-only and is never required by the production boot path.
 */
#include <linux/init.h>
#include <linux/module.h>
#include <linux/string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/sha256.h>

static int __init lifox_test_sha256(void)
{
	static const byte expected[WC_SHA256_DIGEST_SIZE] = {
		0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
		0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
		0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
		0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
	};
	byte actual[WC_SHA256_DIGEST_SIZE];
	int ret;

	ret = wc_Sha256Hash((const byte *)"abc", 3, actual);
	if (ret != 0 || memcmp(actual, expected, sizeof(expected)) != 0) {
		pr_err("lifox_ring0: SHA-256 known answer failed: %d\n", ret);
		return -EINVAL;
	}
	pr_info("lifox_ring0: SHA-256 PASS\n");
	return 0;
}

static int __init lifox_test_hmac_sha256(void)
{
	static const byte key[] = { 0x4a, 0x65, 0x66, 0x65 };
	static const byte message[] = "what do ya want for nothing?";
	static const byte expected[WC_SHA256_DIGEST_SIZE] = {
		0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
		0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
		0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
		0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
	};
	byte actual[WC_SHA256_DIGEST_SIZE];
	Hmac hmac;
	int ret;

	memset(&hmac, 0, sizeof(hmac));
	ret = wc_HmacInit(&hmac, NULL, INVALID_DEVID);
	if (ret == 0)
		ret = wc_HmacSetKey(&hmac, WC_SHA256, key, sizeof(key));
	if (ret == 0)
		ret = wc_HmacUpdate(&hmac, message, sizeof(message) - 1);
	if (ret == 0)
		ret = wc_HmacFinal(&hmac, actual);
	wc_HmacFree(&hmac);
	if (ret != 0 || memcmp(actual, expected, sizeof(expected)) != 0) {
		pr_err("lifox_ring0: HMAC-SHA-256 known answer failed: %d\n", ret);
		return -EINVAL;
	}
	pr_info("lifox_ring0: HMAC-SHA-256 PASS\n");
	return 0;
}

static int __init lifox_test_hkdf_sha256(void)
{
	byte ikm[22];
	static const byte salt[] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
		0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
	};
	static const byte info[] = {
		0xf0, 0xf1, 0xf2, 0xf3, 0xf4,
		0xf5, 0xf6, 0xf7, 0xf8, 0xf9,
	};
	static const byte expected[] = {
		0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
		0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
		0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
		0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
		0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
	};
	byte actual[sizeof(expected)];
	int ret;

	memset(ikm, 0x0b, sizeof(ikm));
	ret = wc_HKDF(WC_SHA256, ikm, sizeof(ikm), salt, sizeof(salt),
		      info, sizeof(info), actual, sizeof(actual));
	if (ret != 0 || memcmp(actual, expected, sizeof(expected)) != 0) {
		pr_err("lifox_ring0: HKDF-SHA-256 known answer failed: %d\n", ret);
		return -EINVAL;
	}
	pr_info("lifox_ring0: HKDF-SHA-256 PASS\n");
	return 0;
}

static int __init lifox_wolfssl_selftest_init(void)
{
	int ret;

	ret = lifox_test_sha256();
	if (ret != 0)
		return ret;
	ret = lifox_test_hmac_sha256();
	if (ret != 0)
		return ret;
	ret = lifox_test_hkdf_sha256();
	if (ret != 0)
		return ret;
	pr_info("lifox_ring0: ALL PASS (wolfSSL LinuxKM)\n");
	return 0;
}

static void __exit lifox_wolfssl_selftest_exit(void)
{
	pr_info("lifox_ring0: selftest unloaded\n");
}

module_init(lifox_wolfssl_selftest_init);
module_exit(lifox_wolfssl_selftest_exit);
MODULE_IMPORT_NS("WOLFSSL");
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Lifox test-only wolfSSL LinuxKM known-answer consumer");
