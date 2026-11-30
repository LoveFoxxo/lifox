#define _GNU_SOURCE
#include "lifox_policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char *name)
{
    if (!condition) { fprintf(stderr, "FAIL: %s\n", name); ++failures; }
}

int main(void)
{
    static const char valid[] = "version=2&security_mode=hardened&cpu_lock_khz=2400000&swap_encryption=require&compression=xz&kptr_restrict=2&ip_forward=0&thp_mode=madvise&hugepages_2m=4&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=disabled&serial_ports=enabled&sata_non_root=disabled";
    static const char *const invalid[] = {
        "version=2&security_mode=hardened&cpu_lock_khz=2400000&swap_encryption=require&compression=xz&kptr_restrict=2&ip_forward=0&thp_mode=madvise&hugepages_2m=4&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=disabled&serial_ports=enabled&sata_non_root=disabled&extra=x",
        "version=2&security_mode=hardened&cpu_lock_khz=2400000&swap_encryption=require&compression=xz&kptr_restrict=2&ip_forward=0&thp_mode=madvise&hugepages_2m=4&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=disabled&serial_ports=enabled&sata_non_root=disabled&cpu_lock_khz=0",
        "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled",
        "version=2&security_mode=hardened&cpu_lock_khz=999999999999999999999&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=2&security_mode=disabled&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=1&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=%31&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=2&security_mode=hardened&cpu_lock_khz=2400000&swap_encryption=require&compression=xz&kptr_restrict=2&ip_forward=0&thp_mode=madvise&hugepages_2m=4&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=disabled&serial_ports=enabled&sata_non_root=disabled&",
        "version=2&security_mode=hardened&cpu_lock_khz=2400000&swap_encryption=require&compression=xz&kptr_restrict=2&ip_forward=0&thp_mode=madvise&hugepages_2m=4&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=disabled&serial_ports=enabled&sata_non_root=disabled=bad",
        "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=0&ip_forward=0&thp_mode=madvise&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=2&thp_mode=madvise&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=sometimes&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=1025&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=0&hugepages_1g=5&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=enforcing&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=on&serial_ports=enabled&sata_non_root=enabled",
        "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=04&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled",
        "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=madvise&hugepages_2m=999999999999999999999999&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled"
    };
    struct lifox_policy policy;
    char error[128], serialized[LIFOX_POLICY_MAX_SERIALIZED], directory[] = "/tmp/lifox-policy-test.XXXXXX";
    char path[512];
    struct stat info;
    size_t i;
    unsigned int state = 1;

    check(lifox_policy_parse(valid, sizeof(valid) - 1, &policy, error, sizeof(error)) == 0, "valid v2 policy");
    check(policy.security_mode == LIFOX_SECURITY_HARDENED && policy.cpu_lock_khz == 2400000 &&
          policy.swap_encryption == LIFOX_SWAP_REQUIRE && policy.kptr_restrict == 2 &&
          policy.ip_forward == 0 && policy.thp_mode == LIFOX_THP_MADVISE &&
          policy.hugepages_2m == 4 && policy.hugepages_1g == 0 &&
          policy.apparmor_nginx == LIFOX_APPARMOR_ENFORCE &&
          policy.usb_new_devices == LIFOX_TOGGLE_DISABLED && policy.serial_ports == LIFOX_TOGGLE_ENABLED &&
          policy.sata_non_root == LIFOX_TOGGLE_DISABLED, "decoded v2 values");
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        check(lifox_policy_parse(invalid[i], strlen(invalid[i]), &policy, error, sizeof(error)) < 0, invalid[i]);
    for (i = 0; i < 10000; ++i) {
        char body[512]; size_t j, length;
        state = state * 1103515245U + 12345U; length = state % sizeof(body);
        for (j = 0; j < length; ++j) { state = state * 1103515245U + 12345U; body[j] = (char)(state >> 24); }
        (void)lifox_policy_parse(body, length, &policy, error, sizeof(error));
    }
    lifox_policy_defaults(&policy);
    check(lifox_policy_serialize(&policy, serialized, sizeof(serialized)) > 0 &&
          strstr(serialized, "kptr_restrict=1") && strstr(serialized, "apparmor_nginx=enforce"), "secure defaults");
    check(mkdtemp(directory) != NULL, "test directory");
    snprintf(path, sizeof(path), "%s/policy.conf", directory);
    check(lifox_policy_parse(valid, sizeof(valid) - 1, &policy, error, sizeof(error)) == 0 &&
          lifox_policy_save(path, &policy, error, sizeof(error)) == 0, "atomic save");
    check(stat(path, &info) == 0 && (info.st_mode & 0777) == 0600, "policy mode 0600");
    memset(&policy, 0, sizeof(policy));
    check(lifox_policy_load(path, &policy, error, sizeof(error)) == 0 &&
          policy.hugepages_2m == 4 && policy.apparmor_nginx == LIFOX_APPARMOR_ENFORCE &&
          policy.sata_non_root == LIFOX_TOGGLE_DISABLED, "load roundtrip");
    check(lifox_policy_serialize(&policy, serialized, sizeof(serialized)) > 0 &&
          strcmp(serialized, "version=2&security_mode=hardened&cpu_lock_khz=2400000&swap_encryption=require&compression=xz&kptr_restrict=2&ip_forward=0&thp_mode=madvise&hugepages_2m=4&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=disabled&serial_ports=enabled&sata_non_root=disabled\n") == 0, "canonical serialization");
    unlink(path); rmdir(directory);
    if (failures) { fprintf(stderr, "LIFOX_POLICY_TEST: FAIL (%d)\n", failures); return 1; }
    printf("LIFOX_POLICY_TEST: PASS (valid, %zu invalid, 10000 bounded fuzz cases, persistence)\n",
           sizeof(invalid) / sizeof(invalid[0]));
    return 0;
}
