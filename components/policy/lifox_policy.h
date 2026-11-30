#ifndef LIFOX_POLICY_H
#define LIFOX_POLICY_H

#include <stddef.h>

#define LIFOX_POLICY_MAX_BODY 4096U
#define LIFOX_POLICY_MAX_SERIALIZED 1024U

enum lifox_security_mode {
    LIFOX_SECURITY_BASELINE = 0,
    LIFOX_SECURITY_HARDENED = 1
};

enum lifox_swap_encryption {
    LIFOX_SWAP_OFF = 0,
    LIFOX_SWAP_REQUIRE = 1
};

enum lifox_thp_mode {
    LIFOX_THP_NEVER = 0,
    LIFOX_THP_MADVISE = 1,
    LIFOX_THP_ALWAYS = 2
};

enum lifox_apparmor_mode {
    LIFOX_APPARMOR_DISABLED = 0,
    LIFOX_APPARMOR_ENFORCE = 1,
    LIFOX_APPARMOR_COMPLAIN = 2
};

enum lifox_toggle {
    LIFOX_TOGGLE_DISABLED = 0,
    LIFOX_TOGGLE_ENABLED = 1
};

struct lifox_policy {
    enum lifox_security_mode security_mode;
    unsigned long cpu_lock_khz;
    enum lifox_swap_encryption swap_encryption;
    unsigned int kptr_restrict;
    unsigned int ip_forward;
    enum lifox_thp_mode thp_mode;
    unsigned int hugepages_2m;
    unsigned int hugepages_1g;
    enum lifox_apparmor_mode apparmor_nginx;
    enum lifox_toggle usb_new_devices;
    enum lifox_toggle serial_ports;
    enum lifox_toggle sata_non_root;
};

void lifox_policy_defaults(struct lifox_policy *policy);
int lifox_policy_parse(const char *body, size_t length, struct lifox_policy *policy,
                       char *error, size_t error_size);
int lifox_policy_serialize(const struct lifox_policy *policy, char *output,
                           size_t output_size);
int lifox_policy_save(const char *path, const struct lifox_policy *policy,
                      char *error, size_t error_size);
int lifox_policy_load(const char *path, struct lifox_policy *policy,
                      char *error, size_t error_size);
const char *lifox_security_mode_name(enum lifox_security_mode mode);
const char *lifox_swap_encryption_name(enum lifox_swap_encryption mode);
const char *lifox_thp_mode_name(enum lifox_thp_mode mode);
const char *lifox_apparmor_mode_name(enum lifox_apparmor_mode mode);
const char *lifox_toggle_name(enum lifox_toggle mode);

#endif
