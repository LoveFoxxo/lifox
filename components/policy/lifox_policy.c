#define _GNU_SOURCE
#include "lifox_policy.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static void set_error(char *error, size_t size, const char *message)
{
    if (error && size)
        snprintf(error, size, "%s", message);
}

static int hex_value(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode(const char *input, size_t length, char *output, size_t capacity)
{
    size_t used = 0, i;
    for (i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)input[i];
        if (c == '%') {
            int high, low;
            if (i + 2 >= length) return -1;
            high = hex_value((unsigned char)input[i + 1]);
            low = hex_value((unsigned char)input[i + 2]);
            if (high < 0 || low < 0) return -1;
            c = (unsigned char)((high << 4) | low);
            i += 2;
        } else if (c == '+') {
            c = ' ';
        }
        if (c < 0x20 || c > 0x7e || used + 1 >= capacity) return -1;
        output[used++] = (char)c;
    }
    if (used == 0) return -1;
    output[used] = '\0';
    return 0;
}

static int field_number(const char *key)
{
    static const char *const names[] = {
        "version", "security_mode", "cpu_lock_khz", "swap_encryption", "compression",
        "kptr_restrict", "ip_forward", "thp_mode", "hugepages_2m", "hugepages_1g",
        "apparmor_nginx", "usb_new_devices", "serial_ports", "sata_non_root"
    };
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        if (strcmp(key, names[i]) == 0) return (int)i;
    return -1;
}

static int parse_number(const char *value, unsigned long minimum, unsigned long maximum,
                        unsigned long *result)
{
    unsigned long number = 0;
    size_t i;
    if (!value[0] || (value[0] == '0' && value[1])) return -1;
    for (i = 0; value[i]; ++i) {
        unsigned int digit;
        if (value[i] < '0' || value[i] > '9') return -1;
        digit = (unsigned int)(value[i] - '0');
        if (number > maximum / 10UL ||
            (number == maximum / 10UL && digit > maximum % 10UL)) return -1;
        number = number * 10UL + digit;
    }
    if (number < minimum || number > maximum) return -1;
    *result = number;
    return 0;
}

static int parse_cpu(const char *value, unsigned long *result)
{
    if (strcmp(value, "0") == 0) {
        *result = 0;
        return 0;
    }
    return parse_number(value, 100000UL, 10000000UL, result);
}

void lifox_policy_defaults(struct lifox_policy *policy)
{
    if (!policy) return;
    policy->security_mode = LIFOX_SECURITY_BASELINE;
    policy->cpu_lock_khz = 0;
    policy->swap_encryption = LIFOX_SWAP_OFF;
    policy->kptr_restrict = 1;
    policy->ip_forward = 0;
    policy->thp_mode = LIFOX_THP_MADVISE;
    policy->hugepages_2m = 0;
    policy->hugepages_1g = 0;
    policy->apparmor_nginx = LIFOX_APPARMOR_ENFORCE;
    policy->usb_new_devices = LIFOX_TOGGLE_ENABLED;
    policy->serial_ports = LIFOX_TOGGLE_ENABLED;
    policy->sata_non_root = LIFOX_TOGGLE_ENABLED;
}

const char *lifox_security_mode_name(enum lifox_security_mode mode)
{ return mode == LIFOX_SECURITY_HARDENED ? "hardened" : "baseline"; }
const char *lifox_swap_encryption_name(enum lifox_swap_encryption mode)
{ return mode == LIFOX_SWAP_REQUIRE ? "require" : "off"; }
const char *lifox_thp_mode_name(enum lifox_thp_mode mode)
{
    if (mode == LIFOX_THP_ALWAYS) return "always";
    if (mode == LIFOX_THP_MADVISE) return "madvise";
    return "never";
}
const char *lifox_apparmor_mode_name(enum lifox_apparmor_mode mode)
{
    if (mode == LIFOX_APPARMOR_ENFORCE) return "enforce";
    if (mode == LIFOX_APPARMOR_COMPLAIN) return "complain";
    return "disabled";
}
const char *lifox_toggle_name(enum lifox_toggle mode)
{ return mode == LIFOX_TOGGLE_ENABLED ? "enabled" : "disabled"; }

static int parse_toggle(const char *value, enum lifox_toggle *result)
{
    if (strcmp(value, "enabled") == 0) *result = LIFOX_TOGGLE_ENABLED;
    else if (strcmp(value, "disabled") == 0) *result = LIFOX_TOGGLE_DISABLED;
    else return -1;
    return 0;
}

int lifox_policy_parse(const char *body, size_t length, struct lifox_policy *policy,
                       char *error, size_t error_size)
{
    struct lifox_policy candidate;
    unsigned int seen = 0;
    size_t position = 0;
    if (!body || !policy || length == 0 || length > LIFOX_POLICY_MAX_BODY) {
        set_error(error, error_size, "invalid request size");
        return -1;
    }
    lifox_policy_defaults(&candidate);
    while (position < length) {
        char key[33], value[65];
        const char *equal;
        size_t end = position;
        unsigned long number;
        int field;
        while (end < length && body[end] != '&') ++end;
        if (end == position || end - position > 96) {
            set_error(error, error_size, "empty or oversized field");
            return -1;
        }
        equal = memchr(body + position, '=', end - position);
        if (!equal || memchr(equal + 1, '=', (size_t)(body + end - equal - 1))) {
            set_error(error, error_size, "field must contain one equals sign");
            return -1;
        }
        if (decode(body + position, (size_t)(equal - (body + position)), key, sizeof(key)) < 0 ||
            decode(equal + 1, (size_t)(body + end - equal - 1), value, sizeof(value)) < 0) {
            set_error(error, error_size, "invalid URL encoding or field length");
            return -1;
        }
        field = field_number(key);
        if (field < 0) { set_error(error, error_size, "unknown field"); return -1; }
        if (seen & (1U << field)) { set_error(error, error_size, "duplicate field"); return -1; }
        seen |= 1U << field;
        switch (field) {
        case 0:
            if (strcmp(value, "2") != 0) { set_error(error, error_size, "unsupported policy version"); return -1; }
            break;
        case 1:
            if (strcmp(value, "baseline") == 0) candidate.security_mode = LIFOX_SECURITY_BASELINE;
            else if (strcmp(value, "hardened") == 0) candidate.security_mode = LIFOX_SECURITY_HARDENED;
            else { set_error(error, error_size, "invalid security_mode"); return -1; }
            break;
        case 2:
            if (parse_cpu(value, &candidate.cpu_lock_khz) < 0) { set_error(error, error_size, "invalid cpu_lock_khz"); return -1; }
            break;
        case 3:
            if (strcmp(value, "off") == 0) candidate.swap_encryption = LIFOX_SWAP_OFF;
            else if (strcmp(value, "require") == 0) candidate.swap_encryption = LIFOX_SWAP_REQUIRE;
            else { set_error(error, error_size, "invalid swap_encryption"); return -1; }
            break;
        case 4:
            if (strcmp(value, "xz") != 0) { set_error(error, error_size, "only xz compression is supported"); return -1; }
            break;
        case 5:
            if (parse_number(value, 1, 2, &number) < 0) { set_error(error, error_size, "kptr_restrict must be 1 or 2"); return -1; }
            candidate.kptr_restrict = (unsigned int)number;
            break;
        case 6:
            if (parse_number(value, 0, 1, &number) < 0) { set_error(error, error_size, "ip_forward must be 0 or 1"); return -1; }
            candidate.ip_forward = (unsigned int)number;
            break;
        case 7:
            if (strcmp(value, "never") == 0) candidate.thp_mode = LIFOX_THP_NEVER;
            else if (strcmp(value, "madvise") == 0) candidate.thp_mode = LIFOX_THP_MADVISE;
            else if (strcmp(value, "always") == 0) candidate.thp_mode = LIFOX_THP_ALWAYS;
            else { set_error(error, error_size, "invalid thp_mode"); return -1; }
            break;
        case 8:
            if (parse_number(value, 0, 1024, &number) < 0) { set_error(error, error_size, "hugepages_2m must be 0..1024"); return -1; }
            candidate.hugepages_2m = (unsigned int)number;
            break;
        case 9:
            if (parse_number(value, 0, 4, &number) < 0) { set_error(error, error_size, "hugepages_1g must be 0..4"); return -1; }
            candidate.hugepages_1g = (unsigned int)number;
            break;
        case 10:
            if (strcmp(value, "disabled") == 0) candidate.apparmor_nginx = LIFOX_APPARMOR_DISABLED;
            else if (strcmp(value, "enforce") == 0) candidate.apparmor_nginx = LIFOX_APPARMOR_ENFORCE;
            else if (strcmp(value, "complain") == 0) candidate.apparmor_nginx = LIFOX_APPARMOR_COMPLAIN;
            else { set_error(error, error_size, "invalid apparmor_nginx"); return -1; }
            break;
        case 11:
            if (parse_toggle(value, &candidate.usb_new_devices) < 0) { set_error(error, error_size, "invalid usb_new_devices"); return -1; }
            break;
        case 12:
            if (parse_toggle(value, &candidate.serial_ports) < 0) { set_error(error, error_size, "invalid serial_ports"); return -1; }
            break;
        case 13:
            if (parse_toggle(value, &candidate.sata_non_root) < 0) { set_error(error, error_size, "invalid sata_non_root"); return -1; }
            break;
        default:
            return -1;
        }
        position = end + 1;
        if (end == length) break;
        if (position == length) { set_error(error, error_size, "trailing empty field"); return -1; }
    }
    if (seen != 0x3fffU) { set_error(error, error_size, "all fourteen policy fields are required"); return -1; }
    *policy = candidate;
    return 0;
}

static int valid_policy(const struct lifox_policy *policy)
{
    return policy &&
        (policy->security_mode == LIFOX_SECURITY_BASELINE || policy->security_mode == LIFOX_SECURITY_HARDENED) &&
        (policy->cpu_lock_khz == 0 || (policy->cpu_lock_khz >= 100000UL && policy->cpu_lock_khz <= 10000000UL)) &&
        (policy->swap_encryption == LIFOX_SWAP_OFF || policy->swap_encryption == LIFOX_SWAP_REQUIRE) &&
        policy->kptr_restrict >= 1 && policy->kptr_restrict <= 2 && policy->ip_forward <= 1 &&
        policy->thp_mode >= LIFOX_THP_NEVER && policy->thp_mode <= LIFOX_THP_ALWAYS &&
        policy->hugepages_2m <= 1024 && policy->hugepages_1g <= 4 &&
        policy->apparmor_nginx >= LIFOX_APPARMOR_DISABLED && policy->apparmor_nginx <= LIFOX_APPARMOR_COMPLAIN &&
        policy->usb_new_devices <= LIFOX_TOGGLE_ENABLED && policy->serial_ports <= LIFOX_TOGGLE_ENABLED &&
        policy->sata_non_root <= LIFOX_TOGGLE_ENABLED;
}

int lifox_policy_serialize(const struct lifox_policy *policy, char *output, size_t output_size)
{
    int length;
    if (!output || !valid_policy(policy)) return -1;
    length = snprintf(output, output_size,
        "version=2&security_mode=%s&cpu_lock_khz=%lu&swap_encryption=%s&compression=xz&kptr_restrict=%u&ip_forward=%u&thp_mode=%s&hugepages_2m=%u&hugepages_1g=%u&apparmor_nginx=%s&usb_new_devices=%s&serial_ports=%s&sata_non_root=%s\n",
        lifox_security_mode_name(policy->security_mode), policy->cpu_lock_khz,
        lifox_swap_encryption_name(policy->swap_encryption), policy->kptr_restrict,
        policy->ip_forward, lifox_thp_mode_name(policy->thp_mode), policy->hugepages_2m,
        policy->hugepages_1g, lifox_apparmor_mode_name(policy->apparmor_nginx),
        lifox_toggle_name(policy->usb_new_devices), lifox_toggle_name(policy->serial_ports),
        lifox_toggle_name(policy->sata_non_root));
    return length > 0 && (size_t)length < output_size ? length : -1;
}

static int write_all(int fd, const char *data, size_t length)
{
    size_t offset = 0;

    while (offset < length) {
        ssize_t written = write(fd, data + offset, length - offset);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            return -1;
        offset += (size_t)written;
    }
    return 0;
}

static int sync_parent(const char *path)
{
    char parent[PATH_MAX];
    const char *slash = strrchr(path, '/');
    size_t length = slash ? (size_t)(slash - path) : 0;
    int fd;
    int result;

    if (!slash) {
        strcpy(parent, ".");
    } else if (length == 0) {
        strcpy(parent, "/");
    } else {
        if (length >= sizeof(parent))
            return -1;
        memcpy(parent, path, length);
        parent[length] = '\0';
    }
    fd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    result = fsync(fd);
    close(fd);
    return result;
}

int lifox_policy_save(const char *path, const struct lifox_policy *policy,
                      char *error, size_t error_size)
{
    char serialized[LIFOX_POLICY_MAX_SERIALIZED];
    char temporary[PATH_MAX];
    int length, fd, saved_errno;

    if (!path || strlen(path) >= PATH_MAX - 16) {
        set_error(error, error_size, "invalid policy path");
        return -1;
    }
    length = lifox_policy_serialize(policy, serialized, sizeof(serialized));
    if (length < 0 || snprintf(temporary, sizeof(temporary), "%s.tmp.XXXXXX", path) >=
                          (int)sizeof(temporary)) {
        set_error(error, error_size, "policy serialization failed");
        return -1;
    }
    fd = mkstemp(temporary);
    if (fd < 0) {
        set_error(error, error_size, "cannot create temporary policy");
        return -1;
    }
    {
        int failed = fchmod(fd, S_IRUSR | S_IWUSR) < 0 ||
                     write_all(fd, serialized, (size_t)length) < 0 || fsync(fd) < 0;
        if (close(fd) < 0)
            failed = 1;
        if (failed) {
            saved_errno = errno;
            unlink(temporary);
            errno = saved_errno;
            set_error(error, error_size, "temporary policy write/fsync failed");
            return -1;
        }
    }
    if (rename(temporary, path) < 0) {
        saved_errno = errno;
        unlink(temporary);
        errno = saved_errno;
        set_error(error, error_size, "atomic policy rename failed");
        return -1;
    }
    if (sync_parent(path) < 0) {
        set_error(error, error_size, "policy renamed but parent directory fsync failed");
        return -1;
    }
    return 0;
}

int lifox_policy_load(const char *path, struct lifox_policy *policy,
                      char *error, size_t error_size)
{
    char body[LIFOX_POLICY_MAX_BODY + 2];
    char canonical[LIFOX_POLICY_MAX_SERIALIZED];
    struct stat info;
    ssize_t length;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    int canonical_length;

    if (fd < 0) {
        set_error(error, error_size, "cannot open policy");
        return -1;
    }
    if (fstat(fd, &info) < 0 || !S_ISREG(info.st_mode) || info.st_size < 2 ||
        info.st_size > (off_t)LIFOX_POLICY_MAX_BODY + 1) {
        close(fd);
        set_error(error, error_size, "policy is not a bounded regular file");
        return -1;
    }
    length = read(fd, body, sizeof(body));
    close(fd);
    if (length != info.st_size || length < 2 || body[length - 1] != '\n') {
        set_error(error, error_size, "policy read or final newline invalid");
        return -1;
    }
    if (lifox_policy_parse(body, (size_t)length - 1, policy, error, error_size) < 0)
        return -1;
    canonical_length = lifox_policy_serialize(policy, canonical, sizeof(canonical));
    if (canonical_length != length || memcmp(body, canonical, (size_t)length) != 0) {
        set_error(error, error_size, "policy must use canonical field order and encoding");
        return -1;
    }
    return 0;
}
