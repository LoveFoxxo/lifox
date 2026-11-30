#define _GNU_SOURCE
#include "../policy/lifox_policy.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/sysmacros.h>
#include <sys/random.h>
#include <sys/ioctl.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/swap.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define POLICY_PATH "/etc/lifox/policy.conf"
#define SENTINEL_PATH "/var/lib/lifox/switch-root-test-requested"
#define TEST_POLICY "version=2&security_mode=hardened&cpu_lock_khz=0&swap_encryption=require&compression=xz&kptr_restrict=2&ip_forward=0&thp_mode=madvise&hugepages_2m=4&hugepages_1g=0&apparmor_nginx=enforce&usb_new_devices=disabled&serial_ports=enabled&sata_non_root=disabled"

static int failures;

static void check(int condition, const char *name)
{
    dprintf(STDOUT_FILENO, "CHECK %-36s %s\n", name, condition ? "PASS" : "FAIL");
    if (!condition)
        ++failures;
}

static int write_text(const char *path, const char *value)
{
    size_t length = strlen(value);
    ssize_t written;
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);

    if (fd < 0)
        return -1;
    do {
        written = write(fd, value, length);
    } while (written < 0 && errno == EINTR);
    close(fd);
    return written == (ssize_t)length ? 0 : -1;
}

static int read_text(const char *path, char *output, size_t capacity)
{
    ssize_t length;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);

    if (fd < 0)
        return -1;
    length = read(fd, output, capacity - 1);
    close(fd);
    if (length < 0 || (size_t)length == capacity - 1)
        return -1;
    output[length] = '\0';
    while (length > 0 && (output[length - 1] == '\n' || output[length - 1] == '\r'))
        output[--length] = '\0';
    return 0;
}

struct sysctl_setting {
    const char *path;
    const char *baseline;
    const char *hardened;
    int required;
};

static const struct sysctl_setting settings[] = {
    { "/proc/sys/kernel/kptr_restrict", "1", "2", 1 },
    { "/proc/sys/kernel/dmesg_restrict", "1", "1", 1 },
    { "/proc/sys/kernel/perf_event_paranoid", "2", "3", 1 },
    { "/proc/sys/fs/suid_dumpable", "0", "0", 1 },
    { "/proc/sys/fs/protected_hardlinks", "1", "1", 1 },
    { "/proc/sys/fs/protected_symlinks", "1", "1", 1 },
    { "/proc/sys/fs/protected_fifos", "2", "2", 0 },
    { "/proc/sys/fs/protected_regular", "2", "2", 0 },
    { "/proc/sys/net/ipv4/ip_forward", "0", "0", 1 },
    { "/proc/sys/net/ipv4/conf/all/rp_filter", "1", "1", 1 },
    { "/proc/sys/net/ipv4/conf/default/rp_filter", "1", "1", 1 },
    { "/proc/sys/net/ipv4/conf/all/accept_redirects", "0", "0", 1 },
    { "/proc/sys/net/ipv4/conf/default/accept_redirects", "0", "0", 1 },
    { "/proc/sys/net/ipv4/conf/all/accept_source_route", "0", "0", 1 },
    { "/proc/sys/net/ipv4/conf/default/accept_source_route", "0", "0", 1 },
    { "/proc/sys/net/ipv4/conf/all/log_martians", "1", "1", 1 },
    { "/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", "1", "1", 1 },
    { "/proc/sys/net/ipv4/icmp_ignore_bogus_error_responses", "1", "1", 1 },
    { "/proc/sys/net/ipv4/tcp_syncookies", "1", "1", 1 },
    { "/proc/sys/kernel/unprivileged_bpf_disabled", "1", "1", 0 },
    { "/proc/sys/user/max_user_namespaces", "1000", "0", 0 },
};

static void apply_security(const struct lifox_policy *policy)
{
    size_t i;

    for (i = 0; i < sizeof(settings) / sizeof(settings[0]); ++i) {
        const char *expected = policy->security_mode == LIFOX_SECURITY_HARDENED ?
                               settings[i].hardened : settings[i].baseline;
        char actual[64];
        if (write_text(settings[i].path, expected) < 0) {
            if (!settings[i].required && errno == ENOENT) {
                dprintf(STDOUT_FILENO, "POLICY optional sysctl absent: %s\n", settings[i].path);
                continue;
            }
            check(0, settings[i].path);
            continue;
        }
        check(read_text(settings[i].path, actual, sizeof(actual)) == 0 &&
              strcmp(actual, expected) == 0, settings[i].path);
    }
}

static int read_number(const char *path, unsigned long *value)
{
    char text[64], *end;
    if (read_text(path, text, sizeof(text)) < 0 || !text[0])
        return -1;
    errno = 0;
    *value = strtoul(text, &end, 10);
    return errno || *end || end == text ? -1 : 0;
}

static int apply_cpu_lock(unsigned long lock_khz)
{
    const char *base = "/sys/devices/system/cpu/cpu0/cpufreq";
    char min_path[PATH_MAX], max_path[PATH_MAX], value[32], actual[64];
    unsigned long hardware_min, hardware_max, old_min, old_max;
    int target_above;

    if (lock_khz == 0) {
        dprintf(STDOUT_FILENO, "POLICY cpu_lock_khz=0: no lock requested\n");
        return 0;
    }
    snprintf(min_path, sizeof(min_path), "%s/scaling_min_freq", base);
    snprintf(max_path, sizeof(max_path), "%s/scaling_max_freq", base);
    if (read_number("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq", &hardware_min) < 0 ||
        read_number("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", &hardware_max) < 0 ||
        read_number(min_path, &old_min) < 0 || read_number(max_path, &old_max) < 0 ||
        lock_khz < hardware_min || lock_khz > hardware_max)
        return -1;
    snprintf(value, sizeof(value), "%lu", lock_khz);
    target_above = lock_khz > old_max;
    if ((target_above && write_text(max_path, value) < 0) ||
        write_text(min_path, value) < 0 ||
        (!target_above && write_text(max_path, value) < 0)) {
        char old[32];
        snprintf(old, sizeof(old), "%lu", old_min);
        write_text(min_path, old);
        snprintf(old, sizeof(old), "%lu", old_max);
        write_text(max_path, old);
        return -1;
    }
    return read_text(min_path, actual, sizeof(actual)) == 0 && strcmp(actual, value) == 0 &&
           read_text(max_path, actual, sizeof(actual)) == 0 && strcmp(actual, value) == 0 ? 0 : -1;
}

static int apply_swap(enum lifox_swap_encryption mode)
{
    FILE *file = fopen("/proc/swaps", "re");
    char line[1024];
    int active = 0;

    if (!file)
        return -1;
    if (!fgets(line, sizeof(line), file)) {
        fclose(file);
        return -1;
    }
    while (fgets(line, sizeof(line), file)) {
        char device[512];
        if (sscanf(line, "%511s", device) != 1)
            continue;
        ++active;
        if (swapoff(device) < 0) {
            fclose(file);
            return -1;
        }
        dprintf(STDOUT_FILENO, "POLICY disabled unverified swap: %s\n", device);
    }
    fclose(file);
    dprintf(STDOUT_FILENO, "POLICY swap=%s active_before=%d; no automatic swapon\n",
            lifox_swap_encryption_name(mode), active);
    return 0;
}

static int apply_number(const char *path, unsigned long value)
{
    char text[32];
    unsigned long actual;

    snprintf(text, sizeof(text), "%lu", value);
    return write_text(path, text) == 0 && read_number(path, &actual) == 0 &&
           actual == value ? 0 : -1;
}

static int apply_regular_controls(const struct lifox_policy *policy)
{
    if (apply_number("/proc/sys/kernel/kptr_restrict", policy->kptr_restrict) < 0 ||
        apply_number("/proc/sys/net/ipv4/ip_forward", policy->ip_forward) < 0)
        return -1;
    return 0;
}

static int apply_memory_controls(const struct lifox_policy *policy)
{
    static const char thp_path[] = "/sys/kernel/mm/transparent_hugepage/enabled";
    static const char huge_1g_path[] =
        "/sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages";
    const char *mode = lifox_thp_mode_name(policy->thp_mode);
    char actual[256], expected[80];

    if (access(thp_path, F_OK) == 0) {
        snprintf(expected, sizeof(expected), "[%s]", mode);
        if (write_text(thp_path, mode) < 0 ||
            read_text(thp_path, actual, sizeof(actual)) < 0 ||
            !strstr(actual, expected))
            return -1;
    } else if (policy->thp_mode != LIFOX_THP_NEVER) {
        return -1;
    }
    if (apply_number("/proc/sys/vm/nr_hugepages", policy->hugepages_2m) < 0)
        return -1;
    if (access(huge_1g_path, F_OK) == 0) {
        if (apply_number(huge_1g_path, policy->hugepages_1g) < 0)
            return -1;
    } else if (policy->hugepages_1g != 0) {
        return -1;
    }
    return 0;
}

static int run_program(char *const arguments[])
{
    pid_t child = fork();
    int status;

    if (child == 0) {
        execv(arguments[0], arguments);
        _exit(127);
    }
    if (child < 0)
        return -1;
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

static int apply_apparmor(enum lifox_apparmor_mode mode)
{
    static const char profile_path[] = "/etc/apparmor/lifox.nginx";
    static const char profiles_path[] = "/sys/kernel/security/apparmor/profiles";
    char *arguments[6];
    char actual[4096];
    const char *mode_name = lifox_apparmor_mode_name(mode);
    char expected[80];
    int index = 0;

    if (mode == LIFOX_APPARMOR_DISABLED) {
        if (access(profiles_path, F_OK) < 0 && errno == ENOENT)
            return 0;
        arguments[index++] = "/lifox/bin/apparmor_parser";
        arguments[index++] = "-R";
        arguments[index++] = (char *)profile_path;
        arguments[index] = NULL;
        return run_program(arguments);
    }
    mkdir("/sys/kernel/security", 0755);
    if (mount("securityfs", "/sys/kernel/security", "securityfs", 0, NULL) < 0 &&
        errno != EBUSY)
        return -1;
    arguments[index++] = "/lifox/bin/apparmor_parser";
    arguments[index++] = "-r";
    if (mode == LIFOX_APPARMOR_COMPLAIN)
        arguments[index++] = "-C";
    arguments[index++] = (char *)profile_path;
    arguments[index] = NULL;
    if (run_program(arguments) < 0)
        return -1;
    snprintf(expected, sizeof(expected), "lifox_nginx (%s)", mode_name);
    return read_text(profiles_path, actual, sizeof(actual)) == 0 &&
           strstr(actual, expected) ? 0 : -1;
}

static int apply_usb_policy(enum lifox_toggle mode)
{
    const char *value = mode == LIFOX_TOGGLE_ENABLED ? "1" : "0";
    DIR *directory = opendir("/sys/bus/usb/devices");
    struct dirent *entry;
    int scan_error = 0;

    if (!directory)
        return errno == ENOENT ? 0 : -1;
    for (;;) {
        errno = 0;
        entry = readdir(directory);
        if (!entry) {
            scan_error = errno;
            break;
        }
        char path[PATH_MAX], actual[16];
        if (strncmp(entry->d_name, "usb", 3) != 0)
            continue;
        if (snprintf(path, sizeof(path), "/sys/bus/usb/devices/%s/authorized_default",
                     entry->d_name) >= (int)sizeof(path)) {
            closedir(directory);
            return -1;
        }
        if (access(path, F_OK) < 0) {
            if (errno == ENOENT)
                continue;
            closedir(directory);
            return -1;
        }
        if (write_text(path, value) < 0 ||
            read_text(path, actual, sizeof(actual)) < 0 || strcmp(actual, value) != 0) {
            closedir(directory);
            return -1;
        }
    }
    if (scan_error) {
        closedir(directory);
        return -1;
    }
    return closedir(directory);
}

static int apply_serial_policy(enum lifox_toggle mode)
{
    static const char device[] = "/sys/devices/platform/serial8250";
    static const char driver[] = "/sys/bus/platform/drivers/serial8250";
    char consoles[4096], path[PATH_MAX];

    if (access(device, F_OK) < 0)
        return errno == ENOENT ? 0 : -1;
    if (mode == LIFOX_TOGGLE_DISABLED) {
        if (read_text("/proc/consoles", consoles, sizeof(consoles)) < 0)
            return -1;
        if (strstr(consoles, "ttyS")) {
            dprintf(STDOUT_FILENO,
                    "POLICY serial disable rejected: an active 8250 console shares the driver\n");
            return -1;
        }
    }
    if (snprintf(path, sizeof(path), "%s/%s", driver,
                 mode == LIFOX_TOGGLE_ENABLED ? "bind" : "unbind") >= (int)sizeof(path))
        return -1;
    if (mode == LIFOX_TOGGLE_ENABLED) {
        if (access("/sys/devices/platform/serial8250/driver", F_OK) == 0)
            return 0;
        if (errno != ENOENT)
            return -1;
        if (access(path, F_OK) < 0)
            return errno == ENOENT ? 0 : -1;
    } else if (access("/sys/devices/platform/serial8250/driver", F_OK) < 0) {
        return errno == ENOENT ? 0 : -1;
    }
    if (write_text(path, "serial8250") < 0)
        return -1;
    if (mode == LIFOX_TOGGLE_ENABLED)
        return access("/sys/devices/platform/serial8250/driver", F_OK) == 0 ? 0 : -1;
    return access("/sys/devices/platform/serial8250/driver", F_OK) < 0 &&
           errno == ENOENT ? 0 : -1;
}

static int valid_bdf(const char *name)
{
    size_t i;

    if (strlen(name) != 12)
        return 0;
    for (i = 0; i < 12; ++i) {
        if (i == 4 || i == 7) {
            if (name[i] != ':')
                return 0;
        } else if (i == 10) {
            if (name[i] != '.')
                return 0;
        } else if (!((name[i] >= '0' && name[i] <= '9') ||
                     (name[i] >= 'a' && name[i] <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static int root_on_controller(const char *bdf)
{
    struct stat info;
    char path[64], resolved[PATH_MAX];

    if (stat("/", &info) < 0)
        return -1;
    snprintf(path, sizeof(path), "/sys/dev/block/%u:%u",
             major(info.st_dev), minor(info.st_dev));
    if (!realpath(path, resolved))
        return -1;
    return strstr(resolved, bdf) != NULL;
}

static int apply_sata_policy(enum lifox_toggle mode)
{
    DIR *directory = opendir("/sys/bus/pci/devices");
    struct dirent *entry;
    int scan_error = 0;

    if (!directory)
        return errno == ENOENT ? 0 : -1;
    for (;;) {
        char path[PATH_MAX], value[32];
        int bound, root;

        errno = 0;
        entry = readdir(directory);
        if (!entry) {
            scan_error = errno;
            break;
        }
        if (!valid_bdf(entry->d_name))
            continue;
        snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/class", entry->d_name);
        if (read_text(path, value, sizeof(value)) < 0) {
            if (errno == ENOENT)
                continue;
            closedir(directory);
            return -1;
        }
        if (strcmp(value, "0x010601") != 0)
            continue;
        snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/driver", entry->d_name);
        if (access(path, F_OK) == 0)
            bound = 1;
        else if (errno == ENOENT)
            bound = 0;
        else {
            closedir(directory);
            return -1;
        }
        if (mode == LIFOX_TOGGLE_ENABLED) {
            if (bound)
                continue;
        } else {
            if (!bound)
                continue;
            root = root_on_controller(entry->d_name);
            if (root < 0) {
                closedir(directory);
                return -1;
            }
            if (root) {
                dprintf(STDOUT_FILENO, "POLICY preserve root AHCI controller %s\n",
                        entry->d_name);
                continue;
            }
        }
        snprintf(path, sizeof(path), "/sys/bus/pci/drivers/ahci/%s",
                 mode == LIFOX_TOGGLE_ENABLED ? "bind" : "unbind");
        if (write_text(path, entry->d_name) < 0) {
            closedir(directory);
            return -1;
        }
        snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/driver", entry->d_name);
        if (mode == LIFOX_TOGGLE_ENABLED) {
            if (access(path, F_OK) < 0) {
                closedir(directory);
                return -1;
            }
        } else if (access(path, F_OK) == 0 || errno != ENOENT) {
            closedir(directory);
            return -1;
        }
    }
    if (scan_error) {
        closedir(directory);
        return -1;
    }
    return closedir(directory);
}

static int bring_loopback_up(void)
{
    struct ifreq request;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

    if (fd < 0)
        return -1;
    memset(&request, 0, sizeof(request));
    snprintf(request.ifr_name, sizeof(request.ifr_name), "lo");
    if (ioctl(fd, SIOCGIFFLAGS, &request) < 0) {
        close(fd);
        return -1;
    }
    request.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (ioctl(fd, SIOCSIFFLAGS, &request) < 0) {
        close(fd);
        return -1;
    }
    return close(fd);
}

static int random_token(char output[65])
{
    static const char hex[] = "0123456789abcdef";
    unsigned char bytes[32];
    size_t offset = 0, i;

    while (offset < sizeof(bytes)) {
        ssize_t length = getrandom(bytes + offset, sizeof(bytes) - offset, 0);
        if (length < 0 && errno == EINTR)
            continue;
        if (length <= 0)
            return -1;
        offset += (size_t)length;
    }
    for (i = 0; i < sizeof(bytes); ++i) {
        output[i * 2] = hex[bytes[i] >> 4];
        output[i * 2 + 1] = hex[bytes[i] & 15];
    }
    output[64] = '\0';
    explicit_bzero(bytes, sizeof(bytes));
    return 0;
}

static int write_nginx_config(const char *token, const char *csrf)
{
    int fd = open("/run/lifox/nginx.conf",
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    int result;

    if (fd < 0)
        return -1;
    result = dprintf(fd,
        "user nobody nogroup;\nworker_processes 1;\nerror_log stderr notice;\n"
        "pid /run/lifox/nginx.pid;\nlock_file /run/lifox/nginx.lock;\n"
        "events { worker_connections 16; }\nhttp {\naccess_log off;\n"
        "client_max_body_size 4k;\nclient_body_buffer_size 4k;\n"
        "client_body_temp_path /run/lifox/body-temp;\nserver {\n"
        "listen 127.0.0.1:8080;\nserver_name _;\nlocation = / {\n"
        "lifox_policy;\nlifox_policy_path " POLICY_PATH ";\n"
        "lifox_policy_token \"%s\";\nlifox_policy_csrf \"%s\";\n}\n}\n}\n", token, csrf);
    if (result > 0)
        result = fsync(fd);
    if (close(fd) < 0)
        result = -1;
    return result < 0 ? -1 : 0;
}

static pid_t start_nginx(void)
{
    pid_t pid = fork();
    if (pid == 0) {
        execl("/lifox/bin/nginx", "nginx", "-c", "/run/lifox/nginx.conf",
              "-g", "daemon off;", (char *)NULL);
        _exit(127);
    }
    return pid;
}

static int write_status(const struct lifox_policy *policy)
{
    int fd = open("/run/lifox/policy-status",
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    dprintf(fd, "switch_root=active\nsecurity_mode=%s\ncpu_lock_khz=%lu\n"
                "swap_encryption=%s\ncompression=xz-next-image\nkptr_restrict=%u\n"
                "ip_forward=%u\nthp_mode=%s\nhugepages_2m=%u\nhugepages_1g=%u\n"
                "apparmor_nginx=%s\nusb_new_devices=%s\nserial_ports=%s\nsata_non_root=%s\n",
            lifox_security_mode_name(policy->security_mode), policy->cpu_lock_khz,
            lifox_swap_encryption_name(policy->swap_encryption), policy->kptr_restrict,
            policy->ip_forward, lifox_thp_mode_name(policy->thp_mode), policy->hugepages_2m,
            policy->hugepages_1g, lifox_apparmor_mode_name(policy->apparmor_nginx),
            lifox_toggle_name(policy->usb_new_devices), lifox_toggle_name(policy->serial_ports),
            lifox_toggle_name(policy->sata_non_root));
    fsync(fd);
    return close(fd);
}

#ifdef LIFOX_BOOT_TEST
static size_t base64(const unsigned char *input, size_t length, char *output)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, used = 0;
    for (i = 0; i < length; i += 3) {
        unsigned int value = (unsigned int)input[i] << 16;
        size_t left = length - i;
        if (left > 1) value |= (unsigned int)input[i + 1] << 8;
        if (left > 2) value |= input[i + 2];
        output[used++] = alphabet[(value >> 18) & 63];
        output[used++] = alphabet[(value >> 12) & 63];
        output[used++] = left > 1 ? alphabet[(value >> 6) & 63] : '=';
        output[used++] = left > 2 ? alphabet[value & 63] : '=';
    }
    output[used] = '\0';
    return used;
}

static int send_all(int fd, const char *data, size_t length)
{
    size_t offset = 0;
    while (offset < length) {
        ssize_t written = write(fd, data + offset, length - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return -1;
        offset += (size_t)written;
    }
    return 0;
}

static const char *test_csrf;
static char guarded_body[8192];

static int http_request(const char *token, const char *method, const char *body,
                        char *response, size_t capacity)
{
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(8080) };
    char authorization[128] = "";
    char header[1024];
    struct timeval timeout = { .tv_sec = 5, .tv_usec = 0 };
    size_t used = 0;
    int fd, status, length;
    ssize_t count;

    if (body && test_csrf) {
        length = snprintf(guarded_body, sizeof(guarded_body), "csrf_token=%s&%s",
                          test_csrf, body);
        if (length <= 0 || (size_t)length >= sizeof(guarded_body))
            return -1;
        body = guarded_body;
    }
    dprintf(STDOUT_FILENO, "HTTP_BEGIN method=%s body=%zu\n", method,
            body ? strlen(body) : 0UL);
    if (token) {
        char identity[71], encoded[101];
        snprintf(identity, sizeof(identity), "lifox:%s", token);
        base64((unsigned char *)identity, strlen(identity), encoded);
        snprintf(authorization, sizeof(authorization), "Authorization: Basic %s\r\n", encoded);
        explicit_bzero(identity, sizeof(identity));
        explicit_bzero(encoded, sizeof(encoded));
    }
    fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    }
    if (fd < 0 || inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    length = snprintf(header, sizeof(header),
                      "%s / HTTP/1.1\r\nHost: 127.0.0.1\r\n%sConnection: close\r\n",
                      method, authorization);
    if (length <= 0 || send_all(fd, header, (size_t)length) < 0) {
        close(fd); return -1;
    }
    if (body) {
        length = snprintf(header, sizeof(header),
                          "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %zu\r\n\r\n",
                          strlen(body));
        if (length <= 0 || send_all(fd, header, (size_t)length) < 0 ||
            send_all(fd, body, strlen(body)) < 0) {
            close(fd); return -1;
        }
    } else if (send_all(fd, "\r\n", 2) < 0) {
        close(fd); return -1;
    }
    while (used + 1 < capacity) {
        count = read(fd, response + used, capacity - used - 1);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        used += (size_t)count;
    }
    close(fd);
    response[used] = '\0';
    status = sscanf(response, "HTTP/%*s %d", &status) == 1 ? status : -1;
    dprintf(STDOUT_FILENO, "HTTP_END method=%s status=%d bytes=%zu\n", method, status, used);
    return status;
}

static int persist_sentinel(void)
{
    int fd = open(SENTINEL_PATH, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    int directory;
    if (fd < 0) return -1;
    {
        size_t length = strlen(TEST_POLICY "\n");
        ssize_t written = write(fd, TEST_POLICY "\n", length);
        if (written != (ssize_t)length || fsync(fd) < 0) { close(fd); return -1; }
    }
    if (close(fd) < 0) return -1;
    directory = open("/var/lib/lifox", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directory < 0) return -1;
    if (fsync(directory) < 0) { close(directory); return -1; }
    return close(directory);
}

static void finish_boot(pid_t nginx, int second)
{
    if (nginx > 0) kill(nginx, SIGTERM);
    if (!second)
        dprintf(STDOUT_FILENO, "LIFOX_SWITCH_ROOT_FIRST_BOOT=%s\n", failures ? "FAIL" : "PASS");
    else {
        dprintf(STDOUT_FILENO, "LIFOX_SWITCH_ROOT_SECOND_BOOT=%s\n", failures ? "FAIL" : "PASS");
        dprintf(STDOUT_FILENO, "LIFOX_SWITCH_ROOT=%s\n", failures ? "FAIL" : "PASS");
    }
    sync();
    reboot(RB_POWER_OFF);
}

static int check_usb_authorization_disabled(void)
{
    DIR *directory = opendir("/sys/bus/usb/devices");
    struct dirent *entry;
    int found = 0, scan_error = 0;

    if (!directory)
        return -1;
    for (;;) {
        char path[PATH_MAX], actual[16];

        errno = 0;
        entry = readdir(directory);
        if (!entry) {
            scan_error = errno;
            break;
        }
        if (strncmp(entry->d_name, "usb", 3) != 0)
            continue;
        if (snprintf(path, sizeof(path), "/sys/bus/usb/devices/%s/authorized_default",
                     entry->d_name) >= (int)sizeof(path) ||
            read_text(path, actual, sizeof(actual)) < 0 || strcmp(actual, "0") != 0) {
            closedir(directory);
            return -1;
        }
        found = 1;
    }
    if (closedir(directory) < 0 || scan_error)
        return -1;
    return found ? 0 : -1;
}

static int check_ahci_unbound(void)
{
    DIR *directory = opendir("/sys/bus/pci/devices");
    struct dirent *entry;
    int found = 0, scan_error = 0;

    if (!directory)
        return -1;
    for (;;) {
        char path[PATH_MAX], value[32];

        errno = 0;
        entry = readdir(directory);
        if (!entry) {
            scan_error = errno;
            break;
        }
        if (!valid_bdf(entry->d_name))
            continue;
        snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/class", entry->d_name);
        if (read_text(path, value, sizeof(value)) < 0) {
            closedir(directory);
            return -1;
        }
        if (strcmp(value, "0x010601") != 0)
            continue;
        snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/driver", entry->d_name);
        if (access(path, F_OK) == 0 || errno != ENOENT) {
            closedir(directory);
            return -1;
        }
        found = 1;
    }
    if (closedir(directory) < 0 || scan_error)
        return -1;
    return found ? 0 : -1;
}

static void run_boot_test(pid_t nginx, const char *token, const char *csrf)
{
    static char response[32768];
    struct lifox_policy policy;
    char error[128], actual[64];
    unsigned long hardware_value;
    char oversized[5003];
    int status = -1, attempt, second = access(SENTINEL_PATH, F_OK) == 0;

    test_csrf = csrf;
    for (attempt = 0; attempt < 100; ++attempt) {
        status = http_request(token, "GET", NULL, response, sizeof(response));
        if (status == 200) break;
        usleep(100000);
    }
    check(status == 200 && strstr(response, "LIFOX / LOCAL CONTROL") != NULL &&
          strstr(response, csrf) != NULL && strstr(response, token) == NULL,
          "embedded nginx with independent CSRF token");
    if (!second) {
        check(http_request(NULL, "GET", NULL, response, sizeof(response)) == 401,
              "guest missing token rejected");
        test_csrf = NULL;
        check(http_request(token, "POST", TEST_POLICY, response, sizeof(response)) == 403,
              "guest missing CSRF rejected");
        test_csrf = "0000000000000000000000000000000000000000000000000000000000000000";
        check(http_request(token, "POST", TEST_POLICY, response, sizeof(response)) == 403,
              "guest wrong CSRF rejected");
        test_csrf = csrf;
        check(http_request(token, "POST", TEST_POLICY "&unknown=x", response,
                           sizeof(response)) == 422, "guest unknown field rejected");
        check(http_request(token, "POST", TEST_POLICY "&cpu_lock_khz=0", response,
                           sizeof(response)) == 422, "guest duplicate field rejected");
        memset(oversized, 'a', sizeof(oversized) - 1);
        memcpy(oversized, "x=", 2);
        oversized[sizeof(oversized) - 1] = '\0';
        check(http_request(token, "POST", oversized, response, sizeof(response)) == 413,
              "guest oversized body rejected");
        check(lifox_policy_load(POLICY_PATH, &policy, error, sizeof(error)) == 0 &&
              policy.security_mode == LIFOX_SECURITY_BASELINE && policy.cpu_lock_khz == 0 &&
              policy.swap_encryption == LIFOX_SWAP_OFF, "negative requests preserve policy");
        check(http_request(token, "POST", TEST_POLICY, response, sizeof(response)) == 200,
              "guest valid policy committed");
        check(lifox_policy_load(POLICY_PATH, &policy, error, sizeof(error)) == 0 &&
              policy.security_mode == LIFOX_SECURITY_HARDENED && policy.cpu_lock_khz == 0 &&
              policy.swap_encryption == LIFOX_SWAP_REQUIRE, "guest policy readback");
        check(persist_sentinel() == 0, "persistent first-boot marker");
        finish_boot(nginx, 0);
    } else {
        check(lifox_policy_load(POLICY_PATH, &policy, error, sizeof(error)) == 0 &&
              policy.security_mode == LIFOX_SECURITY_HARDENED && policy.cpu_lock_khz == 0 &&
              policy.swap_encryption == LIFOX_SWAP_REQUIRE && policy.kptr_restrict == 2 &&
              policy.thp_mode == LIFOX_THP_MADVISE && policy.hugepages_2m == 4 &&
              policy.apparmor_nginx == LIFOX_APPARMOR_ENFORCE &&
              policy.usb_new_devices == LIFOX_TOGGLE_DISABLED &&
              policy.sata_non_root == LIFOX_TOGGLE_DISABLED, "second boot persisted policy");
        check(read_text("/proc/sys/kernel/kptr_restrict", actual, sizeof(actual)) == 0 &&
              strcmp(actual, "2") == 0, "second boot hardened kptr applied");
        check(read_text("/proc/sys/kernel/perf_event_paranoid", actual, sizeof(actual)) == 0 &&
              strcmp(actual, "3") == 0, "second boot hardened perf applied");
        check(read_text("/sys/kernel/mm/transparent_hugepage/enabled", response,
                        sizeof(response)) == 0 && strstr(response, "[madvise]") != NULL,
              "second boot THP mode applied");
        check(read_number("/proc/sys/vm/nr_hugepages", &hardware_value) == 0 &&
              hardware_value == 4, "second boot 2MiB hugepages applied");
        check(read_text("/sys/kernel/security/apparmor/profiles", response,
                        sizeof(response)) == 0 && strstr(response, "lifox_nginx (enforce)") != NULL,
              "second boot AppArmor enforced");
        check(check_usb_authorization_disabled() == 0,
              "second boot USB root-hub authorization disabled");
        check(check_ahci_unbound() == 0, "second boot non-root AHCI unbound");
        check(apply_serial_policy(LIFOX_TOGGLE_DISABLED) < 0,
              "active serial console disable rejected");
        check(read_text("/run/lifox/policy-status", response, sizeof(response)) == 0 &&
              strstr(response, "switch_root=active") != NULL &&
              strstr(response, "security_mode=hardened") != NULL, "second boot status evidence");
        finish_boot(nginx, 1);
    }
}
#endif

int main(void)
{
    struct lifox_policy policy;
    const struct rlimit no_core = { .rlim_cur = 0, .rlim_max = 0 };
    char error[128], token[65], csrf[65];
    pid_t nginx;

    lifox_policy_defaults(&policy);
    setvbuf(stdout, NULL, _IONBF, 0);
    umask(077);
    check(setrlimit(RLIMIT_CORE, &no_core) == 0, "hard core dump limit is zero");
    dprintf(STDOUT_FILENO, "LIFOX_ROOT_INIT: real root PID 1\n");
    mkdir("/run/lifox", 0755);
    if (lifox_policy_load(POLICY_PATH, &policy, error, sizeof(error)) < 0) {
        dprintf(STDOUT_FILENO, "POLICY invalid; fail-safe baseline retained: %s\n", error);
        lifox_policy_defaults(&policy);
    }
    apply_security(&policy);
    check(apply_regular_controls(&policy) == 0, "allowlisted sysctl overrides");
    check(apply_memory_controls(&policy) == 0, "THP and hugepage controls");
    check(apply_apparmor(policy.apparmor_nginx) == 0, "nginx AppArmor profile mode");
    check(apply_usb_policy(policy.usb_new_devices) == 0, "USB new-device authorization");
    check(apply_serial_policy(policy.serial_ports) == 0, "serial policy console guard");
    check(apply_sata_policy(policy.sata_non_root) == 0, "non-root SATA policy");
    check(apply_cpu_lock(policy.cpu_lock_khz) == 0, "CPU policy applied or explicitly unlocked");
    check(apply_swap(policy.swap_encryption) == 0, "swap policy fail-closed");
    check(write_status(&policy) == 0, "runtime policy status");
    if (failures) {
        dprintf(STDOUT_FILENO, "LIFOX_ROOT_INIT_FATAL: policy application failed (%d)\n",
                failures);
        sync();
        reboot(RB_POWER_OFF);
        return 1;
    }
    chmod("/etc/lifox", 0700);
    chown("/etc/lifox", 65534, 65534);
    chown(POLICY_PATH, 65534, 65534);
    chmod(POLICY_PATH, 0600);
    check(bring_loopback_up() == 0, "loopback interface up");
    if (failures || random_token(token) < 0 || random_token(csrf) < 0 ||
        write_nginx_config(token, csrf) < 0) {
        dprintf(STDOUT_FILENO, "LIFOX_ROOT_INIT_FATAL: token/config generation\n");
        reboot(RB_POWER_OFF);
        return 1;
    }
    dprintf(STDOUT_FILENO, "LIFOX_BASIC_USER=lifox\nLIFOX_BOOT_TOKEN=%s\n", token);
    nginx = start_nginx();
    check(nginx > 0, "nginx policy service started");
#ifdef LIFOX_BOOT_TEST
    run_boot_test(nginx, token, csrf);
    explicit_bzero(token, sizeof(token));
    explicit_bzero(csrf, sizeof(csrf));
    finish_boot(nginx, access(SENTINEL_PATH, F_OK) == 0);
#else
    explicit_bzero(token, sizeof(token));
    explicit_bzero(csrf, sizeof(csrf));
    dprintf(STDOUT_FILENO, "LIFOX_SWITCH_ROOT_READY security_mode=%s\n",
            lifox_security_mode_name(policy.security_mode));
    for (;;) {
        pid_t child = wait(NULL);
        if (child == nginx) {
            dprintf(STDOUT_FILENO, "LIFOX_ROOT_INIT: nginx exited; restarting after 1s\n");
            sleep(1);
            nginx = start_nginx();
        } else if (child < 0 && errno == ECHILD) {
            sleep(1);
            nginx = start_nginx();
        }
    }
#endif
}
