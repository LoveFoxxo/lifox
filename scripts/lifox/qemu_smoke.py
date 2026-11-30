#!/usr/bin/env python3
"""Build a tiny static init and run a networkless Lifox QEMU smoke test."""
import argparse
from pathlib import Path
import subprocess
import sys

INIT_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(int condition, const char *name)
{
    dprintf(STDOUT_FILENO, "CHECK %-28s %s\n", name,
            condition ? "PASS" : "FAIL");
    if (!condition)
        failures++;
}

#ifdef LIFOX_COMPONENT_TEST
static void check_program(const char *path, const char *argument)
{
    pid_t pid = fork();
    int status;

    if (pid == 0) {
        execl(path, path, argument, (char *)NULL);
        _exit(127);
    }
    check(pid > 0 && waitpid(pid, &status, 0) == pid &&
          WIFEXITED(status) && WEXITSTATUS(status) == 0, path);
}
#endif

#ifdef LIFOX_RING0_TEST
static int load_module(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    int result;

    if (fd < 0)
        return -1;
    result = syscall(SYS_finit_module, fd, "", 0);
    close(fd);
    return result;
}

static int wolfcrypt_sha256_registered(void)
{
    char registry[262144];
    char *driver, *end, *selftest;
    ssize_t length;
    int fd = open("/proc/crypto", O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return 0;
    length = read(fd, registry, sizeof(registry) - 1);
    close(fd);
    if (length <= 0)
        return 0;
    registry[length] = '\0';
    driver = strstr(registry, "driver       : sha256-wolfcrypt\n");
    if (!driver)
        return 0;
    end = strstr(driver, "\n\n");
    selftest = strstr(driver, "selftest     : passed\n");
    return selftest && (!end || selftest < end);
}
#endif

static int filesystem_listed(const char *list, const char *name)
{
    char needle[64];
    snprintf(needle, sizeof(needle), "\t%s\n", name);
    return strstr(list, needle) != NULL;
}

int main(void)
{
    char filesystems[16384];
    ssize_t length;
    int fd, socket_fd, result;

    setvbuf(stdout, NULL, _IONBF, 0);
    dprintf(STDOUT_FILENO, "LIFOX_QEMU_SMOKE_BEGIN\n");
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    check(mount("proc", "/proc", "proc", 0, NULL) == 0, "procfs mount");
    check(mount("sysfs", "/sys", "sysfs", 0, NULL) == 0, "sysfs mount");

    fd = open("/proc/filesystems", O_RDONLY);
    check(fd >= 0, "filesystem registry readable");
    if (fd >= 0) {
        length = read(fd, filesystems, sizeof(filesystems) - 1);
        check(length > 0, "filesystem registry nonempty");
        if (length > 0) {
            filesystems[length] = '\0';
            check(filesystem_listed(filesystems, "ext4"), "ext4 registered");
            check(!filesystem_listed(filesystems, "ext2"), "ext2 absent");
            check(!filesystem_listed(filesystems, "ext3"), "ext3 absent");
        }
        close(fd);
    }

    socket_fd = socket(AF_INET, SOCK_STREAM, 0);
    check(socket_fd >= 0, "IPv4 socket available");
    if (socket_fd >= 0)
        close(socket_fd);
    errno = 0;
    socket_fd = socket(AF_INET6, SOCK_STREAM, 0);
    check(socket_fd < 0 && errno == EAFNOSUPPORT, "IPv6 fails closed");
    if (socket_fd >= 0)
        close(socket_fd);

    errno = 0;
    check(access("/proc/kcore", F_OK) < 0 && errno == ENOENT,
          "/proc/kcore absent");
    mkdir("/sys/kernel/debug", 0755);
    errno = 0;
    result = mount("debugfs", "/sys/kernel/debug", "debugfs", 0, NULL);
    check(result < 0, "debugfs mount rejected");

#ifdef LIFOX_COMPONENT_TEST
    check_program("/lifox/bin/xz", "--version");
    check_program("/lifox/bin/mkcert", "-help");
    check_program("/lifox/bin/nginx", "-v");
#endif

#ifdef LIFOX_RING0_TEST
    errno = 0;
    result = load_module("/lifox/modules/libwolfssl.ko");
    check(result == 0, "signed wolfSSL ring0 load");
    if (result < 0)
        dprintf(STDOUT_FILENO, "wolfSSL finit_module errno=%d (%s)\n",
                errno, strerror(errno));
    check(access("/sys/module/libwolfssl", F_OK) == 0,
          "wolfSSL ring0 module live");
    check(wolfcrypt_sha256_registered(), "wolfCrypt SHA-256 KAPI selftest");

    errno = 0;
    result = load_module("/lifox/modules/lifox_wolfssl_selftest.ko");
    check(result == 0, "ring0 SHA HMAC HKDF vectors");
    if (result < 0)
        dprintf(STDOUT_FILENO, "selftest finit_module errno=%d (%s)\n",
                errno, strerror(errno));
    check(access("/sys/module/lifox_wolfssl_selftest", F_OK) == 0,
          "ring0 selftest module live");

    errno = 0;
    result = load_module("/lifox/modules/lifox_math_selftest.ko");
    check(result == 0, "built-in ring0 math vectors");
    if (result < 0)
        dprintf(STDOUT_FILENO, "math selftest finit_module errno=%d (%s)\n",
                errno, strerror(errno));
    check(access("/sys/module/lifox_math_selftest", F_OK) == 0,
          "ring0 math selftest live");
#endif

    dprintf(STDOUT_FILENO, "LIFOX_QEMU_SMOKE=%s\n",
            failures ? "FAIL" : "PASS");
    sync();
    reboot(RB_POWER_OFF);
    return failures ? 1 : 0;
}
"""


def align4(blob):
    blob.extend(b"\0" * ((-len(blob)) & 3))


def cpio_entry(blob, name, data=b"", mode=0):
    encoded = name.encode() + b"\0"
    fields = (1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0,
              len(encoded), 0)
    blob.extend(b"070701")
    blob.extend(b"".join(f"{value:08x}".encode("ascii") for value in fields))
    blob.extend(encoded)
    align4(blob)
    blob.extend(data)
    align4(blob)


def make_initramfs(path, init_binary, ring0_modules=()):
    blob = bytearray()
    cpio_entry(blob, "init", init_binary.read_bytes(), 0o100755)
    if ring0_modules:
        cpio_entry(blob, "lifox", mode=0o040755)
        cpio_entry(blob, "lifox/modules", mode=0o040755)
        for module in ring0_modules:
            cpio_entry(blob, f"lifox/modules/{module.name}", module.read_bytes(),
                       0o100644)
    cpio_entry(blob, "TRAILER!!!")
    path.write_bytes(blob)


def tail(path, lines=100):
    content = path.read_text(errors="replace") if path.exists() else ""
    return "\n".join(content.splitlines()[-lines:])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--components", action="store_true")
    parser.add_argument("--ring0-lib", type=Path)
    parser.add_argument("--ring0-selftest", type=Path)
    parser.add_argument("--ring0-math-selftest", type=Path)
    parser.add_argument("--builtin-initramfs", action="store_true")
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args()
    if not args.kernel.is_file():
        parser.error(f"kernel image not found: {args.kernel}")
    if bool(args.ring0_lib) != bool(args.ring0_selftest):
        parser.error("--ring0-lib and --ring0-selftest must be supplied together")
    if args.ring0_math_selftest and not args.ring0_lib:
        parser.error("--ring0-math-selftest requires the ring0 wolfSSL test pair")
    ring0_modules = ()
    if args.ring0_lib:
        ring0_modules = (args.ring0_lib, args.ring0_selftest)
        if args.ring0_math_selftest:
            ring0_modules += (args.ring0_math_selftest,)
        for module in ring0_modules:
            if not module.is_file():
                parser.error(f"ring0 module not found: {module}")
    args.work_dir.mkdir(parents=True, exist_ok=True)
    source = args.work_dir / "init.c"
    init = args.work_dir / "init"
    initramfs = args.work_dir / "initramfs.cpio"
    log = args.work_dir / "qemu.log"
    source.write_text(INIT_C)
    compile_command = [args.cc, "-static", "-O2", "-Wall", "-Wextra", "-Werror"]
    if args.components:
        compile_command.append("-DLIFOX_COMPONENT_TEST")
    if ring0_modules:
        compile_command.append("-DLIFOX_RING0_TEST")
    compile_command.extend(["-o", str(init), str(source)])
    subprocess.run(compile_command, check=True)
    make_initramfs(initramfs, init, ring0_modules)
    if args.prepare_only:
        print(f"LIFOX_QEMU_PREPARED: {init} {initramfs}")
        return 0
    command = [args.qemu, "-machine", "accel=tcg", "-m", "512M", "-smp", "2",
               "-kernel", str(args.kernel)]
    if not args.builtin_initramfs:
        command.extend(["-initrd", str(initramfs)])
    command.extend([
               "-append", "console=ttyS0 rdinit=/init panic=-1 loglevel=4",
               "-display", "none", "-serial", "stdio", "-monitor", "none",
               "-nic", "none", "-no-reboot"])
    try:
        with log.open("w") as output:
            result = subprocess.run(command, stdout=output,
                                    stderr=subprocess.STDOUT, timeout=args.timeout)
    except subprocess.TimeoutExpired:
        print(tail(log), file=sys.stderr)
        print("LIFOX_QEMU_SMOKE: FAIL (timeout)", file=sys.stderr)
        return 124
    output = log.read_text(errors="replace")
    print(tail(log))
    if result.returncode or "LIFOX_QEMU_SMOKE=PASS\n" not in output:
        print(f"LIFOX_QEMU_SMOKE: FAIL (qemu exit={result.returncode})", file=sys.stderr)
        return 1
    print("LIFOX_QEMU_SMOKE: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
