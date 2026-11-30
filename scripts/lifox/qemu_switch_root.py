#!/usr/bin/env python3
"""Two-boot, networkless QEMU verification of real ext4 switch_root and policy persistence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from bundle_userspace import add_dynamic, copy_file, write_tree

DEFAULT_POLICY = "version=2&security_mode=baseline&cpu_lock_khz=0&swap_encryption=off&compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=never&hugepages_2m=0&hugepages_1g=0&apparmor_nginx=disabled&usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled\n"


def run(command, cwd=None):
    print("+", " ".join(map(str, command)), flush=True)
    subprocess.run([str(item) for item in command], cwd=cwd, check=True)


def compile_init(cc, source, output, policy_source, test=False):
    command = [cc, "-std=c11", "-static", "-O2", "-Wall", "-Wextra", "-Werror",
               "-I", policy_source.parent, "-o", output, source]
    if test:
        command.insert(1, "-DLIFOX_BOOT_TEST")
    if source.name == "root_init.c":
        command.append(policy_source)
    run(command)


def boot(command, log, timeout):
    try:
        with log.open("w") as output:
            result = subprocess.run(command, stdout=output, stderr=subprocess.STDOUT,
                                    timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, log.read_text(errors="replace")
    return result.returncode, log.read_text(errors="replace")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--busybox", type=Path, default=Path("/usr/bin/busybox"))
    parser.add_argument("--apparmor-parser", type=Path, default=Path("/usr/sbin/apparmor_parser"))
    parser.add_argument("--mkfs", default="mkfs.ext4")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    if args.work_dir.exists():
        shutil.rmtree(args.work_dir)
    args.work_dir.mkdir(parents=True)
    boot_source = source / "components/boot"
    policy_source = source / "components/policy/lifox_policy.c"
    initramfs_init = args.work_dir / "initramfs-init"
    root_init = args.work_dir / "root-init-test"
    production_init = args.work_dir / "root-init-production"
    compile_init(args.cc, boot_source / "initramfs_init.c", initramfs_init, policy_source)
    compile_init(args.cc, boot_source / "root_init.c", root_init, policy_source, test=True)
    compile_init(args.cc, boot_source / "root_init.c", production_init, policy_source)
    production_bytes = production_init.read_bytes()
    if b"LIFOX_SWITCH_ROOT=PASS" in production_bytes or b"switch-root-test-requested" in production_bytes:
        raise RuntimeError("test-only poweroff markers leaked into production init")

    initramfs_root = args.work_dir / "initramfs-root"
    initramfs_root.mkdir()
    copy_file(initramfs_root, initramfs_init, "init", 0o755)
    add_dynamic(initramfs_root, args.busybox.resolve(strict=True), "bin/busybox")
    initramfs = args.work_dir / "initramfs.cpio"
    write_tree(initramfs_root, initramfs)

    rootfs = args.work_dir / "rootfs"
    for directory in ("sbin", "lifox/bin", "etc/lifox", "etc/apparmor", "var/lib/lifox",
                      "dev", "proc", "sys", "run"):
        (rootfs / directory).mkdir(parents=True, exist_ok=True)
    copy_file(rootfs, root_init, "sbin/init", 0o755)
    add_dynamic(rootfs, args.nginx.resolve(strict=True), "lifox/bin/nginx")
    add_dynamic(rootfs, args.apparmor_parser.resolve(strict=True), "lifox/bin/apparmor_parser")
    copy_file(rootfs, boot_source / "lifox.nginx.apparmor", "etc/apparmor/lifox.nginx", 0o600)
    (rootfs / "etc/passwd").write_text(
        "root:x:0:0:root:/root:/nonexistent\nnobody:x:65534:65534:nobody:/nonexistent:/nonexistent\n")
    (rootfs / "etc/group").write_text("root:x:0:\nnogroup:x:65534:\n")
    (rootfs / "etc/nsswitch.conf").write_text("passwd: files\ngroup: files\n")
    (rootfs / "etc/shadow").write_text(
        "root:*:1:1:90:7:::\nnobody:*:1:1:90:7:::\n")
    (rootfs / "etc/shadow").chmod(0o640)
    (rootfs / "etc/login.defs").write_text(
        "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_MIN_LEN 8\nPASS_WARN_AGE 7\nUMASK 077\n")
    (rootfs / "etc/login.defs").chmod(0o644)
    policy = rootfs / "etc/lifox/policy.conf"
    policy.write_text(DEFAULT_POLICY)
    policy.chmod(0o600)
    (rootfs / "etc/lifox").chmod(0o700)
    os.chown(rootfs / "etc/lifox", 65534, 65534)
    os.chown(policy, 65534, 65534)
    image = args.work_dir / "root-ext4.img"
    run([args.mkfs, "-F", "-q", "-d", rootfs, image, "32M"])
    if args.prepare_only:
        print(f"LIFOX_SWITCH_ROOT_PREPARED: {initramfs} {image}")
        return 0

    common = [args.qemu, "-machine", "accel=tcg", "-m", "512M", "-smp", "2",
              "-kernel", str(args.kernel), "-initrd", str(initramfs),
              "-drive", f"file={image},format=raw,if=virtio",
              "-device", "qemu-xhci,id=xhci", "-device", "ich9-ahci,id=ahci",
              "-append", "console=ttyS0 rdinit=/init panic=-1 loglevel=4",
              "-display", "none", "-serial", "stdio", "-monitor", "none",
              "-nic", "none", "-no-reboot"]
    logs = []
    for number in (1, 2):
        log = args.work_dir / f"boot-{number}.log"
        returncode, output = boot(common, log, args.timeout)
        logs.append(output)
        print("\n".join(output.splitlines()[-80:]))
        if returncode != 0 or re.search(r"^CHECK .* FAIL$", output, re.MULTILINE) or \
                "LIFOX_SWITCH_ROOT_FATAL" in output or "LIFOX_ROOT_INIT_FATAL" in output:
            print(f"LIFOX_SWITCH_ROOT: FAIL (boot {number}, exit={returncode})", file=sys.stderr)
            return 1
        required = "LIFOX_SWITCH_ROOT_FIRST_BOOT=PASS" if number == 1 else \
                   "LIFOX_SWITCH_ROOT_SECOND_BOOT=PASS\nLIFOX_SWITCH_ROOT=PASS"
        if required not in output:
            print(f"LIFOX_SWITCH_ROOT: FAIL (boot {number} evidence missing)", file=sys.stderr)
            return 1
    sysctl_paths = [
        "/proc/sys/kernel/kptr_restrict", "/proc/sys/kernel/dmesg_restrict",
        "/proc/sys/kernel/perf_event_paranoid", "/proc/sys/fs/suid_dumpable",
        "/proc/sys/fs/protected_hardlinks", "/proc/sys/fs/protected_symlinks",
        "/proc/sys/fs/protected_fifos", "/proc/sys/fs/protected_regular",
        "/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv4/conf/all/rp_filter",
        "/proc/sys/net/ipv4/conf/default/rp_filter",
        "/proc/sys/net/ipv4/conf/all/accept_redirects",
        "/proc/sys/net/ipv4/conf/default/accept_redirects",
        "/proc/sys/net/ipv4/conf/all/accept_source_route",
        "/proc/sys/net/ipv4/conf/default/accept_source_route",
        "/proc/sys/net/ipv4/conf/all/log_martians",
        "/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts",
        "/proc/sys/net/ipv4/icmp_ignore_bogus_error_responses",
        "/proc/sys/net/ipv4/tcp_syncookies",
        "/proc/sys/kernel/unprivileged_bpf_disabled", "/proc/sys/user/max_user_namespaces",
    ]
    optional_sysctls = {
        "/proc/sys/fs/protected_fifos", "/proc/sys/fs/protected_regular",
        "/proc/sys/kernel/unprivileged_bpf_disabled", "/proc/sys/user/max_user_namespaces",
    }
    verified_sysctls = []
    optional_absent_sysctls = []
    for name in sysctl_paths:
        if any(line.startswith("CHECK " + name) and line.endswith(" PASS")
               for line in logs[-1].splitlines()):
            verified_sysctls.append(name)
        elif name in optional_sysctls and \
                f"POLICY optional sysctl absent: {name}" in logs[-1]:
            optional_absent_sysctls.append(name)
        else:
            print(f"LIFOX_SWITCH_ROOT: FAIL (missing second-boot evidence: {name})",
                  file=sys.stderr, flush=True)
            return 1
    required_second = [
        "hard core dump limit is zero", "second boot hardened kptr applied",
        "second boot hardened perf applied", "second boot THP mode applied",
        "second boot 2MiB hugepages applied", "second boot AppArmor enforced",
        "second boot USB root-hub authorization disabled", "second boot non-root AHCI unbound",
        "active serial console disable rejected", "second boot status evidence",
    ]
    for name in required_second:
        if not any(line.startswith("CHECK " + name) and line.endswith(" PASS")
                   for line in logs[-1].splitlines()):
            print(f"LIFOX_SWITCH_ROOT: FAIL (missing second-boot evidence: {name})",
                  file=sys.stderr, flush=True)
            return 1
    report = {
        "schema": 1,
        "complete": True,
        "switch_root": "BusyBox switch_root from initramfs PID 1 to ext4 /sbin/init",
        "boots": 2,
        "network_interfaces": 0,
        "host_drives": 0,
        "persistent_policy": "schema v2 hardened controls; see boot logs for all fourteen fields",
        "second_boot_sysctls": ["kernel.kptr_restrict=2", "kernel.perf_event_paranoid=3"],
        "negative_requests": ["missing token", "missing CSRF", "wrong CSRF", "unknown field",
                              "duplicate field", "oversize body"],
        "device_topology": ["qemu-xhci root hub", "non-root ich9-ahci", "active ttyS0 console",
                            "virtio root disk"],
        "device_transitions": ["USB authorized_default 1 -> 0", "AHCI bound -> unbound",
                               "serial disable rejected while console active"],
        "guest_baseline": {
            "scope": "isolated minimal guest; technical checks only, not formal certification",
            "verified_sysctls": verified_sysctls,
            "optional_absent_sysctls": optional_absent_sysctls,
            "hard_core_limit_zero": True,
            "host_audit_failures_applied_to_guest": False,
        },
        "runtime_controls": ["kptr_restrict", "IPv4 forwarding", "THP", "2MiB/1GiB hugepages",
                             "nginx AppArmor enforce/complain/disabled", "USB authorization",
                             "serial console guard", "non-root AHCI"],
        "apparmor_transition": "disabled first boot -> enforce second boot",
        "hugepage_transition": "THP never + 0 x 2MiB -> THP madvise + 4 x 2MiB",
        "production_init_contains_test_markers": False,
        "kernel_sha256": hashlib.sha256(args.kernel.read_bytes()).hexdigest(),
        "root_image_sha256_after_two_boots": hashlib.sha256(image.read_bytes()).hexdigest(),
        "logs": [str(args.work_dir / "boot-1.log"), str(args.work_dir / "boot-2.log")],
    }
    (args.work_dir / "switch-root-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("LIFOX_SWITCH_ROOT: PASS (two boots, real ext4 root, persistent policy)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
