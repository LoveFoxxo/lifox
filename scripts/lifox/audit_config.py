#!/usr/bin/env python3
"""Fail closed on Lifox Kconfig and source-tree policy regressions."""
import argparse
from pathlib import Path
import re
import sys

OFF_BY_REMOVAL = {
    "EXT2_FS", "EXT3_FS", "IPV6", "X25", "DECNET", "IPX", "ATALK",
    "DCCP", "RDS", "TIPC", "KEXEC", "KEXEC_FILE", "USERFAULTFD",
    "KERNEL_GZIP", "KERNEL_BZIP2", "KERNEL_LZMA",
    "KERNEL_LZO", "KERNEL_LZ4", "KERNEL_ZSTD",
}
REMOVED_DIRS = ("fs/ext2", "net/ipv6", "net/x25", "net/rds", "net/tipc")
LINE = re.compile(r"^([A-Za-z0-9_]+)=(.*)$")
DISABLED = re.compile(r"^# ([A-Za-z0-9_]+) is not set$")


def load_config(path):
    values = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        match = LINE.match(raw) or DISABLED.match(raw)
        if match:
            key = match.group(1)
            key = key.removeprefix("CONFIG_")
            values[key] = None if raw.startswith("#") else match.group(2)
    return values


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--allow-unsigned", action="store_true")
    parser.add_argument("--allow-debug-fs", action="store_true")
    parser.add_argument("--allow-proc-kcore", action="store_true")
    args = parser.parse_args()
    cfg = load_config(args.config)
    errors = []
    for symbol in sorted(OFF_BY_REMOVAL):
        if cfg.get(symbol) is not None:
            errors.append(f"{symbol} must be disabled, got {cfg[symbol]}")
    required_on = (
        "KERNEL_XZ", "MODULE_SIG", "MODULE_SIG_ALL", "MODULE_SIG_SHA512",
        "RANDOMIZE_BASE", "STACKPROTECTOR_STRONG", "STRICT_KERNEL_RWX",
        "STRICT_MODULE_RWX", "SLAB_FREELIST_RANDOM", "SLAB_FREELIST_HARDENED",
        "INIT_ON_ALLOC_DEFAULT_ON", "INIT_ON_FREE_DEFAULT_ON",
        "SECURITY_DMESG_RESTRICT", "FORTIFY_SOURCE", "HARDENED_USERCOPY",
        "VMAP_STACK",
    )
    for symbol in required_on:
        if cfg.get(symbol) != "y":
            errors.append(f"{symbol}=y is required")
    if not args.allow_unsigned and cfg.get("MODULE_SIG_FORCE") != "y":
        errors.append("MODULE_SIG_FORCE=y is required by the hardened policy")
    if not args.allow_debug_fs and cfg.get("DEBUG_FS") is not None:
        errors.append("DEBUG_FS must be disabled by the hardened policy")
    if not args.allow_proc_kcore and cfg.get("PROC_KCORE") is not None:
        errors.append("PROC_KCORE must be disabled by the hardened policy")
    for relative in REMOVED_DIRS:
        if (args.source / relative).exists():
            errors.append(f"removed source directory still exists: {relative}")
    if errors:
        for error in errors:
            print(f"LIFOX_CONFIG_AUDIT: FAIL: {error}", file=sys.stderr)
        return 1
    print(f"LIFOX_CONFIG_AUDIT: PASS ({args.config})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
