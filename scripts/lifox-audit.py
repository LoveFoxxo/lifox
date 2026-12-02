#!/usr/bin/env python3
"""Fail closed when Lifox's source/configuration contract drifts."""
import argparse
import json
from pathlib import Path

REQUIRED = {
    "LIFOX_MATH", "LIFOX_SECURITY", "LIFOX_MEMORY_POLICY",
    "LIFOX_ENCRYPTED_SWAP", "CRYPTO_XTS", "CRYPTO_AES",
    "CRYPTO_USER_API_HASH", "CRYPTO_SHA256", "CRYPTO_SHA512",
    "EXT4_FS", "XFS_FS", "VFAT_FS", "BLK_DEV_INITRD",
}
FORBIDDEN = {
    "HIBERNATION", "BTRFS_FS", "F2FS_FS", "REISERFS_FS", "JFS_FS",
    "NILFS2_FS", "OCFS2_FS", "GFS2_FS", "NFS_FS", "NFSD", "CIFS",
    "CEPH_FS", "ISO9660_FS", "UDF_FS", "FUSE_FS", "INFINIBAND",
    "FIREWIRE", "PROVIDE_OHCI1394_DMA_INIT", "PPS", "PTP_1588_CLOCK",
    "MEDIA_SUPPORT", "NFC", "BT_6LOWPAN", "IEEE802154",
}
REMOVED_PATHS = [
    "drivers/infiniband", "drivers/firewire", "drivers/media",
    "drivers/isdn", "drivers/atm", "drivers/nfc", "drivers/fpga",
    "fs/btrfs", "fs/f2fs", "fs/reiserfs", "fs/jfs", "fs/nfs",
    "fs/cifs", "fs/isofs", "fs/udf", "fs/ntfs3", "fs/exfat",
]

def enabled(config, symbol):
    return config.get(symbol) in {"y", "m"}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    config = {}
    for line in args.config.read_text().splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            key, value = line[7:].split("=", 1)
            config[key] = value
        elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
            config[line[9:-11]] = "n"
    errors = [f"required CONFIG_{key} is disabled" for key in sorted(REQUIRED)
              if not enabled(config, key)]
    errors += [f"forbidden CONFIG_{key} is enabled" for key in sorted(FORBIDDEN)
               if enabled(config, key)]
    errors += [f"removed source path remains: {path}" for path in REMOVED_PATHS
               if (args.source / path).exists()]
    manifest = json.loads((args.source / "crypto/lifox-services.json").read_text())
    services = manifest["services"]
    integrated = [s for s in services if s["owner"].startswith("lifox-lib-")]
    ratio = 100 * len(integrated) / len(services)
    if ratio != 60:
        errors.append(f"Lifox service integration is {ratio}%, expected exactly 60%")
    if errors:
        raise SystemExit("LIFOX_AUDIT=FAIL\n" + "\n".join(errors))
    print(f"LIFOX_AUDIT=PASS; retained_disk_fs=ext4,xfs,vfat; service_integration={ratio:.0f}%")

if __name__ == "__main__":
    main()
