#!/usr/bin/env python3
"""Create a reproducible newc initramfs with explicit ELF runtime dependencies."""
import argparse
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess

DEP_ASSIGNED = re.compile(r"^\s*\S+\s+=>\s+(/\S+)\s+\(")
DEP_DIRECT = re.compile(r"^\s*(/\S+)\s+\(")


def safe_name(value):
    value = str(value)
    path = PurePosixPath(value.lstrip("/"))
    if ".." in path.parts or not path.parts:
        raise ValueError(f"unsafe initramfs path: {value}")
    return str(path)


def copy_file(root, source, destination, mode=None):
    source = Path(source).resolve(strict=True)
    if not source.is_file():
        raise ValueError(f"not a regular file: {source}")
    destination = root / safe_name(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode if mode is not None else stat.S_IMODE(source.stat().st_mode) & 0o777)


def add_dynamic(root, source, destination):
    copy_file(root, source, destination, 0o755)
    output = subprocess.check_output(["ldd", str(source)], text=True)
    dependencies = set()
    for line in output.splitlines():
        match = DEP_ASSIGNED.match(line) or DEP_DIRECT.match(line)
        if match:
            dependencies.add(match.group(1))
    if not dependencies:
        raise ValueError(f"no ELF runtime dependencies found for {source}")
    for dependency in sorted(dependencies):
        source_path = Path(dependency)
        copy_file(root, source_path, source_path.relative_to("/"), 0o755)


class NewcWriter:
    def __init__(self):
        self.data = bytearray()
        self.inode = 0

    def align(self):
        self.data.extend(b"\0" * ((-len(self.data)) & 3))

    def add(self, name, data=b"", mode=0o100644, nlink=1, rdev=(0, 0)):
        encoded = name.encode() + b"\0"
        self.inode += 1
        fields = (self.inode, mode, 0, 0, nlink, 0, len(data), 0, 0,
                  rdev[0], rdev[1], len(encoded), 0)
        self.data.extend(b"070701")
        self.data.extend(b"".join(f"{value:08x}".encode("ascii") for value in fields))
        self.data.extend(encoded)
        self.align()
        self.data.extend(data)
        self.align()

    def finish(self):
        self.add("TRAILER!!!", mode=0, nlink=1)


def write_tree(root, output):
    writer = NewcWriter()
    paths = sorted(root.rglob("*"), key=lambda p: (len(p.relative_to(root).parts),
                                                   p.relative_to(root).as_posix()))
    count = 0
    for path in paths:
        name = path.relative_to(root).as_posix()
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            writer.add(name, mode=0o040755, nlink=2)
        elif stat.S_ISREG(info.st_mode):
            writer.add(name, path.read_bytes(), 0o100000 | stat.S_IMODE(info.st_mode))
        elif stat.S_ISLNK(info.st_mode):
            writer.add(name, os.readlink(path).encode(), 0o120777)
        else:
            raise ValueError(f"unsupported file type in initramfs: {path}")
        count += 1
    writer.add("dev/console", mode=0o020600, rdev=(5, 1))
    writer.add("dev/null", mode=0o020666, rdev=(1, 3))
    count += 2
    writer.finish()
    output.write_bytes(writer.data)
    return count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--init", type=Path, required=True)
    parser.add_argument("--program", nargs=2, action="append", default=[],
                        metavar=("DEST", "SOURCE"))
    parser.add_argument("--dynamic", nargs=2, action="append", default=[],
                        metavar=("DEST", "SOURCE"))
    args = parser.parse_args()
    args.root.mkdir(parents=True, exist_ok=True)
    copy_file(args.root, args.init, "init", 0o755)
    for destination, source in args.program:
        copy_file(args.root, source, destination, 0o755)
    for destination, source in args.dynamic:
        add_dynamic(args.root, source, destination)
    count = write_tree(args.root, args.output)
    print(f"LIFOX_INITRAMFS: {count} entries, {args.output.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
