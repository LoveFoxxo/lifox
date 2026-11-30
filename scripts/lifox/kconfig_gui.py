#!/usr/bin/env python3
"""Bidirectional, type-safe Kconfig cache bridge for cmake-gui."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

PREFIX = "LIFOX_KCONFIG_"
MANAGED_PREFIXES = ("KERNEL_", "INITRAMFS_", "MODULE_SIG")
MANAGED = {
    "EXT2_FS", "EXT3_FS", "IPV6", "X25", "DECNET", "IPX", "ATALK",
    "DCCP", "RDS", "TIPC", "WERROR", "DEBUG_FS", "PROC_KCORE",
    "KEXEC", "KEXEC_FILE", "USERFAULTFD",
}
CACHE_LINE = re.compile(r"^(?:LIFOX_KCONFIG_)?([A-Za-z0-9_]+):[A-Z]+=(.*)$")


def cmake_unescape(value):
    return value.replace(r"\;", ";").replace(r"\\", "\\")


def run_config(source, symbol, kind, value):
    tool = Path(source) / "scripts/config"
    config = Path(os.environ["LIFOX_CONFIG"])
    if kind in ("bool", "tristate"):
        action = {"y": "-e", "m": "-m", "n": "-d"}[value]
        command = [str(tool), "--file", str(config), action, symbol]
    elif kind == "string":
        command = [str(tool), "--file", str(config), "--set-str", symbol, value]
    else:
        command = [str(tool), "--file", str(config), "--set-val", symbol, value]
    subprocess.run(command, cwd=source, check=True)


def normalize_bool(value):
    upper = value.upper()
    if upper in ("ON", "TRUE", "YES", "Y", "1"):
        return "y"
    if upper in ("OFF", "FALSE", "NO", "N", "0"):
        return "n"
    raise ValueError(f"invalid boolean cache value: {value}")


def apply_changes(args):
    if not args.snapshot.exists():
        print("LIFOX_KCONFIG_GUI: first configure, no cached edits")
        return 0
    snapshot = json.loads(args.snapshot.read_text())
    if snapshot.get("arch") != args.arch:
        print("LIFOX_KCONFIG_GUI: architecture changed; old cache edits ignored")
        return 0
    cached = {}
    for line in args.cmake_cache.read_text(errors="replace").splitlines():
        match = CACHE_LINE.match(line)
        if match:
            cached[match.group(1)] = cmake_unescape(match.group(2))
    changes = []
    pending = []
    os.environ["LIFOX_CONFIG"] = str(args.config)
    for symbol, old in snapshot["symbols"].items():
        if symbol not in cached:
            continue
        kind = old["type"]
        value = cached[symbol]
        if kind == "bool":
            value = normalize_bool(value)
        elif kind == "tristate":
            if value not in ("n", "m", "y"):
                raise ValueError(f"{symbol}: expected n, m or y, got {value}")
        elif kind in ("int", "hex"):
            pattern = r"-?[0-9]+" if kind == "int" else r"(?:0[xX])?[0-9a-fA-F]+"
            if not re.fullmatch(pattern, value):
                raise ValueError(f"{symbol}: invalid {kind} value {value}")
        if value != old["value"]:
            pending.append((symbol, kind, value))
            changes.append(f"{symbol}: {old['value']} -> {value}")
    original = args.config.read_bytes()
    try:
        for symbol, kind, value in pending:
            run_config(args.source, symbol, kind, value)
    except subprocess.CalledProcessError:
        args.config.write_bytes(original)
        raise
    print(f"LIFOX_KCONFIG_GUI: applied {len(changes)} cached edit(s)")
    for change in changes[:20]:
        print("  " + change)
    return 0


def import_kconfiglib(path):
    sys.path.insert(0, str(Path(path).resolve().parent))
    import kconfiglib
    return kconfiglib


def load_kconfig(args):
    kconfiglib = import_kconfiglib(args.kconfiglib)
    source = args.source.resolve()
    os.chdir(source)
    srcarch = {"x86_64": "x86", "i386": "x86"}.get(args.arch, args.arch)
    version = []
    for line in (source / "Makefile").read_text().splitlines()[:12]:
        match = re.match(r"(VERSION|PATCHLEVEL|SUBLEVEL|EXTRAVERSION)\s*=\s*(.*)", line)
        if match:
            version.append(match.group(2))
    kernelversion = ".".join(version[:3]) + (version[3] if len(version) > 3 else "")
    os.environ.update(srctree=str(source), ARCH=args.arch, SRCARCH=srcarch,
                      KERNELVERSION=kernelversion)
    os.environ.setdefault("CC", "cc")
    os.environ.setdefault("HOSTCC", "cc")
    os.environ.setdefault("LD", "ld")

    def parse():
        result = kconfiglib.Kconfig("Kconfig", warn_to_stderr=False)
        result.load_config(str(args.config))
        return result

    try:
        return parse(), kconfiglib
    except kconfiglib.KconfigError:
        # Kconfiglib 14.1 predates two upstream syntax forms. This reader only
        # adapts analysis input; scripts/kconfig remains the source of truth.
        original_open = kconfiglib.Kconfig._open

        class Reader:
            def __init__(self, file):
                self._file = file

            def readline(self, *read_args):
                line = self._file.readline(*read_args)
                if line.strip() == "transitional":
                    return "\n"
                ending = "\n" if line.endswith("\n") else ""
                body = line[:-1] if ending else line
                code, marker, comment = body.partition("#")
                match = re.match(r"^(\s*depends\s+on\s+)(.*?)\s+if\s+(.*)$", code)
                if match:
                    suffix = (" #" + comment) if marker else ""
                    return (f"{match.group(1)}({match.group(2)}) && "
                            f"({match.group(3)}){suffix}{ending}")
                return line

            def close(self):
                return self._file.close()

            def __enter__(self):
                return self

            def __exit__(self, *exit_args):
                self.close()

            def __getattr__(self, name):
                return getattr(self._file, name)

        def compatible_open(self, filename, mode):
            file = original_open(self, filename, mode)
            if mode == "r" and "Kconfig" in str(filename):
                return Reader(file)
            return file

        kconfiglib.Kconfig._open = compatible_open
        return parse(), kconfiglib


def managed(symbol):
    return symbol in MANAGED or symbol.startswith(MANAGED_PREFIXES)


def cmake_escape(value):
    return (str(value).replace("\\", "\\\\").replace(";", r"\;")
            .replace('"', '\\"').replace("$", "\\$")
            .replace("\r", "").replace("\n", "\\n"))


def export_cache(args):
    kconf, kconfiglib = load_kconfig(args)
    previous = {"symbols": {}}
    if args.snapshot.exists():
        previous = json.loads(args.snapshot.read_text())
    type_names = {kconfiglib.BOOL: "bool", kconfiglib.TRISTATE: "tristate",
                  kconfiglib.STRING: "string", kconfiglib.INT: "int",
                  kconfiglib.HEX: "hex"}
    symbols = {}
    lines = ["# Generated by kconfig_gui.py; actual values follow olddefconfig."]
    for symbol in kconf.unique_defined_syms:
        if managed(symbol.name) or symbol.type not in type_names or not symbol.visibility:
            continue
        prompt_nodes = [node for node in symbol.nodes if node.prompt]
        if not prompt_nodes:
            continue
        kind = type_names[symbol.type]
        value = symbol.str_value
        symbols[symbol.name] = {"type": kind, "value": value}
        node = prompt_nodes[0]
        prompt = node.prompt[0]
        help_text = next((item.help for item in symbol.nodes if item.help), "")
        dependency = kconfiglib.expr_str(symbol.direct_dep)
        documentation = (f"{prompt}\n\nCONFIG_{symbol.name}\nType: {kind}\n"
                         f"Actual value after Kconfig dependency resolution: {value}\n"
                         f"Depends on: {dependency}\nSource: {node.filename}:{node.linenr}")
        if help_text:
            documentation += "\n\n" + help_text
        variable = PREFIX + symbol.name
        if kind == "bool":
            cache_type = "BOOL"
            cache_value = "ON" if value == "y" else "OFF"
        else:
            cache_type = "STRING"
            cache_value = value
        lines.append(f'set({variable} "{cmake_escape(cache_value)}" CACHE {cache_type} '
                     f'"{cmake_escape(documentation)}" FORCE)')
        if kind == "tristate":
            lines.append(f'set_property(CACHE {variable} PROPERTY STRINGS n m y)')
    for symbol in sorted(set(previous.get("symbols", {})) - set(symbols)):
        lines.append(f"unset({PREFIX}{symbol} CACHE)")
    for filename in sorted(getattr(kconf, "filenames", [])):
        path = (args.source / filename).resolve()
        lines.append('set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS '
                     f'"{cmake_escape(path)}")')
    snapshot = {"arch": args.arch, "symbols": symbols}
    snapshot_tmp = args.snapshot.with_suffix(args.snapshot.suffix + ".tmp")
    output_tmp = args.output.with_suffix(args.output.suffix + ".tmp")
    symbols_tmp = args.symbols.with_suffix(args.symbols.suffix + ".tmp")
    snapshot_tmp.write_text(json.dumps(snapshot, sort_keys=True, indent=2) + "\n")
    output_tmp.write_text("\n".join(lines) + "\n")
    symbols_tmp.write_text("\n".join(sorted(symbols)) + "\n")
    snapshot_tmp.replace(args.snapshot)
    output_tmp.replace(args.output)
    symbols_tmp.replace(args.symbols)
    print(f"LIFOX_KCONFIG_GUI: exported {len(symbols)} visible typed options")
    return 0


def main():
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    apply_parser = subparsers.add_parser("apply")
    apply_parser.add_argument("--source", type=Path, required=True)
    apply_parser.add_argument("--arch", required=True)
    apply_parser.add_argument("--config", type=Path, required=True)
    apply_parser.add_argument("--cmake-cache", type=Path, required=True)
    apply_parser.add_argument("--snapshot", type=Path, required=True)
    export_parser = subparsers.add_parser("export")
    export_parser.add_argument("--source", type=Path, required=True)
    export_parser.add_argument("--arch", required=True)
    export_parser.add_argument("--config", type=Path, required=True)
    export_parser.add_argument("--kconfiglib", type=Path, required=True)
    export_parser.add_argument("--snapshot", type=Path, required=True)
    export_parser.add_argument("--output", type=Path, required=True)
    export_parser.add_argument("--symbols", type=Path, required=True)
    args = parser.parse_args()
    try:
        return apply_changes(args) if args.command == "apply" else export_cache(args)
    except (ValueError, subprocess.CalledProcessError) as error:
        print(f"LIFOX_KCONFIG_GUI: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
