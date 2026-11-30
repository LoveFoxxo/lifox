#!/usr/bin/env python3
"""Build pinned wolfSSL LinuxKM and its test-only consumer against Lifox Kbuild."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

SIGNATURE_MAGIC = b"~Module signature appended~\n"


def run(command, cwd=None, stdout=None):
    print("+", " ".join(map(str, command)), flush=True)
    subprocess.run([str(item) for item in command], cwd=cwd, stdout=stdout,
                   check=True)


def require_config(path, symbol):
    if f"{symbol}=y" not in path.read_text().splitlines():
        raise RuntimeError(f"{symbol}=y is required for signed ring0 modules")


def module_facts(path, kernel_release):
    data = path.read_bytes()
    info = subprocess.check_output(["modinfo", str(path)], text=True)
    fields = {}
    for line in info.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields.setdefault(key.strip(), value.strip())
    vermagic = fields.get("vermagic", "").split()
    if not vermagic or vermagic[0] != kernel_release:
        raise RuntimeError(f"vermagic mismatch for {path}: {fields.get('vermagic')}")
    if SIGNATURE_MAGIC not in data:
        raise RuntimeError(f"kernel module signature marker missing: {path}")
    if fields.get("sig_hashalgo") != "sha512":
        raise RuntimeError(f"unexpected module signature digest: {path}")
    return {
        "file": path.name,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "vermagic": fields["vermagic"],
        "signature_hash": fields["sig_hashalgo"],
        "signature_marker": True,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--kbuild", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--arch", default="x86_64")
    parser.add_argument("--cross-compile", default="")
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    source = args.source.resolve(strict=True)
    kbuild = args.kbuild.resolve(strict=True)
    require_config(kbuild / ".config", "CONFIG_MODULES")
    require_config(kbuild / ".config", "CONFIG_MODULE_SIG")
    require_config(kbuild / ".config", "CONFIG_MODULE_SIG_ALL")
    require_config(kbuild / ".config", "CONFIG_MODULE_SIG_FORCE")
    require_config(kbuild / ".config", "CONFIG_MODULE_SIG_SHA512")
    kernel_release = (kbuild / "include/config/kernel.release").read_text().strip()
    if not kernel_release:
        raise RuntimeError("empty target kernel release")

    if args.work_dir.exists():
        shutil.rmtree(args.work_dir)
    wolfssl = args.work_dir / "wolfssl"
    wolfssl.mkdir(parents=True)
    args.output.mkdir(parents=True, exist_ok=True)
    archive = subprocess.Popen(["git", "-C", str(source / "lib_security"), "archive",
                                "HEAD", "wolfssl"], stdout=subprocess.PIPE)
    try:
        subprocess.run(["tar", "-x", "--strip-components=1", "-C", str(wolfssl)],
                       stdin=archive.stdout, check=True)
        if archive.stdout:
            archive.stdout.close()
        if archive.wait() != 0:
            raise RuntimeError("git archive failed")
    finally:
        if archive.poll() is None:
            archive.kill()
            archive.wait()

    revision = subprocess.check_output(["git", "-C", str(source / "lib_security"),
                                        "rev-parse", "HEAD"], text=True).strip()
    run(["./autogen.sh"], cwd=wolfssl)
    run(["./configure", "--enable-linuxkm", f"--with-linux-source={kbuild}",
         f"--with-linux-arch={args.arch}", "--enable-cryptonly", "--disable-asm",
         "--disable-crypttests", "--disable-makeclean",
         "--enable-linuxkm-lkcapi-register=sha2"], cwd=wolfssl)
    run(["make", f"-j{args.jobs}", "module"], cwd=wolfssl)

    install = args.work_dir / "wolfssl-install"
    run(["make", "modules_install", f"INSTALL_MOD_PATH={install}"], cwd=wolfssl)
    libraries = list(install.rglob("libwolfssl.ko"))
    if len(libraries) != 1:
        raise RuntimeError(f"expected one installed libwolfssl.ko, found {libraries}")
    shutil.copyfile(libraries[0], args.output / "libwolfssl.ko")

    selftest = args.work_dir / "selftest"
    selftest.mkdir()
    for name in ("Makefile", "lifox_wolfssl_selftest.c", "lifox_math_selftest.c"):
        shutil.copyfile(source / "ring0" / name, selftest / name)
    common = ["make", "-C", kbuild, f"M={selftest}", f"LIFOX_WOLFSSL_DIR={wolfssl}",
              f"KBUILD_EXTRA_SYMBOLS={wolfssl / 'linuxkm/Module.symvers'}",
              f"ARCH={args.arch}"]
    if args.cross_compile:
        common.append(f"CROSS_COMPILE={args.cross_compile}")
    run(common + [f"-j{args.jobs}", "modules"])
    selftest_install = args.work_dir / "selftest-install"
    run(common + [f"INSTALL_MOD_PATH={selftest_install}", "modules_install"])
    for module_name in ("lifox_wolfssl_selftest.ko", "lifox_math_selftest.ko"):
        consumers = list(selftest_install.rglob(module_name))
        if len(consumers) != 1:
            raise RuntimeError(f"expected one installed {module_name}, found {consumers}")
        shutil.copyfile(consumers[0], args.output / module_name)

    manifest = {
        "schema": 1,
        "scope": "build evidence only; QEMU runtime results are recorded separately",
        "wolfssl_linuxkm": True,
        "math_builtin_exports": ["lifox_math_page_round_u64", "lifox_math_grow_capacity_u64",
                                 "lifox_math_retry_allowed"],
        "math_source_scope": "kernel-native checked arithmetic; no userspace C++ runtime in ring0",
        "kernel_crypto_api_registration": "sha2",
        "cryptonly": True,
        "assembly": False,
        "production_crypttests_at_load": False,
        "selftest_module_production_boot": False,
        "source_archive": "lib_security HEAD wolfssl; uncommitted submodule edits are not included",
        "lib_security_revision": revision,
        "kernel_release": kernel_release,
        "modules": [module_facts(args.output / "libwolfssl.ko", kernel_release),
                    module_facts(args.output / "lifox_wolfssl_selftest.ko", kernel_release),
                    module_facts(args.output / "lifox_math_selftest.ko", kernel_release)],
    }
    (args.output / "ring0-build-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"LIFOX_RING0_BUILD: PASS ({kernel_release})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
