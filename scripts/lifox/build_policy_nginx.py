#!/usr/bin/env python3
"""Build a minimal loopback-policy nginx with all HTML/CSS compiled into the binary."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


def run(command, cwd=None):
    print("+", " ".join(map(str, command)), flush=True)
    subprocess.run([str(item) for item in command], cwd=cwd, check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    if args.work_dir.exists():
        shutil.rmtree(args.work_dir)
    nginx = args.work_dir / "nginx"
    nginx.mkdir(parents=True)
    archive = subprocess.Popen(["git", "-C", str(source / "nginx"), "archive", "HEAD"],
                               stdout=subprocess.PIPE)
    try:
        subprocess.run(["tar", "-x", "-C", str(nginx)], stdin=archive.stdout, check=True)
        archive.stdout.close()
        if archive.wait() != 0:
            raise RuntimeError("nginx git archive failed")
    finally:
        if archive.poll() is None:
            archive.kill()
            archive.wait()
    revision = subprocess.check_output(["git", "-C", str(source / "nginx"), "rev-parse", "HEAD"],
                                       text=True).strip()
    configure = [
        "auto/configure", "--prefix=/lifox", "--sbin-path=/lifox/bin/nginx",
        "--conf-path=/run/lifox/nginx.conf", "--pid-path=/run/lifox/nginx.pid",
        "--lock-path=/run/lifox/nginx.lock", "--error-log-path=stderr",
        "--http-log-path=/dev/null", "--without-http_rewrite_module",
        "--without-http_gzip_module", "--without-http_proxy_module",
        "--without-http_fastcgi_module", "--without-http_uwsgi_module",
        "--without-http_scgi_module", "--without-http_grpc_module",
        "--without-http_memcached_module", "--without-http_autoindex_module",
        "--without-http_ssi_module", "--without-http_auth_basic_module",
        "--without-http_access_module", "--without-http_mirror_module",
        "--without-http_empty_gif_module", "--without-http_browser_module",
        "--without-http_upstream_hash_module", "--without-http_upstream_ip_hash_module",
        "--without-http_upstream_least_conn_module", "--without-http_upstream_random_module",
        "--without-http_upstream_keepalive_module", "--without-http_upstream_zone_module",
        "--without-http_geo_module", "--without-http_map_module",
        "--without-http_split_clients_module", "--without-http_referer_module",
        "--without-http_tunnel_module", "--without-http_userid_module",
        "--without-http_limit_conn_module", "--without-http_limit_req_module",
        "--without-http_upstream_least_time_module", "--without-http_upstream_sticky_module",
        f"--add-module={source / 'components/nginx_policy'}",
        "--with-cc-opt=-O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -Wformat -Werror=format-security",
        "--with-ld-opt=-Wl,-z,relro,-z,now -pie",
    ]
    run(configure, cwd=nginx)
    run(["make", f"-j{args.jobs}"], cwd=nginx)
    args.output.mkdir(parents=True, exist_ok=True)
    destination = args.output / "nginx"
    shutil.copyfile(nginx / "objs/nginx", destination)
    destination.chmod(0o755)
    data = destination.read_bytes()
    required = (b"LIFOX / LOCAL CONTROL", b"Content-Security-Policy",
                b'name=\"apparmor_nginx\"', b'name=\"hugepages_2m\"',
                b'name=\"sata_non_root\"')
    if any(marker not in data for marker in required):
        raise RuntimeError("compiled v2 policy interface evidence is missing")
    dependencies = subprocess.check_output(["ldd", str(destination)], text=True)
    if "libssl" in dependencies or "libcrypto" in dependencies:
        raise RuntimeError("policy nginx unexpectedly retains OpenSSL dependencies")
    version = subprocess.check_output([str(destination), "-v"], stderr=subprocess.STDOUT,
                                      text=True).strip()
    manifest = {
        "schema": 1,
        "source_archive": "nginx HEAD; uncommitted submodule edits are not included",
        "nginx_revision": revision,
        "version": version,
        "embedded_html_css": True,
        "external_html_css_js_files": False,
        "javascript": False,
        "http_ssl_module": False,
        "openssl_dependency": False,
        "default_listener": "127.0.0.1:8080 (supplied by generated runtime configuration)",
        "authentication": "per-boot 256-bit random token over HTTP Basic; never compiled in",
        "csrf": "independent per-boot 256-bit random hidden token; constant-time verification",
        "policy_schema": 2,
        "policy_body_limit": 4096,
        "configure": configure[1:],
        "binary_sha256": hashlib.sha256(data).hexdigest(),
        "binary_bytes": len(data),
    }
    (args.output / "nginx-build-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"LIFOX_POLICY_NGINX_BUILD: PASS ({version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
