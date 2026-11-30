#!/usr/bin/env python3
"""Exercise the real nginx policy module over loopback without external assets."""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import time

VALID = ("version=2&security_mode=hardened&cpu_lock_khz=2400000&"
         "swap_encryption=require&compression=xz&kptr_restrict=2&ip_forward=0&"
         "thp_mode=madvise&hugepages_2m=4&hugepages_1g=0&apparmor_nginx=enforce&"
         "usb_new_devices=disabled&serial_ports=enabled&sata_non_root=enabled")
DEFAULT = ("version=2&security_mode=baseline&cpu_lock_khz=0&swap_encryption=off&"
           "compression=xz&kptr_restrict=1&ip_forward=0&thp_mode=never&"
           "hugepages_2m=0&hugepages_1g=0&apparmor_nginx=disabled&"
           "usb_new_devices=enabled&serial_ports=enabled&sata_non_root=enabled\n")
CSRF = secrets.token_hex(32)


def request(port, method, body=None, token=None, path="/", csrf=True):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {}
    if token is not None:
        identity = base64.b64encode(f"lifox:{token}".encode()).decode()
        headers["Authorization"] = f"Basic {identity}"
    if body is not None:
        if csrf is True:
            body = f"csrf_token={CSRF}&{body}"
        elif isinstance(csrf, str):
            body = f"csrf_token={csrf}&{body}"
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    data = response.read()
    result = (response.status, dict(response.getheaders()), data)
    connection.close()
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.work_dir.exists():
        shutil.rmtree(args.work_dir)
    etc = args.work_dir / "etc"
    etc.mkdir(parents=True)
    policy = etc / "policy.conf"
    policy.write_text(DEFAULT)
    policy.chmod(0o600)
    etc.chmod(0o700)
    os.chown(etc, 65534, 65534)
    os.chown(policy, 65534, 65534)
    token = secrets.token_hex(32)
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    config = args.work_dir / "nginx.conf"
    config.write_text(f"""user nobody nogroup;
worker_processes 1;
error_log stderr notice;
pid {args.work_dir}/nginx.pid;
lock_file {args.work_dir}/nginx.lock;
events {{ worker_connections 16; }}
http {{
  access_log off;
  client_max_body_size 4k;
  client_body_buffer_size 4k;
  client_body_temp_path {args.work_dir}/body-temp;
  server {{
    listen 127.0.0.1:{port};
    server_name _;
    location = / {{
      lifox_policy;
      lifox_policy_path {policy};
      lifox_policy_token \"{token}\";
      lifox_policy_csrf \"{CSRF}\";
    }}
  }}
}}
""")
    config.chmod(0o600)
    log_data = bytearray()
    with (args.work_dir / "nginx.log").open("wb") as log:
        process = subprocess.Popen([str(args.nginx), "-c", str(config), "-g", "daemon off;"],
                                   stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("nginx exited before becoming ready")
                try:
                    status, _, _ = request(port, "GET")
                    if status == 401:
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("nginx loopback listener did not become ready")

            checks = []
            def check(name, condition):
                checks.append({"name": name, "passed": bool(condition)})
                if not condition:
                    raise AssertionError(name)

            status, headers, body = request(port, "GET")
            check("missing token rejected", status == 401 and "WWW-Authenticate" in headers)
            status, _, _ = request(port, "GET", token="0" * 64)
            check("wrong token rejected", status == 401)
            status, headers, body = request(port, "GET", token=token)
            text = body.decode()
            required_fields = ("security_mode", "cpu_lock_khz", "kptr_restrict", "ip_forward",
                               "thp_mode", "hugepages_2m", "hugepages_1g", "apparmor_nginx",
                               "usb_new_devices", "serial_ports", "sata_non_root")
            check("embedded v2 form served", status == 200 and "LIFOX / LOCAL CONTROL" in text and
                  all(f'name="{field}"' in text for field in required_fields))
            check("responsive and isolated UI", "name=\"viewport\"" in text and
                  "default-src 'none'" in headers.get("Content-Security-Policy", "") and
                  headers.get("Cache-Control") == "no-store")
            check("Basic token not disclosed in HTML", token not in text)
            check("independent CSRF token embedded", f'value="{CSRF}"' in text)
            status, _, body = request(port, "HEAD", token=token)
            check("HEAD supported", status == 200 and body == b"")
            status, _, _ = request(port, "GET", token=token, path="/missing")
            check("unknown route rejected", status == 404)

            invalid = [
                VALID + "&unknown=x",
                VALID + "&cpu_lock_khz=2400000",
                VALID.replace("version=2&", ""),
                VALID.replace("cpu_lock_khz=2400000", "cpu_lock_khz=999999999999999999999"),
                VALID.replace("compression=xz", "compression=7z"),
                VALID.replace("version=2", "version=%"),
                VALID.replace("hugepages_2m=4", "hugepages_2m=1025"),
                VALID.replace("apparmor_nginx=enforce", "apparmor_nginx=invalid"),
                VALID.replace("usb_new_devices=disabled", "usb_new_devices=invalid"),
                VALID + "&",
            ]
            for index, candidate in enumerate(invalid):
                status, _, _ = request(port, "POST", candidate, token)
                check(f"invalid form {index} rejected", status == 422)
                check(f"invalid form {index} preserves policy", policy.read_text() == DEFAULT)
            status, _, _ = request(port, "POST", VALID, token, csrf=None)
            check("missing CSRF rejected", status == 403 and policy.read_text() == DEFAULT)
            status, _, _ = request(port, "POST", VALID, token, csrf="0" * 64)
            check("wrong CSRF rejected", status == 403 and policy.read_text() == DEFAULT)
            status, _, _ = request(port, "POST", VALID)
            check("POST without Basic token rejected", status == 401 and policy.read_text() == DEFAULT)
            status, _, _ = request(port, "POST", "x=" + "a" * 5000, token)
            check("oversize body rejected", status == 413)
            check("oversize body preserves policy", policy.read_text() == DEFAULT)
            status, _, _ = request(port, "OPTIONS", token=token)
            check("unsupported method rejected", status == 405)

            status, _, body = request(port, "POST", VALID, token)
            check("valid policy committed", status == 200 and b"policy stored" in body)
            check("canonical persistent contents", policy.read_text() == VALID + "\n")
            check("persistent mode 0600", stat.S_IMODE(policy.stat().st_mode) == 0o600)
            before = hashlib.sha256(policy.read_bytes()).hexdigest()
            status, _, _ = request(port, "POST", VALID + "&unknown=x", token)
            check("post-commit rejection is transactional", status == 422 and
                  hashlib.sha256(policy.read_bytes()).hexdigest() == before)
            report = {
                "schema": 1,
                "complete": True,
                "passed": len(checks),
                "failed": 0,
                "checks": checks,
                "policy_sha256": before,
                "listener": "loopback only",
                "production_token_in_report": False,
            }
            (args.work_dir / "nginx-test-report.json").write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n")
            print(f"LIFOX_POLICY_NGINX_TEST: PASS ({len(checks)} checks)")
            return 0
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    raise SystemExit(main())
