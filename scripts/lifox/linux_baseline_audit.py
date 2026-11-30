#!/usr/bin/env python3
"""Read-only Linux baseline audit derived from the supplied 35-item document plus TIPC.

PASS/FAIL describe only the stated evidence. MANUAL and N/A are never folded into PASS.
The running host and an optional Lifox target Kconfig are reported as separate scopes.
"""
import argparse
import datetime
import glob
import grp
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import socket
import stat
import subprocess
import tempfile

STATUSES = {"PASS", "FAIL", "MANUAL", "N/A"}
IDS = [f"2.{i}" for i in range(1, 7)] + [f"3.{i}" for i in range(1, 6)] + \
      [f"4.{i}" for i in range(1, 6)] + [f"5.{i}" for i in range(1, 6)] + \
      [f"6.{i}" for i in range(1, 37)]

TITLES = {
    "2.1": "口令生存周期", "2.2": "口令最小长度", "2.3": "口令过期警告天数",
    "2.4": "密码复杂度策略", "2.5": "空口令账号", "2.6": "非 root 的 UID 0 账号",
    "3.1": "用户 UMASK", "3.2": "重要目录或文件权限", "3.3": "重要文件 immutable 属性",
    "3.4": "用户目录缺省访问权限", "3.5": "SSH 登录前警告 Banner",
    "4.1": "远程日志", "4.2": "安全事件日志", "4.3": "日志文件非全局可写",
    "4.4": "登录日志", "4.5": "su 使用日志", "5.1": "OpenSSH 安全配置",
    "5.2": "SNMP 默认团体字", "5.3": "禁用 Telnet", "5.4": "禁止 root FTP 登录",
    "5.5": "禁止匿名 FTP 登录", "6.1": "命令行超时退出", "6.2": "引导管理器密码",
    "6.3": "Core dump 限制", "6.4": "历史命令设置", "6.5": "PAM wheel 限制 su",
    "6.6": "系统账户登录限制", "6.7": "密码重复使用限制", "6.8": "认证失败锁定",
    "6.9": "绑定多 IP", "6.10": "远程登录 IP 范围", "6.11": "aliases 危险配置",
    "6.12": "SUID/SGID 文件复核", "6.13": "图形界面自动锁屏", "6.14": "内核参数",
    "6.15": "按组管理账号", "6.16": "按用户分配账号", "6.17": "root PATH",
    "6.18": "禁用 Ctrl+Alt+Del", "6.19": "关闭信任机制", "6.20": "磁盘分区使用率",
    "6.21": "潜在危险文件", "6.22": "无关账号复核", "6.23": "最小权限复核",
    "6.24": "关闭数据包转发", "6.25": "不必要系统服务", "6.26": "NTP 时间同步",
    "6.27": "NFS 服务设置", "6.28": "OS 补丁", "6.29": "SSH 登录后 Banner",
    "6.30": "FTP 上传权限", "6.31": "FTP Banner", "6.32": "/usr/bin 所有者",
    "6.33": "Telnet Banner", "6.34": "FTP 用户目录限制", "6.35": "不必要服务和端口",
    "6.36": "TIPC 攻击面与 CVE-2021-43267 复核",
}


def read_text(path, limit=4 * 1024 * 1024):
    try:
        with open(path, "rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            return None
        return data.decode("utf-8", errors="replace")
    except (OSError, PermissionError):
        return None


def active_lines(text):
    if not text:
        return []
    return [line.strip() for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def last_value(path, key):
    text = read_text(path)
    value = None
    for line in active_lines(text):
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].upper() == key.upper():
            value = parts[1].split("#", 1)[0].strip()
    return value


def all_config(paths):
    lines = []
    for pattern in paths:
        for path in sorted(glob.glob(pattern)):
            text = read_text(path)
            if text is not None:
                lines.extend(active_lines(text))
    return lines


def pam_lines():
    return all_config(["/etc/pam.d/common-password", "/etc/pam.d/system-auth",
                       "/etc/pam.d/password-auth"])


def option_value(tokens, name):
    for token in tokens:
        if token.startswith(name + "="):
            return token.split("=", 1)[1]
    return None


def run_readonly(command):
    try:
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=4, check=False)
        return result.returncode, result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None, "unavailable"


def service_active(names):
    if not shutil.which("systemctl"):
        return None
    found = False
    for name in names:
        code, output = run_readonly(["systemctl", "is-active", name])
        if code == 0 and output == "active":
            return True
        found = found or output not in ("", "unavailable")
    return False if found else None


def ssh_present():
    return Path("/etc/ssh/sshd_config").exists() or service_active(["sshd", "ssh"]) is True


def ssh_settings():
    if shutil.which("sshd"):
        code, output = run_readonly(["sshd", "-T", "-C",
                                     "user=root,host=localhost,addr=127.0.0.1"])
        if code == 0:
            values = {}
            for line in output.splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2:
                    values[parts[0].lower()] = parts[1].strip()
            if values:
                return values, "sshd -T effective configuration"
    values = {}
    for line in all_config(["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf"]):
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() not in values:
            values[parts[0].lower()] = parts[1].strip()
    return values, "static sshd_config fallback; validate with sshd -T"


def ftp_kind():
    if Path("/etc/vsftpd.conf").exists() or Path("/etc/vsftpd/vsftpd.conf").exists():
        return "vsftpd"
    if Path("/etc/proftpd/proftpd.conf").exists() or \
            service_active(["vsftpd", "proftpd", "pure-ftpd"]) is True:
        return "other"
    return None


def ftp_settings():
    path = "/etc/vsftpd.conf" if Path("/etc/vsftpd.conf").exists() else "/etc/vsftpd/vsftpd.conf"
    values = {}
    for line in all_config([path]):
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip().lower()] = value.strip()
    return values


def parse_listeners():
    listeners = []
    for path, family in (("/proc/net/tcp", 4), ("/proc/net/tcp6", 6),
                         ("/proc/net/udp", 4), ("/proc/net/udp6", 6)):
        text = read_text(path)
        if not text:
            continue
        udp = "udp" in path
        for line in text.splitlines()[1:]:
            fields = line.split()
            if len(fields) < 4 or (not udp and fields[3] != "0A"):
                continue
            try:
                address_hex, port_hex = fields[1].split(":")
                port = int(port_hex, 16)
                if family == 4:
                    address = socket.inet_ntoa(bytes.fromhex(address_hex)[::-1])
                    loopback = address.startswith("127.")
                else:
                    raw = bytes.fromhex(address_hex)
                    packed = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
                    address = socket.inet_ntop(socket.AF_INET6, packed)
                    loopback = address == "::1"
                listeners.append({"family": family, "address": address, "port": port,
                                  "loopback": loopback, "transport": "udp" if udp else "tcp"})
            except (ValueError, OSError):
                continue
    return sorted(listeners, key=lambda item: (item["transport"], item["family"], item["port"],
                                               item["address"]))


def sysctl(name):
    return read_text("/proc/sys/" + name.replace(".", "/"), 4096)


class Audit:
    def __init__(self, kernel_config=None, kernel_source=None, allowed_ports=None):
        if kernel_config is not None and not Path(kernel_config).is_file():
            raise ValueError(f"target kernel config is not a regular file: {kernel_config}")
        if kernel_source is not None and not Path(kernel_source).is_dir():
            raise ValueError(f"target kernel source is not a directory: {kernel_source}")
        self.results = []
        self.kernel_config = kernel_config
        self.kernel_source = kernel_source
        self.allowed_ports = allowed_ports
        self._ssh = None
        self._listeners = None

    def add(self, item, status, evidence):
        assert item in TITLES and status in STATUSES
        self.results.append({"id": item, "title": TITLES[item], "status": status,
                             "evidence": str(evidence), "mode": "read-only"})

    def ssh(self):
        if self._ssh is None:
            self._ssh = ssh_settings()
        return self._ssh

    def listeners(self):
        if self._listeners is None:
            self._listeners = parse_listeners()
        return self._listeners

    def run(self):
        self.accounts()
        self.authorization()
        self.logging()
        self.protocols()
        self.other()
        self.tipc()
        self.results.sort(key=lambda item: IDS.index(item["id"]))
        assert [item["id"] for item in self.results] == IDS
        return self.results

    def accounts(self):
        maximum = last_value("/etc/login.defs", "PASS_MAX_DAYS")
        try:
            good = 0 < int(maximum) <= 90
        except (TypeError, ValueError):
            good = False
        self.add("2.1", "PASS" if good else "FAIL", f"PASS_MAX_DAYS={maximum!r}; expected 1..90")
        minimum = last_value("/etc/login.defs", "PASS_MIN_LEN")
        try:
            good = int(minimum) >= 8
        except (TypeError, ValueError):
            good = False
        self.add("2.2", "PASS" if good else "FAIL", f"PASS_MIN_LEN={minimum!r}; expected >=8")
        warning = last_value("/etc/login.defs", "PASS_WARN_AGE")
        try:
            good = int(warning) >= 7
        except (TypeError, ValueError):
            good = False
        self.add("2.3", "PASS" if good else "FAIL", f"PASS_WARN_AGE={warning!r}; expected >=7")
        complexity = []
        for line in pam_lines():
            tokens = line.split()
            if any("pam_pwquality.so" in token or "pam_cracklib.so" in token for token in tokens):
                complexity.append(tokens)
        good = False
        details = []
        for tokens in complexity:
            minlen = option_value(tokens, "minlen")
            classes = [name for name in ("dcredit", "ucredit", "lcredit", "ocredit")
                       if option_value(tokens, name) is not None]
            try:
                valid = int(minlen) >= 8 and len(classes) >= 3
            except (TypeError, ValueError):
                valid = False
            good = good or valid
            details.append(f"minlen={minlen},class_options={len(classes)}")
        self.add("2.4", "PASS" if good else "FAIL",
                 "; ".join(details) if details else "no pam_pwquality/pam_cracklib policy with measured options")
        empty = []
        uid0 = []
        shadow = read_text("/etc/shadow")
        if shadow is not None:
            for line in shadow.splitlines():
                fields = line.split(":")
                if len(fields) > 1 and fields[1] == "":
                    empty.append(fields[0])
        try:
            for account in pwd.getpwall():
                if account.pw_uid == 0 and account.pw_name != "root":
                    uid0.append(account.pw_name)
        except (OSError, KeyError):
            pass
        self.add("2.5", "FAIL" if empty else "PASS" if shadow is not None else "MANUAL",
                 f"empty_password_accounts={empty}; hashes are never emitted")
        self.add("2.6", "FAIL" if uid0 else "PASS", f"non_root_uid0={uid0}")

    def authorization(self):
        umask = last_value("/etc/login.defs", "UMASK")
        try:
            value = int(umask, 8)
            good = 0 <= value <= 0o777 and (value & 0o027) == 0o027
        except (TypeError, ValueError):
            good = False
        self.add("3.1", "PASS" if good else "FAIL",
                 f"login.defs UMASK={umask!r}; bitmask requires no group-write or other access")
        rules = [
            ("/etc/passwd", "root-read", lambda m, s: not (m & 0o022) and s.st_uid == 0),
            ("/etc/group", "root-read", lambda m, s: not (m & 0o022) and s.st_uid == 0),
            ("/etc/shadow", "restricted", lambda m, s: not (m & 0o027) and s.st_uid == 0),
            ("/etc/gshadow", "restricted", lambda m, s: not (m & 0o027) and s.st_uid == 0),
            ("/etc/ssh/sshd_config", "not-writable", lambda m, s: not (m & 0o022) and s.st_uid == 0),
            ("/etc", "not-writable", lambda m, s: not (m & 0o022) and s.st_uid == 0),
            ("/var/log", "not-writable", lambda m, s: not (m & 0o022) and s.st_uid == 0),
        ]
        problems, checked = [], []
        for path, label, predicate in rules:
            try:
                info = os.lstat(path)
                mode = stat.S_IMODE(info.st_mode)
                checked.append(f"{path}:{mode:04o}")
                if not predicate(mode, info):
                    problems.append(f"{path}:{mode:04o}/uid{info.st_uid}")
            except FileNotFoundError:
                if path != "/etc/gshadow":
                    problems.append(path + ":missing")
            except OSError as error:
                problems.append(f"{path}:{error.strerror}")
        self.add("3.2", "FAIL" if problems else "PASS",
                 f"problems={problems}; checked={checked}; masks are tested bitwise")
        self.add("3.3", "MANUAL",
                 "immutable attributes can break account/changelog updates; inspect with lsattr under the change policy")
        homes = []
        for base in ("/home", "/root"):
            try:
                entries = [Path(base)] if base == "/root" else list(Path(base).iterdir())
                for entry in entries:
                    info = entry.lstat()
                    if entry.is_dir() and stat.S_IMODE(info.st_mode) & 0o077:
                        homes.append(f"{entry}:{stat.S_IMODE(info.st_mode):04o}")
            except (FileNotFoundError, PermissionError):
                continue
        self.add("3.4", "FAIL" if homes else "PASS",
                 f"home_directories_with_group_or_other_access={homes}; expected mode&077==0")
        if not ssh_present():
            self.add("3.5", "N/A", "OpenSSH service/configuration absent")
        else:
            settings, source = self.ssh()
            banner = settings.get("banner", "none")
            good = banner.lower() != "none" and bool(read_text(banner, 65536))
            self.add("3.5", "PASS" if good else "FAIL", f"Banner={banner!r}; source={source}")

    def logging(self):
        forwarding = []
        for line in all_config(["/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf",
                                "/etc/syslog-ng/syslog-ng.conf"]):
            if re.search(r"(^|\s)@@?[^\s]+", line) or "destination d_" in line and "tcp(" in line:
                forwarding.append(line[:160])
        if forwarding:
            self.add("4.1", "PASS", f"configured forwarding actions={len(forwarding)}; destination values redacted")
        else:
            self.add("4.1", "MANUAL",
                     "no rsyslog/syslog-ng forwarding found; journald forwarding or an approved central collector needs review")
        audit_active = service_active(["auditd"])
        rules = all_config(["/etc/audit/audit.rules", "/etc/audit/rules.d/*.rules"])
        if audit_active is True and rules:
            self.add("4.2", "PASS", f"auditd active with {len(rules)} active rule lines")
        elif audit_active is False or Path("/etc/audit").exists():
            self.add("4.2", "FAIL", f"auditd_active={audit_active}, active_rule_lines={len(rules)}")
        else:
            self.add("4.2", "MANUAL", "auditd absent; equivalent security-event audit pipeline requires review")
        world_writable = []
        scanned = 0
        for base, directories, files in os.walk("/var/log"):
            directories[:] = [name for name in directories if not Path(base, name).is_symlink()]
            for name in files:
                path = Path(base, name)
                try:
                    info = path.lstat()
                    if stat.S_ISREG(info.st_mode):
                        scanned += 1
                        if stat.S_IMODE(info.st_mode) & 0o002:
                            world_writable.append(str(path))
                except OSError:
                    continue
                if scanned >= 10000:
                    break
            if scanned >= 10000:
                break
        self.add("4.3", "FAIL" if world_writable else "PASS",
                 f"regular_files_scanned={scanned}, world_writable={world_writable[:100]}")
        auth_config = all_config(["/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf",
                                  "/etc/syslog-ng/syslog-ng.conf"])
        auth_facility = any("auth" in line or "authpriv" in line for line in auth_config)
        journald = Path("/run/log/journal").exists() or Path("/var/log/journal").exists()
        self.add("4.4", "MANUAL",
                 f"auth/authpriv rules={auth_facility}, persistent_journal={journald}; perform an approved login test and verify event integrity")
        su_config = all_config(["/etc/pam.d/su"])
        self.add("4.5", "MANUAL",
                 f"pam_su_rules={len(su_config)}, auth_logging_present={auth_facility or journald}; perform an authorized su test and verify the audit record")

    def protocols(self):
        if not ssh_present():
            self.add("5.1", "N/A", "OpenSSH service/configuration absent")
        else:
            settings, source = self.ssh()
            failures = []
            if settings.get("permitrootlogin", "yes").lower() != "no":
                failures.append("PermitRootLogin must be no")
            if settings.get("permitemptypasswords", "yes").lower() != "no":
                failures.append("PermitEmptyPasswords must be no")
            try:
                if int(settings.get("maxauthtries", "6")) > 4:
                    failures.append("MaxAuthTries >4")
            except ValueError:
                failures.append("MaxAuthTries invalid")
            if settings.get("protocol", "2") != "2":
                failures.append("SSH protocol must be 2")
            self.add("5.1", "FAIL" if failures else "PASS",
                     f"problems={failures}; root={settings.get('permitrootlogin')}, empty={settings.get('permitemptypasswords')}, max={settings.get('maxauthtries')}; source={source}")
        snmp = all_config(["/etc/snmp/snmpd.conf", "/etc/snmp/snmpd.d/*.conf"])
        if not snmp and not Path("/etc/snmp").exists() and service_active(["snmpd"]) is not True:
            self.add("5.2", "N/A", "SNMP configuration absent")
        else:
            bad = [line for line in snmp if re.search(r"\b(public|private)\b", line, re.IGNORECASE)]
            self.add("5.2", "FAIL" if bad else "PASS",
                     f"active_default_public_private_lines={len(bad)}; values redacted")
        telnet_listeners = [item for item in self.listeners()
                            if item["port"] == 23 and item["transport"] == "tcp"]
        inetd = [line for line in all_config(["/etc/inetd.conf", "/etc/xinetd.d/telnet"])
                 if "telnet" in line and "disable = yes" not in line and "disable=yes" not in line]
        self.add("5.3", "FAIL" if telnet_listeners or inetd else "PASS",
                 f"telnet_listeners={telnet_listeners}, active_inetd_rules={len(inetd)}")
        kind = ftp_kind()
        if kind is None:
            self.add("5.4", "N/A", "FTP service configuration absent")
            self.add("5.5", "N/A", "FTP service configuration absent")
        elif kind != "vsftpd":
            self.add("5.4", "MANUAL", "non-vsftpd FTP requires server-specific root-denial review")
            self.add("5.5", "MANUAL", "non-vsftpd FTP requires server-specific anonymous-access review")
        else:
            ftpusers = read_text("/etc/ftpusers") or ""
            denied = any(line.strip() == "root" for line in ftpusers.splitlines()
                         if not line.lstrip().startswith("#"))
            self.add("5.4", "PASS" if denied else "FAIL", f"root_in_ftpusers={denied}")
            anonymous = ftp_settings().get("anonymous_enable", "yes").lower()
            self.add("5.5", "PASS" if anonymous == "no" else "FAIL",
                     f"anonymous_enable={anonymous}")

    def other(self):
        profiles = all_config(["/etc/profile", "/etc/profile.d/*.sh", "/etc/bash.bashrc"])
        timeouts = []
        for line in profiles:
            match = re.search(r"(?:^|[;\s])(?:readonly\s+)?TMOUT=(\d+)", line)
            if match:
                timeouts.append(int(match.group(1)))
        good = bool(timeouts) and all(0 < value <= 900 for value in timeouts)
        self.add("6.1", "PASS" if good else "FAIL", f"TMOUT_values={timeouts}; expected 1..900 seconds")
        grub_text = read_text("/boot/grub/grub.cfg", 8 * 1024 * 1024)
        grub2_text = read_text("/boot/grub2/grub.cfg", 8 * 1024 * 1024)
        if grub_text is None and grub2_text is None:
            self.add("6.2", "MANUAL", "no readable GRUB config; container/UEFI/custom bootloader needs manual verification")
        else:
            grub_lines = active_lines((grub_text or "") + (grub2_text or ""))
            good = any(line.startswith("password_pbkdf2 ") or line.startswith("password ")
                       for line in grub_lines)
            self.add("6.2", "PASS" if good else "FAIL", f"grub_password_directive_present={good}")
        dumpable = (sysctl("fs.suid_dumpable") or "").strip()
        limits = all_config(["/etc/security/limits.conf", "/etc/security/limits.d/*.conf"])
        hard_core = any(re.search(r"(^|\s)hard\s+core\s+0(\s|$)", line) for line in limits)
        self.add("6.3", "PASS" if dumpable == "0" and hard_core else "FAIL",
                 f"fs.suid_dumpable={dumpable!r}, hard_core_zero={hard_core}")
        history = [line for line in profiles if re.search(r"\bHIST(SIZE|FILESIZE|CONTROL)=", line)]
        self.add("6.4", "MANUAL", f"history_directives={len(history)}; retention and sensitive-command policy are organization-specific")
        su_lines = all_config(["/etc/pam.d/su"])
        wheel = [line for line in su_lines if "pam_wheel.so" in line]
        self.add("6.5", "PASS" if wheel else "FAIL", f"active_pam_wheel_rules={len(wheel)}")
        insecure_shells = []
        allowed = ("/bin/sync", "/sbin/shutdown", "/sbin/halt")
        try:
            for account in pwd.getpwall():
                maximum = 1000
                try:
                    maximum = int(last_value("/etc/login.defs", "SYS_UID_MAX") or "999")
                except ValueError:
                    pass
                if account.pw_uid != 0 and account.pw_uid <= maximum and \
                        account.pw_shell not in allowed and not account.pw_shell.endswith(("nologin", "false")):
                    insecure_shells.append(account.pw_name)
        except OSError:
            pass
        self.add("6.6", "FAIL" if insecure_shells else "PASS",
                 f"system_accounts_with_login_shell={insecure_shells}")
        remember = []
        for line in pam_lines():
            if "pam_unix.so" in line or "pam_pwhistory.so" in line:
                tokens = line.split()
                value = option_value(tokens, "remember")
                if value is not None:
                    remember.append(value)
        good = any(value.isdigit() and int(value) >= 5 for value in remember)
        self.add("6.7", "PASS" if good else "FAIL", f"remember_values={remember}; expected >=5")
        lockout = []
        for line in all_config(["/etc/pam.d/common-auth", "/etc/pam.d/system-auth",
                                "/etc/pam.d/password-auth"]):
            if "pam_faillock.so" in line or "pam_tally2.so" in line:
                tokens = line.split()
                deny = option_value(tokens, "deny")
                unlock = option_value(tokens, "unlock_time")
                lockout.append((deny, unlock))
        good = False
        for deny, unlock in lockout:
            try:
                good = good or (0 < int(deny) <= 5 and int(unlock) >= 600)
            except (TypeError, ValueError):
                continue
        self.add("6.8", "PASS" if good else "FAIL",
                 f"faillock/tally deny_unlock_pairs={lockout}; expected deny<=5 and unlock_time>=600")
        addresses = [item["address"] for item in self.listeners()]
        self.add("6.9", "MANUAL", f"unique_listener_addresses={sorted(set(addresses))}; multi-homing must match network design")
        if not ssh_present():
            self.add("6.10", "N/A", "remote SSH administration absent")
        else:
            settings, source = self.ssh()
            controls = {key: settings.get(key) for key in ("allowusers", "allowgroups", "match") if key in settings}
            self.add("6.10", "MANUAL", f"sshd_controls={controls}, source={source}; firewall/CIDR business allowlist must be reviewed")
        aliases = all_config(["/etc/aliases", "/etc/mail/aliases"])
        if not aliases and not Path("/etc/aliases").exists() and not Path("/etc/mail/aliases").exists():
            self.add("6.11", "N/A", "mail aliases absent")
        else:
            dangerous = [line for line in aliases if re.match(r"^(decode|uudecode)\s*:", line)]
            self.add("6.11", "FAIL" if dangerous else "PASS", f"dangerous_decode_aliases={len(dangerous)}")
        suid = []
        for directory in ("/bin", "/sbin", "/usr/bin", "/usr/sbin"):
            try:
                for entry in Path(directory).iterdir():
                    info = entry.lstat()
                    if stat.S_ISREG(info.st_mode) and info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                        suid.append(f"{entry}:{stat.S_IMODE(info.st_mode):04o}")
            except (FileNotFoundError, PermissionError):
                continue
        self.add("6.12", "MANUAL", f"suid_sgid_inventory={suid[:200]}, total={len(suid)}; presence alone is not a failure")
        gui = any(shutil.which(name) for name in ("Xorg", "gnome-shell", "plasmashell"))
        self.add("6.13", "MANUAL" if gui else "N/A",
                 "graphical session detected; verify automatic screen lock" if gui else "no graphical session detected")
        expected = {
            "kernel.kptr_restrict": ("1", "2"), "kernel.dmesg_restrict": ("1",),
            "net.ipv4.conf.all.rp_filter": ("1",), "net.ipv4.conf.default.rp_filter": ("1",),
            "net.ipv4.conf.all.accept_redirects": ("0",), "net.ipv4.conf.default.accept_redirects": ("0",),
            "net.ipv4.conf.all.accept_source_route": ("0",), "net.ipv4.conf.default.accept_source_route": ("0",),
            "net.ipv4.conf.all.log_martians": ("1",), "net.ipv4.icmp_echo_ignore_broadcasts": ("1",),
            "net.ipv4.icmp_ignore_bogus_error_responses": ("1",), "net.ipv4.tcp_syncookies": ("1",),
            "fs.protected_hardlinks": ("1",), "fs.protected_symlinks": ("1",),
        }
        actual = {name: (sysctl(name) or "unavailable").strip() for name in expected}
        bad = [f"{name}={value!r}" for name, value in actual.items() if value not in expected[name]]
        self.add("6.14", "FAIL" if bad else "PASS", f"runtime_mismatches={bad}; checked={len(expected)} sysctls")
        self.add("6.15", "MANUAL", "verify group ownership, role mapping and shared-account prohibition against the account inventory")
        self.add("6.16", "MANUAL", "verify that each human has an individual attributable account; no automatic inference from usernames")
        path = os.environ.get("PATH", "")
        entries = path.split(":")
        unsafe = []
        if os.geteuid() != 0:
            self.add("6.17", "MANUAL", "auditor is not root; root login PATH was not inferred from a non-root process")
        else:
            for entry in entries:
                if not entry or entry == "." or not os.path.isabs(entry):
                    unsafe.append(entry)
                    continue
                try:
                    if os.stat(entry).st_mode & 0o002:
                        unsafe.append(entry + ":world-writable")
                except OSError:
                    unsafe.append(entry + ":unavailable")
            self.add("6.17", "FAIL" if unsafe else "PASS", f"unsafe_root_PATH_entries={unsafe}")
        masked = Path("/etc/systemd/system/ctrl-alt-del.target").is_symlink() and \
                 os.readlink("/etc/systemd/system/ctrl-alt-del.target") == "/dev/null"
        code, output = run_readonly(["systemctl", "is-enabled", "ctrl-alt-del.target"]) if shutil.which("systemctl") else (None, "")
        if masked or (code == 0 and output == "masked"):
            self.add("6.18", "PASS", "ctrl-alt-del.target is masked")
        elif Path("/etc/inittab").exists():
            ca = [line for line in active_lines(read_text("/etc/inittab")) if "ctrlaltdel" in line]
            self.add("6.18", "FAIL" if ca else "PASS", f"active_inittab_ctrlaltdel={len(ca)}")
        else:
            self.add("6.18", "MANUAL", f"systemctl_is_enabled={output!r}; verify the actual init and console key mapping")
        trust = []
        for path in ("/etc/hosts.equiv", "/etc/ssh/shosts.equiv", "/root/.rhosts", "/root/.shosts"):
            text = read_text(path, 65536)
            if text and active_lines(text):
                trust.append(path)
        for path in glob.glob("/home/*/.rhosts") + glob.glob("/home/*/.shosts"):
            if active_lines(read_text(path, 65536)):
                trust.append(path)
        self.add("6.19", "FAIL" if trust else "PASS", f"active_trust_files={trust}")
        over, checked = [], []
        seen = set()
        mounts = read_text("/proc/mounts")
        pseudo = {"proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "overlay",
                  "securityfs", "debugfs", "tracefs", "pstore", "bpf", "configfs", "fusectl", "mqueue"}
        for line in (mounts or "").splitlines():
            fields = line.split()
            if len(fields) < 3 or fields[2] in pseudo or fields[1] in seen:
                continue
            seen.add(fields[1])
            try:
                usage = os.statvfs(fields[1])
                total = usage.f_blocks * usage.f_frsize
                available = usage.f_bavail * usage.f_frsize
                if total:
                    percent = round((total - available) * 100 / total, 2)
                    checked.append(f"{fields[1]}:{percent}%")
                    if percent >= 85:
                        over.append(fields[1])
            except OSError:
                continue
        self.add("6.20", "FAIL" if over else "PASS" if checked else "MANUAL",
                 f"over_85_percent={over}; usage={checked}")
        dangerous = []
        for pattern in ("/root/.netrc", "/home/*/.netrc", "/root/core", "/root/core.*",
                        "/home/*/core", "/home/*/core.*"):
            dangerous.extend(glob.glob(pattern))
        self.add("6.21", "FAIL" if dangerous else "PASS",
                 f"netrc_or_core_files={dangerous[:100]}; contents were not read")
        login_accounts = []
        try:
            for account in pwd.getpwall():
                if account.pw_uid >= 1000 and not account.pw_shell.endswith(("nologin", "false")):
                    login_accounts.append(account.pw_name)
        except OSError:
            pass
        self.add("6.22", "MANUAL", f"interactive_user_accounts={login_accounts}; business ownership must be confirmed")
        self.add("6.23", "MANUAL", "least privilege requires role, sudo, file ACL and business authorization review")
        forwarding = (sysctl("net.ipv4.ip_forward") or "unavailable").strip()
        self.add("6.24", "PASS" if forwarding == "0" else "MANUAL",
                 f"net.ipv4.ip_forward={forwarding}; nonzero requires router/cluster business confirmation")
        external = [item for item in self.listeners() if not item["loopback"]]
        self.add("6.25", "MANUAL", f"non_loopback_listeners={external}; map every service to an approved business dependency")
        ntp_active = service_active(["systemd-timesyncd", "chrony", "chronyd", "ntpd", "ntpsec"])
        ntp_installed = any(shutil.which(name) for name in ("chronyd", "ntpd")) or \
                        Path("/etc/systemd/timesyncd.conf").exists()
        self.add("6.26", "PASS" if ntp_active is True else "FAIL" if ntp_installed or ntp_active is False else "FAIL",
                 f"active={ntp_active}, configuration_or_binary_present={ntp_installed}; absence is never PASS")
        exports = all_config(["/etc/exports", "/etc/exports.d/*.exports"])
        nfs_active = service_active(["nfs-server", "nfs-kernel-server"])
        if not exports and nfs_active is not True:
            self.add("6.27", "N/A", "NFS exports/service absent")
        else:
            unsafe = [line for line in exports if "no_root_squash" in line or "insecure" in line]
            self.add("6.27", "FAIL" if unsafe else "MANUAL",
                     f"unsafe_no_root_squash_or_insecure_lines={len(unsafe)}; exports and client ACLs require business review")
        os_release = read_text("/etc/os-release", 65536) or ""
        release = {line.split("=", 1)[0]: line.split("=", 1)[1].strip('"')
                   for line in os_release.splitlines() if "=" in line}
        self.add("6.28", "MANUAL",
                 f"runtime_kernel={platform.release()}, os={release.get('PRETTY_NAME', 'unknown')}; query vendor security advisories and approved patch level")
        if not ssh_present():
            self.add("6.29", "N/A", "OpenSSH service/configuration absent")
        else:
            motd = bool(active_lines(read_text("/etc/motd", 65536))) or bool(glob.glob("/etc/update-motd.d/*"))
            self.add("6.29", "PASS" if motd else "FAIL", f"post_login_motd_or_generator_present={motd}")
        kind = ftp_kind()
        if kind is None:
            for item in ("6.30", "6.31", "6.34"):
                self.add(item, "N/A", "FTP service configuration absent")
        elif kind != "vsftpd":
            for item in ("6.30", "6.31", "6.34"):
                self.add(item, "MANUAL", "non-vsftpd FTP requires server-specific review")
        else:
            settings = ftp_settings()
            umask = settings.get("local_umask")
            try:
                good = int(umask, 8) & 0o027 == 0o027
            except (TypeError, ValueError):
                good = False
            self.add("6.30", "PASS" if good else "FAIL", f"local_umask={umask!r}; expected at least 027 restrictions")
            banner = settings.get("ftpd_banner")
            self.add("6.31", "PASS" if banner else "FAIL", f"ftpd_banner_present={bool(banner)}")
            chroot = settings.get("chroot_local_user", "no").lower() == "yes" or \
                     settings.get("chroot_list_enabled", "no").lower() == "yes"
            self.add("6.34", "PASS" if chroot else "FAIL", f"chroot_controls_enabled={chroot}")
        non_root = []
        scanned = 0
        try:
            for entry in Path("/usr/bin").iterdir():
                info = entry.lstat()
                if stat.S_ISREG(info.st_mode) and info.st_mode & 0o111:
                    scanned += 1
                    if info.st_uid != 0:
                        non_root.append(f"{entry}:uid{info.st_uid}")
        except OSError as error:
            non_root.append(str(error))
        self.add("6.32", "FAIL" if non_root else "PASS",
                 f"executables_scanned={scanned}, non_root_owned={non_root[:100]}")
        telnet = any(item["port"] == 23 for item in self.listeners())
        if not telnet:
            self.add("6.33", "N/A", "Telnet listener absent; Telnet remains required to be disabled by 5.3")
        else:
            issue = bool(active_lines(read_text("/etc/issue.net", 65536)))
            self.add("6.33", "FAIL", f"Telnet is active (issue.net_present={issue}); disable it before banner evaluation")
        if self.allowed_ports is None:
            self.add("6.35", "MANUAL", f"non_loopback_listeners={external}; supply --allowed-ports for deterministic enforcement")
        else:
            denied = [item for item in external if item["port"] not in self.allowed_ports]
            self.add("6.35", "FAIL" if denied else "PASS",
                     f"allowed_ports={sorted(self.allowed_ports)}, denied_listeners={denied}")

    def tipc(self):
        if self.kernel_config:
            text = read_text(self.kernel_config)
            if text is None:
                self.add("6.36", "MANUAL", "target kernel config is unreadable; no removal verdict inferred")
                return
            lines = text.splitlines()
            disabled = "# CONFIG_TIPC is not set" in lines
            enabled = "CONFIG_TIPC=y" in lines or "CONFIG_TIPC=m" in lines
            state = "enabled" if enabled else "disabled" if disabled else "unspecified"
            source_absent = None
            if self.kernel_source:
                source_absent = not (Path(self.kernel_source) / "net/tipc").exists()
            if enabled:
                status = "FAIL"
            elif source_absent is True:
                # A removed Kconfig symbol is normally absent from .config rather
                # than explicitly disabled. Missing source plus no enabled
                # symbol is positive removal evidence, not an unknown state.
                status = "PASS"
            else:
                status = "MANUAL"
            self.add("6.36", status,
                     f"target_CONFIG_TIPC={state}, target_net/tipc_absent={source_absent}; PASS requires absent source and no enabled config")
        else:
            modules = read_text("/proc/modules", 1024 * 1024) or ""
            loaded = any(line.split()[0] == "tipc" for line in modules.splitlines() if line.split())
            installed = glob.glob(f"/lib/modules/{platform.release()}/**/tipc.ko*", recursive=True)
            self.add("6.36", "FAIL" if loaded else "MANUAL",
                     f"runtime_tipc_loaded={loaded}, installed_module_candidates={len(installed)}; no target Kconfig supplied")

    def target_evidence(self):
        if not self.kernel_config:
            return {"supplied": False}
        text = read_text(self.kernel_config)
        if text is None:
            raise ValueError("cannot read target kernel config")
        lines = text.splitlines()
        symbols = ["EXT2_FS", "EXT3_FS", "IPV6", "X25", "DECNET", "IPX", "ATALK", "DCCP",
                   "RDS", "TIPC", "MODULE_SIG", "MODULE_SIG_ALL", "MODULE_SIG_FORCE",
                   "MODULE_SIG_SHA512", "DEBUG_FS", "PROC_KCORE", "KERNEL_XZ"]
        states = {}
        for symbol in symbols:
            enabled = f"CONFIG_{symbol}=y" if f"CONFIG_{symbol}=y" in lines else \
                      f"CONFIG_{symbol}=m" if f"CONFIG_{symbol}=m" in lines else None
            disabled = f"# CONFIG_{symbol} is not set" in lines
            states[symbol] = enabled if enabled else "disabled" if disabled else "unspecified"
        sources = {}
        if self.kernel_source:
            for name in ("fs/ext2", "fs/ext3", "net/ipv6", "net/x25", "net/decnet",
                         "net/ipx", "net/appletalk", "net/dccp", "net/rds", "net/tipc"):
                sources[name] = "present" if (Path(self.kernel_source) / name).exists() else "absent"
        import hashlib
        return {"supplied": True, "config": str(self.kernel_config),
                "config_sha256": hashlib.sha256(Path(self.kernel_config).read_bytes()).hexdigest(),
                "symbols": states, "source_paths": sources,
                "scope_note": "target evidence only; runtime PASS/FAIL items otherwise describe the audit host"}


def atomic_json(path, report):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=path.name + ".tmp.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", help="atomically write the complete JSON report to this path")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text to stdout")
    parser.add_argument("--strict", action="store_true", help="exit 1 when any FAIL exists; MANUAL/N/A stay distinct")
    parser.add_argument("--kernel-config", help="optional Lifox target .config, never confused with host runtime")
    parser.add_argument("--kernel-source", help="optional Lifox source root for direct protocol-removal evidence")
    parser.add_argument("--allowed-ports", help="comma-separated approved non-loopback ports; empty means none")
    args = parser.parse_args()
    allowed = None
    if args.allowed_ports is not None:
        allowed = set()
        if args.allowed_ports:
            for value in args.allowed_ports.split(","):
                try:
                    port = int(value)
                    if not 1 <= port <= 65535 or str(port) != value:
                        raise ValueError
                    allowed.add(port)
                except ValueError:
                    parser.error("--allowed-ports must be canonical comma-separated integers in 1..65535")
    try:
        audit = Audit(args.kernel_config, args.kernel_source, allowed)
    except ValueError as error:
        parser.error(str(error))
    results = audit.run()
    counts = {status: sum(item["status"] == status for item in results) for status in sorted(STATUSES)}
    report = {
        "schema": 1,
        "complete": True,
        "source_document": "windows+Linux基线检查自动化脚本.docx (Linux 2.1–6.35; linked script adds TIPC 6.36)",
        "policy_thresholds": {"password_max_days": "1..90", "password_min_length": 8,
                              "password_warning_days": 7, "session_timeout_seconds": "1..900",
                              "disk_usage_fail_percent": 85, "auth_deny_max": 5,
                              "auth_unlock_seconds_min": 600},
        "runtime_scope": {"kernel": platform.release(), "root": "/",
                          "warning": "This is the machine executing the audit, not automatically the Lifox QEMU target."},
        "target_kernel": audit.target_evidence(),
        "summary": {"total": len(results), **counts},
        "results": results,
        "limitations": [
            "MANUAL is not PASS and N/A is not PASS.",
            "No configuration, account, service, firewall, bootloader or kernel file is modified.",
            "This report does not replace an accredited 等保 assessment or organizational/business review.",
            "TIPC PASS requires absent target net/tipc source and no enabled CONFIG_TIPC; insufficient evidence remains MANUAL.",
        ],
    }
    if args.output:
        atomic_json(args.output, report)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        for item in results:
            print(f"[{item['status']:6}] {item['id']:4} {item['title']}: {item['evidence']}")
        print("SUMMARY " + " ".join(f"{key}={value}" for key, value in report["summary"].items()))
    return 1 if args.strict and counts["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
