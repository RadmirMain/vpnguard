"""VPNGuard 3.0 core module: network."""

import sys
import os
import socket
import json
import subprocess
import time
import argparse
import re
import shutil
import secrets
import urllib.parse
import uuid
import copy
import ipaddress
import grp
import pwd
import struct
import tempfile
import fcntl
import select
import signal
import http.client
import threading
import contextlib
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, Optional, Tuple, List, Callable

from .constants import *
from .system import *
from .gid890_worker import *

def check_port_listening(host: str, port: int, timeout: float = 0.5) -> bool:
    """Check if a TCP port is accepting connections on host."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def query_socks5_ip(host: str, port: int, timeout: float = 2.5) -> Optional[Dict[str, Any]]:
    """Query egress IP through SOCKS5 proxy using curl with multi-mirror fallback."""
    mirrors = [
        ("https://ipinfo.io/json", "ipinfo"),
        ("https://api.ip.sb/geoip", "ipsb"),
        ("https://ifconfig.co/json", "ifconfig"),
    ]
    proc_timeout = max(5.0, float(timeout) + 2.5)
    for url, kind in mirrors:
        try:
            res = subprocess.run(
                ["curl", "-s", "--max-time", str(timeout), "-x", f"socks5h://{host}:{port}", url],
                capture_output=True,
                text=True,
                timeout=proc_timeout,
            )
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout)
                ip_val = data.get("ip")
                if ip_val:
                    if kind == "ipsb":
                        return {
                            "ip": ip_val,
                            "country": data.get("country_code") or data.get("country", "Unknown"),
                            "city": data.get("city", ""),
                            "org": data.get("organization") or data.get("isp", "")
                        }
                    if kind == "ifconfig":
                        return {
                            "ip": ip_val,
                            "country": data.get("country_iso") or data.get("country", "Unknown"),
                            "city": data.get("city", ""),
                            "org": data.get("asn_org", "")
                        }
                    return data
        except Exception:
            continue
    return None


def query_http_proxy_ip(proxy_url: str, timeout: float = 2.5) -> Optional[Dict[str, Any]]:
    """Query egress IP through HTTP proxy using curl with fallback."""
    proc_timeout = max(5.0, float(timeout) + 2.5)
    for url in ("https://ipinfo.io/json", "https://ifconfig.co/json"):
        try:
            res = subprocess.run(
                ["curl", "-s", "--max-time", str(timeout), "-x", proxy_url, url],
                capture_output=True,
                text=True,
                timeout=proc_timeout,
            )
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout)
                if data.get("ip"):
                    if "country_iso" in data and "country" not in data:
                        data["country"] = data["country_iso"]
                    return data
        except Exception:
            continue
    return None


def query_physical_ip(timeout: float = 2.5) -> Optional[Dict[str, Any]]:
    """Query physical IP using curl bound directly to the active physical default interface."""
    iface = _get_physical_default_interface() or "en0"
    proc_timeout = max(5.0, float(timeout) + 2.5)
    try:
        res = subprocess.run(
            ["curl", "-s", "--interface", iface, "--max-time", str(timeout), "https://ipinfo.io/json"],
            capture_output=True,
            text=True,
            timeout=proc_timeout,
        )
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout)
    except Exception:
        pass
    return None


def flush_dns_cache() -> None:
    """Flush macOS mDNSResponder cache so routing/DNS changes take effect immediately."""
    try:
        run_privileged(["dscacheutil", "-flushcache"])
        run_privileged(["killall", "-HUP", "mDNSResponder"])
    except Exception:
        pass


def _get_active_en_interfaces() -> Optional[set]:
    """Return active physical en* interfaces (link active or IPv4 assigned), or None if unavailable."""
    try:
        res = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=3)
        if res.returncode != 0 or not res.stdout.strip():
            return None
        active = set()
        current_dev: Optional[str] = None
        for line in res.stdout.splitlines():
            if line and not line[0].isspace():
                iface = line.split(":", 1)[0].strip()
                current_dev = iface if re.match(r"^en\d+$", iface) else None
            elif current_dev:
                stripped = line.strip()
                if stripped.startswith("status: active") or stripped.startswith("inet "):
                    active.add(current_dev)
        return active
    except Exception:
        return None


def _list_hardware_network_services(active_only: bool = False) -> List[str]:
    """Return enabled macOS network services backed by physical en* interfaces."""
    services: List[str] = []
    active_devs = _get_active_en_interfaces() if active_only else None
    try:
        res = subprocess.run(["networksetup", "-listnetworkserviceorder"], capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return services
        current_svc: Optional[str] = None
        for raw_line in res.stdout.splitlines():
            line = raw_line.strip()
            m_svc = re.match(r"^\(\d+\)\s+(.+)$", line)
            if m_svc:
                name = m_svc.group(1).strip()
                current_svc = None if name.startswith("*") else name
                continue
            if current_svc and "Device:" in line:
                m_dev = re.search(r"Device:\s*([^)]+)\)", line)
                dev = m_dev.group(1).strip() if m_dev else ""
                if re.match(r"^en\d+$", dev):
                    if active_devs is None or dev in active_devs:
                        services.append(current_svc)
                current_svc = None
    except Exception:
        pass
    return services


def _get_service_dns(service: str) -> List[str]:
    """Read configured DNS servers for a network service ([] means DHCP/Empty)."""
    try:
        res = subprocess.run(["networksetup", "-getdnsservers", service], capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return []
        out = res.stdout.strip()
        if not out or "There aren't any DNS Servers" in out:
            return []
        return [line.strip() for line in out.splitlines() if line.strip()]
    except Exception:
        return []


def _set_service_dns(service: str, servers: List[str]) -> bool:
    """Set DNS servers for a network service (or Empty when servers is empty)."""
    args = ["networksetup", "-setdnsservers", service] + (servers if servers else ["Empty"])
    res = run_privileged(args)
    return res.returncode == 0


def sync_system_dns() -> Tuple[bool, str]:
    """
    Backup original DNS servers per hardware service (without overwriting existing backups
    or saving our managed DNS) and point active services to MANAGED_DNS_SERVER (1.1.1.1)
    so mDNSResponder routes through utun99 -> sing-box hijack-dns instead of LAN routers.
    """
    backup: Dict[str, List[str]] = {}
    if os.path.exists(DNS_BACKUP_PATH):
        try:
            with open(DNS_BACKUP_PATH, "r", encoding="utf-8") as f:
                loaded = json.load(f)
                if isinstance(loaded, dict):
                    backup = loaded
        except Exception:
            backup = {}

    services = _list_hardware_network_services(active_only=True)
    updated: List[str] = []
    backup_dirty = False

    for svc in services:
        current = _get_service_dns(svc)
        if svc not in backup and current != [MANAGED_DNS_SERVER] and current != ["172.19.0.2"]:
            backup[svc] = current
            backup_dirty = True
        if current != [MANAGED_DNS_SERVER]:
            if _set_service_dns(svc, [MANAGED_DNS_SERVER]):
                updated.append(svc)

    if backup_dirty or not os.path.exists(DNS_BACKUP_PATH):
        try:
            atomic_write_text(DNS_BACKUP_PATH, json.dumps(backup, indent=2, ensure_ascii=False), mode=0o644)
        except Exception as e:
            return False, f"Failed saving DNS backup: {e}"

    if updated:
        flush_dns_cache()
    return True, f"Synced DNS ({MANAGED_DNS_SERVER}) on: {', '.join(updated) if updated else 'all services up to date'}"


def restore_system_dns() -> Tuple[bool, str]:
    """Restore original DNS servers from dns_backup.json (or Empty on fallback)."""
    backup: Dict[str, List[str]] = {}
    if os.path.exists(DNS_BACKUP_PATH):
        try:
            with open(DNS_BACKUP_PATH, "r", encoding="utf-8") as f:
                loaded = json.load(f)
                if isinstance(loaded, dict):
                    backup = loaded
        except Exception:
            backup = {}

    restored: List[str] = []
    hardware_services = _list_hardware_network_services(active_only=False)
    targets = list(dict.fromkeys(list(backup.keys()) + hardware_services))

    for svc in targets:
        try:
            current = _get_service_dns(svc)
            if svc in backup:
                orig = backup[svc] if isinstance(backup[svc], list) else []
                if current != orig and _set_service_dns(svc, orig):
                    restored.append(svc)
            else:
                if current in ([MANAGED_DNS_SERVER], ["172.19.0.2"]):
                    if _set_service_dns(svc, []):
                        restored.append(svc)
        except Exception:
            continue

    if os.path.exists(DNS_BACKUP_PATH):
        try:
            os.remove(DNS_BACKUP_PATH)
        except Exception:
            pass

    if restored:
        flush_dns_cache()
    return True, f"Restored DNS on: {', '.join(restored) if restored else 'none needed'}"


def format_pf_egress_rule(ips: List[str], port: int) -> str:
    """Validate relay IPs/port and format sub-anchor vpnguard/egress rule."""
    clean_ips: List[str] = []
    for raw_ip in ips:
        ip_str = str(raw_ip).strip()
        if not ip_str:
            continue
        ipaddress.ip_address(ip_str)
        if ip_str not in clean_ips:
            clean_ips.append(ip_str)
    if not clean_ips:
        raise ValueError("No valid relay IP addresses for PF egress rule")
    port_int = int(port)
    if not (1 <= port_int <= 65535):
        raise ValueError(f"Invalid relay port for PF egress rule: {port}")
    ip_block = ", ".join(clean_ips)
    return f"pass out quick proto {{ tcp, udp }} from any to {{ {ip_block} }} port {port_int} group 889 keep state (if-bound)\n"


def write_pf_egress_file(ips: List[str], port: int, target_path: str = PF_EGRESS_FILE) -> str:
    """Write validated PF egress rule to persistent runtime file."""
    rule_text = format_pf_egress_rule(ips, port)
    atomic_write_text(target_path, rule_text, mode=0o644)
    return rule_text


def apply_pf_egress(ips: List[str], port: int) -> Tuple[bool, str]:
    """Persist pf.egress.conf and load it atomically into sub-anchor vpnguard/egress."""
    try:
        write_pf_egress_file(ips, port, PF_EGRESS_FILE)
        res = run_privileged(["pfctl", "-a", "vpnguard/egress", "-f", PF_EGRESS_FILE])
        if res.returncode != 0:
            return False, (res.stderr.strip() or res.stdout.strip() or "pfctl failed")
        return True, "Loaded vpnguard/egress"
    except Exception as e:
        return False, str(e)


def _run_pfctl(args: List[str], timeout: float = 5.0) -> Optional[subprocess.CompletedProcess]:
    """Run pfctl directly as root, or directly via sudo -n when unprivileged (no wasted pre-call)."""
    cmd = (["pfctl"] + args) if os.geteuid() == 0 else (["sudo", "-n", "pfctl"] + args)
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None


def _parse_pf_blocked_packets(lines: List[str]) -> int:
    """Extract total packets blocked by kill-switch rules from `pfctl -s rules -v` output."""
    total_blocked = 0
    is_block_rule = False
    for line in lines:
        s = line.strip()
        if s.startswith("block "):
            is_block_rule = True
        elif is_block_rule and "[ Evaluations:" in s and "Packets:" in s:
            m = re.search(r"Packets:\s*(\d+)", s)
            if m:
                total_blocked += int(m.group(1))
            is_block_rule = False
        elif not s.startswith("["):
            is_block_rule = False
    return total_blocked


def get_pf_status() -> Dict[str, Any]:
    """Check macOS Packet Filter status, main anchor, and sub-anchor vpnguard/egress."""
    status = {
        "enabled": False,
        "main_anchor_linked": False,
        "anchor_loaded": False,
        "rules_count": 0,
        "rules": [],
        "egress_rules": [],
        "blocked_packets": 0,
        "has_group_888": False,
        "has_group_889": False,
        "has_group_890": False,
        "has_global_killswitch": False,
        "exit_table_ips": []
    }

    # 1. Check pf enabled
    res_info = _run_pfctl(["-s", "info"])
    if res_info is not None and res_info.returncode == 0 and "Status: Enabled" in res_info.stdout:
        status["enabled"] = True

    # 2. Check main ruleset contains anchor vpnguard
    res_sr = _run_pfctl(["-sr"])
    if res_sr is not None and res_sr.returncode == 0 and "vpnguard" in res_sr.stdout:
        status["main_anchor_linked"] = True
    elif os.path.exists("/etc/pf.conf"):
        try:
            with open("/etc/pf.conf", "r") as f:
                if 'anchor "vpnguard"' in f.read():
                    status["main_anchor_linked"] = True
        except Exception:
            pass

    # 3. Single `-s rules -v` query covers rules AND blocked packet counters
    res_rules = _run_pfctl(["-a", "vpnguard", "-s", "rules", "-v"])
    if res_rules is not None and res_rules.returncode == 0:
        raw_lines = res_rules.stdout.splitlines()
        status["blocked_packets"] = _parse_pf_blocked_packets(raw_lines)
        lines = [line.strip() for line in raw_lines if line.strip() and not line.strip().startswith("[")]
        status["rules"] = lines
        status["rules_count"] = len(lines)
        status["anchor_loaded"] = len(lines) > 0
        status["has_group_888"] = any("888" in l for l in lines)
        status["has_group_890"] = any("890" in l for l in lines)
        status["has_global_killswitch"] = any("block return out quick" in l for l in lines)

    # 4. Check rules inside sub-anchor vpnguard/egress
    res_egress = _run_pfctl(["-a", "vpnguard/egress", "-s", "rules"])
    if res_egress is not None and res_egress.returncode == 0 and res_egress.stdout.strip():
        eg_lines = [line.strip() for line in res_egress.stdout.strip().split("\n") if line.strip()]
        status["egress_rules"] = eg_lines
        status["rules_count"] += len(eg_lines)
        status["has_group_889"] = any("889" in l and "pass out quick" in l for l in eg_lines)
        found_ips: List[str] = []
        for l in eg_lines:
            for ip_m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", l):
                if ip_m not in found_ips:
                    found_ips.append(ip_m)
        status["exit_table_ips"] = found_ips
    else:
        # Backward compatibility if legacy anchor rules still define GID 889 egress directly
        status["has_group_889"] = any("889" in l and "pass out quick" in l for l in status["rules"])

    return status


def get_pf_blocked_packets() -> int:
    """Extract total packets blocked by kill-switch rules inside anchor vpnguard."""
    res = _run_pfctl(["-a", "vpnguard", "-s", "rules", "-v"])
    if res is None or res.returncode != 0:
        return 0
    return _parse_pf_blocked_packets(res.stdout.splitlines())


def _get_daemon_pid(service_label: str, exact_proc_name: str) -> Optional[int]:
    """Resolve daemon PID via launchctl print first, falling back to exact pgrep -x (never pgrep -f)."""
    try:
        res_lc = subprocess.run(
            ["launchctl", "print", f"system/{service_label}"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res_lc.returncode == 0 and "state = running" in res_lc.stdout:
            m = re.search(r"^\s*pid\s*=\s*(\d+)", res_lc.stdout, re.MULTILINE)
            if m:
                pid_val = int(m.group(1))
                if pid_val > 0:
                    return pid_val
    except Exception:
        pass

    try:
        res = subprocess.run(["pgrep", "-x", exact_proc_name], capture_output=True, text=True, timeout=3)
        if res.returncode == 0 and res.stdout.strip():
            return int(res.stdout.strip().split()[0])
    except Exception:
        pass
    return None


def get_xray_process_status() -> Dict[str, Any]:
    """Inspect dedicated Xray proxy daemon process, user, and group."""
    info: Dict[str, Any] = {
        "running": False,
        "pid": None,
        "user": None,
        "group": None,
        "is_root": False
    }

    try:
        pid_val = _get_daemon_pid("com.vpnguard.xray", "vpnguard-xray")
        if pid_val is not None:
            info["pid"] = pid_val
            info["running"] = True

            res_ps = subprocess.run(["ps", "-o", "user,group,uid,gid", "-p", str(pid_val)], capture_output=True, text=True, timeout=3)
            if res_ps.returncode == 0:
                lines = [l.strip() for l in res_ps.stdout.strip().split("\n") if l.strip()]
                if len(lines) > 1:
                    parts = lines[1].split()
                    if len(parts) >= 4:
                        info["user"] = parts[0]
                        info["group"] = parts[1]
                        uid = int(parts[2])
                        info["is_root"] = (uid == 0)
    except Exception:
        pass

    return info


def get_singbox_process_status() -> Dict[str, Any]:
    """Inspect dedicated sing-box TUN daemon process, user, and group."""
    info: Dict[str, Any] = {
        "running": False,
        "pid": None,
        "user": None,
        "group": None,
        "is_root": False,
        "gid": None
    }
    try:
        pid_val = _get_daemon_pid("com.vpnguard.singbox", "vpnguard-singbox")
        if pid_val is not None:
            info["pid"] = pid_val
            info["running"] = True
            res_ps = subprocess.run(["ps", "-o", "user,group,uid,gid", "-p", str(pid_val)], capture_output=True, text=True, timeout=3)
            if res_ps.returncode == 0:
                lines = [l.strip() for l in res_ps.stdout.strip().split("\n") if l.strip()]
                if len(lines) > 1:
                    parts = lines[1].split()
                    if len(parts) >= 4:
                        info["user"] = parts[0]
                        info["group"] = parts[1]
                        info["is_root"] = (int(parts[2]) == 0)
                        info["gid"] = int(parts[3])
    except Exception:
        pass
    return info


def get_netwatch_process_status() -> Dict[str, Any]:
    """Inspect headless vpnguard-netwatch LaunchDaemon status."""
    pid_val = None
    try:
        pid_val = _get_daemon_pid("com.vpnguard.netwatch", "vpnguard-netwatch")
    except Exception:
        pid_val = None
    return {
        "running": pid_val is not None,
        "pid": pid_val,
    }


def get_utun_status() -> Dict[str, Any]:
    """Inspect active utun interfaces and sing-box assigned IP."""
    info: Dict[str, Any] = {"active": False, "interface": None, "ip": None}
    try:
        res = subprocess.run(["ifconfig", "utun99"], capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            info["active"] = True
            info["interface"] = "utun99"
            for line in res.stdout.splitlines():
                if "inet " in line:
                    parts = line.strip().split()
                    idx = parts.index("inet")
                    info["ip"] = parts[idx + 1]
                    break
        else:
            res_all = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=3)
            cur_if = None
            for line in res_all.stdout.splitlines():
                if line and not line.startswith("\t"):
                    cur_if = line.split(":")[0]
                elif "inet 172.19.0.1" in line:
                    info["active"] = True
                    info["interface"] = cur_if
                    info["ip"] = "172.19.0.1"
                    break
    except Exception:
        pass
    return info


def detect_conflicting_vpn_tunnels(timeout: float = 1.5) -> List[str]:
    """
    Detect active third-party VPN tunnel interfaces (utun*/ppp*/ipsec* excluding utun99)
    that hold IPv4/IPv6 default, split-default, or FakeIP (198.18.0.0/15) routes.
    Ignores IFSCOPE ('I' flag) routes to avoid false positives on system macOS utun* interfaces.
    """
    conflicts: set = set()
    catch_all_v4 = {"default", "0.0.0.0/1", "0/1", "128.0.0.0/1", "128.0/1", "128/1"}
    fakeip_v4 = {"198.18.0.0/15", "198.18/15", "198.18"}
    catch_all_v6 = {"default", "::/1", "8000::/1"}

    for family, targets in (("inet", catch_all_v4 | fakeip_v4), ("inet6", catch_all_v6)):
        try:
            res = subprocess.run(["netstat", "-rn", "-f", family], capture_output=True, text=True, timeout=timeout)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    dest = parts[0].strip()
                    flags = parts[2].strip()
                    netif = parts[-1].strip()
                    if "I" in flags:
                        continue
                    if netif == "utun99" or not netif.startswith(("utun", "ppp", "ipsec")):
                        continue
                    if dest in targets or (family == "inet" and dest.startswith("198.18.")):
                        conflicts.add(netif)
        except Exception:
            pass
    return sorted(conflicts)


def detect_foreign_system_proxies(timeout: float = 1.5) -> List[str]:
    """
    Detect active macOS system proxy settings (via scutil --proxy) that are not VPNGuard
    loopback listeners (127.0.0.1:18088 / 18089), including loopback-PAC URLs.
    """
    findings: List[str] = []
    try:
        res = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=timeout)
        if res.returncode != 0:
            return findings
        kv: Dict[str, str] = {}
        for line in res.stdout.splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                kv[k.strip()] = v.strip()

        def _check_proto(label: str, en_key: str, host_key: str, port_key: str, own_port: str) -> None:
            if kv.get(en_key) == "1":
                h = kv.get(host_key, "")
                p = kv.get(port_key, "")
                if not (h in ("127.0.0.1", "localhost") and p == own_port):
                    findings.append(f"{label} {h}:{p}".strip())

        _check_proto("HTTP", "HTTPEnable", "HTTPProxy", "HTTPPort", "18089")
        _check_proto("HTTPS", "HTTPSEnable", "HTTPSProxy", "HTTPSPort", "18089")
        _check_proto("SOCKS", "SOCKSEnable", "SOCKSProxy", "SOCKSPort", "18088")
        if kv.get("ProxyAutoConfigEnable") == "1":
            pac_url = kv.get("ProxyAutoConfigURLString", "")
            try:
                parsed = urllib.parse.urlparse(pac_url)
                pac_host = (parsed.hostname or "").lower()
                pac_port = str(parsed.port or "")
                if pac_host in ("127.0.0.1", "localhost", "::1") and pac_port not in ("18088", "18089"):
                    findings.append(f"PAC {pac_url}".strip())
            except Exception:
                pass
    except Exception:
        pass
    return findings


def detect_foreign_dns_resolvers(timeout: float = 1.5) -> Tuple[List[str], List[str]]:
    """
    Inspect `scutil --dns` for residual/conflicting DNS resolvers:
    - 198.18.* (FakeIP): hard conflict
    - 127.0.0.1 / ::1 (local resolver): warning only (does not block)
    """
    conflicts: set = set()
    warnings: set = set()
    try:
        res = subprocess.run(["scutil", "--dns"], capture_output=True, text=True, timeout=timeout)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                m = re.match(r"^\s*nameserver\[\d+\]\s*:\s*(\S+)", line)
                if not m:
                    continue
                ip = m.group(1).strip()
                if ip.startswith("198.18."):
                    conflicts.add(ip)
                elif ip in ("127.0.0.1", "::1"):
                    warnings.add(ip)
    except Exception:
        pass
    return sorted(conflicts), sorted(warnings)


def _extract_xray_endpoint(data: Dict[str, Any]) -> Tuple[str, int]:
    """Extract upstream address and port from an Xray JSON config."""
    for out in data.get("outbounds", []):
        proto = out.get("protocol", "").lower()
        tag = out.get("tag", "").lower()
        if proto in ["freedom", "direct", "blackhole"] or tag in ["direct", "block"]:
            continue
        settings = out.get("settings", {})
        vnext = settings.get("vnext", [])
        servers = settings.get("servers", [])
        if vnext and "address" in vnext[0]:
            return str(vnext[0]["address"]).strip(), int(vnext[0].get("port", 443))
        if servers and "address" in servers[0]:
            return str(servers[0]["address"]).strip(), int(servers[0].get("port", 443))
    return "", 443


def get_active_relay_endpoint() -> Tuple[List[str], int]:
    """Retrieve active relay IPv4 list and port from servers.json, xray.json, or pf.egress.conf."""
    if os.path.exists(SERVERS_FILE_PATH):
        try:
            with open(SERVERS_FILE_PATH, "r", encoding="utf-8") as f:
                store = json.load(f)
                active_id = store.get("activeId")
                for s in store.get("servers", []):
                    if s.get("id") == active_id:
                        port = int(s.get("port", 443))
                        resolved = [ip for ip in s.get("resolvedIps", []) if ip]
                        if resolved:
                            valid_ips = []
                            for candidate in resolved:
                                try:
                                    ipaddress.ip_address(candidate)
                                    valid_ips.append(candidate)
                                except ValueError:
                                    valid_ips.extend(resolve_host_ipv4(candidate))
                            if valid_ips:
                                return list(dict.fromkeys(valid_ips)), port
                        host = str(s.get("host", "")).strip()
                        if host:
                            return resolve_host_ipv4(host), port
        except Exception:
            pass

    if os.path.exists(XRAY_CONF_PATH):
        try:
            with open(XRAY_CONF_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                addr, port = _extract_xray_endpoint(data)
                if addr:
                    return resolve_host_ipv4(addr), port
        except Exception:
            pass

    if os.path.exists(PF_EGRESS_FILE):
        try:
            with open(PF_EGRESS_FILE, "r", encoding="utf-8") as f:
                txt = f.read()
                ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", txt)
                m_port = re.search(r"\bport\s+(\d+)\b", txt)
                if ips:
                    return ips, int(m_port.group(1)) if m_port else 443
        except Exception:
            pass

    return [], 443


def get_active_relay_ip() -> str:
    """Retrieve primary active relay IP from active endpoint or metadata."""
    ips, _ = get_active_relay_endpoint()
    if ips:
        return ips[0]
    if os.path.exists(ACTIVE_SERVER_META_PATH):
        try:
            with open(ACTIVE_SERVER_META_PATH, "r", encoding="utf-8") as f:
                meta = json.load(f)
                if meta.get("relayIp"):
                    return str(meta["relayIp"])
        except Exception:
            pass
    return ""


def sync_active_server_metadata(store: Optional[Dict[str, Any]] = None) -> None:
    """Persist non-sensitive active server metadata (0644) for unprivileged status queries."""
    if store is None and os.path.exists(SERVERS_FILE_PATH):
        try:
            with open(SERVERS_FILE_PATH, "r", encoding="utf-8") as f:
                store = json.load(f)
        except Exception:
            return
    if not isinstance(store, dict):
        return
    active_id = store.get("activeId") or None
    active_name = None
    relay_ip = None
    relay_port = 443
    for s in store.get("servers", []):
        if s.get("id") == active_id:
            active_name = s.get("name")
            resolved = s.get("resolvedIps") or []
            relay_ip = resolved[0] if resolved else s.get("host")
            relay_port = int(s.get("port", 443))
            break
    meta = {
        "activeServerId": active_id,
        "activeServerName": active_name,
        "relayIp": relay_ip,
        "relayPort": relay_port
    }
    try:
        atomic_write_text(ACTIVE_SERVER_META_PATH, json.dumps(meta, indent=2, ensure_ascii=False), mode=0o644)
    except Exception:
        pass


def _extract_non_tunnel_interface_ips(ifconfig_output: str) -> Tuple[List[str], List[str]]:
    """Parse ifconfig output and return (ipv4_list, ipv6_list) for physical/non-tunnel interfaces."""
    ipv4s: List[str] = []
    ipv6s: List[str] = []
    current_iface = ""

    for line in ifconfig_output.splitlines():
        if line and not line[0].isspace():
            current_iface = line.split(":", 1)[0].strip()
            continue

        if not current_iface or current_iface.startswith("lo") or current_iface.startswith("utun"):
            continue

        stripped = line.strip()
        if stripped.startswith("inet "):
            parts = stripped.split()
            if len(parts) >= 2:
                raw_ip = parts[1]
                try:
                    addr = ipaddress.ip_address(raw_ip)
                    if addr.version == 4 and not addr.is_loopback and raw_ip not in ipv4s:
                        ipv4s.append(raw_ip)
                except ValueError:
                    pass
        elif stripped.startswith("inet6 "):
            parts = stripped.split()
            if len(parts) >= 2:
                raw_ip = parts[1].split("%", 1)[0]
                try:
                    addr = ipaddress.ip_address(raw_ip)
                    if addr.version == 6 and not addr.is_loopback and not addr.is_link_local and raw_ip not in ipv6s:
                        ipv6s.append(raw_ip)
                except ValueError:
                    pass

    return ipv4s, ipv6s


def _kill_non_tunnel_pf_states() -> None:
    """Best-effort kill of existing PF states on physical interfaces (preserving lo0/utun99)."""
    try:
        res = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return
    except Exception:
        return

    ipv4s, ipv6s = _extract_non_tunnel_interface_ips(res.stdout)
    for ip in ipv4s:
        for cmd in (["pfctl", "-k", ip], ["pfctl", "-k", "0.0.0.0/0", "-k", ip]):
            try:
                subprocess.run(cmd, capture_output=True, timeout=3)
            except Exception:
                pass
    for ip in ipv6s:
        for cmd in (["pfctl", "-k", ip], ["pfctl", "-k", "::/0", "-k", ip]):
            try:
                subprocess.run(cmd, capture_output=True, timeout=3)
            except Exception:
                pass


__all__ = ['_extract_non_tunnel_interface_ips', '_extract_xray_endpoint', '_get_active_en_interfaces', '_get_daemon_pid', '_get_service_dns', '_kill_non_tunnel_pf_states', '_list_hardware_network_services', '_parse_pf_blocked_packets', '_run_pfctl', '_set_service_dns', 'apply_pf_egress', 'check_port_listening', 'detect_conflicting_vpn_tunnels', 'detect_foreign_dns_resolvers', 'detect_foreign_system_proxies', 'flush_dns_cache', 'format_pf_egress_rule', 'get_active_relay_endpoint', 'get_active_relay_ip', 'get_netwatch_process_status', 'get_pf_blocked_packets', 'get_pf_status', 'get_singbox_process_status', 'get_utun_status', 'get_xray_process_status', 'query_http_proxy_ip', 'query_physical_ip', 'query_socks5_ip', 'restore_system_dns', 'sync_active_server_metadata', 'sync_system_dns', 'write_pf_egress_file']
