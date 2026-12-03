"""VPNGuard 3.0 core module: network."""

import ipaddress
import json
import os
import re
import select
import socket
import struct
import subprocess
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from .constants import (
    ACTIVE_SERVER_META_PATH,
    DNS_BACKUP_PATH,
    LAN_ALLOW_JSON_PATH,
    LAN_ALLOW_MAX_HOSTS,
    LAN_ALLOW_TXT_PATH,
    MANAGED_DNS_SERVER,
    PF_EGRESS_FILE,
    SERVERS_FILE_PATH,
    XRAY_CONF_PATH,
)
from .gid890_worker import (
    IP_BOUND_IF_DARWIN,
    _get_physical_default_interface,
    _skip_dns_name,
    resolve_host_ipv4,
)
from .system import (
    atomic_write_text,
    run_privileged,
)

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
        status["has_global_killswitch"] = any(re.fullmatch(r"block return out quick all", l) is not None for l in lines)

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
                    netif = parts[3].strip()
                    if dest.lower() == "destination" or netif.lower() == "netif":
                        continue
                    flags = parts[2].strip()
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


_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def validate_rfc1918_host_ip(raw_ip: Any) -> str:
    """Validate that raw_ip is a single RFC1918 IPv4 address (no CIDR, loopback, link-local, or domains)."""
    if not isinstance(raw_ip, str):
        raise ValueError("Host IP must be a string")
    text = raw_ip.strip()
    if not text or "/" in text or any(ch.isspace() for ch in text):
        raise ValueError(f"Invalid IPv4 host address (CIDR/whitespace forbidden): {raw_ip!r}")
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 address: {text!r}") from exc
    if not any(addr in net for net in _RFC1918_NETWORKS):
        raise ValueError(f"IP address {text} is outside RFC1918 private ranges (10/8, 172.16/12, 192.168/16)")
    return str(addr)


def validate_lan_allow_payload(payload: Any) -> Dict[str, Any]:
    """Strictly validate lan_allow JSON schema ({enabled: bool, hosts: [{ip, label?}]})."""
    if not isinstance(payload, dict):
        raise ValueError("LAN allowlist payload must be a JSON object")
    if "enabled" not in payload or type(payload["enabled"]) is not bool:
        raise ValueError("'enabled' must be a strict boolean (true/false)")
    if "hosts" not in payload or not isinstance(payload["hosts"], list):
        raise ValueError("'hosts' must be a JSON array")
    if len(payload["hosts"]) > LAN_ALLOW_MAX_HOSTS:
        raise ValueError(f"Too many LAN hosts (max {LAN_ALLOW_MAX_HOSTS})")

    normalized_hosts: List[Dict[str, str]] = []
    seen_ips: set = set()
    for idx, item in enumerate(payload["hosts"]):
        if not isinstance(item, dict):
            raise ValueError(f"hosts[{idx}] must be an object")
        ip_str = validate_rfc1918_host_ip(item.get("ip"))
        if ip_str in seen_ips:
            raise ValueError(f"Duplicate LAN host IP: {ip_str}")
        seen_ips.add(ip_str)

        raw_label = item.get("label", "")
        if raw_label is None:
            raw_label = ""
        if not isinstance(raw_label, str):
            raise ValueError(f"hosts[{idx}].label must be a string")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_label):
            raise ValueError(f"hosts[{idx}].label must not contain control characters or newlines")
        label = raw_label.strip()
        if len(label) > 64:
            raise ValueError(f"hosts[{idx}].label exceeds 64 characters")
        normalized_hosts.append({"ip": ip_str, "label": label})

    return {"enabled": payload["enabled"], "hosts": normalized_hosts}


def read_lan_allow_config(json_path: str = LAN_ALLOW_JSON_PATH) -> Dict[str, Any]:
    """Read and validate lan_allow.json; fail-closed to disabled empty list on missing/corrupt file."""
    if not os.path.exists(json_path):
        return {"enabled": False, "hosts": []}
    try:
        with open(json_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        return validate_lan_allow_payload(raw)
    except Exception:
        return {"enabled": False, "hosts": []}


def write_lan_allow_files(
    config: Dict[str, Any],
    json_path: str = LAN_ALLOW_JSON_PATH,
    txt_path: str = LAN_ALLOW_TXT_PATH,
) -> None:
    """Atomically persist lan_allow.json and runtime gid888_lan_allow.txt (0644 root:wheel)."""
    validated = validate_lan_allow_payload(config)
    json_text = json.dumps(validated, indent=2, ensure_ascii=False) + "\n"
    if validated["enabled"] and validated["hosts"]:
        txt_text = "\n".join(h["ip"] for h in validated["hosts"]) + "\n"
    else:
        txt_text = ""
    atomic_write_text(json_path, json_text, mode=0o644)
    atomic_write_text(txt_path, txt_text, mode=0o644)


def get_default_gateway_ip() -> Optional[str]:
    """Detect router/gateway IPv4 on the physical egress interface (never utun99)."""
    iface = _get_physical_default_interface()
    if not iface:
        return None
    try:
        res = subprocess.run(
            ["ipconfig", "getoption", iface, "router"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if res.returncode == 0:
            cand = res.stdout.strip()
            if cand:
                try:
                    addr = ipaddress.IPv4Address(cand)
                    return str(addr)
                except ValueError:
                    pass
    except Exception:
        pass
    try:
        res = subprocess.run(["netstat", "-rn", "-f", "inet"], capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "default" and parts[3].strip() == iface:
                    cand = parts[1].strip()
                    try:
                        addr = ipaddress.IPv4Address(cand)
                        return str(addr)
                    except ValueError:
                        continue
    except Exception:
        pass
    return None


def get_pf_gid888_lan_table_ips(timeout: float = 5.0) -> List[str]:
    """Read current IPv4 addresses loaded in PF table <gid888_lan_allow> under anchor 'vpnguard'."""
    try:
        res = subprocess.run(
            ["pfctl", "-a", "vpnguard", "-t", "gid888_lan_allow", "-T", "show"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if res.returncode != 0:
            return []
        ips: List[str] = []
        for line in res.stdout.splitlines():
            cand = line.strip()
            if not cand:
                continue
            try:
                addr = ipaddress.IPv4Address(cand)
                s = str(addr)
                if s not in ips:
                    ips.append(s)
            except ValueError:
                continue
        return ips
    except Exception:
        return []


def sync_pf_gid888_lan_table(
    txt_path: str = LAN_ALLOW_TXT_PATH,
    kill_removed: bool = True,
    timeout: float = 10.0,
) -> Tuple[bool, str]:
    """Synchronize PF table <gid888_lan_allow> with txt_path and kill states for removed IPs."""
    prev_ips = get_pf_gid888_lan_table_ips(timeout=timeout)
    target_ips: List[str] = []
    if os.path.exists(txt_path):
        try:
            with open(txt_path, "r", encoding="utf-8") as f:
                for line in f:
                    cand = line.strip()
                    if cand:
                        target_ips.append(cand)
        except Exception as exc:
            return False, f"Failed reading {txt_path}: {exc}"

    if target_ips:
        cmd = ["pfctl", "-a", "vpnguard", "-t", "gid888_lan_allow", "-T", "replace", "-f", txt_path]
    else:
        cmd = ["pfctl", "-a", "vpnguard", "-t", "gid888_lan_allow", "-T", "flush"]

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as exc:
        return False, f"pfctl execution failed: {exc}"

    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip() or f"pfctl exited with {res.returncode}"
        return False, err

    if kill_removed:
        target_set = set(target_ips)
        for old_ip in prev_ips:
            if old_ip not in target_set:
                try:
                    subprocess.run(
                        ["pfctl", "-k", "0.0.0.0/0", "-k", old_ip],
                        capture_output=True,
                        text=True,
                        timeout=3,
                    )
                except Exception:
                    pass

    return True, "ok"


_OUI_VENDORS: Dict[str, str] = {
    # Routers & Network
    "50:ff:20": "Keenetic", "28:28:5d": "Keenetic", "e4:18:6b": "Keenetic", "10:7b:44": "Keenetic",
    "94:83:c4": "GL.iNet",
    "50:c7:bf": "TP-Link", "b0:be:76": "TP-Link", "18:d6:c7": "TP-Link", "98:da:c4": "TP-Link",
    "c0:06:c3": "TP-Link", "d8:07:b6": "TP-Link", "ec:08:6b": "TP-Link", "f4:f2:6d": "TP-Link",
    "04:92:26": "Asus", "0c:9d:92": "Asus", "1c:87:2c": "Asus", "2c:fd:a1": "Asus",
    "38:d5:47": "Asus", "50:46:5d": "Asus", "ac:9e:17": "Asus", "f8:32:e4": "Asus",
    "48:8f:5a": "MikroTik", "64:d1:54": "MikroTik", "74:4d:28": "MikroTik", "b8:69:f4": "MikroTik",
    "c4:ad:34": "MikroTik", "cc:2d:e0": "MikroTik", "d4:ca:6d": "MikroTik", "dc:2c:6e": "MikroTik",
    "e4:8d:8c": "MikroTik",
    "04:18:d6": "Ubiquiti", "18:e8:29": "Ubiquiti", "24:5a:4c": "Ubiquiti", "44:d9:e7": "Ubiquiti",
    "68:72:51": "Ubiquiti", "74:83:c2": "Ubiquiti", "78:8a:20": "Ubiquiti", "80:2a:a8": "Ubiquiti",
    "b4:fb:e4": "Ubiquiti", "f0:9f:c2": "Ubiquiti",
    # Apple
    "00:03:93": "Apple", "00:1b:63": "Apple", "00:25:00": "Apple", "28:cf:e9": "Apple",
    "3c:15:c2": "Apple", "40:6c:8f": "Apple", "60:f8:1d": "Apple", "70:56:81": "Apple",
    "88:66:5a": "Apple", "a4:83:e7": "Apple", "ac:bc:32": "Apple", "bc:52:b7": "Apple",
    "d0:81:7a": "Apple", "f0:18:98": "Apple", "f4:5c:89": "Apple",
    # Xiaomi
    "04:cf:8c": "Xiaomi", "14:f6:5a": "Xiaomi", "28:6c:07": "Xiaomi", "34:ce:00": "Xiaomi",
    "50:64:2b": "Xiaomi", "64:09:80": "Xiaomi", "74:23:44": "Xiaomi", "78:11:dc": "Xiaomi",
    "8c:be:be": "Xiaomi", "9c:99:a0": "Xiaomi", "f0:b4:29": "Xiaomi", "f8:a4:5f": "Xiaomi",
    # Espressif (ESP32 / ESP8266)
    "18:fe:34": "Espressif", "24:0a:c4": "Espressif", "24:6f:28": "Espressif", "30:ae:a4": "Espressif",
    "3c:71:bf": "Espressif", "40:f5:20": "Espressif", "48:3f:da": "Espressif", "5c:cf:7f": "Espressif",
    "60:01:94": "Espressif", "7c:9e:bd": "Espressif", "84:0d:8e": "Espressif", "84:cc:a8": "Espressif",
    "94:b9:7e": "Espressif", "a4:cf:12": "Espressif", "ac:67:b2": "Espressif", "b4:e6:2d": "Espressif",
    "bc:dd:c2": "Espressif", "c4:4f:33": "Espressif", "cc:50:e3": "Espressif", "dc:4f:22": "Espressif",
    "ec:fa:bc": "Espressif", "f4:cf:a2": "Espressif",
    # Raspberry Pi
    "28:cd:c1": "Raspberry Pi", "b8:27:eb": "Raspberry Pi", "d8:3a:dd": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    # TV Boxes / SoCs (Amlogic / Rockchip)
    "00:1e:c0": "Amlogic", "0c:c6:55": "Amlogic", "10:d0:7a": "Amlogic", "20:59:a0": "Rockchip",
    "30:4a:26": "Rockchip", "90:0e:b3": "Amlogic", "c8:ff:28": "Amlogic",
    # Samsung / LG / Sony / Synology
    "00:16:32": "Samsung", "00:26:5d": "Samsung", "18:3a:2d": "Samsung", "38:01:95": "Samsung",
    "50:01:bb": "Samsung", "60:57:c8": "Samsung", "84:25:db": "Samsung", "94:35:0a": "Samsung",
    "bc:14:85": "Samsung", "cc:07:ab": "Samsung", "e4:7c:f9": "Samsung",
    "00:1c:62": "LG", "00:e0:91": "LG", "10:68:3f": "LG", "34:4d:f7": "LG",
    "64:99:5d": "LG", "a8:23:fe": "LG", "c4:36:6c": "LG",
    "00:13:a9": "Sony", "00:1a:80": "Sony", "04:5d:4b": "Sony", "30:17:c8": "Sony",
    "54:42:49": "Sony", "70:9e:29": "Sony", "ac:9b:0a": "Sony", "f8:46:1c": "Sony",
    "00:11:32": "Synology", "90:09:d0": "Synology",
}

_DISCOVERY_MDNS_SERVICES = (
    "_services._dns-sd._udp.local",
    "_googlecast._tcp.local",
    "_airplay._tcp.local",
    "_companion-link._tcp.local",
    "_http._tcp.local",
    "_ssh._tcp.local",
    "_smb._tcp.local",
    "_ipp._tcp.local",
    "_adb._tcp.local",
    "_workstation._tcp.local",
)

_DISCOVERY_TCP_PORTS: Tuple[Tuple[int, str], ...] = (
    (5555, "ADB"),
    (8008, "Cast"),
    (8009, "Cast"),
    (22, "SSH"),
    (80, "Web"),
    (443, "Web"),
)

_ARP_LINE_RE = re.compile(
    r"^\S+\s+\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]+|\(incomplete\))\b"
)


def normalize_mac_address(raw_mac: str) -> Optional[str]:
    """Normalize macOS arp MAC output (e.g. '6:42:5:1:9e:f6') to zero-padded lowercase aa:bb:cc:dd:ee:ff."""
    text = (raw_mac or "").strip().lower()
    if not text or text == "(incomplete)":
        return None
    parts = text.split(":")
    if len(parts) != 6:
        return None
    norm_parts: List[str] = []
    for part in parts:
        if not part or len(part) > 2:
            return None
        try:
            val = int(part, 16)
        except ValueError:
            return None
        norm_parts.append(f"{val:02x}")
    mac = ":".join(norm_parts)
    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return None
    return mac


def lookup_mac_vendor(mac: Optional[str]) -> Optional[str]:
    """Resolve vendor from normalized MAC OUI prefix, flagging randomized (locally administered) MACs."""
    if not mac:
        return None
    try:
        first_byte = int(mac[:2], 16)
    except ValueError:
        return None
    if first_byte & 0x02:
        return "Private MAC"
    return _OUI_VENDORS.get(mac[:8])


def parse_arp_table_output(arp_output: str, local_ip: Optional[str] = None) -> Dict[str, str]:
    """Parse `arp -a -n -i <iface>` output into {rfc1918_ip: normalized_mac}, filtering invalid/incomplete entries."""
    result: Dict[str, str] = {}
    for line in (arp_output or "").splitlines():
        m = _ARP_LINE_RE.match(line.strip())
        if not m:
            continue
        ip_str, mac_raw = m.group(1), m.group(2)
        if local_ip and ip_str == local_ip:
            continue
        try:
            ip_valid = validate_rfc1918_host_ip(ip_str)
        except ValueError:
            continue
        mac_norm = normalize_mac_address(mac_raw)
        if not mac_norm:
            continue
        result[ip_valid] = mac_norm
    return result


def compute_capped_ipv4_scan_subnet(local_ip: str, netmask: str) -> Tuple[ipaddress.IPv4Network, List[str]]:
    """Compute local IPv4 network clamped to at most /24 around local_ip, returning (network, target_hosts)."""
    iface_net = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
    if iface_net.prefixlen < 24:
        scan_net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
    else:
        scan_net = iface_net
    hosts: List[str] = []
    for addr in scan_net.hosts():
        ip_str = str(addr)
        if ip_str == local_ip:
            continue
        try:
            hosts.append(validate_rfc1918_host_ip(ip_str))
        except ValueError:
            continue
    return scan_net, hosts


def _get_interface_ipv4_and_mask(iface: str) -> Tuple[Optional[str], Optional[str]]:
    """Read IPv4 address and subnet mask for a physical interface without touching external network."""
    local_ip: Optional[str] = None
    netmask: Optional[str] = None
    try:
        res_ip = subprocess.run(["ipconfig", "getifaddr", iface], capture_output=True, text=True, timeout=2)
        if res_ip.returncode == 0:
            cand = res_ip.stdout.strip()
            local_ip = validate_rfc1918_host_ip(cand)
    except Exception:
        local_ip = None

    if local_ip:
        try:
            res_mask = subprocess.run(
                ["ipconfig", "getoption", iface, "subnet_mask"],
                capture_output=True,
                text=True,
                timeout=2,
            )
            if res_mask.returncode == 0 and res_mask.stdout.strip():
                netmask = str(ipaddress.IPv4Address(res_mask.stdout.strip()))
        except Exception:
            netmask = None

    if not local_ip or not netmask:
        try:
            res_ifc = subprocess.run(["ifconfig", iface], capture_output=True, text=True, timeout=2)
            if res_ifc.returncode == 0:
                m = re.search(
                    r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})\s+netmask\s+0x([0-9a-fA-F]{8})\b",
                    res_ifc.stdout,
                )
                if m:
                    local_ip = validate_rfc1918_host_ip(m.group(1))
                    netmask = str(ipaddress.IPv4Address(int(m.group(2), 16)))
        except Exception:
            pass

    return local_ip, netmask


def _build_mdns_qu_query(qnames: Tuple[str, ...], qtype: int = 12) -> bytes:
    """Build a standard mDNS query packet with QU bit (0x8000) set in QCLASS for unicast replies."""
    header = struct.pack("!HHHHHH", 0, 0x0000, len(qnames), 0, 0, 0)
    questions: List[bytes] = []
    for name in qnames:
        labels = [p.encode("utf-8") for p in name.strip(".").split(".") if p]
        qname_bytes = b"".join(bytes([len(lbl)]) + lbl for lbl in labels) + b"\x00"
        questions.append(qname_bytes + struct.pack("!HH", qtype, 0x8001))  # QCLASS = IN | QU
    return header + b"".join(questions)


def _read_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    """Decode a DNS NAME (handling RFC 1035 compression pointers) and return (name, next_offset)."""
    labels: List[str] = []
    cur = offset
    next_offset: Optional[int] = None
    hops = 0
    n = len(packet)
    while cur < n and hops < 32:
        length = packet[cur]
        if length == 0:
            if next_offset is None:
                next_offset = cur + 1
            return ".".join(labels), next_offset
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= n:
                raise ValueError("Truncated DNS pointer")
            if next_offset is None:
                next_offset = cur + 2
            cur = ((length & 0x3F) << 8) | packet[cur + 1]
            hops += 1
            continue
        cur += 1
        if cur + length > n:
            raise ValueError("Truncated DNS label")
        labels.append(packet[cur:cur + length].decode("utf-8", errors="replace"))
        cur += length
        hops += 1
    raise ValueError("Malformed DNS name")


def parse_mdns_response_names(packet: bytes, source_ip: Optional[str] = None) -> Dict[str, str]:
    """Extract {ipv4: clean_local_hostname} from an mDNS response packet (Answer + Additional RRs)."""
    if len(packet) < 12:
        return {}
    _, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    if (flags & 0x8000) == 0:
        return {}
    offset = 12
    try:
        for _ in range(qdcount):
            offset = _skip_dns_name(packet, offset) + 4
            if offset > len(packet):
                return {}
        total_rrs = ancount + nscount + arcount
        names_by_ip: Dict[str, str] = {}
        srv_targets: List[str] = []
        for _ in range(total_rrs):
            rr_name, offset = _read_dns_name(packet, offset)
            if offset + 10 > len(packet):
                break
            rtype, _, _, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
            offset += 10
            if offset + rdlength > len(packet):
                break
            rdata_start = offset
            offset += rdlength
            if rtype == 1 and rdlength == 4:
                ip_str = socket.inet_ntoa(packet[rdata_start:rdata_start + 4])
                clean = rr_name.rstrip(".")
                if clean.lower().endswith(".local"):
                    clean = clean[:-6]
                if clean and ip_str not in names_by_ip:
                    try:
                        valid_ip = validate_rfc1918_host_ip(ip_str)
                        names_by_ip[valid_ip] = clean
                    except ValueError:
                        pass
            elif rtype == 33 and rdlength >= 6:
                try:
                    target, _ = _read_dns_name(packet, rdata_start + 6)
                    clean_target = target.rstrip(".")
                    if clean_target.lower().endswith(".local"):
                        clean_target = clean_target[:-6]
                    if clean_target:
                        srv_targets.append(clean_target)
                except ValueError:
                    pass
        if source_ip and source_ip not in names_by_ip and srv_targets:
            try:
                valid_src = validate_rfc1918_host_ip(source_ip)
                names_by_ip[valid_src] = srv_targets[0]
            except ValueError:
                pass
        return names_by_ip
    except Exception:
        return {}


def _discover_mdns_names(
    if_index: Optional[int],
    local_ip: str,
    timeout: float = 0.85,
) -> Dict[str, str]:
    """Send direct UDP mDNS PTR queries with QU bit (0x8000) and collect unicast responses."""
    names_by_ip: Dict[str, str] = {}
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setblocking(False)
        if if_index:
            sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF_DARWIN, struct.pack("I", if_index))
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        except OSError:
            pass
        sock.bind((local_ip, 0))
        packet = _build_mdns_qu_query(_DISCOVERY_MDNS_SERVICES, qtype=12)
        sock.sendto(packet, ("224.0.0.251", 5353))

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            readable, _, _ = select.select([sock], [], [], remaining)
            if not readable:
                break
            while True:
                try:
                    data, addr = sock.recvfrom(4096)
                except BlockingIOError:
                    break
                except OSError:
                    break
                src_ip = addr[0] if addr else None
                for ip_str, host in parse_mdns_response_names(data, source_ip=src_ip).items():
                    if ip_str != local_ip and ip_str not in names_by_ip:
                        names_by_ip[ip_str] = host
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return names_by_ip


def _wake_subnet_via_udp(target_ips: List[str], if_index: Optional[int]) -> None:
    """Send non-blocking UDP probes to trigger kernel ARP resolution across the /24 subnet."""
    if not target_ips:
        return
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setblocking(False)
        if if_index:
            sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF_DARWIN, struct.pack("I", if_index))
        for ip in target_ips:
            try:
                sock.sendto(b"", (ip, 9))
            except OSError:
                continue
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _probe_tcp_services_for_hosts(
    ips: List[str],
    if_index: Optional[int],
    timeout: float = 0.15,
) -> Dict[str, List[str]]:
    """Probe common local service ports on discovered live IPs in parallel."""
    if not ips:
        return {}
    capped_ips = ips[:64]

    def _check_one(target_ip: str, port: int, label: str) -> Tuple[str, Optional[str]]:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            if if_index:
                sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF_DARWIN, struct.pack("I", if_index))
            sock.connect((target_ip, port))
            return target_ip, label
        except OSError:
            return target_ip, None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    services_by_ip: Dict[str, List[str]] = {ip: [] for ip in capped_ips}
    tasks = [(ip, port, label) for ip in capped_ips for port, label in _DISCOVERY_TCP_PORTS]
    with ThreadPoolExecutor(max_workers=min(32, max(1, len(tasks)))) as pool:
        for ip_str, label in pool.map(lambda item: _check_one(*item), tasks):
            if label and label not in services_by_ip[ip_str]:
                services_by_ip[ip_str].append(label)
    return services_by_ip


def build_suggested_device_label(
    *,
    is_gateway: bool,
    hostname: Optional[str],
    vendor: Optional[str],
    services: List[str],
) -> str:
    """Build a concise human-readable label for a discovered LAN device."""
    real_vendor = vendor if (vendor and vendor != "Private MAC") else None
    if is_gateway:
        return f"Роутер ({real_vendor})" if real_vendor else "Роутер"
    if hostname:
        if "ADB" in services and "tv" not in hostname.lower():
            return f"{hostname} (ADB)"
        return hostname
    if "ADB" in services:
        return f"Android TV ({real_vendor})" if real_vendor else "Android TV (ADB)"
    if "Cast" in services:
        return f"Smart TV ({real_vendor})" if real_vendor else "Smart TV (Cast)"
    if real_vendor:
        if "SSH" in services:
            return f"{real_vendor} (SSH)"
        return real_vendor
    if services:
        return ", ".join(services)
    if vendor == "Private MAC":
        return "Устройство (Private MAC)"
    return ""


def discover_lan_devices() -> Dict[str, Any]:
    """Read-only discovery of local RFC1918 Wi-Fi/LAN devices on the physical egress interface."""
    iface = _get_physical_default_interface() or "en0"
    local_ip, netmask = _get_interface_ipv4_and_mask(iface)
    gateway_ip = get_default_gateway_ip()
    if gateway_ip:
        try:
            gateway_ip = validate_rfc1918_host_ip(gateway_ip)
        except ValueError:
            gateway_ip = None

    if not local_ip or not netmask:
        devices: List[Dict[str, Any]] = []
        if gateway_ip:
            devices.append({
                "ip": gateway_ip,
                "mac": None,
                "hostname": None,
                "vendor": None,
                "services": [],
                "suggested_label": "Роутер",
                "is_gateway": True,
            })
        return {
            "interface": iface,
            "subnet": None,
            "devices": devices,
        }

    scan_net, target_ips = compute_capped_ipv4_scan_subnet(local_ip, netmask)
    try:
        if_index = socket.if_nametoindex(iface)
    except OSError:
        if_index = None

    # 1. Trigger ARP resolution via fast non-blocking UDP sweep + parallel mDNS QU discovery
    _wake_subnet_via_udp(target_ips, if_index)
    mdns_names = _discover_mdns_names(if_index, local_ip, timeout=0.85)

    # 2. Read kernel ARP table for this interface
    arp_map: Dict[str, str] = {}
    try:
        res_arp = subprocess.run(
            ["arp", "-a", "-n", "-i", iface],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if res_arp.returncode == 0:
            arp_map = parse_arp_table_output(res_arp.stdout, local_ip=local_ip)
    except Exception:
        arp_map = {}

    # 3. Merge unique RFC1918 IPs (gateway + ARP + mDNS)
    all_ips_set = set(arp_map.keys()) | set(mdns_names.keys())
    if gateway_ip and gateway_ip != local_ip:
        all_ips_set.add(gateway_ip)

    ordered_ips = sorted(all_ips_set, key=lambda ip: (ip != gateway_ip, int(ipaddress.IPv4Address(ip))))

    # 4. Fast parallel TCP service probe on live hosts
    services_map = _probe_tcp_services_for_hosts(ordered_ips, if_index, timeout=0.15)

    devices_out: List[Dict[str, Any]] = []
    for ip_str in ordered_ips:
        mac = arp_map.get(ip_str)
        vendor = lookup_mac_vendor(mac)
        hostname = mdns_names.get(ip_str)
        services = services_map.get(ip_str, [])
        is_gw = bool(gateway_ip and ip_str == gateway_ip)
        devices_out.append({
            "ip": ip_str,
            "mac": mac,
            "hostname": hostname,
            "vendor": vendor,
            "services": services,
            "suggested_label": build_suggested_device_label(
                is_gateway=is_gw,
                hostname=hostname,
                vendor=vendor,
                services=services,
            ),
            "is_gateway": is_gw,
        })

    return {
        "interface": iface,
        "subnet": str(scan_net),
        "devices": devices_out,
    }


__all__ = ['_extract_non_tunnel_interface_ips', '_extract_xray_endpoint', '_get_active_en_interfaces', '_get_daemon_pid', '_get_service_dns', '_kill_non_tunnel_pf_states', '_list_hardware_network_services', '_parse_pf_blocked_packets', '_run_pfctl', '_set_service_dns', 'apply_pf_egress', 'build_suggested_device_label', 'check_port_listening', 'compute_capped_ipv4_scan_subnet', 'detect_conflicting_vpn_tunnels', 'detect_foreign_dns_resolvers', 'detect_foreign_system_proxies', 'discover_lan_devices', 'flush_dns_cache', 'format_pf_egress_rule', 'get_active_relay_endpoint', 'get_active_relay_ip', 'get_default_gateway_ip', 'get_netwatch_process_status', 'get_pf_blocked_packets', 'get_pf_gid888_lan_table_ips', 'get_pf_status', 'get_singbox_process_status', 'get_utun_status', 'get_xray_process_status', 'lookup_mac_vendor', 'normalize_mac_address', 'parse_arp_table_output', 'parse_mdns_response_names', 'query_http_proxy_ip', 'query_physical_ip', 'query_socks5_ip', 'read_lan_allow_config', 'restore_system_dns', 'sync_active_server_metadata', 'sync_pf_gid888_lan_table', 'sync_system_dns', 'validate_lan_allow_payload', 'validate_rfc1918_host_ip', 'write_lan_allow_files', 'write_pf_egress_file']
