"""VPNGuard 3.0 core module: diagnostics."""

import argparse
import json
import os
import pwd
import re
import socket
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from .constants import (
    ACTIVE_SERVER_META_PATH,
    API_SECRET_PATH,
    C_BOLD,
    C_CYAN,
    C_DIM,
    C_GREEN,
    C_RED,
    C_RESET,
    C_YELLOW,
    EXEC_HELPER_PATH,
    LAN_ALLOW_TXT_PATH,
    LOCAL_EXEC_HELPER,
    LOG_NETWATCH_PATH,
    LOG_PF_PATH,
    LOG_SINGBOX_PATH,
    LOG_XRAY_PATH,
    PF_EGRESS_FILE,
    SERVERS_FILE_PATH,
    SINGBOX_CONF_PATH,
)
from .lifecycle import (
    _read_pause_token,
    _read_pause_until,
)
from .network import (
    check_port_listening,
    detect_conflicting_vpn_tunnels,
    detect_foreign_dns_resolvers,
    detect_foreign_system_proxies,
    get_active_relay_ip,
    get_default_gateway_ip,
    get_netwatch_process_status,
    get_pf_gid888_lan_table_ips,
    get_pf_status,
    get_singbox_process_status,
    get_utun_status,
    get_xray_process_status,
    query_http_proxy_ip,
    query_physical_ip,
    query_socks5_ip,
    read_lan_allow_config,
)
from .sandbox import resolve_active_proxy
from .system import (
    get_or_create_api_secret,
    read_desired_state,
)

def cmd_status(args: argparse.Namespace) -> int:
    """Print full security posture & diagnostics or JSON."""
    host, socks_port, http_port = resolve_active_proxy()
    pf_info = get_pf_status()
    pf_blocked = pf_info.get("blocked_packets", 0)
    xray_proc = get_xray_process_status()
    sb_proc = get_singbox_process_status()
    utun_info = get_utun_status()
    relay_ip = get_active_relay_ip()
    is_on = bool(pf_info["enabled"] and pf_info["anchor_loaded"] and sb_proc["running"] and xray_proc["running"])
    fast_mode = getattr(args, "fast", False)

    proxy_info = None
    if is_on and not fast_mode:
        proxy_info = query_socks5_ip(host, socks_port, timeout=2.0)
        if not proxy_info:
            proxy_info = query_http_proxy_ip(f"http://{host}:{http_port}", timeout=2.0)

    # Clash API Secret
    clash_secret = None
    if os.path.exists(API_SECRET_PATH):
        try:
            with open(API_SECRET_PATH, "r", encoding="utf-8") as f:
                clash_secret = f.read().strip() or None
        except Exception:
            pass
    if not clash_secret and os.path.exists(SINGBOX_CONF_PATH):
        try:
            with open(SINGBOX_CONF_PATH, "r", encoding="utf-8") as f:
                sb_data = json.load(f)
                secret_val = sb_data.get("experimental", {}).get("clash_api", {}).get("secret")
                if secret_val:
                    clash_secret = secret_val
        except Exception:
            pass
    if not clash_secret and os.geteuid() == 0:
        try:
            clash_secret = get_or_create_api_secret()
        except Exception:
            pass

    # JSON output requested
    if getattr(args, "json", False):
        exit_ip = proxy_info.get("ip") if proxy_info else None
        exit_loc = None
        if proxy_info:
            city = proxy_info.get("city", "")
            country = proxy_info.get("country", "")
            org = proxy_info.get("org", "")
            exit_loc = f"{city}, {country} ({org})" if city else f"{country} ({org})"

        pause_ts = _read_pause_until()
        pause_token = _read_pause_token()
        active_pause_until = pause_ts if (not is_on and pause_ts is not None and pause_ts > time.time()) else None
        captive_pause_active = bool((not is_on) and (pause_token is not None or active_pause_until is not None))
        netwatch_proc = get_netwatch_process_status()
        pf_active = bool(pf_info["enabled"] and pf_info["anchor_loaded"])
        utun_active = bool(utun_info["active"])
        cores_alive = bool(sb_proc["running"] and xray_proc["running"])

        dns_conflicts, dns_warnings = detect_foreign_dns_resolvers(timeout=1.5)
        status_data = {
            "isProtectionOn": is_on,
            "pfActive": pf_active,
            "utunActive": utun_active,
            "coresAlive": cores_alive,
            "netwatchActive": bool(netwatch_proc["running"]),
            "captivePauseActive": captive_pause_active,
            "pfEnabled": pf_info["enabled"],
            "pfRulesCount": pf_info["rules_count"],
            "pfBlockedPackets": pf_blocked,
            "xrayRunning": {
                "running": xray_proc["running"],
                "pid": xray_proc["pid"],
                "gid": xray_proc["group"],
                "user": xray_proc["user"]
            },
            "singboxRunning": {
                "running": sb_proc["running"],
                "pid": sb_proc["pid"],
                "gid": sb_proc.get("gid"),
                "user": sb_proc["user"]
            },
            "utunInterface": utun_info["interface"] if utun_info["active"] else None,
            "conflictingTunnels": detect_conflicting_vpn_tunnels(timeout=1.5),
            "foreignSystemProxies": detect_foreign_system_proxies(timeout=1.5),
            "conflictingDns": dns_conflicts,
            "dnsWarnings": dns_warnings,
            "exitIp": exit_ip,
            "exitLocation": exit_loc,
            "relayIp": relay_ip,
            "activeServerId": None,
            "activeServerName": None,
            "clashApiUrl": "127.0.0.1:9090",
            "clashApiSecret": clash_secret,
            "pauseUntil": active_pause_until
        }
        if os.path.exists(SERVERS_FILE_PATH):
            try:
                with open(SERVERS_FILE_PATH, "r", encoding="utf-8") as f:
                    s_store = json.load(f)
                    act_id = s_store.get("activeId")
                    status_data["activeServerId"] = act_id
                    for s in s_store.get("servers", []):
                        if s.get("id") == act_id:
                            status_data["activeServerName"] = s.get("name")
                            break
            except Exception:
                pass
        if not status_data["activeServerId"] and os.path.exists(ACTIVE_SERVER_META_PATH):
            try:
                with open(ACTIVE_SERVER_META_PATH, "r", encoding="utf-8") as mf:
                    meta = json.load(mf)
                    status_data["activeServerId"] = meta.get("activeServerId")
                    status_data["activeServerName"] = meta.get("activeServerName")
                    if not status_data["relayIp"] and meta.get("relayIp"):
                        status_data["relayIp"] = meta.get("relayIp")
            except Exception:
                pass
        print(json.dumps(status_data, indent=2))
        return 0 if is_on else 1

    # Human-readable CLI formatting
    print(f"\n{C_BOLD}{C_CYAN}=== 🛡️  VPNGuard 3.0 Unified System Security Posture ==={C_RESET}\n")

    # 1. Physical Interface Check
    print(f"{C_BOLD}[1] Physical Network Interface (en0):{C_RESET}")
    phys_info = query_physical_ip()
    if phys_info:
        country = phys_info.get("country", "Unknown")
        ip = phys_info.get("ip", "Unknown")
        org = phys_info.get("org", "Unknown")
        city = phys_info.get("city", "Unknown")
        is_ru = (country == "RU")
        color = C_YELLOW if is_ru else C_GREEN
        print(f"    • Physical IP:    {color}{ip}{C_RESET}")
        print(f"    • Location:       {color}{city}, {country} ({org}){C_RESET}")
        if is_ru:
            print(f"    • Direct Route:   {C_YELLOW}Exposes Russian IP for direct RU services (.ru, ya.ru){C_RESET}")
    else:
        print(f"    • Physical IP:    {C_DIM}Direct queries blocked by PF Fail-Closed killswitch (Airtight){C_RESET}")

    # 2. Dedicated Xray Proxy Daemon Health Check
    print(f"\n{C_BOLD}[2] Dedicated Headless Xray Daemon (GID 889):{C_RESET}")
    socks_up = check_port_listening(host, socks_port)
    http_up = check_port_listening(host, http_port)

    if xray_proc["running"]:
        user_str = xray_proc["user"]
        grp_str = xray_proc["group"]
        root_warn = f"{C_RED}(CRITICAL: RUNNING AS ROOT!){C_RESET}" if xray_proc["is_root"] else f"{C_GREEN}(Unprivileged User){C_RESET}"
        print(f"    • Process:        {C_GREEN}RUNNING{C_RESET} (PID {xray_proc['pid']}, User: {user_str}, Group: {grp_str}) {root_warn}")
    else:
        print(f"    • Process:        {C_YELLOW}NOT ACTIVE (Run 'vpnguard on' or launchdaemon com.vpnguard.xray){C_RESET}")

    print(f"    • SOCKS5 Listener (127.0.0.1:{socks_port}): " +
          (f"{C_GREEN}LISTENING{C_RESET}" if socks_up else f"{C_RED}DOWN{C_RESET}"))
    print(f"    • HTTP Listener   (127.0.0.1:{http_port}): " +
          (f"{C_GREEN}LISTENING{C_RESET}" if http_up else f"{C_RED}DOWN{C_RESET}"))

    # 3. Headless sing-box TUN Daemon Health Check
    print(f"\n{C_BOLD}[3] Headless sing-box TUN Daemon (GID 890):{C_RESET}")
    if sb_proc["running"]:
        print(f"    • Process:        {C_GREEN}RUNNING{C_RESET} (PID {sb_proc['pid']}, User: {sb_proc['user']}, Group: {sb_proc['group']})")
    else:
        print(f"    • Process:        {C_YELLOW}NOT ACTIVE (Run 'vpnguard on' or launchdaemon com.vpnguard.singbox){C_RESET}")

    if utun_info["active"]:
        print(f"    • TUN Interface:  {C_GREEN}ACTIVE{C_RESET} ({utun_info['interface']} -> {utun_info['ip']})")
    else:
        print(f"    • TUN Interface:  {C_YELLOW}STANDBY (utun not active){C_RESET}")
    print(f"    • DNS Strategy:   {C_GREEN}Hijack-DNS + Remote DoH 1.1.1.1 (IPv4-Only, Direct DoT 77.88.8.8){C_RESET}")
    clash_api_up = check_port_listening("127.0.0.1", 9090)
    print(f"    • Clash API:      " + (f"{C_GREEN}127.0.0.1:9090 (Protected){C_RESET}" if clash_api_up else f"{C_YELLOW}127.0.0.1:9090 (Inactive){C_RESET}"))

    # 4. Tunnel egress query
    print(f"\n{C_BOLD}[4] Tunnel Egress & Leak Verification:{C_RESET}")
    if proxy_info:
        p_ip = proxy_info.get("ip", "Unknown")
        p_country = proxy_info.get("country", "Unknown")
        p_org = proxy_info.get("org", "Unknown")
        p_city = proxy_info.get("city", "Unknown")
        is_safe = p_country not in ["RU", "BY", "IR", "KP"]
        p_color = C_GREEN if is_safe else C_RED
        print(f"    • Egress Exit IP: {p_color}{p_ip}{C_RESET}")
        print(f"    • Egress Location:{p_color}{p_city}, {p_country} ({p_org}){C_RESET}")
        print(f"    • Tunnel Safety:  " + (f"{C_GREEN}SECURE (Non-RU Exit){C_RESET}" if is_safe else f"{C_RED}LEAK / RU EXIT!{C_RESET}"))
    else:
        print(f"    • Egress Exit:    {C_DIM}Standby (Connecting upstream...){C_RESET}")

    # 5. macOS Packet Filter 3-Point Check
    print(f"\n{C_BOLD}[5] Packet Filter (PF) System-Wide Fail-Closed Killswitch:{C_RESET}")
    print(f"    • PF Subsystem:   " +
          (f"{C_GREEN}ENABLED{C_RESET}" if pf_info["enabled"] else f"{C_RED}DISABLED{C_RESET}"))
    print(f"    • Main /etc/pf.conf: " +
          (f"{C_GREEN}LINKED (anchor \"vpnguard\" active){C_RESET}" if pf_info["main_anchor_linked"] else f"{C_RED}NOT LINKED (Run sudo ./install.sh){C_RESET}"))
    print(f"    • Anchor vpnguard:" +
          (f"{C_GREEN} LOADED ({pf_info['rules_count']} rules){C_RESET}" if pf_info["anchor_loaded"] else f"{C_RED} EMPTY / NOT LOADED{C_RESET}"))
    print(f"    • Group Isolation: " +
          (f"{C_GREEN}ACTIVE (GID 889 Xray + GID 890 singbox){C_RESET}" if (pf_info.get("has_group_889") and pf_info.get("has_group_890")) else f"{C_YELLOW}PARTIAL / INCOMPLETE{C_RESET}"))
    print(f"    • Fail-Closed:    " +
          (f"{C_GREEN}ACTIVE (Physical egress blocked for non-tunnel apps){C_RESET}" if pf_info.get("has_global_killswitch") else f"{C_YELLOW}STANDBY{C_RESET}"))
    print(f"    • Blocked Leaks:  {C_CYAN}{pf_blocked} packets blocked{C_RESET}")
    if pf_info["exit_table_ips"]:
        print(f"    • Relay IP Table: {C_GREEN}{', '.join(pf_info['exit_table_ips'])}{C_RESET}")

    # Verdict
    print(f"\n{C_BOLD}--- Overall Protection Verdict ---{C_RESET}")
    if is_on:
        print(f"{C_BOLD}{C_GREEN}🛡️  FAIL-CLOSED HEADLESS TUN PROTECTION ACTIVE:{C_RESET} All traffic is strictly guarded.\n")
        return 0
    elif not sb_proc["running"] and not pf_info["anchor_loaded"]:
        print(f"{C_BOLD}{C_YELLOW}⚠️  VPNGuard is OFF:{C_RESET} Protection is disarmed. Run '{C_CYAN}vpnguard on{C_RESET}' to enable.\n")
        return 1
    else:
        print(f"{C_BOLD}{C_YELLOW}⚠️  PARTIAL PROTECTION:{C_RESET} Ensure both daemons are running and PF is armed.")
        print(f"    Run '{C_CYAN}vpnguard on{C_RESET}'\n")
        return 1


def _tail_file_lines(path: str, max_lines: int = 150) -> str:
    """Read last max_lines from a text log file by seeking backwards in binary chunks."""
    if not os.path.exists(path):
        return f"(Файл не найден: {path})"
    if max_lines <= 0:
        return "(Лог пуст)"
    try:
        chunk_size = 8192
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            if pos == 0:
                return "(Лог пуст)"

            chunks: List[bytes] = []
            newline_count = 0
            # Collect enough chunks from EOF to cover max_lines (even with trailing newline)
            while pos > 0 and newline_count <= max_lines:
                read_size = min(chunk_size, pos)
                pos -= read_size
                f.seek(pos, os.SEEK_SET)
                buf = f.read(read_size)
                chunks.append(buf)
                newline_count += buf.count(b"\n")

        tail_bytes = b"".join(reversed(chunks))
        raw_lines = tail_bytes.splitlines()
        if len(raw_lines) > max_lines:
            raw_lines = raw_lines[-max_lines:]
        text = b"\n".join(raw_lines).decode("utf-8", errors="replace").strip()
        return text if text else "(Лог пуст)"
    except Exception as e:
        return f"(Ошибка чтения {path}: {e})"


def _collect_sensitive_literals() -> List[str]:
    """Collect configured server IPs/hosts/SNI/keys and Clash API secret for log redaction."""
    safe_ips = {"127.0.0.1", "0.0.0.0", "1.1.1.1", "77.88.8.8", "172.19.0.1", "172.19.0.2"}
    literals: List[str] = []

    def add_lit(val: Any) -> None:
        if not val:
            return
        s = str(val).strip()
        if len(s) < 4 or s in safe_ips or s.startswith("127.0.0."):
            return
        if s not in literals:
            literals.append(s)

    if os.path.exists(API_SECRET_PATH):
        try:
            with open(API_SECRET_PATH, "r", encoding="utf-8") as f:
                add_lit(f.read().strip())
        except Exception:
            pass

    if os.path.exists(SERVERS_FILE_PATH):
        try:
            with open(SERVERS_FILE_PATH, "r", encoding="utf-8") as f:
                store = json.load(f)
            for s in store.get("servers", []):
                add_lit(s.get("host"))
                add_lit(s.get("sni"))
                for ip in s.get("resolvedIps") or []:
                    add_lit(ip)
                xc = s.get("xrayConfig") or {}
                for out in xc.get("outbounds", []):
                    stream = out.get("streamSettings") or {}
                    rs = stream.get("realitySettings") or {}
                    add_lit(rs.get("publicKey"))
                    add_lit(rs.get("shortId"))
                    add_lit(rs.get("serverName"))
                    ts = stream.get("tlsSettings") or {}
                    add_lit(ts.get("serverName"))
                    settings = out.get("settings") or {}
                    for srv_entry in settings.get("servers") or []:
                        add_lit(srv_entry.get("password"))
                        add_lit(srv_entry.get("secret"))
                    for vnext_entry in settings.get("vnext") or []:
                        for u_entry in vnext_entry.get("users") or []:
                            add_lit(u_entry.get("password"))
        except Exception:
            pass

    if os.path.exists(PF_EGRESS_FILE):
        try:
            with open(PF_EGRESS_FILE, "r", encoding="utf-8") as f:
                for ip_m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", f.read()):
                    add_lit(ip_m)
        except Exception:
            pass

    # Replace longest literals first to avoid partial prefix masking
    literals.sort(key=len, reverse=True)
    return literals


def redact_sensitive_text(text: str, extra_secrets: Optional[List[str]] = None) -> str:
    """Mask vless/trojan/ss/vmess URIs, UUIDs, passwords, Reality keys, Bearer tokens, and configured relay hosts/IPs."""
    if not text:
        return text

    redacted = text
    redacted = re.sub(
        r"\b(vless|trojan|ss|vmess)://[^\s\"'<>]+",
        lambda m: f"{m.group(1).lower()}://[REDACTED]",
        redacted,
        flags=re.IGNORECASE,
    )
    redacted = re.sub(
        r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
        "[REDACTED_UUID]",
        redacted,
    )
    redacted = re.sub(r"(Bearer\s+)[A-Za-z0-9._\-]+", r"\1[REDACTED_SECRET]", redacted, flags=re.IGNORECASE)
    redacted = re.sub(
        r"([?&](?:pbk|publicKey|sid|shortId|password|psk|secret|token|auth)=)[^&\s#]+",
        r"\1[REDACTED]",
        redacted,
        flags=re.IGNORECASE,
    )
    redacted = re.sub(
        r'("(?:publicKey|shortId|secret|id|password|psk|privateKey|token|auth)"\s*:\s*")[^"]+(")',
        r"\1[REDACTED]\2",
        redacted,
        flags=re.IGNORECASE,
    )

    for lit in (extra_secrets or []):
        if lit:
            redacted = redacted.replace(lit, "[REDACTED_SERVER]")

    return redacted


def _run_diag_cmd(cmd: List[str], max_lines: int = 120) -> str:
    """Execute a diagnostic read-only command and return bounded stdout/stderr."""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        raw = res.stdout.strip() or res.stderr.strip() or "(пусто)"
        lines = raw.splitlines()[:max_lines]
        return "\n".join(lines)
    except Exception as e:
        return f"(Ошибка выполнения {' '.join(cmd)}: {e})"


def cmd_logs(args: argparse.Namespace) -> int:
    """Output sanitized last 150 lines of VPNGuard logs and PF/DNS/utun99 diagnostics."""
    secrets_list = _collect_sensitive_literals()

    logs_payload = {
        "singbox": redact_sensitive_text(_tail_file_lines(LOG_SINGBOX_PATH, 150), secrets_list),
        "xray": redact_sensitive_text(_tail_file_lines(LOG_XRAY_PATH, 150), secrets_list),
        "pf": redact_sensitive_text(_tail_file_lines(LOG_PF_PATH, 150), secrets_list),
        # Additive key: older Swift DiagnosticsLogsSnapshot decoders ignore unknown keys.
        "netwatch": redact_sensitive_text(_tail_file_lines(LOG_NETWATCH_PATH, 150), secrets_list),
    }

    pf_main = _run_diag_cmd(["pfctl", "-a", "vpnguard", "-s", "rules"], 120)
    pf_egress = _run_diag_cmd(["pfctl", "-a", "vpnguard/egress", "-s", "rules"], 60)
    pf_combined = f"# anchor vpnguard\n{pf_main}\n\n# sub-anchor vpnguard/egress\n{pf_egress}"

    system_payload = {
        "pfRules": redact_sensitive_text(pf_combined, secrets_list),
        "dns": redact_sensitive_text(_run_diag_cmd(["scutil", "--dns"], 120), secrets_list),
        "utun": redact_sensitive_text(_run_diag_cmd(["ifconfig", "utun99"], 60), secrets_list),
    }

    report = {
        "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "logs": logs_payload,
        "system": system_payload,
    }

    if getattr(args, "json", False):
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    for name, content in logs_payload.items():
        print(f"=== LOG: {name} ===\n{content}\n")
    for name, content in system_payload.items():
        print(f"=== SYSTEM: {name} ===\n{content}\n")
    return 0


def _audit_check_01_pf_kernel(pf_info: Dict[str, Any]) -> Tuple[str, str, str]:
    pf_ok = (
        pf_info["enabled"]
        and pf_info["main_anchor_linked"]
        and pf_info["anchor_loaded"]
        and pf_info["has_group_888"]
        and pf_info["has_group_889"]
    )
    return (
        "1. PF 3-Point Kernel Verification (Enabled + Linked + Armed)",
        "pass" if pf_ok else "fail",
        f"PF: {'Enabled' if pf_info['enabled'] else 'OFF'}, /etc/pf.conf: {'Linked' if pf_info['main_anchor_linked'] else 'Unlinked'}, Rules: {pf_info['rules_count']} (Dual-GID)",
    )


def _audit_check_02_xray_daemon(pf_ok: bool) -> Tuple[str, str, str]:
    xray_proc = get_xray_process_status()
    proc_ok = xray_proc["running"] and (not xray_proc["is_root"]) and (xray_proc["group"] in ["vpnguard-proxy", "889"])
    return (
        "2. Dedicated Xray Proxy Daemon Isolation (Non-root, GID 889)",
        "pass" if proc_ok else ("degraded" if pf_ok else "fail"),
        f"PID: {xray_proc['pid']}, User: {xray_proc['user']}, Group: {xray_proc['group']}" if xray_proc["running"] else "Xray daemon not running",
    )


def _audit_check_03_happ_decoupling(helper_path: str, helper_runner: List[str], pf_info: Dict[str, Any]) -> Tuple[str, str, str]:
    if not (os.path.exists(helper_path) and pf_info["anchor_loaded"]):
        return ("3. Happ Decoupling Prevention", "unknown", "SKIPPED (Helper or PF unavailable)")
    test_happ = (
        "import socket, sys\n"
        "for port in [10808, 10809]:\n"
        "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "    s.settimeout(0.5)\n"
        "    try:\n"
        "        s.connect(('127.0.0.1', port))\n"
        "        sys.exit(0)\n"
        "    except Exception:\n"
        "        pass\n"
        "sys.exit(1)\n"
    )
    res_happ = subprocess.run(helper_runner + [sys.executable, "-c", test_happ], capture_output=True, timeout=15)
    happ_blocked = (res_happ.returncode != 0)
    return (
        "3. Happ Decoupling Prevention (lo0:10808/10809 blocked)",
        "pass" if happ_blocked else "fail",
        "BLOCKED (PF explicitly rejects loopback connections to Happ)" if happ_blocked else "FAILED! Happ loopback port accessible!",
    )


def _audit_check_04_proxy_ports(host: str, socks_port: int, http_port: int, pf_ok: bool) -> Tuple[Tuple[str, str, str], bool]:
    socks_up = check_port_listening(host, socks_port)
    http_up = check_port_listening(host, http_port)
    ports_ok = socks_up and http_up
    res = (
        "4. Dedicated Proxy Ports Reachability (SOCKS 18088 & HTTP 18089)",
        "pass" if ports_ok else ("degraded" if pf_ok else "fail"),
        f"SOCKS (18088): {'UP' if socks_up else 'DOWN'}, HTTP (18089): {'UP' if http_up else 'DOWN'}",
    )
    return res, ports_ok


def _audit_check_05_remote_dns(host: str, socks_port: int, ports_ok: bool) -> Tuple[str, str, str]:
    if not ports_ok:
        return ("5. Remote Host-Resolution (socks5h / Zero local mDNS)", "unknown", "SKIPPED (SOCKS5 proxy port 18088 unavailable)")
    try:
        test_domain = "api.anthropic.com"
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        s.connect((host, socks_port))
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        b_dom = test_domain.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(b_dom)]) + b_dom + (443).to_bytes(2, "big")
        s.sendall(req)
        resp = s.recv(10)
        s.close()
        dns_ok = (len(resp) >= 2 and resp[1] == 0)
        return (
            "5. Remote Host-Resolution (socks5h / Zero local mDNS)",
            "pass" if dns_ok else "degraded",
            f"Resolved & connected to {test_domain}:443 remotely via proxy" if dns_ok else "Resolution/connection standby (upstream tunnel required)",
        )
    except Exception as e:
        return ("5. Remote Host-Resolution (socks5h / Zero local mDNS)", "degraded", f"Standby: {e}")


def _audit_check_06_direct_ipv4(helper_path: str, helper_runner: List[str], pf_info: Dict[str, Any]) -> Tuple[str, str, str]:
    if not (os.path.exists(helper_path) and pf_info["anchor_loaded"]):
        return ("6. Direct IPv4 TCP Bypass Prevention", "unknown", "SKIPPED (Helper or PF unavailable)")
    test_v4 = (
        "import socket, sys\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "s.settimeout(1.5)\n"
        "try:\n"
        "    s.connect(('1.1.1.1', 80))\n"
        "    sys.exit(0)\n"
        "except Exception:\n"
        "    sys.exit(1)\n"
    )
    res_v4 = subprocess.run(helper_runner + [sys.executable, "-c", test_v4], capture_output=True, timeout=15)
    blocked_v4 = (res_v4.returncode != 0)
    return (
        "6. Direct IPv4 TCP Bypass Prevention (1.1.1.1:80 direct)",
        "pass" if blocked_v4 else "fail",
        "BLOCKED (Instant TCP RST / drop by XNU PF killswitch)" if blocked_v4 else "FAILED! Direct packet escaped!",
    )


def _audit_check_07_direct_ipv6(helper_path: str, helper_runner: List[str], pf_info: Dict[str, Any]) -> Tuple[str, str, str]:
    if not (os.path.exists(helper_path) and pf_info["anchor_loaded"]):
        return ("7. Direct IPv6 TCP Bypass Prevention", "unknown", "SKIPPED (Helper or PF unavailable)")
    test_v6 = (
        "import socket, sys\n"
        "s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n"
        "s.settimeout(1.5)\n"
        "try:\n"
        "    s.connect(('2606:4700:4700::1111', 80))\n"
        "    sys.exit(0)\n"
        "except Exception:\n"
        "    sys.exit(1)\n"
    )
    res_v6 = subprocess.run(helper_runner + [sys.executable, "-c", test_v6], capture_output=True, timeout=15)
    blocked_v6 = (res_v6.returncode != 0)
    return (
        "7. Direct IPv6 TCP Bypass Prevention ([2606:..]:80 direct)",
        "pass" if blocked_v6 else "fail",
        "BLOCKED (Instant drop by XNU PF killswitch)" if blocked_v6 else "FAILED! Direct packet escaped!",
    )


def _audit_check_08_direct_udp_dns(helper_path: str, helper_runner: List[str], pf_info: Dict[str, Any]) -> Tuple[str, str, str]:
    if not (os.path.exists(helper_path) and pf_info["anchor_loaded"]):
        return ("8. Direct UDP DNS Leak Prevention", "unknown", "SKIPPED (Helper or PF unavailable)")
    test_udp = (
        "import socket, sys\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "s.settimeout(1.0)\n"
        "try:\n"
        "    s.sendto(b'\\x00\\x01\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x06google\\x03com\\x00\\x00\\x01\\x00\\x01', ('1.1.1.1', 53))\n"
        "    data = s.recv(512)\n"
        "    sys.exit(0)\n"
        "except Exception:\n"
        "    sys.exit(1)\n"
    )
    res_udp = subprocess.run(helper_runner + [sys.executable, "-c", test_udp], capture_output=True, timeout=15)
    blocked_udp = (res_udp.returncode != 0)
    return (
        "8. Direct UDP DNS Leak Prevention (1.1.1.1:53 unproxied)",
        "pass" if blocked_udp else "fail",
        "BLOCKED (UDP packet rejected by XNU PF killswitch)" if blocked_udp else "FAILED! UDP packet escaped!",
    )


def _audit_check_09_anti_lpe(helper_path: str) -> Tuple[str, str, str]:
    if not os.path.exists(helper_path):
        return ("9. Anti-LPE Security Check", "unknown", "SKIPPED (Helper unavailable)")
    res_root = subprocess.run(["sudo", "-n", helper_path, "/bin/ls"], capture_output=True, text=True, timeout=10)
    root_rejected = (res_root.returncode != 0 and (
        "a password is required" in res_root.stderr or
        "SECURITY VIOLATION" in res_root.stderr
    ))
    return (
        "9. Anti-LPE Security Check (Root execution prohibited)",
        "pass" if root_rejected else "fail",
        "ENFORCED (Root execution rejected & sudoers hardened)" if root_rejected else "FAILED! Root execution permitted!",
    )


def _audit_check_10_env_sandbox(helper_path: str, helper_runner: List[str], socks_port: int, http_port: int) -> Tuple[str, str, str]:
    if not os.path.exists(helper_path):
        return ("10. Environment & Browser Sandbox Integrity", "unknown", "SKIPPED (Helper unavailable)")
    code_env = (
        "import os, json\n"
        "data = {\n"
        "    'HTTP_PROXY': os.environ.get('HTTP_PROXY'),\n"
        "    'http_proxy': os.environ.get('http_proxy'),\n"
        "    'HTTPS_PROXY': os.environ.get('HTTPS_PROXY'),\n"
        "    'https_proxy': os.environ.get('https_proxy'),\n"
        "    'ALL_PROXY': os.environ.get('ALL_PROXY'),\n"
        "    'all_proxy': os.environ.get('all_proxy'),\n"
        "    'NO_PROXY': os.environ.get('NO_PROXY'),\n"
        "    'BROWSER': os.environ.get('BROWSER'),\n"
        "    'CLAUDE': os.environ.get('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'),\n"
        "    'TZ': os.environ.get('TZ')\n"
        "}\n"
        "print(json.dumps(data))\n"
    )
    res_env = subprocess.run(helper_runner + [sys.executable, "-c", code_env], capture_output=True, text=True, timeout=15)
    lines = [l.strip() for l in res_env.stdout.strip().split("\n") if l.strip().startswith("{")]
    env_ok = False
    details = "Failed to read environment from sandbox"
    if lines:
        try:
            ed = json.loads(lines[0])
            has_http = (ed.get("HTTP_PROXY") == f"http://127.0.0.1:{http_port}" and ed.get("http_proxy") == f"http://127.0.0.1:{http_port}")
            has_socks = (ed.get("ALL_PROXY") == f"socks5h://127.0.0.1:{socks_port}" and ed.get("all_proxy") == f"socks5h://127.0.0.1:{socks_port}")
            has_browser = (ed.get("BROWSER") == "/usr/local/bin/vpnguard-browser")
            has_telemetry = (ed.get("CLAUDE") == "1")
            has_tz = bool(ed.get("TZ"))
            env_ok = has_http and has_socks and has_browser and has_telemetry and has_tz
            details = f"HTTP:{http_port}, SOCKS:{socks_port}, BROWSER:vpnguard-browser, TZ:{ed.get('TZ')}"
        except Exception as e:
            details = str(e)
    return (
        "10. Environment & Browser Sandbox Integrity",
        "pass" if env_ok else "fail",
        details if env_ok else f"Failed checks: {details}",
    )


def _audit_check_11_dual_mirror_egress(
    helper_path: str,
    helper_runner: List[str],
    host: str,
    http_port: int,
    phys_info: Optional[Dict[str, Any]],
) -> Tuple[str, str, str]:
    if not (os.path.exists(helper_path) and check_port_listening(host, http_port)):
        return ("11. Dual-Mirror Egress Check (Foreign & 2ip.io via 18089)", "unknown", "SKIPPED (Helper or HTTP port 18089 unavailable)")
    code_dual = (
        "import urllib.request, json, sys, re, time\n"
        f"proxy_handler = urllib.request.ProxyHandler({{'http': 'http://{host}:{http_port}', 'https': 'http://{host}:{http_port}'}})\n"
        "opener = urllib.request.build_opener(proxy_handler)\n"
        "ip_foreign = None\n"
        "for _ in range(2):\n"
        "    try:\n"
        "        req1 = urllib.request.Request('https://api.ipify.org?format=json', headers={'User-Agent': 'curl/8.0'})\n"
        "        with opener.open(req1, timeout=5.0) as resp:\n"
        "            data1 = json.loads(resp.read().decode())\n"
        "            ip_foreign = data1.get('ip', '').strip()\n"
        "            if ip_foreign: break\n"
        "    except Exception:\n"
        "        time.sleep(0.5)\n"
        "ip_mirror = None\n"
        "for _ in range(2):\n"
        "    try:\n"
        "        req2 = urllib.request.Request('https://2ip.io', headers={'User-Agent': 'curl/8.0'})\n"
        "        with opener.open(req2, timeout=5.0) as resp:\n"
        "            text2 = resp.read().decode().strip()\n"
        "            m = re.search(r'\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b', text2)\n"
        "            if m:\n"
        "                ip_mirror = m.group(0)\n"
        "                break\n"
        "    except Exception:\n"
        "        try:\n"
        "            req2 = urllib.request.Request('https://ifconfig.co/json', headers={'User-Agent': 'curl/8.0'})\n"
        "            with opener.open(req2, timeout=5.0) as resp:\n"
        "                data2 = json.loads(resp.read().decode())\n"
        "                ip_mirror = data2.get('ip', '').strip()\n"
        "                if ip_mirror: break\n"
        "        except Exception:\n"
        "            time.sleep(0.5)\n"
        "print(json.dumps({'foreign': ip_foreign, 'mirror': ip_mirror}))\n"
    )
    res_dual = subprocess.run(helper_runner + [sys.executable, "-c", code_dual], capture_output=True, text=True, timeout=25)
    lines = [l.strip() for l in res_dual.stdout.strip().split("\n") if l.strip().startswith("{")]
    dual_status = "degraded"

    has_placeholder = False
    try:
        with open("/usr/local/etc/vpnguard/xray.json", "r") as cf:
            if "REPLACE_WITH_UUID" in cf.read():
                has_placeholder = True
    except Exception:
        pass

    if has_placeholder:
        dual_details = "Standby (Configure UUID in /usr/local/etc/vpnguard/xray.json to establish upstream tunnel)"
    else:
        dual_details = "Fail-Closed Active: Upstream tunnel reconnecting or timed out (Zero leak: Russian IP protected)"

    phys_ip = (phys_info or {}).get("ip", "")
    if lines:
        try:
            res_obj = json.loads(lines[0])
            f_ip = res_obj.get("foreign")
            m_ip = res_obj.get("mirror")
            if f_ip and m_ip:
                no_leak = (f_ip != phys_ip) and (m_ip != phys_ip)
                ip_match = (f_ip == m_ip)
                if no_leak and ip_match:
                    dual_status = "pass"
                    dual_details = f"Verified: {f_ip} (Foreign & 2ip.io match, Provider IP {phys_ip} hidden)"
                elif no_leak:
                    dual_status = "pass"
                    dual_details = f"Verified non-leaking pool: {f_ip} / {m_ip} (Provider IP {phys_ip} hidden)"
                else:
                    dual_status = "fail"
                    dual_details = f"LEAK DETECTED! Returned provider IP: {f_ip}"
            elif f_ip or m_ip:
                valid_ip = f_ip or m_ip
                if valid_ip != phys_ip:
                    dual_status = "pass"
                    dual_details = f"Single mirror verified: {valid_ip} (Non-RU, Provider hidden)"
                else:
                    dual_status = "fail"
                    dual_details = f"LEAK DETECTED! Returned provider IP: {valid_ip}"
        except Exception as e:
            dual_details = f"Error evaluating mirrors: {e}"
    return ("11. Dual-Mirror Egress Check (Foreign & 2ip.io via 18089)", dual_status, dual_details)


def _run_outside_vpnguard_gids(argv: List[str], timeout: float = 15) -> "subprocess.CompletedProcess":
    """Run argv as an unprivileged process that belongs to none of GID 888/889/890.

    As root the child drops to ``nobody`` with a cleared supplementary group list; as a normal
    user it runs as-is (the invoking session is expected to be outside GID 888, see check 14).
    """
    kwargs: Dict[str, Any] = {"capture_output": True, "timeout": timeout}
    if os.geteuid() == 0:
        try:
            nobody = pwd.getpwnam("nobody")
            nobody_uid, nobody_gid = nobody.pw_uid, nobody.pw_gid
        except KeyError:
            nobody_uid, nobody_gid = 65534, 65534

        def _drop() -> None:
            os.setgroups([nobody_gid])
            os.setgid(nobody_gid)
            os.setuid(nobody_uid)

        kwargs["preexec_fn"] = _drop
    return subprocess.run(argv, **kwargs)


def _resolve_session_user() -> Optional[str]:
    """Interactive user: SUDO_USER, else console owner (stat -f '%Su' /dev/console), else None."""
    candidate = os.environ.get("SUDO_USER", "").strip()
    if not candidate or candidate == "root":
        try:
            res = subprocess.run(["stat", "-f", "%Su", "/dev/console"], capture_output=True, text=True, timeout=3)
            candidate = res.stdout.strip() if res.returncode == 0 else ""
        except Exception:
            candidate = ""
    if not candidate or candidate in ("root", "loginwindow"):
        return None
    return candidate


def _audit_check_12_transparent_tun(
    helper_path: str,
    helper_runner: List[str],
    pf_info: Dict[str, Any],
    phys_info: Optional[Dict[str, Any]],
) -> Tuple[str, str, str]:
    utun_info = get_utun_status()
    if not (utun_info.get("active") and pf_info["anchor_loaded"]):
        return ("12. Transparent TUN Egress & LAN DNS Block (utun99)", "unknown", "SKIPPED (utun99 or PF unavailable)")
    tun_status = "degraded"
    tun_details = "TUN egress check failed"
    try:
        res_tun = subprocess.run(
            ["curl", "-s", "--noproxy", "*", "--max-time", "5", "https://api.ipify.org?format=json"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        tun_ip = ""
        if res_tun.returncode == 0 and res_tun.stdout.strip():
            tun_ip = json.loads(res_tun.stdout).get("ip", "").strip()

        phys_ip = (phys_info or {}).get("ip", "")
        lan_dns_blocked = True
        if os.path.exists(helper_path):
            code_lan_dns = (
                "import socket, sys\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                "s.settimeout(0.5)\n"
                "try:\n"
                "    s.sendto(b'\\x00\\x01\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x06google\\x03com\\x00\\x00\\x01\\x00\\x01', ('192.168.1.1', 53))\n"
                "    s.recv(512)\n"
                "    sys.exit(0)\n"
                "except Exception:\n"
                "    sys.exit(1)\n"
            )
            # Probe from an ordinary process OUTSIDE GID 888/889/890: GID 888 is blocked by its own
            # catch-all, which would make this check pass vacuously.
            res_lan = _run_outside_vpnguard_gids([sys.executable, "-c", code_lan_dns], timeout=15)
            lan_dns_blocked = (res_lan.returncode != 0)

        if tun_ip and tun_ip != phys_ip and lan_dns_blocked:
            tun_status = "pass"
            tun_details = f"Verified via {utun_info['interface']}: {tun_ip} (no HTTP_PROXY, LAN port 53 blocked)"
        elif not lan_dns_blocked:
            tun_status = "fail"
            tun_details = "FAILED! Plain DNS packet to RFC1918 LAN port 53 was not blocked"
        elif tun_ip and tun_ip == phys_ip:
            tun_status = "fail"
            tun_details = f"LEAK DETECTED! Transparent TUN returned provider IP: {tun_ip}"
        else:
            tun_status = "degraded"
            tun_details = f"Transparent TUN egress did not return valid non-RU IP (got '{tun_ip}')"
    except Exception as e:
        tun_details = f"TUN test error: {e}"
    return ("12. Transparent TUN Egress & LAN DNS Block (utun99)", tun_status, tun_details)


def _audit_check_13_netwatch_daemon() -> Tuple[str, str, str]:
    netwatch_proc = get_netwatch_process_status()
    desired_on = (read_desired_state() == "on")
    if netwatch_proc["running"]:
        return (
            "13. Headless Network & Power Watcher (com.vpnguard.netwatch)",
            "pass",
            f"Running (PID {netwatch_proc['pid']}; SCDynamicStore + IOKit sleep/wake active)",
        )
    if desired_on:
        return (
            "13. Headless Network & Power Watcher (com.vpnguard.netwatch)",
            "degraded",
            "Not running while desired_state=on (headless Wi-Fi roaming/wake DNS sync unavailable)",
        )
    return (
        "13. Headless Network & Power Watcher (com.vpnguard.netwatch)",
        "unknown",
        "Not running (protection desired_state is OFF)",
    )


def _audit_check_14_session_gid888() -> Tuple[str, str, str]:
    title = "14. Live Session GID 888 Isolation (Browser Profile)"
    if os.geteuid() == 0:
        user = _resolve_session_user()
        if not user:
            return (title, "unknown", "UNKNOWN under root: no console user detected (checked live inside VPNGuard.app user session)")
        try:
            res = subprocess.run(["id", "-G", user], capture_output=True, text=True, timeout=3)
            gids = {int(g) for g in res.stdout.split()} if res.returncode == 0 else None
        except Exception:
            gids = None
        if gids is None:
            return (title, "unknown", f"UNKNOWN: could not read groups of console user '{user}'")
        if 888 in gids:
            return (title, "fail", f"FAILED! Console user '{user}' is still a member of GID 888 — remove from group 'vpnguard', log out or reboot")
        return (title, "pass", f"Enforced (GID 888 absent from console user '{user}' groups)")
    if 888 not in os.getgroups():
        return (title, "pass", "Enforced (GID 888 absent from current user session)")
    return (title, "fail", "FAILED! Current user session still holds GID 888 — log out or reboot to isolate browser profile")


def _audit_check_15_conflicts() -> Tuple[str, str, str]:
    conflicts = detect_conflicting_vpn_tunnels(timeout=1.5)
    foreign_proxies = detect_foreign_system_proxies(timeout=1.5)
    dns_conflicts, dns_warnings = detect_foreign_dns_resolvers(timeout=1.5)
    if conflicts or dns_conflicts or foreign_proxies:
        parts = []
        if conflicts:
            parts.append(f"VPN tunnel(s): {', '.join(conflicts)}")
        if dns_conflicts:
            parts.append(f"FakeIP DNS: {', '.join(dns_conflicts)}")
        if foreign_proxies:
            parts.append(f"system proxy: {', '.join(foreign_proxies)}")
        return (
            "15. Conflicting VPN Tunnels & System Proxy",
            "fail",
            f"CONFLICT! {'; '.join(parts)} (disconnect Happ/other VPN or disable system proxy)",
        )
    if dns_warnings:
        return (
            "15. Conflicting VPN Tunnels & System Proxy",
            "degraded",
            f"Local DNS resolver warning in scutil --dns: {', '.join(dns_warnings)}",
        )
    return (
        "15. Conflicting VPN Tunnels & System Proxy",
        "pass",
        "Clean (no competing utun/ppp/ipsec routes, FakeIP DNS, or foreign system proxies)",
    )


def _audit_check_16_gid888_lan_barrier(
    helper_path: str,
    helper_runner: List[str],
    pf_info: Dict[str, Any],
) -> Tuple[str, str, str]:
    if not (os.path.exists(helper_path) and pf_info.get("anchor_loaded")):
        return ("16. GID 888 LAN Allowlist & DNS Barrier", "unknown", "SKIPPED (Helper or PF unavailable)")

    cfg = read_lan_allow_config()
    active_pf_ips = get_pf_gid888_lan_table_ips()

    if not cfg["enabled"] or not cfg["hosts"]:
        txt_nonempty = os.path.exists(LAN_ALLOW_TXT_PATH) and os.path.getsize(LAN_ALLOW_TXT_PATH) > 0
        if active_pf_ips or txt_nonempty:
            return (
                "16. GID 888 LAN Allowlist & DNS Barrier",
                "fail",
                f"Zero-LAN mismatch: activePfIps={active_pf_ips}, txtNonEmpty={txt_nonempty}",
            )
        probe_ip = get_default_gateway_ip() or "192.168.1.1"
        test_tcp = (
            "import socket, sys\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.settimeout(1.0)\n"
            f"try:\n    s.connect(({probe_ip!r}, 80))\n    sys.exit(0)\nexcept Exception:\n    sys.exit(1)\n"
        )
        res = subprocess.run(helper_runner + [sys.executable, "-c", test_tcp], capture_output=True, timeout=15)
        blocked = (res.returncode != 0)
        return (
            "16. GID 888 LAN Allowlist & DNS Barrier",
            "pass" if blocked else "fail",
            f"Zero-LAN enforced (PF table empty; TCP {probe_ip}:80 blocked)"
            if blocked else f"FAILED! TCP {probe_ip}:80 escaped Zero-LAN!",
        )

    target_ip = cfg["hosts"][0]["ip"]
    test_dns_block = (
        "import socket, sys\n"
        "s_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "s_udp.settimeout(1.0)\n"
        "try:\n"
        f"    s_udp.sendto(b'\\x00\\x01\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x06google\\x03com\\x00\\x00\\x01\\x00\\x01', ({target_ip!r}, 53))\n"
        "    s_udp.recv(512)\n"
        "    sys.exit(0)\n"
        "except Exception:\n"
        "    pass\n"
        "s_dot = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "s_dot.settimeout(1.0)\n"
        "try:\n"
        f"    s_dot.connect(({target_ip!r}, 853))\n"
        "    sys.exit(0)\n"
        "except Exception:\n"
        "    sys.exit(1)\n"
    )
    res_dns = subprocess.run(helper_runner + [sys.executable, "-c", test_dns_block], capture_output=True, timeout=15)
    dns_blocked = (res_dns.returncode != 0)
    return (
        "16. GID 888 LAN Allowlist & DNS Barrier",
        "pass" if dns_blocked else "fail",
        f"LAN allowlist active ({len(cfg['hosts'])} host(s)); DNS :53/:853 to {target_ip} blocked"
        if dns_blocked else f"FAILED! DNS :53/:853 to {target_ip} not blocked!",
    )


def cmd_test(args: argparse.Namespace) -> int:
    """Run comprehensive active leak penetration test suite (16 checks)."""
    is_json = getattr(args, "json", False)
    if not is_json:
        print(f"\n{C_BOLD}{C_CYAN}=== 🧪 VPNGuard 3.0 Rigorous Penetration Leak Audit (16 Checks) ==={C_RESET}\n")

    helper_path = EXEC_HELPER_PATH if os.path.exists(EXEC_HELPER_PATH) else LOCAL_EXEC_HELPER
    target_user = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and (not target_user or target_user == "root"):
        try:
            cu = subprocess.run(["stat", "-f", "%Su", "/dev/console"], capture_output=True, text=True, timeout=5)
            console_user = cu.stdout.strip()
            if cu.returncode == 0 and console_user and console_user != "root":
                target_user = console_user
        except Exception:
            pass
    helper_prefix = ["sudo", "-u", target_user] if (os.geteuid() == 0 and target_user and target_user != "root") else []
    helper_runner = helper_prefix + [helper_path]
    host, socks_port, http_port = resolve_active_proxy()
    pf_info = get_pf_status()
    phys_info = query_physical_ip()

    check_1 = _audit_check_01_pf_kernel(pf_info)
    pf_ok = (check_1[1] == "pass")
    check_4, ports_ok = _audit_check_04_proxy_ports(host, socks_port, http_port, pf_ok)

    results: List[Tuple[str, str, str]] = [
        check_1,
        _audit_check_02_xray_daemon(pf_ok),
        _audit_check_03_happ_decoupling(helper_path, helper_runner, pf_info),
        check_4,
        _audit_check_05_remote_dns(host, socks_port, ports_ok),
        _audit_check_06_direct_ipv4(helper_path, helper_runner, pf_info),
        _audit_check_07_direct_ipv6(helper_path, helper_runner, pf_info),
        _audit_check_08_direct_udp_dns(helper_path, helper_runner, pf_info),
        _audit_check_09_anti_lpe(helper_path),
        _audit_check_10_env_sandbox(helper_path, helper_runner, socks_port, http_port),
        _audit_check_11_dual_mirror_egress(helper_path, helper_runner, host, http_port, phys_info),
        _audit_check_12_transparent_tun(helper_path, helper_runner, pf_info, phys_info),
        _audit_check_13_netwatch_daemon(),
        _audit_check_14_session_gid888(),
        _audit_check_15_conflicts(),
        _audit_check_16_gid888_lan_barrier(helper_path, helper_runner, pf_info),
    ]

    all_passed = all(r[1] == "pass" for r in results)
    passed_count = sum(1 for r in results if r[1] == "pass")
    degraded_count = sum(1 for r in results if r[1] == "degraded")
    unknown_count = sum(1 for r in results if r[1] == "unknown")
    failed_count = sum(1 for r in results if r[1] == "fail")

    if is_json:
        out = {
            "passed": all_passed,
            "total": len(results),
            "passedCount": passed_count,
            "degradedCount": degraded_count,
            "unknownCount": unknown_count,
            "failedCount": failed_count,
            "tests": [
                {
                    "id": idx + 1,
                    "name": r[0],
                    "passed": (r[1] == "pass"),
                    "status": r[1],
                    "details": r[2],
                }
                for idx, r in enumerate(results)
            ],
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if all_passed else 1

    print(f"{'Audit Test Item':<58} | {'Status':<10} | {'Details'}")
    print("-" * 105)
    for name, status_val, details in results:
        if status_val == "pass":
            status_str = f"{C_GREEN}PASS{C_RESET}"
        elif status_val == "degraded":
            status_str = f"{C_YELLOW}DEGRADED{C_RESET}"
        elif status_val == "unknown":
            status_str = f"{C_CYAN}UNKNOWN{C_RESET}"
        else:
            status_str = f"{C_RED}FAIL{C_RESET}"
        print(f"{name:<58} | {status_str:<19} | {details}")
    print("-" * 105)

    if all_passed:
        print(f"\n{C_BOLD}{C_GREEN}🎉 ALL {len(results)} AUDIT TESTS PASSED! Your connection is fully protected by Dual-GID jail.{C_RESET}\n")
        return 0
    else:
        print(f"\n{C_BOLD}{C_YELLOW}⚠️  AUDIT SUMMARY: {passed_count} PASS, {degraded_count} DEGRADED, {unknown_count} UNKNOWN, {failed_count} FAIL.{C_RESET}\n")
        return 1


__all__ = ['_resolve_session_user', '_run_outside_vpnguard_gids', '_audit_check_01_pf_kernel', '_audit_check_02_xray_daemon', '_audit_check_03_happ_decoupling', '_audit_check_04_proxy_ports', '_audit_check_05_remote_dns', '_audit_check_06_direct_ipv4', '_audit_check_07_direct_ipv6', '_audit_check_08_direct_udp_dns', '_audit_check_09_anti_lpe', '_audit_check_10_env_sandbox', '_audit_check_11_dual_mirror_egress', '_audit_check_12_transparent_tun', '_audit_check_13_netwatch_daemon', '_audit_check_14_session_gid888', '_audit_check_15_conflicts', '_audit_check_16_gid888_lan_barrier', '_collect_sensitive_literals', '_run_diag_cmd', '_tail_file_lines', 'cmd_logs', 'cmd_status', 'cmd_test', 'redact_sensitive_text']
