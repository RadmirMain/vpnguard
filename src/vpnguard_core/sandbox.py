"""VPNGuard 3.0 core module: sandbox."""

import argparse
import os
import stat
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from .constants import (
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
)
from .network import (
    check_port_listening,
    get_pf_status,
    query_socks5_ip,
    validate_rfc1918_host_ip,
)
from .system import notify

LAN_ALLOW_MAX_FILE_BYTES = 4096
LAN_ALLOW_VAR_DB_FALLBACK_PATH = "/var/db/vpnguard/gid888_lan_allow.txt"


def resolve_active_proxy(config: Optional[Dict[str, Any]] = None) -> Tuple[str, int, int]:
    """Resolve active proxy host and ports (strictly dedicated Xray 18088 / 18089)."""
    return "127.0.0.1", 18088, 18089


def read_validated_lan_allow_ips(
    txt_path: Optional[str] = None,
    require_root_owner: bool = True,
) -> List[str]:
    """
    Safely read single RFC1918 IPv4 hosts from gid888_lan_allow.txt.
    Enforces O_NOFOLLOW, regular file, root ownership (when require_root_owner=True),
    non-writable by group/other, and size <= 4096 bytes.
    """
    candidates = [txt_path] if txt_path else [LAN_ALLOW_TXT_PATH, LAN_ALLOW_VAR_DB_FALLBACK_PATH]
    target: Optional[str] = None
    for cand in candidates:
        if cand and os.path.lexists(cand):
            target = cand
            break
    if not target:
        return []

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError:
        return []

    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or (require_root_owner and st.st_uid != 0)
            or (st.st_mode & 0o022) != 0
            or st.st_size <= 0
            or st.st_size > LAN_ALLOW_MAX_FILE_BYTES
        ):
            return []
        raw_bytes = os.read(fd, LAN_ALLOW_MAX_FILE_BYTES + 1)
        if len(raw_bytes) > LAN_ALLOW_MAX_FILE_BYTES:
            return []
    except OSError:
        return []
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    allowed: List[str] = []
    seen: set = set()
    for raw_line in raw_bytes.decode("utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or len(line) >= 64:
            continue
        try:
            canon = validate_rfc1918_host_ip(line)
        except ValueError:
            continue
        if canon not in seen:
            seen.add(canon)
            allowed.append(canon)
    return allowed


def build_chromium_lan_bypass_flags(
    txt_path: Optional[str] = None,
    require_root_owner: bool = True,
) -> Tuple[str, str]:
    """Build Chromium/Electron --proxy-bypass-list and --host-resolver-rules flags preserving 127.0.0.1."""
    lan_ips = read_validated_lan_allow_ips(txt_path=txt_path, require_root_owner=require_root_owner)
    bypass_entries = ["127.0.0.1", "localhost", "[::1]"] + lan_ips
    exclude_clauses = ["EXCLUDE 127.0.0.1"] + [f"EXCLUDE {ip}" for ip in lan_ips]
    return (
        f"--proxy-bypass-list={';'.join(bypass_entries)}",
        f"--host-resolver-rules=MAP * ~NOTFOUND , {' , '.join(exclude_clauses)}",
    )


def cmd_run(args: argparse.Namespace) -> int:
    """Execute command inside the VPNGuard protected sandbox."""
    if os.geteuid() == 0:
        print(f"{C_BOLD}{C_RED}[!] Security Error:{C_RESET} Running 'vpnguard run' as root is prohibited for safety.", file=sys.stderr)
        return 1

    if not args.command:
        print("Usage: vpnguard run <command> [args...]", file=sys.stderr)
        return 1

    host, socks_port, http_port = resolve_active_proxy()

    # 1. Fail-closed pre-flight check
    if not check_port_listening(host, socks_port) and not check_port_listening(host, http_port):
        print(f"{C_BOLD}{C_RED}[!] VPNGuard Pre-Flight Failed:{C_RESET} Dedicated Xray proxy is not listening on {host}:{socks_port}/{http_port}!", file=sys.stderr)
        print(f"{C_YELLOW}[i] Please ensure com.vpnguard.xray LaunchDaemon is running.{C_RESET}", file=sys.stderr)
        return 1

    # 2. Kernel PF fail-closed verification
    pf_info = get_pf_status()
    if not pf_info["anchor_loaded"]:
        print(f"{C_BOLD}{C_RED}[!] VPNGuard Pre-Flight Failed:{C_RESET} Kernel Packet Filter anchor is not loaded!", file=sys.stderr)
        print(f"{C_YELLOW}[i] Run: sudo /usr/local/libexec/vpnguard-pf-boot.sh{C_RESET}", file=sys.stderr)
        return 1

    # 3. Locate setuid launcher
    helper_path = EXEC_HELPER_PATH if os.path.exists(EXEC_HELPER_PATH) else LOCAL_EXEC_HELPER
    if not os.path.exists(helper_path):
        print(f"{C_BOLD}{C_RED}[!] Error:{C_RESET} Setuid launcher not found at {helper_path}!", file=sys.stderr)
        print(f"{C_YELLOW}[i] Please run: sudo ./install.sh{C_RESET}", file=sys.stderr)
        return 1

    # 4. Handle GUI / Electron apps (Cursor, Code)
    target_cmd = list(args.command)
    cmd_name = target_cmd[0].lower()

    if cmd_name in ["cursor", "code"] or cmd_name.endswith("/cursor") or cmd_name.endswith("/code"):
        direct_cursor = "/Applications/Cursor.app/Contents/MacOS/Cursor"
        direct_code = "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"

        if ("cursor" in cmd_name):
            if os.path.exists(direct_cursor):
                print(f"{C_CYAN}[i] Bypassing LaunchServices: Launching Cursor Mach-O binary directly...{C_RESET}")
                target_cmd[0] = direct_cursor
            else:
                print(f"{C_RED}[!] Error: Cursor binary not found at {direct_cursor}!{C_RESET}", file=sys.stderr)
                return 1
            user_data_dir = os.path.expanduser("~/.cursor-vpnguard-profile")
        elif ("code" in cmd_name):
            if os.path.exists(direct_code):
                print(f"{C_CYAN}[i] Bypassing LaunchServices: Launching VS Code Mach-O binary directly...{C_RESET}")
                target_cmd[0] = direct_code
            else:
                print(f"{C_RED}[!] Error: VS Code binary not found at {direct_code}!{C_RESET}", file=sys.stderr)
                return 1
            user_data_dir = os.path.expanduser("~/.vscode-vpnguard-profile")
        else:
            user_data_dir = os.path.expanduser("~/.vpnguard-electron-profile")
        proxy_bypass_flag, host_resolver_flag = build_chromium_lan_bypass_flags()
        flags = [
            f"--proxy-server=http://{host}:{http_port}",
            proxy_bypass_flag,
            host_resolver_flag,
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-quic",
            "--lang=en-US",
            f"--user-data-dir={user_data_dir}"
        ]
        target_cmd[1:1] = flags

    if getattr(args, "no_socks", False):
        os.environ["VPNGUARD_NO_SOCKS"] = "1"

    full_cmd = [helper_path] + target_cmd
    try:
        return subprocess.call(full_cmd)
    except KeyboardInterrupt:
        return 130


def cmd_shell(args: argparse.Namespace) -> int:
    """Spawn an interactive shell inside the guarded sandbox."""
    if os.geteuid() == 0:
        print(f"{C_BOLD}{C_RED}[!] Security Error:{C_RESET} Running 'vpnguard shell' as root is prohibited for safety.", file=sys.stderr)
        return 1

    user_shell = os.environ.get("SHELL", "/bin/zsh")
    print(f"{C_BOLD}{C_GREEN}🛡️  Entering VPNGuard Protected Shell Session ({user_shell}){C_RESET}")
    print(f"{C_DIM}Type 'exit' to leave this session. All commands executed here are leak-proof.{C_RESET}\n")

    old_ps1 = os.environ.get("PS1", "%# ")
    custom_ps1 = f"🛡️ [vpnguard] {old_ps1}"
    os.environ["PS1"] = custom_ps1

    args.command = [user_shell, "-l"]
    return cmd_run(args)


def cmd_watch(args: argparse.Namespace) -> int:
    """Continuous fail-closed monitor for VPN drops and flaps."""
    host, socks_port, http_port = resolve_active_proxy()
    raw_interval = getattr(args, "interval", 5.0)
    try:
        interval = max(0.5, float(raw_interval))
    except (TypeError, ValueError):
        interval = 5.0

    print(f"{C_BOLD}{C_CYAN}=== 🛡️  VPNGuard Flap Monitor Active (Interval: {interval:g}s) ==={C_RESET}")
    print(f"{C_DIM}Press Ctrl+C to stop monitoring.{C_RESET}\n")

    was_connected = None

    try:
        while True:
            is_connected = check_port_listening(host, socks_port, timeout=1.0) and check_port_listening(host, http_port, timeout=1.0)
            now_str = time.strftime("%Y-%m-%d %H:%M:%S")

            if was_connected is None:
                was_connected = is_connected
                status_txt = f"{C_GREEN}CONNECTED{C_RESET}" if is_connected else f"{C_RED}DISCONNECTED{C_RESET}"
                print(f"[{now_str}] Initial State: {status_txt}")
            elif is_connected != was_connected:
                if not is_connected:
                    print(f"[{now_str}] {C_BOLD}{C_RED}⚠️  VPN FLAP DETECTED: Proxy disconnected! Kill-switch active.{C_RESET}")
                    notify("🛡️ VPNGuard Alert", "VPN disconnected! Fail-closed kill switch is blocking all leaks.")
                else:
                    info = query_socks5_ip(host, socks_port, timeout=2.0)
                    country = info.get("country", "Unknown") if info else "Unknown"
                    print(f"[{now_str}] {C_BOLD}{C_GREEN}✅ VPN RECONNECTED: Tunnel restored ({country}).{C_RESET}")
                    notify("🛡️ VPNGuard Restored", f"VPN reconnected successfully ({country}).")
                was_connected = is_connected

            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n{C_DIM}Flap monitor stopped.{C_RESET}")
        return 0


__all__ = ['build_chromium_lan_bypass_flags', 'cmd_run', 'cmd_shell', 'cmd_watch', 'read_validated_lan_allow_ips', 'resolve_active_proxy']
