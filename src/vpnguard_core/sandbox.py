"""VPNGuard 3.0 core module: sandbox."""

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
from .network import *

def resolve_active_proxy(config: Optional[Dict[str, Any]] = None) -> Tuple[str, int, int]:
    """Resolve active proxy host and ports (strictly dedicated Xray 18088 / 18089)."""
    return "127.0.0.1", 18088, 18089


def cmd_run(args: argparse.Namespace) -> int:
    """Execute command inside the VPNGuard protected sandbox."""
    if os.geteuid() == 0:
        print(f"{C_BOLD}{C_RED}[!] Security Error:{C_RESET} Running 'vpnguard run' as root is prohibited for safety.", file=sys.stderr)
        return 1

    if not args.command:
        print("Usage: vpnguard run <command> [args...]", file=sys.stderr)
        return 1

    config = load_config()
    host, socks_port, http_port = resolve_active_proxy(config)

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
        flags = [
            f"--proxy-server=http://{host}:{http_port}",
            '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1',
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
    config = load_config()
    host, socks_port, http_port = resolve_active_proxy(config)
    interval = getattr(args, "interval", 5)

    print(f"{C_BOLD}{C_CYAN}=== 🛡️  VPNGuard Flap Monitor Active (Interval: {interval}s) ==={C_RESET}")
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


__all__ = ['cmd_run', 'cmd_shell', 'cmd_watch', 'resolve_active_proxy']
