"""VPNGuard 3.0 core module: lifecycle."""

import argparse
import http.client
import json
import os
import secrets
import signal
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from .constants import (
    C_BOLD,
    C_CYAN,
    C_DIM,
    C_GREEN,
    C_RED,
    C_RESET,
    C_YELLOW,
    DEFAULT_RULES,
    LAN_ALLOW_JSON_PATH,
    LAN_ALLOW_TXT_PATH,
    LOG_PF_PATH,
    LOG_SINGBOX_PATH,
    LOG_XRAY_PATH,
    PAUSE_TOKEN_FILE,
    PAUSE_UNTIL_FILE,
    PAUSE_WATCHER_PID_FILE,
    PF_EGRESS_FILE,
    RULES_FILE_PATH,
    RUN_DIR,
    SCRIPT_DIR,
    SERVERS_FILE_PATH,
    SINGBOX_BIN,
    SINGBOX_CONF_PATH,
    XRAY_CONF_PATH,
)
from .gid890_worker import resolve_ipv4_direct_via_gid890
from .network import (
    _extract_xray_endpoint,
    _kill_non_tunnel_pf_states,
    check_port_listening,
    detect_conflicting_vpn_tunnels,
    detect_foreign_dns_resolvers,
    detect_foreign_system_proxies,
    discover_lan_devices,
    flush_dns_cache,
    get_active_relay_endpoint,
    get_default_gateway_ip,
    get_pf_gid888_lan_table_ips,
    get_pf_status,
    get_singbox_process_status,
    get_utun_status,
    get_xray_process_status,
    read_lan_allow_config,
    restore_system_dns,
    sync_active_server_metadata,
    sync_pf_gid888_lan_table,
    sync_system_dns,
    validate_lan_allow_payload,
    write_lan_allow_files,
    write_pf_egress_file,
)
from .routing import (
    build_singbox_config,
    explain_routing_target,
)
from .system import (
    _launchctl_start_or_restart,
    _set_launchd_service_enabled,
    acquire_state_lock,
    atomic_write_text,
    notify,
    read_desired_state,
    read_stdin_bounded,
    rotate_log_if_needed,
    write_desired_state,
)

def _read_pause_until(pause_file: Optional[str] = None) -> Optional[int]:
    """Read Unix timestamp from pause_until file, or None if missing/invalid."""
    target_file = pause_file or PAUSE_UNTIL_FILE
    if not os.path.exists(target_file):
        return None
    try:
        with open(target_file, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        val = int(raw)
        return val if val > 0 else None
    except Exception:
        return None


def _read_pause_token(token_file: Optional[str] = None) -> Optional[str]:
    """Read active pause_token from file, or None if missing/empty."""
    target_file = token_file or PAUSE_TOKEN_FILE
    if not os.path.exists(target_file):
        return None
    try:
        with open(target_file, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        return raw or None
    except Exception:
        return None


def _is_pause_watcher_alive(pid_file: Optional[str] = None) -> Optional[int]:
    """Return PID if an active vpnguard pause-watcher process is running, else None."""
    target_file = pid_file or PAUSE_WATCHER_PID_FILE
    if not os.path.exists(target_file):
        return None
    try:
        with open(target_file, "r", encoding="utf-8") as f:
            pid = int(f.read().strip())
        if pid <= 0 or pid == os.getpid():
            return None
        os.kill(pid, 0)
        res = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, timeout=3)
        if res.returncode == 0 and "pause-watcher" in res.stdout:
            return pid
    except Exception:
        pass
    return None


def _clear_pause_state(run_dir: Optional[str] = None, kill_watcher: bool = True) -> None:
    """Remove pause_until / pause_token / pause_watcher.pid and terminate any active pause-watcher."""
    target_dir = run_dir or RUN_DIR
    pause_file = os.path.join(target_dir, "pause_until")
    token_file = os.path.join(target_dir, "pause_token")
    pid_file = os.path.join(target_dir, "pause_watcher.pid")

    if kill_watcher:
        alive_pid = _is_pause_watcher_alive(pid_file)
        if alive_pid is not None:
            try:
                os.kill(alive_pid, signal.SIGTERM)
            except Exception:
                pass

    for path in (pause_file, token_file, pid_file):
        if os.path.exists(path):
            try:
                os.remove(path)
            except Exception:
                pass


def _check_captive_portal_success(timeout: float = 2.5) -> bool:
    """Directly probe captive.apple.com without proxies or redirects; True only on HTTP 200 + Success."""
    conn: Optional[http.client.HTTPConnection] = None
    try:
        conn = http.client.HTTPConnection("captive.apple.com", 80, timeout=timeout)
        conn.request(
            "GET",
            "/hotspot-detect.html",
            headers={
                "Host": "captive.apple.com",
                "Cache-Control": "no-cache",
                "Pragma": "no-cache",
                "Connection": "close",
                "User-Agent": "CaptiveNetworkSupport/1.0 wispr",
            },
        )
        resp = conn.getresponse()
        body = resp.read(4096).decode("utf-8", errors="ignore")
        if resp.status != 200:
            return False
        return ("<BODY>Success</BODY>" in body) or ("<TITLE>Success</TITLE>" in body)
    except Exception:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _enter_captive_portal_mode(quiet: bool = False) -> None:
    """Stop sing-box & xray, switch PF anchor to captive profile (keeping GID 888/889/890 blocked), restore DNS."""
    for svc in ("system/com.vpnguard.singbox", "system/com.vpnguard.xray"):
        try:
            subprocess.run(["launchctl", "bootout", svc], capture_output=True, timeout=15)
        except (subprocess.TimeoutExpired, OSError):
            pass
    time.sleep(0.3)
    for proc_name in ("vpnguard-singbox", "vpnguard-xray"):
        try:
            subprocess.run(["pkill", "-9", "-x", proc_name], capture_output=True, timeout=5)
        except Exception:
            pass

    res_pf = subprocess.run(
        ["/usr/local/libexec/vpnguard-pf-boot.sh", "captive"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if res_pf.returncode != 0:
        err = res_pf.stderr.strip() or res_pf.stdout.strip() or "captive PF load failed"
        raise RuntimeError(f"Fail-closed: could not enter Captive Portal PF mode ({err})")

    dns_ok, dns_msg = restore_system_dns()
    if not quiet and not dns_ok:
        print(f"    {C_YELLOW}[!] {dns_msg}{C_RESET}", file=sys.stderr)


def _disable_protection_core(quiet: bool = False) -> None:
    """Disarm PF kill-switch, stop sing-box and xray daemons, and restore original system DNS."""
    if not quiet:
        print(f"\n{C_BOLD}{C_YELLOW}=== ⚠️  Disabling VPNGuard Protection (Captive Portal Mode) ==={C_RESET}\n")
        print(f"{C_BOLD}[1/3] Disarming PF Kill-Switch...{C_RESET}")

    res_pf = subprocess.run(["/usr/local/libexec/vpnguard-pf-boot.sh", "off"], capture_output=True, text=True, timeout=15)
    if not quiet:
        if res_pf.returncode == 0:
            print(f"    {C_GREEN}✓ PF Kill-Switch disarmed (Direct physical egress allowed){C_RESET}")
        else:
            print(f"    {C_RED}[!] Warning: {res_pf.stderr.strip()}{C_RESET}")
        print(f"\n{C_BOLD}[2/3] Stopping vpnguard-singbox & vpnguard-xray daemons...{C_RESET}")

    for svc in ("system/com.vpnguard.singbox", "system/com.vpnguard.xray"):
        try:
            subprocess.run(["launchctl", "bootout", svc], capture_output=True, timeout=15)
        except (subprocess.TimeoutExpired, OSError) as e:
            if not quiet:
                print(f"    {C_YELLOW}[!] launchctl bootout {svc} warning: {e}{C_RESET}", file=sys.stderr)
    time.sleep(0.5)
    for proc_name in ("vpnguard-singbox", "vpnguard-xray"):
        subprocess.run(["pkill", "-9", "-x", proc_name], capture_output=True, timeout=5)
    singbox = get_singbox_process_status()
    xray = get_xray_process_status()
    if not quiet:
        if not singbox["running"]:
            print(f"    {C_GREEN}✓ vpnguard-singbox stopped successfully (utun99 released){C_RESET}")
        else:
            print(f"    {C_YELLOW}[!] vpnguard-singbox still running (PID {singbox['pid']}){C_RESET}")
        if not xray["running"]:
            print(f"    {C_GREEN}✓ vpnguard-xray stopped successfully (127.0.0.1:18088/18089 released){C_RESET}")
        else:
            print(f"    {C_YELLOW}[!] vpnguard-xray still running (PID {xray['pid']}){C_RESET}")
        print(f"\n{C_BOLD}[3/3] Restoring original DNS and flushing caches...{C_RESET}")

    dns_ok, dns_msg = restore_system_dns()
    if not quiet:
        if dns_ok:
            print(f"    {C_GREEN}✓ {dns_msg}{C_RESET}")
        else:
            print(f"    {C_YELLOW}[!] {dns_msg}{C_RESET}")


def cmd_on(args: argparse.Namespace) -> int:
    """Prepare configs, arm fail-closed PF kill-switch, start xray + sing-box, and lock DNS."""
    if os.geteuid() != 0:
        print(f"{C_RED}[!] 'vpnguard on' requires root privileges. Run: sudo vpnguard on{C_RESET}", file=sys.stderr)
        return 1

    try:
        with acquire_state_lock():
            return _cmd_on_locked(args)
    except TimeoutError as e:
        print(f"{C_RED}[!] {e}{C_RESET}", file=sys.stderr)
        return 1


def _cmd_on_locked(args: argparse.Namespace) -> int:
    # Guard against active third-party VPN tunnels, FakeIP DNS, or foreign system proxies
    dns_conflicts, dns_warnings = detect_foreign_dns_resolvers(timeout=1.5)
    if not getattr(args, "force", False):
        conflicts = detect_conflicting_vpn_tunnels(timeout=1.5)
        foreign_proxies = detect_foreign_system_proxies(timeout=1.5)
        reasons: List[str] = []
        if conflicts:
            reasons.append(f"VPN tunnel(s): {', '.join(conflicts)}")
        if dns_conflicts:
            reasons.append(f"FakeIP DNS: {', '.join(dns_conflicts)}")
        if foreign_proxies:
            reasons.append(f"system proxy: {', '.join(foreign_proxies)}")
        if reasons:
            print(
                f"{C_RED}[!] Conflict detected ({'; '.join(reasons)}). "
                f"Disconnect Happ / other VPN or disable its system proxy before enabling VPNGuard (or pass --force).{C_RESET}",
                file=sys.stderr,
            )
            return 1

    if dns_warnings:
        print(
            f"{C_YELLOW}[!] Warning: Local DNS resolver active in scutil --dns ({', '.join(dns_warnings)}).{C_RESET}",
            file=sys.stderr,
        )

    # Cancel any pending Wi-Fi pause timer & watcher when enabling protection manually
    _clear_pause_state(kill_watcher=True)

    print(f"\n{C_BOLD}{C_CYAN}=== 🛡️  Enabling VPNGuard Unified System Protection ==={C_RESET}\n")

    # 1. Resolve active relay and prepare pf.egress.conf + sing-box.json BEFORE arming PF
    print(f"{C_BOLD}[1/5] Preparing relay egress & sing-box configuration...{C_RESET}")
    current_rules = DEFAULT_RULES
    if os.path.exists(RULES_FILE_PATH):
        try:
            with open(RULES_FILE_PATH, "r", encoding="utf-8") as rf:
                current_rules = json.load(rf)
        except Exception:
            pass

    relay_ips, relay_port = get_active_relay_endpoint()
    if not relay_ips:
        active_host = ""
        if os.path.exists(SERVERS_FILE_PATH):
            try:
                with open(SERVERS_FILE_PATH, "r", encoding="utf-8") as sf:
                    s_store = json.load(sf)
                act_id = s_store.get("activeId")
                for s in s_store.get("servers", []):
                    if s.get("id") == act_id:
                        active_host = str(s.get("host", "")).strip()
                        relay_port = int(s.get("port", 443))
                        break
            except Exception:
                pass
        if not active_host and os.path.exists(XRAY_CONF_PATH):
            try:
                with open(XRAY_CONF_PATH, "r", encoding="utf-8") as xf:
                    active_host, relay_port = _extract_xray_endpoint(json.load(xf))
            except Exception:
                pass
        if active_host:
            relay_ips = resolve_ipv4_direct_via_gid890(active_host)

    if relay_ips:
        try:
            write_pf_egress_file(relay_ips, relay_port, PF_EGRESS_FILE)
        except Exception as e:
            print(f"    {C_RED}[!] Error updating pf.egress.conf: {e}{C_RESET}", file=sys.stderr)
            return 1

    tmp_sb = f"{SINGBOX_CONF_PATH}.tmp_{os.getpid()}"
    try:
        sb_cfg = build_singbox_config(current_rules, relay_ip=relay_ips or None)
        atomic_write_text(tmp_sb, json.dumps(sb_cfg, indent=2, ensure_ascii=False), mode=0o600)
        sb_bin = SINGBOX_BIN if os.path.exists(SINGBOX_BIN) else "sing-box"
        res_sb = subprocess.run([sb_bin, "check", "-c", tmp_sb], capture_output=True, text=True, timeout=10)
        if res_sb.returncode == 0:
            os.replace(tmp_sb, SINGBOX_CONF_PATH)
            os.chmod(SINGBOX_CONF_PATH, 0o600)
        else:
            err = res_sb.stderr.strip() or res_sb.stdout.strip()
            print(f"    {C_RED}[!] sing-box config check failed: {err}{C_RESET}", file=sys.stderr)
            return 1
    except Exception as e:
        print(f"    {C_RED}[!] Error rebuilding sing-box.json: {e}{C_RESET}", file=sys.stderr)
        return 1
    finally:
        if os.path.exists(tmp_sb):
            try:
                os.remove(tmp_sb)
            except OSError:
                pass
    sync_active_server_metadata()

    # Persist desired_state='on' strictly AFTER config validation and BEFORE calling vpnguard-pf-boot.sh on
    write_desired_state("on")

    # 2. Arm PF anchor rules BEFORE starting daemons (Fail-Closed)
    print(f"\n{C_BOLD}[2/5] Arming System Fail-Closed PF Kill-Switch...{C_RESET}")
    rotate_log_if_needed(LOG_PF_PATH)
    _set_launchd_service_enabled("system/com.vpnguard.pf", True)
    res_pf = subprocess.run(["/usr/local/libexec/vpnguard-pf-boot.sh", "on", "--no-dns-sync"], capture_output=True, text=True, timeout=15)
    if res_pf.returncode == 0:
        # Flush stale direct PF states on physical interfaces BEFORE starting xray/sing-box
        _kill_non_tunnel_pf_states()
        print(f"    {C_GREEN}✓ PF Kill-Switch armed successfully (Fail-Closed active){C_RESET}")
    else:
        err_pf = res_pf.stderr.strip() or res_pf.stdout.strip() or "vpnguard-pf-boot.sh failed"
        print(f"    {C_RED}[!] Error arming PF: {err_pf}{C_RESET}", file=sys.stderr)
        return 1

    # 3. Start xray LaunchDaemon (GID 889)
    print(f"\n{C_BOLD}[3/5] Starting vpnguard-xray LaunchDaemon (GID 889)...{C_RESET}")
    rotate_log_if_needed(LOG_XRAY_PATH, owner_user="_vpnguard_proxy", group_name="vpnguard-proxy")
    _set_launchd_service_enabled("system/com.vpnguard.xray", True)
    xray_lc_ok, xray_lc_err = _launchctl_start_or_restart("system/com.vpnguard.xray", "/Library/LaunchDaemons/com.vpnguard.xray.plist")
    if not xray_lc_ok and xray_lc_err:
        print(f"    {C_YELLOW}[!] {xray_lc_err}{C_RESET}", file=sys.stderr)

    xray_ready = False
    for _ in range(10):
        if check_port_listening("127.0.0.1", 18088, timeout=0.5):
            xray_ready = True
            break
        time.sleep(0.3)

    xray = get_xray_process_status()
    if xray["running"] and xray_ready:
        print(f"    {C_GREEN}✓ vpnguard-xray is running (PID {xray['pid']}, GID {xray.get('group', '889')}){C_RESET}")
    else:
        print(f"    {C_RED}[!] vpnguard-xray failed to become ready (PF Kill-Switch remains armed){C_RESET}", file=sys.stderr)

    # 4. Start sing-box LaunchDaemon (GID 890)
    print(f"\n{C_BOLD}[4/5] Starting vpnguard-singbox LaunchDaemon (GID 890)...{C_RESET}")
    rotate_log_if_needed(LOG_SINGBOX_PATH)
    _set_launchd_service_enabled("system/com.vpnguard.singbox", True)
    sb_lc_ok, sb_lc_err = _launchctl_start_or_restart("system/com.vpnguard.singbox", "/Library/LaunchDaemons/com.vpnguard.singbox.plist")
    if not sb_lc_ok and sb_lc_err:
        print(f"    {C_YELLOW}[!] {sb_lc_err}{C_RESET}", file=sys.stderr)

    utun_ready = False
    for _ in range(15):
        utun = get_utun_status()
        if utun["active"]:
            utun_ready = True
            break
        time.sleep(0.3)

    singbox = get_singbox_process_status()
    if singbox["running"] and utun_ready:
        print(f"    {C_GREEN}✓ vpnguard-singbox is running (PID {singbox['pid']}, interface utun99, IP 172.19.0.1){C_RESET}")
    else:
        print(f"    {C_RED}[!] vpnguard-singbox failed to bring up utun99 (PF Kill-Switch remains armed){C_RESET}", file=sys.stderr)

    # 5. Lock hardware DNS to 1.1.1.1 (routed into utun99 hijack-dns) & flush mDNSResponder
    print(f"\n{C_BOLD}[5/5] Syncing system DNS & flushing mDNSResponder cache...{C_RESET}")
    dns_ok, dns_msg = sync_system_dns()
    if dns_ok:
        print(f"    {C_GREEN}✓ {dns_msg}{C_RESET}")
    else:
        print(f"    {C_YELLOW}[!] DNS sync note: {dns_msg}{C_RESET}")

    if not (xray["running"] and xray_ready and singbox["running"] and utun_ready):
        print(f"{C_RED}[!] PF Kill-Switch is active, but one or more tunnel daemons failed to start.{C_RESET}", file=sys.stderr)
        return 1

    print(f"\n{C_BOLD}{C_GREEN}🛡️  VPNGuard fail-closed protection enabled (Xray PID {xray['pid']}, sing-box PID {singbox['pid']}, utun99 active).{C_RESET}\n")
    return 0


def cmd_off(args: argparse.Namespace) -> int:
    """Safely disable kill-switch, persist desired_state=off, stop sing-box + xray, and restore DNS."""
    if os.geteuid() != 0:
        print(f"{C_RED}[!] 'vpnguard off' requires root privileges. Run: sudo vpnguard off{C_RESET}", file=sys.stderr)
        return 1

    try:
        with acquire_state_lock():
            _clear_pause_state(kill_watcher=True)
            write_desired_state("off")
            _set_launchd_service_enabled("system/com.vpnguard.pf", False)
            _set_launchd_service_enabled("system/com.vpnguard.singbox", False)
            _set_launchd_service_enabled("system/com.vpnguard.xray", False)
            _disable_protection_core(quiet=False)
    except TimeoutError as e:
        print(f"{C_RED}[!] {e}{C_RESET}", file=sys.stderr)
        return 1

    print(f"\n{C_BOLD}{C_GREEN}✅ Direct internet access restored. Captive portal login is now possible.{C_RESET}")
    print(f"{C_DIM}Run 'sudo vpnguard on' to re-enable fail-closed protection.{C_RESET}\n")
    return 0


def _pause_watcher_argv() -> List[str]:
    """argv that launches the pause watcher via the real CLI entrypoint (vpnguard.py)."""
    entrypoint = os.path.join(SCRIPT_DIR, "vpnguard.py")
    return [sys.executable, "-EsB", entrypoint, "pause-watcher"]


def _open_watcher_stderr():
    """Append watcher startup errors to the root-only CLI log (fallback: DEVNULL)."""
    if os.geteuid() == 0:
        try:
            fd = os.open("/var/log/vpnguard-cli.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            return os.fdopen(fd, "ab")
        except OSError:
            pass
    return subprocess.DEVNULL


def cmd_pause(args: argparse.Namespace) -> int:
    """Temporarily disable protection for <seconds> with a fail-safe background auto-resume watcher."""
    if os.geteuid() != 0:
        print(json.dumps({"status": "error", "message": "pause requires root privileges"}), file=sys.stderr)
        return 1

    try:
        seconds = int(getattr(args, "seconds", 300))
    except Exception:
        print(json.dumps({"status": "error", "message": "Invalid pause duration"}), file=sys.stderr)
        return 1

    if not (60 <= seconds <= 3600):
        print(json.dumps({"status": "error", "message": "Pause duration must be between 60 and 3600 seconds"}), file=sys.stderr)
        return 1

    try:
        with acquire_state_lock():
            _enter_captive_portal_mode(quiet=True)

            pause_until = int(time.time()) + seconds
            pause_token = secrets.token_hex(16)
            os.makedirs(RUN_DIR, exist_ok=True)
            atomic_write_text(PAUSE_UNTIL_FILE, f"{pause_until}\n", mode=0o644)
            atomic_write_text(PAUSE_TOKEN_FILE, f"{pause_token}\n", mode=0o644)

            watcher_pid = _is_pause_watcher_alive()
            if watcher_pid is None:
                watcher_err = _open_watcher_stderr()
                try:
                    proc = subprocess.Popen(
                        _pause_watcher_argv(),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=watcher_err,
                        start_new_session=True,
                    )
                finally:
                    if watcher_err is not subprocess.DEVNULL:
                        watcher_err.close()
                watcher_pid = proc.pid
                atomic_write_text(PAUSE_WATCHER_PID_FILE, f"{watcher_pid}\n", mode=0o644)
    except (TimeoutError, RuntimeError) as e:
        print(json.dumps({"status": "error", "message": str(e)}), file=sys.stderr)
        return 1

    print(json.dumps({
        "status": "ok",
        "pauseUntil": pause_until,
        "seconds": seconds,
        "watcherPid": watcher_pid
    }))
    return 0


def cmd_pause_watcher(args: argparse.Namespace) -> int:
    """Internal wall-clock & captive-portal watcher that re-arms VPNGuard on Success, sleep/wake, or TTL expiry."""
    if os.geteuid() != 0:
        return 1

    prev_wall = time.time()
    prev_mono = time.monotonic()
    consecutive_success = 0

    try:
        while True:
            now_wall = time.time()
            now_mono = time.monotonic()
            sleep_detected = ((now_wall - prev_wall) - (now_mono - prev_mono)) > 10.0
            prev_wall = now_wall
            prev_mono = now_mono

            target_ts = _read_pause_until()
            token = _read_pause_token()
            if target_ts is None or not token:
                return 0

            should_rearm = False
            rearm_reason = "timer"

            if sleep_detected:
                should_rearm = True
                rearm_reason = "sleep"
            elif now_wall >= target_ts:
                should_rearm = True
                rearm_reason = "timer"
            elif _check_captive_portal_success(timeout=2.5):
                consecutive_success += 1
                if consecutive_success >= 2:
                    should_rearm = True
                    rearm_reason = "captive_success"
            else:
                consecutive_success = 0

            if should_rearm:
                token_changed = False
                rc = 1
                max_attempts = 3
                for attempt in range(max_attempts):
                    with acquire_state_lock():
                        latest_ts = _read_pause_until()
                        latest_token = _read_pause_token()
                        if latest_ts is None or not latest_token:
                            return 0
                        if latest_token != token:
                            # Pause was extended or replaced; reset streak and continue under new token
                            token = latest_token
                            consecutive_success = 0
                            token_changed = True
                            break
                        rc = cmd_on(argparse.Namespace(json=True, fast=True))
                    if rc == 0:
                        if rearm_reason == "captive_success":
                            notify("🛡️ VPNGuard", "Авторизация Wi-Fi подтверждена. Защита и Kill-Switch восстановлены.")
                        elif rearm_reason == "sleep":
                            notify("🛡️ VPNGuard", "Обнаружен выход из сна. Защита и Kill-Switch восстановлены.")
                        else:
                            notify("🛡️ VPNGuard", "Время паузы Wi-Fi истекло. Защита и Kill-Switch снова активны.")
                        return 0
                    if attempt < max_attempts - 1:
                        time.sleep(5)

                if token_changed:
                    time.sleep(2)
                    continue

                with acquire_state_lock():
                    latest_ts = _read_pause_until()
                    latest_token = _read_pause_token()
                    if latest_ts is None or not latest_token:
                        return 0
                    if latest_token != token:
                        token = latest_token
                        consecutive_success = 0
                        token_changed = True
                    else:
                        for p_file in (PAUSE_UNTIL_FILE, PAUSE_TOKEN_FILE):
                            if os.path.exists(p_file):
                                try:
                                    os.remove(p_file)
                                except Exception:
                                    pass
                        if os.path.exists(PAUSE_WATCHER_PID_FILE):
                            try:
                                with open(PAUSE_WATCHER_PID_FILE, "r", encoding="utf-8") as f:
                                    recorded = int(f.read().strip())
                                if recorded == os.getpid():
                                    os.remove(PAUSE_WATCHER_PID_FILE)
                            except Exception:
                                pass
                        try:
                            os.makedirs(os.path.dirname(LOG_PF_PATH), exist_ok=True)
                            with open(LOG_PF_PATH, "a", encoding="utf-8") as lf:
                                lf.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] pause-watcher: failed to re-arm protection after {max_attempts} attempts (rc={rc})\n")
                        except Exception:
                            pass
                        notify("🛡️ VPNGuard", "Не удалось автоматически восстановить защиту после паузы Wi-Fi.")
                        return rc

                if token_changed:
                    time.sleep(2)
                    continue

            time.sleep(2 if consecutive_success > 0 else 3)
    finally:
        try:
            with acquire_state_lock(timeout=5.0):
                if os.path.exists(PAUSE_WATCHER_PID_FILE):
                    try:
                        with open(PAUSE_WATCHER_PID_FILE, "r", encoding="utf-8") as f:
                            recorded = int(f.read().strip())
                        if recorded == os.getpid():
                            os.remove(PAUSE_WATCHER_PID_FILE)
                    except Exception:
                        pass
        except Exception:
            pass


def cmd_resume_if_expired(args: argparse.Namespace) -> int:
    """Re-arm protection immediately if pause_until exists and has expired."""
    if os.geteuid() != 0:
        print(json.dumps({"status": "error", "message": "resume-if-expired requires root"}), file=sys.stderr)
        return 1

    try:
        with acquire_state_lock():
            target_ts = _read_pause_until()
            if target_ts is None:
                print(json.dumps({"status": "noop", "reason": "no_pause"}))
                return 0

            now = time.time()
            if now >= target_ts:
                _clear_pause_state(kill_watcher=True)
                rc = cmd_on(argparse.Namespace(json=True, fast=True))
                if rc == 0:
                    notify("🛡️ VPNGuard", "Защита автоматически восстановлена после паузы.")
                return rc

            print(json.dumps({
                "status": "waiting",
                "pauseUntil": target_ts,
                "remaining": max(0, int(target_ts - now))
            }))
            return 0
    except TimeoutError as e:
        print(json.dumps({"status": "error", "message": str(e)}), file=sys.stderr)
        return 1


def cmd_dns_sync(args: argparse.Namespace) -> int:
    """Ensure active physical interfaces use managed DNS while protection is armed."""
    if os.geteuid() != 0:
        print(json.dumps({"status": "error", "message": "dns-sync requires root"}), file=sys.stderr)
        return 1

    try:
        with acquire_state_lock(timeout=15.0):
            pf_info = get_pf_status()
            sb_proc = get_singbox_process_status()
            if not (pf_info["enabled"] and pf_info["anchor_loaded"] and read_desired_state() == "on" and sb_proc["running"]):
                print(json.dumps({"status": "skipped", "message": "Protection is not active"}))
                return 0

            ok, msg = sync_system_dns()
            if ok:
                print(json.dumps({"status": "ok", "message": msg}, ensure_ascii=False))
                return 0
            print(json.dumps({"status": "error", "message": msg}, ensure_ascii=False), file=sys.stderr)
            return 1
    except (TimeoutError, RuntimeError) as e:
        print(json.dumps({"status": "error", "message": str(e)}, ensure_ascii=False), file=sys.stderr)
        return 1


def cmd_explain(args: argparse.Namespace) -> int:
    """Explain Static Policy routing decision for a domain, URL, or app."""
    target = getattr(args, "target", "")
    rules_data = DEFAULT_RULES
    if os.path.exists(RULES_FILE_PATH):
        try:
            with open(RULES_FILE_PATH, "r", encoding="utf-8") as f:
                rules_data = json.load(f)
        except Exception:
            pass

    result = explain_routing_target(target, rules=rules_data)
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    print(f"\n{C_BOLD}{C_CYAN}=== 🧭 VPNGuard Explain Routing (Static Policy) ==={C_RESET}")
    print(f"Target:      {result['target']} ({result['targetType']} -> {result['normalizedTarget']})")
    print(f"Policy Mode: {C_YELLOW}{result['policyMode']}{C_RESET} — {result['note']}")
    print(f"PF Normal:   {result['pfLayers']['normalSession']}")
    print(f"PF Sandbox:  {result['pfLayers']['sandboxSession']}")
    if result["winningRule"]:
        print(f"Winner Rule: {C_GREEN}{json.dumps(result['winningRule'], ensure_ascii=False)}{C_RESET}")
    else:
        print(f"Winner Rule: {C_DIM}None (fallback -> final: {result['resolvedOutbound']}){C_RESET}")
    if result["shadowedRules"]:
        print(f"Shadowed:    {len(result['shadowedRules'])} less-specific rule(s):")
        for sr in result["shadowedRules"]:
            print(f"             - {json.dumps(sr, ensure_ascii=False)}")
    print(f"Decision:    action={C_BOLD}{result['resolvedAction']}{C_RESET}, outbound={result['resolvedOutbound']}, dns={result['resolvedDns']}\n")
    return 0


def cmd_rules_get(args: argparse.Namespace) -> int:
    """Output the active rules.json configuration."""
    rules_data = DEFAULT_RULES
    if os.path.exists(RULES_FILE_PATH):
        try:
            with open(RULES_FILE_PATH, "r", encoding="utf-8") as f:
                rules_data = json.load(f)
        except Exception as e:
            print(f"[!] Warning: Failed reading {RULES_FILE_PATH}: {e}", file=sys.stderr)
    else:
        # Create default rules.json if missing
        try:
            os.makedirs(os.path.dirname(RULES_FILE_PATH), exist_ok=True)
            with open(RULES_FILE_PATH, "w", encoding="utf-8") as f:
                json.dump(rules_data, f, indent=2, ensure_ascii=False)
            os.chmod(RULES_FILE_PATH, 0o644)
        except Exception:
            pass

    print(json.dumps(rules_data, indent=2, ensure_ascii=False))
    return 0


def cmd_rules_apply(args: argparse.Namespace) -> int:
    """Validate and atomically apply dynamic rules to sing-box.json with .bak rollback."""
    use_stdin = getattr(args, "stdin", False)
    input_path = getattr(args, "path", None)

    try:
        if use_stdin:
            raw_text = read_stdin_bounded()
            new_rules = json.loads(raw_text)
        else:
            if not input_path or not os.path.exists(input_path):
                raise FileNotFoundError(f"Rules file not found at {input_path}")
            with open(input_path, "r", encoding="utf-8") as f:
                new_rules = json.load(f)
    except Exception as e:
        print(json.dumps({"status": "error", "message": f"Failed reading rules input: {e}"}), file=sys.stderr)
        return 1

    # Validate schema
    if not isinstance(new_rules, dict) or "apps" not in new_rules or "domains" not in new_rules:
        err_msg = "Invalid rules format: must contain 'apps', 'domains', and optional 'presets'"
        print(json.dumps({"status": "error", "message": err_msg}), file=sys.stderr)
        return 1

    try:
        with acquire_state_lock():
            return _cmd_rules_apply_locked(new_rules)
    except TimeoutError as e:
        print(json.dumps({"status": "error", "message": str(e)}), file=sys.stderr)
        return 1


def _cmd_rules_apply_locked(new_rules: Dict[str, Any]) -> int:
    relay_ips, _ = get_active_relay_endpoint()
    try:
        sb_config = build_singbox_config(new_rules, relay_ip=relay_ips or None)
    except Exception as e:
        print(json.dumps({"status": "error", "message": str(e)}), file=sys.stderr)
        return 1

    tmp_sb_path = f"{SINGBOX_CONF_PATH}.tmp_{os.getpid()}"
    try:
        try:
            atomic_write_text(tmp_sb_path, json.dumps(sb_config, indent=2, ensure_ascii=False), mode=0o600)
        except Exception as e:
            print(json.dumps({"status": "error", "message": f"Failed writing temporary sing-box config: {e}"}), file=sys.stderr)
            return 1

        # Validate with sing-box check
        check_bin = SINGBOX_BIN if os.path.exists(SINGBOX_BIN) else "sing-box"
        try:
            res_check = subprocess.run([check_bin, "check", "-c", tmp_sb_path], capture_output=True, text=True, timeout=10)
        except Exception as e:
            print(json.dumps({"status": "error", "message": f"sing-box check failed: {e}"}), file=sys.stderr)
            return 1

        if res_check.returncode != 0:
            err_msg = f"sing-box validation rejected generated config: {res_check.stderr.strip() or res_check.stdout.strip()}"
            print(json.dumps({"status": "error", "message": err_msg}), file=sys.stderr)
            return 1

        prev_rules_bytes: Optional[bytes] = None
        if os.path.exists(RULES_FILE_PATH):
            try:
                with open(RULES_FILE_PATH, "rb") as rf:
                    prev_rules_bytes = rf.read()
            except Exception:
                pass
        prev_sb_bytes: Optional[bytes] = None
        if os.path.exists(SINGBOX_CONF_PATH):
            try:
                with open(SINGBOX_CONF_PATH, "rb") as sf:
                    prev_sb_bytes = sf.read()
            except Exception:
                pass

        if prev_rules_bytes is not None:
            atomic_write_text(f"{RULES_FILE_PATH}.bak", prev_rules_bytes.decode("utf-8"), mode=0o644)
        if prev_sb_bytes is not None:
            atomic_write_text(f"{SINGBOX_CONF_PATH}.bak", prev_sb_bytes.decode("utf-8"), mode=0o600)

        atomic_write_text(RULES_FILE_PATH, json.dumps(new_rules, indent=2, ensure_ascii=False), mode=0o644)
        os.replace(tmp_sb_path, SINGBOX_CONF_PATH)
        os.chmod(SINGBOX_CONF_PATH, 0o600)

        sb_proc = get_singbox_process_status()
        if sb_proc["running"]:
            rotate_log_if_needed(LOG_SINGBOX_PATH)
            try:
                subprocess.run(["launchctl", "kickstart", "-k", "system/com.vpnguard.singbox"], capture_output=True, timeout=15)
            except subprocess.TimeoutExpired:
                pass
            ready = False
            for _ in range(10):
                time.sleep(0.3)
                if get_singbox_process_status().get("running") and get_utun_status().get("active"):
                    ready = True
                    break
            if not ready:
                if prev_rules_bytes is not None:
                    atomic_write_text(RULES_FILE_PATH, prev_rules_bytes.decode("utf-8"), mode=0o644)
                if prev_sb_bytes is not None:
                    atomic_write_text(SINGBOX_CONF_PATH, prev_sb_bytes.decode("utf-8"), mode=0o600)
                rotate_log_if_needed(LOG_SINGBOX_PATH)
                subprocess.run(["launchctl", "kickstart", "-k", "system/com.vpnguard.singbox"], capture_output=True, timeout=10)
                print(json.dumps({"status": "error", "message": "sing-box failed health check after rules update; rolled back to .bak"}), file=sys.stderr)
                return 1

        flush_dns_cache()
        print(json.dumps({"status": "ok", "message": "Rules applied, DNS cache flushed, and sing-box updated successfully"}))
        return 0
    except Exception as e:
        print(json.dumps({"status": "error", "message": f"Failed applying configuration: {e}"}), file=sys.stderr)
        return 1
    finally:
        if os.path.exists(tmp_sb_path):
            try:
                os.remove(tmp_sb_path)
            except OSError:
                pass


def cmd_lan_status(args: argparse.Namespace) -> int:
    """Output current GID 888 LAN allowlist configuration, active PF table IPs, and default gateway."""
    cfg = read_lan_allow_config()
    pf_info = get_pf_status()
    is_captive = _read_pause_until() is not None
    active_pf_ips = (
        get_pf_gid888_lan_table_ips()
        if (pf_info.get("anchor_loaded") and not is_captive)
        else []
    )
    payload = {
        "enabled": cfg["enabled"],
        "hosts": cfg["hosts"],
        "activePfIps": active_pf_ips,
        "default_gateway": get_default_gateway_ip(),
    }
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    state_str = f"{C_GREEN}ENABLED{C_RESET}" if cfg["enabled"] else f"{C_DIM}DISABLED{C_RESET}"
    print(f"GID 888 LAN Allowlist: {state_str}")
    print(f"Default Gateway:       {payload['default_gateway'] or 'N/A'}")
    print(f"Configured Hosts ({len(cfg['hosts'])}):")
    for h in cfg["hosts"]:
        lbl = f" — {h['label']}" if h.get("label") else ""
        print(f"  - {h['ip']}{lbl}")
    print(f"Active PF Table IPs:   {', '.join(active_pf_ips) if active_pf_ips else 'none'}")
    return 0


def cmd_lan_discover(args: argparse.Namespace) -> int:
    """Read-only discovery of local Wi-Fi/LAN RFC1918 devices on the physical egress interface."""
    payload = discover_lan_devices()
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    print(f"Interface: {payload.get('interface') or 'N/A'} | Subnet: {payload.get('subnet') or 'N/A'}")
    devices = payload.get("devices") or []
    print(f"Discovered Devices ({len(devices)}):")
    for d in devices:
        lbl = d.get("suggested_label") or d.get("hostname") or d.get("vendor") or ""
        svc = f" [{', '.join(d['services'])}]" if d.get("services") else ""
        print(f"  - {d['ip']}" + (f" — {lbl}" if lbl else "") + svc)
    return 0


def cmd_lan_apply(args: argparse.Namespace) -> int:
    """Validate and atomically apply GID 888 LAN allowlist from --stdin or file with PF rollback."""
    use_stdin = getattr(args, "stdin", False)
    input_path = getattr(args, "path", None)

    try:
        if use_stdin:
            raw_text = read_stdin_bounded()
            raw_payload = json.loads(raw_text)
        else:
            if not input_path or not os.path.exists(input_path):
                raise FileNotFoundError(f"LAN allowlist file not found at {input_path}")
            with open(input_path, "r", encoding="utf-8") as f:
                raw_payload = json.load(f)
        new_cfg = validate_lan_allow_payload(raw_payload)
    except Exception as e:
        print(json.dumps({"status": "error", "message": f"Invalid LAN allowlist input: {e}"}), file=sys.stderr)
        return 1

    try:
        with acquire_state_lock():
            return _cmd_lan_apply_locked(new_cfg)
    except TimeoutError as e:
        print(json.dumps({"status": "error", "message": str(e)}), file=sys.stderr)
        return 1


def _cmd_lan_apply_locked(new_cfg: Dict[str, Any]) -> int:
    prev_json_bytes: Optional[bytes] = None
    if os.path.exists(LAN_ALLOW_JSON_PATH):
        try:
            with open(LAN_ALLOW_JSON_PATH, "rb") as jf:
                prev_json_bytes = jf.read()
        except Exception:
            pass
    prev_txt_bytes: Optional[bytes] = None
    if os.path.exists(LAN_ALLOW_TXT_PATH):
        try:
            with open(LAN_ALLOW_TXT_PATH, "rb") as tf:
                prev_txt_bytes = tf.read()
        except Exception:
            pass

    try:
        write_lan_allow_files(new_cfg)
    except Exception as e:
        print(json.dumps({"status": "error", "message": f"Failed writing LAN allowlist files: {e}"}), file=sys.stderr)
        return 1

    pf_info = get_pf_status()
    is_captive = _read_pause_until() is not None
    if pf_info.get("anchor_loaded") and not is_captive:
        ok, err_msg = sync_pf_gid888_lan_table(kill_removed=True)
        if not ok:
            # Rollback files and PF table on failure
            try:
                if prev_json_bytes is not None:
                    atomic_write_text(LAN_ALLOW_JSON_PATH, prev_json_bytes.decode("utf-8"), mode=0o644)
                elif os.path.exists(LAN_ALLOW_JSON_PATH):
                    os.remove(LAN_ALLOW_JSON_PATH)
                if prev_txt_bytes is not None:
                    atomic_write_text(LAN_ALLOW_TXT_PATH, prev_txt_bytes.decode("utf-8"), mode=0o644)
                elif os.path.exists(LAN_ALLOW_TXT_PATH):
                    os.remove(LAN_ALLOW_TXT_PATH)
                sync_pf_gid888_lan_table(kill_removed=False)
            except Exception:
                pass
            print(json.dumps({"status": "error", "message": f"PF table update failed; rolled back: {err_msg}"}), file=sys.stderr)
            return 1

    active_pf_ips = (
        get_pf_gid888_lan_table_ips()
        if (pf_info.get("anchor_loaded") and not is_captive)
        else []
    )
    print(json.dumps({
        "status": "ok",
        "enabled": new_cfg["enabled"],
        "hosts": new_cfg["hosts"],
        "activePfIps": active_pf_ips,
    }, ensure_ascii=False))
    return 0


__all__ = ['_check_captive_portal_success', '_clear_pause_state', '_cmd_lan_apply_locked', '_cmd_on_locked', '_cmd_rules_apply_locked', '_disable_protection_core', '_enter_captive_portal_mode', '_is_pause_watcher_alive', '_read_pause_token', '_read_pause_until', 'cmd_dns_sync', 'cmd_explain', 'cmd_lan_apply', 'cmd_lan_discover', 'cmd_lan_status', 'cmd_off', 'cmd_on', 'cmd_pause', 'cmd_pause_watcher', 'cmd_resume_if_expired', 'cmd_rules_apply', 'cmd_rules_get']
