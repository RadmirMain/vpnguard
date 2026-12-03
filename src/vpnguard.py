#!/usr/bin/env python3
"""
VPNGuard 3.0 - Advanced Anti-VPN Blinking & IP Leak Prevention System for macOS.
Triple-GID Headless Architecture ensuring zero IP and DNS leaks with transparent sing-box TUN & dedicated Xray-core.

Usage:
    vpnguard status [--json] [--fast]   Check security posture & diagnostics
    vpnguard on                          Arm fail-closed killswitch and daemons
    vpnguard off                         Disarm killswitch (Captive Portal mode)
    vpnguard pause <300|900>             Temporarily disable protection with auto-resume
    vpnguard resume-if-expired           Re-arm protection if pause timer expired
    vpnguard test [--json]               Run 16-point active leak penetration audit
    vpnguard logs --json                 Output sanitized logs and PF/DNS/utun state
    vpnguard rules get                   Output current dynamic rules.json
    vpnguard rules apply [--stdin|path]  Validate and apply rules.json atomically
    vpnguard server list [--json]        List configured upstream server profiles
    vpnguard server ping --json          Measure direct TCP RTT via GID 890 + IP_BOUND_IF
    vpnguard server sync-pf              Re-resolve active relay via GID 890 DNS and load PF
    vpnguard server update [--stdin|p]   Validate and apply upstream server xray.json
    vpnguard run <command...>            Execute command inside fail-closed GID 888 sandbox
    vpnguard shell                       Spawn guarded interactive shell session
    vpnguard watch                       Start continuous local proxy flap monitor
"""

import argparse
import os
import sys
import time

# Ensure sibling vpnguard_core package is importable when executed directly as a script
_SRC_DIR = os.path.dirname(os.path.realpath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from vpnguard_core.constants import (  # noqa: E402,F401
    ACTIVE_SERVER_META_PATH,
    AI_PROXY_DOMAINS,
    API_SECRET_PATH,
    C_BLUE,
    C_BOLD,
    C_CYAN,
    C_DIM,
    C_GREEN,
    C_RED,
    C_RESET,
    C_YELLOW,
    DEFAULT_RULES,
    DESIRED_STATE_PATH,
    DNS_BACKUP_PATH,
    EXEC_HELPER_PATH,
    LAN_ALLOW_JSON_PATH,
    LAN_ALLOW_MAX_HOSTS,
    LAN_ALLOW_TXT_PATH,
    LOCAL_EXEC_HELPER,
    LOG_NETWATCH_PATH,
    LOG_PF_PATH,
    LOG_ROTATE_MAX_BYTES,
    LOG_SINGBOX_PATH,
    LOG_XRAY_PATH,
    MANAGED_DNS_SERVER,
    MAX_STDIN_BYTES,
    PAUSE_TOKEN_FILE,
    PAUSE_UNTIL_FILE,
    PAUSE_WATCHER_PID_FILE,
    PF_ANCHOR_FILE,
    PF_EGRESS_FILE,
    PROJECT_ROOT,
    RU_DIRECT_DOMAINS,
    RULES_FILE_PATH,
    RUN_DIR,
    SCRIPT_DIR,
    SERVERS_FILE_PATH,
    SINGBOX_BIN,
    SINGBOX_CONF_PATH,
    STATE_LOCK_PATH,
    VERSION,
    XRAY_BIN,
    XRAY_CONF_PATH,
)
from vpnguard_core.system import (  # noqa: E402,F401
    _STATE_LOCK_DEPTH,
    _STATE_LOCK_FD,
    _STATE_LOCK_GUARD,
    _launchctl_start_or_restart,
    _resolve_state_lock_path,
    _set_launchd_service_enabled,
    _write_private_validation_file,
    acquire_state_lock,
    atomic_write_text,
    get_or_create_api_secret,
    is_captive_pause_active,
    notify,
    read_desired_state,
    read_stdin_bounded,
    rotate_log_if_needed,
    run_privileged,
    write_desired_state,
)
from vpnguard_core.gid890_worker import (  # noqa: E402,F401
    IP_BOUND_IF_DARWIN,
    _build_dns_a_query,
    _get_physical_default_interface,
    _parse_dns_a_response,
    _probe_tcp_rtt_single,
    _resolve_server_probe_ip,
    _run_in_gid890_worker,
    _skip_dns_name,
    ping_servers_via_gid890,
    resolve_host_ipv4,
    resolve_ipv4_direct_via_gid890,
)
from vpnguard_core.routing import (  # noqa: E402,F401
    _normalize_explain_domain,
    build_singbox_config,
    compile_domain_rules,
    explain_routing_target,
)
from vpnguard_core.network import (  # noqa: E402,F401
    _extract_non_tunnel_interface_ips,
    _extract_xray_endpoint,
    _get_active_en_interfaces,
    _get_daemon_pid,
    _get_service_dns,
    _kill_non_tunnel_pf_states,
    _list_hardware_network_services,
    _parse_pf_blocked_packets,
    _run_pfctl,
    _set_service_dns,
    apply_pf_egress,
    check_port_listening,
    detect_conflicting_vpn_tunnels,
    detect_foreign_dns_resolvers,
    detect_foreign_system_proxies,
    discover_lan_devices,
    flush_dns_cache,
    format_pf_egress_rule,
    get_active_relay_endpoint,
    get_active_relay_ip,
    get_default_gateway_ip,
    get_netwatch_process_status,
    get_pf_blocked_packets,
    get_pf_gid888_lan_table_ips,
    get_pf_status,
    get_singbox_process_status,
    get_utun_status,
    get_xray_process_status,
    query_http_proxy_ip,
    query_physical_ip,
    query_socks5_ip,
    read_lan_allow_config,
    restore_system_dns,
    sync_active_server_metadata,
    sync_pf_gid888_lan_table,
    sync_system_dns,
    validate_lan_allow_payload,
    validate_rfc1918_host_ip,
    write_lan_allow_files,
    write_pf_egress_file,
)
from vpnguard_core.servers import (  # noqa: E402,F401
    _prepare_xray_config_for_daemon,
    _resolve_server_id_arg,
    activate_server,
    cmd_server_activate,
    cmd_server_delete,
    cmd_server_import_vless,
    cmd_server_list,
    cmd_server_ping,
    cmd_server_sync_pf,
    cmd_server_update,
    load_servers_store,
    parse_vless_uri,
    parse_xray_server_json,
    save_servers_store,
    validate_xray_config,
)
from vpnguard_core.sandbox import (  # noqa: E402,F401
    cmd_run,
    cmd_shell,
    cmd_watch,
    resolve_active_proxy,
)
from vpnguard_core.lifecycle import (  # noqa: E402,F401
    _check_captive_portal_success,
    _clear_pause_state,
    _cmd_on_locked,
    _cmd_rules_apply_locked,
    _disable_protection_core,
    _enter_captive_portal_mode,
    _is_pause_watcher_alive,
    _read_pause_token,
    _read_pause_until,
    cmd_dns_sync,
    cmd_explain,
    cmd_lan_apply,
    cmd_lan_discover,
    cmd_lan_status,
    cmd_off,
    cmd_on,
    cmd_pause,
    cmd_pause_watcher,
    cmd_resume_if_expired,
    cmd_rules_apply,
    cmd_rules_get,
)
from vpnguard_core.diagnostics import (  # noqa: E402,F401
    _collect_sensitive_literals,
    _run_diag_cmd,
    _tail_file_lines,
    cmd_logs,
    cmd_status,
    cmd_test,
    redact_sensitive_text,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="vpnguard",
        description="VPNGuard 3.0 - Anti-VPN Blinking & IP Leak Prevention System for macOS"
    )
    parser.add_argument("--version", action="version", version=f"vpnguard {VERSION}")

    subparsers = parser.add_subparsers(dest="command", help="Sub-commands")

    # on
    p_on = subparsers.add_parser("on", help="Enable VPNGuard system protection (xray + sing-box + PF killswitch)")
    p_on.add_argument("--force", action="store_true", help="Enable protection even if a conflicting VPN tunnel is detected")
    p_on.set_defaults(func=cmd_on)

    # off
    p_off = subparsers.add_parser("off", help="Disable killswitch and stop sing-box (Captive Portal mode)")
    p_off.set_defaults(func=cmd_off)

    # pause
    p_pause = subparsers.add_parser("pause", help="Temporarily disable protection with fail-safe auto-resume")
    p_pause.add_argument("seconds", type=int, help="Pause duration in seconds (60-3600)")
    p_pause.set_defaults(func=cmd_pause)

    # pause-watcher (internal)
    p_pause_watcher = subparsers.add_parser("pause-watcher", help=argparse.SUPPRESS)
    p_pause_watcher.set_defaults(func=cmd_pause_watcher)

    # resume-if-expired
    p_resume_exp = subparsers.add_parser("resume-if-expired", help="Re-arm protection if pause timer expired")
    p_resume_exp.set_defaults(func=cmd_resume_if_expired)

    # dns-sync
    p_dnssync = subparsers.add_parser("dns-sync", help="Sync active interface DNS to managed resolver while protection is on")
    p_dnssync.set_defaults(func=cmd_dns_sync)

    # status
    p_status = subparsers.add_parser("status", help="Check security posture and dependencies")
    p_status.add_argument("--json", action="store_true", help="Output status in JSON format")
    p_status.add_argument("--fast", action="store_true", help="Skip external egress IP curl checks")
    p_status.set_defaults(func=cmd_status)

    # test
    p_test = subparsers.add_parser("test", help="Run active leak penetration test suite")
    p_test.add_argument("--json", action="store_true", help="Output test results in JSON format")
    p_test.set_defaults(func=cmd_test)

    # logs
    p_logs = subparsers.add_parser("logs", help="Output sanitized diagnostic logs and PF/DNS state")
    p_logs.add_argument("--json", action="store_true", help="Output logs in JSON format")
    p_logs.set_defaults(func=cmd_logs)

    # explain
    p_explain = subparsers.add_parser("explain", help="Explain Static Policy routing decision for a domain, URL, or app")
    p_explain.add_argument("target", help="Domain, URL, .app path, or process name")
    p_explain.add_argument("--json", action="store_true", help="Output explanation in JSON format")
    p_explain.set_defaults(func=cmd_explain)

    # rules
    p_rules = subparsers.add_parser("rules", help="Manage dynamic routing rules (rules.json)")
    rules_sub = p_rules.add_subparsers(dest="rules_action", help="Rules action")

    p_rules_get = rules_sub.add_parser("get", help="Get current rules.json")
    p_rules_get.set_defaults(func=cmd_rules_get)

    p_rules_apply = rules_sub.add_parser("apply", help="Apply new rules from a JSON file or --stdin")
    p_rules_apply.add_argument("path", nargs="?", help="Path to rules JSON file")
    p_rules_apply.add_argument("--stdin", action="store_true", help="Read rules JSON from stdin (max 1 MiB)")
    p_rules_apply.set_defaults(func=cmd_rules_apply)

    # lan
    p_lan = subparsers.add_parser("lan", help="Manage GID 888 sandbox LAN device allowlist")
    lan_sub = p_lan.add_subparsers(dest="lan_action", help="LAN allowlist action")

    p_lan_status = lan_sub.add_parser("status", help="Show GID 888 LAN allowlist status")
    p_lan_status.add_argument("--json", action="store_true", help="Output in JSON format")
    p_lan_status.set_defaults(func=cmd_lan_status)

    p_lan_discover = lan_sub.add_parser("discover", help="Discover local Wi-Fi/LAN RFC1918 devices (read-only)")
    p_lan_discover.add_argument("--json", action="store_true", help="Output in JSON format")
    p_lan_discover.set_defaults(func=cmd_lan_discover)

    p_lan_apply = lan_sub.add_parser("apply", help="Apply GID 888 LAN allowlist from JSON file or --stdin")
    p_lan_apply.add_argument("path", nargs="?", help="Path to lan_allow JSON file")
    p_lan_apply.add_argument("--stdin", action="store_true", help="Read lan_allow JSON from stdin")
    p_lan_apply.set_defaults(func=cmd_lan_apply)

    # server
    p_server = subparsers.add_parser("server", help="Manage upstream Xray server configuration and profiles")
    server_sub = p_server.add_subparsers(dest="server_action", help="Server action")

    p_server_list = server_sub.add_parser("list", help="List configured upstream servers")
    p_server_list.add_argument("--json", action="store_true", help="Output in JSON format")
    p_server_list.set_defaults(func=cmd_server_list)

    p_server_import = server_sub.add_parser("import-vless", help="Import server profile from vless:// URI or JSON (--stdin or file)")
    p_server_import.add_argument("path", nargs="?", help="Path to file containing vless:// URI")
    p_server_import.add_argument("--stdin", action="store_true", help="Read vless:// URI or JSON from stdin")
    p_server_import.set_defaults(func=cmd_server_import_vless)

    p_server_activate = server_sub.add_parser("activate", help="Activate upstream server profile by ID")
    p_server_activate.add_argument("server_id", nargs="?", help="Server ID (UUID) to activate")
    p_server_activate.add_argument("--stdin", action="store_true", help="Read server ID from stdin")
    p_server_activate.set_defaults(func=cmd_server_activate)

    p_server_delete = server_sub.add_parser("delete", help="Delete inactive upstream server profile by ID")
    p_server_delete.add_argument("server_id", nargs="?", help="Server ID (UUID) to delete")
    p_server_delete.add_argument("--stdin", action="store_true", help="Read server ID from stdin")
    p_server_delete.set_defaults(func=cmd_server_delete)

    p_server_update = server_sub.add_parser("update", help="Update upstream server from Xray JSON (--stdin or file)")
    p_server_update.add_argument("path", nargs="?", help="Path to new Xray JSON configuration")
    p_server_update.add_argument("--stdin", action="store_true", help="Read Xray JSON from stdin")
    p_server_update.set_defaults(func=cmd_server_update)

    p_server_sync_pf = server_sub.add_parser("sync-pf", help="Regenerate and load PF sub-anchor vpnguard/egress")
    p_server_sync_pf.set_defaults(func=cmd_server_sync_pf)

    p_server_ping = server_sub.add_parser("ping", help="Measure direct TCP latency (ms) to all configured servers")
    p_server_ping.add_argument("--json", action="store_true", help="Output ping results in JSON format")
    p_server_ping.set_defaults(func=cmd_server_ping)

    # run
    p_run = subparsers.add_parser("run", help="Execute command inside guarded sandbox")
    p_run.add_argument("--no-socks", action="store_true", help="Disable ALL_PROXY to protect Python 'requests' without PySocks")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Command and arguments to execute")
    p_run.set_defaults(func=cmd_run)

    # shell
    p_shell = subparsers.add_parser("shell", help="Spawn interactive guarded shell")
    p_shell.add_argument("--no-socks", action="store_true", help="Disable ALL_PROXY in subshell")
    p_shell.set_defaults(func=cmd_shell)

    # watch
    p_watch = subparsers.add_parser("watch", help="Monitor VPN health and alert on flaps")
    p_watch.add_argument("--interval", type=float, default=5.0, help="Polling interval in seconds (min 0.5)")
    p_watch.set_defaults(func=cmd_watch)

    args = parser.parse_args()

    if not args.command:
        return cmd_status(args)

    if args.command == "rules" and not getattr(args, "rules_action", None):
        p_rules.print_help()
        return 1

    if args.command == "lan" and not getattr(args, "lan_action", None):
        p_lan.print_help()
        return 1

    if args.command == "server" and not getattr(args, "server_action", None):
        p_server.print_help()
        return 1

    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        import traceback
        tb_text = traceback.format_exc()
        if os.geteuid() == 0:
            try:
                cli_log = "/var/log/vpnguard-cli.log"
                rotate_log_if_needed(cli_log)
                fd = os.open(cli_log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as lf:
                    lf.write(f"\n--- {time.strftime('%Y-%m-%d %H:%M:%S')} ---\n{redact_sensitive_text(tb_text)}")
            except Exception:
                pass
        print(f"{C_RED}[!] Internal error: {type(exc).__name__}: {exc}{C_RESET}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
