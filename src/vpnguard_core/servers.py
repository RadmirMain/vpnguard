"""VPNGuard 3.0 core module: servers."""

import argparse
import copy
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
import uuid
from typing import Any, Dict, List, Optional, Tuple

from .constants import (
    C_BOLD,
    C_CYAN,
    C_GREEN,
    C_RED,
    C_RESET,
    C_YELLOW,
    DEFAULT_RULES,
    LOG_SINGBOX_PATH,
    LOG_XRAY_PATH,
    PF_EGRESS_FILE,
    RULES_FILE_PATH,
    SERVERS_FILE_PATH,
    SINGBOX_BIN,
    SINGBOX_CONF_PATH,
    XRAY_BIN,
    XRAY_CONF_PATH,
)
from .gid890_worker import (
    ping_servers_via_gid890,
    resolve_host_ipv4,
    resolve_ipv4_direct_via_gid890,
)
from .network import (
    _extract_xray_endpoint,
    apply_pf_egress,
    check_port_listening,
    flush_dns_cache,
    get_active_relay_endpoint,
    get_pf_status,
    get_singbox_process_status,
    get_utun_status,
    get_xray_process_status,
    sync_active_server_metadata,
    write_pf_egress_file,
)
from .routing import build_singbox_config
from .system import (
    _launchctl_start_or_restart,
    _write_private_validation_file,
    acquire_state_lock,
    atomic_write_text,
    is_captive_pause_active,
    read_desired_state,
    read_stdin_bounded,
    rotate_log_if_needed,
    run_privileged,
)

def validate_xray_config(xray_data: Dict[str, Any]) -> Tuple[bool, str]:
    """Validate Xray JSON configuration using vpnguard-xray run -test."""
    xray_bin = XRAY_BIN if os.path.exists(XRAY_BIN) else "xray"
    tmp_dir: Optional[str] = None
    try:
        test_data = copy.deepcopy(xray_data)
        test_data["log"] = {
            "access": "none",
            "loglevel": "warning"
        }
        tmp_dir, tmp_path = _write_private_validation_file("xray_val_", test_data)

        res = subprocess.run([xray_bin, "run", "-test", "-c", tmp_path], capture_output=True, text=True, timeout=10)
        if res.returncode == 0:
            return True, "Configuration OK."
        else:
            err = res.stderr.strip() or res.stdout.strip()
            return False, err
    except Exception as e:
        return False, f"Failed to execute Xray test binary: {e}"
    finally:
        if tmp_dir and os.path.exists(tmp_dir):
            try:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            except Exception:
                pass


def parse_vless_uri(uri: str) -> Dict[str, Any]:
    """
    Parse a standard vless:// URI and generate a compliant, hardened Xray configuration.
    
    Format:
        vless://<uuid>@<host>:<port>?<query>#<remark>
        
    Guarantees:
        - Inbounds: strictly loopback-only SOCKS 127.0.0.1:18088 (udp: false) & HTTP 127.0.0.1:18089
        - Outbounds: strictly 'proxy' and 'block'. No direct/freedom!
        - Routing: all incoming traffic routed strictly to 'proxy'
    """
    uri = uri.strip()
    if not uri.startswith("vless://"):
        raise ValueError("Invalid URI scheme: must begin with 'vless://'")

    # Extract remark (#fragment)
    before_hash, sep_hash, remark_part = uri.partition("#")
    remark = urllib.parse.unquote(remark_part).strip() if sep_hash else ""

    # Extract query (?query)
    before_query, sep_query, query_part = before_hash.partition("?")
    query_params: Dict[str, List[str]] = {}
    if sep_query:
        query_params = urllib.parse.parse_qs(query_part, keep_blank_values=True)

    def get_param(key: str, default: str = "") -> str:
        for k, v in query_params.items():
            if k.lower() == key.lower() and v:
                return urllib.parse.unquote(v[0]).strip()
        return default

    # Extract user ID and host:port
    after_scheme = before_query[8:]  # strip 'vless://'
    if "@" not in after_scheme:
        raise ValueError("Invalid VLESS URI: missing '@' separating UUID and server address")

    uuid_str, _, host_port = after_scheme.partition("@")
    uuid_str = uuid_str.strip()
    try:
        uuid.UUID(uuid_str)
    except Exception:
        raise ValueError(f"Invalid UUID in VLESS URI: '{uuid_str}'")

    host_port = host_port.strip()
    if host_port.startswith("["):
        host, _, port_part = host_port[1:].partition("]:")
    else:
        host, _, port_part = host_port.partition(":")

    host = host.strip()
    if not host:
        raise ValueError("Invalid VLESS URI: host cannot be empty")

    port = 443
    if port_part:
        try:
            port = int(port_part.strip())
            if not (1 <= port <= 65535):
                raise ValueError()
        except Exception:
            raise ValueError(f"Invalid port in VLESS URI: '{port_part}'")

    if not remark:
        remark = f"{host}:{port}"

    # Query parameters
    transport = get_param("type", "tcp").lower()
    if transport in ["raw", ""]:
        transport = "tcp"

    security = get_param("security", "none").lower()
    if security not in ["reality", "tls", "none"]:
        security = "none"

    flow = get_param("flow", "")
    sni = get_param("sni", get_param("serverName", host))
    fp = get_param("fp", get_param("fingerprint", "chrome"))
    alpn_raw = get_param("alpn", "")
    alpn: List[str] = [x.strip() for x in alpn_raw.split(",") if x.strip()] if alpn_raw else []

    allow_insecure_val = get_param("allowInsecure", "0").lower()
    allow_insecure = allow_insecure_val in ["1", "true", "yes"]

    pbk = get_param("pbk", get_param("publicKey", ""))
    sid = get_param("sid", get_param("shortId", ""))
    spx = get_param("spx", get_param("spiderX", "/"))

    path = get_param("path", "/")
    header_host = get_param("host", sni if sni else host)
    mode = get_param("mode", "auto" if transport == "xhttp" else "gun")
    service_name = get_param("serviceName", "")
    authority = get_param("authority", sni if sni else host)
    extra_raw = get_param("extra", "")
    extra_dict: Optional[Dict[str, Any]] = None
    if extra_raw:
        try:
            parsed_extra = json.loads(extra_raw)
            if isinstance(parsed_extra, dict):
                extra_dict = parsed_extra
        except Exception:
            pass

    # User entry
    user_entry: Dict[str, Any] = {
        "id": uuid_str,
        "encryption": "none",
        "level": 8
    }
    if flow:
        user_entry["flow"] = flow

    # StreamSettings
    stream_settings: Dict[str, Any] = {
        "network": transport,
        "security": security
    }

    if security == "reality":
        if not pbk:
            raise ValueError("VLESS Reality URI must include 'pbk' (publicKey)")
        stream_settings["realitySettings"] = {
            "show": False,
            "fingerprint": fp if fp else "chrome",
            "serverName": sni,
            "publicKey": pbk,
            "shortId": sid,
            "spiderX": spx if spx else "/"
        }
    elif security == "tls":
        tls_settings: Dict[str, Any] = {
            "allowInsecure": allow_insecure,
            "serverName": sni,
            "fingerprint": fp if fp else "chrome",
            "show": False
        }
        if alpn:
            tls_settings["alpn"] = alpn
        elif transport == "xhttp":
            tls_settings["alpn"] = ["h2", "h3"]
        stream_settings["tlsSettings"] = tls_settings

    # Transport-specific stream blocks
    if transport == "xhttp":
        xhttp_block: Dict[str, Any] = {
            "path": path if path else "/",
            "host": header_host,
            "mode": mode if mode else "auto"
        }
        if extra_dict:
            xhttp_block["extra"] = extra_dict
        stream_settings["xhttpSettings"] = xhttp_block
    elif transport == "ws":
        stream_settings["wsSettings"] = {
            "path": path if path else "/",
            "headers": {
                "Host": header_host
            }
        }
    elif transport == "grpc":
        grpc_block: Dict[str, Any] = {
            "serviceName": service_name,
            "multiMode": (mode.lower() == "multi")
        }
        if authority:
            grpc_block["authority"] = authority
        stream_settings["grpcSettings"] = grpc_block

    # Strict loopback listeners only
    inbounds = [
        {
            "tag": "socks-in",
            "port": 18088,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {
                "auth": "noauth",
                "udp": False
            }
        },
        {
            "tag": "http-in",
            "port": 18089,
            "listen": "127.0.0.1",
            "protocol": "http",
            "settings": {
                "allowTransparent": False
            }
        }
    ]

    proxy_outbound = {
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [user_entry]
                }
            ]
        },
        "streamSettings": stream_settings
    }

    block_outbound = {
        "tag": "block",
        "protocol": "blackhole",
        "settings": {
            "response": {
                "type": "none"
            }
        }
    }

    routing = {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "inboundTag": ["socks-in", "http-in"],
                "outboundTag": "proxy"
            }
        ]
    }

    log_config = {
        "access": "none",
        "loglevel": "warning"
    }

    xray_config = {
        "log": log_config,
        "inbounds": inbounds,
        "outbounds": [proxy_outbound, block_outbound],
        "routing": routing
    }

    resolved_ips = resolve_host_ipv4(host)
    effective_allow_insecure = bool(security == "tls" and allow_insecure)
    if effective_allow_insecure:
        print(
            f"{C_YELLOW}[!] Security Warning: Server '{remark}' enables allowInsecure=1 "
            f"(TLS certificate verification disabled — vulnerable to MITM).{C_RESET}",
            file=sys.stderr,
        )

    profile = {
        "id": str(uuid.uuid4()),
        "name": remark,
        "protocol": "vless",
        "host": host,
        "resolvedIps": resolved_ips,
        "port": port,
        "transport": transport,
        "security": security,
        "sni": sni,
        "flow": flow,
        "allowInsecure": effective_allow_insecure,
        "rawUri": uri,
        "xrayConfig": xray_config
    }
    return profile


def _parse_valid_port(raw_port: Any) -> int:
    """Strictly parse and validate a TCP/UDP port in 1..65535 (rejecting booleans and non-integers)."""
    if isinstance(raw_port, bool) or raw_port is None:
        raise ValueError(f"Invalid server port: '{raw_port}' (expected integer 1..65535)")
    try:
        port_val = int(raw_port) if isinstance(raw_port, int) else int(str(raw_port).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid server port: '{raw_port}' (expected integer 1..65535)") from exc
    if not (1 <= port_val <= 65535):
        raise ValueError(f"Server port out of range (1..65535): {port_val}")
    return port_val


def _coerce_allow_insecure_flag(raw_val: Any) -> bool:
    if isinstance(raw_val, bool):
        return raw_val
    if isinstance(raw_val, int):
        return raw_val != 0
    if isinstance(raw_val, str):
        return raw_val.strip().lower() in ("1", "true", "yes")
    return False


def _is_server_profile_insecure(server: Dict[str, Any]) -> bool:
    if _coerce_allow_insecure_flag(server.get("allowInsecure", False)):
        return True
    xc = server.get("xrayConfig")
    if isinstance(xc, dict):
        for out in xc.get("outbounds", []):
            if not isinstance(out, dict):
                continue
            stream = out.get("streamSettings")
            if isinstance(stream, dict) and str(stream.get("security", "")).lower() == "tls":
                tls = stream.get("tlsSettings")
                if isinstance(tls, dict) and _coerce_allow_insecure_flag(tls.get("allowInsecure", False)):
                    return True
    return False


def parse_xray_server_json(data: Dict[str, Any], default_name: str = "Imported Profile") -> Dict[str, Any]:
    """
    Parse a JSON object containing outbounds (e.g. from Happ/v2ray/xray export)
    and extract the upstream proxy outbound, generating a strictly isolated VPNGuard Xray config.
    """
    remarks = data.get("remarks") or data.get("name") or default_name
    outbounds = data.get("outbounds", [])
    if not outbounds and "protocol" in data:
        # User passed a single outbound dictionary
        outbounds = [data]

    routing_cfg = data.get("routing")
    if isinstance(routing_cfg, dict):
        balancers = routing_cfg.get("balancers")
        if isinstance(balancers, list) and len(balancers) > 0:
            raise ValueError("Multi-outbound routing balancers are not supported; please import a single-server profile")

    proxy_outbounds = []
    for out in outbounds:
        if not isinstance(out, dict):
            continue
        proto = out.get("protocol", "").lower()
        tag = out.get("tag", "").lower()
        if proto in ["freedom", "direct"] or tag == "direct":
            continue
        if proto in ["vless", "vmess", "trojan", "shadowsocks"]:
            proxy_outbounds.append(copy.deepcopy(out))

    if not proxy_outbounds:
        raise ValueError("Could not find a valid proxy outbound (vless/vmess/trojan/shadowsocks)")
    if len(proxy_outbounds) > 1:
        raise ValueError("Multiple proxy outbounds detected; VPNGuard supports only a single upstream proxy outbound per profile")

    proxy_outbound = proxy_outbounds[0]
    proxy_outbound.pop("sendThrough", None)

    stream_check = proxy_outbound.get("streamSettings")
    if isinstance(stream_check, dict):
        sockopt = stream_check.get("sockopt")
        if isinstance(sockopt, dict) and sockopt.get("dialerProxy"):
            raise ValueError("Chained proxy via streamSettings.sockopt.dialerProxy is not supported")

    settings = proxy_outbound.get("settings", {})
    vnext = settings.get("vnext", [])
    servers = settings.get("servers", [])
    host = ""
    port = 443
    flow = ""

    if vnext and "address" in vnext[0]:
        host = str(vnext[0]["address"]).strip()
        port = _parse_valid_port(vnext[0].get("port", 443))
        vnext[0]["port"] = port
        users = vnext[0].get("users", [])
        if users:
            flow = users[0].get("flow", "")
    elif servers and "address" in servers[0]:
        host = str(servers[0]["address"]).strip()
        port = _parse_valid_port(servers[0].get("port", 443))
        servers[0]["port"] = port

    if not host:
        raise ValueError("Proxy outbound has missing or empty address")

    stream = proxy_outbound.get("streamSettings", {})
    transport = stream.get("network", "tcp")
    security = stream.get("security", "none")
    sni = ""
    allow_insecure = False
    if security == "reality":
        sni = stream.get("realitySettings", {}).get("serverName", "")
    elif security == "tls":
        tls_cfg = stream.get("tlsSettings", {})
        if isinstance(tls_cfg, dict):
            sni = tls_cfg.get("serverName", "")
            allow_insecure = _coerce_allow_insecure_flag(tls_cfg.get("allowInsecure", False))
    if allow_insecure:
        print(
            f"{C_YELLOW}[!] Security Warning: Server '{remarks}' enables allowInsecure=true "
            f"(TLS certificate verification disabled — vulnerable to MITM).{C_RESET}",
            file=sys.stderr,
        )

    # Force secure loopback inbounds only
    inbounds = [
        {
            "tag": "socks-in",
            "port": 18088,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False}
        },
        {
            "tag": "http-in",
            "port": 18089,
            "listen": "127.0.0.1",
            "protocol": "http",
            "settings": {"allowTransparent": False}
        }
    ]

    proxy_outbound["tag"] = "proxy"
    block_outbound = {
        "tag": "block",
        "protocol": "blackhole",
        "settings": {"response": {"type": "none"}}
    }

    routing = {
        "domainStrategy": "AsIs",
        "rules": [
            {
                "type": "field",
                "inboundTag": ["socks-in", "http-in"],
                "outboundTag": "proxy"
            }
        ]
    }

    log_config = {
        "access": "none",
        "loglevel": "warning"
    }

    xray_config = {
        "log": log_config,
        "inbounds": inbounds,
        "outbounds": [proxy_outbound, block_outbound],
        "routing": routing
    }

    resolved_ips = resolve_host_ipv4(host)

    profile = {
        "id": str(uuid.uuid4()),
        "name": remarks,
        "protocol": proxy_outbound.get("protocol", "vless"),
        "host": host,
        "resolvedIps": resolved_ips,
        "port": port,
        "transport": transport,
        "security": security,
        "sni": sni,
        "flow": flow,
        "allowInsecure": allow_insecure,
        "rawUri": "",
        "xrayConfig": xray_config
    }
    return profile


def load_servers_store(store_path: Optional[str] = None, persist_if_migrated: bool = True) -> Dict[str, Any]:
    """Load server profiles from servers.json, migrating active xray.json if empty.

    Lock-free read-only callers MUST pass persist_if_migrated=False: the migrated
    store is then returned in memory only and nothing is written without state lock.
    """
    target_path = store_path or SERVERS_FILE_PATH
    store = None
    changed = False
    if os.path.exists(target_path):
        try:
            with open(target_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict) and "servers" in data:
                    store = data
        except Exception as e:
            print(f"[!] Warning loading {target_path}: {e}", file=sys.stderr)

    if not store:
        store = {"activeId": "", "servers": []}

    # Initial seeding only from live xray.json when initializing the system store
    if not store.get("servers") and target_path == SERVERS_FILE_PATH and os.path.exists(XRAY_CONF_PATH):
        try:
            with open(XRAY_CONF_PATH, "r", encoding="utf-8") as xf:
                primary_cfg = json.load(xf)
            migrated = parse_xray_server_json(primary_cfg, default_name="Основной сервер")
            store["servers"] = [migrated]
            store["activeId"] = migrated["id"]
            changed = True
        except Exception as e:
            print(f"[!] Warning migrating {XRAY_CONF_PATH}: {e}", file=sys.stderr)

    if not store.get("activeId") and store.get("servers"):
        store["activeId"] = store["servers"][0]["id"]
        changed = True

    # Reads are side-effect free: persist only after a real migration/normalisation.
    if changed and persist_if_migrated:
        try:
            save_servers_store(store, target_path)
        except Exception:
            pass

    return store


def save_servers_store(store: Dict[str, Any], store_path: Optional[str] = None) -> None:
    """Save server profiles to servers.json with mode 600 and root:wheel ownership."""
    target_path = store_path or SERVERS_FILE_PATH
    os.makedirs(os.path.dirname(target_path), exist_ok=True)
    atomic_write_text(
        target_path,
        json.dumps(store, indent=2, ensure_ascii=False),
        mode=0o600,
    )
    if target_path == SERVERS_FILE_PATH:
        sync_active_server_metadata(store)


def activate_server(server_id: str, store_path: Optional[str] = None) -> Tuple[bool, str]:
    """
    Atomically switch active upstream server to server_id with full rollback on failure.
    Resolves domains directly via GID 890 + IP_BOUND_IF (bypassing dead/old tunnels).
    When VPN is OFF, updates configs without kickstarting daemons; when ON, verifies xray + utun99.
    """
    store = load_servers_store(store_path)
    server = None
    for s in store.get("servers", []):
        if s.get("id") == server_id:
            server = s
            break

    if not server:
        return False, f"Server profile '{server_id}' not found in store"

    host = server.get("host", "").strip()
    if not host:
        return False, "Server profile has invalid empty host address"
    port = int(server.get("port", 443))

    resolved_ips = resolve_ipv4_direct_via_gid890(host)
    if not resolved_ips:
        return False, f"Failed to resolve host '{host}' to any IPv4 address via GID 890 direct DNS"
    server["resolvedIps"] = resolved_ips

    xray_config = server.get("xrayConfig")
    if not xray_config or not isinstance(xray_config, dict):
        return False, "Server profile does not contain valid xrayConfig"

    # Step 1: Validate new Xray configuration
    xray_valid, xray_err = validate_xray_config(xray_config)
    if not xray_valid:
        return False, f"Xray syntax validation failed: {xray_err}"

    # Step 2: Validate new sing-box configuration
    current_rules = DEFAULT_RULES
    if os.path.exists(RULES_FILE_PATH):
        try:
            with open(RULES_FILE_PATH, "r", encoding="utf-8") as rf:
                current_rules = json.load(rf)
        except Exception:
            pass

    updated_sb = build_singbox_config(current_rules, relay_ip=resolved_ips)
    tmp_sb_dir: Optional[str] = None
    try:
        tmp_sb_dir, tmp_sb = _write_private_validation_file("singbox_val_", updated_sb)
        sb_bin = SINGBOX_BIN if os.path.exists(SINGBOX_BIN) else "sing-box"
        res_sb = subprocess.run([sb_bin, "check", "-c", tmp_sb], capture_output=True, text=True, timeout=10)
        if res_sb.returncode != 0:
            err = res_sb.stderr.strip() or res_sb.stdout.strip()
            return False, f"Sing-box validation failed: {err}"
    finally:
        if tmp_sb_dir and os.path.exists(tmp_sb_dir):
            try:
                shutil.rmtree(tmp_sb_dir, ignore_errors=True)
            except Exception:
                pass

    desired = read_desired_state()
    sb_proc = get_singbox_process_status()
    pf_info = get_pf_status()
    captive_active = is_captive_pause_active()
    # Never kickstart daemons over the captive PF anchor: update configs offline instead.
    vpn_active = (not captive_active) and (desired != "off") and (sb_proc.get("running", False) or pf_info.get("anchor_loaded", False))

    # Offline activation: update persisted configs & active_server.json without kickstarting daemons
    if not vpn_active:
        try:
            write_pf_egress_file(resolved_ips, port, PF_EGRESS_FILE)
            xray_to_write = _prepare_xray_config_for_daemon(xray_config)
            atomic_write_text(XRAY_CONF_PATH, json.dumps(xray_to_write, indent=2, ensure_ascii=False), mode=0o640, group_name="vpnguard-proxy")
            atomic_write_text(SINGBOX_CONF_PATH, json.dumps(updated_sb, indent=2, ensure_ascii=False), mode=0o600)
            store["activeId"] = server_id
            save_servers_store(store, store_path)
            return True, f"Server '{server.get('name')}' activated (VPN is currently off)"
        except Exception as e:
            return False, f"Failed saving offline server configuration: {e}"

    # BOTH CHECKS PASSED & VPN IS ACTIVE: Proceed to apply with .bak rollback backup
    prev_xray_bytes: Optional[bytes] = None
    if os.path.exists(XRAY_CONF_PATH):
        try:
            with open(XRAY_CONF_PATH, "rb") as f:
                prev_xray_bytes = f.read()
        except Exception:
            pass

    prev_sb_bytes: Optional[bytes] = None
    if os.path.exists(SINGBOX_CONF_PATH):
        try:
            with open(SINGBOX_CONF_PATH, "rb") as f:
                prev_sb_bytes = f.read()
        except Exception:
            pass

    prev_egress_text: Optional[str] = None
    if os.path.exists(PF_EGRESS_FILE):
        try:
            with open(PF_EGRESS_FILE, "r", encoding="utf-8") as f:
                prev_egress_text = f.read()
        except Exception:
            pass

    prev_active_id = store.get("activeId", "")
    daemons_restarted = False

    def _rollback_activation() -> None:
        if prev_xray_bytes is not None:
            try:
                atomic_write_text(XRAY_CONF_PATH, prev_xray_bytes.decode("utf-8"), mode=0o640, group_name="vpnguard-proxy")
            except Exception:
                pass
        if prev_sb_bytes is not None:
            try:
                atomic_write_text(SINGBOX_CONF_PATH, prev_sb_bytes.decode("utf-8"), mode=0o600)
            except Exception:
                pass
        if prev_egress_text is not None:
            try:
                atomic_write_text(PF_EGRESS_FILE, prev_egress_text, mode=0o644)
                run_privileged(["pfctl", "-a", "vpnguard/egress", "-f", PF_EGRESS_FILE], timeout=10)
            except Exception:
                pass
        elif os.path.exists(PF_EGRESS_FILE):
            try:
                os.remove(PF_EGRESS_FILE)
                run_privileged(["pfctl", "-a", "vpnguard/egress", "-F", "all"], timeout=10)
            except Exception:
                pass
        store["activeId"] = prev_active_id
        try:
            save_servers_store(store, store_path)
        except Exception:
            pass
        if daemons_restarted:
            for svc, plist in (
                ("system/com.vpnguard.xray", "/Library/LaunchDaemons/com.vpnguard.xray.plist"),
                ("system/com.vpnguard.singbox", "/Library/LaunchDaemons/com.vpnguard.singbox.plist"),
            ):
                try:
                    _launchctl_start_or_restart(svc, plist, timeout=10)
                except Exception:
                    pass

    try:
        if prev_xray_bytes is not None:
            atomic_write_text(f"{XRAY_CONF_PATH}.bak", prev_xray_bytes.decode("utf-8"), mode=0o640, group_name="vpnguard-proxy")
        if prev_sb_bytes is not None:
            atomic_write_text(f"{SINGBOX_CONF_PATH}.bak", prev_sb_bytes.decode("utf-8"), mode=0o600)

        # 1. Update persistent pf.egress.conf & live sub-anchor vpnguard/egress (no PROJECT_ROOT writes)
        eg_ok, eg_err = apply_pf_egress(resolved_ips, port)
        if not eg_ok:
            _rollback_activation()
            return False, f"Failed updating PF sub-anchor vpnguard/egress: {eg_err}"

        # 2. Atomically replace xray.json (strip duplicate error file log owned by launchd) and sing-box.json
        xray_to_write = _prepare_xray_config_for_daemon(xray_config)
        atomic_write_text(XRAY_CONF_PATH, json.dumps(xray_to_write, indent=2, ensure_ascii=False), mode=0o640, group_name="vpnguard-proxy")
        atomic_write_text(SINGBOX_CONF_PATH, json.dumps(updated_sb, indent=2, ensure_ascii=False), mode=0o600)

        # 3. Update store & non-sensitive metadata
        store["activeId"] = server_id
        save_servers_store(store, store_path)

        # 4. Rotate large daemon logs cleanly before launchctl bootstrap/kickstart reopens descriptors
        rotate_log_if_needed(LOG_XRAY_PATH, owner_user="_vpnguard_proxy", group_name="vpnguard-proxy")
        rotate_log_if_needed(LOG_SINGBOX_PATH)
        daemons_restarted = True
        _launchctl_start_or_restart("system/com.vpnguard.xray", "/Library/LaunchDaemons/com.vpnguard.xray.plist", timeout=10)
        _launchctl_start_or_restart("system/com.vpnguard.singbox", "/Library/LaunchDaemons/com.vpnguard.singbox.plist", timeout=10)

        # 5. Monitor for up to 6 seconds: verify xray ports AND utun99 come up
        daemons_ok = False
        last_failures: List[str] = []
        for _ in range(12):
            time.sleep(0.5)
            x_stat = get_xray_process_status()
            s_stat = get_singbox_process_status()
            p_socks = check_port_listening("127.0.0.1", 18088, timeout=0.3)
            p_http = check_port_listening("127.0.0.1", 18089, timeout=0.3)
            u_stat = get_utun_status()
            last_failures = []
            if not x_stat.get("running"):
                last_failures.append("xray stopped")
            if not s_stat.get("running"):
                last_failures.append("sing-box stopped")
            if not p_socks:
                last_failures.append("127.0.0.1:18088 closed")
            if not p_http:
                last_failures.append("127.0.0.1:18089 closed")
            if not u_stat.get("active"):
                last_failures.append("utun99 inactive")
            if not last_failures:
                daemons_ok = True
                break

        if not daemons_ok:
            print(f"{C_RED}[!] Daemons failed to stabilize within 6s. Rolling back...{C_RESET}", file=sys.stderr)
            _rollback_activation()
            detail = ", ".join(last_failures) if last_failures else "health check failed"
            return False, f"Daemons failed health check after activation ({detail}). Rollback successfully performed."

        flush_dns_cache()
        return True, f"Server '{server.get('name')}' successfully activated"
    except Exception as e:
        _rollback_activation()
        return False, f"Failed applying server configuration: {e}"


def cmd_server_list(args: argparse.Namespace) -> int:
    """List configured upstream server profiles."""
    is_json = getattr(args, "json", False)
    try:
        store = load_servers_store(persist_if_migrated=False)
    except Exception as e:
        if is_json:
            print(json.dumps({"status": "error", "message": str(e)}))
        else:
            print(f"{C_RED}[!] Error loading server profiles: {e}{C_RESET}", file=sys.stderr)
        return 1

    active_id = store.get("activeId", "")
    safe_servers = []
    for s in store.get("servers", []):
        safe_servers.append({
            "id": s.get("id", ""),
            "name": s.get("name", "Unnamed"),
            "protocol": s.get("protocol", "vless"),
            "host": s.get("host", ""),
            "port": s.get("port", 443),
            "transport": s.get("transport", "tcp"),
            "security": s.get("security", "none"),
            "sni": s.get("sni", ""),
            "flow": s.get("flow", ""),
            "allowInsecure": _is_server_profile_insecure(s),
            "isActive": (s.get("id") == active_id)
        })

    if is_json:
        print(json.dumps(safe_servers, indent=2, ensure_ascii=False))
        return 0

    print(f"\n{C_BOLD}{C_CYAN}=== 🌐 VPNGuard Configured Upstream Servers ==={C_RESET}\n")
    if not safe_servers:
        print("  (No servers configured)")
    for s in safe_servers:
        active_mark = f"{C_GREEN}[ACTIVE]{C_RESET}" if s["isActive"] else "        "
        print(f"  {active_mark} {C_BOLD}{s['name']}{C_RESET}")
        print(f"           ID:        {s['id']}")
        print(f"           Protocol:  {str(s['protocol']).upper()}")
        print(f"           Address:   {s['host']}:{s['port']}")
        print(f"           Transport: {s['transport']} ({s['security']})")
        if s["sni"]:
            print(f"           SNI:       {s['sni']}")
        if s["flow"]:
            print(f"           Flow:      {s['flow']}")
        if s["allowInsecure"]:
            print(f"           {C_YELLOW}Warning:   TLS allowInsecure=true (certificate check disabled){C_RESET}")
        print()
    return 0


def _prepare_xray_config_for_daemon(xray_config: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of xray_config with duplicate error log path removed (launchd owns LOG_XRAY_PATH)."""
    xray_to_write = copy.deepcopy(xray_config)
    if isinstance(xray_to_write.get("log"), dict) and xray_to_write["log"].get("error") == LOG_XRAY_PATH:
        xray_to_write["log"].pop("error", None)
    return xray_to_write


def cmd_server_import_vless(args: argparse.Namespace) -> int:
    """Parse vless:// URI or JSON configuration (from stdin or file) and register in servers.json."""
    use_stdin = getattr(args, "stdin", False)
    input_path = getattr(args, "path", None)

    try:
        if use_stdin:
            raw_input = read_stdin_bounded()
        else:
            if not input_path or not os.path.exists(input_path):
                raise FileNotFoundError(f"Configuration file not found at {input_path}")
            with open(input_path, "r", encoding="utf-8") as f:
                raw_input = f.read().strip()
    except Exception as e:
        print(json.dumps({"status": "error", "message": f"Failed reading server configuration: {e}"}), file=sys.stderr)
        return 1

    if not raw_input:
        print(json.dumps({"status": "error", "message": "Configuration input is empty"}), file=sys.stderr)
        return 1

    profile = None
    if raw_input.startswith("{"):
        try:
            json_data = json.loads(raw_input)
            profile = parse_xray_server_json(json_data)
        except Exception as e:
            err = f"Failed to parse server JSON configuration: {e}"
            print(json.dumps({"status": "error", "message": err}), file=sys.stderr)
            return 1
    elif raw_input.startswith("vless://"):
        try:
            profile = parse_vless_uri(raw_input)
        except Exception as e:
            err = f"Failed to parse vless:// URI: {e}"
            print(json.dumps({"status": "error", "message": err}), file=sys.stderr)
            return 1
    else:
        err = "Unsupported format: input must contain a 'vless://' link or a JSON object '{'"
        print(json.dumps({"status": "error", "message": err}), file=sys.stderr)
        return 1

    valid, val_msg = validate_xray_config(profile["xrayConfig"])
    if not valid:
        err = f"Generated Xray configuration failed syntax validation: {val_msg}"
        print(json.dumps({"status": "error", "message": err}), file=sys.stderr)
        return 1

    try:
        with acquire_state_lock(timeout=15.0):
            store = load_servers_store()
            store.setdefault("servers", []).append(profile)
            save_servers_store(store)
    except Exception as e:
        err = f"Failed to persist server profile: {e}"
        print(json.dumps({"status": "error", "message": err}), file=sys.stderr)
        return 1

    active_id = store.get("activeId", "")
    is_insecure = _is_server_profile_insecure(profile)
    safe_profile = {
        "id": profile["id"],
        "name": profile["name"],
        "protocol": profile.get("protocol", "vless"),
        "host": profile["host"],
        "port": profile["port"],
        "transport": profile["transport"],
        "security": profile["security"],
        "sni": profile.get("sni", ""),
        "flow": profile.get("flow", ""),
        "allowInsecure": is_insecure,
        "isActive": (profile["id"] == active_id)
    }

    response_payload: Dict[str, Any] = {
        "status": "ok",
        "server": safe_profile
    }
    if is_insecure:
        response_payload["warning"] = "TLS certificate verification is disabled (allowInsecure=true); connection is vulnerable to MITM."

    print(json.dumps(response_payload, indent=2, ensure_ascii=False))
    return 0


def _resolve_server_id_arg(args: argparse.Namespace) -> str:
    """Read server_id from bounded stdin or positional argument and validate format."""
    if getattr(args, "stdin", False):
        server_id = read_stdin_bounded(4096)
    else:
        server_id = (getattr(args, "server_id", None) or "").strip()
    if not server_id or len(server_id) > 128:
        raise ValueError("Invalid or empty server ID")
    return server_id


def cmd_server_activate(args: argparse.Namespace) -> int:
    """Atomically activate upstream server profile by ID."""
    try:
        server_id = _resolve_server_id_arg(args)
        with acquire_state_lock(timeout=15.0):
            store = load_servers_store()
            if not any(s.get("id") == server_id for s in store.get("servers", [])):
                raise ValueError(f"Server ID '{server_id}' not found in servers.json")
            success, msg = activate_server(server_id)
    except Exception as e:
        print(json.dumps({"status": "error", "message": str(e)}, indent=2, ensure_ascii=False), file=sys.stderr)
        return 1

    if success:
        print(json.dumps({
            "status": "ok",
            "activeId": server_id,
            "message": msg
        }, indent=2, ensure_ascii=False))
        return 0
    else:
        print(json.dumps({
            "status": "error",
            "message": msg
        }, indent=2, ensure_ascii=False), file=sys.stderr)
        return 1


def cmd_server_delete(args: argparse.Namespace) -> int:
    """Delete server profile by ID (cannot delete currently active server)."""
    try:
        server_id = _resolve_server_id_arg(args)
        with acquire_state_lock(timeout=15.0):
            store = load_servers_store()
            active_id = store.get("activeId", "")
            if server_id == active_id:
                err = f"Cannot delete server {server_id}: server is currently active!"
                print(json.dumps({"status": "error", "message": err}), file=sys.stderr)
                return 1

            servers = store.get("servers", [])
            found = False
            new_servers = []
            for s in servers:
                if s.get("id") == server_id:
                    found = True
                else:
                    new_servers.append(s)

            if not found:
                err = f"Server profile with ID '{server_id}' not found"
                print(json.dumps({"status": "error", "message": err}), file=sys.stderr)
                return 1

            store["servers"] = new_servers
            save_servers_store(store)
    except Exception as e:
        err = f"Failed deleting server profile: {e}"
        print(json.dumps({"status": "error", "message": err}), file=sys.stderr)
        return 1

    print(json.dumps({
        "status": "ok",
        "deletedId": server_id
    }, indent=2, ensure_ascii=False))
    return 0


def cmd_server_sync_pf(args: argparse.Namespace) -> int:
    """
    Re-resolve active relay domain directly via GID 890 + IP_BOUND_IF (bypassing utun99),
    refresh pf.egress.conf & vpnguard/egress, and update sing-box.json if relay IP rotated.
    """
    try:
        with acquire_state_lock(timeout=15.0):
            store = load_servers_store() if os.path.exists(SERVERS_FILE_PATH) else None
            active_srv = None
            host = ""
            port = 443
            prev_ips: List[str] = []

            if store:
                active_id = store.get("activeId")
                for s in store.get("servers", []):
                    if s.get("id") == active_id:
                        active_srv = s
                        host = str(s.get("host", "")).strip()
                        port = int(s.get("port", 443))
                        prev_ips = [str(x).strip() for x in (s.get("resolvedIps") or []) if str(x).strip()]
                        break

            if not host and os.path.exists(XRAY_CONF_PATH):
                try:
                    with open(XRAY_CONF_PATH, "r", encoding="utf-8") as xf:
                        host, port = _extract_xray_endpoint(json.load(xf))
                except Exception:
                    pass

            ips: List[str] = []
            if host:
                ips = resolve_ipv4_direct_via_gid890(host)

            if not ips:
                ips = prev_ips
            if not ips:
                ips, port = get_active_relay_endpoint()
            if not ips:
                print(json.dumps({"status": "error", "message": "No active relay endpoint found"}), file=sys.stderr)
                return 1

            # Normalise: DNS round-robin order must not look like a relay rotation.
            ips = sorted(set(ips))

            ok, msg = apply_pf_egress(ips, port)
            if not ok:
                print(json.dumps({"status": "error", "message": msg}), file=sys.stderr)
                return 1

            ips_changed = (set(ips) != set(prev_ips))
            if store and active_srv is not None and ips_changed:
                active_srv["resolvedIps"] = ips
                try:
                    save_servers_store(store)
                except Exception:
                    pass

                # Keep utun99 route_exclude_address in sync with rotated relay IP
                tmp_sb = f"{SINGBOX_CONF_PATH}.tmp_{os.getpid()}"
                try:
                    current_rules = DEFAULT_RULES
                    if os.path.exists(RULES_FILE_PATH):
                        with open(RULES_FILE_PATH, "r", encoding="utf-8") as rf:
                            current_rules = json.load(rf)
                    updated_sb = build_singbox_config(current_rules, relay_ip=ips)
                    atomic_write_text(tmp_sb, json.dumps(updated_sb, indent=2, ensure_ascii=False), mode=0o600)
                    sb_bin = SINGBOX_BIN if os.path.exists(SINGBOX_BIN) else "sing-box"
                    if subprocess.run([sb_bin, "check", "-c", tmp_sb], capture_output=True, timeout=10).returncode == 0:
                        os.replace(tmp_sb, SINGBOX_CONF_PATH)
                        os.chmod(SINGBOX_CONF_PATH, 0o600)
                        if get_singbox_process_status().get("running"):
                            rotate_log_if_needed(LOG_SINGBOX_PATH)
                            subprocess.run(
                                ["launchctl", "kickstart", "-k", "system/com.vpnguard.singbox"],
                                capture_output=True,
                                timeout=10,
                            )
                except Exception:
                    pass
                finally:
                    if os.path.exists(tmp_sb):
                        try:
                            os.remove(tmp_sb)
                        except OSError:
                            pass

            print(json.dumps({"status": "ok", "ips": ips, "port": port, "ipsChanged": ips_changed, "message": msg}))
            return 0
    except (TimeoutError, RuntimeError) as e:
        print(json.dumps({"status": "error", "message": str(e)}), file=sys.stderr)
        return 1


def cmd_server_ping(args: argparse.Namespace) -> int:
    """Measure direct TCP RTT (ms) to all configured servers via GID 890 + IP_BOUND_IF."""
    is_json = getattr(args, "json", False)
    try:
        store = load_servers_store(persist_if_migrated=False)
        servers = store.get("servers", [])
        results = ping_servers_via_gid890(servers, timeout=2.0)
    except Exception as e:
        if is_json:
            print(json.dumps({"status": "error", "message": str(e)}))
        else:
            print(f"{C_RED}[!] Server ping failed: {e}{C_RESET}", file=sys.stderr)
        return 1

    if is_json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
        return 0

    for item in results:
        lat = f"{item['latencyMs']} ms" if item["reachable"] else f"FAIL ({item.get('error')})"
        print(f"  • {item['name']} ({item['host']}:{item['port']}): {lat}")
    return 0


def cmd_server_update(args: argparse.Namespace) -> int:
    """Validate and atomically apply new upstream Xray JSON, syncing servers.json and PF."""
    use_stdin = getattr(args, "stdin", False)
    input_path = getattr(args, "path", None)

    try:
        if use_stdin:
            xray_data = json.loads(read_stdin_bounded())
        else:
            if not input_path or not os.path.exists(input_path):
                raise FileNotFoundError(f"Server configuration file not found at {input_path}")
            with open(input_path, "r", encoding="utf-8") as f:
                xray_data = json.load(f)
    except Exception as e:
        print(json.dumps({"status": "error", "message": f"Failed to parse Xray JSON config: {e}"}), file=sys.stderr)
        return 1

    try:
        profile = parse_xray_server_json(xray_data, default_name="Custom JSON Server")
    except Exception as e:
        print(json.dumps({"status": "error", "message": str(e)}), file=sys.stderr)
        return 1

    xray_valid, xray_err = validate_xray_config(profile["xrayConfig"])
    if not xray_valid:
        print(json.dumps({"status": "error", "message": f"Xray syntax validation failed: {xray_err}"}), file=sys.stderr)
        return 1

    try:
        with acquire_state_lock(timeout=15.0):
            store = load_servers_store()
            # Keep existing profile ID if matching host+port+name, else append new profile
            existing = next(
                (s for s in store.get("servers", [])
                 if s.get("host") == profile["host"] and s.get("port") == profile["port"] and s.get("name") == profile["name"]),
                None
            )
            if existing:
                existing.update({k: v for k, v in profile.items() if k != "id"})
                target_id = existing["id"]
            else:
                store.setdefault("servers", []).append(profile)
                target_id = profile["id"]
            save_servers_store(store)
            ok, msg = activate_server(target_id)
    except Exception as e:
        print(json.dumps({"status": "error", "message": f"Failed saving/activating server profile: {e}"}), file=sys.stderr)
        return 1

    if not ok:
        print(json.dumps({"status": "error", "message": msg}), file=sys.stderr)
        return 1

    print(json.dumps({
        "status": "ok",
        "serverId": target_id,
        "relayIp": profile["resolvedIps"][0] if profile.get("resolvedIps") else profile["host"],
        "relayPort": profile["port"],
        "message": msg
    }))
    return 0


__all__ = ['_prepare_xray_config_for_daemon', '_resolve_server_id_arg', 'activate_server', 'cmd_server_activate', 'cmd_server_delete', 'cmd_server_import_vless', 'cmd_server_list', 'cmd_server_ping', 'cmd_server_sync_pf', 'cmd_server_update', 'load_servers_store', 'parse_vless_uri', 'parse_xray_server_json', 'save_servers_store', 'validate_xray_config']
