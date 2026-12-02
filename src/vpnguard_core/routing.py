"""VPNGuard 3.0 core module: routing."""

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

def compile_domain_rules(rules: Dict[str, Any]) -> List[Tuple[str, str, bool]]:
    """
    Compile user domain rules and enabled presets into a single specificity-sorted list of (domain, action, is_user).
    Order guarantees:
    1. Higher DNS label specificity wins (e.g. local.example.com > example.com > .ru).
    2. Longer normalized suffix wins on equal label count.
    3. Explicit user rules take precedence over presets on equal specificity.
    4. Equal specificity/source breaks ties fail-safe: block > proxy > direct.
    """
    domains = rules.get("domains", [])
    presets = rules.get("presets", {})
    action_rank = {"block": 0, "proxy": 1, "direct": 2}

    candidates: List[Tuple[Tuple[int, int, int, int, str], str, str, str, bool]] = []

    def add_entry(raw_dom: str, raw_action: str, is_user: bool) -> None:
        dom = raw_dom.strip()
        if not dom:
            return
        action = raw_action if raw_action in action_rank else "proxy"
        norm = dom.lower().lstrip(".")
        if not norm:
            return
        labels = len([p for p in norm.split(".") if p])
        source_rank = 0 if is_user else 1
        sort_key = (-labels, source_rank, -len(norm), action_rank[action], norm)
        candidates.append((sort_key, norm, dom, action, is_user))

    for d in domains:
        if not d.get("enabled", True):
            continue
        add_entry(str(d.get("domain", "")), str(d.get("action", "proxy")), is_user=True)

    if presets.get("aiServicesProxy", True):
        for dom in AI_PROXY_DOMAINS:
            add_entry(dom, "proxy", is_user=False)

    if presets.get("ruDirect", True):
        for dom in RU_DIRECT_DOMAINS:
            add_entry(dom, "direct", is_user=False)

    candidates.sort(key=lambda item: item[0])

    compiled: List[Tuple[str, str, bool]] = []
    seen_norms: set = set()
    for _, norm, dom, action, is_user in candidates:
        if norm in seen_norms:
            continue
        seen_norms.add(norm)
        compiled.append((dom, action, is_user))
    return compiled


def build_singbox_config(rules: Dict[str, Any], relay_ip: Optional[Any] = None) -> Dict[str, Any]:
    """
    Compile high-level rules into full sing-box JSON configuration.
    Strictly preserves route order:
    1. sniff
    2. hijack-dns
    3. reject QUIC (if preset blockQuic)
    4. private IP direct
    5. apps (by process_path_regex)
    6. specificity-sorted domains (shared across dns.rules & route.rules)
    7. reject remaining UDP
    8. final: xray-upstream
    """
    relay_ips_list: List[str] = []
    if isinstance(relay_ip, (list, tuple)):
        relay_ips_list = [str(ip).strip() for ip in relay_ip if str(ip).strip()]
    elif isinstance(relay_ip, str) and relay_ip.strip():
        relay_ips_list = [relay_ip.strip()]

    # relay_ip is always passed explicitly by callers (routing.py sits above network.py in the DAG).

    api_secret = get_or_create_api_secret()

    apps = rules.get("apps", [])
    presets = rules.get("presets", {})
    compiled_domains = compile_domain_rules(rules)

    # DNS routing rules built from the same specificity-sorted list as route.rules
    dns_rules: List[Dict[str, Any]] = []
    cur_dns_key: Optional[Tuple[str, str, bool]] = None
    cur_dns_batch: List[str] = []

    def flush_dns_batch() -> None:
        nonlocal cur_dns_key, cur_dns_batch
        if cur_dns_key and cur_dns_batch:
            kind, val, _ = cur_dns_key
            dns_rules.append({"domain_suffix": cur_dns_batch, kind: val})
        cur_dns_key = None
        cur_dns_batch = []

    for dom, action, is_user in compiled_domains:
        kind, val = (
            ("action", "reject") if action == "block"
            else (("server", "dns-direct") if action == "direct" else ("server", "dns-remote"))
        )
        batch_key = (kind, val, is_user)
        if batch_key != cur_dns_key:
            flush_dns_batch()
            cur_dns_key = batch_key
        cur_dns_batch.append(dom)
    flush_dns_batch()

    # Block AAAA / IPv6 DNS queries
    dns_rules.append({"query_type": ["AAAA"], "action": "reject"})

    # 2. Route rules
    route_rules: List[Dict[str, Any]] = [
        {"action": "sniff"},
        {"port": 53, "action": "hijack-dns"},
        {"protocol": "dns", "action": "hijack-dns"}
    ]

    # Reject QUIC (UDP 443)
    if presets.get("blockQuic", True):
        route_rules.append({"port": 443, "network": "udp", "action": "reject"})

    # Private IP Direct
    route_rules.append({"ip_is_private": True, "outbound": "direct"})

    # App rules by process_path_regex (for .app bundles) or exact process_path (for CLI binaries)
    for app in apps:
        if not app.get("enabled", True):
            continue
        bp = app.get("bundlePath", "").strip().rstrip("/")
        if not bp:
            continue
        action = app.get("action", "proxy")
        outbound = "xray-upstream" if action == "proxy" else ("direct" if action == "direct" else "block")
        if bp.endswith(".app"):
            escaped = re.escape(bp)
            regex = f"^{escaped}/.*"
            route_rules.append({"process_path_regex": [regex], "outbound": outbound})
        else:
            route_rules.append({"process_path": [bp], "outbound": outbound})

    # Domain rules (same specificity-sorted order as dns.rules)
    for dom, action, _ in compiled_domains:
        outbound = "xray-upstream" if action == "proxy" else ("direct" if action == "direct" else "block")
        route_rules.append({"domain_suffix": [dom], "outbound": outbound})

    # Block generic UDP leak
    route_rules.append({"network": "udp", "action": "reject"})

    cfg = {
        "log": {
            "level": "warn",
            "timestamp": True
        },
        "dns": {
            "servers": [
                {
                    "tag": "dns-remote",
                    "type": "https",
                    "server": "1.1.1.1",
                    "path": "/dns-query",
                    "detour": "xray-upstream"
                },
                {
                    "tag": "dns-direct",
                    "type": "https",
                    "server": "77.88.8.8",
                    "server_port": 443,
                    "path": "/dns-query",
                    "tls": {
                        "enabled": True,
                        "server_name": "common.dot.dns.yandex.net"
                    }
                }
            ],
            "rules": dns_rules,
            "final": "dns-remote",
            "strategy": "ipv4_only"
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "utun99",
                "address": [
                    "172.19.0.1/30"
                ],
                "auto_route": True,
                "strict_route": True,
                "stack": "gvisor",
                "route_exclude_address": [
                    f"{ip}/32" if "/" not in ip else ip for ip in relay_ips_list
                ] + [
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "224.0.0.0/4",
                    "255.255.255.255/32"
                ]
            }
        ],
        "outbounds": [
            {
                "type": "socks",
                "tag": "xray-upstream",
                "server": "127.0.0.1",
                "server_port": 18088,
                "version": "5"
            },
            {
                "type": "direct",
                "tag": "direct"
            },
            {
                "type": "block",
                "tag": "block"
            }
        ],
        "route": {
            "default_domain_resolver": "dns-remote",
            "auto_detect_interface": True,
            "find_process": True,
            "rules": route_rules,
            "final": "xray-upstream"
        },
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
                "secret": api_secret
            }
        }
    }

    # Fail-Closed invariant checks against accidental Fail-Open generation
    if cfg["route"]["final"] != "xray-upstream":
        raise ValueError(f"Fail-Closed invariant violated: route.final={cfg['route']['final']}")
    if not any(o.get("tag") == "xray-upstream" for o in cfg["outbounds"]):
        raise ValueError("Fail-Closed invariant violated: missing xray-upstream outbound")
    if any(r.get("outbound") == "direct" and set(r.keys()) == {"outbound"} for r in cfg["route"]["rules"]):
        raise ValueError("Fail-Closed invariant violated: unconditional direct catch-all rule detected")

    return cfg


def _normalize_explain_domain(raw: str) -> str:
    """Extract normalized domain/host from a domain string or full URL (lowercase, no port/path/trailing dot)."""
    text = (raw or "").strip()
    if not text:
        return ""
    if "://" in text or "/" in text or (":" in text and not text.startswith("[")):
        parsed = urllib.parse.urlsplit(text if "://" in text else f"https://{text}")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        return host
    return text.lower().rstrip(".")


def explain_routing_target(target: str, rules: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Evaluate Static Policy (PF/GID + rules.json compiled via compile_domain_rules)
    for a domain, URL, .app path, or process name without duplicating sing-box sorting logic.
    """
    raw_target = (target or "").strip()
    active_rules = rules if rules is not None else DEFAULT_RULES
    apps = active_rules.get("apps", [])

    pf_layers = {
        "normalSession": "utun99 -> sing-box (GID 890); direct LAN/plain DNS (port 53) blocked by PF",
        "sandboxSession": "GID 888 (vpnguard run/browser) -> strictly loopback 127.0.0.1:18088/18089 (Xray GID 889); bypasses sing-box rules",
    }
    static_note = (
        "Static Policy evaluation (PF + rules.json). Live runtime may differ due to "
        "sing-box protocol sniffing, private/GeoIP CIDR rules, or per-process rules."
    )

    # 1. Check if target looks like an app/process or matches an app rule by name/path
    lower_raw = raw_target.lower()
    matched_app_rules: List[Dict[str, Any]] = []
    for app in apps:
        if not app.get("enabled", True):
            continue
        bp = str(app.get("bundlePath", "")).strip().rstrip("/")
        name = str(app.get("name", "")).strip()
        if not bp:
            continue
        bp_base = os.path.basename(bp).lower()
        if (
            raw_target == bp
            or lower_raw == name.lower()
            or lower_raw == bp_base
            or (bp.endswith(".app") and raw_target.startswith(bp + "/"))
        ):
            action = app.get("action", "proxy")
            outbound = "xray-upstream" if action == "proxy" else ("direct" if action == "direct" else "block")
            matched_app_rules.append({
                "name": name,
                "bundlePath": bp,
                "action": action,
                "outbound": outbound,
                "matchType": "process_path_regex" if bp.endswith(".app") else "process_path",
            })

    looks_like_app = (
        raw_target.startswith("/")
        or lower_raw.endswith(".app")
        or (bool(matched_app_rules) and "." not in raw_target)
    )

    if looks_like_app or matched_app_rules:
        winner = matched_app_rules[0] if matched_app_rules else None
        shadowed = matched_app_rules[1:] if len(matched_app_rules) > 1 else []
        outbound = winner["outbound"] if winner else "xray-upstream"
        action = winner["action"] if winner else "proxy"
        return {
            "target": raw_target,
            "normalizedTarget": raw_target,
            "targetType": "app",
            "policyMode": "static",
            "note": static_note,
            "pfLayers": pf_layers,
            "winningRule": winner,
            "shadowedRules": shadowed,
            "fallback": winner is None,
            "resolvedAction": action,
            "resolvedOutbound": outbound,
            "resolvedDns": "depends on destination domain (default: dns-remote)",
        }

    # 2. Domain / URL evaluation using exact same compile_domain_rules() as build_singbox_config()
    norm_host = _normalize_explain_domain(raw_target)
    compiled_domains = compile_domain_rules(active_rules)

    matching: List[Dict[str, Any]] = []
    if norm_host:
        for dom, action, is_user in compiled_domains:
            bare = dom.lstrip(".")
            if bare and (norm_host == bare or norm_host.endswith("." + bare)):
                outbound = "xray-upstream" if action == "proxy" else ("direct" if action == "direct" else "block")
                dns_server = "reject" if action == "block" else ("dns-direct" if action == "direct" else "dns-remote")
                matching.append({
                    "domain": dom,
                    "action": action,
                    "source": "user" if is_user else "preset",
                    "outbound": outbound,
                    "dns": dns_server,
                })

    winner = matching[0] if matching else None
    shadowed = matching[1:] if len(matching) > 1 else []

    return {
        "target": raw_target,
        "normalizedTarget": norm_host,
        "targetType": "domain",
        "policyMode": "static",
        "note": static_note,
        "pfLayers": pf_layers,
        "winningRule": winner,
        "shadowedRules": shadowed,
        "fallback": winner is None,
        "resolvedAction": winner["action"] if winner else "proxy",
        "resolvedOutbound": winner["outbound"] if winner else "xray-upstream",
        "resolvedDns": winner["dns"] if winner else "dns-remote",
    }


__all__ = ['_normalize_explain_domain', 'build_singbox_config', 'compile_domain_rules', 'explain_routing_target']
