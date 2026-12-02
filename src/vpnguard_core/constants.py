"""VPNGuard 3.0 core module: constants."""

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


VERSION = "3.0.1"


C_RESET   = "\033[0m"


C_BOLD    = "\033[1m"


C_RED     = "\033[31m"


C_GREEN   = "\033[32m"


C_YELLOW  = "\033[33m"


C_BLUE    = "\033[34m"


C_CYAN    = "\033[36m"


C_DIM     = "\033[2m"


SCRIPT_DIR = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)


DEFAULT_CONFIG_PATH = os.path.join(SCRIPT_DIR, "config.json")


USER_CONFIG_PATH = os.path.expanduser("~/.vpnguard/config.json")


RUN_DIR = "/var/run/vpnguard"


STATE_LOCK_PATH = os.path.join(RUN_DIR, "state.lock")


PAUSE_UNTIL_FILE = os.path.join(RUN_DIR, "pause_until")


PAUSE_TOKEN_FILE = os.path.join(RUN_DIR, "pause_token")


PAUSE_WATCHER_PID_FILE = os.path.join(RUN_DIR, "pause_watcher.pid")


EXEC_HELPER_PATH = "/usr/local/bin/vpnguard-exec"


LOCAL_EXEC_HELPER = os.path.join(PROJECT_ROOT, "bin", "vpnguard-exec")


RULES_FILE_PATH = "/usr/local/etc/vpnguard/rules.json"


SINGBOX_CONF_PATH = "/usr/local/etc/vpnguard/sing-box.json"


XRAY_CONF_PATH = "/usr/local/etc/vpnguard/xray.json"


SERVERS_FILE_PATH = "/usr/local/etc/vpnguard/servers.json"


ACTIVE_SERVER_META_PATH = "/usr/local/etc/vpnguard/active_server.json"


DESIRED_STATE_PATH = "/var/db/vpnguard/desired_state"


DNS_BACKUP_PATH = "/usr/local/etc/vpnguard/dns_backup.json"


API_SECRET_PATH = "/usr/local/etc/vpnguard/api_secret"


PF_ANCHOR_FILE = "/etc/pf.anchors/vpnguard"


PF_EGRESS_FILE = "/usr/local/etc/vpnguard/pf.egress.conf"


LAN_ALLOW_JSON_PATH = "/usr/local/etc/vpnguard/lan_allow.json"


LAN_ALLOW_TXT_PATH = "/usr/local/etc/vpnguard/gid888_lan_allow.txt"


LAN_ALLOW_MAX_HOSTS = 32


LOG_SINGBOX_PATH = "/var/log/vpnguard-singbox.log"


LOG_XRAY_PATH = "/var/log/vpnguard-xray.log"


LOG_PF_PATH = "/var/log/vpnguard.log"


LOG_NETWATCH_PATH = "/var/log/vpnguard-netwatch.log"


SINGBOX_BIN = "/usr/local/libexec/vpnguard-singbox"


XRAY_BIN = "/usr/local/libexec/vpnguard-xray"


MANAGED_DNS_SERVER = "1.1.1.1"


MAX_STDIN_BYTES = 1024 * 1024  # 1 MiB limit for --stdin payloads


LOG_ROTATE_MAX_BYTES = 8 * 1024 * 1024  # 8 MiB per daemon log before safe .1 rotation


DEFAULT_RULES: Dict[str, Any] = {
    "apps": [
        {
            "id": "app-claude",
            "name": "Claude",
            "bundlePath": "/Applications/Claude.app",
            "action": "proxy",
            "enabled": True
        },
        {
            "id": "app-codex",
            "name": "Codex",
            "bundlePath": "/Applications/Codex.app",
            "action": "proxy",
            "enabled": True
        },
        {
            "id": "app-cursor",
            "name": "Cursor",
            "bundlePath": "/Applications/Cursor.app",
            "action": "proxy",
            "enabled": True
        }
    ],
    "domains": [
        {"id": "dom-anthropic", "domain": "anthropic.com", "action": "proxy", "enabled": True},
        {"id": "dom-claude", "domain": "claude.ai", "action": "proxy", "enabled": True},
        {"id": "dom-openai", "domain": "openai.com", "action": "proxy", "enabled": True},
        {"id": "dom-chatgpt", "domain": "chatgpt.com", "action": "proxy", "enabled": True},
        {"id": "dom-oaistatic", "domain": "oaistatic.com", "action": "proxy", "enabled": True},
        {"id": "dom-oaiusercontent", "domain": "oaiusercontent.com", "action": "proxy", "enabled": True},
        {"id": "dom-cursor-sh", "domain": "cursor.sh", "action": "proxy", "enabled": True},
        {"id": "dom-cursor-com", "domain": "cursor.com", "action": "proxy", "enabled": True},
        {"id": "dom-github", "domain": "github.com", "action": "proxy", "enabled": True},
        {"id": "dom-githubusercontent", "domain": "githubusercontent.com", "action": "proxy", "enabled": True},
        {"id": "dom-ru", "domain": ".ru", "action": "direct", "enabled": True},
        {"id": "dom-rf", "domain": ".рф", "action": "direct", "enabled": True},
        {"id": "dom-p1ai", "domain": ".xn--p1ai", "action": "direct", "enabled": True},
        {"id": "dom-su", "domain": ".su", "action": "direct", "enabled": True},
        {"id": "dom-2gis", "domain": "2gis.com", "action": "direct", "enabled": True}
    ],
    "presets": {
        "aiServicesProxy": True,
        "ruDirect": True,
        "blockQuic": True
    }
}


RU_DIRECT_DOMAINS: List[str] = [
    ".ru", ".рф", ".xn--p1ai", ".su", "2gis.com", "yandex.ru", "ya.ru",
    "yandex.net", "yastatic.net", "yandex.com",
    "vk.com", "userapi.com", "vkuservideo.net", "vkuserlive.net",
    "vk-cdn.net", "vk-portal.net", "mycdn.me", "mradx.net",
    "gosuslugi.ru", "tbank.ru", "sber.ru", "sberbank.ru",
    "ozon.ru", "ozonusercontent.com", "wildberries.ru", "wbstatic.net",
    "kinopoisk.ru", "avito.ru", "avito.st", "okko.tv", "lmru.tech"
]


AI_PROXY_DOMAINS: List[str] = [
    "anthropic.com", "claude.ai", "openai.com", "chatgpt.com",
    "oaistatic.com", "oaiusercontent.com", "cursor.sh", "cursor.com",
    "github.com", "githubusercontent.com", "perplexity.ai",
    "deepseek.com", "v0.dev", "groq.com", "cerebras.ai", "poe.com"
]


__all__ = ['ACTIVE_SERVER_META_PATH', 'AI_PROXY_DOMAINS', 'API_SECRET_PATH', 'C_BLUE', 'C_BOLD', 'C_CYAN', 'C_DIM', 'C_GREEN', 'C_RED', 'C_RESET', 'C_YELLOW', 'DEFAULT_CONFIG_PATH', 'DEFAULT_RULES', 'DESIRED_STATE_PATH', 'DNS_BACKUP_PATH', 'EXEC_HELPER_PATH', 'LAN_ALLOW_JSON_PATH', 'LAN_ALLOW_MAX_HOSTS', 'LAN_ALLOW_TXT_PATH', 'LOCAL_EXEC_HELPER', 'LOG_NETWATCH_PATH', 'LOG_PF_PATH', 'LOG_ROTATE_MAX_BYTES', 'LOG_SINGBOX_PATH', 'LOG_XRAY_PATH', 'MANAGED_DNS_SERVER', 'MAX_STDIN_BYTES', 'PAUSE_TOKEN_FILE', 'PAUSE_UNTIL_FILE', 'PAUSE_WATCHER_PID_FILE', 'PF_ANCHOR_FILE', 'PF_EGRESS_FILE', 'PROJECT_ROOT', 'RULES_FILE_PATH', 'RUN_DIR', 'RU_DIRECT_DOMAINS', 'SCRIPT_DIR', 'SERVERS_FILE_PATH', 'SINGBOX_BIN', 'SINGBOX_CONF_PATH', 'STATE_LOCK_PATH', 'USER_CONFIG_PATH', 'VERSION', 'XRAY_BIN', 'XRAY_CONF_PATH']
