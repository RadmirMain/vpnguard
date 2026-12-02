"""VPNGuard 3.0 core module: system."""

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

def read_desired_state(state_path: str = DESIRED_STATE_PATH) -> str:
    """Read persistent desired protection state ('on' or 'off'); defaults to 'on'."""
    if os.path.exists(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                val = f.read().strip().lower()
            if val in ("on", "off"):
                return val
        except Exception:
            pass
    return "on"


def write_desired_state(state: str, state_path: str = DESIRED_STATE_PATH) -> None:
    """Persist desired protection state ('on' or 'off') cleanly."""
    clean = state.strip().lower()
    if clean not in ("on", "off"):
        raise ValueError(f"Invalid desired_state: {state}")
    atomic_write_text(state_path, f"{clean}\n", mode=0o644)


def _set_launchd_service_enabled(service_target: str, enabled: bool) -> None:
    """Enable or disable a system LaunchDaemon target via launchctl."""
    subcmd = "enable" if enabled else "disable"
    try:
        subprocess.run(["launchctl", subcmd, service_target], capture_output=True, timeout=10)
    except Exception:
        pass


def is_captive_pause_active(pause_file: Optional[str] = None) -> bool:
    """True while a captive-portal pause is active or expired-but-not-yet-resumed.

    The wall-clock ``pause_until`` file is created by ``vpnguard pause`` and removed only
    when protection is re-armed, so its presence means the PF anchor is the captive
    profile and daemons MUST NOT be started/restarted on top of it.
    """
    target_file = pause_file or PAUSE_UNTIL_FILE
    try:
        with open(target_file, "r", encoding="utf-8") as f:
            return int(f.read().strip()) > 0
    except Exception:
        return False


_STATE_LOCK_GUARD = threading.Lock()


_STATE_LOCK_DEPTH = 0


_STATE_LOCK_FD: Optional[int] = None


def _resolve_state_lock_path(lock_path: Optional[str] = None) -> str:
    """Resolve state lock file path, falling back to a user temp path in unprivileged tests."""
    if lock_path:
        return lock_path
    if STATE_LOCK_PATH != "/var/run/vpnguard/state.lock":
        return STATE_LOCK_PATH
    if RUN_DIR != "/var/run/vpnguard":
        return os.path.join(RUN_DIR, "state.lock")
    if os.geteuid() == 0 and (os.access(RUN_DIR, os.W_OK) or (not os.path.exists(RUN_DIR) and os.access("/var/run", os.W_OK))):
        return STATE_LOCK_PATH
    return os.path.join(tempfile.gettempdir(), f"vpnguard_state_{os.getuid()}.lock")


@contextlib.contextmanager
def acquire_state_lock(timeout: float = 15.0, lock_path: Optional[str] = None):
    """
    Re-entrant, non-blocking exclusive flock with bounded timeout (10-15s).
    Prevents concurrent state mutations across CLI invocations while allowing nested calls
    (e.g., cmd_resume_if_expired / cmd_pause_watcher -> cmd_on) inside the same process.
    """
    global _STATE_LOCK_DEPTH, _STATE_LOCK_FD

    with _STATE_LOCK_GUARD:
        if _STATE_LOCK_DEPTH > 0:
            _STATE_LOCK_DEPTH += 1
            reentrant = True
        else:
            reentrant = False

    if reentrant:
        try:
            yield
        finally:
            with _STATE_LOCK_GUARD:
                _STATE_LOCK_DEPTH = max(0, _STATE_LOCK_DEPTH - 1)
        return

    target = _resolve_state_lock_path(lock_path)
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    fd = os.open(target, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o644)
    try:
        fcntl.fcntl(fd, fcntl.F_SETFD, fcntl.fcntl(fd, fcntl.F_GETFD) | fcntl.FD_CLOEXEC)
    except OSError:
        pass
    acquired = False
    deadline = time.monotonic() + max(0.1, float(timeout))
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for VPNGuard state lock after {timeout:.0f}s")
                time.sleep(0.05)

        with _STATE_LOCK_GUARD:
            _STATE_LOCK_FD = fd
            _STATE_LOCK_DEPTH = 1
        yield
    finally:
        if acquired:
            with _STATE_LOCK_GUARD:
                _STATE_LOCK_DEPTH = max(0, _STATE_LOCK_DEPTH - 1)
                should_release = (_STATE_LOCK_DEPTH == 0)
                if should_release:
                    _STATE_LOCK_FD = None
            if should_release:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except Exception:
                    pass
                try:
                    os.close(fd)
                except Exception:
                    pass
        else:
            try:
                os.close(fd)
            except Exception:
                pass


def _write_private_validation_file(prefix: str, payload: Dict[str, Any]) -> Tuple[str, str]:
    """
    Create a private 0700 temp directory (inside /usr/local/etc/vpnguard when root)
    and write a 0600 JSON file inside it so secrets never leak to /tmp with 0644.
    """
    parent_dir: Optional[str] = None
    if os.geteuid() == 0 and os.path.isdir("/usr/local/etc/vpnguard"):
        parent_dir = "/usr/local/etc/vpnguard"
    tmp_dir = tempfile.mkdtemp(prefix=prefix, dir=parent_dir)
    os.chmod(tmp_dir, 0o700)
    tmp_path = os.path.join(tmp_dir, "config.json")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    os.chmod(tmp_path, 0o600)
    return tmp_dir, tmp_path


def load_config() -> Dict[str, Any]:
    """Load configuration prioritizing user config over package default."""
    config: Dict[str, Any] = {}
    if os.path.exists(DEFAULT_CONFIG_PATH):
        try:
            with open(DEFAULT_CONFIG_PATH, "r", encoding="utf-8") as f:
                config = json.load(f)
        except Exception as e:
            print(f"{C_YELLOW}[!] Warning: Failed to load {DEFAULT_CONFIG_PATH}: {e}{C_RESET}", file=sys.stderr)

    if os.path.exists(USER_CONFIG_PATH):
        try:
            with open(USER_CONFIG_PATH, "r", encoding="utf-8") as f:
                user_conf = json.load(f)
                config.update(user_conf)
        except Exception as e:
            print(f"{C_YELLOW}[!] Warning: Failed to load {USER_CONFIG_PATH}: {e}{C_RESET}", file=sys.stderr)

    return config


def run_privileged(
    cmd: List[str],
    capture_output: bool = True,
    text: bool = True,
    timeout: float = 10.0,
) -> subprocess.CompletedProcess:
    """Execute command directly when running as root, or via sudo -n otherwise."""
    full_cmd = cmd if os.geteuid() == 0 else ["sudo", "-n"] + cmd
    return subprocess.run(full_cmd, capture_output=capture_output, text=text, timeout=timeout)


def read_stdin_bounded(max_bytes: int = MAX_STDIN_BYTES) -> str:
    """Read UTF-8 payload from stdin with strict size limit to prevent DoS."""
    raw = sys.stdin.buffer.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Stdin payload exceeds maximum allowed size ({max_bytes} bytes)")
    text = raw.decode("utf-8").strip()
    if not text:
        raise ValueError("Stdin payload is empty")
    return text


def atomic_write_text(
    target_path: str,
    content: str,
    mode: int = 0o644,
    group_name: Optional[str] = None
) -> None:
    """Atomically write text file with deterministic ownership and permissions."""
    parent = os.path.dirname(target_path) or "."
    os.makedirs(parent, exist_ok=True)
    tmp_path = f"{target_path}.tmp_{os.getpid()}_{secrets.token_hex(4)}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(tmp_path, mode)
    if os.geteuid() == 0:
        gid = -1
        if group_name:
            try:
                gid = grp.getgrnam(group_name).gr_gid
            except KeyError:
                gid = 0
        else:
            gid = 0
        try:
            os.chown(tmp_path, 0, gid)
        except Exception:
            pass
    os.replace(tmp_path, target_path)
    try:
        os.chmod(target_path, mode)
    except Exception:
        pass


def rotate_log_if_needed(
    path: str,
    max_bytes: int = LOG_ROTATE_MAX_BYTES,
    owner_user: Optional[str] = None,
    group_name: Optional[str] = None,
) -> bool:
    """
    Rotate log file -> '<path>.1' when size exceeds max_bytes.
    MUST be called only while the owning daemon is stopped or strictly BEFORE launchctl bootstrap/kickstart
    so launchd never continues writing to an unlinked inode.
    """
    try:
        if not os.path.exists(path):
            return False
        if os.path.getsize(path) <= max_bytes:
            return False
        rotated = f"{path}.1"
        os.replace(path, rotated)
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o640 if group_name else 0o644)
        os.close(fd)
        uid = 0
        gid = 0
        if owner_user:
            try:
                uid = pwd.getpwnam(owner_user).pw_uid
            except KeyError:
                uid = 0
        if group_name:
            try:
                gid = grp.getgrnam(group_name).gr_gid
            except KeyError:
                gid = 0
        if owner_user or group_name:
            try:
                os.chown(path, uid, gid)
            except Exception:
                pass
        return True
    except Exception:
        return False


def notify(title: str, message: str) -> None:
    """Send native macOS notification safely using osascript argv."""
    try:
        script = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"
        subprocess.run(["osascript", "-e", script, str(title), str(message)], capture_output=True, timeout=5)
    except Exception:
        pass


def get_or_create_api_secret(secret_path: str = API_SECRET_PATH) -> str:
    """
    Check for existing Clash API secret.
    System path (/usr/local/etc/vpnguard/api_secret) uses root:admin mode 640 so the
    desktop app can read it without exposing it inside sing-box.json (mode 600).
    """
    desired_mode = 0o640 if (secret_path == API_SECRET_PATH and os.geteuid() == 0) else 0o600
    if os.path.exists(secret_path):
        try:
            with open(secret_path, "r", encoding="utf-8") as f:
                token = f.read().strip()
                if token:
                    if os.geteuid() == 0 and secret_path == API_SECRET_PATH:
                        try:
                            shutil.chown(secret_path, user="root", group="admin")
                        except Exception:
                            pass
                    try:
                        os.chmod(secret_path, desired_mode)
                    except Exception:
                        pass
                    return token
        except Exception:
            pass

    token = secrets.token_hex(16)
    try:
        os.makedirs(os.path.dirname(secret_path), exist_ok=True)
        fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, desired_mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(token + "\n")
        if os.geteuid() == 0 and secret_path == API_SECRET_PATH:
            try:
                shutil.chown(secret_path, user="root", group="admin")
            except Exception:
                pass
        os.chmod(secret_path, desired_mode)
    except Exception:
        pass

    return token


def _launchctl_start_or_restart(service: str, plist_path: str, timeout: int = 15) -> Tuple[bool, str]:
    """Start an unloaded LaunchDaemon via bootstrap (RunAtLoad), or kickstart -k if already loaded."""
    is_loaded = False
    try:
        probe = subprocess.run(["launchctl", "print", service], capture_output=True, text=True, timeout=5)
        is_loaded = (probe.returncode == 0)
    except (subprocess.TimeoutExpired, OSError):
        is_loaded = False

    if not is_loaded:
        try:
            res = subprocess.run(["launchctl", "bootstrap", "system", plist_path], capture_output=True, text=True, timeout=timeout)
            if res.returncode == 0:
                return True, ""
            # If race-loaded meanwhile, fall through to kickstart -k
            err = res.stderr.strip() or res.stdout.strip() or f"bootstrap exited {res.returncode}"
            if "already" not in err.lower() and "in progress" not in err.lower():
                return False, f"launchctl bootstrap {service}: {err}"
        except subprocess.TimeoutExpired:
            return False, f"launchctl bootstrap {service} timed out after {timeout}s"
        except OSError as e:
            return False, f"launchctl bootstrap {service} error: {e}"

    try:
        res = subprocess.run(["launchctl", "kickstart", "-k", service], capture_output=True, text=True, timeout=timeout)
        if res.returncode == 0:
            return True, ""
        err = res.stderr.strip() or res.stdout.strip() or f"kickstart exited {res.returncode}"
        return False, f"launchctl kickstart {service}: {err}"
    except subprocess.TimeoutExpired:
        return False, f"launchctl kickstart {service} timed out after {timeout}s"
    except OSError as e:
        return False, f"launchctl kickstart {service} error: {e}"


__all__ = ['is_captive_pause_active', '_STATE_LOCK_DEPTH', '_STATE_LOCK_FD', '_STATE_LOCK_GUARD', '_launchctl_start_or_restart', '_resolve_state_lock_path', '_set_launchd_service_enabled', '_write_private_validation_file', 'acquire_state_lock', 'atomic_write_text', 'get_or_create_api_secret', 'load_config', 'notify', 'read_desired_state', 'read_stdin_bounded', 'rotate_log_if_needed', 'run_privileged', 'write_desired_state']
