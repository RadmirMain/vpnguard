"""VPNGuard 3.0 core module: gid890_worker."""

import errno
import ipaddress
import json
import os
import pwd
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import system as _vg_system

def resolve_host_ipv4(host: str) -> List[str]:
    """Resolve host to unique IPv4 addresses. Returns [] on failure (never returns raw hostname)."""
    host = host.strip()
    if not host:
        return []
    try:
        ip_obj = ipaddress.ip_address(host)
        return [host] if ip_obj.version == 4 else []
    except ValueError:
        pass
    try:
        addr_info = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        ips = list(dict.fromkeys([res[4][0] for res in addr_info if res[4][0]]))
        if ips:
            return ips
    except Exception as e:
        print(f"[!] Warning resolving host '{host}': {e}", file=sys.stderr)
    return []


def _skip_dns_name(packet: bytes, offset: int) -> int:
    """Advance past a DNS QNAME/NAME (handling pointer compression safely)."""
    hops = 0
    cur = offset
    n = len(packet)
    while cur < n and hops < 32:
        length = packet[cur]
        if length == 0:
            return cur + 1
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= n:
                raise ValueError("Truncated DNS compression pointer")
            return cur + 2
        cur += 1 + length
        hops += 1
    raise ValueError("Malformed DNS name")


def _build_dns_a_query(hostname: str, tx_id: int) -> bytes:
    """Build a standard RFC 1035 UDP DNS A-record query packet."""
    clean = hostname.strip().rstrip(".")
    if not clean:
        raise ValueError("Empty hostname")
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname_parts: List[bytes] = []
    for label in clean.split("."):
        encoded = label.encode("idna")
        if not (1 <= len(encoded) <= 63):
            raise ValueError(f"Invalid DNS label length in '{hostname}'")
        qname_parts.append(bytes([len(encoded)]) + encoded)
    qname = b"".join(qname_parts) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def _parse_dns_a_response(packet: bytes, expected_tx_id: int) -> List[str]:
    """Parse IPv4 A records from a raw DNS UDP response packet."""
    if len(packet) < 12:
        return []
    tx_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if tx_id != (expected_tx_id & 0xFFFF):
        return []
    if (flags & 0x000F) != 0:
        return []

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset) + 4
        if offset > len(packet):
            return []

    ips: List[str] = []
    for _ in range(ancount):
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            break
        if rtype == 1 and rclass == 1 and rdlength == 4:
            ip_str = socket.inet_ntoa(packet[offset:offset + 4])
            if ip_str not in ips:
                ips.append(ip_str)
        offset += rdlength
    return ips


def _write_all(fd: int, payload: bytes) -> None:
    """Write the full payload to fd, retrying on EINTR / short writes (payload may exceed PIPE_BUF)."""
    offset = 0
    while offset < len(payload):
        try:
            written = os.write(fd, payload[offset:])
        except InterruptedError:
            continue
        except OSError as e:
            if e.errno == errno.EINTR:
                continue
            raise
        if written <= 0:
            raise OSError("short write to GID 890 worker pipe")
        offset += written


def _run_in_gid890_worker(fn: Callable[[], Any], timeout: float = 10.0) -> Any:
    """
    Execute fn inside a short-lived forked child dropped to GID 890 + UID nobody.
    PF allows group 890 direct IPv4 TCP/UDP egress bypassing utun99 when bound via IP_BOUND_IF.
    """
    if os.geteuid() != 0:
        return fn()

    nobody_uid = 65534
    try:
        nobody_uid = pwd.getpwnam("nobody").pw_uid
    except KeyError:
        pass

    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        # Never keep the parent's state-lock descriptor alive in the dropped-privilege child.
        inherited_lock_fd = _vg_system._STATE_LOCK_FD
        if inherited_lock_fd is not None:
            try:
                os.close(inherited_lock_fd)
            except OSError:
                pass
        try:
            try:
                os.setgroups([890])
                os.setgid(890)
                os.setuid(nobody_uid)
            except Exception as e:
                try:
                    _write_all(write_fd, json.dumps({"ok": False, "error": f"GID 890 privilege drop failed: {e}"}).encode("utf-8"))
                    os.close(write_fd)
                except Exception:
                    pass
                os._exit(1)
            payload = json.dumps({"ok": True, "result": fn()}, ensure_ascii=False).encode("utf-8")
            _write_all(write_fd, payload)
        except Exception as e:
            try:
                _write_all(write_fd, json.dumps({"ok": False, "error": str(e)}).encode("utf-8"))
            except Exception:
                pass
        finally:
            try:
                os.close(write_fd)
            except Exception:
                pass
            os._exit(0)

    os.close(write_fd)
    chunks: List[bytes] = []
    deadline = time.monotonic() + max(0.5, timeout)
    timed_out = False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([read_fd], [], [], remaining)
            if not ready:
                timed_out = True
                break
            chunk = os.read(read_fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(read_fd)
        if timed_out:
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass
        try:
            os.waitpid(pid, 0)
        except Exception:
            pass

    if timed_out:
        raise TimeoutError(f"GID 890 worker timed out after {timeout:.1f}s")

    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    if not raw:
        return None
    parsed = json.loads(raw)
    if not parsed.get("ok"):
        raise RuntimeError(parsed.get("error", "GID 890 worker failed"))
    return parsed.get("result")


def _direct_udp_dns_lookup(
    host: str,
    if_index: Optional[int],
    dns_servers: Tuple[str, ...] = ("1.1.1.1", "8.8.8.8"),
    timeout: float = 2.5,
) -> List[str]:
    """Direct UDP/53 A-record lookup bound to the physical interface (hard per-server timeout)."""
    tx_id = secrets.randbelow(65535) + 1
    query = _build_dns_a_query(host, tx_id)
    for dns_ip in dns_servers:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            if if_index is not None and if_index > 0:
                try:
                    sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF_DARWIN, struct.pack("I", if_index))
                except OSError:
                    pass
            sock.sendto(query, (dns_ip, 53))
            deadline = time.monotonic() + max(0.05, float(timeout))
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                resp, sender = sock.recvfrom(2048)
                if not sender or sender[0] != dns_ip:
                    continue
                ips = _parse_dns_a_response(resp, tx_id)
                if ips:
                    return ips
                break
        except Exception:
            continue
        finally:
            try:
                sock.close()
            except Exception:
                pass
    return []


def resolve_ipv4_direct_via_gid890(
    hostname: str,
    dns_servers: Tuple[str, ...] = ("1.1.1.1", "8.8.8.8"),
    timeout: float = 2.5,
) -> List[str]:
    """
    Resolve hostname A records via direct UDP DNS (1.1.1.1 / 8.8.8.8) using GID 890 + IP_BOUND_IF,
    avoiding mDNSResponder / dead utun99 during failover or tunnel outages.
    """
    host = hostname.strip()
    if not host:
        return []
    try:
        if ipaddress.ip_address(host).version == 4:
            return [host]
    except ValueError:
        pass

    iface = _get_physical_default_interface()
    if_index: Optional[int] = None
    if iface:
        try:
            if_index = socket.if_nametoindex(iface)
        except Exception:
            if_index = None

    def _query_dns() -> List[str]:
        return _direct_udp_dns_lookup(host, if_index, dns_servers, timeout)

    try:
        res = _run_in_gid890_worker(_query_dns)
        return res if isinstance(res, list) else []
    except Exception:
        return []


IP_BOUND_IF_DARWIN = 25


def _get_physical_default_interface() -> Optional[str]:
    """Detect active physical IPv4 default interface (excluding utun/lo/awdl) via netstat."""
    excluded_prefixes = ("utun", "lo", "awdl", "llw", "ipsec", "bridge", "gif", "stf")
    try:
        res = subprocess.run(["netstat", "-rn", "-f", "inet"], capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "default":
                    iface = parts[3].strip()
                    if iface and not iface.startswith(excluded_prefixes):
                        return iface
    except Exception:
        pass
    try:
        if os.path.exists("/usr/sbin/networksetup"):
            res = subprocess.run(["networksetup", "-listnetworkserviceorder"], capture_output=True, text=True, timeout=3)
            for m in re.finditer(r"Device:\s*(en\d+)\)", res.stdout):
                return m.group(1)
    except Exception:
        pass
    return "en0"


def _resolve_server_probe_ip(server: Dict[str, Any]) -> Optional[str]:
    """Return cached resolvedIps / literal IPv4 host without any blocking DNS call; else None."""
    for candidate in (server.get("resolvedIps") or []):
        cand_str = str(candidate).strip()
        if cand_str:
            try:
                ip_obj = ipaddress.ip_address(cand_str)
                if ip_obj.version == 4:
                    return cand_str
            except ValueError:
                pass
    host = str(server.get("host", "")).strip()
    if not host:
        return None
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.version == 4:
            return host
    except ValueError:
        pass
    # Domain names are resolved later inside the GID 890 worker (direct UDP DNS, hard timeout);
    # never call socket.getaddrinfo() here: it can hang through a dead utun99 during failover.
    return None


def _probe_tcp_rtt_single(
    target_ip: str,
    port: int,
    if_index: Optional[int],
    timeout: float = 2.0
) -> Tuple[Optional[int], Optional[str]]:
    """Measure direct TCP handshake RTT (ms) optionally bound to physical interface via IP_BOUND_IF."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if if_index is not None and if_index > 0:
            try:
                sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF_DARWIN, struct.pack("I", if_index))
            except OSError:
                pass
        t0 = time.monotonic()
        sock.connect((target_ip, int(port)))
        elapsed_ms = max(1, int(round((time.monotonic() - t0) * 1000.0)))
        return elapsed_ms, None
    except Exception as e:
        return None, str(e)
    finally:
        try:
            sock.close()
        except Exception:
            pass


def ping_servers_via_gid890(servers: List[Dict[str, Any]], timeout: float = 2.0) -> List[Dict[str, Any]]:
    """
    Probe all servers concurrently via direct physical interface (IP_BOUND_IF) inside a GID 890
    child process so PF allows direct IPv4 bypass without weakening Kill-Switch rules.
    """
    iface = _get_physical_default_interface()
    if_index: Optional[int] = None
    if iface:
        try:
            if_index = socket.if_nametoindex(iface)
        except Exception:
            if_index = None

    prepared: List[Dict[str, Any]] = []
    for s in servers:
        prepared.append({
            "id": s.get("id", ""),
            "name": s.get("name", "Unnamed"),
            "host": s.get("host", ""),
            "port": int(s.get("port", 443)),
            "ip": _resolve_server_probe_ip(s),
        })

    def _run_probes() -> List[Dict[str, Any]]:
        def _probe_one(item: Dict[str, Any]) -> Dict[str, Any]:
            ip_addr = item["ip"]
            if not ip_addr and item["host"]:
                dns_ips = _direct_udp_dns_lookup(str(item["host"]), if_index, timeout=min(timeout, 1.5))
                ip_addr = dns_ips[0] if dns_ips else None
            if not ip_addr:
                return {
                    "id": item["id"],
                    "name": item["name"],
                    "host": item["host"],
                    "ip": None,
                    "port": item["port"],
                    "latencyMs": None,
                    "reachable": False,
                    "error": "Failed to resolve server IPv4",
                }
            rtt, err = _probe_tcp_rtt_single(ip_addr, item["port"], if_index, timeout=timeout)
            return {
                "id": item["id"],
                "name": item["name"],
                "host": item["host"],
                "ip": ip_addr,
                "port": item["port"],
                "latencyMs": rtt,
                "reachable": (rtt is not None),
                "error": err,
            }

        if not prepared:
            return []
        with ThreadPoolExecutor(max_workers=min(8, len(prepared))) as pool:
            return list(pool.map(_probe_one, prepared))

    res = _run_in_gid890_worker(_run_probes)
    return res if isinstance(res, list) else []


__all__ = ['IP_BOUND_IF_DARWIN', '_direct_udp_dns_lookup', '_write_all', '_build_dns_a_query', '_get_physical_default_interface', '_parse_dns_a_response', '_probe_tcp_rtt_single', '_resolve_server_probe_ip', '_run_in_gid890_worker', '_skip_dns_name', 'ping_servers_via_gid890', 'resolve_host_ipv4', 'resolve_ipv4_direct_via_gid890']
