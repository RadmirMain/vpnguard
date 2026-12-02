#!/usr/bin/env python3
"""Audit Phase 2 (P1 backend) regression tests."""
import argparse
import errno
import fcntl
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

import vpnguard
from vpnguard_core import diagnostics as vg_diagnostics
from vpnguard_core import gid890_worker as vg_gid890
from vpnguard_core import network as vg_network
from vpnguard_core import servers as vg_servers
from vpnguard_core import system as vg_system


class TestBuildSingboxConfigRelayIp(unittest.TestCase):
    def test_relay_ip_none_does_not_raise(self):
        # P1-1: routing.py must not call get_active_relay_ip() (not importable by DAG).
        with mock.patch.object(vg_network, "get_active_relay_ip", side_effect=AssertionError("must not be called")):
            cfg = vpnguard.build_singbox_config(vpnguard.DEFAULT_RULES, relay_ip=None)
        self.assertEqual(cfg["route"]["final"], "xray-upstream")

    def test_relay_ip_empty_list_does_not_raise(self):
        cfg = vpnguard.build_singbox_config(vpnguard.DEFAULT_RULES, relay_ip=[])
        self.assertEqual(cfg["route"]["final"], "xray-upstream")


class TestServersStoreReadOnly(unittest.TestCase):
    def _patched_paths(self, tmpdir):
        srv = os.path.join(tmpdir, "servers.json")
        xray = os.path.join(tmpdir, "xray.json")
        with open(xray, "w") as f:
            json.dump({
                "outbounds": [{
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "relay.example.com", "port": 443,
                                            "users": [{"id": "00000000-0000-0000-0000-000000000000"}]}]},
                    "streamSettings": {"network": "tcp", "security": "none"},
                }]
            }, f)
        return srv, xray

    def test_persist_if_migrated_false_never_writes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            srv, xray = self._patched_paths(tmpdir)
            with mock.patch.object(vg_servers, "SERVERS_FILE_PATH", srv), \
                 mock.patch.object(vg_servers, "XRAY_CONF_PATH", xray), \
                 mock.patch.object(vg_servers, "save_servers_store") as save_mock:
                store = vg_servers.load_servers_store(persist_if_migrated=False)
            self.assertEqual(len(store["servers"]), 1)  # migrated in memory
            save_mock.assert_not_called()
            self.assertFalse(os.path.exists(srv))

    def test_persist_if_migrated_default_still_persists(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            srv, xray = self._patched_paths(tmpdir)
            with mock.patch.object(vg_servers, "SERVERS_FILE_PATH", srv), \
                 mock.patch.object(vg_servers, "XRAY_CONF_PATH", xray), \
                 mock.patch.object(vg_servers, "save_servers_store") as save_mock:
                vg_servers.load_servers_store()
            save_mock.assert_called_once()

    def test_list_and_ping_are_lock_free_and_read_only(self):
        calls = []

        def fake_load(store_path=None, persist_if_migrated=True):
            calls.append(persist_if_migrated)
            return {"activeId": "", "servers": []}

        args = argparse.Namespace(json=True)
        with mock.patch.object(vg_servers, "load_servers_store", side_effect=fake_load), \
             mock.patch.object(vg_servers, "ping_servers_via_gid890", return_value=[]), \
             mock.patch.object(vg_servers, "acquire_state_lock", side_effect=AssertionError("lock-free")):
            with mock.patch("sys.stdout"):
                vpnguard.cmd_server_list(args)
                vpnguard.cmd_server_ping(args)
        self.assertEqual(calls, [False, False])


class TestExplainLeadingDotTld(unittest.TestCase):
    def test_leading_dot_tld_rules(self):
        rules = {"apps": [], "domains": [{"domain": ".ru", "action": "direct", "enabled": True}],
                 "presets": {"ruDirect": False, "aiServicesProxy": False}}
        for host in ("yandex.ru", "sub.yandex.ru", "gosuslugi.ru"):
            res = vpnguard.explain_routing_target(host, rules=rules)
            self.assertFalse(res["fallback"], host)
            self.assertEqual(res["resolvedAction"], "direct", host)
        res_dot = vpnguard.explain_routing_target(".ru", rules=rules)
        self.assertEqual(res_dot["resolvedAction"], "direct")
        res_other = vpnguard.explain_routing_target("example.com", rules=rules)
        self.assertTrue(res_other["fallback"])
        # "notru" must not match ".ru"
        self.assertTrue(vpnguard.explain_routing_target("notru", rules=rules)["fallback"])

    def test_default_presets_cover_ru_and_su(self):
        for host in ("yandex.ru", "sub.yandex.ru", "gosuslugi.ru", "example.su"):
            res = vpnguard.explain_routing_target(host, rules=vpnguard.DEFAULT_RULES)
            self.assertEqual(res["resolvedAction"], "direct", host)


class TestGid890WorkerIpc(unittest.TestCase):
    def test_write_all_handles_short_writes_and_eintr(self):
        payload = b"x" * 100000
        written = bytearray()
        state = {"n": 0}

        def fake_write(fd, data):
            state["n"] += 1
            if state["n"] == 2:
                raise InterruptedError()
            if state["n"] == 3:
                raise OSError(errno.EINTR, "interrupted")
            chunk = bytes(data[:4096])
            written.extend(chunk)
            return len(chunk)

        with mock.patch("os.write", side_effect=fake_write):
            vg_gid890._write_all(99, payload)
        self.assertEqual(bytes(written), payload)

    def test_write_all_real_pipe_larger_than_pipe_buf(self):
        payload = os.urandom(300000)
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            vg_gid890._write_all(w, payload)
            os.close(w)
            os._exit(0)
        os.close(w)
        chunks = []
        while True:
            c = os.read(r, 65536)
            if not c:
                break
            chunks.append(c)
        os.close(r)
        os.waitpid(pid, 0)
        self.assertEqual(b"".join(chunks), payload)

    def test_state_lock_fd_is_cloexec(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            lock = os.path.join(tmpdir, "state.lock")
            with vg_system.acquire_state_lock(lock_path=lock):
                fd = vg_system._STATE_LOCK_FD
                self.assertIsNotNone(fd)
                self.assertTrue(fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)

    def test_worker_child_closes_inherited_lock_fd(self):
        src = open(os.path.join(PROJECT_ROOT, "src", "vpnguard_core", "gid890_worker.py"), encoding="utf-8").read()
        fork_idx = src.index("pid = os.fork()")
        setgroups_idx = src.index("os.setgroups([890])")
        between = src[fork_idx:setgroups_idx]
        self.assertIn("_STATE_LOCK_FD", between)
        self.assertIn("os.close(inherited_lock_fd)", between)

    def test_ping_resolves_domains_inside_worker_not_getaddrinfo(self):
        servers = [{"id": "s1", "name": "S1", "host": "relay.example.com", "port": 443}]
        seen = {}

        def fake_dns(host, if_index, dns_servers=("1.1.1.1", "8.8.8.8"), timeout=2.5):
            seen["host"] = host
            return ["203.0.113.7"]

        with mock.patch("os.geteuid", return_value=1000), \
             mock.patch.object(vg_gid890, "_get_physical_default_interface", return_value="en0"), \
             mock.patch.object(vg_gid890, "_direct_udp_dns_lookup", side_effect=fake_dns), \
             mock.patch.object(vg_gid890, "_probe_tcp_rtt_single", return_value=(12, None)), \
             mock.patch("socket.getaddrinfo", side_effect=AssertionError("getaddrinfo must not be used")), \
             mock.patch("socket.if_nametoindex", return_value=4):
            res = vg_gid890.ping_servers_via_gid890(servers, timeout=1.0)
        self.assertEqual(seen["host"], "relay.example.com")
        self.assertEqual(res[0]["ip"], "203.0.113.7")
        self.assertTrue(res[0]["reachable"])

    def test_resolve_probe_ip_never_calls_getaddrinfo(self):
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("blocked")):
            self.assertIsNone(vg_gid890._resolve_server_probe_ip({"host": "relay.example.com"}))


class TestSyncPfIpSet(unittest.TestCase):
    def _run_sync(self, prev, resolved):
        with tempfile.TemporaryDirectory() as tmpdir:
            srv = os.path.join(tmpdir, "servers.json")
            sb = os.path.join(tmpdir, "sing-box.json")
            rules = os.path.join(tmpdir, "rules.json")
            with open(srv, "w") as f:
                json.dump({"activeId": "s1", "servers": [
                    {"id": "s1", "name": "S1", "host": "relay.example.com", "port": 443, "resolvedIps": prev}]}, f)
            with open(rules, "w") as f:
                json.dump(vpnguard.DEFAULT_RULES, f)
            cmds = []

            def fake_run(cmd, **_kw):
                cmds.append(cmd)
                return mock.MagicMock(returncode=0)

            with mock.patch.object(vg_servers, "SERVERS_FILE_PATH", srv), \
                 mock.patch.object(vg_servers, "SINGBOX_CONF_PATH", sb), \
                 mock.patch.object(vg_servers, "RULES_FILE_PATH", rules), \
                 mock.patch.object(vg_servers, "acquire_state_lock"), \
                 mock.patch.object(vg_servers, "resolve_ipv4_direct_via_gid890", return_value=resolved), \
                 mock.patch.object(vg_servers, "apply_pf_egress", return_value=(True, "OK")) as apply_mock, \
                 mock.patch.object(vg_servers, "get_singbox_process_status", return_value={"running": True}), \
                 mock.patch.object(vg_servers, "rotate_log_if_needed"), \
                 mock.patch("subprocess.run", side_effect=fake_run), \
                 mock.patch("sys.stdout"):
                rc = vpnguard.cmd_server_sync_pf(argparse.Namespace())
            self.assertEqual(rc, 0)
            kicked = [c for c in cmds if c[:2] == ["launchctl", "kickstart"]]
            return kicked, apply_mock

    def test_same_ips_different_order_no_kickstart(self):
        kicked, apply_mock = self._run_sync(["203.0.113.1", "203.0.113.2"], ["203.0.113.2", "203.0.113.1", "203.0.113.2"])
        self.assertEqual(kicked, [])
        self.assertEqual(apply_mock.call_args[0][0], ["203.0.113.1", "203.0.113.2"])

    def test_changed_ips_kickstart(self):
        kicked, _ = self._run_sync(["203.0.113.1"], ["203.0.113.9"])
        self.assertEqual(len(kicked), 1)


class TestCaptiveProtection(unittest.TestCase):
    def test_is_captive_pause_active(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pf = os.path.join(tmpdir, "pause_until")
            self.assertFalse(vg_system.is_captive_pause_active(pf))
            with open(pf, "w") as f:
                f.write("1999999999\n")
            self.assertTrue(vg_system.is_captive_pause_active(pf))
            with open(pf, "w") as f:
                f.write("garbage")
            self.assertFalse(vg_system.is_captive_pause_active(pf))

    def test_get_pf_status_ignores_captive_group_888_block(self):
        captive_rules = (
            "pass quick on lo0 inet proto tcp from 127.0.0.0/8 to 127.0.0.0/8 group = 888\n"
            "block return out quick all group = 888\n"
            "block drop out quick all group = 889\n"
            "block drop out quick all group = 890\n"
            "pass out quick all flags S/SA keep state\n"
        )

        def fake_run_pfctl(args, timeout=5.0):
            if args == ["-s", "info"]:
                return mock.MagicMock(returncode=0, stdout="Status: Enabled\n")
            if args == ["-sr"]:
                return mock.MagicMock(returncode=0, stdout='anchor "vpnguard" all\n')
            if args == ["-a", "vpnguard", "-s", "rules", "-v"]:
                return mock.MagicMock(returncode=0, stdout=captive_rules)
            return mock.MagicMock(returncode=1, stdout="")

        with mock.patch.object(vg_network, "_run_pfctl", side_effect=fake_run_pfctl):
            st = vpnguard.get_pf_status()
        self.assertFalse(st["has_global_killswitch"])

    def test_activate_server_offline_while_captive(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            srv = os.path.join(tmpdir, "servers.json")
            xray_cfg = {"outbounds": [{"protocol": "vless", "tag": "proxy"}]}
            store = {"activeId": "s1", "servers": [
                {"id": "s1", "name": "S1", "host": "203.0.113.5", "port": 443, "xrayConfig": xray_cfg}]}
            with open(srv, "w") as f:
                json.dump(store, f)
            with mock.patch.object(vg_servers, "SERVERS_FILE_PATH", srv), \
                 mock.patch.object(vg_servers, "SINGBOX_CONF_PATH", os.path.join(tmpdir, "sb.json")), \
                 mock.patch.object(vg_servers, "XRAY_CONF_PATH", os.path.join(tmpdir, "xray.json")), \
                 mock.patch.object(vg_servers, "PF_EGRESS_FILE", os.path.join(tmpdir, "pf.egress")), \
                 mock.patch.object(vg_servers, "RULES_FILE_PATH", os.path.join(tmpdir, "none.json")), \
                 mock.patch.object(vg_servers, "resolve_ipv4_direct_via_gid890", return_value=["203.0.113.5"]), \
                 mock.patch.object(vg_servers, "validate_xray_config", return_value=(True, "")), \
                 mock.patch.object(vg_servers, "_write_private_validation_file", return_value=(tmpdir, os.path.join(tmpdir, "v.json"))), \
                 mock.patch.object(vg_servers, "_prepare_xray_config_for_daemon", side_effect=lambda c: c), \
                 mock.patch.object(vg_servers, "atomic_write_text"), \
                 mock.patch.object(vg_servers, "write_pf_egress_file"), \
                 mock.patch.object(vg_servers, "save_servers_store") as save_mock, \
                 mock.patch.object(vg_servers, "read_desired_state", return_value="on"), \
                 mock.patch.object(vg_servers, "get_singbox_process_status", return_value={"running": True}), \
                 mock.patch.object(vg_servers, "get_pf_status", return_value={"anchor_loaded": True}), \
                 mock.patch.object(vg_servers, "is_captive_pause_active", return_value=True), \
                 mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=0, stdout="", stderr="")) as run_mock:
                ok, msg = vg_servers.activate_server("s1", srv)
            self.assertTrue(ok, msg)
            self.assertIn("VPN is currently off", msg)
            save_mock.assert_called_once()
            for call in run_mock.call_args_list:
                self.assertNotIn("kickstart", call[0][0])

    def test_exec_rejects_captive_anchor_statically(self):
        src = open(os.path.join(PROJECT_ROOT, "src", "vpnguard_exec.c"), encoding="utf-8").read()
        self.assertIn('strstr(buf, "group = 890") == NULL', src)
        self.assertIn('strstr(buf, "utun99") == NULL', src)
        self.assertIn('has_line_with_prefix(buf, "pass out quick all")', src)

    def test_install_backend_only_respects_captive_pause(self):
        sh = open(os.path.join(PROJECT_ROOT, "install.sh"), encoding="utf-8").read()
        self.assertIn('/var/run/vpnguard/pause_until', sh)
        self.assertRegex(sh, r'BACKEND_ONLY.*-eq 1 && .*CAPTIVE_PAUSE_ACTIVE.*-eq 1')

    def test_captive_anchor_would_fail_exec_markers(self):
        captive = open(os.path.join(PROJECT_ROOT, "src", "pf", "vpnguard-captive.pf.conf"), encoding="utf-8").read()
        self.assertNotIn("utun99", captive)
        self.assertRegex(captive, r"(?m)^pass out quick all")
        normal = open(os.path.join(PROJECT_ROOT, "src", "pf", "vpnguard.pf.conf"), encoding="utf-8").read()
        self.assertIn("utun99", normal)
        self.assertIsNone(re.search(r"(?m)^pass out quick all", normal))


class TestPfHappRule(unittest.TestCase):
    def test_happ_block_precedes_gid888_loopback_pass(self):
        lines = open(os.path.join(PROJECT_ROOT, "src", "pf", "vpnguard.pf.conf"), encoding="utf-8").read().splitlines()
        happ = next(i for i, l in enumerate(lines) if l.startswith("block return out quick on lo0") and "10808, 10809" in l)
        loop = next(i for i, l in enumerate(lines) if l.startswith("pass quick on lo0 proto { tcp, udp }") and "group 888" in l)
        self.assertLess(happ, loop)
        self.assertIn("group 888", lines[happ])


class TestAuditChecks(unittest.TestCase):
    def test_check14_root_uses_console_user_groups(self):
        def fake_run(cmd, **_kw):
            if cmd[0] == "stat":
                return mock.MagicMock(returncode=0, stdout="alice\n")
            if cmd[0] == "id":
                return mock.MagicMock(returncode=0, stdout="20 501 888\n")
            raise AssertionError(cmd)

        with mock.patch("os.geteuid", return_value=0), \
             mock.patch.dict(os.environ, {}, clear=False), \
             mock.patch("subprocess.run", side_effect=fake_run):
            os.environ.pop("SUDO_USER", None)
            _, status, _ = vg_diagnostics._audit_check_14_session_gid888()
        self.assertEqual(status, "fail")

        def fake_run_ok(cmd, **_kw):
            if cmd[0] == "stat":
                return mock.MagicMock(returncode=0, stdout="alice\n")
            return mock.MagicMock(returncode=0, stdout="20 501\n")

        with mock.patch("os.geteuid", return_value=0), \
             mock.patch("subprocess.run", side_effect=fake_run_ok):
            os.environ.pop("SUDO_USER", None)
            _, status, _ = vg_diagnostics._audit_check_14_session_gid888()
        self.assertEqual(status, "pass")

    def test_check14_root_without_console_user_is_unknown(self):
        with mock.patch("os.geteuid", return_value=0), \
             mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=0, stdout="root\n")):
            os.environ.pop("SUDO_USER", None)
            _, status, _ = vg_diagnostics._audit_check_14_session_gid888()
        self.assertEqual(status, "unknown")

    def test_check12_lan_dns_probe_runs_outside_helper(self):
        src = open(os.path.join(PROJECT_ROOT, "src", "vpnguard_core", "diagnostics.py"), encoding="utf-8").read()
        body = src[src.index("def _audit_check_12_transparent_tun"):src.index("def _audit_check_13_netwatch_daemon")]
        self.assertIn("_run_outside_vpnguard_gids(", body)
        self.assertNotIn("helper_runner + [sys.executable", body)

    def test_logs_json_includes_netwatch_key_additively(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with mock.patch.object(vg_diagnostics, "_tail_file_lines", side_effect=lambda p, n: f"tail:{os.path.basename(p)}"), \
             mock.patch.object(vg_diagnostics, "_run_diag_cmd", return_value=""), \
             mock.patch.object(vg_diagnostics, "_collect_sensitive_literals", return_value=[]), \
             redirect_stdout(buf):
            vpnguard.cmd_logs(argparse.Namespace(json=True))
        data = json.loads(buf.getvalue())
        for key in ("singbox", "xray", "pf", "netwatch"):
            self.assertIn(key, data["logs"])
        self.assertEqual(data["logs"]["netwatch"], "tail:vpnguard-netwatch.log")


if __name__ == "__main__":
    unittest.main()
