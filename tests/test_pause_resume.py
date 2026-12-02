#!/usr/bin/env python3
"""
Tests for fail-safe Wi-Fi pause timer helpers and state cleanup in vpnguard.py.
"""
import argparse
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

import vpnguard
from vpnguard_core import lifecycle as vg_lifecycle
from vpnguard_core import system as vg_system


class TestPauseResume(unittest.TestCase):
    def test_read_pause_until_missing_and_valid(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pfile = os.path.join(tmpdir, "pause_until")
            self.assertIsNone(vpnguard._read_pause_until(pfile))

            with open(pfile, "w", encoding="utf-8") as f:
                f.write("not-a-number\n")
            self.assertIsNone(vpnguard._read_pause_until(pfile))

            target = int(time.time()) + 300
            with open(pfile, "w", encoding="utf-8") as f:
                f.write(f"{target}\n")
            self.assertEqual(vpnguard._read_pause_until(pfile), target)

    def test_clear_pause_state_removes_files_without_killing_unrelated_pid(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pfile = os.path.join(tmpdir, "pause_until")
            tfile = os.path.join(tmpdir, "pause_token")
            pidfile = os.path.join(tmpdir, "pause_watcher.pid")
            with open(pfile, "w", encoding="utf-8") as f:
                f.write("1999999999\n")
            with open(tfile, "w", encoding="utf-8") as f:
                f.write("deadbeef\n")
            with open(pidfile, "w", encoding="utf-8") as f:
                f.write(f"{os.getpid()}\n")

            vpnguard._clear_pause_state(run_dir=tmpdir, kill_watcher=True)
            self.assertFalse(os.path.exists(pfile))
            self.assertFalse(os.path.exists(tfile))
            self.assertFalse(os.path.exists(pidfile))

    def test_cmd_pause_reuses_alive_watcher_without_spawning_duplicate(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pfile = os.path.join(tmpdir, "pause_until")
            tfile = os.path.join(tmpdir, "pause_token")
            pidfile = os.path.join(tmpdir, "pause_watcher.pid")
            with mock.patch.object(vg_lifecycle, "RUN_DIR", tmpdir), \
                 mock.patch.object(vg_lifecycle, "PAUSE_UNTIL_FILE", pfile), \
                 mock.patch.object(vg_lifecycle, "PAUSE_TOKEN_FILE", tfile), \
                 mock.patch.object(vg_lifecycle, "PAUSE_WATCHER_PID_FILE", pidfile), \
                 mock.patch("os.geteuid", return_value=0), \
                 mock.patch.object(vg_lifecycle, "_enter_captive_portal_mode") as captive_mock, \
                 mock.patch.object(vg_lifecycle, "_is_pause_watcher_alive", return_value=42424), \
                 mock.patch("subprocess.Popen") as popen_mock:
                rc = vpnguard.cmd_pause(argparse.Namespace(seconds=300))

            self.assertEqual(rc, 0)
            captive_mock.assert_called_once()
            popen_mock.assert_not_called()
            saved_ts = vpnguard._read_pause_until(pfile)
            self.assertIsNotNone(saved_ts)
            self.assertGreater(saved_ts, int(time.time()) + 250)
            self.assertIsNotNone(vpnguard._read_pause_token(tfile))

    def test_cmd_pause_spawns_single_watcher_when_none_alive(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pfile = os.path.join(tmpdir, "pause_until")
            tfile = os.path.join(tmpdir, "pause_token")
            pidfile = os.path.join(tmpdir, "pause_watcher.pid")
            fake_proc = mock.MagicMock()
            fake_proc.pid = 51515
            with mock.patch.object(vg_lifecycle, "RUN_DIR", tmpdir), \
                 mock.patch.object(vg_lifecycle, "PAUSE_UNTIL_FILE", pfile), \
                 mock.patch.object(vg_lifecycle, "PAUSE_TOKEN_FILE", tfile), \
                 mock.patch.object(vg_lifecycle, "PAUSE_WATCHER_PID_FILE", pidfile), \
                 mock.patch("os.geteuid", return_value=0), \
                 mock.patch.object(vg_lifecycle, "_enter_captive_portal_mode"), \
                 mock.patch.object(vg_lifecycle, "_is_pause_watcher_alive", return_value=None), \
                 mock.patch("subprocess.Popen", return_value=fake_proc) as popen_mock:
                rc = vpnguard.cmd_pause(argparse.Namespace(seconds=300))

            self.assertEqual(rc, 0)
            popen_mock.assert_called_once()
            with open(pidfile, "r", encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "51515")
            self.assertIsNotNone(vpnguard._read_pause_token(tfile))

    def test_cmd_resume_if_expired_only_arms_when_expired(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pfile = os.path.join(tmpdir, "pause_until")
            pidfile = os.path.join(tmpdir, "pause_watcher.pid")
            with open(pfile, "w", encoding="utf-8") as f:
                f.write(f"{int(time.time()) + 120}\n")

            with mock.patch.object(vg_lifecycle, "RUN_DIR", tmpdir), \
                 mock.patch.object(vg_lifecycle, "PAUSE_UNTIL_FILE", pfile), \
                 mock.patch.object(vg_lifecycle, "PAUSE_WATCHER_PID_FILE", pidfile), \
                 mock.patch("os.geteuid", return_value=0), \
                 mock.patch.object(vg_lifecycle, "cmd_on", return_value=0) as cmd_on_mock:
                rc = vpnguard.cmd_resume_if_expired(argparse.Namespace())
                self.assertEqual(rc, 0)
                cmd_on_mock.assert_not_called()

                # Now expire timestamp
                with open(pfile, "w", encoding="utf-8") as f:
                    f.write(f"{int(time.time()) - 5}\n")
                with mock.patch.object(vg_lifecycle, "notify"):
                    rc = vpnguard.cmd_resume_if_expired(argparse.Namespace())
                self.assertEqual(rc, 0)
                cmd_on_mock.assert_called_once()

    def test_acquire_state_lock_is_reentrant_and_nonblocking_on_contention(self):
        import fcntl
        with tempfile.TemporaryDirectory() as tmpdir:
            lock_path = os.path.join(tmpdir, "state.lock")
            with mock.patch.object(vg_system, "RUN_DIR", tmpdir), \
                 mock.patch.object(vg_system, "STATE_LOCK_PATH", lock_path), \
                 mock.patch.object(vg_system, "_STATE_LOCK_DEPTH", 0), \
                 mock.patch.object(vg_system, "_STATE_LOCK_FD", None):
                with vpnguard.acquire_state_lock(timeout=1.0):
                    self.assertEqual(vg_system._STATE_LOCK_DEPTH, 1)
                    # Nested re-entrant acquisition must succeed without deadlock
                    with vpnguard.acquire_state_lock(timeout=0.1):
                        self.assertEqual(vg_system._STATE_LOCK_DEPTH, 2)
                    self.assertEqual(vg_system._STATE_LOCK_DEPTH, 1)
                self.assertEqual(vg_system._STATE_LOCK_DEPTH, 0)
                self.assertIsNone(vg_system._STATE_LOCK_FD)

                # External LOCK_EX must trigger TimeoutError cleanly
                ext_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
                try:
                    fcntl.flock(ext_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertRaises(TimeoutError):
                        with vpnguard.acquire_state_lock(timeout=0.15):
                            pass
                finally:
                    fcntl.flock(ext_fd, fcntl.LOCK_UN)
                    os.close(ext_fd)

                # Lock is acquirable again after contention clears
                with vpnguard.acquire_state_lock(timeout=0.5):
                    self.assertEqual(vg_system._STATE_LOCK_DEPTH, 1)

    def test_extract_non_tunnel_interface_ips_skips_loopback_utun_and_link_local(self):
        sample = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::aede:48ff:fe00:1122%en0 prefixlen 64 secured scopeid 0xb
\tinet6 2001:db8::42 prefixlen 64 dynamic
\tinet 192.168.1.55 netmask 0xffffff00 broadcast 192.168.1.255
utun99: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 172.19.0.1 --> 172.19.0.1 netmask 0xfffffffc
"""
        v4, v6 = vpnguard._extract_non_tunnel_interface_ips(sample)
        self.assertEqual(v4, ["192.168.1.55"])
        self.assertEqual(v6, ["2001:db8::42"])

    def test_kill_non_tunnel_pf_states_uses_v4_and_v6_kill_commands(self):
        sample = """en0: flags=8863<UP> mtu 1500
\tinet 192.168.1.55 netmask 0xffffff00
\tinet6 2001:db8::42 prefixlen 64
"""
        ifconfig_res = mock.MagicMock(returncode=0, stdout=sample)
        calls = []

        def fake_run(cmd, **kwargs):
            if cmd == ["ifconfig"]:
                return ifconfig_res
            calls.append(cmd)
            return mock.MagicMock(returncode=0)

        with mock.patch("subprocess.run", side_effect=fake_run):
            vpnguard._kill_non_tunnel_pf_states()

        self.assertIn(["pfctl", "-k", "192.168.1.55"], calls)
        self.assertIn(["pfctl", "-k", "0.0.0.0/0", "-k", "192.168.1.55"], calls)
        self.assertIn(["pfctl", "-k", "2001:db8::42"], calls)
        self.assertIn(["pfctl", "-k", "::/0", "-k", "2001:db8::42"], calls)

    def test_check_captive_portal_success_strict_body_and_status(self):
        fake_conn = mock.MagicMock()

        def set_response(status, body):
            resp = mock.MagicMock()
            resp.status = status
            resp.read.return_value = body.encode("utf-8")
            fake_conn.getresponse.return_value = resp

        with mock.patch("http.client.HTTPConnection", return_value=fake_conn):
            set_response(200, "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>")
            self.assertTrue(vpnguard._check_captive_portal_success(timeout=2.5))

            set_response(302, "<HTML><BODY>Success</BODY></HTML>")
            self.assertFalse(vpnguard._check_captive_portal_success(timeout=2.5))

            set_response(200, "<HTML><BODY>Please login to Wi-Fi</BODY></HTML>")
            self.assertFalse(vpnguard._check_captive_portal_success(timeout=2.5))

    def test_cmd_dns_sync_skips_when_desired_state_off_and_acquires_lock(self):
        with mock.patch("os.geteuid", return_value=0), \
             mock.patch.object(vg_lifecycle, "acquire_state_lock") as lock_mock, \
             mock.patch.object(vg_lifecycle, "get_pf_status", return_value={"enabled": True, "anchor_loaded": True}), \
             mock.patch.object(vg_lifecycle, "get_singbox_process_status", return_value={"running": True}), \
             mock.patch.object(vg_lifecycle, "read_desired_state", return_value="off"), \
             mock.patch.object(vg_lifecycle, "sync_system_dns") as sync_mock:
            rc = vpnguard.cmd_dns_sync(argparse.Namespace())
        self.assertEqual(rc, 0)
        lock_mock.assert_called_once()
        sync_mock.assert_not_called()

    def test_cmd_pause_watcher_retries_outside_lock_and_cleans_pid_in_finally(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pid_file = os.path.join(tmpdir, "pause_watcher.pid")
            until_file = os.path.join(tmpdir, "pause_until")
            token_file = os.path.join(tmpdir, "pause_token")
            with open(pid_file, "w") as f:
                f.write(f"{os.getpid()}\n")
            with open(until_file, "w") as f:
                f.write("1000\n")
            with open(token_file, "w") as f:
                f.write("tok-1\n")

            lock_held = {"active": False}
            sleep_while_locked = []

            from contextlib import contextmanager
            @contextmanager
            def tracked_lock(timeout=15.0):
                lock_held["active"] = True
                try:
                    yield
                finally:
                    lock_held["active"] = False

            def fake_sleep(secs):
                sleep_while_locked.append((secs, lock_held["active"]))

            with mock.patch("os.geteuid", return_value=0), \
                 mock.patch.object(vg_lifecycle, "PAUSE_WATCHER_PID_FILE", pid_file), \
                 mock.patch.object(vg_lifecycle, "PAUSE_UNTIL_FILE", until_file), \
                 mock.patch.object(vg_lifecycle, "PAUSE_TOKEN_FILE", token_file), \
                 mock.patch.object(vg_lifecycle, "acquire_state_lock", side_effect=tracked_lock), \
                 mock.patch.object(vg_lifecycle, "cmd_on", side_effect=[1, 0]) as on_mock, \
                 mock.patch.object(vg_lifecycle, "notify") as notify_mock, \
                 mock.patch("time.time", return_value=2000.0), \
                 mock.patch("time.monotonic", return_value=100.0), \
                 mock.patch("time.sleep", side_effect=fake_sleep):
                rc = vpnguard.cmd_pause_watcher(argparse.Namespace())

            self.assertEqual(rc, 0)
            self.assertEqual(on_mock.call_count, 2)
            self.assertEqual(sleep_while_locked, [(5, False)])
            notify_mock.assert_called_once()
            self.assertFalse(os.path.exists(pid_file))

    def test_cmd_pause_watcher_exits_early_if_token_cleared_between_retries(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pid_file = os.path.join(tmpdir, "pause_watcher.pid")
            until_file = os.path.join(tmpdir, "pause_until")
            token_file = os.path.join(tmpdir, "pause_token")
            with open(pid_file, "w") as f:
                f.write(f"{os.getpid()}\n")
            with open(until_file, "w") as f:
                f.write("1000\n")
            with open(token_file, "w") as f:
                f.write("tok-1\n")

            def fail_then_clear_token(_ns):
                os.remove(token_file)
                return 1

            with mock.patch("os.geteuid", return_value=0), \
                 mock.patch.object(vg_lifecycle, "PAUSE_WATCHER_PID_FILE", pid_file), \
                 mock.patch.object(vg_lifecycle, "PAUSE_UNTIL_FILE", until_file), \
                 mock.patch.object(vg_lifecycle, "PAUSE_TOKEN_FILE", token_file), \
                 mock.patch.object(vg_lifecycle, "acquire_state_lock"), \
                 mock.patch.object(vg_lifecycle, "cmd_on", side_effect=fail_then_clear_token) as on_mock, \
                 mock.patch("time.time", return_value=2000.0), \
                 mock.patch("time.monotonic", return_value=100.0), \
                 mock.patch("time.sleep"):
                rc = vpnguard.cmd_pause_watcher(argparse.Namespace())

            self.assertEqual(rc, 0)
            self.assertEqual(on_mock.call_count, 1)
            self.assertFalse(os.path.exists(pid_file))

    def test_cmd_pause_watcher_clears_pause_state_after_exhausted_retries(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pid_file = os.path.join(tmpdir, "pause_watcher.pid")
            until_file = os.path.join(tmpdir, "pause_until")
            token_file = os.path.join(tmpdir, "pause_token")
            log_pf = os.path.join(tmpdir, "vpnguard.log")
            with open(pid_file, "w") as f:
                f.write(f"{os.getpid()}\n")
            with open(until_file, "w") as f:
                f.write("1000\n")
            with open(token_file, "w") as f:
                f.write("tok-1\n")

            with mock.patch("os.geteuid", return_value=0), \
                 mock.patch.object(vg_lifecycle, "PAUSE_WATCHER_PID_FILE", pid_file), \
                 mock.patch.object(vg_lifecycle, "PAUSE_UNTIL_FILE", until_file), \
                 mock.patch.object(vg_lifecycle, "PAUSE_TOKEN_FILE", token_file), \
                 mock.patch.object(vg_lifecycle, "LOG_PF_PATH", log_pf), \
                 mock.patch.object(vg_lifecycle, "acquire_state_lock"), \
                 mock.patch.object(vg_lifecycle, "cmd_on", return_value=1) as on_mock, \
                 mock.patch.object(vg_lifecycle, "notify") as notify_mock, \
                 mock.patch("time.time", return_value=2000.0), \
                 mock.patch("time.monotonic", return_value=100.0), \
                 mock.patch("time.sleep"):
                rc = vpnguard.cmd_pause_watcher(argparse.Namespace())

            self.assertEqual(rc, 1)
            self.assertEqual(on_mock.call_count, 3)
            self.assertFalse(os.path.exists(until_file))
            self.assertFalse(os.path.exists(token_file))
            self.assertFalse(os.path.exists(pid_file))
            self.assertTrue(os.path.exists(log_pf))
            notify_mock.assert_called_once()

    def test_pause_watcher_argv_executes_real_entrypoint(self):
        import stat
        import subprocess
        argv = vg_lifecycle._pause_watcher_argv()
        self.assertEqual(argv[1], "-EsB")
        self.assertEqual(os.path.basename(argv[2]), "vpnguard.py")
        self.assertEqual(argv[-1], "pause-watcher")
        self.assertTrue(os.path.isfile(argv[2]))
        # Execute the exact formed argv (plus --help so the watcher loop does not start):
        # proves the entrypoint imports and routes the subcommand instead of ImportError.
        result = subprocess.run(argv + ["--help"], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pause-watcher", result.stdout)
        self.assertNotIn("ImportError", result.stderr)

    def test_cmd_pause_popen_uses_entrypoint_argv(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_proc = mock.MagicMock()
            fake_proc.pid = 51516
            with mock.patch.object(vg_lifecycle, "RUN_DIR", tmpdir), \
                 mock.patch.object(vg_lifecycle, "PAUSE_UNTIL_FILE", os.path.join(tmpdir, "pause_until")), \
                 mock.patch.object(vg_lifecycle, "PAUSE_TOKEN_FILE", os.path.join(tmpdir, "pause_token")), \
                 mock.patch.object(vg_lifecycle, "PAUSE_WATCHER_PID_FILE", os.path.join(tmpdir, "pause_watcher.pid")), \
                 mock.patch("os.geteuid", return_value=0), \
                 mock.patch.object(vg_lifecycle, "_open_watcher_stderr", return_value=subprocess.DEVNULL), \
                 mock.patch.object(vg_lifecycle, "_enter_captive_portal_mode"), \
                 mock.patch.object(vg_lifecycle, "_is_pause_watcher_alive", return_value=None), \
                 mock.patch("subprocess.Popen", return_value=fake_proc) as popen_mock:
                self.assertEqual(vpnguard.cmd_pause(argparse.Namespace(seconds=300)), 0)
            self.assertEqual(popen_mock.call_args[0][0], vg_lifecycle._pause_watcher_argv())


if __name__ == "__main__":
    unittest.main()
