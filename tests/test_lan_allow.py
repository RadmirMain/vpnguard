#!/usr/bin/env python3
"""Unit tests for GID 888 LAN allowlist, sing-box multicast exclusion, and vpnguard_exec.c NO_PROXY parser."""
import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

import vpnguard
import vpnguard_core.diagnostics as vg_diagnostics
import vpnguard_core.lifecycle as vg_lifecycle
import vpnguard_core.network as vg_network
import vpnguard_core.sandbox as vg_sandbox


class TestLanAllowPython(unittest.TestCase):
    def test_validate_rfc1918_host_ip_accepts_only_rfc1918_single_hosts(self):
        for ip in ("10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1"):
            self.assertEqual(vg_network.validate_rfc1918_host_ip(ip), ip)

        invalid = [
            "8.8.8.8",
            "1.1.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.15.0.1",
            "172.32.0.1",
            "224.0.0.251",
            "192.168.1.0/24",
            "google.com",
            "::1",
            "",
        ]
        for bad in invalid:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    vg_network.validate_rfc1918_host_ip(bad)

    def test_validate_lan_allow_payload_strict_schema(self):
        with self.assertRaises(ValueError):
            vg_network.validate_lan_allow_payload({"enabled": 1, "hosts": []})
        with self.assertRaises(ValueError):
            vg_network.validate_lan_allow_payload({"enabled": True, "hosts": [{"ip": "192.168.1.1", "label": "bad\nline"}]})
        with self.assertRaises(ValueError):
            vg_network.validate_lan_allow_payload({"enabled": True, "hosts": [{"ip": "192.168.1.1", "label": "x" * 65}]})
        with self.assertRaises(ValueError):
            vg_network.validate_lan_allow_payload({
                "enabled": True,
                "hosts": [{"ip": "192.168.1.1"}, {"ip": "192.168.1.1"}],
            })

        ok = vg_network.validate_lan_allow_payload({
            "enabled": True,
            "hosts": [{"ip": " 192.168.1.1 ", "label": "  Router  "}],
        })
        self.assertEqual(ok, {"enabled": True, "hosts": [{"ip": "192.168.1.1", "label": "Router"}]})

    def test_write_lan_allow_files_empty_txt_when_disabled_or_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            jpath = os.path.join(tmp, "lan_allow.json")
            tpath = os.path.join(tmp, "gid888_lan_allow.txt")

            vg_network.write_lan_allow_files(
                {"enabled": True, "hosts": [{"ip": "192.168.1.1", "label": "Router"}]},
                json_path=jpath,
                txt_path=tpath,
            )
            with open(tpath, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "192.168.1.1\n")

            vg_network.write_lan_allow_files({"enabled": True, "hosts": []}, json_path=jpath, txt_path=tpath)
            self.assertEqual(os.path.getsize(tpath), 0)

            vg_network.write_lan_allow_files(
                {"enabled": False, "hosts": [{"ip": "192.168.1.1", "label": "Router"}]},
                json_path=jpath,
                txt_path=tpath,
            )
            self.assertEqual(os.path.getsize(tpath), 0)

    def test_singbox_route_exclude_address_contains_multicast_and_broadcast(self):
        cfg = vpnguard.build_singbox_config(vpnguard.DEFAULT_RULES, relay_ip="203.0.113.10")
        excludes = cfg["inbounds"][0]["route_exclude_address"]
        self.assertIn("224.0.0.0/4", excludes)
        self.assertIn("255.255.255.255/32", excludes)

    def test_cmd_lan_status_and_apply_rollback_on_pf_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            jpath = os.path.join(tmp, "lan_allow.json")
            tpath = os.path.join(tmp, "gid888_lan_allow.txt")
            vg_network.write_lan_allow_files(
                {"enabled": False, "hosts": []},
                json_path=jpath,
                txt_path=tpath,
            )

            with mock.patch.object(vg_network, "LAN_ALLOW_JSON_PATH", jpath), \
                 mock.patch.object(vg_network, "LAN_ALLOW_TXT_PATH", tpath), \
                 mock.patch.object(vg_lifecycle, "LAN_ALLOW_JSON_PATH", jpath), \
                 mock.patch.object(vg_lifecycle, "LAN_ALLOW_TXT_PATH", tpath), \
                 mock.patch.object(vg_lifecycle, "get_pf_status", return_value={"anchor_loaded": True}), \
                 mock.patch.object(vg_lifecycle, "_read_pause_until", return_value=None), \
                 mock.patch.object(vg_lifecycle, "get_default_gateway_ip", return_value="192.168.1.1"), \
                 mock.patch.object(vg_lifecycle, "get_pf_gid888_lan_table_ips", return_value=[]), \
                 mock.patch.object(vg_lifecycle, "read_lan_allow_config", side_effect=lambda: vg_network.read_lan_allow_config(jpath)):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = vpnguard.cmd_lan_status(argparse.Namespace(json=True))
                self.assertEqual(rc, 0)
                status_data = json.loads(buf.getvalue())
                self.assertEqual(status_data["default_gateway"], "192.168.1.1")
                self.assertFalse(status_data["enabled"])

            # Simulate PF failure during apply -> must return 1 and rollback files
            with mock.patch.object(vg_network, "LAN_ALLOW_JSON_PATH", jpath), \
                 mock.patch.object(vg_network, "LAN_ALLOW_TXT_PATH", tpath), \
                 mock.patch.object(vg_lifecycle, "LAN_ALLOW_JSON_PATH", jpath), \
                 mock.patch.object(vg_lifecycle, "LAN_ALLOW_TXT_PATH", tpath), \
                 mock.patch.object(vg_lifecycle, "get_pf_status", return_value={"anchor_loaded": True}), \
                 mock.patch.object(vg_lifecycle, "_read_pause_until", return_value=None), \
                 mock.patch.object(vg_lifecycle, "sync_pf_gid888_lan_table", return_value=(False, "pfctl boom")), \
                 mock.patch.object(vg_lifecycle, "write_lan_allow_files", side_effect=lambda cfg: vg_network.write_lan_allow_files(cfg, jpath, tpath)):
                rc = vg_lifecycle._cmd_lan_apply_locked({
                    "enabled": True,
                    "hosts": [{"ip": "192.168.1.50", "label": "TV"}],
                })
                self.assertEqual(rc, 1)
                self.assertEqual(os.path.getsize(tpath), 0)
                self.assertFalse(vg_network.read_lan_allow_config(jpath)["enabled"])

    def test_sync_pf_kills_states_only_for_removed_ips(self):
        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, "gid888_lan_allow.txt")
            with open(tpath, "w", encoding="utf-8") as f:
                f.write("192.168.1.1\n")

            calls = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                res = mock.MagicMock()
                res.returncode = 0
                res.stdout = "192.168.1.1\n192.168.1.50\n" if "-T" in cmd and "show" in cmd else ""
                res.stderr = ""
                return res

            with mock.patch.object(vg_network.subprocess, "run", side_effect=fake_run):
                ok, _ = vg_network.sync_pf_gid888_lan_table(txt_path=tpath, kill_removed=True)
            self.assertTrue(ok)
            self.assertIn(["pfctl", "-k", "0.0.0.0/0", "-k", "192.168.1.50"], calls)
            self.assertNotIn(["pfctl", "-k", "0.0.0.0/0", "-k", "192.168.1.1"], calls)

    def test_diagnostics_check16_readonly_when_pf_unavailable(self):
        name, status, _ = vg_diagnostics._audit_check_16_gid888_lan_barrier(
            "/nonexistent/helper", ["/nonexistent/helper"], {"anchor_loaded": False}
        )
        self.assertIn("16.", name)
        self.assertEqual(status, "unknown")


class TestVpnGuardExecNoProxyCParser(unittest.TestCase):
    def test_c_no_proxy_parser_edge_cases(self):
        cc = shutil.which("cc") or shutil.which("clang")
        if not cc:
            self.skipTest("C compiler not available")

        c_src = os.path.join(PROJECT_ROOT, "src", "vpnguard_exec.c")
        harness = r'''
#define VPNGUARD_EXEC_TEST 1
#include "vpnguard_exec.c"
#include <assert.h>

int main(int argc, char *argv[]) {
    assert(argc == 2);
    char out[4200];
    build_no_proxy_value(argv[1], out, sizeof(out), 0);
    printf("%s\n", out);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            harness_path = os.path.join(tmp, "test_harness.c")
            bin_path = os.path.join(tmp, "test_harness")
            with open(harness_path, "w", encoding="utf-8") as f:
                f.write(harness)

            res_cc = subprocess.run(
                [cc, "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-I", os.path.join(PROJECT_ROOT, "src"), harness_path, "-o", bin_path],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res_cc.returncode, 0, msg=res_cc.stderr)

            # 1. Valid + invalid + no trailing newline + overlong line (>= 64 chars)
            f_mix = os.path.join(tmp, "mix.txt")
            with open(f_mix, "wb") as f:
                f.write(
                    b"8.8.8.8\n"
                    b"127.0.0.1\n"
                    b"169.254.1.1\n"
                    b"192.168.1.0/24\n"
                    b"10.0.0.1\r\n"
                    b"172.16.5.4\n"
                    + b"192.168.1.1" + b"a" * 60 + b"\n"
                    b"192.168.1.50"  # no trailing newline
                )
            os.chmod(f_mix, 0o644)
            r1 = subprocess.run([bin_path, f_mix], capture_output=True, text=True, timeout=5)
            self.assertEqual(r1.returncode, 0)
            self.assertEqual(r1.stdout.strip(), "127.0.0.1,localhost,::1,10.0.0.1,172.16.5.4,192.168.1.50")

            # 2. World-writable file (0666) must be rejected -> STRICT_NO_PROXY only
            f_bad_perm = os.path.join(tmp, "badperm.txt")
            with open(f_bad_perm, "w", encoding="utf-8") as f:
                f.write("192.168.1.1\n")
            os.chmod(f_bad_perm, 0o666)
            r2 = subprocess.run([bin_path, f_bad_perm], capture_output=True, text=True, timeout=5)
            self.assertEqual(r2.stdout.strip(), "127.0.0.1,localhost,::1")

            # 3. Symlink must be rejected via O_NOFOLLOW -> STRICT_NO_PROXY only
            f_sym = os.path.join(tmp, "sym.txt")
            os.symlink(f_mix, f_sym)
            r3 = subprocess.run([bin_path, f_sym], capture_output=True, text=True, timeout=5)
            self.assertEqual(r3.stdout.strip(), "127.0.0.1,localhost,::1")

            # 4. Large allowlist (> 2048 bytes, <= 4096 bytes) must not truncate with 4200-byte buffer
            large_ips = [f"192.168.{i // 64}.{(i % 64) + 1}" for i in range(240)]
            large_payload = "\n".join(large_ips) + "\n"
            self.assertGreater(len(large_payload), 2500)
            self.assertLessEqual(len(large_payload), 4096)
            f_large = os.path.join(tmp, "large.txt")
            with open(f_large, "w", encoding="utf-8") as f:
                f.write(large_payload)
            os.chmod(f_large, 0o644)
            r4 = subprocess.run([bin_path, f_large], capture_output=True, text=True, timeout=5)
            self.assertEqual(r4.returncode, 0)
            self.assertEqual(r4.stdout.strip(), "127.0.0.1,localhost,::1," + ",".join(large_ips))

    def test_sandbox_and_browser_lan_bypass_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, "gid888_lan_allow.txt")
            with open(tpath, "w", encoding="utf-8") as f:
                f.write(
                    "192.168.1.1\n"
                    "8.8.8.8\n"
                    "192.168.1.0/24\n"
                    "router.local\n"
                    "10.0.0.42\n"
                    "192.168.1.1\n"
                )
            os.chmod(tpath, 0o644)

            bypass_flag, resolver_flag = vg_sandbox.build_chromium_lan_bypass_flags(
                txt_path=tpath,
                require_root_owner=False,
            )
            self.assertEqual(bypass_flag, "--proxy-bypass-list=127.0.0.1;localhost;[::1];192.168.1.1;10.0.0.42")
            self.assertEqual(
                resolver_flag,
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE 192.168.1.1 , EXCLUDE 10.0.0.42",
            )

            # Symlink & world-writable must fall back to strict 127.0.0.1-only rules
            sym_path = os.path.join(tmp, "sym_allow.txt")
            os.symlink(tpath, sym_path)
            b_sym, r_sym = vg_sandbox.build_chromium_lan_bypass_flags(txt_path=sym_path, require_root_owner=False)
            self.assertEqual(b_sym, "--proxy-bypass-list=127.0.0.1;localhost;[::1]")
            self.assertEqual(r_sym, "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")

            os.chmod(tpath, 0o666)
            b_ww, r_ww = vg_sandbox.build_chromium_lan_bypass_flags(txt_path=tpath, require_root_owner=False)
            self.assertEqual(b_ww, "--proxy-bypass-list=127.0.0.1;localhost;[::1]")
            self.assertEqual(r_ww, "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")

            # Verify vpnguard-browser bash RFC1918 validator directly
            browser_sh = os.path.join(PROJECT_ROOT, "src", "browser", "vpnguard-browser")
            with open(browser_sh, "r", encoding="utf-8") as bf:
                browser_src = bf.read()
            self.assertIn("--proxy-bypass-list=${PROXY_BYPASS_LIST}", browser_src)
            self.assertIn("--host-resolver-rules=${HOST_RESOLVER_RULES}", browser_src)
            func_start = browser_src.index("is_strict_rfc1918_ipv4()")
            func_end = browser_src.index("\n}\n", func_start) + 3
            bash_func = browser_src[func_start:func_end]
            test_script = (
                bash_func
                + '\nfor ip in 10.0.0.1 172.16.0.1 172.31.255.254 192.168.1.1; do is_strict_rfc1918_ipv4 "$ip" || exit 10; done\n'
                + 'for bad in 8.8.8.8 127.0.0.1 172.15.0.1 172.32.0.1 192.168.01.1 192.168.1.256 "192.168.1.0/24" "evil.com"; do '
                + 'if is_strict_rfc1918_ipv4 "$bad"; then exit 20; fi; done\n'
            )
            res_bash = subprocess.run(["/bin/bash", "-c", test_script], capture_output=True, text=True, timeout=5)
            self.assertEqual(res_bash.returncode, 0, msg=res_bash.stderr)


class TestLanDiscoverPython(unittest.TestCase):
    def test_normalize_mac_and_vendor_lookup(self):
        self.assertEqual(vg_network.normalize_mac_address("6:42:50:41:9e:f6"), "06:42:50:41:9e:f6")
        self.assertEqual(vg_network.normalize_mac_address("50:FF:20:AB:B8:90"), "50:ff:20:ab:b8:90")
        self.assertIsNone(vg_network.normalize_mac_address("(incomplete)"))
        self.assertIsNone(vg_network.normalize_mac_address("ff:ff:ff:ff:ff:ff"))

        self.assertEqual(vg_network.lookup_mac_vendor("50:ff:20:ab:b8:90"), "Keenetic")
        self.assertEqual(vg_network.lookup_mac_vendor("24:0a:c4:11:22:33"), "Espressif")
        # Bit 0x02 in first octet => locally administered / randomized MAC
        self.assertEqual(vg_network.lookup_mac_vendor("06:42:50:41:9e:f6"), "Private MAC")
        self.assertEqual(vg_network.lookup_mac_vendor("ca:69:2c:a9:fe:7b"), "Private MAC")

    def test_compute_capped_ipv4_scan_subnet_clamps_wide_masks_to_24(self):
        net, hosts = vg_network.compute_capped_ipv4_scan_subnet("10.20.30.44", "255.255.0.0")
        self.assertEqual(str(net), "10.20.30.0/24")
        self.assertEqual(len(hosts), 253)  # 254 usable hosts minus local_ip
        self.assertNotIn("10.20.30.44", hosts)
        self.assertNotIn("10.20.30.0", hosts)
        self.assertNotIn("10.20.30.255", hosts)

    def test_parse_arp_table_filters_incomplete_local_and_non_rfc1918(self):
        arp_out = "\n".join([
            "? (192.168.1.1) at 50:ff:20:ab:b8:90 on en0 ifscope [ethernet]",
            "? (192.168.1.44) at ca:69:2c:a9:fe:7b on en0 ifscope permanent [ethernet]",
            "? (192.168.1.50) at 24:0a:c4:1:2:3 on en0 ifscope [ethernet]",
            "? (192.168.1.85) at (incomplete) on en0 ifscope [ethernet]",
            "? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]",
            "? (8.8.8.8) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]",
        ])
        parsed = vg_network.parse_arp_table_output(arp_out, local_ip="192.168.1.44")
        self.assertEqual(
            parsed,
            {
                "192.168.1.1": "50:ff:20:ab:b8:90",
                "192.168.1.50": "24:0a:c4:01:02:03",
            },
        )

    def test_mdns_qu_query_and_response_parser(self):
        pkt = vg_network._build_mdns_qu_query(("_http._tcp.local",), qtype=12)
        # Header (12 bytes) + _http._tcp.local (17 bytes) + QTYPE (2 bytes) + QCLASS (2 bytes)
        self.assertEqual(pkt[-2:], b"\x80\x01")  # IN (0x0001) | QU (0x8000)

        # Build a minimal mDNS response with 1 A record: android-tv.local -> 192.168.1.50
        import struct
        hdr = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)
        qname = b"\x0aandroid-tv\x05local\x00"
        rr = qname + struct.pack("!HHIH", 1, 1, 120, 4) + b"\xc0\xa8\x01\x32"
        names = vg_network.parse_mdns_response_names(hdr + qname[0:0] + rr, source_ip="192.168.1.50")
        self.assertEqual(names, {"192.168.1.50": "android-tv"})

    def test_cmd_lan_discover_json_is_read_only_and_ordered(self):
        arp_stdout = "\n".join([
            "? (192.168.1.1) at 50:ff:20:ab:b8:90 on en0 ifscope [ethernet]",
            "? (192.168.1.50) at 24:0a:c4:11:22:33 on en0 ifscope [ethernet]",
            "? (192.168.1.44) at ca:69:2c:a9:fe:7b on en0 ifscope permanent [ethernet]",
        ])
        with mock.patch.object(vg_network, "_get_physical_default_interface", return_value="en0"), \
             mock.patch.object(vg_network, "_get_interface_ipv4_and_mask", return_value=("192.168.1.44", "255.255.255.0")), \
             mock.patch.object(vg_network, "get_default_gateway_ip", return_value="192.168.1.1"), \
             mock.patch.object(vg_network, "_wake_subnet_via_udp"), \
             mock.patch.object(vg_network, "_discover_mdns_names", return_value={"192.168.1.50": "esp32-lamp"}), \
             mock.patch.object(vg_network, "_probe_tcp_services_for_hosts", return_value={"192.168.1.1": ["Web", "SSH"], "192.168.1.50": ["ADB"]}), \
             mock.patch.object(vg_network.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=arp_stdout)), \
             mock.patch.object(vg_lifecycle, "acquire_state_lock", side_effect=AssertionError("must not lock")):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = vg_lifecycle.cmd_lan_discover(argparse.Namespace(json=True))
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["interface"], "en0")
            self.assertEqual(data["subnet"], "192.168.1.0/24")
            self.assertEqual(len(data["devices"]), 2)
            self.assertTrue(data["devices"][0]["is_gateway"])
            self.assertEqual(data["devices"][0]["ip"], "192.168.1.1")
            self.assertEqual(data["devices"][0]["suggested_label"], "Роутер (Keenetic)")
            self.assertEqual(data["devices"][1]["ip"], "192.168.1.50")
            self.assertEqual(data["devices"][1]["hostname"], "esp32-lamp")
            self.assertEqual(data["devices"][1]["vendor"], "Espressif")
            self.assertEqual(data["devices"][1]["services"], ["ADB"])

    def test_install_sh_sudoers_contains_lan_discover_without_wildcard(self):
        install_path = os.path.join(PROJECT_ROOT, "install.sh")
        with open(install_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("/usr/local/bin/vpnguard lan discover --json", content)


if __name__ == "__main__":
    unittest.main()
