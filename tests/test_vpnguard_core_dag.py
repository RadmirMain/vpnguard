#!/usr/bin/env python3
"""DAG & cycle-free import invariant tests for src/vpnguard_core/."""
import os
import subprocess
import sys
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
SRC_DIR = os.path.join(PROJECT_ROOT, "src")


class TestVpnGuardCoreDAG(unittest.TestCase):
    MODULES = [
        "vpnguard_core",
        "vpnguard_core.constants",
        "vpnguard_core.system",
        "vpnguard_core.gid890_worker",
        "vpnguard_core.routing",
        "vpnguard_core.network",
        "vpnguard_core.servers",
        "vpnguard_core.sandbox",
        "vpnguard_core.lifecycle",
        "vpnguard_core.diagnostics",
        "vpnguard",
    ]

    def test_each_module_imports_cleanly_in_isolated_subprocess(self):
        for mod in self.MODULES:
            with self.subTest(module=mod):
                res = subprocess.run(
                    [sys.executable, "-sB", "-c", f"import sys; sys.path.insert(0, {SRC_DIR!r}); import {mod}"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(res.returncode, 0, msg=f"Failed importing {mod}: {res.stderr}")


if __name__ == "__main__":
    unittest.main()
