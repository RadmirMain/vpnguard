#!/usr/bin/env python3
"""DAG & cycle-free import invariant tests for src/vpnguard_core/."""
import ast
import os
import subprocess
import sys
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
SRC_DIR = os.path.join(PROJECT_ROOT, "src")


class TestVpnGuardCoreDAG(unittest.TestCase):
    DAG_ORDER = [
        "constants",
        "system",
        "gid890_worker",
        "routing",
        "network",
        "servers",
        "sandbox",
        "lifecycle",
        "diagnostics",
    ]

    MODULES = [
        "vpnguard_core",
        *[f"vpnguard_core.{m}" for m in DAG_ORDER],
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

    def test_no_wildcard_imports_and_strict_dag_order(self):
        rank = {name: idx for idx, name in enumerate(self.DAG_ORDER)}
        for name in self.DAG_ORDER:
            path = os.path.join(SRC_DIR, "vpnguard_core", f"{name}.py")
            with open(path, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=path)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        self.assertNotEqual(
                            alias.name,
                            "*",
                            msg=f"Wildcard import forbidden in vpnguard_core/{name}.py",
                        )
                    if node.level == 1 and node.module:
                        self.assertIn(node.module, rank, msg=f"Unknown sibling module {node.module} in {name}.py")
                        self.assertLess(
                            rank[node.module],
                            rank[name],
                            msg=f"DAG order violated: {name}.py imports from later/same module {node.module}.py",
                        )
                    elif node.level == 1 and node.module is None:
                        for alias in node.names:
                            self.assertIn(alias.name, rank, msg=f"Unknown sibling module {alias.name} in {name}.py")
                            self.assertLess(
                                rank[alias.name],
                                rank[name],
                                msg=f"DAG order violated: {name}.py imports sibling {alias.name}.py",
                            )


if __name__ == "__main__":
    unittest.main()
