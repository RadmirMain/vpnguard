#!/usr/bin/env python3
"""Contract: every sudo'd vpnguard command issued by VPNGuardService.swift has an exact sudoers rule."""
import os
import re
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
SERVICE = os.path.join(PROJECT_ROOT, "app", "VPNGuardApp", "Sources", "VPNGuardApp", "Services", "VPNGuardService.swift")
INSTALL = os.path.join(PROJECT_ROOT, "install.sh")
CLI = "/usr/local/bin/vpnguard"


def _sudoers_commands():
    text = open(INSTALL, encoding="utf-8").read()
    block = text.split("cat << 'EOF' > \"${SUDOERS_FILE}\"", 1)[1].split("\nEOF\n", 1)[0]
    block = block.replace("\\\n", " ")
    cmds = set()
    for line in block.splitlines():
        if CLI not in line or "NOPASSWD:" not in line:
            continue
        for part in line.split("NOPASSWD:", 1)[1].split(","):
            part = part.strip()
            if part.startswith(CLI):
                cmds.add(part)
    return cmds, block


def _swift_commands():
    src = open(SERVICE, encoding="utf-8").read()
    lit = re.compile(r'\[((?:"[^"\]]*")(?:\s*,\s*"[^"\]]*")*)\]')
    cmds = set()
    for line in src.splitlines():
        if "execute(arguments:" not in line and not re.search(r"let args\s*=", line):
            continue
        for m in lit.finditer(line):
            args = re.findall(r'"([^"]*)"', m.group(1))
            cmds.add(" ".join([CLI] + args))
    if '["pause", allowed]' in src:
        m = re.search(r'"(\d+)"\s*:\s*"(\d+)"', src)
        assert m, "pause allowed values not found"
        for v in m.groups():
            cmds.add(f"{CLI} pause {v}")
    return cmds


class TestSudoersContract(unittest.TestCase):
    def test_all_swift_sudo_commands_have_exact_sudoers_rule(self):
        sudoers, _ = _sudoers_commands()
        swift = _swift_commands()
        self.assertGreater(len(swift), 15, "failed to extract Swift commands")
        missing = sorted(swift - sudoers)
        self.assertEqual(missing, [], f"Swift commands missing from sudoers: {missing}")

    def test_on_force_rule_present(self):
        sudoers, _ = _sudoers_commands()
        self.assertIn(f"{CLI} on --force", sudoers)

    def test_sudoers_has_zero_wildcards(self):
        _, block = _sudoers_commands()
        self.assertNotIn("*", block.replace("# VPNGuard administrative maintenance rules (strict exact-match, zero wildcards)", ""))


if __name__ == "__main__":
    unittest.main()
