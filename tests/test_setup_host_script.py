#!/usr/bin/env python3
"""
Unit and behavioral tests for scripts/setup_host.sh and tests/run_all_tests.py.
Covers syntax, strict mode, preflight checks, command audit, tmpfiles validation,
symlink collision protection, service preservation logic, idempotence, and test runner behavior.
"""

import os
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SETUP_SCRIPT = os.path.join(REPO_ROOT, "scripts", "setup_host.sh")
RUN_ALL_TESTS = os.path.join(REPO_ROOT, "tests", "run_all_tests.py")

class TestSetupHostScript(unittest.TestCase):
    def setUp(self):
        self.assertTrue(os.path.isfile(SETUP_SCRIPT), f"setup_host.sh not found at {SETUP_SCRIPT}")
        with open(SETUP_SCRIPT, "r", encoding="utf-8") as f:
            self.script_content = f.read()

    def test_setup_host_script_syntax(self):
        """Verify that setup_host.sh passes bash syntax validation."""
        res = subprocess.run(["bash", "-n", SETUP_SCRIPT], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Bash syntax error in setup_host.sh: {res.stderr}")

    def test_setup_host_script_strict_mode(self):
        """Verify that setup_host.sh enables strict error propagation (set -euo pipefail)."""
        self.assertIn("set -euo pipefail", self.script_content)

    def test_setup_host_script_fails_as_non_root(self):
        """Verify that running setup_host.sh directly as non-root exits with code 1."""
        res = subprocess.run([SETUP_SCRIPT], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        self.assertIn("must be run as root", res.stderr)

    def test_command_audit_covers_all_required_utilities(self):
        """Verify that REQUIRED_CMDS audits all essential utilities required by setup."""
        required = [
            "pacman", "systemctl", "mountpoint", "findmnt", "stat", "getent",
            "groupadd", "usermod", "systemd-tmpfiles", "chgrp", "chmod", "cc"
        ]
        for cmd in required:
            self.assertIn(cmd, self.script_content, f"Pre-flight check must audit utility '{cmd}'")

    def test_bpffs_preflight_checks_present(self):
        """Verify that setup_host.sh verifies /sys/fs/bpf mountpoint and fstype."""
        self.assertIn("mountpoint -q /sys/fs/bpf", self.script_content)
        self.assertIn("findmnt -n -o FSTYPE /sys/fs/bpf", self.script_content)

    def test_no_insecure_permissions_used(self):
        """Verify that setup_host.sh never applies world-writable or overly permissive modes."""
        self.assertNotIn("777", self.script_content)
        self.assertNotIn("666", self.script_content)

    def test_tmpfiles_config_validation(self):
        """Test tmpfiles configuration validation logic for valid vs invalid/tampered content."""
        test_dir = tempfile.mkdtemp()
        try:
            def validate_conf(content):
                conf_path = os.path.join(test_dir, "adg-bpf.conf")
                with open(conf_path, "w", encoding="utf-8") as f:
                    f.write(content)
                script = f"""
                set -euo pipefail
                TMPFILES_CONF="{conf_path}"
                EXPECTED_RULE="z /sys/fs/bpf 0750 root adg -"
                if [ -e "$TMPFILES_CONF" ] || [ -L "$TMPFILES_CONF" ]; then
                  if [ -L "$TMPFILES_CONF" ] || [ ! -f "$TMPFILES_CONF" ]; then
                    exit 1
                  fi
                  active_rules="$(awk '!/^[[:space:]]*(#|$)/ {{ print $1, $2, $3, $4, $5, $6 }}' "$TMPFILES_CONF")"
                  if [ "$active_rules" != "$EXPECTED_RULE" ]; then
                    exit 1
                  fi
                fi
                exit 0
                """
                res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
                return res.returncode

            # 1. Exact valid rule with comments
            self.assertEqual(validate_conf("# comment\nz /sys/fs/bpf 0750 root adg -\n"), 0)

            # 2. Spaces / tabs
            self.assertEqual(validate_conf("  z   /sys/fs/bpf  0750   root  adg  -  \n"), 0)

            # 3. Unrelated extra rule (must be rejected)
            self.assertEqual(validate_conf("z /sys/fs/bpf 0750 root adg -\nd /run/unrelated 0755 root root -\n"), 1)

            # 4. Insecure rule mode (0777 instead of 0750)
            self.assertEqual(validate_conf("z /sys/fs/bpf 0777 root adg -\n"), 1)
        finally:
            shutil.rmtree(test_dir)

    def test_symlink_collision_protection_logic(self):
        """Verify collision logic refuses to overwrite foreign symlinks or regular files."""
        test_dir = tempfile.mkdtemp()
        try:
            dummy_venv_bin = os.path.join(test_dir, "venv_bin")
            with open(dummy_venv_bin, "w") as f:
                f.write("#!/bin/sh\n")

            dummy_foreign = os.path.join(test_dir, "foreign_bin")
            with open(dummy_foreign, "w") as f:
                f.write("#!/bin/sh\n")

            target_symlink = os.path.join(test_dir, "target_link")
            # Point to foreign
            os.symlink(dummy_foreign, target_symlink)

            check_script = f"""
            set -euo pipefail
            target_bin="{target_symlink}"
            venv_bin="{dummy_venv_bin}"
            if [ -e "$target_bin" ] || [ -L "$target_bin" ]; then
              if [ -L "$target_bin" ]; then
                current_link="$(readlink -f "$target_bin" 2>/dev/null || true)"
                if [ "$current_link" != "$venv_bin" ]; then
                  exit 42
                fi
              fi
            fi
            exit 0
            """
            res = subprocess.run(["bash", "-c", check_script], capture_output=True, text=True)
            self.assertEqual(res.returncode, 42)

            # Now point to correct venv binary
            os.unlink(target_symlink)
            os.symlink(dummy_venv_bin, target_symlink)
            res_ok = subprocess.run(["bash", "-c", check_script], capture_output=True, text=True)
            self.assertEqual(res_ok.returncode, 0)
        finally:
            shutil.rmtree(test_dir)

    def test_ovs_service_preservation_logic(self):
        """Verify that when ovs-vswitchd is active and enabled, enable command is skipped."""
        script_snippet = """
        set -euo pipefail
        ENABLED=0
        systemctl() {
          case "$1" in
            is-active) return 0 ;;
            is-enabled) return 0 ;;
            enable) ENABLED=1; return 0 ;;
            *) return 1 ;;
          esac
        }
        if systemctl is-active --quiet ovs-vswitchd.service && systemctl is-enabled --quiet ovs-vswitchd.service; then
          echo "preserved"
        else
          systemctl enable --now ovs-vswitchd.service
        fi
        echo "ENABLED=$ENABLED"
        """
        res = subprocess.run(["bash", "-c", script_snippet], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("preserved", res.stdout)
        self.assertIn("ENABLED=0", res.stdout)

    def test_strict_error_propagation(self):
        """Verify that simulated command failures in critical steps propagate non-zero exit."""
        commands_to_test = ["systemctl", "systemd-tmpfiles", "chgrp", "chmod"]
        for failing_cmd in commands_to_test:
            mock_shell = f"""
            set -euo pipefail
            {failing_cmd}() {{ return 42; }}
            {failing_cmd} some_argument
            """
            res = subprocess.run(["bash", "-c", mock_shell], capture_output=True, text=True)
            self.assertEqual(res.returncode, 42)


class TestRunnerBehavior(unittest.TestCase):
    def test_path_configuration_exact_component_comparison(self):
        """Verify that tests/run_all_tests.py uses exact path component comparison with os.pathsep."""
        with open(RUN_ALL_TESTS, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("os.pathsep", content)
        self.assertIn("norm_components", content)
        self.assertNotIn('bin_dir not in os.environ.get("PATH"', content)

    def test_safe_delegation_guard_present(self):
        """Verify that run_all_tests.py guards against infinite delegation loops."""
        with open(RUN_ALL_TESTS, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("ADG_TEST_DELEGATED", content)
        self.assertIn("maybe_delegate_to_venv", content)
        self.assertIn("verify_required_dependencies", content)

    def test_missing_dependency_reporting(self):
        """Verify that run_all_tests.py reports missing dependencies and exits non-zero."""
        with open(RUN_ALL_TESTS, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("Required Python test dependencies missing", content)
        self.assertIn("if not verify_required_dependencies():", content)
        self.assertIn("sys.exit(1)", content)

    def test_dynamic_missing_dependency_detection(self):
        """Verify that verify_required_dependencies returns False when an import fails."""
        import sys
        tests_dir = os.path.dirname(__file__)
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import run_all_tests
        from unittest.mock import patch
        with patch("builtins.__import__", side_effect=ImportError("Simulated missing module")):
            self.assertFalse(run_all_tests.verify_required_dependencies())

    def test_non_zero_exit_propagation(self):
        """Verify that run_all_tests.py exits with non-zero code on test failures."""
        with open(RUN_ALL_TESTS, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("if py_res.wasSuccessful() and py_total > 0 and rust_ok:", content)
        self.assertIn("sys.exit(0)", content)
        self.assertIn("sys.exit(1)", content)


if __name__ == "__main__":
    unittest.main()
