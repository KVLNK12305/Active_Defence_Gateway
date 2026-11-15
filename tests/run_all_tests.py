#!/usr/bin/env python3
"""
run_all_tests.py

Reproducible Test Inventory & Execution Suite for ADG Framework.
Executes all Python unit/integration tests and Rust cargo tests,
generating an itemized test inventory report.
"""

import os
import subprocess
import sys
import unittest

def configure_environment_path():
    """Ensure ~/.cargo/bin and ~/.local/bin are in PATH using exact component comparison."""
    current_path_components = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    norm_components = [os.path.normpath(p) for p in current_path_components]

    for candidate in [os.path.expanduser("~/.cargo/bin"), os.path.expanduser("~/.local/bin")]:
        norm_candidate = os.path.normpath(candidate)
        if os.path.isdir(norm_candidate) and norm_candidate not in norm_components:
            current_path_components.insert(0, norm_candidate)
            norm_components.insert(0, norm_candidate)

    os.environ["PATH"] = os.pathsep.join(current_path_components)

def maybe_delegate_to_venv():
    """Safely delegate execution to project virtualenv if running in non-virtualenv python."""
    if os.environ.get("ADG_TEST_DELEGATED") == "1":
        return

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    venv_python = os.path.join(repo_root, ".venv", "bin", "python")

    # Only delegate if virtualenv python exists, is an executable regular file,
    # and is not already the currently executing interpreter.
    if (
        os.path.isfile(venv_python)
        and os.access(venv_python, os.X_OK)
        and os.path.realpath(sys.executable) != os.path.realpath(venv_python)
    ):
        try:
            import os_ken  # pyrefly: ignore [missing-import]
            import eventlet  # pyrefly: ignore [missing-import]
        except ImportError:
            env = os.environ.copy()
            env["ADG_TEST_DELEGATED"] = "1"
            try:
                os.execve(venv_python, [venv_python] + sys.argv, env)
            except OSError as err:
                print(f"[-] Error: Failed to delegate to virtualenv interpreter '{venv_python}': {err}", file=sys.stderr)
                sys.exit(1)

def verify_required_dependencies():
    """Explicitly verify and report any missing Python dependencies before running test suite."""
    required_modules = ["os_ken", "eventlet"]
    missing = []
    for mod in required_modules:
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)

    if missing:
        print(f"[-] Error: Required Python test dependencies missing from interpreter ({sys.executable}):", file=sys.stderr)
        for m in missing:
            print(f"    - {m}", file=sys.stderr)
        print("    Install project dependencies via: pip install -r requirements.txt", file=sys.stderr)
        return False
    return True

# Initialize PATH and handle potential virtualenv delegation
configure_environment_path()
maybe_delegate_to_venv()

def run_python_tests():
    print("======================================================================")
    print("1. DISCOVERING & RUNNING PYTHON TEST SUITE")
    print("======================================================================")
    loader = unittest.TestLoader()
    tests_dir = os.path.dirname(__file__)
    suite = loader.discover(tests_dir, pattern="test_*.py")
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    total_python = result.testsRun
    failures = len(result.failures)
    errors = len(result.errors)
    passed_python = total_python - failures - errors
    
    print(f"\nPython Test Summary: {passed_python}/{total_python} PASSED ({failures} failures, {errors} errors)")
    return passed_python, total_python, result

def run_rust_tests():
    print("\n======================================================================")
    print("2. EXECUTING RUST CORE TEST SUITE")
    print("======================================================================")
    rust_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../adg-xdp/adg-xdp"))
    
    deps_dir = os.path.abspath(os.path.join(rust_dir, "../target/debug/deps"))
    test_binary = None
    if os.path.exists(deps_dir):
        candidates = sorted(
            [f for f in os.listdir(deps_dir) if f.startswith("adg_xdp-") and "." not in f],
            key=lambda f: os.path.getmtime(os.path.join(deps_dir, f)),
            reverse=True
        )
        for f in candidates:
            full_path = os.path.join(deps_dir, f)
            if os.access(full_path, os.X_OK):
                res = subprocess.run([full_path, "--help"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                if "test runner" in res.stdout.lower() or "usage: " in res.stdout.lower() or "tests" in res.stdout.lower():
                    test_binary = full_path
                    break
                
    if not test_binary:
        print("Rust test binary not found. Compiling with cargo...")
        cmd = ["cargo", "test", "--no-run"]
        subprocess.run(cmd, cwd=rust_dir, check=True)
        for f in os.listdir(deps_dir):
            full_path = os.path.join(deps_dir, f)
            if f.startswith("adg_xdp-") and "." not in f and os.access(full_path, os.X_OK):
                test_binary = full_path
                break

    if not test_binary:
        return False, "Rust test binary not found"

    print(f"Executing Rust test binary: {test_binary}")
    res = subprocess.run([str(test_binary), "--nocapture"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    
    combined_output = (res.stdout or "") + "\n" + (res.stderr or "")
    lines = combined_output.splitlines()
    summary_line = [l for l in lines if "test result:" in l]
    
    summary_text = summary_line[0] if summary_line else f"Returncode {res.returncode}"
    print(f"Rust Output Summary: {summary_text}")
    return res.returncode == 0, summary_text

def main():
    if not verify_required_dependencies():
        sys.exit(1)

    py_passed, py_total, py_res = run_python_tests()
    rust_ok, rust_summary = run_rust_tests()
    
    print("\n======================================================================")
    print("REPRODUCIBLE TEST INVENTORY & VERIFICATION REPORT")
    print("======================================================================")
    print(f"Python Test Suite: {py_passed}/{py_total} Passed")
    print(f"Rust Test Suite:   {rust_summary}")
    print("----------------------------------------------------------------------")
    if py_res.wasSuccessful() and py_total > 0 and rust_ok:
        print("SYSTEM VERIFICATION STATUS: 100% PASS SUCCESS")
        sys.exit(0)
    else:
        print("SYSTEM VERIFICATION STATUS: FAILURE DETECTED")
        sys.exit(1)

if __name__ == "__main__":
    main()
