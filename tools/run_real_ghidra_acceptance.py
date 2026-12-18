#!/usr/bin/env python3
"""Run the opt-in real Ghidra acceptance test with an explicit CTest skip state.

Exits 0 when real Ghidra is available and all acceptance assertions pass, exits 77
(the CMake SKIP_RETURN_CODE) when no real Ghidra installation/toolchain is supplied,
and exits non-zero for any real test failure. A skipped gate is never reported as
verified acceptance.
"""

import os
import shutil
import subprocess
import sys


def real_ghidra_configured():
    root = os.environ.get("FS_REAL_GHIDRA_DIR", "").strip()
    if not root or not os.path.isdir(root):
        return False
    headless = os.path.join(root, "support", "analyzeHeadless")
    if not os.path.isfile(headless) or not os.access(headless, os.X_OK):
        return False
    java_home = os.environ.get("JAVA_HOME", "").strip()
    java = os.path.join(java_home, "bin", "java") if java_home else shutil.which("java")
    return bool(java and os.path.isfile(java) and os.access(java, os.X_OK))


def main():
    if len(sys.argv) < 2:
        print("usage: run_real_ghidra_acceptance.py <firmware_tests-binary>", file=sys.stderr)
        return 2
    if not real_ghidra_configured():
        print(
            "SKIPPED: real Ghidra acceptance was not run. Provide FS_REAL_GHIDRA_DIR "
            "and a compatible JAVA_HOME/PATH to execute it; this skip is not validation."
        )
        return 77
    env = os.environ.copy()
    env["FS_REAL_GHIDRA_DIR"] = os.path.abspath(env["FS_REAL_GHIDRA_DIR"])
    proc = subprocess.run([sys.argv[1], "[real]"], env=env)
    if proc.returncode != 0:
        return proc.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
