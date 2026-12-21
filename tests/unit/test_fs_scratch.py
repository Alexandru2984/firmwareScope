#!/usr/bin/env python3
"""Regression tests for deterministic owned scratch lifecycle.

Covers success, failure, timeout, cancellation/SIGTERM, concurrent active isolation, safe stale
recovery (without relying on PID existence), explicit retention, cleanup failure reporting, and
allowlisted legacy prefix cleanup.
"""
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import fs_scratch  # noqa: E402


class ScratchLifecycleTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="fs-scratch-test-")
        self.base = pathlib.Path(self._tmp.name) / "scratch"
        self.base.mkdir()
        self._old_keep = os.environ.get("FIRMWARESCOPE_KEEP_TEMP")
        self._old_base = os.environ.get("FIRMWARESCOPE_SCRATCH_DIR")
        os.environ.pop("FIRMWARESCOPE_KEEP_TEMP", None)
        os.environ.pop("FIRMWARESCOPE_SCRATCH_DIR", None)

    def tearDown(self):
        if self._old_keep is None:
            os.environ.pop("FIRMWARESCOPE_KEEP_TEMP", None)
        else:
            os.environ["FIRMWARESCOPE_KEEP_TEMP"] = self._old_keep
        if self._old_base is None:
            os.environ.pop("FIRMWARESCOPE_SCRATCH_DIR", None)
        else:
            os.environ["FIRMWARESCOPE_SCRATCH_DIR"] = self._old_base
        self._tmp.cleanup()

    def test_default_base_is_project_local_disk_backed(self):
        base = fs_scratch.default_scratch_base(REPO)
        self.assertEqual(base, (REPO / ".artifacts" / "scratch").resolve())
        self.assertFalse(str(base).startswith("/tmp/"))
        with fs_scratch.ScratchManager("default-probe", base=self.base) as mgr:
            self.assertEqual(mgr.base, self.base.resolve())
            marker = json.loads(mgr.marker_path.read_text(encoding="utf-8"))
            self.assertEqual(marker["schema"], fs_scratch.MARKER_SCHEMA)
            self.assertTrue(marker["ownerToken"])
            self.assertEqual(marker["ownerStartTicks"], fs_scratch.proc_start_ticks(os.getpid()))
            self.assertEqual(marker["bootId"], fs_scratch.current_boot_id())
            self.assertEqual(mgr.workspace("project").parent, mgr.run_root)
            root = mgr.run_root
        self.assertFalse(root.exists())

    def test_cleanup_after_success_removes_only_owned_tree(self):
        unrelated = self.base / "unrelated-workspace"
        unrelated.mkdir()
        (unrelated / "precious.txt").write_text("keep me", encoding="utf-8")
        sibling = self.base / "fslab-accept-foreign"
        sibling.mkdir()
        with fs_scratch.ScratchManager("success-run", base=self.base) as mgr:
            ws = mgr.workspace("project")
            (ws / "payload.bin").write_bytes(b"x" * 1024)
            root = mgr.run_root
            self.assertTrue(root.is_dir())
        self.assertFalse(root.exists())
        self.assertTrue(unrelated.is_dir())
        self.assertTrue((unrelated / "precious.txt").is_file())
        self.assertTrue(sibling.is_dir())

    def test_cleanup_after_failure_and_timeout(self):
        with self.assertRaises(RuntimeError):
            with fs_scratch.ScratchManager("failure-run", base=self.base) as mgr:
                root = mgr.run_root
                (mgr.workspace("project") / "partial").write_text("x", encoding="utf-8")
                raise RuntimeError("simulated failure")
        self.assertFalse(root.exists())
        with self.assertRaises(subprocess.TimeoutExpired):
            with fs_scratch.ScratchManager("timeout-run", base=self.base) as mgr:
                root = mgr.run_root
                mgr.workspace("project")
                subprocess.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.05)
        self.assertFalse(root.exists())
        self.assertEqual(list(self.base.glob("timeout-run-*")), [])

    def test_signal_cancellation_removes_workspace(self):
        script = (
            "import sys, time\n"
            f"sys.path.insert(0, {str(REPO / 'tools')!r})\n"
            "from fs_scratch import ScratchManager\n"
            f"m = ScratchManager('signal-run', base={str(self.base)!r})\n"
            "print(m.run_root, flush=True)\n"
            "time.sleep(30)\n"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO / "tools")
        proc = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        try:
            line = proc.stdout.readline().strip()
            self.assertTrue(line)
            root = pathlib.Path(line)
            self.assertTrue(root.is_dir())
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=10)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(root.exists())
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_concurrent_active_workspaces_never_deleted(self):
        worker = (
            "import sys, time\n"
            f"sys.path.insert(0, {str(REPO / 'tools')!r})\n"
            "from fs_scratch import ScratchManager\n"
            f"m = ScratchManager('concurrent-run', base={str(self.base)!r})\n"
            "print(m.run_root, flush=True)\n"
            "time.sleep(30)\n"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO / "tools")
        procs = [subprocess.Popen([sys.executable, "-c", worker], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env) for _ in range(2)]
        roots = []
        try:
            for p in procs:
                line = p.stdout.readline().strip()
                self.assertTrue(line)
                roots.append(pathlib.Path(line))
            for root in roots:
                self.assertTrue(root.is_dir())
            # A concurrent recovery scan must skip both live workspaces and never delete them.
            report = fs_scratch.recover_stale_owned(self.base, "concurrent-run")
            self.assertEqual(len(report["removed"]), 0)
            self.assertEqual(len(report["activeSkipped"]), 2)
            for root in roots:
                self.assertTrue(root.is_dir())
            # Starting a third manager also recovers stale only; active two remain.
            with fs_scratch.ScratchManager("concurrent-run", base=self.base, install_signal_handlers=False) as third:
                self.assertTrue(all(r.is_dir() for r in roots))
                third_root = third.run_root
            self.assertFalse(third_root.exists())
            self.assertTrue(all(r.is_dir() for r in roots))
        finally:
            for p in procs:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=5)
                if p.stdout:
                    p.stdout.close()
                if p.stderr:
                    p.stderr.close()
        for root in roots:
            self.assertFalse(root.exists())

    def test_explicit_retention_and_safe_stale_recovery(self):
        # Explicit debug retention persists and is not removed by stale recovery.
        with fs_scratch.ScratchManager("retained-run", keep=True, base=self.base) as mgr:
            root = mgr.run_root
            self.assertTrue(root.is_dir())
        self.assertTrue(root.is_dir())
        report = fs_scratch.recover_stale_owned(self.base, "retained-run")
        self.assertEqual(report["removed"], [])
        self.assertIn(str(root), report["retainedSkipped"])
        self.assertTrue(root.is_dir())
        shutil.rmtree(root)

        # Unmarked/unrelated and tampered marker dirs are never deleted.
        unrelated = self.base / "unrelated-dir"
        unrelated.mkdir()
        tampered = self.base / "stale-run-999-aaaaaaaa"
        tampered.mkdir()
        (tampered / fs_scratch.MARKER_NAME).write_text(json.dumps({"schema": "wrong"}), encoding="utf-8")
        # Owned marker with a dead pid + old boot id (simulated crash/SIGKILL) is safely recovered.
        stale = self.base / "stale-run-999-bbbbbbbb"
        stale.mkdir()
        stale_marker = {"schema": fs_scratch.MARKER_SCHEMA, "campaign": "stale-run", "ownerPid": 999999,
                        "ownerToken": "dead-token", "ownerStartTicks": "12345", "bootId": "old-boot-id",
                        "retain": False, "path": str(stale.resolve())}
        (stale / fs_scratch.MARKER_NAME).write_text(json.dumps(stale_marker), encoding="utf-8")
        # Same-boot dead process marker is also stale (active check uses pid+ticks, not bare pid).
        stale2 = self.base / "stale-run-999-cccccccc"
        stale2.mkdir()
        marker2 = dict(stale_marker, bootId=fs_scratch.current_boot_id(), ownerStartTicks="12345", path=str(stale2.resolve()))
        (stale2 / fs_scratch.MARKER_NAME).write_text(json.dumps(marker2), encoding="utf-8")
        # Live process marker with wrong start ticks simulates PID reuse: must be stale, not active.
        reused = self.base / "stale-run-999-dddddddd"
        reused.mkdir()
        marker3 = dict(marker2, ownerPid=os.getpid(), ownerStartTicks="1", path=str(reused.resolve()))
        (reused / fs_scratch.MARKER_NAME).write_text(json.dumps(marker3), encoding="utf-8")
        rec = fs_scratch.recover_stale_owned(self.base)
        removed = {pathlib.Path(x).name for x in rec["removed"]}
        self.assertIn(stale.name, removed)
        self.assertIn(stale2.name, removed)
        self.assertIn(reused.name, removed)
        self.assertTrue(unrelated.is_dir())
        self.assertTrue(tampered.is_dir())
        self.assertFalse(stale.exists())
        self.assertFalse(stale2.exists())
        self.assertFalse(reused.exists())

    def test_cleanup_failure_is_reported_not_silently_ignored(self):
        mgr = fs_scratch.ScratchManager("fail-cleanup", base=self.base, install_signal_handlers=False)
        root = mgr.run_root
        with mock.patch.object(fs_scratch.shutil, "rmtree", side_effect=OSError("simulated busy mount")):
            with self.assertRaises(fs_scratch.ScratchWorkspaceError) as ctx:
                mgr.cleanup()
            self.assertIn("simulated busy mount", str(ctx.exception))
            self.assertIn(str(root), str(ctx.exception))
        # Failed cleanup leaves directory intact and manager still reports failure on retry until fixed.
        self.assertTrue(root.exists())
        self.assertTrue(mgr.cleanup())
        self.assertFalse(root.exists())

    def test_tampered_ownership_refuses_cleanup(self):
        mgr = fs_scratch.ScratchManager("tamper-run", base=self.base, install_signal_handlers=False)
        root = mgr.run_root
        mgr.marker_path.write_text(json.dumps({"schema": "wrong"}), encoding="utf-8")
        with self.assertRaises(fs_scratch.ScratchWorkspaceError):
            mgr.cleanup()
        self.assertTrue(root.is_dir())
        shutil.rmtree(root)
        mgr._cleaned = True

    def test_legacy_cleanup_matches_allowlisted_prefixes_only(self):
        owned = self.base / "fslab-accept-old"
        owned.mkdir()
        unrelated = self.base / "keep-me"
        unrelated.mkdir()
        dry = fs_scratch.cleanup_legacy_owned(self.base, ("fslab-accept-", "fsdev-accept-"), apply=False)
        self.assertIn(str(owned), dry)
        self.assertTrue(owned.is_dir())
        removed = fs_scratch.cleanup_legacy_owned(self.base, ("fslab-accept-", "fsdev-accept-"), apply=True)
        self.assertIn(str(owned), removed)
        self.assertFalse(owned.exists())
        self.assertTrue(unrelated.is_dir())

    def test_acceptance_script_failure_cleans_owned_scratch(self):
        if not (shutil.which("x86_64-w64-mingw32-gcc") and shutil.which("x86_64-w64-mingw32-ld")):
            self.skipTest("optional mingw toolchain absent; acceptance script would skip before scratch creation")
        fake = pathlib.Path(self._tmp.name) / "fake-firmwareScope"
        fake.write_text("#!/bin/sh\necho '{\"ok\":false,\"error\":\"simulated failure\"}' >&2\nexit 1\n", encoding="utf-8")
        fake.chmod(0o755)
        scratch_base = pathlib.Path(self._tmp.name) / "acceptance-scratch"
        env = os.environ.copy()
        env["FIRMWARESCOPE_SCRATCH_DIR"] = str(scratch_base)
        env.pop("FIRMWARESCOPE_KEEP_TEMP", None)
        proc = subprocess.run([sys.executable, str(REPO / "tools" / "run_development_acceptance.py"), str(fake)],
                              env=env, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(proc.returncode, 0)
        if scratch_base.exists():
            self.assertEqual([p.name for p in scratch_base.iterdir() if p.is_dir()], [])

    def test_acceptance_script_retention_option_keeps_owned_workspace(self):
        if not (shutil.which("x86_64-w64-mingw32-gcc") and shutil.which("x86_64-w64-mingw32-ld")):
            self.skipTest("optional mingw toolchain absent")
        fake = pathlib.Path(self._tmp.name) / "fake-firmwareScope2"
        fake.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fake.chmod(0o755)
        scratch_base = pathlib.Path(self._tmp.name) / "acceptance-retain"
        env = os.environ.copy()
        env["FIRMWARESCOPE_SCRATCH_DIR"] = str(scratch_base)
        env.pop("FIRMWARESCOPE_KEEP_TEMP", None)
        proc = subprocess.run([sys.executable, str(REPO / "tools" / "run_development_acceptance.py"), str(fake), "--keep-temp"],
                              env=env, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(proc.returncode, 0)
        retained = list(scratch_base.glob("fsdev-acceptance-*"))
        self.assertEqual(len(retained), 1)
        self.assertTrue((retained[0] / ".firmwarescope-scratch-owner.json").is_file())

    def test_recover_cli_reports_errors_and_never_removes_unowned(self):
        unowned = self.base / "unrelated"
        unowned.mkdir()
        stale = self.base / "cli-run-999-eeeeeeee"
        stale.mkdir()
        marker = {"schema": fs_scratch.MARKER_SCHEMA, "campaign": "cli-run", "ownerPid": 999999,
                  "ownerToken": "tok", "ownerStartTicks": "22", "bootId": "dead-boot", "retain": False,
                  "path": str(stale.resolve())}
        (stale / fs_scratch.MARKER_NAME).write_text(json.dumps(marker), encoding="utf-8")
        proc = subprocess.run([sys.executable, str(REPO / "tools" / "fs_scratch.py"), "recover",
                               "--base", str(self.base), "--json"], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertIn(str(stale), report["removed"])
        self.assertFalse(stale.exists())
        self.assertTrue(unowned.is_dir())


if __name__ == "__main__":
    unittest.main()
