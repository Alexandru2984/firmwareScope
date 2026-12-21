#!/usr/bin/env python3
"""Bounded fault-injection and recovery qualification for FirmwareScope workspace/forensics workflows.

All mutations happen inside a private synthetic temporary workspace. Original vendor inputs,
the host filesystem capacity, the active user workspace and databases are never touched.
Insufficient-storage behavior is simulated with RLIMIT_FSIZE in child processes only.
"""
import argparse
from fs_scratch import ScratchManager, add_keep_temp_argument
import hashlib
import json
import os
import pathlib
import resource
import shutil
import signal
import sqlite3
import subprocess
import sys


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_hashes(root):
    root = pathlib.Path(root)
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out[str(p.relative_to(root))] = sha256_file(p)
    return out


def sqlite_logical_sha(path):
    uri = f"file:{path}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        lines = []
        for line in conn.iterdump():
            if '"bundle_verifications"' in line:
                continue
            lines.append(line)
        return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    finally:
        conn.close()


def parse_json(text):
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        pos = text.find("{")
        if pos >= 0:
            try:
                return json.loads(text[pos:])
            except Exception:
                return None
    return None


def run(binary, args, env, expect_ok=True, preexec=None, timeout=120):
    proc = subprocess.run([binary] + args, env=env, capture_output=True, text=True, timeout=timeout, preexec_fn=preexec)
    data = parse_json(proc.stdout) or parse_json(proc.stderr)
    if expect_ok and proc.returncode != 0:
        raise AssertionError(f"command failed ({proc.returncode}): {args}\nstdout={proc.stdout[-1500:]}\nstderr={proc.stderr[-1500:]}")
    if not expect_ok and proc.returncode == 0:
        raise AssertionError(f"command unexpectedly succeeded: {args}\nstdout={proc.stdout[-1500:]}\nstderr={proc.stderr[-1500:]}")
    return {"rc": proc.returncode, "data": data, "stdout": proc.stdout, "stderr": proc.stderr}


def limited_fsize(limit_bytes):
    def fn():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit_bytes, limit_bytes))
    return fn


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="build/release/firmwareScope")
    ap.add_argument("--output", default="/tmp/opencode/fault-injection-qualification.json")
    add_keep_temp_argument(ap)
    args = ap.parse_args()
    binary = str(pathlib.Path(args.binary).resolve())
    if not pathlib.Path(binary).is_file():
        raise SystemExit("firmwareScope binary not found")
    scratch = ScratchManager("fault-injection", keep=args.keep_temp)
    ws = scratch.workspace("workspace")
    env = os.environ.copy()
    for name, key in (("home", "HOME"), ("cfg", "XDG_CONFIG_HOME"), ("data", "XDG_DATA_HOME"), ("cache", "XDG_CACHE_HOME")):
        d = ws / name
        d.mkdir(parents=True, exist_ok=True)
        env[key] = str(d)
    env["QT_QPA_PLATFORM"] = "offscreen"
    report = {
        "schema": "firmwarescope.fault-injection-qualification.v1",
        "workspace": str(ws),
        "binary": binary,
        "scratchLifecycle": {"policy": "owned-project-local-auto-cleanup", "retainedForDebug": scratch.keep, "runRoot": str(scratch.run_root)},
        "steps": {},
        "limitations": [
            "Storage exhaustion is simulated with child-process RLIMIT_FSIZE; no real filesystem was filled.",
            "All failures are injected only into synthetic copies inside a private temporary workspace.",
            "Recovery checks verify integrity/no-clobber/cleanup behavior, not formal durability or power-loss guarantees.",
        ],
    }
    try:
        demo_dir = ws / "demo"
        demo = run(binary, ["workspace", "demo", "--output", str(demo_dir), "--json"], env)["data"]
        assert demo["ok"] is True and demo["synthetic"] is True
        project = demo["projectPath"]
        corpus = demo["corpusDir"]
        firmware = demo["firmwarePath"]
        case_id = demo["caseId"]
        corpus_db = os.path.join(corpus, "corpus.sqlite")
        source_before = {p: sha256_file(p) for p in (project, corpus_db, firmware)}
        corpus_logical_before = sqlite_logical_sha(corpus_db)
        con = sqlite3.connect(f"file:{corpus_db}?mode=ro", uri=True)
        bundle_verifications_before = con.execute("SELECT COUNT(*) FROM bundle_verifications").fetchone()[0]
        con.close()

        # Baseline valid backup, then tamper verification/restore rejection.
        backup = ws / "backup-ok"
        settings = ws / "settings.json"
        settings.write_text(json.dumps({"ui/theme": "dark", "ai/maxTokens": 128}), encoding="utf-8")
        bk = run(binary, ["workspace", "backup", "--output", str(backup), "--project", project, "--corpus", corpus,
                          "--settings", str(settings), "--json"], env)["data"]
        assert bk["ok"] is True and bk["metadataOnly"] is True
        ver = run(binary, ["workspace", "verify", str(backup), "--json"], env)["data"]
        assert ver["ok"] is True and ver["valid"] is True
        report["steps"]["baselineBackup"] = {"manifestSha256": bk["manifestSha256"], "verified": True, "metadataOnly": True}

        tampered = ws / "backup-tampered"
        shutil.copytree(backup, tampered)
        target = tampered / "project.fsproj"
        with open(target, "ab") as f:
            f.write(b"TAMPER")
        bad_ver = run(binary, ["workspace", "verify", str(tampered), "--json"], env, expect_ok=False)
        assert bad_ver["data"] and bad_ver["data"].get("ok") is False
        restore_bad_target = ws / "restore-from-tampered"
        bad_restore = run(binary, ["workspace", "restore", str(tampered), str(restore_bad_target), "--json"], env, expect_ok=False)
        assert bad_restore["data"] and bad_restore["data"].get("ok") is False
        assert not restore_bad_target.exists()
        assert {p: sha256_file(p) for p in source_before} == source_before
        report["steps"]["tamperedBackup"] = {"verifyRejected": True, "restoreRejected": True, "targetCreated": False, "sourceUnchanged": True}

        # Existing backup destination no-clobber; existing restore target no-clobber.
        existing_dir = ws / "existing-backup-dir"
        existing_dir.mkdir()
        marker = existing_dir / "keep.txt"
        marker.write_text("preserve", encoding="utf-8")
        no_clobber_bk = run(binary, ["workspace", "backup", "--output", str(existing_dir), "--project", project, "--corpus", corpus, "--json"], env, expect_ok=False)
        assert marker.read_text() == "preserve" and list(existing_dir.iterdir()) == [marker]
        restore_existing = ws / "restore-existing-target"
        restore_existing.mkdir()
        restore_marker = restore_existing / "keep.txt"
        restore_marker.write_text("preserve", encoding="utf-8")
        no_clobber_rs = run(binary, ["workspace", "restore", str(backup), str(restore_existing), "--json"], env, expect_ok=False)
        assert restore_marker.read_text() == "preserve" and list(restore_existing.iterdir()) == [restore_marker]
        assert {p: sha256_file(p) for p in source_before} == source_before
        report["steps"]["noClobber"] = {"existingBackupRefused": True, "existingRestoreTargetRefused": True, "existingContentsPreserved": True}

        # Secret-like settings are rejected before creating a backup destination.
        secret_settings = ws / "secret-settings.json"
        secret_settings.write_text(json.dumps({"ai": {"apiKey": "not-a-real-credential"}, "ui": {"theme": "dark"}}), encoding="utf-8")
        secret_backup = ws / "backup-secret"
        secret_reject = run(binary, ["workspace", "backup", "--output", str(secret_backup), "--project", project, "--corpus", corpus,
                                     "--settings", str(secret_settings), "--json"], env, expect_ok=False)
        assert not secret_backup.exists()
        report["steps"]["secretSettings"] = {"rejected": True, "destinationNotCreated": True, "diagnostic": (secret_reject["stderr"] + secret_reject["stdout"])[-400:]}

        # Missing source firmware and truncated database copies are reported read-only, originals preserved.
        os.rename(firmware, firmware + ".moved")
        try:
            health = run(binary, ["workspace", "health", "--project", project, "--corpus", corpus, "--json"], env)["data"]
            missing_detected = health.get("healthy") is False or bool(health.get("errors")) or bool(health.get("warnings")) or \
                               bool(health.get("project", {}).get("artifactReferences", {}).get("missing"))
            assert missing_detected, health
        finally:
            os.rename(firmware + ".moved", firmware)
        assert sha256_file(firmware) == source_before[firmware]
        corrupt_project = ws / "corrupt-copy.fsproj"
        shutil.copyfile(project, corrupt_project)
        with open(corrupt_project, "r+b") as f:
            f.truncate(64)
        corrupt_health = run(binary, ["workspace", "health", "--project", str(corrupt_project), "--json"], env, expect_ok=False)
        assert corrupt_health["data"] and corrupt_health["data"].get("healthy") is False and corrupt_health["data"].get("readOnlyInspection") is True
        assert any("malformed" in e.lower() for e in corrupt_health["data"].get("errors", []))
        assert sha256_file(project) == source_before[project]
        report["steps"]["missingAndCorruptSources"] = {
            "missingFirmwareDetected": True, "truncatedProjectDetected": True,
            "missingFirmwareRestoredHashUnchanged": True, "originalProjectUnchanged": True,
        }

        # Existing report output must not be overwritten silently.
        report_existing = ws / "existing-report.html"
        report_existing.write_text("KEEP-REPORT", encoding="utf-8")
        report_refusal = run(binary, ["report", "README.md", "--format", "html", "--output", str(report_existing)], env, expect_ok=False)
        assert report_existing.read_text(encoding="utf-8") == "KEEP-REPORT"
        report["steps"]["reportNoClobber"] = {"rejected": True, "existingContentPreserved": True}

        # Simulated insufficient storage (RLIMIT_FSIZE) during backup and report generation.
        limited_backup = ws / "backup-limited"
        limited_bk = run(binary, ["workspace", "backup", "--output", str(limited_backup), "--project", project, "--corpus", corpus,
                                  "--json"], env, expect_ok=False, preexec=limited_fsize(4096))
        manifest = limited_backup / "manifest.json"
        backup_not_published = not manifest.exists() or parse_json(manifest.read_text()) is None or parse_json(manifest.read_text()).get("ok") is False
        assert backup_not_published, "limited backup left a seemingly valid manifest"
        leftover_staging = [p.name for p in ws.iterdir() if p.name.startswith("backup-limited.") and p.name != "backup-limited"]
        # A gracefully handled failure removes staging; a partially created final directory is empty or incomplete.
        source_unchanged = {p: sha256_file(p) for p in source_before} == source_before
        assert source_unchanged
        limited_report = ws / "limited-report.html"
        limited_rep = run(binary, ["report", "README.md", "--format", "html", "--output", str(limited_report)], env, expect_ok=False, preexec=limited_fsize(512))
        report_valid = limited_report.exists() and limited_report.stat().st_size > 1000 and b"</html>" in limited_report.read_bytes().lower()
        assert not report_valid, "limited report produced a seemingly complete output"
        report["steps"]["simulatedInsufficientStorage"] = {
            "backupRc": limited_bk["rc"], "backupNotPublished": backup_not_published, "backupStagingLeftovers": leftover_staging,
            "sourceUnchanged": source_unchanged, "reportRc": limited_rep["rc"], "reportNotComplete": not report_valid,
            "reportFileExists": limited_report.exists(), "reportBytes": limited_report.stat().st_size if limited_report.exists() else 0,
        }

        # Tampered signed/redacted case bundle must fail verification and import; corpus counts unchanged.
        bundle = ws / "case-bundle.json"
        bexport = run(binary, ["case", "bundle", "export", "--corpus", corpus, "--case", case_id, "--output", str(bundle), "--redact", "--json"], env)["data"]
        assert bexport["ok"] is True and bundle.is_file()
        bverify = run(binary, ["case", "bundle", "verify", str(bundle), "--json"], env)["data"]
        assert bverify["ok"] is True
        tampered_bundle = ws / "case-bundle-tampered.json"
        bj = json.loads(bundle.read_text())
        # Modify signed/covered case content so integrity verification fails.
        bj["case"]["title"] = "Tampered title"
        tampered_bundle.write_text(json.dumps(bj, indent=2), encoding="utf-8")
        bt_verify = run(binary, ["case", "bundle", "verify", str(tampered_bundle), "--json"], env, expect_ok=False)
        assert bt_verify["data"] and bt_verify["data"].get("ok") is False
        clean_corpus = ws / "clean-corpus"
        run(binary, ["corpus", "create", str(clean_corpus), "--json"], env)
        before_cases = run(binary, ["case", "list", "--corpus", str(clean_corpus), "--json"], env)["data"].get("count", 0)
        bt_import = run(binary, ["case", "bundle", "import", str(tampered_bundle), "--corpus", str(clean_corpus), "--json"], env, expect_ok=False)
        after_cases = run(binary, ["case", "list", "--corpus", str(clean_corpus), "--json"], env)["data"].get("count", 0)
        assert before_cases == after_cases == 0
        # Malformed observation import rejected with no row inserted.
        bad_obs = ws / "bad-observation.json"
        bad_obs.write_text("{ not JSON", encoding="utf-8")
        before_obs = run(binary, ["observation", "list", "--corpus", str(clean_corpus), "--json"], env)["data"].get("count", 0)
        bad_imp = run(binary, ["observation", "import", "--corpus", str(clean_corpus), "--input", str(bad_obs), "--json"], env, expect_ok=False)
        after_obs = run(binary, ["observation", "list", "--corpus", str(clean_corpus), "--json"], env)["data"].get("count", 0)
        assert before_obs == after_obs == 0
        report["steps"]["tamperedBundleAndMalformedImport"] = {
            "bundleVerifyRejected": True, "bundleImportRejected": True,
            "caseCountBeforeAfter": [before_cases, after_cases], "malformedObservationRejected": True,
            "observationCountBeforeAfter": [before_obs, after_obs],
        }

        # Final source workspace integrity check and cleanup check inside workspace.
        source_after = {p: sha256_file(p) for p in source_before}
        changed = [os.path.relpath(p, ws) for p in source_before if source_before[p] != source_after[p]]
        corpus_logical_after = sqlite_logical_sha(corpus_db)
        con = sqlite3.connect(f"file:{corpus_db}?mode=ro", uri=True)
        bundle_verifications_after = con.execute("SELECT COUNT(*) FROM bundle_verifications").fetchone()[0]
        con.close()
        # CLI case-bundle export intentionally appends a bundle verification history record to the
        # source corpus; all other logical rows must remain identical (and SQLite may checkpoint WAL
        # pages changing raw file bytes). Verify both invariants and final read-only health.
        assert corpus_logical_before == corpus_logical_after
        assert bundle_verifications_after == bundle_verifications_before + 1
        assert source_after[firmware] == source_before[firmware]
        assert source_after[project] == source_before[project]
        final_health = run(binary, ["workspace", "health", "--project", project, "--corpus", corpus, "--json"], env)["data"]
        assert final_health["ok"] is True and final_health["healthy"] is True
        report["steps"]["sourceHashes"] = {"before": {os.path.relpath(k, ws): v for k, v in source_before.items()},
                                           "after": {os.path.relpath(k, ws): v for k, v in source_after.items()},
                                           "byteChanged": changed, "corpusLogicalDigestExcludingVerificationHistoryEqual": True,
                                           "verificationHistoryRowsBeforeAfter": [bundle_verifications_before, bundle_verifications_after],
                                           "healthHealthy": final_health["healthy"]}
        report["steps"]["finalInvariants"] = {"firmwareAndProjectByteUnchanged": True, "corpusLogicalContentUnchanged": True,
                                              "finalHealthHealthy": True, "noRealDiskFilled": True}
        report["ok"] = True
        out = pathlib.Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps({"ok": True, "output": str(out), "workspace": str(ws),
                          "scenarios": list(report["steps"].keys())}, indent=2))
        return 0
    except Exception as exc:
        report["ok"] = False
        report["error"] = str(exc)
        out = pathlib.Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        import traceback
        traceback.print_exc()
        print(json.dumps({"ok": False, "error": str(exc), "output": str(out)}, indent=2))
        return 1
    finally:
        report["scratchLifecycle"]["cleaned"] = scratch.cleanup()


if __name__ == "__main__":
    sys.exit(main())
