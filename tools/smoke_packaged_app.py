#!/usr/bin/env python3
"""Extracted/installed package smoke test for FirmwareScope.

Runs the packaged executable (not build-tree only) through version/doctor, synthetic demo,
inspect, global search, corpus template, workspace health/backup/verify/restore and optional
offscreen GUI startup. Uses a private temporary directory and performs no network/privileged
or external-tool operations. Skips/fails on missing binary; never claims physical desktop
interaction from offscreen launch.
"""
import argparse
from fs_scratch import ScratchManager, add_keep_temp_argument
from fs_version import project_version
import json
import os
import pathlib
import shutil
import subprocess
import sys


def run(binary, args, expect=0, timeout=90):
    proc = subprocess.run([binary] + args, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != expect:
        raise AssertionError(f"{args} returned {proc.returncode} (expected {expect})\nstdout={proc.stdout[-1500:]}\nstderr={proc.stderr[-1500:]}")
    return proc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary", help="path to extracted/installed firmwareScope executable")
    ap.add_argument("--output", default="/tmp/opencode/packaged-app-smoke.json")
    ap.add_argument("--no-gui", action="store_true")
    add_keep_temp_argument(ap)
    args = ap.parse_args()
    binary = str(pathlib.Path(args.binary).resolve())
    if not pathlib.Path(binary).is_file():
        raise SystemExit(f"packaged binary not found: {binary}")
    scratch = ScratchManager("packaged-smoke", keep=args.keep_temp)
    ws = scratch.run_root
    report = {"schema": "firmwarescope.packaged-smoke.v1", "binary": binary, "steps": {},
              "scratchLifecycle": {"policy": "owned-project-local-auto-cleanup", "retainedForDebug": scratch.keep, "runRoot": str(scratch.run_root)}}
    try:
        v = run(binary, ["--version"]).stdout.strip()
        version = project_version()
        assert v == f"FirmwareScope {version}", v
        report["steps"]["version"] = v
        doc = json.loads(run(binary, ["doctor", "--json"]).stdout)
        assert doc["ok"] is True and doc["projectSchemaVersion"] == 4
        assert doc["applicationVersion"] == version and doc["parserVersion"] == version
        assert doc["forensics"]["exchangeContractVersion"] == 1 and doc["forensics"]["corpusSchemaVersion"] == 4
        report["steps"]["doctor"] = {"ok": True, "applicationVersion": doc["applicationVersion"], "projectSchemaVersion": doc["projectSchemaVersion"]}

        demo_dir = ws / "demo"
        demo = json.loads(run(binary, ["workspace", "demo", "--output", str(demo_dir), "--json"]).stdout)
        assert demo["ok"] is True and demo["synthetic"] is True
        insp = json.loads(run(binary, ["inspect", demo["firmwarePath"], "--json"]).stdout)
        assert insp["schema"] == "firmwarescope.cli.inspect.v1" and insp["image"]["sha256"] == demo["firmwareSha256"]
        report["steps"]["demoInspect"] = {"sha256": demo["firmwareSha256"], "detection": insp["detection"]["description"]}

        health = json.loads(run(binary, ["workspace", "health", "--project", demo["projectPath"], "--corpus", demo["corpusDir"], "--json"]).stdout)
        assert health["ok"] is True and health["healthy"] is True
        search = json.loads(run(binary, ["search", "Synthetic", "--project", demo["projectPath"], "--corpus", demo["corpusDir"], "--scope", "all", "--json"]).stdout)
        assert search["ok"] is True and search["returned"] >= 3
        report["steps"]["search"] = {"returned": search["returned"], "exact": search["exactMatches"]}

        templates = json.loads(run(binary, ["case", "templates", "--json"]).stdout)
        assert templates["ok"] is True and templates["count"] >= 5 and templates["fabricatedEvidence"] is False
        tc = json.loads(run(binary, ["case", "create", "--corpus", demo["corpusDir"], "--id", "pkg-case", "--title", "Packaged smoke case",
                                     "--template", "firmware-revision-review", "--json"]).stdout)
        assert tc["ok"] is True and tc["case"]["metadata"]["templateId"] == "firmware-revision-review"

        dev_templates = json.loads(run(binary, ["dev", "template", "list", "--json"]).stdout)
        assert dev_templates["ok"] is True and dev_templates["count"] >= 6
        dev_ws = ws / "development-project"
        dev_created = json.loads(run(binary, ["dev", "workspace", "create", "--workspace", str(dev_ws),
                                              "--template", "minimal_console", "--project-id", "pkg-dev",
                                              "--project-name", "Packaged Smoke Development Project", "--json"]).stdout)
        assert dev_created["ok"] is True and dev_created["buildAuthorized"] is False
        dev_opened = json.loads(run(binary, ["dev", "workspace", "open", "--workspace", str(dev_ws), "--json"]).stdout)
        assert dev_opened["ok"] is True and dev_opened["storeSchemaVersion"] == 3
        assert dev_opened["parsedMetadataOnly"] is True and dev_opened["buildAuthorized"] is False
        dev_preview = json.loads(run(binary, ["dev", "template", "preview", "--template", "minimal_console",
                                              "--project-id", "pkg-preview", "--project-name", "Preview", "--json"]).stdout)
        assert dev_preview["ok"] is True and dev_preview["buildExecutionEnabled"] is False
        report["steps"]["developmentStudio"] = {"templates": dev_templates["count"], "storeSchemaVersion": 3,
                                                 "parsedMetadataOnly": True, "buildAuthorized": False}

        backup_dir = ws / "backup"
        settings = ws / "settings.json"
        settings.write_text(json.dumps({"ui/theme": "dark", "hex/bytesPerRow": 16}), encoding="utf-8")
        backup = json.loads(run(binary, ["workspace", "backup", "--output", str(backup_dir), "--project", demo["projectPath"],
                                         "--corpus", demo["corpusDir"], "--settings", str(settings), "--json"]).stdout)
        assert backup["ok"] is True and backup["metadataOnly"] is True
        verify = json.loads(run(binary, ["workspace", "verify", str(backup_dir), "--json"]).stdout)
        assert verify["ok"] is True and verify["valid"] is True
        restored = ws / "restored"
        restore = json.loads(run(binary, ["workspace", "restore", str(backup_dir), str(restored), "--json"]).stdout)
        assert restore["ok"] is True and restore["restored"] is True
        assert pathlib.Path(restore["restoredProjectPath"]).is_file()
        assert pathlib.Path(restore["restoredCorpusDir"], "corpus.sqlite").is_file()
        rhealth = json.loads(run(binary, ["workspace", "health", "--project", restore["restoredProjectPath"],
                                         "--corpus", restore["restoredCorpusDir"], "--json"]).stdout)
        assert rhealth["ok"] is True and rhealth["healthy"] is True
        report["steps"]["workspace"] = {"backupManifestSha256": backup["manifestSha256"], "verified": True, "restored": True}

        if not args.no_gui and os.environ.get("QT_QPA_PLATFORM") == "offscreen":
            env = os.environ.copy()
            env["QT_QPA_PLATFORM"] = "offscreen"
            env.setdefault("XDG_CONFIG_HOME", str(ws / "config"))
            env.setdefault("XDG_DATA_HOME", str(ws / "data"))
            env.setdefault("XDG_CACHE_HOME", str(ws / "cache"))
            try:
                gui = subprocess.run([binary], capture_output=True, text=True, timeout=3, env=env)
                output = gui.stdout + gui.stderr
                assert gui.returncode == 0, f"GUI exited early with {gui.returncode}: {output[-1000:]}"
                report["steps"]["guiOffscreen"] = "exited-cleanly"
            except subprocess.TimeoutExpired as exc:
                output = (exc.stdout or b"").decode("utf-8", "replace") + (exc.stderr or b"").decode("utf-8", "replace")
                if isinstance(exc.stdout, str):
                    output = exc.stdout + (exc.stderr or "")
                assert "failed to load" not in output.lower() and "typeerror" not in output.lower() and "error" not in output.lower(), output[-1000:]
                report["steps"]["guiOffscreen"] = "launched-no-qml-errors-timeout-expected"
        report["ok"] = True
        out = pathlib.Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        return 0
    finally:
        scratch.cleanup()


if __name__ == "__main__":
    sys.exit(main())
