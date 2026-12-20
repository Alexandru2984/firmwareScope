#!/usr/bin/env python3
"""Capture the documented native QML screenshot set from the actual application offscreen.

Uses tools/NativeScreenshotTool (real QML engine/QQuickWindow::grabWindow) and synthetic or
repo-committed fixtures only. Screenshots are local qualification artifacts (gitignored under
artifacts/) and are never uploaded.
"""
import argparse
import datetime
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", default="build/release/tests/firmware_screenshots")
    ap.add_argument("--output", default=".artifacts/rc3/screenshots")
    args = ap.parse_args()
    tool = str(pathlib.Path(args.tool).resolve())
    out = pathlib.Path(args.output).resolve()
    if not pathlib.Path(tool).is_file():
        raise SystemExit("firmware_screenshots tool not found")
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    base = pathlib.Path("/tmp/opencode") if pathlib.Path("/tmp/opencode").exists() else None
    runs = [
        {"scale": 1.0, "viewports": "1920x1080,1280x720,1366x768,2560x1440", "views": "all"},
        {"scale": 1.25, "viewports": "1366x768", "views": "overview,explorer,compare,ghidra,embedded,binary,binary-dependencies"},
        {"scale": 1.5, "viewports": "1920x1080", "views": "overview,explorer,ghidra,settings,binary-functions"},
        {"scale": 2.0, "viewports": "1280x720", "views": "overview,explorer,reports,acpi"},
    ]
    manifest = {
        "schema": "firmwarescope.screenshot-manifest.v1",
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "tool": tool,
        "captureMethod": "actual QML application rendered offscreen via QQuickWindow::grabWindow() software renderer",
        "dataProvenance": "FirmwareScope synthetic demo workspace, repository-committed synthetic embedded/ACPI/PE fixtures and a deterministic fake Ghidra export; no vendor firmware, real hardware data, credentials or private paths are shown in the image content",
        "note": "Offscreen software rendering is not physical desktop, screen-reader or multi-monitor acceptance. Screenshots are stored locally under .artifacts/ (gitignored) and not committed or uploaded.",
        "runs": [],
        "images": [],
    }
    for idx, run in enumerate(runs, 1):
        envroot = pathlib.Path(tempfile.mkdtemp(prefix="fsshots-env-", dir=str(base) if base else None))
        env = os.environ.copy()
        for sub, key in (("home", "HOME"), ("cfg", "XDG_CONFIG_HOME"), ("data", "XDG_DATA_HOME"), ("cache", "XDG_CACHE_HOME")):
            (envroot / sub).mkdir()
            env[key] = str(envroot / sub)
        env["QT_QPA_PLATFORM"] = "offscreen"
        cmd = [tool, "--output", str(out), "--scale", str(run["scale"]), "--viewports", run["viewports"], "--views", run["views"]]
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=240)
        tail = (proc.stderr + "\n" + proc.stdout).strip()[-2000:]
        shutil.rmtree(envroot, ignore_errors=True)
        if proc.returncode != 0:
            raise SystemExit(f"screenshot run {idx} failed ({proc.returncode}): {tail}")
        capture_file = out / f"capture-{run['scale']:.2f}x.json"
        if not capture_file.is_file():
            raise SystemExit(f"missing capture manifest {capture_file}")
        capture = json.loads(capture_file.read_text())
        assert capture.get("ok") is True and not capture.get("qmlWarnings"), capture
        manifest["runs"].append({"scale": run["scale"], "viewports": run["viewports"], "views": run["views"],
                                 "captured": len(capture.get("captures", [])), "ghidraSyntheticRunCompleted": capture.get("ghidraSyntheticRunCompleted")})
        for item in capture.get("captures", []):
            row = dict(item)
            row.update({"scaleFactor": run["scale"], "absolutePath": str(out / item["file"]),
                        "applicationVersion": capture.get("applicationVersion"),
                        "provenance": "synthetic_fixture"})
            manifest["images"].append(row)
        print(f"run {idx} scale={run['scale']}: {len(capture.get('captures', []))} captures, ghidra={capture.get('ghidraSyntheticRunCompleted')}")
    manifest["ok"] = True
    manifest["totalImages"] = len(manifest["images"])
    manifest["viewportLogicalSizes"] = sorted({f"{i['viewportLogical'][0]}x{i['viewportLogical'][1]}" for i in manifest["images"]})
    manifest["scaleFactors"] = sorted({i["scaleFactor"] for i in manifest["images"]})
    manifest["views"] = sorted({i["view"] for i in manifest["images"]})
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "output": str(out), "manifest": str(out / "manifest.json"),
                      "totalImages": manifest["totalImages"], "viewports": manifest["viewportLogicalSizes"],
                      "scaleFactors": manifest["scaleFactors"], "views": manifest["views"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
