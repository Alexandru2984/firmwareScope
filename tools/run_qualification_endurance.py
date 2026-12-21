#!/usr/bin/env python3
"""Run configurable FirmwareScope qualification endurance profiles with bounded invariants.

Profiles:
  quick     120 s metadata workload (+ optional real QEMU/Ghidra acceptance before/after)
  standard  1200 s metadata workload
  extended  3600 s metadata workload (owner-triggered; not run by default)
The C++ firmware_endurance workload performs real synthetic project/corpus/static analysis/
comparison/report/bundle/observation/backup/restore/cancellation operations and samples RSS,
file descriptors, threads, child processes and temporary storage every 5 seconds. Optional
real-tool checks run sequentially before/after the metadata workload (never maximum
concurrency) using trusted OVMF and owner-authored lab apps only.
"""
import argparse
import datetime
import json
import os
import pathlib
import shutil
import subprocess
import sys


def run(cmd, timeout, env=None):
    start = datetime.datetime.now(datetime.timezone.utc)
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    return {
        "cmd": [str(x) for x in cmd],
        "rc": proc.returncode,
        "wallMs": (datetime.datetime.now(datetime.timezone.utc) - start).total_seconds() * 1000.0,
        "stdoutTail": proc.stdout[-4000:],
        "stderrTail": proc.stderr[-4000:],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="build/release/firmware_endurance")
    ap.add_argument("--profile", choices=["quick", "standard", "extended"], default="")
    ap.add_argument("--seconds", type=int, default=0)
    ap.add_argument("--cycle-interval-ms", type=int, default=-1)
    ap.add_argument("--output", default="/tmp/opencode/qualification-endurance.json")
    ap.add_argument("--workload-output", default="")
    ap.add_argument("--firmware-scope", default="")
    ap.add_argument("--with-qemu", action="store_true")
    ap.add_argument("--with-ghidra", action="store_true")
    ap.add_argument("--ghidra-tests", default="build/release/tests/firmware_tests")
    ap.add_argument("--results-dir", default="")
    args = ap.parse_args()
    binary = str(pathlib.Path(args.binary).resolve())
    if not pathlib.Path(binary).is_file():
        raise SystemExit(f"endurance binary not found: {binary}")
    out_path = pathlib.Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    results_dir = pathlib.Path(args.results_dir) if args.results_dir else out_path.parent
    results_dir.mkdir(parents=True, exist_ok=True)
    if args.seconds > 0 and args.profile:
        raise SystemExit("Provide either --profile or --seconds, not both (profile defaults apply only without --seconds)")
    if args.seconds > 0:
        seconds = max(1, args.seconds)
        profile = "custom"
    elif args.profile:
        seconds = {"quick": 120, "standard": 1200, "extended": 3600}[args.profile]
        profile = args.profile
    else:
        raise SystemExit("Provide --profile quick|standard|extended or --seconds N")
    workload_out = pathlib.Path(args.workload_output) if args.workload_output else results_dir / f"metadata-workload-{profile}.json"
    if workload_out.exists():
        workload_out.unlink()
    report = {
        "schema": "firmwarescope.qualification-endurance.v1",
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "profile": profile,
        "requestedSeconds": seconds,
        "binary": binary,
        "realToolAcceptance": {},
        "workloadOutput": str(workload_out),
    }
    fw = str(pathlib.Path(args.firmware_scope).resolve()) if args.firmware_scope else ""
    if args.with_qemu and not fw:
        raise SystemExit("--with-qemu requires --firmware-scope")
    if args.with_ghidra and not pathlib.Path(args.ghidra_tests).is_file():
        raise SystemExit(f"Ghidra acceptance test binary not found: {args.ghidra_tests}")

    def run_qemu(tag):
        rep = results_dir / f"qemu-{profile}-{tag}.json"
        env = os.environ.copy()
        env["FS_REAL_QEMU_REPORT"] = str(rep)
        r = run([sys.executable, str(pathlib.Path(__file__).with_name("run_real_qemu_acceptance.py")), fw], 180, env)
        data = json.loads(rep.read_text()) if rep.exists() else {}
        # Never delete acceptance workspaces here: run_real_qemu_acceptance owns its marked
        # per-run scratch directory and cleans it deterministically. Deleting by broad prefix
        # from another process could remove a concurrent acceptance run's active workspace.
        assert r["rc"] == 0 and data.get("ok") is True, (tag, r, data.get("error"))
        lifecycle = data.get("scratchLifecycle", {})
        return {
            "ok": True, "rc": r["rc"], "wallMs": r["wallMs"],
            "scratchLifecycle": lifecycle,
            "referenceMs": data.get("steps", {}).get("referenceRun", {}).get("durationMs"),
            "instrumentedMs": data.get("steps", {}).get("instrumentedRun", {}).get("durationMs"),
            "campaignRegression": data.get("steps", {}).get("campaign", {}).get("regressionSummary"),
            "timeoutCleanup": data.get("steps", {}).get("timeoutCleanup"),
            "report": str(rep),
        }

    def run_ghidra(tag):
        rep = results_dir / f"ghidra-{profile}-{tag}.json"
        env = os.environ.copy()
        r = run([sys.executable, str(pathlib.Path(__file__).with_name("run_real_ghidra_acceptance.py")), args.ghidra_tests], 180, env)
        # run_real_ghidra_acceptance.py forwards firmware_tests output and exits 0 on pass.
        env_tail = (r["stdoutTail"] + "\n" + r["stderrTail"]).strip()
        assert r["rc"] == 0, (tag, r)
        return {"ok": True, "rc": r["rc"], "wallMs": r["wallMs"], "outputTail": env_tail[-1500:], "report": str(rep)}

    if args.with_qemu:
        report["realToolAcceptance"]["qemuBefore"] = run_qemu("before")
    if args.with_ghidra:
        report["realToolAcceptance"]["ghidraBefore"] = run_ghidra("before")

    if args.profile:
        # Named profiles let the workload apply its own default interval (quick 50, standard 100, extended 250 ms).
        cmd = [binary, "--profile", args.profile, "--output", str(workload_out)]
    else:
        cmd = [binary, "--seconds", str(seconds), "--interval-ms", str(args.cycle_interval_ms if args.cycle_interval_ms >= 0 else 100), "--output", str(workload_out)]
    if args.cycle_interval_ms >= 0:
        cmd += ["--interval-ms", str(args.cycle_interval_ms)]
    env = os.environ.copy()
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    r = run(cmd, timeout=seconds * 2 + 300, env=env)
    report["metadataWorkload"] = {"rc": r["rc"], "wallMs": r["wallMs"], "stderrTail": r["stderrTail"] if r["rc"] != 0 else ""}
    if r["rc"] != 0 or not workload_out.is_file():
        report["ok"] = False
        report["error"] = f"metadata workload failed: rc={r['rc']} stderr={r['stderrTail'][-1000:]}"
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps({"ok": False, "error": report["error"], "output": str(out_path)}, indent=2))
        return 1
    data = json.loads(workload_out.read_text())
    s = data["summary"]
    assert data["schema"] == "firmwarescope.endurance-workload.v1"
    assert data["ok"] is True and data["error"] == "", data.get("error")
    assert data["completedCycles"] >= 1
    assert s["fdsEnd"] == s["fdsStart"], s
    assert s["threadsEnd"] == s["threadsStart"], s
    assert s["childrenEnd"] == s["childrenStart"] == 0, s
    assert s["fdsEnd"] <= s["fdsPeak"], s
    assert s["leftoverTempEntries"] == [], s
    assert s["cancelledImportRejected"] is True, s
    assert s["backupCycles"] >= 1 and s["healthCycles"] >= 1, s
    assert data["requestedSeconds"] == seconds, (data.get("requestedSeconds"), seconds)
    # Timed mode runs until the requested duration (allow scheduler/interval slack, but not an early stop).
    assert s["totalWallMs"] >= (seconds * 1000.0) * 0.90, (s["totalWallMs"], seconds)
    samples = data.get("samples", [])
    rss_values = [x["rssKiB"] for x in samples] if samples else []
    report["metadataWorkload"].update({
        "ok": True, "completedCycles": data["completedCycles"], "totalWallMs": s["totalWallMs"],
        "cycleMedianMs": s["cycleWallMs"]["median"], "cycleP90Ms": s["cycleWallMs"].get("p90"),
        "rssStartKiB": s["rssStartKiB"], "rssPeakKiB": s["rssPeakKiB"], "rssEndKiB": s["rssEndKiB"],
        "rssSampleMinKiB": min(rss_values) if rss_values else None,
        "rssSampleMaxKiB": max(rss_values) if rss_values else None,
        "sampleCount": len(samples),
        "fdsStartEndPeak": [s["fdsStart"], s["fdsEnd"], s["fdsPeak"]],
        "threadsStartEndPeak": [s["threadsStart"], s["threadsEnd"], s["threadsPeak"]],
        "childrenStartEndPeak": [s["childrenStart"], s["childrenEnd"], s["childrenPeak"]],
        "queueDepthMax": s["queueDepthMax"],
        "tempPeakBytes": s["tempPeakBytes"], "tempRemainingBytes": s["tempRemainingBytes"],
        "leftoverTempEntries": s["leftoverTempEntries"],
        "staticParseMedianMs": s["staticParseMs"]["median"], "semanticCompareMedianMs": s["semanticCompareMs"]["median"],
        "openCloseMedianMs": s["openCloseMs"]["median"], "globalSearchMedianMs": s["globalSearchMs"]["median"],
        "caseWriteDeleteSearchMedianMs": s["caseWriteDeleteSearchMs"]["median"],
        "caseReportMedianMs": s["caseReportMs"]["median"] if s["caseReportMs"].get("count") else None,
        "caseBundleMedianMs": s["caseBundleMs"]["median"] if s["caseBundleMs"].get("count") else None,
        "observationMedianMs": s["observationImportExportDeleteMs"]["median"] if s["observationImportExportDeleteMs"].get("count") else None,
        "cancelProcessMedianMs": s["cancelProcessMs"]["median"] if s["cancelProcessMs"].get("count") else None,
        "backupVerifyRestoreMedianMs": [s["backupMs"]["median"], s["verifyMs"]["median"], s["restoreMs"]["median"]],
        "healthMedianMs": s["healthMs"]["median"], "backupCycles": s["backupCycles"], "healthCycles": s["healthCycles"],
        "cancelledImportMs": s["cancelledImportMs"], "cancelledImportRejected": s["cancelledImportRejected"],
        "baseGrowthBytes": data["seed"]["baseGrowthBytes"],
        "limitations": data.get("limitations", []),
    })
    if args.with_qemu:
        report["realToolAcceptance"]["qemuAfter"] = run_qemu("after")
    if args.with_ghidra:
        report["realToolAcceptance"]["ghidraAfter"] = run_ghidra("after")
    report["ok"] = True
    report["limitations"] = [
        "Single-host measurement; standard profile is a 20-minute interactive-pace qualification workload, not a multi-day or cross-host guarantee.",
        "Real QEMU/OVMF and Ghidra acceptance are run sequentially before/after the metadata workload when requested and use only trusted/owner-authored inputs.",
        "RSS trajectory includes allocator/cache variance; sustained growth trends and final invariant checks are reported rather than treating any small delta as a leak.",
    ]
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"ok": True, "output": str(out_path), "profile": profile, "requestedSeconds": seconds,
                      "completedCycles": data["completedCycles"], "wallMs": s["totalWallMs"],
                      "rssStartPeakEndKiB": [s["rssStartKiB"], s["rssPeakKiB"], s["rssEndKiB"]],
                      "fds": [s["fdsStart"], s["fdsEnd"], s["fdsPeak"]],
                      "threads": [s["threadsStart"], s["threadsEnd"], s["threadsPeak"]],
                      "children": [s["childrenStart"], s["childrenEnd"], s["childrenPeak"]],
                      "leftoverTempEntries": s["leftoverTempEntries"],
                      "realToolAcceptance": {k: v.get("wallMs") for k, v in report["realToolAcceptance"].items()}}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
