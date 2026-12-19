#!/usr/bin/env python3
"""Run the bounded workspace endurance workload and validate resource invariants.

This exercises synthetic metadata open/close, global search, case template write/delete,
periodic metadata-only backup/verify/restore and cancellation inside one process. It is a
short bounded local measurement, not a multi-day stability claim and not a virtual-machine
experiment campaign. Use --cycles to choose the bounded cycle count (1..200).
"""
import argparse
import json
import pathlib
import subprocess
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="build/release/firmware_endurance")
    ap.add_argument("--cycles", type=int, default=40)
    ap.add_argument("--output", default="/tmp/opencode/endurance-workload-results.json")
    args = ap.parse_args()
    binary = str(pathlib.Path(args.binary).resolve())
    if not pathlib.Path(binary).exists():
        raise SystemExit(f"endurance binary not found: {binary}")
    cycles = max(1, min(200, args.cycles))
    out = pathlib.Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run([binary, "--cycles", str(cycles), "--output", str(out)],
                          capture_output=True, text=True, timeout=max(120, cycles * 10))
    if proc.returncode != 0:
        raise SystemExit(f"endurance workload failed ({proc.returncode}): {proc.stderr[-2000:]}")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["schema"] == "firmwarescope.endurance-workload.v1"
    assert data["ok"] is True and data["error"] == ""
    assert data["completedCycles"] == cycles
    s = data["summary"]
    assert s["fdsEnd"] == s["fdsStart"], s
    assert s["threadsEnd"] == s["threadsStart"], s
    assert s["childrenEnd"] == 0, s
    assert s["leftoverTempEntries"] == [], s
    assert s["cancelledImportRejected"] is True
    assert s["backupCycles"] >= 1 and s["healthCycles"] >= 1
    assert s["cycleWallMs"]["count"] == cycles and s["cycleWallMs"]["median"] > 0
    print(json.dumps({
        "cycles": cycles,
        "totalWallMs": s["totalWallMs"],
        "cycleMedianMs": s["cycleWallMs"]["median"],
        "cycleP90Ms": s["cycleWallMs"]["p90"],
        "searchMedianMs": s["globalSearchMs"]["median"],
        "backupMedianMs": s["backupMs"]["median"],
        "verifyMedianMs": s["verifyMs"]["median"],
        "restoreMedianMs": s["restoreMs"]["median"],
        "rssStartKiB": s["rssStartKiB"],
        "rssPeakKiB": s["rssPeakKiB"],
        "rssEndKiB": s["rssEndKiB"],
        "fds": [s["fdsStart"], s["fdsEnd"]],
        "threads": [s["threadsStart"], s["threadsEnd"]],
        "tempPeakBytes": s["tempPeakBytes"],
        "tempRemainingBytes": s["tempRemainingBytes"],
        "cancelledImportMs": s["cancelledImportMs"],
        "output": str(out),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
