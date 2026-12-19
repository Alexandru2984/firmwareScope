#!/usr/bin/env python3
"""Repeated local benchmark wrapper for the FirmwareScope 0.9.0 forensics workload.

Runs the deterministic off-line `firmware_forensics_workload` binary several times, discards
warmups, validates structural invariants and writes median/min/max summaries. All generated
data stays in temporary directories under /tmp/opencode (or the system temp directory).
"""

import argparse
import json
import pathlib
import statistics
import subprocess
import sys
import tempfile
import shutil


METRICS = [
    "exchangeParse200Ms", "observationImportUniqueMs", "observationDedupePassesMs",
    "observationQueryAllMs", "caseWritesMs", "caseQuery60Ms", "caseFullView12Ms",
    "caseReportGenerationMs", "platformComparePairsMs", "changeImpactRunsMs",
    "researchGraphMs", "bundleExportSignedRunsMs", "bundleVerify60Ms",
    "campaignValidate100Ms", "campaignCacheWriteRead40Ms", "campaignRegressionCompare40Ms",
    "cancelledExchangeParseMs", "cancelledImportMs", "cpuMs", "totalWallMs",
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="build/release/firmware_forensics_workload")
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--output", default="/tmp/opencode/forensics-workload-results.json")
    args = ap.parse_args()

    binary = str(pathlib.Path(args.binary).resolve())
    if not pathlib.Path(binary).exists():
        raise SystemExit(f"workload binary not found: {binary}")
    base = pathlib.Path("/tmp/opencode") if pathlib.Path("/tmp/opencode").exists() else None
    runs = []
    for i in range(args.warmup + args.repeat):
        work = pathlib.Path(tempfile.mkdtemp(prefix="fs-fwload-", dir=str(base) if base else None))
        try:
            proc = subprocess.run([binary, "--workspace", str(work / "ws")], capture_output=True, text=True, timeout=120)
            if proc.returncode != 0:
                raise SystemExit(f"run {i} failed ({proc.returncode}): {proc.stderr[-2000:]}")
            data = json.loads(proc.stdout)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        assert data["ok"] is True
        assert data["observationsStored"] == 300 and data["observationUniqueInserted"] == 300
        assert data["observationDeduped"] == 300 and data["casesCreated"] == 40
        assert data["evidenceRecords"] == 160 and data["bundleVerifiedRuns"] == 60
        assert data["openFdsBefore"] == data["openFdsAfter"] == 5
        assert data["cancelledExchangeRejected"] and data["cancelledImportRejected"]
        assert data["corpusDirectoryBytes"] >= data["corpusDatabaseBytes"] > 0
        if i >= args.warmup:
            # Remove ephemeral workspace path from stored results.
            data.pop("workspace", None)
            runs.append(data)
    if not runs:
        raise SystemExit("no measured runs")

    summary = {}
    for key in METRICS + ["peakRssKiB", "corpusDatabaseBytes", "bundleExportBytesAverage"]:
        vals = [float(r[key]) for r in runs]
        summary[key] = {
            "median": round(statistics.median(vals), 3),
            "min": round(min(vals), 3),
            "max": round(max(vals), 3),
        }
    report = {
        "schema": "firmwarescope.forensics-workload-campaign.v1",
        "binary": binary,
        "repeat": args.repeat,
        "warmup": args.warmup,
        "runs": runs,
        "summary": summary,
    }
    out = pathlib.Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2))
    print(json.dumps(summary, indent=2))
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
