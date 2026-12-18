#!/usr/bin/env python3
"""Run repeatable synthetic FirmwareScope workloads and collect measured metrics."""

import argparse
import json
import os
import pathlib
import subprocess
import sys
import time


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, help="path to the firmware_workload executable")
    parser.add_argument("--sizes", default="32,64,128", help="comma-separated MiB sizes")
    parser.add_argument("--work-dir", default="/tmp/opencode/workloads", help="scratch directory")
    parser.add_argument("--output", help="write JSON results to this path")
    parser.add_argument("--cold", action="store_true", help="drop generated files from page cache before measuring")
    args = parser.parse_args()

    binary = pathlib.Path(args.binary).expanduser().resolve()
    if not binary.is_file():
        print(f"missing workload binary: {binary}", file=sys.stderr)
        return 2
    try:
        sizes = [int(x) for x in args.sizes.split(",") if x.strip()]
    except ValueError:
        print("invalid --sizes", file=sys.stderr)
        return 2
    work = pathlib.Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)

    results = []
    child_env = dict(os.environ)
    if args.cold:
        child_env["FS_WORKLOAD_DROP_CACHE"] = "1"
    for size in sizes:
        started = time.monotonic()
        proc = subprocess.run(
            [str(binary), str(size), str(work)],
            capture_output=True,
            text=True,
            timeout=300,
            env=child_env,
        )
        elapsed = time.monotonic() - started
        if proc.returncode != 0:
            print(proc.stdout, file=sys.stderr)
            print(proc.stderr, file=sys.stderr)
            print(f"workload {size} MiB failed with exit {proc.returncode}", file=sys.stderr)
            return 1
        lines = [line for line in proc.stdout.splitlines() if line.strip().startswith("{")]
        if not lines:
            print(f"no JSON result for {size} MiB", file=sys.stderr)
            return 1
        data = json.loads(lines[-1])
        if data.get("schema") != "firmwarescope.workload.v1" or not data.get("ok"):
            print(f"invalid workload result for {size} MiB: {data.get('error', 'unknown error')}", file=sys.stderr)
            return 1
        if data.get("sizeMiB") != size:
            print(f"workload size mismatch for {size} MiB", file=sys.stderr)
            return 1
        if data.get("searchHits") != 1 or data.get("rawChangedBytesA", 0) < 1:
            print(f"workload validation failed for {size} MiB", file=sys.stderr)
            return 1
        if not data.get("database", {}).get("ok"):
            print(f"database workload failed for {size} MiB", file=sys.stderr)
            return 1
        data["totalRunMs"] = round(elapsed * 1000.0, 1)
        results.append(data)
        db = data["database"]
        print(
            f"{size:>3} MiB: parse={data['parseMs']}ms raw={data['rawCompareMs']}ms "
            f"structural={data['structuralCompareMs']}ms search={data['searchMs']}ms "
            f"peakRSS={data['peakRssKiB'] / 1024:.1f}MiB fd={data['fdBefore']}->{data['fdAfter']} "
            f"dbGrowth={db['growthBytes']}B"
        )

    report = {
        "schema": "firmwarescope.workload-results.v1",
        "tool": "tools/run_workloads.py",
        "workloadSchema": "firmwarescope.workload.v1",
        "cacheDropped": bool(args.cold),
        "sizesMiB": sizes,
        "results": results,
    }
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        out = pathlib.Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        print(f"wrote {out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
