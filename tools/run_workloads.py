#!/usr/bin/env python3
"""Run repeatable FirmwareScope workloads and collect measured performance metrics.

Supports repeated runs with median/min/max/percentile aggregation, warm/cold passes,
page-release eviction strategies, optional cancellation/responsiveness metrics and an
opt-in real-image benchmark. It never clears system caches, touches swap, accesses raw
devices or modifies the input image.
"""

import argparse
import hashlib
import json
import os
import pathlib
import platform
import statistics
import subprocess
import sys
import time

METRIC_PATHS = [
    "parseMs",
    "searchMs",
    "rawCompareMs",
    "structuralCompareMs",
    "parseChangedMs",
    "hashMs",
    "snapshotOpenMs",
    "sourceOpenMs",
    "sourceBOpenMs",
    "acpiMs",
    "executableMs",
    "totalMs",
    "generationMs",
    "cancelHashMs",
    "parseCpuMs",
    "searchCpuMs",
    "rawCompareCpuMs",
    "structuralCompareCpuMs",
    "totalCpuMs",
    "parseMinflt",
    "parseMajflt",
    "searchMinflt",
    "rawCompareMinflt",
    "parseReadBytes",
    "searchReadBytes",
    "rawCompareReadBytes",
    "totalReadBytes",
    "parseResidentBytesAfter",
    "searchResidentBytesAfter",
    "rawCompareResidentBytesA",
    "structuralCompareResidentBytesA",
    "residentBytesBeforeClose",
    "peakRssKiB",
    "parsePeakRssKiB",
    "currentRssKiB",
    "parseHeapBytes",
    "searchHeapBytes",
    "rawCompareHeapBytes",
    "database.growthBytes",
    "fdBefore",
    "fdAfter",
]


def percentile(sorted_values, pct):
    if not sorted_values:
        return None
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * (pct / 100.0)
    lo = int(rank)
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = rank - lo
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac


def get_path(data, dotted):
    cur = data
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    if isinstance(cur, bool) or not isinstance(cur, (int, float)):
        return None
    return float(cur)


def aggregate_runs(runs):
    stats = {}
    for path in METRIC_PATHS:
        values = [v for v in (get_path(run, path) for run in runs) if v is not None]
        if not values:
            continue
        ordered = sorted(values)
        stats[path] = {
            "count": len(ordered),
            "min": round(ordered[0], 3),
            "median": round(statistics.median(ordered), 3),
            "max": round(ordered[-1], 3),
            "mean": round(statistics.fmean(ordered), 3),
            "p90": round(percentile(ordered, 90), 3),
            "p95": round(percentile(ordered, 95), 3),
        }
    return stats


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_result(data, real_mode):
    if data.get("schema") != "firmwarescope.workload.v1" or not data.get("ok"):
        return f"invalid workload result: {data.get('error', 'unknown error')}"
    if data.get("mode") != ("real" if real_mode else "synthetic"):
        return f"unexpected workload mode: {data.get('mode')}"
    if real_mode:
        if data.get("nodes", 0) <= 0 or data.get("parsedFiles", 0) <= 0:
            return "real image workload parsed no firmware structures"
        if len(str(data.get("sha256", ""))) != 64:
            return "real image workload produced no SHA-256"
        return None
    if data.get("searchHits") != 1 or data.get("rawChangedBytesA", 0) < 1:
        return "synthetic workload validation failed"
    if not data.get("database", {}).get("ok"):
        return "database workload failed"
    if not data.get("preCancelledHonored"):
        return "pre-cancelled analysis was not honoured"
    return None


def summarize(data):
    if data.get("mode") == "real":
        return (
            f"real {data.get('imageName')}: hash={data.get('hashMs')}ms parse={data.get('parseMs')}ms "
            f"acpi={data.get('acpiMs')}ms exec={data.get('executableMs')}ms "
            f"files={data.get('parsedFiles')} acpiTables={data.get('acpiTables')} exes={data.get('validatedExecutables')} "
            f"peakRSS={data.get('peakRssKiB', 0) / 1024:.1f}MiB fd={data.get('fdBefore')}->{data.get('fdAfter')}"
        )
    db = data.get("database", {})
    return (
        f"{data.get('sizeMiB'):>3} MiB: parse={data.get('parseMs')}ms search={data.get('searchMs')}ms "
        f"raw={data.get('rawCompareMs')}ms structural={data.get('structuralCompareMs')}ms "
        f"cpu={data.get('totalCpuMs', 0):.1f}ms peakRSS={data.get('peakRssKiB', 0) / 1024:.1f}MiB "
        f"faults={int(data.get('parseMinflt', 0))} fd={data.get('fdBefore')}->{data.get('fdAfter')} "
        f"dbGrowth={int(db.get('growthBytes', 0))}B"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, help="path to the firmware_workload executable")
    parser.add_argument("--sizes", default="32,64,128", help="comma-separated MiB sizes")
    parser.add_argument("--real-image", help="opt-in read-only benchmark of a real firmware image path")
    parser.add_argument("--work-dir", default="/tmp/opencode/workloads", help="scratch directory")
    parser.add_argument("--output", help="write JSON results to this path")
    parser.add_argument("--baseline", help="optional previous campaign JSON file for comparison")
    parser.add_argument("--repeat", type=int, default=1, help="measured repeats per condition")
    parser.add_argument("--warmup", type=int, default=0, help="discarded warmup runs per condition")
    parser.add_argument("--cold", action="store_true", help="drop generated files from page cache before measuring")
    parser.add_argument("--matrix", action="store_true", help="run warm then cold passes")
    all_evictions = ["adaptive", "off", "aggressive"]
    parser.add_argument("--eviction", default="adaptive", choices=all_evictions,
                        help="mapped-page release strategy")
    parser.add_argument("--eviction-list", help="comma-separated eviction strategies matrix")
    args = parser.parse_args()

    if args.repeat < 1 or args.warmup < 0:
        print("--repeat must be >= 1 and --warmup >= 0", file=sys.stderr)
        return 2
    binary = pathlib.Path(args.binary).expanduser().resolve()
    if not binary.is_file():
        print(f"missing workload binary: {binary}", file=sys.stderr)
        return 2
    if args.real_image:
        if args.matrix or args.cold:
            cache_modes = ["warm", "cold"] if args.matrix else ["cold"]
        else:
            cache_modes = ["warm"]
    else:
        cache_modes = ["warm", "cold"] if args.matrix else (["cold"] if args.cold else ["warm"])
    if args.eviction_list:
        evictions = [x.strip() for x in args.eviction_list.split(",") if x.strip()]
        if not evictions or any(e not in all_evictions for e in evictions):
            print("invalid --eviction-list", file=sys.stderr)
            return 2
    else:
        evictions = [args.eviction]
    if args.real_image:
        sizes = []
        real_path = pathlib.Path(args.real_image).expanduser().resolve()
        if not real_path.is_file():
            print(f"missing real image: {real_path}", file=sys.stderr)
            return 2
    else:
        sizes = [int(x) for x in args.sizes.split(",") if x.strip()]
        if not sizes:
            print("no sizes specified", file=sys.stderr)
            return 2
        real_path = None

    work = pathlib.Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    conditions = []
    for eviction in evictions:
        for cache_mode in cache_modes:
            for size in (sizes if not real_path else [None]):
                conditions.append((size, cache_mode, eviction))

    results = []
    for size, cache_mode, eviction in conditions:
        runs = []
        for attempt in range(args.warmup + args.repeat):
            child_env = dict(os.environ)
            if cache_mode == "cold":
                child_env["FS_WORKLOAD_DROP_CACHE"] = "1"
            else:
                child_env.pop("FS_WORKLOAD_DROP_CACHE", None)
            child_env["FS_WORKLOAD_EVICTION"] = eviction
            if real_path is not None:
                cmd = [str(binary), "real", str(real_path), str(work)]
            else:
                cmd = [str(binary), str(size), str(work)]
            started = time.monotonic()
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=child_env)
            except subprocess.TimeoutExpired:
                print(f"workload timed out for {cmd}", file=sys.stderr)
                return 1
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)
            if proc.returncode != 0:
                print(proc.stdout, file=sys.stderr)
                print(proc.stderr, file=sys.stderr)
                print(f"workload failed with exit {proc.returncode}: {cmd}", file=sys.stderr)
                return 1
            lines = [line for line in proc.stdout.splitlines() if line.strip().startswith("{")]
            if not lines:
                print(f"no JSON result for {cmd}", file=sys.stderr)
                return 1
            data = json.loads(lines[-1])
            problem = validate_result(data, real_path is not None)
            if problem:
                print(f"{problem}: {cmd}", file=sys.stderr)
                return 1
            data["totalRunMs"] = elapsed_ms
            data["cacheMode"] = cache_mode
            data["evictionRequested"] = eviction
            if attempt < args.warmup:
                continue
            runs.append(data)
        entry = {
            "mode": "real" if real_path else "synthetic",
            "sizeMiB": size,
            "cacheMode": cache_mode,
            "evictionStrategy": eviction,
            "repeats": len(runs),
            "runs": runs,
            "stats": aggregate_runs(runs),
        }
        results.append(entry)
        median = entry["stats"]
        first = runs[-1]
        print(f"[{cache_mode}/{eviction}] {summarize(first)}")
        if "parseMs" in median:
            print(f"    median parseMs={median['parseMs']['median']} "
                  f"rawCompareMs={median.get('rawCompareMs', {}).get('median')} "
                  f"peakRssKiB={median.get('peakRssKiB', {}).get('median')} "
                  f"readBytes={median.get('totalReadBytes', {}).get('median')}")

    baseline_data = None
    comparison = []
    if args.baseline:
        try:
            baseline_data = json.loads(pathlib.Path(args.baseline).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            print(f"cannot read baseline {args.baseline}: {exc}", file=sys.stderr)
            return 2
        baseline_results = baseline_data.get("results", [])
        for entry in results:
            match = None
            for candidate in baseline_results:
                if candidate.get("sizeMiB") == entry["sizeMiB"] and candidate.get("mode", "synthetic") == entry["mode"]:
                    match = candidate
                    break
            if match is None:
                continue
            base_stats = match.get("stats")
            if base_stats is None:
                # Baseline from schema v1 where runs were raw results.
                base_runs = [match] if "parseMs" in match else []
                base_stats = aggregate_runs(base_runs)
            current = entry["stats"]
            deltas = {}
            for key in ("parseMs", "searchMs", "rawCompareMs", "structuralCompareMs", "peakRssKiB", "hashMs"):
                if key in current and key in base_stats:
                    cur_med = current[key]["median"]
                    base_med = base_stats[key]["median"]
                    pct = ((cur_med - base_med) / base_med * 100.0) if base_med else None
                    deltas[key] = {"currentMedian": cur_med, "baselineMedian": base_med,
                                   "deltaPercent": round(pct, 2) if pct is not None else None}
            comparison.append({"mode": entry["mode"], "sizeMiB": entry["sizeMiB"],
                               "cacheMode": entry["cacheMode"], "baselineFile": args.baseline,
                               "baselineSchema": baseline_data.get("schema"), "metrics": deltas})

    environment = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpuCount": os.cpu_count(),
        "workloadBinarySha256": sha256_file(binary),
        "repeat": args.repeat,
        "warmup": args.warmup,
        "coldCacheMode": any(c == "cold" for _, c, _ in conditions),
        "evictionStrategies": evictions,
        "realImageSha256": sha256_file(real_path) if real_path else None,
        "realImageName": real_path.name if real_path else None,
        "cacheDroppedBy": "per-file posix_fadvise(POSIX_FADV_DONTNEED) and snapshot re-open only; no system cache clearing, swap changes or raw devices" if "cold" in cache_modes else None,
    }
    report = {
        "schema": "firmwarescope.workload-campaign.v1",
        "tool": "tools/run_workloads.py",
        "workloadSchema": "firmwarescope.workload.v1",
        "environment": environment,
        "metricStatistics": ["min", "median", "max", "p90", "p95", "mean"],
        "results": results,
        "comparison": comparison,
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
