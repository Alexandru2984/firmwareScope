#!/usr/bin/env python3
"""Reproducible synthetic intelligence workload timing (local evidence only).

Builds a CPIO image containing duplicate copies of one ELF fixture (plus config files),
runs the real firmwareScope `intel analyze` command with a fresh workspace per repeat and
reports wall-clock timing plus output summary counts. Uses project-local owned scratch via
fs_scratch; never executes fixture content and never contacts the network.
"""
import argparse
import json
import pathlib
import shutil
import statistics
import subprocess
import sys
import time

from fs_scratch import ScratchManager, add_keep_temp_argument


def make_cpio(entries):
    out = bytearray()
    ino = 1

    def hx(v):
        return f"{v & 0xffffffff:08x}"

    for name, mode, data in entries:
        nb = name.encode() + b"\0"
        h = "070701" + hx(ino) + hx(mode) + hx(0) + hx(0) + hx(1) + hx(1700000000)
        h += hx(len(data)) + hx(0) + hx(0) + hx(0) + hx(0) + hx(len(nb)) + hx(0)
        out.extend(h.encode())
        out.extend(nb)
        while len(out) % 4:
            out.append(0)
        out.extend(data)
        while len(out) % 4:
            out.append(0)
        ino += 1
    nb = b"TRAILER!!!\0"
    h = "070701" + hx(0) + hx(0) + hx(0) + hx(0) + hx(1) + hx(0) + hx(0) + hx(0) + hx(0) + hx(0) + hx(0) + hx(len(nb)) + hx(0)
    out.extend(h.encode())
    out.extend(nb)
    while len(out) % 4:
        out.append(0)
    return bytes(out)


def main():
    ap = argparse.ArgumentParser(description="FirmwareScope synthetic intelligence workload benchmark")
    ap.add_argument("binary")
    ap.add_argument("--elf", default=str(pathlib.Path(__file__).resolve().parent.parent / "build/debug/tests/research_fixture_o0"))
    ap.add_argument("--duplicates", type=int, default=400)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--output", default="")
    ap.add_argument("--keep-temp", action="store_true")
    args = ap.parse_args()
    binary = str(pathlib.Path(args.binary).resolve())
    if not pathlib.Path(binary).is_file():
        raise SystemExit(f"binary not found: {binary}")
    elf = pathlib.Path(args.elf).read_bytes()
    if not elf:
        raise SystemExit("ELF fixture is empty")
    scratch = ScratchManager("intel-workload", keep=args.keep_temp)
    try:
        entries = [("./bin", 0o040755, b""), ("./usr", 0o040755, b""), ("./usr/bin", 0o040755, b"")]
        for i in range(max(1, args.duplicates)):
            entries.append((f"./usr/bin/dup_{i:03d}", 0o100755, elf))
        entries.append(("./etc", 0o040755, b""))
        entries.append(("./etc/config.conf", 0o100644, b"fixture=1\n"))
        image = scratch.path("duplicate-elf.cpio")
        image.write_bytes(make_cpio(entries))
        times = []
        summary = {}
        for i in range(max(1, args.repeats)):
            ws = scratch.path(f"workspace-{i}")
            shutil.rmtree(ws, ignore_errors=True)
            t0 = time.perf_counter()
            proc = subprocess.run([binary, "intel", "analyze", str(image), "--workspace", str(ws), "--json"],
                                  capture_output=True, text=True, timeout=180)
            elapsed = time.perf_counter() - t0
            if proc.returncode != 0:
                raise RuntimeError(f"analyze failed ({proc.returncode}): {proc.stderr[-800:]}")
            data = json.loads(proc.stdout)
            if not data.get("ok"):
                raise RuntimeError("analyze returned ok=false")
            times.append(elapsed)
            if i == 0:
                summary = {
                    "binaryCount": len(data.get("analysis", {}).get("binaries", [])),
                    "findingCount": len(data.get("analysis", {}).get("findings", [])),
                    "cacheHit": bool(data.get("cacheHit")),
                }
        report = {
            "schema": "firmwarescope.intel.workload-benchmark.v1",
            "binary": binary,
            "workload": {
                "kind": "synthetic CPIO with duplicate ELF files",
                "elfFixtureBytes": len(elf),
                "duplicateCount": max(1, args.duplicates),
                "imageBytes": image.stat().st_size,
                "entries": len(entries) + 1,
            },
            "repeats": max(1, args.repeats),
            "wallSeconds": [round(t, 4) for t in times],
            "medianSeconds": round(statistics.median(times), 4),
            "minSeconds": round(min(times), 4),
            "maxSeconds": round(max(times), 4),
            "outputSummary": summary,
            "methodology": "Each repeat runs the real CLI in a fresh workspace with cold cache; host/filesystem load variance applies. Single-host local measurement, not a general throughput guarantee.",
            "ok": True,
        }
        text = json.dumps(report, indent=2)
        print(text)
        if args.output:
            out = pathlib.Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text + "\n")
        return 0
    finally:
        scratch.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
