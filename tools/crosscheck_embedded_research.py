#!/usr/bin/env python3
"""Differential checks for FirmwareScope 1.3.0-dev embedded research parsers.

Available local authoritative tools are used strictly read-only on synthetic temp files or
repository fixtures: readelf (ELF header fields), sfdisk (MBR/GPT partition geometry) and file
(format family sanity). Tools that are unavailable (dtc, ifdtool, cbfstool) are recorded as
skipped instead of being installed or emulated.
"""

import argparse
import json
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib


def run(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


def make_mbr():
    image = bytearray(4096)
    image[446] = 0x80
    image[446 + 4] = 0x83
    struct.pack_into("<I", image, 446 + 8, 1)
    struct.pack_into("<I", image, 446 + 12, 2)
    image[462 + 4] = 0x07
    struct.pack_into("<I", image, 462 + 8, 3)
    struct.pack_into("<I", image, 462 + 12, 2)
    image[510:512] = b"\x55\xAA"
    return bytes(image)


def write_gpt_header(buf, off, current, alternate, entries_lba, entry_crc):
    header = bytearray(92)
    header[0:8] = b"EFI PART"
    struct.pack_into("<I", header, 8, 0x00010000)
    struct.pack_into("<I", header, 12, 92)
    struct.pack_into("<Q", header, 24, current)
    struct.pack_into("<Q", header, 32, alternate)
    struct.pack_into("<Q", header, 40, 34)
    struct.pack_into("<Q", header, 48, 62)
    header[56:72] = bytes(range(0x10, 0x20))
    struct.pack_into("<Q", header, 72, entries_lba)
    struct.pack_into("<I", header, 80, 4)
    struct.pack_into("<I", header, 84, 128)
    struct.pack_into("<I", header, 88, entry_crc)
    struct.pack_into("<I", header, 16, zlib.crc32(header) & 0xFFFFFFFF)
    buf[off:off + 92] = header


def make_gpt():
    image = bytearray(64 * 512)
    image[446 + 4] = 0xEE
    struct.pack_into("<I", image, 446 + 8, 1)
    struct.pack_into("<I", image, 446 + 12, 63)
    image[510:512] = b"\x55\xAA"
    entries = bytearray(4 * 128)
    entries[0:16] = bytes(range(1, 17))
    entries[16:32] = bytes(range(33, 49))
    struct.pack_into("<Q", entries, 32, 34)
    struct.pack_into("<Q", entries, 40, 40)
    name = "EFI System".encode("utf-16le")
    entries[56:56 + len(name)] = name
    entries[128:144] = bytes(range(65, 81))
    entries[144:160] = bytes(range(97, 113))
    struct.pack_into("<Q", entries, 128 + 32, 41)
    struct.pack_into("<Q", entries, 128 + 40, 50)
    name2 = "Data".encode("utf-16le")
    entries[128 + 56:128 + 56 + len(name2)] = name2
    entry_crc = zlib.crc32(entries) & 0xFFFFFFFF
    image[2 * 512:2 * 512 + len(entries)] = entries
    write_gpt_header(image, 512, 1, 63, 2, entry_crc)
    write_gpt_header(image, 63 * 512, 63, 1, 2, entry_crc)
    return bytes(image)


def check_elf(cli, fixture):
    checks = []
    if not fixture.is_file():
        return [{"name": "elf", "status": "skipped", "reason": "fixture missing"}]
    rc, out, err = run([cli, "exe-profile", "--json", str(fixture)])
    if rc != 0:
        return [{"name": "elf", "status": "failed", "reason": f"cli exit {rc}: {err[:200]}"}]
    ours = json.loads(out)["executable"]
    rc, out, err = run(["readelf", "-h", str(fixture)])
    if rc != 0:
        return [{"name": "elf", "status": "skipped", "reason": "readelf unavailable"}]
    text = out
    expected = {
        "class": "ELF64" if "Class:                             ELF64" in text else "ELF32",
        "data": "little" if "little endian" in text else "big",
        "entry": None,
        "machine": "x86-64" if "Advanced Micro Devices X86-64" in text else None,
    }
    for line in text.splitlines():
        if "Entry point address:" in line:
            expected["entry"] = "0x" + line.split(":", 1)[1].strip().lower().replace("0x", "")
    checks.append({
        "name": "elf.header",
        "status": "passed" if (ours.get("format") == expected["class"] and ours.get("endianness") == expected["data"]
                               and (expected["entry"] is None or int(ours.get("entryPoint", "0"), 16) == int(expected["entry"], 16))
                               and (expected["machine"] is None or expected["machine"].lower() in ours.get("arch", "").lower())) else "failed",
        "tool": "readelf",
        "observed": {"class": expected["class"], "endianness": expected["data"], "entry": expected["entry"], "machine": expected["machine"]},
        "parsed": {"format": ours.get("format"), "endianness": ours.get("endianness"), "entryPoint": ours.get("entryPoint"), "arch": ours.get("arch")},
    })
    rc, out, err = run(["file", "-b", str(fixture)])
    if rc == 0:
        checks.append({"name": "elf.file", "status": "passed" if "ELF 64-bit" in out and "x86-64" in out else "failed",
                       "tool": "file", "observed": out.strip(), "parsed": {"format": ours.get("format"), "arch": ours.get("arch")}})
    return checks


def cli_research(cli, path):
    rc, out, err = run([cli, "embedded-research", "--json", str(path)])
    if rc != 0:
        raise RuntimeError(f"cli exit {rc}: {err[:300]}")
    return json.loads(out)["result"]


def format_primary(cli, path):
    rc, out, err = run([cli, "formats", "--json", str(path)])
    if rc != 0:
        raise RuntimeError(f"formats exit {rc}: {err[:300]}")
    return json.loads(out)["primary"]


def check_partition(cli, tmp, kind):
    checks = []
    image = make_mbr() if kind == "mbr" else make_gpt()
    path = tmp / f"fixture-{kind}.img"
    path.write_bytes(image)
    result = cli_research(cli, path)
    table = next((t for t in result.get("partitionTables", []) if t.get("scheme") == kind), None)
    if table is None:
        return [{"name": f"{kind}.parse", "status": "failed", "reason": "no partition table parsed"}]
    rc, out, err = run(["sfdisk", "--json", str(path)])
    if rc != 0:
        checks.append({"name": f"{kind}.sfdisk", "status": "skipped", "reason": "sfdisk unavailable or refused file"})
        return checks
    sf = json.loads(out).get("partitiontable", {})
    sf_parts = [p for p in sf.get("partitions", []) if p]
    our_parts = [p for p in table.get("partitions", []) if p.get("used")]
    our_name = lambda p: p.get("name", "") if kind == "gpt" else ""
    sf_name = lambda p: p.get("name", "") if kind == "gpt" else p.get("name", "")
    ours_norm = sorted((int(p["startLba"]), int(p["sectorCount"]), our_name(p)) for p in our_parts)
    sf_norm = sorted((int(p.get("start", 0)), int(p.get("size", 0)), sf_name(p)) for p in sf_parts)
    checks.append({
        "name": f"{kind}.geometry",
        "status": "passed" if ours_norm == sf_norm else "failed",
        "tool": "sfdisk",
        "observed": [{"start": s, "sectors": n, "name": nm} for s, n, nm in sf_norm],
        "parsed": [{"start": s, "sectors": n, "name": nm} for s, n, nm in ours_norm],
    })
    primary = format_primary(cli, path)
    rc, out, err = run(["file", "-b", str(path)])
    if rc == 0:
        ours_fmt = primary.get("id")
        if kind == "gpt" and "GPT" not in out and "GUID Partition Table" not in out:
            checks.append({"name": f"{kind}.detection", "status": "skipped",
                           "reason": "local file(1) did not identify GPT behind the protective MBR; geometry validated with sfdisk instead"})
        else:
            expected_fmt = "partition.gpt" if kind == "gpt" else "partition.mbr"
            checks.append({"name": f"{kind}.detection", "status": "passed" if ours_fmt == expected_fmt else "failed",
                           "tool": "file", "observed": out.strip()[:200], "parsed": {"primary": ours_fmt}, "expected": expected_fmt})
    return checks


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--firmware-scope", required=True)
    parser.add_argument("--fixture-dir", default="tests/fixtures")
    parser.add_argument("--output")
    args = parser.parse_args()
    cli = str(pathlib.Path(args.firmware_scope).resolve())
    fixtures = pathlib.Path(args.fixture_dir).resolve()
    checks = []
    availability = {name: shutil.which(name) for name in ["readelf", "sfdisk", "file", "dtc", "ifdtool", "cbfstool"]}
    checks.extend(check_elf(cli, fixtures / "embedded" / "elf-sample.bin"))
    with tempfile.TemporaryDirectory(prefix="fs-crosscheck-") as td:
        tmp = pathlib.Path(td)
        checks.extend(check_partition(cli, tmp, "mbr"))
        checks.extend(check_partition(cli, tmp, "gpt"))
    # SquashFS fixture detection cross-check with `file`.
    sq = fixtures / "embedded" / "fixture.sqfs"
    if sq.is_file() and availability.get("file"):
        primary = format_primary(cli, sq)
        rc, out, err = run(["file", "-b", str(sq)])
        checks.append({"name": "squashfs.detection", "status": "passed" if primary.get("id") == "filesystem.squashfs" and "Squashfs" in out else "failed",
                       "tool": "file", "observed": out.strip()[:200], "parsed": {"primary": primary.get("id")}})
    for tool, reason in [
        ("dtc", "FDT semantic checks are covered by unit/fuzz tests; dtc is not installed"),
        ("ifdtool", "Intel IFD checks are covered by unit fixtures; ifdtool is not installed"),
        ("cbfstool", "CBFS checks are covered by unit fixtures; cbfstool is not installed"),
    ]:
        if not availability.get(tool):
            checks.append({"name": f"{tool}.acceptance", "status": "skipped", "reason": reason})
        else:
            checks.append({"name": f"{tool}.acceptance", "status": "skipped", "reason": "tool present but optional adapter is not part of this local cross-check"})
    failed = [c for c in checks if c["status"] == "failed"]
    report = {
        "schema": "firmwarescope.embedded-crosscheck.v1",
        "ok": not failed and any(c["status"] == "passed" for c in checks),
        "tools": availability,
        "checks": checks,
        "passed": len([c for c in checks if c["status"] == "passed"]),
        "failed": len(failed),
        "skipped": len([c for c in checks if c["status"] == "skipped"]),
        "limitations": "External tools validate only their domain on synthetic files or repository fixtures; unavailable tools (dtc/ifdtool/cbfstool) are recorded as skipped.",
    }
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        pathlib.Path(args.output).write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
