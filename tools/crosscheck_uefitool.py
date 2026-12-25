#!/usr/bin/env python3
"""Compare FirmwareScope inspect JSON with a UEFITool NE text report.

Takes only local paths supplied by the caller. Compares parsed firmware-volume, FFS file and
section counts, the non-padding FFS file GUID multiset and section-type histograms. Exits 0
when all compared structures match, 1 on a mismatch and 2 on invalid input.
"""

import argparse
import collections
import json
import pathlib
import re
import sys

LABEL_TO_SECTION_TYPE = {
    "UI": "0x15",
    "Version": "0x14",
    "PE32 image": "0x10",
    "DXE dependency": "0x13",
    "Raw": "0x19",
    "PEI dependency": "0x1b",
    "TE image": "0x12",
    "MM dependency": "0x1c",
    "GUID defined": "0x02",
    "Freeform subtype GUID": "0x18",
    "Volume image": "0x17",
    "Compressed": "0x01",
}


def parse_uefitool(report_path):
    volumes = 0
    files = 0
    file_guids = collections.Counter()
    section_types = collections.Counter()
    with open(report_path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.startswith(" "):
                continue
            parts = [part.strip() for part in line.split("|")]
            if len(parts) < 6:
                continue
            kind, subtype = parts[0], parts[1]
            if kind == "Volume":
                volumes += 1
            elif kind == "File":
                files += 1
                match = re.search(
                    r"([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})",
                    parts[-1] if len(parts) == 6 else " | ".join(parts[5:]),
                )
                if match:
                    file_guids[match.group(1)] += 1
            elif kind == "Section":
                section_types[LABEL_TO_SECTION_TYPE.get(subtype, "?" + subtype)] += 1
    return volumes, files, file_guids, section_types


def parse_firmwarescope(inspect_path):
    data = json.loads(pathlib.Path(inspect_path).read_text(encoding="utf-8"))
    nodes = data.get("nodes", [])
    volumes = sum(1 for node in nodes if node.get("typeKey") == "firmware-volume")
    file_nodes = [node for node in nodes if node.get("typeKey") == "file"]
    padding_guid = "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"
    file_guids = collections.Counter(
        (node.get("guid") or "").upper()
        for node in file_nodes
        if (node.get("guid") or "").upper() not in ("", padding_guid)
    )
    section_types = collections.Counter()
    for node in nodes:
        if node.get("typeKey") in ("section", "compressed-section", "guid-defined-section"):
            match = re.search(r"Section type (0x[0-9a-f]+)", node.get("attributesText", ""))
            section_types[match.group(1) if match else "?"] += 1
    return volumes, len(file_nodes), file_guids, section_types


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inspect", required=True, help="FirmwareScope inspect --json output")
    parser.add_argument("--uefitool-report", required=True, help="UEFITool NE report text output")
    parser.add_argument("--json-out", help="write comparison JSON to this path")
    args = parser.parse_args()
    try:
        our_volumes, our_files, our_guids, our_sections = parse_firmwarescope(args.inspect)
        ut_volumes, ut_files, ut_guids, ut_sections = parse_uefitool(args.uefitool_report)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result = {
        "volumes": {"ours": our_volumes, "uefitool": ut_volumes, "match": our_volumes == ut_volumes},
        "files": {"ours": our_files, "uefitool": ut_files, "match": our_files == ut_files},
        "fileGuidMultisetMatch": our_guids == ut_guids,
        "fileGuidOursOnly": dict(our_guids - ut_guids),
        "fileGuidUefitoolOnly": dict(ut_guids - our_guids),
        "sections": {
            "ours": sum(our_sections.values()),
            "uefitool": sum(ut_sections.values()),
            "match": our_sections == ut_sections,
        },
        "sectionTypeOursOnly": dict(our_sections - ut_sections),
        "sectionTypeUefitoolOnly": dict(ut_sections - our_sections),
    }
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    print(text, end="")
    if args.json_out:
        pathlib.Path(args.json_out).write_text(text, encoding="utf-8")
    ok = (
        result["volumes"]["match"]
        and result["files"]["match"]
        and result["fileGuidMultisetMatch"]
        and result["sections"]["match"]
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
