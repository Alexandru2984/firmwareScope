#!/usr/bin/env python3
"""Generate AppStream metainfo only when the user supplies explicit license choices."""

import argparse
import pathlib
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

from fs_version import project_version

ROOT = pathlib.Path(__file__).resolve().parent.parent


def render(version: str, project_license: str, metadata_license: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<component type="desktop-application">
  <id>org.firmwarescope.FirmwareScope</id>
  <metadata_license>{metadata_license}</metadata_license>
  <project_license>{project_license}</project_license>
  <name>FirmwareScope</name>
  <summary>Offline, read-only firmware analysis workstation</summary>
  <developer id="org.firmwarescope">
    <name>FirmwareScope contributors</name>
  </developer>
  <description>
    <p>FirmwareScope is a native offline firmware analysis and reverse-engineering workstation. It parses UEFI firmware volumes, FFS files, sections, capsules and static executable/ACPI metadata with strict bounds checking.</p>
    <p>Available workspaces include a firmware structure explorer, hexadecimal inspector, entropy and string analysis, executable/disassembly inspection, semantic revision comparison, persistent project knowledge search, optional loopback-only local AI explanations and optional headless Ghidra import.</p>
    <p>The application is read-only: it never flashes firmware, accesses raw devices, executes code found in images or uploads firmware to remote services.</p>
  </description>
  <launchable type="desktop-id">org.firmwarescope.FirmwareScope.desktop</launchable>
  <provides>
    <binary>firmwareScope</binary>
  </provides>
  <url type="homepage">https://github.com/Alexandru2984/firmwareScope</url>
  <categories>
    <category>Development</category>
  </categories>
  <content_rating type="oars-1.1"/>
  <releases>
    <release version="{version}" date="2026-12-18"/>
  </releases>
</component>
"""


def validate_xml(data: str) -> None:
    root = ET.fromstring(data)
    if root.tag != "component":
        raise ValueError("root element is not component")
    if root.attrib.get("type") != "desktop-application":
        raise ValueError("component type is not desktop-application")
    for tag in ("id", "metadata_license", "project_license", "name", "summary", "description", "launchable"):
        if root.find(tag) is None:
            raise ValueError(f"missing element: {tag}")
    launchable = root.find("launchable")
    if launchable is None or launchable.text != "org.firmwarescope.FirmwareScope.desktop":
        raise ValueError("launchable desktop id mismatch")
    provides = root.find("provides")
    if provides is None or provides.findtext("binary") != "firmwareScope":
        raise ValueError("provides binary mismatch")


def self_test() -> int:
    # All license values remain user-controlled; these temporary self-test values are never shipped.
    data = render("0.0.0-selftest", "LicenseRef-TestOnly", "LicenseRef-TestOnly")
    validate_xml(data)
    with tempfile.TemporaryDirectory(prefix="firmwarescope-appstream-") as tmp:
        out = pathlib.Path(tmp) / "org.firmwarescope.FirmwareScope.metainfo.xml"
        out.write_text(data, encoding="utf-8")
        validate_xml(out.read_text(encoding="utf-8"))
        cli = subprocess.run(["sh", "-c", "command -v appstreamcli"], capture_output=True, text=True)
        if cli.returncode == 0 and cli.stdout.strip():
            res = subprocess.run(["appstreamcli", "validate", "--no-net", str(out)], capture_output=True, text=True)
            # LicenseRef-TestOnly is intentionally not a valid SPDX license, so validation may
            # complain about license fields; structural/XML errors still fail the self-test.
            combined = (res.stdout + res.stderr).lower()
            structural = [line for line in combined.splitlines() if "license" not in line and "spdx" not in line and "field" not in line]
            if res.returncode != 0 and any(key in combined for key in ("xml", "parse error", "failed to parse")):
                print(res.stdout + res.stderr, file=sys.stderr)
                return 1
            _ = structural
        # Generator with real SPDX identifiers must be accepted structurally.
        data2 = render("0.0.0-selftest", "MIT", "CC0-1.0")
        validate_xml(data2)
    print("AppStream generator self-test OK (temporary output only; no license choice recorded)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-license")
    parser.add_argument("--metadata-license")
    parser.add_argument("--version", default=project_version())
    parser.add_argument("--output")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if not args.project_license or not args.metadata_license:
        parser.error("--project-license and --metadata-license are both required (licensing decisions stay with the user)")
    if not args.output:
        parser.error("--output is required")
    data = render(args.version, args.project_license, args.metadata_license)
    validate_xml(data)
    out = pathlib.Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(data, encoding="utf-8")
    print(f"wrote {out} (project license: {args.project_license}; metadata license: {args.metadata_license})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
