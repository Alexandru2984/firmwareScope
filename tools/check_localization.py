#!/usr/bin/env python3
"""Localization regression check for the Romanian Qt translation catalog."""

import pathlib
import re
import sys
import xml.etree.ElementTree as ET

PLACEHOLDER_RE = re.compile(r"%[0-9]+")


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_localization.py <catalog.ts> <catalog.qm>", file=sys.stderr)
        return 2
    ts_path = pathlib.Path(sys.argv[1])
    qm_path = pathlib.Path(sys.argv[2])
    errors: list[str] = []
    if not ts_path.is_file():
        print(f"missing translation source: {ts_path}", file=sys.stderr)
        return 1
    if not qm_path.is_file() or qm_path.stat().st_size == 0:
        errors.append(f"missing or empty compiled catalog: {qm_path}")
    root = ET.parse(ts_path).getroot()
    if root.attrib.get("language") != "ro_RO":
        errors.append(f"unexpected catalog language: {root.attrib.get('language')}")
    total = 0
    for context in root.findall("context"):
        cname = context.findtext("name") or ""
        for message in context.findall("message"):
            total += 1
            source = message.findtext("source") or ""
            translation = message.find("translation")
            if translation is None:
                errors.append(f"{cname}: missing translation element for {source[:60]!r}")
                continue
            if translation.attrib.get("type") == "unfinished":
                errors.append(f"{cname}: unfinished translation for {source[:60]!r}")
                continue
            text = translation.text or ""
            if source and not text.strip():
                errors.append(f"{cname}: empty translation for {source[:60]!r}")
                continue
            if sorted(PLACEHOLDER_RE.findall(source)) != sorted(PLACEHOLDER_RE.findall(text)):
                errors.append(f"{cname}: placeholder mismatch for {source[:60]!r}")
            if source.count("\n") != text.count("\n"):
                errors.append(f"{cname}: newline structure mismatch for {source[:60]!r}")
    if total == 0:
        errors.append("catalog contains no messages")
    if errors:
        for error in errors[:40]:
            print(error, file=sys.stderr)
        if len(errors) > 40:
            print(f"... {len(errors) - 40} more error(s)", file=sys.stderr)
        return 1
    print(f"localization OK: {total} messages complete, placeholders/newlines preserved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
