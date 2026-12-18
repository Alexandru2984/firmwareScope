#!/usr/bin/env python3
"""Localization regression check for the Romanian Qt translation catalog."""

import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

PLACEHOLDER_RE = re.compile(r"%[0-9]+")
QML_CALL_RE = re.compile(r"\bqsTr\s*\(\s*(\"(?:\\.|[^\"\\])*\")")
CPP_CALL_RE = re.compile(r"\b(?:trApp|trDoc|trText|trTool|trComp|trSec|trSem|trAml|trApp|tr|trEmbedded|trFs|trExtract|trElf|trEmb|trCrypto|trExec|trDeps|trBundle)\s*\(\s*(\"(?:\\.|[^\"\\])*\")")
CPP_TRANSLATE_RE = re.compile(r"QCoreApplication::translate\s*\(\s*\"(?:\\.|[^\"\\])*\"\s*,\s*(\"(?:\\.|[^\"\\])*\")")


def decode_literal(raw: str) -> str:
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        # Conservative fallback for C-style escapes not accepted by JSON.
        return bytes(raw[1:-1], "utf-8").decode("unicode_escape")


def extract_source_strings(root_dir: pathlib.Path) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for base, patterns in (("qml", (QML_CALL_RE,)), ("src", (CPP_CALL_RE, CPP_TRANSLATE_RE))):
        base_dir = root_dir / base
        if not base_dir.is_dir():
            continue
        for path in sorted(base_dir.rglob("*")):
            if path.suffix not in (".qml", ".cpp", ".h"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for regex in patterns:
                for match in regex.finditer(text):
                    literal = decode_literal(match.group(1))
                    if not literal:
                        continue
                    entries = found.setdefault(literal, [])
                    rel = str(path.relative_to(root_dir))
                    if rel not in entries:
                        entries.append(rel)
    return found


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
    catalog_sources: set[str] = set()
    for context in root.findall("context"):
        cname = context.findtext("name") or ""
        for message in context.findall("message"):
            total += 1
            source = message.findtext("source") or ""
            catalog_sources.add(source)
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
    repo_root = ts_path.resolve().parent.parent
    extracted = extract_source_strings(repo_root)
    missing_sources = sorted(source for source in extracted if source not in catalog_sources)
    for source in missing_sources[:40]:
        files = ", ".join(extracted[source][:3])
        errors.append(f"untranslated source string not present in catalog ({files}): {source[:80]!r}")
    if len(missing_sources) > 40:
        errors.append(f"... {len(missing_sources) - 40} more source string(s) missing from catalog")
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
