#!/usr/bin/env python3
"""Localization regression check for the Romanian Qt translation catalog."""

import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

PLACEHOLDER_RE = re.compile(r"%[0-9]+")
QML_CALL_RE = re.compile(r"\bqsTr\s*\(\s*(\"(?:\\.|[^\"\\])*\")")
CPP_CALL_RE = re.compile(r"\b(?:tr[A-Z][A-Za-z0-9_]*|tr)\s*\(\s*(\"(?:\\.|[^\"\\])*\")")
CPP_TRANSLATE_RE = re.compile(r"QCoreApplication::translate\s*\(\s*\"(?:\\.|[^\"\\])*\"\s*,\s*(\"(?:\\.|[^\"\\])*\")")

# Free functions wrapping QCoreApplication::translate with a fixed context, for example
# `QString trLab(const char *text) { return QCoreApplication::translate("Lab", text); }`.
HELPER_RE = re.compile(
    r"QString\s+((?:tr\w*|aqtr))\s*\(\s*const\s+char\s*\*[^)]*\)\s*\{\s*return\s+"
    r"QCoreApplication::translate\(\s*\"([^\"]+)\""
)
INCLUDE_RE = re.compile(r"^#include \"([^\"]+)\"", re.M)
LITERAL = r"((?:\"(?:\\.|[^\"\\])*\"\s*)+)"
TRANSLATE_CONTEXT_RE = re.compile(r"QCoreApplication::translate\(\s*\"([^\"]+)\"\s*,\s*" + LITERAL)
QML_CONTEXT_RE = re.compile(r"\bqsTr\(\s*" + LITERAL)
SINGLE_LITERAL_RE = re.compile(r"\"(?:\\.|[^\"\\])*\"")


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


def join_literals(raw: str) -> str:
    return "".join(decode_literal(part) for part in SINGLE_LITERAL_RE.findall(raw))


def extract_context_strings(root_dir: pathlib.Path) -> dict[tuple[str, str], str]:
    """Map every (context, source) pair looked up at run time to the file that uses it.

    Qt matches translations by context, so a string stored under another context is shown
    untranslated even though its text is present in the catalog.
    """
    found: dict[tuple[str, str], str] = {}

    def add(context: str, source: str, path: pathlib.Path) -> None:
        if source:
            found.setdefault((context, source), str(path.relative_to(root_dir)))

    src_dir = root_dir / "src"
    texts = {
        path: path.read_text(encoding="utf-8", errors="replace")
        for path in sorted(src_dir.rglob("*"))
        if path.suffix in (".cpp", ".h")
    }
    # Helpers defined in a header are also available to every file that includes it.
    header_helpers = {
        path.relative_to(src_dir).as_posix(): dict(HELPER_RE.findall(text))
        for path, text in texts.items()
        if path.suffix == ".h"
    }
    for path, text in texts.items():
        for match in TRANSLATE_CONTEXT_RE.finditer(text):
            add(match.group(1), join_literals(match.group(2)), path)
        helpers: dict[str, str] = {}
        for header in INCLUDE_RE.findall(text):
            helpers.update(header_helpers.get(header, {}))
        helpers.update(HELPER_RE.findall(text))
        for name, context in helpers.items():
            for match in re.finditer(r"(?<![\w:.>])" + re.escape(name) + r"\(\s*" + LITERAL, text):
                add(context, join_literals(match.group(1)), path)
    for path in sorted((root_dir / "qml").rglob("*.qml")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in QML_CONTEXT_RE.finditer(text):
            add(path.stem, join_literals(match.group(1)), path)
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
    catalog_pairs: set[tuple[str, str]] = set()
    for context in root.findall("context"):
        cname = context.findtext("name") or ""
        for message in context.findall("message"):
            total += 1
            source = message.findtext("source") or ""
            catalog_sources.add(source)
            catalog_pairs.add((cname, source))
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
    misplaced = sorted(
        (path, context, source)
        for (context, source), path in extract_context_strings(repo_root).items()
        if source in catalog_sources and (context, source) not in catalog_pairs
    )
    for path, context, source in misplaced[:40]:
        errors.append(f"translation exists only outside context {context!r} ({path}): {source[:80]!r}")
    if len(misplaced) > 40:
        errors.append(f"... {len(misplaced) - 40} more translation(s) stored under another context")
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
