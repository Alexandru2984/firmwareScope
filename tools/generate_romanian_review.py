#!/usr/bin/env python3
"""Generate a prioritized owner-facing Romanian localization review table from the TS catalog.

The output is a local review aid only: every row starts as 'unreviewed', no machine
translation is marked accepted, and the source TS file is never modified.
"""
import argparse
import csv
import json
import pathlib
import re
import xml.etree.ElementTree as ET


PRIORITY_SOURCES = {
    "Graph",
    "Case bundle observation document does not match its canonical representation.",
    "Converted legacy document exceeds its size limit.",
    "Legacy field '%1' must be a JSON array.",
    "Legacy field '%1' must be a JSON object.",
    "Legacy numeric field '%1' must be a finite number.",
    "Legacy qmpEvents entries must be strings or objects with a string event field.",
    "Required legacy field is missing.",
}

GROUPS = [
    ("onboarding_navigation", "First-run onboarding, demo workspace, navigation and workspace hints",
     r"onboard|welcome|demo|synthetic|navigat|workspace|page|back|forward|search|filter|sidebar|inspector|dock|tab|settings|language|român|theme"),
    ("destructive_warnings", "Destructive, cancel, overwrite and removal warnings",
     r"delete|delet|remove|remov|reset|overwrite|refus|erase|discard|clobber|cancel|destroy|close|clear|wipe|drop|prune|truncat|stop|abort|overwrite"),
    ("trust_verification", "Trust, signatures, integrity and verification states",
     r"trust|signature|signer|verif|integrity|checksum|tamper|valid|invalid|untrust|unknown|confirm|reject|endorse|evidence|available|unavailable"),
    ("error_diagnostics", "Errors, failures, limits and diagnostics",
     r"error|fail|cannot|can't|unable|missing|unsupported|reject|diagnostic|warning|malformed|corrupt|exceed|too large|out of|no .* available|not found"),
    ("firmware_analysis", "Firmware, UEFI, ACPI and executable analysis terminology",
     r"firmware|volume|ffs|section|guid|acpi|aml|dsdt|ssdt|madt|fadt|smbios|decompres|parser|entropy|disassembl|capstone|executable|pe32|te image|elf|component|sbom|package|certificate|dependency|depex|hex|string|embedded|filesystem|squashfs|cramfs|initrd|kernel"),
    ("virtual_lab", "Isolated virtual laboratory, QEMU/OVMF and campaign restrictions",
     r"virtual|qemu|ovmf|guest|isolat|laborator|campaign|experiment|seccomp|passthrough|network|usb|share|trust-user|firmware variables|tcg|kvm|sandbox|nvdimm"),
    ("investigation_forensics", "Investigation cases, evidence, hypotheses, findings and reports",
     r"investigation|case|hypothes|finding|bundle|provenance|domain|discrepanc|timeline|forensic|timeline|analyst|redacted observation|change impact|platform comparison|report|revision|graph"),
    ("privacy_redaction", "Privacy, redaction, secrets, credentials and loopback AI boundaries",
     r"privacy|redact|secret|credential|private|sensitive|hostname|serial|nvram|upload|loopback|network|endpoint|api key|token|ai |assistant|model|prompt"),
    ("backup_restore", "Workspace health, metadata-only backup, verification and restore",
     r"backup|restore|snapshot|health|migrat|schema|restore|manifest|destination|staging|staging|temporary|database|corrupt"),
]

CONTEXT_LOCATION = {
    "AcpiPage": "qml/pages/AcpiPage.qml", "AssistantPage": "qml/pages/AssistantPage.qml",
    "ComparePage": "qml/pages/ComparePage.qml", "DisassemblyPage": "qml/pages/DisassemblyPage.qml",
    "EntropyPage": "qml/pages/EntropyPage.qml", "ExecutablesPage": "qml/pages/ExecutablesPage.qml",
    "ExplorerPage": "qml/pages/ExplorerPage.qml", "GhidraPage": "qml/pages/GhidraPage.qml",
    "GraphPage": "qml/pages/GraphPage.qml", "HexPage": "qml/pages/HexPage.qml",
    "InspectorPanel": "qml/components/InspectorPanel.qml", "KnowledgePage": "qml/pages/KnowledgePage.qml",
    "Main": "qml/Main.qml", "OverviewPage": "qml/pages/OverviewPage.qml",
    "RelationshipPage": "qml/pages/RelationshipPage.qml", "ReportsPage": "qml/pages/ReportsPage.qml",
    "SecurityPage": "qml/pages/SecurityPage.qml", "SettingsPage": "qml/pages/SettingsPage.qml",
    "StringsPage": "qml/pages/StringsPage.qml", "LabPage": "qml/pages/LabPage.qml",
    "ResearchPage": "qml/pages/ResearchPage.qml", "InvestigationPage": "qml/pages/InvestigationPage.qml",
    "DevelopmentPage": "qml/pages/DevelopmentPage.qml",
}

PLACEHOLDER_RE = re.compile(r"%(?:\d+|[n%])|\{[A-Za-z0-9_:]+\}|</?[A-Za-z][^>]*>")


def placeholders(text):
    return sorted(set(PLACEHOLDER_RE.findall(text or "")))


def group_for(context, source):
    hay = f"{context} {source}".lower()
    for key, _title, pattern in GROUPS:
        if re.search(pattern, hay, re.I):
            return key
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--catalog", default="translations/firmwareScope_ro.ts")
    ap.add_argument("--csv-output", default=".artifacts/rc3/romanian-review-rc3.csv")
    ap.add_argument("--summary-output", default=".artifacts/rc3/romanian-review-rc3-summary.json")
    ap.add_argument("--per-group", type=int, default=45)
    args = ap.parse_args()
    root = ET.parse(args.catalog).getroot()
    title_map = {key: title for key, title, _ in GROUPS}
    grouped = {key: [] for key, _, _ in GROUPS}
    total_messages = 0
    missing_translation = 0
    for ctx in root.findall("context"):
        cname = (ctx.findtext("name") or "").strip()
        for msg in ctx.findall("message"):
            total_messages += 1
            source = msg.findtext("source") or ""
            tr_el = msg.find("translation")
            translation = (tr_el.text or "") if tr_el is not None else ""
            if tr_el is not None and tr_el.attrib.get("type") in ("unfinished", "obsolete", "vanished"):
                missing_translation += 1
            group = group_for(cname, source)
            if not group:
                continue
            grouped[group].append({
                "priority_group": group,
                "group_title": title_map[group],
                "context": cname,
                "ui_location": CONTEXT_LOCATION.get(cname, cname),
                "source_en": source,
                "translation_ro": translation,
                "placeholders": " ".join(placeholders(source)),
                "review_status": "unreviewed",
                "owner_suggestion": "",
            })
    rows = []
    counts = {}
    for key, title, _ in GROUPS:
        items = sorted(grouped[key], key=lambda r: (0 if r["source_en"] in PRIORITY_SOURCES else 1, r["context"], r["source_en"]))
        counts[key] = {"title": title, "matched": len(items), "included": min(len(items), max(1, args.per_group))}
        rows.extend(items[:max(1, args.per_group)])
    for i, row in enumerate(rows, 1):
        row["review_id"] = f"RO-RC3-{i:04d}"
    csv_path = pathlib.Path(args.csv_output)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    fields = ["review_id", "priority_group", "group_title", "context", "ui_location", "source_en",
              "translation_ro", "placeholders", "review_status", "owner_suggestion"]
    with csv_path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    summary = {
        "schema": "firmwarescope.romanian-review-guide.v1",
        "catalog": args.catalog,
        "totalCatalogMessages": total_messages,
        "unfinishedOrObsoleteTranslations": missing_translation,
        "reviewStatus": "unreviewed-by-native-speaker",
        "note": "Machine-assisted Romanian translations are structurally validated but not linguistically approved. Every row is deliberately marked unreviewed; reviewer edits belong in owner_suggestion or directly in the TS catalog followed by lrelease and check_localization.py.",
        "csvOutput": str(csv_path),
        "includedRows": len(rows),
        "groups": counts,
    }
    summary_path = pathlib.Path(args.summary_output)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
