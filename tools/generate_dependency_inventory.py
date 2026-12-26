#!/usr/bin/env python3
"""Generate a deterministic offline CycloneDX 1.5 dependency inventory for FirmwareScope.

Reads the curated direct dependency manifest and emits a BOM. Optional --binary runs `ldd`
and records discovered runtime dynamic library names only (no absolute local paths), with
coverage limitations stated explicitly. Never modifies sources, packages or external tools.
"""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys

from fs_version import project_version

REPO = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = REPO / "resources" / "dependency-inventory" / "direct-v1.json"


def load_manifest():
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if data.get("schema") != "firmwarescope.dependency-inventory.manifest.v1":
        raise ValueError("unsupported dependency manifest schema")
    comps = data.get("components")
    if not isinstance(comps, list) or not comps:
        raise ValueError("dependency manifest has no components")
    seen = set()
    for c in comps:
        for key in ("name", "version", "type", "role", "distribution", "license"):
            if not isinstance(c.get(key), str) or not c[key].strip():
                raise ValueError(f"component missing {key}")
        if c["name"] in seen:
            raise ValueError(f"duplicate component {c['name']}")
        seen.add(c["name"])
    return data


def ldd_runtime_libraries(binary):
    proc = subprocess.run(["ldd", binary], capture_output=True, text=True, timeout=60)
    names = set()
    if proc.returncode != 0:
        return [], f"ldd exited {proc.returncode}"
    for line in proc.stdout.splitlines():
        line = line.strip()
        m = re.match(r"([^\s]+)\s+=>\s+(\S+)\s+\(0x[0-9a-fA-F]+\)", line)
        if m:
            names.add(m.group(1))
            continue
        m = re.match(r"(/lib[^\s]+)\s+\(0x[0-9a-fA-F]+\)", line)
        if m:
            names.add(pathlib.Path(m.group(1)).name)
    return sorted(names), ""


def build_bom(binary=None, skip_manifest=False):
    data = load_manifest()
    version = project_version()
    components = []
    deps = []
    for idx, c in enumerate(data["components"], start=1):
        bom_ref = f"dep-{idx}"
        components.append({
            "type": c["type"],
            "bom-ref": bom_ref,
            "name": c["name"],
            "version": c["version"],
            "licenses": [{"license": {"name": c["license"]}}],
            "properties": [
                {"name": "firmwarescope:role", "value": c["role"]},
                {"name": "firmwarescope:distribution", "value": c["distribution"]},
                {"name": "firmwarescope:bundled", "value": "false"},
            ],
        })
        deps.append({"ref": bom_ref, "dependsOn": []})
    limitations = [
        "This BOM inventories direct build/runtime/optional dependencies from the curated local manifest and does not resolve every transitive package or transitive license.",
        "Optional QEMU, OVMF, EDK II source/BaseTools, ACPICA iasl, Ghidra, JDK, MinGW-w64 and Ollama/llama.cpp are external user-provided tools and are never bundled.",
        "FirmwareScope itself has no selected project license; no license decision is implied by this inventory.",
    ]
    runtime_declared = sum(1 for c in data["components"] if c["role"].startswith("required runtime"))
    props = [
        {"name": "firmwarescope:declaredComponents", "value": str(len(components))},
        {"name": "firmwarescope:requiredRuntimeDirectComponents", "value": str(runtime_declared)},
        {"name": "firmwarescope:manifestCoverage", "value": "direct dependencies only; curated; transitive unresolved"},
    ]
    if binary:
        libs, err = ldd_runtime_libraries(binary)
        props.append({"name": "firmwarescope:lddLibraryCount", "value": str(len(libs))})
        if err:
            limitations.append(f"Runtime ldd inspection failed: {err}")
        else:
            limitations.append("Runtime ldd names were observed for the local build only; system package versions and transitive relationships are not resolved by ldd.")
            props.append({"name": "firmwarescope:lddLibraryNames", "value": ",".join(libs)})
    serial_seed = json.dumps({"version": version, "components": [c["name"] for c in data["components"]]}, sort_keys=True).encode()
    serial = "urn:uuid:" + "-".join([hashlib.sha256(serial_seed).hexdigest()[:8], hashlib.sha256(serial_seed).hexdigest()[8:12], hashlib.sha256(serial_seed).hexdigest()[12:16], hashlib.sha256(serial_seed).hexdigest()[16:20], hashlib.sha256(serial_seed).hexdigest()[20:32]])
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-19T00:00:00Z",
            "tools": {"components": [{"type": "application", "name": "FirmwareScope dependency inventory generator", "version": version}]},
            "component": {
                "type": "application",
                "bom-ref": "firmwarescope-application",
                "name": "FirmwareScope",
                "version": version,
                "licenses": [{"license": {"name": "No project license selected; owner decision required"}}],
            },
            "properties": props,
        },
        "components": components,
        "dependencies": deps + [{"ref": "firmwarescope-application", "dependsOn": [d["ref"] for d in deps]}],
        "properties": [{"name": "firmwarescope:limitations", "value": " | ".join(limitations)}],
    }


def self_test():
    bom = build_bom(None, skip_manifest=True)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    assert len(bom["components"]) >= 15
    assert any(c["name"] == "Qt 6" for c in bom["components"])
    assert "No project license selected" in bom["metadata"]["component"]["licenses"][0]["license"]["name"]
    assert all(c["licenses"] and c["properties"] for c in bom["components"])
    print(f"dependency inventory self-test OK: {len(bom['components'])} direct components")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--binary", default="")
    ap.add_argument("--output", default="")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    bom = build_bom(args.binary or None)
    text = json.dumps(bom, indent=2) + "\n"
    if args.output:
        pathlib.Path(args.output).write_text(text, encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
