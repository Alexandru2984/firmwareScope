#!/usr/bin/env python3
"""Cross-language Exchange Contract v1 conformance and differential harness.

Runs the FirmwareScope validator plus an optional explicit HardwareScope 0.10.x binary
on shared golden canonical vectors and conformance documents. Uses only explicit
process argument lists, bounded time/output and private temporary directories. Never
executes content from fixtures and never imports into an active application database.
"""
import argparse
import base64
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
CONFORMANCE = REPO / "tests" / "fixtures" / "interop" / "conformance"
MAX_OUTPUT = 4 * 1024 * 1024


def run_checked(cmd, env, timeout=30):
    proc = subprocess.run(cmd, env=env, capture_output=True, timeout=timeout)
    if len(proc.stdout) > MAX_OUTPUT or len(proc.stderr) > MAX_OUTPUT:
        return {"rc": proc.returncode, "stdout": "", "stderr": "output bound exceeded", "overflow": True}
    return {
        "rc": proc.returncode,
        "stdout": proc.stdout.decode("utf-8", "replace"),
        "stderr": proc.stderr.decode("utf-8", "replace"),
        "overflow": False,
    }


def parse_json_output(result):
    if result.get("overflow"):
        return None
    for text in (result.get("stdout", ""), result.get("stderr", "")):
        text = text.strip()
        if not text:
            continue
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pos = text.find("{")
            if pos >= 0:
                try:
                    return json.loads(text[pos:])
                except json.JSONDecodeError:
                    pass
    return None


def isolated_env(root, name):
    home = root / name
    for part in ("home", "cfg", "data", "cache"):
        (home / part).mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "HOME": str(home / "home"),
        "XDG_CONFIG_HOME": str(home / "cfg"),
        "XDG_DATA_HOME": str(home / "data"),
        "XDG_CACHE_HOME": str(home / "cache"),
        "XDG_RUNTIME_DIR": str(home / "cfg"),
        "QT_QPA_PLATFORM": "offscreen",
    })
    return env


def validate_fw(binary, path, env):
    result = run_checked([binary, "interop", "validate", str(path), "--json"], env)
    data = parse_json_output(result) or {}
    return {
        "rc": result["rc"],
        "valid": bool(data.get("ok")) and result["rc"] == 0,
        "documentType": data.get("documentType"),
        "fromLegacySchema": data.get("fromLegacySchema"),
        "digest": data.get("canonicalSha256"),
        "sourceCanonicalSha256": data.get("sourceCanonicalSha256"),
        "errorCodes": [d.get("code") for d in ((data.get("diagnostics") or {}).get("items") or []) if d.get("severity") == "error"],
        "warningCodes": [d.get("code") for d in ((data.get("diagnostics") or {}).get("items") or []) if d.get("severity") == "warning"],
    }


def validate_hs(binary, path, env):
    result = run_checked([binary, "exchange", "validate", str(path), "--json"], env)
    data = parse_json_output(result) or {}
    return {
        "rc": result["rc"],
        "valid": bool(data.get("valid")) and result["rc"] == 0,
        "digest": data.get("digest"),
        "errorCodes": [d.get("code") for d in (data.get("diagnostics") or []) if d.get("severity") == "error"],
        "warningCodes": [d.get("code") for d in (data.get("diagnostics") or []) if d.get("severity") == "warning"],
    }


def probe_document(raw_probe: bytes, base_text: str) -> bytes:
    marker = b"\n}"
    pos = base_text.rfind(marker.decode("ascii"))
    if pos < 0:
        raise ValueError("probe base template lacks closing brace")
    return base_text[:pos].encode("utf-8") + b',\n  "probe": ' + raw_probe + base_text[pos:].encode("utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--firmware-scope", default=str(REPO / "build/release/firmwareScope"))
    ap.add_argument("--hardwarescope-bin", default="")
    ap.add_argument("--output", default=str(REPO / ".artifacts/rc3/cross-language-conformance.json"))
    ap.add_argument("--timeout", type=int, default=20)
    args = ap.parse_args()
    fw = str(pathlib.Path(args.firmware_scope).resolve())
    if not pathlib.Path(fw).is_file():
        raise SystemExit("FirmwareScope binary not found")
    hs = str(pathlib.Path(args.hardwarescope_bin).resolve()) if args.hardwarescope_bin else ""
    if hs and not pathlib.Path(hs).is_file():
        raise SystemExit("HardwareScope binary not found")
    base = pathlib.Path("/tmp/opencode") if pathlib.Path("/tmp/opencode").is_dir() else None
    work = pathlib.Path(tempfile.mkdtemp(prefix="interop-conformance-", dir=str(base) if base else None))
    out_path = pathlib.Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "schema": "firmwarescope.interop-conformance-report.v1",
        "firmwareScopeBinary": {"path": fw, "sha256": __import__("hashlib").sha256(pathlib.Path(fw).read_bytes()).hexdigest()},
        "hardwareScope": {"available": False, "path": hs, "note": "not supplied; differential acceptance unavailable"},
        "canonicalVectors": {},
        "documentCases": {},
        "externalDifferentialMismatches": [],
        "ok": False,
    }
    env_fw = isolated_env(work, "fw")
    env_hs = isolated_env(work, "hs") if hs else None
    if hs:
        h = pathlib.Path(hs)
        report["hardwareScope"] = {
            "available": True, "path": hs,
            "sha256": __import__("hashlib").sha256(h.read_bytes()).hexdigest(),
            "version": (run_checked([hs, "--version"], env_hs)["stdout"] + run_checked([hs, "--version"], env_hs)["stderr"]).strip(),
        }
    try:
        vector_doc = json.loads((CONFORMANCE / "canonical-json-v1-vectors.json").read_text(encoding="utf-8"))
        template = (REPO / "tests/fixtures/interop/firmware_identity.json").read_text(encoding="utf-8")
        vectors = vector_doc.get("vectors") or []
        fw_failures = []
        v_rows = []
        for index, vector in enumerate(vectors):
            if "inputBase64" in vector:
                raw = base64.b64decode(vector["inputBase64"])
            else:
                raw = vector["inputJson"].encode("utf-8")
            doc_bytes = probe_document(raw, template)
            doc_path = work / f"vector-{index:03d}.json"
            doc_path.write_bytes(doc_bytes)
            fw_result = validate_fw(fw, doc_path, env_fw)
            expected_valid = vector["expectedStatus"] == "accepted"
            row = {
                "id": vector["id"],
                "category": vector.get("category"),
                "expectedStatus": vector["expectedStatus"],
                "firmwareScope": fw_result,
                "firmwareScopeMatchesExpected": fw_result["valid"] == expected_valid,
                "rustCurrent": None,
            }
            if fw_result["valid"] != expected_valid:
                fw_failures.append({"id": vector["id"], "expectedValid": expected_valid, "firmwareScope": fw_result})
            if hs:
                hs_result = validate_hs(hs, doc_path, env_hs)
                row["hardwareScope"] = hs_result
                row["acceptRejectAgree"] = fw_result["valid"] == hs_result["valid"]
                row["digestEqual"] = (fw_result["digest"] == hs_result["digest"]) if (fw_result["valid"] and hs_result["valid"]) else None
                if not row["acceptRejectAgree"] or (row["digestEqual"] is False):
                    report["externalDifferentialMismatches"].append({
                        "id": vector["id"], "kind": "canonical_vector",
                        "firmwareScopeValid": fw_result["valid"], "hardwareScopeValid": hs_result["valid"],
                        "firmwareScopeDigest": fw_result["digest"], "hardwareScopeDigest": hs_result["digest"],
                        "acceptedByContract": expected_valid,
                    })
            v_rows.append(row)
        report["canonicalVectors"] = {
            "count": len(vectors),
            "firmwareScopePassed": len(fw_failures) == 0,
            "failures": fw_failures,
            "vectors": v_rows,
        }
        case_doc = json.loads((CONFORMANCE / "exchange-document-cases.json").read_text(encoding="utf-8"))
        cases = case_doc.get("cases") or []
        c_failures = []
        c_rows = []
        for c in cases:
            path = CONFORMANCE / c["file"]
            path = (path.parent / c["file"]).resolve() if not path.is_file() else path.resolve()
            if not path.is_file():
                path = (CONFORMANCE / c["file"]).resolve()
            fw_result = validate_fw(fw, path, env_fw)
            expected_valid = bool(c["expectedValid"])
            ok = fw_result["valid"] == expected_valid
            if expected_valid:
                if c.get("documentType") and fw_result["documentType"] != c["documentType"]:
                    ok = False
                if c.get("expectedCanonicalSha256") and fw_result["digest"] != c["expectedCanonicalSha256"]:
                    ok = False
                if c.get("expectedSourceCanonicalSha256") and fw_result["sourceCanonicalSha256"] != c["expectedSourceCanonicalSha256"]:
                    ok = False
            else:
                for code in c.get("expectedErrorCodes") or []:
                    if code not in fw_result["errorCodes"]:
                        ok = False
            row = {"id": c["id"], "file": c["file"], "expectedValid": expected_valid,
                   "firmwareScope": fw_result, "firmwareScopeMatchesExpected": ok}
            if not ok:
                c_failures.append({"id": c["id"], "expected": c, "firmwareScope": fw_result})
            if hs:
                hs_result = validate_hs(hs, path, env_hs)
                row["hardwareScope"] = hs_result
                rust_match = hs_result["valid"] == expected_valid and (
                    not expected_valid or not c.get("expectedCanonicalSha256") or hs_result["digest"] == c["expectedCanonicalSha256"]
                )
                row["hardwareScopeMatchesExpected"] = rust_match
                if not rust_match:
                    report["externalDifferentialMismatches"].append({
                        "id": c["id"], "kind": "document_case",
                        "expectedValid": expected_valid, "expectedCanonicalSha256": c.get("expectedCanonicalSha256"),
                        "hardwareScope": hs_result, "firmwareScope": fw_result,
                        "note": (c.get("rustCurrent") or {}).get("note", ""),
                    })
            c_rows.append(row)
        report["documentCases"] = {
            "count": len(cases),
            "firmwareScopePassed": len(c_failures) == 0,
            "failures": c_failures,
            "cases": c_rows,
        }
        report["ok"] = len(fw_failures) == 0 and len(c_failures) == 0
        report["differentialStatus"] = (
            "unavailable" if not hs else ("compatible" if not report["externalDifferentialMismatches"] else "mismatches-recorded")
        )
        if hs:
            try:
                lp = subprocess.run(
                    ["git", "-C", str(REPO / "tests"), "rev-parse", "--is-inside-work-tree"],
                    capture_output=True, text=True, timeout=5)
                _ = lp
            except Exception:
                pass
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps({
            "ok": report["ok"],
            "canonicalVectors": {"count": len(vectors), "firmwareScopeFailures": len(fw_failures)},
            "documentCases": {"count": len(cases), "firmwareScopeFailures": len(c_failures)},
            "hardwareScopeAvailable": bool(hs),
            "differentialStatus": report["differentialStatus"],
            "externalDifferentialMismatches": [m["id"] for m in report["externalDifferentialMismatches"]],
            "output": str(out_path),
        }, indent=2))
        return 0 if report["ok"] else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
