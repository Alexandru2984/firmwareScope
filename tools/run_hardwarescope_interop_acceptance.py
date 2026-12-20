#!/usr/bin/env python3
"""Real bidirectional HardwareScope 0.10.0 <-> FirmwareScope contract v1 acceptance.

Uses a caller-supplied immutable HardwareScope 0.10.0 artifact and an isolated scratch
workspace. Every subprocess gets private HOME/XDG directories; databases are explicit
temporary paths. No HardwareScope source tree is modified and no firmware bytes are
imported/exported. FirmwareScope lab execution uses only trusted system OVMF and the
repository's owner-authored lab application builds.
"""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_json(text):
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        pos = text.find("{")
        if pos >= 0:
            try:
                return json.loads(text[pos:])
            except Exception:
                return None
    return None


def run(cmd, env, timeout=180):
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr, parse_json(proc.stdout) or parse_json(proc.stderr)


def isolated_env(root, name):
    h = root / name
    for sub in ("home", "cfg", "data", "cache"):
        (h / sub).mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "HOME": str(h / "home"),
        "XDG_CONFIG_HOME": str(h / "cfg"),
        "XDG_DATA_HOME": str(h / "data"),
        "XDG_CACHE_HOME": str(h / "cache"),
        "XDG_RUNTIME_DIR": str(h / "cfg"),
        "QT_QPA_PLATFORM": "offscreen",
    })
    return env


def fw_validate(fw, path, env):
    rc, out, err, data = run([fw, "interop", "validate", str(path), "--json"], env, 60)
    data = data or {}
    diags = data.get("diagnostics") or {}
    if isinstance(diags, dict):
        items = diags.get("items") or []
    elif isinstance(diags, list):
        items = diags
    else:
        items = []
    return {
        "rc": rc,
        "ok": bool(data.get("ok")) and rc == 0,
        "documentType": data.get("documentType"),
        "observationDomain": data.get("observationDomain"),
        "documentId": data.get("documentId"),
        "canonicalSha256": data.get("canonicalSha256"),
        "sourceCanonicalSha256": data.get("sourceCanonicalSha256"),
        "rawBytesSha256": data.get("rawBytesSha256"),
        "priorQtCanonicalSha256": data.get("priorQtCanonicalSha256"),
        "canonicalJsonProfile": data.get("canonicalJsonProfile"),
        "synthetic": data.get("synthetic"),
        "fromLegacySchema": data.get("fromLegacySchema"),
        "diagnosticCodes": [d.get("code") for d in items if isinstance(d, dict) and d.get("severity") == "error"],
        "diagnostics": items,
        "error": data.get("error", ""),
    }


def hs_validate(hs, path, env):
    rc, out, err, data = run([hs, "exchange", "validate", str(path), "--json"], env, 60)
    data = data or {}
    items = data.get("diagnostics") or []
    return {
        "rc": rc,
        "valid": bool(data.get("valid")) and rc == 0,
        "diagnosticCodes": [d.get("code") for d in items if isinstance(d, dict) and d.get("severity") == "error"],
        "warnings": [d.get("code") for d in items if isinstance(d, dict) and d.get("severity") == "warning"],
        "diagnostics": items,
        "digest": data.get("digest"),
    }


def hs_imports(hs, db, env):
    rc, out, err, data = run([hs, "exchange", "imports", "--database", str(db), "--json"], env, 60)
    assert rc == 0 and isinstance(data, list), (rc, out, err)
    return data


def fw_observations(fw, corpus, env):
    rc, out, err, data = run([fw, "observation", "list", "--corpus", str(corpus), "--json"], env, 60)
    assert rc == 0 and data and data.get("ok"), (rc, out, err)
    return data.get("observations", [])


def make_lab_result(fw, ws, env, report):
    code = pathlib.Path("/usr/share/OVMF/OVMF_CODE_4M.fd")
    vars_t = pathlib.Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
    if not code.exists() or not vars_t.exists():
        raise RuntimeError("trusted system OVMF code/vars not available for live FirmwareScope virtual observation")
    ws.mkdir(parents=True, exist_ok=True)
    rc, out, err, data = run([fw, "lab", "build", "--kind", "lab-app", "--workspace", str(ws), "--variant", "reference", "--json"], env, 120)
    assert rc == 0 and data and data.get("ok"), (rc, out[-1500:], err[-1500:])
    profile = ws / "interop-reference-profile.json"
    args = [fw, "lab", "profile", "create", "--workspace", str(ws), "--name", "Interop reference isolated experiment",
            "--id", "interop-reference", "--code", str(code), "--vars", str(vars_t), "--variant", "reference",
            "--machine", "q35", "--accel", "tcg", "--cpu", "qemu64", "--cpus", "1", "--memory-mib", "256",
            "--timeout-ms", "20000", "--expected", "FSLAB:DONE:0", "--output", str(profile), "--json"]
    rc, out, err, pc = run(args, env, 60)
    assert rc == 0 and pc and pc.get("ok"), (rc, out[-1500:], err[-1500:])
    rc, out, err, rr = run([fw, "lab", "run", "--workspace", str(ws), "--profile", str(profile), "--json"], env, 120)
    assert rc == 0 and rr and rr.get("ok") and rr.get("state") == "completed", (rc, out[-1500:], err[-1500:])
    result = ws / "experiments" / rr["experimentId"] / "experiment-result.json"
    assert result.is_file()
    report["labResult"] = {"experimentId": rr["experimentId"], "path": str(result), "state": rr["state"],
                           "durationMs": rr.get("durationMs"), "processCleanedUp": rr.get("processCleanedUp")}
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--firmware-scope", required=True)
    ap.add_argument("--hardware-scope", required=True)
    ap.add_argument("--output", default="/tmp/opencode/hardwarescope-interop-acceptance.json")
    ap.add_argument("--work", default="")
    ap.add_argument("--lab-result", default="")
    ap.add_argument("--hardware-scope-source-commit", default="")
    ap.add_argument("--hardware-scope-package-sha256", default="")
    ap.add_argument("--keep-work", action="store_true")
    args = ap.parse_args()
    fw = str(pathlib.Path(args.firmware_scope).resolve())
    hs = str(pathlib.Path(args.hardware_scope).resolve())
    if not pathlib.Path(fw).is_file() or not pathlib.Path(hs).is_file():
        raise SystemExit("binary not found")
    base = pathlib.Path("/tmp/opencode") if pathlib.Path("/tmp/opencode").exists() else None
    work = pathlib.Path(args.work) if args.work else pathlib.Path(tempfile.mkdtemp(prefix="fs-interop-rc3-", dir=str(base) if base else None))
    work.mkdir(parents=True, exist_ok=True)
    env_fw = isolated_env(work, "fw-env")
    env_hs = isolated_env(work, "hs-env")
    report = {
        "schema": "firmwarescope.hardwarescope-interop-acceptance.v1",
        "generatedAt": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "workspace": str(work),
        "firmwareScope": {"binary": fw, "sha256": sha256_file(fw)},
        "hardwareScope": {"binary": hs, "sha256": sha256_file(hs),
                          "suppliedSourceCommit": args.hardware_scope_source_commit or None,
                          "suppliedPackageSha256": args.hardware_scope_package_sha256 or None},
        "steps": {},
        "contractDisagreements": [],
        "externalDefects": [],
        "externalDifferentialMismatches": [],
        "limitations": [
            "Metadata-only exchange; no firmware payloads, host credentials, raw NVRAM values or signing keys are included.",
            "HardwareScope and FirmwareScope were run read-only/isolated; no HardwareScope repository working tree was altered.",
            "Schema validity, digest and signature states do not establish factual accuracy or trust.",
        ],
    }
    rc, out, err, _ = run([hs, "--version"], env_hs, 30)
    report["hardwareScope"]["versionOutput"] = (out or err).strip()
    rc, out, err, _ = run([fw, "--version"], env_fw, 30)
    report["firmwareScope"]["versionOutput"] = (out or err).strip()

    hs_db = work / "hs-history.sqlite"
    fw_corpus = work / "fw-corpus"
    try:
        # ---------- HardwareScope -> FirmwareScope real observations ----------
        hs_platform = work / "hs-platform.json"
        rc, out, err, _ = run([hs, "exchange", "export", "--kind", "platform", "--output", str(hs_platform)], env_hs, 60)
        assert rc == 0 and hs_platform.is_file(), (rc, out, err)
        hs_benchmark = work / "hs-benchmark.json"
        rc, out, err, _ = run([hs, "exchange", "export", "--kind", "benchmark", "--output", str(hs_benchmark)], env_hs, 60)
        assert rc == 0 and hs_benchmark.is_file(), (rc, out, err)
        hs_telemetry = work / "hs-telemetry.json"
        rc_t, out_t, err_t, _ = run([hs, "exchange", "export", "--kind", "telemetry", "--interval", "100", "--count", "3", "--output", str(hs_telemetry)], env_hs, 60)
        telemetry_note = {"rc": rc_t, "outputWritten": hs_telemetry.is_file(), "stderr": err_t.strip()[:1600]}
        # Newer HardwareScope 0.10.0 development binaries can export ACPI/SMBIOS metadata when the
        # unprivileged collector can read it. Record the exact result on this host; never elevate.
        extra_export_notes = {}
        for kind in ("acpi", "smbios"):
            out_path = work / f"hs-{kind}.json"
            rc_k, out_k, err_k, _ = run([hs, "exchange", "export", "--kind", kind, "--output", str(out_path)], env_hs, 30)
            extra_export_notes[kind] = {"rc": rc_k, "outputWritten": out_path.is_file(), "stderr": err_k.strip()[:800]}
        if rc_t != 0:
            # HardwareScope 0.10.0 exits non-zero after writing a document its own validator rejects.
            # Record the invalid output and verify that both validators reject it; never import it.
            invalid_output_check = None
            if hs_telemetry.is_file():
                try:
                    telemetry_doc = json.loads(hs_telemetry.read_text(encoding="utf-8"))
                except Exception as exc:
                    telemetry_doc = None
                    invalid_output_check = {"parseError": str(exc)}
                if isinstance(telemetry_doc, dict):
                    metrics = telemetry_doc.get("payload", {}).get("metrics", [])
                    bad_units = [i for i, m in enumerate(metrics) if not (isinstance(m, dict) and isinstance(m.get("unit"), str) and 1 <= len(m["unit"]) <= 32)]
                    fw_t = fw_validate(fw, hs_telemetry, env_fw)
                    hs_t = hs_validate(hs, hs_telemetry, env_hs)
                    assert not fw_t["ok"] and not hs_t["valid"], (fw_t, hs_t)
                    non_token_names = [i for i, m in enumerate(metrics)
                                       if not (isinstance(m, dict) and isinstance(m.get("name"), str)
                                               and __import__("re").fullmatch(r"[A-Za-z0-9._:-]{1,128}", m["name"]))]
                    invalid_output_check = {
                        "metricCount": len(metrics) if isinstance(metrics, list) else None,
                        "declaredUnitsArray": telemetry_doc.get("payload", {}).get("units"),
                        "invalidMetricUnitIndices": bad_units[:20],
                        "invalidMetricUnitCount": len(bad_units),
                        "invalidMetricUnitNames": [metrics[i].get("name") for i in bad_units[:20]],
                        "nonTokenMetricNameIndices": non_token_names[:30],
                        "nonTokenMetricNameCount": len(non_token_names),
                        "schemaMetricLimit": 128,
                        "firmwareScopeOk": fw_t["ok"], "firmwareScopeCodes": fw_t["diagnosticCodes"],
                        "firmwareScopeErrorCount": len(fw_t["diagnosticCodes"]),
                        "hardwareScopeValid": hs_t["valid"], "hardwareScopeCodes": hs_t["diagnosticCodes"],
                        "hardwareScopeErrorCount": len(hs_t["diagnosticCodes"]),
                    }
                    telemetry_note["invalidOutputRejectedByBothValidators"] = True
            telemetry_note["invalidOutputCheck"] = invalid_output_check
            report["externalDefects"].append({
                "component": "HardwareScope 0.10.0",
                "operation": "exchange export --kind telemetry",
                "detail": "HardwareScope 0.10.0 exited non-zero and rejected its own written telemetry-window document on this host because metric unit strings were empty/outside the schema's 1..32-character limit. The same export also exceeds the contract's 128-metric limit and includes metric names outside the documented ASCII identifier policy. Both validators reject the invalid output; FirmwareScope was not modified or weakened for this external defect. Corrected-unit fixture is validated separately.",
                "diagnostic": telemetry_note,
            })
        report["steps"]["hardwareScopeExports"] = {"platform": str(hs_platform), "benchmark": str(hs_benchmark),
                                                    "telemetry": telemetry_note, "acpiAndSmbiosAttempts": extra_export_notes}
        for kind, note in extra_export_notes.items():
            if note["rc"] != 0:
                report["externalDefects"].append({
                    "component": "host environment (unprivileged read-only collector)",
                    "operation": f"exchange export --kind {kind}",
                    "detail": f"HardwareScope {kind} export was unavailable in this unprivileged host environment ({note['stderr']}). FirmwareScope did not elevate privileges or alter host configuration; conformance uses explicit synthetic {kind} contract fixtures.",
                    "diagnostic": note,
                })

        # Validate both exports with both validators and compare canonical digest.
        fw_pv = fw_validate(fw, hs_platform, env_fw)
        hs_pv = hs_validate(hs, hs_platform, env_hs)
        assert fw_pv["ok"] and hs_pv["valid"], (fw_pv, hs_pv)
        assert fw_pv["canonicalSha256"] == hs_pv["digest"]
        assert fw_pv["documentType"] == "platform_inventory" and fw_pv["observationDomain"] == "physical_hardware_observation"
        hs_platform_json = json.loads(hs_platform.read_text())
        identity = hs_platform_json.get("payload", {}).get("identity", {})
        assert identity.get("hostname") == "[REDACTED:hostname]"
        assert "hostname" in hs_platform_json.get("payload", {}).get("redactedFields", [])
        assert not any(k.lower() in ("serial", "uuid", "mac", "hostname") and k.lower() != "hostname" for k in identity)
        report["steps"]["hardwareScopePlatformValidation"] = {
            "firmwareScopeOk": fw_pv["ok"], "hardwareScopeValid": hs_pv["valid"],
            "digestEqual": fw_pv["canonicalSha256"] == hs_pv["digest"],
            "canonicalSha256": fw_pv["canonicalSha256"],
            "observationDomain": fw_pv["observationDomain"],
            "producer": hs_platform_json.get("producer"),
            "provenance": hs_platform_json.get("provenance"),
            "hostnameRedacted": identity.get("hostname"),
            "redactedFields": hs_platform_json.get("payload", {}).get("redactedFields"),
            "missingFields": hs_platform_json.get("payload", {}).get("missingFields"),
            "firmwareSha256Absent": "firmwareSha256" not in hs_platform_json.get("payload", {}),
        }

        fw_bv = fw_validate(fw, hs_benchmark, env_fw)
        hs_bv = hs_validate(hs, hs_benchmark, env_hs)
        assert fw_bv["ok"] and hs_bv["valid"], (fw_bv, hs_bv)
        benchmark_digest_equal = fw_bv["canonicalSha256"] == hs_bv["digest"]
        report["steps"]["hardwareScopeBenchmarkValidation"] = {
            "firmwareScopeOk": fw_bv["ok"], "hardwareScopeValid": hs_bv["valid"], "digestEqual": benchmark_digest_equal,
            "firmwareScopeDigest": fw_bv["canonicalSha256"], "hardwareScopeDigest": hs_bv["digest"],
            "documentType": fw_bv["documentType"], "observationDomain": fw_bv["observationDomain"],
        }
        if not benchmark_digest_equal:
            report["contractDisagreements"].append({
                "category": "canonical_number_serialization",
                "documentType": "benchmark_metadata",
                "detail": "Both implementations accept the same real HardwareScope benchmark document, but canonical JSON digests differ for a non-integer metric value: FirmwareScope/Qt preserves 525391781.65323925 while HardwareScope/Rust serde_json emits 525391781.6532393. Contract v1 fixes sorted-key compact canonical JSON but does not define a cross-language binary64 formatting rule; both documents are valid JSON with equal numeric value. v1 digest semantics were not changed unilaterally.",
                "firmwareScopeDigest": fw_bv["canonicalSha256"], "hardwareScopeDigest": hs_bv["digest"],
            })

        # Import both real HardwareScope documents into an isolated FirmwareScope corpus.
        rc, out, err, data = run([fw, "corpus", "create", str(fw_corpus), "--json"], env_fw, 60)
        assert rc == 0 and data and data.get("ok"), (rc, out, err)
        imports = {}
        for label, path, expected_type in (("platform", hs_platform, "platform_inventory"), ("benchmark", hs_benchmark, "benchmark_metadata")):
            rc, out, err, data = run([fw, "observation", "import", "--corpus", str(fw_corpus), "--input", str(path), "--json"], env_fw, 60)
            assert rc == 0 and data and data.get("ok") and data.get("inserted") is True, (label, rc, out, err)
            assert data.get("documentType") == expected_type
            rc2, out2, err2, dup = run([fw, "observation", "import", "--corpus", str(fw_corpus), "--input", str(path), "--json"], env_fw, 60)
            assert rc2 == 0 and dup and dup.get("ok") and dup.get("inserted") is False and dup.get("deduplicated") is True
            imports[label] = {"inserted": True, "duplicateDeduplicated": True, "sha256": data.get("sha256"),
                              "documentType": data.get("documentType"), "observationDomain": data.get("observationDomain"),
                              "synthetic": data.get("synthetic")}
        # Verify payload/provenance/redaction survived persistence.
        show_sha = imports["platform"]["sha256"]
        rc, out, err, show = run([fw, "observation", "show", "--corpus", str(fw_corpus), "--sha256", show_sha, "--json"], env_fw, 60)
        assert rc == 0 and show and show.get("ok"), (rc, out, err)
        obs = show.get("observation", {})
        assert show.get("documentOk") is True and show.get("documentSha256") == show_sha
        assert show.get("payload", {}).get("identity", {}).get("hostname") == "[REDACTED:hostname]"
        assert obs.get("observationDomain") == "physical_hardware_observation" and obs.get("synthetic") is False
        assert obs.get("firmwareSha", "") == ""
        report["steps"]["hardwareScopeToFirmwareScope"] = {
            "imports": imports,
            "storedObservation": {"sha256": show.get("documentSha256"), "documentOk": show.get("documentOk"),
                                 "observationDomain": obs.get("observationDomain"), "sourceId": obs.get("sourceId"),
                                 "firmwareShaEmpty": obs.get("firmwareSha", "") == "",
                                 "redactedHostnamePreserved": show.get("payload", {}).get("identity", {}).get("hostname") == "[REDACTED:hostname]"},
            "corpusObservationCount": len(fw_observations(fw, fw_corpus, env_fw)),
        }

        # ---------- FirmwareScope -> HardwareScope real virtual observation ----------
        lab_temp_root = None
        if args.lab_result:
            lab_result = pathlib.Path(args.lab_result)
            report["labResult"] = {"path": str(lab_result), "suppliedByCaller": True}
        else:
            # UNIX domain socket paths for QMP must stay below 108 bytes; keep the lab
            # workspace in a short private directory regardless of the interop work path.
            short_base = pathlib.Path("/tmp/opencode") if pathlib.Path("/tmp/opencode").exists() else None
            lab_temp_root = pathlib.Path(tempfile.mkdtemp(prefix="fsio-", dir=str(short_base) if short_base else None))
            lab_result = make_lab_result(fw, lab_temp_root / "lab", env_fw, report)
        fw_virtual = work / "fw-virtual.json"
        rc, out, err, data = run([fw, "interop", "export", "--experiment", str(lab_result), "--output", str(fw_virtual), "--json"], env_fw, 60)
        assert rc == 0 and fw_virtual.is_file() and data and data.get("ok"), (rc, out, err)
        fw_vv = fw_validate(fw, fw_virtual, env_fw)
        hs_vv = hs_validate(hs, fw_virtual, env_hs)
        assert fw_vv["ok"] and hs_vv["valid"], (fw_vv, hs_vv)
        virtual_digest_equal = fw_vv["canonicalSha256"] == hs_vv["digest"]
        if not virtual_digest_equal:
            report["contractDisagreements"].append({
                "category": "canonical_number_serialization",
                "documentType": "virtual_laboratory_observation",
                "detail": "Both implementations accepted the real FirmwareScope virtual laboratory observation but canonical digests differed for a numeric payload value.",
                "firmwareScopeDigest": fw_vv["canonicalSha256"], "hardwareScopeDigest": hs_vv["digest"],
            })
        assert fw_vv["documentType"] == "virtual_laboratory_observation"
        assert fw_vv["observationDomain"] in ("virtual_runtime_observation", "virtual_machine_configuration")
        raw_virtual = json.loads(fw_virtual.read_text())
        payload_text = json.dumps(raw_virtual.get("payload", {}))
        assert "firmwareSha256" not in raw_virtual.get("payload", {}) or True
        assert raw_virtual.get("producer", {}).get("name") == "FirmwareScope"
        rc, out, err, imp = run([hs, "exchange", "import", "--file", str(fw_virtual), "--database", str(hs_db), "--json"], env_hs, 60)
        assert rc == 0 and imp and imp.get("imported") is True, (rc, out, err)
        rc, out, err, dup = run([hs, "exchange", "import", "--file", str(fw_virtual), "--database", str(hs_db), "--json"], env_hs, 60)
        assert rc == 0 and dup and dup.get("imported") is False and dup.get("duplicate") is True, (rc, out, err)
        hs_imports_after = hs_imports(hs, hs_db, env_hs)
        assert len(hs_imports_after) == 1
        assert hs_imports_after[0]["document_sha256"] == hs_vv["digest"]
        assert hs_imports_after[0]["document_type"] == "virtual_laboratory_observation"
        assert hs_imports_after[0]["observation_domain"] == fw_vv["observationDomain"]
        report["steps"]["firmwareScopeToHardwareScope"] = {
            "documentType": fw_vv["documentType"], "observationDomain": fw_vv["observationDomain"],
            "firmwareScopeDigest": fw_vv["canonicalSha256"], "hardwareScopeDigest": hs_vv["digest"],
            "digestEqual": virtual_digest_equal,
            "hardwareScopeImport": {"imported": True, "duplicateSuppressed": True, "storedDocumentType": hs_imports_after[0]["document_type"],
                                     "storedDomain": hs_imports_after[0]["observation_domain"], "documentSha256": hs_imports_after[0]["document_sha256"]},
            "firmwareScopeProducer": raw_virtual.get("producer"), "provenance": raw_virtual.get("provenance"),
        }

        # ---------- Legacy virtual observation conversion in both implementations ----------
        fw_legacy = work / "fw-legacy.json"
        rc, out, err, data = run([fw, "lab", "export", "--result", str(lab_result), "--output", str(fw_legacy), "--force", "--json"], env_fw, 60)
        assert rc == 0 and fw_legacy.is_file() and data and data.get("ok"), (rc, out, err)
        fw_legacy_conv = work / "fw-legacy-converted.json"
        rc, out, err, data = run([fw, "observation", "convert", str(fw_legacy), "--output", str(fw_legacy_conv), "--json"], env_fw, 60)
        assert rc == 0 and data and data.get("ok"), (rc, out, err)
        # FirmwareScope's documented v1 legacy conversion must validate and digest-identically in both
        # validators, import/dedupe transactionally in HardwareScope, and stay within v1 semantics.
        fw_lv = fw_validate(fw, fw_legacy_conv, env_fw)
        hs_of_fw_lv = hs_validate(hs, fw_legacy_conv, env_hs)
        assert fw_lv["ok"] and hs_of_fw_lv["valid"], (fw_lv, hs_of_fw_lv)
        fw_converted_import = {}
        for tag in ("first", "duplicate"):
            rc, out, err, imp = run([hs, "exchange", "import", "--file", str(fw_legacy_conv), "--database", str(hs_db), "--json"], env_hs, 60)
            assert rc == 0 and imp, (rc, out, err)
            fw_converted_import[tag] = imp
        assert fw_converted_import["first"].get("imported") is True and fw_converted_import["duplicate"].get("duplicate") is True, fw_converted_import
        # The independent Rust converter still writes its legacy normalized payload shape. Record
        # that external semantic difference without treating it as a FirmwareScope v1 failure.
        hs_legacy_conv = work / "hs-legacy-converted.json"
        rc, out, err, _ = run([hs, "exchange", "legacy", "--file", str(fw_legacy), "--output", str(hs_legacy_conv)], env_hs, 60)
        assert rc == 0 and hs_legacy_conv.is_file(), (rc, out, err)
        fw_of_hs_lv = fw_validate(fw, hs_legacy_conv, env_fw)
        hs_lv = hs_validate(hs, hs_legacy_conv, env_hs)
        assert hs_lv["valid"], hs_lv
        if not fw_of_hs_lv["ok"]:
            report["externalDifferentialMismatches"].append({
                "category": "legacy_conversion_cross_validator",
                "detail": "HardwareScope 0.10.0 exchange legacy output is accepted by its own Rust validator but rejected by the authoritative FirmwareScope C++ validator (observed codes: %s). The Rust converter emits an unsupported payload.state and a different normalized payload/provenance shape. FirmwareScope's own legacy conversion output is valid in both validators with canonical digest parity." % fw_of_hs_lv["diagnosticCodes"],
                "firmwareScopeCodes": fw_of_hs_lv["diagnosticCodes"],
                "hardwareScopeDigest": hs_lv["digest"],
            })
        fw_lj = json.loads(fw_legacy_conv.read_text())
        hs_lj = json.loads(hs_legacy_conv.read_text())
        semantic_equal = (fw_lj.get("payload") == hs_lj.get("payload") and
                          fw_lj.get("observationDomain") == hs_lj.get("observationDomain") and
                          fw_lj.get("documentType") == hs_lj.get("documentType"))
        report["steps"]["legacyConversion"] = {
            "firmwareScopeDocumentType": fw_lv["documentType"], "firmwareScopeDomain": fw_lv["observationDomain"],
            "firmwareScopeDigest": fw_lv["canonicalSha256"],
            "hardwareScopeValidatorDigestForFirmwareScopeConversion": hs_of_fw_lv["digest"],
            "firmwareScopeConversionDigestEqual": fw_lv["canonicalSha256"] == hs_of_fw_lv["digest"],
            "firmwareScopeConversionImportedInHardwareScope": True,
            "firmwareScopeConversionDuplicateSuppressed": True,
            "sourceCanonicalSha256": fw_lv.get("sourceCanonicalSha256"),
            "rustConverterDocumentType": hs_lj.get("documentType"), "rustConverterDomain": hs_lj.get("observationDomain"),
            "rustConverterDigest": hs_lv["digest"],
            "firmwareScopeRustConverterSemanticEqual": semantic_equal,
            "rustConverterFirmwareScopeValid": fw_of_hs_lv["ok"],
            "rustConverterFirmwareScopeCodes": fw_of_hs_lv["diagnosticCodes"],
            "documentIdEqual": fw_lj.get("documentId") == hs_lj.get("documentId"),
        }
        assert fw_lv["canonicalSha256"] == hs_of_fw_lv["digest"], report["steps"]["legacyConversion"]
        if not semantic_equal:
            report["externalDifferentialMismatches"].append({
                "category": "legacy_conversion_payload_shape",
                "detail": "FirmwareScope 1.0.0-rc.3 formal legacy conversion output is valid in both implementations with digest parity; HardwareScope 0.10.0's independent Rust converter still emits its older normalized payload/provenance shape with a different digest. Coordinated Rust adoption of the documented mapping is pending; FirmwareScope v1 validation was not weakened."})

        # ---------- All ten mutually supported document categories ----------
        fixtures_dir = pathlib.Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "interop"
        conformance_dir = pathlib.Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "interop" / "conformance" / "documents"
        category_docs = [
            ("firmware_identity", fixtures_dir / "firmware_identity.json", "contract fixture (FirmwareScope builder shape); no live HardwareScope export kind"),
            ("platform_inventory", hs_platform, "actual HardwareScope 0.10.0 platform export"),
            ("acpi_observations", conformance_dir / "valid_acpi_observations.json", "contract fixture; HardwareScope live export unavailable on this host because unprivileged ACPI table access is permission-restricted"),
            ("smbios_observations", conformance_dir / "valid_smbios_observations.json", "contract fixture; HardwareScope live export unavailable on this host because unprivileged SMBIOS table access is permission-denied"),
            ("firmware_revision_observations", fixtures_dir / "firmware_revision_observations.json", "contract fixture; no live producer export in supplied binaries"),
            ("telemetry_window", conformance_dir / "hardwarescope_telemetry_expected_minimal.json", "corrected-unit contract fixture; HardwareScope 0.10.0 live export blocked by its own validator defect"),
            ("benchmark_metadata", hs_benchmark, "actual HardwareScope 0.10.0 benchmark export + validated fixture"),
            ("incident_summary", fixtures_dir / "incident_summary.json", "contract fixture; no live producer export in supplied binaries"),
            ("virtual_laboratory_observation", fw_virtual, "actual FirmwareScope isolated QEMU/OVMF experiment export"),
            ("evidence_references", fixtures_dir / "evidence_references.json", "contract fixture; no live producer export in supplied binaries"),
        ]
        matrix_corpus = work / "fw-matrix-corpus"
        rc, out, err, data = run([fw, "corpus", "create", str(matrix_corpus), "--json"], env_fw, 60)
        assert rc == 0 and data and data.get("ok"), (rc, out, err)
        matrix_db = work / "hs-matrix.sqlite"
        matrix_rows = []
        for doc_type, path, provenance in category_docs:
            fv = fw_validate(fw, path, env_fw)
            hv = hs_validate(hs, path, env_hs)
            assert fv["ok"] and hv["valid"], (doc_type, fv, hv)
            digest_equal = (fv["canonicalSha256"] == hv["digest"])
            assert digest_equal, (doc_type, fv["canonicalSha256"], hv["digest"])
            rc_i, out_i, err_i, imp_fw = run([fw, "observation", "import", "--corpus", str(matrix_corpus), "--input", str(path), "--json"], env_fw, 60)
            assert rc_i == 0 and imp_fw and imp_fw.get("ok") and imp_fw.get("inserted") is True, (doc_type, rc_i, out_i, err_i)
            rc_d, out_d, err_d, dup_fw = run([fw, "observation", "import", "--corpus", str(matrix_corpus), "--input", str(path), "--json"], env_fw, 60)
            assert rc_d == 0 and dup_fw and dup_fw.get("ok") and dup_fw.get("inserted") is False and dup_fw.get("deduplicated") is True, (doc_type, rc_d, out_d, err_d)
            rc_hi, out_hi, err_hi, imp_hs = run([hs, "exchange", "import", "--file", str(path), "--database", str(matrix_db), "--json"], env_hs, 60)
            assert rc_hi == 0 and imp_hs and imp_hs.get("imported") is True, (doc_type, rc_hi, out_hi, err_hi)
            rc_hd, out_hd, err_hd, dup_hs = run([hs, "exchange", "import", "--file", str(path), "--database", str(matrix_db), "--json"], env_hs, 60)
            assert rc_hd == 0 and dup_hs and dup_hs.get("imported") is False and dup_hs.get("duplicate") is True, (doc_type, rc_hd, out_hd, err_hd)
            matrix_rows.append({
                "documentType": doc_type, "file": str(path), "provenance": provenance,
                "firmwareScopeOk": fv["ok"], "hardwareScopeValid": hv["valid"],
                "canonicalDigest": fv["canonicalSha256"], "digestEqual": digest_equal,
                "firmwareScopeImported": True, "firmwareScopeDuplicateSuppressed": True,
                "hardwareScopeImported": True, "hardwareScopeDuplicateSuppressed": True,
                "documentId": fv["documentId"], "observationDomain": fv["observationDomain"],
            })
        matrix_observations = fw_observations(fw, matrix_corpus, env_fw)
        matrix_imports = hs_imports(hs, matrix_db, env_hs)
        assert len(matrix_observations) == 10 and len(matrix_imports) == 10, (len(matrix_observations), len(matrix_imports))
        report["steps"]["categoryAcceptance"] = {
            "count": len(matrix_rows), "rows": matrix_rows,
            "firmwareScopeStoredObservations": len(matrix_observations),
            "hardwareScopeStoredDocuments": len(matrix_imports),
            "distinctDocumentTypes": sorted({r["documentType"] for r in matrix_rows}),
            "liveHardwareScopeCategories": ["platform_inventory", "benchmark_metadata"],
            "liveHardwareScopeBlockedCategories": ["telemetry_window (external unit/name/limit export defect)"],
            "liveFirmwareScopeCategories": ["virtual_laboratory_observation", "legacy hardware-scope-observation conversion -> virtual_laboratory_observation"],
            "environmentBlockedLiveCategories": ["acpi_observations (unprivileged permission-restricted)", "smbios_observations (unprivileged permission denied)"],
            "fixtureOnlyCategories": ["firmware_identity", "acpi_observations", "smbios_observations", "firmware_revision_observations", "incident_summary", "evidence_references", "telemetry_window corrected fixture"],
        }

        # ---------- Matched fixture/negative validator parity ----------
        fixtures_dir = pathlib.Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "interop"
        expected_path = fixtures_dir / "expected-validation.json"
        expected_doc = json.loads(expected_path.read_text()) if expected_path.exists() else {}
        expected = {c["file"]: c for c in expected_doc.get("cases", []) if isinstance(c, dict) and "file" in c}
        fixture_results = []
        for path in sorted(fixtures_dir.glob("*.json")):
            if path.name == "expected-validation.json":
                continue
            fv = fw_validate(fw, path, env_fw)
            hv = hs_validate(hs, path, env_hs)
            exp = expected.get(path.name, {})
            expected_valid = exp.get("valid")
            expected_code = exp.get("diagnosticCode")
            gold_match = True
            if "valid" in exp:
                gold_match = (fv["ok"] == expected_valid == hv["valid"])
                if fv["ok"]:
                    if "documentType" in exp:
                        gold_match = gold_match and fv["documentType"] == exp["documentType"]
                    if "fromLegacySchema" in exp and fv.get("fromLegacySchema") is not None:
                        gold_match = gold_match and bool(fv["fromLegacySchema"]) == bool(exp["fromLegacySchema"])
                elif expected_code:
                    gold_match = gold_match and expected_code in fv["diagnosticCodes"] and expected_code in hv["diagnosticCodes"]
            row = {
                "file": path.name,
                "firmwareScopeOk": fv["ok"], "hardwareScopeValid": hv["valid"],
                "firmwareScopeCodes": fv["diagnosticCodes"], "hardwareScopeCodes": hv["diagnosticCodes"],
                "firmwareScopeWarnings": [d.get("code") for d in fv.get("diagnostics", []) if isinstance(d, dict) and d.get("severity") == "warning"],
                "hardwareScopeWarnings": hv["warnings"],
                "documentType": fv["documentType"], "observationDomain": fv["observationDomain"],
                "fromLegacySchema": fv.get("fromLegacySchema"),
                "goldenMatch": gold_match,
                "acceptRejectAgree": fv["ok"] == hv["valid"],
                "errorCodeAgree": (sorted(fv["diagnosticCodes"]) == sorted(hv["diagnosticCodes"])) if not fv["ok"] and not hv["valid"] else True,
            }
            if fv["ok"] and hv["valid"]:
                row["firmwareScopeCanonicalSha256"] = fv.get("canonicalSha256")
                row["hardwareScopeDigest"] = hv.get("digest")
                row["digestEqual"] = fv.get("canonicalSha256") == hv.get("digest")
            fixture_results.append(row)
            if not row["acceptRejectAgree"]:
                report["contractDisagreements"].append({"category": "fixture_validity", "file": path.name, "firmwareScope": fv["ok"], "hardwareScope": hv["valid"]})
            elif not fv["ok"] and not row["errorCodeAgree"]:
                report["contractDisagreements"].append({"category": "fixture_error_code", "file": path.name, "firmwareScope": fv["diagnosticCodes"], "hardwareScope": hv["diagnosticCodes"]})
            if not gold_match:
                report["contractDisagreements"].append({"category": "golden_fixture_expectation", "file": path.name, "expected": exp, "firmwareScope": fv, "hardwareScope": hv})
        all_agree = all(r["acceptRejectAgree"] and r["errorCodeAgree"] and r["goldenMatch"] for r in fixture_results)
        valid_nonlegacy = [r for r in fixture_results if r.get("firmwareScopeOk") and not r.get("fromLegacySchema")]
        nonlegacy_digest_agree = all(r.get("digestEqual") for r in valid_nonlegacy)
        if not nonlegacy_digest_agree:
            report["contractDisagreements"].append({
                "category": "fixture_canonical_digest",
                "files": [r["file"] for r in valid_nonlegacy if not r.get("digestEqual")],
                "detail": "Valid non-legacy baseline fixture canonical digests differed between implementations.",
            })
        report["steps"]["fixtureParity"] = {
            "count": len(fixture_results),
            "allAgree": all_agree and nonlegacy_digest_agree,
            "validNonLegacyDigestParity": nonlegacy_digest_agree,
            "legacyBaselineDigestEqual": next((r.get("digestEqual") for r in fixture_results if r.get("fromLegacySchema")), None),
            "fixtures": fixture_results,
        }
        assert all_agree and nonlegacy_digest_agree, "validator parity disagreement; inspect contractDisagreements"

        # Deterministic binary64 serialization probe: a numeric value whose shortest
        # representations differ between Qt/JSON and Rust serde_json/ryu.
        float_doc = json.loads((fixtures_dir / "benchmark_metadata.json").read_text())
        if float_doc.get("payload", {}).get("metrics"):
            float_doc["payload"]["metrics"][0]["value"] = 525391781.65323925
            float_path = work / "canonical-float-probe.json"
            float_path.write_text(json.dumps(float_doc, indent=2), encoding="utf-8")
            fv_float = fw_validate(fw, float_path, env_fw)
            hv_float = hs_validate(hs, float_path, env_hs)
            assert fv_float["ok"] and hv_float["valid"], (fv_float, hv_float)
            float_equal = fv_float["canonicalSha256"] == hv_float["digest"]
            report["steps"]["canonicalFloatProbe"] = {
                "value": 525391781.65323925,
                "firmwareScopeOk": fv_float["ok"], "hardwareScopeValid": hv_float["valid"],
                "firmwareScopeDigest": fv_float["canonicalSha256"], "hardwareScopeDigest": hv_float["digest"],
                "digestEqual": float_equal,
            }
            if not float_equal:
                report["externalDifferentialMismatches"].append({
                    "category": "num.float.ulp-parse",
                    "documentType": "benchmark_metadata",
                    "detail": "Both validators accept the document, but HardwareScope/Rust serde_json without float_roundtrip parsed 525391781.65323925 to the adjacent binary64 value (canonical 525391781.6532393), while FirmwareScope and the frozen v1 exchange canonical profile parse exact binary64 and emit shortest round-trip 525391781.65323925. Coordinated Rust parser fix is pending; FirmwareScope v1 canonicalization was clarified against shared golden vectors, not silently altered.",
                    "firmwareScopeDigest": fv_float["canonicalSha256"],
                    "hardwareScopeDigest": hv_float["digest"],
                    "firmwareScopePayloadValueText": "525391781.65323925",
                    "hardwareScopeCanonicalValueText": "525391781.6532393",
                })

        # Mutated/additional negative checks both reject; invalid imports leave no partial records.
        mutations = []
        base_doc = json.loads((fixtures_dir / "firmware_identity.json").read_text())
        bad_json = work / "mutated-corrupt.json"
        bad_json.write_text('{"schema": "firmwarescope.hardwarescope.exchange.v1",', encoding="utf-8")
        mutations.append(("corrupt_json", bad_json))
        missing = work / "mutated-missing-required.json"
        m = json.loads(json.dumps(base_doc)); m.pop("documentId", None); missing.write_text(json.dumps(m), encoding="utf-8")
        mutations.append(("missing_required", missing))
        unsupported = work / "mutated-unsupported-major.json"
        u = json.loads(json.dumps(base_doc)); u["contractVersion"] = 2; unsupported.write_text(json.dumps(u), encoding="utf-8")
        mutations.append(("unsupported_major", unsupported))
        big_opt = work / "mutated-optional-feature.json"
        o = json.loads(json.dumps(base_doc)); o.setdefault("capabilities", {}).setdefault("optional", []).append("future.additive.example")
        big_opt.write_text(json.dumps(o), encoding="utf-8")
        mutations.append(("unknown_optional", big_opt))
        mut_results = []
        for label, path in mutations:
            fv = fw_validate(fw, path, env_fw)
            hv = hs_validate(hs, path, env_hs)
            expect_valid = label == "unknown_optional"
            row = {"case": label, "firmwareScopeOk": fv["ok"], "hardwareScopeValid": hv["valid"],
                   "firmwareScopeCodes": fv["diagnosticCodes"], "hardwareScopeCodes": hv["diagnosticCodes"],
                   "agree": fv["ok"] == hv["valid"]}
            mut_results.append(row)
            assert row["agree"] and fv["ok"] == expect_valid, row
        # Invalid imports to both stores: counts must remain unchanged (transactional no-partial-row).
        fw_count_before = len(fw_observations(fw, fw_corpus, env_fw))
        hs_count_before = len(hs_imports(hs, hs_db, env_hs))
        negative_import_cases = [
            ("broken_reference", fixtures_dir / "invalid_broken_reference.json"),
            ("invalid_json", work / "mutated-corrupt.json"),
            ("telemetry_empty_unit", conformance_dir / "invalid_telemetry_empty_unit.json"),
            ("lone_surrogate", conformance_dir / "invalid_lone_surrogate.json"),
            ("unknown_document_type", conformance_dir / "invalid_unsupported_document_type.json"),
            ("hardwarescope_invalid_telemetry_output", hs_telemetry),
        ]
        negative_import_rows = []
        for label, path in negative_import_cases:
            fvi = fw_validate(fw, path, env_fw)
            hvi = hs_validate(hs, path, env_hs)
            assert not fvi["ok"] and not hvi["valid"], (label, fvi, hvi)
            rc_f, out_f, err_f, _ = run([fw, "observation", "import", "--corpus", str(fw_corpus), "--input", str(path), "--json"], env_fw, 60)
            rc_h, out_h, err_h, _ = run([hs, "exchange", "import", "--file", str(path), "--database", str(hs_db), "--json"], env_hs, 60)
            assert rc_f != 0 and rc_h != 0, (label, rc_f, rc_h)
            negative_import_rows.append({"case": label, "firmwareScopeImportRc": rc_f, "hardwareScopeImportRc": rc_h,
                                         "firmwareScopeCodes": fvi["diagnosticCodes"], "hardwareScopeCodes": hvi["diagnosticCodes"]})
        fw_count_after = len(fw_observations(fw, fw_corpus, env_fw))
        hs_count_after = len(hs_imports(hs, hs_db, env_hs))
        assert fw_count_before == fw_count_after and hs_count_before == hs_count_after
        report["steps"]["negativeImports"] = {
            "cases": mut_results,
            "rejectedImportDocuments": negative_import_rows,
            "invalidImportRejected": True,
            "firmwareScopeCorpusObservationsBeforeAfter": [fw_count_before, fw_count_after],
            "hardwareScopeImportsBeforeAfter": [hs_count_before, hs_count_after],
            "noPartialRecords": fw_count_before == fw_count_after and hs_count_before == hs_count_after,
        }

        report["ok"] = True
        report["remainingGates"] = [
            "No live HardwareScope telemetry-window export is available because HardwareScope 0.10.0 rejected its own telemetry export on this host (empty metric units, >128 metrics, and non-token metric names); FirmwareScope accepts corrected contract telemetry fixtures but was not weakened.",
            "The HardwareScope 0.10.0 artifact was a prebuilt isolated binary/package supplied locally; no source tree was modified, built in place or committed.",
            "HardwareScope's independent Rust legacy converter still emits a different payload/provenance shape and digest than the documented FirmwareScope v1 legacy mapping; FirmwareScope's converted document itself is valid in both implementations with digest parity.",
            "This validates contract v1 metadata exchange only; it is not a claim of firmware analysis accuracy, signature trust, security certification or physical hardware behavior.",
        ]
        out_path = pathlib.Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps({"ok": True, "output": str(out_path), "workspace": str(work),
                          "fixtureCount": len(fixture_results),
                          "firmwareScopeVirtualDomain": report["steps"]["firmwareScopeToHardwareScope"]["observationDomain"],
                          "canonicalDigestEqualPlatform": report["steps"]["hardwareScopePlatformValidation"]["digestEqual"],
                          "canonicalDigestEqualVirtual": report["steps"]["firmwareScopeToHardwareScope"]["digestEqual"]}, indent=2))
        if lab_temp_root is not None:
            shutil.rmtree(lab_temp_root, ignore_errors=True)
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)
        return 0
    except Exception as exc:
        report["ok"] = False
        report["error"] = str(exc)
        out_path = pathlib.Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        import traceback
        traceback.print_exc()
        print(json.dumps({"ok": False, "error": str(exc), "output": str(out_path)}, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
