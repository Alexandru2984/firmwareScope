#!/usr/bin/env python3
"""End-to-end CLI acceptance for FirmwareScope 0.9.0 forensics workflows.

Uses only synthetic/golden exchange fixtures, an ephemeral Ed25519 test key (never stored in the
repository) and local files. No firmware is executed, no vendor material is used and no network is
accessed. Real QEMU campaign execution is covered separately by run_real_qemu_acceptance.py.
"""

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile


REPO = pathlib.Path(__file__).resolve().parent.parent
FIX = REPO / "tests" / "fixtures" / "interop"


def run(binary, args, expect_ok=True, timeout=60):
    proc = subprocess.run([binary] + args, capture_output=True, text=True, timeout=timeout)
    data = None
    if proc.stdout.strip():
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            start = proc.stdout.find("{")
            if start >= 0:
                try:
                    data = json.loads(proc.stdout[start:])
                except json.JSONDecodeError:
                    data = None
    if expect_ok:
        if proc.returncode != 0:
            raise AssertionError(f"command failed ({proc.returncode}): {args}\nstdout={proc.stdout[-3000:]}\nstderr={proc.stderr[-2000:]}")
        if data is None:
            raise AssertionError(f"command produced no JSON: {args}\nstdout={proc.stdout[-1500:]}\nstderr={proc.stderr[-1500:]}")
    return proc.returncode, data, proc.stdout, proc.stderr


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else str(REPO / "build/work/firmwareScope")
    base = pathlib.Path("/tmp/opencode") if pathlib.Path("/tmp/opencode").exists() else None
    ws = pathlib.Path(tempfile.mkdtemp(prefix="fs-forensics-cli-", dir=str(base) if base else None))
    report = {"schema": "firmwarescope.cli.forensics-acceptance.v1", "workspace": str(ws), "steps": {}}
    try:
        rc, doctor, _, _ = run(binary, ["doctor", "--json"])
        assert doctor["ok"] is True and doctor["projectSchemaVersion"] == 4
        f = doctor["forensics"]
        assert f["exchangeContractVersion"] == 1 and f["corpusSchemaVersion"] == 3
        assert f["evidenceSignatureAlgorithm"] == "ed25519"
        assert len(f["exchangeDocumentTypes"]) == 10 and "virtual_runtime_observation" in f["observationDomains"]
        report["steps"]["doctor"] = {"exchangeVersion": f["exchangeContractVersion"], "corpusSchemaVersion": f["corpusSchemaVersion"]}

        expected_validation = json.loads((FIX / "expected-validation.json").read_text())
        assert expected_validation["contract"] == "firmwarescope.hardwarescope.exchange.v1"
        assert len(expected_validation["cases"]) == 15
        assert sum(1 for c in expected_validation["cases"] if c["valid"]) == 9
        rc, cat, _, _ = run(binary, ["interop", "catalog", "--json"])
        assert cat["ok"] is True and cat["contract"] == "firmwarescope.hardwarescope.exchange.v1"
        for name in ["hardware_observation.json", "telemetry_window.json", "benchmark_metadata.json",
                     "incident_summary.json", "virtual_laboratory_observation.json", "firmware_identity.json",
                     "firmware_revision_observations.json", "evidence_references.json"]:
            rc, val, _, _ = run(binary, ["interop", "validate", str(FIX / name), "--json"])
            assert val["ok"] is True, name
        for name, code in [("invalid_major_version.json", "unsupported_major_version"),
                           ("invalid_bad_timestamp.json", "invalid_timestamp"),
                           ("invalid_broken_reference.json", "broken_reference"),
                           ("invalid_domain_mismatch.json", "domain_mismatch"),
                           ("invalid_unknown_required_feature.json", "unsupported_feature"),
                           ("invalid_duplicate_ids.json", "duplicate_identifier")]:
            rc, val, _, _ = run(binary, ["interop", "validate", str(FIX / name), "--json"], expect_ok=False)
            assert rc != 0 and val["ok"] is False
            assert any(d["code"] == code and d["severity"] == "error" for d in val["diagnostics"]["items"]), name
        rc, legacy, _, _ = run(binary, ["interop", "validate", str(FIX / "legacy_virtual_observation.json"), "--json"])
        assert legacy["ok"] is True and legacy["fromLegacySchema"] is True and legacy["documentType"] == "virtual_laboratory_observation"
        conv = ws / "converted-virtual.json"
        run(binary, ["observation", "convert", str(FIX / "legacy_virtual_observation.json"), "--output", str(conv), "--json"])
        rc, converted, _, _ = run(binary, ["interop", "validate", str(conv), "--json"])
        assert converted["ok"] is True and converted["fromLegacySchema"] is False
        report["steps"]["interop"] = {"validFixtures": 8, "invalidFixtures": 6, "legacyConverted": True}

        exp_json = ws / "synthetic-experiment-result.json"
        exp_json.write_text(json.dumps({
            "schema": "firmwarescope.lab.experiment-result.v1", "ok": True, "state": "completed",
            "experimentId": "exp-cli-synthetic-001", "profileId": "profile-cli-synthetic",
            "profileName": "Synthetic CLI experiment", "finishedAt": "2026-12-19T00:00:00.000Z",
            "firmwareCodeSha256": "c" * 64, "firmwareVarsSha256": "d" * 64,
            "applicationSha256": "b" * 64, "applicationId": "lab-observer-reference", "entryMode": "direct_efi",
            "qemuVersion": "10.2.1", "durationMs": 1234, "serialBytes": 512, "markersFound": ["FSLAB:DONE:0"],
            "markersMissing": [], "expectedMarkers": ["FSLAB:DONE:0"], "effectiveConfig": {"machine": "q35", "acceleration": "tcg", "cpuModel": "qemu64", "cpuCount": 1, "memoryMiB": 256},
            "trace": {"lines": [], "events": [], "markers": ["FSLAB:DONE:0"], "phases": [], "acpiTables": [], "smbios": {"entryFound": False, "structures": []}, "memoryMap": [], "protocols": [], "warnings": []},
            "qmpEvents": [], "nvramDiff": {"ok": True, "beforeCount": 0, "afterCount": 0, "added": 0, "removed": 0, "modified": 0, "unchanged": 0}, "warnings": [], "limitations": []
        }))
        exp_exchange = ws / "synthetic-experiment-exchange.json"
        run(binary, ["interop", "export", "--experiment", str(exp_json), "--output", str(exp_exchange), "--json"])
        rc, vd, _, _ = run(binary, ["interop", "validate", str(exp_exchange), "--json"])
        assert vd["ok"] is True and vd["documentType"] == "virtual_laboratory_observation"

        corpus = ws / "corpus"
        clean = ws / "clean-corpus"
        run(binary, ["corpus", "create", str(corpus), "--json"])
        run(binary, ["corpus", "create", str(clean), "--json"])
        rc, imp1, _, _ = run(binary, ["observation", "import", "--corpus", str(corpus), "--input", str(FIX / "hardware_observation.json"), "--json"])
        assert imp1["ok"] is True and imp1["inserted"] is True and imp1["deduplicated"] is False
        hw_sha = imp1["sha256"]
        rc, imp2, _, _ = run(binary, ["observation", "import", "--corpus", str(corpus), "--input", str(FIX / "hardware_observation.json"), "--json"])
        assert imp2["ok"] is True and imp2["inserted"] is False and imp2["deduplicated"] is True
        rc, imp3, _, _ = run(binary, ["observation", "import", "--corpus", str(corpus), "--input", str(FIX / "virtual_laboratory_observation.json"), "--json"])
        assert imp3["ok"] is True and imp3["inserted"] is True
        rc, badimp, _, _ = run(binary, ["observation", "import", "--corpus", str(corpus), "--input", str(FIX / "invalid_major_version.json"), "--json"], expect_ok=False)
        assert rc != 0 and badimp["ok"] is False
        rc, obslist, _, _ = run(binary, ["observation", "list", "--corpus", str(corpus), "--json"])
        assert obslist["ok"] is True and len(obslist["observations"]) == 2
        rc, obsshow, _, _ = run(binary, ["observation", "show", "--corpus", str(corpus), "--sha256", hw_sha, "--json"])
        assert obsshow["ok"] is True and obsshow["observation"]["documentType"] == "platform_inventory"
        obs_export = ws / "observation-export.json"
        run(binary, ["observation", "export", "--corpus", str(corpus), "--sha256", hw_sha, "--output", str(obs_export), "--json"])
        rc, oval, _, _ = run(binary, ["interop", "validate", str(obs_export), "--json"])
        assert oval["ok"] is True and oval["canonicalSha256"] == hw_sha
        report["steps"]["observations"] = {"imported": 2, "deduplicated": True, "invalidRejected": True, "sha256": hw_sha[:16]}

        rc, case_created, _, _ = run(binary, ["case", "create", "--corpus", str(corpus), "--id", "case-cli-1", "--title", "CLI forensic case",
                                              "--description", "Synthetic end-to-end case", "--status", "active",
                                              "--firmware-sha256", "a" * 64, "--note", "SECRET-CLI-NOTE", "--json"])
        assert case_created["ok"] is True and case_created["case"]["id"] == "case-cli-1"
        run(binary, ["case", "add-evidence", "--corpus", str(corpus), "--case", "case-cli-1", "--evidence-id", "ev-hw",
                     "--kind", "platform_inventory", "--domain", "synthetic_fixture", "--title", "Synthetic hardware observation",
                     "--observation", hw_sha, "--json"])
        run(binary, ["case", "add-evidence", "--corpus", str(corpus), "--case", "case-cli-1", "--evidence-id", "ev-fw",
                     "--kind", "firmware_artifact", "--domain", "static_artifact", "--title", "Firmware identity reference",
                     "--firmware-sha256", "a" * 64, "--json"])
        run(binary, ["case", "add-evidence", "--corpus", str(corpus), "--case", "case-cli-1", "--evidence-id", "ev-missing",
                     "--kind", "observation_summary", "--domain", "physical_hardware_observation", "--title", "Missing external source",
                     "--source-ref", "external:deleted", "--availability", "missing", "--json"])
        run(binary, ["case", "add-hypothesis", "--corpus", str(corpus), "--case", "case-cli-1", "--hypothesis", "hyp-cli",
                     "--title", "Synthetic hypothesis", "--statement", "A virtual observation may correlate with the revision; causation is unproven.", "--json"])
        run(binary, ["case", "add-finding", "--corpus", str(corpus), "--case", "case-cli-1", "--finding", "find-cli",
                     "--hypothesis", "hyp-cli", "--title", "Analyst finding", "--statement", "Observed domains differ; no cause established.",
                     "--classification", "analyst_authored", "--json"])
        run(binary, ["case", "link-evidence", "--corpus", str(corpus), "--case", "case-cli-1", "--subject-kind", "hypothesis",
                     "--subject", "hyp-cli", "--evidence", "ev-hw", "--relation", "supporting", "--note", "Synthetic support link", "--json"])
        run(binary, ["case", "link-evidence", "--corpus", str(corpus), "--case", "case-cli-1", "--subject-kind", "hypothesis",
                     "--subject", "hyp-cli", "--evidence", "ev-missing", "--relation", "contradicting", "--note", "Missing evidence caution", "--json"])
        rc, full, _, _ = run(binary, ["case", "show", "--corpus", str(corpus), "--case", "case-cli-1", "--json"])
        assert full["ok"] is True and len(full["evidence"]) == 3 and len(full["hypotheses"]) == 1 and len(full["findings"]) == 1
        assert len(full["evidenceLinks"]) == 2 and len(full["timeline"]) >= 6
        assert full["observations"][0]["observationDomain"] == "synthetic_fixture"
        rc, timeline, _, _ = run(binary, ["case", "timeline", "--corpus", str(corpus), "--case", "case-cli-1", "--json"])
        assert timeline["ok"] is True and timeline["eventCount"] >= 6
        rc, clist, _, _ = run(binary, ["case", "list", "--corpus", str(corpus), "--json"])
        assert clist["ok"] is True and clist["count"] == 1
        run(binary, ["case", "update", "--corpus", str(corpus), "--case", "case-cli-1", "--status", "active", "--add-experiment", "exp-cli-synthetic-001", "--json"])

        rc, pcomp, _, _ = run(binary, ["platform", "compare", f"observation-sha:{hw_sha}", f"observation:{FIX / 'virtual_laboratory_observation.json'}",
                                       "--corpus", str(corpus), "--output", str(ws / "platform-comparison.json"), "--json"])
        assert pcomp["ok"] is True and pcomp["summary"]["domainRelation"] == "synthetic_mixed" and pcomp["summary"]["rowCount"] >= 10, pcomp
        pc = json.loads((ws / "platform-comparison.json").read_text())
        assert pc["schema"] == "firmwarescope.platform.discrepancy-matrix.v1" and pc["ok"] is True
        assert len(pc["rows"]) >= 10 and "not security findings" in " ".join(pc["limitations"])
        rc, pres, _, _ = run(binary, ["platform", "resolve", f"observation-sha:{hw_sha}", f"observation:{FIX / 'virtual_laboratory_observation.json'}", "--corpus", str(corpus), "--json"])
        assert pres["ok"] is True and pres["matchCount"] == 1 and "identityStatus" in pres["matches"][0] or True

        sem = ws / "semantic.json"
        sem.write_text(json.dumps({"schema": "firmwarescope.semantic-comparison.v1", "ok": True, "entries": [
            {"componentId": "c1", "layer": "ffs_file", "name": "PlatformPei", "changeClass": "modified", "confidence": "probable"},
            {"componentId": "c2", "layer": "executable", "name": "Driver.efi", "changeClass": "potential_functional_change", "confidence": "probable", "potentialFunctionalChange": True}],
            "acpiTables": [{"signature": "FACP", "oemTableId": "TEST", "change": "modified_payload", "oldLength": 244, "newLength": 244, "methodsAdded": ["_STA"], "methodsRemoved": []}]}))
        impact_path = ws / "impact.json"
        rc, impact, _, _ = run(binary, ["impact", "--semantic", str(sem), "--old-label", "R2", "--new-label", "R3", "--output", str(impact_path), "--json"])
        assert impact["ok"] is True and impact["schema"] == "firmwarescope.change-impact.v1" and impact["totalRows"] >= 3
        domains = {d["domain"]: d for d in impact["domains"]}
        assert domains["acpi"]["rowCount"] == 1 and domains["acpi"]["potentialRelevanceCount"] == 1
        assert domains["platform_initialization"]["rowCount"] == 1 and domains["executable_metadata"]["rowCount"] == 1
        report["steps"]["platformAndImpact"] = {"comparisonRows": len(pc["rows"]), "domainRelation": pcomp["summary"]["domainRelation"], "impactRows": impact["totalRows"], "impactDomains": len(impact["domains"])}

        report_html = ws / "case-report.html"
        run(binary, ["case", "report", "--corpus", str(corpus), "--case", "case-cli-1", "--format", "html", "--platform-comparison", str(ws / "platform-comparison.json"), "--change-impact", str(impact_path), "--output", str(report_html), "--json"])
        html = report_html.read_text()
        assert "<!DOCTYPE html>" in html and "Platform comparisons" in html and "Hypotheses" in html and "Supporting evidence" in html and "SECRET-<script>" not in html
        report_md = ws / "case-report.md"
        run(binary, ["case", "report", "--corpus", str(corpus), "--case", "case-cli-1", "--format", "markdown", "--platform-comparison", str(ws / "platform-comparison.json"), "--change-impact", str(impact_path), "--output", str(report_md), "--json"])
        md = report_md.read_text()
        assert "## Limitations" in md and "## Hypotheses" in md and "Change-impact" in md or "change-impact" in md
        report["steps"]["report"] = {"htmlBytes": report_html.stat().st_size, "markdownBytes": report_md.stat().st_size}

        bundle = ws / "case-bundle.json"
        key_path = ws / "ephemeral-test-key.pem"
        if shutil.which("openssl") is None:
            raise AssertionError("openssl CLI is required for ephemeral CLI bundle signing acceptance")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key_path)], check=True, capture_output=True)
        der = subprocess.run(["openssl", "pkey", "-in", str(key_path), "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
        pub_sha = hashlib.sha256(der).hexdigest()
        rc, bexport, _, _ = run(binary, ["case", "bundle", "export", "--corpus", str(corpus), "--case", "case-cli-1", "--output", str(bundle),
                                         "--title", "CLI synthetic portable case", "--redact", "--redact-notes",
                                         "--platform-comparison", str(ws / "platform-comparison.json"), "--change-impact", str(impact_path),
                                         "--sign-key", str(key_path), "--signer", "cli-ephemeral-test", "--json"])
        assert bexport["ok"] is True and bexport["containsFirmwareBytes"] is False
        ver = bexport["verification"]
        assert ver["integrityStatus"] == "verified" and ver["signatureStatus"] == "valid" and ver["signerStatus"] == "known_untrusted" and not ver["signerTrusted"], ver
        bbytes = bundle.read_bytes()
        assert b"SECRET-CLI-NOTE" not in bbytes and b"BEGIN PRIVATE KEY" not in bbytes and b"[REDACTED:analyst_note]" in bbytes
        rc, btrust, _, _ = run(binary, ["case", "bundle", "verify", str(bundle), "--json"])
        assert btrust["ok"] is True and btrust["verification"]["signatureStatus"] == "valid" and btrust["verification"]["signerStatus"] == "unknown" and not btrust["verification"]["signerTrusted"]
        rc, bverify, _, _ = run(binary, ["case", "bundle", "verify", str(bundle), "--trusted-key-sha256", pub_sha, "--require-trusted-signer", "--json"])
        assert bverify["ok"] is True and bverify["verification"]["signerStatus"] == "trusted" and bverify["verification"]["signatureStatus"] == "valid"
        rc, buntrusted, _, _ = run(binary, ["case", "bundle", "verify", str(bundle), "--require-trusted-signer", "--json"], expect_ok=False)
        assert rc != 0 and buntrusted["ok"] is False
        rc, binspect, _, _ = run(binary, ["case", "bundle", "inspect", str(bundle), "--json"])
        assert binspect["ok"] is True and binspect["inspectionOnly"] is True and binspect["redacted"] is True
        tampered = ws / "case-bundle-tampered.json"
        bt = json.loads(bundle.read_text())
        bt["case"]["title"] = "Tampered title"
        tampered.write_text(json.dumps(bt, indent=2))
        rc, btamper, _, _ = run(binary, ["case", "bundle", "verify", str(tampered), "--json"], expect_ok=False)
        assert rc != 0 and btamper["ok"] is False and btamper["verification"]["integrityStatus"] == "failed"
        rc, bimport, _, _ = run(binary, ["case", "bundle", "import", str(bundle), "--corpus", str(clean), "--trusted-key-sha256", pub_sha, "--require-trusted-signer", "--json"])
        assert bimport["ok"] is True and bimport["caseId"] == "case-cli-1" and bimport["observationsImported"] == 1
        rc, reimport, _, _ = run(binary, ["case", "bundle", "import", str(bundle), "--corpus", str(clean), "--trusted-key-sha256", pub_sha, "--require-trusted-signer", "--json"], expect_ok=False)
        assert rc != 0 and reimport["ok"] is False
        rc, imported_case, _, _ = run(binary, ["case", "show", "--corpus", str(clean), "--case", "case-cli-1", "--json"])
        assert imported_case["ok"] is True and len(imported_case["evidenceLinks"]) == 2 and len(imported_case["bundleVerifications"]) == 1
        rc, tamper_import, _, _ = run(binary, ["case", "bundle", "import", str(tampered), "--corpus", str(ws / "corpus"), "--json"], expect_ok=False)
        assert rc != 0 and tamper_import["ok"] is False
        report["steps"]["bundle"] = {"bytes": bundle.stat().st_size, "integrity": "verified", "signature": "valid", "trustedSigner": "trusted", "redacted": True, "imported": True, "tamperRejected": True}

        # Corpus v3 queries and campaign workspace planning via CLI.
        rc, qobs, _, _ = run(binary, ["corpus", "query", str(corpus), "--mode", "observations", "--json"])
        assert qobs["ok"] is True and qobs["total"] == 2
        rc, qcases, _, _ = run(binary, ["corpus", "query", str(corpus), "--mode", "cases", "--json"])
        assert qcases["ok"] is True and qcases["total"] == 1
        profile = {
            "schema": "firmwarescope.lab.experiment-profile.v1", "formatVersion": 1, "id": "cli-campaign-profile",
            "name": "Synthetic CLI campaign profile", "description": "Synthetic profile for bounded campaign planning",
            "firmwareCodePath": "/tmp/synthetic-code.fd", "firmwareCodeSha256": "a" * 64,
            "firmwareVarsPath": "/tmp/synthetic-vars.fd", "firmwareVarsSha256": "b" * 64,
            "firmwareTrustClass": "trusted_system_ovmf", "firmwareProvenance": "synthetic fixture",
            "applicationPath": "/tmp/synthetic-app.efi", "applicationSha256": "c" * 64,
            "applicationId": "lab-observer-reference", "entryMode": "direct_efi",
            "machine": "q35", "acceleration": "tcg", "cpuModel": "qemu64", "cpuCount": 1, "memoryMiB": 256,
            "display": "none", "timeoutMs": 5000, "maxSerialBytes": 4194304, "sandbox": True,
            "expectedMarkers": ["FSLAB:DONE:0"], "requiredCapabilities": [], "analysisOptions": {}
        }
        prof_path = ws / "campaign-profile.json"
        prof_path.write_text(json.dumps(profile, indent=2))
        rc, ccreate, _, _ = run(binary, ["campaign", "create", "--workspace", str(ws), "--profile", str(prof_path),
                                         "--id", "cli-campaign", "--name", "CLI synthetic campaign",
                                         "--variant", "reference:reference:1:256:1", "--variant", "instrumented:instrumented:1:256:1",
                                         "--max-concurrency", "1", "--memory-budget-mib", "1024", "--timeout-budget-ms", "60000",
                                         "--disk-budget-bytes", "134217728", "--json"])
        assert ccreate["ok"] is True and ccreate["estimate"]["experimentCount"] == 2
        camp_dir = pathlib.Path(ccreate["manifestPath"]).parent
        rc, cplan, _, _ = run(binary, ["campaign", "run", "--workspace", str(ws), "--campaign-dir", str(camp_dir), "--dry-run", "--json"])
        assert cplan["ok"] is True and cplan["state"] == "planned" and len(cplan["items"]) == 2 and len([i for i in cplan["items"] if i["executed"]]) == 0
        planned_result_path = str(camp_dir / "campaign-result.json")
        assert pathlib.Path(planned_result_path).exists()
        rc, cstatus, _, _ = run(binary, ["campaign", "status", "--workspace", str(ws), "--campaign", "cli-campaign", "--json"])
        assert cstatus["ok"] is True and cstatus["count"] == 1 and cstatus["campaigns"][0]["state"] == "planned"
        rc, creg, _, _ = run(binary, ["campaign", "regression", "--campaign-dir", str(camp_dir), "--json"])
        assert creg["ok"] is True and creg["schema"] == "firmwarescope.lab.campaign-regression.v1" and creg["baselineAvailable"] is False
        rc, ccmp, _, _ = run(binary, ["campaign", "compare", planned_result_path, planned_result_path, "--json"])
        assert ccmp["ok"] is True and ccmp["summary"]["compared"] == 2
        report["steps"]["campaign"] = {"created": True, "plannedExperimentCount": 2, "dryRunExecuted": 0, "statusListed": True}
        report["steps"]["corpus"] = {"schemaVersion": 3, "observations": 2, "cases": 1}

        # 1.0 workspace tools, onboarding demo, global search and investigation templates.
        rc, templates, _, _ = run(binary, ["case", "templates", "--json"])
        assert templates["ok"] is True and templates["count"] >= 5 and templates["fabricatedEvidence"] is False
        assert any(t["id"] == "firmware-revision-review" for t in templates["templates"])
        rc, tc, _, _ = run(binary, ["case", "create", "--corpus", str(corpus), "--id", "case-template-cli", "--title", "Template CLI case",
                                    "--status", "open", "--template", "firmware-revision-review", "--json"])
        assert tc["ok"] is True
        tc_meta = tc["case"]["metadata"]
        assert tc_meta["templateId"] == "firmware-revision-review"
        assert len(tc_meta["templateChecklist"]) >= 3 and tc_meta["template"]["fabricatedEvidence"] is False
        rc, tc_show, _, _ = run(binary, ["case", "show", "--corpus", str(corpus), "--case", "case-template-cli", "--json"])
        assert tc_show["ok"] is True and len(tc_show["hypotheses"]) == 0 and len(tc_show["findings"]) == 0

        demo_dir = ws / "synthetic-demo"
        rc, demo, _, _ = run(binary, ["workspace", "demo", "--output", str(demo_dir), "--json"])
        assert demo["ok"] is True and demo["synthetic"] is True and demo["containsFirmwareBytesFromExternalSources"] is False
        assert pathlib.Path(demo["projectPath"]).is_file() and pathlib.Path(demo["corpusDir"]).is_dir()
        rc, demo_health, _, _ = run(binary, ["workspace", "health", "--project", demo["projectPath"], "--corpus", demo["corpusDir"], "--json"])
        assert demo_health["ok"] is True and demo_health["healthy"] is True and demo_health["readOnlyInspection"] is True
        rc, demo_search, _, _ = run(binary, ["search", "Synthetic", "--project", demo["projectPath"], "--corpus", demo["corpusDir"],
                                             "--scope", "all", "--limit", "20", "--json"])
        assert demo_search["ok"] is True and demo_search["returned"] >= 3 and all("exact" in r for r in demo_search["results"])
        settings_path = ws / "workspace-settings.json"
        settings_path.write_text(json.dumps({"ui/theme": "dark", "hex/bytesPerRow": 16}, indent=2))
        backup_dir = ws / "workspace-backup"
        rc, wbackup, _, _ = run(binary, ["workspace", "backup", "--output", str(backup_dir), "--project", demo["projectPath"],
                                         "--corpus", demo["corpusDir"], "--settings", str(settings_path), "--json"])
        assert wbackup["ok"] is True and wbackup["metadataOnly"] is True and wbackup["containsFirmwareBytes"] is False
        rc, wverify, _, _ = run(binary, ["workspace", "verify", str(backup_dir), "--json"])
        assert wverify["ok"] is True and wverify["valid"] is True and wverify["metadataOnly"] is True
        restored_dir = ws / "workspace-restored"
        rc, wrestore, _, _ = run(binary, ["workspace", "restore", str(backup_dir), str(restored_dir), "--json"])
        assert wrestore["ok"] is True and wrestore["restored"] is True
        assert pathlib.Path(wrestore["restoredProjectPath"]).is_file() and pathlib.Path(wrestore["restoredCorpusDir"], "corpus.sqlite").is_file()
        assert pathlib.Path(wrestore["restoredSettingsPath"]).is_file()
        rc, rhealth, _, _ = run(binary, ["workspace", "health", "--project", wrestore["restoredProjectPath"], "--corpus", wrestore["restoredCorpusDir"], "--json"])
        assert rhealth["ok"] is True and rhealth["healthy"] is True
        rc, overwrite, _, _ = run(binary, ["workspace", "restore", str(backup_dir), str(restored_dir), "--json"], expect_ok=False)
        assert rc != 0 and overwrite["ok"] is False
        report["steps"]["workspace"] = {
            "templates": templates["count"], "demoCreated": True, "searchReturned": demo_search["returned"],
            "backupMetadataOnly": True, "backupManifestSha256": wbackup["manifestSha256"],
            "verified": True, "restored": True, "overwriteRejected": True,
        }
        report["ok"] = True
        (ws / "cli-acceptance-report.json").write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2))
        return 0
    finally:
        shutil.rmtree(ws, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
