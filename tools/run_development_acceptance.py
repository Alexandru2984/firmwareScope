#!/usr/bin/env python3
"""Real end-to-end CLI acceptance for the FirmwareScope Development Studio.

Runs the actual headless CLI workflow against a generated original benign project, local
registered tools, real controlled MinGW PE/COFF builds and (when present) real isolated
trusted-system-OVMF QEMU validation. Exits 77 when optional real tools are absent so CTest
reports Skipped rather than Passed. Never uses vendor/proprietary firmware, flashing, raw
devices, sudo, network access or arbitrary imported build scripts.
"""

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import traceback

from fs_scratch import ScratchManager, env_keep_temp


REPO = pathlib.Path(__file__).resolve().parent.parent


def find_bin(explicit=""):
    if explicit:
        return explicit
    env = os.environ.get("FIRMWARESCOPE_BIN")
    if env:
        return env
    repo = pathlib.Path(__file__).resolve().parent.parent
    for candidate in ("build/debug/firmwareScope", "build/release/firmwareScope",
                      "build/work/firmwareScope", "build/ci-debug/firmwareScope"):
        path = repo / candidate
        if path.exists():
            return str(path)
    return shutil.which("firmwareScope")


def run_cli(binary, args, expect_ok=True, timeout=180):
    proc = subprocess.run([binary] + args, capture_output=True, text=True, timeout=timeout)
    data = None
    text = proc.stdout.strip()
    if text:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            start = text.find("{")
            if start >= 0:
                try:
                    data = json.loads(text[start:])
                except json.JSONDecodeError:
                    data = None
    if data is None and proc.stderr.strip():
        try:
            data = json.loads(proc.stderr.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            data = None
    if expect_ok:
        if proc.returncode != 0:
            raise AssertionError(f"command failed ({proc.returncode}): {' '.join(args)}\nstdout={proc.stdout[-3000:]}\nstderr={proc.stderr[-2000:]}")
        if data is None:
            raise AssertionError(f"command produced no JSON: {' '.join(args)}\nstdout={proc.stdout[-1500:]}\nstderr={proc.stderr[-1500:]}")
    return proc.returncode, data, proc.stdout, proc.stderr


def main():
    ap = argparse.ArgumentParser(description="FirmwareScope Development Studio CLI acceptance")
    ap.add_argument("binary", nargs="?", default="")
    ap.add_argument("--keep-temp", action="store_true", help="retain this run's owned scratch workspace for debugging")
    ap.add_argument("--output", default="", help="optional persistent JSON evidence output path")
    args = ap.parse_args()
    mingw_ok = shutil.which("x86_64-w64-mingw32-gcc") is not None and shutil.which("x86_64-w64-mingw32-ld") is not None
    if not mingw_ok:
        print("SKIP: x86_64-w64-mingw32-gcc/ld are not installed")
        return 77
    binary = find_bin(args.binary)
    if not binary or not pathlib.Path(binary).exists():
        print("SKIP: firmwareScope binary not found")
        return 77
    scratch = ScratchManager("fsdev-acceptance", keep=args.keep_temp)
    root = scratch.run_root
    ws = scratch.path("project")
    corpus = scratch.path("corpus")
    qemu_tools = (shutil.which("qemu-system-x86_64") is not None and
                  pathlib.Path("/usr/share/OVMF/OVMF_CODE_4M.fd").exists() and
                  pathlib.Path("/usr/share/OVMF/OVMF_VARS_4M.fd").exists())
    report = {"schema": "firmwarescope.dev.real-acceptance.v1", "workspace": str(ws), "steps": {},
              "scratchLifecycle": {"policy": "owned-project-local-auto-cleanup", "retainedForDebug": scratch.keep,
                                   "runRoot": str(scratch.run_root), "base": str(scratch.base)}}
    try:
        rc, templates, _, _ = run_cli(binary, ["dev", "template", "list", "--json"])
        assert templates["ok"] is True and templates["count"] >= 6
        ids = {t["id"] for t in templates["templates"]}
        assert {"minimal_console", "versioned_hello", "system_info_observer", "diagnostic_markers",
                "serial_observation", "library_application"} <= ids
        rc, preview, _, _ = run_cli(binary, ["dev", "template", "preview", "--template", "minimal_console",
                                             "--project-id", "accept-project", "--project-name", "Acceptance Project", "--json"])
        assert preview["ok"] is True and len(preview["files"]) >= 8
        assert preview["buildExecutionEnabled"] is False and preview["overwritesExisting"] is False
        assert all("path" in f and len(f.get("sha256", "")) == 64 for f in preview["files"])
        report["steps"]["templates"] = {"count": templates["count"], "previewFiles": len(preview["files"])}

        rc, created, _, _ = run_cli(binary, ["dev", "workspace", "create", "--workspace", str(ws),
                                             "--template", "minimal_console", "--project-id", "accept-project",
                                             "--project-name", "Original FirmwareScope Acceptance Project", "--json"])
        assert created["ok"] is True and created["buildAuthorized"] is False
        assert (ws / "project-manifest.json").is_file()
        assert not (ws / ".firmwareScope" / "development.sqlite").exists()
        # Refuses to clobber an existing workspace silently.
        rc, dup, _, _ = run_cli(binary, ["dev", "workspace", "create", "--workspace", str(ws),
                                         "--template", "minimal_console", "--project-id", "accept-project",
                                         "--project-name", "Duplicate", "--json"], expect_ok=False)
        assert rc != 0 and dup["ok"] is False
        rc, opened, _, _ = run_cli(binary, ["dev", "workspace", "open", "--workspace", str(ws), "--json"])
        assert opened["ok"] is True and opened["projectId"] == "accept-project"
        assert opened["buildAuthorized"] is False and opened["storeSchemaVersion"] == 3
        assert opened["counts"]["sourceFiles"] >= 1 and opened["counts"]["packages"] >= 1
        assert opened["counts"]["modules"] >= 1 and opened["counts"]["platforms"] >= 1
        assert opened["parsedMetadataOnly"] is True
        assert "descriptors" in opened and opened["descriptors"]
        assert (ws / ".firmwareScope" / "development.sqlite").exists()
        rc, search, _, _ = run_cli(binary, ["dev", "workspace", "search", "--workspace", str(ws),
                                            "--query", "FSDEV", "--json"])
        assert search["ok"] is True and len(search["hits"]) >= 1 and search["scannedFiles"] >= 1
        report["steps"]["workspace"] = {"projectId": opened["projectId"], "storeSchemaVersion": opened["storeSchemaVersion"],
                                        "counts": opened["counts"], "searchHits": len(search["hits"])}

        rc, tools, _, _ = run_cli(binary, ["dev", "toolchain", "inspect", "--json"])
        assert tools["ok"] is True and tools["localUefiBuildReady"] is True
        rc, reg, _, _ = run_cli(binary, ["dev", "toolchain", "register", "--workspace", str(ws),
                                         "--id", "local", "--name", "Acceptance trusted local toolchain", "--json"])
        assert reg["ok"] is True and reg["toolchain"]["id"] == "local"
        rc, tclist, _, _ = run_cli(binary, ["dev", "toolchain", "list", "--workspace", str(ws), "--json"])
        assert tclist["ok"] is True and any(t["id"] == "local" for t in tclist["toolchains"])
        rc, tcval, _, _ = run_cli(binary, ["dev", "toolchain", "validate", "--workspace", str(ws),
                                           "--id", "local", "--json"])
        assert tcval["ok"] is True and tcval["validation"]["status"] == "valid"
        assert tcval["validation"]["readyLocalUefi"] is True and tcval["validation"]["backendReady"] is True
        report["steps"]["toolchain"] = {"localUefiBuildReady": tools["localUefiBuildReady"],
                                        "edk2BuildReady": tools["edk2BuildReady"],
                                        "validationStatus": tcval["validation"]["status"],
                                        "toolCount": len(tools["tools"])}

        profile = {
            "schema": "firmwarescope.dev.build-profile.v1", "formatVersion": 1, "id": "debug",
            "name": "Acceptance Debug X64 controlled profile", "projectId": "accept-project",
            "architecture": "X64", "backend": "trusted_local_freestanding_uefi", "toolchainId": "local",
            "target": "DEBUG", "optimization": "-O0", "reproducibleTimestamp": True,
            "includeDebugInfo": False, "jobs": 1, "timeoutMs": 120000, "sourceRevision": "accept-v1",
            "compileDefines": {}
        }
        profile_path = root / "profile-debug.json"
        profile_path.write_text(json.dumps(profile, indent=2))
        rc, psaved, _, _ = run_cli(binary, ["dev", "build-profile", "save", "--workspace", str(ws),
                                            "--profile", str(profile_path), "--json"])
        assert psaved["ok"] is True and len(psaved["profileHash"]) == 64
        rc, plist, _, _ = run_cli(binary, ["dev", "build-profile", "list", "--workspace", str(ws), "--json"])
        assert plist["ok"] is True and any(p["id"] == "debug" for p in plist["profiles"])
        rc, pshow, _, _ = run_cli(binary, ["dev", "build-profile", "show", "--workspace", str(ws),
                                           "--id", "debug", "--json"])
        assert pshow["ok"] is True and pshow["profile"]["id"] == "debug"
        bad_profile = dict(profile)
        bad_profile["id"] = "bad-command"
        bad_profile["compileCommands"] = ["rm -rf /"]
        bad_path = root / "profile-bad.json"
        bad_path.write_text(json.dumps(bad_profile))
        rc, pbad, _, _ = run_cli(binary, ["dev", "build-profile", "save", "--workspace", str(ws),
                                          "--profile", str(bad_path), "--json"], expect_ok=False)
        assert rc != 0 and pbad["ok"] is False

        rc, unauth, _, _ = run_cli(binary, ["dev", "build", "run", "--workspace", str(ws),
                                            "--profile", "debug", "--json"], expect_ok=False)
        assert rc != 0 and unauth["ok"] is False and unauth["state"] == "failed"
        assert any(d["code"] == "preflight_authorization_required" for d in unauth["diagnostics"])
        rc, auth, _, _ = run_cli(binary, ["dev", "workspace", "authorize", "--workspace", str(ws),
                                          "--reason", "Owner authorizes benign original acceptance build", "--json"])
        assert auth["ok"] is True and auth["buildAuthorized"] is True

        build_out = root / "build-1.json"
        rc, b1, _, _ = run_cli(binary, ["dev", "build", "run", "--workspace", str(ws),
                                        "--profile", "debug", "--output", str(build_out), "--json"])
        assert b1["ok"] is True and b1["state"] == "completed"
        assert b1["artifactAnalysis"]["formatKey"] == "pe32plus" and b1["artifactAnalysis"]["architectureKey"] == "x64"
        assert len(b1["artifacts"]) >= 2 and len(b1["diagnostics"]) == 0
        assert b1["sourceToArtifact"]["links"] and b1["sourceToArtifact"]["links"][0]["statementLevelMappingClaimed"] is False
        assert len(b1["outputSha256"]) == 64 and pathlib.Path(b1["outputPath"]).is_file()
        build_id = b1["buildId"]
        rc, bshow, _, _ = run_cli(binary, ["dev", "build", "show", "--workspace", str(ws),
                                           "--build", build_id, "--json"])
        assert bshow["ok"] is True and bshow["buildId"] == build_id and bshow["state"] == "completed"
        rc, arts, _, _ = run_cli(binary, ["dev", "artifact", "list", "--workspace", str(ws),
                                          "--build", build_id, "--json"])
        assert arts["ok"] is True and len(arts["artifacts"]) >= 2
        assert all(a["currentHashMatches"] is True for a in arts["artifacts"])
        rc, art, _, _ = run_cli(binary, ["dev", "artifact", "inspect", "--workspace", str(ws),
                                         "--build", build_id, "--json"])
        assert art["ok"] is True and art["schema"] == "firmwarescope.dev.artifact-inspection.v1"
        assert art["verifiedCurrent"] is True and art["artifactAnalysis"]["formatKey"] == "pe32plus"
        assert art["sourceToArtifact"]["links"]

        rc, b2, _, _ = run_cli(binary, ["dev", "build", "run", "--workspace", str(ws),
                                        "--profile", "debug", "--json"])
        assert b2["ok"] is True and b2["state"] == "completed"
        assert b2["buildId"] != build_id and b2["outputSha256"] == b1["outputSha256"]
        assert b2["artifactAnalysis"] == b1["artifactAnalysis"]
        rc, bcmp, _, _ = run_cli(binary, ["dev", "build", "compare", "--workspace", str(ws),
                                          "--left", build_id, "--right", b2["buildId"], "--json"])
        assert bcmp["ok"] is True and bcmp["identicalArtifactHashes"] is True
        rc, hist, _, _ = run_cli(binary, ["dev", "build", "history", "--workspace", str(ws), "--json"])
        assert hist["ok"] is True and len(hist["builds"]) >= 3
        report["steps"]["build"] = {"buildId": build_id, "sha256": b1["outputSha256"],
                                    "reproducibleSecondBuild": True,
                                    "artifactCount": len(b1["artifacts"]),
                                    "sourceLinks": len(b1["sourceToArtifact"]["links"])}

        rc, vp, _, _ = run_cli(binary, ["dev", "validation-profile", "create", "--workspace", str(ws),
                                        "--id", "console-pass", "--name", "Acceptance deterministic console validation",
                                        "--project-id", "accept-project",
                                        "--marker", "FSDEV:BEGIN:minimal_console",
                                        "--marker", "FSDEV:TEMPLATE=minimal_console",
                                        "--marker", "FSDEV:DONE:0",
                                        "--serial-contains", "FSDEV:TEMPLATE=minimal_console",
                                        "--completion", "FSDEV:DONE:0", "--timeout-ms", "25000", "--json"])
        assert vp["ok"] is True
        rc, vplist, _, _ = run_cli(binary, ["dev", "validation-profile", "list", "--workspace", str(ws), "--json"])
        assert vplist["ok"] is True and any(p["id"] == "console-pass" for p in vplist["profiles"])
        rc, vpshow, _, _ = run_cli(binary, ["dev", "validation-profile", "show", "--workspace", str(ws),
                                            "--id", "console-pass", "--json"])
        assert vpshow["ok"] is True and vpshow["profile"]["id"] == "console-pass"
        if qemu_tools:
            rc, v1, _, _ = run_cli(binary, ["dev", "validation", "run", "--workspace", str(ws),
                                            "--build", build_id, "--profile", "console-pass", "--json"], timeout=180)
            assert v1["ok"] is True and v1["state"] == "passed"
            assert v1["missingAssertions"] == [] and len(v1["assertions"]) >= 4
            assert v1["sourceChangedSinceBuild"] is False
            assert v1["artifact"]["verifiedCurrent"] is True
            rc, vshow, _, _ = run_cli(binary, ["dev", "validation", "show", "--workspace", str(ws),
                                               "--validation", v1["validationId"], "--json"])
            assert vshow["ok"] is True and vshow["state"] == "passed"
            rc, v2, _, _ = run_cli(binary, ["dev", "validation", "run", "--workspace", str(ws),
                                            "--build", b2["buildId"], "--profile", "console-pass", "--json"], timeout=180)
            assert v2["ok"] is True and v2["state"] == "passed"
            rc, vcmp, _, _ = run_cli(binary, ["dev", "validation", "compare", "--workspace", str(ws),
                                              "--left", v1["validationId"], "--right", v2["validationId"], "--json"])
            assert vcmp["ok"] is True and vcmp["stateChanged"] is False
            rc, vhist, _, _ = run_cli(binary, ["dev", "validation", "history", "--workspace", str(ws), "--json"])
            assert vhist["ok"] is True and len(vhist["validations"]) >= 2
            report["steps"]["validation"] = {"state": v1["state"], "assertions": len(v1["assertions"]),
                                             "observedMarkers": v1["runtime"]["markerCount"],
                                             "ovmfCodeSha256": v1["firmware"]["ovmfCodeSha256"],
                                             "qemuVersion": v1["firmware"]["qemuVersion"]}
        else:
            report["steps"]["validation"] = {"skipped": True, "reason": "QEMU or system OVMF unavailable"}

        # Architecture capability discovery and trusted toolchain readiness.
        rc, arch, _, _ = run_cli(binary, ["dev", "arch", "list", "--workspace", str(ws), "--json"])
        assert arch["ok"] is True and len(arch["architectures"]) == 4 and len(arch["platforms"]) == 4
        assert {a["architecture"] for a in arch["architectures"]} == {"X64", "IA32", "AARCH64", "RISCV64"}
        x64 = next(a for a in arch["architectures"] if a["architecture"] == "X64")
        assert x64["buildBackendAvailable"] is True and "trusted_local_freestanding_uefi" in x64["buildBackendStates"]
        rc, plats, _, _ = run_cli(binary, ["dev", "platform", "list", "--workspace", str(ws), "--json"])
        assert plats["ok"] is True and len(plats["platforms"]) == 4
        x64_platform = next(p for p in plats["platforms"] if p["id"] == "x86_64_q35_ovmf")
        assert x64_platform["validationState"] == ("available" if qemu_tools else "unavailable")
        rc, tools, _, _ = run_cli(binary, ["dev", "toolchain", "inspect", "--json"])
        assert tools["ok"] is True and tools["edk2Readiness"]["verifiedBuild"] is False
        assert tools["edk2Readiness"]["state"] in ("source_unavailable", "invalid_source")
        report["steps"]["architecture"] = {"architectures": len(arch["architectures"]),
                                           "platforms": len(arch["platforms"]),
                                           "x64Platform": x64_platform["validationState"],
                                           "edk2Readiness": tools["edk2Readiness"]["state"]}

        # Build matrix planning/execution/cache/comparison over compatible + unavailable + unsupported.
        a64_profile = {
            "schema": "firmwarescope.dev.build-profile.v1", "formatVersion": 1, "id": "up-a64",
            "name": "Upstream AArch64 structured profile", "projectId": "accept-project",
            "architecture": "AARCH64", "backend": "registered_edk2_tree", "toolchainId": "local",
            "target": "DEBUG", "optimization": "-O0", "reproducibleTimestamp": True,
            "includeDebugInfo": False, "jobs": 1, "timeoutMs": 120000, "sourceRevision": "accept-v1",
            "compileDefines": {}
        }
        a64_path = root / "profile-a64.json"
        a64_path.write_text(json.dumps(a64_profile, indent=2))
        rc, a64saved, _, _ = run_cli(binary, ["dev", "build-profile", "save", "--workspace", str(ws),
                                              "--profile", str(a64_path), "--json"])
        assert a64saved["ok"] is True
        bmatrix_spec = {
            "name": "Acceptance build matrix", "allowCache": True, "maxConcurrency": 2, "sourceRevision": "accept-v1",
            "items": [
                {"id": "x64-debug", "architecture": "X64", "backend": "trusted_local_freestanding_uefi", "profileId": "debug"},
                {"id": "a64-upstream", "architecture": "AARCH64", "backend": "registered_edk2_tree", "profileId": "up-a64"},
                {"id": "bad-combo", "architecture": "AARCH64", "backend": "trusted_local_freestanding_uefi", "profileId": "debug"},
            ]
        }
        bmatrix_spec_path = root / "build-matrix-spec.json"
        bmatrix_spec_path.write_text(json.dumps(bmatrix_spec, indent=2))
        rc, bm_plan, _, _ = run_cli(binary, ["dev", "matrix", "plan", "--workspace", str(ws),
                                             "--spec", str(bmatrix_spec_path), "--json"])
        assert bm_plan["id"].startswith("bmat-") and len(bm_plan["items"]) == 3
        assert bm_plan["items"][0]["state"] == "ready"
        assert bm_plan["items"][1]["state"] == "unavailable"
        assert bm_plan["items"][2]["state"] == "unsupported"
        bm_id = bm_plan["id"]
        rc, bm_run1, _, _ = run_cli(binary, ["dev", "matrix", "run", "--workspace", str(ws),
                                             "--matrix", bm_id, "--concurrency", "2", "--json"])
        assert bm_run1["ok"] is True and bm_run1["state"] == "completed_with_unavailable"
        assert bm_run1["items"][0]["state"] == "completed" and bm_run1["items"][0]["cacheHit"] is False
        assert bm_run1["items"][1]["state"] == "unavailable" and bm_run1["items"][2]["state"] == "unsupported"
        first_matrix_build = bm_run1["items"][0]["buildId"]
        assert bm_run1["items"][0]["artifactSha256"] == b1["outputSha256"]
        rc, bm_run2, _, _ = run_cli(binary, ["dev", "matrix", "run", "--workspace", str(ws),
                                             "--matrix", bm_id, "--cache", "--concurrency", "2", "--json"])
        assert bm_run2["items"][0]["cacheHit"] is True
        assert bm_run2["items"][0]["cacheSourceBuildId"] == first_matrix_build
        assert bm_run2["summary"]["cacheHits"] == 1 and bm_run2["summary"]["newExecutions"] == 0
        rc, bm_cmp, _, _ = run_cli(binary, ["dev", "matrix", "compare", "--workspace", str(ws),
                                            "--matrix", bm_id, "--json"])
        assert bm_cmp["ok"] is True and bm_cmp["completedItems"] == 1 and len(bm_cmp["rows"]) == 3
        assert "no semantic equivalence" in bm_cmp["conclusion"].lower()
        report["steps"]["buildMatrix"] = {"id": bm_id, "state": bm_run2["state"],
                                          "cacheHit": True, "unavailable": 1, "unsupported": 1}

        # Validation matrix: compatible X64 ready/passed; AArch64 item unsupported and never validated.
        rc, a64val, _, _ = run_cli(binary, ["dev", "validation-profile", "create", "--workspace", str(ws),
                                            "--id", "a64-console", "--name", "Acceptance AArch64 validation profile",
                                            "--project-id", "accept-project", "--architecture", "AARCH64",
                                            "--platform", "aarch64_virt_qemu_efi", "--marker", "FSDEV:DONE:0",
                                            "--completion", "FSDEV:DONE:0", "--timeout-ms", "25000", "--json"])
        assert a64val["ok"] is True
        vmatrix_spec = {
            "name": "Acceptance validation matrix", "maxConcurrency": 1, "buildMatrixId": bm_id,
            "items": [
                {"id": "v-x64", "buildId": build_id, "platformId": "x86_64_q35_ovmf", "validationProfileId": "console-pass"},
                {"id": "v-a64", "buildId": build_id, "platformId": "aarch64_virt_qemu_efi", "validationProfileId": "a64-console"},
            ]
        }
        vmatrix_spec_path = root / "validation-matrix-spec.json"
        vmatrix_spec_path.write_text(json.dumps(vmatrix_spec, indent=2))
        rc, vm_plan, _, _ = run_cli(binary, ["dev", "validation-matrix", "plan", "--workspace", str(ws),
                                             "--spec", str(vmatrix_spec_path), "--json"])
        assert vm_plan["id"].startswith("vmat-") and len(vm_plan["items"]) == 2
        assert vm_plan["items"][0]["state"] == ("ready" if qemu_tools else "unavailable")
        assert vm_plan["items"][1]["state"] == "unsupported"
        vm_id = vm_plan["id"]
        if qemu_tools:
            rc, vm_run, _, _ = run_cli(binary, ["dev", "validation-matrix", "run", "--workspace", str(ws),
                                                "--matrix", vm_id, "--concurrency", "1", "--json"], timeout=180)
            assert vm_run["ok"] is True and vm_run["state"] == "completed_with_unavailable"
            assert vm_run["items"][0]["state"] == "completed" and vm_run["items"][0]["validationState"] == "passed"
            assert vm_run["items"][1]["state"] == "unsupported" and vm_run["items"][1]["validationState"] == ""
            rc, vm_cmp, _, _ = run_cli(binary, ["dev", "validation-matrix", "compare", "--workspace", str(ws),
                                                "--matrix", vm_id, "--json"])
            assert vm_cmp["ok"] is True and vm_cmp["passedItems"] == 1 and "virtual software-emulation" in vm_cmp["conclusion"].lower()
            report["steps"]["validationMatrix"] = {"id": vm_id, "state": vm_run["state"],
                                                   "passed": 1, "unsupported": 1}
        else:
            report["steps"]["validationMatrix"] = {"id": vm_id, "planned": True, "qemuSkipped": True}

        rc, ccreate, _, _ = run_cli(binary, ["corpus", "create", str(corpus), "--json"])
        assert ccreate["ok"] is True
        rc, idx, _, _ = run_cli(binary, ["dev", "corpus", "index", "--workspace", str(ws),
                                         "--corpus", str(corpus), "--json"])
        assert idx["ok"] is True and idx["indexed"]["builds"] >= 3 and idx["indexed"]["projects"] == 1
        assert idx["indexed"]["buildMatrices"] == 1 and idx["indexed"]["validationMatrices"] == 1
        report_json = root / "development-report.json"
        report_md = root / "development-report.md"
        rc, exp1, _, _ = run_cli(binary, ["dev", "workspace", "report", "--workspace", str(ws),
                                          "--format", "json", "--output", str(report_json), "--json"])
        assert exp1["ok"] is True and report_json.is_file()
        rc, exp2, _, _ = run_cli(binary, ["dev", "workspace", "report", "--workspace", str(ws),
                                          "--format", "markdown", "--output", str(report_md), "--json"])
        assert exp2["ok"] is True and report_md.is_file()
        md = report_md.read_text()
        assert "Development" in md and "minimal_console" in md
        saved_report = json.loads(report_json.read_text())
        assert saved_report["ok"] is True and saved_report["project"]["projectId"] == "accept-project"

        # Tampered artifact is detected and reported as not verified rather than silently accepted.
        out_path = pathlib.Path(b1["outputPath"])
        out_path.write_bytes(out_path.read_bytes() + b"\x00")
        rc, tampered, _, _ = run_cli(binary, ["dev", "artifact", "inspect", "--workspace", str(ws),
                                              "--build", build_id, "--json"], expect_ok=False)
        assert rc != 0 and tampered["ok"] is False and tampered["verifiedCurrent"] is False
        report["steps"]["tamperDetection"] = {"detected": True, "restored": False}

        # Unknown option is a bounded usage error without executing anything.
        rc, badopt, _, _ = run_cli(binary, ["dev", "workspace", "open", "--workspace", str(ws),
                                            "--evil-flag", "x", "--json"], expect_ok=False)
        assert rc == 64 and badopt["ok"] is False
        report["ok"] = True
        report["scratchLifecycle"]["cleaned"] = not scratch.keep
        if args.output:
            out = pathlib.Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        if scratch.keep:
            print(f"SCRATCH RETAINED (debug): {scratch.run_root}", file=sys.stderr)
        return 0
    finally:
        scratch.cleanup()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        traceback.print_exc()
        print(f"ACCEPTANCE FAILURE: {exc}", file=sys.stderr)
        sys.exit(1)
