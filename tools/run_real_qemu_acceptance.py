#!/usr/bin/env python3
"""Real isolated QEMU/OVMF laboratory acceptance check for FirmwareScope.

Executes the actual CLI workflow against trusted system OVMF and owner-authored laboratory
applications built from the repository's lab/uefi sources. Exits 77 when optional real tools are
not installed so CTest reports Skipped rather than Passed. Never uses vendor firmware.
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import traceback

from fs_scratch import ScratchManager, env_keep_temp


def find_bin(explicit=""):
    if explicit:
        return explicit
    env = os.environ.get("FIRMWARESCOPE_BIN")
    if env:
        return env
    for candidate in ("build/work/firmwareScope", "build/release/firmwareScope", "build/ci-debug/firmwareScope"):
        if pathlib.Path(candidate).exists():
            return candidate
    return shutil.which("firmwareScope")


def run_cli(binary, args, expect_ok=True, timeout=180):
    proc = subprocess.run([binary] + args, capture_output=True, text=True, timeout=timeout)
    text = proc.stdout.strip()
    data = None
    if text:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            # Some commands print progress before final JSON; try last JSON object.
            start = text.find("{")
            if start >= 0:
                try:
                    data = json.loads(text[start:])
                except json.JSONDecodeError:
                    data = None
    if expect_ok and proc.returncode != 0:
        raise AssertionError(f"command failed ({proc.returncode}): {' '.join(args)}\nstdout={proc.stdout[-2000:]}\nstderr={proc.stderr[-2000:]}")
    if expect_ok and data is None:
        raise AssertionError(f"command produced no JSON: {' '.join(args)}\nstdout={proc.stdout[-1000:]}\nstderr={proc.stderr[-1000:]}")
    return proc.returncode, data, proc.stdout, proc.stderr


def main():
    explicit_bin = next((a for a in sys.argv[1:] if not a.startswith("--")), "")
    keep_temp = "--keep-temp" in sys.argv[1:] or env_keep_temp()
    if shutil.which("qemu-system-x86_64") is None:
        print("SKIP: qemu-system-x86_64 is not installed")
        return 77
    code = pathlib.Path("/usr/share/OVMF/OVMF_CODE_4M.fd")
    vars_t = pathlib.Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
    if not code.exists() or not vars_t.exists():
        print("SKIP: system OVMF 4M code/vars artifacts are not installed")
        return 77
    if shutil.which("x86_64-w64-mingw32-gcc") is None or shutil.which("x86_64-w64-mingw32-ld") is None:
        print("SKIP: x86_64-w64-mingw32 UEFI application toolchain is not installed")
        return 77
    binary = find_bin(explicit_bin)
    if not binary or not pathlib.Path(binary).exists():
        print("SKIP: firmwareScope binary not found")
        return 77
    scratch = ScratchManager("fslab-acceptance", keep=keep_temp)
    ws = scratch.workspace("lab-workspace")
    report = {"schema": "firmwarescope.lab.real-acceptance.v1", "workspace": str(ws), "steps": {},
              "scratchLifecycle": {"policy": "owned-project-local-auto-cleanup", "retainedForDebug": scratch.keep,
                                   "runRoot": str(scratch.run_root), "base": str(scratch.base)}}
    try:
        rc, tools, _, _ = run_cli(binary, ["lab", "tools", "--json"])
        q = tools["qemu"]
        assert q["found"] is True and q["qmpSupported"] is True and q["softwareEmulationAvailable"] is True
        trusted = [e for e in tools["ovmf"]["entries"] if e.get("trusted")]
        assert any(e["role"] == "code" for e in trusted) and any(e["role"] == "vars" for e in trusted)
        assert tools["toolchain"]["mingwAppToolchainAvailable"] is True
        report["steps"]["tools"] = {"qemuVersion": q["version"], "accelerators": q["accelerators"], "sandbox": q["sandboxSupported"], "trustedOvmf": len(trusted)}

        # Deterministic owner-authored lab app build.
        rc, build_ref, _, _ = run_cli(binary, ["lab", "build", "--kind", "lab-app", "--workspace", str(ws), "--variant", "reference", "--json"])
        assert build_ref["ok"] is True and build_ref["state"] == "completed"
        assert len(build_ref["artifacts"]) >= 2
        rc, build_ref2, _, _ = run_cli(binary, ["lab", "build", "--kind", "lab-app", "--workspace", str(ws), "--variant", "reference", "--json"])
        assert build_ref2["ok"] is True
        rc, build_inst, _, _ = run_cli(binary, ["lab", "build", "--kind", "lab-app", "--workspace", str(ws), "--variant", "instrumented", "--json"])
        assert build_inst["ok"] is True
        same = [a["sha256"] for a in build_ref["artifacts"] if a["id"] == "lab-observer-reference"]
        same2 = [a["sha256"] for a in build_ref2["artifacts"] if a["id"] == "lab-observer-reference"]
        inst_hashes = [a["sha256"] for a in build_inst["artifacts"] if a["id"] == "lab-observer-instrumented"]
        assert same and same == same2, "reference lab app builds should be byte-identical under recorded conditions"
        assert inst_hashes and inst_hashes != same
        rc, cmp_build, _, _ = run_cli(binary, ["lab", "build-compare", build_ref2["manifestPath"], build_ref2["manifestPath"], "--json"])
        assert cmp_build["ok"] is True and cmp_build["allArtifactHashesEqual"] is True
        report["steps"]["build"] = {"referenceSha256": same[0], "instrumentedSha256": inst_hashes[0], "reproducibleReference": True}

        def create_profile(name, profile_id, variant, expected, code_path=str(code), vars_path=str(vars_t), trust_user=False, trust_reason="", timeout_ms=20000):
            args = ["lab", "profile", "create", "--workspace", str(ws), "--name", name, "--id", profile_id,
                    "--code", code_path, "--vars", vars_path, "--variant", variant,
                    "--machine", "q35", "--accel", "tcg", "--cpu", "qemu64", "--cpus", "1", "--memory-mib", "256",
                    "--timeout-ms", str(timeout_ms), "--output", str(ws / f"{profile_id}.json"), "--json"]
            for marker in expected:
                args += ["--expected", marker]
            if trust_user:
                args += ["--trust-firmware", trust_reason]
            rc, prof, _, _ = run_cli(binary, args)
            assert prof["ok"] is True, prof
            return str(ws / f"{profile_id}.json")

        prof_ref = create_profile("Reference OVMF isolated experiment", "accept-reference", "reference", ["FSLAB:DONE:0"])
        rc, run_ref, out, err = run_cli(binary, ["lab", "run", "--workspace", str(ws), "--profile", prof_ref, "--json"])
        assert run_ref["ok"] is True and run_ref["state"] == "completed"
        assert run_ref["markersFound"] == ["FSLAB:DONE:0"] and run_ref["markersMissing"] == []
        assert run_ref["processCleanedUp"] is True
        assert run_ref["serialBytes"] > 100
        assert "FSLAB:OBS:VIRTUAL_HARDWARE_ONLY" in run_ref["trace"]["markers"]
        assert run_ref["trace"]["acpiTables"], "runtime ACPI observations expected"
        assert any(a["signature"] == "FACP" and a["checksumValid"] for a in run_ref["trace"]["acpiTables"])
        assert run_ref["trace"]["smbios"]["entryFound"] is True and len(run_ref["trace"]["smbios"]["structures"]) >= 3
        assert any("QEMU" in s["strings"] for s in run_ref["trace"]["smbios"]["structures"])
        assert len(run_ref["trace"]["memoryMap"]) > 5 and run_ref["trace"]["memoryOverlapCount"] == 0
        assert run_ref["trace"]["memoryMalformedCount"] == 0
        assert len(run_ref["qmpEvents"]) >= 1
        assert any(e["event"] == "RTC_CHANGE" for e in run_ref["qmpEvents"])
        assert run_ref["nvramDiff"]["ok"] is True and run_ref["nvramDiff"]["beforeCount"] == 0 and run_ref["nvramDiff"]["afterCount"] > 0
        assert pathlib.Path(run_ref["serialLogPath"]).exists()
        report["steps"]["referenceRun"] = {
            "experimentId": run_ref["experimentId"], "durationMs": run_ref["durationMs"],
            "timeToFirstMarkerMs": run_ref["timeToFirstMarkerMs"], "qemuStartupMs": run_ref["qemuStartupMs"],
            "serialBytes": run_ref["serialBytes"], "acpi": [a["signature"] for a in run_ref["trace"]["acpiTables"]],
            "smbiosStructures": len(run_ref["trace"]["smbios"]["structures"]),
            "memoryDescriptors": len(run_ref["trace"]["memoryMap"]),
            "qmpEvents": [e["event"] for e in run_ref["qmpEvents"]],
            "nvramAdded": run_ref["nvramDiff"]["added"],
        }

        prof_inst = create_profile("Instrumented OVMF isolated experiment", "accept-instrumented", "instrumented", ["FSLAB:DONE:0", "FSLAB:PHASE:done"])
        rc, run_inst, _, _ = run_cli(binary, ["lab", "run", "--workspace", str(ws), "--profile", prof_inst, "--json"])
        assert run_inst["ok"] is True and run_inst["state"] == "completed"
        assert run_inst["trace"]["phases"] == ["entry", "protocols", "memory_map", "acpi", "smbios", "done"]
        assert run_inst["trace"]["phases"] and run_inst["markersFound"] == ["FSLAB:DONE:0", "FSLAB:PHASE:done"]
        assert run_inst["trace"]["acpiTables"] and len(run_inst["trace"]["smbios"]["structures"]) >= 3
        report["steps"]["instrumentedRun"] = {
            "experimentId": run_inst["experimentId"], "durationMs": run_inst["durationMs"],
            "timeToFirstMarkerMs": run_inst["timeToFirstMarkerMs"], "phases": run_inst["trace"]["phases"],
            "markers": run_inst["markersFound"],
        }

        ref_path = str(ws / "experiments" / run_ref["experimentId"] / "experiment-result.json")
        inst_path = str(ws / "experiments" / run_inst["experimentId"] / "experiment-result.json")
        rc, cmp, _, _ = run_cli(binary, ["lab", "compare", ref_path, inst_path, "--output", str(ws / "comparison.json"), "--json"])
        assert cmp["ok"] is True
        assert "application_sha256" in cmp["firmwareChanged"]
        assert "done" in cmp["phasesAdded"] and cmp["phasesRemoved"] == []
        assert cmp["acpiAdded"] == 0 and cmp["acpiRemoved"] == 0 and cmp["acpiUnchanged"] >= 1
        assert cmp["nvramDiff"]["ok"] is True
        assert cmp["conclusions"]
        report["steps"]["comparison"] = {k: cmp[k] for k in ("acpiAdded", "acpiRemoved", "acpiChanged", "acpiUnchanged", "serialLinesDifferent", "phasesAdded")}

        rc, static_obs, _, _ = run_cli(binary, ["lab", "observe", "--firmware", str(code), "--no-acpi-iasl", "--json"])
        assert static_obs["ok"] is True and static_obs["nodeCount"] > 0 and static_obs["firmwareVolumeCount"] > 0
        rc, corr, _, _ = run_cli(binary, ["lab", "correlate", "--firmware", str(code), "--no-acpi-iasl", "--result", ref_path, "--json"])
        assert corr["ok"] is True
        c = corr["correlation"]
        assert c["acpiStaticCount"] >= 1 and c["acpiRuntimeCount"] >= 1 and len(c["evidenceEdges"]) > 0
        assert any(e["type"] == "executed_firmware_identity" for e in c["evidenceEdges"])
        report["steps"]["correlation"] = {k: c[k] for k in ("acpiStaticCount", "acpiRuntimeCount", "acpiMatched")} | {"edges": len(c["evidenceEdges"])}

        rc, graph, _, _ = run_cli(binary, ["lab", "graph", "--result", inst_path, "--output", str(ws / "lab-graph.json"), "--json"])
        assert graph["ok"] is True and graph["nodeCount"] > 10 and graph["edgeCount"] > 10
        assert pathlib.Path(ws / "lab-graph.json").exists()
        rc, replay, _, _ = run_cli(binary, ["lab", "replay", ref_path, "--json"])
        assert replay["ok"] is True and replay["trace"]["markers"]
        rc, obs_export, _, _ = run_cli(binary, ["lab", "export", "--result", ref_path, "--output", str(ws / "observation.json"), "--force", "--json"])
        assert obs_export["ok"] is True and pathlib.Path(ws / "observation.json").exists()
        obs = json.loads(pathlib.Path(ws / "observation.json").read_text())
        assert obs["schema"] == "firmwarescope.lab.hardware-scope-observation.v1"
        assert "hostMeasurements" in obs and "guestObserved" in obs and "virtualHardwareConfiguration" in obs

        dossier = str(ws / "laboratory-dossier.json")
        rc, dexport, _, _ = run_cli(binary, ["lab", "dossier", "export", "--result", ref_path, "--result", inst_path,
                                             "--firmware", str(code), "--no-acpi-iasl", "--output", dossier,
                                             "--title", "Real QEMU/OVMF laboratory acceptance dossier",
                                             "--note", "Owner-authored lab applications in isolated virtual machines",
                                             "--unresolved-question", "Does virtual behavior predict physical hardware?",
                                             "--json"])
        assert dexport["ok"] is True and dexport["containsFirmwareBytes"] is False
        assert dexport["inspection"]["ok"] is True and dexport["inspection"]["experimentCount"] == 2
        rc, dinspect, _, _ = run_cli(binary, ["lab", "dossier", "inspect", dossier, "--json"])
        assert dinspect["ok"] is True and dinspect["experimentCount"] == 2 and dinspect["containsFirmwareBytes"] is False
        dossier_bytes = pathlib.Path(dossier).read_bytes()
        assert b"PRIVATE KEY" not in dossier_bytes and b"firmware-code.fd" not in dossier_bytes
        (ws / "dossier-bad.json").write_text(json.dumps({"schema": "wrong"}), encoding="utf-8")
        rc, bad_inspect, _, _ = run_cli(binary, ["lab", "dossier", "inspect", str(ws / "dossier-bad.json"), "--json"], expect_ok=False)
        assert rc != 0 and bad_inspect is not None and bad_inspect["ok"] is False
        report["steps"]["dossier"] = {"bytes": dexport["bytes"], "experimentCount": dexport["inspection"]["experimentCount"]}

        corpus = ws / "corpus"
        run_cli(binary, ["corpus", "create", str(corpus), "--json"])
        rc, idx, _, _ = run_cli(binary, ["lab", "corpus", "index", "--corpus", str(corpus), "--result", ref_path, "--json"])
        assert idx["ok"] is True
        rc, qr, _, _ = run_cli(binary, ["corpus", "query", str(corpus), "--mode", "lab", "--text", "FSLAB", "--json"])
        assert qr["ok"] is True and qr["total"] >= 3
        rc, qr2, _, _ = run_cli(binary, ["corpus", "query", str(corpus), "--mode", "lab", "--json"])
        assert qr2["total"] >= 8
        report["steps"]["corpus"] = {"labRecords": qr2["total"]}

        # Bounded isolated experiment campaign over trusted workspace builds, with cache reuse.
        rc, camp_create, _, _ = run_cli(binary, [
            "campaign", "create", "--workspace", str(ws), "--profile", prof_ref,
            "--id", "accept-campaign", "--name", "Real QEMU campaign acceptance",
            "--variant", "reference:reference:1:256:2",
            "--variant", "instrumented:instrumented:1:256:1",
            "--max-concurrency", "1", "--memory-budget-mib", "1024",
            "--timeout-budget-ms", "120000", "--disk-budget-bytes", "268435456",
            "--json"], timeout=60)
        assert camp_create["ok"] is True and camp_create["campaignId"] == "accept-campaign"
        camp_dir = ws / "campaigns" / "accept-campaign"
        assert (camp_dir / "campaign-manifest.json").exists()
        assert camp_create["estimate"]["experimentCount"] == 3
        rc, camp_run, _, _ = run_cli(binary, [
            "campaign", "run", "--workspace", str(ws), "--campaign-dir", str(camp_dir),
            "--concurrency", "1", "--corpus", str(corpus), "--json"], timeout=180)
        assert camp_run["ok"] is True and camp_run["state"] == "completed", camp_run.get("error")
        assert camp_run["totalExperiments"] == 3 and camp_run["completedExperiments"] == 3
        assert camp_run["cachedExperiments"] >= 1, "repeat reference experiment should reuse validated cache"
        cached_items = [i for i in camp_run["items"] if i.get("cached") is True]
        executed_items = [i for i in camp_run["items"] if i.get("executed") is True]
        assert len(cached_items) >= 1 and len(executed_items) >= 2
        assert all(i.get("executionMode") == "cached" for i in cached_items)
        assert any("not a new execution" in (i.get("cacheProvenance", {}).get("note", "")) for i in cached_items)
        assert all(i["state"] == "completed" for i in camp_run["items"])
        rc, camp_reg, _, _ = run_cli(binary, ["campaign", "regression", "--campaign-dir", str(camp_dir), "--json"])
        assert camp_reg["ok"] is True and camp_reg["schema"] == "firmwarescope.lab.campaign-regression.v1"
        assert camp_reg["baselineAvailable"] is True
        assert "limitations" in camp_reg and len(camp_reg["limitations"]) >= 2
        report["steps"]["campaign"] = {
            "campaignId": "accept-campaign", "state": camp_run["state"],
            "total": camp_run["totalExperiments"], "completed": camp_run["completedExperiments"],
            "cached": camp_run["cachedExperiments"], "executed": len(executed_items),
            "regressionBaseline": camp_reg["baselineItemIndex"],
            "regressionSummary": camp_reg.get("summary", {}),
        }

        # Explicit trust boundary: copies of system OVMF outside system paths require an explicit
        # user trust acknowledgement at run time; the imported profile alone is not authorization.
        user_code = ws / "user-ovmf-code.fd"
        user_vars = ws / "user-ovmf-vars.fd"
        shutil.copyfile(code, user_code)
        shutil.copyfile(vars_t, user_vars)
        os.chmod(user_code, 0o444)
        prof_user = create_profile("Explicitly trusted user OVMF", "accept-user", "reference", ["FSLAB:DONE:0"],
                                   code_path=str(user_code), vars_path=str(user_vars), trust_user=True,
                                   trust_reason="Owner-authorized local validation copy of trusted system OVMF")
        rc, blocked, _, _ = run_cli(binary, ["lab", "run", "--workspace", str(ws), "--profile", prof_user, "--json"], expect_ok=False)
        assert rc != 0 and blocked is not None and blocked["ok"] is False and "explicit" in blocked["error"].lower()
        rc, allowed, _, _ = run_cli(binary, ["lab", "run", "--workspace", str(ws), "--profile", prof_user,
                                             "--trust-user-firmware", "--trust-firmware", "Owner-authorized local validation copy of trusted system OVMF", "--json"])
        assert allowed["ok"] is True and allowed["state"] == "completed"
        report["steps"]["explicitTrust"] = {"blockedWithoutFlag": True, "allowedWithExplicitFlag": True, "experimentId": allowed["experimentId"]}

        # Unsafe artifact rejection: arbitrary binary with OVMF filename remains unverified.
        fake = ws / "OVMF_CODE.fd"
        fake.write_bytes(b"MZ" + b"\0" * 600000)
        rc, ovmf, _, _ = run_cli(binary, ["lab", "ovmf", "--code", str(fake), "--json"])
        assert any(e["path"].endswith("OVMF_CODE.fd") and e["trusted"] is False for e in ovmf["entries"])

        # Timeout + cleanup with an intentionally unreachable expected marker.
        prof_timeout = create_profile("Timeout cleanup experiment", "accept-timeout", "reference", ["FSLAB:NEVER_REACHED:1"], timeout_ms=3000)
        rc, timed, _, _ = run_cli(binary, ["lab", "run", "--workspace", str(ws), "--profile", prof_timeout, "--json"], expect_ok=False)
        assert rc != 0 and timed["state"] in ("timed_out", "failed") and timed["processCleanedUp"] is True
        assert timed["durationMs"] >= 3000 and timed["durationMs"] < 30000
        report["steps"]["timeoutCleanup"] = {"state": timed["state"], "processCleanedUp": timed["processCleanedUp"], "durationMs": timed["durationMs"]}
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        traceback.print_exc()
        report["ok"] = False
        report["error"] = str(exc)
        report_path = os.environ.get("FS_REAL_QEMU_REPORT", "/tmp/opencode/qemu-acceptance-report.json")
        pathlib.Path(report_path).write_text(json.dumps(report, indent=2), encoding="utf-8")
        return 1
    finally:
        report["scratchLifecycle"]["cleaned"] = scratch.cleanup()
    report["ok"] = True
    report_path = os.environ.get("FS_REAL_QEMU_REPORT", "/tmp/opencode/qemu-acceptance-report.json")
    try:
        pathlib.Path(report_path).write_text(json.dumps(report, indent=2), encoding="utf-8")
    except OSError:
        pass
    print("Real QEMU/OVMF laboratory acceptance passed:")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
