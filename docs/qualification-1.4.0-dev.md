# FirmwareScope 1.4.0-dev Local Qualification Report

Implementation commits: `549d47b8d60e1c10df04fab1dc7b5c15cc6f9cc2` (implementation) and
`6bd721426140ce38f111632c3da4327fc366a9a4` (GUI duplicate refresh race fix) on `development/1.4.0`
created from verified `development/1.3.0` (`f4dfb36`). Immutable `main`/`1.0.0-rc.3` (`11e605b`),
`development/1.2.0` (`cf546be`) and `development/1.3.0` are preserved. Development milestone only;
no license selection, production signing, public distribution or `main` promotion occurred.

## Scope implemented

- Architecture capability registry (`X64`, `IA32`, `AARCH64`, `RISCV64`) separating static format
  recognition/artifact validation, compiler discovery, build-backend support, emulator/firmware
  discovery, runnable platform and recorded actual build/runtime verification.
- Virtual platform registry (`x86_64_q35_ovmf`, `ia32_q35_ovmf`, `aarch64_virt_qemu_efi`,
  `riscv64_virt_edk2`) with explicit missing prerequisites and isolation capabilities; only
  `x86_64_q35_ovmf` is locally available/verified (QEMU 10.2.1 + trusted system OVMF).
- Trusted toolchain/EDK II readiness diagnostics (source/BaseTools/wrapper/tools/environment/project
  configuration/verified build) and controlled `registered_edk2_tree` backend preflight/invocation;
  freestanding X64 backend preserved. No local verified EDK II source tree/`nasm`/`iasl`/built
  BaseTools exists, so real upstream EDK II project-build acceptance is **pending/unavailable** and
  not claimed; fixture tests exercise honest unavailable diagnostics and profile compatibility.
- Build manifest v2 additive fields (architecture, backend identity, reproducibility conditions,
  cache identity/key); architecture-qualified build/validation profiles preserving old profiles;
  validation profile platform/architecture preflight before QEMU.
- Development store schema v3 additive migration adding persistent build/validation matrices,
  transactional v1/v2→v3 migration/rollback/future rejection preserving legacy rows.
- Bounded multi-architecture build/validation matrix planning with ready/unavailable/unsupported
  classification, 1–4 concurrency execution, cancellation, per-item progress/failure isolation,
  safe labelled cache reuse (exact identity + revalidated artifact hash), deterministic JSON/Markdown
  and cross-architecture static/validation comparison with explicit non-equivalence limitations.
- Metadata-only corpus integration (`development_build_matrix`, `development_validation_matrix`)
  and research case evidence kind/schema support.
- Native QML Architecture Explorer/Toolchain Manager (`ArchitecturePage.qml`), Build Matrix &
  Comparative Validation (`BuildMatrixPage.qml`), Development/Lab/Assistant integration
  (`architecture` scope); CLI `dev arch list`, `dev platform list`, `dev matrix`,
  `dev validation-matrix`, validation-profile architecture/platform options and matrix corpus counts.
- Temporary workspace lifecycle correction: project-local disk-backed `.artifacts/scratch` default,
  unique marked owned runs (token/PID/process start ticks/boot ID/path/retain), automatic success/
  failure/timeout/SIGTERM cleanup, cleanup failure reporting, explicit retention, safe stale recovery
  (never PID existence alone; never unmarked/unrelated/retained/concurrent-active), integration in
  development/QEMU/fault/screenshot/package acceptance, reproducible archive/build shell scripts,
  endurance tooling and `tst_gui.cpp` owned GUI/runtime scratch; regression test suite
  `packaging:temp-lifecycle` (12 tests).
- Romanian catalog extended to **8,909 complete messages, 0 unfinished** (286 new context/message
  entries; placeholders/newlines/source coverage verified; machine-assisted, native review pending).

## Verification matrix (actual results)

| Gate | Result | Evidence / detail |
| --- | --- | --- |
| Debug build + CTest | **186 passed + 1 skipped of 187** | `cmake --build build/debug`; `QT_QPA_PLATFORM=offscreen ctest --preset debug`; `.artifacts/1.4.0-dev/debug-ctest.log`; includes `packaging:temp-lifecycle`, `gui:tst_gui`, `integration:development_acceptance`, `integration:real_qemu_acceptance`; only skip opt-in real Ghidra |
| Catch2 (Debug) | **169 test cases / 11,967 assertions passed** | `.artifacts/1.4.0-dev/debug-firmware-tests.log`; includes architecture capability/EDK II unavailable preflight/matrix/cache/cancellation/v3 migration tests |
| Release build + CTest | **186 passed + 1 skipped of 187** | `cmake --preset release`, `cmake --build build/release`, `QT_QPA_PLATFORM=offscreen ctest --preset release`; `.artifacts/1.4.0-dev/release-ctest.log`; only skip opt-in real Ghidra |
| ASan + UBSan | **183 passed + 1 skipped of 184** | `build/sanitizers`; `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`; `.artifacts/1.4.0-dev/sanitizers-ctest.log`; skip opt-in real Ghidra |
| TSan | **182 passed + 1 skipped of 183** (excluding documented `integration:tst_ai`) | `build/tsan`; `.artifacts/1.4.0-dev/tsan-ctest.log`; skip opt-in real Ghidra |
| Qt 6.4.2 GUI | **21/21 passed** | `fs-qt64` Ubuntu 24.04 Qt 6.4.2.2 build of current `/src`, `FIRMWARESCOPE_SCRATCH_DIR=/work/fs14-scratch`; includes `architectureAndMatrixWorkflow`; `.artifacts/1.4.0-dev/qt64-gui.log`; reduced container lacks mingw so real build/validation execution is skipped there while host runs full workflow; container scratch cleaned |
| QML screenshots | **124 captures, 0 failed, 0 QML warnings** | 27 views incl. 16 captures for `architecture`, `matrix`, `matrix-validation`, `matrix-compare`; total PNG 29,857,497 B (new views 3,602,496 B); `.artifacts/1.4.0-dev/screenshots/manifest.json`; owned scratch 0 B after |
| Localization | **8,909 complete messages, 0 unfinished** | `tools/check_localization.py` passes placeholders/newlines/source coverage; lrelease generated 8,909 finished; native review pending; 405-row review-guide CSV generated (`.artifacts/1.4.0-dev/romanian-review-1.4.0-dev.csv`, summary JSON) with all rows explicitly marked unreviewed-by-native-speaker |
| Development CLI acceptance | **ok=true** | `tools/run_development_acceptance.py build/debug/firmwareScope --output ...`; scratch base size before 0 B / after **0 B** (auto-cleaned); architecture 4/platforms 4/x64 available/EDK2 source_unavailable; build matrix state completed_with_unavailable, X64 new then labelled cacheHit=true, AArch64 upstream unavailable, mismatch unsupported; validation matrix passed X64 + unsupported AArch64; corpus indexed 1 build matrix/1 validation matrix; report/tamper checks pass |
| Real QEMU/OVMF acceptance | **ok=true, scratch cleaned=true, after=0 B** | `tools/run_real_qemu_acceptance.py` (build/debug binary + build/release run); JSON in `.artifacts/1.4.0-dev/real-qemu-acceptance.json`; new owned scratch + short socket handling; CTest passed |
| Temporary lifecycle regression | **12 tests passed** | `tests/unit/test_fs_scratch.py` / CTest `packaging:temp-lifecycle`: success/failure/timeout/SIGTERM/concurrent-active/stale recovery/boot+PID reuse/retention/cleanup failure/tamper/CLI/acceptance script cleanup |
| Fault-injection qualification | **ok=true, 10 step groups** | `tools/run_fault_injection_qualification.py --binary build/release/firmwareScope --output .artifacts/1.4.0-dev/fault-injection.json`; baseline/tampered backup, no-clobber, secret settings, missing/corrupt sources, report no-clobber, simulated insufficient storage, tampered bundle/malformed import; owned scratch auto-cleaned |
| Interop conformance (FirmwareScope ↔ HardwareScope) | **ok=true, 0 failures** | `tools/run_interop_conformance.py --firmware-scope build/release/firmwareScope --output .artifacts/1.4.0-dev/interop-conformance.json`; canonical vectors and document cases pass; external HardwareScope binary and differential tools unavailable locally (`hardwareScopeAvailable=false`, `differentialStatus=unavailable`), documented external gate; HardwareScope repo untouched |
| Endurance (standard 20 min, with QEMU) | **11,323 cycles / 1,200,040.5 ms, ok=true** | `tools/run_qualification_endurance.py --profile standard --with-qemu --binary build/release/firmware_endurance --firmware-scope build/release/firmwareScope --results-dir .artifacts/1.4.0-dev/endurance-1.4.0-dev`; cycle median 5.135 ms/p90 6.361 ms; RSS start 29,540 KiB / peak 30,856 / end 30,856 KiB; FDs 5→5→5, threads 1→1→1, children 0→0→0, queue max 0; 240 RSS samples; temp peak 3,034,265 B / remaining 1,189,467 B / 0 leftover entries (base growth 0 B); 114 backup/verify/restore cycles; 227 health checks; cancelled import rejected in 0.73 ms; cleanup median 26.58 ms; bounded QEMU/OVMF acceptance passed before/after (13,968 ms / 14,146 ms wall; reference 1,390/1,406 ms, instrumented 1,320/1,369 ms; timeout cleanup 3,335/3,361 ms; owned scratch cleaned); `.artifacts/1.4.0-dev/endurance-1.4.0-dev/endurance-standard.json` |
| Fuzz RSS/throughput investigation | **controlled 10 s campaigns measured** | Default corpus `/tmp/opencode/fuzz-corpus-120`: 750 runs/11 s, peak RSS 1154 MB; same corpus with `ASAN_OPTIONS=quarantine_size_mb=64:detect_leaks=0`: 571 runs/11 s, 941 MB; empty corpus: 4554 runs/11 s, 929 MB; logs `.artifacts/1.4.0-dev/fuzz14-default.log`, `fuzz14-lowq.log`, `fuzz14-empty.log`. Instrumented RSS dominated by ASan/fuzzer runtime/quarantine/corpus, throughput inversely related to seed corpus mutations; no findings/crashes; no parser checks weakened |
| Reproducible archive/package | **byte-identical A/B** | `FirmwareScope-1.4.0-dev-Linux-x86_64.tar.gz` **9,723,905 B** SHA-256 `2fec15159cb01f81d8f8e06a436c0203da6b0f80242234b8bc9af84fa7d5e569` (final source after GUI refresh race fix); A/B identical, `.sha256` verified; final archive/log preserved in `.artifacts/1.4.0-dev/archive-evidence-final/`, log `repro-archives-final.log`; earlier pre-fix archive 9,723,799 B/da911... superseded; extracted final packaged binary `--version` = `FirmwareScope 1.4.0-dev`; installed README/CHANGELOG/limitations match working tree; final extracted smoke `ok=true`; packaged `run_development_acceptance.py` `ok=true` with matrix cacheHit=true and validation passed=1; package scratch base **0 B before/0 B after smoke/0 B after dev acceptance** |
| GitHub Actions CI | **success** (6/6 jobs) | Run `50843411666` on `development/1.4.0` head `6bd721426140ce38f111632c3da4327fc366a9a4` (workflow_dispatch): `hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke` all completed successfully; `.artifacts/1.4.0-dev/ci-run-50843411666.json` |

## Honest boundaries

- Upstream EDK II actual build acceptance is pending/unavailable locally; no verified EDK II source
  tree/BaseTools toolchain was present. Upstream backend integration is implemented and preflight-
  tested only; freestanding X64 output is never silently substituted for selected upstream backend.
- IA32/AArch64/RISC-V lack local cross-compilers/emulators/trusted matching firmware; they are
  static-inspection-only and unavailable runtime configurations are never presented as executed.
- Virtual observations are bounded QEMU/OVMF software-emulation evidence, not physical hardware,
  security proof or semantic equivalence; timings are single-host virtual measurements.
- Fuzz RSS/throughput uses ASan/UBSan allocator instrumentation; quarantine/corpus changes affect
  measurements and are not leak proof without controlled comparison. See final results below.
- External gates remain: native Romanian linguistic review; project license; production signing/
  publication; physical desktop/accessibility/HiDPI acceptance; real Ghidra Java 25; ASUS revision
  303; locally unavailable differential tools.
