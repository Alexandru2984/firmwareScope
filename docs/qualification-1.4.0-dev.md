# FirmwareScope 1.4.0-dev Local Qualification Report

Branch: `development/1.4.0` created from verified `development/1.3.0` (`f4dfb36`, code commit
`81900ea2ba68c06d6de0166e836e29fe310e7a1b`). Immutable `main`/`1.0.0-rc.3` (`11e605b`),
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
| ASan + UBSan | ASAN_PENDING | ASAN_PENDING |
| TSan | TSAN_PENDING | TSAN_PENDING |
| Qt 6.4.2 GUI | **21/21 passed** | `fs-qt64` Ubuntu 24.04 Qt 6.4.2.2 build of current `/src`, `FIRMWARESCOPE_SCRATCH_DIR=/work/fs14-scratch`; includes `architectureAndMatrixWorkflow`; `.artifacts/1.4.0-dev/qt64-gui.log`; reduced container lacks mingw so real build/validation execution is skipped there while host runs full workflow; container scratch cleaned |
| QML screenshots | **124 captures, 0 failed, 0 QML warnings** | 27 views incl. 16 captures for `architecture`, `matrix`, `matrix-validation`, `matrix-compare`; total PNG 29,857,497 B (new views 3,602,496 B); `.artifacts/1.4.0-dev/screenshots/manifest.json`; owned scratch 0 B after |
| Localization | **8,909 complete messages, 0 unfinished** | `tools/check_localization.py` passes placeholders/newlines/source coverage; lrelease generated 8,909 finished; native review pending |
| Development CLI acceptance | **ok=true** | `tools/run_development_acceptance.py build/debug/firmwareScope --output ...`; scratch base size before 0 B / after **0 B** (auto-cleaned); architecture 4/platforms 4/x64 available/EDK2 source_unavailable; build matrix state completed_with_unavailable, X64 new then labelled cacheHit=true, AArch64 upstream unavailable, mismatch unsupported; validation matrix passed X64 + unsupported AArch64; corpus indexed 1 build matrix/1 validation matrix; report/tamper checks pass |
| Real QEMU/OVMF acceptance | **ok=true, scratch cleaned=true, after=0 B** | `tools/run_real_qemu_acceptance.py build/debug/firmwareScope`; new owned scratch + short socket handling; CTest passed |
| Temporary lifecycle regression | **12 tests passed** | `tests/unit/test_fs_scratch.py` / CTest `packaging:temp-lifecycle`: success/failure/timeout/SIGTERM/concurrent-active/stale recovery/boot+PID reuse/retention/cleanup failure/tamper/CLI/acceptance script cleanup |
| Fuzz RSS/throughput investigation | **controlled 10 s campaigns measured** | Default corpus `/tmp/opencode/fuzz-corpus-120`: 750 runs/11 s, peak RSS 1154 MB; same corpus with `ASAN_OPTIONS=quarantine_size_mb=64:detect_leaks=0`: 571 runs/11 s, 941 MB; empty corpus: 4554 runs/11 s, 929 MB; logs `.artifacts/1.4.0-dev/fuzz14-default.log`, `fuzz14-lowq.log`, `fuzz14-empty.log`. Instrumented RSS dominated by ASan/fuzzer runtime/quarantine/corpus, throughput inversely related to seed corpus mutations; no findings/crashes; no parser checks weakened |
| Reproducible archive/package | **byte-identical A/B** | `FirmwareScope-1.4.0-dev-Linux-x86_64.tar.gz` **9,723,799 B** SHA-256 `da911f2fe9616594e294713205fa26ef65cfdd701947bacc59e87890f5c841d0`; A/B identical, `.sha256` verified; archive/log preserved in `.artifacts/1.4.0-dev/archive-evidence/`, log `repro-archives.log`; extracted packaged binary `--version` = `FirmwareScope 1.4.0-dev`; installed README/CHANGELOG/limitations match working tree; extracted smoke `ok=true` incl developmentStudio schema v3; packaged `run_development_acceptance.py` `ok=true` with matrix/validation-matrix/cache; package scratch base **0 B before/0 B after smoke/0 B after dev acceptance** |
| GitHub Actions CI | CI_PENDING | CI_PENDING |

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
