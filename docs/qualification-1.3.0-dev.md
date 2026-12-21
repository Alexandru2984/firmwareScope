# FirmwareScope 1.3.0-dev Local Qualification Report

Implementation commit: `81900ea2ba68c06d6de0166e836e29fe310e7a1b` on `development/1.3.0`
(branch created from verified `development/1.2.0` at `cf546be`). Immutable `main`/`1.0.0-rc.3` (`11e605b`) and `development/1.2.0` remain untouched.
This is a development milestone report, not a final release claim, license decision, signing event
or public distribution. No firmware was flashed, executed, written or committed; no raw devices,
`/dev/mem`, sudo, host package changes, privileged operations, arbitrary imported build-script
execution, proprietary source reconstruction or non-loopback AI endpoint was used.

## Scope implemented

- **Persistent workspaces/trust:** standalone `<workspace>/.firmwareScope/development.sqlite`
  schema v2 with transactional v1→v2 migration/fault injection, future-schema refusal without
  modification and CRUD for workspaces, preferences, toolchains, build profiles, builds,
  artifacts, validations, comparisons and source revisions. Trust classes are explicit; only
  explicitly owner-authored original workspaces can be authorized for controlled builds after a
  recorded 1–300-character reason (and equally explicit removal). Imported/unknown source remains
  read-only/inspectable and separated from proprietary firmware analysis. Existing 1.0/1.1/1.2
  schemas/behavior and HardwareScope interoperability remain preserved; HardwareScope was not
  modified.
- **Bounded descriptor inspection/source navigation:** UTF-8 INF/DEC/DSC/FDF declaration parsers
  (sections, architecture qualifiers, source flags, component/library/package/protocol/GUID/PPI/PCD
  declarations, duplicates, unsupported/conditional/macro diagnostics, explicit declaration-level
  limitations); bounded source-tree inspection/hash/declared dependency graph; bounded literal
  search; strict UTF-8 editor APIs with atomic no-clobber/expected-hash saves, traversal/symlink/
  read-only/internal-store (`.firmwareScope`, `.fsv`) refusal and external-modification detection.
- **Original benign templates:** six repository-owned self-contained EDK II-structured projects
  (`minimal_console`, `versioned_hello`, `system_info_observer`, `diagnostic_markers`,
  `serial_observation`, `library_application`) emitting deterministic `FSDEV:` console markers,
  bounded preview and atomic no-overwrite creation defaulting to `buildAuthorized=false`; no
  proprietary/vendor source or upstream EDK II library integration claim.
- **Native QML Development Studio/editor:** `SourceCodeHighlighter` (read-only token painting) and
  `qml/pages/DevelopmentPage.qml` with Projects/Source/Packages/Modules/Build/Diagnostics/
  Artifacts/Validation/History tabs; workspace file navigation/filter, source search, syntax
  highlighting, modified-buffer indicator, save/reload, find next/previous, replace/replace all,
  go to line, undo/redo, new text file; diagnostic location navigation; artifact open in existing
  read-only analyzer; validation controls; history/build/validation comparison. All user-visible
  strings use Qt translation facilities.
- **Registered local toolchains and controlled builds:** explicit local directory or PATH
  discovery (bounded version queries only; never installs/changes host configuration), optional
  local EDK II tree inspection (git/BaseTools/wrapper/packages), explicit registration recording
  paths/versions/SHA-256/tree state, revalidation/tamper detection and backend readiness. Strict
  validated structured build profiles reject unknown fields/arbitrary commands/injected compile
  defines. Controlled local template builds use a bounded staged source snapshot, allowlisted
  local `x86_64-w64-mingw32-gcc`/`ld` arguments and the shared bounded `runChildProcess` runner
  without a shell, with progress/cancel/timeout cleanup, structured preflight/compiler/linker
  diagnostics with source locations/categories, deterministic relative paths and
  `--no-insert-timestamp`, static PE/COFF inspection, exact source-to-artifact manifest/linker-map
  provenance, build history and deterministic comparison. The optional `registered_edk2_tree`
  backend is recognized/capability-validated for discovery only and is not enabled for original
  template builds in this milestone; full upstream EDK II BaseTools project builds are not
  claimed (no local EDK II tree/`nasm`/`iasl`/BaseTools verified).
- **Isolated virtual validation:** strict structured validation profiles (typed markers, serial
  text fragments, completion marker, timeout/machine/CPU/acceleration/memory bounds, unknown fields
  rejected) and preferences; trusted-system-OVMF/QEMU preflight; exact-hash internal bridge
  artifact/manifest in a short `.fsv` workspace; real isolated `runLabExperiment` software
  emulation with bounded serial marker/text/completion/application-start/PE assertions,
  observed/missing assertions, `sourceChangedSinceBuild`, tamper refusal, history and comparison.
  Existing laboratory serial-marker parsing was extended compatibly to accept `FSDEV:` alongside
  `FSLAB:`. No guest network, host sharing, USB/physical passthrough, host EFI variables or raw
  devices are used; observations are bounded virtual console evidence, not physical hardware
  behavior or general behavioral equivalence.
- **Integration/CLI/AI/localization:** metadata-only corpus indexing (project/source revision/
  build/artifact/source-to-artifact link/validation/comparison), static artifact inspection report
  and workspace JSON/Markdown report with no-clobber/symlink-safe writes; deliberate investigation
  case evidence mapping with kind/schema validation and primary artifact hashes but no automatic
  hypotheses/findings; headless `firmwareScope dev ...` CLI family and
  `tools/run_development_acceptance.py`; pure bounded `DevelopmentAssistantContext`, nine-case
  `developmentAiEvaluationDataset()` included in combined dataset and `development` assistant
  scope/controller/QML integration with untrusted-source and non-authority boundaries; extended
  libFuzzer targets; native screenshot views; Romanian catalog **8,623 complete messages, 0
  unfinished** (740 new context/message entries, placeholders/newlines preserved; machine-assisted
  drafting with native-speaker review still pending) and 405-row unreviewed review CSV/summary under
  `.artifacts/1.3.0-dev/`.

## Verification matrix (actual local results)

| Gate | Result | Evidence / detail |
| --- | --- | --- |
| Debug build + CTest | **183 passed + 1 skipped of 184** | `cmake --build build/debug`, `QT_QPA_PLATFORM=offscreen ctest --preset debug`; `.artifacts/1.3.0-dev/debug-ctest.log`; only skip is opt-in real Ghidra |
| Release build + CTest | **183 passed + 1 skipped of 184** | `cmake --build build/release`, `QT_QPA_PLATFORM=offscreen ctest --preset release`; `.artifacts/1.3.0-dev/release-ctest.log`; includes `integration:development_acceptance`, real QEMU/OVMF acceptance, localization, packaging/relocatable gates |
| Catch2 | **167 test cases / 11,808 assertions passed** (Debug and Release) | `.artifacts/1.3.0-dev/debug-firmware-tests.log`, `.artifacts/1.3.0-dev/release-firmware-tests.log`; includes new development descriptor/template/store migration/editor/toolchain/build/validation/corpus/case/AI tests |
| Host Qt offscreen GUI | **passed** (`gui:tst_gui`, Qt 6.10.2) | Included in Debug/Release CTest; `developmentStudioWorkflow` drives all nine tabs, editor modified buffer/save/find/goto/undo/redo, external modification refusal/reload, toolchain registration, unauthorized build refusal, explicit authorization, real controlled build, artifact inspection/open-in-analyzer, deterministic second-build comparison, real isolated QEMU/OVMF validation, compiler diagnostic location, corpus/case evidence, report export, AI context |
| Localization | **8,623 complete messages, 0 unfinished** | `python3 tools/check_localization.py translations/firmwareScope_ro.ts translations/firmwareScope_ro.qm`; placeholders/newlines preserved; lrelease generated 8,623 finished translations; native review pending |
| Development CLI acceptance | **ok=true, real build + real isolated validation passed** | `tools/run_development_acceptance.py build/release/firmwareScope`; `.artifacts/1.3.0-dev/development-acceptance.json`; six templates/9 preview files; store schema v2; workspace search hits; valid local toolchain; unauthorized preflight refusal; authorized controlled build (`e0ae59b0...` deterministic artifact), artifact inspection, deterministic second build/comparison, isolated validation passed 5 assertions/4 observed markers with trusted OVMF + QEMU 10.2.1, metadata corpus index, JSON/Markdown report, tampered-artifact detection, bounded option error |
| Existing real QEMU/OVMF acceptance | **passed** | `integration:real_qemu_acceptance` included in Debug/Release CTest |
| QML screenshot campaign | **108 captures, 0 failed, 0 QML warnings** | Actual offscreen `QQuickWindow::grabWindow()`; 23 views across 4 viewports/scales (including 20 captures for `development`, `development-source`, `development-packages`, `development-modules`, `development-build` views; 4,237,649 B); total PNG 26,128,833 B; manifest `.artifacts/1.3.0-dev/screenshots/manifest.json`, log `.artifacts/1.3.0-dev/screenshots-campaign.log`; offscreen only, not physical desktop acceptance |
| ASan + UBSan | **180 passed + 1 skipped of 181** | `build/sanitizers`; `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`; `.artifacts/1.3.0-dev/sanitizers-ctest.log`; real Ghidra opt-in skipped |
| TSan | **179 passed + 1 skipped of 180** (excluding documented `integration:tst_ai`) | `build/tsan`; `.artifacts/1.3.0-dev/tsan-ctest.log`; only skip is opt-in real Ghidra |
| Qt 6.4.2 container GUI | **20/20 passed** | `fs-qt64` Ubuntu 24.04/Qt 6.4.2.2 fresh `/work/fs130` build; full `tst_gui` 20/20 including `developmentStudioWorkflow`; log `.artifacts/1.3.0-dev/qt64-gui.log`; container lacks mingw so the GUI test verifies editor/workspace/report/AI-context path and skips real build/validation there, while host Qt 6.10.2 runs the full real build/validation workflow |
| libFuzzer | **1,256 runs / 21 s, 0 findings, peak RSS ~1,450 MB** | Clang 21 ASan+UBSan+fuzzer `build/fuzz-local/fuzz_firmware -max_len=4096 -timeout=3 -rss_limit_mb=2048 -max_total_time=20` over `/tmp/opencode/fuzz-corpus-120`; `.artifacts/1.3.0-dev/fuzz-1.3.0-dev.log`; includes new development INF/DEC/DSC/FDF/profile/manifest fuzz targets |
| 20-minute endurance (standard) | **11,288 cycles / 1,200,077.282 ms, ok=true** | `tools/run_qualification_endurance.py --profile standard --with-qemu --binary build/release/firmware_endurance --firmware-scope build/release/firmwareScope`; cycle median 5.229 ms/p90 6.619 ms; RSS start 29,464 KiB / reported peak 29,296 / sampled max 30,100 / final 20,068 KiB; FDs 5→5, threads 1→1, children 0→0, queue depth 0; 240 samples; temp peak 3,034,265 B / final 1,189,467 B/no leftovers; 113 backup/verify/restore cycles; 226 health checks; cancelled import rejected in 4.49 ms; cleanup median 26.63 ms; bounded QEMU/OVMF acceptance passed before and after (13.48 s / 13.69 s wall; reference 1,388/1,338 ms, instrumented 1,320/1,326 ms; timeout cleanup 3,272/3,335 ms); `.artifacts/1.3.0-dev/endurance-1.3.0-dev/endurance-standard.json` |
| Real Ghidra acceptance | **blocked/skipped, not claimed** | Local Ghidra 12.2.1 requires Java 25; host has OpenJDK 17. No unsupported override used; CTest opt-in gate remains skipped. |
| Reproducible archive/package | **byte-identical A/B** | `FirmwareScope-1.3.0-dev-Linux-x86_64.tar.gz` **9,418,983 B** SHA-256 `8fa972003ca8791767fc5025fdf52454ce115acc2ea21072c95fe019a1cd5506` (A/B identical; `.sha256` verified; `.artifacts/1.3.0-dev/repro-archives-final.log`); extracted packaged binary `--version` = `FirmwareScope 1.3.0-dev`; installed README/CHANGELOG/limitations match working tree; extracted package smoke `ok=true` including `developmentStudio` (6 templates, store schema v2, parsed-metadata-only, buildAuthorized=false); packaged binary passed full `run_development_acceptance.py` real build/QEMU validation (`ok=true`, `.artifacts/1.3.0-dev/packaged-smoke.json`, `packaged-development-acceptance.json`) |
| GitHub Actions CI | **success on all six jobs** | Run [50708219283](https://github.com/Alexandru2984/firmwareScope/actions/runs/50708219283) on `development/1.3.0` at commit `81900ea2ba68c06d6de0166e836e29fe310e7a1b` (`workflow_dispatch`): `hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke` all success; evidence `.artifacts/1.3.0-dev/ci-run-50708219283.json`; later commits are documentation/evidence only; `main` remains `11e605b` and `development/1.2.0` remains `cf546be` |

## Notes and honest boundaries

- Real original-template controlled builds use the repository freestanding PE/COFF backend and a
  minimal documented UEFI header; full upstream EDK II BaseTools project builds are not claimed or
  locally verified. The `registered_edk2_tree` backend remains capability-discovery only for
  original template workspaces.
- Descriptor inspection is declaration-level only (no macro/conditional/expression/PCD-database/
  library-resolution/final build-semantics evaluation); missing references are not proven absent
  from external packages.
- Source-to-artifact provenance is exact recorded build-manifest linkage, not statement-to-
  instruction mapping, source reconstruction or proof of runtime behavior.
- Isolated validation is bounded virtual software-emulation console evidence (trusted system OVMF,
  QEMU TCG, no network/host sharing/passthrough/raw devices), not physical hardware behavior,
  exhaustive behavioral proof, vulnerability absence or deployment authorization.
- External/owner gates remain open: native Romanian linguistic review; project license;
  production signing/publication; physical desktop/accessibility/HiDPI acceptance; real Ghidra
  Java 25 availability; ASUS revision 303 artifact; locally unavailable differential tools and EDK
  II BaseTools tooling. All prior 1.0/1.1/1.2 external gates remain open.
