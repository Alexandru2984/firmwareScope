# Qualification Evidence — FirmwareScope 1.6.0-dev

Development increment on the dedicated `development/1.6.0` branch created from the validated
`development/1.5.0` baseline after finalized 1.5.0-dev code/evidence (`30a0890`/`9f6d35e`),
building on `5401c2e`/`development/1.3.0` (`f4dfb36`) while preserving
immutable `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` (`cf546be`), `development/1.3.0` and the
`development/1.5.0` baseline ref (`9f6d35e`). The previously pushed `development/1.4.0` ref was
left unchanged; no history was rewritten, reset, rebased or force-pushed.
Version/display `1.6.0-dev`. No 1.6.0 tag, license, production signing, publication, flashing or
`main` promotion occurred. This evidence records only what was actually run locally in `.artifacts/
1.6.0-dev/`; external gates are listed explicitly at the end.

## Verification matrix

| Area | Result | Evidence / notes |
| --- | --- | --- |
| Debug CTest | **199 passed + 1 skipped of 200** | `ctest --preset debug --output-on-failure`, `.artifacts/1.6.0-dev/debug-ctest.log`; only skip is opt-in `integration:real_ghidra_acceptance` (no compatible local Ghidra; host Java 17) |
| Release CTest | **199 passed + 1 skipped of 200** | `ctest --preset release --output-on-failure`, `.artifacts/1.6.0-dev/release-ctest.log`; same opt-in skip |
| Catch2 unit/integration | **181 cases / 12,703 assertions** Debug and Release | `firmware_tests "~[real]"`, `.artifacts/1.6.0-dev/{debug,release}-firmware-tests.log`; includes 6 new cases in `tests/unit/test_uefi_forensics.cpp` and all prior 1.5 tests |
| ASan+UBSan headless | **196 passed + 1 skipped of 197** | `ctest --preset sanitizers`, `.artifacts/1.6.0-dev/sanitizers-ctest.log`; only real-Ghidra opt-in skip |
| TSan headless | **195 passed + 1 skipped of 196** (excluding documented `integration:tst_ai`) | `ctest --test-dir build/tsan -E "integration:tst_ai"`, `.artifacts/1.6.0-dev/tsan-ctest.log`; the pre-existing Qt `tst_ai` TSan failure remains documented/excluded as in 1.5 |
| Qt 6.10 local GUI | **22/22 passed** | `QT_QPA_PLATFORM=offscreen build/debug/tests/tst_gui`, `.artifacts/1.6.0-dev/qt-gui.log`; includes expanded `intelligenceWorkflow` UEFI/Ghidra/Forensics/Graph tabs, fake-headless Ghidra run, report/graph export and scratch cleanup |
| Qt 6.4.2 container GUI | **22/22 passed** | `fs-qt64` Ubuntu 24.04 Qt 6.4.2 build of current read-only `/src` (`/artifacts/qt64-160-build`, scratch `/artifacts/qt64-160-scratch`), `.artifacts/1.6.0-dev/qt64-gui.log` |
| Screenshot campaign | **144 captures, 0 failed, 0 QML warnings** | `tools/run_native_screenshot_campaign.py` over four viewports/scales; 32 view names including `intelligence-uefi`, `intelligence-ghidra`, `intelligence-forensics`, `intelligence-graph` (4 captures each) plus `intelligence`; `.artifacts/1.6.0-dev/screenshots/` and `screenshots-campaign.log` |
| CLI intelligence acceptance | **ok=true** (release and debug) | `tools/run_intelligence_acceptance.py` exercised 1.5 baseline plus synthetic Python-built UEFI FV/FFS/PE modules: `intel uefi`, bounded/filtered `intel graph` JSON/DOT, Ghidra environment/unavailable-dir states, `intel semantic-diff` with conservative checks (`FSI-SEM-001/002/004`) and deterministic digest, stored comparison semantic payload, investigation create/link/reject mismatch/annotation/timeline, forensic JSON/HTML deterministic `analyticalDigest` separation/no-clobber, investigation graph annotation node `confirmed=false`, unlink/annotation removal, rules list, **0 scratch leftovers**; `.artifacts/1.6.0-dev/intelligence-acceptance.json` (release) and `intelligence-acceptance-debug.json` |
| Fuzz smoke | **0 findings/crashes** | Clang 21 ASan+UBSan+fuzzer `build/fuzz-local/fuzz_firmware`, new pure 1.6 hooks (UEFI intelligence/payload selection, forensics timeline, graph/DOT/filter, semantic diff, tight caps, no files/processes); 10 s empty-corpus run **2,508 runs / 11 s / 759 MB peak RSS**; 10 s evolved-corpus run **2,501 runs / 11 s / 780 MB peak RSS**; logs `.artifacts/1.6.0-dev/fuzz16-{empty,corpus}.log` |
| Localization | **10,045 complete messages, 0 unfinished** | `python3 tools/check_localization.py translations/firmwareScope_ro.ts translations/firmwareScope_ro.qm` passed (placeholders/newlines preserved); `lrelease` 10,045 finished/0 unfinished; Romanian catalog is machine-assisted, native linguistic review pending; 405-row CSV `.artifacts/1.6.0-dev/romanian-review-1.6.0-dev.csv` and summary JSON all `unreviewed-by-native-speaker` |
| Reproducible archive/package | **byte-identical A/B** | `FirmwareScope-1.6.0-dev-Linux-x86_64.tar.gz` **11,143,929 B** SHA-256 `6bbce6054b00aba2b7e67610e43d304b0b8a15e5e718a2fbc7d9c82b8382f155`; `.artifacts/1.6.0-dev/archive-evidence/`; extracted packaged binary `--version` = `FirmwareScope 1.6.0-dev`; log `repro-archives.log` |
| Packaged smoke & intelligence acceptance | **ok=true / ok=true** | Extracted archive in `/tmp/opencode/pkg16-extract`: `tools/smoke_packaged_app.py` (`packaged-smoke.json`: version/doctor/demo/search/templates/workspace backup/verify/restore) and `tools/run_intelligence_acceptance.py` (`packaged-intelligence-acceptance.json`: UEFI/semantic/graph/forensics/0 scratch leftovers) |
| Temporary storage | **0 B `.artifacts/scratch` after runs** | Measured `du -sb .artifacts/scratch` = **0** after acceptance, packaged smoke/acceptance, screenshot campaign, fuzz and archive reproducibility; owned `intel-*`/Ghidra scratch directories cleaned; unit/GUI tests assert no leftover owned dirs |
| Formatting/hygiene | **clean** | `clang-format-18 --dry-run --Werror` clean on all modified/new C++/headers; `git diff --check` clean; Python tools compile; QML warning gate 0 in GUI and screenshot campaign |
| GitHub Actions CI | **success (6/6 jobs)** | Run `50891181076` on implementation head `7bfbfc20edc778013199c51ced97c8c12b4723f4` (workflow_dispatch of commit now reachable on `development/1.6.0`): `hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke` all completed successfully; `.artifacts/1.6.0-dev/ci-run-50891181076.json` |

## Implemented scope checked by evidence

- **UEFI intelligence:** `UefiIntelligence` structured volumes/modules/sections/PE/TE linkage/Depex
  metadata/declared boot-stage/vendor structures/payload selection, optional snapshot `uefi` JSON,
  engine v2 with v1/v2 stored analysis compatibility; synthetic UEFI unit tests and CLI acceptance
  cover PE and Depex modules, sections, boot-stage projection, payload extraction/digest, malformed
  structure handling via existing parser limits and optional metadata round-trip.
- **Ghidra integration:** `GhidraIntelligence` environment diagnostics, snapshot/source hash
  re-verification, architecture check, isolated headless adapter invocation, stored provenance,
  interpretation classes (symbol/table name vs inferred function name vs decompiler pseudocode),
  cached/unsupported/TE/cancelled/changed-source/unavailable/incompatible states. Real Ghidra
  execution is not claimed; only the deterministic fake-headless fixture was exercised (plus
  existing optional real acceptance remains skipped).
- **Forensics:** SQLite schema v1→v2 transactional additive migration preserving analyses,
  future-schema refusal preserved; evidence hash/digest binding and mismatch refusal; mutable
  annotations; parsed metadata vs analyst-date timeline separation and no-invented-events behavior;
  deterministic JSON/HTML forensic report `analyticalDigest` stable across report timestamps with
  mutable annotations and volatile execution metadata separate.
- **Semantic differential/security review:** UEFI/volume/module/boot-stage/dependency/executable/
  config/certificate/component/finding deltas, conservative `FSI-SEM-001..007` and `FSI-UEFI-001`
  non-claiming checks, dotted-numeric version ordering only with explicit limitations, uncertain
  heuristic matches, deterministic digest repeatability, comparison/report integration.
- **Graph:** bounded node/edge/section/evidence/annotation caps and truncation flags/warnings,
  search/kind/show-inferred filters, confirmed vs inferred/annotation edges, layout compatible with
  native `RelationshipGraphView`, JSON/DOT deterministic export, investigation-scoped annotations.
- **Compatibility:** all 1.5 CTest/unit/CLI/GUI/QEMU/endurance-adjacent workflows and schemas still
  pass; v1 snapshots without optional `uefi`/`mtime`/`peTimestamp` load/digest-verify; prior 1.4/
  1.3/1.2/1.1/main branches untouched; no regressions observed in the executed 200-test matrix.

## External/owner gates still open

Real compatible Ghidra headless acceptance (host Java 17; Ghidra Java 25/binary not available),
ASUS revision 303 artifact, unavailable differential tools/vendor compilers, native Romanian
linguistic review of the machine-assisted 10,045-message catalog, physical desktop/keyboard/
screen-reader/multi-monitor/HiDPI acceptance (offscreen captures only), project license selection,
production signing/publication and any future 1.6.0 tag/promotion. No unsupported format is claimed
as analyzed, and absence of findings/differences/certificates never proves security, trust or
absence of compromise.
