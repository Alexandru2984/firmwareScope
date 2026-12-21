# FirmwareScope 1.5.0-dev Local Qualification Report

Branch/checkpoint: implemented incrementally on the existing `development/1.4.0` branch after the
finalized 1.4.0-dev evidence checkpoint (`5401c2eaef83c671f10c3447df9aa59ecf756ecf`, built from
verified `development/1.3.0`/`f4dfb36`). Implementation commit:
`30a08903c42cd0e09ebdd7689b37007f2dfb6502`; qualification/evidence documentation follows in a
separate docs-only commit. Immutable `main`/`1.0.0-rc.3` (`11e605b`),
`development/1.2.0` (`cf546be`) and `development/1.3.0` were preserved. No 1.5.0 release tag,
license selection, production signing, publication or `main` promotion occurred.

## Scope implemented

- Modular `src/intelligence/` pipeline: deterministic snapshot/evidence/finding/comparison models,
  bounded immutable project-local snapshot ingestion, recursive embedded + optional UEFI structural
  inspection, component inventory with conflicts, architecture-aware ELF/PE/TE binary intelligence
  (sections/segments/hashes, symbols, imports/exports, dependencies, build-id/compiler metadata,
  magic/embedded string candidates, hardening indicators), extensible offline security rule engine
  (14 built-in rules + validated custom rule pack + redacted secret/private-key evidence), explicit
  offline advisory dataset correlation, deterministic differential comparison, SQLite schema-v1
  verified history/cache, deterministic analytical JSON/HTML reports with volatile execution
  separation, validated SPDX 2.3/CycloneDX 1.5 SBOM export and safe bounded previews.
- `FileByteSource` extended overload with project-local snapshot directory, input-size cap and
  cancellation during copy (existing callers unchanged).
- Project-local owned `intel-*` scratch lifecycle with marker/PID/start-ticks/boot-ID cleanup and
  conservative stale recovery (only marked directories older than one hour whose process identity
  is inactive).
- Native QML **Firmware Intelligence** page (Firmware Dashboard, Explorer & Previews, Security
  Findings filters/detail, Firmware Comparison, Analysis Jobs & Reports), AppController async
  progress/cancel/export methods, Main navigation and screenshot view integration.
- `firmwareScope intel analyze|report|findings|compare|sbom|preview|list|show|comparisons|show-comparison|rules`
  CLI family with bounded option validation, atomic no-clobber export, JSON envelopes and exit codes.
- English documentation (`docs/firmware-intelligence.md`, architecture/security/testing/building/
  user-guide/cli/ai/performance/limitations/development-progress/checkpoint updates); Romanian
  catalog extended to **9,470 complete messages, 0 unfinished** (machine-assisted; native review
  pending) with 405-row unreviewed review-guide CSV.

## Verification matrix (actual local results)

| Gate | Result | Evidence / detail |
| --- | --- | --- |
| Debug build + CTest | **193 passed + 1 skipped of 194** | `cmake --build build/debug`, `QT_QPA_PLATFORM=offscreen ctest --preset debug`; only skip opt-in real Ghidra; `.artifacts/1.5.0-dev/debug-ctest.log`; includes `integration:intelligence_acceptance`, 6 `[intelligence]` unit cases, `localization:catalog`, `packaging:temp-lifecycle`, prior development/QEMU acceptance |
| Release build + CTest | **193 passed + 1 skipped of 194** | `cmake --preset release -DFIRMWARESCOPE_DISPLAY_VERSION=1.5.0-dev`, `cmake --build build/release`, `QT_QPA_PLATFORM=offscreen ctest --preset release`; only skip opt-in real Ghidra (no local Java 25/Ghidra); `.artifacts/1.5.0-dev/release-ctest.log` |
| Catch2 Debug | **175 test cases / 12,390 assertions passed** | `./build/debug/tests/firmware_tests "~[real]" --reporter compact`; includes 6 `[intelligence]` test cases (408 assertions) plus all prior cases; `.artifacts/1.5.0-dev/debug-firmware-tests.log` |
| Catch2 Release | **175 test cases / 12,390 assertions passed** | `.artifacts/1.5.0-dev/release-firmware-tests.log` |
| Localization | **9,470 complete messages, 0 unfinished** | `tools/check_localization.py translations/firmwareScope_ro.ts translations/firmwareScope_ro.qm` passed (placeholders/newlines preserved); lrelease 9,470 finished; native Romanian review pending; 405-row CSV `.artifacts/1.5.0-dev/romanian-review-1.5.0-dev.csv` and summary JSON generated, all rows `unreviewed-by-native-speaker` |
| Intelligence CLI acceptance | **ok=true** | `python3 tools/run_intelligence_acceptance.py build/debug/firmwareScope --output .artifacts/1.5.0-dev/intelligence-acceptance.json` and CTest `integration:intelligence_acceptance` in Debug+Release: synthetic CPIO baseline/target analysis (12 findings, 1 component, advisory match, redacted secrets/keys), cache hit/deterministic digest, JSON+HTML report and no-clobber/`--force`, findings filters, validated SPDX/CycloneDX SBOM, SHA-verified preview, comparison summary (`files +1 -3 ~1`, component version changed 1, findings introduced 1/carried 8/resolved 4), persisted comparison retrieval, history/show/rules, ZIP unsupported warning, invalid rule pack/input-limit/bad-option failures, 0 leftover `intel-*` scratch dirs, owned scratch cleaned |
| Qt 6.4.2 compatibility GUI | **22/22 passed** | `fs-qt64` Ubuntu 24.04 Qt 6.4.2.2 build of current read-only `/src`, `FIRMWARESCOPE_SCRATCH_DIR=/work/fs15-scratch`; includes `intelligenceWorkflow` and all prior 1.4 workflows; `.artifacts/1.5.0-dev/qt64-gui.log` |
| QML screenshots | **128 captures, 0 failed, 0 QML warnings** | 28 views including populated `intelligence` view (4 viewport/scale captures); total PNG 31,066,063 B; `intelligence` captures 1,068,336 B; `.artifacts/1.5.0-dev/screenshots/manifest.json` |
| Fuzz smoke/performance | **0 findings/crashes** | `fuzz_firmware` built with Clang ASan+UBSan+fuzzer and new pure intelligence boundary hooks; 10 s empty-corpus run 4,628 runs/11 s, final RSS 614 MB (reduced quarantine); 10 s default-options empty-corpus run 4,119 runs/11 s, RSS 928 MB; logs `.artifacts/1.5.0-dev/fuzz15-{empty,default}.log`; no parser checks weakened |
| ASan + UBSan | **190 passed + 1 skipped of 191** | `build/sanitizers`; preset `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`; `.artifacts/1.5.0-dev/sanitizers-ctest.log`; skip opt-in real Ghidra |
| TSan | **189 passed + 1 skipped of 190** (excluding documented `integration:tst_ai`) | `build/tsan`; `QT_QPA_PLATFORM=offscreen ctest --test-dir build/tsan --output-on-failure -E integration:tst_ai`; `.artifacts/1.5.0-dev/tsan-ctest.log`; skip opt-in real Ghidra |
| Reproducible archive/package | **byte-identical A/B** | `FirmwareScope-1.5.0-dev-Linux-x86_64.tar.gz` **10,437,456 B** SHA-256 `4ec71f63cf3024e349ac74d0d6254f67448e9c03a9fd9804fe5ac8935c7453d4`; A/B identical; `.artifacts/1.5.0-dev/archive-evidence/`; extracted packaged binary `--version` = `FirmwareScope 1.5.0-dev`; installed README/CHANGELOG/limitations match working tree; extracted smoke `ok=true`; packaged `run_intelligence_acceptance.py` `ok=true` (12 findings, 0 scratch leftovers, cleaned); packaged scratch base **0 B before / 0 B after smoke / 0 B after acceptance**; log `.artifacts/1.5.0-dev/repro-archives.log` |
| Preserved 1.4.0 workflows | **passed via CTest** | Debug/release CTest includes prior 187 tests plus 6 intelligence unit cases and `integration:intelligence_acceptance`; development acceptance, real QEMU/OVMF acceptance, temp-lifecycle (12 tests), packaging/metadata/localization, fault injection, interop/research suites passed; no prior test removed/relaxed |
| Temporary storage measurement | **0 B after project-local cleanup** | `.artifacts/scratch` measured **0 B** after acceptance/screenshot/fuzz/repro/packaged runs (manual dev workspace removed); dedicated packaged scratch base 0 B before/after; owned `intel-*` snapshot directories removed on success/failure/cancel/timeout; unit tests assert no leftover owned dirs |
| GitHub Actions CI | **success** (6/6 jobs) | Run `50866353532` on `development/1.4.0` head `30a08903c42cd0e09ebdd7689b37007f2dfb6502` (workflow_dispatch): `hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke` all completed successfully; `.artifacts/1.5.0-dev/ci-run-50866353532.json` |

## Honest boundaries and limitations

- Static/read-only evidence only; no firmware, script, binary or rule-pack content was executed,
  mounted, flashed or booted; no network endpoint or download was used. Absence of findings does not
  establish security, absence of vulnerabilities or compliance.
- Supported/partial/unsupported formats are documented honestly; TAR, ZIP, Intel HEX and Motorola
  S-record are not parsed/decoded (explicit warnings on recognition); BZip2/LZ4 are not decoded; UBI/
  UBIFS/ext/SquashFS/parser limits from prior milestones remain; bounded truncation is explicit.
- Security rules are bounded static heuristics/structural checks with documented false-positive/
  false-negative limits; matched credentials/private keys are redacted but presence is not proof of
  validity/use/exploitability; hardening indicators are header/symbol-based with unknown states for
  stripped binaries and no runtime enforcement claim; certificate parsing is metadata-only (no
  signature/trust verification).
- Offline advisory correlation requires an explicitly configured local dataset and only matches
  observed explicit component versions; no CVE/CVSS/exploitability/affected-product claim is
  fabricated and no NVD/OSV/CISA feed is bundled/downloaded. SBOM output is structurally validated
  by repository self-validators (not official external schema certification); unknown versions and
  dependencies remain unresolved.
- Comparison operates on deterministic snapshots; missing/truncated hashes produce explicit
  uncertainty; configuration line-level text diffs and semantic/behavioral equivalence are not
  inferred; introduced findings are newly observed static findings, not proof of security regression
  or exploitability, and binary changes alone are not classified as regressions.
- Resource budgets and 120 s cooperative timeout bound analysis; hostile/large inputs may fail,
  time out or be partially inspected with explicit errors/warnings. Custom rule packs are explicit
  owner-supplied local files with validated/bounded regex execution; owner bears rule quality and
  false-positive/negative responsibility.
- External/non-blocking gates remain: native Romanian linguistic review (machine-assisted catalog),
  real Ghidra Java 25 (host Java 17), ASUS revision 303 artifact, locally unavailable differential
  tools and cross-architecture compilers/emulators/trusted firmware (static format recognition and
  honest unavailable states only), physical desktop/accessibility/HiDPI acceptance, project license,
  production signing/publication and any 1.5.0 release tag/promotion.
