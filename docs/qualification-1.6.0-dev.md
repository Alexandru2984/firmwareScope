# Qualification Evidence — FirmwareScope 1.6.0-dev

Development increment on the dedicated `development/1.6.0` branch created from the validated
`development/1.5.0` baseline after finalized 1.5.0-dev code/evidence (`30a0890`/`9f6d35e`),
building on `5401c2e`/`development/1.3.0` (`f4dfb36`) while preserving
immutable `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` (`cf546be`), `development/1.3.0` and the
`development/1.5.0` baseline ref (`9f6d35e`). The previously pushed `development/1.4.0` ref was
left unchanged; no history was rewritten, reset, rebased or force-pushed.
Version/display `1.6.0-dev`. No 1.6.0 tag, license, production signing, publication, flashing or
`main` promotion occurred. This evidence records only what was actually run locally in
`.artifacts/1.6.0-dev/` at current head `bd7e07c` (building on the earlier 1.6.0-dev scope
`7bfbfc2`/`004ea2e`); external gates are listed explicitly at the end.

## Verification matrix

| Area | Result | Evidence / notes |
| --- | --- | --- |
| Debug CTest | **211 passed + 1 skipped of 212** | `ctest --preset debug --output-on-failure`, `.artifacts/1.6.0-dev/debug-ctest.log`; only skip is opt-in `integration:real_ghidra_acceptance` (no compatible local Ghidra; host Java 17) |
| Release CTest | **211 passed + 1 skipped of 212** | `ctest --preset release --output-on-failure`, `.artifacts/1.6.0-dev/release-ctest.log`; same opt-in skip |
| Catch2 unit/integration | **193 cases / 13,317 assertions** Debug and Release | `firmware_tests "~[real]"`, `.artifacts/1.6.0-dev/{debug,release}-firmware-tests.log`; includes 6 UEFI/forensics/semantic/graph/Ghidra cases plus Android boot/sparse/security caches in `test_android_boot.cpp`, dedupe/entropy in `test_binary_dedupe.cpp`, and UBI/UBIFS parsing/malformed/bomb/cycle/extraction cases in `test_embedded.cpp`, with all prior 1.5 tests |
| ASan+UBSan headless | **208 passed + 1 skipped of 209** | `ctest --test-dir build/sanitizers --output-on-failure` with `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1` and `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`, `.artifacts/1.6.0-dev/sanitizers-ctest.log`; only real-Ghidra opt-in skip |
| TSan headless | **207 passed + 1 skipped of 208** (excluding documented `integration:tst_ai`) | `ctest --test-dir build/tsan --output-on-failure -E "integration:tst_ai"`, `.artifacts/1.6.0-dev/tsan-ctest.log`; the pre-existing Qt `tst_ai` TSan failure remains documented/excluded as in 1.5 |
| Qt 6.10 local GUI | **22/22 passed** | `QT_QPA_PLATFORM=offscreen build/debug/tests/tst_gui`, `.artifacts/1.6.0-dev/qt-gui.log` (43 s); includes expanded `intelligenceWorkflow` UEFI/Ghidra/Forensics/Graph tabs, fake-headless Ghidra run, report/graph export and scratch cleanup |
| Qt 6.4.2 container GUI | **22/22 passed** | `fs-qt64` Ubuntu 24.04 Qt 6.4.2 build of current read-only `/src` (`/artifacts/qt64-m2`, scratch `/artifacts/qt64-scratch`), `.artifacts/1.6.0-dev/qt64-gui.log`; 22/22 passed (30 s) |
| Screenshot campaign | **144 captures, 0 failed, 0 QML warnings** | `tools/run_native_screenshot_campaign.py` over four viewports/scales; 32 view names including `intelligence-uefi`, `intelligence-ghidra`, `intelligence-forensics`, `intelligence-graph` (4 captures each) plus `intelligence`; `.artifacts/1.6.0-dev/screenshots/` and `screenshots-campaign.log` |
| CLI intelligence acceptance | **ok=true** (release and debug) | `tools/run_intelligence_acceptance.py` exercised 1.5 baseline plus synthetic Python-built UEFI FV/FFS/PE modules: `intel uefi`, bounded/filtered `intel graph` JSON/DOT, Ghidra environment/unavailable-dir states, `intel semantic-diff` with conservative checks (`FSI-SEM-001/002/004`) and deterministic digest, stored comparison semantic payload, investigation create/link/reject mismatch/annotation/timeline, forensic JSON/HTML deterministic `analyticalDigest` separation/no-clobber, investigation graph annotation node `confirmed=false`, unlink/annotation removal, rules list, Android boot/sparse fixtures (`FSI-BOOT-001/002/003`, 2 boot components, OS version 14.0.0, sparse expanded 512 bytes / 2 chunks, `embedded-research` JSON, formats primary id), synthetic UBIFS/UBI fixtures (standalone `filesystem.ubifs`, UBI volume/files/symlink artifacts, support-matrix entries, `FSI-CFG-001` from UBIFS `etc/sshd_config`, 0 scratch leftovers), **0 scratch leftovers**; `.artifacts/1.6.0-dev/intelligence-acceptance.json` (release) and `intelligence-acceptance-debug.json` |
| Fuzz smoke | **0 findings/crashes** | Clang 21 ASan+UBSan+fuzzer `build/fuzz-local/fuzz_firmware`, new pure 1.6 hooks (UEFI intelligence/payload selection, forensics timeline, graph/DOT/filter, semantic diff, Android boot/sparse parse-JSON-bounded expansion, synthetic valid-CRC UBIFS inode/dentry/data and bounded LZO/zlib/zstd decoding, tight caps, no files/processes); 10 s empty-corpus run **1,950 runs / 11 s / 675 MB peak RSS**; 10 s evolved-corpus run **1,760 runs / 11 s / 690 MB peak RSS**; logs `.artifacts/1.6.0-dev/fuzz16-{empty,corpus}.log` |
| Localization | **10,270 complete messages, 0 unfinished** | `python3 tools/check_localization.py translations/firmwareScope_ro.ts translations/firmwareScope_ro.qm` passed (placeholders/newlines preserved); `lrelease` 10,270 finished/0 unfinished; Romanian catalog is machine-assisted, native linguistic review pending; 405-row CSV `.artifacts/1.6.0-dev/romanian-review-1.6.0-dev.csv` and summary JSON all `unreviewed-by-native-speaker` |
| Reproducible archive/package | **byte-identical A/B** | `FirmwareScope-1.6.0-dev-Linux-x86_64.tar.gz` **11,286,518 B** SHA-256 `1aaa50b9969f493d876adea14d8f0dc41b58c89ff473d6d4d903f9df3e5446ed`; `.artifacts/1.6.0-dev/archive-evidence/`; extracted packaged binary `--version` = `FirmwareScope 1.6.0-dev`; log `repro-archives.log` |
| Packaged smoke & intelligence acceptance | **ok=true / ok=true** | Extracted archive in `/tmp/opencode/pkg16-extract`: `tools/smoke_packaged_app.py` (`packaged-smoke.json`: version/doctor/demo/search/templates/workspace backup/verify/restore) and `tools/run_intelligence_acceptance.py` (`packaged-intelligence-acceptance.json`: UEFI/semantic/graph/forensics/Ghidra states/Android boot-sparse/UBIFS-UBI fixtures/0 scratch leftovers) |
| Temporary storage | **0 B `.artifacts/scratch` after runs** | Measured `du -sb .artifacts/scratch` = **0** after acceptance, packaged smoke/acceptance, screenshot campaign, fuzz and archive reproducibility; owned `intel-*`/Ghidra scratch directories cleaned; unit/GUI tests assert no leftover owned dirs |
| Formatting/hygiene | **clean** | `clang-format-18 --dry-run --Werror` clean on all changed/new C++/headers since `9f6d35e`; `git diff --check` clean; all Python tools compile; QML warning gate 0 in GUI and screenshot campaign |
| GitHub Actions CI | **last recorded success (6/6 jobs) on `7bfbfc2`** | Run `50891181076` for earlier implementation head `7bfbfc20edc778013199c51ced97c8c12b4723f4` (`hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke`); `.artifacts/1.6.0-dev/ci-run-50891181076.json`. Current head `bd7e07c` was locally validated with the matrix above; no new CI result is claimed here |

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
- **Android boot/sparse (continuation commit `004ea2e`):** bounded Android boot image v0-v4 header/
  page/layout/component parsing with checked arithmetic, bounded component SHA-256 metadata, OS
  version/patch/cmdline/security fields, recursive component analysis (kernel/ramdisk CPIO/gzip,
  second/recovery DTBO/DTB/signature), and Android sparse header/chunk parsing with bounded
  RAW/FILL/DONT_CARE/CRC-32 expansion, CRC chunk and optional header checksum verification, and
  explicit refusal on truncation/limits/ratio/checksum errors; integrated into format probing,
  embedded parsing/research/JSON/support matrix, CLI formats/embedded-research/intelligence and
  pure fuzz hooks. Header-declared metadata is never claimed as runtime state; stored boot IDs are
  reported as unverified bytes.
- **Security rules (continuation):** `FSI-BOOT-001` (declared permissive SELinux), `FSI-BOOT-002`
  (declared disabled verification directive) and `FSI-BOOT-003` (declared debug/root authorization
  property) evaluate exact parsed boot-cmdline tokens as confirmed static declarations with
  evidence, remediation and explicit runtime-unverified limitations; built-in ruleset/cache identity
  `1.6.0-builtin-3` / `builtin-1.6.0-v3`; option gating and clean-cmdline non-emission covered.
- **Binary analysis (continuation):** bounded evenly-sampled Shannon entropy metadata for ELF/PE
  binaries and sections (session limits/caps, JSON round-trip, HTML/QML display with sampled byte
  counts); content SHA-256 reuse of parsed ELF metadata in embedded Linux analysis and parsed
  binary records in binary intelligence preserving per-node path/provenance and read/budget
  semantics; reproducible duplicate-ELF workload benchmark (`0.6409 s` baseline median vs
  `0.6072 s` optimized median over 5 cold-workspace runs, identical output counts) recorded in
  `docs/performance.md`.
- **UBI/UBIFS (continuation commit `bd7e07c`):** UBI parsing corrected to the on-flash
  big-endian EC/VID/volume-table format and kernel CRC-32 convention with bounded PEB-size
  discovery, sqnum-selected LEB mappings and layout validation; `src/formats/Ubifs.cpp` provides
  bounded read-only UBIFS superblock/inode/dentry/data parsing with metadata/data CRC checks,
  hardlinks/symlinks/device descriptors, unsafe-name/cycle containment and lazy 4096-byte block
  decoding for none/LZO1X (pure bounds-checked in-process decoder)/raw zlib-deflate/zstd;
  integrated with embedded tree parsing, Linux analysis, safe extraction, research support matrix,
  CLI acceptance and fuzz hooks. Unit tests cover clean/malformed/truncated/cycle/CRC/compression/
  bomb/header corruption cases; local mtd-utils-generated (untracked)
  `/tmp/opencode/ubi-real/root2.ubi` verified UBI/UBIFS mapping and three file SHA-256 values
  including 5000-byte LZO-compressed content plus metadata-only symlink/device extraction.
  Journal replay, orphan cleanup, LPT reconstruction, encryption decryption and HMAC verification
  are explicitly not implemented.
- **Compatibility:** all 1.5 CTest/unit/CLI/GUI/QEMU/relocatable-packaging workflows and schemas
  still pass; v1 snapshots without optional `uefi`/`mtime`/`peTimestamp`/entropy fields load and
  digest-verify; prior 1.4/1.3/1.2/1.1/main branches untouched; no regressions observed in the
  executed 212-test matrix.

## External/owner gates still open

Real compatible Ghidra headless acceptance (host Java 17; Ghidra Java 25/binary not available),
ASUS revision 303 artifact, unavailable differential tools/vendor compilers, native Romanian
linguistic review of the machine-assisted 10,270-message catalog, physical desktop/keyboard/
screen-reader/multi-monitor/HiDPI acceptance (offscreen captures only), project license selection,
production signing/publication and any future 1.6.0 tag/promotion. No unsupported format is claimed
as analyzed, and absence of findings/differences/certificates never proves security, trust or
absence of compromise.
