# FirmwareScope 1.2.0-dev Local Qualification Report

Implementation commit: `c079371f41b0b00b7c898104a2f804351ec2ecac` on `development/1.2.0`.

This report records actual local verification on branch `development/1.2.0`, based on verified
`development/1.1.0` (`c91fccb` implementation, `06e428b` CI evidence, `3303dcf` FIT CRC-32/OpenWrt
Filogic acceptance) and preserving immutable `1.0.0-rc.3` on `main` (`11e605b`). It is a development
milestone report, not a final release claim. No firmware was flashed, executed, written or
committed; no raw devices, `/dev/mem`, sudo, network upload, system changes, production signing
keys or privileged operations were used.

## Scope implemented

- Versioned binary features (`firmwarescope.binary-features.v1`), exact full-byte / normalized /
  section-content / PT_LOAD-segment-content identity with provenance, and a real sectionless-ELF
  normalized-digest defect fixed after OpenWrt acceptance.
- Explainable weighted-Jaccard similarity with explicit dimensions, coverage, thresholds,
  matching/conflicting samples and cross-architecture/format boundaries; bounded inverted-index
  candidate search with explicit truncation; Markdown/JSON reports.
- Function feature/correspondence metadata (schema/origin/similarity/confidence/ambiguity/
  incomparability), Markdown report and Ghidra cache identity extension.
- Declared ELF/PE/TE/package dependency research states, bounded reverse declared-impact
  projection, SPDX 2.3/CycloneDX 1.5 document comparison and offline advisory correlation.
- Corpus schema v4 additive migration (`binary_features` table/indexes) preserving old rows;
  tests for v3→v4 and staged v1/v2 migration.
- Deterministic 14-entry/15-pair benign evaluation dataset (`binary-eval`) with threshold sweep,
  candidate retrieval recall and function correspondence metrics; malformed/bounds tests and
  extended libFuzzer harness.
- Native QML Binary Research workspace with Binary Intelligence, Function Compare, Component
  Evolution and Dependency Research tabs; controller background jobs/cancellation/reset; updated
  screenshot harness and 88-image offscreen campaign.
- Romanian catalog extended to **7,747 complete messages, 0 unfinished** with placeholder/newline
  validation; new translations machine-assisted/manual-corrected; native-speaker review pending.

## Verification matrix (actual results)

| Gate | Result | Evidence / detail |
| --- | --- | --- |
| Release build + CTest | **168 passed + 1 skipped of 169** | `cmake --build build/release`; `QT_QPA_PLATFORM=offscreen ctest --preset release`; skip is opt-in real Ghidra; includes real QEMU/OVMF acceptance, fault injection, relocatable install, packaging metadata, localization and new `research:binary-eval`, `research:binary-similar-cli`, `research:function-compare-markdown-cli` |
| Debug build + CTest | **168 passed + 1 skipped of 169** | `cmake --build build/debug`; `ctest --preset debug`; same skip |
| Catch2 | **156 cases / 10,822 assertions passed** | `build/release/tests/firmware_tests --reporter compact`; includes new binary feature/exact/approx, corpus v4/migration, dependency/advisory, SBOM compare, deterministic evaluation and malformed/bounds tests |
| ASan + UBSan | **165 passed + 1 skipped of 166** | `build/sanitizers`; `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`; skip real Ghidra |
| TSan | **164 passed + 1 skipped of 165** | `build/tsan`, excluding documented `integration:tst_ai`; skip real Ghidra |
| Host Qt offscreen GUI | **19/19 passed** | Qt 6.10.2; included in Debug/Release CTest; new Binary Research workspace workflow and all four tabs |
| Qt 6.4.2 container GUI | **19/19 passed** | Existing `fs-qt64` Ubuntu 24.04/Qt 6.4.2.2 environment; rebuilt; binary research test pass; `researchCorpusWorkflow` **10/10 fresh-process lifecycle cycles** |
| QML screenshot campaign | **88 captures, 0 failed, 0 QML warnings** | Actual offscreen `QQuickWindow::grabWindow()` with synthetic fixtures; 18 views × 4 viewports/scales, including 19 Binary Research captures (3,740,544 B total across binary views); manifest `.artifacts/1.2.0-dev/screenshots/manifest.json` |
| Localization | **7,747 complete messages, 0 unfinished** | `tools/check_localization.py translations/firmwareScope_ro.ts translations/firmwareScope_ro.qm`; placeholders/newlines preserved; native review pending |
| libFuzzer | **2,345 runs / 22 s, 0 findings, peak RSS 1,498 MB** | Clang 21 ASan+UBSan+fuzzer, `-max_len=4096 -timeout=3 -rss_limit_mb=2048`; `.artifacts/1.2.0-dev/fuzz-1.2.0-dev-final.log`; reduced ASan quarantine run 1,464 runs/11 s, peak 751 MB; earlier empty-corpus run 5,772 runs/9 s peak 717 MB |
| Memory investigation | completed | Default ASan quarantine/corpus 1,369–1,498 MB versus reduced quarantine 751–855 MB and empty corpus 717 MB; no leak finding; high RSS is instrumentation/quarantine/corpus contribution, not demonstrated parser leak; no diagnostics suppressed |
| Differential embedded checks | **6 passed / 0 failed / 4 skipped** | `build/release/embedded-crosscheck.json`; available read/fdisk tools; `dtc`/`ifdtool`/`cbfstool`/`dumpimage` absent/skipped |
| Exchange v1 / HardwareScope conformance | FirmwareScope **0 failures**, **9 external Rust mismatches recorded** | `tools/run_interop_conformance.py` with release binary and pinned HardwareScope 0.10.0: 80 vectors / 32 cases, `ok=true`, external mismatches unchanged (`.artifacts/1.2.0-dev/conformance.json`); HardwareScope repo not modified |
| Real Ghidra acceptance | **blocked/skipped, not claimed** | Local snap Ghidra 12.2.1 requires Java 25; host has OpenJDK 17.0.21.1. Running `[real]` with explicit `FS_REAL_GHIDRA_DIR=/snap/ghidra/49/ghidra` failed validation with version policy error, so CTest opt-in gate remains skipped. No unsupported override was used. |
| Reproducible archive | **byte-identical A/B** | `FirmwareScope-1.2.0-dev-Linux-x86_64.tar.gz` **8,433,387 B** SHA-256 `0f5ee7839cb609fdf71984dbc0af9c20f0d66ae29e46753e4ad1f5c1de77cc4f` (A/B identical, `.sha256` verified); extracted package smoke `ok=true` (version 1.2.0-dev, doctor, demo/inspect, search, workspace backup/verify/restore, offscreen GUI launch), packaged `binary-eval` metrics matched release and packaged dependency graph reproduced 314 nodes/727 declarations/724 resolved/3 missing; installed README/CHANGELOG/limitations match working tree |

- Existing GitHub Actions workflow `CI` was manually dispatched on `development/1.2.0` at evidence commit `1e35cb58042119ae374c16d00b7bc434e2b7b9e4` (implementation commit `c079371f41b0b00b7c898104a2f804351ec2ecac`): **run 50677349377 completed success on all six jobs** (`hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke`), including the new CLI research tests and extended libFuzzer harness. `main` remains untouched at immutable rc.3 `11e605b`; no merge/publication occurred.

## Deterministic evaluation results

Manifest: `tests/fixtures/eval/binary-evaluation.json` (14 entries: baseline O0, stripped O0, O2,
renamed symbol, modified implementation, added/removed function, build-ID change, shared library,
duplicate library entry, stripped library, extra-dependency library, linked consumer, unrelated
executable and committed synthetic PE32+ fixture; 15 declared pairs and 4 function comparison
tasks/12 expected mappings). Release `binary-eval` measured 0.08 s / 46,404 KiB.

- Pair classification: TP 10, FP 2, TN 3, FN 0; precision 0.8333, recall 1.0000, F1 0.9091,
  accuracy 0.8667. Exact full-byte: precision/recall/F1 1.0000 (1 pair). Candidate retrieval:
  10/10 = 1.0000. Function correspondence (scope-only listed functions): TP 12, FP 0, FN 0,
  precision/recall/F1 1.0000.
- Threshold sweep (same-arch/format pairs): `0.30 → P 0.833/R 1.000`; `0.40/0.50/0.60 → P 1.000/R
  1.000`; `0.70/0.75 → P 1.000/R 0.800`; `0.80 → P 1.000/R 0.500`; `0.90 → P 1.000/R 0.400`.
- False positives at default weak threshold are two unrelated small ELF executables (scores
  0.364/0.376 from shared layout/build metadata), demonstrating low-specificity weak evidence.
  The dataset is small/synthetic with a declared scope; metrics are not a general accuracy or
  probability-calibration guarantee.

## Real authorized read-only acceptance (release measurements)

Artifacts are under `.artifacts/1.2.0-dev/release-acceptance/`; no images are committed.

- **OpenWrt 23.05.5 x86-64 combined image** (official, checksum verified; SHA-256
  `9a720d0f41301469eb83d7a22a4e3763b31eb10c7db9f65efe6c17baab48eb91`, 126,353,408 B): corpus add
  2.33 s / 239,864 KiB; 1,301 artifacts (1,301 due explicit Linux-analysis bounds; import status
  `partial`, flagged), 991 unique artifacts, **162 binary features** (94 PT_LOAD-segment basis, 68
  section basis, 162 distinct normalized hashes after fix), 152 packages, 22 components, DB
  14,274,560 B, feature JSON 656,911 B (avg 4,055 B/record). Exact busybox artifact
  `8a55675b...ba23984fe`: 1 full-byte occurrence, no false normalized group. Candidate search:
  0.02 s / 52,696 KiB; 162 indexed features, 20 generated/compared, 20 result(s) at limit 20.
  Dependency graph: 314 nodes (162 executable, 152 package), 727 declarations (724 uniquely
  resolved, 3 missing in scope, 0 ambiguous/cycles); 0.04 s; reverse impact on
  `package:opkg:libc` reached 146 declared dependents at depth 2 (0.04 s).
- **OpenWrt 23.05.5 MediaTek Filogic FIT** (official, checksum verified; SHA-256
  `0f44eaf9bdcfd761b6e855f5c38112abf72646762cff5128dd88344807953d4e`, 11,010,653 B): corpus add
  1.70 s / 198,816 KiB; 1,404 artifacts, 178 binary features, 172 packages, 41 components, DB
  15,466,496 B, feature JSON 634,088 B; status `partial` flagged due Linux-analysis bounds/trailing
  FIT data. Dependency graph: 350 nodes, 857 declarations (854 resolved, 3 missing, 0 cycles),
  0.05 s.
- **NETGEAR RAX40 `V1.0.6.106_1.0.1`** (owner-authorized local read-only; SHA-256
  `f05acc7e03be14014c70746c896fcf6d0a4a00a95a9f12797700c2b1c75be417`, 39,706,833 B): corpus add
  6.22 s / 278,480 KiB; 4,185 artifacts, 727 binary features, 467 packages, 24 components, DB
  31,240,192 B, feature JSON 2,163,788 B; status `partial` flagged (bounded/truncated). Dependency
  graph: 1,194 nodes, 4,303 declarations (4,250 resolved, 53 missing in scope, 0 cycles), 0.15 s.
  Bounded `FunJSQ` searches over indexed strings/components/paths returned 0 rows; this does not
  establish FunJSQ absence or presence, and a reference alone would not establish installation.
- **ASUS G614FM BIOS revision 317** (owner-authorized local read-only; SHA-256
  `2fd697391ed1d8bddf7641bbe0d3060a429a427764832144f1aec8bb07806952`, 33,556,480 B): corpus add
  1.96 s / 214,752 KiB; 3,595 artifacts, 486 binary features, 2 components, DB 20,811,776 B; 0
  declared dependency edges. **ASUS revision 303 remains unavailable locally** and requires a
  user-provided authorized artifact path or URL; no other motherboard firmware was substituted.
- **SBOM/advisory**: embedded OpenWrt SPDX 2.3 27,359 B / 23 packages and CycloneDX 1.5 47,477 B
  / 22 components generated and validated; self-comparison passed with 23 unchanged entries and
  `generatedByFirmwareScope=true`. No real two-revision comparison was claimed. Synthetic
  owner-authored advisory dataset (`synthetic-owner-authored-advisory-correlation-fixture`,
  version `2026.12-demo`, updated `2026-12-20T00:00:00Z`, explicit source) correlated `busybox
  1.36.1-1` as one potential version match (`SYNTHETIC-0001`, unconfirmed applicability) among 22
  components and 152 packages; no vulnerability conclusion.

## Corpus migration, cache and storage

- Schema v4 adds only `binary_features` + indexes; populated v3→v4 migration and v2/v1 staged
  migration tested; read-only open of historical schema rejected with explicit migration message;
  backup/verify/restore migration tests pass. Existing rows are untouched and features can be
  rebuilt explicitly.
- Measured feature JSON storage: OpenWrt x86 4,055 B/record, Filogic 3,562 B, RAX40 2,976 B,
  ASUS317 2,301 B. SQLite query plans use covering/index searches for artifact, raw digest,
  normalized digest and architecture/format filters. Database sizes include all existing metadata
  and inspectable artifact occurrence metadata; no payload bytes are stored.
- Ghidra cache key includes parser version, export schema, function feature schema, analysis
  profile, payload hash, Ghidra version and analysis parameters; stale entries are rejected.
- Direct release latency/RSS measurements: `binary-features` 0.01 s / 42,060 KiB;
  `binary-similar` 0.01 s / 43,036 KiB; `function-compare` 0.02 s / 44,792 KiB; `sbom-compare`
  0.01 s / 42,268 KiB; `binary-search` 0.02 s / 52,696 KiB; `binary-eval` 0.08 s / 46,404 KiB;
  single-firmware dependency research 0.04–0.15 s. These are single-host bounded measurements,
  not cross-host guarantees.

## Development package (not published or installed system-wide)

Reproducible archive: `/tmp/opencode/repro-120/pkg-a/FirmwareScope-1.2.0-dev-Linux-x86_64.tar.gz`,
copied locally to `.artifacts/1.2.0-dev/FirmwareScope-1.2.0-dev-Linux-x86_64.tar.gz` with `.sha256`.
Size 8,433,387 B; SHA-256
`0f5ee7839cb609fdf71984dbc0af9c20f0d66ae29e46753e4ad1f5c1de77cc4f`; A/B byte-identical.
Extracted package smoke (`tools/smoke_packaged_app.py`, offscreen) returned `ok=true` for version
1.2.0-dev, doctor, demo/inspect, global search, workspace backup/verify/restore and GUI launch;
packaged `binary-eval` matched release metrics and packaged OpenWrt dependency research reproduced
314 nodes / 727 declarations / 724 resolved / 3 missing. Installed README/CHANGELOG/limitations
match the working tree. No package was uploaded, signed or installed system-wide.

## Honest remaining gates

- Real Ghidra `[real]` acceptance blocked by local Java 25 mismatch; real ACPICA acceptance and
  unavailable differential tools (`dtc`, `ifdtool`, `cbfstool`, `mkimage`, `dumpimage`) not run.
- ASUS revision 303 absent; RAX40/OpenWrt corpus states are bounded `partial` where flagged;
  absence in bounded index is not global absence.
- Native Romanian linguistic review; project license; production signing/publication; physical
  desktop/screen-reader/multi-monitor/HiDPI acceptance; external HardwareScope Rust defects
  (9 recorded conformance mismatches) remain open owner/external gates.
- Full 20-minute endurance was not re-run for 1.2.0; prior rc.3 endurance qualification remains
  historical evidence and 1.2.0 timing/RSS checks are bounded per-workflow measurements.
