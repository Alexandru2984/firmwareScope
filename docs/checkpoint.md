# FirmwareScope Milestone Checkpoints

## 1.6.0-dev working checkpoint (dedicated development/1.6.0 branch)

- Branch/checkpoint: 1.6.0-dev work is on dedicated `development/1.6.0` created from the validated
  `development/1.5.0` baseline (`9f6d35e`, code `30a0890`), which builds on
  `5401c2e`/`development/1.3.0` (`f4dfb36`); `development/1.5.0` preserves the 1.5.0 baseline and
  the previously pushed `development/1.4.0` reference was left unchanged (no rewrite/force-push);
  immutable `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` (`cf546be`) and `development/1.3.0`
  preserved. Version/display `1.6.0-dev`; no 1.6.0 tag, license, signing, publication or main
  promotion.
- Implemented: structured `UefiIntelligence`; optional isolated `GhidraIntelligence` provenance/
  states; `FirmwareForensics` workspace + SQLite schema v2 migration; `FirmwareSemanticDiff` +
  conservative `FSI-UEFI-001`/`FSI-SEM-001..007` review checks; bounded `IntelligenceGraph` +
  DOT/JSON; deterministic forensic JSON/HTML reports; extended `intel` CLI; native QML UEFI Modules/
  Ghidra RE/Forensics/Relationship Graph tabs + semantic comparison display; tests/fuzz hooks/
  screenshots/docs; Romanian catalog **10,270 complete messages, 0 unfinished** (machine-assisted;
  native review pending; 405-row unreviewed CSV); continuation commit `004ea2e` added Android boot
  v0-v4/sparse parsing and bounded verified expansion, `FSI-BOOT-001..003`, bounded binary/section
  entropy metadata, content-hash binary/ELF metadata reuse and workload benchmark evidence;
  continuation commit `bd7e07c` corrected big-endian UBI volume/LEB mapping and added bounded
  read-only UBIFS inode/dentry/data parsing with CRC checks and none/LZO1X/raw-deflate/zstd lazy
  block decoding, safe extraction/Linux analysis/acceptance/fuzz integration.
- Local evidence under `.artifacts/1.6.0-dev/` (see `docs/qualification-1.6.0-dev.md`) at head
  `bd7e07c`: Debug/Release CTest **211 passed + 1 skipped of 212**; Catch2 **193 cases / 13,317
  assertions**; ASan+UBSan **208 passed + 1 skipped of 209**; TSan excluding documented
  `integration:tst_ai` **207 passed + 1 skipped of 208**; Qt 6.10 local and Qt 6.4.2 container GUI
  **22/22**; screenshots **144 captures, 0 failed, 0 QML warnings**; fuzz 10 s 0 findings (1,950 +
  1,760 runs, Android + synthetic valid-CRC UBIFS/LZO/zlib/zstd hooks included); CLI acceptance
  `ok=true` (UEFI/semantic/graph/forensics/Ghidra states/Android boot-sparse/UBIFS-UBI fixtures/0
  scratch leftovers); reproducible archive `FirmwareScope-1.6.0-dev-Linux-x86_64.tar.gz`
  byte-identical A/B **11,286,518 B** SHA-256
  `1aaa50b9969f493d876adea14d8f0dc41b58c89ff473d6d4d903f9df3e5446ed`; packaged smoke and packaged
  intelligence acceptance `ok=true`; `.artifacts/scratch` **0 B** after cleanup; last recorded
  GitHub Actions CI run `50891181076` on earlier head `7bfbfc2` all 6 jobs success (`hygiene`,
  `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke`); current head locally validated,
  no new CI result claimed.

## 1.5.0-dev working checkpoint (existing development/1.4.0 branch)

- Branch/checkpoint: 1.5.0-dev work is on existing `development/1.4.0` after finalized 1.4.0-dev
  evidence commit `5401c2e` (itself on verified `development/1.3.0`/`f4dfb36`); immutable
  `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` (`cf546be`), `development/1.3.0` preserved.
  Version/display `1.5.0-dev`; no 1.5.0 tag, license, signing, publication or main promotion.
- Implemented: modular `src/intelligence/` pipeline (snapshot ingestion, recursive/UEFI inspection,
  binary intelligence/hardening, static security rules + custom pack + offline advisories,
  deterministic differential comparison, persisted verified cache/history, deterministic JSON/HTML
  reports + validated SPDX/CycloneDX SBOM, safe preview), `FileByteSource` project-local bounded
  snapshot overload, `intel` CLI, native Firmware Intelligence QML page/controller/navigation/
  screenshot integration, unit/CLI/GUI/fuzz tests, English documentation and 9,470-message Romanian
  catalog (machine-assisted; native review pending).
- Local evidence under `.artifacts/1.5.0-dev/` (see `docs/qualification-1.5.0-dev.md`):
  Debug and Release CTest **193 passed + 1 skipped of 194** (only opt-in real Ghidra); Catch2 Debug/
  Release **175 test cases / 12,390 assertions**; ASan+UBSan **190 passed + 1 skipped of 191**;
  intelligence CLI acceptance `ok=true` (12 findings, cache/determinism/SBOM/report/no-clobber/
  comparison/preview/unsupported/limits, 0 scratch leftovers); Qt 6.4.2 GUI **22/22**; screenshots
  **128 captures, 0 failed, 0 QML warnings** (4 populated `intelligence` captures); fuzz 10 s runs
  0 findings (empty corpus 4,628 runs/614 MB; default 4,119 runs/928 MB); reproducible archive
  `FirmwareScope-1.5.0-dev-Linux-x86_64.tar.gz` byte-identical A/B **10,437,456 B** SHA-256
  `4ec71f63cf3024e349ac74d0d6254f67448e9c03a9fd9804fe5ac8935c7453d4`; packaged smoke `ok=true`;
  packaged intelligence acceptance `ok=true`; packaged scratch base 0 B before/after; Romanian
  catalog **9,470 complete messages, 0 unfinished** (machine-assisted; 405-row CSV, native review
  pending); TSan **189 passed + 1 skipped of 190** (documented `tst_ai` exclusion); GitHub Actions CI run `50866353532` on implementation head `30a0890` all 6 jobs success (`hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke`).

## 1.4.0-dev working checkpoint (development/1.4.0)

- Branch: `development/1.4.0` created from verified `development/1.3.0` (`f4dfb36`); immutable
  `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` (`cf546be`) and `development/1.3.0` preserved.
  Version/package display `1.4.0-dev`; prior schemas/behavior preserved.
- Implemented: `DevelopmentCapabilities.{h,cpp}` architecture/virtual-platform capability registry
  and EDK II readiness; controlled upstream `registered_edk2_tree` backend preflight/invocation
  preserving freestanding X64 backend; manifest v2 fields; architecture-qualified build/validation
  profiles and platform preflight; Development Store schema v3 additive build/validation matrix
  persistence; `DevelopmentMatrix.{h,cpp}` bounded build/validation matrix planning/execution
  (concurrency 1–4, cancellation, failure isolation, safe labelled cache reuse, deterministic
  reports/cross-architecture comparison); metadata-only corpus and case evidence integration for
  matrices; QML `ArchitecturePage.qml` and `BuildMatrixPage.qml`, Development/Lab/Assistant
  integration and `architecture` assistant context; CLI `dev arch`, `dev platform`, `dev matrix`,
  `dev validation-matrix`, validation-profile architecture/platform options and corpus matrix counts;
  `.v` workspace + short single-use QMP socket dir handling; project-local disk-backed owned scratch
  lifecycle (`tools/fs_scratch.py`, `GuiScratch` in `tst_gui.cpp`, shell reproducibility scripts,
  acceptance/fault/screenshot/endurance/package scripts) with marker/token/PID+start-ticks+boot-ID
  stale recovery, explicit retention and cleanup failure reporting; Romanian catalog **8,909 complete
  messages, 0 unfinished** (native review pending) and English documentation.
- Local evidence so far (`.artifacts/1.4.0-dev/`):
  - Debug CTest **186 passed + 1 skipped of 187**; `packaging:temp-lifecycle` **12/12**;
    Catch2 **169 cases / 11,967 assertions**; Debug `tst_gui` includes architecture/matrix workflow.
  - Development CLI acceptance `ok=true`: 4 architectures/platforms, X64 build available, EDK II
    source_unavailable, build matrix completed_with_unavailable with new X64 build then labelled
    cacheHit, AArch64 upstream unavailable and mismatch unsupported, validation matrix passed X64 +
    unsupported AArch64, corpus indexed matrices, tamper/option refusal; owned scratch base 0 B
    before and 0 B after (automatic cleanup).
  - Real QEMU/OVMF acceptance `ok=true`, cleaned=true, owned scratch base 0 B after; deep-path short
    QMP socket handling verified; temp lifecycle tests 12 passed.
  - Release CTest **186 passed + 1 skipped of 187** (`.artifacts/1.4.0-dev/release-ctest.log`).
  - Qt 6.4.2 container GUI **21/21 passed** (`.artifacts/1.4.0-dev/qt64-gui.log`).
  - Fuzz controlled comparison: default 750 runs/11 s/1154 MB; reduced quarantine 571 runs/11 s/941 MB;
    empty corpus 4554 runs/11 s/929 MB; 0 findings (`.artifacts/1.4.0-dev/fuzz14-*.log`).
  - GitHub Actions CI run `50843411666` on head `6bd7214` all 6 jobs success (saved JSON).
  - Reproducible final-source archive A/B byte-identical
    `FirmwareScope-1.4.0-dev-Linux-x86_64.tar.gz` **9,723,905 B** SHA-256
    `2fec15159cb01f81d8f8e06a436c0203da6b0f80242234b8bc9af84fa7d5e569`
    (`.artifacts/1.4.0-dev/archive-evidence-final/`, log `repro-archives-final.log`; supersedes
    pre-race-fix 9,723,799 B/da911... archive); final packaged smoke `ok=true`, packaged development
    acceptance `ok=true` with cacheHit and validation passed; docs match; scratch base 0 B before/after.
  - Screenshot campaign **124 captures, 0 failed, 0 QML warnings** (16 new architecture/matrix captures).
  - ASan/UBSan **183 passed + 1 skipped of 184**; TSan **182 passed + 1 skipped of 183** (documented `tst_ai` exclusion); final Debug/Release CTest after GUI race fix both **186 passed + 1 skipped of 187**.
  - Standard 20-minute endurance with QEMU before/after **ok=true**: 11,323 cycles / 1,200,040.5 ms,
    cycle median 5.135 ms/p90 6.361 ms, RSS 29,540→30,856→30,856 KiB peak, FDs 5→5→5,
    threads 1→1→1, children 0→0→0, queue 0, temp peak 3,034,265 B / remaining 1,189,467 B /
    0 leftover entries, 114 backup cycles, 227 health checks, QEMU acceptance 13.97 s / 14.15 s,
    timeout cleanup cleaned, owned scratch cleaned (`.artifacts/1.4.0-dev/endurance-1.4.0-dev/`).

- Remaining external gates: real upstream EDK II project-build acceptance (no verified local tree,
  BaseTools, `nasm`, `iasl`); local IA32/AArch64/RISC-V compilers/emulators/trusted firmware; native
  Romanian review; real Ghidra Java 25; ASUS 303; differential tools; physical desktop/accessibility/
  HiDPI; license/signing/publication. No unsupported architecture or upstream build is claimed.

## 1.3.0-dev working checkpoint (development/1.3.0)

- Branch: `development/1.3.0` created from verified `development/1.2.0` (`cf546be`); immutable
  `main`/`1.0.0-rc.3` (`11e605b`) and `development/1.2.0` untouched. Version/package/display
  metadata is `1.3.0-dev`; existing 1.0/1.1/1.2 project/corpus/exchange/report schemas preserved.
- Implemented modules:
  - `src/development/DevelopmentTypes.{h,cpp}`: trust classes, project manifest schema
    `firmwarescope.dev.project-manifest.v1`, diagnostics/locations, validation, JSON helpers.
  - `src/development/Edk2Descriptors.{h,cpp}`: bounded UTF-8 declaration-level INF/DEC/DSC/FDF
    parsers (sections, architecture qualifiers, source flags, components, library/package/
    protocol/GUID/PPI/PCD declarations, duplicates, unsupported/conditional/macro diagnostics,
    JSON serializers, explicit limitations).
  - `src/development/DevelopmentInspection.{h,cpp}`: bounded source-tree walk/hash/descriptor
    parsing/declared dependency graph; editor file read/write with strict UTF-8, atomic
    no-clobber/expected-hash saves, traversal/symlink/read-only/internal-store (`.firmwareScope`,
    `.fsv`) refusal, external-modification detection and bounded literal search.
  - `src/development/DevelopmentTemplates.{h,cpp}`: six original benign self-contained templates
    (`minimal_console`, `versioned_hello`, `system_info_observer`, `diagnostic_markers`,
    `serial_observation`, `library_application`), deterministic `FSDEV:` markers, bounded preview,
    atomic no-overwrite creation, cancellation cleanup, default `buildAuthorized=false`.
  - `src/development/DevelopmentStore.{h,cpp}`: standalone SQLite schema v2
    (`<workspace>/.firmwareScope/development.sqlite`) CRUD plus transactional v1→v2 migration,
    fault-injection rollback tests and future-schema refusal without modification.
  - `src/development/DevelopmentToolchain.{h,cpp}`: explicit local/PATH discovery, optional local
    EDK II tree inspection (git/BaseTools/wrapper/packages), explicit registration with paths/
    versions/SHA-256/tree state, revalidation/tamper detection, corrected independent local-vs-
    EDK2 readiness for auto backend validation, backend readiness.
  - `src/development/DevelopmentWorkspace.{h,cpp}`: store open/init, workspace sync, source revision
    capture, explicit owner authorization reason required, trust enforcement.
  - `src/development/DevelopmentBuild.{h,cpp}`: strict validated structured profiles rejecting
    unknown fields/arbitrary commands/injected compile defines; real staged freestanding PE/COFF
    controlled builds using allowlisted `x86_64-w64-mingw32-gcc`/`ld` via shell-free
    `runChildProcess`, progress/cancel/timeout/preflight diagnostics, compiler/linker diagnostic
    categories/locations, deterministic relative paths/`--no-insert-timestamp`, PE inspection,
    exact source-to-artifact manifest/linker-map evidence, history and deterministic comparison.
  - `src/development/DevelopmentValidation.{h,cpp}`: strict structured validation profiles/
    preferences, trusted system OVMF/QEMU preflight, exact-hash internal bridge artifact/manifest
    in short `.fsv` workspace, real isolated `runLabExperiment`, marker/serial-text/completion/
    application-start/PE assertions, `sourceChangedSinceBuild`, history, tamper refusal and
    comparison.
  - `src/development/DevelopmentIntegration.{h,cpp}`: metadata-only corpus indexing
    (`development_project`, `development_source_revision`, `development_build`,
    `development_artifact`, `development_source_to_artifact`, `development_validation`,
    `development_comparison`), static artifact inspection report, stored comparisons, workspace
    JSON/Markdown report.
  - `src/ai/DevelopmentAssistantContext.{h,cpp}`: pure bounded metadata-only Development Studio
    evidence sections for the optional local assistant; `developmentAiEvaluationDataset()` (9 cases,
    included in combined dataset) and `development` assistant scope/controller/QML integration.
  - `src/app/SourceEditor.{h,cpp}` read-only `QSyntaxHighlighter` and
    `qml/pages/DevelopmentPage.qml` native QML Development Studio tabs Projects/Source/Packages/
    Modules/Build/Diagnostics/Artifacts/Validation/History with file navigation/filter, bounded
    search, highlighting, modified indicator, save/reload, find/replace/go-to-line/undo/redo, new
    file, diagnostics navigation, artifact open-in-analyzer, validation controls, history and
    comparisons. `src/app/DevelopmentController.cpp` owns `development`-tagged jobs/state.
  - `src/cli/DevelopmentCli.{h,cpp}`: `firmwareScope dev ...` command family and
    `tools/run_development_acceptance.py` real CLI acceptance (CTest
    `integration:development_acceptance`).
  - `src/forensics/ResearchCaseIntegration.cpp`: development evidence kinds/schemas and primary
    artifact hash mapping (deliberate metadata-only case evidence, no automatic findings) unchanged
    in principle; existing laboratory parser/validator extended compatibly to accept `FSDEV:`
    markers alongside `FSLAB:`. Fuzzer extended with development descriptor/profile/manifest
    targets; screenshot harness/campaign updated with five Development Studio views; Romanian
    catalog extended to **8,623 complete messages, 0 unfinished** (740 new entries, placeholders/
    newlines preserved, native review pending; 405-row unreviewed review CSV/summary).
- Local verification evidence (gitignored `.artifacts/1.3.0-dev/`):
  - Debug/Release CTest **183 passed + 1 skipped of 184** each; Catch2 **167 cases / 11,808
    assertions** both; ASan/UBSan **180 passed + 1 skipped of 181**; TSan (excluding documented
    `integration:tst_ai`) **179 passed + 1 skipped of 180**; host Qt 6.10.2 offscreen GUI
    **20/20**, including full real build/validation workflow; Qt 6.4.2 container **20/20**
    (reduced container skips real build/validation inside `developmentStudioWorkflow` because mingw
    is absent, still verifies editor/workspace/report/AI context).
  - Development CLI acceptance `ok=true`: six templates/9 preview files; workspace schema v2;
    search hits; valid local toolchain; unauthorized build preflight refusal; explicit
    authorization; controlled deterministic build artifact SHA-256
    `e0ae59b0dc7e91cdc61bca04452ee0aab093e0c8363c88b665a56bade3266853`; artifact inspection,
    deterministic second build/comparison, real isolated trusted-OVMF QEMU 10.2.1 validation
    passed with 5 assertions/4 observed markers/sourceChangedSinceBuild=false; metadata corpus
    index; JSON/Markdown report; tampered-artifact detection; bounded option error. Report/log in
    `.artifacts/1.3.0-dev/development-acceptance.json`.
  - Localization **8,623 messages complete, 0 unfinished**, placeholders/newlines preserved;
    `.qm` compiled via lrelease; native Romanian review pending.
  - QML screenshot campaign **108 captures, 0 failed, 0 QML warnings** (23 views × 4 viewports/
    scales including 20 Development Studio captures/4,237,649 B; total PNG 26,128,833 B); manifest
    `.artifacts/1.3.0-dev/screenshots/manifest.json`; offscreen only.
  - libFuzzer post-integration **1,256 runs / 21 s, 0 findings, peak RSS ~1,450 MB** (Clang 21
    ASan+UBSan+fuzzer, `-max_len=4096 -timeout=3 -rss_limit_mb=2048`); log
    `.artifacts/1.3.0-dev/fuzz-1.3.0-dev.log`.
  - 20-minute standard endurance rerun **11,288 cycles / 1,200,077.282 ms, ok=true**; cycle
    median 5.229 ms/p90 6.619 ms; RSS start 29,464 KiB / reported peak 29,296 / sampled max
    30,100 / final 20,068 KiB; FDs 5→5, threads 1→1, children 0→0, queue depth 0; 240 samples;
    temp peak 3,034,265 B / final 1,189,467 B/no leftovers; 113 backup/verify/restore cycles; 226
    health checks; cancelled import rejected in 4.49 ms; cleanup median 26.63 ms; QEMU/OVMF
    before+after passed (13.48 s/13.69 s wall; reference 1,388/1,338 ms; timeout cleanup
    3,272/3,335 ms). Evidence `.artifacts/1.3.0-dev/endurance-1.3.0-dev/`.
  - Reproducible archive A/B byte-identical: `FirmwareScope-1.3.0-dev-Linux-x86_64.tar.gz` **9,418,983
    B** SHA-256 `8fa972003ca8791767fc5025fdf52454ce115acc2ea21072c95fe019a1cd5506`
    (`.artifacts/1.3.0-dev/` copy with `.sha256`, final-source rebuild log `repro-archives-final.log`); installed
    README/CHANGELOG/limitations match working tree; extracted package smoke `ok=true`
    (incl. developmentStudio step) and packaged binary passed full
    `run_development_acceptance.py` (`ok=true`, `.artifacts/1.3.0-dev/packaged-smoke.json`,
    `packaged-development-acceptance.json`).
  - Real Ghidra `[real]` acceptance remains **blocked/skipped** (local Ghidra 12.2.1 requires
    Java 25; host has Java 17); no unsupported override used. ASUS revision 303, local differential
    tools and local EDK II BaseTools/nasm/iasl remain unavailable; full upstream EDK II project
    builds are not claimed and `registered_edk2_tree` remains capability-discovery only for
    original template workspaces.
  - GitHub Actions `CI` run [50708219283](https://github.com/Alexandru2984/firmwareScope/actions/runs/50708219283)
    dispatched on `development/1.3.0` at commit `81900ea2ba68c06d6de0166e836e29fe310e7a1b` completed
    **success on all six jobs** (`hygiene`, `linux-debug`, `linux-release`, `sanitizers`,
    `tsan`, `fuzz-smoke`); evidence `.artifacts/1.3.0-dev/ci-run-50708219283.json`. A later
    documentation/evidence-only commit does not change code/tests; `main` remains `11e605b` and
    `development/1.2.0` remains `cf546be`.
- Remaining gates: native Romanian linguistic review; project license; production signing/
  publication; physical desktop/accessibility/HiDPI acceptance; external HardwareScope Rust
  action/ownership; local Java 25 for real Ghidra; ASUS revision 303 authorized artifact; local
  EDK II BaseTools/`nasm`/`iasl` availability for full upstream project builds.

## 1.2.0-dev working checkpoint (development/1.2.0)

- Branch: `development/1.2.0` created from verified `development/1.1.0` (`c91fccb` code, `06e428b`
  CI evidence, `3303dcf` FIT CRC-32/OpenWrt Filogic acceptance); immutable `main`/`1.0.0-rc.3`
  remains at `11e605b` (not merged, rewritten or promoted). Version/package metadata is
  `1.2.0-dev`; exchange v1 canonicalization and prior schemas remain unchanged.
- Implementation commits: `c079371f41b0b00b7c898104a2f804351ec2ecac` (initial 1.2.0 binary/lineage/
  dependency/SBOM/advisory/workspace increment) and `2c35a67dcd630d91c5802f5307916eab5cfa11ff`
  (follow-up reviewer-gap closure: deterministic cross-architecture fixtures/boundary metrics,
  supply-chain evaluation, bounded dependency graph QML, case evidence integration and binary AI
  context/evaluation). Earlier local evidence commit `1e35cb5...`; prior CI evidence `c8782c1`.
- Implemented modules:
  - `src/research/BinaryResearch.{h,cpp}`: `firmwarescope.binary-features.v1` feature records,
    section/PT_LOAD-segment content basis, exact full-byte/normalized/section/segment groups with
    occurrence provenance, weighted-Jaccard similarity with explicit dimensions/coverage/
    thresholds/matching-conflicting samples and cross-architecture/format boundaries, bounded
    inverted-index candidate search, Markdown/JSON reports.
  - `src/research/DependencyResearch.{h,cpp}`: declared ELF/PE/package dependency states,
    ambiguous/missing/unsupported resolution, declared cycles, bounded reverse declared-impact
    projection and deterministic bounded `dependencyGraphLayoutToJson()` presentation layout
    (160 nodes/240 edges default, explicit unresolved/ambiguous placeholders/truncation).
  - `src/research/SbomEvolution.{h,cpp}` extension (validated SPDX 2.3/CycloneDX 1.5 document
    comparison) and `src/research/AdvisoryResearch.{h,cpp}` (explicit offline advisory datasets,
    unconfirmed version-match correlation).
  - `src/research/BinaryEvaluation.{h,cpp}` + `tests/fixtures/eval/binary-evaluation.json`:
    17-entry/18-pair dataset (14 x86 variants + 3 synthetic cross-architecture ELF64 fixtures),
    exact/approx precision/recall/F1, boundary checks, threshold sweep, retrieval recall and
    scoped function correspondence metrics.
  - `src/research/SupplyChainEvaluation.{h,cpp}` + `tests/fixtures/eval/supply-chain-evaluation.json`:
    7 component cases (8 expected positives + 1 negative control), 2 dependency cases (9 expected
    declared edges) and 5 ambiguity cases using real component/dependency analysis and synthetic
    CPIO/ELF fixtures; CLI `supply-chain-eval` and CTest `research:supply-chain-eval`.
  - `src/ai/BinaryResearchContext.{h,cpp}` + `binaryAiEvaluationDataset()` (11 cases, included in
    combined dataset) and `binary` assistant scope in AppController/QML; pure bounded context builder.
  - `src/forensics/ResearchCaseIntegration.{h,cpp}`: validated metadata-only research report
    attachment (`firmwarescope.case-research-evidence.v1`), CLI `case add-research-evidence` and
    Binary Research page **Record result in case** action; never creates hypotheses/findings.
  - `CorpusIndex` schema v4 additive `binary_features` table/indexes and v3→v4 migration; Ghidra
    cache identity extended; sectionless-ELF normalized digest defect fixed with `PT_LOAD` fallback.
  - CLI `binary-features`, `binary-similar`, `binary-search`, `binary-exact`, `binary-deps`,
    `advisory-match`, `sbom-compare`, `binary-eval`, `supply-chain-eval`, `case add-research-evidence`;
    native `qml/pages/BinaryPage.qml` with bounded dependency graph rendering, plus `binary`
    assistant scope. Romanian catalog **7,883 complete messages, 0 unfinished** (native review
    pending); 136 new messages added.
- Local verification evidence (gitignored `.artifacts/1.2.0-dev/`):
  - Debug/Release CTest **173 passed + 1 skipped of 174** each; Catch2 **160 cases / 11,158
    assertions**; ASan/UBSan **170 passed + 1 skipped of 171**; TSan (excluding documented
    `integration:tst_ai`) **169 passed + 1 skipped of 170**; host Qt offscreen GUI **19/19**;
    Qt 6.4.2 container GUI **19/19** plus **10/10** fresh-process `researchCorpusWorkflow` cycles.
  - Binary evaluation: overall candidate precision **0.8462**, recall **1.0000**, F1 **0.9167**,
    accuracy **0.8889** (TP 11/FP 2/TN 5/FN 0; 1 exact, 11 related, 7 unrelated; 3 cross-arch
    pairs/2 cross-format pairs/0 boundary violations); exact full-byte **1.0000**; candidate
    retrieval **10/10**; function correspondence TP 12/FP 0/FN 0. Compatible threshold sweep
    0.30 → P 0.8333/R 1.0; 0.40–0.60 → P 1.0/R 1.0; 0.70/0.75 → P 1.0/R 0.8; 0.80 → R 0.5;
    0.90 → R 0.4.
  - Supply-chain evaluation: component identification 7/7 exact cases, TP 8/FP 0/FN 0,
    precision/recall/F1 **1.0** (1 true-negative case); dependency resolution TP 9/FP 0/FN 0,
    precision/recall/F1 **1.0** (2 cases); ambiguity detection **5/5** (recall 1.0).
  - Real authorized read-only acceptance evidence remains under
    `.artifacts/1.2.0-dev/release-acceptance/`: OpenWrt 23.05.5 x86-64 (162 features, 152
    packages, 22 components; 314 nodes/727 declarations/724 resolved/3 missing; exact busybox
    group 1 occurrence; impact 146 dependents); OpenWrt Filogic FIT (178 features, 172 packages,
    41 components; 350/857/854/3); RAX40 V1.0.6.106_1.0.1 (4,185 artifacts `partial`, 727
    features, 467 packages, 24 components; 1,194/4,303/4,250/53; bounded `FunJSQ` 0 rows with no
    absence claim); ASUS G614FM 317 (3,595 artifacts, 486 features, DB 20,811,776 B; 486 nodes/
    0 declared edges); ASUS 303 unavailable. Current release binary re-ran dependency research
    read-only and reproduced all four sets of counts.
  - QML screenshot campaign: **88 actual offscreen captures, 0 failed, 0 QML warnings**
    (21,731,927 PNG bytes; 19 Binary Research captures 3,947,990 B), 18 views across 4
    viewports/scales; manifest `.artifacts/1.2.0-dev/screenshots/manifest.json`; offscreen only.
  - Fuzzing/memory: post-integration 20 s libFuzzer **4,990 runs / 21 s, 0 findings, peak RSS
    1,278,108 KiB** (`fuzz-1.2.0-dev-final2.log`); prior memory investigation preserved (default
    2,345 runs/22 s peak 1,498 MB; reduced-quarantine 1,464 runs peak 751 MB; empty corpus 5,772
    runs peak 717 MB; no leak demonstrated, no diagnostics suppressed).
  - 20-minute standard endurance rerun: **11,269 cycles / 1,200,089.978 ms**, cycle median 5.346
    ms/p90 6.772 ms; 240 samples; RSS start 29,464 KiB / reported peak 28,808 / sampled max 29,480
    / final 23,936 KiB; FDs 5→5, threads 1→1, children 0→0, queue depth 0; temp peak 3,034,265 B /
    final 1,189,467 B/no leftovers; 113 backup/verify/restore cycles; 226 health checks; skipped/
    rejected cancellation import 17.95 ms; cleanup median 26.61 ms; sequential QEMU/OVMF acceptance
    passed before and after (16.1 s/14.1 s wall; timeout cleanup 3,301 ms).
    Evidence `.artifacts/1.2.0-dev/endurance-1.2.0-dev/`.
  - Differential embedded checks **6 passed / 0 failed / 4 skipped**; exchange conformance
    FirmwareScope **0 failures** (80 vectors/32 cases) and local differential **compatible, 0
    mismatches** against available `hardwarescope 0.10.0` SHA-256 `02caed47...`; earlier pinned
    handoff binary (`762910de...`) recorded 9 external Rust mismatches, and HardwareScope was not
    modified by FirmwareScope. Real QEMU/OVMF acceptance and packaging metadata/relocatable gates
    pass.
  - Real Ghidra `[real]` acceptance remains **blocked/skipped** by local Java 25 requirement
    versus host Java 17; not claimed.
  - Reproducible archive A/B byte-identical from current code:
    `FirmwareScope-1.2.0-dev-Linux-x86_64.tar.gz` **8,598,105 B** SHA-256
    `391ee4cf572cf8dfd7451c73d2743d616d8c3ed46cca47c485dc3af9471ff741` (`.artifacts/1.2.0-dev/`
    copy with `.sha256`); extracted package smoke `ok=true`, packaged `binary-eval` and
    `supply-chain-eval` reproduced release metrics.
  - GitHub Actions `CI` run [50686155583](https://github.com/Alexandru2984/firmwareScope/actions/runs/50686155583)
    was dispatched on `development/1.2.0` at commit `75748d6f3e186142af10931441e8f153e2487b46`
    (code commit `2c35a67dcd630d91c5802f5307916eab5cfa11ff`): **completed success on all six jobs**
    (`hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke`); evidence
    `.artifacts/1.2.0-dev/ci-run-50686155583.json`. Later commits (`c113711`, `98ad48b`, `44e9134`
    and this CI record) change only documentation/evidence, not code/tests; `main` was untouched at
    `11e605b`. Earlier CI run 50677349377 passed all six jobs for prior evidence commit `1e35cb5`.
- Remaining gates: native Romanian linguistic review; project license; production signing/
  publication; physical desktop/accessibility/HiDPI acceptance; external HardwareScope Rust
  action/ownership; local Java 25 for real Ghidra; ASUS revision 303 authorized artifact.

## 1.1.0-dev working checkpoint (development/1.1.0)

- Branch: `development/1.1.0` created from immutable `11e605b` rc.3 baseline; `main` untouched.
  Version metadata moved to `1.1.0-dev`; exchange v1 semantics, corpus/project schemas and rc.3
  canonicalization remain unchanged.
- Implemented core modules:
  - `src/formats/DeviceTree.{h,cpp}` strict FDT parser + semantic projection + comparison.
  - `src/formats/EmbeddedStructures.{h,cpp}` Intel IFD, CBFS, MBR/GPT, U-Boot legacy uImage/FIT
    models, support-matrix metadata and validation.
  - `src/formats/EmbeddedResearch.{h,cpp}` unified artifact/hash/address-range/boot-chain/topology
    model, executable architecture profiles, semantic comparison and JSON output.
  - Format detection/tree integration in `FormatProbe.cpp`/`EmbeddedParser.cpp`; CLI commands
    `embedded-research`, `layout`, `bootchain`, `dt`, `compare-research`, `compare-dt`,
    `exe-profile`; native QML `LayoutPage` workspace with AppController background job, models
    and Hex navigation; additive report JSON/HTML/CSV/TXT and assistant summary integration.
- Validation evidence (local, gitignored `.artifacts/1.1.0-dev/`): differential checks
  `crosscheck-embedded.json` (6 passed/0 failed/4 skipped; GPT lastLBA bug found/fixed via
  sfdisk); real-input probes `formats-*.json`, `research-*.json`, `real-inputs-1.1.0.json` for
  ASUS 317 and RAX40 with exact SHA-256s (no vendor bytes committed; ASUS 303/OpenWrt unavailable
  locally); unit/integration tests under `tests/unit/test_embedded_research.cpp`; GUI workflow
  added to `tests/qt/tst_gui.cpp`; fuzz seeds/harness extended for all new parsers.
- Local matrix after SBOM/component/provenance integration, multi-architecture fixtures and
  Romanian translation completion (`docs/qualification-1.1.0-dev.md`): Debug/Release CTest
  159 passed + 1 skipped of 160 each; ASan/UBSan 156 passed + 1 skipped of 157; TSan (excluding
  documented `integration:tst_ai`) 155 passed + 1 skipped of 156; Catch2 150 cases / 10,422
  assertions; Qt 6.4.2 container full GUI suite 19/19 plus 20/20 fresh-process workspace cycles;
  differential cross-check 6 passed/0 failed/4 skipped; fuzzing 3,625 runs / 21 s with CI-like
  bounds, 0 findings after fixing a CBFS dangling-reference bug; reproducible archive A/B byte-identical 7,916,668 bytes SHA-256
  `b815f9252f2b9264e69e46ee5d639cfe3c6675ccd4f6d6b5d0e901e68e53b288`, packaged smoke and
  differential cross-check ok, packaged binary reproduced OpenWrt partition geometry and 1,414
  bounded research artifacts.
- Real OpenWrt 23.05.5 official x86-64 image investigated read-only and verified: MBR detection
  and partition geometry matched `sfdisk`, 1,414 artifacts / 2,875 ranges / 162 executables / 0
  warnings, component inventory integrated 4 structural records (2 partitions + 2 executable
  architecture groups) and emitted SPDX/CycloneDX. Real OpenWrt 23.05.5 MediaTek Filogic FIT
  (`bananapi_bpi-r3-squashfs-sysupgrade.itb`, SHA-256 `0f44eaf9...07953d4e`) was also verified
  read-only: 1 FIT / 7 resolved images / 5 configurations / 11 device trees / 14-of-14 SHA1+CRC32
  hashes verified / 37 boot components / 42 relationships / 1,701 artifacts; 24 structural
  component records and SPDX 42 packages. FIT CRC-32 support was added after this real input.
  Romanization complete: 7,460 messages, 0 unfinished, with local-model + manual translation and
  placeholder/newline validation (native review still pending). ASUS 303 remains unavailable
  locally and requires a user-provided authorized artifact/URL.
- Existing GitHub Actions `CI` workflow dispatched on `development/1.1.0` at code commit
  `c91fccb1aaf32b7c6e021b33899f8b5b662d6133`: **run 50665537764 completed success on all six
  jobs** (`hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke`),
  including the new `embedded:crosscheck` gate and extended libFuzzer corpus. A follow-up commit
  adds FIT CRC-32 verification and real FIT acceptance evidence; its CI run is recorded after
  dispatch. `main` remains untouched at immutable rc.3 `11e605b`; no merge/publication occurred.
- Remaining 1.1.0 work: native Romanian linguistic review; all pre-existing release gates
  (license, production signing/publication, physical accessibility acceptance, external
  HardwareScope Rust defects).
- Honest boundaries: see `docs/embedded-research.md` and `docs/limitations.md` 1.1.0-dev section.

# FirmwareScope Milestone Checkpoint — 1.0.0-rc.3

## 1.0.0-rc.3 gate status (current candidate; final 1.0.0 withheld)

| # | Gate | Status | Evidence |
| --- | --- | --- | --- |
| 1 | Exchange canonical JSON policy + 80 vectors / 32 cases | done | `src/forensics/ExchangeCanonical.{h,cpp}`, `docs/exchange-canonicalization.md`, `tests/fixtures/interop/conformance/`; FirmwareScope 0 failures |
| 2 | Formal legacy conversion + source provenance + rejection | done | Strict mapping, `payload.legacySource`, source digests, expected converted fixture, CLI `observation convert`, unit/conformance tests |
| 3 | Telemetry unit/name/limit validation | done | Open non-empty 1–32-char unit labels, unique token names, ≤128 metrics; corrected fixture accepted, invalid minimal rejected; schema updated |
| 4 | Historical digest compatibility + case-bundle canonical identity | done | `priorQtCanonicalSha256` alias dedupe without stored-row rewrite; bundle `documentCanonical` redaction/mismatch tests |
| 5 | Real HardwareScope 0.10.0 bidirectional acceptance + handoff | done for pinned artifact; external defects recorded | `docs/hardwarescope-contract-handoff-rc3.md`; pinned source `428ef9d`, binary `762910de…1ee733e`, archive `087574bf…9eab44a`; 15/15 parity, non-legacy valid digest parity, all 10 categories, live platform/benchmark/virtual, 6 negative import classes zero partial rows, `contractDisagreements=[]`; 9 external Rust mismatches + live telemetry output defect |
| 6 | Qt 6.4.2 layout fix preserved / lifecycle stress / background GUI activity | done | Container rebuild: single full 18/18; **1000/1000** targeted + **98/98** full-suite clean, 0 fail logs; host Debug/Release GUI/QML gate pass; page navigation during four concurrent analyses added |
| 7 | rc.2 screenshot review + rc.3 fixes + new 69-image campaign | done (offscreen) | Research/Security/Lab narrow-width fixes; 69 rc.3 PNGs/17,483,795 B, 4 viewports × 4 scales, 0 QML warnings; `docs/screenshot-manifest-rc3.md` |
| 8 | Full local test/sanitizer/fuzz/real-tool/fault/workload/AI matrix | done | Debug/Release CTest 145 passed + 1 skipped of 146 each; Catch2 135 cases/9,668 assertions both; ASan/UBSan 142+1 skipped of 143; TSan 141+1 skipped of 142; fuzz 79,907 runs/61 s no findings; fault injection ok; QEMU ok; Ghidra `[real]` 2 cases/153 assertions; ACPICA 74/74; workload median 941.2 ms/RSS 36,892 KiB; AI 10/10 citation/factual, median 1,595.5 ms (heuristic) |
| 9 | Paced 20-minute endurance + resource trajectory + real QEMU/Ghidra phases | done | Standard profile **11300 cycles / 1,200,059 ms** (100 ms pacing; cycle median 5.334 ms/p90 6.853 ms); RSS 29,384→30,396 KiB (peak 30,396), FDs 5→5, threads 1→1, children 0→0, 240 samples, temp peak 2,960,540 B/final 1,164,893 B/no leftover, base growth 0, 113 backup/verify/restore cycles, 226 health checks, cancelled import 0.981 ms; sequential QEMU/OVMF + Ghidra `[real]` (2 cases/153 assertions) passed before and after (`docs/endurance-rc3.md`) |
| 10 | Reproducible executables + reproducible CPack archive + package smoke | done | Executable A/B all 4 targets A=B: `firmwareScope 72dc47f68e6415f2e1020333e9aaf07de38b099ecbcb091748b4ac4ad95a6c50`, `firmware_workload c4376bc8d14abb1f825b58d40501ab63749f09d518cd9bd8096e4d8af5255f9e`, `firmware_forensics_workload 9e9199864efc2f58b74a8e8c10120828877ec02ef7c622e6def7a5d49cae0fbe`, `firmware_endurance b720dbb3927ca19ff0cf0372541aa5f04ad648edd7b2f44facb5a3b70624db4a`; archive A/B A=B `FirmwareScope-1.0.0-rc.3-Linux-x86_64.tar.gz` **7,402,124 B** SHA-256 `236b87318c5281f5e20b3ed48389e74f4cd4c3a5884fe9f25a3a6c79d0085401`; `.sha256` verified, extracted `FirmwareScope 1.0.0-rc.3`/doctor ok/schema 4/desktop valid/smoke `ok=true` (manifest `f3c8b539…`) + packaged interop acceptance ok (10 categories)` |
| 11 | Localization / clang-format 18 / dependency BOM / hygiene | done (native review pending) | 6,550 messages complete (0 unfinished), 389-row RC3 review CSV all `unreviewed`; clang-format 18.1.8 clean 189 C++/header files; Python compile/git diff check/tabs clean; BOM regenerated for rc.3 (17 components, self-test); no offline advisory feed |
| 12 | GitHub Actions six-job CI | done (success on all six jobs) | GitHub Actions run [50647204852](https://github.com/Alexandru2984/firmwareScope/actions/runs/50647204852) on code commit `2fb87b1d06148e9fe68bd6017383b331ec5bc875` completed **success** on all six jobs: hygiene, linux-debug, linux-release, sanitizers, tsan and fuzz-smoke (no failed/rerun jobs; only the benign Node.js 20 deprecation annotation for `actions/checkout@v4`). Subsequent evidence documentation commit changes docs only and does not alter code/tests. |
| 13 | Final 1.0.0 promotion / license / production signing / public distribution | **withheld/blocked** | Owner license, production signing/publication, native Romanian review, physical desktop/keyboard/screen-reader/multi-monitor/HiDPI acceptance and coordinated HardwareScope Rust fixes remain open |

## Candidate identity

- Version: **1.0.0-rc.3** (`src/core/Version.h`, CMake display/package, parser/tool versions, fixtures).
- Baseline: verified rc.2 code `6620f9e` / evidence `c14c9c3` (itself built on rc.1 `f254af0` and
  0.9.0 `665fcae`); project schema 4, corpus schema 3; exchange contract v1.
- Pinned external HardwareScope material: `428ef9d9a118a1d57a40bbfcdcf1f8fce7858a04`, binary
  SHA-256 `762910de5044d3d8c25f8fdca42835804fde38ddb76f7b85d210bad181ee733e`, package/archive
  SHA-256 `087574bfbdb6dd7df6b39379e8d537fd69ddae3e19f864b11dd834fbf9eab44a`; repository inspected
  read-only and not modified/built by FirmwareScope.

## Local verification artifacts (gitignored `.artifacts/rc3/`)

- `cross-language-conformance.json`: 80 vectors/32 cases, FirmwareScope 0 failures, 9 external
  Rust mismatches recorded.
- `hardwarescope-interop-acceptance.json`: real bidirectional acceptance `ok=true`; fixture parity
  15/15; valid non-legacy digest parity; 10-category matrix; live platform digest
  `c565a09b56f20587b5a4fa59aaf67e782b7278b93c3c76900ba60b92855dbd12`, live virtual-lab digest
  `60db42e4bec137c366d73a67ca8d56cb93f5eec874b50a39193ff580680e4ffa` (both equal in both
  validators), live legacy conversion digest
  `bf18547d00f1928dd8b4237b08cd531238d1607546dc9afe2e3769ec1460b56e` (valid in both and
  deduped in HardwareScope); telemetry capture 207 metrics/11 empty units/26 non-token names
  rejected by both (FirmwareScope 39 errors, HardwareScope 11).
- `cli-acceptance-rc3.json`: CLI forensics acceptance `ok=true` (8 valid/6 invalid fixtures, legacy
  conversion, import/dedupe, platform/impact/cases/bundles/campaign, workspace backup/verify/
  restore/no-clobber, templates, search).
- `fault-injection-rc3.json`: `ok=true` 10 scenarios.
- `forensics-workload-rc3.json`: median 941.2 ms / 36,892 KiB / DB 1,736,704 B.
- `real-inputs-summary.json`, `ai-eval-ollama-investigation-rc3.json`,
  `real-qemu-acceptance-rc3.json`, `screenshots/` (69 PNGs + manifest), `romanian-review-rc3.csv`
  and summary.
- `endurance-standard-report.json`, `metadata-workload-standard.json`, `endurance-standard/`
  (`qemu-*`, `ghidra-*` phase reports), package archive/extracted smoke results, packaged CLI/interop acceptance (`hardwarescope-interop-acceptance-pkg.json`, `cross-language-conformance-pkg.json`, `cli-acceptance-pkg-rc3.json`) — see gates 9/10.

## Honest blockers / limitations

- Final 1.0.0 withheld: no project license selected; no production signing key/public release/
  upload/distribution; native Romanian review (389 machine-assisted rows all `unreviewed`);
  physical desktop/keyboard-only/screen-reader/multi-monitor/real-HiDPI acceptance owner-manual.
- HardwareScope 0.10.0 Rust artifact remains externally defective for exact binary64 decimal
  parsing, underflow rejection, malformed legacy acceptance, legacy conversion payload/state,
  telemetry metric validation and live telemetry export (empty units/>128/non-token names);
  ACPI/SMBIOS live export permission-restricted/denied here. FirmwareScope hands off exact
  fixes/vectors without weakening validation.
- No change to frozen v1 semantics beyond the documented canonicalization clarification; old
  manifests/signatures remain on historical `canonicalJson`; historical observation rows dedupe via
  old digest alias.
- Endurance/fault/migration/workload/AI numbers are bounded single-host measurements/rubrics, not
  multi-day/cross-host/semantic/security guarantees. Offscreen screenshots are not physical
  desktop acceptance. Qt 6.4 layout-engine weakness remains third-party. No sudo/raw devices/
  `/dev/mem`/flashing/vendor artifact commit occurred.

## Historical rc.2 evidence

Earlier rc.2 gate evidence and exact hashes/CI run `50634845607` remain in
`docs/qualification-rc2.md`, `docs/crash-investigation-rc2.md`, `docs/endurance-rc2.md`,
`docs/fault-injection-rc2.md`, `docs/hardwarescope-integration-rc2.md`,
`docs/screenshot-manifest-rc2.md`, `docs/owner-acceptance-kit-rc2.md` and
`docs/romanian-review-rc2.md`.
## 1.4.0-dev working checkpoint (development/1.4.0)

- Branch: `development/1.4.0` created from verified `development/1.3.0` (`f4dfb36`); immutable
  `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` (`cf546be`) and `development/1.3.0` preserved.
  Version/package display `1.4.0-dev`; prior schemas/behavior preserved.
- Implemented: `DevelopmentCapabilities.{h,cpp}` architecture/virtual-platform capability registry
  and EDK II readiness; controlled upstream `registered_edk2_tree` backend preflight/invocation
  preserving freestanding X64 backend; manifest v2 fields; architecture-qualified build/validation
  profiles and platform preflight; Development Store schema v3 additive build/validation matrix
  persistence; `DevelopmentMatrix.{h,cpp}` bounded build/validation matrix planning/execution
  (concurrency 1–4, cancellation, failure isolation, safe labelled cache reuse, deterministic
  reports/cross-architecture comparison); metadata-only corpus and case evidence integration for
  matrices; QML `ArchitecturePage.qml` and `BuildMatrixPage.qml`, Development/Lab/Assistant
  integration and `architecture` assistant context; CLI `dev arch`, `dev platform`, `dev matrix`,
  `dev validation-matrix`, validation-profile architecture/platform options and corpus matrix counts;
  `.v` workspace + short single-use QMP socket dir handling; project-local disk-backed owned scratch
  lifecycle (`tools/fs_scratch.py`, `GuiScratch` in `tst_gui.cpp`, shell reproducibility scripts,
  acceptance/fault/screenshot/endurance/package scripts) with marker/token/PID+start-ticks+boot-ID
  stale recovery, explicit retention and cleanup failure reporting; Romanian catalog **8,909 complete
  messages, 0 unfinished** (native review pending) and English documentation.
- Local evidence so far (`.artifacts/1.4.0-dev/`):
  - Debug CTest **186 passed + 1 skipped of 187**; `packaging:temp-lifecycle` **12/12**;
    Catch2 **169 cases / 11,967 assertions**; Debug `tst_gui` includes architecture/matrix workflow.
  - Development CLI acceptance `ok=true`: 4 architectures/platforms, X64 build available, EDK II
    source_unavailable, build matrix completed_with_unavailable with new X64 build then labelled
    cacheHit, AArch64 upstream unavailable and mismatch unsupported, validation matrix passed X64 +
    unsupported AArch64, corpus indexed matrices, tamper/option refusal; owned scratch base 0 B
    before and 0 B after (automatic cleanup).
  - Real QEMU/OVMF acceptance `ok=true`, cleaned=true, owned scratch base 0 B after; deep-path short
    QMP socket handling verified; temp lifecycle tests 12 passed.
  - Release CTest **186 passed + 1 skipped of 187** (`.artifacts/1.4.0-dev/release-ctest.log`).
  - Qt 6.4.2 container GUI **21/21 passed** (`.artifacts/1.4.0-dev/qt64-gui.log`).
  - Fuzz controlled comparison: default 750 runs/11 s/1154 MB; reduced quarantine 571 runs/11 s/941 MB;
    empty corpus 4554 runs/11 s/929 MB; 0 findings (`.artifacts/1.4.0-dev/fuzz14-*.log`).
  - GitHub Actions CI run `50843411666` on head `6bd7214` all 6 jobs success (saved JSON).
  - Reproducible final-source archive A/B byte-identical
    `FirmwareScope-1.4.0-dev-Linux-x86_64.tar.gz` **9,723,905 B** SHA-256
    `2fec15159cb01f81d8f8e06a436c0203da6b0f80242234b8bc9af84fa7d5e569`
    (`.artifacts/1.4.0-dev/archive-evidence-final/`, log `repro-archives-final.log`; supersedes
    pre-race-fix 9,723,799 B/da911... archive); final packaged smoke `ok=true`, packaged development
    acceptance `ok=true` with cacheHit and validation passed; docs match; scratch base 0 B before/after.
  - Screenshot campaign **124 captures, 0 failed, 0 QML warnings** (16 new architecture/matrix captures).
  - ASan/UBSan **183 passed + 1 skipped of 184**; TSan **182 passed + 1 skipped of 183** (documented `tst_ai` exclusion); final Debug/Release CTest after GUI race fix both **186 passed + 1 skipped of 187**.
  - Standard 20-minute endurance with QEMU before/after **ok=true**: 11,323 cycles / 1,200,040.5 ms,
    cycle median 5.135 ms/p90 6.361 ms, RSS 29,540→30,856→30,856 KiB peak, FDs 5→5→5,
    threads 1→1→1, children 0→0→0, queue 0, temp peak 3,034,265 B / remaining 1,189,467 B /
    0 leftover entries, 114 backup cycles, 227 health checks, QEMU acceptance 13.97 s / 14.15 s,
    timeout cleanup cleaned, owned scratch cleaned (`.artifacts/1.4.0-dev/endurance-1.4.0-dev/`).

- Remaining external gates: real upstream EDK II project-build acceptance (no verified local tree,
  BaseTools, `nasm`, `iasl`); local IA32/AArch64/RISC-V compilers/emulators/trusted firmware; native
  Romanian review; real Ghidra Java 25; ASUS 303; differential tools; physical desktop/accessibility/
  HiDPI; license/signing/publication. No unsupported architecture or upstream build is claimed.

## 1.3.0-dev working checkpoint (development/1.3.0)

- Branch: `development/1.3.0` created from verified `development/1.2.0` (`cf546be`); immutable
  `main`/`1.0.0-rc.3` (`11e605b`) and `development/1.2.0` untouched. Version/package/display
  metadata is `1.3.0-dev`; existing 1.0/1.1/1.2 project/corpus/exchange/report schemas preserved.
- Implemented modules:
  - `src/development/DevelopmentTypes.{h,cpp}`: trust classes, project manifest schema
    `firmwarescope.dev.project-manifest.v1`, diagnostics/locations, validation, JSON helpers.
  - `src/development/Edk2Descriptors.{h,cpp}`: bounded UTF-8 declaration-level INF/DEC/DSC/FDF
    parsers (sections, architecture qualifiers, source flags, components, library/package/
    protocol/GUID/PPI/PCD declarations, duplicates, unsupported/conditional/macro diagnostics,
    JSON serializers, explicit limitations).
  - `src/development/DevelopmentInspection.{h,cpp}`: bounded source-tree walk/hash/descriptor
    parsing/declared dependency graph; editor file read/write with strict UTF-8, atomic
    no-clobber/expected-hash saves, traversal/symlink/read-only/internal-store (`.firmwareScope`,
    `.fsv`) refusal, external-modification detection and bounded literal search.
  - `src/development/DevelopmentTemplates.{h,cpp}`: six original benign self-contained templates
    (`minimal_console`, `versioned_hello`, `system_info_observer`, `diagnostic_markers`,
    `serial_observation`, `library_application`), deterministic `FSDEV:` markers, bounded preview,
    atomic no-overwrite creation, cancellation cleanup, default `buildAuthorized=false`.
  - `src/development/DevelopmentStore.{h,cpp}`: standalone SQLite schema v2
    (`<workspace>/.firmwareScope/development.sqlite`) CRUD plus transactional v1→v2 migration,
    fault-injection rollback tests and future-schema refusal without modification.
  - `src/development/DevelopmentToolchain.{h,cpp}`: explicit local/PATH discovery, optional local
    EDK II tree inspection (git/BaseTools/wrapper/packages), explicit registration with paths/
    versions/SHA-256/tree state, revalidation/tamper detection, corrected independent local-vs-
    EDK2 readiness for auto backend validation, backend readiness.
  - `src/development/DevelopmentWorkspace.{h,cpp}`: store open/init, workspace sync, source revision
    capture, explicit owner authorization reason required, trust enforcement.
  - `src/development/DevelopmentBuild.{h,cpp}`: strict validated structured profiles rejecting
    unknown fields/arbitrary commands/injected compile defines; real staged freestanding PE/COFF
    controlled builds using allowlisted `x86_64-w64-mingw32-gcc`/`ld` via shell-free
    `runChildProcess`, progress/cancel/timeout/preflight diagnostics, compiler/linker diagnostic
    categories/locations, deterministic relative paths/`--no-insert-timestamp`, PE inspection,
    exact source-to-artifact manifest/linker-map evidence, history and deterministic comparison.
  - `src/development/DevelopmentValidation.{h,cpp}`: strict structured validation profiles/
    preferences, trusted system OVMF/QEMU preflight, exact-hash internal bridge artifact/manifest
    in short `.fsv` workspace, real isolated `runLabExperiment`, marker/serial-text/completion/
    application-start/PE assertions, `sourceChangedSinceBuild`, history, tamper refusal and
    comparison.
  - `src/development/DevelopmentIntegration.{h,cpp}`: metadata-only corpus indexing
    (`development_project`, `development_source_revision`, `development_build`,
    `development_artifact`, `development_source_to_artifact`, `development_validation`,
    `development_comparison`), static artifact inspection report, stored comparisons, workspace
    JSON/Markdown report.
  - `src/ai/DevelopmentAssistantContext.{h,cpp}`: pure bounded metadata-only Development Studio
    evidence sections for the optional local assistant; `developmentAiEvaluationDataset()` (9 cases,
    included in combined dataset) and `development` assistant scope/controller/QML integration.
  - `src/app/SourceEditor.{h,cpp}` read-only `QSyntaxHighlighter` and
    `qml/pages/DevelopmentPage.qml` native QML Development Studio tabs Projects/Source/Packages/
    Modules/Build/Diagnostics/Artifacts/Validation/History with file navigation/filter, bounded
    search, highlighting, modified indicator, save/reload, find/replace/go-to-line/undo/redo, new
    file, diagnostics navigation, artifact open-in-analyzer, validation controls, history and
    comparisons. `src/app/DevelopmentController.cpp` owns `development`-tagged jobs/state.
  - `src/cli/DevelopmentCli.{h,cpp}`: `firmwareScope dev ...` command family and
    `tools/run_development_acceptance.py` real CLI acceptance (CTest
    `integration:development_acceptance`).
  - `src/forensics/ResearchCaseIntegration.cpp`: development evidence kinds/schemas and primary
    artifact hash mapping (deliberate metadata-only case evidence, no automatic findings) unchanged
    in principle; existing laboratory parser/validator extended compatibly to accept `FSDEV:`
    markers alongside `FSLAB:`. Fuzzer extended with development descriptor/profile/manifest
    targets; screenshot harness/campaign updated with five Development Studio views; Romanian
    catalog extended to **8,623 complete messages, 0 unfinished** (740 new entries, placeholders/
    newlines preserved, native review pending; 405-row unreviewed review CSV/summary).
- Local verification evidence (gitignored `.artifacts/1.3.0-dev/`):
  - Debug/Release CTest **183 passed + 1 skipped of 184** each; Catch2 **167 cases / 11,808
    assertions** both; ASan/UBSan **180 passed + 1 skipped of 181**; TSan (excluding documented
    `integration:tst_ai`) **179 passed + 1 skipped of 180**; host Qt 6.10.2 offscreen GUI
    **20/20**, including full real build/validation workflow; Qt 6.4.2 container **20/20**
    (reduced container skips real build/validation inside `developmentStudioWorkflow` because mingw
    is absent, still verifies editor/workspace/report/AI context).
  - Development CLI acceptance `ok=true`: six templates/9 preview files; workspace schema v2;
    search hits; valid local toolchain; unauthorized build preflight refusal; explicit
    authorization; controlled deterministic build artifact SHA-256
    `e0ae59b0dc7e91cdc61bca04452ee0aab093e0c8363c88b665a56bade3266853`; artifact inspection,
    deterministic second build/comparison, real isolated trusted-OVMF QEMU 10.2.1 validation
    passed with 5 assertions/4 observed markers/sourceChangedSinceBuild=false; metadata corpus
    index; JSON/Markdown report; tampered-artifact detection; bounded option error. Report/log in
    `.artifacts/1.3.0-dev/development-acceptance.json`.
  - Localization **8,623 messages complete, 0 unfinished**, placeholders/newlines preserved;
    `.qm` compiled via lrelease; native Romanian review pending.
  - QML screenshot campaign **108 captures, 0 failed, 0 QML warnings** (23 views × 4 viewports/
    scales including 20 Development Studio captures/4,237,649 B; total PNG 26,128,833 B); manifest
    `.artifacts/1.3.0-dev/screenshots/manifest.json`; offscreen only.
  - libFuzzer post-integration **1,256 runs / 21 s, 0 findings, peak RSS ~1,450 MB** (Clang 21
    ASan+UBSan+fuzzer, `-max_len=4096 -timeout=3 -rss_limit_mb=2048`); log
    `.artifacts/1.3.0-dev/fuzz-1.3.0-dev.log`.
  - 20-minute standard endurance rerun **11,288 cycles / 1,200,077.282 ms, ok=true**; cycle
    median 5.229 ms/p90 6.619 ms; RSS start 29,464 KiB / reported peak 29,296 / sampled max
    30,100 / final 20,068 KiB; FDs 5→5, threads 1→1, children 0→0, queue depth 0; 240 samples;
    temp peak 3,034,265 B / final 1,189,467 B/no leftovers; 113 backup/verify/restore cycles; 226
    health checks; cancelled import rejected in 4.49 ms; cleanup median 26.63 ms; QEMU/OVMF
    before+after passed (13.48 s/13.69 s wall; reference 1,388/1,338 ms; timeout cleanup
    3,272/3,335 ms). Evidence `.artifacts/1.3.0-dev/endurance-1.3.0-dev/`.
  - Reproducible archive A/B byte-identical: `FirmwareScope-1.3.0-dev-Linux-x86_64.tar.gz` **9,418,983
    B** SHA-256 `8fa972003ca8791767fc5025fdf52454ce115acc2ea21072c95fe019a1cd5506`
    (`.artifacts/1.3.0-dev/` copy with `.sha256`, final-source rebuild log `repro-archives-final.log`); installed
    README/CHANGELOG/limitations match working tree; extracted package smoke `ok=true`
    (incl. developmentStudio step) and packaged binary passed full
    `run_development_acceptance.py` (`ok=true`, `.artifacts/1.3.0-dev/packaged-smoke.json`,
    `packaged-development-acceptance.json`).
  - Real Ghidra `[real]` acceptance remains **blocked/skipped** (local Ghidra 12.2.1 requires
    Java 25; host has Java 17); no unsupported override used. ASUS revision 303, local differential
    tools and local EDK II BaseTools/nasm/iasl remain unavailable; full upstream EDK II project
    builds are not claimed and `registered_edk2_tree` remains capability-discovery only for
    original template workspaces.
  - GitHub Actions `CI` run [50708219283](https://github.com/Alexandru2984/firmwareScope/actions/runs/50708219283)
    dispatched on `development/1.3.0` at commit `81900ea2ba68c06d6de0166e836e29fe310e7a1b` completed
    **success on all six jobs** (`hygiene`, `linux-debug`, `linux-release`, `sanitizers`,
    `tsan`, `fuzz-smoke`); evidence `.artifacts/1.3.0-dev/ci-run-50708219283.json`. A later
    documentation/evidence-only commit does not change code/tests; `main` remains `11e605b` and
    `development/1.2.0` remains `cf546be`.
- Remaining gates: native Romanian linguistic review; project license; production signing/
  publication; physical desktop/accessibility/HiDPI acceptance; external HardwareScope Rust
  action/ownership; local Java 25 for real Ghidra; ASUS revision 303 authorized artifact; local
  EDK II BaseTools/`nasm`/`iasl` availability for full upstream project builds.

## 1.2.0-dev working checkpoint (development/1.2.0)

- Branch: `development/1.2.0` created from verified `development/1.1.0` (`c91fccb` code, `06e428b`
  CI evidence, `3303dcf` FIT CRC-32/OpenWrt Filogic acceptance); immutable `main`/`1.0.0-rc.3`
  remains at `11e605b` (not merged, rewritten or promoted). Version/package metadata is
  `1.2.0-dev`; exchange v1 canonicalization and prior schemas remain unchanged.
- Implementation commits: `c079371f41b0b00b7c898104a2f804351ec2ecac` (initial 1.2.0 binary/lineage/
  dependency/SBOM/advisory/workspace increment) and `2c35a67dcd630d91c5802f5307916eab5cfa11ff`
  (follow-up reviewer-gap closure: deterministic cross-architecture fixtures/boundary metrics,
  supply-chain evaluation, bounded dependency graph QML, case evidence integration and binary AI
  context/evaluation). Earlier local evidence commit `1e35cb5...`; prior CI evidence `c8782c1`.
- Implemented modules:
  - `src/research/BinaryResearch.{h,cpp}`: `firmwarescope.binary-features.v1` feature records,
    section/PT_LOAD-segment content basis, exact full-byte/normalized/section/segment groups with
    occurrence provenance, weighted-Jaccard similarity with explicit dimensions/coverage/
    thresholds/matching-conflicting samples and cross-architecture/format boundaries, bounded
    inverted-index candidate search, Markdown/JSON reports.
  - `src/research/DependencyResearch.{h,cpp}`: declared ELF/PE/package dependency states,
    ambiguous/missing/unsupported resolution, declared cycles, bounded reverse declared-impact
    projection and deterministic bounded `dependencyGraphLayoutToJson()` presentation layout
    (160 nodes/240 edges default, explicit unresolved/ambiguous placeholders/truncation).
  - `src/research/SbomEvolution.{h,cpp}` extension (validated SPDX 2.3/CycloneDX 1.5 document
    comparison) and `src/research/AdvisoryResearch.{h,cpp}` (explicit offline advisory datasets,
    unconfirmed version-match correlation).
  - `src/research/BinaryEvaluation.{h,cpp}` + `tests/fixtures/eval/binary-evaluation.json`:
    17-entry/18-pair dataset (14 x86 variants + 3 synthetic cross-architecture ELF64 fixtures),
    exact/approx precision/recall/F1, boundary checks, threshold sweep, retrieval recall and
    scoped function correspondence metrics.
  - `src/research/SupplyChainEvaluation.{h,cpp}` + `tests/fixtures/eval/supply-chain-evaluation.json`:
    7 component cases (8 expected positives + 1 negative control), 2 dependency cases (9 expected
    declared edges) and 5 ambiguity cases using real component/dependency analysis and synthetic
    CPIO/ELF fixtures; CLI `supply-chain-eval` and CTest `research:supply-chain-eval`.
  - `src/ai/BinaryResearchContext.{h,cpp}` + `binaryAiEvaluationDataset()` (11 cases, included in
    combined dataset) and `binary` assistant scope in AppController/QML; pure bounded context builder.
  - `src/forensics/ResearchCaseIntegration.{h,cpp}`: validated metadata-only research report
    attachment (`firmwarescope.case-research-evidence.v1`), CLI `case add-research-evidence` and
    Binary Research page **Record result in case** action; never creates hypotheses/findings.
  - `CorpusIndex` schema v4 additive `binary_features` table/indexes and v3→v4 migration; Ghidra
    cache identity extended; sectionless-ELF normalized digest defect fixed with `PT_LOAD` fallback.
  - CLI `binary-features`, `binary-similar`, `binary-search`, `binary-exact`, `binary-deps`,
    `advisory-match`, `sbom-compare`, `binary-eval`, `supply-chain-eval`, `case add-research-evidence`;
    native `qml/pages/BinaryPage.qml` with bounded dependency graph rendering, plus `binary`
    assistant scope. Romanian catalog **7,883 complete messages, 0 unfinished** (native review
    pending); 136 new messages added.
- Local verification evidence (gitignored `.artifacts/1.2.0-dev/`):
  - Debug/Release CTest **173 passed + 1 skipped of 174** each; Catch2 **160 cases / 11,158
    assertions**; ASan/UBSan **170 passed + 1 skipped of 171**; TSan (excluding documented
    `integration:tst_ai`) **169 passed + 1 skipped of 170**; host Qt offscreen GUI **19/19**;
    Qt 6.4.2 container GUI **19/19** plus **10/10** fresh-process `researchCorpusWorkflow` cycles.
  - Binary evaluation: overall candidate precision **0.8462**, recall **1.0000**, F1 **0.9167**,
    accuracy **0.8889** (TP 11/FP 2/TN 5/FN 0; 1 exact, 11 related, 7 unrelated; 3 cross-arch
    pairs/2 cross-format pairs/0 boundary violations); exact full-byte **1.0000**; candidate
    retrieval **10/10**; function correspondence TP 12/FP 0/FN 0. Compatible threshold sweep
    0.30 → P 0.8333/R 1.0; 0.40–0.60 → P 1.0/R 1.0; 0.70/0.75 → P 1.0/R 0.8; 0.80 → R 0.5;
    0.90 → R 0.4.
  - Supply-chain evaluation: component identification 7/7 exact cases, TP 8/FP 0/FN 0,
    precision/recall/F1 **1.0** (1 true-negative case); dependency resolution TP 9/FP 0/FN 0,
    precision/recall/F1 **1.0** (2 cases); ambiguity detection **5/5** (recall 1.0).
  - Real authorized read-only acceptance evidence remains under
    `.artifacts/1.2.0-dev/release-acceptance/`: OpenWrt 23.05.5 x86-64 (162 features, 152
    packages, 22 components; 314 nodes/727 declarations/724 resolved/3 missing; exact busybox
    group 1 occurrence; impact 146 dependents); OpenWrt Filogic FIT (178 features, 172 packages,
    41 components; 350/857/854/3); RAX40 V1.0.6.106_1.0.1 (4,185 artifacts `partial`, 727
    features, 467 packages, 24 components; 1,194/4,303/4,250/53; bounded `FunJSQ` 0 rows with no
    absence claim); ASUS G614FM 317 (3,595 artifacts, 486 features, DB 20,811,776 B; 486 nodes/
    0 declared edges); ASUS 303 unavailable. Current release binary re-ran dependency research
    read-only and reproduced all four sets of counts.
  - QML screenshot campaign: **88 actual offscreen captures, 0 failed, 0 QML warnings**
    (21,731,927 PNG bytes; 19 Binary Research captures 3,947,990 B), 18 views across 4
    viewports/scales; manifest `.artifacts/1.2.0-dev/screenshots/manifest.json`; offscreen only.
  - Fuzzing/memory: post-integration 20 s libFuzzer **4,990 runs / 21 s, 0 findings, peak RSS
    1,278,108 KiB** (`fuzz-1.2.0-dev-final2.log`); prior memory investigation preserved (default
    2,345 runs/22 s peak 1,498 MB; reduced-quarantine 1,464 runs peak 751 MB; empty corpus 5,772
    runs peak 717 MB; no leak demonstrated, no diagnostics suppressed).
  - 20-minute standard endurance rerun: **11,269 cycles / 1,200,089.978 ms**, cycle median 5.346
    ms/p90 6.772 ms; 240 samples; RSS start 29,464 KiB / reported peak 28,808 / sampled max 29,480
    / final 23,936 KiB; FDs 5→5, threads 1→1, children 0→0, queue depth 0; temp peak 3,034,265 B /
    final 1,189,467 B/no leftovers; 113 backup/verify/restore cycles; 226 health checks; skipped/
    rejected cancellation import 17.95 ms; cleanup median 26.61 ms; sequential QEMU/OVMF acceptance
    passed before and after (16.1 s/14.1 s wall; timeout cleanup 3,301 ms).
    Evidence `.artifacts/1.2.0-dev/endurance-1.2.0-dev/`.
  - Differential embedded checks **6 passed / 0 failed / 4 skipped**; exchange conformance
    FirmwareScope **0 failures** (80 vectors/32 cases) and local differential **compatible, 0
    mismatches** against available `hardwarescope 0.10.0` SHA-256 `02caed47...`; earlier pinned
    handoff binary (`762910de...`) recorded 9 external Rust mismatches, and HardwareScope was not
    modified by FirmwareScope. Real QEMU/OVMF acceptance and packaging metadata/relocatable gates
    pass.
  - Real Ghidra `[real]` acceptance remains **blocked/skipped** by local Java 25 requirement
    versus host Java 17; not claimed.
  - Reproducible archive A/B byte-identical from current code:
    `FirmwareScope-1.2.0-dev-Linux-x86_64.tar.gz` **8,598,105 B** SHA-256
    `391ee4cf572cf8dfd7451c73d2743d616d8c3ed46cca47c485dc3af9471ff741` (`.artifacts/1.2.0-dev/`
    copy with `.sha256`); extracted package smoke `ok=true`, packaged `binary-eval` and
    `supply-chain-eval` reproduced release metrics.
  - GitHub Actions `CI` run [50686155583](https://github.com/Alexandru2984/firmwareScope/actions/runs/50686155583)
    was dispatched on `development/1.2.0` at commit `75748d6f3e186142af10931441e8f153e2487b46`
    (code commit `2c35a67dcd630d91c5802f5307916eab5cfa11ff`): **completed success on all six jobs**
    (`hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke`); evidence
    `.artifacts/1.2.0-dev/ci-run-50686155583.json`. Later commits (`c113711`, `98ad48b`, `44e9134`
    and this CI record) change only documentation/evidence, not code/tests; `main` was untouched at
    `11e605b`. Earlier CI run 50677349377 passed all six jobs for prior evidence commit `1e35cb5`.
- Remaining gates: native Romanian linguistic review; project license; production signing/
  publication; physical desktop/accessibility/HiDPI acceptance; external HardwareScope Rust
  action/ownership; local Java 25 for real Ghidra; ASUS revision 303 authorized artifact.

## 1.1.0-dev working checkpoint (development/1.1.0)

- Branch: `development/1.1.0` created from immutable `11e605b` rc.3 baseline; `main` untouched.
  Version metadata moved to `1.1.0-dev`; exchange v1 semantics, corpus/project schemas and rc.3
  canonicalization remain unchanged.
- Implemented core modules:
  - `src/formats/DeviceTree.{h,cpp}` strict FDT parser + semantic projection + comparison.
  - `src/formats/EmbeddedStructures.{h,cpp}` Intel IFD, CBFS, MBR/GPT, U-Boot legacy uImage/FIT
    models, support-matrix metadata and validation.
  - `src/formats/EmbeddedResearch.{h,cpp}` unified artifact/hash/address-range/boot-chain/topology
    model, executable architecture profiles, semantic comparison and JSON output.
  - Format detection/tree integration in `FormatProbe.cpp`/`EmbeddedParser.cpp`; CLI commands
    `embedded-research`, `layout`, `bootchain`, `dt`, `compare-research`, `compare-dt`,
    `exe-profile`; native QML `LayoutPage` workspace with AppController background job, models
    and Hex navigation; additive report JSON/HTML/CSV/TXT and assistant summary integration.
- Validation evidence (local, gitignored `.artifacts/1.1.0-dev/`): differential checks
  `crosscheck-embedded.json` (6 passed/0 failed/4 skipped; GPT lastLBA bug found/fixed via
  sfdisk); real-input probes `formats-*.json`, `research-*.json`, `real-inputs-1.1.0.json` for
  ASUS 317 and RAX40 with exact SHA-256s (no vendor bytes committed; ASUS 303/OpenWrt unavailable
  locally); unit/integration tests under `tests/unit/test_embedded_research.cpp`; GUI workflow
  added to `tests/qt/tst_gui.cpp`; fuzz seeds/harness extended for all new parsers.
- Local matrix after SBOM/component/provenance integration, multi-architecture fixtures and
  Romanian translation completion (`docs/qualification-1.1.0-dev.md`): Debug/Release CTest
  159 passed + 1 skipped of 160 each; ASan/UBSan 156 passed + 1 skipped of 157; TSan (excluding
  documented `integration:tst_ai`) 155 passed + 1 skipped of 156; Catch2 150 cases / 10,422
  assertions; Qt 6.4.2 container full GUI suite 19/19 plus 20/20 fresh-process workspace cycles;
  differential cross-check 6 passed/0 failed/4 skipped; fuzzing 3,625 runs / 21 s with CI-like
  bounds, 0 findings after fixing a CBFS dangling-reference bug; reproducible archive A/B byte-identical 7,916,668 bytes SHA-256
  `b815f9252f2b9264e69e46ee5d639cfe3c6675ccd4f6d6b5d0e901e68e53b288`, packaged smoke and
  differential cross-check ok, packaged binary reproduced OpenWrt partition geometry and 1,414
  bounded research artifacts.
- Real OpenWrt 23.05.5 official x86-64 image investigated read-only and verified: MBR detection
  and partition geometry matched `sfdisk`, 1,414 artifacts / 2,875 ranges / 162 executables / 0
  warnings, component inventory integrated 4 structural records (2 partitions + 2 executable
  architecture groups) and emitted SPDX/CycloneDX. Real OpenWrt 23.05.5 MediaTek Filogic FIT
  (`bananapi_bpi-r3-squashfs-sysupgrade.itb`, SHA-256 `0f44eaf9...07953d4e`) was also verified
  read-only: 1 FIT / 7 resolved images / 5 configurations / 11 device trees / 14-of-14 SHA1+CRC32
  hashes verified / 37 boot components / 42 relationships / 1,701 artifacts; 24 structural
  component records and SPDX 42 packages. FIT CRC-32 support was added after this real input.
  Romanization complete: 7,460 messages, 0 unfinished, with local-model + manual translation and
  placeholder/newline validation (native review still pending). ASUS 303 remains unavailable
  locally and requires a user-provided authorized artifact/URL.
- Existing GitHub Actions `CI` workflow dispatched on `development/1.1.0` at code commit
  `c91fccb1aaf32b7c6e021b33899f8b5b662d6133`: **run 50665537764 completed success on all six
  jobs** (`hygiene`, `linux-debug`, `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke`),
  including the new `embedded:crosscheck` gate and extended libFuzzer corpus. A follow-up commit
  adds FIT CRC-32 verification and real FIT acceptance evidence; its CI run is recorded after
  dispatch. `main` remains untouched at immutable rc.3 `11e605b`; no merge/publication occurred.
- Remaining 1.1.0 work: native Romanian linguistic review; all pre-existing release gates
  (license, production signing/publication, physical accessibility acceptance, external
  HardwareScope Rust defects).
- Honest boundaries: see `docs/embedded-research.md` and `docs/limitations.md` 1.1.0-dev section.

# FirmwareScope Milestone Checkpoint — 1.0.0-rc.3

## 1.0.0-rc.3 gate status (current candidate; final 1.0.0 withheld)

| # | Gate | Status | Evidence |
| --- | --- | --- | --- |
| 1 | Exchange canonical JSON policy + 80 vectors / 32 cases | done | `src/forensics/ExchangeCanonical.{h,cpp}`, `docs/exchange-canonicalization.md`, `tests/fixtures/interop/conformance/`; FirmwareScope 0 failures |
| 2 | Formal legacy conversion + source provenance + rejection | done | Strict mapping, `payload.legacySource`, source digests, expected converted fixture, CLI `observation convert`, unit/conformance tests |
| 3 | Telemetry unit/name/limit validation | done | Open non-empty 1–32-char unit labels, unique token names, ≤128 metrics; corrected fixture accepted, invalid minimal rejected; schema updated |
| 4 | Historical digest compatibility + case-bundle canonical identity | done | `priorQtCanonicalSha256` alias dedupe without stored-row rewrite; bundle `documentCanonical` redaction/mismatch tests |
| 5 | Real HardwareScope 0.10.0 bidirectional acceptance + handoff | done for pinned artifact; external defects recorded | `docs/hardwarescope-contract-handoff-rc3.md`; pinned source `428ef9d`, binary `762910de…1ee733e`, archive `087574bf…9eab44a`; 15/15 parity, non-legacy valid digest parity, all 10 categories, live platform/benchmark/virtual, 6 negative import classes zero partial rows, `contractDisagreements=[]`; 9 external Rust mismatches + live telemetry output defect |
| 6 | Qt 6.4.2 layout fix preserved / lifecycle stress / background GUI activity | done | Container rebuild: single full 18/18; **1000/1000** targeted + **98/98** full-suite clean, 0 fail logs; host Debug/Release GUI/QML gate pass; page navigation during four concurrent analyses added |
| 7 | rc.2 screenshot review + rc.3 fixes + new 69-image campaign | done (offscreen) | Research/Security/Lab narrow-width fixes; 69 rc.3 PNGs/17,483,795 B, 4 viewports × 4 scales, 0 QML warnings; `docs/screenshot-manifest-rc3.md` |
| 8 | Full local test/sanitizer/fuzz/real-tool/fault/workload/AI matrix | done | Debug/Release CTest 145 passed + 1 skipped of 146 each; Catch2 135 cases/9,668 assertions both; ASan/UBSan 142+1 skipped of 143; TSan 141+1 skipped of 142; fuzz 79,907 runs/61 s no findings; fault injection ok; QEMU ok; Ghidra `[real]` 2 cases/153 assertions; ACPICA 74/74; workload median 941.2 ms/RSS 36,892 KiB; AI 10/10 citation/factual, median 1,595.5 ms (heuristic) |
| 9 | Paced 20-minute endurance + resource trajectory + real QEMU/Ghidra phases | done | Standard profile **11300 cycles / 1,200,059 ms** (100 ms pacing; cycle median 5.334 ms/p90 6.853 ms); RSS 29,384→30,396 KiB (peak 30,396), FDs 5→5, threads 1→1, children 0→0, 240 samples, temp peak 2,960,540 B/final 1,164,893 B/no leftover, base growth 0, 113 backup/verify/restore cycles, 226 health checks, cancelled import 0.981 ms; sequential QEMU/OVMF + Ghidra `[real]` (2 cases/153 assertions) passed before and after (`docs/endurance-rc3.md`) |
| 10 | Reproducible executables + reproducible CPack archive + package smoke | done | Executable A/B all 4 targets A=B: `firmwareScope 72dc47f68e6415f2e1020333e9aaf07de38b099ecbcb091748b4ac4ad95a6c50`, `firmware_workload c4376bc8d14abb1f825b58d40501ab63749f09d518cd9bd8096e4d8af5255f9e`, `firmware_forensics_workload 9e9199864efc2f58b74a8e8c10120828877ec02ef7c622e6def7a5d49cae0fbe`, `firmware_endurance b720dbb3927ca19ff0cf0372541aa5f04ad648edd7b2f44facb5a3b70624db4a`; archive A/B A=B `FirmwareScope-1.0.0-rc.3-Linux-x86_64.tar.gz` **7,402,124 B** SHA-256 `236b87318c5281f5e20b3ed48389e74f4cd4c3a5884fe9f25a3a6c79d0085401`; `.sha256` verified, extracted `FirmwareScope 1.0.0-rc.3`/doctor ok/schema 4/desktop valid/smoke `ok=true` (manifest `f3c8b539…`) + packaged interop acceptance ok (10 categories)` |
| 11 | Localization / clang-format 18 / dependency BOM / hygiene | done (native review pending) | 6,550 messages complete (0 unfinished), 389-row RC3 review CSV all `unreviewed`; clang-format 18.1.8 clean 189 C++/header files; Python compile/git diff check/tabs clean; BOM regenerated for rc.3 (17 components, self-test); no offline advisory feed |
| 12 | GitHub Actions six-job CI | done (success on all six jobs) | GitHub Actions run [50647204852](https://github.com/Alexandru2984/firmwareScope/actions/runs/50647204852) on code commit `2fb87b1d06148e9fe68bd6017383b331ec5bc875` completed **success** on all six jobs: hygiene, linux-debug, linux-release, sanitizers, tsan and fuzz-smoke (no failed/rerun jobs; only the benign Node.js 20 deprecation annotation for `actions/checkout@v4`). Subsequent evidence documentation commit changes docs only and does not alter code/tests. |
| 13 | Final 1.0.0 promotion / license / production signing / public distribution | **withheld/blocked** | Owner license, production signing/publication, native Romanian review, physical desktop/keyboard/screen-reader/multi-monitor/HiDPI acceptance and coordinated HardwareScope Rust fixes remain open |

## Candidate identity

- Version: **1.0.0-rc.3** (`src/core/Version.h`, CMake display/package, parser/tool versions, fixtures).
- Baseline: verified rc.2 code `6620f9e` / evidence `c14c9c3` (itself built on rc.1 `f254af0` and
  0.9.0 `665fcae`); project schema 4, corpus schema 3; exchange contract v1.
- Pinned external HardwareScope material: `428ef9d9a118a1d57a40bbfcdcf1f8fce7858a04`, binary
  SHA-256 `762910de5044d3d8c25f8fdca42835804fde38ddb76f7b85d210bad181ee733e`, package/archive
  SHA-256 `087574bfbdb6dd7df6b39379e8d537fd69ddae3e19f864b11dd834fbf9eab44a`; repository inspected
  read-only and not modified/built by FirmwareScope.

## Local verification artifacts (gitignored `.artifacts/rc3/`)

- `cross-language-conformance.json`: 80 vectors/32 cases, FirmwareScope 0 failures, 9 external
  Rust mismatches recorded.
- `hardwarescope-interop-acceptance.json`: real bidirectional acceptance `ok=true`; fixture parity
  15/15; valid non-legacy digest parity; 10-category matrix; live platform digest
  `c565a09b56f20587b5a4fa59aaf67e782b7278b93c3c76900ba60b92855dbd12`, live virtual-lab digest
  `60db42e4bec137c366d73a67ca8d56cb93f5eec874b50a39193ff580680e4ffa` (both equal in both
  validators), live legacy conversion digest
  `bf18547d00f1928dd8b4237b08cd531238d1607546dc9afe2e3769ec1460b56e` (valid in both and
  deduped in HardwareScope); telemetry capture 207 metrics/11 empty units/26 non-token names
  rejected by both (FirmwareScope 39 errors, HardwareScope 11).
- `cli-acceptance-rc3.json`: CLI forensics acceptance `ok=true` (8 valid/6 invalid fixtures, legacy
  conversion, import/dedupe, platform/impact/cases/bundles/campaign, workspace backup/verify/
  restore/no-clobber, templates, search).
- `fault-injection-rc3.json`: `ok=true` 10 scenarios.
- `forensics-workload-rc3.json`: median 941.2 ms / 36,892 KiB / DB 1,736,704 B.
- `real-inputs-summary.json`, `ai-eval-ollama-investigation-rc3.json`,
  `real-qemu-acceptance-rc3.json`, `screenshots/` (69 PNGs + manifest), `romanian-review-rc3.csv`
  and summary.
- `endurance-standard-report.json`, `metadata-workload-standard.json`, `endurance-standard/`
  (`qemu-*`, `ghidra-*` phase reports), package archive/extracted smoke results, packaged CLI/interop acceptance (`hardwarescope-interop-acceptance-pkg.json`, `cross-language-conformance-pkg.json`, `cli-acceptance-pkg-rc3.json`) — see gates 9/10.

## Honest blockers / limitations

- Final 1.0.0 withheld: no project license selected; no production signing key/public release/
  upload/distribution; native Romanian review (389 machine-assisted rows all `unreviewed`);
  physical desktop/keyboard-only/screen-reader/multi-monitor/real-HiDPI acceptance owner-manual.
- HardwareScope 0.10.0 Rust artifact remains externally defective for exact binary64 decimal
  parsing, underflow rejection, malformed legacy acceptance, legacy conversion payload/state,
  telemetry metric validation and live telemetry export (empty units/>128/non-token names);
  ACPI/SMBIOS live export permission-restricted/denied here. FirmwareScope hands off exact
  fixes/vectors without weakening validation.
- No change to frozen v1 semantics beyond the documented canonicalization clarification; old
  manifests/signatures remain on historical `canonicalJson`; historical observation rows dedupe via
  old digest alias.
- Endurance/fault/migration/workload/AI numbers are bounded single-host measurements/rubrics, not
  multi-day/cross-host/semantic/security guarantees. Offscreen screenshots are not physical
  desktop acceptance. Qt 6.4 layout-engine weakness remains third-party. No sudo/raw devices/
  `/dev/mem`/flashing/vendor artifact commit occurred.

## Historical rc.2 evidence

Earlier rc.2 gate evidence and exact hashes/CI run `50634845607` remain in
`docs/qualification-rc2.md`, `docs/crash-investigation-rc2.md`, `docs/endurance-rc2.md`,
`docs/fault-injection-rc2.md`, `docs/hardwarescope-integration-rc2.md`,
`docs/screenshot-manifest-rc2.md`, `docs/owner-acceptance-kit-rc2.md` and
`docs/romanian-review-rc2.md`.
