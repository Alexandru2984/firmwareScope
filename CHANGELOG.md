# Changelog

## [0.7.0] — 2026-12-19

- Added persistent metadata-only multi-firmware research corpus (`src/research/CorpusIndex`, `corpus.sqlite`, `firmwarescope.research-corpus.v1`, schema v1, separate from project schema v4): content-addressed artifact metadata/occurrences with origin/provenance, symbols/strings/components/packages/certificates/source references, bounded cancellable indexing, verify/rebuild/remove (explicit `--yes`)/integrity/orphan cleanup and paginated structured queries. No firmware bytes are stored; source images are never modified or deleted.
- Added executable similarity with inverted-index candidate retrieval and explicit evidence levels, and bounded function-level comparison (ELF/PE/TE symbol/export parsing, Capstone normalized instruction/structure features, constants/strings/callees/linear basic-block estimates, exact/normalized/plausible/ambiguous/only-old/only-new classes, imported Ghidra result comparison, cross-architecture metadata-only limits).
- Added component lineage/genealogy with release-date or observed-import-order timelines, component first/last observations and states, explicit user parent vs heuristic shared-content candidate relations (`inferredAncestry=false`); filesystem evolution (content/metadata/rename/move/link/permissions/hardlink/executable-library/package/bounded text diff/repackaging-only detection); SBOM component/package/version/evidence/conflict/declared-dependency evolution; source-to-binary provenance (seven classes over explicit local `firmwarescope.source-references.v1` metadata, basename-only path evidence, exact reproducible binary hash match boundary).
- Added structured research queries, deterministic typed knowledge graph with provenance/evidence classes/focus/filters/truncation, and metadata-only reproducible research dossiers (`firmwarescope.research-dossier.v1` in `firmwarescope.investigation-bundle.v1`, `bundleKind: research-dossier`) with validation/tamper/limitation checks, Markdown rendering and safe no-clobber write.
- Added CLI `corpus create|add|update|remove|list|show|summary|verify|rebuild|integrity|query`, `research query`, `similar`, `function-compare`, `lineage`, `fs-diff`, `sbom-diff`, `source-match`, `graph`, `dossier export|inspect`; extended CI CLI smoke coverage; fixed dossier notes-file error double-output path.
- Added QML *Research* page (`src/app/ResearchController.cpp`, `qml/pages/ResearchPage.qml`, `qml/Main.qml`) with Search, Similarity, Lineage, Files & SBOM, Provenance, Knowledge Graph (native `RelationshipGraphView`) and Dossier tabs, background `research` jobs with cancellation/stale-result rejection and open-in-workspace navigation; offscreen QML warning gate covers `researchCorpusWorkflow`.
- Added AI `corpus-v1` evaluation dataset (12 corpus/abstention/limitation cases), independent/combined dataset selection, deterministic negation-aware forbidden-assertion audit, explicit evidence `citation` and EN/RO prompt rules for exact citation copying/preserving limitations/reporting conflicts/abstention; preserved `benign-v4`. Local live loopback Ollama `gemma3:4b`: `benign-v4` 23/23 citation-correct, 19/23 factual-consistent, 0 unsupported, median 1,668 ms; `corpus-v1` 12/12 citation-correct, 8/12 factual-consistent, 0 unsupported, 0/2 abstention rubric matches, median 1,466 ms (local reports only; synthetic rubric, not semantic entailment). `llama-server` remains absent/mock-only.
- Local validation on untracked real inputs (never committed): 4-firmware corpus (ASUS 303/317, RAX40, OpenWrt) with 11,437 occurrences / 7,946 unique artifacts / 1,270 shared artifacts / 18,652 symbols / 72,673 strings / 81,584,128-byte DB; 50 exact-content similarity pairs; 22 component histories and 2 heuristic shared-content relations; filesystem/SBOM evolution, source provenance and graph/dossier results documented in `docs/research-workbench.md`. Real Ghidra 12.2/JDK 25 `[real]` tests: 2 cases / 153 assertions passed; 74/74 ASUS 303 ACPICA tables re-validated; UEFITool parity re-checked.
- Romanian catalog expanded to **4,761 messages complete (0 unfinished)** with generic translation-helper extraction/source-coverage gate and compiled `.qm`; machine-assisted translations need native-speaker review. Documentation updated (`README`, `docs/research-workbench.md`, architecture/security/limitations/testing/performance/AI/bundles/building/roadmap/implementation/checkpoint, packaging README).
- Local verification: Debug/Release CTest **109 passed + 1 skipped of 110** each; standalone Catch2 **104 cases / 7,607 assertions**; ASan+UBSan **107 passed + 1 skipped of 108**; TSan excluding documented `integration:tst_ai` **106 passed + 1 skipped of 107**; libFuzzer **47,256 runs / 21 s** (15 seeds) no findings; clang-format 18 clean; synthetic workload peak RSS **32.6/32.7/32.5 MiB** at 32/64/128 MiB; CPack `FirmwareScope-0.7.0-Linux-x86_64.tar.gz` **5,453,722 bytes** SHA-256 `996b34ea173f4a4121b66e408e0280b40f132396f312d686cba5b64076592ce6` with extracted `FirmwareScope 0.7.0`/`doctor --json` schema 4. Reproducible Release A/B hashes: `firmwareScope a5d378fbace8d72c9279ce5f95f024598ed618408a66327926c53ddac2486fb6`, `firmware_workload 1a1a4fc3b351a74d4a076c789a85963656858f56cd28fc8735ca29b3f4e4a5de` (A=B). Remote CI run [50413224896](https://github.com/Alexandru2984/firmwareScope/actions/runs/50413224896) on commit `8745e697097d625cc541e75f24efdec7b0fcb090` passed all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke); a subsequent docs-only evidence commit does not alter code/tests.


## [0.6.0] — 2026-12-18

- Added independent multi-format embedded firmware subsystem (`src/formats`) with structural probes/parsers for TRX, U-Boot uImage, FIT/FDT, SquashFS 4, CramFS, CPIO newc/CRC, ext2/3/4, UBI, UBIFS node metadata and gzip/XZ/LZMA-alone/Zstd wrappers, lazy content readers, derived provenance, bounded limits/cancellation and explicit malformed/unsupported reporting. CLI `formats`, `embedded`, `embedded-analyze`.
- Added safe bounded embedded filesystem extraction (`extract-embedded`, GUI action): `openat`/`O_NOFOLLOW`/`O_EXCL` traversal, no-clobber temp-dir publication, metadata-only symlinks/devices/FIFOs/sockets, verified in-tree hardlinks, non-executable files, sidecar metadata and cleanup on failure/cancel.
- Added embedded Linux analysis: ELF section/import/export/needed/build-ID/compiler metadata, opkg/dpkg/apk/os-release packages, config/startup/web references, certificates, present-vs-reference-only separation, kernel/BusyBox/init hints. New *Embedded & Filesystems* GUI page with lazy Hex navigation, filters, embedded component/conflict panel, extraction and embedded SBOM exports.
- Added OpenSSL-backed cryptographic verification (`src/security/CryptoVerification`): explicit local trust anchors only, all eight evidence states, X.509 self-signature/chain verification and attached/detached PKCS#7 verification, certificate-state counts, CLI `verify cert|pkcs7|image`, GUI Security Inventory trust-anchor action. No system CA store or runtime/Secure Boot inference; PE Authenticode content binding explicitly unsupported.
- Added normalized ELF/PE/TE executable comparison (`comparison/ExecutableCompare`, CLI `compare-exec`, JSON/HTML) with explicit change classes and heuristic limits.
- Added UEFI dependency/boot-stage analysis (`firmware/DependencyAnalysis`, CLI `deps`): depex aggregation, resolved/unresolved GUID references, static cycle detection, file-type-derived SEC/PEI/DXE/SMM/MM/other projection and relationship-graph projection.
- Added embedded component provenance/provenance links, consumer-package exclusion, explicit version conflict reporting, `component-diff`/`compareComponentInventories`, and SBOM evidence IDs/source paths/conflicts/provenance properties.
- Added metadata-only investigation bundles (`bundle export|inspect`, GUI Reports actions) with bounded schema validation/inspection, symlink-safe no-clobber write, evidence index and section truncation markers.
- Expanded deterministic benign AI evaluation dataset to 23 cases (`benign-v4`) covering embedded filesystems, present-vs-reference boundaries, cryptographic trust states, executable relocation, component conflicts, bundles and missing-evidence abstention. Live local Ollama `gemma3:4b`: 21/23 citation-correct, 18/23 factual-consistent, 0 unsupported assertions, median 1.396 s (local report only); `llama-server` remains absent/mock-verified only.
- Added real multi-module Ghidra 12.2/JDK 25 headless batch acceptance (two distinct benign ELF modules, concurrency 2, cache validation; 2 modules in 5,485 ms; 153 assertions across both real tests); older Ghidra/GUI launch boundaries unchanged.
- Added embedded/crypto/executable/dependency/component/bundle tests (92 Catch2 test cases, 98 CTest entries; GUI offscreen coverage for new workflows), fuzz harness embedded/dependency/executable coverage and corpus seeds; Romanian catalog expanded to 3,949/3,949 messages including new helpers/QML strings; CI dependencies updated for OpenSSL/zstd and CLI smoke coverage.
- Local validation: Debug/Release CTest 97 passed + 1 skipped of 98; ASan/UBSan 95+1 skipped of 96; TSan 94+1 skipped of 95 excluding `integration:tst_ai`; libFuzzer 56,480 runs/21 s; clang-format 120 files; reproducible Release hashes `firmwareScope a5b466d9…ba44f6`, `firmware_workload 66f7226a…ed2a`; real RAX40/OpenWrt/ASUS read-only validation; CPack archive details recorded in `docs/checkpoint.md`/`packaging/linux/README.md`. Remote CI run [50395346209](https://github.com/Alexandru2984/firmwareScope/actions/runs/50395346209) on commit `6f5b1a8707f1e123a76cb9c606316ee3f01ad003` passed all six jobs; prior code commit run 50392069622 on `28e5c8a` also passed all six.

All notable changes to FirmwareScope. Dates are UTC. Versions are pre-1.0 engineering milestones; no public release has been packaged yet.

## [0.5.0] — 2026-12-18

### ACPICA/AML workspace and semantic comparison
- Added shared POSIX `ProcessRunner` (`posix_spawn` process groups, bounded timeouts/cancellation) used by Ghidra and ACPICA tooling.
- Added optional official ACPICA `iasl` discovery/validation (`discoverIasl`, `--iasl`, `FIRMWARESCOPE_IASL`, managed app-data/PATH fallback), isolated temp-dir disassembly of hostile AML, bounded ASL parsing into namespace objects (methods/devices/fields/power/security references), cross-references and explicit `acpica-iasl` / `internal-heuristic` / `acpica-iasl+fallback` provenance. Added `acpi <image> [--iasl PATH] [--no-iasl] [--json]`, asynchronous GUI tabs (Fields/ASL/Namespace/References) and never-executed plain-text ASL rendering.
- Real ASUS 303 validation with official ACPICA iasl 20261217: 74/74 ACPI tables disassembled (`usedExternal=true`, 0 fallback), bounded at 12,000 objects and 60,000 cross-references (explicit truncation); 819,009 AML bytes; 256 power and 256 security-related objects in the bounded model.
- Added semantic firmware comparison (`src/comparison/SemanticCompare`): explicit change classes (added, removed, moved-unchanged, recompressed-equivalent, metadata-only, structural change, potential functional change), executable metadata/import/export diffs, dependency-expression diffs, AMD directory raw diffs, ACPI table/header/payload/method + power-object comparison, structured UI panel/filter/navigation and deterministic JSON/HTML exports, strict non-equivalence/non-vulnerability limits. Real ASUS 303→317: 1,178 classified entries (39 added, 14 removed, 21 recompressed-equivalent, 92 metadata-only, 2 structural, 1,113 potential-functional requiring investigation); 73/74 ACPI tables modified, 1 unchanged, methods +25/-3; 2 AMD directory changes; 0 dependency-expression or executable import/export changes.

### UEFI security inventory and third-party components/SBOM
- Added read-only UEFI security inventory (`src/security/SecurityInventory`): bounded payload scan (4,096 payloads / 96 MiB), EFI_SIGNATURE_LIST parser, minimal DER X.509 metadata parser (no signature/trust verification), certificate-table/capsule/FMP/ACPI TPM and security-reference detection, explicit zero verified/trusted/runtime-verified counters, CLI `security` and GUI page/filter/navigation/assistant scope. Real ASUS 303: 426 items (11 signature lists, 10 DER-parsed certificates, 74 secure-boot references, 10 TPM, 13 update/capsule, 10 rollback, 3 executable certificate-table, 128 security-named modules, 167 ACPI references; verified/trusted/runtime = 0/0/0).
- Added offline component inventory/SBOM (`src/component/ComponentInventory`, bundled versioned `resources/component-db/reference-v1.json 2026.12.18-v1`): bounded node-payload/raw string evidence with provenance, module/section name evidence, executable import/export symbol corroboration, explicit version extraction, unknown license notices, optional user reference/advisory DB imports, advisory version-match states (`potential`/`confirmed_version_match` only, never vulnerability confirmation), SPDX 2.3 / CycloneDX 1.5 exports with internal structure validators, CLI `sbom`, GUI page/filter/SBOM export actions. Real ASUS 303 produced 2 external-reference findings (AMD and Microsoft references; 0 confirmed present, 0 probable, 0 advisory matches) and validated SPDX 2.3 (3,680 bytes)/CycloneDX 1.5 (5,315 bytes) exports; no version/vendor/CVE/license conclusion is invented.

### Multi-project tabs and complete Ghidra batch GUI orchestration
- Refactored controller around up to 8 simultaneous independent project sessions (separate SQLite stores, document ownership, per-session status, jobs keyed by document, independent chat/bookmarks/notes/knowledge), project tab strip UI, session switching/restoration, and cross-project indexed knowledge search with hit navigation. Images remain available as unassigned documents when a project tab closes; per-document project operations use the owning session store.
- Completed GUI orchestration for multi-module Ghidra batches: per-module selection list with result states, persistent batch profiles, bounded concurrency 1–4, pause/resume/cancel/retry-failed, per-item cached/done/failed/unsupported/cancelled states, application-owned cache invalidation (selected/all), project cleanup, searchable session history, and project analysis-history records. Added fake-headless GUI batch workflow test and multi-project search/switch GUI test.

### Relationship graph, reports, AI evaluation and localization
- Extended bounded relationship graph with AML namespace objects/cross-reference edges, security inventory groups/items/evidence links, component findings/advisory indicators, and Ghidra import artifacts with provenance; added unit coverage for all new node/edge kinds and explicit unverified security flags.
- Integrated 0.5 AML/security/component evidence into deterministic reports (text/JSON/HTML; internal heuristic AML in reproducible reports), assistant contexts (ACPI/AML, security inventory, components/advisories, semantic comparison, summary counts), and CLI/JSON outputs.
- Expanded benign synthetic AI evaluation dataset to 15 cases/`benign-v3` covering security inventory, TPM, component version/advisory, AML, semantic comparison, derived-stream offsets and Romanian security; strengthened citation/scope/uncertainty prompts. Live local Ollama `gemma3:4b` evaluation: 14/15 citation-correct, 14/15 factual-consistent, 0 unsupported assertions, median 1.47 s. `llama-server` is still absent locally; llama.cpp paths remain mock-verified only.
- Romanian catalog updated to **3,201/3,201 messages** (0 unfinished) including new helper-context extraction (`trComp`/`trSec`/`trSem`/`trAml`); placeholder/newline validation and untranslated-source gate pass. Translations are machine-assisted/drafted and need native review.

### Verification and release
- Local Debug CTest 71 passed + 1 skipped out of 72, Release 71 passed + 1 skipped out of 72 (real Ghidra gate skipped without env), GUI 12/12, ASan/UBSan 69 passed + 1 skipped out of 70, local TSan 68 passed + 1 skipped out of 69 excluding only `integration:tst_ai`; real Ghidra 12.2/JDK 25 acceptance **96 assertions passed**; fuzz smoke **64,300 runs/21 s** no findings; clang-format 18 clean on 100 C++/header files.
- Synthetic repeated warm campaign (32/64/128/256/512 MiB, 3 repeats + 1 warmup): peak RSS **32.0–32.2 MiB**, parse median 26–31 ms, search 15–231 ms, raw compare 5–86 ms, structural compare 480–7,080 ms; FD 5→5; DB growth 225,280 B. Real ASUS 303 read-only benchmark: hash 129 ms, parse 233 ms, ACPI 73 ms, exec 1 ms, total 451 ms, peak RSS **96.8 MiB**, 809 files/74 tables/599 executables.
- Reproducible Release hashes: `firmwareScope d47c3380...cf2ff`, `firmware_workload 989acf79...038d9`; CPack `FirmwareScope-0.5.0-Linux-x86_64.tar.gz` built and checksum-verified locally (archive size/SHA-256 recorded in `docs/checkpoint.md`), extracted binary reports `FirmwareScope 0.5.0` and `doctor --json` ok/schema 4. Remote CI run [50371016439](https://github.com/Alexandru2984/firmwareScope/actions/runs/50371016439) on `fc9b383` passed all six jobs.

## [0.4.0] — 2026-12-18

### Nested structure evidence and relationship graph
- Added `scanAcpiInFirmware` bounded discovery over decoded/derived streams with provenance, logical/physical offsets and heuristic static AML metadata (never executed/decompiled); UI/CLI/reports/AI evidence updated. Real ASUS 303/317 now surface 74 derived ACPI tables each (matching UEFITool candidate counts) plus 599/602 validated executables and 74/74 table provenance.
- Updated AMD directory parsing to documented common/version-dependent header layout and Fletcher32 checksum with raw observations only, explicit truncation/bounds warnings; synthetic regression fixture updated.
- Added progressive bounded relationship graph (`firmwarescope.relationship-graph.v1`) with firmware/file/compression/GUID/import/export/Ghidra/ACPI/revision/annotation edges, confirmed vs inferred/tool confidence, truncation markers, native painted zoom/pan/selection view, search/filter, evidence navigation and accessible textual node list.

### Ghidra workflows and managed tools
- Added `runGhidraBatch` bounded concurrency 1–4, explicit 512-item cap, profiles, cache keys/invalidation (`invalidateGhidraCache`/`clearGhidraCache`), pause gate, cancellation and per-item cached/done/failed/cancelled/unsupported states with fake-headless tests.
- Added managed user-space tool location/registry (`src/tools/ToolManager`), manifest/recorded SHA-256 verification, missing/modified/incompatible/unmanaged detection, Settings panel and `doctor --json` output. Portable Ghidra installer writes manifest/registry and preserves existing valid entries with updated offline self-test. Real-Ghidra acceptance is now an explicit CTest gate with `SKIP_RETURN_CODE=77` (Skipped, never Passed, without env).

### AI quality, lifecycle integrity and performance
- Added deterministic benign synthetic AI evaluation dataset/rubric/report (`firmwarescope.ai-evaluation.v1`), module/cross-module/revision summary scopes, multi-turn retention checks and optional live Ollama/llama.cpp evaluation gates. Live local Ollama `gemma3:4b` evaluation measured 5/7 citation-correct, 5/7 factual-consistent, 1 unsupported assertion, median 2.14 s (local report only).
- Replaced direct input mapping with immutable unlinked snapshots, `O_NOFOLLOW`/regular-file validation, source identity-drift reporting, configurable eviction strategies (`off`/`adaptive`/`aggressive`) and `residentBytes`; added 59-assertion lifecycle fault-injection test (modify/truncate/rename/replace/delete/concurrent readers/special files/symlinks/permissions).
- Extended workload harness/runner: repeated runs with median/min/max/mean/p90/p95, warmups, warm/cold matrix, CPU/fault/IO/heap/residency/FD/DB metrics, cancellation checks, eviction trade-off matrix and read-only real-image benchmark. Repeated warm/cold synthetic 32/64/128 MiB campaign and real ASUS 303 benchmark completed; cold tmpfs vendor limitation documented.

### Workspace, localization, CI and docs
- Added session timeline, recent knowledge searches + saved queries UI/apply/remove, filterable bounded job history, bounded report preview, named local layout presets, F1 shortcut reference and managed-tools panel; added `docs/accessibility.md` manual desktop checklist.
- Completed Romanian catalog to **2,657/2,657 translated (0 unfinished)** covering QML and helper-context C++ strings with placeholder/newline validation; localization CTest now also fails on untranslated source strings absent from the catalog.
- Version 0.4.0, CI workload validation updated to campaign schema, docs (README, architecture, formats, AI, Ghidra, performance, security, limitations, testing, roadmap, checkpoint, accessibility, packaging) updated honestly with verified/unverified items.

## [0.3.0] — 2026-12-18

### Real Ghidra 12.2 validation
- Official Ghidra 12.2 archive (`2c2cd776...a7be67`, Apache-2.0) and Temurin JDK 25 archive (`760f91b2...5a62c0`) verified/extracted outside repository; Java policy extended to Ghidra 12.x → Java 25+; JAVA_HOME/portable JDK discovery; app-owned runtime HOME/XDG/cache/config/tmp/`JAVA_TOOL_OPTIONS` isolation.
- Fixed packaged script against real Ghidra 12.2 APIs (entry point, basic-block bounds, labels reflection, entry-symbol fallback) and duplicate-name function self-comparison; added benign compiled ELF/MinGW PE fixtures and opt-in real acceptance test (96 assertions, skips cleanly without env). Real 10.4/11.x execution remains unverified.

### Real ASUS firmware validation and parser fixes
- Official ASUS ROG Strix G16 G614FM 303/317 EZ Flash ZIP SHA-256 matched official metadata; images validated read-only locally without committing/redistributing vendor bytes.
- Fixed capsule `CapsuleImageSize` semantics (includes header), vendor capsule bounded embedded-FV scan, raw FREEFORM non-section payloads, exact RAW-file section stream parsing, and LZMA ratio budget over complete compressed input. Added AMD ZLIB GUID-defined section decoding (strict 256-byte compressed-size header + bounded zlib), GuidDatabase entry and synthetic regression tests.
- 303/317 parse: 8 FVs; 809/812 files; 2,688/2,698 sections; 53 decoded streams each; 0 warnings/unsupported; 40.8/41.2 MB decompressed. UEFITool NE A78 exact parity for volumes/files/sections/GUID multiset/section types; LIEF 1.0.0 cross-check parsed 393 dumped PE files; executable discovery cap raised to 1024 (599/602 validated). Structural comparison 798 files: 14 added, 11 removed, 1,152 content-changed, 1 metadata change, 1,178 entries; deterministic local JSON/HTML reports. Raw ACPI scanner found 0 tables because vendor tables are nested in decompressed/vendor payloads (documented boundary).

### AI evidence workspace
- Evidence objects carry `evidence_type` and `confidence`; bundles track previews/types/confidences; prompts require Confirmed facts / Tool interpretations / Hypotheses separation. Added `module` scope and `module:`/Ghidra function/string/signature evidence navigation; evidence-link tooltips show type/confidence/preview.
- Deterministic evidence budgeting now trims trailing content to fit exact JSON budget. Live Ollama `gemma3:4b` basic + typed semantic acceptance passed (10 tests; semantic 120 tokens/~1.67 s, valid citation, hostile override ignored, labeled facts/interpretations). llama.cpp remains mock-only.

### Large-file memory and benchmarks
- Added `ByteSource::releaseRange` and `FileByteSource::madvise(MADV_DONTNEED)` page eviction with 64 KiB fault-around guard band; parser releases processed file ranges; hash/search/raw-resync/structural hashing release consumed pages. Added stage peak metrics and cold-cache workload option (`FS_WORKLOAD_DROP_CACHE=1`, `run_workloads.py --cold`).
- Warm 32/64/128/256/512 MiB workloads: peak RSS **31.3/31.3/31.4/31.6/31.5 MiB** (from 92.9/156.5/284.4/540.3/1,052.4 MiB); structural 470/894/1,704/3,365/6,627 ms; FDs 5→5; DB growth 225,280 B. Cold ext4 32/128/512 MiB peak RSS 31.3/31.2/31.4 MiB with disk-cold parse/search/raw latency.

### Project workflows schema v4
- Transactional v1/v2/v3→v4 migration adds artifact version history (auto-recorded on image add), bounded analysis cache (get/put/remove/stats/prune limits), comparison history (auto-recorded from GUI compares), and reusable JSON profiles. Added consistent `VACUUM INTO` backup, validated new-path restore with cleanup, GUI backup/restore/prune actions, manifest v2 export/import preserving profiles/versions/comparisons while excluding bytes/cache/AI history (v1 import compatible).

### Verification/docs
- Version 0.3.0; Debug/Release CTest 61/61 (real Ghidra skipped; separately 96 assertions); GUI 11; AI live 10; ASan/UBSan 59/59; local TSan 58/58 excluding `integration:tst_ai`; libFuzzer 75,950 runs/21 s with 11 seeds no findings; clang-format 79 files clean; reproducible hashes `firmwareScope 51bf36a0...8ab2`, `firmware_workload 377d940b...7983`. Docs/README/checkpoint/testing/performance/formats/Ghidra/AI/limitations/roadmap/architecture/building/security/third-party/AppStream default updated.
- Known unverified: real `llama-server`, Ghidra 10.4/11.x real compile, interactive GUI/physical desktop, vendor capsule signature authenticity, nested vendor ACPI parsing, new Romanian translations, license/AppStream publication.

## [0.2.0] — 2026-12-18

### Ghidra integration and portable setup
- App-data/env/common Ghidra discovery with explicit-directory no-fallback; validated Ghidra 10.4+ minimum and release-dependent Java requirements (10.x Java 17+, 11.x Java 21+) with clear compatibility errors.
- Isolated project listing and safe removal; artifact hash + Ghidra version + analysis parameters/timeout/script hash cache with atomic metadata/export validation, cache hits, parameter bypass and tamper rejection.
- Explicit address mapping status (`mapped`/`unmapped`/`ambiguous`/`virtual-tail`) including overlapping-section ambiguity detection; searchable function/symbol explorers, symbol details, Ghidra function/symbol hex navigation and executable tree navigation.
- Optional user-approved portable Ghidra installer helper (official HTTPS host + SHA-256, explicit download approval, safe traversal/symlink-rejecting extraction, no sudo/overwrite) with offline self-tests. Real Ghidra remains unverified because none is installed.

### Advanced structure explorer
- Bounded `StructureScanner`: Intel flash descriptor/FLREG regions with bounds/clamping/unsupported states; validated Intel microcode (version/alignment/size/checksum, corrupt-candidate reporting, 64 MiB/256-entry cap); conservative `$PSP`/`$PS2` AMD directory recognition with raw-entry observation/probable confidence; chunked pointer-based scan.
- Evidence-based module roles (PEI/DXE/SMM/MM/combined) derived only from FFS file types, exposed in tree/CLI/inspector; CLI `inspect` outputs structures/module roles.

### Knowledge/evidence system
- SQLite schema v3 migration: indexed `knowledge` entities with unique `(image_sha,kind,stable_key)`, bounded JSON/search-text storage, transactional batch upsert, literal-escaped unified paginated search, kind counts, analysis history and image-scoped clear; no binary payload storage.
- Bounded knowledge builder for artifacts, volumes/capsules/modules/sections, strings, architectures, findings and Ghidra functions/symbols/xrefs with stable navigation targets; automatic incremental indexing after project-linked load/add/strings/Ghidra updates.
- New Knowledge Explorer page with query/kind filters, paging, counts, empty/error states and navigation to tree nodes, findings, hex offsets, executable records and imported Ghidra functions/symbols.

### Local AI assistant
- Deterministic bounded pre-generation evidence retrieval (`Retrieval.cpp`) over prepared candidate sections with stable ranking/tie-breaks, omitted/truncated tracking and hostile-text safety.
- Structured `locator`/`address`/`artifact_sha256` evidence fields, split finding evidence sections, scope aliases (`module`/`metadata`/`diff`/`function`/`decompiler`/`security`) and comparison evidence summaries.
- Expanded hostile/loopback/settings/context-budget tests; optional live semantic acceptance test against local Ollama `gemma3:4b` passed with valid citation and hostile-instruction resistance. `llama-server` remains mock-only.

### Advanced comparison
- `compareRevisions` with exact unique string-set deltas (bounded samples), structural category/executable/relocation/padding/compression counts and optional Ghidra function comparison; methodology v3.
- Deterministic JSON `firmwarescope.comparison-report.v2` and self-contained HTML exports including evidence summary, string samples, function confidence/details and limitations; evidence summary and side-by-side structural hex excerpts in Compare workspace.
- Independent synthetic revision tests and identity/symmetry/accounting property tests; no semantic equivalence from hashes alone.

### Performance/scalability
- Removed full-image QByteArray copies from hashing, skipped unnecessary whole-FV/duplicate-free section pre-hashing, chunked structure scanning. Final 32/64/128/256/512 MiB workloads: peak RSS 92.9/156.5/284.4/540.3/1,052.4 MiB (128 MiB baseline 408.1→284.4 MiB, −30.3%); heaptrack 8.03 MiB peak heap at 32 MiB; FDs 5→5; DB growth 172,032 B with schema v3.

### UI, localization, robustness, distribution
- Persisted/bounded resizable sidebar/inspector/dock, keyboard shortcuts, Explorer tree context menu, Knowledge workspace, symbol explorer filters/navigation, removed hardcoded UI version; QML warning gate and 1.5× scale pass.
- Localization catalog expanded to 1,632/1,632 finished Romanian messages (machine-assisted, placeholders/newlines validated).
- Fixed Catch2 worker-thread test race found by TSan; Ghidra lifecycle test passes local GCC 15 TSan and is included locally, while CI GCC 13 libtsan hits an unsupported fork/exec runtime CHECK in QProcess so CI TSan excludes it (documented); `tst_ai` QtNetwork/GLib framework TSan reports investigated/documented. Added property/random hostile-input, source immutability, concurrency/cancellation, no-export process, AI hostile, schema migration/rollback and layout/Ghidra mock GUI tests.
- Fuzzing expanded to 11 seeds with structure scan (86,003 runs/21 s no findings); clang-format 18 clean for 78 files; reproducible Release hashes verified.
- Added `firmwareScope doctor [--json]`, relocatable install CTest, optional license-gated AppStream generator/tests, CPack `0.2.0` archive + verified SHA-256, offline portable-Ghidra installer tests, and updated all docs/packaging guides.

### Not verified / blockers
- Real Ghidra execution/script compilation/API compatibility (not installed; no download without explicit approval).
- Real ASUS ROG Strix G16 G614FM 303/317 firmware validation (no supplied images).
- Real llama.cpp server (not installed); live Ollama verified.
- Project/metadata license selection, AppStream publication, signing/redistribution.
- Physical desktop/screen-reader testing and TSan `tst_ai` framework reports.

## [0.1.0] — 2026-12-17

### Foundation and core engine
- C++23/CMake/Ninja project scaffold, binary `ByteSource` layer (read-only mmap, vector, checked slice), checked arithmetic/endian readers, GUID mixed-endian handling, SHA-256/SHA-1/MD5, evidence-based format detection.
- Defensive UEFI FV/FFS/section parser with block maps, checksums, extended/large headers, nested sections, bounded depth/node/decompression limits, derived-stream provenance, FMP/generic capsule headers and free-space handling.
- liblzma GUID-defined LZMA decoding with output/ratio/global/memory limits and cancellation; unsupported standard/Tiano/unknown processing kept explicit.
- DXE/MM dependency-expression parser and static GUID graph; PEI grammar declared unsupported.

### Analysis and workspaces
- Native Qt Quick/QML application shell, 15 workspaces (Overview, Firmware Explorer, Hex Viewer, Binary Compare, Executables, Disassembly, ACPI Explorer, Dependency Graph, Entropy, Strings, Security Review, Reports, Ghidra, Assistant, Settings), tabbed images, inspector, jobs/messages/findings dock, dark/light/system themes.
- Lazy flat-visible firmware tree with search/type/problem/bookmark filters, bounded expand, parent navigation, bookmarks, project notes.
- Virtualized native-painted hex viewer with configurable rows/grouping, mouse/keyboard selection, highlights, search hits, data inspector, copy actions.
- Raw comparison with bounded rolling-hash resynchronization; structural UEFI comparison with duplicate GUID pairing, section refinement, moves and JSON/CSV/HTML export.
- Static PE32/PE32+/TE/ELF inspection; Capstone x86-16/32/64, ARM, Thumb, AArch64 bounded linear disassembly; hex jump from instructions.
- ACPI recognition/checksums and FADT/MADT/MCFG/SRAT/SLIT/HPET/DMAR summaries.
- Entropy chart, ASCII/UTF-8/UTF-16LE/BE strings, signature scan, byte statistics/duplicate blocks.
- Evidence-based security review with severity/confidence/spec references and explicit limitations.

### Persistence, extraction and reports
- SQLite project store with v1→v2 migration, SHA-256 image references, missing/modified verification, verified relinking, bookmarks, notes, user GUID labels, saved searches, export history, opt-in AI history, manifest export/import with rollback/bounds/no-overwrite.
- Safe extraction (sanitize names, reject traversal/symlink destination, exclusive temp + `linkat` no-clobber, cancellation cleanup).
- JSON/CSV/HTML/TXT/PDF reports with escaping, formula protection, provenance, limitations and atomic no-overwrite publication (`--force` opt-in in CLI).
- Headless CLI with `inspect/hash/strings/entropy/validate/compare/report`, stable JSON schemas, documented exit codes and no GUI initialization.

### Optional integrations
- Optional Ghidra adapter: discovery, Java/headless validation, isolated app-owned projects, packaged trusted export script, timeout/cancel process management, structured JSON import, address/file-offset mapping, function views and analysis comparison; verified with mock headless lifecycle only.
- Local AI assistant: loopback-only Ollama/llama.cpp clients, redirect refusal/proxy disable, streaming/non-streaming, model listing, bounded JSON evidence bundles with prompt-injection containment, `[ev:id]` citation validation/navigation, opt-in project persistence; verified with mock servers and one live local Ollama (`gemma3:4b`) request.

### Quality
- Catch2 30 tests / 2,024 assertions; Qt Test GUI 10 passed; Qt Test AI/network 8 passed + optional live test; CTest 32/32 Debug and Release; ASan/UBSan headless 31/31 passed.
- English/Romanian translation catalog (163 translated high-value messages) with dynamic QML reload.
- GitHub Actions CI (hygiene, debug + CLI smoke, release, sanitizers, bounded Clang libFuzzer smoke), CMake presets, synthetic fixtures, fuzz harness, documentation set.
- Performance measurements recorded for 16/64/256 MiB synthetic firmware; string-memory defaults reduced after measurement.
- GitHub Actions CI run 50144295884 succeeded across hygiene, Qt 6.4.2 debug build/tests/CLI smoke, release build/tests, ASan/UBSan tests and bounded Clang libFuzzer smoke.

## [0.1.0] — engineering follow-up 2026-12-18

### Verified follow-up milestones
- Ghidra adapter hardening: explicit installation-directory validation, missing/non-executable launcher tests, export SHA-256 provenance/mismatch rejection, generator validation, sections/entry-point/program metadata import with file-offset mapping, bounded timeout termination and pre-cancel no-project checks. Real Ghidra remains unavailable/unverified.
- Bounded UEFI standard (version 1) and Tiano (version 2) decoding adapted from EDK2 BaseUefiDecompressLib (BSD-2-Clause-Patent, `third_party/edk2/`), with checked Huffman tables/traversal, input/output/ratio/time limits, cancellation, known-answer vectors, malformed/trailing tests and fuzz-harness coverage.
- Static executable analysis enrichment: parseStatus (`unrecognized`/`malformed`/`unsupported`/`valid`), PE linker/COFF/DLL characteristics/alignments/checksum status/import hints/export forwarders/relocation type histograms, ELF OS ABI/flags/program segments/relocation sections. Pinned LIEF 0.16.4 candidate evaluated (absent locally) and documented in `docs/executable-analysis.md`.
- Semantic comparison: duplicate FV content-first pairing, recursive nested/decoded section matching, padding-only/compression-only/relocation-metadata classifications with flags/stable keys, deterministic JSON/CSV/HTML exports (no wall-clock timestamp) and tree/hex evidence navigation.
- Local AI: editable request timeout (1,000–600,000 ms) in Settings/controller, artifact SHA-256 context metadata, stronger EN/RO grounding/uncertainty prompts, model-list HTTP/redirect/JSON error states and preserved partial streamed text on cancellation; mock suite plus live Ollama `gemma3:4b` request passed.
- UX/localization: complete Romanian catalog (1,471 messages, 0 unfinished; placeholder/newline CTest check), tree auto-scroll and keyboard navigation, accessible button roles/tab focus/Enter/Space, transient-parent dialog helpers, high-DPI pass-through rounding and 1024×680 minimum, manifest export history, job percent/error colors; offscreen GUI pass at 1.0 and 1.5 scale.
- Reliability: repeatable `firmware_workload` + `run_workloads.py` harness for 32/64/128 MiB workloads (parse/search/raw/structural/RSS/FD/SQLite growth), 32 MiB GUI responsiveness test, malformed-project and interrupted-write/cancellation tests, ASan/UBSan 35/35, TSan 33/33 subset, 60,124-run local fuzz smoke with 9-seed corpus generator, clang-format 18 enforcement, reproducible Release binaries.
- Linux distribution metadata: desktop entry, original SVG icon, CPack TGZ archive + SHA-256 checksum, install rules/docs/EDK2 notice, dependency/optional-tool/manual-acceptance guide in `packaging/linux/`. No publication, signing, license decision or AppStream metadata.
- CI expanded with clang-format, workloads, reproducible build comparison, TSan and corpus fuzz steps.
- GitHub Actions run 50303461592 succeeded on all six jobs for code commit b092a7d.

### Not implemented / not verified
- Real Ghidra execution and script compilation against Ghidra APIs (Ghidra not installed locally).
- Real llama.cpp server (mock only); real Ollama verified with bounded live request.
- LZMA-F86 decoding; AML decoding; signature verification; LIEF integration; real vendor firmware validation (no ASUS 303/317 images supplied).
- Windows/macOS ports, project license selection, AppStream metadata, signing/publication.
