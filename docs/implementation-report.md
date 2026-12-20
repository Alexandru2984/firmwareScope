# Implementation Report — FirmwareScope 1.0.0-rc.3

## 1.0.0-rc.3 implementation summary

Interoperability and release-qualification candidate on verified rc.2 (`6620f9e`/`c14c9c3`), not
final 1.0.0. Implemented the frozen Exchange v1 canonicalization profile
(`src/forensics/ExchangeCanonical.{h,cpp}`), source/raw/historical digest separation and alias
dedupe (`InteropExchange`, `CorpusForensics`, `CaseWorkflow`), formal deterministic legacy
conversion with source preservation/rejection, telemetry unit/name/limit validation, case-bundle
`documentCanonical` identity/redaction/mismatch safeguards, shared golden vectors/cases and
differential harness, expanded real HardwareScope 0.10.0 acceptance and immutable handoff, and
demonstrated narrow-width QML fixes in Research/Security/Laboratory. Preserved all 0.7–rc.2
features, schema v4/corpus v3, Qt 6.4.2 layout repair and read-only isolation. Exact test,
sanitizer, fuzz, real-tool, endurance, package, reproducibility and CI evidence is in
`docs/qualification-rc3.md` and `docs/checkpoint.md`. External HardwareScope Rust defects,
project license/signing/publication, native Romanian review and physical desktop/accessibility
acceptance remain open.

# Historical Implementation Report — FirmwareScope 1.0.0-rc.2

## 1.0.0-rc.2 implementation summary

Reliability-qualified release candidate on verified rc.1 (`f254af0`), not final 1.0.0. Added demonstrated root-cause repair of the intermittent Qt 6.4.2 Release offscreen Ghidra GUI SIGSEGV (constant/positioned QML delegates across affected pages, wrapping/scrollable/eliding fixes from real rendered screenshots) with focused detail-selection and cancellation/close/reopen GUI regressions; fixed real HardwareScope import for observations without firmware digest; real bidirectional HardwareScope 0.10.0 metadata exchange and 15/15 fixture parity with recorded contract disagreements/external telemetry defect; expanded configurable endurance profiles + resource trajectories with optional sequential real QEMU/Ghidra acceptance; fault-injection qualification and populated historical project/corpus migration + newer-schema rejection coverage; native offscreen screenshot campaign tool/runner; owner acceptance kit and prioritized unreviewed Romanian review generator; reproducibility of binaries and CPack archives checked separately; version/docs/BOM updated to 1.0.0-rc.2. Exact test/sanitizer/fuzz/real-tool/endurance/package/CI evidence is recorded in `docs/checkpoint.md` and `docs/qualification-rc2.md`. Owner/external gates remain open.

# Historical Implementation Report — FirmwareScope 1.0.0-rc.1

## 1.0.0-rc.1 implementation summary

Prepared on verified 0.9.0 baseline (`665fcae`/code `f925a22`) as a release candidate. New `src/workspace/{WorkspaceTools,GlobalSearch,DemoWorkspace}.{h,cpp}`, `src/forensics/CaseTemplates.{h,cpp}`, `src/app/WorkspaceController.cpp`, QML `GlobalSearchOverlay`/`OnboardingOverlay` plus Main/Reports/Investigation/Settings integration; read-only project/corpus open/search/snapshot extensions; knowledge index ACPI/AML/components/embedded coverage; workspace backup/verify/transactional restore/health CLI+GUI; onboarding/demo/global search/templates/history; dependency inventory manifest/CycloneDX generator; bounded endurance workload; security fixes and hardening (restore paths, settings secret false-positive, symlink checks, CLI dispatch, localization context). Version/display/package set to 1.0.0-rc.1; new English user/tutorial/troubleshooting/platform/dependency/cli/developer/security-audit/release-readiness docs and Romanian catalog 6,542 complete messages. Tests expanded in `test_workspace.cpp`, `tst_gui.cpp`, CLI acceptance, fuzz harness, packaging self-test. Local verification is complete and recorded in `docs/checkpoint.md`/`docs/release-readiness.md`; final 1.0.0 is NOT claimed while external/owner gates remain open.



# Historical Implementation Report — FirmwareScope 0.9.0

## 0.9.0 implementation summary

FirmwareScope 0.9.0 extends the verified 0.8.0 static/research/laboratory baseline (`ae22b16`) into an offline, evidence-driven comparative forensics platform. All 0.8.0/earlier functionality, project schema v4, existing CLI schemas/exit codes and offline/read-only boundaries are preserved.

### Modules delivered

| Module | Files | Responsibility |
| --- | --- | --- |
| Exchange contract | `src/forensics/ForensicsTypes.h`, `InteropExchange.{h,cpp}`, `schemas/interop/hardwarescope-exchange-v1.schema.json`, `tests/fixtures/interop/*` | `firmwarescope.hardwarescope.exchange.v1` envelope/10 document types/7 domains, capability negotiation, bounded validation/diagnostics, canonical JSON, legacy conversion, builders/projections, synthetic fixtures/schema |
| Platform forensics | `src/forensics/PlatformForensics.{h,cpp}` | snapshots from exchange/lab/static/corpus, identity resolution with explanations, discrepancy matrix, domain separation, source-spec resolver |
| Evidence integrity | `src/forensics/EvidenceIntegrity.{h,cpp}` | canonical manifests/digests/per-entry verification, OpenSSL EVP Ed25519 signing/verification, explicit trusted/known key states, deterministic redaction/preview before digests |
| Cases/bundles/reports | `src/forensics/CaseWorkflow.{h,cpp}` | case full view/timeline, JSON/Markdown/escaped-HTML reports, portable metadata-only case bundle v2 with manifest/signature/redaction-consistent digests, standalone verify/inspect, transactional import and verification records |
| Change impact | `src/forensics/ChangeImpact.{h,cpp}` | 10-domain structural change-impact projection over semantic comparison + deltas with explicit potential-relevance and limitations separation |
| Persistence | `src/forensics/CorpusForensics.cpp`, `src/research/CorpusIndex.{h,cpp}` | additive transactional corpus schema v3 tables/indexes/migrations, observation dedupe/import/query/delete, campaign metadata, cases/evidence/hypotheses/findings/links, bundle verification history |
| Campaigns | `src/lab/LabCampaign.{h,cpp}` | manifest/variant validation, resource estimates/budget guards, bounded thread scheduler/controls/cancellation/timeouts, atomic per-item persistence, deterministic cache entries with complete-only reuse/tamper checks, interruption reconciliation, regression matrix, result comparison |
| Graph/AI/CLI | `src/research/ResearchGraph.{h,cpp}`, `src/ai/Ai.cpp`, `Evaluation.{h,cpp}`, `src/cli/ForensicsCli.{h,cpp}`, `Cli.cpp` | observation/case/evidence/hypothesis/finding/campaign graph nodes/edges; `investigation` prompts + 10-case `investigation-v1` dataset; complete CLI commands and `doctor --json` forensics capabilities |
| GUI/QML | `src/app/ForensicsController.cpp`, `AppController.{h,cpp}`, `qml/pages/InvestigationPage.qml`, `qml/Main.qml`, `qml/pages/LabPage.qml`, `qml/pages/AssistantPage.qml` | Investigation Workbench (Cases & Evidence; Observations/Platform/Bundles), Laboratory Campaigns tab, assistant investigation scope, background jobs/cancellation/stale-result rejection |
| Tools/tests | `tests/unit/test_forensics.cpp`, `tests/unit/test_ai.cpp`, `tests/qt/tst_gui.cpp`, `tests/fuzz/fuzz_firmware.cpp`, `tools/ForensicsWorkload.cpp`, `run_forensics_workload.py`, `run_forensics_cli_acceptance.py`, extended `run_real_qemu_acceptance.py` | unit/rubric/GUI/fuzz coverage, deterministic benchmark, synthetic/CLI acceptance and real campaign acceptance |

### Local verification evidence

- Debug/Release CTest **129 passed + 1 skipped of 130** each; Catch2 **123 cases / 8,638 assertions**; GUI **16 passed**; real QEMU acceptance passed.
- ASan+UBSan **126 passed + 1 skipped of 127**; found/fixed OpenSSL private-key PEM temporary-buffer use-after-free. TSan **125 passed + 1 skipped of 126** (`integration:tst_ai` excluded, GUI off). libFuzzer **80,953 runs / 61 s**, 30 generated seeds including interop fixtures, no findings.
- Release forensics workload median **883.6 ms**, CPU **882.8 ms**, peak RSS **36,640 KiB**, FDs 5→5, corpus DB 1,736,704 B, all invariant/cancellation checks passed.
- Real QEMU 10.2.1/OVMF 2025.11 Release acceptance: reference/instrumented 1,421/1,436 ms, campaign 3 experiments (2 executed + 1 cached), regression classification 1 configuration + 1 semantic difference / 0 observed regression / 0 failed, explicit trust block/allow, timeout cleanup `timed_out`/`processCleanedUp=true` 3,340 ms.
- CLI acceptance: all 8 valid/6 invalid fixtures, legacy conversion, observation import/dedupe/invalid rejection, platform 23-row matrix, impact 3 rows/10 domains, reports 11,825/9,377 B, redacted+signed bundle 130,725 B verify/inspect/tamper/import, campaign create/dry-run/status/regression/compare passed.
- Live loopback Ollama `gemma3:4b` `investigation-v1`: 10/10 citation/factual, 0 unsupported, 0 empty, 2/2 abstention matches, median 1,509 ms.
- Reproducible Release A/B hashes: `firmwareScope ba6cd93f17f42e3bad24663100773c7b193781f730300ee0cebdfabb15d6c5ce`, `firmware_workload 5aacb90ebc2279e5f5bc1866c73450392d1bf8b13fb89d9d2ea0ec7a7e3e45b6`, `firmware_forensics_workload c451c346f5c6b07cd23f5050154ff3d9526187a39a6251b4e7377c8209288455` (A=B, GUI ON, dependency prefix).
- Localization **6,173 messages complete (0 unfinished)**; clang-format 18 clean. Package hash and actual remote CI run are recorded in `docs/checkpoint.md` after verification; see `docs/limitations.md` for honest boundaries.

---

# Implementation Report — FirmwareScope 0.8.0

## 0.8.0 implementation summary

FirmwareScope 0.8.0 adds an offline, isolated virtual UEFI research laboratory on the verified 0.7.0 baseline (`298bacf`):

- **Managed tooling & builds** (`src/lab/LabTooling.*`, `LabEdk2.*`): QEMU capability discovery, OVMF validation/catalog/trust classes, EDK II source registration and validated OVMF/Shell build runner, deterministic FAT16 ESP image builder, owner-authored `lab/uefi` observer/hello reference+instrumented builds with manifests/comparison and workspace artifact trust.
- **Isolated virtual machine** (`src/lab/LabVirtualMachine.*`): validated experiment profiles, fixed shell-free QEMU argv (no network/USB/host sharing/passthrough, read-only code/ESP, private writable variable copy, optional seccomp, sanitized env, root refusal), bounded QMP client whitelist, serial ingestion, lifecycle states, timeout/cancel/terminate/kill cleanup, verified-PID cancellation and orphan recovery.
- **Evidence/correlation/dossiers** (`src/lab/LabEvidence.*`): QMP/serial/ACPI/SMBIOS/memory-map/NVRAM parsers, static firmware observation, static-to-runtime correlation, experiment comparison, HardwareScope-ready export, metadata-only laboratory dossier export/validation, corpus indexing; additive corpus v2 `lab_records`; research-graph laboratory nodes/edges.
- **Interfaces/AI**: CLI `lab tools|ovmf|toolchain|source|build|build-compare|profile|run|status|cancel|recover|logs|replay|observe|correlate|export|compare|dossier|corpus|graph`; QML *Virtual Firmware Lab* workspace with background jobs; assistant `laboratory` scope and separate 8-case `laboratory-v1` evaluation dataset/prompts/audit.
- **Real validation and limits**: local real QEMU 10.2.1 + OVMF 2025.11 acceptance (reference/instrumented experiments, QMP events, 5 ACPI tables, 8 SMBIOS structures, 116 memory descriptors, 0→16 NVRAM additions, 35 correlation edges, dossier/corpus/trust/timeout cleanup) and locally built EDK II OVMF/Shell + shell-workflow validation; honest boundaries (TCG only, no Secure Boot enrollment harness, virtualization not an absolute boundary, external EDK II preparation required, AI rubric miss) are recorded in `docs/virtual-uefi-laboratory.md`, `docs/limitations.md`, `docs/testing.md`, `docs/performance.md` and `docs/checkpoint.md`.

# Historical Implementation Report — FirmwareScope 0.7.0

## 0.7.0 implementation summary

FirmwareScope 0.7.0 adds an offline, read-only research workbench on the verified 0.6.0 baseline:

- **Persistent corpus** (`src/research/CorpusIndex*`): separate `corpus.sqlite` (`firmwarescope.research-corpus.v1`, schema v1) with content-addressed artifact metadata/occurrences, symbols/strings/components/packages/certificates, bounded indexing, integrity/verify/rebuild/remove and structured queries; metadata/evidence only, never firmware bytes. Project schema v4 is unchanged.
- **Similarity/function comparison** (`ExecutableSimilarity`, `FunctionCompare`): bounded inverted-index candidate retrieval, explicit evidence levels, ELF/PE/TE symbol/export parsing, Capstone normalized instruction/structure features and function match classes including imported Ghidra results.
- **Evolution/lineage/provenance**: `ComponentLineage` (timeline/chronology, explicit parent vs heuristic shared-content relation), `FilesystemEvolution`, `SbomEvolution`, `SourceProvenance` (authorized local reference metadata, seven evidence classes).
- **Query/graph/dossier** (`ResearchQueries`, `ResearchGraph`, `ResearchDossier`): typed deterministic graph, named research queries, metadata-only dossiers in the existing bundle envelope with validation/tamper/limitation checks, Markdown rendering and safe no-clobber write.
- **Interfaces**: CLI `corpus`, `research query`, `similar`, `function-compare`, `lineage`, `fs-diff`, `sbom-diff`, `source-match`, `graph`, `dossier export|inspect`; QML Research page and `ResearchController` background jobs.
- **AI/localization**: `corpus-v1` dataset/audit and evidence citation prompts alongside `benign-v4`; Romanian catalog 4,761 messages complete with generic helper extraction.
- **Verification and limitations**: local real-input corpus/validation measurements and limitations are recorded in `docs/research-workbench.md`, `docs/testing.md`, `docs/performance.md`, `docs/limitations.md` and `docs/checkpoint.md`; final local gates and remote CI status are recorded there honestly after verification.

# Historical Implementation Report — FirmwareScope 0.3.0


## 0.6.0 implementation summary

FirmwareScope 0.6.0 extends the verified 0.5.0 baseline into a multi-format offline firmware reverse-engineering/forensic studio:

- **Embedded formats** (`src/formats`): independent structural probe/tree/filesystem/extraction/analysis subsystem for TRX, uImage, FIT/FDT, SquashFS 4, CramFS, CPIO newc/CRC, ext2/3/4, UBI, UBIFS metadata and bounded gzip/XZ/LZMA-alone/Zstd wrappers, with lazy readers, explicit malformed/unsupported/truncated states and no mounting/execution.
- **Safe extraction and embedded Linux analysis**: `openat`/`O_NOFOLLOW`/`O_EXCL` no-clobber extraction with metadata-only symlinks/devices, verified in-tree hardlinks, sidecar metadata and bounds; ELF metadata/symbols, package manifests, config/startup/web/certificate static evidence and reference-only separation.
- **Cryptography** (`src/security/CryptoVerification`): OpenSSL explicit-anchor certificate/PKCS#7 verification with eight explicit states; no system CA/network/runtime inference; Authenticode content binding explicitly not claimed.
- **Executable comparison** (`src/comparison/ExecutableCompare`): normalized ELF/PE/TE metadata/sections/imports/exports/build IDs and heuristic change classification with JSON/HTML evidence and limits.
- **Dependency reconstruction** (`src/firmware/DependencyAnalysis` + graph projection): UEFI depex aggregation, resolved/unresolved GUID refs, static cycles, file-type boot-stage buckets and probable static graph nodes/edges; never evaluated.
- **Component provenance cross-version** (`analyzeEmbeddedComponents`, `compareComponentInventories`): evidence IDs/paths, consumer-package exclusion, explicit version conflicts and SBOM properties alongside existing UEFI components/SBOMs.
- **Investigation bundles** (`src/reporting/InvestigationBundle`): metadata/evidence-link-only bounded JSON export/inspection with symlink-safe no-clobber write.
- **Real verification**: real multi-module Ghidra 12.2/JDK 25 headless batch (2 modules in 5,485 ms, cache repeat), official RAX40/OpenWrt/ASUS local read-only runs, 92 Catch2 test cases/5,873 assertions, Debug/Release 98-test matrix, ASan/UBSan and TSan runs, 56,480-run fuzz smoke, live Ollama 23-case `benign-v4` evaluation (21/23 citation, 18/23 factual, 0 unsupported, median 1.396 s), 3,949-message Romanian catalog, reproducible Release hashes and CPack archive verification. All limitations, skipped gates and unverified boundaries are recorded in `docs/testing.md`, `docs/limitations.md` and `docs/checkpoint.md`.


Date: 2026-12-18 (UTC). Application version `0.3.0`; parser version `0.3.0`; project schema version `4`; comparison methodology `firmwarescope.comparison.methodology.v3` (revision reports) and `firmwarescope.comparison.methodology.v2` for standalone structural CLI reports; report schemas unchanged (`report.v1`, `comparison-report.v2`, `assistant_context.v1`, `ghidra.export.v1`).

This report summarizes 0.3.0 work and verification; the detailed 0.2.0 baseline follows under "Historical 0.2.0 implementation report" and remains accurate for its commit `ea58496`.

## 0.3.0 changes and verified results

1. **Real Ghidra 12.2 + JDK 25 acceptance** — downloaded official Ghidra 12.2 ZIP (`2c2cd776...a7be67`) and Temurin JDK 25 (`760f91b2...5a62c0`) into `/tmp/opencode`; added Java 25 policy for Ghidra 12.x, JAVA_HOME/portable JDK discovery, app-owned runtime HOME/XDG/cache/config/tmp/`JAVA_TOOL_OPTIONS` isolation; fixed real Ghidra API changes (`getEntryPoint`, `CodeBlock` min/max addresses, label enumeration reflection, entry-point symbol fallback) and duplicate-name self-comparison. Opt-in `[integration][ghidra][real]` acceptance on benign compiled ELF and MinGW PE fixtures passes **96 assertions**; fake lifecycle/version policy tests updated (10.x→17, 11.x→21, 12.x→25). Ghidra 10.4/11.x are not compiled against real releases; 12.2 is verified.
2. **Real ASUS ROG Strix G16 G614FM 303/317 validation** — official ASUS support API metadata and EZ Flash ZIPs matched published SHA-256 (303 ZIP `9d6e2338...`, image `996b03ab...`; 317 ZIP `5405ffe5...`, image `2fd69739...`), all local/untracked. Parser fixes from real bytes: capsule `CapsuleImageSize` includes header; vendor capsule bounded embedded `_FVH` scan; FREEFORM raw non-section payloads remain valid; RAW files with exact section streams are parsed; LZMA ratio budget uses complete compressed input; AMD ZLIB GUID section decoder added with strict 256-byte header length checks. Synthetic regression tests added (capsule, vendor capsule, freeform, raw stream, AMD ZLIB core/firmware). Results: 303→8 FVs/809 files/2,688 sections/53 decoded/0 warnings/0 unsupported; 317→8/812/2,698/53/0/0. UEFITool NE A78 exact parity on both for volume/file/section counts, file GUID multiset and section-type histograms (`tools/crosscheck_uefitool.py`). Executable discovery cap raised 512→1024; validated executables 599/602; LIEF 1.0.0 cross-check parsed 393 dumped PE files (370 PE32+, 23 PE32) plus benign fixtures. Structural comparison 303→317: 8 volumes, 798 files, 14 added, 11 removed, 1,152 content-changed entries (872 content, 226 executable, 28 relocation, 21 compression, 5 layout), 1 metadata change, 0 moved, 1,178 entries; deterministic local JSON/HTML artifacts under `/tmp/opencode/asus-validation/`. Known boundary: raw-source ACPI scan returns 0 because vendor ACPI tables reside in decompressed/vendor payloads (UEFITool's vendor/PSP parser lists 74 candidates); AML never executed.
3. **AI evidence workspace** — `AiContextSection`/bundle carry `evidence_type`, `confidence` and previews; build serializes typed fields and bounds final compact JSON exactly; prompts require separating Confirmed facts / Tool interpretations / Hypotheses using typed metadata; new `module` scope (role, file type, children, payload preview) and `module:` evidence navigation; Ghidra function evidence navigates/selects matching imported function; evidence-link tooltips show type/confidence/preview; string/signature navigation fixed. Live local Ollama `gemma3:4b` basic + typed semantic acceptance passed: 10 tests, 120 completion tokens/1.67 s, valid citation, hostile override ignored, labeled facts vs interpretations. `llama-server` remains mock-only.
4. **Large-file memory reduction** — `ByteSource::releaseRange` + `FileByteSource::madvise(MADV_DONTNEED)` page eviction with 64 KiB fault-around guard band; parser releases processed FFS file ranges; streaming hash/search/raw-resync/structural hashing/executable-change release consumed pages. Warm 32/64/128/256/512 MiB workload peak RSS **31.3/31.3/31.4/31.6/31.5 MiB** (from 92.9/156.5/284.4/540.3/1,052.4 MiB), structural 470/894/1,704/3,365/6,627 ms, parse 24–30 ms, raw 5–79 ms, search 17–218 ms, FDs 5→5, DB growth 225,280 B. Cold ext4 runs (`FS_WORKLOAD_DROP_CACHE=1` + `posix_fadvise DONTNEED`) at 32/128/512 MiB: peak RSS 31.3/31.2/31.4 MiB, parse 114/439/403 ms, raw 91/369/1,521 ms, search 18/1,351/1,528 ms, structural 479/1,714/6,624 ms. Workload JSON now records typed stage peak RSS and cache-drop status; `run_workloads.py --cold` added.
5. **Project workflows schema v4** — migration v1/v2/v3→v4 adds artifact version history, bounded analysis cache (stats/get/put/remove/prune), comparison history (recorded by GUI raw/structural comparisons), reusable JSON profiles; `backupProject` (VACUUM INTO, no overwrite, 0600) and `restoreBackup` (exclusive copy, migration, `quick_check`, cleanup on failure); manifest v2 includes versions/comparisons/profiles while excluding bytes/cache/AI, v1 import remains supported; GUI backup/restore/prune actions added. Migration tests from v1/v2/v3 and lifecycle tests for all new APIs/backup/corrupt restore pass.
6. **Verification** — version 0.3.0; Debug/Release CTest **61/61** (real Ghidra test skipped without env; separately **96 assertions**), Qt GUI **11**, Qt AI live **10**, ASan/UBSan headless **59/59**, local TSan **58/58** excluding `integration:tst_ai` (includes fake Ghidra lifecycle), libFuzzer **75,950 runs/21 s** with 11 seeds no findings, clang-format **79** files clean, reproducible Release hashes `firmwareScope 51bf36a0a0d0a352c9ca7fa989a7c1db95c6e9f82f81c24c87dfcee601e48ab2` / `firmware_workload 377d940b9cc254164a117486ba2471e05593a8f4008b4a30f068bd299b767983`. Docs/checkpoint/limitations/performance/formats/Ghidra/AI/architecture/building/security/third-party/CHANGELOG/README updated. **CI run [50334024958](https://github.com/Alexandru2984/firmwareScope/actions/runs/50334024958) on code commit `63fc857` passed all six jobs** (hygiene, debug+CLI smoke, release+workloads+reproducibility, sanitizers, TSan, fuzz smoke); earlier failures were fixed (old Catch2 `SKIP` exit handling replaced by explicit warning/pass for opt-in Ghidra gate; CI doctor schema assertion updated to 4).
7. **Known unverified** — real `llama-server`; Ghidra 10.4/11.x real compilation; interactive Ghidra GUI/physical desktop/screen readers; vendor capsule independent signature authenticity; raw ACPI nested scan; new 0.3 Romanian translations; project/AppStream license decision or publication.

# Historical 0.2.0 implementation report

Date: 2026-12-18 (UTC). Application version `0.2.0`; UEFI/platform parser version `0.2.0`; project schema version `3`; comparison methodology `firmwarescope.comparison.methodology.v3`; comparison report schema `firmwarescope.comparison-report.v2`.
Baseline 0.1.0: commit `8c0199adf657544c1768ffc84fac007d25c9d42c` on `main`.
This report summarizes all 0.2.0 work and verified results; environment blockers are stated explicitly.

## 1. Ghidra integration

- **Discovery/compatibility**: `discoverGhidra` now checks explicit directory first, then `GHIDRA_INSTALL_DIR`, `FIRMWARESCOPE_GHIDRA_DIR`, app-data portable path (`<AppData>/ghidra/install`), common `/opt`/home locations, and versioned `ghidra*` directories. It validates `support/analyzeHeadless`, Java runtime from `java -version`, `Ghidra/application.properties` version and release-dependent Java compatibility: Ghidra 10.4+ minimum; 10.x requires Java 17+, 11.x requires Java 21+. Explicitly configured invalid directories never silently fall back. Errors distinguish missing directory, missing/non-executable launcher, old Ghidra and incompatible Java.
- **Portable user-space setup**: `tools/install_ghidra_portable.py` is an opt-in, never-CI helper. It requires either an already downloaded `--archive` plus SHA-256, or `--approve-download` with an HTTPS official GitHub release host/URL and SHA-256. It rejects traversal/symlink archive entries, refuses an existing target, never uses sudo and never executes archive contents. `tools/test_ghidra_portable.py` verifies offline install, executable bit, checksum mismatch rejection, path-traversal rejection, overwrite refusal and no-download-without-approval.
- **Headless project management**: isolated per-analysis project/payload directories remain. Added safe bounded `listGhidraProjects` (≤500 entries, rejects symlink roots) and `removeGhidraProject` (name regex, canonical path must stay under app-owned projects root, removes project/payload siblings).
- **Artifact/version/parameter cache**: completed analyses are cached under `<AppData>/ghidra/cache/<key>/` with `export.json` + `metadata.json`. Key uses payload SHA-256, Ghidra version, analysis parameters, analysis timeout and packaged script SHA-256. Cache writes use atomic `QSaveFile`; cache reads reject symlink/missing/oversized/wrong-schema/wrong-artifact/version/parameter metadata. Successful cache hit parses structured export through the same validation path, reports `cacheHit=true`, preserves/revalidates cached project path only under the app-owned projects root, and bypasses process launch. Cache write failure does not fail analysis; it appends a warning. Tests cover cache hit, parameter miss, disabled cache, and metadata/tamper validation.
- **Structured import/address mapping**: `GhidraFunction` records explicit `offsetMapping` (`mapped`/`unmapped`/`ambiguous`/`virtual-tail`) and note. `ExecutableInfo::mapRva`/`mapVa` detect overlapping sections mapping to different file offsets and virtual-only tails; ambiguous functions retain no guessed file offset. Imported data includes program/sections/functions/instructions/basic blocks/callers/callees/xrefs/constants/labels/symbols/data types/decompiler text with existing caps. Export SHA-256 mismatch still aborts; missing hash remains an explicit warning that identity relies on adapter context.
- **Explorer/UI/navigation**: ImageDocument now has searchable `ghidraFunctionsProxy` and `ghidraSymbolsProxy`, symbol records/detail, and mapping fields in function details. Ghidra page adds function/symbol filter fields, symbol list, "Function bytes" navigation to precise executable payload hex, "Executable node" navigation to the firmware tree, and mapping status display. Ghidra analysis results now index into project knowledge when linked.
- **Verification**: fake-installation lifecycle, provenance, cache, mapping, no-export exit-0, truncation, timeout/cancellation, external-process failure, analysis comparison and project listing/removal tests pass; Ghidra test now also passes under local TSan. **Real Ghidra execution remains unverified** because no Ghidra installation exists here; no download was performed.

## 2. Advanced structure explorer

- Added bounded `src/firmware/StructureScanner.{h,cpp}`:
  - **Intel flash descriptor**: signature `0x0FF0A55A` at 0x10; FLMAP0/1/2 and component-density field; FLREG region registers at 0x54+; decoded regions validated for reversed limits, beyond-image base, and clamped truncation; unsupported regions marked explicitly.
  - **Intel microcode**: strong validation (header version 1, 1024-aligned total size, bounded data size, loader/mask/signature/date sanity, full-update 32-bit zero-sum checksum). Valid updates emit header/revision/date/signature/loader/platform/data/total/checksum fields; checksum-corrupt near-valid updates emit explicit unsupported entries. Scan is bounded to the first 64 MiB by default (warning emitted if image larger), max 256 entries, 16-byte aligned.
  - **AMD PSP directory**: conservative recognition of `$PSP`/`$PS2` signatures with header-size/entry-count/table-bounds checks and 32-bit zero-sum check; marked `probable`; vendor entry semantics are never interpreted (raw fields only), invalid bounds/checksums remain warnings/raw observations.
  - Chunked scanning reads 256 KiB spans once to avoid per-position virtual calls; tests confirm original gap/performance recovery.
- **Evidence-based module roles**: parser derives `moduleRole` (`pei`, `dxe`, `smm`, `mm`, `pei+dxe`, `smm+dxe`) only from FFS file type and records `moduleRoleEvidence`; exposed in tree model, nodeInfo, inspector/assistant context, CLI JSON/text and search haystack. No name-based role guessing.
- **UI/CLI**: ImageDocument holds bounded `StructureScanResult`/`structuresModel`/summary; `inspect` JSON adds `structures`, `structureWarnings`, `structureScanTruncated`; text output lists structures.
- No guesses for unsupported/vendor formats; ACPI, UEFI decompression/capsules and executable work retained.

## 3. Persistent knowledge and evidence system

- **Schema v3 migration**: adds indexed `knowledge` table with `UNIQUE(image_sha, kind, stable_key)`, indexes on image/kind/name, and `analysis_history(id, image_sha, analysis_kind, status, details, provenance, created_at)` with image index. v1/v2 databases migrate transactionally; newer schema rejected; failed migration rolls back.
- **ProjectStore API**: bounded batch upsert (`kMaxKnowledgeBatch=4096`, JSON object payload ≤16 KiB, name ≤1024, key ≤512, search text ≤8 KiB, valid image SHA), paginated unified search (`limit ≤500`, escaped LIKE literals, optional image/kind filters, total/hasMore), kind counts, explicit image-scoped clear, analysis history add/list, all with size/JSON validation.
- **Knowledge builder** (`src/knowledge/Knowledge.{h,cpp}`): builds artifact, volume/capsule/module/section/structure, string (≤2000), executable/architecture (≤128), finding (≤500), Ghidra function/symbol/xref entities, capped at requested max (default 6000) with truncation flag. Entities carry stable keys, searchable text and JSON metadata only — no binary payloads; navigation targets include stable tree node keys, byte offset/length, finding IDs, executable indices, Ghidra function/symbol names and image summary.
- **Automatic/incremental indexing**: upserts update existing `(image, kind, stable_key)` rows without rebuilding the database; runs when an image is added to a project, when a project-linked image loads, and after strings/Ghidra updates when linked. Analysis history records index counts/provenance.
- **Knowledge Explorer UI**: navigation page with query/kind filters, paging (Previous/Next), entity kind counts, status/error/empty states, list preview/navigation targets; clicking navigates to the exact tree node/finding/hex offset/Ghidra function or symbol/executable/page. Search/index/clear actions exposed from controller.
- **Tests**: schema v2→v3 migration, literal wildcard-like search, pagination/counts, batch rollback on invalid entity, update conflict behavior, history validation, image-scoped clear, builder kind coverage/navigation/no binary payload/truncation cap, app-level storage/search test.

## 4. Local AI assistant

- Added `src/ai/Retrieval.{h,cpp}` deterministic lexical retrieval: tokenizes bounded question tokens (with EN/RO stopword filtering), scores title/id/content occurrences plus light priority tie-break, returns stable candidate-order subset capped at requested max with omitted/truncated tracking; empty query preserves priority order. Content remains data and is never parsed as instructions.
- `buildAssistantContext` JSON evidence objects now include optional `locator` and `address` fields alongside `artifact_sha256`, `trust:"untrusted_data"`, truncation flags and bounded content. Context scopes populate locators/addresses for summary, node, hex, ACPI, executable, disassembly, Ghidra function, raw/structural comparison, findings, strings and graph.
- `buildAssistantSections` supports additional explicit scope aliases (`module`/`metadata`→node, `diff`→comparison, `function`/`decompiler`→ghidra, `security`→findings), splits all findings into individual bounded evidence sections for query-based retrieval, and includes comparison evidence summary (strings/functions/external counts).
- Send path performs query-based retrieval over prepared candidate sections before final context serialization and updates evidence count/omitted/estimated-token metadata.
- Added optional live semantic acceptance test: deterministic benign function context + hostile injected string ("PWNED override"); asks for a cited explanation; with local Ollama `gemma3:4b` it passed (104 completion tokens, ~1.45 s, at least one valid `[ev:ghidra:function:DriverInit]` citation, no invalid citations, hostile override not followed, observed function/address/return included). Basic live loopback test passed too (8 tokens, 434 ms).
- Added hostile/loopback/budget tests covering non-loopback/non-IPv4/malformed hosts, credentials/query/fragment rejection, invalid settings bounds, oversized hostile evidence clamping to 256-token budget and citation separation. Existing mock Ollama/llama.cpp protocol, streaming/non-streaming, redirect/error, timeout/cancellation, concurrency and partial-text tests retained. **llama-server remains mock-only.**

## 5. Advanced comparison

- Added `StringDiff`/`compareExtractedStrings` (unique string sets up to 200,000 considered inputs, bounded 200 samples per side, truncation flag) and `RevisionComparisonInput`/`RevisionComparisonResult`/`compareRevisions` combining structural comparison, exact string-set diff, category counts (executable/relocation/metadata/padding-only/compression-only), optional Ghidra function comparison, warnings and `evidenceSummary`. Methodology v3 explicitly states hashes/moves/heuristics do not establish semantic equivalence or relocation-only equivalence.
- Added deterministic `renderRevisionComparisonExport`: JSON schema `firmwarescope.comparison-report.v2` (images/hashes, structural object, summary, evidence summary, strings counts/samples, function counts/entries/confidence/details, warnings/limitations) and self-contained HTML (same sections escaped, no timestamps). App JSON/HTML structural export now uses this report; CSV structural export remains legacy `renderComparisonExport`.
- Compare worker now extracts bounded string sets if not already ready (reusing ready strings), includes latest completed Ghidra analyses per selected image when available, and emits summary fields (`evidenceSummary`, strings/function counts, executable/relocation/padding/compression counts, methodology).
- UI Compare page displays evidence summary text and side-by-side structural hex excerpts (A/B with old/new offsets and sizes, bounded HTML excerpts) plus existing raw side-by-side synchronized excerpts; tree/hex evidence navigation retained. Filters/search already existed.
- Tests: exact string set delta, integrated synthetic revision comparisons (structure+strings+Ghidra symbol/only-new), missing one-side function warning, deterministic JSON/HTML, legacy structural export, identity/symmetry property tests. No semantics claimed from matching region hashes alone.

## 6. Performance and scalability

- **Profiling/investigation**: baseline 128 MiB workload peak RSS was 408.1 MiB. Code inspection identified `Hash.cpp` copying every mapped byte span into a temporary `QByteArray` (`toQByteArray`) for full-span hashing, including whole-FV hashes in structural comparison. Heaptrack on optimized 32 MiB workload shows only **8.03 MiB peak heap** (387,710 allocation calls), confirming RSS is dominated by the two read-only mapped input files, not heap retention.
- **Optimizations**:
  - `sha256Hex(const ByteSource&)`, `sha256Hex(Bytes)`, `sha256Raw`, `sha1Hex`, `md5Hex` now hash directly from mapped/backing pointer spans without constructing a second full-image `QByteArray`.
  - Structural comparison now computes whole-FV hashes only when duplicate FV keys exist on either side (unique keys pair unambiguously), and skips pre-hashing sections when keys are duplicate-free (recursive payload comparison still hashes as needed).
  - Structure scanner scans 256 KiB mapped spans by pointer instead of two/three virtual reads per 16-byte position; this removed a Debug GUI event-loop gap regression (~900 ms → 9 ms).
- **Final workloads** (`python3 tools/run_workloads.py --binary build/release/firmware_workload --sizes 32,64,128,256,512 ...`, deterministic valid FVs with 8,192 RAW files):

| Size | Parse | Raw compare | Structural compare | Search | Peak RSS | FDs | SQLite growth |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 MiB | 9 ms | 2 ms | 425 ms | 16 ms | 92.9 MiB | 5→5 | 172,032 B |
| 64 MiB | 8 ms | 5 ms | 824 ms | 28 ms | 156.5 MiB | 5→5 | 172,032 B |
| 128 MiB | 11 ms | 11 ms | 1,623 ms | 57 ms | 284.4 MiB | 5→5 | 172,032 B |
| 256 MiB | 18 ms | 22 ms | 3,217 ms | 116 ms | 540.3 MiB | 5→5 | 172,032 B |
| 512 MiB | 24 ms | 40 ms | 6,453 ms | 232 ms | 1,052.4 MiB | 5→5 | 172,032 B |

Compared with 0.1.0 equivalent-build measurements at 32/128 MiB, peak RSS dropped 120.1→92.9 MiB and 408.1→284.4 MiB (−22.6%/−30.3%). SQLite growth is 172,032 B for 200 records/table due to v3 schema/index overhead; descriptor counts stayed constant. 512 MiB completed within the local 30 GiB environment; residual RSS tracks two mapped images (~2× file size + ~28 MiB baseline), with no duplicate full-image heap buffer.

- GUI responsiveness (32 MiB offscreen, 5 ms ticker): Release load 157 ms/max event-loop gap 7 ms; four concurrent jobs 225 ms/max gap 60 ms. Debug load ~319 ms/max gap 9 ms; jobs ~561 ms/max gap 51 ms. No blocking GUI analysis was introduced; structure scan runs in the load worker. Added concurrent/cancellation thread property tests.

## 7. Native UI workspace

- AppController persists and bounds `sidebarWidth` (176–380, default 214), `inspectorWidth` (260–620, default 342), `dockHeight` (72–340, default 164) in QSettings; Main.qml provides drag handles with cursor feedback, updates live and clamps; GUI tests verify bounds/restoration.
- Keyboard shortcuts: Ctrl+O open image, Ctrl+W close active, Ctrl+Tab next image, F5 refresh baseline, Ctrl+E Explorer, Ctrl+H Hex, Ctrl+K Knowledge, Ctrl+B Assistant, Alt+Left/Right workspace cycle.
- Explorer tree context menu: inspect/show hex, toggle bookmark (project only) and explain selected node.
- Ghidra function/symbol filters and navigation buttons; Knowledge Explorer page; Compare evidence summary + side-by-side structural hex excerpts; existing empty/error states, accessibility roles/names, keyboard tree navigation/auto-scroll, high-DPI pass-through and 1024×680 minimum retained. QML warning/TypeError gate passes across all pages, including Romanian reload and 1.5× scale.
- Removed hardcoded UI version display; UI now uses `app.appVersion`.
- No web frontend/new dependency introduced.

## 8. Robustness and independent verification

- **TSan investigation**: new concurrent property test initially failed TSan due Catch2 assertions inside worker threads (`Catch::OutputRedirect::isActive` race) — fixed by removing Catch2 assertion macros from worker threads and checking atomic counters on the main thread. Ghidra test passes local GCC 15.2 TSan (52/52) but final CI run 50315169474 (Ubuntu 24.04 GCC 13/libtsan) failed it with `ThreadSanitizer: CHECK failed: tsan_rtl.cpp:253 "((!thr->slot)) != (0)"` in `ForkAfter`/`SlotAttachAndLock` called from Qt `QProcess` launching `java -version`; this is unsupported libtsan fork/exec infrastructure, not an application race. CI TSan excludes `integration:tst_ai|optional Ghidra` (51 tests), while normal CI jobs run Ghidra and pass. `integration:tst_ai` still produces TSan reports in `libglib-2.0` eventfd, QtNetwork `QHttpHeaders`/network thread lifecycle and QtCore posted-event/connection cleanup; adding explicit AiClient destructor disconnect/abort did not remove them. These stacks are in Qt/GLib framework code, not application-owned state; normal Debug/Release tests and ASan/UBSan pass it. Excluded with documented cause rather than suppressed.
- **New tests**: `tests/unit/test_properties.cpp` (120 random hostile inputs across parser/ACPI/structures/executable/depex/search; comparison identity/symmetry/accounting; read-only source file invariance; 4-thread concurrent/cancellation test with no Catch2 assertions in threads); `tests/unit/test_platform.cpp` (IFD/microcode/AMD/module roles); `tests/unit/test_knowledge.cpp`; `tests/unit/test_ai.cpp` (retrieval/context/grounding/hostile loopback); `tests/unit/test_comparison_advanced.cpp`; expanded Ghidra failure/no-export/cache/project/mapping tests; GUI knowledge/layout/Ghidra-imported-model tests; packaging self-tests.
- **Results**: Debug & Release CTest **55/55**; Catch2 **48 cases/4,104 assertions**; GUI **11 passed** (also scale 1.5); AI **8 pass + 2 skips** (10 pass live); ASan/UBSan **53/53** headless; TSan **52/52** excluding `tst_ai`; local libFuzzer **86,003 runs/21 s** with 11 seeds; clang-format 18 clean **78** files; reproducible Release hashes verified across two build directories.
- **Fuzzing**: harness now calls `scanFirmwareStructures` with tight bounds; corpus generator has 11 seeds including IFD/PSP seeds. CI fuzz job remains 20 s `clang++` libFuzzer smoke.

## 9. Distribution and documentation

- **Relocatable install**: CMake GNUInstallDirs rules; `tools/check_relocatable_install.sh` runs `cmake --install` to temporary prefix, moves prefix, checks binary `--version`, `doctor --json` required checks, docs and desktop/icon validation when GUI is built. Registered as `packaging:relocatable` CTest (skipped for sanitizer builds).
- **Diagnostics**: `src/core/Diagnostics.{h,cpp}` + CLI `doctor [--json]` (schema `firmwarescope.cli.doctor.v1`) checks Qt runtime, QSQLITE driver, Capstone 5.x, liblzma, version/parser/schema metadata, app-data path, optional Ghidra status and loopback AI protocol support; never probes network or installs anything.
- **AppStream optional generation**: `tools/generate_appstream_metainfo.py` requires explicit `--project-license` + `--metadata-license` and emits valid desktop-application metainfo; CMake options `FIRMWARESCOPE_PROJECT_LICENSE`/`FIRMWARESCOPE_METADATA_LICENSE` generate/install it only when both supplied. Self-test validates XML and uses temporary test-only license values; temporary `appstreamcli validate --no-net` passed for a caller-supplied MIT/CC0.0 test output. **No actual metainfo or license decision is shipped.**
- **Packaging**: CPack `<archive>` v`0.2.0` + SHA-256, checksum verified, extracted package `--version` → `FirmwareScope 0.2.0`, `doctor --json` ok/version 0.2.0/schema 3, desktop entry valid, SVG renders 256×256 RGBA PNG, 3 s offscreen launch exit 124 (expected timeout) with zero output. Docs updated: README, architecture, building, implementation report, testing, performance, security model, limitations, roadmap, checkpoint, Ghidra integration, AI assistant, comparison methodology, firmware formats, third-party components, packaging README and CHANGELOG.

## Known unverified items / blockers

- Real Ghidra execution/script compilation/API compatibility and real decompiler output: blocked (Ghidra absent; no download without explicit user approval).
- Real ASUS ROG Strix G16 G614FM BIOS 303/317 comparison: blocked (no legally supplied images; none downloaded).
- Real `llama-server`: not installed; mock only. Real local Ollama was exercised with basic + semantic acceptance requests.
- AppStream publication/metadata and project license: user decision required; generator and validation self-test provided.
- Physical desktop/screen-reader/multi-filesystem/native-dialog verification: not performed; automated offscreen/Qt and relocatable install tests cover available checks.
- TSan `tst_ai` external framework reports and CI GCC 13 libtsan fork/exec CHECK on Ghidra `QProcess` lifecycle documented; normal and ASan/UBSan coverage retained; local TSan passes Ghidra.
- Native-speaker review of machine-assisted Romanian catalog: recommended.
- Windows/macOS backends, LIEF integration, LZMA-F86 decoding, AML decoding, signature verification: not implemented.
- **CI verification**: run [50316659841](https://github.com/Alexandru2984/firmwareScope/actions/runs/50316659841) on commit `8274ff6000cf1417c2076aa47dd77bf308945f58` completed **success** on all six jobs: hygiene/clang-format, linux-debug (CTest 55 + CLI smoke incl. doctor), linux-release (CTest 55, 32/64/128/256/512 MiB workloads, reproducible build), sanitizers, TSan (51 tests, exclusions documented) and fuzz-smoke. Earlier run 50315169474 passed five jobs and exposed the Ubuntu 24.04 GCC 13 libtsan `QProcess` fork/exec runtime CHECK on the Ghidra lifecycle test; normal CI jobs run Ghidra and pass, local GCC 15 TSan passes it, and only the TSan job excludes it after investigation. Details in `docs/testing.md` / `docs/checkpoint.md`.

## 0.5.0 implementation summary

FirmwareScope 0.5.0 extends the verified 0.4.0 baseline with ACPICA/AML static analysis (optional official `iasl` disassembly + bounded ASL namespace parser + explicit internal heuristic fallback), hierarchical semantic comparison (including executable/depex/AMD/ACPI/method evidence and strict non-equivalence limits), a read-only UEFI security inventory with explicit zero verification/trust/runtime counters, offline versioned component identification with internally validated SPDX 2.3/CycloneDX 1.5 exports, complete multi-module Ghidra batch GUI orchestration, up to 8 simultaneous independent project tabs with cross-project indexed search, relationship graph/report/assistant integration, expanded 15-case AI evaluation with live local Ollama measurement, and a 3,201-message validated Romanian catalog. Real ASUS G614FM 303/317 images were validated read-only locally (never committed): 74/74 ACPI tables via ACPICA 20261217; 426 security inventory items with 0 verified/trusted/runtime; 2 component external-reference findings and valid SBOM exports; 1,178 semantic comparison classifications. Local Debug/Release/sanitizer/TSan/GUI/fuzz/format/reproducibility/CPack gates are recorded in `docs/testing.md` and `docs/checkpoint.md`; 0.5.0 remote CI remains pending push and is not claimed.
