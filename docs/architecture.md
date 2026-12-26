# Architecture

## 1.0.0-rc.3 interoperability and verification additions

- `src/forensics/ExchangeCanonical.{h,cpp}`: strict bounded UTF-8 JSON parser and canonical
  emitter for `firmwarescope.exchange.canonical-json.v1` (exact integers, shortest round-trip
  finite binary64 formatting, UTF-8 key order, duplicate-key last-wins, surrogate/BOM rejection).
- `src/forensics/InteropExchange.{h,cpp}`: canonical digest/source-digest/raw-digest/profile
  output fields; formal deterministic legacy conversion with original source preserved; unique
  token metric names/units bounds; previous Qt canonical digest alias.
- `src/forensics/CorpusForensics.cpp`, `CaseWorkflow.cpp`, `EvidenceIntegrity.cpp`: canonical
  exchange bytes for stored/imported observations, historical alias dedupe, case-bundle
  `documentCanonical` redaction/write-back and mismatch rejection.
- Conformance/acceptance: `tests/fixtures/interop/conformance/` (80 canonical vectors, 32
  document cases), `tools/run_interop_conformance.py`, expanded
  `tools/run_hardwarescope_interop_acceptance.py`, `docs/exchange-canonicalization.md`,
  `docs/hardwarescope-contract-handoff-rc3.md`.
- QML narrow-width fixes in `ResearchPage`, `SecurityPage`, `LabPage` with no new runtime
  dependency or persistence schema change. Exact verification is recorded in
  `docs/qualification-rc3.md` and `docs/checkpoint.md`.

## 1.0.0-rc.2 reliability and qualification additions

- **QML stability/usability:** repaired the Qt 6.4.2 offscreen layout crash by removing dynamic `Repeater` delegates from structured `QtQuick.Layouts` containers (constant models + delegate-computed values or plain positioners) across Ghidra, Main, InspectorPanel, Compare, Overview, Entropy, Security, ACPI, Executables, Lab and Settings QML; Ghidra page now uses a vertical scroll view with wrapping action/settings/history rows and responsive panes; ACPI/Embedded layouts wrap/scroll cleanly at narrow widths. No C++/persistence schema change was needed for the GUI fix.
- **Interoperability fix:** `src/forensics/CorpusForensics.cpp` binds empty non-null firmware digest strings for observations lacking `firmwareSha256`, enabling real HardwareScope platform/benchmark imports without schema change.
- **Qualification tooling (not runtime app dependencies):** `tools/EnduranceWorkload.cpp` profiles/extended cycles; `tools/run_qualification_endurance.py`; `tools/run_fault_injection_qualification.py`; `tools/run_hardwarescope_interop_acceptance.py`; `tools/NativeScreenshotTool.cpp` (`firmware_screenshots` target, synthetic/demo data) + `tools/run_native_screenshot_campaign.py`; `tools/generate_romanian_review.py`; `tools/check_reproducible_archives.sh`. Tests added in `tests/qt/tst_gui.cpp` and `tests/unit/test_workspace.cpp`; CTest `qualification:fault-injection` registered. Details and exact outcomes: `docs/qualification-rc2.md`, `docs/crash-investigation-rc2.md`, `docs/endurance-rc2.md`, `docs/fault-injection-rc2.md`, `docs/hardwarescope-integration-rc2.md`.


## 1.0.0-rc.1 additions: workspace tools, search, templates and onboarding

- `src/workspace/WorkspaceTools.{h,cpp}`: read-only SQLite health (`quick_check`, foreign-key check, schema/migration-needed reporting, bounded indexed-image checks/digest option), read-only `VACUUM INTO` consistent snapshots, metadata-only backup directory with manifest/component digests and sanitized settings, independent read-only verification, transactional restore into a brand-new directory with migrations only on restored copies, no-clobber/symlink/staging hardening.
- `src/workspace/GlobalSearch.{h,cpp}` + `src/knowledge/Knowledge.{h,cpp}` extensions: bounded global search merging project knowledge/annotations, corpus artifacts/components/symbols/observations/cases/campaigns/lab records; knowledge index now includes ACPI/AML objects, components, embedded paths/packages/executables; exact/substring labels; background worker/read-only connections; no firmware-payload search.
- `src/workspace/DemoWorkspace.{h,cpp}` + `src/forensics/CaseTemplates.{h,cpp}`: clearly labelled synthetic demo workspace generator and reusable investigation guidance templates (checklist/questions only; no fabricated evidence/hypotheses/findings).
- `src/app/WorkspaceController.cpp`, `qml/components/{GlobalSearchOverlay,OnboardingOverlay}.qml`, QML `Main/Reports/Investigation/Settings` updates: onboarding, Ctrl+Shift+F global search, workspace health/backup/verify/restore panel, template selector, back/forward navigation history, persisted last-workspace hints and reset-onboarding controls; QML warning gate covers new workflow.
- `src/projects/ProjectStore.*`, `src/research/CorpusIndex.*`, `src/forensics/CorpusForensics.cpp`: read-only current-schema opens (`openReadOnly`), annotation search, corpus case deep search, corpus database snapshot, backup parent-symlink checks, schema v3 semantics/compatibility preserved. `src/cli/ForensicsCli.*`, `Cli.cpp`, `main.cpp`: `workspace demo|health|backup|verify|restore`, `search`, `case templates`/`--template`, explicit CLI dispatch/help; dependency inventory tool/manifest/BOM; endurance workload and docs.



## 0.9.0 additions: comparative forensics workbench

- `src/forensics/ForensicsTypes.h`, `InteropExchange.{h,cpp}`: metadata-only HardwareScope exchange contract (`firmwarescope.hardwarescope.exchange.v1`, 10 document types, 7 domains), bounded parser/validator with structured diagnostics/negotiation/canonical JSON/digests, legacy 0.8.0 virtual-observation conversion, builders/typed projections and `schemas/interop/hardwarescope-exchange-v1.schema.json` plus fixtures under `tests/fixtures/interop/`.
- `src/forensics/PlatformForensics.{h,cpp}`: bounded platform snapshots from validated exchange/lab/static/corpus sources, identity resolution with normalization/evidence/explanation, discrepancy matrix with domain separation and missing/ambiguous/unsupported/incomparable statuses, source-spec resolver used by CLI/UI.
- `src/forensics/EvidenceIntegrity.{h,cpp}`: canonical evidence manifests and per-entry digest/size verification; OpenSSL EVP Ed25519 signing/verification with explicit trusted/known key digests and separate `integrityStatus`/`signatureStatus`/`signerStatus`/factual correctness; deterministic redaction (`[REDACTED:<category>]`) with value-free preview applied before digests/signatures.
- `src/forensics/CaseWorkflow.{h,cpp}`: case full view/timeline, deterministic JSON/Markdown/escaped-HTML reports, portable single-file metadata-only JSON case bundle v2 with manifest/signature, read-only standalone verify/inspect, redaction-consistent observation digests, transactional import and verification records.
- `src/forensics/ChangeImpact.{h,cpp}`: `firmwarescope.change-impact.v1` projection over existing semantic comparison JSON plus embedded/component/experiment deltas across ten domains, separating confirmed structural observations from potential-relevance/investigation flags with explicit limitations.
- `src/forensics/CorpusForensics.cpp` + `src/research/CorpusIndex.{h,cpp}`: additive transactional corpus schema v3 migration (observation/campaign/case/evidence/hypothesis/finding/link/bundle-verification tables and indexes), typed query modes/summary counts, observation dedupe/import/query/delete, campaign metadata, case/evidence/hypothesis/finding/link persistence and bundle-import transaction; project schema v4 and existing tables/data preserved.
- `src/lab/LabCampaign.{h,cpp}`: validated campaign manifests/variants and cost estimation, pre-launch resource-budget rejection, bounded thread scheduler/controls/timeouts/cancellation, atomic per-item result persistence, interruption reconciliation, deterministic cache keys/entries with complete-result-only reuse and tamper checks, conservative regression matrix/result comparison.
- `src/research/ResearchGraph.{h,cpp}`: observation/case/evidence/hypothesis/finding/campaign node/edge types including `contains_experiment` links to recorded or placeholder experiment IDs, with explicit evidence classes.
- `src/ai/Ai.cpp`, `Evaluation.{h,cpp}`: `investigation` scope prompts (EN/RO) and separate 10-case `investigation-v1` deterministic rubric preserving existing datasets.
- `src/cli/ForensicsCli.{h,cpp}` + `Cli.cpp`: `interop`, `observation`, `platform`, `impact`, `case` (including bundle export/verify/inspect/import), `campaign`, `evidence` commands and `doctor --json` `forensics` section; `src/app/ForensicsController.cpp`, `AppController.*`, `qml/pages/InvestigationPage.qml`, `qml/Main.qml`, `qml/pages/LabPage.qml`, `qml/pages/AssistantPage.qml`: native Investigation Workbench, Laboratory Campaigns tab, investigation assistant scope, background jobs/stale rejection.
- `tools/ForensicsWorkload.cpp`/`run_forensics_workload.py`, `tools/run_forensics_cli_acceptance.py`, extended `run_real_qemu_acceptance.py`/`fuzz_firmware.cpp`: deterministic benchmark, synthetic/CLI acceptance, real campaign acceptance and fuzz coverage for exchange/bundle/redaction/manifest/campaign paths.

## 0.8.0 additions: isolated virtual UEFI laboratory

- `src/lab/LabCommon.{h,cpp}`, `LabTypes.h`: bounded regular-file read/hash helpers, atomic no-clobber writers, safe identifiers, JSON schema/bounds validation and translation helper (`trLab`, context `Laboratory`). Core laboratory modules stay independent of GUI/QML and are shared by CLI and GUI.
- `src/lab/LabTooling.{h,cpp}`, `LabEdk2.{h,cpp}`: managed discovery/validation of QEMU (version/accelerators/machines/CPUs/devices/QMP/sandbox probes), OVMF code/variable-store catalog and static format validation with provenance/hash/trust classes, EDK II toolchain/source inspection and registration; deterministic in-process FAT16 ESP builder; owner-authored UEFI lab application builds (bundled `lab/uefi` sources, freestanding MinGW-w64 PE32+ EFI validation, reference/instrumented variants, manifests/compare); registered EDK II OVMF/Shell build runner with validated arguments, network features disabled by default, workspace artifact copy/manifests; workspace artifact trust verification.
- `src/lab/LabVirtualMachine.{h,cpp}`: validated experiment profiles (`firmwarescope.lab.experiment-profile.v1`), isolated experiment work directories, exact QEMU argument-vector construction (no shell), minimal sanitized environment, bounded QMP Unix-socket client with fixed command whitelist, serial ingestion and marker/timing capture, lifecycle state machine (`created/validating/preparing/starting/running/paused/stopping/completed/cancelled/timed_out/failed`), timeout/cancellation/terminate/kill cleanup, verified-PID cancellation and workspace orphan recovery.
- `src/lab/LabEvidence.{h,cpp}`: QMP line/event parser, ANSI-stripped serial trace/marker/phase/memory-map/ACPI/SMBIOS observation parser, EDK II NVRAM record parser/diff (standard + authenticated headers, values omitted from exports), static firmware observation collector (existing parser/ACPI/AML), static-to-runtime correlation with explicit evidence classes, experiment comparison, HardwareScope-ready observation export (`firmwarescope.lab.hardware-scope-observation.v1`), metadata-only laboratory dossier export/validation and corpus lab-record indexing helpers.
- `src/cli/LabCli.{h,cpp}` + `Cli.cpp`: full `lab ...` command family and `doctor --json` `laboratory` capabilities section, preserving existing CLI schemas/exit codes.
- `src/app/LabController.cpp`, `AppController.h`, `qml/pages/LabPage.qml`, `qml/Main.qml`: native *Virtual Firmware Lab* workspace with Tools & Build, Experiment (validated profile, entry mode direct/shell, live serial/QMP/timeline, pause/resume/cancel), Observations (memory/ACPI/SMBIOS/NVRAM/correlation/export) and Compare & Dossier tabs; background `laboratory` jobs with cancellation/stale-result rejection. Assistant laboratory scope/QML button added.
- `src/research/CorpusIndex.{h,cpp}`: additive schema v1→v2 migration adds `lab_records` and query mode `lab` (metadata/evidence only, existing corpora/tables preserved). `src/research/ResearchGraph.{h,cpp}` accepts optional `LabExperimentResult` and adds explicit laboratory node/edge/provenance classes (firmware/app identity, markers, phases, ACPI/SMBIOS observations, NVRAM changes, memory regions, QMP events). `src/ai/Evaluation.{h,cpp}` adds separate `laboratoryAiEvaluationDataset()` (8 cases).
- `tests/unit/test_lab.cpp`, `tests/unit/test_ai.cpp`, `tests/qt/tst_gui.cpp`, `tests/fuzz/fuzz_firmware.cpp`, `tools/run_real_qemu_acceptance.py`: synthetic/unit coverage, lab rubric tests, offscreen GUI workflow, fuzz entry points into QMP/serial/NVRAM parsers and opt-in real isolated QEMU/OVMF CTest acceptance.
- Trust/isolation guarantees: imported profiles/artifacts never authorize command execution; OVMF must be system-installed, workspace local-build manifest-trusted or explicitly user-trusted at run time; QEMU refuses root, uses software emulation by default, no network/USB/host-sharing/passthrough devices, read-only code/ESP, private writable variable copy, optional seccomp and verified cleanup. See `docs/virtual-uefi-laboratory.md` and `docs/security-model.md`.


## 0.7.0 additions

- `src/research/CorpusIndex.{h,cpp}`, `CorpusIndexIndex.cpp`: persistent corpus directory (`corpus.sqlite`, `firmwarescope.research-corpus.v1`, schema v1) separate from project schema v4; content-addressed artifacts, occurrences, symbols, strings, components, packages, certificates, provenance links and explicit metadata; bounded/indexed firmware analysis capture; verify/rebuild/remove/orphan cleanup/integrity and structured queries. Metadata/evidence only — firmware bytes are never stored.
- `src/research/ExecutableSimilarity`, `FunctionCompare`: inverted-index candidate retrieval and explicit executable similarity evidence levels; bounded ELF/PE/TE symbol/export parsing, Capstone normalized instruction/structure features and exact/normalized/plausible/ambiguous/only-old/only-new function matching including imported Ghidra results.
- `src/research/ComponentLineage`, `FilesystemEvolution`, `SbomEvolution`: timeline/chronology with explicit-parent vs heuristic shared-content relations; filesystem path/content/metadata/library/package evolution and bounded text diffs; SBOM component/package/version/evidence/conflict/dependency-metadata evolution.
- `src/research/SourceProvenance`: bounded authorized local reference metadata loader and seven-class source-association evidence model; exact reproducible binary hash matching separate from metadata/name/heuristic evidence.
- `src/research/ResearchGraph`, `ResearchQueries`, `ResearchDossier`: deterministic typed corpus knowledge graph with evidence classes/filters; structured query dispatcher; metadata-only research dossiers embedded in `firmwarescope.investigation-bundle.v1` (`bundleKind: research-dossier`) with validation, tamper/limitation reporting, Markdown rendering and safe no-clobber publication.
- `src/cli/ResearchCli`: `corpus`, `research query`, `similar`, `function-compare`, `lineage`, `fs-diff`, `sbom-diff`, `source-match`, `graph`, `dossier export|inspect`.
- `src/app/ResearchController` + `qml/pages/ResearchPage.qml`: Research workspace (Search, Similarity, Lineage, Files & SBOM, Provenance, Knowledge Graph reusing native `RelationshipGraphView`, Dossier) with background `research` jobs, cancellation and stale-result rejection.
- `src/ai/Evaluation`: `corpus-v1` evaluation dataset, corpus-level/abstention fields and deterministic answer audit alongside preserved `benign-v4`; prompts add explicit citation-limitation and corpus-evidence rules.
- Existing 0.6.0 modules, project schema v4, CLI exit codes and offline/read-only boundaries are preserved. See `docs/research-workbench.md`.


## 0.6.0 additions

- `src/formats`: independent unified embedded-format layer (`FormatProbe`, `EmbeddedParser`, `FilesystemParsers`, `EmbeddedExtract`, `EmbeddedAnalysis`) with shared bounded limits, lazy content readers, compressed wrappers, CPIO/CramFS/SquashFS/ext parsing, safe extraction and Linux content analysis; UEFI/ACPI/PE/TE/ELF core detection is delegated and preserved.
- `src/executables/ElfMetadata` + `src/comparison/ExecutableCompare`: normalized ELF/PE/TE sections/imports/exports/symbols/build IDs and heuristic executable change classification (identical/metadata/relocated/symbol-only/imports-exports/sections-modified/different-implementation/format-architecture).
- `src/security/CryptoVerification`: OpenSSL-backed explicit-anchor X.509/PKCS#7 verification with eight explicit evidence states; separate from structural security inventory; Authenticode SPC content binding remains explicitly unsupported.
- `src/firmware/DependencyAnalysis`: static UEFI depex aggregation, resolved/unresolved GUID references, cycle detection and file-type-derived boot-stage projection; projected into `RelationshipGraph` as confidence-labelled nodes/edges without evaluating expressions.
- `src/component/ComponentInventory` extensions: embedded Linux evidence-linked component inventory, conflict detection, consumer-package exclusion, cross-version observed delta comparison and SBOM provenance properties.
- `src/reporting/InvestigationBundle`: bounded metadata/evidence-only investigation bundle schema, validation/inspection, symlink/no-clobber writer and CLI/GUI actions.
- `AppController`/`ImageDocument`/QML: Embedded & Filesystems workspace (tree, lazy Hex navigation, Linux content model, embedded component summary, safe extraction, embedded SBOM export), explicit-anchor cryptographic verification action/model on Security Inventory, UEFI dependency analysis action/model projected into Relationship Graph, and investigation bundle export/inspection controls on Reports.


## 0.5.0 additions

- `src/core/ProcessRunner`: shared POSIX `posix_spawn` child runner with process groups, timeout, output bounds and cancellation, used by Ghidra and ACPICA disassembly tools.
- `src/acpi/Aml`: ACPICA `iasl` discovery/validation, isolated temporary disassembly, bounded ASL parser (objects/power/security/cross-references), deterministic internal heuristic fallback and structured provenance.
- `src/security/SecurityInventory`: bounded read-only UEFI signature-list/X.509/certificate-table/capsule/FMP/ACPI reference inventory with explicit zero verification/trust/runtime counters.
- `src/component/ComponentInventory`: offline versioned component reference matching over bounded leaf/derived payload strings, module names and executable symbol markers, optional user/advisory DBs, SPDX 2.3/CycloneDX 1.5 exports and internal validators.
- `src/comparison/SemanticCompare`: hierarchical semantic classification over structural, executable, depex, AMD, ACPI/AML evidence with JSON/HTML exports and explicit non-equivalence limits.
- `AppController`/`ImageDocument`: multiple independent `ProjectSession` SQLite stores (up to 8 tabs), per-session status/document ownership, cross-project knowledge search; Ghidra multi-module batch selection/profiles/pause-resume-cancel-retry/cache cleanup/history; relationship graph extension for AML/security/components/Ghidra artifacts; new assistant scopes and deterministic report evidence.
- `qml`: ACPICA/AML workspace tabs, Security Inventory page, Components & SBOM page, project tab strip, cross-project search panel, Ghidra batch panel and semantic comparison panel; all new strings covered by the Romanian catalog and regression gate.


FirmwareScope separates GUI-independent parsing/analysis from the native Qt Quick presentation. Core modules compile into `firmware_core`; CLI and GUI link the same library. No parser, comparator, knowledge store or analysis service depends on QML.

## Layers (0.3.0)

| Layer | Code | Responsibility |
| --- | --- | --- |
| Binary/access | `src/binary`, `src/core` | Read-only `ByteSource` (`FileByteSource` mmap with consumptive `releaseRange` page eviction, `VectorByteSource`, `SliceByteSource`), checked arithmetic/readers, GUIDs, streaming/bounded hashing without full-image copies, format detection, runtime diagnostics (`Diagnostics`) |
| Firmware parser/scanner | `src/firmware` | Defensive FV/FFS/section/capsule parser (header-inclusive capsule sizes, vendor capsule embedded FV scan, exact RAW section streams, raw FREEFORM payloads), bounded LZMA + EDK2-derived UEFI/Tiano + AMD ZLIB decoding, DXE/MM dependency expressions, evidence-based module roles, `StructureScanner` (Intel descriptor/regions/microcode, conservative AMD PSP signature observations) |
| Specialized parsers | `src/acpi`, `src/executables` | ACPI recognition/summaries; PE32/PE32+/TE/ELF metadata/mapping (`mapRva`/`mapVa` mapping status, 1,024 executable discovery cap), Capstone bounded linear disassembly |
| Analysis/search | `src/analysis`, `src/search`, `src/comparison` | Entropy, strings, signatures, statistics, hex inspection, findings, wildcard search with page release, raw/structural comparison with page release, string-set/Ghidra revision composition (`compareRevisions`) |
| Persistence/knowledge | `src/projects`, `src/knowledge`, `src/guid`, `src/extraction`, `src/reporting` | SQLite schema v1→v2→v3→v4 migrations, indexed bounded knowledge entities/search/history, artifact version history, analysis cache/stats/pruning, comparison history, reusable profiles, backup/restore, annotations/export history, safe no-clobber extraction, deterministic reports |
| Optional integrations | `src/ghidra`, `src/ai` | Ghidra discovery/compatibility (10.4+/Java 17/21/25 policy), portable-install helper, isolated projects/list/remove, isolated runtime HOME/XDG/TMP, artifact/version/parameter cache, structured import/mapping, analysis comparison; loopback-only Ollama/llama.cpp client, bounded typed evidence context builder, deterministic retrieval, citation validation |
| Presentation | `src/app`, `qml`, `src/cli` | Qt models/controllers/painted items, resizable/accessible QML workspace, Knowledge/Ghidra/symbol explorers, project backup/restore/prune actions, headless CLI incl. `doctor` |

## Data flow

1. `FileByteSource::open` maps input read-only. `detectFormat` validates structural fields (not a lone magic).
2. Background load job computes SHA-256 streaming directly from mapped spans, parses firmware trees, scans ACPI and platform structures, discovers executables and builds evidence-based review. Worker results are applied on the GUI thread only if the document is still open/current.
3. `ImageDocument` owns the immutable parse result and per-image models/results (tree, ACPI, executables, findings, strings/entropy/signatures/statistics, structures, Ghidra functions/symbols/analyses). `AppController` owns tabs, jobs, comparison state, project store, knowledge workspace, Ghidra and AI workflows.
4. QML binds to explicit properties/virtualized models; high-repeated painting uses native `QQuickPaintedItem` subclasses (hex, entropy chart, dependency graph). No byte/node QML item is created per data element.
5. On-demand analyses run through `JobManager` (`QtConcurrent::run`) with progress/cancel tags; results are rejected after cancellation/closure using `QPointer`, document state and comparison generation counters. Jobs/cleanup cancel and wait on shutdown.
6. Platform structure scanning and UEFI parsing run in workers; structure scanning uses chunked mapped spans to avoid per-position virtual calls.

## Application controller files

`AppController` is one QML object. Its members are declared in `src/app/AppController.h` and implemented
in one file for each area:

| File | Area |
| --- | --- |
| `AppController.cpp` | Startup, settings, tabs, documents, `JobManager`, timeline |
| `AppControllerSupport.{h,cpp}` | Helpers used by several files: `trApp`, file dialogs, inspector fields |
| `InspectorController.cpp`, `HexSearchController.cpp` | Inspector and clipboard; hex, strings and entropy |
| `CompareController.cpp`, `DisassemblyController.cpp`, `GhidraController.cpp` | Comparison, disassembly, Ghidra runs and imports |
| `AcpiController.cpp`, `InventoryController.cpp`, `EmbeddedController.cpp` | ACPI/AML; security, SBOM and crypto inventories; embedded content |
| `RelationshipController.cpp`, `AssistantController.cpp` | Relationship graph; AI assistant |
| `ProjectController.cpp`, `ReportController.cpp` | Projects, annotations, knowledge, backups; reports |
| `ResearchController.cpp`, `LabController.cpp`, `ForensicsController.cpp`, `DevelopmentController.cpp`, `DevelopmentMatrixController.cpp`, `IntelligenceController.cpp`, `WorkspaceController.cpp` | The workspace pages with the same names |

## Persistence (schema v4)

- SQLite project files use WAL, foreign keys, busy timeout, `PRAGMA user_version`, transactional migrations and bounded inputs. v1: images/bookmarks/notes/GUID labels/saved searches/AI messages. v2: export history. v3: indexed `knowledge` entities (`UNIQUE(image_sha, kind, stable_key)`, indexes on image/kind/name) and `analysis_history`. v4: `artifact_versions`, `analysis_cache` (bounded keys/JSON/1 MiB results with last-used tracking and pruning), `comparison_history` (raw/structural summaries), and reusable `profiles`.
- `ProjectStore` enforces batch/field/JSON size limits, validates search filters and escapes `LIKE` wildcards, paginates results and rolls back failed batches. `backupProject` uses SQLite `VACUUM INTO` (no overwrite, 0600); `restoreBackup` copies exclusively to a new path, migrates, runs `PRAGMA quick_check` and cleans partial targets on failure.
- Knowledge builder maps parsed nodes, strings, findings, architectures and imported Ghidra results into bounded entities; indexing is incremental upsert and automatically refreshes after project-linked changes. Knowledge Explorer searches the open project and navigates only to currently open images/analyses.
- Project creation/import/restore use exclusive creation and no-overwrite publication/cleanup. Images are referenced by path + SHA-256, never copied into SQLite. Manifest v2 exports metadata/annotations/profiles/version/comparison history but excludes firmware bytes, cache payloads and AI history; v1 manifests remain importable.

## Optional integrations and distribution

- Ghidra: discovery validates Ghidra 10.4+/Java policy (10.x 17+, 11.x 21+, 12.x 25+); isolated app-owned project/payload/script/runtime locations; cache keyed by payload hash/version/parameters/timeout/script hash with symlink/size/schema validation; export schema validated; mappings carry `mapped`/`unmapped`/`ambiguous`/`virtual-tail`. Real Ghidra 12.2/JDK 25 headless acceptance passes on benign ELF/PE fixtures. Portable installer requires explicit approval/sha256 and safe archive extraction.
- AI: only loopback endpoints, no proxy/redirect; context is JSON-escaped bounded evidence with `trust=untrusted_data`, artifact SHA-256, locator/address, typed `evidence_type`/`confidence` and previews; deterministic retrieval ranks candidate sections before serialization; citations validated against bundle IDs and navigation selects exact known items.
- Comparison: structural recursive pairing/classification, raw resync, string sets and optional Ghidra function matching are composed by `compareRevisions`; deterministic report JSON (`firmwarescope.comparison-report.v2`) and HTML include evidence summary/limitations; methodology v3 avoids semantic-equivalence claims from hashes alone.
- Packaging: GNUInstallDirs install rules, CPack TGZ + SHA-256, desktop/icon/docs/EDK2 notice; optional AppStream generation only with user-provided project/metadata licenses; `doctor` runtime diagnostics; relocatable install verified via temporary move test.

## Safety boundaries

All parsers accept `CancellationToken`, check offsets/sizes with overflow-safe arithmetic and clamp/flag malformed/truncated structures. Decompression enforces input/output/global/ratio/time bounds and rejects non-zero trailing data. No firmware/imported content is executed. Inputs remain read-only and extraction writes only to explicitly selected, symlink-safe/no-clobber destinations. See `docs/security-model.md`.

## 0.4.0 additions

- `src/graph/RelationshipGraph.{h,cpp}` builds a bounded JSON graph (`firmwarescope.relationship-graph.v1`) from firmware/decoded nodes, decoded/compressed structure links, module GUID duplicates, executable imports/exports, imported Ghidra functions/call edges, ACPI table grouping/location, cross-revision structural counterparts and project annotations. `src/app/VisualItems.{h,cpp}::RelationshipGraphView` paints nodes/edges with zoom/pan/selection/filter/dash-for-inferred; `qml/pages/RelationshipPage.qml` provides controls, node details, edge list and accessible textual node list; `AppController` maintains expansion set/selection/search/filter with navigation to tree/hex/ACPI/Ghidra/assistant.
- `src/ai/Evaluation.{h,cpp}` provides deterministic benign synthetic dataset, explicit citation/fact/unsupported-assertion rubric and latency summary/report JSON (`firmwarescope.ai-evaluation.v1`), exercised offline and via opt-in live Ollama test gates, including optional llama.cpp gate.
- `src/tools/ToolManager.{h,cpp}` scans app-owned managed tool directories, validates `.firmwarescope-tool.json` manifests/recorded SHA-256 files/symlink safety, checks Ghidra compatibility/version via existing discovery, and atomically maintains `registry.json` (`firmwarescope.tool-registry.v1`). `tools/install_ghidra_portable.py` writes marker/registry entries and preserves unrelated valid registry entries. CLI `doctor --json` reports managed tools; Settings shows registry status/entries.
- `FileByteSource` is now an immutable unlinked snapshot mapping with original path identity verification; `ByteSource::residentBytes()` reads `/proc/self/smaps` process RSS for the mapping (not page-cache mincore), and `run_workloads.py` produces repeated campaign statistics with CPU/fault/IO/heap/residency metrics and real-image mode.
- Workspace additions: AppController session timeline events (opens, compare, Ghidra, exports, annotations, project/image actions, AI responses) via `timelineEvents`; knowledge search recent history + persistent saved knowledge queries; filterable bounded job history; report preview job (`reportPreview`); named local layout presets; F1 shortcut/list in Settings; accessibility manual checklist in `docs/accessibility.md`.
- Localization: lupdate-extracted QML/C++ catalog plus helper-context `trApp`/`trDoc`/`trText`/`trTool` strings in `AppController`, `ImageDocument`, `Decompress`, `ToolManager` contexts; `tools/check_localization.py` now also scans QML/C++ translation calls and fails if a source string is absent from the catalog.


## 1.3.0 additions — EDK II Development Studio

- `src/development/*`: `DevelopmentTypes`, `Edk2Descriptors`, `DevelopmentInspection`,
  `DevelopmentTemplates`, `DevelopmentStore` (schema v2 with transactional v1→v2 migration),
  `DevelopmentToolchain`, `DevelopmentWorkspace`, `DevelopmentBuild`, `DevelopmentValidation`
  and `DevelopmentIntegration`. All core development parsing/analysis stays GUI-independent in
  `firmware_core` and is shared with `firmware_cli` and the QML application.
- `src/ai/DevelopmentAssistantContext.{h,cpp}`: pure bounded metadata-only evidence builder for
  the optional loopback `development` assistant scope, with 9-case deterministic evaluation.
- `src/app/SourceEditor.{h,cpp}` read-only token highlighter; `src/app/DevelopmentController.cpp`
  Development Studio background jobs (tag `development`) and state; `qml/pages/DevelopmentPage.qml`
  Projects/Source/Packages/Modules/Build/Diagnostics/Artifacts/Validation/History workspace.
- `src/cli/DevelopmentCli.{h,cpp}`: `dev` CLI family (templates, workspace authorization/search/
  report, toolchain inspection/registration/revalidation, build profiles, controlled builds/
  history/comparison, artifact list/inspection, validation profiles/runs/history/comparison,
  metadata-only corpus indexing).
- Existing laboratory serial-marker parsing was extended compatibly to accept `FSDEV:` markers
  from owner-authored original development template applications alongside existing `FSLAB:`
  laboratory markers; isolated validation reuses the existing bounded QEMU/OVMF laboratory runner
  in a short internal `.fsv` workspace with an exact-hash bridge artifact.
- Trust boundaries remain explicit: declaration-level descriptor parsing only; controlled builds
  require explicit owner authorization, a registered trusted local toolchain whose hashes/versions
  still validate and a structured validated profile; staged freestanding PE/COFF builds use
  allowlisted local compiler/linker arguments through the bounded child-process runner without a
  shell; virtual validation observations are separated from physical hardware and from static
  provenance.


## 1.4.0 additions — multi-architecture laboratory and toolchain readiness

- `src/development/DevelopmentCapabilities.{h,cpp}`: read-only architecture capability catalog
  (`X64`, `IA32`, `AARCH64`, `RISCV64`), virtual platform catalog with trusted firmware/emulator
  prerequisites, backend/architecture compatibility and EDK II readiness stages.
- `DevelopmentBuild`: preserves freestanding X64 backend; adds controlled `registered_edk2_tree`
  preflight/invocation with fixed structured wrapper arguments, owned staging, bounded process runner
  and honest unavailable diagnostics; manifest v2 fields (architecture/backend identity/reproducibility
  conditions/cache identity).
- `src/development/DevelopmentMatrix.{h,cpp}`: persistent build/validation matrix planning/execution
  with bounded concurrency (1–4), cancellation, failure isolation, safe cache provenance, deterministic
  reports and cross-architecture comparison over static metadata or virtual observations.
- Development store schema v3 additive build/validation matrix tables with transactional v1/v2→v3
  migration; corpus/case evidence integration for matrices.
- Native `ArchitecturePage.qml` (Architecture Explorer + Toolchain Manager) and `BuildMatrixPage.qml`
  (build/validation matrices + comparative evidence), `development`/`architecture` assistant contexts.
- `src/lab/LabVirtualMachine`: optional short QMP socket path for deep workspaces cleaned after run;
  Development validation uses project-local `.v` workspace + short single-use socket dir.
- `tools/fs_scratch.py` and tooling integration: owned disk-backed project-local scratch lifecycle
  with marker/token/PID+start-ticks+boot-ID recovery, retention, failure reporting and tests.

## 1.5.0-dev additions — modular firmware intelligence pipeline

- `src/intelligence/IntelligenceTypes.{h,cpp}`: deterministic snapshot/evidence/finding/binary/
  comparison models and JSON serialization, normalized firmware paths, stable finding IDs and
  analytical digesting.
- `FirmwareIngestion.{h,cpp}`: unified read-only ingestion over immutable project-local snapshots:
  format detection/probing, entropy summary, bounded recursive embedded filesystem/container
  inspection, optional UEFI structural tree expansion, merged component inventory and security audit.
- `BinaryIntelligence.{h,cpp}`: architecture-aware ELF/PE/TE records (sections/segments/hashes,
  symbols, dependencies, build-id/compiler metadata, magic/embedded strings and hardening indicators).
- `SecurityAnalysis.{h,cpp}`: offline static rule engine with built-in rules, bounded custom JSON
  rule-pack loader/validator, evidence redaction, offline advisory correlation and stable IDs.
- `FirmwareComparison.{h,cpp}`: deterministic snapshot differential analysis over files, binaries,
  components, configs, certificates, startup services and finding sets.
- `IntelligenceStore.{h,cpp}`: SQLite schema v1 analysis/comparison history with digest verification
  and schema-version refusal; `FirmwareIntelligenceService.{h,cpp}`: cache identity, timeout/linked
  cancellation, owned `intel-*` project-local scratch lifecycle/stale recovery and safe previews.
- `IntelligenceReport.{h,cpp}`: deterministic analytical JSON/escaped HTML plus SBOM export.
- `IntelligenceCli.{h,cpp}`, `AppController` intelligence properties/invokables implemented in
  `IntelligenceController.cpp`, `qml/pages/IntelligencePage.qml` and Main navigation integration.
- `FileByteSource::open(path, snapshotDirectory, token, maxBytes)` overload preserves existing
  callers while enabling project-local disk-backed snapshots, input-size caps and cancellation.


## 1.6.0-dev additions — UEFI, forensics, semantic differential, graph & Ghidra intelligence

- `src/intelligence/UefiIntelligence.{h,cpp}`: structured read-only UEFI volume/module/section/Depex/
  declared boot-stage/vendor-structure intelligence and safe payload selection; optional snapshot
  `uefi` JSON (engine v2; v1/v2 snapshot compatibility).
- `src/intelligence/FirmwareForensics.{h,cpp}`: immutable evidence identities, mutable analyst
  annotations, parsed-metadata/analyst timeline and deterministic JSON/HTML forensic reports
  separating analytical digest, mutable annotations and volatile execution metadata; SQLite schema
  v2 additive migration (`investigations`, `investigation_evidence`, `analyst_annotations`,
  `ghidra_runs`) in `IntelligenceStore`.
- `src/intelligence/FirmwareSemanticDiff.{h,cpp}`: deterministic semantic comparison beyond hashes
  with structural/potential-regression/uncertain classifications and conservative review checks;
  embedded in `FirmwareComparisonResult::semantic` and digests.
- `src/intelligence/IntelligenceGraph.{h,cpp}`: bounded deterministic graph builder/filter/paint-
  compatible layout/JSON/DOT export.
- `src/intelligence/GhidraIntelligence.{h,cpp}`: snapshot hash re-verification, isolated UEFI
  PE32/PE32+ payload orchestration over existing `Ghidra.*` adapter, environment states, timeouts/
  cancellation/cache, interpretation-separated provenance and store persistence.
- `IntelligenceCli` extended (`uefi`, `graph`, `semantic-diff`, `ghidra`, `ghidra-env`, `ghidra-runs`,
  investigation/annotation/timeline/forensic-report); `IntelligenceController`/`AppController`
  extended async jobs/properties; native QML tabs `IntelligenceUefiTab`, `IntelligenceGhidraTab`,
  `IntelligenceForensicsTab`, `IntelligenceGraphTab` plus semantic comparison rendering;
  `SecurityAnalysis` adds `FSI-UEFI-001` and semantic review rule metadata `FSI-SEM-001..007`.
