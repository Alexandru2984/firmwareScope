# Architecture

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
