# Architecture

FirmwareScope separates GUI-independent parsing/analysis from the native Qt Quick presentation. Core modules compile into `firmware_core`; CLI and GUI link the same library. No parser, comparator, knowledge store or analysis service depends on QML.

## Layers (0.2.0)

| Layer | Code | Responsibility |
| --- | --- | --- |
| Binary/access | `src/binary`, `src/core` | Read-only `ByteSource` (`FileByteSource` mmap, `VectorByteSource`, `SliceByteSource`), checked arithmetic/readers, GUIDs, streaming/bounded hashing without full-image copies, format detection, runtime diagnostics (`Diagnostics`) |
| Firmware parser/scanner | `src/firmware` | Defensive FV/FFS/section/capsule parser, bounded LZMA + EDK2-derived UEFI/Tiano decoding, DXE/MM dependency expressions, evidence-based module roles, `StructureScanner` (Intel descriptor/regions/microcode, conservative AMD PSP signature observations) |
| Specialized parsers | `src/acpi`, `src/executables` | ACPI recognition/summaries; PE32/PE32+/TE/ELF metadata/mapping (`mapRva`/`mapVa` mapping status), Capstone bounded linear disassembly |
| Analysis/search | `src/analysis`, `src/search`, `src/comparison` | Entropy, strings, signatures, statistics, hex inspection, findings, wildcard search, raw/structural comparison, string-set/Ghidra revision composition (`compareRevisions`) |
| Persistence/knowledge | `src/projects`, `src/knowledge`, `src/guid`, `src/extraction`, `src/reporting` | SQLite schema v1→v2→v3 migrations, indexed bounded knowledge entities/search/history, project annotations/AI history/export history, safe no-clobber extraction, deterministic JSON/CSV/HTML/TXT/PDF and revision comparison v2 reports |
| Optional integrations | `src/ghidra`, `src/ai` | Ghidra discovery/compatibility, portable-install helper (external tooling), isolated projects/list/remove, artifact/version/parameter cache, structured import/mapping, analysis comparison; loopback-only Ollama/llama.cpp client, bounded context builder, deterministic evidence retrieval, citation validation |
| Presentation | `src/app`, `qml`, `src/cli` | Qt models/controllers/painted items, resizable/accessible QML workspace, Knowledge/Ghidra/symbol explorers, headless CLI incl. `doctor` |

## Data flow

1. `FileByteSource::open` maps input read-only. `detectFormat` validates structural fields (not a lone magic).
2. Background load job computes SHA-256 streaming directly from mapped spans, parses firmware trees, scans ACPI and platform structures, discovers executables and builds evidence-based review. Worker results are applied on the GUI thread only if the document is still open/current.
3. `ImageDocument` owns the immutable parse result and per-image models/results (tree, ACPI, executables, findings, strings/entropy/signatures/statistics, structures, Ghidra functions/symbols/analyses). `AppController` owns tabs, jobs, comparison state, project store, knowledge workspace, Ghidra and AI workflows.
4. QML binds to explicit properties/virtualized models; high-repeated painting uses native `QQuickPaintedItem` subclasses (hex, entropy chart, dependency graph). No byte/node QML item is created per data element.
5. On-demand analyses run through `JobManager` (`QtConcurrent::run`) with progress/cancel tags; results are rejected after cancellation/closure using `QPointer`, document state and comparison generation counters. Jobs/cleanup cancel and wait on shutdown.
6. Platform structure scanning and UEFI parsing run in workers; structure scanning uses chunked mapped spans to avoid per-position virtual calls.

## Persistence (schema v3)

- SQLite project files use WAL, foreign keys, busy timeout, `PRAGMA user_version`, transactional migrations and bounded inputs. v1: images/bookmarks/notes/GUID labels/saved searches/AI messages. v2: export history. v3: indexed `knowledge` entities (`UNIQUE(image_sha, kind, stable_key)`, indexes on image/kind/name) and `analysis_history`.
- `knowledge` stores only identifiers, names, bounded searchable text and compact JSON metadata/navigation targets — never firmware payloads. `ProjectStore` enforces batch/field/JSON size limits, validates search filters and escapes `LIKE` wildcards, paginates results and rolls back failed batches.
- Knowledge builder (`src/knowledge/Knowledge`) maps parsed nodes, strings, findings, architectures and imported Ghidra results into bounded entities; indexing is incremental upsert and automatically refreshes after project-linked changes. Knowledge Explorer searches the open project and navigates only to currently open images/analyses.
- Project creation/import use exclusive creation and no-overwrite publication/cleanup. Images are referenced by path + SHA-256, never copied into SQLite. AI history is opt-in/project-scoped and excluded from manifests.

## Optional integrations and distribution

- Ghidra: discovery validates Ghidra 10.4+/Java policy; isolated app-owned project/payload/script locations; cache keyed by payload hash/version/parameters/timeout/script hash with symlink/size/schema validation; export schema validated; mappings carry `mapped`/`unmapped`/`ambiguous`/`virtual-tail`. Portable installer requires explicit approval/sha256 and safe archive extraction.
- AI: only loopback endpoints, no proxy/redirect; context is JSON-escaped bounded evidence with `trust=untrusted_data`, artifact SHA-256 and locator/address; deterministic retrieval ranks candidate sections before serialization; citations validated against bundle IDs.
- Comparison: structural recursive pairing/classification, raw resync, string sets and optional Ghidra function matching are composed by `compareRevisions`; deterministic report JSON (`firmwarescope.comparison-report.v2`) and HTML include evidence summary/limitations; methodology v3 avoids semantic-equivalence claims from hashes alone.
- Packaging: GNUInstallDirs install rules, CPack TGZ + SHA-256, desktop/icon/docs/EDK2 notice; optional AppStream generation only with user-provided project/metadata licenses; `doctor` runtime diagnostics; relocatable install verified via temporary move test.

## Safety boundaries

All parsers accept `CancellationToken`, check offsets/sizes with overflow-safe arithmetic and clamp/flag malformed/truncated structures. Decompression enforces input/output/global/ratio/time bounds and rejects non-zero trailing data. No firmware/imported content is executed. Inputs remain read-only and extraction writes only to explicitly selected, symlink-safe/no-clobber destinations. See `docs/security-model.md`.
