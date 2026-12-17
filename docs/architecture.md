# Architecture

FirmwareScope separates GUI-independent parsing/analysis from the native Qt Quick presentation. Core modules are compiled into `firmware_core`; the CLI and GUI both link the same library. No parser or analysis service depends on QML.

## Layers

| Layer | Code | Responsibility |
| --- | --- | --- |
| Binary data access | `src/binary`, `src/core` | `ByteSource` abstraction (`FileByteSource` read-only `mmap`, `VectorByteSource`, `SliceByteSource`), checked arithmetic, endian readers, `Guid`, SHA-256/SHA-1/MD5, format detection |
| Firmware parsers | `src/firmware` | Defensive UEFI FV/FFS/section parser, bounded LZMA GUID-defined decoding, static DXE/MM dependency-expression parser |
| Specialized parsers | `src/acpi`, `src/executables` | ACPI recognition/summaries; PE32/PE32+/TE/ELF inspection; Capstone disassembly |
| Analysis | `src/analysis`, `src/search`, `src/comparison` | Entropy, strings, signature scan, statistics, hex inspection, evidence-based findings, bounded byte search, raw and structural comparison |
| State/services | `src/projects`, `src/guid`, `src/extraction`, `src/reporting` | SQLite project store with migrations, built-in/user GUID labels, safe extraction, JSON/CSV/HTML/TXT/PDF reports |
| Optional integrations | `src/ghidra`, `src/ai` | Headless Ghidra discovery/process/JSON import/comparison; loopback-only Ollama/llama.cpp clients and bounded evidence-context builder |
| Presentation | `src/app`, `qml/`, `src/cli` | Qt models/controllers, painted hex/entropy/graph items, QML pages/components, headless CLI |

## Data flow

1. `FileByteSource::open` maps the file read-only. A short probe prefix is validated by `detectFormat` (structure checks, not just magic bytes).
2. `parseFirmware` walks validated volumes/files/sections with explicit depth, node, file and decompression budgets. Original and derived/decoded streams are separate `ByteSource` objects. Each node records physical anchor, stream offset, size, header size, GUID, attributes, integrity, warnings and provenance.
3. Baseline loading (background `JobManager` worker): SHA-256, structural parse, ACPI scan, executable discovery and evidence-based review. Additional analyses (strings, entropy, signatures, statistics) run only when requested.
4. `ImageDocument` owns the immutable parse result and per-image models/results. `AppController` owns tabs, inspector state, comparison state, project store, job manager, Ghidra workflow and AI client.
5. QML binds to explicit controller/document properties and virtualized `QAbstractItemModel`s. Heavily repeated painting (hex rows, entropy curve, module graph) is done by native `QQuickPaintedItem` subclasses; no QML item is created per byte or parsed node.

## Ownership and threading

- Core results are value types or immutable `std::shared_ptr<const ByteSource>`/`std::shared_ptr<ImageDocument::image_>` graphs.
- `JobManager` runs worker lambdas through `QtConcurrent::run`. Workers never touch QObjects; completion/progress callbacks are marshalled to the GUI thread via `QMetaObject::invokeMethod(..., Qt::QueuedConnection)`.
- Success callbacks use `QPointer<ImageDocument>` and check `closed`; cancelled/superseded jobs do not apply results. Comparison jobs use a generation counter. Closing an image or project cancels matching job tags. Shutdown cancels and waits for worker futures.
- SQLite access stays on the controller thread; background workers do not use `QSqlDatabase` connections.

## Persistence

Project files are SQLite databases with `PRAGMA user_version`, WAL journaling, foreign keys, busy timeout and transactional writes. Schema v1 creates images/bookmarks/notes/GUID labels/saved searches/AI messages; v2 adds export history. `createNew`/import use exclusive creation and never overwrite an existing path. Imported manifests are size-capped (16 MiB), schema-checked and applied in one transaction with cleanup on failure.

## Safety boundaries

All parsers accept `CancellationToken`, use checked offsets and clamp/flag truncated structures. See `docs/security-model.md` for the full threat model.
