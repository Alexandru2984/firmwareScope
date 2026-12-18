# Implementation Report — FirmwareScope 0.2.0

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
- Final GitHub Actions result: recorded in `docs/testing.md` / `docs/checkpoint.md` after push.
