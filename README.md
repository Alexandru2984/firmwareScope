# FirmwareScope 0.4.0

**Native, offline, read-only firmware analysis and reverse-engineering studio** built with C++23, Qt 6, Qt Quick/QML and CMake.

FirmwareScope inspects untrusted firmware and binary images without flashing, patching, executing or uploading them. It combines UEFI/platform structure exploration, nested decoded ACPI/AML metadata, a virtualized hex viewer, static executable inspection, integrity review, semantic revision comparison, an interactive evidence relationship graph, persistent indexed project knowledge, bounded Ghidra batch workflows, a local evidence-grounded AI assistant with reproducible evaluation, deterministic exports and managed user-space tool verification.

> FirmwareScope is under active development. It is not a security certification tool, never verifies vendor signatures and never writes firmware. See [docs/limitations.md](docs/limitations.md) and [docs/security-model.md](docs/security-model.md).

## Supported platforms and packaging

- **Linux**: built and tested with GCC 15.2 and Qt 6.10.2 locally; CI verifies Ubuntu 24.04 with Qt 6.4.2. Linux distribution metadata includes a `.desktop` entry, original SVG icon, install rules, CPack TGZ archive with SHA-256 checksum and a verified relocatable user-space install.
- **AppStream metadata**: optional generator (`tools/generate_appstream_metainfo.py`) requires the user to supply both a project license and metadata license. No license decision, generated metainfo, signing key, publication, `.deb`, AppImage or Flatpak is included by default.
- **Windows / macOS**: not implemented. Core layers use portable abstractions, but only POSIX file mapping/extraction backends exist. No untested portability claims are made.

## Implemented capabilities

| Area | Implemented in 0.4.0 | Honest boundaries |
| --- | --- | --- |
| Binary engine | Immutable user-space snapshots of input files (unlinked private snapshot mapping) isolated from later source replacement/modification/truncation/rename/delete, path drift detection, configurable page-release strategies (`adaptive`/`off`/`aggressive`), checked arithmetic, streaming hashes without full-image copies, cancellation | Snapshot copy adds open latency; SHA-1/MD5 are legacy correlation only; source path drift is reported rather than rewriting the snapshot |
| Format and structure discovery | UEFI FV/FFS/sections, header-inclusive capsules/FMP, vendor capsule embedded FV scan, nested decoded streams, AMD ZLIB GUID decoding, raw FREEFORM payloads, exact RAW section streams, PE32/PE32+/TE/ELF, ACPI summaries plus bounded derived-stream ACPI discovery with logical/physical provenance and heuristic static AML metadata, Intel flash descriptor/regions, validated Intel microcode, documented AMD common/version-dependent directory parsing with Fletcher32 and raw observations, evidence-based PEI/DXE/SMM/MM module roles | LZMA-F86 and unknown GUID processing remain unsupported; AML is never executed or fully decompiled (heuristic byte-scan metadata only); AMD entries are raw observations, not vendor-semantic decoding; microcode scan is bounded to 64 MiB |
| Firmware Explorer | Virtualized lazy tree, filters/search, module roles, original/derived provenance, bookmarks/notes, tree context menu, auto-scroll and keyboard navigation; separate platform structures model | Unsupported/vendor payloads are explicitly marked, never guessed |
| Hex Viewer | Native painted virtualized viewer, wildcard/text/UTF-16 search, highlights, data inspector, copy actions, read-only | No editing |
| Executables / disassembly | Expanded PE/TE/ELF metadata, explicit parseStatus, imports/exports/forwarders/relocations/segments, 1,024 executable discovery cap, Capstone bounded linear disassembly | LIEF 1.0.0 was cross-check only, not bundled; certificate presence is not verification |
| Semantic comparison | Raw byte diff, structural UEFI diff with duplicate GUID pairing, nested/decoded refinement, padding/compression/relocation/executable classifications, string-set diff, Ghidra function matching, confidence labels, side-by-side structural/raw hex context, deterministic JSON/HTML `comparison-report.v2` and CSV structural export, comparison history in projects | Matching heuristics are labeled; hashes alone never imply semantic equivalence |
| Persistent knowledge layer | SQLite schema v4 migrations, indexed bounded `knowledge` entities, unified search/pagination, analysis history, artifact version history, bounded analysis cache/pruning, reusable profiles, comparison history, backup/restore, evidence navigation, no binary payload storage | Only metadata/search text is indexed; extraction remains bounded; manifests exclude bytes/cache/AI text |
| Projects | v1→v2→v3→v4 migrations, SHA-256 references/verify/relink, bookmarks/notes/GUID labels/saved searches, export history, opt-in project AI history, manifest v2 with v1 import, consistent SQLite backup/restore, GUI prune/backup/restore actions | Images are never copied into SQLite; no silent overwrite |
| Local AI assistant | Loopback-only Ollama and llama.cpp/OpenAI-compatible clients, model discovery/selection, streaming/non-streaming, deterministic pre-generation evidence retrieval, typed evidence and previews, multi-turn project-scoped history, module/cross-module/revision summary scopes, citation validation/navigation, reproducible benign synthetic evaluation dataset with citation/factual/unsupported-assertion/latency metrics and JSON reports, EN/RO prompts | No tools or firmware upload; model output is untrusted; live Ollama `gemma3:4b` basic/semantic/evaluation runs measured locally; no `llama-server` binary is installed, so its live path remains mock-verified only |
| Optional Ghidra | **Real Ghidra 12.2/JDK 25 headless acceptance (96 assertions)**, explicit batch workflow with bounded concurrency, pause/resume, cancellation, profiles, validated cache and cache invalidation, isolated runtime/project storage, portable installer helper with manifest/registry checksums and offline managed-tool verification, policy (10.4+; Java 17/21/25), mapping status and explorers | Ghidra 10.4/11.x paths tested with fake installs only; interactive Ghidra GUI launch not physically verified; batch app integration is library/workflow tested rather than a full multi-module GUI run |
| ACPI / relationships / dependency graph | Raw and derived-stream ACPI discovery with checksums, provenance and heuristic AML metadata; static DXE/MM dependency expressions; native painted interactive relationship graph with progressive expansion, bounds, search/filter, zoom/pan/selection, confirmed versus dashed inferred/tool edges, accessible text list, revision/annotation/ACPI/GUID/import/Ghidra relationships | AML never executed/decompiled; physical addresses never dereferenced; relationship graph is bounded and capped with explicit truncation; no vendor identity guessing |
| Analysis / review / reports | Entropy chart, strings, signatures, byte statistics, evidence-based findings, JSON/CSV/HTML/TXT/PDF reports with in-app bounded preview, no-clobber atomic writes; repeatable performance campaign harness with repeats/percentiles, warm/cold, CPU/fault/I/O/heap/residency/FD/DB metrics, real-image read-only benchmark mode | Heuristic findings clearly labeled; not vulnerability certification; cold-cache disk behavior depends on filesystem (project-local ext4 synthetic fixtures measured; vendor images read from `/tmp` tmpfs show no block I/O) |
| Security/safety | Checked bounds/overflow/depth/node/decompression budgets, safe extraction (no symlink/traversal/overwrite), hostiler-input tests, property tests and expanded fuzzing | Official ASUS 303/317 validated locally read-only without committing vendor bytes; structural parity is not authenticity verification |
| Localization | English and Romanian catalog covering current QML `qsTr` plus `trApp`/`trDoc`/`trText`/`trTool`/`tr` and translate calls: **2,657/2,657 messages translated (0 unfinished)**, placeholder/newline validation and untranslated-source regression gate | Much of the catalog is machine-assisted/drafted and lacks native-speaker review; PDF uses built-in Latin-1 fonts |
| UI workspace | Multi-image tabs; session investigation timeline; recent knowledge search history and persistent saved queries; filterable bounded job history; report preview; named persisted layout presets; resizable panels; keyboard shortcuts/F1 shortcut reference; side-by-side structural/hex and Ghidra pseudocode comparison; accessible controls and empty/error states | Multiple concurrently open projects are not implemented (one project plus multi-image tabs); timeline is session-local and excluded from manifests; physical desktop/screen-reader verification remains manual (`docs/accessibility.md`) |
| Distribution diagnostics / tools | `firmwareScope doctor [--json]` with managed-tool scan, relocatable install verification, optional license-gated AppStream metadata, CPack checksum/dependencies/troubleshooting docs, user-space manifest+registry for managed tools with SHA-256 verification and missing/modified/incompatible/unmanaged detection | Licensing/publication remains user-controlled; system packages, sudo and shell startup are never modified |

## Build and test

```sh
cmake --preset debug
cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure

cmake --preset release
cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure

# Diagnostics
./build/release/firmwareScope doctor --json
```

With project-local extracted dependencies: pass `FIRMWARESCOPE_DEPENDENCY_PREFIX`, `CMAKE_PREFIX_PATH` and `QT_ADDITIONAL_PACKAGES_PREFIX_PATH`. Full details are in [docs/building.md](docs/building.md).

## Linux packaging and distribution

```sh
cmake --build --preset release
tools/package_linux.sh build/release /tmp/opencode/firmwareScope-artifacts
# archive and SHA-256 checksum are written under /tmp/opencode/firmwareScope-artifacts
cmake --install build/release --prefix "$HOME/.local"   # no root
```

The archive contains `usr/bin/firmwareScope`, the desktop entry, original SVG icon, README/CHANGELOG/limitations/third-party notices and EDK2 BSD-2-Clause-Patent license text. `packaging/relocatable` CTest installs into a temporary prefix, moves it and runs version/doctor checks.

AppStream metadata is generated only with explicit user licensing choices:

```sh
python3 tools/generate_appstream_metainfo.py \
  --project-license "<SPDX project license>" --metadata-license "<SPDX metadata license>" \
  --version 0.4.0 --output build/org.firmwarescope.FirmwareScope.metainfo.xml
# or configure with -DFIRMWARESCOPE_PROJECT_LICENSE=... -DFIRMWARESCOPE_METADATA_LICENSE=...
```

No license decision, signing key or publication is included. See [packaging/linux/README.md](packaging/linux/README.md).

## Optional Ghidra and portable installation

No system packages or automatic downloads occur. `discoverGhidra` checks explicit directories, `GHIDRA_INSTALL_DIR`, `FIRMWARESCOPE_GHIDRA_DIR`, app-data portable install, common `/opt`/home locations, and validates Ghidra version (`10.4+`) and Java requirements (Ghidra 10.x requires Java 17+, Ghidra 11.x requires Java 21+, Ghidra 12.x requires Java 25+). Optional real-tool setup can use the user-approved helper with an official upstream release URL and SHA-256 digest:

```sh
# Do not run unless you explicitly approve downloading the official Ghidra archive and have its checksum.
python3 tools/install_ghidra_portable.py --approve-download \
  --archive-url "<official GitHub release URL>" --sha256 "<official 64-hex SHA-256>"
```

The helper is never run by CI and never uses sudo. **Real Ghidra 12.2 + Temurin JDK 25 headless acceptance passed locally** on benign compiled ELF and PE fixtures (96 assertions, including decompiler output, mappings, cache hit, self-comparison and app-owned runtime isolation). Ghidra 10.4/11.x remain fake-installation compatibility checks. See [docs/ghidra-integration.md](docs/ghidra-integration.md).

## CLI

```sh
firmwareScope image.bin                 # native GUI
firmwareScope inspect image.bin --json
firmwareScope hash image.bin --json
firmwareScope strings image.bin --json
firmwareScope entropy image.bin --json
firmwareScope validate image.bin --json
firmwareScope compare old.bin new.bin --structural --format html --output diff.html
firmwareScope report image.bin --format pdf --output report.pdf
firmwareScope doctor --json
```

Exit codes: `0` success; `2` input open/read failure; `3` parsing/analysis failure or unsupported operation; `4` comparison failure; `5` output write failure; `64` usage error; `130` cancelled by signal. CLI never initializes QML or exercises optional AI/Ghidra/network features.

## Architecture summary

- `src/binary`, `src/core`: bounded sources, checked arithmetic, GUID/hash/format detection, runtime diagnostics.
- `src/firmware`: UEFI parser/decompression/dependency expressions, conservative platform structure scanner.
- `src/acpi`, `src/executables`, `src/analysis`, `src/search`, `src/comparison`, `src/graph`: static inspection, analysis, search, raw/structural/advanced revision comparison and bounded evidence relationship graph.
- `src/knowledge`, `src/guid`, `src/projects`, `src/extraction`, `src/reporting`: indexed metadata/evidence layer, persistence/migrations, safe extraction, deterministic reports.
- `src/ghidra`, `src/ai`, `src/tools`: optional headless/batch adapter, loopback-only assistant with deterministic retrieval and reproducible evaluation, and managed user-space tool registry/verification.
- `src/app`, `qml/`, `src/cli`: native Qt Quick workspace, painted items/models and headless CLI.

See [docs/architecture.md](docs/architecture.md).

## Verification summary (local, 0.4.0)

- **Catch2/CTest**: **65/65 CTest passed** locally in Debug and Release (GUI, AI, localization gate, packaging, tools; offscreen). The opt-in real Ghidra 12.2 acceptance is an explicit gated CTest with `SKIP_RETURN_CODE=77` and is reported as **Skipped** without environment (never as passed/verified); with `FS_REAL_GHIDRA_DIR`/JDK 25 on Release it passed (15.84 s, 96 assertions).
- **Sanitizers/Tsan/fuzz/format**: ASan+UBSan headless **63/63 passed** (real Ghidra gate skipped); local TSan headless excluding only `integration:tst_ai` **61 passed + 1 skipped** out of 62 (includes Ghidra batch/concurrent lifecycle 10/10 repeated runs after POSIX spawn change); fuzz smoke **56,737 runs/21 s**, no findings; clang-format 18 clean on **87** files. CI TSan exclusion narrowed to `integration:tst_ai` only; 0.4.0 CI run passed all six jobs.
- **Ghidra batch and cache**: fake-install lifecycle tests cover bounded concurrency, profile cache keys, cache invalidation, pause/resume, cancellation and per-item done/cached/failed/cancelled/unsupported states.
- **AI evaluation**: deterministic offline rubric/dataset test passed; live local Ollama `gemma3:4b` benign dataset measured 7 cases, 5/7 citation-correct, 5/7 factual-consistent, 1 unsupported assertion, median 2.14 s; report at local `/tmp/opencode/ai-eval-ollama-gemma3.json` (not committed). `llama-server` remains absent, so its live path is mock-verified only.
- **Performance campaign**: repeated warm/cold synthetic runs (32/64/128 MiB, 3 repeats + warmup) and eviction strategy matrix (64 MiB) plus real ASUS G614FM 303 read-only benchmark completed locally; details and honest tmpfs cold-cache limitation are in [docs/performance.md](docs/performance.md).
- **Localization**: **2,657/2,657 Romanian messages completed (0 unfinished)** with placeholder/newline checks and an untranslated-source regression gate scanning QML `qsTr` and C++ `trApp`/`trDoc`/`trText`/`trTool`/`tr`/`translate` calls. Catalog includes machine-assisted drafts and needs native-speaker review.
- **Real ASUS 303/317**: official ASUS downloads with matched SHA-256 (local only, never committed); 8 FVs, 809/812 files, 2,688/2,698 sections; exact UEFITool NE structural parity; 599/602 validated executables; 74 derived ACPI tables discovered on each with provenance and heuristic AML metadata; 0 raw physical tables (raw vendor payloads remain bounded/unsupported). See [docs/firmware-formats.md](docs/firmware-formats.md).
- **Managed tools**: portable installer self-test passes with manifest/registry checksums and preserves unrelated registry entries; C++ offline scan detects ok/incompatible/modified/missing/unmanaged and refuses symlinked roots/registries.
- **Packaging/reproducibility**: CPack `FirmwareScope-0.4.0-Linux-x86_64.tar.gz` (3,118,591 bytes) + SHA-256 verified; extracted binary `FirmwareScope 0.4.0` and `doctor --json` ok/schema 4; relocatable/desktop/AppStream generator/portable installer checks in CTest; reproducible Release A/B hashes `firmwareScope 6110b1ab...bf3ee` and `firmware_workload a93fa5af...76e`; no publication/signing.
- **CI**: GitHub Actions run [50351727246](https://github.com/Alexandru2984/firmwareScope/actions/runs/50351727246) on `ce2a46e` completed **success on all six jobs** (hygiene/format, Debug CTest + CLI smoke, Release CTest + campaign workloads + reproducible build, sanitizers, TSan with only `integration:tst_ai` excluded, 20 s fuzz smoke); only Node.js 20 checkout annotation remains.

## Known limitations and blockers

- Real Ghidra 12.2/JDK 25 headless is verified; Ghidra 10.4/11.x releases were compatibility-tested with fake installs only, and interactive Ghidra GUI/physical display workflows remain unverified. Batch workflow library/tests are verified; a full multi-module GUI acceptance run is not claimed.
- Real ASUS ROG Strix G16 G614FM BIOS 303/317 images were validated read-only from official ASUS downloads (kept local/untracked); structural parity does not authenticate the vendor capsule. ACPI discovery reaches decoded streams (74 tables) but AML inspection is bounded heuristic metadata, not a full namespace/decompilation, and vendor directories are raw observations.
- No `llama-server`: llama.cpp paths remain mock-verified only; local Ollama basic/semantic/evaluation runs were measured locally. Portable llama-server installation/download was not implemented/executed.
- TSan/sanitizer/fuzz/release/CI status for 0.4.0 is recorded in `docs/checkpoint.md` after local execution; any environment limitation is stated rather than suppressed. Qt networking test `tst_ai` remains excluded from TSan due framework reports.
- Romanian catalog includes machine-assisted/drafted translations and lacks native-speaker review. Physical desktop screen-reader/HiDPI testing remains a manual checklist in [docs/accessibility.md](docs/accessibility.md).
- Vendor images in `/tmp` tmpfs cannot demonstrate storage cold-I/O; cold measurements are meaningful only for project-local ext4 synthetic fixtures. No system cache clearing, swap changes, raw devices, GPU wake, sudo or host package changes were performed.
- Multiple simultaneously open projects are not implemented; image tabs are multi-document and layout presets are local. Timeline is session-local and not persisted to manifests.
- No project license selected; AppStream metadata, signing and publication stay under user control.

See [docs/limitations.md](docs/limitations.md), [docs/implementation-report.md](docs/implementation-report.md), [docs/checkpoint.md](docs/checkpoint.md).

## Third-party provenance

See [docs/third-party-components.md](docs/third-party-components.md). No proprietary firmware, vendor code, credentials or extracted vendor modules are committed.
