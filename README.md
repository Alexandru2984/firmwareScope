# FirmwareScope

**Native, offline, read-only firmware analysis studio** built with C++23, Qt 6, Qt Quick/QML and CMake.

FirmwareScope is an original Linux desktop workstation for inspecting untrusted firmware and binary images without flashing, patching or executing them. It combines evidence-based UEFI structure exploration, a virtualized hex viewer, static executable/disassembly inspection, ACPI recognition, integrity review, binary and structural comparison, entropy/string/signature analysis, reproducible exports, persistent projects and optional local-only Ghidra and AI assistance.

> FirmwareScope is under active development. It is not a security certification tool, does not verify vendor signatures and never writes firmware. See [docs/limitations.md](docs/limitations.md).

## Supported platforms

- **Linux**: primary target, built and tested on Linux with GCC 15 and Qt 6.10 in this environment; CI also verifies Ubuntu 24.04 Qt 6.4.2. Linux packaging metadata, `.desktop` entry, original SVG icon and CPack TGZ + SHA-256 output are provided under `packaging/linux/`.
- **Windows / macOS**: not implemented. The core byte-source abstraction, CMake layout and Qt Quick UI are designed to be portable; only POSIX file mapping/extraction paths currently exist. No untested portability claims are made.

## Implemented features

| Area | Implemented | Notes |
| --- | --- | --- |
| Binary input engine | Memory-mapped read-only files, bounded memory and slice sources, checked arithmetic, LE/BE readers, SHA-256/SHA-1/MD5, cancellation | SHA-1/MD5 are labelled legacy correlation only |
| Format detection | Raw firmware with embedded FV, UEFI FV, FMP/generic capsules, PE32/PE32+, TE, ELF32/64, ACPI RSDP/table, LZMA candidate | Evidence-based; unknown bytes remain inspectable |
| UEFI parser | FV header/block map/checksum/ext header, FFS files (standard + large header), file checksum/state, common/extended sections, nested sections, compression/GUID-defined sections, free space | LZMA-F86 and unknown GUID processing are recognized as unsupported; LZMA GUID-defined, UEFI standard and Tiano compressed sections decode with bounded decoders (see third-party notices) |
| Firmware Explorer | Lazy flat-visible virtualized tree, expand/collapse, bounded expand-all, search by GUID/type/name/offset/size, type/problem/bookmark filters, breadcrumb, inspector, bookmarks, project notes | Derived/decoded nodes are explicitly labelled |
| Hex viewer | Native painted virtualized read-only view, configurable bytes/row and grouping, mouse/keyboard selection, structural highlights, wildcard/text/UTF-16 search, hit navigation, data inspector, copy actions | No in-place editing |
| Comparison | Raw byte diff with bounded resynchronization; structural UEFI diff with duplicate-GUID pairing, recursive nested/decoded section refinement, padding-only/compression-only/relocation-metadata classifications, deterministic JSON/CSV/HTML exports and tree/hex evidence navigation | Does not diff undecoded compressed payloads as structures; moves are probable, not certain |
| Executables / disassembly | Static PE32/PE32+, TE and ELF32/64 headers, sections, segments, imports/exports (hints/forwarders), relocation type histograms, debug references, certificate presence; Capstone x86-16/32/64, ARM, Thumb, AArch64 bounded linear disassembly | Parse status distinguishes unrecognized/malformed/unsupported; certificate presence is not verification; LIEF is evaluated but not integrated |
| ACPI Explorer | RSDP, DSDT/SSDT (raw AML only), FADT, MADT, MCFG, SRAT, SLIT, HPET, DMAR summaries, checksums | Embedded discovery requires checksum + plausible fields; AML is never decoded/executed |
| Dependency graph | Static DXE/MM dependency-expression parser, GUID nodes/edges, unresolved references, cycle detection, deterministic layout, native painted graph with zoom/pan/search/filter, SVG/JSON export | PEI depex grammar is unsupported; no execution order inferred |
| Analysis tools | Windowed Shannon entropy + interactive chart, ASCII/UTF-8/UTF-16LE/BE strings, validated/heuristic signature scan, byte statistics/duplicate blocks, hex inspector | High entropy is never reported as proof of encryption |
| Security review | Evidence-based findings with severity, confidence, source region, spec reference, guidance; sorted and filterable | Not a vulnerability report or authenticity claim |
| Reporting | JSON, CSV, self-contained HTML, plain text, pure-C++ PDF; atomic no-clobber writes | PDF uses built-in Latin-1 fonts and documents its limitation |
| Projects | SQLite schema migrations (v1→v2), image SHA-256 references, missing/modified detection, verified relinking, bookmarks, notes, user GUID labels, saved searches, export history (reports, structural comparisons, dependency graphs, manifests), opt-in AI history, manifest export/import | Images are never copied into the database; no silent overwrite |
| Extraction | Full node, payload, decoded payload or selected bytes; sanitized names; collision-safe atomic publication; symlink/path-traversal protection | Never overwrites existing files |
| Ghidra (optional) | Discovery/config, Java/headless validation, isolated app-owned projects, trusted packaged `FirmwareScopeExport.java`, timeout/cancel QProcess lifecycle, structured JSON import, function/call/xref/pseudocode views, analysis comparison | Real Ghidra was not installed in the development environment; lifecycle is verified with a fake headless installation and the report states this honestly |
| Local AI assistant (optional) | Editable loopback provider endpoint/model/timeout/context/max-token/temperature/streaming settings; Ollama and llama.cpp local API clients, redirect refusal, bounded streaming/non-streaming, model listing with error states, bounded JSON evidence bundles carrying artifact SHA-256/offsets, prompt-injection containment, `[ev:id]` validation/navigation, partial-text preservation on cancellation, optional project persistence | Mock HTTP tests plus bounded live Ollama `gemma3:4b` request succeeded; no remote upload or tool execution |
| Localization | English and Romanian `.ts`/`.qm`; dynamic translator reload; `localization:catalog` regression check | All 1,471 catalog messages translated (0 unfinished; local Ollama-assisted, placeholders/newlines validated); native-speaker review recommended |
| Linux packaging | `.desktop` entry, original SVG icon, CPack TGZ archive with SHA-256 checksum, install rules/docs/EDK2 license notice, dependency and manual acceptance guide | No AppStream metainfo (pending metadata/project license), signing, publication, `.deb`/AppImage; project license not selected |
| CLI | `inspect`, `hash`, `strings`, `entropy`, `validate`, `compare`, `report` with `--json`, documented exit codes | Uses the same core engine without GUI initialization |

## Screenshots

No genuine screenshots are committed yet. The QML interface is exercised by automated offscreen GUI tests, but no fabricated mockup images are included.

## Technology stack

- **C++23**, CMake ≥ 3.24, Ninja
- **Qt 6.10** locally (minimum declared 6.4): Core, Gui, Widgets (native file dialogs), Qml, Quick, Concurrent, Sql (SQLite), Network; Qt Test
- **Catch2 v3.8.1** (fetched via CMake if not installed)
- **Capstone 5.0.7** (extracted project-local development package locally; Ubuntu package in CI)
- **liblzma 5.8.3**
- SQLite through the Qt `QSQLITE` driver
- No Electron, Chromium, WebView, JavaScript framework, HTTP backend server, Python runtime or microservice is used.

## Build

System dependencies on Ubuntu 24.04+ are listed in `.github/workflows/ci.yml` (`qt6-base-dev`, `qt6-declarative-dev`, QML Quick modules, `libqt6sql6-sqlite`, `libcapstone-dev`, `liblzma-dev`, `catch2`, Qt Test, Qt Network).

```sh
cmake --preset debug
cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure

cmake --preset release
cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure
```

When development headers are extracted outside the system paths, pass a local prefix:

```sh
cmake --preset debug \
  -DFIRMWARESCOPE_DEPENDENCY_PREFIX=/path/to/extracted/usr \
  -DCMAKE_PREFIX_PATH=/path/to/extracted/usr \
  -DQT_ADDITIONAL_PACKAGES_PREFIX_PATH=/path/to/extracted/usr
```

Headless CLI-only build: `cmake --preset cli-only && cmake --build --preset cli-only`. ASan/UBSan core build: `cmake --preset sanitizers && cmake --build --preset sanitizers && ctest --preset sanitizers`. Fuzzers require Clang: `cmake --preset fuzzing && cmake --build --preset fuzzing`.

See [docs/building.md](docs/building.md) for details and system-package notes. No system packages were installed or modified during development; missing Qt QML/Capstone development files were extracted under `/tmp/opencode` for local verification only.

## Packaging and distribution metadata

Linux metadata lives in [`packaging/linux/`](packaging/linux/README.md): desktop entry, original vector icon, dependency/optional-tool notes and a manual acceptance checklist. CPack creates a reproducible-style binary archive and SHA-256 checksum without root, installation or publication:

```sh
cmake --build --preset release
tools/package_linux.sh build/release /tmp/opencode/firmwareScope-artifacts
# or: cpack --config build/release/CPackConfig.cmake -G TGZ -B /tmp/opencode/firmwareScope-artifacts
```

The archive contains `usr/bin/firmwareScope`, the desktop entry/icon, README/CHANGELOG/limitations/third-party notices and the EDK2 BSD-2-Clause-Patent license text. User-local install without root: `cmake --install build/release --prefix "$HOME/.local"`. CPack emits `FirmwareScope-0.1.0-Linux-<arch>.tar.gz.sha256`; verify with `sha256sum -c`. `tools/check_packaging.py` validates the committed metadata in CTest. No signing keys, publication, AppStream metadata or project license decision are included.

## CLI examples

```sh
firmwareScope image.bin                       # launch GUI and open image (or just `firmwareScope`)
firmwareScope inspect image.bin
firmwareScope inspect image.bin --json
firmwareScope hash image.bin --json
firmwareScope strings image.bin --min 6 --json
firmwareScope entropy image.bin --window-size 4096 --json
firmwareScope validate image.bin
firmwareScope compare old.bin new.bin --json
firmwareScope compare old.bin new.bin --structural --format html --output diff.html
firmwareScope report image.bin --format html --output report.html
firmwareScope report image.bin --format pdf --output report.pdf
```

Exit codes: `0` success; `2` input open/read failure; `3` parsing/analysis failure or unsupported operation; `4` comparison failure; `5` output write failure (including refusing to overwrite without `--force`); `64` usage error; `130` cancelled by signal. JSON reports use stable schema identifiers such as `firmwarescope.report.v1`, `firmwarescope.cli.inspect.v1`, `firmwarescope.structural-comparison.v1`.

## Architecture overview

- `src/binary`, `src/core` — read-only byte sources, checked arithmetic, endian readers, GUIDs/hashes, format detection.
- `src/firmware` — UEFI FV/FFS/section parser, bounded liblzma decoding, dependency-expression parser.
- `src/acpi`, `src/executables` — ACPI recognition/summary parsers; PE/TE/ELF inspection; Capstone disassembly.
- `src/analysis`, `src/search`, `src/comparison` — entropy, strings, signatures, statistics, findings, wildcard search, raw/structural comparison.
- `src/guid`, `src/projects`, `src/extraction`, `src/reporting` — GUID labels, SQLite persistence/migrations, safe extraction, report renderers (including pure-C++ PDF).
- `src/ghidra`, `src/ai` — optional headless Ghidra adapter and loopback-only AI provider clients/context builder.
- `src/app`, `qml/` — C++ Qt models/controllers/painted items and QML presentation.
- `src/cli`, `tests/`, `resources/`, `docs/`.

Core parsers and analysis do not depend on the GUI. Parsing identifiers, offsets and raw bytes remain distinct from derived/decoded streams.

## Safety model (summary)

- Read-only files only; no flashing, SPI, `/dev/mem`, raw block devices, NVRAM, boot configuration, kernel modules or privilege requests.
- Firmware bytes, extracted strings, AML, decompiled text and model output are treated as untrusted data and never executed.
- Checked arithmetic and bounds checks precede every read; recursion, node counts, file counts, decompression output/ratio and disassembly are bounded.
- Extraction rejects traversal, unsafe/reserved names, symlinked destination roots, existing targets and partial publication.
- AI endpoints are loopback-only, proxies are disabled, redirects are refused and context is bounded/JSON-escaped with `trust="untrusted_data"`.
- Ghidra scripts are packaged with the application and written to an application-owned directory; no shell is used.

Full details: [docs/security-model.md](docs/security-model.md), [docs/limitations.md](docs/limitations.md).

## Known limitations

- LZMA-F86, unsupported compression types and unknown GUID-defined processing are recognized but not decoded. UEFI standard and Tiano decoding use a bounded adaptation of EDK2's BSD-2-Clause-Patent implementation (`third_party/edk2/`); LZMA GUID sections use liblzma.
- ACPI AML is not decoded; RSDT/XSDT physical addresses are not dereferenced.
- Signatures/trust chains are never verified; a certificate table is only reported as present.
- Ghidra was not installed in the development environment; real Ghidra runs are unverified (mock lifecycle tests pass).
- Romanian catalog covers all 1,471 current messages; translations are local-model-assisted and have not received full native-speaker review. PDF uses Latin-1 built-in fonts.
- Linux package metadata includes CPack TGZ + SHA-256 checksum, desktop entry and original SVG icon; no AppStream metadata, `.deb`/AppImage, signing/publication pipeline or project license decision yet.
- TSan excludes the networking (`tst_ai`) and Ghidra fork/QProcess tests for documented external/runtime reasons; no real Ghidra, no real `llama-server`, no live vendor firmware validation; LIEF is evaluated but not integrated.
- PDF reports are Latin-1 with built-in Helvetica/Courier fonts; non-Latin glyphs are transliterated/replaced.
- Raw comparison resynchronization is bounded by a 64 KiB lookahead; completely different data is reported in replaced blocks.
- Structural compare operand/export details are conservative and heuristic moves are labelled `probable`.
- No real vendor firmware was available or used; all committed fixtures are synthetic.
- This project has no selected license yet; that decision requires the user's approval.

See [docs/limitations.md](docs/limitations.md) and [docs/implementation-report.md](docs/implementation-report.md).

## Testing and reliability

- Catch2: **32 test cases / 2,297 assertions passed** (unit, malformed-input, semantic comparison, decompression, project integrity and integration core).
- Qt Test: **GUI 11 passed** (including tree auto-scroll/keyboard/navigation, comparison evidence navigation, concurrent 32 MiB responsiveness and Romanian reload); **AI network 8 passed + 1 optional live test skipped unless `FS_LIVE_OLLAMA=1`** (live `gemma3:4b` run passed in 6.3 s).
- CTest: **36/36 passed** in Debug and Release locally (Qt 6.10.2, offscreen platform; includes `localization:catalog` and `packaging:metadata`); Gui tests also pass with `QT_SCALE_FACTOR=1.5`.
- Sanitizers and race checks: **ASan/UBSan 35/35 passed** headless; **TSan 33/33 passed** for the headless subset excluding `tst_ai` (external GLib eventfd race under Qt networking) and the Ghidra fork/QProcess lifecycle test (TSan runtime limitation). Normal Debug/Release jobs run both.
- Fuzzing: Clang 21 + local extracted compiler-rt built `fuzz_firmware`; a bounded run with 9 generated seeds completed **60,124 executions in 16 s** with no findings. CI configures Clang's own libFuzzer smoke with the same corpus generator.
- Formatting/reproducibility: all C++/headers are clang-format 18-clean; two Release build directories produced byte-identical `firmwareScope` and `firmware_workload` binaries with normalized path prefixes and `SOURCE_DATE_EPOCH=0`.
- Automated performance/reliability harness: 32/64/128 MiB synthetic FV workloads measure parse/search/raw+structural compare time, RSS, SQLite growth and descriptor counts; see [docs/performance.md](docs/performance.md).
- GitHub Actions: **[run 50303461592](https://github.com/Alexandru2984/firmwareScope/actions/runs/50303461592) succeeded** on commit `b092a7d` across all six jobs: hygiene with clang-format, Qt 6.4.2 debug tests/CLI smoke, release tests/workloads/reproducible-build check, ASan/UBSan sanitizers, TSan subset and Clang libFuzzer corpus smoke. No real Ghidra or real vendor firmware validation is implied.
- CI results and caveats: [docs/testing.md](docs/testing.md).

## Contributions and third-party provenance

See [AGENTS.md](AGENTS.md) for repository rules and [docs/third-party-components.md](docs/third-party-components.md) for dependency licenses. Do not commit proprietary firmware, extracted vendor modules or credentials.
