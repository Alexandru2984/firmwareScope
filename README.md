# FirmwareScope

**Native, offline, read-only firmware analysis studio** built with C++23, Qt 6, Qt Quick/QML and CMake.

FirmwareScope is an original Linux desktop workstation for inspecting untrusted firmware and binary images without flashing, patching or executing them. It combines evidence-based UEFI structure exploration, a virtualized hex viewer, static executable/disassembly inspection, ACPI recognition, integrity review, binary and structural comparison, entropy/string/signature analysis, reproducible exports, persistent projects and optional local-only Ghidra and AI assistance.

> FirmwareScope is under active development. It is not a security certification tool, does not verify vendor signatures and never writes firmware. See [docs/limitations.md](docs/limitations.md).

## Supported platforms

- **Linux**: primary target, built and tested on Linux with GCC 15 and Qt 6.10 in this environment.
- **Windows / macOS**: not implemented. The core byte-source abstraction, CMake layout and Qt Quick UI are designed to be portable; only POSIX file mapping/extraction paths currently exist. No untested portability claims are made.

## Implemented features

| Area | Implemented | Notes |
| --- | --- | --- |
| Binary input engine | Memory-mapped read-only files, bounded memory and slice sources, checked arithmetic, LE/BE readers, SHA-256/SHA-1/MD5, cancellation | SHA-1/MD5 are labelled legacy correlation only |
| Format detection | Raw firmware with embedded FV, UEFI FV, FMP/generic capsules, PE32/PE32+, TE, ELF32/64, ACPI RSDP/table, LZMA candidate | Evidence-based; unknown bytes remain inspectable |
| UEFI parser | FV header/block map/checksum/ext header, FFS files (standard + large header), file checksum/state, common/extended sections, nested sections, compression/GUID-defined sections, free space | LZMA-F86 and unknown GUID processing are recognized as unsupported; LZMA GUID-defined, UEFI standard and Tiano compressed sections decode with bounded decoders (see third-party notices) |
| Firmware Explorer | Lazy flat-visible virtualized tree, expand/collapse, bounded expand-all, search by GUID/type/name/offset/size, type/problem/bookmark filters, breadcrumb, inspector, bookmarks, project notes | Derived/decoded nodes are explicitly labelled |
| Hex viewer | Native painted virtualized read-only view, configurable bytes/row and grouping, mouse/keyboard selection, structural highlights, wildcard/text/UTF-16 search, hit navigation, data inspector, copy actions | No in-place editing |
| Comparison | Raw byte diff with bounded resynchronization; structural UEFI diff with duplicate-GUID pairing, moves, section-level refinement; JSON/CSV/HTML export | Resynchronization is bounded by lookahead; moves are labelled probable |
| Executables / disassembly | Static PE32/PE32+, TE and ELF headers, sections, imports/exports, relocations, debug references, certificate presence; Capstone x86-16/32/64, ARM, Thumb, AArch64 bounded linear disassembly | No PE semantics invented for TE; certificate presence is not verification |
| ACPI Explorer | RSDP, DSDT/SSDT (raw AML only), FADT, MADT, MCFG, SRAT, SLIT, HPET, DMAR summaries, checksums | Embedded discovery requires checksum + plausible fields; AML is never decoded/executed |
| Dependency graph | Static DXE/MM dependency-expression parser, GUID nodes/edges, unresolved references, cycle detection, deterministic layout, native painted graph with zoom/pan/search/filter, SVG/JSON export | PEI depex grammar is unsupported; no execution order inferred |
| Analysis tools | Windowed Shannon entropy + interactive chart, ASCII/UTF-8/UTF-16LE/BE strings, validated/heuristic signature scan, byte statistics/duplicate blocks, hex inspector | High entropy is never reported as proof of encryption |
| Security review | Evidence-based findings with severity, confidence, source region, spec reference, guidance; sorted and filterable | Not a vulnerability report or authenticity claim |
| Reporting | JSON, CSV, self-contained HTML, plain text, pure-C++ PDF; atomic no-clobber writes | PDF uses built-in Latin-1 fonts and documents its limitation |
| Projects | SQLite schema migrations (v1→v2), image SHA-256 references, missing/modified detection, verified relinking, bookmarks, notes, user GUID labels, saved searches, export history, opt-in AI history, manifest export/import | Images are never copied into the database; no silent overwrite |
| Extraction | Full node, payload, decoded payload or selected bytes; sanitized names; collision-safe atomic publication; symlink/path-traversal protection | Never overwrites existing files |
| Ghidra (optional) | Discovery/config, Java/headless validation, isolated app-owned projects, trusted packaged `FirmwareScopeExport.java`, timeout/cancel QProcess lifecycle, structured JSON import, function/call/xref/pseudocode views, analysis comparison | Real Ghidra was not installed in the development environment; lifecycle is verified with a fake headless installation and the report states this honestly |
| Local AI assistant (optional) | Ollama and llama.cpp local API clients, loopback-only endpoints, redirect refusal, streaming/non-streaming, model listing, bounded JSON evidence bundles, prompt-injection containment, `[ev:id]` validation, evidence navigation, optional project persistence | A bounded live request against local Ollama `gemma3:4b` succeeded; mock HTTP integration tests run in CI |
| Localization | English and Romanian `.ts`/`.qm`; dynamic translator reload; `localization:catalog` regression check | All 1,471 catalog messages translated (0 unfinished; local Ollama-assisted, placeholders/newlines validated); native-speaker review recommended |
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
- PDF reports are Latin-1 with built-in Helvetica/Courier fonts; non-Latin glyphs are transliterated/replaced.
- Raw comparison resynchronization is bounded by a 64 KiB lookahead; completely different data is reported in replaced blocks.
- Structural compare operand/export details are conservative and heuristic moves are labelled `probable`.
- No real vendor firmware was available or used; all committed fixtures are synthetic.
- This project has no selected license yet; that decision requires the user's approval.

See [docs/limitations.md](docs/limitations.md) and [docs/implementation-report.md](docs/implementation-report.md).

## Testing

- Catch2: **30 test cases / 2,024 assertions** (unit, malformed-input, integration core).
- Qt Test: **GUI 10 passed**; **AI network 8 passed + 1 optional live test skipped unless `FS_LIVE_OLLAMA=1`**.
- CTest: **32/32 passed** in Debug and Release locally (Qt 6.10.2, offscreen platform).
- GitHub Actions: **success on commit `19ea331`** — [run 50144295884](https://github.com/Alexandru2984/firmwareScope/actions/runs/50144295884): hygiene, Ubuntu 24.04 Qt 6.4.2 debug build/tests/CLI smoke, release build/tests, ASan/UBSan tests, and Clang libFuzzer build + 20 s smoke run all passed. No real Ghidra or real firmware validation is implied.
- Sanitizer, fuzzer and CI details: [docs/testing.md](docs/testing.md).

## Contributions and third-party provenance

See [AGENTS.md](AGENTS.md) for repository rules and [docs/third-party-components.md](docs/third-party-components.md) for dependency licenses. Do not commit proprietary firmware, extracted vendor modules or credentials.
