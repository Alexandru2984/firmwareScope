# FirmwareScope 0.2.0

**Native, offline, read-only firmware analysis and reverse-engineering studio** built with C++23, Qt 6, Qt Quick/QML and CMake.

FirmwareScope inspects untrusted firmware and binary images without flashing, patching, executing or uploading them. It combines UEFI/platform structure exploration, a virtualized hex viewer, static executable and ACPI inspection, integrity review, semantic revision comparison, persistent indexed project knowledge, deterministic exports, optional local AI explanations and optional headless Ghidra import.

> FirmwareScope is under active development. It is not a security certification tool, never verifies vendor signatures and never writes firmware. See [docs/limitations.md](docs/limitations.md) and [docs/security-model.md](docs/security-model.md).

## Supported platforms and packaging

- **Linux**: built and tested with GCC 15.2 and Qt 6.10.2 locally; CI verifies Ubuntu 24.04 with Qt 6.4.2. Linux distribution metadata includes a `.desktop` entry, original SVG icon, install rules, CPack TGZ archive with SHA-256 checksum and a verified relocatable user-space install.
- **AppStream metadata**: optional generator (`tools/generate_appstream_metainfo.py`) requires the user to supply both a project license and metadata license. No license decision, generated metainfo, signing key, publication, `.deb`, AppImage or Flatpak is included by default.
- **Windows / macOS**: not implemented. Core layers use portable abstractions, but only POSIX file mapping/extraction backends exist. No untested portability claims are made.

## Implemented capabilities

| Area | Implemented in 0.2.0 | Honest boundaries |
| --- | --- | --- |
| Binary engine | Read-only mmap/slices/in-memory sources, checked arithmetic, streaming hashes without full-image copies, cancellation | SHA-1/MD5 are legacy correlation only |
| Format and structure discovery | UEFI FV/FFS/sections, capsules/FMP, nested decoded streams, PE32/PE32+/TE/ELF, ACPI summaries, Intel flash descriptor/regions, validated Intel microcode, conservative AMD PSP directory recognition, evidence-based PEI/DXE/SMM/MM module roles | LZMA-F86 and unknown GUID processing remain unsupported; AMD entries are raw observations, not vendor-semantic decoding; microcode scan is bounded to the first 64 MiB |
| Firmware Explorer | Virtualized lazy tree, filters/search, module roles, original/derived provenance, bookmarks/notes, tree context menu, auto-scroll and keyboard navigation; separate platform structures model | Unsupported/vendor payloads are explicitly marked, never guessed |
| Hex Viewer | Native painted virtualized viewer, wildcard/text/UTF-16 search, highlights, data inspector, copy actions, read-only | No editing |
| Executables / disassembly | Expanded PE/TE/ELF metadata, explicit parseStatus, imports/exports/forwarders/relocations/segments, Capstone bounded linear disassembly | LIEF evaluated but not bundled; certificate presence is not verification |
| Semantic comparison | Raw byte diff, structural UEFI diff with duplicate GUID pairing, nested/decoded refinement, padding/compression/relocation/executable classifications, string-set diff, Ghidra function matching, confidence labels, side-by-side structural/raw hex context, deterministic JSON/HTML `comparison-report.v2` and CSV structural export | Matching heuristics are labeled; hashes alone never imply semantic equivalence |
| Persistent knowledge layer | SQLite schema v3 migration, indexed bounded `knowledge` entities (artifact/volume/module/section/string/architecture/function/symbol/xref/finding), unified search/pagination, analysis history, evidence navigation, no binary payload storage | Only metadata/search text is indexed; extraction remains bounded |
| Projects | v1→v2→v3 migrations, SHA-256 references/verify/relink, bookmarks/notes/GUID labels/saved searches, export history, opt-in project AI history, manifest export/import | Images are never copied into SQLite; no silent overwrite |
| Local AI assistant | Loopback-only Ollama and llama.cpp clients, model discovery/selection, streaming/non-streaming, adjustable context/max tokens/temperature/timeout, deterministic pre-generation evidence retrieval, structured locator/address/hash grounding, citations, project-scoped opt-in history, EN/RO prompts, cancellation/partial preservation | No tools or firmware upload; model output is untrusted; live semantic acceptance passed locally with `gemma3:4b`; no `llama-server` available |
| Optional Ghidra | Portable user-space installer helper (explicit approval + SHA-256 required), app-data/env discovery, Ghidra 10.4+/Java compatibility checks, isolated project management/list/remove, artifact/version/parameter cache, structured export/import of functions/symbols/sections/xrefs/decompiler output, mapping status (mapped/unmapped/ambiguous/virtual-tail), searchable function/symbol explorers and hex/tree navigation | Real Ghidra remains unavailable here; fake lifecycle/cache/provenance/mapping tests pass, real script compilation/API compatibility unverified |
| ACPI / dependency graph | Table summaries/detection with checksums; static DXE/MM dependency expressions, unresolved references, cycles, native graph | AML never decoded/executed; physical addresses never dereferenced |
| Analysis / review / reports | Entropy chart, strings, signatures, byte statistics, evidence-based findings, JSON/CSV/HTML/TXT/PDF reports, no-clobber atomic writes | Heuristic findings clearly labeled; not vulnerability certification |
| Security/safety | Checked bounds/overflow/depth/node/decompression budgets, safe extraction (no symlink/traversal/overwrite), hostiler-input tests, property tests and expanded fuzzing | No real vendor firmware validation was possible |
| Localization | English and Romanian catalog: 1,632/1,632 messages translated (0 unfinished), placeholder/newline validation, RO UI smoke reload | Machine-assisted translations lack native-speaker review; PDF uses built-in Latin-1 fonts |
| UI workspace | Resizable/persisted sidebar, inspector and dock widths; keyboard shortcuts; context menus; workspace pages including Knowledge Explorer; accessible controls; empty/error states | Physical desktop/screen-reader verification not performed |
| Distribution diagnostics | `firmwareScope doctor [--json]`, relocatable install verification, optional license-gated AppStream metadata, CPack checksum/dependencies/troubleshooting docs | Licensing/publication remains user-controlled |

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
  --version 0.2.0 --output build/org.firmwarescope.FirmwareScope.metainfo.xml
# or configure with -DFIRMWARESCOPE_PROJECT_LICENSE=... -DFIRMWARESCOPE_METADATA_LICENSE=...
```

No license decision, signing key or publication is included. See [packaging/linux/README.md](packaging/linux/README.md).

## Optional Ghidra and portable installation

No system packages or automatic downloads occur. `discoverGhidra` checks explicit directories, `GHIDRA_INSTALL_DIR`, `FIRMWARESCOPE_GHIDRA_DIR`, app-data portable install, common `/opt`/home locations, and validates Ghidra version (`10.4+`) and Java requirements (Ghidra 10.x requires Java 17+, Ghidra 11.x requires Java 21+). Optional real-tool setup can use the user-approved helper with an official upstream release URL and SHA-256 digest:

```sh
# Do not run unless you explicitly approve downloading the official Ghidra archive and have its checksum.
python3 tools/install_ghidra_portable.py --approve-download \
  --archive-url "<official GitHub release URL>" --sha256 "<official 64-hex SHA-256>"
```

The helper is never run by CI and never uses sudo. Real Ghidra validation remains blocked because no Ghidra installation is available in this environment. See [docs/ghidra-integration.md](docs/ghidra-integration.md).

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
- `src/acpi`, `src/executables`, `src/analysis`, `src/search`, `src/comparison`: static inspection, analysis, search, raw/structural/advanced revision comparison.
- `src/knowledge`, `src/guid`, `src/projects`, `src/extraction`, `src/reporting`: indexed metadata/evidence layer, persistence/migrations, safe extraction, deterministic reports.
- `src/ghidra`, `src/ai`: optional headless adapter and loopback-only local assistant with deterministic evidence retrieval.
- `src/app`, `qml/`, `src/cli`: native Qt Quick workspace, painted items/models and headless CLI.

See [docs/architecture.md](docs/architecture.md).

## Verification summary (local, final 0.2.0 build)

- **Catch2**: **48 test cases / 4,104 assertions passed** in Debug and Release.
- **Qt Test GUI**: **11 test functions passed** including layouts/knowledge/Ghidra mock navigation; offscreen pass also verified at `QT_SCALE_FACTOR=1.5`.
- **Qt Test AI**: **8 passed + 2 optional skipped** normally; with `FS_LIVE_OLLAMA=1 FS_LIVE_OLLAMA_SEMANTIC=1`: **10 passed** (bounded basic request 8 tokens/434 ms; semantic explanation 104 tokens/1.45 s with valid citation and hostile-instruction resistance).
- **CTest**: **55/55 passed** in Debug and Release (48 Catch2 + GUI + AI + localization + packaging metadata/AppStream generator/portable Ghidra installer/relocatable install).
- **ASan+UBSan**: **53/53 passed** headless.
- **TSan**: local **52/52 passed** headless excluding only `integration:tst_ai` (QtNetwork/GLib framework reports); CI excludes `integration:tst_ai|optional Ghidra` (GCC 13 libtsan unsupported fork/exec CHECK in `QProcess` starting `java -version`), while normal CI Debug/Release jobs run both tests. Investigation is recorded in [docs/testing.md](docs/testing.md).
- **Fuzzing**: Clang 21 + local compiler-rt, **11 seeds, 86,003 executions in 21 s**, no findings.
- **Formatting/reproducibility**: all **78** C++/header files clang-format 18-clean; two Release build trees produced byte-identical `firmwareScope` (`5b63e2c2...`) and `firmware_workload` (`fda5883b...`) with `SOURCE_DATE_EPOCH=0`.
- **Performance**: optimized workloads across **32/64/128/256/512 MiB** reduce peak RSS from **408.1 MiB → 284.4 MiB at 128 MiB** (32 MiB: 120.1 → 92.9 MiB) by removing full-image hash copies; heaptrack measured **8.03 MiB peak heap** at 32 MiB. See [docs/performance.md](docs/performance.md).
- **Packaging**: CPack `FirmwareScope-0.2.0-Linux-x86_64.tar.gz` + SHA-256 verified; extracted binary prints `FirmwareScope 0.2.0`, `doctor --json` ok, desktop entry/icon validate, offscreen launch 3 s produced zero output; relocatable install CTest passed.
- **CI**: [run 50316659841](https://github.com/Alexandru2984/firmwareScope/actions/runs/50316659841) succeeded on all six jobs for code commit `8274ff6`: hygiene/clang-format, linux-debug (CTest 55 + CLI doctor smoke), linux-release (CTest 55, 32/64/128/256/512 workloads, reproducible build), sanitizers, TSan (51 tests; QtNetwork/GLib and CI QProcess TSan runtime cases excluded), fuzz-smoke. Earlier run 50315169474 passed 5/6 and exposed the CI GCC13 libtsan QProcess fork/exec CHECK; documented. Final status recorded in [docs/testing.md](docs/testing.md) and [docs/checkpoint.md](docs/checkpoint.md).

## Known limitations and blockers

- No installed Ghidra: real headless project creation, script compilation and API compatibility remain unverified; fake lifecycle/cache/import/comparison tests pass. Portable installer was tested offline with synthetic archives, not downloaded.
- No ASUS ROG Strix G16 G614FM BIOS 303/317 images supplied: no real vendor validation; all fixtures/workloads are synthetic.
- No `llama-server`: llama.cpp paths remain mock-verified only; local Ollama semantic tests passed.
- TSan excludes Qt networking test `tst_ai` due framework/GLib reports (stacks in `libglib-2.0`/QtNetwork/QtCore, not application objects); normal tests cover it.
- No project license selected; AppStream metadata, signage and publication stay under user control.
- Physical display timing, screen-reader operation, multiple filesystems and native dialog behavior across desktops were not physically verified; offscreen GUI and packaging tests are automated.
- Romanian translations are local-model-assisted and need native-speaker review.

See [docs/limitations.md](docs/limitations.md), [docs/implementation-report.md](docs/implementation-report.md), [docs/checkpoint.md](docs/checkpoint.md).

## Third-party provenance

See [docs/third-party-components.md](docs/third-party-components.md). No proprietary firmware, vendor code, credentials or extracted vendor modules are committed.
