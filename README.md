# FirmwareScope 0.3.0

**Native, offline, read-only firmware analysis and reverse-engineering studio** built with C++23, Qt 6, Qt Quick/QML and CMake.

FirmwareScope inspects untrusted firmware and binary images without flashing, patching, executing or uploading them. It combines UEFI/platform structure exploration, a virtualized hex viewer, static executable and ACPI inspection, integrity review, semantic revision comparison, persistent indexed project knowledge, deterministic exports, optional local AI explanations and optional headless Ghidra import.

> FirmwareScope is under active development. It is not a security certification tool, never verifies vendor signatures and never writes firmware. See [docs/limitations.md](docs/limitations.md) and [docs/security-model.md](docs/security-model.md).

## Supported platforms and packaging

- **Linux**: built and tested with GCC 15.2 and Qt 6.10.2 locally; CI verifies Ubuntu 24.04 with Qt 6.4.2. Linux distribution metadata includes a `.desktop` entry, original SVG icon, install rules, CPack TGZ archive with SHA-256 checksum and a verified relocatable user-space install.
- **AppStream metadata**: optional generator (`tools/generate_appstream_metainfo.py`) requires the user to supply both a project license and metadata license. No license decision, generated metainfo, signing key, publication, `.deb`, AppImage or Flatpak is included by default.
- **Windows / macOS**: not implemented. Core layers use portable abstractions, but only POSIX file mapping/extraction backends exist. No untested portability claims are made.

## Implemented capabilities

| Area | Implemented in 0.3.0 | Honest boundaries |
| --- | --- | --- |
| Binary engine | Read-only mmap/slices/in-memory sources, checked arithmetic, streaming hashes without full-image copies, consumptive mapped-page release (`madvise`), cancellation | SHA-1/MD5 are legacy correlation only; page-eviction cost visible on cold disk |
| Format and structure discovery | UEFI FV/FFS/sections, header-inclusive capsules/FMP, vendor capsule embedded FV scan, nested decoded streams, AMD ZLIB GUID decoding, raw FREEFORM payloads, exact RAW section streams, PE32/PE32+/TE/ELF, ACPI summaries, Intel flash descriptor/regions, validated Intel microcode, conservative AMD PSP directory recognition, evidence-based PEI/DXE/SMM/MM module roles | LZMA-F86 and unknown GUID processing remain unsupported; AMD entries are raw observations, not vendor-semantic decoding; microcode scan is bounded to 64 MiB; nested vendor/ACPI tables not parsed by raw ACPI scanner |
| Firmware Explorer | Virtualized lazy tree, filters/search, module roles, original/derived provenance, bookmarks/notes, tree context menu, auto-scroll and keyboard navigation; separate platform structures model | Unsupported/vendor payloads are explicitly marked, never guessed |
| Hex Viewer | Native painted virtualized viewer, wildcard/text/UTF-16 search, highlights, data inspector, copy actions, read-only | No editing |
| Executables / disassembly | Expanded PE/TE/ELF metadata, explicit parseStatus, imports/exports/forwarders/relocations/segments, 1,024 executable discovery cap, Capstone bounded linear disassembly | LIEF 1.0.0 was cross-check only, not bundled; certificate presence is not verification |
| Semantic comparison | Raw byte diff, structural UEFI diff with duplicate GUID pairing, nested/decoded refinement, padding/compression/relocation/executable classifications, string-set diff, Ghidra function matching, confidence labels, side-by-side structural/raw hex context, deterministic JSON/HTML `comparison-report.v2` and CSV structural export, comparison history in projects | Matching heuristics are labeled; hashes alone never imply semantic equivalence |
| Persistent knowledge layer | SQLite schema v4 migrations, indexed bounded `knowledge` entities, unified search/pagination, analysis history, artifact version history, bounded analysis cache/pruning, reusable profiles, comparison history, backup/restore, evidence navigation, no binary payload storage | Only metadata/search text is indexed; extraction remains bounded; manifests exclude bytes/cache/AI text |
| Projects | v1→v2→v3→v4 migrations, SHA-256 references/verify/relink, bookmarks/notes/GUID labels/saved searches, export history, opt-in project AI history, manifest v2 with v1 import, consistent SQLite backup/restore, GUI prune/backup/restore actions | Images are never copied into SQLite; no silent overwrite |
| Local AI assistant | Loopback-only Ollama and llama.cpp clients, model discovery/selection, streaming/non-streaming, adjustable context/max tokens/temperature/timeout, deterministic pre-generation evidence retrieval, typed `evidence_type`/`confidence` and previews, module scope, direct navigation (including Ghidra function selection), citations, project-scoped opt-in history, EN/RO prompts | No tools or firmware upload; model output is untrusted; live basic+typed semantic acceptance passed locally with `gemma3:4b`; no `llama-server` available |
| Optional Ghidra | **Real Ghidra 12.2/JDK 25 headless acceptance on benign ELF/PE fixtures (96 assertions)**, API fixes, isolated runtime HOME/XDG/TMP, portable installer helper, compatibility policy (10.4+; Java 17/21/25), isolated projects/list/remove, cache, export/import, mapping status, searchable explorers/navigation | Ghidra 10.4/11.x paths tested with fake installs only; interactive Ghidra GUI launch not physically verified |
| ACPI / dependency graph | Table summaries/detection with checksums; static DXE/MM dependency expressions, unresolved references, cycles, native graph | AML never decoded/executed; physical addresses never dereferenced; raw ACPI scanner does not reach nested vendor/compressed tables observed in real ASUS images |
| Analysis / review / reports | Entropy chart, strings, signatures, byte statistics, evidence-based findings, JSON/CSV/HTML/TXT/PDF reports, no-clobber atomic writes | Heuristic findings clearly labeled; not vulnerability certification |
| Security/safety | Checked bounds/overflow/depth/node/decompression budgets, safe extraction (no symlink/traversal/overwrite), hostiler-input tests, property tests and expanded fuzzing | Official ASUS 303/317 validated locally read-only without committing vendor bytes; structural parity is not authenticity verification |
| Localization | English and Romanian catalog for pre-0.3 UI: 1,632/1,632 messages translated (0 unfinished), placeholder/newline validation; new 0.3 strings use Qt translation facilities with English fallback | Machine-assisted translations lack native-speaker review; new 0.3 strings not yet in Romanian catalog; PDF uses built-in Latin-1 fonts |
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
  --version 0.3.0 --output build/org.firmwarescope.FirmwareScope.metainfo.xml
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
- `src/acpi`, `src/executables`, `src/analysis`, `src/search`, `src/comparison`: static inspection, analysis, search, raw/structural/advanced revision comparison.
- `src/knowledge`, `src/guid`, `src/projects`, `src/extraction`, `src/reporting`: indexed metadata/evidence layer, persistence/migrations, safe extraction, deterministic reports.
- `src/ghidra`, `src/ai`: optional headless adapter and loopback-only local assistant with deterministic evidence retrieval.
- `src/app`, `qml/`, `src/cli`: native Qt Quick workspace, painted items/models and headless CLI.

See [docs/architecture.md](docs/architecture.md).

## Verification summary (local, final 0.3.0 build)

- **Catch2/CTest**: **61/61 CTest passed** in Debug and Release locally (GUI, AI, localization, packaging; real Ghidra acceptance skipped cleanly without env). Real Ghidra 12.2 opt-in acceptance **96 assertions passed** separately.
- **Qt Test GUI**: **11 test functions passed** including layouts/knowledge/Ghidra mock navigation/module+Ghidra assistant contexts; offscreen pass also verified at `QT_SCALE_FACTOR=1.5`.
- **Qt Test AI**: **8 passed + 2 optional skipped** normally; with `FS_LIVE_OLLAMA=1 FS_LIVE_OLLAMA_SEMANTIC=1`: **10 passed** (bounded basic request 8 tokens; typed semantic explanation 120 tokens/~1.67 s with valid citation, hostile-instruction resistance and fact/interpretation separation).
- **ASan+UBSan**: **59/59 passed** headless.
- **TSan**: local **58/58 passed** headless excluding only `integration:tst_ai` (QtNetwork/GLib framework reports); CI excludes `integration:tst_ai|optional Ghidra` (GCC 13 libtsan unsupported fork/exec CHECK in `QProcess` starting `java -version`), while normal CI Debug/Release jobs run both tests. Investigation is recorded in [docs/testing.md](docs/testing.md).
- **Fuzzing**: Clang 21 + local compiler-rt, **11 seeds, 75,950 executions in 21 s**, no findings.
- **Formatting/reproducibility**: all **79** C++/header files clang-format 18-clean; two Release build trees produced byte-identical `firmwareScope` (`51bf36a0...8ab2`) and `firmware_workload` (`377d940b...7983`) with `SOURCE_DATE_EPOCH=0`.
- **Performance**: mapped-page release cut 512 MiB workload peak RSS from **1,052.4 MiB → ~31.5 MiB** (warm and cold; 32–512 MiB all ~31 MiB), structural time ~6.6 s at 512 MiB. See [docs/performance.md](docs/performance.md).
- **Real ASUS 303/317**: official ASUS downloads with matched SHA-256 (local only, never committed); 8 FVs/809 vs 812 files/2,688 vs 2,698 sections; exact UEFITool NE parity for volumes/files/sections/file GUIDs/section types; 599/602 validated executables; LIEF 1.0.0 cross-check 393 PE files; structural compare 14 added/11 removed/1,152 content-changed; deterministic local reports. See [docs/firmware-formats.md](docs/firmware-formats.md).
- **Packaging**: CPack archive + SHA-256, relocatable install, desktop/icon validation and optional AppStream generator self-test remain green in CTest; no publication/signing.
- **CI**: code commit `63fc857` passed all six jobs in run [50334024958](https://github.com/Alexandru2984/firmwareScope/actions/runs/50334024958) (hygiene/formatting, debug CTest+CLI doctor smoke, release CTest+32–512 MiB workloads+reproducibility, sanitizers, TSan, fuzz smoke). Earlier 0.3 failures were environment issues fixed in repo: old Catch2/CMake `SKIP` exit behavior in the opt-in real-Ghidra test and CI doctor schema assertion 3→4. Final docs-only commit follows the verified code commit.

## Known limitations and blockers

- Real Ghidra 12.2/JDK 25 headless is verified; Ghidra 10.4/11.x releases were compatibility-tested with fake installs only, and interactive Ghidra GUI/physical display workflows remain unverified.
- Real ASUS ROG Strix G16 G614FM BIOS 303/317 images were validated read-only from official ASUS downloads (kept local/untracked); structural parity does not authenticate the vendor capsule, and ACPI tables nested in compressed/vendor payloads are not reached by the raw ACPI scanner.
- No `llama-server`: llama.cpp paths remain mock-verified only; local Ollama basic + typed semantic tests passed.
- TSan excludes Qt networking test `tst_ai` due framework/GLib reports (stacks in `libglib-2.0`/QtNetwork/QtCore, not application objects); normal tests cover it. CI GCC 13 libtsan `QProcess` limitation remains as investigated.
- New 0.3 Romanian translations were not added to the catalog (English fallback); earlier catalog is machine-assisted and needs native-speaker review.
- No project license selected; AppStream metadata, signing and publication stay under user control.
- Physical display timing, screen-reader operation, multiple filesystems and native dialog behavior across desktops were not physically verified; offscreen GUI and packaging tests are automated.

See [docs/limitations.md](docs/limitations.md), [docs/implementation-report.md](docs/implementation-report.md), [docs/checkpoint.md](docs/checkpoint.md).

## Third-party provenance

See [docs/third-party-components.md](docs/third-party-components.md). No proprietary firmware, vendor code, credentials or extracted vendor modules are committed.
