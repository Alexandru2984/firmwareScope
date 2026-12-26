# Building and Development

## 1.0.0-rc.3 version, dependency inventory and packaging notes

- Display/package version is `1.0.0-rc.3` while CMake project numeric base remains `1.0.0`;
  `FIRMWARESCOPE_DISPLAY_VERSION` feeds the compile definition, AppStream generator invocation
  and CPack archive name/version. Final `1.0.0` remains withheld until owner/external gates close.
- Dependency set is unchanged from rc.2 (17 curated direct components): no new mandatory or
  bundled dependency. CycloneDX BOM and curated manifest are regenerated for `1.0.0-rc.3`.
- Local verification for rc.3 used `tools/check_reproducible_builds.sh` (executable A/B) and
  `tools/check_reproducible_archives.sh` (CPack TGZ A/B under normalized environment), plus
  extracted package smoke, HardwareScope real interop acceptance and CTest `packaging:relocatable`.
  Exact hashes/checksums are recorded in `docs/checkpoint.md` and `docs/qualification-rc3.md`.

## 1.0.0-rc.2 version, dependency inventory and packaging notes

- Display/package version is `1.0.0-rc.2` while CMake project numeric base remains `1.0.0`; `FIRMWARESCOPE_DISPLAY_VERSION` feeds the compile definition, AppStream generator invocation and CPack archive name/version. Do not promote to final `1.0.0` until owner/external gates in `docs/release-readiness.md` close.
- Optional qualification targets/tools added: `firmware_screenshots` (`tools/NativeScreenshotTool.cpp`) for actual offscreen QML renders with synthetic fixtures; Python runners for endurance, fault injection, HardwareScope interop acceptance, screenshot campaign, Romanian review CSV and reproducible archives. These are not runtime app dependencies.
- Reproducibility is verified in two separate forms: executable A/B via `tools/check_reproducible_builds.sh` (normalized Release trees, identical binaries) and archive A/B via `tools/check_reproducible_archives.sh` (two independent normalized Release trees packaged with CPack under `SOURCE_DATE_EPOCH`, identical TGZ bytes). Archive and binary results are recorded separately in `docs/checkpoint.md`.
- Local dependency prefix for verification can live under `.deps/` (ignored): configure with `-DFIRMWARESCOPE_DEPENDENCY_PREFIX="$PWD/.deps/qt-dev/usr"` and Qt CMake dir hints as documented below. No host package/configuration change or `sudo` is used.
- Runtime prerequisite remains Qt 6.4+ base/declarative/QML modules and system libraries; package is Linux x86_64 CPack TGZ via `tools/package_linux.sh`, checksum emitted/verified, no `.deb`/`.rpm`/Flatpak/AppImage. See `docs/checkpoint.md` for rc.2 archive size/SHA-256 and `docs/qualification-rc2.md` for distribution smoke.


## 1.0.0-rc.1 version, dependency inventory and packaging notes

- Display/package version is `1.0.0-rc.1` while CMake project numeric base remains `1.0.0`; `FIRMWARESCOPE_DISPLAY_VERSION` feeds compile definition, AppStream generator invocation and CPack filename/version. Do not promote to final `1.0.0` until owner/external gates in `docs/release-readiness.md` close.
- No new mandatory dependency. New optional build targets: `firmware_endurance` from `tools/EnduranceWorkload.cpp`; existing `firmware_forensics_workload`; optional Python tools `generate_dependency_inventory.py`, `run_workspace_endurance.py`. Local dependency/Ghidra/iasl/QEMU paths are user-provided and never auto-installed.
- Linux x86_64 package is CPack TGZ via `tools/package_linux.sh`; no `.deb`/`.rpm`/Flatpak/AppImage is implemented or claimed. Use `cmake --install build/release --prefix "$HOME/.local"` for rootless install and manually remove only chosen files if uninstalling; keep user data/backups until verified. Dependency inventory/SBOM: `python3 tools/generate_dependency_inventory.py --output docs/dependency-inventory.cdx.json` (or `--self-test`). See `docs/dependency-inventory.md`, `docs/platform-support.md`, `docs/release-readiness.md`.



## 0.9.0 build/tooling note

No new mandatory build dependency was added for 0.9.0 (existing Qt 6 + SQLite/Capstone/lzma/zlib/zstd/OpenSSL 3 stack suffices). A new optional benchmark executable `firmware_forensics_workload` is built from `tools/ForensicsWorkload.cpp` when `firmware_core` exists; it generates synthetic metadata only in a temporary/caller-provided directory and is invoked by `tools/run_forensics_workload.py`. `tools/run_forensics_cli_acceptance.py` requires Python 3 and local `openssl` CLI only for ephemeral Ed25519 test-key generation. Localization source-coverage checks include new forensics translation helpers/contexts; CI package list and test presets are unchanged. See `docs/testing.md` for sanitizer/fuzz/acceptance commands.

## 0.8.0 dependencies, laboratory tooling and localization note

No new mandatory third-party dependency was added for 0.8.0; the existing Qt 6/SQLite/Capstone/lzma/zlib/zstd/OpenSSL stack builds the static workspace and laboratory core. The optional virtual laboratory additionally discovers local user-space tools at runtime and never downloads/installs them:

- **QEMU** (`qemu-system-x86_64`, locally validated 10.2.1; CI Ubuntu installs `qemu-system-x86`) with QMP support and optional seccomp sandbox. Default acceleration is software emulation (`tcg`); only TCG was exercised locally. QEMU refuses execution as root.
- **OVMF** system package (CI installs `ovmf`; locally validated `ovmf 2025.11-3ubuntu7.4` with 4 MiB `OVMF_CODE_4M.fd`/`OVMF_VARS_4M.fd`). Other copies require explicit workspace build-manifest trust or runtime `--trust-user-firmware --trust-firmware REASON`.
- **MinGW-w64 UEFI lab-app build tools** (`x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-ld`; CI installs `gcc-mingw-w64-x86-64`) for original bundled `lab/uefi` fixtures. Builds are freestanding PE32+ EFI, not EDK II package builds.
- **Optional EDK II OVMF/Shell build workflow**: requires a user-prepared local EDK II source tree with prebuilt BaseTools and a complete host toolchain (gcc/g++/make/python3/nasm/iasl). Register it with `lab source register DIR --workspace WS --commit REV` (Git metadata or a concrete revision for non-Git snapshots), then `lab build --kind ovmf --workspace WS --source DIR --profile debug|release --toolchain GCCNOLTO [--build-shell]`. `iasl` may be supplied via `FIRMWARESCOPE_IASL`/`PATH`; the external EDK II build itself is not downloaded or modified by FirmwareScope. Locally validated with an out-of-repository EDK II snapshot under `/tmp/opencode/edk2-full` and an external `iasl` binary; BaseTools/toolchain preparation and upstream GCC 15 warning workarounds belong to that external tree, not to the repository.
- **Optional ACPICA `iasl`**: existing `--iasl`/`FIRMWARESCOPE_IASL` discovery for static ACPI disassembly, also usable in `lab observe --firmware FILE --iasl PATH` (or `--no-acpi-iasl`).

```sh
# Local laboratory smoke (requires qemu-system-x86_64, trusted system OVMF and MinGW-w64 tools)
build/work/firmwareScope lab tools --json
build/work/firmwareScope lab build --kind lab-app --workspace /tmp/fslab-ws --variant reference --json
build/work/firmwareScope lab profile create --workspace /tmp/fslab-ws --name "OVMF observer" --id ovmf-ref \
  --code /usr/share/OVMF/OVMF_CODE_4M.fd --vars /usr/share/OVMF/OVMF_VARS_4M.fd \
  --variant reference --expected FSLAB:DONE:0 --output /tmp/fslab-ws/profile.json --json
build/work/firmwareScope lab run --workspace /tmp/fslab-ws --profile /tmp/fslab-ws/profile.json --json
python3 tools/run_real_qemu_acceptance.py build/work/firmwareScope
```

CTest registers `integration:real_qemu_acceptance` for non-sanitizer GUI builds on Unix; it exits with code 77 (Skipped) when QEMU, system OVMF or MinGW-w64 tools are absent and runs the real isolated workflow when present. Sanitizer/headless builds exercise lab parsers/unit tests but do not launch real QEMU.

Current Romanian catalog (1.3.0-dev): **8,623 messages** (all finished, 0 unfinished); earlier counts preserved below. 1.2.0-dev catalog: **7,883 messages**. 0.5.0 catalog: **5,380 messages** (all finished, 0 unfinished); `tools/check_localization.py` recognizes generic Qt translation helpers matching `tr[A-Z][A-Za-z0-9_]*` (including `trLab`, `trAppL` and existing research helpers) as well as `tr(...)`, and scans QML `qsTr`/`translate` calls across all source/header files. Placeholder/newline and untranslated-source gates pass. Translations are machine-assisted/drafted and require native-speaker review. Regenerate with `lupdate`/`lrelease` plus helper-context merging as described below and verify with `tools/check_localization.py`.


## 0.7.0 dependencies and localization/catalog note

Required system development libraries are unchanged from 0.6.0 (Qt 6.4+, Capstone, liblzma, zlib, zstd, OpenSSL 3 `libcrypto`). Research/corpus storage uses the existing Qt SQL SQLite driver; no new third-party dependency was added. Current Romanian catalog: **4,761 messages** (all finished, 0 unfinished); `tools/check_localization.py` now recognizes generic Qt translation helpers matching `tr[A-Z][A-Za-z0-9_]*` as well as `tr(...)`, and scans QML `qsTr`/`translate` calls and all new research helper contexts (`trResearch`, `trCorpus`, `trSim`, `trLineage`, `trFsEvo`, `trProv`, `trDossier`, etc.). Placeholder/newline and untranslated-source gates pass. Translations are machine-assisted/drafted and require native-speaker review. Regenerate with:

```sh
/usr/lib/qt6/bin/lupdate -locations none -no-obsolete src qml -ts translations/firmwareScope_ro.ts
/usr/lib/qt6/bin/lrelease translations/firmwareScope_ro.ts -qm translations/firmwareScope_ro.qm
```

Note: `lupdate` does not extract helper-function calls; merge helper-context entries and verify with `tools/check_localization.py` before compiling the `.qm` into the application.


## 0.6.0 dependencies and localization/catalog note

Required system development libraries include OpenSSL 3 `libcrypto` (`libssl-dev` on Ubuntu, `find_package(OpenSSL)`) and Zstandard (`libzstd-dev`, `FirmwareScope::Zstd`) in addition to Qt 6, Capstone, liblzma and zlib. Current Romanian catalog: **3,949 messages** (all finished, 0 unfinished), regenerated after extending `tools/check_localization.py` to cover `trEmbedded/trFs/trExtract/trElf/trEmb/trCrypto/trExec/trDeps/trBundle` plus existing helpers and QML `qsTr`/translate calls. Translations are machine-assisted/drafted and require native-speaker review.

## Historical 0.5.0 localization note

Current Romanian catalog: **3,201 messages** (all finished, 0 unfinished), regenerated/merged after `lupdate` plus helper-context extraction (`trApp/trDoc/trText/trTool/trComp/trSec/trSem/trAml/tr`). `tools/check_localization.py` validates placeholders/newlines and fails on any source string missing from the catalog. Translations are machine-assisted/drafted and require native-speaker review. Regenerate with:

```sh
/usr/lib/qt6/bin/lupdate -locations none -no-obsolete src qml -ts translations/firmwareScope_ro.ts
/usr/lib/qt6/bin/lrelease translations/firmwareScope_ro.ts -qm translations/firmwareScope_ro.qm
```

Note: `lupdate` does not extract the project's helper-function calls (`trApp`, `trComp`, etc.); merge helper-context entries as done for 0.5.0 and verify with `tools/check_localization.py` before compiling the `.qm` into the application.


## Requirements (0.3.0)

- Linux with a POSIX filesystem (`openat`, `linkat`, `fsync`, read-only `mmap`, `madvise`, `posix_fadvise`).
- CMake ≥ 3.24, Ninja, a C++23 compiler (GCC 13+ or Clang 16+).
- Qt 6 (minimum declared 6.4; locally verified 6.10.2, CI Ubuntu 24.04 Qt 6.4.2): Core, Gui, Widgets, Qml, Quick, Concurrent, Sql (`QSQLITE` plugin), Network, Test.
- Capstone development files (verified locally with 5.0.7; Ubuntu package in CI). Set `-DFIRMWARESCOPE_STATIC_CAPSTONE=ON` to link the static library: its shared library name differs between distributions.
- liblzma and zlib development files.
- Catch2 v3 if installed; otherwise CMake fetches pinned tag `v3.8.1` via FetchContent.
- Optional: Clang + compiler-rt for libFuzzer targets; Java 17+/Ghidra 10.x, Java 21+/Ghidra 11.x or **Java 25+/Ghidra 12.x** for optional real Ghidra use; local loopback Ollama or `llama-server` for optional AI; Python 3 for localization/packaging/installer/cross-check self-tests; `desktop-file-validate` and `rsvg-convert` for metadata/icon validation.

Ubuntu 24.04 CI installs: `cmake ninja-build g++ pkg-config qt6-base-dev qt6-declarative-dev qt6-qpa-plugins qml6-module-qtquick qml6-module-qtquick-controls qml6-module-qtquick-layouts qml6-module-qtquick-window qml6-module-qtquick-dialogs qml6-module-qtquick-templates qml6-module-qtqml-workerscript qml6-module-qtquick-shapes libqt6sql6-sqlite libqt6network6 libcapstone-dev liblzma-dev zlib1g-dev catch2 clang clang-format`.

## Project-local dependency prefix (no system modification)

No system packages were installed during local development. Extracted dependencies live under `/tmp/opencode/qt-dev`. Configure with:

```sh
cmake --preset debug \
  -DFIRMWARESCOPE_DEPENDENCY_PREFIX=/path/to/extracted/usr \
  -DCMAKE_PREFIX_PATH=/path/to/extracted/usr \
  -DQT_ADDITIONAL_PACKAGES_PREFIX_PATH=/path/to/extracted/usr
```

For environments without installed Catch2, pass `-DFETCHCONTENT_SOURCE_DIR_CATCH2=/path/to/catch2-src` to reuse a local source tree. Do not run `sudo` or change system packages.

## Build and test

```sh
cmake --preset debug
cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure

cmake --preset release
cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure

# Runtime diagnostics
./build/release/firmwareScope doctor --json
```

Final local tests (0.3.0): Debug/Release CTest **61/61** (real Ghidra test skipped without env; separately **96 assertions** against Ghidra 12.2); Qt GUI **11**; Qt AI **10 passed live**; ASan/UBSan headless **59/59**; local TSan **58/58** excluding documented `integration:tst_ai`; libFuzzer **75,950 runs/21 s** with 11 seeds. See [docs/testing.md](docs/testing.md).

Application version is `0.3.0` (`src/core/Version.h`, `CMakeLists.txt`), platform parser version `0.3.0` (`FirmwareParser.h`), project schema version `4` (`ProjectStore::kSchemaVersion`).

## Formatting and linting

`.clang-format` defines repository style (4-space indentation, 4-space access offset, custom brace wrapping, right-aligned pointers/references, no automatic include sorting, no string literal splitting, unlimited column limit). Format C++ with `clang-format -i $(find src tests tools -name '*.cpp' -o -name '*.h')`. CI hygiene installs Ubuntu's clang-format 18 and enforces `--dry-run --Werror`; all **78** C++/header files are clean locally with clang-format 18 (also output-compatible with 21). QML is checked by the GUI warning gate.

## Localization workflow

```sh
/usr/lib/qt6/bin/lupdate -locations none -no-obsolete src qml -ts translations/firmwareScope_ro.ts
/usr/lib/qt6/bin/lrelease translations/firmwareScope_ro.ts -qm translations/firmwareScope_ro.qm
python3 tools/check_localization.py translations/firmwareScope_ro.ts translations/firmwareScope_ro.qm
```

Current catalog: **1,632 messages** from the pre-0.3 UI, all finished, 0 unfinished; placeholders/newlines validated by CTest `localization:catalog`. New 0.3 user-visible strings use `qsTr`/translation helpers and fall back to English in Romanian until added/translated; regenerate/translate with lupdate/lrelease when updating localization.

## Running

```sh
./build/debug/firmwareScope                  # GUI
./build/debug/firmwareScope image.bin        # GUI opening image
./build/debug/firmwareScope --help           # CLI help
./build/debug/firmwareScope doctor --json    # runtime diagnostics
QT_QPA_PLATFORM=offscreen ./build/debug/firmwareScope   # offscreen startup smoke
```

GUI uses Qt Widgets only for parented native `QFileDialog` helpers (transient parent set from active QML window when available). CLI uses `QCoreApplication` and never loads QML/Quick.

## Distribution, packaging and optional integrations

- Linux metadata lives in `packaging/linux/` (desktop entry, original SVG icon, dependency/optional-tool notes, manual acceptance checklist). `tools/check_packaging.py` validates committed metadata in CTest `packaging:metadata`.
- `cmake --build --preset release` then `tools/package_linux.sh build/release /tmp/opencode/firmwareScope-artifacts` (or `cpack --config build/release/CPackConfig.cmake -G TGZ -B ...`) produces archive + SHA-256 checksum; no root/publication/signing. See `packaging/linux/README.md`.
- Relocatable install test: `tools/check_relocatable_install.sh <build-dir> <source-dir>` (registered as `packaging:relocatable` CTest for non-sanitizer builds).
- Optional AppStream metadata: supply `-DFIRMWARESCOPE_PROJECT_LICENSE=<SPDX> -DFIRMWARESCOPE_METADATA_LICENSE=<SPDX>` or run `tools/generate_appstream_metainfo.py` with both options; omitted unless explicitly supplied. No project license is selected by the repository.
- Optional portable Ghidra: `tools/install_ghidra_portable.py` (explicit user approval + official URL + SHA-256; never run by CI) with offline safety self-test `tools/test_ghidra_portable.py`. See `docs/ghidra-integration.md`.
- Fuzz target: configure with `-DFIRMWARESCOPE_BUILD_FUZZERS=ON` and Clang/compiler-rt; local final build used Clang 21 + project-local extracted compiler-rt (`-resource-dir /tmp/opencode/llvm-rt/resource`) and `tools/make_fuzz_corpus.py`.


### 1.4.0-dev build/package notes

Version/display metadata is `1.4.0-dev`. Build/test commands are unchanged:
`cmake --preset debug && cmake --build --preset debug`, `QT_QPA_PLATFORM=offscreen ctest --preset debug`.
Romanian catalog is now **8,909 complete messages, 0 unfinished** (machine-assisted, native review pending).
Temporary qualification tooling defaults to disk-backed project-local `.artifacts/scratch` with
automatic marker-verified cleanup; `--keep-temp` / `FIRMWARESCOPE_KEEP_TEMP=1` retains debug scratch.

### 1.5.0-dev build/package notes

Version/display metadata is `1.5.0-dev` (CMake `FIRMWARESCOPE_DISPLAY_VERSION`, `src/core/Version.h`,
packaging scripts and packaged smoke checks). Build/test commands are unchanged:
`cmake --preset debug && cmake --build --preset debug`, `QT_QPA_PLATFORM=offscreen ctest --preset debug`.
No new dependency or system package is required; intelligence code uses existing Qt6 Core/Gui/Sql/
Network/Qml/Quick, OpenSSL, liblzma, zlib, zstd and Capstone. Intelligence workspaces/caches default
to project-local `.artifacts/firmwarescope-intelligence` and owned temporary snapshots to
`<workspace>/.artifacts/scratch/intel-*` on disk-backing storage. Romanian catalog extended to
9,470 complete messages, 0 unfinished (machine-assisted; native review pending).


### 1.6.0 build/package notes

The version is set once, by `project(FirmwareScope VERSION …)` in `CMakeLists.txt`. The application,
reports, package name and packaging scripts read it from there. Existing build/test commands are unchanged. No
new dependency or system package is required: UEFI/forensics/graph/semantic/Ghidra-intelligence
code uses existing Qt 6 Core/Gui/Sql/Network/Qml/Quick, OpenSSL, liblzma, zlib, zstd and Capstone.
Optional Ghidra remains an existing explicitly configured local installation. Intelligence
stores/caches default project-local; owned temporary snapshots/payload extraction use
`<workspace>/.artifacts/scratch/intel-*` (Ghidra project storage uses
`<workspace>/.artifacts/ghidra-projects`). Romanian catalog is **10,270 complete messages, 0
unfinished** (machine-assisted; native linguistic review pending); 405-row review CSV generated
under `.artifacts/1.6.0-dev/`.
