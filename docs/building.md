# Building and Development

## Requirements

- Linux with a POSIX filesystem (read-only `mmap`, `openat`, `linkat`).
- CMake ≥ 3.24, Ninja, a C++23 compiler (GCC 13+ or Clang 16+).
- Qt 6 (minimum declared 6.4; verified locally with 6.10.2 and in CI with Ubuntu 24.04 Qt 6.4.2): Core, Gui, Widgets, Qml, Quick, Concurrent, Sql (`QSQLITE` plugin), Network, Test.
- Capstone development files (headers + library; verified locally with 5.0.7, CI uses Ubuntu's `libcapstone-dev`).
- liblzma development files.
- Catch2 v3 if available; otherwise CMake fetches pinned tag `v3.8.1` with FetchContent.
- Optional: Clang + compiler-rt for libFuzzer targets; Java 11+ only for Ghidra installation validation and real Ghidra runs. Java is not required for core/GUI/CLI operation.

Ubuntu 24.04 CI installs: `cmake ninja-build g++ pkg-config qt6-base-dev qt6-declarative-dev qt6-qpa-plugins qml6-module-qtquick qml6-module-qtquick-controls qml6-module-qtquick-layouts qml6-module-qtquick-window qml6-module-qtquick-dialogs qml6-module-qtquick-templates qml6-module-qtqml-workerscript qml6-module-qtquick-shapes libqt6sql6-sqlite libqt6network6 libcapstone-dev liblzma-dev catch2`.

## Project-local dependency prefix (no system modification)

Development machines without system Qt QML/Capstone development packages can pass an extracted prefix. In this environment `qt6-declarative-dev`, `qt6-declarative-dev-tools` and `libcapstone-dev` `.deb` packages were extracted to `/tmp/opencode/qt-dev` (outside the repository and not committed), with Qt runtime libraries symlinked into that prefix. No system package or `sudo` was used.

```sh
cmake --preset debug \
  -DFIRMWARESCOPE_DEPENDENCY_PREFIX=/path/to/extracted/usr \
  -DCMAKE_PREFIX_PATH=/path/to/extracted/usr \
  -DQT_ADDITIONAL_PACKAGES_PREFIX_PATH=/path/to/extracted/usr
cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure
```

CMake looks for Capstone under `FIRMWARESCOPE_DEPENDENCY_PREFIX` first. If Qt QML is in a non-system prefix, both `CMAKE_PREFIX_PATH` and `QT_ADDITIONAL_PACKAGES_PREFIX_PATH` are needed so `Qt6Qml`/`Qt6Quick` resolve.

## Presets

| Preset | Purpose |
| --- | --- |
| `debug` | Debug GUI + CLI + tests |
| `release` | Release GUI + CLI + tests |
| `cli-only` | Headless CLI + core/network tests (no Qt Quick/GUI sources) |
| `sanitizers` | ASan + UBSan, CLI + core/network tests |
| `fuzzing` | Clang libFuzzer target `fuzz_firmware` (GUI/tests off) |

Build: `cmake --build --preset <name>`. Test: `ctest --preset debug|release|cli-only|sanitizers` (presets set `QT_QPA_PLATFORM=offscreen` and sanitizer options).

## Translations

Source strings use `qsTr`/`QCoreApplication::translate`. Romanian catalog: `translations/firmwareScope_ro.ts`, compiled to `firmwareScope_ro.qm` and embedded under `:/i18n`. Regenerate after source-string changes:

```sh
/usr/lib/qt6/bin/lupdate -locations none -no-obsolete src qml -ts translations/firmwareScope_ro.ts
/usr/lib/qt6/bin/lrelease translations/firmwareScope_ro.ts -qm translations/firmwareScope_ro.qm
```

The Romanian catalog covers all 1,471 extracted messages (0 unfinished, placeholders and newline structure validated by `tools/check_localization.py` / CTest `localization:catalog`). Translations were produced with local Ollama `gemma3:4b` assistance and light terminology cleanup; native-speaker review is recommended before a public release. Untranslated/vanished strings would fall back to English. Application language switching reinstalls the translator and reloads the QML root while keeping open documents.

## Running

```sh
./build/debug/firmwareScope                 # GUI
./build/debug/firmwareScope image.bin       # GUI opening image
./build/debug/firmwareScope --help          # CLI help
QT_QPA_PLATFORM=offscreen ./build/debug/firmwareScope   # headless launch smoke test
```

The GUI links Qt Widgets only for parented native `QFileDialog` instances (transient parent set from the active QML window when available); the interface itself is Qt Quick/QML. CLI commands use `QCoreApplication` and never load QML or Qt Quick.

## Formatting and linting

`.clang-format` defines the repository style (4-space indentation, 4-space access offset, custom brace wrapping: new line for function definitions, attached for control/class blocks, right-aligned pointers/references, no automatic include sorting, no string-literal splitting, unlimited column limit to match existing code). Format C++ sources with `clang-format -i $(find src tests tools -name '*.cpp' -o -name '*.h')`. CI's hygiene job installs Ubuntu's `clang-format` (18.1) and runs `clang-format --dry-run --Werror`; the repository was formatted with clang-format 18 and verified locally with 18 and 21. QML files are reviewed manually and checked by the GUI QML warning gate.

## Packaging and distribution metadata

`packaging/linux/` contains the `.desktop` entry, original SVG icon and packaging/dependency/manual-acceptance notes. `cmake --build --preset release` builds the GUI/CLI; `cpack --config build/release/CPackConfig.cmake -G TGZ -B /tmp/opencode/pkg-artifacts` produces the archive and `.sha256` checksum (or run `tools/package_linux.sh`). `ctest` includes `packaging:metadata` and `localization:catalog` Python checks. No project license, signing key or publication workflow is included. See [packaging/linux/README.md](../packaging/linux/README.md).
