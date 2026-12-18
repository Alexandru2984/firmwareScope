# Linux Packaging Metadata and Manual Acceptance

This directory contains original Linux desktop metadata for FirmwareScope:

- `org.firmwarescope.FirmwareScope.desktop` — desktop entry installed to `share/applications`.
- `icons/hicolor/scalable/apps/org.firmwarescope.FirmwareScope.svg` — original vector icon installed to the hicolor scalable theme directory. It is drawn with shapes and paths only; no third-party artwork or fonts are embedded.

No project license has been selected. An AppStream metainfo file is intentionally not shipped yet because AppStream requires a metadata/project license declaration; choose a project and metadata license before adding one. No signing keys, publication, repository upload, installer script running as root, or vendor firmware are included.

## Build, stage and package

Runtime/build prerequisites on Ubuntu 24.04 or newer (Qt 6.4+ minimum; local verification used Qt 6.10.2):

- Build: CMake >= 3.24, Ninja, C++23 compiler, pkg-config, Qt 6 development (`qt6-base-dev`, `qt6-declarative-dev`, QML modules `QtQuick`, `QtQuick.Controls`, `QtQuick.Layouts`, `QtQuick.Window`, `QtQuick.Dialogs`, `QtQuick.Templates`, `QtQml.WorkerScript`, `QtQuick.Shapes`), `libqt6sql6-sqlite`, `libqt6network6`, Capstone (`libcapstone-dev`), liblzma (`liblzma-dev`), Catch2 for tests and Python 3 for localization/packaging checks.
- Runtime: Qt 6 Core/Gui/Widgets/Qml/Quick/Concurrent/Sql(QSQLITE)/Network and the QML modules above, Capstone 5 runtime, liblzma 5 runtime, SQLite driver. Exact package names differ between distributions; verify with `ldd` on the target system.
- Optional tools (never installed or downloaded by FirmwareScope): Java 11+ (17/21 recommended) and a user-installed compatible Ghidra 11.x for headless analysis; a user-run loopback Ollama or llama.cpp-compatible server for the local AI assistant; `llama-server` and real Ghidra are not exercised by the repository's local checks because they were absent.
- Development-only tools: Clang/compiler-rt for libFuzzer, `clang-format` for style checks, `desktop-file-validate` and `rsvg-convert` for metadata/icon validation.

Build and stage the Release package (all generated files stay outside the repository):

```sh
cmake --preset release
cmake --build --preset release
rm -rf /tmp/opencode/pkg-artifacts
cpack --config build/release/CPackConfig.cmake -G TGZ -B /tmp/opencode/pkg-artifacts
(cd /tmp/opencode/pkg-artifacts && sha256sum -c FirmwareScope-0.1.0-Linux-x86_64.tar.gz.sha256)
# inspect/extract without installing:
mkdir -p /tmp/opencode/pkg-stage
tar -xzf /tmp/opencode/pkg-artifacts/FirmwareScope-0.1.0-Linux-x86_64.tar.gz -C /tmp/opencode/pkg-stage --strip-components=1
/tmp/opencode/pkg-stage/usr/bin/firmwareScope --version
desktop-file-validate /tmp/opencode/pkg-stage/usr/share/applications/org.firmwarescope.FirmwareScope.desktop
```

For a user-local installation without root, use CMake directly:

```sh
cmake --install build/release --prefix "$HOME/.local"
```

The CPack archive contains a top-level `FirmwareScope-0.1.0-Linux-<arch>/` directory with `usr/bin/firmwareScope`, the desktop entry, the original SVG icon, README/CHANGELOG/limitations/third-party notices and `LICENSE-EDK2.txt`. CPack emits a `.sha256` artifact checksum. Nothing is published or signed.

## Manual acceptance checklist

Run on a real desktop session only when the user chooses to; do not automate the user's desktop. No vendor firmware is required; use a harmless synthetic fixture or any non-sensitive local file.

1. Verify the package checksum and `firmwareScope --version`; ensure extraction and installation paths match the intended prefix.
2. Launch from the desktop menu or `firmwareScope`; confirm the window opens with no console/QML errors and that the desktop entry uses the installed SVG icon.
3. Use keyboard only: Tab focuses buttons/fields, Enter/Space activates buttons, Arrow keys navigate the workspace list and Explorer tree, selected tree rows scroll into view; check focus remains visible in dark/light themes.
4. Open a benign firmware or binary file with the native file dialog; confirm the dialog is attached to the app window, overwrite confirmation appears for report export, and extraction refuses existing/symlinked targets.
5. Switch Language between English and Română; confirm navigation/page labels update without closing open documents. Check a long page at 100%, 150% and 200% display scaling for clipped controls.
6. Run one on-demand analysis (strings/entropy/statistics), a raw and structural comparison, and export a report/manifest; confirm export history records project reports, comparison exports, dependency graph exports and manifests.
7. Verify environment-dependent optional states: with Ghidra absent, Settings/Ghidra report an explicit unavailable state; with a local loopback model, refresh models and send one bounded request; confirm citations are validated and unresolved citations cannot be navigated.
8. Confirm the application never requests elevation, never opens raw devices, and writes only to user-selected paths/project files.

## Current verification evidence

Local non-desktop checks performed on 2026-12-18:

- `desktop-file-validate` passed for the desktop entry.
- `rsvg-convert` rendered the SVG to a valid 256×256 RGBA PNG; the SVG is valid XML.
- CPack produced the TGZ and `.sha256`; `sha256sum -c` passed.
- Extracted package binary printed `FirmwareScope 0.1.0`; offscreen launch (`QT_QPA_PLATFORM=offscreen`, 3 s timeout) produced no stderr/stdout errors.
- Interactive desktop dialogs, manual display scaling and screen-reader behavior were not automated or physically verified here; see `docs/limitations.md`.
