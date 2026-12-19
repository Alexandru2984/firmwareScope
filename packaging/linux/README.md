# Linux Packaging Metadata and Manual Acceptance (0.8.0)

This directory contains original Linux desktop metadata:

- `org.firmwarescope.FirmwareScope.desktop` — desktop entry installed to `share/applications`.
- `icons/hicolor/scalable/apps/org.firmwarescope.FirmwareScope.svg` — original vector icon installed to the hicolor scalable theme directory; shapes/paths only, no third-party artwork or fonts.

**No project license has been selected.** No AppStream metainfo is shipped by default because AppStream requires explicit project and metadata license declarations. `tools/generate_appstream_metainfo.py` (and CMake options `FIRMWARESCOPE_PROJECT_LICENSE` / `FIRMWARESCOPE_METADATA_LICENSE`) generates/installs metainfo only after the user supplies both SPDX identifiers; an offline self-test verifies structure and a temporary user-licensed output passed `appstreamcli validate --no-net`. No signing keys, publication, repository upload, root installer, vendor firmware or forced desktop automation are included.

## Build, stage and package

Runtime/build prerequisites on Ubuntu 24.04 or newer (Qt 6.4+ minimum; local verification used Qt 6.10.2):

- Build: CMake ≥3.24, Ninja, C++23 compiler, pkg-config, Qt 6 development (`qt6-base-dev`, `qt6-declarative-dev`, QML modules `QtQuick`, `QtQuick.Controls`, `QtQuick.Layouts`, `QtQuick.Window`, `QtQuick.Dialogs`, `QtQuick.Templates`, `QtQml.WorkerScript`, `QtQuick.Shapes`), `libqt6sql6-sqlite`, `libqt6network6`, Capstone (`libcapstone-dev`), liblzma (`liblzma-dev`), zlib (`zlib1g-dev`), OpenSSL 3 (`libssl-dev`), Zstandard (`libzstd-dev`), Catch2 for tests, Python 3 for localization/packaging/installer checks.
- Runtime: Qt 6 Core/Gui/Widgets/Qml/Quick/Concurrent/Sql(QSQLITE)/Network and the QML modules above, Capstone 5 runtime, liblzma 5 runtime, zlib runtime, OpenSSL libcrypto 3 runtime, libzstd runtime, SQLite driver. Exact package names differ between distributions; verify with `ldd` on the target and run `firmwareScope doctor --json`.
- Optional tools (never installed/downloaded by FirmwareScope): compatible Java/Ghidra (10.x with Java 17+, 11.x with Java 21+, 12.x with Java 25+) for optional headless analysis; user-run loopback Ollama or llama.cpp-compatible server for AI; `llama-server` was absent locally and Ghidra 12.2 + JDK 25 were verified locally outside the repository. Optional portable Ghidra installs go to `<AppData>/tools/ghidra` with manifest/registry checksums (see `docs/ghidra-integration.md`).
- Optional virtual UEFI laboratory tools (never installed/downloaded/bundled): `qemu-system-x86_64` (validated QEMU 10.2.1, TCG only locally), system OVMF package (validated 2025.11 4 MiB code/vars), MinGW-w64 UEFI cross tools (`x86_64-w64-mingw32-gcc`/`ld`) for owner-authored lab fixtures, and a user-prepared local EDK II source tree/BaseTools/toolchain for optional OVMF/Shell builds (`iasl`/`nasm`/gcc/g++/make/python3). FirmwareScope refuses QEMU execution as root and only runs trusted/owner-authorized artifacts in a fixed non-networked isolated invocation; see `docs/virtual-uefi-laboratory.md`. The packaged archive does not include QEMU/OVMF/EDK II or vendor firmware.
- Development-only validation tools: Clang/compiler-rt for libFuzzer, `clang-format` 18, `desktop-file-validate`, `rsvg-convert`, `appstreamcli`.

Build/stage locally (all generated files stay outside the repository):

```sh
cmake --preset release
cmake --build --preset release
rm -rf /tmp/opencode/pkg-artifacts /tmp/opencode/pkg-stage
tools/package_linux.sh build/release /tmp/opencode/pkg-artifacts
(cd /tmp/opencode/pkg-artifacts && sha256sum -c FirmwareScope-0.8.0-Linux-x86_64.tar.gz.sha256)
mkdir -p /tmp/opencode/pkg-stage
tar -xzf /tmp/opencode/pkg-artifacts/FirmwareScope-0.8.0-Linux-x86_64.tar.gz -C /tmp/opencode/pkg-stage --strip-components=1
/tmp/opencode/pkg-stage/usr/bin/firmwareScope --version
/tmp/opencode/pkg-stage/usr/bin/firmwareScope doctor --json
desktop-file-validate /tmp/opencode/pkg-stage/usr/share/applications/org.firmwarescope.FirmwareScope.desktop
```

User-local install without root:

```sh
cmake --install build/release --prefix "$HOME/.local"
```

Relocatable verification is automated in CTest `packaging:relocatable`: installs to a temporary prefix, moves it, runs `--version`/`doctor --json` and checks docs/desktop/icon (skipped for sanitizer builds). The archive contains `usr/bin/firmwareScope`, desktop entry, original SVG icon, README/CHANGELOG/limitations/third-party notices and `LICENSE-EDK2.txt`; CPack emits `.sha256`. Nothing is published/signed.

Optional AppStream generation only after user licensing decisions:

```sh
python3 tools/generate_appstream_metainfo.py \
  --project-license "<SPDX project license>" --metadata-license "<SPDX metadata license>" \
  --version 0.8.0 --output build/org.firmwarescope.FirmwareScope.metainfo.xml
# appstreamcli validate --no-net build/org.firmwarescope.FirmwareScope.metainfo.xml
```

## Dependency/error diagnostics

- `firmwareScope doctor [--json]` reports Qt runtime, QSQLITE driver, Capstone/liblzma versions, app/parser/schema metadata, app-data path, optional Ghidra compatibility status, managed user-space tool registry/manifest status (ok/missing/modified/incompatible/unmanaged), confirmed loopback-only AI protocol policy and a `laboratory` capability summary (QEMU availability/version/QMP/seccomp/software-emulation, trusted OVMF count, MinGW app/EDK II toolchain availability). It never runs QEMU experiments, probes remote hosts, downloads or writes tool directories.
- If QSQLITE is missing, project persistence reports a required diagnostic failure; install the target distribution's Qt SQLite plugin. If Capstone/liblzma are absent, rebuild with development/runtime libraries matching the linked versions. If Qt QML modules are missing, install the target distribution's Qt Quick QML modules before launching GUI.
- Ghidra "unavailable" errors identify missing directory/launcher, old release or Java mismatch; see `docs/ghidra-integration.md`. AI errors report invalid endpoint/proxy/redirect/HTTP/JSON/timeout states explicitly.

## Manual acceptance checklist (physical desktop; never automated)

Run on a real desktop only when the user chooses. No vendor firmware required; use a synthetic fixture or benign local file.

1. Verify package checksum, `firmwareScope --version` → `FirmwareScope 0.8.0`, and `firmwareScope doctor --json` required checks ok (including `laboratory` capabilities when optional tools are installed); ensure extraction/install paths match intended prefix.
2. Launch from desktop menu or `firmwareScope`; confirm window opens with no console/QML errors and installed SVG icon is used.
3. Keyboard only: Tab focus buttons/fields, Enter/Space activate controls, arrow keys navigate workspace list and Explorer tree with selected row scrolling into view; verify focus visible in dark/light themes. Test shortcuts (Ctrl+O/W/E/H/K/B/R, Ctrl+Tab, F5/F1, Alt+Left/Right).
4. Drag sidebar, inspector and dock handles; restart and confirm widths persist and remain usable at minimum 1024×680.
5. Open benign firmware/binary with native file dialog; confirm dialog parented to app window, overwrite confirmation appears for report export, extraction refuses existing/symlinked targets.
6. Switch Language English/‑Română; confirm navigation/page labels update without closing documents. Check a long page at 100%, 150% and 200% display scaling for clipping.
7. Run strings/entropy/statistics, a raw and structural compare, export JSON/HTML report and comparison; confirm export history records reports, comparisons, dependency graphs and manifests. Check side-by-side structural hex excerpts and tree/hex/path navigation.
8. Open/create a project, add image, use Knowledge Explorer search/filter/paging/index and click entities to navigate to tree/hex/Ghidra function/symbol/executable.
9. Confirm optional states: without Ghidra, Settings/Ghidra show explicit unavailable reason; with loopback model, refresh models and send a cited question; unresolved citations cannot navigate.
10. Confirm the app never requests elevation, opens raw devices or writes outside user-chosen paths/project files/application data.

## Current local verification evidence (2026-12-18)

- `desktop-file-validate` passed for desktop entry; SVG valid XML rendered by `rsvg-convert` to 256×256 RGBA PNG.
- 0.4.0 historical CPack archive was 3,118,591 bytes with extracted app/parser 0.4.0; 0.6.0 archive results are listed below.
- Offscreen launch (`QT_QPA_PLATFORM=offscreen`, 3 s timeout) exited 124 (expected timeout) with 0 bytes stderr/stdout.
- CTest `packaging:relocatable` passed; `packaging:appstream-generator` self-test passed; `packaging:ghidra-portable-installer` offline safety self-test passed. Temporary user-supplied-license AppStream output validated with `appstreamcli validate --no-net` (not shipped).
- Physical desktop dialogs/scaling/shortcut conflicts/screen-reader behavior were not automated or physically verified; see `docs/limitations.md`.

## 0.8.0 local package verification

- CPack TGZ produced locally: `FirmwareScope-0.8.0-Linux-x86_64.tar.gz` (**6,119,743 bytes**), SHA-256 `3c32fb905c3dec7c733d0526fd0e9c40150e513873d1215e3765c469811a9124`; checksum verification passed; extracted binary reports `FirmwareScope 0.8.0`; `doctor --json` reports `ok=true`, project schema 4, application/parser 0.8.0 and `laboratory` capability fields; desktop entry validated by `desktop-file-validate`. Localization gate passes with 5,380 messages complete. Reproducible Release A/B hashes and remote CI status Reproducible Release A/B hashes: `firmwareScope a0c6cfb8179b2ab52cf808124561f5ac70cf12d9d85fec6294da684c79975781`, `firmware_workload e76b733d5f0c2ea3097c69999afecd47bfafdee3e1a9043e7993a9914b365ab9` (A=B); CPack `FirmwareScope-0.8.0-Linux-x86_64.tar.gz` **6,119,743 bytes** SHA-256 `3c32fb905c3dec7c733d0526fd0e9c40150e513873d1215e3765c469811a9124`, extracted `FirmwareScope 0.8.0`/`doctor --json` ok/project schema 4/app+parser 0.8.0/lab capabilities/desktop valid. Remote CI result for the pushed 0.8.0 commit is not yet known at this local checkpoint and will be recorded in a follow-up documentation-only evidence commit after the actual run. The archive adds no new mandatory third-party dependency and no QEMU/OVMF/EDK II binaries or vendor firmware (optional laboratory tools remain external user-provided executables).

## 0.7.0 local package verification

- CPack TGZ produced locally: `FirmwareScope-0.7.0-Linux-x86_64.tar.gz` (**5,453,722 bytes**), SHA-256 `996b34ea173f4a4121b66e408e0280b40f132396f312d686cba5b64076592ce6`; checksum verification passed; extracted binary reports `FirmwareScope 0.7.0`; `doctor --json` reports `ok=true`, project schema 4, application/parser 0.7.0; desktop entry validated. Reproducible Release A/B hashes and GitHub Actions run `50413224896` (all six jobs passed on commit `8745e69`; subsequent docs-only evidence commit does not alter code/tests) are recorded in `docs/checkpoint.md`. The archive adds no new third-party dependency (research corpus uses the existing Qt SQL SQLite driver).

## 0.6.0 local package verification

- CPack TGZ produced locally: `FirmwareScope-0.6.0-Linux-x86_64.tar.gz` (**4,356,922 bytes**), SHA-256 `3ebe9e0491fe4a107b9af23c9bd46b14f44b6138975697d769a5a02353b7b4b1`; checksum verification passed; extracted binary reports `FirmwareScope 0.6.0`; `doctor --json` reports `ok=true`, project schema 4, application/parser 0.6.0. Reproducible Release A/B hashes and remote CI status are recorded in `docs/checkpoint.md`; GitHub Actions run 50395346209 on commit `6f5b1a8` passed all six jobs.

## Historical 0.5.0 local package verification

- CPack TGZ produced locally: `FirmwareScope-0.5.0-Linux-x86_64.tar.gz` (**3,656,709 bytes**), SHA-256 `46289ebe818d14ce36af4831607cb71fe59df4909ff954c874a29f06c5392013`; checksum verification passed; extracted binary reports `FirmwareScope 0.5.0`; `doctor --json` reports `ok=true`, project schema 4, application/parser 0.5.0. Reproducible Release A/B hashes are recorded in `docs/checkpoint.md`. Remote CI run `50371016439` on code commit `fc9b383` passed all six jobs; the subsequent docs commit does not change code/tests.
