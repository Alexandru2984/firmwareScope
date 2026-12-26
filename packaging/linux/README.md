# Linux Packaging Metadata and Manual Acceptance

This directory contains original Linux desktop metadata:

- `org.firmwarescope.FirmwareScope.desktop` — desktop entry installed to `share/applications`.
- `icons/hicolor/scalable/apps/org.firmwarescope.FirmwareScope.svg` — original vector icon installed to the hicolor scalable theme directory; shapes/paths only, no third-party artwork or fonts.

**No project license has been selected.** No AppStream metainfo is shipped by default because AppStream requires explicit project and metadata license declarations. `tools/generate_appstream_metainfo.py` (and CMake options `FIRMWARESCOPE_PROJECT_LICENSE` / `FIRMWARESCOPE_METADATA_LICENSE`) generates/installs metainfo only after the user supplies both SPDX identifiers; an offline self-test verifies structure and a temporary user-licensed output passed `appstreamcli validate --no-net`. No signing keys, publication, repository upload, root installer, vendor firmware or forced desktop automation are included.

## Published package

The package of a release is built by the `linux-release` CI job on Ubuntu 24.04 (Qt 6.4), after the
tests of that job pass. The job also extracts the archive and runs `tools/smoke_packaged_app.py` on it.
Capstone is linked statically,
because its shared library name differs between distributions. A package built on a newer distribution
needs the Qt version of that distribution.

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
(cd /tmp/opencode/pkg-artifacts && sha256sum -c FirmwareScope-1.6.0-Linux-x86_64.tar.gz.sha256)
mkdir -p /tmp/opencode/pkg-stage
tar -xzf /tmp/opencode/pkg-artifacts/FirmwareScope-1.6.0-Linux-x86_64.tar.gz -C /tmp/opencode/pkg-stage --strip-components=1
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
  --version 1.6.0 --output build/org.firmwarescope.FirmwareScope.metainfo.xml
# appstreamcli validate --no-net build/org.firmwarescope.FirmwareScope.metainfo.xml
```

## Dependency/error diagnostics

- `firmwareScope doctor [--json]` reports Qt runtime, QSQLITE driver, Capstone/liblzma versions, app/parser/schema metadata, app-data path, optional Ghidra compatibility status, managed user-space tool registry/manifest status (ok/missing/modified/incompatible/unmanaged), confirmed loopback-only AI protocol policy and a `laboratory` capability summary (QEMU availability/version/QMP/seccomp/software-emulation, trusted OVMF count, MinGW app/EDK II toolchain availability). It never runs QEMU experiments, probes remote hosts, downloads or writes tool directories.
- If QSQLITE is missing, project persistence reports a required diagnostic failure; install the target distribution's Qt SQLite plugin. If Capstone/liblzma are absent, rebuild with development/runtime libraries matching the linked versions. If Qt QML modules are missing, install the target distribution's Qt Quick QML modules before launching GUI.
- Ghidra "unavailable" errors identify missing directory/launcher, old release or Java mismatch; see `docs/ghidra-integration.md`. AI errors report invalid endpoint/proxy/redirect/HTTP/JSON/timeout states explicitly.

## Manual acceptance checklist (physical desktop; never automated)

Run on a real desktop only when the user chooses. No vendor firmware required; use a synthetic fixture or benign local file.

1. Verify package checksum, `firmwareScope --version` → `FirmwareScope 1.6.0`, and `firmwareScope doctor --json` required checks ok (including `laboratory` capabilities when optional tools are installed); ensure extraction/install paths match intended prefix.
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

## 1.0.0-rc.3 local package verification

- CPack TGZ produced by the reproducible independent-tree archive script (`SOURCE_DATE_EPOCH=0 TZ=UTC LC_ALL=C tools/check_reproducible_archives.sh`, archive A=B; copied to `.artifacts/rc3/package/`): `FirmwareScope-1.0.0-rc.3-Linux-x86_64.tar.gz` **7,402,124 bytes**, SHA-256 `236b87318c5281f5e20b3ed48389e74f4cd4c3a5884fe9f25a3a6c79d0085401`; emitted `.sha256` verified by `sha256sum -c`.
- Extracted `.artifacts/rc3/pkg-stage/usr/bin/firmwareScope` reports `FirmwareScope 1.0.0-rc.3`; `doctor --json` reports `ok=true`, project schema 4, application/parser `1.0.0-rc.3`, forensics exchange contract v1, corpus schema 3, signature algorithm `ed25519`; `desktop-file-validate` passed.
- Extracted-binary smoke (`QT_QPA_PLATFORM=offscreen python3 tools/smoke_packaged_app.py ... --output .artifacts/rc3/packaged-smoke-rc3.json`): version/doctor, explicit synthetic demo creation/inspect, workspace health, bounded global search, 5 investigation templates, template case creation, metadata-only workspace backup/verify/restore with restored health, and offscreen GUI launch without QML errors passed.
- The extracted packaged binary also passed real bidirectional HardwareScope 0.10.0 metadata acceptance (`.artifacts/rc3/hardwarescope-interop-acceptance-pkg.json`) and `packaging:relocatable`; localization gate **6,550 messages complete (0 unfinished)**; no project license, signing key, public upload, vendor firmware, QEMU/OVMF/EDK II binaries or new mandatory third-party dependency is in the archive. Executable/archive A/B reproducibility and CI evidence are recorded in `docs/checkpoint.md` and `docs/qualification-rc3.md`.

## 1.0.0-rc.2 local package verification

- CPack TGZ produced by the reproducible independent-tree archive script (`SOURCE_DATE_EPOCH=0 TZ=UTC LC_ALL=C tools/check_reproducible_archives.sh`, archive A=B; copied to `.artifacts/rc2/package/`): `FirmwareScope-1.0.0-rc.2-Linux-x86_64.tar.gz` **7,367,524 bytes**, SHA-256 `4e744b06b6e4b952b6a1f81443bf6fdb38583542ca604e49284723ae97000ef0`; emitted `.sha256` verified by `sha256sum -c`.
- Extracted `.artifacts/rc2/pkg-stage/usr/bin/firmwareScope` reports `FirmwareScope 1.0.0-rc.2`; `doctor --json` reports `ok=true`, project schema 4, application/parser `1.0.0-rc.2`, forensics exchange contract v1, corpus schema 3, signature algorithm `ed25519`; `desktop-file-validate` passed.
- Extracted-binary smoke (`QT_QPA_PLATFORM=offscreen python3 tools/smoke_packaged_app.py ... --output .artifacts/rc2/packaged-smoke-rc2.json`): version/doctor, explicit synthetic demo creation/inspect (`sha256 434a1392…10224`), workspace health, bounded global search (7 results), 5 investigation templates, template case creation, metadata-only workspace backup/verify/restore into a new target with restored health (`backupManifestSha256 80fe6699…0fcb`), and offscreen GUI launch without QML errors all passed.
- Localization gate **6,542 messages complete (0 unfinished)**; no project license, signing key, public upload, vendor firmware, QEMU/OVMF/EDK II binaries or new mandatory third-party dependency is in the archive. Executable and archive A/B reproducibility and remote CI evidence are recorded in `docs/checkpoint.md` and `docs/qualification-rc2.md`.

## 1.0.0-rc.1 local package verification

- CPack TGZ produced locally (`tools/package_linux.sh build/release /tmp/opencode/pkg-artifacts10-final3`): `FirmwareScope-1.0.0-rc.1-Linux-x86_64.tar.gz` **7,361,317 bytes**, SHA-256 `fb238e3636a1b4b3837226c8cad42e8bd352802bbeafbe119455a7b077235c`; emitted `.sha256` verified by `sha256sum -c`.
- Extracted `/tmp/opencode/pkg-stage10-final3/usr/bin/firmwareScope` reports `FirmwareScope 1.0.0-rc.1`; `doctor --json` reports `ok=true`, application/parser `1.0.0-rc.1`, project schema 4 and forensics capabilities (`exchangeContractVersion=1`, `corpusSchemaVersion=3`, `evidenceSignatureAlgorithm=ed25519`); `desktop-file-validate` passed.
- Extracted-binary smoke (`QT_QPA_PLATFORM=offscreen python3 tools/smoke_packaged_app.py .../usr/bin/firmwareScope --output /tmp/opencode/packaged-smoke10-final3.json`): version/doctor, explicit synthetic demo creation/inspect (`sha256 434a1392…10224`), workspace health, bounded global search (7 results), 5 investigation templates, template case creation, metadata-only workspace backup/verify/restore into a new target with restored health, and offscreen GUI launch without QML errors all passed.
- Localization gate **6,542 messages complete (0 unfinished)**; archive adds no new mandatory third-party dependency, no QEMU/OVMF/EDK II binaries, no vendor firmware and no signing key/license selection. Reproducible A/B hashes and full candidate/CI evidence are in `docs/checkpoint.md`.

## 0.9.0 local package verification

- CPack TGZ produced locally (`tools/package_linux.sh build/release /tmp/opencode/pkg-artifacts09`): `FirmwareScope-0.9.0-Linux-x86_64.tar.gz` (**7,106,937 bytes**), SHA-256 `b372ac83d88c029165f6e3992fe8e004b68b31d7c76ae908fc0a6127d686173d`; emitted `.sha256` checksum verified. Extracted `/tmp/opencode/pkg-stage09/usr/bin/firmwareScope --version` reports `FirmwareScope 0.9.0`; `doctor --json` reports `ok=true`, project schema 4, application/parser 0.9.0 and forensics capabilities (`exchangeContractVersion=1`, `corpusSchemaVersion=3`, `evidenceSignatureAlgorithm=ed25519`); desktop entry validated by `desktop-file-validate`. Localization gate passes with **6,173 messages complete (0 unfinished)**. Reproducible Release A/B hashes and local verification matrix are recorded in `docs/checkpoint.md`; remote CI run [50478545532](https://github.com/Alexandru2984/firmwareScope/actions/runs/50478545532) on commit `f925a22` passed all six jobs (subsequent docs-only commit does not alter code/tests). The archive adds no new mandatory third-party dependency and no QEMU/OVMF/EDK II binaries or vendor firmware (optional tools remain external user-provided executables); no license selection/publication/signing key occurred.

## 0.8.0 local package verification

- CPack TGZ produced locally: `FirmwareScope-0.8.0-Linux-x86_64.tar.gz` (**6,120,872 bytes**), SHA-256 `3d6c13502d09b66468cbc0d9028415a30ef22b129ab22a7b10b34d8730bc3d16`; checksum verification passed; extracted binary reports `FirmwareScope 0.8.0`; `doctor --json` reports `ok=true`, project schema 4, application/parser 0.8.0 and `laboratory` capability fields; desktop entry validated by `desktop-file-validate`. Localization gate passes with 5,380 messages complete. Reproducible Release A/B hashes: `firmwareScope dcc052ff8bc77f419f42e04fdf8929c2ab5d34262c3bc8d40a9e222ca052a2a9`, `firmware_workload e76b733d5f0c2ea3097c69999afecd47bfafdee3e1a9043e7993a9914b365ab9` (A=B). Remote CI run [50428427618](https://github.com/Alexandru2984/firmwareScope/actions/runs/50428427618) on commit `6b9f7f885e5270ecc966e0240287fed94877caf5` passed all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke). The prior run [50427832293](https://github.com/Alexandru2984/firmwareScope/actions/runs/50427832293) on `ecce712` failed only `integration:real_qemu_acceptance` on Ubuntu 24.04 QEMU 8.2.2 because `-cpu help` prints an `x86` architecture column; the parser was fixed in `6b9f7f8` with a fake-QEMU regression test and the full matrix re-run succeeded. A subsequent documentation-only evidence commit does not alter code/tests. The archive adds no new mandatory third-party dependency and no QEMU/OVMF/EDK II binaries or vendor firmware (optional laboratory tools remain external user-provided executables).

## 0.7.0 local package verification

- CPack TGZ produced locally: `FirmwareScope-0.7.0-Linux-x86_64.tar.gz` (**5,453,722 bytes**), SHA-256 `996b34ea173f4a4121b66e408e0280b40f132396f312d686cba5b64076592ce6`; checksum verification passed; extracted binary reports `FirmwareScope 0.7.0`; `doctor --json` reports `ok=true`, project schema 4, application/parser 0.7.0; desktop entry validated. Reproducible Release A/B hashes and GitHub Actions run `50413224896` (all six jobs passed on commit `8745e69`; subsequent docs-only evidence commit does not alter code/tests) are recorded in `docs/checkpoint.md`. The archive adds no new third-party dependency (research corpus uses the existing Qt SQL SQLite driver).

## 0.6.0 local package verification

- CPack TGZ produced locally: `FirmwareScope-0.6.0-Linux-x86_64.tar.gz` (**4,356,922 bytes**), SHA-256 `3ebe9e0491fe4a107b9af23c9bd46b14f44b6138975697d769a5a02353b7b4b1`; checksum verification passed; extracted binary reports `FirmwareScope 0.6.0`; `doctor --json` reports `ok=true`, project schema 4, application/parser 0.6.0. Reproducible Release A/B hashes and remote CI status are recorded in `docs/checkpoint.md`; GitHub Actions run 50395346209 on commit `6f5b1a8` passed all six jobs.

## Historical 0.5.0 local package verification

- CPack TGZ produced locally: `FirmwareScope-0.5.0-Linux-x86_64.tar.gz` (**3,656,709 bytes**), SHA-256 `46289ebe818d14ce36af4831607cb71fe59df4909ff954c874a29f06c5392013`; checksum verification passed; extracted binary reports `FirmwareScope 0.5.0`; `doctor --json` reports `ok=true`, project schema 4, application/parser 0.5.0. Reproducible Release A/B hashes are recorded in `docs/checkpoint.md`. Remote CI run `50371016439` on code commit `fc9b383` passed all six jobs; the subsequent docs commit does not change code/tests.
