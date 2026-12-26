# Third-Party Components and Provenance

## 1.0.0-rc.3 dependency and distribution status

No new mandatory, bundled or redistributed third-party component/license was added for rc.3. The
curated direct-dependency manifest and deterministic CycloneDX 1.5 BOM were regenerated for
`1.0.0-rc.3` with the same 17 direct components (direct-only coverage; transitive unresolved),
offline/no advisory feed limitation unchanged, and project license still unselected. External
tools used for local qualification (HardwareScope 0.10.0 pinned artifact, snap Ghidra 12.2/JDK 25,
ACPICA iasl 20251212 extracted under ignored artifacts, system QEMU 10.2.1/OVMF, MinGW-w64,
local Ollama `gemma3:4b`) remain user/local provided, read-only and never committed/bundled.

## 1.0.0-rc.2 dependency and distribution status

No new mandatory or bundled third-party component/license was added for rc.2. The curated
inventory and deterministic CycloneDX BOM were regenerated for `1.0.0-rc.2`; advisory feeds were
not configured offline, so no vulnerability/exploitability conclusion is claimed. Real rc.2
acceptance used user-provided external tools only (Ghidra 12.2 with bundled JDK 25 from Snap,
extracted ACPICA iasl 20251212, system QEMU 10.2.1/OVMF and MinGW lab apps); none is bundled or
committed. FirmwareScope still has no project license selected.

## 1.0.0-rc.1 dependency inventory and distribution status

No new mandatory/bundled third-party component or license was added. `resources/dependency-inventory/direct-v1.json` + `tools/generate_dependency_inventory.py` generate deterministic CycloneDX 1.5 BOM `docs/dependency-inventory.cdx.json` with explicit direct-only/transitive-limitation notes; CTest `packaging:dependency-inventory` self-tests it. External QEMU/OVMF/EDK II/Ghidra/JDK/ACPICA/MinGW/Ollama remain user-provided unbundled tools. FirmwareScope itself has no selected project license; no public distribution/signing/publication occurred. See `docs/dependency-inventory.md`.



## 0.9.0 dependencies and provenance

- No new mandatory third-party dependency was added for 0.9.0. The forensics core uses the existing Qt 6 JSON/translation facilities, SQLite via Qt `QSQLITE`, OpenSSL 3 `libcrypto` (existing EVP Ed25519/Ed25519 PEM parsing only; no new crypto library or algorithm), and existing Capstone/lzma/zlib/zstd stack. CI dependency packages are unchanged.
- `openssl` CLI is used only by `tools/run_forensics_cli_acceptance.py` to generate an ephemeral throwaway Ed25519 test key locally; no CLI key is stored/committed and the binary does not shell out to `openssl`. No automatic key management/network trust was added.
- Optional QEMU/OVMF/EDK II/iasl/MinGW/Ollama/Ghidra tools remain external user-provided executables with the licenses/limits documented below. No HardwareScope code, Rust crate, binary or vendor data is vendored or linked; interop fixtures are original synthetic JSON and the schema is repository-owned. No QEMU/OVMF/EDK II binaries or vendor firmware are packaged.

## 0.6.0 embedded provenance, conflicts and cross-version deltas

- `analyzeEmbeddedComponents` maps embedded Linux evidence into the same component inventory model with stable `evidenceIds` linking node indexes, paths, package manifest records, ELF imported/exported symbol markers, `DT_NEEDED` libraries and static config text. Evidence details carry provenance, confidence and source path.
- Component version sources are restricted to package manifests whose own package name identifies the component (`<id>`, `<id>-*`, `lib<id>`, or explicit reference pattern prefix). Consumer packages such as `lighttpd-mod-openssl` or `openvpn-openssl` do not set the OpenSSL version.
- Multiple explicit matching package versions are surfaced as a conflict (`conflictDetected=true`, `versionConfidence=conflicting`, version left empty, conflicts listed) rather than selecting one arbitrarily. Conflicting executable formats/architectures for one component are also noted.
- `compareComponentInventories` / `component-diff` reports added, removed, version-changed, identification/confidence-changed, advisory-indicator-changed, conflict and unchanged entries as observed metadata deltas only; no vulnerability introduction/removal is asserted.
- SPDX 2.3 and CycloneDX 1.5 exports include `evidenceIds`, `sourcePaths`, `conflicts`, `provenanceSummary` and `conflictDetected` in comments/properties, validated by the internal structural validators. CLI `embedded-components` and GUI Embedded page expose embedded JSON/SPDX/CycloneDX exports.
- Real official NETGEAR RAX40 V1.0.6.106_1.0.1 rootfs analysis (local untracked) identified OpenSSL `1.0.2t-1` and zlib `1.2.11-2` from explicit opkg records with linked ELF evidence; consumer/plugin packages no longer pollute versions.


## 0.5.0 offline component inventory and SBOM exports

- `src/component/ComponentInventory` loads a bundled versioned reference database (`resources/component-db/reference-v1.json`, version `2026.12.18-v1`) and optionally user reference/advisory JSON databases passed explicitly via CLI `--component-db`/`--advisory-db` (no network lookups).
- Evidence sources are bounded leaf firmware node payloads (including decoded/derived LZMA/ZLIB streams) with provenance, bounded raw-image strings, parsed module/section names, and executable import/export symbol markers. String-only presence or module naming is `probable_identification`; `confirmed_present` requires corroborating executable symbol evidence. Versions are only reported when an explicit matched version pattern yields a safe version string; unknown versions remain explicitly unknown. Observed license/copyright text is quoted raw untrusted text and never a legal conclusion.
- Advisory matches are `potential` or `confirmed_version_match` indicators only; vulnerability applicability/exploitability/build options are explicitly unverified. No CVE, vendor, version or license is invented.
- CLI `sbom <image> --format spdx|cyclonedx|json --output FILE [--force] [--component-db FILE] [--advisory-db FILE]` emits SPDX 2.3 or CycloneDX 1.5 documents; internal structural validators check required fields/identification-state and confidence properties (no external schema validator is installed or claimed). GUI Components & SBOM page supports inventory, filtering, evidence detail and export actions; assistant scope `components` exposes the same limits.
- Real ASUS 303 local result: **2 findings**, both external vendor references (AMD and Microsoft); 0 confirmed present, 0 probable identification, 0 unknown notices, 0 advisory matches. Exported SPDX 2.3 (3,680 B) and CycloneDX 1.5 (5,315 B) were internally validated. No confirmed third-party component or version is claimed for that real image.


FirmwareScope's own source code is original. No project license has been selected yet; that decision requires the user's approval. The components below are required or optionally integrated at build/runtime and retain their own licenses.

| Component | Version used/verified | Role | License / provenance | Selection notes |
| --- | --- | --- | --- | --- |
| Qt 6 (Core, Gui, Widgets, Qml, Quick, Concurrent, Sql, Network, Test) | 6.10.2 locally; minimum 6.4; Ubuntu 24.04 Qt 6.4.2 apt packages verified in CI | Application framework, QML runtime, SQLite driver, networking, tests | LGPLv3 / GPLv3 / commercial (Qt Company); system packages | No Qt source or binaries are vendored in this repository |
| SQLite | via Qt `QSQLITE` (system SQLite 3.46.1 locally) | Project persistence | Public domain (SQLite) | No vendored copy |
| liblzma / XZ Utils | 5.8.3 locally | Bounded LZMA GUID-defined decoding; ratio budget based on complete compressed input | Public domain / 0BSD-style (XZ Utils); system library | Linked as `LibLZMA::LibLZMA` |
| zlib | 1.3.1 locally | Bounded AMD ZLIB GUID-defined decoding (RFC 1950) | zlib License; system library (`ZLIB::ZLIB`) | CI installs `zlib1g-dev`; no vendored copy |
| OpenSSL libcrypto | 3.x system development library (`OpenSSL::Crypto`) | Explicit-anchor X.509/PKCS#7 signature and chain verification only; no TLS server/client added by this feature | Apache-2.0 (OpenSSL 3); system library | CI installs `libssl-dev`; no vendored copy or system CA trust used |
| Zstandard libzstd | system development library (`FirmwareScope::Zstd`) | Bounded Zstd compressed payload/wrapper decoding | BSD-3-Clause / GPLv2 dual (libzstd); system library | CI installs `libzstd-dev`; no vendored copy |
| QEMU (optional, external) | Local `qemu-system-x86_64` 10.2.1 validated; never bundled | Optional isolated virtual-machine execution of trusted/owner-authored OVMF/lab fixtures via QMP and serial capture | GPLv2 (QEMU); system/distribution package | FirmwareScope only launches the discovered executable with a fixed local argument vector and no network/host sharing; no QEMU binary/source/model is distributed in this repository |
| OVMF (optional, external) | System OVMF package (`ovmf 2025.11-3ubuntu7.4`) and a locally built EDK II OVMF/Shell fixture validated; never bundled | UEFI firmware executed only inside isolated local QEMU for experiments | BSD-2-Clause-Patent (EDK II OVMF); system package/local build outside repository | System paths are auto-discovered; other copies require explicit runtime trust acknowledgement. No firmware binary is committed or redistributed |
| EDK II source/BuildTools (optional, external) | Local out-of-repository snapshot under `/tmp/opencode/edk2-full` for build-workflow validation | Optional user-owned local OVMF/Shell builds from explicitly registered source trees | BSD-2-Clause-Patent (TianoCore EDK II); BaseTools have their own upstream notices | Never downloaded, vendored or installed by FirmwareScope; user prepares BaseTools/submodules and supplies the source path. Third-party C/OpenSSL/mbedTLS/etc. code in that tree is outside this repository |
| EDK2 BaseUefiDecompressLib (adapted) | source adaptation in `src/firmware/UefiDecompress.cpp`; upstream commit `6f73fbea977818342dd3992aa443f867957ad1c4`; test vectors generated with EDK2 BaseTools compressors | Bounded UEFI standard (version 1) and Tiano (version 2) compressed section decoding | BSD-2-Clause-Patent; full text in `third_party/edk2/LICENSE.txt` | Attribution/SPDX retained in adapted source; no EDK2 build system/binaries vendored |
| Capstone | 5.0.7 locally; Ubuntu `libcapstone-dev` in CI | Static disassembly (x86, ARM, AArch64) | BSD-3-Clause (capstone-engine) | Not vendored. The published package links it statically and includes `LICENSE-Capstone.txt` |
| Catch2 | v3.8.1 via FetchContent fallback; apt `catch2` in CI | C++ unit/integration tests | BSL-1.0 | Development/test only |
| Java runtime | OpenJDK 17.0.21 locally for policy checks; Temurin JDK 25.0.5.1+2 extracted outside repository for real Ghidra 12.2 acceptance | Version validation for optional Ghidra; required by user's Ghidra | GPLv2 with Classpath Exception | Never installed or started for inference/analysis except `java -version` during discovery and Ghidra headless itself under the user-selected Java. JDK 25 archive SHA-256 `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0` |
| Ghidra (optional, verified 12.2 locally) | 12.2 official archive SHA-256 `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67`; not installed system-wide | Optional headless analysis and real acceptance tests on benign ELF/PE fixtures | Apache-2.0 (NSA Ghidra) | Not bundled/committed/redistributed. `FirmwareScopeExport.java` is original FirmwareScope code written against Ghidra's public scripting API and packaged in `resources/ghidra/`. 10.4/11.x policy paths remain fake-installation tested only |
| UEFITool NE (optional cross-check tool) | A78 Linux binaries; zip SHA-256 `f1a20eb1...`/`c77cdfbf...`; source commit `d69caea4...` | Independent parser cross-check on real ASUS images; not linked/bundled | BSD-2-Clause (LongSoft UEFITool) | Used locally under `/tmp/opencode`; reports/provenance only, no vendor content committed |
| LIEF (optional cross-check) | 1.0.0 wheel SHA-256 `41ff868f...` in isolated `/tmp/opencode/venv-lief` | Independent PE/ELF parse cross-check on dumped files and fixtures; not linked/bundled | Apache-2.0 | Not a runtime/build dependency; no integration or vendoring |
| Ollama / llama.cpp (optional, external) | local Ollama `gemma3:4b` present; no llama-server | Local AI inference servers selected and run by the user | Separate upstream licenses (MIT for Ollama, MIT for llama.cpp) | FirmwareScope only talks to their loopback HTTP APIs; no models/servers bundled |
| Python 3 (scripts only) | 3.12 local | Localization/packaging/AppStream/installer self-tests; never required at runtime | PSF License (system interpreter) | No Python runtime bundled or embedded; helper scripts run only when user invokes them |
| desktop-file-validate / rsvg-convert / appstreamcli | optional system validation tools | Metadata/icon/AppStream validation only | Distribution-specific open-source licenses | Not linked or bundled; omitted tools skip optional validation checks |

## Built-in data

- `src/guid/GuidDatabase.cpp` contains a small set of UEFI/EDK2 public constants (FFS1/2/3 file-system GUIDs, FMP capsule GUID, LZMA GUID, LZMA-F86 GUID, Tiano GUID, AMD ZLIB GUID) with provenance notes. No proprietary vendor GUID database is bundled. User-defined labels are stored separately in project databases and are identified as user labels.
- Synthetic fixtures in `tests/fixtures/` are original or deterministic synthetic data derived with EDK2 BaseTools compressors plus locally authored test-only crypto certificates/PKCS#7 objects and small open-source-built ELF/PE/CramFS/SquashFS/ext2 fixtures (no private keys or vendor material committed). No vendor firmware or extracted vendor code is committed. .gitignore excludes firmware extensions and archives; real RAX40/OpenWrt/ASUS images used for local validation remain under `/tmp/opencode/vendor` and are never committed.
- No third-party icon assets, fonts, decompiler code, vendor datasheets or interface assets are copied. The Linux icon `packaging/linux/icons/hicolor/scalable/apps/org.firmwarescope.FirmwareScope.svg` is original project artwork made of shapes/paths only. Fonts referenced by QML (`DejaVu Sans`, `DejaVu Sans Mono`) are system fonts resolved through Qt.
- Platform metadata decoders and knowledge/retrieval code added in 0.2.0 are original project code; no vendor GUID/database or vendor firmware is bundled. Optional portable Ghidra installer only downloads when explicitly approved by the user from official GitHub release hosts after SHA-256 verification; GitHub/Ghidra retain their own terms. No license choice for FirmwareScope itself has been made.

- Known-answer vectors: embedded synthetic fixtures generated with EDK2 EfiCompress/TianoCompress from a 568-byte known nested-section buffer (128-byte compressed streams) decode byte-exactly under the adapted decoder and parse into expected nested tool/UEFI sections. Additional direct tests cover truncated header/payload, flipped bitstream bytes, zero/non-zero trailing data, input/output/ratio limits, pre-cancellation and parser declared-length mismatch/short Tiano failure.
- Limits: input ≤ configured bytes, declared output ≤ configured output and total decompressed budgets, checked ratio budget (`maxRatio * compressedSize + 64`), wall-clock `maxTimeMs` per stream, cancellation polling, bounded Huffman depth/table nodes, and strict back-reference bounds. Memory is bounded by token/node/decompressed budgets; no dynamic allocation occurs inside the decoder beyond the bounded output buffer.
- fuzz harness: `tests/fuzz/fuzz_firmware.cpp` calls both UEFI standard and Tiano decoders with 256 KiB output, 64x ratio and 25 ms time bounds in addition to parser/ACPI/disassembly/AI context fuzzing.
- Capsule/FFS improvements: FMP item offsets must be strictly increasing; non-increasing entries warn and are skipped. Capsule/FV/FFS parsing remains bounded and conservative.
- Tests: firmware tests verify parser, malformed, known-answer, ratio/limits and nested derived provenance.

## Dependency license obligations

Qt under LGPL requires appropriate notices and relinking ability when distributing binaries; final packaging/distribution terms must be reviewed once a project license and distribution format are chosen. C++ headers include only public system/library APIs. Verify upstream license texts from installed distributions before publishing binary releases.
