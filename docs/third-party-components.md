# Third-Party Components and Provenance

FirmwareScope's own source code is original. No project license has been selected yet; that decision requires the user's approval. The components below are required or optionally integrated at build/runtime and retain their own licenses.

| Component | Version used/verified | Role | License / provenance | Selection notes |
| --- | --- | --- | --- | --- |
| Qt 6 (Core, Gui, Widgets, Qml, Quick, Concurrent, Sql, Network, Test) | 6.10.2 locally; minimum 6.4; Ubuntu 24.04 Qt 6.4.2 apt packages verified in CI | Application framework, QML runtime, SQLite driver, networking, tests | LGPLv3 / GPLv3 / commercial (Qt Company); system packages | No Qt source or binaries are vendored in this repository |
| SQLite | via Qt `QSQLITE` (system SQLite 3.46.1 locally) | Project persistence | Public domain (SQLite) | No vendored copy |
| liblzma / XZ Utils | 5.8.3 locally | Bounded LZMA GUID-defined decoding | Public domain / 0BSD-style (XZ Utils); system library | Linked as `LibLZMA::LibLZMA` |
| EDK2 BaseUefiDecompressLib (adapted) | source adaptation in `src/firmware/UefiDecompress.cpp`; upstream commit `6f73fbea977818342dd3992aa443f867957ad1c4`; test vectors generated with EDK2 BaseTools compressors | Bounded UEFI standard (version 1) and Tiano (version 2) compressed section decoding | BSD-2-Clause-Patent; full text in `third_party/edk2/LICENSE.txt` | Attribution/SPDX retained in adapted source; no EDK2 build system/binaries vendored |
| Capstone | 5.0.7 locally; Ubuntu `libcapstone-dev` in CI | Static disassembly (x86, ARM, AArch64) | BSD-3-Clause (capstone-engine) | Extracted `.deb` prefix in `/tmp/opencode` locally; not vendored |
| Catch2 | v3.8.1 via FetchContent fallback; apt `catch2` in CI | C++ unit/integration tests | BSL-1.0 | Development/test only |
| Java runtime | OpenJDK 17.0.21 locally | Version validation for optional Ghidra; required by user's Ghidra | GPLv2 with Classpath Exception | Never installed or started for inference/analysis except `java -version` during discovery; Ghidra headless itself runs under the user's Java |
| Ghidra (optional, not present here) | none installed | Optional headless analysis | Apache-2.0 (NSA Ghidra) | Not bundled/downloaded. `FirmwareScopeExport.java` is original FirmwareScope code written against Ghidra's public scripting API and packaged in `resources/ghidra/` |
| Ollama / llama.cpp (optional, external) | local Ollama `gemma3:4b` present; no llama-server | Local AI inference servers selected and run by the user | Separate upstream licenses (MIT for Ollama, MIT for llama.cpp) | FirmwareScope only talks to their loopback HTTP APIs; no models/servers bundled |
| Python 3 (scripts only) | 3.12 local | Localization/packaging/AppStream/installer self-tests; never required at runtime | PSF License (system interpreter) | No Python runtime bundled or embedded; helper scripts run only when user invokes them |
| desktop-file-validate / rsvg-convert / appstreamcli | optional system validation tools | Metadata/icon/AppStream validation only | Distribution-specific open-source licenses | Not linked or bundled; omitted tools skip optional validation checks |

## Built-in data

- `src/guid/GuidDatabase.cpp` contains a small set of UEFI/EDK2 public constants (FFS1/2/3 file-system GUIDs, FMP capsule GUID, LZMA GUID, LZMA-F86 GUID, Tiano GUID) with provenance notes. No proprietary vendor GUID database is bundled. User-defined labels are stored separately in project databases and are identified as user labels.
- Synthetic fixtures in `tests/fixtures/` are original or deterministic synthetic data derived with EDK2 BaseTools compressors; no vendor firmware or extracted vendor code is committed. .gitignore excludes firmware extensions and archives; fixtures are embedded source code.
- No third-party icon assets, fonts, decompiler code, vendor datasheets or interface assets are copied. The Linux icon `packaging/linux/icons/hicolor/scalable/apps/org.firmwarescope.FirmwareScope.svg` is original project artwork made of shapes/paths only. Fonts referenced by QML (`DejaVu Sans`, `DejaVu Sans Mono`) are system fonts resolved through Qt.
- Platform metadata decoders and knowledge/retrieval code added in 0.2.0 are original project code; no vendor GUID/database or vendor firmware is bundled. Optional portable Ghidra installer only downloads when explicitly approved by the user from official GitHub release hosts after SHA-256 verification; GitHub/Ghidra retain their own terms. No license choice for FirmwareScope itself has been made.

- Known-answer vectors: embedded synthetic fixtures generated with EDK2 EfiCompress/TianoCompress from a 568-byte known nested-section buffer (128-byte compressed streams) decode byte-exactly under the adapted decoder and parse into expected nested tool/UEFI sections. Additional direct tests cover truncated header/payload, flipped bitstream bytes, zero/non-zero trailing data, input/output/ratio limits, pre-cancellation and parser declared-length mismatch/short Tiano failure.
- Limits: input ≤ configured bytes, declared output ≤ configured output and total decompressed budgets, checked ratio budget (`maxRatio * compressedSize + 64`), wall-clock `maxTimeMs` per stream, cancellation polling, bounded Huffman depth/table nodes, and strict back-reference bounds. Memory is bounded by token/node/decompressed budgets; no dynamic allocation occurs inside the decoder beyond the bounded output buffer.
- fuzz harness: `tests/fuzz/fuzz_firmware.cpp` calls both UEFI standard and Tiano decoders with 256 KiB output, 64x ratio and 25 ms time bounds in addition to parser/ACPI/disassembly/AI context fuzzing.
- Capsule/FFS improvements: FMP item offsets must be strictly increasing; non-increasing entries warn and are skipped. Capsule/FV/FFS parsing remains bounded and conservative.
- Tests: firmware tests verify parser, malformed, known-answer, ratio/limits and nested derived provenance.

## Dependency license obligations

Qt under LGPL requires appropriate notices and relinking ability when distributing binaries; final packaging/distribution terms must be reviewed once a project license and distribution format are chosen. C++ headers include only public system/library APIs. Verify upstream license texts from installed distributions before publishing binary releases.
