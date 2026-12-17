# Third-Party Components and Provenance

FirmwareScope's own source code is original. No project license has been selected yet; that decision requires the user's approval. The components below are required or optionally integrated at build/runtime and retain their own licenses.

| Component | Version used/verified | Role | License / provenance | Selection notes |
| --- | --- | --- | --- | --- |
| Qt 6 (Core, Gui, Widgets, Qml, Quick, Concurrent, Sql, Network, Test) | 6.10.2 locally; minimum 6.4; Ubuntu 24.04 Qt 6.4.2 apt packages verified in CI | Application framework, QML runtime, SQLite driver, networking, tests | LGPLv3 / GPLv3 / commercial (Qt Company); system packages | No Qt source or binaries are vendored in this repository |
| SQLite | via Qt `QSQLITE` (system SQLite 3.46.1 locally) | Project persistence | Public domain (SQLite) | No vendored copy |
| liblzma / XZ Utils | 5.8.3 locally | Bounded LZMA GUID-defined decoding | Public domain / 0BSD-style (XZ Utils); system library | Linked as `LibLZMA::LibLZMA` |
| Capstone | 5.0.7 locally; Ubuntu `libcapstone-dev` in CI | Static disassembly (x86, ARM, AArch64) | BSD-3-Clause (capstone-engine) | Extracted `.deb` prefix in `/tmp/opencode` locally; not vendored |
| Catch2 | v3.8.1 via FetchContent fallback; apt `catch2` in CI | C++ unit/integration tests | BSL-1.0 | Development/test only |
| Java runtime | OpenJDK 17.0.21 locally | Version validation for optional Ghidra; required by user's Ghidra | GPLv2 with Classpath Exception | Never installed or started for inference/analysis except `java -version` during discovery; Ghidra headless itself runs under the user's Java |
| Ghidra (optional, not present here) | none installed | Optional headless analysis | Apache-2.0 (NSA Ghidra) | Not bundled/downloaded. `FirmwareScopeExport.java` is original FirmwareScope code written against Ghidra's public scripting API and packaged in `resources/ghidra/` |
| Ollama / llama.cpp (optional, external) | local Ollama `gemma3:4b` present; no llama-server | Local AI inference servers selected and run by the user | Separate upstream licenses (MIT for Ollama, MIT for llama.cpp) | FirmwareScope only talks to their loopback HTTP APIs; no models/servers bundled |

## Built-in data

- `src/guid/GuidDatabase.cpp` contains a small set of UEFI/EDK2 public constants (FFS1/2/3 file-system GUIDs, FMP capsule GUID, LZMA GUID, LZMA-F86 GUID, Tiano GUID) with provenance notes. No proprietary vendor GUID database is bundled. User-defined labels are stored separately in project databases and are identified as user labels.
- Synthetic fixtures in `tests/fixtures/` are original and generated at runtime; no vendor firmware or extracted vendor code is committed.
- No icon assets, fonts, decompiler code, vendor datasheets or third-party interface assets are copied. Fonts referenced by QML (`DejaVu Sans`, `DejaVu Sans Mono`) are system fonts resolved through Qt.

## Dependency license obligations

Qt under LGPL requires appropriate notices and relinking ability when distributing binaries; final packaging/distribution terms must be reviewed once a project license and distribution format are chosen. C++ headers include only public system/library APIs. Verify upstream license texts from installed distributions before publishing binary releases.
