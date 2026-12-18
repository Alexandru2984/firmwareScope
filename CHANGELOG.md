# Changelog

All notable changes to FirmwareScope. Dates are UTC. Versions are pre-1.0 engineering milestones; no public release has been packaged yet.

## [0.1.0] — 2026-12-17

### Foundation and core engine
- C++23/CMake/Ninja project scaffold, binary `ByteSource` layer (read-only mmap, vector, checked slice), checked arithmetic/endian readers, GUID mixed-endian handling, SHA-256/SHA-1/MD5, evidence-based format detection.
- Defensive UEFI FV/FFS/section parser with block maps, checksums, extended/large headers, nested sections, bounded depth/node/decompression limits, derived-stream provenance, FMP/generic capsule headers and free-space handling.
- liblzma GUID-defined LZMA decoding with output/ratio/global/memory limits and cancellation; unsupported standard/Tiano/unknown processing kept explicit.
- DXE/MM dependency-expression parser and static GUID graph; PEI grammar declared unsupported.

### Analysis and workspaces
- Native Qt Quick/QML application shell, 15 workspaces (Overview, Firmware Explorer, Hex Viewer, Binary Compare, Executables, Disassembly, ACPI Explorer, Dependency Graph, Entropy, Strings, Security Review, Reports, Ghidra, Assistant, Settings), tabbed images, inspector, jobs/messages/findings dock, dark/light/system themes.
- Lazy flat-visible firmware tree with search/type/problem/bookmark filters, bounded expand, parent navigation, bookmarks, project notes.
- Virtualized native-painted hex viewer with configurable rows/grouping, mouse/keyboard selection, highlights, search hits, data inspector, copy actions.
- Raw comparison with bounded rolling-hash resynchronization; structural UEFI comparison with duplicate GUID pairing, section refinement, moves and JSON/CSV/HTML export.
- Static PE32/PE32+/TE/ELF inspection; Capstone x86-16/32/64, ARM, Thumb, AArch64 bounded linear disassembly; hex jump from instructions.
- ACPI recognition/checksums and FADT/MADT/MCFG/SRAT/SLIT/HPET/DMAR summaries.
- Entropy chart, ASCII/UTF-8/UTF-16LE/BE strings, signature scan, byte statistics/duplicate blocks.
- Evidence-based security review with severity/confidence/spec references and explicit limitations.

### Persistence, extraction and reports
- SQLite project store with v1→v2 migration, SHA-256 image references, missing/modified verification, verified relinking, bookmarks, notes, user GUID labels, saved searches, export history, opt-in AI history, manifest export/import with rollback/bounds/no-overwrite.
- Safe extraction (sanitize names, reject traversal/symlink destination, exclusive temp + `linkat` no-clobber, cancellation cleanup).
- JSON/CSV/HTML/TXT/PDF reports with escaping, formula protection, provenance, limitations and atomic no-overwrite publication (`--force` opt-in in CLI).
- Headless CLI with `inspect/hash/strings/entropy/validate/compare/report`, stable JSON schemas, documented exit codes and no GUI initialization.

### Optional integrations
- Optional Ghidra adapter: discovery, Java/headless validation, isolated app-owned projects, packaged trusted export script, timeout/cancel process management, structured JSON import, address/file-offset mapping, function views and analysis comparison; verified with mock headless lifecycle only.
- Local AI assistant: loopback-only Ollama/llama.cpp clients, redirect refusal/proxy disable, streaming/non-streaming, model listing, bounded JSON evidence bundles with prompt-injection containment, `[ev:id]` citation validation/navigation, opt-in project persistence; verified with mock servers and one live local Ollama (`gemma3:4b`) request.

### Quality
- Catch2 30 tests / 2,024 assertions; Qt Test GUI 10 passed; Qt Test AI/network 8 passed + optional live test; CTest 32/32 Debug and Release; ASan/UBSan headless 31/31 passed.
- English/Romanian translation catalog (163 translated high-value messages) with dynamic QML reload.
- GitHub Actions CI (hygiene, debug + CLI smoke, release, sanitizers, bounded Clang libFuzzer smoke), CMake presets, synthetic fixtures, fuzz harness, documentation set.
- Performance measurements recorded for 16/64/256 MiB synthetic firmware; string-memory defaults reduced after measurement.
- GitHub Actions CI run 50144295884 succeeded across hygiene, Qt 6.4.2 debug build/tests/CLI smoke, release build/tests, ASan/UBSan tests and bounded Clang libFuzzer smoke.

## [0.1.0] — engineering follow-up 2026-12-18

### Verified follow-up milestones
- Ghidra adapter hardening: explicit installation-directory validation, missing/non-executable launcher tests, export SHA-256 provenance/mismatch rejection, generator validation, sections/entry-point/program metadata import with file-offset mapping, bounded timeout termination and pre-cancel no-project checks. Real Ghidra remains unavailable/unverified.
- Bounded UEFI standard (version 1) and Tiano (version 2) decoding adapted from EDK2 BaseUefiDecompressLib (BSD-2-Clause-Patent, `third_party/edk2/`), with checked Huffman tables/traversal, input/output/ratio/time limits, cancellation, known-answer vectors, malformed/trailing tests and fuzz-harness coverage.
- Static executable analysis enrichment: parseStatus (`unrecognized`/`malformed`/`unsupported`/`valid`), PE linker/COFF/DLL characteristics/alignments/checksum status/import hints/export forwarders/relocation type histograms, ELF OS ABI/flags/program segments/relocation sections. Pinned LIEF 0.16.4 candidate evaluated (absent locally) and documented in `docs/executable-analysis.md`.
- Semantic comparison: duplicate FV content-first pairing, recursive nested/decoded section matching, padding-only/compression-only/relocation-metadata classifications with flags/stable keys, deterministic JSON/CSV/HTML exports (no wall-clock timestamp) and tree/hex evidence navigation.
- Local AI: editable request timeout (1,000–600,000 ms) in Settings/controller, artifact SHA-256 context metadata, stronger EN/RO grounding/uncertainty prompts, model-list HTTP/redirect/JSON error states and preserved partial streamed text on cancellation; mock suite plus live Ollama `gemma3:4b` request passed.
- UX/localization: complete Romanian catalog (1,471 messages, 0 unfinished; placeholder/newline CTest check), tree auto-scroll and keyboard navigation, accessible button roles/tab focus/Enter/Space, transient-parent dialog helpers, high-DPI pass-through rounding and 1024×680 minimum, manifest export history, job percent/error colors; offscreen GUI pass at 1.0 and 1.5 scale.
- Reliability: repeatable `firmware_workload` + `run_workloads.py` harness for 32/64/128 MiB workloads (parse/search/raw/structural/RSS/FD/SQLite growth), 32 MiB GUI responsiveness test, malformed-project and interrupted-write/cancellation tests, ASan/UBSan 35/35, TSan 33/33 subset, 60,124-run local fuzz smoke with 9-seed corpus generator, clang-format 18 enforcement, reproducible Release binaries.
- Linux distribution metadata: desktop entry, original SVG icon, CPack TGZ archive + SHA-256 checksum, install rules/docs/EDK2 notice, dependency/optional-tool/manual-acceptance guide in `packaging/linux/`. No publication, signing, license decision or AppStream metadata.
- CI expanded with clang-format, workloads, reproducible build comparison, TSan and corpus fuzz steps.
- GitHub Actions run 50303461592 succeeded on all six jobs for code commit b092a7d.

### Not implemented / not verified
- Real Ghidra execution and script compilation against Ghidra APIs (Ghidra not installed locally).
- Real llama.cpp server (mock only); real Ollama verified with bounded live request.
- LZMA-F86 decoding; AML decoding; signature verification; LIEF integration; real vendor firmware validation (no ASUS 303/317 images supplied).
- Windows/macOS ports, project license selection, AppStream metadata, signing/publication.
