# Implementation Report — FirmwareScope 0.1.0

Date: 2026-12-17 (UTC). Application version `0.1.0`; UEFI parser version `0.1.0`; project schema version 2.

## Final commit and CI status

- **Verified code commit**: `19ea331b7825f82832b4970012f0e3949f1b3f23` (code/tests/docs verified by CI; this report update is a follow-up documentation commit)
- **GitHub Actions run**: [run 50144295884](https://github.com/Alexandru2984/firmwareScope/actions/runs/50144295884) (head `19ea331`)
- **Actual CI status**: **success** — all 5 jobs passed: hygiene (6 s), linux-debug (1 m 11 s, Qt 6.4.2 apt packages, all CTest + CLI smoke + report no-overwrite checks), linux-release (2 m 4 s, build + CTest), sanitizers (59 s, ASan/UBSan tests), fuzz-smoke (1 m 23 s, Clang libFuzzer build + 20 s bounded smoke run). GitHub annotation only notes Node.js 20 deprecation for actions/checkout@v4, not a test failure.
- Repository: `https://github.com/Alexandru2984/firmwareScope` (branch `main`). Git author identity preserved from the configured user (`Alexandru2984`).

## Implemented modules (actual)

- **Core binary engine**: read-only mapped files, bounded memory/slice sources, checked add/mul/range arithmetic, LE/BE readers, GUID mixed-endian conversion/formatting, streaming SHA-256 + SHA-1/MD5, evidence-based format detection.
- **UEFI parser**: validated FV headers/block maps/checksums/ext headers, FFS standard/large headers + checksums, common/extended section headers, nested parsing, free space/padding, compression/type handling, GUID-defined LZMA decoding via liblzma with limits, FMP/generic capsule headers, FMP items and nested FVs.
- **Depex/graph**: static DXE/MM dependency-expression parser, GUID-reference graph with unresolved references, cycle detection, layered layout, native painted zoom/pan/search/filter graph, SVG/JSON export.
- **ACPI**: RSDP and table recognition/checksum validation; FADT, MADT, MCFG, SRAT, SLIT, HPET, DMAR, RSDT/XSDT summaries; DSDT/SSDT raw-only display.
- **Executables/disassembly**: PE32/PE32+, TE, ELF32/64 static inspection; section/RVA mapping, imports, exports, relocations, debug refs, certificate-table presence; Capstone x86-16/32/64, ARM, Thumb, AArch64 bounded disassembly; hex jump from instructions.
- **Analysis**: windowed Shannon entropy + native chart, ASCII/valid UTF-8/UTF-16LE/BE strings, validated/heuristic signature candidates, byte statistics/runs/duplicate blocks, hex data inspector, evidence-based security review.
- **Comparison**: raw byte diff with bounded rolling-hash resynchronization and segment caps; structural UEFI diff with duplicate-GUID handling, section refinement, metadata/content/moved classification; JSON/CSV/HTML comparison exports.
- **Persistence/extraction/reports**: SQLite project database (schema v1→v2 migration, transactions/WAL/FK), image SHA verification/relink, bookmarks/notes/GUID labels/saved searches/export history/opt-in AI history, manifest export/import with validation and rollback; safe no-clobber extraction; JSON/CSV/HTML/TXT/PDF reports with provenance/escaping/formula protection.
- **GUI**: 15 native QML workspaces (Overview, Firmware Explorer, Hex Viewer, Binary Compare, Executables, Disassembly, ACPI Explorer, Dependency Graph, Entropy, Strings, Security Review, Reports, Ghidra, Assistant, Settings), tabs, inspector, jobs/messages/findings dock, dark/light/system themes, bounded lazy tree, virtualized hex tree/table views, native painted hex/entropy/graph items, background jobs with progress/cancel/close guards.
- **CLI**: `inspect`, `hash`, `strings`, `entropy`, `validate`, `compare`, `report`; JSON schemas and exit codes; CLI-only build without Qt Quick/QML.
- **Ghidra optional**: discovery/validation, isolated projects, packaged trusted export script, bounded QProcess lifecycle, structured import/mapping/views/comparison, mock lifecycle tests.
- **AI optional**: loopback-only Ollama/llama.cpp clients (streaming/non-streaming/models), loopback/redirect/proxy enforcement, bounded JSON evidence bundles, prompt-injection containment, citation validation/navigation, UI, opt-in persistence, mock tests + live Ollama test.
- **Localization**: English source + Romanian catalog (163 translated messages), dynamic translator + QML reload.
- **Build/CI/docs**: CMake presets (debug/release/cli-only/sanitizers/fuzzing), synthetic fixtures, Catch2/Qt Test suites, libFuzzer harness, GitHub Actions workflow, documentation set.

## Supported formats (verified by synthetic fixtures/tests)

Raw UEFI firmware with embedded volumes, UEFI FV/FFS/sections (standard + extended headers, FMP/generic capsule headers, FMP images), LZMA GUID-defined sections (bounded decoding), uncompressed nested compression sections, PE32+, UEFI TE, ELF64, ACPI RSDP/table headers, LZMA-alone candidate, generic binary data (inspect/search/analysis/compare/report).

## Unsupported or partially supported formats (explicit in UI/reports)

UEFI standard compression (type 1), Tiano-compatible compression, LZMA-F86, unknown GUID-defined processing, PEI dependency-expression grammar, AML decoding/execution, vendor capsule payload semantics, vendor/unknown FFS file-type section interpretation, certificate/signature/trust-chain verification, real Ghidra execution (unverified), real llama.cpp server (mock only).

## Test results (actual local runs)

- Catch2: **30 test cases / 2,024 assertions passed** (ran directly and via CTest).
- Qt Test GUI (`tst_gui`): **10 passed** (init + 8 workflow tests + cleanup), including all 15 workspaces, image open, derived stream semantics, analysis, compare, project persistence/reopen, language/theme reload, clean close and zero QML warnings/errors.
- Qt Test AI/network (`tst_ai`): **8 passed, 1 skipped** normally; opt-in live Ollama run with `gemma3:4b`: **all 9 passed** (24-token cap, 8 completion tokens, ~71.2 s, real local HTTP client/stream parsing).
- CTest Debug (GUI build): **32/32 passed**; CTest Release (preset `release`): **32/32 passed** (last run 8.95 s total).
- ASan+UBSan headless (preset `sanitizers`): build succeeded; **31/31 passed**. Leak detection disabled for Qt/platform internals; halt-on-error enabled.
- Ghidra: mock headless lifecycle/comparison tests passed; **real Ghidra not installed → real integration unverified**.
- Fuzz: libFuzzer target syntax-checked with GCC; **not built/run locally (no Clang/compiler-rt)**; CI job `fuzz-smoke` built it with Clang and completed the bounded 20 s run successfully.
- Known failing tests: **none** in local runs. Skipped: optional live Ollama test by default (passed when enabled); no skipped tests in Debug/Release CTest runs.

## Performance measurements (Release, single runs, indicative)

Recorded in `docs/performance.md`: `hash` 64 MiB 0.69 s (~97 MB/s combined SHA-256/SHA-1/MD5), 256 MiB 2.70 s (~99 MB/s); `inspect` 16/64/256 MiB synthetic FV (4k/16k/65k files) 0.18/0.53/1.90 s; `validate` 64 MiB 1.30 s; `entropy` 64 MiB 0.52 s; `strings` 64 MiB 0.84 s (315 MB RSS), 256 MiB 2.08 s (497 MB RSS) after reducing result defaults; `compare` 64 MiB one-byte change 0.88 s. RSS includes mapped file pages touched. Not measured: 32/128 MiB, GUI interaction latency instrumentation, SQLite growth, fd counts.

## Confirmed defects found and corrected during verification

1. GUID `std::hash` specialization definition compiled incorrectly → moved inline into the specialization.
2. FV header checksum verification used carry folding inconsistent with the modular 16-bit sum produced/tested → corrected validators to modular sum; fixture confidence tests now pass.
3. LZMA ratio guard allowed a 64 KiB constant allowance that defeated low-ratio tests → reduced to 1 KiB with overflow-safe arithmetic.
4. Rolling comparison hash initialization/XOR used FNV-style arithmetic inconsistent with the rolling formula → switched to pure polynomial addition; resynchronization now finds insertions/changes correctly.
5. UTF-8 string scanner advanced only one byte instead of the decoded sequence length; text after multibyte characters was split incorrectly → advanced by sequence length after fixing scanner path.
6. PE `recognizedMagic` was set for bare `MZ` before validating the PE signature; malformed-PE warnings were discarded by an info reset → only set after signature validation and preserved diagnostics.
7. Hex inspector float interpretation test initially inspected bytes at the wrong offset (test corrected) and integer formatting trimmed trailing zeros incorrectly for float display → deterministic formatting/trims added.
8. GUI QML runtime errors fixed via automated tests: unsupported `selectByMouse` on `Text`, missing `hovered` property on `TechButton`, Settings `.trimmed()` not a JS function, Overview project delegate using `modelData` instead of roles, Ghidra ScrollView `contentWidth` binding loop, Assistant undefined property/scope-key mismatch, Ghidra comparison undefined `shadowed` identifier.
9. String extraction defaults consumed ~1.2 GB RSS on 64 MiB all-long-string synthetic workload → reduced result/length defaults and GUI cap to 20000/1024 (256 MiB run 497 MB RSS).
10. AI client HTTP error message dropped status code when the server returned a JSON error body; redirect response body could be misreported as invalid JSON instead of redirect refusal → HTTP status prefixing and redirect precedence fixed.
11. Mock AI server teardown could dereference destroyed state via socket `disconnected` callbacks → destructor disconnects sockets; timeout/cancel tests stable.
12. CLI-only CMake build failed because `main.cpp` included GUI/Qt Quick headers before the `#ifdef` → guarded includes; headless sanitizer preset builds cleanly.
13. Test harness MockAiServer/CLI/preset integration issues (translation resource path, fixture linkage, test-event ordering, js `trim`) corrected; no failing test was disabled.
14. QML default AI timeout increased to 180 s after live local `gemma3:4b` took ~71 s for a 24-token completion (60 s default would have timed out).

## Remaining technical debt

- Romanian translation coverage is ~163 UI messages; generated technical/finding strings and many secondary labels remain English/fallback.
- Local verification used Qt 6.10.2; Ubuntu 24.04 Qt 6.4.2 compatibility was verified by the successful CI debug/release/GUI/network/sanitizer/fuzz jobs (not executed locally under 6.4.2).
- Real Ghidra script compilation/decompiler export and Ghidra GUI launch are unverified.
- No clang-format gate; no installer/packaging/icon; no Windows/macOS backends.
- `.gitignore` originally had an unanchored `core` pattern that hid `src/core/` from the first commit; CI configure caught it, the pattern was corrected to `core.[0-9]*`, and `src/core/` was committed in `19ea331`.
- No LIEF integration was implemented; native bounded PE/TE/ELF parsers are used instead. (LIEF is in the requested mandatory stack; its value over the implemented parser was not established within this milestone and this omission is recorded as debt.)
- ThreadSanitizer not run; fuzzer not run locally; performance harness is manual, not automated.
- Some unused declarations/helpers and low-level warnings remain in non-Werror builds; broader cleanup desirable.
- UI scroll-to-selected tree row is not implemented for evidence navigation (selection updates, but the list may need manual scrolling).
- Project export history records reports/manifests/structural comparison exports, not every comparison; AI timeout is not editable in Settings UI.
- `QFileDialog` static calls run with `nullptr` parent (application-modal native dialog rather than parented); verified only offscreen/logically, not manually on a desktop.

## Security limitations

As documented in `docs/security-model.md` and `docs/limitations.md`: no authenticity/signature verification, no AML/standard-compression decoding, heuristic analysis clearly labelled, high entropy not proof of encryption, Ghidra/AI outputs untrusted interpretations, loopback-only AI enforced, all firmware-derived content treated as hostile data. The application is offline/read-only with no flashing, `/dev/mem`, raw-device, NVRAM or execution paths.

## Recommended next milestones

See `docs/roadmap.md`: real Ghidra validation; standard/Tiano decompression; localization completion; GUI accessibility/high-DPI polish; portability/packaging/license decision; deeper ACPI/executable formats; export-history and settings polish; ThreadSanitizer/fuzz corpus/performance harness; evaluate LIEF against native parsers; authorized ASUS ROG Strix G16 G614FM revision 303/317 validation when images are supplied.
