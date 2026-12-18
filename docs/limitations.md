# Known Limitations and Non-Goals

## Format and parser limitations

- **UEFI standard compression (`CompressionType=1`) is not decoded.** Recognized sections are marked `unsupported`, with raw bytes accessible.
- **LZMA-F86** and unknown GUID-defined processing are recognized but not decoded; no vendor algorithm is guessed. UEFI standard compression (type 1) and Tiano-compatible GUID-defined compression (version 2) use a bounded audited EDK2-derived decoder with input/output/ratio/time limits and cancellation.
- Section-bearing files: only known section-bearing FFS file types (0x02–0x0F) are parsed for sections; RAW (0x01), PAD (0xF0), vendor/unknown file types expose a raw payload (the UI/API do not claim sections inside them).
- The parser is strict about volume/file/section boundaries and reports confirmed inconsistencies, but it is not a complete implementation of every vendor extension, alignment quirk or PI specification feature (e.g. block-map erase-polarity physical layout checks, FFS state-machine semantics beyond raw display, capsule vendor layouts, FMP dependency/version semantics).
- Compressed section sizes/counts are clamped and flagged when truncated; once a corrupt section/file size cannot establish the next boundary, remaining siblings inside that parent are not guessed.
- Capsule support validates documented headers and FMP item bounds; generic capsule payload semantics are vendor-specific and not interpreted.
- ACPI: embedded table discovery is intentionally conservative (recognized signature + checksum + plausible fields + bounds), so damaged/checksum-invalid tables embedded inside an image are not reported (offset-zero explicitly supplied invalid table is still displayed and flagged). AML is never decoded/executed. RSDT/XSDT/RSDP physical addresses are never dereferenced. Table field decoders are summaries for supported tables, not full ACPI object validation.
- Executables: imports/exports/relocations/debug names are capped; malformed tables are flagged; certificate signatures/chains/revocation/trust anchors are never verified. PE checksum is not validated (value exported with `checksumVerified=false`). TE import/export directories are not assumed. Executables > 64 MiB skip executable parsing. ELF symbol classification is basic and does not resolve versions/IFUNC semantics. LIEF is not integrated; see `docs/executable-analysis.md` for the pinned-candidate evaluation and native-parser coverage.
- Disassembly is bounded linear Capstone disassembly; it is not recursive-descent control-flow recovery, does not discover function boundaries or data, and does not claim x86 segments/privilege semantics.
- Raw string/UTF-16 extraction is heuristic; irregular data can produce false-positive UTF-16 candidates. UTF-16 scanning only starts at even source offsets.

## Comparison limitations

- Raw comparison resynchronizes only within the configured lookahead (64 KiB default). Blocks with no in-lookahead match are reported as replaced blocks; segments beyond the display/storage cap are counted in totals but not listed.
- Structural comparison covers parsed UEFI volumes, files, direct sections and recursively matched nested/decoded sections of matched files. Unsupported compressed payloads are compared as raw bytes, not decoded structures; ACPI/executables are only compared when inside the described executable sections. Duplicate GUIDs are paired deterministically and moved-file identity is labeled `probable`; changed GUID + changed content is removed+added. Padding-only, compression-only, nested-content, executable/relocation-metadata and metadata changes are classified with explicit flags; relocation-only equivalence is never claimed merely from changed bytes.
- Ghidra function comparison is heuristic beyond symbol identity/normalized instruction sequences; similar pseudocode/instruction structure is not semantic equivalence.

## Ghidra

- **Real Ghidra execution was not verified** because Ghidra is not installed in the development environment. `FirmwareScopeExport.java` was written against documented Ghidra APIs but has not been compiled by a real Ghidra installation here.
- TE headless import is not implemented; PE32/PE32+/ELF32/ELF64 only. GUI launch relies on `ghidraRun <projectDir> <projectName>`; real behavior is unverified.
- Ghidra results may be incomplete, truncated by caps, or affected by analysis timeouts; warnings are imported and shown.

## Local AI assistant

- Only loopback endpoints; no remote providers, cloud inference or automatic server/model management.
- One active chat request at a time; token counts are estimates (4 chars/token budget with exact JSON sizing), not tokenizer-exact.
- Requires the user to install/run a compatible local server and select a model. Request timeout (1,000–600,000 ms, default 180,000 ms), context budget, max generated tokens, temperature, streaming and model are editable in Settings; custom headers are not exposed.
- Local model quality varies; output is shown as unverified AI text with citation validation but can still be wrong. No tool use is provided by design.
- AI persistence is only opt-in and only for a linked open project; it is excluded from manifest export. Export history reflects reports/manifests/comparison exports, not every preview.
- Live verification used one bounded request (`gemma3:4b` on local Ollama). llama.cpp was verified only with a mock HTTP server (no `llama-server` installed).

## Localization

- Romanian coverage is complete for the current catalog: all 1,471 extracted messages are translated (0 unfinished), with `tools/check_localization.py` validating placeholders and newline structure in CTest. Translations were produced with local Ollama assistance and terminology cleanup, not full native-speaker review; technical format names, brand strings and some loanwords remain intentional.
- PDF reports use built-in Helvetica/Courier with Latin-1 text; Romanian diacritics are transliterated and other non-Latin glyphs are replaced.
- QML uses logical pixel sizes and Qt 6 high-DPI handling with pass-through scale rounding; layouts were tested offscreen at scale factor 1.0 and 1.5, not manually on each desktop environment/DPI combination. Native file dialogs are attached to the active QML window as transient parent where available; manual dialog verification across desktop environments remains advisable.
- Keyboard tab focus, button Enter/Space activation, tree Up/Down/Left/Right navigation, tree current-row auto-scroll and accessibility names/roles are implemented; full screen-reader verification with Orca/NVDA was not performed.

## Platform, packaging, tests

- Linux only. POSIX `mmap`, `openat`, `linkat`, `fsync` paths have no Windows/macOS equivalent yet.
- No installer/packaging (`.deb`, AppImage, etc.), desktop icon or release signing is produced. The window icon uses an in-interface mark, not an installed theme icon.
- No clang-format enforcement; formatting is style-reviewed and CI checks whitespace/tabs/conflict markers.
- ThreadSanitizer was not run. Fuzz smoke was not run locally (no Clang compiler-rt); it is configured in CI. Real CI status is reported only after GitHub execution.
- No real vendor firmware validation was possible (no ASUS ROG Strix G16 G614FM 303/317 images were available). All fixtures are synthetic.
- No release signing/publishing pipeline; reproducible Release binaries are verified across build directories with `SOURCE_DATE_EPOCH=0` and path prefix maps. Real vendor firmware validation remains unavailable.
- ThreadSanitizer covers the 33-test headless subset excluding `tst_ai` (whose Qt/GLib networking path triggers an external `libglib-2.0` eventfd TSan report); normal Debug/Release jobs run `tst_ai` without TSan.
- Physical-display frame timing, cold/warm cache and multiple filesystems are not benchmarked; offscreen GUI event-loop gaps and 32/64/128 MiB synthetic workloads are measured by automated tools.

## Safety and reporting boundaries (by design, not bugs)

- Valid checksum/checksum-valid structures do not establish authenticity or absence of tampering.
- High entropy is not proof of encryption; writable+executable sections are not proof of exploitability; duplicate GUIDs are not proof of malicious modification; absent findings are not a security certification.
- No exploitation, firmware modification, patch generation, Secure Boot bypass or flashing capability exists or is planned.
