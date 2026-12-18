# Static Executable Analysis

## 0.6.0 advanced executable comparison

`src/comparison/ExecutableCompare.{h,cpp}` and CLI `compare-exec` statically compare two ELF/PE/TE payloads without executing them:

- Normalized metadata includes format/architecture/bits/endianness, raw SHA-256, section names/content SHA-256/addresses/offsets/flags, imports, exports, needed libraries, build ID/debug references, compiler/linker comment, stripped state and symbol/function counts.
- Change classes are explicit and confidence-labelled: `identical`, `metadata_only`, `relocated_unchanged`, `symbol_table_only`, `imports_exports_changed`, `sections_modified`, `different_implementation` (heuristic), `different_format_or_architecture`, `unsupported`.
- `renderExecutableComparisonHtml` produces self-contained escaped HTML; JSON schema `firmwarescope.executable-comparison.v1` carries both normalized executables and detail rows.
- Synthetic tests cover PE metadata-only/code-modification/import-change, ELF relocation/unchanged vs code modification, format mismatch and HTML escaping. These are heuristic structural classifications, not proof of behavior, intent or safety.


FirmwareScope statically parses PE32/PE32+, UEFI TE Images and ELF32/ELF64 payloads with bounded
native readers. The image is treated as hostile bytes; nothing is loaded, executed or emulated.

## Evidence and status model

`ExecutableInfo::parseStatus` distinguishes:

- `unrecognized`: no validated container magic (including empty input);
- `malformed`: recognized prefix but truncated/invalid header, table bounds or fields;
- `unsupported`: recognized container with an unsupported optional-header magic or ELF class/encoding;
- `valid`: all required headers/section bounds validated; warnings still record suspicious but non-fatal observations.

`recognizedMagic` remains a separate boolean so a malformed `MZ` file is not mistaken for a validated PE.
Checksums, signatures and trust chains are never treated as verified.

## Extracted metadata (bounded)

- **PE32/PE32+**: format, machine/architecture, bits, endianness, subsystem value/label, linker version,
  COFF characteristics with observed flag labels, timestamp, image base, entry point and validated
  section mapping, section/header alignment, size of image/headers, optional-header checksum (shown
  as not verified), DLL characteristics with observation labels, section table (virtual/raw ranges,
  characteristics), exports (name/ordinal/RVA and forwarder target when inside the export directory),
  imports (library/name/ordinal/address RVA and hint when present), base relocation blocks/entries
  with type histogram, debug directory entries, attribute certificate table presence/offset/size.
- **UEFI TE**: machine/architecture, subsystem, stripped-size adjustment, entry point, image base,
  section table with adjusted virtual/raw mapping, relocations and debug directory. TE headless
  Ghidra import remains unsupported; Capstone disassembly works with its architecture mapping.
- **ELF32/ELF64** (little or big endian): class/endianness/OS ABI/type/flags, machine/architecture,
  entry point, program-header summary and bounded segments (type/flags/offset/vaddr/filesz/memsz),
  section table/names, symbol tables (basic undefined/global symbols as imports/exports), and
  relocation-section entry count with bounded type histogram. Section mapping is file-backed only;
  virtual tails are not treated as file bytes.

## Malformed and inconsistent input handling

- Table counts/ranges are checked with checked arithmetic and bounded inspection limits (sections,
  symbols, relocations, segments, imports/exports, debug entries).
- Section/segment extents outside the image are clamped and flagged truncated; raw mappings are
  never guessed.
- PE32+ with a 32-bit COFF machine, PE32 with a 64-bit machine, non-power-of-two/zero alignments,
  misordered alignments, missing entry-point backing and malformed tables produce warnings while
  leaving validity/status honest.
- Relocation blocks with invalid sizes, out-of-range mappings or excessive counts stop safely with
  bounded warnings; malformed symbol/export/import tables do not abort independent inspection.
- A high-entropy or writable+executable section is an observation only, never a vulnerability claim.

## Optional LIEF cross-check (0.3.0)

- LIEF 1.0.0 (Apache-2.0) was installed only in an isolated `/tmp/opencode/venv-lief` environment for
  independent cross-checking; it is **not** a build/runtime dependency, is not vendored, and its
  output is not parsed by FirmwareScope.
- Cross-check results (2026-12-18): LIEF parsed the benign ELF fixture (`benign_ghidra_sample`)
  entry `0x401050`/image base `0x400000` and the MinGW PE fixture (`benign_pe_fixture.exe`) entry
  RVA `0x1420` / VA `0x140001420`, matching the synthetic/real-Ghidra fixture expectations. On the
  real ASUS 303 UEFITool dump directory, LIEF parsed **393** MZ/PE files (370 PE32+, 23 PE32; 380
  unique SHA-256 because duplicate files were dumped at multiple paths). FirmwareScope parsed the
  same executable-typed section population (385 PE32 + 209 TE sections; 599 validated executable
  images including raw/nested section payloads, cap 1024). Differences in the raw/nested dump count
  are due to extraction/scoping, not a conflicting PE interpretation on shared fixtures.
- Decision: keep native bounded parsers as the default and document `tools/crosscheck_uefitool.py`
  for UEFITool structural parity; LIEF remains an optional external oracle, not integrated.

## Tests

`tests/unit/test_analysis.cpp` covers PE/TE/ELF valid parsing, architecture/entry mapping, PE
metadata/import hint/relocation type/debug/certificate fields, ELF segments and relocations,
malformed/unsupported/unrecognized statuses, truncated headers, and plain-MZ rejection.
Reports include the additional metadata additively under the existing report schema.
