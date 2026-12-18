# Static Executable Analysis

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

## Optional LIEF cross-check evaluation

Evaluated on 2026-12-18:

- `python3 -c "import lief"` → `ModuleNotFoundError: No module named 'lief'`.
- `pkg-config --modversion lief` → not found; no system LIEF CMake package or library was present.
- Upstream tag `0.16.4` exists (`git ls-remote` tag object `10f74acfddc349552a0e48075b29424aeea1945a`).
  LIEF is Apache-2.0 and a large native dependency; it was not downloaded or added during this run.
- Decision: keep the native bounded parsers as the default and do not claim LIEF cross-checking.
  The independent synthetic fixtures (PE32+ with imports/exports/relocations/debug/certificate,
  TE, ELF64 with segment and relocation) are validated directly by Catch2 tests and report JSON.
  A future pinned LIEF (0.16.4 or newer reviewed release) cross-check should be an opt-in test tool
  with its own license notice and independent fixture comparison, not a runtime requirement.

## Tests

`tests/unit/test_analysis.cpp` covers PE/TE/ELF valid parsing, architecture/entry mapping, PE
metadata/import hint/relocation type/debug/certificate fields, ELF segments and relocations,
malformed/unsupported/unrecognized statuses, truncated headers, and plain-MZ rejection.
Reports include the additional metadata additively under the existing report schema.
