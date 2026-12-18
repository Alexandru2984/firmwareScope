# Firmware and Binary Formats

FirmwareScope identifies formats from validated structure, not from a single magic string. Unknown formats remain available in Hex Viewer, strings/entropy/statistics, raw comparison and report exports.

## Detection summary

- **UEFI firmware volume**: `_FVH` at offset `0x28`, non-nil/non-erased file-system GUID, in-bounds header length/length, power-of-two block map entries whose mapped size covers the declared volume length. Valid header checksum upgrades confidence to `confirmed`; otherwise `probable`.
- **Raw firmware**: no volume at offset 0, but one or more validated 8-byte-aligned embedded volumes found in the first 32 MiB (e.g. descriptor region before an FV). All validated embedded volumes are parsed, skipping overlaps.
- **FMP capsule**: capsule GUID `6DCBD5ED-E82D-4C44-BDA1-7194199AD92A`, header size ≥ 28 and multiple of 4, documented flag bits, bounded image size. FMP items and nested firmware volumes are parsed with count/length limits.
- **Generic UEFI capsule**: documented capsule header structure with same bounds and documented flag bits; vendor GUID is reported without interpretation. Layout is never guessed; if the payload begins with a valid FV it is exposed, otherwise the raw payload remains inspectable.
- **PE/COFF**: `MZ`, in-bounds `e_lfanew`, `PE\0\0`, plausible COFF section count and optional-header magic (`0x10B`/`0x20B`). A bare `MZ` is not reported as recognized.
- **UEFI TE**: `VZ`, section count 1..96, in-bounds section table.
- **ELF**: valid class/data/version, non-zero type/machine and header size; section table bounds checked.
- **ACPI**: RSDP (`RSD PTR `, revision ≤ 2, length and checksums); recognized ACPI table signatures with length ≥ 36, in-bounds declared length, printable OEM fields and checksum. Embedded scanning requires the full validation set; an explicitly supplied offset-zero table with a checksum mismatch is still shown and flagged.
- **LZMA-alone candidate**: `0x5D` properties byte and a common dictionary size — marked `heuristic` and never decompressed automatically.

## Compression support

- **LZMA GUID-defined sections** (`EE4E5898-3914-4259-9D6E-DC7BD79403CF`): decoded from `dataOffset` to section end through liblzma (`lzma_auto_decoder`) with input cap, output cap, global decompressed budget, maximum ratio, memory limit and cancellation checks. Non-zero trailing data is rejected. Decoded bytes form a new derived `VectorByteSource`; child sections are marked `derived=true` and keep their logical offsets in that stream.
- **Uncompressed compression sections** (`CompressionType=0`): nested sections are parsed directly in the original stream (physical offsets preserved). Declared uncompressed length mismatch is flagged.
- **UEFI standard compression (`CompressionType=1`)**: decoded with the bounded audited EDK2-derived UEFI version-1 decoder; declared section length is checked against the compressed stream header and decoded nested sections use a derived stream.
- **Tiano-compatible GUID-defined compression (`A31280AD-481E-41B6-95E8-127F4C984779`)**: decoded with the bounded audited EDK2-derived Tiano version-2 decoder; nested sections use a derived stream.
- **LZMA-F86 GUID (`D42AE6BD-1352-4BFB-909A-CA72A6EAE889`)**: present in the GUID label database; not decoded in this build.
- **Unknown compression/GUID processing**: marked `unsupported`; no fake decoding or structure guessing.

## ACPI tables

Supported decoded summaries: FADT (fixed fields and 64-bit X fields when present), MADT (entry counts, enabled processor flags, malformed/truncated entries), MCFG (allocation ranges), SRAT (entry type counts), SLIT (locality count, distance matrix range), HPET, DMAR (remapping structure count), RSDT/XSDT (entry count; physical addresses are not dereferenced), and DSDT/SSDT (AML payload listed as raw bytes only). AML is never executed or decoded.

## Executables

- **PE32/PE32+**: sections, characteristics, RVA→file offset mapping only through validated raw-backed sections, entry point mapping, export names/functions, import descriptors/thunks (names or ordinals), base relocations count, debug directory entries, certificate table presence (never verification). Counts and strings are capped; malformed tables are flagged.
- **TE**: TE header semantics are used directly: section virtual addresses and raw pointers are adjusted by `StrippedSize - sizeof(TE_IMAGE_HEADER)`, with underflow/invalid mapping warnings. No PE import/export directories are invented for TE. Entry mapping uses the adjusted section table.
- **ELF32/64** (little or big endian): header, program table bounds check, section table, section flags, `.dynsym`/`.symtab` basic import/export classification, names via section string table. Extended section count and `shstrndx` are handled; counts capped.
- **Executable payload bound**: only executable payloads ≤ 64 MiB are inspected as executables; larger sections remain inspectable via hex and manual bounded disassembly.

## Dependency expressions

DXE (`sectionType 0x13`) and MM (`0x1C`) dependency expressions are parsed as bounded reverse-Polish expressions (BEFORE/AFTER GUID, PUSH GUID, AND, OR, NOT, TRUE, FALSE, SOR, END). PEI dependency expressions (`0x1B`/legacy) use a different grammar and are marked unsupported rather than guessed. Graph edges mean an explicit GUID reference matched, or failed to match, a parsed file GUID; no boot/execution order is inferred.
