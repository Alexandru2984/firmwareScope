# Firmware and Binary Formats

## 0.6.0 embedded multi-format firmware and safe extraction

FirmwareScope 0.6.0 adds an independent embedded-format architecture in `src/formats` (probe, unified tree parser, filesystem parsers, safe extraction, Linux content analysis) with structural validation, lazy bounded readers, compressed wrappers, clear malformed/unsupported/truncated states and no mounting/execution/host symlinks. CLI `formats`, `embedded`, `embedded-analyze`, `extract-embedded`, `embedded-components` and GUI *Embedded & Filesystems* expose the same core. Full coverage and boundaries are documented in [docs/embedded-formats.md](docs/embedded-formats.md).

## 0.5.0 ACPICA/AML and security/component evidence

- ACPI tables discovered by the bounded scanner (including tables inside decoded LZMA/AMD-ZLIB streams) can be disassembled by an optional validated official ACPICA `iasl` executable; the ASL output is parsed statically into namespace objects (devices/methods/fields/operation regions/power/security references) with explicit per-table backend/status, while absence/failure falls back to bounded internal heuristic metadata. AML is never executed.
- Security metadata discovery covers EFI_SIGNATURE_LIST/X.509 DER metadata, executable certificate-table references, capsule/FMP metadata, ACPI TPM/security references and security-named module references; parsed structure/metadata is never treated as verified signatures, trust or runtime protection.
- Component evidence scans bounded leaf/decoded payloads with provenance plus module names and executable import/export symbol markers against offline versioned reference databases; SBOM exports (SPDX 2.3/CycloneDX 1.5) carry explicit identification/version confidence and do not invent versions/vendors/CVEs/licenses.


FirmwareScope identifies formats from validated structure, not from a single magic string. Unknown formats remain available in Hex Viewer, strings/entropy/statistics, raw comparison and report exports.

## Detection summary

- **UEFI firmware volume**: `_FVH` at offset `0x28`, non-nil/non-erased file-system GUID, in-bounds header length/length, power-of-two block map entries whose mapped size covers the declared volume length. Valid header checksum upgrades confidence to `confirmed`; otherwise `probable`.
- **Raw firmware**: no volume at offset 0, but one or more validated 8-byte-aligned embedded volumes found in the first 32 MiB (e.g. descriptor region before an FV). All validated embedded volumes are parsed, skipping overlaps.
- **FMP capsule**: capsule GUID `6DCBD5ED-E82D-4C44-BDA1-7194199AD92A`, header size ≥ 28 and multiple of 4, documented flag bits, **image size includes the capsule header** (UEFI `EFI_CAPSULE_HEADER` semantics). FMP items and nested firmware volumes are parsed with count/length limits.
- **Generic UEFI capsule**: documented capsule header structure with same bounds/flags and header-inclusive image size; vendor GUID is reported without interpretation. Layout is never guessed: the bounded payload is scanned at 8-byte alignment for fully validated `_FVH` volumes, skipping overlaps and reporting a warning when none validate; raw payload remains inspectable.
- **Real-firmware compatibility matrix (0.3.0, local official ASUS images, not committed)**:

| Case | 303 | 317 | Cross-check / notes |
| --- | ---: | ---: | --- |
| Detection | `uefi.capsule` (probable, vendor GUID `4A3CA68B-7723-48FB-803D-578CC1FEC44D`) | same | header size 0x800; CapsuleImageSize 0x02000800 = 33,556,480 B |
| Firmware volumes | 8 | 8 | UEFITool NE A78: 8 / 8 exact |
| FFS files | 809 | 812 | UEFITool NE: 809 / 812; non-padding GUID multiset exact |
| Sections | 2,688 | 2,698 | UEFITool NE: 2,688 / 2,698; type histogram exact (2 compressed, 51 GUID-defined incl. 2 AMD ZLIB) |
| Decoded streams / unsupported | 53 / 0 | 53 / 0 | parser warnings 0; 40.8 / 41.2 MB decompressed |
| Validated executables | 599 | 602 | discovery bound 1024; 594/596 executable-typed sections; LIEF 1.0.0 parsed 393 dumped PE files (370 PE32+, 23 PE32) |
| Structural compare 303→317 | — | — | 8 volumes, 798 files, 14 added, 11 removed, 1,152 content-changed (872 content, 226 executable, 28 relocation, 21 compression, 5 layout), 1 metadata change, 0 moved, 1,178 entries |
| ACPI raw-source scan | 0 | 0 | Known boundary: UEFITool's vendor PSP/ACPI sub-parser finds nested tables in decompressed/vendor payloads; FirmwareScope raw ACPI scanner does not parse those; AML never executed |

Regression fixtures/synthetic tests cover capsule header-inclusive sizes, vendor capsule embedded FVs, AMD ZLIB header/length/corruption, raw FREEFORM non-section payloads and exact RAW section streams. Reproduce parity with `tools/crosscheck_uefitool.py --inspect <inspect.json> --uefitool-report <report.txt>`.
- **PE/COFF**: `MZ`, in-bounds `e_lfanew`, `PE\0\0`, plausible COFF section count and optional-header magic (`0x10B`/`0x20B`). A bare `MZ` is not reported as recognized.
- **UEFI TE**: `VZ`, section count 1..96, in-bounds section table.
- **ELF**: valid class/data/version, non-zero type/machine and header size; section table bounds checked.
- **ACPI**: RSDP (`RSD PTR `, revision ≤ 2, length and checksums); recognized ACPI table signatures with length ≥ 36, in-bounds declared length, printable OEM fields and checksum. Embedded scanning requires the full validation set; an explicitly supplied offset-zero table with a checksum mismatch is still shown and flagged.
- **LZMA-alone candidate**: `0x5D` properties byte and a common dictionary size — marked `heuristic` and never decompressed automatically.

## Platform structure scanner (0.2.0)

`scanFirmwareStructures` runs separately from the UEFI tree and reports conservative platform metadata without executing or modifying the image. Unsupported matches remain explicit; semantics are never invented.

- **Intel flash descriptor**: signature `0x0FF0A55A` at offset `0x10`, minimum size `0x68`; FLMAP0/FLMAP1/FLMAP2 at `0x14`/`0x18`/`0x1C` and the flash component count from FLMAP0; region registers start at FRBA (`((FLMAP0 >> 16) & 0xFF) << 4`), up to 16 slots and never past FMBA, so FLMSTR registers are not decoded as regions. Base = `(reg & 0x7FFF) << 12`; limit = `((reg >> 16) & 0x7FFF) << 12 | 0xFFF`; erased/zero slots skipped; reversed limits unsupported; base beyond image unsupported; region extending past image end clamped with explicit warning. Fields include FLMAP values/density and raw region register/base/limit.
- **Intel microcode updates**: header version must be `1`, total size 1024-byte aligned and within `48..4 MiB`, dataSize nonzero ≤ total-header, loader revision ≤`0x100`, nonzero revision/processor signature/date, source in bounds and 32-bit little-endian word sum over the full update equal to zero. Valid entries report packed header fields, data/total size and checksum validity; near-valid updates failing checksum are reported as `unsupported` checksum mismatch. Scan is 16-byte aligned and bounded to first **64 MiB** by default (warning if truncated) and max 256 entries. Scan uses 256 KiB mapped chunks and pointer checks for performance.
- **AMD PSP directories**: recognition of `$PSP` (`0x50535024`) / `$PS2` (`0x50535032`) signatures at 16-byte alignment with conservative checks: header size multiple of 16 in `0x10..0x4000`, entry count ≤256, table within image; confidence `probable`; 32-bit zero-sum over the directory table is checked and reported, but vendor entry meaning is not interpreted. Raw 16-byte entry fields (`type`, `subType`, `size`, `offset`) are listed bounded up to 64 entries with warnings if raw ranges escape the image. Invalid header/table bounds emit an explicit unsupported candidate.
- **Compression/encapsulation relationships** remain represented in UEFI tree nodes and derived-source provenance; structure scanner is additive metadata, not a replacement parser.

## Evidence-based module roles

FFS file nodes record `moduleRole` and `moduleRoleEvidence` derived **only** from the FFS file type byte: PEI_CORE(0x04)/PEIM(0x06)→`pei`; DXE_CORE(0x05)/DRIVER(0x07)/APPLICATION(0x09)→`dxe`; COMBINED_PEIM_DRIVER(0x08)→`pei+dxe`; SMM(0x0A)/SMM_CORE(0x0D)→`smm`; COMBINED_SMM_DXE(0x0C)→`smm+dxe`; MM/MM_CORE(0x0E/0x0F)→`mm`. Unknown/raw/pad types have no role. No inference is made from file names, UI labels or payload content.

## GUID database provenance

Built-in GUID labels include their documented public source in `src/guid/GuidDatabase.cpp` (EDK2 public headers/PI/UEFI specification where applicable); no proprietary identifier database is bundled. User labels are marked local/unverified.

## Compression support

- **LZMA GUID-defined sections** (`EE4E5898-3914-4259-9D6E-DC7BD79403CF`): decoded from `dataOffset` to section end through liblzma (`lzma_auto_decoder`) with input cap, output cap, global decompressed budget, maximum ratio, memory limit and cancellation checks. Non-zero trailing data is rejected. Decoded bytes form a new derived `VectorByteSource`; child sections are marked `derived=true` and keep their logical offsets in that stream.
- **Uncompressed compression sections** (`CompressionType=0`): nested sections are parsed directly in the original stream (physical offsets preserved). Declared uncompressed length mismatch is flagged.
- **AMD ZLIB GUID-defined sections (`CE3233F5-2CD6-4D87-9152-4A238BB6D1C4`)**: decoded with RFC 1950 zlib inflate. Validates the 256-byte vendor header's `CompressedSize` against available payload length, enforces bounded input/output/ratio/time and cancellation, and rejects non-zero trailing data/errors while keeping raw bytes explicit.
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
- **Executable payload bound**: only executable payloads ≤ 64 MiB are inspected as executables; larger sections remain inspectable via hex and manual bounded disassembly. Firmware-wide executable discovery is bounded to **1,024** validated images per image (real ASUS 303/317 require 599/602; raising from 512 covered all sections).

## Dependency expressions

DXE (`sectionType 0x13`) and MM (`0x1C`) dependency expressions are parsed as bounded reverse-Polish expressions (BEFORE/AFTER GUID, PUSH GUID, AND, OR, NOT, TRUE, FALSE, SOR, END). PEI dependency expressions (`0x1B`/legacy) use a different grammar and are marked unsupported rather than guessed. Graph edges mean an explicit GUID reference matched, or failed to match, a parsed file GUID; no boot/execution order is inferred.

## 0.4.0 nested ACPI/AMD directory evidence and bounds

- **Raw ACPI API** (`scanAcpi`) remains unchanged. `scanAcpiInFirmware` scans the decoded/derived firmware node tree (bounded to 512 candidate streams, 2,048 discovered tables, 64 MiB per table and 2 MiB total derived scan cap) and calls the same signature/checksum/length validation for candidate table headers. Derived tables retain `derived=true`, `sourceKind=derived`, provenance path, `logicalOffset` (decoded stream) and `physicalOffset` (original container anchor); raw physical tables keep `derived=false`/`original`. ACPI table fields (FADT/MADT/MCFG/SRAT/SLIT/HPET/DMAR as before) are unchanged.
- **Bounded static AML metadata**: for DSDT/SSDT payloads, heuristic byte-pattern scanning reports length/flags summaries and candidate counts only (Name/Method/Device/Scope/OpRegion-like byte signatures), explicitly marked heuristic, never executed/decompiled and not a complete namespace. Candidate cap and truncation are reported. Raw-vs-derived ACPI scanner results are exposed in UI/CLI/reports/AI evidence; real ASUS 303/317 now discover 74 derived tables each (72 SSDT + 2 DSDT) matching UEFITool candidate counts while raw physical table count remains 0.
- **AMD vendor directory parser** (`StructureScanner.cpp`): documents/uses common header + version/entry-dependent directory header sizes, `$PSP`/`$PS2` cookies, Fletcher32 checksum validation over bounded header/table bytes, entry counts/sizes (16/24 documented cases) and raw field formatting (`idSel/id/l2Address/reserved`, `type/regionType/...`, `SPI block size`, etc.). Raw values are observations only, never followed or assigned vendor semantics; truncation, implausible bounds, checksum mismatch and unknown cookies remain explicit warnings/unsupported. Synthetic regression fixture updated to the documented layout and checksum/bounds tests.
- **Relationship graph** (`src/graph/RelationshipGraph.cpp`, `RelationshipGraphView`, `RelationshipPage.qml`): progressive expansion from image root, default caps 480 nodes / 1,000 edges / 48 children per expansion, explicit `more` truncation nodes, confirmed solid edges for structural containment/decoding/imports/exports/GUID duplicates/ACPI location/annotations and dashed inferred/tool edges for Ghidra function interpretation/versioned revision matches. Nodes retain provenance/logical/physical offsets/source kind; search/filter/zoom/pan/selection and accessible textual list. No execution, signature verification or vendor guess is implied.
