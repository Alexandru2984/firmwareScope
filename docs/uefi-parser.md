# UEFI Parser

## 0.6.0 dependency reconstruction and boot-stage projection

`src/firmware/DependencyAnalysis.{h,cpp}` and CLI `deps` reconstruct static module relationships from parsed FFS files and their dependency-expression sections (DXE 0x13, PEI 0x1B, MM 0x1C):

- Aggregates bounded depex expressions per module, reporting valid/complete/partial/truncated states and readable token summaries; expressions are never evaluated or executed.
- Resolves referenced GUIDs against parsed module file GUIDs as `resolvedDependencyGuids` edges; other GUIDs are preserved as `unresolvedReferenceGuids` (they may represent protocols, PCDs or external modules and are not automatically claimed missing modules).
- Detects static cycles with bounded DFS and reports cycle candidates with a limit note (not proof of runtime deadlock/failure).
- Projects modules into SEC/PEI/DXE/SMM/MM/other buckets only from validated FFS file-type values; combined PEIM/DXE (0x08) and SMM/DXE (0x0C) caveats are retained in evidence text. This is not runtime dispatch order.
- `RelationshipGraph` consumes the projection to add bounded `dependency-group`, `boot-stage`, `dependency-module`, `dependency-cycle` and `depex-dependency` nodes/edges with probable/heuristic confidence; GUI Graph page can trigger analysis and Relationship page displays it. Real ASUS 303 local read-only run: 805 modules, 573 with depex (570 valid/571 complete), 3 resolved edges among parsed modules, 2,417 unresolved GUID references, 0 static cycles (unresolved references not claimed missing).


Source: `src/firmware/FirmwareParser.cpp`, `src/firmware/Decompress.cpp`. Core API in `src/firmware/FirmwareParser.h` is independent of Qt Widgets/QML.

## Bounds and output model

`FirmwareNode` distinguishes:

- `physicalOffset`: for original nodes the real offset in the image; for derived nodes the physical anchor of the containing compressed section (never a fake decoded physical offset).
- `logicalOffset` / `sourceOffset`: offset within the node's byte stream (`source`). For derived nodes this is an offset in the decoded stream.
- `size`, `headerSize`, `payloadSize = size - headerSize`.
- `derived`, `provenance` (`Original image bytes` or e.g. `LZMA-decoded stream from section at 0x...`).
- `guid`, `attributes`, `attributesText`, `integrity` (`valid`, `invalid`, `unverified`, `unsupported`, `not-applicable`), `warnings`, `supported`, `detail`.
- For compressed/GUID-defined nodes: `decodedSource`, `decodedSize`.

Every node keeps a shared pointer to its byte source. The parser never copies whole images into new buffers.

## Firmware volume

Reads the fixed FV header (`0x00..0x37`), validates signature, file-system GUID, header length (`0x38..0x10000`), declared length, bounds and a 16-bit modular header checksum. Block map entries are validated (power-of-two block length, 64-entry cap, arithmetic overflow checks) and should cover the declared volume length. An extended header GUID/size is validated when present. Files begin at the 8-byte-aligned end of the header/extended header.

A malformed volume or checksum mismatch is surfaced as `integrity=invalid` with explicit warnings. Available data is still examined within clamped bounds; parsing never continues outside the volume. Free space marked by erased `0xFF` bytes is represented as a `FreeSpace` node.

## FFS files

- Standard 24-byte header and `FFS_ATTRIB_LARGE_FILE` 32-byte header (`ExtendedSize`, 64-bit).
- GUID, type, attributes, 24-bit or 64-bit size, state byte.
- Header checksum verification follows the PI FFS definition (header words with State and both checksum bytes treated as zero must sum to zero). When `FFS_ATTRIB_CHECKSUM` is set, file-data bytes plus the file checksum byte must sum to zero; otherwise the file checksum byte must be `0xAA`.
- File type labels cover RAW, Freeform, Security Core, PEI/DXE/SMM/MM cores and drivers, combined images, application, FV image, PAD and unknown vendor values.
- RAW and PAD files carry no sections by default. RAW files whose complete payload walks as an exact, bounded section stream (known section types, in-bounds sizes, exact end alignment, max 65,536 headers) are exposed as section-bearing with `rawSectionStream=yes`; otherwise RAW payloads remain opaque (`rawPayload=N`). FREEFORM files with non-section payloads (for example vendor audio/data blobs) remain valid with `rawFreeformPayload=N` when the first header is implausible. Known section-bearing file types (and vendor file types where section headers validate) are passed to the section parser.
- A declared size below the header size or an invalid all-`0xFFFFFF` size produces an explicit invalid placeholder and stops parsing that volume's remaining file area (the next boundary cannot be trusted). A file extending past the volume is clamped, marked invalid/truncated and parsed best-effort up to the volume end.
- Warnings and invalid checksums are attached to the node; they do not abort independent volumes/files.

## Sections

- 4-byte common header (24-bit size + type) and extended header when size24 is `0xFFFFFF` (32-bit `ExtendedSize` at offset 4; 8-byte header).
- Section types: compression, GUID-defined, disposable, PE32, PIC, TE, DXE depex, version, user-interface, 16-bit compatibility, firmware-volume image, freeform subtype GUID, raw, PEI depex/MM depex.
- Sections are 4-byte aligned; advance cannot regress (loop protection). Padding/erased tails become padding nodes or warnings.
- **Compression**: reads uncompressed length + type; type 0 parses nested sections at physical offsets; type 1 uses the bounded UEFI standard decoder and parses decoded nested sections on a derived stream. Declared/stream length mismatches, corrupt tables, back-reference bounds, input/output/ratio/time limits and cancellation are enforced; failures keep raw compressed bytes accessible and mark the section invalid/unsupported.
- **GUID-defined**: reads definition GUID, `dataOffset`, attributes; validates data offset; decodes LZMA GUID with bounded liblzma (ratio budget based on complete compressed input size), Tiano GUID with bounded EDK2-derived version-2 decoder, and AMD ZLIB GUID (`CE3233F5-...`) with bounded zlib after validating its 256-byte header compressed size; unknown GUID processing is unsupported and raw payload remains available. Decoded children are parsed with a derived `StreamCtx` whose anchor is the compressed section's `physicalOffset`, preserving original physical provenance.
- **Disposable**: parses nested sections in the same stream.
- **Firmware-volume image**: invokes the FV parser on the payload with an invalid-node fallback.
- **UI section**: extracts the first printable UCS-2 name candidate and applies it to the direct parent file when reliable.
- **Freeform subtype GUID**: exposes the 16-byte subtype GUID.
- **PE32/TE/PIC/RAW/Freeform/depex**: stored for specialized analysis tools.

## Resources and limits

Configurable `ParseOptions`: `maxDepth` (24), `maxNodes` (250000), `maxFilesPerVolume` (65536), `maxFirmwareVolumes` (64), `maxDecompressedPerStream` (96 MiB), `maxTotalDecompressed` (384 MiB), `maxDecompressionRatio` (512). Decompression adds liblzma memory limit (128 MiB) and cancellation checks. Tests exercise depth, node and decompression budgets.

## Memory residency

`FileByteSource` maps files read-only and `ByteSource::releaseRange` lets consumers evict mapped pages with `MADV_DONTNEED` (including a 64 KiB guard band for kernel fault-around) without changing content; subsequent reads refault. The parser releases each processed file's range, and streaming hashing/search/raw-compare/structural-compare release consumed chunks. Synthetic 512 MiB workloads run at ~31.5 MiB peak RSS warm and cold (see `docs/performance.md`).

## Capsules

FMP capsules validate version 1, driver/payload item counts, table bounds, item offsets, image-header versions (1..3), image/vendor-code sizes, and expose `FmpImage` nodes. Payloads that begin with a valid FV are parsed as nested volumes; embedded drivers are labelled separately. Generic vendor capsules validate the documented capsule header where `CapsuleImageSize` includes the header, then scan the bounded payload for validated `_FVH` firmware volumes without guessing vendor layout. Real ASUS capsule payloads include AMD ZLIB-compressed nested volumes and exact RAW-file section streams mirrored by UEFITool NE parity tests.
