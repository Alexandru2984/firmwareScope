# Embedded Firmware Formats, Safe Extraction and Linux Analysis

## 0.6.0 architecture

FirmwareScope 0.6.0 adds an independent embedded-format subsystem under `src/formats` while keeping the verified 0.5.0 UEFI/ACPI/security/component core intact. Formats are accepted only after structural validation; a magic signature alone never yields a confirmed detection.

| Layer | Source | Responsibility |
| --- | --- | --- |
| Format probe | `src/formats/FormatProbe.cpp`, `EmbeddedInternal.h` | Bounded structural probes for TRX, U-Boot uImage, FIT/FDT, SquashFS 4, CramFS, CPIO newc/CRC, ext2/3/4, UBI big-endian headers, UBIFS superblock/node CRC validation, gzip/XZ/LZMA-alone/Zstd/BZip2/LZ4 signatures and UEFI/PE/TE/ELF/ACPI delegation. Decompression uses linked bounded decoders (zlib, liblzma, libzstd) and a built-in bounded LZ4 frame decoder. |
| Embedded tree parser | `src/formats/EmbeddedParser.cpp` | Bounded container/partition/tree parsing, CRC/size/offset validation, compressed-wrapper decoding with ratio/byte/time/depth/node budgets, FIT image payload extraction, big-endian UBI volume-table/LEB mapping, UBIFS tree/data parsing (`src/formats/Ubifs.cpp`), lazy `EmbeddedContentReader` slices, and explicit malformed/unsupported/truncated warnings. |
| Filesystem parsers | `src/formats/FilesystemParsers.cpp`, `src/formats/Ubifs.cpp` | CPIO newc/CRC, CramFS, SquashFS 4 (zlib/XZ/lzma metadata/files), ext2/3/4 (extent trees, indirect blocks, directories, fast symlinks) and bounded UBIFS (superblock/inode/dentry/data nodes with CRC-32 checks and none/LZO1X/raw-deflate/zstd block decoding) parsed read-only with lazy file content readers. |
| Safe extraction | `src/formats/EmbeddedExtract.cpp` | `openat`/`O_NOFOLLOW`/`O_EXCL` extraction into a newly created application-owned directory, with no-clobber publication, bounded file/entry/depth/byte counts, metadata-only symlinks/special files, verified hardlinks when representable, and a metadata sidecar. |
| Embedded Linux analysis | `src/formats/EmbeddedAnalysis.cpp`, `src/executables/ElfMetadata.cpp` | Static file classification, ELF32/64 sections/DT_NEEDED/symbols/build ID/compiler comments, package manifests (`opkg`, `dpkg`, `apk`, `os-release`), configuration/startup/web text evidence, certificates, present-vs-referenced path separation and explicit limitations. |
| Embedded provenance/SBOM | `src/component/ComponentInventory.cpp` (`analyzeEmbeddedComponents`, `compareComponentInventories`) | Evidence-linked component findings from embedded packages/ELF symbols/needed libraries/paths/text, conflict detection, cross-version observed deltas, SPDX 2.3/CycloneDX 1.5 exports with provenance properties. |

All parsers return bounded results and propagate cancellation. Node budget, depth, decompressed bytes/ratio, metadata, CPU time and read limits are enforced by `EmbeddedLimits`. No embedded payload, ELF, script or extracted file is ever executed, mounted or passed to a shell.

## Format coverage and honest boundaries

| Format | Structural validation | Parsing / extraction status | Explicit limits |
| --- | --- | --- | --- |
| Broadcom TRX | `HDR0`, length/version, monotonic partition offsets, CRC-32 over offset+12..end | Partitions parsed recursively as bounded views | CRC mismatch is retained as probable/malformed evidence, never confirmed |
| U-Boot uImage | 64-byte header, header CRC-32 with field zeroed, payload bounds, data CRC-32 | Single/multi-file (`type=4`) parsing, gzip/LZMA/Zstd payload decoding, nested format probing | Unsupported compression ids reported raw; payload CRC mismatch warned; header CRC mismatch rejected |
| Android boot image | `ANDROID!` magic + header v0-v4, page power-of-two/alignment, header/component bounds, checked layout arithmetic | Kernel/ramdisk/second/recovery DTBO/DTB/signature component metadata and bounded SHA-256; recursive decoding of compressed ramdisk/containers | Declared OS version/patch/cmdline/addresses are header metadata, not runtime facts; stored id bytes are not verified as signatures |
| Android sparse image | Little-endian magic/version, file/chunk header sizes, block size/count bounds, chunk type/payload/total validation, checked output block accounting | Bounded expansion (default 96 MiB / ratio 512 budgets), RAW/FILL/DONT_CARE chunks, CRC-32 chunk and optional header checksum verification, recursive parsing of expanded derived bytes | Expansion refused explicitly on truncation/cap/checksum mismatch; derived expansion never marked original physical bytes |
| FIT / Flattened Image Tree | FDT header/version/offset bounds, structure BEGIN/END tokens, property bounds, `/images/*/type` | FIT image data extraction, optional compression decoding, nested format parsing | External-data references not fetched; node/image counts bounded |
| Plain FDT | Same structural FDT validation without `/images` type properties | Bounded property/node summary tree | Binary property values are summarized, not dynamically interpreted |
| SquashFS 4 | Superblock magic/class/compression/log/block size, table bounds, inode count, sentinel (`0xFFFFFFFFFFFFFFFF`) handling | Little/big-endian metadata, zlib/XZ/lzma file and fragment reads, directories, symlinks, device metadata | zstd/lz4 superblock or unsupported feature cases remain metadata-only with explicit warnings; unknown compression not decoded |
| CramFS | Magic `0x28cd3d45`, `"Compressed ROMFS"`, size, file count, root inode | Little/big-endian inode tree, lazy compressed file blocks, symlink/device metadata | Block/data bounds enforced; corrupt entries warned/skipped |
| CPIO newc / CRC | `070701`/`070702`, ASCII hex fields, NUL name, 4-byte `header+name` alignment, size bounds | Files/directories/symlinks/devices/hardlinks; trailer warning when absent; CRC-variant sum checked | Traversal/unsafe names skipped with warnings; archive stops at first invalid/truncated record |
| ext2/3/4 | Superblock at +1024, `0xEF53`, geometry/descriptor size, `blocksCount` bounds | Inode modes, extent/indirect block maps, directories, fast symlinks, lazy file reads | Journal replay, ext encryption, inline data and bigalloc contents are not decoded; warning when detected |
| UBI | Big-endian EC header magic/version/VID+data offsets, kernel CRC-32; big-endian VID header magic/version/volume/lnum/data size/sqnum/CRC; layout-volume 172-byte VTBL records with CRC | PEB size discovery, duplicate LEB mapping selection by sqnum, volume table/mapping validation, UBIFS descent into bounded read-only filesystem trees, nested format fallback on first LEB | Non-UBIFS volumes remain opaque metadata; no flash writes, wear-leveling simulation, mounting or repair; staged updates report update markers |
| UBIFS | Superblock node CRC-32/geometry/format version 4-5/key hash/format, inode/dentry/data node CRC-32 and bounds | Read-only inode/dentry tree with lazy file readers, inline symlink/device descriptors, hardlinks, none/LZO1X/raw-deflate/zstd 4096-byte block decoding, per-block output/ratio bounds | Journal replay, orphan cleanup, LPT reconstruction, encrypted content decryption and authentication/HMAC verification are not implemented; unsafe/cyclic names skipped; unsupported compression ids fail explicitly |
| GZIP / XZ / LZMA-alone / Zstd | Magic + header flag checks; bounded decompression for gzip, XZ, LZMA-alone and zstd | Nested format parsed from decoded bytes with derived provenance | Ratio/output/input/time budgets; corrupt or over-limit streams remain raw evidence |
| LZ4 frame | Magic and frame header | Independent and linked blocks, stored blocks, output/ratio/time limits | Checksums are skipped, not verified; dictionaries are refused |
| BZip2 / LZ4 legacy | Structural signature/header check | Recognized but **not decoded** (no linked decoder) | Explicit unsupported warning; bytes preserved |
| PE/TE/ELF/ACPI | Delegated to validated core detectors | Embedded tree entry plus existing UEFI/executable/ACPI analysis paths | PE/TE/ELF large files bounded by read limits |

### Explicit validation examples

- A file starting with `HDR0`, `070701`, `\xD0\x0D\xFE\xED` or uImage magic but with invalid lengths/offsets/CRC is reported as raw container plus a malformed-signature warning; it is not treated as a valid format.
- uImage headers whose compression field conflicts with a directly recognized SquashFS payload are flagged; the payload is parsed structurally as uncompressed data rather than blindly decompressed.
- TRX/uImage CPIO alignment follows the standard `align4(110 + namesize)` layout for the combined header+name field.
- Candidate containment filtering suppresses nested signatures already covered by an outer validated container; inner content is parsed through the container with derived provenance.

## Safe extraction

`firmwareScope extract-embedded <image> --output PARENT_DIR [--json]` invokes `extractEmbeddedFilesystem`.

- The destination parent must be an existing non-symlink directory; an existing final destination is refused. A randomized temporary directory is created with `O_NOFOLLOW`, populated and atomically published with `renameat2(RENAME_NOREPLACE)` when available (with a checked fallback). On failure/cancellation the temporary workspace is removed.
- All path components reject `.`/`..`, slashes, backslashes, NUL and >255-byte names. Directories/files are created relative to already-open directory descriptors with `O_NOFOLLOW`; files are written to a temporary `O_EXCL` inode, fsynced and published with no-clobber `linkat`.
- Only regular files and directories are materialized. Symlinks, character/block devices, FIFOs and sockets are **never created on the host**; they are recorded in the metadata sidecar with their recorded target/mode/device metadata and counted as skipped metadata-only entries.
- Extracted files are mode `0600` (never executable); original mode/uid/gid/mtime/inode/nlink and provenance are retained in `.firmwarescope-filesystem-extraction.json`.
- Hardlinks are represented as real host hardlinks when the previously extracted target is safely inside the extracted tree; otherwise content is written as a separate non-executable regular file with an explicit note.
- Bounds cover maximum files/entries (`maxExtractFiles`), per-file bytes (`maxFileExtractBytes`), total bytes (`maxExtractTotalBytes`), directory depth and metadata entries; truncation is reported and never silently claims complete extraction.
- The metadata sidecar schema is `firmwarescope.filesystem-extraction.v1`.

## Embedded Linux analysis and provenance

`embedded-analyze` and GUI *Embedded & Filesystems* produce static findings with clear separation:

- **Files actually present** in parsed filesystem(s) vs **references only** in configs/scripts/web text (`referenceOnlyCount`, `targetPresentInImage=false` for unresolved paths).
- **ELF metadata**: format/bits/endianness, arch, PIE/shared/relocatable flags, interpreter, soname, `DT_NEEDED`, rpath/runpath, `.note.gnu.build-id`, `.comment`, symbol/function counts and bounded imported/exported symbol samples.
- **Packages**: explicit `opkg` (`/var/lib/opkg/status`, `/usr/lib/opkg/status`), `dpkg` (`/var/lib/dpkg/status`) and `apk` (`/lib/apk/db/installed`) records plus `os-release`; package version is only taken from explicit manifest records.
- **Text/config/startup/web**: bounded static lines with path/network/tool reference extraction; no code execution, no shell interpretation.
- **Certificates**: embedded PEM/DER X.509 metadata parsed only; `signatureVerified=false` in embedded structural analysis; optional cryptography is a separate explicit operation.
- **Component evidence**: `analyzeEmbeddedComponents` links each finding to stable evidence IDs and node indexes/paths. Consumer packages whose names contain a component name (e.g. `lighttpd-mod-openssl`) are not used as OpenSSL version sources. Conflicting explicit package versions are reported as conflicts with no arbitrary single version inferred.
- **Cross-version**: `compareComponentInventories` reports added/removed/version/identification/advisory/conflict deltas as observed metadata changes only; it does not assert vulnerability introduction/removal.

## CLI examples

```sh
firmwareScope formats image.bin --json
firmwareScope embedded image.bin --json --max-nodes 30000 --max-depth 12
firmwareScope embedded-analyze image.bin --json
firmwareScope embedded-components image.bin --json
firmwareScope embedded-components image.bin --format spdx --output out.spdx.json
firmwareScope embedded-components image.bin --format cyclonedx --output out.cdx.json
firmwareScope extract-embedded image.bin --output /selected/new-parent --json
firmwareScope component-diff old.bin new.bin --embedded --json
```

## Local validation summary

- Open-source SquashFS/CramFS/ext2 fixtures (`tests/fixtures/embedded/`) include ELF executable/shared library, symlink, config, startup script and web files; all parse lazily with matching extracted hashes and no host symlink creation.
- NETGEAR RAX40 V1.0.6.106_1.0.1 official image (local `/tmp/opencode`, untracked): detected as raw container with validated uImage at `0x49`, nested rootfs uImage at `0x91` (direct SquashFS with compression-field conflict warning) and LZMA kernel uImage; extracted bounded tree contains 4,602 nodes/3,738 files/2 filesystems and analyzes 277 executables, 304 shared libraries, 145 kernel modules, 467 packages and 10 certificates with 1 trailing-data warning; embedded component analysis links OpenSSL 1.0.2t-1 and zlib 1.2.11-2 from explicit opkg records without consumer-package conflicts.
- OpenWrt 23.05.5 official x86-64 SquashFS rootfs (local `/tmp/opencode`, untracked): verified format/ELF/package/OS evidence: 1,402 nodes/1,069 files/1 filesystem, 46 executables, 48 shared libraries, 67 kernel modules, 152 package records, 8 certificates, 317 config/text findings and 1,024 bounded references (716 reference-only), BusyBox 1.36.1 and OpenWrt 23.05.5; bounded node/reference caps flagged truncated where applicable.
- Synthetic tests cover TRX CRC valid/invalid, uImage multi-file/compressed/CRC mismatch/bomb limits, FIT/FDT tokens and nested extraction, CPIO newc/CRC/hardlinks/traversal, UBI big-endian headers/volumes, UBIFS superblock/inode/dentry/data/LZO/zlib/zstd/malformed traversal/cycle/truncation cases, gzip/XZ/Zstd wrappers, malformed/base cases, cancellation and extraction no-clobber/symlink/bounds.
- Local real-format check (untracked `/tmp/opencode/ubi-real/root2.ubi` produced with system `mkfs.ubifs -m 2048 -e 129024 -c 32` and `ubinize -m 2048 -p 128KiB -s 512`): UBI detection, volume mapping and UBIFS LZO file extraction verified `hello.txt`, `etc/config.conf` and 5000-byte `bin/big.bin` SHA-256 values plus metadata-only symlink/device handling; no vendor input committed.


## 1.6.0-dev additions: Android boot/sparse and FSI-BOOT rules

- `parseAndroidBootImage()` validates headers v0-v4 (including v4 signature component), computes
  checked page-aligned layouts and bounded component hashes, and exposes structured JSON via
  `firmwarescope.android-boot.v1`. `parseAndroidSparseImage()` validates sparse headers/chunk tables
  and `expandAndroidSparseImage()` performs bounded expansion with CRC-32 chunk/header checksum
  verification. `firmwarescope.android-sparse.v1` records chunk offsets/types/sizes.
- Both formats are integrated into `probeEmbeddedFormats()`, recursive `analyzeEmbeddedImage()`
  parsing, `analyzeEmbeddedResearch()` (`androidBootImages`, `androidSparseImages`, boot components,
  address ranges, support matrix, comparison counts), CLI `formats`/`embedded`/`embedded-research`
  and the firmware intelligence pipeline.
- `FSI-BOOT-001..003` conservatively flag parsed Android boot cmdline declarations for permissive
  SELinux, disabled dm-verity/vbmeta verification directives and debug/root authorization
  properties. They are confirmed static header-content findings with explicit limitations; they do
  not prove runtime property values, bootloader behavior or compromise.


## 1.6.0-dev continuation: read-only UBI/UBIFS parsing

- The UBI probe/parser now follows the on-flash big-endian header format and kernel CRC-32
  convention (`~0` initial value, no final inversion), validates EC/VID/VTBL header CRCs with
  bounds, maps LEBs by highest sequence number and descends into UBIFS volumes. Invalid VID/hdr
  data no longer silently maps bytes.
- `src/formats/Ubifs.cpp` validates superblock geometry/version/key fields, scans LEB node streams
  with node CRC-32 validation for metadata nodes, resolves inode/dentry trees from root inode 1,
  rejects traversal/unsafe names, prevents directory cycles and exposes lazy file readers with
  per-4096-byte-block decompression limits for none, LZO1X (pure bounded decompressor),
  raw zlib/deflate and zstd. Data-node CRC-32 values are verified when bytes are read; unsupported
  compression/invalid declarations fail explicitly rather than returning fabricated content.
- The support matrix reports `flash.ubi` (`supports-regions`) and `filesystem.ubifs`
  (`safe-lazy`) semantics; `tests/unit/test_embedded.cpp` covers clean parsing, real lazy reads,
  UBI wrapping/extraction, traversal names, cycles, CRC failures, unsupported compression,
  truncation, bomb refusal and header corruption.
