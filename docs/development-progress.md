# Development Progress — FirmwareScope 0.6.0

## Current milestone
FirmwareScope 0.6.0: multi-format offline firmware reverse-engineering and forensic analysis studio built on the verified 0.5.0 baseline. Implementation, local verification and release documentation completed; remote CI must be checked after push.

## Last known good baseline
- Branch: `main`
- 0.5.0 implementation commit: `fc9b383`
- 0.5.0 docs/evidence commit: `0a40c56`
- 0.5.0 CI runs `50371016439` and `50372847233` passed all six jobs.
- 0.6.0 working tree has not yet been committed/pushed at this checkpoint; no 0.6.0 remote CI result is claimed.

## Completed 0.6.0 implementation
1. **Embedded multi-format architecture (`src/formats`)**: structural probes + bounded parsers for TRX, uImage (header/payload CRC, multi-file, gzip/LZMA/Zstd), FIT/FDT, SquashFS 4, CramFS, CPIO newc/CRC (standard combined header+name alignment, hardlinks/traversal warnings), ext2/3/4 (extents/indirect/directories/fast symlinks), UBI/UBIFS metadata, gzip/XZ/LZMA-alone/Zstd wrappers, PE/TE/ELF/ACPI delegation, lazy content readers, derived provenance, explicit malformed/unsupported/truncated reporting and CLI/GUI integration.
2. **Safe extraction (`EmbeddedExtract`)**: no mount, no host symlink/device creation, metadata sidecar, `openat`/`O_NOFOLLOW`/`O_EXCL`, fresh temp directory + `renameat2(RENAME_NOREPLACE)`, no-clobber, non-executable regular files, verified in-tree hardlinks, bounded counts/bytes/depth and cancellation cleanup.
3. **Embedded Linux analysis (`EmbeddedAnalysis`, `ElfMetadata`)**: ELF sections/imports/exports/needed/build-ID/compiler metadata, opkg/dpkg/apk/os-release packages, config/startup/web text evidence, certificate metadata, present-vs-reference-only separation, BusyBox/kernel/init hints; verified against official RAX40 and OpenWrt local inputs.
4. **Crypto verification (`CryptoVerification`)**: OpenSSL 3 X.509/PKCS#7 explicit-anchor verification, eight evidence states, state counts, no system CA/network/runtime inference; Authenticode content binding explicitly unsupported; CLI `verify` and GUI Security Inventory action.
5. **Executable comparison (`ExecutableCompare`)**: normalized PE/TE/ELF sections/imports/exports/build IDs/stripped/symbol evidence, explicit change classes and JSON/HTML CLI; heuristic limits documented.
6. **UEFI dependency/boot stages (`DependencyAnalysis` + graph)**: per-module depex aggregation, resolved/unresolved GUID references, static cycle detection, SEC/PEI/DXE/SMM/MM/other buckets from FFS file types, Relationship Graph projection, CLI `deps`.
7. **Component provenance/SBOM cross-version**: embedded component evidence links/paths, consumer package exclusion, version conflict reporting without arbitrary resolution, `compareComponentInventories`/`component-diff`, SPDX/CycloneDX provenance/conflict properties.
8. **Investigation bundles (`InvestigationBundle`)**: metadata/evidence-link-only schema, bounded validation/inspection, symlink-safe no-clobber write, CLI `bundle export|inspect`, GUI Reports actions.
9. **GUI/workspace**: new *Embedded & Filesystems* QML page (filterable node/content lists, lazy Hex navigation, embedded components/conflicts, extraction, SBOM exports), dependency controls on Graph page, explicit-anchor verification on Security Inventory, bundle controls on Reports; new QML warnings offscreen test passes.
10. **AI evaluation**: expanded deterministic benign dataset to 23 cases (`benign-v4`) with live local Ollama `gemma3:4b` measurement: 21/23 citation-correct, 18/23 factual-consistent, 0 unsupported assertions, 0 empty, median 1,396 ms (local report only).
11. **Real tools/inputs**: real Ghidra 12.2 + JDK 25 headless multi-module batch (2 distinct benign ELF modules, 5,485 ms, 2 cache hits on repeat; 153 assertions across both real tests); official RAX40 V1.0.6.106_1.0.1, OpenWrt 23.05.5 rootfs and real ASUS 303/317 local read-only validation (never committed).
12. **Localization/build**: Romanian catalog **3,949/3,949 messages (0 unfinished)** with expanded helper extraction/gate; OpenSSL/Zstd deps added to CMake/CI; CLI smoke coverage extended; fuzz harness/corpus extended.

## Local verification (0.6.0)
- Debug/Release CTest: **98/98 accounted (97 passed + 1 opt-in real-Ghidra skip)** in both configurations; Catch2 92 test cases / 5,873 assertions; GUI offscreen 13 tests passed; AI tests 9 passed + 4 opt-in skips.
- Real Ghidra `[real]`: 2 test cases / 153 assertions passed with official Ghidra 12.2/JDK 25.
- ASan/UBSan: 95 passed + 1 skipped of 96; TSan core excluding `integration:tst_ai`: 94 passed + 1 skipped of 95.
- Fuzz: 56,480 executions / 21 s, 15 seeds, no findings; clang-format 18 clean on 120 files.
- Reproducible Release A/B: `firmwareScope 4652fa50…c9e35` / `firmware_workload 66f7226a…ed2a` (final exact hashes in `docs/checkpoint.md`; rerun pending final log).
- CPack: `FirmwareScope-0.6.0-Linux-x86_64.tar.gz` 4,356,793 bytes SHA-256 `cad2563560760f571d71100616deacc25cb5bab06df17b7172c12c12b4f234a4`; extracted `FirmwareScope 0.6.0`, `doctor --json` ok/schema 4/app 0.6.0/parser 0.6.0.
- Real inputs: RAX40 4,602 nodes/3,738 files/2 filesystems/8,658,816 decompressed bytes/277 exe/304 libs/145 modules/467 packages; OpenWrt 1,402 nodes/1,069 files/46 exe/48 libs/67 modules/152 packages; ASUS 303 805 modules/573 depex/0 cycles and 10 certs (1 untrusted, 9 metadata-only, 0 trusted); ASUS 317 808 modules/575 depex/0 cycles; ASUS 303 bundle 1,577,629 bytes/271 evidence links.

## Honest blockers / limitations (current)
- `llama-server` remains absent/unverified; llama.cpp paths are mock/protocol tested only. Live Ollama is a small synthetic regression measurement, not quality proof.
- PE Authenticode SpcIndirectDataContent image-digest binding is not implemented; BZip2/LZ4 wrappers, UBIFS semantic extraction, ext encryption/inline/bigalloc content, SquashFS unsupported compression and vendor-specific containers remain explicitly unsupported. No external SPDX/CycloneDX schema validator used (internal structural validators only).
- Physical desktop/screen-reader/HiDPI/dialog testing remains manual; Romanian translations are machine-assisted/drafted and need native-speaker review.
- Real Ghidra 10.4/11.x execution and interactive Ghidra GUI launch remain unverified/fake-installation checks only. Vendor input tmpfs prevents storage cold-I/O measurements.
- 0.6.0 remote CI result is unknown until the commit is pushed and checked.

## Next concrete steps after checkpoint
1. Verify final repro log matches documented hashes, commit code/docs, push, and check all six remote CI jobs; record actual run result honestly.
2. Close remaining documentation/CI evidence only if push finds an issue; no feature work is claimed beyond the verified boundaries above.
