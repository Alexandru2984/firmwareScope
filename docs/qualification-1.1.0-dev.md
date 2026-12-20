# FirmwareScope 1.1.0-dev Local Qualification Report

This report records actual local verification performed on branch `development/1.1.0` rooted at
the immutable `1.0.0-rc.3` evidence commit `11e605b`. It is a development milestone report, not a
final 1.0.0/1.1.0 release claim. No vendor firmware was executed, written, flashed or committed;
no raw devices, `/dev/mem`, sudo, network upload or privileged operation was used.

## Scope verified

- Unified bounded embedded research model (`EmbeddedResearch`), strict FDT semantics and
  comparison, Intel IFD, coreboot CBFS, MBR/GPT, U-Boot legacy/FIT enrichment, architecture-aware
  executable profiles with advisory Ghidra hints, evidence-classified boot-chain and topology
  projections, CLI commands and native QML Layout & Boot Chain workspace.
- Component inventory/SBOM/provenance integration in `analyzeEmbeddedComponents` for IFD regions,
  CBFS files, MBR/GPT partitions, uImage, FIT images/configs, device-tree blobs and executable
  architecture groups; CSV/JSON/HTML/TXT report sections, assistant summary context, corpus
  structural artifact indexing and `embedded.research` analysis metadata.
- Multi-architecture synthetic ELF/PE/TE validation (x86, x86-64, ARM little/big, AArch64,
  MIPS32/64, RISC-V 32/64, plus explicit unknown-machine state) and the new workspace/QML flows.
- Exchange v1 semantics, canonicalization profile and existing schemas unchanged.

## Toolchain and test matrix

| Gate | Result | Evidence |
| --- | --- | --- |
| Debug build + CTest | 159 passed + 1 skipped of 160 | `ctest --preset debug`; skip is opt-in real-Ghidra without environment; real QEMU acceptance passed |
| Release build + CTest | 159 passed + 1 skipped of 160 | `ctest --preset release`; same skip; real QEMU acceptance passed |
| Catch2 unit/integration suite | 150 cases / 10,427 assertions passed | `build/release/tests/firmware_tests`; research tag 23 cases / 2,234 assertions (Qt 6.4.2) |
| ASan + UBSan | 156 passed + 1 skipped of 157 | `build/sanitizers`, `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1` |
| TSan | 155 passed + 1 skipped of 156 | `build/tsan` excluding documented `integration:tst_ai`; skip is opt-in real-Ghidra |
| Qt host GUI suite | 19 passed / 0 failed | offscreen Qt 6.10.2, includes new embedded research workspace workflow |
| Qt 6.4.2 container GUI suite | 19 passed / 0 failed | existing `fs-qt64` Ubuntu 24.04/Qt 6.4.2.2 environment; new workspace test 20/20 fresh-process cycles |
| Fault injection / relocatable install / localization / packaging metadata | passed | CTest gates |
| libFuzzer | 1,838 runs / 21 s, 0 findings, peak RSS 1,324 MB | Clang 21 `fuzz_firmware`, CI-like `-max_len=4096 -timeout=3 -rss_limit_mb=2048`, 35 generated seeds plus prior corpus; latest post-CRC32 run; earlier run exposed/fixed a CBFS reference-lifetime bug; `.artifacts/1.1.0-dev/fuzz-1.1.0-dev-crc32.log` |
| Differential parser checks | 6 passed / 0 failed / 4 skipped | `tools/crosscheck_embedded_research.py`; readelf, sfdisk, file; `dtc`, `ifdtool`, `cbfstool` absent/skipped; debug and packaged binary |
| Reproduction archive A/B | byte-identical | `FirmwareScope-1.1.0-dev-Linux-x86_64.tar.gz` 7,916,668 B SHA-256 `b815f9252f2b9264e69e46ee5d639cfe3c6675ccd4f6d6b5d0e901e68e53b288` |
| Package smoke (built package and reproducible archive) | ok=true | version `1.1.0-dev`, doctor ok, demo/inspect/search/backup/verify/restore, packaged cross-check 6/0/4; packaged binary reproduced OpenWrt 23.05.5 partition geometry and 1,414 bounded research artifacts with 0 warnings |
| Real authorized read-only probes | completed for ASUS 317, RAX40, OpenWrt 23.05.5 x86-64 and OpenWrt 23.05.5 MediaTek Filogic FIT | ASUS G614FM 317 SHA-256 `2fd697391ed1d8bddf7641bbe0d3060a429a427764832144f1aec8bb07806952` (33,556,480 B; UEFI capsule probable; 0.37 s / 71,956 KiB); RAX40 SHA-256 `f05acc7e03be14014c70746c896fcf6d0a4a00a95a9f12797700c2b1c75be417` (39,706,833 B; raw container with uImage/SquashFS; bounded `--max-nodes 4000`, 2.57 s / 229,760 KiB); OpenWrt 23.05.5 official `x86-64-generic-squashfs-combined.img.gz` verified against official sha256sums (compressed `788a786a...c757a04fdf`, decompressed 126,353,408 B `9a720d0f...ab48eb91`): `partition.mbr` detected, both primary partition geometries matched `sfdisk` (512/32768 and 33792/212992 sectors), 1,414 research artifacts, 2,875 ranges, 162 executables, 0 warnings, 22 component findings including 4 structural records, SPDX 2.3 and CycloneDX 1.5 emitted; OpenWrt Filogic FIT `bananapi_bpi-r3-squashfs-sysupgrade.itb` SHA-256 `0f44eaf9...07953d4e` (11,010,653 B): confirmed `container.fit`, 7 resolved images, 5 configurations, 11 device trees, **14/14 SHA1+CRC32 hashes verified**, 37 boot components, 42 relationships, 1,701 artifacts; 41 components/24 structural records; SPDX 2.3 with 42 packages |

The differential check caught a GPT entry interpretation bug (offset 40 is inclusive last LBA,
not sector count); the parser and synthetic fixtures were fixed and reverified with `sfdisk`.
The reproducible archive smoke was performed after extraction to `/tmp/opencode`; no package
was published, signed or installed system-wide.

## Boundaries and remaining gates

- OpenWrt 23.05.5 x86-64 and MediaTek Filogic FIT artifacts were obtained from the official
  open-source download server into `/tmp/opencode/openwrt-23.05.5*` and verified against official
  `sha256sums`; only hashes and summaries are stored in this repository (never the images). ASUS
  303 was not present locally and requires a user-provided authorized artifact/URL; no vendor
  download was attempted. Absence of a parsed format in bounded probes is not a global absence
  claim.
- `dtc`, `ifdtool`, `cbfstool`, `mkimage` and `dumpimage` were not installed; those differential
  domains are explicitly skipped and covered by synthetic unit/fuzz fixtures. No package was
  installed.
- Offline synthetic fixtures are not physical hardware validation. Static metadata does not prove
  runtime boot behavior, interrupt numbers, clocks, driver binding or security.
- FIT signatures are recorded but not cryptographically verified; CBFS hash attributes are
  preserved but not verified; unsupported compression/vendor structures remain explicit.
- Romanian localization catalog passes (7,460 complete messages, 0 unfinished); the newly added
  fallback entries were replaced with Romanian translations using the local loopback Ollama
  model plus manual corrections and placeholder/newline validation. Technical identifiers remain
  unchanged where appropriate; native-speaker review remains an owner gate. Existing rc.3 gates
  (project license, production signing/public distribution, external HardwareScope Rust defects,
  physical desktop/screen-reader/HiDPI acceptance) remain open.
- Existing GitHub Actions workflow `CI` was manually dispatched on `development/1.1.0` at commit
  `c91fccb1aaf32b7c6e021b33899f8b5b662d6133`: **run 50665537764 completed success on all six
  jobs** (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke). The new
  `embedded:crosscheck` CTest ran in linux-debug/release/sanitizers/tsan, and the 20-second
  libFuzzer smoke passed with the extended 35-seed corpus. No merge to `main` or stable release
  publication occurred.
