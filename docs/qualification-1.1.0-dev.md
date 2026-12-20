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
- Additive report JSON/HTML/CSV/TXT sections, assistant summary context and corpus indexing path
  reuse; exchange v1 semantics, canonicalization profile and existing schemas unchanged.

## Toolchain and test matrix

| Gate | Result | Evidence |
| --- | --- | --- |
| Debug build + CTest | 157 passed + 1 skipped of 158 | `ctest --preset debug`; skip is opt-in real-Ghidra without environment; real QEMU acceptance passed |
| Release build + CTest | 157 passed + 1 skipped of 158 | `ctest --preset release`; same skip; real QEMU acceptance passed |
| Catch2 unit/integration suite | 148 cases / 10,000 assertions passed | `build/release/tests/firmware_tests`; new research tests 21 cases / 1,812 assertions |
| ASan + UBSan | 154 passed + 1 skipped of 155 | `build/sanitizers`, `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1` |
| TSan | 153 passed + 1 skipped of 154 | `build/tsan` excluding documented `integration:tst_ai`; skip is opt-in real-Ghidra |
| Qt host GUI suite | 19 passed / 0 failed | offscreen Qt 6.10.2, includes new embedded research workspace workflow |
| Qt 6.4.2 container GUI suite | 19 passed / 0 failed | existing `fs-qt64` Ubuntu 24.04/Qt 6.4.2.2 environment; new workspace test 20/20 fresh-process cycles |
| Fault injection / relocatable install / localization / packaging metadata | passed | CTest gates |
| libFuzzer | 5,606 runs / 21 s, 0 findings, peak RSS 1,258 MB | Clang 21 `fuzz_firmware`, 35 seeds including new FDT/FIT/IFD/CBFS/MBR/GPT/uImage seeds; `.artifacts/1.1.0-dev/fuzz-1.1.0-dev.log` |
| Differential parser checks | 6 passed / 0 failed / 4 skipped | `tools/crosscheck_embedded_research.py`; readelf, sfdisk, file; `dtc`, `ifdtool`, `cbfstool` absent/skipped; debug and packaged binary |
| Reproduction archive A/B | byte-identical | `FirmwareScope-1.1.0-dev-Linux-x86_64.tar.gz` 7,853,125 B SHA-256 `793ff3f56ce544435892b935bb1a003b0b62634dc66bd05c33d829095ac42316` |
| Package smoke (built package and reproducible archive) | ok=true | version `1.1.0-dev`, doctor ok, demo/inspect/search/backup/verify/restore, packaged cross-check 6/0/4 |
| Real authorized read-only probes | completed | ASUS G614FM 317 SHA-256 `2fd697391ed1d8bddf7641bbe0d3060a429a427764832144f1aec8bb07806952` (33,556,480 B; UEFI capsule probable; 0.37 s / 71,956 KiB); RAX40 SHA-256 `f05acc7e03be14014c70746c896fcf6d0a4a00a95a9f12797700c2b1c75be417` (39,706,833 B; raw container with uImage/SquashFS; bounded `--max-nodes 4000`, 2.57 s / 229,760 KiB) |

The differential check caught a GPT entry interpretation bug (offset 40 is inclusive last LBA,
not sector count); the parser and synthetic fixtures were fixed and reverified with `sfdisk`.
The reproducible archive smoke was performed after extraction to `/tmp/opencode`; no package
was published, signed or installed system-wide.

## Boundaries and remaining gates

- ASUS 303 and OpenWrt 23.05.5 artifacts were not present in the local environment; no download
  was attempted. Absence of a parsed format in bounded probes is not a global absence claim.
- `dtc`, `ifdtool`, `cbfstool`, `mkimage` and `dumpimage` were not installed; those differential
  domains are explicitly skipped and covered by synthetic unit/fuzz fixtures. No package was
  installed.
- Offline synthetic fixtures are not physical hardware validation. Static metadata does not prove
  runtime boot behavior, interrupt numbers, clocks, driver binding or security.
- FIT signatures are recorded but not cryptographically verified; CBFS hash attributes are
  preserved but not verified; unsupported compression/vendor structures remain explicit.
- Romanian localization catalog structurally passes (7,080 messages complete, 0 unfinished) and
  preserves placeholders/newlines, but newly introduced technical strings include English
  fallback/machine-assisted text and have not had native-speaker review. Existing rc.3 gates
  (project license, production signing/public distribution, external HardwareScope Rust defects,
  physical desktop/screen-reader/HiDPI acceptance) remain open.
- Remote CI was not triggered by this local verification pass; it should be run on the pushed
  development branch before claiming CI status.
