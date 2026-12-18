# FirmwareScope 0.6.0

**Native, offline, read-only firmware analysis and reverse-engineering studio** built with C++23, Qt 6, Qt Quick/QML and CMake.

FirmwareScope inspects hostile firmware and binary images without flashing, patching, mounting, executing or uploading them. 0.6.0 extends the verified 0.5.0 UEFI/ACPI/security/component/AI/Ghidra baseline with multi-format embedded firmware detection, safe filesystem extraction, embedded Linux content analysis, OpenSSL-backed explicit-anchor cryptography, normalized executable comparison, UEFI dependency/boot-stage projection, cross-version component provenance, investigation bundles and expanded real-Ghidra/GUI/CLI workflows.

> FirmwareScope is not a security certification tool. It never flashes hardware, accesses raw devices/`/dev/mem`, executes imported content or silently overwrites files. See [docs/limitations.md](docs/limitations.md) and [docs/security-model.md](docs/security-model.md).

## 0.6.0 implemented capabilities

| Area | Implemented in 0.6.0 | Honest boundaries |
| --- | --- | --- |
| Embedded formats | `src/formats` structural probes + bounded parsers for TRX, uImage (single/multi-file, gzip/LZMA/Zstd payloads), FIT/FDT, SquashFS 4, CramFS, CPIO newc/CRC, ext2/3/4, UBI layout/volumes, UBIFS node metadata, gzip/XZ/LZMA-alone/Zstd wrappers; PE/TE/ELF/ACPI delegated to validated core detectors; lazy content readers and derived provenance | Zstd/BZip2/LZ4 signatures are recognized but not decoded; UBIFS full reconstruction is not implemented; ext journal/encryption/inline/bigalloc content is not decoded; checksum mismatch remains probable/malformed, never confirmed; malformed/base cases reported honestly |
| Safe extraction | `extract-embedded` / GUI *Embedded & Filesystems*: existing non-symlink parent, fresh temporary directory, `openat`/`O_NOFOLLOW`/`O_EXCL`, `renameat2(RENAME_NOREPLACE)`, non-executable 0600 regular files, metadata-only symlinks/devices/FIFOs/sockets, verified in-tree hardlinks, bounded counts/bytes/depth, metadata sidecar, cleanup on failure/cancel | Never mounts or creates host symlinks/devices; existing destinations refused; over-limit content truncated with warning |
| Embedded Linux analysis | File classification, lazy ELF metadata/sections/DT_NEEDED/import/export/build-ID/compiler comments, opkg/dpkg/apk/os-release packages, config/startup/web static text evidence, certificate metadata, present-vs-reference-only separation, BusyBox/kernel/init hints | Static observations only; no execution/mount; references do not prove installed/active services; certificate signature verification is a separate explicit operation |
| Cryptographic verification | OpenSSL 3 X.509/PKCS#7 verification against **explicit local trust anchors only**; all eight evidence states distinct; attached/detached PKCS#7; certificate-state counts; CLI `verify cert|pkcs7|image` and GUI Security Inventory action | No system CA store, network revocation/OCSP/proxy; PE Authenticode SPC image-digest binding is not implemented and stays explicitly unsupported; no Secure Boot/TPM/runtime inference |
| Advanced executable comparison | Normalized ELF/PE/TE section hashes/layout, imports, exports, build IDs, symbols, stripped state; classifications identical/metadata/relocated/symbol-only/imports-exports/sections-modified/different-implementation/format-architecture; CLI `compare-exec`, JSON/HTML | Heuristic static classification; matching section hashes never prove behavioral equivalence |
| UEFI dependency/boot stages | `deps` / GUI analysis aggregates PEI/DXE/MM depex per module, resolves GUID references among parsed files, reports unresolved protocol/PCD-like references, detects static cycles, projects SEC/PEI/DXE/SMM/MM/other buckets from FFS file-type bytes; Relationship Graph adds dependency nodes/edges | Expressions are never evaluated; unresolved GUIDs are not claimed missing modules; stage buckets are not runtime dispatch order |
| Components / provenance / cross-version | Embedded package/ELF/config evidence links, consumer-package exclusion, explicit version conflicts without arbitrary resolution, `component-diff`, SBOM `evidenceIds`/`sourcePaths`/`conflicts`/provenance properties; existing UEFI inventory/SPDX 2.3/CycloneDX 1.5 exports preserved | Offline evidence only; no CVE/vendor/license invention; advisory matches remain version-match indicators |
| Investigation bundles | `bundle export`/`inspect` and GUI Reports actions: bounded metadata/evidence-link JSON (`firmwarescope.investigation-bundle.v1`), source hash, summaries, findings/notes/bookmarks, no firmware bytes/extracted content/secrets/AI history; symlink-safe bounded inspection/write | Structural validation only; not an authenticity proof; large sections truncated and flagged |
| Embedded GUI workspace | New *Embedded & Filesystems* page with tree/content filters, lazy Hex navigation, Linux content model, embedded component summary/conflicts, safe extraction and embedded SBOM export; Graph page dependency trigger; Security Inventory verification controls; Reports bundle panel | Physical desktop/accessibility/HiDPI verification remains manual |
| Existing 0.5.0 capabilities | Preserved UEFI parsing, ACPICA iasl/AML extraction/fallback, semantic comparison, UEFI security inventory, offline component/SBOM, multi-project tabs, Ghidra batch orchestration, relationship graph, local AI evaluation, localization and packaging | See historical sections in docs and [docs/limitations.md](docs/limitations.md) |
| Real multi-module Ghidra | Official Ghidra 12.2 + Temurin JDK 25 headless batch acceptance with two distinct benign compiled ELF modules, concurrency 2, isolated app-owned runtime/projects, verified source/program hashes, expected decompiled functions/constants and validated cache hits | Older Ghidra 10.4/11.x and interactive Ghidra GUI remain fake-installation/manual checks only; no Ghidra/JDK binaries are bundled |
| Safe local AI | Expanded benign evaluation dataset to **23 cases (`benign-v4`)** covering embedded filesystems, present-vs-reference-only evidence, all cryptographic trust boundaries, executable relocation, component conflicts, investigation bundles and missing-evidence abstention; loopback-only client/rubric unchanged | Live Ollama `gemma3:4b` measured 21/23 citation-correct, 18/23 factual-consistent, 0 unsupported assertions, median 1.40 s; `llama-server` remains absent/mock-only; model output untrusted |
| Localization | Romanian catalog expanded to **3,949/3,949 messages (0 unfinished)** including new helpers/contexts (`trEmbedded`, `trFs`, `trExtract`, `trElf`, `trEmb`, `trCrypto`, `trExec`, `trDeps`, `trBundle`, `trApp`, QML `qsTr`); placeholder/newline/source-coverage gate passes | Machine-assisted/drafted translations require native-speaker review; PDF uses built-in Latin-1 fonts |

## Build and test

```sh
cmake --preset debug
cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure

cmake --preset release
cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure

./build/release/firmwareScope doctor --json
```

Dependencies: Qt 6.4+ (Core/Gui/Sql/Network, plus Widgets/Qml/Quick/Concurrent for GUI), Capstone, liblzma, zlib, zstd and OpenSSL 3 `libcrypto` development files (Ubuntu: `libcapstone-dev liblzma-dev zlib1g-dev libzstd-dev libssl-dev`). A project-local dependency prefix can be passed with `FIRMWARESCOPE_DEPENDENCY_PREFIX`, `CMAKE_PREFIX_PATH` and `QT_ADDITIONAL_PACKAGES_PREFIX_PATH`; see [docs/building.md](docs/building.md).

## CLI

```sh
firmwareScope image.bin                         # native GUI
firmwareScope inspect image.bin --json
firmwareScope hash|strings|entropy|validate image.bin --json
firmwareScope acpi image.bin [--iasl PATH] [--no-iasl] [--json]
firmwareScope security image.bin --json
firmwareScope sbom image.bin --format spdx|cyclonedx|json --output FILE
firmwareScope formats image.bin --json
firmwareScope embedded image.bin --json [--max-nodes N] [--max-depth N]
firmwareScope embedded-analyze image.bin --json [--max-nodes N]
firmwareScope embedded-components image.bin --format json|spdx|cyclonedx --output FILE
firmwareScope extract-embedded image.bin --output PARENT_DIR --json
firmwareScope component-diff old.bin new.bin [--embedded] --json
firmwareScope compare-exec executableA executableB [--json|--format html] --output FILE
firmwareScope deps image.bin --json
firmwareScope verify cert|pkcs7|image PATH [--trust-anchor FILE]... [--content FILE] --json
firmwareScope bundle export image.bin --output FILE [--trust-anchor FILE]... --json
firmwareScope bundle inspect bundle.json --json
firmwareScope compare old.bin new.bin --structural --format html --output diff.html
firmwareScope report image.bin --format pdf --output report.pdf
firmwareScope doctor --json
```

Exit codes: `0` success; `2` input open/read failure; `3` parsing/analysis failure or unsupported operation; `4` comparison failure; `5` output write failure; `64` usage error; `130` cancelled by signal.

## Linux packaging

```sh
cmake --build --preset release
tools/package_linux.sh build/release /tmp/opencode/firmwareScope-artifacts
cmake --install build/release --prefix "$HOME/.local"   # no root
```

CPack emits a TGZ archive plus SHA-256 checksum; the archive contains `usr/bin/firmwareScope`, desktop entry, original SVG icon, README/CHANGELOG/limitations/third-party notices and EDK2 license text. AppStream metadata is generated only after explicit user-supplied project and metadata SPDX license identifiers. No license choice, signing key or publication is included. See [packaging/linux/README.md](packaging/linux/README.md).

## Architecture

- `src/binary`, `src/core`: bounded read-only byte sources, checked arithmetic, GUID/hash/diagnostics/format detection.
- `src/formats`: embedded format probing, container/filesystem parsers, safe extraction and embedded Linux analysis.
- `src/firmware`, `src/acpi`, `src/executables`: UEFI parser/decompression/dependency analysis/structure scanner, ACPICA/AML analysis, PE/TE/ELF inspection and ELF metadata.
- `src/analysis`, `src/search`, `src/comparison`, `src/graph`: entropy/strings/signatures/statistics/findings, search, raw/structural/semantic/executable comparison and bounded relationship graph.
- `src/security`, `src/component`: read-only UEFI security inventory, OpenSSL cryptographic verification, offline UEFI/embedded component provenance and SBOMs.
- `src/projects`, `src/knowledge`, `src/guid`, `src/extraction`, `src/reporting`: SQLite schema v4, knowledge index, GUID labels, safe extraction, deterministic reports and investigation bundles.
- `src/ghidra`, `src/ai`, `src/tools`: optional Ghidra adapter/batch, loopback-only AI client/retrieval/evaluation, managed user-space tools.
- `src/app`, `qml/`, `src/cli`: native Qt Quick workspace, models/painted items and shared headless CLI library.

See [docs/architecture.md](docs/architecture.md) and new format/crypto/bundle documents: [embedded-formats.md](docs/embedded-formats.md), [cryptographic-verification.md](docs/cryptographic-verification.md), [investigation-bundles.md](docs/investigation-bundles.md).

## Verification summary (local, 0.6.0)

- **Debug/Release CTest**: 98/98 tests accounted for in both configurations (97 passed + 1 opt-in real-Ghidra gate skipped without explicit environment); standalone Catch2 suite 92 test cases / 5,873 assertions; Qt GUI offscreen tests all pass including new embedded/crypto/dependency/bundle workflow.
- **Sanitizers/TSan**: ASan+UBSan core 95 passed + 1 skipped of 96; ThreadSanitizer core excluding only QtNetwork/GLib `integration:tst_ai` 94 passed + 1 skipped of 95.
- **Fuzzing/format**: libFuzzer 15-seed run **56,480 executions / 21 s**, no findings including new embedded parser, dependency and executable-comparison harnesses; clang-format 18 clean on **120** C++/header files; patch whitespace check clean.
- **Real inputs (untracked under `/tmp/opencode/vendor`, never committed)**:
  - Official NETGEAR RAX40 V1.0.6.106_1.0.1 image: raw container with validated uImage at `0x49`, direct SquashFS rootfs uImage at `0x91` (compression-field conflict warning) and LZMA kernel uImage; 4,602 nodes, 3,738 files, 2 filesystems, 8,658,816 decompressed bytes; Linux analysis 277 executables, 304 shared libraries, 145 kernel modules, 467 package records, 10 certificates, 1,024 bounded references (748 reference-only); components identify OpenSSL `1.0.2t-1` and zlib `1.2.11-2` with explicit evidence links and no false consumer-package conflicts.
  - Official OpenWrt 23.05.5 x86-64 SquashFS rootfs: 1,402 nodes, 1,069 files, 46 executables, 48 shared libraries, 67 kernel modules, 152 package records, 8 certificates, 1,024 bounded references (716 reference-only), BusyBox 1.36.1 / OpenWrt 23.05.5 evidence.
  - Official ASUS G614FM 303/317 (local read-only): existing 74/74 ACPICA disassembly and 426-item security inventory preserved; new dependency projection 805 modules (573 depex: 570 valid/571 complete), 3 resolved among parsed modules, 2,417 unresolved references, 0 cycles for 303 and 808 modules/575 depex/0 cycles for 317; certificate verification with no anchors evaluated 10 certificates as 1 signature-valid-untrusted, 9 metadata-only, 0 trusted; investigation bundle export (1,577,629 bytes, 271 evidence links) inspected successfully.
  - Real multi-module Ghidra 12.2 + JDK 25 batch: 2 distinct benign ELF modules completed in 5,485 ms, then 2 validated cache hits; 153 real-tool assertions across both real tests.
- **Performance**: Release synthetic 32/64/128 MiB warm run peak RSS 32.5/32.4/32.4 MiB, parse 24/26/25 ms, search 16/32/59 ms, raw compare 4/10/20 ms, structural compare 470/936/1,765 ms, FDs 5→5, SQLite growth 225,280 B; real ASUS 303 read-only hash 114 ms/parse 212 ms/ACPI 67 ms/total 410 ms/peak RSS 97.5 MiB. Embedded real analyses: 0.82 s / 166 MiB RSS (OpenWrt rootfs), 3.81 s / 177 MiB RSS (RAX40 image).
- **AI evaluation (live loopback Ollama `gemma3:4b`)**: 23-case `benign-v4`: 21/23 citation-correct, 18/23 factual-consistent, 0 unsupported assertions, 0 empty, median 1,396 ms (local report `/tmp/opencode/ai-eval-ollama-06-v1.json`, not committed). `llama-server` is still absent and live-unverified.
- **Reproducibility/packaging**: Release A/B hashes `firmwareScope a5b466d9…ba44f6`, `firmware_workload 66f7226a…ed2a`; CPack local archive and extracted `FirmwareScope 0.6.0`/`doctor --json` ok/schema 4/app 0.6.0/parser 0.6.0 verification recorded in [docs/checkpoint.md](docs/checkpoint.md) and [packaging/linux/README.md](packaging/linux/README.md). **Remote CI run [50395346209](https://github.com/Alexandru2984/firmwareScope/actions/runs/50395346209)** on commit `6f5b1a8707f1e123a76cb9c606316ee3f01ad003` completed **success on all six jobs** (hygiene, linux-debug, linux-release with workloads/reproducible check, sanitizers, tsan excluding `integration:tst_ai`, fuzz smoke); prior code-only run 50392069622 on `28e5c8a` also passed all six after fixing the Qt 6.4 compatibility issue exposed by run 50391754527.

## Known limitations

- Embedded formats: unsupported decoders (BZip2/LZ4), UBIFS semantic reconstruction, ext encrypted/inline/bigalloc contents, vendor-specific container layouts and Authenticode SPC image-digest verification are explicitly unsupported and never guessed. See [docs/embedded-formats.md](docs/embedded-formats.md).
- Cryptographic trust: no system CA store, network revocation, runtime Secure Boot/TPM status, revocation/timestamp validation; PE Authenticode content binding stays unsupported. See [docs/cryptographic-verification.md](docs/cryptographic-verification.md).
- Local AI: deterministic phrase/citation rubric is not semantic entailment; live Ollama evaluation is a small regression measurement, not a quality guarantee; `llama-server` live path remains unverified.
- Real Ghidra 10.4/11.x and interactive GUI launch remain unverified; real multi-module headless batch is verified only on Ghidra 12.2/JDK 25.
- Romanian catalog translations are machine-assisted/drafted and need native-speaker review; physical screen-reader/HiDPI/manual desktop acceptance remains manual.
- Vendor inputs remain untracked under `/tmp/opencode/vendor`; storage cold-I/O on tmpfs vendor files is not measurable. No sudo, system package changes, raw devices, `/dev/mem`, flashing or firmware execution were performed.

See [docs/limitations.md](docs/limitations.md), [docs/implementation-report.md](docs/implementation-report.md), [docs/checkpoint.md](docs/checkpoint.md), [docs/testing.md](docs/testing.md), [docs/performance.md](docs/performance.md) and [docs/third-party-components.md](docs/third-party-components.md).
