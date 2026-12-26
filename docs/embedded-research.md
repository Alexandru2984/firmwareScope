# Embedded Firmware Research (1.1.0-dev)

FirmwareScope 1.1.0-dev extends the verified 1.0.0-rc.3 static analysis baseline with a unified,
bounded, read-only embedded firmware research model. The rc.3 release baseline remains immutable
on `main`; all 1.1.0 development work lives on `development/1.1.0`. No write/flashing/execution
capability is added.

## Architecture

| Area | Source | Responsibility |
| --- | --- | --- |
| Device tree semantics | `src/formats/DeviceTree.{h,cpp}` | Strict FDT header/version/block/alignment/reservation/token validation; properties with bounded raw bytes; phandles; memory, reserved-memory and bus ranges; interrupt parent/specifier resolution; clocks and typed phandle references; aliases/chosen; topology projection; semantic comparison. |
| Embedded structure models | `src/formats/EmbeddedStructures.{h,cpp}` | Intel Flash Descriptor FLMAP/FLREG parsing, coreboot CBFS master-header/LARCHIVE walker and attributes, MBR/GPT geometry with CRC validation, authoritative U-Boot legacy image enum names/CRCs, FIT image/config/hash/signature metadata. |
| Unified research model | `src/formats/EmbeddedResearch.{h,cpp}` | Artifacts with exact/bounded provenance hashes, generalized address-space ranges with checked arithmetic, model/format composition, executable architecture/segment/section records, platform topology, evidence-classified boot-chain components and relationships, research comparison, support matrix. |
| Embedded tree integration | `src/formats/EmbeddedParser.cpp`, `FormatProbe.cpp`, `EmbeddedFirmware.h`, `EmbeddedInternal.h` | New formats are detected structurally and exposed as nested tree nodes/partitions/regions/files; FDT parsing is shared with the semantic parser; CBFS compressed files decode through linked bounded decoders only. |
| CLI | `src/cli/Cli.cpp` | `embedded-research`, `layout`, `bootchain`, `dt`, `compare-research`, `compare-dt`, `exe-profile` with text and JSON output. |
| Native QML workspace | `qml/pages/LayoutPage.qml`, `src/app/AppController.{h,cpp}` | Layout & Boot Chain workspace tabs for address ranges, artifacts, boot-chain/topology evidence rows, device-tree nodes and executable profiles; background job with cancellation and Hex navigation. |
| Component inventory / SBOM / provenance | `src/component/ComponentInventory.{h,cpp}`, `src/cli/Cli.cpp`, `src/app/AppController.cpp`, `src/research/CorpusIndexIndex.cpp` | `analyzeEmbeddedComponents` accepts an optional bounded `EmbeddedResearchResult`; adds structural findings for IFD regions, CBFS files, MBR/GPT partitions, U-Boot uImage, FIT images/configs, device-tree blobs and executable architecture groups with `source=structural-research`, stable evidence IDs, source paths and provenance summaries; research text/executable evidence feeds reference-database matching; SPDX 2.3 / CycloneDX 1.5 exports preserve evidence/source paths; CLI `embedded-components`, bundle export, GUI embedded analysis and corpus indexing pass research results; corpus stores `embedded.research` analysis metadata and structural artifacts. |
| Reports / AI context / corpus | `src/reporting/Reporting.{h,cpp}`, `src/app/AppController.cpp`, existing corpus indexing path | Additive report JSON/HTML/CSV/TXT sections; assistant summary evidence section; embedded tree nodes and structural new-format artifacts are indexed by the corpus metadata path. Exchange v1 and historical schemas are unchanged. |

## Evidence model and honesty rules

Every observation carries an explicit class:

- `declared`: literal metadata in a structure (FIT property, DT property, FLREG, MBR/GPT entry,
  uImage header field).
- `observed`: bytes or containment actually seen within the bounded input view (artifact
  ranges, nested tree containment, CBFS file bytes present in the view).
- `inferred`: a relation obtained by resolving declared references (phandles, FIT config image
  names, inherited interrupt parent) without runtime claims.
- `unknown`: unresolved references or ambiguous/unmapped metadata.

Address ranges use separate spaces so CPU addresses, flash offsets, image bytes, executable
virtual addresses and executable file offsets are never mixed:

- `image-bytes`: direct mapped original bytes.
- `physical-flash` / `descriptor-relative-flash` / `cbfs-view` / `partition-view`: structural
  regions parsed from bytes inside a container view.
- `cpu-address`: device-tree memory, reserved-memory and bus-window declarations.
- `executable-virtual`, `executable-file`: segment/section mappings from static executable headers.
- `derived-byte-stream`: decoded/derived bytes that never masquerade as physical offsets.

All ranges use checked addition; overflow is marked `overflow=true` and `supported=false`.
Artifacts record both `physicalOffset` (only when directly mapped and non-derived) and
`containerOffset`, with a `derived` flag. Derived or filesystem-internal artifacts are reported
as not directly mapped instead of guessing a physical offset.

## Format support matrix (1.1.0-dev)

| Format | Detection | Structure | Semantics | Extraction mode | Honest limits |
| --- | --- | --- | --- | --- | --- |
| Flattened Device Tree (FDT/DTB) | confirmed | full structural validation | full semantic projection | read-only slice | Static declarations only; no runtime behavior, no `dtc` compilation; unknown properties remain bounded raw summaries. |
| U-Boot FIT | confirmed | full tree + image/config resolution | partial (hashes verified when supported, signatures recorded only) | supports regions | Signatures are never claimed verified by static parsing; external data bounds checked. |
| U-Boot legacy uImage | confirmed | header + CRC-32 + enum names | metadata | supports regions | Load/entry values are declared metadata; bzip2, LZO and legacy LZ4 remain unsupported for decompression. |
| Intel Flash Descriptor | confirmed | FLMAP-derived bases + FLREGs | region geometry | supports regions | Straps, locks, vendor policy and hidden regions are not interpreted; out-of-image/reversed regions explicit. |
| coreboot CBFS | confirmed | master header + LARCHIVE + attributes | partial | supports regions | Hash attributes preserved but not cryptographically verified; LZMA and LZ4 files are decoded within limits. |
| MBR | probable | primary entries | metadata | supports regions | Extended/EBR chains not followed; CHS not interpreted. |
| GPT | confirmed when CRCs validate | primary/backup headers + entries | metadata | supports regions | 512-byte logical sectors accepted; sector-size detection for other sizes unsupported. |
| SquashFS 4 / CramFS / ext / CPIO / UBI | preserved from rc.3 | full where previously supported | filesystem / partial | safe-lazy | Existing rc.3 parsing/extraction boundaries preserved. |
| GZIP / XZ / LZMA-alone / Zstd | probable/confirmed | bounded | decoded nested content | supports regions | Ratio/output/time budgets enforced; corrupt/over-limit stays explicit. |
| BZip2 / LZ4 legacy | probable | signature only | unsupported | read-only slice | Not silently decoded. |
| PE / TE / ELF | confirmed | full static headers/sections/symbols | architecture-aware metadata | read-only slice | Never executed or loaded; architecture/ABI/Ghidra hints are advisory. |

The support matrix is also exposed at runtime through `embeddedResearchSupportMatrix()` and the
`supportMatrix` field of JSON output.

## CLI

```sh
firmwareScope embedded-research IMAGE [--json] [--max-nodes N] [--max-depth N]
firmwareScope layout IMAGE [--json]
firmwareScope bootchain IMAGE [--json]
firmwareScope dt IMAGE [--json] [--node /path]
firmwareScope compare-research LEFT RIGHT [--json]
firmwareScope compare-dt LEFT.dtb RIGHT.dtb [--json]
firmwareScope exe-profile EXECUTABLE [--json]
```

JSON schemas are additive versioned objects:

- `firmwarescope.embedded-research.v1`
- `firmwarescope.devicetree.v1` / `firmwarescope.devicetree.summary.v1`
- `firmwarescope.devicetree.compare.v1`
- `firmwarescope.intel-ifd.v1`
- `firmwarescope.cbfs.v1`
- `firmwarescope.partition-table.v1`
- `firmwarescope.uboot-uimage.v1`
- `firmwarescope.fit.v1`
- `firmwarescope.embedded-support-matrix.v1`
- CLI wrappers: `firmwarescope.cli.embedded-research.v1`, `.layout.v1`, `.bootchain.v1`,
  `.devicetree.v1`, `.devicetree-node.v1`, `.compare-research.v1`, `.compare-devicetree.v1`,
  `.executable-profile.v1`.

## Local validation (1.1.0-dev)

- Unit tests: `tests/unit/test_embedded_research.cpp` covers FDT valid/malformed/semantics,
  semantic comparison, uImage enums/CRCs, FIT data/config/hash/signature rules, Intel IFD bounds,
  CBFS entries/attributes/limits, MBR/GPT geometry and CRC validation, unified research model,
  artifact/range/topology/boot-chain evidence and integrated tree parsing for IFD/CBFS/MBR/GPT.
  It also covers multi-architecture synthetic ELF/PE/TE fixtures (x86, x86-64, ARM little/big,
  AArch64, MIPS32/64, RISC-V 32/64 and explicit unknown-machine state) and structural component
  inventory/provenance/SPDX/CycloneDX integration, including user-reference matching from research
  evidence. Full Catch2 suite: **150 test cases / 10,427 assertions passed** (Release and Debug);
  the new research tag alone is **23 cases / 2,234 assertions** under Qt 6.4.2.
- CTest: Debug and Release each **159 passed + 1 skipped of 160** (opt-in real-Ghidra gate
  skipped without explicit environment; real QEMU/OVMF acceptance and embedded differential gate
  passed). ASan+UBSan **156 passed + 1 skipped of 157**; TSan excluding documented
  `integration:tst_ai` **155 passed + 1 skipped of 156**. Fault-injection and relocatable-install
  gates passed.
- Differential validation: `tools/crosscheck_embedded_research.py` generated
  `6 passed / 0 failed / 4 skipped` checks in `.artifacts/1.1.0-dev/crosscheck-embedded.json`
  using local `readelf`, `sfdisk` and `file` on synthetic temporary images and repository
  fixtures. `dtc`, `ifdtool` and `cbfstool` are not installed; those checks are explicitly
  skipped and covered by deterministic unit/fuzz fixtures instead. The differential run caught
  and led to fixing a GPT `lastLBA` inclusive-field interpretation bug (validated with `sfdisk`).
- Real authorized local probes (read-only, never committed): ASUS G614FM BIOS 317 SHA-256
  `2fd697391ed1d8bddf7641bbe0d3060a429a427764832144f1aec8bb07806952` (UEFI capsule probable;
  33,556,480 bytes), NETGEAR RAX40 firmware SHA-256
  `f05acc7e03be14014c70746c896fcf6d0a4a00a95a9f12797700c2b1c75be417` (raw container with
  uImage/SquashFS, bounded node cap reached; 39,706,833 bytes).
  **OpenWrt 23.05.5** (`openwrt-23.05.5-x86-64-generic-squashfs-combined.img.gz`, downloaded
  from official `downloads.openwrt.org` into `/tmp/opencode/openwrt-23.05.5`, verified against
  official `sha256sums`; compressed SHA-256
  `788a786a7c2692cce1ac8922b71c4030958cb8ddd7f6b507fbba79c757a04fdf`, decompressed 126,353,408
  bytes SHA-256 `9a720d0f41301469eb83d7a22a4e3763b31eb10c7db9f65efe6c17baab48eb91`): format probe
  detects `partition.mbr` (2 primary entries); sfdisk differential check matched both start/size
  values (512/32768 and 33792/212992 sectors). Bounded `embedded-research --max-nodes 8000`
  produced 1,414 artifacts, 2,875 address ranges, 1 partition table, 162 executables, 7 boot
  components and 0 warnings; `embedded-components` produced 22 findings including 4
  `structural-research` records (2 MBR partitions + ELF64/PE32+ x86-64 executable groups), 1,364
  research evidence text records, SPDX 2.3 (23 packages) and CycloneDX 1.5 (22 components).
  ASUS 303 was not present locally and requires a user-provided authorized artifact/URL; no
  vendor download was attempted.
  **OpenWrt 23.05.5 MediaTek Filogic FIT/FDT** (`bananapi_bpi-r3-squashfs-sysupgrade.itb`,
  official `downloads.openwrt.org` artifact verified against `sha256sums`, SHA-256
  `0f44eaf9bdcfd761b6e855f5c38112abf72646762cff5128dd88344807953d4e`, 11,010,653 bytes,
  never committed/executed): detected `container.fit` confirmed; bounded research produced 1
  FIT containing 7 resolved images (kernel arm64 gzip, five FDT variants, rootfs), 5 resolved
  configurations, 11 parsed device trees, 37 boot components, 42 relationships, 178
  executables and 1,701 artifacts. Both `sha1` and `crc32` hashes were checked and verified for
  all 7 images (**14/14 verified**); FIT CRC-32 verification was added after this real
  input exposed that only SHA hashes were previously verified. Component inventory produced
  41 findings including 24 structural research records (7 FIT images, 5 configurations, 11
  device-tree blobs and one ELF64 AArch64 executable group) and SPDX 2.3 output (42 packages).
  Real-device-tree static anomalies (PWM specifier width mismatch and a 3-cell PCI ranges tuple
  wider than 64-bit projection) were reported explicitly as warnings rather than guessed.
  Summary and exact hashes: `.artifacts/1.1.0-dev/real-inputs-1.1.0.json`. Absence of a format
  under a bounded scan is not a global absence claim.
- Fuzzing: seed corpus extended to **35 generated seeds** including valid IFD, CBFS, MBR, GPT,
  FDT, FIT and uImage inputs; the harness exercises all new parsers and unified research with
  tight budgets. Latest local libFuzzer run with CI-like bounds (`-max_total_time=20
  -max_len=4096 -timeout=3 -rss_limit_mb=2048`): **1,838 executions in 21 s**, peak RSS 1,324 MB,
  **no findings** (Clang 21, `.artifacts/1.1.0-dev/fuzz-1.1.0-dev-crc32.log`; earlier 20 s runs
  executed 3,625 seeds/inputs, including the run that exposed a CBFS parser dangling-reference
  bug subsequently fixed).
- GUI: Qt offscreen host suite (Qt 6.10.2) passed **19/19** and the same full GUI suite passed
  **19/19** inside the existing Qt 6.4.2 Ubuntu 24.04 container; the new workspace test passed
  **20/20** fresh-process lifecycle cycles. It covers navigating to Layout & Boot Chain, running
  research on the SquashFS fixture, populating artifact/range/executable models, Hex navigation
  and preserving the embedded tree workflow.
- Real input timing (Release, bounded): RAX40 with `--max-nodes 4000` took **2.57 s** wall and
  **229,760 KiB** peak RSS; ASUS 317 took **0.37 s** and **71,956 KiB** peak RSS. These are
  single-host measurements, not performance guarantees.
- Packaging/reproducibility: Debug-built package smoke passed with `1.1.0-dev` version/doctor/
  demo/search/backup/verify/restore; reproducible archive A/B:
  `FirmwareScope-1.1.0-dev-Linux-x86_64.tar.gz` **7,916,668 bytes**, SHA-256
  `b815f9252f2b9264e69e46ee5d639cfe3c6675ccd4f6d6b5d0e901e68e53b288` (byte-identical A/B,
  extracted smoke and differential cross-check passed; packaged binary reproduced OpenWrt
  partition geometry and 1,414 bounded research artifacts).

- Existing CI: GitHub Actions workflow `CI` was dispatched on `development/1.1.0` at commit
  `c91fccb1aaf32b7c6e021b33899f8b5b662d6133` and run **50665537764 completed success on all six
  jobs** (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke), running the new
  `embedded:crosscheck` and extended fuzz corpus gates; `main` was not merged or modified.

## Limitations

- All evidence is static and read-only. No claim is made about actual boot success, runtime
  interrupt numbers, driver binding, clock rates, hardware presence or firmware security.
- FIT signature nodes are recorded for inspection but cryptographic signature trust is not
  established by this parser. Supported FIT hashes are verified only for resolved bounded data.
- Device-tree properties exceeding metadata bounds are referenced by offset/size rather than
  copied; comparisons involving truncated values explicitly avoid equality claims.
- Unsupported compression/attributes/formats remain explicit rather than being guessed.
- Romanian catalog now contains **7,460 complete messages (0 unfinished)**; newly added English
  fallback strings were replaced with Romanian translations produced with the local loopback
  Ollama model and manually corrected for placeholder/newline correctness. Technical identifiers
  (FIT, CBFS, IFD, uImage, SHA-256, etc.) remain unchanged where appropriate. Native-speaker
  linguistic review remains pending as an owner gate.
