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
| Reports / AI context / corpus | `src/reporting/Reporting.{h,cpp}`, `src/app/AppController.cpp`, existing corpus indexing path | Additive report JSON/HTML/CSV/TXT sections; assistant summary evidence section; embedded tree nodes from new formats are indexed by the existing corpus metadata path. Exchange v1 and historical schemas are unchanged. |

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
| U-Boot legacy uImage | confirmed | header + CRC-32 + enum names | metadata | supports regions | Load/entry values are declared metadata; bzip2/LZO/LZ4 remain unsupported for decompression. |
| Intel Flash Descriptor | confirmed | FLMAP-derived bases + FLREGs | region geometry | supports regions | Straps, locks, vendor policy and hidden regions are not interpreted; out-of-image/reversed regions explicit. |
| coreboot CBFS | confirmed | master header + LARCHIVE + attributes | partial | supports regions | Hash attributes preserved but not cryptographically verified; LZ4 unsupported by linked decoders. |
| MBR | probable | primary entries | metadata | supports regions | Extended/EBR chains not followed; CHS not interpreted. |
| GPT | confirmed when CRCs validate | primary/backup headers + entries | metadata | supports regions | 512-byte logical sectors accepted; sector-size detection for other sizes unsupported. |
| SquashFS 4 / CramFS / ext / CPIO / UBI | preserved from rc.3 | full where previously supported | filesystem / partial | safe-lazy | Existing rc.3 parsing/extraction boundaries preserved. |
| GZIP / XZ / LZMA-alone / Zstd | probable/confirmed | bounded | decoded nested content | supports regions | Ratio/output/time budgets enforced; corrupt/over-limit stays explicit. |
| BZip2 / LZ4 | probable | signature only | unsupported | read-only slice | Not silently decoded. |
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
  Full Catch2 suite: **148 test cases / 10,000 assertions passed** (Release); the new research
  tests alone are **21 cases / 1,812 assertions** and also pass under the Qt 6.4.2 container.
- CTest: Debug and Release each **157 passed + 1 skipped of 158** (opt-in real-Ghidra gate
  skipped without explicit environment; real QEMU/OVMF acceptance passed). ASan+UBSan
  **154 passed + 1 skipped of 155**; TSan excluding documented `integration:tst_ai`
  **153 passed + 1 skipped of 154**. Fault-injection and relocatable-install gates passed.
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
  uImage/SquashFS, bounded node cap reached; 39,706,833 bytes). ASUS 303 and OpenWrt 23.05.5 were
  not available locally; no download was attempted. Summary:
  `.artifacts/1.1.0-dev/real-inputs-1.1.0.json`. Absence of a format under a bounded scan is not
  a global absence claim.
- Fuzzing: seed corpus extended to **35 seeds** including valid IFD, CBFS, MBR, GPT, FDT, FIT
  and uImage inputs; the harness exercises all new parsers and unified research with tight
  budgets. Local libFuzzer run: **5,606 executions in 21 s**, peak RSS 1,258 MB, **no findings**
  (Clang 21 `fuzz_firmware`, `.artifacts/1.1.0-dev/fuzz-1.1.0-dev.log`).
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
  `FirmwareScope-1.1.0-dev-Linux-x86_64.tar.gz` **7,853,125 bytes**, SHA-256
  `793ff3f56ce544435892b935bb1a003b0b62634dc66bd05c33d829095ac42316` (byte-identical A/B,
  extracted smoke and differential cross-check passed).

## Limitations

- All evidence is static and read-only. No claim is made about actual boot success, runtime
  interrupt numbers, driver binding, clock rates, hardware presence or firmware security.
- FIT signature nodes are recorded for inspection but cryptographic signature trust is not
  established by this parser. Supported FIT hashes are verified only for resolved bounded data.
- Device-tree properties exceeding metadata bounds are referenced by offset/size rather than
  copied; comparisons involving truncated values explicitly avoid equality claims.
- Unsupported compression/attributes/formats remain explicit rather than being guessed.
- Native Romanian review of the newly added translation entries remains pending; new strings
  added in 1.1.0-dev preserve the catalog structure but require native review.
