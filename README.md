# FirmwareScope 1.2.0-dev

**Native, offline-first, read-only firmware research and forensic investigation workbench** built with C++23, Qt 6 and Qt Quick/QML.

FirmwareScope opens hostile firmware and binary artifacts read-only, never flashes hardware, accesses raw devices/`/dev/mem`/host EFI variables, executes untrusted firmware or uploads data. FirmwareScope **1.0.0-rc.3** is the final interoperability and release-qualification candidate built on verified rc.2 (`c14c9c3`) and the verified rc.1/0.9 baseline (`665fcae`): rc.3 clarifies and freezes the Exchange v1 canonical JSON profile (`firmwarescope.exchange.canonical-json.v1`) with 80 shared golden vectors and 32 document conformance cases, implements formal deterministic legacy conversion and source digest preservation, separates historical and exchange digests with compatibility alias dedupe, tightens telemetry unit/metric validation, expands real bidirectional HardwareScope 0.10.0 acceptance across all 10 categories, fixes demonstrated narrow-width QML clipping in Research/Security/Laboratory from rc.2 screenshot review, and re-runs the full reliability, endurance, packaging/reproducibility and CI matrix.

> **1.2.0-dev development branch:** `development/1.2.0` builds independently from verified `development/1.1.0` (`c91fccb` code + `06e428b`/`3303dcf` evidence) while preserving the immutable verified `1.0.0-rc.3` evidence baseline (`11e605b`) on `main` (stable `main` is not merged or rewritten). It adds versioned binary feature records, explainable weighted-Jaccard similarity, bounded indexed candidate search, exact section/segment/content identity, function correspondence metadata, static declared dependency research with bounded reverse-impact projection, SBOM document comparisons, offline advisory correlation, corpus schema v4 additive migration, deterministic labelled binary/function evaluation, and a native QML Binary Research workspace with four tabs. It also fixes a real sectionless-ELF normalized-content identity defect exposed by OpenWrt acceptance (sstrip-style binaries now fall back to hashed supported `PT_LOAD` segment bytes with explicit basis). See [docs/binary-research.md](docs/binary-research.md) and [docs/qualification-1.2.0-dev.md](docs/qualification-1.2.0-dev.md). Final 1.0.0/1.1.0/1.2.0 release, license, production signing and public distribution remain withheld.

> **1.1.0-dev development branch:** `development/1.1.0` builds independently on the immutable verified `1.0.0-rc.3` evidence baseline (`11e605b`). It adds unified bounded embedded research, full FDT/DTB semantics, Intel Flash Descriptor regions, coreboot CBFS, MBR/GPT partition tables, richer FIT/uImage models, architecture-aware executable profiles, generalized address-space/range records, evidence-classified boot-chain/topology views, CLI commands and a native QML Layout & Boot Chain workspace. See [docs/embedded-research.md](docs/embedded-research.md).

> **Status:** `1.0.0-rc.3` is an interoperability- and reliability-qualified **release candidate**, not a final public 1.0.0 release. HardwareScope 0.10.0's Rust implementation still has externally documented defects (binary64 decimal parsing precision, underflow acceptance, malformed legacy acceptance, legacy conversion shape, telemetry validation/exporter defects); FirmwareScope did not weaken validation for them. Project license selection, production signing/publication, native Romanian review and physical desktop/accessibility acceptance remain open external/owner gates. See [docs/release-readiness.md](docs/release-readiness.md), [docs/qualification-rc3.md](docs/qualification-rc3.md), [docs/exchange-canonicalization.md](docs/exchange-canonicalization.md), [docs/hardwarescope-contract-handoff-rc3.md](docs/hardwarescope-contract-handoff-rc3.md), [docs/limitations.md](docs/limitations.md) and [docs/checkpoint.md](docs/checkpoint.md).

## 1.0.0-rc.3 capabilities

| Area | Implemented | Honest boundaries |
| --- | --- | --- |
| Exchange canonicalization/interoperability | Frozen `firmwarescope.exchange.canonical-json.v1` strict parser/canonicalizer (`ExchangeCanonical.*`); exact integers, shortest round-trip finite binary64, UTF-8 key order, duplicate-key last-wins, BOM/surrogate/underflow rejection; source/raw/historical digest fields and alias dedupe; formal deterministic legacy conversion preserving original source and rejecting malformed input; shared golden vectors/cases; real bidirectional HardwareScope 0.10.0 acceptance (all 10 categories in matrix, live platform/benchmark + QEMU/OVMF virtual observation, transactional negative imports, redaction) | External HardwareScope Rust parser/legacy/telemetry defects remain and are documented for coordinated Rust adoption; live telemetry export blocked by HardwareScope's own invalid output; ACPI/SMBIOS live export permission-restricted/denied to unprivileged collector on this host; real acceptance used pinned prebuilt artifact only |
| Telemetry/case-bundle hardening | Open non-empty unit labels (1–32 chars, no implicit conversion), ≤128 unique token metric names; case-bundle `documentCanonical` canonical observation identity, redaction digest/reference write-back, mismatched-pair rejection and lookalike-key redaction regression | Metadata integrity is not factual/physical correctness; invalid external telemetry output is never imported |
| Static firmware/embedded/executable analysis | UEFI FV/capsule/FFS/sections, bounded UEFI/Tiano decompression, dependency/security inventory, ACPI tables/checksum, optional ACPICA/AML analysis, PE/TE/ELF metadata, Capstone disassembly, embedded formats/filesystems/Linux/packages/SBOMs, safe no-clobber extraction, deterministic JSON/HTML/PDF/CSV/TXT reports | Static/heuristic evidence only; unsupported vendor/encrypted/compressed formats explicit; derived offsets differ from original physical offsets; no behavioral/vulnerability guarantee |
| 1.1.0-dev embedded research | Unified `EmbeddedResearch` artifact/address-space/boot-chain model; strict FDT semantics (memory/reserved/bus, phandles, interrupts, clocks, chosen/aliases, semantic comparison); Intel IFD FLMAP/FLREG regions; coreboot CBFS; MBR/GPT with CRC validation; authoritative U-Boot legacy/FIT models and safe hash checks; architecture-aware ELF/PE/TE profiles and advisory Ghidra hints; `embedded-research/layout/bootchain/dt/compare-research/compare-dt/exe-profile` CLI; native Layout & Boot Chain QML workspace; additive report/AI/corpus integration | Static/declaration evidence only and distinct declared/observed/inferred/unknown classes; signature nodes are not cryptographically trusted; unsupported LZ4/BZip2 and vendor regions stay explicit; local real inputs include ASUS 317 and RAX40 read-only probes; OpenWrt 23.05.5 official image verified read-only (MBR geometry matched sfdisk; components/SBOM integrated); ASUS 303 requires a user-provided authorized artifact; new Romanian translations machine-assisted with native review pending |
| 1.2.0-dev binary intelligence/lineage/supply-chain research | Versioned executable feature record schema (`firmwarescope.binary-features.v1`) with section/PT_LOAD-segment content basis; exact full-byte/normalized/section/segment matching across occurrence provenance; weighted-Jaccard similarity with explicit dimensions, coverage, thresholds, matching/conflicting samples and cross-architecture boundaries; bounded inverted-index candidate search with truncation reporting; function feature/correspondence metadata and ambiguous candidates; declared ELF/PE/package dependency resolution states, bounded reverse declared impact and bounded dependency-graph layout/view; SPDX 2.3/CycloneDX 1.5 document comparison with generated-vs-external basis; explicit offline advisory dataset correlation; corpus schema v4 additive features table/indexes; deterministic 17-entry/18-pair evaluation dataset with synthetic cross-architecture ELF64 fixtures and boundary checks; deterministic supply-chain evaluation (7 component cases/8 positives/1 negative control, 2 dependency cases/9 edges, 5 ambiguity cases; measured precision/recall/F1 1.0 and 5/5 ambiguity detection on the small synthetic dataset); 11-case binary AI evaluation dataset and `binary` assistant scope; metadata-only persistent-case evidence attachment via `case add-research-evidence` and UI record action (no auto findings); native Binary Research QML page (Binary Intelligence, Function Compare, Component Evolution, Dependency Research with bounded graph); CLI commands `binary-features`, `binary-similar`, `binary-search`, `binary-exact`, `binary-deps`, `advisory-match`, `sbom-compare`, `binary-eval`, `supply-chain-eval`; Markdown/JSON reports; 20-minute standard endurance rerun (11,269 cycles, QEMU before/after passed) | Static/read-only evidence only; scores are not probabilities, source-code identity, ancestry or behavioral equivalence; dependency resolution is name-based within one inspected scope with no runtime loader proof; advisory version matches are unconfirmed applicability with no vulnerability claim; evaluation metrics are small synthetic regression measurements, not production guarantees; case evidence attachment stores metadata/report digest only and never creates findings; real Ghidra `[real]` acceptance remains blocked locally (Ghidra 12.2 snap requires Java 25; host has Java 17); ASUS 303 remains unavailable; RAX40/OpenWrt corpus indexing can be `partial` under explicit bounds; native Romanian review (7,883 complete messages) and all prior owner/external release gates remain open |
| 0.7–1.0 research, lab, forensics & workspace baseline preserved || 0.7–1.0 research, lab, forensics & workspace baseline preserved | Persistent project schema v4/corpus schema v3, similarity/lineage/filesystem/SBOM evolution/provenance/graph/dossiers, isolated QEMU/OVMF laboratory/campaigns, platform matrices, change-impact, signed/redacted case bundles, global search, onboarding/demo, templates, workspace health/backup/verify/restore, loopback-only AI | Existing 0.8/0.9/rc.1/rc.2 limitations preserved; no physical flashing, raw devices, proprietary firmware execution, host sharing/network/USB/passthrough or privileged changes; cloud AI disabled/unsupported |
| Usability/QML | rc.2 Qt 6.4.2 layout-crash fix preserved; rc.3 screenshot review fixed Research Corpus, Security Review and Virtual Firmware Lab narrow-width clipping/overflow; 69 new offscreen captures at 4 viewports/scales with 0 QML warnings; page navigation during concurrent background analyses | Offscreen software renders are not physical desktop/screen-reader/multi-monitor/real-HiDPI acceptance; Romanian translations machine-assisted/unreviewed |
| Tooling/localization/release | 6,550-message Romanian catalog structurally complete with 389-row prioritized unreviewed RC3 CSV; 17-component CycloneDX BOM; reproducible binaries/archives; extracted package smoke; fault injection, paced endurance, sanitizer/TSan/fuzz/real-tool/CI verification | No license selection, production signing key, public upload/distribution or final 1.0.0 promotion; advisory feed unavailable offline |

## Build, test and CLI

```sh
cmake --preset debug && cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure

cmake --preset release && cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure

build/release/firmwareScope doctor --json
build/release/firmwareScope --help
```

Required dependencies remain Qt 6.4+ (Core/Gui/Sql/Network; Widgets/Qml/Quick/Concurrent for GUI), Capstone, liblzma, zlib, OpenSSL 3 libcrypto, Zstandard and SQLite via Qt `QSQLITE`; optional external tools are discovered/configured explicitly and never installed/downloaded. See [docs/building.md](docs/building.md), [docs/platform-support.md](docs/platform-support.md) and [docs/dependency-inventory.md](docs/dependency-inventory.md).

Key CLI additions retained from 1.0.0-rc.2 plus rc.3 conformance/interop tools:

```sh
firmwareScope workspace demo --output NEW_DIR --json
firmwareScope workspace health --project FILE [--corpus DIR] [--verify-digests] --json
firmwareScope workspace backup --output NEW_BACKUP_DIR [--project FILE] [--corpus DIR] [--settings FILE] [--note T] --json
firmwareScope workspace verify BACKUP_DIR --json
firmwareScope workspace restore BACKUP_DIR NEW_TARGET_DIR --json
firmwareScope search QUERY... [--project FILE] [--corpus DIR] [--scope S] [--limit N] [--offset N] --json
firmwareScope case templates [--id ID] [--json]
firmwareScope case create ... [--template ID | --template-file FILE] --json
firmwareScope doctor --json
```


Additional rc.3 verification commands:

```sh
python3 tools/run_interop_conformance.py --firmware-scope build/release/firmwareScope --hardwarescope-bin /path/to/hardwarescope --output conformance.json
python3 tools/run_hardwarescope_interop_acceptance.py --firmware-scope build/release/firmwareScope --hardware-scope /path/to/hardwarescope --output acceptance.json
python3 tools/generate_romanian_review.py
```

1.1.0-dev embedded research updates: structural component-inventory/SBOM provenance for new formats, OpenWrt 23.05.5 read-only verification, multi-architecture ELF/PE/TE fixtures and complete Romanian catalog translations (7,460 messages; native review pending).

```sh
firmwareScope embedded-research IMAGE [--json] [--max-nodes N] [--max-depth N]
firmwareScope layout IMAGE [--json]
firmwareScope bootchain IMAGE [--json]
firmwareScope dt IMAGE [--json] [--node /path]
firmwareScope compare-research A B [--json]
firmwareScope compare-dt A.dtb B.dtb [--json]
firmwareScope exe-profile EXECUTABLE [--json]
```

All earlier 0.7/0.8/0.9 CLI families (`inspect/hash/strings/entropy/validate/compare/report/acpi/security/sbom/formats/embedded/verify/bundle/corpus/research/similar/function-compare/lineage/fs-diff/sbom-diff/source-match/graph/dossier/lab/interop/observation/platform/impact/case/campaign/evidence`) remain available with versioned JSON schemas and documented exit codes (`0,2,3,4,5,64,130`). See [docs/cli-policy.md](docs/cli-policy.md), [docs/user-guide.md](docs/user-guide.md) and [docs/tutorials.md](docs/tutorials.md).

## Packaging and verification

- CPack Linux x86_64 TGZ: `tools/package_linux.sh build/release /tmp/opencode/pkg-artifacts`; archive contains binary, desktop entry, original SVG icon, README/CHANGELOG/limitations/third-party notices and EDK II license; no QEMU/OVMF/EDK II binaries or vendor firmware. No license/publication/signing key included. See [packaging/linux/README.md](packaging/linux/README.md).
- Interoperability and reliability qualification evidence for rc.3 (canonicalization audit/vectors, formal legacy conversion, telemetry validation, real HardwareScope category acceptance/handoff, case-bundle hardening, screenshot review/fixes, Qt 6.4.2 stress, fault injection/migrations, paced endurance/resources, sanitizers/TSan/fuzzing/real tools, packaging/reproducibility and CI) is recorded with exact outcomes and limitations in [docs/qualification-rc3.md](docs/qualification-rc3.md), [docs/checkpoint.md](docs/checkpoint.md) and [docs/testing.md](docs/testing.md). Historical rc.2 evidence remains in [docs/qualification-rc2.md](docs/qualification-rc2.md). Claims are not made beyond actual recorded evidence.

## Documentation

- User: [user guide](docs/user-guide.md), [tutorials](docs/tutorials.md), [troubleshooting](docs/troubleshooting.md), [platform support](docs/platform-support.md), [limitations](docs/limitations.md)
- Research/forensics: [embedded research](docs/embedded-research.md), [interoperability](docs/interoperability.md), [exchange canonicalization/legacy/telemetry policy](docs/exchange-canonicalization.md), [HardwareScope handoff](docs/hardware-scope-handoff.md), [rc.3 HardwareScope handoff](docs/hardwarescope-contract-handoff-rc3.md), [forensics workbench](docs/forensics-workbench.md), [evidence integrity](docs/evidence-integrity.md), [experiment campaigns](docs/experiment-campaigns.md), [investigation bundles](docs/investigation-bundles.md), [virtual UEFI laboratory](docs/virtual-uefi-laboratory.md), [research workbench](docs/research-workbench.md), [AI assistant](docs/ai-assistant.md)
- Reliability/owner: [rc.3 qualification report](docs/qualification-rc3.md), [rc.2 qualification report](docs/qualification-rc2.md), [Ghidra crash investigation](docs/crash-investigation-rc2.md), [endurance qualification rc.3](docs/endurance-rc3.md), [endurance qualification rc.2](docs/endurance-rc2.md), [fault injection rc.2](docs/fault-injection-rc2.md), [HardwareScope integration rc.2](docs/hardwarescope-integration-rc2.md), [native screenshot campaign rc.3](docs/screenshot-manifest-rc3.md), [owner acceptance kit rc.3](docs/owner-acceptance-kit-rc3.md), [Romanian review rc.3](docs/romanian-review-rc3.md)
- Developer/release: [developer guide](docs/developer-guide.md), [architecture](docs/architecture.md), [CLI policy](docs/cli-policy.md), [security model](docs/security-model.md), [security audit](docs/security-audit.md), [testing](docs/testing.md), [performance](docs/performance.md), [dependency inventory](docs/dependency-inventory.md), [release readiness](docs/release-readiness.md), [checkpoint](docs/checkpoint.md)

## Known limitations / external gates

See [docs/limitations.md](docs/limitations.md) and [docs/release-readiness.md](docs/release-readiness.md). Principal items: HardwareScope 0.10.0 external artifact still has Rust exact-decimal parsing/legacy/telemetry defects and its live telemetry export fails its own validator on this host; ACPI/SMBIOS live export permission-restricted/denied to unprivileged collector here; no project license/public signing/distribution; no physical desktop/screen-reader/HiDPI or native Romanian review; general Qt 6.4 layout-engine weakness remains third-party; physical hardware/real vendor cold-I/O/virtualization boundaries; no KVM/other arch/physical firmware flashing or proprietary execution; deterministic AI/redaction rubrics are not guarantees; real benchmark/endurance values are single-host measurements.
