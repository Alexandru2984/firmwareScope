# FirmwareScope 0.9.0

**Native, offline, read-only firmware and hardware forensics workbench** built with C++23, Qt 6, Qt Quick/QML and CMake.

FirmwareScope inspects hostile firmware and binary images without flashing, patching, mounting, executing or uploading them. 0.9.0 extends the verified 0.8.0 static analysis, research corpus and virtual UEFI laboratory (`ae22b16`) into an evidence-driven comparative forensics platform: versioned HardwareScope-compatible metadata exchange, cross-domain platform discrepancy analysis, reproducible isolated QEMU/OVMF experiment campaigns with cache/regression matrices, canonical evidence manifests and optional explicit-trust Ed25519 signatures, deterministic redaction before digest/signing, portable metadata-only case bundles, persistent investigation cases/hypotheses/findings/evidence links in additive corpus schema v3, firmware change-impact projections and reports, typed graph integration, a native QML *Investigation Workbench* plus Laboratory *Campaigns* UI, full CLI workflows and an `investigation-v1` AI evaluation.

> FirmwareScope is not a security certification tool. It never flashes hardware, accesses raw devices/`/dev/mem`/host EFI variables, executes proprietary or untrusted firmware, mounts/extracts unsafe content or silently overwrites files. Virtual experiments only run trusted open-source OVMF and owner-authored workspace-built lab fixtures inside a fixed, non-networked, non-passthrough isolated QEMU invocation. Virtualization is not an absolute security boundary. See [docs/limitations.md](docs/limitations.md), [docs/security-model.md](docs/security-model.md), [docs/interoperability.md](docs/interoperability.md), [docs/forensics-workbench.md](docs/forensics-workbench.md), [docs/evidence-integrity.md](docs/evidence-integrity.md), [docs/experiment-campaigns.md](docs/experiment-campaigns.md) and [docs/virtual-uefi-laboratory.md](docs/virtual-uefi-laboratory.md).

## 0.9.0 implemented capabilities

| Area | Implemented in 0.9.0 | Honest boundaries |
| --- | --- | --- |
| HardwareScope-compatible exchange | `firmwarescope.hardwarescope.exchange.v1` contract (major 1/minor 0) for 10 metadata-only document types, 7 explicit observation domains, capability negotiation, bounded parsing/validation/diagnostics, canonical JSON/digests, 16 MiB/32-depth/60k-node/64 KiB-string limits, legacy 0.8.0 virtual observation in-memory conversion, synthetic fixtures and JSON Schema projection; `interop catalog\|validate\|export` | No HardwareScope Rust app was available for live compatibility; fixtures/schema are repository-owned synthetic contracts. Contract validation is structural/evidence metadata only, not factual correctness or security certification |
| Platform forensics | Snapshots from validated exchange docs/lab experiments/static firmware/corpus records; identity resolution (`exact/partial/ambiguous/conflicting/unavailable`) with explanations; discrepancy matrix over normalized fields with explicit `missing/ambiguous/unsupported/incomparable` states; physical/virtual domain separation; synthetic/mixed domains reported honestly; `platform compare\|resolve` and CLI/UI source specs | Platform values come from explicit metadata only; no host probing, name-based identity/compatibility, defect claims or unsupported causation. Local CLI interop fixtures are synthetic/virtual (`synthetic_mixed`), physical-vs-virtual separation is unit-tested |
| Experiment campaigns | Validated campaign manifests/variants, resource budgets rejected before launch, bounded `std::thread` concurrency, deterministic cache keys, cache reuse only for complete/untruncated/all-marker results (`cached=true, executed=false`), atomic per-item result persistence, pause/resume/stop/cancel/timeouts, workspace interruption reconciliation, regression matrix separating config/semantic/nondeterministic/failure/cache, result comparison; `campaign create\|run\|status\|list\|reconcile\|regression\|compare` and Laboratory *Campaigns* tab | Real acceptance on local QEMU 10.2.1 TCG x86_64 with trusted OVMF/MinGW lab apps only; no KVM/other architectures/physical hardware; cache/validation do not establish cross-host reproducibility or firmware safety |
| Evidence integrity, redaction and bundles | Canonical evidence manifests/digests and per-entry verification; optional OpenSSL EVP Ed25519 signatures with explicit trust separation (`integrityStatus`, `signatureStatus`, `signerStatus`, factual correctness separate); deterministic `[REDACTED:<category>]` redaction before manifest/signature generation with value-free preview; portable metadata-only single-file JSON case bundle v2 with section manifest, optional signature, read-only standalone verify/inspect, redaction-consistent observation digests, transactional bundle import + verification history | Structural/integrity/signature validity does not prove signer trust, authenticity or factual correctness; no automatic key generation/storage CLI or trust store; redaction is documented pattern-based and needs human review for arbitrary low-entropy/exotic secrets; bundle is uncompressed/unencrypted JSON |
| Comparative forensics and reports | Persistent investigation cases, evidence availability (`available/missing/redacted/superseded/unresolved_in_corpus/unverifiable`), analyst-authored hypotheses/findings, supporting/contradicting/contextual links, full view/timeline, deterministic JSON/Markdown/escaped-HTML reports with explicit limitations and no-clobber output; `case ...` CLI and QML *Investigation Workbench*; assistant `investigation` scope | Case records and links are analyst-authored interpretation, separate from parser/tool facts; missing/redacted evidence remains unavailable and is never reconstructed; no vulnerability/behavior/causation conclusions are invented |
| Firmware change impact | `firmwarescope.change-impact.v1` projection over existing semantic comparison JSON plus embedded/component/experiment deltas across 10 domains (ACPI/AML, executable metadata, dependency declarations, configuration metadata, boot-related structures, platform init, embedded filesystems, software components, experimental observations, structural bucket), separating confirmed structural changes from potential relevance/investigation flags with limitations | Potential functional relevance is a structural heuristic, not proof of behavior/vulnerability/intent; ACPI/boot/other domain mappings are bounded approximations over existing comparison evidence |
| Corpus and research graph | Additive corpus schema v3 migration (v1/v2→v3 transactional) adds `hardware_observations`, `experiment_campaigns`, `campaign_experiment_links`, `investigation_cases`, `case_evidence`, `case_hypotheses`, `case_findings`, `case_evidence_links`, `bundle_verifications` plus observation import/dedupe/query/delete, campaign upsert/lookup, typed queries/modes and summary counts; research graph adds observation/case/evidence/hypothesis/finding/campaign nodes and edges with evidence classes | Preserves project schema v4, existing corpus tables/data and CLI schemas/exit codes; migration is one-way on open; metadata/evidence only, no firmware bytes/raw logs/NVRAM values/private keys; graph caps/truncation explicit |
| AI assistance and evaluation | `investigation` assistant scope built from bounded case/platform/observation/campaign metadata only (no tools/execution authority), EN/RO prompts for cross-domain evidence/citations/conflicts/uncertainty/abstention/domain confusion/identity ambiguity/correlation vs causation/signature vs correctness/unsupported compatibility/hostile imported metadata; 10-case `investigation-v1` dataset and deterministic rubric with unit/live gates; preserved earlier datasets | Deterministic phrase/citation rubric is not semantic entailment or quality guarantee; live loopback Ollama `gemma3:4b` measured 10/10 citation, 10/10 factual, 0 unsupported, 2/2 abstention, median 1,509 ms; `llama-server` remains absent/mock-only |
| Preserved 0.8.0/earlier capabilities | Static firmware/ACPI/executable/security/crypto/embedded parsers, project schema v4, research corpus/similarity/lineage/SBOM/graph/dossiers, isolated virtual UEFI laboratory/EDK II app builds/OVMF/Shell profiles/QMP/serial/NVRAM/observations/correlation/lab dossiers, existing CLI schemas/exit codes and offline/read-only boundaries | See historical 0.8.0 sections in [docs/checkpoint.md](docs/checkpoint.md), [docs/virtual-uefi-laboratory.md](docs/virtual-uefi-laboratory.md) and [docs/limitations.md](docs/limitations.md) |
| Localization | Romanian catalog expanded to **6,173 messages complete (0 unfinished)** including new `trForensics`/`trCase`/`trCampaign`/`trEvidence`/`trExchange`/`trPlatform`/`trImpact`/`trApp`/QML strings; placeholder/newline/source-coverage gate passes; `.qm` compiled with lrelease | Machine-assisted translations require native-speaker review; physical desktop/screen-reader/HiDPI checks remain manual |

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

Required dependencies are unchanged: Qt 6.4+ (Core/Gui/Sql/Network, plus Widgets/Qml/Quick/Concurrent for GUI), Capstone, liblzma, zlib, zstd, OpenSSL 3 `libcrypto` and SQLite via Qt `QSQLITE`. Optional laboratory tools are discovered locally and never downloaded/installed: `qemu-system-x86_64` (validated QEMU 10.2.1), system OVMF (`ovmf`, validated 2025.11), `x86_64-w64-mingw32-gcc`/`ld` for owner-authored lab applications, and a user-prepared EDK II source tree/toolchain for full OVMF/Shell builds. CI installs `qemu-system-x86 ovmf gcc-mingw-w64-x86-64`. A project-local dependency prefix can be passed with `FIRMWARESCOPE_DEPENDENCY_PREFIX`, `CMAKE_PREFIX_PATH` and `QT_ADDITIONAL_PACKAGES_PREFIX_PATH`; see [docs/building.md](docs/building.md).

## CLI

```sh
firmwareScope image.bin                         # native GUI
firmwareScope inspect image.bin --json
firmwareScope hash|strings|entropy|validate image.bin --json
firmwareScope acpi image.bin [--iasl PATH] [--no-iasl] [--json]
firmwareScope security image.bin --json
firmwareScope sbom image.bin --format spdx|cyclonedx|json --output FILE
firmwareScope formats|embedded|embedded-analyze image.bin --json
firmwareScope embedded-components|extract-embedded|component-diff|compare-exec|deps ...
firmwareScope verify cert|pkcs7|image PATH [--trust-anchor FILE]... [--content FILE] --json
firmwareScope bundle export image.bin --output FILE [--trust-anchor FILE]... --json
firmwareScope bundle inspect bundle.json --json
firmwareScope compare old.bin new.bin --structural --format html --output diff.html
firmwareScope report image.bin --format pdf --output report.pdf

# 0.7.0 research workbench (preserved)
firmwareScope corpus create|add|update|remove|list|show|summary|verify|rebuild|integrity|query DIR ...
firmwareScope research query DIR QUERY_KIND VALUE --json
firmwareScope similar DIR (--target SHA | --pairs) --json
firmwareScope function-compare OLD_EXEC NEW_EXEC --json
firmwareScope lineage DIR --json
firmwareScope fs-diff OLD_IMAGE NEW_IMAGE --json
firmwareScope sbom-diff DIR OLD_SHA NEW_SHA --json
firmwareScope source-match DIR --references REFS.json --json
firmwareScope graph DIR [--focus ID] [--depth N] [--limit N] --json
firmwareScope dossier export --corpus DIR --firmware SHA --output FILE [--include-lineage] --json
firmwareScope dossier inspect FILE --json

# 0.8.0 virtual UEFI research laboratory (preserved)
firmwareScope lab tools|ovmf|toolchain|source register|list|build|build-compare|profile create|validate|show|clone|run|status|cancel|recover|logs|replay|observe|correlate|export|compare|graph|dossier export|inspect|corpus index ...
python3 tools/run_real_qemu_acceptance.py build/release/firmwareScope

# 0.9.0 forensics workbench
firmwareScope interop catalog|validate|export ...
firmwareScope observation import|export|list|show|convert ...
firmwareScope platform compare <kind:value> <kind:value> [--corpus DIR] [--iasl PATH] [--fields a,b] [--output FILE] [--json]
firmwareScope platform resolve <kind:value>... [--corpus DIR] [--json]
firmwareScope impact --semantic SEMANTIC.json [--old-label T] [--new-label T] [--embedded-delta T]... [--component-delta T]...
                  [--experiment-comparison FILE]... [--evidence-ref T]... [--output FILE] [--json]
firmwareScope evidence digest FILE --json
firmwareScope case create|list|show|update|delete|add-evidence|add-hypothesis|add-finding|link-evidence|unlink-evidence|hypothesis-status|timeline|report ...
firmwareScope case bundle export --corpus DIR --case ID --output FILE [--redact] [--redact-notes] [--redact-telemetry-values] [--redact-software] [--sign-key PEM --signer ID] [--json]
firmwareScope case bundle verify BUNDLE.json [--trusted-key-sha256 SHA]... [--known-key-sha256 SHA]... [--require-signature] [--require-trusted-signer] [--json]
firmwareScope case bundle inspect BUNDLE.json [--json]
firmwareScope case bundle import BUNDLE.json --corpus DIR [--require-signature] [--require-trusted-signer] [--trusted-key-sha256 SHA]... [--json]
firmwareScope campaign create|run|status|list|reconcile|regression|compare ...
firmwareScope doctor --json
```

Exit codes: `0` success; `2` input open/read failure; `3` parsing/analysis/experiment/build failure; `4` comparison failure; `5` output write failure; `64` usage error; `130` cancelled by signal. `forensicsCliHelp()` and `firmwareScope --help` list all options.

## Linux packaging

```sh
cmake --build --preset release
tools/package_linux.sh build/release /tmp/opencode/pkg-artifacts
cmake --install build/release --prefix "$HOME/.local"   # no root
```

CPack emits a TGZ archive plus SHA-256 checksum; the archive contains `usr/bin/firmwareScope`, desktop entry, original SVG icon, README/CHANGELOG/limitations/third-party notices and EDK2 license text. AppStream metadata is generated only after explicit user-supplied project and metadata SPDX license identifiers. No license choice, signing key, QEMU/OVMF/EDK II binaries or publication is included. See [packaging/linux/README.md](packaging/linux/README.md) and [docs/checkpoint.md](docs/checkpoint.md) for local package hashes/verification.

## Architecture

- `src/binary`, `src/core`: bounded read-only byte sources, checked arithmetic, GUID/hash/diagnostics/format detection.
- `src/formats`, `src/firmware`, `src/acpi`, `src/executables`: embedded formats/safe extraction, UEFI parser/decompression/dependency analysis/structure scanning, ACPICA/AML analysis, PE/TE/ELF inspection/ELF metadata.
- `src/analysis`, `src/search`, `src/comparison`, `src/graph`: entropy/strings/signatures/statistics/findings, search, raw/structural/semantic/executable comparison, bounded relationship graph.
- `src/security`, `src/component`, `src/research`: read-only security inventory, OpenSSL explicit-anchor verification, off-line component inventory/SBOMs, persistent corpus schema v3, similarity/lineage/filesystem/SBOM/provenance, typed research graph/dossiers and 0.9 observation/case/campaign persistence.
- `src/lab`: shared lab helpers, QEMU/OVMF/EDK II tooling/trust, isolated builds/experiments/QMP/serial/NVRAM, correlations/dossiers and 0.9 bounded experiment campaigns/cache/regression/reconciliation.
- `src/forensics`: exchange contract/validation/projections, platform snapshot/identity/discrepancy matrix, canonical manifests/Ed25519/redaction, change-impact projection, cases/reports/bundles; `src/app/ForensicsController.cpp`, `qml/pages/InvestigationPage.qml` integrate native UI.
- `src/projects`, `src/knowledge`, `src/guid`, `src/extraction`, `src/reporting`: project schema v4, knowledge index, GUID labels, safe extraction, deterministic reports and investigation bundles.
- `src/ghidra`, `src/ai`, `src/tools`: optional Ghidra adapter/batch, loopback-only AI assistant/evaluation (`investigation-v1` plus preserved datasets), managed user-space tools.
- `src/app`, `qml/`, `src/cli`: Qt Quick workspace (Investigation Workbench, Laboratory incl. Campaigns, Research, Assistant and earlier pages), native painted models/items, shared CLI library (`ForensicsCli`, `LabCli`, `Cli`).

See [docs/architecture.md](docs/architecture.md), [docs/interoperability.md](docs/interoperability.md), [docs/forensics-workbench.md](docs/forensics-workbench.md), [docs/evidence-integrity.md](docs/evidence-integrity.md), [docs/experiment-campaigns.md](docs/experiment-campaigns.md), [docs/hardware-scope-handoff.md](docs/hardware-scope-handoff.md), [docs/virtual-uefi-laboratory.md](docs/virtual-uefi-laboratory.md), [docs/research-workbench.md](docs/research-workbench.md), [docs/investigation-bundles.md](docs/investigation-bundles.md) and [docs/testing.md](docs/testing.md).

## Local verification summary (0.9.0; final package/CI evidence in docs/checkpoint.md)

- **Debug/Release CTest**: **129 passed + 1 skipped of 130** in both configurations (skipped = opt-in real-Ghidra wrapper without external Ghidra env); standalone Catch2 **123 test cases / 8,638 assertions** passed; Qt GUI offscreen **16 passed** including `investigationWorkspaceAndCampaignWorkflow` QML warning gate; real-QEMU CTest acceptance passed.
- **Real isolated QEMU 10.2.1 + system OVMF 2025.11 acceptance**: reference/instrumented runs completed (1,421/1,436 ms; first marker 1,103/1,088 ms; 5 ACPI/8 SMBIOS/116 memory descriptors/0 overlaps; NVRAM 0→16 added; comparison 5 unchanged ACPI/6 phases added/146 serial-line diffs; correlation 35 edges; 746,117 B dossier; 9 corpus lab records); campaign created 3 experiments → 2 executed + 1 cache hit, `completed`, regression 1 configuration difference + 1 semantic difference (instrumented) + 0 observed regressions/0 failed; explicit user trust blocked without flag and allowed with it; timeout `timed_out` + `processCleanedUp=true` in 3,340 ms.
- **Forensics CLI acceptance** (`tools/run_forensics_cli_acceptance.py build/release/firmwareScope`): 8 valid/6 invalid exchange fixtures with expected codes, legacy conversion, synthetic experiment export/revalidate, observation import/dedupe/invalid rejection, 23-row platform matrix, 10-domain change impact (3 rows), HTML/Markdown reports (11,825/9,377 B), redacted+signed 130,725 B bundle verify/inspect/tamper/transactional import, campaign create/dry-run/status/regression/compare, corpus v3 query — all passed.
- **AI live loopback Ollama `gemma3:4b`** (`investigation-v1`, report `/tmp/opencode/ai-eval-ollama-investigation-v1.json`, not committed): 10/10 citation-correct, 10/10 factual-consistent, 0 unsupported assertions, 0 empty, 2/2 abstention matches, latency min/median/max/mean 1,234/1,509/1,998/1,623.4 ms. `llama-server` remains absent/mock-only.
- **Sanitizers/fuzzing/formatting**: ASan+UBSan headless **126 passed + 1 skipped of 127** (including a real OpenSSL BIO use-after-free fix in `loadPrivateKey`); TSan (`-E integration:tst_ai`, GUI off) **125 passed + 1 skipped of 126**; Clang libFuzzer **80,953 runs / 61 s** (30 generated seeds incl. interop fixtures) no findings/crash artifacts; clang-format 18 `--dry-run --Werror` clean across all C++/header files under `src tests tools`; no tabs/`git diff --check` issues.
- **Forensics workload Release** (`tools/run_forensics_workload.py`, 5 measured runs + 1 warmup, `/tmp/opencode/fwload09-release.json`): median wall **883.6 ms**, CPU **882.8 ms**, peak RSS **36,640 KiB**, FDs **5→5**, corpus DB **1,736,704 B**; 300 unique observation imports 67.1 ms, 300 dedupe passes 33.5 ms, 200 exchange parses 21.5 ms, 40 cases/160 evidence 14.6 ms, 60 case queries 5.1 ms, 120 platform pair comparisons 23.8 ms, 60 impact builds 7.2 ms, 12 redacted+signed bundle exports 184.2 ms, 60 bundle verifications 444.5 ms, 40 cache write/read 6.2 ms, 40 regression/compare cycles 52.5 ms, pre-cancelled import 0.037 ms. Single-host observations only; see [docs/performance.md](docs/performance.md).
- **Reproducible Release A/B** (GUI ON, dependency prefix, `/tmp/opencode/repro09-final`): `firmwareScope ba6cd93f17f42e3bad24663100773c7b193781f730300ee0cebdfabb15d6c5ce`, `firmware_workload 5aacb90ebc2279e5f5bc1866c73450392d1bf8b13fb89d9d2ea0ec7a7e3e45b6`, `firmware_forensics_workload c451c346f5c6b07cd23f5050154ff3d9526187a39a6251b4e7377c8209288455` (A=B).
- **Localization**: 6,173 messages complete (0 unfinished), placeholder/newline/source-coverage gate passes; machine-assisted translations require native-speaker review.
- **Packaging/remote CI**: CPack archive checksum/extracted verification and actual GitHub Actions six-job run are recorded in [docs/checkpoint.md](docs/checkpoint.md); remote CI run [50478545532](https://github.com/Alexandru2984/firmwareScope/actions/runs/50478545532) on commit `f925a22` passed all six jobs (subsequent docs-only commit does not alter code/tests). No license choice, signing key, publication or new distribution channel was added.

## Known limitations

- HardwareScope was not available as a Rust application; exchange compatibility is validated against repository-owned synthetic fixtures/schema and bounded C++ validation only. Synthesis/CLI fixtures do not substitute for real HardwareScope round-trip testing.
- Platform/case/impact outputs are metadata/factual-structure observations or analyst-authored interpretation; they never prove firmware safety, vulnerability, malicious intent, compatibility, behavioral impact or causation. Missing/redacted data stays unavailable. Physical-vs-virtual domain checks are unit-tested; CLI acceptance uses synthetic/virtual fixtures (`synthetic_mixed`).
- Bundle integrity/signature/trust/factual correctness are separate states; redaction is deterministic pattern-based and requires human review. No automatic keys/trust store or default key generation CLI exists.
- Virtual laboratory/campaign real acceptance validated only x86_64 QEMU 10.2.1 `q35`/`tcg` with trusted system/local-build/user-trusted OVMF/owner lab apps; KVM/other architectures/QEMU versions, networking/USB/passthrough/host sharing, proprietary/untrusted firmware execution, physical flashing/hardware and `/dev/mem` are unsupported or absent. Virtualization is not an absolute isolation proof.
- Romanian machine-assisted translations require native-speaker review. Physical desktop/screen-reader/HiDPI/manual dialog checks remain manual. Vendor inputs and external EDK II trees remain untracked under `/tmp/opencode`, never committed. No sudo, system package changes, raw devices or firmware execution occurred.

See [docs/limitations.md](docs/limitations.md), [docs/checkpoint.md](docs/checkpoint.md), [docs/testing.md](docs/testing.md), [docs/performance.md](docs/performance.md), [docs/security-model.md](docs/security-model.md), [docs/implementation-report.md](docs/implementation-report.md) and [docs/development-progress.md](docs/development-progress.md).
