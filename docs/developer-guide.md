# Developer Guide (FirmwareScope 1.0.0-rc.3)

This guide lets a new developer understand the architecture, safety boundaries, persistence, workflows, tests and release process without prior conversation history. Historical milestone details remain in `docs/checkpoint.md`, `docs/development-progress.md`, `docs/implementation-report.md` and subsystem documents.

**rc.3 focus:** frozen Exchange v1 canonical JSON profile `firmwarescope.exchange.canonical-json.v1` and shared golden vectors (`src/forensics/ExchangeCanonical.{h,cpp}`, `docs/exchange-canonicalization.md`); formal deterministic legacy conversion with source digest preservation; strict telemetry unit/metric validation; case-bundle canonical observation identity and tamper rejection; expanded real HardwareScope acceptance and handoff (`docs/hardwarescope-contract-handoff-rc3.md`); QML narrow-width fixes for Research, Security and Laboratory pages. No new runtime dependency or persistence schema change was introduced; project schema remains 4, corpus schema 3.

## Module map and data flow

| Layer / directory | Key files | Responsibilities |
| --- | --- | --- |
| Bounded byte/input core | `src/core/{Cancellation,Diagnostics,FormatDetection,Hash,Guid,ProcessRunner}`, `src/binary` | Read-only bounded byte sources, checked offsets, cancellation tokens, SHA-256 streaming, format detection, shell-free POSIX process runner (`posix_spawn`), diagnostics |
| Firmware parsing | `src/firmware/*`, `src/formats/*`, `src/acpi/*`, `src/executables/*` | UEFI FV/FFS/sections, UEFI/Tiano decompression, dependency expressions, structure/security scanning, embedded formats/filesystems/safe extraction, ACPI/AML metadata, PE/TE/ELF parsing and Capstone disassembly |
| Analysis / comparison | `src/analysis`, `src/search`, `src/comparison`, `src/security`, `src/component`, `src/graph` | Entropy/strings/signatures/statistics/findings, search, raw/structural/semantic/executable comparison, explicit-anchor OpenSSL verification, component inventory/SBOMs, bounded relationship graph |
| Persistence | `src/projects/ProjectStore.*`, `src/research/CorpusIndex*`, `src/forensics/CorpusForensics.cpp` | Project SQLite schema v4; corpus schema v3 (additive v1→v2→v3 migration); projects/annotations/knowledge/cache/history; corpus firmware/artifact/component/symbol/string/lab/observation/case/campaign/bundle verification records |
| Research | `src/research/{ExecutableSimilarity,FunctionCompare,ComponentLineage,FilesystemEvolution,SbomEvolution,SourceProvenance,ResearchDossier,ResearchGraph,ResearchQueries}` | Cross-version metadata evidence, dossiers, graph, structured queries |
| Interoperability/forensics | `src/forensics/{InteropExchange,PlatformForensics,EvidenceIntegrity,ChangeImpact,CaseWorkflow,CaseTemplates,CorpusForensics}` | Bounded metadata-only exchange contract v1, platform snapshots/matrices, manifests/Ed25519/redaction, case reports/bundles/import, templates, change-impact projection |
| Workspace tools | `src/workspace/{WorkspaceTools,GlobalSearch,DemoWorkspace}` | Read-only health/integrity, consistent metadata-only backup/verify/restore, bounded global search, synthetic demo generation |
| Virtual lab/campaigns | `src/lab/{LabCommon,LabTooling,LabEdk2,LabEvidence,LabVirtualMachine,LabCampaign}` | QEMU/OVMF/EDK II discovery/trust, FAT16 ESP/owner lab builds, isolated experiment runner/QMP/serial/NVRAM/ACPI/SMBIOS/memory, correlation/comparison/dossiers, bounded campaign scheduler/cache/regression/reconciliation |
| AI | `src/ai/{Ai,Retrieval,Evaluation}` | Loopback-only typed evidence prompts/context, deterministic evaluation datasets (`benign-v4`, `corpus-v1`, `laboratory-v1`, `investigation-v1`) and latency/audit JSON; never executes model text |
| CLI | `src/cli/{Cli,ResearchCli,LabCli,ForensicsCli}.*` | Headless QCoreApplication dispatch, versioned JSON output, exit codes, bounded argument parsing |
| Native GUI | `src/app/{main,AppController,ImageDocument,Models,HexView,VisualItems}.cpp`, `src/app/*Controller.cpp` (one file per area, see [architecture](architecture.md#application-controller-files)), `qml/*` | Qt Widgets/Qt Quick QML shell, independent project sessions/tabs, background JobManager, models, painted graphs/hex, Investigation/Lab/Research/Knowledge/Settings pages, global search and onboarding overlays |
| Reporting/distribution | `src/reporting/*`, `packaging/linux/*`, `third_party/edk2/*`, `tools/*` | Deterministic reports/bundles, CPack metadata/desktop/icon, reproducible build checks, localization, dependency inventory, acceptance/benchmark scripts |

### Data ownership and threading

- `ProjectStore` and `CorpusIndex` are single-owner SQLite connections (`QSqlDatabase` isolated per instance). GUI work runs background `QtConcurrent` jobs through `JobManager`; workers open their own short-lived connections (read-only for search/health/backup source snapshots) and never touch GUI-owned objects. Results are published on the GUI thread only via queued callbacks and generation/closed checks; cancelled jobs do not publish.
- Firmware parsing/comparison uses read-only `ByteSource`/`FileByteSource` snapshots; original paths are never modified. Derived/decompressed bytes carry provenance/offset semantics distinct from original physical offsets.
- Workspace backup snapshots use read-only SQLite `VACUUM INTO` and atomic staging publication; restore validates backup then migrates only staging copies.

## Request/data flows

1. **Static image open:** file path → `FileByteSource` (immutable snapshot) → SHA-256 → `detectFormat` → `parseFirmware` → tree/models → optional background strings/entropy/security/ACPI/AML/components/embedded/executables/disassembly/Ghidra. Findings/evidence retain provenance/confidence/limitations.
2. **Project persistence:** project DB stores image path/hash references, annotations, knowledge index, profiles, cache/comparison/export history. Manifest export/import is metadata-only and no-clobber/transactional.
3. **Corpus research:** `corpus add` parses read-only firmware metadata into content-addressed artifact/component/symbol/string tables; queries/similarity/lineage/graph operate over metadata only. Corpus migration is additive/transactional.
4. **Forensic investigation:** exchange observation import (bounded validation) → corpus observation metadata; case/evidence/hypothesis/finding/link records; platform snapshots/matrices keep point-in-time domain labels; change-impact projection builds over semantic comparison; reports/bundles compute canonical manifests/redaction/signature.
5. **Virtual lab:** `discoverLab*` → validated profile/trust check → isolated experiment dir copies → fixed QEMU argv + QMP/serial capture → bounded parsers/observations → results/dossier/corpus index; campaigns run validated manifests with resource budgets, cache/regression/reconciliation.
6. **Global search:** background worker opens project/corpus read-only and merges bounded per-source SQL hits into exact/substring labeled results; never scans firmware payloads or modifies DBs.

## Jobs, recovery and error handling

- `CancellationToken` is checked throughout parsing/analysis/workers; job cancellation sets state cancelling/cancelled and suppresses success callbacks. Shutdown cancels/waits on jobs before destroying documents.
- Fatal errors return structured messages/hints; no silent repair/discard of user data. Database migration failure rolls back transaction. Backup/restore/import/manifest use no-clobber/temp/atomic publication and cleanup only staging files they created.
- GUI background jobs expose progress/state in the Jobs dock; loading images with token generation guards ignore stale results. AI requests have timeout/cancel and context bounds; model output is rendered as untrusted text/validated citations.

## Exchange/cryptography/AI boundaries

- Exchange docs are bounded (16 MiB/depth 32/60k nodes/64 KiB strings) and semantically validated; synthetic provenance cannot claim physical hardware observation; unknown required features reject. See [interoperability.md](interoperability.md).
- Evidence manifests use canonical sorted-key compact JSON; Ed25519 only via OpenSSL EVP. Trust is explicit-key-list based; integrity/signature/signer/factual states separate. Redaction runs before digest/signature. See [evidence-integrity.md](evidence-integrity.md).
- AI is opt-in loopback-only, evidence sections are untrusted JSON-escaped data, no tools/QMP/CLI authority; optional `llama-server`/Ollama never required. See [ai-assistant.md](ai-assistant.md).

## Testing, fuzzing and benchmarks

```sh
cmake --preset debug && cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure
cmake --preset release && cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure
```

- Catch2 tests: `tests/unit/*.cpp` (core/firmware/platform/knowledge/AI/comparison/properties/analysis/graph/tools/AML/security/components/semantic/embedded/crypto/forensics/workspace/research/lab/integration); Qt tests: `tests/qt/tst_gui.cpp`, `tst_ai.cpp`.
- Sanitizer presets: `cmake --preset sanitizers`, `cmake --preset fuzzing` (Clang); local dirs may use project-local dependency prefix. Fuzz harness: `tests/fuzz/fuzz_firmware.cpp` covers parsers, decompression, lab serial/NVRAM/QMP, exchange/bundle/redaction/manifest/campaign/templates; corpus generator `tools/make_fuzz_corpus.py` includes interop fixtures. `build/fuzz-local/fuzz_firmware` is a local libFuzzer build.
- Workloads: `tools/ForensicsWorkload.cpp` (`firmware_forensics_workload`, repeated aggregator `tools/run_forensics_workload.py`), `tools/EnduranceWorkload.cpp` (`firmware_endurance`, `tools/run_workspace_endurance.py`), existing `tools/WorkloadBenchmark.cpp`/`run_workloads.py`. All use synthetic data and `/tmp/opencode` scratch.
- Acceptance: `tools/run_forensics_cli_acceptance.py` (CLI workflows incl. templates/search/workspace), `tools/run_real_qemu_acceptance.py` (real isolated QEMU/OVMF campaign), `tools/run_real_ghidra_acceptance.py` (real Ghidra `[real]` tests), `tools/run_forensics_workload.py`, `tools/run_workspace_endurance.py`.
- Formatting: clang-format 18 (`/tmp/opencode/cf18/root/usr/bin/clang-format-18` with matching `LD_LIBRARY_PATH` in local environment; CI installs distribution clang-format). Run `--dry-run --Werror` on `src tests tools` C++/header files. Localization gate: `python3 tools/check_localization.py translations/firmwareScope_ro.ts translations/firmwareScope_ro.qm`; update catalog via helper/local model workflow, then `/usr/lib/qt6/bin/lrelease`.

## Build and release verification

- Configure: `cmake --preset release` (see [building.md](building.md)); `FIRMWARESCOPE_BUILD_GUI=OFF` builds headless CLI/core; sanitizers option enables ASan/UBSan; fuzz option requires Clang; reproducible option normalizes prefixes/build-id.
- Release verification order: clean Debug/Release builds + CTest, standalone Catch2 totals, ASan/UBSan, TSan, libFuzzer smoke, localization/format/hygiene, CLI acceptance, real QEMU acceptance, real Ghidra `[real]`, dependency inventory self-test, reproducible A/B hashes, CPack checksums/extracted smoke, remote CI six jobs. Exact commands/results are tracked in `docs/checkpoint.md` and `docs/release-readiness.md`.
- Packaging: `tools/package_linux.sh build/release OUT_DIR`; packaged smoke must test extracted binary version/doctor/CLI fixtures/demo/corpus/workspace backup/restore, not just build-tree binaries. No project license/publication/signing key is included; owner approvals are release gates.

## Auditing changes

When adding features: keep core CLI/GUI-independent, bound every collection/recursion/allocation, use checked arithmetic, validate untrusted JSON/structure fields, never add flashing/raw-device/remote/privileged paths, separate factual evidence from interpretation, localize all user-visible strings through Qt, update schemas/fixtures/tests/docs, and add tests for hostile/migration/failure paths. Preserve existing 0.9.0 behavior and schemas except additive versioned contracts.
