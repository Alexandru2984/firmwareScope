# Development Progress — FirmwareScope 1.2.0-dev

## Current development milestone

`development/1.2.0` builds independently from verified `development/1.1.0` while preserving
immutable `1.0.0-rc.3` on `main` (`11e605b`). It implements versioned binary features, exact
section/segment/content identity, explainable weighted-Jaccard similarity, bounded candidate
search, function correspondence metadata, declared dependency research with bounded reverse
declared impact, SBOM document comparison, offline advisory correlation, corpus schema v4 additive
migration, deterministic evaluation, supply-chain component/dependency/ambiguity evaluation,
bounded dependency graph QML, metadata-only persistent-case evidence attachment and optional
local-AI `binary` context/evaluation, plus the native Binary Research QML workspace.

Follow-up implementation commit `2c35a67` closes reviewer gaps: 17-entry/18-pair binary evaluation
with cross-architecture ELF64 fixtures and zero instruction-comparison boundary violations;
`supply-chain-eval` labelled datasets (7 component cases/8 positives/1 negative control,
2 dependency cases/9 edges, 5 ambiguity cases, measured precision/recall/F1 1.0 and 5/5 ambiguity
detection on the small synthetic dataset); bounded `DependencyGraphView` rendering; 11-case
`binaryAiEvaluationDataset()` and `binary` assistant scope; `case add-research-evidence` and UI
**Record result in case** metadata-only integration. Verified locally with Debug/Release CTest
**173 passed + 1 skipped of 174** each, Catch2 **160 cases/11,158 assertions**, ASan/UBSan
**170/171**, TSan **169/170** (documented AI test exclusion), Qt host/Qt 6.4.2 GUI **19/19** plus
**10/10** workflow cycles, 88 screenshots/0 warnings, **7,883** Romanian messages/0 unfinished,
4,990 fuzz runs/21 s/0 findings, **20-minute standard endurance 11,269 cycles/1,200,089.978 ms**
with QEMU/OVMF before+after pass, and reproducible archive **8,598,105 B** SHA-256
`391ee4cf...1ff741` (A/B identical, packaged smoke `ok=true`). Honest gates unchanged: real
Ghidra blocked by Java version, ASUS 303 absent, native Romanian review/license/signing/physical
acceptance remain owner gates. GitHub Actions CI run [50686155583](https://github.com/Alexandru2984/firmwareScope/actions/runs/50686155583)
on commit `75748d6` (code `2c35a67`) passed all six jobs (`hygiene`, `linux-debug`,
`linux-release`, `sanitizers`, `tsan`, `fuzz-smoke`); subsequent commits are docs/evidence only.

Details: `docs/binary-research.md`, `docs/qualification-1.2.0-dev.md`, `docs/checkpoint.md`,
`docs/development-progress.md`, `docs/limitations.md`.

## Historical 1.1.0-dev milestone

## Current development milestone

`development/1.1.0` builds independently on immutable verified rc.3 (`11e605b`) and implements
the first complete embedded research slice: unified bounded artifact/address-space/container
model; strict FDT semantics/comparison; Intel IFD, coreboot CBFS, MBR/GPT, richer U-Boot
legacy/FIT models; architecture-aware ELF/PE/TE profiles with advisory Ghidra hints; evidence-
classified boot-chain and platform topology projections; CLI and native QML Layout & Boot Chain
workspace; additive report/AI/corpus integration; structural component-inventory/SBOM/provenance
integration for IFD/CBFS/partition/FIT/device-tree/executable groups; deterministic synthetic
fixtures/unit tests including multi-architecture ELF/PE/TE coverage; extended fuzz seeds/harness
and differential validation with local read-only tools. Real official OpenWrt 23.05.5 x86-64 and MediaTek Filogic FIT artifacts were
verified against official checksums and investigated read-only (MBR, FIT/FDT, 14/14 SHA1+CRC32
hashes verified, research, components, SBOM);
Romanian catalog is complete at 7,460 messages with newly added strings translated via the local
loopback model and manually placeholder-checked (native review still pending). Exchange v1
semantics and rc.3 canonicalization are unchanged; remote CI and prior release gates remain open.
Details: `docs/embedded-research.md`, `docs/qualification-1.1.0-dev.md`, `docs/checkpoint.md`,
`docs/limitations.md`.

# Development Progress — FirmwareScope 1.0.0-rc.3

## Current milestone

FirmwareScope **1.0.0-rc.3** is the final interoperability and release-qualification candidate on
verified rc.2 (`6620f9e` code, `c14c9c3` evidence) and the preserved rc.1/0.9 baseline (`665fcae`),
not final 1.0.0. Completed: Exchange v1 canonical JSON audit/clarification with 80 vectors and
32 cases; formal deterministic legacy conversion with source preservation/rejection; strict
telemetry unit/metric validation; source/raw/historical digest separation with alias dedupe;
case-bundle canonical observation identity/redaction/mismatch safeguards; real HardwareScope
0.10.0 bidirectional acceptance across all 10 categories with pinned immutable handoff; 69-image
rc.2 screenshot review and demonstrated Research/Security/Laboratory narrow-width fixes plus new
69-image rc.3 campaign; Qt 6.4.2 container stress; full Debug/Release/GUI/sanitizer/TSan/fuzz/real
tool/paced endurance/fault/migration/package/reproducibility verification and six-job CI. Owner/
external gates remain open (project license, production signing/publication, native Romanian
review, physical desktop/accessibility/HiDPI acceptance, coordinated HardwareScope Rust fixes).
Exact evidence: `docs/qualification-rc3.md`, `docs/checkpoint.md`, `docs/release-readiness.md`,
`docs/exchange-canonicalization.md`, `docs/hardwarescope-contract-handoff-rc3.md`.

# Historical Development Progress — FirmwareScope 1.0.0-rc.2

## Current milestone

FirmwareScope **1.0.0-rc.2** reliability-qualified release candidate on verified rc.1 (`f254af0`, which preserved 0.9.0 `665fcae`). Completed: Qt 6.4.2 GUI crash reproduction/root-cause repair + lifecycle regressions; real HardwareScope 0.10.0 metadata acceptance and import defect fix with contract disagreements recorded; QML layout/usability fixes verified by actual offscreen screenshots; endurance/fault/migration qualification; binary and archive reproducibility scripts; owner acceptance kit and unreviewed Romanian review CSV; full Debug/Release/GUI/sanitizer/fuzz/real-tool/package/CI verification. Owner/external gates remain open (project license, production signing/public distribution, native Romanian review, physical desktop/accessibility/HiDPI/multi-monitor acceptance, coordinated clarification of the two HardwareScope v1 ambiguities; HardwareScope telemetry export blocked externally). Exact evidence: `docs/qualification-rc2.md`, `docs/checkpoint.md`, `docs/release-readiness.md`.

## Historical 1.0.0-rc.1 milestone

FirmwareScope **1.0.0-rc.1** release-candidate preparation on verified 0.9.0 (`665fcae`). Implementation of workspace tools/search/onboarding/templates/backup-restore, hardening, tests, benchmarks/endurance, dependency inventory and documentation and local verification/package smoke are complete; remote CI evidence is recorded in `docs/checkpoint.md`. External/owner gates remain open (live HardwareScope Rust round-trip, project license/signing/public distribution, native Romanian review, physical desktop/accessibility/HiDPI). Final 1.0.0 is intentionally not promoted yet; exact final results are in `docs/checkpoint.md` and `docs/release-readiness.md`.

## Candidate implemented scope

1. `WorkspaceTools`: read-only SQLite/reference health, read-only `VACUUM INTO` project/corpus snapshots, metadata-only backup manifest/digests, sanitized settings, verify, transactional restore/migration only restored copies, no-clobber/symlink/staging failure cleanup; CLI/GUI/Reports integration/tests.
2. `GlobalSearch`/knowledge extensions: bounded combined search with exact/substring labels, corpus artifacts/components/symbols + cases/observations/campaigns/lab, project knowledge ACPI/AML/components/embedded/executables, background/cancellation/read-only; Ctrl+Shift+F overlay and navigation.
3. Onboarding/demo/navigation: first-run overlay, clearly labelled synthetic demo workspace generator (FV/project/corpus/template case), explicit last-workspace reopen hints, back/forward page history, settings reset; QML warning gate coverage.
4. Investigation templates: five built-in guidance templates + validated custom JSON, no fabricated evidence/hypotheses/findings, CLI/UI/unit coverage.
5. Dependency/release tooling: direct-dependency manifest, CycloneDX BOM generator/self-test, bounded endurance workload, release-candidate metadata `1.0.0-rc.1`, docs/security audit/release-readiness/owner acceptance checklist.
6. Verified existing 0.7–0.9 static/research/lab/forensics/AI behavior preserved; see final test/acceptance evidence in checkpoint.



# Historical Development Progress — FirmwareScope 0.9.0

## Current milestone

FirmwareScope 0.9.0: offline, read-only **comparative firmware/hardware forensics workbench** built on verified 0.8.0 (`ae22b16`). Implementation, local verification, real QEMU campaign acceptance, CLI/GUI workflows, localization, documentation, packaging and checkpoint are complete. Remote CI run [50478545532](https://github.com/Alexandru2984/firmwareScope/actions/runs/50478545532) on commit `f925a220620253a9a469d2f9ccd0c7ed532489c5` passed all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke); a subsequent documentation-evidence commit changes only docs and does not alter code/tests. All earlier capabilities, project/corpus prior data, CLI schemas/exit codes and isolation rules are preserved.

## 0.9.0 implemented scope

1. **HardwareScope-compatible metadata-only exchange** (`src/forensics/InteropExchange.*`, schema/fixtures): versioned contract v1.0, 10 document types, 7 domains, capability negotiation, bounded parser/validator/diagnostics/canonical digests, legacy conversion, builders/projections, CLI `interop catalog|validate|export`.
2. **Platform forensics** (`PlatformForensics.*`): bounded snapshots, identity resolution with explanations, normalized discrepancy matrix, explicit domain separation/missing/redacted/conflicting states, CLI/UI `platform compare|resolve`.
3. **Experiment campaigns** (`src/lab/LabCampaign.*`): validated manifests/variants, budgets pre-launch, bounded concurrency/cancellation/timeouts, deterministic cache with complete-only reuse/tamper checks, atomic persistence/reconciliation, conservative regression matrix/result comparison, corpus metadata, CLI `campaign ...`, Laboratory Campaigns tab.
4. **Evidence integrity/redaction/bundles** (`EvidenceIntegrity.*`, `CaseWorkflow.*`): canonical manifests/digests/per-entry verification, OpenSSL EVP Ed25519 optional signatures with explicit trust separation, deterministic redaction before digests/signatures and value-free preview, portable metadata-only case bundle v2 standalone verify/inspect, transactional import and verification history.
5. **Comparative forensics/change impact** (`ChangeImpact.*`, `CorpusForensics.cpp`, corpus schema v3): persistent cases/evidence/hypotheses/findings/links, reports JSON/Markdown/HTML, 10-domain impact projection, observation/campaign/case persistence, additive transactional migrations.
6. **Research graph/AI/UI/CLI**: typed observation/case/evidence/hypothesis/finding/campaign graph nodes/edges, `investigation` assistant scope + 10-case `investigation-v1`, QML Investigation Workbench + Laboratory Campaigns + assistant scope, full CLI and `doctor --json` forensics section.
7. **Reliability/tests/tools/docs**: hostile-input/validation/migration/tamper/cache/cancellation tests, fuzz coverage, 5-repeat Release forensics workload, CLI acceptance, real campaign acceptance, 6,173-message Romanian catalog, docs and packaging.

## Local results (0.9.0)

- Debug/Release CTest **129 passed + 1 skipped of 130**; Catch2 **123 cases / 8,638 assertions**; GUI offscreen **16 passed** including new investigation/campaign workflow; real-QEMU acceptance passed.
- ASan+UBSan **126 passed + 1 skipped of 127** (fixed real OpenSSL BIO use-after-free); TSan **125 passed + 1 skipped of 126** (`integration:tst_ai` excluded); libFuzzer **80,953 runs / 61 s** (30 seeds) no findings; clang-format 18 clean.
- Release forensics workload: median **883.6 ms**, CPU **882.8 ms**, peak RSS **36,640 KiB**, FDs **5→5**, DB **1,736,704 B** (`/tmp/opencode/fwload09-release.json`).
- CLI acceptance: 8 valid/6 invalid interop fixtures, legacy conversion, import/dedupe/invalid rejection, 23-row platform matrix, 10-domain impact, reports, redacted+signed 130,725 B bundle verify/tamper/import, campaign create/plan/status/regression/compare all passed.
- Real QEMU campaign acceptance: 3 experiments (2 executed + 1 cache hit), regression 1 config + 1 semantic difference/0 observed regression/0 failed; explicit trust block/allow; timeout cleanup 3,340 ms.
- AI live loopback Ollama `gemma3:4b` `investigation-v1`: 10/10 citation/factual, 0 unsupported, 0 empty, 2/2 abstention matches, median 1,509 ms; `llama-server` absent/mock-only.
- Reproducible Release A/B hashes recorded in `docs/checkpoint.md`; localization 6,173 complete. Final package/CI evidence is recorded in `docs/checkpoint.md` after actual verification.

## Honest remaining boundaries

HardwareScope live Rust validation, physical hardware/platform snapshots, physical-vs-virtual acceptance on real hardware, Secure Boot/TPM in-VM harness, automatic key management/trust store, arbitrary secret redaction guarantee, physical desktop/accessibility/HiDPI checks, native-speaker Romanian review, real `llama-server`, cross-host campaign stress/reproducibility, public release/license selection remain unverified/not performed. No sudo/raw devices/`/dev/mem`/flashing/untrusted firmware execution/vendor artifact commit occurred.

---

# Development Progress — FirmwareScope 0.8.0

## Current milestone
FirmwareScope 0.8.0: offline **virtual UEFI research laboratory** built on the verified 0.7.0 research workbench (`298bacf`). Implementation, local verification, real isolated QEMU/OVMF acceptance, external EDK II OVMF/Shell build validation, documentation, localization, packaging and local checkpoint are complete. Remote CI run [50428427618](https://github.com/Alexandru2984/firmwareScope/actions/runs/50428427618) on commit `6b9f7f885e5270ecc966e0240287fed94877caf5` passed all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke). The prior run [50427832293](https://github.com/Alexandru2984/firmwareScope/actions/runs/50427832293) on `ecce712` failed only `integration:real_qemu_acceptance` on Ubuntu 24.04 QEMU 8.2.2 because `-cpu help` prints an `x86` architecture column; the parser was fixed in `6b9f7f8` with a fake-QEMU regression test and the full matrix re-run succeeded. A subsequent documentation-only evidence commit does not alter code/tests. All 0.7.0 corpus/research capabilities, project schema v4 and offline/read-only boundaries are preserved.

## 0.8.0 implemented scope
1. **Managed QEMU/OVMF/EDK II/Shell tooling & trust** (`src/lab/LabTooling.*`, `LabEdk2.*`): QEMU capability probes, OVMF catalog/static validation/hash/provenance/trust classes, root refusal, EDK II toolchain/source inspection+registration, validated OVMF/Shell build workflow with network features disabled, workspace build-manifest artifact trust, deterministic FAT16 ESP builder, owner-authored `lab/uefi` app builds (reference/instrumented manifests/compare).
2. **Isolated virtual experiments** (`LabVirtualMachine.*`): validated profiles (direct EFI and manifest-trusted `shell_lab_app`), fixed shell-free QEMU argv (`q35`/`tcg`, no network/USB/host-sharing/passthrough/display), read-only copies/private variable store/minimal env/optional seccomp, bounded QMP whitelist client, serial marker/timing capture, lifecycle/timeout/cancel/terminate/kill cleanup, verified-PID cancellation, orphan recovery.
3. **Runtime/virtual evidence** (`LabEvidence.*`): QMP/serial/ACPI/SMBIOS/memory/NVRAM parsers (values omitted), static OVMF observation using existing parser/ACPI/AML, static-to-runtime correlation with explicit evidence classes, experiment comparison, HardwareScope-ready export, metadata-only dossier export/validation, corpus v1→v2 additive `lab_records` migration/query mode `lab`, research-graph lab nodes/edges.
4. **Interfaces/AI/localization**: full CLI `lab ...` family + `doctor` capabilities; QML *Virtual Firmware Lab* workspace (`LabController`/`LabPage`, direct+shell entry modes, live console/QMP/timeline, observations, compare/dossier, background jobs); assistant `laboratory` scope (document-backed/no-image) and 8-case `laboratory-v1` dataset/rubric; Romanian catalog **5,380 messages complete (0 unfinished)**.
5. **Real validation**: QEMU 10.2.1 + system OVMF 2025.11 acceptance (reference/instrumented, 5 ACPI/8 SMBIOS/116 memory/0 overlaps/16 NVRAM, QMP events, comparison/correlation/dossier/corpus/trust/timeout) and external EDK II local build validation with repeated byte-identical OVMF/Shell artifacts and `shell_lab_app` experiment; limitations documented honestly (TCG only, no in-VM Secure Boot policy harness, full-OVMF instrumentation overlay not claimed, external EDK II preparation/toolchain required, virtualization not absolute boundary, AI rubric wording miss, `llama-server` absent).

## 0.8.0 local verification
- Debug/Release CTest: **121 passed + 1 skipped of 122** each (skip = opt-in real-Ghidra without env); `integration:real_qemu_acceptance` **Passed** in both; standalone Catch2 **115 cases / 8,015 assertions**; GUI offscreen includes `laboratoryWorkspaceWorkflow`/QML gate.
- ASan+UBSan **118 passed + 1 skipped of 119**; TSan excluding documented `integration:tst_ai` **117 passed + 1 skipped of 118**; libFuzzer **31,767 runs / 21 s** (15 seeds) no findings; clang-format 18 clean **161** files; localization gate **5,380 complete**.
- Real QEMU/OVMF acceptance and lab performance numbers in `docs/virtual-uefi-laboratory.md`, `docs/testing.md`, `docs/performance.md`: reference/instrumented runs ~2.3 s (`durationMs` 2,335/2,346), 35 correlation edges (33 directly observed/2 exact artifact identity), 745,942-byte bench dossier (746,117-byte acceptance dossier), 18 corpus lab records (9 acceptance), timeout cleanup 1,442 ms; local EDK II builds 97.3 s/97.9 s identical with `lab build-compare` no differences, direct run 2,175 ms, shell run 7,298 ms.
- Laboratory AI live Ollama `gemma3:4b`: 8/8 citation-correct, 7/8 factual-consistent, 0 unsupported, 1/2 abstention rubric matches, median 2,345 ms; one wording miss recorded honestly; `llama-server` absent.
- Packaging/reproducibility/CI: CPack `FirmwareScope-0.8.0-Linux-x86_64.tar.gz` **6,120,872 bytes** SHA-256 `3d6c13502d09b66468cbc0d9028415a30ef22b129ab22a7b10b34d8730bc3d16`; extracted app/parser 0.8.0/schema 4/doctor ok/desktop valid. Reproducible Release A/B hashes: `firmwareScope dcc052ff8bc77f419f42e04fdf8929c2ab5d34262c3bc8d40a9e222ca052a2a9`, `firmware_workload e76b733d5f0c2ea3097c69999afecd47bfafdee3e1a9043e7993a9914b365ab9` (A=B); CPack `FirmwareScope-0.8.0-Linux-x86_64.tar.gz` **6,120,872 bytes** SHA-256 `3d6c13502d09b66468cbc0d9028415a30ef22b129ab22a7b10b34d8730bc3d16`, extracted `FirmwareScope 0.8.0`/`doctor --json` ok/project schema 4/app+parser 0.8.0/lab capabilities/desktop valid. Remote CI run [50428427618](https://github.com/Alexandru2984/firmwareScope/actions/runs/50428427618) on commit `6b9f7f885e5270ecc966e0240287fed94877caf5` passed all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke). The prior run [50427832293](https://github.com/Alexandru2984/firmwareScope/actions/runs/50427832293) on `ecce712` failed only `integration:real_qemu_acceptance` on Ubuntu 24.04 QEMU 8.2.2 because `-cpu help` prints an `x86` architecture column; the parser was fixed in `6b9f7f8` with a fake-QEMU regression test and the full matrix re-run succeeded. A subsequent documentation-only evidence commit does not alter code/tests.

## Honest blockers / unresolved follow-ups (0.8.0)
- TCG only locally validated; KVM/other arch/QEMU versions unsupported/unverified; virtualization is not an absolute isolation proof; no proprietary/vendor firmware execution, host EFI variable/raw-device access, flashing or sudo.
- Runtime ACPI/SMBIOS/memory/NVRAM are virtual guest/QEMU metadata, not physical host measurements; static vs runtime ACPI differences expected (real OVMF 1 static vs 5 runtime/0 match). In-VM Secure Boot signed-policy/TPM harness and full-OVMF instrumentation overlay unimplemented.
- Full EDK II OVMF builds depend on user-prepared external source/BaseTools/toolchain and external `iasl`; non-Git revision strings are user metadata; cross-host reproducibility not claimed. AI rubric is deterministic with recorded wording miss; `llama-server` absent/mock-only. Dossiers/corpus structurally validated, not signed; corpus v1→v2 migration one-way on open.
- Romanian translations require native-speaker review; physical desktop/screen-reader/HiDPI/dialog checks remain manual. Vendor inputs remain untracked under `/tmp/opencode/vendor` (never committed); external EDK II tree `/tmp/opencode/edk2-full` is untracked and never committed. Remote CI run result recorded in `docs/checkpoint.md` only after actual completion.

---

# Historical Development Progress — FirmwareScope 0.7.0

## Current milestone
FirmwareScope 0.7.0: offline, read-only persistent multi-firmware corpus and comparative forensics platform built on the verified 0.6.0 baseline (`7cb456f`). Implementation, local verification, real-input validation, release documentation and packaging are complete; **remote CI run [50413224896](https://github.com/Alexandru2984/firmwareScope/actions/runs/50413224896) on commit `8745e697097d625cc541e75f24efdec7b0fcb090` passed all six jobs** (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke). The final documentation evidence commit changes only Markdown files and does not alter code/tests.

## 0.7.0 implemented scope
1. **Persistent research corpus (`src/research/CorpusIndex*`)**: separate `corpus.sqlite` (`firmwarescope.research-corpus.v1`, schema v1) with content-addressed artifact metadata/occurrences, components, packages, symbols, strings, certificates and explicit metadata; bounded cancellable indexing, verify/rebuild/remove(`--yes`)/integrity, orphan cleanup and structured queries; metadata/evidence only, never firmware bytes; source images never modified/deleted; project schema v4 unchanged.
2. **Executable/function similarity**: inverted-index candidate retrieval with explicit evidence levels; bounded ELF/PE/TE symbol/export parsing, Capstone normalized instruction/structure features, exact/normalized/plausible/ambiguous/only-old/only-new function classes including imported Ghidra results; cross-architecture metadata-only and non-equivalence limits.
3. **Lineage/evolution/provenance**: component lineage with release-date or observed-import-order trade basis, explicit user parent vs heuristic shared-content relations; filesystem evolution path/content/metadata/links/permissions/library/package/repackaging/text-diff analysis; SBOM component/package/version/evidence/conflict/declared-dependency evolution; source-to-binary provenance seven-class evidence over explicit local authorized references.
4. **Queries/graph/dossiers**: named query dispatcher, deterministic typed knowledge graph with provenance/evidence classes/focus/filters/truncation, metadata-only reproducible dossiers in the investigation-bundle envelope with validation/tamper/limitation checks, Markdown rendering and safe no-clobber write.
5. **Interfaces**: CLI `corpus|research query|similar|function-compare|lineage|fs-diff|sbom-diff|source-match|graph|dossier export|inspect`; new QML Research page and `ResearchController` background jobs; offscreen `researchCorpusWorkflow` GUI test.
6. **AI/localization**: `corpus-v1` 12-case dataset and negation-aware answer audit alongside `benign-v4`; exact citation/limitation/conflict/abstention EN/RO prompts; live Ollama metrics recorded honestly with misses; Romanian catalog 4,761 messages complete (machine-assisted, native review pending).

## 0.7.0 local verification
- Debug/Release CTest: **109 passed + 1 skipped of 110** each (skip = opt-in real-Ghidra CTest wrapper without env); standalone Catch2 **104 cases / 7,607 assertions**; Qt GUI offscreen 12 test functions passed.
- ASan/UBSan: **107 passed + 1 skipped of 108**; TSan excluding documented `integration:tst_ai`: **106 passed + 1 skipped of 107**; fuzz **47,256 runs / 21.12 s** (15 seeds) no findings; clang-format 18 clean 146 files; localization gate passes.
- Real inputs (untracked, never committed): 4-firmware metadata-only corpus (11,437 occurrences/7,946 unique/1,270 shared/18,652 symbols/72,673 strings/81,584,128-byte DB); similarity/lineage/fs-diff/sbom-diff/source-match/graph/dossier results in `docs/research-workbench.md`; no vendor bytes stored.
- AI (local loopback Ollama `gemma3:4b`): `benign-v4` 23 cases — 23/23 citation, 19/23 factual, 0 unsupported, median 1,668 ms; `corpus-v1` 12 cases — 12/12 citation, 8/12 factual, 0 unsupported, 0/2 abstention rubric matches, median 1,466 ms; `llama-server` absent/mock-only.
- Real Ghidra 12.2/JDK 25: `[real]` 2 cases / 153 assertions; two-module batch 6,497 ms; ACPICA iasl 74/74 ASUS 303 tables and UEFITool parity re-checked.
- Performance/packaging: synthetic 32/64/128 MiB peak RSS 32.6/32.7/32.5 MiB, parse 29/28/28 ms, structural 492/969/1,872 ms; CPack archive 5,453,722 bytes SHA-256 `996b34ea173f4a4121b66e408e0280b40f132396f312d686cba5b64076592ce6`; extracted app/parser 0.7.0/schema 4/desktop valid. Reproducible A/B hashes recorded in `docs/checkpoint.md`; remote CI run `50413224896` on `8745e69` passed all six jobs.

## Honest blockers / unresolved follow-ups (0.7.0)
- `llama-server` live path unverified; AI rubric is deterministic phrase/citation checking with known abstention misses, not semantic entailment.
- Research evidence is static/heuristic; no behavioral equivalence/source/ancestry/vulnerability claims; real RAX40/OpenWrt corpus indexes were partial/truncated by analysis caps; provenance test used locally authored synthetic references.
- Romanian machine-assisted translations need native-speaker review; physical desktop/screen-reader/HiDPI testing manual; Ghidra 10.4/11.x and interactive GUI unverified; vendor inputs remain on `/tmp` tmpfs and untracked. Remote CI status verified: run 50413224896 on 8745e69 passed all six jobs; subsequent docs-only evidence commit does not alter code/tests.

---

# Historical Development Progress — FirmwareScope 0.6.0 (superseded by 0.7.0)


## Current milestone
FirmwareScope 0.6.0: multi-format offline firmware reverse-engineering and forensic analysis studio built on the verified 0.5.0 baseline. Implementation, local verification, release documentation and remote CI verification for the code commit are complete; final docs/package evidence commit is a documentation-only update.

## Last known good baseline
- Branch: `main`
- 0.5.0 implementation commit: `fc9b383`
- 0.5.0 docs/evidence commit: `0a40c56`
- 0.5.0 CI runs `50371016439` and `50372847233` passed all six jobs.
- 0.6.0 implementation commit: `1fbd95d`; 0.6.0 docs commit: `35d00c5`; Qt 6.4 compatibility fix: `28e5c8a9d6096505e5d12122dc85d4e7da2c3c65`.
- 0.6.0 remote CI run [50395346209](https://github.com/Alexandru2984/firmwareScope/actions/runs/50395346209) on `6f5b1a8` passed all six jobs; prior code run 50392069622 on `28e5c8a` also passed all six (earlier run 50391754527 failed linux-debug compile on Qt 6.4 lacking `QVector::assign`, fixed). Docs run 50394008833 stalled and was cancelled before the successful dispatch rerun. Final package-evidence docs commit follows.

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
- Reproducible Release A/B: `firmwareScope a5b466d9…ba44f6` / `firmware_workload 66f7226a…ed2a` (exact hashes in `docs/checkpoint.md`).
- CPack: `FirmwareScope-0.6.0-Linux-x86_64.tar.gz` 4,356,922 bytes SHA-256 `3ebe9e0491fe4a107b9af23c9bd46b14f44b6138975697d769a5a02353b7b4b1`; extracted `FirmwareScope 0.6.0`, `doctor --json` ok/schema 4/app 0.6.0/parser 0.6.0.
- Real inputs: RAX40 4,602 nodes/3,738 files/2 filesystems/8,658,816 decompressed bytes/277 exe/304 libs/145 modules/467 packages; OpenWrt 1,402 nodes/1,069 files/46 exe/48 libs/67 modules/152 packages; ASUS 303 805 modules/573 depex/0 cycles and 10 certs (1 untrusted, 9 metadata-only, 0 trusted); ASUS 317 808 modules/575 depex/0 cycles; ASUS 303 bundle 1,577,629 bytes/271 evidence links.

## Honest blockers / limitations (current)
- `llama-server` remains absent/unverified; llama.cpp paths are mock/protocol tested only. Live Ollama is a small synthetic regression measurement, not quality proof.
- PE Authenticode SpcIndirectDataContent image-digest binding is not implemented; BZip2/LZ4 wrappers, UBIFS semantic extraction, ext encryption/inline/bigalloc content, SquashFS unsupported compression and vendor-specific containers remain explicitly unsupported. No external SPDX/CycloneDX schema validator used (internal structural validators only).
- Physical desktop/screen-reader/HiDPI/dialog testing remains manual; Romanian translations are machine-assisted/drafted and need native-speaker review.
- Real Ghidra 10.4/11.x execution and interactive Ghidra GUI launch remain unverified/fake-installation checks only. Vendor input tmpfs prevents storage cold-I/O measurements.
- Remote CI run [50395346209](https://github.com/Alexandru2984/firmwareScope/actions/runs/50395346209) on commit `6f5b1a8` is verified for all six jobs; this final package-evidence commit is documentation-only and does not alter code/tests.

## Next concrete steps after checkpoint
1. Verify final repro log matches documented hashes, commit code/docs, push, and check all six remote CI jobs; record actual run result honestly.
2. Close remaining documentation/CI evidence only if push finds an issue; no feature work is claimed beyond the verified boundaries above.
