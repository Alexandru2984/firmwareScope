# Changelog

## [1.6.0-dev] — 2026-12-21

Development increment organized on the dedicated `development/1.6.0` branch from the validated
`development/1.5.0` baseline after the finalized 1.5.0-dev code/evidence checkpoints
(`30a0890`/`9f6d35e`), preserving immutable `main`/`1.0.0-rc.3` (`11e605b`),
`development/1.2.0` (`cf546be`), `development/1.3.0` (`f4dfb36`) and all 1.5.0 functionality.
`development/1.5.0` preserves the 1.5.0 baseline; the originally pushed `development/1.4.0`
reference was left unchanged (no reset/rebase/force-push). No
1.6.0 tag, license, production signing, publication or `main` promotion occurred.

- **UEFI/BIOS intelligence:** `UefiIntelligence` adds structured bounded firmware volumes, FFS
  modules, sections, PE/TE linkage, Depex dependency metadata, declared boot-stage projection,
  validated Intel/AMD vendor structures and safe module payload selection, stored as optional
  snapshot `uefi` JSON (`firmwarescope.uefi.intelligence.v1`); snapshot engine v2 accepts v1/v2
  stored analyses; optional artifact `mtime`/PE `peTimestamp` fields serialize only when present.
- **Optional isolated Ghidra integration:** `GhidraIntelligence` checks installation compatibility,
  re-verifies source SHA-256/size, safely selects a UEFI PE32/PE32+ payload (TE/unsupported
  explicit), checks architecture, invokes the existing shell-free headless adapter with
  timeouts/cancellation/cache and persists `ForensicGhidraRun` provenance separating original
  structure metadata, symbols, inferred functions and decompiler pseudocode as tool interpretations.
- **Firmware forensics:** investigation/evidence/annotation/ghidra-run tables via additive SQLite
  schema v2 migration; immutable verified evidence identities; mutable analyst annotations/tags/
  classifications; timeline derived only from parsed metadata or analyst-supplied dates with
  source/confidence/limitations; deterministic JSON/HTML `firmwarescope.forensics.report.v1`
  separating immutable analytical content/digest, mutable annotations and volatile execution metadata.
- **Semantic differential analysis:** `FirmwareSemanticDiff` compares volumes, modules, sections,
  Depex, declared boot stages, executable metadata/hardening, config artifacts, certificate metadata,
  component versions, findings and uncertain heuristic matches with explicit structural/potential-
  regression/uncertain classifications and conservative `FSI-SEM-001..007` review prompts (never
  proof of vulnerability/compromise); embedded in comparison results/digests.
- **Graph intelligence:** bounded deterministic `IntelligenceGraph` nodes/edges/caps/layout for
  firmware/volumes/modules/sections/dependencies/executables/components/certificates/findings/
  evidence/annotations with filters, DOT/JSON export and native `RelationshipGraphView` reuse.
- **Reports/UI/CLI:** extended `intel uefi|graph|semantic-diff|ghidra|ghidra-env|ghidra-runs|
  investigations|investigation-create/show/link/unlink|annotation-add/list/remove|timeline|
  forensic-report`; native QML `IntelligenceUefiTab`, `IntelligenceGhidraTab`,
  `IntelligenceForensicsTab`, `IntelligenceGraphTab` and semantic comparison display; conservative
  `FSI-UEFI-001` + `FSI-SEM-*` rules; expanded tests/fuzz hooks/CLI acceptance/screenshots; Romanian
  catalog 10,045 complete messages (machine-assisted; native review pending); English docs updated.

### Continuation: read-only UBI/UBIFS filesystem intelligence

- Fixed UBI to parse the on-flash big-endian EC/VID/volume-table format with kernel CRC-32
  conventions, bounded PEB-size discovery, sqnum-selected LEB mappings and volume table validation.
- Added `src/formats/Ubifs.cpp`: bounded read-only UBIFS superblock/inode/dentry/data parsing,
  metadata/data CRC-32 verification, hardlinks/symlinks/device descriptors, unsafe-name/cycle
  containment, and lazy per-block decompression for none, a pure bounds-checked LZO1X decoder,
  raw zlib/deflate and zstd with strict 4096-byte/output limits; integrated with embedded parsing,
  Linux analysis, safe extraction, research support matrix and CLI acceptance.
- Added unit tests for UBI/UBIFS clean/malformed/truncated/cycle/CRC/compression/bomb/header
  corruption cases, synthetic CLI acceptance fixtures, real mtd-utils local validation and 105 new
  Romanian catalog messages (now 10,270 complete, native review pending).

### Continuation: Android boot/sparse intelligence, FSI-BOOT rules, entropy and dedupe

- Added bounded Android boot image (v0-v4) and Android sparse image format detection, structured
  models (`firmwarescope.android-boot.v1`, `firmwarescope.android-sparse.v1`), recursive component
  parsing, bounded sparse expansion with CRC-32 chunk/header verification, embedded-research JSON/
  support-matrix/boot/address-range integration and fuzz hooks.
- Added `FSI-BOOT-001..003` evidence-backed, non-claiming static rules for parsed Android boot
  command-line directives (permissive SELinux, disabled verification directive, debug/root
  authorization); built-in ruleset/cache identity `1.6.0-builtin-3` / `builtin-1.6.0-v3`.
- Added bounded evenly-sampled binary and section entropy observations to binary intelligence, JSON,
  HTML reports and QML binary cards; added content-hash reuse of parsed ELF metadata and binary
  records preserving per-node path/provenance; added reproducible workload benchmark tool and
  measurements in `docs/performance.md`; Romanian catalog extended to **10,165 complete messages**
  (machine-assisted, native review pending); tests/acceptance/docs updated.


### Continuation: audit fixes

- **Security:** text derived from firmware is rendered as plain text in every QML page, and the QML
  engine refuses all network requests; previously crafted markup could trigger remote image loads.
  The short QMP socket directory is created exclusively and is accessible only to the current user.
- **Intel flash descriptor:** the structure scanner now uses the shared descriptor parser. Regions
  come from FRBA instead of a fixed `0x54` offset and carry their correct names, FLMSTR registers
  are no longer decoded as regions, and FLMAP0 reports the component count instead of a density.
- **Resource limits:** flash regions and partitions that start at offset zero are no longer parsed
  recursively; a 233-byte image could previously expand to the 30,000-node limit.
- **Correctness:** fixed a crash in `lab status` with unreadable experiment results, advisory and TPM
  counters, `components`/`symbols` search scopes, long file name truncation, cancellation in embedded
  extraction, an undefined shift in the SquashFS probe and CLI commands shadowed by local paths.
- **Maintenance:** GUI sources are compiled once in a shared library, fuzzing builds instrument
  `firmware_core`, and unused helpers and redundant branches were removed.

### Continuation: real vendor images and firmware update summary

- **Update summary:** `compare OLD NEW --summary` and the *Compare versions* button list what a
  firmware update changes: modules added, removed or changed, module versions, Intel microcode
  revisions, and protections lost or gained (NX compatibility, writable code sections, certificate
  tables, microcode downgrades, host write access to the descriptor and ME regions). Text, JSON and
  HTML output.
- **UEFI parsing:** every firmware volume of an image is found, including volumes after the first
  one and volumes inside raw files, raw sections, FMP capsules, coreboot payloads and FSP files.
  FMP capsule items follow the 64-bit offset layout of the UEFI specification. AMD compressed BIOS
  sections decode to their volumes, and files take the name found inside their compressed section.
- **LZ4:** LZ4 frames are decoded within the usual limits. Legacy LZ4 streams are still unsupported.
- **UEFI intelligence:** UI and version sections are read as UCS-2; module names were cut to one letter.
- **Structures:** microcode headers that cross a 256 KiB scan boundary are no longer missed.
- **Processes:** programs left behind by a finished tool run are stopped, and an unavailable exit
  status is an error instead of success. Records that cannot be saved add a warning to the result.
- **Comparison page:** the update summary, structural details and raw bytes have separate views. Raw and
  structural comparisons no longer cancel each other, and hex excerpts are readable on the dark theme.
- **Translations:** 888 Romanian strings were stored under the wrong context and appeared in English;
  the catalogue check now rejects such entries.

## [1.5.0-dev] — 2026-12-21

Development increment on the existing `development/1.4.0` branch after the finalized 1.4.0-dev
checkpoint (`5401c2e`), preserving immutable `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0`
(`cf546be`), `development/1.3.0` (`f4dfb36`) and all stable 1.4.0 functionality. No 1.5.0 tag,
license, production signing, publication or `main` promotion occurred.

- **Modular intelligence architecture:** `src/intelligence/` adds `IntelligenceTypes`,
  `FirmwareIngestion`, `BinaryIntelligence`, `SecurityAnalysis`, `FirmwareComparison`,
  `IntelligenceStore`, `IntelligenceReport` and `FirmwareIntelligenceService` with explicit
  interfaces, deterministic snapshots, progress/cancellation/timeout handling, resource budgets,
  structured evidence and project-local disk-backed owned scratch cleanup/stale recovery.
- **Secure ingestion and analysis:** immutable `FileByteSource` snapshot overload with configurable
  project-local snapshot directory, maximum input size and cancellation during copy; reusable
  bounded recursive embedded/filesystem/container inspection expanded with optional UEFI structural
  trees, components, certificates and executable sections; unsupported formats (including TAR/ZIP/
  Intel HEX/S-record) reported honestly; no extraction/execution during analysis.
- **Binary intelligence:** architecture-aware records with section/segment hashes, imports/exports,
  needed libraries, build-id/compiler metadata, magic/embedded string candidates and hardening
  indicators (ELF NX/PIE/RELRO/canary/FORTIFY/RPATH/W^X; PE NX/ASLR/CFG/HIGH_ENTROPY_VA/W^X).
- **Security intelligence:** built-in offline rules (`FSI-CRED-001..003`, `FSI-KEY-001`,
  `FSI-CFG-001..004`, `FSI-PERM-001..002`, `FSI-CRYPTO-001`, `FSI-ADV-001`, `FSI-HARDEN-001..002`)
  with stable IDs, severity/confidence explanations, redacted credential/key evidence, structured
  evidence references and explicit limitations; bounded explicit custom rule pack
  (`firmwarescope.intel.rule-pack.v1`) and offline advisory dataset correlation without fabricated
  CVEs/exploitability.
- **Components/SBOM and differential analysis:** component inventory with uncertainty and conflict
  preservation, validated SPDX 2.3/CycloneDX 1.5 export; deterministic comparison of normalized
  filesystem inventory, binaries/hardening, components, configuration metadata, certificates,
  startup services and introduced/carried-over/resolved findings with uncertainty and non-regression
  limitations.
- **Persistence/cache/reports/UI/CLI:** SQLite intelligence workspace schema v1 with digest-verified
  analyses/comparisons and content-addressed cache identity (tool/engine/rules/config/dataset
  hashes); JSON/HTML reports separating deterministic `analytical` data + `analyticalDigest` from
  volatile execution metadata; native `IntelligencePage.qml` + `IntelligenceController.cpp`
  (Dashboard, Explorer & safe previews, Findings, Comparison, Jobs & Reports) integrated into Main
  navigation; `firmwareScope intel analyze|report|findings|compare|sbom|preview|list|show|comparisons|show-comparison|rules`
  CLI; unit/CLI/E2E/fuzz coverage; Romanian catalog extended to 9,470 complete messages, 0 unfinished
  (machine-assisted; native review pending); English documentation updated.

## [1.4.0-dev] — 2026-12-21

Development milestone on `development/1.4.0` created from verified `development/1.3.0` (`f4dfb36`, code
commit `81900ea`); immutable `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` (`cf546be`) and
`development/1.3.0` preserved. No final release, license, signing or publication.

- **Multi-architecture capability/virtual platform registry:** `DevelopmentCapabilities.{h,cpp}`
  separately represents X64/IA32/AARCH64/RISCV64 static format inspection, artifact validation,
  compiler discovery, build-backend support, emulator/firmware availability, runnable virtual platforms
  and recorded build/runtime verification counts. Virtual platform registry defines `x86_64_q35_ovmf`,
  `ia32_q35_ovmf`, `aarch64_virt_qemu_efi`, `riscv64_virt_edk2` with missing prerequisites and
  isolation capabilities; unavailable combinations are never presented as runnable.
- **Trusted toolchain/upstream EDK II integration:** EDK II readiness reports source/BaseTools/wrapper/
  tools/environment/project-config/verified-build distinctions; preserved freestanding X64 backend;
  controlled `registered_edk2_tree` preflight/invocation added with fixed structured arguments, owned
  build output, bounded process runner and honest `preflight_edk2_unavailable` when prerequisites are
  absent (real upstream EDK II build acceptance remains pending/unavailable locally). Build manifests
  add architecture/backend identity/reproducibility/cache identity while preserving v1 compatibility;
  profiles accept architecture-qualified upstream combinations and reject unsupported combinations.
- **Build/validation matrices, comparison and persistence:** Development SQLite schema v3 additive
  migration adds persistent build/validation matrix tables; planning classifies ready/unavailable/
  unsupported items; bounded 1–4 concurrency execution has progress, cancellation, failure isolation,
  per-item diagnostics/states and safe cache reuse (exact identity + revalidated artifact hash,
  labelled cache hits distinct from new executions); validation matrices preflight completed builds,
  architecture, trusted platform/firmware and structured profiles; architectural comparison reports
  static metadata/hashes and virtual observations with explicit non-equivalence limits; metadata-only
  corpus/case integration for build/validation matrices.
- **Native UI/CLI/AI:** `ArchitecturePage.qml` (Architecture Explorer + Toolchain Manager + virtual
  platforms), `BuildMatrixPage.qml` (build/validation matrix planning/execution/history/comparative
  evidence), integrated Development/Lab/Assistant navigation (`architecture` scope) and screenshots;
  CLI `dev arch list`, `dev platform list`, `dev matrix`, `dev validation-matrix`, architecture/platform
  validation-profile options and matrix corpus counts; optional assistant architecture/build-matrix/
  validation-matrix context with evidence/limits.
- **Temporary workspace lifecycle correction:** introduced `tools/fs_scratch.py` deterministic
  project-local disk-backed owned scratch (`<repo>/.artifacts/scratch`) with JSON ownership markers
  (campaign/token/PID/process-start-ticks/boot-ID/path/retain), automatic success/failure/timeout/
  signal cleanup, safe stale-owned recovery (never PID existence alone; never unmarked/unrelated or
  concurrently active; report errors), explicit `--keep-temp`/`FIRMWARESCOPE_KEEP_TEMP` retention,
  persistent evidence copied before cleanup and regression tests. Integrated into Development/QEMU/
  fault/screenshot/package acceptance tools, reproducible archive/build shell scripts, `tst_gui.cpp`
  disk-backed owned runtime/test workspaces and endurance tooling (removed unsafe broad-prefix deletion).
- **Localization/docs:** Romanian catalog extended to **8,909 complete messages, 0 unfinished**
  (placeholder/newline/source coverage verified; machine-assisted, native review pending); English
  docs update architecture/development/qualification/performance/checkpoint. Local qualification
  evidence is under `.artifacts/1.4.0-dev/` and `docs/qualification-1.4.0-dev.md`.

## [1.3.0-dev] — 2026-12-21

Development milestone on `development/1.3.0` based on verified 1.2.0-dev (`cf546be`); immutable
`main`/`1.0.0-rc.3` at `11e605b` and `development/1.2.0` preserved. No final release, license,
signing or publication.

- **EDK II Development Studio core (uncommitted working increment at this evidence checkpoint):**
  added persistent development workspaces and standalone SQLite schema v2 store with transactional
  v1→v2 migration/fault injection, future-schema refusal unmodified and CRUD for workspaces,
  preferences, toolchains, profiles, builds, artifacts, validations, comparisons and source
  revisions; added bounded UTF-8 INF/DEC/DSC/FDF declaration parsers with architecture
  qualifiers, source flags, components, library/package/protocol/GUID/PPI/PCD declarations,
  duplicate/unsupported/conditional/macro diagnostics and explicit declaration-level limitations;
  added bounded read-only source-tree inspection/hash/dependency graph, strict UTF-8 editor file
  APIs with atomic no-clobber saves, traversal/symlink/read-only/internal-store refusal,
  external-modification detection and bounded literal search.
- **Original benign templates and native editor/workspace:** added six repository-owned
  self-contained EDK II-structured templates (`minimal_console`, `versioned_hello`,
  `system_info_observer`, `diagnostic_markers`, `serial_observation`, `library_application`)
  emitting deterministic `FSDEV:` markers, atomic no-overwrite creation (default
  `buildAuthorized=false`) and bounded preview; added `SourceCodeHighlighter` and native
  `qml/pages/DevelopmentPage.qml` with Projects/Source/Packages/Modules/Build/Diagnostics/
  Artifacts/Validation/History tabs, file navigation/filter, source search, syntax highlighting,
  modified-buffer indicator, save/reload, find/replace/goto, undo/redo, new text file, diagnostic
  location navigation, artifact open-in-analyzer, validation controls and history/comparison.
- **Registered toolchains and controlled builds:** added explicit local/PATH discovery and
  optional local EDK II tree inspection, explicit registration with executable SHA-256/version and
  EDK II state, revalidation/tamper detection and explicit trust boundaries; added strict
  validated build profiles rejecting unknown fields/arbitrary commands/injected compile defines;
  added explicit owner authorization workflow requiring a recorded reason (and removal); added
  staged bounded freestanding PE/COFF local builds via allowlisted toolchain arguments and
  `runChildProcess` without a shell, cancellation/process-group cleanup, timeout/preflight
  diagnostics, compiler/linker diagnostic locations/categories, deterministic repeated builds,
  artifact hashing/static PE inspection, exact source-to-artifact manifest/map links, history and
  deterministic build comparison. Full upstream EDK II BaseTools project builds and
  `registered_edk2_tree` template builds are not claimed/enabled.
- **Isolated virtual validation and integration:** added strict structured validation profiles and
  preferences, trusted system OVMF/QEMU preflight, exact-hash internal bridge artifact/manifest in
  a bounded `.fsv` workspace, real isolated QEMU software-emulation validation with expected
  marker/serial-text/completion assertions, application-start/image metadata,
  `sourceChangedSinceBuild`, tamper refusal, validation history and comparison; extended existing
  laboratory serial marker handling to accept `FSDEV:` alongside `FSLAB:`. Added metadata-only
  corpus indexing of development project/revision/build/artifact/source-to-artifact/validation/
  comparison records, JSON/Markdown workspace report, static artifact inspection report and
  deliberate case evidence mapping with primary artifact hashes and no automatic
  hypotheses/findings.
- **CLI, AI, QML, localization, tests:** added `firmwareScope dev` CLI command family with JSON
  output/bounded exit codes and `tools/run_development_acceptance.py` end-to-end real build/QEMU
  acceptance (skip 77 when optional tools absent); added pure bounded `DevelopmentAssistantContext`
  builder, nine-case deterministic `developmentAiEvaluationDataset()` included in combined
  dataset and `development` assistant scope/controller/QML integration with untrusted source
  boundaries, abstention and non-authority checks; extended QML screenshot harness with
  Development Studio views; extended libFuzzer with development descriptor/profile/manifest
  targets; extended Romanian catalog to **8,623 complete messages, 0 unfinished** (740 new
  context/message entries, placeholders/newlines preserved, native review pending). Added unit
  tests for descriptors/templates/store migration/editor/toolchain controlled build/validation/
  corpus/case and GUI workflow test covering editor modified buffer/save/external-modification
  reload, unauthorized refusal, authorization, real build/artifact inspection, deterministic
  comparison, real isolated validation, compiler diagnostics, corpus/case evidence, report export
  and development AI context. Local qualification evidence is recorded in
  `docs/qualification-1.3.0-dev.md` and `docs/checkpoint.md`.

## [1.2.0-dev] — 2026-12-20

Development milestone on `development/1.2.0` based on verified 1.1.0-dev; immutable
`main`/`1.0.0-rc.3` at `11e605b` preserved. No final release, license, signing or publication.

- **Follow-up 1.2.0-dev gap closure (commit `2c35a67`):** added deterministic cross-architecture
  ELF64 evaluation fixtures (AArch64/RISC-V 64/MIPS64; 17 entries/18 pairs; 3 cross-architecture
  and 2 cross-format pairs, 0 boundary violations; overall candidate precision 0.8462/recall
  1.0000/F1 0.9167/accuracy 0.8889, exact 1.0, retrieval 10/10, function TP 12/FP 0/FN 0);
  added deterministic `supply-chain-eval` labelled dataset/CLI/CTest covering component
  identification (7/7 exact cases, TP 8/FP 0/FN 0, 1 true-negative control), dependency resolution
  (TP 9/FP 0/FN 0) and ambiguity detection (5/5) with small-synthetic-dataset limits; added bounded
  `dependencyGraphLayoutToJson()` + native `DependencyGraphView` dependency graph rendering with
  unresolved/ambiguous placeholders/truncation; added pure `BinaryResearchContext` builder, 11-case
  `binaryAiEvaluationDataset()` and `binary` assistant scope; added metadata-only persistent-case
  integration (`ResearchCaseIntegration`, CLI `case add-research-evidence`, UI **Record result in
  case**) with kind/schema validation, report SHA-256/linked hashes, duplicate/symlink refusal and
  no automatic hypothesis/finding creation; extended Romanian catalog to **7,883 messages (0
  unfinished)**. Local verification: Debug/Release CTest **173 passed + 1 skipped of 174** each;
  Catch2 **160 cases/11,158 assertions**; ASan/UBSan **170/171**; TSan **169/170** (documented AI
  exclusion); Qt host/Qt 6.4.2 GUI **19/19** + **10/10** fresh-process workflow cycles; 88
  screenshots/0 QML warnings; post-integration libFuzzer **4,990 runs/21 s/0 findings, peak RSS
  1,278,108 KiB**; **20-minute standard endurance rerun 11,269 cycles/1,200,089.978 ms** with
  FDs 5→5, threads 1→1, RSS start 29,464/final 23,936 KiB, temp final 1,189,467 B, timeout cleanup
  3,301 ms and sequential QEMU/OVMF before+after pass; exchange conformance FirmwareScope
  0 failures/80 vectors/32 cases and local differential compatible (0 mismatches) against available
  `hardwarescope 0.10.0` SHA-256 `02caed47...` (different build from earlier pinned `762910de...`
  with 9 external mismatches; HardwareScope not modified); reproducible A/B archive with extracted smoke `ok=true`,
  packaged `binary-eval`/`supply-chain-eval` metrics reproduced and installed
  README/CHANGELOG/limitations matching the working tree (exact archive size/SHA-256 recorded in
  `docs/qualification-1.2.0-dev.md`).

- **Versioned binary features and exact identity:** added `BinaryResearch.{h,cpp}` with
  `firmwarescope.binary-features.v1` feature records, explicit content basis, section hashes and
  ELF `PT_LOAD` segment fallback, exact full-byte / normalized-content / section-content /
  segment-content groups with occurrence provenance, and corpus schema v4 `binary_features`
  table/indexes with additive v3→v4 migration (existing rows preserved). Fixed a real
  sectionless-ELF identity defect exposed by OpenWrt sstrip-style binaries where empty section
  lists previously produced a constant normalized digest.
- **Explainable approximate similarity and bounded indexing:** implemented deterministic
  weighted-Jaccard dimension scoring, feature coverage/threshold policy, matching/conflicting
  feature samples, cross-architecture/format metadata-only boundaries and an inverted-index
  candidate search with posting/token/candidate/comparison/result bounds and truncation reasons.
  Preserves existing similarity level semantics as an independent compatible subsystem.
- **Function metadata/correspondence:** added explicit feature schema/algorithm/origin fields,
  similarity/confidence labels, incomparable/unavailable states, unmatched counts, ambiguity
  handling and Markdown reports; Ghidra cache identity now includes function feature schema and
  analysis profile.
- **Dependencies, lineage, SBOM and advisory research:** added declared ELF/PE/package dependency
  resolution states, bounded reverse declared-impact projection, SPDX 2.3/CycloneDX 1.5 document
  comparison via existing validators and generated-vs-external basis, and offline advisory dataset
  correlation with explicit dataset identity/version/source/timestamp and unconfirmed applicability
  states. Existing component lineage/SBOM evolution/SBOM exports preserved.
- **Native workspace and CLI:** added `qml/pages/BinaryPage.qml` with Binary Intelligence, Function
  Compare, Component Evolution and Dependency Research tabs and controller background jobs; added
  CLI commands `binary-features`, `binary-similar`, `binary-search`, `binary-exact`, `binary-deps`,
  `advisory-match`, `sbom-compare`, `binary-eval` with JSON/Markdown output and bounded options.
- **Deterministic evaluation and real acceptance:** added source-controlled benign compile
  variants, evaluation manifest and `binary-eval` metrics/calibration sweep/retrieval recall;
  completed read-only release acceptance with official OpenWrt 23.05.5 x86-64 and MediaTek
  Filogic FIT, owner-authorized RAX40 and ASUS 317 artifacts (never committed); synthetic
  owner-authored advisory dataset and SPDX/CycloneDX self-comparison recorded separately from
  real evidence.
- **Fuzzing/memory audit:** extended libFuzzer with binary feature/similarity/function/SBOM
  targets; measured default ASan quarantine RSS versus reduced quarantine and empty-corpus runs,
  demonstrating allocator/corpus instrumentation contribution without suppressing diagnostics;
  0 findings. Updated QML screenshot harness/campaign for four Binary Research views (88 actual
  offscreen captures, 0 QML warnings) and completed Romanian catalog at 7,747 messages with
  native review still pending.
- **Initial increment tests/docs/oracle:** Debug/Release CTest 168 passed + 1 opt-in real-Ghidra skipped of 169;
  Catch2 156 cases/10,822 assertions; ASan/UBSan 165/166; TSan (documented AI exclusion) 164/165;
  Qt 6.4.2 container 19/19 plus 10/10 fresh-process workflow cycles; local differential 6 passed/
  0 failed/4 skipped; exchange conformance unchanged (FirmwareScope 0 failures, 9 external Rust
  mismatches recorded). Real Ghidra `[real]` attempted but blocked by local Ghidra 12.2/Java 25
  requirement versus Java 17.


## [1.0.0-rc.3] — 2026-12-20

Final interoperability and release-qualification release candidate based on verified rc.2
(`c14c9c3`). No public release, project license, production signing key, vendor artifact commit
or privilege use occurred.

- **Exchange v1 canonical JSON clarified and frozen:** added `src/forensics/ExchangeCanonical.{h,cpp}`
  implementing `firmwarescope.exchange.canonical-json.v1` (strict UTF-8/no BOM/no lone surrogates,
  bounded depth/nodes/strings/objects/arrays, duplicate keys last-wins, exact signed/unsigned
  integers, shortest round-trip finite binary64 with fixed `-5..15` exponent notation and `.0`
  for integral floats, UTF-8 key ordering). Added `sourceCanonicalSha256`, `rawBytesSha256`,
  `priorQtCanonicalSha256` and `canonicalJsonProfile`; historical evidence manifests/bundles keep
  `canonicalJson`; rc.1/rc.2 stored observation rows remain deduped via historical digest alias
  without rewriting rows. Shared conformance corpus: 80 canonical vectors and 32 document cases;
  harness `tools/run_interop_conformance.py`. Policy documented in `docs/exchange-canonicalization.md`.
- **Formal deterministic legacy conversion:** strict required `exportedAt`/`provenance.experimentId`/
  `generatedBy.name`+`version` and bounded field/type checks; malformed legacy inputs reject
  instead of defaulting; converted envelope uses `virtual_laboratory_observation` /
  `virtual_runtime_observation`, `state=not_recorded`, `documentId=legacy-<experimentId.left(121)>`,
  original source preserved verbatim in `payload.legacySource`, curated projections without
  inventing data, and provenance `legacySourceSchema`/`CanonicalSha256`/`RawSha256`. CLI
  `observation convert` emits the canonical converted envelope.
- **Telemetry validation clarified:** per-metric unit must be non-empty 1–32 chars;
  `payload.units` entries non-empty 1–32 chars; metrics ≤128 with unique contract-token names
  `[A-Za-z0-9._:-]{1,128}`; units are open labels with no implicit conversion. Updated JSON Schema
  projection accordingly. FirmwareScope accepts corrected minimal telemetry fixture and rejects
  empty units, invalid names, duplicates and oversized metric arrays.
- **Case-bundle canonical observation identity:** bundles carry governed
  `observations[].documentCanonical`; redaction only exempts the exact governed path, regenerates
  canonical bytes and adjusts linked evidence/case observation digests transactionally; import
  rejects mismatched `document`/`documentCanonical` pairs before transaction. Added regression
  tests for redaction-adjusted identity, mismatch refusal and lookalike-key redaction, plus
  historical digest alias dedupe.
- **Real HardwareScope 0.10.0 acceptance and immutable handoff:** pinned read-only artifact
  (clean committed source `428ef9d`, binary SHA-256
  `762910de5044d3d8c25f8fdca42835804fde38ddb76f7b85d210bad181ee733e`, package SHA-256
  `087574bfbdb6dd7df6b39379e8d537fd69ddae3e19f864b11dd834fbf9eab44a`) exercised in isolated
  stores: 15/15 baseline fixture parity, non-legacy valid digest parity, all 10 categories in the
  matrix, live platform/benchmark import+dedupe, live QEMU/OVMF virtual observation + converted
  legacy import/dedupe with digest parity, transactional negative imports with zero partial rows,
  and redaction checks. External Rust mismatches recorded in
  `docs/hardwarescope-contract-handoff-rc3.md` (ULP decimal parsing/underflow, malformed legacy
  acceptance, legacy payload shape, loose telemetry validation, telemetry exporter failure);
  FirmwareScope validation was not weakened.
- **Screenshot review/usability:** reviewed all 69 rc.2 captures and fixed demonstrated
  narrow-width clipping in Research Corpus (control rows, responsive left pane, compact tabs with
  `Graph` label), Security Review (content-sized filter panel caption) and Virtual Firmware Lab
  (workspace/source rows, responsive status pane, compact tabs, wrapped build explanation).
  Re-rendered all 69 captures for rc.3 with 0 QML warnings; added background-page navigation under
  concurrent analyses to the GUI responsiveness test; Qt 6.4.2 container stress passed
  1000/1000 targeted and 98/98 full-suite runs with the warning gate.
- **Localization/dependencies/version:** 8 new messages (6 legacy conversion diagnostics,
  bundle mismatch, `Graph`) → catalog 6,550 messages complete (0 unfinished) with 389-row
  prioritized unreviewed RC3 CSV (`docs/romanian-review-rc3.md`); version/display/package/parser
  updated to `1.0.0-rc.3`; 17-component dependency manifest/BOM regenerated; no new mandatory,
  bundled or third-party component.
- **Verification/package/CI:** full local matrix (Debug/Release CTest, GUI, ASan/UBSan, TSan, 61 s
  libFuzzer, fault/migration, paced 20-minute endurance with sequential real QEMU/Ghidra phases,
  real inputs/AI/workloads, interop/CLI acceptance, package archive reproducibility/smoke and
  six-job GitHub Actions CI) recorded in `docs/qualification-rc3.md`, `docs/checkpoint.md`,
  `docs/testing.md`, `docs/performance.md`, `docs/owner-acceptance-kit-rc3.md` and
  `docs/screenshot-manifest-rc3.md`. Final 1.0.0 remains withheld behind explicit owner/external
  gates.

## [1.0.0-rc.2] — 2026-12-20

Reliability-qualified release candidate based on verified rc.1 (`f254af0`). No public release,
project license, production signing key, vendor artifact commit or privilege use occurred.

- **Intermittent Qt 6.4 Ghidra GUI SIGSEGV investigated and repaired.** Reproduced in a controlled Ubuntu 24.04/Qt 6.4.2 Release container (`18/400` targeted and `8–13/100` full-suite runs) with GDB cores showing `QQuickGridLayoutItem::stretchFactor` → `QQuickLayout::effectiveSizePolicy_helper` → `QMetaObject::cast` on a stale layout-owned item during detail-tab polish. Root cause: dynamic `Repeater` model arrays embedding `page.detail.instructionCount` (and other update-dependent values) inside QtQuick.Layouts recreated delegates during pending polish. Fixed with constant-model delegates/computed properties or safe positioners across Ghidra, Main, InspectorPanel, Compare, Overview, Entropy, Security, Acpi, Executables, Lab and Settings QML. After fix: 1000/1000 targeted and 100/100 full-suite Qt 6.4.2 Release runs clean.
- **Focused GUI lifecycle regressions:** fake Ghidra export now has two functions with different instruction counts; 80 selection updates verify detail transitions without layout corruption. Added cancellation + close-during-batch + reopen workflow, and cancellation bounded <4 s. Added QML warning-gate coverage for polish/binding loops.
- **Native QML usability fixes from rendered screenshots:** ACPI summary wraps via `Flow` and no longer overlaps the table workspace; table/detail headers elide or hide secondary captions at narrower widths; Ghidra page is vertically scrollable with wrapping action/settings/history controls and responsive pane widths; Embedded page wraps controls and uses a horizontally scrollable three-pane workspace with responsive blanks; central page area clips overflow.
- **Real HardwareScope 0.10.0 exchange acceptance:** used the local isolated 0.10.0 artifact (binary SHA-256 `1893ffbb...615`, package metadata matched committed release material) in isolated temporary stores. Real HardwareScope `platform_inventory` + `benchmark_metadata` → FirmwareScope validation/import (digest parity, dedupe, redaction/provenance preserved); real FirmwareScope QEMU/OVMF `virtual_laboratory_observation` → HardwareScope validation/import (identical digest, duplicate suppressed); 15/15 fixtures agree on validity/type/legacy/error codes; negative JSON/missing/unsupported/optional/reference cases reject with no partial rows. Found and fixed FirmwareScope XML/SQLite import defect for real HardwareScope platform inventory without `firmwareSha256` (null vs non-null empty `firmware_sha`; tests added). Recorded two frozen-contract disagreements requiring coordinated clarification: binary64 canonical-digest formatting (`525391781.65323925` vs `525391781.6532393`) and legacy conversion payload shape; no unilateral v1 semantic change. HardwareScope 0.10.0's own telemetry export rejected its produced document on this host (external defect, documented).
- **Qualification endurance and fault injection:** extended `firmware_endurance` with `--profile quick|standard|extended`/`--seconds`, project switching, static parse/semantic comparison, corpus firmware indexing, report previews, metadata bundle export/verify, bounded observation import/export/delete, external child-process cancellation, bounded note/search cleanup and 5 s resource samples; added `tools/run_qualification_endurance.py` with optional sequential real QEMU/Ghidra acceptance before/after. Added `tools/run_fault_injection_qualification.py` (capsule backup tamper/no-clobber/secret settings/missing+corrupt sources/report no-clobber/RLIMIT_FSIZE insufficient-storage backup+report/tampered bundle+malformed import) as CTest `qualification:fault-injection`, and populated corpus v1/v2 + project v3 migration backup/restore + newer-schema rejection tests.
- **Actual screenshot campaign and owner kit:** added `tools/NativeScreenshotTool.cpp`, `firmware_screenshots` target and `tools/run_native_screenshot_campaign.py`, rendering actual QML offscreen via `QQuickWindow::grabWindow()` with synthetic/demo data at 1280×720, 1366×768, 1920×1080, 2560×1440 and scales 1.0/1.25/1.5/2.0; local manifest under gitignored `.artifacts/rc2/screenshots`; documented `docs/screenshot-manifest-rc2.md`, `docs/owner-acceptance-kit-rc2.md`, and `tools/generate_romanian_review.py` with local 389-row prioritized unreviewed CSV (`docs/romanian-review-rc2.md`).
- **Dependency/version:** version/display/package `1.0.0-rc.2`; Romanian catalog 6,542 messages structurally complete; CycloneDX BOM regenerated; no new mandatory/bundled dependency; advisories offline limitation recorded.
- Exact final test totals, sanitizer/fuzz results, endurance measurements, real-tool acceptance, package checksum, reproducibility hashes and CI run are recorded in `docs/checkpoint.md`, `docs/qualification-rc2.md` and `docs/release-readiness.md`.

## [1.0.0-rc.1] — 2026-12-19

- Continued from verified 0.9.0 baseline `665fcae` (`f925a22` implementation) as a **release candidate**; no public 1.0.0 promotion, license choice, signing key, package upload or release publication performed.
- Added unified bounded global search (`src/workspace/GlobalSearch.*`, `docs/global-search` UI): Ctrl+Shift+F overlay, scopes all/project knowledge/annotations/corpus records/components/symbols/observations/cases/campaigns/laboratory, EXACT vs SUBSTRING labels, source/category/kind snippets, pagination, cancellation/stale-result guards, background read-only worker, direct result navigation. Extended project knowledge indexing with ACPI/AML tables & objects, software components, embedded paths/packages/executables (`src/knowledge/Knowledge.*`, `AppController::indexDocumentKnowledge`) and corpus artifact/component/symbol queries (`src/workspace/GlobalSearch.cpp`). Never scans firmware payloads; bounded per-source caps documented.
- Added native first-run onboarding (`qml/components/OnboardingOverlay.qml`, `WorkspaceController`), explicit synthetic demo workspace generator (`src/workspace/DemoWorkspace.*`, `workspace demo`) producing a clearly labelled synthetic FV/project/corpus/case with no vendor data, remembered last project/corpus/lab paths (explicit reopen only), Settings onboarding reset, workspace navigation back/forward history, top-bar navigation/search controls and keyboard shortcuts (Ctrl+Shift+F, Alt+Left/Right history, Esc overlays). QML warnings gate expanded to cover onboarding/search/workspace/template workflows.
- Added metadata-only workspace tools (`src/workspace/WorkspaceTools.*`, CLI `workspace health|backup|verify|restore`, Reports → Workspace Backup & Health panel): read-only SQLite quick/foreign-key/schema/migration/reference checks, optional bounded SHA-256 digest verification, read-only `VACUUM INTO` consistent project/corpus snapshots, manifest with schema versions/sizes/SHA-256, sanitized non-secret settings (secret-like keys rejected; bounded numeric AI limits allowed), value-free redaction preview markers, read-only backup verification, transactional restore to brand-new destination with migrations only on restored copies and staging cleanup on failure, no-clobber/symlink hardening, existing project backup/restore parent-symlink checks.
- Added investigation templates (`src/forensics/CaseTemplates.*`): five built-in guidance templates (`blank`, `firmware-revision-review`, `hardware-platform-check`, `virtual-experiment-review`, `incident-review`), custom JSON template load/validation/bounds, metadata/checklist/questions only (never fabricated evidence/hypotheses/findings), CLI `case templates`/`--template`/`--template-file`, QML Investigation template selector, unit tests.
- Added dependency inventory/SBOM tooling: `resources/dependency-inventory/direct-v1.json`, `tools/generate_dependency_inventory.py`, `docs/dependency-inventory.cdx.json` (CycloneDX 1.5), CTest `packaging:dependency-inventory`; curated direct build/runtime/optional/external components with explicit transitive/license-coverage limitations.
- Added bounded workspace endurance workload (`tools/EnduranceWorkload.cpp`, `tools/run_workspace_endurance.py`) measuring repeated project/corpus open/close, search, case template write/delete, backup/verify/restore, health, cancellation, RSS/FDS/threads/temp storage; added 1.0 docs (`user-guide`, `tutorials`, `troubleshooting`, `platform-support`, `dependency-inventory`, `cli-policy`, `developer-guide`, `security-audit`, `release-readiness`) in English.
- Fixed/audited: confirmed `loadPrivateKey` PEM lifetime use-after-free regression verified under ASan; restored workspace paths stale staging bug; existing backup no-clobber error clarity; settings secret-key false positive on `ai/maxTokens`; symlink ordering in backup verification; project backup/restore parent symlink checks; CLI dispatcher explicit recognition of all 0.9/1.0 commands; ProjectStore localization context/string coverage; inventory self-test/coverage; **Ghidra concurrent batch shared runtime/script contention fixed** by per-analysis project-scoped runtime/scripts (real concurrent acceptance passed 2×2 cases/153 assertions). See `docs/security-audit.md`.
- Updated fixture producer/parser version metadata and expected-validation golden file (`tests/fixtures/interop/expected-validation.json`, 15 cases: 8 valid + 1 legacy + 6 invalid diagnostic codes); contract v1 semantics frozen for 1.0 series; live HardwareScope Rust round-trip remains pending external artifacts.
- Candidate version: **1.0.0-rc.1** (`kAppVersion`/display/package suffix; CMake project numeric base 1.0.0). Romanian catalog **6,542 messages complete (0 unfinished)**; machine-assisted translations require native review.
- Verification evidence (exact package SHA-256/reproducible hashes/CI run URL in `docs/checkpoint.md`/`docs/release-readiness.md`): Debug/Release CTest **137 passed + 1 skipped of 138** each; Catch2 **130 cases / 9,006 assertions**; GUI offscreen **17 passed**; ASan/UBSan **134 passed + 1 skipped of 135**; TSan **133 passed + 1 skipped of 134**; libFuzzer **82,286 runs in 61 s** (31 seeds/203 corpus files) no findings; Release workload median **822.3 ms / 36,600 KiB RSS**; endurance 60 cycles **579.1 ms**, FDs 5→5/threads 1→1/children 0→0/no leftover temp entries; CLI acceptance + real QEMU/OVMF campaign acceptance + real Ghidra `[real]` (incl. two concurrent processes) + ACPICA 74/74 ASUS 303 tables + vendor read-only checks + packaged extracted smoke passed; GitHub Actions six-job run [50510040513](https://github.com/Alexandru2984/firmwareScope/actions/runs/50510040513) on commit `f40a7449037a3a32efcaa7a659d7938b96ab3bf3` passed all jobs (initial candidate `19b4822` failed `linux-debug` on CI Qt 6.4 `Guid::parse` QByteArray conversion; fixed in `f40a744` and full matrix re-verified). No fabricated claims for unavailable external or owner-controlled gates.

## [0.9.0] — 2026-12-19

- Added metadata-only HardwareScope exchange contract `firmwarescope.hardwarescope.exchange.v1` (`src/forensics/InteropExchange.*`, `schemas/interop/hardwarescope-exchange-v1.schema.json`, `tests/fixtures/interop/*`): 10 document types, 7 explicit observation domains, required/optional capability negotiation, bounded parser/validator with stable diagnostics (16 MiB/32-depth/60k-node/64 KiB-string), canonical JSON/digests, legacy 0.8.0 virtual observation in-memory conversion, typed projections/builders and CLI `interop catalog|validate|export`. HardwareScope itself was neither modified nor available for live Rust validation.
- Added platform forensics (`src/forensics/PlatformForensics.*`): bounded snapshots from exchange/lab/static/corpus sources, identity resolution statuses/explanations without name-only inference, normalized discrepancy matrix with missing/ambiguous/unsupported/incomparable rows, explicit physical/virtual domain separation (synthetic/mixed reported honestly), source-spec resolver and CLI/UI `platform compare|resolve`.
- Added isolated experiment campaigns (`src/lab/LabCampaign.*`): validated manifests/variants, resource-estimate budget rejection before launch, bounded concurrency, deterministic cache keys, cache reuse only for complete/untruncated/all-marker results marked `cached=true, executed=false`, atomic per-item persistence, cancellation/pause/resume/stop/timeouts, interruption reconciliation, conservative regression matrix and result comparison, corpus campaign metadata, CLI `campaign create|run|status|list|reconcile|regression|compare` and Laboratory *Campaigns* tab. Real QEMU acceptance created 3 experiments (2 executed + 1 cached), completed and classified configuration vs semantic differences with 0 observed regressions.
- Added evidence integrity (`src/forensics/EvidenceIntegrity.*`, `src/forensics/CaseWorkflow.*`): canonical manifests/per-entry verification, optional OpenSSL EVP Ed25519 signatures with explicit trust states separate from integrity/signature validity/factual correctness, deterministic `[REDACTED:<category>]` redaction before digest/signing with value-free preview, portable single-file metadata-only case bundle v2 with manifest/signature/read-only standalone verify/inspect, redaction-adjusted observation digests, transactional bundle import and verification history. Fixed an ASan-detected temporary-buffer use-after-free in private-key PEM parsing.
- Added comparative forensics (`src/forensics/ChangeImpact.*`, `src/forensics/CorpusForensics.cpp`, corpus schema v3): additive transactional v1/v2→v3 migration adds `hardware_observations`, `experiment_campaigns`, `campaign_experiment_links`, `investigation_cases`, `case_evidence`, `case_hypotheses`, `case_findings`, `case_evidence_links`, `bundle_verifications` with observation dedupe/import/query/delete, cases/evidence/hypotheses/findings/links, full case view/timeline and deterministic JSON/Markdown/escaped-HTML reports; 10-domain change-impact projection over semantic comparison + deltas separating structural observations from potential relevance; preserved project schema v4/corpus prior data.
- Extended research knowledge graph with observation/case/evidence/hypothesis/finding/campaign nodes and typed edges including `contains_experiment` placeholders for recorded campaign experiment IDs.
- Added full CLI `observation`, `platform`, `impact`, `case` (including `case bundle ...`), `campaign`, `evidence`, `interop` and `doctor --json` `forensics` capabilities; added QML *Investigation Workbench* (`qml/pages/InvestigationPage.qml`, `src/app/ForensicsController.cpp`) with Cases & Evidence and Observations/Platform/Bundles tabs, Laboratory Campaigns tab, assistant `investigation` scope and background jobs/cancellation/stale-result rejection; offscreen `investigationWorkspaceAndCampaignWorkflow` QML warning-gate test passes.
- Extended local AI assistant (EN/RO prompts + `investigation-v1` 10-case dataset/rubric) for cross-domain evidence, citations, conflicts, missing/redacted evidence abstention, domain confusion, identity ambiguity, correlation vs causation, signature vs factual correctness, unsupported compatibility and hostile imported metadata. Live loopback Ollama `gemma3:4b` measurement: 10/10 citation-correct, 10/10 factual-consistent, 0 unsupported, 0 empty, 2/2 abstention rubric matches, latency min/median/max/mean 1,234/1,509/1,998/1,623.4 ms (local report only). `llama-server` remains absent/mock-only.
- Added tests `tests/unit/test_forensics.cpp` (12 cases), `tests/unit/test_ai.cpp` investigation rubric, Qt GUI workflow, extended `tools/run_real_qemu_acceptance.py` campaign acceptance, new `tools/run_forensics_cli_acceptance.py`, `tools/ForensicsWorkload.cpp` + `tools/run_forensics_workload.py`, and extended `tests/fuzz/fuzz_firmware.cpp` / fuzz corpus with exchange/bundle/manifest/campaign/redaction paths.
- Local verification: Debug/Release CTest **129 passed + 1 skipped of 130** each; standalone Catch2 **123 cases / 8,638 assertions**; Qt GUI offscreen **16 passed**; ASan+UBSan **126 passed + 1 skipped of 127**; TSan excluding documented `integration:tst_ai` **125 passed + 1 skipped of 126**; libFuzzer **80,953 runs / 61 s** (30 seeds incl. interop fixtures) no findings; clang-format 18 clean on all files; localization **6,173 messages complete (0 unfinished)**; Release forensics workload median **883.6 ms / 36,640 KiB RSS / 5→5 FDs / 1,736,704 B DB**; Reproducible Release A/B hashes (local GUI ON, dependency prefix, `/tmp/opencode/repro09-final`): `firmwareScope ba6cd93f17f42e3bad24663100773c7b193781f730300ee0cebdfabb15d6c5ce`, `firmware_workload 5aacb90ebc2279e5f5bc1866c73450392d1bf8b13fb89d9d2ea0ec7a7e3e45b6`, `firmware_forensics_workload c451c346f5c6b07cd23f5050154ff3d9526187a39a6251b4e7377c8209288455` (A=B). Final package hash/extracted verification and remote CI six-job run ([50478545532](https://github.com/Alexandru2984/firmwareScope/actions/runs/50478545532), commit `f925a22`, success on all six jobs; subsequent docs-only commit does not alter code/tests) are recorded in `docs/checkpoint.md`.
- Documentation: new `docs/interoperability.md`, `docs/hardware-scope-handoff.md`, `docs/forensics-workbench.md`, `docs/evidence-integrity.md`, `docs/experiment-campaigns.md`; updated README, CHANGELOG, architecture, security model, limitations, testing, performance, building, roadmap, AI assistant, investigation bundles, virtual laboratory, implementation report, development progress, third-party components and packaging README. Romanian catalog expanded from 5,380 to **6,173** complete messages; machine-assisted translations require native-speaker review.

## [0.8.0] — 2026-12-19

- Added offline isolated **virtual UEFI research laboratory** (`src/lab/LabCommon.*`, `LabTooling.*`, `LabEvidence.*`, `LabVirtualMachine.*`, `LabEdk2.*`): managed QEMU 10.2.1 capability discovery, OVMF catalog/static validation/hash/provenance/trust classes (system package, workspace local-build manifest, explicit user-trusted runtime acknowledgement, unverified otherwise), EDK II toolchain/source inspection+registration, deterministic in-process FAT16 ESP image builder, and workspace artifact trust verification. Imported profiles never authorize execution; QEMU refuses root.
- Added original owner-authored UEFI laboratory fixtures under `lab/uefi/` (`efi_min.h`, `lab_observer.c`, `lab_hello.c`, `instrumentation/phase_markers.h`) with reference and source-instrumented variants emitting bounded `FSLAB:` markers/phases. Added freestanding MinGW-w64 PE32+ EFI builds, validated manifests/build compare, workspace artifact copy and instrumented/observer distinction.
- Added isolated experiment runner and QMP client: validated `firmwarescope.lab.experiment-profile.v1` profiles (direct EFI and manifest-trusted `shell_lab_app` entry modes), exact shell-free QEMU argv (`q35`/`tcg`, no network/USB/host sharing/passthrough/display, read-only code/ESP copies, private writable variable-store copy, sanitized minimal environment, optional seccomp), bounded QMP whitelist (`qmp_capabilities`, `query-status`, `stop`, `cont`, `quit`), serial capture/marker timing, timeout/cancel/terminate/kill cleanup, verified-PID cancellation and workspace orphan recovery.
- Added bounded parsers/analysis for QMP lines/events, ANSI-stripped serial traces/markers/phases, UEFI memory-map validation (overlap/malformed detection), guest ACPI headers/checksum observations, SMBIOS entry/structures/strings, standard+authenticated EDK II NVRAM records/diff (raw values omitted by default), static OVMF observation via existing parser/ACPI/AML, static-to-runtime evidence correlation (exact artifact identity/directly observed/static-only/runtime-only classes), experiment comparison, HardwareScope-ready observation export (`firmwarescope.lab.hardware-scope-observation.v1`) and metadata-only laboratory dossier export/inspection with `laboratoryObservation` privacy/tamper validation inside the existing investigation-bundle envelope.
- Extended corpus storage additively to schema v2 with `lab_records` and query mode `lab` (automatic v1→v2 migration on open; existing tables/behavior preserved); extended research knowledge graph with optional `LabExperimentResult` input and laboratory node/edge/provenance classes.
- Added full CLI `lab tools|ovmf|toolchain|source register|list|build|build-compare|profile create|validate|show|clone|run|status|cancel|recover|logs|replay|observe|correlate|export|compare|dossier export|inspect|corpus index|graph` and `doctor --json` laboratory capabilities. Added QML *Virtual Firmware Lab* page + `LabController` with Tools & Build, Experiment (direct/shell entry modes, live serial/QMP/timeline, pause/resume/cancel), Observations (memory/ACPI/SMBIOS/NVRAM/correlation/export), Compare & Dossier tabs; background `laboratory` jobs with cancellation and stale-result rejection; offscreen `laboratoryWorkspaceWorkflow` QML warning-gate test passes.
- Added laboratory AI assistant scope (document-backed or no-image lab chat context, bounded evidence only, no tools/QMP/CLI authority), EN/RO prompts and separate 8-case `laboratory-v1` evaluation dataset/rubric; live loopback Ollama `gemma3:4b` measurement: 8/8 citation-correct, 7/8 factual-consistent, 0 unsupported assertions, 0 empty, 1/2 abstention rubric matches, latency min/median/max/mean 1,667/2,345/11,701/3,493.1 ms. Miss (`lab-unanswerable-no-experiment`) abstained in wording outside exact rubric phrases; deterministic phrase/citation rubric is not semantic entailment; `llama-server` remains absent/mock-only.
- Real local validation QEMU 10.2.1 + system OVMF 2025.11: reference/instrumented runs completed in ~2.3 s (`durationMs` 2,335/2,346, startup 27/26 ms, first marker 1,909/1,896 ms, 7,057/7,185 serial bytes, `processCleanedUp=true`); 5 checksum-valid guest ACPI tables (`FACP`/`APIC`/`HPET`/`MCFG`/`WAET`), 8 SMBIOS structures, 116 memory descriptors (0 overlaps/malformed), QMP `QUERY_STATUS_BASELINE`+`RTC_CHANGE`, NVRAM 0→16 added; comparison 5 unchanged/0 changed ACPI, 6 phases added, 146 serial-line differences, NVRAM 16/16 unchanged; correlation 35 evidence edges (33 directly_observed, 2 exact_artifact_identity), 1 static vs 5 runtime ACPI/0 matches; 745,942-byte validated 2-experiment dossier `containsFirmwareBytes=false`; corpus 18 lab records/303,104-byte DB; timeout profile `timed_out`+`processCleanedUp=true` in 1,442 ms. Local external EDK II snapshot OVMF/Shell build workflow validated: two repeated registered-revision builds (97.3 s/97.9 s) produced identical recorded metadata and `OVMF_CODE.fd` `8df78408…b880`/`OVMF_VARS.fd` `5d2ac383…5d1e`/`Shell.efi` `fb7fe1e6…558a` (workspace `trusted_local_build`); direct-EFI run 2,175 ms and `shell_lab_app` run via built `Shell.efi` 7,298 ms both produced 5 ACPI/8 SMBIOS structures and expected markers. EDK II `lab build --kind ovmf` records registered revision metadata (including non-Git user revision strings honestly labelled `non_git_tree`); no external source/toolchain committed.
- Added test coverage: `tests/unit/test_lab.cpp` (QMP/serial/NVRAM/FAT/profile/build-compare/tool+OVMF validation/correlation/compare/export/dossier/graph/corpus v1→v2 migration/recovery/cancellation), laboratory AI rubric unit test, GUI laboratory workflow, fuzz harness entry points for QMP/serial/NVRAM parsers, `integration:real_qemu_acceptance` CTest (skips 77 when optional tools absent), and CI dependency/smoke updates (`qemu-system-x86`, `ovmf`, `gcc-mingw-w64-x86-64`, `lab tools --json` CLI smoke).
- Documentation: new `docs/virtual-uefi-laboratory.md`; updated README, CHANGELOG, architecture, security model, limitations, testing, performance, development progress, checkpoint, building, roadmap, AI assistant, investigation bundles, implementation report, third-party components and packaging README with platform capability matrix, isolation model, QMP/serial/NVRAM/ACPI/SMBIOS/memory/dossier/HardwareScope specs, external licensing notes and honest boundaries. Romanian catalog expanded to **5,380 messages complete (0 unfinished)** with updated helper extraction (`trLab`/`trAppL`) and compiled `.qm`; machine-assisted translations require native-speaker review.
- Local verification: Debug/Release CTest **121 passed + 1 skipped of 122** each; standalone Catch2 **115 cases / 8,015 assertions**; ASan+UBSan **118 passed + 1 skipped of 119**; TSan excluding documented `integration:tst_ai` **117 passed + 1 skipped of 118**; libFuzzer **31,767 runs / 21 s** (15 seeds) no findings; clang-format 18 clean 161 C++/header files; localization gate 5,380 complete. Reproducible Release A/B hashes: `firmwareScope dcc052ff8bc77f419f42e04fdf8929c2ab5d34262c3bc8d40a9e222ca052a2a9`, `firmware_workload e76b733d5f0c2ea3097c69999afecd47bfafdee3e1a9043e7993a9914b365ab9` (A=B); CPack `FirmwareScope-0.8.0-Linux-x86_64.tar.gz` **6,120,872 bytes** SHA-256 `3d6c13502d09b66468cbc0d9028415a30ef22b129ab22a7b10b34d8730bc3d16`, extracted `FirmwareScope 0.8.0`/`doctor --json` ok/project schema 4/app+parser 0.8.0/lab capabilities/desktop valid. Remote CI run [50428427618](https://github.com/Alexandru2984/firmwareScope/actions/runs/50428427618) on commit `6b9f7f885e5270ecc966e0240287fed94877caf5` passed all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke). The prior run [50427832293](https://github.com/Alexandru2984/firmwareScope/actions/runs/50427832293) on `ecce712` failed only `integration:real_qemu_acceptance` on Ubuntu 24.04 QEMU 8.2.2 because `-cpu help` prints an `x86` architecture column; the parser was fixed in `6b9f7f8` with a fake-QEMU regression test and the full matrix re-run succeeded. A subsequent documentation-only evidence commit does not alter code/tests.

## [0.7.0] — 2026-12-19

- Added persistent metadata-only multi-firmware research corpus (`src/research/CorpusIndex`, `corpus.sqlite`, `firmwarescope.research-corpus.v1`, schema v1, separate from project schema v4): content-addressed artifact metadata/occurrences with origin/provenance, symbols/strings/components/packages/certificates/source references, bounded cancellable indexing, verify/rebuild/remove (explicit `--yes`)/integrity/orphan cleanup and paginated structured queries. No firmware bytes are stored; source images are never modified or deleted.
- Added executable similarity with inverted-index candidate retrieval and explicit evidence levels, and bounded function-level comparison (ELF/PE/TE symbol/export parsing, Capstone normalized instruction/structure features, constants/strings/callees/linear basic-block estimates, exact/normalized/plausible/ambiguous/only-old/only-new classes, imported Ghidra result comparison, cross-architecture metadata-only limits).
- Added component lineage/genealogy with release-date or observed-import-order timelines, component first/last observations and states, explicit user parent vs heuristic shared-content candidate relations (`inferredAncestry=false`); filesystem evolution (content/metadata/rename/move/link/permissions/hardlink/executable-library/package/bounded text diff/repackaging-only detection); SBOM component/package/version/evidence/conflict/declared-dependency evolution; source-to-binary provenance (seven classes over explicit local `firmwarescope.source-references.v1` metadata, basename-only path evidence, exact reproducible binary hash match boundary).
- Added structured research queries, deterministic typed knowledge graph with provenance/evidence classes/focus/filters/truncation, and metadata-only reproducible research dossiers (`firmwarescope.research-dossier.v1` in `firmwarescope.investigation-bundle.v1`, `bundleKind: research-dossier`) with validation/tamper/limitation checks, Markdown rendering and safe no-clobber write.
- Added CLI `corpus create|add|update|remove|list|show|summary|verify|rebuild|integrity|query`, `research query`, `similar`, `function-compare`, `lineage`, `fs-diff`, `sbom-diff`, `source-match`, `graph`, `dossier export|inspect`; extended CI CLI smoke coverage; fixed dossier notes-file error double-output path.
- Added QML *Research* page (`src/app/ResearchController.cpp`, `qml/pages/ResearchPage.qml`, `qml/Main.qml`) with Search, Similarity, Lineage, Files & SBOM, Provenance, Knowledge Graph (native `RelationshipGraphView`) and Dossier tabs, background `research` jobs with cancellation/stale-result rejection and open-in-workspace navigation; offscreen QML warning gate covers `researchCorpusWorkflow`.
- Added AI `corpus-v1` evaluation dataset (12 corpus/abstention/limitation cases), independent/combined dataset selection, deterministic negation-aware forbidden-assertion audit, explicit evidence `citation` and EN/RO prompt rules for exact citation copying/preserving limitations/reporting conflicts/abstention; preserved `benign-v4`. Local live loopback Ollama `gemma3:4b`: `benign-v4` 23/23 citation-correct, 19/23 factual-consistent, 0 unsupported, median 1,668 ms; `corpus-v1` 12/12 citation-correct, 8/12 factual-consistent, 0 unsupported, 0/2 abstention rubric matches, median 1,466 ms (local reports only; synthetic rubric, not semantic entailment). `llama-server` remains absent/mock-only.
- Local validation on untracked real inputs (never committed): 4-firmware corpus (ASUS 303/317, RAX40, OpenWrt) with 11,437 occurrences / 7,946 unique artifacts / 1,270 shared artifacts / 18,652 symbols / 72,673 strings / 81,584,128-byte DB; 50 exact-content similarity pairs; 22 component histories and 2 heuristic shared-content relations; filesystem/SBOM evolution, source provenance and graph/dossier results documented in `docs/research-workbench.md`. Real Ghidra 12.2/JDK 25 `[real]` tests: 2 cases / 153 assertions passed; 74/74 ASUS 303 ACPICA tables re-validated; UEFITool parity re-checked.
- Romanian catalog expanded to **4,761 messages complete (0 unfinished)** with generic translation-helper extraction/source-coverage gate and compiled `.qm`; machine-assisted translations need native-speaker review. Documentation updated (`README`, `docs/research-workbench.md`, architecture/security/limitations/testing/performance/AI/bundles/building/roadmap/implementation/checkpoint, packaging README).
- Local verification: Debug/Release CTest **109 passed + 1 skipped of 110** each; standalone Catch2 **104 cases / 7,607 assertions**; ASan+UBSan **107 passed + 1 skipped of 108**; TSan excluding documented `integration:tst_ai` **106 passed + 1 skipped of 107**; libFuzzer **47,256 runs / 21 s** (15 seeds) no findings; clang-format 18 clean; synthetic workload peak RSS **32.6/32.7/32.5 MiB** at 32/64/128 MiB; CPack `FirmwareScope-0.7.0-Linux-x86_64.tar.gz` **5,453,722 bytes** SHA-256 `996b34ea173f4a4121b66e408e0280b40f132396f312d686cba5b64076592ce6` with extracted `FirmwareScope 0.7.0`/`doctor --json` schema 4. Reproducible Release A/B hashes: `firmwareScope a5d378fbace8d72c9279ce5f95f024598ed618408a66327926c53ddac2486fb6`, `firmware_workload 1a1a4fc3b351a74d4a076c789a85963656858f56cd28fc8735ca29b3f4e4a5de` (A=B). Remote CI run [50413224896](https://github.com/Alexandru2984/firmwareScope/actions/runs/50413224896) on commit `8745e697097d625cc541e75f24efdec7b0fcb090` passed all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke); a subsequent docs-only evidence commit does not alter code/tests.


## [0.6.0] — 2026-12-18

- Added independent multi-format embedded firmware subsystem (`src/formats`) with structural probes/parsers for TRX, U-Boot uImage, FIT/FDT, SquashFS 4, CramFS, CPIO newc/CRC, ext2/3/4, UBI, UBIFS node metadata and gzip/XZ/LZMA-alone/Zstd wrappers, lazy content readers, derived provenance, bounded limits/cancellation and explicit malformed/unsupported reporting. CLI `formats`, `embedded`, `embedded-analyze`.
- Added safe bounded embedded filesystem extraction (`extract-embedded`, GUI action): `openat`/`O_NOFOLLOW`/`O_EXCL` traversal, no-clobber temp-dir publication, metadata-only symlinks/devices/FIFOs/sockets, verified in-tree hardlinks, non-executable files, sidecar metadata and cleanup on failure/cancel.
- Added embedded Linux analysis: ELF section/import/export/needed/build-ID/compiler metadata, opkg/dpkg/apk/os-release packages, config/startup/web references, certificates, present-vs-reference-only separation, kernel/BusyBox/init hints. New *Embedded & Filesystems* GUI page with lazy Hex navigation, filters, embedded component/conflict panel, extraction and embedded SBOM exports.
- Added OpenSSL-backed cryptographic verification (`src/security/CryptoVerification`): explicit local trust anchors only, all eight evidence states, X.509 self-signature/chain verification and attached/detached PKCS#7 verification, certificate-state counts, CLI `verify cert|pkcs7|image`, GUI Security Inventory trust-anchor action. No system CA store or runtime/Secure Boot inference; PE Authenticode content binding explicitly unsupported.
- Added normalized ELF/PE/TE executable comparison (`comparison/ExecutableCompare`, CLI `compare-exec`, JSON/HTML) with explicit change classes and heuristic limits.
- Added UEFI dependency/boot-stage analysis (`firmware/DependencyAnalysis`, CLI `deps`): depex aggregation, resolved/unresolved GUID references, static cycle detection, file-type-derived SEC/PEI/DXE/SMM/MM/other projection and relationship-graph projection.
- Added embedded component provenance/provenance links, consumer-package exclusion, explicit version conflict reporting, `component-diff`/`compareComponentInventories`, and SBOM evidence IDs/source paths/conflicts/provenance properties.
- Added metadata-only investigation bundles (`bundle export|inspect`, GUI Reports actions) with bounded schema validation/inspection, symlink-safe no-clobber write, evidence index and section truncation markers.
- Expanded deterministic benign AI evaluation dataset to 23 cases (`benign-v4`) covering embedded filesystems, present-vs-reference boundaries, cryptographic trust states, executable relocation, component conflicts, bundles and missing-evidence abstention. Live local Ollama `gemma3:4b`: 21/23 citation-correct, 18/23 factual-consistent, 0 unsupported assertions, median 1.396 s (local report only); `llama-server` remains absent/mock-verified only.
- Added real multi-module Ghidra 12.2/JDK 25 headless batch acceptance (two distinct benign ELF modules, concurrency 2, cache validation; 2 modules in 5,485 ms; 153 assertions across both real tests); older Ghidra/GUI launch boundaries unchanged.
- Added embedded/crypto/executable/dependency/component/bundle tests (92 Catch2 test cases, 98 CTest entries; GUI offscreen coverage for new workflows), fuzz harness embedded/dependency/executable coverage and corpus seeds; Romanian catalog expanded to 3,949/3,949 messages including new helpers/QML strings; CI dependencies updated for OpenSSL/zstd and CLI smoke coverage.
- Local validation: Debug/Release CTest 97 passed + 1 skipped of 98; ASan/UBSan 95+1 skipped of 96; TSan 94+1 skipped of 95 excluding `integration:tst_ai`; libFuzzer 56,480 runs/21 s; clang-format 120 files; reproducible Release hashes `firmwareScope a5b466d9…ba44f6`, `firmware_workload 66f7226a…ed2a`; real RAX40/OpenWrt/ASUS read-only validation; CPack archive details recorded in `docs/checkpoint.md`/`packaging/linux/README.md`. Remote CI run [50395346209](https://github.com/Alexandru2984/firmwareScope/actions/runs/50395346209) on commit `6f5b1a8707f1e123a76cb9c606316ee3f01ad003` passed all six jobs; prior code commit run 50392069622 on `28e5c8a` also passed all six.

All notable changes to FirmwareScope. Dates are UTC. Versions are pre-1.0 engineering milestones; no public release has been packaged yet.

## [0.5.0] — 2026-12-18

### ACPICA/AML workspace and semantic comparison
- Added shared POSIX `ProcessRunner` (`posix_spawn` process groups, bounded timeouts/cancellation) used by Ghidra and ACPICA tooling.
- Added optional official ACPICA `iasl` discovery/validation (`discoverIasl`, `--iasl`, `FIRMWARESCOPE_IASL`, managed app-data/PATH fallback), isolated temp-dir disassembly of hostile AML, bounded ASL parsing into namespace objects (methods/devices/fields/power/security references), cross-references and explicit `acpica-iasl` / `internal-heuristic` / `acpica-iasl+fallback` provenance. Added `acpi <image> [--iasl PATH] [--no-iasl] [--json]`, asynchronous GUI tabs (Fields/ASL/Namespace/References) and never-executed plain-text ASL rendering.
- Real ASUS 303 validation with official ACPICA iasl 20261217: 74/74 ACPI tables disassembled (`usedExternal=true`, 0 fallback), bounded at 12,000 objects and 60,000 cross-references (explicit truncation); 819,009 AML bytes; 256 power and 256 security-related objects in the bounded model.
- Added semantic firmware comparison (`src/comparison/SemanticCompare`): explicit change classes (added, removed, moved-unchanged, recompressed-equivalent, metadata-only, structural change, potential functional change), executable metadata/import/export diffs, dependency-expression diffs, AMD directory raw diffs, ACPI table/header/payload/method + power-object comparison, structured UI panel/filter/navigation and deterministic JSON/HTML exports, strict non-equivalence/non-vulnerability limits. Real ASUS 303→317: 1,178 classified entries (39 added, 14 removed, 21 recompressed-equivalent, 92 metadata-only, 2 structural, 1,113 potential-functional requiring investigation); 73/74 ACPI tables modified, 1 unchanged, methods +25/-3; 2 AMD directory changes; 0 dependency-expression or executable import/export changes.

### UEFI security inventory and third-party components/SBOM
- Added read-only UEFI security inventory (`src/security/SecurityInventory`): bounded payload scan (4,096 payloads / 96 MiB), EFI_SIGNATURE_LIST parser, minimal DER X.509 metadata parser (no signature/trust verification), certificate-table/capsule/FMP/ACPI TPM and security-reference detection, explicit zero verified/trusted/runtime-verified counters, CLI `security` and GUI page/filter/navigation/assistant scope. Real ASUS 303: 426 items (11 signature lists, 10 DER-parsed certificates, 74 secure-boot references, 10 TPM, 13 update/capsule, 10 rollback, 3 executable certificate-table, 128 security-named modules, 167 ACPI references; verified/trusted/runtime = 0/0/0).
- Added offline component inventory/SBOM (`src/component/ComponentInventory`, bundled versioned `resources/component-db/reference-v1.json 2026.12.18-v1`): bounded node-payload/raw string evidence with provenance, module/section name evidence, executable import/export symbol corroboration, explicit version extraction, unknown license notices, optional user reference/advisory DB imports, advisory version-match states (`potential`/`confirmed_version_match` only, never vulnerability confirmation), SPDX 2.3 / CycloneDX 1.5 exports with internal structure validators, CLI `sbom`, GUI page/filter/SBOM export actions. Real ASUS 303 produced 2 external-reference findings (AMD and Microsoft references; 0 confirmed present, 0 probable, 0 advisory matches) and validated SPDX 2.3 (3,680 bytes)/CycloneDX 1.5 (5,315 bytes) exports; no version/vendor/CVE/license conclusion is invented.

### Multi-project tabs and complete Ghidra batch GUI orchestration
- Refactored controller around up to 8 simultaneous independent project sessions (separate SQLite stores, document ownership, per-session status, jobs keyed by document, independent chat/bookmarks/notes/knowledge), project tab strip UI, session switching/restoration, and cross-project indexed knowledge search with hit navigation. Images remain available as unassigned documents when a project tab closes; per-document project operations use the owning session store.
- Completed GUI orchestration for multi-module Ghidra batches: per-module selection list with result states, persistent batch profiles, bounded concurrency 1–4, pause/resume/cancel/retry-failed, per-item cached/done/failed/unsupported/cancelled states, application-owned cache invalidation (selected/all), project cleanup, searchable session history, and project analysis-history records. Added fake-headless GUI batch workflow test and multi-project search/switch GUI test.

### Relationship graph, reports, AI evaluation and localization
- Extended bounded relationship graph with AML namespace objects/cross-reference edges, security inventory groups/items/evidence links, component findings/advisory indicators, and Ghidra import artifacts with provenance; added unit coverage for all new node/edge kinds and explicit unverified security flags.
- Integrated 0.5 AML/security/component evidence into deterministic reports (text/JSON/HTML; internal heuristic AML in reproducible reports), assistant contexts (ACPI/AML, security inventory, components/advisories, semantic comparison, summary counts), and CLI/JSON outputs.
- Expanded benign synthetic AI evaluation dataset to 15 cases/`benign-v3` covering security inventory, TPM, component version/advisory, AML, semantic comparison, derived-stream offsets and Romanian security; strengthened citation/scope/uncertainty prompts. Live local Ollama `gemma3:4b` evaluation: 14/15 citation-correct, 14/15 factual-consistent, 0 unsupported assertions, median 1.47 s. `llama-server` is still absent locally; llama.cpp paths remain mock-verified only.
- Romanian catalog updated to **3,201/3,201 messages** (0 unfinished) including new helper-context extraction (`trComp`/`trSec`/`trSem`/`trAml`); placeholder/newline validation and untranslated-source gate pass. Translations are machine-assisted/drafted and need native review.

### Verification and release
- Local Debug CTest 71 passed + 1 skipped out of 72, Release 71 passed + 1 skipped out of 72 (real Ghidra gate skipped without env), GUI 12/12, ASan/UBSan 69 passed + 1 skipped out of 70, local TSan 68 passed + 1 skipped out of 69 excluding only `integration:tst_ai`; real Ghidra 12.2/JDK 25 acceptance **96 assertions passed**; fuzz smoke **64,300 runs/21 s** no findings; clang-format 18 clean on 100 C++/header files.
- Synthetic repeated warm campaign (32/64/128/256/512 MiB, 3 repeats + 1 warmup): peak RSS **32.0–32.2 MiB**, parse median 26–31 ms, search 15–231 ms, raw compare 5–86 ms, structural compare 480–7,080 ms; FD 5→5; DB growth 225,280 B. Real ASUS 303 read-only benchmark: hash 129 ms, parse 233 ms, ACPI 73 ms, exec 1 ms, total 451 ms, peak RSS **96.8 MiB**, 809 files/74 tables/599 executables.
- Reproducible Release hashes: `firmwareScope d47c3380...cf2ff`, `firmware_workload 989acf79...038d9`; CPack `FirmwareScope-0.5.0-Linux-x86_64.tar.gz` built and checksum-verified locally (archive size/SHA-256 recorded in `docs/checkpoint.md`), extracted binary reports `FirmwareScope 0.5.0` and `doctor --json` ok/schema 4. Remote CI run [50371016439](https://github.com/Alexandru2984/firmwareScope/actions/runs/50371016439) on `fc9b383` passed all six jobs.

## [0.4.0] — 2026-12-18

### Nested structure evidence and relationship graph
- Added `scanAcpiInFirmware` bounded discovery over decoded/derived streams with provenance, logical/physical offsets and heuristic static AML metadata (never executed/decompiled); UI/CLI/reports/AI evidence updated. Real ASUS 303/317 now surface 74 derived ACPI tables each (matching UEFITool candidate counts) plus 599/602 validated executables and 74/74 table provenance.
- Updated AMD directory parsing to documented common/version-dependent header layout and Fletcher32 checksum with raw observations only, explicit truncation/bounds warnings; synthetic regression fixture updated.
- Added progressive bounded relationship graph (`firmwarescope.relationship-graph.v1`) with firmware/file/compression/GUID/import/export/Ghidra/ACPI/revision/annotation edges, confirmed vs inferred/tool confidence, truncation markers, native painted zoom/pan/selection view, search/filter, evidence navigation and accessible textual node list.

### Ghidra workflows and managed tools
- Added `runGhidraBatch` bounded concurrency 1–4, explicit 512-item cap, profiles, cache keys/invalidation (`invalidateGhidraCache`/`clearGhidraCache`), pause gate, cancellation and per-item cached/done/failed/cancelled/unsupported states with fake-headless tests.
- Added managed user-space tool location/registry (`src/tools/ToolManager`), manifest/recorded SHA-256 verification, missing/modified/incompatible/unmanaged detection, Settings panel and `doctor --json` output. Portable Ghidra installer writes manifest/registry and preserves existing valid entries with updated offline self-test. Real-Ghidra acceptance is now an explicit CTest gate with `SKIP_RETURN_CODE=77` (Skipped, never Passed, without env).

### AI quality, lifecycle integrity and performance
- Added deterministic benign synthetic AI evaluation dataset/rubric/report (`firmwarescope.ai-evaluation.v1`), module/cross-module/revision summary scopes, multi-turn retention checks and optional live Ollama/llama.cpp evaluation gates. Live local Ollama `gemma3:4b` evaluation measured 5/7 citation-correct, 5/7 factual-consistent, 1 unsupported assertion, median 2.14 s (local report only).
- Replaced direct input mapping with immutable unlinked snapshots, `O_NOFOLLOW`/regular-file validation, source identity-drift reporting, configurable eviction strategies (`off`/`adaptive`/`aggressive`) and `residentBytes`; added 59-assertion lifecycle fault-injection test (modify/truncate/rename/replace/delete/concurrent readers/special files/symlinks/permissions).
- Extended workload harness/runner: repeated runs with median/min/max/mean/p90/p95, warmups, warm/cold matrix, CPU/fault/IO/heap/residency/FD/DB metrics, cancellation checks, eviction trade-off matrix and read-only real-image benchmark. Repeated warm/cold synthetic 32/64/128 MiB campaign and real ASUS 303 benchmark completed; cold tmpfs vendor limitation documented.

### Workspace, localization, CI and docs
- Added session timeline, recent knowledge searches + saved queries UI/apply/remove, filterable bounded job history, bounded report preview, named local layout presets, F1 shortcut reference and managed-tools panel; added `docs/accessibility.md` manual desktop checklist.
- Completed Romanian catalog to **2,657/2,657 translated (0 unfinished)** covering QML and helper-context C++ strings with placeholder/newline validation; localization CTest now also fails on untranslated source strings absent from the catalog.
- Version 0.4.0, CI workload validation updated to campaign schema, docs (README, architecture, formats, AI, Ghidra, performance, security, limitations, testing, roadmap, checkpoint, accessibility, packaging) updated honestly with verified/unverified items.

## [0.3.0] — 2026-12-18

### Real Ghidra 12.2 validation
- Official Ghidra 12.2 archive (`2c2cd776...a7be67`, Apache-2.0) and Temurin JDK 25 archive (`760f91b2...5a62c0`) verified/extracted outside repository; Java policy extended to Ghidra 12.x → Java 25+; JAVA_HOME/portable JDK discovery; app-owned runtime HOME/XDG/cache/config/tmp/`JAVA_TOOL_OPTIONS` isolation.
- Fixed packaged script against real Ghidra 12.2 APIs (entry point, basic-block bounds, labels reflection, entry-symbol fallback) and duplicate-name function self-comparison; added benign compiled ELF/MinGW PE fixtures and opt-in real acceptance test (96 assertions, skips cleanly without env). Real 10.4/11.x execution remains unverified.

### Real ASUS firmware validation and parser fixes
- Official ASUS ROG Strix G16 G614FM 303/317 EZ Flash ZIP SHA-256 matched official metadata; images validated read-only locally without committing/redistributing vendor bytes.
- Fixed capsule `CapsuleImageSize` semantics (includes header), vendor capsule bounded embedded-FV scan, raw FREEFORM non-section payloads, exact RAW-file section stream parsing, and LZMA ratio budget over complete compressed input. Added AMD ZLIB GUID-defined section decoding (strict 256-byte compressed-size header + bounded zlib), GuidDatabase entry and synthetic regression tests.
- 303/317 parse: 8 FVs; 809/812 files; 2,688/2,698 sections; 53 decoded streams each; 0 warnings/unsupported; 40.8/41.2 MB decompressed. UEFITool NE A78 exact parity for volumes/files/sections/GUID multiset/section types; LIEF 1.0.0 cross-check parsed 393 dumped PE files; executable discovery cap raised to 1024 (599/602 validated). Structural comparison 798 files: 14 added, 11 removed, 1,152 content-changed, 1 metadata change, 1,178 entries; deterministic local JSON/HTML reports. Raw ACPI scanner found 0 tables because vendor tables are nested in decompressed/vendor payloads (documented boundary).

### AI evidence workspace
- Evidence objects carry `evidence_type` and `confidence`; bundles track previews/types/confidences; prompts require Confirmed facts / Tool interpretations / Hypotheses separation. Added `module` scope and `module:`/Ghidra function/string/signature evidence navigation; evidence-link tooltips show type/confidence/preview.
- Deterministic evidence budgeting now trims trailing content to fit exact JSON budget. Live Ollama `gemma3:4b` basic + typed semantic acceptance passed (10 tests; semantic 120 tokens/~1.67 s, valid citation, hostile override ignored, labeled facts/interpretations). llama.cpp remains mock-only.

### Large-file memory and benchmarks
- Added `ByteSource::releaseRange` and `FileByteSource::madvise(MADV_DONTNEED)` page eviction with 64 KiB fault-around guard band; parser releases processed file ranges; hash/search/raw-resync/structural hashing release consumed pages. Added stage peak metrics and cold-cache workload option (`FS_WORKLOAD_DROP_CACHE=1`, `run_workloads.py --cold`).
- Warm 32/64/128/256/512 MiB workloads: peak RSS **31.3/31.3/31.4/31.6/31.5 MiB** (from 92.9/156.5/284.4/540.3/1,052.4 MiB); structural 470/894/1,704/3,365/6,627 ms; FDs 5→5; DB growth 225,280 B. Cold ext4 32/128/512 MiB peak RSS 31.3/31.2/31.4 MiB with disk-cold parse/search/raw latency.

### Project workflows schema v4
- Transactional v1/v2/v3→v4 migration adds artifact version history (auto-recorded on image add), bounded analysis cache (get/put/remove/stats/prune limits), comparison history (auto-recorded from GUI compares), and reusable JSON profiles. Added consistent `VACUUM INTO` backup, validated new-path restore with cleanup, GUI backup/restore/prune actions, manifest v2 export/import preserving profiles/versions/comparisons while excluding bytes/cache/AI history (v1 import compatible).

### Verification/docs
- Version 0.3.0; Debug/Release CTest 61/61 (real Ghidra skipped; separately 96 assertions); GUI 11; AI live 10; ASan/UBSan 59/59; local TSan 58/58 excluding `integration:tst_ai`; libFuzzer 75,950 runs/21 s with 11 seeds no findings; clang-format 79 files clean; reproducible hashes `firmwareScope 51bf36a0...8ab2`, `firmware_workload 377d940b...7983`. Docs/README/checkpoint/testing/performance/formats/Ghidra/AI/limitations/roadmap/architecture/building/security/third-party/AppStream default updated.
- Known unverified: real `llama-server`, Ghidra 10.4/11.x real compile, interactive GUI/physical desktop, vendor capsule signature authenticity, nested vendor ACPI parsing, new Romanian translations, license/AppStream publication.

## [0.2.0] — 2026-12-18

### Ghidra integration and portable setup
- App-data/env/common Ghidra discovery with explicit-directory no-fallback; validated Ghidra 10.4+ minimum and release-dependent Java requirements (10.x Java 17+, 11.x Java 21+) with clear compatibility errors.
- Isolated project listing and safe removal; artifact hash + Ghidra version + analysis parameters/timeout/script hash cache with atomic metadata/export validation, cache hits, parameter bypass and tamper rejection.
- Explicit address mapping status (`mapped`/`unmapped`/`ambiguous`/`virtual-tail`) including overlapping-section ambiguity detection; searchable function/symbol explorers, symbol details, Ghidra function/symbol hex navigation and executable tree navigation.
- Optional user-approved portable Ghidra installer helper (official HTTPS host + SHA-256, explicit download approval, safe traversal/symlink-rejecting extraction, no sudo/overwrite) with offline self-tests. Real Ghidra remains unverified because none is installed.

### Advanced structure explorer
- Bounded `StructureScanner`: Intel flash descriptor/FLREG regions with bounds/clamping/unsupported states; validated Intel microcode (version/alignment/size/checksum, corrupt-candidate reporting, 64 MiB/256-entry cap); conservative `$PSP`/`$PS2` AMD directory recognition with raw-entry observation/probable confidence; chunked pointer-based scan.
- Evidence-based module roles (PEI/DXE/SMM/MM/combined) derived only from FFS file types, exposed in tree/CLI/inspector; CLI `inspect` outputs structures/module roles.

### Knowledge/evidence system
- SQLite schema v3 migration: indexed `knowledge` entities with unique `(image_sha,kind,stable_key)`, bounded JSON/search-text storage, transactional batch upsert, literal-escaped unified paginated search, kind counts, analysis history and image-scoped clear; no binary payload storage.
- Bounded knowledge builder for artifacts, volumes/capsules/modules/sections, strings, architectures, findings and Ghidra functions/symbols/xrefs with stable navigation targets; automatic incremental indexing after project-linked load/add/strings/Ghidra updates.
- New Knowledge Explorer page with query/kind filters, paging, counts, empty/error states and navigation to tree nodes, findings, hex offsets, executable records and imported Ghidra functions/symbols.

### Local AI assistant
- Deterministic bounded pre-generation evidence retrieval (`Retrieval.cpp`) over prepared candidate sections with stable ranking/tie-breaks, omitted/truncated tracking and hostile-text safety.
- Structured `locator`/`address`/`artifact_sha256` evidence fields, split finding evidence sections, scope aliases (`module`/`metadata`/`diff`/`function`/`decompiler`/`security`) and comparison evidence summaries.
- Expanded hostile/loopback/settings/context-budget tests; optional live semantic acceptance test against local Ollama `gemma3:4b` passed with valid citation and hostile-instruction resistance. `llama-server` remains mock-only.

### Advanced comparison
- `compareRevisions` with exact unique string-set deltas (bounded samples), structural category/executable/relocation/padding/compression counts and optional Ghidra function comparison; methodology v3.
- Deterministic JSON `firmwarescope.comparison-report.v2` and self-contained HTML exports including evidence summary, string samples, function confidence/details and limitations; evidence summary and side-by-side structural hex excerpts in Compare workspace.
- Independent synthetic revision tests and identity/symmetry/accounting property tests; no semantic equivalence from hashes alone.

### Performance/scalability
- Removed full-image QByteArray copies from hashing, skipped unnecessary whole-FV/duplicate-free section pre-hashing, chunked structure scanning. Final 32/64/128/256/512 MiB workloads: peak RSS 92.9/156.5/284.4/540.3/1,052.4 MiB (128 MiB baseline 408.1→284.4 MiB, −30.3%); heaptrack 8.03 MiB peak heap at 32 MiB; FDs 5→5; DB growth 172,032 B with schema v3.

### UI, localization, robustness, distribution
- Persisted/bounded resizable sidebar/inspector/dock, keyboard shortcuts, Explorer tree context menu, Knowledge workspace, symbol explorer filters/navigation, removed hardcoded UI version; QML warning gate and 1.5× scale pass.
- Localization catalog expanded to 1,632/1,632 finished Romanian messages (machine-assisted, placeholders/newlines validated).
- Fixed Catch2 worker-thread test race found by TSan; Ghidra lifecycle test passes local GCC 15 TSan and is included locally, while CI GCC 13 libtsan hits an unsupported fork/exec runtime CHECK in QProcess so CI TSan excludes it (documented); `tst_ai` QtNetwork/GLib framework TSan reports investigated/documented. Added property/random hostile-input, source immutability, concurrency/cancellation, no-export process, AI hostile, schema migration/rollback and layout/Ghidra mock GUI tests.
- Fuzzing expanded to 11 seeds with structure scan (86,003 runs/21 s no findings); clang-format 18 clean for 78 files; reproducible Release hashes verified.
- Added `firmwareScope doctor [--json]`, relocatable install CTest, optional license-gated AppStream generator/tests, CPack `0.2.0` archive + verified SHA-256, offline portable-Ghidra installer tests, and updated all docs/packaging guides.

### Not verified / blockers
- Real Ghidra execution/script compilation/API compatibility (not installed; no download without explicit approval).
- Real ASUS ROG Strix G16 G614FM 303/317 firmware validation (no supplied images).
- Real llama.cpp server (not installed); live Ollama verified.
- Project/metadata license selection, AppStream publication, signing/redistribution.
- Physical desktop/screen-reader testing and TSan `tst_ai` framework reports.

## [0.1.0] — 2026-12-17

### Foundation and core engine
- C++23/CMake/Ninja project scaffold, binary `ByteSource` layer (read-only mmap, vector, checked slice), checked arithmetic/endian readers, GUID mixed-endian handling, SHA-256/SHA-1/MD5, evidence-based format detection.
- Defensive UEFI FV/FFS/section parser with block maps, checksums, extended/large headers, nested sections, bounded depth/node/decompression limits, derived-stream provenance, FMP/generic capsule headers and free-space handling.
- liblzma GUID-defined LZMA decoding with output/ratio/global/memory limits and cancellation; unsupported standard/Tiano/unknown processing kept explicit.
- DXE/MM dependency-expression parser and static GUID graph; PEI grammar declared unsupported.

### Analysis and workspaces
- Native Qt Quick/QML application shell, 15 workspaces (Overview, Firmware Explorer, Hex Viewer, Binary Compare, Executables, Disassembly, ACPI Explorer, Dependency Graph, Entropy, Strings, Security Review, Reports, Ghidra, Assistant, Settings), tabbed images, inspector, jobs/messages/findings dock, dark/light/system themes.
- Lazy flat-visible firmware tree with search/type/problem/bookmark filters, bounded expand, parent navigation, bookmarks, project notes.
- Virtualized native-painted hex viewer with configurable rows/grouping, mouse/keyboard selection, highlights, search hits, data inspector, copy actions.
- Raw comparison with bounded rolling-hash resynchronization; structural UEFI comparison with duplicate GUID pairing, section refinement, moves and JSON/CSV/HTML export.
- Static PE32/PE32+/TE/ELF inspection; Capstone x86-16/32/64, ARM, Thumb, AArch64 bounded linear disassembly; hex jump from instructions.
- ACPI recognition/checksums and FADT/MADT/MCFG/SRAT/SLIT/HPET/DMAR summaries.
- Entropy chart, ASCII/UTF-8/UTF-16LE/BE strings, signature scan, byte statistics/duplicate blocks.
- Evidence-based security review with severity/confidence/spec references and explicit limitations.

### Persistence, extraction and reports
- SQLite project store with v1→v2 migration, SHA-256 image references, missing/modified verification, verified relinking, bookmarks, notes, user GUID labels, saved searches, export history, opt-in AI history, manifest export/import with rollback/bounds/no-overwrite.
- Safe extraction (sanitize names, reject traversal/symlink destination, exclusive temp + `linkat` no-clobber, cancellation cleanup).
- JSON/CSV/HTML/TXT/PDF reports with escaping, formula protection, provenance, limitations and atomic no-overwrite publication (`--force` opt-in in CLI).
- Headless CLI with `inspect/hash/strings/entropy/validate/compare/report`, stable JSON schemas, documented exit codes and no GUI initialization.

### Optional integrations
- Optional Ghidra adapter: discovery, Java/headless validation, isolated app-owned projects, packaged trusted export script, timeout/cancel process management, structured JSON import, address/file-offset mapping, function views and analysis comparison; verified with mock headless lifecycle only.
- Local AI assistant: loopback-only Ollama/llama.cpp clients, redirect refusal/proxy disable, streaming/non-streaming, model listing, bounded JSON evidence bundles with prompt-injection containment, `[ev:id]` citation validation/navigation, opt-in project persistence; verified with mock servers and one live local Ollama (`gemma3:4b`) request.

### Quality
- Catch2 30 tests / 2,024 assertions; Qt Test GUI 10 passed; Qt Test AI/network 8 passed + optional live test; CTest 32/32 Debug and Release; ASan/UBSan headless 31/31 passed.
- English/Romanian translation catalog (163 translated high-value messages) with dynamic QML reload.
- GitHub Actions CI (hygiene, debug + CLI smoke, release, sanitizers, bounded Clang libFuzzer smoke), CMake presets, synthetic fixtures, fuzz harness, documentation set.
- Performance measurements recorded for 16/64/256 MiB synthetic firmware; string-memory defaults reduced after measurement.
- GitHub Actions CI run 50144295884 succeeded across hygiene, Qt 6.4.2 debug build/tests/CLI smoke, release build/tests, ASan/UBSan tests and bounded Clang libFuzzer smoke.

## [0.1.0] — engineering follow-up 2026-12-18

### Verified follow-up milestones
- Ghidra adapter hardening: explicit installation-directory validation, missing/non-executable launcher tests, export SHA-256 provenance/mismatch rejection, generator validation, sections/entry-point/program metadata import with file-offset mapping, bounded timeout termination and pre-cancel no-project checks. Real Ghidra remains unavailable/unverified.
- Bounded UEFI standard (version 1) and Tiano (version 2) decoding adapted from EDK2 BaseUefiDecompressLib (BSD-2-Clause-Patent, `third_party/edk2/`), with checked Huffman tables/traversal, input/output/ratio/time limits, cancellation, known-answer vectors, malformed/trailing tests and fuzz-harness coverage.
- Static executable analysis enrichment: parseStatus (`unrecognized`/`malformed`/`unsupported`/`valid`), PE linker/COFF/DLL characteristics/alignments/checksum status/import hints/export forwarders/relocation type histograms, ELF OS ABI/flags/program segments/relocation sections. Pinned LIEF 0.16.4 candidate evaluated (absent locally) and documented in `docs/executable-analysis.md`.
- Semantic comparison: duplicate FV content-first pairing, recursive nested/decoded section matching, padding-only/compression-only/relocation-metadata classifications with flags/stable keys, deterministic JSON/CSV/HTML exports (no wall-clock timestamp) and tree/hex evidence navigation.
- Local AI: editable request timeout (1,000–600,000 ms) in Settings/controller, artifact SHA-256 context metadata, stronger EN/RO grounding/uncertainty prompts, model-list HTTP/redirect/JSON error states and preserved partial streamed text on cancellation; mock suite plus live Ollama `gemma3:4b` request passed.
- UX/localization: complete Romanian catalog (1,471 messages, 0 unfinished; placeholder/newline CTest check), tree auto-scroll and keyboard navigation, accessible button roles/tab focus/Enter/Space, transient-parent dialog helpers, high-DPI pass-through rounding and 1024×680 minimum, manifest export history, job percent/error colors; offscreen GUI pass at 1.0 and 1.5 scale.
- Reliability: repeatable `firmware_workload` + `run_workloads.py` harness for 32/64/128 MiB workloads (parse/search/raw/structural/RSS/FD/SQLite growth), 32 MiB GUI responsiveness test, malformed-project and interrupted-write/cancellation tests, ASan/UBSan 35/35, TSan 33/33 subset, 60,124-run local fuzz smoke with 9-seed corpus generator, clang-format 18 enforcement, reproducible Release binaries.
- Linux distribution metadata: desktop entry, original SVG icon, CPack TGZ archive + SHA-256 checksum, install rules/docs/EDK2 notice, dependency/optional-tool/manual-acceptance guide in `packaging/linux/`. No publication, signing, license decision or AppStream metadata.
- CI expanded with clang-format, workloads, reproducible build comparison, TSan and corpus fuzz steps.
- GitHub Actions run 50303461592 succeeded on all six jobs for code commit b092a7d.

### Not implemented / not verified
- Real Ghidra execution and script compilation against Ghidra APIs (Ghidra not installed locally).
- Real llama.cpp server (mock only); real Ollama verified with bounded live request.
- LZMA-F86 decoding; AML decoding; signature verification; LIEF integration; real vendor firmware validation (no ASUS 303/317 images supplied).
- Windows/macOS ports, project license selection, AppStream metadata, signing/publication.
