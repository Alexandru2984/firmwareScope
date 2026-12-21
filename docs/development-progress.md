# Development Progress — FirmwareScope 1.6.0-dev

Working increment on the dedicated `development/1.6.0` branch created from the validated
`development/1.5.0` baseline after finalized 1.5.0-dev checkpoints (`30a0890`/`9f6d35e`),
preserving immutable `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` (`cf546be`),
`development/1.3.0` (`f4dfb36`) and all prior behavior; `development/1.5.0` preserves the 1.5.0
baseline and previously pushed `development/1.4.0` was left unchanged. Version/display `1.6.0-dev`;
no 1.6.0 tag, publication, signing or `main` promotion.

## Implemented in the 1.6.0-dev increment

- Structured read-only UEFI/BIOS intelligence (`UefiIntelligence`) with volumes, FFS modules,
  sections, PE/TE linkage, Depex dependency metadata, boot-stage projection, validated vendor
  structures, payload selection and optional snapshot `uefi` JSON; snapshot engine v2 with
  v1/v2 stored-analysis compatibility and additive optional metadata fields.
- Optional isolated Ghidra intelligence (`GhidraIntelligence`) over hash-verified UEFI PE32/PE32+
  payloads with environment diagnostics, architecture checks, graceful TE/unsupported/unavailable/
  incompatible states, timeouts/cancellation/cache, store persistence and interpretation-separated
  provenance.
- Forensic investigation workspace (`FirmwareForensics`, SQLite schema v2 additive migration):
  immutable verified evidence identities, mutable annotations/tags/classifications, parsed-metadata-
  only/analyst-date-separated timeline and deterministic JSON/HTML reports separating analytical
  digest, mutable annotations and volatile execution metadata.
- Semantic differential analysis (`FirmwareSemanticDiff`) and conservative review rules
  (`FSI-UEFI-001`, `FSI-SEM-001..007`) with structural/potential-regression/uncertain
  classifications and explicit non-claiming limitations.
- Bounded deterministic relationship graph intelligence (`IntelligenceGraph`) with filters,
  DOT/JSON export and native QML RelationshipGraphView integration.
- Expanded `intel` CLI, native QML tabs (UEFI Modules, Ghidra RE, Forensics, Relationship Graph,
  semantic comparison view), async jobs/cancellation, unit/CLI/GUI/fuzz tests, screenshots,
  localization catalog **10,270 complete messages, 0 unfinished** (machine-assisted; native review
  pending) and English documentation.
- Continuation milestone (`004ea2e`): bounded Android boot image v0-v4 and Android sparse image
  probing/parsing/structured models, recursive component analysis and checked sparse expansion with
  CRC-32 chunk/header verification; embedded-research/CLI/fuzz integration; conservative
  evidence-backed `FSI-BOOT-001..003` boot-cmdline rules (ruleset `1.6.0-builtin-3`); bounded
  evenly-sampled binary/section entropy metadata with JSON/report/QML display; content-hash reuse
  of parsed ELF/binary metadata preserving path/provenance; duplicate-ELF workload benchmark
  (`tools/run_intelligence_workload.py`) and docs.
- Continuation milestone (`bd7e07c`): corrected big-endian kernel-CRC UBI volume/LEB mapping and
  added bounded read-only UBIFS filesystem parsing (`src/formats/Ubifs.cpp`: metadata/data CRC
  checks, inode/dentry tree, hardlinks/symlinks/devices, unsafe-name/cycle containment, lazy
  none/LZO1X/raw-deflate/zstd block decoding) with safe extraction, Linux analysis/security
  findings, support-matrix, CLI acceptance and fuzz-hook integration; 105 new Romanian catalog
  messages.

## Local verification (1.6.0-dev, current head `bd7e07c`)

- Debug and Release CTest **211 passed + 1 skipped of 212** (only opt-in real Ghidra).
- Catch2 Debug/Release **193 cases / 13,317 assertions**; `tests/unit/test_uefi_forensics.cpp`
  covers structured UEFI, semantic differential/security checks, forensics/timeline/report/store
  migration, bounded graph/filter/DOT and fake-headless Ghidra orchestration/states/hash drift;
  `test_android_boot.cpp` covers Android v0-v4 boot/sparse parsing, checksums, bounds, recursive
  CPIO/gzip ramdisk and `FSI-BOOT-001..003`; `test_binary_dedupe.cpp` covers content-hash reuse,
  read/budget semantics and bounded ELF/PE entropy metadata; `test_embedded.cpp` adds UBI/UBIFS
  parsing/malformed/cycle/CRC/compression/bomb/header/extraction coverage (real mtd-utils-generated
  local check recorded in docs).
- ASan+UBSan **208 passed + 1 skipped of 209**; TSan **207 passed + 1 skipped of 208** excluding
  the documented pre-existing `integration:tst_ai` TSan failure.
- Qt 6.10 local GUI **22/22**; Qt 6.4.2 container GUI **22/22**; screenshots **144 captures, 0
  failed, 0 QML warnings** (including UEFI Modules, Ghidra RE, Forensics and Relationship Graph at
  four viewports/scales).
- Fuzz 10 s runs 0 findings (1,950 runs/675 MB + 1,760 runs/690 MB, including Android and synthetic
  valid-CRC UBIFS/LZO/zlib/zstd hooks); CLI acceptance `ok=true` with UEFI/semantic/graph/forensics/Ghidra states/Android
  formats/UBIFS-UBI fixtures/0 scratch leftovers; reproducible archive A/B byte-identical
  **11,286,518 B** SHA-256 `1aaa50b9969f493d876adea14d8f0dc41b58c89ff473d6d4d903f9df3e5446ed`;
  packaged smoke/intelligence acceptance `ok=true`; `.artifacts/scratch` **0 B** after cleanup.
- Last recorded GitHub Actions CI run `50891181076` on earlier implementation head `7bfbfc2`
  (reachable on `development/1.6.0`): all 6 jobs success (`hygiene`, `linux-debug`,
  `linux-release`, `sanitizers`, `tsan`, `fuzz-smoke`); `.artifacts/1.6.0-dev/ci-run-50891181076.json`.
  Current head `bd7e07c` is locally validated above; no new CI result is claimed.

# Development Progress — FirmwareScope 1.5.0-dev

Working increment on the existing `development/1.4.0` branch after finalized 1.4.0 checkpoint
`5401c2e` (which built on verified `development/1.3.0`/`f4dfb36`); immutable
`main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` (`cf546be`) and `development/1.3.0` preserved.
Version/display: `1.5.0-dev`; no tag/publication/main promotion.

## Implemented in the 1.5.0-dev increment

- Modular `src/intelligence/` evidence-driven static intelligence pipeline: immutable project-local
  disk-backed snapshot ingestion, format/entropy/recursive embedded + optional UEFI structural
  inspection, component inventory/advisory correlation, binary intelligence/hardening indicators,
  extensible static security rules, deterministic comparison, JSON/HTML reports, validated SPDX/
  CycloneDX SBOM, SQLite schema-v1 history/cache with digest verification and safe owned scratch
  lifecycle/stale recovery.
- Native QML Firmware Intelligence workspace (Dashboard, Explorer & safe previews, Findings filters/
  evidence detail, Comparison, Jobs & Reports), async progress/cancel, `firmwareScope intel ...`
  CLI and Main navigation/screenshot integration.
- Unit/CLI end-to-end/GUI/fuzz tests added; existing 1.4.0 functionality preserved.
- English documentation updated (`docs/firmware-intelligence.md`, qualification/checkpoint/limits/
  security/testing/building/cli/architecture/user-guide/performance); Romanian catalog extended to
  9,470 complete messages, 0 unfinished (machine-assisted; native review pending).
- Local verification: Debug/Release CTest 193 passed + 1 skipped of 194; Catch2 175 cases / 12,390
  assertions; ASan+UBSan 190 passed + 1 skipped of 191; Qt 6.4.2 GUI 22/22; 128 screenshots with 0
  QML warnings; CLI acceptance ok; 10 s fuzz 0 findings; reproducible archive byte-identical A/B;
  packaged smoke/intelligence acceptance ok; project-local scratch 0 B after cleanup.

# Development Progress — FirmwareScope 1.4.0-dev

Branch: `development/1.4.0` (created from verified `development/1.3.0` at `f4dfb36`; immutable
`main`/`1.0.0-rc.3` at `11e605b`, `development/1.2.0` at `cf546be`, `development/1.3.0` preserved).
Version/display: `1.4.0-dev`.

## Implemented in the 1.4.0-dev working increment

- Capability-driven architecture registry for X64/IA32/AArch64/RISC-V separating static format support,
  artifact validation, compiler availability, build-backend support/readiness, emulator/firmware
  availability, virtual platform readiness and recorded actual build/runtime verification.
- Virtual platform registry with matching trusted firmware/missing-prerequisite reporting and isolation
  metadata; x86-64 Q35/trusted system OVMF locally available, other architectures explicit unavailable.
- EDK II readiness diagnostics and controlled upstream `registered_edk2_tree` backend integration with
  fixed structured invocation/staging/manifest; real upstream build acceptance pending locally (no
  verified EDK II tree/BaseTools/nasm/iasl); freestanding X64 backend preserved without silent substitution.
- Build manifest v2 additive fields, architecture-qualified profiles, validation architecture/platform
  preflight and short single-use QMP socket handling for deep workspaces.
- Development schema v3 additive migration and persistent bounded build/validation matrices with
  ready/unavailable/unsupported planning, concurrency 1–4, cancellation/failure isolation, labelled safe
  cache provenance and cross-architecture static/validation comparison.
- Metadata-only corpus/case integration for matrices; native Architecture Explorer/Toolchain Manager,
  Build Matrix/Comparative Validation QML workspaces, Lab architecture summary and `architecture`
  assistant scope; CLI `dev arch|platform|matrix|validation-matrix` commands.
- Project-local disk-backed owned temporary workspace lifecycle (`tools/fs_scratch.py`) with markers,
  PID+start-ticks+boot-ID active/stale classification, automatic cleanup/failure reporting, retention,
  acceptance/repro/QEMU/GUI/endurance/fault tooling integration and 12 regression tests.
- Romanian localization catalog extended to **8,909 complete messages, 0 unfinished** (machine-assisted;
  native review pending).

## External/owner gates still open

Real upstream EDK II project build acceptance (local verified tree/BaseTools/nasm/iasl unavailable),
local IA32/AArch64/RISC-V cross-compilers/emulators/trusted firmware, Ghidra Java 25, ASUS 303,
differential tools, native Romanian linguistic review, physical desktop/accessibility/HiDPI acceptance,
project license, production signing and public distribution. Evidence:
`docs/multi-architecture-laboratory.md`, `docs/qualification-1.4.0-dev.md`, `docs/checkpoint.md`.

# Development Progress — FirmwareScope 1.3.0-dev

Branch: `development/1.3.0` (created from verified `development/1.2.0` at `cf546be`; immutable
`main`/`1.0.0-rc.3` at `11e605b` and `development/1.2.0` preserved). Version/package display:
`1.3.0-dev`.

## Implemented in the 1.3.0-dev working increment

- Standalone development SQLite store schema v2 (`<workspace>/.firmwareScope/development.sqlite`)
  with transactional v1→v2 migration/fault injection and unmodified future-schema refusal.
- Bounded declaration-level EDK II INF/DEC/DSC/FDF parsers with explicit architecture qualifiers,
  component/reference/PCD inventories, duplicate/unsupported/conditional/macro diagnostics and
  declaration-level limits.
- Bounded source-tree inspection, hashing, declared dependency graph, strict UTF-8 atomic editor
  file APIs with traversal/symlink/read-only/internal-store refusal, external-modification
  detection and bounded literal search.
- Six original benign self-contained templates (`minimal_console`, `versioned_hello`,
  `system_info_observer`, `diagnostic_markers`, `serial_observation`, `library_application`),
  bounded preview and atomic no-overwrite creation defaulting to unauthorized builds.
- Native QML Development Studio (`DevelopmentPage.qml`, `SourceCodeHighlighter`) with Projects,
  Source, Packages, Modules, Build, Diagnostics, Artifacts, Validation and History tabs; editor
  features include syntax highlighting, file navigation/filter, search, modified-buffer state,
  save/reload, find/replace, go-to-line, undo/redo and new text file.
- Explicit owner authorization with recorded reason, trust-class enforcement, registered local
  toolchain discovery/registration/revalidation/tamper detection and capability-only local EDK II
  tree inspection.
- Validated structured build profiles, controlled staged freestanding PE/COFF local builds using
  allowlisted toolchain arguments without a shell, bounded process cancellation/timeout, structured
  compiler/linker diagnostics/locations, deterministic repeated builds, history and comparison.
- Static PE/COFF artifact inspection, exact source-to-artifact manifest/linker-map provenance,
  read-only open-in-analyzer integration and tamper/missing detection.
- Structured isolated development validation using exact-hash internal bridge artifact/manifest,
  trusted-system-OVMF QEMU software emulation, marker/text/completion assertions,
  source-changed-since-build, history and validation comparison; `FSDEV:` marker support in the
  existing isolated laboratory parser/validator.
- Metadata-only corpus indexing (project/source revision/build/artifact/source link/validation/
  comparison), JSON/Markdown workspace report, deliberate investigation case evidence mapping
  with primary artifact hashes and no automatic hypotheses/findings.
- Headless `firmwareScope dev ...` CLI family, real CLI acceptance script
  (`tools/run_development_acceptance.py`, CTest `integration:development_acceptance`), 9-case
  development AI evaluation dataset with `development` assistant scope/controller/QML context,
  fuzzer extension, screenshot views and complete 8,623-message Romanian catalog (native review
  pending).

## External/owner gates still open

Full upstream EDK II BaseTools project builds (no local EDK II tree/`nasm`/`iasl`/BaseTools
verified; `registered_edk2_tree` project-build backend capability-validated only), real Ghidra
Java 25 acceptance (host Java 17), ASUS revision 303 artifact, differential tools, native
Romanian linguistic review, physical desktop/accessibility/HiDPI acceptance, project license,
production signing and public distribution. Details and actual local verification evidence:
`docs/development-studio.md`, `docs/qualification-1.3.0-dev.md`, `docs/checkpoint.md`.
