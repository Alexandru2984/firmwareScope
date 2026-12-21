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
