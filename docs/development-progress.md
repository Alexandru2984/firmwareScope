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
