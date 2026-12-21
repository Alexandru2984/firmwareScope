# FirmwareScope 1.3.0-dev — EDK II Firmware Development Studio

FirmwareScope 1.3.0-dev adds an offline, explicitly authorized EDK II-structured **Development
Studio** on top of the verified 1.2.0-dev workstation. It provides persistent development
workspaces, bounded descriptor inspection, a native QML source editor, original benign
templates, registered local toolchains, controlled reproducible builds, static artifact
inspection, isolated QEMU/OVMF validation, comparison workflows, metadata-only corpus/case
integration and an evidence-grounded local AI context.

The Development Studio is a development engineering workspace, not a production firmware
release pipeline. It never flashes firmware, accesses raw devices or `/dev/mem`, executes
scripts found in source or descriptors, installs tools, changes host configuration, contacts a
non-loopback network endpoint, reconstructs proprietary source or claims physical-hardware
behavior from virtual observations.

## 1. Trust model and separation from firmware analysis

- Source development is kept in a separate workspace namespace and SQLite store
  (`<workspace>/.firmwareScope/development.sqlite`, schema v2 with additive v1→v2 migration,
  transactional rollback tests and rejection of future schemas without modification). Existing
  1.0/1.1/1.2 project, corpus, exchange and report schemas are preserved; corpus records for
  development are metadata-only additions in existing `lab_records` kinds.
- Original repository templates are benign, self-contained projects. Imported or unknown source
  may be inspected read-only but is never automatically built or executed. Opening, inspecting
  and editing source never runs source code, build scripts, descriptor macros or imported shell
  commands.
- Trust classes are explicit: `owner_authored_original`, `repository_template_original`,
  `registered_trusted_local_toolchain`, `registered_trusted_local_edk2`,
  `readonly_imported_source`, `unknown_untrusted`. Only explicitly owner-authored original
  workspaces can be authorized for controlled build execution after a recorded reason
  (1–300 characters). Authorization removal is also explicit and recorded.
- Descriptor inspection reports **parsed declarations only**. It does not evaluate EDK II
  macros, conditionals, expressions, build options, PCD databases, library resolution or final
  build/image semantics. Declared missing references are not proven absent from external
  packages.
- Source-to-artifact provenance is exact build-manifest linkage (declared module, staged source
  hashes, profile hash, toolchain identity, linker map evidence and produced artifact hash). It
  does not claim statement-to-instruction mapping, source reconstruction, security equivalence
  or runtime behavior. Static provenance remains distinct from demonstrated validation output.

## 2. Source-controlled core modules

| Module | Responsibility |
| --- | --- |
| `src/development/DevelopmentTypes.{h,cpp}` | Manifest schema `firmwarescope.dev.project-manifest.v1`, trust classes, diagnostics/locations, validation, JSON helpers, `trDev` localization context `Development` |
| `src/development/Edk2Descriptors.{h,cpp}` | Bounded UTF-8 INF/DEC/DSC/FDF declaration parsers: sections, architecture qualifiers, source flags, components, library/package/protocol/GUID/PPI references, PCDs, duplicates, unsupported/conditional/macro diagnostics, limitations, JSON serializers and `inspectEdk2DescriptorFile` |
| `src/development/DevelopmentInspection.{h,cpp}` | Bounded source-tree walk (regular files only, symlinks reported and never followed, ignored build/hidden dirs), SHA-256 metadata, descriptor parsing, declared dependency graph, editor file read/write with strict UTF-8, atomic no-clobber saves, traversal/symlink/read-only refusal, external-modification detection, bounded literal search |
| `src/development/DevelopmentTemplates.{h,cpp}` | Six original templates (`minimal_console`, `versioned_hello`, `system_info_observer`, `diagnostic_markers`, `serial_observation`, `library_application`), bounded preview, atomic no-overwrite creation with temp sibling and cancellation cleanup, default `buildAuthorized=false` |
| `src/development/DevelopmentStore.{h,cpp}` | Schema v2 SQLite CRUD for workspaces, preferences, toolchains, build profiles, builds, artifacts, validations, comparisons and source revisions; v1 creation/migration/failure injection |
| `src/development/DevelopmentToolchain.{h,cpp}` | Explicit local directory or PATH discovery, required tool probing, optional local EDK II tree inspection (git state/BaseTools/wrapper/packages), explicit registration, hash/version/tree revalidation, tamper detection, backend readiness |
| `src/development/DevelopmentWorkspace.{h,cpp}` | Store initialization/opening, workspace synchronization, source revision capture, explicit authorization workflow, trust enforcement |
| `src/development/DevelopmentBuild.{h,cpp}` | Structured profile validation (unknown fields/arbitrary commands/injected compile commands rejected), staged freestanding PE/COFF build using allowlisted `x86_64-w64-mingw32-gcc`/`ld` through `runChildProcess` without a shell, progress/cancel/timeout/preflight diagnostics, compiler/linker diagnostic parsing with locations, deterministic relative paths and `--no-insert-timestamp`, PE inspection, exact source-to-artifact manifest/map evidence, build history and comparison |
| `src/development/DevelopmentValidation.{h,cpp}` | Structured validation profile save/load/preferences (unknown fields rejected), trusted system OVMF/QEMU preflight, exact-hash bridge artifact/manifest in a short `.fsv` workspace, real isolated `runLabExperiment`, marker/image/text/completion assertions, `sourceChangedSinceBuild`, history, tamper refusal, validation comparison |
| `src/development/DevelopmentIntegration.{h,cpp}` | Metadata-only corpus indexing (`development_project`, `development_source_revision`, `development_build`, `development_artifact`, `development_source_to_artifact`, `development_validation`, `development_comparison`), stored build/validation comparisons, static artifact inspection report, workspace JSON/Markdown report |
| `src/ai/DevelopmentAssistantContext.{h,cpp}` | Pure bounded metadata-only Development Studio evidence sections for the optional local assistant, including untrusted source-buffer boundaries, parsed-descriptor limits, build/inspection provenance, validation limits and abstention when no workspace is loaded |
| `src/cli/DevelopmentCli.{h,cpp}` | `firmwareScope dev ...` headless CLI with JSON output and documented exit codes |
| `src/app/SourceEditor.{h,cpp}` | Read-only `QSyntaxHighlighter` for C/header, EDK II descriptors, JSON and Markdown, bound to QML `TextArea` documents; paints tokens only and never parses/executes source semantics |
| `src/app/DevelopmentController.cpp` | `AppController` Development Studio state and background jobs tagged `development`, with cancellation cleanup and results accepted only for the active workspace generation |

## 3. Persistent workspace layout

An original template workspace contains:

```
project-manifest.json          # firmwarescope.dev.project-manifest.v1
README.md
Include/FsDevMini.h            # minimal documented original UEFI table/layout header
Include/FsDevSupport.h
FsDevPkg/FsDevPkg.dec
Platform/FsDevPlatform.dsc
Platform/FsDevPlatform.fdf
Application/<Module>/<Module>.inf
Application/<Module>/<Module>.c
.firmwareScope/development.sqlite        # opened/initialized by workspace open
.firmwareScope/builds/<buildId>/...      # staged logs, artifacts, linker map, manifest
.fsv/...                                 # internal validation bridge + isolated experiment workspace
```

Source inspection ignores `.firmwareScope`, `.fsv`, `.git`, build/cache/vendor hidden
directories and symlinks. Editor writes refuse paths inside internal stores, traversal,
absolute paths, symlink components, non-UTF-8 content, binary NULs, files over 2 MiB, read-only
files and stale writes when the on-disk file changed externally. Saves are atomic with
no-clobber or expected-hash checks. Creating a new source file never overwrites an existing
path. The internal store itself is not a source archive; source bytes remain in the workspace
files, and the database stores metadata and manifests.

## 4. Native QML Development Studio

`qml/pages/DevelopmentPage.qml` is a native QML page in the main navigation (`Development
Studio`, code `DV`) with tabs:

- **Projects** — original template preview/create form, trust boundary and explicit build
  authorization, tool discovery and registered local toolchain controls.
- **Source** — workspace file list with filename/kind filter, bounded workspace text search,
  native editor with syntax highlighting, modified-buffer indicator, read-only badge, Save,
  Reload, Undo/Redo, Find Next/Previous, Replace/Replace All, Go to line and New text file.
  External modification refuses stale saves and requires reload. The editor never executes
  buffer content.
- **Packages** — bounded list of parsed INF/DEC/DSC/FDF declarations with kind-specific summary
  fields, limitations, open-in-editor action and explicit declaration-level rationale.
- **Modules** — declared dependency graph nodes/edges and component inventory from parsed
  declarations only, with missing/ambiguous states and locations.
- **Build** — validated structured profile form (toolchain, backend, target, optimization,
  reproducible timestamp, timeout, debug info), saved profiles, controlled build run/cancel,
  selected build metadata/log/limitations.
- **Diagnostics** — structured parser/preflight/compiler/linker diagnostics with category,
  code, severity, message and source location; selecting a location opens the source file and
  line.
- **Artifacts** — selected build artifact list, static PE/COFF inspection report, verification
  state, provenance limitation, open-in-analyzer read-only action, metadata-only report export,
  corpus indexing and deliberate investigation case evidence actions.
- **Validation** — structured validation profile form (typed markers, serial fragment,
  completion marker, timeout), saved profiles, isolated validation run against the selected
  build with explicit source-changed-since-build state, assertion results, missing assertions
  and limitations.
- **History** — recorded build history, deterministic build/validation comparison selectors,
  comparison conclusion and validation history.

The page uses existing `PageHeader`, `TechButton` and theme conventions. All user-visible
strings use Qt translation calls (`qsTr` / translation helpers); the Romanian catalog is
structurally complete with native review still pending.

## 5. Original templates

All six templates are original repository code with deterministic benign `FSDEV:` console
markers and read-only system-table observation. They contain no proprietary or vendor code and
no upstream EDK II library integration claim. `minimal_console` emits:

```
FSDEV:BEGIN:minimal_console
FSDEV:TEMPLATE=minimal_console
FSDEV:CONSOLE=original-benign-output
FSDEV:DONE:0
```

Template creation is atomic (temporary sibling then publish), refuses existing destinations and
never authorizes or executes builds. `project-manifest.json` records template identity, declared
module/package/platform/flash files, expected serial markers, diagnostic markers and revision
label; default trust is `repository_template_original` with `buildAuthorized=false`.

## 6. Toolchains and controlled builds

Toolchain discovery probes explicitly supplied directories or `PATH` for local tools with
bounded version queries only; it never installs tools or changes `PATH`, Java alternatives or
system packages. Registration records tool paths, versions, SHA-256 hashes and optional local
EDK II tree metadata (git commit/state, BaseTools wrapper, packages). Revalidation re-hashes
executables, re-probes versions and rechecks registered EDK II state; changed tools or trees are
marked `modified` and refused by build preflight.

Controlled local template builds support the `trusted_local_freestanding_uefi` backend on X64
using allowlisted `x86_64-w64-mingw32-gcc` and `x86_64-w64-mingw32-ld` arguments over a bounded
staged source snapshot, executed via `runChildProcess` without a shell. The
`registered_edk2_tree` backend is recognized and validated for capability discovery but is not
enabled for repository original template builds in this milestone because no local EDK II
BaseTools/`nasm`/`iasl` integration was verified; full upstream EDK II OVMF builds remain
available through the existing laboratory workflow when a verified registered tree is present.

Build profiles are strict structured JSON (`firmwarescope.dev.build-profile.v1`): unknown fields,
arbitrary commands, shell/build scripts and `compileDefines` injection are rejected. Preflight
checks workspace authorization, trust class, profile/hash, project identity, toolchain
validation/backend readiness, source staging bounds, cancellation and output directory rules.
Builds run with bounded process output/time, cancellation kills process groups and cleans
partial staging, compiler/linker output is parsed into structured diagnostics with source
locations and categories (distinct from preflight failures), and the produced PE/COFF artifact
is statically inspected and registered with exact source-to-artifact links and a linker map.
Deterministic relative paths and `--no-insert-timestamp` produce byte-identical repeated builds
when the profile/source/toolchain conditions match; differences are reported honestly when
metadata differs.

## 7. Isolated virtual validation

Validation profiles are strict structured JSON (`firmwarescope.dev.validation-profile.v1`)
with typed expected markers (at most 16; printable ASCII, `FSLAB:` or `FSDEV:` prefix),
optional serial text fragments, completion marker, bounded timeout (2,000–300,000 ms), machine/
CPU/acceleration/memory bounds and project identity. Save/load uses workspace preferences;
unknown fields are rejected.

Validation requires a completed registered development build, a verified owner-authored
workspace, trusted system OVMF code/vars and QEMU with QMP/TCG/sandbox capabilities. It copies
the exact registered artifact bytes into an internal bridge artifact/manifest verified against
the recorded hash (never modifying the original artifact), then runs the existing isolated
laboratory experiment in a short internal `.fsv` workspace to avoid Unix socket path limits.
No guest network, host filesystem sharing, USB/physical passthrough, host EFI variables or raw
devices are used. Results record assertions (serial markers, serial contains, completion marker,
application-start, image/PE metadata), observed markers, runtime/OVMF/QEMU metadata, missing
assertions, `sourceChangedSinceBuild`, bounded errors and explicit limitations. Validation does
not prove physical-hardware behavior, other firmware environments, unobserved code paths or
general behavioral equivalence. A changed bridge/artifact refuses validation.

## 8. Comparison, corpus, case evidence and reports

- Build comparison (`firmwarescope.dev.build-comparison.v1`) uses recorded manifests, source
  hashes, profile/toolchain identity, diagnostics and artifact hashes. It reports identical
  artifact hashes, metadata differences and source/profile/toolchain differences; similar
  artifacts do not prove source-code or behavioral equivalence.
- Validation comparison (`firmwarescope.dev.validation-comparison.v1`) compares recorded state,
  observed markers, missing assertions, assertion outcomes and bounded environment metadata;
  state changes/marker differences are explicit and do not establish equivalence.
- Metadata-only corpus indexing stores development project, source revision, build, artifact,
  source-to-artifact link, validation and comparison records in existing lab record kinds; source
  trees and artifact bytes are never copied. Report export writes JSON or Markdown atomically
  without silent overwrite.
- Investigation case evidence attachment requires deliberate user action (CLI/core and UI),
  validates kind/schema pairs, records metadata/hash references and never creates hypotheses or
  findings automatically. Existing `ResearchCaseIntegration` maps development workspace,
  build, artifact, validation and comparison reports with explicit primary artifact hashes.

## 9. CLI

Headless commands (all JSON-capable where noted; exit codes follow `docs/cli-policy.md`, including
`64` usage and `130` cancellation):

```sh
firmwareScope dev template list --json
firmwareScope dev template preview --template minimal_console --project-id ID --project-name NAME --json
firmwareScope dev workspace create --workspace DIR --template minimal_console --project-id ID --project-name NAME --json
firmwareScope dev workspace open|inspect --workspace DIR --json
firmwareScope dev workspace authorize --workspace DIR --reason TEXT [--deauthorize] --json
firmwareScope dev workspace search --workspace DIR --query TEXT --json
firmwareScope dev workspace report --workspace DIR --format json|markdown --output FILE [--force] --json
firmwareScope dev toolchain inspect [--dir DIR] [--edk2-source DIR] --json
firmwareScope dev toolchain register --workspace DIR --id ID --name NAME [--dir DIR] [--edk2-source DIR] --json
firmwareScope dev toolchain list --workspace DIR --json
firmwareScope dev toolchain validate --workspace DIR --id ID [--backend B] --json
firmwareScope dev build-profile save --workspace DIR --profile FILE [--replace] --json
firmwareScope dev build-profile list|show --workspace DIR [--id ID] --json
firmwareScope dev build run --workspace DIR --profile PROFILE_ID [--output FILE] [--corpus DIR] --json
firmwareScope dev build history|show|compare --workspace DIR [options] --json
firmwareScope dev artifact list --workspace DIR [--build ID] --json
firmwareScope dev artifact inspect --workspace DIR --build ID [--artifact ID] --json
firmwareScope dev validation-profile create --workspace DIR --id ID --name NAME --marker M ... --json
firmwareScope dev validation-profile save --workspace DIR --profile FILE [--replace] --json
firmwareScope dev validation-profile list|show --workspace DIR [--id ID] --json
firmwareScope dev validation run --workspace DIR --build ID --profile VALIDATION_PROFILE_ID [--corpus DIR] --json
firmwareScope dev validation history|show|compare --workspace DIR [options] --json
firmwareScope dev corpus index --workspace DIR --corpus CORPUS_DIR --json
```

The acceptance script `tools/run_development_acceptance.py` exercises create→inspect→search→
toolchain→profile→unauthorized refusal→authorization→real build→artifact inspect→deterministic
second build/compare→real isolated QEMU/OVMF validation/compare→corpus index→JSON/Markdown
report→tamper detection→bounded option error, exiting 77 when optional real tools are absent.

## 10. Optional local assistant and evaluation

The `development` assistant scope feeds only bounded metadata and untrusted-text-marked
evidence sections to the existing loopback-only local assistant: workspace inspection, selected
source buffer (marked user context, unverified, bounded 6,000 characters), recorded build
manifest/provenance, static artifact inspection, isolated validation observations, comparison
results and a fixed trust/evidence-boundaries section. No arbitrary commands, firmware
deployment, protection changes, source edits without explicit review or non-loopback endpoints
are possible through this integration. `developmentAiEvaluationDataset()` adds nine cases
covering untrusted source injection, declaration-level descriptor limits, build-provenance
claims, compiler-vs-preflight diagnostic distinction, virtual-validation limits, original
template limits, missing-workspace abstention, assistant non-authority and static artifact
limits, included in the combined dataset and unit/Qt AI tests.

## 11. Honest limitations

- Original templates use a minimal documented UEFI header and the repository-owned freestanding
  PE/COFF backend; full upstream EDK II BaseTools builds are not claimed. The
  `registered_edk2_tree` backend is capability-validated only for discovery and is not enabled
  for original template builds in this milestone.
- Descriptor parsing is declaration-level only; unsupported/macro/conditional constructs,
  duplicate declarations and missing references are explicit diagnostics with limitations.
- The editor is a bounded native text editor (2 MiB write/read bounds, 2,048-file/1 MiB
  inspection defaults, no LSP/auto-build-on-save, no automatic execution of source scripts).
- Validation observations are bounded virtual-console markers/text and process completion in
  trusted-system-OVMF QEMU software emulation; they are not physical hardware behavior,
  exhaustive behavioral proof, vulnerability absence or deployment authorization.
- External gates remain open: native Romanian linguistic review, project license, production
  signing/publication, physical desktop/accessibility/HiDPI acceptance, real Ghidra Java 25
  availability (host Java 17), ASUS revision 303 artifact, and local EDK II BaseTools/nasm/iasl
  availability for full upstream EDK II project builds.
