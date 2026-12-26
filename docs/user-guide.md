# FirmwareScope 1.0.0-rc.3 User Guide

FirmwareScope is an offline-first, read-only native desktop and CLI workbench for static firmware analysis, embedded filesystem inspection, comparative research, isolated virtual UEFI experiments, evidence-driven forensic investigations and metadata-only interoperability.

**Version status:** `1.0.0-rc.3` is a release candidate. It freezes the clarified Exchange v1 canonical JSON profile (`firmwarescope.exchange.canonical-json.v1`), formal deterministic legacy conversion, telemetry unit/name bounds, shared golden vectors and real HardwareScope acceptance, while preserving the Qt 6.4 offscreen GUI fix and prior reliability work. Qualification evidence is in [qualification-rc3.md](qualification-rc3.md) and [interoperability.md](interoperability.md). Owner/external gates (project license, production signing/distribution, native Romanian review, physical desktop/accessibility acceptance, coordinated HardwareScope Rust fixes) remain open; see [release-readiness.md](release-readiness.md). Do not present it as a final 1.0.0 public release until those gates are resolved.

## Safety boundary

- Firmware images and all imported content are hostile input: opened read-only, parsed with checked arithmetic/bounds, never mounted, executed, flashed or uploaded.
- No raw device, SPI, `/dev/mem`, host EFI variable, boot-configuration, privileged package or `sudo` operation exists.
- The optional virtual laboratory runs only trusted OVMF and owner-authored workspace-built artifacts inside a fixed, locally isolated QEMU invocation (`q35`/`tcg`, no network, no USB, no host sharing, no device passthrough, no display). Virtualization is not a certified security boundary.
- Optional external tools (QEMU, OVMF, EDK II, ACPICA `iasl`, Ghidra/Java, MinGW-w64, local Ollama/llama.cpp) are never downloaded, installed, started or bundled by FirmwareScope.

## Installation and first launch

Supported verified environment: Linux x86_64 (local Ubuntu 24.04+/Qt 6.10.2, GCC 15.2 Release; CI Ubuntu 24.04 packages). Other platforms are honest evaluation states in [platform-support.md](platform-support.md).

From source:

```sh
cmake --preset release
cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure
```

Run `build/release/firmwareScope` for the native GUI or `firmwareScope --help` for the CLI. A packaged release archive is built by `tools/package_linux.sh build/release DIR`; it installs under `usr/` and contains documentation, desktop entry, original SVG icon and the executable. Use `cmake --install build/release --prefix "$HOME/.local"` for a rootless local install; remove files only from the chosen prefix, never from system paths. There is no automatic uninstaller that deletes user data; remove the installed prefix files and application data separately after backup.

On first launch (or after **Settings → Show first-run welcome**), a local onboarding panel explains offline/read-only behavior and offers:

- Open image, open project, open/create research corpus;
- **Create safe synthetic demo…** — creates a clearly labelled synthetic demo workspace (firmware volume, project, corpus, template-seeded case) under a new directory you choose;
- Reopen last saved workspace (paths are never reopened automatically);
- Continue offline. No account, telemetry, network connection or AI runtime is required.

## Main workspaces

| Workspace | Purpose |
| --- | --- |
| Overview | Active image identity, summary counts, baseline analysis state and quick links |
| Firmware Explorer | Parsed UEFI/FV/capsule trees, structure metadata, bookmarks/notes and evidence navigation |
| Embedded & Filesystems | Bounded embedded image/filesystem tree, Linux executable/package/config analysis and safe metadata-only extraction |
| Hex Viewer | Read-only byte ranges; distinguishes original physical offsets from derived/decompressed streams |
| Binary Compare | Update summary (*Compare versions*), raw and structural/semantic comparison of open images or project history |
| Executables / Disassembly | PE32/PE32+/TE/ELF metadata and bounded Capstone disassembly |
| ACPI Explorer | Static ACPI table discovery/checksum validation, optional ACPICA `iasl` analysis and AML namespace interpretation with limitations |
| Dependency Graph / Relationships | Typed dependency and cross-evidence graph views with provenance/truncation reporting |
| Entropy / Strings | Bounded statistical/entropy and string extraction |
| Security Review / Security Inventory | Evidence-based structural findings, bounded security inventory, optional certificate/pkcs7 verification with explicit anchors |
| Components & SBOM | Offline component inventory and SPDX 2.3 / CycloneDX 1.5 export; identifications are evidence levels, not vulnerability or license conclusions |
| Research Corpus | Persistent metadata-only corpus, similarity/function comparison, lineage, filesystem/SBOM evolution, provenance, graph and dossier export |
| Virtual Firmware Lab | Managed QEMU/OVMF/EDK II discovery and trust, lab app builds, isolated experiments, observations, correlation, comparison, dossiers and Campaigns tab |
| Investigation Workbench | Persistent cases, evidence availability, hypotheses/findings/links, platform discrepancy matrices, change-impact, reports and portable bundles |
| Knowledge Explorer | Indexed project entities and annotations with evidence navigation; cross-project search |
| Reports | Deterministic report/export preview, investigation bundle, project manifests, workspace backup/health and export history |
| Settings | Theme/language/hex defaults, layout presets, managed tools, Ghidra, loopback AI, keyboard/accessibility and onboarding reset |

## Projects, bookmarks, notes and presets

Create or open a project (`.fsproj`, SQLite project schema v4) from the project tabs bar or **Reports → Project Manifests**. Firmware images are referenced by path and SHA-256; bytes are never copied into SQLite. Add images, verify/relink changed paths, remove records, and use firmware tree nodes to persist bookmarks/notes. Project manifests (`Export project manifest…` / `Import manifest as new project…`) carry metadata/annotations/profiles/history only and always import to a brand-new path; firmware must be relinked if moved.

Sidebar/inspector/dock geometry and up to 32 named layout presets persist locally through QSettings. Last project/corpus/lab paths are remembered as hints for explicit reopen; they are never reopened or modified silently.

## Unified global search

Press **Ctrl+Shift+F** or the top-bar **Search** button. Scopes include all, project knowledge, project annotations, corpus records (artifacts/executables), components, symbols, observations, cases, campaigns and laboratory records. Results are bounded/batched and explicitly labeled **EXACT** (normalized title/identifier equality) or **SUBSTRING** (approximate text match). No firmware payloads, raw serial logs, secret stores or network sources are searched. Selecting a result opens the project image/entity, investigation case or corpus workspace where applicable. Search queries run in a background job with cancellation/stale-result protection and never mutate the databases.

## Evidence navigation, bookmarks and notes

Selecting a firmware tree node, finding, ACPI table, executable, string, embedded node, graph node or knowledge entity updates the inspector and navigates to its source range where one exists. Original-image offsets and derived/decompressed extents are labelled separately; unavailable or moved evidence is reported rather than guessed. Bookmarks, notes, GUID labels, saved queries, artifact versions, profiles and comparison/export records persist per project; project notes are never automatically inserted into reports/bundles unless explicitly included/processed by the chosen workflow.

## Research corpus and investigations

`Research Corpus` and `Investigation Workbench` share the persistent metadata-only corpus (`corpus.sqlite`, schema v3, additive migration from v1/v2 on open). Create a corpus, index read-only firmware metadata, query artifacts/components/symbols/strings, run similarity/lineage/evolution/provenance/graph/dossier operations, and create investigation cases. Investigation evidence availability (`available`, `missing`, `redacted`, `superseded`, `unresolved_in_corpus`, `unverifiable`) is explicit; missing/redacted data is never fabricated. Built-in and custom JSON templates seed checklist/questions/template metadata only—never evidence, hypotheses or findings. A case timeline, hypotheses, findings and supporting/contradicting/contextual evidence links are analyst-authored interpretation, distinct from parser facts. Deterministic JSON/Markdown/escaped-HTML reports always include scope, evidence identities/provenance/availability, limitations and verification history.

## HardwareScope exchange observations

`interop validate/catalog/export` and `observation import/list/show/export/convert` handle `firmwarescope.hardwarescope.exchange.v1` metadata-only documents (10 types, 7 explicit observation domains, bounded 16 MiB/depth 32/60k nodes). Synthetic fixtures and golden expectations live in `tests/fixtures/interop/`; see [interoperability.md](interoperability.md) and [hardware-scope-handoff.md](hardware-scope-handoff.md). rc.2 exercised real HardwareScope 0.10.0 metadata exchange in isolated stores, recording two unresolved v1 ambiguities and an external telemetry-export defect; see [hardwarescope-integration-rc2.md](hardwarescope-integration-rc2.md). Physical and virtual observations are never relabeled as each other.

## Evidence integrity, redaction and bundles

`case bundle export` creates a single metadata-only JSON case bundle (format version 2, manifest digests and optional Ed25519 signature). Redaction (`--redact`, `--redact-notes`, plus explicit policy flags) runs before canonical digest/signature generation using `[REDACTED:<category>]` markers; previews never show original values. `case bundle verify` and `inspect` are standalone read-only operations; explicit trusted public-key SHA-256 digests are required for signer trust. Integrity, signature validity, signer trust and factual correctness are separate states. `case bundle import` verifies first, refuses tampered/duplicate/untrusted-required bundles and imports transactionally with verification history. Ed25519 keys for tests are generated ephemerally outside the repository; no automatic production key management or trust store exists.

## Workspace backup, restoration and health

Open **Reports → Workspace Backup & Health** or use CLI:

```sh
firmwareScope workspace health --project FILE [--corpus DIR] [--verify-digests] --json
firmwareScope workspace backup --output NEW_BACKUP_DIR --project FILE [--corpus DIR] [--settings FILE] [--note T] --json
firmwareScope workspace verify BACKUP_DIR --json
firmwareScope workspace restore BACKUP_DIR NEW_TARGET_DIR --json
```

- Health inspection is read-only: SQLite quick/foreign-key checks, schema identity/migration-needed reporting, counts, missing/changed indexed image references and optional bounded SHA-256 verification. It never repairs or deletes records.
- Backup snapshots project/corpus SQLite databases read-only with `VACUUM INTO` into a new directory, writes `manifest.json` with schema versions/sizes/component SHA-256 and optional sanitized non-secret `settings.json`. Firmware payloads, raw serial logs, NVRAM values and private keys are never copied. Secret-like setting keys are rejected (bounded settings allow known numeric limit keys such as `ai/maxTokens`).
- Verification rechecks manifest structure, SHA-256 digests, SQLite quick/foreign-key checks and schema identity read-only.
- Restore verifies the backup first, refuses existing targets or tampered backups, restores into a new staging directory, runs project/corpus migrations only on the restored copies, and atomically publishes the new directory. Failure removes only the staging copy; the original workspace/backup is never modified or deleted. Firmware images remain external and may need relinking.
- Limits: lab workspaces/campaign files outside indexed corpus metadata are not automatically included; external original images are never copied. A backup is integrity-checked metadata, not a signature/authentication statement; use explicit checksums and your own storage protection.

## Settings and troubleshooting

AI is optional and loopback-only; no model is required. External tools are configured by explicit paths and validated. `firmwareScope doctor --json` reports runtime, managed-tool registry, optional laboratory tools and forensics capabilities. See [troubleshooting.md](troubleshooting.md), [tutorials.md](tutorials.md), [limitations.md](limitations.md), [security-model.md](security-model.md) and [cli-policy.md](cli-policy.md).


## 1.3.0-dev EDK II Development Studio

Open the **Development Studio** workspace (`DV` sidebar code) to create and work with an original
benign EDK II-structured project or inspect an existing development workspace. The top bar opens,
refreshes or closes a workspace, shows project/trust/authorization/source-digest state and exposes
cancellation and AI context. Project creation always starts unauthorized and never overwrites
existing files; built artifacts are never auto-executed and source scripts are never run.

Tabs: **Projects** previews/creates original templates, manages explicit build authorization
with a recorded owner reason and registers/revalidates trusted local toolchains; **Source**
navigates workspace files, searches text, edits with syntax highlighting/find/replace/go-to-line/
undo/redo, shows modified-buffer state, saves atomically (Ctrl+S) and refuses stale writes after
external modification until reload; **Packages** and **Modules** show bounded parsed INF/DEC/DSC/
FDF declarations and declared dependency edges without claiming evaluated EDK II semantics;
**Build** saves validated structured profiles, runs/cancels controlled local builds and shows
selected manifests/logs; **Diagnostics** lists structured parser/preflight/compiler/linker
diagnostics with clickable source locations; **Artifacts** inspects recorded outputs, verifies
current hashes, opens built artifacts read-only in the analyzer, exports metadata-only JSON/
Markdown reports, indexes metadata in a research corpus and records deliberate investigation case
evidence; **Validation** defines structured expected markers and runs isolated QEMU/OVMF
validation of the selected build; **History** selects recorded builds/validations and deterministic
comparisons. Source-to-artifact provenance and virtual observations are separated from physical
hardware claims; see `docs/development-studio.md` for the full contract and `docs/cli-policy.md`
for headless `dev` commands.


## 1.4.0-dev Architecture Explorer, Toolchain Manager and Build Matrix

Open **Architecture Explorer** (`AR`) to refresh local read-only capabilities: architecture cards show
static formats, compiler availability, build backend states, emulator/firmware readiness and recorded
completed builds/passed validations independently. **Toolchain Manager** shows EDK II readiness stages
(source/BaseTools/wrapper/tools/environment/project configuration/actual verified build) with actionable
missing prerequisites and lets you inspect/register/revalidate local toolchains; no packages are installed
and system configuration is not changed. Virtual platform cards show trusted firmware/emulator
availability and isolation capabilities; unavailable architectures/platforms are clearly marked.

Open **Build & Validation Matrix** (`BM`) to plan explicit build items (JSON list of architecture/backend/
profileId), run only ready items with bounded concurrency/cache, inspect per-item states/diagnostics and
artifacts, and plan/run isolated validation matrices over completed builds and compatible trusted virtual
platforms. Comparative Evidence compares static artifact metadata/provenance or virtual validation
observations with explicit non-equivalence limitations; unsupported/unavailable combinations are never
successful results. Existing Development Studio and Virtual Firmware Lab remain available and linked.

## 1.5.0-dev Firmware Intelligence workspace

Open **Firmware Intelligence** (`FI`) in navigation. Set or keep the project-local disk-backed
workspace, choose/enter a firmware image path and select **Analyze** (or **Choose image…**). Heavy
analysis runs asynchronously with progress and Cancel; successful runs show identity/hash/format/
architecture/entropy/structures, findings summary, binary hardening cards, components/advisories
and warnings/limitations on the **Firmware Dashboard**.

Use **Explorer & Previews** to filter the artifact tree/inventory, select a node and request a
bounded read-only Preview (text or hex; SHA-256 verified; never executed). Use **Security Findings**
to filter by severity/confidence/category/text and inspect each finding's stable ID, rule, severity/
confidence explanations, remediation, limitations and structured evidence offsets/hashes. Use
**Firmware Comparison** to select baseline/target stored analyses or paths/keys and compare files,
binaries, components, configs, certificates, startup scripts and introduced/carried/resolved
findings. Use **Analysis Jobs & Reports** to inspect status/scan configuration and export JSON/HTML
reports or validated SPDX/CycloneDX SBOMs (overwrite defaults off). Reports are static evidence only:
no findings does not prove security; verify hardening/runtime/certificate/advisory limitations shown.


## 1.6.0-dev UEFI Modules, Ghidra RE, Forensics, Semantic Comparison & Relationship Graph

The **Firmware Intelligence** page (`FI`) adds four tabs and extends comparison rendering:

- **UEFI Modules**: structured late-bound UEFI intelligence for supported firmware volume images:
  volumes, bounded filterable FFS module list, selected module offsets/hashes/role/architectures/
  provenance/sections/compression/Depex/signature-metadata observation, boot-stage projection,
  dependency edges and validated vendor structures. Depex/boot-stage/role/certificate metadata are
  declared static evidence: runtime loading/order/trust/Secure Boot are not verified. **Analyze with
  Ghidra** selects a module for optional RE.
- **Ghidra RE**: **Check environment** reports available/unavailable/incompatible with explicit
  reasons; choose a UEFI PE32/PE32+ module and **Run isolated Ghidra analysis** (async, cancellable,
  bounded timeout/cache). Explicit states cover unavailable/incompatible/unsupported/TE/cancelled/
  timeout/failed. Function names, references and decompiler pseudocode are labelled tool
  interpretations (symbol-table vs inferred names, `ghidra_decompiler_output_not_source_code`) and
  never confirmed facts/source code; stored provenance runs are listed without host project paths.
- **Forensics**: create/select investigations, link the selected verified immutable analysis as
  evidence (unlink supported), add mutable analyst notes/observations/hypotheses/conclusions/todos
  with target/tags/optional analyst date, inspect separated parsed-metadata vs analyst-supplied
  timeline events with source/confidence/limitations, and export deterministic forensic JSON/HTML
  reports. `analyticalDigest` covers immutable evidence/snapshots, timeline metadata, UEFI maps,
  semantic diffs, graphs and Ghidra provenance; mutable annotations and volatile execution metadata
  are separate. No timestamps are invented; metadata dates are not trusted release chronology.
- **Relationship Graph**: build a bounded graph for the selected analysis or investigation evidence
  with optional analyst annotations; native `RelationshipGraphView` supports wheel zoom, drag pan,
  node selection, search highlight, kind filter and show/hide inferred/annotations. Bounded node
  list provides text navigation; selection panel shows confidence/confirmed/provenance/metadata;
  JSON/DOT export writes atomically with overwrite off by default. Solid edges are confirmed
  structural metadata; dashed edges are analyst/interpretation links; graph caps/truncation and
  non-behavioral limitations are displayed.
- **Firmware Comparison** now renders the semantic diff beyond hashes: volume/module/boot-stage/
  dependency/executable/config/certificate/component/finding deltas, conservative security review
  checks (`FSI-UEFI-001`, `FSI-SEM-001..007`), uncertain heuristic matches and limitations.
  Potential-regression prompts are not proof of vulnerability, compromise, maliciousness, fix or
  equivalence; absence of differences/findings never proves security.
