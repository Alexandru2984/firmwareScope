# UEFI Intelligence, Reverse Engineering, Forensics, Semantic Differential & Graph Intelligence (1.6.0-dev)

FirmwareScope 1.6.0-dev extends the verified 1.5.0-dev firmware intelligence platform with
evidence-driven UEFI inspection, optional isolated Ghidra headless integration, a forensic
investigation workspace, semantic differential analysis beyond hashes, bounded relationship graph
intelligence, conservative security review checks and deterministic forensic reporting. All work
is static, read-only and offline; no imported firmware, module, script or decompiler output is
executed, flashed or uploaded.

## 1. UEFI/BIOS intelligence

`src/intelligence/UefiIntelligence.{h,cpp}` extends the existing bounded UEFI firmware parser with
a structured, deterministic module map (`firmwarescope.uefi.intelligence.v1`) stored in the
analysis snapshot as optional `uefi` JSON.

- **Firmware volumes:** physical/logical offsets, size/header length, layout index, declared
  attributes, file count, derived/decoded flag, provenance, warnings and support state.
- **FFS modules:** stable module id (GUID when present, otherwise deterministic path hash),
  names from UI sections or parser fallback (never invented from unknown GUIDs), declared role
  (`sec`/`pei`/`dxe`/`smm`/`mm`/`combined`/`other`) with role evidence from FFS file type,
  artifact path, parent volume, physical/logical offsets, size/header, derived flag, SHA-256
  (bounded), architectures, executable formats (PE32/PE32+/TE/ELF), section types/counts,
  compression chains, unsupported-section count, Depex summary/flags, component evidence links,
  certificate-table metadata observation and duplicate-GUID flag.
- **Sections:** per-section type key/label, offsets/sizes, header size, derived/decoded and
  compression provenance, bounded SHA-256, UI name/version text, Depex validity/completeness/
  truncation and summary and warnings.
- **Depex/dependencies:** static parsing of Depex sections (never evaluated) projected into
  resolved dependency references, unresolved GUID references and BEFORE/AFTER constraints with
  confidence/provenance; runtime dispatch/order is explicitly unverified.
- **Declared boot stages:** SEC/PEI/DXE/SMM/MM/combined/other buckets derived from declared
  file-type/role metadata, with per-stage limitations. This is a static projection, not proof of
  what executes.
- **Vendor structures:** only validated existing bounded StructureScanner Intel/AMD metadata is
  projected (microcode/IFD/PSP directories as supported); unsupported/partial vendor structures
  remain explicit.
- **Payload selection:** `readUefiModulePayload()` locates a bounded PE32/PE32+/TE payload for
  optional external tools by module id/GUID/path, validates format/architecture and preserves
  original/derived provenance and SHA-256.

The snapshot engine constant is `firmwarescope.intelligence.engine.v2`; snapshot schema remains
`firmwarescope.intelligence.snapshot.v1`. Optional `uefi`, artifact `mtime` and executable
`peTimestamp` fields are serialized only when present; v1 snapshots remain readable and digest
verified, and analyses from engine v1 or v2 are accepted. New analyses are cached with engine v2
cache keys. No execution, flashing, SPI access, `/dev/mem`, kernel modules or host configuration
changes are implemented.

## 2. Optional isolated Ghidra integration

`src/intelligence/GhidraIntelligence.{h,cpp}` builds on the existing shell-free `ghidra-headless`
adapter (`/src/ghidra/Ghidra.*`, packaged `FirmwareScopeExport.java`, `posix_spawn` child runner).

- **Discovery/compatibility diagnostics:** `checkGhidraIntelligenceEnvironment()` reports
  `available`, `unavailable` or `incompatible` with Ghidra/Java versions, required Java major and
  explicit errors. It never installs, downloads or changes host packages.
- **Verified module analysis:** `runGhidraIntelligenceModule()` requires a stored snapshot
  SHA-256, re-hashes the source path (regular non-symlink file, size/hash match), opens an immutable
  snapshot in project-local owned scratch, parses UEFI, selects a PE32/PE32+/TE module safely,
  verifies architecture against parsed UEFI metadata (mismatch is a warning and
  `architectureMatch=false`), rejects UEFI TE and unsupported formats gracefully, and invokes the
  isolated headless adapter with timeout, cancellation, bounded payload and application-owned
  project/cache directories.
- **Provenance separation:** stored `ForensicGhidraRun` and report `resultJson` separate original
  snapshot structure metadata, imported/symbol-table names, Ghidra-inferred function names,
  offsets/instructions/basic blocks and decompiler pseudocode (`ghidra_decompiler_output_not_source_code`).
  Inferred names and pseudocode are tool interpretations, never confirmed facts or source code.
  Reports remove host project directories/names, timestamps and duration as volatile execution
  metadata; source hash verification and payload/snapshot digests remain.
- **States:** `completed`, `cached`, `unavailable`, `incompatible`, `unsupported`, `cancelled`,
  `timed_out`, `failed`. Cached results retain provenance; cache invalidation uses payload hash,
  Ghidra version and analysis parameters. Missing or incompatible installations never fabricate
  results; this host has Java 17 and no compatible Ghidra installation, so real-tool acceptance
  remains opt-in/skipped and an existing fake-headless test installation verifies orchestration.

## 3. Firmware forensics workspace

`src/intelligence/FirmwareForensics.{h,cpp}` implements immutable identities, mutable analyst
annotations, metadata-derived timelines and deterministic forensic reports. Persistence uses
intelligence SQLite schema v2 (transactional additive v1→v2 migration creating
`investigations`, `investigation_evidence`, `analyst_annotations` and `ghidra_runs`; existing
analyses/comparisons are preserved and newer schemas are refused without modification).

- **Immutable evidence identities:** `ForensicEvidenceIdentity` binds cache key/SHA-256/snapshot
  digest/label/role/source filename/size to an existing verified stored analysis snapshot. Linking
  verifies hash/digest match against the store; mismatches and unavailable analyses are refused.
- **Mutable annotations:** analyst notes/observations/hypotheses/conclusions/todos with target
  type/id/path, author, tags and optional analyst-supplied event date. Annotations are mutable,
  separated from immutable evidence and excluded from analytical digests; classification is
  validated and stored.
- **Timeline:** `buildForensicTimeline()` creates metadata events only from parsed artifact
  filesystem `mtime`, PE COFF TimeDateStamp, parsed X.509 validity fields (`notBefore`/`notAfter`)
  present in the verified snapshot; absent metadata produces no timed events. Analyst-supplied
  dates produce separate `analyst_annotation` events. Every event carries source, confidence,
  provenance and explicit limitations (mutable filesystem metadata, non-trusted PE timestamps,
  X.509 structural parsing without signature/trust verification, analyst dates not evidence).
- **Reports:** deterministic JSON (`firmwarescope.forensics.report.v1`) and self-contained escaped
  HTML (no scripts/external resources). `analytical` + `analyticalDigest` cover immutable
  evidence/snapshots, parsed timeline, UEFI module maps, derived intelligence (Ghidra provenance,
  semantic diffs, graphs) and limitations; `mutableAnnotations` (investigation info, annotation
  rows, analyst timeline, note) and `execution` (report timestamp/tool version/source execution
  metadata) are explicitly separated and do not alter the analytical digest.

## 4. Semantic differential analysis

`src/intelligence/FirmwareSemanticDiff.{h,cpp}` produces
`firmwarescope.semantic.intelligence-diff.v1`, embedded in
`FirmwareComparisonResult::semantic` and included in comparison/report digests.

- **UEFI deltas:** volumes, modules (added/removed/modified identity via GUID/path), section and
  compression counts, Depex metadata, dependencies (resolved/unresolved/BEFORE/AFTER), declared
  boot-stage module membership, executable formats/architectures and signature metadata state.
  Different GUID at the same path or unparsable component version strings become explicit
  `uncertainMatches` heuristics rather than assumed renames/regressions.
- **Executable/component/config/certificate/finding deltas:** hardening indicators,
  subsystem/PIE/PE timestamp metadata, component version/state/advisory-set changes, configuration
  artifact hashes, certificate metadata and introduced/resolved findings. Introduced high/medium
  findings and observed hardening-indicator loss are conservative potential-regression prompts,
  not proof of vulnerability or compromise.
- **Classifications:** every entry is `structural_change`, `potential_security_regression` or
  `uncertain_heuristic`, with confidence, provenance and explicit limitations. Component version
  ordering is asserted only for clear dotted-numeric versions (optional single revision letter);
  lower observed versions emit conservative `FSI-SEM-004` review prompts and never prove a
  vulnerability or security regression.
- **Conservative review checks:** `FSI-SEM-001` declared boot-stage module change,
  `FSI-SEM-002` newly observed UEFI executable module, `FSI-SEM-003` disappearance of observed
  module certificate-table metadata, `FSI-SEM-004` decreased dotted-numeric component version,
  `FSI-SEM-005` boot/security-related configuration path changed (path-keyword heuristic),
  `FSI-SEM-006` embedded certificate metadata removed/changed and `FSI-SEM-007` previously
  observed executable hardening indicator absent. All carry non-claiming limitations.
- **Single-image rule:** `FSI-UEFI-001` extends the static rule engine for parsed executable UEFI
  modules without observed certificate-table metadata (low/heuristic/non-claiming), with built-in
  ruleset version `builtin-1.6.0-v2`.

## 5. Graph intelligence

`src/intelligence/IntelligenceGraph.{h,cpp}` builds a bounded deterministic relationship graph
(`firmwarescope.intelligence.graph.v1`) with nodes for firmware, volumes, UEFI modules, sections,
executables/files, dependency GUIDs, components, certificates, findings, evidence references,
validated vendor structures and (optionally) mutable analyst annotations. Edges cover containment,
dependency/Depex references, component/finding/evidence linkage and annotation links. Structural
containment/reference edges are `confirmed=true`; inferred/low-confidence links and all annotation
edges are `confirmed=false`.

- Explicit node/edge/section/evidence/component/certificate/finding/annotation/vendor caps;
  reaching a bound sets `truncated=true` and emits a warning rather than silently hiding omissions.
- Deterministic layered coordinates (`x/y/w/h`) compatible with the native
  `RelationshipGraphView` QML painted item (zoom, pan, selection, highlight search, kind filter,
  show/hide inferred, node activation) plus bounded node list navigation.
- `filterIntelligenceGraph()` provides deterministic search/kind/show-inferred filtering;
  `renderIntelligenceGraphDot()` emits escaped deterministic Graphviz DOT; JSON export and digest
  are deterministic. Graph connectivity never proves runtime loading, dispatch, trust, compromise
  or maliciousness.
- CLI `intel graph` supports analysis target or `--investigation ID` (linked evidence/annotations),
  filters, max nodes and JSON/DOT export. UI **Relationship Graph** tab provides build/search/kind/
  inferred controls, native graph view, selection details, node list and exports.

## 6. CLI additions

See `docs/cli-policy.md` for the full command list and exit codes. New commands:

```sh
firmwareScope intel uefi (<image>|<sha256>|<cache-key>) [--workspace DIR] [--output FILE [--force]] [--json]
firmwareScope intel graph [(<image>|<sha256>|<cache-key>)] [--workspace DIR] [--investigation ID]
  [--include-annotations] [--query TEXT] [--kind K] [--no-inferred] [--max-nodes N]
  [--format json|dot] [--output FILE [--force]] [--json]
firmwareScope intel semantic-diff <baseline> <target> [--workspace DIR] [--format json|html]
  [--output FILE [--force]] [--json] [analysis options]
firmwareScope intel ghidra (<image>|<sha256>|<cache-key>) --module <id|GUID|path>
  [--workspace DIR] [--ghidra-dir DIR] [--timeout-ms N] [--analysis-timeout N] [--no-cache] [--json]
firmwareScope intel ghidra-env [--ghidra-dir DIR] [--json]
firmwareScope intel ghidra-runs [--sha SHA256] [--snapshot-digest D] [--workspace DIR] [--json]
firmwareScope intel investigations | investigation-create | investigation-show | investigation-link | investigation-unlink ...
firmwareScope intel annotation-add | annotation-list | annotation-remove ...
firmwareScope intel timeline <investigation-id> [--max-events N] [--workspace DIR] [--json]
firmwareScope intel forensic-report <investigation-id> [--workspace DIR] [--format json|html]
  [--output FILE [--force]] [--json]
```

## 7. Native QML workspace additions

`qml/pages/IntelligencePage.qml` adds tabs (and separate QML page components):

- **UEFI Modules** (`IntelligenceUefiTab.qml`): structured summary, bounded FFS module list/filter,
  module details/section hierarchy, Depex/boot-stage/dependency/vendor sections and per-module
  Ghidra action.
- **Ghidra RE** (`IntelligenceGhidraTab.qml`): environment diagnostic, module selector, async run/
  cancel, explicit states, interpretation-labelled function/symbol/section/pseudocode evidence,
  provenance and stored run list.
- **Forensics** (`IntelligenceForensicsTab.qml`): investigation list/create/select, immutable
  evidence link/unlink, mutable annotation add/remove, separated metadata/analyst timeline and
  async forensic report export.
- **Relationship Graph** (`IntelligenceGraphTab.qml`): native `RelationshipGraphView` reuse,
  bounded graph build/filter/selection/details/list and JSON/DOT export.
- **Firmware Comparison** tab also renders the semantic diff summary, conservative review checks,
  module/boot/dependency/executable/config/certificate/component/finding deltas, uncertain
  heuristic matches and limitations.

Heavy operations run via the existing asynchronous job manager with cancellation and stale-
generation protection. New strings use `qsTr`/translation helpers and the Romanian catalog is
extended structurally (machine-assisted, native review pending).

## 8. Non-claims and limitations

- All structural UEFI/PE/TE/Depex/boot-stage, certificate and hardening observations are static
  metadata; runtime loading, dispatch, enforcement, signature validity, trust chains, Secure Boot
  state, exploitability and compromise are not verified.
- Ghidra output is tool interpretation; function discovery/names/references/decompiler pseudocode
  are not confirmed facts or original source code. Real Ghidra execution remains unavailable on
  this host (Java 17; compatible Ghidra release not installed).
- Timeline events derive only from parsed metadata or explicit analyst dates; metadata dates are
  not trusted release chronology and absence produces no invented events.
- Semantic regression checks and heuristic matches are conservative review prompts, never proof
  of vulnerability, fix, absence of compromise, maliciousness or equivalence.
- Existing 1.5 parser limits and external gates remain (native Romanian linguistic review,
  ASUS revision 303, real differential tools/vendor compilers, physical desktop/accessibility/
  HiDPI acceptance, project license, production signing and publication).
