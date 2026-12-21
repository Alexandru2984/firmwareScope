# Architecture Assessment — FirmwareScope 1.6.0-dev

## Baseline audited

- Audited baseline: verified 1.5.0-dev checkpoint/code (`30a0890`/`9f6d35e`), preserved on
  `development/1.5.0`; 1.6.0 work is tracked on dedicated `development/1.6.0` created from that
  baseline without history rewrite; the previously pushed `development/1.4.0` reference remains
  unchanged;
  immutable `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` (`cf546be`), `development/1.3.0`
  (`f4dfb36`) and finalized 1.4.0-dev (`5401c2e`) preserved.
- Audit found existing immutable snapshot ingestion, deterministic analytical snapshots/comparisons,
  content-addressed SQLite schema v1 history/cache, security rule engine + offline advisory
  correlation + SBOM, JSON/HTML reports, native QML intelligence page/controller/jobs, safe
  previews, project-local `intel-*` scratch cleanup/stale recovery, isolated Ghidra headless adapter
  (PE32/PE32+/ELF32/ELF64, TE rejected, shell-free `posix_spawn`, trusted packaged export script,
  timeouts/cancellation/batch/cache, fake-headless tests, real test skipped without compatible
  installation), UEFI parser/Depex/DependencyAnalysis/StructureScanner, native
  `RelationshipGraphView` painted graph item (zoom/pan/selection/highlight/filter/show inferred),
  and existing metadata-only forensics/corpus case tooling separate from intelligence.
- Audit gaps addressed by 1.6.0: no structured UEFI module/section/Depex/boot-stage intelligence in
  snapshots; no intelligence-specific Ghidra orchestration/provenance/persistence; no investigation
  workspace linking verified intelligence evidence with mutable annotations/timeline; 1.5 comparison
  was hash/metadata-only with no semantic UEFI/boot-stage/boot-config/component-version regression
  review; no bounded intelligence relationship graph/export; reports lacked UEFI module map,
  semantic diffs, graph exports, Ghidra provenance and analyst notes separation; UI had only five
  intelligence tabs.

## 1.6.0 architecture decisions

1. **Additive snapshot schema/engine:** keep snapshot schema v1 and add optional `uefi` JSON,
   artifact `mtime` and `peTimestamp` serialized only when present; bump engine constant to
   `firmwarescope.intelligence.engine.v2` while accepting stored engine v1/v2 analyses with digest
   verification. Built-in rule/ruleset version bumps to `builtin-1.6.0-v2`; cache keys include it.
2. **New pure/deterministic modules:**
   - `UefiIntelligence`: bounded read-only UEFI volume/module/section/Depex/boot-stage/vendor map
     and payload selection.
   - `FirmwareForensics`: immutable evidence identity, mutable annotation, metadata/analyst
     timeline and deterministic JSON/HTML forensic report; intelligence store schema v2 additive
     migration adding investigations/evidence/annotations/ghidra runs.
   - `FirmwareSemanticDiff`: deterministic semantic diff with structural/potential-regression/
     uncertain classifications, conservative security checks and non-claiming limitations.
   - `IntelligenceGraph`: bounded graph builder/filter/DOT/JSON with deterministic layout matching
     the native painted graph view.
   - `GhidraIntelligence`: snapshot source hash re-verification, immutable UEFI module payload
     extraction, architecture detection, environment states, isolated adapter invocation,
     interpretation-separated provenance, store persistence.
3. **Integration without duplication:** existing `FirmwareIngestion` populates structured UEFI
   JSON and security audit inputs; `SecurityAnalysis` adds `FSI-UEFI-001` plus semantic review rule
   definitions (`FSI-SEM-001..007` are emitted by comparison); `FirmwareComparison` embeds semantic
   diff JSON in results/digest; `FirmwareIntelligenceService` exposes workspace/timeline/graph/
   semantic/report orchestration; `IntelligenceCli` extends `intel` commands; `AppController` adds
   async Ghidra/graph/report jobs and forensics state consumed by new QML tabs/components.

## Safety/resource review

- All parsing/extraction remains bounded (node/depth/size/hash/decompression/text/finding/graph
  caps; semantic/graph/report caps and truncation flags); every worker accepts cancellation.
- External Ghidra receives only bounded copied payload bytes in application-owned isolated
  project/cache dirs through the existing shell-free adapter; source path is re-hashed against the
  stored snapshot SHA-256 before use; missing/incompatible tools/TE/unsupported formats are
  explicit states with no fabricated output.
- No firmware execution, flashing, SPI access, `/dev/mem`, kernel modules, privilege escalation,
  package installation, publication or non-loopback network access was added. HTML reports escape
  all content and contain no scripts/external resources; file exports use atomic no-clobber
  writers unless overwrite is explicitly requested.
- Mutable annotations and volatile tool/execution metadata are excluded from analytical digests;
  immutable evidence identities are store/digest verified; certificate presence/validity and
  absence of findings/metadata never establish trust, security or compromise.
