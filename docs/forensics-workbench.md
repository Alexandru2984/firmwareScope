# Comparative Forensics Workbench (0.9.0)

## 1.0.0-rc.3 interoperability and bundle integrity extensions

- Exchange observations now use the clarified `firmwarescope.exchange.canonical-json.v1` identity
  profile, source/raw/historical digest fields and `priorQtCanonicalSha256` compatibility alias
  dedupe without rewriting stored rows; historical evidence manifests/bundle signatures remain on
  `canonicalJson`.
- Legacy `firmwarescope.lab.hardware-scope-observation.v1` conversion is formal and deterministic
  (strict required fields/rejection, original source preserved in `payload.legacySource`, source
  digests in provenance); malformed legacy input no longer receives defaulted timestamps/versions.
- Telemetry validation accepts open non-empty unit labels and rejects empty units, >128 metrics,
  duplicate metric names and non-token metric names; HardwareScope external Rust defects are
  handed off with pinned vectors rather than weakening FirmwareScope.
- Portable case bundles carry canonical exchange bytes in `observations[].documentCanonical`;
  redaction regenerates canonical bytes/digest and adjusts linked evidence/case observation digests
  transactionally; import rejects mismatched `document`/canonical pairs before transaction. See
  `docs/exchange-canonicalization.md`, `docs/hardwarescope-contract-handoff-rc3.md` and
  `docs/qualification-rc3.md`.

## 1.0.0-rc.2 reliability extensions

Preserved all 0.9/rc.1 forensic workflows and schemas. Fixed import of real HardwareScope `platform_inventory`/`benchmark_metadata` observations lacking `firmwareSha256` (empty non-null digest persisted; redaction, source/provenance and domain preserved; duplicates deduplicated). Real HardwareScope 0.10.0 validation/import was exercised for both directions in isolated scratch stores with 15/15 fixture parity and no partial rows on invalid imports; two remaining v1 contract ambiguities and the external HardwareScope telemetry defect are recorded in `docs/hardwarescope-integration-rc2.md`. Fault-injection and historical migration coverage expanded (`docs/fault-injection-rc2.md`).

## 1.0.0-rc.1 extensions

Preserved all 0.9 forensic workflows; added investigation templates (`CaseTemplates`, CLI `case templates`/`--template`, QML selector), workspace health/backup/restore with project/corpus/settings metadata, global search direct case/evidence/corpus navigation, and knowledge indexing coverage for ACPI/AML/components/embedded/executables. Evidence availability/hypothesis/finding separation unchanged; no fabricated evidence from templates. Candidate Release CLI/GUI acceptance and unit totals are recorded in `docs/checkpoint.md`.



FirmwareScope 0.9.0 builds on the verified 0.8.0 static/research/laboratory baseline with an offline, evidence-driven comparative forensics workbench: persistent investigation cases, evidence/hypothesis/finding/link tracking, cross-domain platform discrepancy analysis, firmware change-impact projections, deterministic reports, portable metadata-only case bundles and typed research-graph integration. Core implementation is in `src/forensics/*`, `src/research/CorpusIndex.*` (additive schema v3), `src/cli/ForensicsCli.cpp`, `src/app/ForensicsController.cpp` and `qml/pages/InvestigationPage.qml`; existing static analysis, research corpus, laboratory, project schema v4 and CLI schemas/exit codes are preserved.

## Corpus schema v3 and cases

`CorpusIndex` additively migrates existing v1/v2 corpora to v3 in one transaction on open, preserving all prior tables/data: `hardware_observations`, `experiment_campaigns`, `campaign_experiment_links`, `investigation_cases`, `case_evidence`, `case_hypotheses`, `case_findings`, `case_evidence_links`, `bundle_verifications` plus indexes. Migrations v1→v2→v3 are tested for data preservation, idempotence and integrity. JSON schema and project schema v4 are unchanged.

An investigation case (`firmwarescope.investigation.case.v1`) records id, title, description, status, timestamps, analyst metadata (firmware SHA-256 references, observation SHA-256 references, experiment/campaign IDs, notes as untrusted analyst interpretation). Evidence records (`case_evidence`) distinguish `available`, `missing`, `redacted`, `superseded`, `unresolved_in_corpus` and `unverifiable` availability; references to observations/firmware carry a domain and optional source reference/digest. Incomplete or missing evidence is reported as unavailable, never fabricated; redacted fields/markers remain explicit. Hypotheses (`proposed/supported/refuted/inconclusive` or documented statuses) and findings (`analyst_authored`, `derived_from_evidence`, ...) are analyst-authored interpretations separate from parser/tool facts; evidence links record `supporting`, `contradicting` or `contextual` relations with notes and are user-defined evidence in the graph.

CLI `case create|list|show|update|delete|add-evidence|add-hypothesis|add-finding|link-evidence|unlink-evidence|hypothesis-status|timeline|report|bundle` and the QML *Investigation Workbench* page cover the lifecycle; case deletion requires explicit `--yes` and cascades only case-owned child rows. `case show`/`case timeline` include evidence availability, hypotheses, findings, evidence links, corpus observation resolution and bundle verification history.

## Platform forensics and domain separation

`PlatformForensics.{h,cpp}` produces bounded `PlatformSnapshot` records from validated exchange documents (`platform_inventory`, `firmware_identity`, `virtual_laboratory_observation`), lab experiments/static observations, corpus firmware records and static firmware observations. Snapshots preserve domain, provenance, source kind, synthetic flag, missing/inferred/conflicting/redacted fields and explicit evidence lists. `resolvePlatformIdentityPair` compares only strong identity fields with documented normalization and returns `exact`, `partial`, `ambiguous`, `conflicting` or `unavailable` with matched/mismatched/unavailable field lists and an explanation; names or matching product strings alone never prove identical platform or compatibility. `platformSnapshotFromSourceSpec` resolves CLI/UI sources `observation:<path>`, `observation-sha:<sha>`, `firmware:<file>`, `firmware-sha:<sha>`, `experiment:<result.json>` and `corpus-firmware:<sha>` read-only (corpus required for `-sha` specs).

`comparePlatformEvidence` builds `firmwarescope.platform.discrepancy-matrix.v1` rows with statuses `consistent`, `different`, `missing_source_a`, `missing_source_b`, `incomparable`, `ambiguous`, `unsupported`, per-field normalization rule, explanation and evidence. Rows for physical vs virtual domains are marked domain-separated; matched values are not equated across domains and differing values are not asserted to be hardware/firmware defects. Synthetic/mixed domains (e.g. synthetic hardware fixture vs virtual runtime observation) are reported honestly as `synthetic_mixed` rather than `physical_vs_virtual`; same-domain/unknown/missing/redacted fields are handled explicitly. Discrepancy reports are observations only: no vulnerability, defect, compatibility or causation conclusion is invented. `platform resolve` resolves identity matches across supplied sources; `platform compare` emits the reproducible matrix JSON.

## Firmware change-impact projection

`ChangeImpact.{h,cpp}` transforms an existing `firmwarescope.semantic-comparison.v1` JSON plus optional embedded delta/component delta/experiment comparison summaries into `firmwarescope.change-impact.v1` with ten domains: ACPI tables and AML methods, executable metadata, dependency declarations, firmware configuration metadata, boot-related structures, platform initialization, embedded filesystems, software components, experimental observations and a general/structural bucket. Rows distinguish confirmed structural/metadata classes from `potential_functional_change`/requires-investigation markers, provenance source, old/new hashes, evidence references and confidence; `potentialFunctionalChange` is a structural heuristic requiring human analysis, not a behavioral or vulnerability claim. Domain summaries include explicit limitations (`not a vulnerability`, `not behavioral proof`, `heuristic only`, `never proves runtime behavior`, `causality`). `impact --semantic` supports labels, embedded/component deltas, experiment comparison files, evidence refs and `--output`; inputs/outputs are bounded and input validation rejects wrong schemas.

## Reports and portable bundle export

`CaseWorkflow.{h,cpp}` builds deterministic `firmwarescope.case-report.v1` JSON, Markdown and escaped HTML reports from case records and optional platform comparisons/change impact/experiment comparisons. Reports include evidence availability, hypotheses/findings, supporting/contradicting links, platform matrix, impact summary, bundle verification history, warnings and limitations; HTML escapes all untrusted text. Reports are written only to explicit output paths with no-clobber semantics unless `--force`; no firmware bytes/raw logs/secret values are included. Portable bundles and redaction/integrity/signature details are documented in `docs/evidence-integrity.md`.

## Experiment campaigns and reproducibility

Campaign manifests/workspaces, bounded concurrent scheduling, caching, interruption/reconciliation, regression matrices and result comparison are documented in `docs/experiment-campaigns.md`. Real local acceptance covers trusted-profile campaign creation, repeated reference execution with cache reuse (`cached=true, executed=false`, provenance note "not a new execution"), instrumented execution, regression/comparison output and corpus campaign metadata; synthetic CLI acceptance covers validation, resource-budget rejection, planning (`--dry-run`, no QEMU execution), reconciliation and cache tamper rejection.

## AI assistance and evaluation

The local assistant adds an `investigation` context scope built from bounded case/platform/observation/campaign metadata (documents/records only, no tools or execution authority), EN/RO prompts with rules for cross-domain evidence, citation copying, conflict handling, missing/redacted evidence abstention, identity ambiguity, correlation vs causation, signature vs factual correctness and hostile imported metadata, plus an independent 10-case `investigation-v1` evaluation dataset/rubric. Deterministic unit tests score all 10 cases including citation/forbidden-assertion/abstention checks. Live local loopback Ollama `gemma3:4b` measurement: **10/10 citation-correct, 10/10 factual-consistent, 0 unsupported assertions, 0 empty responses, 2/2 abstention rubric matches, median 1,509 ms** (min 1,234 / max 1,998 / mean 1,623.4 ms; report `/tmp/opencode/ai-eval-ollama-investigation-v1.json`, not committed). `llama-server` remains absent/mock-only; the rubric is deterministic phrase/citation heuristics, not semantic entailment or a model-quality guarantee.

## UI and accessibility

`qml/pages/InvestigationPage.qml` is integrated into `Main.qml` as the Investigations workspace with two dense tabs: *Cases & Evidence* (case list/filter, create, evidence/hypothesis/finding/link actions, case detail/timeline/availability) and *Observations, Platform & Bundles* (import/exchange validation, observation list, platform compare/resolve, change impact, report export, bundle export/verify/import, verification state/limitations). All new user-visible strings use Qt translation helpers and the Romanian catalog is complete; the offscreen `investigationWorkspaceAndCampaignWorkflow` test exercises case creation, observation import/dedupe, evidence/hypothesis/finding/link actions, platform comparison, semantic impact, report generation, bundle export/verification/redaction, assistant investigation scope and campaign creation/dry-run/reconcile with QML warnings gated. Physical desktop/screen-reader/HiDPI manual checks remain required and were not performed.

## Honest limitations

- Cases/evidence/hypotheses/findings and platform/impact outputs are metadata/structural or analyst-authored evidence; they do not prove firmware safety, vulnerability, malicious intent, hardware compatibility or causation. Missing/redacted data stays unavailable; no inference fills gaps.
- Platform domain separation is explicit, but the CLI acceptance fixtures are synthetic/virtual so cross-domain CLI comparison reports `synthetic_mixed`; physical-vs-virtual behaviour is covered by unit tests with explicit snapshot domains and was not measured on real physical hardware.
- Bundle integrity/signature states are separate from trust and factual correctness; redaction is deterministic pattern-based and needs human review. At 0.9.0 release HardwareScope itself was not available for live Rust interop validation (synthetic fixtures/schema only); rc.2 later exercised real HardwareScope 0.10.0 metadata exchange with two unresolved v1 ambiguities and an external telemetry defect recorded in `docs/hardwarescope-integration-rc2.md`.
- Performance numbers are single-host local observations from `/tmp/opencode/fwload09-release.json` (see `docs/performance.md`), not cross-host guarantees; physical desktop checks and native Romanian translation review remain manual.
