# FirmwareScope 1.2.0-dev — Binary Intelligence, Component Lineage and Supply-Chain Research

This document describes the implemented `1.2.0-dev` binary research subsystem on branch
`development/1.2.0`, built from the verified `development/1.1.0` tree while preserving immutable
`1.0.0-rc.3` on `main` (`11e605b`). Everything here is static, offline and read-only: no firmware
is flashed, executed, mounted or modified; no raw devices, `/dev/mem`, sudo, network upload,
production signing keys or system package changes are used; no vendor artifact is committed.
`1.2.0-dev` is a development milestone, not a final release or project-license decision.

## 1. Existing capabilities preserved and extended

The repository already contained metadata-level executable similarity (`ExecutableSimilarity`),
function-level comparison (`FunctionCompare`), component lineage (`ComponentLineage`), SBOM
evolution (`SbomEvolution`), source provenance matching, persisted corpus queries and a research
knowledge graph. The 1.2.0 work extends those subsystems rather than replacing them:

- Existing `similar`, `function-compare`, `lineage`, `sbom-diff`, `fs-diff`, `source-match`,
  `graph`, `dossier`, corpus v1/v2/v3 migration paths, exchange v1 canonicalization and the native
  Research Corpus page remain available. Existing export/schema identifiers are unchanged except
  the additive corpus schema version bump from v3 to v4.
- Existing 1.1.0 CBFS lifetime correction (`EmbeddedNode&` invalidated by vector growth replaced
  by index access) is preserved; all parser/sanitizer/fuzz tests still cover it.
- Ghidra analysis cache identity now includes parser version, export schema, function feature
  schema, analysis profile identifier, payload hash, Ghidra version and analysis parameters. A
  stale cache entry is rejected rather than reused. No imported binary is executed.
- A repository-wide stale normalized-content identity defect was found during real OpenWrt
  acceptance: ELF binaries stripped of section headers (sstrip-style) previously all produced the
  same hash of empty section lists. Sectionless ELF feature/identity support now falls back to
  hashed supported `PT_LOAD` segment bytes and explicitly records the content basis. Sectionless
  and section-bearing binaries are never conflated.

## 2. Versioned feature model

Source: `src/research/BinaryResearch.{h,cpp}`.

- Feature schema: `firmwarescope.binary-features.v1` (`schemaVersion = 1`).
- Extraction algorithm: `firmwarescope.binary-feature-extraction.v1`.
- Extraction configuration: `format+arch+sections+imports+exports+libraries+build-metadata/v1`.
- Similarity algorithm: `firmwarescope.structural-weighted-jaccard.v1`.
- Policy: `firmwarescope.similarity-policy.v1`.

Every feature record preserves the artifact SHA-256, original artifact bytes digest, normalized
content digest, firmware/container scope, format, architecture, bit width, endianness, size,
supported section hashes/flags, ELF `PT_LOAD` segment hashes/flags, SONAME, interpreter, needed
libraries, PE/TE imported libraries, normalized import/export identities, build ID, compiler
comment, stripped state, symbol counts, content-identity basis, feature availability/limitations
and extraction schema/algorithm identities. Feature records contain metadata only and are stored in
SQLite; executable payloads are never copied into the corpus.

Distinct identity concepts are kept separate: original artifact SHA-256, raw executable digest,
normalized supported-content digest, structural feature score, function-body/normalized hash,
analysis-tool provenance and component observation identity. Approximate scores and normalized
fingerprints are never presented as cryptographic identities, source-code proofs or behavioral
equivalence.

### Normalized structural dimensions

`binaryFeatureDimensionTokens()` yields deterministic sorted token sets:

| Dimension | Default weight | Tokens |
| --- | --- | --- |
| `section_content` | 0.30 | Non-metadata section SHA-256 hashes; if no section table exists, supported `PT_LOAD` segment SHA-256 hashes with explicit basis |
| `section_layout` | 0.15 | Section name + size bucket + executable/writable flags; `PT_LOAD` fallback when sections are unavailable |
| `imports` | 0.15 | Normalized imported symbol identities (leading-underscore/toolchain boilerplate excluded) |
| `exports` | 0.15 | Normalized exported symbol identities (leading-underscore/boilerplate excluded) |
| `libraries` | 0.15 | Declared needed/imported library names, basename-normalized; PE/TE names case-normalized |
| `build_metadata` | 0.10 | SONAME, interpreter, normalized compiler comment and build-ID tokens |

Weights are explicit defaults and can be passed programmatically. Missing/unavailable dimensions
are excluded from scoring and listed explicitly; no absent metadata is treated as a zero-valued
negative. Cross-architecture and cross-format comparisons skip section-content/layout dimensions
entirely and may compare only metadata/interface/library evidence. Machine instruction sequences
are never compared across architectures or formats.

## 3. Exact matching

Source: `findExactBinaryMatches()`, `binary-exact` CLI and native workspace.

Explicit classes:

1. `exact_full_bytes`: identical full executable/artifact SHA-256 across every indexed occurrence,
   preserving firmware, container/scope, path, origin, derivation and provenance.
2. `exact_normalized_content`: identical normalized supported-content digest for the same
   format/architecture (for example symbol-table, debug/metadata or layout differences) while
   full-file digests differ.
3. `exact_section_content`: identical set of supported non-metadata section-content hashes for the
   same format/architecture.
4. `exact_segment_content`: identical set of supported `PT_LOAD` segment-content hashes when
   section tables are unavailable (for example sstrip-stripped ELF).

Identical normalized metadata alone is never reported as an exact byte match. Duplicate modules in
different container locations, duplicate filenames and identical payloads across firmware
revisions are indexed as separate occurrences and linked through artifact hits; the corpus index
uses dedicated artifact/raw/normalized indexes rather than quadratic scans.

## 4. Approximate similarity and candidate retrieval

- Weighted Jaccard per available dimension; the final score is normalized over compared dimension
  weights only. `featureCoverage` records the compared weight fraction. A minimum compared weight
  of 0.25 is required before applying thresholds; otherwise the result is explicitly
  `inconclusive_insufficient_features`.
- Threshold policy defaults: high candidate `>= 0.75`, partial `>= 0.50`, weak `>= 0.30`. These are
  documented heuristic research thresholds, not calibrated probabilities. The result contains
  every dimension's availability, compared state, key/weight/score, shared/old/new counts,
  bounded shared/old-only/new-only samples, matching/conflicting feature samples, threshold used,
  algorithm/policy/feature schema versions and limitations.
- Exact normalized/section/segment identity is reported only with the corresponding content basis;
  raw full-byte equality always wins.
- Cross-architecture/format results are `cross_architecture_metadata_candidate` or
  `cross_format_metadata_candidate` only when metadata/interface/library evidence meets the weak
  threshold; otherwise they are `inconclusive_architecture_boundary` or
  `inconclusive_format_boundary`. `instructionComparisonPerformed=false`.
- Candidate retrieval (`BinaryFeatureIndex`) uses an inverted token index plus exact raw,
  normalized and section-hash maps. It filters architecture/format and a configurable size window
  before detailed scoring, caps postings/tokens/candidates/comparisons/results, and reports
  `truncated`, `truncationReasons`, candidate counts and per-result retrieval reasons. Candidate
  generation is separate from scoring and is never unrestricted all-pairs comparison.
- Defaults: 128 postings per token queried, 256 candidates, 512 comparisons, 100 results, minimum
  size ratio 0.25, 2,048 indexed tokens per record and 1,024 postings stored per token. Bounds are
  explicit in JSON and CLI flags.

## 5. Function feature extraction and correspondence

Source: `src/research/FunctionCompare.{h,cpp}`.

- Function feature schema `firmwarescope.function-features.v1`, extraction
  `firmwarescope.function-feature-extraction.v1`, correspondence algorithm
  `firmwarescope.function-correspondence.v1`.
- Existing bounded ELF symbol/PE-TE export extraction and Capstone static disassembly are retained.
  Each function carries entry, size/offset, symbol/alias flags, analysis origin
  (`capstone-elf-static`, `capstone-pete-static`, `ghidra-headless-export`), raw/normalized/structure
  hashes, instruction counts, linear-scan block estimate, constants, inline string references,
  callers/callees, normalized instruction sequence/shape and limitations.
- Correspondence states distinguish exact function bytes, exact normalized instructions,
  same-symbol changed content, plausible/renamed matches, ambiguous multiple candidates, unmatched
  old/new, incomparable across architecture/format and unavailable analysis. Similarity is a
  normalized instruction LCS ratio (`similarityBasis=normalized_instruction_lcs`), evidence only.
- Ambiguity is explicit: multiple equivalent candidate functions remain ambiguous rather than
  forcing a one-to-one assignment. An ambiguous candidate is not consumed so another function can
  provide stronger evidence.
- Ghidra-derived comparisons use the same model with `analysisOrigin=ghidra-headless-export`;
  pseudocode is never executed or claimed as source code.

## 6. Component identity, lineage, dependencies, SBOM and advisory boundaries

- Existing component inventory/provenance and `ComponentLineage` remain the basis for component
  evolution. Exact shared artifact content, observed version changes, structural similarity,
  documented source associations and analyst metadata are kept distinct; similarity alone never
  establishes ancestry or chronology. Timeline ordering uses documented release dates when present
  and otherwise explicitly states import order.
- Dependency research (`src/research/DependencyResearch.{h,cpp}`) resolves declared ELF
  `DT_NEEDED`, PE/TE imported library declarations, and declared package-manager `Depends`
  metadata only against candidates indexed in the same selected firmware scope. States:
  `declared_resolved_unique_candidate`, `declared_ambiguous_multiple_candidates`,
  `declared_missing_from_inspected_scope`, `declared_unsupported_syntax` and
  `declared_runtime_resolution_unknown`. `rpath`/`runpath` are preserved on nodes but never treated
  as runtime loader proof. Version constraints/architecture qualifications and alternatives are
  recorded but not evaluated. Declared cycles are computed only over uniquely resolved edges.
  `projectDependencyImpact()` performs bounded reverse declared-dependency traversal and explicitly
  states it is not runtime reachability, loading or vulnerability propagation.
- Existing SBOM export/validation is preserved. `compareSbomDocuments()` compares two SPDX 2.3 or
  CycloneDX 1.5 documents with validation, detecting added/removed/version/license-metadata/evidence
  changes and declared relationship additions/removals. It distinguishes generated tool observations
  from externally supplied/unknown SBOMs, never treats `NOASSERTION` as a license conclusion and
  never assumes generated inventories are exhaustive.
- Offline advisory research (`src/research/AdvisoryResearch.{h,cpp}`) loads only an explicitly
  supplied `firmwarescope.advisory-db.v1` file, records dataset id/version/source/updated
  timestamp/file SHA-256 (warnings if absent), and correlates exact/prefix version metadata with
  observed components/packages. States distinguish potential version matches, probable matches,
  unknown versions and reference-only observations; no vulnerability applicability, exploitability
  or absence-of-risk claim is made. No automatic download/update exists.
- Existing forensic cases, evidence links and dossier `--comparison-file` can carry the JSON/Markdown
  research outputs as metadata-only evidence; new research never auto-creates a forensic finding or
  changes evidence state.
- Explicit persistent-case integration is implemented in `src/forensics/ResearchCaseIntegration`.
  The CLI command `case add-research-evidence` and the Binary Research page **Record result in case**
  action validate a completed successful report (`ok=true`), enforce an exact kind→schema mapping
  (binary exact/features/similar/search, function compare, dependency research/graph/impact, SBOM
  compare/evolution, component lineage, advisory match, binary eval, supply-chain eval), bound file
  reads to regular non-symlink files ≤32 MiB, digest the report bytes (SHA-256), extract bounded
  linked artifact/firmware hashes and store metadata-only case evidence with deterministic
  `res-<sha24>` id, domain `static_artifact`, source ref
  `research:<kind>:sha256:<digest>` and `autoGeneratedFinding=false`. Neither hypotheses nor
  findings are created; duplicate report references are refused instead of overwritten. The report
  itself is not embedded in the case bundle and its availability remains the analyst's responsibility.

## 7. Persistent corpus schema v4

Additive migration from populated v3 (and staged v2/v1) databases creates:

```sql
CREATE TABLE binary_features (
  firmware_sha TEXT NOT NULL REFERENCES firmwares(sha256) ON DELETE CASCADE,
  artifact_sha TEXT NOT NULL, schema_version TEXT NOT NULL, algorithm TEXT NOT NULL,
  format_key TEXT NOT NULL DEFAULT '', architecture TEXT NOT NULL DEFAULT '',
  bits INTEGER NOT NULL DEFAULT 0, endianness TEXT NOT NULL DEFAULT '',
  artifact_size INTEGER NOT NULL DEFAULT 0, raw_sha256 TEXT NOT NULL DEFAULT '',
  normalized_sha256 TEXT NOT NULL DEFAULT '', feature_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT '', PRIMARY KEY(firmware_sha, artifact_sha));
```

Indexes cover artifact, raw digest, normalized digest and architecture/format. Existing rows are
preserved; `openReadOnly()` refuses older schemas with an explicit migration-required error; a
writable open migrates in one transaction. Stored features are metadata JSON only (no bytes).
`replaceBinaryFeatures()` and `corpus rebuild` allow bounded regeneration. Feature storage on the
measured real corpora was 2.0 KiB–4.1 KiB per executable record (OpenWrt x86-64: 656,911 B / 162;
RAX40: 2,163,788 B / 727; ASUS 317: 1,118,466 B / 486); query plans use covering/index searches
for artifact, raw, normalized and architecture/format lookups.

## 8. Native QML workspaces

`qml/pages/BinaryPage.qml` adds a native **Binary Research** page with four tabs:

1. **Binary Intelligence** — target SHA, exact match groups, bounded candidate search, score,
   coverage, dimensions, matching/conflicting features, retrieval reasons, limitations.
2. **Function Compare** — local regular-file path inputs, bounded static comparison, side-by-side
   normalized evidence excerpts, similarity, confidence, ambiguity and limitations.
3. **Component Evolution** — old/new firmware selection, lineage/timeline analysis and observed
   SBOM metadata comparison, reusing the existing research corpus state.
4. **Dependency Research** — firmware scope, declared dependency edge states, node id selection,
   bounded reverse declared impact projection and a bounded `DependencyGraphView` rendering
   (`graphMode=binary-dependency`). The view consumes `dependencyGraphLayoutToJson()` output
   (defaults 160 nodes / 240 edges) with explicit unresolved/ambiguous placeholders, missing/
   ambiguous/unsupported node styling, node/edge counts, truncation and explanation; selecting a node
   fills the reverse-impact target field. Column layering is deterministic presentation, not runtime
   load order.

The page header also exposes a case-id field and **Record result in case** action that records the
currently completed research result as metadata-only case evidence in the same research corpus
(no hypothesis/finding creation). The assistant exposes a `binary` scope backed by a pure bounded
context builder; no firmware payload is included.

Expensive work runs on background jobs with cancellation; stale/empty/cancelled/unavailable states
are explicit. The QML uses constant non-layout-owned delegates and plain `ListView` models. Offscreen
Qt 6.10 host and Qt 6.4.2 container suites pass 19/19; the workflow including all four tabs passed
10/10 fresh-process cycles in the Qt 6.4.2 container. Offscreen captures are not physical desktop,
screen-reader or real-HiDPI acceptance.

## 9. Deterministic evaluation datasets and measured results

### 9.1 Binary/function evaluation

Manifest: `tests/fixtures/eval/binary-evaluation.json`; sources:
`tests/fixtures/research_source.cpp`, `research_lib_app.cpp`, `binary_eval_unrelated.cpp`, plus
`tests/fixtures/eval/generate_arch_fixtures.py` generating minimal valid ELF64 AArch64, RISC-V 64
and MIPS64 fixtures with shared interface metadata (deterministic, committed as small synthetic
binaries; never executed). CMake builds 14 labelled x86 variants (O0 baseline, O2 optimization,
renamed symbol, stripped symbols, modified implementation, added/removed function, build-ID
metadata change, shared library, byte-identical duplicate entry, stripped library,
extra-dependency library, linked consumer, unrelated executable, committed synthetic PE32+ fixture).
The manifest records source provenance per entry and pair ground truth (`exact_duplicate`,
`related_variant`, `unrelated`).

Actual release execution (`binary-eval`, bounded synthetic dataset):

| Metric | Result |
| --- | --- |
| Entries / declared pairs | 17 / 18 (1 exact duplicate, 11 related variant, 7 unrelated) |
| Cross-architecture / cross-format pairs | 3 / 2; explicit instruction-comparison boundary violations **0** |
| Candidate prediction at default policy (any non-inconclusive relation) | precision **0.8462**, recall **1.0000**, F1 **0.9167**, accuracy **0.8889** (TP 11, FP 2, TN 5, FN 0) |
| Exact full-byte precision / recall / F1 | 1.0000 / 1.0000 / 1.0000 (1 pair) |
| Candidate retrieval recall | 10/10 = 1.0000 for compatible related pairs |
| Function correspondence (4 declared pair tasks, 12 expected mappings) | TP 12, FP 0, FN 0; precision/recall/F1 1.0000 (scope restricted to listed expected functions) |

Threshold sweep for same-architecture/format compatible pairs (13 pairs; one cross-architecture
`related_variant` metadata pair is counted in overall prediction but not in the sweep):
`0.30 → P 0.833/R 1.000`; `0.40/0.50/0.60 → P 1.000/R 1.000`; `0.70/0.75 → P 1.000/R 0.800`;
`0.80 → P 1.000/R 0.500`; `0.90 → P 1.000/R 0.400`.

The two false positives at the default weak threshold are unrelated small ELF executables scoring
0.364/0.376 on shared layout/build metadata; this is low-specificity weak evidence, not probability
calibration. Cross-architecture AArch64↔RISC-V metadata candidates are reported as
`cross_architecture_metadata_candidate` with `instructionComparisonPerformed=false`; an AArch64
versus MIPS64 unrelated pair and an x86-64 versus AArch64 pair remain negative. Dataset size is
small and source-controlled; metrics are not a general accuracy guarantee. Thresholds were not
tuned on a disjoint holdout set.

### 9.2 Component identification, dependency resolution and ambiguity evaluation

Manifest: `tests/fixtures/eval/supply-chain-evaluation.json`; implementation
`src/research/SupplyChainEvaluation.{h,cpp}`, CLI `supply-chain-eval` and CTest
`research:supply-chain-eval`. All fixtures are synthetic, deterministic and never executed.

- **Component cases (7 cases, 8 expected positive identities, 1 negative control):** build a
  bounded in-memory `EmbeddedAnalysisResult` (text evidence lines, package manifests, executable
  symbol metadata) and execute the real `analyzeEmbeddedComponents()` pipeline with the bundled
  reference DB. Cases cover confirmed OpenSSL package/version, probable EDK II identification,
  reference-only vendor strings, multiple component identities, explicit version conflict,
  multiple reference-only records and a negative unrelated control. Scored per component id/state/
  version/conflict; generated unknown notice findings are excluded from the evaluated universe.
- **Dependency cases (2 cases, 9 expected declared edges):** generate deterministic `newc` CPIO
  fixtures from safe synthetic fixture files/text, index them in a temporary schema-v4
  `CorpusIndex`, and execute the real `analyzeCorpusDependencies()`. Cases cover uniquely resolved
  declarations, missing-from-inspected-scope declarations, unsupported alternative syntax, and two
  artifacts sharing a declared library basename producing explicit ambiguity with candidate set 2.
- **Ambiguity cases (5 cases):** component conflict detection, multi-identity component matches,
  ambiguous dependency candidate set, unresolved missing declaration, and a bounded
  `BinaryFeatureIndex` top-tie check producing two equal top-ranked candidates for duplicate-fixture
  occurrences.

Measured result on the manifest (`supply-chain-eval` locally, 0.04 s):

| Metric | Result |
| --- | --- |
| Component identification | 7/7 cases exact; TP 8, FP 0, FN 0, true-negative cases 1; precision **1.0000**, recall **1.0000**, F1 **1.0000** |
| Dependency resolution | TP 9, FP 0, FN 0; precision **1.0000**, recall **1.0000**, F1 **1.0000** (2 cases) |
| Ambiguity/marker detection | 5/5 detected; recall **1.0000** (conflict/multi-candidate, ambiguous/unresolved dependencies, binary top-tie) |

Limitations: these are measured regression metrics over a small synthetic labelled dataset, not
production accuracy guarantees, probability calibration, source-code evidence or proof of
vulnerability/behavior. Component cases exercise reference metadata and supplied synthetic findings
rather than arbitrary real firmware distributions; dependency resolution checks declared states
within one synthetic scope and does not implement version-constraint solving, runtime loader rules
or global absence; ambiguity cases verify explicit conflict/candidate markers rather than semantic
disambiguation. Malformed/unsupported manifest schema and bounded case limits are unit-tested.

## 10. Resource limits, fuzzing and memory investigation

- Payload feature extraction bound: 128 MiB; max 512 sections, 64 segments, 4,096 symbols,
  512 libraries; JSON feature documents bounded (validated ≤4 MiB per stored row); 50,000 feature
  records per replacement, 64 candidates per declaration, 40,000 stored edges, 10,000 nodes and
  bounded cycle traversal. Evaluation bounds 512 entries/20,000 pairs. SBOM document comparison
  bounds 32 MiB input/20,000 entries/50,000 relationships. Advisory datasets default 8 MiB/1,024
  entries. All loops are cancellation-aware.
- Supply-chain evaluation defaults to 64 cases per category (bounded 1–256) and 64 MiB per fixture
  file (bounded ≤256 MiB) with explicit truncation warnings. Case-evidence report attachment reads at
  most 32 MiB regular non-symlink JSON files and rejects reports that do not match the declared
  kind/schema or `ok!=true`. Dependency graph presentation defaults to 160 nodes / 240 edges.
- The libFuzzer harness (`tests/fuzz/fuzz_firmware.cpp`) now also exercises feature extraction,
  similarity JSON/Markdown, inverted-index search, function inventory/comparison, and SBOM compare
  on bounded hostile input.
- Final local 20 s libFuzzer run (`-max_len=4096 -timeout=3 -rss_limit_mb=2048`, Clang 21,
  ASan+UBSan+fuzzer): **2,345 runs in 22 s, 0 findings, peak RSS 1,498 MB**
  (`.artifacts/1.2.0-dev/fuzz-1.2.0-dev-final.log`). A 10 s run with
  `ASAN_OPTIONS=quarantine_size_mb=32:thread_local_quarantine_size_kb=64:detect_leaks=1` executed
  1,464 runs with peak RSS 751 MB (0 findings); an 8 s empty-corpus run executed 5,772 runs with
  peak RSS 717 MB. Earlier 15 s default-quarantine runs showed 1,369–1,424 MB.
- Investigation conclusion: the high RSS is dominated by ASan quarantine/coverage instrumentation
  and corpus/harness allocations, not a demonstrated parser leak; LeakSanitizer-seeded runs produced
  no findings and reducing quarantine roughly halves peak RSS. No sanitizer diagnostics were
  suppressed to obtain lower numbers. Earlier CBFS lifetime bug remains fixed and regression-tested.
- Final post-integration 20 s libFuzzer run on the updated 1.2.0-dev tree: **4,990 runs in 21 s, 0
  findings, peak RSS 1,278,108 KiB** (`/usr/bin/time -v`, Clang 21 ASan+UBSan+fuzzer, same bounds;
  `.artifacts/1.2.0-dev/fuzz-1.2.0-dev-final2.log`).
- 20-minute standard qualification endurance was rerun on the updated 1.2.0-dev tree
  (`.artifacts/1.2.0-dev/endurance-1.2.0-dev/`): **11,269 completed cycles / 1,200,089.978 ms**
  (100 ms pacing; median 5.346 ms, p90 6.772 ms), 240 resource samples, RSS start 29,464 KiB /
  reported peak 28,808 KiB / sampled max 29,480 / final 23,936 KiB, FDs 5→5 (peak 5), threads
  1→1, children 0→0, queue depth 0, temp peak 3,034,265 B / final 1,189,467 B (no leftovers),
  113 backup/verify/restore cycles, 226 health checks, cancelled import rejected in 17.95 ms and
  cleanup 26.61 ms median; sequential real QEMU/OVMF acceptance passed before and after
  (reference/instrumented ~1.4–2.0 s; timeout cleanup 3,301 ms). This is a single-host measurement,
  not multi-day or cross-host proof; Ghidra phase was not included because real Ghidra remains
  blocked by the local Java version mismatch.

## 11. Real read-only acceptance (authorized local artifacts)

Release measurements and JSON artifacts are under `.artifacts/1.2.0-dev/release-acceptance/`.

| Artifact | Identity / scope | Measured result |
| --- | --- | --- |
| OpenWrt 23.05.5 x86-64 combined image (official, checksum verified) | SHA-256 `9a720d0f...ab48eb91`, 126,353,408 B | Corpus add 2.33 s / 239,864 KiB; 1,301 artifacts (partial Linux-analysis bound), 162 binary features (94 PT_LOAD basis, 68 sections), 152 packages, 22 components, DB 14,274,560 B; exact busybox group 1 full-byte occurrence (no false normalized group); search 162 indexed, 20 generated/compared, 0.02 s; dependency graph 314 nodes/727 declarations (724 resolved, 3 missing, 0 cycles), 0.04 s; reverse impact on `package:opkg:libc` 146 affected declared dependents, 0.04 s |
| OpenWrt 23.05.5 MediaTek Filogic FIT (official, checksum verified) | SHA-256 `0f44eaf9...07953d4e`, 11,010,653 B | Corpus add 1.70 s / 198,816 KiB; 1,404 artifacts, 178 features, 172 packages, 41 components, DB 15,466,496 B; dependency graph 350 nodes/857 declarations (854 resolved, 3 missing, 0 cycles), 0.05 s |
| NETGEAR RAX40 `V1.0.6.106_1.0.1` (owner-authorized local, read-only) | SHA-256 `f05acc7e...1c75be417`, 39,706,833 B | Corpus add 6.22 s / 278,480 KiB; 4,185 artifacts (partial), 727 features, 467 packages, 24 components, DB 31,240,192 B; dependency graph 1,194 nodes/4,303 declarations (4,250 resolved, 53 missing in bounded scope, 0 cycles), 0.15 s. `FunJSQ` string/component/path searches returned 0 within indexed bounds; this does NOT establish absence or presence of FunJSQ; a reference alone would also not prove installation |
| ASUS G614FM BIOS 317 (owner-authorized local, read-only) | SHA-256 `2fd69739...8bb07806952`, 33,556,480 B | Corpus add 1.96 s / 214,752 KiB; 3,595 artifacts, 486 features, 2 components, DB 20,811,776 B; 0 declared dependency edges; ASUS 303 is not present locally and requires a user-supplied authorized artifact/URL (no substitute motherboard image was used) |

OpenWrt SPDX/CycloneDX generation from `embedded-components`: SPDX 2.3 27,359 B / 23 packages,
CycloneDX 1.5 47,477 B / 22 components; self-comparison of the real SPDX document passed with 23
unchanged entries and `generatedByFirmwareScope=true`. No comparison between two different real
OpenWrt revisions is claimed because only one verified revision per target was available in this
acceptance. A synthetic owner-authored advisory dataset (explicitly labelled non-real, not
downloaded) correlated `busybox 1.36.1-1` as a potential version match (`SYNTHETIC-0001`, unconfirmed
applicability) with dataset identity/version/source/updated timestamp preserved; no vulnerability
applicability is asserted.

## 12. Reproducible CLI workflows

All commands use the existing CLI conventions (`--json`, explicit `--output` with `--force` refusal
otherwise); headless commands do not require GUI initialization.

```sh
# Feature extraction and direct explained similarity (does not execute input).
firmwareScope binary-features path/to/executable --json
firmwareScope binary-similar old/executable new/executable --format markdown --json
firmwareScope binary-similar old/executable new/executable --json

# Corpus-backed research.
firmwareScope corpus create /path/to/new-corpus
firmwareScope corpus add /path/to/new-corpus authorized.bin --label "..." --manufacturer "..." \
  --family "..." --model "..." --version-label "..." --provenance "..." --deterministic-timestamps --json
firmwareScope binary-exact /path/to/new-corpus <artifact-sha256> --json
firmwareScope binary-search /path/to/new-corpus --target <artifact-sha256> \
  --limit 50 --max-candidates 256 --json
firmwareScope binary-deps /path/to/new-corpus <firmware-sha256> --limit 5000 --json
firmwareScope binary-deps /path/to/new-corpus <firmware-sha256> --impact artifact:<sha256> --depth 3 --json
firmwareScope advisory-match /path/to/new-corpus --advisory-db offline-advisories.json --json

# Function/SBOM comparison and deterministic evaluation.
firmwareScope function-compare old.elf new.elf --format markdown --output function-report.md
firmwareScope sbom-compare old.spdx.json new.spdx.json --format markdown --output sbom-delta.md
firmwareScope binary-eval tests/fixtures/eval/binary-evaluation.json \
  --fixture-dir build/release/tests --json --output eval.json
firmwareScope supply-chain-eval tests/fixtures/eval/supply-chain-evaluation.json \
  --fixture-dir build/release/tests --json --output supply-chain-eval.json

# Persistent-case evidence attachment (metadata-only; validates kind/schema; never creates findings).
firmwareScope case add-research-evidence --corpus /path/to/corpus --case CASE_ID \
  --kind dependency_research --input dependency-report.json --title "Declared dependency research" --json
```

Markdown reports include methodology/schema/algorithm identifiers, compared scope, dimension
tables, evidence samples, truncation and limitations; they never embed executable payloads. JSON
reports are deterministic for identical inputs/configuration except explicit timestamps.

## 13. End-to-end workflow mapping

- **A (compatible executable matches):** `binary-features` + `binary-similar` explain exact
  normalized/section identity and approximate dimensions without executing binaries.
- **B (source-controlled variants and function quality):** `binary-eval` on the 14-entry manifest
  reports measured binary/function metrics and threshold trade-offs.
- **C (embedded filesystem dependency graph):** corpus index OpenWrt/RAX40 read-only, run
  `binary-deps` and inspect declared resolved/ambiguous/missing edges and reverse declared impact.
- **D (longitudinal lineage):** `lineage` and the Component Evolution tab preserve observed
  version/presence changes, explicit parent metadata and import-order chronology boundaries; the
  synthetic corpus tests exercise multiple revisions and a byte-identical duplicate entry.
- **E (SBOM generation/comparison):** `embedded-components --format spdx|cyclonedx` plus
  `sbom-compare` validates/generated vs external bases and reports metadata deltas honestly.
- **F (indexed bounded search):** corpus v4 feature index + `binary-search` with explicit
  candidate generation/comparison/result caps and truncation reasons.
- **G (forensic investigation):** export reports/JSON and attach them via
  `case add-research-evidence` (validated kind/schema, bounded regular file, deterministic
  `res-<sha24>` evidence id, report SHA-256 and linked hashes in metadata) or the Binary Research
  page **Record result in case** action; evidence references remain metadata-only with explicit
  limitations and never auto-create hypotheses/findings. Duplicate references are refused rather than
  overwritten; symlinks are rejected; the report itself is not embedded in the case bundle.
- **H (redacted metadata-only report):** new JSON/Markdown outputs contain hashes, offsets, paths
  where explicitly requested and evidence summaries; they never include firmware bytes or
  extracted executable payloads. Existing redaction/dossier integrity mechanisms remain available.

- Existing GitHub Actions `CI` was dispatched on `development/1.2.0` at evidence commit
  `1e35cb58042119ae374c16d00b7bc434e2b7b9e4` (implementation `c079371`): **run 50677349377
  completed success on all six jobs** (`hygiene`, `linux-debug`, `linux-release`, `sanitizers`,
  `tsan`, `fuzz-smoke`); `main` was not merged or modified.

## 14. Known limitations

- Similarity is static structural evidence, not source identity, ancestry, behavioral equivalence,
  vulnerability impact or security proof; false positives at weak thresholds are expected.
- Supported executable formats are ELF/PE/TE only; feature availability can be absent (for example
  no imports/exports/sections). Sectionless ELF content identity uses `PT_LOAD` segment bytes, not
  a complete reconstruction of original sections.
- Function analysis relies on available symbols/exports and bounded linear Capstone disassembly
  (not recursive-descent function recovery or decompilation); stripped binaries may have no
  discoverable functions. Ghidra-derived comparison requires real Ghidra acceptance; the local
  Ghidra 12.2 snap requires Java 25 while the host provides Java 17, so real Ghidra `[real]`
  acceptance was attempted and remains blocked/skipped in this environment (not claimed as pass).
- Dependency resolution is name-based within one explicitly indexed firmware scope; missing
  libraries/packages may exist outside parsed/truncated regions or in other scopes. Runtime loader
  rules, rpath/runpath selection, version constraints, alternatives, activation and reachability
  are not resolved. Ambiguous names remain ambiguous. ASUS 317 is UEFI/UEFI-capsule evidence with
  no declared package dependency edges; RAX40 rootfs/embedded analysis hit explicit truncation
  bounds and is `partial`.
- Advisory correlation requires explicit owner-supplied offline datasets and only reports
  version/name metadata matches with unconfirmed applicability; absence of matches is not evidence
  of safety. No advisory dataset is bundled or downloaded.
- Real acceptance is single-host, bounded and read-only; corpus `partial` states/traces must be
  respected. `dtc`/`ifdtool`/`cbfstool`/`dumpimage`/`mkimage` remain unavailable locally and those
  differential checks remain explicitly skipped; earlier OpenWrt/RAX40/ASUS boundaries apply.
- Supply-chain evaluation metrics are measured on a small deterministic synthetic labelled
  dataset; they are not production accuracy guarantees. Evaluation does not solve version
  constraints, alternatives, runtime loader selection or semantic ambiguity. AI `binary` context
  and the 11-case `binaryAiEvaluationDataset()` are deterministic grounded-evidence/rubric checks,
  not semantic entailment; no live local-model evaluation is claimed for the binary dataset.
- Research case evidence stores only report metadata/reference (not report bytes or firmware
  payloads); report availability outside the case bundle is the analyst's responsibility, and
  attaching evidence does not verify external report authenticity beyond the recorded SHA-256.
- Offscreen QML screenshots and container lifecycle runs are not physical desktop, screen-reader,
  multi-monitor or real-HiDPI acceptance. Romanian translations are structurally complete
  (7,883 messages, 0 unfinished) but native linguistic review remains an owner gate. No final
  release, license, signing or publication decision is made.
