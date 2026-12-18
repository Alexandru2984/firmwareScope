# Persistent Research Workbench (0.7.0)

FirmwareScope 0.7.0 adds an offline, read-only research layer on top of the existing 0.6.0 analysis workspace. It stores indexed metadata/evidence only, never firmware bytes, and every comparison is labelled as observed, tool-derived or heuristic. All research code lives in `src/research` and is usable from the headless CLI without Qt Quick.

## Persistent corpus (`src/research/CorpusIndex`)

- A corpus is a directory containing a separate SQLite database `corpus.sqlite` (`firmwarescope.research-corpus.v1`, schema v1, WAL, foreign keys, `PRAGMA integrity_check` verification). Project stores remain schema v4 and are not changed.
- The database holds firmware metadata, content-addressed artifact metadata keyed by SHA-256, occurrence rows, symbols, strings, components, packages, certificates, filesystem observations, comparison/finding records, provenance links and explicit user metadata such as parent links and labels. **No firmware bytes, decompressed streams or extracted file contents are stored.**
- Artifacts record origin (`original`, `extracted`, `decompressed`, `reconstructed`, `normalized`, `external_tool_metadata`), derived flag, source offset (only where physically meaningful), provenance, tool version and bounded JSON metadata. Derived artifacts never claim physical firmware offsets.
- Indexing is bounded and cancellable: defaults cap 40,000 artifacts, 20,000 per kind, 120,000 symbols, 24,000 strings, 32 MiB artifact bytes and 384 MiB hashed bytes; parser/decompression/analysis limits still apply. Over-limit runs are stored as `partial` with explicit limitations. Firmware metadata (`label`, manufacturer, family, model, revision, version label, release date, architecture, OS, provenance, tags) is user/research supplied, never guessed.
- Operations: create, add, update metadata, remove index entry (never deletes the source image), list, show, summary, verify, rebuild index, integrity check and structured queries. Rebuild/remove/cleanup maintain shared artifact ownership so shared hashes remain while any occurrence references them; orphan artifacts are removed manually or by rebuild.
- Queries (`corpus query --mode artifacts|components|symbols|strings|firmwares`) are paginated/bounded and support filters by firmware, artifact/component kind, path/name/text and component identity.

## Executable and function similarity

- `ExecutableSimilarity` compares indexed executable metadata (section hashes/layout, normalized content, imports, exports, libraries, build IDs, SONAME, compiler metadata, symbol sets) using an inverted candidate index instead of all-to-all comparison. Levels are ordered explicit evidence classes: `exact_content`, `exact_normalized_content`, `structural_similarity`, `metadata_similarity`, `imported_function_similarity`, `partial_match_evidence`, `inconclusive`.
- `FunctionCompare` parses bounded ELF symbol tables/PE/TE exports, disassembles functions with Capstone and derives raw content hash, normalized instruction/structure hashes, constants, referenced strings, callees and a linear-scan basic-block estimate. Matching classifies exact content, exact normalized content, plausible match, ambiguous candidate, only-old and only-new, with instruction counts, longest-common-subsequence evidence and class-specific limitations. Imported Ghidra function results can be compared through the same classifier.
- Matching bytes, normalized instructions, strings or symbols **never prove behavioral equivalence, common source revision, malicious modification or ancestry**. Cross-architecture pairs never receive instruction-level equivalence claims.

## Component lineage and genealogy

- `ComponentLineage` orders firmware by explicit release date when available; otherwise the timeline basis is reported as `import_order_observation_only` and never treated as a release chronology.
- For each component identity the history reports first/last observation, observed versions, state (`exact_preserved_content`, `modified_content`, `rebuilt_component`, `renamed_artifact`, `moved_artifact`, `conflicting_evidence`, `referenced_only`, `single_observation`, `ambiguous_lineage`), confidence, evidence and limitations.
- Relations distinguish an explicit user-supplied `explicit_parent` (`confirmed_user_metadata`) from a `shared_content_candidate` (`heuristic_shared_content_only`, `inferredAncestry=false`). Shared artifact counts/ratios, family-relative added/removed component candidates are bounded (default 16 evidence entries) and version labels never imply chronology or ancestry.

## Filesystem and SBOM evolution

- `FilesystemEvolution` compares two parsed embedded filesystem trees (`fs-diff`) by path and content hash. It classifies added, removed, modified-content, metadata-only, renamed, moved and unchanged entries; records permissions, ownership, symlinks, hardlinks, executable metadata and library dependency changes; detects layout/repackaging-only differences; reports bounded text line diffs (default 128 KiB/400 lines), optional bounded executable comparison (8 MiB) and package added/removed/changed lists. Text/config diffs are data, never executed or interpreted as behavior.
- `SbomEvolution` compares corpus metadata for two firmwares (`sbom-diff`): component/package added/removed, version changes, newly resolved/unresolved version strings, identity/confidence/evidence changes, conflicts and declared dependency metadata changes. Evidence changes are reported separately from version existence; declared package metadata is not treated as an inferred dependency graph.

## Source-to-binary evidence matching

- `SourceProvenance` consumes an explicitly supplied, locally authored reference file (`firmwarescope.source-references.v1`, bounded to 8 MiB). Entries contain metadata such as component id/name, project, version, license/copyright text, version strings and optional reproducible reference binary hashes. The file is validated and treated as untrusted data; no repository is downloaded.
- Evidence classes are explicit: `source_explicitly_identified` (authoritative user package/inventory metadata), `exact_reproducible_binary` (SHA-256 match to a registered reproducible reference binary), `strong_component_identification`, `probable_source_association`, `external_reference_only`, `conflicting_source_evidence` and `insufficient_evidence`.
- Path/name matching only uses artifact basenames/names (never generated UEFI section description labels), and is weak evidence on its own. Shared strings, names, symbol subsets or version banners never establish a specific source revision; only an exact registered reproducible binary hash establishes that binary build match.

## Research queries, knowledge graph and dossiers

- `ResearchQueries` dispatches named corpus queries (`firmware_with_artifact`, `artifact`, `component`, `symbol`, `string`, `lineage`, `similar`, `provenance`, `graph`, …) to the relevant bounded engine and returns a typed `firmwarescope.research-query-result.v1` payload. Unknown queries return explicit errors.
- `ResearchGraph` builds a deterministic typed graph (`firmwarescope.research-graph.v1`) of firmware, revision, device model, container, filesystem, executable, function, component, source reference, certificate, ACPI object, finding, analysis artifact and artifact nodes; edges cover containment, derivation, replacement, exact content match, candidate similarity, references, depends-on, observation, source association and evidence support. Every node carries provenance and evidence class. Queries support focus, depth/neighborhood, limit, kind/type filters and truncation flags; IDs are deterministic.
- `ResearchDossier` builds/validates/serializes `firmwarescope.research-dossier.v1` embedded in the existing `firmwarescope.investigation-bundle.v1` envelope with `bundleKind: research-dossier`. A dossier holds firmware metadata, evidence references, findings with explicit classification/contradictions, comparisons (similarity, function compare, lineage, filesystem/SBOM evolution, provenance, graph), notes, known limitations, unresolved questions and tool versions. It never includes firmware bytes or extracted content, validates on build and on file read (32 MiB bound, schema/count/string checks, no symlink/non-regular files), detects tamper/schema mismatches and adds contradictions/warnings honestly. Markdown rendering is deterministic. `writeResearchDossierFile` uses the safe no-clobber report writer.
- `bundle inspect` reports `formatKey: research-dossier` and bounded section summary for dossier envelopes; `dossier inspect` performs dedicated schema/consistency validation.

## CLI reference (0.7.0)

```sh
firmwareScope corpus create DIR --json
firmwareScope corpus add DIR IMAGE [--label L] [--manufacturer M] [--family F] [--model M]
    [--version-label V] [--release-date DATE] [--tags a,b] [--parent-sha SHA] --json
firmwareScope corpus update DIR SHA256 [...metadata options...] --json
firmwareScope corpus remove DIR SHA256 --yes --json
firmwareScope corpus list DIR [--json]
firmwareScope corpus show DIR SHA256 [--json]
firmwareScope corpus summary DIR [--json]
firmwareScope corpus verify DIR [--json]
firmwareScope corpus rebuild DIR [SHA256|IMAGE] [--json]
firmwareScope corpus integrity DIR [--json]
firmwareScope corpus query DIR --mode artifacts|components|symbols|strings|firmwares
    [--firmware SHA] [--text Q] [--limit N] [--offset N] --json

firmwareScope research query DIR QUERY_KIND VALUE [--json]
firmwareScope similar DIR (--target SHA | --pairs) [--max-results N] [--output FILE] --json
firmwareScope function-compare OLD NEW [--output FILE] --json
firmwareScope lineage DIR [--output FILE] --json
firmwareScope fs-diff OLD_IMAGE NEW_IMAGE [--output FILE] [--format json|markdown] --json
firmwareScope sbom-diff DIR OLD_SHA NEW_SHA [--output FILE] [--json]
firmwareScope source-match DIR --references FILE [--output FILE] --json
firmwareScope graph DIR [--focus ID] [--depth N] [--firmware SHA] [--limit N] [--output FILE] --json
firmwareScope dossier export --corpus DIR --firmware SHA [--firmware SHA...]
    --output FILE [--format json|markdown] [--note TEXT] [--unresolved-question TEXT]
    [--include-lineage] [--include-similarity] [--include-sbom-diff]
    [--old SHA --new SHA] [--force] --json
firmwareScope dossier inspect FILE --json
```

Existing CLI exit codes and `--json` output conventions are preserved; all new outputs carry explicit schema identifiers (`firmwarescope.cli.corpus.v1`, `firmwarescope.executable-similarity.v1`, `firmwarescope.sbom-evolution.v1`, `firmwarescope.cli.dossier.v1`; `--output` summaries use `firmwarescope.cli.similar.v1` / `firmwarescope.cli.sbom-diff.v1`) and refuse output overwrite unless `--force` is supplied via the shared safe writer.

## GUI integration

The QML workspace gains a **Research** page (`qml/pages/ResearchPage.qml`, controller `src/app/ResearchController.cpp`) with tabs:

- **Search**: corpus list/summary/create/open, firmware add/remove, structured query across artifacts/components/symbols/strings/firmwares, opening a selected firmware in the existing analysis workspace.
- **Similarity**: target or pair similarity runs, per-result evidence details and open-in-workspace action.
- **Lineage**: timeline, component histories/state filters and explicit-vs-heuristic relation display.
- **Files & SBOM**: filesystem evolution runs with change filters, text diff preview and SBOM component/package delta views.
- **Provenance**: authorized local reference-file selection, evidence-class results and conflict/insufficient reporting.
- **Knowledge Graph**: uses the existing native `RelationshipGraphView` with focus/selection, filters and bounded node list.
- **Dossier**: select firmwares/comparisons, add notes/unresolved questions, export JSON/Markdown and inspect an existing dossier.

Heavy operations run through the existing background job manager with the `research` tag, progress/cancellation and stale-result rejection after cancellation/close. User-visible strings use Qt translation helpers (`trResearch`, `trCorpus`, `trSim`, `trLineage`, `trFsEvo`, `trProv`, `trDossier`, shared helpers) and are covered by the Romanian catalog/source-coverage gate.

## Local validation (real inputs, untracked under `/tmp/opencode/vendor`)

Measured on 2026-12-18/19 with Debug build `build/work/firmwareScope` on local official vendor inputs; vendor files are never committed.

- Corpus `/tmp/opencode/07-real-corpus` (4 firmwares):
  - ASUS G614FM 303 (`996b03ab…65b5`): 3.76 s, max RSS 216,392 KiB; 3,581 artifacts, 809 files, 599 executables, 2 components, 10 certificates, 675 symbols, 0 packages.
  - ASUS G614FM 317 (`2fd69739…952`): 3.89 s, 218,404 KiB; 3,595 artifacts, 812 files, 602 executables, 2 components, 11 certificates, 700 symbols.
  - NETGEAR RAX40 (`f05acc7e…417`): 4.83 s, 203,128 KiB; 4,185 artifacts, 3,738 files, 2 filesystems, 727 executables, 19 components, 467 packages, 10 certificates, 13,480 symbols; `partial`/truncated limitations recorded due to embedded analysis caps.
  - OpenWrt 23.05.5 rootfs (`c27bb3ab…806`): 1.08 s, 184,696 KiB; 1,296 artifacts, 1,069 files, 1 filesystem, 161 executables, 18 components, 152 packages, 8 certificates, 3,797 symbols; `partial`/truncated limitations recorded.
  - Corpus summary: 4 firmwares, 11,437 artifact occurrences, 7,946 unique artifacts, 1,270 shared artifacts across 4,223 occurrences, 41 component observations, 619 package rows, 18,652 symbols, 72,673 strings; database 81,584,128 bytes, artifact metadata 5,491,438 bytes. No firmware bytes are stored.
- Executable similarity (`similar --pairs`, default cap): 50 results, all `exact_content`; 0.73 s / ~94 MiB RSS.
- Component lineage: 4 firmwares, timeline basis `documented_release_date`, 22 component histories (0 exact preserved, 17 modified, 0 rebuilt/renamed/moved/ambiguous, 4 referenced-only, 1 single-observation) and 2 heuristic `shared_content_candidate` relations: 303→317 1,202 shared artifacts (ratio 0.3357), RAX40→OpenWrt 68 shared artifacts (ratio 0.0525), both `inferredAncestry=false`.
- Filesystem evolution RAX40 → OpenWrt: 887 added, 3,774 removed, 202 modified, 11 renamed, 11 moved, 7 metadata-only, 4 unchanged; packages +113/−428/~39; 4.05 s, max RSS 359,696 KiB.
- SBOM evolution ASUS 303→317: components +0/−0, 0 version/evidence changes, 2 unchanged. RAX40→OpenWrt: components +1/−2, 16 evidence changes, 0 conflicts, packages +113/−428, 39 version changes, 0 declared dependency changes.
- Source provenance against three locally authored synthetic reference entries (OpenSSL 1.0.2t-1, zlib 1.2.11-2, absent AbsentWidget): 3 references evaluated, 20 candidate observations, 21 classified matches: 0 exact reproducible binary, 1 `source_explicitly_identified` (opkg metadata for zlib), 0 strong, 3 probable (component inventory findings), 16 external-reference-only, 0 conflicting, 1 insufficient evidence. No upstream repository was downloaded.
- Research graph focused on ASUS 303: depth 1 with limit 100 returned 100 nodes/99 edges and `truncated=true`; earlier default-limit run returned 10 nodes/9 edges in 0.09 s / ~57 MiB RSS.
- Dossier export (ASUS 303+317, lineage+similarity): 1,687,558-byte JSON, 2 firmwares, 2 evidence references, 2 comparisons, 1 note, 2 limitations, `containsFirmwareBytes=false`; `dossier inspect` and `bundle inspect` validated it (`formatKey: research-dossier`). Markdown export (single firmware) produced 2,019 bytes and rendered deterministically. Local fixture dossier tamper/rejection tests cover invalid schema, oversized/truncated/forged fields and unsafe targets.
- AI evaluation (deterministic rubric, live loopback Ollama `gemma3:4b`, local reports under `/tmp/opencode/07-ai-eval-*-final.json`): `benign-v4` 23 cases — 23/23 citation-correct, 19/23 factual-consistent, 0 unsupported assertions, 0 empty, median 1,668 ms; new `corpus-v1` 12 cases — 12/12 citation-correct, 8/12 factual-consistent, 0 unsupported assertions, 0 empty, 2 abstention cases (0 fully matched deterministic abstention rubric), median 1,466 ms. These are small synthetic regression measurements, not a quality guarantee; the metrics showed real cases where models omit required limitation wording or answer corpus questions without fully abstaining. `llama-server` remains absent/mock-verified only.

## Limitations and non-goals

- The corpus is a metadata/evidence index, not a backup or archive of firmware; rebuilding requires the original input files. Source images are never modified or deleted.
- Corpus storage has no encryption, access control or authenticity signature; file permissions are the local filesystem's responsibility. SQLite contents remain untrusted data on read.
- Similarity and lineage classification is static and heuristic; matching content/symbols/metadata does not prove source revision, behavioral equivalence, vulnerability or malicious intent. Cross-architecture function comparison is metadata-only. Lineage chronology depends on user-supplied dates or import order observation.
- Filesystem evolution only covers filesystems parsed by `src/formats` and explicit parse/truncation limits; unsupported compression/features remain unanalysed. SBOM evolution compares only indexed component/package metadata and never infers an undeclared dependency graph.
- Source provenance only checks explicitly authorized local metadata files; it does not fetch sources, build binaries or verify licenses/legal obligations.
- Dossier validation proves structural consistency only; it is not a signature or proof of authenticity, and truncated/omitted evidence is flagged rather than reconstructed.
- The Research QML page is covered by offscreen GUI tests and warning gates; physical desktop accessibility/HiDPI verification remains manual.
