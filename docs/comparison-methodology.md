# Comparison Methodology

## Firmware update summary

`summarizeUpdate` (`src/comparison/UpdateSummary`, CLI `compare OLD NEW --summary`, GUI *Compare
versions*) answers one question about two versions of the same firmware: what does the update change?

- **Modules** are FFS files other than padding and volume containers. They are paired by GUID and file
  type over the whole image. The content digest covers the decoded leaf sections and any bytes after
  the last section, so moving or recompressing a module is not a change. Copies in several volumes
  (recovery and update slots) are listed once with a multiplier.
- **Versions** are the text of the FFS version section. Many vendors leave it at `1.0`.
- **Microcode** updates are validated by the structure scanner and compared by processor signature and
  platform mask, using the highest revision of each. Every decoded stream is scanned at the alignment
  of its volumes, because a flash image inside a capsule can start at any offset.
- **Protections** come from static metadata: `NX_COMPAT`, sections that are both writable and
  executable, Authenticode certificate tables, microcode downgrades, and the host write bits of
  FLMSTR1 for the descriptor and ME regions (only when the image starts with a flash descriptor).

A changed module is not necessarily a changed behaviour: rebuilt or relocated code differs too. The
summary does not verify signatures, revocation lists or run-time settings.

## 0.6.0 executable, dependency and cross-version additions

- **Advanced executable comparison** (`compareExecutablePayloads`, CLI `compare-exec`): normalizes ELF/PE/TE payloads into format/arch/bits/endianness, section content hashes/layout flags, imports (library!symbol), exports, build ID/compiler metadata/stripped state. Classification is heuristic and explicit: `identical`, `metadata_only`, `relocated_unchanged` (section content hashes match while addresses/offsets move), `symbol_table_only`, `imports_exports_changed`, `sections_modified`, `different_implementation` (all matched executable sections differ + build metadata changed + no shared exports), `different_format_or_architecture`, or `unsupported`. HTML/JSON outputs escape names and carry an explicit limitation that matching sections/hashes never prove behavioral equivalence.
- **UEFI dependency/boot-stage projection** (`analyzeFirmwareDependencies`): aggregates bounded pex parsing across PEI/DXE/MM dependency-expression sections per FFS module, reports valid/partial expressions and referenced/before/after GUIDs, resolves references that match parsed FFS file GUIDs, preserves unresolved references (which may be protocols/PCDs/external modules), detects static cycles via bounded DFS, and groups modules into SEC/PEI/DXE/SMM/MM/other buckets strictly from validated FFS file-type bytes. Relationship graph extension renders group/stage/module/cycle nodes and `depex-dependency` edges as probable static projection, never evaluated or runtime-ordered.
- **Component cross-version comparison**: `compareComponentInventories` reports observed version/state/advisory/conflict metadata changes between UEFI or embedded inventories; metadata deltas do not assert vulnerability introduction or removal.
- **Cryptographic verification states** separate parser metadata, signature arithmetic, explicit-anchor chain trust, invalid signatures/chains, unsupported methods and malformed/absent evidence (see `docs/cryptographic-verification.md`).


## 0.5.0 semantic comparison layer

`compareSemantic` (`src/comparison/SemanticCompare`) consumes structural comparison entries plus bounded executable metadata/import/export, dependency-expression (`parseDepex`), AMD directory raw fields, ACPI tables and optional AML namespace analysis. It assigns explicit classes: `added`, `removed`, `moved_unchanged`, `recompressed_equivalent`, `metadata_only`, `structural_change`, and `potential_functional_change`; confidence stays separate (`confirmed`/`probable`/`uncertain`/`heuristic`/`tool_interpretation`). Matching metadata, hashes or structure never proves behavioral equivalence, and potential functional changes are indicators requiring further investigation—not vulnerability findings.

ACPI tables are paired by signature + OEM table ID + occurrence with a table cap; payload hashes are computed over bytes after the 36-byte header, and header/revision/length/checksum/OEM changes are reported separately from payload/method/power-object differences. Method/device/power-object lists come from ACPICA iasl ASL parsing when available or explicitly heuristic candidates otherwise; backend/status is retained per table.

Real ASUS 303→317 local validation (official images untracked): 1,178 classified entries — 39 added, 14 removed, 0 moved-unchanged, 21 recompressed-equivalent, 92 metadata-only, 2 structural, 1,113 potential-functional — plus 260 known unchanged structural items; ACPI 73 tables modified / 1 unchanged (methods +25/-3, 74 tables compared), 2 AMD directory changes, 0 dependency-expression and executable import/export changes. JSON/HTML exports include the same explicit limits.


## Raw binary comparison

Implementation: `src/comparison/Compare.cpp` (`compareRaw`). Inputs are memory-mapped/source spans; files are never copied for comparison.

1. Equal runs are extended with chunked `memcmp` (64 KiB) and stored as coalesced `Equal` segments.
2. At a mismatch, a fast path tests small substitutions/insertions/deletions by comparing 32-byte windows for offset pairs with total cost 1..8.
3. Otherwise a bounded lookahead (default 64 KiB) is searched: 32-byte windows of A are indexed by a 64-bit rolling hash in an open-addressed table storing the smallest offset; B windows are rolled and looked up. Hash matches are verified with `memcmp` (64-bit collisions are not trusted). The smallest `p+q` resynchronization is selected.
4. If no resynchronization exists inside the lookahead, a bounded block is consumed as `Changed` (replaced). Consumption is limited (64 KiB per step), so completely unrelated data terminates in linear time. This is an approximation: a resynchronization farther than the lookahead may be represented as changed blocks until the next equal run.
5. Bytes present only in A are `Removed` (only in A); bytes present only in B are `Inserted` (only in B). Totals satisfy `equal + changedA + removed = |A|` and `equal + changedB + inserted = |B|`.
6. Segment storage is capped (`maxSegments`, CLI default 200,000; total `segmentCount` remains exact when capped and `truncated=true`).

Memory is O(lookahead + segment cap), independent of file size. Cancellation is checked during equal-run scans and resynchronization loops. The UI shows bounded excerpts (first ~160 changed bytes highlighted, surrounding rows aligned by 16) in a side-by-side HTML/hex-mono view; the CLI JSON exposes segments.

## Structural UEFI comparison

Implementation: `compareStructures`. Covers parsed firmware volumes, their direct FFS files, direct sections of matched files and recursively matched nested/decoded child sections. It does not claim to compare unparsed/unsupported payload internals.

### Pairing rules

- **Firmware volumes**: paired by file-system GUID; duplicate GUID instances first match exact content hashes, then remaining occurrences pair deterministically by order. FV metadata differences and physical relocation are reported.
- **Files within paired FVs**: bucketed by `(GUID, FFS file type)`. Within a bucket, exact full-file SHA-256 matches are paired first, then remaining occurrences by order. This handles duplicate file GUIDs without assuming global uniqueness.
- **Sections within a matched changed file**: bucketed by `(node type, section type, section GUID)`; exact payload SHA-256 matches first, then order. Changed sections are refined recursively through decoded/nested children.
- **Classification** (`category` and boolean flags on each entry):
  - `padding`: parsed file header (excluding checksum bytes that legitimately change) and all direct section bytes are identical/at identical positions, while bytes in alignment gaps differ; `paddingOnly=true`. No section-level changes are fabricated.
  - `compression`: compressed/GUID-defined section raw bytes differ but decoded bytes are byte-identical; `compressionOnly=true`, confidence `confirmed`; nested children are not reported as changed. When decoded content also differs, details include both decoded hashes and nested children are compared recursively.
  - `relocation`: executable section payload bytes differ and inspected executable metadata (including relocation entry/block/type counts) changed. `relocationMetadataChanged=true`; details explicitly state that relocation-only equivalence is not claimed.
  - `executable` / `content`: other executable metadata or payload changes; `layout`: file bytes differ with no section payload explanation.
  - `added`/`removed`/`metadata`/`moved` correspond to their change kinds.
- **Nested sections**: when a compressed section's decoded content differs (or an uncompressed container has children), child sections are paired by key/content hash and emitted with `depth+1`, details naming the containing section/file, and evidence keys.
- **Adds/removes**: unmatched files in unmatched FVs are listed; FVs added/removed are listed with their files.
- **Moves**: after per-FV pairing, leftover old/new files with byte-identical full-file SHA-256 are paired as `Moved`, confidence `probable`. FV physical relocation with unchanged metadata is `confirmed`; moved files' identity is explicit. A changed GUID changes the hashed file header, so a file with both a new GUID and new payload is reported as removed+added, not moved.
- **Metadata**: attributes, header size, size, integrity state and parser warnings differing while content hash is equal yield `MetadataChanged`. Parser warnings typically arise only when bytes differ, so metadata-only file changes are rare; FV metadata changes are common.
- **Parser uncertainty**: if either side has `integrity=invalid` or `unsupported`, entry confidence is `uncertain`.
- **Evidence links**: each entry carries `oldStableKey`/`newStableKey` matching `FirmwareTreeModel` path-derived keys, plus old/new physical offsets and sizes. The Compare workspace actions "Reveal A/B in tree" and "Hex A/B" navigate to the exact tree node (using its decoded or original source) or bounded UTF-8/original byte range in the active image.
- **Bounds**: entries capped at 20,000 (`truncated=true`); summary counts include all entries before the cap. Files/FVs with executable sections >64 MiB are not executable-inspected.

### Output

Each entry has kind (`added`, `removed`, `content-changed`, `metadata-changed`, `moved`), category, node type, name, GUID, details, stable tree keys, old/new physical offsets/sizes, old/new hashes where applicable, confidence, parser uncertainty flags and `depth`. Exports: JSON (`firmwarescope.structural-comparison.v1`, methodology `firmwarescope.comparison.methodology.v2`), CSV (all fields, formula-protected) and self-contained HTML. Comparison exports are deterministic: identical inputs produce byte-identical JSON/CSV/HTML (no wall-clock timestamps). Reports include A/B names and SHA-256 values, summary counts, warnings and limitations.

## Revision comparison, string sets and reports (0.2.0)

`compareRevisions(input)` composes the structural comparison with:
- **Exact unique extracted string sets** (`compareExtractedStrings`): considers up to 200,000 extracted strings/side, reports unique A/B/common/onlyA/onlyB counts and deterministic first 200 samples per side (discovery order), truncation when caps hit. String extraction is heuristic; set presence/absence does not prove behavior or intent; no binary payload is included in the string report.
- **Category summary counts**: executable-category changes, relocation-metadata changes, metadata changes, padding-only and compression-only entries derived from structural entries.
- **Optional imported function comparison**: when both revisions have completed Ghidra analyses, includes `compareGhidraAnalyses` classes and details; otherwise records a warning and `functionsCompared=false` rather than guessing.
- **Evidence summary**: one deterministic sentence summary covering observed structural counts, category counts, string-set counts, function match classes and explicit limitation that identical hashes alone, relocation-only differences, or decompiler text are not claimed as semantic equivalence.
- **Methodology v3** (`firmwarescope.comparison.methodology.v3`).

`renderRevisionComparisonExport(comparison, format, nameA, nameB, shaA, shaB, error)` supports deterministic JSON and self-contained HTML (no wall-clock timestamp):
- JSON schema `firmwarescope.comparison-report.v2` includes images/hashes, nested structural comparison object, summary category counts, `evidenceSummary`, strings counts/samples, functions compared/counts/entries (bounded 500) with confidence/details/change flags, warnings and limitations.
- HTML includes escaped inputs/evidence summary, structural differences table, string samples table, function comparison table and limitations.
- The legacy structural-only export (`firmwarescope.structural-comparison.v1`, CSV/HTML/JSON) remains available for callers and existing tests; CSV remains structural-only. Compare workspace exports JSON/HTML using the v2 report and displays evidence summary plus bounded side-by-side structural hex excerpts in addition to raw side-by-side excerpts. Structural/raw evidence navigation to tree/hex is retained.

Independent synthetic revision tests validate combined structural+string+function reports, deterministic JSON/HTML output, missing-one-side handling and property identity/symmetry/accounting. Real official ASUS ROG Strix G16 G614FM 303/317 images were compared locally read-only in 0.3.0 (798 files, 14 added, 11 removed, 1,152 content-changed entries, 1 volume metadata change, 0 moved; deterministic local JSON/HTML reports; vendor images not committed) and structural parity was cross-checked with UEFITool NE. Matching hashes/metadata still does not establish semantic equivalence.

## Ghidra function comparison

Implementation: `compareGhidraAnalyses` (optional integration). Matching stages:

1. **Symbol identity**: unique non-auto-generated names (`FUN_`, `SUB_`, `LAB_`, etc. are not treated as identities), confidence `confirmed`.
2. **Normalized instruction sequence**: SHA-1 over mnemonic + operand pattern where hex immediates, decimal numbers and auto-generated symbols are normalized. Only unique fingerprints are matched; confidence `probable`.
3. **Approximate structural similarity**: for remaining functions, bounded candidate sets by rare mnemonic; score = 0.52 mnemonic histogram + 0.18 size ratio + 0.14 callee-name similarity + 0.08 caller-name similarity + 0.08 constant histogram. Unique best ≥ 0.72 → `structural-approx` (heuristic); best ≥ 0.65 with a competitor within 0.08 → `ambiguous` (never claimed as confirmed identity).
4. Remaining functions are `Only in A` / `Only in B`. Differences in decompiled text (exact string), instruction list, constants and call relationships are recorded.

This method is intentionally conservative and does not claim semantic equivalence.
