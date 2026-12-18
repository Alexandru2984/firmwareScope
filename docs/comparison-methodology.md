# Comparison Methodology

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

## Ghidra function comparison

Implementation: `compareGhidraAnalyses` (optional integration). Matching stages:

1. **Symbol identity**: unique non-auto-generated names (`FUN_`, `SUB_`, `LAB_`, etc. are not treated as identities), confidence `confirmed`.
2. **Normalized instruction sequence**: SHA-1 over mnemonic + operand pattern where hex immediates, decimal numbers and auto-generated symbols are normalized. Only unique fingerprints are matched; confidence `probable`.
3. **Approximate structural similarity**: for remaining functions, bounded candidate sets by rare mnemonic; score = 0.52 mnemonic histogram + 0.18 size ratio + 0.14 callee-name similarity + 0.08 caller-name similarity + 0.08 constant histogram. Unique best ≥ 0.72 → `structural-approx` (heuristic); best ≥ 0.65 with a competitor within 0.08 → `ambiguous` (never claimed as confirmed identity).
4. Remaining functions are `Only in A` / `Only in B`. Differences in decompiled text (exact string), instruction list, constants and call relationships are recorded.

This method is intentionally conservative and does not claim semantic equivalence.
