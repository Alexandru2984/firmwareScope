# Investigation Bundles

## Schema and content

`firmwarescope.investigation-bundle.v1` is a bounded, self-contained JSON bundle built by
`buildInvestigationBundle` (`src/reporting/InvestigationBundle.{h,cpp}`) and CLI
`bundle export` / GUI Reports page.

Top-level fields:

- `schema`, `bundleFormatVersion` (1), `exportedAt`, `generatedBy` (FirmwareScope version)
- `source`: label, file name (not absolute path), SHA-256, size, format key/label
- `summary`: bounded counts for firmware/security/components/embedded/analysis/crypto/dependencies
- `components`, `embeddedComponents`: bounded component inventory JSON (evidence IDs, source paths, conflicts, provenance)
- `securityInventory`: bounded structural security items (up to 2,048) with explicit structural verification flags
- `cryptographicVerification`: bounded explicit-anchor verification results/counts
- `embedded`, `embeddedAnalysis`: bounded embedded tree (capped nodes, default 2,500) and static Linux analysis
- `dependencyAnalysis`: UEFI deps/stage/cycle projection when available
- `findings`: bounded finding summaries (up to 2,000)
- `notes`, `bookmarks`: optional bounded context strings (up to 256 each)
- `evidenceIndex`: flattened stable evidence links (`id`, `layer`, `componentId`, `kind`, `detail`, `provenance`, `path`, `nodeIndex`, `offset`, `confidence`, `identificationState`), capped at 8,000
- `truncated`, `warnings`, `limitations`, `safetyNote`

## Metadata-only guarantee

The bundle never contains firmware bytes, decompressed files, extracted file contents, secrets, keys, AI conversation history or executable payloads. It carries hashes, bounded summaries, evidence links and static metadata. Per-section serialization is bounded to 4 MiB; if a section exceeds that bound a bounded summary with `sectionTruncated=true` is retained instead. Absolute source paths are not exported.

## Validation and import/inspection

`inspectInvestigationBundle` and `readInvestigationBundleFile`:

- enforce a 32 MiB total JSON bound, JSON object/schema/version checks, source SHA-256 lower-hex format, evidence index array ≤10,000 entries with non-empty IDs, and bounded display strings;
- reject missing/non-regular/symlink files for file reads;
- are inspection/validation only: no fields are executed, no embedded payloads are extracted, no files are written by inspection, and bundle notes/warnings remain untrusted text.

`writeInvestigationBundleFile` writes atomically through the safe report writer and refuses existing destinations or symlink/non-regular destinations unless `overwrite=true` is explicitly requested. CLI `bundle export` refuses existing output unless `--force`.

## CLI and GUI

```sh
firmwareScope bundle export image.bin --output investigation.json --json
firmwareScope bundle export image.bin --output investigation.json --trust-anchor root.pem --json
firmwareScope bundle inspect investigation.json --json
```

GUI Reports page has **Export investigation bundle…** and **Inspect bundle…** actions. Export snapshots currently open document analyses (structural security, components, embedded tree/Linux/components, crypto, dependencies, findings) into a background job; missing analyses are simply absent rather than invented. Inspection reports source label/hash/format, evidence/component/finding counts, included section flags and truncation state. No firmware is embedded.

## Limitations

- A bundle is not a signature or proof of authenticity; validation proves structural consistency only.
- Re-opening original firmware is required for byte-level inspection, re-analysis or extraction.
- Very large analysis results are truncated at bounded node/evidence/finding counts and section byte limits, flagged explicitly.
