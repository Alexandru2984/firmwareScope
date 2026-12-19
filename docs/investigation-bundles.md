# Investigation Bundles

## 1.0.0-rc.1 extension status

Portable case bundle v2 behavior is preserved/frozen for 1.0 with additional regression/CLI/GUI acceptance coverage; workspace backup is a separate metadata-only directory+manifest mechanism (not a bundle/archive and never a signed authenticity claim). No owner signing key or public bundle storage/release exists.



## 0.9.0 extension: portable case bundles (`firmwarescope.investigation.bundle.v2`)

`case bundle export --corpus DIR --case ID --output FILE` produces a single bounded metadata-only JSON portable case bundle (format version 2, schema `firmwarescope.investigation.bundle.v2`) with case metadata, evidence availability, hypotheses, findings, evidence links, deterministic report summary, optional platform comparisons/change impact/experiment comparisons, embedded metadata-only observation/experiment/campaign sections, canonical manifest over metadata sections, redaction summary, limitations and optional Ed25519 signature. No firmware bytes, raw serial logs, NVRAM values, private keys, host credentials or archive/compression are included (`metadataOnly=true`, `containsFirmwareBytes=false`, `containsPrivateKeys` absent/false). Redaction runs before manifest/signature generation; when redaction changes an embedded observation document, observation/evidence digests are deterministically adjusted and flagged (`digestAdjustedForRedaction`/`redactedContentDigest`), with an adjustment count in the redaction summary so evidence resolution stays consistent without retaining the redacted value. Bundle `verify` and `inspect` are pure read-only operations and work standalone (no `--corpus` required); trust requires explicit `--trusted-key-sha256` and optional `--require-signature`/`--require-trusted-signer`. Bundle `import` verifies first, refuses invalid/tampered/duplicate/untrusted-required bundles before mutation, imports observation metadata transactionally (deduplicated), preserves case/evidence/hypothesis/finding/link records and records verification history (`bundle_verifications`). Unit and CLI acceptance tests cover redaction-before-digest, key-material absence, unknown/known-untrusted/trusted signer states, tamper detection, standalone verify/inspect, transactional import and duplicate refusal. See `docs/evidence-integrity.md` for full semantics and limits.

## 0.8.0 extension: laboratory observation dossiers

`lab dossier export --result FILE... [--firmware FILE]... --output FILE` embeds an existing `firmwarescope.research-dossier.v1` inside the `firmwarescope.investigation-bundle.v1` envelope and adds an explicit **`laboratoryObservation`** extension (`firmwarescope.lab.laboratory-observation.v1`). The extension carries metadata-only experiment summaries (profile/configuration hashes, markers/phases, state/duration/timing counts), static firmware observations, correlation and comparison results, privacy flags and limitations. It never embeds firmware bytes, raw serial logs, virtual NVRAM values, private keys or host credentials. `lab dossier inspect` validates envelope, research-dossier and laboratory-extension schemas, bounds/depth, privacy-flag consistency (`containsFirmwareBytes=false`, `containsPrivateKeys=false`, `containsRawSerialLogs=false`, no raw values/secret fields), malformed/tampered extension rejection and no-clobber writes. `bundle inspect` recognizes the extension. Real validation exported a 746,117-byte two-experiment dossier validated by `lab dossier inspect` with no firmware-code/private-key material; structural validation is still not authenticity.


## 0.7.0 extension: research dossiers

Research dossiers use the existing `firmwarescope.investigation-bundle.v1` envelope with `bundleKind: research-dossier` and a `researchDossier` object (`firmwarescope.research-dossier.v1`). The dossier carries firmware metadata references, evidence references with classification/source/limitations, classified findings and contradictions, comparison payloads (executable/function similarity, lineage, filesystem/SBOM evolution, source provenance, research graph), notes, unresolved questions, tool versions, limitations and warnings. It never embeds firmware bytes or extracted content.

- Validation on build and read enforces a 32 MiB file bound, schema/version, bounded section counts/strings and consistency checks; mismatches/tampering/contradictions are rejected or flagged explicitly, and reads reject non-regular/symlink paths.
- `writeResearchDossierFile` uses the shared safe no-clobber/atomic report writer; CLI `dossier export` refuses existing paths unless `--force` (explicit CLI overwrite flag) and supports JSON or deterministic Markdown output (`--format markdown`); `dossier inspect` reports validation/inspection details, and `bundle inspect` recognizes `formatKey: research-dossier` with a bounded `sectionSummary`.
- Structural validation proves consistency only, not authenticity; omitted/truncated content is flagged and original firmware must be reopened for byte-level work. See `docs/research-workbench.md` for schemas, CLI and local measurements.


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
