# HardwareScope Interoperability (Exchange Contract v1)

## 1.0.0-rc.3 canonicalization, legacy and telemetry clarification status

The v1 contract semantics, schema projection, golden fixtures and invalid-case expectations remain
**frozen for the 1.0 series** (additive optional changes only under minor-version policy; breaking
changes require a new version). rc.3 adds the normative clarification in
`docs/exchange-canonicalization.md`: a distinct exchange identity profile
`firmwarescope.exchange.canonical-json.v1` (strict UTF-8, last-wins duplicate keys, exact
integers, shortest round-trip finite binary64 with fixed `-5..15` exponent notation, UTF-8 key
ordering), while the historical Qt `canonicalJson` profile remains in use for evidence
manifests, case bundles and signatures. Historical rc.1/rc.2 observation rows remain deduplicated
through `priorQtCanonicalSha256` without rewriting stored rows.

Legacy `firmwarescope.lab.hardware-scope-observation.v1` input now has a formal deterministic
conversion policy (strict required fields; malformed input rejected; original source preserved in
`payload.legacySource`; `state=not_recorded`; source canonical/raw digests in provenance). The
converted document, not invented defaults, is the v1 identity. Telemetry units are open non-empty
1–32-character labels with no implicit conversion; metric names must be unique contract tokens
and at most 128 metrics are accepted.

rc.3 differential and live acceptance artifacts:

- Shared golden conformance: `tests/fixtures/interop/conformance/canonical-json-v1-vectors.json`
  (80 vectors) and `exchange-document-cases.json` (32 cases), run by
  `tools/run_interop_conformance.py`. FirmwareScope C++ passes all vectors/cases; the immutable
  HardwareScope 0.10.0 artifact (`428ef9d`, binary SHA-256
  `762910de5044d3d8c25f8fdca42835804fde38ddb76f7b85d210bad181ee733e`, package SHA-256
  `087574bfbdb6dd7df6b39379e8d537fd69ddae3e19f864b11dd834fbf9eab44a`) shows the external
  Rust mismatches listed in `docs/hardwarescope-contract-handoff-rc3.md` (ULP parsing,
  underflow, malformed legacy acceptance, loose telemetry validation, legacy conversion shape).
- Real bidirectional acceptance (`tools/run_hardwarescope_interop_acceptance.py`): 15/15
  baseline fixture accept/reject/type/code parity, non-legacy valid digest parity, live
  HardwareScope `platform_inventory` and `benchmark_metadata` exports imported/deduplicated,
  live FirmwareScope isolated QEMU/OVMF `virtual_laboratory_observation` validated/imported with
  digest parity, all 10 categories exercised in the matrix (fixtures where no unprivileged live
  export exists), transactional negative imports with zero partial rows, and redaction preserved.
- External defect still open on the HardwareScope side: live `telemetry_window` export exits 2
  after writing an invalid document (empty units, >128 metrics, non-token metric names);
  FirmwareScope rejects it, accepts the corrected minimal fixture
  (`hardwarescope_telemetry_expected_minimal.json`) and did not weaken validation.
  ACPI/SMBIOS live export was unavailable to the unprivileged collector on this host.

Historical rc.2 record (preserved): rc.2 exercised a locally supplied HardwareScope 0.10.0
artifact (binary SHA-256 `1893ffbb…fd615`) and first recorded the binary64 digest difference,
legacy shape difference and telemetry export defect. See `docs/hardwarescope-integration-rc2.md`,
`docs/qualification-rc2.md` and `docs/hardwarescope-contract-handoff-rc3.md`.

FirmwareScope implements a versioned, metadata-only, read/write-file exchange boundary for static
firmware identity, platform inventory, ACPI/SMBIOS observations, firmware revisions, virtual
laboratory observations, telemetry windows, benchmark metadata, incident summaries and evidence
references. It is implemented independently in `src/forensics/InteropExchange.{h,cpp}` and
`src/forensics/ExchangeCanonical.{h,cpp}`, does **not** modify or link to HardwareScope, and was
exercised against a supplied prebuilt HardwareScope binary as documented above.

## Contract identity and files

| Item | Value |
| --- | --- |
| Schema identifier | `firmwarescope.hardwarescope.exchange.v1` |
| Contract major/minor | `1` / `0` |
| JSON Schema | `schemas/interop/hardwarescope-exchange-v1.schema.json` (Draft 2020-12 projection) |
| Legacy input accepted | `firmwarescope.lab.hardware-scope-observation.v1` converted in-memory to `virtual_laboratory_observation` |
| Golden fixtures | `tests/fixtures/interop/` (8 valid documents, 6 invalid documents, 1 legacy document) plus `tests/fixtures/interop/conformance/` (80 canonical vectors, 32 document cases and additional valid/invalid/expected documents) |
| Canonical profile | `firmwarescope.exchange.canonical-json.v1`; see `docs/exchange-canonicalization.md` |
| Catalog | `firmwareScope interop catalog --json` / `firmwarescope.exchange.catalog.v1` |
| Validation | `firmwareScope interop validate FILE --json` |
| Export | `firmwareScope interop export --experiment RESULT.json [--output FILE] [--json]` |

The Rust-consumable fixtures are plain UTF-8 JSON objects with stable field names and types; the same files are exercised by Catch2 tests and by `tools/run_forensics_cli_acceptance.py`. Docs and schema are in English.

## Envelope and bounds

Every document is a JSON object with `schema`, `contractVersion`, `contractMinor`, `documentType`, `observationDomain`, `documentId`, `createdAt`, `producer` (`name`, `version`), optional `capabilities` (`required`, `optional`, `producer`), `provenance` (`sourceId`, `sourceKind`, `collectionMethod`, `collectedAt`, `synthetic`, optional `notes`) and `payload`. Optional `integrity` and `redaction` objects are preserved/defaulted; unknown optional fields and unknown optional capabilities are preserved with warnings, while unknown **required** capabilities reject the whole document before import (no partial import).

Hard limits (`InteropExchange.cpp`): **16 MiB** document bytes, JSON depth **32**, JSON nodes **60,000**, single string **64 KiB**, bounded identifier/token/timestamp/collection sizes. Timestamps are strict UTC ISO-8601 ending in `Z` (with 1–6 fractional digits); booleans are never accepted as numbers; identifiers use `[A-Za-z0-9._:-]` with per-field length caps. Validation rejects duplicate identifiers in collections, broken internal references, wrong types, invalid enums, domain/type mismatches, synthetic provenance claiming `physical_hardware_observation`, and ACPI/SMBIOS/table/PCIDevice shape violations. Every diagnostic has `severity` (`error|warning|info`), stable `code`, bounded `field` and message.

## Observation domains

Values from one domain are never relabelled or silently equated with another:

| Domain | Meaning |
| --- | --- |
| `static_artifact` | Static parser result from an artifact's bytes/metadata |
| `physical_hardware_observation` | Explicitly supplied physical-hardware observation (never synthetic) |
| `virtual_machine_configuration` | Requested/configured virtual machine parameters |
| `virtual_runtime_observation` | Guest/runtime observation inside an isolated virtual machine |
| `synthetic_fixture` | Deterministic test/synthetic data |
| `external_tool_result` | Result emitted by an explicitly invoked external tool |
| `analyst_interpretation` | Analyst-authored interpretation or hypothesis, not a hardware observation |

Synthetic provenance (`provenance.synthetic=true`) may only use `synthetic_fixture` (or non-physical domains where allowed by type) and can never claim to be a physical hardware observation.

## Document types and payload rules

| Type | Required feature | Domain restriction | Payload essentials |
| --- | --- | --- | --- |
| `firmware_identity` | `firmware.identity` | static/synthetic/external tool | firmware SHA-256, format/parser labels, optional vendor/product/board |
| `platform_inventory` | `platform.inventory` | physical/virtual config/runtime/synthetic/external tool/analyst | `observedAt`, `identity` with manufacturer or productName, bounded CPU/memory/PCI/ACPI/SMBIOS/power/telemetry/missing/inferred/conflicting/redacted/evidence fields |
| `acpi_observations` | `acpi.observations` | static/physical/virtual config/runtime/synthetic/external tool | non-empty bounded ACPI table observations (`signature`, optional length/checksum/source) |
| `smbios_observations` | `smbios.observations` | same | non-empty bounded SMBIOS structures (type/typeName/length/strings) |
| `firmware_revision_observations` | `firmware.revisions` | static/physical/runtime/synthetic/external tool | 1–128 revisions with firmware SHA-256, observed timestamp, revision or version label |
| `telemetry_window` | `telemetry.windows` | physical/runtime/synthetic/external tool | bounded time range, samples/missing/coverage/duration/units/metrics and optional aggregation |
| `benchmark_metadata` | `benchmark.metadata` | physical/runtime/synthetic/external tool | tool name/version, bounded windows/metrics |
| `incident_summary` | `incident.summaries` | physical/runtime/synthetic/external tool/analyst | bounded incident identity/status/time/summary/evidence references |
| `virtual_laboratory_observation` | `virtual.laboratory` | virtual runtime/config/synthetic | experiment ID/state/hashes/QEMU version/entry mode/config/acpi/smbios/nvram summary/qmp event names/limitations; may contain empty ACPI lists |
| `evidence_references` | `evidence.references` | any known domain | 1–1024 references with id/kind/domain/sha256, optional availability/description/relatedIds/supersedes validated for internal reference integrity |

Compatibility negotiation (`negotiateExchangeCapabilities`) returns accepted/unsupported required and optional features and warnings. Major version must be `1`; a higher minor version is accepted when all required features are known, with a warning; unknown required features fail. `interop validate` is read-only and performs no import; invalid fixtures in `tests/fixtures/interop/` cover unsupported major version, bad timestamp, broken reference, domain mismatch, unknown required feature and duplicate IDs.

## Legacy conversion and projections

Legacy `firmwarescope.lab.hardware-scope-observation.v1` documents are parsed with the same bounds, strictly validated (required `exportedAt`, `provenance.experimentId`, `generatedBy.name`/`version`; malformed legacy inputs reject) and converted in-memory into a deterministic `virtual_laboratory_observation` envelope (`observationDomain=virtual_runtime_observation`, `documentId=legacy-<experimentId.left(121)>`, `state=not_recorded`, original object preserved at `payload.legacySource`, provenance `sourceKind=legacy_virtual_observation`, `collectionMethod=legacy_virtual_observation_conversion`, `legacySourceSchema`/`legacySourceCanonicalSha256`/`legacySourceRawSha256`). Typed projections (`hardwareObservationFromExchange`, `telemetryWindowsFromExchange`, `incidentsFromExchange`, `benchmarksFromExchange`, `firmwareRevisionsFromExchange`, `evidenceReferencesFromExchange`, `platformSnapshotFromExchange`) run only over validated documents. `interop export --experiment` builds a virtual laboratory exchange document from a recorded `firmwarescope.lab.experiment-result.v1`; it exports metadata summary only (no serial bytes, no firmware bytes, no NVRAM values).

Exchange canonical JSON (`docs/exchange-canonicalization.md`) sorts object keys by Unicode scalar/UTF-8 bytes, preserves array order, emits no whitespace, rejects BOM/lone surrogates/invalid UTF-8/out-of-range numbers, keeps exact integer tokens, and emits shortest round-trip finite binary64 values with fixed notation for decimal exponents `-5..15` (integral floats keep `.0`) and `e±` scientific otherwise. `canonicalSha256` is the SHA-256 of those bytes; it is an identity digest, not proof of factual correctness or signer trust. `sourceCanonicalSha256`, `rawBytesSha256` and `priorQtCanonicalSha256` keep source and historical-profile identities distinct.

Telemetry clarification: `payload.units` entries must be non-empty 1–32-character strings; metrics are limited to 128 entries with unique token names (`[A-Za-z0-9._:-]{1,128}`) and non-empty 1–32-character units. Unit strings are open labels; no conversion is performed. HardwareScope's Rust exporter must fix its empty-unit mapping, metric names and limit rather than have FirmwareScope accept invalid output.

## Verification and honest limits

`tools/run_forensics_cli_acceptance.py` validates all 8 valid fixtures and 6 invalid fixtures with expected diagnostic codes, converts the legacy fixture, exports a synthetic virtual experiment and revalidates it, imports observations (including dedupe and invalid rejection), and runs corpus/case/platform/impact/report/bundle/campaign CLI workflows with real `openssl` Ed25519 keys generated for the test only. Values measured locally in Release are recorded in `docs/checkpoint.md`.

Limitations: the exchange contract is a repository-owned metadata schema, not a live HardwareScope compatibility certification. rc.3 acceptance used the supplied prebuilt HardwareScope 0.10.0 artifact without source rebuild; firmware adheres to the documented canonicalization/legacy/telemetry policy, while HardwareScope's Rust implementation still has documented external mismatches (see `docs/hardwarescope-contract-handoff-rc3.md`) and its live telemetry export fails its own validator on this host. ACPI/SMBIOS live export required unprivileged permission not available on this host, so those categories were validated with contract fixtures. Metadata exchange does not establish factual accuracy, hardware behavior, signature trust or security. Synthesized fixtures include a synthetic platform snapshot and virtual observation, so a cross-domain CLI comparison reports `synthetic_mixed` rather than claiming physical-vs-virtual evidence; domain separation logic is covered independently by platform/forensics unit tests. The JSON Schema is a documented projection; the C++ validator is authoritative and adds semantic checks beyond JSON Schema (domain/type restrictions, duplicate IDs, metric uniqueness/limits, internal references, range/depth/node limits).
