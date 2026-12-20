# HardwareScope Interoperability (Exchange Contract v1)

## 1.0.0-rc.2 live acceptance status

The v1 contract semantics, schema projection, golden fixtures and invalid-case expectations remain **frozen for the 1.0 series** (additive optional changes only under minor-version policy; breaking changes require a new version). Fixture producer/parser versions are updated to `1.0.0-rc.2`; the golden expectations and 8 valid new-format + 1 legacy conversion + 6 invalid fixtures are unchanged in semantics.

Real cross-application metadata exchange was exercised against the actual HardwareScope 0.10.0 binary supplied locally (binary SHA-256 `1893ffbb970353d1282276d2acb81311e540f3a80c5912c4db78e596955fd615`, package metadata verified against committed release material; HardwareScope repository never modified or rebuilt). **Verified real artifacts:** HardwareScope `platform_inventory` and `benchmark_metadata` exports validated and imported/deduplicated into an isolated FirmwareScope corpus (provenance/redaction preserved); a real FirmwareScope QEMU/OVMF `virtual_laboratory_observation` validated and imported/deduplicated into an isolated HardwareScope database; 15/15 fixture accept/reject/type/code parity and no-partial-row invalid imports. **Recorded contract disagreements (not unilaterally changed):** binary64 decimal canonicalization (Qt `525391781.65323925` vs Rust `serde_json` `525391781.6532393`) can yield different digests for numerically equal valid documents; legacy conversion payload shapes differ while remaining valid. **External defect:** HardwareScope 0.10.0 rejected its own telemetry-window export on this host; no live telemetry artifact was available, while FirmwareScope accepts the valid telemetry fixture. See `docs/hardwarescope-integration-rc2.md` and `docs/qualification-rc2.md`.



FirmwareScope 0.9.0 defines a versioned, metadata-only, read/write-file exchange boundary for static firmware identity, platform inventory, ACPI/SMBIOS observations, firmware revisions, virtual laboratory observations, telemetry windows, benchmark metadata, incident summaries and evidence references. It is implemented independently in `src/forensics/InteropExchange.{h,cpp}` and does **not** modify, link to or depend on HardwareScope. No HardwareScope Rust application was available in this environment; all acceptance was performed against repository-owned synthetic fixtures and the JSON Schema, not against a real HardwareScope build.

## Contract identity and files

| Item | Value |
| --- | --- |
| Schema identifier | `firmwarescope.hardwarescope.exchange.v1` |
| Contract major/minor | `1` / `0` |
| JSON Schema | `schemas/interop/hardwarescope-exchange-v1.schema.json` (Draft 2020-12 projection) |
| Legacy input accepted | `firmwarescope.lab.hardware-scope-observation.v1` converted in-memory to `virtual_laboratory_observation` |
| Golden fixtures | `tests/fixtures/interop/` (8 valid documents, 6 invalid documents, 1 legacy document) |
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

Legacy `firmwarescope.lab.hardware-scope-observation.v1` documents are parsed with the same bounds and converted in-memory into a valid `virtual_laboratory_observation` envelope (provenance creation method `legacy_virtual_observation_conversion`), preserving the original raw object for canonical digest computation. Typed projections (`hardwareObservationFromExchange`, `telemetryWindowsFromExchange`, `incidentsFromExchange`, `benchmarksFromExchange`, `firmwareRevisionsFromExchange`, `evidenceReferencesFromExchange`, `platformSnapshotFromExchange`) run only over validated documents. `interop export --experiment` builds a virtual laboratory exchange document from a recorded `firmwarescope.lab.experiment-result.v1`; it exports metadata summary only (no serial bytes, no firmware bytes, no NVRAM values).

Canonical JSON for digests sorts object keys lexicographically, preserves array order and emits no whitespace. A document's `canonicalSha256` is the SHA-256 of that canonical JSON; it is an identity digest, not proof of factual correctness or signer trust.

## Verification and honest limits

`tools/run_forensics_cli_acceptance.py` validates all 8 valid fixtures and 6 invalid fixtures with expected diagnostic codes, converts the legacy fixture, exports a synthetic virtual experiment and revalidates it, imports observations (including dedupe and invalid rejection), and runs corpus/case/platform/impact/report/bundle/campaign CLI workflows with real `openssl` Ed25519 keys generated for the test only. Values measured locally in Release are recorded in `docs/checkpoint.md`.

Limitations: the exchange contract is a repository-owned metadata schema, not a live HardwareScope compatibility certification; the rc.2 acceptance used a supplied prebuilt HardwareScope 0.10.0 artifact without source rebuild and found two unclarified v1 payload/digest ambiguities. HardwareScope telemetry-window live export was blocked by that application's own validation error on this host. Metadata exchange does not establish factual accuracy, hardware behavior, signature trust or security. Synthesized fixtures include a synthetic platform snapshot and virtual observation, so a cross-domain CLI comparison reports `synthetic_mixed` rather than claiming physical-vs-virtual evidence; domain separation logic is covered independently by platform/forensics unit tests. The JSON Schema is a documented projection; the C++ validator is the authoritative implementation and adds semantic checks beyond JSON Schema (domain/type restrictions, duplicate IDs, internal references, range/depth/node limits).
