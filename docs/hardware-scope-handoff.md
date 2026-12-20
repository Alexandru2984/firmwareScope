# HardwareScope Handoff: Metadata-Only Interoperability Package (0.9.0)

## 1.0.0-rc.2 handoff update

The contract v1 handoff remains frozen for the 1.0 release series with the same artifact set plus `tests/fixtures/interop/expected-validation.json` (per-fixture validity/documentType/fromLegacySchema/expected diagnostic code for all 15 cases) and updated synthetic producer/parser metadata `1.0.0-rc.2`. Real cross-application metadata exchange was exercised against the locally supplied actual HardwareScope 0.10.0 artifact in isolated scratch stores (real platform/benchmark exports into FirmwareScope; real QEMU/OVMF FirmwareScope virtual-lab observation into HardwareScope; 15/15 fixture parity; negative invalid imports left no partial records). **Do not overclaim:** HardwareScope 0.10.0 telemetry-window export failed its own validator on this host; two v1 ambiguities remain unresolved and require coordinated clarification—binary64 canonical-decimal digest formatting (`525391781.65323925` vs `525391781.6532393`) and legacy conversion payload shape. See `docs/hardwarescope-integration-rc2.md`. The handoff remains independently implementable from `docs/interoperability.md`, the schema projection and fixtures without knowledge of C++ internals.



This handoff is for an independent HardwareScope implementer or reviewer. FirmwareScope did not modify, link, vendor or depend on HardwareScope. rc.2 subsequently exercised real metadata exchange against a locally supplied prebuilt HardwareScope 0.10.0 artifact (see the rc.2 handoff update and `docs/hardwarescope-integration-rc2.md`), finding two unresolved v1 contract ambiguities and an external telemetry-export defect. Everything below remains an independently implementable contract with repository-owned fixtures and local acceptance evidence.

## Artifacts to consume

- Contract prose, domain/type rules and compatibility negotiation: `docs/interoperability.md`.
- Machine-readable JSON Schema projection (Draft 2020-12): `schemas/interop/hardwarescope-exchange-v1.schema.json`.
- Rust-consumable UTF-8 JSON fixtures under `tests/fixtures/interop/`:
  - Valid: `firmware_identity.json`, `hardware_observation.json` (`platform_inventory`), `telemetry_window.json`, `benchmark_metadata.json`, `incident_summary.json`, `virtual_laboratory_observation.json`, `firmware_revision_observations.json`, `evidence_references.json`.
  - Legacy input for conversion: `legacy_virtual_observation.json` (`firmwarescope.lab.hardware-scope-observation.v1`).
  - Invalid fixtures with exact expected diagnostic codes: `invalid_major_version.json` (`unsupported_major_version`), `invalid_bad_timestamp.json` (`invalid_timestamp`), `invalid_broken_reference.json` (`broken_reference`), `invalid_domain_mismatch.json` (`domain_mismatch`), `invalid_unknown_required_feature.json` (`unsupported_feature`), `invalid_duplicate_ids.json` (`duplicate_identifier`).
- Authoritative validation behavior: `src/forensics/InteropExchange.cpp`, exercised by `tests/unit/test_forensics.cpp` and `tools/run_forensics_cli_acceptance.py`.
- Platform/case/bundle/evidence contracts for downstream correlation: `docs/forensics-workbench.md`, `docs/evidence-integrity.md`, `docs/experiment-campaigns.md`.

## Minimal Rust-oriented reading rules

1. Parse JSON with bounded document size (16 MiB), depth (32), node count (60,000) and string length (64 KiB); reject out-of-range numeric booleans and non-finite values.
2. Require exact `schema = firmwarescope.hardwarescope.exchange.v1`, `contractVersion = 1`, integer `contractMinor >= 0`; require time strings strictly UTC `...Z` with 1–6 fractional digits; identifiers restricted to `[A-Za-z0-9._:-]`.
3. Reject unknown **required** capabilities with no partial import; warn and preserve unknown **optional** capabilities and unknown optional fields.
4. Enforce document-type/domain compatibility, synthetic provenance restrictions, duplicate IDs, internal evidence-reference integrity, collection bounds and table/SMBIOS/PCIDevice shapes.
5. Preserve provenance and domain labels verbatim; never equate synthetic/physical/virtual/analyst/static/external domains or infer factual correctness from validation/digests/signatures.
6. For legacy `firmwarescope.lab.hardware-scope-observation.v1`, parse with identical bounds and convert to `virtual_laboratory_observation` with provenance `legacy_virtual_observation_conversion`, preserving original raw bytes for digest identity.

## Local measured acceptance

`tools/run_forensics_cli_acceptance.py build/release/firmwareScope` (Release, `/tmp/opencode/cli-accept09-release.json`, not committed): **8 valid fixtures accepted, 6 invalid fixtures rejected with expected diagnostic codes, legacy fixture converted and revalidated, synthetic experiment exported and revalidated**, 2 observations imported with `sha256 d302988993ade3f3…`, duplicate deduplicated, invalid import rejected, corpus v3 queries passed, platform discrepancy matrix produced 23 rows (`domainRelation=synthetic_mixed`), change-impact 3 rows across 10 domains, HTML report 11,825 B / Markdown 9,377 B, redacted+signed bundle 130,725 B verified `integrity=verified`, `signature=valid`, trusted explicit signer, tampered bundle rejected, transactional import succeeded/duplicate rejected, campaign create/plan/status/regression/compare passed. All keys/signatures were ephemeral local test material and never committed.

## Honest boundaries

Real HardwareScope 0.10.0 metadata exchange was tested in rc.2 for the documented cases above; the JSON Schema remains a projection and FirmwareScope's C++ validator is authoritative for semantic checks. Repository fixtures are synthetic and metadata-only; no vendor firmware, real hardware observations, physical sensor measurements or secrets are included in the repository. The supplied external HardwareScope artifact was not committed. Compatibility negotiation guarantees only documented feature handling; it does not guarantee future minor versions or semantic equivalence of unknown fields. See `docs/interoperability.md` and `docs/limitations.md`.
