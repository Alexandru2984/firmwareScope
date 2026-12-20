# Exchange Contract v1 Canonical JSON, Digest and Legacy Conversion Policy

Status: frozen v1 clarification implemented in FirmwareScope `1.0.0-rc.3`. This document is
normative for the Exchange Contract v1 canonical identity profile and its legacy conversion; it
does not silently change any previously observable v1 validation rule.

## 1. Two distinct canonical JSON profiles

FirmwareScope intentionally keeps two canonical JSON profiles:

| Profile | Identifier | Use |
| --- | --- | --- |
| Historical evidence profile | `canonicalJson` (no profile field) | Evidence manifests, case bundles, campaign comparisons and signatures created by FirmwareScope tooling. Object keys are sorted in Qt UTF-16 order; numbers and strings are serialized through Qt JSON compaction. Kept unchanged so existing manifests, bundles and signatures remain verifiable. |
| Exchange identity profile | `firmwarescope.exchange.canonical-json.v1` | Canonical bytes and `canonicalSha256` of Exchange Contract v1 documents (and converted legacy documents). |

Do not compute exchange document identity with the historical profile and do not recompute
manifest/bundle signatures with the exchange profile. `interop validate --json` exposes both
digests as `canonicalSha256` (exchange profile) and `priorQtCanonicalSha256` (historical profile).

## 2. Exchange canonical JSON profile (`firmwarescope.exchange.canonical-json.v1`)

### Input parsing

- Input is UTF-8 JSON as defined by RFC 8259. A UTF-8 BOM is rejected. Invalid UTF-8 is rejected.
- Unpaired UTF-16 surrogates (in raw UTF-8 or as `\uXXXX` escapes) are rejected. Escaped surrogate
  pairs are decoded to the corresponding Unicode scalar value. Only JSON escapes are accepted.
- Duplicate object keys follow RFC 8259 parser freedom and resolve **last-wins**, matching both the
  C++ and Rust implementations.
- Resource bounds are enforced before/while parsing: 16 MiB input bytes, nesting depth 32, 60,000
  total JSON nodes, 64 KiB per decoded string, 2,048 fields per object, 16,384 entries per array.
- Numbers:
  - Integer tokens without `.` or exponent that fit `int64` or `uint64` retain their exact
    integer value and are emitted as exact decimal digits without a decimal point.
  - `-0` is not emitted as an integer token; it is treated as binary64 negative zero `-0.0`.
  - All fractional, exponent-notation, out-of-integer-range and `-0` tokens are parsed as IEEE-754
    binary64 with `std::from_chars` and must be finite. Overflow to infinity, NaN tokens,
    and out-of-range/underflow-to-out-of-range decimals are rejected rather than rounded silently.
  - Booleans are never accepted as numbers.

### Canonical serialization

- Compact output: no insignificant whitespace. Array order is preserved.
- Object keys are sorted by UTF-8 bytes, which for valid UTF-8 equals Unicode scalar value order
  (not UTF-16 code-unit order).
- Strings use minimal JSON escaping: `"` → `\"`, `\` → `\\`, backspace/form-feed/newline/carriage
  return/tab → `\b`/`\f`/`\n`/`\r`/`\t`, other U+0000–U+001F → lowercase `\u00xx`. All other
  Unicode scalar values are emitted as UTF-8 bytes.
- Exact integer tokens are emitted as their signed/unsigned decimal digits.
- Finite binary64 values use the shortest round-trip decimal digits (`std::to_chars` scientific
  mode) with these formatting rules:
  - `+0.0` is `0.0`; `-0.0` is `-0.0`.
  - Decimal exponent `-5..15` uses fixed-point notation. Integral values keep a `.0` fraction
    (`1.0`, `1000.0`, `0.00001`).
  - Other exponents use scientific notation with one leading digit, optional `.` and remaining
    digits, `e`, an explicit `+` or `-`, and unpadded decimal exponent (`1e+16`, `1.5e-7`).
- `canonicalExchangeJson(bytes)` returns the canonical bytes; `canonicalSha256` is the lowercase
  hex SHA-256 of those bytes.

### Digest coverage and fields

For a valid non-legacy document, `canonicalSha256` covers the complete document object as
canonicalized above (including unknown optional fields that were preserved). For a legacy input
that is converted, `canonicalSha256` covers the converted `virtual_laboratory_observation`
envelope, while source identity is preserved separately:

- `sourceCanonicalSha256`: SHA-256 of canonical exchange JSON of the input document before
  conversion (for non-legacy input this equals `canonicalSha256`).
- `rawBytesSha256`: SHA-256 of the exact input bytes (for object-only internal validation, of
  Qt's compact serialization of the object).
- `priorQtCanonicalSha256`: SHA-256 of the historical `canonicalJson` serialization of the parsed
  object. Used only as a dedupe compatibility alias for rows stored by rc.1/rc.2; it is never
  used to overwrite or rename existing rows.

Corpus and case-bundle dedupe checks `canonicalSha256` first and additionally checks
`priorQtCanonicalSha256` when it differs. Existing stored rows remain keyed by their original
digest. Case bundles carry the canonical exchange bytes in the governed
`observations[].documentCanonical` field; import requires it to be canonical and, when
`observations[].document` is present, requires the object to canonicalize to the same bytes.

## 3. Compatibility policy

- v1 is frozen: validation acceptance/rejection and canonical digest bytes are not changed
  silently. This clarification fixes ambiguity for implementations that did not yet match the
  shared vectors; it does not relax validation for invalid documents except the explicitly
  documented formal legacy conversion below (which converts previously rejected legacy shapes
  rather than weakening the v1 envelope).
- Additive optional envelope/provenance fields are allowed under the minor-version policy;
  unknown required features still reject before import.
- Any further change to the exchange canonical profile requires a new profile identifier and a
  new contract major or negotiated minor semantics; old digests must remain reproducible.
- Shared golden artifacts: `tests/fixtures/interop/conformance/canonical-json-v1-vectors.json`
  (80 vectors: accepted/rejected plus expected bytes and digest) and
  `tests/fixtures/interop/conformance/exchange-document-cases.json` (32 validation/digest cases).
  `tools/run_interop_conformance.py` runs both FirmwareScope and a supplied HardwareScope binary
  and records external mismatches without hiding them.

## 4. Formal legacy conversion (`firmwarescope.lab.hardware-scope-observation.v1`)

Legacy conversion is deterministic and total only for well-formed inputs. Malformed legacy input
is rejected with structured diagnostics; missing fields are never defaulted or fabricated.

### Required input fields

- `exportedAt`: strict UTC timestamp string.
- `provenance`: object with non-empty `experimentId` token (`[A-Za-z0-9._:-]{1,128}`);
  optional `firmwareCodeSha256` / `applicationSha256` must be lowercase 64-hex if present;
  optional `qemuVersion` bounded string.
- `generatedBy`: object with non-empty bounded strings `name` (max 128) and `version` (max 64).
- Optional `hostMeasurements`, `guestObserved`, `virtualHardwareConfiguration`, `nvramDiff`,
  `staticObservations`, `comparison`, `staticRuntimeCorrelation` must be JSON objects when
  present; `qmpEvents` is an array of non-empty bounded strings or objects with a bounded string
  `event`; `warnings`/`limitations` are bounded string arrays; `integrity`/`redaction` objects
  when present. Numeric host measurements must be finite in range. Any wrong type rejects.
  Unknown extra fields are retained inside the preserved original source object.

### Deterministic mapping

The converted envelope is:

- `schema=firmwarescope.hardwarescope.exchange.v1`, `contractVersion=1`, `contractMinor=0`
- `documentType=virtual_laboratory_observation`,
  `observationDomain=virtual_runtime_observation`
- `documentId=legacy-` + `experimentId.left(121)` (bounded to 128)
- `createdAt=exportedAt`
- `producer = { name: generatedBy.name, version: generatedBy.version }`
- `capabilities.required = [exchange.core, virtual.laboratory]`, `optional = []`
- `provenance`:
  - `sourceId=experimentId`
  - `sourceKind=legacy_virtual_observation`
  - `collectionMethod=legacy_virtual_observation_conversion`
  - `collectedAt=exportedAt`
  - `synthetic=false`
  - fixed explanatory `notes`
  - `legacySourceSchema`, `legacySourceCanonicalSha256`, `legacySourceRawSha256`
- `payload`:
  - `experimentId=experimentId`, `state=not_recorded` (never invent completion state)
  - `legacySource =` the complete original legacy JSON object verbatim (preserves every
    unknown/optional field and original provenance)
  - optional curated projections copied without relabeling:
    `firmwareCodeSha256`, `applicationSha256`, `qemuVersion` from `provenance`;
    `durationMs` from `hostMeasurements.experimentDurationMs`, `preparationMs`,
    `qemuStartupMs`, `timeToFirstMarkerMs`, `serialBytes`, `qemuExitCode`;
    `markersFound`, `markersMissing`; `acpiTables`, `smbios`, `phases` from `guestObserved`;
    `effectiveConfig` from `virtualHardwareConfiguration`; `nvramDiff`;
    `qmpEventNames` extracted in order from `qmpEvents` (bounded to 128);
    `warnings`, `limitations`.
  - `integrity` and `redaction` objects copied to top-level envelope if present.
- The converted envelope is then validated by the normal v1 validator; converted size must stay
  within the 16 MiB bound.

No value is invented and no physical/virtual/analyst domain is collapsed: the result is an
explicit virtual observation derived from a legacy virtual observation, with the source object
retained. The CLI `observation convert` writes this converted envelope; diagnostics and digest
fields are available in JSON output. Fixture:
`tests/fixtures/interop/legacy_virtual_observation.json` →
`tests/fixtures/interop/conformance/documents/legacy_virtual_observation.expected-v1.json`
(deterministic digest `952cd360688f6c1e6e8be9bf8a7a9e4fd199e8c0967b7120f73e5166c9b53bfc`).

## 5. Telemetry units and metric validation clarification

- `payload.units`, when present, is an array of at most 64 strings, each 1–32 characters long and
  non-empty.
- `payload.metrics` is required, at most 128 entries. Each metric requires:
  - `name`: contract token `[A-Za-z0-9._:-]{1,128}`, unique within the document;
  - `unit`: non-empty string of 1–32 characters;
  - optional numeric `min`/`max`/`mean`/`median`/`value` finite within ±1e12 and optional
    `sampleCount` 0–1e9.
- Units are open opaque labels: the validator does not impose a closed list or convert values.
  Producers must emit meaningful non-empty units. For the HardwareScope Rust exporter, `Unit::Count`
  maps to `"count"`, `Unit::LoadAverage` maps to `"load"`, and text metrics must be excluded
  instead of exported with an empty unit. Metric names must be contract tokens (for example
  derive stable token names from sensor identifiers) and the exporter must bound its output to
  at most 128 unique metrics. FirmwareScope does not weaken validation to accept empty units,
  invalid metric names, duplicates or oversized metric arrays.

## 6. Observed differential behavior (HardwareScope 0.10.0)

The rc.3 differential run against the immutable HardwareScope 0.10.0 artifact
(see `docs/hardwarescope-contract-handoff-rc3.md`) found no FirmwareScope C++ vector failures
(80/80 canonical vectors, 32/32 document cases) and recorded these external mismatches rather
than relaxing v1:

- `num.float.ulp-parse`: Rust `serde_json` without `float_roundtrip` parsed about one in ten
  arbitrary decimal tokens to the adjacent binary64 value.
- `num.float.underflow`: Rust accepts `1e-400` as `0.0`; the frozen v1 policy rejects
  out-of-range underflow.
- Legacy invalid inputs missing timestamp/experiment or with malformed `generatedBy` are accepted
  by Rust validation/parsing; FirmwareScope rejects them.
- HardwareScope's Rust validator still accepts invalid telemetry metric names, duplicate metric
  names and more than 128 metrics.
- HardwareScope's independent Rust legacy converter emits an older payload/provenance shape with an
  unsupported `payload.state` value rejected by the authoritative C++ validator; FirmwareScope's
  converted document is valid in both validators with digest parity.
- HardwareScope's live telemetry exporter fails its own validator on this host (empty metric
  units, >128 metrics and non-token metric names); FirmwareScope accepts corrected contract
  telemetry fixtures (`hardwarescope_telemetry_expected_minimal.json`) and rejects the invalid
  minimal handoff fixture (`hardwarescope_telemetry_invalid_minimal.json`).

Rust adoption requirements are detailed in `docs/hardwarescope-contract-handoff-rc3.md`.
