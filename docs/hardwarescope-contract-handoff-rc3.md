# HardwareScope 0.10.0 → FirmwareScope rc.3 Contract Handoff (Immutable Material)

This handoff records the exact read-only investigation of the locally available HardwareScope
0.10.0 artifact for the FirmwareScope `1.0.0-rc.3` interoperability qualification. The
HardwareScope repository and artifact were never modified, reset, checked out, built or
committed by FirmwareScope; no HardwareScope files were written. FirmwareScope validation was
not weakened to accommodate invalid external output.

## 1. Pinned external material

| Item | Verified value |
| --- | --- |
| HardwareScope repository (read-only reference) | `/home/micu/Desktop/Projects/subQ_savant` |
| Pinned commit inspected (`HEAD`) | `428ef9d9a118a1d57a40bbfcdcf1f8fce7858a04` ("Record ACPI metadata verification") |
| Included prior exchange commits | `19c63c4a5d78d7dccf9027a5d965610511677bf5` (ACPI/SMBIOS metadata export), `2a6b33c8a26614238b30161e7118392c45e0315a` (grant status verification) |
| Working tree status during inspection | clean (no source modifications made by FirmwareScope) |
| Supplied package directory | `/tmp/opencode/hardwarescope-0.10.0-package` (local scratch, never committed) |
| Packaged binary | `bin/hardwarescope`, 55,436,368 bytes, SHA-256 `762910de5044d3d8c25f8fdca42835804fde38ddb76f7b85d210bad181ee733e`, `--version` → `hardwarescope 0.10.0` |
| Package metadata | `Cargo.toml` SHA-256 `132f254d0a7f275d1ed720b60576b0f3232ad539552b9bef1bbda877e810c0f3`, `Cargo.lock` `2ca0b4eda11d2897d9c3ad844d9d8e591f7776db85cbfccfbe6c61d34b34c6a7`, `README.md` `f7ca39cf60c58c5db1b64561998d2ebac4d0d82b57889c7a90ba8e57a3cc640c`, `CHANGELOG.md` `0dc6678ed3d7dd5b4dff71d55ce8b90723faa7457055600dc4698d844ae2975a`, `docs/firmware-interoperability.md` `101fa178466d74f93a69b6bc8857e171cd89da6860d7f166ab48f886c2e7b8d0`; all equal `git show 428ef9d:<path>` |
| Distribution archive | `/home/micu/Desktop/Projects/subQ_savant/dist/hardwarescope-0.10.0-linux-x86_64.tar.gz`, SHA-256 `087574bfbdb6dd7df6b39379e8d537fd69ddae3e19f864b11dd834fbf9eab44a` (matches its `.sha256` sidecar) |
| Pinned archive copy used for acceptance | `.artifacts/rc3/hs-pinned/` (local ignored scratch; binary SHA-256 equal to above); earlier rc.2 artifact (`1893ffbb…fd615`, 52,257,712 B) is superseded by this artifact |

All HardwareScope invocations used isolated private `HOME`, `XDG_CONFIG_HOME`,
`XDG_DATA_HOME`, `XDG_CACHE_HOME` and explicit temporary databases. No network, privileged
access, host configuration change or active HardwareScope database was used.

Relevant inspected Rust locations at `428ef9d`:

- `src/model/units.rs` `Unit::symbol()` returns `""` for `Count`, `LoadAverage` and `Text`.
- `src/exchange/observe.rs` builds telemetry metrics/units from `TelemetryAggregate` over all
  flattened snapshot metrics.
- `src/cli.rs` `exchange export --kind telemetry` collects all `flatten_snapshot` metrics with
  `metric.unit.symbol()`.
- `src/exchange/mod.rs` validation (`validate_telemetry`, `validate_benchmark`) limits metrics to
  512, checks only bounded non-empty `name`/`unit` strings, and does not enforce token metric
  names, unique names, 128-metric bound or unit semantics.
- `src/exchange/mod.rs` `convert_legacy_bytes` emits an older normalized legacy payload and
  synthetic provenance shape.
- `Cargo.toml` declares `serde_json = "1.0.157"` without enabling the `float_roundtrip` feature.

## 2. Exchange canonicalization differential

FirmwareScope rc.3 implements the frozen v1 clarification documented in
`docs/exchange-canonicalization.md` and exercises shared golden vectors through
`tools/run_interop_conformance.py`. Against the pinned binary above (run
`.artifacts/rc3/cross-language-conformance.json`):

- FirmwareScope C++: **80/80** canonical JSON vectors pass, **32/32** document conformance cases
  pass (0 failures).
- Rust validator (`hardwarescope exchange validate`) is available and matches on most baseline
  cases, but the following 9 external mismatches were recorded (not hidden or accepted):
  - `num.float.ulp-parse`: Rust `serde_json` without `float_roundtrip` parses arbitrary decimal
    tokens to an adjacent binary64 value in about 12/120 probe cases (for example
    `525391781.65323925` → `525391781.6532393`), changing canonical digests.
  - `num.float.underflow`: Rust parses `1e-400` as `0.0`; frozen v1 rejects out-of-range
    underflow rather than silently rounding it.
  - Four invalid `firmwarescope.lab.hardware-scope-observation.v1` cases
    (`invalid_legacy_missing_timestamp`, `invalid_legacy_missing_experiment`,
    `invalid_legacy_bad_generatedby` and the baseline legacy digest) differ: Rust accepts missing
    fields with defaults and emits a different converted shape; FirmwareScope rejects malformed
    legacy input deterministically.
  - `invalid_telemetry_duplicate_metric_name`, `invalid_telemetry_metric_name`,
    `invalid_telemetry_too_many_metrics`: Rust validation accepts these invalid fixtures;
    FirmwareScope rejects them with `duplicate_identifier`, `invalid_identifier` and
    `collection_too_large`.
- Additional differential: FirmwareScope's documented legacy conversion output validates in both
  implementations with **identical canonical digest** (the acceptance run produced
  `bf18547d00f1928dd8b4237b08cd531238d1607546dc9afe2e3769ec1460b56e`; the digest varies per live
  experiment because timestamps/experiment IDs are real), imports once into HardwareScope and
  deduplicates on repeat. HardwareScope's independent legacy converter output is accepted by its
  own Rust validator but rejected by FirmwareScope with `invalid_enum` at `payload.state` (legacy
  run digest `aaf0bb92b4cbc6d5b9791dd1224d06682f9d4ad4d49206174224f96cd3104dec`); its payload and
  provenance shape still differs from the documented mapping.
- Correction to rc.2 evidence wording: rc.2's pointer to an uncommitted active worktree was
  stale; the current source state is committed at `428ef9d` and clean. The packaged binary was
  not rebuilt from source by this project.

### Required coordinated Rust changes (handoff, not applied here)

1. Parse numbers with exact binary64 decimal round-trip (enable `serde_json` `float_roundtrip` or
   use a strict parser), reject non-finite/overflow/underflow-out-of-range, preserve exact
   integer classification where applicable, and implement
   `firmwarescope.exchange.canonical-json.v1` number/key/string formatting from
   `docs/exchange-canonicalization.md` and the 80 shared vectors.
2. Adopt the formal legacy conversion mapping in `docs/exchange-canonicalization.md` section 4
   (strict required fields, `payload.state="not_recorded"`, `payload.legacySource`, provenance
   `legacySource*` digests, deterministic `documentId`, no invented state), or explicitly reject
   unsupported legacy inputs.
3. Telemetry exporter/validator alignment:
   - `Unit::Count.symbol()` → `"count"`, `Unit::LoadAverage.symbol()` → `"load"`;
   - exclude `Unit::Text` metrics from export instead of emitting `unit: ""` (or choose a
     documented non-empty token);
   - bound exported metrics to ≤128 with unique contract-token names matching
     `[A-Za-z0-9._:-]{1,128}`, and derive stable token names for sensor identifiers that
     currently contain spaces or `@` (e.g. sanitize to `[A-Za-z0-9._:-]`);
   - validate metric names as unique tokens, enforce ≤128 metrics, and validate `payload.units`
     elements as non-empty 1..=32-character strings.

## 3. Reproduced HardwareScope telemetry export defect

Operation (unprivileged, isolated environment):

```sh
hardwarescope exchange export --kind telemetry --interval 100 --count 3 --output hs-telemetry.json
```

Observed on this host: exit code **2**, a document was still written, stderr reported that the
produced document failed HardwareScope's own validation with 11 `invalid_value` diagnostics
`payload.metrics[i].unit: "must be 1..=32 characters"`. The invalid document is not a valid
contract artifact and is never imported as valid; both validators reject it.

Pinned evidence file `.artifacts/rc3/hs-export-telemetry.json` (earlier capture, local scratch)
contains 212 metrics and `payload.units = ["", "%", "A", "B", "B/s", "Hz", "RPM", "V", "W", "°C"]`:

- 11 empty-unit metrics at indices `[71, 183, 188, 189, 190, 191, 199, 204, 205, 206, 207]`:
  `cpu.load.1`, `gpu.pci:0000:01:00.0.throttle.active`,
  `gpu.pci:0000:01:00.0.ecc.corrected_volatile`,
  `gpu.pci:0000:01:00.0.ecc.uncorrected_volatile`,
  `gpu.pci:0000:01:00.0.ecc.corrected_aggregate`,
  `gpu.pci:0000:01:00.0.ecc.uncorrected_aggregate`,
  `gpu.pci:0000:6a:00.0.throttle.active`,
  `gpu.pci:0000:6a:00.0.ecc.corrected_volatile`,
  `gpu.pci:0000:6a:00.0.ecc.uncorrected_volatile`,
  `gpu.pci:0000:6a:00.0.ecc.corrected_aggregate`,
  `gpu.pci:0000:6a:00.0.ecc.uncorrected_aggregate`.
- 26 non-token metric names at indices 149–174, beginning with
  `acpi_fan@38c2b9fd4b5b9335:sensor.category.fan:Fan 1`,
  `spd5118@24327b0b4fab403a:sensor.category.temperature:Temperature 1`,
  `asus@aeb3161ce3b133c5:sensor.category.fan:cpu_fan` (contain `@`, spaces).
- 212 metrics exceeds the contract maximum 128.
- `payload.units` itself contains an empty string.

The acceptance run on the same binary later produced a 207-metric document with the same 11
empty units (indices shift with host sensor enumeration, e.g. `[71, 180, 185, 186, 187, 188,
196, 201, 202, 203, 204]`), the same 26 non-token names and >128 count; HardwareScope's own
validator reports the same 11 `invalid_value` diagnostics. FirmwareScope `interop validate`
reports 39 error diagnostics on the 207-metric capture: one `collection_too_large`, 12
`invalid_string` (11 empty metric units and one empty `payload.units` entry) and 26
`invalid_identifier`; 0 errors on the corrected minimal fixture.

Minimal committed handoff vectors (synthetic, no private host data):

- `tests/fixtures/interop/conformance/documents/hardwarescope_telemetry_invalid_minimal.json`:
  invalid empty units + non-token name; FirmwareScope rejects with `invalid_string` and
  `invalid_identifier`.
- `tests/fixtures/interop/conformance/documents/hardwarescope_telemetry_expected_minimal.json`:
  corrected units (`"load"`, `"count"`, `"RPM"`), token names and ≤128 metrics; valid in both
  validators with canonical digest
  `cf315d3a7e2e6bbf66bcc78ec5d371f18e02978d296a80fb6added0fdd5567f7`.

## 4. rc.3 real bidirectional acceptance summary

`tools/run_hardwarescope_interop_acceptance.py` was expanded and run against the pinned
HardwareScope binary (report `.artifacts/rc3/hardwarescope-interop-acceptance.json`):

- 15/15 baseline fixture accept/reject/type/code parity; canonical digest parity for every valid
  non-legacy baseline fixture (including benchmark and telemetry fixtures after the rc.3
  canonicalization correction). The baseline legacy fixture remains a recorded external
  conversion-shape/digest difference, not a hidden parity claim.
- Real HardwareScope live exports: `platform_inventory` and `benchmark_metadata` validated,
  imported and deduplicated in FirmwareScope with canonical digest parity.
- Real FirmwareScope isolated QEMU/OVMF `virtual_laboratory_observation`: validated by both
  implementations with digest parity, imported once and deduplicated in HardwareScope.
- All 10 mutually supported document categories exercised in a category matrix (fixtures where
  no live producer/export exists; live ACPI/SMBIOS export is permission-restricted/denied for
  the unprivileged collector on this host and was not elevated). Each category valid in both
  validators with digest parity, imported and deduplicated in both stores.
- Formal legacy conversion: FirmwareScope converted output valid in both validators with digest
  parity, imported/deduplicated in HardwareScope; HardwareScope's converter output remains an
  external semantic mismatch (section 2).
- Transactional negative imports: broken reference, invalid JSON, empty telemetry unit, lone
  surrogate, unknown document type and the invalid HardwareScope telemetry output are rejected
  by both stores with **zero partial rows**.
- Redaction/metadata privacy: real platform export retains HardwareScope redaction markers and
  missing-field honesty; FirmwareScope import preserves provenance/domain and does not invent
  firmware identity.

## 5. Remaining external gates

- Coordinated HardwareScope Rust adoption of exact canonical JSON parsing/formatting, formal
  legacy conversion, telemetry unit/name/limit fixes and validation parity.
- No corrected Rust artifact containing those fixes was available in this environment; live
  telemetry-window export remains blocked by the supplied artifact's own defect.
- This metadata contract acceptance does not assert firmware analysis accuracy, factual host
  correctness, signature trust, hardware safety or production readiness.
