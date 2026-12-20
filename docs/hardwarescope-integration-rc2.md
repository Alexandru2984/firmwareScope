# HardwareScope 0.10.0 Exchange v1 Interoperability Acceptance

## Artifact identity and isolation

The external HardwareScope 0.10.0 release artifact was available locally as an already-built
isolated package at `/tmp/opencode/hardwarescope-0.10.0-package` (never committed to this
repository):

- `bin/hardwarescope`: **52,257,712 bytes**, SHA-256
  `1893ffbb970353d1282276d2acb81311e540f3a80c5912c4db78e596955fd615`, `--version` →
  `hardwarescope 0.10.0`.
- Package `Cargo.toml`, `Cargo.lock`, `README.md`, `CHANGELOG.md` and
  `docs/firmware-interoperability.md` hashes were verified equal to the immutable committed
  HardwareScope repository material at `HEAD` (`9259f991c12e6d1f7f670973ed32a05f0ccd2eec`,
  release commit `a2d0deba6942fd22cdb52eaf7e24aa71008e883a`). The HardwareScope repository was
  inspected read-only through `git show`; its working tree was not modified, checked out, reset,
  cleaned or built. No HardwareScope artifact is committed here.
- FirmwareScope 1.0.0-rc.2 executable and the external binary were run with isolated private
  `HOME`/`XDG_CONFIG_HOME`/`XDG_DATA_HOME`/`XDG_CACHE_HOME` directories and explicit temporary
  databases. No active research database, host configuration, vendor firmware or network service
  was modified. FirmwareScope lab execution used only trusted system OVMF (`OVMF_CODE_4M.fd` /
  `OVMF_VARS_4M.fd`) and the repository's owner-authored reference lab application in QEMU
  10.2.1 TCG.

Acceptance script: `tools/run_hardwarescope_interop_acceptance.py`. Raw machine-readable output:
local ignored artifact `.artifacts/rc2/hardwarescope-interop-acceptance.json` (synthetic/real
metadata only; not committed/uploaded).

## HardwareScope 0.10.0 → FirmwareScope: real artifacts

| Category | Actual artifact | FirmwareScope validation | HardwareScope validation | Import result |
| --- | --- | --- | --- | --- |
| `platform_inventory` | Real read-only host export (`hardwarescope exchange export --kind platform`) | accepted, 0 errors | valid | imported into isolated corpus, duplicate deduplicated; stored record `firmware_sha` empty because source listed `firmwareSha256` in `missingFields`; provenance source `hardwarescope-local` and observation domain `physical_hardware_observation` preserved |
| `benchmark_metadata` | Real read-only export (`--kind benchmark`) | accepted, 0 errors | valid | imported into isolated corpus, duplicate deduplicated; domain `physical_hardware_observation` preserved |
| `telemetry_window` | Export attempted (`--kind telemetry --interval 100 --count 3`) | rejected invalid output | HardwareScope wrote a document then exited rc 2 rejecting its own output | external defect: 11 metrics had empty unit strings outside the contract 1..32-character limit (`payload.metrics[71,180,185,...].unit`); both validators reject the written invalid document and it was never imported as a valid artifact; FirmwareScope accepts the contract-valid telemetry fixture. Not fabricated. |

Final recorded run identifiers (values change with export timestamp): platform inventory canonical
proof digest `da66479f494b1ef5e5dd1d58f04307cbae98a985156d7236ce3ec432144fb704` (equal in both
validators), benchmark metadata `25996c37b74a4b2c7add3355e359b3bc4082ee4ae89a206c4ab58347fbd4ed34`
(equal in both validators), FirmwareScope virtual-lab observation
`7997f77b539c2b82afe7abe4a48053634f678dc7b708467f7c75613a9962ff3b` (equal in both validators;
HardwareScope stored type `virtual_laboratory_observation`, domain `virtual_runtime_observation`).
The real lab experiment completed in 1673 ms with `processCleanedUp=true`.

Real HardwareScope platform export privacy checks performed by the script:

- `identity.hostname` is `[REDACTED:hostname]`; `payload.redactedFields` includes `"hostname"`.
- Serial/UUID identity keys were absent; no home paths, credentials or MAC addresses appeared in
  the exchanged document. The import preserves the redacted document and its source provenance.
- `missingFields` honestly lists `acpiTables`, `smbiosStructures`, `firmwareSha256`; FirmwareScope
  does not invent missing observations.

### Demonstrated FirmwareScope defect found and fixed by this acceptance

Before rc2, importing the real HardwareScope `platform_inventory` document failed with:
`Cannot import observation record: NOT NULL constraint failed: hardware_observations.firmware_sha`.
The import code bound a null `QString()` for a missing firmware digest. Fixed in
`src/forensics/CorpusForensics.cpp` to bind an empty non-null string, preserving the empty
firmware reference; regression coverage added in `tests/unit/test_workspace.cpp` for platform,
benchmark and telemetry observations lacking a firmware digest (including redacted/missing
metadata and duplicate handling).

## FirmwareScope 1.0.0-rc.2 → HardwareScope 0.10.0: real artifacts

- A real isolated QEMU/OVMF reference laboratory experiment was completed by FirmwareScope
  (`state=completed`, `processCleanedUp=true`), producing a real
  `firmwarescope.lab.experiment-result.v1` result.
- FirmwareScope `interop export --experiment ...` produced a real
  `virtual_laboratory_observation` document (producer `FirmwareScope 1.0.0-rc.2`,
  `observationDomain=virtual_runtime_observation`, provenance `sourceKind=lab_experiment`,
  `synthetic=false`).
- Both FirmwareScope and HardwareScope 0.10.0 validators accepted it with **identical canonical
  digest** (`7997f77b539c2b82afe7abe4a48053634f678dc7b708467f7c75613a9962ff3b` in the final recorded
  run); HardwareScope `exchange import` imported it into
  an isolated history database once and suppressed the duplicate on re-import. HardwareScope
  stored document type `virtual_laboratory_observation`, domain
  `virtual_runtime_observation` and the FirmwareScope event digest. No synthetic physical domain
  relabelling occurred.
- A real FirmwareScope legacy observation (`firmwarescope.lab.hardware-scope-observation.v1`)
  was also exported from the same QEMU result. FirmwareScope `observation convert` and
  HardwareScope `exchange legacy` both produced documents accepted by both validators and with
  `documentId` equality, but with **different converted payload shapes** (see disagreement
  below).

## Contract parity and disagreements discovered

Golden fixture parity: all **15** repository fixtures (`tests/fixtures/interop/`) were run through
both validators. Both implementations agreed on every accept/reject result, document type,
legacy flag, and all six invalid diagnostic codes; both matched
`tests/fixtures/interop/expected-validation.json`.

Additional negative probes: corrupted JSON (`FirmwareScope invalid_json` /
`HardwareScope malformed_json`), missing required field (`missing_field` both), unsupported major
version (`unsupported_major_version` both), unknown optional capability (both accept with
warning), invalid broken-reference import into both databases (nonzero exit; **no partial rows**
in either store). No public v1 contract semantics were changed unilaterally.

### Contract disagreement 1 — canonical JSON number formatting

A valid `benchmark_metadata` document containing the binary64 value `525391781.65323925` is
accepted by both validators, but:

- FirmwareScope/Qt canonical JSON emits `525391781.65323925` → digest
  `600839002027561c737ad30a3a294a7cf7ece73835a7ed3b615b9eb0690579c0` (final run).
- HardwareScope/Rust `serde_json` emits `525391781.6532393` → digest
  `905f7a8474ba0ae2aafcaddac88b5265ef62e5d6d39a67bc5875a1fed365406e` (final run).

Both JSON values are numerically equal and both documents validate; the contract v1 prose fixes
sorted compact canonical JSON but does not define a shared binary64 decimal serialization rule.
This can also appear intermittently on real HardwareScope benchmark exports depending on the
measured float value. **Proposed coordinated fix**: add to v1.1 (or a documented v1 erratum) a
shared finite-number canonicalization rule (for example, shortest round-trip IEEE-754 decimal
with a specified exponent threshold); do not change FirmwareScope's digest format silently for
the 1.0 series.

### Contract disagreement 2 — legacy virtual observation conversion payload

Both converters accept `firmwarescope.lab.hardware-scope-observation.v1` and emit a valid
`virtual_laboratory_observation` in `virtual_runtime_observation`, preserving the same
`documentId` and original provenance identifiers, but:

- FirmwareScope emits the detailed legacy fields (`guestObserved`, `hostMeasurements`,
  `virtualHardwareConfiguration`, `qmpEvents`, etc.).
- HardwareScope 0.10.0 emits a normalized payload (`acpiTables`, `smbios`, `effectiveConfig`,
  `durationMs`, `serialBytes`, `markersFound`, `phases`, `synthetic=true` provenance).

The golden fixture only requires validity/type/legacy acceptance, so both comply with the frozen
tests, but converted documents are not semantically interchangeable. **Proposed coordinated
fix**: specify the exact converted payload field mapping and synthetic provenance semantics in
v1.1 (or document a compatibility projection) before either implementation changes. No
unilateral v1 change was made.

## Honest limitations

- HardwareScope telemetry-window live export was blocked by HardwareScope 0.10.0's own validation
  error on this host: it exited rc 2, rejecting metric unit strings in the document it wrote.
  Both validators reject that invalid output; no valid live telemetry document was available.
  FirmwareScope/both validators accept the valid contract telemetry fixture.
- The HardwareScope artifact was a prebuilt package whose metadata matched committed HEAD; a
  from-source rebuild of HardwareScope was not performed and modifying its repository was
  prohibited.
- Contract validation and digest/signature checks are metadata integrity, not factual correctness,
  hardware safety or a security certification.
