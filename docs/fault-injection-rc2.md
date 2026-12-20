# Fault-Injection and Recovery Qualification (1.0.0-rc.2)

Tool: `tools/run_fault_injection_qualification.py --binary build/release/firmwareScope
--output .artifacts/rc2/fault-injection.json` (also registered as CTest
`qualification:fault-injection`). Every scenario runs inside a private synthetic temporary
workspace; original firmware/host storage is never modified and insufficient storage is simulated
with child-process `RLIMIT_FSIZE` (4 KiB for backup, 512 B for report) while ignoring `SIGXFSZ` so
handlers can report failure gracefully.

| Scenario | Injection | Verified result |
| --- | --- | --- |
| Valid metadata-only workspace backup | normal | `ok=true`, `metadataOnly=true`, manifest SHA-256 recorded, verify valid |
| Tampered backup | append bytes to copied `project.fsproj` | `workspace verify` rejects (`ok=false`); `workspace restore` rejects; no target directory created; source project/corpus/firmware unchanged |
| Existing backup destination | pre-existing directory with marker file | backup refuses; marker and directory contents unchanged |
| Existing restore target | pre-existing directory with marker file | restore refuses; marker/contents unchanged |
| Secret-like settings | `{"ai":{"apiKey":"not-a-real-credential"}}` | backup refuses before creating destination; diagnostic mentions forbidden key |
| Missing source artifact | move synthetic demo firmware away temporarily, health inspect, restore file | health detects missing reference/issue; no crash/write; file restored with original hash |
| Corrupted project DB copy | truncate DB copy to 64 bytes; read-only health inspect | exit 3, `healthy=false`, `readOnlyInspection=true`, malformed-database diagnostic; original project hash unchanged |
| Report no-clobber | existing report file | export refuses; existing content `KEEP-REPORT` preserved |
| Simulated insufficient storage – backup | `RLIMIT_FSIZE=4096`, SIGXFSZ ignored | exit 2; no valid `manifest.json` published; no staging leftovers; source hashes unchanged |
| Simulated insufficient storage – report | `RLIMIT_FSIZE=512` | exit 2; no complete HTML file left; source unchanged |
| Tampered case bundle | modify `case.title` in copied portable metadata bundle | `case bundle verify` rejects integrity; import into clean corpus rejects; case count remains 0 |
| Malformed observation import | truncated JSON import into clean corpus | rejected with no observation row added; corpus count remains 0 |
| Source invariants | compare demo project/firmware/corpus after all scenarios | firmware and project byte-identical; corpus logical digest excluding the intentionally recorded bundle-verification history row identical; final workspace health `healthy=true` |

Observed machine-readable summary (local artifact `.artifacts/rc2/fault-injection.json`):
`ok=true`, all ten scenarios including `baselineBackup`, `tamperedBackup`, `noClobber`,
`secretSettings`, `missingAndCorruptSources`, `reportNoClobber`,
`simulatedInsufficientStorage`, `tamperedBundleAndMalformedImport`, `sourceHashes`,
`finalInvariants` passed.

## Historical schema / migration fault coverage

`tests/unit/test_workspace.cpp` additionally verifies populated historical schema states:

- Project schema v3 with populated image row: read-only health flags `migrationRequired` without
  modification; metadata backup snapshots v3 read-only; restore migrates only the restored copy to
  v4 and preserves the image; source v3 project stays byte-identical.
- Corpus schema v2 (0.8-era) with real firmware record + preserved lab record: read-only health
  flags migration; backup snapshots schema v2 without modifying source; verify valid; restore
  migrates only restored copy to v3 preserving firmware + lab record and integrity.
- Corpus schema v1 (0.7-era) with firmware record: same backup/verify/restore path; restored
  schema v3 preserves firmware and integrity; source v1 corpus byte-identical.
- Corpus schema v4 (newer unsupported) and project schema v5 (newer unsupported): read-only health
  reports unhealthy error, open/openReadOnly reject with newer/unsupported diagnostic, and file
  bytes stay unchanged (no downgrade/mutation).
- Corrupt DB/truncated report/storage-limit failures above leave no published valid artifact and
  keep original research data intact.

## Limits

- `RLIMIT_FSIZE` simulates write failure/EFBIG at the process boundary, not physical disk media
  errors or power loss; partial-file guarantees remain the tested application transaction/staging
  behavior, not a filesystem journaling proof.
- Case-bundle export intentionally appends a verification-history row to the source corpus; the
  fault test permits that explicit metadata row and asserts every other logical row is unchanged.
