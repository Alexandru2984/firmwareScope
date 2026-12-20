# Troubleshooting

## First diagnostics

```sh
firmwareScope --version
firmwareScope doctor --json
firmwareScope workspace health --project PROJECT.fsproj --corpus CORPUS_DIR --verify-digests --json
```

`doctor --json` reports runtime library/QSQLITE/Capstone/liblzma/OpenSSL/zstd, optional tool paths, managed-tool registry, forensics contract capabilities and laboratory tool availability. It never downloads tools or probes remote endpoints.

## Startup / GUI

- **GUI does not start in a headless session:** use the CLI (`firmwareScope ...`), or run GUI tests with `QT_QPA_PLATFORM=offscreen`. Physical desktop startup requires a Qt platform plugin (xcb/Wayland) and OpenGL/software rendering supported by the distribution.
- **QML errors/missing modules:** install Qt 6 QML modules matching [building.md](building.md); packaged binary links system Qt/QML. Check `QT_DEBUG_PLUGINS=1` if QML modules are not found; do not replace security settings or run as root.
- **Onboarding panel reappears or stays:** it is stored in QSettings (`onboarding/completed`, `onboarding/dismissed`). Use **Settings → Show first-run welcome** to reset intentionally. No project/corpus data is deleted by resetting onboarding.
- **Blank themes/small text on HiDPI:** FirmwareScope requests PassThrough scale rounding; verify the desktop Qt scale settings. Physical HiDPI/monitor behavior is manual acceptance not automatic proof.

## Opening firmware or projects

- Unsupported/unrecognized format: check detection confidence/evidence and limitations; raw vendor containers may need embedded analysis (`formats`, `embedded`, `embedded-analyze`) rather than being assumed a UEFI FV. Never assume proprietary formats are fully supported.
- Source changed/missing: `workspace health` reports missing or changed references; use **Relink project image** in Projects/Overview or CLI import into a new project. Verification never modifies the source image.
- Project schema too new: `ProjectStore` refuses a newer `user_version` rather than downgrading. Use the matching FirmwareScope build; read-only search also refuses older schemas until a writable open migrates (schema v4 supported).
- Corpus schema migration: opening a v1/v2 corpus transactionally migrates to v3. Read-only search/health rejects an old schema without modifying it. Backup preserves schema version and restore migrates only the restored copy.

## Optional external tools

- **QEMU/OVMF absent or untrusted:** `lab tools --json` reports unavailable/trust classes. Only standard system OVMF, workspace build-manifest-trusted artifacts or explicit user-trusted copies with a non-empty reason and runtime acknowledgement are accepted. Never bypass trust by copying files into an expected path or running as root; FirmwareScope refuses QEMU as root.
- **EDK II build unavailable:** requires a user-prepared external source/BaseTools/toolchain and explicit registration; FirmwareScope never downloads EDK II. External tree/build scripts are the user's responsibility.
- **Ghidra unavailable:** verify explicit install directory, executable `support/analyzeHeadless` and compatible Java; `java -version` must satisfy the chosen Ghidra line. Use **Settings → Check installation**; no automatic package installation.
- **iasl unavailable/fails:** static ACPI discovery and checksum validation still work; external ACPICA analysis falls back with explicit limitation. Verify explicit `--iasl PATH` and check the reported backend/status.
- **Local AI unavailable:** AI is optional. Confirm loopback endpoint only (`127.0.0.0/8`, `::1`, localhost; no credentials/query/redirect), local model name and `FS_LIVE_OLLAMA_ENDPOINT` for opt-in tests. `llama-server` is not installed/bundled; no remote endpoint is accepted. If model returns errors/timeouts, cancel/stop; output is untrusted and never executes commands.

## Search / performance

- Global search uses bounded SQL substring matching over indexed project/corpus metadata, not raw firmware payloads. For firmware nodes/ACPI/components/embedded paths, open a project and use **Index active image** in Knowledge Explorer, and index corpus firmware metadata first. Narrow scope/query if the warning reports a source cap.
- Cancellation returns promptly without publishing partial results; inspect the Jobs dock for state. Large real firmware operations can use memory up to configured caches/limits; use Release build for usable performance.

## Backup / restore failures

- **Refusing to overwrite** means the destination path exists or is a symlink. Choose a brand-new directory; the tool never overwrites backups or restore targets.
- **Backup verification failed:** inspect errors in `workspace verify` output; a digest mismatch means the backup was modified/corrupted. Do not restore it; create a new backup from the original workspace. SQLite quick/foreign-key failure indicates structural database damage.
- **Restore failed:** failure removes only its staging directory; target directory is not partially published. Check parent exists and is not a symlink, target does not exist, and backup manifest/component digests verify. Source workspace is never modified.
- **Reported missing/changed firmware images after restore:** expected, because backups contain metadata only. Relink original read-only firmware files. Never delete unmatched source files.

## Integrity, redaction, interoperability and privacy

- `case bundle verify` can report `signatureStatus=valid` with `signerStatus=unknown`/`known_untrusted`; trust requires explicit `--trusted-key-sha256` (and optionally `--require-trusted-signer`). A valid signature does not prove factual correctness.
- Redaction is deterministic pattern/category-based and cannot guarantee detection of every unusual or low-entropy secret. Preview and manually review bundles/reports before sharing. Original source/workbench data is never altered by redaction.
- Exchange validation diagnostics identify field/code errors; fixtures under `tests/fixtures/interop/` are synthetic. rc.3 freezes the documented `firmwarescope.exchange.canonical-json.v1` profile (80 vectors/32 cases), formal legacy conversion and telemetry unit/metric rules; real HardwareScope 0.10.0 metadata exchange validated all 10 categories in the acceptance matrix with 15/15 fixture parity and valid non-legacy digest parity, while HardwareScope's Rust artifact still has documented external defects (exact decimal parsing/underflow, malformed legacy acceptance, legacy payload shape, telemetry validation/exporter failure) and ACPI/SMBIOS live export was permission-restricted/denied here. Live telemetry export output is rejected by both validators. Do not treat synthetic fixtures or accepted metadata as physical-hardware proof or certified compatibility.
- No sudo, raw devices, flashing, network uploads or vendor artifact commits are performed by FirmwareScope.
