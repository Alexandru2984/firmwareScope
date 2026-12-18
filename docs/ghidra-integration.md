# Optional Ghidra Integration

Status: implemented; **verified with mock headless lifecycle tests and structured JSON fixtures, not with a real Ghidra installation** (none was installed in the development environment). Source: `src/ghidra/Ghidra.{h,cpp}`, `resources/ghidra/FirmwareScopeExport.java`.

## Discovery and validation

`discoverGhidra(explicitDir)` checks an explicitly configured directory only (no silent fallback to another copy); without one it searches `GHIDRA_INSTALL_DIR`, `/opt/ghidra`, `/opt/ghidra*`, `/usr/share/ghidra`, `~/ghidra`, `~/opt/ghidra`. A candidate is usable when `support/analyzeHeadless` is an executable regular file, Java is found with `QStandardPaths::findExecutable("java")`, `java -version` reports major ≥ 11 (17/21 recommended), and `Ghidra/application.properties` can provide a version string. Nothing is downloaded or installed. FirmwareScope never runs `sudo`.

## Isolated project workflow

On explicit user action ("Analyze selected executable with Ghidra"):

1. The selected executable must be a validated PE32, PE32+, ELF32 or ELF64 payload (≤ 64 MiB) from the active image. TE headless import is rejected with a clear message; Capstone disassembly remains available.
2. A unique analysis ID (`UTC timestamp + payload SHA-256 prefix + UUID prefix`) creates an application-owned directory under `<AppData>/ghidra/projects/<id>` and `<AppData>/ghidra/payloads/<id>/`.
3. The packaged trusted script `FirmwareScopeExport.java` is copied into `<AppData>/ghidra/scripts/`; scripts from imported projects are never executed.
4. Only the selected payload bytes are written to the isolated payload directory (`O_CREAT|O_EXCL|O_NOFOLLOW`, 0600). The original image is not modified.
5. `analyzeHeadless` is started with an explicit argument list, no shell:
   `projectDir projectName -import payload -scriptPath scriptsDir -postScript FirmwareScopeExport.java export.json -analysisTimeoutPerFile N -max-cpu 1`.
   The process has a 5-minute default timeout (bounded 1 s–1 h), cancellation polling, and bounded stdout/stderr capture (128 KiB each in memory; analysis log written to `projectDir/analysis.log`). A timeout terminates the process and reports failure; a pre-cancelled token never starts the process or creates project directories.
6. The expected structured export is read (≤ 64 MiB), validated against schema `firmwarescope.ghidra.export.v1` and, when present, generator `FirmwareScopeExport.java`, and parsed into program metadata, sections, functions, instructions, basic blocks, callers/callees, cross-references, constants, labels, symbols and data type names. Counts/string sizes are bounded; truncation is flagged. Optional `program.sha256` is validated against the selected payload digest and a mismatch aborts import; a missing hash is reported as a warning because identity then relies on adapter context only.

## Result mapping and UI

- Virtual addresses are mapped to file offsets only through the validated `ExecutableInfo::vaToOffset`/`rvaToOffset` section table. Unmapped addresses are displayed as `Unmapped (not file-backed by validated section table)`; mappings are never guessed.
- Context preserved with each result: image SHA-256, image label, selected executable/container name, module GUID (if any), payload SHA-256, provenance/source kind (`original`/`derived`), node physical/logical offsets and size, generator identity, Ghidra version, Java path, project/export/log paths, duration, program entry point/image base, exported memory/section summaries and whether the export's SHA-256 matched the selected payload.
- Virtual addresses map to file offsets only through the validated `ExecutableInfo::vaToOffset`/`rvaToOffset` section table. Program entry point and section starts use the same mapping; unmapped values remain explicit.
- Ghidra page displays installation status, analysis state, analysis selector for multiple runs, function list, pseudocode/instructions/relations tabs, log/export paths and warnings. "Open isolated project in Ghidra GUI" calls `ghidraRun <projectDir> <projectName>` only on explicit user action.
- Ghidra analysis comparison uses the Compare A/B image selection and the latest completed Ghidra analysis in each image.

## Trusted export script

`resources/ghidra/FirmwareScopeExport.java` extends Ghidra `GhidraScript`. It exports function names/entry points/signatures/parameters, DecompInterface C pseudocode, instructions with bytes/operands, scalar constants, basic blocks and destinations, callers/callees, references to function entry, entry symbols and data type names. It also exports memory block summaries (name, start/end, initialized/read/write/execute) and, through reflection so optional Program accessors do not pin a Ghidra release, executable SHA-256/MD5 and entry point when available. All collections are capped; decompiled text is capped at 256 KiB per function. It writes UTF-8 JSON to the output path argument provided by the adapter. The script contains no shell, network or file modification logic beyond writing that output path. It is compiled by the user's Ghidra at script execution time; **Java compilation against a real Ghidra API was not verified in this environment**.

## Comparison

See `docs/comparison-methodology.md` § Ghidra function comparison. Symbol identity, normalized instruction fingerprint, approximate structural similarity and ambiguous pairings are distinguished; pseudocode differences are shown side by side with file-offset mapping where available.

## Tests

- Core/integration tests: explicit-directory validation; missing launcher and non-executable launcher states; success path with a fake `analyzeHeadless` script writing schema-valid JSON; payload hash-bearing export verified and mismatch rejected; foreign generator rejected; malformed section bounds reported; process failure (exit code 7); pre-start cancellation creates no project; slow-script cancellation (~0.3 s); 1 s timeout terminates and logs; empty payload rejection; TE rejection; unsupported schema, truncated/oversized fields, metadata/offset mapping, function comparison classes.
- Verified absent-tool state: no Ghidra installation exists on this host; `discoverGhidra()` reports an explicit unusable-installation error and never claims real compatibility.
- GUI test: Ghidra page unavailable/invalid-directory states are exercised without QML warnings.
- Not verified: real Ghidra project creation, real script compilation, real decompiler output, real GUI launch.
