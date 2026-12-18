# Security Model

## Scope

FirmwareScope is an offline, read-only analysis tool. It is designed to inspect hostile binary data without granting that data any execution path, host modification capability or network capability.

## Explicit non-capabilities

The application contains no code to flash firmware, write SPI/UEFI variables/NVRAM, change boot configuration, access `/dev/mem` or raw block devices, install kernel modules, change power/thermal settings, execute imported firmware modules/AML/scripts, run commands found in images, upload images, download Ghidra/Java/models or bypass Secure Boot. It does not request root privileges.

## Untrusted input handling

- **Bounds**: `checkedAdd`/`checkedMul`/`checkedRange` guard offset arithmetic; `ByteReader` validates each read. Header lengths, counts and declared sizes are clamped to parent/source bounds and flagged; they are never used to allocate unchecked buffers.
- **Iteration limits**: depth, node count, files per volume, FV count, section iterations, parser tokens, string results/lengths, disassembly instructions/bytes, GOTO graph nodes, comparison segments/entries, report rows and AI context are bounded.
- **Decompression**: liblzma with strict input/output/global/ratio/memory limits; corrupt, truncated, trailing non-zero data and limit violations fail explicitly; no "best effort" output is ever labelled decoded.
- **No execution**: disassembly uses Capstone only; AML and decompiled pseudocode are displayed as text; extracted strings are never passed to shells, evaluators or markup renderers. QML shows model output and file-derived text with `Text.PlainText`, and reports escape HTML/CSV.
- **Fuzzing**: `tests/fuzz/fuzz_firmware.cpp` exercises the parser, ACPI scan, executable discovery, dependency expressions, disassembly, entropy/review and context builder under libFuzzer/ASan/UBSan with tight limits.

## File-system safety

- Inputs are opened `O_RDONLY` and mapped `PROT_READ, MAP_PRIVATE`; regular files only. No writes to inputs exist in the codebase.
- Extraction names pass `sanitizeFileName`: path separators are stripped, unsafe characters replaced, leading/trailing dots/dashes removed, Windows reserved device names prefixed, length capped to 120 characters, fallback applied.
- Destination directories must already exist, must be directories and are rejected if they are symbolic links. The directory is opened `O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW`; files are created relative to that descriptor with `O_CREAT|O_EXCL|O_NOFOLLOW`.
- Output uses a randomized temporary `.part` file in the destination directory, `fsync`, then `linkat` publication which fails if the final name exists. Temporary files are removed on error/cancel. Existing files are never overwritten.
- Report export uses a temporary file + `fsync` + `rename` only when overwrite was explicitly requested (`--force`, or a native save-dialog confirmation); otherwise `link` no-clobber publication is used. CLI reports refuse existing paths without `--force`.
- Project creation and manifest import use exclusive file creation and refuse existing targets. Manifest imports validate a 16 MiB/JSON/schema/count/string bound and roll back plus remove the newly created database on failure. Firmware files are never copied into SQLite.

## Project persistence

SQLite uses foreign keys, WAL, `synchronous=NORMAL`, busy timeout 5000 ms and transactions for multi-statement operations. Image paths are references with stored SHA-256; relinking re-hashes the chosen file and refuses mismatches. Source images are never modified or deleted by the application. Project-loaded AI history is cleared from memory when the project closes.

## Ghidra adapter

- Disabled unless the user configures/discovers an existing installation. Never downloads or installs Ghidra or Java, runs `sudo` or invokes a shell.
- Validates `support/analyzeHeadless` executable, Java present in PATH and Java major ≥ 11 using `QProcess` with an explicit argument list.
- Payloads are extracted only for an explicitly selected executable (≤ 64 MiB) into an application-owned directory keyed by a unique analysis ID. The trusted packaged `FirmwareScopeExport.java` is copied into an application-owned scripts directory; scripts from imported projects are never executed.
- `QProcess` has a timeout, cancellation polling and bounded stdout/stderr capture; cancellation kills the process. The headless project is isolated under the app data directory. Launching the GUI is only a direct user action using `ghidraRun` with project path arguments.
- Imported JSON must have schema `firmwarescope.ghidra.export.v1` and is size/entry/string bounded. Virtual addresses are mapped to file offsets only through validated executable section tables; otherwise offsets are explicitly `unmapped`.
- Ghidra results are labelled tool-generated interpretations, not deterministic parser facts or verified vulnerability findings.

## Local AI assistant

- Only loopback HTTP(S) endpoints (`localhost`, `127.0.0.0/8`, `::1`), without credentials, query strings or fragments. Proxies are disabled (`QNetworkProxy::NoProxy`), redirects are refused, and no remote endpoint is accepted.
- No automatic requests on startup or image open; the user must prepare context and press Send. No tools, filesystem, shell, git credentials or network access are provided to the model.
- Evidence is serialized as JSON with `trust:"untrusted_data"`, explicit handling instructions, JSON escaping against delimiter breakout, bounded content and a token budget. Firmware bytes are not sent wholesale; only the selected evidence sections/previews are included.
- AI output is rendered as plain text. `[ev:<id>]` citations are validated against the supplied evidence; citations not in the context are flagged and not navigable. Model identity, duration and token counts are shown.
- Persistence happens only when the user opts in and a project is open; export manifests never include AI history. JSON exports/imports do not include AI messages.
- A bounded live check against local Ollama (`gemma3:4b`, 24-token cap) succeeded in the development environment (latest run: 8 completion tokens in ~6.3 s; earlier cold run ~71 s). It is an optional manual test, not a CI requirement.

## Honest reporting boundaries

- Valid checksums/structures prove only internal consistency, not authenticity, vendor origin or safety.
- Certificate tables are reported as present, never as verified.
- High entropy may indicate compression, encryption or randomness; it is never reported alone as encryption or malicious behavior.
- Heuristic observations (entropy, W+X section characteristics, moved files, ambiguous function matches) carry heuristic/probable/ambiguous confidence and explanatory text.
- No finding claims exploitability or absence of other issues. No real vendor firmware is included in the repository.
