# Security Model

## 0.7.0 controls and evidence boundaries

- **Corpus storage is metadata-only**: `corpus.sqlite` stores firmware/artifact hashes, paths, bounded strings/components/symbols and evidence links; never firmware bytes, decompressed streams or extracted files. Corpus reads validate schema/SQLite integrity, reject non-regular/symlink databases, and treat all indexed text/metadata as untrusted data. Source images are opened read-only and never modified/deleted by corpus operations; remove/rebuild update index metadata only.
- **Bounded indexing/query/analysis**: indexing, symbol/string/component/package capture, similarity candidate retrieval, function disassembly, filesystem text diffs, SBOM evolution, provenance matching, graph construction and dossier validation enforce explicit count/byte/depth/line/ratio/time limits and cancellation; parser/decompression limits from 0.6.0 remain in force. Over-limit results are marked truncated/partial with limitations.
- **No execution/network for research**: no imported firmware, ELF, script, function, text diff or dossier field is executed, mounted, uploaded or interpreted as instructions. `source-match` reads only an explicitly selected local reference metadata file (8 MiB bound); it never downloads sources or binaries. Research jobs use the existing local-only background job framework and rejection of stale/closed results.
- **Honest evidence classes**: similarity levels, function classes, lineage states, filesystem/SBOM changes, provenance classes and graph node edge evidence classes are explicit. Shared content/strings/symbols/metadata never establish behavioral equivalence, source revision, vulnerability or ancestry; explicit parent metadata is labelled `confirmed_user_metadata` while shared-content relations stay heuristic with `inferredAncestry=false`. Version labels/dates are user metadata, and missing release dates fall back to observed import order.
- **Provenance input handling**: reference metadata is schema/version/field-bounded, read only from regular non-symlink files, and classified as `source_explicitly_identified` only for authoritative metadata records; path/name evidence uses artifact basenames/names only (not parser-generated UEFI section labels) and is weak evidence. Exact reproducible binary hash matches are the only exact-build association.
- **Dossier/bundle safety**: research dossiers are validated structurally on build and read (32 MiB bound, schema, count/string/classification constraints, required limitations), never contain firmware bytes/extracted content, and are written through the existing symlink-safe no-clobber atomic writer. Markdown rendering treats all fields as data. Structural validation is not authenticity proof.
- **Localization/AI**: new research GUI/CLI strings use Qt translation helpers and the Romanian catalog source-coverage/placeholder gate; corpus AI evaluation remains loopback Ollama-only, manual, and reports metrics honestly including unresolved abstention/limitation cases.


## 0.6.0 controls and evidence boundaries

- **Embedded input handling**: `src/formats` validates structure/offsets/checksums before trusting a format; every read/node/depth/file/entry/decompression/CPU/I/O budget is bounded; cancellation propagates through parsing, decompression, filesystem walkers, extraction and analysis. No embedded content, ELF, script, AML, kernel or extracted file is executed or mounted.
- **Safe extraction**: destination parent + final destination checks (no symlink parent/ancestor final component, no existing destination overwrite), `openat`/`O_NOFOLLOW`/`O_EXCL` traversal, temporary directory + fsync + `renameat2(RENAME_NOREPLACE)` publication, cleanup on failure/cancel, non-executable 0600 files, metadata-only symlinks/devices/FIFOs/sockets, verified in-tree hardlinks, bounded file/count/depth/bytes and metadata sidecar. Traversal/unsafe CPIO names are rejected/skipped with warnings.
- **Cryptographic verification**: OpenSSL verification is an explicit separate action using only explicitly supplied local trust anchors; no system CA store, network CRL/OCSP, proxy or download is used. All eight states are distinct; parsed metadata does not imply trust or runtime state. PE Authenticode SpcIndirectDataContent image-digest binding is explicitly not implemented and never claimed valid.
- **Investigation bundles**: schema-validated JSON with 32 MiB total/4 MiB per-section bounds, metadata/evidence links only, no firmware bytes/extracted content/secrets/AI history; reads reject missing/non-regular/symlink files; writes use safe atomic no-clobber publication; inspection validates structure only and executes nothing.
- **Dependency projection**: UEFI depex expressions are parsed/evaluated never; static references, unresolved protocol/PCD-like GUID references and cycle candidates are labelled probable/heuristic and do not imply runtime loading, order or failure.
- **Fuzzing**: the libFuzzer harness additionally exercises tight-bounded embedded probing/parsing/Linux analysis, normalized executable comparison and dependency analysis alongside existing parser/ACPI/disassembly/AI context paths.


## 0.5.0 controls and evidence boundaries

- ACPICA `iasl` runs only as an optional, explicitly discovered/configured external tool against bounded temporary copies of validated ACPI table bytes in an isolated application-owned temp directory; hostile ASL output is parsed as untrusted plain text and never executed or applied to hardware. Internal fallback is clearly labeled heuristic evidence.
- Security inventory is strictly read-only structural metadata parsing (EFI_SIGNATURE_LIST, minimal DER X.509, capsule/FMP/certificate-table/reference tokens) with bounded payload/byte caps; it never verifies signatures, establishes trust or inspects runtime state, and reports explicit zero verified/trusted/runtime counters.
- Component/advisory/SBOM analysis uses only local bundled/user-supplied databases and bounded payload strings; no network lookup, code execution, version/vendor/CVE/license invention occurs. Advisory matches are version-match indicators only.
- Multi-project sessions each own a separate SQLite database under explicit user paths; image bytes are never copied into SQLite. Closing a tab unbinds documents but keeps open images as unassigned documents; per-document project operations resolve the owning session store.
- All new background jobs (AML/security/components/Ghidra batch) retain cancellation, bounded I/O/time/concurrency and rejection of stale/closed-document results; relationship graph and report additions preserve confidence labels, truncation markers and non-execution guarantees.


## Scope

FirmwareScope is an offline, read-only analysis tool. It is designed to inspect hostile binary data without granting that data any execution path, host modification capability or network capability.

## Explicit non-capabilities

The application contains no code to flash firmware, write SPI/UEFI variables/NVRAM, change boot configuration, access `/dev/mem` or raw block devices, install kernel modules, change power/thermal settings, execute imported firmware modules/AML/scripts, run commands found in images, upload images, download Ghidra/Java/models or bypass Secure Boot. It does not request root privileges.

## Untrusted input handling

- **Bounds**: `checkedAdd`/`checkedMul`/`checkedRange` guard offset arithmetic; `ByteReader` validates each read. Header lengths, counts and declared sizes are clamped to parent/source bounds and flagged; they are never used to allocate unchecked buffers.
- **Iteration limits**: depth, node count, files per volume, FV count, section iterations, parser tokens, string results/lengths, disassembly instructions/bytes, GOTO graph nodes, comparison segments/entries, report rows and AI context are bounded.
- **Decompression**: liblzma and zlib with strict input/output/global/ratio/memory/time limits; LZMA ratio budget is bounded against complete compressed input size; corrupt, truncated, trailing non-zero data and limit violations fail explicitly; no "best effort" output is ever labelled decoded.
- **Mapped-page release**: `releaseRange` only calls `madvise(MADV_DONTNEED)` on read-only mapped pages; it never writes or changes file content, uses a guard band to prevent RSS accumulation from fault-around, and remaining reads refault unchanged data.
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

SQLite uses foreign keys, WAL, `synchronous=NORMAL`, busy timeout 5000 ms and transactions for multi-statement operations. Image paths are references with stored SHA-256; relinking re-hashes the chosen file and refuses mismatches. Source images are never modified or deleted by the application. Project-loaded AI history is cleared from memory when the project closes. Schema v4 artifact versions, bounded analysis caches (keys/JSON/1 MiB results, prune limits), comparison history and JSON profiles remain metadata-only. `backupProject` uses `VACUUM INTO` and refuses existing/symlink destinations (sets 0600); `restoreBackup` copies a ≤512 MiB regular non-symlink backup exclusively to a brand-new path, migrates, runs `PRAGMA quick_check`, refuses existing targets and removes partial files on failure.

## Ghidra adapter

- Disabled unless the user configures/discovers an existing installation. Never downloads or installs Ghidra or Java, runs `sudo` or invokes a shell.
- Validates `support/analyzeHeadless` executable, Java discovered from `FIRMWARESCOPE_JAVA_HOME`/`JAVA_HOME`/app-data portable JDK/`PATH`, Java major via `java -version`, and release policy (10.4+ minimum; 10.x Java 17+, 11.x Java 21+, 12.x Java 25+) using `QProcess` with an explicit argument list.
- Headless child processes isolate `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `TMPDIR` and `JAVA_TOOL_OPTIONS=-Djava.io.tmpdir=...` to app-owned `<AppData>/ghidra/runtime` directories; real Ghidra 12.2 acceptance checked no user-home Ghidra writes.
- Payloads are extracted only for an explicitly selected executable (≤ 64 MiB) into an application-owned directory keyed by a unique analysis ID. The trusted packaged `FirmwareScopeExport.java` is copied into an application-owned scripts directory; scripts from imported projects are never executed.
- `QProcess` has a timeout, cancellation polling and bounded stdout/stderr capture; cancellation kills the process. The headless project is isolated under the app data directory. Launching the GUI is only a direct user action using `ghidraRun` with project path arguments.
- Imported JSON must have schema `firmwarescope.ghidra.export.v1` and is size/entry/string bounded. Virtual addresses are mapped to file offsets only through validated executable section tables; otherwise offsets are explicitly `unmapped`.
- Ghidra results are labelled tool-generated interpretations, not deterministic parser facts or verified vulnerability findings.

## Local AI assistant

- Only loopback HTTP(S) endpoints (`localhost`, `127.0.0.0/8`, `::1`), without credentials, query strings or fragments. Proxies are disabled (`QNetworkProxy::NoProxy`), redirects are refused, and no remote endpoint is accepted.
- No automatic requests on startup or image open; the user must prepare context and press Send. No tools, filesystem, shell, git credentials or network access are provided to the model.
- Evidence is serialized as JSON with `trust:"untrusted_data"`, explicit handling instructions, JSON escaping against delimiter breakout, bounded content, `evidence_type`/`confidence` metadata, previews and a token budget. Firmware bytes are not sent wholesale; only the selected evidence sections/previews are included.
- AI output is rendered as plain text. `[ev:<id>]` citations are validated against the supplied evidence; citations not in the context are flagged and not navigable. Model identity, duration and token counts are shown. Evidence links navigate directly to open tree nodes/modules, findings, ACPI tables, executables, strings/signatures, graph nodes, comparison workspace or matching imported Ghidra functions.
- Persistence happens only when the user opts in and a project is open; export manifests never include AI history. JSON exports/imports do not include AI messages.
- A bounded live check against local Ollama (`gemma3:4b`) succeeded in development for both a basic request (8 tokens) and a typed-evidence semantic explanation acceptance with hostile injection (120 tokens, ~1.67 s, valid citation, override ignored, Confirmed facts/Tool interpretations separation). These are optional opt-in tests, not CI requirements.
- Deterministic pre-generation retrieval (`src/ai/Retrieval.cpp`) treats candidate sections as data; scores/order are deterministic and bounded; evidence serialization still includes `trust="untrusted_data"`, artifact SHA-256, typed confidence, locator/address and exact budget truncation.

## Persistent knowledge layer

- Schema v3 `knowledge` entries contain bounded identifiers, names, searchable text and small JSON metadata only. Binary firmware payloads, decompressed streams and extracted full files are never stored. Default build cap 6000 entities/image; upsert batches ≤4096 rows with field/JSON-size checks and transaction rollback on invalid input.
- Search uses parameterized SQL with escaped `LIKE` wildcards, bounded limit/offset and optional image/kind filters. Navigation targets are data (`node:<stableKey>`, `finding:<id>`, `offset:start:len`, `executable:index`, `ghidra:function:<name>`, etc.) and are validated against currently open documents/analyses before selection.
- `analysis_history` stores bounded status/JSON details/provenance only.

## Ghidra cache and portable installer (0.3.0)

- Cache files live only under the application-owned app-data `ghidra/cache` tree. Reads reject symlink paths/files, missing/non-regular files, files above 64 KiB metadata/64 MiB export, mismatched cache key/payload SHA-256/Ghidra version and invalid export schema. Writes use atomic `QSaveFile`. Cached project GUI launch is allowed only when the cached directory still exists canonically inside `<AppData>/ghidra/projects`.
- Project listing rejects an unsafe/symlink root and skips symlink directories; project removal requires a safe name and canonical path inside the app-owned projects root, removing only isolated project/payload siblings.
- `tools/install_ghidra_portable.py` requires either an offline official archive + SHA-256 or explicit `--approve-download` plus official HTTPS GitHub release host URL and SHA-256. It rejects traversal/absolute/symlink archive entries, enforces a 1 GiB download cap, refuses overwriting existing installs, never uses sudo and never executes archive contents. It is never invoked by CI. Offline tests use synthetic archives only.
- Ghidra 10.4+ compatibility and release-dependent Java (17+ for 10.x, 21+ for 11.x, 25+ for 12.x) are validated before use; ambiguous address mapping never invents a file offset. Official Ghidra 12.2 + Temurin JDK 25 archives were downloaded/extracted outside the repository with recorded SHA-256 and used for headless acceptance; they are not redistributed.

## Distribution and diagnostics

- `firmwareScope doctor [--json]` is read-only; it queries local runtime/library/SQLite/Capstone/liblzma/version/schema/Ghidra discovery/loopback-policy status without network probing, installation or file writes.
- Relocatable-install test runs `cmake --install` only into a temporary `/tmp/opencode` prefix, moves it and runs read-only version/doctor checks; it never modifies `$HOME` or system paths.
- AppStream metainfo generation is gated on explicit user-supplied project and metadata licenses and emits only XML under a user-specified output/build path; no license decision or publication is made by the repository.
- CPack archives are local, unsigned and un-published; checksum verification is local.

## Honest reporting boundaries

- Valid checksums/structures prove only internal consistency, not authenticity, vendor origin or safety.
- Certificate tables are reported as present, never as verified.
- High entropy may indicate compression, encryption or randomness; it is never reported alone as encryption or malicious behavior.
- Heuristic observations (entropy, W+X section characteristics, moved files, ambiguous function matches) carry heuristic/probable/ambiguous confidence and explanatory text.
- No finding claims exploitability or absence of other issues. Vendor firmware images remain outside the repository; only hashes, counts and synthetic regression fixtures are committed. Structural parity with UEFITool does not prove vendor authenticity or safety.

## 0.4.0 integrity, lifecycle and tool-management controls

- **Immutable input snapshots**: `FileByteSource::open` rejects symlinks (`O_NOFOLLOW`), non-regular/special files, unreadable permissions and oversized inputs, then copies the regular file into an unlinked private file under the temp directory (0600) while checking source identity before/after copy; it maps that snapshot read-only. Later in-place source modification, truncation, rename, replacement or deletion cannot alter analyzed bytes or cause SIGBUS on the mapping. Source path identity (device/inode/size/mtime/ctime) is retained; `originalIdentityUnchanged` reports drift (moved/deleted/replaced/modified) without touching the source or snapshot. Concurrent readers are snapshot-safe. Snapshot temp files are unlinked immediately; no persistent copy remains.
- **Page release policy**: `setPageReleaseStrategy(Off|Adaptive|Aggressive)` controls only `madvise(MADV_DONTNEED)` hints on consumed mapped ranges (guard bands 0/64 KiB/256 KiB). It never modifies or zeroes visible bytes; subsequent reads refault unchanged snapshot data. Default is Adaptive.
- **External tools**: extracted payloads/report files/export records use copied bytes or bounded reads, safe destination checks and atomic no-clobber writes; Ghidra receives only copied explicit executable payloads in app-owned isolated dirs; snapshot identity drift does not rewrite existing reports/caches—callers compare SHA-256/version/parameters to invalidate application-owned analysis cache only.
- **Lifecycle fault injection is synthetic-only**: unit tests create temporary fixture files, mutate/truncate/replace/delete them after open, run concurrent readers and verify snapshot hashes/bytes, symlink rejection, FIFO/`/dev/null` rejection and permission errors. No vendor firmware or real device is mutated.
- **Managed tool registry security**: only app-owned user-space root; rejects symlink roots/registry/tool dirs/recorded files, relative path traversal/absolute/backslash paths, directories without FirmwareScope manifest are reported unmanaged and untouched, recorded files bounded to 16 MiB each and 64 entries, registry ≤1 MiB/64 entries, atomic permission-restricted write; installer rejects system directories, existing targets, unsafe/symlinked registries, ZIP traversal/symlink members, >1 GiB downloads and checksum mismatches; it uses no shell execution of archive content, no sudo and no network unless explicitly approved with an official HTTPS host and SHA-256.
- **AI/local-only**: unchanged loopback-only endpoints/no-proxy/no-redirect/manual user actions; evaluation dataset is synthetic and local, no command/tool execution, no remote upload or GPU wake. `llama-server` portable download was not implemented; no download executed.
- **Fault-injection/recovery tests**: immutable source lifecycle test (59 assertions), managed tool registry test (83 assertions), portable installer offline self-test (preservation/checksum/traversal/no-download/no-overwrite), batch pause/cancel/unsupported tests, AI evaluation rubric and hostile citation tests.
