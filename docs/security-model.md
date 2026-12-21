# Security Model

## 1.0.0-rc.3 canonical, legacy and telemetry boundaries

- **Exchange identity separation:** Exchange v1 document identity uses the clarified strict
  `firmwarescope.exchange.canonical-json.v1` profile; historical evidence manifests/case-bundle
  signatures keep `canonicalJson`. Historical rc.1/rc.2 rows remain deduplicated through
  `priorQtCanonicalSha256` without rewriting stored rows (and without treating old digests as
  new-profile identity).
- **Legacy conversion:** well-formed legacy observations convert deterministically to
  `virtual_laboratory_observation` with original source preserved; malformed inputs reject rather
  than receiving invented defaults. No physical/virtual domain relabeling occurs.
- **Telemetry units:** units are open non-empty 1–32-character labels; no silent unit conversion
  or inference. Metric names must be unique tokens and ≤128 metrics are accepted; external
  HardwareScope invalid exports remain rejected and blocked.
- **Case bundle integrity:** mismatch between an embedded observation `document` and its
  `documentCanonical` is rejected before transaction; redaction recomputes canonical identity
  only for actual governed documents. QML narrow-width fixes preserve prior isolation and
  read-only behavior. Owner/external gates (license, signing/publication, native Romanian review,
  physical desktop/accessibility, coordinated HardwareScope Rust fixes) remain open.

## 1.0.0-rc.2 reliability and interoperability boundaries

- **Qt 6.4 offscreen GUI SIGSEGV**: reproduced in an Ubuntu 24.04/Qt 6.4.2 Release container and traced to dynamic layout-owned `Repeater` delegates being destroyed during pending QtQuick.Layouts polish; fixed by constant delegate models/positioners and safe flows across QML. No retry is used to hide crashes; `tst_gui` retains the QML warning gate and new Ghidra detail/cancellation/close-during-batch regression tests. The general Qt 6.4 layout-engine weakness remains third-party and future QML changes must preserve the pattern.
- **Real HardwareScope exchange**: exercised against the locally supplied actual HardwareScope 0.10.0 binary in isolated stores with synthetic/redacted metadata only. No firmware bytes, raw logs, credentials or keys are exchanged; HardwareScope and its repository were not modified. Two v1 contract ambiguities and its telemetry-export defect are recorded rather than normalized silently.
- **Import fix**: real HardwareScope platform inventories lacking `firmwareSha256` previously failed SQLite `NOT NULL` on `hardware_observations.firmware_sha`; fixed to persist an empty firmware digest, covered by unit/acceptance tests.
- **Fault/migration hardening**: test coverage now includes tampered backup/bundle rejection, no-clobber, secret settings, missing/corrupt source inspection, RLIMIT_FSIZE simulated insufficient storage with no partial manifest/report, populated historical project v3/corpus v1/v2 backup+restore migration only on restored copies, and newer-schema rejection without mutation.
- **Distribution**: reproducible executable hashes and archive reproducibility are verified separately; package checksum verified locally, no production signing key/public upload/license decision. Native Romanian review and physical desktop/screen-reader/HiDPI/multi-monitor acceptance remain owner gates.


## 1.0.0-rc.1 workspace, search and distribution boundaries

- **Read-only diagnostics and metadata-only backup**: workspace health/search/verify use read-only SQLite connections (`QSQLITE_OPEN_READONLY`, query-only) and reject symlink paths; project/corpus snapshots use read-only `VACUUM INTO` into a new staging directory and never copy firmware payloads, raw serial logs, NVRAM values, private keys or host credentials. Settings inclusion rejects secret-like keys/oversized/deep JSON while permitting documented bounded numeric limits; no automatic secret extraction.
- **Transactional restore and no-clobber**: restore verifies the manifest/component SHA-256 digests and SQLite integrity before touching disk, creates a fresh 0700 staging directory, validates/migrates only restored copies, and atomically renames to a brand-new target. Existing targets, symlinks/symlinked parents and tampered/unsafe backups are rejected; failure removes only its staging directory; source/backup are never modified or deleted. Firmware images remain external read-only paths and require explicit relinking.
- **Search/template/onboarding safety**: global search is bounded by query length, per-source row caps and SQL LIKE escaping, runs in a background job with cancellation/stale-result guards, and never searches raw firmware bytes, secret stores or external hosts. Templates are bounded JSON/guidance only and never fabricate evidence/hypotheses/findings; demo generation refuses existing paths and labels all files synthetic. Onboarding requires no account/network/AI and never auto-reopens last workspaces.
- **Distribution/dependency**: no new mandatory dependency or bundled external tool; dependency manifest/self-test and CycloneDX BOM are offline/curated. No project license/public release/key/signing decision made. Tests use ephemeral throwaway keys outside the repository; release artifacts have checksums but no production signature/authenticity claim. Physical desktop/accessibility, native Romanian review, project license/signing/publication and resolved HardwareScope contract ambiguities remain explicit external/owner gates; see `docs/hardwarescope-integration-rc2.md`.



## 0.9.0 forensics boundaries

- **Metadata-only exchange**: the HardwareScope-compatible contract accepts only bounded JSON metadata (16 MiB/32-depth/60k-nodes/64 KiB strings), never firmware bytes/raw serial logs/NVRAM values/private keys/host credentials. Parsers never execute content, never probe the host/network, never infer host data and never write files during validation. Unknown required capabilities/major versions/domains/duplicate IDs/broken references/unsafe shapes reject before any import. Synthetic provenance cannot be relabelled as a physical hardware observation; virtual/static/physical/analyst/external data remain explicitly domain-labelled.
- **Explicit trust and cryptographic separation**: Ed25519 signatures are optional and verified only with explicitly supplied trusted public-key SHA-256 digests; no key generation/storage CLI, automatic key discovery, system CA/store or network trust is added. `integrityStatus`, `signatureStatus`, `signerStatus`/`signerTrusted` and factual correctness are reported separately; an unknown or untrusted signer is never promoted by a valid signature. Private keys supplied to sign are read with bounded regular-file reads and never embedded in bundles/logs/output.
- **Redaction before digests/signatures**: deterministic redaction replaces documented categories with `[REDACTED:<category>]` markers before canonical manifest/signature generation; preview reports only paths/categories/counts (no original values). Redaction is pattern-based/documented and requires human review for unusual or low-entropy secrets.
- **Safe bundle/corpus operations**: bundle verify/inspect are pure read-only bounded parsing; no extraction/materialization to disk or archive decompression. Bundle imports and corpus observation/case writes run transactionally and refuse tampered/untrusted-required bundles, duplicate case IDs, unsafe logical paths and forbidden secret fields; existing corpora migrate additively under one transaction. Reports/bundles use explicit no-clobber outputs (`--force` required) and HTML escaping.
- **Bounded campaigns**: campaign validation rejects unsafe paths/symlink workspaces, hostile variant tokens, excessive concurrency/variants/repeats/budgets and out-of-range resources before launch; the runner reuses the existing fixed non-networked QEMU argv/trust policy from 0.8.0 with no new QEMU arguments, host probing or capabilities. Campaign cache reuse validates result digest and only stores complete/untruncated/all-expected-marker results; reconciliation only updates campaign JSON and never signals arbitrary/foreign processes. Bounded threads/timeouts/cancellation/stale-result rejection apply.
- **Honest analysis boundaries**: platform discrepancy matrices, case hypotheses/findings, change-impact projections and AI outputs are observations/analyst interpretations, not proof of vulnerability, compatibility, factual correctness or causation. Missing/redacted data is never reconstructed; synthetic/mixed domains are labelled honestly; no firmware flashing/execution, host probing, network access or elevated operation is introduced.

## 0.8.0 laboratory controls and evidence boundaries

- **Trusted-artifact policy**: only trusted open-source OVMF and owner-authored workspace-built laboratory applications/shell artifacts may execute. System OVMF is accepted only from standard distribution-owned paths discovered/validated at runtime; workspace-built OVMF/Shell/apps require a completed workspace build manifest matching canonical artifact path, SHA-256 and kind; copied/user-supplied OVMF requires both a non-empty recorded trust reason and explicit run-time acknowledgement (`--trust-user-firmware --trust-firmware REASON` or GUI checkbox), recorded in the experiment result. An imported or cloned profile alone never authorizes execution; profile SHA-256/path checks are revalidated before launch. Unknown/arbitrary binaries and vendor firmware are rejected; QEMU refuses to start as root. FirmwareScope never executes proprietary/untrusted firmware.
- **Exact local process model**: QEMU is launched directly via process APIs with an explicit argument vector (no shell, no arbitrary extra arguments or env-derived options). Arguments enable `q35`/`tcg` (or explicitly validated KVM only when `/dev/kvm` exists and requested), validated CPU count/model and memory, `-display none -nodefaults -no-user-config -no-reboot -monitor none -parallel none -nic none`, read-only pflash code copy, private writable variable-store copy, read-only generated FAT16 ESP via virtio-blk, serial file chardev, bounded QMP Unix socket and per-experiment PID file; `-sandbox on,obsolete=deny,spawn=deny,resourcecontrol=deny` is added when supported. No network device (`-nic none`), no USB emulation, no host filesystem sharing (`9p`/virtiofs/vvfat absent; virtual media is an independently generated image), no physical/PCI passthrough, no host EFI variable access, no display window and no vendor firmware execution exist in the lab workflow. KVM/hardware acceleration was not exercised locally (TCG only).
- **Isolation and filesystem safety**: each experiment gets a unique 0700 directory under the explicit laboratory workspace with read-only firmware code/ESP copies (0444), a private variable store copy (0600), serial/QEMU stdout-stderr logs, QMP socket, PID file and manifests. Input OVMF code/variable templates are only read and hashed, never modified. The QEMU environment is replaced by a minimal sanitized `PATH`/per-experiment `HOME`/`XDG_*`/`TMPDIR`; host credentials and unrelated environment are not inherited. All workspace JSON/artifact reads use bounded regular-file checks; new build/dossier files use atomic no-clobber publication and refuse unsafe/symlink destinations.
- **Bounded monitoring and lifecycle**: QMP accepts only a fixed five-command whitelist (`qmp_capabilities`, `query-status`, `stop`, `cont`, `quit`) with no arbitrary-monitor command path; line/session buffers, event counts, serial bytes, markers, parsed tables/structures/descriptors, NVRAM record/name/data sizes, dossier/result sizes and graph/dossier counts are bounded. Timeouts, cancellation/token, serial overflow or missing required markers fail explicitly (never success). Cleanup performs bounded QMP quit → terminate → kill on the exact `QProcess` child and records `processCleanedUp`/detail; verified-PID cancellation and orphan recovery only signal a live PID after `/proc/<pid>/cmdline` confirms a `qemu-system-x86_64` process with an experiment path inside that workspace, skipping unrelated processes.
- **Honest observation boundaries**: QMP events are tool/control-plane observations kept distinct from guest serial data; serial text is parsed as untrusted inert data (ANSI-stripped, line-bounded, never executed or interpreted as commands); ACPI/SMBIOS/memory observations are guest-reported virtual-machine metadata, never physical-host measurements; NVRAM parsing reports metadata/hashes/active states with raw value bytes omitted from default exports; static-only/guest-runtime-only/mismatch correlations stay explicit. Virtualization is not presented as an absolute security boundary; the trust policy, argument construction, read-only/private media, minimal env, optional seccomp, bounded lifecycle and verified cleanup together form the laboratory boundary.
- **Dossiers/corpus/export privacy**: laboratory dossiers embed only metadata/evidence, reject forbidden raw secret/credential/private-key fields, assert/validate `containsFirmwareBytes=false`, exclude firmware bytes/raw serial logs/NVRAM values, enforce 32 MiB/field/count bounds and no-clobber writes; validation is structural, not authenticity. Corpus v1→v2 `lab_records` store metadata/evidence summaries only; existing corpora remain readable. HardwareScope observation export separates `hostMeasurements`, `virtualHardwareConfiguration`, `guestObserved`, NVRAM diff, QMP events and limitations without contacting any external service.
- **Out-of-scope/no violation**: no flashing, SPI/raw-device access, `/dev/mem`, kernel modules, host EFI variable access/modification, privilege escalation, `sudo`, system package changes, firmware patching or execution of imported/prebuilt untrusted binaries. Owner-authored lab C sources (bundled in `lab/uefi`) are compiled locally with a validated freestanding MinGW-w64 invocation and validated as PE32+ EFI before use; instrumentation is a source overlay for that lab application only (no binary patching, no full-OVMF instrumentation overlay claimed). Real Secure Boot signed-policy acceptance/rejection and TPM state are not implemented or validated in the virtual lab. Tests/fuzzing extend the bounded parser checks to QMP, serial and NVRAM parsers; no proprietary or vendor firmware is run.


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


## 1.3.0-dev Development Studio boundaries

Development source trees, descriptors, templates and imported metadata are untrusted input.
Opening/inspecting/editing source or parsing descriptors never executes source, build scripts,
macros or imported commands. Controlled builds require explicit owner-authored workspace trust,
an explicit recorded authorization reason, a registered trusted local toolchain whose
paths/versions/hashes/tree state still validate and a structured validated profile; unknown
profile/validation fields, arbitrary commands and compile-define injection are rejected. Builds
operate on a bounded staged source snapshot with allowlisted tool arguments via a shell-free
bounded child-process runner, process-group cancellation/timeout cleanup and content/diagnostic/
log bounds. Editor writes enforce strict UTF-8, traversal/symlink/internal-store refusal, atomic
no-clobber/expected-hash saves and external-modification detection. Output, report export and
corpus/case actions are explicit, metadata-only where claimed, and no-clobber/symlink-safe.
Isolated validation uses trusted system OVMF and existing bounded QEMU software-emulation controls
(no guest network, host sharing, USB/physical passthrough, host EFI variable access or raw
devices), an exact-hash internal `.fsv` bridge artifact/manifest and bounded serial/assertion
evidence; original artifacts are never modified and changed/missing hashes are refused. Source
provenance is exact build-manifest linkage, not statement-to-instruction mapping; virtual
observations are never presented as physical hardware behavior. No flashing, SPI access,
`/dev/mem`, kernel modules, privilege escalation, sudo, system package changes, non-loopback
assistant endpoints, proprietary source reconstruction or arbitrary imported-build-script
execution are implemented.


## 1.4.0-dev architecture/matrix and lifecycle boundaries

Architecture capability probes are read-only bounded version/file existence checks; they never install
tools, change system alternatives or execute project scripts. Upstream EDK II backend invocation is
restricted to registered trusted local trees whose BaseTools/wrapper/tools validate, fixed structured
arguments (no arbitrary commands/imported scripts), owned workspace staging and shell-free bounded child
process execution; missing prerequisites fail honestly and never substitute freestanding output.
Validation/architecture mismatches and unavailable platforms are refused before QEMU; QMP short socket
dirs are single-use owned and removed after runs. Owned scratch cleanup verifies marker/token/path and
never deletes unmarked, retained or concurrently active workspaces; stale recovery uses process identity
verification (PID + start ticks + boot ID), not PID existence alone, and reports failures.

## 1.5.0-dev firmware intelligence boundaries

- Intelligence ingestion uses an immutable `FileByteSource` snapshot created in an owned,
  project-local disk-backed `intel-*` scratch directory (no symlink following for the input path;
  regular files only); the scratch directory is removed on success/failure/cancellation/timeout and
  cleanup failures are reported. Safe stale recovery only touches marked `intel-*` directories older
  than one hour whose recorded PID/start-ticks/boot-ID identity is no longer active; active
  concurrent runs, unmarked and unrelated directories are never removed.
- No firmware/script/binary extracted content is executed, mounted, flashed or loaded; no shell or
  external tool is invoked by the intelligence pipeline. Resource budgets cover input size,
  recursion/nodes/files/entries, decompression size/ratio, binary count/size, text scanning,
  findings/rules and a 120 s cooperative timeout (reported distinctly from user cancellation).
- Custom rule packs are explicit owner-supplied regular local files ≤1 MiB/64 rules; regexes are
  length-limited/compiled, backreferences/simple nested quantifiers rejected, matching is line/byte/
  match-count bounded, and matched text is redacted in evidence. Credential values and private-key
  bodies never enter finding evidence.
- Offline advisory correlation never downloads data or fabricates CVE/CVSS/exploitability claims;
  only owner-supplied dataset matches against observed explicit component versions are reported as
  potential/confirmed version matches with unverified applicability.
- Reports escape all untrusted strings in HTML (no scripts/external resources), separate volatile
  execution metadata from deterministic analytical content/digest, use atomic no-clobber export
  writers unless overwrite is explicitly requested, and never claim absence of findings proves
  security. SQLite intelligence entries are digest-verified; corrupted/tampered entries are rejected
  and recomputed; unknown/newer schemas are refused without modification.
- Previews re-open the source image, require matching SHA-256 and embed node-analysis cleanliness,
  and return bounded in-memory text/hex output only; changed content is refused. Virtual/QEMU
  evidence remains a separate explicit workflow; imported untrusted firmware is not booted.


## 1.6.0-dev UEFI, Ghidra, forensics, semantic and graph boundaries

- UEFI intelligence is read-only structural parsing over the existing bounded FirmwareImage tree;
  no module is executed/emulated/flashed, Depex expressions are never evaluated as code and
  declared boot-stage roles/provenance/signature metadata do not verify runtime loading, dispatch,
  Secure Boot, signature validity or trust.
- Optional Ghidra runs only over a fresh SHA-256/size-reverified source whose bytes match the stored
  snapshot; it extracts a bounded PE32/PE32+ payload into application-owned isolated project/cache
  dirs and invokes the existing shell-free packaged headless adapter with timeouts/cancellation.
  TE/unsupported formats and missing/incompatible installations are explicit non-results; inferred
  names and decompiled pseudocode are tool interpretations, excluding host paths/volatile timing
  from report analytical content.
- Forensic evidence links require an existing verified stored snapshot matching SHA-256/digest.
  Mutable analyst annotations are validated/bounded and excluded from analytical digests;
  timelines use only present parsed metadata or explicit analyst dates (no invented timestamps);
  certificate metadata never establishes trust. Report HTML escapes all untrusted content and uses
  no scripts/external resources.
- Graph/semantic builders enforce explicit node/edge/change/report caps and truncation warnings;
  all workers are cancellation-aware and clean owned temporary directories. Semantic review checks,
  component version ordering, path-keyword boot-config heuristics and same-path/identity uncertain
  matches are conservative prompts, not proof of vulnerability, compromise, maliciousness, fix or
  equivalence. SQLite schema v2 migration is transactional/additive; unknown/newer schemas refused.
- No shell execution of imported content, network/non-loopback AI, privilege escalation, package
  installation, raw-device/`/dev/mem` access, SPI/flashing or physical firmware modification was
  added. Existing 1.5 boundaries remain in force.


## 1.6.0-dev continuation boundaries

Android boot/sparse parsing is static and bounded; sparse expansion is derived memory only and
refuses truncation, oversize/ratio bombs or checksum mismatches. `FSI-BOOT-001..003` are
declared-header command-line findings only: bootloader override order, runtime properties,
dm-verity/AVB state and ADB access are unverified. Binary/section entropy is a sampled statistical
observation (documented sample byte count) and never a standalone malware/encryption/exploitability
conclusion. Content-hash reuse clones metadata for byte-identical payloads; provenance/path/node
identity is preserved and no runtime equivalence is claimed.


## 1.6.0-dev UBI/UBIFS read-only boundaries

UBI/UBIFS are treated as untrusted on-flash structures: big-endian header/volume-table fields and
kernel CRC-32 values are bounds-checked, PEB/LEB counts are capped, duplicate LEB mappings use
explicit sequence-number selection, UBIFS node lengths/alignment are bounded by the declared LEB
size and metadata/node budgets, and names containing separators/NUL/dot traversal are skipped.
LZO1X decompression is implemented as a bounds-checked in-process decoder; zlib/zstd block
decompression is limited to the declared 4096-byte block size with ratio/output caps and explicit
failure on overrun, truncation or malformed streams. File data nodes are verified lazily when bytes
are read; no journal replay, repair, mounting, flash writing, wear-leveling simulation, decryption
or HMAC verification is performed. Extracted UBIFS content follows the same safe no-clobber,
mode-0600, no-host-symlink/device rules as other embedded filesystems, and derived/UBI-mapped bytes
never lose their source provenance.
