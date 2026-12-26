# Firmware Intelligence & Security Analysis (1.5.0-dev)

> **1.6.0-dev extension:** UEFI module/section/Depex/boot-stage intelligence, optional isolated Ghidra
> orchestration, forensic investigations/annotations/timeline, semantic differential analysis,
> bounded relationship graph intelligence and deterministic forensic reporting are documented in
> [uefi-forensics-1.6.0.md](uefi-forensics-1.6.0.md) and qualified in
> [qualification-1.6.0-dev.md](qualification-1.6.0-dev.md). The 1.5.0 intelligence pipeline below
> remains preserved.



FirmwareScope 1.5.0-dev adds an offline, evidence-driven firmware intelligence and static security
analysis layer on top of the verified 1.4.0-dev multi-architecture development laboratory. It keeps
the existing analyzer, Development Studio, QEMU/OVMF laboratory, architecture/platform matrix,
forensics/research corpus and temporary-workspace lifecycle unchanged and builds a modular
`src/intelligence/` pipeline alongside them.

All intelligence operations are read-only and static. Imported firmware, extracted files, scripts,
binaries and rule-pack contents are never executed, mounted, loaded into the kernel, flashed or sent
to a network endpoint. Absence of findings never establishes that a firmware image is secure.

## 1. Architecture

| Module | Responsibility |
| --- | --- |
| `src/intelligence/IntelligenceTypes.{h,cpp}` | Structured evidence references, findings, rule metadata, inventory, binary hardening records, components, advisories, certificates, deterministic analysis snapshot and comparison result JSON serialization, path normalization, stable finding IDs and report digesting |
| `src/intelligence/FirmwareIngestion.{h,cpp}` | Unified ingestion pipeline: format probe, classic format detection, entropy summary, bounded recursive `analyzeEmbeddedImage`/`analyzeEmbeddedLinux`, optional UEFI `parseFirmware` tree expansion, component inventory merge, offline advisory correlation and security audit execution |
| `src/intelligence/BinaryIntelligence.{h,cpp}` | Architecture-aware static binary records from existing PE/TE/ELF parsers plus ELF dynamic/symbol metadata, bounded section hashing, embedded ASCII string candidates and hardening indicators (ELF NX/PIE/RELRO/canary/FORTIFY/RPATH/W^X; PE NX/ASLR/CFG/HIGH_ENTROPY_VA/W^X; TE not-applicable states) |
| `src/intelligence/SecurityAnalysis.{h,cpp}` | Extensible offline static rule engine with built-in rules, bounded optional custom JSON rule pack, redacted credential evidence, offline advisory findings, stable finding IDs, per-rule caps and severity/confidence explanations |
| `src/intelligence/FirmwareComparison.{h,cpp}` | Deterministic snapshot differential analysis: normalized filesystem inventory additions/removals/modifications/metadata, binary metadata/hardening changes, component changes, configuration metadata changes, embedded certificate and startup-service changes, and finding deltas (introduced / carried over / resolved) |
| `src/intelligence/IntelligenceStore.{h,cpp}` | SQLite schema v1 repository (`<workspace>/.firmwareScope/intelligence.sqlite`) for verified analysis snapshots and comparisons; additive/newer-schema refusal, digest verification, bounded result storage |
| `src/intelligence/IntelligenceReport.{h,cpp}` | Deterministic analytical JSON/escaped HTML reports separating volatile execution metadata, comparison reports and validated SPDX 2.3 / CycloneDX 1.5 SBOM export |
| `src/intelligence/FirmwareIntelligenceService.{h,cpp}` | Async-friendly service orchestration: project-local snapshot directory, SHA-256 identity, content-addressed cache, timeout/cancellation propagation, safe stale scratch recovery, history/comparison loading and bounded safe artifact preview |
| `src/cli/IntelligenceCli.{h,cpp}` | `firmwareScope intel ...` headless CLI family |
| `src/app/IntelligenceController.cpp` + `qml/pages/IntelligencePage.qml` | Native QML Firmware Intelligence workspace (Dashboard, Explorer & Previews, Security Findings, Firmware Comparison, Analysis Jobs & Reports) using the existing `AppController`/`JobManager` async pattern |
| `tests/unit/test_intelligence.cpp`, `tools/run_intelligence_acceptance.py`, fuzz hooks | Unit, integration, security/limit/cancellation, differential, report and CLI acceptance coverage |

No new third-party dependency was introduced. Existing libraries remain: Qt 6 (Core/Gui/Sql/Network/
Concurrent/Qml/Quick/Widgets), OpenSSL (Crypto), liblzma, zlib, zstd and Capstone. See
`docs/third-party-components.md` and `docs/dependency-inventory.cdx.json`.

## 2. Ingestion pipeline and format support

`analyzeFirmwareIntelligence()` opens the input path with the existing immutable `FileByteSource`
snapshot mechanism (O_NOFOLLOW, regular file only, rejects symbolic links and non-regular files) and
uses a new extended overload that:

- creates the private unlinked snapshot file inside a project-local disk-backed owned scratch
  directory (`<workspace>/.artifacts/scratch/intel-...`) instead of relying on RAM-backed system
  temporary storage;
- enforces an explicit maximum input size (default 512 MiB) before copying;
- checks the cancellation token during copy and hashing;
- removes the owned scratch directory after success, failure, cancellation or timeout (with cleanup
  failures reported in warnings/errors).

The pipeline computes a streaming SHA-256 identity and performs:

1. Classic format detection (`detectFormat`) and evidence-based embedded format probing
   (`probeEmbeddedFormats`), records candidate evidence/confidence and support status.
2. Fixed-window Shannon entropy summary (`computeEntropy`).
3. Bounded recursive embedded inspection (`analyzeEmbeddedImage`) and embedded Linux classification
   (`analyzeEmbeddedLinux`) with configurable node/depth/file/filesystem-entry/decompression/ratio
   budgets.
4. Optional UEFI structural parse (`parseFirmware`) for UEFI volume/capsule inputs: FFS files and
   executable sections are added to the artifact tree, inventory, binary records and component
   inventory; UEFI security-inventory certificates are included as metadata only.
5. Component inventory (`analyzeEmbeddedComponents`/`analyzeComponents`) merged by component id with
   conflicting explicit versions preserved as conflicts rather than resolved/invented; optional
   owner-supplied offline advisory dataset matching.
6. Binary inspection for up to 256 executables (32 MiB single payload / 64 MiB total budget) with
   bounded section hashing and embedded string candidates.
7. Static security audit over configs/startup scripts/certificates/binaries/inventory/components.

### Supported and partially supported formats

Reuses the validated embedded parser support matrix (`embeddedResearchSupportMatrix()`):

- UEFI firmware volumes, capsules and raw firmware; PE32/PE32+/TE/ELF metadata;
  TRX, U-Boot uImage, FIT/DTB, coreboot CBFS, Intel Flash Descriptor, MBR/GPT partition tables;
- SquashFS 4, CramFS, CPIO newc/CRC, ext2/3/4, big-endian UBI volume mapping and bounded read-only
  UBIFS inode/dentry/data parsing (none/LZO1X/raw-deflate/zstd 4096-byte block decoding);
- GZIP, XZ, LZMA-alone and Zstd bounded decoding.

Explicit limitations (reported in warnings/limitations, not simulated):

- **TAR, ZIP, Intel HEX and Motorola S-record** are recognized as unsupported signatures when
  detected at the start of an image, with an explicit warning; no validated parser/decoder is
  implemented and no external archive tool is invoked.
- BZip2 and legacy LZ4 payloads are recognized by magic but not decoded. LZ4 frames are decoded
  within the usual output, ratio and time limits.
- UBIFS journal replay/orphan cleanup/LPT reconstruction, encrypted content decryption and
  authentication/HMAC verification, ext journal replay/repair/inline-encrypted data, non-512-byte
  GPT sectors, SquashFS unsupported compressors and LZMA-F86/unknown FFS GUID processing are not
  implemented or partially supported as documented by the existing embedded support matrix.
- Recursive inspection is bounded; when a node/depth/file/decompression/time budget is reached the
  snapshot is marked partial/truncated and warnings/limits are recorded.
- No extraction to disk is performed by the default analysis pipeline. The existing explicit safe
  extraction commands remain available for owner-chosen destinations only. Files inside embedded
  filesystems are classified/analyzed lazily as files/executables/configs/certificates; nested
  archives/containers stored inside a filesystem file are not recursively unpacked or mounted.

All extraction/path-traversal/symlink/decompression-bomb protections of the existing embedded parser
remain in force. In addition, normalized firmware-internal path keys clamp `..` at root and are never
used as host filesystem paths.

## 3. Binary intelligence and hardening indicators

Binary records preserve format, architecture, bits, endianness, entry point and file offset, section
and segment maps (including bounded section SHA-256), dynamic libraries, imported/exported symbol
lists (bounded), build-id, compiler comment, interpreter, RPATH/RUNPATH, certificate-table presence,
relocation count, magic bytes and up to 64 embedded ASCII string candidates. Symbol lists and
hardening indicators are explicitly labeled `confirmed`, `probable`, `heuristic`, `unknown` or
`not_applicable`.

- ELF hardening: PT_GNU_STACK NX status, PIE classification from `e_type` (with ET_DYN noted as
  probable), PT_GNU_RELRO absence/presence (BIND_NOW not separately inferred), canary from
  `__stack_chk_fail`/`__stack_chk_guard` imports, FORTIFY-style `*_chk` imports, RPATH/RUNPATH
  observation, and W^X program-header/section observations.
- PE hardening: NX_COMPAT, DYNAMIC_BASE (ASLR), GUARD_CF and HIGH_ENTROPY_VA flags, plus W^X
  sections/segments. UEFI TE headers are marked `not_applicable` where PE DLL characteristics do not
  exist.
- Stripped/static images keep canary/FORTIFY as `unknown` rather than falsely reporting absence.
- Hardening indicators reflect declared header/segment/section flags and available symbols; runtime
  loader/kernel enforcement, per-function coverage and exploitability are not established.
- Existing disassembly/Ghidra workflows are unchanged and remain separate; no disassembly is run
  automatically during ingestion.

## 4. Security findings model and built-in rules

Every finding contains: stable ID (`FSI-<16 hex>` derived from rule id + subject key), rule id,
title, category, severity (`high|medium|low|info`) with explanation, confidence
(`confirmed|probable|heuristic`) with explanation, affected path/component, explanation, remediation,
explicit limitations, tags and structured evidence references (kind, label, normalized path, node
index, offset, length, SHA-256, provenance, bounded redacted detail, confidence). Findings are sorted
deterministically and capped (default 2000 total; per-rule cap 64 by default in the service; configurable
through the audit options).

Built-in rule identifiers:

| Rule | Category | Default severity / confidence | Detection |
| --- | --- | --- | --- |
| `FSI-CRED-001` | credentials | medium / heuristic | Credential-like literal assignment in configs/scripts; matched value is redacted (length + value hash prefix only) |
| `FSI-CRED-002` | credentials | high / confirmed | Empty password hash field in embedded `shadow` |
| `FSI-CRED-003` | credentials | medium / probable | Legacy shadow hash scheme prefix/length (DES crypt / MD5-crypt); hash value not retained |
| `FSI-KEY-001` | private_keys | high / confirmed | PEM/PGP private-key block header; key body is never copied into finding evidence |
| `FSI-CFG-001` | insecure_configuration | medium/low/high per line | SSH server config lines `PermitRootLogin yes`, `PasswordAuthentication yes`, `PermitEmptyPasswords yes` |
| `FSI-CFG-002` | network_configuration | high / confirmed | Telnet stream entry in inetd/xinetd, telnet enablement flags or `telnetd` invocation in startup scripts |
| `FSI-CFG-003` | network_configuration | medium / confirmed | Anonymous FTP enablement lines in FTP server configs |
| `FSI-CFG-004` | startup_scripts | high/medium / heuristic | Startup script remote download piped to shell, netcat execution option, recursive/world-writable `chmod` |
| `FSI-PERM-001` | dangerous_permissions | high (setuid root) / medium, confirmed | Embedded setuid/setgid file metadata |
| `FSI-PERM-002` | dangerous_permissions | medium (executable/config/startup) / low, confirmed | Embedded world-writable file metadata |
| `FSI-CRYPTO-001` | legacy_cryptography | medium/low, confirmed/probable/heuristic | Legacy X.509 signature algorithm metadata, legacy imported symbols or config protocol/cipher references (SSLv2/3, TLS 1.0/1.1, RC4, 3DES, DES-CBC, MD5) |
| `FSI-ADV-001` | outdated_components | medium / probable or confirmed match | Only when an explicitly configured offline advisory dataset matches an observed component id + explicit version; never fabricates CVE/CVSS/exploitability or applicability |
| `FSI-HARDEN-001` | missing_hardening | low/medium per feature | Missing hardening indicator marked absent (canary/FORTIFY skipped when symbols stripped) |
| `FSI-HARDEN-002` | missing_hardening | medium / heuristic | Declared writable+executable segment/section |

Confidence describes the certainty of the observation/pattern, not exploitability. Every finding
carries rule limitations plus a base static-analysis limitation. Static text/pattern presence is not
proof of exploitability, active authentication, runtime service exposure or vulnerability.

### Extensible custom rule packs

An explicit owner-supplied local JSON file (`--rules FILE` or `firmwarescope.intel.rule-pack.v1`) can
add up to 64 rules. The file is limited to 1 MiB, must be a regular non-symlink file, and each rule
requires a unique id matching `[A-Z][A-Z0-9_-]{2,63}`, title, category, severity
(`high|medium|low|info`), confidence (`confirmed|probable|heuristic`), applicability list
(`config|startup_script|web_asset|text_file`), a compiled regular expression ≤ 512 bytes (back
references and simple nested-quantifier constructs rejected), explanation and optional remediation/
limitations. Matching is line-bounded (max 4096 characters, 20,000 lines/file, bounded text bytes,
max 4 matches per line), matched text is redacted in evidence and findings are capped. Rule packs are
never loaded implicitly or downloaded.

### Offline advisory correlation

No vulnerability feed is bundled or fetched. An explicitly supplied local dataset using the existing
`firmwarescope.advisory-db.v1` schema (`id`, `component`, optional `componentName`, `affectedVersions`,
`versionPrefixes`, `summary`, `source`) is matched only against components with non-empty explicit
observed versions using exact/prefix string matching. Records without id/component are skipped;
matches are reported as `potential` unless both identification and version confidence are confirmed;
matching never asserts CVE identifiers, CVSS scores, exploitability or affected build configuration
and remains a version-string correlation only.

## 5. Component inventory and SBOM

Components include id, name, vendor, type, observed version (empty if unresolved), version confidence,
identification state, confidence, source, evidence strings/source paths/evidence ids, conflicts,
observed license notices (raw strings only, not legal conclusions), advisory ids and conflict marker.
SBOM export is available from cached/stored snapshots through the existing validated exporters:

- **SPDX 2.3** JSON (`spdx`), with image SHA-256 checksum, `NOASSERTION` license/copyright fields and
  evidence in package comments;
- **CycloneDX 1.5** JSON (`cyclonedx`), with firmware root component SHA-256, components and flat
  firmware dependency list.

Generated SBOMs are verified by the repository's structural validators (`validateSpdxSbom`,
`validateCycloneDxSbom`); these are bounded structural self-checks, not official external schema
certification. Unknown versions/components are omitted from version fields rather than invented.

## 6. Differential analysis

`intel compare <baseline> <target>` (service `compareFirmwareIntelligence`, GUI Comparison tab)
analyzes both images (using the content-addressed cache when available) and compares deterministic
snapshots:

- normalized filesystem inventory: added/removed/modified files and metadata-only changes (mode,
  ownership, executable bit, link target), with hash-uncertainty handling;
- binary records: format/architecture/bitness/entry point/PIE/shared/dynamic/stripped/build-id/
  compiler/interpreter/needed-library/import-export count/certificate-table changes and hardening
  indicator status changes;
- components: added/removed/version changes/identification changes/advisory-id changes/conflicts;
- configuration files (category `config`): metadata/hash added/removed/modified entries;
- embedded certificates (path/hash/subject/expiry metadata; no trust verification);
- startup-service/script paths (added/removed/modified hash);
- finding deltas by stable finding id: `introduced`, `carried_over`, `resolved`.

Summary counts are explicit. Added findings are newly observed static findings under the same
rules/config; they are not classified as a security regression or exploitability proof. Binary
changes alone are never labeled security regressions. If the two analyses used different scan
configurations or rule sets, warnings state that differences may reflect configuration. Line-level
text diffs remain available through the existing dedicated `fs-diff` workflow; snapshots compare
metadata/hashes only and never retain raw config text.

Comparisons are persisted in the intelligence store (`cmp-<baseline12>-<target12>-<digest8>`) and
can be listed and shown (`intel comparisons`, `intel show-comparison <id>`).

## 7. Reports, determinism and caching

Reports are available as JSON (`firmwarescope.intelligence.report.v1`) or self-contained escaped HTML
with no scripts or external resources. Each JSON report has:

- `analytical`: deterministic data (identity, format, structures, scan config, rules/digests,
  inventory, binaries, components, advisories, certificates, findings, comparison if applicable,
  warnings/errors/limitations);
- `analyticalDigest`: SHA-256 of the canonical compact analytical JSON;
- `execution`: volatile metadata (report timestamp, original host path, analysis timestamp, cache
  flag/key, tool version, volatile notice).

Repeated scans of identical input bytes with identical tool version, configuration, rules and
datasets produce identical `analytical` content and digest; with a fixed timestamp
(e.g. `SOURCE_DATE_EPOCH` or an explicit report option) JSON reports are byte-identical. HTML escapes
all untrusted strings and evidence. Reports explicitly state that no findings does not establish
security.

Content-addressed cache identity includes: input SHA-256/size, engine version, tool/parser version,
built-in rule version, full serialized scan config (limits, enabled/disabled rules, flags), custom
rule-pack SHA-256, advisory dataset file SHA-256 and component reference DB file SHA-256. Cached
entries are stored in SQLite with the analytical digest and re-verified on every load; corrupted/
tampered entries are rejected and recomputed (with a warning in the new snapshot). `cacheHit` is
recorded in execution metadata and never changes deterministic analytical results.

Owned scratch lifecycle: each run creates `<workspace>/.artifacts/scratch/intel-<timestamp>-<id>`
with a JSON owner marker (owner, PID, process start ticks, boot ID); the directory is removed on
success, failure, cancellation and timeout. On startup, only directories starting with `intel-`,
carrying a valid FirmwareScope owner marker, older than one hour and whose recorded PID/start-ticks/
boot-ID identity is no longer active are recovered; active concurrent runs, unmarked directories and
unrelated directories are never removed. Cleanup failure is reported in warnings/errors.

## 8. CLI

All commands accept `--workspace DIR` (default project-local
`./.artifacts/firmwarescope-intelligence`) and write JSON with `--json`. Exit codes follow the
repository convention: 0 ok, 2 input, 3 analysis, 4 comparison, 5 export/write, 64 usage, 130
cancelled.

```sh
firmwareScope intel analyze firmware.bin --workspace .artifacts/intel-ws --json
firmwareScope intel analyze firmware.bin --component-db refs.json --advisory-db advisories.json \
    --rules rule-pack.json --format html --output report.html --force \
    --sbom cyclonedx --sbom-output sbom.cdx.json
firmwareScope intel findings <sha256|cacheKey|image> --severity high --confidence confirmed --json
firmwareScope intel report <sha256|cacheKey|image> --format html --output report.html
firmwareScope intel sbom <sha256|cacheKey|image> --format spdx --output sbom.spdx.json
firmwareScope intel compare base.bin target.bin --format html --output comparison.html --json
firmwareScope intel preview firmware.bin --sha <sha256> --node 12 --max-bytes 4096 --json
firmwareScope intel list --json
firmwareScope intel show <sha256|cacheKey> --json
firmwareScope intel comparisons --json
firmwareScope intel show-comparison <id> --json
firmwareScope intel rules [--rules rule-pack.json] --json
```

Outputs use atomic no-clobber writing unless `--force` is supplied. `--format` accepts only `json` or
`html` for report/comparison output; SBOM accepts `spdx` or `cyclonedx`. `--max-nodes`, `--max-depth`,
`--max-findings`, `--max-input-bytes` and `--timeout-ms` are range-checked; `--no-entropy`,
`--no-binary`, `--no-heuristics`, repeated `--enable-rule`/`--disable-rule` are supported.
Machine-readable analysis output contains the deterministic analytical snapshot plus cache/execution
metadata; report output separates deterministic analytical content from execution metadata.

## 9. Native QML workflow

Open **Firmware Intelligence** (`FI`) in the left navigation. The page uses the existing theme,
`PageHeader`, `Panel` and `TechButton` conventions and runs heavy work through the existing
`JobManager` on worker threads (UI stays responsive; jobs appear in the global Jobs dock and the
page's progress bar; Cancel sends the cancellation token).

- **Firmware Dashboard:** workspace and image path controls, Analyze/Choose/Cancel, progress/status,
  stored analysis history list, selected firmware identity/hash/format/support/architecture/entropy/
  structure/component counts, findings summary, binary intelligence cards (architecture, hardening,
  magic, bounded strings) and warnings/limitations.
- **Explorer & Previews:** filterable artifact tree and normalized inventory; selecting an artifact
  and choosing Preview loads a bounded read-only text or hex preview after re-verifying SHA-256;
  changed source bytes are refused, content is never executed and truncation/derivation provenance
  is shown.
- **Security Findings:** severity/confidence/category/text filters, stable finding list and detail
  pane with severity/confidence explanations, remediation, limitations and structured evidence
  offsets/hashes/provenance.
- **Firmware Comparison:** baseline/target selection from stored history or paths/keys; summary
  counts; finding deltas (introduced/carried/resolved); filesystem, binary, component, configuration,
  certificate and startup changes; explicit non-regression/uncertainty warnings.
- **Analysis Jobs & Reports:** job status/history, scan configuration/rules, JSON/HTML report export
  and validated SPDX/CycloneDX SBOM export with explicit overwrite checkbox (default off), stored
  comparisons, and deterministic/volatile report explanation.

Existing pages (Development Studio, Architecture Explorer, Build Matrix, Virtual Firmware Lab,
Embedded, Security, Components, Research, etc.) are preserved unchanged; the Firmware Intelligence
page only calls the new service and store.

## 10. Resource limits and security model

| Limit | Default (configurable in `FirmwareScanConfig`) |
| --- | --- |
| Maximum input size | 512 MiB (rejected before copying) |
| Embedded max nodes / depth / files / filesystem entries | 30,000 / 12 / 15,000 / 20,000 |
| Single/total decompressed bytes / ratio | 96 MiB / 384 MiB / 512 |
| Binary records / single payload / total inspect bytes | 256 / 32 MiB / 64 MiB |
| Component findings / rules / advisories | 256 components; 64 custom rules; 256 advisory matches |
| Text file / text scan bytes | 512 KiB / 16 MiB |
| Findings / per-rule matches | 2,000 / 64 (audit options) |
| Analysis timeout | 120,000 ms (cooperative cancellation token propagated to parsers; timeout reported as an error, not cancellation) |
| Stored analysis/comparison JSON | 64 MiB per result |

Security protections: immutable snapshot with symlink/non-regular refusal; no host extraction during
analysis; bounded recursive parsers; bounded decompression with ratio/time limits; no shell or
external command execution; custom rule pack size/rule/regex validation and line-bounded matching;
redaction of matched credential/private-key evidence; atomic no-clobber CLI/GUI exports; SQLite
schema refusal for unknown/newer schemas and digest verification on load; project-local disk-backed
scratch cleanup and safe stale recovery; single active heavy intelligence job in the controller with
cancellation and workspace-change/superseding generation guards.

## 11. Limitations and non-claims

- Static analysis only; no firmware is executed, emulated or booted by the intelligence pipeline.
  QEMU/OVMF validation remains a separate explicit workflow for owner-authorized original projects.
- No findings is not proof of security, compliance, absence of malware or absence of
  vulnerabilities. Rules are bounded heuristics/structural checks with false-positive and
  false-negative limits.
- String/config/import pattern presence does not prove runtime reachability, active use, validity of
  credentials/keys, exploitability or privilege.
- Hardening indicators come from headers/sections/available symbols; stripped/static binaries leave
  indicators unknown; runtime loader/kernel enforcement is not verified.
- Certificate parsing is structural metadata only; signatures, trust chains, revocation and runtime
  protocol use are not verified.
- Vulnerability correlation is limited to an explicitly configured owner-supplied offline dataset
  and exact/prefix version matching; no CVE/CVSS/exploitability/affected-product claim is invented;
  no NVD/OSV/CISA feed is downloaded or bundled.
- SBOM completeness depends on available reference DB/package/ELF/string evidence; validators are
  repository structural checks, not official specification certification; dependencies are limited
  to firmware-to-component containment relationships.
- Differential comparison uses deterministic snapshots; missing/truncated hashes produce explicit
  uncertainty; configuration text line diffs and semantic/behavioral equivalence are not inferred;
  introduced findings are not classified as security regressions solely by the tool.
- Component uninstrumented/real-hardware firmware behavior, physical device security and vendor
  proprietary semantics remain out of scope. TAR/ZIP/Intel HEX/S-record and other explicitly listed
  formats are not parsed/decoded; no external tools are invoked to simulate support.

## 12. Troubleshooting

- **"No supported firmware, container, filesystem, archive or executable structure was validated"** —
  the input is reported as unsupported/unrecognized (magic alone is not accepted as confirmation).
  Check `formatKey`, warnings and limitations; TAR/ZIP/Intel HEX/S-record are intentionally not
  decoded.
- **Analysis timed out** — increase `timeoutMs` in scan configuration/CLI `--timeout-ms` or reduce
  scope; timeout is reported distinctly from user cancellation; owned scratch is cleaned.
- **Stored analysis failed digest verification** — the workspace database entry was modified or
  corrupted; the service refuses the cache entry, recomputes and warns. Do not edit the SQLite
  payload manually.
- **Workspace newer schema refused** — the intelligence database was created by a newer version;
  use a compatible binary or a new `--workspace`; existing data is not modified.
- **Custom rule pack rejected** — check schema `firmwarescope.intel.rule-pack.v1`, unique valid rule
  ids, regex compilation and rejected constructs, severity/confidence values, appliesTo targets and
  the 1 MiB / 64-rule limits.
- **Preview refuses changed content** — re-run Analyze for the updated image and use the new SHA-256;
  stale previews never silently show changed bytes.
- **Cleanup failure warning** — check filesystem permissions/space on the project-local workspace and
  remove the reported owned `intel-*` directory after confirming no active run uses it.

## 13. Build, test and deployment

```sh
cmake --preset debug && cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure
./build/debug/tests/firmware_tests "[intelligence]"
python3 tools/run_intelligence_acceptance.py build/debug/firmwareScope --json
cmake --preset release && cmake --build --preset release
cmake --preset fuzzing && cmake --build --preset fuzzing --target fuzz_firmware
```

Packaging uses the existing CMake install/package scripts; the version/display metadata is
`1.5.0-dev`, and the packaged README/CHANGELOG/limitations are installed under the doc directory.
No release tag or publication was created for 1.5.0-dev.


## 1.6.0-dev continuation: Android formats, boot command-line rules, binary entropy and dedupe

- **Format intelligence:** Android boot images (v0-v4) and Android sparse images are validated and
  parsed through the shared embedded-format subsystem, with structured models, recursive component
  analysis (ramdisk decompression/CPIO, verified DTBO/DTB/kernel metadata) and bounded sparse
  expansion with CRC-32 verification. See [embedded-formats.md](embedded-formats.md).
- **Security rules:** `FSI-BOOT-001` (declared permissive SELinux), `FSI-BOOT-002` (declared
  disabled verification directive) and `FSI-BOOT-003` (declared debug/root authorization property)
  are emitted with `confirmed` confidence for the literal parsed cmdline token, `boot_configuration`
  category, node/offset evidence, remediation and explicit runtime non-claim limitations. Built-in
  ruleset/cache identity is `builtin-1.6.0-v3` / `1.6.0-builtin-3`.
- **Binary intelligence:** ELF/PE section records and binary records include bounded evenly-sampled
  Shannon entropy observations (`entropy`, `entropySampledBytes`, `entropyComputed`;
  `fileEntropy` variants) serialized only when computed. Entropy is a statistical indicator of the
  sampled bytes, not proof of encryption, packing, maliciousness or vulnerability. UI binary cards
  and HTML reports display the sample size alongside the value.
- **Performance:** identical executable payloads are parsed once per content SHA-256 in both
  embedded Linux executable analysis (`analyzeEmbeddedLinux`) and binary inspection
  (`buildFirmwareBinaryIntelligence`), cloning results with per-path/node provenance preserved.
  `BinaryInspectionResult::reusedByContentHash` reports reuse in unit tests. A reproducible
  synthetic workload benchmark (`tools/run_intelligence_workload.py`) measures the real CLI.


## 1.6.0-dev continuation: read-only UBI/UBIFS and filesystem intelligence

- `parseUbi`/UBI probe now validate kernel-convention big-endian EC/VID/VTBL header CRCs, infer
  bounded PEB geometry, select LEB mappings by sqnum, and descend into UBIFS volumes; non-UBIFS
  volumes stay explicit opaque metadata with warnings.
- `src/formats/Ubifs.cpp` validates superblock geometry/version/key fields, checks metadata node
  CRC-32 values, reconstructs the inode/dentry tree from root inode 1 with hardlinks, device
  descriptors, symlink inline data and unsafe-name/cycle containment; data nodes are CRC-verified
  and decompressed lazily with 4096-byte per-block bounds for none/LZO1X/raw-deflate/zstd.
- UBIFS files feed the existing embedded Linux analysis (config/package/ELF/security findings) and
  safe extraction. Unit tests cover clean/malformed/truncated/cycle/bomb/unsupported-compression
  cases; CLI acceptance includes synthetic UBIFS/UBI fixtures; local mtd-utils-generated UBI/UBIFS
  validation is recorded in `docs/embedded-formats.md`.
