# Known Limitations and Non-Goals

## 1.6.0-dev limitations (current development increment)

- **Scope/status:** `1.6.0-dev` is an unreleased development increment on the dedicated
  `development/1.6.0` branch created from the validated `development/1.5.0` baseline
  (`30a0890`/`9f6d35e`); `development/1.5.0` preserves the baseline and the previously pushed
  `development/1.4.0` reference was left unchanged without history rewrite;
  immutable `main`/`1.0.0-rc.3`, `development/1.2.0` and `development/1.3.0` remain preserved. No
  final release, license, production signing, publication, tag or main promotion occurred.
- **UEFI static truth:** UEFI volume/module/section metadata, Depex dependency expressions, declared
  boot-stage buckets, PE/TE linkage, component associations, certificate-table metadata and
  vendor-structure observations are parsed static declarations only. They do not verify runtime
  loading, dispatch order, execution, Secure Boot/signature validity, trust chains, revocation,
  exploitability or compromise. Lack of observed certificate-table metadata never proves a module
  is unsigned or malicious; certificate presence never establishes trust.
- **Optional Ghidra:** integration requires an existing compatible local Ghidra/Java installation
  and only analyzes hash-verified UEFI PE32/PE32+ payloads via the isolated headless adapter.
  UEFI TE, unsupported formats, missing/incompatible installations, timeouts and cancellation yield
  explicit states with no fabricated output. Function discovery/names/references and decompiler
  pseudocode are tool interpretations, not confirmed facts or original source code. Real Ghidra
  acceptance remains unavailable on the local host (Java 17; compatible Ghidra release absent);
  orchestration is verified with the existing deterministic fake-headless fixture.
- **Forensics/timeline trust:** immutable evidence identities bind to verified stored snapshots;
  mutable analyst annotations/tags/classifications and analyst-supplied dates are interpretations
  excluded from analytical digests. Timeline events are derived only from present parsed metadata
  (filesystem mtime, PE COFF timestamp, X.509 validity) or explicit analyst dates; no timestamps
  are invented, and those metadata values are not trusted release chronology, authenticity or
  event proof. Store schema v2 migration is additive; unknown/newer schemas are refused.
- **Semantic differential/graph heuristics:** structural changes are distinguished from
  conservative potential-regression review prompts and uncertain heuristic matches (same path/
  different identity, unparsable version order). Lower dotted-numeric component versions,
  boot-stage/boot-config artifacts, newly observed executable modules, disappeared certificate-
  table metadata and hardening-indicator loss are review prompts only; they do not prove
  vulnerabilities, fixes, absence of compromise, maliciousness or equivalence. Graph edges are
  bounded static metadata relationships (annotations dashed/confirmed=false); connectivity never
  proves runtime behavior or trust. Graph/semantic/report caps report truncation explicitly.
- **Resource/format/lifecycle limits:** analysis budgets remain bounded (input 512 MiB, node/depth/
  file/binary/text/decompression/ratio/findings/timeout limits, Ghidra payload 64 MiB/timeouts/
  cancellation, graph/report caps); very large or hostile inputs may time out/truncate with
  warnings. Temporary snapshots/Ghidra payloads use project-local owned scratch and are cleaned on
  success/failure/cancellation/timeout; abrupt crashes may leave marked directories until later
  stale recovery. UEFI TE is not headless-Ghidra-imported; existing 1.5 unsupported embedded
  formats and parser limits remain. UBI/UBIFS safe extraction materializes only regular files and
  directories (symlinks/devices remain metadata/sidecar entries); UBIFS journal replay, orphan
  cleanup, LPT reconstruction, encrypted content decryption and HMAC/authentication verification
  are not implemented, and unsupported compression declarations fail explicitly. PEB-size
  discovery is limited to bounded common power-of-two candidates; images with unusual geometry or
  truncated/missing LEB mappings remain metadata-only/warned.
- **Preserved external gates:** real Ghidra/Java 25 acceptance, ASUS revision 303 artifact,
  unavailable differential tools/vendor compilers, native Romanian linguistic review (10,270
  machine-assisted messages), physical desktop/accessibility/HiDPI acceptance, project license,
  production signing and public distribution remain open.

## 1.5.0-dev limitations (current development increment)

- **Scope/status:** `1.5.0-dev` is an unreleased development increment on the existing
  `development/1.4.0` branch after the finalized 1.4.0 checkpoint (`5401c2e`). `main`/`1.0.0-rc.3`,
  `development/1.2.0` and `development/1.3.0` are preserved. No final release, license selection,
  production signing, publication, tag or main promotion occurred.
- **Static-only analysis:** no firmware, script, rule-pack content or extracted file is executed,
  mounted, loaded into the kernel, flashed or booted by the intelligence pipeline; no network access
  is performed. Findings, patterns and SBOM matches are bounded static evidence only; absence of
  findings does not establish that a firmware image is secure or compliant.
- **Format coverage:** TAR, ZIP, Intel HEX and Motorola S-record are not parsed/decoded (explicit
  warning when recognized); BZip2 and legacy LZ4 streams are recognized but not decoded (LZ4 frames are); ext journal/inline
  encryption, unsupported SquashFS compressors, non-512-byte GPT and other existing parser limits
  remain documented in `docs/firmware-intelligence.md`/embedded support matrix (1.6 adds bounded
  read-only UBI/UBIFS parsing; UBIFS journal replay/orphans/encryption remain unsupported). Parsing is bounded
  by nodes/depth/files/entries/decompression/ratio/binary/text/timeout budgets; truncated/partial
  snapshots carry warnings and limitations. Files inside embedded filesystems are classified and
  analyzed lazily but nested archives/containers stored within a filesystem file are not recursively
  unpacked/mounted.
- **Binary/security truth:** hardening indicators derive from header/segment/section flags and
  available symbols; stripped/static binaries keep some indicators unknown; runtime loader/kernel
  enforcement and exploitability are not verified. Pattern/config/import matches (credentials,
  private keys, SSH/FTP/telnet, startup scripts, legacy crypto, permissions) are heuristics/static
  observations with false positives and false negatives; matched values/private-key bodies are
  redacted but presence does not prove validity, active use or compromise. Certificate metadata
  parsing is structural only; signatures/trust chains/revocation are not verified.
- **Vulnerability data:** no NVD/OSV/CISA feed is bundled, downloaded or updated. Optional offline
  dataset correlation uses owner-supplied `firmwarescope.advisory-db.v1` exact/prefix version string
  matching only, requires observed component/version evidence, and never fabricates CVE/CVSS/
  exploitability/affected-product claims; matches are potential or confirmed version matches with
  unverified applicability. SBOM exporters use structural repository self-validation, not official
  external schema certification, and leave unknown versions/dependencies unresolved.
- **Comparison/report reproducibility:** comparisons operate on deterministic snapshots; missing or
  truncated hashes are reported as uncertain modified entries rather than assumed equal; line-level
  config diffs and semantic/behavioral equivalence are not inferred; introduced findings are newly
  observed static findings under the same rules/config, not proof of exploitability or security
  regression. Analytical data/digest is deterministic for same input/version/config/rules/datasets;
  host path/timestamps/cache flag are volatile execution metadata separated in JSON/HTML reports
  and SBOM timestamps follow existing `SOURCE_DATE_EPOCH`/current-time behavior.
- **Custom rules/limits/workspace:** custom rule packs are explicit owner-supplied local JSON files
  (≤1 MiB, ≤64 rules, regex validation and bounded scanning); regex performance/quality is the
  pack author's responsibility and patterns may still produce false positives/negatives. Analysis
  has default input (512 MiB), binary (32/64 MiB), text (512 KiB/16 MiB), node (30k), findings
  (2,000) and 120 s cooperative timeout budgets; very large or hostile inputs may time out or be
  partially inspected with explicit errors/warnings. Stale recovery only handles marked `intel-*`
  directories older than one hour whose recorded PID/start-ticks/boot-ID identity is inactive;
  abrupt crashes may leave a recent directory until a later qualifying run recovers it, and media
  loss/permission failures are reported rather than hidden.
- **Preserved external gates:** real upstream EDK II build prerequisites (local verified tree/
  BaseTools/nasm/iasl), local IA32/AArch64/RISC-V compilers/emulators/trusted firmware, real Ghidra
  Java 25 (host Java 17), ASUS revision 303 artifact, unavailable differential tools, native
  Romanian linguistic review (9,470 machine-assisted messages), physical desktop/accessibility/HiDPI
  acceptance, project license, production signing and public distribution remain open.

## 1.4.0-dev limitations (previous development line)

- **Milestone status:** `1.4.0-dev` on `development/1.4.0` created from verified `development/1.3.0`
  (`f4dfb36`); immutable `main`/`1.0.0-rc.3` (`11e605b`), `development/1.2.0` and `development/1.3.0`
  preserved. No final release, license, signing/publication or `main` promotion.
- **Architecture/upstream EDK II truth:** static format inspection exists for X64/IA32/AArch64/RISC-V,
  but locally available compilers/emulators/trusted firmware support only verified X64 freestanding
  builds and x86-64 QEMU/OVMF validation. IA32/AArch64/RISC-V lack local cross-compilers, emulators
  and matching trusted firmware and remain static-only; discovered tools never imply execution.
  Upstream EDK II readiness/backend preflight is implemented, but real upstream EDK II BaseTools
  project build acceptance is unavailable locally (no verified EDK II tree/`nasm`/`iasl`/built
  BaseTools); no upstream build success is claimed and freestanding output is never substituted.
- **Matrices/cache/comparison:** Build matrix cache reuse is labelled, requires exact project/source/
  architecture/backend/profile/toolchain identity and current artifact hash revalidation, and is not
  an independent reproduction; comparisons report static metadata/provenance or bounded virtual
  observations and never prove semantic/instruction-level equivalence. Validation matrices execute
  only ready compatible platforms; unsupported/unavailable cells are never success states. Matrix
  concurrency is conservative 1–4; failure isolation is per-item.
- **Virtual observations/timing/isolation:** QEMU/OVMF observations are bounded software-emulation
  console/assertion evidence, not physical hardware, proprietary firmware behavior, security absence
  or general equivalence; durations are single-host virtual measurements, not native architecture
  performance. Internal `.v` state and tiny single-use short QMP socket directories are owned and
  cleaned; long paths are supported via bounded short socket cleanup.
- **Temporary workspace lifecycle:** owned scratch defaults to disk-backed project-local
  `.artifacts/scratch`; cleanup failures are reported/raised rather than ignored; explicit retention
  preserves debug workspaces; stale recovery checks marker/token, PID+start ticks, boot ID and
  containment and never deletes unmarked, retained or active concurrent workspaces. Abrupt host crash
  stale dirs are reclaimed only on a later recovery scan; no guarantee can exist for media loss or
  external deletion of markers.
- **Fuzzing/performance:** Fuzz runs use ASan/UBSan instrumentation; quarantine settings affect RSS
  and throughput and are measured separately; no leak is inferred solely from high instrumented RSS.
  Single-host campaigns are not multi-host or multi-day guarantees.
- **External gates:** real Ghidra Java 25 (host Java 17), ASUS revision 303 artifact, unavailable
  differential tools (`dtc`/`ifdtool`/`cbfstool`/`dumpimage`/`mkimage`), physical
  desktop/accessibility/HiDPI acceptance, native Romanian review (machine-assisted catalog 8,909),
  project license, production signing and public distribution remain open.

## 1.3.0-dev limitations (previous development line)

- **Milestone status:** `1.3.0-dev` on `development/1.3.0`, built from verified `1.2.0-dev`
  (`development/1.2.0` at `cf546be`) while preserving immutable `main`/`1.0.0-rc.3` (`11e605b`)
  and `development/1.2.0`. No final 1.3.0/1.2.0/1.0.0 promotion, license selection, production
  signing or publication occurred. All prior external HardwareScope, license, signing, native
  Romanian review and physical accessibility gates remain open.
- **Controlled build scope:** repository-owned original templates use a minimal documented UEFI
  header and the repository-owned freestanding PE/COFF build backend with allowlisted local
  `x86_64-w64-mingw32-gcc`/`ld` arguments on X64. Full upstream EDK II BaseTools project builds
  are not claimed; the `registered_edk2_tree` project-build backend is recognized and validated
  only for capability discovery and is not enabled for original template builds in this milestone
  because no local EDK II source tree/`nasm`/`iasl`/BaseTools integration was verified. The
  editor has bounded 2 MiB read/write and bounded workspace search/inspection limits; it is not an
  IDE/LSP and never executes source, scripts or descriptor macros.
- **Descriptor semantics:** INF/DEC/DSC/FDF inspection reports parsed declarations only
  (sections, architecture qualifiers, source flags, references, duplicates, explicit
  unsupported/conditional/macro diagnostics). It does not evaluate macros, conditionals,
  expressions, build options, PCD databases, library resolution or final build/image semantics;
  declared missing references are not proven absent from external packages.
- **Provenance/artifacts:** source-to-artifact links are exact recorded build-manifest
  relationships (declared module, staged source hashes, profile hash, toolchain identity, linker
  map and produced artifact hash), not statement-to-instruction mapping, source reconstruction,
  vulnerability absence, security equivalence or proof of runtime behavior. Static artifact
  inspection reports recorded metadata and bounded PE/COFF metadata only; original artifact bytes
  are not modified. Changed/missing registered artifacts are detected and refused for validation
  and marked unverified rather than silently accepted.
- **Virtual validation:** isolated QEMU/OVMF validation executes the exact registered artifact
  (hash-verified internal bridge copy) in trusted-system-OVMF QEMU software emulation with bounded
  serial marker/text/completion assertions. No guest network, host sharing, USB/physical
  passthrough, host EFI variable access or raw devices are used. Observed virtual console output,
  timing and assertion outcomes are bounded virtual test evidence, not physical hardware behavior,
  other firmware environments, complete behavioral equivalence or deployment authorization.
  Validation bridge/internal files under `.v/` and workspace store files under `.firmwareScope/`
  are internal and refused by the source editor.
- **Corpus/case/AI:** corpus indexing and case evidence attach metadata/hash/report references
  only (never source trees, artifact bytes or raw serial logs); case evidence requires deliberate
  user action and never creates hypotheses/findings automatically. The optional loopback-only
  local assistant `development` scope receives bounded metadata and untrusted-marked source text
  and cannot execute commands, deploy firmware, change protections or edit source without
  explicit user review. The nine-case development evaluation dataset is a deterministic
  rubric/context regression check, not a live model quality guarantee.
- **Unavailable external tools/gates:** real Ghidra `[real]` acceptance remains blocked locally by
  Ghidra requiring Java 25 versus host Java 17; ASUS revision 303 is unavailable; differential
  tools (`dtc`, `ifdtool`, `cbfstool`, `dumpimage`, `mkimage`) remain unavailable locally; native
  Romanian review is pending; physical desktop/accessibility/HiDPI acceptance, license, production
  signing and public distribution remain open owner/external gates.
- **Verification evidence scope:** Debug/Release CTest, sanitizers/TSan, GUI/Qt 6.4 lifecycle,
  offscreen screenshot campaign, libFuzzer, bounded single-host endurance, real local build and
  QEMU/OVMF validation, reproducible archive and CI results are recorded in
  `docs/qualification-1.3.0-dev.md` and `docs/checkpoint.md`. Offscreen/single-host/virtual
  measurements are not physical/multi-host/production guarantees.

## 1.2.0-dev limitations (previous development line)

- **Milestone status:** `1.2.0-dev` on `development/1.2.0`, built from verified `1.1.0-dev` and
  preserving immutable `1.0.0-rc.3` on `main` (`11e605b`). No final 1.2.0/1.1.0/1.0.0 promotion,
  license selection, production signing or publication occurred. All prior external HardwareScope,
  license, signing, native Romanian review and physical accessibility gates remain open.
- **Similarity semantics:** weighted-Jaccard scores are deterministic evidence indicators over
  documented static dimensions, not probabilities of origin, calibrated confidence, source-code
  identity, ancestry, behavioral equivalence or vulnerability. Weak candidates intentionally
  include low-specificity matches (two unrelated ELF pairs scored 0.364/0.376 in the small
  evaluation set). Missing feature dimensions are excluded from scoring, not treated as negative
  evidence; thresholds are heuristic research policy evaluated on a small source-controlled
  dataset, not tuned on an independent holdout.
- **Executable/function scope:** ELF/PE/TE static metadata and Capstone linear disassembly only;
  imports/exports, symbols, section hashes and function boundaries are bounded and can be
  stripped/absent. Sectionless ELF content identity falls back to hashed supported `PT_LOAD`
  segments with explicit basis and does not reconstruct sections or whole runtime behavior.
  Function correspondence can be ambiguous/unmatched/unavailable; it does not prove semantic
  equivalence. Ghidra-derived comparison is available only with a compatible user-configured
  installation; real Ghidra `[real]` acceptance could not run on this host (Ghidra 12.2 snap needs
  Java 25, host has Java 17) and is explicitly skipped/blocked, not claimed.
- **Dependencies:** resolution is name-based within one selected indexed firmware scope; missing
  names may be outside parsed/truncated scope or system/external; ambiguous names remain ambiguous.
  rpath/runpath are recorded metadata, not runtime loader proof; version constraints, alternatives,
  architecture qualifications, package activation, symbol binding and runtime reachability are not
  evaluated. Reverse declared impact is structural only and never vulnerability propagation or
  runtime execution. OpenWrt/RAX40/ASUS indexed scopes can be `partial` under explicit parser
  bounds; absence in bounded indexing is not global absence.
- **SBOM/advisory/component lineage:** generated inventories are bounded parser observations, not
  exhaustive or authoritative; SBOM comparison reports document metadata deltas only, not license
  compliance or vulnerability impact. Version/name matches against owner-supplied offline advisory
  datasets are unconfirmed applicability, never confirmed vulnerability/exploitability; no feed is
  bundled or downloaded. Component lineage distinguishes exact content from heuristic candidates;
  similarity never proves ancestry; chronology uses documented dates or explicit import-order
  observation. Raw artifact/package presence does not prove runtime loading/activation; RAX40
  `FunJSQ` searches returned 0 within indexed bounds and neither establishes presence nor absence.
- **Real inputs/tools/differential:** official OpenWrt 23.05.5 x86-64 and Filogic FIT were verified
  against official checksums and investigated read-only under `/tmp/opencode`; owner-authorized
  RAX40 and ASUS 317 were read-only local inputs. ASUS 303 is unavailable locally and requires a
  user-provided authorized artifact/URL; no substitute was used and no vendor image was committed.
  `dtc`, `ifdtool`, `cbfstool`, `dumpimage`, `mkimage` remain unavailable locally; those
  differential checks stay skipped. Real acceptance is single-host bounded measurement, not
  multi-host/real-storage guarantees.
- **Evaluation datasets/AI/case evidence:** `supply-chain-eval` and `binaryAiEvaluationDataset()`
  are small deterministic synthetic/labelled regression checks, not production accuracy
  guarantees, semantic entailment or proof of behavior. Component cases exercise supplied synthetic
  evidence lines/manifests/symbols; dependency cases resolve declared names within one synthetic
  scope without version-constraint solving; ambiguity cases assert explicit marker/candidate
  states. The `binary` assistant scope and 11-case binary dataset have deterministic rubric/context
  tests only; no live model measurement is claimed for that dataset. Case research evidence stores
  metadata/report digest and linked hashes only (not report bytes or firmware payloads); duplicate
  references are refused and report availability/authenticity beyond the recorded digest remains
  the analyst's responsibility. No hypothesis/finding is auto-created.
- **Fuzzing/memory/endurance/GUI/localization:** fuzz RSS figures are ASan/UBSan/fuzzer-instrumented
  local measurements; reducing ASan quarantine roughly halved peak RSS and no leak was demonstrated,
  but high RSS is not proof of absence of all allocator/coverage overhead. Final 1.2.0-dev fuzz run
  measured 4,990 runs/21 s/0 findings at 1,278,108 KiB peak. The 20-minute standard endurance rerun
  (11,269 cycles; QEMU before/after passed) is a single-host bounded measurement, not a multi-day
  or cross-host guarantee, and did not include real Ghidra. Offscreen Qt screenshots and container
  lifecycle runs are not physical desktop, screen-reader, multi-monitor or real-HiDPI acceptance.
  Romanian catalog is structurally complete (7,883 messages, 0 unfinished) with
  machine-assisted/manual-corrected translations; native-speaker review remains an owner gate.

## 1.1.0-dev limitations (current development line)

- **Milestone status:** `1.1.0-dev` on `development/1.1.0`, independent of immutable
  `1.0.0-rc.3` (`main`). No final 1.0.0/1.1.0 promotion, license selection, production signing,
  public distribution or system modification has occurred. All prior rc.3 external HardwareScope,
  license, signing, native Romanian review and physical desktop/accessibility gates remain open.
- **Static evidence only:** artifact hashes, address ranges, device-tree semantics, FIT/uImage
  metadata, IFD/CBFS/MBR/GPT geometry and executable profiles are static read-only observations.
  `declared`, `observed`, `inferred` and `unknown` classes are kept distinct; no claim is made
  about actual boot success, runtime interrupt numbers, clock rates, driver binding, hardware
  presence or exploitability. Declared load/entry addresses do not prove execution compatibility.
- **Flash images inside capsules:** firmware volumes are found at any offset, but the structure scanner
  reports Intel flash descriptors, microcode and AMD directories only at aligned offsets of the file.
  The update summary is the exception: it finds microcode at the alignment of the volumes.
- **Format limitations:** FIT signature nodes are recorded but not cryptographically verified;
  supported FIT hashes are checked only for resolved bounded data. CBFS hash attributes are
  preserved as raw metadata, not verified; legacy LZ4 and BZip2 streams are not decoded. MBR extended/EBR
  chains are not followed; GPT parsing accepts 512-byte logical sectors only; Intel IFD parsing
  interprets documented FLMAP/FLREG geometry only (no straps/locks/vendor policy). Out-of-image
  and truncated regions remain explicit.
- **Provenance:** derived/decompressed streams never replace original physical bytes. Filesystem
  member bytes are not assigned invented physical offsets; they are reported as not directly
  mapped. Hash budget limits are explicit (`hashTruncated`).
- **Differential tools:** local `readelf`, `sfdisk`, `parted`, `objdump`, `file` were available;
  `dtc`, `ifdtool`, `cbfstool`, `dumpimage`, `mkimage` were not installed and no packages were
  installed. Differential checks cover available domains only; unavailable tools are recorded as
  skipped. Real local probes used authorized ASUS 317 and RAX40 read-only; OpenWrt 23.05.5 was
  obtained from the official open-source server into `/tmp/opencode`, verified against official
  `sha256sums`, and investigated read-only (MBR geometry matched `sfdisk`; bounded research and
  component/SBOM outputs recorded; image never committed). ASUS 303 was not available locally and
  still requires a user-provided authorized artifact/URL; no vendor download was attempted.
  Bounded node cap results are not global absence claims.
- **Component/SBOM provenance:** structural inventory records (IFD regions, CBFS files,
  partitions, uImage, FIT nodes/configs, device-tree blobs, executable architecture groups) are
  static evidence with explicit declared/probable/confirmed states and unknown versions. They
  do not establish third-party identity, active use, vulnerability applicability or license
  conclusions; reference-database matches remain heuristic/probable unless corroborated.
- **Localization/GUI:** Romanian catalog has 7,460 complete messages; new fallback strings were
  translated into Romanian with a local loopback model and manually corrected for placeholder/
  newline integrity. Technical identifiers remain unchanged where appropriate, and native-
  speaker linguistic review remains pending. Offscreen Qt tests do not constitute physical
  desktop, screen-reader, multi-monitor or real-HiDPI acceptance.

## 1.0.0-rc.3 limitations (current)

- **Release status:** `1.0.0-rc.3`, not final public 1.0.0. No project license, production
  signing key, public package publication or distribution authorization exists. Native Romanian
  review, physical desktop/keyboard/screen-reader/multi-monitor/HiDPI acceptance and coordinated
  HardwareScope Rust fixes remain owner/external gates.
- **HardwareScope external differential:** the pinned HardwareScope 0.10.0 artifact still has
  Rust mismatches for exact binary64 decimal parsing (`serde_json` without `float_roundtrip`),
  underflow rejection, malformed legacy acceptance, telemetry metric name/uniqueness/count
  validation, older legacy conversion payload shape, and its live telemetry export fails its own
  validator on this host (empty units, >128 metrics, non-token names). FirmwareScope rejects those
  invalid inputs and validates its documented conversion output identically in both
  implementations, but the external defects remain. ACPI/SMBIOS live HardwareScope export was
  permission-restricted/denied to the unprivileged collector on this host and was exercised only
  with contract fixtures. See `docs/hardwarescope-contract-handoff-rc3.md`.
- **Canonicalization boundary:** `canonicalJson` remains the historical evidence/signature profile;
  exchange identity uses the clarified `firmwarescope.exchange.canonical-json.v1`. Historical
  stored observation rows are found through `priorQtCanonicalSha256`; changing v1 semantics
  further requires a new profile/contract coordination.
- **Legacy conversion:** malformed legacy inputs are rejected rather than defaulted; conversion
  preserves the complete original source and does not invent `state`. Unknown future fields
  remain inside `payload.legacySource`; semantic equivalence with other converters is not claimed.
- **Telemetry units:** open opaque labels, no automatic unit conversion. Unrecognized units are
  accepted if bounded non-empty strings; this is not validation of physical correctness.
- **Endurance/fault/screenshots/AI/real tools:** measured on a single host with bounded synthetic
  workloads; offscreen screenshots are not physical desktop/screen-reader acceptance; Romanian
  review CSV remains machine-assisted/unreviewed; local AI rubrics are heuristic; external tools
  and vendor images are read-only local inputs never committed. Earlier rc.2/0.9/0.8 boundaries
  for workspace backup, search, templates, laboratory isolation, physical hardware and Linux
  x86_64 support remain in effect.

## 1.0.0-rc.2 limitations (current)

- **Release status**: `1.0.0-rc.2`, not final public 1.0.0. No project license, production signing key, public package publication or distribution authorization exists. Native Romanian review, physical desktop/accessibility/HiDPI/multi-monitor acceptance and coordinated contract clarification of the two HardwareScope v1 ambiguities remain owner/external gates. See `docs/release-readiness.md`, `docs/qualification-rc2.md`, `docs/crash-investigation-rc2.md`, `docs/hardwarescope-integration-rc2.md`.
- **Ghidra Qt 6.4 crash**: the reproduced trigger (dynamic Repeater delegates inside QtQuick.Layouts) was fixed and stress-verified in Qt 6.4.2; the general third-party Qt 6.4 layout-engine weakness is not fixed upstream, so future QML changes must preserve the constant-delegate/positioner rules and run the Qt 6.4 offscreen stress check. No hidden retry is used.
- **HardwareScope exchange**: real 0.10.0 bidirectional metadata exchange passed for platform, benchmark and FirmwareScope virtual-lab documents, with 15/15 fixture parity; HardwareScope 0.10.0 telemetry export failed its own validation on this host (the written document had empty metric unit strings) and both validators reject that invalid output. Binary64 canonical-digest formatting and legacy conversion payload shape differ between implementations; these require coordinated contract clarification and are not silently normalized in v1. Only metadata was exchanged; no firmware bytes, raw logs, host credentials or signing keys.
- **Endurance/fault limits**: standard 20-minute and quick profiles are bounded single-host synthetic/interactive-cadence workloads with synthetic/resource numbers, not multi-day or cross-host stability guarantees. Fault injection simulates storage limits with `RLIMIT_FSIZE`, not physical media failure/power loss. Queue depth is zero in synchronous metadata operations; real QEMU/QEMU/Ghidra acceptance is run sequentially as separate phases.
- **Screenshots/desktop**: screenshots are actual offscreen QML renders at virtual sizes/scales, not physical desktop, screen-reader, multi-monitor or real HiDPI capture; physical acceptance remains manual. Romanian review CSV is unreviewed and machine-assisted; no native approval exists.
- **Preserved prior boundaries**: HardwareScope repository never modified; vendor firmware and external tool inputs read-only/untracked; no sudo/raw devices/flashing/network uploads/public release; deterministic redaction and local AI rubrics are not guarantees; existing Linux x86_64-only validation, QEMU TCG-only lab, no KVM/other arch/USB/host share/passthrough/proprietary execution limits remain.

## 1.0.0-rc.1 limitations (superseded by rc.2)

- **Release status**: `1.0.0-rc.1`, not final public 1.0.0. No project license, production signing key, public package release or distribution authorization exists. External HardwareScope Rust round trip, physical desktop/accessibility/HiDPI acceptance and native Romanian linguistic review remain pending owner/external gates. See `docs/release-readiness.md`.
- **Workspace backup/recovery**: backups cover selected project DB, corpus DB and optional sanitized non-secret settings only. Firmware payloads, raw logs, NVRAM values, lab workspace campaign directories outside corpus metadata, private keys and host credentials are excluded. Manifest/digests/SQLite checks provide integrity, not authenticity/signature or off-host durability. Restored images must be relinked if paths moved; redaction/export review remains human.
- **Search/knowledge**: SQL substring matching over indexed metadata is bounded, not semantic search/factual proof; project firmware entities require indexing the active image and corpus entities require an indexed corpus. Per-source caps may truncate broad queries; exact means normalized title/id equality only. No raw firmware byte scanning or remote search.
- **Templates/onboarding**: built-in templates provide guidance/questions only and never populate evidence/hypotheses/findings; custom templates are local user JSON. Synthetic demo data is not real hardware/firmware and must not be cited as external evidence. Onboarding is local QSettings; last workspace paths are hints, never auto-opened.
- **Existing boundaries retained**: HardwareScope live integration pending (synthetic fixtures/schema only); platform/exchange synthetic acceptance reports `synthetic_mixed`; no physical hardware observations; deterministic redaction pattern-based; no production keys/trust store; QEMU lab only validated x86_64 10.2.1 TCG trusted OVMF/owner apps; no KVM/other arch/network/USB/passthrough/host sharing/proprietary firmware execution; no multi-day stability claim (bounded endurance measurement only); forensics/AI/redaction metrics are single-host/rubric-based and not guarantees.
- **Platform**: verified Linux x86_64 only; Windows/macOS/ARM unverified/unsupported (see `docs/platform-support.md`). Physical screen-reader/multi-monitor/scaling checks and native Romanian terminology review remain manual. No `llama-server`, no new vendor artifact commit, no sudo/raw devices/`/dev/mem`/flashing occurred.



## 0.9.0 limitations (current)

- **Interoperability**: HardwareScope was not available as a Rust application; exchange compatibility was validated only against repository-owned synthetic fixtures, the JSON Schema projection and FirmwareScope's C++ validator. No live HardwareScope import/export round trip, real hardware snapshot or vendor observation was tested. The JSON Schema is a documented projection; C++ semantic validation is authoritative.
- **Platform/forensics evidence**: snapshot fields come from explicit imported/recorded/static metadata only; no host probing, name-based identity, compatibility inference or defect determination. The CLI acceptance fixtures are synthetic/virtual and consequently yield `synthetic_mixed`; physical-vs-virtual separation is unit-tested, not measured on physical hardware. Change-impact potential relevance is a structural heuristic over existing comparisons, not proof of behavioral impact, vulnerability or intent.
- **Integrity/cryptography/redaction**: Ed25519 verification uses OpenSSL 3 and explicit key digests only; no key management/trust store/automatic key generation CLI exists. Integrity/signature validity does not establish signer identity or factual correctness. Redaction is deterministic pattern-based (documented categories/embedded patterns) and can miss arbitrary low-entropy or unusual secrets; human privacy review remains required before sharing bundles. Portable bundle v2 is uncompressed/unencrypted metadata-only JSON, not an authenticated forensic image container.
- **Campaigns/real environment**: real campaign acceptance used x86_64 QEMU 10.2.1 `q35`/`tcg` with trusted system OVMF, MinGW-w64 owner lab apps and explicit trust checks only; KVM/other architectures/QEMU versions/physical hardware/network/USB/passthrough/host sharing remain unsupported/absent. Cache reuse and regression classification do not establish cross-host reproducibility or causal firmware regression. Large-scale multi-QEMU stress was not measured.
- **AI/UI/localization**: `investigation-v1` live loopback Ollama `gemma3:4b` got 10/10 citation/factual/0 unsupported/2/2 abstention/median 1,509 ms, but the rubric is deterministic citation/phrase heuristics, not semantic entailment or quality guarantee; `llama-server` remains absent/mock-only. Physical desktop/screen-reader/HiDPI/dialog checks remain manual; Romanian machine-assisted translations require native-speaker review. Forensics benchmark values are single-host local measurements (`/tmp/opencode/fwload09-release.json`), not cross-host guarantees.
- **Preserved limits**: all 0.8.0/earlier limitations remain in force (virtualization not an absolute isolation proof; runtime observations are virtual guest/QEMU metadata, not physical host measurements; external iasl/EDK II source/Ghidra/Ollama remain user-provided; no sudo/raw devices/`/dev/mem`/flashing/untrusted firmware execution/vendor artifact redistribution).

## 0.8.0 limitations (current)

- **Laboratory execution scope**: only x86_64 QEMU with trusted system OVMF, workspace build-manifest-trusted local OVMF/Shell or explicitly user-trusted OVMF and owner-authored bundled lab applications was validated. QEMU 10.2.1 with `q35` and software emulation (`tcg`) was exercised; KVM/hardware acceleration, other QEMU versions/machine types, ARM/AArch64 guests, graphical displays, networking, USB, passthrough or host filesystem sharing are unsupported/not validated (network/USB/host sharing/passthrough are deliberately absent). QEMU/OVMF/EDK II are optional external user-installed tools and are never downloaded or bundled; when absent, static analysis, corpus, docs and builds remain usable but experiments fail validation.
- **Virtualization is not an absolute isolation proof**: the laboratory combines trust/artifact policy, exact fixed argv, read-only/private copies, generated FAT ESP, minimal environment, optional seccomp, resource bounds and verified cleanup, but it is not a certified sandbox against QEMU hypervisor vulnerabilities. FirmwareScope refuses root; no sudo, host raw devices, `/dev/mem`, host ESP access, flashing or physical hardware execution exists. Tests do not execute vendor/proprietary firmware; existing vendor inputs stay untracked outside the repository.
- **Observation truth boundaries**: runtime ACPI/SMBIOS/memory-map/NVRAM data comes from the isolated virtual guest/QEMU, not physical host hardware; ACPI/SMBIOS addresses and serial-like strings are virtual metadata (not identity measurements). Runtime ACPI tables and static OVMF ACPI scan may legitimately differ (real reference: 1 derived static table, 5 runtime tables, 0 signature/length match) because OVMF/QEMU can generate or patch tables at runtime; correlation reports `runtime_only`/`static_only`/mismatch honestly and never equates virtual behavior with physical hardware, proprietary firmware, Secure Boot/TPM state or vulnerability presence. Serial text/markers are untrusted data; marker absence is not proof code did not execute (observer instrumentation covers only the lab app; full OVMF instrumentation is not implemented). Memory map/nvram parsing is bounded to reported/standard records; NVRAM raw values are omitted from default JSON/UI exports and no editing/writing API exists.
- **Real builds and shell workflow**: owner-authored lab-app builds with MinGW-w64 were byte-identical across repeated local reference runs and distinct for instrumented source; full EDK II OVMF/Shell build validation required an externally prepared snapshot and toolchain (`/tmp/opencode/edk2-full`, local submodules, local BaseTools build, GCC 15 warning workaround in the external tree, external iasl) and is not available in CI as preinstalled source; `lab build --kind ovmf` does not download sources/BaseTools. The resulting local OVMF/Shell hashes were byte-identical across repeated runs with matching recorded metadata after the registered revision was used; cross-host/Release/profile reproducibility is not guaranteed and `build-compare` reports metadata/hash differences honestly. Shell workflow requires a trusted Shell.efi artifact from a workspace build manifest and uses a fixed `STARTUP.NSH`; arbitrary shell applications/profiles are rejected. Secure Boot key enrollment/signature acceptance/rejection policy fixtures inside the VM, TPM measurements and authenticated variable signing are not implemented; existing explicit-anchor cryptographic verification remains separate and Authenticode content binding stays unsupported.
- **EDK II source/trust metadata**: non-Git source snapshots require an explicitly supplied commit/revision string; that string is user-recorded metadata, not verified upstream provenance. Local build manifests and workspace-trusted artifacts are trusted based on path/hash/schema recorded by FirmwareScope in the workspace; they are not signed and do not prove upstream authenticity. `lab build` arguments are validated/fixed, but the external EDK II build system executes third-party build tools/scripts from the user-prepared source tree.
- **Dossiers/corpus/AI**: laboratory corpus records/dossiers are metadata/evidence only and structurally validated, not authenticated; tampering/privacy-flag/forbidden-key checks reduce risk but no signatures/encryption exist. Corpus schema migration is one-way additive auto-migration on open (v1 files are upgraded to v2 when opened); backups are still the user's responsibility. `laboratory-v1` AI evaluation is a small 8-case deterministic rubric (live Ollama `gemma3:4b`: 8/8 citation, 7/8 factual, 0 unsupported, 1/2 abstention match) with a recorded wording miss and is not semantic entailment; `llama-server` remains absent/mock-only. The assistant laboratory scope summarizes only already-recorded bounded lab evidence; it cannot query or control QEMU.
- **Performance/GUI/localization/packaging**: lab performance numbers are single-host Debug/Release wall/RSS measurements with local OVMF/QEMU on tmpfs or local build tree; no physical desktop, screen-reader, HiDPI or cross-platform validation is claimed. The Lab QML page (including new shell entry-mode selection) is covered by offscreen warning-gate/workflow tests only; physical desktop interaction remains manual. Romanian catalog **5,380 messages complete (0 unfinished)** includes machine-assisted/drafted translations requiring native-speaker review. Local verification/CI status and package hashes are recorded in `docs/checkpoint.md`; remote CI for 0.8.0 is claimed only when the actual run succeeds.

## 0.7.0 limitations (superseded by 0.8.0)

- **Corpus storage/indexing**: `corpus.sqlite` holds metadata/evidence only (hashes, paths, bounded symbols/strings/components/packages/occurrences), never firmware bytes or extracted content; it is not a backup and source files must exist for rebuild/re-analysis. Indexing captures bounded summaries (defaults 40k artifacts, 20k/kind, 120k symbols, 24k strings, 32 MiB artifact / 384 MiB hashed bytes) and can stop `partial`/truncated when embedded analysis caps are hit (real RAX40/OpenWrt runs were `partial`). Corpus directory/database has no encryption, signatures or multi-writer coordination beyond SQLite locking; it is untrusted data on read. Corpus data is independent from project schema v4 stores; no automatic synchronization/merge between them exists.
- **Executable/function similarity**: static normalized metadata/instruction-shape heuristics; exact content/normalized identity proves only those bytes/instruction shapes, never behavior, source revision or malicious intent. Cross-architecture comparison never performs instruction equivalence. Function parsing is bounded to ELF/PE/TE metadata (100k symbols cap default), Capstone linear disassembly (4,096 instructions/function, 1 MiB/function) and heuristic basic-block counts; missing symbols/stripped binaries and imported Ghidra results may be incomplete. Candidate retrieval is top-candidate bounded (default 400 candidates/200 results/2,000 pairs) and can miss pairs outside bounds. On the real corpora `similar --pairs` produced only 50 exact-content results under default cap.
- **Lineage/genealogy**: chronology uses documented user release dates when present; otherwise import order is explicitly `import_order_observation_only` and not chronology. Shared-content relations are heuristic (`inferredAncestry=false`); explicit ancestry requires user-supplied `parentSha`. First/last observation, component states, renamed/moved inference and family-relative additions are bounded observations; version labels never imply order/ancestry and component identity heuristics can conflate or miss components.
- **Filesystem/SBOM evolution**: only parsed embedded filesystem trees within parser limits are compared; unsupported compression/features/truncated regions stay unanalysed. Path/content matching and rename/move inference require content hashes; metadata-only and repackaging-only observations are heuristic. Text diffs are bounded (128 KiB/400 lines), executable comparison is optional and byte-bounded (8 MiB), and report output can truncate large changes. SBOM deltas compare indexed metadata only; version/evidence/conflict changes do not imply vulnerability or source revision, and declared dependency metadata is not an inferred dependency graph.
- **Source provenance**: only explicit local reference metadata files are used (`source-provenance.v1`, 8 MiB), never downloaded repositories/binaries or built sources. Authoritative package/inventory metadata can itself be stale/wrong; exact reproducible binary hash matching is the only exact-build association. Path/name matching is restricted to basenames/names and remains weak; the real-corpus synthetic reference run yielded 1 explicit metadata match, 3 probable findings, 16 external-reference-only and 1 insufficient, 0 exact reproducible binary matches. Shared strings/symbols do not prove source revision, license compliance or legal status.
- **Research graph/queries/dossiers**: graph/query results are bounded and can be truncated (limit 100 depth-1 ASUS 303 returned 100 nodes/99 edges truncated). Deterministic node/edge IDs are provenance labels, not proof of completeness. Dossiers carry metadata/evidence only, are validated structurally (32 MiB bound, schema/count/consistency checks) but are not signed/authenticated; truncated evidence is flagged, not reconstructed. Markdown output treats all fields as untrusted data; absolute source paths are not embedded.
- **GUI/AI/localization**: Research QML page and native graph reuse are offscreen-tested only; physical desktop/screen-reader/HiDPI/dialog validation remains manual. Romanian catalog **4,761 messages complete (0 unfinished)** includes machine-assisted/drafted translations requiring native-speaker review. Live Ollama evaluation on `corpus-v1` measured 12/12 citation-correct but 8/12 factual-consistent and 0/2 abstention rubric matches (with `benign-v4` 19/23 factual); deterministic substring rubric is not semantic entailment and model output remains untrusted. `llama-server` remains absent/mock-only.
- **Verification/packaging**: all new measurements are single-host local wall/RSS numbers on synthetic or untracked local `/tmp` tmpfs vendor inputs; no real-storage cold-I/O or physical device claims are made. Real Ghidra 10.4/11.x execution and interactive GUI launch remain unverified. Vendor inputs stay outside the repository and are never committed. Local CPack archive was verified; remote CI run `50413224896` on `8745e69` passed all six jobs (subsequent docs-only evidence commit does not alter code/tests).

## Historical 0.6.0 limitations (superseded by 0.7.0)


## Historical 0.6.0 limitations (superseded by 0.7.0)

- **Embedded formats/extraction**: format probes are structural but only linked decoders are supported: BZip2 and legacy LZ4 signatures are recognized but not decoded; UBIFS semantic file reconstruction/extraction is not implemented; UBI extraction stops at volume/layout metadata and first-LEB probing; ext journal replay, per-file encryption, inline-data and bigalloc contents are not decoded; SquashFS unsupported compression/features remain superblock-only warnings. FIT external data references are not fetched. Extraction is intentionally limited to regular files/directories, metadata-only symlinks/devices/FIFOs/sockets, bounded counts/bytes/depth and new destinations only; no mounts or host symlinks/devices are created. See `docs/embedded-formats.md`.
- **Embedded analysis/provenance**: ELF/package/text/config evidence is static observation; references do not prove installed/active/reachable services; package manifests can be stale/inconsistent and conflicting explicit versions are reported without selecting one; consumer packages are excluded from version sources heuristically. No vulnerability or legal-license conclusion is made.
- **Cryptographic verification**: only explicit local trust anchors are honored; no system CA store, revocation/OCSP/CRL, timestamp countersignatures or network lookup. Self-issued leaf signatures can be arithmetically valid without trust; non-self-issued leaves without issuer chain remain `metadata_only`; PE Authenticode SpcIndirectDataContent image-digest binding is not implemented and is reported `unsupported` even if inner PKCS#7 arithmetic verifies. Verification never infers Secure Boot/TPM/runtime activation. Real ASUS 303 certificates evaluated without anchors: 1 signature-valid-untrusted, 9 metadata-only, 0 trusted.
- **Dependency/boot-stage projection**: UEFI depex expressions are parsed/unparsed statically and never evaluated; unresolved GUID references may be protocols/PCDs/external modules and are not claimed missing; stage buckets derive only from FFS file types and are not runtime dispatch order; static cycles are candidates, not proof of runtime deadlock. Combined PEIM/DXE or SMM/DXE files remain bucket caveats.
- **Executable comparison**: normalized section hashes/imports/exports/build IDs/classification are heuristic and do not prove semantic behavior, source identity or malicious modification. PE/ELF/TE only; executable payloads >128 MiB are unsupported. ELF exports/imported symbol extraction is bounded sample based.
- **Bundles**: metadata-only JSON schema/bounds inspection is structural validation, not authenticity or completeness proof; sections/nodes/findings/evidence are truncated with flags; original firmware must be reopened for byte-level work; fields remain untrusted text.
- **AI**: `llama-server` remains absent/mock-only. Live Ollama `gemma3:4b` on the expanded 23-case `benign-v4` dataset measured 21/23 citation-correct, 18/23 factual-consistent, 0 unsupported assertions, median 1,396 ms (local report only). This is a small synthetic regression measurement, not a quality guarantee; model output can be wrong despite valid citations.
- **Ghidra**: real Ghidra 12.2/JDK 25 now verified for single analysis and two-module headless batch (2 modules in 5,485 ms, 2 cache hits on repeat; 153 assertions across real tests). Ghidra 10.4/11.x and interactive GUI launch remain fake-installation/manual only; unsupported formats/TE headless import remain unsupported.
- **Localization/UI**: Romanian catalog has 3,949 completed messages (0 unfinished) including new embedded/crypto/component/bundle/GUI strings; many are machine-assisted/drafted and need native-speaker review. Physical desktop, screen-reader, HiDPI and dialog testing remain manual.
- **Performance/packaging**: new embedded benchmarks are single-host local wall/RSS measurements on vendor files in `/tmp` tmpfs and synthetic fixtures; no real storage cold-I/O claim for vendor images. CPack archive is local/unsigned; remote CI for 0.6.0 must be checked after push and is not yet claimed.

## Historical 0.5.0 limitations (superseded by 0.6.0)

- **ACPICA/AML**: `iasl` is an optional user/system-supplied tool discovered or configured explicitly; it is never installed or downloaded by FirmwareScope. When absent/failing, internal heuristic byte-scan metadata is clearly labeled but is not authoritative. ASL text is untrusted plain text; AML is never executed. The bounded object/reference model may truncate (real ASUS 303 hit the 12,000-object/60,000-reference caps). Real ASUS ACPI content was disassembled for static evidence only; physical addresses and runtime AML behavior were not verified.
- **Security inventory**: parsed X.509/EFI signature-list/capsule/ACPI metadata is structural metadata only; cryptographic signature verification, revocation, trust chains and runtime configuration/protection state were not performed and are reported as explicit zero counters. Finding no item is not a certification. Real ASUS 303 inventory found 426 items but 0 verified/trusted/runtime-verified.
- **Components/SBOM**: identification is limited to bounded payload/string/module/symbol evidence against local references; compressed/vendor-specific or out-of-bound data may be missed. Real ASUS 303 matched only AMD and Microsoft vendor references (no confirmed/probable components, versions or advisories); this is not evidence that no third-party code exists. Advisory matches never confirm vulnerability applicability; license notices are uninterpreted text. SPDX/CycloneDX validators are internal structural checks, not external schema certification.
- **Semantic comparison**: classifications are evidence-based observations/heuristics; potential-functional-change counts (1,113 on real ASUS 303→317) require human investigation and are not vulnerability findings or proof of behavioral change/equivalence. Matching hashes/metadata/structure never proves behavioral equivalence.
- **Ghidra batch**: GUI multi-module orchestration and core batch logic are verified with fake-headless fixtures; real Ghidra 12.2 acceptance covers single-analysis behavior only. Real multi-module batch against real Ghidra 12.2, Ghidra 10.4/11.x execution and interactive Ghidra GUI launch remain unverified.
- **Multi-project**: project tabs have independent SQLite stores/document ownership/jobs; the same image file opened in two projects is represented by separate open documents and never copied into a database. Timeline remains session-local and not in manifests. No cross-project automated merge/conflict resolution beyond independent stores and search is implied.
- **AI**: `llama-server` remains absent/mock-verified only. Live Ollama evaluation is a small 15-case synthetic regression measurement (14/15 citation/factual, 0 unsupported, median 1.47 s), not a guarantee; model output is untrusted and requires citation/evidence review. New 0.5 Romanian translations are machine-assisted/drafted and need native-speaker review.
- **Verification**: local Debug/Release/sanitizer/TSan/GUI/fuzz/format/repro/CPack gates passed as listed in `docs/testing.md`; remote CI run `50371016439` on code commit `fc9b383` passed all six jobs. Physical desktop/accessibility/HiDPI testing remains manual/unperformed; vendor tmpfs cold-I/O limitation stands.


## Firmware/platform parsing

- **UEFI compression**: standard (type 1) and Tiano-compatible GUID-defined (version 2) sections decode with a bounded audited EDK2-derived decoder; input/output/ratio/time/cancellation limits and non-zero trailing data rejection apply. LZMA GUID sections use liblzma (ratio budget based on complete compressed input); AMD ZLIB GUID (`CE3233F5-...`) uses RFC 1950 zlib after validating its 256-byte compressed-size header. LZMA-F86 (`D42AE6BD-...`) and unknown GUID processing remain recognized but **not decoded**; unsupported/corrupt streams retain raw bytes and are marked unsupported/invalid, never labelled decoded.
- **Capsules**: UEFI `CapsuleImageSize` includes the capsule header. Vendor capsule payload layouts are not interpreted; a bounded 8-byte-aligned scan exposes fully validated embedded `_FVH` volumes (skipping overlaps, capped by `maxFirmwareVolumes`) and leaves other payload bytes inspectable. Raw `scanAcpi` finds 0 physical tables in real ASUS images (tables are nested in decoded/derived streams); bounded `scanAcpiInFirmware` discovers 74 derived tables each in 303/317 with provenance; optional ACPICA iasl disassembly/namespace parsing (or explicit internal heuristic fallback) is available and AML is never executed. Physical addresses are never dereferenced.
- **Structure scanner**: Intel flash descriptor regions are decoded conservatively from documented signature/FLREG fields and clamped/marked unsupported when bounds are inconsistent. Intel microcode validation requires header version 1, 1024-aligned total size, bounded fields and 32-bit zero-sum checksum; scanning is bounded to the first 64 MiB and 256 entries. AMD PSP `$PSP`/`$PS2` directories parse documented common/version-dependent headers with Fletcher32 and bounds checks; vendor entry fields are reported as raw observations and not interpreted/followed. Unknown vendor structures are not guessed.
- **Module roles** are derived only from FFS file-type values (PEI/DXE/SMM/MM/combined); no role is inferred from names, UI strings or payload similarity.
- Section-bearing files: known section-bearing FFS file types (0x02–0x0F) are parsed for sections; FREEFORM files with raw non-section payloads stay valid; RAW files are parsed as sections only when the complete payload walks as an exact bounded section stream (otherwise opaque raw). Parser checks volume/file/section boundaries and common checksums, not every vendor extension, alignment quirk or PI feature. ACPI embedded discovery is conservative on raw sources; AML is never decoded/executed and physical RSDT/XSDT/RSDP addresses are never dereferenced.
- **Executables**: PE/TE/ELF metadata/imports/exports/relocations/segments are bounded summaries; malformed tables are flagged; certificates/signatures/trust chains are never verified; PE checksum is exported with `checksumVerified=false`-style wording, not validated. TE import/export directories are not assumed. Executables >64 MiB skip executable parsing; firmware-wide executable discovery is bounded to 1,024 validated images (real ASUS 303/317 require 599/602). ELF symbol classification is basic. LIEF 1.0.0 was used as an independent local cross-check tool (393 dumped PE files and benign fixtures), not integrated into FirmwareScope. Address-to-file mapping may be unavailable, virtual-tail-only or ambiguous; ambiguous mappings are never guessed.
- Disassembly is bounded linear Capstone disassembly, not recursive-descent control-flow/function recovery and not execution. Raw string extraction is heuristic.

## Comparison

- Raw comparison resynchronizes only within the configured lookahead (64 KiB default); blocks with no in-lookahead match are reported as replaced. Segment storage is capped (total count retained). Incompletely different data can be represented as large replaced blocks.
- Structural comparison covers parsed UEFI volumes/files/direct sections and recursively matched nested/decoded sections; unsupported compressed payloads are compared as raw bytes, not structures. ACPI/executables are compared only when inside described sections. Duplicate GUIDs pair deterministically; content-identical moves are `probable`, not certain. Padding-only/compression-only/relocation-metadata/executable/content/metadata classification is explicit, but **matching hashes/relocation metadata never establishes semantic equivalence**.
- String-set comparison is set membership over bounded heuristic extraction; it does not prove intent/behavior. Ghidra function matching beyond unique symbol identity is heuristic (`normalized-sequence`, `approximate`, `ambiguous`); decompiled text is tool interpretation, not verified source. Revision report JSON/HTML do not establish security conclusions.
- Real official ASUS ROG Strix G16 G614FM 303/317 images (SHA-256 matched ASUS published metadata, kept local/untracked) were parsed with 0 warnings/0 unsupported sections and exact UEFITool NE parity for volumes/files/sections/file GUID multiset/section-type histograms; 303→317 structural comparison produced deterministic local JSON/HTML reports (798 files compared, 14 added, 11 removed, 1,152 content-changed entries). Parsed structural parity does not constitute vendor authenticity verification or security certification; independent capsule signature verification was not performed.

## Persistent knowledge layer

- Indexes bounded metadata/search text and navigation targets, never binary payloads. Default cap 6000 entities/image; strings ≤2000, findings ≤500, executables ≤128, Ghidra functions ≤1500/analysis (capped by global limit), symbols ≤3000, xrefs ≤2000. Truncation is flagged; older entities are not automatically pruned except through replacement/upsert or explicit image-scoped clear.
- Search uses SQLite `LIKE` on indexed searchable text (not FTS/tokenizer/ranking); bounded pagination 100 rows/UI page (API up to 500). Search text is case-insensitive for ASCII via SQLite defaults, not locale-aware segmentation.
- Knowledge navigation works only for images currently open; offline project entities show an explicit open/relink warning. Analysis history stores bounded metadata only.

## Local AI assistant

- Loopback-only endpoints (`localhost`, `127.0.0.0/8`, `::1`), no credentials/query/fragment, proxies disabled, redirects refused. No remote providers/cloud inference. One chat request at a time. Token counts are estimates (4 chars/token + exact JSON budget), not tokenizer-exact. Benign synthetic evaluation rubric is deterministic citation/phrase checking (not semantic entailment); the expanded 15-case `benign-v3` dataset with live Ollama `gemma3:4b` measured 14/15 citation-correct, 14/15 factual-consistent, 0 unsupported assertions (median 1.47 s), not a quality guarantee.
- Requires user-installed local server/model; no server/model management/download. `llama.cpp` paths are mock-verified only; local Ollama `gemma3:4b` passed basic and semantic opt-in live checks.
- Context is bounded selected evidence, not whole images; deterministic lexical retrieval ranks prepared candidate sections before serialization. Model output remains unverified, can be wrong despite citation validation; no tools/shell/network execution is provided. Persistence is opt-in and project-scoped; manifests do not export AI history. Reasoning-model hidden fields are not specially parsed.
- The live semantic test covers one benign synthetic function/module/hostile string and checks typed evidence separation; it does not prove general model accuracy for every firmware scenario. Real imported vendor-firmware Ghidra evidence was not exercised through the live model.

## Ghidra

- **Real Ghidra 12.2 headless execution verified locally** with official Ghidra 12.2 + Temurin JDK 25 (benign compiled ELF and MinGW PE fixtures, 96 assertions); `FirmwareScopeExport.java` API incompatibilities found and fixed. Ghidra 10.4/11.x paths are compatibility-checked with fake installations only and not compiled/run against those releases. Headless GUI launch and interactive project opening were not physically verified. TE headless import remains unsupported (Capstone disassembly remains). 0.5.0 adds complete multi-module batch GUI orchestration (selection, persistent profiles, pause/resume/cancel/retry, cache invalidation/cleanup, history) verified with fake-headless GUI/core fixtures; real multi-module batch execution against real Ghidra 12.2 was not performed.
- Compatibility policy: Ghidra 10.4+ minimum; Java 17+ for 10.x, Java 21+ for 11.x, **Java 25+ for 12.x**. Java discovery order: `FIRMWARESCOPE_JAVA_HOME`, `JAVA_HOME`, app-data `<AppData>/jdk/bin/java`, `PATH`. Headless child processes isolate HOME/XDG/cache/config/temp/JAVA_TOOL_OPTIONS under app-owned runtime directories. Portable installer helper was offline-tested with synthetic archives; actual Ghidra/JDK archives were obtained manually outside the repository with recorded SHA-256 provenance and not redistributed.
- Cache is keyed by payload SHA-256, Ghidra version, analysis parameters, timeout and script SHA-256; cache metadata stray/wrong/symlink/oversized entries are rejected. Cached project GUI launch is available only if its isolated project directory still exists under app-owned root.
- Real Ghidra outputs may be incomplete/truncated/capped; imported mappings are `mapped`/`unmapped`/`ambiguous`/`virtual-tail` and ambiguity is never guessed. Project listing/removal is app-owned only. Duplicate-name self-comparison disambiguates identical entry+name with exact content.

## Localization and UI

- Romanian catalog covers **3,201/3,201 current messages** (0 unfinished) with placeholder/newline and source-coverage checks covering `trComp`/`trSec`/`trSem`/`trAml` as well as older helpers. Many translations are machine-assisted/drafted, not native-speaker reviewed. Workspace 0.5.0 supports up to 8 independent project tabs with cross-project search; session timeline remains session-local.
- PDF uses built-in Helvetica/Courier Latin-1 text; Romanian diacritics are transliterated and non-Latin glyphs replaced.
- UI uses Qt 6 high-DPI pass-through scaling, offscreen tests at scale 1.0 and 1.5; physical displays, frame timing, native dialogs across desktop environments, multiple filesystems, Orca/NVDA screen readers and manual desktop acceptance were not physically verified. Resizable panel widths persist via QSettings and are bounds-tested; offscreen layout tests are not a visual design certification.
- Keyboard shortcuts and tree context menu are implemented and QML-warning-gated; manual desktop shortcut conflict testing across window managers was not performed.

## Platform, packaging, tests

- Linux only. POSIX `mmap`, `openat`, `linkat`, `fsync` paths have no Windows/macOS backend yet.
- CPack TGZ archive with SHA-256 checksum, desktop entry, original SVG icon, docs/EDK2 license notice and relocatable-install test are provided. No `.deb`, AppImage, Flatpak, signing key or publication pipeline is included. AppStream metadata is **not shipped**: `tools/generate_appstream_metainfo.py` and CMake options generate/install it only after the user explicitly supplies project **and** metadata SPDX license identifiers. No project license has been selected; do not redistribute until the user decides licenses and finalizes notices.
- `clang-format` 18 enforced in CI hygiene; all **100** C++/header files formatted. Local libFuzzer run (0.5.0): **64,300 executions/21 s**, 11 seeds, no findings. Reproducible Release 0.5.0 hashes are `firmwareScope d47c3380...cf2ff` and `firmware_workload 989acf79...038d9`; 0.5.0 remote CI run `50371016439` on `fc9b383` passed all six jobs (hygiene, Debug, Release+workloads+repro, sanitizers, TSan excluding `integration:tst_ai`, fuzz smoke).
- TSan **68 passed + 1 skipped** local headless subset excluding `integration:tst_ai` (includes POSIX-spawn Ghidra/Ghidra batch/AI core tests); `tst_ai` still produces QtNetwork/GLib framework TSan reports and remains the only documented CI exclusion. Local ASan/UBSan 69 passed + 1 skipped of 70; Debug/Release CTest 71 passed + 1 skipped of 72 (opt-in real gate Skipped without env); real Ghidra 12.2 Release acceptance passed 96 assertions. No TSan suppression file is used.
- Real ASUS ROG Strix G16 G614FM 303/317 images were validated read-only from official ASUS downloads (kept only under `/tmp/opencode`, never committed; official ZIP SHA-256 metadata matched). Committed fixtures/workloads remain synthetic. Real `llama-server` is not installed; loopback Ollama live tests/evaluation pass with measured limits. Raw-source ACPI scan found 0 tables; bounded derived-stream scan found 74 tables each, disassembled 74/74 via optional ACPICA iasl 20261217 with bounded evidence. Independent vendor capsule signature authenticity was not verified.
- Thermal/CPU/GPU/power settings are untouched; no sudo/system packages/desktop automation/firmware execution occurred.

## Safety and reporting boundaries (by design)

- Valid checksum/structure does not establish authenticity or absence of tampering. High entropy is not proof of encryption; writable+executable sections are not proof of exploitability; duplicate GUIDs are not proof of malicious modification; absence of findings is not a security certification.
- No exploitation, firmware modification, patching, Secure Boot bypass, SPI/raw-device access or flashing capability exists or is planned.

## Historical 0.4.0 limitations (superseded by 0.5.0)

- **ACPI/AML**: derived-stream ACPI discovery is bounded to 512 streams/2,048 tables; AML metadata is heuristic byte-scan candidate counts, not a complete namespace, method decode or decompilation. Raw payload `scanAcpi` still does not recursively decode arbitrary vendor containers. Real ASUS 303/317 show 74 derived tables each (raw physical count 0); this is not proof all vendor ACPI tables are reached.
- **AMD directories**: common/version-dependent header and Fletcher32 validation with raw fields only; entries are not followed, interpreted semantically or validated against silicon/vendor specs beyond documented layout. Implausible/unknown candidates remain warnings/unsupported.
- **Relationship graph**: bounded nodes/edges/children and `more` truncation; layout is deterministic/simple, not force-directed; Ghidra/revision edges are explicitly inferred/tool interpretations; no inferred execution order.
- **File snapshots**: open now copies input into an unlinked temp snapshot (linear open/cold latency, additional ~33 MiB baseline RSS including buffer); vendor images on tmpfs cannot demonstrate cold block I/O; disk-full/temp-dir failure produces explicit open failure; source path drift is detectable via API but not automatically re-read. No memory-mapped zero-copy guarantee.
- **Managed tools**: only manifest-bearing directories under managed root are governed; arbitrary existing/system Ghidra installations remain user-configured read-only. `registry.json` is a verification cache, not a package manager; no automatic update/download/uninstall. Portable `llama-server` download/reuse of Ollama models was not implemented or executed; no live llama-server verification.
- **Ghidra**: real Ghidra 12.2/JDK 25 acceptance passes; 10.4/11.x remain fake-install compatibility checks; batch API tested against fake fixtures, no full multi-module GUI batch orchestration claim; interactive GUI launch/host desktop unverified.
- **AI**: evaluation rubric is deterministic phrase/citation heuristic, not semantic entailment; live Ollama `gemma3:4b` evaluation measured 5/7 citation-correct, 5/7 factual-consistent and 1 unsupported assertion over 7 benign synthetic cases; model quality varies. llama.cpp client remains mock-verified only.
- **Workspace**: image documents are multi-tab but multiple projects cannot be open simultaneously; layout presets are local workspace dimensions; timeline is session-local and not in manifests; report preview is bounded (12,000 chars; PDF shows binary notice); search history is session-local/recent list while saved queries persist in projects.
- **Localization**: 2,657/2,657 Romanian messages complete with placeholder/newline checks and source-coverage gate; many translations were drafted with local model assistance and have not had native-speaker review; semantics may need native review.
- **Performance**: synthetic repeated campaign uses one host/filesystem; tmpfs vendor input cannot measure real storage cold I/O; physical desktop/HiDPI/screen-reader verification remains manual (`docs/accessibility.md`); no system cache clearing/swap/raw devices used.
- **Distribution/CI**: no license selection, AppStream publication, signing or system packages; 0.4.0 remote CI status must be checked after push and recorded honestly.


## 1.6.0-dev continuation limitations

- **Android boot/sparse:** header/cmdline/OS version/patch/load addresses/component sizes are
  declared metadata; no signature/AVB/verity validation, runtime property evaluation, bootloader
  override or device security claim is made. Component hashes are bounded (8 MiB per component by
  default); larger/truncated components omit digests. Sparse parsing caps chunk tables (4,096 chunks
  in embedded parsing; 65,536 in expansion), refuses truncated/oversize/ratio-exceeding expansions
  and reports derived bytes separately from original physical bytes. `FSI-BOOT` findings require
  exact literal cmdline tokens; unknown/obfuscated/vendor variants may be missed and bootloader
  behavior remains unverified.
- **Entropy/dedupe:** entropy values are evenly-sampled statistical observations over bounded
  64 KiB file / 32 KiB per-section samples (sampled byte counts recorded), not proof of encryption,
  packing, maliciousness or vulnerability. Content-hash reuse assumes byte-identical payloads yield
  identical static metadata; per-node path/provenance/offset context is preserved and runtime context
  is never inferred.
