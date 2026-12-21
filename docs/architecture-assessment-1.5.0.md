# FirmwareScope 1.5.0-dev — Architecture Assessment and Implementation Plan

This assessment was written after repository reconnaissance of the verified 1.4.0-dev
checkpoint (`development/1.4.0`, commit `5401c2eaef83c671f10c3447df9aa59ecf756ecf`)
and before implementing the 1.5.0 firmware intelligence milestone. It records what
actually exists, what is reusable, the main architectural risks and the implementation
sequence. It does not claim any capability that is not implemented and tested.

## Existing capabilities (verified from source)

- **Core byte layer:** immutable `FileByteSource` snapshots (O_NOFOLLOW, regular-file
  check, unlinked private snapshot copy), `VectorByteSource`, `SliceByteSource`,
  checked arithmetic/readers, streaming SHA-256/SHA-1/MD5, cancellation tokens.
- **Format detection and recursive embedded parsing:** `detectFormat` (UEFI FV/capsule,
  PE/TE/ELF, ACPI, LZMA candidate) and `probeEmbeddedFormats`/`analyzeEmbeddedImage`
  (TRX, uImage, FIT/DTB, SquashFS 4, CramFS, CPIO newc/CRC, ext2/3/4, UBI/UBIFS
  headers, Intel IFD, coreboot CBFS, MBR/GPT, GZIP, XZ, LZMA, Zstd; bounded decoding;
  BZip2/LZ4 recognized but not decoded). Lazy bounded `EmbeddedContentReader` nodes
  with physical vs derived byte provenance, hashes, modes, symlink/device metadata.
- **Embedded Linux analysis:** `analyzeEmbeddedLinux` reconstructs executables
  (ELF metadata, symbols, NEEDED, build-id, compiler comment), shared libraries,
  kernel modules, packages, certificates, configs, startup scripts, web assets,
  kernel artifacts and declared service/network references.
- **Binary inspection:** PE32/PE32+/TE/ELF parser (`inspectExecutable`), ELF metadata
  parser (`parseElfMetadata`), architecture mapping (x86, x86-64, ARM, AArch64,
  MIPS, RISC-V, PPC and others), sections/segments/imports/exports/relocations/
  certificate-table presence, Capstone disassembly (x86/x64/ARM/Thumb/AArch64 only).
- **Security/component infrastructure:** UEFI security inventory and optional explicit
  trust-anchor cryptographic verification; component reference database, optional
  offline advisory dataset matching, component lifetime comparison; validated SPDX 2.3
  and CycloneDX 1.5 SBOM export; baseline evidence review (`buildSecurityReview`).
- **Comparison and reporting:** raw, structural, semantic, executable and filesystem
  evolution comparison; JSON/CSV/HTML/Text/PDF reports with escaping; investigation
  bundles; metadata-only corpus/research/forensics models; reproducible packaging.
- **UI/CLI:** Qt 6.4+-compatible QML single-window application with tabbed pages,
  `AppController` + `JobManager` background jobs (per-tag cancellation, progress,
  result acceptance on the GUI thread), CLI families including `dev`, `lab`,
  forensics/research commands, and a complete 8,909-message Romanian catalog
  (machine-assisted, native review pending).
- **1.4.0 development workflows:** architecture/platform capability registry, trusted
  toolchain registration/readiness, controlled freestanding X64 and upstream EDK II
  backend preflight, schema-v3 build/validation matrices with bounded concurrency and
  cache provenance, isolated QEMU/OVMF validation, and owned disk-backed project-local
  scratch lifecycle (`tools/fs_scratch.py`).

## Missing capabilities relative to 1.5.0

1. **Unified ingestion service:** callers independently reopen, hash, parse and probe
   files; there is no single structured firmware ingestion result/manifest with
   configurable budgets, provenance, deterministic snapshot, progress and cancellation.
2. **Structured finding/evidence model:** existing `Finding` lacks rule IDs, rule
   metadata, structured evidence locators/hashes, stable finding IDs, severity
   explanations and explicit per-finding limitations; confidence vocabularies differ
   across subsystems. There is no extensible static security rule engine and no
   detection of hardcoded credentials, private key material, weak permissions,
   suspicious startup scripts, exposed admin services, legacy crypto or hardening gaps.
3. **Binary hardening intelligence:** no structured NX/PIE/RELRO/stack-canary/FORTIFY/
   PE ASLR/NX/CFG indicators, no unified binary record combining architecture,
   sections/segments with hashes, symbols, dynamic dependencies, compiler/build IDs and
   provenance, and no section-level security observations.
4. **Firmware SBOM integration:** existing SBOM exporters operate on a component
   inventory and are structurally validated; the new analysis needs a single component
   record/evidence model and SBOM export from cached/stored analyses with explicit
   uncertainty (no invented versions).
5. **Differential firmware intelligence:** existing filesystem evolution and component
   diff are separate APIs; there is no single baseline/target comparison combining
   normalized filesystem inventory, binary metadata/hardening changes, config changes,
   component version changes, certificate/startup-service changes and security finding
   deltas (introduced vs carried-over vs resolved).
6. **Reproducible intelligence reporting:** no report schema separating deterministic
   analytical data from volatile execution metadata; no HTML/JSON intelligence report
   combining identity, configuration, formats, components, findings, evidence and
   explicit limitations; no persistent analysis/comparison history or content-addressed
   cache keyed by input hash + tool/parser/rules/config versions.
7. **Native UI/CLI:** no Firmware Intelligence workspace (dashboard, explorer with safe
   previews, filterable findings, comparison, analysis jobs/history) or `intel` CLI
   family; no safe project-local bounded snapshot policy for large ingestion.
8. **Security limits:** existing `FileByteSource::open` always snapshots to the system
   temporary directory (possibly RAM-backed) and has no cancellation or input-size cap.

## Reusable components and integration points

| Need | Reuse |
| --- | --- |
| Read-only input | `FileByteSource` with new optional project-local snapshot directory, cancellation and maximum-size overload (existing callers remain compatible) |
| Recursive ingestion | `detectFormat`, `probeEmbeddedFormats`, `analyzeEmbeddedImage`, `analyzeEmbeddedLinux` with `EmbeddedLimits` |
| Entropy/strings/hashes | `computeEntropy`, `sha256Hex`, `extractStrings` (bounded options) |
| Binary parsing | `inspectExecutable`, `parseElfMetadata`, `ExecutableInfo`, `ElfMetadata` |
| Components/advisories/SBOM | `analyzeEmbeddedComponents`, `analyzeComponents` (for UEFI), `loadOfflineAdvisoryDataset`, `compareComponentInventories`, `exportSpdxSbom`, `exportCycloneDxSbom`, `validateSpdxSbom`, `validateCycloneDxSbom` |
| Filesystem comparison | `compareEmbeddedFilesystems` with normalized/bounded entries and text diffs |
| Reports | `writeReportFile` atomic no-clobber writer; existing HTML escaping conventions |
| Storage | SQLite patterns from `DevelopmentStore`/`ProjectStore`; separate `intelligence.sqlite` |
| Async UI | `AppController::startJob`, `JobManager` tag cancellation and progress callbacks, existing QML components/page conventions |
| Tests/fuzz | Catch2 fixture builders (`makeCpio`), existing fixture binaries, libFuzzer harness, CTest registration |

## Architectural constraints and risks

- C++23 with `-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion`; every new
  conversion/size/index needs explicit safe casts and checked arithmetic.
- Qt 6.4 minimum compatibility (no APIs introduced after 6.4).
- All untrusted input handling must remain bounded and cancellable; test fixtures are
  parsed statically and never executed.
- No new third-party dependencies are required. Existing linked libraries: Qt 6
  (LGPLv3/GPL/commercial per distribution), OpenSSL (Apache-2.0), liblzma (public
  domain), zlib (zlib license), zstd (BSD-3-Clause), Capstone (BSD-3-Clause). No NVD/OSV
  feed is bundled or downloaded; advisory correlation remains an explicit local offline
  dataset feature.
- SBOM validators in the repository are structural self-checks, not official schema
  validators; documentation must say so.
- Virtual/QEMU observations remain bounded emulation evidence; 1.5.0 ingestion/security
  analysis is static/read-only and does not execute or boot untrusted images.
- UI work must preserve all existing pages and avoid blocking the Qt event loop;
  resource-intensive jobs are serialized per intelligence controller with tag-level
  cancellation and explicit limits.

## Implementation sequence

1. **Core model and ingestion:** `IntelligenceTypes` (evidence, finding, binary,
   inventory, component, snapshot JSON), `FirmwareIngestion` (bounded snapshot,
   hash/entropy/format probes, recursive embedded analysis, component inventory,
   binary/hardening records, certificates), `FileByteSource` safe overload.
2. **Security intelligence:** extensible rule registry (built-in offline rules +
   bounded optional custom JSON rule pack), stable finding IDs, secret redaction in
   evidence, optional advisory-dataset findings without fabricated CVEs, SBOM helper.
3. **Comparison, reporting, persistence/service:** deterministic snapshot/report JSON
   and escaped HTML with separated execution metadata; differential analysis reusing
   `compareEmbeddedFilesystems` plus binary/component/certificate/startup/finding
   deltas; SQLite history/cache with digest verification; service with progress,
   cancellation, timeout budget and content-addressed cache identity.
4. **CLI and tests:** `intel` CLI family, unit/integration/security/limit/cancellation
   tests, CLI acceptance script, fuzz hooks.
5. **Native UI:** `IntelligencePage.qml` with Dashboard/Explorer/Findings/Comparison/
   Jobs tabs, `IntelligenceController.cpp` AppController methods, navigation and
   screenshots, GUI workflow test.
6. **Documentation, localization, qualification:** English docs, Romanian catalog
   completion (machine-assisted), version metadata, full regression/sanitizer/CI
   qualification evidence under `.artifacts/1.5.0-dev/`; no 1.5.0 tag or publication.
