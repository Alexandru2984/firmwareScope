# FirmwareScope 1.4.0-dev — Multi-Architecture Virtual Firmware Laboratory & Upstream EDK II Integration

FirmwareScope 1.4.0-dev extends the verified 1.3.0-dev Development Studio with capability-driven
architecture and virtual-platform registries, upstream EDK II readiness/build-backend integration,
bounded build and validation matrices, safe cache provenance, cross-architecture comparison,
project-local disk-backed scratch lifecycle management and native Architecture Explorer / Toolchain
Manager / Build Matrix / comparative validation workspaces.

It remains an offline, read-only/static and explicitly authorized benign development workspace. It
never flashes firmware, accesses raw devices or `/dev/mem`, executes proprietary/imported firmware or
build scripts, installs tools, changes host configuration, uses network/non-loopback endpoints,
weakens isolation or claims unavailable architectures were executed. Existing 1.0/1.1/1.2/1.3
schemas, project/corpus records and exchange contracts are preserved; `main` (`11e605b`),
`development/1.2.0` (`cf546be`) and `development/1.3.0` (`f4dfb36`) are untouched.

## Architecture capability registry

`src/development/DevelopmentCapabilities.{h,cpp}` defines `X64`, `IA32`, `AARCH64` and `RISCV64`
independently for static format inspection, executable/artifact validation, compiler discovery,
build-backend support/readiness, emulator discovery, matching trusted firmware, runnable virtual
platform, recorded completed builds and recorded passed validations. Discovery is read-only bounded
executable/version probing; a discovered compiler/emulator is never treated as successful build or
runtime verification. Capability JSON (`firmwarescope.dev.architecture-capability.v1`) and virtual
platform JSON (`firmwarescope.dev.virtual-platform.v1`) expose explicit missing prerequisites and
limitations. Local host inventory: X64 has MinGW compiler + QEMU/OVMF tools; IA32, AArch64 and RISC-V
are statically recognized for inspection but their cross-compilers/emulators/matching trusted
firmware are unavailable locally (recorded honestly, not simulated).

Backend/architecture compatibility is explicit: `trusted_local_freestanding_uefi` supports X64 only;
`registered_edk2_tree` structurally supports X64/IA32/AARCH64/RISCV64 but remains unavailable until
a real registered EDK II tree/BaseTools/tool set is validated. `DevelopmentEdk2Readiness` reports
source presence/validity, BaseTools directory/built state, wrapper execution, required tools
presence/executability, environment compatibility, project configuration availability and verified
build state separately; directory presence never implies operational readiness.

## Upstream EDK II controlled backend

`DevelopmentBuild` preserves the freestanding X64 backend unchanged and enables the controlled
upstream path only when the selected structured profile uses `registered_edk2_tree`, the workspace is
explicitly authorized, a registered trusted toolchain validates for the EDK II backend and readiness
is verified (source tree/BaseTools/wrapper/tools). It stages a bounded source snapshot, invokes the
registered EDK II BaseTools wrapper with fixed arguments (`-a <arch> -t GCC5 -p <platform.dsc> -b
<DEBUG|RELEASE> -n <jobs> -y <log>`) through the bounded shell-free process runner in an owned build
directory, never modifies the external source tree, captures bounded output/diagnostics, validates
the produced PE/COFF architecture and records a manifest/provenance. If prerequisites are missing it
returns explicit `preflight_edk2_unavailable` diagnostics and an honest failed state; it never
substitutes freestanding output. No real upstream EDK II build is claimed on this host because no
local verified EDK II tree/`nasm`/`iasl`/BaseTools prerequisites exist. Fixture tests only validate
the honest unavailable integration boundary and profile compatibility.

Build manifests add `manifestVersion: 2`, `architecture`, `backendIdentity`, reproducibility
conditions, bounded cache identity/cache key and environment metadata while preserving schema
`firmwarescope.dev.build-manifest.v1` and existing fields. Existing 1.3 profiles parse unchanged;
architecture-qualified profiles accept recognized architectures and rejected backend/architecture
combinations with explicit diagnostics.

## Build and validation matrices

`src/development/DevelopmentMatrix.{h,cpp}` adds persistent build/validation matrices in
Development SQLite schema v3 (transactional v1/v2→v3 additive migration, rollback/future rejection;
existing rows preserved). Build matrix plan classifies each explicit item as ready, unavailable or
unsupported using profile/toolchain/architecture/backend preflight and never executes unsupported
items. Execution uses bounded concurrency (1–4) with per-item progress/cancel/failure isolation,
exports deterministic JSON/Markdown, stores per-item diagnostics/build/artifact references, and
implements safe cache reuse requiring exact project/source/architecture/backend/profile/toolchain
identity plus revalidated artifact hash; cache hits are labelled separately and never treated as
independently executed builds. Validation matrices preflight completed builds, trusted virtual
platform/firmware, artifact architecture and validation profile compatibility; unsupported or
unavailable combinations remain explicit and are never classified as validated. Running validation
matrices executes only ready compatible isolated QEMU/OVMF items and records per-item validation
ids/states; comparison reports bounded static metadata/provenance or virtual observations with
explicit non-equivalence limitations. Matrix/campaign records integrate with metadata-only corpus
(`development_build_matrix`, `development_validation_matrix`) and research case evidence kinds
`development_build_matrix` / `development_validation_matrix`.

## Virtual platform registry and isolation

`DevelopmentCapabilities` exposes architecture-qualified virtual platforms: `x86_64_q35_ovmf`
(runnable when trusted system OVMF code/vars + QEMU q35/tcg are present), `ia32_q35_ovmf`,
`aarch64_virt_qemu_efi`, `riscv64_virt_edk2` (reported unavailable unless their explicitly trusted
local emulator and matching reference firmware exist). Existing x86-64 isolated laboratory remains
the only verified runner integration on this host; unavailable platforms are never presented as
runnable. Validation profiles gain `architecture` and `platformId` fields with defaults preserving
old X64 profiles; preflight rejects build/profile architecture mismatch, unknown platforms,
unavailable firmware/emulator and unsupported runner architectures before QEMU starts. Validation
results record architecture/platform identity.

Isolation is preserved: non-root, no guest network, no host sharing, no USB/physical passthrough,
no raw devices/host EFI variable access, read-only firmware/application input, private mutable owned
workspace state, bounded execution/cleanup and explicit trust. Unix QMP socket path limits (~107
bytes) are handled by a tiny single-use short socket directory automatically removed after the
experiment (explicit override also cleaned by `qScopeGuard`); experiment logs/artifacts stay in the
owned project-local workspace `.v` and are never mistaken for original input bytes. Ownership:
source inspection refuses `.firmwareScope`, `.fsv`, `.v` internal paths.

## Native QML workspaces

`qml/pages/ArchitecturePage.qml` (Architecture Explorer + Toolchain Manager) shows independent
architecture capability cards, backend states, registered toolchains with validate/register actions,
EDK II readiness diagnostics and virtual platform/firmware cards with missing prerequisites and
isolation notes. `qml/pages/BuildMatrixPage.qml` provides explicit selection JSON, preflight
summary, Plan/Run/cancel, bounded concurrency/cache controls, persistent history, per-item states,
artifact/build navigation, validation matrix planning/execution and comparative evidence tables.
`DevelopmentPage`, `LabPage` (architecture-qualified virtual platform summary), Assistant page
(`architecture` scope) and Main navigation are integrated; screenshots cover architecture and matrix
tabs. All new user-visible strings use Qt translation facilities; Romanian catalog extended to
**8,909 complete messages, 0 unfinished** (placeholders/newlines preserved, machine-assisted; native
review pending).

## CLI

New `firmwareScope dev` commands (preserving prior commands/exit codes):
`dev arch list [--workspace DIR] --json`, `dev platform list [--workspace DIR] --json`,
`dev toolchain inspect` now includes `edk2Readiness`, `dev matrix plan|run|show|list|compare`,
`dev validation-matrix plan|run|show|list|compare`, `dev validation-profile create` supports
`--architecture` and `--platform`; corpus indexing counts build/validation matrices.
`tools/run_development_acceptance.py` exercises architecture/platform discovery, planned/run/cache/
compared build matrices with unavailable upstream AArch64 + unsupported combinations, validation
matrix passed + unsupported AArch64, corpus indexing and real validation; `--output FILE` preserves
final JSON evidence, `--keep-temp` explicitly retains owned scratch for debugging.

## Temporary workspace lifecycle (confirmed defects corrected)

`tools/fs_scratch.py` provides deterministic owned scratch lifecycle: default base is disk-backed
project-local `.artifacts/scratch` (override `FIRMWARESCOPE_SCRATCH_DIR`), unique per-run directory
with JSON owner marker (campaign, random owner token, PID, `/proc` process start ticks, host boot
ID, path, retain flag). Cleanup removes only that verified owner-marked directory; failures raise
and are reported (never silently ignored); nested/shared destruction never occurs. Cleanup occurs
on normal completion, handled failure/timeout, and SIGINT/SIGTERM; SIGKILL/host crash stale recovery
uses PID + start ticks + boot ID (never PID existence alone) and skips active concurrent runs,
explicitly retained debug dirs and unmarked/tampered dirs, reporting errors. Explicit retention is
`--keep-temp` / `FIRMWARESCOPE_KEEP_TEMP=1`; final evidence/report/archive outputs are copied
explicitly to persistent artifact paths before cleanup.

Affected tooling integrated: `run_real_qemu_acceptance.py`, `run_development_acceptance.py`,
`run_fault_injection_qualification.py`, `smoke_packaged_app.py`, `run_native_screenshot_campaign.py`,
`check_reproducible_archives.sh`, `check_reproducible_builds.sh` (shell marker/recovery/trap and
optional `FIRMWARESCOPE_REPRO_EVIDENCE_DIR` preservation of final archive/log); `tst_gui.cpp` uses
project-local owned `GuiScratch` work/runtime dirs with marker, stale recovery and cleanup checks;
`run_qualification_endurance.py` no longer deletes broad workspace prefixes from another process
(acceptance owns cleanup; records lifecycle state). Regression tests `tests/unit/test_fs_scratch.py`
(CTest `packaging:temp-lifecycle`) cover success, failure, timeout, SIGTERM cancellation, concurrent
active isolation, stale recovery/PID reuse/boot change, retention, cleanup failure reporting, CLI
recovery and actual acceptance-script failure/retention cleanup.

## Honest limitations and external gates

- Local upstream EDK II project build acceptance is **unavailable/pending**: no verified local EDK II
  source tree, `nasm`, `iasl` or built BaseTools; implemented backend/preflight is tested honestly
  but real upstream builds are not claimed.
- Local IA32/AArch64/RISC-V cross-compilers, emulators and matching trusted firmware are unavailable;
  those architectures remain static-inspection-capable only and no runtime execution is claimed.
- Virtual observations are bounded QEMU/OVMF software-emulation evidence, not physical hardware,
  multi-host or semantic-equivalence proof; timings are single-host virtual measurements.
- Fuzz RSS/throughput measurements use ASan/UBSan allocator instrumentation; reducing quarantine
  changes memory/throughput and is not proof of a leak or absence of resource limits.
- Real Ghidra Java 25 acceptance (host Java 17), ASUS revision 303, unavailable differential tools,
  native Romanian linguistic review, physical desktop/accessibility/HiDPI acceptance, project
  license, production signing and public distribution remain open external/owner gates.
