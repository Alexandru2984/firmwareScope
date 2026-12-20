# Virtual UEFI Research Laboratory (0.8.0)

## 1.0.0-rc.3 verification

Laboratory trust/isolation restrictions are unchanged. rc.3 real acceptance re-ran trusted
OVMF/QEMU reference and instrumented runs, campaign regression and timeout cleanup before/after
the paced standard endurance phase, and exported a real `virtual_laboratory_observation` that was
validated/imported/deduplicated by HardwareScope 0.10.0 with digest parity. The formal legacy
conversion of a real laboratory observation was validated in both implementations with digest
parity. No KVM/other architecture/guest-network/USB/passthrough/host-share/proprietary firmware
execution or physical flashing was introduced. See `docs/qualification-rc3.md`.

## 1.0.0-rc.2 verification

Laboratory trust/isolation restrictions are unchanged. rc.2 real acceptance re-ran the isolated QEMU 10.2.1 TCG + trusted OVMF/owner lab-app workflow (before/after endurance qualification) and used a real completed experiment result in bidirectional HardwareScope 0.10.0 metadata acceptance (`virtual_laboratory_observation`). See `docs/endurance-rc2.md`, `docs/hardwarescope-integration-rc2.md` and `docs/checkpoint.md`. No KVM/other architecture/guest-network/USB/passthrough/host-share/proprietary firmware execution or physical flashing was tested or introduced.

## 1.0.0-rc.1 verification

Laboratory trust/isolation restrictions are unchanged. Candidate Release acceptance re-verified QEMU 10.2.1 TCG, trusted OVMF/system + owner apps, reference/instrumented experiments, campaign/cache/regression, explicit trust block/allow and timeout cleanup. No KVM/other architecture/guest-network/USB/passthrough/host-share/proprietary firmware execution or physical flashing was tested or introduced.

> **0.9.0 extension:** isolated experiment campaigns orchestrate repeated validated profiles/variants with bounded concurrency, resource budgets, deterministic cache reuse, interruption reconciliation and conservative regression matrices; see `docs/experiment-campaigns.md` and CLI `campaign ...`/Laboratory *Campaigns* tab. The 0.8.0 isolation/trust model below is unchanged. Real 0.9.0 Release acceptance added campaign creation/run (3 experiments: 2 executed + 1 cached, regression classification), explicit trust and timeout checks to `tools/run_real_qemu_acceptance.py`.

FirmwareScope 0.8.0 adds an optional, offline virtual UEFI research laboratory on the verified 0.7.0 baseline (`298bacf`). It combines the existing static parsers and research corpus with managed QEMU/OVMF discovery, owner-authored UEFI laboratory applications, isolated QMP-monitored virtual-machine sessions, isolated virtual NVRAM inspection, guest-reported ACPI/SMBIOS/memory-map observations, static-to-runtime correlation, reproducible experiment comparison and metadata-only research dossiers.

The laboratory **never executes proprietary or untrusted firmware**, performs no physical flashing, uses no physical device passthrough, no guest networking, no host filesystem sharing, no host EFI variable access and no privileged QEMU execution. Existing static analysis remains fully usable when QEMU, OVMF or EDK II are absent.

## Architecture and files

| Component | Files | Responsibility |
| --- | --- | --- |
| Shared utilities | `src/lab/LabCommon.{h,cpp}` | Bounded regular-file reads/hashes, atomic no-clobber writers, safe identifiers, JSON validation, translation helper `trLab`. |
| Managed tool discovery | `src/lab/LabTooling.{h,cpp}` | QEMU version/accelerators/machines/CPUs/devices/QMP/seccomp probes; OVMF catalog with path/hash/provenance/trust classes and static format validation; EDK II toolchain discovery; EDK II source tree inspection/registration. |
| Evidence parsers | `src/lab/LabEvidence.{h,cpp}` | Serial/QMP trace parsing, memory-map validation, SMBIOS/ACPI observation parsing, EDK II variable-store parser and diff, static firmware observation, static-to-runtime correlation, experiment comparison, HardwareScope observation export, laboratory dossier export/validation and corpus indexing helpers. |
| Virtual machine | `src/lab/LabVirtualMachine.{h,cpp}` | Experiment profile validation/serialization, bounded QMP client with command whitelist, deterministic FAT16 ESP image usage, isolated experiment directory setup, QMP/serial capture, lifecycle controls/timeouts/cleanup, NVRAM before/after comparison, workspace orphan recovery. |
| Builds/fixtures | `src/lab/LabEdk2.{h,cpp}`, `lab/uefi/*` | Deterministic FAT16 image writer; owner-authored UEFI application builds from bundled sources through validated freestanding MinGW-w64 toolchain; reference vs source-level instrumented variants; EDK II OVMF build workflow; build manifests/comparison; workspace artifact trust verification. |
| CLI | `src/cli/LabCli.{h,cpp}` | All `lab ...` commands, structured JSON, clear exit statuses. |
| GUI | `src/app/LabController.cpp`, `qml/pages/LabPage.qml` | Native Qt laboratory workspace: tools/OVMF/sources/builds, experiment profiles/live console/timeline/QMP controls, observations/NVRAM/ACPI/SMBIOS/memory, comparison/correlation/dossiers/corpus indexing. |
| Tests | `tests/unit/test_lab.cpp`, `tests/unit/test_ai.cpp`, `tests/qt/tst_gui.cpp`, `tools/run_real_qemu_acceptance.py` | Synthetic/unit coverage, GUI offscreen workflow, real isolated QEMU/OVMF acceptance. |

The knowledge graph extension is in `src/research/ResearchGraph.cpp` (`lab_experiment`, `lab_application`, `lab_marker`, `lab_acpi_observation`, `lab_smbios_observation`, `lab_nvram_change`, `lab_memory_region`, `lab_qmp_event` nodes with explicit evidence classes). Corpus schema was additively migrated v1→v2 with a `lab_records` table; existing v1 corpora open and migrate automatically on an explicit `open`, and all original tables/behavior remain unchanged.

## Managed QEMU and OVMF

- `discoverLabQemu()` validates an explicit path or PATH `qemu-system-x86_64`, records version, supported accelerators, machine types, CPU models, device names and QMP availability by running only documented `--version`, `-accel help`, `-machine help`, `-cpu help`, `-device help`, `-help` and sandbox probe commands with timeouts. No KVM assumption is made: default acceleration is software emulation (`tcg`); `kvm` requires an explicit profile and `/dev/kvm`.
- `discoverLabOvmf()` scans standard distro OVMF paths and optional user directories, validates size/`_FVH`/format structure, computes SHA-256, records package provenance where readable, and classifies artifacts as `trusted_system_ovmf`, `trusted_local_build`, `trusted_user_supplied`, `known_lab_fixture` or `unverified`. An arbitrary file named `OVMF_CODE.fd` remains unverified and is never executed. Capsules/vendor containers are rejected by static format detection.
- Trust rules at execution: system OVMF must come from a standard system-owned path; locally built OVMF requires a workspace build manifest matching canonical path, SHA-256 and artifact kind; user-supplied OVMF requires a non-empty trust reason **and** explicit runtime acknowledgement (`--trust-user-firmware --trust-firmware REASON` / GUI trust confirmation) recorded in the experiment manifest. An imported profile alone is not authorization.
- System OVMF validated locally (Ubuntu package `ovmf 2025.11-3ubuntu7.4`): `OVMF_CODE_4M.fd` SHA-256 `0d362a7daf354c9b16cf6b257f6853a3e4e10b274de414060652b33d4e8f3730`, `OVMF_VARS_4M.fd` SHA-256 `5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e`. Originals are never modified; each experiment receives read-only code and a private writable copy of the variable template.

## Isolation model

Every experiment gets a unique `workspace/experiments/exp-.../` directory (0700) with copies of firmware code (0444), variable store (0600), a read-only deterministic FAT16 ESP image (0444), serial log, QEMU stdout/stderr, QMP Unix socket, PID file, effective configuration and result manifest.

Generated QEMU argument vector (never a shell):

```
qemu-system-x86_64 -machine <machine>,accel=<tcg|kvm> -cpu <validated> -smp N -m M
  -display none -nodefaults -no-user-config -no-reboot -monitor none -parallel none -nic none
  -drive if=pflash,format=raw,unit=0,readonly=on,file=<code copy>
  -drive if=pflash,format=raw,unit=1,format=raw,file=<vars copy>
  -drive if=none,id=labesp,format=raw,readonly=on,file=<FAT ESP>
  -device virtio-blk-pci,drive=labesp
  -chardev file,id=labserial,path=<serial.log> -serial chardev:labserial
  -qmp unix:<qmp.sock>,server=on,wait=off -pidfile <qemu.pid> -name fslab-<id>
  [-sandbox on,obsolete=deny,spawn=deny,resourcecontrol=deny]
```

- No network device (`-nic none`, `-nodefaults`), no USB emulation, no host block device, no filesystem sharing (`9p`/virtiofs/vvfat absent — virtual media is an independently generated FAT16 image), no host firmware access, no display window (optional `virtual_vga` only adds an unconnected device), no passthrough devices.
- QEMU process environment is replaced with a minimal `PATH` and per-experiment `HOME`/`XDG_*`/`TMPDIR` under the work directory; credentials are not inherited.
- QEMU is refused if FirmwareScope is run as root. Seccomp sandbox flags are applied when the detected QEMU accepts them and recorded in the effective configuration/warnings otherwise.
- Only the exact QProcess child is terminated; `recoverLabWorkspace()` / `lab recover` clears stale PID files and only signals a live PID after verifying `/proc/<pid>/cmdline` is a `qemu-system-x86_64` process with an experiment path inside that workspace. Unrelated processes are skipped and reported.
- Virtualization is **not** presented as an absolute security boundary. The combination of trusted-artifact policy, argument construction, read-only copies/media, minimal environment, private directories, optional seccomp and verified cleanup is the laboratory boundary.

## UEFI laboratory fixtures and instrumentation

`lab/uefi/` contains original owner-authored sources based on documented UEFI interfaces:

- `efi_min.h`: minimal documented UEFI table/protocol definitions and bounded ASCII console output (no libc, no execution of guest output).
- `lab_hello.c`: deterministic `FSLAB:APP:START:hello`, `FSLAB:EVENT:LAB_PROBE:hello`, `FSLAB:DONE:0`.
- `lab_observer.c`: system table info, protocol availability (`LOADED_IMAGE`, `SERIAL_IO`, simple text output), UEFI memory map, ACPI XSDT/RSDT and table headers with checksum validation, SMBIOS entry/structures and strings, controlled `LAB_PROBE` event and `FSLAB:DONE:0`. It reads only bounded documented tables; it never writes NVRAM, changes boot policy, touches physical hardware or performs persistence/stealth operations.
- `instrumentation/phase_markers.h`: separate source-level instrumentation overlay defining `LAB_PHASE(name)`. Building the observer with `-DLAB_INSTRUMENTED=1` produces `lab-observer-instrumented` with `FSLAB:PHASE:entry|protocols|memory_map|acpi|smbios|done`; the reference build omits these markers. Build manifests record source digest, variant, instrumentation description and artifact hashes. The reference and instrumented binaries are distinct (`3df412ce…` vs `dbc07ac6…` on the validated build).

`lab build --kind lab-app --workspace DIR --variant reference|instrumented` stages bundled sources into the workspace, compiles/links with `x86_64-w64-mingw32-gcc`/`x86_64-w64-mingw32-ld` (freestanding, PE32+ EFI subsystem 10), validates the PE EFI format and writes `builds/<id>/artifact-manifest.json` plus bounded build log. Repeated equivalent reference builds produced byte-identical observer hashes in local validation and `lab build-compare` confirmed equivalence.

## EDK II source/build workflow

`lab source register` validates a local EDK II source tree (`MdePkg`, `OvmfPkg`, `BaseTools`, `edksetup.sh`), records Git repository/commit/dirty/submodule state (or a concrete supplied revision for non-Git snapshots), and stores it under `<workspace>/sources/`. `lab build --kind ovmf --source DIR --profile debug|release [--build-shell]` requires a complete local toolchain (gcc, g++, make, python3, nasm, iasl) and prebuilt EDK II BaseTools in the registered/authorized tree, then runs a bounded, argument-validated `build` invocation for `OvmfPkg/OvmfPkgX64.dsc` with network features disabled by default, copies produced `OVMF_CODE.fd`/`OVMF_VARS.fd` (and `Shell.efi` if built) into the workspace and records hashes, source metadata, tool versions and log. FirmwareScope never downloads sources/tools, never applies arbitrary firmware-supplied build scripts, and does not force reproducibility by modifying binaries; `lab build-compare` measures hashes and metadata differences.

Local validation used an out-of-repository EDK II master snapshot under `/tmp/opencode/edk2-full` with local submodule populations (Brotli, MipiSysT, OpenSSL 3.5, mbedTLS, libspdm). BaseTools were built locally after compatibility fixes; GCC 15 also required `-Wno-error=maybe-uninitialized -Wno-error=dangling-pointer` for upstream TDX/BaseTools warnings in the external tools lane (FirmwareScope did not modify binaries or patch the contract). With the external source tree prepared, FirmwareScope's own workflow ran the argument-validated DEBUG GCCNOLTO build with networking disabled and `BUILD_SHELL=TRUE` in **52.6 s**, producing and manifesting three artifacts copied into the workspace:
- `OVMF_CODE.fd` 3,653,632 bytes SHA-256 `8df78408d1741616f9fbbded02893f91466afdb9a73e02aa1f547a1019b3b880`;
- `OVMF_VARS.fd` 540,672 bytes SHA-256 `5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e`;
- `Shell.efi` 1,007,616 bytes SHA-256 `fb7fe1e6bf01cf861ffa3ef2b00c834389ea5e04f7e90d54c7b8f69694df558a`.
The registered non-Git source revision is resolved into the build manifest (`sourceCommit=local-validation-edk2-master-20261219`, `sourceTreeState=non_git_tree`). Two further consecutive runs against the registered revision completed in 97.3 s and 97.9 s and produced identical hashes and identical recorded source/toolchain/profile metadata (`lab build-compare`: `allArtifactHashesEqual=true`, `OVMF_CODE.fd`/`OVMF_VARS.fd`/`Shell.efi` in `artifactsSame`, no differences). An isolated direct-EFI run against these workspace-built `trusted_local_build` artifacts completed in 2,175 ms (80 memory descriptors, 5 checksum-valid ACPI tables, 8 SMBIOS structures, 0→16 NVRAM additions, `FSLAB:DONE:0`). A profile with `entryMode=shell_lab_app` and the manifest-trusted `Shell.efi` booted the fixed `STARTUP.NSH` from the generated FAT16 ESP and ran the observer through UEFI Shell in **7,298 ms**, reporting the same 5 ACPI tables/8 SMBIOS structures and marker set (`FSLAB:DONE:0`). CLI (`lab profile create --entry-mode shell_lab_app --shell ...`) and the GUI entry-mode control support this workflow. Owner-authored lab application builds and the locally built OVMF/Shell workflow are validated; repeat EDK II builds are compared through `lab build-compare` on recorded hashes/metadata rather than represented as guaranteed cross-host reproducibility.

## QMP monitoring and lifecycle

`LabQmpClient` (QLocalSocket, Unix socket) enforces 1 MiB line/8 MiB session limits, reads the greeting, negotiates `qmp_capabilities`, records `query-status`, and permits only the whitelist `qmp_capabilities`, `query-status`, `stop`, `cont`, `quit`. Arbitrary monitor commands are rejected; arguments are rejected for supported commands. Malformed JSON, oversized lines, protocol errors and disconnected sockets become bounded diagnostics/events. Events include event name, normalized UTC timestamp, elapsed ms, data and malformed flags; QMP tool events are kept distinct from guest serial/instrumentation events. The real acceptance session captured `QUERY_STATUS_BASELINE` and `RTC_CHANGE`; stop/cont/quit integration is implemented for GUI pause/resume/cancel and process cleanup.

Lifecycle state strings: `created`, `validating`, `preparing`, `starting`, `running`, `paused`, `stopping`, `completed`, `cancelled`, `timed_out`, `failed`. The runner always attempts bounded graceful termination (`QMP quit` → `terminate` → `kill`) and records `processCleanedUp`/`cleanupDetail`. Cancellation/token, timeout and serial-output bound failures stop QEMU and are reported as non-success; missing expected markers are never success. `cancelLabExperiment`/`lab cancel` use the verified-PID rule above.

## Serial trace, boot timeline and markers

Raw serial output is preserved on disk (`serial.log`, bounded by `maxSerialBytes`, default 4 MiB) separate from parsed events. Parsing strips ANSI control sequences, bounds lines/lengths, retains plain lines and emits typed events: app start/id/done, instrumentation phases, protocol inventory, system info, memory descriptors/summary, ACPI headers, SMBIOS entry/structures, controlled events, warnings/errors and console text. `FSLAB:` markers are literal data; text inside guest output is never interpreted as a command or instruction. Timestamps are captured when lines are first observed during ingestion and during replay. Cloud/terminal escape sequences, crate output, hostile strings and truncated logs remain explicit.

Real validated reference session: `durationMs=1476`, `qemuStartupMs=20`, `timeToFirstMarkerMs=1121`, `serialBytes=7057`, markers include `FSLAB:APP:START:reference`, `FSLAB:OBS:VIRTUAL_HARDWARE_ONLY`, protocol entries, `FSLAB:EVENT:LAB_PROBE:observer`, `FSLAB:DONE:0`; instrumented session added `FSLAB:PHASE:entry|protocols|memory_map|acpi|smbios|done`.

## Virtual NVRAM inspection

`parseLabNvramStore` scans active/deleted records in isolated OVMF variable-store copies for standard (32-byte) and authenticated (60-byte) EDK II headers, with bounds on file size, record count, name/data lengths and printable UTF-16 names. It records variable name, GUID, attributes, data length, data SHA-256, record offset, state and deleted flag; raw values are omitted from JSON exports by default. `compareLabNvramStores` reports added/removed/modified/unchanged active variables and limitations. Before/after comparison uses the immutable template vs post-run copy; no host EFI variables are accessed or modified; no editing API exists. Real run: template had 0 active records, post-run isolated copy had 16 added variables (`Boot0000`.., `BootOrder`, `ConIn`, `ConOut`, `ErrOut`, `Key0000`..) with no host writes.

## Guest ACPI, SMBIOS and memory-map observations

- **ACPI**: the trusted lab observer reads the UEFI configuration table RSDP → XSDT/RSDT and table headers, validating printable signatures and table checksums over bounded lengths. Host parsing stores signature, OEM ID/table ID, length, revision, checksum validity, reported address and provenance. Runtime headers are explicitly labelled guest-reported metadata; raw runtime tables are not dumped/embedded. Static capture uses the existing firmware parser plus `scanAcpiInFirmware` and existing ACPICA/AML pipeline when enabled. Real OVMF validation: static firmware scan found 1 derived SSDT; runtime guest observation reported `FACP(244)`, `APIC(120)`, `HPET(56)`, `MCFG(60)`, `WAET(40)`, all checksum-valid; correlation statuses explain `static_only` vs `runtime_only` (virtual firmware/QEMU generates or patches tables at runtime; no byte-identical assumption). ACPICA namespace disassembly remains available through the existing `acpi` command and static observation option.
- **SMBIOS**: observer parses SMBIOS entry point (`_SM3_` or `_SM_`) and bounded structures/strings. Real OVMF (2.8, 399-byte table) produced 8 structures: System Information (`QEMU`, `Standard PC (Q35 + ICH9, 2009)`, `pc-q35-10.2`), Enclosure, Processor, Physical Memory Array, Memory Device (`DIMM`), Mapped Address, Boot Information and BIOS Information (`Ubuntu`, `2025.11-3ubuntu7.4`). These are virtual guest metadata, never physical host hardware measurements; serial-like strings are not exported as host identifiers and live only in bounded observation text.
- **Memory map**: observer emits UEFI memory-map descriptors; parser validates page count/non-overflow and detects overlaps/malformed descriptors. Real reference run produced 116 descriptors, 0 overlaps, 0 malformed; it is a virtual guest address map and never implies host physical addresses. `memoryOverlapCount/malformedCount` are highlighted in UI and JSON.

## Experiment profiles, comparison and static-to-runtime correlation

Profiles (`firmwarescope.lab.experiment-profile.v1`) are validated JSON (no raw command fields): OVMF code/vars paths/hashes/trust class/provenance/trust reason, lab app path/hash/id, entry mode (`direct_efi` or constrained `shell_lab_app` with trusted shell artifact), machine, acceleration, CPU model/count, memory MiB, display, timeout, serial bound, expected `FSLAB:` markers, required capabilities, analysis options. Create/save/load/clone/validate commands and GUI form exist; imported profiles are validated and never auto-executed.

`compareLabExperiments` reports firmware/application identity changes, configuration/environmental differences separately, marker/phase additions/removals, bounded serial-line differences, QMP event counts, ACPI added/removed/changed/unchanged, SMBIOS differences, NVRAM diff, conclusions and explicit non-equivalence limitation. Real reference vs instrumented comparison: ACPI 5 unchanged/0 changed/0 added/0 removed, NVRAM post-run unchanged (16/16), phases added `entry,protocols,memory_map,acpi,smbios,done`, application SHA changed, serial lines differed, conclusion notes observed differences; equivalent observed output is never claimed as complete behavioral equivalence.

`correlateLabRuntimeEvidence` joins static firmware observations with a recorded experiment using explicit evidence classes: exact artifact identity edges for firmware/application SHA-256, direct observation edges for runtime markers/ACPI/SMBIOS/memory/instrumentation, individual/NVRAM observations, heuristic/plausible ACPI header correlation, runtime-only/static-only/mismatch explanations and limitations. It refuses exact identity when static/executed firmware hashes differ. Real reference correlation produced 35 evidence edges (exact firmware identity + runtime markers + ACPI/SMBIOS observations). The research knowledge graph includes these nodes/edges with `tool_output`, `observed_metadata` and instrumentation classes; static presence is never labelled as execution evidence.

## Research corpus, dossiers and HardwareScope interop

- `lab corpus index --corpus DIR --result FILE` (or `lab run --corpus DIR`) stores metadata-only `lab_records`: `lab_firmware`, `lab_app`, `experiment_result`, `serial_trace`, `qmp_events`, optional `instrumentation`, `acpi_observation`, `smbios_observation`, `nvram_diff`, `hardware_scope`; corpus query `--mode lab` searches records including metadata JSON. Corpus schema v1 migrates additively to v2; existing `corpus` commands and source files are preserved.
- `lab dossier export` embeds a `firmwarescope.research-dossier.v1` inside the existing `firmwarescope.investigation-bundle.v1` envelope and adds a validated `laboratoryObservation` (`firmwarescope.lab.laboratory-observation.v1`) extension containing experiment summaries, static observations, correlation, comparison, privacy flags and limitations. No firmware bytes, raw serial logs, private keys or host credentials are included. `lab dossier inspect` and `bundle inspect` validate the envelope/extension; tampering/forbidden keys/privacy-flag contradictions are rejected. Real acceptance dossier: 746,117 bytes, 2 experiments, validated, no private-key/firmware-code strings.
- `lab export --result FILE --output FILE` emits `firmwarescope.lab.hardware-scope-observation.v1` with separate `hostMeasurements` (process timing/counts), `virtualHardwareConfiguration` (configured virtual hardware), `guestObserved` (guest-reported virtual measurements), `nvramDiff`, `qmpEvents`, provenance and limitations. No network dependency on HardwareScope is introduced.

## CLI reference (laboratory)

```
firmwareScope lab tools [--qemu PATH] [--ovmf-dir DIR] [--source DIR] [--iasl PATH] [--json]
firmwareScope lab ovmf [--dir DIR] [--code FILE] [--vars FILE] [--trust-user-firmware --trust-firmware REASON] [--json]
firmwareScope lab toolchain [--source DIR] [--iasl PATH] [--json]
firmwareScope lab source register DIR --workspace WS [--repository URL] [--commit SHA] [--json]
firmwareScope lab source list --workspace WS [--json]
firmwareScope lab build --kind lab-app|ovmf --workspace WS [--variant reference|instrumented] [--source DIR]
                       [--profile debug|release] [--toolchain GCCNOLTO] [--build-shell] [--corpus DIR] [--output FILE] [--json]
firmwareScope lab build-compare LEFT_MANIFEST RIGHT_MANIFEST [--json]
firmwareScope lab profile create --workspace WS --name NAME [--id ID] [--code FILE] [--vars FILE]
                                 [--variant reference|instrumented] [--application FILE] [--machine q35]
                                 [--accel tcg] [--cpu qemu64] [--cpus N] [--memory-mib N] [--timeout-ms N]
                                 [--expected FSLAB:...]... [--trust-user-firmware --trust-firmware REASON]
                                 [--output FILE] [--json]
firmwareScope lab profile validate|show PROFILE.json [--json]
firmwareScope lab profile clone SRC DST [--name N] [--id ID] [--force] [--json]
firmwareScope lab run --workspace WS --profile FILE [--qemu PATH] [--trust-user-firmware --trust-firmware REASON]
                      [--corpus DIR] [--output FILE] [--force] [--json]
firmwareScope lab run --workspace WS --name ... (profile options) [--json]
firmwareScope lab status|recover --workspace WS [--experiment ID] [--detect-only] [--json]
firmwareScope lab cancel --workspace WS --experiment ID [--json]
firmwareScope lab logs|replay (--workspace WS --experiment ID | RESULT.json) [--raw] [--json]
firmwareScope lab observe|correlate --firmware FILE [--result FILE] [--iasl PATH] [--no-acpi-iasl] [--json]
firmwareScope lab export --result FILE --output FILE [--force] [--json]
firmwareScope lab compare LEFT_RESULT.json RIGHT_RESULT.json [--output FILE] [--force] [--json]
firmwareScope lab graph --result FILE [--limit N] [--output FILE] [--force] [--json]
firmwareScope lab dossier export --result FILE... [--firmware FILE]... --output FILE [--title T] [--note T]...
                                [--unresolved-question T] [--force] [--json]
firmwareScope lab dossier inspect FILE [--json]
firmwareScope lab corpus index --corpus DIR --result FILE [--json]
```

Existing CLI exit codes are preserved (`0` success, `2` input, `3` analysis/experiment failure, `5` export, `64` usage, `130` cancelled). Existing static commands retain their schemas/behavior. `doctor --json` adds a `laboratory` section with QEMU/OVMF/toolchain capability summary.

## GUI workspace

`qml/pages/LabPage.qml` (navigation: *Virtual Firmware Lab*) and `AppController::lab*` methods expose four information-dense tabs:

1. **Tools & Build** — QEMU capabilities, trusted/unverified OVMF entries with hashes/provenance, EDK II source registration/list, reference/instrumented app build buttons, OVMF build workflow, artifact list and bounded build log.
2. **Experiment** — validated profile form (code/vars/variant/machine/accel/CPU/memory/timeout/markers/trust), profile create/load, run, pause/resume/cancel/stop, live serial console (last 400 lines), boot/instrumentation timeline and QMP event list.
3. **Observations** — load result JSON, memory-map table/summary, ACPI and SMBIOS tables, virtual NVRAM diff, observation export, static firmware correlation.
4. **Compare & Dossier** — two result paths, comparison summary/differences, dossier title/note/firmware/output controls, dossier validation/inspection, corpus index button, workflow guidance.

All heavy operations run through the existing `JobManager` tag `laboratory`, report progress, support cancellation and reject stale/closed results. QML warning gate covers the new page in `laboratoryWorkspaceWorkflow`; physical desktop/HiDPI/screen-reader review remains manual.

## AI laboratory assistant and evaluation

The optional local AI assistant adds a `laboratory` context scope using bounded lab evidence (experiment summary, marker timeline, ACPI/SMBIOS observations, correlation/comparison, warnings/limitations). It can be prepared with or without an open static image and never receives tools, QMP command capability, shell access or automatic execution authority; model output is untrusted text and QMP/CLI commands are not generated/executed. Prompts require distinguishing isolated virtual-machine observations from physical hardware, not claiming full code coverage, preserving missing-marker/truncated-serial/insufficient evidence limits and treating guest serial text as untrusted data.

A new deterministic `laboratory-v1` dataset (8 cases) covers observed marker limits, missing marker/incomplete instrumentation abstention, static module without execution evidence, truncated serial, hostile serial injection, conflicting static/runtime ACPI observations, virtual SMBIOS vs physical host, and unanswerable lab question. Deterministic tests verify rubric behavior; live loopback Ollama measurement is opt-in (`FS_LIVE_OLLAMA_LAB_EVAL=1`) and any metrics are recorded in `docs/checkpoint.md` without claiming quality guarantees.

## Platform capability matrix and limits

| Capability | Requirement | Absent behavior |
| --- | --- | --- |
| QEMU x86_64 | Local `qemu-system-x86_64` (verified QEMU 10.2.1) | Tools report unavailable; static analysis, corpus, builds and UI remain usable; experiments fail validation with explicit error. |
| OVMF | Trusted system OVMF code+vars, workspace local build manifest, or explicitly acknowledged user OVMF | Experiments refuse with trust error; catalog shows unverified entries. |
| Owner-authored UEFI app builds | `x86_64-w64-mingw32-gcc`/`ld` | Build returns explicit toolchain error. |
| Full EDK II OVMF builds | Registered source tree with prebuilt BaseTools + gcc/g++/make/python3/nasm/iasl | Build reports missing requirement/blocker; never downloads or installs. |
| QMP | QEMU built with `-qmp` (verified yes; sandbox supported) | Profile validation fails when QMP unavailable; seccomp warning recorded if unsupported. |
| Shell workflow | Trusted Shell.efi from built OVMF/workspace manifest | Only `direct_efi` mode usable; `shell_lab_app` requires registered shell artifact. |
| Optional lab AI | User-configured loopback model | All lab functionality remains available; context preparation works, send reports configuration error. |

Security/verification boundaries: no in-VM Secure Boot authenticated-variable enrollment/policy harness is implemented; existing explicit-anchor OpenSSL verification/security inventory remains the supported cryptographic evidence path, and virtual signature acceptance/rejection tests under a configured disposable Secure Boot policy remain future work. Instrumented source changes apply to the owner-authored lab application; full OVMF instrumentation overlay/build validation is not claimed. Physical hardware behavior, proprietary firmware behavior, physical boot order, Secure Boot/TPM state and hardware vulnerability applicability are never inferred from virtual experiments.
