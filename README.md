# FirmwareScope 0.8.0

**Native, offline, read-only firmware analysis and comparative forensics research studio** built with C++23, Qt 6, Qt Quick/QML and CMake.

FirmwareScope inspects hostile firmware and binary images without flashing, patching, mounting, executing or uploading them. 0.8.0 extends the verified 0.7.0 research workbench (`298bacf`) into a managed **virtual UEFI research laboratory**: local QEMU/OVMF/EDK II/UEFI Shell discovery and trust validation, owner-authored UEFI laboratory applications and source instrumentation, isolated QMP-monitored virtual experiments, serial/QMP/ACPI/SMBIOS/memory-map observations, isolated virtual NVRAM diffing, static-to-runtime evidence correlation, reproducible local firmware/app build records, metadata-only experiment dossiers and corpus integration, a new QML *Virtual Firmware Lab* workspace, CLI `lab ...` automation and laboratory AI evaluation.

> FirmwareScope is not a security certification tool. It never flashes hardware, accesses raw devices/`/dev/mem`/host EFI variables, executes proprietary or untrusted firmware, mounts/extracts unsafe content or silently overwrites files. Virtual experiments only run trusted open-source OVMF and owner-authored workspace-built lab fixtures inside a fixed, non-networked, non-passthrough isolated QEMU invocation. Virtualization is not an absolute security boundary. See [docs/virtual-uefi-laboratory.md](docs/virtual-uefi-laboratory.md), [docs/limitations.md](docs/limitations.md) and [docs/security-model.md](docs/security-model.md).

## 0.8.0 implemented capabilities

| Area | Implemented in 0.8.0 | Honest boundaries |
| --- | --- | --- |
| Managed tooling and trust | `discoverLabQemu` version/accelerator/machine/CPU/device/QMP/seccomp probes; `discoverLabOvmf` catalog with SHA-256/provenance/static format validation and trust classes; `discoverLabToolchain`/`lab source register|list`; workspace build-manifest trust for local OVMF/Shell/app artifacts | System OVMF auto-trusted from standard distro paths; copied/user OVMF requires explicit run-time `--trust-user-firmware --trust-firmware REASON`; imported profiles alone never authorize commands; QEMU refuses root; Linux/x86_64 only |
| Isolated virtual machine | Validated profiles (`firmwarescope.lab.experiment-profile.v1`), exact shell-free QEMU argv (`q35`/`tcg`, `-nodefaults`, no network/USB/host-sharing/passthrough/display, read-only code/ESP copies, private variable copy, minimal env, optional seccomp), bounded QMP client with 5-command whitelist, serial capture, timeout/cancel/terminate/kill cleanup, verified-PID cancel, orphan recovery | TCG only locally validated; no KVM/other arch/graphics/network/USB; virtualization is not a certified hypervisor isolation proof; missing marker/timeout/serial overflow never success |
| Observations and correlation | ANSI-bounded serial trace/markers/phases, E820/UEFI memory-map validation, guest ACPI header/checksum observations, SMBIOS entry/structures/strings, standard+authenticated EDK II NVRAM parser/diff (values omitted by default), static OVMF observation via existing parser/ACPI/AML, static-to-runtime correlation with exact/direct/static-only/runtime-only classes, experiment comparison | Guest observations are virtual/QEMU metadata, never physical host hardware; static vs runtime ACPI may legitimately differ (real OVMF: 1 derived static SSDT vs 5 runtime tables, 0 matches); absence of a marker is not proof of non-execution |
| Builds, instrumentation and Shell | Bundled original `lab/uefi` observer/hello sources; freestanding validated MinGW-w64 PE32+ EFI builds; source-level `LAB_INSTRUMENTED` phase markers; deterministic FAT16 ESP builder; build manifests and `build-compare`; registered EDK II OVMF/Shell build runner (`OvmfPkgX64.dsc`, network features disabled, validated args, workspace artifacts); direct-EFI and manifest-trusted `shell_lab_app` workflows | No vendor binaries or full EDK II tree committed; local OVMF build requires user-prepared external source/BaseTools/toolchain and GCC 15 workaround in that external tree; full-OVMF instrumentation overlay not claimed; Secure Boot signed-policy acceptance/rejection harness not implemented |
| Dossiers, corpus and graph | Metadata-only laboratory dossier in existing `firmwarescope.investigation-bundle.v1` envelope with validated `laboratoryObservation` extension/privacy flags/no-clobber writes; corpus schema v1→v2 additive migration with `lab_records` and query mode `lab`; research-graph lab nodes/edges/provenance; HardwareScope-ready observation export | Structural validation is not authenticity; no firmware bytes/raw serial/private keys/host credentials; existing v1 corpora auto-migrate on open; no encryption/signatures |
| Laboratory GUI/CLI/AI | CLI `lab tools|ovmf|toolchain|source|build|build-compare|profile|run|status|cancel|recover|logs|replay|observe|correlate|export|compare|graph|dossier|corpus`; `doctor --json` laboratory capabilities; QML *Virtual Firmware Lab* 4-tab workspace with background jobs/stale rejection and direct/shell entry modes; assistant `laboratory` scope and separate 8-case `laboratory-v1` evaluation dataset | Physical desktop/HiDPI/screen-reader review remains manual; `laboratory-v1` rubric is deterministic phrase/citation heuristics (live Ollama `gemma3:4b`: 8/8 citation, 7/8 factual, 0 unsupported, 1/2 abstention match) not semantic entailment; `llama-server` absent/mock-only |
| Existing 0.7.0 capabilities (preserved) | Persistent metadata-only research corpus (`corpus.sqlite`, schema v2 after additive lab extension), executable/function similarity, lineage, filesystem/SBOM evolution, source provenance, queries/graph/dossiers, Research workspace, `corpus-v1` AI evaluation; all earlier 0.6/0.5/0.4/0.3 capabilities, project schema v4, exit codes and offline/read-only boundaries unchanged | See historical 0.7.0 sections in [docs/checkpoint.md](docs/checkpoint.md) and [docs/limitations.md](docs/limitations.md) |
| Localization | Romanian catalog expanded to **5,380 messages complete (0 unfinished)** including new `Laboratory`/`AppController` helper and QML strings; placeholder/newline/source-coverage gate passes; `.qm` compiled | Machine-assisted/drafted translations require native-speaker review |

## Build and test

```sh
cmake --preset debug
cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure

cmake --preset release
cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure

./build/release/firmwareScope doctor --json
```

Required dependencies are unchanged: Qt 6.4+ (Core/Gui/Sql/Network, plus Widgets/Qml/Quick/Concurrent for GUI), Capstone, liblzma, zlib, zstd and OpenSSL 3 `libcrypto` development files. Optional laboratory tools are discovered locally and never downloaded/installed: `qemu-system-x86_64` (validated QEMU 10.2.1), system OVMF (`ovmf`, validated 2025.11), `x86_64-w64-mingw32-gcc`/`ld` for owner-authored lab applications, and a user-prepared EDK II source tree/toolchain for full OVMF/Shell builds. CI installs `qemu-system-x86 ovmf gcc-mingw-w64-x86-64`. A project-local dependency prefix can be passed with `FIRMWARESCOPE_DEPENDENCY_PREFIX`, `CMAKE_PREFIX_PATH` and `QT_ADDITIONAL_PACKAGES_PREFIX_PATH`; see [docs/building.md](docs/building.md) and [docs/virtual-uefi-laboratory.md](docs/virtual-uefi-laboratory.md).

Real isolated laboratory smoke (requires the optional tools):

```sh
build/work/firmwareScope lab tools --json
build/work/firmwareScope lab build --kind lab-app --workspace /tmp/fslab-ws --variant reference --json
build/work/firmwareScope lab profile create --workspace /tmp/fslab-ws --name "OVMF observer" --id ovmf-ref \
  --code /usr/share/OVMF/OVMF_CODE_4M.fd --vars /usr/share/OVMF/OVMF_VARS_4M.fd \
  --variant reference --expected FSLAB:DONE:0 --output /tmp/fslab-ws/profile.json --json
build/work/firmwareScope lab run --workspace /tmp/fslab-ws --profile /tmp/fslab-ws/profile.json --json
python3 tools/run_real_qemu_acceptance.py build/work/firmwareScope
```

CTest registers `integration:real_qemu_acceptance` for GUI non-sanitizer builds; it reports Skipped (exit 77) when QEMU/system OVMF/MinGW-w64 are absent and runs the real workflow when present.

## CLI

```sh
firmwareScope image.bin                         # native GUI
firmwareScope inspect image.bin --json
firmwareScope hash|strings|entropy|validate image.bin --json
firmwareScope acpi image.bin [--iasl PATH] [--no-iasl] [--json]
firmwareScope security image.bin --json
firmwareScope sbom image.bin --format spdx|cyclonedx|json --output FILE
firmwareScope formats|embedded|embedded-analyze image.bin --json
firmwareScope embedded-components|extract-embedded|component-diff|compare-exec|deps ...
firmwareScope verify cert|pkcs7|image PATH [--trust-anchor FILE]... [--content FILE] --json
firmwareScope bundle export image.bin --output FILE [--trust-anchor FILE]... --json
firmwareScope bundle inspect bundle.json --json
firmwareScope compare old.bin new.bin --structural --format html --output diff.html
firmwareScope report image.bin --format pdf --output report.pdf

# 0.7.0 research workbench (preserved)
firmwareScope corpus create|add|update|remove|list|show|summary|verify|rebuild|integrity|query DIR ...
firmwareScope research query DIR QUERY_KIND VALUE --json
firmwareScope similar DIR (--target SHA | --pairs) --json
firmwareScope function-compare OLD_EXEC NEW_EXEC --json
firmwareScope lineage DIR --json
firmwareScope fs-diff OLD_IMAGE NEW_IMAGE --json
firmwareScope sbom-diff DIR OLD_SHA NEW_SHA --json
firmwareScope source-match DIR --references REFS.json --json
firmwareScope graph DIR [--focus ID] [--depth N] [--limit N] --json
firmwareScope dossier export --corpus DIR --firmware SHA --output FILE [--include-lineage] --json
firmwareScope dossier inspect FILE --json

# 0.8.0 virtual UEFI research laboratory
firmwareScope lab tools [--qemu PATH] [--ovmf-dir DIR] [--source DIR] [--iasl PATH] [--json]
firmwareScope lab ovmf [--dir DIR] [--code FILE] [--vars FILE] [--trust-user-firmware --trust-firmware REASON] [--json]
firmwareScope lab toolchain [--source DIR] [--iasl PATH] [--json]
firmwareScope lab source register DIR --workspace WS [--repository URL] [--commit SHA] [--json]
firmwareScope lab source list --workspace WS [--json]
firmwareScope lab build --kind lab-app|ovmf --workspace WS [--variant reference|instrumented]
                 [--source DIR] [--profile debug|release] [--toolchain GCCNOLTO] [--build-shell]
                 [--corpus DIR] [--output FILE] [--json]
firmwareScope lab build-compare LEFT_MANIFEST RIGHT_MANIFEST [--json]
firmwareScope lab profile create --workspace WS --name NAME [--id ID] [--code FILE] [--vars FILE]
                 [--variant reference|instrumented] [--application FILE] [--entry-mode direct_efi|shell_lab_app]
                 [--shell FILE] [--machine q35] [--accel tcg] [--cpu qemu64] [--cpus N] [--memory-mib N]
                 [--timeout-ms N] [--expected FSLAB:...]... [--trust-user-firmware --trust-firmware REASON]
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

firmwareScope doctor --json
```

Exit codes: `0` success; `2` input open/read failure; `3` parsing/analysis/experiment/build failure; `4` comparison failure; `5` output write failure; `64` usage error; `130` cancelled by signal.

## Linux packaging

```sh
cmake --build --preset release
tools/package_linux.sh build/release /tmp/opencode/firmwareScope-artifacts
cmake --install build/release --prefix "$HOME/.local"   # no root
```

CPack emits a TGZ archive plus SHA-256 checksum; the archive contains `usr/bin/firmwareScope`, desktop entry, original SVG icon, README/CHANGELOG/limitations/third-party notices and EDK2 license text. AppStream metadata is generated only after explicit user-supplied project and metadata SPDX license identifiers. No license choice, signing key, QEMU/OVMF/EDK II binaries or publication is included. See [packaging/linux/README.md](packaging/linux/README.md).

## Architecture

- `src/binary`, `src/core`: bounded read-only byte sources, checked arithmetic, GUID/hash/diagnostics/format detection.
- `src/formats`: embedded format probing, container/filesystem parsers, safe extraction and embedded Linux analysis.
- `src/firmware`, `src/acpi`, `src/executables`: UEFI parser/decompression/dependency analysis/structure scanner, ACPICA/AML analysis, PE/TE/ELF inspection and ELF metadata.
- `src/analysis`, `src/search`, `src/comparison`, `src/graph`: entropy/strings/signatures/statistics/findings, search, raw/structural/semantic/executable comparison and bounded relationship graph.
- `src/security`, `src/component`: read-only UEFI security inventory, OpenSSL cryptographic verification, offline UEFI/embedded component provenance and SBOMs.
- `src/research`: persistent corpus index (schema v2 with lab records), executable/function similarity, component lineage, filesystem/SBOM evolution, source provenance, research queries, knowledge graph/dossiers and lab corpus helpers.
- `src/lab`: shared lab helpers, QEMU/OVMF/EDK II tooling/trust, isolated FAT16/app/OVMF build workflows, isolated QEMU experiment runner/QMP client/lifecycle, serial/ACPI/SMBIOS/memory/NVRAM parsers, observation correlation/comparison/export/dossiers; GUI-independent and CLI/GUI shared.
- `src/projects`, `src/knowledge`, `src/guid`, `src/extraction`, `src/reporting`: SQLite project schema v4, knowledge index, GUID labels, safe extraction, deterministic reports and investigation bundles.
- `src/ghidra`, `src/ai`, `src/tools`: optional Ghidra adapter/batch, loopback-only AI client/evaluation, managed user-space tools.
- `src/app`, `qml/`, `src/cli`: native Qt Quick workspace (including `LabController`/`LabPage`), models/painted items and shared headless CLI library.

See [docs/architecture.md](docs/architecture.md), [docs/virtual-uefi-laboratory.md](docs/virtual-uefi-laboratory.md), [docs/research-workbench.md](docs/research-workbench.md), [docs/embedded-formats.md](docs/embedded-formats.md), [docs/cryptographic-verification.md](docs/cryptographic-verification.md), [docs/investigation-bundles.md](docs/investigation-bundles.md) and [docs/testing.md](docs/testing.md).

## Verification summary (local, 0.8.0)

- **Debug/Release CTest**: **121 passed + 1 skipped of 122** in both configurations (skipped = opt-in real-Ghidra CTest wrapper without env); standalone Catch2 suite **115 test cases / 8,015 assertions**; Qt GUI offscreen tests include `laboratoryWorkspaceWorkflow` and QML warning gate; opt-in real-QEMU CTest acceptance passed.
- **Real isolated QEMU 10.2.1 + system OVMF 2025.11**: reference and instrumented experiments completed (~2.3 s each under TCG, first marker ~1.9 s, QMP events `QUERY_STATUS_BASELINE`/`RTC_CHANGE`, 5 guest ACPI tables, 8 SMBIOS structures, 116 memory descriptors/0 overlaps/0 malformed, NVRAM 0→16 added); comparison found 5 unchanged ACPI/0 changed, all 6 phases added, 146 serial-line differences; correlation produced 35 evidence edges (33 `directly_observed`, 2 `exact_artifact_identity`); 745,942-byte 2-experiment dossier validated `containsFirmwareBytes=false`; 18 corpus lab records; timeout cleanup recorded `timed_out` + `processCleanedUp=true`. A locally built EDK II OVMF/Shell fixture (from an external prepared source tree) produced byte-identical OVMF/Shell artifacts across repeated builds with identical recorded metadata; a `shell_lab_app` experiment ran the observer via `Shell.efi` in 7,298 ms.
- **Laboratory AI evaluation (live loopback Ollama `gemma3:4b`, local report only)**: `laboratory-v1` 8 cases — 8/8 citation-correct, 7/8 factual-consistent, 0 unsupported assertions, 0 empty, 1/2 abstention rubric matches; latency min/median/max/mean 1,667/2,345/11,701/3,493.1 ms. Small deterministic-rubric measurement, not a quality guarantee; `llama-server` remains absent/mock-only.
- **Sanitizers/fuzzing/formatting**: ASan+UBSan **118 passed + 1 skipped of 119**; TSan excluding documented `integration:tst_ai` **117 passed + 1 skipped of 118**; libFuzzer **31,767 runs / 21 s** (15 seeds) no findings; clang-format 18 clean across 161 C++/header files; no tabs/whitespace errors; localization **5,380 messages complete (0 unfinished)**.
- **Reproducibility/packaging/CI**: Reproducible Release A/B hashes: `firmwareScope dcc052ff8bc77f419f42e04fdf8929c2ab5d34262c3bc8d40a9e222ca052a2a9`, `firmware_workload e76b733d5f0c2ea3097c69999afecd47bfafdee3e1a9043e7993a9914b365ab9` (A=B); CPack `FirmwareScope-0.8.0-Linux-x86_64.tar.gz` **6,120,872 bytes** SHA-256 `3d6c13502d09b66468cbc0d9028415a30ef22b129ab22a7b10b34d8730bc3d16`, extracted `FirmwareScope 0.8.0`/`doctor --json` ok/project schema 4/app+parser 0.8.0/lab capabilities/desktop valid. Localization gate and `python3 tools/run_real_qemu_acceptance.py` passed. Remote CI run [50428427618](https://github.com/Alexandru2984/firmwareScope/actions/runs/50428427618) on commit `6b9f7f885e5270ecc966e0240287fed94877caf5` passed all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke). The prior run [50427832293](https://github.com/Alexandru2984/firmwareScope/actions/runs/50427832293) on `ecce712` failed only `integration:real_qemu_acceptance` on Ubuntu 24.04 QEMU 8.2.2 because `-cpu help` prints an `x86` architecture column; the parser was fixed in `6b9f7f8` with a fake-QEMU regression test and the full matrix re-run succeeded. A subsequent documentation-only evidence commit does not alter code/tests.

## Known limitations

- Virtual laboratory only validates x86_64 QEMU 10.2.1 `q35`/`tcg` with trusted system/local-build/explicit-user OVMF and owner-authored lab fixtures; KVM/other architectures/QEMU versions, networking/USB/passthrough/host sharing, proprietary or untrusted firmware execution, physical flashing/hardware and `/dev/mem` access are unsupported or absent. Virtualization is not an absolute isolation proof. See [docs/limitations.md](docs/limitations.md).
- Runtime ACPI/SMBIOS/memory/NVRAM observations are virtual guest/QEMU metadata, not physical host measurements; static vs runtime ACPI differences are expected and reported honestly. Full-OVMF instrumentation and in-VM Secure Boot signed-policy/TPM harnesses are not implemented; existing explicit-anchor crypto verification remains separate and Authenticode content binding stays unsupported.
- Full EDK II OVMF build validation depends on a user-prepared external source/BaseTools/toolchain (`/tmp/opencode/edk2-full` locally); non-Git revision strings are user metadata, not verified upstream provenance; no cross-host reproducibility guarantee is claimed.
- Corpus/research and laboratory dossier/graph evidence is metadata/heuristic evidence, structurally validated but not signed/authenticated; `sqlite` corpora self-migrate v1→v2 on open. AI rubric is deterministic phrase/citation checking (with a recorded abstention wording miss), `llama-server` is unverified live. Romanian translations need native-speaker review; physical desktop/screen-reader/HiDPI checks remain manual. Vendor inputs remain untracked under `/tmp/opencode/vendor`; no sudo/system package changes/raw devices/flashing occurred.

See [docs/limitations.md](docs/limitations.md), [docs/virtual-uefi-laboratory.md](docs/virtual-uefi-laboratory.md), [docs/implementation-report.md](docs/implementation-report.md), [docs/checkpoint.md](docs/checkpoint.md), [docs/testing.md](docs/testing.md), [docs/performance.md](docs/performance.md) and [docs/third-party-components.md](docs/third-party-components.md).
