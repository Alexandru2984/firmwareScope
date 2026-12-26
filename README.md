# FirmwareScope

FirmwareScope is a native Linux workstation for looking inside firmware images. It works offline and
read-only: it never flashes hardware, touches raw devices, runs code from an image or uploads data.
It is written in C++23 with Qt 6 and has a desktop application and a full command line.

## What it does

- **Firmware structure:** UEFI volumes, capsules, files and sections, including nested and compressed
  ones (LZMA, UEFI/Tiano, zlib, LZ4 frames), coreboot images, Intel flash descriptors, microcode and AMD directories.
- **Comparing two versions:** a short summary of what an update changes (modules added, removed or
  changed, microcode revisions, protections lost or gained), plus structural and raw byte differences.
- **Executables:** PE, TE and ELF metadata, hardening flags, Capstone disassembly and optional
  headless Ghidra analysis.
- **Embedded firmware:** SquashFS, UBI/UBIFS, CramFS, ext, CPIO, FIT, Android boot images, device
  trees, partitions, packages and SBOMs (SPDX and CycloneDX).
- **Security review:** static rules for keys, credentials, services, certificates and missing
  protections. Every finding shows its evidence.
- **Research tools:** ACPI tables, entropy, strings, search, image corpora, cases and reports in
  HTML, JSON, CSV, PDF and text.
- **Laboratory:** isolated QEMU/OVMF experiments and an EDK II development workspace. Both need
  explicit authorization and never run imported firmware on real hardware.
- **Local assistant:** optional, only with a model server on the same machine.

Results are static evidence. FirmwareScope separates confirmed structure from heuristics and says when
a format is not supported. An image without findings is not proven secure. Read the
[known limitations](docs/limitations.md) before relying on a result.

## Build

You need CMake 3.24+, Ninja, a C++23 compiler, Qt 6.4+ (Core, Gui, Sql, Network, Widgets, Qml, Quick,
Concurrent), Capstone, liblzma, zlib, OpenSSL 3 and Zstandard. External tools such as Ghidra or QEMU are
optional and never downloaded. See [building](docs/building.md) and
[platform support](docs/platform-support.md).

```sh
cmake --preset release && cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure
build/release/firmwareScope
```

`cmake --preset cli-only` builds the command line without the desktop application.
`tools/package_linux.sh` creates a TGZ package; see [packaging](packaging/linux/README.md).

## Command line

```sh
firmwareScope doctor --json
firmwareScope inspect firmware.bin --json
firmwareScope compare OLD NEW --summary
firmwareScope compare OLD NEW --summary --format html --output update.html
firmwareScope security firmware.bin --json
firmwareScope intel analyze firmware.bin --workspace .artifacts/intel-ws --json
firmwareScope --help
```

Commands print stable JSON with `--json`. The [CLI policy](docs/cli-policy.md) describes exit codes and
output rules.

<details>
<summary>Embedded research commands</summary>

```sh
firmwareScope embedded-research IMAGE [--json] [--max-nodes N] [--max-depth N]
firmwareScope layout IMAGE [--json]
firmwareScope bootchain IMAGE [--json]
firmwareScope dt IMAGE [--json] [--node /path]
firmwareScope compare OLD NEW --summary [--json] [--format text|json|html] [--output FILE]
firmwareScope compare-research A B [--json]
firmwareScope compare-dt A.dtb B.dtb [--json]
firmwareScope exe-profile EXECUTABLE [--json]
```

</details>

<details>
<summary>Workspace, search and case commands</summary>

```sh
firmwareScope workspace demo --output NEW_DIR --json
firmwareScope workspace health --project FILE [--corpus DIR] [--verify-digests] --json
firmwareScope workspace backup --output NEW_BACKUP_DIR [--project FILE] [--corpus DIR] [--settings FILE] [--note T] --json
firmwareScope workspace verify BACKUP_DIR --json
firmwareScope workspace restore BACKUP_DIR NEW_TARGET_DIR --json
firmwareScope search QUERY... [--project FILE] [--corpus DIR] [--scope S] [--limit N] [--offset N] --json
firmwareScope case templates [--id ID] [--json]
firmwareScope case create ... [--template ID | --template-file FILE] --json
firmwareScope doctor --json
```

</details>

<details>
<summary>Development Studio commands</summary>

See [Development Studio](docs/development-studio.md).

```sh
firmwareScope dev template list --json
firmwareScope dev workspace create --workspace NEW_DIR --template minimal_console --project-id ID --project-name NAME --json
firmwareScope dev workspace open --workspace DIR --json
firmwareScope dev workspace authorize --workspace DIR --reason "Owner authorizes benign original build" --json
firmwareScope dev toolchain inspect --json
firmwareScope dev toolchain register --workspace DIR --id local --name "Local trusted toolchain" --json
firmwareScope dev build-profile save --workspace DIR --profile profile.json --json
firmwareScope dev build run --workspace DIR --profile debug --json
firmwareScope dev artifact inspect --workspace DIR --build BUILD_ID --json
firmwareScope dev validation-profile create --workspace DIR --id console-pass --name "Console validation" --marker FSDEV:DONE:0 --json
firmwareScope dev validation run --workspace DIR --build BUILD_ID --profile console-pass --json
firmwareScope dev build compare --workspace DIR --left A --right B --json
firmwareScope dev corpus index --workspace DIR --corpus CORPUS_DIR --json
firmwareScope dev workspace report --workspace DIR --format markdown --output report.md --json
firmwareScope dev arch list --workspace DIR --json
firmwareScope dev platform list --workspace DIR --json
firmwareScope dev matrix plan|run|show|list|compare --workspace DIR ... --json
firmwareScope dev validation-matrix plan|run|show|list|compare --workspace DIR ... --json
```

</details>

## Documentation

- User: [user guide](docs/user-guide.md), [tutorials](docs/tutorials.md), [troubleshooting](docs/troubleshooting.md), [platform support](docs/platform-support.md), [limitations](docs/limitations.md)
- Research/forensics: [embedded research](docs/embedded-research.md), [interoperability](docs/interoperability.md), [exchange canonicalization/legacy/telemetry policy](docs/exchange-canonicalization.md), [HardwareScope handoff](docs/hardware-scope-handoff.md), [rc.3 HardwareScope handoff](docs/hardwarescope-contract-handoff-rc3.md), [forensics workbench](docs/forensics-workbench.md), [evidence integrity](docs/evidence-integrity.md), [experiment campaigns](docs/experiment-campaigns.md), [investigation bundles](docs/investigation-bundles.md), [virtual UEFI laboratory](docs/virtual-uefi-laboratory.md), [research workbench](docs/research-workbench.md), [AI assistant](docs/ai-assistant.md)
- Reliability/owner: [rc.3 qualification report](docs/qualification-rc3.md), [rc.2 qualification report](docs/qualification-rc2.md), [Ghidra crash investigation](docs/crash-investigation-rc2.md), [endurance qualification rc.3](docs/endurance-rc3.md), [endurance qualification rc.2](docs/endurance-rc2.md), [fault injection rc.2](docs/fault-injection-rc2.md), [HardwareScope integration rc.2](docs/hardwarescope-integration-rc2.md), [native screenshot campaign rc.3](docs/screenshot-manifest-rc3.md), [owner acceptance kit rc.3](docs/owner-acceptance-kit-rc3.md), [Romanian review rc.3](docs/romanian-review-rc3.md)
- Developer/release: [developer guide](docs/developer-guide.md), [architecture](docs/architecture.md), [CLI policy](docs/cli-policy.md), [security model](docs/security-model.md), [security audit](docs/security-audit.md), [testing](docs/testing.md), [real image validation](docs/real-image-validation.md), [performance](docs/performance.md), [dependency inventory](docs/dependency-inventory.md), [release readiness](docs/release-readiness.md), [checkpoint](docs/checkpoint.md)

## Status

Version 1.6.0. The package is not signed. The Romanian interface was
translated with machine help. Tests on a physical desktop with a screen reader, several monitors or
real HiDPI have not been done. Details: [release readiness](docs/release-readiness.md),
[changelog](CHANGELOG.md).

## License

FirmwareScope is licensed under the [Apache License 2.0](LICENSE). Third-party components keep their own
licenses, see [third-party components](docs/third-party-components.md).
