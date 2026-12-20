# FirmwareScope 1.0.0-rc.2

**Native, offline-first, read-only firmware research and forensic investigation workbench** built with C++23, Qt 6 and Qt Quick/QML.

FirmwareScope opens hostile firmware and binary artifacts read-only, never flashes hardware, accesses raw devices/`/dev/mem`/host EFI variables, executes untrusted firmware or uploads data. FirmwareScope **1.0.0-rc.2** is a reliability-qualified release candidate built on the verified rc.1 commit `f254af0`: it reproduces and fixes the intermittent Qt 6.4 Release offscreen Ghidra GUI SIGSEGV, hardens dynamic QML layout models, adds a Qt 6.4.2/lifecycle regression suite, exercises real bidirectional HardwareScope 0.10.0 metadata exchange, expands fault-injection and populated historical migration coverage, adds a configurable end-to-end qualification endurance profile with resource trajectories, fixes a real interop import defect for observations without a firmware digest, delivers an actual offscreen screenshot campaign, and updates the owner acceptance/Romanian review kits. The rc.2 candidate preserves the verified 0.9.0 comparative forensics/laboratory baseline (`665fcae`) capabilities: unified bounded global search, first-run onboarding and safe synthetic demo workspace, investigation templates, metadata-only workspace backup/health/restore with transactional migration, dependency inventory/SBOM, hardened workspace/database/search paths, expanded knowledge indexing and complete user/developer/release documentation.

> **Status:** `1.0.0-rc.2` is a reliability-qualified **release candidate**, not a final public 1.0.0 release. Real HardwareScope 0.10.0 metadata exchange was exercised in isolated scratch stores (with two recorded unresolved v1 contract ambiguities and an external HardwareScope telemetry-export defect); project license selection, production signing/publication, coordinated contract clarification, native Romanian review and physical desktop/accessibility acceptance remain open external/owner gates. See [docs/release-readiness.md](docs/release-readiness.md), [docs/qualification-rc2.md](docs/qualification-rc2.md), [docs/crash-investigation-rc2.md](docs/crash-investigation-rc2.md), [docs/limitations.md](docs/limitations.md) and [docs/checkpoint.md](docs/checkpoint.md).

## 1.0.0-rc.2 capabilities

| Area | Implemented | Honest boundaries |
| --- | --- | --- |
| Static firmware/embedded/executable analysis | UEFI FV/capsule/FFS/sections, bounded UEFI/Tiano decompression, dependency/security inventory, ACPI tables/checksum, optional ACPICA/AML analysis, PE/TE/ELF metadata, Capstone disassembly, embedded formats/filesystems/Linux/packages/SBOMs, safe no-clobber extraction, deterministic JSON/HTML/PDF/CSV/TXT reports | Static/heuristic evidence only; unsupported vendor/encrypted/compressed formats explicit; derived offsets differ from original physical offsets; no behavioral/vulnerability guarantee |
| 0.7–0.9 research & lab baseline preserved | Persistent project schema v4/corpus schema v3, similarity/lineage/filesystem/SBOM evolution/provenance/graph/dossiers, isolated QEMU/OVMF laboratory/campaigns, metadata-only HardwareScope exchange v1, platform matrices, change-impact, signed/redacted case bundles | Existing limitations preserved; no physical flashing, raw devices, proprietary firmware execution, host sharing/network/USB/passthrough or privileged changes |
| Global search & knowledge navigation | Ctrl+Shift+F bounded overlay; scopes all/project knowledge/annotations/corpus records/components/symbols/observations/cases/campaigns/lab; EXACT vs SUBSTRING labels; direct navigation; background cancellation/stale rejection; knowledge index extended with ACPI/AML tables/objects, components, embedded paths/packages/executables | SQL substring matching over indexed metadata only; never firmware payloads; bounded per-source caps; index active image needed for project firmware entities; not semantic/factual equivalence |
| Investigations & templates | Investigation Workbench cases/evidence availability/hypotheses/findings/supporting/contradicting/contextual links/timeline/reports; built-in `blank`, `firmware-revision-review`, `hardware-platform-check`, `virtual-experiment-review`, `incident-review` templates; custom JSON template validation/load; CLI `case templates`, `--template`, `--template-file`; QML template selector | Templates seed checklist/questions/metadata only—never evidence/hypotheses/findings; analyst interpretation kept distinct from parser facts; missing/redacted evidence never fabricated |
| Workspace backup, restore & health | Read-only SQLite `quick_check`/foreign-key/schema/reference health; optional bounded SHA-256 digest verification; metadata-only backup directory (`manifest.json`, consistent project/corpus snapshots, optional sanitized settings, no firmware/keys/raw logs); read-only verify; transactional restore into new directory with migrations only on restored copies; no-clobber/symlink checks/staging cleanup; CLI `workspace` + Reports panel | Lab workspace files/campaign results outside indexed metadata, original firmware images and private notes policy remain external; backup is integrity/checksum-based, not signed authenticity; redaction/export review remains human responsibility |
| Onboarding & persistent workspace hints | First-run local welcome overlay (no account/telemetry/AI requirement), synthetic demo generator (labelled synthetic FV/project/corpus/case), last project/corpus/lab paths remembered as explicit reopen hints (never auto-opened), navigation back/forward history, Settings reset onboarding, theme/language/layout/hex/AI settings persisted & validated | Synthetic demo is not vendor/real hardware data; physical desktop/HiDPI/screen-reader acceptance manual; onboarding preference is local QSettings |
| Usability/QML | Native QML Investigation/Lab/Research/Knowledge/Settings/Reports pages, overlay components, accessible labels/focus/Esc, template/navigation/search controls, reusable panels/controls, offscreen QML warnings gate | Physical desktop interaction, screen readers, multi-monitor HiDPI and native Romanian linguistic quality need manual owner review |
| Dependency/release tooling | `firmware_forensics_workload`, `firmware_endurance`, JSON schema/fixtures + expected-validation golden file, dependency manifest/CycloneDX BOM generator, all acceptance scripts | No new mandatory runtime dependency; no project license selected; CPack TGZ archive verified locally; no public release/upload/signing |
| Localization | Romanian catalog **6,542 messages complete (0 unfinished)**, placeholder/newline/source coverage gate passes, `.qm` rebuilt; English source complete | Machine-assisted translations require native-speaker review |
| Existing AI/local tools | Optional loopback-only Ollama/llama.cpp-compatible AI client and deterministic evaluation datasets (`benign-v4`, `corpus-v1`, `laboratory-v1`, `investigation-v1`); optional external Ghidra/ACPICA/QEMU/OVMF/EDK II/MinGW tools; explicit trust/validation | `llama-server` absent/mock-only; AI rubric is deterministic phrase/citation heuristics not semantic entailment; external tools never downloaded/bundled; Ghidra/iasl/QEMU verified only in documented local environment |

## Build, test and CLI

```sh
cmake --preset debug && cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure

cmake --preset release && cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure

build/release/firmwareScope doctor --json
build/release/firmwareScope --help
```

Required dependencies remain Qt 6.4+ (Core/Gui/Sql/Network; Widgets/Qml/Quick/Concurrent for GUI), Capstone, liblzma, zlib, OpenSSL 3 libcrypto, Zstandard and SQLite via Qt `QSQLITE`; optional external tools are discovered/configured explicitly and never installed/downloaded. See [docs/building.md](docs/building.md), [docs/platform-support.md](docs/platform-support.md) and [docs/dependency-inventory.md](docs/dependency-inventory.md).

Key CLI additions in 1.0.0-rc.2:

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

All earlier 0.7/0.8/0.9 CLI families (`inspect/hash/strings/entropy/validate/compare/report/acpi/security/sbom/formats/embedded/verify/bundle/corpus/research/similar/function-compare/lineage/fs-diff/sbom-diff/source-match/graph/dossier/lab/interop/observation/platform/impact/case/campaign/evidence`) remain available with versioned JSON schemas and documented exit codes (`0,2,3,4,5,64,130`). See [docs/cli-policy.md](docs/cli-policy.md), [docs/user-guide.md](docs/user-guide.md) and [docs/tutorials.md](docs/tutorials.md).

## Packaging and verification

- CPack Linux x86_64 TGZ: `tools/package_linux.sh build/release /tmp/opencode/pkg-artifacts`; archive contains binary, desktop entry, original SVG icon, README/CHANGELOG/limitations/third-party notices and EDK II license; no QEMU/OVMF/EDK II binaries or vendor firmware. No license/publication/signing key included. See [packaging/linux/README.md](packaging/linux/README.md).
- Reliability qualification evidence for rc.2 (Qt 6.4.2 controlled reproduction and fix, lifecycle/cancellation regression tests, populated historical migrations, fault injection, standard endurance, actual HardwareScope 0.10.0 exchange results, actual screenshots, Debug/Release/GUI/sanitizers/fuzzing, real tools, packaging/reproducibility and CI) is recorded with exact outcomes and limitations in [docs/qualification-rc2.md](docs/qualification-rc2.md), [docs/checkpoint.md](docs/checkpoint.md) and [docs/testing.md](docs/testing.md). Claims are not made beyond actual recorded evidence.

## Documentation

- User: [user guide](docs/user-guide.md), [tutorials](docs/tutorials.md), [troubleshooting](docs/troubleshooting.md), [platform support](docs/platform-support.md), [limitations](docs/limitations.md)
- Research/forensics: [interoperability](docs/interoperability.md), [HardwareScope handoff](docs/hardware-scope-handoff.md), [forensics workbench](docs/forensics-workbench.md), [evidence integrity](docs/evidence-integrity.md), [experiment campaigns](docs/experiment-campaigns.md), [investigation bundles](docs/investigation-bundles.md), [virtual UEFI laboratory](docs/virtual-uefi-laboratory.md), [research workbench](docs/research-workbench.md), [AI assistant](docs/ai-assistant.md)
- Reliability/owner: [rc.2 qualification report](docs/qualification-rc2.md), [Ghidra crash investigation](docs/crash-investigation-rc2.md), [endurance qualification](docs/endurance-rc2.md), [fault injection](docs/fault-injection-rc2.md), [HardwareScope integration](docs/hardwarescope-integration-rc2.md), [native screenshot campaign](docs/screenshot-manifest-rc2.md), [owner acceptance kit](docs/owner-acceptance-kit-rc2.md), [Romanian review support](docs/romanian-review-rc2.md)
- Developer/release: [developer guide](docs/developer-guide.md), [architecture](docs/architecture.md), [CLI policy](docs/cli-policy.md), [security model](docs/security-model.md), [security audit](docs/security-audit.md), [testing](docs/testing.md), [performance](docs/performance.md), [dependency inventory](docs/dependency-inventory.md), [release readiness](docs/release-readiness.md), [checkpoint](docs/checkpoint.md)

## Known limitations / external gates

See [docs/limitations.md](docs/limitations.md) and [docs/release-readiness.md](docs/release-readiness.md). Principal items: HardwareScope 0.10.0 metadata exchange verified with two unresolved v1 contract ambiguities (binary64 canonical formatting and legacy conversion payload shape) and its telemetry live export blocked by an external defect; no project license/public signing/distribution; no physical desktop/screen-reader/HiDPI or native Romanian review; general Qt 6.4 layout-engine weakness remains third-party; physical hardware/real vendor cold-I/O/virtualization boundaries; no KVM/other arch/physical firmware flashing or proprietary execution; deterministic AI/redaction rubrics not guarantees; real benchmark/endurance values are single-host measurements.
