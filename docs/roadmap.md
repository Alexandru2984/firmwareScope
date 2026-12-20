# Roadmap

## 1.0.0-rc.3 delivered / remaining external gates

Delivered in 1.0.0-rc.3 on verified rc.2 (`c14c9c3` code baseline): audited C++/Rust Exchange v1
canonical JSON and documented/implemented `firmwarescope.exchange.canonical-json.v1` with 80
shared golden vectors and 32 document cases; separate source/raw/historical digests and alias
dedupe; formal deterministic legacy conversion preserving original source and rejecting malformed
input; strict telemetry unit/metric validation and exact handoff for HardwareScope 0.10.0 defects;
expanded real bidirectional category acceptance and pinned immutable handoff; case-bundle
canonical observation identity/redaction/mismatch safeguards; reviewed all 69 rc.2 screenshots and
fixed demonstrated Research/Security/Laboratory clipping; repeated paced endurance/resource,
migration, fault, packaging/reproducibility and Qt 6.4 stress verification.

Remaining gates (not implementation-only): owner project license selection, production signing
key and public distribution authorization; native Romanian linguistic review; physical desktop/
keyboard/screen-reader/multi-monitor/HiDPI acceptance; coordinated HardwareScope Rust adoption of
canonical parsing/formatting, formal legacy conversion, telemetry exporter/validator fixes, and
corrected external artifact for live telemetry acceptance. Optional future work: full OVMF Secure
Boot/TPM harness, KVM/other architecture/QEMU version support, additional package formats/platforms,
real `llama-server`, cross-host campaign/reproducibility studies, multi-day endurance. None is
claimed now.

## 1.0.0-rc.2 delivered / remaining external gates

Delivered in 1.0.0-rc.2 on verified rc.1 (`f254af0`): demonstrated Qt 6.4.2 Release offscreen GUI SIGSEGV root cause and fix + focused lifecycle/selection stress regressions; QML usability/layout fixes from actual offscreen screenshots at multiple viewports/scales; real bidirectional HardwareScope 0.10.0 metadata acceptance (platform/benchmark → FirmwareScope; FirmwareScope virtual-lab → HardwareScope; 15/15 fixture parity; negative no-partial-row checks) with two contract disagreements recorded and HardwareScope telemetry external defect documented; FirmwareScope empty-firmware-digest import defect fixed; configurable endurance profiles with resource trajectories and optional sequential real QEMU/Ghidra acceptance; fault-injection qualification including simulated storage limits; populated historical project/corpus migration + newer-schema rejection tests; separate executable and archive reproducibility verification; owner acceptance kit; unreviewed prioritized Romanian review CSV; updated dependency BOM/docs/packaging.

Remaining gates (not implementation-only): owner project license selection, production signing key and public distribution authorization; native Romanian linguistic review; physical desktop/keyboard/screen-reader/multi-monitor/HiDPI manual acceptance; coordinated HardwareScope contract clarification for binary64 canonical formatting and legacy conversion payload shape, plus HardwareScope's own telemetry export validator defect blocking live telemetry-window artifacts. Optional future work: full OVMF Secure Boot/TPM harness, KVM/other architecture/QEMU version support, additional package formats/platforms, real `llama-server` validation, cross-host campaign/reproducibility studies, multi-day endurance. None is claimed now.


## 1.0.0-rc.1 delivered / remaining external gates

Delivered in 1.0.0-rc.1 on verified 0.9.0 (`665fcae`): workspace health/backup/verify/transactional restore with migration-only-restored-copy and no-clobber/symlink hardening; unified global search overlay + corpus/knowledge extensions (ACPI/AML/components/embedded/packages/executables); first-run onboarding + synthetic demo; persisted last-workspace hints; back/forward navigation history; investigation templates + custom template loading; dependency inventory/CycloneDX BOM + self-test; bounded endurance workload; expanded unit/CLI/GUI tests/fuzz paths; release-candidate version/docs/security audit/release-readiness checklist; Linux packaging smoke evidence.

Remaining gates (not implementation-only): live compatible HardwareScope Rust artifact round trip; owner project license selection, signing key and public distribution authorization; native Romanian linguistic review; physical desktop/keyboard/screen-reader/multi-monitor/HiDPI manual acceptance. Optional future work: full OVMF Secure Boot/TPM policy harness, KVM/other architecture/QEMU version support, additional package formats/platforms, real `llama-server` validation, cross-host campaign/reproducibility studies. None is claimed now.



## 0.9.0 delivered / follow-ups

Delivered in 0.9.0 (on verified 0.8.0 baseline `ae22b16`): HardwareScope-compatible metadata-only exchange contract/schema/fixtures/legacy conversion/capability negotiation; platform identity/discrepancy matrices with domain separation; isolated experiment campaigns with budgets/concurrency/cache/reconciliation/regression/comparison; canonical evidence manifests/Ed25519 signatures/explicit trust separation/deterministic pre-digest redaction; portable metadata-only case bundles with standalone verify/inspect and transactional import; additive corpus schema v3 observations/campaigns/cases/evidence/hypotheses/findings/links/bundle-verification records; 10-domain firmware change-impact projection; deterministic JSON/Markdown/HTML case reports; typed graph extensions; full CLI and native QML Investigation Workbench + Laboratory Campaigns UI + assistant `investigation` scope; `investigation-v1` AI dataset/live loopback measurement; synthetic/CLI/real-QEMU campaign acceptance, benchmark workload, extended fuzz coverage and localization/docs/package/CI evidence.

Follow-ups not claimed in 0.9.0: live HardwareScope Rust application round trip (application was unavailable then; rc.2 later exercised real HardwareScope 0.10.0 metadata exchange with recorded contract ambiguities/telemetry defect); physical hardware snapshots/physical-vs-virtual acceptance on real hardware; Secure Boot signed-policy/TPM in-VM harness; full OVMF instrumentation; KVM/other architectures/QEMU versions; automatic key management/trust store; arbitrary secret redaction guarantee; real `llama-server`; physical desktop/screen-reader/HiDPI validation; native-speaker Romanian review; cross-host reproducibility/campaign stress; and any public release/license selection/distribution (none performed).

## 0.8.0 delivered / follow-ups

Delivered in 0.8.0: managed local QEMU/OVMF/EDK II/UEFI Shell workflows with trust/path/hash validation and explicit user acknowledgement; original owner-authored UEFI lab observer/hello applications plus source-level instrumentation variants; deterministic FAT16 ESP generation; reproducible MinGW-w64 lab-app builds with manifests/comparison; registered EDK II OVMF/Shell build workflow (validated locally against a locally prepared EDK II snapshot; repeated hashes matched with recorded metadata); isolated QMP-monitored QEMU experiment runner with profile validation, sanitized environment, read-only copies/private variable store, optional seccomp, timeouts/cancellation/verified cleanup/orphan recovery; bounded serial trace, marker/timeline, QMP, ACPI/SMBIOS/memory-map and NVRAM-diff parsing; static OVMF observation and static-to-runtime correlation; experiment comparison; HardwareScope-ready metadata export; metadata-only laboratory dossiers and corpus v2 `lab_records`; research-graph lab nodes/edges; CLI `lab ...` family and `doctor` capabilities; native QML *Virtual Firmware Lab* workspace (with direct-EFI and shell entry modes, live console/timeline, observations, comparison/dossier); `laboratory-v1` AI dataset/scope (live Ollama 8/8 citation, 7/8 factual, 0 unsupported); real QEMU 10.2.1/OVMF acceptance including isolated Shell workflow; 5,380-message Romanian catalog. See `docs/virtual-uefi-laboratory.md` and `docs/checkpoint.md`.

Follow-ups not claimed: in-VM Secure Boot signed-policy/authenticated-variable acceptance-rejection harness, full OVMF instrumentation overlay, KVM/other arch/other QEMU versions, proprietary/vendor firmware execution (never), arbitrary shell script/profile execution, physical desktop/accessibility/HiDPI validation, native-speaker Romanian review, real `llama-server` live validation, and remote CI status for 0.8.0 until the pushed commit run completes.

## 0.7.0 delivered / follow-ups

Delivered in 0.7.0: persistent metadata-only corpus (`corpus.sqlite`, schema v1) with bounded content-addressed artifact indexing, components/packages/symbols/strings/sources and integrity/verify/rebuild/query commands; executable similarity evidence levels and function-level comparison with normalized Capstone features; component lineage with explicit vs heuristic relations; filesystem/SBOM evolution; source-to-binary provenance classes; research queries and typed knowledge graph; reproducible investigation dossiers; new QML Research workspace; `corpus-v1` AI evaluation/audit; 4,761-message Romanian catalog; real ASUS 303/317, RAX40 and OpenWrt local corpus validation. See `docs/research-workbench.md` and `docs/checkpoint.md`.

Follow-ups not claimed: native-speaker Romanian review, physical desktop/screen-reader/HiDPI testing, real `llama-server` live validation/download, vendor firmware authenticity/capsule signature verification, PE Authenticode content-binding verification, BZip2/LZ4/UBIFS full decoding, Ghidra 10.4/11.x real execution and interactive GUI verification, external SPDX/CycloneDX schema validator certification, upstream source downloading/builds, real-storage cold I/O on tmpfs vendor inputs, and further remote CI result for the follow-up docs-only evidence commit until it completes.

Remote CI for the code+docs commit `8745e69` passed all six jobs in run [50413224896](https://github.com/Alexandru2984/firmwareScope/actions/runs/50413224896).

## Historical 0.6.0 delivered / follow-ups


## 0.6.0 delivered / follow-ups

Delivered in 0.6.0: multi-format embedded detection and lazy parsing (TRX/uImage/FIT/FDT/SquashFS/CramFS/CPIO/ext/UBI/compressed wrappers), safe no-mount extraction with metadata-only links/devices and sidecar, embedded Linux ELF/package/config/certificate analysis, embedded component provenance/conflicts/cross-version diff and SBOM properties, OpenSSL explicit-anchor X.509/PKCS#7 verification with eight states (Authenticode content binding explicitly unsupported), normalized executable comparison, UEFI dependency/boot-stage/cycle projection into relationship graph, real multi-module Ghidra 12.2/JDK 25 batch verification, investigation bundle export/inspection, expanded 23-case `benign-v4` AI evaluation with live Ollama measurement, Embedded & Filesystems GUI workspace plus Security/Graph/Reports controls, 3,949-message Romanian catalog, sanitizer/TSan/fuzz/repro/packaging verification.

Follow-ups not claimed: native-speaker Romanian review, physical desktop/screen-reader/HiDPI testing, real `llama-server` live validation/download, vendor firmware authenticity/capsule signature verification, PE Authenticode content-binding verification, BZip2/LZ4/UBIFS full decoding, Ghidra 10.4/11.x real execution and interactive GUI verification, external SPDX/CycloneDX schema validator certification, remote CI 0.6.0 result until push.

## Historical 0.5.0 delivered / follow-ups

Delivered in 0.5.0: ACPICA/AML workspace with official iasl discovery/disassembly, bounded ASL namespace parsing, internal heuristic fallback and explicit provenance; real ASUS 74/74 disassembly; semantic comparison classifications + ACPI/executable/depex/AMD evidence and GUI/JSON/HTML exports; read-only UEFI security inventory with explicit zero verification/trust/runtime; offline versioned component inventory, advisory version-match indicators and internally validated SPDX 2.3/CycloneDX 1.5 exports; complete multi-module Ghidra GUI batch orchestration (selection/profiles/pause/resume/cancel/retry/cache/cleanup/history) with fake-headless GUI workflow tests; simultaneous multi-project tabs/cross-project indexed search; relationship graph AML/security/component/Ghidra-artifact extensions; report/assistant context integration; expanded 15-case `benign-v3` AI evaluation (live Ollama 14/15 citation/factual, 0 unsupported, median 1.47 s); 3,201-message Romanian catalog with expanded helper extraction; real ASUS 303/317 validation, repeated workload measurements, sanitizers/TSan/fuzz/format/repro/CPack verification.

Follow-ups not claimed: native-speaker translation review, physical desktop/screen-reader/HiDPI verification, real `llama-server` live validation/download, real Ghidra 12.2 multi-module batch and Ghidra 10.4/11.x/GUI execution, confirmed third-party component identification on real ASUS images beyond external references, external SPDX/CycloneDX schema validation, while 0.5.0 remote CI already passed all six jobs in run `50371016439` on `fc9b383`.


## Completed 0.3.0 scope (verified locally)

- Real Ghidra 12.2 + JDK 25 headless acceptance on benign ELF/PE fixtures (96 assertions), API fixes, isolated runtime directories and release-dependent Java policy (12.x→25+).
- Real official ASUS G614FM 303/317 validation: capsule/header semantics, embedded FV scan, raw freeform, RAW section streams, AMD ZLIB decoding, LZMA ratio budget; exact UEFITool NE parity and LIEF 1.0.0 cross-check; deterministic local comparison reports (no vendor bytes committed).
- Typed AI evidence (`evidence_type`/`confidence`/previews), module scope and direct Ghidra/string/signature navigation, fact/tool-interpretation/hypothesis prompt separation; live Ollama `gemma3:4b` typed semantic acceptance passed.
- Large-file memory bound: consumptive mapped-page release reduced 512 MiB workload peak RSS from 1,052.4 MiB to ~31.5 MiB, verified warm and cold; CLI workloads extended with stage peaks/cold mode.
- Project schema v4: artifact version history, bounded analysis cache/pruning, comparison history, reusable profiles, backup/restore with validation, manifest v2 with v1 compatibility and migration tests from v1/v2/v3; GUI backup/restore/prune actions.
- Verification: Debug/Release CTest 61/61, real Ghidra 96 assertions, GUI 11, AI live 10, ASan/UBSan 59/59, local TSan 58/58, fuzz 75,950 runs/21 s, clang-format 79 files, reproducible hashes.

## Completed 0.2.0 scope (historical)

- Ghidra adapter hardening: portable user-space installer helper (explicit approval/checksum), app-data/env discovery, Ghidra/Java compatibility validation, isolated project listing/removal, artifact/version/parameter cache, mapping-status provenance (`mapped`/`unmapped`/`ambiguous`/`virtual-tail`), searchable function/symbol explorers and hex/tree navigation.
- Advanced structure exploration: Intel flash descriptor/regions, validated Intel microcode metadata, conservative AMD PSP directory observations, HII-independent module-role evidence from FFS types, bounded chunked scanning, CLI/tree/UI exposure.
- Persistent knowledge layer: SQLite schema v3, indexed entities for artifacts/volumes/modules/sections/strings/architectures/functions/symbols/xrefs/findings, paginated unified search, analysis history, evidence navigation, no binary payload storage, Knowledge Explorer UI, automatic project-linked indexing.
- Local AI expansion: deterministic bounded pre-generation evidence retrieval, locator/address/hash grounding, split finding context, scope aliases/comparison summaries, hostile-input/loopback tests, live semantic acceptance against local Ollama `gemma3:4b`.
- Advanced comparison: string-set diffs, executable/relocation/metadata/padding/compression summaries, optional Ghidra function matching, methodology v3, deterministic JSON/HTML `comparison-report.v2`, evidence summary and symmetric side-by-side structural hex excerpts.
- Performance: removed full-image hash copies, duplicate-free hash skipping, chunked structure scanning, 256/512 MiB workloads; historical 128 MiB peak RSS 408.1→284.4 MiB; heaptrack 8.03 MiB heap at 32 MiB.
- Workspace UI: resizable/persisted sidebar/inspector/dock, keyboard shortcuts, tree context menu, knowledge workspace, symbol explorer filters/navigation, QML warning gate, scale 1.5.
- Robustness: property/concurrency/read-only/hostile tests, TSan test-thread defect fixed, Ghidra test passes local TSan (CI GCC 13 libtsan fork/exec limitation documented), TSan QtNetwork/GLib limitation documented, 11-seed/86k fuzz run, clang-format 18, reproducible builds, relocatable/AppStream/doctor packaging checks.

## Remaining work / user-controlled decisions

1. **Real `llama-server` validation**: local Ollama was exercised live; run the same protocol/hostile contexts against a user-installed `llama-server` when available.
2. **Ghidra versions 10.4/11.x**: real execution validated on 12.2 only; compile/run the packaged script against older user-owned releases if compatibility with them is required. Interactive GUI launch and physical desktop workflows remain unverified.
3. **Native speaker localization review**: new 0.3 strings use Qt translation facilities but need Romanian updates; existing 1,632 messages remain mechanically checked.
4. **Vendor firmware depth**: real official ASUS 303/317 parsing/comparison is done locally without redistribution; independent signature/authenticity verification and nested vendor ACPI table parsing are not implemented. Vendor images remain user-supplied, untracked inputs.
5. **Competing format depth**: LZMA-F86 x86 BCJ decoding, broader ACPI/AML static summaries, additional validated signature patterns with provenance, richer symbol/type analysis; LIEF remains optional cross-check only.
6. **Large-file stress >512 MiB and multiple filesystems**: page-residency strategy verified 32–512 MiB warm/cold; larger sizes and network/other filesystems were not measured.
7. **Long-running fuzzing and scheduled campaigns**: extend beyond 20 s and add sanitizer/coverage-guided exploration; never use proprietary firmware corpora without permission.
8. **Physical desktop verification**: Orca/NVDA, manual native dialogs, screen scaling/theme review and window-manager shortcut conflicts on a real desktop.
9. **Licensing, AppStream and publication**: user chooses project + metadata licenses (then rerun optional AppStream generator/validate), signing/release publication policy; further packaging (`.deb`/Flatpak/etc.) only if requested.
10. **Portability**: Windows/macOS byte-source/extraction/eviction backends; POSIX-only today.

## Non-goals

No flashing, SPI/raw-device access, `/dev/mem`, NVRAM/boot modification, firmware execution, exploit generation, remote AI upload, privilege escalation or unattended system-package changes.

## 0.4.0 delivered / follow-ups

Delivered in 0.4.0: nested decoded ACPI discovery with provenance and heuristic AML metadata; documented AMD directory validation/raw fields; interactive bounded relationship graph with text alternative; Ghidra batch/pause/cancel/profile/cache invalidation library+workflow tests and explicit CTest skip gating for real acceptance; AI evaluation dataset/rubric/live Ollama report and module/revision/multi-turn summaries; immutable input snapshots and lifecycle fault-injection tests; repeated performance campaign with eviction trade-off and real ASUS benchmark; workspace timeline, search history/saved queries, filterable jobs, report preview, layout presets, shortcuts/accessibility checklist; managed user-space tool registry with checksum/compatibility/missing detection; complete 2,657-message Romanian catalog with untranslated-source gate; updated CI workload schema.

Follow-ups not claimed: native-speaker translation review, physical desktop/screen-reader/HiDPI verification, real llama-server live validation and portable llama-server/model reuse, real Ghidra 10.4/11.x/GUI validation, full multi-project tabs (currently one project + multi-image tabs), physical cold I/O on vendor tmpfs, and 0.4.0 remote CI result until the push runs.
