# FirmwareScope 1.0.0 Release Readiness Report (Candidate: 1.0.0-rc.2)

**Status: 1.0.0-rc.2 is a reliability-qualified release candidate with local/package/remote-CI
verification; final public 1.0.0 promotion is intentionally withheld until owner/external gates
below are resolved.** See [checkpoint.md](checkpoint.md) for exact commands/results/checksums/CI
run URLs and [qualification-rc2.md](qualification-rc2.md) for the gate classification and evidence
matrix.

## Product contract

FirmwareScope is an offline-first, native, read-only desktop/CLI workbench for static firmware
analysis, embedded filesystem/executable research, comparative/forensic evidence work, isolated
virtual UEFI experiments, research corpora, metadata-only HardwareScope exchange and optional
local AI assistance. It is not a flasher, physical hardware controller, proprietary-firmware
execution platform, remote service, malware execution/exploitation tool, or a
compatibility/security certification service.

## Gate register for 1.0.0-rc.2

| Gate | Status | Evidence |
| --- | --- | --- |
| Qt 6.4.2 Release offscreen GUI SIGSEGV investigation/repair | **Passed** (trigger fixed; third-party general weakness noted) | Reproduced pre-fix 18/400 targeted + 8–13/100 full-suite in Ubuntu 24.04/Qt 6.4.2 container; GDB/core diagnosis to stale layout-owned `Repeater` delegates; repaired QML pattern across affected pages; final container stress and lifecycle tests in `docs/crash-investigation-rc2.md` |
| Focused GUI regressions / lifecycle / cancellation / close-during-batch | **Passed** | 18 offscreen GUI tests, including 80-update alternating detail selection and cancel/close/reopen workflow; QML warning gate clean |
| Native offscreen screenshots and QML usability fixes | **Passed** (offscreen virtual displays only) | 69 actual PNGs across 4 viewports/4 scales/14 views, 0 failures/0 QML warnings; ACPI/Embedded/Ghidra layout fixes reviewed; `docs/screenshot-manifest-rc2.md` |
| Debug/Release CTest + standalone Catch2 | **Passed** | 141 tests each: 140 passed + 1 opt-in real-Ghidra wrapper skipped (direct real acceptance passed); Catch2 130 cases/9,123 assertions both; `docs/checkpoint.md` |
| ASan+UBSan, TSan, libFuzzer | **Passed** | ASan+UBSan 137 passed + 1 skipped of 138 (20.51 s); TSan 136 passed + 1 skipped of 137 (13.88 s); libFuzzer 69,667 runs/61 s, 197 corpus files, no findings |
| Real QEMU/OVMF isolated laboratory acceptance | **Passed** | CTest Debug/Release + sequential before/after standard endurance; trusted OVMF/MinGW owner lab apps; campaign cache/regression; explicit trust; timeout cleanup; no KVM/other arch claim |
| Real Ghidra 12.2/JDK 25 headless acceptance | **Passed** | 2 cases/153 assertions; multi-module batch; before/after endurance phases; two concurrent processes previously re-verified |
| Real ACPICA `iasl` and read-only vendor image checks | **Passed** | ASUS G614FM 317 74/74 tables (ACPI analysis caps/truncation explicit), inspect 8 volumes/812 files/2,698 sections; RAX40 embedded analysis 4,602 nodes/3,738 files/277 executables/467 packages (truncation explicit); input SHA-256 unchanged |
| Optional local loopback AI evaluation | **Passed** (heuristic rubric limitation) | Ollama `gemma3:4b` `investigation-v1`: 10/10 citation, 10/10 factual, 0 unsupported, 2/2 abstention; median 1,622.5 ms; 3 uncited-claim responses flagged; no AI runtime bundled |
| Workspace backup/verify/restore/fault injection and migration | **Passed** | 10-scenario fault script (`RLIMIT_FSIZE` storage failure, tamper/no-clobber/secret/missing/corrupt/import reject); populated project v3 + corpus v1/v2 migration only on restored copies; future v4/v5 schemas rejected unchanged; `docs/fault-injection-rc2.md` |
| Endurance standard 20-minute + quick paced profile | **Passed** | 265,928 cycles standard (continuous 0 ms interval run; disclosure in `docs/endurance-rc2.md`), 2,103 quick cycles at 50 ms; FD/thread/children/temp invariants clean; RSS plateau sampled; sequential real QEMU/Ghidra phases passed |
| HardwareScope 0.10.0 real bidirectional metadata exchange | **Passed for tested cases** | Real platform/benchmark → FirmwareScope and real FirmwareScope virtual-lab → HardwareScope validated/imported/deduped with equal digests in recorded run; 15/15 fixture parity; negative no-partial-row rejection; `docs/hardwarescope-integration-rc2.md` |
| HardwareScope 0.10.0 telemetry-window live export | **Blocked** (external HardwareScope defect) | Its own validator rejected the written invalid document (empty metric unit strings); both validators reject it; FirmwareScope accepts the valid telemetry fixture; not fabricated |
| HardwareScope v1 canonical binary64 digest formatting | **Unresolved** (coordinated contract clarification) | Valid numeric value serializes `525391781.65323925` (Qt) vs `525391781.6532393` (Rust) → different digests for numerically equal documents; no unilateral v1 change |
| HardwareScope v1 legacy conversion payload semantics | **Unresolved** (coordinated contract clarification) | Both valid with equal documentId but different converted payload/provenance shapes; no unilateral v1 change |
| Executable reproducible A/B build | **Passed** | 4 targets byte-identical across two independent normalized Release trees; hashes in `docs/checkpoint.md` |
| Archive (CPack TGZ) reproducible A/B build | **Passed** | Independent trees A=B byte-identical: **7,367,524 bytes**, SHA-256 `4e744b06b6e4b952b6a1f81443bf6fdb38583542ca604e49284723ae97000ef0` |
| Package checksum, extraction, relocatable, desktop metadata, smoke | **Passed** | Final reproducible archive `.sha256` verified; extracted `FirmwareScope 1.0.0-rc.2`, `doctor --json` ok, `desktop-file-validate`, extracted smoke (demo/health/search/template/backup/restore/offscreen GUI) ok |
| Dependency inventory / CycloneDX BOM | **Passed** (BOM); advisories **Not run** (offline) | Regenerated for `1.0.0-rc.2`, 17 direct components, self-test passes; no offline advisory feed configured; no vulnerability/exploitability claim |
| Localization structure / clang-format / hygiene | **Passed** | Romanian 6,542 messages complete (0 unfinished), placeholders/newlines preserved; clang-format 18 clean; no tabs/conflict markers; `git diff --check` clean |
| GitHub Actions six-job CI | **Passed** | Run [50634845607](https://github.com/Alexandru2984/firmwareScope/actions/runs/50634845607) on code commit `6620f9e692a46d8721b42378dcd10de1bbb37fd3` completed `success` on hygiene, linux-debug, linux-release, sanitizers, tsan and fuzz-smoke; no failures/reruns; `docs/checkpoint.md` |
| Native Romanian linguistic review | **Blocked / Not run** (owner/native speaker) | Machine-assisted catalog; prioritized 389-row CSV all `unreviewed`; `docs/romanian-review-rc2.md` |
| Physical desktop, keyboard-only, screen reader, multi-monitor, real HiDPI | **Blocked / Not run** (owner manual) | Offscreen screenshots/tests do not substitute; `docs/owner-acceptance-kit-rc2.md` |
| Project license selection | **Blocked** (owner decision) | No license chosen; owner must decide before distribution |
| Production signing key / public signing / publication / upload | **Blocked** (owner decision) | No key, signature, public release or upload created; local verified package only |
| HardwareScope real telemetry-window artifact and agreed contract-erratum changes | **Unresolved / Blocked** | Requires external HardwareScope fix and coordinated clarification; FirmwareScope v1 semantics unchanged |

## Owner-controlled steps before any final 1.0.0

1. Review and sign off the robustness fixes and evidence in `docs/qualification-rc2.md`,
   `docs/crash-investigation-rc2.md`, `docs/endurance-rc2.md`, `docs/fault-injection-rc2.md`,
   `docs/hardwarescope-integration-rc2.md` and `docs/screenshot-manifest-rc2.md`.
2. Complete physical desktop/accessibility/HiDPI/multi-monitor and native Romanian review using
   `docs/owner-acceptance-kit-rc2.md` and `docs/romanian-review-rc2.md`; record actual host,
   display, assistive technology, findings and any fixed defects.
3. Select the project/metadata license only when authorized; regenerate/validate optional AppStream
   metadata and rebuild/repackage under final license/version settings if changed.
4. Coordinate with the independent HardwareScope project on the two v1 contract ambiguities
   (binary64 canonical serialization and legacy conversion payload shape) and its telemetry export
   validator defect; do not change frozen v1 semantics silently or claim agreement where recorded
   results differ.
5. Produce a production signing key only under explicit owner release authority, verify checksums
   in an isolated clean install, and publish only when authorized. No production key material,
   upload, public GitHub release or final 1.0.0 promotion exists now.

## Candidate identity

- Version: **1.0.0-rc.2** (`kAppVersion`/parser/display/package version). CMake numeric base remains
  1.0.0 with explicit RC display/package suffix; not labeled final 1.0.0.
- Baseline: verified rc.1 `f254af0`, preserving 0.9.0 `665fcae`; local verification, final package
  checksum, reproducibility hashes and CI evidence are recorded in `docs/checkpoint.md`.
- Recommended next action: close owner/external gates and re-run the qualification matrix on the
  intended release host, then promote the version only with recorded evidence.
