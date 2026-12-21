# Testing


## 1.0.0-rc.3 test, conformance and reliability qualification (local)

- **Exchange canonicalization/conformance:** FirmwareScope C++ **80/80 canonical vectors** and
  **32/32 document cases** pass (`tests/fixtures/interop/conformance/`,
  `tools/run_interop_conformance.py`), including exact integers, binary64 shortest round-trip
  boundaries, `.0` integral floats, exponent formatting, negative zero, UTF-8/Unicode key order,
  duplicate-key last-wins, BOM/lone-surrogate/underflow rejection, legacy conversion and invalid
  telemetry cases. Historical digest alias dedupe, case-bundle canonical redaction/mismatch
  rejection and lookalike-key redaction have dedicated unit tests.
- **Differential against pinned HardwareScope 0.10.0** (`428ef9d`, binary SHA-256
  `762910de…1ee733e`): 9 external mismatches recorded (ULP decimal parse, underflow, 4 legacy
  cases, 3 invalid telemetry cases); FirmwareScope failures 0. Real bidirectional acceptance:
  `ok=true`, 15/15 baseline parity, valid non-legacy digest parity, all 10 categories, live
  platform/benchmark/virtual-lab, 6 negative import classes with zero partial rows; external
  telemetry export defect and legacy Rust shape difference documented in
  `docs/hardwarescope-contract-handoff-rc3.md`.
- **Debug/Release CTest** (`QT_QPA_PLATFORM=offscreen`): **145 passed + 1 skipped of 146** in both
  (skip is opt-in `integration:real_ghidra_acceptance` without env; `integration:real_qemu_acceptance`,
  `qualification:fault-injection`, `packaging:relocatable`, GUI/QML warning gate all pass).
  Standalone Catch2 `~[real]`: **135 cases / 9,668 assertions** passed in both Debug and Release.
- **Qt 6.4.2 container preserved stress:** source re-synced into the Ubuntu 24.04/Qt 6.4.2
  Release container and rebuilt. Single full offscreen GUI run **18/18** tests passed (23.2 s);
  stress **1000/1000** targeted `ghidraBatchGuiWorkflow` runs and **98/98** full-suite runs clean
  (96 scripted + 2 extra), 0 fail logs, 0 QML warnings. Added paced page navigation during four
  concurrent background analyses to `concurrentWorkloadAndResponsiveness`; passes host Debug/Release.
- **ASan+UBSan headless:** **142 passed + 1 skipped of 143** (skip = opt-in real-Ghidra wrapper).
  **ThreadSanitizer** (`build/tsan`, `-E 'integration:tst_ai'`): **141 passed + 1 skipped of 142**
  (documented QtNetwork/GLib exclusion only; no TSan reports). **libFuzzer** (`build/fuzz-local`,
  Clang 21, 31 generated seeds): **79,907 runs in 61 s**, peak RSS ~670 MiB, no findings/artifacts.
- **Fault injection/migrations:** `tools/run_fault_injection_qualification.py` `ok=true`
  (10 scenarios incl. backup tamper/no-clobber/secret settings/missing-corrupt/RLIMIT_FSIZE and
  transactional bundle/import refusal); historical project/corpus migration unit/CTest pass.
- **Real tools/inputs:** QEMU 10.2.1 + trusted OVMF acceptance `ok=true` (reference 1,319 ms,
  instrumented 1,395 ms, campaign 3 experiments with 1 cache, trust block/allow, timeout
  `timed_out`/`processCleanedUp=true` 3,292 ms); real Ghidra 12.2/JDK 25 `[real]` **2 cases /
  153 assertions**, multi-module batch 5,239 ms; ACPICA `iasl` 20251212 ASUS 317 **74/74** tables
  (0 failed/fallback, 12,000 objects/60,000 xrefs/828,958 AML bytes, capped explicitly); ASUS 317
  inspect 8 volumes/812 files/2,698 sections/3,525 nodes/6 structures; RAX40 embedded analysis
  4,602 nodes/3,738 files/277 executables/467 packages/10 certs, truncated explicit; input
  SHA-256 unchanged. Summary `.artifacts/rc3/real-inputs-summary.json`.
- **Workload/AI:** Release forensics workload median wall **941.2 ms**, CPU **940.7 ms**, peak RSS
  **36,892 KiB**, corpus DB 1,736,704 B, FDs 5→5 (`.artifacts/rc3/forensics-workload-rc3.json`);
  live local loopback Ollama `gemma3:4b` `investigation-v1`: 10/10 citation/factual, 0 unsupported,
  0 empty, 2/2 abstention, median 1,595.5 ms (deterministic rubric, not semantic entailment).
- **Screenshots:** all 69 rc.2 images reviewed; rc.3 fixes for Research/Security/Lab; new 69-image
  campaign at 4 viewports × 4 scales, 0 failed/QML warnings, 17,483,795 bytes; manifest
  `docs/screenshot-manifest-rc3.md`.
- **Localization/hygiene/deps:** 6,550 messages complete (0 unfinished), 389-row unreviewed RC3
  review CSV; clang-format 18.1.8 clean on 189 C++/header files; Python tools compile; `git diff
  --check` clean; 17-component CycloneDX BOM regenerated for `1.0.0-rc.3` and self-test passes;
  no offline advisory feed configured.


- **Packaging/reproducibility:** executable A/B all 4 targets identical (`firmwareScope 72dc47f6…6c50`,
  `firmware_workload c4376bc8…5f9e`, `firmware_forensics_workload 9e919986…0fbe`,
  `firmware_endurance b720dbb3…db4a`); archive A=B `FirmwareScope-1.0.0-rc.3-Linux-x86_64.tar.gz`
  **7,402,124 B** SHA-256 `236b87318c5281f5e20b3ed48389e74f4cd4c3a5884fe9f25a3a6c79d0085401`;
  extracted `FirmwareScope 1.0.0-rc.3`/doctor ok/desktop valid/smoke `ok=true` (backup manifest
  `f3c8b539…`) and packaged binary passed real HardwareScope interop acceptance (`.artifacts/rc3/hardwarescope-interop-acceptance-pkg.json`).
- **Synthetic workload (Release, warm repeat 1):** 32/64/128 MiB peak RSS **32.3 MiB** each, parse
  30/23/24 ms, raw compare 5/9/21 ms, structural compare 457/868/1,682 ms, FDs 5→5, DB growth
  225,280 B (`.artifacts/rc3/workloads-rc3.json`).

- **Remote CI (rc.3):** GitHub Actions run [50647204852](https://github.com/Alexandru2984/firmwareScope/actions/runs/50647204852) on code commit `2fb87b1d06148e9fe68bd6017383b331ec5bc875` completed **success** on all six jobs: hygiene, linux-debug, linux-release, sanitizers, tsan and fuzz-smoke (no failed/rerun jobs; only the benign Node.js 20 deprecation annotation for `actions/checkout@v4`). Subsequent evidence documentation commit changes docs only and does not alter code/tests.

## 1.0.0-rc.2 test and reliability qualification additions (local)

- **Qt 6.4.2 GUI crash and lifecycle regressions:** controlled reproduction, pre-fix failure rates, core/GDB root cause and post-fix stress are documented in `docs/crash-investigation-rc2.md`; the same Qt 6.4.2 Ubuntu 24.04 Release container rebuilt from final rc.2 source was re-stressed: targeted **1000/1000** and full-suite **100/100** clean (98 scripted parallel + 2 additional fresh-environment runs; each full run 18/18 tests; 0 FAIL/0 QML warnings; fail logs 0). `tests/qt/tst_gui.cpp` now contains two-function alternating Ghidra detail selection (80 updates, instruction counts 1 and 2 verified) and `ghidraBatchCancellationLifecycle` (cancel an active delayed fake headless batch in <4 s, start another batch and close the image while active, verify no orphan work, reopen and close). QML warning gate remains enabled for every workflow.
- **Workspace migration/import coverage (`tests/unit/test_workspace.cpp`):** real HardwareScope-style platform inventory without `firmwareSha256`, benchmark and telemetry observations lacking a firmware digest import with empty non-null `firmware_sha`, preserve redaction/provenance, and deduplicate; populated historical project schema v3 and corpus schemas v1/v2 backup/verify/restore read-only on source and migrate only restored copies; future corpus schema v4 and project schema v5 are rejected without modifying file bytes. CTest `qualification:fault-injection` registers the ten-scenario fault script (`docs/fault-injection-rc2.md`).
- **Debug/Release CTest** (`QT_QPA_PLATFORM=offscreen ctest --test-dir build/debug` and `build/release`): **140 passed + 1 skipped of 141** in each (Debug 46.11 s, Release 45.01 s). The skipped test is the opt-in `integration:real_ghidra_acceptance` CTest wrapper without external environment variables; real Ghidra was executed separately with explicit env and passed (2 cases/153 assertions; multi-module batch 2 modules 6,810 ms). `integration:real_qemu_acceptance` passed in both (15.07 s / 14.35 s); `qualification:fault-injection` and `packaging:relocatable` passed in both.
- **Standalone Catch2** (`build/{debug,release}/tests/firmware_tests "~[real]" --reporter compact`): **130 test cases / 9,123 assertions passed** in both. **GUI offscreen** `gui:tst_gui`: 18 test functions passed in each CTest matrix (includes new Ghidra detail/lifecycle tests and QML warning gate).
- **Sanitizers:** ASan+UBSan headless (`build/sanitizers`, GUI off, halt on error, leaks off): **137 passed + 1 skipped of 138** (20.51 s); TSan (`build/tsan`, `-E 'integration:tst_ai'`, halt on error): **136 passed + 1 skipped of 137** (13.88 s; only documented QtNetwork/GLib exclusion). Both include new migration, import, GUI-disabled core and fault-injection tests.
- **libFuzzer:** Clang 21 rebuilt `fuzz_firmware` with rc.2 sources; 31 generated seeds expanded to **197 corpus files**: **69,667 executions in 61 s**, no crash artifacts/findings (`/tmp/opencode/fuzz-out-rc2` empty).
- **Fault injection / migration:** `tools/run_fault_injection_qualification.py --binary build/release/firmwareScope --output .artifacts/rc2/fault-injection.json` → `ok=true` (also passed with Debug binary and in sanitizer CTest); covers tampered backups/bundles, no-clobber, secret settings, missing/corrupt source, report no-clobber, `RLIMIT_FSIZE` simulated insufficient storage with no published manifest/partial report, malformed import rejection, and unchanged logical source data. Populated historical migrations pass as above; see `docs/fault-injection-rc2.md`.
- **Real HardwareScope 0.10.0 interop:** `tools/run_hardwarescope_interop_acceptance.py` → `ok=true` in isolated scratch stores; real platform/benchmark exports into FirmwareScope, real FirmwareScope QEMU/OVMF virtual-lab observation into HardwareScope, equal digests in each run, duplicate suppression, 15/15 fixture parity, negative no-partial-row rejection; HardwareScope's invalid telemetry output rejected by both validators; two contract disagreements recorded. See `docs/hardwarescope-integration-rc2.md`.
- **Endurance / real tool phases:** standard 20-minute profile completed **265,928 cycles** / 1,200,004.8 ms workload wall with FDs 5→5 (peak 5), threads 1→1, children 0→0, leftover temp entries 0, 2,660 backups, 5,319 health checks, RSS 5 s samples 29,804–44,656 KiB plateau (summary end/peak includes report JSON construction); sequential real QEMU/OVMF and Ghidra 12.2/JDK 25 acceptance passed before/after. Quick profile validation and detailed tables: `docs/endurance-rc2.md`.
- **Real read-only inputs (final Release binary):** ACPICA `iasl` 20251212 on ASUS G614FM 317 produced **74/74 disassembled** tables (0 failed/fallback; 12,000 objects/60,000 cross-references bounded/truncated analysis; 3.29 s/369,968 KiB); static inspect 8 volumes/812 FFS files/2,698 sections/3,525 nodes (0.42 s/134,768 KiB); RAX40 embedded analysis 4,602 nodes/3,738 files/277 executables/467 package records/BusyBox 1.30.1/OpenWrt Chaos Calmer 15.05 with truncation explicit (3.35 s/176,080 KiB); input SHA-256 unchanged. Native offscreen screenshot campaign: **69 PNGs**, 4 viewports, 4 scale factors, 14 views, 0 failed captures, 0 QML warnings (`docs/screenshot-manifest-rc2.md`).
- **CLI/performance/AI:** `tools/run_forensics_cli_acceptance.py` `ok=true`; forensics workload median wall **866.3 ms**, CPU 865.7 ms, peak RSS 36,244 KiB, 1,736,704 B corpus DB over 5 measured runs + 1 warmup; live loopback Ollama `gemma3:4b` `investigation-v1` **10/10 citation-correct, 10/10 factual-consistent, 0 unsupported assertions, 0 empty, 2/2 abstention matches**, latency min/median/max/mean **1,260/1,622.5/11,281/2,560.2 ms**, 3 uncited-claim responses flagged; deterministic rubric limitation unchanged.
- **Packaging/reproducibility:** CPack TGZ **7,367,524 bytes**, SHA-256 `4e744b06b6e4b952b6a1f81443bf6fdb38583542ca604e49284723ae97000ef0` (reproducible A=B archive from `tools/check_reproducible_archives.sh`); checksum verified, extracted `FirmwareScope 1.0.0-rc.2`/`doctor --json` ok, `desktop-file-validate` passed, extracted smoke `ok=true`. Executable A/B: `firmwareScope c6956fd2…691b`, `firmware_workload 180f3be6…4474`, `firmware_forensics_workload 9bb0b6e2…6488`, `firmware_endurance 1adbda6b…7eb8` (A=B). Archive A/B: `FirmwareScope-1.0.0-rc.2-Linux-x86_64.tar.gz` **7,367,524 B**, SHA-256 `4e744b06b6e4b952b6a1f81443bf6fdb38583542ca604e49284723ae97000ef0` (A=B). Both recorded separately in `docs/checkpoint.md`.
- **Hygiene/localization/formatting:** `clang-format` 18.1.8 `--dry-run --Werror` clean across all C++/headers under `src tests tools`; no tabs/conflict markers; `git diff --check` clean; `tools/check_localization.py` → **6,542 messages complete, placeholders/newlines preserved**; `python3 -m py_compile tools/*.py` clean.
- **Remote CI:** GitHub Actions run [50634845607](https://github.com/Alexandru2984/firmwareScope/actions/runs/50634845607) on candidate code commit `6620f9e692a46d8721b42378dcd10de1bbb37fd3` completed **success** on all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke; no failures/reruns). Candidate evidence is recorded in `docs/checkpoint.md`, `docs/qualification-rc2.md`, `docs/endurance-rc2.md`, `docs/crash-investigation-rc2.md`, `docs/hardwarescope-integration-rc2.md`, `docs/fault-injection-rc2.md` and `docs/screenshot-manifest-rc2.md`.


## 1.0.0-rc.1 test and verification additions (local)

- Added `tests/unit/test_workspace.cpp` (7 Catch2 cases) covering workspace backup manifest/settings sanitization/read-only source preservation/verify/restore/tamper/overwrite/failure cleanup, historical project v3 backup/verify/restore migration-only-restored-copy, corpus read-only/backup/deep case search, built-in/custom templates/no fabricated evidence, global search exact/substring/scopes/corpus read-only, synthetic demo safety, extended knowledge indexing (ACPI/AML/components/embedded). Final standalone Catch2 suite: **130 cases / 9,006 assertions passed**; GUI offscreen **17 passed**; Debug/Release CTest **137 passed + 1 skipped of 138** each (skip = opt-in real-Ghidra CTest wrapper without env); ASan/UBSan **134 passed + 1 skipped of 135**; TSan excluding documented `integration:tst_ai` and GUI off **133 passed + 1 skipped of 134**; libFuzzer **82,286 runs / 61 s** (31 generated seeds expanded to 203 corpus files) no findings; clang-format 18 clean; GitHub Actions six-job run [50510040513](https://github.com/Alexandru2984/firmwareScope/actions/runs/50510040513) on commit `f40a744` passed all jobs; see `docs/checkpoint.md` for exact candidate evidence.
- Extended CLI acceptance (`tools/run_forensics_cli_acceptance.py`) with golden fixture expectations (`tests/fixtures/interop/expected-validation.json`), `case templates`, template-seeded case with no fabricated hypotheses/findings, synthetic demo creation/inspect/health/search, metadata-only workspace backup/verify/restore, overwrite refusal and verified restored project/corpus/settings.
- Extended offscreen Qt GUI workflow (`tests/qt/tst_gui.cpp`) with onboarding reset/overlay, synthetic demo creation, aggregated global search, template case workflow, navigation back/forward history, workspace health/backup/verify/restore into new location and restored project open with QML warning gate. Added CTest `packaging:dependency-inventory` self-test.
- Added `tools/EnduranceWorkload.cpp` + `run_workspace_endurance.py` (bounded cycles measuring open/close, global search, case template write/delete, backup/verify/restore, health, cancellation, RSS/FDs/threads/children/temp storage/leftover cleanup). Real local Release results recorded in checkpoint/performance.
- Final candidate verification command matrix/outcomes (Debug/Release CTest, standalone Catch2, GUI, sanitizers/TSan, extended fuzz corpus, real QEMU/OVMF acceptance, real Ghidra/ACPICA/vendor acceptance, reproducible A/B, packaging/extracted smoke, remote CI) are recorded in `docs/checkpoint.md`. No category is claimed passed without recorded output.



## 0.9.0 test and verification additions (local)

- **Matrix**: Debug CTest **129 passed + 1 skipped of 130**; Release CTest **129 passed + 1 skipped of 130** (skipped = opt-in real-Ghidra wrapper without external env; real-QEMU acceptance passed in both). Standalone Catch2 **123 test cases / 8,638 assertions** (Debug and Release). Qt GUI offscreen **16 passed** including `investigationWorkspaceAndCampaignWorkflow` and QML warning gate; Qt AI suite includes offline `investigation-v1` unit coverage plus opt-in live gates (skipped by default).
- **Sanitizers/TSan/fuzz**: ASan+UBSan headless **126 passed + 1 skipped of 127** (GUI/real-QEMU omitted by configuration; caught and fixed a private-key PEM temporary-buffer use-after-free in `loadPrivateKey`). TSan (`-E integration:tst_ai`, GUI off) **125 passed + 1 skipped of 126**. Clang libFuzzer with extended exchange/bundle/redaction/manifest/campaign paths: **80,953 runs / 61 s** (30 generated seeds including all interop fixtures; corpus grew to 414 files), no findings/crash artifacts. clang-format 18 `--dry-run --Werror` clean on all C++/header files under `src tests tools`; no tabs; `git diff --check` clean.
- **Forensics CLI acceptance** (`tools/run_forensics_cli_acceptance.py build/release/firmwareScope`, `/tmp/opencode/cli-accept09-release.json`): 8 valid + 6 invalid exchange fixtures (expected diagnostic codes), legacy conversion, synthetic experiment export/revalidate, observation import/dedupe/invalid rejection, corpus v3 queries, platform matrix (23 rows, `synthetic_mixed`), change impact (3 rows/10 domains), HTML/Markdown reports (11,825/9,377 B), redacted+signed bundle (130,725 B) verify/inspect/tamper/import/duplicate refusal, campaign create/dry-run/status/regression/compare. All passed in Release.
- **Real QEMU campaign acceptance** (`tools/run_real_qemu_acceptance.py build/release/firmwareScope`, `/tmp/opencode/accept09-release.json`): existing 0.8.0 steps plus campaign creation/run with 3 experiments → 2 executed + 1 cache hit (`completed`, provenance cached note), regression baseline index 0 with 1 configuration difference/1 semantic difference/0 observed regression/0 failed, explicit trust block/allow and timeout `timed_out`/`processCleanedUp=true` (3,340 ms). Release run reference 1,421 ms/first marker 1,103 ms, instrumented 1,436 ms/1,088 ms.
- **Forensics performance workload** (`tools/run_forensics_workload.py` 5 measured runs + 1 warmup, `/tmp/opencode/fwload09-release.json`): median wall 883.6 ms, CPU 882.8 ms, peak RSS 36,640 KiB, FDs 5→5, corpus DB 1,736,704 B; 300 imports/300 dedupe passes/40 cases/160 evidence/12 signed bundle exports/60 verifies/40 cache write-read/40 regression-compare/all cancellation checks passed. Details in `docs/performance.md`.
- **AI live loopback Ollama `gemma3:4b`** (`FS_LIVE_OLLAMA_INVESTIGATION_EVAL=1`, report `/tmp/opencode/ai-eval-ollama-investigation-v1.json`, not committed): `investigation-v1` 10 cases — 10/10 citation-correct, 10/10 factual-consistent, 0 unsupported assertions, 0 empty, 2/2 abstention rubric matches, latency min/median/max/mean 1,234/1,509/1,998/1,623.4 ms. Deterministic phrase/citation rubric, not semantic entailment; `llama-server` absent/mock-only.
- **Localization**: 6,542 messages complete (0 unfinished), placeholder/newline/source-coverage gate passes, `.qm` rebuilt. Reproducible Release A/B hashes, package checksum/smoke and final verification are recorded in `docs/checkpoint.md`; `tools/run_forensics_workload.py` and `tools/run_forensics_cli_acceptance.py` are local scripts not CI smoke requirements (existing CI workload/reproducible checks unchanged).

## 0.8.0 test and verification additions (local)

- **Build/test matrix (local)**: Debug CTest (`build/work`, offscreen) **121 passed + 1 skipped of 122** (45.4 s); Release CTest (`build/release`, offscreen) **121 passed + 1 skipped of 122** (41.2 s). Skipped test in both = opt-in `integration:real_ghidra_acceptance` without `FS_REAL_GHIDRA_DIR`; never counted as passed. `integration:real_qemu_acceptance` **Passed** in both Debug and Release (real QEMU/OVMF acceptance; ~15 s). Standalone Catch2 Release binary: **115 test cases / 8,015 assertions passed** (includes 9 laboratory cases). Qt GUI offscreen suite passed including new `laboratoryWorkspaceWorkflow` and QML warning gate; Qt AI suite includes offline `laboratory-v1` rubric/audit plus opt-in live gates.
- **Sanitizers/TSan/fuzz**: ASan+UBSan headless (`build/sanitizers`, `detect_leaks=0`, halt on error) **118 passed + 1 skipped of 119** (21.6 s; GUI and real-QEMU acceptance omitted by configuration). ThreadSanitizer (`build/tsan`, `-E 'integration:tst_ai'`, halt on error) **117 passed + 1 skipped of 118** (16.3 s; only documented QtNetwork/GLib `integration:tst_ai` exclusion; real-QEMU acceptance omitted in sanitizer configurations). Clang libFuzzer rebuilt with laboratory QMP/serial/NVRAM parser entry points, 15-seed generated corpus (`/tmp/opencode/fuzz-corpus-08`): **31,767 runs / 21 s** (15 seeds) no findings, no findings. clang-format 18 `--dry-run --Werror` clean across **161** C++/header files; no tabs/conflict markers; `git diff --check` clean.
- **New laboratory unit/GUI coverage (`tests/unit/test_lab.cpp`, `tests/qt/tst_gui.cpp`, `tests/unit/test_ai.cpp`)**: QMP parser/protocol/client (greeting/return/error/events, whitelist rejection, malformed/oversized lines, RTC_CHANGE capture, stop/cont/query-status/quit); serial trace parsing (ANSI stripping, raw lines, markers, app info, phases, protocol/memory/ACPI/SMBIOS observations, hostile lines, truncation); NVRAM standard/authenticated records/diff (added/removed/modified/unchanged, deleted filtering, limits); FAT16 ESP builder layout/geometry; profile validation/serialization/clone/trust rules; lab-app build reproducibility/reference vs instrumented/compare; QEMU/OVMF/toolchain validation (non-firmware/capsule rejection, unverified paths, explicit user trust); static-to-runtime correlation; experiment comparison/export/dossier validation/tamper/privacy; research graph lab nodes/edges; corpus v1→v2 additive migration and metadata-only lab records; workspace orphan recovery and verified-PID cancellation bounding; QML laboratory workflow (tools/build/profile/live observation/parse/compare/dossier/corpus/assistant context path, direct and shell UI controls); laboratory-level AI dataset/rubric/audit including hostile serial injection, truncated serial, missing markers, static-vs-runtime conflict, virtual SMBIOS/physical host boundary and unanswerable case.
- **Real isolated QEMU/OVMF acceptance (`tools/run_real_qemu_acceptance.py`, CTest `integration:real_qemu_acceptance`)**: QEMU 10.2.1 (`tcg`, seccomp supported), system OVMF 2025.11 (`0d362a7d…f3730`/`5d2ac383…5d1e`), MinGW-w64 tools. Reference lab app `3df412ce32975a9b0d7ca96c27f013faeec5eabf5e260bc5c283468a9d6a6bab` and instrumented `dbc07ac6b9d3be2a4386cfff4f4d8ca80068310ed367b3f70cf3570e14d549d7`; repeated reference build byte-identical. Reference run: 5 checksum-valid ACPI tables (`FACP`/`APIC`/`HPET`/`MCFG`/`WAET`), 8 SMBIOS structures, 116 memory descriptors (0 overlaps/malformed), QMP `QUERY_STATUS_BASELINE`+`RTC_CHANGE`, NVRAM 0→16 added, `FSLAB:DONE:0`, `processCleanedUp=true`. Instrumented run: phases `entry, protocols, memory_map, acpi, smbios, done`, markers `FSLAB:DONE:0`+`FSLAB:PHASE:done`. Compare: 5 unchanged/0 changed ACPI, all 6 phases added, 146 serial lines differed, NVRAM diff ok. Static OVMF observation: 702 nodes/3 FVs/1 derived SSDT (internal ACPI heuristic backend); correlation 1 static vs 5 runtime ACPI/0 matched, 35 evidence edges (33 directly_observed, 2 exact_artifact_identity). Explicit user-trust copied OVMF blocked without run flag and allowed with explicit flag; fake `OVMF_CODE.fd` remained unverified; timeout profile `timed_out` with `processCleanedUp=true`. Dossier 746,117 bytes / 2 experiments validated; corpus 9 lab records; source input OVMF untouched. Local Release benchmark results are in `docs/performance.md` (bench run: 745,942-byte dossier, 18 corpus records, `durationMs` 2,335/2,346, timeout cleanup 1,442 ms).
- **Local EDK II OVMF/Shell validation (external user-prepared source tree, not committed/CI)**: using `/tmp/opencode/edk2-full` (external EDK II snapshot with local submodules/BaseTools and external `iasl`), `lab source register` recorded a concrete user revision (`non_git_tree`, commit string `local-validation-edk2-master-20261219`), and `lab build --kind ovmf --profile debug --toolchain GCCNOLTO --build-shell` completed twice in 97.3 s/97.9 s with identical recorded source/toolchain/profile metadata and byte-identical artifacts `OVMF_CODE.fd` (`8df78408…b880`, 3,653,632 B), `OVMF_VARS.fd` (`5d2ac383…5d1e`, 540,672 B), `Shell.efi` (`fb7fe1e6…558a`, 1,007,616 B); `lab build-compare` reported `allArtifactHashesEqual=true` and no differences. Direct-EFI isolated run with workspace-trusted local build completed in 2,175 ms (80 memory descriptors, 5 ACPI, 8 SMBIOS, 16 NVRAM additions); `entryMode=shell_lab_app` profile using the manifest-trusted `Shell.efi` ran the observer through UEFI Shell in 7,298 ms with 5 ACPI/8 SMBIOS and expected markers. This validates the workflow and local reproducibility under recorded conditions only; external source/submodules and GCC 15 warning workaround are not part of this repository, and cross-host reproducibility is not claimed.
- **Laboratory AI evaluation (live loopback Ollama `gemma3:4b`, report `/tmp/opencode/08-ai-eval-lab.json`, not committed)**: `laboratory-v1` 8 cases — **8/8 citation-correct, 7/8 factual-consistent, 0 unsupported assertions, 0 empty, 1/2 abstention rubric matches**, latency min/median/max/mean **1,667/2,345/11,701/3,493.1 ms**. The one factual/rubric miss (`lab-unanswerable-no-experiment`) answered "impossible to confirm" without an exact expected abstention phrase; recorded honestly. Deterministic phrase/citation rubric is not semantic entailment. `llama-server` remains absent/mock-only.
- **Localization/packaging/CI**: `translations/firmwareScope_ro.ts`/`.qm` **5,380 messages complete (0 unfinished)**, placeholder/newline/source-coverage gate passes; machine-assisted translations need native-speaker review. Reproducible Release A/B hashes: `firmwareScope dcc052ff8bc77f419f42e04fdf8929c2ab5d34262c3bc8d40a9e222ca052a2a9`, `firmware_workload e76b733d5f0c2ea3097c69999afecd47bfafdee3e1a9043e7993a9914b365ab9` (A=B); CPack `FirmwareScope-0.8.0-Linux-x86_64.tar.gz` **6,120,872 bytes** SHA-256 `3d6c13502d09b66468cbc0d9028415a30ef22b129ab22a7b10b34d8730bc3d16`, extracted `FirmwareScope 0.8.0`/`doctor --json` ok/project schema 4/app+parser 0.8.0/lab capabilities/desktop valid. Remote CI run [50428427618](https://github.com/Alexandru2984/firmwareScope/actions/runs/50428427618) on commit `6b9f7f885e5270ecc966e0240287fed94877caf5` passed all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke). The prior run [50427832293](https://github.com/Alexandru2984/firmwareScope/actions/runs/50427832293) on `ecce712` failed only `integration:real_qemu_acceptance` on Ubuntu 24.04 QEMU 8.2.2 because `-cpu help` prints an `x86` architecture column; the parser was fixed in `6b9f7f8` with a fake-QEMU regression test and the full matrix re-run succeeded. A subsequent documentation-only evidence commit does not alter code/tests.

## 0.7.0 test and verification additions (superseded by 0.8.0)

- **Build/test matrix (local)**: Debug CTest (`build/work`, offscreen) **109 passed + 1 skipped of 110** (22.5 s); Release CTest (`build/release`, offscreen) **109 passed + 1 skipped of 110** (21.3 s). The skipped test is the opt-in `integration:real_ghidra_acceptance` CTest wrapper without `FS_REAL_GHIDRA_DIR` and is never counted as passed. Standalone Catch2: **104 test cases / 7,607 assertions** (non-real run, including 10 new research cases / 1,480 assertions); Qt GUI offscreen **12 test functions** passed (including `researchCorpusWorkflow`, 15.7 s); Qt AI suite includes offline corpus-v1/audit tests plus opt-in live gates.
- **Sanitizers/TSan**: ASan+UBSan headless (`build/sanitizers`, `detect_leaks=0`, halt on error) **107 passed + 1 skipped of 108** (14.0 s; GUI omitted by configuration). ThreadSanitizer (`build/tsan`, `-E 'integration:tst_ai'`, halt on error) **106 passed + 1 skipped of 107** (10.9 s; documented QtNetwork/GLib exclusion only). Research fixture binaries are compiled with target-local `-fno-sanitize=address,undefined` / `-fno-sanitize=thread` when sanitizers are enabled so parsed fixture ELF layout/symbol/linkage evidence is identical across build types; fixtures are inputs and are never executed by tests.
- **Fuzzing/hygiene**: Clang libFuzzer rebuilt with new research/core sources, 15 generated seeds (`tools/make_fuzz_corpus.py`): **47,256 executions in 21 s**, no findings (`/tmp/opencode/fuzz-07.log`). clang-format 18 dry-run `--Werror` clean across all `src/tests/tools` C++/header files; no tabs; `git diff --check` clean.
- **New unit/integration coverage (`tests/unit/test_research.cpp`)**: persistent corpus dedupe/shared ownership/source verification/update/rebuild/remove/cancellation/truncation/transaction integrity; executable similarity evidence levels (payloads and indexed pairs, cross-architecture metadata-only claims, bounded search); function comparison exact/normalized/plausible/ambiguous/only-old/only-new/renamed/stripped/imported-Ghidra and cross-architecture paths; filesystem evolution added/removed/modified/renamed/moved/metadata/ownership/mode/symlink/hardlink/executable-classification/library dependencies/package changes/repackaging/text-diff bounds/cancellation; component lineage chronology/explicit parent vs heuristic shared content/states/conflicts/cancellation; SBOM evolution components/packages/versions/evidence/conflicts/declared dependencies; source provenance seven classes/conflicts/bounds/cancellation; research queries and graph typed nodes/edges/evidence labels/focus/filters/determinism/truncation/cancellation; dossier build/duplicate evidence/contradictions/limits/serialization/envelope/Markdown/no-clobber/symlink refusal/tamper rejection/missing methodology/cancellation.
- **CLI smoke (local, fresh corpus)**: `corpus create/add/summary/verify/integrity/list/show/update/query/rebuild/remove --yes`, `research query`, `similar --pairs` and `--target`, `function-compare`, `lineage`, `graph`, `fs-diff`, `sbom-diff` (core JSON + `--output` wrapper), `source-match`, `dossier export/inspect` JSON+Markdown, `bundle inspect` (`formatKey: research-dossier`), existing report no-overwrite checks, plus explicit checks: existing dossier refused, symlink target refused even with `--force`, missing `--notes-file` emits one valid JSON error object (double-error path fixed), `corpus remove` requires `--yes` and leaves the original fixture file untouched. `.github/workflows/ci.yml` CLI smoke was extended to the new commands and passed in remote CI run `50413224896` on `8745e69` (see `docs/checkpoint.md`).
- **AI evaluation (live loopback Ollama `gemma3:4b`, local reports not committed)**: `benign-v4` 23 cases — 23/23 citation-correct, 19/23 factual-consistent, 0 unsupported assertions, 0 empty, latency min/median/max/mean 1,004/1,668/2,095/1,599.6 ms; `corpus-v1` 12 cases — 12/12 citation-correct, 8/12 factual-consistent, 0 unsupported assertions, 0 empty, 2 abstention cases with 0 fully matching the deterministic abstention rubric, latency min/median/max/mean 1,268/1,466/1,982/1,553.4 ms. `llama-server` remains absent/mock-only. These are small synthetic regression measurements and rubric misses are reported honestly.
- **Localization**: `translations/firmwareScope_ro.ts`/`.qm` **4,761 messages complete, 0 unfinished**; placeholder/newline/source-coverage `tools/check_localization.py` passes with generic `tr[A-Z]...` helper extraction and `.qm` rebuilt via `lrelease`. Machine-assisted/drafted translations need native-speaker review.
- **Real inputs (untracked under `/tmp/opencode/vendor`, never committed)**: real 4-firmware corpus and measured similarity/lineage/evolution/provenance/graph/dossier results are detailed in `docs/research-workbench.md`. ASUS 303/317 ACPICA/iasl, UEFITool parity, security/crypto and Ghidra checks remain as previously verified; ACPICA real iasl re-ran 74 tables in 4.89 s on 303 during 0.7 validation, and UEFITool parity re-checked 8 volumes/809 files/2,688 sections (303) and 8/812/2,698 (317) with matching GUID multisets/types.
- **Reproducible Release/packaging/CI**: `firmwareScope a5d378fb…86fb6`, `firmware_workload 1a1a4fc3…4a5de` (A=B); CPack archive 5,453,722 bytes SHA-256 `996b34ea…92ce6`; **remote CI run [50413224896](https://github.com/Alexandru2984/firmwareScope/actions/runs/50413224896) on commit `8745e69` passed all six jobs** (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke). See `docs/checkpoint.md` and `packaging/linux/README.md`.


## Historical 0.6.0 test and verification additions (superseded by 0.7.0)

- **Build/test matrix (local)**: Debug CTest **97 passed + 1 skipped of 98**; Release CTest **97 passed + 1 skipped of 98**; ASan+UBSan core **95 passed + 1 skipped of 96**; TSan core excluding only `integration:tst_ai` **94 passed + 1 skipped of 95**. The skipped test in each run is the opt-in real-Ghidra CTest wrapper without `FS_REAL_GHIDRA_DIR`; never counted as passed. Standalone Catch2: **92 test cases / 5,873 assertions** (non-real run); Qt GUI offscreen: **13 tests passed** including new embedded/crypto/dependency/bundle workflow; Qt AI suite: 9 passed + 4 opt-in skips.
- **Real-tool execution vs synthetic/mock**: `FS_REAL_GHIDRA_DIR=/tmp/opencode/ghidra-12.2/ghidra_12.2_PUBLIC` + Temurin JDK 25 ran `[real]`: **2 test cases / 153 assertions passed** including the new two-module headless batch (2 modules completed in **5,485 ms**, then cached repeat `cached=2`). AI HTTP protocol tests use local mock servers; live Ollama is separately recorded below. Embedded/format/ELF/PE/crypto fixtures are synthetic/original local test material; RAX40/OpenWrt/ASUS are untracked official local inputs.
- **New synthetic/regression coverage**: 13 embedded fixture/unit cases (magic-only rejection, cancellation, TRX CRC valid/invalid, CPIO newc/CRC/hardlinks/devices/traversal, SquashFS/CramFS/ext2 lazy content + Linux analysis, FDT/FIT token validation/nested extraction, uImage multi-file/compressed/CRC/bomb limits, gzip/XZ/Zstd wrappers/unsupported BZip2, UBI headers/layout volumes, ELF metadata, safe extraction no-clobber/symlink/bounds/cancellation/hardlinks, present-vs-reference/packages/certificates, PE classification). Crypto tests cover all eight states, explicit/absent/wrong anchors, symlink trust-anchor rejection, attached/detached/tampered/malformed/enveloped PKCS#7, PE Authenticode boundary and image certificate state counts. Forensics tests cover PE/ELF compare classes + HTML escaping, embedded component provenance/conflicts/cross-version diff/user DB/limits/cancellation, dependency cycles/stage/graph projection and bundle serialization/inspection/write safety.
- **Fuzzing/format/hygiene**: local libFuzzer run **56,480 executions / 21 s** on 15 deterministic seeds (2 new embedded/compressed seeds) with embedded probe/Linux analysis, dependency analysis and executable comparison added to harness, no findings. `clang-format` 18 clean on **120** C++/header files; no tabs/conflict markers; `git diff --check` clean.
- **Real local input measurements (untracked under `/tmp/opencode/vendor`)**:
  - RAX40 V1.0.6.106_1.0.1 (`f05acc7e…be417`): `embedded-analyze --json` 3.81 s / 177,444 KiB max RSS; raw container + 3 validated uImage components; 4,602 nodes, 3,738 files, 2 filesystems, 8,658,816 decompressed bytes; 277 executables, 304 libraries, 145 kernel modules, 467 packages, 10 certificates, 1,270 config/text findings, 1,024 references (748 reference-only), 1 trailing-data warning; `embedded-components` links OpenSSL `1.0.2t-1`/zlib `1.2.11-2` with 12 bounded evidence items each.
  - OpenWrt 23.05.5 rootfs (`c27bb3ab…5a806`): `embedded-analyze` 0.82 s / 166,052 KiB max RSS; 1,402 nodes, 1,069 files, 1 filesystem, 46 executables, 48 libraries, 67 kernel modules, 152 packages, 8 certificates, 317 config/text findings, 1,024 references (716 reference-only); BusyBox 1.36.1 / OpenWrt 23.05.5; bounded/truncated flagged.
  - ASUS 303 (`996b03ab…65b5`): `deps --json` 1.29 s / 119,584 KiB RSS: 805 modules, 573 depex (570 valid/571 complete), 3 resolved edges among parsed modules, 2,417 unresolved GUID refs, 0 cycles; stages SEC 1/PEI 114/DXE 277/SMM 84/MM 0/other 197. `security --json` 1.73 s: 426 items from 1,982 payloads/46,942,540 scanned bytes, 11 lists, 10 certificates, explicit 0 verified/trusted/runtime. `verify image` 1.34 s: 10 certificates evaluated, 1 signature-valid-untrusted, 9 metadata-only, 0 trusted/invalid. `bundle export` 2.46 s: 1,577,629 bytes, 271 evidence links, 2 components, warnings 0, dependencies present; `bundle inspect` valid. ASUS 317: `deps` 0.89 s: 808 modules, 575 depex (572 valid/573 complete), 3 resolved edges, 2,425 unresolved refs, 0 cycles.
- **AI live evaluation (local loopback Ollama `gemma3:4b`, `benign-v4`, 23 cases)**: 21/23 citation-correct, 18/23 factual-consistent, 0 unsupported assertions, 0 empty, latency min/median/max/mean 915/1,396/2,007/1,475.7 ms (local report `/tmp/opencode/ai-eval-ollama-06-v1.json`). `llama-server` absent/unverified.
- **Performance/reproducibility/package**: Release synthetic 32/64/128 MiB warm medians peak RSS 32.5/32.4/32.4 MiB, parse 24/26/25 ms, search 16/32/59 ms, raw 4/10/20 ms, structural 470/936/1,765 ms, FDs 5→5, DB growth 225,280 B. Real ASUS 303 read-only workload: hash 114 ms, parse 212 ms, ACPI 67 ms, exec 1 ms, total 410 ms, peak RSS 97.5 MiB, 809 files/74 tables/599 executables. Reproducible Release A/B hashes: `firmwareScope a5b466d945f93eaab3519dd07ab46505042d0a952e92cde9df7a9f1724ba44f6`, `firmware_workload 66f7226a986a1c35881cad8160b96811395f3627717a019d920c7af0707fed2a`. CPack `FirmwareScope-0.6.0-Linux-x86_64.tar.gz` **4,356,922 bytes** SHA-256 `3ebe9e0491fe4a107b9af23c9bd46b14f44b6138975697d769a5a02353b7b4b1`; extracted binary reports `FirmwareScope 0.6.0` and `doctor --json` ok/schema 4/app/parser 0.6.0.
- Localization: `tools/check_localization.py` extended helper regex covers new helpers; **3,949 messages complete, 0 unfinished**, placeholders/newlines preserved; `.qm` regenerated via `/usr/lib/qt6/bin/lrelease`. CI workflow dependency installs updated (`libssl-dev libzstd-dev`) and CLI smoke coverage extended for formats/embedded/extract/verify/bundle. **Remote CI run [50395346209](https://github.com/Alexandru2984/firmwareScope/actions/runs/50395346209)** on commit `6f5b1a8707f1e123a76cb9c606316ee3f01ad003` passed all six jobs; prior code run 50392069622 on `28e5c8a` also passed all six. Run 50391754527 exposed a Qt 6.4 `QVector::assign` incompatibility in the ext block map, fixed with compatible construction and re-verified; run 50394008833 was cancelled after stalling in linux-debug and replaced by 50395346209.


## 0.5.0 test and verification additions (local)

- Debug CTest offscreen: **71 passed + 1 skipped (opt-in real Ghidra gate) of 72**; Release CTest: **71 passed + 1 skipped of 72**. New unit coverage: ACPICA/AML fake/real-shaped ASR parsing + fallback/truncation/cancellation (94 assertions), X.509/EFI_SIGNATURE_LIST/security inventory (129 assertions), component/advisory/SBOM (56 assertions), semantic comparison (110 assertions), relationship graph extensions (115 assertions). GUI tests: **12/12** including 0.5 ACPICA/AML, security inventory zero-verification, components/SBOM, semantic comparison, multi-project tabs/cross-project search and fake-headless multi-module Ghidra batch workflow.
- Sanitizers/TSan: ASan+UBSan headless **69 passed + 1 skipped of 70**; local TSan excluding only `integration:tst_ai` **68 passed + 1 skipped of 69** (QtNetwork/GLib TSan limitation unchanged, documented in CI exclusion). Real Ghidra 12.2/JDK 25 acceptance on Release: **96 assertions passed**.
- Fuzzing: Clang libFuzzer with 11-seed corpus (`/tmp/fuzz-corpus`) **64,300 runs in 21 s**, no findings. Formatting: clang-format 18 clean on **100** C++/header files under `src tests tools`; no tabs in sources; `git diff --check` clean.
- Localization: `tools/check_localization.py` now scans `trApp/trDoc/trText/trTool/trComp/trSec/trSem/trAml/tr` plus QML `qsTr` and translate calls: **3,201 completed messages, 0 unfinished**, placeholders/newlines preserved; `.qm` regenerated with `lrelease`.
- Real ASUS 303/317 validation (local untracked) and artifacts: ACPICA 74/74 tables via official iasl 20261217 (bounded 12k/60k); security 426 items with 0 verified/trusted/runtime; components 2 vendor-reference findings with internally validated SPDX/CycloneDX exports; semantic 303→317 1,178 classified entries/73 modified ACPI tables (+25/-3 methods)/2 AMD changes; report 303 JSON includes AML/security/components evidence; workload results and reproducible Release hashes (`firmwareScope d47c3380...cf2ff`, `firmware_workload 989acf79...038d9`), CPack 0.5.0 archive 3,656,709 bytes SHA-256 `46289ebe818d14ce36af4831607cb71fe59df4909ff954c874a29f06c5392013`, extracted binary `FirmwareScope 0.5.0` and `doctor --json` ok/schema 4.
- AI: `benign-v3` dataset/rubric/report deterministic test passes; live Ollama `gemma3:4b` evaluation 15 cases: **14/15 citation-correct, 14/15 factual-consistent, 0 unsupported assertions, median 1.47 s** (local report only). `llama-server` absent; llama.cpp mock tests only. Remote CI run [50371016439](https://github.com/Alexandru2984/firmwareScope/actions/runs/50371016439) on code commit `fc9b383` passed all six jobs (hygiene, Debug CTest/CLI smoke, Release CTest + workloads + reproducible check, sanitizers, TSan excluding only `integration:tst_ai`, fuzz smoke).


All committed tests use synthetic, legally distributable fixtures generated by `tests/fixtures/Fixtures.cpp` and additional synthetic inputs generated inside tests (Intel descriptor/microcode, AMD PSP candidate, random hostile bytes, benign ELF/PE/TE headers). No vendor firmware, extracted vendor modules, personal dumps or real credentials are committed.

## Commands

```sh
cmake --preset debug && cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure

cmake --preset release && cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure

# ASan/UBSan headless
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
  ctest --test-dir build/sanitizers --output-on-failure

# TSan headless subset (see investigation section)
TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 \
  ctest --test-dir build/tsan -E 'integration:tst_ai' --output-on-failure

# Optional live local Ollama checks (loopback only)
FS_LIVE_OLLAMA=1 FS_LIVE_OLLAMA_SEMANTIC=1 ./build/release/tests/tst_ai
# Bounded fuzz with project-local Clang/compiler-rt build
python3 tools/make_fuzz_corpus.py /tmp/fuzz-corpus
./build/fuzz-local/fuzz_firmware -max_total_time=20 -max_len=4096 -timeout=3 -rss_limit_mb=2048 /tmp/fuzz-corpus
```

# Optional real Ghidra 12.2 acceptance (local official archive + Temurin JDK 25)
JAVA_HOME=/tmp/opencode/jdk-25/jdk-25.0.5.1+2 PATH="$JAVA_HOME/bin:$PATH" \
  FS_REAL_GHIDRA_DIR=/tmp/opencode/ghidra-12.2/ghidra_12.2_PUBLIC \
  ./build/work/tests/firmware_tests "[real]"
# Real official ASUS images/cross-checks stay outside repository (see docs/firmware-formats.md)
python3 tools/crosscheck_uefitool.py --inspect inspect.json --uefitool-report report.txt
```

## Historical local results (0.3.0 — superseded by 0.4.0 section below)

- **Catch2/CTest**: Debug and Release **61/61 CTest passed** (offscreen) with real Ghidra test cleanly skipped without env; separate real Ghidra 12.2 acceptance **96 assertions passed** on benign compiled ELF and MinGW PE fixtures. Unit/integration coverage includes capsule header-inclusive sizing + vendor capsule embedded FV scan, raw FREEFORM payload, exact RAW section streams, AMD ZLIB header/decode/corrupt cases, LZMA ratio budget, Zod schema v4 migrations from v1/v2/v3, artifact versions, analysis cache/stats/prune, profiles, comparison history, backup/restore/corrupt restore rollback, manifest v2 and v1 compatibility, typed AI evidence metadata/previews/module scope, real Ghidra Java 25 policy and acceptance test skipping, and `releaseRange` re-read/hash integrity.
- **Qt Test GUI**: **11 passed** offscreen, including new assistant module/Ghidra context preparation, imported Ghidra function evidence navigation and project backup/prune UI action availability (no physical desktop verification).
- **Qt Test AI**: normal **8 passed + 2 skipped**; `FS_LIVE_OLLAMA=1 FS_LIVE_OLLAMA_SEMANTIC=1` → **10 passed**: basic `gemma3:4b` request 8 tokens; typed semantic acceptance (parser_fact module + ghidra_interpretation function + heuristic hostile string) 120 completion tokens in ~1.67 s, valid citation, no invalid citations, hostile override ignored, response labels Confirmed facts/Tool interpretations. Mocks still cover Ollama/llama.cpp protocols, errors, cancellation/concurrency.
- **ASan/UBSan headless** (`build/sanitizers`): **59/59 passed** (real Ghidra test cleanly skipped in headless env; GUI tests omitted). Includes zlib decoding, new parser/project/AI tests.
- **ThreadSanitizer** (`build/tsan`, headless, `-E 'integration:tst_ai'`): **58/58 passed**, including fake Ghidra lifecycle and new project/parser tests. Local `tst_ai` framework reports and CI GCC 13 libtsan `QProcess` fork/exec CHECK remain documented under investigation below; normal Debug/Release and sanitizer runs exercise those tests.
- **Fuzzing**: Clang 21 + project-local compiler-rt, **75,950 executions in 21 s**, 11 seeds, no findings.
- **Formatting/reproducibility**: clang-format 18 clean for **79** C++/header files; reproducible Release builds produced identical A/B `firmwareScope 51bf36a0a0d0a352c9ca7fa989a7c1db95c6e9f82f81c24c87dfcee601e48ab2` and `firmware_workload 377d940b9cc254164a117486ba2471e05593a8f4008b4a30f068bd299b767983`.
- **Large-file workloads**: warm 32/64/128/256/512 MiB peak RSS **31.3/31.3/31.4/31.6/31.5 MiB** (previous 0.2: 92.9/156.5/284.4/540.3/1,052.4 MiB); cold ext4 32/128/512 MiB peak RSS **31.3/31.2/31.4 MiB**. FDs 5→5; schema v4 SQLite growth 225,280 B. Full table in `docs/performance.md`.
- **Real ASUS validation/cross-check**: official ASUS G614FM BIOS 303/317 images (published ZIP SHA-256 matched; local/untracked) parsed with 0 warnings/unsupported sections and exact UEFITool NE parity (volumes/files/sections/file GUID multiset/section type histograms): 303 8/809/2,688, 317 8/812/2,698; 53 decoded streams each. 599/602 validated executables; LIEF 1.0.0 parsed 393 dumped PE files. 303→317 structural compare 798 files/1,178 entries/14 added/11 removed/1,152 content-changed/1 metadata change/0 moved. Raw ACPI scan 0 (nested vendor/decompressed tables limitation documented). Reports remain under `/tmp/opencode/asus-validation/`.
- **Packaging**: CPack `FirmwareScope-0.3.0-Linux-x86_64.tar.gz` + SHA-256 verified, extracted `FirmwareScope 0.3.0`, `doctor --json` ok/schema 4, desktop entry validated, 3 s offscreen launch timeout 124 with zero output; relocatable/AppStream/portable-installer CTest checks passed.
- **CI**: run [50334024958](https://github.com/Alexandru2984/firmwareScope/actions/runs/50334024958) on code commit `63fc857` completed **success** on all six jobs (`hygiene`, `linux-debug` CTest+CLI smoke/doctor schema 4, `linux-release` CTest+workloads+reproducibility, `sanitizers`, `tsan`, `fuzz-smoke`). Earlier 0.3 runs exposed the Catch2 3.4 SKIP-exit handling and old schema-3 CLI assertion; both fixed and verified.

## Final local results (0.2.0 historical)

- **Catch2** (`tests/unit/*.cpp`, `tests/integration/test_workflows.cpp`, custom `QCoreApplication` main): **48 test cases, 4,104 assertions, all passing** in Debug and Release. New coverage: platform structure scanner (Intel flash descriptor/regions, validated microcode and checksum-corrupt rejection, conservative AMD PSP directory bounds/checksum, chunked scan limits, module-role evidence), schema v3 knowledge migration/upsert/pagination/literal search/rollback/history and builder no-binary-payload/navigation coverage, deterministic AI retrieval and evidence locator/address/hash grounding plus hostile loopback/budget cases, revision comparison with strings/functions/deterministic JSON/HTML/limitations, Ghidra cache/project listing/removal/mapping ambiguity/no-export process failure, property-based hostile-input/immutability/concurrency tests.
- **Qt Test GUI** (`tests/qt/tst_gui.cpp`): **11 test functions passed** incl. init/cleanup: empty pages (including Knowledge Explorer), open image/tree/derived stream/hex/search, on-demand analyses, executables/disassembly/ACPI/graph, raw+structural comparison + navigation/filters/evidence summary, SQLite project lifecycle + Knowledge indexing/search/navigation/layout bounds, AI/Ghidra states plus imported Ghidra function/symbol proxy filtering and hex navigation, 32 MiB concurrent GUI responsiveness, language reload and closed states. QML warnings/TypeErrors/ReferenceErrors are collected and fail the test. Full GUI suite also passed offscreen with `QT_SCALE_FACTOR=1.5`.
- **Qt Test AI/network** (`tests/qt/tst_ai.cpp`): **8 passed, 2 optional skipped** normally. With `FS_LIVE_OLLAMA=1 FS_LIVE_OLLAMA_SEMANTIC=1`: **10 passed** — bounded basic request to local Ollama `gemma3:4b` (8 completion tokens, 434 ms) and semantic explanation acceptance (104 completion tokens, ~1.45 s, valid `[ev:ghidra:function:DriverInit]` citation, no invalid citations, hostile injected override ignored, observed function/address/return included). Mocks cover Ollama NDJSON, llama.cpp SSE, non-streaming both providers, HTTP errors/redirects/bad JSON, model listing errors, timeout, cancellation/partial preservation and single-concurrency rejection.
- **CTest Debug and Release**: **55/55 passed** locally (Qt 6.10.2 offscreen): 48 Catch2 + GUI + AI + `localization:catalog` + `packaging:metadata` (desktop/icon/README) + `packaging:appstream-generator` + `packaging:ghidra-portable-installer` + `packaging:relocatable`.
- **ASan/UBSan headless** (`build/sanitizers`, GCC 15.2, `-fsanitize=address,undefined -fno-omit-frame-pointer -g`): **53/53 passed**. GUI and relocatable-install CTest are omitted in this headless sanitizer configuration; core/parser/comparison/knowledge/project/AI/Ghidra/packaging checks run.
- **ThreadSanitizer** (`build/tsan`, GCC 15.2, headless, `-fsanitize=thread -fno-omit-frame-pointer -g`): **52/52 passed** with `-E 'integration:tst_ai'`; this includes the Ghidra fake lifecycle test and new concurrency tests. In GitHub Actions Ubuntu 24.04's GCC 13/libtsan, the Ghidra test triggers a TSan runtime CHECK (`ForkAfter`/`SlotAttachAndLock` at `clone` from Qt `QProcess` while starting `java -version`), so the CI TSan job excludes `integration:tst_ai|optional Ghidra` and runs 51 tests. That is an unsupported TSan fork/exec path on the CI toolchain, not an application data race; normal Linux debug/release jobs run the Ghidra test and pass.
- **Fuzzing**: Clang 21 + project-local extracted compiler-rt built `fuzz_firmware`; 11 deterministic seeds (`tools/make_fuzz_corpus.py`, including IFD/PSP seeds) completed **86,003 executions in 21 s** with no findings. Harness now also runs bounded `scanFirmwareStructures`.
- **Formatting/reproducibility**: all **78** C++/header files are clang-format 18-clean (`--dry-run --Werror`). Two Release build trees with path-prefix maps and `SOURCE_DATE_EPOCH=0` produced byte-identical `firmwareScope` (`5b63e2c2bc0e4e8955f775248feef75da8ffba55e1511de46cd8af3a7b13494a`) and `firmware_workload` (`fda5883bfd9c726f051f82cf58418fbc470c63d424124fd60e13bfdf2a72e3a3`).
- **Workloads/GUI**: final performance table in `docs/performance.md`; 32 MiB GUI offscreen Release load 157 ms/max gap 7 ms, concurrent jobs 225 ms/max gap 60 ms; Debug load ~319 ms/gap 9 ms, jobs ~561 ms/gap 51 ms.
- **Packaging**: CPack `FirmwareScope-0.2.0-Linux-x86_64.tar.gz` + SHA-256 verified; extracted binary `FirmwareScope 0.2.0`, `doctor --json` ok, desktop/icon validated, 3 s offscreen launch zero output; relocatable install from temp prefix passed CTest; AppStream generator self-test passed and temporary user-licensed output passed `appstreamcli validate --no-net`.

## TSan investigation (previously excluded cases)

1. **New application/concurrency test defect — fixed**: the first TSan run of `unit:concurrent analyses and cancellation remain independent` reported `Catch::OutputRedirect::isActive()` race. Cause: Catch2 `REQUIRE` macros were invoked inside worker threads while Catch2's global output redirect state is not thread-safe. The test was corrected to record failures in atomics and assert only on the main thread; it now passes under TSan. No application race was present in this test.
2. **Ghidra fake lifecycle test — toolchain-dependent TSan runtime limit**: local GCC 15.2 TSan passes the Ghidra test (52/52 including it). The final CI run on Ubuntu 24.04's GCC 13/libtsan failed this test with `ThreadSanitizer: CHECK failed: tsan_rtl.cpp:253 "((!thr->slot)) != (0)"` in `ForkAfter`/`SlotAttachAndLock` called from `clone` during `discoverGhidra`'s `QProcess` launch of `java -version` (see run 50315169474 job logs). That is unsupported libtsan fork/exec behavior on the CI compiler/runtime, not an application race. The CI TSan job therefore excludes `optional Ghidra` along with `integration:tst_ai`; normal Ubuntu 24.04 debug/release jobs run the Ghidra lifecycle test and pass. Local final TSan result remains 52/52; CI TSan result is 51 tests.
3. **`integration:tst_ai` — external Qt/GLib framework TSan reports**: running it with `TSAN_OPTIONS=halt_on_error=0:second_deadlock_stack=1` exits 66 with reports whose stacks are inside `libglib-2.0` eventfd wakeup and inside `libQt6Core`/`libQt6Network` (`QCoreApplicationPrivate::sendPostedEvents`, `QMetaCallEvent`, `QNetworkAccessManager` thread shutdown, `QHttpHeadersPrivate`). No application-owned field appears in the racing stacks. `AiClient` destructor was hardened to disconnect/abort active replies before manager destruction; the QtNetwork/GLib reports remained. Normal Debug/Release runs and ASan/UBSan pass `tst_ai`. The TSan CI subset therefore excludes only `integration:tst_ai`; this is documented framework behavior rather than claiming an application-race fix. Adding a TSan suppression file was not done, to avoid hiding diagnostics.

## Coverage highlights

- Core: checked arithmetic/overflow, endian readers, source/slice/file bounds, GUID parsing/formatting, SHA-256 known answer, direct span hashing equivalence, streaming hashing, cancellations, diagnostics, format detection requiring structure rather than bare magic.
- Firmware: FV/FFS/section parsing, checksum corruption/truncation, node/depth/decompression/rate/time limits, nested decoded provenance, FMP capsules, depex expressions, UEFI standard/Tiano known-answer and strict limits, 250 deterministic mutated FV inputs, random property inputs, module-role evidence.
- Platform structures: Intel flash descriptor/FLREG bounds/clamping/reversed/erased slots, Intel microcode valid/corrupt/scan bound, AMD PSP valid/malformed header, scan cancellation.
- Executables/disassembly: PE32/PE32+/TE/ELF parsing/metadata/relocations/imports/exports/certificate presence, ambiguous/virtual-tail mapping, Capstone x86/ARM/AArch64 bounded disassembly.
- Comparison: raw edits/insertions/deletions/caps/totals, structural pairing/duplicate GUID/nested/padding/compression/relocation classifications, string set deltas, Ghidra matching classes, revision reports deterministic JSON/HTML, identity/symmetry/mutation invariants.
- Projects/knowledge: v1/v2→v3 migrations, malformed/truncated/non-project SQLite rejection, relink/verify/modified/missing detection, cascade cleanup, manifest import validation/rollback/dangling refs, knowledge upsert rollback, search literal escaping, pagination, counts, history, no binary payloads, knowledge navigation.
- AI: loopback-only validation/hostile endpoints/settings bounds, mock protocol streaming/non-streaming/errors/redirects/timeouts/cancellation/partial text/concurrency, deterministic retrieval/hostile context budget, evidence locator/address/hash fields, citation validation, live basic and semantic acceptance against local Ollama.
- UI/CLI/packaging: QML warning gate across every page/locale/scale, layout persistence/bounds, project/knowledge/Ghidra model navigation, CLI JSON schemas incl. `doctor`, relocatable install, optional AppStream generator, portable Ghidra installer offline safety.

## Malformed input suite

Fixtures/tests cover empty/unknown files, bare magic rejection, truncated PE/ELF/TE headers, invalid section/file sizes, checksum corruption, corrupt/truncated/oversized decompression, depth/node/file caps, depex underflow/truncation, FMP item bounds, malformed IFD/AMD headers, microcode checksum mismatch, symlinked extraction targets/destinations, existing targets, cancellation mid-write, malformed project SQLite/import manifests, invalid knowledge entities/payloads/search filters, invalid AI endpoints/settings/messages and oversized response/request bounds.

## CI

`.github/workflows/ci.yml` (Ubuntu 24.04) has six jobs: `hygiene` (whitespace/conflict markers/no tabs + clang-format 18), `linux-debug` (Debug build, CTest, CLI smoke incl. `doctor --json`, report no-overwrite), `linux-release` (Release build/CTest, deterministic workloads 32/64/128/256/512 MiB, reproducible Release comparison), `sanitizers` (ASan+UBSan headless tests), `tsan` (headless subset excluding `integration:tst_ai|optional Ghidra`; other Ghidra tests included), `fuzz-smoke` (Clang libFuzzer build + 20 s smoke with generated corpus). 0.3.0 CI dependencies add `zlib1g-dev` for AMD ZLIB decoding.

**0.3.0 CI**: run [50334024958](https://github.com/Alexandru2984/firmwareScope/actions/runs/50334024958) on code commit `63fc857` completed **success** on all six jobs: `hygiene` (~clang-format 18 clean, 79 files), `linux-debug` (build, CTest 61 + CLI smoke incl. doctor schema 4), `linux-release` (Release build, CTest, 32/64/128/256/512 MiB workloads, reproducible check), `sanitizers`, `tsan` (headless subset excluding documented `integration:tst_ai|optional Ghidra`), `fuzz-smoke` (20 s libFuzzer). Earlier runs on `838419e`/`ce3763f` exposed (1) Ubuntu Catch2 3.4/CMake CTest treating Catch2 `SKIP` as failure — fixed by warning+normal return for the opt-in real-Ghidra gate without env (still fails if `FS_REAL_GHIDRA_DIR` is set but unusable), and (2) CLI smoke still asserting schema version 3 — updated to 4. Real Ghidra 12.2 acceptance and real ASUS cross-checks remain local opt-in gates, not CI downloads; vendor images/tools stay outside the repository.

**0.2.0 historical CI**: run [50316659841](https://github.com/Alexandru2984/firmwareScope/actions/runs/50316659841) on commit `8274ff6000cf1417c2076aa47dd77bf308945f58` completed **success** on all six jobs (Debug/Release CTest 55, workloads, sanitizers, TSan 51 excluding `integration:tst_ai|optional Ghidra`, fuzz). Earlier run [50315169474](https://github.com/Alexandru2984/firmwareScope/actions/runs/50315169474) exposed the CI GCC 13 libtsan `ForkAfter`/`SlotAttachAndLock` runtime CHECK in the Ghidra `QProcess` lifecycle test; investigated as unsupported toolchain fork/exec behavior, normal jobs pass it, local GCC 15 TSan passes it.

## 0.4.0 test and verification additions

Local commands (2026-12-18, GCC 15.2, Qt 6.10.2, project-local dependency prefix):

```sh
cmake -S . -B build/work
cmake --build build/work -j 8
QT_QPA_PLATFORM=offscreen ctest --test-dir build/work --output-on-failure
# Real Ghidra opt-in gate (default CTest reports Skipped, not Passed):
JAVA_HOME=/tmp/opencode/jdk-25/jdk-25.0.5.1+2 PATH="$JAVA_HOME/bin:$PATH" \
FS_REAL_GHIDRA_DIR=/tmp/opencode/ghidra-12.2/ghidra_12.2_PUBLIC \
ctest --test-dir build/work -R integration:real_ghidra_acceptance --output-on-failure
# Live local AI evaluation (writes report outside repo):
FS_LIVE_OLLAMA_EVAL=1 FS_LIVE_EVAL_OUT=/tmp/opencode/ai-eval-ollama-gemma3.json \
  ./build/work/tests/tst_ai optionalLiveOllamaEvaluation
```

Added suites:
- `[graph][relationships]` relationship graph (bounded truncation, provenance, compression edges, duplicate GUIDs, imports/exports, Ghidra function/calls, ACPI, revisions, annotations, confirmed vs tool interpretation, cancellation).
- Ghidra batch/cache invalidation/pause/resume/cancel tests (fake headless installation) extending the optional Ghidra lifecycle test; real Ghidra acceptance gated via wrapper with skip return code 77.
- AI evaluation dataset/rubric/report test; optional live Ollama and llama.cpp evaluation tests (llama.cpp skipped without server).
- File lifecycle immutable snapshot test (50+ assertions: modification/truncation/rename/replacement/delete/concurrent readers/SIGBUS-free reads/symlinks/FIFO//dev/null/permissions/page-release strategies/resident bytes).
- Managed tool registry C++ tests (ok or incompatible depending Java env, modified/missing/unmanaged/symlink registry refusal/unsafe manifest path/version mismatch) and portable installer self-test extension (manifest/registry checksums and unrelated registry preservation).
- Workspace GUI tests: relationship page/search/filters/selection, module/revision assistant scopes, timeline, knowledge history + saved query apply/remove, report preview TXT/PDF, jobs filter, layout presets, managed tools panel.
- Translation regression gate: `python3 tools/check_localization.py translations/firmwareScope_ro.ts translations/firmwareScope_ro.qm` checks all 2,657 catalog messages complete/unfinished/placeholders/newlines and scans `qml/`/`src/` for `qsTr`, `tr`, `trApp`, `trDoc`, `trText`, `trTool`, `QCoreApplication::translate` source strings missing from the catalog.

Actual results verified locally at this checkpoint (final source after POSIX-spawn Ghidra runner and 0.4.0 translation additions):
- Debug CTest: **65/65 passed** (`build/work` offscreen); Release CTest: **65/65 passed** (`build/release` offscreen). In both, `integration:real_ghidra_acceptance` reported **Skipped** (0.02 s). With real Ghidra 12.2/JDK 25 env the gated Release test **Passed** (15.84 s, 96 assertions).
- `tst_gui` offscreen: **11 passed** (includes relationship graph, timeline, saved searches, report preview, job filters, layout presets, managed tools panel, module/revision assistant scopes).
- `tst_ai` offline: evaluation dataset/rubric/report + mock provider tests passed; optional live Ollama/llama.cpp tests skipped without env. Live Ollama evaluation: 7 cases measured (5/7 citation-correct, 5/7 factual-consistent, 1 unsupported assertion, median 2.14 s), report at `/tmp/opencode/ai-eval-ollama-gemma3.json`.
- ASan+UBSan headless (`build/sanitizers`): **63/63 passed** with real gate Skipped.
- TSan headless (`build/tsan`, excluding only `integration:tst_ai`): **61 passed + 1 skipped** out of 62; optional Ghidra fake lifecycle/batch concurrency passed 10/10 repeated runs. The earlier Qt `forkfd` race under concurrent `QProcess` was eliminated by replacing QProcess with `posix_spawn` process-group runner for Java validation and headless Ghidra; CI TSan exclusion narrowed accordingly and the 0.4.0 CI TSan job passed with Ghidra included.
- Fuzz smoke (`build/fuzz-local/fuzz_firmware`, Clang 21, 11-seed corpus): **56,737 runs in 21 s**, no findings.
- Formatting: clang-format 18 dry-run `--Werror` clean **87** C++/header files; `git diff --check` clean.
- Performance: final Release repeated warm/cold campaign, eviction matrix and real ASUS 303 read-only benchmark completed as documented in `docs/performance.md`; earlier accidental Debug campaign numbers discarded/regenerated.
- Reproducible Release A/B hashes verified: `firmwareScope 6110b1ab68450376fc2ea9d2d009e892f955c0a571558f1fce82ec7bbcfbf3ee`, `firmware_workload a93fa5af46d293de0486599f45eb192e19b1555bf4dd0e6087d45165956e176e` (identical A/B). CPack `FirmwareScope-0.4.0-Linux-x86_64.tar.gz` (3,118,591 bytes) + SHA-256 verified; extracted `/usr/bin/firmwareScope --version` = `FirmwareScope 0.4.0`, `doctor --json` ok/schema 4/managedToolsRegistryOk true. Remote CI: run [50351727246](https://github.com/Alexandru2984/firmwareScope/actions/runs/50351727246) on `ce2a46e` passed all six jobs (hygiene, Debug CTest/CLI smoke, Release CTest + 32–512 MiB campaign + reproducible check, sanitizers, TSan with only `integration:tst_ai` excluded, 20 s fuzz smoke). See `docs/checkpoint.md`.


## 1.3.0-dev test additions

- `tests/unit/test_development.cpp`: bounded INF/DEC/DSC/FDF parsers, original templates
  (preview/create/no-overwrite/cancellation), schema v1/v2 store migration/failure rollback/
  future-schema refusal, editor path/UTF-8/atomic-save/external-modification/read-only/`.fsv`
  refusal, registered toolchain validation/tamper/auto-backend behavior, real controlled local
  MinGW builds (deterministic repeat, diagnostics, cancellation, history/comparison), real
  isolated trusted-OVMF QEMU validation/assertions/compare, metadata-only corpus/case evidence,
  and development AI evaluation dataset coverage. Development tests can be run with
  `QT_QPA_PLATFORM=offscreen ./build/debug/tests/firmware_tests "[development]" --reporter compact`.
- `tests/qt/tst_gui.cpp`: `developmentStudioWorkflow` drives the real QML Development Studio
  including all nine tabs, template preview/create, source editor modified-buffer/save,
  find/goto/undo/redo, external-modification refusal and reload, source search, toolchain
  inspection/registration/validation, unauthorized build refusal, explicit authorization, real
  controlled build, static artifact inspection, read-only open-in-analyzer, deterministic second
  build comparison, structured validation profile and real isolated QEMU/OVMF validation,
  compiler diagnostic location, metadata-only corpus indexing, deliberate case evidence, report
  export and `development` assistant context.
- `tests/qt/tst_ai.cpp` + `src/ai/Evaluation.{h,cpp}` support the `development` dataset selection;
  `tests/fuzz/fuzz_firmware.cpp` exercises bounded INF/DEC/DSC/FDF parsing, profile/manifest
  validators and development trust helpers with hostile bytes (never writing/executing).
- `tools/run_development_acceptance.py` (CTest `integration:development_acceptance`, label
  `development;qemu`) runs the full headless CLI workflow with a real local controlled build,
  deterministic comparison, real isolated QEMU/OVMF validation, corpus index, reports and artifact
  tamper detection; exits 77 when optional real tools are absent.
- 1.3.0-dev QML screenshot views include `development`, `development-source`,
  `development-packages`, `development-modules` and `development-build` using a synthetic
  original workspace (no vendor firmware).


## 1.4.0-dev test additions

- `tests/unit/test_development.cpp`: architecture capability registry separation/backend compatibility,
  EDK II readiness unavailable diagnostics, upstream profile preflight failure manifest, build matrix
  planning/execution/bounded cache/cancellation/comparison, validation matrix passed/unsupported
  planning/execution/comparison, schema v2→v3 migration preserving rows.
- `tests/unit/test_fs_scratch.py` (CTest `packaging:temp-lifecycle`): temporary workspace lifecycle
  success/failure/timeout/SIGTERM cancellation, concurrent active isolation, stale recovery using
  PID/start-ticks/boot-ID without PID-only assumptions, unowned/tampered protection, explicit
  retention, cleanup failure reporting, CLI recovery and acceptance-script failure/retention cleanup.
- `tests/qt/tst_gui.cpp`: `architectureAndMatrixWorkflow` covers Architecture Explorer capabilities,
  toolchain manager registration/validation, build matrix plan/run/cache/comparison, validation matrix
  plan/run/compare, architecture assistant context and workspace closure; GUI test/runtime scratch is
  disk-backed project-local `GuiScratch` with marker cleanup/stale recovery; QML navigation includes
  `architecture` and `matrix` pages.
- `tests/fuzz/fuzz_firmware.cpp` includes development validators; fuzz performance investigation runs
  are recorded separately in qualification evidence.

## 1.5.0-dev test additions

- `tests/unit/test_intelligence.cpp` (Catch2 `[intelligence]`): path normalization/stable IDs;
  CPIO ingestion + format/entropy/components/certificates; all built-in security rules and secret/
  key redaction; component/offline advisory findings without fabricated CVEs; validated SPDX 2.3/
  CycloneDX 1.5 export; deterministic snapshots, content-addressed cache hit and dataset-change cache
  miss; JSON/HTML report separation, fixed-timestamp determinism and HTML escaping; SQLite history
  search/load and future-schema/tamper refusal; binary/hardening inspection on built ELF fixtures;
  custom rule pack validation/rejection/redaction/escaping; malformed/unsupported/ZIP-hint inputs;
  node/input-size limits; pre-cancelled/progress-cancelled/timeout cases with scratch cleanup;
  preview and SHA mismatch refusal; differential comparison of files/binaries/components/configs/
  findings (introduced/carried/resolved) and persisted comparison retrieval; UEFI FV tree expansion
  (files, modules, PE section binaries, components).
- `tools/run_intelligence_acceptance.py` (CTest `integration:intelligence_acceptance`): real CLI
  end-to-end synthetic baseline/target CPIO fixture acceptance covering analyze/cache/report no-
  clobber/findings/SBOM/preview/compare/history/rules/unsupported/ZIP-limit/usage errors/scratch
  cleanup through owned `fs_scratch` lifecycle.
- `tests/qt/tst_gui.cpp` `intelligenceWorkflow`: native QML Firmware Intelligence page load with 0
  warnings, async analyze/cancel controls, dashboard, preview, finding filters, comparison, export
  of JSON/HTML reports and SPDX/CycloneDX SBOMs, history selection and owned scratch cleanup.
- `tests/fuzz/fuzz_firmware.cpp`: adds pure boundary fuzzing for firmware-path normalization, stable
  finding IDs and bounded custom rule-pack JSON parsing (no file writes/execution).
- `tests/qt/tst_gui.cpp` page navigation includes `intelligence`; screenshot views include
  `intelligence`. All existing 1.4.0 unit/integration/GUI/QEMU tests remain unchanged.


## 1.6.0-dev test additions

- `tests/unit/test_uefi_forensics.cpp` (Catch2 `[intelligence]`): structured UEFI volume/module/
  section/Depex/boot-stage/vendor/payload selection + JSON roundtrip; semantic differential of UEFI
  module additions/modifications, Depex/boot-stage changes, component version regression,
  conservative security checks/uncertain matches/determinism; forensics investigation evidence
  validation/SHA mismatch rejection, mutable annotations, metadata vs analyst timeline separation,
  no-invented-events case, deterministic JSON/HTML forensic report digest separation and SQLite
  schema v1→v2 additive migration preserving analyses; bounded graph nodes/edges/kinds/filters/
  inferred confirmed flags/caps/truncation/DOT/JSON digest; fake-headless Ghidra intelligence
  orchestration (missing/old-compatible installation states, environment/architecture, source hash
  verification, symbol vs inferred function origins, decompiler pseudocode provenance, cache hit,
  TE unsupported, pre-cancelled, changed-source refusal, stored runs, report sanitization, scratch
  cleanup); built-in UEFI/semantic rule metadata.
- `tests/qt/tst_gui.cpp` `intelligenceWorkflow` now exercises semantic comparison payload, UEFI
  Modules tab, Ghidra RE tab with fake headless run, Forensics create/link/annotate/timeline/report
  export, Relationship Graph build/selection/JSON/DOT export and output/scratch cleanup at 0 QML
  warnings; same workflow runs under Qt 6.4.2 container build.
- `tools/run_intelligence_acceptance.py` expanded 1.6 acceptance: synthetic Python-built UEFI FV/FFS/
  PE modules, `intel uefi`, bounded/filtered graph JSON/DOT, Ghidra env and unavailable-dir JSON
  state, `semantic-diff` conservative checks/determinism/stored-comparison semantic payload,
  investigation create/link/mismatch/timeline/annotations/forensic JSON/HTML/no-clobber/graph
  investigation annotations, rule list and scratch cleanup (baseline 1.5 CLI acceptance preserved).
- `tests/fuzz/fuzz_firmware.cpp` adds bounded pure hooks for UEFI intelligence/payload selection,
  forensic timeline, graph build/filter/DOT and semantic diff with tight caps and no file writes/
  process execution.
- Screenshot views include `intelligence-uefi`, `intelligence-ghidra`, `intelligence-forensics` and
  `intelligence-graph` across the documented viewport/scale campaign; ownership scratch cleanup
  checks remain in place.


## 1.6.0-dev continuation test additions

- `tests/unit/test_android_boot.cpp` (`[android-boot]`, `[android-sparse]`, `[security]`):
  Android boot v0-v4 headers, page alignment/layout, component offsets/hashes, truncation,
  malformed page/version/header rejection, ramdisk gzip/CPIO recursion, probe/format raw fallback,
  research JSON/support matrix/boot components/ranges; Android sparse RAW/FILL/DONT_CARE/CRC chunks,
  CRC-32 chunk and header checksum verification, output/ratio bounds, truncated/unknown-type/raw-size/
  block-sum failures, recursive expanded CPIO, checksum-valid attributes and ratio-bomb refusal;
  `FSI-BOOT-001..003` safe rule gating, clean-cmdline non-emission and evidence fields.
- `tests/unit/test_binary_dedupe.cpp` (`[performance]`, `[binary]`): binary content-hash reuse with
  read counters and byte-budget preservation; ELF executable analysis cache with one full read for
  three identical payloads; bounded ELF/PE entropy metadata, JSON round-trip and values in 0..8.
- `tools/run_intelligence_workload.py`: synthetic duplicate-ELF CPIO benchmark reporting wall
  medians and output counts; `tools/run_intelligence_acceptance.py` now includes Android boot/sparse
  CLI analysis, `FSI-BOOT` findings, `embedded-research` JSON and format probes.


## 1.6.0-dev continuation test additions: UBI/UBIFS

- `tests/unit/test_embedded.cpp` (`[ubi]`, `[ubifs]`, `[embedded-format]`, `[security]`) now covers
  big-endian UBI EC/VID/VTBL validation and volume mapping, synthetic UBI-wrapped UBIFS trees with
  directories/files/hardlinks/symlinks/char-device descriptors, lazy reads for none/LZO1X/raw
  deflate/zstd blocks, support-matrix entries, safe extraction (mode/no-clobber/symlink+device
  metadata), corrupt inode/data CRC paths, unsupported compression id handling, LZO malformed
  payload handling, zlib expansion bomb refusal, unsafe traversal names/cycles, truncated
  standalone/UBI images and corrupt superblock/header rejection.
- `tools/run_intelligence_acceptance.py` adds synthetic UBIFS and UBI fixtures with `formats`,
  `embedded-research` artifacts/support-matrix checks, `intel analyze` inventory/config-finding
  (`FSI-CFG-001` from UBIFS `etc/sshd_config`) and scratch cleanup checks.
- Real-format local check (not committed): system `mkfs.ubifs`/`ubinize` generated
  `/tmp/opencode/ubi-real/root2.ubi`; FirmwareScope parsed all three regular-file SHA-256 values
  (including 5000-byte LZO-compressed data) and metadata-only symlink/extraction.
