# FirmwareScope 1.0.0-rc.2 Reliability Qualification Report

## 1. Candidate identity and scope

- **Version:** `1.0.0-rc.2` (display/package/parser version; not final 1.0.0).
- **Baseline:** verified rc.1 commit `f254af0`, preserving the verified 0.9.0 comparative
  forensics/laboratory baseline (`665fcae`). All rc.2 changes are additive reliability,
  interoperability, qualification and documentation work; project/corpus schemas remain 4/3 and
  frozen exchange contract v1 semantics were not changed unilaterally.
- **Priority:** reliability qualification over feature expansion: demonstrated Qt 6.4.2 GUI crash
  root-cause repair and lifecycle stress, actual rendered screenshot review, real HardwareScope
  0.10.0 metadata exchange, fault injection and historical migration coverage, 20-minute
  endurance with resource trajectories and real QEMU/Ghidra phases, reproducible binaries and
  archives verified separately, packaging smoke and CI verification, and an actionable owner kit.
- **Not performed deliberately:** final 1.0.0 promotion, project license selection, production
  signing key, public upload/distribution, privileged access, raw-device/SPI/flashing or untrusted
  firmware execution, HardwareScope repository modification, vendor artifact commits.

## 2. Environment and method

- **Host:** Ubuntu 26.04.1 LTS, x86_64, GCC 15.2.0, Qt 6.10.2 (system packages plus ignored
  project-local `.deps/qt-dev/usr` extracted headers/QML dev files and Capstone), 32 logical CPUs,
  ~30 GiB RAM. Builds/tests used `build/debug`, `build/release`, `build/sanitizers`, `build/tsan`
  and `build/fuzz-local`; all generated trees and `.artifacts/` are gitignored and never committed.
- **CI-matching container:** disposable Ubuntu 24.04 container (`ubuntu:24.04`, GCC 13.2/13.3,
  Qt 6.4.2, system packages) used for controlled crash reproduction/stress and final GUI
  verification. Host package configuration was never changed; no `sudo`/system install was run.
- **External read-only inputs:** actual HardwareScope 0.10.0 local package binary (SHA-256
  `1893ffbb970353d1282276d2acb81311e540f3a80c5912c4db78e596955fd615`), local Snap Ghidra 12.2 with
  bundled OpenJDK 25, system QEMU 10.2.1 + trusted OVMF + MinGW-w64, extracted project-local
  ACPICA `iasl` 20251212, local loopback Ollama with `gemma3:4b`, ASUS G614FM BIOS 317 read-only
  vendor test image and local RAX40 image. None is committed, modified or redistributed.
- **Private state:** GUI/acceptance/interop/lab runs used isolated `HOME`/`XDG_*` and temporary
  workspaces; vendor inputs were only read; source firmware/hash checks are recorded for fault
  tests. Artifacts/logs are local under `.artifacts/rc2/` (ignored) and `/tmp/opencode/`.

## 3. Gate register (Passed / Failed / Unresolved / Blocked / Not run)

| Gate | Status | Evidence |
| --- | --- | --- |
| Baseline preservation/static parsing/ACPI/embedded/executable/crypto/privacy | Passed | Debug/Release CTest, Catch2, fuzzing and CLI acceptance `docs/qualification-rc2.md` §5, `docs/checkpoint.md` |
| Qt 6.4.2 offscreen GUI SIGSEGV investigation and fix | Passed (trigger); third-party general weakness noted | Root cause demonstrated from cores; pre-fix 18/400 targeted and 8–13/100 full-suite failures; post-fix container stress clean; `docs/crash-investigation-rc2.md` |
| Qt lifecycle/cancellation/close-during-batch regressions | Passed | New GUI tests; `docs/qualification-rc2.md` §5, `docs/testing.md` |
| Actual offscreen screenshots/usability fixes | Passed (offscreen virtual displays); physical desktop gate below | `docs/screenshot-manifest-rc2.md`, `.artifacts/rc2/screenshots/` manifest |
| HardwareScope 0.10.0 → FirmwareScope real platform/benchmark metadata | Passed | Real exports validated/imported/deduped; `docs/hardwarescope-integration-rc2.md` |
| FirmwareScope → HardwareScope 0.10.0 real virtual-lab observation | Passed | Real QEMU/OVMF result validated/imported/deduped with identical digest in recorded run; `docs/hardwarescope-integration-rc2.md` |
| Fixture parity / negative validation (15 fixtures + mutations) | Passed | 15/15 accept/reject/type/legacy/error-code parity, invalid imports leave no partial rows; `docs/hardwarescope-integration-rc2.md` |
| HardwareScope live telemetry-window export | Blocked (external HardwareScope 0.10.0 defect) | Its own validator rejected the written invalid telemetry document on this host; both validators reject it; valid fixture accepted by FirmwareScope |
| HardwareScope v1 contract ambiguity: binary64 canonical formatting | Unresolved (coordinated contract clarification) | `525391781.65323925` vs `525391781.6532393` produce different digests for numerically equal valid documents; v1 not changed unilaterally |
| HardwareScope v1 contract ambiguity: legacy conversion payload shape | Unresolved (coordinated contract clarification) | Both converters valid with equal documentId but different normalized payload/provenance shapes |
| Fault injection / recovery / no-clobber / transient storage limit | Passed | 10-scenario script + unit tests; `docs/fault-injection-rc2.md` |
| Populated historical migrations (project v3, corpus v1/v2) and future-schema rejection | Passed | Backup/verify/restore migration only on restored copies; newer schemas rejected unmodified; `docs/fault-injection-rc2.md` |
| Standard 20-minute endurance + resource trajectory + sequential real QEMU/Ghidra phases | Passed | `docs/endurance-rc2.md`, `.artifacts/rc2/endurance-standard-report.json` |
| Executable reproducible A/B build | Passed | `docs/checkpoint.md` (exact SHA-256 A=B) |
| Archive (CPack TGZ) reproducible A/B build | Passed (A=B, 7,367,524 B, SHA-256 4e744b06…0ef0) | `docs/checkpoint.md`, `tools/check_reproducible_archives.sh` |
| Debug/Release CTest, Catch2, GUI offscreen | Passed: Debug/Release 140 passed + 1 skipped of 141 each; Catch2 130 cases/9,123 assertions; GUI 18 passed | `docs/checkpoint.md`, `docs/testing.md` |
| ASan+UBSan, ThreadSanitizer, libFuzzer | Passed: ASan+UBSan 137+1 skipped of 138; TSan 136+1 skipped of 137; libFuzzer 69,667 runs/61 s no findings | `docs/checkpoint.md`, `docs/testing.md` |
| Real QEMU/OVMF, real Ghidra 12.2/JDK 25, real ACPICA `iasl`, read-only vendor image | Passed: QEMU/OVMF phases before/after + 2 acceptance suites; Ghidra 2 cases/153 assertions; ACPICA 74/74 tables; vendor read-only input SHA unchanged | `docs/checkpoint.md`, `docs/testing.md` |
| Live local loopback AI evaluation (`gemma3:4b`) | Passed: 10/10 citation, 10/10 factual, 0 unsupported, 2/2 abstention, median 1,622.5 ms (rubric heuristic) | `docs/checkpoint.md` |
| CPack package checksum/extracted smoke/relocatable/desktop metadata | Passed: reproducible TGZ 7,367,524 B SHA-256 4e744b06…0ef0; checksum/desktop/doctor/offscreen smoke/relocatable passed | `docs/checkpoint.md`, `packaging/linux/README.md` |
| Localization gate / clang-format 18 / hygiene | Passed | 6,542 complete messages, placeholders preserved; clang-format 18 clean; `git diff --check` clean |
| Dependency inventory/CycloneDX BOM + advisory review | Passed (BOM); advisories not run offline | Regenerated for rc.2; no offline advisory feed configured; no vulnerability claim |
| GitHub Actions six-job CI | Pending push (will be updated with actual run ID/result after push) | `docs/checkpoint.md` |
| Project license selection | Blocked (owner decision) | No license chosen; owner must decide before distribution |
| Production signing key / public distribution/publication | Blocked (owner decision) | No key/public release/upload; local verified package only |
| Native Romanian linguistic review | Blocked / Not run (owner/native speaker) | Machine-assisted catalog structurally complete; prioritized review CSV all `unreviewed`; `docs/romanian-review-rc2.md` |
| Physical desktop, keyboard-only, screen-reader, multi-monitor, real HiDPI | Blocked / Not run (owner manual) | Offscreen screenshots/tests do not substitute; owner checklist `docs/owner-acceptance-kit-rc2.md` |

## 4. Defect investigation and repairs

- The Qt 6.4.2 SIGSEGV was reproduced and diagnosed to stale layout-owned `Repeater` delegates in
  QtQuick.Layouts, fixed structurally across QML, and verified with before/after stress counts plus
  new focused tests; see [crash-investigation-rc2.md](crash-investigation-rc2.md). The fixed source
  was rebuilt and re-stressed in the same Qt 6.4.2 container as recorded there. No retry masks
  failures; the QML warning gate remains in GUI tests.
- Real rendered screenshots exposed and drove fixes for ACPI header overlap, Embedded panel/control
  clipping, Ghidra action/settings/history overflow and central page overflow; see
  [screenshot-manifest-rc2.md](screenshot-manifest-rc2.md) and [accessibility.md](accessibility.md).
- Real HardwareScope platform-inventory import exposed a FirmwareScope SQLite `NOT NULL` binding
  defect for observations without a firmware digest (fixed with regression tests); real exchange
  also exposed an external HardwareScope telemetry-export validator defect and two frozen-v1
  contract ambiguities recorded without unilateral schema changes; see
  [hardwarescope-integration-rc2.md](hardwarescope-integration-rc2.md).
- Fault and migration qualification exercised tampered backups/bundles, no-clobber destinations,
  forbidden secret settings, missing/corrupt project states, simulated insufficient-storage write
  failures and populated historical project/corpus schemas; see
  [fault-injection-rc2.md](fault-injection-rc2.md).

## 5. Final verification evidence

### 5.1 Build, automated test and sanitizer/fuzz matrix

- **Debug CTest** (`QT_QPA_PLATFORM=offscreen ctest --test-dir build/debug --output-on-failure`): **140 passed + 1 skipped of 141** in 46.11 s. **Release CTest**: **140 passed + 1 skipped of 141** in 45.01 s. The one skipped test in each is the opt-in `integration:real_ghidra_acceptance` CTest wrapper without external env; direct real Ghidra acceptance passed separately (below). `integration:real_qemu_acceptance` passed in both (15.07 s / 14.35 s); `qualification:fault-injection` and `packaging:relocatable` passed in both.
- **Standalone Catch2** (`build/{debug,release}/tests/firmware_tests "~[real]" --reporter compact`): **130 test cases / 9,123 assertions passed** in both (was 130 / 9,006 in rc.1; new workspace migration/import coverage included).
- **GUI offscreen** `gui:tst_gui`: **18 test functions passed** in both Debug and Release CTest; final source rebuilt in the Ubuntu 24.04 Qt 6.4.2 Release container passed a full 18-test run (22.29 s) and final stress targeted **1000/1000** and full-suite **100/100** clean (98 scripted parallel + 2 additional fresh-environment runs; each full run 18/18 tests; 0 FAIL/0 QML warnings; fail logs 0).
- **ASan+UBSan headless** (`build/sanitizers`, GUI off, `detect_leaks=0:halt_on_error=1`, UBSan halt on error): **137 passed + 1 skipped of 138** in 20.51 s (the skip is the opt-in real-Ghidra wrapper; sanitizer configuration omits GUI/real-QEMU by design).
- **ThreadSanitizer** (`build/tsan`, GUI off, `-E integration:tst_ai`, halt on error/second-deadlock-stack): **136 passed + 1 skipped of 137** in 13.88 s (only documented QtNetwork/GLib `integration:tst_ai` exclusion).
- **libFuzzer** (`build/fuzz-local/fuzz_firmware`, Clang 21, 31 generated seeds expanded to 197 corpus files): **69,667 executions in 61 s**, coverage cov 919/ft 1,715, no findings and empty crash-artifact directory `/tmp/opencode/fuzz-out-rc2`.
- **Fault injection** (`python3 tools/run_fault_injection_qualification.py --binary build/release/firmwareScope --output .artifacts/rc2/fault-injection.json`): **ok=true**, all ten scenarios passed (baseline backup; tampered backup verify/restore reject + no target; backup/restore no-clobber; forbidden secret-like settings rejected before destination; missing firmware + truncated DB read-only health detection + restore file; report no-clobber; `RLIMIT_FSIZE` backup/report failure with no published manifest/partial report; tampered case bundle verify/import reject + malformed observation import reject with 0 rows; source hashes unchanged except intentional verification-history row; final health healthy). Also `ok=true` with the Debug binary. See [fault-injection-rc2.md](fault-injection-rc2.md).
- **Populated historical migrations** (unit suite): project schema v3 + corpus schemas v1/v2 backup/verify/restore read-only on source, migrate only restored copies, preserve firmware/lab records/integrity; future corpus v4/project v5 rejected with diagnostics and byte-identical files. See [fault-injection-rc2.md](fault-injection-rc2.md).

### 5.2 Endurance and real-tool phases

- **Standard 20-minute profile**: Release `firmware_endurance` ran **265,928 cycles** over **1,200,004.8 ms** (actual interval 0 ms—see disclosure in [endurance-rc2.md](endurance-rc2.md); runner fixed for future named-profile default pacing), with 241 five-second samples. FDs **5→5 peak 5**, threads **1→1 peak 1**, children **0→0**, queue depth **0**, leftover temp entries **0**, base workspace growth **0 B**, cancelled pre-cancelled import rejected in **0.594 ms**, **2,660** backup/verify/restore cycles and **5,319** health checks. 5-second RSS samples rose from **29,804 KiB** to a **43,012–44,656 KiB** plateau (summary end/peak 56,224/56,428 KiB includes final report JSON construction/serialization); temp workspace peak **2,960,540 B** during backup+restore staging, final remaining **1,164,893 B** with no leftovers. Sequential real acceptance before/after passed: QEMU/OVMF reference/instrumented runs + campaign regression + timeout cleanup (`processCleanedUp=true`; before 1452/1362 ms, after 2331/2147 ms); real Ghidra 12.2/JDK 25 `[real]` 2 cases/153 assertions each phase (multi-module batch 5,336 ms before / 8,328 ms after).
- **Quick paced profile validation** (fixed runner defaults; 50 ms gap): **Passed** — `--profile quick` applied its 50 ms default gap, completed 2,103 cycles in 120,000.9 ms with RSS 29,224→29,636 KiB (VmHWM 29,636), FDs 5→5, threads 1→1, children 0→0, leftover temp entries 0, and `ok=true` (report `.artifacts/rc2/endurance-quick-report.json`).
- **Fault injection, migration, GUI lifecycle and interop scripts** are listed above; CLI acceptance (`tools/run_forensics_cli_acceptance.py build/release/firmwareScope` → `.artifacts/rc2/cli-acceptance-rc2.json`) returned **ok=true**.

### 5.3 HardwareScope 0.10.0 live metadata interop (final run)

- Real Platform inventory canonical proof digest **`da66479f494b1ef5e5dd1d58f04307cbae98a985156d7236ce3ec432144fb704`** (FirmwareScope and HardwareScope 0.10.0 both accepted, digest equal); real benchmark metadata **`25996c37b74a4b2c7add3355e359b3bc4082ee4ae89a206c4ab58347fbd4ed34`** (equal); real FirmwareScope QEMU/OVMF virtual-lab observation **`7997f77b539c2b82afe7abe4a48053634f678dc7b708467f7c75613a9962ff3b`** (equal; HardwareScope stored `virtual_laboratory_observation`/`virtual_runtime_observation`, duplicate re-import suppressed; lab experiment completed in 1,673 ms with `processCleanedUp=true`). Imports into isolated FirmwareScope corpus preserved redaction `[REDACTED:hostname]`, provenance/domain and empty firmware digest; duplicates deduplicated. **15/15** fixtures agreed in accept/reject/type/legacy/error-code and matched golden expectations; four additional mutations agreed (corrupt JSON rejected `invalid_json` vs `malformed_json`, missing required field rejected `missing_field` both, unsupported major rejected `unsupported_major_version` both, unknown optional capability accepted both) and invalid imports left counts unchanged in both stores.
- **Recorded unresolved/blocked contract items:** binary64 probe value `525391781.65323925` accepted by both validators with different digests—FirmwareScope `600839002027561c737ad30a3a294a7cf7ece73835a7ed3b615b9eb0690579c0` vs HardwareScope `905f7a8474ba0ae2aafcaddac88b5265ef62e5d6d39a67bc5875a1fed365406e` (numeric equality, different decimal canonicalization); legacy conversion payload/domain/type differed (`semanticEqual=false`, `payloadEqual=false`, equal documentId); HardwareScope telemetry export exited rc 2 with its own written document rejected by both validators (207 metrics, 11 empty unit strings; FirmwareScope codes include `collection_too_large`, `invalid_string`, `invalid_identifier`; HardwareScope `invalid_value`), no valid live telemetry artifact. See [hardwarescope-integration-rc2.md](hardwarescope-integration-rc2.md).

### 5.4 Real inputs, AI, workload and screenshots

- **Read-only vendor/tool inputs (final Release binary; input SHA-256 unchanged):** ASUS G614FM 317 (locally supplied read-only input outside the repository, 33,556,480 B, SHA-256 `2fd697391ed1d8bddf7641bbe0d3060a429a427764832144f1aec8bb07806952`): UEFI capsule inspect 8 volumes/812 files/2,698 sections/3,525 nodes/6 structures in 0.42 s/134,768 KiB; ACPICA `iasl` 20251212 74/74 tables disassembled (0 failed/0 fallback, 12,000 objects/60,000 cross-references/828,958 AML bytes, analysis capped/truncated explicitly) in 3.29 s/369,968 KiB. RAX40 image (locally supplied read-only input outside the repository): raw-container heuristic embedded analysis 4,602 nodes/3,738 files/2 filesystems/277 executables/467 package records/10 certificates/BusyBox 1.30.1/OpenWrt Chaos Calmer 15.05, truncated explicit, in 3.35 s/176,080 KiB. Summary local artifact `.artifacts/rc2/real-inputs-summary.json`.
- **Live local loopback AI** (`FS_LIVE_OLLAMA_INVESTIGATION_EVAL=1 FS_LIVE_OLLAMA_ENDPOINT=http://127.0.0.1:11434 FS_LIVE_OLLAMA_MODEL=gemma3:4b build/release/tests/tst_ai optionalLiveOllamaInvestigationEvaluation`): `investigation-v1` **10/10 citation-correct, 10/10 factual-consistent, 0 unsupported assertions, 0 empty, 2/2 abstention matches**, 3 uncited-claim responses flagged, latency min/median/max/mean **1,260/1,622.5/11,281/2,560.2 ms**; deterministic phrase/citation rubric remains a heuristic, not semantic entailment. Local report `.artifacts/rc2/ai-eval-ollama-investigation-rc2.json`; no AI runtime is bundled.
- **Forensics workload** (Release, 5 measured runs + 1 warmup, `.artifacts/rc2/forensics-workload-rc2.json`): median wall **866.3 ms** (min 859.8/max 871.6), CPU **865.7 ms**, peak RSS **36,244 KiB** (35,848–36,384), corpus DB **1,736,704 B**, 300 unique observation imports / 300 dedupe passes / 40 cases+160 evidence / 12 signed-redacted bundles (~230,127 B avg) / 60 verifies / 40 cache + regression cycles; pre-cancelled exchange parse/import rejected in 0.059/0.036 ms. Single-host synthetic workload only.
- **Native screenshot campaign** (`tools/run_native_screenshot_campaign.py --tool build/release/tests/firmware_screenshots --output .artifacts/rc2/screenshots`): **69** PNGs (~17.4 MB total), viewports **1280×720, 1366×768, 1920×1080, 2560×1440**, scales **1.0/1.25/1.5/2.0**, **14 views**, 0 failed captures, 0 QML warnings, synthetic fake-Ghidra batch completed in all runs; manifest `.artifacts/rc2/screenshots/manifest.json` and [screenshot-manifest-rc2.md](screenshot-manifest-rc2.md). Reviewed captures confirm ACPI/Embedded/Ghidra layout fixes; physical desktop/HiDPI/screen-reader acceptance remains owner-manual.

### 5.5 Reproducibility, packaging, localization and hygiene

- **Executable reproducible A/B** (`tools/check_reproducible_builds.sh`, two independent normalized Release trees, GUI ON, dependency prefix): all A=B byte-identical:
  - `firmwareScope` `c6956fd2e393146cbdf430603716acc9913dba1dd1f1d2e84f3ad948fdb8691b`
  - `firmware_workload` `180f3be6d78cca719c40254487940edb42e5d7b39207b97e1bfe8c4482bf4474`
  - `firmware_forensics_workload` `9bb0b6e2d91bf0073733fd3da3d94bbd4e9284e3c9057784e0d73aaad1826488`
  - `firmware_endurance` `1adbda6be1fc749eedd079ad5dd58e493a547395f767c25f776adf67d8ff7eb8`
- **Archive reproducible A/B** (`tools/check_reproducible_archives.sh`, two independent normalized Release trees + CPack TGZ under `SOURCE_DATE_EPOCH=0 TZ=UTC LC_ALL=C`): **A=B byte-identical** `FirmwareScope-1.0.0-rc.2-Linux-x86_64.tar.gz`, **7,367,524 bytes**, SHA-256 **`4e744b06b6e4b952b6a1f81443bf6fdb38583542ca604e49284723ae97000ef0`** (each tree's `.sha256` verified). This reproducible archive was copied to `.artifacts/rc2/package/` and is the delivered local package.
- **Extracted package verification:** `sha256sum -c` passed; extracted `/usr/bin/firmwareScope --version` → `FirmwareScope 1.0.0-rc.2`; `doctor --json` → `ok=true`, project schema 4, application/parser `1.0.0-rc.2`, exchange contract 1, corpus schema 3, `ed25519`; `desktop-file-validate` passed; `tools/smoke_packaged_app.py` → **ok=true** (synthetic demo inspect SHA-256 `434a1392…10224`, search 7 results, 5 templates/template case, metadata-only backup/verify/restore health, backup manifest SHA-256 `80fe6699…0fcb`, offscreen GUI launched with no QML errors); the extracted packaged binary also passed real HardwareScope 0.10.0 metadata interop acceptance (`ok=true`, 15 fixtures, platform/virtual digests equal; `.artifacts/rc2/hardwarescope-interop-acceptance-pkg.json`); CTest `packaging:relocatable` passed in Debug and Release.
- **Localization/formatting/hygiene:** `check_localization.py` → **6,542 messages complete (0 unfinished), placeholders/newlines preserved** (Romanian catalog); translations are machine-assisted/unreviewed (see [romanian-review-rc2.md](romanian-review-rc2.md), 389-row CSV all `unreviewed`). `clang-format` 18.1.8 `--dry-run --Werror` clean on all `src tests tools` C++/headers; no tabs; `git diff --check` clean; all Python tools compile; dependency CycloneDX BOM regenerated for `1.0.0-rc.2` with unchanged 17 direct components; no offline advisory feed configured (no vulnerability claim).

### 5.6 Remote CI

GitHub Actions run [50634845607](https://github.com/Alexandru2984/firmwareScope/actions/runs/50634845607) on candidate code commit
`6620f9e692a46d8721b42378dcd10de1bbb37fd3` completed **success** on all six jobs: hygiene, linux-debug, linux-release, sanitizers,
tsan and fuzz-smoke (no failed/rerun jobs; only the benign Node.js 20 deprecation annotation for
`actions/checkout@v4`). This validates the committed code/tests/workflows; this evidence
documentation commit does not alter code or tests.


## 6. Residual gates and honest limitations

- Final 1.0.0 promotion is withheld: project license, production signing/publication, native
  Romanian linguistic review, physical desktop/accessibility/HiDPI/multi-monitor acceptance and
  coordinated clarification of the two HardwareScope v1 ambiguities remain owner/external gates.
  HardwareScope 0.10.0 live telemetry-window export is blocked by its own validator defect on the
  recorded host; no valid live telemetry artifact or claim exists.
- Qt 6.4.2's general layout-engine weakness is not fixed upstream; rc.2 fixed the observed trigger
  pattern and added review/test safeguards. Future QML changes must not reintroduce dynamic
  layout-owned repeater destruction.
- HardwareScope 0.10.0 acceptance used a supplied prebuilt binary/package in isolated scratch
  stores, not a rebuild of its repository. Only metadata was exchanged (no firmware bytes, raw
  logs, host secrets or signing keys). Digest/schema validity is not factual accuracy, signature
  trust or certification.
- Endurance/fault/migration results are bounded single-host observations (20-minute continuous
  metadata workload with real QEMU/Ghidra phases and `RLIMIT_FSIZE` simulated storage failure), not
  multi-day, cross-host, physical-media failure or power-loss guarantees. Screenshots are actual
  offscreen QML renders, not physical display/screen-reader/multi-monitor acceptance. Romanian
  review material is machine-assisted and unreviewed. Vendor images/external tools are read-only
  local inputs; deterministic AI/redaction rubrics are not guarantees; Linux x86_64 and QEMU TCG
  isolation boundaries from previous releases remain.
