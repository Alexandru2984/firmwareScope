# FirmwareScope 1.0.0-rc.3 Interoperability and Release Qualification Report

## 1. Candidate identity and scope

- **Version:** `1.0.0-rc.3` (display/package/parser/application version; not final 1.0.0).
- **Baseline:** verified rc.2 code commit `6620f9e` and evidence commit `c14c9c3`, preserving the
  verified rc.1/0.9.0 comparative forensics/laboratory baseline (`665fcae`). Project schema
  remains 4, corpus schema 3, no persistence schema change. Exchange Contract v1 identity profile
  is clarified and frozen (`firmwarescope.exchange.canonical-json.v1`) without silently changing
  validated v1 semantics.
- **Priority:** final interoperability clarification (canonical JSON, legacy conversion, telemetry
  units), real bidirectional HardwareScope acceptance, immutable handoff, screenshot/usability
  fixes, and complete reliability/packaging/CI qualification before withholding final 1.0.0.
- **Not performed deliberately:** final 1.0.0 promotion, project license selection, production
  signing key, public upload/distribution, privileged access, raw-device/SPI/flashing or untrusted
  firmware execution, HardwareScope repository modification, vendor artifact commits.

## 2. Environment and method

- **Host:** Ubuntu 26.04.1 LTS, x86_64, GCC 15.2.0, Qt 6.10.2 (system packages plus ignored
  project-local Qt/Capstone headers), 32 logical CPUs. Host package configuration was never
  changed; no `sudo`/system install was run.
- **CI-matching container:** existing disposable Ubuntu 24.04 container (`ubuntu:24.04`,
  GCC 13.3, system Qt 6.4.2, Capstone 5) was re-synced with rc.3 source and rebuilt for Qt 6.4.2
  GUI/lifecycle stress. No host package change occurred.
- **External immutable inputs:** pinned HardwareScope 0.10.0 local package/archive under
  `/tmp/opencode` (source commit `428ef9d`, binary SHA-256
  `762910de5044d3d8c25f8fdca42835804fde38ddb76f7b85d210bad181ee733e`, archive SHA-256
  `087574bfbdb6dd7df6b39379e8d537fd69ddae3e19f864b11dd834fbf9eab44a`), local Snap Ghidra 12.2 with
  bundled OpenJDK 25, system QEMU 10.2.1 + trusted OVMF, extracted ACPICA `iasl` 20251212,
  local loopback Ollama `gemma3:4b`, locally supplied read-only ASUS G614FM BIOS 317 and RAX40
  images. None is committed, modified or redistributed.
- **Private state:** GUI/interop/lab/acceptance runs used isolated `HOME`/`XDG_*` and temporary
  workspaces; HardwareScope repository/working tree was not modified, built or reset. Local
  artifacts are under gitignored `.artifacts/rc3/`.

## 3. Gate register (Passed / Failed / Unresolved / Blocked / Not run)

| Gate | Status | Evidence |
| --- | --- | --- |
| Exchange v1 canonical JSON audit, clarification, shared vectors | Passed | `docs/exchange-canonicalization.md`; 80 vectors / 32 cases, `tools/run_interop_conformance.py`; FirmwareScope 0 failures |
| Formal deterministic legacy conversion + malformed rejection | Passed | `src/forensics/InteropExchange.cpp`; fixture conversion + expected document digest parity; unit/conformance tests |
| Telemetry unit/name/limit clarification | Passed | Non-empty 1–32-char units, ≤128 unique token names; corrected fixture accepted, invalid minimal fixture rejected |
| Historical digest compatibility / stored-row dedupe | Passed | `priorQtCanonicalSha256` alias lookup regression; no stored-row rewrite |
| Case-bundle canonical observation identity/redaction | Passed | `observations[].documentCanonical`, redaction digest/reference adjustment, mismatch rejection, lookalike-key redaction test |
| Real bidirectional HardwareScope 0.10.0 acceptance (all 10 categories in matrix) | Passed (fixture/live boundary explicit) | 15/15 baseline parity; non-legacy digest parity; live platform/benchmark + QEMU/OVMF virtual observation; fixtures where no live export; negative imports zero partial rows; `docs/hardwarescope-contract-handoff-rc3.md` |
| HardwareScope external Rust defects | Unresolved external / handoff delivered | Exact pinned material, 9 conformance mismatches and live telemetry invalid output documented; FirmwareScope not weakened |
| HardwareScope live telemetry-window export | Blocked (external 0.10.0 exporter/validator defect) | Export exits 2 on its own written invalid document (empty units, >128 metrics, non-token names); ACPI/SMBIOS live export also permission-restricted/denied to unprivileged collector here |
| Qt 6.4.2 layout repair/lifecycle stress preserved | Passed | Existing fix retained; container rebuild + single full 18/18 and 1000/1000 targeted + 98/98 full-suite clean, 0 fail logs |
| rc.2 69-screenshot review + demonstrated rc.3 fixes | Passed (offscreen); physical desktop gate below | Research/Security/Lab narrow-width fixes; new 69 rc.3 captures, 0 QML warnings; `docs/screenshot-manifest-rc3.md` |
| Background GUI navigation under concurrent analyses | Passed | `concurrentWorkloadAndResponsiveness` extended with paced page switching during four in-flight analyses; Debug/Release offscreen pass |
| Fault injection / no-clobber / recovery / transient storage limit | Passed | `tools/run_fault_injection_qualification.py` -> `.artifacts/rc3/fault-injection-rc3.json` `ok=true` |
| Populated historical migrations / newer schema rejection | Passed | Unit/CTest migration coverage (project v3, corpus v1/v2); restored copies migrated only; newer rejected unchanged |
| Paced 20-minute endurance + resources + sequential real QEMU/Ghidra | Passed: 11300 cycles / 1,200,059 ms paced 100 ms; resource invariants clean; sequential QEMU + Ghidra (2/153) before/after passed | `docs/qualification-rc3.md` §5.2, `.artifacts/rc3/endurance-standard-report.json` |
| Debug/Release CTest, Catch2, offscreen GUI | Passed: 145 passed + 1 skipped of 146 in both (45.22 s Debug / 44.17 s Release); Catch2 135 cases / 9,668 assertions both | `docs/checkpoint.md`, `docs/testing.md` |
| ASan+UBSan / ThreadSanitizer / libFuzzer | Passed: ASan+UBSan 142 passed + 1 skipped of 143 (19.39 s); TSan 141 passed + 1 skipped of 142 (12.63 s); libFuzzer 79,907 runs / 61 s no findings | `docs/checkpoint.md`, `docs/testing.md` |
| Real QEMU/OVMF, Ghidra 12.2/JDK 25, ACPICA iasl, read-only vendor inputs | Passed | QEMU acceptance `ok=true`, Ghidra `[real]` 2 cases/153 assertions, ACPICA 74/74 tables, ASUS/RAX40 input hashes unchanged |
| Live local loopback AI evaluation (`gemma3:4b`) | Passed (deterministic rubric, not semantic) | 10/10 citation-correct, 10/10 factual-consistent, 0 unsupported, 2/2 abstention, median 1,595.5 ms (`.artifacts/rc3/ai-eval-ollama-investigation-rc3.json`) |
| Executable reproducibility A/B | Passed: 4 targets A=B byte-identical (`firmwareScope 72dc47f6…6c50`, `firmware_workload c4376bc8…5f9e`, `firmware_forensics_workload 9e919986…0fbe`, `firmware_endurance b720dbb3…db4a`) | `tools/check_reproducible_builds.sh` output | `docs/checkpoint.md` |
| Archive (CPack TGZ) reproducibility A/B + extracted smoke/relocatable | Passed: archive A=B `FirmwareScope-1.0.0-rc.3-Linux-x86_64.tar.gz` **7,402,124 B** SHA-256 `236b87318c5281f5e20b3ed48389e74f4cd4c3a5884fe9f25a3a6c79d0085401`; extracted version/doctor/desktop/smoke/relocatable/packaged interop ok | `docs/checkpoint.md`, `packaging/linux/README.md` |
| Dependency inventory/CycloneDX BOM | Passed (BOM); advisories not run offline | 17 direct components for `1.0.0-rc.3`, self-test passed; no advisory feed |
| Localization / clang-format 18 / hygiene | Passed | 6,550 complete messages, 389-row unreviewed RC3 CSV; clang-format 18 clean 189 files; no tabs/conflict; `git diff --check` clean |
| GitHub Actions six-job CI | Passed: six jobs success | Run [50647204852](https://github.com/Alexandru2984/firmwareScope/actions/runs/50647204852) on commit `2fb87b1d06148e9fe68bd6017383b331ec5bc875`; see §5.5 and `docs/checkpoint.md` |
| Project license selection / production signing / public distribution | Blocked owner decision | None done |
| Native Romanian linguistic review | Blocked / not run (owner/native speaker) | All 389 rows `unreviewed`; `docs/romanian-review-rc3.md` |
| Physical desktop, keyboard-only, screen-reader, multi-monitor, real HiDPI | Blocked / not run (owner manual) | Offscreen screenshots/tests do not substitute; `docs/owner-acceptance-kit-rc3.md` |

## 4. Interoperability findings and changes

- **Canonical JSON audit:** C++ and Rust differed on finite binary64 decimal parsing/formatting
  (shortest round-trip vs parser rounding), integer precision/formatting, `-0`, exponent style,
  UTF-16 vs UTF-8 key sort, BOM/lone-surrogate acceptance and underflow. FirmwareScope added a
  strict bounded parser/serializer (`ExchangeCanonical.*`) and documented the frozen profile in
  `docs/exchange-canonicalization.md`; historical `canonicalJson` remains for evidence
  manifests/case-bundle signatures. 80 vectors encode accepted/rejected boundaries and digests.
- **Legacy conversion:** old code defaulted missing timestamps/version and dropped/complicated
  source provenance. New formal conversion strictly validates required fields, rejects malformed
  legacy input, retains the complete original source at `payload.legacySource`, uses
  `state=not_recorded`, preserves original source digests in provenance, and has an explicit
  expected converted fixture. No missing value is invented.
- **Telemetry:** FirmwareScope tightened unit/metric validation (non-empty per-metric unit;
  non-empty `payload.units` elements; ≤128 metrics; unique token metric names) while accepting
  open unit labels. HardwareScope's Rust exporter maps `Unit::Count`/`LoadAverage` to empty symbols
  and emits non-token sensor names; handoff gives exact required fixes.
- **HardwareScope real differential:** immutable pinned artifact result:
  - FirmwareScope C++ conformance: **80/80 vectors and 32/32 document cases pass**.
  - Rust external mismatches recorded (9): `num.float.ulp-parse`, `num.float.underflow`,
    baseline legacy digest, 3 malformed legacy acceptances, and 3 invalid telemetry docs
    (metric name, duplicate metric name, >128 metrics).
  - Real acceptance `ok=true`, `contractDisagreements=[]`; canonical digest parity for all valid
    non-legacy baseline fixtures and live platform/benchmark/virtual-lab exports; formal
    FirmwareScope legacy conversion validates identically in both implementations and
    imports/dedupes in HardwareScope; all 10 categories validated/imported/deduped in the matrix;
    six negative import classes rejected by both stores with zero partial rows.
  - External HardwareScope legacy converter output remains rejected by FirmwareScope
    (`invalid_enum` at `payload.state`) and has a different payload/provenance shape/digest.
- **Live defects found in FirmwareScope and fixed before rc.3:** none new in final acceptance
  beyond the deliberate validation tightening/case-bundle mismatch rejection; rc.2's platform
  empty-firmware-digest fix remains covered.

## 5. Verification evidence

### 5.1 Build, automated tests, sanitizers and fuzzing

- **Debug/Release CTest** (`QT_QPA_PLATFORM=offscreen ctest --preset debug/release`): **145 passed
  + 1 skipped of 146** in both (45.22 s Debug / 44.17 s Release). The single skip in each is the
  opt-in `integration:real_ghidra_acceptance` wrapper without env (direct real acceptance passed
  separately below). `integration:real_qemu_acceptance`, `qualification:fault-injection`,
  `packaging:relocatable` and GUI/QML warning gate all passed in both.
- **Standalone Catch2** (`build/{debug,release}/tests/firmware_tests "~[real]"`): **135 test cases /
  9,668 assertions passed** in both Debug and Release.
- **Host GUI/QML warning gate:** 18 offscreen GUI test functions passed in Debug/Release CTest,
  including the extended concurrent-analysis/background-navigation test and Ghidra lifecycle
  workflows.
- **Qt 6.4.2 preserved stress (Ubuntu 24.04 container rebuilt from synced rc.3 source):** single
  full offscreen GUI run **18/18** tests passed (23.2 s); parallel stress **1000/1000** targeted
  `ghidraBatchGuiWorkflow` runs and **98/98** full-suite runs (96 scripted + 2 extra) completed
  with 0 failures and empty fail-log directory; QML warning gate clean.
- **ASan+UBSan headless** (`build/sanitizers`, halt on error, leaks off): **142 passed + 1 skipped
  of 143** (19.39 s; skip = opt-in real-Ghidra wrapper). **ThreadSanitizer** (`build/tsan`,
  GUI off, `-E 'integration:tst_ai'`, halt on error): **141 passed + 1 skipped of 142** (12.63 s;
  only documented QtNetwork/GLib exclusion; no TSan reports). **libFuzzer** (`build/fuzz-local`,
  Clang 21, 31 generated seeds): **79,907 executions in 61 s**, peak RSS ~690 MiB, no findings
  and no crash artifacts.
- **Fault injection/migrations:** `tools/run_fault_injection_qualification.py` -> `ok=true`
  (10 scenarios including backup tamper/no-clobber/secret settings/missing+corrupt source/
  `RLIMIT_FSIZE` storage limit and transactional bundle/import refusal); populated project v3 and
  corpus v1/v2 migration unit/CTest coverage passes, newer schemas rejected unchanged.
- **Real QEMU/OVMF acceptance** (`tools/run_real_qemu_acceptance.py`): `ok=true`; reference
  1,319 ms, instrumented 1,395 ms, campaign 3 experiments with 1 cached, explicit trust
  block/allow, timeout cleanup `timed_out`/`processCleanedUp=true` 3,292 ms.
- **Real Ghidra 12.2/JDK 25** (`[real]`): **2 cases / 153 assertions**, multi-module batch
  5,239 ms.
- **ACPICA/read-only inputs:** ASUS capsule inspect 0.37 s/135,632 KiB (8 volumes/812 files/2,698
  sections/3,525 nodes/6 structures); ACPICA iasl 20251212 2.61 s/370,200 KiB (74/74 tables, 0
  failed/fallback, 12,000 objects/60,000 xrefs/828,958 AML bytes, capped/truncated explicit);
  RAX40 embedded analysis 2.07 s/175,984 KiB (4,602 nodes/3,738 files/2 filesystems/277
  executables/467 packages/10 certificates, truncated explicit); input SHA-256 unchanged.

### 5.2 Paced endurance and real-tool phases

- **Paced standard 20-minute profile** (`tools/run_qualification_endurance.py --profile standard
  --with-qemu --with-ghidra`, `.artifacts/rc3/endurance-standard-report.json` and
  `metadata-workload-standard.json`): **11,300 completed cycles** over **1,200,059 ms** (100 ms
  named-profile pacing; cycle median **5.334 ms**, p90 **6.853 ms**), **240** five-second samples.
  RSS **29,384→30,396 KiB** (peak/end **30,396 KiB**), FDs **5→5** peak 5, threads **1→1** peak 1,
  children **0→0**, queue depth **0**, temp peak **2,960,540 B** (backup+restore staging) / final
  **1,164,893 B**, leftover temp entries empty, base workspace growth **0 B**. **113**
  backup/verify/restore cycles (median 6.18/4.45/5.10 ms), **226** health checks (1.26 ms median),
  pre-cancelled import rejected in **0.981 ms**. Selected medians: open/close 0.64 ms, static parse
  0.32 ms, semantic compare 0.25 ms, global search 3.14 ms, case write/delete/search 0.87 ms, case
  report preview 0.65 ms, bundle export+verify 5.67 ms, observation import/export/delete 0.66 ms,
  owned child cancellation 26.71 ms.
- **Sequential real phases before/after standard run:** QEMU/OVMF acceptance passed both
  (before wall 17,614 ms, reference 2,623 ms, instrumented 2,490 ms, campaign 2 executed + 1 cache,
  regression 1 configuration + 1 semantic difference/0 observed regressions/0 failed, timeout
  cleanup 3,264 ms; after wall 13,179 ms, reference 1,249 ms, instrumented 1,273 ms, same
  campaign, timeout cleanup 3,316 ms; all `processCleanedUp=true`). Ghidra 12.2/JDK 25 `[real]`
  passed both (before 19,491 ms / after 22,381 ms wall; each **2 cases / 153 assertions**, batch
  5,270/5,173 ms). The timed workload ran with concurrent local docs/verification activity; values
  are single-host bounded observations (`docs/endurance-rc3.md`).

### 5.3 Real inputs, AI and workloads

- **Read-only vendor inputs (final Release binary; input SHA-256 unchanged):** ASUS G614FM 317
  (33,556,480 B, SHA-256 `2fd69739…06952`): inspect **0.37 s / 135,632 KiB**, 8 volumes/812
  files/2,698 sections/3,525 nodes/6 structures; ACPICA `iasl` 20251212 **2.61 s / 370,200 KiB**,
  74/74 tables disassembled, 0 failed/fallback, 12,000 objects/60,000 cross-references/828,958
  AML bytes, capped/truncated explicit. RAX40 image (39,706,833 B, SHA-256 `f05acc7e…be417`)
  embedded Linux analysis **2.07 s / 175,984 KiB**: 4,602 nodes/3,738 files/2 filesystems/
  8,658,816 decompressed bytes/277 executables/467 package records/10 certificates/BusyBox 1.30.1/
  kernel 3.10.108/OpenWrt Chaos Calmer 15.05, truncated explicit. `formats` probe 0.22 s/
  76,180 KiB. Summary `.artifacts/rc3/real-inputs-summary.json`. These are local single-run
  measurements; vendor inputs were read-only and untracked.
- **Forensics workload** (Release, 5 measured + 1 warmup, `.artifacts/rc3/forensics-workload-rc3.json`):
  median wall **941.2 ms** (936.2–956.5), CPU **940.7 ms**, peak RSS **36,892 KiB**
  (36,848–37,144), FDs 5→5, corpus DB **1,736,704 B**, average signed/redacted bundle
  **232,119 B**. Selected medians: exchange parse 200× 49.8 ms, 300 unique imports 88.8 ms,
  300 dedupe passes 73.2 ms, 40 cases/160 evidence 13.2 ms, 60 case queries 4.7 ms, 120 platform
  comparisons 22.3 ms, 60 impact builds 6.8 ms, graph 6.2 ms, 12 signed bundles 176.5 ms,
  60 verifies 423.9 ms, 40 regression/compare cycles 49.8 ms, pre-cancelled exchange
  parse/import 0.052/0.033 ms. Single-host synthetic metadata workload only.
- **Live local loopback Ollama** `investigation-v1` (`gemma3:4b`, 10 cases): 10/10
  citation-correct, 10/10 factual-consistent, 0 unsupported assertions, 0 empty responses,
  2/2 abstention rubric matches, 3 uncited-claim responses flagged; latency min/median/max/mean
  1,177/1,595.5/8,182/2,216 ms. Report
  `.artifacts/rc3/ai-eval-ollama-investigation-rc3.json`. Deterministic phrase/citation rubric is
  not semantic entailment; `llama-server` remains absent/mock-only.

### 5.4 Packaging, reproducibility, localization and hygiene

- **Executable reproducible A/B** (`tools/check_reproducible_builds.sh`, two independent normalized
  Release trees with local Qt prefix, all four targets): all A=B byte-identical:
  - `firmwareScope` `72dc47f68e6415f2e1020333e9aaf07de38b099ecbcb091748b4ac4ad95a6c50`
  - `firmware_workload` `c4376bc8d14abb1f825b58d40501ab63749f09d518cd9bd8096e4d8af5255f9e`
  - `firmware_forensics_workload` `9e9199864efc2f58b74a8e8c10120828877ec02ef7c622e6def7a5d49cae0fbe`
  - `firmware_endurance` `b720dbb3927ca19ff0cf0372541aa5f04ad648edd7b2f44facb5a3b70624db4a`
- **Archive reproducible A/B** (`tools/check_reproducible_archives.sh`, two independent normalized
  Release trees + CPack TGZ under `SOURCE_DATE_EPOCH=0 TZ=UTC LC_ALL=C`): **A=B byte-identical**
  `FirmwareScope-1.0.0-rc.3-Linux-x86_64.tar.gz`, **7,402,124 bytes**, SHA-256
  `236b87318c5281f5e20b3ed48389e74f4cd4c3a5884fe9f25a3a6c79d0085401`; both `.sha256` verified.
  Archive copied to `.artifacts/rc3/package/`; `sha256sum -c` passed.
- **Extracted package verification:** `.artifacts/rc3/pkg-stage/usr/bin/firmwareScope` reports
  `FirmwareScope 1.0.0-rc.3` (binary SHA-256 `4c93906ca2b8d88d9427f117bdfb8a20ecdb74f715f4193ed08bfb9eb6b70558`);
  `doctor --json` `ok=true`, project schema 4, application/parser `1.0.0-rc.3`, exchange contract 1,
  corpus schema 3, `ed25519`; `desktop-file-validate` passed; `packaging:relocatable` CTest passed.
- **Extracted package smoke:** `tools/smoke_packaged_app.py` -> `ok=true`
  (`.artifacts/rc3/packaged-smoke-rc3.json`): demo inspect SHA-256 `434a1392…10224`, search 7
  results, 5 templates/template case, metadata-only backup/verify/restore health (manifest
  `f3c8b53963ab2ea0d37f4941501279fa1ea55a2c826528b970ed4e125c25b98a`), offscreen GUI launch with no
  QML errors.
- **Packaged binary real interop acceptance:** `ok=true`, 15/15 fixture parity, non-legacy valid
  digest parity, all 10 categories, zero partial rows
  (`.artifacts/rc3/hardwarescope-interop-acceptance-pkg.json`).
- **Localization/formatting/hygiene:** `check_localization.py` -> **6,550 messages complete
  (0 unfinished), placeholders/newlines preserved**; 389-row RC3 review CSV all `unreviewed`
  (`docs/romanian-review-rc3.md`); clang-format 18.1.8 `--dry-run --Werror` clean on 189 C++/header
  files; Python tools compile; no tabs/conflict markers; `git diff --check` clean; dependency
  CycloneDX BOM regenerated for `1.0.0-rc.3` with unchanged 17 direct components and self-test
  pass; no offline advisory feed configured.

### 5.5 Remote CI

GitHub Actions run [50647204852](https://github.com/Alexandru2984/firmwareScope/actions/runs/50647204852) on code commit `2fb87b1d06148e9fe68bd6017383b331ec5bc875` completed **success** on all six jobs: hygiene, linux-debug, linux-release, sanitizers, tsan and fuzz-smoke (no failed/rerun jobs; only the benign Node.js 20 deprecation annotation for `actions/checkout@v4`). Subsequent evidence documentation commit changes docs only and does not alter code/tests.

## 6. Residual gates and honest limitations

- Final 1.0.0 promotion is withheld: project license selection, production signing/public
  distribution, native Romanian linguistic review, physical desktop/keyboard-only/screen-reader/
  multi-monitor/real-HiDPI acceptance and coordinated HardwareScope Rust fixes remain
  owner/external gates.
- HardwareScope 0.10.0's live telemetry exporter still fails its own validator on this host;
  ACPI/SMBIOS live export was permission-restricted/denied to the unprivileged collector; only
  metadata fixtures were used for those categories. Real acceptance used a supplied prebuilt
  binary/package, not a rebuild of HardwareScope.
- Qt 6.4.2's general layout-engine weakness is third-party; the observed trigger pattern remains
  fixed and guarded by the QML warning gate/tests.
- Endurance/fault/migration numbers are bounded single-host measurements, not multi-day/cross-host
  or physical-media failure guarantees. Screenshots are offscreen software renders, not physical
  display/accessibility acceptance. Romanian review rows are machine-assisted/unreviewed.
- Metadata validation/digests/signatures do not establish factual accuracy, hardware behavior,
  vulnerability absence or security certification. Vendor/external inputs remain read-only and
  untracked.
