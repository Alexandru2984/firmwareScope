# Performance Measurements


## 1.0.0-rc.3 qualification measurements (local Release, single host)

Environment: Ubuntu 26.04.1 x86_64, GCC 15.2.0, Qt 6.10.2, 32 logical CPUs; synthetic/metadata
workloads only except read-only noted inputs. Raw local evidence `.artifacts/rc3/` (ignored).
Single-host observations; not cross-host guarantees.

- **Forensics workload** (`tools/run_forensics_workload.py --repeat 5 --warmup 1`,
  `.artifacts/rc3/forensics-workload-rc3.json`): median wall **941.2 ms** (936.2–956.5), CPU
  **940.7 ms**, peak RSS **36,892 KiB** (36,848–37,144), corpus DB **1,736,704 B**, average
  signed/redacted bundle **232,119 B**. Selected medians: exchange parse 200× 49.8 ms;
  300 unique imports 88.8 ms; 300 dedupe passes 73.2 ms; 40 cases/160 evidence 13.2 ms;
  60 case queries 4.7 ms; 120 platform pair comparisons 22.3 ms; 60 change-impact builds 6.8 ms;
  research graph 6.2 ms; 12 signed/redacted bundle exports 176.5 ms; 60 verifies 423.9 ms;
  40 cache write/read 5.8 ms; 40 regression/compare cycles 49.8 ms; pre-cancelled exchange
  parse/import 0.052/0.033 ms.
- **Paced 20-minute endurance + sequential real QEMU/Ghidra phases:** Standard profile **11300 completed cycles** over **1,200,059 ms** (100 ms profile pacing; median cycle **5.334 ms**, p90 **6.853 ms**), 240 five-second samples; RSS **29,384→30,396 KiB** (peak/end **30,396 KiB**); FDs **5→5** peak 5, threads **1→1**, children **0→0**, queue depth **0**, temp peak **2,960,540 B** during backup+restore / final **1,164,893 B**, leftover entries **[]**, base growth **0 B**; **113** backup/verify/restore cycles (medians 6.18/4.45/5.10 ms), **226** health checks (1.26 ms median), pre-cancelled import rejected in **0.981 ms**. Selected medians: open/close 0.64 ms, static parse 0.32 ms, semantic compare 0.25 ms, global search 3.14 ms, case write/delete/search 0.87 ms, report preview 0.65 ms, bundle export+verify 5.67 ms, observation import/export/delete 0.66 ms, child-process cancellation 26.71 ms. Sequential real QEMU/OVMF and Ghidra `[real]` phases passed **before and after** the workload (QEMU before 17,614 ms wall / reference 2,623 ms / instrumented 2,490 ms / campaign 2 executed + 1 cache / timeout cleanup 3,264 ms; after 13,179 ms / 1,249 / 1,273 / same campaign / 3,316 ms; Ghidra before 19,491 ms and after 22,381 ms wall, each **2 cases / 153 assertions**, batch 5,270/5,173 ms).
- **Real read-only inputs (single runs, final Release binary, input hashes unchanged):** ASUS
  G614FM 317 inspect **0.37 s / 135,632 KiB** (8 volumes/812 files/2,698 sections/3,525 nodes/
  6 structures); ACPICA `iasl` 20251212 **2.61 s / 370,200 KiB** → 74/74 tables (12,000 objects/
  60,000 xrefs/828,958 AML bytes, analysis capped/truncated explicitly); RAX40 raw-container
  embedded analysis **2.07 s / 175,984 KiB** → 4,602 nodes/3,738 files/2 filesystems/8,658,816
  decompressed bytes/277 executables/467 packages/10 certificates/BusyBox 1.30.1/OpenWrt Chaos
  Calmer 15.05 (analysis truncated); `formats` probe 0.22 s / 76,180 KiB.
- **Live local loopback Ollama `gemma3:4b`** (`investigation-v1`, 10 cases): latency min/median/
  max/mean **1,177/1,595.5/8,182/2,216 ms**; 10/10 citation-correct, 10/10 factual-consistent,
  0 unsupported assertions, 0 empty, 2/2 abstention rubric matches, 3 uncited-claim responses
  flagged. Deterministic rubric, not semantic entailment.
- **Native screenshot campaign:** 69 PNGs (17,483,795 bytes) across 4 logical viewports and 4
  scales; offscreen software rendering with 0 QML warnings, not a desktop/GPU benchmark.
- **Conformance/acceptance timings:** conformance 80 vectors + 32 cases + real differential and
  interop acceptance completed locally in tens of seconds including QEMU/OVMF/fixture imports;
  exact functional outcomes in `docs/qualification-rc3.md` (timing is not a benchmark gate).
- **Reproducible packaging:** executable A/B all 4 targets identical (`firmwareScope 72dc47f6…6c50`, `firmware_workload c4376bc8…5f9e`, `firmware_forensics_workload 9e919986…0fbe`, `firmware_endurance b720dbb3…db4a`); archive A=B `FirmwareScope-1.0.0-rc.3-Linux-x86_64.tar.gz` **7,402,124 B** SHA-256 `236b87318c5281f5e20b3ed48389e74f4cd4c3a5884fe9f25a3a6c79d0085401`; extracted smoke/relocatable passed. Also synthetic workload 32/64/128 MiB warm (repeat 1): peak RSS **32.3 MiB** each, parse 30/23/24 ms, raw compare 5/9/21 ms, structural compare 457/868/1,682 ms, FDs 5→5, DB growth 225,280 B.


## 1.0.0-rc.2 qualification measurements (local Release, single host)

Environment: Ubuntu 26.04.1 x86_64, GCC 15.2.0, Qt 6.10.2, 32 logical CPUs; synthetic/metadata workloads only except noted real read-only inputs. Raw local evidence under `.artifacts/rc2/` (gitignored, not committed); exact verification is in `docs/checkpoint.md`/`docs/qualification-rc2.md`.

- **Standard 20-minute endurance** (`build/release/firmware_endurance --profile standard --seconds 1200`, recorded run used actual interval 0 ms/back-to-back cycles; other host qualification jobs ran concurrently during part of the run—see `docs/endurance-rc2.md`): **265,928 cycles**, workload wall **1,200,004.8 ms**; cycle median **3.568 ms**, p90 **4.784 ms**, max 170.8 ms; RSS five-second samples **29,804 → 44,656 KiB max** (plateau last 60 samples 43,012–44,656 KiB; summary end/peak **56,224/56,428 KiB** includes final JSON report construction/serialization); FDs **5→5 peak 5**, threads **1→1 peak 1**, children **0→0**, queue depth **0**, temp workspace peak **2,960,540 B** (backup+restore staging) / final remaining **1,164,893 B**, leftover temp entries **0**, base workspace growth **0 B**; **2,660** backup/verify/restore cycles and **5,319** health checks; pre-cancelled import rejected in **0.594 ms**. Medians: project switch/open 0.279 ms, global search 2.417 ms, case write/delete/search 0.692 ms, static parse of synthetic demo image pair 0.054 ms, semantic compare 0.066 ms, case report preview 0.420 ms, bundle export+verify 4.625 ms, observation import/dedupe/export/delete 0.342 ms, owned `/bin/sleep` cancellation 26.568 ms, backup 5.253 ms/verify 3.651 ms/restore 4.215 ms/health 1.086 ms.
- **Quick paced profile** (`--profile quick` after runner fix, 50 ms default gap): **2,103 cycles** in 120,000.9 ms, RSS 29,224→29,636 KiB (peak 29,636), FDs 5→5, threads 1→1, children 0→0, leftover 0, `ok=true`.
- **Sequential real phases around standard run** (`docs/endurance-rc2.md`): QEMU 10.2.1 TCG + trusted OVMF + MinGW lab apps acceptance before/after: reference **1,452 / 2,331 ms**, instrumented **1,362 / 2,147 ms**, timeout cleanup `timed_out`/`processCleanedUp=true` **3,340 / 3,434 ms**, campaign 3 experiments → 2 executed + 1 cache, regression 1 configuration + 1 semantic difference/0 observed regression/0 failed; Ghidra 12.2/JDK 25 `[real]` 2 cases/153 assertions both phases (multi-module batch **5,336 / 8,328 ms**).
- **Forensics workload** (`tools/run_forensics_workload.py --repeat 5 --warmup 1`, `.artifacts/rc2/forensics-workload-rc2.json`): median wall **866.3 ms** (min 859.8/max 871.6), CPU **865.7 ms**, peak RSS **36,244 KiB** (35,848–36,384), corpus DB **1,736,704 B**; selected medians: exchange parse 200× 20.7 ms; 300 unique imports 63.0 ms; 300 dedupe passes 33.5 ms; 40 cases/160 evidence 14.3 ms; 60 case queries 4.9 ms; 120 platform comparisons 23.6 ms; 60 impact builds 7.1 ms; graph 6.5 ms; 12 signed/redacted bundle exports 178.1 ms (average 230,127 B); 60 verifies 439.0 ms; 40 cache write/read 6.0 ms; 40 regression/compare cycles 51.6 ms; pre-cancelled exchange parse/import 0.059/0.036 ms. Single-host synthetic workload only.
- **Real read-only inputs (single runs, final Release binary)**: ASUS G614FM 317 static capsule inspect **0.42 s / 134,768 KiB** (8 volumes/812 files/2,698 sections/3,525 nodes); ACPICA `iasl` 20251212 **3.29 s / 369,968 KiB** → 74/74 tables (12,000 objects/60,000 xrefs/828,958 AML bytes, bounded analysis truncated explicitly); RAX40 raw container embedded analysis **3.35 s / 176,080 KiB** → 4,602 nodes/3,738 files/277 executables/467 package records (truncation explicit). Input SHA-256 unchanged.
- **Live local loopback Ollama `gemma3:4b`** (`investigation-v1`, 10 cases): latency min/median/max/mean **1,260/1,622.5/11,281/2,560.2 ms**; 10/10 citation-correct, 10/10 factual-consistent, 0 unsupported, 0 empty, 2/2 abstention matches, 3 uncited-claim responses flagged by deterministic audit. One slow response (11.3 s) raised the mean; rubric is not semantic entailment.
- **Native offscreen screenshot campaign**: **69 PNGs** (17,419,220 bytes) across 4 logical viewports and 4 scale factors; capture itself offscreen software rendering on the host; timing not a GPU/desktop benchmark.
- **Reproducible A/B builds**: executable hashes recorded in `docs/checkpoint.md`; archive A=B `FirmwareScope-1.0.0-rc.2-Linux-x86_64.tar.gz` **7,367,524 B**, SHA-256 `4e744b06b6e4b952b6a1f81443bf6fdb38583542ca604e49284723ae97000ef0`; extracted package smoke/relocatable checks passed. Startup/UI performance on physical displays is not measured here.

## 1.0.0-rc.1 measurements (local Release, single host)

Local Ubuntu Linux x86_64/GCC 15.2 Release, Qt 6.10.2. Synthetic metadata workloads only; raw JSON in `/tmp/opencode` not committed. Retained exact end-of-candidate measurements and package/CI hashes are in `docs/checkpoint.md`.

- **`tools/run_forensics_workload.py` 5 measured runs + 1 warmup** (`/tmp/opencode/fwload10-final3.json`): median wall **822.3 ms** (min 819.2/max 825.3), CPU **821.5 ms**, peak RSS **36,600 KiB** (36,124–36,688), FDs 5→5, corpus DB 1,736,704 B; vs 0.9.0 median 883.6 ms/RSS 36,640 KiB (≈7% faster wall; RSS variance modest and unchanged in scale). Selected medians: exchange parse 200× 20.9 ms; 300 unique imports 62.8 ms; 300 dedupe passes 31.7 ms; 40 cases/160 evidence 13.1 ms; 60 case queries 4.6 ms; 120 platform comparisons 22.4 ms; 60 impact builds 6.8 ms; graph 6.1 ms; 12 signed/redacted bundle exports 168.6 ms; 60 verifies 413.1 ms; 40 cache write/read 5.7 ms; 40 regression/compare cycles 48.9 ms; pre-cancelled exchange parse/import 0.052/0.033 ms.
- **`tools/run_workspace_endurance.py` 60 cycles** (`/tmp/opencode/endurance10-final3.json`): total wall **579.1 ms**; cycle wall median 9.84 ms/p90 15.88 ms; project open/close median 0.20 ms; global search median 2.37 ms; case write/delete/search 0.65 ms; 30 backup/verify/restore cycles median 4.76/3.51/3.99 ms; 12 health checks median 0.98 ms; RSS start/peak/end 27,564/27,924/27,924 KiB; FDs 5→5, threads 1→1, children 0→0; peak temp bytes 2,772,124, remaining base 943,709, no leftover entries; pre-cancelled corpus import rejected in 0.269 ms. This is a short bounded synthetic run, not a multi-day stability guarantee.
- **Real read-only vendor/tool checks (local untracked inputs under `/tmp/opencode/vendor`, never committed)**: `inspect` ASUS 303 0.75 s/135,024 KiB, ASUS 317 0.93 s/135,776 KiB (both capsule format validated, 33,556,480 B; SHA-256 996b03ab…/2fd69739…); ACPICA `acpi` ASUS 303 2.47 s/366,744 KiB → **74 derived tables**; structural compare 303→317 2.29 s/228,104 KiB → 14 added/11 removed/1,152 content-changed/1 metadata/798 files/8 FVs; embedded-analyze OpenWrt 0.58 s/166,040 KiB → SquashFS, 1,402 nodes/1,069 files/46 executables/152 packages, BusyBox 1.36.1; embedded-analyze RAX40 1.97 s/176,952 KiB → raw container heuristics, 4,602 nodes/3,738 files/277 executables/467 packages, BusyBox 1.30.1, analysis truncation explicitly flagged; SBOM CycloneDX ASUS 303 0.63 s/191,968 KiB → 2 external references, 0 confirmed/probable/unknown, 0 advisories.
- **GUI responsiveness**: existing offscreen `concurrentWorkloadAndResponsiveness` printed `GUILoad32MiB ticks=67 maxGapMs=45 totalMs=382`, `GUIWork32MiB ticks=84 maxGapMs=151 totalMs=603` in local Debug test run; synthetic 32 MiB parse on worker thread, not physical desktop frame-timing proof.
- Reproducible A/B hashes (`firmwareScope 7c426ba3…e2cc55`, `firmware_workload 3e6f9649…63ea2`, `firmware_forensics_workload 19a27f32…0ebc3`, `firmware_endurance 7c343a54…686b265`, A=B) and packaged archive **7,361,317 bytes** / SHA-256 `fb238e36…b077235c` are recorded exactly in `docs/checkpoint.md`; startup/CLI/package numbers there are single-host observations only.



## 0.9.0 forensics workload measurements (local, Release)

Environment: same Linux host/GCC 15.2 Release environment as 0.8.0; `tools/run_forensics_workload.py --binary build/release/firmware_forensics_workload --repeat 5 --warmup 1` generated 300 unique synthetic observations, 40 cases with 160 evidence records/160 links, 120 platform pairs, 60 impact builds, 12 signed/redacted bundles and 40 cache/regression cycles in a private temporary directory. Values are median/min/max single-host observations; raw JSON `/tmp/opencode/fwload09-release.json` outside repository.

| Operation | Median | Min–max | Notes |
| --- | ---: | ---: | --- |
| Whole workload wall / CPU | 883.6 ms / 882.8 ms | 871.2–911.7 / 869.5–910.5 | includes corpus/case/report/bundle/campaign work |
| Peak RSS | 36,640 KiB | 36,176–37,028 | includes Qt/OpenSSL/SQLite process baseline |
| Open FDs / corpus DB | 5→5 / 1,736,704 B | identical | no descriptor leak; schema v3 DB |
| 200 exchange validations | 21.5 ms | 20.6–22.7 | bounded metadata-only parse/validate |
| 300 observation imports unique | 67.1 ms | 63.8–67.5 | inserts/dedupe metadata only |
| 300 observation dedupe passes | 33.5 ms | 33.1–35.1 | no duplicate rows |
| 40 cases/160 evidence/hypotheses/findings/links | 14.6 ms | 14.3–15.2 | transactional SQLite writes |
| 60 case list queries | 5.1 ms | 5.0–5.3 | 2,400 rows total |
| 12 full case views | 5.0 ms | 4.9–5.3 | includes timeline/resolution |
| 12 reports | 5.8 ms | 5.7–6.0 | Markdown+HTML render |
| 120 platform comparisons | 23.8 ms | 23.5–24.7 | 2,760 matrix rows |
| 60 change-impact builds | 7.2 ms | 7.2–7.5 | 4,980 rows total |
| Research graph build | 7.0 ms | 6.8–7.4 | 500 nodes/340 edges (bounded caps) |
| 12 redacted+signed bundle exports | 184.2 ms | 181.8–187.2 | average 230,112 B, Ed25519 + canonical manifest |
| 60 bundle verifications | 444.5 ms | 437.4–462.9 | integrity + signature + trust check |
| 40 cache write/read pairs | 6.2 ms | 6.1–6.7 | integrity/digest revalidated |
| 40 regression+comparison cycles | 52.5 ms | 51.9–56.4 | 800 comparisons |
| Pre-cancelled exchange parse / import | 0.072 ms / 0.037 ms | 0.070–0.076 / 0.035–0.041 | rejected with no partial record |

CLI/report acceptance (Release) also produced 23-row platform matrix, 3-row impact, 130,725-byte signed/redacted bundle and HTML/Markdown reports (11,825/9,377 B). Real QEMU campaign acceptance ran 3 experiments in the workspace with 2 executed + 1 cached; see `docs/experiment-campaigns.md`. These are single-host synthetic metadata benchmarks, not vendor/real hardware or cross-host performance claims; physical desktop/HiDPI/screen-reader timing remains unmeasured.

## 0.8.0 laboratory measurements (local, Release single-run)

Environment: Linux host, GCC 15.2 Release `build/release/firmwareScope`, Qt 6.10.2, QEMU 10.2.1 (`q35`, `tcg`, `qemu64`, 1 CPU, 256 MiB, no network/USB/host sharing, seccomp sandbox supported/used), system OVMF `2025.11-3ubuntu7.4` (`OVMF_CODE_4M.fd` SHA-256 `0d362a7d…f3730`, `OVMF_VARS_4M.fd` SHA-256 `5d2ac383…5d1e`), workspace on `/tmp/opencode/lab-bench`, MinGW-w64 app toolchain. Values are single-run wall time and `/usr/bin/time` peak RSS (KiB) including CLI startup; they are local observations, not cross-host guarantees. Raw JSON: `/tmp/opencode/lab-bench-measurements.json` (outside repository).

| Laboratory operation | Wall time | Peak RSS | Notes |
| --- | ---: | ---: | --- |
| `lab tools` discovery | 710 ms | 59,224 KiB | QEMU version/accel/machine/CPU/device/QMP/sandbox probes, OVMF catalog, toolchains |
| `lab ovmf` catalog | 90 ms | 58,160 KiB | System OVMF validation/hashes/provenance |
| `lab build --kind lab-app --variant reference` | 720 ms | 43,860 KiB | Bundled observer+hello compile/link; repeat 770 ms, byte-identical artifacts |
| `lab build --kind lab-app --variant instrumented` | 780 ms | 44,672 KiB | Distinct instrumented observer hash |
| `lab profile create` (system OVMF/profile) | 50 ms | 42,424 KiB | Validated profile saved |
| `lab run` reference (piped CLI) | 2,360 ms | 121,888 KiB | In-result `durationMs=2,335`, `preparationMs=36`, `qemuStartupMs=27`, `timeToFirstMarkerMs=1,909`; serial 7,057 B |
| `lab run` instrumented | 2,370 ms | 122,144 KiB | `durationMs=2,346`, `preparationMs=36`, `qemuStartupMs=26`, `timeToFirstMarkerMs=1,896`; serial 7,185 B |
| `lab run` with 1,000 ms timeout | 1,460 ms | 98,112 KiB | `state=timed_out`, `durationMs=1,442`, `processCleanedUp=true`, missing marker reported, exit 3 |
| `lab observe` static OVMF | 200 ms | 71,300 KiB | 3,653,632 B image, 702 nodes, 3 FVs, 1 static SSDT, internal ACPI/AML heuristic backend |
| `lab correlate` static OVMF + reference result | 210 ms | 71,120 KiB | 35 evidence edges (33 `directly_observed`, 2 `exact_artifact_identity`), 1 static vs 5 runtime ACPI, 0 signature/length matches |
| `lab compare` reference vs instrumented | 20 ms | 43,928 KiB | 5 unchanged ACPI/0 changed, phases added all 6, 146 serial lines differed, NVRAM post-run unchanged (16/16) |
| `lab export` observation | 20 ms | 43,260 KiB | HardwareScope-ready metadata-only JSON |
| `lab graph` result | 20 ms | 44,236 KiB | Laboratory graph projection |
| `lab dossier export` (2 results + system OVMF) | 240 ms | 74,432 KiB | 745,942-byte validated dossier |
| `lab dossier inspect` | 40 ms | 45,260 KiB | Structural/privacy validation |
| `corpus create` / `lab corpus index` per result | 20 ms each | ~47,000 KiB | 9 lab records per result, 18 total; corpus DB 303,104 B |
| `corpus query --mode lab` / `lab replay` / `lab logs` | 20 ms each | ~42,000–47,000 KiB | Metadata-only query/replay |

Real OVMF run details: 143 serial lines, 9 markers, 5 checksum-valid guest ACPI tables (`FACP` 244, `APIC` 120, `HPET` 56, `MCFG` 60, `WAET` 40), 8 SMBIOS structures from a found entry point, 116 validated memory-map descriptors (0 overlaps, 0 malformed), QMP events `QUERY_STATUS_BASELINE` + `RTC_CHANGE`, isolated NVRAM diff 0→16 added active variables. Instrumented run added phases `entry, protocols, memory_map, acpi, smbios, done` and repository marker `FSLAB:PHASE:done`; both runs recorded `processCleanedUp=true`.

Local EDK II OVMF/Shell build validation (external prepared snapshot, GCCNOLTO, DEBUG, `BUILD_SHELL=TRUE`, upstream network features disabled): two consecutive runs with the registered revision recorded completed in **97.3 s** and **97.9 s**; `lab build-compare` reported `allArtifactHashesEqual=true`, identical recorded source/toolchain/profile metadata and `OVMF_CODE.fd` `8df78408…b880` (3,653,632 B), `OVMF_VARS.fd` `5d2ac383…5d1e` (540,672 B), `Shell.efi` `fb7fe1e6…558a` (1,007,616 B). A direct-EFI run against these local-build artifacts completed in 2,175 ms (80 memory descriptors, 5 ACPI tables, 8 SMBIOS structures, 16 NVRAM additions); a `shell_lab_app` profile booting the manifest-trusted `Shell.efi` with fixed `STARTUP.NSH` ran the observer through UEFI Shell in 7,298 ms with the same 5 ACPI tables/8 SMBIOS structures. These are single-host measurements; no cross-host reproducibility claim.

QMP lifecycle observations from indexed/real runs: QMP startup handshake ~20–27 ms after process start; first marker ~1.9 s under TCG (guest serial is slower than QMP handshake); timeout cleanup returns within ~0.44 s after the 1,000 ms deadline; reference/instrumented run totals ~2.34 s. Unit tests cover cancellation latency/cleanup (bounded, verified child termination) separately. No physical hardware/hypervisor acceleration was used; QEMU runs on host CPU under TCG.

## 0.7.0 measurements (local, Release)

- Synthetic warm adaptive workload (`tools/run_workloads.py --sizes 32,64,128 --repeat 1 --warmup 0`, `/tmp/opencode/07-workload-results.json`): peak RSS **32.6/32.7/32.5 MiB**; snapshot+parse **29/28/28 ms**; search **16/35/66 ms**; raw compare **5/14/27 ms**; structural compare **492/969/1,872 ms**; CPU total 669.4/1,252.5/2,330.8 ms; FDs **5→5**; SQLite growth **225,280 B**. Memory remains size-independent near the prior ~32 MiB baseline.
- Real corpus indexing (local untracked inputs under `/tmp/opencode/vendor`, `/usr/bin/time` wall/max RSS including snapshot/hash/parse/index):
  - ASUS G614FM 303: **3.76 s / 216,392 KiB**; 3,581 artifacts, 809 files, 599 executables, 675 symbols.
  - ASUS G614FM 317: **3.89 s / 218,404 KiB**; 3,595 artifacts, 812 files, 602 executables, 700 symbols.
  - NETGEAR RAX40: **4.83 s / 203,128 KiB**; 4,185 artifacts, 3,738 files, 2 filesystems, 727 executables, 13,480 symbols, `partial`/truncated (analysis caps).
  - OpenWrt 23.05.5 rootfs: **1.08 s / 184,696 KiB**; 1,296 artifacts, 1,069 files, 1 filesystem, 161 executables, 3,797 symbols, `partial`/truncated.
  - Resulting corpus DB **81,584,128 bytes** with 5,491,438 bytes of artifact metadata for 4 firmwares / 11,437 occurrences / 7,946 unique artifacts (no firmware bytes stored).
- Research operations (Debug CLI, local wall/RSS examples; these are query/report timings, not release benchmark claims): similarity pairs 50 results **0.73 s / ~94 MiB RSS**; RAX40→OpenWrt filesystem evolution **4.05 s / 359,696 KiB** RSS; SBOM evolution ~**0.04 s**; focused ASUS 303 graph depth 1 **0.09 s / ~57 MiB RSS** (default limit 10 nodes/9 edges; limit 100 returned 100 nodes/99 edges truncated); dossier export ASUS 303+317 (lineage+similarity, 1,687,558 bytes) produced locally. Full details in `docs/research-workbench.md`.
- Packaging/reproducibility: see `docs/checkpoint.md` (CPack `FirmwareScope-0.7.0-Linux-x86_64.tar.gz` **5,453,722 bytes**, SHA-256 `996b34ea173f4a4121b66e408e0280b40f132396f312d686cba5b64076592ce6`; A/B reproducible hashes recorded there).
- Single-run load/include overhead varies by host and Debug/Release build; vendor inputs reside on `/tmp` tmpfs so no block-device cold-I/O claim is made. No cache clearing, raw devices, sudo or thermal/CPU changes were used.


## Historical 0.6.0 measurements (superseded by 0.7.0)

- Synthetic warm adaptive campaign (`tools/run_workloads.py --sizes 32,64,128 --repeat 1 --warmup 0`, result `/tmp/opencode/06-workload-results.json`): peak RSS **32.5/32.4/32.4 MiB**; parse **24/26/25 ms**; search **16/32/59 ms**; raw compare **4/10/20 ms**; structural compare **470/936/1,765 ms**; FDs **5→5**; SQLite growth **225,280 B**. No memory regression beyond prior ~32 MiB size-independent residency.
- Real ASUS 303 read-only workload (`/tmp/opencode/06-workload-real.json`): hash 114 ms, parse 212 ms, ACPI 67 ms, executable inspection 1 ms, total **410 ms**, peak RSS **97.5 MiB** (`99,800 KiB`), 809 files, 74 ACPI tables, 599 executables, FDs 5→5; vendor input remains on `/tmp` tmpfs (no storage cold-I/O claim).
- Embedded Linux analyses (local untracked vendor inputs, `/usr/bin/time`, single-run; wall/RSS include snapshot/hash/parse/analysis):
  - OpenWrt 23.05.5 SquashFS rootfs: **0.82 s**, max RSS **166,052 KiB**, 1,402 nodes/1,069 files/46 executables/152 packages.
  - RAX40 V1.0.6.106_1.0.1: **3.81 s**, max RSS **177,444 KiB**, 4,602 nodes/3,738 files/2 filesystems/8,658,816 decompressed bytes/467 packages.
- ASUS 303 new workflows: dependency analysis **1.29 s / 119,584 KiB**, structural security inventory **1.73 s / 166,404 KiB**, no-anchor certificate verification **1.34 s / 165,456 KiB**, investigation bundle export **2.46 s / 200,512 KiB** (1,577,629-byte JSON, 271 evidence links).
- Reproducible Release hashes: `firmwareScope a5b466d9…ba44f6`, `firmware_workload 66f7226a…ed2a`; CPack archive 4,356,922 bytes SHA-256 `3ebe9e04…7b4b1`.
- Single-run embedded measurements include SQLite/Qt/CLI process overhead and vary with host; synthetic benchmark remains the regression signal. No system cache clearing, raw devices, sudo or thermal/CPU changes were used.


## 0.5.0 measurements (local, Release)

- Repeated warm synthetic campaign (`tools/run_workloads.py --sizes 32,64,128,256,512 --repeat 3 --warmup 1`, `firmware_workload`, results `/tmp/opencode/workload-results-05-campaign.json`): peak RSS median **32.0/32.1/32.1/32.2/32.1 MiB**; parse median 26/26/26/27/31 ms; search median 15/32/58/115/231 ms; raw compare median 5/12/23/42/86 ms; structural compare median 480/947/1,770/3,518/7,080 ms; FDs 5→5 at every size; DB growth 225,280 B. Results remain size-independent in memory in line with the 0.4 baseline.
- Real ASUS G614FM 303 read-only benchmark (`/tmp/opencode/workload-results-05-real303.json`): hash 129 ms, parse 233 ms, ACPI discovery 73 ms, executable discovery 1 ms, total 451 ms, peak RSS **96.8 MiB** (`99136 KiB`), 809 parsed files, 74 ACPI tables, 599 validated executables, FDs 5→5. Vendor image is `/tmp` tmpfs (cold storage I/O limitation unchanged).
- 0.5 feature scans measured locally on the same real image: ACPICA/AML `acpi --json` (74/74 tables via external iasl 20261217) completed in the low seconds with bounded 12,000-object/60,000-reference model; semantic structural compare 303→317 JSON export took ~7.4 s wall (including ACPICA disassembly); security inventory reports bounded 46.9 MB payload scan / 1,982 payloads; component+SBOM scan completed in ~2 s.


## Workload harness

`tools/WorkloadBenchmark.cpp` builds as headless `firmware_workload`. In synthetic mode it generates deterministic valid firmware volumes with 8,192 RAW FFS files in a caller-provided scratch directory and measures parse, wildcard byte search, bounded raw compare, structural compare, SQLite growth, open descriptors, peak/current RSS, `getrusage` CPU/fault counters, `/proc/self/io` storage reads, heap counters and snapshot/source resident bytes. In opt-in `real <imagePath> <workDir>` mode it benchmarks a read-only real image (snapshot copy, hash, parse, ACPI discovery, executable inspection) without modifying or copying it into the repository.

`tools/run_workloads.py` now supports repeated runs with median/min/max/mean/p90/p95 aggregation, discarded warmups, warm/cold passes (`--matrix`), eviction strategy matrices (`--eviction-list adaptive,off,aggressive`), optional baseline comparison (`--baseline`) and opt-in `--real-image`. It validates per-run invariants (including pre-cancelled analysis honored) and writes `firmwarescope.workload-campaign.v1`.

```sh
# Repeated warm/cold adaptive campaign
python3 tools/run_workloads.py --binary build/release/firmware_workload --sizes 32,64,128 \
  --repeat 3 --warmup 1 --matrix --eviction adaptive --work-dir "$PWD/.cache/workloads-04-campaign" \
  --output /tmp/opencode/workload-results-04-campaign.json
# Eviction trade-off matrix (warm, 64 MiB, 3 repeats)
python3 tools/run_workloads.py --binary build/release/firmware_workload --sizes 64 \
  --repeat 3 --warmup 1 --eviction-list adaptive,off,aggressive \
  --work-dir "$PWD/.cache/workloads-04-eviction" --output /tmp/opencode/workload-results-04-eviction.json
# Real ASUS 303 read-only benchmark (local untracked vendor image, tmpfs)
python3 tools/run_workloads.py --binary build/release/firmware_workload \
  --real-image /tmp/opencode/vendor/asus-g614fm/303/G614FMAS.303 --repeat 3 --warmup 1 --matrix \
  --work-dir "$PWD/.cache/workloads-04-real" --output /tmp/opencode/workload-results-04-real-asus303.json
```

Cold mode uses `fsync` only on generated synthetic fixtures, then per-file `posix_fadvise(POSIX_FADV_DONTNEED)` before opening the snapshot. It never clears system caches, changes swap, drops cgroup caches or touches raw devices. Measured storage read bytes confirm cold eviction worked on the project-local ext4 cache (2× file size read per run: 64 MiB at 32 MiB input, 256 MiB at 128 MiB input). Vendor images under `/tmp/opencode/vendor` reside on `/tmp` tmpfs, so real-image cold mode shows no block I/O; that limitation is reported rather than hidden.

## 0.4.0 results: repeated campaign, immutable snapshots and eviction trade-offs

Environment: local Linux, 32 logical CPUs, Python 3.14, **GCC 15.2 Release binaries** (`build/release/firmware_workload`, SHA-256 `3b6df685...07d1` for the campaign; Debug builds are used only for tests), project-local ext4 cache for synthetic fixtures. Each cell is the median over 3 measured repeats after 1 discarded warmup; `(min–max)` shows observed spread where useful. Full per-stage min/max/p90/p95/minflt/CPU/JSON metrics are in `/tmp/opencode/workload-results-04-campaign.json`, `/tmp/opencode/workload-results-04-eviction.json` and `/tmp/opencode/workload-results-04-real-asus303.json` (local artifacts outside the repository). An earlier draft measurement accidentally used the Debug workload binary; those slower numbers were discarded and all tables below were regenerated with the final Release binary.

### Synthetic warm/cold adaptive strategy (immutable snapshot + 64 KiB eviction guard band)

| Mode | Size | Snapshot open | Parse | Search | Raw compare | Structural compare | CPU total (median) | Peak RSS | Read bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| warm | 32 MiB | 9 ms | 29 ms | 17 ms | 6 ms | 539 ms (522–569) | 743 ms | **32.2 MiB** | 0 |
| warm | 64 MiB | 16 ms | 31 ms | 34 ms | 14 ms | 976 ms (971–995) | 1,274 ms | **32.2 MiB** | 0 |
| warm | 128 MiB | 34 ms | 27 ms | 60 ms | 28 ms | 1,897 ms (1,779–1,967) | 2,386 ms | **32.2 MiB** | 0 |
| cold | 32 MiB | 19 ms | 27 ms | 17 ms | 6 ms | 512 ms (488–512) | 713 ms | **32.2 MiB** | 67.1 MB |
| cold | 64 MiB | 38 ms | 25 ms | 28 ms | 12 ms | 975 ms (911–987) | 1,257 ms | **32.3 MiB** | 134.2 MB |
| cold | 128 MiB | 77 ms | 28 ms | 60 ms | 26 ms | 1,911 ms (1,898–1,959) | 2,439 ms | **32.3 MiB** | 268.4 MB |

Notes:
- Peak RSS is ~32.2–32.3 MiB independent of image size, close to 0.3.0 (~31.5 MiB Release single runs); the small increase covers immutable snapshot copy/buffer and measurement baseline. Snapshot open includes copying the source into an unlinked private file and scales linearly with cold storage reads (9→34 ms warm, 19→77 ms cold for 32→128 MiB).
- Cold storage cost appears mainly in snapshot open plus modest search/raw/structural re-reads; parse stays ~25–31 ms because only metadata/headers are touched. `read_bytes` confirms storage reads equal 2× input size in cold mode (base+changed files), while warm runs read 0 from storage.
- Resident mapped bytes after parse are 64 KiB (eviction guard band), after raw/compare release is 0 at measurement points, while peak RSS tracks transient working pages. Minor faults: parse ~9,883–9,887; raw-compare ~1,538/3,074/6,146 at 32/64/128 MiB. No descriptor leaks (`5 → 5`) and SQLite growth stayed 225,280 B for 200 records of each type per run.
- Pre-cancelled hashing is honored (`preCancelledHonored=true` on every run); timed cancellation after 1 ms completed/raised `Cancelled` in ~3 ms median (`cancelHashMs`), with no partial-result publication.

### Mapped-page release trade-off (synthetic 64 MiB Release warm, 3 repeats)

| Strategy | Parse | Search | Raw compare | Structural | Peak RSS | Raw-compare resident A | Minor faults (parse / raw) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `off` (release disabled) | 9 ms | 27 ms | 4 ms | 931 ms | **156.8 MiB** | 64 MiB | 2,714 / 1,024 |
| `adaptive` (64 KiB guard band) | 28 ms | 34 ms | 12 ms | 977 ms | **32.3 MiB** | 0 | 9,886 / 3,074 |
| `aggressive` (256 KiB guard band) | 25 ms | 29 ms | 12 ms | 943 ms | **32.4 MiB** | 0 | 9,886 / 3,074 |

The measured trade-off is clear and honest: disabling release lowers parse/raw latency and fault counts but retains roughly 4.9× peak RSS on 64 MiB inputs (and scales linearly with image size). Adaptive and aggressive keep RSS flat with similar measured latency; aggressive showed no significant additional RSS benefit over adaptive on this workload, so the default stays `adaptive` to avoid unnecessary refaults. These are synthetic single-host measurements; kernel fault-around behavior varies.

### Real ASUS G614FM 303 read-only benchmark (Release)

Input: official ASUS image `/tmp/opencode/vendor/asus-g614fm/303/G614FMAS.303` (local/untracked, SHA-256 `996b03ab92696beaa684e0bee397b5a8685adfe87ea9250d215da59da6e865b5`). 3 repeats + warmup; input on `/tmp` tmpfs.

| Mode | Hash | Snapshot open | Parse | ACPI scan | Executable inspection | Total CPU (median) | Peak RSS | Structures |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| warm | 107 ms | 8 ms | 224 ms (222–234) | 82 ms | 1 ms | 427 ms | **97.0 MiB** | 3,512 nodes, 809 files, 2,688 sections, 74 ACPI tables (74 derived), 599 validated executables |
| cold | 114 ms | 8 ms | 233 ms (220–235) | 81 ms | 1 ms | 448 ms | **97.2 MiB** | same verified SHA-256 and counts |

Real-image cold mode did not produce block reads because the vendor file is on tmpfs; no claim of real storage cold-I/O is made for it. Executable inspection in the workload enumerates validated executable payloads for timing and does not replace the full application validation report.

### Comparison with earlier milestones

- 0.2.0 synthetic 32/64/128 MiB peak RSS: 92.9/156.5/284.4 MiB; 0.3.0 introduced bounded page release and reported ~31.3/31.3/31.4 MiB (single Release runs).
- 0.4.0 repeated median warm 32/64/128 MiB peak RSS is **32.2/32.2/32.2 MiB** (cold 32.2/32.3/32.3 MiB), still size-independent; immutable snapshots add linear open/copy time and ~0.7 MiB over the 0.3 baseline while isolating analysis from source modification/truncation/rename/delete.
- Release structural compare time at 128 MiB is 1,897 ms warm median (0.3 single-run 1,704 ms; host/snapshot variance); raw byte compare is linear (6/14/28 ms). SQLite schema remains v4 with 225,280 B growth for 200 records/type. Debug numbers are not used in campaign comparison tables.

### Not measured / limitations

- Vendor images reside on tmpfs, so real cold block I/O is not measurable; synthetic ext4 cold runs measure storage reads but use one filesystem/kernel.
- Physical desktop frame timing, screen readers, GPU/NVMe thermal variance and systems with less than 4 GiB RAM were not profiled. No system cache clearing, swap manipulation, sustained overload or raw device access was used.
- Real `llama-server` performance was not measured (not installed); local Ollama evaluation latency is reported separately in `docs/ai-assistant.md`.
- Campaign JSON includes observed min/max/p90/p95 and CPU/fault/IO/heap fields; wall-clock variance is expected and no single run is claimed as universal.

## 0.3.0 results: bounded mapped-page residency

Warm page cache, GCC 15.2 Release, Qt 6.10.2, `/tmp` work directory, single run per size:

| Size | Parse | Raw compare (1 byte changed) | Structural compare (8,192 files) | Byte search | Peak RSS | Open FDs | SQLite growth |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 MiB | 24 ms | 5 ms | 470 ms | 17 ms | **31.3 MiB** | 5 → 5 | 225,280 B |
| 64 MiB | 28 ms | 13 ms | 894 ms | 29 ms | **31.3 MiB** | 5 → 5 | 225,280 B |
| 128 MiB | 26 ms | 24 ms | 1,704 ms | 63 ms | **31.4 MiB** | 5 → 5 | 225,280 B |
| 256 MiB | 30 ms | 43 ms | 3,365 ms | 136 ms | **31.6 MiB** | 5 → 5 | 225,280 B |
| 512 MiB | 30 ms | 79 ms | 6,627 ms | 218 ms | **31.5 MiB** | 5 → 5 | 225,280 B |

Cold page cache: `FS_WORKLOAD_DROP_CACHE=1` uses `posix_fadvise(POSIX_FADV_DONTNEED)` on the generated files after generation and before parse; this run used an ext4 work directory (`build/workload-cold`, removed after measurement) because `/tmp` is tmpfs:

| Size | Parse | Raw compare | Structural compare | Byte search | Peak RSS | Open FDs |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 MiB | 114 ms | 91 ms | 479 ms | 18 ms | **31.3 MiB** | 5 → 5 |
| 128 MiB | 439 ms | 369 ms | 1,714 ms | 1,351 ms | **31.2 MiB** | 5 → 5 |
| 512 MiB | 403 ms | 1,521 ms | 6,624 ms | 1,528 ms | **31.4 MiB** | 5 → 5 |

Compared with 0.2.0 (512 MiB peak RSS **1,052.4 MiB**), peak RSS dropped to ~31 MiB and is essentially independent of image size. SQLite growth rose from 172,032 B (schema v3) to 225,280 B for the same 200 records/type because schema v4 adds artifact version, analysis cache, profile and comparison-history tables/indexes. Cold parse/search/raw compare reflect disk page faults; structural compare runs after parse has warmed the files, so its time is similar. `docs/performance.md` numbers are single-run synthetic measurements; variance is expected.

### 0.3.0 memory strategy

- `ByteSource::releaseRange(offset, length)` is a residency hint; `FileByteSource` executes `madvise(MADV_DONTNEED)` on page-aligned ranges intersecting the consumed span with a 64 KiB guard band to absorb Linux filemap fault-around. Bytes are never altered; subsequent reads refault unchanged file data.
- The firmware parser retains only metadata/offsets and releases each processed FFS file's mapped range.
- Streaming SHA-256 range hashing, byte-pattern search, raw-compare resynchronization (including long equal runs), executable-description release, and structural node/section hashing release consumed chunks.
- All work remains read-only, bounded by existing node/decompression/time limits, and cancellation-aware. No full-image heap copies exist; page residency is explicitly bounded instead of relying on OS reclaim.

## Historical 0.2.0 results

| Size | Parse | Raw compare (1 byte changed) | Structural compare (8,192 files) | Byte search | Peak RSS | Open FDs | SQLite growth |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 MiB | 9 ms | 2 ms | 425 ms | 16 ms | 92.9 MiB | 5 → 5 | 172,032 B |
| 64 MiB | 8 ms | 5 ms | 824 ms | 28 ms | 156.5 MiB | 5 → 5 | 172,032 B |
| 128 MiB | 11 ms | 11 ms | 1,623 ms | 57 ms | 284.4 MiB | 5 → 5 | 172,032 B |
| 256 MiB | 18 ms | 22 ms | 3,217 ms | 116 ms | 540.3 MiB | 5 → 5 | 172,032 B |
| 512 MiB | 24 ms | 40 ms | 6,453 ms | 232 ms | 1,052.4 MiB | 5 → 5 | 172,032 B |

SQLite growth is the database file growth for a temporary project seeded with 200 records in each of five types (bookmarks, notes, GUID labels, saved searches, export records). Growth is constant per record count; it is larger than 0.1.0's 143,360 B because schema v3 adds the knowledge/analysis-history tables, unique constraint and indexes at creation. No descriptors leaked.

## Before/after investigation and optimization

Baseline 0.1.0 equivalent measurements at 32/64/128 MiB (same harness/code shape):

| Size | 0.1.0 peak RSS | 0.2.0 peak RSS | Change |
| ---: | ---: | ---: | ---: |
| 32 MiB | 120.1 MiB | 92.9 MiB | −22.6% |
| 64 MiB | 216.1 MiB | 156.5 MiB | −27.6% |
| 128 MiB | 408.1 MiB | 284.4 MiB | −30.3% |

Structural compare time at 128 MiB remained comparable (1653 ms baseline vs 1623 ms final; variance expected for single runs). Raw compare/search/parse scaling stayed sublinear-to-linear; 512 MiB completed in the local 30 GiB environment (~1.05 GiB peak RSS, dominated by two read-only mapped 512 MiB inputs).

**Findings**

1. `src/core/Hash.cpp` converted every mapped span to `QByteArray` before hashing (`toQByteArray(source.read(...))`), producing a second full-image heap copy for whole-span calls. In structural comparison, `nodeHash(fv)` hashed the entire firmware volume through this path even when volume keys were unique and content hashing could not affect pairing. This accounted for roughly one image-size of transient/retained heap on top of the two mapped inputs.
2. Heaptrack (`heaptrack ... ./build/release/firmware_workload 32 ...`, `heaptrack_print`) on the optimized 32 MiB workload reported **8.03 MiB peak heap consumption** (from 387,710 allocation calls), confirming that steady-state RSS is dominated by mapped input pages rather than heap amplification.
3. Structure scanning initially performed several virtual `ByteSource::read` calls per 16-byte scan position, causing a Debug GUI event-loop gap regression (~935 ms) during a 32 MiB load even though the scan ran in a worker. Switching to 256 KiB mapped-span scans restored Debug load max gap to **9 ms** (load ~319 ms).

**Changes**

- Hash functions now add pointer/span data directly to `QCryptographicHash`; no full-span `QByteArray` copies.
- Structural comparison hashes whole FVs only when duplicate keys exist on either side; duplicate-free section keys avoid redundant pre-hashing (recursive payload comparisons still verify content).
- Structure scanner scans mapped 256 KiB chunks with direct pointer reads and validates only candidate headers/checksums; no copies.
- All heavy work remains off the Qt GUI thread and bounded by existing caps; cancellation checks remain in parser, hashing/compare loops, scan chunks and decompression.

## Historical remaining memory model (0.2.0)

Before 0.3.0, RSS grew approximately linearly with **2× input size + ~28 MiB runtime/mapping
baseline** because structural comparison kept both read-only mapped images resident. 0.3.0
`releaseRange` + guard-band eviction changes this to a size-independent ~31 MiB floor; the
historical note remains for context. Further reduction is possible with a windowed mapping cache
but is not required for current limits; memory-mapped I/O still faults from the filesystem when
pages are cold and page eviction cost is visible in the cold table above.

## GUI responsiveness

`tst_gui::concurrentWorkloadAndResponsiveness` (offscreen, 32 MiB deterministic raw image, 5 ms QTimer ticker):

- Release: load 157 ms with max event-loop gap **7 ms**; four concurrent background jobs (strings, entropy, signatures, statistics) 225 ms with max gap **60 ms**.
- Debug: load ~319 ms with max gap **9 ms**; four concurrent background jobs ~561 ms with max gap **51 ms**.

This is a regression signal for event-loop blocking, not physical-display frame timing.

## Earlier process-level measurements (0.1.0, indicative)

Single-run wall-clock/RSS measurements with `/usr/bin/time -f '%e s %M KB'` on synthetic UEFI volumes (4,095/16,383/65,535 files) remain historical context: `inspect` 16/64/256 MiB 0.18/0.53/1.90 s and 71/130/355 MB; `hash` 64/256 MiB 0.69/2.70 s and 101/298 MB; `validate` 64 MiB 1.30 s/114 MB; entropy 64 MiB 0.52 s/116 MB; strings 64/256 MiB 0.84/2.08 s and 315/497 MB; raw compare 64 MiB 0.88 s/169 MB. Those runs documented the earlier string-result default reduction from 50,000×2,048 to 20,000×1,024.

## Not measured / limitations

- Real ASUS ROG Strix G16 G614FM 303/317 images were validated read-only under `/tmp/opencode/vendor` (never committed); performance tables above remain synthetic, and the real images were not benchmarked for throughput/RSS.
- Large streams >512 MiB, multi-filesystem cold/warm variance and physical GUI frame timing remain unmeasured; kernel page-cache/fault-around behavior differs by platform.
- Single-run measurements have normal OS/filesystem variance; use `tools/run_workloads.py` for repeatable local regression comparisons.

## 1.4.0-dev performance, fuzz RSS/throughput and temporary storage measurements

- **Controlled fuzz comparison (Clang 21 ASan+UBSan+fuzzer, 10 s per run, `-max_len=4096 -timeout=3 -rss_limit_mb=2048`, same seed corpus `/tmp/opencode/fuzz-corpus-120` unless noted):**
  default `ASAN_OPTIONS`: **750 runs / 11 s**, peak reported RSS **1154 MB**; reduced quarantine
  `ASAN_OPTIONS=quarantine_size_mb=64:detect_leaks=0`: **571 runs / 11 s**, **941 MB**; empty seed
  corpus default options: **4554 runs / 11 s**, **929 MB**. All runs 0 findings/crashes with parser
  safety/limits preserved. The lower RSS with reduced quarantine/quarantineless small corpus indicates
  allocator/quarantine/instrumentation contribution rather than a confirmed leak; high repeated input
  corpus increases per-run work and lowers throughput. Single-host measurements, not a leak proof or
  general throughput guarantee. Logs: `.artifacts/1.4.0-dev/fuzz14-{default,lowq,empty}.log`.
- **Temporary workspace lifecycle measurements:** dedicated project-local scratch base
  `.artifacts/scratch-accept-test` measured **0 B before and 0 B after** successful
  `run_development_acceptance.py` (including build matrix + validation matrix + real QEMU/OVMF),
  **0 B after** handled failure cleanup, and **0 B after** `run_real_qemu_acceptance.py`; explicit
  `--keep-temp` retains one marker-owned directory only for debugging. Project `.artifacts/scratch`
  was **0 B** after test/GUI/screenshot/reproducibility campaigns. Default scratch is disk-backed
  project-local `.artifacts/scratch` rather than tmpfs `/tmp` (override
  `FIRMWARESCOPE_SCRATCH_DIR`). Stale recovery tests cover dead PID, PID reuse (same PID different
  start ticks), boot ID change, retained dirs, unmarked dirs and concurrent active dirs. Legacy
  unmarked `/tmp/opencode` files are not touched by automatic cleanup.
- **Temporary QMP socket handling:** deep project-local workspaces use a tiny single-use short socket
  directory under system temp cleaned by `QDir::removeRecursively` guard (or explicit
  `LabRunOptions::qmpSocketPath` in development validation); bounded experiment logs/artifacts remain
  project-local and no socket directory remained after acceptance runs.
- **Storage schema:** Development store schema v3 additive migration verified by unit tests
  (v1→v3 rollback/failure and v2→v3 preservation of rows plus matrix CRUD); matrix operations are
  bounded (1–64 items, concurrency 1–4, explicit truncation/caps metadata).

## 1.5.0-dev intelligence resource and temporary storage notes

- Intelligence analysis is bounded by explicit budgets (default input 512 MiB, 30k nodes/depth 12,
  15k files, 20k filesystem entries, 96/384 MiB single/total decompressed bytes, ratio 512, 256
  binary records, 32/64 MiB binary inspect, 512 KiB/16 MiB text scan, 2,000 findings, 64 per-rule
  matches, 120 s cooperative timeout). Actual measurements from the qualification runs are recorded
  in `docs/qualification-1.5.0-dev.md` and `.artifacts/1.5.0-dev/`.
- Input snapshots are written by `FileByteSource` into an owned project-local disk-backed directory
  `<workspace>/.artifacts/scratch/intel-*`; the file is unlinked before analysis and the directory is
  removed on success/failure/cancellation/timeout (measured before/after in qualification). SQLite
  analysis snapshots/cache live in `<workspace>/.firmwareScope/intelligence.sqlite` (metadata/
  analytical JSON only, no raw firmware bytes); content-addressed keys include input/tool/parser/
  rule/config/dataset hashes and entries are digest-verified on load.


## 1.6.0-dev intelligence UEFI/forensics/graph resource notes

- UEFI intelligence bounds module/section hashing (default 8 MiB/module, 64 MiB total; 2 MiB/
  128 KiB per/total section hashes), Depex reads 64 KiB, module/section/node counts inherit the
  bounded parser/snapshot budgets and report truncation/warnings; payload selection for optional
  Ghidra is capped (default 64 MiB) and requires hash/size verification.
- Graph intelligence defaults to 420 nodes / 1,400 edges / 5 sections per module / 2 evidence refs
  per finding / 120 components / 160 findings / 160 annotations / 64 certificates / 40 vendor
  structures (CLI max 2000 nodes; hard clamps 8–4000 nodes / 8–8000 edges) and reports truncation.
- Semantic differential caps changes/categories (default 2,000), review checks (500) and uncertain
  matches (200) with deterministic ordering; forensic report HTML caps rows (default 1,500) and
  Ghidra result summaries cap functions/symbols/sections/pseudocode per configured/derived defaults.
- Ghidra analysis is isolated/application-owned with per-run timeouts/cancellation, payload/export
  64 MiB bounds, bounded batch/cache, and removes host project paths/volatile timing from analytical
  report provenance. No throughput or leak-proof claim is made from these bounds alone; local
  measurements/evidence are recorded in `docs/qualification-1.6.0-dev.md` and `.artifacts/1.6.0-dev/`.


## 1.6.0-dev binary dedupe workload measurement

- **Method:** `python3 tools/run_intelligence_workload.py <binary> --elf build/debug/tests/research_fixture_o0 --duplicates 400 --repeats 5 --output <json>` runs `intel analyze` in a fresh workspace (cold cache) on a 9,607,132-byte synthetic CPIO containing 400 copies of a 23,888-byte ELF64 fixture plus config/control entries (406 entries). Host-local wall clock; median of 5 fresh-workspace runs; each run emits 256 binary records (default max) and 64 findings.
- **Baseline (packaged 1.6.0-dev cee6afa archive binary):** wall seconds `[0.6526, 0.6478, 0.6296, 0.6409, 0.6385]`, median **0.6409 s**.
- **With content-hash reuse (this milestone build):** wall seconds `[0.6045, 0.6138, 0.6072, 0.5995, 0.6130]`, median **0.6072 s** — **~5.3% lower median wall time** on this synthetic duplicate-heavy workload while preserving identical output counts (`binaryCount=256`, `findingCount=64`) and per-path records.
- **Evidence:** `.artifacts/1.6.0-dev/workload-dedupe-baseline.json` and `workload-dedupe-optimized.json`. Unit tests additionally prove one full 24 KB ELF read/parse for three identical embedded nodes and one metadata parse for many duplicates. These are single-host micro-benchmark observations with normal filesystem/scheduler variance, not a general throughput or leak guarantee; non-duplicate workloads see only the bounded entropy sampling overhead (~64 KiB per binary/section sample caps).
