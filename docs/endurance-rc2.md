# Endurance and Recovery Qualification (1.0.0-rc.2)

## Workload design and method

- `tools/EnduranceWorkload.cpp` (Release `firmware_endurance`) repeatedly executes real application-library workflows on an isolated synthetic demo project/corpus/firmware: two-project switching; project open/edit (add then remove a bounded note/saved search)/close; read-only global search across project+corpus; static UEFI parse of the synthetic demo image plus structural/semantic comparison and periodic HTML preview; investigation case write/delete/search; periodic deterministic report preview; metadata-only case-bundle export and verify (verification history accumulates in the corpus); observation import/dedupe/export/delete; cancellation of an owned `/bin/sleep` child process; periodic metadata-only workspace backup/verify/restore with cleanup; read-only workspace health checks.
- Resource samples every 5 seconds read Linux `/proc/self`/`/proc/self/fd` and workspace bytes: RSS, FDs, threads, child processes, temp bytes. Queue depth is reported 0 because all metadata operations are synchronous; concurrency/cancellation is covered by the separate GUI/Ghidra/QEMU tests.
- Profiles: `quick` 120 s (50 ms default gap), `standard` 1200 s (100 ms default gap), `extended` 3600 s (owner-triggered, not run). `tools/run_qualification_endurance.py` can also run real QEMU/OVMF and real Ghidra acceptance sequentially before and after the metadata workload, using trusted/owner-authored inputs only and cleaning isolated workspaces.
- **Disclosure for the recorded standard run:** the process was launched by the pre-fix runner as `--profile standard --seconds 1200`, which set `intervalMs=0` (back-to-back cycles, maximum-rate continuous workload) instead of the profile's 100 ms default; the runner was then corrected to omit `--seconds` for named profiles. Other qualification builds/tests/reproducibility jobs ran concurrently with part of the 20-minute host run, so wall/cycle timings are single-host observations under that load, not isolated latency benchmarks. Resource/FD/thread/child/cleanup invariants and failure checks are unaffected.
- Limitations: bounded single-host qualification, not a multi-day leak/stability or cross-host guarantee; synthetic metadata operations are not physical-media/power-loss or proprietary-firmware tests; real QEMU/Ghidra phases run sequentially as separate phases, not concurrent load.

## Standard 20-minute profile (recorded)

- **Report timestamp (start):** `2026-12-20T13:36:39.540507+00:00`; profile `standard`; requested 1200 s; actual timed-mode interval `0` ms; completed cycles `265928`; total workload wall `1,200,004.8` ms.
- **Runner/result:** `tools/run_qualification_endurance.py`; workload output `.artifacts/rc2/endurance-standard/metadata-workload-standard.json`; report `.artifacts/rc2/endurance-standard-report.json`; workload `ok=true`, no failure error.

### Resource and recovery invariants

| Metric | Start | End | Peak / sampled |
| --- | ---: | ---: | --- |
| RSS (KiB) | 29,804 | 56,224 | VmHWM 56,428; 5s samples 29,804–44,656 |
| File descriptors | 5 | 5 | peak 5 |
| Threads | 1 | 1 | peak 1 |
| Child processes | 0 | 0 | peak 0 |
| Queue depth max | — | — | 0 (synchronous metadata operations) |
| Temp workspace peak bytes | — | 1,164,893 remaining | 2,960,540 |
| Leftover temp entries | — | 0 | `[]` |
| Base workspace growth | seed 1,164,893 B | final 1,164,893 B | growth 0 B |
| Cancelled import rejection | — | 0.594 ms | rejected=True |
| Backup / verify / restore / health cycles | — | backup 2,660, health 5,319 | — |

RSS/temp note: the 5 s in-loop samples show RSS 29,804 KiB at the first sample to 43,896 KiB at the last sample (last 60 samples range 43,012–44,656 KiB); the higher summary `rssEndKiB`/`rssPeakKiB` values include building and serializing the report JSON (samples + cycle records) after the workload loop. `tempPeakBytes` (2,960,540) is the full backup+restore staging peak; 5 s samples observed up to 1,197,661 B steady workspace bytes and final remaining bytes are 1,164,893 with no leftover backup/restore entries. `baseGrowthBytes=0` means the bounded add/remove edits and temporary observation/case rows left the seeded workspace size unchanged.


5 s sample coverage: 241 samples; first t=49 ms RSS 29,804 KiB temp 1,164,893 B, mid t=600,025 ms RSS 41,136 KiB, last t=1,200,004 ms RSS 43,896 KiB temp 1,164,893 B; FD sample max 5, thread sample max 1, child sample max 0.

### Per-operation latency (ms, median / max)

| Operation | Median | Max | Count |
| --- | ---: | ---: | ---: |
| Cycle wall | 3.568 | 170.796 | 265928 |
| Project open/edit/close or switch | 0.279 | 7.469 | 265928 |
| Global search (read-only project+corpus) | 2.417 | 28.649 | 265928 |
| Case write/delete/search | 0.692 | 67.636 | 265928 |
| Static firmware parse (two images) | 0.054 | 4.144 | 265928 |
| Structural + semantic compare | 0.066 | 4.267 | 265928 |
| Case HTML/Markdown report preview | 0.420 | 4.377 | 26593 |
| Metadata case bundle export + verify | 4.625 | 23.473 | 10638 |
| Observation import/dedupe/export/delete | 0.342 | 7.470 | 26593 |
| Cancel owned `/bin/sleep` process | 26.568 | 33.243 | 2660 |
| Metadata-only backup | 5.253 | 26.084 | 2660 |
| Backup verify | 3.651 | 16.978 | 2660 |
| Transactional restore | 4.215 | 20.564 | 2660 |
| Workspace health inspection | 1.086 | 10.184 | 5319 |

### Sequential real-tool acceptance

| Phase | Result | Wall ms | Details |
| --- | --- | ---: | --- |
| `qemuBefore` | ok=True rc=0 | 14,140.4 | reference 1452 ms; instrumented 1362 ms; timeout cleanup {'state': 'timed_out', 'processCleanedUp': True, 'durationMs': 3340}; campaign regression present=True |
| `ghidraBefore` | ok=True rc=0 | 19,508.5 | firmware_tests `[real]`: All tests passed; report `.artifacts/rc2/endurance-standard/ghidra-standard-before.json` |
| `qemuAfter` | ok=True rc=0 | 19,595.6 | reference 2331 ms; instrumented 2147 ms; timeout cleanup {'state': 'timed_out', 'processCleanedUp': True, 'durationMs': 3434}; campaign regression present=True |
| `ghidraAfter` | ok=True rc=0 | 30,244.9 | firmware_tests `[real]`: All tests passed; report `.artifacts/rc2/endurance-standard/ghidra-standard-after.json` |

---

## Quick paced profile validation (runner default interval)

- **Report timestamp (start):** `2026-12-20T13:57:17.256354+00:00`; profile `quick`; requested 120 s; actual timed-mode interval `50` ms; completed cycles `2103`; total workload wall `120,000.9` ms.
- **Runner/result:** `tools/run_qualification_endurance.py`; workload output `.artifacts/rc2/endurance-quick/metadata-workload-quick.json`; report `.artifacts/rc2/endurance-quick-report.json`; workload `ok=true`, no failure error.

### Resource and recovery invariants

| Metric | Start | End | Peak / sampled |
| --- | ---: | ---: | --- |
| RSS (KiB) | 29,224 | 29,636 | VmHWM 29,636; 5s samples 29,224–29,632 |
| File descriptors | 5 | 5 | peak 5 |
| Threads | 1 | 1 | peak 1 |
| Child processes | 0 | 0 | peak 0 |
| Queue depth max | — | — | 0 (synchronous metadata operations) |
| Temp workspace peak bytes | — | 1,164,893 remaining | 2,960,540 |
| Leftover temp entries | — | 0 | `[]` |
| Base workspace growth | seed 1,164,893 B | final 1,164,893 B | growth 0 B |
| Cancelled import rejection | — | 0.611 ms | rejected=True |
| Backup / verify / restore / health cycles | — | backup 22, health 43 | — |

RSS/temp note: the 5 s in-loop samples show RSS 29,224 KiB at the first sample to 29,632 KiB at the last sample (last 24 samples range 29,224–29,632 KiB); the higher summary `rssEndKiB`/`rssPeakKiB` values include building and serializing the report JSON (samples + cycle records) after the workload loop. `tempPeakBytes` (2,960,540) is the full backup+restore staging peak; 5 s samples observed up to 1,164,893 B steady workspace bytes and final remaining bytes are 1,164,893 with no leftover backup/restore entries. `baseGrowthBytes=0` means the bounded add/remove edits and temporary observation/case rows left the seeded workspace size unchanged.


5 s sample coverage: 24 samples; first t=80 ms RSS 29,224 KiB temp 1,164,893 B, mid t=60,025 ms RSS 29,416 KiB, last t=115,001 ms RSS 29,632 KiB temp 1,164,893 B; FD sample max 5, thread sample max 1, child sample max 0.

### Per-operation latency (ms, median / max)

| Operation | Median | Max | Count |
| --- | ---: | ---: | ---: |
| Cycle wall | 5.383 | 80.343 | 2103 |
| Project open/edit/close or switch | 0.661 | 6.237 | 2103 |
| Global search (read-only project+corpus) | 3.214 | 24.343 | 2103 |
| Case write/delete/search | 0.910 | 14.859 | 2103 |
| Static firmware parse (two images) | 0.206 | 5.225 | 2103 |
| Structural + semantic compare | 0.125 | 5.012 | 2103 |
| Case HTML/Markdown report preview | 0.503 | 2.450 | 211 |
| Metadata case bundle export + verify | 5.148 | 11.854 | 85 |
| Observation import/dedupe/export/delete | 0.397 | 1.375 | 211 |
| Cancel owned `/bin/sleep` process | 26.598 | 26.788 | 22 |
| Metadata-only backup | 6.745 | 10.729 | 22 |
| Backup verify | 4.276 | 7.049 | 22 |
| Transactional restore | 5.254 | 8.321 | 22 |
| Workspace health inspection | 1.281 | 7.100 | 43 |

### Sequential real-tool acceptance

No real-tool phases requested for this profile.

## Verdict

**Passed** for the bounded recorded standard workload and sequential real QEMU/Ghidra acceptance phases: final invariants hold (FD/thread start=end, no child processes, queue depth 0, no leftover temp staging, cancelled import rejected, backup/health cycles >0). Remaining risks and owner gates are unchanged; see `docs/qualification-rc2.md`, `docs/limitations.md` and `docs/release-readiness.md`.
The quick profile validation ran 2103 cycles at `intervalMs=50` and completed with `ok=True`.
