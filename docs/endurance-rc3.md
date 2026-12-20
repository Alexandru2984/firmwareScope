# Paced 20-Minute Endurance and Resource Qualification (1.0.0-rc.3)

Status: passed locally on Release (11300 cycles in 1,200,059 ms, paced 100 ms; real QEMU/OVMF and Ghidra phases before/after passed).

## Method

- Release `build/release/firmware_endurance --profile standard --seconds 1200` driven by
  `tools/run_qualification_endurance.py` with sequential real QEMU/OVMF and Ghidra acceptance
  before/after the metadata workload.
- Standard profile pacing is **100 ms per cycle** (runner applies the named-profile default; no
  0 ms-interval repeat of the rc.2 `--seconds` path).
- Synthetic metadata workload: project/corpus open-close, static parse and semantic comparison of
  a synthetic firmware pair, global search/case write-delete-search, case report preview, signed
  redacted metadata bundle export+verify, observation import/dedupe/export/delete, owned child
  process cancellation, metadata-only backup/verify/restore, health checks and pre-cancelled import
  rejection; every 5 s samples RSS, FDs, threads, children, queue depth and temp storage.
- Optional real phases: `tools/run_real_qemu_acceptance.py` with trusted system OVMF and
  owner-authored MinGW lab apps; `./tests/firmware_tests [real]` with real Ghidra 12.2/JDK 25.
- Single-host bounded qualification, not a multi-day/cross-host or physical storage/media failure
  guarantee. Other local docs/packaging verification jobs ran during part of the timed workload;
  resource invariants are process-local/sampled and cycle timings are host-load-dependent.

## Results

- **Cycles/wall:** **11,300** completed cycles in **1,200,059 ms** (profile standard 100 ms pacing;
  median cycle 5.334 ms, p90 6.853 ms), **240** five-second samples.
- **Resources:** RSS **29,384 KiB start → 30,396 KiB peak/end** (sample min/max same); FDs
  **5→5** peak 5; threads **1→1** peak 1; children **0→0**; queue depth max **0**; base workspace
  growth **0 B**; temp workspace peak **2,960,540 B**, final **1,164,893 B**, leftover temp
  entries **[]**.
- **Operations:** **113** backup/verify/restore cycles (median 6.18/4.45/5.10 ms), **226** health
  checks (1.26 ms median), pre-cancelled import rejected in **0.981 ms**. Medians: open/close
  0.64 ms, static parse 0.32 ms, semantic compare 0.25 ms, global search 3.14 ms, case
  write/delete/search 0.87 ms, case report preview 0.65 ms, bundle export+verify 5.67 ms,
  observation import/dedupe/export/delete 0.66 ms, child cancellation 26.71 ms.
- **Real QEMU/OVMF phases:** before: reference 2,623 ms, instrumented 2,490 ms, campaign
  2 executed + 1 cache/1 configuration +1 semantic/0 regression/0 failed, timeout cleanup
  3,264 ms; after: reference 1,249 ms, instrumented 1,273 ms, same campaign, timeout cleanup
  3,316 ms. Both `processCleanedUp=true`, ok=true.
- **Real Ghidra 12.2/JDK 25 phases:** before/after `[real]` **2 cases / 153 assertions** each
  (batch 5,270 / 5,173 ms; wall 19,491 / 22,381 ms).
- **Honest note:** other local docs/packaging/verification jobs ran during part of the 20-minute
  timed workload; this is a bounded paced single-host run, not a high-load throughput or multi-day
  guarantee. Raw `.artifacts/rc3/endurance-standard-report.json`, `metadata-workload-standard.json`
  and `endurance-standard/qemu-*.json`.

## Honest limitations

- The metadata workload runs in one process with paced sleeps; it is not concurrent load or a
  throughput/latency benchmark.
- RSS sampling includes allocator/cache warm-up; report peak/end may include final JSON report
  serialization. Final invariants require FDs/threads/children return to starts, zero leftover temp
  entries, temp/file cleanup, and backup/restore/health cycles plus cancelled import rejection.
- Real QEMU/Ghidra phases run sequentially before/after, not concurrently; they use only
  trusted/owner-authored tools/inputs and local read-only state.
- Physical desktop/USB/power-loss/security-certification behavior is not tested here.
