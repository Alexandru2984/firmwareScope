# Performance Measurements

## Workload harness

`tools/WorkloadBenchmark.cpp` builds as headless `firmware_workload`. It generates deterministic valid firmware volumes with 8,192 RAW FFS files in a caller-provided scratch directory, then measures parse, wildcard byte search, bounded raw comparison, structural comparison, SQLite growth, open descriptors and peak RSS (`VmHWM`). `tools/run_workloads.py` runs multiple sizes, validates the JSON schema/result invariants and writes `firmwarescope.workload-results.v1`:

```sh
python3 tools/run_workloads.py --binary build/release/firmware_workload \
  --sizes 32,64,128,256,512 --work-dir /tmp/opencode/workloads-02-final \
  --output /tmp/opencode/workload-results-02-final.json
```

Measured 2026-12-18, GCC 15.2 Release, Qt 6.10.2, single run per size, final code:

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

## Remaining memory model and limits

RSS grows approximately linearly with **2× input size + ~28 MiB runtime/mapping baseline** because structural comparison keeps both read-only mapped images resident (mmap pages touched by hashing/compare count in RSS). This is page-backed mapped data, not heap copies. Further reduction would require evicting mapped pages (`madvise`) or a windowed/chunked `ByteSource` redesign with cache invalidation across callers; the current implementation avoids duplicate buffers while maintaining stable `Bytes` spans for callers. 512 MiB is within tested local budget; larger images remain bounded by caps/decompression budgets and host resources.

## GUI responsiveness

`tst_gui::concurrentWorkloadAndResponsiveness` (offscreen, 32 MiB deterministic raw image, 5 ms QTimer ticker):

- Release: load 157 ms with max event-loop gap **7 ms**; four concurrent background jobs (strings, entropy, signatures, statistics) 225 ms with max gap **60 ms**.
- Debug: load ~319 ms with max gap **9 ms**; four concurrent background jobs ~561 ms with max gap **51 ms**.

This is a regression signal for event-loop blocking, not physical-display frame timing.

## Earlier process-level measurements (0.1.0, indicative)

Single-run wall-clock/RSS measurements with `/usr/bin/time -f '%e s %M KB'` on synthetic UEFI volumes (4,095/16,383/65,535 files) remain historical context: `inspect` 16/64/256 MiB 0.18/0.53/1.90 s and 71/130/355 MB; `hash` 64/256 MiB 0.69/2.70 s and 101/298 MB; `validate` 64 MiB 1.30 s/114 MB; entropy 64 MiB 0.52 s/116 MB; strings 64/256 MiB 0.84/2.08 s and 315/497 MB; raw compare 64 MiB 0.88 s/169 MB. Those runs documented the earlier string-result default reduction from 50,000×2,048 to 20,000×1,024.

## Not measured / limitations

- Cold vs warm page cache, multiple filesystems, physical-display frame timing and other GPU/desktop environments were not measured.
- Throughput benchmarks for large complete decompression streams and malicious-ratio attacks are not included; those paths are covered by bounded correctness/limit tests and fuzzing.
- Real ASUS ROG Strix G16 G614FM BIOS revision 303/317 data was unavailable (none downloaded), so no real-vendor performance or comparison claims are made.
- Single-run measurements have normal OS/filesystem variance; use `tools/run_workloads.py` for repeatable local regression comparisons.
