# Performance Measurements

## Workload harness

`tools/WorkloadBenchmark.cpp` builds as headless `firmware_workload`. It generates deterministic valid firmware volumes with 8,192 RAW FFS files in a caller-provided scratch directory, then measures parse, wildcard byte search, bounded raw comparison, structural comparison, SQLite growth, open descriptors and peak RSS (`VmHWM`). `tools/run_workloads.py` runs multiple sizes, validates the JSON schema/result invariants and writes `firmwarescope.workload-results.v1`:

```sh
python3 tools/run_workloads.py --binary build/release/firmware_workload \
  --sizes 32,64,128,256,512 --work-dir /tmp/opencode/workloads-03-final \
  --output /tmp/opencode/workload-results-03-warm.json
python3 tools/run_workloads.py --binary build/release/firmware_workload \
  --sizes 32,128,512 --work-dir build/workload-cold --cold \
  --output /tmp/opencode/workload-results-03-cold.json
```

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
