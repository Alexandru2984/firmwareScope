# Performance Measurements

## Automated repeatable synthetic workload harness (single run, Release)

`tools/WorkloadBenchmark.cpp` (built as headless target `firmware_workload`) generates deterministic valid firmware volumes with 8,192 RAW FFS files in a caller-supplied scratch directory, then performs in-process parse, wildcard byte search, bounded raw comparison, structural comparison, and SQLite project growth measurements. `tools/run_workloads.py` runs it for each requested size, validates the JSON result and emits `firmwarescope.workload-results.v1`:

```sh
python3 tools/run_workloads.py --binary build/release/firmware_workload --sizes 32,64,128 --work-dir /tmp/opencode/workloads --output /tmp/opencode/workload-results.json
```

Measured 2026-12-18, GCC 15.2 Release, Qt 6.10.2, single run per size:

| Size | Parse | Raw compare (1 byte changed) | Structural compare (8,192 files) | Byte search | Peak RSS | Open FDs | SQLite growth |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 MiB | 8 ms | 2 ms | 434 ms | 15 ms | 120.1 MiB | 5 -> 5 | 143,360 B |
| 64 MiB | 7 ms | 5 ms | 843 ms | 28 ms | 216.1 MiB | 5 -> 5 | 143,360 B |
| 128 MiB | 10 ms | 11 ms | 1,653 ms | 56 ms | 408.1 MiB | 5 -> 5 | 143,360 B |

Notes: parse timing covers metadata/tree parsing (payloads are not hashed during parse); structural comparison hashes/compares all files. Peak RSS includes both mapped input files and parsed nodes; SQLite growth was identical across sizes for a temporary project seeded with 200 bookmarks, notes, GUID labels, saved searches and export records (4,096 B before -> 147,456 B after; 200 records in each table). No open descriptor growth occurred.

GUI event-loop responsiveness measured in `tst_gui::concurrentWorkloadAndResponsiveness` (offscreen, 32 MiB deterministic raw image, 5 ms QTimer ticker): Release build load 163 ms with max event-loop gap 9 ms; four concurrent background jobs (strings, entropy, signatures, statistics) 224 ms with max event-loop gap 51 ms. Debug build on the same test: load 314 ms/gap 9 ms; concurrent jobs 529 ms/gap 91 ms. This is a regression signal, not frame-time instrumentation on a physical display.

## Earlier process-level measurements (indicative, 16–256 MiB)

## Method

Single-run wall-clock and maximum resident set size measured with `/usr/bin/time -f '%e s %M KB'` using the local **Release** binary (`build/release/firmwareScope`, built with `-O3`/LTO defaults of CMake Release, GCC 15.2, Qt 6.10.2) on the development machine (32 logical CPUs, 30 GiB RAM, NVMe filesystem). Outputs were redirected to `/dev/null`; timings include process startup, file mapping, analysis and JSON serialization. RSS includes memory-mapped file pages touched during hashing/scanning, so it is not purely heap usage. These are indicative measurements, not a controlled benchmark suite.

Synthetic inputs `/tmp/opencode/perf{16,64,256}.bin` are synthetic UEFI firmware volumes containing 4,096-byte RAW FFS files (4,095 / 16,383 / 65,535 files) plus valid block maps/checksums; `perf64b.bin` is a copy of `perf64.bin` with one byte changed in file #100. The files are temporary, outside the repository, and not committed.

## Results

| Operation | Input | Wall time | Max RSS | Notes |
| --- | --- | ---: | ---: | --- |
| `inspect --json` | 16 MiB FV (4,095 files) | 0.18 s | 71 MB | Parse + tree JSON (output capped at 5,000 nodes) |
| `inspect --json` | 64 MiB FV (16,383 files) | 0.53 s | 130 MB | |
| `inspect --json` | 256 MiB FV (65,535 files) | 1.90 s | 355 MB | Parsed nodes ≈ 65k+; memory dominated by node tree and mmap pages |
| `hash` | 64 MiB | 0.69 s | 101 MB | Streaming SHA-256+SHA-1+MD5 (~97 MB/s combined) |
| `hash` | 256 MiB | 2.70 s | 298 MB | ~99 MB/s combined; RSS tracks mapped pages |
| `validate --json` | 64 MiB FV | 1.30 s | 114 MB | Hash + parse + ACPI scan + executable discovery + review |
| `entropy --json` (4096 B windows) | 64 MiB | 0.52 s | 116 MB | 16,384 windows |
| `strings --json --max-results 20000` | 64 MiB FV | 0.84 s | 315 MB | Synthetic payloads produce large repeated candidate strings; JSON object overhead dominates |
| `strings --json --max-results 20000` | 256 MiB FV | 2.08 s | 497 MB | Bounded by 20,000 results × 1,024 characters (reduced from earlier 50,000 × 2,048 defaults after observing 1.2 GB RSS) |
| `compare --json` | 64 MiB vs 64 MiB, one changed byte | 0.88 s | 169 MB | Hash-free raw byte compare with resynchronization |

## Observed fixes from measurements

- The initial string extraction defaults (50,000 results, 2,048 characters) produced ~1.2 GB RSS on the 64 MiB synthetic all-long-strings workload. Defaults were reduced to 20,000 results / 1,024 characters and the GUI table cap to 20,000 records; the 256 MiB run then stayed under 0.5 GB RSS.

## Not measured / limitations

- Cold vs warm page cache, multiple filesystems and physical-display frame timing were not measured; the automated harness covers 32/64/128 MiB on the local filesystem with one deterministic volume shape.
- Large complete decompression streams and malicious ratio attacks are covered by unit tests and limits, not throughput benchmarks.
- Real vendor firmware revision 303/317 (ASUS ROG Strix G16 G614FM) comparisons were not available and were not performed.

Reproduce with any firmware/binary file or the workload harness:

```sh
python3 tools/run_workloads.py --binary build/release/firmware_workload --sizes 32,64,128
/usr/bin/time -f '%e s %M KB' ./build/release/firmwareScope inspect FILE --json > /dev/null
/usr/bin/time -f '%e s %M KB' ./build/release/firmwareScope validate FILE --json > /dev/null
```
