# Performance Measurements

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
