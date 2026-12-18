# Implementation Report — FirmwareScope 0.1.0

Date: 2026-12-18 (UTC). Application version `0.1.0`; UEFI parser version `0.1.0`; project schema version 2.
Baseline: `5c1d1804c45f6853d0d9059cfaa266ecdd042903`. Follow-up engineering milestones are recorded in
`docs/checkpoint.md`; this report summarizes all verified work and honest remaining blockers.

## Current verification status

- **Verified code commit**: `b092a7d21e44d681a61062d0f4702ded1ba3263b` on `main` (the documentation-only follow-up commit updates CI references/checkpoint).
- **CI workflow**: six jobs — `hygiene` (whitespace/conflict markers/no tabs/clang-format 18),
  `linux-debug` (Ubuntu 24.04 Qt 6.4.2 build, CTest 36 tests, CLI smoke, report no-overwrite),
  `linux-release` (build, CTest, 32/64/128 MiB workloads, reproducible Release comparison),
  `sanitizers` (ASan+UBSan headless tests), `tsan` (headless subset excluding networking and Ghidra
  fork/QProcess tests), `fuzz-smoke` (Clang libFuzzer build + 20 s smoke with 9-seed generated corpus).
- **Actual CI result**: [run 50303461592](https://github.com/Alexandru2984/firmwareScope/actions/runs/50303461592)
  completed **success** — all six jobs passed (hygiene 29 s, linux-debug 1 m 45 s, sanitizers 1 m 33 s,
  linux-release 3 m 9 s including workloads and reproducible-build check, fuzz-smoke 1 m 11 s, tsan 1 m 2 s);
  only annotation is GitHub's Node.js 20 deprecation notice for `actions/checkout@v4`. Earlier expanded run
  `50302155590` passed five jobs and exposed the Ghidra feature-test fork/QProcess TSan runtime CHECK; the
  workflow exclusion was corrected and verified by the successful run above. A prior YAML quoting error in
  run `50301992243` was also corrected.
- **Real Ghidra unavailable**: no compatible Ghidra installation exists on this host; only fake headless
  lifecycle/provenance contract tests pass. Real script compilation/API compatibility remains unverified.
- **Real vendor firmware unavailable**: no legally supplied ASUS ROG Strix G16 G614FM BIOS 303/317 images
  were provided and none were downloaded. All fixtures/workloads are benign synthetic data.
- **No project license selected**: do not redistribute binaries until the user chooses one and third-party
  notices (Qt LGPL obligations, EDK2 BSD-2-Clause-Patent, Capstone, liblzma, Catch2) are finalized.

## Milestone implementations and evidence

### 1. Ghidra adapter hardening
- Explicit configured installation directory now validates only that directory (no silent fallback);
  missing/non-executable launcher and unusable Java states return explicit errors.
- Export schema remains `firmwarescope.ghidra.export.v1`; optional generator identity is checked; optional
  `program.sha256` must match the selected payload SHA-256 or import is rejected; missing hash warns that
  identity relies on adapter context. Program entry point, memory sections (name/start/end/flags), MD5 and
  SHA-256 are exported via reflection-safe script helpers and imported with validated file-offset mapping.
- Bounded timeout minimum lowered/tested at 1 s; timeout kills process and logs; pre-cancelled request creates
  no directories; empty payload/TE rejection; malformed/oversized fields/sections are bounded and reported.
- Files: `src/ghidra/Ghidra.{h,cpp}`, `resources/ghidra/FirmwareScopeExport.java`,
  `tests/integration/test_workflows.cpp`, `docs/ghidra-integration.md`.

### 2. Audited UEFI standard and Tiano decompression
- `src/firmware/UefiDecompress.{h,cpp}` adapts EDK2 `BaseUefiDecompressLib` (BSD-2-Clause-Patent, upstream
  commit `6f73fbea977818342dd3992aa443f867957ad1c4`; license/readme in `third_party/edk2/`).
- Supports UEFI standard (version 1) and Tiano (version 2) bitstreams with bounded bit reader, checked
  Huffman table construction/traversal/back-reference checks, input/output/ratio/time limits, cancellation
  polling and zero-padding tolerance with non-zero trailing rejection.
- Parser decodes type-1 compressed sections (validating declared vs stream output size) and Tiano GUID
  sections (`A31280AD-481E-41B6-95E8-127F4C984779`), parsing nested sections on derived `ByteSource`s with
  original-physical anchors/provenance. Failures retain raw bytes and mark invalid/unsupported.
- Known-answer vectors generated with EDK2 BaseTools EfiCompress/TianoCompress (568-byte nested sections,
  128-byte streams) decode byte-exactly; tests cover truncation, corrupt bitstream, trailing zeros/non-zero
  bytes, input/output/ratio limits, cancellation, declared-length mismatch, parser budget and short Tiano
  data. Fuzz harness exercises both decoders.
- FMP capsule item offsets must be strictly increasing; invalid/duplicate entries warn and skip.

### 3. Static executable metadata and LIEF evaluation
- `ExecutableInfo::parseStatus` separates `unrecognized`, `malformed`, `unsupported` and `valid`.
- PE: linker version, COFF/DLL characteristics with observation labels, subsystem raw value, timestamp,
  baseOfCode/alignments/sizes/checksum (`checksumVerified=false` in reports), import hints, export forwarder
  targets, relocation block/entry counts and type histogram, debug entries, certificate table presence and
  strengthened alignment/machine/bounds warnings.
- UEFI TE: adjusted section mapping, entry-point backing warning, relocation/debug metadata.
- ELF32/64: OS ABI/flags/type, program-header segments, bounded relocation-section entry/type summaries,
  symbol tables, file-backed mapping, truncation/error states.
- Fixtures include PE relocation/debug directories and an ELF64 with PT_LOAD plus `.rela.text`.
- Optional pinned LIEF evaluation: `import lief`/pkg-config/apt package absent locally; upstream tag
  `0.16.4` exists (`10f74acf...`). LIEF was not downloaded or integrated; rationale and future opt-in
  cross-check plan documented in `docs/executable-analysis.md`.

### 4. Semantic comparison and reproducible exports
- Duplicate firmware-volume GUIDs pair exact content hashes first, then deterministic order.
- Sections are compared recursively through decoded/nested children with depth and stable tree keys.
- Classifications/flags: `padding` (`paddingOnly`, verified headers/checksum exceptions/section ranges and
  changed gap bytes), `compression` (`compressionOnly`, raw bytes differ but decoded SHA-256 identical),
  `relocation` (`relocationMetadataChanged`, explicit statement that relocation-only equivalence is not
  claimed), `executable`, `content`, `metadata`, `layout`, `moved`, `added`, `removed`.
- JSON (`firmwarescope.structural-comparison.v1`, methodology v2), CSV and HTML exports are deterministic
  (no wall-clock timestamp) and include category/flags/stable keys/hashes/offsets; identical inputs produce
  byte-identical exports.
- Compare page/inspector actions reveal exact A/B tree nodes and show A/B hex bytes (decoded source for
  derived nodes) with active-document switching guarded by AI busy state.
- Tests cover padding-only, LZMA compression-only (different presets same decoded), nested decoded content,
  PE relocation metadata, duplicate FV reordering, duplicate FV content-first pairing and export determinism.

### 5. Local AI workflows and grounded citations
- Editable `aiTimeoutMs` (1,000–600,000 ms, persisted, default 180,000) exposed via `AppController`,
  Settings QML, assistant status; existing context budget/max tokens/temperature/streaming/model/provider
  settings remain editable.
- Model listing now surfaces HTTP status, redirect refusal and invalid JSON errors distinctly.
- Cancelled/timed-out/errored requests return any already-streamed partial content as untrusted partial text;
  AppController preserves it and validates any citations present.
- Evidence bundles carry `artifact_sha256` per evidence object; context panel shows artifact label/SHA-256
  prefix; EN/RO system prompts require SHA/offset grounding, `[ev:<id>]` citations, separating observed facts
  from interpretations/hypotheses, and treating tool/decompiler output as untrusted.
- Tests: `tst_ai` 8 passed + 1 opt-in skip (live loopback Ollama `gemma3:4b` run passed: 8 completion
  tokens in 6,341 ms); integration context/injection/citation tests updated; GUI timeout setting test passes.

### 6. UX, localization, accessibility and export history
- Regenerated Romanian catalog with Qt `lupdate`; all 1,471 messages translated (0 unfinished), placeholders
  and newline structure validated by `tools/check_localization.py` (CTest `localization:catalog`); `.qm`
  rebuilt with `lrelease` (1,471 finished). Translations are local-model-assisted with terminology cleanup,
  not fully native-speaker reviewed.
- Tree auto-scroll via `FirmwareTreeModel::currentVisibleRow` + `ListView.positionViewAtIndex`; tree
  Up/Down/Left/Right keyboard navigation; workspace list keyboard navigation; `TechButton` tab focus,
  Enter/Space activation and Accessible roles/names; tree delegate/list accessibility metadata.
- Native dialog helper creates `QFileDialog` instances with initial paths, overwrite confirmation and
  transient parent set to the active QML window when available (all 13 static `nullptr` dialog calls replaced).
- High-DPI pass-through scale rounding in `main.cpp`; minimum window 1024×680; offscreen GUI tests pass at
  scale 1.0 and 1.5.
- Manifest exports now record an export-history entry (empty image SHA rendered as `-`); Reports page notes
  reports, comparison exports, dependency graphs and manifests are recorded.
- Job dock shows numeric progress percent and state-aware bar/message colors.

### 7. Reliability, performance, sanitizers, fuzzing, formatting, reproducibility
- `tools/WorkloadBenchmark.cpp` (`firmware_workload`) deterministically generates valid 32/64/128 MiB FVs
  with 8,192 RAW FFS files and measures in-process parse, wildcard search, raw compare, structural compare,
  peak RSS, open descriptors and SQLite project growth. `tools/run_workloads.py` orchestrates sizes and
  validates JSON schema. Release results: parse 8/7/10 ms; raw compare 2/5/11 ms; structural compare
  434/843/1653 ms; search 15/28/56 ms; peak RSS 120.1/216.1/408.1 MiB; FDs 5→5; SQLite growth 143,360 B
  for 200 records per type (4,096→147,456 B).
- GUI responsiveness test (Release, offscreen, 32 MiB): load 163 ms/max event-loop gap 9 ms; four concurrent
  analysis jobs 224 ms/max gap 51 ms. Debug: 314 ms/9 ms and 529 ms/91 ms.
- New tests: malformed/truncated/garbage project DBs, mid-write extraction cancellation through a slow
  source with temp cleanup, failed atomic report publication leaving no temp files, manifest export-history
  recording, concurrent GUI jobs/responsiveness. Existing cancellation coverage extends parse/search/
  decompression/entropy/strings/signatures/compare/AI/Ghidra/extraction.
- ASan+UBSan headless (GCC 15.2): 35/35 passed. TSan headless: 33/33 passed excluding `integration:tst_ai`
  (external `libglib-2.0` eventfd race under Qt networking) and Ghidra lifecycle (fork/QProcess TSan runtime
  CHECK in Ubuntu 24.04 CI); both exclusions documented, and normal Debug/Release runs include both tests.
- Local fuzz: Clang 21 plus project-local extracted compiler-rt built `fuzz_firmware`; 9 seeds from
  `tools/make_fuzz_corpus.py`; bounded run completed 60,124 executions in 16 s without findings.
- clang-format: `.clang-format` added; all 65 C++/header files formatted with clang-format 18.1 and
  `--dry-run --Werror` clean (also verified output with 21); CI hygiene enforces it.
- Reproducible builds: `FIRMWARESCOPE_REPRODUCIBLE_BUILD` path-prefix maps + `--build-id=sha1`;
  `tools/check_reproducible_builds.sh` produced byte-identical Release `firmwareScope` (`ec331612...` GUI
  build) and `firmware_workload` (`7f894678...`) across two build directories with `SOURCE_DATE_EPOCH=0`.
  CI's release job runs this check with GUI OFF and compares CLI binary + workload tool.

### 8. Linux distribution metadata and acceptance docs
- `packaging/linux/org.firmwarescope.FirmwareScope.desktop` validated with `desktop-file-validate` (single
  main category Development; launches `firmwareScope %f`, icon id matches installed icon).
- Original `packaging/linux/icons/hicolor/scalable/apps/org.firmwarescope.FirmwareScope.svg` (shapes/paths
  only, no third-party assets/fonts); valid XML, rendered with `rsvg-convert` to 256×256 RGBA PNG.
- CMake GNUInstallDirs install rules: binary, desktop entry, icon, README/CHANGELOG/limitations/
  third-party-components and EDK2 license notice. CPack TGZ configured with SHA-256 checksum
  (`CPACK_PACKAGE_CHECKSUM`); `tools/package_linux.sh` produces archive + verifies checksum.
- Local package verification: CPack produced `FirmwareScope-0.1.0-Linux-x86_64.tar.gz` and `.sha256`;
  `sha256sum -c` passed; extracted package binary printed `FirmwareScope 0.1.0`; offscreen launch ran 3 s
  with zero output; desktop entry and icon validated from extracted tree.
- AppStream metainfo intentionally omitted: AppStream requires a metadata/project license declaration and no
  project license decision has been made. No `.deb`/AppImage/Flatpak, signing keys, publication or root
  installer included.
- `packaging/linux/README.md` documents dependencies, optional tools (Java/Ghidra, Ollama/llama.cpp, Clang,
  clang-format, desktop validation tools), packaging/install commands and an 8-step manual desktop
  acceptance checklist (explicitly not automated on the user's desktop).
- `tools/check_packaging.py` validates metadata/icon in CTest `packaging:metadata`.

## Final local test results

- Catch2: **32 test cases / 2,297 assertions passed** (Debug and Release).
- Qt Test GUI: **11 test functions passed** (Release/Debug offscreen; also `QT_SCALE_FACTOR=1.5`).
- Qt Test AI/network: **8 passed, 1 optional skipped**; `FS_LIVE_OLLAMA=1`: **9 passed** (6,341 ms).
- CTest Debug and Release: **36/36 passed** (32 Catch2 + GUI + AI + localization + packaging).
- CTest ASan/UBSan headless: **35/35 passed**.
- CTest TSan headless subset: **33/33 passed** (exclusions documented above).
- Local fuzz: **60,124 runs in 16 s**, zero findings.
- Known failing tests: none in executed local suites. Skipped: optional live AI test unless enabled.

## Security limitations and honest remaining debt

- Offline/read-only by design: no flashing, SPI, `/dev/mem`, raw devices, NVRAM/boot changes, kernel
  modules, privilege escalation, execution of analyzed code or host package installation.
- Firmware-derived data, model output and Ghidra output are untrusted data/interpretations; signature and
  certificate trust are never verified; high entropy is not proof of encryption; heuristics are labelled.
- Real Ghidra execution/script API compatibility remains unverified (Ghidra absent).
- Real vendor BIOS validation (ASUS 303/317) remains blocked on user-supplied images; no unauthorized
  firmware download occurred.
- `llama-server` is mock-verified only; real live test used local Ollama `gemma3:4b`.
- LIEF is evaluated but not integrated; native bounded PE/TE/ELF parsers remain default.
- No AppStream metadata, `.deb`/AppImage/Flatpak, signing/publication, project license, Windows/macOS port,
  manual physical-desktop dialog/scaling/screen-reader verification, or full native-speaker review of
  machine-assisted Romanian translations.
