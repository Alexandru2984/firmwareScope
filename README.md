# FirmwareScope 0.5.0

**Native, offline, read-only firmware analysis and reverse-engineering studio** built with C++23, Qt 6, Qt Quick/QML and CMake.

FirmwareScope inspects untrusted firmware and binary images without flashing, patching, executing or uploading them. It combines UEFI/platform structure exploration, ACPICA-backed ACPI/AML namespace analysis with bounded fallback, semantic revision comparison, UEFI security inventory, offline versioned component identification and SPDX/CycloneDX SBOM export, a virtualized hex viewer, static executable inspection, integrity review, an interactive evidence relationship graph, simultaneous multi-project workspaces with cross-project search, complete multi-module Ghidra batch orchestration, a local evidence-grounded AI assistant with expanded reproducible evaluation, deterministic exports and managed user-space tool verification.

> FirmwareScope is under active development. It is not a security certification tool, never verifies vendor signatures and never writes firmware. See [docs/limitations.md](docs/limitations.md) and [docs/security-model.md](docs/security-model.md).

## Supported platforms and packaging

- **Linux**: built and tested with GCC 15.2 and Qt 6.10.2 locally; CI verifies Ubuntu 24.04 with Qt 6.4.2. Linux distribution metadata includes a `.desktop` entry, original SVG icon, install rules, CPack TGZ archive with SHA-256 checksum and a verified relocatable user-space install.
- **AppStream metadata**: optional generator (`tools/generate_appstream_metainfo.py`) requires the user to supply both a project license and metadata license. No license decision, generated metainfo, signing key, publication, `.deb`, AppImage or Flatpak is included by default.
- **Windows / macOS**: not implemented. Core layers use portable abstractions, but only POSIX file mapping/extraction backends exist. No untested portability claims are made.

## Implemented capabilities

| Area | Implemented in 0.5.0 | Honest boundaries |
| --- | --- | --- |
| Binary engine | Immutable user-space snapshots of input files (unlinked private snapshot mapping) isolated from later source replacement/modification/truncation/rename/delete, path drift detection, configurable page-release strategies (`adaptive`/`off`/`aggressive`), checked arithmetic, streaming hashes without full-image copies, cancellation | Snapshot copy adds open latency; SHA-1/MD5 are legacy correlation only; source path drift is reported rather than rewriting the snapshot |
| Format and structure discovery | UEFI FV/FFS/sections, header-inclusive capsules/FMP, vendor capsule embedded FV scan, nested decoded streams, AMD ZLIB GUID decoding, raw FREEFORM payloads, exact RAW section streams, PE32/PE32+/TE/ELF, ACPI tables with optional ACPICA iasl disassembly and bounded namespace/AML fallback metadata, plus derived-stream discovery with logical/physical provenance, Intel flash descriptor/regions, validated Intel microcode, documented AMD common/version-dependent directory parsing with Fletcher32 and raw observations, evidence-based PEI/DXE/SMM/MM module roles | LZMA-F86 and unknown GUID processing remain unsupported; AML is never executed; ACPICA-derived namespace objects are tool interpretations and internal fallback metadata is heuristic; AMD entries are raw observations, not vendor-semantic decoding; microcode scan is bounded to 64 MiB |
| Firmware Explorer | Virtualized lazy tree, filters/search, module roles, original/derived provenance, bookmarks/notes, tree context menu, auto-scroll and keyboard navigation; separate platform structures model | Unsupported/vendor payloads are explicitly marked, never guessed |
| Hex Viewer | Native painted virtualized viewer, wildcard/text/UTF-16 search, highlights, data inspector, copy actions, read-only | No editing |
| Executables / disassembly | Expanded PE/TE/ELF metadata, explicit parseStatus, imports/exports/forwarders/relocations/segments, 1,024 executable discovery cap, Capstone bounded linear disassembly | LIEF 1.0.0 was cross-check only, not bundled; certificate presence is not verification |
| Semantic comparison | Raw byte diff, structural UEFI diff with duplicate GUID pairing, nested/decoded refinement, padding/compression/relocation/executable classifications, semantic layer with added/removed/moved-unchanged/recompressed-equivalent/metadata-only/structural/potential-functional classes, executable metadata/import/export diffs, dependency-expression and AMD directory diffs, ACPI table/payload/method/power comparison, string-set diff, Ghidra function matching, confidence labels, side-by-side hex context, deterministic JSON/HTML/CSV exports, comparison history in projects | Hash/metadata/structure similarity never proves behavioral equivalence; potential functional changes require investigation and are not vulnerability findings |
| ACPICA/AML workspace | Official ACPICA iasl discovery/validation (explicit path, env, managed app-data, PATH), isolated temporary disassembly, bounded ASL parsing into namespace objects/fields/power/security references/cross-references, explicit `acpica-iasl` vs `internal-heuristic` provenance, CLI `acpi` and GUI Fields/ASL/Namespace/References tabs | ASL is untrusted plain text and is never executed; bounded object/reference caps are explicitly marked; no hardware/runtime ACPI evaluation |
| UEFI security inventory | Read-only EFI_SIGNATURE_LIST and minimal DER X.509 metadata parsing, capsule/FMP/executable-certificate/ACPI TPM/security-reference scans, GUI/CLI filters, explicit zero verified/trusted/runtime-verified counters | Metadata presence is not signature verification, trust validation or proof a protection is enabled; no revocation/runtime check |
| Components/SBOM | Offline versioned component reference DB, bounded node/decoded-payload string evidence with provenance, module/section names and executable symbol corroboration, explicit version only from matched evidence, unknown license notices, optional user/advisory DBs, SPDX 2.3 and CycloneDX 1.5 exports with internal validators, CLI `sbom` and GUI page | No invented versions/vendors/CVEs/licenses; advisory matches are version-match indicators only; internal structural validators are not external schema certification; real ASUS 303 only matched AMD/Microsoft vendor references |
| Persistent knowledge layer | SQLite schema v4 migrations, indexed bounded `knowledge` entities, unified search/pagination, analysis history, artifact version history, bounded analysis cache/pruning, reusable profiles, comparison history, backup/restore, evidence navigation, no binary payload storage | Only metadata/search text is indexed; extraction remains bounded; manifests exclude bytes/cache/AI text |
| Projects | Up to 8 simultaneous independent project tabs (separate SQLite stores, document ownership, per-session jobs/status/chat), tab strip, session switching/restoration, cross-project indexed knowledge search, v1→v4 migrations, SHA-256 references/verify/relink, bookmarks/notes/GUID labels/saved searches, export history, opt-in AI history, manifest v2 with v1 import, backup/restore, prune actions | Images are never copied into SQLite; project edits require an open owning session; timeline remains session-local |
| Local AI assistant | Loopback-only Ollama and llama.cpp/OpenAI-compatible clients, model discovery/selection, streaming/non-streaming, deterministic pre-generation evidence retrieval, typed evidence and previews, multi-turn project-scoped history, module/cross-module/revision summary scopes, citation validation/navigation, expanded 15-case `benign-v3` synthetic evaluation covering 0.5 security/component/AML/semantic/derived-stream scopes, with citation/factual/unsupported-assertion/latency metrics and JSON reports, EN/RO prompts | No tools or firmware upload; model output is untrusted; live Ollama `gemma3:4b` measured 14/15 citation, 14/15 factual, 0 unsupported assertions, median 1.47 s; no `llama-server` binary is installed, so its live path remains mock-verified only |
| Optional Ghidra | **Real Ghidra 12.2/JDK 25 headless acceptance (96 assertions)**, complete GUI multi-module batch orchestration (module selection, persistent profiles, concurrency 1–4, pause/resume/cancel/retry, cached/done/failed/unsupported/cancelled states, cache invalidation, project cleanup, searchable history), isolated runtime/project storage, portable installer manifest/registry, policy (10.4+; Java 17/21/25), mapping status and explorers | Ghidra 10.4/11.x paths tested with fake installs only; interactive Ghidra GUI launch not physically verified; GUI batch orchestration and core multi-module batch are verified with fake-headless fixtures; real Ghidra 12.2 acceptance covers single-analysis path, not real multi-module batch |
| ACPI / relationships / dependency graph | Raw/derived ACPI discovery and ACPICA/AML namespace analysis; static DXE/MM dependency expressions; interactive relationship graph with ACPI/AML objects and references, security evidence items/groups, component findings/advisories, Ghidra artifacts, revision/annotation/GUID/import edges, progressive expansion, bounds, search/filter, zoom/pan, accessible list | AML never executed; physical addresses never dereferenced; graph is bounded/truncated explicitly; security/component nodes preserve unverified/heuristic confidence, no vendor identity guessing |
| Analysis / review / reports | Entropy chart, strings, signatures, byte statistics, evidence-based findings, JSON/CSV/HTML/TXT/PDF reports now including deterministic AML namespace/security inventory/component evidence, in-app bounded preview, no-clobber atomic writes; repeatable performance campaign harness with repeats/percentiles, warm/cold, CPU/fault/I/O/heap/residency/FD/DB metrics, real-image read-only benchmark mode | Heuristic findings clearly labeled; not vulnerability certification; cold-cache disk behavior depends on filesystem (project-local ext4 synthetic fixtures measured; vendor images read from `/tmp` tmpfs show no block I/O) |
| Security/safety | Checked bounds/overflow/depth/node/decompression budgets, safe extraction (no symlink/traversal/overwrite), hostiler-input tests, property tests and expanded fuzzing | Official ASUS 303/317 validated locally read-only without committing vendor bytes; structural parity is not authenticity verification |
| Localization | English and Romanian catalog covering current QML `qsTr` plus `trApp`/`trDoc`/`trText`/`trTool`/`trComp`/`trSec`/`trSem`/`trAml`/`tr` and translate calls: **3,201/3,201 messages translated (0 unfinished)**, placeholder/newline validation and untranslated-source regression gate | Much of the catalog is machine-assisted/drafted and lacks native-speaker review; PDF uses built-in Latin-1 fonts |
| UI workspace | Multi-image tabs and multi-project tabs; session timeline; recent/saved knowledge searches; cross-project search panel; filterable bounded job history; report preview; named persisted layout presets; resizable panels; keyboard shortcuts/F1; side-by-side structural/hex and Ghidra pseudocode comparison; accessible controls and empty/error states | Timeline is session-local and excluded from manifests; physical desktop/screen-reader/HiDPI verification remains manual (`docs/accessibility.md`) |
| Distribution diagnostics / tools | `firmwareScope doctor [--json]` with managed-tool scan, relocatable install verification, optional license-gated AppStream metadata, CPack checksum/dependencies/troubleshooting docs, user-space manifest+registry for managed tools with SHA-256 verification and missing/modified/incompatible/unmanaged detection | Licensing/publication remains user-controlled; system packages, sudo and shell startup are never modified |

## Build and test

```sh
cmake --preset debug
cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure

cmake --preset release
cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure

# Diagnostics
./build/release/firmwareScope doctor --json
```

With project-local extracted dependencies: pass `FIRMWARESCOPE_DEPENDENCY_PREFIX`, `CMAKE_PREFIX_PATH` and `QT_ADDITIONAL_PACKAGES_PREFIX_PATH`. Full details are in [docs/building.md](docs/building.md).

## Linux packaging and distribution

```sh
cmake --build --preset release
tools/package_linux.sh build/release /tmp/opencode/firmwareScope-artifacts
# archive and SHA-256 checksum are written under /tmp/opencode/firmwareScope-artifacts
cmake --install build/release --prefix "$HOME/.local"   # no root
```

The archive contains `usr/bin/firmwareScope`, the desktop entry, original SVG icon, README/CHANGELOG/limitations/third-party notices and EDK2 BSD-2-Clause-Patent license text. `packaging/relocatable` CTest installs into a temporary prefix, moves it and runs version/doctor checks.

AppStream metadata is generated only with explicit user licensing choices:

```sh
python3 tools/generate_appstream_metainfo.py \
  --project-license "<SPDX project license>" --metadata-license "<SPDX metadata license>" \
  --version 0.5.0 --output build/org.firmwarescope.FirmwareScope.metainfo.xml
# or configure with -DFIRMWARESCOPE_PROJECT_LICENSE=... -DFIRMWARESCOPE_METADATA_LICENSE=...
```

No license decision, signing key or publication is included. See [packaging/linux/README.md](packaging/linux/README.md).

## Optional Ghidra and portable installation

No system packages or automatic downloads occur. `discoverGhidra` checks explicit directories, `GHIDRA_INSTALL_DIR`, `FIRMWARESCOPE_GHIDRA_DIR`, app-data portable install, common `/opt`/home locations, and validates Ghidra version (`10.4+`) and Java requirements (Ghidra 10.x requires Java 17+, Ghidra 11.x requires Java 21+, Ghidra 12.x requires Java 25+). Optional real-tool setup can use the user-approved helper with an official upstream release URL and SHA-256 digest:

```sh
# Do not run unless you explicitly approve downloading the official Ghidra archive and have its checksum.
python3 tools/install_ghidra_portable.py --approve-download \
  --archive-url "<official GitHub release URL>" --sha256 "<official 64-hex SHA-256>"
```

The helper is never run by CI and never uses sudo. **Real Ghidra 12.2 + Temurin JDK 25 headless acceptance passed locally** on benign compiled ELF and PE fixtures (96 assertions, including decompiler output, mappings, cache hit, self-comparison and app-owned runtime isolation). Ghidra 10.4/11.x remain fake-installation compatibility checks. See [docs/ghidra-integration.md](docs/ghidra-integration.md).

## CLI

```sh
firmwareScope image.bin                 # native GUI
firmwareScope inspect image.bin --json
firmwareScope hash image.bin --json
firmwareScope strings image.bin --json
firmwareScope entropy image.bin --json
firmwareScope validate image.bin --json
firmwareScope acpi image.bin [--iasl PATH] [--no-iasl] [--json]
firmwareScope security image.bin --json
firmwareScope sbom image.bin --format spdx --output sbom.spdx.json
firmwareScope compare old.bin new.bin --structural --format html --output diff.html
firmwareScope report image.bin --format pdf --output report.pdf
firmwareScope doctor --json
```

Exit codes: `0` success; `2` input open/read failure; `3` parsing/analysis failure or unsupported operation; `4` comparison failure; `5` output write failure; `64` usage error; `130` cancelled by signal. CLI never initializes QML or exercises optional AI/Ghidra/network features.

## Architecture summary

- `src/binary`, `src/core`: bounded sources, checked arithmetic, GUID/hash/format detection, runtime diagnostics.
- `src/firmware`: UEFI parser/decompression/dependency expressions, conservative platform structure scanner.
- `src/acpi`, `src/executables`, `src/analysis`, `src/search`, `src/comparison`, `src/graph`: static inspection, ACPICA/AML analysis with internal fallback, search, raw/structural/semantic comparison and bounded evidence relationship graph.
- `src/security`, `src/component`: read-only UEFI security metadata inventory and offline component identification/SBOM export.
- `src/knowledge`, `src/guid`, `src/projects`, `src/extraction`, `src/reporting`: indexed metadata/evidence layer, persistence/migrations, safe extraction, deterministic reports.
- `src/ghidra`, `src/ai`, `src/tools`: optional headless/batch adapter, loopback-only assistant with deterministic retrieval and reproducible evaluation, and managed user-space tool registry/verification.
- `src/app`, `qml/`, `src/cli`: native Qt Quick workspace, painted items/models and headless CLI.

See [docs/architecture.md](docs/architecture.md).

## Verification summary (local, 0.5.0)

- **Catch2/CTest**: **72/72 tests accounted for in Debug and Release** (71 passed + 1 opt-in real-Ghidra gate **Skipped** without env, never claimed as passed; offscreen; includes ACPICA/AML, security inventory, components/SBOM, semantic comparison, multi-project/Ghidra batch GUI workflow, localization gate and packaging). With local `FS_REAL_GHIDRA_DIR`/JDK 25 on Release the real Ghidra 12.2 acceptance passed (**96 assertions**).
- **Sanitizers/TSan/fuzz/format**: ASan+UBSan headless **69 passed + 1 skipped** out of 70 (opt-in real Ghidra gate skipped); local TSan headless excluding only `integration:tst_ai` **68 passed + 1 skipped** out of 69; fuzz smoke **64,300 runs/21 s**, no findings; clang-format 18 clean on **100** C++/header files.
- **GUI**: **12/12 Qt GUI tests passed**, including ACPICA/AML fallback, security inventory zero-verification filtering, component search/SBOM exports, semantic comparison panel, multi-project tabs/cross-project search and fake-headless multi-module Ghidra batch orchestration.
- **Real ASUS 303/317 (local untracked)**: ACPICA iasl 20261217 disassembled **74/74** tables (0 fallback, bounded 12,000 objects/60,000 refs, 819,009 AML bytes); security inventory found 426 items (11 signature lists, 10 DER-parsed X.509 certificates, explicit 0 verified/trusted/runtime); component inventory found 2 external-reference findings (AMD, Microsoft; 0 confirmed/probable, 0 advisory matches); `sbom` produced internally validated SPDX 2.3 (3,680 B) and CycloneDX 1.5 (5,315 B); semantic 303→317 comparison classified 1,178 entries (39 added, 14 removed, 21 recompressed-equivalent, 92 metadata-only, 2 structural, 1,113 potential-functional) with 73/74 ACPI tables modified (+25/-3 methods), 2 AMD changes, all limitations explicit.
- **AI evaluation**: expanded 15-case `benign-v3` synthetic dataset/rubric/report test passed; live local Ollama `gemma3:4b` measured **14/15 citation-correct, 14/15 factual-consistent, 0 unsupported assertions, median 1.47 s** (local report `/tmp/opencode/ai-eval-ollama-05-v4.json`, not committed). `llama-server` remains absent and live-unverified.
- **Performance**: repeated warm synthetic campaign (32/64/128/256/512 MiB, 3 repeats + warmup): peak RSS **32.0–32.2 MiB**, parse median 26–31 ms, search 15–231 ms, raw compare 5–86 ms, structural compare 480–7,080 ms, FDs 5→5, DB growth 225,280 B. Real ASUS 303 read-only: hash 129 ms, parse 233 ms, ACPI 73 ms, exec 1 ms, total 451 ms, peak RSS **96.8 MiB**, 809 files/74 tables/599 executables.
- **Localization**: **3,201/3,201 Romanian messages completed (0 unfinished)** with placeholder/newline checks and an untranslated-source regression gate scanning QML and all C++ translation helpers; translations are machine-assisted/drafted and need native-speaker review.
- **Packaging/reproducibility**: reproducible Release A/B hashes `firmwareScope d47c3380...cf2ff`, `firmware_workload 989acf79...038d9`; CPack `FirmwareScope-0.5.0-Linux-x86_64.tar.gz` built and checked locally (archive size/SHA-256 recorded in `docs/checkpoint.md` and `packaging/linux/README.md`), extracted binary reports `FirmwareScope 0.5.0` and `doctor --json` ok/schema 4. **Remote CI run [50371016439](https://github.com/Alexandru2984/firmwareScope/actions/runs/50371016439)** on code commit `fc9b383` completed **success on all six jobs** (hygiene, Debug CTest/CLI smoke, Release CTest + 32–512 MiB workload campaign + reproducible check, sanitizers, TSan excluding only `integration:tst_ai`, 20 s fuzz smoke).

## Known limitations and blockers

- Real Ghidra 12.2/JDK 25 headless single-analysis acceptance is verified (96 assertions); Ghidra 10.4/11.x paths were compatibility-tested with fake installs only. The new multi-module GUI batch orchestration and core batch workflow are verified with fake-headless fixtures (including pause/cancel/cache/selection/history GUI test), not with a real Ghidra multi-module run; interactive Ghidra GUI launch/physical desktop remains unverified.
- Real ASUS 303/317 images were validated read-only from official downloads (kept local/untracked). Component findings for real ASUS 303 are limited to AMD/Microsoft reference matches only (no confirmed/probable components or advisory matches); nested/vendor-specific payloads and compressed content outside scanned bounds remain parser boundaries. Security inventory metadata is unverified by cryptography/trust/runtime and is never claimed as active protection.
- ACPICA `iasl` is an optional externally supplied tool (discovered/validated, never installed/downloaded); internal AML fallback is heuristic namespace-candidate metadata only. No AML/ASL is executed, no physical ACPI addresses are dereferenced, and vendor ACPI runtime behavior is not verified.
- No `llama-server`: llama.cpp paths remain mock-verified only; portable llama-server download/model reuse was not implemented. Local Ollama evaluation is a small synthetic regression measurement, not a quality guarantee.
- Romanian catalog includes machine-assisted/drafted translations and lacks native-speaker review. Physical desktop screen-reader/HiDPI/dialog testing remains a manual checklist in [docs/accessibility.md](docs/accessibility.md).
- Vendor images in `/tmp` tmpfs cannot demonstrate storage cold-I/O; cold measurements are meaningful only for project-local synthetic fixtures. No system cache clearing, swap changes, raw devices, GPU wake, sudo or host package changes were performed.
- 0.5.0 remote CI status must be checked after the commit/push; no CI result is claimed yet.

See [docs/limitations.md](docs/limitations.md), [docs/implementation-report.md](docs/implementation-report.md), [docs/checkpoint.md](docs/checkpoint.md).

## Third-party provenance

See [docs/third-party-components.md](docs/third-party-components.md). No proprietary firmware, vendor code, credentials or extracted vendor modules are committed.
