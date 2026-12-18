# Optional Ghidra Integration

## 0.6.0 real multi-module headless batch acceptance

Local opt-in real-tool verification now covers a two-module batch with distinct compiled benign ELF fixtures (`benign_ghidra_sample` and `benign_ghidra_second`) against official Ghidra 12.2 + Temurin JDK 25:

- `tests/integration/test_workflows.cpp` adds `[integration][ghidra][real]` multi-module batch test: two modules analyzed through `runGhidraBatch` with concurrency 2 and isolated app-owned data/runtime directories; both finished `done` with source hash verified, matching program SHA-256, expected decompiled functions (`driver_init`/`helper_add`, `second_init`/`second_helper`) and constants, distinct isolated projects, then a second batch reused both validated cache entries (`cached=2`, identical cache keys/program hashes/function counts).
- Measured locally: two real headless modules completed in **5,485 ms** (153 total assertions across both real tests); cached second run passed all cache invariants. Test remains opt-in/skip-explicit when `FS_REAL_GHIDRA_DIR`/JDK is unavailable; no vendor or Ghidra binaries are committed.
- Scope boundary: headless multi-module batch is real-Ghidra verified; interactive Ghidra GUI launch and older 10.4/11.x real execution remain unverified/fake-installation checks only.


## 0.5.0 multi-module batch GUI orchestration

- `AppController` now exposes full multi-module Ghidra batch orchestration: per-executable selection (`ghidraBatchModel` checkboxes/states), persistent profiles stored locally in settings (`saveGhidraBatchProfile`/`applyGhidraBatchProfile`/`removeGhidraBatchProfile`), bounded concurrency 1–4, timeouts/analysis parameters and cache toggle, run selected modules, pause/resume/cancel/retry-failed, per-item cached/done/failed/unsupported/cancelled states, cache invalidation for selected modules/all app-owned cache, isolated project listing/removal, and searchable in-session batch history (`ghidraBatchHistoryModel`) plus project `analysis-history` records when bound to a project.
- The Ghidra page adds the batch panel with module list/selection/state, controls, profile editor, history search and project cleanup; relationship graph artifacts are added as `ghidra-artifact` nodes with payload/project/cache provenance and tool-interpretation confidence, and duplicate payload re-imports replace the prior entry instead of accumulating.
- Verification: core `runGhidraBatch` fake-headless integration covers bounded concurrency, cache hits/bypass/invalidation, unsupported formats and pause/cancel; new GUI test `ghidraBatchGuiWorkflow` runs a fake-headless multi-module batch end-to-end, verifies imported functions/history/search/cleanup; real Ghidra 12.2 + JDK 25 acceptance (single-analysis path) still passes 96 assertions. Real multi-module batch execution against real Ghidra 12.2 was not performed and is not claimed.


Status: adapter, cache, mapping, UI and **real Ghidra 12.2 headless acceptance** implemented/verified
(official Ghidra 12.2 archive with Temurin JDK 25; 96 assertions against benign compiled ELF and PE
fixtures). Earlier 10.4/11.x policy paths remain compatibility-tested with fake installations only.
Source: `src/ghidra/Ghidra.{h,cpp}`, `resources/ghidra/FirmwareScopeExport.java`,
`tools/install_ghidra_portable.py`, `qml/pages/GhidraPage.qml`.

## Discovery and compatibility

`discoverGhidra(explicitDir)` validates only the explicit directory when supplied (never silently falls back). Otherwise it checks: `GHIDRA_INSTALL_DIR`, `FIRMWARESCOPE_GHIDRA_DIR`, app-data portable `<AppData>/ghidra/install`, `/opt/ghidra`, `/usr/share/ghidra`, `~/ghidra`, `~/opt/ghidra`, `~/.local/share/ghidra`, `~/.local/opt/ghidra`, plus versioned `ghidra*`/`Ghidra*` directories under `/opt`, `~/Applications` and `~/.local/share`.

A candidate is usable only when:
- `support/analyzeHeadless` is an executable regular file;
- `java` is discovered from `FIRMWARESCOPE_JAVA_HOME`, `JAVA_HOME`, app-data portable
  `<AppData>/jdk/bin/java`, then `PATH`; `java -version` must succeed;
- `Ghidra/application.properties` provides a parseable `application.version`;
- release is **Ghidra 10.4 or newer**;
- Java runtime satisfies the release policy: Ghidra 10.x → Java 17+; Ghidra 11.x → Java 21+;
  **Ghidra 12.x → Java 25+** (Ghidra 12.2 requires JDK 25).

Errors identify the first invalid candidate (missing directory/launcher, non-executable launcher,
unknown version, old version, incompatible Java). No Java runtime is installed or modified by
FirmwareScope. Every headless run sets child `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`,
`XDG_DATA_HOME`, `TMPDIR` and `JAVA_TOOL_OPTIONS=-Djava.io.tmpdir=...` to app-owned
`<AppData>/ghidra/runtime/{home,config,cache,data,tmp}` directories; real acceptance verified no
user-home Ghidra writes. A portable JDK extracted under `<AppData>/jdk` is auto-discovered.

Verified real environment (2026-12-18, local outside repository):
- Ghidra 12.2 official ZIP SHA-256 `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67`
  (Apache-2.0), extracted at `/tmp/opencode/ghidra-12.2/ghidra_12.2_PUBLIC`;
- Temurin JDK 25 archive SHA-256 `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0`,
  extracted at `/tmp/opencode/jdk-25/jdk-25.0.5.1+2`.
Real API compatibility fixes found by actual execution: Ghidra 12.2 removed
`Program.getEntryPoint()` (fallback to `entry` symbol then external entry points preferring
`_start`/`entry`/`entrypoint`/`entry_point`); `CodeBlock` exposes `getMinAddress()`/`getMaxAddress()`;
symbol lookup at an address uses reflection-safe symbol-name enumeration; self-comparison
disambiguates identical entry+name with exact exported function content (e.g. duplicate
`__stack_chk_fail` thunk/stub).

## Portable user-space setup (explicit approval)

FirmwareScope never downloads automatically. `tools/install_ghidra_portable.py` supports:
- Offline archive: `--archive <official.zip> --sha256 <digest> --prefix <dir>`;
- Explicit network approval: `--approve-download --archive-url <official HTTPS GitHub release URL> --sha256 <digest>`.

The helper requires a 64-hex SHA-256, accepts only HTTPS hosts `github.com`, `objects.githubusercontent.com` or `release-assets.githubusercontent.com`, has a 1 GiB download bound, rejects absolute/`..`/symlink archive entries, extracts into a temporary directory, requires one recognizable distribution (`support/analyzeHeadless` + `Ghidra/application.properties`), sets launcher executable bit, refuses to overwrite an existing target, uses no sudo and never executes archive content. Default target is `~/.local/share/FirmwareScope/FirmwareScope/ghidra/install` (matches app-data discovery). The helper is never run by CI. `tools/test_ghidra_portable.py` verifies offline install, wrong checksum, traversal rejection, overwrite refusal and no-download-without-approval using synthetic archives.

## Isolated headless project workflow

On explicit user action ("Analyze selected executable with Ghidra"):

1. Selected executable must be a validated PE32/PE32+/ELF32/ELF64 payload ≤64 MiB. TE headless import is rejected with a clear message; Capstone remains available.
2. Analysis ID includes UTC timestamp, payload SHA-256 prefix and UUID prefix; directories are created under `<AppData>/ghidra/projects/<id>` and `<AppData>/ghidra/payloads/<id>`.
3. The packaged trusted script `FirmwareScopeExport.java` is copied to `<AppData>/ghidra/scripts/`. Imported project scripts are never executed.
4. Only selected payload bytes are written to the isolated payload directory (`O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW`, 0600).
5. `support/analyzeHeadless` runs with explicit argument list (no shell): `projectDir projectName -import payload -scriptPath scriptsDir -postScript FirmwareScopeExport.java export.json -analysisTimeoutPerFile N -max-cpu 1`. Default process timeout 5 min (1 s–1 h), cancellation polling, bounded stdout/stderr (128 KiB tail) and analysis log. Timeout/cancel kills the process; a pre-cancelled request creates no project and starts no process.
6. Expected export `ghidra-export.json` (≤64 MiB) is validated against schema `firmwarescope.ghidra.export.v1` and generator `FirmwareScopeExport.java` if present. Missing export after exit 0 is a failure with the log path retained.
7. Optional `program.sha256` must match selected payload digest or import aborts; absence is a warning that payload identity relies on adapter context.

## Analysis cache

Completed analyses cache under `<AppData>/ghidra/cache/<key>/` (`export.json`, `metadata.json`). Key = SHA-256 of payload SHA-256 + Ghidra version + analysis parameters + analysis timeout + packaged script SHA-256. Writes use atomic `QSaveFile`; reads reject symlink/missing/non-regular/oversized files, mismatched cache key/payload hash/Ghidra version/schema, and invalid export JSON. Cache hit parses through the normal validator, marks `cacheHit=true`, adds an explicit cache warning/source note, bypasses process launch and retains cached project launch only when its isolated directory still exists under the app-owned projects root. Cache write failure appends a warning without failing the analysis.

## Project management

`listGhidraProjects(baseDataDir)` lists up to 500 application-owned isolated projects (rejects unsafe/symlink root, skips symlink entries) with project name/path, payload path, export/log paths, existence flags and modified timestamp. `removeGhidraProject(baseDataDir, projectName)` validates a safe name, canonicalizes project path under the projects root, refuses symlinks/escape and removes only the isolated project and matching payload sibling. No global cleanup or system paths.

## Imported result model and mapping

`GhidraAnalysisResult` carries install/script/java/version, project/payload/log/export paths, duration, stdout/stderr tails, program name/language/compiler/executable format/image base/entry point/program SHA-256+MD5, source-hash verification flag, sections, functions (parameters, instructions with bytes, basic blocks/successors, callers/callees, xrefs, constants, labels, decompiler text, flags), symbols and data types. Counts/strings/decompiler sizes are bounded; truncation is flagged.

Address mapping uses validated executable section tables (`ExecutableInfo::mapRva`/`mapVa`):
- `mapped`: section raw-backed offset (header range also maps);
- `virtual-tail`: virtual-only bytes without file backing;
- `ambiguous`: overlapping sections map to different file offsets (no offset chosen);
- `unmapped`: outside validated file-backed ranges/no image base/below base.

Each function carries `offsetMapping`/`offsetMappingNote`; UI shows status and only enables "Function bytes" when mapped. Function details include raw/derived mapping context (payload SHA, module GUID, physical/logical offsets), exported values and interpretation note. Imported tool results are explicitly labelled interpretations, not deterministic parser facts.

## UI and knowledge integration

- Ghidra page: installation/compatibility status, analysis status/cancel via Jobs dock, function filter (`ghidraFunctionsProxy`), imported symbol explorer/filter (`ghidraSymbolsProxy`), analysis selector, pseudocode/instructions/relations tabs, mapping status, "Function bytes" → synchronized hex at payload+file offset, "Executable node" → firmware tree selection, copy pseudocode, explain with assistant, launch isolated project GUI (`ghidraRun <projectDir> <projectName>`) on explicit action.
- Completed analyses can be indexed into project knowledge (`function`/`symbol`/`xref` entities with proxy navigation), and are optionally included in revision comparison.

## Trusted export script

`resources/ghidra/FirmwareScopeExport.java` extends `GhidraScript`, exports bounded structured JSON (functions/decompiler/instructions/blocks/callers/callees/refs/constants/labels/symbols/data types/sections/program metadata via reflection-compatible optional accessors). Decompiled text ≤256 KiB/function, 5,000 functions/instructions, 2,000 blocks, 500 refs, 1,000 xrefs, 20,000 symbols, 5,000 types, 512 sections. It writes UTF-8 JSON only to the output path argument; no shell/network/patching logic. The script compiled and ran inside real Ghidra 12.2 headless on benign compiled ELF (`benign_ghidra_sample`) and MinGW PE fixtures, producing validated exports, decompiled `driver_init`/`helper_add`/`main`, constants, parameters, references, cache hits and self-comparison.

## Tests and blockers

- Tests: explicit validation and no fallback; missing/non-executable launcher; old Ghidra rejection; Java-requirement rejection/acceptance (10.x→17, 11.x→21, 12.x→25); fake success + provenance/hash validation/mismatch/foreign generator; malformed/oversized fields; exit code failure; exit-0 missing export; cancellation/pre-cancel no project; 1 s timeout termination; TE rejection; cache hit/miss/tamper; project listing/removal/traversal; ambiguous mapping status; function comparison classes; local TSan lifecycle pass; **real Ghidra 12.2 opt-in acceptance (`[integration][ghidra][real]`, 96 assertions)**. Run locally:
  `JAVA_HOME=/tmp/opencode/jdk-25/jdk-25.0.5.1+2 PATH="$JAVA_HOME/bin:$PATH" FS_REAL_GHIDRA_DIR=/tmp/opencode/ghidra-12.2/ghidra_12.2_PUBLIC ./build/work/tests/firmware_tests "[real]"`.
- Real-tool gaps: actual Ghidra 10.4/11.x compilation/execution (policy verified with fake installations only), interactive GUI project launch, and vendor firmware Ghidra decompilation remain unverified. Real Ghidra 12.2 execution does not imply all versions/releases are tested.

## 0.4.0 additions: batch workflow, cache invalidation, managed registry and gated real-test CTest

- **Explicit batch API** (`runGhidraBatch(request, token, pauseGate, progress)` in `src/ghidra/Ghidra.cpp`):
  - bounded to at most 512 explicit module items; profile clamps concurrency 1–4, timeout 1 s–1 h and analysis timeout 5–3600 s; at least one worker thread, no unbounded queue;
  - per-item outcome state is explicitly `cached`, `done`, `failed`, `cancelled` or `unsupported` with reason; unsupported covers empty payload, >64 MiB bound, non-validated executable or TE/non-PE/ELF format;
  - profile identity (`name`, `analysisParameters`, timeout, script hash) changes the cache key; optional pause gate pauses between module scheduling/cancel checks; cancellation marks unfinished modules `cancelled` and retains completed results;
  - tests (fake headless script) cover done/cached/unsupported, profile cache-key change, `invalidateGhidraCache` (validates 64-hex payload hash, removes matching cache entries only inside app-owned cache root without symlink escape), `clearGhidraCache`, pause/resume and cancellation; batch oversized request rejected before launch.
  - No shell is used; each worker invokes the existing isolated `runGhidraHeadless` request with copied payload and app-owned project/runtime paths.
- **Cache invalidation is separate from projects**: invalidation checks metadata payload hash/version/parameters and removes only application-owned `ghidra/cache/<64-hex-key>` directories; it does not touch projects, payloads, source firmware or unrelated files.
- **Managed tool registry** (`src/tools/ToolManager.{h,cpp}`, Settings “Managed User-Space Tools”, `doctor --json managedTools`):
  - managed root defaults to `<QStandardPaths::AppDataLocation>/tools` (user-space; no system paths/sudo/package manager/shell startup/network); portable Ghidra installer now defaults to `.../tools/ghidra` and writes `.firmwarescope-tool.json` with schema, id, version, source, provenance, archive SHA-256, install time and SHA-256 for key recorded files (`Ghidra/application.properties`, `support/analyzeHeadless`, `ghidraRun`);
  - installer updates sibling `registry.json` atomically preserving existing valid entries and refuses unsafe/symlinked registry or existing target; self-test verifies marker/registry checksums and preservation (offline synthetic archives);
  - C++ scan validates manifest schema/safe relative paths/regular non-symlink files ≤16 MiB, recorded SHA-256 values, symlink-safe roots and registry; for `ghidra` runs existing offline `discoverGhidra` compatibility and detects version mismatch; statuses `ok`, `missing`, `modified`, `incompatible` and `unmanaged` (directories without a manifest are reported and left untouched). Registry preserves missing entries so moved/deleted installations remain explicit; registry atomic write is bounded and refuses symlink.
  - `firmwareScope doctor --json` reports `managedToolsRoot`, `managedToolsRegistry`, `managedToolsRegistryOk`, `managedToolsError` and managed entries read-only.
- **Real Ghidra CTest gating**: the Catch2 `[real]` acceptance is excluded from default Catch2 discovery and exposed as `integration:real_ghidra_acceptance` via `tools/run_real_ghidra_acceptance.py` with `SKIP_RETURN_CODE=77`. Without real Ghidra/JDK configuration CTest reports **Skipped** (not Passed, not verified); with `FS_REAL_GHIDRA_DIR` and compatible Java it runs the real acceptance. The wrapper exits non-zero on failure.
- **Unverified gaps**: full multi-module batch UI/job integration and live llama-server are not claimed; Ghidra 10.4/11.x real releases and interactive GUI remain unverified as before. Batch API correctness is verified with fake headless fixtures; real Ghidra 12.2 remains verified separately via the opt-in acceptance.
