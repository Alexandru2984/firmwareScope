# FirmwareScope 0.7.0

**Native, offline, read-only firmware analysis and comparative forensics research studio** built with C++23, Qt 6, Qt Quick/QML and CMake.

FirmwareScope inspects hostile firmware and binary images without flashing, patching, mounting, executing or uploading them. 0.7.0 extends the verified 0.6.0 UEFI/ACPI/AML/security/component/AI/Ghidra baseline with a persistent metadata-only multi-firmware corpus, content-addressed artifact indexing, executable and function similarity, component lineage/genealogy, filesystem and SBOM evolution, source-to-binary provenance, research queries, a typed knowledge graph, reproducible investigation dossiers, a new QML Research workspace and corpus-level AI evaluation.

> FirmwareScope is not a security certification tool. It never flashes hardware, accesses raw devices/`/dev/mem`, executes imported content or silently overwrites files. See [docs/limitations.md](docs/limitations.md) and [docs/security-model.md](docs/security-model.md).

## 0.7.0 implemented capabilities

| Area | Implemented in 0.7.0 | Honest boundaries |
| --- | --- | --- |
| Persistent research corpus | `corpus.sqlite` (`firmwarescope.research-corpus.v1`, schema v1) in an explicit corpus directory; content-addressed artifact metadata plus occurrences, symbols, strings, components, packages, certificates, provenance links and explicit user metadata; verify/rebuild/remove/integrity and paginated structured queries; project stores remain schema v4 | Metadata/evidence only — never firmware bytes, streams or extracted files; source images are never modified/deleted; OCR-like/user metadata is never guessed; over-limit runs stored `partial`/truncated with limitations |
| Executable & function similarity | Inverted-index candidate retrieval with explicit evidence levels (`exact_content`, `exact_normalized_content`, `structural_similarity`, `metadata_similarity`, `imported_function_similarity`, `partial_match_evidence`, `inconclusive`); bounded ELF/PE/TE symbol parsing, Capstone disassembly normalized instruction/structure features, constants/strings/callees, exact/normalized/plausible/ambiguous/only-old/only-new function matching (including imported Ghidra results) | Static metadata/instruction-shape heuristics only; matching content/strings/symbols/instructions never proves behavioral equivalence, common source revision, vulnerability or ancestry; cross-architecture function comparison is metadata-only |
| Component lineage / genealogy | Release-date-ordered timeline (or explicit `import_order_observation_only`), component histories (first/last seen, state/confidence/evidence/conflicts), explicit user `explicit_parent` vs heuristic `shared_content_candidate` (`inferredAncestry=false`), family-relative added/removed candidates | Shared-content relations and version labels never imply chronology or ancestry; referenced-only/single/ambiguous observations stay explicit; caps on evidence and component appearances |
| Filesystem & SBOM evolution | `fs-diff` path/content/metadata/symlink/hardlink/library/package comparison, bounded text diffs, repackaging-only detection; `sbom-diff` component/package/version/evidence/conflict/dependency-metadata evolution | Only parsed embedded filesystems within parser limits; text diffs are inert data; SBOM deltas compare indexed metadata and never infer undeclared dependencies or vulnerability |
| Source-to-binary provenance | Explicit local `firmwarescope.source-references.v1` file (8 MiB bound); seven evidence classes from explicit package metadata and exact registered reproducible binary hashes through probable/weak external-reference/conflicting/insufficient evidence; basename/name matching excludes parser-generated UEFI labels | No repository/build/download; metadata-less shared strings/symbols/names are weak evidence only; only exact registered reproducible binary hash establishes that binary build association |
| Research queries / knowledge graph | Named query dispatcher; deterministic typed graph (`firmwarescope.research-graph.v1`) of firmware/revisions/containers/filesystems/executables/functions/components/sources/certificates/ACPI/findings/artifacts with provenance/evidence classes, focus/depth/type filters and truncation flags | Graph edges are observed/heuristic/tool-derived with explicit provenance; bounded nodes/edges/children; no runtime execution/order claims |
| Reproducible research dossiers | `firmwarescope.research-dossier.v1` inside `firmwarescope.investigation-bundle.v1` (`bundleKind: research-dossier`): firmware refs, classified evidence/findings/contradictions, comparison payloads, notes, limitations, unresolved questions; validation/tamper checks, Markdown rendering, safe no-clobber write; `bundle inspect`/`dossier inspect` | Metadata/evidence only, no firmware bytes; validation proves structural consistency, not authenticity; 32 MiB file/field/count bounds and truncation flags |
| Research GUI workspace | New QML *Research* page + `ResearchController` tabs Search, Similarity, Lineage, Files & SBOM, Provenance, Knowledge Graph (native `RelationshipGraphView`), Dossier; background `research` jobs with cancellation/stale-result rejection; open firmware in existing workspace | Covered by offscreen GUI tests/QML warning gate; physical desktop/accessibility/HiDPI review remains manual |
| Local AI evaluation | Separate `corpus-v1` dataset (12 corpus/abstention/limitation cases) plus preserved `benign-v4` (23 cases); explicit evidence `citation`, citation-copy and limitation-preservation prompts EN/RO; negation-aware forbidden-assertion audit; corpus/abstention/missed-fact metrics in report | Deterministic phrase/citation rubric, not semantic entailment; small synthetic regression measurement only; `llama-server` remains absent/mock-only; model output untrusted |
| Existing 0.6.0 capabilities | Preserved UEFI/ACPI/AML/embedded formats/safe extraction/crypto/executable comparison/dependencies/components/SBOM/bundles/multi-project/Ghidra batch, schema v4 projects, localization and packaging | See historical docs and [docs/limitations.md](docs/limitations.md) |
| Localization | Romanian catalog expanded to **4,761 messages complete (0 unfinished)** including new research helper contexts and QML strings; placeholder/newline/source-coverage gate passes; `.qm` compiled | Machine-assisted/drafted translations require native-speaker review |

## Build and test

```sh
cmake --preset debug
cmake --build --preset debug
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure

cmake --preset release
cmake --build --preset release
QT_QPA_PLATFORM=offscreen ctest --preset release --output-on-failure

./build/release/firmwareScope doctor --json
```

Dependencies: Qt 6.4+ (Core/Gui/Sql/Network, plus Widgets/Qml/Quick/Concurrent for GUI), Capstone, liblzma, zlib, zstd and OpenSSL 3 `libcrypto` development files (Ubuntu: `libcapstone-dev liblzma-dev zlib1g-dev libzstd-dev libssl-dev`). A project-local dependency prefix can be passed with `FIRMWARESCOPE_DEPENDENCY_PREFIX`, `CMAKE_PREFIX_PATH` and `QT_ADDITIONAL_PACKAGES_PREFIX_PATH`; see [docs/building.md](docs/building.md).

## CLI

```sh
firmwareScope image.bin                         # native GUI
firmwareScope inspect image.bin --json
firmwareScope hash|strings|entropy|validate image.bin --json
firmwareScope acpi image.bin [--iasl PATH] [--no-iasl] [--json]
firmwareScope security image.bin --json
firmwareScope sbom image.bin --format spdx|cyclonedx|json --output FILE
firmwareScope formats image.bin --json
firmwareScope embedded image.bin --json [--max-nodes N] [--max-depth N]
firmwareScope embedded-analyze image.bin --json [--max-nodes N]
firmwareScope embedded-components image.bin --format json|spdx|cyclonedx --output FILE
firmwareScope extract-embedded image.bin --output PARENT_DIR --json
firmwareScope component-diff old.bin new.bin [--embedded] --json
firmwareScope compare-exec executableA executableB [--json|--format html] --output FILE
firmwareScope deps image.bin --json
firmwareScope verify cert|pkcs7|image PATH [--trust-anchor FILE]... [--content FILE] --json
firmwareScope bundle export image.bin --output FILE [--trust-anchor FILE]... --json
firmwareScope bundle inspect bundle.json --json
firmwareScope compare old.bin new.bin --structural --format html --output diff.html
firmwareScope report image.bin --format pdf --output report.pdf

# 0.7.0 research workbench
firmwareScope corpus create DIR --json
firmwareScope corpus add DIR IMAGE --label LABEL [--manufacturer M] [--family F] [--model M] \
    [--version-label V] [--release-date DATE] [--json]
firmwareScope corpus query DIR --mode artifacts|components|symbols|strings|firmwares [--json]
firmwareScope corpus summary|verify|rebuild|integrity DIR [--json]
firmwareScope research query DIR QUERY_KIND VALUE --json
firmwareScope similar DIR (--target SHA | --pairs) --json
firmwareScope function-compare OLD_EXEC NEW_EXEC --json
firmwareScope lineage DIR --json
firmwareScope fs-diff OLD_IMAGE NEW_IMAGE --json
firmwareScope sbom-diff DIR OLD_SHA NEW_SHA --json
firmwareScope source-match DIR --references REFS.json --json
firmwareScope graph DIR [--focus ID] [--depth N] [--limit N] --json
firmwareScope dossier export --corpus DIR --firmware SHA --output FILE [--include-lineage] --json
firmwareScope dossier inspect FILE --json

firmwareScope doctor --json
```

Exit codes: `0` success; `2` input open/read failure; `3` parsing/analysis failure or unsupported operation; `4` comparison failure; `5` output write failure; `64` usage error; `130` cancelled by signal.

## Linux packaging

```sh
cmake --build --preset release
tools/package_linux.sh build/release /tmp/opencode/firmwareScope-artifacts
cmake --install build/release --prefix "$HOME/.local"   # no root
```

CPack emits a TGZ archive plus SHA-256 checksum; the archive contains `usr/bin/firmwareScope`, desktop entry, original SVG icon, README/CHANGELOG/limitations/third-party notices and EDK2 license text. AppStream metadata is generated only after explicit user-supplied project and metadata SPDX license identifiers. No license choice, signing key or publication is included. See [packaging/linux/README.md](packaging/linux/README.md).

## Architecture

- `src/binary`, `src/core`: bounded read-only byte sources, checked arithmetic, GUID/hash/diagnostics/format detection.
- `src/formats`: embedded format probing, container/filesystem parsers, safe extraction and embedded Linux analysis.
- `src/firmware`, `src/acpi`, `src/executables`: UEFI parser/decompression/dependency analysis/structure scanner, ACPICA/AML analysis, PE/TE/ELF inspection and ELF metadata.
- `src/analysis`, `src/search`, `src/comparison`, `src/graph`: entropy/strings/signatures/statistics/findings, search, raw/structural/semantic/executable comparison and bounded relationship graph.
- `src/security`, `src/component`: read-only UEFI security inventory, OpenSSL cryptographic verification, offline UEFI/embedded component provenance and SBOMs.
- `src/research`: persistent corpus index, executable/function similarity, component lineage, filesystem/SBOM evolution, source provenance, research queries, knowledge graph and dossiers (core parsing/analysis independent of the GUI).
- `src/projects`, `src/knowledge`, `src/guid`, `src/extraction`, `src/reporting`: SQLite project schema v4, knowledge index, GUID labels, safe extraction, deterministic reports and investigation bundles.
- `src/ghidra`, `src/ai`, `src/tools`: optional Ghidra adapter/batch, loopback-only AI client/retrieval/evaluation, managed user-space tools.
- `src/app`, `qml/`, `src/cli`: native Qt Quick workspace, models/painted items and shared headless CLI library.

See [docs/architecture.md](docs/architecture.md), [docs/research-workbench.md](docs/research-workbench.md), [docs/embedded-formats.md](docs/embedded-formats.md), [docs/cryptographic-verification.md](docs/cryptographic-verification.md), [docs/investigation-bundles.md](docs/investigation-bundles.md) and [docs/testing.md](docs/testing.md).

## Verification summary (local, 0.7.0)

- **Debug/Release CTest**: **109 passed + 1 skipped of 110** in both configurations (skipped = opt-in real-Ghidra CTest wrapper without env); standalone Catch2 suite **104 test cases / 7,607 assertions**; Qt GUI offscreen tests include new `researchCorpusWorkflow`; full QA/performance results are recorded in `docs/checkpoint.md`, `docs/testing.md` and `docs/performance.md`.
- **Real multi-module Ghidra 12.2 + JDK 25**: `[real]` 2 test cases / 153 assertions passed; two-module batch 2 modules in 6,497 ms (cached repeat previously 2 hits).
- **Real local corpus (untracked under `/tmp/opencode/vendor`, never committed)**: 4 firmwares (ASUS G614FM 303/317, NETGEAR RAX40, OpenWrt 23.05.5 rootfs) indexed into an 81.6 MB metadata-only corpus with 11,437 occurrences / 7,946 unique artifacts / 1,270 shared artifacts / 18,652 symbols / 72,673 strings; no firmware bytes stored. Similarity gave 50 `exact_content` pairs; lineage 22 component histories and 2 heuristic shared-content relations; SBOM/filesystem evolution and source provenance produced measured results documented in `docs/research-workbench.md`.
- **AI evaluation (live loopback Ollama `gemma3:4b`, local reports only)**: `benign-v4` 23 cases — 23/23 citation-correct, 19/23 factual-consistent, 0 unsupported assertions, 0 empty, median 1,668 ms; `corpus-v1` 12 cases — 12/12 citation-correct, 8/12 factual-consistent, 0 unsupported assertions, 0 empty, 2 abstention cases (0 fully matched deterministic abstention rubric), median 1,466 ms. Small synthetic regression measurements, not a quality guarantee; gaps recorded honestly.
- **Reproducibility/packaging/CI**: Release A/B hashes `firmwareScope a5d378fb…86fb6`, `firmware_workload 1a1a4fc3…4a5de` (identical); CPack `FirmwareScope-0.7.0-Linux-x86_64.tar.gz` 5,453,722 bytes SHA-256 `996b34ea…92ce6`, extracted `FirmwareScope 0.7.0`/`doctor --json` ok/schema 4/app+parser 0.7.0. **Remote CI run [50413224896](https://github.com/Alexandru2984/firmwareScope/actions/runs/50413224896) on commit `8745e69` passed all six jobs**; details in [docs/checkpoint.md](docs/checkpoint.md).

## Known limitations

- Corpus/research similarity, lineage, provenance and evolution evidence is static metadata/heuristic evidence; it never proves behavioral equivalence, source revision, ancestry, vulnerability or malicious intent. See [docs/research-workbench.md](docs/research-workbench.md).
- Embedded formats: unsupported decoders (BZip2/LZ4), UBIFS semantic reconstruction, ext encrypted/inline/bigalloc contents, vendor-specific container layouts and Authenticode SPC image-digest verification are explicitly unsupported and never guessed. See [docs/embedded-formats.md](docs/embedded-formats.md).
- Cryptographic trust: no system CA store, network revocation, runtime Secure Boot/TPM status, revocation/timestamp validation; PE Authenticode content binding stays unsupported. See [docs/cryptographic-verification.md](docs/cryptographic-verification.md).
- Local AI: deterministic phrase/citation rubric is not semantic entailment; live Ollama evaluation is a small regression measurement with known misses; `llama-server` live path remains unverified.
- Real Ghidra 10.4/11.x and interactive GUI launch remain unverified; real multi-module batch is verified only on Ghidra 12.2/JDK 25.
- Romanian catalog translations are machine-assisted/drafted and need native-speaker review; physical screen-reader/HiDPI/manual desktop acceptance remains manual.
- Vendor inputs remain untracked under `/tmp/opencode/vendor`; storage cold-I/O on tmpfs vendor files is not measurable. No sudo, system package changes, raw devices, `/dev/mem`, flashing or firmware execution were performed.

See [docs/limitations.md](docs/limitations.md), [docs/implementation-report.md](docs/implementation-report.md), [docs/checkpoint.md](docs/checkpoint.md), [docs/testing.md](docs/testing.md), [docs/performance.md](docs/performance.md) and [docs/third-party-components.md](docs/third-party-components.md).
