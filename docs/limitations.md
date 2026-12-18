# Known Limitations and Non-Goals

## Firmware/platform parsing

- **UEFI compression**: standard (type 1) and Tiano-compatible GUID-defined (version 2) sections decode with a bounded audited EDK2-derived decoder; input/output/ratio/time/cancellation limits and non-zero trailing data rejection apply. LZMA GUID sections use liblzma. LZMA-F86 (`D42AE6BD-...`) and unknown GUID processing remain recognized but **not decoded**; unsupported/corrupt streams retain raw bytes and are marked unsupported/invalid, never labelled decoded.
- **Structure scanner**: Intel flash descriptor regions are decoded conservatively from documented signature/FLREG fields and clamped/marked unsupported when bounds are inconsistent. Intel microcode validation requires header version 1, 1024-aligned total size, bounded fields and 32-bit zero-sum checksum; scanning is bounded to the first 64 MiB and 256 entries. AMD PSP `$PSP`/`$PS2` recognition is conservative/probable; vendor entry types are reported as raw fields and not interpreted. Unknown vendor structures are not guessed.
- **Module roles** are derived only from FFS file-type values (PEI/DXE/SMM/MM/combined); no role is inferred from names, UI strings or payload similarity.
- Section-bearing files: only known section-bearing FFS file types (0x02–0x0F) are parsed for sections; RAW/PAD/vendor/unknown file types expose a raw payload. Parser checks volume/file/section boundaries and common checksums, not every vendor extension, alignment quirk or PI feature. Capsule vendor layouts are not interpreted. ACPI embedded discovery is conservative; AML is never decoded/executed and physical RSDT/XSDT/RSDP addresses are never dereferenced.
- **Executables**: PE/TE/ELF metadata/imports/exports/relocations/segments are bounded summaries; malformed tables are flagged; certificates/signatures/trust chains are never verified; PE checksum is exported with `checksumVerified=false`-style wording, not validated. TE import/export directories are not assumed. Executables >64 MiB skip executable parsing. ELF symbol classification is basic. LIEF is evaluated but not integrated. Address-to-file mapping may be unavailable, virtual-tail-only or ambiguous; ambiguous mappings are never guessed.
- Disassembly is bounded linear Capstone disassembly, not recursive-descent control-flow/function recovery and not execution. Raw string extraction is heuristic.

## Comparison

- Raw comparison resynchronizes only within the configured lookahead (64 KiB default); blocks with no in-lookahead match are reported as replaced. Segment storage is capped (total count retained). Incompletely different data can be represented as large replaced blocks.
- Structural comparison covers parsed UEFI volumes/files/direct sections and recursively matched nested/decoded sections; unsupported compressed payloads are compared as raw bytes, not structures. ACPI/executables are compared only when inside described sections. Duplicate GUIDs pair deterministically; content-identical moves are `probable`, not certain. Padding-only/compression-only/relocation-metadata/executable/content/metadata classification is explicit, but **matching hashes/relocation metadata never establishes semantic equivalence**.
- String-set comparison is set membership over bounded heuristic extraction; it does not prove intent/behavior. Ghidra function matching beyond unique symbol identity is heuristic (`normalized-sequence`, `approximate`, `ambiguous`); decompiled text is tool interpretation, not verified source. Revision report JSON/HTML do not establish security conclusions.
- Real ASUS ROG Strix G16 G614FM 303/317 comparison remains unperformed; no vendor firmware was supplied or downloaded.

## Persistent knowledge layer

- Indexes bounded metadata/search text and navigation targets, never binary payloads. Default cap 6000 entities/image; strings ≤2000, findings ≤500, executables ≤128, Ghidra functions ≤1500/analysis (capped by global limit), symbols ≤3000, xrefs ≤2000. Truncation is flagged; older entities are not automatically pruned except through replacement/upsert or explicit image-scoped clear.
- Search uses SQLite `LIKE` on indexed searchable text (not FTS/tokenizer/ranking); bounded pagination 100 rows/UI page (API up to 500). Search text is case-insensitive for ASCII via SQLite defaults, not locale-aware segmentation.
- Knowledge navigation works only for images currently open; offline project entities show an explicit open/relink warning. Analysis history stores bounded metadata only.

## Local AI assistant

- Loopback-only endpoints (`localhost`, `127.0.0.0/8`, `::1`), no credentials/query/fragment, proxies disabled, redirects refused. No remote providers/cloud inference. One chat request at a time. Token counts are estimates (4 chars/token + exact JSON budget), not tokenizer-exact.
- Requires user-installed local server/model; no server/model management/download. `llama.cpp` paths are mock-verified only; local Ollama `gemma3:4b` passed basic and semantic opt-in live checks.
- Context is bounded selected evidence, not whole images; deterministic lexical retrieval ranks prepared candidate sections before serialization. Model output remains unverified, can be wrong despite citation validation; no tools/shell/network execution is provided. Persistence is opt-in and project-scoped; manifests do not export AI history. Reasoning-model hidden fields are not specially parsed.
- The live semantic test covers one benign synthetic function/hostile string; it does not prove general model accuracy for every firmware scenario.

## Ghidra

- **Real Ghidra execution remains unverified** because no Ghidra installation exists here and no download occurred without explicit approval. `FirmwareScopeExport.java` is written against documented Ghidra APIs and packaged, but not compiled/run by a real Ghidra installation here; fake headless lifecycle/cache/provenance/mapping/comparison tests are not real-tool proof.
- Compatibility policy: Ghidra 10.4+ minimum; Java 17+ for 10.x, Java 21+ for 11.x. Portable installer (`tools/install_ghidra_portable.py`) was offline-tested with synthetic archives; it has not downloaded an actual Ghidra release. TE headless import unsupported (Capstone disassembly remains).
- Cache is keyed by payload SHA-256, Ghidra version, analysis parameters, timeout and script SHA-256; cache metadata stray/wrong/symlink/oversized entries are rejected. Cached project GUI launch is available only if its isolated project directory still exists under app-owned root.
- Real Ghidra outputs may be incomplete/truncated/capped; imported mappings are `mapped`/`unmapped`/`ambiguous`/`virtual-tail` and ambiguity is never guessed. Project listing/removal is app-owned only.

## Localization and UI

- Romanian catalog covers **1,632/1,632 messages** (0 unfinished) with placeholder/newline checks. Translations are local-model-assisted with terminology cleanup, not native-speaker reviewed.
- PDF uses built-in Helvetica/Courier Latin-1 text; Romanian diacritics are transliterated and non-Latin glyphs replaced.
- UI uses Qt 6 high-DPI pass-through scaling, offscreen tests at scale 1.0 and 1.5; physical displays, frame timing, native dialogs across desktop environments, multiple filesystems, Orca/NVDA screen readers and manual desktop acceptance were not physically verified. Resizable panel widths persist via QSettings and are bounds-tested; offscreen layout tests are not a visual design certification.
- Keyboard shortcuts and tree context menu are implemented and QML-warning-gated; manual desktop shortcut conflict testing across window managers was not performed.

## Platform, packaging, tests

- Linux only. POSIX `mmap`, `openat`, `linkat`, `fsync` paths have no Windows/macOS backend yet.
- CPack TGZ archive with SHA-256 checksum, desktop entry, original SVG icon, docs/EDK2 license notice and relocatable-install test are provided. No `.deb`, AppImage, Flatpak, signing key or publication pipeline is included. AppStream metadata is **not shipped**: `tools/generate_appstream_metainfo.py` and CMake options generate/install it only after the user explicitly supplies project **and** metadata SPDX license identifiers. No project license has been selected; do not redistribute until the user decides licenses and finalizes notices.
- `clang-format` 18 enforced in CI hygiene; all **78** C++/header files formatted. Local libFuzzer run: **86,003 executions/21 s**, 11 seeds. Reproducible Release binaries verified across build directories (`firmwareScope 5b63e2c2...`, `firmware_workload fda5883b...`).
- TSan **52/52** local headless subset excluding `integration:tst_ai`; `tst_ai` produces QtNetwork/GLib framework TSan reports (stacks in `libglib-2.0`/QtNetwork/QtCore, not application fields), and normal Debug/Release plus ASan/UBSan run `tst_ai`. Local GCC 15 TSan passes Ghidra (52/52); CI Ubuntu 24.04 GCC 13 libtsan hits an unsupported fork/exec runtime CHECK in `QProcess` launching `java -version`, so CI TSan excludes `integration:tst_ai|optional Ghidra` (51 tests) while normal CI jobs run Ghidra. Investigation details are in `docs/testing.md`. No TSan suppression file is used.
- No real vendor firmware validation was possible (no ASUS ROG Strix G16 G614FM 303/317 images supplied; none downloaded); all committed fixtures/workloads are synthetic. No `llama-server` installed.
- Thermal/CPU/GPU/power settings are untouched; no sudo/system packages/desktop automation/firmware execution occurred.

## Safety and reporting boundaries (by design)

- Valid checksum/structure does not establish authenticity or absence of tampering. High entropy is not proof of encryption; writable+executable sections are not proof of exploitability; duplicate GUIDs are not proof of malicious modification; absence of findings is not a security certification.
- No exploitation, firmware modification, patching, Secure Boot bypass, SPI/raw-device access or flashing capability exists or is planned.
