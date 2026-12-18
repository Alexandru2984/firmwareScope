# Roadmap

## Completed 0.2.0 scope (verified locally)

- Ghidra adapter hardening: portable user-space installer helper (explicit approval/checksum), app-data/env discovery, Ghidra/Java compatibility validation, isolated project listing/removal, artifact/version/parameter cache, mapping-status provenance (`mapped`/`unmapped`/`ambiguous`/`virtual-tail`), searchable function/symbol explorers and hex/tree navigation.
- Advanced structure exploration: Intel flash descriptor/regions, validated Intel microcode metadata, conservative AMD PSP directory observations, HII-independent module-role evidence from FFS types, bounded chunked scanning, CLI/tree/UI exposure.
- Persistent knowledge layer: SQLite schema v3, indexed entities for artifacts/volumes/modules/sections/strings/architectures/functions/symbols/xrefs/findings, paginated unified search, analysis history, evidence navigation, no binary payload storage, Knowledge Explorer UI, automatic project-linked indexing.
- Local AI expansion: deterministic bounded pre-generation evidence retrieval, locator/address/hash grounding, split finding context, scope aliases/comparison summaries, hostile-input/loopback tests, live semantic acceptance against local Ollama `gemma3:4b`.
- Advanced comparison: string-set diffs, executable/relocation/metadata/padding/compression summaries, optional Ghidra function matching, methodology v3, deterministic JSON/HTML `comparison-report.v2`, evidence summary and symmetric side-by-side structural hex excerpts.
- Performance: removed full-image hash copies, duplicate-free hash skipping, chunked structure scanning, 256/512 MiB workloads; 128 MiB peak RSS 408.1→284.4 MiB; heaptrack 8.03 MiB heap at 32 MiB.
- Workspace UI: resizable/persisted sidebar/inspector/dock, keyboard shortcuts, tree context menu, knowledge workspace, symbol explorer filters/navigation, QML warning gate, scale 1.5.
- Robustness: property/concurrency/read-only/hostile tests, TSan test-thread defect fixed, Ghidra test passes local TSan (CI GCC 13 libtsan fork/exec limitation documented), TSan QtNetwork/GLib limitation documented, 11-seed/86k fuzz run, clang-format 18, reproducible builds, relocatable/AppStream/doctor packaging checks.

## Remaining work / user-controlled decisions

1. **Real Ghidra validation**: when the user provides an installed compatible Ghidra release (or explicitly approves the official download via the portable helper), run the packaged script against real APIs, verify project open/GUI launch, decompiler output and truncation behavior; fix any API incompatibilities found. Current evidence is fake-lifecycle/cache/schema only.
2. **Real authorized vendor firmware validation**: if legally obtained ASUS ROG Strix G16 G614FM BIOS revision 303/317 images are supplied or explicitly approved from the official vendor source, record hashes, perform read-only structural/raw comparisons, document actual parser coverage/limits and never commit vendor firmware/extracted modules.
3. **Native speaker localization review**: all 1,632 Romanian messages are translated/checked mechanically; native-speaker terminology/plural review remains desirable (especially new knowledge/Ghidra/cache strings).
4. **Real llama.cpp server validation**: local Ollama was exercised live; run the same protocol/hostile contexts against a user-installed `llama-server` when available.
5. **Competing format depth**: LZMA-F86 x86 BCJ decoding (requires documented fixture validation), optional pinned LIEF cross-check, broader ACPI/AML static summaries, more validated signature patterns with provenance, richer symbol/type analysis.
6. **Further memory reduction**: optional `madvise`/windowed-mapping strategy for files >1 GiB and multi-filesystem profiling; current RSS tracks two mapped inputs without duplicate heap copies.
7. **Long-running fuzzing and scheduled campaigns**: extend CI/local runs beyond 20 s and add corpora from sanitizer/coverage-guided exploration; no real-world corpus should include proprietary bytes without permission.
8. **Physical desktop verification**: Orca/NVDA, manual native dialogs, screen scaling/theme review and window-manager shortcut conflicts on a real desktop; automated offscreen checks are in place.
9. **Licensing, AppStream and publication**: user chooses project + metadata licenses (then rerun optional AppStream generator/validate), signing/release publication policy; distribution packaging beyond TGZ (`.deb`/Flatpak/etc.) only if requested.
10. **Portability**: Windows/macOS byte-source/extraction backends; POSIX-only today.

## Non-goals

No flashing, SPI/raw-device access, `/dev/mem`, NVRAM/boot modification, firmware execution, exploit generation, remote AI upload, privilege escalation or unattended system-package changes.
