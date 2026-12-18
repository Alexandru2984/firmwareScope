# Roadmap

Completed foundation (Milestones A–G feasible scope): binary engine, UEFI parser + bounded LZMA, Explorer, hex viewer/inspector, raw+structural comparison, executables/disassembly, ACPI, dependency graph, entropy/strings/signatures/statistics, security review, GUID labels, SQLite projects/migrations, safe extraction, reports, CLI, projects UI, optional Ghidra adapter (mock-verified), local AI assistant (mock + one live Ollama check), English/Romanian localization infrastructure, tests, sanitizers, CI and documentation.

## Recommended next milestones

1. **Real Ghidra validation**: run the packaged `FirmwareScopeExport.java` against an actual installed Ghidra release (e.g. 11.x) and Java 17/21; fix API/script issues found; add an opt-in integration test; verify GUI project launch and export truncation behaviors.
2. **Decompression completeness**: done for UEFI standard (type 1) and Tiano-compatible (version 2) sections using an audited EDK2-derived bounded adaptation, known-answer vectors, malformed/limit tests and fuzz-harness coverage; LZMA-F86 BCJ handling remains unverified against real fixtures.
3. **Localization completion**: translate remaining Romanian messages (especially generated finding descriptions and secondary UI text), add localization regression checks, and consider pluralization/context review.
4. **GUI interaction polish**: verify keyboard focus traversal, screen-reader accessibility metadata, high-DPI rendering, scroll-to-selected behavior in the tree, native dialogs on multiple desktop environments, and genuine screenshots.
5. **Portability/packaging**: Windows/macOS byte source fallback and safe extraction backends; Linux desktop packaging/installer, icon, reproducible release builds; select a project license with user approval.
6. **Format depth**: broader ACPI table decoders and bounded AML structure summaries (static only), fuller PE/TE/ELF metadata and symbol handling, more validated signature patterns with provenance.
7. **Persistence/reporting**: project export bundles with optional relink verification, report templates/index, more robust export history (all exports including manifests), GUI-accessible timeout/model configuration.
8. **Testing depth**: ThreadSanitizer campaign for worker/controller lifecycle, larger fuzz corpus and longer scheduled fuzz runs, deterministic performance harness across 32/128 MiB and multiple file systems, stress tests for cancellation and resource release.
9. **Optional LIEF integration**: evaluate a pinned LIEF build for cross-checking PE/ELF parsing and richer metadata; keep native bounded parser as fallback and document any dependency/licensing implications.
10. **Authorized real-world validation**: when legally obtained ASUS ROG Strix G16 G614FM revision 303/317 images are provided, record hashes, perform read-only structural/raw comparisons, document actual parser limits and never commit the firmware or extracted vendor code.
