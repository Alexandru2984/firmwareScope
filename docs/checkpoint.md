# FirmwareScope Milestone Checkpoint

Baseline: commit `5c1d1804c45f6853d0d9059cfaa266ecdd042903` on `main`.
Local environment (2026-12-18): GCC 15.2, CMake 4.2.3, Ninja 1.13.2, Java 17,
Ollama with `gemma3:4b` on loopback, no installed Ghidra, no `llama-server`,
no Clang compiler locally. Local Qt verification uses a project-local extracted
dependency prefix under `/tmp/opencode/qt-dev` (never installed system-wide).

## Gate status

| # | Milestone | Status | Evidence |
|---|-----------|--------|----------|
| 0 | Baseline build/tests | done | Recreated `/tmp/opencode/qt-dev` from extracted `.deb`s; Debug build; CTest 32/32; Catch2 30 cases / 2,024 assertions at baseline (now 2,060); GUI 10/10; AI 8 pass + 1 optional skip |
| 1 | Ghidra real-tool verification, structured provenance, contract/error tests | done (real Ghidra blocked) | No installed Ghidra found. Added explicit-directory validation fix, missing/non-executable launcher tests, export hash verification/mismatch rejection, generator validation, section/entry-point export+import with file-offset mapping, 1 s timeout termination and pre-cancel no-project tests. Fake lifecycle test passes; real compatibility remains unverified |
| 2 | Audited EFI/Tiano decompression, capsule/nested parsing, fuzz coverage | pending | — |
| 3 | Static executable metadata/architecture, optional LIEF evaluation | pending | — |
| 4 | Semantic comparison matching and reproducible reports | pending | — |
| 5 | Local AI workflows, editable limits, grounded citations | pending | — |
| 6 | EN/RO localization, tree/dialog/accessibility/export-history UX | pending | — |
| 7 | Automated performance/reliability suite, sanitizers/fuzz/format/reproducible builds | pending | — |
| 8 | Linux packaging metadata, desktop entry, icon, checksums, docs/acceptance | pending | — |

## Known blockers and boundaries

- No installed Ghidra: real adapter/script execution cannot be verified here.
  Mock lifecycle tests are not evidence of real Ghidra compatibility.
- No legally supplied ASUS ROG Strix G16 G614FM BIOS 303/317 images: only
  benign synthetic fixtures are used and no vendor images are downloaded.
- No `clang++`/compiler-rt locally: local libFuzzer build is unavailable; CI
  remains the documented Clang fuzz-smoke gate.
- No `llama-server` locally: llama.cpp paths stay mock-verified only; local
  Ollama may be used for bounded, loopback-only tests without model downloads.
- No `sudo`, system package installs, desktop automation, remote AI, flashing,
  raw-device access or firmware execution.

This file is updated after each milestone with concrete commands and results.
