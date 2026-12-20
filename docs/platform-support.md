# Platform Support Matrix

FirmwareScope is primarily Linux x86_64 software using POSIX process/file APIs (`O_NOFOLLOW`, `openat`, `/proc` diagnostics, Unix domain sockets for QMP, optional seccomp). No Windows/macOS/ARM build or runtime acceptance was performed. This matrix separates verified support from unverified/build-only/unsupported states honestly.

| Platform / component | Status | Evidence and limitations |
| --- | --- | --- |
| Linux x86_64 (Ubuntu 24.04+ CI packages, local Ubuntu/Qt 6.10.2/GCC 15.2) | **Verified** for core CLI/GUI/tests/packaging | Debug/Release CTest, sanitizers/TSan/fuzz, real QEMU/OVMF lab acceptance, real Ghidra 12.2/JDK 25 tests, ACPICA iasl 74/74 local ASUS 303 tables, CPack TGZ extracted smoke, CI Ubuntu jobs. Uses system Qt 6/Capstone/lzma/zlib/zstd/OpenSSL/SQLite. |
| Other Linux x86_64 distributions / newer Qt/OpenSSL/glibc | **Conditional / not individually verified** | Source uses standard Qt 6.4+ and POSIX APIs; packaging links system libraries. Validate with `firmwareScope doctor --json` and package smoke tests on the target; no universal binary/ABI guarantee. |
| Linux aarch64 or other CPU architectures | **Unsupported / unverified** | x86_64 assumptions in local package labeling and QEMU lab defaults/profiles; no architecture acceptance, no cross-build claim. Core static parser may compile elsewhere only if dependencies allow, but not supported. |
| Windows | **Unsupported (not tested)** | POSIX syscalls, Unix signals/process cleanup, desktop/mingw/wine assumptions and packaging are Linux-specific. No Windows installer or runtime verification exists. |
| macOS | **Unsupported (not tested)** | POSIX/Linux APIs (`/proc`, seccomp/Unix QMP, Linux packaging/Qt environment) and no macOS build/acceptance. |
| Native GUI (Qt Quick/QML) | **Verified offscreen on Linux x86_64** | Qt Test GUI suite + QML warnings gate pass; physical desktop, multi-monitor, screen-reader, real HiDPI and dialog focus acceptance remain manual owner checks. |
| Virtual laboratory QEMU (`q35`/`tcg`, x86_64) | **Verified locally on Linux x86_64** | QEMU 10.2.1 + system OVMF 2025.11 with owner lab apps/campaigns; no KVM, other arch/QEMU versions, networking/USB/passthrough/host sharing, or physical hardware. Virtualization is not an absolute isolation proof. |
| Virtual laboratory KVM / other QEMU versions/architectures | **Unsupported / unverified** | KVM only conditionally validated when `/dev/kvm` policy exists; not exercised; no cross-host guarantee. |
| Optional Ghidra integration | **Verified locally with Ghidra 12.2 + JDK 25 Linux** | Real `[real]` acceptance 2 cases/153 assertions (multi-module batch completed); fake-installation/mock coverage for lifecycle. Other Ghidra/Java versions only discovery-gated; no Windows/macOS Ghidra validation. |
| Optional ACPICA `iasl` integration | **Verified locally with external Linux `iasl`** | Read-only ASUS G614FM 317 static analysis found 74/74 disassembled ACPI tables with external backend (bounded object/xref truncation explicit); absence falls back to internal heuristic metadata with explicit limitation. |
| Optional MinGW-w64 lab app builds | **Verified locally/CI package dependency** | Linux host with `x86_64-w64-mingw32-gcc`; no Windows host build validation. |
| Optional local AI runtime | **Loopback Ollama verified locally; llama.cpp absent/mock-only** | Ollama `gemma3:4b` evaluation runs locally; no bundled model/runtime; remote/cloud endpoints rejected; `llama-server` not installed/tested live. |
| HardwareScope Rust interoperability (v1 metadata exchange) | **Verified for tested metadata with supplied HardwareScope 0.10.0; two contract ambiguities unresolved / telemetry blocked** | Real isolated metadata exchange verified in rc.2 (platform/benchmark → FirmwareScope; FirmwareScope virtual-lab → HardwareScope; 15/15 fixture parity; no partial rows on invalid imports). Telemetry live export blocked by HardwareScope 0.10.0's own validator defect on the recorded host; binary64 canonical digest formatting and legacy conversion payload shapes differ between implementations and need coordinated clarification. Not a full compatibility/factual/security certification; HardwareScope repository was not modified. See `docs/hardwarescope-integration-rc2.md`. |

## Packaging identity

Linux x86_64 CPack TGZ is the verified distribution artifact. No `.deb`/`.rpm`/AppImage/Flatpak was built or validated; no alternative package format is claimed. No license for FirmwareScope has been selected; owner approval is required before public distribution.
