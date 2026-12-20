# Dependency and Supply-Chain Inventory (1.0.0-rc.3)

## 1.0.0-rc.3 dependency and advisory review status

- The direct-dependency manifest is unchanged (17 direct components; no new mandatory runtime or
  bundled third-party component). `docs/dependency-inventory.cdx.json` was regenerated for
  version `1.0.0-rc.3` (without host-specific ldd paths); the self-test passes.
- Verified build/runtime configurations: host Ubuntu 26.04 with Qt 6.10.2 and CI/Ubuntu 24.04
  with Qt 6.4.2. The distribution package is built and smoke-tested against Ubuntu 24.04 system
  packages (`qt6` 6.4.2 runtime/QML, Capstone 5, liblzma 5, zlib, OpenSSL 3, zstd). No host
  package was upgraded, installed or removed for qualification.
- **Security advisory investigation (local/offline limitation):** this offline environment had no
  configured advisory feed/OSV/NVD database and no inventory vulnerability scanner. No confirmed
  affected dependency, patched-CVE claim or exploitability conclusion is asserted. Versions in the
  manifest/SBOM are factual local observations; owners should run their distribution's security
  update/advisory tooling before redistribution. A missing advisory source is not evidence that a
  component is unaffected.
- Optional external tools (HardwareScope 0.10.0 pinned artifact, Ghidra/JDK/ACPICA iasl/QEMU/OVMF/
  EDK II/MinGW/Ollama) remain unbundled, user-supplied executables with external licenses.

## 1.0.0-rc.2 dependency and advisory review status (historical)

- The direct-dependency manifest was unchanged (17 direct components; no new mandatory runtime or
  bundled third-party component). `docs/dependency-inventory.cdx.json` was regenerated for
  version `1.0.0-rc.2`; the self-test passed.
- Verified build/runtime configurations: host Ubuntu 26.04 with Qt 6.10.2 and CI/Ubuntu 24.04
  with Qt 6.4.2. The distribution package is built and smoke-tested against Ubuntu 24.04 system
  packages (`qt6` 6.4.2 runtime/QML, Capstone 5, liblzma 5, zlib, OpenSSL 3, zstd). No host
  package was upgraded, installed or removed for qualification.
- **Security advisory investigation (local/offline limitation):** no advisory feed was available;
  no vulnerability claim was made. Optional external tools were unbundled/user-supplied.

## Methodology

`resources/dependency-inventory/direct-v1.json` is a curated inventory of direct build, runtime and optional external dependencies. `tools/generate_dependency_inventory.py` validates it and emits a deterministic CycloneDX 1.5 BOM (`docs/dependency-inventory.cdx.json`) without network access. When passed `--binary` it may additionally list `ldd`-observed dynamic library names, but the committed BOM is generated without host-specific paths. `tests/CMakeLists.txt` registers `packaging:dependency-inventory --self-test`.

Coverage is deliberately limited: the manifest lists direct top-level dependencies and external optional tools, not every transitive package or transitive license. System distributions provide their own package manifests/SBOMs. No dependency was automatically downloaded, upgraded or bundled to produce this inventory. FirmwareScope has **no selected project license**; this inventory makes no license decision. Legal/licensing review and production distribution decisions remain owner responsibilities.

## Direct components (summary; authoritative machine-readable data in manifest/BOM)

| Component | Role | Local/verified version or range | Distribution/bundling | License/notice |
| --- | --- | --- | --- | --- |
| Qt 6 | GUI/CLI runtime, QML, SQL, network loopback, tests | 6.10.2 locally; minimum 6.4; CI Ubuntu packages | System packages; not bundled | LGPL-3.0-only / GPL-3.0-only / commercial (Qt) |
| SQLite via Qt QSQLITE | Project/corpus persistence | 3.46.1 locally | System package/driver; not bundled | Public Domain |
| Capstone | Disassembly | System library | System package; not bundled | BSD-3-Clause |
| XZ Utils liblzma | Bounded LZMA decoding | 5.8.3 locally | System package; not bundled | Public Domain / 0BSD |
| zlib | Bounded ZLIB decoding | 1.3.1 locally | System package; not bundled | Zlib |
| OpenSSL libcrypto | Explicit-anchor X.509/PKCS#7 verification; optional Ed25519 signatures | 3.5.5 locally | System package; not bundled | Apache-2.0 |
| Zstandard libzstd | Bounded Zstd decoding | System library | System package; not bundled | BSD-3-Clause / GPL-2.0-only dual |
| Catch2 | Test framework only | v3.8.1 when fetched/system package preferred | Not linked into release application | BSL-1.0 |
| Python 3 | Build/packaging/localization/benchmark/acceptance tooling | System Python 3 | Not required at runtime | PSF-2.0 |
| QEMU (optional external) | Isolated virtual lab execution | 10.2.1 locally validated | Never bundled/downloaded | GPL-2.0-only |
| OVMF (optional external) | Trusted UEFI firmware in isolated lab | System 2025.11 locally validated | Never bundled; system/explicit user trust only | BSD-2-Clause-Patent |
| EDK II source/BaseTools (optional external) | User-prepared OVMF/Shell build input | User-prepared snapshot | Never bundled/downloaded; external tree responsibility | BSD-2-Clause-Patent plus external subcomponents |
| ACPICA iasl (optional external) | External AML/ASL analysis backend | User-provided `iasl` | Never bundled/downloaded | BSD-3-Clause (ACPICA) |
| Ghidra (optional external) | Optional headless/batch integration | 12.2 + JDK 25 locally accepted | Never bundled/downloaded | Apache-2.0 |
| OpenJDK (optional external) | Java runtime required only by Ghidra | 17/21/25 depending on Ghidra line; 25 locally | Never bundled/downloaded | GPL-2.0-with-classpath-exception |
| MinGW-w64 cross toolchain (optional external) | Owner-authored lab UEFI apps | System `x86_64-w64-mingw32-gcc` | Never bundled/downloaded | GPL-3.0-or-later with GCC Runtime Library Exception and tool licenses |
| Ollama / llama.cpp-compatible server (optional external) | Loopback-only local AI inference | Ollama `gemma3:4b` measured locally; `llama-server` absent | Never bundled/downloaded/started | MIT (verify installed project distribution) |

## Transitive and packaging coverage limits

- CPack archive contains the FirmwareScope executable, desktop entry, original SVG icon, README/CHANGELOG/limitations/third-party notices and EDK2 license text; it does not bundle Qt, SQLite, Capstone, lzma, zlib, OpenSSL, zstd, compiler/runtime libraries, QEMU, OVMF, EDK II, Ghidra, JDK, Python, MinGW or models.
- Real `ldd` inspection of the local Release binary is performed during release verification and recorded in `docs/release-readiness.md`/`docs/checkpoint.md`; it reflects one Ubuntu host, not every distribution/ABI.
- Required attribution notices for bundled third-party license text: `third_party/edk2/LICENSE.txt` (EDK II decompression adaptation/tests) and `docs/third-party-components.md`. No new third-party source was vendored for 1.0.0-rc.1.
- Supply-chain integrity of a local build relies on the user's OS package manager and toolchain integrity; release artifacts provide SHA-256 checksums and reproducible A/B verification, but no FirmwareScope code-signing/publication key exists.
