# FirmwareScope 1.0.0 Release Readiness Report (Candidate: 1.0.0-rc.1)

**Status: 1.0.0-rc.1 implementation complete and locally/CI verified; final public 1.0.0 promotion is intentionally withheld until owner/external gates are resolved.** See [checkpoint.md](checkpoint.md) for exact command results, package hashes and CI run URLs recorded after verification.

## Product contract

FirmwareScope is an offline-first, native, read-only desktop/CLI workbench for static firmware analysis, embedded filesystem/executable research, comparative/forensic evidence work, isolated virtual UEFI experiments, research corpora, metadata-only HardwareScope exchange and optional local AI assistance. It is not a flasher, physical hardware controller, proprietary-firmware execution platform, remote service, malware execution/exploitation tool, or a compatibility/security certification service.

## Release gates

### A. Implementation-controlled gates (completed for candidate)

| Gate | Status | Evidence summary |
| --- | --- | --- |
| Baseline audit and product boundary | done | 0.9.0 baseline `665fcae`/code `f925a22` inspected; defects fixed (see security-audit) |
| Native QML workspace maturation | done (offscreen) | Global search overlay (Ctrl+Shift+F, scoped/bounded/exact-substring), onboarding overlay, first-run synthetic demo, back/forward history, top-bar navigation/search, Reports workspace backup/health panel, Settings reset onboarding/keyboard text, Investigation template selector, campaign/assistant/lab workspaces preserved |
| Persistence/research productivity | done | Project schema v4; corpus schema v3; bookmarks/notes/GUID labels/saved searches/presets/last-workspace hints; global search; investigation templates; deterministic reports/bundles; demo generator |
| Workspace backup/health/restore | done | Read-only SQLite/VACUUM-INTO metadata snapshots, manifest/digests, settings sanitation, verify, new-destination transactional restore with migration-only-on-restored-copy, tamper/overwrite/failure cleanup tests, CLI/GUI integration |
| Hardening/fixes | done | Private-key UAF (prior sanitizer fix), restore stale paths, backup no-clobber, settings token false-positive, symlink ordering, parent symlink checks, CLI dispatch, localization gap, search/index coverage |
| Fuzz/sanity coverage | done | Existing plus exchange/bundle/redaction/manifest/campaign/template/settings paths; see fuzz results in checkpoint |
| Dependency inventory/SBOM | done | `resources/dependency-inventory/direct-v1.json`, `tools/generate_dependency_inventory.py`, `docs/dependency-inventory.cdx.json`, CTest self-test |
| Localization | automated coverage complete; native review pending | Romanian catalog 6,542 messages complete, source/placeholder/newline gate passes, QM rebuilt; machine-assisted |
| Documentation | done for candidate | README/CHANGELOG/user guide/tutorials/troubleshooting/platform support/developer guide/CLI policy/dependency/security audit/release readiness + subsystem docs |
| Debug/Release/GUI/sanitizer/TSan/fuzz/real acceptance | done; exact results recorded | Debug/Release CTest **137 passed + 1 skipped of 138** each; Catch2 **130 cases / 9,006 assertions**; GUI offscreen **17 passed**; ASan/UBSan **134 + 1 skipped of 135**; TSan **133 + 1 skipped of 134**; libFuzzer **82,286 runs / 61 s** no findings; real QEMU/OVMF acceptance, real Ghidra `[real]` (2 cases/153 assertions incl. two concurrent processes), ACPICA 74/74 ASUS 303 tables, real vendor read-only checks, CLI acceptance, workload/endurance, reproducible A/B, extracted package smoke and GitHub Actions six-job run 50510040513 passed. See checkpoint for exact outputs |

### B. Environment-dependent verification (completed where available; shown below)

| Check | Status | Notes |
| --- | --- | --- |
| Real QEMU 10.2.1/OVMF 2025.11 isolated acceptance | passed locally | Trusted owner lab apps, reference/instrumented, campaigns cache/regression, explicit trust, timeout cleanup. Not proof for KVM/other arch |
| Real Ghidra 12.2/JDK 25 headless acceptance | passed locally | `[real]` 2 cases/153 assertions, multi-module batch completed (~5.1 s) |
| Real ACPICA/iasl vendor read-only acceptance | passed locally | 74 derived tables on ASUS 303; internal fallback limitations retained |
| Real vendor read-only workflows (ASUS 303/317, RAX40, OpenWrt) | passed locally | Inspect, structural compare (14 added/11 removed/1,152 content-changed/1 metadata), embedded Linux analysis, SBOM; inputs untracked under `/tmp/opencode/vendor` never committed |
| Packaged archive extracted smoke | passed locally | `FirmwareScope-1.0.0-rc.1-Linux-x86_64.tar.gz` **7,361,317 bytes**, SHA-256 `fb238e3636a1b4b3837226c8cad42e8bd352802bbeecafbe119455a7b077235c`; checksum verified, extracted `FirmwareScope 1.0.0-rc.1`, `doctor --json` ok/schema 4/forensics v1/v3/ed25519, `desktop-file-validate` passed, extracted smoke passed (version/doctor, synthetic demo/inspect, search, templates/template case, workspace backup/verify/restore+health, offscreen GUI no QML errors) |
| Reproducible Release A/B executable hashes | passed locally | `firmwareScope 7c426ba38651f32e6178013fa1d5747fc01987089c7efe4bb2ae8671ede2cc55`, `firmware_workload 3e6f9649c633e68507498802e44c8c65767b61728f40f6b9c6a42a9c040e6ea2`, `firmware_forensics_workload 19a27f32c11f91927c32a717e50e867aa74e3bc67d9c05ce7365ad1b1120ebc3`, `firmware_endurance 7c343a54c962fa530f82c09e33ab4ca516a9a774235e330039518d210686b265` (A=B, GUI ON, dependency prefix). Archive reproducibility is not claimed |
| GitHub Actions six-job verification | passed on pushed code commit | Run [50510040513](https://github.com/Alexandru2984/firmwareScope/actions/runs/50510040513) on code commit `f40a7449037a3a32efcaa7a659d7938b96ab3bf3` passed all six jobs (hygiene, linux-debug, linux-release, sanitizers, tsan, fuzz-smoke). Initial candidate run 50509761076 on `19b4822` failed only linux-debug on CI Qt 6.4 `Guid::parse` conversion; fixed in `f40a744` and full matrix re-verified. Documentation-only commit `4311529` run [50511798679](https://github.com/Alexandru2984/firmwareScope/actions/runs/50511798679) passed all six jobs on rerun after one initial Linux-release offscreen `gui:tst_gui` SIGSEGV in `ghidraBatchGuiWorkflow` (not reproduced in 24 local Release stress runs; no stack captured); recorded as an intermittent CI GUI stability caveat. Further docs-only commits do not alter code/tests |

### C. Independent HardwareScope integration gate (pending external artifacts)

- Live compatible HardwareScope Rust application/import/export artifacts were not supplied in this environment. Synthetic metadata-only fixtures (`tests/fixtures/interop/` + `expected-validation.json`), contract prose/schema and independent handoff are verified; **actual cross-application round trip remains pending**. Do not claim live HardwareScope interoperability.
- Do not modify or depend on the HardwareScope repository. When compatible exports become available, validate through `firmwareScope interop validate` and `observation import` and record results separately from synthetic fixture checks.

### D. Owner-controlled release gates (pending owner decisions/actions)

1. **Project license selection**: no license chosen; `FIRMWARESCOPE_PROJECT_LICENSE`/metadata license remain unset, no AppStream/package publication; owner must select license and attribution strategy.
2. **Distribution/publication/signing**: no public GitHub Release, package upload, production signing key, hardware keystore or release announcement performed or claimed; owner authorization required. Ephemeral test keys in tests are not production keys.
3. **Native Romanian review**: machine-assisted catalog complete/structure-validated; native-speaker review of terminology/plural/clipping recommended before final release.
4. **Physical desktop/accessibility/HiDPI manual acceptance**: offscreen GUI tests do not replace physical keyboard-only, screen-reader, multi-monitor, real dialog focus or scaling acceptance; owner/user must execute manual checklist.
5. **Optional external tool/licensing environment**: Ghidra/Java, QEMU/OVMF, EDK II, ACPICA iasl licenses are external; owner reviews distribution compliance for any redistributed environment/tooling.
6. **HardwareScope live compatibility gate** above must be closed before claiming live interoperability.

## Owner-facing acceptance checklist before public 1.0.0

- [ ] Build fresh Debug and Release on the intended target Linux distribution with final version/license settings; run `QT_QPA_PLATFORM=offscreen ctest` and record totals.
- [ ] Run `QT_QPA_PLATFORM=offscreen build/release/tests/tst_gui` on a real/remote desktop where feasible; manually complete keyboard-only, focus visibility, screen-reader labels, multi-monitor and 100/150/200% HiDPI checks from `docs/accessibility.md`.
- [ ] Launch packaged binary from extracted archive on a clean user account: version, `doctor --json`, open synthetic demo, global search, create template case, workspace backup/verify/restore, inspect real authorized input read-only, verify report/bundle, close/reopen safely.
- [ ] Select project license and metadata license only if owner approves; generate/validate optional AppStream metadata; do not upload artifacts or create public release without explicit authorization.
- [ ] Arrange native Romanian review; apply terminology/plural/clipping corrections and rebuild `.qm` if changed.
- [ ] Verify final package SHA-256 and reproducible A/B hashes on the release host and record them; no archive reproducibility claim without evidence.
- [ ] Review real external tool presence/version (`doctor --json`, optional lab/Ghidra/iasl) and confirm scope claims in docs/limitations remain accurate.
- [ ] If actual HardwareScope Rust artifacts become available, run the interoperability gate and record live results separately from synthetic fixture acceptance.
- [ ] Confirm no vendor firmware, private keys, host credentials or proprietary artifacts are staged/tracked/published; no sudo/raw-device/flashing actions occurred.

## Candidate identity

- Version: **1.0.0-rc.1** (`kAppVersion`, package/display version). CMake project numeric base 1.0.0 with explicit RC display/package suffix; not labeled final 1.0.0.
- Baseline verified 0.9.0: `665fcae` (implementation `f925a22`). Candidate local verification, package checksum, reproducible hashes and CI run are recorded in `docs/checkpoint.md`.
- Recommended next action: resolve owner gates and external HardwareScope acceptance, then promote version to final 1.0.0 only with evidence.
