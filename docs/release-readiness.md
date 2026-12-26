# FirmwareScope Release Readiness

## 1.6.0

| Check | Result |
| --- | --- |
| Tests (Debug and Release, sanitizers, thread sanitizer, fuzz smoke) | Run by CI on every push to `main` and `development/**` |
| Real vendor images against UEFIExtract, binwalk and microcode headers | See [real image validation](real-image-validation.md) |
| Package | Built on Ubuntu 24.04 by CI, extracted and smoke-tested |

Still open, and stated in the release notes:

- **License:** none has been chosen, so the default copyright rules apply to the source and the package.
- **Signature:** the package has a SHA-256 checksum but no signature.
- **Manual checks:** physical desktop, keyboard only, screen reader, several monitors and real HiDPI have not been tested.
- **Romanian text:** translated with machine help and corrected in part; a full review by a native speaker is still needed.
- **Real Ghidra run:** skipped in the automated tests, because no Ghidra installation is configured there.

The rest of this page is the record of the 1.0.0 release candidate.

## FirmwareScope 1.0.0 Release Readiness Report (Candidate: 1.0.0-rc.3)

**Status: 1.0.0-rc.3 is the final interoperability and release-qualification candidate with
local/package/remote-CI verification; final public 1.0.0 promotion is intentionally withheld
until owner/external gates below are resolved.** See [checkpoint.md](checkpoint.md) for exact
commands/results/checksums/CI run URLs and [qualification-rc3.md](qualification-rc3.md) for the
gate classification/evidence matrix. Historical rc.2 records remain in
[qualification-rc2.md](qualification-rc2.md), [hardwarescope-integration-rc2.md](hardwarescope-integration-rc2.md)
and [screenshot-manifest-rc2.md](screenshot-manifest-rc2.md).

## Product contract

FirmwareScope is an offline-first, native, read-only desktop/CLI workbench for static firmware
analysis, embedded filesystem/executable research, comparative/forensic evidence work, isolated
virtual UEFI experiments, research corpora, metadata-only HardwareScope exchange and optional
local AI assistance. It is not a flasher, physical hardware controller, proprietary-firmware
execution platform, remote service, malware execution/exploitation tool or compatibility/security
certification service.

## Gate register for 1.0.0-rc.3

| Gate | Status | Evidence |
| --- | --- | --- |
| Exchange v1 canonical JSON audit/clarification + shared golden vectors | **Passed** | Frozen `firmwarescope.exchange.canonical-json.v1`; 80 vectors + 32 document cases; FirmwareScope 0 failures; `docs/exchange-canonicalization.md` |
| Formal legacy conversion, source provenance and malformed rejection | **Passed** | Strict required fields; `payload.legacySource`; source canonical/raw digests; deterministic expected fixture; CLI convert; unit/conformance tests |
| Telemetry unit/name/limit clarification | **Passed** | Non-empty 1–32-char units, unique token metric names, ≤128 metrics; corrected minimal fixture accepted, invalid minimal rejected |
| Historical digest compatibility/dedupe | **Passed** | `priorQtCanonicalSha256` alias lookup without rewriting stored rows; regression test |
| Case-bundle canonical observation identity/redaction/mismatch | **Passed** | Governed `documentCanonical`, redaction digest/reference write-back, mismatch rejection before transaction, lookalike-key redaction test |
| Real bidirectional HardwareScope 0.10.0 acceptance (all 10 categories) | **Passed for supplied artifact** | Pinned read-only material (`428ef9d`; binary SHA-256 `762910de…1ee733e`; archive SHA-256 `087574bf…9eab44a`); 15/15 parity, non-legacy valid digest parity, live platform/benchmark + QEMU/OVMF virtual observation, matrix imports/dedupes, 6 negative classes zero partial rows; `docs/hardwarescope-contract-handoff-rc3.md` |
| External HardwareScope Rust defects | **Unresolved external / handoff delivered** | 9 conformance mismatches recorded (float ULP parse/underflow, 4 legacy cases, 3 telemetry cases), live legacy shape/state mismatch, live telemetry exporter fails its own validator; FirmwareScope validation not weakened |
| HardwareScope live telemetry export / ACPI-SMBIOS live export | **Blocked external/environment** | Telemetry writer emits invalid empty units/>128 metrics/non-token names; ACPI/SMBIOS unprivileged export permission-restricted/denied; fixtures cover validation |
| Qt 6.4.2 layout fix/lifecycle stress | **Passed** | Container rebuild; single full 18/18; **1000/1000** targeted + **98/98** full-suite clean, 0 fail logs; QML warning gate |
| rc.2 screenshot review + demonstrated rc.3 fixes | **Passed (offscreen only)** | Reviewed all 69 rc.2 captures; fixed Research/Security/Lab narrow-width overflow; 69 rc.3 captures at 4 viewports/4 scales, 0 QML warnings; `docs/screenshot-manifest-rc3.md` |
| Background GUI navigation under concurrent analyses | **Passed** | `concurrentWorkloadAndResponsiveness` extended; host Debug/Release offscreen GUI pass |
| Debug/Release CTest + standalone Catch2 | **Passed** | 145 passed + 1 skipped of 146 in both; Catch2 135 cases / 9,668 assertions in both; skip = opt-in real-Ghidra wrapper (direct acceptance passed) |
| ASan+UBSan, TSan, libFuzzer | **Passed** | ASan+UBSan 142 passed + 1 skipped of 143 (19.39 s); TSan 141 passed + 1 skipped of 142 (12.63 s); libFuzzer 79,907 runs/61 s no findings/artifacts |
| Real QEMU/OVMF, Ghidra 12.2/JDK 25, ACPICA iasl, read-only vendor inputs | **Passed** | QEMU acceptance ok; Ghidra `[real]` 2 cases/153 assertions; ACPICA 74/74 tables; ASUS/RAX40 hashes unchanged |
| Optional local loopback AI evaluation | **Passed (heuristic rubric)** | `gemma3:4b` `investigation-v1`: 10/10 citation/factual, 0 unsupported, 2/2 abstention; median 1,595.5 ms; no AI runtime bundled |
| Workspace backup/verify/restore/fault injection/migrations | **Passed** | 10-scenario fault script ok; populated project v3/corpus v1/v2 migration restore tests; newer schemas rejected unchanged |
| Paced 20-minute endurance + resources + real QEMU/Ghidra before/after | **Passed** — 11,300 cycles / 1,200,059 ms at 100 ms pacing; RSS 29,384→30,396 KiB, FDs 5→5, threads 1→1, children 0→0, no leftover temp, 113 backup/restore + 226 health cycles, cancelled import 0.981 ms; sequential QEMU/OVMF + Ghidra 2/153 before/after passed | `docs/qualification-rc3.md`, `.artifacts/rc3/endurance-standard-report.json` |
| Executable reproducible A/B build | **Passed** — 4 targets A=B (`firmwareScope 72dc47f6…6c50`, `firmware_workload c4376bc8…5f9e`, `firmware_forensics_workload 9e919986…0fbe`, `firmware_endurance b720dbb3…db4a`) | `tools/check_reproducible_builds.sh`; `docs/checkpoint.md` |
| Archive (CPack TGZ) reproducible A/B + extracted smoke/relocatable/desktop metadata | **Passed** — A=B archive **7,402,124 B** SHA-256 `236b87318c5281f5e20b3ed48389e74f4cd4c3a5884fe9f25a3a6c79d0085401`; `.sha256` verified; extracted `FirmwareScope 1.0.0-rc.3`, doctor ok, desktop valid, smoke/packaged interop/relocatable passed | `docs/checkpoint.md`, `packaging/linux/README.md` |
| Dependency inventory/CycloneDX BOM | **Passed (BOM); advisories not run offline** | 17 direct components for `1.0.0-rc.3`, self-test pass; no offline advisory feed/vulnerability claim |
| Localization/clang-format/hygiene | **Passed** | 6,550 messages complete (0 unfinished), 389-row RC3 review CSV all `unreviewed`; clang-format 18.1.8 clean 189 files; no tabs/conflicts; `git diff --check` clean |
| GitHub Actions six-job CI | **Passed** | Run [50647204852](https://github.com/Alexandru2984/firmwareScope/actions/runs/50647204852) on code commit `2fb87b1d06148e9fe68bd6017383b331ec5bc875` completed `success` on hygiene, linux-debug, linux-release, sanitizers, tsan and fuzz-smoke; no failed/rerun jobs; `docs/checkpoint.md` |
| Native Romanian linguistic review | **Blocked / Not run** (owner/native speaker) | Machine-assisted catalog; all 389 prioritized rows `unreviewed`; `docs/romanian-review-rc3.md` |
| Physical desktop, keyboard-only, screen reader, multi-monitor, real HiDPI | **Blocked / Not run** (owner manual) | Offscreen screenshots/tests do not substitute; `docs/owner-acceptance-kit-rc3.md` |
| Project license selection | **Blocked** (owner decision) | No license chosen; owner must decide before distribution |
| Production signing key / public signing / publication / upload | **Blocked** (owner decision) | No key, signature, public release or upload created; local verified package only |

## Owner-controlled steps before any final 1.0.0

1. Review and sign off the rc.3 evidence in `docs/qualification-rc3.md`,
   `docs/exchange-canonicalization.md`, `docs/hardwarescope-contract-handoff-rc3.md`,
   `docs/screenshot-manifest-rc3.md`, `docs/checkpoint.md` and `docs/testing.md`.
2. Complete physical desktop/accessibility/HiDPI/multi-monitor and native Romanian review using
   `docs/owner-acceptance-kit-rc3.md` and `docs/romanian-review-rc3.md`; record actual host,
   display, assistive technology, findings and any fixed defects.
3. Select the project/metadata license only when authorized; regenerate/validate optional AppStream
   metadata and rebuild/repackage under final license/version settings if changed.
4. Coordinate with the independent HardwareScope project on the pinned 0.10.0 Rust defects:
   exact binary64 parse/format (`float_roundtrip`/strict parser), underflow rejection, strict legacy
   conversion mapping/validation, telemetry unit mapping (`count`, `load`, exclude text), token
   metric names/uniqueness/≤128 bound, and validator alignment against the 80 vectors/32 cases; do
   not change frozen v1 semantics silently or claim agreement where recorded results differ.
5. Produce a production signing key only under explicit owner release authority, verify checksums
   in an isolated clean install, and publish only when authorized. No production key material,
   upload, public GitHub release or final 1.0.0 promotion exists now.

## Candidate identity

- Version: **1.0.0-rc.3** (`kAppVersion`/parser/display/package version). CMake numeric base remains
  1.0.0 with explicit RC display/package suffix; not labeled final 1.0.0.
- Baseline: verified rc.2 code `6620f9e` / evidence `c14c9c3`, preserving 0.9.0 `665fcae`;
  project schema 4, corpus schema 3, no persistence schema change.
- Recommended next action: close owner/external gates above and re-run the qualification matrix on
  the intended release host, then promote the version only with recorded evidence.
