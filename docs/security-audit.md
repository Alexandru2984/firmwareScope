# 1.0.0-rc.1/1.0.0-rc.2 Security, Reliability and Concurrency Audit

## 1.0.0-rc.3 audit additions

1. **Strict exchange parser/canonicalizer review:** `ExchangeCanonical.cpp` enforces 16 MiB,
   32-depth, 60,000-node, 64 KiB string, 2,048-field and 16,384-entry limits; rejects UTF-8 BOM,
   invalid UTF-8, unpaired surrogates, non-finite/overflow/underflow numbers; preserves exact
   signed/unsigned integers; last-wins duplicate keys matches both parsers; keys sorted by UTF-8
   bytes; finite binary64 shortest round-trip formatting. Fuzz and 80 golden vectors cover it.
2. **Legacy conversion hardening:** strict required fields/types (malformed input rejected, no
   defaulted timestamps/versions/experiment ids); bounded converted size; original source kept in
   `payload.legacySource`; source canonical/raw digests kept separate from converted digest.
3. **Case bundle canonical pair integrity:** import rejects non-canonical or mismatched
   `documentCanonical`/`document` pairs before starting a transaction; redaction only exempts the
   exact governed `observations[].documentCanonical` path, not lookalike keys; redaction digest
   write-back/reference updates are transactional and verified by tests.
4. **Telemetry validation tightening:** metric names must be unique contract tokens, metrics
   ≤128, per-metric unit non-empty 1–32 chars, `payload.units` entries non-empty 1–32 chars;
   units remain open opaque labels with no implicit conversion.
5. **External contract differential retained honestly:** pinned HardwareScope 0.10.0 contains
   Rust parser/validator/legacy/telemetry defects documented in
   `docs/hardwarescope-contract-handoff-rc3.md`; FirmwareScope validation was not weakened and
   invalid external telemetry output was not imported. Shared vectors and the conformance harness
   make these external mismatches reproducible.
6. **QML narrow-width fixes** driven by rc.2 screenshot review (Research, Security, Lab) preserve
   the Qt 6.4.2 layout hardening; Qt 6.4.2 container stress and warning gate passed.
7. **Dependency/version/package:** no new runtime dependency; version/branch BOM updated to
   `1.0.0-rc.3`; reproducible executables/archive and extracted package smoke verified; no
   production keys, license selection or public upload.

## 1.0.0-rc.2 audit additions

1. **Intermittent Qt 6.4 Release offscreen GUI SIGSEGV investigated and fixed (root cause demonstrated):** reproduced in an Ubuntu 24.04 Qt 6.4.2 Release container (`18/400` targeted runs; `8–13/100` full suite runs) and diagnosed from cores with Qt debug symbols to `QGridLayoutEngine`/`QQuickGridLayoutItem::stretchFactor`/`QQuickLayout::effectiveSizePolicy_helper`/`QMetaObject::cast` on a stale item owned by the Ghidra detail-tab layout. Dynamic `Repeater` model arrays embedding changing values (`page.detail.instructionCount`, etc.) inside `QtQuick.Layouts` recreated delegates during pending polish. Fixed by constant repeater models/delegate-computed values or plain positioners across Ghidra/Main/Inspector/Compare/Overview/Entropy/Security/Acpi/Executables/Lab/Settings QML; added two-function alternating detail-selection stress and cancellation/close-during-batch/reopen lifecycle GUI tests. Same Qt 6.4.2 environment after fix: 1000/1000 targeted and 100/100 full-suite runs clean with QML warning gate. The third-party Qt 6.4 layout weakness itself is not patched upstream.
2. **Real HardwareScope import/SQLite defect fixed:** observations without a firmware digest (real platform inventory) bound a SQL NULL into `hardware_observations.firmware_sha NOT NULL`; fixed to a non-null empty string with regression tests. No schema change.
3. **Layout/usability fixes from rendered screenshots:** ACPI summary strip no longer overlaps the table layout; Embedded controls wrap and its three-pane workspace scrolls horizontally at narrower widths; Ghidra action/settings/history controls wrap in a vertically scrollable page with responsive panes; central page area clips overflow. QML warning gate clean.
4. **Real cross-application exchange:** actual HardwareScope 0.10.0 metadata exchange verified in isolated scratch stores (15/15 fixture parity, real platform/benchmark/virtual-lab imports/dedupes, negative no-partial-row checks); two contract ambiguities and HardwareScope telemetry external defect recorded. No unilateral v1 semantic change and no HardwareScope repository modification.
5. **Fault injection and migrations:** `tools/run_fault_injection_qualification.py` covers tampered backups/bundles, no-clobber destinations, secret settings, missing/corrupt sources, report no-clobber, RLIMIT_FSIZE insufficient-storage failures with no published manifest/partial artifact, tampered case-bundle/malformed import rejection and logical source integrity. Unit tests cover populated historical project schema v3 and corpus schemas v1/v2 backup/verify/restore with migration only on restored copies and rejection of newer unsupported schemas without mutation.
6. **Endurance/resource measurement:** expanded `firmware_endurance` profiles quick/standard/extended with real synthetic project/corpus/compare/preview/bundle/observation/backup/restore/child-cancel cycles, 5-second RSS/FD/thread/child/temp trajectory, and sequential optional real QEMU/Ghidra acceptance before/after. Single-host bounded qualification, not a multi-day leak guarantee; exact numbers in `docs/endurance-rc2.md`.
7. **Distribution/reproducibility:** checksums generated and verified for the rc.2 archive, extracted packaged smoke and offscreen GUI launch run, executable A/B reproducibility and archive A/B reproducibility verified separately; no public upload, signing key or license selection. Dependency BOM regenerated; offline advisory-feed limitation recorded.

Residual risks: the general Qt 6.4 layout-engine defect is external; HardwareScope binary64 canonicalization and legacy-conversion payload shape need coordinated clarification; HardwareScope telemetry live export is externally blocked; Romanian review CSV is unreviewed machine-assisted; physical desktop/accessibility and owner license/signing/distribution gates remain open. All 0.9.0/rc.1 issues below remain historical fixes.

## Scope and method

Audited the 0.9.0 verified baseline (`665fcae`/code `f925a22`) across parsers, external-tool orchestration, SQLite persistence, virtual-lab isolation, exchange validation, cryptography, redaction, AI loopback boundaries, workspace backup/restore, native QML, CLI dispatch and build/release pipeline. Evidence came from source review, unit/GUI tests, sanitizers, fuzzing, real tool acceptance and benchmark/endurance workloads. Historical 0.8/0.9 verification is preserved in `docs/checkpoint.md`.

## Confirmed defects found and resolved

1. **Private-key PEM temporary-buffer use-after-free (fixed before 0.9.0 release, regression verified in 1.0.0 RC builds):** `EvidenceIntegrity.cpp::loadPrivateKey` passed `pem.toUtf8().constData()` from temporary `QByteArray` to `BIO_new_mem_buf`; ASan caught a heap-use-after-free. Fixed to retain bounded `QByteArray` for BIO lifetime; sanitizer/forensics tests pass. Public-key path already retained its buffer. No custom cryptography; OpenSSL EVP only.
2. **Restore returned stale staging paths:** workspace restore reported staging paths in result JSON after atomic rename; fixed to publish final target paths; GUI/CLI tests cover restored project/corpus/settings paths.
3. **Workspace backup could leave ambiguous error on existing destination:** added explicit early no-clobber refusal before snapshot; staging cleanup leaves no temp siblings.
4. **Settings secret-key filter false positive:** `ai/maxTokens` (a bounded numeric context limit) was rejected because key contains “token”; filter now rejects secret-like key segments/suffixes while allowing documented numeric limit keys. Unit/GUI backup tests pass.
5. **Backup verification symlink order:** corpus component directory real-directory/no-symlink validation now occurs before hashing/copy; read-only SQLite inspection rejects symlink paths.
6. **Project DB backup/restore parent symlink checks:** added parent-directory symlink rejection for backup destination and restore target parent; no-clobber and `O_NOFOLLOW` behavior preserved.
7. **CLI GUI-dispatcher command list missing new families:** `src/app/main.cpp` now explicitly recognizes `interop`, `observation`, `platform`, `impact`, `case`, `campaign`, `evidence`, `workspace`, `search` before GUI/CLI mode selection; CLI help updated.
8. **Localization source gap for `ProjectStore` bare helper:** four new ProjectStore error strings were missing from catalog because updater only scanned `tr[A-Z]` helpers; catalog updated to 6,542 complete messages and `tr` context aligned with existing `fs::ProjectStore` catalog context (runtime lookup consistency improvement).
9. **Global search coverage/infrastructure:** added bounded search over corpus artifacts/components/symbols and knowledge entities for ACPI/AML objects, software components, embedded paths/packages/executables; added explicit exact/substring labels and navigation targets.
10. **Ghidra concurrent runtime/script isolation:** under concurrent real Ghidra acceptance load, parallel batch modules could contend on shared mutable runtime/script paths under the application data root. Fixed `src/ghidra/Ghidra.cpp` to place each analysis's `scripts/`, `runtime/home`, `runtime/config`, `runtime/cache`, `runtime/data` and `runtime/tmp` under its own project directory (also cleaned when the project is removed); updated real acceptance assertions. Two concurrent real Ghidra acceptance processes then each passed 2 cases/153 assertions with multi-module batches (~5.7–5.9 s).

## Verified defensive properties

- **Hostile input/parsers:** checked arithmetic/offset bounds, depth/node/file/section/decompression/time limits, bounded recursion, malformed/truncated handling; libFuzzer smoke covers firmware parser, UEFI/Tiano decompression, embedded formats, lab parsers, exchange/bundle/redaction/manifest/campaign/template JSON. Existing 90k+ iterations with no findings in this release campaign (see checkpoint).
- **Extraction/filesystem:** traversal/absolute-path/symlink/special-file/no-clobber rejection in extraction and restore; `O_NOFOLLOW`/`O_EXCL`/0700 staging; restore failure cleanup only owned staging; source/backup never deleted; workspace backup excludes firmware payloads/keys/raw logs by design.
- **SQLite/persistence:** foreign keys on, WAL/writable-only migrations, transactional case/bundle import, additive v1/v2/v3 corpus migration and project v3→v4 restore-migration tested; read-only modes (`openReadOnly`, read-only health/snapshot) reject old schemas without mutation; backup snapshots use read-only `VACUUM INTO` and digest manifests.
- **Cryptography/redaction:** canonical JSON deterministic; invalid/unsupported signatures/public keys rejected; explicit trusted-key digests only; no key generation/storage CLI; redaction before digest/signature with explicit markers and value-free preview; no signing keys committed. Integrity/signature/trust/correctness states kept separate.
- **AI/external tools:** loopback-only endpoint validation, no credentials/query/redirects, bounded JSON evidence/context, no shell command construction from metadata, fixed QEMU argv/whitelist, no network/USB/host sharing/passthrough, trusted artifact checks, timeout/cancel/cleanup, verified-PID/orphan recovery. External tools remain optional and user-supplied.
- **Native QML/CLI:** QML warnings gate passes; untrusted strings displayed as plain text (HTML reports escape); global search/onboarding overlays use explicit keyboard/Esc/focus and native controls; no web runtime introduced. CLI subprocess acceptance exercises real outputs/exit codes.

## Concurrency/object lifetime audit

- `JobManager` cancels/wait-shuts on destruction; completed callbacks check job presence and cancellation before invoking success; controller workers capture values/snapshots rather than raw document/store pointers; generation counters suppress stale global search/workspace callbacks; image close cancels jobs and clears compare/AI state.
- `ProjectStore`/`CorpusIndex` instances are single-thread/single-connection; background search/health opens isolated read-only connections and closes them before publication. Tests run under ASan/UBSan and TSan (only documented QtNetwork/GLib `integration:tst_ai` exclusion remains; see testing docs). No new broad sanitizer suppressions added.
- Endurance workload 60 cycles/process (`/tmp/opencode/endurance10-final3.json`): FDs 5→5, threads 1→1, children 0→0, no leftover temporary entries, RSS start/peak/end 27,564/27,924/27,924 KiB, cancellation import rejected in 0.269 ms. This is bounded evidence, not a multi-day leak guarantee.

## Residual risks and owner/external gates

- rc.2 exercised real HardwareScope 0.10.0 metadata exchange with recorded contract disagreements and external telemetry-export defect; real telemetry-window live export remains blocked externally.
- Physical desktop, screen-reader, multi-monitor/HiDPI and native Romanian linguistic review remain manual owner gates.
- Virtual-lab validation is x86_64 QEMU 10.2.1 TCG with trusted OVMF/owner apps; not an absolute hypervisor security proof. KVM/other arch/network/USB/host share/passthrough/proprietary firmware remain unsupported.
- Redaction is deterministic pattern/category-based; cannot guarantee discovery of arbitrary unknown/low-entropy secrets. Manual review is required before sharing exports.
- AI evaluation is a small deterministic rubric with loopback gemma3:4b; not a security or accuracy guarantee; `llama-server` absent/mock-only.
- See [limitations.md](limitations.md) and the [release-readiness owner checklist](release-readiness.md) for unresolved gates.
