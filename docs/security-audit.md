# 1.0.0-rc.1 Security, Reliability and Concurrency Audit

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

- Live HardwareScope Rust integration remains unverified (artifacts unavailable); synthetic fixtures/schema/validator only.
- Physical desktop, screen-reader, multi-monitor/HiDPI and native Romanian linguistic review remain manual owner gates.
- Virtual-lab validation is x86_64 QEMU 10.2.1 TCG with trusted OVMF/owner apps; not an absolute hypervisor security proof. KVM/other arch/network/USB/host share/passthrough/proprietary firmware remain unsupported.
- Redaction is deterministic pattern/category-based; cannot guarantee discovery of arbitrary unknown/low-entropy secrets. Manual review is required before sharing exports.
- AI evaluation is a small deterministic rubric with loopback gemma3:4b; not a security or accuracy guarantee; `llama-server` absent/mock-only.
- See [limitations.md](limitations.md) and the [release-readiness owner checklist](release-readiness.md) for unresolved gates.
