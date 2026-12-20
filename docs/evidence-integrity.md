# Evidence Integrity, Signatures, Redaction and Portable Case Bundles (0.9.0)

## 1.0.0-rc.3 verification status

- Evidence manifests/case bundles/signatures continue to use the historical canonical
  `canonicalJson` profile (Qt UTF-16 key order), unchanged for verification compatibility.
- Case bundles now carry governed `observations[].documentCanonical` bytes using
  `firmwarescope.exchange.canonical-json.v1`; redaction canonicalizes embedded exchange documents
  only under the exact bundle path, regenerates the canonical digest and updates linked evidence/
  case observation digests transactionally, while import rejects mismatched `document` /
  `documentCanonical` pairs. Regression tests cover redaction-adjusted identity, mismatch refusal,
  and lookalike keys outside the governed path.
- Historical rc.1/rc.2 observation rows keyed by the prior Qt digest still deduplicate through
  `priorQtCanonicalSha256` without rewriting stored rows; new canonical digests are stored for new
  imports. See `docs/exchange-canonicalization.md`, `docs/qualification-rc3.md`.

## 1.0.0-rc.2 verification status

Evidence/signature/redaction schemas are unchanged (project schema 4, corpus schema 3, portable metadata-only case bundles v2). rc.2 fault-injection qualification re-verified tampered backup/bundle rejection, no-clobber export/restore, secret-settings refusal, missing/corrupt source inspection and transient write-limit failures with no partial published manifest/artifact; unit migration tests cover populated historical project/corpus backup+restore with migration only on restored copies and newer-schema rejection. Real HardwareScope metadata acceptance verified provenance/redaction preservation for metadata-only observations without claiming signature trust or factual accuracy. No production keys exist in the repository. See `docs/fault-injection-rc2.md`.

## 1.0.0-rc.1 verification status

Contract/schema behavior is unchanged and preserved in 1.0.0-rc.1. Workspace backup manifest integrity is a separate mechanism (not a portable case bundle/signature): `workspace verify` checks manifest/component SHA-256 + SQLite integrity, while `case bundle verify` keeps manifest integrity, Ed25519 signature validity, explicit signer trust and factual correctness separate. Release candidate CLI acceptance re-verified signed/redacted bundle export/verify/inspect/tamper/import/overwrite and metadata-only workspace backup/restore with new 1.0 tests; no production key material exists in the repository.



FirmwareScope 0.9.0 separates four distinct questions: manifest/content **integrity**, cryptographic **signature validity**, **signer trust** and **factual correctness**. None is inferred from another. Implementation: `src/forensics/EvidenceIntegrity.{h,cpp}` (canonical manifests, Ed25519, redaction) and `src/forensics/CaseWorkflow.{h,cpp}` (case bundles, verification/import). Only OpenSSL EVP is used (`ed25519`); no other signature algorithm is claimed.

## Canonical manifests

`EvidenceManifest` (`firmwarescope.evidence.manifest.v1`) has `manifestId`, `subject`, `createdAt`, optional `metadata` and up to bounded entries with `id`, `kind` (`firmware_artifact_reference`, `observation_summary`, `experiment_result`, `campaign_summary`, `report_section`, `case_metadata`, `attachment_reference`), `domain`, safe `logicalPath`, `mediaType`, `sha256`, `bytes` and metadata. `buildEvidenceManifest` hashes each supplied content item and computes the canonical manifest bytes and `manifestSha256`; logical paths reject traversal/unsafe names and lengths. `verifyEvidenceManifest(manifest, contents)` checks entry digests and sizes against caller-supplied content and returns `integrityStatus=verified|failed` plus per-entry lists. It never writes or executes content. `evidenceManifestFromJson`/`loadEvidenceManifestFile` validate schema, bounds, lowercase SHA-256, entry ids and logical paths; malformed manifests are rejected.

## Ed25519 signatures and explicit trust

`signEvidenceManifest` signs the canonical manifest digest with a caller-supplied PKCS#8 PEM Ed25519 private key; `evidenceSignatureFromBytes` validates schema/algorithm/public-key markers/base64 bounds. `verifyEvidenceManifestSignature` verifies the Ed25519 signature over the canonical manifest digest and reports:

- `signatureStatus`: `absent`, `valid`, `invalid` or `unsupported` (unsupported algorithms are reported explicitly, not treated as valid).
- `signerStatus`: `absent`, `unknown`, `known_untrusted`, `trusted` or `unsupported`.
- `signerKnown` true only when the public-key SHA-256 equals an explicitly supplied known-key digest or trusted-key digest; `signerTrusted` true only when it is in the explicit trusted list.

There is no automatic key discovery, key generation/storage CLI, system trust-store use, network fetch or "TOFU" trust. `generateEphemeralTestKeyPair` is a C++ test/API helper only; CLI acceptance generates a throwaway key with local `openssl` and never commits it. A valid signature proves possession of the signing key over those manifest bytes only; it does not prove signer identity/trust, factual correctness, completeness, or that omitted evidence is absent. Verification summary strings and JSON preserve these separations and limitations.

## Deterministic redaction before digests/signatures

Redaction (`applyRedaction`, `previewRedaction`, policy defaults in `ForensicsTypes.h`) runs **before** canonical manifest/signature generation. Categories and explicit markers `[REDACTED:<category>]` include filesystem paths, serial numbers, SMBIOS UUIDs, hostnames, usernames, MAC addresses, storage IDs, NVRAM values and (opt-in) analyst notes, telemetry values and software lists. Default policy redacts paths/serial/UUID/hostname/username/MAC/storage/NVRAM; notes/telemetry/software require explicit opt-in (`--redact-notes`, `--redact-telemetry-values`, `--redact-software`). Preview returns only paths, categories and counts—never original values; replacement handles both whole values and embedded quoting/whitespace variants while idempotently preserving existing markers. The QA/bundle tests verify secret notes and private paths disappear from bundle bytes, private key material is never included, and preview output contains no secret value.

## Portable case bundle format v2

`exportCaseBundle` builds a single metadata-only JSON file (`firmwarescope.investigation.bundle.v2`, case bundle format version 2) containing case metadata, evidence records, hypotheses, findings, evidence links, report summary, optional platform comparisons/change-impact/experiment comparisons, redaction summary, limitations and bundled metadata-only observation/experiment/campaign sections. It never embeds firmware bytes, raw serial logs, NVRAM values, private keys or host credentials; `verifyCaseBundleBytes` reports `metadataOnly=true`, `containsFirmwareBytes=false`.

The bundle contains a canonical manifest over its metadata sections (`manifestSha256`) and optional `signature`. When redaction modifies an embedded observation document, its canonical digest changes; the exporter deterministically adjusts the corresponding observation/evidence digests and records `digestAdjustedForRedaction`/`redactedContentDigest` plus an adjustment count so evidence resolution remains consistent after import without retaining redacted content. `verifyCaseBundleBytes` is a pure read-only operation: it parses with bounds, recomputes section digests, verifies the signature if present, reports integrity/signature/signer states separately, and rejects malformed/tampered bundles; it never writes or extracts sections. `inspect` is standalone and does not require a corpus; `verify` supports `--trusted-key-sha256`, `--known-key-sha256`, `--require-signature` and `--require-trusted-signer`.

`importCaseBundle` first verifies the bundle; failed integrity, missing required signature or untrusted signer requirements reject before any database change. Valid imports use `CorpusIndex::importCaseBundleTransaction` (single SQLite transaction), refuse duplicate case IDs or unsafe logical references, import metadata-only observation documents (deduplicated if a matching canonical observation already exists), preserve evidence links/findings/hypotheses and record a bundle verification row in `bundle_verifications`. Re-importing the same case fails without mutation; tampered bundles leave the target corpus unchanged. Unit tests and `tools/run_forensics_cli_acceptance.py` exercise signed/unsigned export, trust/unknown/invalid states, redaction, standalone verify/inspect, tamper rejection, transactional import, duplicate refusal and verification-history persistence.

Limitations: structural/integrity verification is not authenticity or factual review; Ed25519 verification depends on OpenSSL 3 and explicit key digests; the bundle is JSON not an archive and has no compression/encryption; text redaction uses documented deterministic patterns and cannot guarantee detection of arbitrary low-entropy secrets or secrets in fields outside the documented categories (review bundles before external sharing). Redaction policy choices and limitations are recorded in bundle metadata, and native-speaker/manual privacy review remains a human responsibility.
