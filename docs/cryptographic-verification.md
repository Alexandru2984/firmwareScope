# Offline Cryptographic Verification

## 0.6.0 approach

`src/security/CryptoVerification.{h,cpp}` adds explicit offline signature and trust-anchor verification using OpenSSL 3 (`libcrypto`) without changing the read-only structural security inventory. Structural inventory parsing never sets verification or trust booleans; verification is a separate, explicit operation.

## Eight evidence states

| Key | Meaning |
| --- | --- |
| `not_present` | No certificate/PKCS#7/signature evidence was supplied or found in the evaluated item set. |
| `malformed` | Evidence bytes were present but could not be parsed within bounds (truncated/corrupt DER/PEM or invalid structure). |
| `metadata_only` | Structure parsed, but verification is incomplete (for example a non-self-issued leaf without issuer chain, or detached PKCS#7 without content). |
| `signature_valid_untrusted` | Signature arithmetic/digest verified, but no explicit trust anchor was supplied; chain trust is not established. |
| `signature_valid_trusted` | Signature verified and chain validated against an explicitly supplied local trust anchor. |
| `signature_invalid` | Signature arithmetic or content digest failed. |
| `chain_or_trust_invalid` | Signature verified but chain/purpose/validity against the supplied trust-anchor set failed (or the explicit anchor could not be loaded/used). |
| `unsupported` | Recognized but unsupported verification (e.g. PKCS#7 enveloped/encrypted data, or PE Authenticode content-binding not implemented). |

These states are mutually exclusive in results and always labelled in CLI/JSON/GUI. `signature_valid_trusted` means cryptographic chain validation against the *explicitly supplied anchor* only; it does not establish that the signer/software is trustworthy in operation.

## Trust-anchor policy

- Trust anchors come only from explicit `--trust-anchor FILE` paths or a GUI file selection. Bounded regular non-symlink PEM/DER files (≤1 MiB each, ≤64 paths/128 certificates) are loaded into an in-memory `X509_STORE`.
- **No system CA store, default lookup, network revocation/CRL/OCSP, proxy or download is used.** PEM bundle validation rejects malformed files explicitly; an empty anchor list means no trusted chain is established.
- Validity dates are checked at the local clock (can be disabled via API options for deterministic tests); explicit anchors are not silently treated as trusted if chain building fails.

## Verified operations

1. **X.509 certificates** (`verifyCertificate`): DER/PEM leaf parse, X.509 subject/issuer/serial/validity/SHA-256 metadata, self-issued signature verification (`X509_verify`), and chain validation (`X509_verify_cert`) against explicit anchors. A PEM input may contain the leaf followed by intermediate certificates; those are used to build the chain to anchors, never added as implicit trust anchors.
2. **PKCS#7 SignedData** (`verifyPkcs7`): DER/PEM parse, attached-content detection, explicit detached content via `--content`, arithmetic verification (`PKCS7_verify` with `PKCS7_NOVERIFY` for untrusted state), then full chain verification against explicit anchors. Enveloped/encrypted PKCS#7 is reported `unsupported`, not guessed.
3. **Image certificate sets** (`verifyImageCertificates`): verifies certificate DER blobs from the structural security inventory (and optional extra DER blobs) with per-certificate states, state counts and bounded totals. Absence of certificates yields `not_present`; no runtime/Secure Boot/TPM state is inferred.
4. **PE certificate-table metadata** (`verifyPeSignatureMetadata`): parses bounded `WIN_CERTIFICATE` header and embeds/evaluates the PKCS#7 blob if present. Authenticode binds the PE image via `SpcIndirectDataContent` and an image digest excluding check fields; that image-digest binding is **not** implemented. Therefore even when the inner PKCS#7 blob verifies, the PE signature result remains `unsupported` with an explicit warning and `authenticodeDigestVerified=false`; it is never promoted to a verified PE signature.

## CLI

```sh
firmwareScope verify cert leaf.pem --trust-anchor root.pem --json
firmwareScope verify pkcs7 signed.p7 --content payload.bin --trust-anchor root.pem --json
firmwareScope verify pkcs7 signed-attached.p7 --json   # no anchor -> signature_valid_untrusted or metadata_only
firmwareScope verify image firmware.bin --trust-anchor root.pem --json
```

Exit code is 0 when verification completed structurally (even if signature/trust failed, as status is reported in JSON/state); input/usage errors use documented CLI exit codes.

## GUI integration

Security Inventory page has **Verify with trust anchor…** (explicit anchor file picker) and displays verification state/summary and per-certificate state rows in the API/model. The existing structural page still explicitly shows structural verification/trust/runtime counters as zero unless cryptographic verification was separately performed; no automatic background verification occurs on image open.

## Limitations and honest claims

- Real firmware signing keys, vendor PKI chains, UEFI firmware capsule Authenticode/EFI_SIGNATURE_LIST winner rules and Secure Boot policy evaluation are not invented or simulated. A certificate embedded in firmware is structural evidence only.
- PE Authenticode/SPC content-binding verification is not implemented; PE signature claims remain `unsupported`/metadata-only or malformed.
- Revocation, timestamp countersignatures (RFC 3161), OCSP/CRL and trust-on-first-use are not implemented.
- Synthetic test fixtures in `tests/fixtures/crypto/` are original test-only certificates/keys generated locally and contain no secrets or vendor material; tests cover all eight states, wrong anchors, expired-date handling paths, tampered content/certificate bytes, symlink trust-anchor rejection, detached content and the PE Authenticode boundary.
