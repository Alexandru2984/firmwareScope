#include "security/CryptoVerification.h"

#include "core/Hash.h"

#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QSet>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cstring>
#include <memory>

namespace fs {
namespace {

QString trCrypto(const char *text)
{
    return QCoreApplication::translate("CryptoVerification", text);
}

using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
using Pkcs7Ptr = std::unique_ptr<PKCS7, decltype(&PKCS7_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using StorePtr = std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)>;
using StoreCtxPtr = std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

QString opensslErrorString()
{
    const unsigned long err = ERR_get_error();
    if (err == 0)
        return {};
    char buf[256] = {};
    ERR_error_string_n(err, buf, sizeof(buf));
    return QString::fromLatin1(buf);
}

QString x509NameText(X509_NAME *name)
{
    if (!name)
        return {};
    BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
    if (!bio)
        return {};
    if (X509_NAME_print_ex(bio.get(), name, 0, XN_FLAG_RFC2253) < 0)
        return {};
    char *data = nullptr;
    const long len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || !data)
        return {};
    return QString::fromLatin1(data, static_cast<int>(std::min<long>(len, 1024)));
}

QString asn1TimeText(const ASN1_TIME *time)
{
    if (!time)
        return {};
    BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free);
    if (!bio)
        return {};
    if (ASN1_TIME_print(bio.get(), time) != 1)
        return {};
    char *data = nullptr;
    const long len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || !data)
        return {};
    return QString::fromLatin1(data, static_cast<int>(std::min<long>(len, 128)));
}

QString serialHex(X509 *cert)
{
    const ASN1_INTEGER *serial = X509_get0_serialNumber(cert);
    if (!serial)
        return {};
    BIGNUM *bn = ASN1_INTEGER_to_BN(serial, nullptr);
    if (!bn)
        return {};
    char *hex = BN_bn2hex(bn);
    BN_free(bn);
    if (!hex)
        return {};
    const QString out = QString::fromLatin1(hex).toUpper();
    OPENSSL_free(hex);
    return out.left(256);
}

QString sha256OfDer(const QByteArray &der)
{
    return sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(der.constData()), static_cast<size_t>(der.size())));
}

X509Ptr parseCertificateDer(const QByteArray &der)
{
    if (der.isEmpty() || der.size() > 1024 * 1024)
        return {nullptr, &X509_free};
    const unsigned char *p = reinterpret_cast<const unsigned char *>(der.constData());
    const unsigned char *end = p + der.size();
    X509 *cert = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    if (!cert)
        return {nullptr, &X509_free};
    if (p != end) {
        X509_free(cert);
        return {nullptr, &X509_free};
    }
    return {cert, &X509_free};
}

QVector<QByteArray> pemToDers(const QByteArray &pem, bool *ok = nullptr)
{
    QVector<QByteArray> out;
    if (ok)
        *ok = false;
    BioPtr bio(BIO_new_mem_buf(pem.constData(), static_cast<int>(std::min<qsizetype>(pem.size(), 1024 * 1024))), &BIO_free);
    if (!bio)
        return out;
    int guard = 0;
    while (X509 *raw = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)) {
        X509Ptr cert(raw, &X509_free);
        const int len = i2d_X509(cert.get(), nullptr);
        if (len <= 0 || len > 1024 * 1024)
            break;
        QByteArray der(len, '\0');
        unsigned char *p = reinterpret_cast<unsigned char *>(der.data());
        if (i2d_X509(cert.get(), &p) != len)
            break;
        out.append(der);
        if (++guard >= 64)
            break;
    }
    ERR_clear_error();
    if (ok)
        *ok = !out.isEmpty();
    return out;
}

bool loadDerCertificates(const QStringList &paths, QVector<QByteArray> &out, QStringList &warnings, QString &error,
                         const CancellationToken &token)
{
    out.clear();
    warnings.clear();
    if (paths.size() > 64) {
        error = trCrypto("Too many trust-anchor files were supplied (maximum 64).");
        return false;
    }
    for (const QString &path : paths) {
        token.throwIfCancelled();
        const QFileInfo fi(path.trimmed());
        if (path.trimmed().isEmpty() || !fi.exists() || fi.isSymLink() || !fi.isFile()) {
            error = trCrypto("Trust anchor '%1' is missing, not a regular file or is a symbolic link.").arg(path);
            return false;
        }
        if (fi.size() <= 0 || fi.size() > 1024 * 1024) {
            error = trCrypto("Trust anchor '%1' is empty or exceeds the 1 MiB bound.").arg(path);
            return false;
        }
        QFile f(fi.absoluteFilePath());
        if (!f.open(QIODevice::ReadOnly)) {
            error = trCrypto("Cannot open trust anchor '%1': %2").arg(path, f.errorString());
            return false;
        }
        const QByteArray data = f.read(1024 * 1024 + 1);
        if (data.size() > 1024 * 1024) {
            error = trCrypto("Trust anchor '%1' exceeded its bounded read size.").arg(path);
            return false;
        }
        if (data.contains("-----BEGIN CERTIFICATE-----")) {
            bool pemOk = false;
            const QVector<QByteArray> ders = pemToDers(data, &pemOk);
            if (!pemOk) {
                error = trCrypto("Trust anchor '%1' does not contain a parseable PEM certificate.").arg(path);
                return false;
            }
            for (const QByteArray &d : ders) {
                if (out.size() >= 128) {
                    warnings.append(trCrypto("Trust anchor list capped at 128 certificates."));
                    break;
                }
                out.append(d);
            }
        } else {
            if (!parseCertificateDer(data)) {
                error = trCrypto("Trust anchor '%1' is not a valid DER X.509 certificate.").arg(path);
                return false;
            }
            if (out.size() >= 128) {
                warnings.append(trCrypto("Trust anchor list capped at 128 certificates."));
                break;
            }
            out.append(data);
        }
    }
    if (out.isEmpty()) {
        error = trCrypto("No trust anchor certificate was loaded from the supplied paths.");
        return false;
    }
    return true;
}

StorePtr buildStore(const QVector<QByteArray> &anchorDers)
{
    StorePtr store(X509_STORE_new(), &X509_STORE_free);
    if (!store)
        return store;
    for (const QByteArray &der : anchorDers) {
        X509Ptr cert = parseCertificateDer(der);
        if (!cert)
            continue;
        X509_STORE_add_cert(store.get(), cert.get());
    }
    ERR_clear_error();
    return store;
}

CertificateVerificationResult metadataFor(X509 *cert, const QByteArray &der)
{
    CertificateVerificationResult r;
    r.parsed = true;
    r.subject = x509NameText(X509_get_subject_name(cert));
    r.issuer = x509NameText(X509_get_issuer_name(cert));
    r.serialHex = serialHex(cert);
    r.notBefore = asn1TimeText(X509_get0_notBefore(cert));
    r.notAfter = asn1TimeText(X509_get0_notAfter(cert));
    r.sha256 = sha256OfDer(der);
    return r;
}

bool validityPeriodOk(X509 *cert)
{
    return X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 && X509_cmp_current_time(X509_get0_notAfter(cert)) > 0;
}

bool verifySelfSignature(X509 *cert)
{
    PkeyPtr key(X509_get_pubkey(cert), &EVP_PKEY_free);
    if (!key)
        return false;
    const int rc = X509_verify(cert, key.get());
    ERR_clear_error();
    return rc == 1;
}

bool verifyChainToAnchors(X509 *leaf, const QVector<QByteArray> &anchorDers, bool checkTime, QString &error)
{
    if (anchorDers.isEmpty()) {
        error = trCrypto("No explicit trust anchor was supplied.");
        return false;
    }
    StorePtr store = buildStore(anchorDers);
    if (!store) {
        error = trCrypto("Could not initialize the X.509 trust store.");
        return false;
    }
    StoreCtxPtr ctx(X509_STORE_CTX_new(), &X509_STORE_CTX_free);
    if (!ctx) {
        error = trCrypto("Could not initialize the X.509 chain context.");
        return false;
    }
    if (X509_STORE_CTX_init(ctx.get(), store.get(), leaf, nullptr) != 1) {
        error = trCrypto("Could not initialize X.509 chain validation.");
        return false;
    }
    if (!checkTime)
        X509_STORE_CTX_set_flags(ctx.get(), X509_V_FLAG_NO_CHECK_TIME);
    const int rc = X509_verify_cert(ctx.get());
    if (rc != 1) {
        const int err = X509_STORE_CTX_get_error(ctx.get());
        const char *msg = X509_verify_cert_error_string(err);
        error = trCrypto("Certificate chain validation failed: %1").arg(QString::fromLatin1(msg ? msg : "unknown error"));
        ERR_clear_error();
        return false;
    }
    ERR_clear_error();
    return true;
}

QByteArray pemOrDerData(const QByteArray &input)
{
    return input;
}

bool extractAllCertsFromPkcs7(PKCS7 *p7, QVector<QByteArray> &ders)
{
    ders.clear();
    if (!p7 || !PKCS7_type_is_signed(p7))
        return false;
    STACK_OF(X509) *certs = p7->d.sign->cert;
    if (!certs)
        return true;
    const int n = sk_X509_num(certs);
    for (int i = 0; i < n && i < 128; ++i) {
        X509 *cert = sk_X509_value(certs, i);
        if (!cert)
            continue;
        const int len = i2d_X509(cert, nullptr);
        if (len <= 0 || len > 1024 * 1024)
            continue;
        QByteArray der(len, '\0');
        unsigned char *p = reinterpret_cast<unsigned char *>(der.data());
        if (i2d_X509(cert, &p) == len)
            ders.append(der);
    }
    return true;
}

void appendUniqueError(QStringList &errors, const QString &e)
{
    if (!e.isEmpty() && !errors.contains(e))
        errors.append(e);
}

} // namespace

QString cryptoEvidenceStateKey(CryptoEvidenceState state)
{
    switch (state) {
    case CryptoEvidenceState::NotPresent: return QStringLiteral("not_present");
    case CryptoEvidenceState::Malformed: return QStringLiteral("malformed");
    case CryptoEvidenceState::MetadataOnly: return QStringLiteral("metadata_only");
    case CryptoEvidenceState::SignatureValidUntrusted: return QStringLiteral("signature_valid_untrusted");
    case CryptoEvidenceState::SignatureValidTrusted: return QStringLiteral("signature_valid_trusted");
    case CryptoEvidenceState::SignatureInvalid: return QStringLiteral("signature_invalid");
    case CryptoEvidenceState::ChainOrTrustInvalid: return QStringLiteral("chain_or_trust_invalid");
    case CryptoEvidenceState::Unsupported: return QStringLiteral("unsupported");
    }
    return QStringLiteral("unsupported");
}

QString cryptoEvidenceStateLabel(CryptoEvidenceState state)
{
    switch (state) {
    case CryptoEvidenceState::NotPresent: return trCrypto("No signature/certificate evidence present");
    case CryptoEvidenceState::Malformed: return trCrypto("Malformed cryptographic evidence");
    case CryptoEvidenceState::MetadataOnly: return trCrypto("Parsed metadata only; verification incomplete");
    case CryptoEvidenceState::SignatureValidUntrusted: return trCrypto("Signature valid; no trusted anchor chain established");
    case CryptoEvidenceState::SignatureValidTrusted: return trCrypto("Signature valid and chain trusted by explicit anchor");
    case CryptoEvidenceState::SignatureInvalid: return trCrypto("Signature or digest invalid");
    case CryptoEvidenceState::ChainOrTrustInvalid: return trCrypto("Signature valid but chain/trust validation failed");
    case CryptoEvidenceState::Unsupported: return trCrypto("Unsupported or unverified cryptographic method");
    }
    return trCrypto("Unsupported or unverified cryptographic method");
}

bool cryptoStateIsTrusted(CryptoEvidenceState state) noexcept
{
    return state == CryptoEvidenceState::SignatureValidTrusted;
}

TrustAnchorLoadResult loadTrustAnchors(const QStringList &paths, const CancellationToken &token)
{
    TrustAnchorLoadResult result;
    try {
        QString error;
        if (!loadDerCertificates(paths, result.derCertificates, result.warnings, error, token)) {
            result.error = error.toUtf8();
            return result;
        }
        result.ok = true;
        for (const QString &p : paths)
            result.sources.append(QFileInfo(p).absoluteFilePath());
    } catch (const Cancelled &) {
        throw;
    }
    return result;
}

CertificateVerificationResult verifyCertificate(const QByteArray &certificate, const CryptoVerifyOptions &options,
                                                const CancellationToken &token)
{
    CertificateVerificationResult result;
    if (certificate.isEmpty()) {
        result.state = CryptoEvidenceState::NotPresent;
        result.errors.append(trCrypto("No certificate bytes were supplied."));
        return result;
    }
    token.throwIfCancelled();
    if (certificate.size() > 1024 * 1024) {
        result.state = CryptoEvidenceState::Malformed;
        result.errors.append(trCrypto("Certificate exceeds the 1 MiB parse bound."));
        return result;
    }
    QByteArray der = certificate;
    QVector<QByteArray> chainExtras;
    if (certificate.contains("-----BEGIN CERTIFICATE-----")) {
        bool pemOk = false;
        const QVector<QByteArray> ders = pemToDers(certificate, &pemOk);
        if (!pemOk) {
            result.state = CryptoEvidenceState::Malformed;
            result.errors.append(trCrypto("PEM certificate could not be parsed."));
            return result;
        }
        der = ders.front();
        for (int i = 1; i < ders.size(); ++i)
            chainExtras.append(ders.at(i));
    }
    X509Ptr cert = parseCertificateDer(der);
    if (!cert) {
        result.state = CryptoEvidenceState::Malformed;
        result.errors.append(trCrypto("DER X.509 certificate could not be parsed."));
        return result;
    }
    result = metadataFor(cert.get(), der);
    result.selfIssued = X509_check_issued(cert.get(), cert.get()) == X509_V_OK;
    if (options.checkValidityPeriod) {
        result.validityChecked = true;
        result.validityOk = validityPeriodOk(cert.get());
        if (!result.validityOk)
            result.warnings.append(trCrypto("Certificate is outside its validity period at the current clock."));
    }
    QVector<QByteArray> anchors;
    QString anchorError;
    if (!options.trustAnchorPaths.isEmpty()) {
        if (!loadDerCertificates(options.trustAnchorPaths, anchors, result.warnings, anchorError, token)) {
            result.state = CryptoEvidenceState::ChainOrTrustInvalid;
            result.errors.append(anchorError);
            return result;
        }
        for (const QByteArray &extra : chainExtras)
            anchors.append(extra);
    }
    if (result.selfIssued) {
        result.signatureValid = verifySelfSignature(cert.get());
        if (!result.signatureValid) {
            result.state = CryptoEvidenceState::SignatureInvalid;
            result.errors.append(trCrypto("Self-issued certificate signature does not verify."));
            return result;
        }
    } else {
        result.signatureValid = false;
    }
    if (anchors.isEmpty()) {
        if (result.selfIssued) {
            result.state = CryptoEvidenceState::SignatureValidUntrusted;
            result.warnings.append(trCrypto("Self-signature verified, but no explicit trust anchor was supplied and no chain trust is established."));
        } else {
            result.state = CryptoEvidenceState::MetadataOnly;
            result.warnings.append(trCrypto("Issuer certificate was not supplied; signature/chain verification requires an explicit trust chain."));
        }
        return result;
    }
    QString chainErr;
    result.chainTrusted = verifyChainToAnchors(cert.get(), anchors, options.checkValidityPeriod, chainErr);
    if (!result.chainTrusted) {
        result.state = CryptoEvidenceState::ChainOrTrustInvalid;
        appendUniqueError(result.errors, chainErr);
        return result;
    }
    result.signatureValid = true;
    result.state = CryptoEvidenceState::SignatureValidTrusted;
    return result;
}

Pkcs7VerificationResult verifyPkcs7(const QByteArray &pkcs7Bytes, const CryptoVerifyOptions &options,
                                    const CancellationToken &token)
{
    Pkcs7VerificationResult result;
    if (pkcs7Bytes.isEmpty()) {
        result.state = CryptoEvidenceState::NotPresent;
        result.errors.append(trCrypto("No PKCS#7 bytes were supplied."));
        return result;
    }
    if (pkcs7Bytes.size() > options.maxPkcs7Bytes) {
        result.state = CryptoEvidenceState::Malformed;
        result.errors.append(trCrypto("PKCS#7 object exceeds the configured parse bound."));
        return result;
    }
    QByteArray der = pkcs7Bytes;
    if (pkcs7Bytes.contains("-----BEGIN PKCS7-----")) {
        BioPtr bio(BIO_new_mem_buf(pkcs7Bytes.constData(), static_cast<int>(pkcs7Bytes.size())), &BIO_free);
        Pkcs7Ptr parsedBio(bio ? PEM_read_bio_PKCS7(bio.get(), nullptr, nullptr, nullptr) : nullptr, &PKCS7_free);
        if (!parsedBio) {
            result.state = CryptoEvidenceState::Malformed;
            result.errors.append(trCrypto("PEM PKCS#7 object could not be parsed."));
            ERR_clear_error();
            return result;
        }
        const int len = i2d_PKCS7(parsedBio.get(), nullptr);
        if (len <= 0 || len > options.maxPkcs7Bytes) {
            result.state = CryptoEvidenceState::Malformed;
            result.errors.append(trCrypto("PKCS#7 object could not be re-encoded within bounds."));
            return result;
        }
        der.resize(len);
        unsigned char *p = reinterpret_cast<unsigned char *>(der.data());
        if (i2d_PKCS7(parsedBio.get(), &p) != len) {
            result.state = CryptoEvidenceState::Malformed;
            result.errors.append(trCrypto("PKCS#7 re-encoding failed."));
            return result;
        }
    }
    const unsigned char *p = reinterpret_cast<const unsigned char *>(der.constData());
    const unsigned char *end = p + der.size();
    Pkcs7Ptr p7(d2i_PKCS7(nullptr, &p, static_cast<long>(der.size())), &PKCS7_free);
    if (!p7 || p != end) {
        result.state = CryptoEvidenceState::Malformed;
        result.errors.append(trCrypto("DER PKCS#7 object could not be parsed."));
        ERR_clear_error();
        return result;
    }
    result.parsed = true;
    if (!PKCS7_type_is_signed(p7.get())) {
        result.state = CryptoEvidenceState::Unsupported;
        result.errors.append(trCrypto("Only PKCS#7 SignedData verification is supported; other PKCS#7 content types are reported unsupported."));
        return result;
    }
    if (p7->d.sign && p7->d.sign->signer_info)
        result.signerCount = sk_PKCS7_SIGNER_INFO_num(p7->d.sign->signer_info);
    QVector<QByteArray> embeddedCerts;
    extractAllCertsFromPkcs7(p7.get(), embeddedCerts);
    result.embeddedCertificateCount = embeddedCerts.size();
    if (embeddedCerts.size() > std::max(1, options.maxCertificates)) {
        result.warnings.append(trCrypto("Embedded certificate list was capped at %1 entries.").arg(std::max(1, options.maxCertificates)));
        embeddedCerts = embeddedCerts.mid(0, std::max(1, options.maxCertificates));
    }
    for (const QByteArray &cder : embeddedCerts) {
        X509Ptr cert = parseCertificateDer(cder);
        if (cert)
            result.embeddedCertificates.append(metadataFor(cert.get(), cder));
    }
    // Detect attached content without relying on caller-provided bytes.
    if (p7->d.sign && p7->d.sign->contents && PKCS7_type_is_data(p7->d.sign->contents) &&
        p7->d.sign->contents->d.data && p7->d.sign->contents->d.data->length > 0) {
        result.attachedContentPresent = true;
    }
    const bool useDetached = !options.detachedContent.isEmpty();
    result.detachedContentUsed = useDetached;
    if (!result.attachedContentPresent && !useDetached) {
        result.state = CryptoEvidenceState::MetadataOnly;
        result.warnings.append(trCrypto("Parsed PKCS#7 metadata, but no attached or supplied detached content exists to verify."));
        return result;
    }
    BioPtr inBio(nullptr, &BIO_free);
    if (useDetached)
        inBio.reset(BIO_new_mem_buf(options.detachedContent.constData(), static_cast<int>(std::min<qsizetype>(options.detachedContent.size(), 64 * 1024 * 1024))));
    token.throwIfCancelled();
    BIO *in = inBio.get();
    // Arithmetic signature verification independent of trust anchors.
    ERR_clear_error();
    const int sigRc = PKCS7_verify(p7.get(), nullptr, nullptr, in, nullptr, PKCS7_NOVERIFY | PKCS7_BINARY);
    if (sigRc != 1) {
        result.signatureValid = false;
        result.state = CryptoEvidenceState::SignatureInvalid;
        const QString oe = opensslErrorString();
        result.errors.append(oe.isEmpty() ? trCrypto("PKCS#7 signature or content digest does not verify.")
                                          : trCrypto("PKCS#7 signature or content digest does not verify: %1").arg(oe));
        ERR_clear_error();
        return result;
    }
    result.signatureValid = true;
    QVector<QByteArray> anchors;
    if (!options.trustAnchorPaths.isEmpty()) {
        QString anchorError;
        if (!loadDerCertificates(options.trustAnchorPaths, anchors, result.warnings, anchorError, token)) {
            result.state = CryptoEvidenceState::ChainOrTrustInvalid;
            result.errors.append(anchorError);
            return result;
        }
    }
    if (anchors.isEmpty()) {
        result.state = CryptoEvidenceState::SignatureValidUntrusted;
        result.warnings.append(trCrypto("PKCS#7 signature verifies, but no explicit trust anchor was supplied and no chain trust is established."));
    } else {
        StorePtr store = buildStore(anchors);
        if (!store) {
            result.state = CryptoEvidenceState::ChainOrTrustInvalid;
            result.errors.append(trCrypto("Could not initialize the trust store for PKCS#7 verification."));
            return result;
        }
        // Reset the detached BIO so it can be read again.
        if (useDetached)
            inBio.reset(BIO_new_mem_buf(options.detachedContent.constData(), static_cast<int>(std::min<qsizetype>(options.detachedContent.size(), 64 * 1024 * 1024))));
        ERR_clear_error();
        const int trustRc = PKCS7_verify(p7.get(), nullptr, store.get(), useDetached ? inBio.get() : nullptr, nullptr, PKCS7_BINARY);
        if (trustRc != 1) {
            result.state = CryptoEvidenceState::ChainOrTrustInvalid;
            const QString oe = opensslErrorString();
            result.errors.append(oe.isEmpty() ? trCrypto("PKCS#7 chain validation against explicit anchors failed.")
                                              : trCrypto("PKCS#7 chain validation against explicit anchors failed: %1").arg(oe));
            ERR_clear_error();
        } else {
            result.chainTrusted = true;
            result.state = CryptoEvidenceState::SignatureValidTrusted;
        }
    }
    // Populate per-signer metadata (signature arithmetic already applies to the SignedData as a whole).
    if (p7->d.sign && p7->d.sign->signer_info) {
        for (int i = 0; i < sk_PKCS7_SIGNER_INFO_num(p7->d.sign->signer_info) && i < 32; ++i) {
            PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(p7->d.sign->signer_info, i);
            if (!si)
                continue;
            X509 *signer = PKCS7_cert_from_signer_info(p7.get(), si);
            if (!signer)
                continue;
            const int len = i2d_X509(signer, nullptr);
            if (len <= 0 || len > 1024 * 1024)
                continue;
            QByteArray sder(len, '\0');
            unsigned char *sp = reinterpret_cast<unsigned char *>(sder.data());
            if (i2d_X509(signer, &sp) != len)
                continue;
            CertificateVerificationResult cr = metadataFor(signer, sder);
            cr.signatureValid = result.signatureValid;
            cr.chainTrusted = result.chainTrusted;
            cr.state = result.state == CryptoEvidenceState::SignatureValidTrusted     ? CryptoEvidenceState::SignatureValidTrusted
                       : result.state == CryptoEvidenceState::SignatureValidUntrusted ? CryptoEvidenceState::SignatureValidUntrusted
                                                                                      : result.state;
            result.signerCertificates.append(cr);
        }
    }
    return result;
}

PeSignatureVerificationResult verifyPeSignatureMetadata(const ExecutableInfo &info, const QByteArray &peBytes,
                                                        const CryptoVerifyOptions &options, const CancellationToken &token)
{
    PeSignatureVerificationResult result;
    if (!info.hasCertificateTable || info.certificateSize == 0) {
        result.state = CryptoEvidenceState::NotPresent;
        result.detail = trCrypto("No PE/COFF certificate table is present in parsed metadata.");
        return result;
    }
    result.certificateTablePresent = true;
    if (info.certificateOffset > static_cast<uint64_t>(peBytes.size()) ||
        info.certificateSize > static_cast<uint64_t>(peBytes.size()) - info.certificateOffset) {
        result.state = CryptoEvidenceState::Malformed;
        result.errors.append(trCrypto("PE certificate table offset/size lies outside the supplied executable bytes."));
        return result;
    }
    if (info.certificateSize < 8) {
        result.state = CryptoEvidenceState::Malformed;
        result.errors.append(trCrypto("PE WIN_CERTIFICATE header is truncated."));
        return result;
    }
    const uint8_t *p = reinterpret_cast<const uint8_t *>(peBytes.constData()) + info.certificateOffset;
    auto read32 = [&](uint64_t off) -> uint32_t {
        return uint32_t(p[off]) | (uint32_t(p[off + 1]) << 8) | (uint32_t(p[off + 2]) << 16) | (uint32_t(p[off + 3]) << 24);
    };
    const uint32_t length = read32(0);
    const uint16_t revision = static_cast<uint16_t>(p[4] | (uint16_t(p[5]) << 8));
    const uint16_t type = static_cast<uint16_t>(p[6] | (uint16_t(p[7]) << 8));
    if (length < 8 || length > info.certificateSize) {
        result.state = CryptoEvidenceState::Malformed;
        result.errors.append(trCrypto("PE WIN_CERTIFICATE length is invalid or exceeds the certificate table."));
        return result;
    }
    result.winCertificateParsed = true;
    result.detail = trCrypto("WIN_CERTIFICATE revision %1, type %2, length %3.").arg(revision).arg(type).arg(length);
    if (type != 2) {
        result.state = CryptoEvidenceState::Unsupported;
        result.errors.append(trCrypto("WIN_CERTIFICATE type is not PKCS#7 SignedData (type 2)."));
        return result;
    }
    const QByteArray blob(reinterpret_cast<const char *>(p + 8), static_cast<qsizetype>(length - 8));
    result.pkcs7 = verifyPkcs7(blob, options, token);
    result.state = result.pkcs7.state;
    // Authenticode SPC indirect digest binds the PE image bytes, not just the PKCS#7 blob. Without
    // parsing and checking SpcIndirectDataContent we never promote the result to content-verified.
    result.authenticodeContentBoundaryKnown = false;
    result.authenticodeDigestVerified = false;
    if (result.state == CryptoEvidenceState::SignatureValidTrusted ||
        result.state == CryptoEvidenceState::SignatureValidUntrusted) {
        result.detail = trCrypto("PKCS#7 blob signature arithmetic was evaluated, but Authenticode PE digest binding (SpcIndirectDataContent over the image excluding checksum/certificate-table fields) was not verified; the PE image signature is therefore not claimed valid.");
        result.state = CryptoEvidenceState::Unsupported;
        result.warnings.append(trCrypto("Authenticode content-boundary digest verification is unsupported; only metadata/PKCS#7 blob evaluation is reported."));
    }
    return result;
}

CryptoImageVerificationResult verifyImageCertificates(const SecurityInventoryResult &security,
                                                      const QVector<QByteArray> &extraDer,
                                                      const CryptoVerifyOptions &options, const CancellationToken &token)
{
    CryptoImageVerificationResult result;
    QVector<QPair<QString, QByteArray>> items;
    int ordinal = 0;
    for (const X509CertificateInfo &cert : security.certificates) {
        if (items.size() >= 256) {
            result.truncated = true;
            result.warnings.append(trCrypto("Certificate verification list capped at 256 entries."));
            break;
        }
        const QString source = trCrypto("Security inventory certificate #%1 (%2)").arg(ordinal).arg(cert.subject.left(120));
        items.append({source, cert.der});
        ++ordinal;
    }
    int extraIndex = 0;
    for (const QByteArray &der : extraDer) {
        if (items.size() >= 256) {
            result.truncated = true;
            result.warnings.append(trCrypto("Certificate verification list capped at 256 entries."));
            break;
        }
        items.append({trCrypto("Supplied certificate #%1").arg(extraIndex++), der});
    }
    if (items.isEmpty()) {
        result.ok = true;
        result.summary = trCrypto("Certificate verification: no certificate evidence was present (state not_present). No trust or runtime conclusion is drawn.");
        result.stateCounts[cryptoEvidenceStateKey(CryptoEvidenceState::NotPresent)] = 0;
        return result;
    }
    for (const auto &item : items) {
        token.throwIfCancelled();
        CryptoCertificateReport rep;
        rep.source = item.first;
        rep.verification = verifyCertificate(item.second, options, token);
        result.certificates.append(rep);
        const QString key = cryptoEvidenceStateKey(rep.verification.state);
        result.stateCounts[key] = result.stateCounts.value(key) + 1;
        switch (rep.verification.state) {
        case CryptoEvidenceState::SignatureValidTrusted: ++result.verifiedTrustedCount; break;
        case CryptoEvidenceState::SignatureValidUntrusted: ++result.verifiedUntrustedCount; break;
        case CryptoEvidenceState::SignatureInvalid:
        case CryptoEvidenceState::ChainOrTrustInvalid: ++result.invalidCount; break;
        case CryptoEvidenceState::Malformed:
        case CryptoEvidenceState::Unsupported:
        case CryptoEvidenceState::MetadataOnly:
        case CryptoEvidenceState::NotPresent: ++result.unsupportedOrMalformedCount; break;
        }
    }
    result.ok = true;
    result.summary = trCrypto("Certificate verification: %1 certificate(s) evaluated; signature+trust verified: %2; signature valid without trust anchor: %3; invalid/chain-failed: %4; metadata-only/unsupported/malformed: %5. Parsed certificates in firmware do not prove runtime activation or Secure Boot state.")
                         .arg(result.certificates.size())
                         .arg(result.verifiedTrustedCount)
                         .arg(result.verifiedUntrustedCount)
                         .arg(result.invalidCount)
                         .arg(result.unsupportedOrMalformedCount);
    return result;
}

QJsonObject certificateVerificationToJson(const CertificateVerificationResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("state"), cryptoEvidenceStateKey(r.state));
    o.insert(QStringLiteral("stateLabel"), cryptoEvidenceStateLabel(r.state));
    o.insert(QStringLiteral("parsed"), r.parsed);
    o.insert(QStringLiteral("subject"), r.subject);
    o.insert(QStringLiteral("issuer"), r.issuer);
    o.insert(QStringLiteral("serialHex"), r.serialHex);
    o.insert(QStringLiteral("notBefore"), r.notBefore);
    o.insert(QStringLiteral("notAfter"), r.notAfter);
    o.insert(QStringLiteral("sha256"), r.sha256);
    o.insert(QStringLiteral("selfIssued"), r.selfIssued);
    o.insert(QStringLiteral("signatureValid"), r.signatureValid);
    o.insert(QStringLiteral("chainTrusted"), r.chainTrusted);
    o.insert(QStringLiteral("validityChecked"), r.validityChecked);
    o.insert(QStringLiteral("validityOk"), r.validityOk);
    o.insert(QStringLiteral("errors"), QJsonArray::fromStringList(r.errors));
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    return o;
}

QJsonObject pkcs7VerificationToJson(const Pkcs7VerificationResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("state"), cryptoEvidenceStateKey(r.state));
    o.insert(QStringLiteral("stateLabel"), cryptoEvidenceStateLabel(r.state));
    o.insert(QStringLiteral("parsed"), r.parsed);
    o.insert(QStringLiteral("signatureValid"), r.signatureValid);
    o.insert(QStringLiteral("chainTrusted"), r.chainTrusted);
    o.insert(QStringLiteral("detachedContentUsed"), r.detachedContentUsed);
    o.insert(QStringLiteral("attachedContentPresent"), r.attachedContentPresent);
    o.insert(QStringLiteral("signerCount"), r.signerCount);
    o.insert(QStringLiteral("embeddedCertificateCount"), r.embeddedCertificateCount);
    QJsonArray signers;
    for (const auto &s : r.signerCertificates)
        signers.append(certificateVerificationToJson(s));
    o.insert(QStringLiteral("signerCertificates"), signers);
    QJsonArray emb;
    for (const auto &s : r.embeddedCertificates)
        emb.append(certificateVerificationToJson(s));
    o.insert(QStringLiteral("embeddedCertificates"), emb);
    o.insert(QStringLiteral("errors"), QJsonArray::fromStringList(r.errors));
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    return o;
}

QJsonObject peSignatureVerificationToJson(const PeSignatureVerificationResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("state"), cryptoEvidenceStateKey(r.state));
    o.insert(QStringLiteral("stateLabel"), cryptoEvidenceStateLabel(r.state));
    o.insert(QStringLiteral("certificateTablePresent"), r.certificateTablePresent);
    o.insert(QStringLiteral("winCertificateParsed"), r.winCertificateParsed);
    o.insert(QStringLiteral("authenticodeContentBoundaryKnown"), r.authenticodeContentBoundaryKnown);
    o.insert(QStringLiteral("authenticodeDigestVerified"), r.authenticodeDigestVerified);
    o.insert(QStringLiteral("detail"), r.detail);
    o.insert(QStringLiteral("pkcs7"), pkcs7VerificationToJson(r.pkcs7));
    o.insert(QStringLiteral("errors"), QJsonArray::fromStringList(r.errors));
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    return o;
}

QJsonObject cryptoImageVerificationToJson(const CryptoImageVerificationResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.crypto-verification.v1"));
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("truncated"), r.truncated);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    QJsonObject counts;
    QVector<QString> states;
    for (int i = 0; i < kCryptoEvidenceStateCount; ++i)
        states.append(cryptoEvidenceStateKey(static_cast<CryptoEvidenceState>(i)));
    for (const QString &key : states)
        counts.insert(key, r.stateCounts.value(key, 0));
    o.insert(QStringLiteral("stateCounts"), counts);
    o.insert(QStringLiteral("verifiedTrustedCount"), r.verifiedTrustedCount);
    o.insert(QStringLiteral("verifiedUntrustedCount"), r.verifiedUntrustedCount);
    o.insert(QStringLiteral("invalidCount"), r.invalidCount);
    o.insert(QStringLiteral("unsupportedOrMalformedCount"), r.unsupportedOrMalformedCount);
    QJsonArray arr;
    for (const auto &c : r.certificates) {
        QJsonObject co;
        co.insert(QStringLiteral("source"), c.source);
        co.insert(QStringLiteral("provenance"), c.provenance);
        co.insert(QStringLiteral("offset"), static_cast<double>(c.offset));
        co.insert(QStringLiteral("verification"), certificateVerificationToJson(c.verification));
        arr.append(co);
    }
    o.insert(QStringLiteral("certificates"), arr);
    o.insert(QStringLiteral("limitations"), trCrypto("Cryptographic verification is performed only against explicit trust anchors. No system CA store, network revocation service or runtime Secure Boot/TPM state is consulted. A valid signature does not establish that the signer or firmware behavior is trustworthy in operation."));
    return o;
}

} // namespace fs
