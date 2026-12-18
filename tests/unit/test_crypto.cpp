#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "security/CryptoVerification.h"
#include "security/SecurityInventory.h"

#include "Fixtures.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>
#include <QTemporaryDir>

#include <sys/stat.h>
#include <unistd.h>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

QString cryptoFixture(const QString &name)
{
    return QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/crypto/") + name;
}

QByteArray readCrypto(const QString &name)
{
    QFile f(cryptoFixture(name));
    REQUIRE(f.open(QIODevice::ReadOnly));
    return f.readAll();
}

CryptoVerifyOptions trustOptions(const QString &anchor)
{
    CryptoVerifyOptions o;
    o.trustAnchorPaths = {cryptoFixture(anchor)};
    return o;
}

} // namespace

TEST_CASE("cryptographic evidence model distinguishes all eight states", "[crypto][verification]")
{
    QSet<QString> keys;
    for (int i = 0; i < kCryptoEvidenceStateCount; ++i) {
        const auto state = static_cast<CryptoEvidenceState>(i);
        const QString key = cryptoEvidenceStateKey(state);
        REQUIRE_FALSE(key.isEmpty());
        REQUIRE_FALSE(cryptoEvidenceStateLabel(state).isEmpty());
        REQUIRE_FALSE(keys.contains(key));
        keys.insert(key);
        REQUIRE(cryptoStateIsTrusted(state) == (state == CryptoEvidenceState::SignatureValidTrusted));
    }
    REQUIRE(keys.size() == 8);
    REQUIRE(keys.contains(QStringLiteral("not_present")));
    REQUIRE(keys.contains(QStringLiteral("malformed")));
    REQUIRE(keys.contains(QStringLiteral("metadata_only")));
    REQUIRE(keys.contains(QStringLiteral("signature_valid_untrusted")));
    REQUIRE(keys.contains(QStringLiteral("signature_valid_trusted")));
    REQUIRE(keys.contains(QStringLiteral("signature_invalid")));
    REQUIRE(keys.contains(QStringLiteral("chain_or_trust_invalid")));
    REQUIRE(keys.contains(QStringLiteral("unsupported")));
}

TEST_CASE("X.509 certificate verification uses only explicit trust anchors", "[crypto][verification]")
{
    const QByteArray rootDer = readCrypto(QStringLiteral("root.der"));
    const QByteArray rootPem = readCrypto(QStringLiteral("root.pem"));
    const QByteArray otherDer = readCrypto(QStringLiteral("other-root.der"));
    const QByteArray leafDer = readCrypto(QStringLiteral("leaf.der"));
    const QByteArray leafPem = readCrypto(QStringLiteral("leaf.pem"));
    const QByteArray intermediatePem = readCrypto(QStringLiteral("intermediate.pem"));

    // Not present and malformed states.
    CryptoVerifyOptions none;
    CertificateVerificationResult r = verifyCertificate({}, none);
    REQUIRE(r.state == CryptoEvidenceState::NotPresent);
    r = verifyCertificate(QByteArrayLiteral("not a certificate"), none);
    REQUIRE(r.state == CryptoEvidenceState::Malformed);
    REQUIRE_FALSE(r.errors.isEmpty());

    // Self-signed root: arithmetic valid without anchor -> untrusted; with explicit anchor -> trusted.
    r = verifyCertificate(rootDer, none);
    REQUIRE(r.parsed);
    REQUIRE(r.selfIssued);
    REQUIRE(r.signatureValid);
    REQUIRE_FALSE(r.chainTrusted);
    REQUIRE(r.state == CryptoEvidenceState::SignatureValidUntrusted);
    REQUIRE(r.subject.contains(QStringLiteral("FirmwareScope Test Root")));
    REQUIRE(r.sha256.size() == 64);
    REQUIRE_THAT(r.warnings.join(' ').toStdString(), ContainsSubstring("no explicit trust anchor"));

    r = verifyCertificate(rootPem, trustOptions(QStringLiteral("root.pem")));
    REQUIRE(r.signatureValid);
    REQUIRE(r.chainTrusted);
    REQUIRE(r.state == CryptoEvidenceState::SignatureValidTrusted);

    // Wrong explicit anchor: cryptographic self-signature remains valid but trust chain fails.
    r = verifyCertificate(rootDer, trustOptions(QStringLiteral("other-root.der")));
    REQUIRE(r.signatureValid);
    REQUIRE_FALSE(r.chainTrusted);
    REQUIRE(r.state == CryptoEvidenceState::ChainOrTrustInvalid);

    // Tampered self-signed certificate fails its signature.
    QByteArray tampered = rootDer;
    tampered[tampered.size() - 1] = static_cast<char>(tampered[tampered.size() - 1] ^ 0x01);
    r = verifyCertificate(tampered, none);
    REQUIRE(r.state == CryptoEvidenceState::SignatureInvalid);
    REQUIRE_FALSE(r.signatureValid);

    // Leaf without issuer chain: metadata only; supplied chain from concatenated PEM + root anchor trusts.
    r = verifyCertificate(leafDer, none);
    REQUIRE(r.parsed);
    REQUIRE_FALSE(r.selfIssued);
    REQUIRE(r.state == CryptoEvidenceState::MetadataOnly);
    r = verifyCertificate(leafDer, trustOptions(QStringLiteral("root.pem")));
    REQUIRE(r.state == CryptoEvidenceState::ChainOrTrustInvalid); // intermediate not provided

    r = verifyCertificate(leafPem + intermediatePem, trustOptions(QStringLiteral("root.pem")));
    REQUIRE(r.signatureValid);
    REQUIRE(r.chainTrusted);
    REQUIRE(r.state == CryptoEvidenceState::SignatureValidTrusted);
    REQUIRE(r.subject.contains(QStringLiteral("FirmwareScope Test Signer")));

    // Intermediate alone is not an explicit trust anchor for an untrusted root.
    r = verifyCertificate(leafPem + intermediatePem, trustOptions(QStringLiteral("other-root.der")));
    REQUIRE(r.state == CryptoEvidenceState::ChainOrTrustInvalid);

    const QJsonObject json = certificateVerificationToJson(
        verifyCertificate(rootDer, trustOptions(QStringLiteral("root.pem"))));
    REQUIRE(json.value(QStringLiteral("state")).toString() == QStringLiteral("signature_valid_trusted"));
    REQUIRE(json.value(QStringLiteral("chainTrusted")).toBool());
}

TEST_CASE("trust anchor loader rejects symlinks, missing files and malformed data", "[crypto][trust]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QString err;
    const QString validPath = temp.filePath(QStringLiteral("root.pem"));
    REQUIRE(writeFile(validPath, readCrypto(QStringLiteral("root.pem"))));
    const TrustAnchorLoadResult ok = loadTrustAnchors({validPath});
    REQUIRE(ok.ok);
    REQUIRE(ok.derCertificates.size() == 1);
    REQUIRE(ok.error.isEmpty());

    const QString link = temp.filePath(QStringLiteral("link.pem"));
    REQUIRE(::symlink(QFile::encodeName(validPath).constData(), QFile::encodeName(link).constData()) == 0);
    TrustAnchorLoadResult bad = loadTrustAnchors({link});
    REQUIRE_FALSE(bad.ok);
    REQUIRE_THAT(QString::fromUtf8(bad.error).toStdString(), ContainsSubstring("symbolic link"));

    bad = loadTrustAnchors({temp.filePath(QStringLiteral("missing.pem"))});
    REQUIRE_FALSE(bad.ok);
    const QString garbage = temp.filePath(QStringLiteral("garbage.der"));
    REQUIRE(writeFile(garbage, QByteArrayLiteral("garbage")));
    bad = loadTrustAnchors({garbage});
    REQUIRE_FALSE(bad.ok);
    REQUIRE_FALSE(QString::fromUtf8(bad.error).isEmpty());
    REQUIRE_FALSE(loadTrustAnchors({}).ok);
}

TEST_CASE("PKCS#7 verification covers attached, detached, tampered, malformed and unsupported inputs", "[crypto][pkcs7]")
{
    const QByteArray attached = readCrypto(QStringLiteral("signed-attached.p7"));
    const QByteArray detached = readCrypto(QStringLiteral("signed-detached.p7"));
    const QByteArray content = readCrypto(QStringLiteral("content.bin"));
    const QByteArray badContent = readCrypto(QStringLiteral("content-bad.bin"));
    const QByteArray enveloped = readCrypto(QStringLiteral("enveloped.p7"));

    CryptoVerifyOptions opts;
    Pkcs7VerificationResult r = verifyPkcs7(attached, opts);
    REQUIRE(r.parsed);
    REQUIRE(r.attachedContentPresent);
    REQUIRE(r.signatureValid);
    REQUIRE_FALSE(r.chainTrusted);
    REQUIRE(r.state == CryptoEvidenceState::SignatureValidUntrusted);
    REQUIRE(r.signerCount == 1);
    REQUIRE(r.embeddedCertificateCount >= 2);
    REQUIRE(r.signerCertificates.size() == 1);
    REQUIRE(r.signerCertificates.front().subject.contains(QStringLiteral("FirmwareScope Test Signer")));

    r = verifyPkcs7(attached, trustOptions(QStringLiteral("root.pem")));
    REQUIRE(r.signatureValid);
    REQUIRE(r.chainTrusted);
    REQUIRE(r.state == CryptoEvidenceState::SignatureValidTrusted);

    r = verifyPkcs7(attached, trustOptions(QStringLiteral("other-root.pem")));
    REQUIRE(r.signatureValid);
    REQUIRE_FALSE(r.chainTrusted);
    REQUIRE(r.state == CryptoEvidenceState::ChainOrTrustInvalid);

    // Detached PKCS#7 requires supplied content; without it only metadata is parsed.
    r = verifyPkcs7(detached, opts);
    REQUIRE(r.parsed);
    REQUIRE_FALSE(r.attachedContentPresent);
    REQUIRE(r.state == CryptoEvidenceState::MetadataOnly);
    REQUIRE_FALSE(r.warnings.isEmpty());

    CryptoVerifyOptions det;
    det.detachedContent = content;
    det.trustAnchorPaths = {cryptoFixture(QStringLiteral("root.pem"))};
    r = verifyPkcs7(detached, det);
    REQUIRE(r.detachedContentUsed);
    REQUIRE(r.signatureValid);
    REQUIRE(r.chainTrusted);
    REQUIRE(r.state == CryptoEvidenceState::SignatureValidTrusted);

    // Any one-byte content modification invalidates the digest/signature.
    CryptoVerifyOptions bad = det;
    bad.detachedContent = badContent;
    r = verifyPkcs7(detached, bad);
    REQUIRE_FALSE(r.signatureValid);
    REQUIRE(r.state == CryptoEvidenceState::SignatureInvalid);

    // Enveloped/encrypted PKCS#7 is parsed structurally but unsupported for signature claims.
    r = verifyPkcs7(enveloped, opts);
    REQUIRE(r.parsed);
    REQUIRE(r.state == CryptoEvidenceState::Unsupported);
    REQUIRE_FALSE(r.signatureValid);

    r = verifyPkcs7(QByteArrayLiteral("garbage"), opts);
    REQUIRE(r.state == CryptoEvidenceState::Malformed);
    r = verifyPkcs7({}, opts);
    REQUIRE(r.state == CryptoEvidenceState::NotPresent);

    const QJsonObject json = pkcs7VerificationToJson(verifyPkcs7(attached, trustOptions(QStringLiteral("root.pem"))));
    REQUIRE(json.value(QStringLiteral("state")).toString() == QStringLiteral("signature_valid_trusted"));
    REQUIRE(json.value(QStringLiteral("chainTrusted")).toBool());
}

TEST_CASE("PE certificate-table verification does not overclaim Authenticode content binding", "[crypto][pe]")
{
    QByteArray pe = makePe64();
    ExecutableInfo info;
    info.valid = true;
    info.format = QStringLiteral("PE32+");
    info.hasCertificateTable = true;
    info.certificateOffset = 0x600;
    info.certificateSize = 16;

    PeSignatureVerificationResult r = verifyPeSignatureMetadata(info, pe);
    REQUIRE(r.certificateTablePresent);
    REQUIRE(r.state == CryptoEvidenceState::Malformed);

    // Build a bounded WIN_CERTIFICATE wrapping valid PKCS#7 SignedData bytes. Even with a valid
    // PKCS#7 blob signature, Authenticode SPC image-digest binding is not verified and must not be
    // promoted to trusted/valid PE signature.
    const QByteArray p7 = readCrypto(QStringLiteral("signed-attached.p7"));
    const quint32 certLen = static_cast<quint32>(8 + p7.size());
    pe.truncate(0x600);
    QByteArray win(8, '\0');
    putU32(win, 0, certLen);
    putU16(win, 4, 0x0200);
    putU16(win, 6, 2);
    pe += win + p7;
    info.certificateSize = certLen;
    CryptoVerifyOptions opts = trustOptions(QStringLiteral("root.pem"));
    r = verifyPeSignatureMetadata(info, pe, opts);
    REQUIRE(r.winCertificateParsed);
    REQUIRE_FALSE(r.authenticodeContentBoundaryKnown);
    REQUIRE_FALSE(r.authenticodeDigestVerified);
    REQUIRE(r.pkcs7.signatureValid);
    REQUIRE(r.pkcs7.chainTrusted);
    REQUIRE(r.state == CryptoEvidenceState::Unsupported);
    REQUIRE_THAT(r.detail.toStdString(), ContainsSubstring("not claimed valid"));

    const QJsonObject json = peSignatureVerificationToJson(r);
    REQUIRE_FALSE(json.value(QStringLiteral("authenticodeDigestVerified")).toBool());

    info.hasCertificateTable = false;
    r = verifyPeSignatureMetadata(info, pe);
    REQUIRE(r.state == CryptoEvidenceState::NotPresent);
}

TEST_CASE("image certificate verification reports state counts without runtime/Secure Boot claims", "[crypto][inventory]")
{
    const QByteArray rootDer = readCrypto(QStringLiteral("root.der"));
    const QByteArray leafDer = readCrypto(QStringLiteral("leaf.der"));
    SecurityInventoryResult sec;
    sec.ok = true;
    X509CertificateInfo rootInfo;
    rootInfo.parsed = true;
    rootInfo.der = rootDer;
    rootInfo.subject = QStringLiteral("CN=FirmwareScope Test Root");
    rootInfo.provenance = QStringLiteral("synthetic EFI_SIGNATURE_LIST");
    X509CertificateInfo leafInfo;
    leafInfo.parsed = true;
    leafInfo.der = leafDer;
    leafInfo.subject = QStringLiteral("CN=FirmwareScope Test Signer");
    leafInfo.provenance = QStringLiteral("synthetic EFI_SIGNATURE_LIST");
    sec.certificates = {rootInfo, leafInfo};
    sec.certificateCount = 2;

    CryptoVerifyOptions noAnchors;
    CryptoImageVerificationResult r = verifyImageCertificates(sec, {}, noAnchors);
    REQUIRE(r.ok);
    REQUIRE(r.certificates.size() == 2);
    REQUIRE(r.verifiedTrustedCount == 0);
    REQUIRE(r.verifiedUntrustedCount == 1); // self-signed root arithmetic valid, untrusted
    REQUIRE(r.stateCounts.value(QStringLiteral("metadata_only")) == 1); // leaf issuer absent

    CryptoVerifyOptions withAnchor = trustOptions(QStringLiteral("root.pem"));
    r = verifyImageCertificates(sec, {}, withAnchor);
    REQUIRE(r.ok);
    REQUIRE(r.verifiedTrustedCount == 1); // root cert anchored
    REQUIRE(r.invalidCount == 1); // leaf chain has no intermediate in supplied certificate blobs
    REQUIRE_THAT(r.summary.toStdString(), ContainsSubstring("do not prove runtime activation"));
    const QJsonObject json = cryptoImageVerificationToJson(r);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.crypto-verification.v1"));
    REQUIRE(json.value(QStringLiteral("stateCounts")).toObject().contains(QStringLiteral("signature_valid_trusted")));
    REQUIRE_THAT(json.value(QStringLiteral("limitations")).toString().toStdString(), ContainsSubstring("No system CA store"));

    // Extra DER blob and no inventory certificates also works.
    SecurityInventoryResult emptySec;
    r = verifyImageCertificates(emptySec, {rootDer}, withAnchor);
    REQUIRE(r.ok);
    REQUIRE(r.verifiedTrustedCount == 1);
    r = verifyImageCertificates(emptySec, {}, noAnchors);
    REQUIRE(r.ok);
    REQUIRE(r.certificates.isEmpty());
    REQUIRE_THAT(r.summary.toStdString(), ContainsSubstring("not_present"));
}

TEST_CASE("encrypted and opaque embedded crypto evidence stays unsupported/metadata-only", "[crypto][formats]")
{
    // A PEM certificate embedded in an arbitrary container is verified only when explicitly requested;
    // structural inventory parsing never flips verification booleans.
    const QByteArray pem = readCrypto(QStringLiteral("leaf.pem"));
    const X509CertificateInfo info = parseX509Certificate(pem, 0, 0, QStringLiteral("test"));
    REQUIRE_FALSE(info.cryptographicallyVerified);
    REQUIRE_FALSE(info.trustEstablished);
}
