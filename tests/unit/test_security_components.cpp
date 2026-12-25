#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "component/ComponentInventory.h"
#include "core/Guid.h"
#include "core/Hash.h"
#include "firmware/FirmwareParser.h"
#include "security/SecurityInventory.h"

#include "Fixtures.h"

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>

#include <algorithm>
#include <sys/stat.h>
#include <unistd.h>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

QByteArray derLength(size_t n)
{
    if (n < 0x80)
        return QByteArray(1, static_cast<char>(n));
    if (n <= 0xFF)
        return QByteArray::fromHex("81") + QByteArray(1, static_cast<char>(n));
    return QByteArray::fromHex("82") + QByteArray(1, static_cast<char>((n >> 8) & 0xFF)) + QByteArray(1, static_cast<char>(n & 0xFF));
}

QByteArray der(uint8_t tag, const QByteArray &content)
{
    return QByteArray(1, static_cast<char>(tag)) + derLength(static_cast<size_t>(content.size())) + content;
}

QByteArray derSeq(const QByteArray &content)
{
    return der(0x30, content);
}

QByteArray derOid(const char *hexOid)
{
    return der(0x06, QByteArray::fromHex(hexOid));
}

QByteArray testCertificateDer()
{
    const QByteArray keyAlg = derSeq(derOid("2a864886f70d010101") + der(0x05, {}));
    const QByteArray sigAlg = derSeq(derOid("2a864886f70d01010b") + der(0x05, {}));
    const QByteArray name = derSeq(der(0x31, derSeq(derOid("550403") + der(0x0C, QByteArray("Test Signer")))));
    const QByteArray issuer = derSeq(der(0x31, derSeq(derOid("550403") + der(0x0C, QByteArray("Test Issuer")))));
    const QByteArray validity = derSeq(der(0x17, QByteArray("260101000000Z")) + der(0x17, QByteArray("270101000000Z")));
    const QByteArray spki = derSeq(keyAlg + der(0x03, QByteArray::fromHex("003000")));
    const QByteArray tbs = derSeq(der(0x02, QByteArray::fromHex("2A")) + sigAlg + issuer + validity + name + spki);
    return derSeq(tbs + sigAlg + der(0x03, QByteArray::fromHex("003000")));
}

QByteArray signatureList(const QByteArray &typeGuid, const QByteArray &signatureData, bool valid = true)
{
    const auto parsed = Guid::parse(std::string(typeGuid.constData(), static_cast<size_t>(typeGuid.size())));
    REQUIRE(parsed.has_value());
    const auto bytes = parsed->bytes();
    QByteArray guidBytes(reinterpret_cast<const char *>(bytes.data()), 16);
    const QByteArray owner = QByteArray(16, '\0');
    const uint32_t sigSize = 16 + static_cast<uint32_t>(signatureData.size());
    const uint32_t listSize = valid ? 28 + sigSize : 8;
    QByteArray out;
    auto put32 = [&](uint32_t v) {
        for (int i = 0; i < 4; ++i)
            out.append(static_cast<char>((v >> (8 * i)) & 0xFF));
    };
    out += guidBytes;
    put32(listSize);
    put32(0);
    put32(sigSize);
    out += owner;
    out += signatureData;
    return out;
}

std::shared_ptr<VectorByteSource> firmwareWithPayload(const char *guid, const QByteArray &payload)
{
    const QByteArray file = makeFfsFile(guid, 0x01, 0x00, payload);
    return std::make_shared<VectorByteSource>(makeFirmwareVolume({file}));
}

void writeJson(const QString &path, const QJsonObject &object)
{
    REQUIRE(writeFile(path, QJsonDocument(object).toJson(QJsonDocument::Indented)));
}

} // namespace

TEST_CASE("X.509 DER parser extracts metadata without verifying signatures or trust", "[security][inventory]")
{
    const QByteArray derBytes = testCertificateDer();
    const X509CertificateInfo cert = parseX509Certificate(derBytes, 0x20, 0x40, QStringLiteral("test provenance"));
    REQUIRE(cert.parsed);
    REQUIRE(cert.error.isEmpty());
    REQUIRE(cert.subject == QStringLiteral("CN=Test Signer"));
    REQUIRE(cert.issuer == QStringLiteral("CN=Test Issuer"));
    REQUIRE(cert.serialHex == QStringLiteral("2A"));
    REQUIRE(cert.notBefore == QStringLiteral("260101000000Z"));
    REQUIRE(cert.notAfter == QStringLiteral("270101000000Z"));
    REQUIRE(cert.signatureAlgorithm == QStringLiteral("sha256WithRSAEncryption"));
    REQUIRE(cert.publicKeyAlgorithm == QStringLiteral("rsaEncryption"));
    REQUIRE(cert.commonNames.contains(QStringLiteral("Test Signer")));
    REQUIRE(cert.sha256.size() == 64);
    REQUIRE(cert.offset == 0x20);
    REQUIRE(cert.sourceOffset == 0x40);
    REQUIRE_FALSE(cert.cryptographicallyVerified);
    REQUIRE_FALSE(cert.trustEstablished);

    // Malformed/truncated DER is rejected with an explicit error, never partially treated as parsed.
    const X509CertificateInfo bad = parseX509Certificate(derBytes.left(20));
    REQUIRE_FALSE(bad.parsed);
    REQUIRE_FALSE(bad.error.isEmpty());
    const X509CertificateInfo empty = parseX509Certificate(QByteArray());
    REQUIRE_FALSE(empty.parsed);
    REQUIRE_FALSE(empty.error.isEmpty());
}

TEST_CASE("security inventory parses EFI_SIGNATURE_LIST/X.509 and keeps runtime/trust states explicit", "[security][inventory]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QByteArray cert = testCertificateDer();
    QByteArray payload;
    payload += QByteArray("prefix-SecureBoot-KEK-marker ");
    payload += signatureList("a5c059a1-94e4-4aa7-87b5-ab155c2bf072", cert);
    payload += QByteArray(" TPM2 firmware-update ESRT ");
    const auto protocolGuid = Guid::parse("b122a263-3661-4f68-9929-78f8b0d62180");
    REQUIRE(protocolGuid);
    payload += QByteArray(reinterpret_cast<const char *>(protocolGuid->bytes().data()), 16);
    payload += QByteArray(" trailing ");

    auto source = firmwareWithPayload("AA000000-1111-2222-3333-444444444444", payload);
    auto image = parseFirmware(source);
    REQUIRE(image != nullptr);
    AcpiScanResult acpi;
    ExecutableInfo exe;
    exe.valid = true;
    exe.format = QStringLiteral("PE32+");
    exe.hasCertificateTable = true;
    exe.certificateOffset = 0x840;
    exe.certificateSize = 0x120;
    std::vector<ExecutableInfo> exes{exe};
    const SecurityInventoryResult inv = buildSecurityInventory(*image, acpi, &exes);
    REQUIRE(inv.ok);
    REQUIRE(inv.signatureListCount == 1);
    REQUIRE(inv.certificateCount == 1);
    REQUIRE(inv.parsedCertificateCount == 1);
    REQUIRE(inv.signatureLists.front().typeLabel == QStringLiteral("EFI_CERT_X509_GUID"));
    REQUIRE(inv.signatureLists.front().signatureCount == 1);
    REQUIRE(inv.certificates.front().parsed);
    REQUIRE(inv.certificates.front().subject == QStringLiteral("CN=Test Signer"));
    REQUIRE(inv.secureBootReferenceCount >= 1);
    REQUIRE(inv.tpmReferenceCount >= 1);
    REQUIRE(inv.firmwareUpdateReferenceCount >= 1);
    const auto itemsIn = [&](const QString &category) {
        return std::count_if(inv.items.begin(), inv.items.end(), [&](const SecurityInventoryItem &i) { return i.category == category; });
    };
    REQUIRE(inv.firmwareUpdateReferenceCount == itemsIn(QStringLiteral("firmware_update")));
    REQUIRE(inv.tpmReferenceCount == itemsIn(QStringLiteral("tpm_reference")));
    REQUIRE(inv.executableSignatureMetadataCount == 1);
    REQUIRE(inv.cryptographicallyVerifiedCount == 0);
    REQUIRE(inv.trustEstablishedCount == 0);
    REQUIRE(inv.runtimeConfigurationVerifiedCount == 0);
    REQUIRE_THAT(inv.summary.toStdString(), ContainsSubstring("Cryptographically verified: 0"));
    bool sawCertItem = false;
    for (const SecurityInventoryItem &item : inv.items) {
        REQUIRE_FALSE(item.signatureCryptographicallyVerified);
        REQUIRE_FALSE(item.trustEstablished);
        REQUIRE_FALSE(item.runtimeConfigurationVerified);
        if (item.category == QStringLiteral("certificate")) {
            sawCertItem = true;
            REQUIRE(item.parseState == QStringLiteral("parsed"));
            REQUIRE(item.confidence == QStringLiteral("parsed_metadata"));
            REQUIRE_THAT(item.detail.toStdString(), ContainsSubstring("not established"));
        }
    }
    REQUIRE(sawCertItem);
    const QJsonObject json = securityInventoryToJson(inv, QStringLiteral("synthetic.bin"), QString(64, QLatin1Char('a')));
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.security-inventory.v1"));
    const QJsonObject counts = json.value(QStringLiteral("counts")).toObject();
    REQUIRE(counts.value(QStringLiteral("cryptographicallyVerified")).toInt() == 0);
    REQUIRE(counts.value(QStringLiteral("trustEstablished")).toInt() == 0);
    REQUIRE(counts.value(QStringLiteral("runtimeConfigurationVerified")).toInt() == 0);

    // Malformed signature list size is rejected rather than guessed.
    auto badSource = firmwareWithPayload("BB000000-1111-2222-3333-444444444444",
                                         signatureList("a5c059a1-94e4-4aa7-87b5-ab155c2bf072", cert, false));
    auto badImage = parseFirmware(badSource);
    REQUIRE(badImage != nullptr);
    const SecurityInventoryResult badInv = buildSecurityInventory(*badImage, acpi);
    REQUIRE(badInv.signatureListCount == 0);
    REQUIRE(badInv.certificateCount == 0);
}

TEST_CASE("component inventory identifies probable/confirmed components and matches offline advisories conservatively", "[components][sbom]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QByteArray payload = QByteArray(" firmware strings: OpenSSL 1.1.1w EDK II TianoCore coreboot Copyright (c) Example Vendor ");
    auto source = firmwareWithPayload("CC000000-1111-2222-3333-444444444444", payload);
    auto image = parseFirmware(source);
    REQUIRE(image != nullptr);

    ExecutableInfo exe;
    exe.valid = true;
    exe.format = QStringLiteral("PE32+");
    exe.formatKey = QStringLiteral("pe32plus");
    ExecutableImport imp;
    imp.library = QStringLiteral("crypto.dll");
    imp.name = QStringLiteral("SSL_CTX_new");
    exe.imports.push_back(imp);
    std::vector<ExecutableInfo> exes{exe};

    const QString userDb = temp.filePath(QStringLiteral("user-components.json"));
    writeJson(userDb, QJsonObject{
                          {QStringLiteral("schema"), QStringLiteral("firmwarescope.component-reference.v1")},
                          {QStringLiteral("version"), QStringLiteral("test-user-1")},
                          {QStringLiteral("entries"),
                           QJsonArray{QJsonObject{{QStringLiteral("id"), QStringLiteral("acme-lib")},
                                                  {QStringLiteral("name"), QStringLiteral("ACME Synthetic Library")},
                                                  {QStringLiteral("vendor"), QStringLiteral("ACME Test Fixture")},
                                                  {QStringLiteral("componentType"), QStringLiteral("library")},
                                                  {QStringLiteral("patterns"), QJsonArray{QStringLiteral("ACME-LIB-MARKER")}},
                                                  {QStringLiteral("versionPatterns"), QJsonArray{QStringLiteral("ACME-LIB-MARKER\\s+([0-9]+\\.[0-9]+)")}}},
                                      QJsonObject{{QStringLiteral("id"), QStringLiteral("acme-vendor")},
                                                  {QStringLiteral("name"), QStringLiteral("ACME vendor reference")},
                                                  {QStringLiteral("vendor"), QStringLiteral("ACME Test Fixture")},
                                                  {QStringLiteral("componentType"), QStringLiteral("reference")},
                                                  {QStringLiteral("referenceOnly"), true},
                                                  {QStringLiteral("patterns"), QJsonArray{QStringLiteral("Example Vendor Ltd")}}}}}});
    const QString advisoryDb = temp.filePath(QStringLiteral("advisories.json"));
    writeJson(advisoryDb, QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.advisory-db.v1")},
                                      {QStringLiteral("version"), QStringLiteral("test-adv-1")},
                                      {QStringLiteral("advisories"),
                                       QJsonArray{QJsonObject{{QStringLiteral("id"), QStringLiteral("LOCAL-ADV-0001")},
                                                              {QStringLiteral("component"), QStringLiteral("openssl")},
                                                              {QStringLiteral("version"), QStringLiteral("1.1.1w")},
                                                              {QStringLiteral("summary"), QStringLiteral("Synthetic local advisory test entry")},
                                                              {QStringLiteral("source"), QStringLiteral("local-test-db")}},
                                                  QJsonObject{{QStringLiteral("id"), QStringLiteral("LOCAL-ADV-0002")},
                                                              {QStringLiteral("component"), QStringLiteral("edk2")},
                                                              {QStringLiteral("versionPrefixes"), QJsonArray{QStringLiteral("2.70")}},
                                                              {QStringLiteral("summary"), QStringLiteral("Synthetic potential match")},
                                                              {QStringLiteral("source"), QStringLiteral("local-test-db")}}}}});
    // Add ACME marker text and an EDK II version-like string to the generated image payload.
    QByteArray payload2 = QByteArray(" firmware strings: OpenSSL 1.1.1w EDK II 2.70 ACME-LIB-MARKER 2.4 ");
    payload2.append('\0');
    payload2 += QByteArray(" Copyright (c) Example Vendor ");
    auto source2 = firmwareWithPayload("DD000000-1111-2222-3333-444444444444", payload2);
    auto image2 = parseFirmware(source2);
    REQUIRE(image2 != nullptr);

    ComponentInventoryOptions options;
    options.userReferenceDbPath = userDb;
    options.advisoryDbPath = advisoryDb;
    const ComponentInventoryResult inv = analyzeComponents(*image2, nullptr, &exes, nullptr, nullptr, options);
    REQUIRE(inv.ok);
    INFO(inv.warnings.join(QStringLiteral(" | ")).toStdString());
    REQUIRE(inv.loadedUserEntries == 2);
    REQUIRE(inv.loadedAdvisoryEntries == 2);
    auto findComponent = [&](const QString &id) -> const ComponentFinding * {
        for (const ComponentFinding &c : inv.components) {
            if (c.id == id)
                return &c;
        }
        return nullptr;
    };
    const ComponentFinding *openssl = findComponent(QStringLiteral("openssl"));
    REQUIRE(openssl != nullptr);
    REQUIRE(openssl->identificationState == QStringLiteral("confirmed_present"));
    REQUIRE(openssl->version == QStringLiteral("1.1.1w"));
    REQUIRE(openssl->versionConfidence == QStringLiteral("confirmed"));
    REQUIRE(openssl->source == QStringLiteral("builtin-reference"));
    REQUIRE(openssl->evidenceDetails.size() >= 2);
    const ComponentFinding *edk2 = findComponent(QStringLiteral("edk2"));
    REQUIRE(edk2 != nullptr);
    REQUIRE(edk2->identificationState == QStringLiteral("probable_identification"));
    REQUIRE(edk2->version == QStringLiteral("2.70"));
    REQUIRE(edk2->versionConfidence == QStringLiteral("probable"));
    const ComponentFinding *acme = findComponent(QStringLiteral("acme-lib"));
    REQUIRE(acme != nullptr);
    REQUIRE(acme->version == QStringLiteral("2.4"));
    REQUIRE(acme->source == QStringLiteral("user-reference"));
    int unknownCount = 0;
    for (const ComponentFinding &c : inv.components) {
        if (c.identificationState == QStringLiteral("unknown")) {
            ++unknownCount;
            REQUIRE(c.version.isEmpty());
            REQUIRE_FALSE(c.name.isEmpty());
        }
    }
    REQUIRE(unknownCount >= 1);
    REQUIRE(inv.advisories.size() == 2);
    REQUIRE(inv.advisoryConfirmedVersionCount == 1);
    REQUIRE(inv.advisoryPotentialCount == 1);
    bool confirmedAdvisory = false, potentialAdvisory = false;
    for (const AdvisoryMatch &a : inv.advisories) {
        if (a.advisoryId == QStringLiteral("LOCAL-ADV-0001")) {
            confirmedAdvisory = a.matchState == QStringLiteral("confirmed_version_match") && a.matchedVersion == QStringLiteral("1.1.1w");
        }
        if (a.advisoryId == QStringLiteral("LOCAL-ADV-0002")) {
            potentialAdvisory = a.matchState == QStringLiteral("potential");
        }
        REQUIRE_THAT(a.applicabilityNote.toStdString(), ContainsSubstring("not verified"));
    }
    REQUIRE(confirmedAdvisory);
    REQUIRE(potentialAdvisory);

    const QJsonObject invJson = componentInventoryToJson(inv, QStringLiteral("synthetic-components.bin"), QString(64, QLatin1Char('b')));
    REQUIRE(invJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.component-inventory.v1"));
    REQUIRE(invJson.value(QStringLiteral("components")).toArray().size() == inv.components.size());
    REQUIRE(invJson.value(QStringLiteral("advisories")).toArray().size() == 2);

    SbomOptions sbomOptions;
    sbomOptions.timestamp = QStringLiteral("2026-01-01T00:00:00Z");
    const QByteArray spdx = exportSpdxSbom(inv, QStringLiteral("synthetic-components.bin"), QString(64, QLatin1Char('b')), sbomOptions);
    const QByteArray spdx2 = exportSpdxSbom(inv, QStringLiteral("synthetic-components.bin"), QString(64, QLatin1Char('b')), sbomOptions);
    REQUIRE(spdx == spdx2);
    QString err;
    REQUIRE(validateSpdxSbom(spdx, &err));
    INFO(err.toStdString());
    REQUIRE(err.isEmpty());
    const QJsonObject spdxRoot = QJsonDocument::fromJson(spdx).object();
    REQUIRE(spdxRoot.value(QStringLiteral("spdxVersion")).toString() == QStringLiteral("SPDX-2.3"));
    REQUIRE(spdxRoot.value(QStringLiteral("creationInfo")).toObject().value(QStringLiteral("created")).toString() == QStringLiteral("2026-01-01T00:00:00Z"));
    bool sawOpenSslPackage = false;
    for (const QJsonValue &v : spdxRoot.value(QStringLiteral("packages")).toArray()) {
        const QJsonObject p = v.toObject();
        if (p.value(QStringLiteral("name")).toString() == QStringLiteral("OpenSSL")) {
            sawOpenSslPackage = true;
            REQUIRE(p.value(QStringLiteral("versionInfo")).toString() == QStringLiteral("1.1.1w"));
            REQUIRE(p.value(QStringLiteral("licenseConcluded")).toString() == QStringLiteral("NOASSERTION"));
            REQUIRE(p.value(QStringLiteral("comment")).toString().contains(QStringLiteral("confirmed_present")));
        }
        if (p.value(QStringLiteral("name")).toString().startsWith(QStringLiteral("Unidentified copyright"))) {
            REQUIRE_FALSE(p.contains(QStringLiteral("versionInfo")));
        }
    }
    REQUIRE(sawOpenSslPackage);

    const QByteArray cdx = exportCycloneDxSbom(inv, QStringLiteral("synthetic-components.bin"), QString(64, QLatin1Char('b')), sbomOptions);
    const QByteArray cdx2 = exportCycloneDxSbom(inv, QStringLiteral("synthetic-components.bin"), QString(64, QLatin1Char('b')), sbomOptions);
    REQUIRE(cdx == cdx2);
    REQUIRE(validateCycloneDxSbom(cdx, &err));
    REQUIRE(err.isEmpty());
    const QJsonObject cdxRoot = QJsonDocument::fromJson(cdx).object();
    REQUIRE(cdxRoot.value(QStringLiteral("bomFormat")).toString() == QStringLiteral("CycloneDX"));
    REQUIRE(cdxRoot.value(QStringLiteral("specVersion")).toString() == QStringLiteral("1.5"));
    REQUIRE(cdxRoot.value(QStringLiteral("metadata")).toObject().value(QStringLiteral("timestamp")).toString() == QStringLiteral("2026-01-01T00:00:00Z"));
    bool sawComponentState = false;
    for (const QJsonValue &v : cdxRoot.value(QStringLiteral("components")).toArray()) {
        const QJsonObject c = v.toObject();
        if (c.value(QStringLiteral("name")).toString() == QStringLiteral("OpenSSL")) {
            const QJsonArray props = c.value(QStringLiteral("properties")).toArray();
            for (const QJsonValue &pv : props) {
                const QJsonObject po = pv.toObject();
                if (po.value(QStringLiteral("name")).toString() == QStringLiteral("firmwarescope:identificationState") &&
                    po.value(QStringLiteral("value")).toString() == QStringLiteral("confirmed_present"))
                    sawComponentState = true;
            }
        }
    }
    REQUIRE(sawComponentState);

    // Structural validation catches invalid documents.
    REQUIRE_FALSE(validateSpdxSbom(QByteArray("{}"), &err));
    QByteArray badSpdx = spdx;
    badSpdx.replace("SPDX-2.3", "SPDX-9.9");
    REQUIRE_FALSE(validateSpdxSbom(badSpdx, &err));
    REQUIRE_FALSE(validateCycloneDxSbom(QByteArray("not json"), &err));
    QJsonObject badCdx = cdxRoot;
    badCdx.insert(QStringLiteral("specVersion"), QStringLiteral("9.9"));
    REQUIRE_FALSE(validateCycloneDxSbom(QJsonDocument(badCdx).toJson(), &err));

    // Invalid / symlinked local reference databases are rejected explicitly.
    const QString link = temp.filePath(QStringLiteral("component-link.json"));
    REQUIRE(::symlink(QFile::encodeName(userDb).constData(), QFile::encodeName(link).constData()) == 0);
    ComponentInventoryOptions badOpts;
    badOpts.userReferenceDbPath = link;
    const ComponentInventoryResult badDb = analyzeComponents(*image, nullptr, nullptr, nullptr, nullptr, badOpts);
    REQUIRE_FALSE(badDb.ok);
    REQUIRE_THAT(badDb.error.toStdString(), ContainsSubstring("symbolic link"));
    Q_UNUSED(payload);
}
