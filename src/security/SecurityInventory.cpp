#include "security/SecurityInventory.h"

#include "core/Guid.h"
#include "executables/Executable.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>
#include <array>
#include <cstring>

namespace fs {
namespace {

QString trSec(const char *text)
{
    return QCoreApplication::translate("SecurityInventory", text);
}

struct SignatureType {
    const char *guid;
    const char *label;
    bool x509;
};
constexpr std::array<SignatureType, 10> kSignatureTypes = {{
    {"a5c059a1-94e4-4aa7-87b5-ab155c2bf072", "EFI_CERT_X509_GUID", true},
    {"c1c41626-504c-4092-aca9-41f936934328", "EFI_CERT_SHA256_GUID", false},
    {"3c5766e8-269c-4e34-aa14-ed776e85b3b6", "EFI_CERT_RSA2048_GUID", false},
    {"826ca512-cf10-4ac9-b187-be01496631bd", "EFI_CERT_SHA1_GUID", false},
    {"0b6e6d49-9fa4-4592-a49e-63e572a55b1b", "EFI_CERT_SHA224_GUID", false},
    {"ff3e5307-9fd0-48c9-85f1-8ad56c701e01", "EFI_CERT_SHA384_GUID", false},
    {"093e0fae-a6c4-4f50-9f1b-d41e2b89c19a", "EFI_CERT_SHA512_GUID", false},
    {"3bd2a492-96c0-4079-b420-fcf98ef103ed", "EFI_CERT_X509_SHA256_GUID", false},
    {"7076876e-80c2-4ee6-aad2-28b349a6865b", "EFI_CERT_X509_SHA384_GUID", false},
    {"446dbf63-2502-4cda-bcfa-2465d2b0fe9d", "EFI_CERT_X509_SHA512_GUID", false},
}};

struct ProtocolReference {
    const char *guid;
    const char *name;
    const char *category;
};
constexpr std::array<ProtocolReference, 6> kProtocolRefs = {{
    {"b122a263-3661-4f68-9929-78f8b0d62180", "EFI_SYSTEM_RESOURCE_TABLE (ESRT)", "firmware_update"},
    {"6dcbd5ed-e82d-4c44-bda1-7194199ad92a", "EFI_FIRMWARE_MANAGEMENT_CAPSULE", "firmware_update"},
    {"86c77a67-0b97-4633-a187-49104d28f58c", "EFI_FIRMWARE_MANAGEMENT_PROTOCOL", "firmware_update"},
    {"a46423e3-4617-49f1-b9ff-d1bfa9115839", "EFI_SECURITY_ARCH_PROTOCOL", "secure_boot_reference"},
    {"94ab2f58-1438-4ef1-9152-68d0e13187a2", "EFI_SECURITY2_ARCH_PROTOCOL", "secure_boot_reference"},
    {"607f766c-7455-42be-930b-e4d76db2720f", "EFI_TCG2_PROTOCOL", "tpm_reference"},
}};

QByteArray guidBytes(const char *text)
{
    const auto parsed = Guid::parse(text);
    if (!parsed)
        return {};
    const auto b = parsed->bytes();
    return QByteArray(reinterpret_cast<const char *>(b.data()), 16);
}

bool getTlv(Bytes data, size_t &pos, uint8_t &tag, size_t &contentStart, size_t &contentLen)
{
    if (pos >= data.size())
        return false;
    tag = data[pos++];
    if (pos >= data.size())
        return false;
    const uint8_t lb = data[pos++];
    if (lb == 0x80)
        return false;
    size_t len = lb & 0x7Fu;
    if ((lb & 0x80u) != 0) {
        if (len == 0 || len > 4 || len > data.size() - pos)
            return false;
        bool ok = true;
        size_t value = 0;
        for (size_t i = 0; i < len; ++i)
            value = (value << 8) | data[pos++];
        if (!ok)
            return false;
        len = value;
    }
    if (len > data.size() - pos)
        return false;
    contentStart = pos;
    contentLen = len;
    pos += len;
    return true;
}

QString asciiText(Bytes data, size_t start, size_t len, size_t maxLen = 512)
{
    const size_t take = std::min(len, maxLen);
    QString out;
    out.reserve(static_cast<qsizetype>(take));
    for (size_t i = 0; i < take; ++i) {
        const uint8_t c = data[start + i];
        if (c >= 0x20 && c < 0x7F)
            out.append(QChar(c));
        else if (c == '\r' || c == '\n' || c == '\t')
            out.append(QLatin1Char(' '));
        else
            out.append(QLatin1Char('?'));
    }
    return out.trimmed();
}

QString decodeOid(Bytes data, size_t start, size_t len)
{
    if (len == 0 || len > 128)
        return {};
    QStringList parts;
    uint64_t value = 0;
    bool first = true;
    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = data[start + i];
        value = (value << 7) | (b & 0x7Fu);
        if ((b & 0x80u) == 0) {
            if (first) {
                const uint64_t a = value >= 80 ? 2 : (value >= 40 ? 1 : 0);
                const uint64_t c = value - a * 40;
                parts << QString::number(a) << QString::number(c);
                first = false;
            } else {
                parts << QString::number(value);
            }
            value = 0;
            if (parts.size() > 24)
                return {};
        } else if (i + 1 >= len) {
            return {};
        }
    }
    if (first || (len > 0 && (data[start + len - 1] & 0x80u) != 0))
        return {};
    return parts.join(QLatin1Char('.'));
}

QString parseAlgorithmName(Bytes data, size_t pos, size_t end)
{
    if (pos >= end)
        return {};
    size_t p = pos;
    uint8_t tag = 0;
    size_t cs = 0, cl = 0;
    if (!getTlv(data, p, tag, cs, cl) || tag != 0x30 || p > end)
        return {};
    size_t q = cs;
    if (!getTlv(data, q, tag, cs, cl) || tag != 0x06 || q > p)
        return {};
    const QString oid = decodeOid(data, cs, cl);
    static const QHash<QString, QString> names = {
        {QStringLiteral("1.2.840.113549.1.1.11"), QStringLiteral("sha256WithRSAEncryption")},
        {QStringLiteral("1.2.840.113549.1.1.12"), QStringLiteral("sha384WithRSAEncryption")},
        {QStringLiteral("1.2.840.113549.1.1.13"), QStringLiteral("sha512WithRSAEncryption")},
        {QStringLiteral("1.2.840.113549.1.1.5"), QStringLiteral("sha1WithRSAEncryption")},
        {QStringLiteral("1.2.840.10045.4.3.2"), QStringLiteral("ecdsa-with-SHA256")},
        {QStringLiteral("1.2.840.10045.4.3.3"), QStringLiteral("ecdsa-with-SHA384")},
        {QStringLiteral("1.2.840.10045.4.3.4"), QStringLiteral("ecdsa-with-SHA512")},
        {QStringLiteral("1.2.840.113549.1.1.1"), QStringLiteral("rsaEncryption")},
        {QStringLiteral("1.2.840.10045.2.1"), QStringLiteral("id-ecPublicKey")},
    };
    return names.value(oid, oid.isEmpty() ? QString() : QStringLiteral("OID ") + oid);
}

QString parseX509Name(Bytes data, size_t start, size_t end)
{
    if (start >= end)
        return {};
    size_t p = start;
    QStringList cn, org, ou;
    int count = 0;
    while (p < end && count++ < 64) {
        uint8_t tag = 0;
        size_t cs = 0, cl = 0;
        if (!getTlv(data, p, tag, cs, cl) || p > end || tag != 0x31)
            break;
        size_t setEnd = p;
        size_t q = cs;
        while (q < setEnd && count++ < 128) {
            uint8_t seqTag = 0;
            size_t seqCs = 0, seqCl = 0;
            if (!getTlv(data, q, seqTag, seqCs, seqCl) || q > setEnd || seqTag != 0x30)
                break;
            size_t r = seqCs;
            size_t seqEnd = r + seqCl;
            uint8_t oidTag = 0, valTag = 0;
            size_t oidCs = 0, oidCl = 0, valCs = 0, valCl = 0;
            if (!getTlv(data, r, oidTag, oidCs, oidCl) || r > seqEnd || oidTag != 0x06)
                continue;
            if (!getTlv(data, r, valTag, valCs, valCl) || r > seqEnd)
                continue;
            const QString oid = decodeOid(data, oidCs, oidCl);
            const QString val = asciiText(data, valCs, valCl, 128);
            if (oid == QStringLiteral("2.5.4.3") && !val.isEmpty())
                cn << val;
            else if (oid == QStringLiteral("2.5.4.10") && !val.isEmpty())
                org << val;
            else if (oid == QStringLiteral("2.5.4.11") && !val.isEmpty())
                ou << val;
        }
    }
    QStringList parts;
    if (!cn.isEmpty())
        parts << QStringLiteral("CN=") + cn.join(QStringLiteral("; "));
    if (!org.isEmpty())
        parts << QStringLiteral("O=") + org.join(QStringLiteral("; "));
    if (!ou.isEmpty())
        parts << QStringLiteral("OU=") + ou.join(QStringLiteral("; "));
    return parts.join(QStringLiteral(", ")).left(512);
}

bool parseDerTime(Bytes data, size_t &p, size_t end, QString &out)
{
    uint8_t tag = 0;
    size_t cs = 0, cl = 0;
    if (!getTlv(data, p, tag, cs, cl) || p > end)
        return false;
    if (tag != 0x17 && tag != 0x18)
        return false;
    out = asciiText(data, cs, cl, 64);
    return !out.isEmpty();
}

bool containsBytes(Bytes haystack, Bytes needle, size_t &foundAt)
{
    if (needle.empty() || needle.size() > haystack.size())
        return false;
    const size_t limit = haystack.size() - needle.size() + 1;
    for (size_t i = 0; i < limit; ++i) {
        if (haystack[i] == needle[0] && std::memcmp(haystack.data() + i, needle.data(), needle.size()) == 0) {
            foundAt = i;
            return true;
        }
    }
    return false;
}

bool containsToken(Bytes haystack, const QByteArray &token, bool requireBoundaries, size_t &foundAt)
{
    if (token.isEmpty() || token.size() > haystack.size())
        return false;
    const QByteArray view = QByteArray::fromRawData(reinterpret_cast<const char *>(haystack.data()), static_cast<qsizetype>(haystack.size()));
    auto isWord = [](uint8_t c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    };
    qsizetype from = 0;
    while (from <= view.size() - token.size()) {
        const qsizetype idx = view.indexOf(token, from);
        if (idx < 0)
            return false;
        const size_t i = static_cast<size_t>(idx);
        bool ok = true;
        if (requireBoundaries) {
            if (i > 0 && isWord(haystack[i - 1]))
                ok = false;
            const size_t after = i + static_cast<size_t>(token.size());
            if (ok && after < haystack.size() && isWord(haystack[after]))
                ok = false;
        }
        if (ok) {
            foundAt = i;
            return true;
        }
        from = idx + 1;
    }
    return false;
}

QString hexGuid(const QByteArray &bytes)
{
    if (bytes.size() != 16)
        return {};
    const Guid parsed = Guid::fromRaw(reinterpret_cast<const uint8_t *>(bytes.constData()));
    return QString::fromStdString(parsed.toString());
}

struct PayloadView {
    QByteArray bytes;
    uint64_t sourceOffset = 0;
    QString fileGuid;
    QString fileName;
    QString provenance;
    bool derived = false;
};

} // namespace

X509CertificateInfo parseX509Certificate(const QByteArray &der, uint64_t offset, uint64_t sourceOffset, const QString &provenance)
{
    X509CertificateInfo info;
    info.offset = offset;
    info.sourceOffset = sourceOffset;
    info.provenance = provenance;
    const Bytes data(reinterpret_cast<const uint8_t *>(der.constData()), static_cast<size_t>(der.size()));
    info.derLength = static_cast<uint32_t>(std::min<qsizetype>(der.size(), 0xFFFFFFFF));
    if (der.size() <= 1024 * 1024)
        info.der = der;
    if (der.isEmpty() || der.size() > 1024 * 1024) {
        info.error = trSec("Certificate DER is empty or exceeds the 1 MiB parse bound.");
        return info;
    }
    QCryptographicHash sha(QCryptographicHash::Sha256);
    sha.addData(der);
    info.sha256 = QString::fromLatin1(sha.result().toHex());
    size_t p = 0;
    uint8_t tag = 0;
    size_t certCs = 0, certCl = 0;
    if (!getTlv(data, p, tag, certCs, certCl) || tag != 0x30 || p != data.size()) {
        info.error = trSec("Certificate is not a single bounded DER SEQUENCE.");
        return info;
    }
    size_t q = certCs;
    const size_t certEnd = certCs + certCl;
    uint8_t tbsTag = 0;
    size_t tbsCs = 0, tbsCl = 0;
    if (!getTlv(data, q, tbsTag, tbsCs, tbsCl) || tbsTag != 0x30 || q > certEnd) {
        info.error = trSec("Certificate tbsCertificate SEQUENCE is missing.");
        return info;
    }
    size_t sigAlgStart = q;
    uint8_t sigAlgTag = 0;
    size_t sigAlgCs = 0, sigAlgCl = 0;
    if (!getTlv(data, q, sigAlgTag, sigAlgCs, sigAlgCl) || sigAlgTag != 0x30 || q > certEnd) {
        info.error = trSec("Certificate signatureAlgorithm SEQUENCE is missing.");
        return info;
    }
    info.signatureAlgorithm = parseAlgorithmName(data, sigAlgStart, q);
    uint8_t sigTag = 0;
    size_t sigCs = 0, sigCl = 0;
    if (!getTlv(data, q, sigTag, sigCs, sigCl) || sigTag != 0x03 || q > certEnd) {
        info.error = trSec("Certificate signatureValue BIT STRING is missing.");
        return info;
    }
    size_t t = tbsCs;
    const size_t tbsEnd = tbsCs + tbsCl;
    if (t < tbsEnd && data[t] == 0xA0) {
        uint8_t vTag = 0;
        size_t vCs = 0, vCl = 0;
        if (!getTlv(data, t, vTag, vCs, vCl) || t > tbsEnd) {
            info.error = trSec("Certificate version field is malformed.");
            return info;
        }
    }
    uint8_t serialTag = 0;
    size_t serialCs = 0, serialCl = 0;
    if (!getTlv(data, t, serialTag, serialCs, serialCl) || serialTag != 0x02 || t > tbsEnd) {
        info.error = trSec("Certificate serialNumber INTEGER is missing.");
        return info;
    }
    info.serialHex = QString::fromLatin1(der.mid(static_cast<qsizetype>(serialCs), static_cast<qsizetype>(std::min<size_t>(serialCl, 64))).toHex()).toUpper();
    size_t algStart = t;
    uint8_t algTag = 0;
    size_t algCs = 0, algCl = 0;
    if (!getTlv(data, t, algTag, algCs, algCl) || algTag != 0x30 || t > tbsEnd) {
        info.error = trSec("Certificate tbs signature algorithm is missing.");
        return info;
    }
    if (info.signatureAlgorithm.isEmpty())
        info.signatureAlgorithm = parseAlgorithmName(data, algStart, t);
    size_t issuerCs = 0, issuerCl = 0;
    uint8_t issuerTag = 0;
    if (!getTlv(data, t, issuerTag, issuerCs, issuerCl) || t > tbsEnd) {
        info.error = trSec("Certificate issuer SEQUENCE is missing.");
        return info;
    }
    info.issuer = parseX509Name(data, issuerCs, issuerCs + issuerCl);
    size_t validityCs = 0, validityCl = 0;
    uint8_t validityTag = 0;
    if (!getTlv(data, t, validityTag, validityCs, validityCl) || validityTag != 0x30 || t > tbsEnd) {
        info.error = trSec("Certificate validity SEQUENCE is missing.");
        return info;
    }
    size_t vt = validityCs;
    const size_t validityEnd = validityCs + validityCl;
    if (!parseDerTime(data, vt, validityEnd, info.notBefore) || !parseDerTime(data, vt, validityEnd, info.notAfter)) {
        info.error = trSec("Certificate validity timestamps are malformed.");
        return info;
    }
    size_t subjectCs = 0, subjectCl = 0;
    uint8_t subjectTag = 0;
    if (!getTlv(data, t, subjectTag, subjectCs, subjectCl) || t > tbsEnd) {
        info.error = trSec("Certificate subject SEQUENCE is missing.");
        return info;
    }
    info.subject = parseX509Name(data, subjectCs, subjectCs + subjectCl);
    size_t spkiStart = t;
    uint8_t spkiTag = 0;
    size_t spkiCs = 0, spkiCl = 0;
    if (!getTlv(data, t, spkiTag, spkiCs, spkiCl) || spkiTag != 0x30 || t > tbsEnd) {
        info.error = trSec("Certificate subjectPublicKeyInfo SEQUENCE is missing.");
        return info;
    }
    if (spkiCs < spkiCs + spkiCl) {
        size_t kp = spkiCs;
        uint8_t keyAlgTag = 0;
        size_t keyAlgCs = 0, keyAlgCl = 0;
        if (getTlv(data, kp, keyAlgTag, keyAlgCs, keyAlgCl) && keyAlgTag == 0x30 && kp <= spkiCs + spkiCl)
            info.publicKeyAlgorithm = parseAlgorithmName(data, spkiCs, kp);
    }
    Q_UNUSED(spkiStart);
    static const QRegularExpression cnRe(QStringLiteral("(?:^|, )CN=([^,]+)"));
    for (const QString &name : {info.issuer, info.subject}) {
        const QRegularExpressionMatch m = cnRe.match(name);
        if (m.hasMatch() && !m.captured(1).isEmpty() && !info.commonNames.contains(m.captured(1).left(128)))
            info.commonNames.append(m.captured(1).left(128));
    }
    info.parsed = true;
    return info;
}

SecurityInventoryResult buildSecurityInventory(const FirmwareImage &image, const AcpiScanResult &acpi,
                                               const std::vector<ExecutableInfo> *executables, const AmlAnalysisResult *aml,
                                               const CancellationToken &token, const ProgressFn &progress)
{
    SecurityInventoryResult result;
    result.ok = true;
    QVector<PayloadView> payloads;
    QStringList securityModuleNames;
    constexpr int kMaxPayloads = 4096;
    constexpr uint64_t kMaxPayloadBytes = 8ULL * 1024 * 1024;
    constexpr uint64_t kMaxTotalBytes = 96ULL * 1024 * 1024;
    uint64_t totalBytes = 0;
    bool payloadTruncated = false;
    if (image.root) {
        struct StackEntry {
            const FirmwareNode *node = nullptr;
            QString fileGuid;
            QString fileName;
        };
        std::vector<StackEntry> stack;
        stack.push_back({image.root.get(), {}, {}});
        int visited = 0;
        QSet<QString> dedupe;
        while (!stack.empty() && visited < 8000) {
            token.throwIfCancelled();
            const StackEntry e = stack.back();
            stack.pop_back();
            const FirmwareNode *node = e.node;
            if (!node)
                continue;
            ++visited;
            QString fileGuid = e.fileGuid;
            QString fileName = e.fileName;
            if (node->type == NodeType::File) {
                fileGuid = node->guid ? QString::fromStdString(node->guid->toString()) : QString();
                fileName = node->name;
                if (fileName.isEmpty() && !node->moduleRole.isEmpty())
                    fileName = node->moduleRole;
            }
            if ((node->type == NodeType::Capsule || node->type == NodeType::FmpImage) && result.items.size() < 2000) {
                SecurityInventoryItem item;
                item.id = QStringLiteral("security:capsule:%1").arg(result.items.size());
                item.category = QStringLiteral("firmware_update");
                item.label = node->type == NodeType::Capsule ? trSec("Firmware capsule structure") : trSec("Firmware Management Protocol image structure");
                item.detail = trSec("Parsed firmware update/capsule container metadata; capsule authentication and runtime update state were not verified.");
                item.parseState = node->integrity == QStringLiteral("valid") || node->integrity == QStringLiteral("not-applicable") ? QStringLiteral("parsed") : QStringLiteral("detected");
                item.confidence = QStringLiteral("confirmed_structural");
                item.fileGuid = fileGuid;
                item.fileName = fileName;
                item.offset = node->physicalOffset;
                item.sourceOffset = node->sourceOffset;
                item.length = node->size;
                item.derived = node->derived;
                item.provenance = node->provenance;
                item.fields << trSec("Node type: %1").arg(nodeTypeLabel(node->type))
                            << trSec("Integrity: %1; size: %2 bytes").arg(node->integrity).arg(node->size);
                item.signatureCryptographicallyVerified = false;
                item.trustEstablished = false;
                item.runtimeConfigurationVerified = false;
                result.items.push_back(std::move(item));
                ++result.detectedStructures;
                ++result.parsedStructures;
                ++result.firmwareUpdateReferenceCount;
            }
            // Collect security-related module/file display names as heuristic naming references.
            const QString textForName = node->type == NodeType::File ? (node->name + QLatin1Char(' ') + node->moduleRole) : node->name;
            if (!textForName.isEmpty() && result.securityModuleCount < 128) {
                static const QStringList nameTokens = {
                    QStringLiteral("SecureBoot"),
                    QStringLiteral("Security"),
                    QStringLiteral("TPM"),
                    QStringLiteral("Capsule"),
                    QStringLiteral("FirmwareUpdate"),
                    QStringLiteral("AuthenticatedVariable"),
                    QStringLiteral("Variable"),
                    QStringLiteral("SetupMode"),
                    QStringLiteral("SMM"),
                };
                for (const QString &tok : nameTokens) {
                    if (textForName.contains(tok, Qt::CaseInsensitive)) {
                        if (!securityModuleNames.contains(textForName + QLatin1Char('|') + tok)) {
                            securityModuleNames.append(textForName + QLatin1Char('|') + tok);
                            SecurityInventoryItem item;
                            item.id = QStringLiteral("security:module:%1").arg(result.items.size());
                            item.category = QStringLiteral("security_module");
                            item.label = trSec("Security-related name reference: %1").arg(textForName.left(160));
                            item.detail = trSec("Parsed file/section display name matches security token '%1'. Naming is heuristic evidence only and does not prove a protection is enabled or a module is authenticated.").arg(tok);
                            item.parseState = QStringLiteral("detected");
                            item.confidence = QStringLiteral("heuristic");
                            item.fileGuid = fileGuid;
                            item.fileName = fileName;
                            item.offset = node->physicalOffset;
                            item.sourceOffset = node->sourceOffset;
                            item.length = node->size;
                            item.derived = node->derived;
                            item.provenance = node->provenance;
                            item.fields << trSec("Token: %1; node type: %2").arg(tok, nodeTypeLabel(node->type));
                            result.items.push_back(std::move(item));
                            ++result.detectedStructures;
                            ++result.securityModuleCount;
                        }
                        break;
                    }
                }
            }
            if (node->children.empty() && node->source && node->payloadSize() >= 16 && node->payloadSize() <= kMaxPayloadBytes &&
                payloads.size() < kMaxPayloads && totalBytes < kMaxTotalBytes) {
                const uint64_t take = std::min<uint64_t>(node->payloadSize(), kMaxTotalBytes - totalBytes);
                const uint64_t poff = node->payloadOffset();
                if (node->source->inRange(poff, take)) {
                    const QString key = QStringLiteral("%1:%2:%3").arg(reinterpret_cast<quintptr>(node->source.get())).arg(poff).arg(take);
                    if (!dedupe.contains(key)) {
                        dedupe.insert(key);
                        PayloadView pv;
                        const Bytes b = node->source->read(poff, take);
                        pv.bytes = QByteArray(reinterpret_cast<const char *>(b.data()), static_cast<qsizetype>(b.size()));
                        pv.sourceOffset = node->sourceOffset + poff;
                        pv.fileGuid = fileGuid;
                        pv.fileName = fileName;
                        pv.provenance = node->provenance;
                        pv.derived = node->derived;
                        payloads.push_back(std::move(pv));
                        totalBytes += take;
                    }
                }
            }

            // Decoded/derived streams are evidence-bearing payloads too (e.g., decoded compressed
            // sections can contain authenticated modules, signature lists or capsule metadata).
            if (node->children.empty() && node->decodedSource && node->decodedSource->size() >= 16 && node->decodedSource->size() <= kMaxPayloadBytes &&
                payloads.size() < kMaxPayloads && totalBytes < kMaxTotalBytes) {
                const uint64_t take = std::min<uint64_t>(node->decodedSource->size(), kMaxTotalBytes - totalBytes);
                const QString key = QStringLiteral("%1:decoded:0:%2").arg(reinterpret_cast<quintptr>(node->decodedSource.get())).arg(take);
                if (!dedupe.contains(key)) {
                    dedupe.insert(key);
                    PayloadView pv;
                    const Bytes b = node->decodedSource->read(0, take);
                    pv.bytes = QByteArray(reinterpret_cast<const char *>(b.data()), static_cast<qsizetype>(b.size()));
                    pv.sourceOffset = 0;
                    pv.fileGuid = fileGuid;
                    pv.fileName = fileName;
                    pv.provenance = node->provenance.isEmpty() ? trSec("Decoded/derived firmware stream") : node->provenance;
                    pv.derived = true;
                    payloads.push_back(std::move(pv));
                    totalBytes += take;
                }
            }
            for (auto it = node->children.rbegin(); it != node->children.rend(); ++it)
                stack.push_back({it->get(), fileGuid, fileName});
        }
        if (payloads.size() >= kMaxPayloads || totalBytes >= kMaxTotalBytes)
            payloadTruncated = true;
    }
    if (payloadTruncated)
        result.warnings.append(trSec("Security payload scan reached its bounded payload/byte limit; some payloads were not scanned."));

    std::array<std::array<uint8_t, 16>, 10> typeGuidBytes{};
    std::array<int, 256> typeFirstIndex{};
    typeFirstIndex.fill(-1);
    for (size_t ti = 0; ti < kSignatureTypes.size(); ++ti) {
        const QByteArray g = guidBytes(kSignatureTypes[ti].guid);
        if (g.size() != 16)
            continue;
        std::memcpy(typeGuidBytes[ti].data(), g.constData(), 16);
        const int first = static_cast<unsigned char>(typeGuidBytes[ti][0]);
        if (typeFirstIndex[static_cast<size_t>(first)] < 0)
            typeFirstIndex[static_cast<size_t>(first)] = static_cast<int>(ti);
    }
    std::array<std::array<uint8_t, 16>, kProtocolRefs.size()> protoGuidBytes{};
    std::array<int, 256> protoFirstIndex{};
    protoFirstIndex.fill(-1);
    for (size_t pi = 0; pi < kProtocolRefs.size(); ++pi) {
        const QByteArray g = guidBytes(kProtocolRefs[pi].guid);
        if (g.size() != 16)
            continue;
        std::memcpy(protoGuidBytes[pi].data(), g.constData(), 16);
        const int first = static_cast<unsigned char>(protoGuidBytes[pi][0]);
        if (protoFirstIndex[static_cast<size_t>(first)] < 0)
            protoFirstIndex[static_cast<size_t>(first)] = static_cast<int>(pi);
    }

    const QVector<QPair<QString, bool>> refTokens = {
        {QStringLiteral("SecureBoot"), false},
        {QStringLiteral("SetupMode"), false},
        {QStringLiteral("ImageSecurityDatabase"), false},
        {QStringLiteral("EFI_IMAGE_SECURITY_DATABASE"), false},
        {QStringLiteral("VendorKeys"), false},
        {QStringLiteral("CustomMode"), false},
        {QStringLiteral("PK"), true},
        {QStringLiteral("KEK"), true},
        {QStringLiteral("dbx"), true},
    };
    const QVector<QPair<QString, bool>> tpmTokens = {
        {QStringLiteral("TPM2"), false},
        {QStringLiteral("TCG2"), false},
        {QStringLiteral("TPM"), true},
        {QStringLiteral("Tpm"), true},
    };
    const QVector<QPair<QString, bool>> updateTokens = {
        {QStringLiteral("FMP"), true},
        {QStringLiteral("CapsuleUpdate"), false},
        {QStringLiteral("FirmwareManagement"), false},
        {QStringLiteral("ESRT"), true},
    };
    const QVector<QPair<QString, bool>> rollbackTokens = {
        {QStringLiteral("AntiRollback"), false},
        {QStringLiteral("Rollback"), false},
        {QStringLiteral("SecurityVersion"), false},
        {QStringLiteral("Downgrade"), false},
    };

    int processed = 0;
    for (const PayloadView &pv : payloads) {
        token.throwIfCancelled();
        const Bytes bytes(reinterpret_cast<const uint8_t *>(pv.bytes.constData()), static_cast<size_t>(pv.bytes.size()));
        const QString provenance = pv.provenance.isEmpty() ? trSec("Parsed firmware payload") : pv.provenance;
        // EFI_SIGNATURE_LIST scan with known type GUIDs and bounded structure validation.
        size_t i = 0;
        while (i + 28 <= bytes.size()) {
            if (result.signatureListCount >= 256)
                break;
            const int typeIndex = typeFirstIndex[bytes[i]];
            if (typeIndex < 0 || std::memcmp(bytes.data() + i, typeGuidBytes[static_cast<size_t>(typeIndex)].data(), 16) != 0) {
                ++i;
                continue;
            }
            const SignatureType &typeInfo = kSignatureTypes[static_cast<size_t>(typeIndex)];
            const uint32_t listSize = loadU32(bytes.data() + i + 16, Endian::Little);
            const uint32_t headerSize = loadU32(bytes.data() + i + 20, Endian::Little);
            const uint32_t sigSize = loadU32(bytes.data() + i + 24, Endian::Little);
            const uint64_t headerEnd = 28ULL + headerSize;
            bool valid = listSize >= headerEnd && listSize <= bytes.size() - i && headerSize <= 4096 && sigSize >= 16 &&
                         sigSize <= 1024 * 1024 && (listSize - headerEnd) % sigSize == 0;
            const uint64_t count64 = valid ? (listSize - headerEnd) / sigSize : 0;
            if (!valid || count64 == 0 || count64 > 4096) {
                ++i;
                continue;
            }
            EfiSignatureListInfo list;
            list.signatureTypeGuid = QString::fromLatin1(typeInfo.guid);
            list.typeLabel = QString::fromLatin1(typeInfo.label);
            list.listSize = listSize;
            list.headerSize = headerSize;
            list.signatureSize = sigSize;
            list.signatureCount = static_cast<int>(count64);
            list.offset = static_cast<uint64_t>(i);
            list.sourceOffset = pv.sourceOffset + i;
            list.provenance = provenance;
            const uint64_t entriesStart = i + headerEnd;
            for (uint64_t n = 0; n < count64 && n < 64; ++n) {
                const uint64_t entryOff = entriesStart + n * sigSize;
                if (n < 32)
                    list.ownerGuids.append(hexGuid(QByteArray(reinterpret_cast<const char *>(bytes.data() + entryOff), 16)));
                if (typeInfo.x509 && sigSize > 16) {
                    const uint64_t derOff = entryOff + 16;
                    const uint64_t derLen = sigSize - 16;
                    if (derLen <= 1024 * 1024 && derOff + derLen <= bytes.size()) {
                        const QByteArray der(reinterpret_cast<const char *>(bytes.data() + derOff), static_cast<qsizetype>(derLen));
                        X509CertificateInfo cert = parseX509Certificate(der, derOff, pv.sourceOffset + derOff, provenance);
                        cert.sourceOffset = pv.sourceOffset + derOff;
                        list.certificates.append(cert);
                        result.certificates.append(cert);
                        ++result.certificateCount;
                        if (cert.parsed)
                            ++result.parsedCertificateCount;
                    } else {
                        list.warnings.append(trSec("X.509 DER entry lies outside the bounded payload range."));
                    }
                }
            }
            SecurityInventoryItem item;
            item.id = QStringLiteral("security:siglist:%1").arg(result.signatureListCount);
            item.category = QStringLiteral("signature_list");
            item.label = trSec("EFI_SIGNATURE_LIST · %1").arg(list.typeLabel);
            item.detail = trSec("Validated EFI_SIGNATURE_LIST structure with %1 signature entry(ies). Structure parse only; signatures and trust chains are not verified.").arg(list.signatureCount);
            item.parseState = QStringLiteral("parsed");
            item.confidence = QStringLiteral("confirmed_structural");
            item.fileGuid = pv.fileGuid;
            item.fileName = pv.fileName;
            item.offset = list.offset;
            item.sourceOffset = list.sourceOffset;
            item.length = listSize;
            item.derived = pv.derived;
            item.provenance = provenance;
            item.fields << trSec("Signature type: %1 (%2)").arg(list.typeLabel, list.signatureTypeGuid)
                        << trSec("List size: %1 bytes; header: %2 bytes; signature size: %3 bytes").arg(list.listSize).arg(list.headerSize).arg(list.signatureSize)
                        << trSec("Entries: %1; owner GUID example: %2").arg(list.signatureCount).arg(list.ownerGuids.value(0));
            result.items.push_back(std::move(item));
            ++result.detectedStructures;
            ++result.parsedStructures;
            ++result.signatureListCount;
            result.signatureLists.append(list);
            for (const X509CertificateInfo &cert : list.certificates) {
                SecurityInventoryItem ci;
                ci.id = QStringLiteral("security:cert:%1").arg(result.items.size());
                ci.category = QStringLiteral("certificate");
                ci.label = trSec("X.509 certificate: %1").arg(cert.subject.isEmpty() ? trSec("unparsed subject") : cert.subject);
                ci.detail = trSec("DER certificate metadata parsed. Signature verification, revocation, policy trust and authenticity were not established.");
                ci.parseState = cert.parsed ? QStringLiteral("parsed") : QStringLiteral("parsed_with_warnings");
                ci.confidence = cert.parsed ? QStringLiteral("parsed_metadata") : QStringLiteral("heuristic");
                ci.fileGuid = pv.fileGuid;
                ci.fileName = pv.fileName;
                ci.offset = cert.offset;
                ci.sourceOffset = cert.sourceOffset;
                ci.length = cert.derLength;
                ci.derived = pv.derived;
                ci.provenance = provenance;
                ci.fields << trSec("SHA-256: %1").arg(cert.sha256)
                          << trSec("Subject: %1").arg(cert.subject)
                          << trSec("Issuer: %1").arg(cert.issuer)
                          << trSec("Serial: %1").arg(cert.serialHex)
                          << trSec("Validity: %1 to %2").arg(cert.notBefore, cert.notAfter)
                          << trSec("Signature algorithm: %1; public key: %2").arg(cert.signatureAlgorithm, cert.publicKeyAlgorithm);
                if (!cert.error.isEmpty())
                    ci.fields << trSec("Parse warning: %1").arg(cert.error);
                ci.signatureCryptographicallyVerified = false;
                ci.trustEstablished = false;
                ci.runtimeConfigurationVerified = false;
                result.items.push_back(std::move(ci));
                ++result.detectedStructures;
                if (cert.parsed)
                    ++result.parsedStructures;
            }
            i += listSize;
        }
        // Reference tokens in payload bytes (presence only; no runtime meaning).
        auto addTokenRefs = [&](const QVector<QPair<QString, bool>> &tokens, const QString &category, const QString &labelPrefix,
                                int &counter, int maxCounter) {
            for (const auto &tok : tokens) {
                if (counter >= maxCounter || result.items.size() >= 2000)
                    break;
                size_t pos = 0;
                if (!containsToken(bytes, tok.first.toLatin1(), tok.second, pos))
                    continue;
                SecurityInventoryItem item;
                item.id = QStringLiteral("security:ref:%1").arg(result.items.size());
                item.category = category;
                item.label = trSec("%1 reference: %2").arg(labelPrefix, tok.first);
                item.detail = trSec("ASCII reference marker found in payload bytes. Presence is evidence of a string/reference only; it does not prove a variable value, protocol installation or enabled protection.");
                item.parseState = QStringLiteral("detected");
                item.confidence = QStringLiteral("reference_only");
                item.fileGuid = pv.fileGuid;
                item.fileName = pv.fileName;
                item.offset = pos;
                item.sourceOffset = pv.sourceOffset + pos;
                item.length = static_cast<uint64_t>(tok.first.size());
                item.derived = pv.derived;
                item.provenance = provenance;
                item.fields << trSec("Payload offset: 0x%1; token: %2").arg(pos, 0, 16).arg(tok.first);
                result.items.push_back(std::move(item));
                ++result.detectedStructures;
                ++counter;
            }
        };
        addTokenRefs(refTokens, QStringLiteral("secure_boot_reference"), trSec("Secure Boot"), result.secureBootReferenceCount, 64);
        addTokenRefs(tpmTokens, QStringLiteral("tpm_reference"), trSec("TPM"), result.tpmReferenceCount, 64);
        addTokenRefs(updateTokens, QStringLiteral("firmware_update"), trSec("Firmware update"), result.firmwareUpdateReferenceCount, 64);
        addTokenRefs(rollbackTokens, QStringLiteral("rollback"), trSec("Rollback metadata"), result.rollbackReferenceCount, 64);

        // Known protocol/firmware GUID byte references.
        const QByteArray rawView = QByteArray::fromRawData(reinterpret_cast<const char *>(bytes.data()), static_cast<qsizetype>(bytes.size()));
        for (size_t pi = 0; pi < kProtocolRefs.size(); ++pi) {
            const ProtocolReference &pr = kProtocolRefs[pi];
            if (result.items.size() >= 2000)
                break;
            if (protoGuidBytes[pi][0] == 0)
                continue;
            const QByteArray g(reinterpret_cast<const char *>(protoGuidBytes[pi].data()), 16);
            size_t startSearch = 0;
            while (startSearch < bytes.size()) {
                const qsizetype idx = rawView.indexOf(g, static_cast<qsizetype>(startSearch));
                if (idx < 0)
                    break;
                const size_t found = static_cast<size_t>(idx);
                SecurityInventoryItem item;
                item.id = QStringLiteral("security:guid:%1").arg(result.items.size());
                item.category = QString::fromLatin1(pr.category);
                item.label = trSec("Reference to %1 GUID").arg(QString::fromLatin1(pr.name));
                item.detail = trSec("Exact 16-byte GUID sequence found in payload bytes. This is a protocol/metadata reference only and does not establish that the interface is installed, enabled or reachable at runtime.");
                item.parseState = QStringLiteral("detected");
                item.confidence = QStringLiteral("reference_only");
                item.fileGuid = pv.fileGuid;
                item.fileName = pv.fileName;
                item.offset = found;
                item.sourceOffset = pv.sourceOffset + found;
                item.length = 16;
                item.derived = pv.derived;
                item.provenance = provenance;
                item.fields << trSec("GUID: %1; payload offset: 0x%2").arg(QString::fromLatin1(pr.guid)).arg(found, 0, 16);
                ++result.detectedStructures;
                if (item.category == QStringLiteral("tpm_reference"))
                    ++result.tpmReferenceCount;
                else if (item.category == QStringLiteral("firmware_update"))
                    ++result.firmwareUpdateReferenceCount;
                else
                    ++result.secureBootReferenceCount;
                result.items.push_back(std::move(item));
                startSearch = found + 16;
                if (startSearch > bytes.size())
                    break;
            }
        }
        if (progress && !payloads.isEmpty())
            progress(static_cast<uint64_t>(++processed), static_cast<uint64_t>(payloads.size()));
    }

    if (executables) {
        for (const ExecutableInfo &e : *executables) {
            if (!e.hasCertificateTable || result.executableSignatureMetadataCount >= 128)
                continue;
            SecurityInventoryItem item;
            item.id = QStringLiteral("security:execsign:%1").arg(result.items.size());
            item.category = QStringLiteral("executable_signature_metadata");
            item.label = trSec("Executable certificate table metadata (%1)").arg(e.format);
            item.detail = trSec("PE/COFF certificate-table metadata was parsed. Signature presence is not verification; authenticity and trust were not established.");
            item.parseState = QStringLiteral("detected");
            item.confidence = QStringLiteral("confirmed_structural");
            item.offset = e.certificateOffset;
            item.sourceOffset = e.certificateOffset;
            item.length = e.certificateSize;
            item.fields << trSec("Certificate offset: 0x%1; size: %2 bytes").arg(e.certificateOffset, 0, 16).arg(e.certificateSize);
            result.items.push_back(std::move(item));
            ++result.detectedStructures;
            ++result.executableSignatureMetadataCount;
        }
    }
    // ACPI TPM/TCG2 tables and AML security-related objects.
    for (const AcpiTable &t : acpi.tables) {
        if (t.signature != QStringLiteral("TPM2") && t.signature != QStringLiteral("TCG2"))
            continue;
        if (result.acpiReferenceCount >= 256 || result.items.size() >= 2000)
            break;
        SecurityInventoryItem item;
        item.id = QStringLiteral("security:acpi:%1").arg(result.items.size());
        item.category = QStringLiteral("tpm_reference");
        item.label = trSec("ACPI table %1 (%2)").arg(t.signature, t.oemTableId.left(48));
        item.detail = trSec("ACPI TPM/TCG table structure metadata parsed. TPM hardware presence, firmware measurements and runtime configuration were not verified.");
        item.parseState = t.checksumValid ? QStringLiteral("parsed") : QStringLiteral("parsed_with_warnings");
        item.confidence = QStringLiteral("confirmed_structural");
        item.offset = t.offset;
        item.sourceOffset = t.offset;
        item.length = t.availableLength;
        item.derived = t.derived;
        item.provenance = t.provenance;
        item.fields << trSec("Checksum valid: %1; revision: %2; OEM ID: %3").arg(t.checksumValid ? trSec("yes") : trSec("no")).arg(t.revision).arg(t.oemId);
        result.items.push_back(std::move(item));
        ++result.detectedStructures;
        if (t.checksumValid)
            ++result.parsedStructures;
        ++result.tpmReferenceCount;
        ++result.acpiReferenceCount;
    }
    if (aml) {
        for (const AmlObject &obj : aml->objects) {
            if (!obj.securityRelated || result.acpiReferenceCount >= 256 || result.items.size() >= 2000)
                continue;
            SecurityInventoryItem item;
            item.id = QStringLiteral("security:aml:%1").arg(result.items.size());
            item.category = QStringLiteral("acpi_reference");
            item.label = trSec("ACPI object: %1").arg(obj.name);
            item.detail = trSec("Security-related ACPI/AML object from %1 metadata. Static namespace analysis only; AML is never executed and no protection state is inferred.").arg(obj.fromExternalTool ? trSec("ACPICA iasl disassembly") : trSec("bounded internal heuristic scan"));
            item.parseState = obj.fromExternalTool ? QStringLiteral("parsed") : QStringLiteral("detected");
            item.confidence = obj.confidence;
            item.offset = obj.amlOffset;
            item.sourceOffset = obj.amlOffset;
            item.derived = true;
            item.provenance = trSec("Table %1 (%2), object %3").arg(obj.tableIndex).arg(obj.tableSignature, obj.kind);
            item.fields << trSec("Kind: %1; method/tool confidence: %2").arg(obj.kind, obj.confidence);
            result.items.push_back(std::move(item));
            ++result.detectedStructures;
            if (obj.fromExternalTool)
                ++result.parsedStructures;
            ++result.acpiReferenceCount;
        }
    }
    result.summary = trSec("Security inventory: %1 item(s) from %2 payload(s) (%3 bytes scanned); %4 signature list(s), %5 X.509 certificate(s) (%6 DER-parsed), %7 secure-boot reference(s), %8 TPM reference(s), %9 update/capsule reference(s), %10 rollback reference(s), %11 executable certificate-table reference(s), %12 security-named module reference(s), %13 ACPI reference(s). Cryptographically verified: 0; trust established: 0; runtime configuration verified: 0. Structural detection and parsed metadata do not prove a protection is enabled on a physical device.")
                         .arg(result.items.size())
                         .arg(payloads.size())
                         .arg(totalBytes)
                         .arg(result.signatureListCount)
                         .arg(result.certificateCount)
                         .arg(result.parsedCertificateCount)
                         .arg(result.secureBootReferenceCount)
                         .arg(result.tpmReferenceCount)
                         .arg(result.firmwareUpdateReferenceCount)
                         .arg(result.rollbackReferenceCount)
                         .arg(result.executableSignatureMetadataCount)
                         .arg(result.securityModuleCount)
                         .arg(result.acpiReferenceCount);
    return result;
}

QJsonObject securityInventoryToJson(const SecurityInventoryResult &result, const QString &imageName, const QString &imageSha256)
{
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.security-inventory.v1"));
    root.insert(QStringLiteral("ok"), result.ok);
    root.insert(QStringLiteral("imageName"), imageName);
    root.insert(QStringLiteral("imageSha256"), imageSha256);
    root.insert(QStringLiteral("summary"), result.summary);
    root.insert(QStringLiteral("error"), result.error);
    root.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(result.warnings));
    QJsonObject counts;
    counts.insert(QStringLiteral("items"), result.items.size());
    counts.insert(QStringLiteral("signatureLists"), result.signatureListCount);
    counts.insert(QStringLiteral("certificates"), result.certificateCount);
    counts.insert(QStringLiteral("parsedCertificates"), result.parsedCertificateCount);
    counts.insert(QStringLiteral("secureBootReferences"), result.secureBootReferenceCount);
    counts.insert(QStringLiteral("tpmReferences"), result.tpmReferenceCount);
    counts.insert(QStringLiteral("firmwareUpdateReferences"), result.firmwareUpdateReferenceCount);
    counts.insert(QStringLiteral("rollbackReferences"), result.rollbackReferenceCount);
    counts.insert(QStringLiteral("executableSignatureMetadata"), result.executableSignatureMetadataCount);
    counts.insert(QStringLiteral("securityModuleReferences"), result.securityModuleCount);
    counts.insert(QStringLiteral("acpiReferences"), result.acpiReferenceCount);
    counts.insert(QStringLiteral("cryptographicallyVerified"), 0);
    counts.insert(QStringLiteral("trustEstablished"), 0);
    counts.insert(QStringLiteral("runtimeConfigurationVerified"), 0);
    root.insert(QStringLiteral("counts"), counts);
    QJsonArray items;
    for (const SecurityInventoryItem &i : result.items) {
        QJsonObject o;
        o.insert(QStringLiteral("id"), i.id);
        o.insert(QStringLiteral("category"), i.category);
        o.insert(QStringLiteral("label"), i.label);
        o.insert(QStringLiteral("detail"), i.detail);
        o.insert(QStringLiteral("parseState"), i.parseState);
        o.insert(QStringLiteral("confidence"), i.confidence);
        o.insert(QStringLiteral("fileGuid"), i.fileGuid);
        o.insert(QStringLiteral("fileName"), i.fileName);
        o.insert(QStringLiteral("provenance"), i.provenance);
        o.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(i.offset, 0, 16));
        o.insert(QStringLiteral("sourceOffset"), QStringLiteral("0x%1").arg(i.sourceOffset, 0, 16));
        o.insert(QStringLiteral("length"), static_cast<double>(i.length));
        o.insert(QStringLiteral("derived"), i.derived);
        o.insert(QStringLiteral("signatureCryptographicallyVerified"), false);
        o.insert(QStringLiteral("trustEstablished"), false);
        o.insert(QStringLiteral("runtimeConfigurationVerified"), false);
        o.insert(QStringLiteral("fields"), QJsonArray::fromStringList(i.fields));
        items.append(o);
    }
    root.insert(QStringLiteral("items"), items);
    QJsonArray certs;
    for (const X509CertificateInfo &c : result.certificates) {
        QJsonObject o;
        o.insert(QStringLiteral("parsed"), c.parsed);
        o.insert(QStringLiteral("error"), c.error);
        o.insert(QStringLiteral("sha256"), c.sha256);
        o.insert(QStringLiteral("subject"), c.subject);
        o.insert(QStringLiteral("issuer"), c.issuer);
        o.insert(QStringLiteral("serialHex"), c.serialHex);
        o.insert(QStringLiteral("notBefore"), c.notBefore);
        o.insert(QStringLiteral("notAfter"), c.notAfter);
        o.insert(QStringLiteral("signatureAlgorithm"), c.signatureAlgorithm);
        o.insert(QStringLiteral("publicKeyAlgorithm"), c.publicKeyAlgorithm);
        o.insert(QStringLiteral("commonNames"), QJsonArray::fromStringList(c.commonNames));
        o.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(c.offset, 0, 16));
        o.insert(QStringLiteral("sourceOffset"), QStringLiteral("0x%1").arg(c.sourceOffset, 0, 16));
        o.insert(QStringLiteral("derLength"), static_cast<double>(c.derLength));
        o.insert(QStringLiteral("provenance"), c.provenance);
        o.insert(QStringLiteral("cryptographicallyVerified"), false);
        o.insert(QStringLiteral("trustEstablished"), false);
        certs.append(o);
    }
    root.insert(QStringLiteral("certificates"), certs);
    return root;
}

} // namespace fs
