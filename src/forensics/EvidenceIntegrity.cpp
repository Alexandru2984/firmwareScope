#include "forensics/EvidenceIntegrity.h"

#include "core/Version.h"
#include "forensics/InteropExchange.h"
#include "lab/LabCommon.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSet>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <algorithm>
#include <memory>

namespace fs {
namespace {

QString trEvidence(const char *text)
{
    return QCoreApplication::translate("EvidenceIntegrity", text);
}

constexpr int kMaxManifestBytes = 8 * 1024 * 1024;
constexpr int kMaxManifestEntries = 2048;
constexpr int kMaxSignatureBytes = 64 * 1024;

bool isHexSha256(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{64}$"));
    return re.match(s).hasMatch();
}

bool isToken(const QString &s, int maxLen = 128)
{
    return labPlainToken(s, maxLen);
}

void setError(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

QByteArray sha256Bytes(const QByteArray &bytes)
{
    return QCryptographicHash::hash(bytes, QCryptographicHash::Sha256);
}

QString base64Of(const QByteArray &bytes)
{
    return QString::fromLatin1(bytes.toBase64(QByteArray::Base64Encoding | QByteArray::OmitTrailingEquals));
}

QByteArray base64Decode(const QString &text, bool *ok = nullptr)
{
    const QByteArray decoded = QByteArray::fromBase64(text.toLatin1(), QByteArray::Base64Encoding);
    const bool valid = !decoded.isEmpty() || text.isEmpty();
    if (ok)
        *ok = valid;
    return decoded;
}

bool validateManifestInput(const EvidenceManifest &m, QString *error)
{
    if (m.schema != QString::fromLatin1(kEvidenceManifestSchema)) {
        setError(error, trEvidence("Unsupported evidence manifest schema."));
        return false;
    }
    static const QRegularExpression idRe(QStringLiteral("^[A-Za-z0-9._:-]{1,128}$"));
    if (!idRe.match(m.manifestId).hasMatch()) {
        setError(error, trEvidence("Manifest identifier is missing or invalid."));
        return false;
    }
    if (m.subject.trimmed().isEmpty() || m.subject.size() > 256) {
        setError(error, trEvidence("Manifest subject is missing or exceeds its length limit."));
        return false;
    }
    static const QRegularExpression tsRe(QStringLiteral("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,6})?Z$"));
    if (!m.createdAt.isEmpty() && !tsRe.match(m.createdAt).hasMatch()) {
        setError(error, trEvidence("Manifest createdAt must be a bounded UTC ISO-8601 timestamp."));
        return false;
    }
    if (m.entries.size() > kMaxManifestEntries) {
        setError(error, trEvidence("Manifest exceeds the maximum number of entries."));
        return false;
    }
    QSet<QString> ids, paths;
    for (int i = 0; i < m.entries.size(); ++i) {
        const EvidenceManifestEntry &e = m.entries.at(i);
        const QString base = QStringLiteral("entries[%1]").arg(i);
        static const QRegularExpression idRe(QStringLiteral("^[A-Za-z0-9._:-]{1,128}$"));
        if (!idRe.match(e.id).hasMatch()) {
            setError(error, trEvidence("%1.id is missing or invalid.").arg(base));
            return false;
        }
        if (ids.contains(e.id)) {
            setError(error, trEvidence("Duplicate manifest entry id '%1'.").arg(e.id.left(80)));
            return false;
        }
        ids.insert(e.id);
        if (!isToken(e.kind, 64) || !isKnownObservationDomain(e.domain)) {
            setError(error, trEvidence("%1 has an invalid kind or observation domain.").arg(base));
            return false;
        }
        if (!safeLogicalEvidencePath(e.logicalPath)) {
            setError(error, trEvidence("%1.logicalPath is unsafe or malformed.").arg(base));
            return false;
        }
        if (paths.contains(e.logicalPath)) {
            setError(error, trEvidence("Duplicate manifest logical path '%1'.").arg(e.logicalPath.left(160)));
            return false;
        }
        paths.insert(e.logicalPath);
        if (!isHexSha256(e.sha256)) {
            setError(error, trEvidence("%1.sha256 must be 64 lowercase hex characters.").arg(base));
            return false;
        }
        if (e.bytes < 0 || e.bytes > 256LL * 1024 * 1024) {
            setError(error, trEvidence("%1.bytes is out of range.").arg(base));
            return false;
        }
    }
    return true;
}

QJsonObject manifestContentObject(const EvidenceManifest &m)
{
    QJsonArray entries;
    for (const EvidenceManifestEntry &e : m.entries) {
        entries.append(QJsonObject{
            {QStringLiteral("id"), e.id},
            {QStringLiteral("kind"), e.kind},
            {QStringLiteral("domain"), e.domain},
            {QStringLiteral("logicalPath"), e.logicalPath},
            {QStringLiteral("mediaType"), e.mediaType},
            {QStringLiteral("sha256"), e.sha256},
            {QStringLiteral("bytes"), static_cast<double>(e.bytes)},
            {QStringLiteral("metadata"), e.metadata},
        });
    }
    return QJsonObject{
        {QStringLiteral("schema"), m.schema},
        {QStringLiteral("manifestId"), m.manifestId},
        {QStringLiteral("subject"), m.subject},
        {QStringLiteral("createdAt"), m.createdAt},
        {QStringLiteral("entries"), entries},
        {QStringLiteral("metadata"), m.metadata},
    };
}

bool validateSignatureStructure(const EvidenceSignature &sig, QString *error)
{
    if (sig.schema != QString::fromLatin1(kEvidenceSignatureSchema)) {
        setError(error, trEvidence("Unsupported evidence signature schema."));
        return false;
    }
    if (!isToken(sig.signerId, 128) || !isHexSha256(sig.publicKeySha256) || !isHexSha256(sig.signedManifestSha256)) {
        setError(error, trEvidence("Signature metadata identifiers/digests are missing or invalid."));
        return false;
    }
    if (sig.algorithm != QStringLiteral("ed25519")) {
        setError(error, trEvidence("Unsupported signature algorithm '%1'.").arg(sig.algorithm.left(64)));
        return false;
    }
    if (sig.publicKeyPem.size() > 8192 || !sig.publicKeyPem.contains(QStringLiteral("BEGIN PUBLIC KEY"))) {
        setError(error, trEvidence("Signature public key is missing or exceeds its limit."));
        return false;
    }
    if (sig.signatureBase64.size() > 4096) {
        setError(error, trEvidence("Signature value exceeds its limit."));
        return false;
    }
    return true;
}

EVP_PKEY *loadPrivateKey(const QString &pem, QString *error)
{
    if (pem.isEmpty() || pem.size() > 16384) {
        setError(error, trEvidence("Private key PEM is empty or exceeds its limit."));
        return nullptr;
    }
    const QByteArray pemBytes = pem.toUtf8();
    BIO *bio = BIO_new_mem_buf(pemBytes.constData(), pemBytes.size());
    if (!bio) {
        setError(error, trEvidence("Cannot allocate key parsing buffer."));
        return nullptr;
    }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!key) {
        setError(error, trEvidence("Provided private key is not a valid PEM private key."));
        return nullptr;
    }
    if (EVP_PKEY_get_base_id(key) != EVP_PKEY_ED25519) {
        EVP_PKEY_free(key);
        setError(error, trEvidence("Only Ed25519 signing keys are supported for optional evidence signatures."));
        return nullptr;
    }
    return key;
}

EVP_PKEY *loadPublicKey(const QString &pem, QString *error)
{
    if (pem.isEmpty() || pem.size() > 16384) {
        setError(error, trEvidence("Public key PEM is empty or exceeds its limit."));
        return nullptr;
    }
    const QByteArray pemBytes = pem.toUtf8();
    BIO *bio = BIO_new_mem_buf(pemBytes.constData(), pemBytes.size());
    if (!bio) {
        setError(error, trEvidence("Cannot allocate key parsing buffer."));
        return nullptr;
    }
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!key) {
        setError(error, trEvidence("Public key PEM is invalid."));
        return nullptr;
    }
    if (EVP_PKEY_get_base_id(key) != EVP_PKEY_ED25519) {
        EVP_PKEY_free(key);
        setError(error, trEvidence("Only Ed25519 public keys are supported for optional evidence signatures."));
        return nullptr;
    }
    return key;
}

QString pkeyPublicKeyPem(EVP_PKEY *key)
{
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio)
        return {};
    QString out;
    if (PEM_write_bio_PUBKEY(bio, key) == 1) {
        BUF_MEM *mem = nullptr;
        BIO_get_mem_ptr(bio, &mem);
        if (mem && mem->data)
            out = QString::fromUtf8(mem->data, static_cast<int>(mem->length));
    }
    BIO_free(bio);
    return out;
}

QString pkeyPublicKeySha256(EVP_PKEY *key)
{
    // Hash the canonical DER SubjectPublicKeyInfo (not the PEM formatting).
    unsigned char *der = nullptr;
    const int len = i2d_PUBKEY(key, &der);
    if (len <= 0 || !der)
        return {};
    const QString digest = QString::fromLatin1(sha256Bytes(QByteArray(reinterpret_cast<const char *>(der), len)).toHex());
    OPENSSL_free(der);
    return digest;
}

QString normalizeMac(const QString &s)
{
    return s.trimmed().toLower();
}

bool isRedactedValue(const QJsonValue &v)
{
    return v.isString() && (v.toString().contains(QStringLiteral("[REDACTED"), Qt::CaseInsensitive) || v.toString().startsWith(QStringLiteral("REDACTED"), Qt::CaseInsensitive));
}

bool isCaseObservationCanonicalPath(const QString &path)
{
    if (!path.startsWith(QStringLiteral("observations[")) || !path.endsWith(QLatin1Char(']')))
        return false;
    const QString index = path.mid(13, path.size() - 14);
    if (index.isEmpty() || index.size() > 8)
        return false;
    for (const QChar c : index)
        if (c < QLatin1Char('0') || c > QLatin1Char('9'))
            return false;
    return true;
}

struct RedactionRule {
    QString category;
    bool replaceContainer = true;
};

struct RedactionWalker {
    const RedactionPolicy &policy;
    bool preview = false;
    RedactionPreview previewResult;
    RedactionResult result;
    int redactedCount = 0;
    QSet<QString> categories;
    QStringList warnings;
    QSet<QString> seenPaths;

    explicit RedactionWalker(const RedactionPolicy &p)
        : policy(p) {}

    bool shouldRedactKey(const QString &key, const QString &parentPath, QString *category) const
    {
        const QString k = key.toLower();
        const bool inNvram = parentPath.contains(QStringLiteral("nvram"), Qt::CaseInsensitive) || parentPath.contains(QStringLiteral("variables"), Qt::CaseInsensitive) || parentPath.contains(QStringLiteral("varstore"), Qt::CaseInsensitive);
        if (policy.redactSerialNumbers && (k == QStringLiteral("systemserial") || k == QStringLiteral("serialnumber") || k == QStringLiteral("serial") || k == QStringLiteral("biosserial"))) {
            *category = QStringLiteral("serial_number");
            return true;
        }
        if (policy.redactSmbiosUuids && (k == QStringLiteral("systemuuid") || k == QStringLiteral("smbiosuuid") || k == QStringLiteral("uuid") || k == QStringLiteral("system_uuid"))) {
            *category = QStringLiteral("smbios_uuid");
            return true;
        }
        if (policy.redactHostnames && (k == QStringLiteral("hostname") || k == QStringLiteral("host_name") || k == QStringLiteral("computername") || k == QStringLiteral("nodename"))) {
            *category = QStringLiteral("hostname");
            return true;
        }
        if (policy.redactUsernames && (k == QStringLiteral("username") || k == QStringLiteral("user_name") || k == QStringLiteral("user") || k == QStringLiteral("login") || k == QStringLiteral("owner") || k == QStringLiteral("analystname"))) {
            *category = QStringLiteral("username");
            return true;
        }
        if (policy.redactMacAddresses && (k == QStringLiteral("macaddress") || k == QStringLiteral("mac_address") || k == QStringLiteral("mac") || k == QStringLiteral("bssid"))) {
            *category = QStringLiteral("mac_address");
            return true;
        }
        if (policy.redactStorageIds && (k == QStringLiteral("storageid") || k == QStringLiteral("storage_id") || k == QStringLiteral("diskserial") || k == QStringLiteral("volumeid") || k == QStringLiteral("partitionuuid") || k == QStringLiteral("storagedeviceid") || k == QStringLiteral("deviceidentifier"))) {
            *category = QStringLiteral("storage_identifier");
            return true;
        }
        if (policy.redactPaths && k != QStringLiteral("logicalpath") && (k.contains(QStringLiteral("path")) || k == QStringLiteral("firmwarecode") || k == QStringLiteral("seriallogpath") || k == QStringLiteral("qemustdoutpath") || k == QStringLiteral("qemustderrpath") || k == QStringLiteral("qmpsocketpath") || k == QStringLiteral("workspacedir") || k == QStringLiteral("workdir") || k == QStringLiteral("sourcefile") || k == QStringLiteral("filelargest") || k == QStringLiteral("filePath") || k == QStringLiteral("sourcePath"))) {
            *category = QStringLiteral("filesystem_path");
            return true;
        }
        if (policy.redactNotes && (k == QStringLiteral("notes") || k == QStringLiteral("note") || k == QStringLiteral("privateNotes") || k == QStringLiteral("analystNotes") || k == QStringLiteral("comment"))) {
            *category = QStringLiteral("analyst_note");
            return true;
        }
        if (policy.redactNvramValues && inNvram && (k == QStringLiteral("data") || k == QStringLiteral("value") || k == QStringLiteral("valuebase64") || k == QStringLiteral("database64"))) {
            *category = QStringLiteral("nvram_value");
            return true;
        }
        if (policy.redactTelemetryValues && (parentPath.contains(QStringLiteral("telemetry"), Qt::CaseInsensitive) || parentPath.contains(QStringLiteral("metrics"), Qt::CaseInsensitive)) && (k == QStringLiteral("value") || k == QStringLiteral("mean") || k == QStringLiteral("median") || k == QStringLiteral("min") || k == QStringLiteral("max") || k == QStringLiteral("values"))) {
            *category = QStringLiteral("telemetry_value");
            return true;
        }
        if (policy.redactSoftware && (k == QStringLiteral("installedsoftware") || k == QStringLiteral("softwareinventory") || k == QStringLiteral("programs") || k == QStringLiteral("software"))) {
            *category = QStringLiteral("installed_software");
            return true;
        }
        return false;
    }

    QJsonValue marker(const QString &category) const
    {
        return QStringLiteral("[REDACTED:%1]").arg(category);
    }

    void record(const QString &path, const QString &category, const QString &action)
    {
        ++redactedCount;
        categories.insert(category);
        if (preview && !seenPaths.contains(path) && previewResult.fields.size() < 4096) {
            seenPaths.insert(path);
            previewResult.fields.append(RedactedField{path.left(512), category, action});
        }
    }

    QJsonValue walkValue(const QJsonValue &v, const QString &path, const QString &parentKey, bool insideNvram)
    {
        if (v.isObject()) {
            QJsonObject out;
            const QJsonObject o = v.toObject();
            for (auto it = o.constBegin(); it != o.constEnd(); ++it) {
                const QString childPath = path.isEmpty() ? it.key() : path + QLatin1Char('.') + it.key();
                QString category;
                const bool nvramContext = insideNvram || it.key().toLower().contains(QStringLiteral("nvram")) || it.key().toLower().contains(QStringLiteral("variables"));
                if (it.key() == QStringLiteral("documentCanonical") && it.value().isString() && isCaseObservationCanonicalPath(path)) {
                    // Exchange canonical JSON string is regenerated by case-bundle export when its
                    // embedded observation object changes; do not text-scan and corrupt JSON syntax.
                    out.insert(it.key(), it.value());
                } else if (shouldRedactKey(it.key(), path, &category)) {
                    record(childPath, category, QStringLiteral("replaced_with_marker"));
                    out.insert(it.key(), marker(category));
                } else if (policy.redactPaths && it.value().isString() && looksLikeAbsolutePath(it.value().toString())) {
                    record(childPath, QStringLiteral("filesystem_path"), QStringLiteral("replaced_with_marker"));
                    out.insert(it.key(), marker(QStringLiteral("filesystem_path")));
                } else if (policy.redactMacAddresses && it.value().isString() && looksLikeMacAddress(it.value().toString())) {
                    record(childPath, QStringLiteral("mac_address"), QStringLiteral("replaced_with_marker"));
                    out.insert(it.key(), marker(QStringLiteral("mac_address")));
                } else {
                    out.insert(it.key(), walkValue(it.value(), childPath, it.key(), nvramContext));
                }
            }
            return out;
        }
        if (v.isArray()) {
            QJsonArray out;
            const QJsonArray a = v.toArray();
            for (int i = 0; i < a.size(); ++i) {
                const QString childPath = QStringLiteral("%1[%2]").arg(path).arg(i);
                if (policy.redactPaths && a.at(i).isString() && looksLikeAbsolutePath(a.at(i).toString())) {
                    record(childPath, QStringLiteral("filesystem_path"), QStringLiteral("replaced_with_marker"));
                    out.append(marker(QStringLiteral("filesystem_path")));
                } else if (policy.redactMacAddresses && a.at(i).isString() && looksLikeMacAddress(a.at(i).toString())) {
                    record(childPath, QStringLiteral("mac_address"), QStringLiteral("replaced_with_marker"));
                    out.append(marker(QStringLiteral("mac_address")));
                } else {
                    out.append(walkValue(a.at(i), childPath, parentKey, insideNvram));
                }
            }
            return out;
        }
        if (v.isString()) {
            const QString s = v.toString();
            if (s.contains(QStringLiteral("[REDACTED:")))
                return v;
            if (policy.redactNvramValues && insideNvram) {
                record(path, QStringLiteral("nvram_value"), QStringLiteral("replaced_with_marker"));
                return marker(QStringLiteral("nvram_value"));
            }
            if (policy.redactPaths && looksLikeAbsolutePath(s)) {
                record(path, QStringLiteral("filesystem_path"), QStringLiteral("replaced_with_marker"));
                return marker(QStringLiteral("filesystem_path"));
            }
            if (policy.redactMacAddresses && looksLikeMacAddress(s)) {
                record(path, QStringLiteral("mac_address"), QStringLiteral("replaced_with_marker"));
                return marker(QStringLiteral("mac_address"));
            }
            bool changed = false;
            QString out = s;
            if (policy.redactPaths) {
                static const QRegularExpression embeddedPath(QStringLiteral("(^|[\\s(\"'=:,;])/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]+"));
                if (out.contains(embeddedPath)) {
                    out.replace(embeddedPath, QStringLiteral("\\1[REDACTED:filesystem_path]"));
                    changed = true;
                }
            }
            if (policy.redactMacAddresses) {
                static const QRegularExpression embeddedMac(QStringLiteral("\\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\\b"));
                if (out.contains(embeddedMac)) {
                    out.replace(embeddedMac, QStringLiteral("[REDACTED:mac_address]"));
                    changed = true;
                }
            }
            if (changed) {
                record(path, policy.redactPaths && s.contains(QStringLiteral("/")) ? QStringLiteral("filesystem_path") : QStringLiteral("mac_address"), QStringLiteral("embedded_values_replaced_with_marker"));
                return out;
            }
        }
        return v;
    }

    static bool looksLikeAbsolutePath(const QString &s)
    {
        if (s.size() < 2 || s.size() > 4096)
            return false;
        if (s.startsWith(QStringLiteral("/")) && !s.startsWith(QStringLiteral("//")))
            return true;
        if (s.size() >= 3 && s.at(1) == QLatin1Char(':') && (s.at(2) == QLatin1Char('\\') || s.at(2) == QLatin1Char('/')))
            return true;
        return s.startsWith(QStringLiteral("~/")) || s.startsWith(QStringLiteral("~\\"));
    }

    static bool looksLikeMacAddress(const QString &s)
    {
        static const QRegularExpression re(QStringLiteral("^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"));
        return re.match(s.trimmed()).hasMatch();
    }

    QJsonObject run(const QJsonObject &document)
    {
        QJsonObject out = walkValue(document, QString(), QString(), false).toObject();
        QStringList cats = categories.values();
        cats.sort(Qt::CaseSensitive);
        QJsonObject summary{
            {QStringLiteral("policy"), redactionPolicyToJson(policy)},
            {QStringLiteral("applied"), true},
            {QStringLiteral("redactedFieldCount"), redactedCount},
            {QStringLiteral("redactedCategories"), QJsonArray::fromStringList(cats)},
            {QStringLiteral("markerFormat"), QStringLiteral("[REDACTED:<category>]")},
            {QStringLiteral("note"), QStringLiteral("Redaction replaces selected values with explicit markers before digest/signature generation. Redaction is best-effort based on documented field names/value patterns. It does not guarantee every sensitive value was identified.")},
        };
        previewResult.summary = summary;
        result.document = out;
        result.document.insert(QStringLiteral("redaction"), summary);
        result.summary = summary;
        result.redactedFields = redactedCount;
        result.redactedCategories = cats;
        result.warnings.append(trEvidence("Redaction is best-effort based on documented field names and value patterns; review exported metadata before sharing."));
        return out;
    }
};

} // namespace

QString qualitySha256Hex(const QByteArray &bytes)
{
    return QString::fromLatin1(sha256Bytes(bytes).toHex());
}

bool safeLogicalEvidencePath(const QString &logicalPath)
{
    if (logicalPath.isEmpty() || logicalPath.size() > 512)
        return false;
    if (logicalPath.startsWith(QLatin1Char('/')) || logicalPath.startsWith(QLatin1Char('\\')))
        return false;
    if (logicalPath.contains(QLatin1Char('\\')) || logicalPath.contains(QLatin1Char('\0')))
        return false;
    static const QRegularExpression drive(QStringLiteral("^[A-Za-z]:"));
    if (drive.match(logicalPath).hasMatch())
        return false;
    const QStringList parts = logicalPath.split(QLatin1Char('/'));
    for (const QString &p : parts) {
        if (p.isEmpty() || p == QStringLiteral(".") || p == QStringLiteral(".."))
            return false;
        if (p.contains(QRegularExpression(QStringLiteral("[\\x00-\\x1f<>:\"|?*]"))))
            return false;
    }
    return true;
}

QJsonObject evidenceManifestToJson(const EvidenceManifest &manifest)
{
    QJsonObject o = manifestContentObject(manifest);
    o.insert(QStringLiteral("manifestSha256"), manifest.manifestSha256);
    o.insert(QStringLiteral("limitations"), QJsonArray{QStringLiteral("The manifest records byte digests of metadata sections. It does not prove factual correctness, source authenticity or absence of omitted observations."),
                                                       QStringLiteral("A manifest digest proves only that the serialized manifest content matches the recorded digest.")});
    return o;
}

QByteArray evidenceManifestCanonicalBytes(const EvidenceManifest &manifest, QString *error)
{
    if (!validateManifestInput(manifest, error))
        return {};
    return canonicalJson(QJsonValue(manifestContentObject(manifest)), error);
}

EvidenceManifest buildEvidenceManifest(const QVector<EvidenceItemInput> &items, const QString &subject,
                                       const QString &manifestId, const QString &createdAt,
                                       const QJsonObject &metadata, QString *error)
{
    EvidenceManifest m;
    m.schema = QString::fromLatin1(kEvidenceManifestSchema);
    m.manifestId = manifestId.trimmed().isEmpty()
                       ? QStringLiteral("manifest-") + qualitySha256Hex((subject + QString::number(items.size())).toUtf8()).left(16)
                       : manifestId.trimmed();
    m.subject = subject.trimmed().isEmpty() ? QStringLiteral("metadata-evidence") : subject.trimmed();
    m.createdAt = createdAt.trimmed().isEmpty() ? QStringLiteral("1970-01-01T00:00:00.000Z") : createdAt.trimmed();
    m.metadata = metadata;
    if (items.size() > kMaxManifestEntries) {
        setError(error, trEvidence("Too many evidence items for one manifest."));
        return m;
    }
    for (const EvidenceItemInput &in : items) {
        if (in.bytes.size() > 256 * 1024 * 1024) {
            setError(error, trEvidence("Evidence item '%1' exceeds the 256 MiB metadata limit.").arg(in.id.left(80)));
            return m;
        }
        EvidenceManifestEntry e;
        e.id = in.id;
        e.kind = in.kind;
        e.domain = in.domain;
        e.logicalPath = in.logicalPath;
        e.mediaType = in.mediaType.isEmpty() ? QStringLiteral("application/json") : in.mediaType;
        e.sha256 = qualitySha256Hex(in.bytes);
        e.bytes = in.bytes.size();
        e.metadata = in.metadata;
        m.entries.append(e);
    }
    std::sort(m.entries.begin(), m.entries.end(), [](const EvidenceManifestEntry &a, const EvidenceManifestEntry &b) {
        if (a.logicalPath != b.logicalPath)
            return a.logicalPath < b.logicalPath;
        return a.id < b.id;
    });
    if (!validateManifestInput(m, error))
        return EvidenceManifest{};
    QString canonErr;
    const QByteArray canonical = canonicalJson(QJsonValue(manifestContentObject(m)), &canonErr);
    if (canonical.isEmpty() && !canonErr.isEmpty()) {
        setError(error, canonErr);
        return EvidenceManifest{};
    }
    m.manifestSha256 = qualitySha256Hex(canonical);
    m.ok = true;
    setError(error, QString());
    return m;
}

QByteArray evidenceManifestToBytes(const EvidenceManifest &manifest)
{
    return QJsonDocument(evidenceManifestToJson(manifest)).toJson(QJsonDocument::Indented);
}

EvidenceManifest evidenceManifestFromObject(const QJsonObject &object, QString *error)
{
    EvidenceManifest m;
    const QJsonValue schema = object.value(QStringLiteral("schema"));
    if (!schema.isString() || schema.toString() != QString::fromLatin1(kEvidenceManifestSchema)) {
        setError(error, trEvidence("Unsupported or missing evidence manifest schema."));
        return m;
    }
    m.schema = schema.toString();
    m.manifestId = object.value(QStringLiteral("manifestId")).toString();
    m.subject = object.value(QStringLiteral("subject")).toString();
    m.createdAt = object.value(QStringLiteral("createdAt")).toString();
    m.metadata = object.value(QStringLiteral("metadata")).toObject();
    m.manifestSha256 = object.value(QStringLiteral("manifestSha256")).toString();
    if (!isHexSha256(m.manifestSha256)) {
        setError(error, trEvidence("Manifest digest is missing or invalid."));
        return m;
    }
    const QJsonValue ev = object.value(QStringLiteral("entries"));
    if (!ev.isArray() || ev.toArray().size() > kMaxManifestEntries) {
        setError(error, trEvidence("Manifest entries must be a bounded array."));
        return m;
    }
    for (int i = 0; i < ev.toArray().size(); ++i) {
        const QJsonValue e = ev.toArray().at(i);
        if (!e.isObject()) {
            setError(error, trEvidence("Manifest entry must be an object."));
            return m;
        }
        const QJsonObject o = e.toObject();
        EvidenceManifestEntry entry;
        entry.id = o.value(QStringLiteral("id")).toString();
        entry.kind = o.value(QStringLiteral("kind")).toString();
        entry.domain = o.value(QStringLiteral("domain")).toString();
        entry.logicalPath = o.value(QStringLiteral("logicalPath")).toString();
        entry.mediaType = o.value(QStringLiteral("mediaType")).toString();
        entry.sha256 = o.value(QStringLiteral("sha256")).toString();
        if (!o.value(QStringLiteral("bytes")).isDouble() || o.value(QStringLiteral("bytes")).toDouble() < 0 || o.value(QStringLiteral("bytes")).toDouble() > 256.0 * 1024 * 1024 || o.value(QStringLiteral("bytes")).toDouble() != static_cast<double>(static_cast<qint64>(o.value(QStringLiteral("bytes")).toDouble()))) {
            setError(error, trEvidence("Manifest entry bytes value is invalid."));
            return m;
        }
        entry.bytes = static_cast<qint64>(o.value(QStringLiteral("bytes")).toDouble());
        entry.metadata = o.value(QStringLiteral("metadata")).toObject();
        m.entries.append(entry);
    }
    QString err;
    if (!validateManifestInput(m, &err)) {
        setError(error, err);
        return m;
    }
    QString canonErr;
    const QByteArray canonical = canonicalJson(QJsonValue(manifestContentObject(m)), &canonErr);
    if (canonical.isEmpty() && !canonErr.isEmpty()) {
        setError(error, canonErr);
        return m;
    }
    const QString computed = qualitySha256Hex(canonical);
    if (computed != m.manifestSha256) {
        setError(error, trEvidence("Manifest digest mismatch; manifest content does not match manifestSha256."));
        return m;
    }
    m.ok = true;
    setError(error, QString());
    return m;
}

EvidenceManifest evidenceManifestFromJson(const QByteArray &bytes, QString *error)
{
    if (bytes.isEmpty() || bytes.size() > kMaxManifestBytes) {
        setError(error, trEvidence("Evidence manifest is empty or exceeds its 8 MiB bound."));
        return EvidenceManifest{};
    }
    QJsonParseError pe;
    const QJsonDocument d = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !d.isObject()) {
        setError(error, trEvidence("Evidence manifest is not valid JSON: %1").arg(pe.errorString()));
        return EvidenceManifest{};
    }
    return evidenceManifestFromObject(d.object(), error);
}

bool loadEvidenceManifestFile(const QString &path, EvidenceManifest &out, QString *error)
{
    QByteArray bytes;
    QString err;
    if (!labReadRegularFile(path, kMaxManifestBytes, bytes, &err)) {
        setError(error, err);
        return false;
    }
    out = evidenceManifestFromJson(bytes, &err);
    if (!out.ok) {
        setError(error, err.isEmpty() ? trEvidence("Evidence manifest validation failed.") : err);
        return false;
    }
    setError(error, QString());
    return true;
}

EvidenceVerification verifyEvidenceManifest(const EvidenceManifest &manifest, const QHash<QString, QByteArray> &contents)
{
    EvidenceVerification v;
    v.schema = QStringLiteral("firmwarescope.evidence.verification.v1");
    v.manifestId = manifest.manifestId;
    v.manifestSha256 = manifest.manifestSha256;
    QString err;
    if (!manifest.ok || !validateManifestInput(manifest, &err)) {
        v.error = err.isEmpty() ? trEvidence("Evidence manifest is invalid.") : err;
        v.integrityStatus = QStringLiteral("failed");
        v.integrityFailed = true;
        v.signatureStatus = QStringLiteral("absent");
        v.signerStatus = QStringLiteral("absent");
        v.errors.append(v.error);
        return v;
    }
    const QByteArray canonical = evidenceManifestCanonicalBytes(manifest, &err);
    const QString computed = qualitySha256Hex(canonical);
    if (computed != manifest.manifestSha256) {
        v.error = trEvidence("Manifest digest does not match its canonical content.");
        v.integrityStatus = QStringLiteral("failed");
        v.integrityFailed = true;
        v.signatureStatus = QStringLiteral("absent");
        v.signerStatus = QStringLiteral("absent");
        v.errors.append(v.error);
        return v;
    }
    v.ok = true;
    for (const EvidenceManifestEntry &e : manifest.entries) {
        if (!contents.contains(e.id)) {
            ++v.missingEntries;
            v.missingEntryIds.append(e.id);
            continue;
        }
        const QByteArray &bytes = contents.value(e.id);
        const QString actualSha = qualitySha256Hex(bytes);
        if (actualSha == e.sha256 && bytes.size() == e.bytes) {
            ++v.verifiedEntries;
            v.verifiedEntryIds.append(e.id);
        } else {
            ++v.failedEntries;
            v.failedEntryIds.append(e.id);
            v.errors.append(trEvidence("Entry '%1' digest or byte size differs from the manifest.").arg(e.id.left(80)));
        }
    }
    v.integrityFailed = v.failedEntries > 0 || v.missingEntries > 0;
    v.integrityVerified = !v.integrityFailed && v.verifiedEntries == manifest.entries.size();
    v.integrityStatus = v.integrityVerified ? QStringLiteral("verified") : QStringLiteral("failed");
    v.signatureStatus = QStringLiteral("absent");
    v.signerStatus = QStringLiteral("absent");
    v.signaturePresent = false;
    v.signatureValid = false;
    v.signatureInvalid = false;
    v.signerKnown = false;
    v.signerTrusted = false;
    v.details = QJsonObject{{QStringLiteral("manifestEntryCount"), manifest.entries.size()},
                            {QStringLiteral("verifiedEntries"), v.verifiedEntries},
                            {QStringLiteral("failedEntries"), v.failedEntries},
                            {QStringLiteral("missingEntries"), v.missingEntries},
                            {QStringLiteral("signaturePresent"), false}};
    if (!v.integrityVerified)
        v.error = trEvidence("Evidence content verification failed.");
    return v;
}

QString evidencePublicKeySha256(const QString &publicKeyPem)
{
    QString err;
    EVP_PKEY *key = loadPublicKey(publicKeyPem, &err);
    if (!key)
        return {};
    const QString out = pkeyPublicKeySha256(key);
    EVP_PKEY_free(key);
    return out;
}

EvidenceSigningKeyPair generateEphemeralTestKeyPair(QString *error)
{
    EvidenceSigningKeyPair out;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    if (!ctx) {
        setError(error, trEvidence("Cannot allocate Ed25519 key generation context."));
        return out;
    }
    EVP_PKEY *key = nullptr;
    if (EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_keygen(ctx, &key) != 1 || !key) {
        EVP_PKEY_CTX_free(ctx);
        setError(error, trEvidence("Ed25519 ephemeral key generation failed."));
        return out;
    }
    EVP_PKEY_CTX_free(ctx);
    BIO *privBio = BIO_new(BIO_s_mem());
    BIO *pubBio = BIO_new(BIO_s_mem());
    if (!privBio || !pubBio || PEM_write_bio_PrivateKey(privBio, key, nullptr, nullptr, 0, nullptr, nullptr) != 1 || PEM_write_bio_PUBKEY(pubBio, key) != 1) {
        if (privBio)
            BIO_free(privBio);
        if (pubBio)
            BIO_free(pubBio);
        EVP_PKEY_free(key);
        setError(error, trEvidence("Cannot serialize ephemeral Ed25519 key pair."));
        return out;
    }
    BUF_MEM *privMem = nullptr, *pubMem = nullptr;
    BIO_get_mem_ptr(privBio, &privMem);
    BIO_get_mem_ptr(pubBio, &pubMem);
    out.privateKeyPem = QString::fromUtf8(privMem->data, static_cast<int>(privMem->length));
    out.publicKeyPem = QString::fromUtf8(pubMem->data, static_cast<int>(pubMem->length));
    out.publicKeySha256 = pkeyPublicKeySha256(key);
    BIO_free(privBio);
    BIO_free(pubBio);
    EVP_PKEY_free(key);
    out.ok = !out.privateKeyPem.isEmpty() && !out.publicKeyPem.isEmpty() && isHexSha256(out.publicKeySha256);
    if (!out.ok)
        setError(error, trEvidence("Ephemeral Ed25519 key pair serialization was incomplete."));
    else
        setError(error, QString());
    return out;
}

QByteArray signEvidenceManifest(const EvidenceManifest &manifest, const QString &privateKeyPem,
                                const QString &signerId, const QString &signedAt, QString *error)
{
    QString err;
    if (!manifest.ok) {
        setError(error, trEvidence("Cannot sign an invalid manifest."));
        return {};
    }
    const QByteArray canonical = evidenceManifestCanonicalBytes(manifest, &err);
    if (canonical.isEmpty() || qualitySha256Hex(canonical) != manifest.manifestSha256) {
        setError(error, err.isEmpty() ? trEvidence("Manifest digest does not match its content.") : err);
        return {};
    }
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(loadPrivateKey(privateKeyPem, &err), &EVP_PKEY_free);
    if (!key) {
        setError(error, err);
        return {};
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        setError(error, trEvidence("Cannot allocate signature context."));
        return {};
    }
    size_t sigLen = 64;
    QByteArray signature(static_cast<int>(sigLen), '\0');
    const bool ok = EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, key.get()) == 1 && EVP_DigestSign(ctx, reinterpret_cast<unsigned char *>(signature.data()), &sigLen,
                                                                                                         reinterpret_cast<const unsigned char *>(canonical.constData()), static_cast<size_t>(canonical.size())) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        setError(error, trEvidence("Ed25519 manifest signing failed."));
        return {};
    }
    signature.resize(static_cast<int>(sigLen));
    EvidenceSignature sig;
    sig.schema = QString::fromLatin1(kEvidenceSignatureSchema);
    sig.algorithm = QStringLiteral("ed25519");
    sig.signerId = signerId.trimmed().isEmpty() ? QStringLiteral("ephemeral-test-signer") : signerId.trimmed().left(128);
    if (!isToken(sig.signerId, 128)) {
        setError(error, trEvidence("Signer id contains unsupported characters."));
        return {};
    }
    sig.publicKeyPem = pkeyPublicKeyPem(key.get());
    sig.publicKeySha256 = pkeyPublicKeySha256(key.get());
    sig.signatureBase64 = base64Of(signature);
    sig.signedManifestSha256 = manifest.manifestSha256;
    sig.signedAt = signedAt.trimmed().isEmpty() ? QStringLiteral("1970-01-01T00:00:00.000Z") : signedAt.trimmed();
    static const QRegularExpression tsRe(QStringLiteral("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,6})?Z$"));
    if (!tsRe.match(sig.signedAt).hasMatch()) {
        setError(error, trEvidence("signedAt must be a UTC ISO-8601 timestamp."));
        return {};
    }
    setError(error, QString());
    return evidenceSignatureToBytes(sig);
}

QByteArray evidenceSignatureToBytes(const EvidenceSignature &signature)
{
    const QJsonObject o{
        {QStringLiteral("schema"), signature.schema},
        {QStringLiteral("algorithm"), signature.algorithm},
        {QStringLiteral("signerId"), signature.signerId},
        {QStringLiteral("publicKeyPem"), signature.publicKeyPem},
        {QStringLiteral("publicKeySha256"), signature.publicKeySha256},
        {QStringLiteral("signatureBase64"), signature.signatureBase64},
        {QStringLiteral("signedManifestSha256"), signature.signedManifestSha256},
        {QStringLiteral("signedAt"), signature.signedAt},
        {QStringLiteral("limitations"), QJsonArray{QStringLiteral("A valid signature proves possession of the private key for the signed manifest bytes only; it does not prove signer identity, trust or factual correctness.")}},
    };
    return QJsonDocument(o).toJson(QJsonDocument::Indented);
}

EvidenceSignature evidenceSignatureFromBytes(const QByteArray &bytes, QString *error)
{
    EvidenceSignature sig;
    if (bytes.isEmpty() || bytes.size() > kMaxSignatureBytes) {
        setError(error, trEvidence("Signature document is empty or exceeds its size limit."));
        return sig;
    }
    QJsonParseError pe;
    const QJsonDocument d = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !d.isObject()) {
        setError(error, trEvidence("Signature document is not valid JSON."));
        return sig;
    }
    const QJsonObject o = d.object();
    sig.schema = o.value(QStringLiteral("schema")).toString();
    sig.algorithm = o.value(QStringLiteral("algorithm")).toString();
    sig.signerId = o.value(QStringLiteral("signerId")).toString();
    sig.publicKeyPem = o.value(QStringLiteral("publicKeyPem")).toString();
    sig.publicKeySha256 = o.value(QStringLiteral("publicKeySha256")).toString();
    sig.signatureBase64 = o.value(QStringLiteral("signatureBase64")).toString();
    sig.signedManifestSha256 = o.value(QStringLiteral("signedManifestSha256")).toString();
    sig.signedAt = o.value(QStringLiteral("signedAt")).toString();
    QString err;
    validateSignatureStructure(sig, &err);
    if (err.isEmpty() && sig.signedAt.isEmpty()) {
        static const QRegularExpression tsRe(QStringLiteral("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,6})?Z$"));
        if (!tsRe.match(sig.signedAt).hasMatch())
            err = trEvidence("Signature signedAt timestamp is invalid.");
    }
    if (!err.isEmpty()) {
        setError(error, err);
        return sig;
    }
    setError(error, QString());
    return sig;
}

QJsonObject verifyEvidenceManifestSignature(const EvidenceManifest &manifest, const QByteArray &signatureBytes,
                                            const QStringList &trustedPublicKeySha256, const QStringList &knownPublicKeySha256,
                                            EvidenceVerification *existing, QString *error)
{
    EvidenceVerification v;
    if (existing) {
        v = *existing;
    } else {
        QHash<QString, QByteArray> empty;
        v = verifyEvidenceManifest(manifest, empty);
    }
    v.signaturePresent = false;
    v.signatureValid = false;
    v.signatureInvalid = false;
    v.signerKnown = false;
    v.signerTrusted = false;
    v.verificationUnsupported = false;
    v.signatureStatus = QStringLiteral("absent");
    v.signerStatus = QStringLiteral("absent");
    if (signatureBytes.isEmpty()) {
        if (error)
            error->clear();
        return evidenceVerificationToJson(v);
    }
    v.signaturePresent = true;
    QString err;
    const EvidenceSignature sig = evidenceSignatureFromBytes(signatureBytes, &err);
    if (!sig.schema.isEmpty() || !sig.algorithm.isEmpty()) {
        v.details.insert(QStringLiteral("signature"), QJsonObject{{QStringLiteral("signerId"), sig.signerId}, {QStringLiteral("algorithm"), sig.algorithm}, {QStringLiteral("publicKeySha256"), sig.publicKeySha256}, {QStringLiteral("signedManifestSha256"), sig.signedManifestSha256}});
    }
    if (!err.isEmpty()) {
        if (sig.schema == QString::fromLatin1(kEvidenceSignatureSchema) && !sig.algorithm.isEmpty() && sig.algorithm != QStringLiteral("ed25519")) {
            v.signatureStatus = QStringLiteral("unsupported");
            v.signerStatus = QStringLiteral("unsupported");
            v.verificationUnsupported = true;
            v.warnings.append(trEvidence("Signature algorithm '%1' is unsupported; verification was not performed.").arg(sig.algorithm.left(64)));
        } else {
            v.signatureStatus = QStringLiteral("invalid");
            v.signatureInvalid = true;
            v.signerStatus = QStringLiteral("unknown");
            v.errors.append(err);
        }
        if (error)
            *error = err;
        return evidenceVerificationToJson(v);
    }
    const QByteArray canonical = evidenceManifestCanonicalBytes(manifest, &err);
    if (canonical.isEmpty()) {
        v.signatureStatus = QStringLiteral("invalid");
        v.signatureInvalid = true;
        v.signerStatus = QStringLiteral("unknown");
        v.errors.append(err);
        return evidenceVerificationToJson(v);
    }
    if (sig.signedManifestSha256 != manifest.manifestSha256 || qualitySha256Hex(canonical) != manifest.manifestSha256) {
        v.signatureStatus = QStringLiteral("invalid");
        v.signatureInvalid = true;
        v.errors.append(trEvidence("Signature references a different manifest digest."));
        v.signerKnown = knownPublicKeySha256.contains(sig.publicKeySha256) || trustedPublicKeySha256.contains(sig.publicKeySha256);
        v.signerTrusted = trustedPublicKeySha256.contains(sig.publicKeySha256);
        v.signerStatus = v.signerTrusted ? QStringLiteral("trusted") : (v.signerKnown ? QStringLiteral("known_untrusted") : QStringLiteral("unknown"));
        return evidenceVerificationToJson(v);
    }
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pub(loadPublicKey(sig.publicKeyPem, &err), &EVP_PKEY_free);
    if (!pub) {
        v.signatureStatus = QStringLiteral("invalid");
        v.signatureInvalid = true;
        v.errors.append(err);
        return evidenceVerificationToJson(v);
    }
    const QString actualKeySha = pkeyPublicKeySha256(pub.get());
    if (actualKeySha != sig.publicKeySha256) {
        v.signatureStatus = QStringLiteral("invalid");
        v.signatureInvalid = true;
        v.errors.append(trEvidence("Public key digest does not match embedded publicKeySha256."));
        return evidenceVerificationToJson(v);
    }
    bool decodedOk = false;
    const QByteArray rawSig = base64Decode(sig.signatureBase64, &decodedOk);
    if (!decodedOk || rawSig.size() != 64) {
        v.signatureStatus = QStringLiteral("invalid");
        v.signatureInvalid = true;
        v.errors.append(trEvidence("Signature bytes are malformed for Ed25519."));
        return evidenceVerificationToJson(v);
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    const bool valid = ctx && EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pub.get()) == 1 && EVP_DigestVerify(ctx, reinterpret_cast<const unsigned char *>(rawSig.constData()), static_cast<size_t>(rawSig.size()), reinterpret_cast<const unsigned char *>(canonical.constData()), static_cast<size_t>(canonical.size())) == 1;
    if (ctx)
        EVP_MD_CTX_free(ctx);
    v.signatureValid = valid;
    v.signatureInvalid = !valid;
    v.signatureStatus = valid ? QStringLiteral("valid") : QStringLiteral("invalid");
    v.signerKnown = knownPublicKeySha256.contains(sig.publicKeySha256) || trustedPublicKeySha256.contains(sig.publicKeySha256);
    v.signerTrusted = trustedPublicKeySha256.contains(sig.publicKeySha256);
    v.signerStatus = v.signerTrusted ? QStringLiteral("trusted")
                                     : (v.signerKnown ? QStringLiteral("known_untrusted") : QStringLiteral("unknown"));
    v.details.insert(QStringLiteral("signerId"), sig.signerId);
    v.details.insert(QStringLiteral("signerTrust"), v.signerStatus);
    v.details.insert(QStringLiteral("note"), QStringLiteral("Signature validity proves only possession of the signing key for the manifest bytes; trust requires an explicit trusted-key digest and factual correctness is never proven by signatures."));
    if (!valid)
        v.errors.append(trEvidence("Ed25519 signature verification failed."));
    v.ok = true;
    if (error)
        error->clear();
    return evidenceVerificationToJson(v);
}

QJsonObject evidenceVerificationToJson(const EvidenceVerification &v)
{
    return QJsonObject{
        {QStringLiteral("schema"), v.schema},
        {QStringLiteral("ok"), v.ok},
        {QStringLiteral("error"), v.error},
        {QStringLiteral("manifestId"), v.manifestId},
        {QStringLiteral("manifestSha256"), v.manifestSha256},
        {QStringLiteral("integrityStatus"), v.integrityStatus},
        {QStringLiteral("signatureStatus"), v.signatureStatus},
        {QStringLiteral("signerStatus"), v.signerStatus},
        {QStringLiteral("integrityVerified"), v.integrityVerified},
        {QStringLiteral("integrityFailed"), v.integrityFailed},
        {QStringLiteral("signaturePresent"), v.signaturePresent},
        {QStringLiteral("signatureValid"), v.signatureValid},
        {QStringLiteral("signatureInvalid"), v.signatureInvalid},
        {QStringLiteral("signerKnown"), v.signerKnown},
        {QStringLiteral("signerTrusted"), v.signerTrusted},
        {QStringLiteral("verificationUnsupported"), v.verificationUnsupported},
        {QStringLiteral("verifiedEntries"), v.verifiedEntries},
        {QStringLiteral("failedEntries"), v.failedEntries},
        {QStringLiteral("missingEntries"), v.missingEntries},
        {QStringLiteral("errors"), QJsonArray::fromStringList(v.errors)},
        {QStringLiteral("warnings"), QJsonArray::fromStringList(v.warnings)},
        {QStringLiteral("verifiedEntryIds"), QJsonArray::fromStringList(v.verifiedEntryIds)},
        {QStringLiteral("failedEntryIds"), QJsonArray::fromStringList(v.failedEntryIds)},
        {QStringLiteral("missingEntryIds"), QJsonArray::fromStringList(v.missingEntryIds)},
        {QStringLiteral("details"), v.details},
        {QStringLiteral("limitations"), QJsonArray{QStringLiteral("Integrity, cryptographic signature validity, signer trust and factual correctness are separate states. None is inferred from another.")}},
    };
}

QString evidenceTrustStatusSummary(const EvidenceVerification &v)
{
    QStringList parts;
    parts << (v.integrityVerified ? QStringLiteral("integrity_verified") : (v.integrityFailed ? QStringLiteral("integrity_failed") : QStringLiteral("integrity_unknown")));
    if (!v.signaturePresent)
        parts << QStringLiteral("signature_absent");
    else if (v.verificationUnsupported)
        parts << QStringLiteral("verification_unsupported");
    else
        parts << (v.signatureValid ? QStringLiteral("signature_valid") : QStringLiteral("signature_invalid"));
    if (v.signaturePresent)
        parts << (v.signerTrusted ? QStringLiteral("signer_explicitly_trusted") : (v.signerKnown ? QStringLiteral("signer_known_untrusted") : QStringLiteral("signer_unknown")));
    return parts.join(QLatin1Char('+'));
}

QJsonObject redactionPolicyToJson(const RedactionPolicy &p)
{
    return QJsonObject{
        {QStringLiteral("redactPaths"), p.redactPaths},
        {QStringLiteral("redactNotes"), p.redactNotes},
        {QStringLiteral("redactSerialNumbers"), p.redactSerialNumbers},
        {QStringLiteral("redactSmbiosUuids"), p.redactSmbiosUuids},
        {QStringLiteral("redactHostnames"), p.redactHostnames},
        {QStringLiteral("redactUsernames"), p.redactUsernames},
        {QStringLiteral("redactMacAddresses"), p.redactMacAddresses},
        {QStringLiteral("redactStorageIds"), p.redactStorageIds},
        {QStringLiteral("redactNvramValues"), p.redactNvramValues},
        {QStringLiteral("redactTelemetryValues"), p.redactTelemetryValues},
        {QStringLiteral("redactSoftware"), p.redactSoftware},
    };
}

RedactionPreview previewRedaction(const QJsonObject &document, const RedactionPolicy &policy)
{
    RedactionWalker w(policy);
    w.preview = true;
    w.run(document);
    // Do not include replacement values; summary contains category counts, paths and actions only.
    QJsonObject summary = w.previewResult.summary;
    summary.remove(QStringLiteral("policy"));
    summary.insert(QStringLiteral("policy"), redactionPolicyToJson(policy));
    QJsonObject categoryCounts;
    for (const RedactedField &f : w.previewResult.fields)
        categoryCounts[f.category] = categoryCounts.value(f.category).toInt() + 1;
    summary.insert(QStringLiteral("previewCategoryCounts"), categoryCounts);
    summary.insert(QStringLiteral("note"), QStringLiteral("Preview lists field paths/categories only; original field values are not included."));
    w.previewResult.summary = summary;
    return w.previewResult;
}

RedactionResult applyRedaction(const QJsonObject &document, const RedactionPolicy &policy)
{
    RedactionWalker w(policy);
    w.preview = false;
    w.run(document);
    return w.result;
}

QJsonObject redactionPreviewToJson(const RedactionPreview &preview)
{
    QJsonArray fields;
    for (const RedactedField &f : preview.fields)
        fields.append(QJsonObject{{QStringLiteral("path"), f.path}, {QStringLiteral("category"), f.category}, {QStringLiteral("action"), f.action}});
    return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.redaction.preview.v1")},
                       {QStringLiteral("summary"), preview.summary},
                       {QStringLiteral("fields"), fields},
                       {QStringLiteral("containsOriginalValues"), false}};
}

} // namespace fs
