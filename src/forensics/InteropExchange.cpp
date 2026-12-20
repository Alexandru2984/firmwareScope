#include "forensics/InteropExchange.h"

#include "core/Version.h"
#include "forensics/ExchangeCanonical.h"
#include "lab/LabCommon.h"
#include "lab/LabEvidence.h"
#include "lab/LabVirtualMachine.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>
#include <QRegularExpression>
#include <QSet>
#include <QStringConverter>

#include <algorithm>
#include <cmath>

namespace fs {
namespace {

QString trExchange(const char *text)
{
    return QCoreApplication::translate("InteropExchange", text);
}

constexpr int kMaxExchangeBytes = 16 * 1024 * 1024;
constexpr int kMaxJsonDepth = 32;
constexpr int kMaxJsonNodes = 60000;
constexpr int kMaxStringLength = 64 * 1024;

void addDiag(ExchangeDocument &doc, const QString &severity, const QString &code, const QString &field, const QString &message)
{
    if (doc.diagnostics.size() >= 512)
        return;
    doc.diagnostics.append(ExchangeDiagnostic{severity, code, field.left(200), message.left(600)});
}

bool hasErrors(const ExchangeDocument &doc)
{
    for (const ExchangeDiagnostic &d : doc.diagnostics)
        if (d.severity == QStringLiteral("error"))
            return true;
    return false;
}

bool isHexSha256(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{64}$"));
    return re.match(s).hasMatch();
}

bool isToken(const QString &s, int maxLen = 128)
{
    if (s.isEmpty() || s.size() > maxLen)
        return false;
    for (const QChar c : s) {
        const ushort u = c.unicode();
        if (!((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '.' || u == '_' ||
              u == ':' || u == '-'))
            return false;
    }
    return true;
}

QString exchangeSha256(const QByteArray &bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

bool canonicalExchangeBytesForObject(const QJsonObject &object, QByteArray *out, QString *error)
{
    const QByteArray serialized = QJsonDocument(object).toJson(QJsonDocument::Compact);
    QString canonError;
    const QByteArray canonical = canonicalExchangeJson(serialized, &canonError);
    if (canonical.isEmpty() && !canonError.isEmpty()) {
        if (error)
            *error = canonError;
        return false;
    }
    if (out)
        *out = canonical;
    if (error)
        error->clear();
    return true;
}

bool validTimestamp(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,6})?Z$"));
    if (!re.match(s).hasMatch())
        return false;
    const QDateTime dt = QDateTime::fromString(s, Qt::ISODateWithMs);
    return dt.isValid() && dt.toUTC().date().year() >= 1970 && dt.toUTC().date().year() <= 2200;
}

bool validTimeRange(const QString &start, const QString &end)
{
    if (start.isEmpty() || end.isEmpty())
        return true;
    const QDateTime a = QDateTime::fromString(start, Qt::ISODateWithMs);
    const QDateTime b = QDateTime::fromString(end, Qt::ISODateWithMs);
    return a.isValid() && b.isValid() && a <= b;
}

bool finiteNumber(const QJsonValue &v, double *out = nullptr)
{
    if (!v.isDouble())
        return false;
    const double d = v.toDouble();
    if (!std::isfinite(d))
        return false;
    if (out)
        *out = d;
    return true;
}

bool boundedNumber(const QJsonValue &v, double minV, double maxV, double *out = nullptr)
{
    double d = 0;
    if (!finiteNumber(v, &d) || d < minV || d > maxV)
        return false;
    if (out)
        *out = d;
    return true;
}

bool checkStringArray(ExchangeDocument &doc, const QJsonValue &v, const QString &field, int maxItems, int maxLen,
                      bool required = false, bool allowDuplicates = false, bool requireNonEmpty = false,
                      bool nonEmptyElements = false)
{
    if (v.isUndefined() || v.isNull()) {
        if (required)
            addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), field, trExchange("Required string array is missing."));
        return !required;
    }
    if (!v.isArray()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), field, trExchange("Field must be an array of strings."));
        return false;
    }
    const QJsonArray arr = v.toArray();
    if (arr.size() > maxItems) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("collection_too_large"), field,
                trExchange("Array has %1 entries; maximum is %2.").arg(arr.size()).arg(maxItems));
        return false;
    }
    if (requireNonEmpty && arr.isEmpty()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("empty_collection"), field, trExchange("Array must contain at least one entry."));
        return false;
    }
    QSet<QString> seen;
    bool ok = true;
    for (int i = 0; i < arr.size(); ++i) {
        if (!arr.at(i).isString() || arr.at(i).toString().size() > maxLen ||
            (nonEmptyElements && arr.at(i).toString().isEmpty())) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_string"), QStringLiteral("%1[%2]").arg(field).arg(i),
                    trExchange("Array entry must be a bounded string."));
            ok = false;
            continue;
        }
        const QString s = arr.at(i).toString();
        if (!allowDuplicates && seen.contains(s)) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("duplicate_value"), QStringLiteral("%1[%2]").arg(field).arg(i),
                    trExchange("Duplicate array value '%1'.").arg(s.left(80)));
            ok = false;
        }
        seen.insert(s);
    }
    return ok;
}

bool requireString(ExchangeDocument &doc, const QJsonObject &o, const QString &key, const QString &field, int maxLen,
                   bool nonEmpty = true, QString *out = nullptr)
{
    const QJsonValue v = o.value(key);
    if (!v.isString()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), field, trExchange("Required string field is missing or has the wrong type."));
        return false;
    }
    const QString s = v.toString();
    if (s.size() > maxLen || (nonEmpty && s.isEmpty())) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_string"), field, trExchange("String field is empty or exceeds its length limit."));
        return false;
    }
    if (out)
        *out = s;
    return true;
}

bool optionalString(ExchangeDocument &doc, const QJsonObject &o, const QString &key, const QString &field, int maxLen, QString *out = nullptr)
{
    const QJsonValue v = o.value(key);
    if (v.isUndefined() || v.isNull()) {
        if (out)
            out->clear();
        return true;
    }
    if (!v.isString() || v.toString().size() > maxLen) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_string"), field, trExchange("Optional field must be a bounded string."));
        return false;
    }
    if (out)
        *out = v.toString();
    return true;
}

bool checkTimestampField(ExchangeDocument &doc, const QJsonObject &o, const QString &key, const QString &field, bool required,
                         QString *out = nullptr)
{
    const QJsonValue v = o.value(key);
    if (v.isUndefined() || v.isNull()) {
        if (required)
            addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), field, trExchange("Required timestamp is missing."));
        return !required;
    }
    if (!v.isString() || !validTimestamp(v.toString())) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_timestamp"), field,
                trExchange("Timestamp must be an ISO-8601 UTC value (YYYY-MM-DDTHH:MM:SS[.sss]Z)."));
        return false;
    }
    if (out)
        *out = v.toString();
    return true;
}

bool checkShaField(ExchangeDocument &doc, const QJsonObject &o, const QString &key, const QString &field, bool required, QString *out = nullptr)
{
    const QJsonValue v = o.value(key);
    if (v.isUndefined() || v.isNull()) {
        if (required)
            addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), field, trExchange("Required SHA-256 field is missing."));
        return !required;
    }
    if (!v.isString() || !isHexSha256(v.toString())) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_sha256"), field, trExchange("SHA-256 must be 64 lowercase hexadecimal characters."));
        return false;
    }
    if (out)
        *out = v.toString();
    return true;
}

bool checkJsonBounds(ExchangeDocument &doc, const QJsonValue &v, const QString &path, int depth, int &nodes)
{
    if (++nodes > kMaxJsonNodes) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("json_node_limit"), path, trExchange("JSON document exceeds the node limit."));
        return false;
    }
    if (depth > kMaxJsonDepth) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("json_depth_limit"), path, trExchange("JSON nesting exceeds the depth limit."));
        return false;
    }
    if (v.isObject()) {
        const QJsonObject o = v.toObject();
        if (o.size() > 2048) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("json_object_limit"), path, trExchange("JSON object exceeds the field-count limit."));
            return false;
        }
        for (auto it = o.constBegin(); it != o.constEnd(); ++it) {
            if (it.key().size() > 256) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("json_key_limit"), path, trExchange("JSON field name exceeds its length limit."));
                return false;
            }
            if (!checkJsonBounds(doc, it.value(), path + QLatin1Char('.') + it.key(), depth + 1, nodes))
                return false;
        }
    } else if (v.isArray()) {
        const QJsonArray a = v.toArray();
        if (a.size() > 16384) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("json_array_limit"), path, trExchange("JSON array exceeds the entry limit."));
            return false;
        }
        for (int i = 0; i < a.size(); ++i)
            if (!checkJsonBounds(doc, a.at(i), QStringLiteral("%1[%2]").arg(path).arg(i), depth + 1, nodes))
                return false;
    } else if (v.isString()) {
        if (v.toString().size() > kMaxStringLength) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("json_string_limit"), path, trExchange("JSON string exceeds its length limit."));
            return false;
        }
    } else if (v.isDouble()) {
        if (!std::isfinite(v.toDouble())) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_number"), path, trExchange("JSON number is not finite."));
            return false;
        }
    }
    return true;
}

bool validateAcpiTables(ExchangeDocument &doc, const QJsonValue &v, const QString &field, bool required)
{
    if (v.isUndefined() || v.isNull()) {
        if (required) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), field, trExchange("ACPI table observations are missing."));
            return false;
        }
        return true;
    }
    if (!v.isArray()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), field, trExchange("ACPI observations must be an array."));
        return false;
    }
    const QJsonArray arr = v.toArray();
    if (arr.isEmpty() || arr.size() > 128) {
        addDiag(doc, QStringLiteral("error"), arr.isEmpty() ? QStringLiteral("empty_collection") : QStringLiteral("collection_too_large"), field,
                trExchange("ACPI table list must contain 1 to 128 entries."));
        return false;
    }
    bool ok = true;
    for (int i = 0; i < arr.size(); ++i) {
        const QString base = QStringLiteral("%1[%2]").arg(field).arg(i);
        if (!arr.at(i).isObject()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), base, trExchange("ACPI table entry must be an object."));
            ok = false;
            continue;
        }
        const QJsonObject t = arr.at(i).toObject();
        QString sig;
        if (!requireString(doc, t, QStringLiteral("signature"), base + QStringLiteral(".signature"), 4, true, &sig)) {
            ok = false;
        } else {
            static const QRegularExpression printRe(QStringLiteral("^[A-Z0-9_]{1,4}$"));
            if (!printRe.match(sig).hasMatch()) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_acpi_signature"), base + QStringLiteral(".signature"),
                        trExchange("ACPI signature must contain 1-4 uppercase printable characters."));
                ok = false;
            }
        }
        double len = 0;
        if (!t.value(QStringLiteral("length")).isUndefined() && (!boundedNumber(t.value(QStringLiteral("length")), 0, 1024 * 1024, &len))) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), base + QStringLiteral(".length"), trExchange("ACPI table length is out of range."));
            ok = false;
        }
        if (!t.value(QStringLiteral("checksumValid")).isUndefined() && !t.value(QStringLiteral("checksumValid")).isBool()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), base + QStringLiteral(".checksumValid"), trExchange("checksumValid must be boolean."));
            ok = false;
        }
        if (!optionalString(doc, t, QStringLiteral("source"), base + QStringLiteral(".source"), 128, nullptr))
            ok = false;
    }
    return ok;
}

bool validateSmbiosStructures(ExchangeDocument &doc, const QJsonValue &v, const QString &field, bool required)
{
    if (v.isUndefined() || v.isNull()) {
        if (required) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), field, trExchange("SMBIOS structure observations are missing."));
            return false;
        }
        return true;
    }
    if (!v.isArray()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), field, trExchange("SMBIOS observations must be an array."));
        return false;
    }
    const QJsonArray arr = v.toArray();
    if (arr.isEmpty() || arr.size() > 256) {
        addDiag(doc, QStringLiteral("error"), arr.isEmpty() ? QStringLiteral("empty_collection") : QStringLiteral("collection_too_large"), field,
                trExchange("SMBIOS structure list must contain 1 to 256 entries."));
        return false;
    }
    bool ok = true;
    for (int i = 0; i < arr.size(); ++i) {
        const QString base = QStringLiteral("%1[%2]").arg(field).arg(i);
        if (!arr.at(i).isObject()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), base, trExchange("SMBIOS structure entry must be an object."));
            ok = false;
            continue;
        }
        const QJsonObject s = arr.at(i).toObject();
        double type = 0;
        if (!boundedNumber(s.value(QStringLiteral("type")), 0, 255, &type)) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), base + QStringLiteral(".type"), trExchange("SMBIOS type must be 0-255."));
            ok = false;
        }
        double len = 0;
        if (!s.value(QStringLiteral("length")).isUndefined() && !boundedNumber(s.value(QStringLiteral("length")), 0, 65535, &len)) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), base + QStringLiteral(".length"), trExchange("SMBIOS length must be 0-65535."));
            ok = false;
        }
        if (!checkStringArray(doc, s.value(QStringLiteral("strings")), base + QStringLiteral(".strings"), 64, 256, false, true))
            ok = false;
    }
    return ok;
}

bool validatePciDevices(ExchangeDocument &doc, const QJsonValue &v, const QString &field)
{
    if (v.isUndefined() || v.isNull())
        return true;
    if (!v.isArray()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), field, trExchange("PCI inventory must be an array."));
        return false;
    }
    const QJsonArray arr = v.toArray();
    if (arr.size() > 512) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("collection_too_large"), field, trExchange("PCI inventory exceeds 512 devices."));
        return false;
    }
    bool ok = true;
    QSet<QString> seen;
    for (int i = 0; i < arr.size(); ++i) {
        const QString base = QStringLiteral("%1[%2]").arg(field).arg(i);
        if (!arr.at(i).isObject()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), base, trExchange("PCI device entry must be an object."));
            ok = false;
            continue;
        }
        const QJsonObject d = arr.at(i).toObject();
        const QString id = d.value(QStringLiteral("id")).toString();
        static const QRegularExpression pciIdRe(QStringLiteral("^[A-Za-z0-9._:-]{1,128}$"));
        if (!id.isEmpty() && !pciIdRe.match(id).hasMatch()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_identifier"), base + QStringLiteral(".id"), trExchange("Device identifier contains unsupported characters."));
            ok = false;
        }
        if (!id.isEmpty() && seen.contains(id)) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("duplicate_identifier"), base + QStringLiteral(".id"), trExchange("Duplicate PCI device identifier."));
            ok = false;
        }
        seen.insert(id);
        for (const QString &hexKey : {QStringLiteral("vendorId"), QStringLiteral("deviceId"), QStringLiteral("classCode")}) {
            if (d.contains(hexKey)) {
                const QString h = d.value(hexKey).toString();
                static const QRegularExpression hexRe(QStringLiteral("^[0-9a-fA-F]{1,8}$"));
                if (!d.value(hexKey).isString() || !hexRe.match(h).hasMatch()) {
                    addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_identifier"), base + QLatin1Char('.') + hexKey,
                            trExchange("Device identifier must be hexadecimal text."));
                    ok = false;
                }
            }
        }
    }
    return ok;
}

bool validatePlatformInventory(ExchangeDocument &doc, const QJsonObject &payload)
{
    bool ok = true;
    QString observedAt;
    if (!checkTimestampField(doc, payload, QStringLiteral("observedAt"), QStringLiteral("payload.observedAt"), true, &observedAt))
        ok = false;
    const QJsonValue idv = payload.value(QStringLiteral("identity"));
    if (!idv.isObject()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), QStringLiteral("payload.identity"), trExchange("Platform identity object is missing."));
        return false;
    }
    const QJsonObject identity = idv.toObject();
    QString manufacturer, productName;
    const bool hasMfg = optionalString(doc, identity, QStringLiteral("manufacturer"), QStringLiteral("payload.identity.manufacturer"), 256, &manufacturer);
    const bool hasProd = optionalString(doc, identity, QStringLiteral("productName"), QStringLiteral("payload.identity.productName"), 256, &productName);
    if (!hasMfg || !hasProd)
        ok = false;
    if (manufacturer.trimmed().isEmpty() && productName.trimmed().isEmpty()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_identity"), QStringLiteral("payload.identity"),
                trExchange("Platform identity requires at least a manufacturer or productName value."));
        ok = false;
    }
    for (const QString &k : {QStringLiteral("boardManufacturer"), QStringLiteral("boardProduct"), QStringLiteral("boardVersion"),
                             QStringLiteral("firmwareVendor"), QStringLiteral("firmwareVersion"), QStringLiteral("firmwareRevision"),
                             QStringLiteral("systemSerial"), QStringLiteral("systemUuid"), QStringLiteral("hostname")}) {
        if (!optionalString(doc, identity, k, QStringLiteral("payload.identity.") + k, 512, nullptr))
            ok = false;
    }
    if (payload.contains(QStringLiteral("virtual")) && payload.value(QStringLiteral("virtual")).toBool(false) && !isVirtualObservationDomain(doc.observationDomain) && doc.observationDomain != QStringLiteral("synthetic_fixture")) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("domain_mismatch"), QStringLiteral("payload.virtual"),
                trExchange("A physical hardware observation cannot assert a virtual-machine identity without a virtual/synthetic domain."));
        ok = false;
    }
    const QJsonValue cpu = payload.value(QStringLiteral("cpu"));
    if (!cpu.isUndefined() && !cpu.isObject()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("payload.cpu"), trExchange("CPU summary must be an object."));
        ok = false;
    }
    if (cpu.isObject()) {
        if (cpu.toObject().contains(QStringLiteral("logicalCount")) && !boundedNumber(cpu.toObject().value(QStringLiteral("logicalCount")), 1, 4096)) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), QStringLiteral("payload.cpu.logicalCount"),
                    trExchange("CPU logical count must be 1-4096."));
            ok = false;
        }
    }
    const QJsonValue mem = payload.value(QStringLiteral("memory"));
    if (!mem.isUndefined() && !mem.isObject()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("payload.memory"), trExchange("Memory summary must be an object."));
        ok = false;
    }
    if (!validatePciDevices(doc, payload.value(QStringLiteral("pciDevices")), QStringLiteral("payload.pciDevices")))
        ok = false;
    if (!validateAcpiTables(doc, payload.value(QStringLiteral("acpiTables")), QStringLiteral("payload.acpiTables"), false))
        ok = false;
    if (!validateSmbiosStructures(doc, payload.value(QStringLiteral("smbiosStructures")), QStringLiteral("payload.smbiosStructures"), false))
        ok = false;
    if (!payload.value(QStringLiteral("powerThermal")).isUndefined() && !payload.value(QStringLiteral("powerThermal")).isObject()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("payload.powerThermal"), trExchange("Power/thermal capabilities must be an object."));
        ok = false;
    }
    for (const QString &k : {QStringLiteral("missingFields"), QStringLiteral("unavailableFields"), QStringLiteral("inferredFields"),
                             QStringLiteral("conflictingFields"), QStringLiteral("redactedFields")}) {
        if (!checkStringArray(doc, payload.value(k), QStringLiteral("payload.") + k, 256, 128))
            ok = false;
    }
    const QJsonArray missing = payload.value(QStringLiteral("missingFields")).toArray();
    const QJsonArray conflicting = payload.value(QStringLiteral("conflictingFields")).toArray();
    for (const QJsonValue &m : missing) {
        if (conflicting.contains(m)) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("contradictory_metadata"), QStringLiteral("payload.conflictingFields"),
                    trExchange("Field '%1' cannot be both missing and conflicting.").arg(m.toString().left(80)));
            ok = false;
        }
    }
    const QJsonArray redacted = payload.value(QStringLiteral("redactedFields")).toArray();
    if (!redacted.isEmpty()) {
        if (!payload.value(QStringLiteral("redaction")).isUndefined() && !payload.value(QStringLiteral("redaction")).isObject()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("payload.redaction"), trExchange("Redaction metadata must be an object."));
            ok = false;
        }
    }
    return ok;
}

bool validateTelemetry(ExchangeDocument &doc, const QJsonObject &p)
{
    bool ok = true;
    if (!requireString(doc, p, QStringLiteral("id"), QStringLiteral("payload.id"), 128, true))
        ok = false;
    else if (!isToken(p.value(QStringLiteral("id")).toString(), 128)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_identifier"), QStringLiteral("payload.id"), trExchange("Telemetry window identifier contains unsupported characters."));
        ok = false;
    }
    QString start, end;
    if (!checkTimestampField(doc, p, QStringLiteral("startedAt"), QStringLiteral("payload.startedAt"), true, &start))
        ok = false;
    if (!checkTimestampField(doc, p, QStringLiteral("endedAt"), QStringLiteral("payload.endedAt"), true, &end))
        ok = false;
    if (!validTimeRange(start, end)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_time_range"), QStringLiteral("payload.endedAt"), trExchange("endedAt must not precede startedAt."));
        ok = false;
    }
    double samples = 0;
    if (!boundedNumber(p.value(QStringLiteral("sampleCount")), 0, 1e9, &samples)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), QStringLiteral("payload.sampleCount"), trExchange("sampleCount must be 0-1000000000."));
        ok = false;
    }
    if (p.contains(QStringLiteral("missingSamples"))) {
        double missing = 0;
        if (!boundedNumber(p.value(QStringLiteral("missingSamples")), 0, 1e9, &missing) || (samples > 0 && missing > samples + 1e9)) {
            // Missing samples may exceed retained sampleCount when collection was lossy; only reject impossible negatives/NaN.
            if (!finiteNumber(p.value(QStringLiteral("missingSamples")), &missing) || missing < 0 || missing > 1e9) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), QStringLiteral("payload.missingSamples"), trExchange("missingSamples must be non-negative and bounded."));
                ok = false;
            }
        }
    }
    if (!boundedNumber(p.value(QStringLiteral("durationMs")), 0, 7.0 * 24 * 3600 * 1000, nullptr)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), QStringLiteral("payload.durationMs"), trExchange("durationMs must be a bounded non-negative number."));
        ok = false;
    }
    if (!boundedNumber(p.value(QStringLiteral("coveragePercent")), 0, 100, nullptr)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), QStringLiteral("payload.coveragePercent"), trExchange("coveragePercent must be 0-100."));
        ok = false;
    }
    if (!optionalString(doc, p, QStringLiteral("aggregation"), QStringLiteral("payload.aggregation"), 128, nullptr))
        ok = false;
    if (!checkStringArray(doc, p.value(QStringLiteral("units")), QStringLiteral("payload.units"), 64, 32, false, false, false, true))
        ok = false;
    const QJsonValue mv = p.value(QStringLiteral("metrics"));
    if (!mv.isArray()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), QStringLiteral("payload.metrics"), trExchange("Telemetry metrics array is required."));
        ok = false;
    } else {
        const QJsonArray arr = mv.toArray();
        if (arr.size() > 128) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("collection_too_large"), QStringLiteral("payload.metrics"), trExchange("Telemetry metrics exceed 128 entries."));
            ok = false;
        }
        QSet<QString> names;
        for (int i = 0; i < arr.size(); ++i) {
            const QString base = QStringLiteral("payload.metrics[%1]").arg(i);
            if (!arr.at(i).isObject()) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), base, trExchange("Metric entry must be an object."));
                ok = false;
                continue;
            }
            const QJsonObject m = arr.at(i).toObject();
            const QString name = m.value(QStringLiteral("name")).toString();
            if (!isToken(name, 128)) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_identifier"), base + QStringLiteral(".name"), trExchange("Metric name is missing or invalid."));
                ok = false;
            } else if (names.contains(name)) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("duplicate_identifier"), base + QStringLiteral(".name"), trExchange("Duplicate metric name."));
                ok = false;
            }
            names.insert(name);
            if (!requireString(doc, m, QStringLiteral("unit"), base + QStringLiteral(".unit"), 32, true))
                ok = false;
            for (const QString &k : {QStringLiteral("min"), QStringLiteral("max"), QStringLiteral("mean"), QStringLiteral("median"), QStringLiteral("value")}) {
                if (m.contains(k) && !boundedNumber(m.value(k), -1e12, 1e12)) {
                    addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), base + QLatin1Char('.') + k, trExchange("Metric numeric value is out of range."));
                    ok = false;
                }
            }
            if (m.contains(QStringLiteral("sampleCount")) && !boundedNumber(m.value(QStringLiteral("sampleCount")), 0, 1e9)) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), base + QStringLiteral(".sampleCount"), trExchange("Metric sampleCount is out of range."));
                ok = false;
            }
        }
    }
    return ok;
}

bool validateIncident(ExchangeDocument &doc, const QJsonObject &p)
{
    bool ok = true;
    QString id;
    if (!requireString(doc, p, QStringLiteral("id"), QStringLiteral("payload.id"), 128, true, &id) || !isToken(id, 128)) {
        if (!id.isEmpty())
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_identifier"), QStringLiteral("payload.id"), trExchange("Incident identifier contains unsupported characters."));
        ok = false;
    }
    if (!requireString(doc, p, QStringLiteral("title"), QStringLiteral("payload.title"), 256, true))
        ok = false;
    QString severity;
    if (!requireString(doc, p, QStringLiteral("severity"), QStringLiteral("payload.severity"), 16, true, &severity)) {
        ok = false;
    } else if (!QStringList{QStringLiteral("info"), QStringLiteral("low"), QStringLiteral("medium"), QStringLiteral("high"), QStringLiteral("critical")}.contains(severity)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_enum"), QStringLiteral("payload.severity"), trExchange("Incident severity must be info, low, medium, high or critical."));
        ok = false;
    }
    if (!optionalString(doc, p, QStringLiteral("status"), QStringLiteral("payload.status"), 32, nullptr))
        ok = false;
    QString start, end;
    if (!checkTimestampField(doc, p, QStringLiteral("startedAt"), QStringLiteral("payload.startedAt"), true, &start))
        ok = false;
    if (!checkTimestampField(doc, p, QStringLiteral("endedAt"), QStringLiteral("payload.endedAt"), false, &end))
        ok = false;
    if (!validTimeRange(start, end)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_time_range"), QStringLiteral("payload.endedAt"), trExchange("endedAt must not precede startedAt."));
        ok = false;
    }
    if (!checkShaField(doc, p, QStringLiteral("firmwareSha256"), QStringLiteral("payload.firmwareSha256"), false, nullptr))
        ok = false;
    if (!optionalString(doc, p, QStringLiteral("firmwareRevision"), QStringLiteral("payload.firmwareRevision"), 128, nullptr))
        ok = false;
    if (!optionalString(doc, p, QStringLiteral("summary"), QStringLiteral("payload.summary"), 4096, nullptr))
        ok = false;
    if (!checkStringArray(doc, p.value(QStringLiteral("evidenceRefs")), QStringLiteral("payload.evidenceRefs"), 256, 128))
        ok = false;
    if (!checkStringArray(doc, p.value(QStringLiteral("affectedComponents")), QStringLiteral("payload.affectedComponents"), 256, 256))
        ok = false;
    return ok;
}

bool validateBenchmark(ExchangeDocument &doc, const QJsonObject &p)
{
    bool ok = true;
    if (!requireString(doc, p, QStringLiteral("id"), QStringLiteral("payload.id"), 128, true))
        ok = false;
    if (!requireString(doc, p, QStringLiteral("name"), QStringLiteral("payload.name"), 256, true))
        ok = false;
    QString start, end;
    if (!checkTimestampField(doc, p, QStringLiteral("startedAt"), QStringLiteral("payload.startedAt"), true, &start))
        ok = false;
    if (!checkTimestampField(doc, p, QStringLiteral("endedAt"), QStringLiteral("payload.endedAt"), false, &end))
        ok = false;
    if (!validTimeRange(start, end)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_time_range"), QStringLiteral("payload.endedAt"), trExchange("endedAt must not precede startedAt."));
        ok = false;
    }
    if (p.contains(QStringLiteral("tool")) && !p.value(QStringLiteral("tool")).isObject()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("payload.tool"), trExchange("Benchmark tool metadata must be an object."));
        ok = false;
    }
    const QJsonValue wv = p.value(QStringLiteral("windows"));
    if (!wv.isUndefined()) {
        if (!wv.isArray() || wv.toArray().size() > 128) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("collection_too_large"), QStringLiteral("payload.windows"), trExchange("Benchmark windows must be an array of at most 128 entries."));
            ok = false;
        } else {
            for (int i = 0; i < wv.toArray().size(); ++i) {
                const QString base = QStringLiteral("payload.windows[%1]").arg(i);
                if (!wv.toArray().at(i).isObject()) {
                    addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), base, trExchange("Benchmark window entry must be an object."));
                    ok = false;
                    continue;
                }
                const QJsonObject w = wv.toArray().at(i).toObject();
                if (!checkTimestampField(doc, w, QStringLiteral("startedAt"), base + QStringLiteral(".startedAt"), false, nullptr))
                    ok = false;
                if (!checkTimestampField(doc, w, QStringLiteral("endedAt"), base + QStringLiteral(".endedAt"), false, nullptr))
                    ok = false;
                for (const QString &k : {QStringLiteral("sampleCount"), QStringLiteral("durationMs")}) {
                    if (w.contains(k) && !boundedNumber(w.value(k), 0, 1e9)) {
                        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), base + QLatin1Char('.') + k, trExchange("Benchmark window number is out of range."));
                        ok = false;
                    }
                }
            }
        }
    }
    const QJsonValue mv = p.value(QStringLiteral("metrics"));
    if (!mv.isUndefined()) {
        if (!mv.isArray() || mv.toArray().size() > 128) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("collection_too_large"), QStringLiteral("payload.metrics"), trExchange("Benchmark metrics must be an array of at most 128 entries."));
            ok = false;
        }
    }
    return ok;
}

bool validateVirtualLaboratory(ExchangeDocument &doc, const QJsonObject &p)
{
    bool ok = true;
    if (!requireString(doc, p, QStringLiteral("experimentId"), QStringLiteral("payload.experimentId"), 128, true))
        ok = false;
    else if (!isToken(p.value(QStringLiteral("experimentId")).toString(), 128)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_identifier"), QStringLiteral("payload.experimentId"), trExchange("Experiment identifier contains unsupported characters."));
        ok = false;
    }
    static const QSet<QString> states = {QStringLiteral("created"), QStringLiteral("validating"), QStringLiteral("preparing"),
                                         QStringLiteral("starting"), QStringLiteral("running"), QStringLiteral("paused"),
                                         QStringLiteral("stopping"), QStringLiteral("completed"), QStringLiteral("cancelled"),
                                         QStringLiteral("timed_out"), QStringLiteral("failed"), QStringLiteral("not_recorded")};
    const QJsonValue sv = p.value(QStringLiteral("state"));
    if (!sv.isString() || !states.contains(sv.toString())) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_enum"), QStringLiteral("payload.state"), trExchange("Virtual experiment state is missing or unsupported."));
        ok = false;
    }
    if (!checkShaField(doc, p, QStringLiteral("firmwareCodeSha256"), QStringLiteral("payload.firmwareCodeSha256"), false, nullptr))
        ok = false;
    if (!checkShaField(doc, p, QStringLiteral("applicationSha256"), QStringLiteral("payload.applicationSha256"), false, nullptr))
        ok = false;
    if (p.contains(QStringLiteral("guestObserved")) && !p.value(QStringLiteral("guestObserved")).isObject()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("payload.guestObserved"), trExchange("guestObserved must be an object."));
        ok = false;
    }
    if (p.contains(QStringLiteral("acpiTables"))) {
        const QJsonValue tables = p.value(QStringLiteral("acpiTables"));
        if (!tables.isArray())
            ok = false, addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("payload.acpiTables"), trExchange("ACPI table list must be an array."));
        else if (!tables.toArray().isEmpty() && !validateAcpiTables(doc, tables, QStringLiteral("payload.acpiTables"), false))
            ok = false;
    }
    if (p.contains(QStringLiteral("smbiosStructures"))) {
        const QJsonValue structures = p.value(QStringLiteral("smbiosStructures"));
        if (!structures.isArray())
            ok = false, addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("payload.smbiosStructures"), trExchange("SMBIOS structure list must be an array."));
        else if (!structures.toArray().isEmpty() && !validateSmbiosStructures(doc, structures, QStringLiteral("payload.smbiosStructures"), false))
            ok = false;
    }
    return ok;
}

bool validateFirmwareRevisions(ExchangeDocument &doc, const QJsonObject &p)
{
    const QJsonValue rv = p.value(QStringLiteral("revisions"));
    if (!rv.isArray() || rv.toArray().isEmpty() || rv.toArray().size() > 128) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("collection_size"), QStringLiteral("payload.revisions"),
                trExchange("Firmware revision observations require 1 to 128 entries."));
        return false;
    }
    bool ok = true;
    QSet<QString> ids;
    for (int i = 0; i < rv.toArray().size(); ++i) {
        const QString base = QStringLiteral("payload.revisions[%1]").arg(i);
        if (!rv.toArray().at(i).isObject()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), base, trExchange("Revision observation must be an object."));
            ok = false;
            continue;
        }
        const QJsonObject r = rv.toArray().at(i).toObject();
        if (!checkShaField(doc, r, QStringLiteral("firmwareSha256"), base + QStringLiteral(".firmwareSha256"), true))
            ok = false;
        if (!checkTimestampField(doc, r, QStringLiteral("observedAt"), base + QStringLiteral(".observedAt"), true))
            ok = false;
        if (!optionalString(doc, r, QStringLiteral("id"), base + QStringLiteral(".id"), 128, nullptr))
            ok = false;
        const QString id = r.value(QStringLiteral("id")).toString();
        if (!id.isEmpty()) {
            if (!isToken(id, 128) || ids.contains(id)) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("duplicate_identifier"), base + QStringLiteral(".id"), trExchange("Revision identifier is invalid or duplicated."));
                ok = false;
            }
            ids.insert(id);
        }
        if (!optionalString(doc, r, QStringLiteral("firmwareRevision"), base + QStringLiteral(".firmwareRevision"), 128, nullptr))
            ok = false;
        if (!optionalString(doc, r, QStringLiteral("versionLabel"), base + QStringLiteral(".versionLabel"), 128, nullptr))
            ok = false;
        if (r.value(QStringLiteral("firmwareRevision")).toString().isEmpty() && r.value(QStringLiteral("versionLabel")).toString().isEmpty()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_identity"), base, trExchange("Revision observation requires firmwareRevision or versionLabel."));
            ok = false;
        }
    }
    return ok;
}

bool validateEvidenceReferences(ExchangeDocument &doc, const QJsonObject &p)
{
    const QJsonValue rv = p.value(QStringLiteral("references"));
    if (!rv.isArray() || rv.toArray().isEmpty() || rv.toArray().size() > 1024) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("collection_size"), QStringLiteral("payload.references"),
                trExchange("Evidence reference list must contain 1 to 1024 entries."));
        return false;
    }
    bool ok = true;
    QSet<QString> ids;
    for (int i = 0; i < rv.toArray().size(); ++i) {
        const QString base = QStringLiteral("payload.references[%1]").arg(i);
        if (!rv.toArray().at(i).isObject()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), base, trExchange("Evidence reference must be an object."));
            ok = false;
            continue;
        }
        const QJsonObject r = rv.toArray().at(i).toObject();
        QString id;
        if (!requireString(doc, r, QStringLiteral("id"), base + QStringLiteral(".id"), 128, true, &id) || !isToken(id, 128)) {
            ok = false;
        } else if (ids.contains(id)) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("duplicate_identifier"), base + QStringLiteral(".id"), trExchange("Duplicate evidence reference identifier."));
            ok = false;
        }
        ids.insert(id);
        if (!requireString(doc, r, QStringLiteral("kind"), base + QStringLiteral(".kind"), 64, true) || !isToken(r.value(QStringLiteral("kind")).toString(), 64))
            ok = false;
        if (!requireString(doc, r, QStringLiteral("domain"), base + QStringLiteral(".domain"), 96, true) || !isKnownObservationDomain(r.value(QStringLiteral("domain")).toString())) {
            if (r.value(QStringLiteral("domain")).isString())
                addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_enum"), base + QStringLiteral(".domain"), trExchange("Evidence reference has an unknown observation domain."));
            ok = false;
        }
        if (!checkShaField(doc, r, QStringLiteral("sha256"), base + QStringLiteral(".sha256"), false, nullptr))
            ok = false;
        if (!optionalString(doc, r, QStringLiteral("description"), base + QStringLiteral(".description"), 2048, nullptr))
            ok = false;
        if (!optionalString(doc, r, QStringLiteral("availability"), base + QStringLiteral(".availability"), 32, nullptr))
            ok = false;
        for (const QString &rel : {QStringLiteral("relatedIds"), QStringLiteral("supersedes")}) {
            const QJsonValue relV = r.value(rel);
            if (relV.isUndefined())
                continue;
            if (rel.endsWith(QLatin1Char('s'))) {
                if (!checkStringArray(doc, relV, base + QLatin1Char('.') + rel, 64, 128))
                    ok = false;
            } else if (!relV.isString() || relV.toString().size() > 128) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), base + QLatin1Char('.') + rel, trExchange("Evidence reference link must be a string."));
                ok = false;
            }
        }
    }
    // Second pass for internal references (relatedIds/supersedes must resolve within the document).
    for (int i = 0; i < rv.toArray().size(); ++i) {
        const QJsonObject r = rv.toArray().at(i).toObject();
        const QString base = QStringLiteral("payload.references[%1]").arg(i);
        for (const QJsonValue &v : r.value(QStringLiteral("relatedIds")).toArray()) {
            if (!ids.contains(v.toString())) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("broken_reference"), base + QStringLiteral(".relatedIds"),
                        trExchange("Referenced evidence id '%1' does not exist in this document.").arg(v.toString().left(80)));
                ok = false;
            }
        }
        const QString sup = r.value(QStringLiteral("supersedes")).toString();
        if (!sup.isEmpty() && !ids.contains(sup)) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("broken_reference"), base + QStringLiteral(".supersedes"),
                    trExchange("Superseded evidence id '%1' does not exist in this document.").arg(sup.left(80)));
            ok = false;
        }
    }
    return ok;
}

bool validatePayload(ExchangeDocument &doc, const CancellationToken &token)
{
    const QJsonObject &p = doc.payload;
    bool ok = true;
    if (doc.documentType == QStringLiteral("firmware_identity")) {
        if (!checkShaField(doc, p, QStringLiteral("firmwareSha256"), QStringLiteral("payload.firmwareSha256"), true))
            ok = false;
        if (!requireString(doc, p, QStringLiteral("formatKey"), QStringLiteral("payload.formatKey"), 128, true))
            ok = false;
        if (!requireString(doc, p, QStringLiteral("parserVersion"), QStringLiteral("payload.parserVersion"), 64, true))
            ok = false;
        for (const QString &k : {QStringLiteral("versionLabel"), QStringLiteral("manufacturer"), QStringLiteral("productName"), QStringLiteral("boardProduct")}) {
            if (!optionalString(doc, p, k, QStringLiteral("payload.") + k, 256, nullptr))
                ok = false;
        }
    } else if (doc.documentType == QStringLiteral("platform_inventory")) {
        ok = validatePlatformInventory(doc, p);
    } else if (doc.documentType == QStringLiteral("acpi_observations")) {
        ok = validateAcpiTables(doc, p.value(QStringLiteral("tables")), QStringLiteral("payload.tables"), true);
    } else if (doc.documentType == QStringLiteral("smbios_observations")) {
        ok = validateSmbiosStructures(doc, p.value(QStringLiteral("structures")), QStringLiteral("payload.structures"), true);
    } else if (doc.documentType == QStringLiteral("firmware_revision_observations")) {
        ok = validateFirmwareRevisions(doc, p);
    } else if (doc.documentType == QStringLiteral("telemetry_window")) {
        ok = validateTelemetry(doc, p);
    } else if (doc.documentType == QStringLiteral("benchmark_metadata")) {
        ok = validateBenchmark(doc, p);
    } else if (doc.documentType == QStringLiteral("incident_summary")) {
        ok = validateIncident(doc, p);
    } else if (doc.documentType == QStringLiteral("virtual_laboratory_observation")) {
        ok = validateVirtualLaboratory(doc, p);
    } else if (doc.documentType == QStringLiteral("evidence_references")) {
        ok = validateEvidenceReferences(doc, p);
    } else {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("unsupported_document_type"), QStringLiteral("documentType"),
                trExchange("Unsupported exchange document type '%1'.").arg(doc.documentType.left(80)));
        ok = false;
    }
    if (token.cancelled()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("cancelled"), QString(), trExchange("Exchange validation was cancelled."));
        return false;
    }
    return ok;
}

bool validateDomainForType(ExchangeDocument &doc)
{
    const QString &t = doc.documentType;
    const QString &d = doc.observationDomain;
    auto allow = [&](const QStringList &domains) {
        if (!domains.contains(d)) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("domain_mismatch"), QStringLiteral("observationDomain"),
                    trExchange("Observation domain '%1' is not valid for document type '%2'.").arg(d.left(80), t.left(64)));
            return false;
        }
        return true;
    };
    if (t == QStringLiteral("firmware_identity"))
        return allow({QStringLiteral("static_artifact"), QStringLiteral("synthetic_fixture"), QStringLiteral("external_tool_result")});
    if (t == QStringLiteral("platform_inventory"))
        return allow({QStringLiteral("physical_hardware_observation"), QStringLiteral("virtual_machine_configuration"),
                      QStringLiteral("virtual_runtime_observation"), QStringLiteral("synthetic_fixture"), QStringLiteral("external_tool_result"),
                      QStringLiteral("analyst_interpretation")});
    if (t == QStringLiteral("acpi_observations") || t == QStringLiteral("smbios_observations"))
        return allow({QStringLiteral("static_artifact"), QStringLiteral("physical_hardware_observation"), QStringLiteral("virtual_machine_configuration"),
                      QStringLiteral("virtual_runtime_observation"), QStringLiteral("synthetic_fixture"), QStringLiteral("external_tool_result")});
    if (t == QStringLiteral("firmware_revision_observations"))
        return allow({QStringLiteral("static_artifact"), QStringLiteral("physical_hardware_observation"), QStringLiteral("virtual_runtime_observation"),
                      QStringLiteral("synthetic_fixture"), QStringLiteral("external_tool_result")});
    if (t == QStringLiteral("telemetry_window") || t == QStringLiteral("benchmark_metadata"))
        return allow({QStringLiteral("physical_hardware_observation"), QStringLiteral("virtual_runtime_observation"), QStringLiteral("synthetic_fixture"),
                      QStringLiteral("external_tool_result")});
    if (t == QStringLiteral("incident_summary"))
        return allow({QStringLiteral("physical_hardware_observation"), QStringLiteral("virtual_runtime_observation"), QStringLiteral("synthetic_fixture"),
                      QStringLiteral("external_tool_result"), QStringLiteral("analyst_interpretation")});
    if (t == QStringLiteral("virtual_laboratory_observation"))
        return allow({QStringLiteral("virtual_runtime_observation"), QStringLiteral("virtual_machine_configuration"), QStringLiteral("synthetic_fixture")});
    if (t == QStringLiteral("evidence_references"))
        return isKnownObservationDomain(d);
    return true;
}

ExchangeDocument parseConvertedObject(const QJsonObject &object, bool legacy, const CancellationToken &token,
                                      const QString &sourceCanonicalSha = QString(), const QString &sourceRawSha = QString())
{
    ExchangeDocument doc;
    doc.fromLegacySchema = legacy;
    doc.raw = object;
    int nodes = 0;
    if (!checkJsonBounds(doc, object, QStringLiteral("$"), 0, nodes))
        return doc;
    if (legacy) {
        bool sourceOk = true;
        QString exportedAt;
        if (!checkTimestampField(doc, object, QStringLiteral("exportedAt"), QStringLiteral("exportedAt"), true, &exportedAt))
            sourceOk = false;

        auto requireLegacyObject = [&](const QJsonObject &parent, const QString &key, bool required, QJsonObject *out) {
            const QJsonValue v = parent.value(key);
            if (v.isUndefined()) {
                if (required) {
                    addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), key,
                            trExchange("Required legacy field is missing."));
                    return false;
                }
                return true;
            }
            if (!v.isObject()) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), key,
                        trExchange("Legacy field '%1' must be a JSON object.").arg(key));
                return false;
            }
            if (out)
                *out = v.toObject();
            return true;
        };

        QJsonObject prov;
        if (!requireLegacyObject(object, QStringLiteral("provenance"), true, &prov))
            sourceOk = false;
        QJsonObject gen;
        if (!requireLegacyObject(object, QStringLiteral("generatedBy"), true, &gen))
            sourceOk = false;

        QString expId;
        if (!prov.isEmpty()) {
            if (!requireString(doc, prov, QStringLiteral("experimentId"), QStringLiteral("provenance.experimentId"), 128, true, &expId)) {
                sourceOk = false;
            } else if (!isToken(expId, 128)) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_identifier"), QStringLiteral("provenance.experimentId"),
                        trExchange("Experiment identifier contains unsupported characters."));
                sourceOk = false;
            }
            if (prov.contains(QStringLiteral("firmwareCodeSha256")) &&
                !checkShaField(doc, prov, QStringLiteral("firmwareCodeSha256"), QStringLiteral("provenance.firmwareCodeSha256"), false))
                sourceOk = false;
            if (prov.contains(QStringLiteral("applicationSha256")) &&
                !checkShaField(doc, prov, QStringLiteral("applicationSha256"), QStringLiteral("provenance.applicationSha256"), false))
                sourceOk = false;
            if (!optionalString(doc, prov, QStringLiteral("qemuVersion"), QStringLiteral("provenance.qemuVersion"), 64, nullptr))
                sourceOk = false;
        }
        QString producerName, producerVersion;
        if (!gen.isEmpty()) {
            if (!requireString(doc, gen, QStringLiteral("name"), QStringLiteral("generatedBy.name"), 128, true, &producerName) ||
                !requireString(doc, gen, QStringLiteral("version"), QStringLiteral("generatedBy.version"), 64, true, &producerVersion))
                sourceOk = false;
        }

        QJsonObject host, guest, config, nvram;
        if (!requireLegacyObject(object, QStringLiteral("hostMeasurements"), false, &host))
            sourceOk = false;
        if (!requireLegacyObject(object, QStringLiteral("guestObserved"), false, &guest))
            sourceOk = false;
        if (!requireLegacyObject(object, QStringLiteral("virtualHardwareConfiguration"), false, &config))
            sourceOk = false;
        if (!requireLegacyObject(object, QStringLiteral("nvramDiff"), false, &nvram))
            sourceOk = false;
        for (const QString &key : {QStringLiteral("staticObservations"), QStringLiteral("comparison"), QStringLiteral("staticRuntimeCorrelation")}) {
            if (!requireLegacyObject(object, key, false, nullptr))
                sourceOk = false;
        }
        if (object.contains(QStringLiteral("qmpEvents")) && !object.value(QStringLiteral("qmpEvents")).isArray()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("qmpEvents"),
                    trExchange("Legacy field '%1' must be a JSON array.").arg(QStringLiteral("qmpEvents")));
            sourceOk = false;
        }
        for (const QString &key : {QStringLiteral("warnings"), QStringLiteral("limitations")}) {
            if (object.contains(key) &&
                !checkStringArray(doc, object.value(key), key, 256, 2048, false, true, false))
                sourceOk = false;
        }
        for (const QString &key : {QStringLiteral("markersFound"), QStringLiteral("markersMissing")}) {
            if (host.contains(key) &&
                !checkStringArray(doc, host.value(key), QStringLiteral("hostMeasurements.") + key, 256, 256, false, true, false))
                sourceOk = false;
        }
        if (guest.contains(QStringLiteral("phases")) &&
            !checkStringArray(doc, guest.value(QStringLiteral("phases")), QStringLiteral("guestObserved.phases"), 256, 128, false, true, false))
            sourceOk = false;
        if (guest.contains(QStringLiteral("acpiTables")) && !guest.value(QStringLiteral("acpiTables")).isArray()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("guestObserved.acpiTables"),
                    trExchange("ACPI table list must be an array."));
            sourceOk = false;
        }
        if (guest.contains(QStringLiteral("smbios")) && !guest.value(QStringLiteral("smbios")).isObject()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("guestObserved.smbios"),
                    trExchange("Legacy field '%1' must be a JSON object.").arg(QStringLiteral("guestObserved.smbios")));
            sourceOk = false;
        }
        for (const QString &key : {QStringLiteral("experimentDurationMs"), QStringLiteral("preparationMs"), QStringLiteral("qemuStartupMs"),
                                   QStringLiteral("timeToFirstMarkerMs"), QStringLiteral("serialBytes")}) {
            if (!host.contains(key))
                continue;
            double value = 0;
            if (!boundedNumber(host.value(key), 0, 1e12, &value)) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), QStringLiteral("hostMeasurements.") + key,
                        trExchange("Legacy numeric field '%1' must be a finite number.").arg(key));
                sourceOk = false;
            }
        }
        if (host.contains(QStringLiteral("qemuExitCode")) && !finiteNumber(host.value(QStringLiteral("qemuExitCode")))) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), QStringLiteral("hostMeasurements.qemuExitCode"),
                    trExchange("Legacy numeric field '%1' must be a finite number.").arg(QStringLiteral("qemuExitCode")));
            sourceOk = false;
        }
        for (const QString &key : {QStringLiteral("integrity"), QStringLiteral("redaction")}) {
            if (object.contains(key) && !object.value(key).isObject()) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), key,
                        trExchange("Legacy field '%1' must be a JSON object.").arg(key));
                sourceOk = false;
            }
        }

        QJsonArray qmpEventNames;
        if (object.contains(QStringLiteral("qmpEvents"))) {
            const QJsonArray qmp = object.value(QStringLiteral("qmpEvents")).toArray();
            for (int i = 0; i < qmp.size(); ++i) {
                bool haveName = false;
                QString eventName;
                if (qmp.at(i).isString()) {
                    eventName = qmp.at(i).toString();
                    haveName = true;
                } else if (qmp.at(i).isObject()) {
                    const QJsonValue ev = qmp.at(i).toObject().value(QStringLiteral("event"));
                    if (ev.isString()) {
                        eventName = ev.toString();
                        haveName = true;
                    }
                }
                if (!haveName || eventName.isEmpty() || eventName.size() > 128) {
                    addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_string"), QStringLiteral("qmpEvents[%1]").arg(i),
                            trExchange("Legacy qmpEvents entries must be strings or objects with a string event field."));
                    sourceOk = false;
                    break;
                }
                if (qmpEventNames.size() < 128)
                    qmpEventNames.append(eventName);
            }
        }

        if (!sourceOk || hasErrors(doc)) {
            doc.error = trExchange("Exchange document validation failed.");
            return doc;
        }

        QJsonObject payload{
            {QStringLiteral("experimentId"), expId},
            {QStringLiteral("state"), QStringLiteral("not_recorded")},
            {QStringLiteral("legacySource"), object},
        };
        for (const QString &key : {QStringLiteral("firmwareCodeSha256"), QStringLiteral("applicationSha256"), QStringLiteral("qemuVersion")}) {
            if (prov.value(key).isString() && !prov.value(key).toString().isEmpty())
                payload.insert(key, prov.value(key));
        }
        const QVector<QPair<QString, QString>> numericFields{{QStringLiteral("experimentDurationMs"), QStringLiteral("durationMs")},
                                                             {QStringLiteral("preparationMs"), QStringLiteral("preparationMs")},
                                                             {QStringLiteral("qemuStartupMs"), QStringLiteral("qemuStartupMs")},
                                                             {QStringLiteral("timeToFirstMarkerMs"), QStringLiteral("timeToFirstMarkerMs")},
                                                             {QStringLiteral("serialBytes"), QStringLiteral("serialBytes")},
                                                             {QStringLiteral("qemuExitCode"), QStringLiteral("qemuExitCode")}};
        for (const auto &pair : numericFields) {
            if (host.contains(pair.first))
                payload.insert(pair.second, host.value(pair.first));
        }
        for (const QString &key : {QStringLiteral("markersFound"), QStringLiteral("markersMissing")}) {
            if (host.contains(key))
                payload.insert(key, host.value(key));
        }
        for (const QString &key : {QStringLiteral("acpiTables"), QStringLiteral("smbios"), QStringLiteral("phases")}) {
            if (guest.contains(key))
                payload.insert(key, guest.value(key));
        }
        if (object.contains(QStringLiteral("virtualHardwareConfiguration")))
            payload.insert(QStringLiteral("effectiveConfig"), config);
        if (object.contains(QStringLiteral("nvramDiff")))
            payload.insert(QStringLiteral("nvramDiff"), nvram);
        if (object.contains(QStringLiteral("qmpEvents")))
            payload.insert(QStringLiteral("qmpEventNames"), qmpEventNames);
        for (const QString &key : {QStringLiteral("warnings"), QStringLiteral("limitations")}) {
            if (object.contains(key))
                payload.insert(key, object.value(key));
        }

        QJsonObject convertedProv{
            {QStringLiteral("sourceId"), expId},
            {QStringLiteral("sourceKind"), QStringLiteral("legacy_virtual_observation")},
            {QStringLiteral("collectionMethod"), QStringLiteral("legacy_virtual_observation_conversion")},
            {QStringLiteral("collectedAt"), exportedAt},
            {QStringLiteral("synthetic"), false},
            {QStringLiteral("notes"), QStringLiteral("Converted from firmwarescope.lab.hardware-scope-observation.v1; original source retained in payload.legacySource.")},
            {QStringLiteral("legacySourceSchema"), QString::fromLatin1(kLegacyVirtualObservationSchema)},
        };
        if (!sourceCanonicalSha.isEmpty())
            convertedProv.insert(QStringLiteral("legacySourceCanonicalSha256"), sourceCanonicalSha);
        if (!sourceRawSha.isEmpty())
            convertedProv.insert(QStringLiteral("legacySourceRawSha256"), sourceRawSha);
        QJsonObject converted{
            {QStringLiteral("schema"), QString::fromLatin1(kExchangeSchema)},
            {QStringLiteral("contractVersion"), kExchangeMajor},
            {QStringLiteral("contractMinor"), kExchangeMinor},
            {QStringLiteral("documentType"), QStringLiteral("virtual_laboratory_observation")},
            {QStringLiteral("observationDomain"), QStringLiteral("virtual_runtime_observation")},
            {QStringLiteral("documentId"), QStringLiteral("legacy-") + expId.left(121)},
            {QStringLiteral("createdAt"), exportedAt},
            {QStringLiteral("producer"), QJsonObject{{QStringLiteral("name"), producerName}, {QStringLiteral("version"), producerVersion}}},
            {QStringLiteral("capabilities"), QJsonObject{{QStringLiteral("required"), QJsonArray{QStringLiteral("exchange.core"), QStringLiteral("virtual.laboratory")}},
                                                         {QStringLiteral("optional"), QJsonArray{}}}},
            {QStringLiteral("provenance"), convertedProv},
            {QStringLiteral("payload"), payload},
        };
        for (const QString &key : {QStringLiteral("integrity"), QStringLiteral("redaction")}) {
            if (object.value(key).isObject())
                converted.insert(key, object.value(key));
        }
        if (QJsonDocument(converted).toJson(QJsonDocument::Compact).size() > kMaxExchangeBytes) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("document_too_large"), QStringLiteral("$"),
                    trExchange("Converted legacy document exceeds its size limit."));
            doc.error = trExchange("Exchange document validation failed.");
            return doc;
        }
        ExchangeDocument convertedDoc = parseConvertedObject(converted, false, token);
        doc = convertedDoc;
        doc.fromLegacySchema = true;
        doc.raw = object;
        doc.convertedDocument = converted;
        doc.sourceCanonicalSha256 = sourceCanonicalSha;
        doc.rawBytesSha256 = sourceRawSha;
        doc.priorQtCanonicalSha256 = exchangeSha256(canonicalJson(object));
        return doc;
    }

    const QJsonValue schemaV = object.value(QStringLiteral("schema"));
    if (!schemaV.isString() || schemaV.toString() != QString::fromLatin1(kExchangeSchema)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("unsupported_schema"), QStringLiteral("schema"),
                trExchange("Unsupported exchange schema; expected %1.").arg(QString::fromLatin1(kExchangeSchema)));
        doc.error = trExchange("Unsupported exchange schema.");
        return doc;
    }
    doc.schema = schemaV.toString();
    double major = 0, minor = 0;
    if (!boundedNumber(object.value(QStringLiteral("contractVersion")), 0, 1000, &major) || static_cast<int>(major) != kExchangeMajor) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("unsupported_major_version"), QStringLiteral("contractVersion"),
                trExchange("Unsupported exchange contract major version; this build implements %1.x.").arg(kExchangeMajor));
        doc.error = trExchange("Unsupported exchange contract major version.");
        return doc;
    }
    if (!boundedNumber(object.value(QStringLiteral("contractMinor")), 0, 999, &minor)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_range"), QStringLiteral("contractMinor"), trExchange("contractMinor must be a bounded non-negative integer."));
        doc.error = trExchange("Invalid contractMinor.");
        return doc;
    }
    doc.contractMajor = static_cast<int>(major);
    doc.contractMinor = static_cast<int>(minor);
    if (doc.contractMinor > kExchangeMinor) {
        addDiag(doc, QStringLiteral("warning"), QStringLiteral("newer_contract_minor"), QStringLiteral("contractMinor"),
                trExchange("Document uses a newer additive minor contract version (%1); unknown optional fields are preserved.").arg(doc.contractMinor));
    }
    if (!requireString(doc, object, QStringLiteral("documentType"), QStringLiteral("documentType"), 64, true, &doc.documentType))
        doc.error = trExchange("Missing documentType.");
    if (!requireString(doc, object, QStringLiteral("observationDomain"), QStringLiteral("observationDomain"), 96, true, &doc.observationDomain))
        doc.error = trExchange("Missing observationDomain.");
    if (!doc.observationDomain.isEmpty() && !isKnownObservationDomain(doc.observationDomain)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("unknown_domain"), QStringLiteral("observationDomain"),
                trExchange("Observation domain '%1' is not recognized.").arg(doc.observationDomain.left(80)));
        doc.error = trExchange("Unknown observation domain.");
    }
    if (!requireString(doc, object, QStringLiteral("documentId"), QStringLiteral("documentId"), 128, true, &doc.documentId) || (!doc.documentId.isEmpty() && !isToken(doc.documentId, 128))) {
        if (!doc.documentId.isEmpty())
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_identifier"), QStringLiteral("documentId"), trExchange("documentId must contain only letters, digits, dot, dash, colon or underscore."));
        doc.error = trExchange("Missing or invalid documentId.");
    }
    if (!checkTimestampField(doc, object, QStringLiteral("createdAt"), QStringLiteral("createdAt"), true, &doc.createdAt))
        doc.error = trExchange("Invalid createdAt timestamp.");
    const QJsonValue prodV = object.value(QStringLiteral("producer"));
    if (!prodV.isObject()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), QStringLiteral("producer"), trExchange("Producer metadata object is required."));
    } else {
        const QJsonObject prod = prodV.toObject();
        requireString(doc, prod, QStringLiteral("name"), QStringLiteral("producer.name"), 128, true, &doc.producerName);
        requireString(doc, prod, QStringLiteral("version"), QStringLiteral("producer.version"), 64, true, &doc.producerVersion);
    }
    const QJsonValue provV = object.value(QStringLiteral("provenance"));
    if (!provV.isObject()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), QStringLiteral("provenance"), trExchange("Provenance object is required."));
    } else {
        const QJsonObject po = provV.toObject();
        requireString(doc, po, QStringLiteral("sourceId"), QStringLiteral("provenance.sourceId"), 128, true, &doc.provenance.sourceId);
        requireString(doc, po, QStringLiteral("sourceKind"), QStringLiteral("provenance.sourceKind"), 64, true, &doc.provenance.sourceKind);
        optionalString(doc, po, QStringLiteral("collectionMethod"), QStringLiteral("provenance.collectionMethod"), 256, &doc.provenance.collectionMethod);
        optionalString(doc, po, QStringLiteral("notes"), QStringLiteral("provenance.notes"), 2048, &doc.provenance.notes);
        optionalString(doc, po, QStringLiteral("legacySourceSchema"), QStringLiteral("provenance.legacySourceSchema"), 128, &doc.provenance.legacySourceSchema);
        optionalString(doc, po, QStringLiteral("legacySourceCanonicalSha256"), QStringLiteral("provenance.legacySourceCanonicalSha256"), 64, &doc.provenance.legacySourceCanonicalSha256);
        optionalString(doc, po, QStringLiteral("legacySourceRawSha256"), QStringLiteral("provenance.legacySourceRawSha256"), 64, &doc.provenance.legacySourceRawSha256);
        if (po.contains(QStringLiteral("synthetic"))) {
            if (!po.value(QStringLiteral("synthetic")).isBool()) {
                addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("provenance.synthetic"), trExchange("provenance.synthetic must be boolean."));
            } else {
                doc.provenance.synthetic = po.value(QStringLiteral("synthetic")).toBool();
            }
        }
        const QJsonValue ts = po.value(QStringLiteral("collectedAt"));
        if (!ts.isUndefined() && (!ts.isString() || !validTimestamp(ts.toString()))) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_timestamp"), QStringLiteral("provenance.collectedAt"),
                    trExchange("provenance.collectedAt must be an ISO-8601 UTC timestamp."));
        }
        doc.provenance.producer = doc.producerName;
        doc.provenance.producerVersion = doc.producerVersion;
        doc.provenance.createdAt = doc.createdAt;
    }
    const QJsonValue capsV = object.value(QStringLiteral("capabilities"));
    if (!capsV.isUndefined()) {
        if (!capsV.isObject()) {
            addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("capabilities"), trExchange("Capabilities metadata must be an object."));
        } else {
            doc.capabilities = capsV.toObject();
            doc.negotiation = negotiateExchangeCapabilities(doc.capabilities);
            for (const QString &u : doc.negotiation.unsupportedRequired)
                addDiag(doc, QStringLiteral("error"), QStringLiteral("unsupported_feature"), QStringLiteral("capabilities.required"),
                        trExchange("Document requires unsupported capability '%1'.").arg(u.left(80)));
            for (const QString &u : doc.negotiation.unsupportedOptional)
                addDiag(doc, QStringLiteral("warning"), QStringLiteral("unknown_optional_feature"), QStringLiteral("capabilities.optional"),
                        trExchange("Unknown optional capability '%1' is ignored; unknown optional fields remain preserved.").arg(u.left(80)));
        }
    } else {
        doc.negotiation = negotiateExchangeCapabilities({});
    }
    const QJsonValue payloadV = object.value(QStringLiteral("payload"));
    if (!payloadV.isObject()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("missing_field"), QStringLiteral("payload"), trExchange("Payload object is required."));
    } else {
        doc.payload = payloadV.toObject();
    }
    if (object.value(QStringLiteral("integrity")).isObject())
        doc.integrity = object.value(QStringLiteral("integrity")).toObject();
    else if (object.contains(QStringLiteral("integrity")))
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("integrity"), trExchange("Integrity metadata must be an object."));
    if (object.value(QStringLiteral("redaction")).isObject())
        doc.redaction = object.value(QStringLiteral("redaction")).toObject();
    else if (object.contains(QStringLiteral("redaction")))
        addDiag(doc, QStringLiteral("error"), QStringLiteral("wrong_type"), QStringLiteral("redaction"), trExchange("Redaction metadata must be an object."));

    doc.synthetic = isSyntheticDomain(doc.observationDomain) || doc.provenance.synthetic;
    if (doc.observationDomain == QStringLiteral("synthetic_fixture") && !doc.provenance.synthetic)
        addDiag(doc, QStringLiteral("warning"), QStringLiteral("synthetic_provenance_flag_missing"), QStringLiteral("provenance.synthetic"),
                trExchange("Synthetic fixture domain should set provenance.synthetic=true explicitly."));
    if (doc.provenance.synthetic && doc.observationDomain == QStringLiteral("physical_hardware_observation"))
        addDiag(doc, QStringLiteral("error"), QStringLiteral("domain_mismatch"), QStringLiteral("observationDomain"),
                trExchange("Synthetic provenance cannot be presented as a physical hardware observation domain."));

    // Contradictory identity metadata: sourceId / payload id when both present and mismatched for specific types.
    if (doc.documentType == QStringLiteral("incident_summary")) {
        const QString pid = doc.payload.value(QStringLiteral("id")).toString();
        if (!pid.isEmpty() && pid != doc.documentId)
            addDiag(doc, QStringLiteral("warning"), QStringLiteral("id_mismatch"), QStringLiteral("payload.id"),
                    trExchange("payload.id differs from documentId; both identifiers are retained as distinct namespaces."));
        const QString psha = doc.payload.value(QStringLiteral("firmwareSha256")).toString();
        if (!psha.isEmpty() && !isHexSha256(psha))
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_sha256"), QStringLiteral("payload.firmwareSha256"), trExchange("Invalid firmware SHA-256."));
    }
    if (doc.documentType == QStringLiteral("firmware_identity")) {
        const QString fid = doc.payload.value(QStringLiteral("firmwareSha256")).toString();
        if (fid.isEmpty() || !isHexSha256(fid))
            addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_sha256"), QStringLiteral("payload.firmwareSha256"),
                    trExchange("Firmware identity requires a valid firmwareSha256."));
    }

    const bool domainOk = validateDomainForType(doc);
    const bool payloadOk = validatePayload(doc, token);
    if (!domainOk || !payloadOk)
        doc.error = trExchange("Exchange document validation failed.");
    if (doc.error.isEmpty() && hasErrors(doc))
        doc.error = trExchange("Exchange document validation failed.");
    QByteArray canonicalBytes;
    QString canonicalError;
    if (!canonicalExchangeBytesForObject(object, &canonicalBytes, &canonicalError)) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_json"), QStringLiteral("$"), trExchange("Invalid JSON exchange document."));
        if (doc.error.isEmpty())
            doc.error = trExchange("Exchange document validation failed.");
    } else {
        doc.canonicalExchangeBytes = canonicalBytes;
        doc.canonicalSha256 = exchangeSha256(canonicalBytes);
    }
    doc.rawBytesSha256 = exchangeSha256(QJsonDocument(object).toJson(QJsonDocument::Compact));
    doc.sourceCanonicalSha256 = doc.canonicalSha256;
    doc.priorQtCanonicalSha256 = exchangeSha256(canonicalJson(object));
    doc.ok = !hasErrors(doc) && doc.error.isEmpty();
    if (!doc.ok && doc.error.isEmpty())
        doc.error = trExchange("Exchange document validation failed.");
    return doc;
}

} // namespace

QStringList observationDomains()
{
    return {QStringLiteral("static_artifact"), QStringLiteral("physical_hardware_observation"),
            QStringLiteral("virtual_machine_configuration"), QStringLiteral("virtual_runtime_observation"),
            QStringLiteral("synthetic_fixture"), QStringLiteral("external_tool_result"),
            QStringLiteral("analyst_interpretation")};
}

bool isKnownObservationDomain(const QString &domain)
{
    return observationDomains().contains(domain);
}

bool isPhysicalObservationDomain(const QString &domain)
{
    return domain == QStringLiteral("physical_hardware_observation");
}

bool isVirtualObservationDomain(const QString &domain)
{
    return domain == QStringLiteral("virtual_machine_configuration") || domain == QStringLiteral("virtual_runtime_observation");
}

bool isSyntheticDomain(const QString &domain)
{
    return domain == QStringLiteral("synthetic_fixture");
}

QString observationDomainDescription(const QString &domain)
{
    if (domain == QStringLiteral("static_artifact"))
        return trExchange("Derived read-only from a static firmware/binary artifact.");
    if (domain == QStringLiteral("physical_hardware_observation"))
        return trExchange("Imported observation reported from physical hardware by an external collector.");
    if (domain == QStringLiteral("virtual_machine_configuration"))
        return trExchange("Validated configuration requested for an isolated virtual machine.");
    if (domain == QStringLiteral("virtual_runtime_observation"))
        return trExchange("Observed inside or reported by an isolated virtual machine guest; never physical host hardware.");
    if (domain == QStringLiteral("synthetic_fixture"))
        return trExchange("Clearly identified deterministic synthetic fixture for testing; not a real measurement.");
    if (domain == QStringLiteral("external_tool_result"))
        return trExchange("Result emitted by an explicitly invoked external tool.");
    if (domain == QStringLiteral("analyst_interpretation"))
        return trExchange("Analyst-authored interpretation or hypothesis; not a parser or hardware observation.");
    return trExchange("Unknown observation domain.");
}

QStringList exchangeSupportedDocumentTypes()
{
    return {QStringLiteral("firmware_identity"), QStringLiteral("platform_inventory"), QStringLiteral("acpi_observations"),
            QStringLiteral("smbios_observations"), QStringLiteral("firmware_revision_observations"), QStringLiteral("telemetry_window"),
            QStringLiteral("benchmark_metadata"), QStringLiteral("incident_summary"), QStringLiteral("virtual_laboratory_observation"),
            QStringLiteral("evidence_references")};
}

QStringList exchangeKnownFeatures()
{
    return {QStringLiteral("exchange.core"), QStringLiteral("firmware.identity"), QStringLiteral("platform.inventory"),
            QStringLiteral("acpi.observations"), QStringLiteral("smbios.observations"), QStringLiteral("firmware.revisions"),
            QStringLiteral("telemetry.windows"), QStringLiteral("benchmark.metadata"), QStringLiteral("incident.summaries"),
            QStringLiteral("virtual.laboratory"), QStringLiteral("evidence.references"), QStringLiteral("integrity.manifests"),
            QStringLiteral("integrity.signatures"), QStringLiteral("redaction.policy"), QStringLiteral("investigation.cases"),
            QStringLiteral("experiment.campaigns"), QStringLiteral("knowledge.graph")};
}

QJsonObject exchangeCatalogJson()
{
    QJsonArray types;
    for (const QString &t : exchangeSupportedDocumentTypes())
        types.append(t);
    QJsonArray domains;
    for (const QString &d : observationDomains())
        domains.append(QJsonObject{{QStringLiteral("id"), d}, {QStringLiteral("description"), observationDomainDescription(d)}});
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.exchange.catalog.v1")},
        {QStringLiteral("contract"), QStringLiteral("firmwarescope.hardwarescope.exchange.v1")},
        {QStringLiteral("contractVersion"), kExchangeMajor},
        {QStringLiteral("contractMinor"), kExchangeMinor},
        {QStringLiteral("outputSchema"), QString::fromLatin1(kExchangeSchema)},
        {QStringLiteral("legacyInputSchemas"), QJsonArray{QString::fromLatin1(kLegacyVirtualObservationSchema)}},
        {QStringLiteral("documentTypes"), types},
        {QStringLiteral("observationDomains"), domains},
        {QStringLiteral("supportedFeatures"), QJsonArray::fromStringList(exchangeKnownFeatures())},
        {QStringLiteral("limits"), QJsonObject{{QStringLiteral("maxDocumentBytes"), kMaxExchangeBytes}, {QStringLiteral("maxJsonDepth"), kMaxJsonDepth}, {QStringLiteral("maxJsonNodes"), kMaxJsonNodes}, {QStringLiteral("maxStringLength"), kMaxStringLength}}},
        {QStringLiteral("compatibility"), QJsonObject{{QStringLiteral("majorPolicy"), QStringLiteral("Reject contractVersion != 1.")},
                                                      {QStringLiteral("minorPolicy"), QStringLiteral("Accept additive minor versions when all required capabilities are supported; unknown optional capabilities and fields are preserved with warnings.")},
                                                      {QStringLiteral("unknownRequiredFeature"), QStringLiteral("Reject document without importing partial data.")}}},
        {QStringLiteral("timestampSemantics"), QStringLiteral("UTC ISO-8601 timestamps ending in Z; observedAt/createdAt are collection metadata, not proof of factual accuracy.")},
        {QStringLiteral("units"), QStringLiteral("Explicit per metric/field unit strings; durationMs is milliseconds, memoryMiB is MiB, coveragePercent is 0-100.")},
    };
}

ExchangeNegotiation negotiateExchangeCapabilities(const QJsonObject &capabilities, const QStringList &supportedFeatures)
{
    ExchangeNegotiation n;
    const QStringList supported = supportedFeatures.isEmpty() ? exchangeKnownFeatures() : supportedFeatures;
    const auto readFeatures = [&](const QString &key, QStringList *out, QStringList *errors) {
        const QJsonValue v = capabilities.value(key);
        if (v.isUndefined())
            return true;
        if (!v.isArray()) {
            if (errors)
                *errors << trExchange("Capabilities field '%1' must be an array.").arg(key);
            return false;
        }
        const QJsonArray arr = v.toArray();
        if (arr.size() > 128) {
            if (errors)
                *errors << trExchange("Capabilities field '%1' exceeds 128 entries.").arg(key);
            return false;
        }
        QSet<QString> seen;
        for (int i = 0; i < arr.size(); ++i) {
            if (!arr.at(i).isString() || !isToken(arr.at(i).toString(), 96) || seen.contains(arr.at(i).toString())) {
                if (errors)
                    *errors << trExchange("Capabilities entry %1[%2] must be a unique bounded feature token.").arg(key).arg(i);
                return false;
            }
            seen.insert(arr.at(i).toString());
            out->append(arr.at(i).toString());
        }
        return true;
    };
    QStringList required, optional, errors;
    const bool okReq = readFeatures(QStringLiteral("required"), &required, &errors);
    const bool okOpt = readFeatures(QStringLiteral("optional"), &optional, &errors);
    for (const QString &e : errors)
        n.warnings.append(e);
    for (const QString &f : required) {
        if (supported.contains(f))
            n.acceptedRequired.append(f);
        else
            n.unsupportedRequired.append(f);
    }
    for (const QString &f : optional) {
        if (supported.contains(f))
            n.acceptedOptional.append(f);
        else {
            n.unsupportedOptional.append(f);
            n.warnings.append(trExchange("Optional capability '%1' is unsupported and may be ignored.").arg(f.left(80)));
        }
    }
    n.compatible = okReq && okOpt && n.unsupportedRequired.isEmpty() && errors.isEmpty();
    if (!n.compatible) {
        if (!errors.isEmpty())
            n.reason = errors.join(QStringLiteral("; "));
        else
            n.reason = trExchange("Unsupported required capabilities: %1").arg(n.unsupportedRequired.join(QStringLiteral(", ")).left(300));
    }
    return n;
}

ExchangeDocument parseExchangeObjectWithSource(const QJsonObject &object, const CancellationToken &token,
                                               const QString &sourceCanonicalSha, const QString &sourceRawSha)
{
    ExchangeDocument doc;
    const QJsonValue sv = object.value(QStringLiteral("schema"));
    if (sv.isString() && sv.toString() == QString::fromLatin1(kLegacyVirtualObservationSchema))
        return parseConvertedObject(object, true, token, sourceCanonicalSha, sourceRawSha);
    if (object.isEmpty()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("empty_document"), QStringLiteral("$"), trExchange("Exchange document must be a JSON object."));
        doc.error = trExchange("Exchange document must be a non-empty JSON object.");
        return doc;
    }
    return parseConvertedObject(object, false, token);
}

ExchangeDocument parseExchangeObject(const QJsonObject &object, const CancellationToken &token)
{
    const QByteArray serialized = QJsonDocument(object).toJson(QJsonDocument::Compact);
    ExchangeCanonicalResult canonical = canonicalizeExchangeJson(serialized);
    return parseExchangeObjectWithSource(object, token, canonical.ok ? exchangeSha256(canonical.bytes) : QString(),
                                         exchangeSha256(serialized));
}

ExchangeDocument parseExchangeDocument(const QByteArray &bytes, const CancellationToken &token)
{
    ExchangeDocument doc;
    if (bytes.isEmpty()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("empty_document"), QString(), trExchange("Exchange document is empty."));
        doc.error = trExchange("Exchange document is empty.");
        return doc;
    }
    if (bytes.size() > kMaxExchangeBytes) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("document_too_large"), QString(), trExchange("Exchange document exceeds %1 bytes.").arg(kMaxExchangeBytes));
        doc.error = trExchange("Exchange document exceeds its size limit.");
        return doc;
    }
    if (token.cancelled()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("cancelled"), QString(), trExchange("Exchange parsing was cancelled."));
        doc.error = trExchange("Exchange parsing was cancelled.");
        return doc;
    }
    QStringDecoder decoder(QStringConverter::Utf8);
    const QString text = decoder.decode(bytes);
    if (decoder.hasError()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_utf8"), QString(), trExchange("Exchange document is not valid UTF-8."));
        doc.error = trExchange("Exchange document is not valid UTF-8.");
        return doc;
    }
    Q_UNUSED(text);
    const ExchangeCanonicalResult canonical = canonicalizeExchangeJson(bytes);
    if (!canonical.ok) {
        QString code = QStringLiteral("invalid_json");
        if (canonical.error.contains(QStringLiteral("depth")))
            code = QStringLiteral("json_depth_limit");
        else if (canonical.error.contains(QStringLiteral("node limit")))
            code = QStringLiteral("json_node_limit");
        else if (canonical.error.contains(QStringLiteral("64 KiB")))
            code = QStringLiteral("json_string_limit");
        else if (canonical.error.contains(QStringLiteral("object field limit")))
            code = QStringLiteral("json_object_limit");
        else if (canonical.error.contains(QStringLiteral("array entry limit")))
            code = QStringLiteral("json_array_limit");
        addDiag(doc, QStringLiteral("error"), code, QString(), trExchange("Invalid JSON exchange document."));
        doc.error = trExchange("Invalid JSON exchange document.");
        return doc;
    }
    QJsonParseError pe;
    const QJsonDocument jd = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !jd.isObject()) {
        addDiag(doc, QStringLiteral("error"), QStringLiteral("invalid_json"), QString(),
                trExchange("Invalid JSON exchange document: %1 (offset %2).").arg(pe.errorString()).arg(pe.offset));
        doc.error = trExchange("Invalid JSON exchange document.");
        return doc;
    }
    const QJsonObject object = jd.object();
    const bool legacyInput = object.value(QStringLiteral("schema")).toString() == QString::fromLatin1(kLegacyVirtualObservationSchema);
    const QString rawSha = exchangeSha256(bytes);
    const QString sourceCanonicalSha = exchangeSha256(canonical.bytes);
    ExchangeDocument result = parseExchangeObjectWithSource(object, token, sourceCanonicalSha, rawSha);
    if (!legacyInput && result.schema == QString::fromLatin1(kExchangeSchema)) {
        result.canonicalExchangeBytes = canonical.bytes;
        result.canonicalSha256 = sourceCanonicalSha;
        result.sourceCanonicalSha256 = sourceCanonicalSha;
        result.rawBytesSha256 = rawSha;
        result.priorQtCanonicalSha256 = exchangeSha256(canonicalJson(object));
    } else if (legacyInput) {
        result.rawBytesSha256 = rawSha;
        if (result.sourceCanonicalSha256.isEmpty())
            result.sourceCanonicalSha256 = sourceCanonicalSha;
    }
    return result;
}

bool loadExchangeDocumentFile(const QString &path, ExchangeDocument &out, QString *error, const CancellationToken &token)
{
    QByteArray bytes;
    QString err;
    if (!labReadRegularFile(path, kMaxExchangeBytes, bytes, &err)) {
        if (error)
            *error = err;
        out = ExchangeDocument{};
        out.error = err;
        return false;
    }
    out = parseExchangeDocument(bytes, token);
    if (!out.ok) {
        if (error)
            *error = out.error.isEmpty() ? trExchange("Exchange document validation failed.") : out.error;
        return false;
    }
    if (error)
        error->clear();
    return true;
}

QJsonObject exchangeDiagnosticsToJson(const QVector<ExchangeDiagnostic> &diagnostics)
{
    QJsonArray arr;
    for (const ExchangeDiagnostic &d : diagnostics)
        arr.append(QJsonObject{{QStringLiteral("severity"), d.severity}, {QStringLiteral("code"), d.code}, {QStringLiteral("field"), d.field}, {QStringLiteral("message"), d.message}});
    return QJsonObject{{QStringLiteral("count"), arr.size()}, {QStringLiteral("items"), arr}};
}

QJsonObject exchangeDocumentToJson(const ExchangeDocument &doc)
{
    QJsonObject o{
        {QStringLiteral("ok"), doc.ok},
        {QStringLiteral("error"), doc.error},
        {QStringLiteral("schema"), doc.schema},
        {QStringLiteral("contractVersion"), doc.contractMajor},
        {QStringLiteral("contractMinor"), doc.contractMinor},
        {QStringLiteral("documentType"), doc.documentType},
        {QStringLiteral("observationDomain"), doc.observationDomain},
        {QStringLiteral("documentId"), doc.documentId},
        {QStringLiteral("createdAt"), doc.createdAt},
        {QStringLiteral("producer"), QJsonObject{{QStringLiteral("name"), doc.producerName}, {QStringLiteral("version"), doc.producerVersion}}},
        {QStringLiteral("capabilities"), doc.capabilities},
        {QStringLiteral("provenance"), [&]() {
             QJsonObject prov{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}, {QStringLiteral("producer"), doc.provenance.producer}, {QStringLiteral("producerVersion"), doc.provenance.producerVersion}, {QStringLiteral("collectionMethod"), doc.provenance.collectionMethod}, {QStringLiteral("createdAt"), doc.provenance.createdAt}, {QStringLiteral("notes"), doc.provenance.notes}, {QStringLiteral("synthetic"), doc.provenance.synthetic}};
             if (!doc.provenance.legacySourceSchema.isEmpty())
                 prov.insert(QStringLiteral("legacySourceSchema"), doc.provenance.legacySourceSchema);
             if (!doc.provenance.legacySourceCanonicalSha256.isEmpty())
                 prov.insert(QStringLiteral("legacySourceCanonicalSha256"), doc.provenance.legacySourceCanonicalSha256);
             if (!doc.provenance.legacySourceRawSha256.isEmpty())
                 prov.insert(QStringLiteral("legacySourceRawSha256"), doc.provenance.legacySourceRawSha256);
             return prov;
         }()},
        {QStringLiteral("payload"), doc.payload},
        {QStringLiteral("integrity"), doc.integrity},
        {QStringLiteral("redaction"), doc.redaction},
        {QStringLiteral("canonicalSha256"), doc.canonicalSha256},
        {QStringLiteral("fromLegacySchema"), doc.fromLegacySchema},
        {QStringLiteral("synthetic"), doc.synthetic},
        {QStringLiteral("negotiation"), QJsonObject{{QStringLiteral("compatible"), doc.negotiation.compatible}, {QStringLiteral("acceptedRequired"), QJsonArray::fromStringList(doc.negotiation.acceptedRequired)}, {QStringLiteral("unsupportedRequired"), QJsonArray::fromStringList(doc.negotiation.unsupportedRequired)}, {QStringLiteral("unsupportedOptional"), QJsonArray::fromStringList(doc.negotiation.unsupportedOptional)}, {QStringLiteral("warnings"), QJsonArray::fromStringList(doc.negotiation.warnings)}}},
        {QStringLiteral("diagnostics"), exchangeDiagnosticsToJson(doc.diagnostics)},
    };
    o.insert(QStringLiteral("canonicalJsonProfile"), QStringLiteral("firmwarescope.exchange.canonical-json.v1"));
    if (!doc.sourceCanonicalSha256.isEmpty())
        o.insert(QStringLiteral("sourceCanonicalSha256"), doc.sourceCanonicalSha256);
    if (!doc.rawBytesSha256.isEmpty())
        o.insert(QStringLiteral("rawBytesSha256"), doc.rawBytesSha256);
    if (!doc.priorQtCanonicalSha256.isEmpty())
        o.insert(QStringLiteral("priorQtCanonicalSha256"), doc.priorQtCanonicalSha256);
    return o;
}

QByteArray serializeExchangeDocument(const ExchangeDocument &doc)
{
    return QJsonDocument(exchangeDocumentToJson(doc)).toJson(QJsonDocument::Indented);
}

QJsonObject makeExchangeEnvelope(const QString &documentType, const QString &observationDomain, const QString &documentId,
                                 const ExchangeProvenance &provenance, const QJsonObject &payload,
                                 const QStringList &requiredFeatures, const QStringList &optionalFeatures)
{
    const QString createdAt = validTimestamp(provenance.createdAt) ? provenance.createdAt : QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QStringList req = requiredFeatures;
    if (req.isEmpty()) {
        const QMap<QString, QString> defaults{
            {QStringLiteral("firmware_identity"), QStringLiteral("firmware.identity")},
            {QStringLiteral("platform_inventory"), QStringLiteral("platform.inventory")},
            {QStringLiteral("acpi_observations"), QStringLiteral("acpi.observations")},
            {QStringLiteral("smbios_observations"), QStringLiteral("smbios.observations")},
            {QStringLiteral("firmware_revision_observations"), QStringLiteral("firmware.revisions")},
            {QStringLiteral("telemetry_window"), QStringLiteral("telemetry.windows")},
            {QStringLiteral("benchmark_metadata"), QStringLiteral("benchmark.metadata")},
            {QStringLiteral("incident_summary"), QStringLiteral("incident.summaries")},
            {QStringLiteral("virtual_laboratory_observation"), QStringLiteral("virtual.laboratory")},
            {QStringLiteral("evidence_references"), QStringLiteral("evidence.references")}};
        if (defaults.contains(documentType))
            req.append(defaults.value(documentType));
    }
    if (!req.contains(QStringLiteral("exchange.core")))
        req.prepend(QStringLiteral("exchange.core"));
    QJsonObject caps{{QStringLiteral("required"), QJsonArray::fromStringList(req)},
                     {QStringLiteral("optional"), QJsonArray::fromStringList(optionalFeatures)},
                     {QStringLiteral("producer"), QJsonObject{{QStringLiteral("name"), QStringLiteral("FirmwareScope")}, {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}}}};
    const QString producer = provenance.producer.isEmpty() ? QStringLiteral("FirmwareScope") : provenance.producer;
    const QString producerVersion = provenance.producerVersion.isEmpty() ? QString::fromLatin1(kAppVersion) : provenance.producerVersion;
    QJsonObject prov{
        {QStringLiteral("sourceId"), provenance.sourceId.isEmpty() ? documentId : provenance.sourceId},
        {QStringLiteral("sourceKind"), provenance.sourceKind.isEmpty() ? QStringLiteral("analyst") : provenance.sourceKind},
        {QStringLiteral("collectionMethod"), provenance.collectionMethod},
        {QStringLiteral("collectedAt"), createdAt},
        {QStringLiteral("synthetic"), provenance.synthetic || isSyntheticDomain(observationDomain)},
    };
    if (!provenance.notes.isEmpty())
        prov.insert(QStringLiteral("notes"), provenance.notes.left(2048));
    if (!provenance.legacySourceSchema.isEmpty())
        prov.insert(QStringLiteral("legacySourceSchema"), provenance.legacySourceSchema.left(128));
    if (!provenance.legacySourceCanonicalSha256.isEmpty())
        prov.insert(QStringLiteral("legacySourceCanonicalSha256"), provenance.legacySourceCanonicalSha256.left(64));
    if (!provenance.legacySourceRawSha256.isEmpty())
        prov.insert(QStringLiteral("legacySourceRawSha256"), provenance.legacySourceRawSha256.left(64));
    return QJsonObject{
        {QStringLiteral("schema"), QString::fromLatin1(kExchangeSchema)},
        {QStringLiteral("contractVersion"), kExchangeMajor},
        {QStringLiteral("contractMinor"), kExchangeMinor},
        {QStringLiteral("documentType"), documentType},
        {QStringLiteral("observationDomain"), observationDomain},
        {QStringLiteral("documentId"), documentId.left(128)},
        {QStringLiteral("createdAt"), createdAt},
        {QStringLiteral("producer"), QJsonObject{{QStringLiteral("name"), producer.left(128)}, {QStringLiteral("version"), producerVersion.left(64)}}},
        {QStringLiteral("capabilities"), caps},
        {QStringLiteral("provenance"), prov},
        {QStringLiteral("payload"), payload},
    };
}

namespace {
QByteArray finishExchangeBuild(const QJsonObject &envelope, QString *error)
{
    const QByteArray bytes = QJsonDocument(envelope).toJson(QJsonDocument::Indented);
    const ExchangeDocument parsed = parseExchangeDocument(bytes);
    if (!parsed.ok) {
        if (error) {
            QString detail = parsed.error.isEmpty() ? trExchange("Built exchange document failed validation.") : parsed.error;
            for (const ExchangeDiagnostic &d : parsed.diagnostics) {
                if (d.severity == QStringLiteral("error")) {
                    if (!d.message.isEmpty())
                        detail += QStringLiteral(" ") + d.message;
                    break;
                }
            }
            *error = detail;
        }
        return {};
    }
    if (error)
        error->clear();
    return bytes;
}
} // namespace

QByteArray buildFirmwareIdentityExchange(const QJsonObject &identity, const ExchangeProvenance &provenance,
                                         const QString &documentId, QString *error)
{
    return finishExchangeBuild(makeExchangeEnvelope(QStringLiteral("firmware_identity"), QStringLiteral("static_artifact"), documentId,
                                                    provenance, identity),
                               error);
}

QByteArray buildHardwareInventoryExchange(const QJsonObject &observationPayload, const ExchangeProvenance &provenance,
                                          const QString &documentId, QString *error)
{
    QString domain = observationPayload.value(QStringLiteral("observationDomain")).toString();
    QJsonObject payload = observationPayload;
    payload.remove(QStringLiteral("observationDomain"));
    if (domain.isEmpty())
        domain = provenance.synthetic ? QStringLiteral("synthetic_fixture") : QStringLiteral("physical_hardware_observation");
    return finishExchangeBuild(makeExchangeEnvelope(QStringLiteral("platform_inventory"), domain, documentId, provenance, payload), error);
}

QByteArray buildTelemetryWindowExchange(const QJsonObject &telemetryPayload, const ExchangeProvenance &provenance,
                                        const QString &documentId, QString *error)
{
    QString domain = telemetryPayload.value(QStringLiteral("observationDomain")).toString();
    QJsonObject payload = telemetryPayload;
    payload.remove(QStringLiteral("observationDomain"));
    if (domain.isEmpty())
        domain = provenance.synthetic ? QStringLiteral("synthetic_fixture") : QStringLiteral("physical_hardware_observation");
    return finishExchangeBuild(makeExchangeEnvelope(QStringLiteral("telemetry_window"), domain, documentId, provenance, payload), error);
}

QByteArray buildIncidentSummaryExchange(const QJsonObject &incidentPayload, const ExchangeProvenance &provenance,
                                        const QString &documentId, QString *error)
{
    QString domain = incidentPayload.value(QStringLiteral("observationDomain")).toString();
    QJsonObject payload = incidentPayload;
    payload.remove(QStringLiteral("observationDomain"));
    if (domain.isEmpty())
        domain = provenance.synthetic ? QStringLiteral("synthetic_fixture") : QStringLiteral("analyst_interpretation");
    return finishExchangeBuild(makeExchangeEnvelope(QStringLiteral("incident_summary"), domain, documentId, provenance, payload), error);
}

QByteArray buildBenchmarkMetadataExchange(const QJsonObject &benchmarkPayload, const ExchangeProvenance &provenance,
                                          const QString &documentId, QString *error)
{
    QString domain = benchmarkPayload.value(QStringLiteral("observationDomain")).toString();
    QJsonObject payload = benchmarkPayload;
    payload.remove(QStringLiteral("observationDomain"));
    if (domain.isEmpty())
        domain = provenance.synthetic ? QStringLiteral("synthetic_fixture") : QStringLiteral("external_tool_result");
    return finishExchangeBuild(makeExchangeEnvelope(QStringLiteral("benchmark_metadata"), domain, documentId, provenance, payload), error);
}

QByteArray buildEvidenceReferencesExchange(const QJsonArray &references, const ExchangeProvenance &provenance,
                                           const QString &documentId, QString *error)
{
    const QString domain = provenance.synthetic ? QStringLiteral("synthetic_fixture") : QStringLiteral("static_artifact");
    return finishExchangeBuild(makeExchangeEnvelope(QStringLiteral("evidence_references"), domain, documentId, provenance,
                                                    QJsonObject{{QStringLiteral("references"), references}}),
                               error);
}

QByteArray buildFirmwareRevisionObservationsExchange(const QJsonArray &revisions, const ExchangeProvenance &provenance,
                                                     const QString &documentId, QString *error)
{
    const QString domain = provenance.synthetic ? QStringLiteral("synthetic_fixture") : QStringLiteral("static_artifact");
    return finishExchangeBuild(makeExchangeEnvelope(QStringLiteral("firmware_revision_observations"), domain, documentId, provenance,
                                                    QJsonObject{{QStringLiteral("revisions"), revisions}}),
                               error);
}

QJsonObject virtualExperimentExchangePayload(const LabExperimentResult &result)
{
    const QJsonObject full = labExperimentResultToJson(result);
    QJsonObject payload{
        {QStringLiteral("experimentId"), result.experimentId.isEmpty() ? QStringLiteral("experiment") : result.experimentId},
        {QStringLiteral("state"), result.state.isEmpty() ? QStringLiteral("not_recorded") : result.state},
        {QStringLiteral("firmwareCodeSha256"), result.firmwareCodeSha256},
        {QStringLiteral("firmwareVarsSha256"), result.firmwareVarsSha256},
        {QStringLiteral("applicationSha256"), result.applicationSha256},
        {QStringLiteral("applicationId"), result.applicationId},
        {QStringLiteral("qemuVersion"), result.qemuVersion},
        {QStringLiteral("entryMode"), result.entryMode},
        {QStringLiteral("durationMs"), static_cast<double>(result.durationMs)},
        {QStringLiteral("preparationMs"), static_cast<double>(result.preparationMs)},
        {QStringLiteral("qemuStartupMs"), static_cast<double>(result.qemuStartupMs)},
        {QStringLiteral("timeToFirstMarkerMs"), static_cast<double>(result.timeToFirstMarkerMs)},
        {QStringLiteral("serialBytes"), static_cast<double>(result.serialBytes)},
        {QStringLiteral("processCleanedUp"), result.processCleanedUp},
        {QStringLiteral("markersFound"), QJsonArray::fromStringList(result.markersFound)},
        {QStringLiteral("markersMissing"), QJsonArray::fromStringList(result.markersMissing)},
        {QStringLiteral("phases"), QJsonArray::fromStringList(result.trace.phases)},
        {QStringLiteral("acpiTables"), labSerialTraceToJson(result.trace).value(QStringLiteral("acpiTables"))},
        {QStringLiteral("smbios"), labSmbiosObservationToJson(result.trace.smbios)},
        {QStringLiteral("memorySummary"), QJsonObject{{QStringLiteral("descriptorCount"), result.trace.memoryMap.size()},
                                                      {QStringLiteral("overlapCount"), result.trace.memoryOverlapCount},
                                                      {QStringLiteral("malformedCount"), result.trace.memoryMalformedCount}}},
        {QStringLiteral("effectiveConfig"), result.effectiveConfig},
        {QStringLiteral("nvramDiff"), labNvramDiffToJson(result.nvramDiff)},
        {QStringLiteral("qmpEventNames"), [&]() { QJsonArray a; for (const LabQmpEvent &e : result.qmpEvents.mid(0, 128)) a.append(e.event); return a; }()},
        {QStringLiteral("warnings"), QJsonArray::fromStringList(result.warnings)},
        {QStringLiteral("limitations"), QJsonArray::fromStringList(result.limitations)},
    };
    if (result.trace.smbios.structures.isEmpty() && full.contains(QStringLiteral("trace"))) {
        const QJsonObject trace = full.value(QStringLiteral("trace")).toObject();
        if (trace.contains(QStringLiteral("smbios")))
            payload.insert(QStringLiteral("smbios"), trace.value(QStringLiteral("smbios")));
    }
    return payload;
}

QByteArray buildVirtualExperimentExchange(const LabExperimentResult &result, const ExchangeProvenance &provenance, QString *error)
{
    ExchangeProvenance p = provenance;
    if (p.sourceId.isEmpty())
        p.sourceId = result.experimentId.isEmpty() ? QStringLiteral("experiment") : result.experimentId;
    if (p.sourceKind.isEmpty())
        p.sourceKind = QStringLiteral("lab_experiment");
    if (p.collectionMethod.isEmpty())
        p.collectionMethod = QStringLiteral("firmwarescope_laboratory_experiment_result");
    if (p.createdAt.isEmpty())
        p.createdAt = result.finishedAt;
    const QString domain = isVirtualObservationDomain(p.synthetic ? QStringLiteral("synthetic_fixture") : QStringLiteral("virtual_runtime_observation"))
                               ? (p.synthetic ? QStringLiteral("synthetic_fixture") : QStringLiteral("virtual_runtime_observation"))
                               : QStringLiteral("virtual_runtime_observation");
    QString docId = QStringLiteral("lab-") + result.experimentId;
    if (!isToken(docId, 128))
        docId = QStringLiteral("lab-experiment");
    return finishExchangeBuild(makeExchangeEnvelope(QStringLiteral("virtual_laboratory_observation"), domain, docId, p,
                                                    virtualExperimentExchangePayload(result)),
                               error);
}

namespace {
bool requireDocType(const ExchangeDocument &doc, const QString &type, QString *error)
{
    if (!doc.ok) {
        if (error)
            *error = doc.error.isEmpty() ? trExchange("Exchange document is invalid.") : doc.error;
        return false;
    }
    if (doc.documentType != type) {
        if (error)
            *error = trExchange("Expected exchange document type '%1', found '%2'.").arg(type, doc.documentType.left(64));
        return false;
    }
    if (error)
        error->clear();
    return true;
}
} // namespace

HardwareObservation hardwareObservationFromExchange(const ExchangeDocument &doc, QString *error)
{
    HardwareObservation o;
    if (!requireDocType(doc, QStringLiteral("platform_inventory"), error))
        return o;
    o.ok = true;
    o.id = doc.documentId;
    o.documentType = doc.documentType;
    o.schema = doc.schema;
    o.documentSha256 = doc.canonicalSha256;
    o.observationDomain = doc.observationDomain;
    o.provenance = doc.provenance;
    o.synthetic = doc.synthetic;
    o.payload = doc.payload;
    o.redaction = doc.redaction;
    o.rawDocument = doc.raw;
    o.observedAt = doc.payload.value(QStringLiteral("observedAt")).toString();
    o.identity = doc.payload.value(QStringLiteral("identity")).toObject();
    o.inventory = doc.payload.value(QStringLiteral("inventory")).toObject();
    o.cpu = doc.payload.value(QStringLiteral("cpu")).toObject();
    o.memory = doc.payload.value(QStringLiteral("memory")).toObject();
    o.powerThermal = doc.payload.value(QStringLiteral("powerThermal")).toObject();
    o.telemetryContext = doc.payload.value(QStringLiteral("telemetryContext")).toObject();
    o.pciDevices = doc.payload.value(QStringLiteral("pciDevices")).toArray();
    o.acpiTables = doc.payload.value(QStringLiteral("acpiTables")).toArray();
    o.smbiosStructures = doc.payload.value(QStringLiteral("smbiosStructures")).toArray();
    o.firmwareRevisions = doc.payload.value(QStringLiteral("firmwareRevisions")).toArray();
    o.metrics = doc.payload.value(QStringLiteral("metrics")).toArray();
    o.windows = doc.payload.value(QStringLiteral("windows")).toArray();
    auto strings = [&](const QString &key) {
        QStringList out;
        for (const QJsonValue &v : doc.payload.value(key).toArray())
            out.append(v.toString());
        return out;
    };
    o.missingFields = strings(QStringLiteral("missingFields")) + strings(QStringLiteral("unavailableFields"));
    o.inferredFields = strings(QStringLiteral("inferredFields"));
    o.conflictingFields = strings(QStringLiteral("conflictingFields"));
    o.redactedFields = strings(QStringLiteral("redactedFields"));
    o.evidenceRefs = strings(QStringLiteral("evidenceRefs"));
    return o;
}

QVector<TelemetryWindowRecord> telemetryWindowsFromExchange(const ExchangeDocument &doc, QString *error)
{
    QVector<TelemetryWindowRecord> out;
    if (!requireDocType(doc, QStringLiteral("telemetry_window"), error))
        return out;
    const QJsonObject &p = doc.payload;
    TelemetryWindowRecord r;
    r.id = p.value(QStringLiteral("id")).toString();
    r.observationId = doc.documentId;
    r.documentSha256 = doc.canonicalSha256;
    r.domain = doc.observationDomain;
    r.synthetic = doc.synthetic;
    r.startedAt = p.value(QStringLiteral("startedAt")).toString();
    r.endedAt = p.value(QStringLiteral("endedAt")).toString();
    r.durationMs = static_cast<qint64>(p.value(QStringLiteral("durationMs")).toDouble());
    r.sampleCount = p.value(QStringLiteral("sampleCount")).toInt();
    r.missingSamples = p.value(QStringLiteral("missingSamples")).toInt();
    r.coveragePercent = p.value(QStringLiteral("coveragePercent")).toDouble();
    r.aggregation = p.value(QStringLiteral("aggregation")).toString();
    for (const QJsonValue &v : p.value(QStringLiteral("units")).toArray())
        r.units.append(v.toString());
    r.metrics = p.value(QStringLiteral("metrics")).toArray();
    r.provenance = QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}, {QStringLiteral("collectionMethod"), doc.provenance.collectionMethod}, {QStringLiteral("producer"), doc.producerName}, {QStringLiteral("producerVersion"), doc.producerVersion}, {QStringLiteral("synthetic"), doc.provenance.synthetic}};
    out.append(r);
    return out;
}

QVector<IncidentSummaryRecord> incidentsFromExchange(const ExchangeDocument &doc, QString *error)
{
    QVector<IncidentSummaryRecord> out;
    if (!requireDocType(doc, QStringLiteral("incident_summary"), error))
        return out;
    const QJsonObject &p = doc.payload;
    IncidentSummaryRecord r;
    r.id = p.value(QStringLiteral("id")).toString();
    r.observationId = doc.documentId;
    r.documentSha256 = doc.canonicalSha256;
    r.domain = doc.observationDomain;
    r.synthetic = doc.synthetic;
    r.title = p.value(QStringLiteral("title")).toString();
    r.severity = p.value(QStringLiteral("severity")).toString();
    r.status = p.value(QStringLiteral("status")).toString();
    r.startedAt = p.value(QStringLiteral("startedAt")).toString();
    r.endedAt = p.value(QStringLiteral("endedAt")).toString();
    r.firmwareSha256 = p.value(QStringLiteral("firmwareSha256")).toString();
    r.firmwareRevision = p.value(QStringLiteral("firmwareRevision")).toString();
    r.summary = p.value(QStringLiteral("summary")).toString();
    for (const QJsonValue &v : p.value(QStringLiteral("evidenceRefs")).toArray())
        r.evidenceRefs.append(v.toString());
    for (const QJsonValue &v : p.value(QStringLiteral("affectedComponents")).toArray())
        r.affectedComponents.append(v.toString());
    r.payload = p;
    r.provenance = QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}, {QStringLiteral("producer"), doc.producerName}, {QStringLiteral("synthetic"), doc.provenance.synthetic}};
    out.append(r);
    return out;
}

QVector<BenchmarkSummaryRecord> benchmarksFromExchange(const ExchangeDocument &doc, QString *error)
{
    QVector<BenchmarkSummaryRecord> out;
    if (!requireDocType(doc, QStringLiteral("benchmark_metadata"), error))
        return out;
    const QJsonObject &p = doc.payload;
    BenchmarkSummaryRecord r;
    r.id = p.value(QStringLiteral("id")).toString();
    r.observationId = doc.documentId;
    r.documentSha256 = doc.canonicalSha256;
    r.domain = doc.observationDomain;
    r.synthetic = doc.synthetic;
    r.name = p.value(QStringLiteral("name")).toString();
    r.toolName = p.value(QStringLiteral("tool")).toObject().value(QStringLiteral("name")).toString();
    r.toolVersion = p.value(QStringLiteral("tool")).toObject().value(QStringLiteral("version")).toString();
    r.startedAt = p.value(QStringLiteral("startedAt")).toString();
    r.endedAt = p.value(QStringLiteral("endedAt")).toString();
    r.metrics = p.value(QStringLiteral("metrics")).toArray();
    r.windows = p.value(QStringLiteral("windows")).toArray();
    r.windowCount = r.windows.size();
    double samples = 0;
    for (const QJsonValue &w : r.windows)
        samples += w.toObject().value(QStringLiteral("sampleCount")).toDouble();
    r.sampleCount = static_cast<int>(std::min(samples, 1e9));
    r.payload = p;
    r.provenance = QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}, {QStringLiteral("producer"), doc.producerName}, {QStringLiteral("synthetic"), doc.provenance.synthetic}};
    out.append(r);
    return out;
}

QVector<FirmwareRevisionObservation> firmwareRevisionsFromExchange(const ExchangeDocument &doc, QString *error)
{
    QVector<FirmwareRevisionObservation> out;
    if (!requireDocType(doc, QStringLiteral("firmware_revision_observations"), error))
        return out;
    for (int i = 0; i < doc.payload.value(QStringLiteral("revisions")).toArray().size(); ++i) {
        const QJsonObject r = doc.payload.value(QStringLiteral("revisions")).toArray().at(i).toObject();
        FirmwareRevisionObservation o;
        o.id = r.value(QStringLiteral("id")).toString();
        if (o.id.isEmpty())
            o.id = doc.documentId + QStringLiteral("-") + QString::number(i);
        o.observationId = doc.documentId;
        o.documentSha256 = doc.canonicalSha256;
        o.domain = doc.observationDomain;
        o.synthetic = doc.synthetic;
        o.firmwareSha256 = r.value(QStringLiteral("firmwareSha256")).toString();
        o.firmwareRevision = r.value(QStringLiteral("firmwareRevision")).toString();
        o.versionLabel = r.value(QStringLiteral("versionLabel")).toString();
        o.observedAt = r.value(QStringLiteral("observedAt")).toString();
        o.note = r.value(QStringLiteral("note")).toString();
        o.provenance = QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}, {QStringLiteral("producer"), doc.producerName}, {QStringLiteral("synthetic"), doc.provenance.synthetic}};
        out.append(o);
    }
    return out;
}

QVector<EvidenceReferenceRecord> evidenceReferencesFromExchange(const ExchangeDocument &doc, QString *error)
{
    QVector<EvidenceReferenceRecord> out;
    if (!requireDocType(doc, QStringLiteral("evidence_references"), error))
        return out;
    for (const QJsonValue &v : doc.payload.value(QStringLiteral("references")).toArray()) {
        const QJsonObject r = v.toObject();
        EvidenceReferenceRecord e;
        e.id = r.value(QStringLiteral("id")).toString();
        e.kind = r.value(QStringLiteral("kind")).toString();
        e.domain = r.value(QStringLiteral("domain")).toString();
        e.sha256 = r.value(QStringLiteral("sha256")).toString();
        e.description = r.value(QStringLiteral("description")).toString();
        e.availability = r.value(QStringLiteral("availability")).toString();
        for (const QJsonValue &rel : r.value(QStringLiteral("relatedIds")).toArray())
            e.relatedIds.append(rel.toString());
        e.metadata = r;
        out.append(e);
    }
    return out;
}

QJsonObject hardwareObservationToJson(const HardwareObservation &o)
{
    return QJsonObject{
        {QStringLiteral("ok"), o.ok},
        {QStringLiteral("error"), o.error},
        {QStringLiteral("id"), o.id},
        {QStringLiteral("documentType"), o.documentType},
        {QStringLiteral("schema"), o.schema},
        {QStringLiteral("documentSha256"), o.documentSha256},
        {QStringLiteral("observationDomain"), o.observationDomain},
        {QStringLiteral("domainDescription"), observationDomainDescription(o.observationDomain)},
        {QStringLiteral("observedAt"), o.observedAt},
        {QStringLiteral("synthetic"), o.synthetic},
        {QStringLiteral("provenance"), QJsonObject{{QStringLiteral("sourceId"), o.provenance.sourceId}, {QStringLiteral("sourceKind"), o.provenance.sourceKind}, {QStringLiteral("producer"), o.provenance.producer}, {QStringLiteral("producerVersion"), o.provenance.producerVersion}, {QStringLiteral("collectionMethod"), o.provenance.collectionMethod}, {QStringLiteral("createdAt"), o.provenance.createdAt}, {QStringLiteral("notes"), o.provenance.notes}, {QStringLiteral("synthetic"), o.provenance.synthetic}}},
        {QStringLiteral("identity"), o.identity},
        {QStringLiteral("inventory"), o.inventory},
        {QStringLiteral("cpu"), o.cpu},
        {QStringLiteral("memory"), o.memory},
        {QStringLiteral("powerThermal"), o.powerThermal},
        {QStringLiteral("telemetryContext"), o.telemetryContext},
        {QStringLiteral("pciDevices"), o.pciDevices},
        {QStringLiteral("acpiTables"), o.acpiTables},
        {QStringLiteral("smbiosStructures"), o.smbiosStructures},
        {QStringLiteral("firmwareRevisions"), o.firmwareRevisions},
        {QStringLiteral("missingFields"), QJsonArray::fromStringList(o.missingFields)},
        {QStringLiteral("inferredFields"), QJsonArray::fromStringList(o.inferredFields)},
        {QStringLiteral("conflictingFields"), QJsonArray::fromStringList(o.conflictingFields)},
        {QStringLiteral("redactedFields"), QJsonArray::fromStringList(o.redactedFields)},
        {QStringLiteral("evidenceRefs"), QJsonArray::fromStringList(o.evidenceRefs)},
        {QStringLiteral("redaction"), o.redaction},
        {QStringLiteral("payload"), o.payload},
    };
}

QJsonObject telemetryWindowToJson(const TelemetryWindowRecord &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("observationId"), r.observationId}, {QStringLiteral("documentSha256"), r.documentSha256}, {QStringLiteral("observationDomain"), r.domain}, {QStringLiteral("synthetic"), r.synthetic}, {QStringLiteral("startedAt"), r.startedAt}, {QStringLiteral("endedAt"), r.endedAt}, {QStringLiteral("durationMs"), static_cast<double>(r.durationMs)}, {QStringLiteral("sampleCount"), r.sampleCount}, {QStringLiteral("missingSamples"), r.missingSamples}, {QStringLiteral("coveragePercent"), r.coveragePercent}, {QStringLiteral("aggregation"), r.aggregation}, {QStringLiteral("units"), QJsonArray::fromStringList(r.units)}, {QStringLiteral("metrics"), r.metrics}, {QStringLiteral("provenance"), r.provenance}};
}

QJsonObject incidentSummaryToJson(const IncidentSummaryRecord &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("observationId"), r.observationId}, {QStringLiteral("documentSha256"), r.documentSha256}, {QStringLiteral("observationDomain"), r.domain}, {QStringLiteral("synthetic"), r.synthetic}, {QStringLiteral("title"), r.title}, {QStringLiteral("severity"), r.severity}, {QStringLiteral("status"), r.status}, {QStringLiteral("startedAt"), r.startedAt}, {QStringLiteral("endedAt"), r.endedAt}, {QStringLiteral("firmwareSha256"), r.firmwareSha256}, {QStringLiteral("firmwareRevision"), r.firmwareRevision}, {QStringLiteral("summary"), r.summary}, {QStringLiteral("evidenceRefs"), QJsonArray::fromStringList(r.evidenceRefs)}, {QStringLiteral("affectedComponents"), QJsonArray::fromStringList(r.affectedComponents)}, {QStringLiteral("provenance"), r.provenance}};
}

QJsonObject benchmarkSummaryToJson(const BenchmarkSummaryRecord &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("observationId"), r.observationId}, {QStringLiteral("documentSha256"), r.documentSha256}, {QStringLiteral("observationDomain"), r.domain}, {QStringLiteral("synthetic"), r.synthetic}, {QStringLiteral("name"), r.name}, {QStringLiteral("toolName"), r.toolName}, {QStringLiteral("toolVersion"), r.toolVersion}, {QStringLiteral("startedAt"), r.startedAt}, {QStringLiteral("endedAt"), r.endedAt}, {QStringLiteral("windowCount"), r.windowCount}, {QStringLiteral("sampleCount"), r.sampleCount}, {QStringLiteral("metrics"), r.metrics}, {QStringLiteral("windows"), r.windows}, {QStringLiteral("provenance"), r.provenance}};
}

QJsonObject firmwareRevisionObservationToJson(const FirmwareRevisionObservation &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("observationId"), r.observationId}, {QStringLiteral("documentSha256"), r.documentSha256}, {QStringLiteral("observationDomain"), r.domain}, {QStringLiteral("synthetic"), r.synthetic}, {QStringLiteral("firmwareSha256"), r.firmwareSha256}, {QStringLiteral("firmwareRevision"), r.firmwareRevision}, {QStringLiteral("versionLabel"), r.versionLabel}, {QStringLiteral("observedAt"), r.observedAt}, {QStringLiteral("note"), r.note}, {QStringLiteral("provenance"), r.provenance}};
}

QJsonObject evidenceReferenceToJson(const EvidenceReferenceRecord &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("kind"), r.kind}, {QStringLiteral("observationDomain"), r.domain}, {QStringLiteral("sha256"), r.sha256}, {QStringLiteral("description"), r.description}, {QStringLiteral("availability"), r.availability}, {QStringLiteral("relatedIds"), QJsonArray::fromStringList(r.relatedIds)}, {QStringLiteral("metadata"), r.metadata}};
}

namespace {
bool canonicalAppend(QByteArray &out, const QJsonValue &v, int depth, QString *error)
{
    if (depth > kMaxJsonDepth) {
        if (error)
            *error = trExchange("JSON nesting exceeds canonical serialization limit.");
        return false;
    }
    if (v.isUndefined() || v.isNull()) {
        out += "null";
        return true;
    }
    if (v.isBool()) {
        out += v.toBool() ? "true" : "false";
        return true;
    }
    if (v.isDouble()) {
        const double d = v.toDouble();
        if (!std::isfinite(d)) {
            if (error)
                *error = trExchange("Non-finite number cannot be canonicalized.");
            return false;
        }
        // Use Qt's deterministic shortest round-trip JSON number serialization.
        const QByteArray arr = QJsonDocument(QJsonArray{d}).toJson(QJsonDocument::Compact);
        if (arr.size() < 3) {
            if (error)
                *error = trExchange("Failed to serialize JSON number.");
            return false;
        }
        out += arr.mid(1, arr.size() - 2);
        return true;
    }
    if (v.isString()) {
        const QByteArray arr = QJsonDocument(QJsonArray{v}).toJson(QJsonDocument::Compact);
        if (arr.size() < 3) {
            if (error)
                *error = trExchange("Failed to serialize JSON string.");
            return false;
        }
        out += arr.mid(1, arr.size() - 2);
        return true;
    }
    if (v.isArray()) {
        out += '[';
        const QJsonArray a = v.toArray();
        for (int i = 0; i < a.size(); ++i) {
            if (i)
                out += ',';
            if (!canonicalAppend(out, a.at(i), depth + 1, error))
                return false;
        }
        out += ']';
        return true;
    }
    if (v.isObject()) {
        out += '{';
        const QJsonObject o = v.toObject();
        QStringList keys = o.keys();
        keys.sort(Qt::CaseSensitive);
        for (int i = 0; i < keys.size(); ++i) {
            if (i)
                out += ',';
            const QByteArray keyArr = QJsonDocument(QJsonArray{keys.at(i)}).toJson(QJsonDocument::Compact);
            out += keyArr.mid(1, keyArr.size() - 2);
            out += ':';
            if (!canonicalAppend(out, o.value(keys.at(i)), depth + 1, error))
                return false;
        }
        out += '}';
        return true;
    }
    if (error)
        *error = trExchange("Unsupported JSON value during canonicalization.");
    return false;
}
} // namespace

QByteArray canonicalJson(const QJsonValue &value, QString *error)
{
    QByteArray out;
    if (!canonicalAppend(out, value, 0, error))
        return {};
    if (error)
        error->clear();
    return out;
}

QByteArray canonicalExchangeJson(const QByteArray &jsonBytes, QString *error)
{
    const ExchangeCanonicalResult result = canonicalizeExchangeJson(jsonBytes);
    if (!result.ok) {
        if (error)
            *error = result.error;
        return {};
    }
    if (error)
        error->clear();
    return result.bytes;
}

} // namespace fs
