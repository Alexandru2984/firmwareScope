#include "forensics/PlatformForensics.h"

#include "forensics/InteropExchange.h"
#include "lab/LabCommon.h"
#include "lab/LabEvidence.h"
#include "lab/LabVirtualMachine.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trPlatform(const char *text)
{
    return QCoreApplication::translate("PlatformForensics", text);
}

QString cleanValue(const QJsonValue &v)
{
    if (v.isString())
        return v.toString().trimmed();
    if (v.isDouble())
        return QString::number(v.toDouble());
    return {};
}

QStringList stringListFromArray(const QJsonArray &arr, int maxItems = 512)
{
    QStringList out;
    for (const QJsonValue &v : arr) {
        if (out.size() >= maxItems)
            break;
        QString s;
        if (v.isString())
            s = v.toString();
        else if (v.isObject()) {
            const QJsonObject o = v.toObject();
            s = o.value(QStringLiteral("id")).toString();
            if (s.isEmpty()) {
                const QString vend = o.value(QStringLiteral("vendorId")).toString();
                const QString dev = o.value(QStringLiteral("deviceId")).toString();
                if (!vend.isEmpty() || !dev.isEmpty())
                    s = (vend.isEmpty() ? QStringLiteral("????") : vend) + QLatin1Char(':') + (dev.isEmpty() ? QStringLiteral("????") : dev);
            }
            if (s.isEmpty())
                s = o.value(QStringLiteral("signature")).toString();
            if (s.isEmpty() && o.contains(QStringLiteral("type")))
                s = QString::number(o.value(QStringLiteral("type")).toInt());
            if (s.isEmpty())
                s = o.value(QStringLiteral("typeName")).toString();
        } else if (v.isDouble())
            s = QString::number(v.toInt());
        s = s.trimmed().left(128);
        if (!s.isEmpty() && !out.contains(s))
            out.append(s);
    }
    return out;
}

QStringList jsonStringList(const QJsonObject &o, const QString &key)
{
    QStringList out;
    for (const QJsonValue &v : o.value(key).toArray())
        if (v.isString())
            out.append(v.toString());
    return out;
}

QString normalized(const QString &s)
{
    QString t = s.trimmed().toLower();
    t.replace(QRegularExpression(QStringLiteral("\\s+")), QStringLiteral(" "));
    return t;
}

bool isRedacted(const QString &s)
{
    return s.contains(QStringLiteral("[redacted"), Qt::CaseInsensitive) || s.startsWith(QStringLiteral("REDACTED"), Qt::CaseInsensitive);
}

QJsonValue valueOrNull(const QString &s)
{
    return s.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(s);
}

QStringList sortedUnique(QStringList list)
{
    list.removeDuplicates();
    list.sort(Qt::CaseSensitive);
    return list;
}

QString domainRelation(const PlatformSnapshot &a, const PlatformSnapshot &b)
{
    const bool ap = isPhysicalObservationDomain(a.observationDomain);
    const bool bp = isPhysicalObservationDomain(b.observationDomain);
    const bool av = isVirtualObservationDomain(a.observationDomain);
    const bool bv = isVirtualObservationDomain(b.observationDomain);
    if ((ap && bv) || (av && bp))
        return QStringLiteral("physical_vs_virtual");
    if (a.observationDomain == b.observationDomain)
        return QStringLiteral("same_domain");
    if (isSyntheticDomain(a.observationDomain) || isSyntheticDomain(b.observationDomain))
        return QStringLiteral("synthetic_mixed");
    return QStringLiteral("different_domain");
}

bool crossPhysicalVirtual(const PlatformSnapshot &a, const PlatformSnapshot &b)
{
    return domainRelation(a, b) == QStringLiteral("physical_vs_virtual");
}

QStringList presentScalarFields(const PlatformSnapshot &s)
{
    QStringList out;
    const QVector<QPair<QString, QString>> vals = {
        {QStringLiteral("firmwareSha256"), s.firmwareSha256},
        {QStringLiteral("manufacturer"), s.manufacturer},
        {QStringLiteral("productName"), s.productName},
        {QStringLiteral("boardProduct"), s.boardProduct},
        {QStringLiteral("boardVersion"), s.boardVersion},
        {QStringLiteral("firmwareVendor"), s.firmwareVendor},
        {QStringLiteral("firmwareVersion"), s.firmwareVersion},
        {QStringLiteral("firmwareRevision"), s.firmwareRevision},
        {QStringLiteral("systemSerial"), s.systemSerial},
        {QStringLiteral("systemUuid"), s.systemUuid},
        {QStringLiteral("cpuArchitecture"), s.cpuArchitecture},
        {QStringLiteral("cpuModel"), s.cpuModel},
    };
    for (const auto &p : vals)
        if (!p.second.isEmpty())
            out.append(p.first);
    return out;
}

struct FieldAccessor {
    QJsonValue left;
    QString leftText;
    QJsonValue right;
    QString rightText;
    bool leftPresent = false;
    bool rightPresent = false;
    bool setField = false;
};

QStringList listField(const PlatformSnapshot &s, const QString &field, bool *present)
{
    QStringList l;
    if (field == QStringLiteral("pciDeviceIds"))
        l = sortedUnique(s.pciDeviceIds);
    else if (field == QStringLiteral("acpiTableSignatures"))
        l = sortedUnique(s.acpiTableSignatures);
    else if (field == QStringLiteral("smbiosStructureTypes"))
        l = sortedUnique(s.smbiosStructureTypes);
    else if (field == QStringLiteral("firmwareRevisionLabels"))
        l = sortedUnique(s.firmwareRevisionLabels);
    *present = !l.isEmpty();
    return l;
}

QString scalarField(const PlatformSnapshot &s, const QString &field)
{
    if (field == QStringLiteral("firmwareSha256"))
        return s.firmwareSha256;
    if (field == QStringLiteral("firmwareFormat"))
        return s.firmwareFormat;
    if (field == QStringLiteral("manufacturer"))
        return s.manufacturer;
    if (field == QStringLiteral("productName"))
        return s.productName;
    if (field == QStringLiteral("boardManufacturer"))
        return s.boardManufacturer;
    if (field == QStringLiteral("boardProduct"))
        return s.boardProduct;
    if (field == QStringLiteral("boardVersion"))
        return s.boardVersion;
    if (field == QStringLiteral("firmwareVendor"))
        return s.firmwareVendor;
    if (field == QStringLiteral("firmwareVersion"))
        return s.firmwareVersion;
    if (field == QStringLiteral("firmwareRevision"))
        return s.firmwareRevision;
    if (field == QStringLiteral("systemSerial"))
        return s.systemSerial;
    if (field == QStringLiteral("systemUuid"))
        return s.systemUuid;
    if (field == QStringLiteral("hostname"))
        return s.hostname;
    if (field == QStringLiteral("cpuArchitecture"))
        return s.cpuArchitecture;
    if (field == QStringLiteral("cpuModel"))
        return s.cpuModel;
    return {};
}

bool isSetField(const QString &f)
{
    return f == QStringLiteral("pciDeviceIds") || f == QStringLiteral("acpiTableSignatures") || f == QStringLiteral("smbiosStructureTypes") || f == QStringLiteral("firmwareRevisionLabels");
}

bool isDomainSensitiveField(const QString &f)
{
    return f == QStringLiteral("pciDeviceIds") || f == QStringLiteral("acpiTableSignatures") || f == QStringLiteral("smbiosStructureTypes") || f == QStringLiteral("cpuModel") || f == QStringLiteral("cpuArchitecture") || f == QStringLiteral("memoryTotalMiB");
}

const QStringList &standardFields()
{
    static const QStringList fields = {
        QStringLiteral("firmwareSha256"), QStringLiteral("firmwareFormat"), QStringLiteral("manufacturer"), QStringLiteral("productName"),
        QStringLiteral("boardManufacturer"), QStringLiteral("boardProduct"), QStringLiteral("boardVersion"), QStringLiteral("firmwareVendor"),
        QStringLiteral("firmwareVersion"), QStringLiteral("firmwareRevision"), QStringLiteral("cpuArchitecture"), QStringLiteral("cpuModel"),
        QStringLiteral("cpuLogicalCount"), QStringLiteral("memoryTotalMiB"), QStringLiteral("pciDeviceIds"), QStringLiteral("acpiTableSignatures"),
        QStringLiteral("smbiosStructureTypes"), QStringLiteral("firmwareRevisionLabels"), QStringLiteral("systemSerial"), QStringLiteral("systemUuid"),
        QStringLiteral("hostname"), QStringLiteral("powerThermal"), QStringLiteral("telemetrySummary")};
    return fields;
}

QJsonValue jsonValueForScalar(const QString &s)
{
    return s.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(s);
}

} // namespace

QStringList platformComparableFields()
{
    return standardFields();
}

PlatformSnapshot platformSnapshotFromHardwareObservation(const HardwareObservation &obs)
{
    PlatformSnapshot s;
    s.snapshotId = obs.id;
    s.sourceLabel = obs.id;
    s.observationDomain = obs.observationDomain;
    s.sourceKind = obs.provenance.sourceKind;
    s.documentSha256 = obs.documentSha256;
    s.observedAt = obs.observedAt;
    s.synthetic = obs.synthetic;
    s.provenance = QJsonObject{{QStringLiteral("sourceId"), obs.provenance.sourceId}, {QStringLiteral("sourceKind"), obs.provenance.sourceKind}, {QStringLiteral("producer"), obs.provenance.producer}, {QStringLiteral("producerVersion"), obs.provenance.producerVersion}, {QStringLiteral("collectionMethod"), obs.provenance.collectionMethod}, {QStringLiteral("createdAt"), obs.provenance.createdAt}, {QStringLiteral("synthetic"), obs.provenance.synthetic}};
    const QJsonObject &id = obs.identity;
    s.manufacturer = id.value(QStringLiteral("manufacturer")).toString();
    s.productName = id.value(QStringLiteral("productName")).toString();
    s.boardManufacturer = id.value(QStringLiteral("boardManufacturer")).toString();
    s.boardProduct = id.value(QStringLiteral("boardProduct")).toString();
    s.boardVersion = id.value(QStringLiteral("boardVersion")).toString();
    s.firmwareVendor = id.value(QStringLiteral("firmwareVendor")).toString();
    s.firmwareVersion = id.value(QStringLiteral("firmwareVersion")).toString();
    s.firmwareRevision = id.value(QStringLiteral("firmwareRevision")).toString();
    s.systemSerial = id.value(QStringLiteral("systemSerial")).toString();
    s.systemUuid = id.value(QStringLiteral("systemUuid")).toString();
    s.hostname = id.value(QStringLiteral("hostname")).toString();
    s.firmwareSha256 = obs.payload.value(QStringLiteral("firmwareSha256")).toString();
    s.cpuArchitecture = obs.cpu.value(QStringLiteral("architecture")).toString();
    s.cpuModel = obs.cpu.value(QStringLiteral("model")).toString();
    if (obs.cpu.value(QStringLiteral("logicalCount")).isDouble())
        s.cpuLogicalCount = obs.cpu.value(QStringLiteral("logicalCount")).toInt();
    if (obs.memory.value(QStringLiteral("totalMiB")).isDouble()) {
        s.hasMemory = true;
        s.memoryTotalMiB = obs.memory.value(QStringLiteral("totalMiB")).toDouble();
    }
    s.pciDeviceIds = stringListFromArray(obs.pciDevices);
    for (const QJsonValue &v : obs.acpiTables) {
        const QString sig = v.toObject().value(QStringLiteral("signature")).toString();
        if (!sig.isEmpty() && !s.acpiTableSignatures.contains(sig))
            s.acpiTableSignatures.append(sig);
    }
    for (const QJsonValue &v : obs.smbiosStructures) {
        const QJsonObject o = v.toObject();
        QString name = o.value(QStringLiteral("typeName")).toString();
        if (name.isEmpty() && o.contains(QStringLiteral("type")))
            name = QStringLiteral("type:") + QString::number(o.value(QStringLiteral("type")).toInt());
        if (!name.isEmpty() && !s.smbiosStructureTypes.contains(name))
            s.smbiosStructureTypes.append(name);
    }
    for (const QJsonValue &v : obs.firmwareRevisions) {
        const QJsonObject r = v.toObject();
        QString label = r.value(QStringLiteral("firmwareRevision")).toString();
        if (label.isEmpty())
            label = r.value(QStringLiteral("versionLabel")).toString();
        if (!label.isEmpty() && !s.firmwareRevisionLabels.contains(label))
            s.firmwareRevisionLabels.append(label);
    }
    s.telemetrySummary = obs.telemetryContext;
    s.powerThermal = obs.powerThermal;
    s.missingFields = obs.missingFields;
    s.inferredFields = obs.inferredFields;
    s.conflictingFields = obs.conflictingFields;
    s.redactedFields = obs.redactedFields;
    s.metadata = QJsonObject{{QStringLiteral("documentType"), obs.documentType}, {QStringLiteral("inventory"), obs.inventory}, {QStringLiteral("redaction"), obs.redaction}};
    return s;
}

PlatformSnapshot platformSnapshotFromLabExperiment(const LabExperimentResult &result, const LabStaticObservations *staticObs)
{
    PlatformSnapshot s;
    s.snapshotId = QStringLiteral("experiment:") + result.experimentId;
    s.sourceLabel = result.experimentId;
    s.observationDomain = QStringLiteral("virtual_runtime_observation");
    s.sourceKind = QStringLiteral("lab_experiment");
    s.observedAt = result.finishedAt;
    s.firmwareSha256 = result.firmwareCodeSha256;
    s.provenance = QJsonObject{{QStringLiteral("experimentId"), result.experimentId}, {QStringLiteral("qemuVersion"), result.qemuVersion}, {QStringLiteral("firmwareTrustClass"), result.effectiveConfig.value(QStringLiteral("firmwareCodeTrustClass"))}, {QStringLiteral("sourceKind"), QStringLiteral("lab_experiment")}, {QStringLiteral("synthetic"), false}};
    if (staticObs) {
        s.firmwareFormat = staticObs->formatKey;
        s.firmwareParserVersion = staticObs->parserVersion;
        for (const LabAcpiObservation &a : staticObs->acpiTables)
            if (!a.signature.isEmpty() && !s.acpiTableSignatures.contains(a.signature))
                s.acpiTableSignatures.append(a.signature);
    }
    const QJsonObject cfg = result.effectiveConfig;
    s.cpuModel = cfg.value(QStringLiteral("cpuModel")).toString();
    if (cfg.value(QStringLiteral("cpuCount")).isDouble())
        s.cpuLogicalCount = cfg.value(QStringLiteral("cpuCount")).toInt();
    if (cfg.value(QStringLiteral("memoryMiB")).isDouble()) {
        s.hasMemory = true;
        s.memoryTotalMiB = cfg.value(QStringLiteral("memoryMiB")).toDouble();
    }
    QString machine = cfg.value(QStringLiteral("machine")).toString();
    s.metadata = QJsonObject{{QStringLiteral("virtualConfiguration"), cfg}, {QStringLiteral("experimentId"), result.experimentId}, {QStringLiteral("experimentState"), result.state}, {QStringLiteral("entryMode"), result.entryMode}, {QStringLiteral("applicationSha256"), result.applicationSha256}, {QStringLiteral("machine"), machine}};
    for (const LabAcpiObservation &a : result.trace.acpiTables)
        if (!a.signature.isEmpty() && !s.acpiTableSignatures.contains(a.signature))
            s.acpiTableSignatures.append(a.signature);
    for (const LabSmbiosStructure &st : result.trace.smbios.structures) {
        const QString name = st.typeName.isEmpty() ? QStringLiteral("SMBIOS type %1").arg(st.type) : st.typeName;
        if (!s.smbiosStructureTypes.contains(name))
            s.smbiosStructureTypes.append(name);
        if (st.type == 1 && st.strings.size() >= 2 && s.manufacturer.isEmpty() && s.productName.isEmpty()) {
            s.manufacturer = st.strings.at(0);
            s.productName = st.strings.at(1);
        } else if (st.type == 2 && st.strings.size() >= 2 && s.boardManufacturer.isEmpty()) {
            s.boardManufacturer = st.strings.at(0);
            s.boardProduct = st.strings.at(1);
        } else if (st.type == 0 && st.strings.size() >= 2 && s.firmwareVendor.isEmpty()) {
            s.firmwareVendor = st.strings.at(0);
            s.firmwareVersion = st.strings.at(1);
        }
    }
    s.powerThermal = QJsonObject{};
    s.telemetrySummary = QJsonObject{};
    s.missingFields = {QStringLiteral("systemSerial"), QStringLiteral("systemUuid"), QStringLiteral("hostname")};
    return s;
}

PlatformSnapshot platformSnapshotFromStaticFirmware(const LabStaticObservations &staticObs, const CorpusFirmwareRecord *record)
{
    PlatformSnapshot s;
    s.snapshotId = QStringLiteral("static:") + staticObs.firmwareSha256.left(16);
    s.sourceLabel = staticObs.firmwarePath;
    s.observationDomain = QStringLiteral("static_artifact");
    s.sourceKind = QStringLiteral("static_parser");
    s.documentSha256 = staticObs.firmwareSha256;
    s.firmwareSha256 = staticObs.firmwareSha256;
    s.firmwareFormat = staticObs.formatKey;
    s.firmwareParserVersion = staticObs.parserVersion;
    s.observedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    s.provenance = QJsonObject{{QStringLiteral("parserVersion"), staticObs.parserVersion}, {QStringLiteral("acpiBackend"), staticObs.acpiBackend}, {QStringLiteral("sourceKind"), QStringLiteral("static_parser")}};
    for (const LabAcpiObservation &a : staticObs.acpiTables)
        if (!a.signature.isEmpty() && !s.acpiTableSignatures.contains(a.signature))
            s.acpiTableSignatures.append(a.signature);
    s.metadata = QJsonObject{{QStringLiteral("nodeCount"), staticObs.nodeCount}, {QStringLiteral("firmwareVolumeCount"), staticObs.firmwareVolumeCount}, {QStringLiteral("truncated"), staticObs.truncated}};
    if (record) {
        s.sourceLabel = record->label.isEmpty() ? record->sourceFilename : record->label;
        s.manufacturer = record->manufacturer;
        s.productName = record->deviceModel;
        s.boardProduct = record->deviceFamily;
        s.boardVersion = record->hardwareRevision;
        s.firmwareRevision = record->versionLabel;
        if (!record->versionLabel.isEmpty())
            s.firmwareRevisionLabels.append(record->versionLabel);
        if (!record->architecture.isEmpty())
            s.cpuArchitecture = record->architecture;
        s.metadata.insert(QStringLiteral("corpusMetadataIsUserRecorded"), true);
        s.observedAt = record->indexedAt.isEmpty() ? staticObs.firmwareSha256 : record->indexedAt;
    }
    return s;
}

PlatformSnapshot platformSnapshotFromCorpusRecord(const CorpusFirmwareRecord &record)
{
    PlatformSnapshot s;
    s.snapshotId = QStringLiteral("corpus:") + record.sha256.left(16);
    s.sourceLabel = record.label.isEmpty() ? record.sourceFilename : record.label;
    s.observationDomain = QStringLiteral("static_artifact");
    s.sourceKind = QStringLiteral("corpus_metadata");
    s.documentSha256 = record.sha256;
    s.firmwareSha256 = record.sha256;
    s.firmwareFormat = record.formatKey;
    s.firmwareParserVersion = record.parserVersion;
    s.observedAt = record.indexedAt.isEmpty() ? record.importedAt : record.indexedAt;
    s.synthetic = false;
    s.manufacturer = record.manufacturer;
    s.productName = record.deviceModel;
    s.boardProduct = record.deviceFamily;
    s.boardVersion = record.hardwareRevision;
    s.firmwareRevision = record.versionLabel;
    if (!record.versionLabel.isEmpty())
        s.firmwareRevisionLabels.append(record.versionLabel);
    s.cpuArchitecture = record.architecture;
    s.provenance = QJsonObject{{QStringLiteral("sourceKind"), QStringLiteral("corpus_metadata")}, {QStringLiteral("importedAt"), record.importedAt}, {QStringLiteral("indexedAt"), record.indexedAt}, {QStringLiteral("provenance"), record.provenance}};
    s.metadata = QJsonObject{{QStringLiteral("collection"), record.collection}, {QStringLiteral("operatingSystem"), record.operatingSystem}, {QStringLiteral("analysisState"), record.analysisState}, {QStringLiteral("truncated"), record.truncated}, {QStringLiteral("metadataSource"), QStringLiteral("user_recorded_corpus_metadata")}};
    return s;
}

PlatformSnapshot platformSnapshotFromExchange(const ExchangeDocument &doc, QString *error)
{
    PlatformSnapshot s;
    if (!doc.ok) {
        if (error)
            *error = doc.error.isEmpty() ? trPlatform("Exchange document is invalid.") : doc.error;
        return s;
    }
    if (doc.documentType == QStringLiteral("platform_inventory")) {
        const HardwareObservation obs = hardwareObservationFromExchange(doc, error);
        return obs.ok ? platformSnapshotFromHardwareObservation(obs) : PlatformSnapshot{};
    }
    if (doc.documentType == QStringLiteral("firmware_identity")) {
        PlatformSnapshot f;
        f.snapshotId = QStringLiteral("firmware:") + doc.documentId;
        f.sourceLabel = doc.documentId;
        f.observationDomain = doc.observationDomain;
        f.sourceKind = doc.provenance.sourceKind;
        f.documentSha256 = doc.canonicalSha256;
        f.firmwareSha256 = doc.payload.value(QStringLiteral("firmwareSha256")).toString();
        f.firmwareFormat = doc.payload.value(QStringLiteral("formatKey")).toString();
        f.firmwareParserVersion = doc.payload.value(QStringLiteral("parserVersion")).toString();
        f.firmwareRevision = doc.payload.value(QStringLiteral("versionLabel")).toString();
        f.manufacturer = doc.payload.value(QStringLiteral("manufacturer")).toString();
        f.productName = doc.payload.value(QStringLiteral("productName")).toString();
        f.boardProduct = doc.payload.value(QStringLiteral("boardProduct")).toString();
        if (!f.firmwareRevision.isEmpty())
            f.firmwareRevisionLabels.append(f.firmwareRevision);
        f.provenance = QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}, {QStringLiteral("synthetic"), doc.provenance.synthetic}};
        f.synthetic = doc.synthetic;
        if (error)
            error->clear();
        return f;
    }
    if (doc.documentType == QStringLiteral("virtual_laboratory_observation")) {
        PlatformSnapshot v;
        v.snapshotId = QStringLiteral("experiment:") + doc.payload.value(QStringLiteral("experimentId")).toString();
        v.sourceLabel = doc.documentId;
        v.observationDomain = doc.observationDomain;
        v.sourceKind = doc.provenance.sourceKind;
        v.documentSha256 = doc.canonicalSha256;
        v.synthetic = doc.synthetic;
        v.firmwareSha256 = doc.payload.value(QStringLiteral("firmwareCodeSha256")).toString();
        v.observedAt = doc.createdAt;
        const QJsonObject cfg = doc.payload.value(QStringLiteral("effectiveConfig")).toObject();
        v.cpuModel = cfg.value(QStringLiteral("cpuModel")).toString();
        if (cfg.value(QStringLiteral("cpuCount")).isDouble())
            v.cpuLogicalCount = cfg.value(QStringLiteral("cpuCount")).toInt();
        if (cfg.value(QStringLiteral("memoryMiB")).isDouble()) {
            v.hasMemory = true;
            v.memoryTotalMiB = cfg.value(QStringLiteral("memoryMiB")).toDouble();
        }
        v.metadata = QJsonObject{{QStringLiteral("virtualConfiguration"), cfg}, {QStringLiteral("experimentState"), doc.payload.value(QStringLiteral("state"))}};
        for (const QJsonValue &a : doc.payload.value(QStringLiteral("acpiTables")).toArray())
            if (a.toObject().value(QStringLiteral("signature")).isString())
                v.acpiTableSignatures.append(a.toObject().value(QStringLiteral("signature")).toString());
        const QJsonObject smbios = doc.payload.value(QStringLiteral("smbios")).toObject();
        for (const QJsonValue &stv : smbios.value(QStringLiteral("structures")).toArray()) {
            const QJsonObject st = stv.toObject();
            const QString name = st.value(QStringLiteral("typeName")).toString();
            if (!name.isEmpty())
                v.smbiosStructureTypes.append(name);
            if (st.value(QStringLiteral("type")).toInt() == 1 && st.value(QStringLiteral("strings")).toArray().size() >= 2) {
                const QJsonArray strs = st.value(QStringLiteral("strings")).toArray();
                if (v.manufacturer.isEmpty() && v.productName.isEmpty()) {
                    v.manufacturer = strs.at(0).toString();
                    v.productName = strs.at(1).toString();
                }
            }
        }
        v.provenance = QJsonObject{{QStringLiteral("sourceId"), doc.provenance.sourceId}, {QStringLiteral("sourceKind"), doc.provenance.sourceKind}, {QStringLiteral("synthetic"), doc.provenance.synthetic}};
        if (error)
            error->clear();
        return v;
    }
    if (error)
        *error = trPlatform("Exchange document type '%1' cannot be projected to a platform snapshot.").arg(doc.documentType.left(64));
    return {};
}

QJsonObject platformSnapshotToJson(const PlatformSnapshot &s)
{
    auto arr = [](const QStringList &l) { return QJsonArray::fromStringList(l); };
    return QJsonObject{
        {QStringLiteral("snapshotId"), s.snapshotId},
        {QStringLiteral("sourceLabel"), s.sourceLabel},
        {QStringLiteral("observationDomain"), s.observationDomain},
        {QStringLiteral("domainDescription"), observationDomainDescription(s.observationDomain)},
        {QStringLiteral("sourceKind"), s.sourceKind},
        {QStringLiteral("documentSha256"), s.documentSha256},
        {QStringLiteral("observedAt"), s.observedAt},
        {QStringLiteral("synthetic"), s.synthetic},
        {QStringLiteral("provenance"), s.provenance},
        {QStringLiteral("firmwareSha256"), valueOrNull(s.firmwareSha256)},
        {QStringLiteral("firmwareFormat"), valueOrNull(s.firmwareFormat)},
        {QStringLiteral("firmwareParserVersion"), valueOrNull(s.firmwareParserVersion)},
        {QStringLiteral("firmwareRevision"), valueOrNull(s.firmwareRevision)},
        {QStringLiteral("firmwareVendor"), valueOrNull(s.firmwareVendor)},
        {QStringLiteral("firmwareVersion"), valueOrNull(s.firmwareVersion)},
        {QStringLiteral("manufacturer"), valueOrNull(s.manufacturer)},
        {QStringLiteral("productName"), valueOrNull(s.productName)},
        {QStringLiteral("boardManufacturer"), valueOrNull(s.boardManufacturer)},
        {QStringLiteral("boardProduct"), valueOrNull(s.boardProduct)},
        {QStringLiteral("boardVersion"), valueOrNull(s.boardVersion)},
        {QStringLiteral("systemSerial"), valueOrNull(s.systemSerial)},
        {QStringLiteral("systemUuid"), valueOrNull(s.systemUuid)},
        {QStringLiteral("hostname"), valueOrNull(s.hostname)},
        {QStringLiteral("cpuArchitecture"), valueOrNull(s.cpuArchitecture)},
        {QStringLiteral("cpuModel"), valueOrNull(s.cpuModel)},
        {QStringLiteral("cpuLogicalCount"), s.cpuLogicalCount > 0 ? QJsonValue(s.cpuLogicalCount) : QJsonValue(QJsonValue::Null)},
        {QStringLiteral("memoryTotalMiB"), s.hasMemory ? QJsonValue(s.memoryTotalMiB) : QJsonValue(QJsonValue::Null)},
        {QStringLiteral("pciDeviceIds"), arr(s.pciDeviceIds)},
        {QStringLiteral("acpiTableSignatures"), arr(s.acpiTableSignatures)},
        {QStringLiteral("smbiosStructureTypes"), arr(s.smbiosStructureTypes)},
        {QStringLiteral("firmwareRevisionLabels"), arr(s.firmwareRevisionLabels)},
        {QStringLiteral("telemetrySummary"), s.telemetrySummary},
        {QStringLiteral("powerThermal"), s.powerThermal},
        {QStringLiteral("metadata"), s.metadata},
        {QStringLiteral("missingFields"), arr(s.missingFields)},
        {QStringLiteral("inferredFields"), arr(s.inferredFields)},
        {QStringLiteral("conflictingFields"), arr(s.conflictingFields)},
        {QStringLiteral("redactedFields"), arr(s.redactedFields)},
    };
}

PlatformIdentityMatch resolvePlatformIdentityPair(const PlatformSnapshot &left, const PlatformSnapshot &right)
{
    PlatformIdentityMatch m;
    m.leftId = left.snapshotId;
    m.rightId = right.snapshotId;
    m.leftDomain = left.observationDomain;
    m.rightDomain = right.observationDomain;
    m.domainSeparated = crossPhysicalVirtual(left, right);
    const bool leftInternalConflict = !left.conflictingFields.isEmpty();
    const bool rightInternalConflict = !right.conflictingFields.isEmpty();
    const bool anyRedacted = !left.redactedFields.isEmpty() || !right.redactedFields.isEmpty();
    const QStringList strongFields = {QStringLiteral("manufacturer"), QStringLiteral("productName"), QStringLiteral("boardProduct"),
                                      QStringLiteral("boardVersion"), QStringLiteral("firmwareVendor"), QStringLiteral("firmwareVersion"),
                                      QStringLiteral("firmwareRevision"), QStringLiteral("systemSerial"), QStringLiteral("systemUuid"), QStringLiteral("hostname")};
    QStringList matched, mismatched, unavailable;
    const auto addEvidence = [&](const QString &txt) { if (m.evidence.size() < 64) m.evidence.append(txt); };
    if (!left.firmwareSha256.isEmpty() && !right.firmwareSha256.isEmpty()) {
        if (left.firmwareSha256 == right.firmwareSha256) {
            matched.append(QStringLiteral("firmwareSha256"));
            addEvidence(trPlatform("Firmware SHA-256 is identical (%1).").arg(left.firmwareSha256.left(16)));
        } else {
            mismatched.append(QStringLiteral("firmwareSha256"));
            addEvidence(trPlatform("Firmware SHA-256 differs (%1 vs %2).").arg(left.firmwareSha256.left(16), right.firmwareSha256.left(16)));
        }
    } else {
        unavailable.append(QStringLiteral("firmwareSha256"));
    }
    for (const QString &f : strongFields) {
        const QString a = scalarField(left, f);
        const QString b = scalarField(right, f);
        if (a.isEmpty() || b.isEmpty()) {
            unavailable.append(f);
            continue;
        }
        if (isRedacted(a) || isRedacted(b)) {
            unavailable.append(f);
            addEvidence(trPlatform("Field %1 is redacted in at least one source.").arg(f));
            continue;
        }
        if (normalized(a) == normalized(b)) {
            matched.append(f);
            addEvidence(trPlatform("Field %1 matches after whitespace/case normalization.").arg(f));
        } else {
            mismatched.append(f);
            addEvidence(trPlatform("Field %1 differs (%2 vs %3).").arg(f, a.left(80), b.left(80)));
        }
    }
    m.matchedFields = sortedUnique(matched);
    m.mismatchedFields = sortedUnique(mismatched);
    m.unavailableFields = sortedUnique(unavailable);
    const bool firmwareExact = m.matchedFields.contains(QStringLiteral("firmwareSha256"));
    const bool strongMatch = m.matchedFields.contains(QStringLiteral("systemSerial")) || m.matchedFields.contains(QStringLiteral("systemUuid"));
    const bool identityFieldMatch = m.matchedFields.contains(QStringLiteral("manufacturer")) && m.matchedFields.contains(QStringLiteral("productName"));
    if (leftInternalConflict || rightInternalConflict) {
        m.status = QStringLiteral("ambiguous");
        m.scope = QStringLiteral("platform_identity");
        m.explanation = trPlatform("At least one source reports internally conflicting identity fields; automatic identity resolution is ambiguous.");
    } else if (!m.mismatchedFields.isEmpty()) {
        m.status = QStringLiteral("conflicting");
        m.scope = firmwareExact && m.mismatchedFields.size() == 1 ? QStringLiteral("firmware_artifact_identity") : QStringLiteral("platform_identity");
        m.explanation = trPlatform("One or more identity fields conflict; matching labels or partial hashes are not treated as proof of platform identity.");
    } else if (firmwareExact && (strongMatch || identityFieldMatch || m.mismatchedFields.isEmpty())) {
        m.status = QStringLiteral("exact");
        m.scope = QStringLiteral("firmware_artifact_identity");
        m.explanation = trPlatform("Firmware SHA-256 content identity matches. This proves identical artifact bytes only; it does not prove identical physical hardware, board revision or runtime behavior.");
    } else if (strongMatch && identityFieldMatch) {
        m.status = QStringLiteral("exact");
        m.scope = QStringLiteral("platform_identity");
        m.explanation = trPlatform("Strong platform identifiers and manufacturer/product fields match after documented normalization; this is recorded-metadata identity, not physical verification.");
    } else if (m.matchedFields.size() >= 2) {
        m.status = QStringLiteral("partial");
        m.scope = QStringLiteral("platform_identity");
        m.explanation = trPlatform("Some identity fields match without conflicts but firmware or strong platform identifiers are unavailable or redacted; identity remains partial.");
    } else if (m.matchedFields.size() == 1) {
        m.status = QStringLiteral("partial");
        m.scope = m.matchedFields.contains(QStringLiteral("firmwareSha256")) ? QStringLiteral("firmware_artifact_identity") : QStringLiteral("platform_identity");
        m.explanation = trPlatform("Only one identity field matches; this supports a partial association only.");
    } else {
        m.status = QStringLiteral("unavailable");
        m.scope = QStringLiteral("unavailable");
        m.explanation = trPlatform("No shared identity field is available for comparison; no match is inferred from absent or redacted metadata.");
    }
    if (anyRedacted && m.status == QStringLiteral("partial"))
        m.explanation += QLatin1Char(' ') + trPlatform("Redacted fields were treated as unavailable, never fabricated.");
    if (m.domainSeparated)
        m.explanation += QLatin1Char(' ') + trPlatform("Sources belong to separated physical and virtual observation domains; identity conclusions cannot cross domains automatically.");
    return m;
}

QVector<PlatformIdentityMatch> resolvePlatformIdentities(const QVector<PlatformSnapshot> &snapshots, int maxPairs)
{
    QVector<PlatformIdentityMatch> out;
    const int limit = std::clamp(maxPairs, 1, 512);
    for (int i = 0; i < snapshots.size() && out.size() < limit; ++i)
        for (int j = i + 1; j < snapshots.size() && out.size() < limit; ++j)
            out.append(resolvePlatformIdentityPair(snapshots.at(i), snapshots.at(j)));
    return out;
}

QJsonObject platformIdentityMatchToJson(const PlatformIdentityMatch &m)
{
    return QJsonObject{
        {QStringLiteral("leftId"), m.leftId},
        {QStringLiteral("rightId"), m.rightId},
        {QStringLiteral("leftDomain"), m.leftDomain},
        {QStringLiteral("rightDomain"), m.rightDomain},
        {QStringLiteral("status"), m.status},
        {QStringLiteral("scope"), m.scope},
        {QStringLiteral("matchedFields"), QJsonArray::fromStringList(m.matchedFields)},
        {QStringLiteral("mismatchedFields"), QJsonArray::fromStringList(m.mismatchedFields)},
        {QStringLiteral("unavailableFields"), QJsonArray::fromStringList(m.unavailableFields)},
        {QStringLiteral("evidence"), QJsonArray::fromStringList(m.evidence)},
        {QStringLiteral("explanation"), m.explanation},
        {QStringLiteral("domainSeparated"), m.domainSeparated},
    };
}

PlatformDiscrepancyReport comparePlatformEvidence(const PlatformSnapshot &left, const PlatformSnapshot &right, const QVector<QString> &fields)
{
    PlatformDiscrepancyReport r;
    if (left.snapshotId.isEmpty() || right.snapshotId.isEmpty() || !isKnownObservationDomain(left.observationDomain) || !isKnownObservationDomain(right.observationDomain)) {
        r.error = trPlatform("Both platform snapshots require an identifier and a known observation domain.");
        return r;
    }
    r.left = left;
    r.right = right;
    r.identity = resolvePlatformIdentityPair(left, right);
    const bool separated = r.identity.domainSeparated;
    QVector<QString> fieldList;
    if (!fields.isEmpty()) {
        for (const QString &f : fields) {
            if (!fieldList.contains(f))
                fieldList.append(f);
            if (fieldList.size() >= 64)
                break;
        }
    } else {
        for (const QString &f : platformComparableFields())
            fieldList.append(f);
    }
    QJsonObject counts{{QStringLiteral("consistent"), 0}, {QStringLiteral("different"), 0}, {QStringLiteral("missing_source_a"), 0}, {QStringLiteral("missing_source_b"), 0}, {QStringLiteral("incomparable"), 0}, {QStringLiteral("ambiguous"), 0}, {QStringLiteral("unsupported"), 0}};
    const auto pushRow = [&](const QString &field, const QString &status, const QJsonValue &lv, const QJsonValue &rv,
                             const QString &rule, const QString &explanation, bool domainSep) {
        PlatformDiscrepancyRow row;
        row.field = field;
        row.status = status;
        row.leftValue = lv;
        row.rightValue = rv;
        row.normalizationRule = rule;
        row.explanation = explanation;
        row.domainSeparated = domainSep;
        row.evidence.append(trPlatform("Left source: %1 (%2), domain %3.").arg(left.snapshotId.left(128), left.sourceKind, left.observationDomain));
        row.evidence.append(trPlatform("Right source: %1 (%2), domain %3.").arg(right.snapshotId.left(128), right.sourceKind, right.observationDomain));
        r.rows.append(row);
        counts[status] = counts.value(status).toInt() + 1;
    };
    for (const QString &f : fieldList) {
        if (isSetField(f)) {
            bool lp = false, rp = false;
            const QStringList l = listField(left, f, &lp);
            const QStringList rr = listField(right, f, &rp);
            const QJsonValue lv = lp ? QJsonValue(QJsonArray::fromStringList(l)) : QJsonValue(QJsonValue::Null);
            const QJsonValue rv = rp ? QJsonValue(QJsonArray::fromStringList(rr)) : QJsonValue(QJsonValue::Null);
            if (!lp && !rp)
                pushRow(f, QStringLiteral("unsupported"), lv, rv, QStringLiteral("set_equality_sorted_unique"),
                        trPlatform("Neither source supplied this inventory set; no observation is inferred."), separated);
            else if (!lp)
                pushRow(f, QStringLiteral("missing_source_a"), lv, rv, QStringLiteral("set_equality_sorted_unique"),
                        trPlatform("Field is present only in source B; source A did not supply it."), separated);
            else if (!rp)
                pushRow(f, QStringLiteral("missing_source_b"), lv, rv, QStringLiteral("set_equality_sorted_unique"),
                        trPlatform("Field is present only in source A; source B did not supply it."), separated);
            else if (l == rr)
                pushRow(f, QStringLiteral("consistent"), lv, rv, QStringLiteral("set_equality_sorted_unique"),
                        separated ? trPlatform("Set values match, but physical and virtual domains remain separated and are not equated.") : trPlatform("Normalized sorted sets match."), separated);
            else if (separated)
                pushRow(f, QStringLiteral("incomparable"), lv, rv, QStringLiteral("set_equality_sorted_unique"),
                        trPlatform("Physical and virtual inventory sets differ; the domains are not interchangeable, so this is not classified as a hardware or firmware defect."), true);
            else
                pushRow(f, QStringLiteral("different"), lv, rv, QStringLiteral("set_equality_sorted_unique"),
                        trPlatform("Both sources supplied sets and they differ after sorting and de-duplication; no cause is asserted."), false);
            continue;
        }
        if (f == QStringLiteral("cpuLogicalCount") || f == QStringLiteral("memoryTotalMiB")) {
            const bool lHas = (f == QStringLiteral("cpuLogicalCount")) ? left.cpuLogicalCount > 0 : left.hasMemory;
            const bool rHas = (f == QStringLiteral("cpuLogicalCount")) ? right.cpuLogicalCount > 0 : right.hasMemory;
            const QJsonValue lv = lHas ? QJsonValue(f == QStringLiteral("cpuLogicalCount") ? QJsonValue(left.cpuLogicalCount) : QJsonValue(left.memoryTotalMiB)) : QJsonValue(QJsonValue::Null);
            const QJsonValue rv = rHas ? QJsonValue(f == QStringLiteral("cpuLogicalCount") ? QJsonValue(right.cpuLogicalCount) : QJsonValue(right.memoryTotalMiB)) : QJsonValue(QJsonValue::Null);
            if (!lHas && !rHas)
                pushRow(f, QStringLiteral("unsupported"), lv, rv, QStringLiteral("exact_unit_normalized_number"),
                        trPlatform("Neither source reported this value."), separated);
            else if (!lHas)
                pushRow(f, QStringLiteral("missing_source_a"), lv, rv, QStringLiteral("exact_unit_normalized_number"),
                        trPlatform("Value is available only in source B."), separated);
            else if (!rHas)
                pushRow(f, QStringLiteral("missing_source_b"), lv, rv, QStringLiteral("exact_unit_normalized_number"),
                        trPlatform("Value is available only in source A."), separated);
            else if (left.memoryTotalMiB == right.memoryTotalMiB && f == QStringLiteral("memoryTotalMiB") ||
                     left.cpuLogicalCount == right.cpuLogicalCount && f == QStringLiteral("cpuLogicalCount"))
                pushRow(f, QStringLiteral("consistent"), lv, rv, QStringLiteral("exact_unit_normalized_number"),
                        separated ? trPlatform("Configured/observed numbers match numerically while domains stay separate.") : trPlatform("Values are equal."), separated);
            else if (separated)
                pushRow(f, QStringLiteral("incomparable"), lv, rv, QStringLiteral("exact_unit_normalized_number"),
                        trPlatform("Physical and virtual CPU/memory values are not the same measurement; differing values are not a hardware defect."), true);
            else
                pushRow(f, QStringLiteral("different"), lv, rv, QStringLiteral("exact_unit_normalized_number"),
                        trPlatform("Values differ between the two sources in the same domain; causation is not asserted."), false);
            continue;
        }
        if (f == QStringLiteral("powerThermal") || f == QStringLiteral("telemetrySummary")) {
            const QJsonObject lo = f == QStringLiteral("powerThermal") ? left.powerThermal : left.telemetrySummary;
            const QJsonObject ro = f == QStringLiteral("powerThermal") ? right.powerThermal : right.telemetrySummary;
            const QJsonValue lv = lo.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(lo);
            const QJsonValue rv = ro.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(ro);
            if (lo.isEmpty() && ro.isEmpty())
                pushRow(f, QStringLiteral("unsupported"), lv, rv, QStringLiteral("canonical_object_equality"),
                        trPlatform("Neither source supplied structured capability/telemetry context; nothing is inferred."), separated);
            else if (lo.isEmpty())
                pushRow(f, QStringLiteral("missing_source_a"), lv, rv, QStringLiteral("canonical_object_equality"),
                        trPlatform("Only source B supplied this structured summary."), separated);
            else if (ro.isEmpty())
                pushRow(f, QStringLiteral("missing_source_b"), lv, rv, QStringLiteral("canonical_object_equality"),
                        trPlatform("Only source A supplied this structured summary."), separated);
            else if (canonicalJson(QJsonValue(lo)) == canonicalJson(QJsonValue(ro)))
                pushRow(f, QStringLiteral("consistent"), lv, rv, QStringLiteral("canonical_object_equality"),
                        separated ? trPlatform("Summaries are byte-canonical equal while domains remain separated.") : trPlatform("Canonical summaries are equal."), separated);
            else if (separated)
                pushRow(f, QStringLiteral("incomparable"), lv, rv, QStringLiteral("canonical_object_equality"),
                        trPlatform("Physical and virtual summaries differ and are not interpreted as equivalent measurements."), true);
            else
                pushRow(f, QStringLiteral("different"), lv, rv, QStringLiteral("canonical_object_equality"),
                        trPlatform("Structured summaries differ; observed differences are not assigned a cause."), false);
            continue;
        }
        if (!standardFields().contains(f)) {
            pushRow(f, QStringLiteral("unsupported"), QJsonValue(QJsonValue::Null), QJsonValue(QJsonValue::Null),
                    QStringLiteral("unsupported_field"), trPlatform("Requested field is not part of the documented discrepancy matrix."), separated);
            continue;
        }
        const QString l = scalarField(left, f);
        const QString rr = scalarField(right, f);
        const QJsonValue lv = jsonValueForScalar(l);
        const QJsonValue rv = jsonValueForScalar(rr);
        const bool lInConflict = left.conflictingFields.contains(f);
        const bool rInConflict = right.conflictingFields.contains(f);
        const bool lRedacted = isRedacted(l) || left.redactedFields.contains(f);
        const bool rRedacted = isRedacted(rr) || right.redactedFields.contains(f);
        const bool lMissing = l.isEmpty() || left.missingFields.contains(f);
        const bool rMissing = rr.isEmpty() || right.missingFields.contains(f);
        const bool isFirmwareIdentity = f == QStringLiteral("firmwareSha256") || f == QStringLiteral("firmwareFormat");
        const bool domainSep = separated && isDomainSensitiveField(f);
        QString rule = f == QStringLiteral("firmwareSha256") ? QStringLiteral("exact_lowercase_hex") : QStringLiteral("trim_collapse_whitespace_casefold");
        if (f == QStringLiteral("boardProduct") || f == QStringLiteral("boardVersion"))
            rule = QStringLiteral("trim_collapse_whitespace_casefold");
        if (lInConflict || rInConflict) {
            pushRow(f, QStringLiteral("ambiguous"), lv, rv, rule, trPlatform("At least one source marks this field as internally conflicting."), separated);
        } else if (lMissing && rMissing) {
            pushRow(f, QStringLiteral("unsupported"), lv, rv, rule, trPlatform("Neither source supplied this field; unavailable values are not fabricated."), separated);
        } else if (lMissing) {
            pushRow(f, QStringLiteral("missing_source_a"), lv, rv, rule, lRedacted ? trPlatform("Source A redacted or omitted this field.") : trPlatform("Source A did not supply this field."), separated);
        } else if (rMissing) {
            pushRow(f, QStringLiteral("missing_source_b"), lv, rv, rule, rRedacted ? trPlatform("Source B redacted or omitted this field.") : trPlatform("Source B did not supply this field."), separated);
        } else if (lRedacted || rRedacted) {
            pushRow(f, QStringLiteral("incomparable"), lv, rv, rule, trPlatform("At least one value is explicitly redacted; it is not compared as a real observation."), separated);
        } else if (normalized(l) == normalized(rr)) {
            pushRow(f, QStringLiteral("consistent"), lv, rv, rule,
                    domainSep ? trPlatform("Values match after normalization, but physical and virtual domains remain separated.") : trPlatform("Values match after the documented normalization rule."), separated);
        } else if (domainSep) {
            pushRow(f, QStringLiteral("incomparable"), lv, rv, rule,
                    trPlatform("Physical and virtual observations differ; these domains are not treated as equivalent measurements and no defect or causation is asserted."), true);
        } else {
            QString expl = isFirmwareIdentity ? trPlatform("Firmware artifact fields differ; different bytes do not establish vulnerability, intent or which build is newer.")
                                              : trPlatform("Values differ between the two sources; this matrix row records an observation only and asserts no cause.");
            if (separated)
                expl += QLatin1Char(' ') + trPlatform("Sources are in separated physical/virtual domains.");
            pushRow(f, QStringLiteral("different"), lv, rv, rule, expl, separated);
        }
    }
    r.summary = QJsonObject{{QStringLiteral("rowCount"), r.rows.size()}, {QStringLiteral("counts"), counts}, {QStringLiteral("domainRelation"), domainRelation(left, right)}, {QStringLiteral("domainSeparated"), separated}, {QStringLiteral("identityStatus"), r.identity.status}, {QStringLiteral("identityScope"), r.identity.scope}};
    r.limitations = {
        trPlatform("Discrepancy rows compare recorded metadata or summaries from explicitly labelled observation domains. Differences are observations, not security findings, hardware defects or proof of firmware malfunction."),
        trPlatform("Virtual machine configuration/guest metadata is never equated with physical hardware measurements. Redacted, inferred, conflicting and unavailable fields are represented explicitly."),
        trPlatform("Identity matching uses normalized fields and SHA-256 digests; product-name similarity or shared labels alone are insufficient identity proof."),
    };
    r.ok = true;
    return r;
}

bool platformSnapshotFromSourceSpec(CorpusIndex *corpus, const QString &spec, const QString &iaslPath, bool noIasl,
                                    PlatformSnapshot &out, QString *error)
{
    const int colon = static_cast<int>(spec.indexOf(QLatin1Char(':')));
    if (colon <= 0) {
        if (error)
            *error = trPlatform("Platform source spec must be kind:value (observation, observation-sha, firmware, experiment, corpus-firmware, corpus-observation).");
        return false;
    }
    const QString kind = spec.left(colon);
    const QString value = spec.mid(colon + 1);
    if (kind == QStringLiteral("observation")) {
        ExchangeDocument doc;
        QString err;
        if (!loadExchangeDocumentFile(value, doc, &err)) {
            if (error)
                *error = err;
            return false;
        }
        out = platformSnapshotFromExchange(doc, &err);
        if (!err.isEmpty() || out.snapshotId.isEmpty()) {
            if (error)
                *error = err.isEmpty() ? trPlatform("Exchange document cannot be projected to a platform snapshot.") : err;
            return false;
        }
        return true;
    }
    if (kind == QStringLiteral("firmware")) {
        LabStaticObserveOptions options;
        options.useExternalIasl = !noIasl;
        options.iaslPath = iaslPath;
        const LabStaticObservations obs = collectLabStaticObservations(value, options);
        if (!obs.ok) {
            if (error)
                *error = obs.error.isEmpty() ? trPlatform("Static firmware observation failed.") : obs.error;
            return false;
        }
        out = platformSnapshotFromStaticFirmware(obs, nullptr);
        return true;
    }
    if (kind == QStringLiteral("experiment")) {
        LabExperimentResult result;
        QString err;
        if (!loadLabExperimentResultFile(value, result, &err)) {
            if (error)
                *error = err;
            return false;
        }
        out = platformSnapshotFromLabExperiment(result, nullptr);
        return true;
    }
    if (!corpus) {
        if (error)
            *error = trPlatform("%1 source requires --corpus DIR.").arg(kind);
        return false;
    }
    if (kind == QStringLiteral("corpus-firmware")) {
        QString err;
        const auto rec = corpus->firmware(value, &err);
        if (!rec) {
            if (error)
                *error = err.isEmpty() ? trPlatform("Corpus firmware not found.") : err;
            return false;
        }
        out = platformSnapshotFromCorpusRecord(*rec);
        return true;
    }
    if (kind == QStringLiteral("observation-sha") || kind == QStringLiteral("corpus-observation")) {
        const QString sha = value.section(QLatin1Char(':'), 0, 0);
        QString err;
        const QByteArray bytes = corpus->observationDocumentBytes(sha, &err);
        if (bytes.isEmpty()) {
            if (error)
                *error = err.isEmpty() ? trPlatform("Corpus observation not found.") : err;
            return false;
        }
        const ExchangeDocument doc = parseExchangeDocument(bytes);
        if (!doc.ok) {
            if (error)
                *error = doc.error;
            return false;
        }
        out = platformSnapshotFromExchange(doc, &err);
        if (!err.isEmpty()) {
            if (error)
                *error = err;
            return false;
        }
        return true;
    }
    if (error)
        *error = trPlatform("Unknown platform source kind '%1'.").arg(kind.left(48));
    return false;
}

QJsonObject platformDiscrepancyReportToJson(const PlatformDiscrepancyReport &report)
{
    QJsonArray rows;
    for (const PlatformDiscrepancyRow &row : report.rows)
        rows.append(QJsonObject{{QStringLiteral("field"), row.field}, {QStringLiteral("status"), row.status}, {QStringLiteral("leftValue"), row.leftValue}, {QStringLiteral("rightValue"), row.rightValue}, {QStringLiteral("normalizationRule"), row.normalizationRule}, {QStringLiteral("explanation"), row.explanation}, {QStringLiteral("domainSeparated"), row.domainSeparated}, {QStringLiteral("evidence"), QJsonArray::fromStringList(row.evidence)}});
    return QJsonObject{
        {QStringLiteral("schema"), report.schema},
        {QStringLiteral("ok"), report.ok},
        {QStringLiteral("error"), report.error},
        {QStringLiteral("left"), platformSnapshotToJson(report.left)},
        {QStringLiteral("right"), platformSnapshotToJson(report.right)},
        {QStringLiteral("identity"), platformIdentityMatchToJson(report.identity)},
        {QStringLiteral("rows"), rows},
        {QStringLiteral("summary"), report.summary},
        {QStringLiteral("limitations"), QJsonArray::fromStringList(report.limitations)},
    };
}

} // namespace fs
