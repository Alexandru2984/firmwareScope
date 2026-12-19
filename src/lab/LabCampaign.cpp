#include "lab/LabCampaign.h"

#include "core/Version.h"
#include "forensics/EvidenceIntegrity.h"
#include "forensics/InteropExchange.h"
#include "lab/LabCommon.h"
#include "lab/LabEdk2.h"
#include "lab/LabEvidence.h"
#include "lab/LabTooling.h"
#include "lab/LabVirtualMachine.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSet>
#include <QStorageInfo>

#include <algorithm>
#include <chrono>
#include <mutex>
#include <thread>
#include <vector>
#include <sys/stat.h>

namespace fs {
namespace {

QString trCampaign(const char *text)
{
    return QCoreApplication::translate("LabCampaign", text);
}

constexpr int kMaxExperiments = 64;
constexpr int kMaxVariants = 16;
constexpr int kMaxRepeats = 8;
constexpr int kMaxConcurrency = 4;
constexpr int kCacheMaxEntries = 64;
constexpr qint64 kCacheMaxBytes = 64LL * 1024 * 1024;
constexpr qint64 kEstimatedDiskPerExperiment = 24LL * 1024 * 1024;

void setErr(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

QString nowUtc()
{
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

bool validTimestamp(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,6})?Z$"));
    return re.match(s).hasMatch() && QDateTime::fromString(s, Qt::ISODateWithMs).isValid();
}

bool isToken(const QString &s, int maxLen = 128)
{
    return labPlainToken(s, maxLen);
}

QStringList uniqueStrings(const QStringList &in, int maxItems = 256)
{
    QStringList out;
    for (const QString &s : in) {
        if (out.size() >= maxItems)
            break;
        const QString t = s.left(200);
        if (!out.contains(t))
            out.append(t);
    }
    return out;
}

QStringList sortedUnique(const QStringList &in)
{
    QStringList out = in;
    out.removeDuplicates();
    out.sort(Qt::CaseSensitive);
    return out;
}

bool buildVariantProfile(const LabCampaignManifest &manifest, const LabCampaignVariant &variant, const QString &workspace,
                         LabExperimentProfile &out, QString *error)
{
    out = manifest.baseProfile;
    out.id = (manifest.id.left(64) + QLatin1Char('-') + variant.label.left(48)).left(96);
    out.name = (manifest.name + QStringLiteral(" / ") + variant.label).left(160);
    out.description = manifest.description.left(2000);
    out.machine = variant.machine;
    out.acceleration = variant.acceleration;
    out.cpuModel = variant.cpuModel;
    out.cpuCount = variant.cpuCount;
    out.memoryMiB = variant.memoryMiB;
    out.timeoutMs = variant.timeoutMs;
    out.sandbox = variant.sandbox;
    if (!variant.entryMode.isEmpty())
        out.entryMode = variant.entryMode;
    LabBuildArtifact app;
    if (!findWorkspaceLabArtifact(workspace, QStringLiteral("lab_app"), variant.appVariant, app, error))
        return false;
    out.applicationPath = QFileInfo(app.path).absoluteFilePath();
    out.applicationSha256 = app.sha256;
    out.applicationId = app.id;
    if (out.entryMode == QStringLiteral("shell_lab_app")) {
        LabBuildArtifact shell;
        if (!findWorkspaceLabArtifact(workspace, QStringLiteral("shell"), QStringLiteral("reference"), shell, error))
            return false;
        out.shellPath = QFileInfo(shell.path).absoluteFilePath();
        out.shellSha256 = shell.sha256;
    } else {
        out.shellPath.clear();
        out.shellSha256.clear();
    }
    const QStringList issues = validateLabExperimentProfileFields(out);
    if (!issues.isEmpty()) {
        setErr(error, issues.join(QStringLiteral("; ")));
        return false;
    }
    if (error)
        error->clear();
    return true;
}

LabCampaignItemResult summaryFromExperiment(const LabExperimentResult &r)
{
    LabCampaignItemResult item;
    item.experimentId = r.experimentId;
    item.state = r.state;
    item.error = r.error;
    item.profileId = r.profileId;
    item.firmwareCodeSha256 = r.firmwareCodeSha256;
    item.firmwareVarsSha256 = r.firmwareVarsSha256;
    item.applicationSha256 = r.applicationSha256;
    item.applicationId = r.applicationId;
    item.entryMode = r.entryMode;
    item.qemuVersion = r.qemuVersion;
    item.startedAt = r.startedAt;
    item.finishedAt = r.finishedAt;
    item.durationMs = r.durationMs;
    item.preparationMs = r.preparationMs;
    item.qemuStartupMs = r.qemuStartupMs;
    item.timeToFirstMarkerMs = r.timeToFirstMarkerMs;
    item.serialBytes = r.serialBytes;
    item.serialTruncated = r.serialTruncated;
    item.processCleanedUp = r.processCleanedUp;
    item.markersFound = uniqueStrings(r.markersFound, 32);
    item.markersMissing = uniqueStrings(r.markersMissing, 32);
    item.phases = uniqueStrings(r.trace.phases, 32);
    QStringList acpi, smbios, qmp;
    for (const LabAcpiObservation &a : r.trace.acpiTables.mid(0, 128))
        if (!a.signature.isEmpty())
            acpi.append(a.signature);
    item.acpiSignatures = sortedUnique(acpi);
    for (const LabSmbiosStructure &st : r.trace.smbios.structures.mid(0, 256))
        smbios.append(st.typeName.isEmpty() ? QStringLiteral("SMBIOS type %1").arg(st.type) : st.typeName);
    item.smbiosStructureTypes = sortedUnique(smbios);
    for (const LabQmpEvent &e : r.qmpEvents.mid(0, 128))
        if (!e.event.isEmpty() && !qmp.contains(e.event))
            qmp.append(e.event);
    item.qmpEventNames = qmp;
    item.memoryDescriptorCount = r.trace.memoryMap.size();
    item.memoryOverlapCount = r.trace.memoryOverlapCount;
    item.memoryMalformedCount = r.trace.memoryMalformedCount;
    item.nvramAdded = r.nvramDiff.added;
    item.nvramRemoved = r.nvramDiff.removed;
    item.nvramModified = r.nvramDiff.modified;
    item.nvramUnchanged = r.nvramDiff.unchanged;
    item.warnings = r.warnings.mid(0, 16);
    item.effectiveConfiguration = r.effectiveConfig;
    return item;
}

QString cacheRootPath(const QString &workspace)
{
    return QDir(workspace).absolutePath() + QStringLiteral("/campaign-cache");
}

bool safeCacheKey(const QString &key)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{64}$"));
    return re.match(key).hasMatch();
}

bool readCacheEntry(const QString &workspace, const QString &key, LabCampaignItemResult &summaryOut, QString &resultRelPath,
                    QJsonObject &cacheProvenance, QString *error)
{
    if (!safeCacheKey(key)) {
        setErr(error, trCampaign("Cache key is invalid."));
        return false;
    }
    const QFileInfo cacheRoot(cacheRootPath(workspace));
    if (cacheRoot.exists() && cacheRoot.isSymLink()) {
        setErr(error, trCampaign("Campaign cache root is a symbolic link."));
        return false;
    }
    const QString dirPath = cacheRootPath(workspace) + QLatin1Char('/') + key;
    const QFileInfo di(dirPath);
    if (!di.exists() || di.isSymLink() || !di.isDir()) {
        setErr(error, trCampaign("Cache entry is absent or unsafe."));
        return false;
    }
    QByteArray entryBytes;
    if (!labReadRegularFile(dirPath + QStringLiteral("/cache-entry.json"), 256 * 1024, entryBytes, error))
        return false;
    QJsonParseError pe;
    const QJsonDocument ed = QJsonDocument::fromJson(entryBytes, &pe);
    if (pe.error != QJsonParseError::NoError || !ed.isObject()) {
        setErr(error, trCampaign("Cache entry metadata is not valid JSON."));
        return false;
    }
    const QJsonObject entry = ed.object();
    if (entry.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.lab.campaign-cache-entry.v1") || entry.value(QStringLiteral("key")).toString() != key || entry.value(QStringLiteral("observationSchema")).toString() != QStringLiteral("firmwarescope.lab.experiment-result.v1") || entry.value(QStringLiteral("qemuVersion")).toString().isEmpty() || !entry.value(QStringLiteral("resultSha256")).isString()) {
        setErr(error, trCampaign("Cache entry schema/key/tool metadata does not match the requested observation."));
        return false;
    }
    const QString expectedSha = entry.value(QStringLiteral("resultSha256")).toString();
    QString actualSha;
    qint64 size = 0;
    if (!labSha256File(dirPath + QStringLiteral("/result.json"), 8 * 1024 * 1024, actualSha, &size, error))
        return false;
    if (actualSha != expectedSha) {
        setErr(error, trCampaign("Cached result digest does not match the cache entry; refusing reuse."));
        return false;
    }
    if (!entry.value(QStringLiteral("summary")).isObject()) {
        setErr(error, trCampaign("Cache entry has no summary metadata."));
        return false;
    }
    summaryOut = labCampaignItemFromJson(entry.value(QStringLiteral("summary")).toObject());
    if (summaryOut.experimentId.isEmpty() || summaryOut.state != QStringLiteral("completed")) {
        setErr(error, trCampaign("Cached observation is incomplete and cannot be reused as a completed result."));
        return false;
    }
    resultRelPath = QStringLiteral("campaign-cache/%1/result.json").arg(key);
    cacheProvenance = QJsonObject{
        {QStringLiteral("cached"), true},
        {QStringLiteral("cacheKey"), key},
        {QStringLiteral("originalExperimentId"), summaryOut.experimentId},
        {QStringLiteral("originalFinishedAt"), summaryOut.finishedAt},
        {QStringLiteral("originalDurationMs"), static_cast<double>(summaryOut.durationMs)},
        {QStringLiteral("cachedAt"), entry.value(QStringLiteral("createdAt")).toString()},
        {QStringLiteral("resultSha256"), expectedSha},
        {QStringLiteral("cachePath"), resultRelPath},
        {QStringLiteral("note"), trCampaign("Historical recorded virtual observation reused from validated cache; this is not a new execution.")},
    };
    if (error)
        error->clear();
    return true;
}

void touchCacheEntry(const QString &workspace, const QString &key)
{
    const QString dirPath = cacheRootPath(workspace) + QLatin1Char('/') + key;
    QByteArray bytes;
    QString err;
    if (!labReadRegularFile(dirPath + QStringLiteral("/cache-entry.json"), 256 * 1024, bytes, &err))
        return;
    QJsonParseError pe;
    const QJsonDocument d = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !d.isObject())
        return;
    QJsonObject o = d.object();
    o.insert(QStringLiteral("lastUsedAt"), nowUtc());
    labWriteFileAtomic(dirPath + QStringLiteral("/cache-entry.json"), QJsonDocument(o).toJson(QJsonDocument::Indented), true, false, nullptr);
}

void evictCache(const QString &workspace)
{
    const QString root = cacheRootPath(workspace);
    const QFileInfo ri(root);
    if (!ri.exists() || ri.isSymLink() || !ri.isDir())
        return;
    struct Entry {
        QString dir;
        qint64 bytes;
        QString lastUsed;
    };
    QVector<Entry> entries;
    qint64 totalBytes = 0;
    const QFileInfoList dirs = QDir(root).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks, QDir::Name);
    for (const QFileInfo &di : dirs) {
        if (!safeCacheKey(di.fileName()) || di.isSymLink())
            continue;
        QByteArray b;
        QString err;
        if (!labReadRegularFile(di.absoluteFilePath() + QStringLiteral("/cache-entry.json"), 256 * 1024, b, &err))
            continue;
        QJsonParseError pe;
        const QJsonDocument jd = QJsonDocument::fromJson(b, &pe);
        if (pe.error != QJsonParseError::NoError || !jd.isObject())
            continue;
        const QJsonObject o = jd.object();
        const qint64 size = static_cast<qint64>(o.value(QStringLiteral("bytes")).toDouble(0));
        if (size <= 0 || size > 8 * 1024 * 1024)
            continue;
        const QString stamp = o.value(QStringLiteral("lastUsedAt")).toString(o.value(QStringLiteral("createdAt")).toString());
        entries.append(Entry{di.absoluteFilePath(), size, stamp});
        totalBytes += size;
    }
    std::sort(entries.begin(), entries.end(), [](const Entry &a, const Entry &b) { return a.lastUsed < b.lastUsed; });
    int count = entries.size();
    for (const Entry &e : entries) {
        if (count <= kCacheMaxEntries && totalBytes <= kCacheMaxBytes)
            break;
        if (e.dir.startsWith(root + QLatin1Char('/'))) {
            QFile::remove(e.dir + QStringLiteral("/result.json"));
            QFile::remove(e.dir + QStringLiteral("/cache-entry.json"));
            QDir().rmdir(e.dir);
            totalBytes -= e.bytes;
            --count;
        }
    }
}

bool writeCacheEntry(const QString &workspace, const QString &key, const LabExperimentResult &result, const LabCampaignItemResult &summary,
                     const QString &qemuVersion, const QString &qemuSha, QString *error)
{
    if (!safeCacheKey(key)) {
        setErr(error, trCampaign("Invalid cache key."));
        return false;
    }
    // Conservative cache policy: only complete, untruncated observations with all expected markers are cached.
    if (!result.ok || result.state != QStringLiteral("completed") || result.serialTruncated || !result.markersMissing.isEmpty()) {
        if (error)
            error->clear();
        return true; // not an error; simply not cacheable
    }
    const QByteArray resultBytes = QJsonDocument(labExperimentResultToJson(result)).toJson(QJsonDocument::Compact);
    if (resultBytes.isEmpty() || resultBytes.size() > 8 * 1024 * 1024) {
        setErr(error, trCampaign("Experiment result exceeds cache size bound; not cached."));
        return false;
    }
    const QString root = cacheRootPath(workspace);
    if (QFileInfo(root).exists() && QFileInfo(root).isSymLink()) {
        setErr(error, trCampaign("Campaign cache root is a symbolic link."));
        return false;
    }
    if (!QDir().mkpath(root)) {
        setErr(error, trCampaign("Cannot create campaign cache directory."));
        return false;
    }
    (void)::chmod(QFile::encodeName(root).constData(), 0700);
    const QString dir = root + QLatin1Char('/') + key;
    if (QFileInfo::exists(dir)) {
        if (QFileInfo(dir).isSymLink() || !QFileInfo(dir).isDir()) {
            setErr(error, trCampaign("Cache entry target exists and is not a safe directory."));
            return false;
        }
    } else if (!QDir().mkdir(dir)) {
        setErr(error, trCampaign("Cannot create campaign cache entry directory."));
        return false;
    }
    (void)::chmod(QFile::encodeName(dir).constData(), 0700);
    QString err;
    if (!labWriteFileAtomic(dir + QStringLiteral("/result.json"), resultBytes, true, false, &err)) {
        setErr(error, err);
        return false;
    }
    const QJsonObject entry{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.campaign-cache-entry.v1")},
        {QStringLiteral("key"), key},
        {QStringLiteral("observationSchema"), QStringLiteral("firmwarescope.lab.experiment-result.v1")},
        {QStringLiteral("qemuVersion"), qemuVersion.left(64)},
        {QStringLiteral("qemuExecutableSha256"), qemuSha.left(64)},
        {QStringLiteral("resultSha256"), qualitySha256Hex(resultBytes)},
        {QStringLiteral("bytes"), static_cast<double>(resultBytes.size())},
        {QStringLiteral("createdAt"), nowUtc()},
        {QStringLiteral("lastUsedAt"), nowUtc()},
        {QStringLiteral("experimentId"), result.experimentId.left(160)},
        {QStringLiteral("summary"), labCampaignItemToJson(summary)},
    };
    if (!labWriteFileAtomic(dir + QStringLiteral("/cache-entry.json"), QJsonDocument(entry).toJson(QJsonDocument::Indented), true, false, &err)) {
        setErr(error, err);
        return false;
    }
    evictCache(workspace);
    if (error)
        error->clear();
    return true;
}

QString regressionSignature(const LabCampaignItemResult &i)
{
    QJsonObject o{
        {QStringLiteral("state"), i.state},
        {QStringLiteral("markersFound"), QJsonArray::fromStringList(sortedUnique(i.markersFound))},
        {QStringLiteral("markersMissing"), QJsonArray::fromStringList(sortedUnique(i.markersMissing))},
        {QStringLiteral("phases"), QJsonArray::fromStringList(sortedUnique(i.phases))},
        {QStringLiteral("acpiSignatures"), QJsonArray::fromStringList(sortedUnique(i.acpiSignatures))},
        {QStringLiteral("smbiosStructureTypes"), QJsonArray::fromStringList(sortedUnique(i.smbiosStructureTypes))},
        {QStringLiteral("memoryDescriptorCount"), i.memoryDescriptorCount},
        {QStringLiteral("memoryOverlapCount"), i.memoryOverlapCount},
        {QStringLiteral("memoryMalformedCount"), i.memoryMalformedCount},
        {QStringLiteral("nvramAdded"), i.nvramAdded},
        {QStringLiteral("nvramRemoved"), i.nvramRemoved},
        {QStringLiteral("nvramModified"), i.nvramModified},
        {QStringLiteral("nvramUnchanged"), i.nvramUnchanged},
        {QStringLiteral("firmwareCodeSha256"), i.firmwareCodeSha256},
        {QStringLiteral("firmwareVarsSha256"), i.firmwareVarsSha256},
        {QStringLiteral("applicationSha256"), i.applicationSha256},
        {QStringLiteral("entryMode"), i.entryMode},
    };
    return QString::fromLatin1(QCryptographicHash::hash(canonicalJson(QJsonValue(o)), QCryptographicHash::Sha256).toHex());
}

QJsonArray setDiff(const QStringList &baseline, const QStringList &current)
{
    QJsonArray arr;
    const QStringList a = sortedUnique(baseline), b = sortedUnique(current);
    for (const QString &s : a)
        if (!b.contains(s))
            arr.append(s);
    return arr;
}

QJsonArray stringArrayDiff(const QStringList &a, const QStringList &b)
{
    QJsonArray arr;
    const QStringList sa = sortedUnique(a), sb = sortedUnique(b);
    for (const QString &s : sa)
        if (!sb.contains(s))
            arr.append(s);
    for (const QString &s : sb)
        if (!sa.contains(s))
            arr.append(s);
    return arr;
}

} // namespace

bool writeLabExperimentCacheEntry(const QString &workspace, const QString &key, const LabExperimentResult &result,
                                  const LabCampaignItemResult &summary, const QString &qemuVersion,
                                  const QString &qemuExecutableSha256, QString *error)
{
    return writeCacheEntry(workspace, key, result, summary, qemuVersion, qemuExecutableSha256, error);
}

bool readLabExperimentCacheEntry(const QString &workspace, const QString &key, LabCampaignItemResult &summaryOut,
                                 QString &resultRelPath, QJsonObject &cacheProvenance, QString *error)
{
    return readCacheEntry(workspace, key, summaryOut, resultRelPath, cacheProvenance, error);
}

QJsonObject labCampaignVariantToJson(const LabCampaignVariant &v)
{
    return QJsonObject{
        {QStringLiteral("label"), v.label},
        {QStringLiteral("appVariant"), v.appVariant},
        {QStringLiteral("machine"), v.machine},
        {QStringLiteral("acceleration"), v.acceleration},
        {QStringLiteral("cpuModel"), v.cpuModel},
        {QStringLiteral("cpuCount"), v.cpuCount},
        {QStringLiteral("memoryMiB"), v.memoryMiB},
        {QStringLiteral("repeats"), v.repeats},
        {QStringLiteral("timeoutMs"), v.timeoutMs},
        {QStringLiteral("sandbox"), v.sandbox},
        {QStringLiteral("entryMode"), v.entryMode},
        {QStringLiteral("metadata"), v.metadata},
    };
}

LabCampaignVariant labCampaignVariantFromJson(const QJsonObject &o)
{
    LabCampaignVariant v;
    v.label = o.value(QStringLiteral("label")).toString();
    v.appVariant = o.value(QStringLiteral("appVariant")).toString(QStringLiteral("reference"));
    v.machine = o.value(QStringLiteral("machine")).toString(QStringLiteral("q35"));
    v.acceleration = o.value(QStringLiteral("acceleration")).toString(QStringLiteral("tcg"));
    v.cpuModel = o.value(QStringLiteral("cpuModel")).toString(QStringLiteral("qemu64"));
    v.cpuCount = o.value(QStringLiteral("cpuCount")).toInt(1);
    v.memoryMiB = o.value(QStringLiteral("memoryMiB")).toInt(256);
    v.repeats = o.value(QStringLiteral("repeats")).toInt(1);
    v.timeoutMs = o.value(QStringLiteral("timeoutMs")).toInt(20000);
    v.sandbox = o.value(QStringLiteral("sandbox")).toBool(true);
    v.entryMode = o.value(QStringLiteral("entryMode")).toString();
    v.metadata = o.value(QStringLiteral("metadata")).toObject();
    return v;
}

QJsonObject labCampaignManifestToJson(const LabCampaignManifest &m)
{
    QJsonArray variants;
    for (const LabCampaignVariant &v : m.variants)
        variants.append(labCampaignVariantToJson(v));
    return QJsonObject{
        {QStringLiteral("schema"), m.schema},
        {QStringLiteral("formatVersion"), m.formatVersion},
        {QStringLiteral("id"), m.id},
        {QStringLiteral("name"), m.name},
        {QStringLiteral("description"), m.description},
        {QStringLiteral("createdAt"), m.createdAt},
        {QStringLiteral("baseProfile"), labExperimentProfileToJson(m.baseProfile)},
        {QStringLiteral("variants"), variants},
        {QStringLiteral("maxConcurrency"), m.maxConcurrency},
        {QStringLiteral("memoryBudgetMiB"), m.memoryBudgetMiB},
        {QStringLiteral("timeoutBudgetMs"), static_cast<double>(m.timeoutBudgetMs)},
        {QStringLiteral("diskBudgetBytes"), static_cast<double>(m.diskBudgetBytes)},
        {QStringLiteral("useCache"), m.useCache},
        {QStringLiteral("forceRerun"), m.forceRerun},
        {QStringLiteral("metadata"), m.metadata},
    };
}

LabCampaignManifest labCampaignManifestFromJson(const QJsonObject &o, QString *error)
{
    LabCampaignManifest m;
    m.schema = o.value(QStringLiteral("schema")).toString();
    m.formatVersion = o.value(QStringLiteral("formatVersion")).toInt(0);
    m.id = o.value(QStringLiteral("id")).toString();
    m.name = o.value(QStringLiteral("name")).toString();
    m.description = o.value(QStringLiteral("description")).toString();
    m.createdAt = o.value(QStringLiteral("createdAt")).toString();
    QString perr;
    if (o.value(QStringLiteral("baseProfile")).isObject())
        m.baseProfile = labExperimentProfileFromJson(o.value(QStringLiteral("baseProfile")).toObject(), &perr);
    m.variants.clear();
    if (o.value(QStringLiteral("variants")).isArray()) {
        const QJsonArray va = o.value(QStringLiteral("variants")).toArray();
        for (int i = 0; i < va.size() && i < kMaxVariants; ++i)
            m.variants.append(labCampaignVariantFromJson(va.at(i).toObject()));
    }
    m.maxConcurrency = o.value(QStringLiteral("maxConcurrency")).toInt(1);
    m.memoryBudgetMiB = o.value(QStringLiteral("memoryBudgetMiB")).toInt(1024);
    m.timeoutBudgetMs = static_cast<qint64>(o.value(QStringLiteral("timeoutBudgetMs")).toDouble(600000));
    m.diskBudgetBytes = static_cast<qint64>(o.value(QStringLiteral("diskBudgetBytes")).toDouble(256.0 * 1024 * 1024));
    m.useCache = o.value(QStringLiteral("useCache")).toBool(true);
    m.forceRerun = o.value(QStringLiteral("forceRerun")).toBool(false);
    m.metadata = o.value(QStringLiteral("metadata")).toObject();
    if (!perr.isEmpty()) {
        setErr(error, trCampaign("Base experiment profile is invalid: %1").arg(perr));
        if (error)
            error->clear(); // validation reports profile issues explicitly below
    }
    return m;
}

bool validateLabCampaignManifest(const LabCampaignManifest &m, QString *error)
{
    if (m.schema != QString::fromLatin1(kCampaignSchema)) {
        setErr(error, trCampaign("Unsupported campaign manifest schema."));
        return false;
    }
    if (m.formatVersion != 1) {
        setErr(error, trCampaign("Unsupported campaign format version."));
        return false;
    }
    if (!isToken(m.id, 128) || m.name.trimmed().isEmpty() || m.name.size() > 200 || m.description.size() > 4000) {
        setErr(error, trCampaign("Campaign id/name/description is missing or exceeds bounds."));
        return false;
    }
    if (!m.createdAt.isEmpty() && !validTimestamp(m.createdAt)) {
        setErr(error, trCampaign("Campaign createdAt must be a UTC ISO-8601 timestamp."));
        return false;
    }
    const QStringList baseIssues = validateLabExperimentProfileFields(m.baseProfile);
    if (!baseIssues.isEmpty()) {
        setErr(error, trCampaign("Campaign base profile is invalid: %1").arg(baseIssues.join(QStringLiteral("; ")).left(500)));
        return false;
    }
    if (m.variants.isEmpty() || m.variants.size() > kMaxVariants) {
        setErr(error, trCampaign("Campaign requires 1 to 16 bounded variant entries."));
        return false;
    }
    if (m.maxConcurrency < 1 || m.maxConcurrency > kMaxConcurrency) {
        setErr(error, trCampaign("Campaign maxConcurrency must be 1-4."));
        return false;
    }
    if (m.memoryBudgetMiB < 128 || m.memoryBudgetMiB > 16384) {
        setErr(error, trCampaign("Campaign memory budget must be 128-16384 MiB."));
        return false;
    }
    if (m.timeoutBudgetMs < 1000 || m.timeoutBudgetMs > 48LL * 3600 * 1000) {
        setErr(error, trCampaign("Campaign timeout budget is out of range."));
        return false;
    }
    if (m.diskBudgetBytes < 16LL * 1024 * 1024 || m.diskBudgetBytes > 64LL * 1024 * 1024 * 1024) {
        setErr(error, trCampaign("Campaign disk budget is out of range."));
        return false;
    }
    int totalExperiments = 0;
    QSet<QString> labels;
    for (int i = 0; i < m.variants.size(); ++i) {
        const LabCampaignVariant &v = m.variants.at(i);
        const QString base = QStringLiteral("variants[%1]").arg(i);
        if (!isToken(v.label, 64) || labels.contains(v.label)) {
            setErr(error, trCampaign("%1.label is missing, invalid or duplicated.").arg(base));
            return false;
        }
        labels.insert(v.label);
        if (v.appVariant != QStringLiteral("reference") && v.appVariant != QStringLiteral("instrumented")) {
            setErr(error, trCampaign("%1.appVariant must be 'reference' or 'instrumented'.").arg(base));
            return false;
        }
        if (!isToken(v.machine, 64) || (v.acceleration != QStringLiteral("tcg") && v.acceleration != QStringLiteral("kvm")) || !isToken(v.cpuModel, 64)) {
            setErr(error, trCampaign("%1 machine/acceleration/cpuModel tokens are invalid.").arg(base));
            return false;
        }
        if (v.cpuCount < 1 || v.cpuCount > 8 || v.memoryMiB < 64 || v.memoryMiB > 2048) {
            setErr(error, trCampaign("%1 CPU count or memory is out of range.").arg(base));
            return false;
        }
        if (v.repeats < 1 || v.repeats > kMaxRepeats || v.timeoutMs < 1000 || v.timeoutMs > 600000) {
            setErr(error, trCampaign("%1 repeats or timeout is out of range.").arg(base));
            return false;
        }
        if (!v.entryMode.isEmpty() && v.entryMode != QStringLiteral("direct_efi") && v.entryMode != QStringLiteral("shell_lab_app")) {
            setErr(error, trCampaign("%1 entryMode is unsupported.").arg(base));
            return false;
        }
        totalExperiments += v.repeats;
        if (totalExperiments > kMaxExperiments) {
            setErr(error, trCampaign("Campaign exceeds the maximum of 64 experiments."));
            return false;
        }
    }
    if (QJsonDocument(m.metadata).toJson(QJsonDocument::Compact).size() > 1024 * 1024) {
        setErr(error, trCampaign("Campaign metadata exceeds 1 MiB."));
        return false;
    }
    if (error)
        error->clear();
    return true;
}

QJsonObject estimateLabCampaignResources(const LabCampaignManifest &m, QString *error)
{
    if (!validateLabCampaignManifest(m, error))
        return QJsonObject{};
    int total = 0;
    int maxMemory = 0;
    qint64 totalMaxDuration = 0;
    qint64 maxSingleTimeout = 0;
    for (const LabCampaignVariant &v : m.variants) {
        total += v.repeats;
        maxMemory = std::max(maxMemory, v.memoryMiB);
        totalMaxDuration += static_cast<qint64>(v.timeoutMs) * v.repeats;
        maxSingleTimeout = std::max<qint64>(maxSingleTimeout, v.timeoutMs);
    }
    const int peakMemory = maxMemory * m.maxConcurrency;
    const qint64 estimatedDisk = static_cast<qint64>(total) * kEstimatedDiskPerExperiment + 16LL * 1024 * 1024;
    const bool memoryFits = peakMemory <= m.memoryBudgetMiB;
    const bool timeoutFits = totalMaxDuration <= m.timeoutBudgetMs;
    const bool diskFits = estimatedDisk <= m.diskBudgetBytes;
    const QJsonObject estimate{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.campaign-estimate.v1")},
        {QStringLiteral("ok"), true},
        {QStringLiteral("campaignId"), m.id},
        {QStringLiteral("variantCount"), m.variants.size()},
        {QStringLiteral("experimentCount"), total},
        {QStringLiteral("maxConcurrency"), m.maxConcurrency},
        {QStringLiteral("peakMemoryMiB"), peakMemory},
        {QStringLiteral("memoryBudgetMiB"), m.memoryBudgetMiB},
        {QStringLiteral("estimateFitsMemoryBudget"), memoryFits},
        {QStringLiteral("estimatedMaxDurationMs"), static_cast<double>(totalMaxDuration)},
        {QStringLiteral("timeoutBudgetMs"), static_cast<double>(m.timeoutBudgetMs)},
        {QStringLiteral("estimateFitsTimeoutBudget"), timeoutFits},
        {QStringLiteral("maxSingleTimeoutMs"), static_cast<double>(maxSingleTimeout)},
        {QStringLiteral("estimatedDiskBytes"), static_cast<double>(estimatedDisk)},
        {QStringLiteral("diskBudgetBytes"), static_cast<double>(m.diskBudgetBytes)},
        {QStringLiteral("estimateFitsDiskBudget"), diskFits},
        {QStringLiteral("cacheEnabled"), m.useCache},
        {QStringLiteral("forceRerun"), m.forceRerun},
        {QStringLiteral("note"), trCampaign("Resource estimates are conservative planning values; every experiment also revalidates trusted artifacts, disk space and isolation rules before launch. A campaign does not run if estimates exceed configured budgets.")},
    };
    if (!memoryFits || !timeoutFits || !diskFits) {
        QStringList reasons;
        if (!memoryFits)
            reasons.append(trCampaign("estimated peak memory %1 MiB exceeds memory budget %2 MiB").arg(peakMemory).arg(m.memoryBudgetMiB));
        if (!timeoutFits)
            reasons.append(trCampaign("sum of maximum timeouts %1 ms exceeds timeout budget %2 ms").arg(totalMaxDuration).arg(m.timeoutBudgetMs));
        if (!diskFits)
            reasons.append(trCampaign("estimated disk %1 bytes exceeds disk budget %2 bytes").arg(estimatedDisk).arg(m.diskBudgetBytes));
        setErr(error, trCampaign("Campaign resource estimate exceeds configured budget: %1.").arg(reasons.join(QStringLiteral("; "))));
    } else if (error) {
        error->clear();
    }
    return estimate;
}

QJsonObject labCampaignItemToJson(const LabCampaignItemResult &i)
{
    return QJsonObject{
        {QStringLiteral("index"), i.index},
        {QStringLiteral("itemId"), i.itemId},
        {QStringLiteral("variantLabel"), i.variantLabel},
        {QStringLiteral("repeatIndex"), i.repeatIndex},
        {QStringLiteral("profileId"), i.profileId},
        {QStringLiteral("experimentId"), i.experimentId},
        {QStringLiteral("state"), i.state},
        {QStringLiteral("error"), i.error},
        {QStringLiteral("cached"), i.cached},
        {QStringLiteral("executed"), i.executed},
        {QStringLiteral("executionMode"), i.executionMode},
        {QStringLiteral("resultFile"), i.resultFile},
        {QStringLiteral("resultSha256"), i.resultSha256},
        {QStringLiteral("cacheKey"), i.cacheKey},
        {QStringLiteral("firmwareCodeSha256"), i.firmwareCodeSha256},
        {QStringLiteral("firmwareVarsSha256"), i.firmwareVarsSha256},
        {QStringLiteral("applicationSha256"), i.applicationSha256},
        {QStringLiteral("applicationId"), i.applicationId},
        {QStringLiteral("entryMode"), i.entryMode},
        {QStringLiteral("qemuVersion"), i.qemuVersion},
        {QStringLiteral("startedAt"), i.startedAt},
        {QStringLiteral("finishedAt"), i.finishedAt},
        {QStringLiteral("durationMs"), static_cast<double>(i.durationMs)},
        {QStringLiteral("preparationMs"), static_cast<double>(i.preparationMs)},
        {QStringLiteral("qemuStartupMs"), static_cast<double>(i.qemuStartupMs)},
        {QStringLiteral("timeToFirstMarkerMs"), static_cast<double>(i.timeToFirstMarkerMs)},
        {QStringLiteral("serialBytes"), static_cast<double>(i.serialBytes)},
        {QStringLiteral("serialTruncated"), i.serialTruncated},
        {QStringLiteral("processCleanedUp"), i.processCleanedUp},
        {QStringLiteral("markersFound"), QJsonArray::fromStringList(i.markersFound)},
        {QStringLiteral("markersMissing"), QJsonArray::fromStringList(i.markersMissing)},
        {QStringLiteral("phases"), QJsonArray::fromStringList(i.phases)},
        {QStringLiteral("acpiSignatures"), QJsonArray::fromStringList(i.acpiSignatures)},
        {QStringLiteral("smbiosStructureTypes"), QJsonArray::fromStringList(i.smbiosStructureTypes)},
        {QStringLiteral("qmpEventNames"), QJsonArray::fromStringList(i.qmpEventNames)},
        {QStringLiteral("memoryDescriptorCount"), i.memoryDescriptorCount},
        {QStringLiteral("memoryOverlapCount"), i.memoryOverlapCount},
        {QStringLiteral("memoryMalformedCount"), i.memoryMalformedCount},
        {QStringLiteral("nvramAdded"), i.nvramAdded},
        {QStringLiteral("nvramRemoved"), i.nvramRemoved},
        {QStringLiteral("nvramModified"), i.nvramModified},
        {QStringLiteral("nvramUnchanged"), i.nvramUnchanged},
        {QStringLiteral("warnings"), QJsonArray::fromStringList(i.warnings)},
        {QStringLiteral("cacheProvenance"), i.cacheProvenance},
        {QStringLiteral("effectiveConfiguration"), i.effectiveConfiguration},
    };
}

LabCampaignItemResult labCampaignItemFromJson(const QJsonObject &o)
{
    LabCampaignItemResult i;
    i.index = o.value(QStringLiteral("index")).toInt(0);
    i.itemId = o.value(QStringLiteral("itemId")).toString();
    i.variantLabel = o.value(QStringLiteral("variantLabel")).toString();
    i.repeatIndex = o.value(QStringLiteral("repeatIndex")).toInt(0);
    i.profileId = o.value(QStringLiteral("profileId")).toString();
    i.experimentId = o.value(QStringLiteral("experimentId")).toString();
    i.state = o.value(QStringLiteral("state")).toString();
    i.error = o.value(QStringLiteral("error")).toString();
    i.cached = o.value(QStringLiteral("cached")).toBool(false);
    i.executed = o.value(QStringLiteral("executed")).toBool(false);
    i.executionMode = o.value(QStringLiteral("executionMode")).toString();
    i.resultFile = o.value(QStringLiteral("resultFile")).toString();
    i.resultSha256 = o.value(QStringLiteral("resultSha256")).toString();
    i.cacheKey = o.value(QStringLiteral("cacheKey")).toString();
    i.firmwareCodeSha256 = o.value(QStringLiteral("firmwareCodeSha256")).toString();
    i.firmwareVarsSha256 = o.value(QStringLiteral("firmwareVarsSha256")).toString();
    i.applicationSha256 = o.value(QStringLiteral("applicationSha256")).toString();
    i.applicationId = o.value(QStringLiteral("applicationId")).toString();
    i.entryMode = o.value(QStringLiteral("entryMode")).toString();
    i.qemuVersion = o.value(QStringLiteral("qemuVersion")).toString();
    i.startedAt = o.value(QStringLiteral("startedAt")).toString();
    i.finishedAt = o.value(QStringLiteral("finishedAt")).toString();
    i.durationMs = static_cast<qint64>(o.value(QStringLiteral("durationMs")).toDouble(0));
    i.preparationMs = static_cast<qint64>(o.value(QStringLiteral("preparationMs")).toDouble(0));
    i.qemuStartupMs = static_cast<qint64>(o.value(QStringLiteral("qemuStartupMs")).toDouble(0));
    i.timeToFirstMarkerMs = static_cast<qint64>(o.value(QStringLiteral("timeToFirstMarkerMs")).toDouble(0));
    i.serialBytes = static_cast<qint64>(o.value(QStringLiteral("serialBytes")).toDouble(0));
    i.serialTruncated = o.value(QStringLiteral("serialTruncated")).toBool(false);
    i.processCleanedUp = o.value(QStringLiteral("processCleanedUp")).toBool(false);
    for (const QJsonValue &v : o.value(QStringLiteral("markersFound")).toArray())
        i.markersFound.append(v.toString());
    for (const QJsonValue &v : o.value(QStringLiteral("markersMissing")).toArray())
        i.markersMissing.append(v.toString());
    for (const QJsonValue &v : o.value(QStringLiteral("phases")).toArray())
        i.phases.append(v.toString());
    for (const QJsonValue &v : o.value(QStringLiteral("acpiSignatures")).toArray())
        i.acpiSignatures.append(v.toString());
    for (const QJsonValue &v : o.value(QStringLiteral("smbiosStructureTypes")).toArray())
        i.smbiosStructureTypes.append(v.toString());
    for (const QJsonValue &v : o.value(QStringLiteral("qmpEventNames")).toArray())
        i.qmpEventNames.append(v.toString());
    i.memoryDescriptorCount = o.value(QStringLiteral("memoryDescriptorCount")).toInt(0);
    i.memoryOverlapCount = o.value(QStringLiteral("memoryOverlapCount")).toInt(0);
    i.memoryMalformedCount = o.value(QStringLiteral("memoryMalformedCount")).toInt(0);
    i.nvramAdded = o.value(QStringLiteral("nvramAdded")).toInt(0);
    i.nvramRemoved = o.value(QStringLiteral("nvramRemoved")).toInt(0);
    i.nvramModified = o.value(QStringLiteral("nvramModified")).toInt(0);
    i.nvramUnchanged = o.value(QStringLiteral("nvramUnchanged")).toInt(0);
    for (const QJsonValue &v : o.value(QStringLiteral("warnings")).toArray())
        i.warnings.append(v.toString());
    i.cacheProvenance = o.value(QStringLiteral("cacheProvenance")).toObject();
    i.effectiveConfiguration = o.value(QStringLiteral("effectiveConfiguration")).toObject();
    return i;
}

QJsonObject labCampaignResultToJson(const LabCampaignResult &r)
{
    QJsonArray items;
    for (const LabCampaignItemResult &i : r.items)
        items.append(labCampaignItemToJson(i));
    return QJsonObject{
        {QStringLiteral("schema"), r.schema},
        {QStringLiteral("ok"), r.ok},
        {QStringLiteral("error"), r.error},
        {QStringLiteral("campaignId"), r.campaignId},
        {QStringLiteral("manifestSha256"), r.manifestSha256},
        {QStringLiteral("state"), r.state},
        {QStringLiteral("startedAt"), r.startedAt},
        {QStringLiteral("finishedAt"), r.finishedAt},
        {QStringLiteral("durationMs"), static_cast<double>(r.durationMs)},
        {QStringLiteral("qemuVersion"), r.qemuVersion},
        {QStringLiteral("qemuExecutableSha256"), r.qemuExecutableSha256},
        {QStringLiteral("maxConcurrency"), r.maxConcurrency},
        {QStringLiteral("totalExperiments"), r.totalExperiments},
        {QStringLiteral("completedExperiments"), r.completedExperiments},
        {QStringLiteral("failedExperiments"), r.failedExperiments},
        {QStringLiteral("cachedExperiments"), r.cachedExperiments},
        {QStringLiteral("cancelledExperiments"), r.cancelledExperiments},
        {QStringLiteral("resourceEstimate"), r.resourceEstimate},
        {QStringLiteral("items"), items},
        {QStringLiteral("regressionMatrix"), r.regressionMatrix},
        {QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings)},
        {QStringLiteral("limitations"), QJsonArray::fromStringList(r.limitations)},
    };
}

LabCampaignResult labCampaignResultFromJson(const QJsonObject &o, QString *error)
{
    LabCampaignResult r;
    r.schema = o.value(QStringLiteral("schema")).toString();
    if (r.schema != QString::fromLatin1(kCampaignResultSchema)) {
        setErr(error, trCampaign("Unsupported campaign result schema."));
        return r;
    }
    r.ok = o.value(QStringLiteral("ok")).toBool(false);
    r.error = o.value(QStringLiteral("error")).toString();
    r.campaignId = o.value(QStringLiteral("campaignId")).toString();
    r.manifestSha256 = o.value(QStringLiteral("manifestSha256")).toString();
    r.state = o.value(QStringLiteral("state")).toString();
    r.startedAt = o.value(QStringLiteral("startedAt")).toString();
    r.finishedAt = o.value(QStringLiteral("finishedAt")).toString();
    r.durationMs = static_cast<qint64>(o.value(QStringLiteral("durationMs")).toDouble(0));
    r.qemuVersion = o.value(QStringLiteral("qemuVersion")).toString();
    r.qemuExecutableSha256 = o.value(QStringLiteral("qemuExecutableSha256")).toString();
    r.maxConcurrency = o.value(QStringLiteral("maxConcurrency")).toInt(1);
    r.totalExperiments = o.value(QStringLiteral("totalExperiments")).toInt(0);
    r.completedExperiments = o.value(QStringLiteral("completedExperiments")).toInt(0);
    r.failedExperiments = o.value(QStringLiteral("failedExperiments")).toInt(0);
    r.cachedExperiments = o.value(QStringLiteral("cachedExperiments")).toInt(0);
    r.cancelledExperiments = o.value(QStringLiteral("cancelledExperiments")).toInt(0);
    r.resourceEstimate = o.value(QStringLiteral("resourceEstimate")).toObject();
    r.regressionMatrix = o.value(QStringLiteral("regressionMatrix")).toObject();
    const QJsonArray ia = o.value(QStringLiteral("items")).toArray();
    for (int i = 0; i < ia.size() && i < kMaxExperiments; ++i)
        r.items.append(labCampaignItemFromJson(ia.at(i).toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("warnings")).toArray())
        r.warnings.append(v.toString());
    for (const QJsonValue &v : o.value(QStringLiteral("limitations")).toArray())
        r.limitations.append(v.toString());
    if (error)
        error->clear();
    return r;
}

QString campaignManifestSha256(const LabCampaignManifest &manifest)
{
    const QByteArray canon = canonicalJson(QJsonValue(labCampaignManifestToJson(manifest)));
    return canon.isEmpty() ? QString() : qualitySha256Hex(canon);
}

bool saveLabCampaignManifestFile(const QString &path, const LabCampaignManifest &m, bool overwrite, QString *error)
{
    const QByteArray bytes = QJsonDocument(labCampaignManifestToJson(m)).toJson(QJsonDocument::Indented);
    return labWriteFileAtomic(path, bytes, overwrite, false, error);
}

bool loadLabCampaignManifestFile(const QString &path, LabCampaignManifest &m, QString *error)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, 4 * 1024 * 1024, bytes, error))
        return false;
    QJsonParseError pe;
    const QJsonDocument d = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !d.isObject()) {
        setErr(error, trCampaign("Campaign manifest is not valid JSON."));
        return false;
    }
    m = labCampaignManifestFromJson(d.object(), nullptr);
    if (!validateLabCampaignManifest(m, error))
        return false;
    if (error)
        error->clear();
    return true;
}

bool saveLabCampaignResultFile(const QString &path, const LabCampaignResult &r, bool overwrite, QString *error)
{
    const QByteArray bytes = QJsonDocument(labCampaignResultToJson(r)).toJson(QJsonDocument::Indented);
    if (bytes.size() > 32 * 1024 * 1024) {
        setErr(error, trCampaign("Campaign result exceeds 32 MiB serialization bound."));
        return false;
    }
    return labWriteFileAtomic(path, bytes, overwrite, false, error);
}

bool loadLabCampaignResultFile(const QString &path, LabCampaignResult &r, QString *error)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, 32 * 1024 * 1024, bytes, error))
        return false;
    QJsonParseError pe;
    const QJsonDocument d = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !d.isObject()) {
        setErr(error, trCampaign("Campaign result is not valid JSON."));
        return false;
    }
    r = labCampaignResultFromJson(d.object(), error);
    if (r.schema != QString::fromLatin1(kCampaignResultSchema))
        return false;
    if (error)
        error->clear();
    return true;
}

bool createLabCampaignWorkspace(const QString &workspaceDir, const LabCampaignManifest &manifest,
                                QString *manifestPathOut, QString *resultPathOut, QString *error)
{
    QString err;
    if (!validateLabCampaignManifest(manifest, &err)) {
        setErr(error, err);
        return false;
    }
    const QJsonObject estimate = estimateLabCampaignResources(manifest, &err);
    if (estimate.isEmpty()) {
        setErr(error, err);
        return false;
    }
    const QFileInfo wi(workspaceDir);
    if (workspaceDir.trimmed().isEmpty() || (wi.exists() && wi.isSymLink())) {
        setErr(error, trCampaign("Campaign workspace path is empty or a symbolic link."));
        return false;
    }
    const QString ws = QDir(workspaceDir).absolutePath();
    const QString campaignsRoot = ws + QStringLiteral("/campaigns");
    const QString campaignDir = campaignsRoot + QLatin1Char('/') + manifest.id;
    if (QFileInfo::exists(campaignsRoot) && QFileInfo(campaignsRoot).isSymLink()) {
        setErr(error, trCampaign("Campaigns directory is a symbolic link."));
        return false;
    }
    if (QFileInfo::exists(campaignDir)) {
        setErr(error, trCampaign("Campaign directory already exists; refusing to overwrite."));
        return false;
    }
    if (!QDir().mkpath(campaignDir)) {
        setErr(error, trCampaign("Cannot create campaign workspace directory."));
        return false;
    }
    (void)::chmod(QFile::encodeName(ws).constData(), 0700);
    (void)::chmod(QFile::encodeName(campaignDir).constData(), 0700);
    const QString mpath = campaignDir + QStringLiteral("/campaign-manifest.json");
    const QString rpath = campaignDir + QStringLiteral("/campaign-result.json");
    if (!saveLabCampaignManifestFile(mpath, manifest, false, &err)) {
        setErr(error, err);
        return false;
    }
    LabCampaignResult initial;
    initial.campaignId = manifest.id;
    initial.manifestSha256 = campaignManifestSha256(manifest);
    initial.state = QStringLiteral("queued");
    initial.totalExperiments = estimate.value(QStringLiteral("experimentCount")).toInt();
    initial.resourceEstimate = estimate;
    initial.limitations = {trCampaign("Campaign result is a bounded record of isolated virtual experiment summaries. It is not a physical hardware measurement or a firmware bug conclusion.")};
    if (!saveLabCampaignResultFile(rpath, initial, false, &err)) {
        QFile::remove(mpath);
        QDir().rmdir(campaignDir);
        setErr(error, err);
        return false;
    }
    if (manifestPathOut)
        *manifestPathOut = mpath;
    if (resultPathOut)
        *resultPathOut = rpath;
    if (error)
        error->clear();
    return true;
}

QString labExperimentCacheKey(const LabExperimentProfile &profile, const QString &qemuVersion, const QString &qemuExecutableSha256,
                              QString *error)
{
    const QJsonObject semantics{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.campaign-cache-key.v1")},
        {QStringLiteral("cacheKeyVersion"), 1},
        {QStringLiteral("observationSchema"), QStringLiteral("firmwarescope.lab.experiment-result.v1")},
        {QStringLiteral("campaignManifestSchema"), QString::fromLatin1(kCampaignSchema)},
        {QStringLiteral("qemuVersion"), qemuVersion.left(64)},
        {QStringLiteral("qemuExecutableSha256"), qemuExecutableSha256.left(64)},
        {QStringLiteral("firmwareCodeSha256"), profile.firmwareCodeSha256},
        {QStringLiteral("firmwareVarsSha256"), profile.firmwareVarsSha256},
        {QStringLiteral("firmwareTrustClass"), profile.firmwareTrustClass},
        {QStringLiteral("applicationSha256"), profile.applicationSha256},
        {QStringLiteral("applicationId"), profile.applicationId},
        {QStringLiteral("entryMode"), profile.entryMode},
        {QStringLiteral("shellSha256"), profile.shellSha256},
        {QStringLiteral("machine"), profile.machine},
        {QStringLiteral("acceleration"), profile.acceleration},
        {QStringLiteral("cpuModel"), profile.cpuModel},
        {QStringLiteral("cpuCount"), profile.cpuCount},
        {QStringLiteral("memoryMiB"), profile.memoryMiB},
        {QStringLiteral("display"), profile.display},
        {QStringLiteral("timeoutMs"), profile.timeoutMs},
        {QStringLiteral("maxSerialBytes"), profile.maxSerialBytes},
        {QStringLiteral("sandbox"), profile.sandbox},
        {QStringLiteral("expectedMarkers"), QJsonArray::fromStringList(profile.expectedMarkers)},
        {QStringLiteral("requiredCapabilities"), QJsonArray::fromStringList(profile.requiredCapabilities)},
        {QStringLiteral("analysisOptions"), profile.analysisOptions},
    };
    const QByteArray canon = canonicalJson(QJsonValue(semantics), error);
    if (canon.isEmpty())
        return {};
    // Input identity must include actual workspace artifact digest; profile fields/hashes cover that identity.
    return qualitySha256Hex(canon);
}

LabCampaignResult runLabCampaign(const LabCampaignManifest &manifest, const LabCampaignRunOptions &options, const CancellationToken &token,
                                 const LabCampaignProgressFn &progress)
{
    LabCampaignResult result;
    result.schema = QString::fromLatin1(kCampaignResultSchema);
    result.campaignId = manifest.id;
    result.manifestSha256 = campaignManifestSha256(manifest);
    result.startedAt = nowUtc();
    result.state = QStringLiteral("failed");
    result.limitations = {
        trCampaign("Campaign execution only launches validated isolated QEMU/OVMF experiments using existing trust, argument-vector and cleanup restrictions; it never weakens isolation or executes arbitrary commands."),
        trCampaign("Cached results are historical recorded observations reused only after cache key/digest validation; they are marked cached=true, executed=false and are not newly executed experiments."),
        trCampaign("Observed differences in markers/phases/ACPI/SMBIOS/memory/NVRAM summaries are virtual observations only; timing/serial-length differences are classified as nondeterministic and never as firmware defects."),
    };
    QString err;
    if (!validateLabCampaignManifest(manifest, &err)) {
        result.error = err;
        result.finishedAt = nowUtc();
        return result;
    }
    QJsonObject estimate = estimateLabCampaignResources(manifest, &err);
    if (estimate.isEmpty() || !err.isEmpty()) {
        result.error = err.isEmpty() ? trCampaign("Campaign resource estimate failed.") : err;
        result.resourceEstimate = QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.campaign-estimate.v1")}, {QStringLiteral("ok"), false}, {QStringLiteral("error"), result.error}};
        result.finishedAt = nowUtc();
        return result;
    }
    result.resourceEstimate = estimate;
    result.totalExperiments = estimate.value(QStringLiteral("experimentCount")).toInt();
    const int effectiveConcurrency = options.maxConcurrencyOverride > 0 ? std::clamp(options.maxConcurrencyOverride, 1, kMaxConcurrency)
                                                                        : manifest.maxConcurrency;
    if (effectiveConcurrency != manifest.maxConcurrency) {
        int maxMem = 0;
        for (const LabCampaignVariant &v : manifest.variants)
            maxMem = std::max(maxMem, v.memoryMiB);
        if (maxMem * effectiveConcurrency > manifest.memoryBudgetMiB) {
            result.error = trCampaign("Requested concurrency %1 exceeds campaign memory budget %2 MiB.").arg(effectiveConcurrency).arg(manifest.memoryBudgetMiB);
            result.finishedAt = nowUtc();
            return result;
        }
    }
    result.maxConcurrency = effectiveConcurrency;
    const QFileInfo wi(options.workspaceDir);
    if (options.workspaceDir.trimmed().isEmpty() || wi.isSymLink()) {
        result.error = trCampaign("A safe, non-symlink laboratory workspace directory is required.");
        result.finishedAt = nowUtc();
        return result;
    }
    const QString ws = QDir(options.workspaceDir).absolutePath();
    if (!QDir().mkpath(ws + QStringLiteral("/experiments"))) {
        result.error = trCampaign("Cannot create laboratory workspace experiments directory.");
        result.finishedAt = nowUtc();
        return result;
    }
    if (!QStorageInfo(ws).isValid() || QStorageInfo(ws).bytesAvailable() < estimate.value(QStringLiteral("estimatedDiskBytes")).toDouble(0) + options.minFreeDiskBytes) {
        result.error = trCampaign("Insufficient free disk space for the estimated campaign footprint and safety margin.");
        result.finishedAt = nowUtc();
        return result;
    }
    // Build profile specifications and queue items.
    struct Spec {
        int index;
        LabCampaignVariant variant;
        int repeatIndex;
        LabExperimentProfile profile;
        QString buildError;
    };
    QVector<Spec> specs;
    int idx = 0;
    for (const LabCampaignVariant &v : manifest.variants) {
        for (int rep = 0; rep < v.repeats; ++rep) {
            Spec sp;
            sp.index = idx;
            sp.variant = v;
            sp.repeatIndex = rep;
            QString perr;
            if (!buildVariantProfile(manifest, v, ws, sp.profile, &perr))
                sp.buildError = perr.isEmpty() ? trCampaign("Cannot resolve trusted workspace application artifact.") : perr;
            specs.append(sp);
            LabCampaignItemResult item;
            item.index = idx;
            item.itemId = manifest.id.left(64) + QStringLiteral("-i%1").arg(idx);
            item.variantLabel = v.label;
            item.repeatIndex = rep;
            item.profileId = sp.profile.id;
            item.state = QStringLiteral("queued");
            item.executionMode = QStringLiteral("not_executed");
            result.items.append(item);
            ++idx;
        }
    }
    result.totalExperiments = specs.size();
    if (options.dryRun) {
        result.state = QStringLiteral("planned");
        result.ok = true;
        result.error.clear();
        result.finishedAt = nowUtc();
        result.durationMs = 0;
        if (!options.campaignDir.trimmed().isEmpty() && options.writeResultFile) {
            QDir().mkpath(options.campaignDir);
            QString werr;
            if (!saveLabCampaignResultFile(QDir(options.campaignDir).absolutePath() + QStringLiteral("/campaign-result.json"), result, true, &werr) && result.warnings.size() < 32)
                result.warnings.append(trCampaign("Cannot persist planned campaign result: %1").arg(werr.left(200)));
        }
        return result;
    }
    if (token.cancelled() || (options.control && options.control->stopRequested.load())) {
        result.state = QStringLiteral("cancelled");
        result.error = trCampaign("Campaign was cancelled before execution.");
        for (LabCampaignItemResult &i : result.items) {
            i.state = QStringLiteral("cancelled");
            i.error = result.error;
        }
        result.cancelledExperiments = result.items.size();
        result.finishedAt = nowUtc();
        return result;
    }
    const LabQemuCapabilities qemu = discoverLabQemu(options.qemuExecutable, token);
    if (!qemu.found) {
        result.error = qemu.error.isEmpty() ? trCampaign("QEMU capability discovery failed.") : qemu.error;
        result.finishedAt = nowUtc();
        return result;
    }
    QString qemuSha;
    qint64 qemuSize = 0;
    if (!labSha256File(qemu.executable, 256LL * 1024 * 1024, qemuSha, &qemuSize, &err)) {
        result.error = err.isEmpty() ? trCampaign("Cannot hash QEMU executable for cache identity.") : err;
        result.finishedAt = nowUtc();
        return result;
    }
    result.qemuVersion = qemu.version;
    result.qemuExecutableSha256 = qemuSha;
    const QString resultPath = options.campaignDir.trimmed().isEmpty()
                                   ? QString()
                                   : QDir(options.campaignDir).absolutePath() + QStringLiteral("/campaign-result.json");
    std::mutex mutex;
    result.state = QStringLiteral("running");
    int completedCount = 0;
    std::atomic<int> nextIndex{0};
    std::atomic<bool> abortRequested{false};
    auto persist = [&]() {
        if (resultPath.isEmpty() || !options.writeResultFile)
            return;
        QString werr;
        if (!saveLabCampaignResultFile(resultPath, result, true, &werr)) {
            if (result.warnings.size() < 32)
                result.warnings.append(trCampaign("Cannot persist campaign result: %1").arg(werr.left(200)));
        }
    };
    if (resultPath.isEmpty() || !options.writeResultFile) {
        // no persistence
    } else {
        QDir().mkpath(options.campaignDir);
        persist();
    }
    const int workerCount = std::max(1, std::min(effectiveConcurrency, static_cast<int>(specs.size())));
    const auto processItem = [&](int workIndex) {
        const Spec &sp = specs.at(workIndex);
        {
            std::lock_guard<std::mutex> lock(mutex);
            result.items[workIndex].state = QStringLiteral("running");
            persist();
        }
        LabCampaignItemResult item = result.items.at(workIndex);
        if (!sp.buildError.isEmpty()) {
            item.state = QStringLiteral("failed");
            item.error = sp.buildError;
            item.finishedAt = nowUtc();
            {
                std::lock_guard<std::mutex> lock(mutex);
                result.items[workIndex] = item;
                ++completedCount;
                persist();
                if (progress)
                    progress(result, completedCount, specs.size(), trCampaign("Experiment %1 failed artifact validation").arg(sp.index));
            }
            return;
        }
        QString cacheKey;
        QString cacheErr;
        if (qemu.version.isEmpty() || qemuSha.isEmpty())
            cacheErr = trCampaign("QEMU identity unavailable for caching.");
        else
            cacheKey = labExperimentCacheKey(sp.profile, qemu.version, qemuSha, &cacheErr);
        item.cacheKey = cacheKey;
        const bool force = manifest.forceRerun || options.forceRerun;
        if (manifest.useCache && !force && !cacheKey.isEmpty()) {
            LabCampaignItemResult cachedSummary;
            QString cachedResultRel;
            QJsonObject cacheProv;
            QString readErr;
            if (readCacheEntry(ws, cacheKey, cachedSummary, cachedResultRel, cacheProv, &readErr)) {
                LabCampaignItemResult reused = cachedSummary;
                reused.index = sp.index;
                reused.itemId = item.itemId;
                reused.variantLabel = sp.variant.label;
                reused.repeatIndex = sp.repeatIndex;
                reused.profileId = sp.profile.id;
                reused.cached = true;
                reused.executed = false;
                reused.executionMode = QStringLiteral("cached");
                reused.resultFile = cachedResultRel;
                reused.resultSha256 = cacheProv.value(QStringLiteral("resultSha256")).toString();
                reused.cacheKey = cacheKey;
                reused.cacheProvenance = cacheProv;
                reused.state = QStringLiteral("completed");
                reused.warnings = cachedSummary.warnings;
                if (!reused.warnings.contains(QStringLiteral("Cached historical observation; not a new execution.")))
                    reused.warnings.append(QStringLiteral("Cached historical observation; not a new execution."));
                touchCacheEntry(ws, cacheKey);
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    result.items[workIndex] = reused;
                    ++completedCount;
                    ++result.cachedExperiments;
                    if (result.warnings.size() >= 64 || result.warnings.contains(QStringLiteral("One or more results were reused from validated cache entries (historical observations, not new executions)."))) {
                    } else
                        result.warnings.append(QStringLiteral("One or more results were reused from validated cache entries (historical observations, not new executions)."));
                    persist();
                    if (progress)
                        progress(result, completedCount, specs.size(), trCampaign("Reused cached observation for experiment %1").arg(sp.index));
                }
                return;
            }
            if (!readErr.isEmpty() && readErr != trCampaign("Cache entry is absent or unsafe.")) {
                std::lock_guard<std::mutex> lock(mutex);
                if (result.warnings.size() < 32)
                    result.warnings.append(trCampaign("Cache entry rejected for rerun: %1").arg(readErr.left(200)));
            }
        }
        QStorageInfo storage(ws);
        if (!storage.isValid() || storage.bytesAvailable() < kEstimatedDiskPerExperiment + options.minFreeDiskBytes) {
            item.state = QStringLiteral("failed");
            item.error = trCampaign("Insufficient free disk space to launch the isolated experiment.");
            item.finishedAt = nowUtc();
            std::lock_guard<std::mutex> lock(mutex);
            result.items[workIndex] = item;
            ++completedCount;
            persist();
            if (progress)
                progress(result, completedCount, specs.size(), item.error);
            return;
        }
        LabRunOptions ro;
        ro.workspaceDir = ws;
        ro.qemuExecutable = options.qemuExecutable;
        ro.writeResult = true;
        ro.allowExplicitUserFirmware = options.allowExplicitUserFirmware;
        ro.explicitUserTrustReason = options.explicitUserTrustReason;
        CancellationToken expToken;
        std::atomic<bool> done{false};
        std::thread watcher([&]() {
            while (!done.load(std::memory_order_relaxed)) {
                if (token.cancelled() || (options.control && options.control->stopRequested.load()))
                    expToken.cancel();
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
        });
        LabExperimentResult r = runLabExperiment(sp.profile, ro, expToken, {});
        done.store(true);
        watcher.join();
        LabCampaignItemResult summary = summaryFromExperiment(r);
        item.experimentId = r.experimentId;
        item.state = r.state;
        if (item.state.isEmpty())
            item.state = QStringLiteral("failed");
        item.error = r.error;
        item.profileId = sp.profile.id;
        item.firmwareCodeSha256 = r.firmwareCodeSha256;
        item.firmwareVarsSha256 = r.firmwareVarsSha256;
        item.applicationSha256 = r.applicationSha256;
        item.applicationId = r.applicationId;
        item.entryMode = r.entryMode;
        item.qemuVersion = r.qemuVersion;
        item.startedAt = r.startedAt;
        item.finishedAt = r.finishedAt;
        item.durationMs = r.durationMs;
        item.preparationMs = r.preparationMs;
        item.qemuStartupMs = r.qemuStartupMs;
        item.timeToFirstMarkerMs = r.timeToFirstMarkerMs;
        item.serialBytes = r.serialBytes;
        item.serialTruncated = r.serialTruncated;
        item.processCleanedUp = r.processCleanedUp;
        item.markersFound = summary.markersFound;
        item.markersMissing = summary.markersMissing;
        item.phases = summary.phases;
        item.acpiSignatures = summary.acpiSignatures;
        item.smbiosStructureTypes = summary.smbiosStructureTypes;
        item.qmpEventNames = summary.qmpEventNames;
        item.memoryDescriptorCount = summary.memoryDescriptorCount;
        item.memoryOverlapCount = summary.memoryOverlapCount;
        item.memoryMalformedCount = summary.memoryMalformedCount;
        item.nvramAdded = summary.nvramAdded;
        item.nvramRemoved = summary.nvramRemoved;
        item.nvramModified = summary.nvramModified;
        item.nvramUnchanged = summary.nvramUnchanged;
        item.warnings = summary.warnings;
        item.effectiveConfiguration = summary.effectiveConfiguration;
        item.executed = true;
        item.cached = false;
        item.executionMode = QStringLiteral("executed");
        const QString relResult = QStringLiteral("experiments/%1/experiment-result.json").arg(r.experimentId);
        if (QFileInfo::exists(ws + QLatin1Char('/') + relResult)) {
            item.resultFile = relResult;
            QString rsha;
            qint64 rsize = 0;
            if (labSha256File(ws + QLatin1Char('/') + relResult, 16 * 1024 * 1024, rsha, &rsize, nullptr))
                item.resultSha256 = rsha;
        }
        if (r.ok && r.state == QStringLiteral("completed") && !r.serialTruncated && r.markersMissing.isEmpty() && manifest.useCache && !cacheKey.isEmpty()) {
            summary.experimentId = r.experimentId;
            summary.state = r.state;
            QString werr;
            if (!writeCacheEntry(ws, cacheKey, r, summary, qemu.version, qemuSha, &werr)) {
                if (item.warnings.size() < 32)
                    item.warnings.append(trCampaign("Result was not cached: %1").arg(werr.left(200)));
            }
        }
        {
            std::lock_guard<std::mutex> lock(mutex);
            result.items[workIndex] = item;
            ++completedCount;
            persist();
            if (progress)
                progress(result, completedCount, specs.size(), trCampaign("Experiment %1 finished with state %2").arg(sp.index).arg(item.state));
        }
    };
    auto worker = [&]() {
        while (!abortRequested.load(std::memory_order_relaxed)) {
            if (options.control) {
                if (options.control->stopRequested.load() || token.cancelled()) {
                    abortRequested.store(true);
                    break;
                }
                if (options.control->resumeRequested.load()) {
                    options.control->pauseRequested.store(false);
                    options.control->resumeRequested.store(false);
                }
                if (options.control->pauseRequested.load()) {
                    {
                        std::lock_guard<std::mutex> lock(mutex);
                        if (result.state == QStringLiteral("running"))
                            result.state = QStringLiteral("paused");
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(25));
                    continue;
                }
            } else if (token.cancelled()) {
                abortRequested.store(true);
                break;
            }
            const int wi = nextIndex.fetch_add(1);
            if (wi >= specs.size())
                break;
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (result.state == QStringLiteral("paused"))
                    result.state = QStringLiteral("running");
            }
            processItem(wi);
        }
    };
    std::vector<std::thread> threads;
    threads.reserve(static_cast<size_t>(workerCount));
    for (int w = 0; w < workerCount; ++w)
        threads.emplace_back(worker);
    for (std::thread &t : threads)
        t.join();
    const bool stopped = token.cancelled() || (options.control && options.control->stopRequested.load()) || abortRequested.load();
    int completed = 0, failed = 0, cached = 0, cancelled = 0;
    for (LabCampaignItemResult &i : result.items) {
        if (i.state == QStringLiteral("queued") || i.state == QStringLiteral("running")) {
            i.state = QStringLiteral("cancelled");
            i.error = trCampaign("Campaign cancelled before this experiment completed.");
        }
        if (i.state == QStringLiteral("completed")) {
            ++completed;
            if (i.cached)
                ++cached;
        } else if (i.state == QStringLiteral("cancelled")) {
            ++cancelled;
        } else {
            ++failed;
        }
    }
    result.completedExperiments = completed;
    result.failedExperiments = failed;
    result.cachedExperiments = cached;
    result.cancelledExperiments = cancelled;
    result.finishedAt = nowUtc();
    result.durationMs = QDateTime::fromString(result.startedAt, Qt::ISODateWithMs).msecsTo(QDateTime::fromString(result.finishedAt, Qt::ISODateWithMs));
    if (result.durationMs < 0)
        result.durationMs = 0;
    if (stopped && cancelled > 0) {
        result.state = QStringLiteral("cancelled");
        result.error = trCampaign("Campaign was cancelled; completed observations remain recorded with cache/cleanup provenance.");
        result.ok = false;
    } else if (failed == 0 && cancelled == 0) {
        result.state = QStringLiteral("completed");
        result.ok = true;
        result.error.clear();
    } else if (completed + cached > 0 && failed > 0) {
        result.state = QStringLiteral("completed_with_failures");
        result.ok = false;
        result.error = trCampaign("One or more campaign experiments failed, timed out or produced incomplete observations.");
    } else {
        result.state = QStringLiteral("failed");
        result.ok = false;
        result.error = trCampaign("All campaign experiments failed or were cancelled.");
    }
    result.regressionMatrix = analyzeLabCampaignRegression(manifest, result);
    persist();
    if (progress)
        progress(result, completedCount, specs.size(), trCampaign("Campaign finished with state %1").arg(result.state));
    return result;
}

QJsonObject reconcileInterruptedCampaign(const QString &campaignDir, QString *error)
{
    const QString dir = QDir(campaignDir).absolutePath();
    const QFileInfo di(dir);
    if (!di.exists() || di.isSymLink() || !di.isDir()) {
        setErr(error, trCampaign("Campaign directory is missing or unsafe."));
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), trCampaign("Campaign directory is missing or unsafe.")}};
    }
    const QString resultPath = dir + QStringLiteral("/campaign-result.json");
    QByteArray bytes;
    if (!labReadRegularFile(resultPath, 32 * 1024 * 1024, bytes, error))
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), error ? *error : trCampaign("Cannot read campaign result.")}};
    QJsonParseError pe;
    const QJsonDocument jd = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !jd.isObject()) {
        setErr(error, trCampaign("Campaign result is not valid JSON."));
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), trCampaign("Campaign result is not valid JSON.")}};
    }
    QJsonObject root = jd.object();
    const QString state = root.value(QStringLiteral("state")).toString();
    int interruptedCount = 0;
    if (state == QStringLiteral("running") || state == QStringLiteral("paused") || state == QStringLiteral("queued")) {
        QJsonArray items = root.value(QStringLiteral("items")).toArray();
        for (int i = 0; i < items.size(); ++i) {
            QJsonObject item = items.at(i).toObject();
            const QString s = item.value(QStringLiteral("state")).toString();
            if (s == QStringLiteral("running") || s == QStringLiteral("queued") || s == QStringLiteral("paused")) {
                item.insert(QStringLiteral("state"), QStringLiteral("interrupted"));
                if (item.value(QStringLiteral("error")).toString().isEmpty())
                    item.insert(QStringLiteral("error"), QStringLiteral("Campaign process stopped before this experiment completed; reconciled after restart."));
                items[i] = item;
                ++interruptedCount;
            }
        }
        root.insert(QStringLiteral("items"), items);
        root.insert(QStringLiteral("state"), QStringLiteral("interrupted"));
        root.insert(QStringLiteral("ok"), false);
        root.insert(QStringLiteral("error"), trCampaign("Campaign was interrupted; %1 queued/running item(s) marked interrupted. Rerun or retry failed experiments explicitly.").arg(interruptedCount));
        root.insert(QStringLiteral("finishedAt"), nowUtc());
        if (!labWriteFileAtomic(resultPath, QJsonDocument(root).toJson(QJsonDocument::Indented), true, false, error))
            return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), error ? *error : trCampaign("Cannot write reconciled campaign result.")}};
    }
    if (error)
        error->clear();
    return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.campaign-reconciliation.v1")},
                       {QStringLiteral("ok"), true},
                       {QStringLiteral("campaignId"), root.value(QStringLiteral("campaignId"))},
                       {QStringLiteral("previousState"), state},
                       {QStringLiteral("state"), root.value(QStringLiteral("state"))},
                       {QStringLiteral("interruptedItems"), interruptedCount},
                       {QStringLiteral("note"), trCampaign("Only campaign state records are reconciled; unrelated host processes are never signaled.")}};
}

QJsonObject analyzeLabCampaignRegression(const LabCampaignManifest &manifest, const LabCampaignResult &result)
{
    QJsonArray comparisons, repeatConsistency;
    QJsonObject summary{{QStringLiteral("comparedItems"), 0}, {QStringLiteral("noObservedDifference"), 0}, {QStringLiteral("nondeterministicDifference"), 0}, {QStringLiteral("semanticDifference"), 0}, {QStringLiteral("configurationDifference"), 0}, {QStringLiteral("observedRegression"), 0}, {QStringLiteral("failedExperiment"), 0}, {QStringLiteral("cachedItems"), 0}};
    int baselineIndex = -1;
    for (int i = 0; i < result.items.size(); ++i) {
        if (result.items.at(i).variantLabel == manifest.variants.first().label && result.items.at(i).repeatIndex == 0 && result.items.at(i).state == QStringLiteral("completed")) {
            baselineIndex = i;
            break;
        }
    }
    if (baselineIndex < 0) {
        for (int i = 0; i < result.items.size(); ++i) {
            if (result.items.at(i).state == QStringLiteral("completed")) {
                baselineIndex = i;
                break;
            }
        }
    }
    const bool hasBaseline = baselineIndex >= 0;
    if (hasBaseline) {
        const LabCampaignItemResult &base = result.items.at(baselineIndex);
        for (int i = 0; i < result.items.size(); ++i) {
            const LabCampaignItemResult &cur = result.items.at(i);
            QJsonObject row{{QStringLiteral("itemIndex"), i}, {QStringLiteral("itemId"), cur.itemId}, {QStringLiteral("variantLabel"), cur.variantLabel}, {QStringLiteral("repeatIndex"), cur.repeatIndex}, {QStringLiteral("baselineItemIndex"), baselineIndex}, {QStringLiteral("executed"), cur.executed}, {QStringLiteral("cached"), cur.cached}, {QStringLiteral("state"), cur.state}, {QStringLiteral("error"), cur.error}};
            QJsonArray diffs;
            if (cur.state != QStringLiteral("completed")) {
                row.insert(QStringLiteral("classification"), cur.state == QStringLiteral("cancelled") ? QStringLiteral("cancelled_experiment") : QStringLiteral("failed_experiment"));
                row.insert(QStringLiteral("observedRegression"), false);
                row.insert(QStringLiteral("semanticDifference"), false);
                row.insert(QStringLiteral("nondeterministicDifference"), false);
                row.insert(QStringLiteral("configurationDifference"), false);
                row.insert(QStringLiteral("explanation"), trCampaign("Experiment did not complete; no semantic comparison against baseline is claimed. This is a failed/incomplete experiment, not proof of a firmware defect."));
                summary[QStringLiteral("failedExperiment")] = summary.value(QStringLiteral("failedExperiment")).toInt() + 1;
                comparisons.append(row);
                continue;
            }
            if (i == baselineIndex) {
                row.insert(QStringLiteral("classification"), QStringLiteral("baseline"));
                row.insert(QStringLiteral("observedRegression"), false);
                row.insert(QStringLiteral("semanticDifference"), false);
                row.insert(QStringLiteral("nondeterministicDifference"), false);
                row.insert(QStringLiteral("configurationDifference"), false);
                row.insert(QStringLiteral("explanation"), trCampaign("Selected baseline observation for this campaign."));
                comparisons.append(row);
                continue;
            }
            bool configDiff = false;
            auto addConfig = [&](const QString &field, const QString &a, const QString &b) {
                if (a != b) {
                    configDiff = true;
                    diffs.append(QJsonObject{{QStringLiteral("field"), field}, {QStringLiteral("baseline"), a}, {QStringLiteral("current"), b}, {QStringLiteral("classification"), QStringLiteral("configuration_difference")}});
                }
            };
            if (cur.cached && cur.executionMode != QStringLiteral("cached")) {}
            addConfig(QStringLiteral("firmwareCodeSha256"), base.firmwareCodeSha256, cur.firmwareCodeSha256);
            addConfig(QStringLiteral("firmwareVarsSha256"), base.firmwareVarsSha256, cur.firmwareVarsSha256);
            addConfig(QStringLiteral("applicationSha256"), base.applicationSha256, cur.applicationSha256);
            addConfig(QStringLiteral("entryMode"), base.entryMode, cur.entryMode);
            addConfig(QStringLiteral("machine"), base.effectiveConfiguration.value(QStringLiteral("machine")).toString(), cur.effectiveConfiguration.value(QStringLiteral("machine")).toString());
            addConfig(QStringLiteral("acceleration"), base.effectiveConfiguration.value(QStringLiteral("acceleration")).toString(), cur.effectiveConfiguration.value(QStringLiteral("acceleration")).toString());
            addConfig(QStringLiteral("cpuModel"), base.effectiveConfiguration.value(QStringLiteral("cpuModel")).toString(), cur.effectiveConfiguration.value(QStringLiteral("cpuModel")).toString());
            addConfig(QStringLiteral("cpuCount"), QString::number(base.effectiveConfiguration.value(QStringLiteral("cpuCount")).toInt()), QString::number(cur.effectiveConfiguration.value(QStringLiteral("cpuCount")).toInt()));
            addConfig(QStringLiteral("memoryMiB"), QString::number(base.effectiveConfiguration.value(QStringLiteral("memoryMiB")).toInt()), QString::number(cur.effectiveConfiguration.value(QStringLiteral("memoryMiB")).toInt()));
            bool semantic = false;
            auto addSemanticSet = [&](const QString &field, const QStringList &a, const QStringList &b) {
                if (sortedUnique(a) != sortedUnique(b)) {
                    semantic = true;
                    diffs.append(QJsonObject{{QStringLiteral("field"), field}, {QStringLiteral("baseline"), QJsonArray::fromStringList(sortedUnique(a))}, {QStringLiteral("current"), QJsonArray::fromStringList(sortedUnique(b))}, {QStringLiteral("classification"), QStringLiteral("semantic_observation_difference")}});
                }
            };
            addSemanticSet(QStringLiteral("markersFound"), base.markersFound, cur.markersFound);
            addSemanticSet(QStringLiteral("markersMissing"), base.markersMissing, cur.markersMissing);
            addSemanticSet(QStringLiteral("phases"), base.phases, cur.phases);
            addSemanticSet(QStringLiteral("acpiSignatures"), base.acpiSignatures, cur.acpiSignatures);
            addSemanticSet(QStringLiteral("smbiosStructureTypes"), base.smbiosStructureTypes, cur.smbiosStructureTypes);
            const bool nvramDiff = base.nvramAdded != cur.nvramAdded || base.nvramRemoved != cur.nvramRemoved || base.nvramModified != cur.nvramModified || base.nvramUnchanged != cur.nvramUnchanged;
            if (nvramDiff) {
                semantic = true;
                diffs.append(QJsonObject{{QStringLiteral("field"), QStringLiteral("nvramDiffCounts")},
                                         {QStringLiteral("baseline"), QJsonObject{{QStringLiteral("added"), base.nvramAdded}, {QStringLiteral("removed"), base.nvramRemoved}, {QStringLiteral("modified"), base.nvramModified}, {QStringLiteral("unchanged"), base.nvramUnchanged}}},
                                         {QStringLiteral("current"), QJsonObject{{QStringLiteral("added"), cur.nvramAdded}, {QStringLiteral("removed"), cur.nvramRemoved}, {QStringLiteral("modified"), cur.nvramModified}, {QStringLiteral("unchanged"), cur.nvramUnchanged}}},
                                         {QStringLiteral("classification"), QStringLiteral("semantic_observation_difference")}});
            }
            const bool memDiff = base.memoryDescriptorCount != cur.memoryDescriptorCount || base.memoryOverlapCount != cur.memoryOverlapCount || base.memoryMalformedCount != cur.memoryMalformedCount;
            if (memDiff) {
                (configDiff ? diffs : diffs).append(QJsonObject{{QStringLiteral("field"), QStringLiteral("memorySummary")}, {QStringLiteral("baseline"), QJsonObject{{QStringLiteral("descriptors"), base.memoryDescriptorCount}, {QStringLiteral("overlaps"), base.memoryOverlapCount}, {QStringLiteral("malformed"), base.memoryMalformedCount}}}, {QStringLiteral("current"), QJsonObject{{QStringLiteral("descriptors"), cur.memoryDescriptorCount}, {QStringLiteral("overlaps"), cur.memoryOverlapCount}, {QStringLiteral("malformed"), cur.memoryMalformedCount}}}, {QStringLiteral("classification"), configDiff ? QStringLiteral("configuration_difference") : QStringLiteral("semantic_observation_difference")}});
                if (!configDiff)
                    semantic = true;
            }
            const bool timingDiff = base.durationMs != cur.durationMs || base.serialBytes != cur.serialBytes || base.qemuStartupMs != cur.qemuStartupMs || base.timeToFirstMarkerMs != cur.timeToFirstMarkerMs;
            if (timingDiff) {
                diffs.append(QJsonObject{{QStringLiteral("field"), QStringLiteral("timingAndSerialLength")},
                                         {QStringLiteral("baseline"), QJsonObject{{QStringLiteral("durationMs"), static_cast<double>(base.durationMs)}, {QStringLiteral("serialBytes"), static_cast<double>(base.serialBytes)}, {QStringLiteral("qemuStartupMs"), static_cast<double>(base.qemuStartupMs)}, {QStringLiteral("timeToFirstMarkerMs"), static_cast<double>(base.timeToFirstMarkerMs)}}},
                                         {QStringLiteral("current"), QJsonObject{{QStringLiteral("durationMs"), static_cast<double>(cur.durationMs)}, {QStringLiteral("serialBytes"), static_cast<double>(cur.serialBytes)}, {QStringLiteral("qemuStartupMs"), static_cast<double>(cur.qemuStartupMs)}, {QStringLiteral("timeToFirstMarkerMs"), static_cast<double>(cur.timeToFirstMarkerMs)}}},
                                         {QStringLiteral("classification"), QStringLiteral("nondeterministic_difference")}});
            }
            const bool observedRegression = semantic && (!base.markersFound.isEmpty() && cur.markersMissing.size() > base.markersMissing.size() || setDiff(base.phases, cur.phases).size() > setDiff(cur.phases, base.phases).size());
            QString classification = QStringLiteral("no_observed_difference");
            if (observedRegression)
                classification = QStringLiteral("observed_regression");
            else if (semantic && configDiff)
                classification = QStringLiteral("configuration_difference");
            else if (semantic)
                classification = QStringLiteral("semantic_observation_difference");
            else if (configDiff)
                classification = QStringLiteral("configuration_difference");
            else if (timingDiff)
                classification = QStringLiteral("nondeterministic_difference");
            row.insert(QStringLiteral("classification"), classification);
            row.insert(QStringLiteral("observedRegression"), observedRegression);
            row.insert(QStringLiteral("semanticDifference"), semantic);
            row.insert(QStringLiteral("configurationDifference"), configDiff);
            row.insert(QStringLiteral("nondeterministicDifference"), timingDiff);
            row.insert(QStringLiteral("differences"), diffs);
            row.insert(QStringLiteral("explanation"), observedRegression
                                                          ? trCampaign("Observed virtual marker/phase difference relative to baseline. This is an observed regression candidate in bounded virtual observations, not proof of a firmware defect or physical behavior.")
                                                          : (semantic ? trCampaign("Virtual observation summaries differ from baseline; inspect configuration and evidence before attributing cause.")
                                                                      : (configDiff ? trCampaign("Execution configuration differs from baseline; differences are not attributed to firmware behavior.")
                                                                                    : (timingDiff ? trCampaign("Semantic observations match baseline; only timing/serial-length values differ (nondeterministic).")
                                                                                                  : trCampaign("No difference observed within recorded bounded virtual observation summaries; this does not prove complete behavioral equivalence.")))));
            if (classification == QStringLiteral("no_observed_difference"))
                summary[QStringLiteral("noObservedDifference")] = summary.value(QStringLiteral("noObservedDifference")).toInt() + 1;
            if (classification == QStringLiteral("nondeterministic_difference"))
                summary[QStringLiteral("nondeterministicDifference")] = summary.value(QStringLiteral("nondeterministicDifference")).toInt() + 1;
            if (semantic)
                summary[QStringLiteral("semanticDifference")] = summary.value(QStringLiteral("semanticDifference")).toInt() + 1;
            if (configDiff)
                summary[QStringLiteral("configurationDifference")] = summary.value(QStringLiteral("configurationDifference")).toInt() + 1;
            if (observedRegression)
                summary[QStringLiteral("observedRegression")] = summary.value(QStringLiteral("observedRegression")).toInt() + 1;
            if (cur.cached)
                summary[QStringLiteral("cachedItems")] = summary.value(QStringLiteral("cachedItems")).toInt() + 1;
            summary[QStringLiteral("comparedItems")] = summary.value(QStringLiteral("comparedItems")).toInt() + 1;
            comparisons.append(row);
        }
    }
    // Repeat consistency per variant label (semantic signature equality).
    for (const LabCampaignVariant &v : manifest.variants) {
        QJsonArray sigs;
        QStringList sigList;
        bool anyExecuted = false;
        for (const LabCampaignItemResult &i : result.items) {
            if (i.variantLabel != v.label || i.state != QStringLiteral("completed"))
                continue;
            sigList.append(regressionSignature(i));
            anyExecuted = anyExecuted || i.executed;
        }
        const bool consistent = !sigList.isEmpty() && std::all_of(sigList.begin(), sigList.end(), [&](const QString &s) { return s == sigList.first(); });
        repeatConsistency.append(QJsonObject{{QStringLiteral("variantLabel"), v.label}, {QStringLiteral("completedRepeats"), sigList.size()}, {QStringLiteral("semanticSignatureConsistent"), consistent}, {QStringLiteral("anyNewlyExecuted"), anyExecuted}, {QStringLiteral("note"), consistent ? trCampaign("Recorded semantic summaries are identical across repeats; timing remains nondeterministic and cache reuse is excluded from execution claims.") : trCampaign("Semantic summaries differ across repeats or were incomplete; inspect per-item diagnostics.")}});
    }
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.campaign-regression.v1")},
        {QStringLiteral("ok"), true},
        {QStringLiteral("campaignId"), result.campaignId},
        {QStringLiteral("baselineItemIndex"), baselineIndex},
        {QStringLiteral("baselineAvailable"), hasBaseline},
        {QStringLiteral("summary"), summary},
        {QStringLiteral("comparisons"), comparisons},
        {QStringLiteral("repeatConsistency"), repeatConsistency},
        {QStringLiteral("limitations"), QJsonArray{
                                            trCampaign("Regression classifications apply only to bounded recorded virtual observations (markers, phases, guest ACPI/SMBIOS/memory summaries, NVRAM metadata and timing). They never prove physical hardware behavior, security impact or firmware defects."),
                                            trCampaign("Timing and serial-length differences are separated as nondeterministic observations rather than semantic regressions."),
                                            trCampaign("Cached historical observations are labelled cached=true/executed=false and excluded from new-execution claims; baseline differences involving cached items preserve that provenance."),
                                        }},
    };
}

QJsonObject compareLabCampaignResults(const LabCampaignResult &left, const LabCampaignResult &right)
{
    QJsonArray rows;
    QJsonObject counts{{QStringLiteral("compared"), 0}, {QStringLiteral("semanticDifference"), 0}, {QStringLiteral("nondeterministicDifference"), 0}, {QStringLiteral("configurationDifference"), 0}, {QStringLiteral("failedOrIncomplete"), 0}, {QStringLiteral("sameSemanticSummary"), 0}};
    const int n = std::min(left.items.size(), right.items.size());
    for (int i = 0; i < n; ++i) {
        const LabCampaignItemResult &a = left.items.at(i), &b = right.items.at(i);
        QJsonArray diffs;
        const bool failed = a.state != QStringLiteral("completed") || b.state != QStringLiteral("completed");
        if (failed) {
            counts[QStringLiteral("failedOrIncomplete")] = counts.value(QStringLiteral("failedOrIncomplete")).toInt() + 1;
        } else {
            const bool semantic = regressionSignature(a) != regressionSignature(b);
            if (semantic)
                counts[QStringLiteral("semanticDifference")] = counts.value(QStringLiteral("semanticDifference")).toInt() + 1;
            else
                counts[QStringLiteral("sameSemanticSummary")] = counts.value(QStringLiteral("sameSemanticSummary")).toInt() + 1;
            if (a.durationMs != b.durationMs || a.serialBytes != b.serialBytes || a.qemuStartupMs != b.qemuStartupMs || a.timeToFirstMarkerMs != b.timeToFirstMarkerMs) {
                counts[QStringLiteral("nondeterministicDifference")] = counts.value(QStringLiteral("nondeterministicDifference")).toInt() + 1;
                diffs.append(QJsonObject{{QStringLiteral("field"), QStringLiteral("timingAndSerialLength")}, {QStringLiteral("classification"), QStringLiteral("nondeterministic_difference")}});
            }
            if (semantic)
                diffs.append(QJsonObject{{QStringLiteral("field"), QStringLiteral("semanticObservationSummary")}, {QStringLiteral("classification"), QStringLiteral("semantic_observation_difference")}});
            if (a.firmwareCodeSha256 != b.firmwareCodeSha256 || a.applicationSha256 != b.applicationSha256 || a.entryMode != b.entryMode) {
                counts[QStringLiteral("configurationDifference")] = counts.value(QStringLiteral("configurationDifference")).toInt() + 1;
                diffs.append(QJsonObject{{QStringLiteral("field"), QStringLiteral("identity/configuration")}, {QStringLiteral("classification"), QStringLiteral("configuration_difference")}});
            }
        }
        rows.append(QJsonObject{{QStringLiteral("index"), i}, {QStringLiteral("leftItemId"), a.itemId}, {QStringLiteral("rightItemId"), b.itemId}, {QStringLiteral("leftExperimentId"), a.experimentId}, {QStringLiteral("rightExperimentId"), b.experimentId}, {QStringLiteral("leftState"), a.state}, {QStringLiteral("rightState"), b.state}, {QStringLiteral("leftCached"), a.cached}, {QStringLiteral("rightCached"), b.cached}, {QStringLiteral("differences"), diffs}});
        counts[QStringLiteral("compared")] = counts.value(QStringLiteral("compared")).toInt() + 1;
    }
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.campaign-comparison.v1")},
        {QStringLiteral("ok"), true},
        {QStringLiteral("leftCampaignId"), left.campaignId},
        {QStringLiteral("rightCampaignId"), right.campaignId},
        {QStringLiteral("summary"), counts},
        {QStringLiteral("rows"), rows},
        {QStringLiteral("limitations"), QJsonArray{
                                            QStringLiteral("Campaign comparison compares bounded per-item virtual observation summaries. It does not establish complete behavioral equivalence, physical behavior or firmware defects."),
                                            QStringLiteral("Cached items are historical observations; comparisons preserve cached/executed provenance per side."),
                                        }},
    };
}

} // namespace fs
