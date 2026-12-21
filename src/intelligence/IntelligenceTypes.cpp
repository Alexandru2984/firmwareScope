#include "intelligence/IntelligenceTypes.h"

#include "core/Hash.h"

#include <QCryptographicHash>
#include <QJsonDocument>
#include <QRegularExpression>

#include <algorithm>

namespace fs {
namespace {

QStringList stringListFromJson(const QJsonValue &v)
{
    QStringList out;
    for (const QJsonValue &item : v.toArray()) {
        if (out.size() >= 4096)
            break;
        if (item.isString())
            out.append(item.toString());
    }
    return out;
}

QJsonArray stringListToJson(const QStringList &list)
{
    QJsonArray out;
    for (const QString &s : list)
        out.append(s);
    return out;
}

} // namespace

QString normalizeFirmwarePath(const QString &path)
{
    QString input = path;
    input.replace(QLatin1Char('\\'), QLatin1Char('/'));
    const QStringList parts = input.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    QStringList out;
    for (const QString &raw : parts) {
        if (raw == QStringLiteral(".") || raw.isEmpty())
            continue;
        if (raw == QStringLiteral("..")) {
            if (!out.isEmpty())
                out.removeLast();
            continue;
        }
        QString clean;
        clean.reserve(raw.size());
        for (const QChar c : raw) {
            if (clean.size() >= 1024)
                break;
            if (c.unicode() < 0x20 || c.unicode() == 0x7f)
                clean.append(QLatin1Char('_'));
            else
                clean.append(c);
        }
        if (clean.isEmpty())
            continue;
        while (out.join(QLatin1Char('/')).size() + clean.size() + 1 > 1024 && !out.isEmpty())
            out.removeLast();
        if (out.join(QLatin1Char('/')).size() + clean.size() + 1 <= 1024)
            out.append(clean);
    }
    if (out.isEmpty())
        return QStringLiteral("/");
    return QLatin1Char('/') + out.join(QLatin1Char('/'));
}

QString stableIntelFindingId(const QString &ruleId, const QString &subjectKey)
{
    const QByteArray material = ruleId.toUtf8() + '\n' + subjectKey.toUtf8();
    const QByteArray digest = QCryptographicHash::hash(material, QCryptographicHash::Sha256).toHex();
    return QStringLiteral("FSI-") + QString::fromLatin1(digest.left(16)).toUpper();
}

QString intelligenceJsonDigest(const QJsonObject &object)
{
    const QByteArray bytes = QJsonDocument(object).toJson(QJsonDocument::Compact);
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

QString boundedEvidenceText(const QString &text, int maxLength)
{
    const int bound = std::clamp(maxLength, 16, 4096);
    QString out;
    out.reserve(std::min(text.size(), qsizetype(bound)));
    bool lastSpace = false;
    for (const QChar c : text) {
        if (out.size() >= bound)
            break;
        if (c.isSpace() || c.unicode() < 0x20 || c.unicode() == 0x7f) {
            if (!lastSpace) {
                out.append(QLatin1Char(' '));
                lastSpace = true;
            }
            continue;
        }
        lastSpace = false;
        out.append(c);
    }
    out = out.trimmed();
    if (text.size() > bound)
        out = out.left(std::max(0, bound - 3)) + QStringLiteral("...");
    return out;
}

bool modeIsSetuid(uint32_t mode)
{
    return (mode & 04000u) != 0;
}

bool modeIsSetgid(uint32_t mode)
{
    return (mode & 02000u) != 0;
}

bool modeIsWorldWritable(uint32_t mode)
{
    return (mode & 0002u) != 0;
}

bool modeIsExecutable(uint32_t mode)
{
    return (mode & 0111u) != 0;
}

QString modeOctal(uint32_t mode)
{
    return QStringLiteral("0%1").arg(mode & 07777u, 4, 8, QLatin1Char('0'));
}

QString intelligenceHtmlEscape(const QString &text)
{
    QString out;
    out.reserve(text.size() + 32);
    for (const QChar c : text) {
        switch (c.unicode()) {
        case '&': out += QStringLiteral("&amp;"); break;
        case '<': out += QStringLiteral("&lt;"); break;
        case '>': out += QStringLiteral("&gt;"); break;
        case '"': out += QStringLiteral("&quot;"); break;
        case '\'': out += QStringLiteral("&#39;"); break;
        default:
            if (c.unicode() < 0x20 && c != '\n' && c != '\t' && c != '\r')
                out += QLatin1Char(' ');
            else
                out += c;
        }
    }
    return out;
}

QJsonObject FirmwareEvidenceRef::toJson() const
{
    QJsonObject o;
    o.insert(QStringLiteral("kind"), kind);
    o.insert(QStringLiteral("label"), label);
    o.insert(QStringLiteral("path"), path);
    o.insert(QStringLiteral("nodeIndex"), nodeIndex);
    o.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(offset, 0, 16));
    o.insert(QStringLiteral("offsetValue"), static_cast<double>(offset));
    o.insert(QStringLiteral("length"), static_cast<double>(length));
    o.insert(QStringLiteral("sha256"), sha256);
    o.insert(QStringLiteral("provenance"), provenance);
    o.insert(QStringLiteral("detail"), detail);
    o.insert(QStringLiteral("confidence"), confidence);
    return o;
}

FirmwareEvidenceRef FirmwareEvidenceRef::fromJson(const QJsonObject &o)
{
    FirmwareEvidenceRef r;
    r.kind = o.value(QStringLiteral("kind")).toString();
    r.label = o.value(QStringLiteral("label")).toString();
    r.path = o.value(QStringLiteral("path")).toString();
    r.nodeIndex = o.value(QStringLiteral("nodeIndex")).toInt(-1);
    r.offset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("offsetValue")).toDouble()));
    r.length = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("length")).toDouble()));
    r.sha256 = o.value(QStringLiteral("sha256")).toString();
    r.provenance = o.value(QStringLiteral("provenance")).toString();
    r.detail = o.value(QStringLiteral("detail")).toString();
    r.confidence = o.value(QStringLiteral("confidence")).toString();
    return r;
}

QJsonObject FirmwareFinding::toJson() const
{
    QJsonObject o;
    o.insert(QStringLiteral("id"), id);
    o.insert(QStringLiteral("ruleId"), ruleId);
    o.insert(QStringLiteral("title"), title);
    o.insert(QStringLiteral("category"), category);
    o.insert(QStringLiteral("severity"), severity);
    o.insert(QStringLiteral("severityExplanation"), severityExplanation);
    o.insert(QStringLiteral("confidence"), confidence);
    o.insert(QStringLiteral("confidenceExplanation"), confidenceExplanation);
    o.insert(QStringLiteral("affectedPath"), affectedPath);
    o.insert(QStringLiteral("affectedComponent"), affectedComponent);
    o.insert(QStringLiteral("subjectKey"), subjectKey);
    o.insert(QStringLiteral("explanation"), explanation);
    o.insert(QStringLiteral("remediation"), remediation);
    o.insert(QStringLiteral("limitations"), stringListToJson(limitations));
    o.insert(QStringLiteral("tags"), stringListToJson(tags));
    QJsonArray ev;
    for (const FirmwareEvidenceRef &e : evidence)
        ev.append(e.toJson());
    o.insert(QStringLiteral("evidence"), ev);
    return o;
}

FirmwareFinding FirmwareFinding::fromJson(const QJsonObject &o)
{
    FirmwareFinding f;
    f.id = o.value(QStringLiteral("id")).toString();
    f.ruleId = o.value(QStringLiteral("ruleId")).toString();
    f.title = o.value(QStringLiteral("title")).toString();
    f.category = o.value(QStringLiteral("category")).toString();
    f.severity = o.value(QStringLiteral("severity")).toString();
    f.severityExplanation = o.value(QStringLiteral("severityExplanation")).toString();
    f.confidence = o.value(QStringLiteral("confidence")).toString();
    f.confidenceExplanation = o.value(QStringLiteral("confidenceExplanation")).toString();
    f.affectedPath = o.value(QStringLiteral("affectedPath")).toString();
    f.affectedComponent = o.value(QStringLiteral("affectedComponent")).toString();
    f.subjectKey = o.value(QStringLiteral("subjectKey")).toString();
    f.explanation = o.value(QStringLiteral("explanation")).toString();
    f.remediation = o.value(QStringLiteral("remediation")).toString();
    f.limitations = stringListFromJson(o.value(QStringLiteral("limitations")));
    f.tags = stringListFromJson(o.value(QStringLiteral("tags")));
    for (const QJsonValue &v : o.value(QStringLiteral("evidence")).toArray())
        f.evidence.append(FirmwareEvidenceRef::fromJson(v.toObject()));
    return f;
}

QJsonObject FirmwareRuleInfo::toJson() const
{
    return QJsonObject{{QStringLiteral("ruleId"), ruleId},
                       {QStringLiteral("title"), title},
                       {QStringLiteral("category"), category},
                       {QStringLiteral("defaultSeverity"), defaultSeverity},
                       {QStringLiteral("defaultConfidence"), defaultConfidence},
                       {QStringLiteral("description"), description},
                       {QStringLiteral("remediation"), remediation},
                       {QStringLiteral("limitations"), stringListToJson(limitations)},
                       {QStringLiteral("source"), source},
                       {QStringLiteral("version"), version}};
}

FirmwareRuleInfo FirmwareRuleInfo::fromJson(const QJsonObject &o)
{
    FirmwareRuleInfo r;
    r.ruleId = o.value(QStringLiteral("ruleId")).toString();
    r.title = o.value(QStringLiteral("title")).toString();
    r.category = o.value(QStringLiteral("category")).toString();
    r.defaultSeverity = o.value(QStringLiteral("defaultSeverity")).toString();
    r.defaultConfidence = o.value(QStringLiteral("defaultConfidence")).toString();
    r.description = o.value(QStringLiteral("description")).toString();
    r.remediation = o.value(QStringLiteral("remediation")).toString();
    r.limitations = stringListFromJson(o.value(QStringLiteral("limitations")));
    r.source = o.value(QStringLiteral("source")).toString();
    r.version = o.value(QStringLiteral("version")).toString();
    return r;
}

QJsonObject FirmwareArtifactNode::toJson() const
{
    QJsonObject o;
    o.insert(QStringLiteral("index"), index);
    o.insert(QStringLiteral("parent"), parent);
    o.insert(QStringLiteral("depth"), depth);
    o.insert(QStringLiteral("id"), id);
    o.insert(QStringLiteral("kind"), kind);
    o.insert(QStringLiteral("name"), name);
    o.insert(QStringLiteral("path"), path);
    o.insert(QStringLiteral("formatId"), formatId);
    o.insert(QStringLiteral("description"), description);
    o.insert(QStringLiteral("provenance"), provenance);
    o.insert(QStringLiteral("fileType"), fileType);
    o.insert(QStringLiteral("linkTarget"), linkTarget);
    o.insert(QStringLiteral("originalOffset"), hasOriginalOffset ? QStringLiteral("0x%1").arg(originalOffset, 0, 16) : QString());
    o.insert(QStringLiteral("originalOffsetValue"), hasOriginalOffset ? QJsonValue(static_cast<double>(originalOffset)) : QJsonValue());
    o.insert(QStringLiteral("sourceOffset"), QStringLiteral("0x%1").arg(sourceOffset, 0, 16));
    o.insert(QStringLiteral("sourceOffsetValue"), static_cast<double>(sourceOffset));
    o.insert(QStringLiteral("size"), static_cast<double>(size));
    o.insert(QStringLiteral("derived"), derived);
    o.insert(QStringLiteral("directSourceMapping"), directSourceMapping);
    o.insert(QStringLiteral("executable"), executable);
    o.insert(QStringLiteral("truncated"), truncated);
    o.insert(QStringLiteral("hashTruncated"), hashTruncated);
    o.insert(QStringLiteral("mode"), modeOctal(mode));
    o.insert(QStringLiteral("modeValue"), static_cast<int>(mode));
    o.insert(QStringLiteral("uid"), static_cast<int>(uid));
    o.insert(QStringLiteral("gid"), static_cast<int>(gid));
    if (mtime > 0)
        o.insert(QStringLiteral("mtime"), static_cast<double>(mtime));
    o.insert(QStringLiteral("sha256"), sha256);
    o.insert(QStringLiteral("warnings"), stringListToJson(warnings));
    o.insert(QStringLiteral("attributes"), attributes);
    return o;
}

FirmwareArtifactNode FirmwareArtifactNode::fromJson(const QJsonObject &o)
{
    FirmwareArtifactNode n;
    n.index = o.value(QStringLiteral("index")).toInt(-1);
    n.parent = o.value(QStringLiteral("parent")).toInt(-1);
    n.depth = o.value(QStringLiteral("depth")).toInt();
    n.id = o.value(QStringLiteral("id")).toString();
    n.kind = o.value(QStringLiteral("kind")).toString();
    n.name = o.value(QStringLiteral("name")).toString();
    n.path = o.value(QStringLiteral("path")).toString();
    n.formatId = o.value(QStringLiteral("formatId")).toString();
    n.description = o.value(QStringLiteral("description")).toString();
    n.provenance = o.value(QStringLiteral("provenance")).toString();
    n.fileType = o.value(QStringLiteral("fileType")).toString();
    n.linkTarget = o.value(QStringLiteral("linkTarget")).toString();
    n.hasOriginalOffset = o.contains(QStringLiteral("originalOffsetValue")) && !o.value(QStringLiteral("originalOffsetValue")).isNull();
    n.originalOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("originalOffsetValue")).toDouble()));
    if (!n.hasOriginalOffset) {
        bool ok = false;
        const QString hex = o.value(QStringLiteral("originalOffset")).toString();
        const uint64_t parsed = hex.startsWith(QStringLiteral("0x")) ? hex.mid(2).toULongLong(&ok, 16) : 0;
        if (ok) {
            n.originalOffset = parsed;
            n.hasOriginalOffset = true;
        }
    }
    n.sourceOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("sourceOffsetValue")).toDouble()));
    if (n.sourceOffset == 0) {
        qulonglong parsed = 0;
        const QString hex = o.value(QStringLiteral("sourceOffset")).toString();
        if (hex.startsWith(QStringLiteral("0x")))
            parsed = hex.mid(2).toULongLong(nullptr, 16);
        n.sourceOffset = static_cast<uint64_t>(parsed);
    }
    n.size = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("size")).toDouble()));
    n.derived = o.value(QStringLiteral("derived")).toBool();
    n.directSourceMapping = o.value(QStringLiteral("directSourceMapping")).toBool();
    n.executable = o.value(QStringLiteral("executable")).toBool();
    n.truncated = o.value(QStringLiteral("truncated")).toBool();
    n.hashTruncated = o.value(QStringLiteral("hashTruncated")).toBool();
    n.mode = static_cast<uint32_t>(std::max(0, o.value(QStringLiteral("modeValue")).toInt()));
    if (n.mode == 0) {
        bool ok = false;
        const QString octal = o.value(QStringLiteral("mode")).toString();
        const uint parsed = octal.startsWith(QLatin1Char('0')) ? octal.mid(1).toUInt(&ok, 8) : 0;
        if (ok)
            n.mode = static_cast<uint32_t>(parsed);
    }
    n.uid = static_cast<uint32_t>(std::max(0, o.value(QStringLiteral("uid")).toInt()));
    n.gid = static_cast<uint32_t>(std::max(0, o.value(QStringLiteral("gid")).toInt()));
    n.mtime = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("mtime")).toDouble()));
    n.sha256 = o.value(QStringLiteral("sha256")).toString();
    n.warnings = stringListFromJson(o.value(QStringLiteral("warnings")));
    n.attributes = o.value(QStringLiteral("attributes")).toObject();
    return n;
}

QJsonObject FirmwareInventoryEntry::toJson() const
{
    return QJsonObject{{QStringLiteral("path"), path},
                       {QStringLiteral("className"), className},
                       {QStringLiteral("category"), category},
                       {QStringLiteral("size"), static_cast<double>(size)},
                       {QStringLiteral("sha256"), sha256},
                       {QStringLiteral("hashComplete"), hashComplete},
                       {QStringLiteral("hashTruncated"), hashTruncated},
                       {QStringLiteral("mode"), modeOctal(mode)},
                       {QStringLiteral("modeValue"), static_cast<int>(mode)},
                       {QStringLiteral("uid"), static_cast<int>(uid)},
                       {QStringLiteral("gid"), static_cast<int>(gid)},
                       {QStringLiteral("executable"), executable},
                       {QStringLiteral("setuid"), setuid},
                       {QStringLiteral("setgid"), setgid},
                       {QStringLiteral("worldWritable"), worldWritable},
                       {QStringLiteral("fileType"), fileType},
                       {QStringLiteral("formatId"), formatId},
                       {QStringLiteral("linkTarget"), linkTarget},
                       {QStringLiteral("nodeIndex"), nodeIndex},
                       {QStringLiteral("parentIndex"), parentIndex},
                       {QStringLiteral("provenance"), provenance},
                       {QStringLiteral("confidence"), confidence},
                       {QStringLiteral("derived"), derived},
                       {QStringLiteral("warnings"), stringListToJson(warnings)}};
}

FirmwareInventoryEntry FirmwareInventoryEntry::fromJson(const QJsonObject &o)
{
    FirmwareInventoryEntry e;
    e.path = o.value(QStringLiteral("path")).toString();
    e.className = o.value(QStringLiteral("className")).toString();
    e.category = o.value(QStringLiteral("category")).toString();
    e.size = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("size")).toDouble()));
    e.sha256 = o.value(QStringLiteral("sha256")).toString();
    e.hashComplete = o.value(QStringLiteral("hashComplete")).toBool();
    e.hashTruncated = o.value(QStringLiteral("hashTruncated")).toBool();
    e.mode = static_cast<uint32_t>(std::max(0, o.value(QStringLiteral("modeValue")).toInt()));
    e.uid = static_cast<uint32_t>(std::max(0, o.value(QStringLiteral("uid")).toInt()));
    e.gid = static_cast<uint32_t>(std::max(0, o.value(QStringLiteral("gid")).toInt()));
    e.executable = o.value(QStringLiteral("executable")).toBool();
    e.setuid = o.value(QStringLiteral("setuid")).toBool();
    e.setgid = o.value(QStringLiteral("setgid")).toBool();
    e.worldWritable = o.value(QStringLiteral("worldWritable")).toBool();
    e.fileType = o.value(QStringLiteral("fileType")).toString();
    e.formatId = o.value(QStringLiteral("formatId")).toString();
    e.linkTarget = o.value(QStringLiteral("linkTarget")).toString();
    e.nodeIndex = o.value(QStringLiteral("nodeIndex")).toInt(-1);
    e.parentIndex = o.value(QStringLiteral("parentIndex")).toInt(-1);
    e.provenance = o.value(QStringLiteral("provenance")).toString();
    e.confidence = o.value(QStringLiteral("confidence")).toString();
    e.derived = o.value(QStringLiteral("derived")).toBool();
    e.warnings = stringListFromJson(o.value(QStringLiteral("warnings")));
    return e;
}

QJsonObject FirmwareSectionRecord::toJson() const
{
    QJsonObject o{{QStringLiteral("name"), name},
                  {QStringLiteral("virtualAddress"), QStringLiteral("0x%1").arg(virtualAddress, 0, 16)},
                  {QStringLiteral("virtualAddressValue"), static_cast<double>(virtualAddress)},
                  {QStringLiteral("virtualSize"), static_cast<double>(virtualSize)},
                  {QStringLiteral("rawOffset"), QStringLiteral("0x%1").arg(rawOffset, 0, 16)},
                  {QStringLiteral("rawOffsetValue"), static_cast<double>(rawOffset)},
                  {QStringLiteral("rawSize"), static_cast<double>(rawSize)},
                  {QStringLiteral("flags"), static_cast<double>(flags)},
                  {QStringLiteral("flagsText"), flagsText},
                  {QStringLiteral("readable"), readable},
                  {QStringLiteral("writable"), writable},
                  {QStringLiteral("executable"), executable},
                  {QStringLiteral("sha256"), sha256}};
    if (entropyComputed) {
        o.insert(QStringLiteral("entropyComputed"), true);
        o.insert(QStringLiteral("entropy"), entropy);
        o.insert(QStringLiteral("entropySampledBytes"), static_cast<double>(entropySampledBytes));
    }
    return o;
}

FirmwareSectionRecord FirmwareSectionRecord::fromJson(const QJsonObject &o)
{
    FirmwareSectionRecord s;
    s.name = o.value(QStringLiteral("name")).toString();
    s.virtualAddress = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("virtualAddressValue")).toDouble()));
    s.virtualSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("virtualSize")).toDouble()));
    s.rawOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("rawOffsetValue")).toDouble()));
    s.rawSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("rawSize")).toDouble()));
    s.flags = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("flags")).toDouble()));
    s.flagsText = o.value(QStringLiteral("flagsText")).toString();
    s.readable = o.value(QStringLiteral("readable")).toBool();
    s.writable = o.value(QStringLiteral("writable")).toBool();
    s.executable = o.value(QStringLiteral("executable")).toBool();
    s.sha256 = o.value(QStringLiteral("sha256")).toString();
    s.entropyComputed = o.value(QStringLiteral("entropyComputed")).toBool();
    s.entropy = o.value(QStringLiteral("entropy")).toDouble();
    s.entropySampledBytes = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("entropySampledBytes")).toDouble()));
    return s;
}

QJsonObject FirmwareSegmentRecord::toJson() const
{
    return QJsonObject{{QStringLiteral("type"), static_cast<int>(type)},
                       {QStringLiteral("flags"), static_cast<int>(flags)},
                       {QStringLiteral("offset"), QStringLiteral("0x%1").arg(offset, 0, 16)},
                       {QStringLiteral("offsetValue"), static_cast<double>(offset)},
                       {QStringLiteral("virtualAddress"), QStringLiteral("0x%1").arg(virtualAddress, 0, 16)},
                       {QStringLiteral("fileSize"), static_cast<double>(fileSize)},
                       {QStringLiteral("memorySize"), static_cast<double>(memorySize)},
                       {QStringLiteral("readable"), readable},
                       {QStringLiteral("writable"), writable},
                       {QStringLiteral("executable"), executable}};
}

FirmwareSegmentRecord FirmwareSegmentRecord::fromJson(const QJsonObject &o)
{
    FirmwareSegmentRecord s;
    s.type = static_cast<uint32_t>(std::max(0, o.value(QStringLiteral("type")).toInt()));
    s.flags = static_cast<uint32_t>(std::max(0, o.value(QStringLiteral("flags")).toInt()));
    s.offset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("offsetValue")).toDouble()));
    s.virtualAddress = 0;
    const QString va = o.value(QStringLiteral("virtualAddress")).toString();
    if (va.startsWith(QStringLiteral("0x")))
        s.virtualAddress = va.mid(2).toULongLong(nullptr, 16);
    s.fileSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("fileSize")).toDouble()));
    s.memorySize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("memorySize")).toDouble()));
    s.readable = o.value(QStringLiteral("readable")).toBool();
    s.writable = o.value(QStringLiteral("writable")).toBool();
    s.executable = o.value(QStringLiteral("executable")).toBool();
    return s;
}

QJsonObject FirmwareHardeningIndicator::toJson() const
{
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("label"), label},
                       {QStringLiteral("status"), status},
                       {QStringLiteral("confidence"), confidence},
                       {QStringLiteral("detail"), detail},
                       {QStringLiteral("evidence"), evidence},
                       {QStringLiteral("offset"), QStringLiteral("0x%1").arg(offset, 0, 16)}};
}

FirmwareHardeningIndicator FirmwareHardeningIndicator::fromJson(const QJsonObject &o)
{
    FirmwareHardeningIndicator h;
    h.id = o.value(QStringLiteral("id")).toString();
    h.label = o.value(QStringLiteral("label")).toString();
    h.status = o.value(QStringLiteral("status")).toString();
    h.confidence = o.value(QStringLiteral("confidence")).toString();
    h.detail = o.value(QStringLiteral("detail")).toString();
    h.evidence = o.value(QStringLiteral("evidence")).toString();
    h.offset = 0;
    const QString off = o.value(QStringLiteral("offset")).toString();
    if (off.startsWith(QStringLiteral("0x")))
        h.offset = off.mid(2).toULongLong(nullptr, 16);
    return h;
}

QJsonObject FirmwareBinaryRecord::toJson() const
{
    QJsonObject o;
    o.insert(QStringLiteral("nodeIndex"), nodeIndex);
    o.insert(QStringLiteral("path"), path);
    o.insert(QStringLiteral("format"), format);
    o.insert(QStringLiteral("formatKey"), formatKey);
    o.insert(QStringLiteral("magicHex"), magicHex);
    o.insert(QStringLiteral("architecture"), architecture);
    o.insert(QStringLiteral("archKey"), archKey);
    o.insert(QStringLiteral("endianness"), endianness);
    o.insert(QStringLiteral("bits"), bits);
    o.insert(QStringLiteral("size"), static_cast<double>(size));
    o.insert(QStringLiteral("sha256"), sha256);
    o.insert(QStringLiteral("entryPoint"), QStringLiteral("0x%1").arg(entryPoint, 0, 16));
    o.insert(QStringLiteral("entryPointValue"), static_cast<double>(entryPoint));
    o.insert(QStringLiteral("entryPointValid"), entryPointValid);
    o.insert(QStringLiteral("entryPointOffset"), hasEntryPointOffset ? QStringLiteral("0x%1").arg(entryPointOffset, 0, 16) : QString());
    o.insert(QStringLiteral("entryPointOffsetValue"), hasEntryPointOffset ? static_cast<double>(entryPointOffset) : 0.0);
    o.insert(QStringLiteral("isPie"), isPie);
    o.insert(QStringLiteral("isDynamic"), isDynamic);
    o.insert(QStringLiteral("isSharedLibrary"), isSharedLibrary);
    o.insert(QStringLiteral("isRelocatable"), isRelocatable);
    o.insert(QStringLiteral("strippedForSymbols"), strippedForSymbols);
    o.insert(QStringLiteral("hasInterpreter"), hasInterpreter);
    o.insert(QStringLiteral("interpreter"), interpreter);
    o.insert(QStringLiteral("soname"), soname);
    o.insert(QStringLiteral("buildId"), buildId);
    o.insert(QStringLiteral("compilerComment"), compilerComment);
    o.insert(QStringLiteral("subsystem"), subsystem);
    o.insert(QStringLiteral("dllCharacteristics"), static_cast<int>(dllCharacteristics));
    if (peTimestamp > 0)
        o.insert(QStringLiteral("peTimestamp"), static_cast<double>(peTimestamp));
    o.insert(QStringLiteral("neededLibraries"), stringListToJson(neededLibraries));
    o.insert(QStringLiteral("rpath"), stringListToJson(rpath));
    o.insert(QStringLiteral("importedSymbols"), stringListToJson(importedSymbols));
    o.insert(QStringLiteral("exportedSymbols"), stringListToJson(exportedSymbols));
    o.insert(QStringLiteral("embeddedStrings"), stringListToJson(embeddedStrings));
    o.insert(QStringLiteral("importedSymbolCount"), importedSymbolCount);
    o.insert(QStringLiteral("exportedSymbolCount"), exportedSymbolCount);
    o.insert(QStringLiteral("relocationCount"), static_cast<double>(relocationCount));
    o.insert(QStringLiteral("hasCertificateTable"), hasCertificateTable);
    o.insert(QStringLiteral("truncated"), truncated);
    if (fileEntropyComputed) {
        o.insert(QStringLiteral("fileEntropyComputed"), true);
        o.insert(QStringLiteral("fileEntropy"), fileEntropy);
        o.insert(QStringLiteral("fileEntropySampledBytes"), static_cast<double>(fileEntropySampledBytes));
    }
    QJsonArray secs, segs, hard;
    for (const FirmwareSectionRecord &s : sections)
        secs.append(s.toJson());
    for (const FirmwareSegmentRecord &s : segments)
        segs.append(s.toJson());
    for (const FirmwareHardeningIndicator &h : hardening)
        hard.append(h.toJson());
    o.insert(QStringLiteral("sections"), secs);
    o.insert(QStringLiteral("segments"), segs);
    o.insert(QStringLiteral("hardening"), hard);
    o.insert(QStringLiteral("warnings"), stringListToJson(warnings));
    o.insert(QStringLiteral("provenance"), provenance);
    return o;
}

FirmwareBinaryRecord FirmwareBinaryRecord::fromJson(const QJsonObject &o)
{
    FirmwareBinaryRecord b;
    b.nodeIndex = o.value(QStringLiteral("nodeIndex")).toInt(-1);
    b.path = o.value(QStringLiteral("path")).toString();
    b.format = o.value(QStringLiteral("format")).toString();
    b.formatKey = o.value(QStringLiteral("formatKey")).toString();
    b.magicHex = o.value(QStringLiteral("magicHex")).toString();
    b.architecture = o.value(QStringLiteral("architecture")).toString();
    b.archKey = o.value(QStringLiteral("archKey")).toString();
    b.endianness = o.value(QStringLiteral("endianness")).toString();
    b.bits = o.value(QStringLiteral("bits")).toInt();
    b.size = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("size")).toDouble()));
    b.sha256 = o.value(QStringLiteral("sha256")).toString();
    b.entryPoint = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("entryPointValue")).toDouble()));
    b.entryPointValid = o.value(QStringLiteral("entryPointValid")).toBool();
    b.entryPointOffset = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("entryPointOffsetValue")).toDouble()));
    b.hasEntryPointOffset = !o.value(QStringLiteral("entryPointOffset")).toString().isEmpty();
    b.isPie = o.value(QStringLiteral("isPie")).toBool();
    b.isDynamic = o.value(QStringLiteral("isDynamic")).toBool();
    b.isSharedLibrary = o.value(QStringLiteral("isSharedLibrary")).toBool();
    b.isRelocatable = o.value(QStringLiteral("isRelocatable")).toBool();
    b.strippedForSymbols = o.value(QStringLiteral("strippedForSymbols")).toBool();
    b.hasInterpreter = o.value(QStringLiteral("hasInterpreter")).toBool();
    b.interpreter = o.value(QStringLiteral("interpreter")).toString();
    b.soname = o.value(QStringLiteral("soname")).toString();
    b.buildId = o.value(QStringLiteral("buildId")).toString();
    b.compilerComment = o.value(QStringLiteral("compilerComment")).toString();
    b.subsystem = o.value(QStringLiteral("subsystem")).toString();
    b.dllCharacteristics = static_cast<uint16_t>(std::max(0, o.value(QStringLiteral("dllCharacteristics")).toInt()));
    b.peTimestamp = static_cast<uint32_t>(std::max(0.0, o.value(QStringLiteral("peTimestamp")).toDouble()));
    b.neededLibraries = stringListFromJson(o.value(QStringLiteral("neededLibraries")));
    b.rpath = stringListFromJson(o.value(QStringLiteral("rpath")));
    b.importedSymbols = stringListFromJson(o.value(QStringLiteral("importedSymbols")));
    b.exportedSymbols = stringListFromJson(o.value(QStringLiteral("exportedSymbols")));
    b.embeddedStrings = stringListFromJson(o.value(QStringLiteral("embeddedStrings")));
    b.importedSymbolCount = o.value(QStringLiteral("importedSymbolCount")).toInt();
    b.exportedSymbolCount = o.value(QStringLiteral("exportedSymbolCount")).toInt();
    b.relocationCount = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("relocationCount")).toDouble()));
    b.hasCertificateTable = o.value(QStringLiteral("hasCertificateTable")).toBool();
    b.truncated = o.value(QStringLiteral("truncated")).toBool();
    b.fileEntropyComputed = o.value(QStringLiteral("fileEntropyComputed")).toBool();
    b.fileEntropy = o.value(QStringLiteral("fileEntropy")).toDouble();
    b.fileEntropySampledBytes = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("fileEntropySampledBytes")).toDouble()));
    for (const QJsonValue &v : o.value(QStringLiteral("sections")).toArray())
        b.sections.append(FirmwareSectionRecord::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("segments")).toArray())
        b.segments.append(FirmwareSegmentRecord::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("hardening")).toArray())
        b.hardening.append(FirmwareHardeningIndicator::fromJson(v.toObject()));
    b.warnings = stringListFromJson(o.value(QStringLiteral("warnings")));
    b.provenance = o.value(QStringLiteral("provenance")).toString();
    return b;
}

QJsonObject FirmwareComponentRecord::toJson() const
{
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("name"), name},
                       {QStringLiteral("vendor"), vendor},
                       {QStringLiteral("componentType"), componentType},
                       {QStringLiteral("version"), version},
                       {QStringLiteral("versionConfidence"), versionConfidence},
                       {QStringLiteral("identificationState"), identificationState},
                       {QStringLiteral("confidence"), confidence},
                       {QStringLiteral("source"), source},
                       {QStringLiteral("provenanceSummary"), provenanceSummary},
                       {QStringLiteral("evidence"), stringListToJson(evidence)},
                       {QStringLiteral("sourcePaths"), stringListToJson(sourcePaths)},
                       {QStringLiteral("evidenceIds"), stringListToJson(evidenceIds)},
                       {QStringLiteral("advisoryIds"), stringListToJson(advisoryIds)},
                       {QStringLiteral("conflicts"), stringListToJson(conflicts)},
                       {QStringLiteral("observedLicenseNotices"), stringListToJson(observedLicenseNotices)},
                       {QStringLiteral("conflictDetected"), conflictDetected}};
}

FirmwareComponentRecord FirmwareComponentRecord::fromJson(const QJsonObject &o)
{
    FirmwareComponentRecord c;
    c.id = o.value(QStringLiteral("id")).toString();
    c.name = o.value(QStringLiteral("name")).toString();
    c.vendor = o.value(QStringLiteral("vendor")).toString();
    c.componentType = o.value(QStringLiteral("componentType")).toString();
    c.version = o.value(QStringLiteral("version")).toString();
    c.versionConfidence = o.value(QStringLiteral("versionConfidence")).toString();
    c.identificationState = o.value(QStringLiteral("identificationState")).toString();
    c.confidence = o.value(QStringLiteral("confidence")).toString();
    c.source = o.value(QStringLiteral("source")).toString();
    c.provenanceSummary = o.value(QStringLiteral("provenanceSummary")).toString();
    c.evidence = stringListFromJson(o.value(QStringLiteral("evidence")));
    c.sourcePaths = stringListFromJson(o.value(QStringLiteral("sourcePaths")));
    c.evidenceIds = stringListFromJson(o.value(QStringLiteral("evidenceIds")));
    c.advisoryIds = stringListFromJson(o.value(QStringLiteral("advisoryIds")));
    c.conflicts = stringListFromJson(o.value(QStringLiteral("conflicts")));
    c.observedLicenseNotices = stringListFromJson(o.value(QStringLiteral("observedLicenseNotices")));
    c.conflictDetected = o.value(QStringLiteral("conflictDetected")).toBool();
    return c;
}

QJsonObject FirmwareAdvisoryRecord::toJson() const
{
    return QJsonObject{{QStringLiteral("advisoryId"), advisoryId},
                       {QStringLiteral("componentId"), componentId},
                       {QStringLiteral("componentName"), componentName},
                       {QStringLiteral("matchedVersion"), matchedVersion},
                       {QStringLiteral("matchState"), matchState},
                       {QStringLiteral("summary"), summary},
                       {QStringLiteral("source"), source},
                       {QStringLiteral("applicabilityNote"), applicabilityNote}};
}

FirmwareAdvisoryRecord FirmwareAdvisoryRecord::fromJson(const QJsonObject &o)
{
    FirmwareAdvisoryRecord a;
    a.advisoryId = o.value(QStringLiteral("advisoryId")).toString();
    a.componentId = o.value(QStringLiteral("componentId")).toString();
    a.componentName = o.value(QStringLiteral("componentName")).toString();
    a.matchedVersion = o.value(QStringLiteral("matchedVersion")).toString();
    a.matchState = o.value(QStringLiteral("matchState")).toString();
    a.summary = o.value(QStringLiteral("summary")).toString();
    a.source = o.value(QStringLiteral("source")).toString();
    a.applicabilityNote = o.value(QStringLiteral("applicabilityNote")).toString();
    return a;
}

QJsonObject FirmwareCertificateRecord::toJson() const
{
    return QJsonObject{{QStringLiteral("path"), path},
                       {QStringLiteral("format"), format},
                       {QStringLiteral("parsed"), parsed},
                       {QStringLiteral("subject"), subject},
                       {QStringLiteral("issuer"), issuer},
                       {QStringLiteral("serialHex"), serialHex},
                       {QStringLiteral("signatureAlgorithm"), signatureAlgorithm},
                       {QStringLiteral("publicKeyAlgorithm"), publicKeyAlgorithm},
                       {QStringLiteral("notBefore"), notBefore},
                       {QStringLiteral("notAfter"), notAfter},
                       {QStringLiteral("sha256"), sha256},
                       {QStringLiteral("provenance"), provenance},
                       {QStringLiteral("error"), error}};
}

FirmwareCertificateRecord FirmwareCertificateRecord::fromJson(const QJsonObject &o)
{
    FirmwareCertificateRecord c;
    c.path = o.value(QStringLiteral("path")).toString();
    c.format = o.value(QStringLiteral("format")).toString();
    c.parsed = o.value(QStringLiteral("parsed")).toBool();
    c.subject = o.value(QStringLiteral("subject")).toString();
    c.issuer = o.value(QStringLiteral("issuer")).toString();
    c.serialHex = o.value(QStringLiteral("serialHex")).toString();
    c.signatureAlgorithm = o.value(QStringLiteral("signatureAlgorithm")).toString();
    c.publicKeyAlgorithm = o.value(QStringLiteral("publicKeyAlgorithm")).toString();
    c.notBefore = o.value(QStringLiteral("notBefore")).toString();
    c.notAfter = o.value(QStringLiteral("notAfter")).toString();
    c.sha256 = o.value(QStringLiteral("sha256")).toString();
    c.provenance = o.value(QStringLiteral("provenance")).toString();
    c.error = o.value(QStringLiteral("error")).toString();
    return c;
}

QJsonObject FirmwareScanConfig::toJson() const
{
    return QJsonObject{{QStringLiteral("maxNodes"), maxNodes},
                       {QStringLiteral("maxDepth"), maxDepth},
                       {QStringLiteral("maxFiles"), maxFiles},
                       {QStringLiteral("maxFilesystemEntries"), maxFilesystemEntries},
                       {QStringLiteral("maxBinaries"), maxBinaries},
                       {QStringLiteral("maxComponents"), maxComponents},
                       {QStringLiteral("maxFindings"), maxFindings},
                       {QStringLiteral("maxTextFileBytes"), maxTextFileBytes},
                       {QStringLiteral("maxTextScanBytes"), maxTextScanBytes},
                       {QStringLiteral("maxInputBytes"), static_cast<double>(maxInputBytes)},
                       {QStringLiteral("maxSingleDecompressedBytes"), static_cast<double>(maxSingleDecompressedBytes)},
                       {QStringLiteral("maxTotalDecompressedBytes"), static_cast<double>(maxTotalDecompressedBytes)},
                       {QStringLiteral("maxDecompressionRatio"), static_cast<double>(maxDecompressionRatio)},
                       {QStringLiteral("maxBinaryInspectBytes"), static_cast<double>(maxBinaryInspectBytes)},
                       {QStringLiteral("timeoutMs"), static_cast<double>(timeoutMs)},
                       {QStringLiteral("includeBinaryInspection"), includeBinaryInspection},
                       {QStringLiteral("includeHeuristics"), includeHeuristics},
                       {QStringLiteral("includeEntropy"), includeEntropy},
                       {QStringLiteral("rulePackPath"), rulePackPath},
                       {QStringLiteral("rulePackSha256"), rulePackSha256},
                       {QStringLiteral("componentReferenceDbPath"), componentReferenceDbPath},
                       {QStringLiteral("advisoryDbPath"), advisoryDbPath},
                       {QStringLiteral("enabledRules"), stringListToJson(enabledRules)},
                       {QStringLiteral("disabledRules"), stringListToJson(disabledRules)}};
}

FirmwareScanConfig FirmwareScanConfig::fromJson(const QJsonObject &o)
{
    FirmwareScanConfig c;
    c.maxNodes = std::clamp(o.value(QStringLiteral("maxNodes")).toInt(kMaxIntelligenceNodes), 1, kMaxIntelligenceNodes);
    c.maxDepth = std::clamp(o.value(QStringLiteral("maxDepth")).toInt(12), 1, 64);
    c.maxFiles = std::clamp(o.value(QStringLiteral("maxFiles")).toInt(15000), 1, 100000);
    c.maxFilesystemEntries = std::clamp(o.value(QStringLiteral("maxFilesystemEntries")).toInt(20000), 1, 200000);
    c.maxBinaries = std::clamp(o.value(QStringLiteral("maxBinaries")).toInt(kMaxIntelligenceBinaries), 0, kMaxIntelligenceBinaries);
    c.maxComponents = std::clamp(o.value(QStringLiteral("maxComponents")).toInt(kMaxIntelligenceComponents), 1, 1024);
    c.maxFindings = std::clamp(o.value(QStringLiteral("maxFindings")).toInt(kMaxIntelligenceFindings), 1, 10000);
    c.maxTextFileBytes = std::clamp(o.value(QStringLiteral("maxTextFileBytes")).toInt(512 * 1024), 1024, 4 * 1024 * 1024);
    c.maxTextScanBytes = std::clamp(o.value(QStringLiteral("maxTextScanBytes")).toInt(16 * 1024 * 1024), 4096, 64 * 1024 * 1024);
    c.maxInputBytes = static_cast<uint64_t>(std::clamp(o.value(QStringLiteral("maxInputBytes")).toDouble(512.0 * 1024 * 1024), 1.0, 4.0 * 1024 * 1024 * 1024));
    c.maxSingleDecompressedBytes = static_cast<uint64_t>(std::clamp(o.value(QStringLiteral("maxSingleDecompressedBytes")).toDouble(96.0 * 1024 * 1024), 4096.0, 512.0 * 1024 * 1024));
    c.maxTotalDecompressedBytes = static_cast<uint64_t>(std::clamp(o.value(QStringLiteral("maxTotalDecompressedBytes")).toDouble(384.0 * 1024 * 1024), 4096.0, 2048.0 * 1024 * 1024));
    c.maxDecompressionRatio = static_cast<uint64_t>(std::clamp(o.value(QStringLiteral("maxDecompressionRatio")).toDouble(512.0), 1.0, 4096.0));
    c.maxBinaryInspectBytes = static_cast<uint64_t>(std::clamp(o.value(QStringLiteral("maxBinaryInspectBytes")).toDouble(32.0 * 1024 * 1024), 4096.0, 128.0 * 1024 * 1024));
    c.timeoutMs = static_cast<uint64_t>(std::clamp(o.value(QStringLiteral("timeoutMs")).toDouble(120000.0), 1000.0, 3600000.0));
    c.includeBinaryInspection = o.value(QStringLiteral("includeBinaryInspection")).toBool(true);
    c.includeHeuristics = o.value(QStringLiteral("includeHeuristics")).toBool(true);
    c.includeEntropy = o.value(QStringLiteral("includeEntropy")).toBool(true);
    c.rulePackPath = o.value(QStringLiteral("rulePackPath")).toString();
    c.rulePackSha256 = o.value(QStringLiteral("rulePackSha256")).toString();
    c.componentReferenceDbPath = o.value(QStringLiteral("componentReferenceDbPath")).toString();
    c.advisoryDbPath = o.value(QStringLiteral("advisoryDbPath")).toString();
    c.enabledRules = stringListFromJson(o.value(QStringLiteral("enabledRules")));
    c.disabledRules = stringListFromJson(o.value(QStringLiteral("disabledRules")));
    return c;
}

QJsonObject FirmwareAnalysisSnapshot::toAnalyticalJson() const
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), schema);
    o.insert(QStringLiteral("engineVersion"), engineVersion);
    o.insert(QStringLiteral("toolVersion"), toolVersion);
    o.insert(QStringLiteral("scanProfile"), scanProfile);
    o.insert(QStringLiteral("imageName"), imageName);
    o.insert(QStringLiteral("imageSize"), static_cast<double>(imageSize));
    o.insert(QStringLiteral("sha256"), sha256);
    o.insert(QStringLiteral("formatKey"), formatKey);
    o.insert(QStringLiteral("formatLabel"), formatLabel);
    o.insert(QStringLiteral("formatConfidence"), formatConfidence);
    o.insert(QStringLiteral("formatEvidence"), formatEvidence);
    o.insert(QStringLiteral("formatSupported"), formatSupported);
    o.insert(QStringLiteral("supportStatus"), supportStatus);
    o.insert(QStringLiteral("embeddedFormatKey"), embeddedFormatKey);
    o.insert(QStringLiteral("embeddedFormatLabel"), embeddedFormatLabel);
    o.insert(QStringLiteral("primaryArchitecture"), primaryArchitecture);
    o.insert(QStringLiteral("architectures"), stringListToJson(architectures));
    o.insert(QStringLiteral("nodeCount"), static_cast<double>(nodeCount));
    o.insert(QStringLiteral("fileCount"), static_cast<double>(fileCount));
    o.insert(QStringLiteral("filesystemCount"), static_cast<double>(filesystemCount));
    o.insert(QStringLiteral("executableCount"), static_cast<double>(executableCount));
    o.insert(QStringLiteral("nestedImageCount"), static_cast<double>(nestedImageCount));
    o.insert(QStringLiteral("decompressedBytes"), static_cast<double>(decompressedBytes));
    o.insert(QStringLiteral("entropyComputed"), entropyComputed);
    o.insert(QStringLiteral("entropyWindowSize"), static_cast<int>(entropyWindowSize));
    o.insert(QStringLiteral("entropyMean"), entropyMean);
    o.insert(QStringLiteral("entropyMin"), entropyMin);
    o.insert(QStringLiteral("entropyMax"), entropyMax);
    o.insert(QStringLiteral("highEntropyWindows"), static_cast<double>(highEntropyWindows));
    o.insert(QStringLiteral("entropyTruncated"), entropyTruncated);
    o.insert(QStringLiteral("osReleasePrettyName"), osReleasePrettyName);
    o.insert(QStringLiteral("osReleaseVersion"), osReleaseVersion);
    o.insert(QStringLiteral("kernelVersion"), kernelVersion);
    o.insert(QStringLiteral("busyboxVersion"), busyboxVersion);
    o.insert(QStringLiteral("scanConfig"), scanConfig.toJson());
    o.insert(QStringLiteral("rulesetDigest"), rulesetDigest);
    o.insert(QStringLiteral("rulesetVersion"), rulesetVersion);
    QJsonArray ruleArr;
    for (const FirmwareRuleInfo &r : rules)
        ruleArr.append(r.toJson());
    o.insert(QStringLiteral("rules"), ruleArr);
    o.insert(QStringLiteral("enabledRuleIds"), stringListToJson(enabledRuleIds));
    o.insert(QStringLiteral("componentReferenceDbVersion"), componentReferenceDbVersion);
    o.insert(QStringLiteral("componentSummary"), componentSummary);
    QJsonArray art, inv, bin, comp, adv, cert, find;
    for (const FirmwareArtifactNode &a : artifacts)
        art.append(a.toJson());
    for (const FirmwareInventoryEntry &i : inventory)
        inv.append(i.toJson());
    for (const FirmwareBinaryRecord &b : binaries)
        bin.append(b.toJson());
    for (const FirmwareComponentRecord &c : components)
        comp.append(c.toJson());
    for (const FirmwareAdvisoryRecord &a : advisories)
        adv.append(a.toJson());
    for (const FirmwareCertificateRecord &c : certificates)
        cert.append(c.toJson());
    for (const FirmwareFinding &f : findings)
        find.append(f.toJson());
    o.insert(QStringLiteral("artifacts"), art);
    o.insert(QStringLiteral("inventory"), inv);
    o.insert(QStringLiteral("binaries"), bin);
    o.insert(QStringLiteral("components"), comp);
    o.insert(QStringLiteral("advisories"), adv);
    o.insert(QStringLiteral("certificates"), cert);
    o.insert(QStringLiteral("configPaths"), stringListToJson(configPaths));
    o.insert(QStringLiteral("startupServices"), stringListToJson(startupServices));
    o.insert(QStringLiteral("findings"), find);
    o.insert(QStringLiteral("findingSummary"), findingSummary);
    if (!uefi.isEmpty())
        o.insert(QStringLiteral("uefi"), uefi);
    o.insert(QStringLiteral("warnings"), stringListToJson(warnings));
    o.insert(QStringLiteral("limitations"), stringListToJson(limitations));
    o.insert(QStringLiteral("errors"), stringListToJson(errors));
    return o;
}

FirmwareAnalysisSnapshot FirmwareAnalysisSnapshot::fromJson(const QJsonObject &o)
{
    FirmwareAnalysisSnapshot s;
    s.schema = o.value(QStringLiteral("schema")).toString().isEmpty() ? QString::fromLatin1(kIntelligenceSnapshotSchema) : o.value(QStringLiteral("schema")).toString();
    s.engineVersion = o.value(QStringLiteral("engineVersion")).toString();
    s.toolVersion = o.value(QStringLiteral("toolVersion")).toString();
    s.scanProfile = o.value(QStringLiteral("scanProfile")).toString();
    s.imageName = o.value(QStringLiteral("imageName")).toString();
    s.imageSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("imageSize")).toDouble()));
    s.sha256 = o.value(QStringLiteral("sha256")).toString();
    s.formatKey = o.value(QStringLiteral("formatKey")).toString();
    s.formatLabel = o.value(QStringLiteral("formatLabel")).toString();
    s.formatConfidence = o.value(QStringLiteral("formatConfidence")).toString();
    s.formatEvidence = o.value(QStringLiteral("formatEvidence")).toString();
    s.formatSupported = o.value(QStringLiteral("formatSupported")).toBool();
    s.supportStatus = o.value(QStringLiteral("supportStatus")).toString();
    s.embeddedFormatKey = o.value(QStringLiteral("embeddedFormatKey")).toString();
    s.embeddedFormatLabel = o.value(QStringLiteral("embeddedFormatLabel")).toString();
    s.primaryArchitecture = o.value(QStringLiteral("primaryArchitecture")).toString();
    s.architectures = stringListFromJson(o.value(QStringLiteral("architectures")));
    s.nodeCount = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("nodeCount")).toDouble()));
    s.fileCount = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("fileCount")).toDouble()));
    s.filesystemCount = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("filesystemCount")).toDouble()));
    s.executableCount = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("executableCount")).toDouble()));
    s.nestedImageCount = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("nestedImageCount")).toDouble()));
    s.decompressedBytes = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("decompressedBytes")).toDouble()));
    s.entropyComputed = o.value(QStringLiteral("entropyComputed")).toBool();
    s.entropyWindowSize = static_cast<uint32_t>(std::max(0, o.value(QStringLiteral("entropyWindowSize")).toInt()));
    s.entropyMean = o.value(QStringLiteral("entropyMean")).toDouble();
    s.entropyMin = o.value(QStringLiteral("entropyMin")).toDouble();
    s.entropyMax = o.value(QStringLiteral("entropyMax")).toDouble();
    s.highEntropyWindows = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("highEntropyWindows")).toDouble()));
    s.entropyTruncated = o.value(QStringLiteral("entropyTruncated")).toBool();
    s.osReleasePrettyName = o.value(QStringLiteral("osReleasePrettyName")).toString();
    s.osReleaseVersion = o.value(QStringLiteral("osReleaseVersion")).toString();
    s.kernelVersion = o.value(QStringLiteral("kernelVersion")).toString();
    s.busyboxVersion = o.value(QStringLiteral("busyboxVersion")).toString();
    s.scanConfig = FirmwareScanConfig::fromJson(o.value(QStringLiteral("scanConfig")).toObject());
    s.rulesetDigest = o.value(QStringLiteral("rulesetDigest")).toString();
    s.rulesetVersion = o.value(QStringLiteral("rulesetVersion")).toString();
    for (const QJsonValue &v : o.value(QStringLiteral("rules")).toArray())
        s.rules.append(FirmwareRuleInfo::fromJson(v.toObject()));
    s.enabledRuleIds = stringListFromJson(o.value(QStringLiteral("enabledRuleIds")));
    s.componentReferenceDbVersion = o.value(QStringLiteral("componentReferenceDbVersion")).toString();
    s.componentSummary = o.value(QStringLiteral("componentSummary")).toString();
    for (const QJsonValue &v : o.value(QStringLiteral("artifacts")).toArray())
        s.artifacts.append(FirmwareArtifactNode::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("inventory")).toArray())
        s.inventory.append(FirmwareInventoryEntry::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("binaries")).toArray())
        s.binaries.append(FirmwareBinaryRecord::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("components")).toArray())
        s.components.append(FirmwareComponentRecord::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("advisories")).toArray())
        s.advisories.append(FirmwareAdvisoryRecord::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("certificates")).toArray())
        s.certificates.append(FirmwareCertificateRecord::fromJson(v.toObject()));
    s.configPaths = stringListFromJson(o.value(QStringLiteral("configPaths")));
    s.startupServices = stringListFromJson(o.value(QStringLiteral("startupServices")));
    for (const QJsonValue &v : o.value(QStringLiteral("findings")).toArray())
        s.findings.append(FirmwareFinding::fromJson(v.toObject()));
    s.findingSummary = o.value(QStringLiteral("findingSummary")).toObject();
    s.uefi = o.value(QStringLiteral("uefi")).toObject();
    s.warnings = stringListFromJson(o.value(QStringLiteral("warnings")));
    s.limitations = stringListFromJson(o.value(QStringLiteral("limitations")));
    s.errors = stringListFromJson(o.value(QStringLiteral("errors")));
    return s;
}

QString FirmwareAnalysisSnapshot::analyticalDigest() const
{
    return intelligenceJsonDigest(toAnalyticalJson());
}

QJsonObject FirmwareAnalysisResult::toSnapshotJson() const
{
    return snapshot.toAnalyticalJson();
}

QJsonObject FirmwareFileDiffEntry::toJson() const
{
    return QJsonObject{{QStringLiteral("path"), path},
                       {QStringLiteral("change"), change},
                       {QStringLiteral("category"), category},
                       {QStringLiteral("oldSha256"), oldSha256},
                       {QStringLiteral("newSha256"), newSha256},
                       {QStringLiteral("oldSize"), static_cast<double>(oldSize)},
                       {QStringLiteral("newSize"), static_cast<double>(newSize)},
                       {QStringLiteral("modeChanged"), modeChanged},
                       {QStringLiteral("oldMode"), oldMode},
                       {QStringLiteral("newMode"), newMode},
                       {QStringLiteral("executableChanged"), executableChanged},
                       {QStringLiteral("oldExecutable"), oldExecutable},
                       {QStringLiteral("newExecutable"), newExecutable},
                       {QStringLiteral("ownershipChanged"), ownershipChanged},
                       {QStringLiteral("linkTargetChanged"), linkTargetChanged},
                       {QStringLiteral("onlyMetadataChange"), onlyMetadataChange},
                       {QStringLiteral("summary"), summary},
                       {QStringLiteral("evidence"), stringListToJson(evidence)},
                       {QStringLiteral("textDiff"), stringListToJson(textDiff)},
                       {QStringLiteral("textDiffTruncated"), textDiffTruncated},
                       {QStringLiteral("limitation"), limitation}};
}

FirmwareFileDiffEntry FirmwareFileDiffEntry::fromJson(const QJsonObject &o)
{
    FirmwareFileDiffEntry e;
    e.path = o.value(QStringLiteral("path")).toString();
    e.change = o.value(QStringLiteral("change")).toString();
    e.category = o.value(QStringLiteral("category")).toString();
    e.oldSha256 = o.value(QStringLiteral("oldSha256")).toString();
    e.newSha256 = o.value(QStringLiteral("newSha256")).toString();
    e.oldSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("oldSize")).toDouble()));
    e.newSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("newSize")).toDouble()));
    e.modeChanged = o.value(QStringLiteral("modeChanged")).toBool();
    e.oldMode = o.value(QStringLiteral("oldMode")).toString();
    e.newMode = o.value(QStringLiteral("newMode")).toString();
    e.executableChanged = o.value(QStringLiteral("executableChanged")).toBool();
    e.oldExecutable = o.value(QStringLiteral("oldExecutable")).toBool();
    e.newExecutable = o.value(QStringLiteral("newExecutable")).toBool();
    e.ownershipChanged = o.value(QStringLiteral("ownershipChanged")).toBool();
    e.linkTargetChanged = o.value(QStringLiteral("linkTargetChanged")).toBool();
    e.onlyMetadataChange = o.value(QStringLiteral("onlyMetadataChange")).toBool();
    e.summary = o.value(QStringLiteral("summary")).toString();
    e.evidence = stringListFromJson(o.value(QStringLiteral("evidence")));
    e.textDiff = stringListFromJson(o.value(QStringLiteral("textDiff")));
    e.textDiffTruncated = o.value(QStringLiteral("textDiffTruncated")).toBool();
    e.limitation = o.value(QStringLiteral("limitation")).toString();
    return e;
}

QJsonObject FirmwareBinaryDiffEntry::toJson() const
{
    return QJsonObject{{QStringLiteral("path"), path},
                       {QStringLiteral("change"), change},
                       {QStringLiteral("oldFormat"), oldFormat},
                       {QStringLiteral("newFormat"), newFormat},
                       {QStringLiteral("oldArchitecture"), oldArchitecture},
                       {QStringLiteral("newArchitecture"), newArchitecture},
                       {QStringLiteral("oldSha256"), oldSha256},
                       {QStringLiteral("newSha256"), newSha256},
                       {QStringLiteral("metadataChanges"), stringListToJson(metadataChanges)},
                       {QStringLiteral("hardeningChanges"), stringListToJson(hardeningChanges)},
                       {QStringLiteral("executableBitChanged"), executableBitChanged},
                       {QStringLiteral("evidence"), stringListToJson(evidence)}};
}

FirmwareBinaryDiffEntry FirmwareBinaryDiffEntry::fromJson(const QJsonObject &o)
{
    FirmwareBinaryDiffEntry e;
    e.path = o.value(QStringLiteral("path")).toString();
    e.change = o.value(QStringLiteral("change")).toString();
    e.oldFormat = o.value(QStringLiteral("oldFormat")).toString();
    e.newFormat = o.value(QStringLiteral("newFormat")).toString();
    e.oldArchitecture = o.value(QStringLiteral("oldArchitecture")).toString();
    e.newArchitecture = o.value(QStringLiteral("newArchitecture")).toString();
    e.oldSha256 = o.value(QStringLiteral("oldSha256")).toString();
    e.newSha256 = o.value(QStringLiteral("newSha256")).toString();
    e.metadataChanges = stringListFromJson(o.value(QStringLiteral("metadataChanges")));
    e.hardeningChanges = stringListFromJson(o.value(QStringLiteral("hardeningChanges")));
    e.executableBitChanged = o.value(QStringLiteral("executableBitChanged")).toBool();
    e.evidence = stringListFromJson(o.value(QStringLiteral("evidence")));
    return e;
}

QJsonObject FirmwareComponentDiffEntry::toJson() const
{
    return QJsonObject{{QStringLiteral("componentId"), componentId},
                       {QStringLiteral("name"), name},
                       {QStringLiteral("change"), change},
                       {QStringLiteral("oldVersion"), oldVersion},
                       {QStringLiteral("newVersion"), newVersion},
                       {QStringLiteral("oldIdentificationState"), oldIdentificationState},
                       {QStringLiteral("newIdentificationState"), newIdentificationState},
                       {QStringLiteral("oldConfidence"), oldConfidence},
                       {QStringLiteral("newConfidence"), newConfidence},
                       {QStringLiteral("details"), stringListToJson(details)}};
}

FirmwareComponentDiffEntry FirmwareComponentDiffEntry::fromJson(const QJsonObject &o)
{
    FirmwareComponentDiffEntry e;
    e.componentId = o.value(QStringLiteral("componentId")).toString();
    e.name = o.value(QStringLiteral("name")).toString();
    e.change = o.value(QStringLiteral("change")).toString();
    e.oldVersion = o.value(QStringLiteral("oldVersion")).toString();
    e.newVersion = o.value(QStringLiteral("newVersion")).toString();
    e.oldIdentificationState = o.value(QStringLiteral("oldIdentificationState")).toString();
    e.newIdentificationState = o.value(QStringLiteral("newIdentificationState")).toString();
    e.oldConfidence = o.value(QStringLiteral("oldConfidence")).toString();
    e.newConfidence = o.value(QStringLiteral("newConfidence")).toString();
    e.details = stringListFromJson(o.value(QStringLiteral("details")));
    return e;
}

QJsonObject FirmwareConfigDiffEntry::toJson() const
{
    return QJsonObject{{QStringLiteral("path"), path},
                       {QStringLiteral("change"), change},
                       {QStringLiteral("oldSha256"), oldSha256},
                       {QStringLiteral("newSha256"), newSha256},
                       {QStringLiteral("summary"), summary},
                       {QStringLiteral("diffLines"), stringListToJson(diffLines)},
                       {QStringLiteral("diffTruncated"), diffTruncated}};
}

FirmwareConfigDiffEntry FirmwareConfigDiffEntry::fromJson(const QJsonObject &o)
{
    FirmwareConfigDiffEntry e;
    e.path = o.value(QStringLiteral("path")).toString();
    e.change = o.value(QStringLiteral("change")).toString();
    e.oldSha256 = o.value(QStringLiteral("oldSha256")).toString();
    e.newSha256 = o.value(QStringLiteral("newSha256")).toString();
    e.summary = o.value(QStringLiteral("summary")).toString();
    e.diffLines = stringListFromJson(o.value(QStringLiteral("diffLines")));
    e.diffTruncated = o.value(QStringLiteral("diffTruncated")).toBool();
    return e;
}

QJsonObject FirmwareCertificateDiffEntry::toJson() const
{
    return QJsonObject{{QStringLiteral("path"), path},
                       {QStringLiteral("change"), change},
                       {QStringLiteral("oldSha256"), oldSha256},
                       {QStringLiteral("newSha256"), newSha256},
                       {QStringLiteral("oldSubject"), oldSubject},
                       {QStringLiteral("newSubject"), newSubject},
                       {QStringLiteral("oldNotAfter"), oldNotAfter},
                       {QStringLiteral("newNotAfter"), newNotAfter},
                       {QStringLiteral("details"), stringListToJson(details)}};
}

FirmwareCertificateDiffEntry FirmwareCertificateDiffEntry::fromJson(const QJsonObject &o)
{
    FirmwareCertificateDiffEntry e;
    e.path = o.value(QStringLiteral("path")).toString();
    e.change = o.value(QStringLiteral("change")).toString();
    e.oldSha256 = o.value(QStringLiteral("oldSha256")).toString();
    e.newSha256 = o.value(QStringLiteral("newSha256")).toString();
    e.oldSubject = o.value(QStringLiteral("oldSubject")).toString();
    e.newSubject = o.value(QStringLiteral("newSubject")).toString();
    e.oldNotAfter = o.value(QStringLiteral("oldNotAfter")).toString();
    e.newNotAfter = o.value(QStringLiteral("newNotAfter")).toString();
    e.details = stringListFromJson(o.value(QStringLiteral("details")));
    return e;
}

QJsonObject FirmwareStartupDiffEntry::toJson() const
{
    return QJsonObject{{QStringLiteral("path"), path},
                       {QStringLiteral("change"), change},
                       {QStringLiteral("oldSha256"), oldSha256},
                       {QStringLiteral("newSha256"), newSha256},
                       {QStringLiteral("details"), stringListToJson(details)}};
}

FirmwareStartupDiffEntry FirmwareStartupDiffEntry::fromJson(const QJsonObject &o)
{
    FirmwareStartupDiffEntry e;
    e.path = o.value(QStringLiteral("path")).toString();
    e.change = o.value(QStringLiteral("change")).toString();
    e.oldSha256 = o.value(QStringLiteral("oldSha256")).toString();
    e.newSha256 = o.value(QStringLiteral("newSha256")).toString();
    e.details = stringListFromJson(o.value(QStringLiteral("details")));
    return e;
}

QJsonObject FirmwareFindingDiffEntry::toJson() const
{
    return QJsonObject{{QStringLiteral("change"), change},
                       {QStringLiteral("findingId"), findingId},
                       {QStringLiteral("ruleId"), ruleId},
                       {QStringLiteral("title"), title},
                       {QStringLiteral("category"), category},
                       {QStringLiteral("severity"), severity},
                       {QStringLiteral("confidence"), confidence},
                       {QStringLiteral("path"), path},
                       {QStringLiteral("explanation"), explanation},
                       {QStringLiteral("evidence"), stringListToJson(evidence)}};
}

FirmwareFindingDiffEntry FirmwareFindingDiffEntry::fromJson(const QJsonObject &o)
{
    FirmwareFindingDiffEntry e;
    e.change = o.value(QStringLiteral("change")).toString();
    e.findingId = o.value(QStringLiteral("findingId")).toString();
    e.ruleId = o.value(QStringLiteral("ruleId")).toString();
    e.title = o.value(QStringLiteral("title")).toString();
    e.category = o.value(QStringLiteral("category")).toString();
    e.severity = o.value(QStringLiteral("severity")).toString();
    e.confidence = o.value(QStringLiteral("confidence")).toString();
    e.path = o.value(QStringLiteral("path")).toString();
    e.explanation = o.value(QStringLiteral("explanation")).toString();
    e.evidence = stringListFromJson(o.value(QStringLiteral("evidence")));
    return e;
}

QJsonObject FirmwareComparisonSummary::toJson() const
{
    return QJsonObject{{QStringLiteral("filesAdded"), filesAdded},
                       {QStringLiteral("filesRemoved"), filesRemoved},
                       {QStringLiteral("filesModified"), filesModified},
                       {QStringLiteral("filesMetadataOnly"), filesMetadataOnly},
                       {QStringLiteral("filesUnchanged"), filesUnchanged},
                       {QStringLiteral("modeChanges"), modeChanges},
                       {QStringLiteral("executableBitChanges"), executableBitChanges},
                       {QStringLiteral("binaryAdded"), binaryAdded},
                       {QStringLiteral("binaryRemoved"), binaryRemoved},
                       {QStringLiteral("binaryModified"), binaryModified},
                       {QStringLiteral("componentAdded"), componentAdded},
                       {QStringLiteral("componentRemoved"), componentRemoved},
                       {QStringLiteral("componentVersionChanged"), componentVersionChanged},
                       {QStringLiteral("componentStateChanged"), componentStateChanged},
                       {QStringLiteral("configAdded"), configAdded},
                       {QStringLiteral("configRemoved"), configRemoved},
                       {QStringLiteral("configModified"), configModified},
                       {QStringLiteral("certificateAdded"), certificateAdded},
                       {QStringLiteral("certificateRemoved"), certificateRemoved},
                       {QStringLiteral("certificateChanged"), certificateChanged},
                       {QStringLiteral("startupAdded"), startupAdded},
                       {QStringLiteral("startupRemoved"), startupRemoved},
                       {QStringLiteral("startupModified"), startupModified},
                       {QStringLiteral("findingsIntroduced"), findingsIntroduced},
                       {QStringLiteral("findingsCarriedOver"), findingsCarriedOver},
                       {QStringLiteral("findingsResolved"), findingsResolved}};
}

FirmwareComparisonSummary FirmwareComparisonSummary::fromJson(const QJsonObject &o)
{
    FirmwareComparisonSummary s;
    s.filesAdded = o.value(QStringLiteral("filesAdded")).toInt();
    s.filesRemoved = o.value(QStringLiteral("filesRemoved")).toInt();
    s.filesModified = o.value(QStringLiteral("filesModified")).toInt();
    s.filesMetadataOnly = o.value(QStringLiteral("filesMetadataOnly")).toInt();
    s.filesUnchanged = o.value(QStringLiteral("filesUnchanged")).toInt();
    s.modeChanges = o.value(QStringLiteral("modeChanges")).toInt();
    s.executableBitChanges = o.value(QStringLiteral("executableBitChanges")).toInt();
    s.binaryAdded = o.value(QStringLiteral("binaryAdded")).toInt();
    s.binaryRemoved = o.value(QStringLiteral("binaryRemoved")).toInt();
    s.binaryModified = o.value(QStringLiteral("binaryModified")).toInt();
    s.componentAdded = o.value(QStringLiteral("componentAdded")).toInt();
    s.componentRemoved = o.value(QStringLiteral("componentRemoved")).toInt();
    s.componentVersionChanged = o.value(QStringLiteral("componentVersionChanged")).toInt();
    s.componentStateChanged = o.value(QStringLiteral("componentStateChanged")).toInt();
    s.configAdded = o.value(QStringLiteral("configAdded")).toInt();
    s.configRemoved = o.value(QStringLiteral("configRemoved")).toInt();
    s.configModified = o.value(QStringLiteral("configModified")).toInt();
    s.certificateAdded = o.value(QStringLiteral("certificateAdded")).toInt();
    s.certificateRemoved = o.value(QStringLiteral("certificateRemoved")).toInt();
    s.certificateChanged = o.value(QStringLiteral("certificateChanged")).toInt();
    s.startupAdded = o.value(QStringLiteral("startupAdded")).toInt();
    s.startupRemoved = o.value(QStringLiteral("startupRemoved")).toInt();
    s.startupModified = o.value(QStringLiteral("startupModified")).toInt();
    s.findingsIntroduced = o.value(QStringLiteral("findingsIntroduced")).toInt();
    s.findingsCarriedOver = o.value(QStringLiteral("findingsCarriedOver")).toInt();
    s.findingsResolved = o.value(QStringLiteral("findingsResolved")).toInt();
    return s;
}

QJsonObject FirmwareComparisonResult::toAnalyticalJson() const
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), schema);
    o.insert(QStringLiteral("engineVersion"), engineVersion);
    o.insert(QStringLiteral("toolVersion"), toolVersion);
    o.insert(QStringLiteral("baselineSha256"), baselineSha256);
    o.insert(QStringLiteral("baselineName"), baselineName);
    o.insert(QStringLiteral("baselineSize"), static_cast<double>(baselineSize));
    o.insert(QStringLiteral("targetSha256"), targetSha256);
    o.insert(QStringLiteral("targetName"), targetName);
    o.insert(QStringLiteral("targetSize"), static_cast<double>(targetSize));
    o.insert(QStringLiteral("analysisConfigDigest"), analysisConfigDigest);
    o.insert(QStringLiteral("summary"), summary.toJson());
    auto append = [](QJsonObject &obj, const QString &key, const auto &items) {
        QJsonArray arr;
        for (const auto &item : items)
            arr.append(item.toJson());
        obj.insert(key, arr);
    };
    append(o, QStringLiteral("files"), files);
    append(o, QStringLiteral("binaries"), binaries);
    append(o, QStringLiteral("components"), components);
    append(o, QStringLiteral("configs"), configs);
    append(o, QStringLiteral("certificates"), certificates);
    append(o, QStringLiteral("startupServices"), startupServices);
    append(o, QStringLiteral("findings"), findings);
    o.insert(QStringLiteral("warnings"), stringListToJson(warnings));
    o.insert(QStringLiteral("limitations"), stringListToJson(limitations));
    if (!semantic.isEmpty())
        o.insert(QStringLiteral("semantic"), semantic);
    return o;
}

FirmwareComparisonResult FirmwareComparisonResult::fromJson(const QJsonObject &o)
{
    FirmwareComparisonResult r;
    r.schema = o.value(QStringLiteral("schema")).toString();
    r.engineVersion = o.value(QStringLiteral("engineVersion")).toString();
    r.toolVersion = o.value(QStringLiteral("toolVersion")).toString();
    r.baselineSha256 = o.value(QStringLiteral("baselineSha256")).toString();
    r.baselineName = o.value(QStringLiteral("baselineName")).toString();
    r.baselineSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("baselineSize")).toDouble()));
    r.targetSha256 = o.value(QStringLiteral("targetSha256")).toString();
    r.targetName = o.value(QStringLiteral("targetName")).toString();
    r.targetSize = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("targetSize")).toDouble()));
    r.analysisConfigDigest = o.value(QStringLiteral("analysisConfigDigest")).toString();
    r.summary = FirmwareComparisonSummary::fromJson(o.value(QStringLiteral("summary")).toObject());
    for (const QJsonValue &v : o.value(QStringLiteral("files")).toArray())
        r.files.append(FirmwareFileDiffEntry::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("binaries")).toArray())
        r.binaries.append(FirmwareBinaryDiffEntry::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("components")).toArray())
        r.components.append(FirmwareComponentDiffEntry::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("configs")).toArray())
        r.configs.append(FirmwareConfigDiffEntry::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("certificates")).toArray())
        r.certificates.append(FirmwareCertificateDiffEntry::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("startupServices")).toArray())
        r.startupServices.append(FirmwareStartupDiffEntry::fromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("findings")).toArray())
        r.findings.append(FirmwareFindingDiffEntry::fromJson(v.toObject()));
    r.warnings = stringListFromJson(o.value(QStringLiteral("warnings")));
    r.limitations = stringListFromJson(o.value(QStringLiteral("limitations")));
    r.semantic = o.value(QStringLiteral("semantic")).toObject();
    return r;
}

QString FirmwareComparisonResult::analyticalDigest() const
{
    return intelligenceJsonDigest(toAnalyticalJson());
}

} // namespace fs
