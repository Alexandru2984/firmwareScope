#include "research/CorpusIndex.h"

#include "acpi/Acpi.h"
#include "analysis/Analysis.h"
#include "binary/Binary.h"
#include "component/ComponentInventory.h"
#include "comparison/ExecutableCompare.h"
#include "core/Version.h"
#include "executables/Executable.h"
#include "firmware/DependencyAnalysis.h"
#include "firmware/FirmwareParser.h"
#include "formats/EmbeddedFirmware.h"
#include "formats/EmbeddedResearch.h"
#include "research/BinaryResearch.h"
#include "security/SecurityInventory.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>

namespace fs {
namespace {

QString trCorpus(const char *text)
{
    return QCoreApplication::translate("CorpusIndex", text);
}

void setError(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

QString timestampNow(const CorpusAddOptions &options)
{
    if (options.deterministicTimestamp)
        return QStringLiteral("1970-01-01T00:00:00.000Z");
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

QString jsonCompact(const QJsonObject &object)
{
    return QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact));
}

QStringList boundedList(const QStringList &list, int maxItems, int maxLength = 256)
{
    QStringList out;
    for (const QString &raw : list) {
        if (out.size() >= maxItems)
            break;
        const QString s = raw.trimmed().left(maxLength);
        if (!s.isEmpty() && !out.contains(s))
            out.append(s);
    }
    return out;
}

bool validSha256(const QString &text)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{64}$"));
    return re.match(text).hasMatch();
}

QString nn(const QString &text, int maxLen)
{
    QString out = text.left(maxLen);
    if (out.isNull())
        out = QStringLiteral("");
    return out;
}

QString cleanPathComponent(QString text, int maxLength = 96)
{
    text = text.trimmed();
    text.replace(QRegularExpression(QStringLiteral("[\\x00-\\x1f/\\\\]")), QStringLiteral("_"));
    if (text.isEmpty())
        text = QStringLiteral("unnamed");
    return text.left(maxLength);
}

bool brecSeenCheck(QSet<QString> &seen, const QString &sha)
{
    if (sha.isEmpty() || seen.contains(sha))
        return true;
    seen.insert(sha);
    return false;
}

QString embeddedNodePath(const EmbeddedNode &node)
{
    return node.path.isEmpty() ? node.name.left(512) : node.path.left(512);
}

QString uefiNodePath(const FirmwareNode *node)
{
    QStringList parts;
    const FirmwareNode *cur = node;
    int guard = 0;
    while (cur && cur->type != NodeType::Image && parts.size() < 24 && guard++ < 128) {
        QString part;
        if (cur->type == NodeType::File) {
            if (cur->guid)
                part = QStringLiteral("file:") + QString::fromStdString(cur->guid->toString()).toUpper();
            else if (!cur->name.trimmed().isEmpty())
                part = QStringLiteral("file:") + cleanPathComponent(cur->name, 72);
            else
                part = QStringLiteral("file:type-%1").arg(cur->fileType, 2, 16, QLatin1Char('0'));
        } else if (cur->type == NodeType::Section || cur->type == NodeType::CompressedSection ||
                   cur->type == NodeType::GuidDefinedSection) {
            part = QStringLiteral("section:%1").arg(cur->sectionType, 2, 16, QLatin1Char('0'));
            if (!cur->name.trimmed().isEmpty())
                part += QLatin1Char('-') + cleanPathComponent(cur->name, 48);
        } else if (cur->type == NodeType::FirmwareVolume) {
            part = QStringLiteral("volume");
            if (cur->guid)
                part += QLatin1Char('-') + QString::fromStdString(cur->guid->toString()).toUpper();
        } else {
            part = QString::fromLatin1(nodeTypeKey(cur->type));
        }
        parts.prepend(part);
        cur = cur->parent;
    }
    return QStringLiteral("uefi/") + parts.join(QLatin1Char('/')).left(1000);
}

QString uefiNodeName(const FirmwareNode *node)
{
    if (!node)
        return {};
    if (!node->name.trimmed().isEmpty())
        return node->name.trimmed().left(200);
    if (node->guid)
        return QString::fromStdString(node->guid->toString()).toUpper();
    if (node->type == NodeType::Section)
        return sectionTypeKey(static_cast<uint8_t>(node->sectionType & 0xFFu));
    if (node->type == NodeType::File)
        return fileTypeKey(static_cast<uint8_t>(node->fileType & 0xFFu));
    return QString::fromLatin1(nodeTypeKey(node->type));
}

bool bytesLookExecutable(const QByteArray &bytes)
{
    if (bytes.size() < 4)
        return false;
    const uint8_t *p = reinterpret_cast<const uint8_t *>(bytes.constData());
    return (p[0] == 'M' && p[1] == 'Z') || (p[0] == 'V' && p[1] == 'Z') ||
           (p[0] == 0x7F && p[1] == 'E' && p[2] == 'L' && p[3] == 'F');
}

QString executableKindForFormat(const QString &formatKey)
{
    if (formatKey.contains(QStringLiteral("elf")))
        return QStringLiteral("executable.elf");
    if (formatKey.contains(QStringLiteral("te")))
        return QStringLiteral("executable.te");
    if (formatKey.contains(QStringLiteral("pe")))
        return QStringLiteral("executable.pe");
    return QStringLiteral("executable");
}

bool isMetadataSection(const NormalizedSection &s)
{
    if (s.metadata || s.sha256.isEmpty())
        return true;
    const QString n = s.name;
    return n.startsWith(QStringLiteral(".debug")) || n.startsWith(QStringLiteral(".note")) ||
           n == QStringLiteral(".comment") || n == QStringLiteral(".GCC.command.line") ||
           n.startsWith(QStringLiteral(".gnu_debuglink")) || n.startsWith(QStringLiteral(".zdebug"));
}

QString normalizedContentHash(const NormalizedExecutable &norm)
{
    QStringList sectionTokens;
    for (const NormalizedSection &s : norm.sections) {
        if (isMetadataSection(s) || s.sha256.isEmpty() || s.size == 0 || s.sha256.startsWith(QStringLiteral("nobits:")) ||
            s.sha256.startsWith(QStringLiteral("unmapped:")))
            continue;
        sectionTokens.append(s.name + QLatin1Char(':') + s.sha256);
    }
    QStringList segmentTokens;
    if (sectionTokens.isEmpty()) {
        for (const NormalizedSegment &seg : norm.segments) {
            if (seg.type == 1 && !seg.sha256.isEmpty() && seg.size > 0)
                segmentTokens.append(QStringLiteral("PT_LOAD:") + seg.sha256);
        }
    }
    if (sectionTokens.isEmpty() && segmentTokens.isEmpty())
        return {};
    QCryptographicHash h(QCryptographicHash::Sha256);
    h.addData(norm.formatKey.toUtf8());
    h.addData("|");
    h.addData(norm.architecture.toUtf8());
    h.addData("|");
    h.addData(QByteArray::number(norm.bits));
    h.addData("|");
    h.addData(norm.endianness.toUtf8());
    for (const QString &t : sectionTokens) {
        h.addData("|");
        h.addData(t.toUtf8());
    }
    if (sectionTokens.isEmpty()) {
        h.addData("|basis:pt_load_segments");
        for (const QString &t : segmentTokens) {
            h.addData("|");
            h.addData(t.toUtf8());
        }
    }
    return QString::fromLatin1(h.result().toHex());
}

QJsonObject normalizedMetadata(const NormalizedExecutable &norm)
{
    QJsonObject o;
    o.insert(QStringLiteral("formatKey"), norm.formatKey);
    o.insert(QStringLiteral("formatLabel"), norm.formatLabel);
    o.insert(QStringLiteral("architecture"), norm.architecture);
    o.insert(QStringLiteral("endianness"), norm.endianness);
    o.insert(QStringLiteral("bits"), norm.bits);
    o.insert(QStringLiteral("entryPoint"), QStringLiteral("0x%1").arg(norm.entryPoint, 0, 16));
    o.insert(QStringLiteral("imageBase"), QStringLiteral("0x%1").arg(norm.imageBase, 0, 16));
    o.insert(QStringLiteral("soname"), norm.soname);
    o.insert(QStringLiteral("interpreter"), norm.interpreter);
    o.insert(QStringLiteral("needed"), QJsonArray::fromStringList(norm.needed.mid(0, 256)));
    o.insert(QStringLiteral("rpath"), QJsonArray::fromStringList(norm.rpath.mid(0, 16)));
    o.insert(QStringLiteral("runpath"), QJsonArray::fromStringList(norm.runpath.mid(0, 16)));
    o.insert(QStringLiteral("pie"), norm.pie);
    o.insert(QStringLiteral("sharedObject"), norm.sharedObject);
    o.insert(QStringLiteral("elfType"), norm.sharedObject ? QStringLiteral("shared_object") : norm.pie ? QStringLiteral("pie_executable")
                                                                                                       : QStringLiteral("other_or_pe_te"));
    o.insert(QStringLiteral("buildId"), norm.buildId.left(256));
    o.insert(QStringLiteral("compilerComment"), norm.compilerComment.left(256));
    o.insert(QStringLiteral("strippedForSymbols"), norm.strippedForSymbols);
    o.insert(QStringLiteral("symbolCount"), static_cast<double>(norm.symbolCount));
    o.insert(QStringLiteral("functionSymbolCount"), static_cast<double>(norm.functionSymbolCount));
    o.insert(QStringLiteral("rawSha256"), norm.rawSha256);
    o.insert(QStringLiteral("normalizedContentSha256"), normalizedContentHash(norm));
    o.insert(QStringLiteral("importedSymbols"), QJsonArray::fromStringList(norm.importedSymbols.mid(0, 1024)));
    o.insert(QStringLiteral("exportedSymbols"), QJsonArray::fromStringList(norm.exportedSymbols.mid(0, 1024)));
    QJsonArray sections;
    for (const NormalizedSection &s : norm.sections) {
        if (sections.size() >= 256)
            break;
        QJsonObject so;
        so.insert(QStringLiteral("name"), s.name.left(100));
        so.insert(QStringLiteral("address"), QStringLiteral("0x%1").arg(s.address, 0, 16));
        so.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(s.offset, 0, 16));
        so.insert(QStringLiteral("size"), static_cast<double>(s.size));
        so.insert(QStringLiteral("flags"), QStringLiteral("0x%1").arg(s.flags, 0, 16));
        so.insert(QStringLiteral("sha256"), s.sha256);
        so.insert(QStringLiteral("executable"), s.executable);
        so.insert(QStringLiteral("writable"), s.writable);
        so.insert(QStringLiteral("metadata"), s.metadata);
        sections.append(so);
    }
    o.insert(QStringLiteral("sections"), sections);
    QJsonArray segments;
    for (const NormalizedSegment &seg : norm.segments) {
        if (segments.size() >= 64)
            break;
        segments.append(QJsonObject{{QStringLiteral("type"), static_cast<int>(seg.type)},
                                    {QStringLiteral("offset"), QStringLiteral("0x%1").arg(seg.offset, 0, 16)},
                                    {QStringLiteral("virtualAddress"), QStringLiteral("0x%1").arg(seg.virtualAddress, 0, 16)},
                                    {QStringLiteral("size"), static_cast<double>(seg.size)},
                                    {QStringLiteral("sha256"), seg.sha256},
                                    {QStringLiteral("executable"), seg.executable},
                                    {QStringLiteral("writable"), seg.writable}});
    }
    o.insert(QStringLiteral("segments"), segments);
    return o;
}

QStringList normalizedSymbols(const NormalizedExecutable &norm, const QString &direction)
{
    const QStringList &source = direction == QStringLiteral("import") ? norm.importedSymbols : norm.exportedSymbols;
    QStringList out;
    for (const QString &raw : source) {
        if (out.size() >= 2048)
            break;
        QString name = raw.trimmed();
        if (direction == QStringLiteral("import")) {
            if (name.startsWith(QStringLiteral("lib:"))) {
                const QString lib = name.mid(4).trimmed();
                if (!lib.isEmpty() && !out.contains(QStringLiteral("lib:") + lib))
                    out.append(QStringLiteral("lib:") + lib.left(240));
                continue;
            }
            if (name.startsWith(QStringLiteral("sym:")))
                name = name.mid(4);
            if (name.contains(QLatin1Char('!')))
                name = name.section(QLatin1Char('!'), 1);
        }
        if (name.isEmpty() || name.size() > 240)
            continue;
        if (name.contains(QStringLiteral(".so")) || name.contains(QStringLiteral(".dll"), Qt::CaseInsensitive))
            continue;
        if (!out.contains(name))
            out.append(name);
    }
    return out;
}

void mergeMetadata(QJsonObject &target, const QJsonObject &extra)
{
    for (auto it = extra.constBegin(); it != extra.constEnd(); ++it)
        target.insert(it.key(), it.value());
}

bool readNodeHead4(const EmbeddedNode &node, QByteArray &out)
{
    if (!node.content || !node.content->read || node.content->size < 4)
        return false;
    QString err;
    out = node.content->read(0, 4, &err, CancellationToken{});
    return err.isEmpty() && out.size() == 4;
}

bool readNodeAllBytes(const EmbeddedNode &node, uint64_t maxBytes, const CancellationToken &token, QByteArray &out, QString *error)
{
    if (!node.content || !node.content->read) {
        if (error)
            *error = trCorpus("Embedded node has no readable content.");
        return false;
    }
    if (node.content->size > maxBytes || node.content->size > static_cast<uint64_t>(std::numeric_limits<qsizetype>::max())) {
        if (error)
            *error = trCorpus("Embedded node exceeds configured read bound.");
        return false;
    }
    const uint64_t size = node.content->size;
    out.clear();
    if (size == 0)
        return true;
    out.reserve(static_cast<qsizetype>(size));
    uint64_t pos = 0;
    while (pos < size) {
        token.throwIfCancelled();
        const uint64_t take = std::min<uint64_t>(256 * 1024, size - pos);
        QString err;
        const QByteArray chunk = node.content->read(pos, take, &err, token);
        if (!err.isEmpty() || static_cast<uint64_t>(chunk.size()) != take) {
            if (error)
                *error = err.isEmpty() ? trCorpus("Short read from embedded node content.") : err;
            return false;
        }
        out.append(chunk);
        pos += take;
    }
    return static_cast<uint64_t>(out.size()) == size;
}

bool hashEmbeddedNode(const EmbeddedNode &node, const CancellationToken &token, uint64_t maxBytes, QString &shaOut)
{
    if (!node.content || !node.content->read)
        return false;
    const uint64_t size = node.content->size;
    if (size > maxBytes)
        return false;
    QCryptographicHash hasher(QCryptographicHash::Sha256);
    uint64_t pos = 0;
    while (pos < size) {
        token.throwIfCancelled();
        const uint64_t take = std::min<uint64_t>(256 * 1024, size - pos);
        QString err;
        const QByteArray data = node.content->read(pos, take, &err, token);
        token.throwIfCancelled();
        if (!err.isEmpty() || static_cast<uint64_t>(data.size()) != take)
            return false;
        hasher.addData(data);
        pos += take;
    }
    shaOut = QString::fromLatin1(hasher.result().toHex());
    return true;
}

bool readSourceBounded(const ByteSource &source, uint64_t offset, uint64_t length, uint64_t maxLength, QByteArray &out)
{
    if (length > maxLength || !source.inRange(offset, length))
        return false;
    out = toQByteArray(source.read(offset, length));
    return static_cast<uint64_t>(out.size()) == length;
}

void appendTextStrings(const QByteArray &bytes, const QString &firmwareSha, const QString &artifactSha, const QString &path,
                       QVector<CorpusStringRecord> &strings, int maxStrings, const QSet<QString> *existing = nullptr)
{
    if (bytes.isEmpty() || strings.size() >= maxStrings)
        return;
    const QByteArray bounded = bytes.left(512 * 1024);
    if (bounded.left(64 * 1024).contains('\0'))
        return;
    const QString text = QString::fromUtf8(bounded);
    const QStringList lines = text.split(QLatin1Char('\n'));
    int added = 0;
    for (const QString &raw : lines) {
        if (strings.size() >= maxStrings || added >= 400)
            break;
        const QString line = raw.trimmed();
        if (line.size() < 4 || line.size() > 300)
            continue;
        bool printable = true;
        for (const QChar c : line) {
            const ushort u = c.unicode();
            if (u == 0x7F || (u < 0x20 && u != 0x09 && u != 0x0D)) {
                printable = false;
                break;
            }
        }
        if (!printable)
            continue;
        const QString value = line.left(240);
        if (existing && existing->contains(value))
            continue;
        CorpusStringRecord rec;
        rec.firmwareSha = firmwareSha;
        rec.artifactSha = artifactSha;
        rec.value = value;
        rec.kind = QStringLiteral("text_line");
        rec.sourcePath = path.left(512);
        strings.append(rec);
        ++added;
    }
}

void appendBinaryStrings(const QByteArray &bytes, const QString &firmwareSha, const QString &artifactSha, const QString &path,
                         QVector<CorpusStringRecord> &strings, int maxStrings, const CancellationToken &token)
{
    if (bytes.isEmpty() || strings.size() >= maxStrings)
        return;
    VectorByteSource source(bytes);
    StringOptions sopts;
    sopts.minLength = 6;
    sopts.maxStringLength = 180;
    sopts.maxResults = 400;
    sopts.ascii = true;
    sopts.utf8 = true;
    sopts.utf16le = false;
    sopts.utf16be = false;
    const StringScanResult result = extractStrings(source, sopts, token);
    for (const ExtractedString &s : result.strings) {
        if (strings.size() >= maxStrings)
            break;
        const QString value = s.text.trimmed().left(200);
        if (value.size() < 6)
            continue;
        CorpusStringRecord rec;
        rec.firmwareSha = firmwareSha;
        rec.artifactSha = artifactSha;
        rec.value = value;
        rec.kind = QStringLiteral("binary_string");
        rec.sourcePath = path.left(512);
        strings.append(rec);
    }
}

} // namespace

bool CorpusIndex::insertIndexedData(CorpusFirmwareRecord &record, const QVector<CorpusArtifactRecord> &artifacts,
                                    const QVector<CorpusComponentRecord> &components, const QVector<CorpusPackageRecord> &packages,
                                    const QVector<CorpusSymbolRecord> &symbols, const QVector<CorpusStringRecord> &strings,
                                    const QJsonObject &analyses, const QVector<CorpusBinaryFeatureRecord> &binaryFeatures,
                                    QString *error, const CancellationToken &token)
{
    if (!db_.transaction()) {
        setError(error, trCorpus("Cannot start corpus indexing transaction: %1").arg(db_.lastError().text()));
        return false;
    }
    bool ok = true;
    QString err;
    const QString ts = record.indexedAt.isEmpty() ? timestampNow({}) : record.indexedAt;
    if (!deleteFirmwareData(record.sha256, &err))
        ok = false;
    if (ok) {
        QSqlQuery q(db_);
        q.prepare(QStringLiteral("INSERT INTO firmwares(sha256,label,manufacturer,device_family,device_model,hardware_revision,"
                                 "version_label,release_date,architecture,format_key,format_label,operating_system,source_provenance,"
                                 "collection,tags_json,source_path,source_filename,size,mtime_ms,parser_version,import_status,analysis_state,"
                                 "limitations_json,external_tools_json,linked_projects_json,parent_sha,imported_at,indexed_at,node_count,"
                                 "file_count,filesystem_count,executable_count,package_count,certificate_count,artifact_count,symbol_count,"
                                 "component_count,matched_references,truncated) "
                                 "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                                 "ON CONFLICT(sha256) DO UPDATE SET label=excluded.label,manufacturer=excluded.manufacturer,"
                                 "device_family=excluded.device_family,device_model=excluded.device_model,hardware_revision=excluded.hardware_revision,"
                                 "version_label=excluded.version_label,release_date=excluded.release_date,architecture=excluded.architecture,"
                                 "format_key=excluded.format_key,format_label=excluded.format_label,operating_system=excluded.operating_system,"
                                 "source_provenance=excluded.source_provenance,collection=excluded.collection,tags_json=excluded.tags_json,"
                                 "source_path=excluded.source_path,source_filename=excluded.source_filename,size=excluded.size,mtime_ms=excluded.mtime_ms,"
                                 "parser_version=excluded.parser_version,import_status=excluded.import_status,analysis_state=excluded.analysis_state,"
                                 "limitations_json=excluded.limitations_json,external_tools_json=excluded.external_tools_json,"
                                 "linked_projects_json=excluded.linked_projects_json,parent_sha=excluded.parent_sha,imported_at=excluded.imported_at,"
                                 "indexed_at=excluded.indexed_at,node_count=excluded.node_count,file_count=excluded.file_count,"
                                 "filesystem_count=excluded.filesystem_count,executable_count=excluded.executable_count,"
                                 "package_count=excluded.package_count,certificate_count=excluded.certificate_count,"
                                 "artifact_count=excluded.artifact_count,symbol_count=excluded.symbol_count,component_count=excluded.component_count,"
                                 "matched_references=excluded.matched_references,truncated=excluded.truncated"));
        auto tagList = [](const QStringList &list) {
            return QString::fromUtf8(QJsonDocument(QJsonArray::fromStringList(list)).toJson(QJsonDocument::Compact));
        };
        const QVariantList values = {
            nn(record.sha256, 64),
            nn(record.label, 300),
            nn(record.manufacturer, 200),
            nn(record.deviceFamily, 200),
            nn(record.deviceModel, 200),
            nn(record.hardwareRevision, 120),
            nn(record.versionLabel, 120),
            nn(record.releaseDate, 64),
            nn(record.architecture, 128),
            nn(record.formatKey, 120),
            nn(record.formatLabel, 200),
            nn(record.operatingSystem, 200),
            nn(record.provenance, 400),
            nn(record.collection, 200),
            tagList(record.tags),
            nn(record.sourcePath, 2000),
            nn(record.sourceFilename, 300),
            QVariant::fromValue<qint64>(record.size),
            QVariant::fromValue<qint64>(record.mtimeMs),
            nn(record.parserVersion, 64),
            nn(record.importStatus, 32),
            nn(record.analysisState, 32),
            tagList(record.limitations),
            jsonCompact(record.externalTools),
            tagList(record.linkedProjects),
            nn(record.parentSha, 64),
            nn(record.importedAt, 64),
            nn(record.indexedAt, 64),
            record.nodeCount,
            record.fileCount,
            record.filesystemCount,
            record.executableCount,
            record.packageCount,
            record.certificateCount,
            record.artifactCount,
            record.symbolCount,
            record.componentCount,
            record.matchedReferences,
            record.truncated ? 1 : 0,
        };
        for (const QVariant &v : values)
            q.addBindValue(v);
        if (!q.exec()) {
            err = q.lastError().text();
            ok = false;
        }
    }
    if (ok && !record.parentSha.isEmpty()) {
        QSqlQuery gq(db_);
        gq.prepare(QStringLiteral("INSERT OR REPLACE INTO genealogy_explicit(parent_sha, child_sha, relation, confidence, score, evidence_json, created_at) "
                                  "VALUES(?, ?, 'explicit_parent', 'confirmed_user_metadata', 1.0, ?, ?)"));
        gq.addBindValue(record.parentSha);
        gq.addBindValue(record.sha256);
        gq.addBindValue(jsonCompact(QJsonObject{{QStringLiteral("source"), QStringLiteral("user-supplied parent metadata")},
                                                {QStringLiteral("chronologyBasis"), QStringLiteral("explicit_parent_metadata")},
                                                {QStringLiteral("parentPresent"), firmware(record.parentSha).has_value()}}));
        gq.addBindValue(ts);
        if (!gq.exec()) {
            err = gq.lastError().text();
            ok = false;
        }
    }
    if (ok) {
        QSqlQuery cq(db_);
        cq.prepare(QStringLiteral("INSERT INTO artifact_contents(sha256, size, primary_kind, first_seen_at, metadata_json) VALUES(?, ?, ?, ?, ?) "
                                  "ON CONFLICT(sha256) DO UPDATE SET size=MAX(size, excluded.size), "
                                  "metadata_json=CASE WHEN LENGTH(metadata_json) < LENGTH(excluded.metadata_json) THEN excluded.metadata_json ELSE metadata_json END"));
        QSqlQuery oq(db_);
        oq.prepare(QStringLiteral("INSERT OR REPLACE INTO artifact_occurrences(sha256, firmware_sha, kind, scope, path, name, origin, "
                                  "source_offset, derived, provenance, tool_version, metadata_json, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"));
        for (const CorpusArtifactRecord &a : artifacts) {
            token.throwIfCancelled();
            if (!validSha256(a.sha256)) {
                err = trCorpus("Internal corpus indexing error: invalid artifact SHA-256.");
                ok = false;
                break;
            }
            cq.addBindValue(a.sha256);
            cq.addBindValue(QVariant::fromValue<qint64>(static_cast<qint64>(a.size)));
            cq.addBindValue(nn(a.kind, 96));
            cq.addBindValue(a.createdAt.isEmpty() ? ts : a.createdAt);
            cq.addBindValue(jsonCompact(a.metadata));
            if (!cq.exec()) {
                err = cq.lastError().text();
                ok = false;
                break;
            }
            oq.addBindValue(a.sha256);
            oq.addBindValue(record.sha256);
            oq.addBindValue(nn(a.kind, 120));
            oq.addBindValue(nn(a.scope, 400));
            oq.addBindValue(nn(a.path, 1024));
            oq.addBindValue(nn(a.name, 300));
            oq.addBindValue(nn(a.origin, 80));
            oq.addBindValue(a.sourceOffset == kInvalidOffset ? QVariant(-1) : QVariant(static_cast<qint64>(a.sourceOffset)));
            oq.addBindValue(a.derived ? 1 : 0);
            oq.addBindValue(nn(a.provenance, 1000));
            oq.addBindValue(nn(a.toolVersion, 120));
            oq.addBindValue(jsonCompact(a.metadata));
            oq.addBindValue(a.createdAt.isEmpty() ? ts : a.createdAt);
            if (!oq.exec()) {
                err = oq.lastError().text();
                ok = false;
                break;
            }
        }
    }
    if (ok) {
        QSqlQuery cq(db_);
        cq.prepare(QStringLiteral("INSERT OR REPLACE INTO components(firmware_sha, layer, component_id, name, vendor, component_type, "
                                  "version, version_confidence, identification_state, confidence, source, evidence_ids_json, "
                                  "source_paths_json, conflicts_json, provenance_summary, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"));
        auto tagList = [](const QStringList &list) {
            return QString::fromUtf8(QJsonDocument(QJsonArray::fromStringList(list)).toJson(QJsonDocument::Compact));
        };
        for (const CorpusComponentRecord &c : components) {
            token.throwIfCancelled();
            cq.addBindValue(nn(record.sha256, 64));
            cq.addBindValue(nn(c.layer, 32));
            cq.addBindValue(nn(c.componentId, 64));
            cq.addBindValue(nn(c.name, 200));
            cq.addBindValue(nn(c.vendor, 200));
            cq.addBindValue(nn(c.componentType, 64));
            cq.addBindValue(nn(c.version, 80));
            cq.addBindValue(nn(c.versionConfidence, 32));
            cq.addBindValue(nn(c.identificationState, 48));
            cq.addBindValue(nn(c.confidence, 32));
            cq.addBindValue(nn(c.source, 64));
            cq.addBindValue(tagList(c.evidenceIds));
            cq.addBindValue(tagList(c.sourcePaths));
            cq.addBindValue(tagList(c.conflicts));
            cq.addBindValue(nn(c.provenanceSummary, 1000));
            cq.addBindValue(c.createdAt.isEmpty() ? ts : c.createdAt);
            if (!cq.exec()) {
                err = cq.lastError().text();
                ok = false;
                break;
            }
        }
    }
    if (ok) {
        QSqlQuery pq(db_);
        pq.prepare(QStringLiteral("INSERT OR IGNORE INTO packages(firmware_sha, manager, name, version, architecture, status, depends, source_path, evidence_json) "
                                  "VALUES(?,?,?,?,?,?,?,?,?)"));
        auto tagList = [](const QStringList &list) {
            return QString::fromUtf8(QJsonDocument(QJsonArray::fromStringList(list)).toJson(QJsonDocument::Compact));
        };
        for (const CorpusPackageRecord &p : packages) {
            token.throwIfCancelled();
            pq.addBindValue(nn(record.sha256, 64));
            pq.addBindValue(nn(p.manager, 32));
            pq.addBindValue(nn(p.name, 200));
            pq.addBindValue(nn(p.version, 80));
            pq.addBindValue(nn(p.architecture, 64));
            pq.addBindValue(nn(p.status, 120));
            pq.addBindValue(nn(p.depends, 2000));
            pq.addBindValue(nn(p.sourcePath, 1000));
            pq.addBindValue(tagList(p.evidence.mid(0, 16)));
            if (!pq.exec()) {
                err = pq.lastError().text();
                ok = false;
                break;
            }
        }
    }
    if (ok) {
        QSqlQuery sq(db_);
        sq.prepare(QStringLiteral("INSERT OR IGNORE INTO symbols(firmware_sha, artifact_sha, name, direction, kind, source_path) VALUES(?,?,?,?,?,?)"));
        for (const CorpusSymbolRecord &s : symbols) {
            token.throwIfCancelled();
            sq.addBindValue(nn(record.sha256, 64));
            sq.addBindValue(nn(s.artifactSha, 64));
            sq.addBindValue(nn(s.name, 240));
            sq.addBindValue(nn(s.direction, 32));
            sq.addBindValue(nn(s.kind, 32));
            sq.addBindValue(nn(s.sourcePath, 512));
            if (!sq.exec()) {
                err = sq.lastError().text();
                ok = false;
                break;
            }
        }
    }
    if (ok) {
        QSqlQuery stq(db_);
        stq.prepare(QStringLiteral("INSERT OR IGNORE INTO strings(firmware_sha, artifact_sha, value, kind, source_path) VALUES(?,?,?,?,?)"));
        for (const CorpusStringRecord &s : strings) {
            token.throwIfCancelled();
            stq.addBindValue(nn(record.sha256, 64));
            stq.addBindValue(nn(s.artifactSha, 64));
            stq.addBindValue(nn(s.value, 240));
            stq.addBindValue(nn(s.kind, 32));
            stq.addBindValue(nn(s.sourcePath, 512));
            if (!stq.exec()) {
                err = stq.lastError().text();
                ok = false;
                break;
            }
        }
    }
    if (ok) {
        QSqlQuery aq(db_);
        aq.prepare(QStringLiteral("INSERT OR REPLACE INTO analyses(firmware_sha, kind, summary_json, created_at) VALUES(?,?,?,?)"));
        for (auto it = analyses.constBegin(); it != analyses.constEnd(); ++it) {
            aq.addBindValue(nn(record.sha256, 64));
            aq.addBindValue(nn(it.key(), 64));
            aq.addBindValue(jsonCompact(it.value().toObject()));
            aq.addBindValue(ts);
            if (!aq.exec()) {
                err = aq.lastError().text();
                ok = false;
                break;
            }
        }
    }
    if (ok) {
        QSqlQuery bq(db_);
        bq.prepare(QStringLiteral("INSERT OR REPLACE INTO binary_features(firmware_sha, artifact_sha, schema_version, algorithm, "
                                  "format_key, architecture, bits, endianness, artifact_size, raw_sha256, normalized_sha256, "
                                  "feature_json, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"));
        QSet<QString> storedFeatureArtifacts;
        for (const CorpusBinaryFeatureRecord &f : binaryFeatures) {
            token.throwIfCancelled();
            if (storedFeatureArtifacts.contains(f.artifactSha)) {
                // parse error causes abort below
                continue;
            }
            storedFeatureArtifacts.insert(f.artifactSha);
            bq.addBindValue(nn(record.sha256, 64));
            bq.addBindValue(nn(f.artifactSha, 64));
            bq.addBindValue(nn(f.schemaVersion, 80));
            bq.addBindValue(nn(f.algorithm, 120));
            bq.addBindValue(nn(f.formatKey, 80));
            bq.addBindValue(nn(f.architecture, 80));
            bq.addBindValue(f.bits);
            bq.addBindValue(nn(f.endianness, 16));
            bq.addBindValue(QVariant::fromValue<qint64>(static_cast<qint64>(f.size)));
            bq.addBindValue(nn(f.rawSha256, 64));
            bq.addBindValue(nn(f.normalizedSha256, 64));
            bq.addBindValue(nn(f.featureJson, 4 * 1024 * 1024));
            bq.addBindValue(f.createdAt.isEmpty() ? ts : f.createdAt);
            if (!bq.exec()) {
                err = bq.lastError().text();
                ok = false;
                break;
            }
        }
    }
    if (!ok) {
        db_.rollback();
        setError(error, trCorpus("Corpus indexing transaction failed: %1").arg(err));
        return false;
    }
    if (!db_.commit()) {
        err = db_.lastError().text();
        db_.rollback();
        setError(error, trCorpus("Cannot commit corpus indexing transaction: %1").arg(err));
        return false;
    }
    return true;
}

bool CorpusIndex::addFirmware(const QString &imagePath, const CorpusAddOptions &options, CorpusFirmwareRecord *out,
                              bool *insertedOut, QString *error, const CancellationToken &token, const ProgressFn &progress)
{
    if (insertedOut)
        *insertedOut = false;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return false;
    }
    if (options.maxArtifacts <= 0 || options.maxArtifacts > 500000 || options.maxArtifactsPerKind <= 0 ||
        options.maxArtifactsPerKind > 500000 || options.maxSymbols <= 0 || options.maxSymbols > 1000000 ||
        options.maxStrings < 0 || options.maxStrings > 500000 || options.maxArtifactBytes == 0 ||
        options.maxArtifactBytes > 512ULL * 1024 * 1024 || options.maxIndexHashBytes > 8ULL * 1024 * 1024 * 1024ULL) {
        setError(error, trCorpus("Corpus indexing limits are outside supported bounds."));
        return false;
    }
    const QFileInfo fi(imagePath);
    if (imagePath.trimmed().isEmpty() || !fi.exists() || fi.isSymLink() || !fi.isFile()) {
        setError(error, trCorpus("Firmware path is missing, not a regular file or is a symbolic link: %1").arg(imagePath));
        return false;
    }
    const QString absPath = fi.absoluteFilePath();
    std::shared_ptr<FileByteSource> source;
    try {
        source = FileByteSource::open(absPath);
    } catch (const std::exception &e) {
        setError(error, trCorpus("Cannot open firmware read-only: %1").arg(QString::fromUtf8(e.what())));
        return false;
    }
    const QString sha = sha256Hex(*source, token, [&](uint64_t done, uint64_t total) {
        if (progress)
            progress(total ? static_cast<uint64_t>(25.0L * static_cast<long double>(done) / static_cast<long double>(total)) : 25, 100);
    });
    token.throwIfCancelled();
    const QString ts = timestampNow(options);
    const bool existed = firmware(sha).has_value();
    if (existed && !options.forceReindex) {
        QString err;
        if (!applyMetadataUpdate(sha, options, false, &err)) {
            setError(error, err);
            return false;
        }
        auto updated = firmware(sha, &err);
        if (!updated) {
            setError(error, err);
            return false;
        }
        if (out)
            *out = *updated;
        if (progress)
            progress(100, 100);
        return true;
    }
    CorpusFirmwareRecord rec;
    rec.sha256 = sha;
    rec.label = options.label.trimmed().isEmpty() ? fi.fileName().left(300) : options.label.trimmed().left(300);
    rec.manufacturer = options.manufacturer.trimmed().left(200);
    rec.deviceFamily = options.deviceFamily.trimmed().left(200);
    rec.deviceModel = options.deviceModel.trimmed().left(200);
    rec.hardwareRevision = options.hardwareRevision.trimmed().left(120);
    rec.versionLabel = options.versionLabel.trimmed().left(120);
    rec.releaseDate = options.releaseDate.trimmed().left(64);
    rec.architecture = options.architecture.trimmed().left(128);
    rec.operatingSystem = options.operatingSystem.trimmed().left(200);
    rec.provenance = options.provenance.trimmed().isEmpty() ? trCorpus("User-authorized local firmware file").left(400) : options.provenance.trimmed().left(400);
    rec.collection = options.collection.trimmed().left(200);
    rec.tags = boundedList(options.tags, 64, 64);
    rec.sourcePath = absPath.left(2000);
    rec.sourceFilename = fi.fileName().left(300);
    rec.size = fi.size();
    rec.mtimeMs = fi.lastModified().toMSecsSinceEpoch();
    rec.parserVersion = QString::fromLatin1(kParserVersion);
    rec.importedAt = ts;
    rec.indexedAt = ts;
    rec.parentSha = options.parentSha.trimmed().toLower().left(64);
    rec.linkedProjects = boundedList(options.linkedProjects, 32, 128);
    rec.externalTools.insert(QStringLiteral("firmwareScope"), QString::fromLatin1(kAppVersion));
    rec.externalTools.insert(QStringLiteral("parser"), QString::fromLatin1(kParserVersion));
    for (auto it = options.externalTools.constBegin(); it != options.externalTools.constEnd(); ++it)
        rec.externalTools.insert(it.key().left(64), it.value().left(160));
    if (existed) {
        const auto old = firmware(sha);
        if (old) {
            if (options.label.trimmed().isEmpty())
                rec.label = old->label;
            if (rec.manufacturer.isEmpty())
                rec.manufacturer = old->manufacturer;
            if (rec.deviceFamily.isEmpty())
                rec.deviceFamily = old->deviceFamily;
            if (rec.deviceModel.isEmpty())
                rec.deviceModel = old->deviceModel;
            if (rec.hardwareRevision.isEmpty())
                rec.hardwareRevision = old->hardwareRevision;
            if (rec.versionLabel.isEmpty())
                rec.versionLabel = old->versionLabel;
            if (rec.releaseDate.isEmpty())
                rec.releaseDate = old->releaseDate;
            if (rec.architecture.isEmpty())
                rec.architecture = old->architecture;
            if (rec.operatingSystem.isEmpty())
                rec.operatingSystem = old->operatingSystem;
            if (options.tags.isEmpty())
                rec.tags = old->tags;
            if (rec.collection.isEmpty())
                rec.collection = old->collection;
            if (rec.parentSha.isEmpty())
                rec.parentSha = old->parentSha;
            if (rec.provenance.isEmpty())
                rec.provenance = old->provenance;
            if (!old->importedAt.isEmpty())
                rec.importedAt = old->importedAt;
            if (!old->linkedProjects.isEmpty() && options.linkedProjects.isEmpty())
                rec.linkedProjects = old->linkedProjects;
        }
    }
    if (!rec.parentSha.isEmpty() && !validSha256(rec.parentSha)) {
        setError(error, trCorpus("Explicit parent SHA-256 is not a 64-character lowercase hex digest."));
        return false;
    }

    QVector<CorpusArtifactRecord> artifacts;
    QVector<CorpusComponentRecord> components;
    QVector<CorpusPackageRecord> packages;
    QVector<CorpusSymbolRecord> symbols;
    QVector<CorpusStringRecord> strings;
    QJsonObject analyses;
    QStringList limitations;
    uint64_t hashBudget = options.maxIndexHashBytes;
    bool truncated = false;
    QHash<QString, int> kindCounts;
    QSet<QString> seenSymbols;
    int certificateArtifacts = 0;
    int executableArtifacts = 0;
    bool uefiDetected = false;

    auto addLimitation = [&](const QString &message) {
        if (limitations.size() < 64 && !message.trimmed().isEmpty()) {
            const QString clipped = message.trimmed().left(500);
            if (!limitations.contains(clipped))
                limitations.append(clipped);
        }
    };
    auto addArtifact = [&](const CorpusArtifactRecord &artifact) -> bool {
        if (artifacts.size() >= options.maxArtifacts) {
            truncated = true;
            addLimitation(trCorpus("Artifact count bound (%1) reached; remaining artifacts were not indexed.").arg(options.maxArtifacts));
            return false;
        }
        const int count = kindCounts.value(artifact.kind) + 1;
        kindCounts.insert(artifact.kind, count);
        if (count > options.maxArtifactsPerKind) {
            truncated = true;
            addLimitation(trCorpus("Per-kind artifact bound (%1) reached for '%2'.").arg(options.maxArtifactsPerKind).arg(artifact.kind));
            return false;
        }
        artifacts.append(artifact);
        if (artifact.kind == QStringLiteral("certificate.x509") || artifact.kind == QStringLiteral("embedded.certificate"))
            ++certificateArtifacts;
        if (artifact.kind.startsWith(QStringLiteral("executable.")) || artifact.kind == QStringLiteral("embedded.executable"))
            ++executableArtifacts;
        return true;
    };
    auto appendSymbols = [&](const QString &artifactSha, const QString &path, const QStringList &names, const QString &direction,
                             const QString &kind) {
        for (const QString &name : names) {
            if (symbols.size() >= options.maxSymbols) {
                truncated = true;
                return;
            }
            const QString key = artifactSha + QLatin1Char('|') + direction + QLatin1Char('|') + kind + QLatin1Char('|') + name;
            if (seenSymbols.contains(key))
                continue;
            seenSymbols.insert(key);
            CorpusSymbolRecord sr;
            sr.firmwareSha = rec.sha256;
            sr.artifactSha = artifactSha;
            sr.name = name.left(240);
            sr.direction = direction;
            sr.kind = kind;
            sr.sourcePath = path.left(512);
            symbols.append(sr);
        }
    };
    auto addExecutableArtifact = [&](const QByteArray &bytes, const QString &scope, const QString &path, const QString &name,
                                     const QString &origin, uint64_t sourceOffset, bool derived, const QString &provenance,
                                     const QJsonObject &extraMeta, const QString &kindOverride, bool *normalizedOut = nullptr) -> bool {
        if (normalizedOut)
            *normalizedOut = false;
        if (bytes.isEmpty() || static_cast<uint64_t>(bytes.size()) > options.maxArtifactBytes)
            return false;
        const NormalizedExecutable norm = normalizeExecutable(
            Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size())), token);
        if (!norm.ok)
            return false;
        if (normalizedOut)
            *normalizedOut = true;
        const QString artifactSha = validSha256(norm.rawSha256)
                                        ? norm.rawSha256
                                        : QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
        CorpusArtifactRecord a;
        a.sha256 = artifactSha;
        a.size = static_cast<uint64_t>(bytes.size());
        a.kind = kindOverride.isEmpty() ? executableKindForFormat(norm.formatKey) : kindOverride;
        a.scope = scope.left(400);
        a.path = path.left(1024);
        a.name = name.left(300);
        a.origin = origin.left(80);
        a.sourceOffset = sourceOffset;
        a.derived = derived;
        a.provenance = provenance.left(1000);
        a.toolVersion = QString::fromLatin1(kAppVersion);
        a.metadata = normalizedMetadata(norm);
        mergeMetadata(a.metadata, extraMeta);
        if (!addArtifact(a))
            return true; // executable handled/ignored by explicit bounds
        appendSymbols(artifactSha, a.path, normalizedSymbols(norm, QStringLiteral("import")), QStringLiteral("import"),
                      QStringLiteral("function_or_symbol"));
        appendSymbols(artifactSha, a.path, normalizedSymbols(norm, QStringLiteral("export")), QStringLiteral("export"),
                      QStringLiteral("function_or_symbol"));
        if (strings.size() < options.maxStrings)
            appendBinaryStrings(bytes, rec.sha256, artifactSha, a.path, strings, options.maxStrings, token);
        return true;
    };

    try {
        if (progress)
            progress(28, 100);
        EmbeddedImageResult embedded;
        EmbeddedAnalysisResult embeddedAnalysis;
        if (options.includeEmbedded) {
            EmbeddedProbeOptions eopts;
            eopts.limits.maxNodes = std::max(30000, options.maxArtifacts);
            eopts.limits.maxFiles = std::max(15000, options.maxArtifacts);
            embedded = analyzeEmbeddedImage(source, eopts, token);
            if (embedded.ok) {
                if (progress)
                    progress(42, 100);
                for (const EmbeddedNode &node : embedded.nodes) {
                    token.throwIfCancelled();
                    const bool researchStructuralNode =
                        node.kind == EmbeddedNodeKind::Partition ||
                        node.formatId.startsWith(QStringLiteral("flash.")) ||
                        node.formatId.startsWith(QStringLiteral("partition.")) ||
                        node.formatId == QStringLiteral("container.fit") || node.formatId == QStringLiteral("firmware.fdt") ||
                        node.formatId.startsWith(QStringLiteral("fit.")) || node.formatId == QStringLiteral("container.uimage");
                    if (node.kind != EmbeddedNodeKind::File && node.kind != EmbeddedNodeKind::Kernel &&
                        node.kind != EmbeddedNodeKind::Symlink && node.kind != EmbeddedNodeKind::Hardlink &&
                        node.kind != EmbeddedNodeKind::Certificate && node.kind != EmbeddedNodeKind::FilesystemImage &&
                        !researchStructuralNode)
                        continue;
                    const int fsIdx = [&]() {
                        int p = node.parent;
                        int guard = 0;
                        while (p >= 0 && p < embedded.nodes.size() && guard++ < 128) {
                            if (embedded.nodes[static_cast<size_t>(p)].kind == EmbeddedNodeKind::Filesystem)
                                return p;
                            p = embedded.nodes[static_cast<size_t>(p)].parent;
                        }
                        return -1;
                    }();
                    QString scope = QStringLiteral("embedded:root");
                    if (fsIdx >= 0) {
                        const EmbeddedNode &fsNode = embedded.nodes[static_cast<size_t>(fsIdx)];
                        scope = fsNode.formatId + QLatin1Char(':') + fsNode.path;
                    }
                    const QString path = embeddedNodePath(node);
                    const QString name = node.name.isEmpty() ? path.section(QLatin1Char('/'), -1) : node.name;
                    QString origin = node.derived ? QStringLiteral("decompressed") : QStringLiteral("extracted");
                    QString kind;
                    QString nodeSha = node.sha256;
                    QJsonObject extra;
                    extra.insert(QStringLiteral("embeddedKind"), embeddedNodeKindKey(node.kind));
                    extra.insert(QStringLiteral("embeddedFormat"), node.formatId.left(120));
                    extra.insert(QStringLiteral("fileType"), node.fileType.left(100));
                    extra.insert(QStringLiteral("mode"), QStringLiteral("0%1").arg(node.mode, 7, 8, QLatin1Char('0')));
                    extra.insert(QStringLiteral("uid"), static_cast<int>(node.uid));
                    extra.insert(QStringLiteral("gid"), static_cast<int>(node.gid));
                    extra.insert(QStringLiteral("mtime"), static_cast<double>(node.mtime));
                    extra.insert(QStringLiteral("inode"), static_cast<double>(node.inode));
                    extra.insert(QStringLiteral("nlink"), static_cast<int>(node.nlink));
                    extra.insert(QStringLiteral("linkTarget"), node.linkTarget.left(1024));
                    extra.insert(QStringLiteral("originalOffset"), node.originalOffset == kInvalidOffset ? QString() : QStringLiteral("0x%1").arg(node.originalOffset, 0, 16));
                    extra.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(node.warnings.mid(0, 8)));
                    if (node.kind == EmbeddedNodeKind::Symlink) {
                        if (nodeSha.isEmpty()) {
                            QCryptographicHash h(QCryptographicHash::Sha256);
                            h.addData(QByteArrayLiteral("symlink:"));
                            h.addData(node.linkTarget.toUtf8());
                            nodeSha = QString::fromLatin1(h.result().toHex());
                        }
                        origin = QStringLiteral("reconstructed");
                        kind = QStringLiteral("embedded.symlink");
                    } else if (node.kind == EmbeddedNodeKind::Hardlink) {
                        if (node.sha256.isEmpty() && node.content && node.content->size <= options.maxArtifactBytes &&
                            node.content->size <= hashBudget) {
                            if (hashEmbeddedNode(node, token, options.maxArtifactBytes, nodeSha))
                                hashBudget -= node.content->size;
                        }
                        if (nodeSha.isEmpty()) {
                            QCryptographicHash h(QCryptographicHash::Sha256);
                            h.addData(QByteArrayLiteral("hardlink-metadata:"));
                            h.addData(node.linkTarget.toUtf8());
                            nodeSha = QString::fromLatin1(h.result().toHex());
                            origin = QStringLiteral("reconstructed");
                        }
                        kind = QStringLiteral("embedded.hardlink");
                    } else if (node.kind == EmbeddedNodeKind::FilesystemImage) {
                        kind = QStringLiteral("embedded.filesystem_image");
                    } else if (node.kind == EmbeddedNodeKind::Partition) {
                        kind = QStringLiteral("embedded.partition");
                    } else if (node.formatId == QStringLiteral("flash.intel-ifd") || node.formatId == QStringLiteral("flash.intel-region")) {
                        kind = node.formatId == QStringLiteral("flash.intel-ifd") ? QStringLiteral("embedded.ifd") : QStringLiteral("embedded.ifd_region");
                    } else if (node.formatId == QStringLiteral("flash.cbfs") || node.formatId == QStringLiteral("flash.cbfs-file")) {
                        kind = node.formatId == QStringLiteral("flash.cbfs") ? QStringLiteral("embedded.cbfs") : QStringLiteral("embedded.cbfs_file");
                    } else if (node.formatId == QStringLiteral("firmware.fdt") || node.formatId.startsWith(QStringLiteral("fit.image")) ||
                               node.formatId.startsWith(QStringLiteral("fit.config"))) {
                        kind = QStringLiteral("embedded.device_tree");
                    } else if (node.formatId == QStringLiteral("container.fit") || node.formatId == QStringLiteral("fit.decoded")) {
                        kind = QStringLiteral("embedded.fit");
                    } else if (node.formatId == QStringLiteral("container.uimage")) {
                        kind = QStringLiteral("embedded.uimage");
                    } else if (node.formatId.startsWith(QStringLiteral("flash.")) || node.formatId.startsWith(QStringLiteral("partition."))) {
                        kind = QStringLiteral("embedded.partition");
                    } else if (node.content) {
                        const uint64_t size = node.content->size;
                        if (nodeSha.isEmpty() && size > 0) {
                            if (size <= options.maxArtifactBytes && size <= hashBudget) {
                                if (!hashEmbeddedNode(node, token, options.maxArtifactBytes, nodeSha)) {
                                    truncated = true;
                                    addLimitation(trCorpus("Some embedded file content could not be hashed within bounds."));
                                    continue;
                                }
                                hashBudget -= size;
                            } else {
                                truncated = true;
                                addLimitation(trCorpus("Embedded file exceeded artifact/hash bounds and was not indexed."));
                                continue;
                            }
                        } else if (nodeSha.isEmpty() && size == 0) {
                            nodeSha = QString::fromLatin1(QCryptographicHash::hash(QByteArray{}, QCryptographicHash::Sha256).toHex());
                        }
                        if (node.kind == EmbeddedNodeKind::Kernel)
                            kind = QStringLiteral("embedded.kernel");
                        else if (node.kind == EmbeddedNodeKind::Certificate)
                            kind = QStringLiteral("embedded.certificate");
                        else
                            kind = QStringLiteral("embedded.file");
                    } else {
                        continue;
                    }
                    if (!validSha256(nodeSha)) {
                        truncated = true;
                        continue;
                    }
                    const uint64_t reportedSize = node.kind == EmbeddedNodeKind::Symlink
                                                      ? static_cast<uint64_t>(node.linkTarget.toUtf8().size())
                                                  : node.content ? node.content->size
                                                                 : node.size;
                    const uint64_t sourceOffset = (node.derived || node.originalOffset == kInvalidOffset)
                                                      ? (node.derived ? kInvalidOffset : node.originalOffset)
                                                      : node.sourceOffset;
                    const QString provenance = (node.provenance.isEmpty() ? trCorpus("Embedded filesystem tree") : node.provenance).left(1000);
                    bool handledExecutable = false;
                    if ((node.kind == EmbeddedNodeKind::File || node.kind == EmbeddedNodeKind::Kernel || node.kind == EmbeddedNodeKind::Other) &&
                        node.content && node.content->size > 0 && node.content->size <= options.maxArtifactBytes) {
                        QByteArray head;
                        const bool hintExe = node.fileType.contains(QStringLiteral("elf"), Qt::CaseInsensitive) ||
                                             node.fileType.contains(QStringLiteral("pe"), Qt::CaseInsensitive) ||
                                             node.fileType.contains(QStringLiteral("te"), Qt::CaseInsensitive) ||
                                             node.fileType.contains(QStringLiteral("executable"), Qt::CaseInsensitive);
                        bool maybeExe = hintExe;
                        if (!maybeExe && readNodeHead4(node, head))
                            maybeExe = bytesLookExecutable(head);
                        if (maybeExe) {
                            QByteArray bytes;
                            QString readErr;
                            if (readNodeAllBytes(node, std::min<uint64_t>(options.maxArtifactBytes, 48ULL * 1024 * 1024), token, bytes, &readErr) &&
                                bytesLookExecutable(bytes)) {
                                bool normalized = false;
                                handledExecutable = addExecutableArtifact(bytes, scope, path, name, origin, sourceOffset, node.derived, provenance,
                                                                          extra, QString(), &normalized);
                            }
                        }
                    }
                    if (handledExecutable)
                        continue;
                    if ((kind == QStringLiteral("embedded.file") || kind == QStringLiteral("embedded.kernel")) && node.content) {
                        const bool likelyText = node.fileType.contains(QStringLiteral("config"), Qt::CaseInsensitive) ||
                                                node.fileType.contains(QStringLiteral("script"), Qt::CaseInsensitive) ||
                                                node.fileType.contains(QStringLiteral("web"), Qt::CaseInsensitive) ||
                                                node.fileType.contains(QStringLiteral("text"), Qt::CaseInsensitive) ||
                                                node.fileType.contains(QStringLiteral("os-release"), Qt::CaseInsensitive) ||
                                                node.fileType.contains(QStringLiteral("package"), Qt::CaseInsensitive);
                        bool textLike = likelyText;
                        QByteArray sample;
                        if (node.content->size > 0 && node.content->size <= 512 * 1024) {
                            QString err;
                            sample = node.content->read(0, std::min<uint64_t>(512, node.content->size), &err, token);
                            if (!err.isEmpty())
                                sample.clear();
                            if (!sample.isEmpty() && !sample.contains('\0'))
                                textLike = true;
                        }
                        if (textLike) {
                            kind = QStringLiteral("embedded.text_file");
                            if (node.content->size <= 512 * 1024 && strings.size() < options.maxStrings) {
                                QByteArray bytes;
                                QString err;
                                if (readNodeAllBytes(node, 512 * 1024, token, bytes, &err))
                                    appendTextStrings(bytes, rec.sha256, nodeSha, path, strings, options.maxStrings);
                            }
                        }
                    }
                    CorpusArtifactRecord a;
                    a.sha256 = nodeSha;
                    a.size = reportedSize;
                    a.kind = kind;
                    a.scope = scope.left(400);
                    a.path = path.left(1024);
                    a.name = name.left(300);
                    a.origin = origin;
                    a.sourceOffset = sourceOffset;
                    a.derived = node.derived;
                    a.provenance = provenance;
                    a.toolVersion = QString::fromLatin1(kAppVersion);
                    a.metadata = extra;
                    addArtifact(a);
                }
                if (options.includeComponents || options.includeEmbedded) {
                    embeddedAnalysis = analyzeEmbeddedLinux(embedded, eopts.limits, token);
                    if (progress)
                        progress(55, 100);
                    if (embeddedAnalysis.ok) {
                        for (const EmbeddedPackageRecord &p : embeddedAnalysis.packages) {
                            if (packages.size() >= options.maxArtifacts * 4)
                                break;
                            CorpusPackageRecord pr;
                            pr.firmwareSha = rec.sha256;
                            pr.manager = p.manager;
                            pr.name = p.name;
                            pr.version = p.version;
                            pr.architecture = p.architecture;
                            pr.status = p.status;
                            pr.depends = p.depends;
                            pr.sourcePath = p.sourcePath;
                            pr.evidence = p.evidence;
                            packages.append(pr);
                        }
                        for (const EmbeddedCertificateRef &cert : embeddedAnalysis.certificates) {
                            if (!validSha256(cert.sha256) || artifacts.size() >= options.maxArtifacts)
                                continue;
                            CorpusArtifactRecord a;
                            a.sha256 = cert.sha256;
                            a.size = 0;
                            a.kind = QStringLiteral("certificate.x509");
                            a.scope = QStringLiteral("embedded");
                            a.path = cert.path.left(1024);
                            a.name = cert.subject.left(200);
                            a.origin = QStringLiteral("extracted");
                            a.sourceOffset = kInvalidOffset;
                            a.derived = false;
                            a.provenance = cert.provenance.left(1000);
                            a.toolVersion = QString::fromLatin1(kAppVersion);
                            a.metadata.insert(QStringLiteral("subject"), cert.subject);
                            a.metadata.insert(QStringLiteral("issuer"), cert.issuer);
                            a.metadata.insert(QStringLiteral("serialHex"), cert.serialHex);
                            a.metadata.insert(QStringLiteral("notBefore"), cert.notBefore);
                            a.metadata.insert(QStringLiteral("notAfter"), cert.notAfter);
                            a.metadata.insert(QStringLiteral("parsed"), cert.parsed);
                            a.metadata.insert(QStringLiteral("signatureVerified"), false);
                            addArtifact(a);
                        }
                        if (options.includeComponents) {
                            EmbeddedComponentOptions copts;
                            copts.maxComponents = 256;
                            EmbeddedResearchOptions ropts;
                            ropts.probe = eopts;
                            const EmbeddedResearchResult research = analyzeEmbeddedResearch(source, ropts, token);
                            const ComponentInventoryResult embeddedComponents =
                                analyzeEmbeddedComponents(embeddedAnalysis, copts, token, {}, research.ok ? &research : nullptr);
                            if (research.ok) {
                                analyses.insert(QStringLiteral("embedded.research"), QJsonObject{
                                                                                         {QStringLiteral("ok"), research.ok},
                                                                                         {QStringLiteral("formatKey"), research.formatKey.left(120)},
                                                                                         {QStringLiteral("summary"), research.summary.left(1000)},
                                                                                         {QStringLiteral("artifactCount"), static_cast<int>(research.artifacts.size())},
                                                                                         {QStringLiteral("addressRangeCount"), static_cast<int>(research.addressRanges.size())},
                                                                                         {QStringLiteral("deviceTreeCount"), static_cast<int>(research.deviceTrees.size())},
                                                                                         {QStringLiteral("ifdCount"), static_cast<int>(research.intelDescriptors.size())},
                                                                                         {QStringLiteral("cbfsCount"), static_cast<int>(research.cbfsImages.size())},
                                                                                         {QStringLiteral("partitionTableCount"), static_cast<int>(research.partitionTables.size())},
                                                                                         {QStringLiteral("uImageCount"), static_cast<int>(research.uImages.size())},
                                                                                         {QStringLiteral("fitCount"), static_cast<int>(research.fitImages.size())},
                                                                                         {QStringLiteral("executableCount"), static_cast<int>(research.executables.size())},
                                                                                         {QStringLiteral("bootComponentCount"), static_cast<int>(research.bootComponents.size())},
                                                                                         {QStringLiteral("bootRelationshipCount"), static_cast<int>(research.bootRelationships.size())},
                                                                                         {QStringLiteral("truncated"), research.truncated},
                                                                                     });
                            }
                            if (embeddedComponents.ok) {
                                for (const ComponentFinding &c : embeddedComponents.components) {
                                    if (components.size() >= options.maxArtifacts * 2)
                                        break;
                                    CorpusComponentRecord cr;
                                    cr.firmwareSha = rec.sha256;
                                    cr.layer = QStringLiteral("embedded");
                                    cr.componentId = c.id;
                                    cr.name = c.name;
                                    cr.vendor = c.vendor;
                                    cr.componentType = c.componentType;
                                    cr.version = c.version;
                                    cr.versionConfidence = c.versionConfidence;
                                    cr.identificationState = c.identificationState;
                                    cr.confidence = c.confidence;
                                    cr.source = c.source;
                                    for (const ComponentEvidence &e : c.evidenceDetails) {
                                        if (cr.evidenceIds.size() >= 24)
                                            break;
                                        cr.evidenceIds.append(e.evidenceId.isEmpty()
                                                                  ? QStringLiteral("%1:%2").arg(c.id).arg(e.kind)
                                                                  : e.evidenceId.left(200));
                                    }
                                    cr.sourcePaths = c.sourcePaths.mid(0, 64);
                                    cr.conflicts = c.conflicts.mid(0, 32);
                                    cr.provenanceSummary = c.provenanceSummary.left(1000);
                                    cr.createdAt = ts;
                                    components.append(cr);
                                }
                            }
                        }
                        analyses.insert(QStringLiteral("embedded.analysis"), QJsonObject{
                                                                                 {QStringLiteral("ok"), embeddedAnalysis.ok},
                                                                                 {QStringLiteral("summary"), embeddedAnalysis.summary.left(1000)},
                                                                                 {QStringLiteral("executables"), static_cast<int>(embeddedAnalysis.executables.size())},
                                                                                 {QStringLiteral("libraries"), static_cast<int>(embeddedAnalysis.sharedLibraries.size())},
                                                                                 {QStringLiteral("kernelModules"), static_cast<int>(embeddedAnalysis.kernelModules.size())},
                                                                                 {QStringLiteral("packages"), static_cast<int>(embeddedAnalysis.packages.size())},
                                                                                 {QStringLiteral("certificates"), static_cast<int>(embeddedAnalysis.certificates.size())},
                                                                                 {QStringLiteral("references"), static_cast<int>(embeddedAnalysis.references.size())},
                                                                                 {QStringLiteral("referenceOnlyCount"), embeddedAnalysis.referenceOnlyCount},
                                                                                 {QStringLiteral("kernelVersion"), embeddedAnalysis.kernelVersion.left(120)},
                                                                                 {QStringLiteral("busyboxVersion"), embeddedAnalysis.busyboxVersion.left(120)},
                                                                                 {QStringLiteral("osReleasePrettyName"), embeddedAnalysis.osReleasePrettyName.left(200)},
                                                                                 {QStringLiteral("osReleaseVersion"), embeddedAnalysis.osReleaseVersion.left(80)},
                                                                                 {QStringLiteral("truncated"), embeddedAnalysis.truncated},
                                                                             });
                        if (embeddedAnalysis.truncated) {
                            truncated = true;
                            addLimitation(trCorpus("Embedded analysis reported truncation or unsupported content; some evidence may be incomplete."));
                        }
                        for (const QString &w : embeddedAnalysis.warnings.mid(0, 6))
                            addLimitation(w);
                        if (rec.operatingSystem.isEmpty() && !embeddedAnalysis.osReleasePrettyName.trimmed().isEmpty())
                            rec.operatingSystem = embeddedAnalysis.osReleasePrettyName.left(200);
                    }
                }
                if (embedded.truncated) {
                    truncated = true;
                    addLimitation(trCorpus("Embedded parser reported truncation; additional embedded content was not indexed."));
                }
            }
        }
        if (progress)
            progress(62, 100);
        if (options.includeUefi) {
            std::unique_ptr<FirmwareImage> fw;
            try {
                fw = parseFirmware(source, ParseOptions{}, token);
            } catch (const Cancelled &) {
                throw;
            } catch (const std::exception &) {
                fw.reset();
            }
            if (fw && fw->root && fw->detection.kind != FormatKind::Unknown) {
                uefiDetected = true;
                rec.formatKey = fw->detection.id;
                rec.formatLabel = fw->detection.description;
                if (rec.architecture.isEmpty() && fw->detection.kind == FormatKind::Pe)
                    rec.architecture = QStringLiteral("pe");
                AcpiScanResult acpi;
                std::vector<ExecutableInfo> exes;
                acpi = scanAcpiInFirmware(*fw, token);
                exes = discoverFirmwareExecutables(*fw, token);
                std::vector<const FirmwareNode *> stack{fw->root.get()};
                int visited = 0;
                while (!stack.empty() && visited++ < 40000) {
                    token.throwIfCancelled();
                    const FirmwareNode *node = stack.back();
                    stack.pop_back();
                    if (!node)
                        continue;
                    for (const auto &c : node->children)
                        stack.push_back(c.get());
                    if (node->type != NodeType::File && node->type != NodeType::Section &&
                        node->type != NodeType::CompressedSection && node->type != NodeType::GuidDefinedSection &&
                        node->type != NodeType::FirmwareVolume)
                        continue;
                    if (node->type == NodeType::File && node->fileType == 0xF0)
                        continue;
                    if (node->type == NodeType::Section && node->sectionType == 0x19 && node->payloadSize() == 0)
                        continue;
                    const bool isSection = node->type == NodeType::Section || node->type == NodeType::CompressedSection ||
                                           node->type == NodeType::GuidDefinedSection;
                    const uint64_t rangeOff = isSection ? node->payloadOffset() : node->sourceOffset;
                    const uint64_t rangeLen = isSection ? node->payloadSize() : node->size;
                    if (!node->source || rangeLen == 0 || !node->source->inRange(rangeOff, rangeLen))
                        continue;
                    if (rangeLen > options.maxArtifactBytes || rangeLen > hashBudget) {
                        truncated = true;
                        addLimitation(trCorpus("UEFI artifact exceeded configured artifact/hash bounds and was skipped."));
                        continue;
                    }
                    const QString path = uefiNodePath(node);
                    const QString name = uefiNodeName(node);
                    QString kind;
                    if (node->type == NodeType::FirmwareVolume)
                        kind = QStringLiteral("uefi.volume");
                    else if (node->type == NodeType::File)
                        kind = QStringLiteral("uefi.file");
                    else if (node->sectionType == 0x10)
                        kind = QStringLiteral("uefi.section.pe32");
                    else if (node->sectionType == 0x11)
                        kind = QStringLiteral("uefi.section.pic");
                    else if (node->sectionType == 0x12)
                        kind = QStringLiteral("uefi.section.te");
                    else if (node->sectionType == 0x13 || node->sectionType == 0x1B || node->sectionType == 0x1C)
                        kind = QStringLiteral("uefi.section.depex");
                    else if (node->sectionType == 0x19)
                        kind = QStringLiteral("uefi.section.raw");
                    else if (node->sectionType == 0x02)
                        kind = QStringLiteral("uefi.section.guid-defined");
                    else if (node->sectionType == 0x01)
                        kind = QStringLiteral("uefi.section.compression");
                    else
                        kind = QStringLiteral("uefi.section.other");
                    QJsonObject extra;
                    extra.insert(QStringLiteral("nodeType"), QString::fromLatin1(nodeTypeKey(node->type)));
                    extra.insert(QStringLiteral("fileType"), static_cast<int>(node->fileType));
                    extra.insert(QStringLiteral("sectionType"), static_cast<int>(node->sectionType));
                    extra.insert(QStringLiteral("guid"), node->guid ? QString::fromStdString(node->guid->toString()).toUpper() : QString());
                    extra.insert(QStringLiteral("moduleRole"), node->moduleRole.left(64));
                    extra.insert(QStringLiteral("integrity"), node->integrity.left(32));
                    extra.insert(QStringLiteral("logicalOffset"), QStringLiteral("0x%1").arg(node->logicalOffset, 0, 16));
                    extra.insert(QStringLiteral("physicalOffset"), QStringLiteral("0x%1").arg(node->physicalOffset, 0, 16));
                    const QString provenance = (node->provenance.isEmpty() ? trCorpus("Parsed UEFI firmware tree") : node->provenance).left(1000);
                    const uint64_t sourceOffset = node->derived ? kInvalidOffset : rangeOff;
                    QByteArray bytes;
                    const bool readBytes = isSection && rangeLen <= 48ULL * 1024 * 1024;
                    if (readBytes)
                        (void)readSourceBounded(*node->source, rangeOff, rangeLen, options.maxArtifactBytes, bytes);
                    bool handled = false;
                    if (readBytes && !bytes.isEmpty() && bytesLookExecutable(bytes)) {
                        bool normalized = false;
                        handled = addExecutableArtifact(bytes, QStringLiteral("uefi"), path, name,
                                                        node->derived ? QStringLiteral("decompressed") : QStringLiteral("original"),
                                                        sourceOffset, node->derived, provenance, extra, QString(), &normalized);
                        if (handled)
                            hashBudget -= std::min<uint64_t>(hashBudget, rangeLen);
                    }
                    if (handled)
                        continue;
                    const QString nodeSha = sha256HexRange(*node->source, rangeOff, rangeLen, token);
                    token.throwIfCancelled();
                    hashBudget -= std::min<uint64_t>(hashBudget, rangeLen);
                    CorpusArtifactRecord a;
                    a.sha256 = nodeSha;
                    a.size = rangeLen;
                    a.kind = kind;
                    a.scope = QStringLiteral("uefi");
                    a.path = path.left(1024);
                    a.name = name.left(300);
                    a.origin = node->derived ? QStringLiteral("decompressed") : QStringLiteral("original");
                    a.sourceOffset = sourceOffset;
                    a.derived = node->derived;
                    a.provenance = provenance;
                    a.toolVersion = QString::fromLatin1(kAppVersion);
                    a.metadata = extra;
                    addArtifact(a);
                    if (!bytes.isEmpty() && isSection && node->sectionType == 0x19)
                        appendTextStrings(bytes, rec.sha256, nodeSha, path, strings, options.maxStrings);
                }
                int acpiIndex = 0;
                for (const AcpiTable &table : acpi.tables) {
                    if (artifacts.size() >= options.maxArtifacts)
                        break;
                    QString tableSha;
                    uint64_t tableSize = table.declaredLength;
                    bool hashedPayload = false;
                    if (table.source && table.declaredLength > 0 && table.declaredLength <= options.maxArtifactBytes &&
                        table.source->inRange(table.sourceOffset, table.declaredLength) && table.declaredLength <= hashBudget) {
                        tableSha = sha256HexRange(*table.source, table.sourceOffset, table.declaredLength, token);
                        hashBudget -= table.declaredLength;
                        hashedPayload = true;
                    }
                    QJsonObject meta;
                    meta.insert(QStringLiteral("signature"), table.signature.left(8));
                    meta.insert(QStringLiteral("oemId"), table.oemId.left(16));
                    meta.insert(QStringLiteral("oemTableId"), table.oemTableId.left(16));
                    meta.insert(QStringLiteral("revision"), static_cast<int>(table.revision));
                    meta.insert(QStringLiteral("declaredLength"), static_cast<int>(table.declaredLength));
                    meta.insert(QStringLiteral("checksumValid"), table.checksumValid);
                    meta.insert(QStringLiteral("sourceKind"), table.sourceKind.left(32));
                    meta.insert(QStringLiteral("logicalOffset"), QStringLiteral("0x%1").arg(table.logicalOffset, 0, 16));
                    meta.insert(QStringLiteral("physicalOffset"), QStringLiteral("0x%1").arg(table.physicalOffset, 0, 16));
                    meta.insert(QStringLiteral("summary"), table.summary.left(500));
                    if (!hashedPayload) {
                        QCryptographicHash h(QCryptographicHash::Sha256);
                        h.addData("acpi-metadata-only-v1|");
                        h.addData(jsonCompact(meta).toUtf8());
                        tableSha = QString::fromLatin1(h.result().toHex());
                        meta.insert(QStringLiteral("identityKind"), QStringLiteral("metadata_only_not_payload_hash"));
                    } else {
                        meta.insert(QStringLiteral("identityKind"), QStringLiteral("sha256_of_table_payload_range"));
                    }
                    CorpusArtifactRecord a;
                    a.sha256 = tableSha;
                    a.size = tableSize;
                    a.kind = hashedPayload ? QStringLiteral("acpi.table") : QStringLiteral("acpi.table_metadata_only");
                    a.scope = QStringLiteral("acpi");
                    a.path = QStringLiteral("acpi/%1/%2").arg(cleanPathComponent(table.signature, 8)).arg(acpiIndex);
                    a.name = QStringLiteral("%1 %2").arg(table.signature.left(8), table.oemTableId.left(16)).trimmed().left(200);
                    a.origin = table.derived ? QStringLiteral("decompressed") : (hashedPayload ? QStringLiteral("original") : QStringLiteral("external_tool_metadata"));
                    a.sourceOffset = (table.derived || !hashedPayload || !table.source) ? kInvalidOffset : table.sourceOffset;
                    a.derived = table.derived;
                    a.provenance = table.provenance.left(1000);
                    a.toolVersion = QString::fromLatin1(kAppVersion);
                    a.metadata = meta;
                    addArtifact(a);
                    for (const QString &candidate : table.amlCandidates.mid(0, 96)) {
                        // Candidate strings look like "Method MTHD @0x10"; index the AML method name only.
                        if (!candidate.startsWith(QStringLiteral("Method ")))
                            continue;
                        const QString methodName = candidate.section(QLatin1Char(' '), 1, 1).trimmed().left(120);
                        if (methodName.isEmpty() || methodName.contains(QLatin1Char('@')))
                            continue;
                        appendSymbols(tableSha, a.path, {methodName}, QStringLiteral("acpi_candidate"), QStringLiteral("method_candidate"));
                    }
                    ++acpiIndex;
                }
                if (options.includeSecurity) {
                    const SecurityInventoryResult sec = buildSecurityInventory(*fw, acpi, &exes, nullptr, token);
                    if (sec.ok) {
                        int certIdx = 0;
                        for (const X509CertificateInfo &cert : sec.certificates) {
                            if (cert.der.length() > 0 && validSha256(cert.sha256) && artifacts.size() < options.maxArtifacts) {
                                CorpusArtifactRecord a;
                                a.sha256 = cert.sha256;
                                a.size = static_cast<uint64_t>(cert.derLength);
                                a.kind = QStringLiteral("certificate.x509");
                                a.scope = QStringLiteral("security");
                                a.path = QStringLiteral("security/certificate/%1").arg(certIdx);
                                a.name = cert.subject.left(200);
                                a.origin = QStringLiteral("original");
                                a.sourceOffset = cert.sourceOffset;
                                a.derived = false;
                                a.provenance = cert.provenance.left(1000);
                                a.toolVersion = QString::fromLatin1(kAppVersion);
                                a.metadata.insert(QStringLiteral("subject"), cert.subject);
                                a.metadata.insert(QStringLiteral("issuer"), cert.issuer);
                                a.metadata.insert(QStringLiteral("serialHex"), cert.serialHex);
                                a.metadata.insert(QStringLiteral("notBefore"), cert.notBefore);
                                a.metadata.insert(QStringLiteral("notAfter"), cert.notAfter);
                                a.metadata.insert(QStringLiteral("sha256"), cert.sha256);
                                a.metadata.insert(QStringLiteral("signatureVerified"), false);
                                addArtifact(a);
                            }
                            ++certIdx;
                        }
                        analyses.insert(QStringLiteral("uefi.security"), QJsonObject{
                                                                             {QStringLiteral("ok"), sec.ok},
                                                                             {QStringLiteral("summary"), sec.summary.left(1000)},
                                                                             {QStringLiteral("items"), static_cast<int>(sec.items.size())},
                                                                             {QStringLiteral("signatureLists"), sec.signatureListCount},
                                                                             {QStringLiteral("certificates"), sec.certificateCount},
                                                                             {QStringLiteral("parsedCertificates"), sec.parsedCertificateCount},
                                                                             {QStringLiteral("secureBootReferences"), sec.secureBootReferenceCount},
                                                                             {QStringLiteral("tpmReferences"), sec.tpmReferenceCount},
                                                                             {QStringLiteral("cryptographicallyVerified"), 0},
                                                                             {QStringLiteral("trustEstablished"), 0},
                                                                             {QStringLiteral("runtimeVerified"), 0},
                                                                         });
                    }
                }
                if (options.includeDependencies) {
                    const FirmwareDependencyResult deps = analyzeFirmwareDependencies(*fw, token);
                    if (deps.ok) {
                        QJsonArray stages;
                        for (const BootStageProjection &s : deps.stages)
                            stages.append(QJsonObject{{QStringLiteral("key"), s.key}, {QStringLiteral("moduleCount"), static_cast<int>(s.moduleGuids.size())}});
                        analyses.insert(QStringLiteral("uefi.dependencies"), QJsonObject{
                                                                                 {QStringLiteral("ok"), deps.ok},
                                                                                 {QStringLiteral("summary"), deps.summary.left(1000)},
                                                                                 {QStringLiteral("moduleCount"), deps.moduleCount},
                                                                                 {QStringLiteral("depexModuleCount"), deps.depexModuleCount},
                                                                                 {QStringLiteral("validDepexCount"), deps.validDepexCount},
                                                                                 {QStringLiteral("completeDepexCount"), deps.completeDepexCount},
                                                                                 {QStringLiteral("resolvedDependencyEdges"), deps.resolvedDependencyEdges},
                                                                                 {QStringLiteral("unresolvedReferenceCount"), deps.unresolvedReferenceCount},
                                                                                 {QStringLiteral("cycleCount"), deps.cycleCount},
                                                                                 {QStringLiteral("stages"), stages},
                                                                                 {QStringLiteral("truncated"), deps.truncated},
                                                                             });
                    }
                }
                if (options.includeComponents) {
                    ComponentInventoryOptions copts;
                    copts.maxComponents = 256;
                    const ComponentInventoryResult inv = analyzeComponents(*fw, &acpi, &exes, nullptr, nullptr, copts, token);
                    if (inv.ok) {
                        for (const ComponentFinding &c : inv.components) {
                            if (components.size() >= options.maxArtifacts * 2)
                                break;
                            CorpusComponentRecord cr;
                            cr.firmwareSha = rec.sha256;
                            cr.layer = QStringLiteral("uefi");
                            cr.componentId = c.id;
                            cr.name = c.name;
                            cr.vendor = c.vendor;
                            cr.componentType = c.componentType;
                            cr.version = c.version;
                            cr.versionConfidence = c.versionConfidence;
                            cr.identificationState = c.identificationState;
                            cr.confidence = c.confidence;
                            cr.source = c.source;
                            cr.sourcePaths = c.sourcePaths.mid(0, 64);
                            cr.conflicts = c.conflicts.mid(0, 32);
                            cr.provenanceSummary = c.provenanceSummary.left(1000);
                            for (const ComponentEvidence &e : c.evidenceDetails) {
                                if (cr.evidenceIds.size() >= 24)
                                    break;
                                cr.evidenceIds.append(e.evidenceId.isEmpty() ? QStringLiteral("%1:%2").arg(c.id).arg(e.kind)
                                                                             : e.evidenceId.left(200));
                            }
                            cr.createdAt = ts;
                            components.append(cr);
                        }
                        analyses.insert(QStringLiteral("components"), QJsonObject{
                                                                          {QStringLiteral("ok"), inv.ok},
                                                                          {QStringLiteral("summary"), inv.summary.left(1000)},
                                                                          {QStringLiteral("findings"), static_cast<int>(inv.components.size())},
                                                                          {QStringLiteral("confirmed"), inv.confirmedCount},
                                                                          {QStringLiteral("probable"), inv.probableCount},
                                                                          {QStringLiteral("referencedOnly"), inv.referencedCount},
                                                                          {QStringLiteral("unknown"), inv.unknownCount},
                                                                          {QStringLiteral("advisories"), static_cast<int>(inv.advisories.size())},
                                                                      });
                    }
                }
                rec.formatKey = fw->detection.id;
                rec.formatLabel = fw->detection.description;
                rec.nodeCount = static_cast<int>(fw->stats.nodeCount);
                rec.fileCount = static_cast<int>(fw->stats.fileCount);
                if (!fw->parserVersion.isEmpty())
                    rec.parserVersion = fw->parserVersion;
                for (const QString &w : fw->warnings.mid(0, 6))
                    addLimitation(w);
            }
        }
        if (progress)
            progress(84, 100);
        if (embedded.ok) {
            if (rec.formatKey.isEmpty() || rec.formatKey == QStringLiteral("unknown")) {
                rec.formatKey = embedded.formatKey;
                rec.formatLabel = embedded.formatLabel;
            }
            if (rec.nodeCount == 0)
                rec.nodeCount = embedded.nodeCount();
            if (rec.fileCount == 0)
                rec.fileCount = embedded.fileCount;
            if (rec.filesystemCount == 0)
                rec.filesystemCount = embedded.filesystemCount;
            if (rec.executableCount == 0)
                rec.executableCount = embedded.executableCandidateCount;
            for (const QString &w : embedded.warnings.mid(0, 6))
                addLimitation(w);
        }
        if (rec.formatKey.isEmpty()) {
            rec.formatKey = QStringLiteral("container.raw");
            rec.formatLabel = trCorpus("Unrecognized firmware/binary");
        }
        // Top-level executable payload (PE/TE/ELF) support for containers that are themselves executables
        // when the embedded pass did not already index an executable artifact from the same file.
        if (executableArtifacts == 0 && fi.size() > 0 && fi.size() <= static_cast<qint64>(std::min<uint64_t>(options.maxArtifactBytes, 48ULL * 1024 * 1024))) {
            QFile f(absPath);
            if (f.open(QIODevice::ReadOnly)) {
                const QByteArray head = f.read(4);
                if (head.size() == 4 && bytesLookExecutable(head)) {
                    f.seek(0);
                    const QByteArray bytes = f.read(static_cast<qint64>(fi.size()));
                    addExecutableArtifact(bytes, QStringLiteral("root"), QStringLiteral("image"), fi.fileName(), QStringLiteral("original"),
                                          0, false, trCorpus("Original executable file").left(1000), QJsonObject{}, QString());
                }
                f.close();
            }
        }
        // Count analysis-visible executables for embedded trees; UEFI roots keep the normalized
        // executable artifact count (executables + libraries/modules detected in sections).
        if (!uefiDetected && embedded.ok && embeddedAnalysis.ok)
            rec.executableCount = static_cast<int>(embeddedAnalysis.executables.size());
        else if (executableArtifacts > 0)
            rec.executableCount = executableArtifacts;
        rec.componentCount = static_cast<int>(components.size());
        rec.packageCount = static_cast<int>(packages.size());
        rec.certificateCount = certificateArtifacts;
        rec.matchedReferences = embeddedAnalysis.ok ? embeddedAnalysis.referenceOnlyCount : 0;
        rec.artifactCount = static_cast<int>(artifacts.size());
        rec.symbolCount = static_cast<int>(symbols.size());
        rec.truncated = truncated;
        rec.importStatus = truncated ? QStringLiteral("partial") : QStringLiteral("indexed");
        rec.analysisState = truncated ? QStringLiteral("partial") : QStringLiteral("indexed");
        if (!limitations.isEmpty())
            rec.limitations = limitations;
        for (CorpusSymbolRecord &s : symbols)
            s.firmwareSha = rec.sha256;
        for (CorpusStringRecord &s : strings)
            s.firmwareSha = rec.sha256;
        if (progress)
            progress(92, 100);
        QVector<CorpusBinaryFeatureRecord> binaryFeatures;
        QSet<QString> featureArtifacts;
        int featureFailures = 0;
        for (const CorpusArtifactRecord &a : artifacts) {
            token.throwIfCancelled();
            if (!(a.kind.startsWith(QStringLiteral("executable.")) || a.kind == QStringLiteral("embedded.executable") ||
                  a.kind == QStringLiteral("executable")))
                continue;
            if (brecSeenCheck(featureArtifacts, a.sha256))
                continue;
            BinaryFeatureRecord f = extractBinaryFeaturesFromArtifact(a, token);
            if (!f.ok) {
                ++featureFailures;
                continue;
            }
            f.firmwareSha = rec.sha256;
            const QJsonObject fj = binaryFeaturesToJson(f);
            CorpusBinaryFeatureRecord recFeature;
            recFeature.firmwareSha = rec.sha256;
            recFeature.artifactSha = f.artifactSha;
            recFeature.schemaVersion = f.schemaVersion;
            recFeature.algorithm = f.extractionAlgorithm;
            recFeature.formatKey = f.formatKey;
            recFeature.architecture = f.architecture;
            recFeature.bits = f.bits;
            recFeature.endianness = f.endianness;
            recFeature.size = f.size;
            recFeature.rawSha256 = f.rawSha256;
            recFeature.normalizedSha256 = f.normalizedContentSha256;
            recFeature.featureJson = QString::fromUtf8(QJsonDocument(fj).toJson(QJsonDocument::Compact));
            recFeature.createdAt = ts;
            binaryFeatures.append(recFeature);
        }
        if (featureFailures > 0)
            addLimitation(trCorpus("Binary feature extraction was unavailable for %1 executable artifact(s); rebuild after correcting metadata to index them.").arg(featureFailures));
        QString err;
        if (!insertIndexedData(rec, artifacts, components, packages, symbols, strings, analyses, binaryFeatures, &err, token)) {
            setError(error, err);
            return false;
        }
        auto stored = firmware(rec.sha256, error);
        if (!stored)
            return false;
        if (out)
            *out = *stored;
        if (insertedOut)
            *insertedOut = !existed;
        if (progress)
            progress(100, 100);
        return true;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        setError(error, trCorpus("Corpus firmware indexing failed: %1").arg(QString::fromUtf8(e.what())));
        return false;
    }
}

QVector<CorpusBinaryFeatureRecord> CorpusIndex::binaryFeaturesForFirmware(const QString &sha256, QString *error) const
{
    QVector<CorpusBinaryFeatureRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT firmware_sha, artifact_sha, schema_version, algorithm, format_key, architecture, bits, "
                             "endianness, artifact_size, raw_sha256, normalized_sha256, feature_json, created_at "
                             "FROM binary_features WHERE firmware_sha = ? ORDER BY artifact_sha"));
    q.addBindValue(sha256.trimmed().toLower());
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next()) {
        CorpusBinaryFeatureRecord r;
        r.firmwareSha = q.value(0).toString();
        r.artifactSha = q.value(1).toString();
        r.schemaVersion = q.value(2).toString();
        r.algorithm = q.value(3).toString();
        r.formatKey = q.value(4).toString();
        r.architecture = q.value(5).toString();
        r.bits = q.value(6).toInt();
        r.endianness = q.value(7).toString();
        r.size = static_cast<uint64_t>(std::max<qint64>(0, q.value(8).toLongLong()));
        r.rawSha256 = q.value(9).toString();
        r.normalizedSha256 = q.value(10).toString();
        r.featureJson = q.value(11).toString();
        r.createdAt = q.value(12).toString();
        out.append(r);
    }
    return out;
}

QVector<CorpusBinaryFeatureRecord> CorpusIndex::allBinaryFeatures(int maxResults, QString *error) const
{
    QVector<CorpusBinaryFeatureRecord> out;
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return out;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("SELECT firmware_sha, artifact_sha, schema_version, algorithm, format_key, architecture, bits, "
                             "endianness, artifact_size, raw_sha256, normalized_sha256, feature_json, created_at "
                             "FROM binary_features ORDER BY firmware_sha, artifact_sha LIMIT ?"));
    q.addBindValue(std::clamp(maxResults, 1, 200000));
    if (!q.exec()) {
        setError(error, q.lastError().text());
        return out;
    }
    while (q.next()) {
        CorpusBinaryFeatureRecord r;
        r.firmwareSha = q.value(0).toString();
        r.artifactSha = q.value(1).toString();
        r.schemaVersion = q.value(2).toString();
        r.algorithm = q.value(3).toString();
        r.formatKey = q.value(4).toString();
        r.architecture = q.value(5).toString();
        r.bits = q.value(6).toInt();
        r.endianness = q.value(7).toString();
        r.size = static_cast<uint64_t>(std::max<qint64>(0, q.value(8).toLongLong()));
        r.rawSha256 = q.value(9).toString();
        r.normalizedSha256 = q.value(10).toString();
        r.featureJson = q.value(11).toString();
        r.createdAt = q.value(12).toString();
        out.append(r);
    }
    return out;
}

bool CorpusIndex::replaceBinaryFeatures(const QString &firmwareSha, const QVector<CorpusBinaryFeatureRecord> &records, QString *error)
{
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return false;
    }
    if (readOnly_) {
        setError(error, trCorpus("Corpus is open read-only; binary features cannot be replaced."));
        return false;
    }
    const QString sha = firmwareSha.trimmed().toLower();
    if (!validSha256(sha) || !firmware(sha).has_value()) {
        setError(error, trCorpus("Firmware is not registered in this corpus: %1").arg(sha.left(16)));
        return false;
    }
    if (records.size() > 50000) {
        setError(error, trCorpus("Binary feature replacement exceeded the 50,000-record bound."));
        return false;
    }
    if (!db_.transaction()) {
        setError(error, trCorpus("Cannot start binary feature replacement transaction: %1").arg(db_.lastError().text()));
        return false;
    }
    QString err;
    if (!exec(QStringLiteral("DELETE FROM binary_features WHERE firmware_sha = ?"), &err, {sha})) {
        db_.rollback();
        setError(error, err);
        return false;
    }
    QSqlQuery q(db_);
    q.prepare(QStringLiteral("INSERT OR REPLACE INTO binary_features(firmware_sha, artifact_sha, schema_version, algorithm, "
                             "format_key, architecture, bits, endianness, artifact_size, raw_sha256, normalized_sha256, "
                             "feature_json, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"));
    QSet<QString> seen;
    const QString ts = timestampNow({});
    for (const CorpusBinaryFeatureRecord &f : records) {
        if (!validSha256(f.artifactSha) || f.featureJson.size() > 4 * 1024 * 1024 || seen.contains(f.artifactSha)) {
            db_.rollback();
            setError(error, trCorpus("Binary feature replacement contained an invalid, oversized or duplicate artifact record."));
            return false;
        }
        seen.insert(f.artifactSha);
        q.addBindValue(sha);
        q.addBindValue(f.artifactSha.trimmed().toLower());
        q.addBindValue(nn(f.schemaVersion, 80));
        q.addBindValue(nn(f.algorithm, 120));
        q.addBindValue(nn(f.formatKey, 80));
        q.addBindValue(nn(f.architecture, 80));
        q.addBindValue(f.bits);
        q.addBindValue(nn(f.endianness, 16));
        q.addBindValue(QVariant::fromValue<qint64>(static_cast<qint64>(f.size)));
        q.addBindValue(nn(f.rawSha256, 64));
        q.addBindValue(nn(f.normalizedSha256, 64));
        q.addBindValue(nn(f.featureJson, 4 * 1024 * 1024));
        q.addBindValue(f.createdAt.isEmpty() ? ts : f.createdAt);
        if (!q.exec()) {
            db_.rollback();
            setError(error, q.lastError().text());
            return false;
        }
    }
    if (!db_.commit()) {
        err = db_.lastError().text();
        db_.rollback();
        setError(error, err);
        return false;
    }
    return true;
}

QJsonObject corpusBinaryFeatureToJson(const CorpusBinaryFeatureRecord &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("firmwareSha"), r.firmwareSha);
    o.insert(QStringLiteral("artifactSha"), r.artifactSha);
    o.insert(QStringLiteral("schemaVersion"), r.schemaVersion);
    o.insert(QStringLiteral("algorithm"), r.algorithm);
    o.insert(QStringLiteral("formatKey"), r.formatKey);
    o.insert(QStringLiteral("architecture"), r.architecture);
    o.insert(QStringLiteral("bits"), r.bits);
    o.insert(QStringLiteral("endianness"), r.endianness);
    o.insert(QStringLiteral("size"), static_cast<double>(r.size));
    o.insert(QStringLiteral("rawSha256"), r.rawSha256);
    o.insert(QStringLiteral("normalizedSha256"), r.normalizedSha256);
    o.insert(QStringLiteral("featureJson"), r.featureJson);
    o.insert(QStringLiteral("createdAt"), r.createdAt);
    return o;
}

bool CorpusIndex::removeFirmware(const QString &sha256, QString *error)
{
    if (!open_) {
        setError(error, trCorpus("Corpus is not open."));
        return false;
    }
    const QString sha = sha256.trimmed().toLower();
    if (!validSha256(sha)) {
        setError(error, trCorpus("Invalid firmware SHA-256."));
        return false;
    }
    if (!firmware(sha).has_value()) {
        setError(error, trCorpus("Firmware is not registered in this corpus: %1").arg(sha.left(16)));
        return false;
    }
    if (!db_.transaction()) {
        setError(error, trCorpus("Cannot start corpus removal transaction: %1").arg(db_.lastError().text()));
        return false;
    }
    QString err;
    bool ok = deleteFirmwareData(sha, &err);
    if (ok)
        ok = exec(QStringLiteral("DELETE FROM firmwares WHERE sha256 = ?"), &err, {sha});
    if (ok)
        ok = exec(QStringLiteral("DELETE FROM genealogy_explicit WHERE parent_sha = ? OR child_sha = ?"), &err, {sha, sha});
    if (ok)
        ok = exec(QStringLiteral("DELETE FROM artifact_contents WHERE sha256 NOT IN (SELECT DISTINCT sha256 FROM artifact_occurrences)"), &err);
    if (!ok) {
        db_.rollback();
        setError(error, err);
        return false;
    }
    if (!db_.commit()) {
        err = db_.lastError().text();
        db_.rollback();
        setError(error, err);
        return false;
    }
    return true;
}

bool CorpusIndex::rebuildFirmware(const QString &sha256, const CorpusAddOptions &options, QString *error,
                                  const CancellationToken &token, const ProgressFn &progress)
{
    const auto existing = firmware(sha256.trimmed().toLower(), error);
    if (!existing)
        return false;
    const QFileInfo fi(existing->sourcePath);
    if (existing->sourcePath.trimmed().isEmpty() || !fi.exists() || fi.isSymLink() || !fi.isFile()) {
        setError(error, trCorpus("Original firmware file is missing or no longer a safe regular file; corpus entry cannot be rebuilt: %1").arg(existing->sourcePath));
        return false;
    }
    CorpusAddOptions opts = options;
    opts.forceReindex = true;
    return addFirmware(existing->sourcePath, opts, nullptr, nullptr, error, token, progress);
}

CorpusVerifyResult CorpusIndex::verifyFirmware(const QString &sha256, const CancellationToken &token) const
{
    CorpusVerifyResult r;
    r.sha256 = sha256.trimmed().toLower();
    r.expectedSha256 = r.sha256;
    if (!open_) {
        r.error = trCorpus("Corpus is not open.");
        return r;
    }
    const auto rec = firmware(r.sha256);
    if (!rec) {
        r.error = trCorpus("Firmware hash is not registered in the corpus.");
        return r;
    }
    r.path = rec->sourcePath;
    r.expectedSize = rec->size;
    const QFileInfo fi(rec->sourcePath);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        r.status = QStringLiteral("missing");
        r.detail = trCorpus("Original firmware source file is missing or no longer a safe regular file.");
        return r;
    }
    try {
        auto source = FileByteSource::open(rec->sourcePath);
        r.actualSize = static_cast<qint64>(source->size());
        r.actualSha256 = sha256Hex(*source, token);
        if (r.actualSha256.compare(rec->sha256, Qt::CaseInsensitive) == 0 && r.actualSize == r.expectedSize) {
            r.ok = true;
            r.status = QStringLiteral("ok");
            r.detail = trCorpus("Source bytes match the registered SHA-256 and size.");
        } else {
            r.status = QStringLiteral("modified");
            r.detail = trCorpus("Source file bytes or size no longer match the registered corpus identity.");
        }
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        r.status = QStringLiteral("error");
        r.error = QString::fromUtf8(e.what());
        r.detail = r.error;
    }
    return r;
}

int CorpusIndex::verifyAll(QVector<CorpusVerifyResult> *out, const CancellationToken &token) const
{
    QVector<CorpusVerifyResult> results;
    int okCount = 0;
    if (!open_)
        return 0;
    const QVector<CorpusFirmwareRecord> all = firmwares();
    for (const CorpusFirmwareRecord &r : all) {
        token.throwIfCancelled();
        const CorpusVerifyResult v = verifyFirmware(r.sha256, token);
        if (v.ok)
            ++okCount;
        results.append(v);
    }
    if (out)
        *out = results;
    return okCount;
}

} // namespace fs
