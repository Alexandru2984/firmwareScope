#include "component/ComponentInventory.h"

#include "core/Hash.h"
#include "binary/Binary.h"
#include "formats/EmbeddedResearch.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QUrl>

#include <algorithm>
#include <cstdlib>

namespace fs {
namespace {

QString trComp(const char *text)
{
    return QCoreApplication::translate("ComponentInventory", text);
}

constexpr qsizetype kMaxDbBytes = 1024 * 1024;

struct RefEntry {
    QString id;
    QString name;
    QString vendor;
    QString componentType;
    QStringList patterns;
    QStringList versionPatterns;
    QStringList symbolMarkers;
    QStringList observedLicensePatterns;
    bool referenceOnly = false;
    QString source;
};

bool readBoundedRegularJson(const QString &path, QByteArray &out, QString *error)
{
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        if (error)
            *error = trComp("Database path is missing, not a regular file or is a symbolic link: %1").arg(path);
        return false;
    }
    if (fi.size() < 0 || fi.size() > kMaxDbBytes) {
        if (error)
            *error = trComp("Database file exceeds the %1-byte bound.").arg(kMaxDbBytes);
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = f.errorString();
        return false;
    }
    out = f.read(kMaxDbBytes + 1);
    if (out.size() > kMaxDbBytes) {
        if (error)
            *error = trComp("Database file exceeded its byte bound while reading.");
        return false;
    }
    return true;
}

bool parseReferenceDb(const QByteArray &bytes, const QString &source, QVector<RefEntry> &entries, QStringList &warnings,
                      QString *error)
{
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (error)
            *error = trComp("Component reference database is not valid JSON: %1").arg(pe.errorString());
        return false;
    }
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.component-reference.v1")) {
        if (error)
            *error = trComp("Unsupported component reference database schema.");
        return false;
    }
    static const QRegularExpression idRe(QStringLiteral("^[a-z0-9][a-z0-9._-]{0,63}$"));
    const QJsonArray array = root.value(QStringLiteral("entries")).toArray();
    if (array.size() > 128) {
        warnings.append(trComp("Component reference database was capped at 128 entries."));
    }
    int loaded = 0;
    for (const QJsonValue &v : array) {
        if (++loaded > 128)
            break;
        const QJsonObject o = v.toObject();
        RefEntry e;
        e.id = o.value(QStringLiteral("id")).toString().trimmed().left(64);
        e.name = o.value(QStringLiteral("name")).toString().trimmed().left(160);
        e.vendor = o.value(QStringLiteral("vendor")).toString().trimmed().left(160);
        e.componentType = o.value(QStringLiteral("componentType")).toString().trimmed().left(64);
        e.referenceOnly = o.value(QStringLiteral("referenceOnly")).toBool(false);
        e.source = source;
        if (!idRe.match(e.id).hasMatch() || e.name.isEmpty()) {
            warnings.append(trComp("Skipped component reference entry with invalid id/name."));
            continue;
        }
        if (e.componentType.isEmpty())
            e.componentType = QStringLiteral("library");
        auto readStringArray = [&](const char *key, QStringList &out, int maxItems, int maxLen) {
            const QJsonArray arr = o.value(QString::fromLatin1(key)).toArray();
            int n = 0;
            for (const QJsonValue &sv : arr) {
                if (++n > maxItems)
                    break;
                const QString text = sv.toString().trimmed();
                if (!text.isEmpty() && text.size() <= maxLen && !out.contains(text))
                    out.append(text);
            }
        };
        readStringArray("patterns", e.patterns, 16, 128);
        readStringArray("versionPatterns", e.versionPatterns, 8, 256);
        readStringArray("symbolMarkers", e.symbolMarkers, 16, 128);
        readStringArray("observedLicensePatterns", e.observedLicensePatterns, 8, 96);
        if (e.patterns.isEmpty() && e.symbolMarkers.isEmpty()) {
            warnings.append(trComp("Skipped component reference entry without patterns or symbol markers."));
            continue;
        }
        bool regexOk = true;
        for (const QString &pat : e.versionPatterns) {
            const QRegularExpression re(pat);
            if (!re.isValid()) {
                regexOk = false;
                break;
            }
        }
        if (!regexOk) {
            warnings.append(trComp("Skipped component reference entry with invalid/unsafe version pattern: %1").arg(e.id));
            continue;
        }
        bool replaced = false;
        for (RefEntry &existing : entries) {
            if (existing.id == e.id) {
                existing = e;
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            if (entries.size() >= 256) {
                warnings.append(trComp("Component reference registry capped at 256 entries."));
                break;
            }
            entries.append(e);
        }
    }
    return true;
}

QString safeVersion(const QString &raw)
{
    const QString v = raw.trimmed();
    if (v.isEmpty() || v.size() > 64)
        return {};
    for (const QChar c : v) {
        const ushort u = c.unicode();
        if (!((u >= '0' && u <= '9') || (u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') || c == '.' || c == '_' || c == '-' || c == '+'))
            return {};
    }
    return QRegularExpression(QStringLiteral("^[0-9]")).match(v).hasMatch() ? v : QString();
}

QString spdxIdFor(const QString &raw)
{
    QString safe;
    for (const QChar c : raw) {
        if (c.isLetterOrNumber() || c == QLatin1Char('.') || c == QLatin1Char('-'))
            safe.append(c);
        else
            safe.append(QLatin1Char('-'));
    }
    return QStringLiteral("SPDXRef-") + safe.left(96);
}

QString sbomTimestamp(const SbomOptions &options)
{
    if (!options.timestamp.trimmed().isEmpty())
        return options.timestamp.trimmed().left(64);
    const QByteArray epochEnv = qgetenv("SOURCE_DATE_EPOCH");
    if (!epochEnv.isEmpty()) {
        bool ok = false;
        const qint64 epoch = epochEnv.trimmed().toLongLong(&ok);
        if (ok)
            return QDateTime::fromSecsSinceEpoch(epoch, Qt::UTC).toString(Qt::ISODate);
    }
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
}

const QStringList &allowedCycloneTypes()
{
    static const QStringList types = {
        QStringLiteral("application"),
        QStringLiteral("framework"),
        QStringLiteral("library"),
        QStringLiteral("container"),
        QStringLiteral("operating-system"),
        QStringLiteral("device"),
        QStringLiteral("firmware"),
        QStringLiteral("file"),
        QStringLiteral("platform"),
    };
    return types;
}

QString cycloneType(const QString &componentType)
{
    if (componentType == QStringLiteral("firmware_framework"))
        return QStringLiteral("framework");
    if (componentType == QStringLiteral("bootloader") || componentType == QStringLiteral("vendor_bios"))
        return QStringLiteral("application");
    if (componentType == QStringLiteral("driver"))
        return QStringLiteral("device");
    if (componentType == QStringLiteral("reference"))
        return QStringLiteral("application");
    if (componentType == QStringLiteral("firmware_region"))
        return QStringLiteral("firmware");
    if (componentType == QStringLiteral("executable"))
        return QStringLiteral("application");
    if (componentType == QStringLiteral("unknown"))
        return QStringLiteral("file");
    return QStringLiteral("library");
}

bool sbomComponentIncluded(const ComponentFinding &c, const SbomOptions &options)
{
    if (c.identificationState == QStringLiteral("referenced_only"))
        return options.includeReferences;
    if (c.identificationState == QStringLiteral("unknown"))
        return options.includeUnknown;
    return true;
}

} // namespace

ComponentInventoryResult analyzeComponents(const FirmwareImage &image, const AcpiScanResult *acpi,
                                           const std::vector<ExecutableInfo> *executables, const AmlAnalysisResult *aml,
                                           const StringScanResult *strings, const ComponentInventoryOptions &options,
                                           const CancellationToken &token, const ProgressFn &progress)
{
    ComponentInventoryResult result;
    QVector<RefEntry> entries;
    QString readErr;
    QByteArray builtin;
    QFile builtinFile(QStringLiteral(":/component-db/reference-v1.json"));
    if (!builtinFile.open(QIODevice::ReadOnly)) {
        result.error = trComp("Bundled component reference database resource is unavailable.");
        return result;
    }
    builtin = builtinFile.read(kMaxDbBytes + 1);
    if (!parseReferenceDb(builtin, QStringLiteral("builtin-reference"), entries, result.warnings, &result.error))
        return result;
    result.referenceDbVersion = QStringLiteral("2026.12.18-v1");
    if (!options.userReferenceDbPath.trimmed().isEmpty()) {
        QByteArray userBytes;
        QString err;
        if (!readBoundedRegularJson(options.userReferenceDbPath, userBytes, &err)) {
            result.error = err;
            return result;
        }
        const int before = entries.size();
        if (!parseReferenceDb(userBytes, QStringLiteral("user-reference"), entries, result.warnings, &err)) {
            result.error = err;
            return result;
        }
        result.userReferenceDbPath = options.userReferenceDbPath;
        result.loadedUserEntries = entries.size() - before;
    }

    StringScanResult localStrings;
    const StringScanResult *scan = strings;
    if (!scan) {
        if (!image.source) {
            result.error = trComp("No byte source is available for component analysis.");
            return result;
        }
        localStrings = extractStrings(*image.source, StringOptions{4, 512, 120000, true, true, true, false}, token);
        scan = &localStrings;
    }
    token.throwIfCancelled();

    struct EvidenceString {
        ExtractedString value;
        QString provenanceNote;
    };
    QVector<EvidenceString> evidenceStrings;
    evidenceStrings.reserve(90000);
    // Scan bounded payloads of leaf firmware nodes first: this covers both original sections and
    // decoded/derived streams (for example LZMA-decoded module bodies) with explicit provenance.
    if (image.root) {
        std::vector<const FirmwareNode *> stack{image.root.get()};
        uint64_t bytesScanned = 0;
        int visitedNodes = 0;
        int addedStrings = 0;
        while (!stack.empty() && visitedNodes++ < 8000 && addedStrings < 90000 && evidenceStrings.size() < 100000) {
            token.throwIfCancelled();
            const FirmwareNode *node = stack.back();
            stack.pop_back();
            if (!node)
                continue;
            for (const auto &child : node->children)
                stack.push_back(child.get());
            if (!node->children.empty() || !node->source)
                continue;
            const uint64_t payloadSize = node->payloadSize();
            if (payloadSize < 4 || payloadSize > 2ULL * 1024 * 1024 || bytesScanned + payloadSize > 128ULL * 1024 * 1024)
                continue;
            if (!node->source->inRange(node->payloadOffset(), payloadSize))
                continue;
            const QByteArray payload = toQByteArray(node->source->read(node->payloadOffset(), payloadSize));
            bytesScanned += payloadSize;
            VectorByteSource memorySource(payload);
            const StringScanResult local = extractStrings(memorySource, StringOptions{4, 512, 1500, true, true, true, false}, token);
            const QString label = node->name.isEmpty() ? nodeTypeLabel(node->type) : node->name;
            for (const ExtractedString &str : local.strings) {
                if (addedStrings >= 90000 || evidenceStrings.size() >= 100000)
                    break;
                EvidenceString es;
                es.value = str;
                es.provenanceNote =
                    node->derived
                        ? trComp("Decoded payload of %1 at payload offset %2 (physical anchor %3; %4)")
                              .arg(label, formatOffset(str.offset), formatOffset(node->physicalOffset),
                                   node->provenance.isEmpty() ? trComp("derived stream") : node->provenance.left(100))
                        : trComp("Node payload of %1 at payload offset %2 (physical %3)")
                              .arg(label, formatOffset(str.offset), formatOffset(node->physicalOffset));
                evidenceStrings.append(es);
                ++addedStrings;
            }
        }
    }
    // Include bounded raw-image strings as well for free-space/trailing evidence outside parsed
    // nodes, without allowing the raw extraction cap to starve decoded-module coverage.
    for (const ExtractedString &str : scan->strings) {
        if (evidenceStrings.size() >= 120000)
            break;
        EvidenceString es;
        es.value = str;
        es.provenanceNote = trComp("Original image scan offset %1").arg(formatOffset(str.offset));
        evidenceStrings.append(es);
    }

    // Bounded module name collection from the parsed tree.
    QStringList moduleNames;
    QStringList moduleProvenances;
    if (image.root) {
        std::vector<const FirmwareNode *> stack{image.root.get()};
        int visited = 0;
        while (!stack.empty() && visited++ < 6000 && moduleNames.size() < 4000) {
            token.throwIfCancelled();
            const FirmwareNode *n = stack.back();
            stack.pop_back();
            const QString label = n->type == NodeType::File ? n->name : (n->type == NodeType::Section && n->children.empty() ? n->name : QString());
            if (!label.isEmpty() && label.size() <= 160) {
                moduleNames.append(label);
                moduleProvenances.append(n->provenance);
            }
            for (const auto &child : n->children)
                stack.push_back(child.get());
        }
    }

    QSet<QString> matchedEvidenceStrings;
    const int maxComponents = std::clamp(options.maxComponents <= 0 ? 256 : options.maxComponents, 1, 256);
    int processedStrings = 0;
    for (const RefEntry &entry : entries) {
        token.throwIfCancelled();
        if (result.components.size() >= maxComponents) {
            result.warnings.append(trComp("Component inventory capped at %1 findings.").arg(maxComponents));
            break;
        }
        ComponentFinding finding;
        finding.id = entry.id;
        finding.name = entry.name;
        finding.vendor = entry.vendor;
        finding.componentType = entry.componentType;
        finding.source = entry.source;
        int stringMatches = 0;
        bool symbolConfirmed = false;
        QStringList matchedStringTexts;
        for (const QString &pattern : entry.patterns) {
            for (const EvidenceString &es : evidenceStrings) {
                const ExtractedString &s = es.value;
                if (++processedStrings > 12000000) {
                    result.warnings.append(trComp("Component string matching reached its bounded comparison budget; remaining strings were not matched."));
                    break;
                }
                if (s.text.size() > 512 || !s.text.contains(pattern, Qt::CaseInsensitive))
                    continue;
                matchedEvidenceStrings.insert(s.text.left(512));
                matchedStringTexts.append(s.text.left(512));
                if (finding.evidenceDetails.size() < 8) {
                    const QString detail = trComp("String %1 at %2: %3").arg(s.encoding, es.provenanceNote, s.text.left(200));
                    finding.evidenceDetails.append({QStringLiteral("string"), detail, s.offset, es.provenanceNote, pattern});
                    finding.evidence.append(detail);
                }
                if (++stringMatches >= 8)
                    break;
            }
            if (stringMatches >= 8 || processedStrings > 2000000)
                break;
        }
        int moduleMatches = 0;
        for (int mi = 0; mi < moduleNames.size() && moduleMatches < 4; ++mi) {
            for (const QString &pattern : entry.patterns) {
                if (!moduleNames[mi].contains(pattern, Qt::CaseInsensitive))
                    continue;
                ++moduleMatches;
                const QString detail = trComp("Parsed firmware module/section name: %1").arg(moduleNames[mi].left(160));
                finding.evidenceDetails.append({QStringLiteral("module_name"), detail, 0,
                                                moduleProvenances.value(mi), pattern});
                finding.evidence.append(detail);
                break;
            }
        }
        if (executables) {
            for (size_t ei = 0; ei < executables->size() && !symbolConfirmed; ++ei) {
                const ExecutableInfo &exe = (*executables)[ei];
                auto checkSym = [&](const QString &name, const QString &kind, const QString &where) {
                    for (const QString &marker : entry.symbolMarkers) {
                        if (name == marker || name.startsWith(marker)) {
                            symbolConfirmed = true;
                            const QString detail = trComp("Executable #%1 (%2) %3 symbol '%4'%5").arg(ei).arg(exe.format, kind, name.left(160), where);
                            if (finding.evidenceDetails.size() < 12) {
                                finding.evidenceDetails.append({kind, detail, 0,
                                                                trComp("Parsed executable metadata index %1").arg(static_cast<int>(ei)), marker});
                                finding.evidence.append(detail);
                            }
                            return true;
                        }
                    }
                    return false;
                };
                for (const ExecutableImport &imp : exe.imports) {
                    if (checkSym(imp.name, QStringLiteral("executable_import"), trComp(" in library %1").arg(imp.library.left(80))))
                        break;
                }
                if (symbolConfirmed)
                    break;
                for (const ExecutableExport &exp : exe.exports) {
                    if (checkSym(exp.name, QStringLiteral("executable_export"), QString()))
                        break;
                }
            }
        }
        if (finding.evidenceDetails.isEmpty())
            continue;
        if (entry.referenceOnly) {
            finding.identificationState = QStringLiteral("referenced_only");
            finding.confidence = QStringLiteral("reference_only");
            finding.componentType = QStringLiteral("reference");
        } else if (symbolConfirmed) {
            finding.identificationState = QStringLiteral("confirmed_present");
            finding.confidence = QStringLiteral("confirmed");
        } else {
            finding.identificationState = QStringLiteral("probable_identification");
            finding.confidence = QStringLiteral("probable");
        }
        // Extract a version only from an explicit matched string/regex. Never infer from dates or offsets.
        QString version;
        if (!entry.referenceOnly) {
            for (const QString &text : matchedStringTexts) {
                for (const QString &pat : entry.versionPatterns) {
                    const QRegularExpression re(pat);
                    const QRegularExpressionMatch m = re.match(text.left(512));
                    if (!m.hasMatch())
                        continue;
                    const QString candidate = safeVersion(m.captured(1));
                    if (!candidate.isEmpty()) {
                        version = candidate;
                        break;
                    }
                }
                if (!version.isEmpty())
                    break;
            }
        }
        if (!version.isEmpty()) {
            finding.version = version;
            finding.versionConfidence = finding.identificationState == QStringLiteral("confirmed_present") ? QStringLiteral("confirmed") : QStringLiteral("probable");
        } else {
            finding.versionConfidence = QStringLiteral("unknown");
            ++result.unknownVersionCount;
        }
        for (const QString &licPat : entry.observedLicensePatterns) {
            for (const QString &text : matchedStringTexts) {
                if (text.contains(licPat, Qt::CaseInsensitive) && !finding.observedLicenseNotices.contains(licPat))
                    finding.observedLicenseNotices.append(licPat);
            }
        }
        if (finding.identificationState == QStringLiteral("confirmed_present"))
            ++result.confirmedCount;
        else if (finding.identificationState == QStringLiteral("probable_identification"))
            ++result.probableCount;
        else if (finding.identificationState == QStringLiteral("referenced_only"))
            ++result.referencedCount;
        result.components.push_back(std::move(finding));
        if (progress)
            progress(static_cast<uint64_t>(entries.size()), static_cast<uint64_t>(std::max(1, static_cast<int>(entries.size()))));
    }

    // Bounded unknown copyright/license notices not matched to any reference component.
    int unknownAdded = 0;
    QSet<QString> seenUnknown;
    for (const EvidenceString &es : evidenceStrings) {
        const ExtractedString &s = es.value;
        if (unknownAdded >= 16 || s.text.size() > 512)
            continue;
        const bool looksNotice = s.text.contains(QStringLiteral("Copyright"), Qt::CaseInsensitive) ||
                                 s.text.contains(QStringLiteral("SPDX-License-Identifier")) ||
                                 s.text.contains(QStringLiteral("Licensed under"), Qt::CaseInsensitive);
        if (!looksNotice || matchedEvidenceStrings.contains(s.text))
            continue;
        const QString clipped = s.text.left(240);
        if (seenUnknown.contains(clipped))
            continue;
        seenUnknown.insert(clipped);
        ComponentFinding f;
        f.id = QStringLiteral("unknown-notice-%1").arg(unknownAdded + 1);
        f.name = trComp("Unidentified copyright/license notice");
        f.componentType = QStringLiteral("unknown");
        f.identificationState = QStringLiteral("unknown");
        f.confidence = QStringLiteral("heuristic");
        f.versionConfidence = QStringLiteral("unknown");
        f.source = QStringLiteral("heuristic-unmatched");
        const QString detail = trComp("String %1 at %2: %3").arg(s.encoding, es.provenanceNote, clipped);
        f.evidenceDetails.append({QStringLiteral("string"), detail, s.offset, es.provenanceNote, QString()});
        f.evidence.append(detail);
        f.observedLicenseNotices.append(clipped);
        ++unknownAdded;
        ++result.unknownCount;
        ++result.unknownVersionCount;
        result.components.push_back(std::move(f));
    }

    // Optional offline advisory import and version matching.
    if (!options.advisoryDbPath.trimmed().isEmpty()) {
        QByteArray advBytes;
        QString err;
        if (!readBoundedRegularJson(options.advisoryDbPath, advBytes, &err)) {
            result.error = err;
            return result;
        }
        QJsonParseError pe;
        const QJsonDocument doc = QJsonDocument::fromJson(advBytes, &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isObject() ||
            doc.object().value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.advisory-db.v1")) {
            result.error = trComp("Advisory database is not valid JSON with schema firmwarescope.advisory-db.v1.");
            return result;
        }
        result.advisoryDbPath = options.advisoryDbPath;
        const QJsonArray advices = doc.object().value(QStringLiteral("advisories")).toArray();
        int advCount = 0;
        int maxAdv = std::clamp(options.maxAdvisories <= 0 ? 256 : options.maxAdvisories, 1, 1024);
        for (const QJsonValue &av : advices) {
            token.throwIfCancelled();
            if (++advCount > maxAdv) {
                result.warnings.append(trComp("Advisory database capped at %1 entries.").arg(maxAdv));
                break;
            }
            const QJsonObject ao = av.toObject();
            const QString advId = ao.value(QStringLiteral("id")).toString().trimmed().left(128);
            const QString compId = ao.value(QStringLiteral("component")).toString().trimmed().left(64);
            const QString summary = ao.value(QStringLiteral("summary")).toString().trimmed().left(512);
            const QString source = ao.value(QStringLiteral("source")).toString().trimmed().left(160);
            if (advId.isEmpty() || compId.isEmpty()) {
                result.warnings.append(trComp("Skipped advisory without id/component."));
                continue;
            }
            QStringList affected;
            for (const QJsonValue &vv : ao.value(QStringLiteral("affectedVersions")).toArray()) {
                if (affected.size() < 32 && !vv.toString().trimmed().isEmpty())
                    affected.append(vv.toString().trimmed().left(64));
            }
            const QString single = ao.value(QStringLiteral("version")).toString().trimmed().left(64);
            if (!single.isEmpty() && !affected.contains(single))
                affected.append(single);
            QStringList prefixes;
            for (const QJsonValue &vv : ao.value(QStringLiteral("versionPrefixes")).toArray()) {
                if (prefixes.size() < 16 && !vv.toString().trimmed().isEmpty())
                    prefixes.append(vv.toString().trimmed().left(64));
            }
            ++result.loadedAdvisoryEntries;
            for (ComponentFinding &finding : result.components) {
                if (finding.id != compId || finding.version.isEmpty())
                    continue;
                bool matches = affected.contains(finding.version);
                if (!matches) {
                    for (const QString &prefix : prefixes) {
                        if (finding.version.startsWith(prefix)) {
                            matches = true;
                            break;
                        }
                    }
                }
                if (!matches)
                    continue;
                AdvisoryMatch m;
                m.advisoryId = advId;
                m.componentId = finding.id;
                m.componentName = finding.name;
                m.matchedVersion = finding.version;
                m.summary = summary;
                m.source = source;
                const bool confirmedMatch = finding.identificationState == QStringLiteral("confirmed_present") &&
                                            finding.versionConfidence == QStringLiteral("confirmed");
                m.matchState = confirmedMatch ? QStringLiteral("confirmed_version_match") : QStringLiteral("potential");
                m.applicabilityNote = trComp("Version string matches imported advisory metadata; actual vulnerability applicability, exploitability and affected build configuration were not verified.");
                if (!finding.advisoryIds.contains(advId))
                    finding.advisoryIds.append(advId);
                result.advisories.push_back(std::move(m));
                if (m.matchState == QStringLiteral("confirmed_version_match"))
                    ++result.advisoryConfirmedVersionCount;
                else
                    ++result.advisoryPotentialCount;
            }
        }
    }
    result.ok = true;
    result.summary = trComp("Component inventory: %1 findings (%2 confirmed present, %3 probable identification, %4 external references, %5 unknown notices); unknown versions: %6; advisory matches: %7 potential, %8 confirmed version match; reference DB %9%10%11. Identifications are evidence-based, not a license or vulnerability determination.")
                         .arg(result.components.size())
                         .arg(result.confirmedCount)
                         .arg(result.probableCount)
                         .arg(result.referencedCount)
                         .arg(result.unknownCount)
                         .arg(result.unknownVersionCount)
                         .arg(result.advisoryPotentialCount)
                         .arg(result.advisoryConfirmedVersionCount)
                         .arg(result.referenceDbVersion)
                         .arg(result.loadedUserEntries > 0 ? trComp("; user entries %1").arg(result.loadedUserEntries) : QString())
                         .arg(result.loadedAdvisoryEntries > 0 ? trComp("; imported advisories %1").arg(result.loadedAdvisoryEntries) : QString());
    Q_UNUSED(acpi);
    Q_UNUSED(aml);
    if (progress)
        progress(1, 1);
    return result;
}

QJsonObject componentInventorySummaryJson(const ComponentInventoryResult &result)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), result.ok);
    o.insert(QStringLiteral("error"), result.error);
    o.insert(QStringLiteral("summary"), result.summary);
    o.insert(QStringLiteral("referenceDbVersion"), result.referenceDbVersion);
    o.insert(QStringLiteral("userEntries"), result.loadedUserEntries);
    o.insert(QStringLiteral("advisoryEntries"), result.loadedAdvisoryEntries);
    o.insert(QStringLiteral("componentCount"), result.components.size());
    o.insert(QStringLiteral("confirmedCount"), result.confirmedCount);
    o.insert(QStringLiteral("probableCount"), result.probableCount);
    o.insert(QStringLiteral("referencedCount"), result.referencedCount);
    o.insert(QStringLiteral("unknownCount"), result.unknownCount);
    o.insert(QStringLiteral("unknownVersionCount"), result.unknownVersionCount);
    o.insert(QStringLiteral("advisoryPotentialCount"), result.advisoryPotentialCount);
    o.insert(QStringLiteral("advisoryConfirmedVersionCount"), result.advisoryConfirmedVersionCount);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(result.warnings));
    return o;
}

ComponentInventoryResult analyzeEmbeddedComponents(const EmbeddedAnalysisResult &analysis,
                                                   const EmbeddedComponentOptions &options, const CancellationToken &token,
                                                   const ProgressFn &progress, const EmbeddedResearchResult *research)
{
    ComponentInventoryResult result;
    QVector<RefEntry> entries;
    QString readErr;
    QByteArray builtin;
    QFile builtinFile(QStringLiteral(":/component-db/reference-v1.json"));
    if (!builtinFile.open(QIODevice::ReadOnly)) {
        result.error = trComp("Bundled component reference database is unavailable.");
        return result;
    }
    builtin = builtinFile.read(kMaxDbBytes + 1);
    if (!parseReferenceDb(builtin, QStringLiteral("builtin-reference"), entries, result.warnings, &result.error))
        return result;
    result.referenceDbVersion = QStringLiteral("2026.12.18-v1");
    if (!options.userReferenceDbPath.trimmed().isEmpty()) {
        QByteArray userBytes;
        QString err;
        if (!readBoundedRegularJson(options.userReferenceDbPath, userBytes, &err)) {
            result.error = err;
            return result;
        }
        const int before = entries.size();
        if (!parseReferenceDb(userBytes, QStringLiteral("user-reference"), entries, result.warnings, &err)) {
            result.error = err;
            return result;
        }
        result.userReferenceDbPath = options.userReferenceDbPath;
        result.loadedUserEntries = entries.size() - before;
    }
    if (!analysis.ok) {
        result.error = trComp("Embedded analysis result is not available for component identification.");
        return result;
    }
    struct EmbeddedTextEvidence {
        QString path;
        QString text;
        int nodeIndex = -1;
        QString provenance;
    };
    QVector<EmbeddedTextEvidence> textEvidence;
    auto addText = [&](const QString &path, const QString &text, int nodeIndex, const QString &prov) {
        if (textEvidence.size() < 4000 && !text.trimmed().isEmpty())
            textEvidence.append({path.left(1024), text.left(2048), nodeIndex, prov});
    };
    for (const EmbeddedPackageRecord &p : analysis.packages) {
        if (p.manager.compare(QStringLiteral("os-release"), Qt::CaseInsensitive) == 0)
            continue;
        addText(p.sourcePath, QStringLiteral("Package: %1\nVersion: %2\nArchitecture: %3\nStatus: %4\nDepends: %5\nManager: %6").arg(p.name, p.version, p.architecture, p.status, p.depends, p.manager),
                p.nodeIndex, trComp("Embedded package manifest (%1)").arg(p.manager));
    }
    for (const EmbeddedTextFinding &f : analysis.configs)
        addText(f.path, f.evidenceLines.join(QLatin1Char('\n')), f.nodeIndex, trComp("Configuration/static text evidence"));
    for (const EmbeddedTextFinding &f : analysis.startupScripts)
        addText(f.path, f.evidenceLines.join(QLatin1Char('\n')), f.nodeIndex, trComp("Startup script static text evidence"));
    for (const EmbeddedTextFinding &f : analysis.webAssets)
        addText(f.path, f.evidenceLines.join(QLatin1Char('\n')), f.nodeIndex, trComp("Web asset static text evidence"));
    int researchEvidenceCount = 0;
    if (research && research->ok) {
        auto addResearchText = [&](const QString &path, const QString &text, int nodeIndex, const QString &provenance) {
            if (researchEvidenceCount >= 2500 || textEvidence.size() >= 4000)
                return;
            addText(path, text, nodeIndex, provenance);
            ++researchEvidenceCount;
        };
        for (const ArtifactRecord &a : research->artifacts.mid(0, 1200)) {
            if (a.size == 0 && a.formatKey.isEmpty())
                continue;
            const QString path = a.path.isEmpty() ? a.name : a.path;
            QStringList parts;
            parts << trComp("Embedded research artifact: kind=%1; format=%2; size=%3; derived=%4; confidence=%5; evidence=%6; provenance=%7; sha256=%8")
                         .arg(a.kind, a.formatKey)
                         .arg(a.size)
                         .arg(a.derived ? QStringLiteral("yes") : QStringLiteral("no"), a.confidence, a.evidence.left(500), a.provenance.left(500), a.sha256);
            for (auto it = a.attributes.constBegin(); it != a.attributes.constEnd() && parts.size() < 10; ++it) {
                const QString key = it.key();
                const QString value = it.value().toString();
                if (!value.isEmpty() && value.size() <= 200)
                    parts << QStringLiteral("%1=%2").arg(key.left(80), value.left(200));
            }
            addResearchText(path.left(1024), parts.join(QStringLiteral(" | ")).left(1800), a.embeddedNodeIndex,
                            trComp("Bounded embedded research artifact %1 (format %2)").arg(a.id.left(120), a.formatKey).left(400));
        }
        for (const ExecutableResearchRecord &ex : research->executables.mid(0, 600)) {
            const ExecutableInfo &e = ex.info;
            QStringList parts;
            parts << trComp("Embedded executable metadata: format=%1; formatKey=%2; arch=%3; archKey=%4; bits=%5; endianness=%6; entryPoint=0x%7; abi=%8; compilerComment=%9; buildId=%10; needed=%11; touches=%12; sections=%13; segments=%14; warnings=%15")
                         .arg(e.format, e.formatKey, e.arch, ex.archKey)
                         .arg(e.bits)
                         .arg(e.endianness, QStringLiteral("%1").arg(e.entryPoint, 0, 16), ex.abiLabel, ex.compilerComment.left(240), ex.buildId.left(160),
                              ex.needed.join(QStringLiteral(",")).left(400))
                         .arg(ex.sha256, ex.info.sections.size())
                         .arg(e.segments.size())
                         .arg(ex.warnings.join(QStringLiteral(" | ")).left(300));
            addResearchText(ex.path.left(1024), parts.join(QStringLiteral(" | ")).left(1800), -1,
                            trComp("Static executable header/section metadata node for '%1'; never executed or loaded").arg(ex.path.left(200)).left(400));
        }
        for (const DeviceTreeDocument &dt : research->deviceTrees.mid(0, 24)) {
            const QString treePath = trComp("device-tree");
            for (const DtNode &n : dt.nodes) {
                if (researchEvidenceCount >= 2500)
                    break;
                QStringList props;
                props << trComp("Device-tree node: path=%1; compatible=%2; model=%3; deviceType=%4; phandle=%5; properties=%6")
                             .arg(n.path.left(240), n.compatible.join(QStringLiteral(",")).left(300), n.model.left(160), n.deviceType.left(80),
                                  n.phandle ? QStringLiteral("0x%1").arg(*n.phandle, 0, 16) : QString());
                QStringList propPairs;
                for (const DtProperty &p : n.properties) {
                    propPairs << p.name + QLatin1Char('=') + p.valueSummary.left(160);
                    if (propPairs.size() >= 24 || propPairs.join(QStringLiteral("; ")).size() > 1200)
                        break;
                }
                props << propPairs.join(QStringLiteral("; "));
                addResearchText(n.path.isEmpty() ? treePath : n.path.left(1024), props.join(QStringLiteral(" | ")).left(1800), -1,
                                trComp("Device-tree static declaration resolved from bounded FDT blob; no runtime behavior implied").left(400));
            }
        }
        for (int ii = 0; ii < research->intelDescriptors.size(); ++ii) {
            const IntelDescriptorInfo &ifd = research->intelDescriptors.at(ii);
            for (const IntelFlashRegion &r : ifd.regions) {
                if (!r.used)
                    continue;
                addResearchText(QStringLiteral("ifd/%1").arg(r.key),
                                trComp("Intel flash descriptor region: index=%1; key=%2; name=%3; flreg=0x%4; base=0x%5; rawLimit=0x%6; rawSize=0x%7; present=%8; supported=%9")
                                    .arg(r.index)
                                    .arg(r.key, r.name, QStringLiteral("%1").arg(r.flreg, 8, 16, QLatin1Char('0')), QStringLiteral("%1").arg(r.base, 0, 16),
                                         QStringLiteral("%1").arg(r.rawLimit, 0, 16), QString::number(r.rawSize), r.presentInImage ? QStringLiteral("yes") : QStringLiteral("no"),
                                         r.supported ? QStringLiteral("yes") : QStringLiteral("no")),
                                -1, trComp("Intel IFD FLMAP/FLREG metadata descriptor %1").arg(ii));
            }
        }
        for (int ii = 0; ii < research->cbfsImages.size(); ++ii) {
            const CbfsInfo &c = research->cbfsImages.at(ii);
            for (const CbfsFileEntry &f : c.files) {
                if (f.emptyEntry)
                    continue;
                addResearchText(QStringLiteral("cbfs/%1").arg(f.name.left(240)),
                                trComp("CBFS file entry: name=%1; type=%2; typeId=0x%3; length=%4; compression=%5; decompressedSize=%6; stageLoad=0x%7; entryOffset=0x%8; memoryLength=%9; attributes=%10")
                                    .arg(f.name.left(240), f.typeName, QStringLiteral("%1").arg(f.type, 0, 16))
                                    .arg(f.dataLength)
                                    .arg(f.compressionName.isEmpty() ? QStringLiteral("none") : f.compressionName)
                                    .arg(f.decompressedSize)
                                    .arg(QStringLiteral("%1").arg(f.loadAddress, 0, 16), QStringLiteral("%1").arg(f.entryOffset, 0, 16))
                                    .arg(f.memoryLength)
                                    .arg(f.attributes.size()),
                                -1, trComp("coreboot CBFS LARCHIVE metadata descriptor %1 at 0x%2").arg(ii).arg(f.headerOffset, 0, 16));
            }
        }
        for (int ii = 0; ii < research->partitionTables.size(); ++ii) {
            const PartitionTableInfo &t = research->partitionTables.at(ii);
            for (const PartitionEntry &p : t.partitions) {
                if (!p.used)
                    continue;
                addResearchText(QStringLiteral("partition%1").arg(p.index + 1),
                                trComp("Partition entry: scheme=%1; index=%2; name=%3; startLba=%4; sectorCount=%5; byteOffset=0x%6; byteLength=%7; mbrType=0x%8; typeGuid=%9; uniqueGuid=%10; inBounds=%11; truncated=%12")
                                    .arg(p.scheme)
                                    .arg(p.index)
                                    .arg(p.name.left(160))
                                    .arg(p.startLba)
                                    .arg(p.sectorCount)
                                    .arg(QStringLiteral("%1").arg(p.byteOffset, 0, 16))
                                    .arg(p.byteLength)
                                    .arg(QStringLiteral("%1").arg(p.mbrType, 2, 16, QLatin1Char('0')), p.typeGuid, p.uniqueGuid,
                                         p.inBounds ? QStringLiteral("yes") : QStringLiteral("no"), p.truncated ? QStringLiteral("yes") : QStringLiteral("no")),
                                -1, trComp("Partition table metadata descriptor %1 (scheme %2)").arg(ii).arg(t.scheme));
            }
        }
        for (int ii = 0; ii < research->uImages.size(); ++ii) {
            const UImageInfo &u = research->uImages.at(ii);
            addResearchText(QStringLiteral("uimage"),
                            trComp("U-Boot legacy uImage: name=%1; type=%2; os=%3; arch=%4; compression=%5; dataSize=%6; loadAddress=0x%7; entryPoint=0x%8; headerCrcValid=%9; dataCrcValid=%10")
                                .arg(u.name.left(240), u.typeName, u.osName, u.archName, u.compressionName)
                                .arg(u.dataSize)
                                .arg(QStringLiteral("%1").arg(u.loadAddress, 0, 16), QStringLiteral("%1").arg(u.entryPoint, 0, 16),
                                     u.headerCrcValid ? QStringLiteral("yes") : QStringLiteral("no"), u.dataCrcValid ? QStringLiteral("yes") : QStringLiteral("no")),
                            -1, trComp("U-Boot legacy image header metadata descriptor %1").arg(ii));
        }
        for (int ii = 0; ii < research->fitImages.size(); ++ii) {
            const FitInfo &fit = research->fitImages.at(ii);
            for (const FitImageEntry &im : fit.images) {
                addResearchText(im.path.left(1024),
                                trComp("FIT image node: name=%1; type=%2; arch=%3; os=%4; compression=%5; dataResolved=%6; dataOffset=%7; dataSize=%8; load=%9; entry=%10; hashes=%11; signatures=%12; signature verification not performed")
                                    .arg(im.name.left(200), im.type, im.arch, im.os, im.compression, im.dataResolved ? QStringLiteral("yes") : QStringLiteral("no"))
                                    .arg(im.dataOffset)
                                    .arg(im.dataSize)
                                    .arg(im.loadAddress, im.entryPoint)
                                    .arg(im.hashes.size())
                                    .arg(im.signatures.size()),
                                -1, trComp("FIT declared image metadata %1; payload/hash observations are bounded static evidence").arg(ii));
            }
            for (const FitConfigEntry &cfg : fit.configurations)
                addResearchText(cfg.path.left(1024),
                                trComp("FIT configuration: name=%1; kernel=%2; fdt=%3; ramdisk=%4; loadables=%5; signature verification not performed")
                                    .arg(cfg.name.left(160), cfg.kernel.left(120), cfg.fdt.left(120), cfg.ramdisk.left(120), cfg.loadables.left(160)),
                                -1, trComp("FIT declared configuration metadata %1").arg(ii));
        }
    }
    struct ExecRef {
        const EmbeddedExecutable *exe = nullptr;
        QString kind;
    };
    QVector<ExecRef> exeRefs;
    for (const auto &e : analysis.executables)
        exeRefs.append({&e, QStringLiteral("executable")});
    for (const auto &e : analysis.sharedLibraries)
        exeRefs.append({&e, QStringLiteral("shared_library")});
    for (const auto &e : analysis.kernelModules)
        exeRefs.append({&e, QStringLiteral("kernel_module")});

    result.summary = trComp("Embedded component inventory: %1 package record(s), %2 ELF executable/library/module record(s), %3 text evidence record(s); no vulnerability or license determination is made.")
                         .arg(analysis.packages.size())
                         .arg(exeRefs.size())
                         .arg(textEvidence.size());
    const int maxComp = std::clamp(options.maxComponents <= 0 ? 256 : options.maxComponents, 1, 256);
    const int maxEv = std::clamp(options.maxEvidencePerComponent <= 0 ? 12 : options.maxEvidencePerComponent, 1, 48);
    int researchStructuralCount = 0;
    if (research && research->ok) {
        auto addStructural = [&](const QString &id, const QString &name, const QString &vendor, const QString &componentType,
                                 const QString &state, const QString &confidence, const QStringList &evidenceTexts,
                                 const QString &path, uint64_t offset, const QString &provenance, const QString &evidenceKind,
                                 const QStringList &extraPaths = {}, const QStringList &conflicts = {}) {
            if (result.components.size() >= maxComp || evidenceTexts.isEmpty()) {
                if (result.components.size() >= maxComp && researchStructuralCount == 0)
                    result.warnings.append(trComp("New-format structural component evidence was truncated at the %1-entry inventory bound.").arg(maxComp));
                return;
            }
            ComponentFinding f;
            f.id = id;
            f.name = name.left(200);
            f.vendor = vendor;
            f.componentType = componentType;
            f.identificationState = state;
            f.confidence = confidence;
            f.versionConfidence = QStringLiteral("unknown");
            f.source = QStringLiteral("structural-research");
            f.provenanceSummary = trComp("%1 structural evidence item(s); static research model only; version/use not inferred")
                                      .arg(evidenceTexts.size());
            for (int e = 0; e < evidenceTexts.size() && f.evidenceDetails.size() < maxEv; ++e) {
                ComponentEvidence ev;
                ev.kind = evidenceKind;
                ev.detail = evidenceTexts.at(e).left(600);
                ev.offset = offset;
                ev.provenance = provenance.left(400);
                ev.path = path.left(1024);
                ev.confidence = confidence;
                ev.evidenceId = QStringLiteral("research:%1:%2").arg(id.left(120)).arg(e + 1);
                f.evidenceDetails.append(ev);
                f.evidence.append(ev.detail.left(400));
                if (!f.evidenceIds.contains(ev.evidenceId))
                    f.evidenceIds.append(ev.evidenceId);
            }
            if (!path.isEmpty())
                f.sourcePaths.append(path.left(1024));
            for (const QString &p : extraPaths)
                if (!p.isEmpty() && f.sourcePaths.size() < 16 && !f.sourcePaths.contains(p.left(1024)))
                    f.sourcePaths.append(p.left(1024));
            f.conflicts = conflicts;
            f.conflictDetected = !conflicts.isEmpty();
            if (state == QStringLiteral("confirmed_present"))
                ++result.confirmedCount;
            else if (state == QStringLiteral("probable_identification"))
                ++result.probableCount;
            else if (state == QStringLiteral("referenced_only"))
                ++result.referencedCount;
            else
                ++result.unknownCount;
            ++result.unknownVersionCount;
            result.components.push_back(std::move(f));
            ++researchStructuralCount;
        };

        for (int ii = 0; ii < research->intelDescriptors.size(); ++ii) {
            const IntelDescriptorInfo &ifd = research->intelDescriptors.at(ii);
            for (const IntelFlashRegion &r : ifd.regions) {
                if (!r.used)
                    continue;
                const bool present = r.presentInImage && r.supported && r.accessibleSize > 0;
                QString type = QStringLiteral("firmware_region");
                if (r.index == 1 || r.index == 6)
                    type = QStringLiteral("vendor_bios");
                else if (r.index == 0 || r.index == 2 || r.index == 10)
                    type = QStringLiteral("firmware_framework");
                addStructural(QStringLiteral("intel-ifd-region-%1-%2").arg(ii).arg(r.key),
                              trComp("Intel IFD region: %1").arg(r.name), QStringLiteral("Intel"), type,
                              present ? QStringLiteral("confirmed_present") : QStringLiteral("probable_identification"),
                              present ? QStringLiteral("confirmed") : QStringLiteral("probable"),
                              QStringList{trComp("Intel flash descriptor FLREG%1 declares key '%2' base 0x%3 limit 0x%4 size %5; present in bounded image=%6; accessible bytes=%7%8")
                                              .arg(r.index)
                                              .arg(r.key, QStringLiteral("%1").arg(r.base, 0, 16), QStringLiteral("%1").arg(r.rawLimit, 0, 16))
                                              .arg(r.rawSize)
                                              .arg(present ? QStringLiteral("yes") : QStringLiteral("no"))
                                              .arg(r.accessibleSize)
                                              .arg(r.warnings.isEmpty() ? QString() : QStringLiteral(" | ") + r.warnings.join(QStringLiteral(" | ")).left(200))},
                              QStringLiteral("ifd/%1").arg(r.key), r.base,
                              trComp("Intel flash descriptor metadata; region geometry only, no vendor policy/lock interpretation").left(400),
                              QStringLiteral("ifd_region"));
            }
        }
        for (int ii = 0; ii < research->cbfsImages.size(); ++ii) {
            const CbfsInfo &c = research->cbfsImages.at(ii);
            for (const CbfsFileEntry &f : c.files) {
                if (f.emptyEntry)
                    continue;
                QString type = QStringLiteral("firmware_region");
                if (f.type == 0x01 || f.type == 0x10 || f.type == 0x11)
                    type = QStringLiteral("bootloader");
                else if (f.type == 0x60 || f.type == 0x61 || f.type == 0x62 || f.type == 0x53 || f.type == 0x54)
                    type = QStringLiteral("firmware_framework");
                const bool present = f.supported && !c.truncated && f.dataLength > 0;
                addStructural(QStringLiteral("cbfs-file-%1-%2").arg(ii).arg(f.index),
                              trComp("CBFS file: %1").arg(f.name.left(160)), QString(), type,
                              present ? QStringLiteral("confirmed_present") : QStringLiteral("probable_identification"),
                              present ? QStringLiteral("confirmed") : QStringLiteral("probable"),
                              QStringList{trComp("CBFS LARCHIVE entry '%1' type %2 (id 0x%3) length %4 compression %5; stage header=%6 load 0x%7 entryOffset 0x%8 memlen %9; attributes=%10; static metadata only, compressed/hash content not verified here")
                                              .arg(f.name.left(240), f.typeName, QStringLiteral("%1").arg(f.type, 0, 16))
                                              .arg(f.dataLength)
                                              .arg(f.compressionName.isEmpty() ? QStringLiteral("none") : f.compressionName,
                                                   f.hasStageHeader ? QStringLiteral("yes") : QStringLiteral("no"), QStringLiteral("%1").arg(f.loadAddress, 0, 16),
                                                   QStringLiteral("%1").arg(f.entryOffset, 0, 16))
                                              .arg(f.memoryLength)
                                              .arg(f.attributes.size())},
                              QStringLiteral("cbfs/%1").arg(f.name.left(240)), f.dataOffset,
                              trComp("coreboot CBFS header at 0x%1 inside bounded view").arg(f.headerOffset, 0, 16).left(400),
                              QStringLiteral("cbfs_file"));
            }
        }
        for (int ii = 0; ii < research->partitionTables.size(); ++ii) {
            const PartitionTableInfo &t = research->partitionTables.at(ii);
            for (const PartitionEntry &p : t.partitions) {
                if (!p.used)
                    continue;
                addStructural(QStringLiteral("partition-%1-%2-%3").arg(t.scheme).arg(ii).arg(p.index),
                              trComp("Partition (%1): %2").arg(t.scheme, p.name.isEmpty() ? trComp("entry %1").arg(p.index + 1) : p.name).left(180),
                              QString(), QStringLiteral("firmware_region"),
                              p.inBounds ? QStringLiteral("confirmed_present") : QStringLiteral("probable_identification"),
                              p.inBounds ? QStringLiteral("confirmed") : QStringLiteral("probable"),
                              QStringList{trComp("Partition entry name=%1 scheme=%2 index=%3 startLBA=%4 sectors=%5 bytes=%6; MBR type=0x%7; GPT type=%8 unique=%9; in bounds=%10; truncated=%11%12")
                                              .arg(p.name.left(160), p.scheme)
                                              .arg(p.index)
                                              .arg(p.startLba)
                                              .arg(p.sectorCount)
                                              .arg(p.byteLength)
                                              .arg(QStringLiteral("%1").arg(p.mbrType, 2, 16, QLatin1Char('0')), p.typeGuid, p.uniqueGuid,
                                                   p.inBounds ? QStringLiteral("yes") : QStringLiteral("no"), p.truncated ? QStringLiteral("yes") : QStringLiteral("no"),
                                                   p.warnings.isEmpty() ? QString() : QStringLiteral(" | ") + p.warnings.join(QStringLiteral(" | ")).left(180))},
                              QStringLiteral("partition%1").arg(p.index + 1), p.byteOffset == kInvalidOffset ? 0 : p.byteOffset,
                              trComp("Partition table entry metadata (scheme %1); extent only, filesystem not mounted or written").arg(t.scheme).left(400),
                              QStringLiteral("partition_entry"));
            }
        }
        for (int ii = 0; ii < research->uImages.size(); ++ii) {
            const UImageInfo &u = research->uImages.at(ii);
            const bool confirmed = u.headerCrcValid && (!u.dataCrcChecked || u.dataCrcValid);
            addStructural(QStringLiteral("uboot-uimage-%1").arg(ii),
                          trComp("U-Boot legacy image: %1").arg(u.name.isEmpty() ? trComp("unnamed") : u.name.left(160)),
                          QString(), QStringLiteral("bootloader"),
                          confirmed ? QStringLiteral("confirmed_present") : QStringLiteral("probable_identification"),
                          confirmed ? QStringLiteral("confirmed") : QStringLiteral("probable"),
                          QStringList{trComp("uImage type=%1 os=%2 arch=%3 compression=%4 dataSize=%5 load=0x%6 entry=0x%7 headerCRC=%8 dataCRC=%9%10")
                                          .arg(u.typeName, u.osName, u.archName, u.compressionName)
                                          .arg(u.dataSize)
                                          .arg(QStringLiteral("%1").arg(u.loadAddress, 0, 16), QStringLiteral("%1").arg(u.entryPoint, 0, 16),
                                               u.headerCrcValid ? QStringLiteral("valid") : QStringLiteral("mismatch"),
                                               !u.dataCrcChecked ? QStringLiteral("not checked") : (u.dataCrcValid ? QStringLiteral("valid") : QStringLiteral("mismatch")),
                                               u.warnings.isEmpty() ? QString() : QStringLiteral(" | ") + u.warnings.join(QStringLiteral(" | ")).left(200))},
                          QStringLiteral("uimage"), u.headerOffset,
                          trComp("U-Boot legacy image header/CRC metadata; declared load/entry values are not execution proof").left(400),
                          QStringLiteral("uboot_uimage"));
        }
        for (int ii = 0; ii < research->fitImages.size(); ++ii) {
            const FitInfo &fit = research->fitImages.at(ii);
            for (const FitImageEntry &im : fit.images) {
                const bool present = im.dataResolved && !im.dataTruncated;
                addStructural(QStringLiteral("fit-image-%1-%2").arg(ii).arg(im.index),
                              trComp("FIT image: %1").arg(im.name.left(160)), QString(),
                              im.type == QStringLiteral("kernel") || im.type == QStringLiteral("firmware") ? QStringLiteral("firmware_framework") : QStringLiteral("firmware_region"),
                              present ? QStringLiteral("confirmed_present") : QStringLiteral("probable_identification"),
                              present ? QStringLiteral("confirmed") : QStringLiteral("probable"),
                              QStringList{trComp("FIT image node '%1' type=%2 arch=%3 os=%4 compression=%5 dataResolved=%6 dataOffset=%7 dataSize=%8 load=%9 entry=%10 hashes=%11 (checked=%12 verified=%13) signatureNodes=%14 (not verified)%15")
                                              .arg(im.name.left(200), im.type, im.arch, im.os, im.compression, im.dataResolved ? QStringLiteral("yes") : QStringLiteral("no"))
                                              .arg(im.dataOffset)
                                              .arg(im.dataSize)
                                              .arg(im.loadAddress, im.entryPoint)
                                              .arg(im.hashes.size())
                                              .arg(im.hashes.size())
                                              .arg(std::count_if(im.hashes.cbegin(), im.hashes.cend(), [](const FitHashInfo &h) { return h.verified; }))
                                              .arg(im.signatures.size())
                                              .arg(im.warnings.isEmpty() ? QString() : QStringLiteral(" | ") + im.warnings.join(QStringLiteral(" | ")).left(180))},
                              im.path.left(1024), im.dataOffset,
                              trComp("FIT declared metadata and resolved bounded payload; signature nodes are recorded but not cryptographically verified").left(400),
                              QStringLiteral("fit_image"));
            }
            for (const FitConfigEntry &cfg : fit.configurations) {
                addStructural(QStringLiteral("fit-config-%1-%2").arg(ii).arg(cfg.index),
                              trComp("FIT configuration: %1").arg(cfg.name.left(160)), QString(), QStringLiteral("firmware_framework"),
                              QStringLiteral("probable_identification"), QStringLiteral("probable"),
                              QStringList{trComp("FIT configuration '%1' references kernel='%2' fdt='%3' ramdisk='%4' loadables='%5'; resolved indexes kernel=%6 fdt=%7 ramdisk=%8 loadable=%9; signature nodes=%10 (not verified)%11")
                                              .arg(cfg.name.left(160), cfg.kernel.left(120), cfg.fdt.left(120), cfg.ramdisk.left(120), cfg.loadables.left(160))
                                              .arg(cfg.kernelImage)
                                              .arg(cfg.fdtImage)
                                              .arg(cfg.ramdiskImage)
                                              .arg(cfg.loadableImage)
                                              .arg(cfg.signatures.size())
                                              .arg(cfg.warnings.isEmpty() ? QString() : QStringLiteral(" | ") + cfg.warnings.join(QStringLiteral(" | ")).left(180))},
                              cfg.path.left(1024), 0,
                              trComp("FIT configuration declarations; image references resolved only within the parsed blob").left(400),
                              QStringLiteral("fit_config"));
            }
        }
        for (int ii = 0; ii < research->deviceTrees.size(); ++ii) {
            const DeviceTreeDocument &dt = research->deviceTrees.at(ii);
            QStringList dtDetails;
            dtDetails << trComp("Device tree: nodes=%1; memory ranges=%2; reserved ranges=%3; bus ranges=%4; interrupts=%5; clock links=%6; phandle references=%7; root compatible=%8; version=%9; truncated=%10")
                             .arg(dt.nodes.size())
                             .arg(dt.memoryRanges.size())
                             .arg(dt.reservedRanges.size())
                             .arg(dt.busRanges.size())
                             .arg(dt.interrupts.size())
                             .arg(dt.clockLinks.size())
                             .arg(dt.references.size())
                             .arg(dt.compatible.join(QStringLiteral(",")).left(240))
                             .arg(dt.version)
                             .arg(dt.truncated ? QStringLiteral("yes") : QStringLiteral("no"));
            for (const DtMemoryRange &r : dt.memoryRanges.mid(0, 12))
                dtDetails << trComp("Declared memory range %1 address=0x%2 size=0x%3").arg(r.path, QStringLiteral("%1").arg(r.address, 0, 16), QStringLiteral("%1").arg(r.size, 0, 16));
            for (const DtMemoryRange &r : dt.reservedRanges.mid(0, 12))
                dtDetails << trComp("Declared reserved-memory %1 address=0x%2 size=0x%3 no-map=%4 reusable=%5")
                                 .arg(r.path, QStringLiteral("%1").arg(r.address, 0, 16), QStringLiteral("%1").arg(r.size, 0, 16),
                                      r.noMap ? QStringLiteral("yes") : QStringLiteral("no"), r.reusable ? QStringLiteral("yes") : QStringLiteral("no"));
            const QString treeProvenance = research->deviceTreeArtifacts.value(ii);
            addStructural(QStringLiteral("device-tree-%1").arg(ii),
                          trComp("Device tree blob: %1").arg(dt.compatible.isEmpty() ? trComp("tree %1").arg(ii + 1) : dt.compatible.front().left(160)),
                          QString(), QStringLiteral("firmware_framework"),
                          dt.truncated ? QStringLiteral("probable_identification") : QStringLiteral("confirmed_present"),
                          dt.truncated ? QStringLiteral("probable") : QStringLiteral("confirmed"),
                          dtDetails, QStringLiteral("/"), dt.sourceOffset,
                          trComp("Flattened device tree static declarations (artifact %1); topology/memory/interrupt/clock interpretation is declarative, not runtime proof")
                              .arg(treeProvenance.left(120))
                              .left(400),
                          QStringLiteral("device_tree"));
        }
        // Architecture-aware executable groups: one structural record per observed format/arch/(ABI) group.
        QHash<QString, QVector<const ExecutableResearchRecord *>> exeGroups;
        for (const ExecutableResearchRecord &ex : research->executables) {
            const QString key = ex.info.formatKey + QLatin1Char('|') + ex.archKey + QLatin1Char('|') + ex.abiLabel + QLatin1Char('|') + QString::number(ex.info.bits);
            exeGroups[key].append(&ex);
        }
        QStringList groupKeys = exeGroups.keys();
        groupKeys.sort();
        for (const QString &key : groupKeys) {
            const auto &records = exeGroups.value(key);
            if (records.isEmpty())
                continue;
            const ExecutableResearchRecord &first = *records.front();
            QStringList details;
            QStringList extraPaths;
            const int show = std::min<int>(static_cast<int>(records.size()), 8);
            for (int i = 0; i < show; ++i) {
                const ExecutableResearchRecord &ex = *records.at(i);
                details << trComp("Executable metadata: path=%1; format=%2; arch=%3 (%4); bits=%5; endianness=%6; entry=0x%7; abi=%8; compiler=%9; buildId=%10; sha256=%11; segments=%12; sections=%13; imports=%14; exports=%15; Ghidra hint=%16/%17")
                               .arg(ex.path.left(240), ex.info.format, ex.info.arch, ex.archKey)
                               .arg(ex.info.bits)
                               .arg(ex.info.endianness, QStringLiteral("%1").arg(ex.info.entryPoint, 0, 16), ex.abiLabel, ex.compilerComment.left(160), ex.buildId.left(120), ex.sha256)
                               .arg(ex.info.segments.size())
                               .arg(ex.info.sections.size())
                               .arg(ex.info.imports.size())
                               .arg(ex.info.exports.size())
                               .arg(ex.ghidraLanguageHint, ex.ghidraCompilerHint);
                extraPaths << ex.path;
            }
            if (records.size() > show)
                details << trComp("%1 additional executable record(s) in this architecture group were not listed in evidence details.").arg(records.size() - show);
            const bool confirmed = first.architectureConfirmed && records.front()->info.valid;
            const QByteArray keyBytes = key.toUtf8();
            addStructural(QStringLiteral("executable-group-%1").arg(sha1Hex(Bytes(reinterpret_cast<const uint8_t *>(keyBytes.constData()), static_cast<size_t>(keyBytes.size()))).left(16)),
                          trComp("Executable metadata group: %1 %2 (%3-bit)").arg(first.info.format, first.info.arch).arg(first.info.bits),
                          QString(), QStringLiteral("executable"),
                          confirmed ? QStringLiteral("confirmed_present") : QStringLiteral("probable_identification"),
                          confirmed ? QStringLiteral("confirmed") : QStringLiteral("probable"),
                          details, first.path, 0,
                          trComp("Static executable header/section metadata only; never executed or loaded; architecture/ABI/Ghidra hints are advisory").left(400),
                          QStringLiteral("executable_architecture"), extraPaths);
        }
        if (researchStructuralCount > 0) {
            result.summary += trComp("; %1 new-format structural component record(s) and %2 research evidence text record(s) were integrated with provenance (static metadata only)")
                                  .arg(researchStructuralCount)
                                  .arg(researchEvidenceCount);
        }
    }
    int processed = 0;
    try {
        for (const RefEntry &entry : entries) {
            token.throwIfCancelled();
            if (result.components.size() >= maxComp) {
                result.warnings.append(trComp("Component inventory capped at %1 findings.").arg(maxComp));
                break;
            }
            if (++processed > 512)
                break;
            ComponentFinding finding;
            finding.id = entry.id;
            finding.name = entry.name;
            finding.vendor = entry.vendor;
            finding.componentType = entry.componentType;
            finding.source = entry.source;
            bool symbolConfirmed = false;
            bool packageConfirmed = false;
            QStringList explicitVersions;
            auto addEvidence = [&](const QString &kind, const QString &detail, const QString &provenance,
                                   const QString &pattern, int nodeIndex, const QString &path, const QString &confidence,
                                   const QString &idSuffix) {
                if (finding.evidenceDetails.size() >= maxEv)
                    return;
                ComponentEvidence ev;
                ev.kind = kind;
                ev.detail = detail.left(600);
                ev.offset = 0;
                ev.provenance = provenance.left(400);
                ev.matchedPattern = pattern;
                ev.nodeIndex = nodeIndex;
                ev.path = path.left(1024);
                ev.confidence = confidence;
                ev.evidenceId = QStringLiteral("embedded:%1:%2:%3").arg(nodeIndex >= 0 ? QString::number(nodeIndex) : QStringLiteral("n")).arg(kind).arg(idSuffix.left(80));
                finding.evidenceDetails.append(ev);
                finding.evidence.append(detail.left(400));
                if (!finding.evidenceIds.contains(ev.evidenceId))
                    finding.evidenceIds.append(ev.evidenceId);
                if (!path.isEmpty() && !finding.sourcePaths.contains(path.left(1024)))
                    finding.sourcePaths.append(path.left(1024));
            };
            // File/ELF evidence.
            for (const ExecRef &er : exeRefs) {
                const EmbeddedExecutable &e = *er.exe;
                if (!e.path.isEmpty()) {
                    for (const QString &pattern : entry.patterns) {
                        if (e.path.contains(pattern, Qt::CaseInsensitive) || e.soname.contains(pattern, Qt::CaseInsensitive)) {
                            addEvidence(QStringLiteral("embedded_file_path"),
                                        trComp("Embedded %1 path '%2' (soname '%3') matches pattern '%4'")
                                            .arg(er.kind, e.path.left(240), e.soname.left(120), pattern),
                                        trComp("Embedded ELF metadata node %1").arg(e.nodeIndex), pattern, e.nodeIndex,
                                        e.path, QStringLiteral("probable"), QStringLiteral("path"));
                            break;
                        }
                    }
                }
                for (const QString &needed : e.needed) {
                    for (const QString &pattern : entry.patterns) {
                        if (needed.contains(pattern, Qt::CaseInsensitive)) {
                            addEvidence(QStringLiteral("embedded_elf_needed"),
                                        trComp("ELF '%1' DT_NEEDED library '%2' matches pattern '%3'")
                                            .arg(e.path.left(200), needed.left(160), pattern),
                                        trComp("Embedded ELF metadata node %1").arg(e.nodeIndex), pattern, e.nodeIndex,
                                        e.path, QStringLiteral("probable"), QStringLiteral("needed"));
                            break;
                        }
                    }
                }
                for (const QString &sym : e.importedSymbols) {
                    for (const QString &marker : entry.symbolMarkers) {
                        if (sym == marker || sym.startsWith(marker)) {
                            symbolConfirmed = true;
                            addEvidence(QStringLiteral("embedded_elf_import"),
                                        trComp("ELF '%1' imports symbol '%2' matching marker '%3'")
                                            .arg(e.path.left(200), sym.left(160), marker),
                                        trComp("Embedded ELF metadata node %1").arg(e.nodeIndex), marker, e.nodeIndex,
                                        e.path, QStringLiteral("confirmed"), QStringLiteral("import"));
                            break;
                        }
                    }
                    if (symbolConfirmed && finding.evidenceDetails.size() >= maxEv)
                        break;
                }
                for (const QString &sym : e.exportedSymbols) {
                    for (const QString &marker : entry.symbolMarkers) {
                        if (sym == marker || sym.startsWith(marker)) {
                            symbolConfirmed = true;
                            addEvidence(QStringLiteral("embedded_elf_export"),
                                        trComp("ELF '%1' exports symbol '%2' matching marker '%3'")
                                            .arg(e.path.left(200), sym.left(160), marker),
                                        trComp("Embedded ELF metadata node %1").arg(e.nodeIndex), marker, e.nodeIndex,
                                        e.path, QStringLiteral("confirmed"), QStringLiteral("export"));
                            break;
                        }
                    }
                    if (symbolConfirmed && finding.evidenceDetails.size() >= maxEv)
                        break;
                }
                if (!e.compilerComment.isEmpty()) {
                    for (const QString &pattern : entry.patterns) {
                        if (e.compilerComment.contains(pattern, Qt::CaseInsensitive)) {
                            addEvidence(QStringLiteral("embedded_elf_metadata"),
                                        trComp("ELF '%1' compiler metadata contains '%2' matching pattern '%3'")
                                            .arg(e.path.left(200), e.compilerComment.left(160), pattern),
                                        trComp("Embedded ELF metadata node %1").arg(e.nodeIndex), pattern, e.nodeIndex,
                                        e.path, QStringLiteral("probable"), QStringLiteral("comment"));
                            break;
                        }
                    }
                }
            }
            // Explicit package manifests: strongest explicit version source, plus conflict detection.
            // Only a package whose own name identifies this component is used as a version source;
            // consumer packages such as "lighttpd-mod-openssl" or "openvpn-openssl" do not establish
            // the OpenSSL component version and are ignored here.
            const QString idLower = entry.id.toLower();
            auto packageMatchesComponent = [&](const QString &packageName, QString &matchedPattern) -> bool {
                const QString n = packageName.trimmed().toLower();
                if (n.isEmpty())
                    return false;
                if (n == idLower || n.startsWith(idLower + QLatin1Char('-')) || n.startsWith(idLower + QLatin1Char('_')) ||
                    n == QStringLiteral("lib%1").arg(idLower) || n.startsWith(QStringLiteral("lib%1-").arg(idLower))) {
                    matchedPattern = entry.id;
                    return true;
                }
                for (const QString &pattern : entry.patterns) {
                    const QString p = pattern.trimmed().toLower();
                    if (p.isEmpty() || p.contains(QLatin1Char('/')) || p.contains(QLatin1Char('.')) || p.contains(QLatin1Char(' ')))
                        continue; // prose/file patterns are not package-name identifiers
                    if (n == p || n.startsWith(p + QLatin1Char('-')) || n == QStringLiteral("lib%1").arg(p) ||
                        n.startsWith(QStringLiteral("lib%1-").arg(p))) {
                        matchedPattern = pattern;
                        return true;
                    }
                }
                return false;
            };
            for (const EmbeddedPackageRecord &p : analysis.packages) {
                if (p.manager.compare(QStringLiteral("os-release"), Qt::CaseInsensitive) == 0 || p.name.isEmpty())
                    continue;
                QString matchedPattern;
                if (!packageMatchesComponent(p.name, matchedPattern))
                    continue;
                packageConfirmed = true;
                addEvidence(QStringLiteral("embedded_package"),
                            trComp("Package manifest '%1' (%2) records package '%3' version '%4' architecture '%5' status '%6'")
                                .arg(p.sourcePath.left(200), p.manager, p.name.left(160), p.version.left(80),
                                     p.architecture.left(64), p.status.left(120)),
                            trComp("Embedded package manifest node %1").arg(p.nodeIndex), matchedPattern, p.nodeIndex,
                            p.sourcePath, QStringLiteral("confirmed"), QStringLiteral("package"));
                const QString v = safeVersion(p.version);
                if (!v.isEmpty() && !explicitVersions.contains(v))
                    explicitVersions.append(v);
            }
            // Text/config evidence (reference-only unless corroborated).
            for (const EmbeddedTextEvidence &te : textEvidence) {
                for (const QString &pattern : entry.patterns) {
                    const int pos = te.text.indexOf(pattern, 0, Qt::CaseInsensitive);
                    if (pos < 0)
                        continue;
                    const QString line = te.text.mid(std::max<qsizetype>(0, te.text.lastIndexOf(QLatin1Char('\n'), pos) + 1),
                                                     220)
                                             .section(QLatin1Char('\n'), 0, 0)
                                             .trimmed();
                    addEvidence(QStringLiteral("embedded_config_text"),
                                trComp("Static text in '%1' matches pattern '%2': %3").arg(te.path.left(200), pattern, line.left(220)),
                                te.provenance, pattern, te.nodeIndex, te.path, QStringLiteral("probable"),
                                QStringLiteral("text"));
                    break;
                }
                if (finding.evidenceDetails.size() >= maxEv)
                    break;
            }
            if (finding.evidenceDetails.isEmpty())
                continue;
            if (entry.referenceOnly) {
                finding.identificationState = QStringLiteral("referenced_only");
                finding.confidence = QStringLiteral("reference_only");
                finding.componentType = QStringLiteral("reference");
            } else if (symbolConfirmed || packageConfirmed) {
                finding.identificationState = QStringLiteral("confirmed_present");
                finding.confidence = QStringLiteral("confirmed");
            } else {
                finding.identificationState = QStringLiteral("probable_identification");
                finding.confidence = QStringLiteral("probable");
            }
            // Version: explicit manifest versions only. Conflicting explicit versions are preserved as
            // a conflict marker and no single version is fabricated.
            explicitVersions.removeDuplicates();
            if (explicitVersions.size() == 1) {
                finding.version = explicitVersions.front();
                finding.versionConfidence = packageConfirmed ? QStringLiteral("confirmed") : QStringLiteral("probable");
            } else if (explicitVersions.size() > 1) {
                finding.conflictDetected = true;
                finding.versionConfidence = QStringLiteral("conflicting");
                finding.conflicts.append(trComp("Conflicting explicit package versions observed for '%1': %2; no single version was inferred.")
                                             .arg(finding.name.left(160), explicitVersions.join(QStringLiteral(", ")).left(240)));
                ++result.unknownVersionCount;
            } else {
                finding.versionConfidence = QStringLiteral("unknown");
                ++result.unknownVersionCount;
            }
            // Additional conflict: different executable formats/architectures asserting same component.
            QStringList archs;
            for (const ExecRef &er : exeRefs) {
                for (const QString &pattern : entry.patterns) {
                    if (er.exe->path.contains(pattern, Qt::CaseInsensitive) || er.exe->soname.contains(pattern, Qt::CaseInsensitive)) {
                        const QString a = er.exe->format + QLatin1Char('/') + er.exe->arch;
                        if (!a.isEmpty() && !archs.contains(a))
                            archs.append(a);
                        break;
                    }
                }
            }
            if (archs.size() > 1) {
                finding.conflictDetected = true;
                finding.conflicts.append(trComp("Component evidence appears across multiple executable formats/architectures: %1.").arg(archs.join(QStringLiteral(", ")).left(200)));
            }
            finding.provenanceSummary = trComp("%1 evidence item(s) from %2 source path(s); identificationState=%3; versionConfidence=%4")
                                            .arg(finding.evidenceDetails.size())
                                            .arg(finding.sourcePaths.size())
                                            .arg(finding.identificationState, finding.versionConfidence);
            if (finding.identificationState == QStringLiteral("confirmed_present"))
                ++result.confirmedCount;
            else if (finding.identificationState == QStringLiteral("probable_identification"))
                ++result.probableCount;
            else if (finding.identificationState == QStringLiteral("referenced_only"))
                ++result.referencedCount;
            result.components.push_back(std::move(finding));
            if (progress)
                progress(static_cast<uint64_t>(processed), static_cast<uint64_t>(std::max<int>(1, entries.size())));
        }
        // Re-run unknown notice collection with a proper local finding builder.
        int unknownOrdinal = 0;
        QSet<QString> seenUnknown2;
        for (const EmbeddedTextEvidence &te : textEvidence) {
            if (unknownOrdinal >= 16 || result.components.size() >= maxComp)
                break;
            for (const QString &raw : te.text.split(QLatin1Char('\n'))) {
                const QString line = raw.trimmed();
                if (unknownOrdinal >= 16 || result.components.size() >= maxComp)
                    break;
                if (line.size() < 8 || line.size() > 300)
                    continue;
                const bool notice = line.contains(QStringLiteral("Copyright"), Qt::CaseInsensitive) ||
                                    line.contains(QStringLiteral("SPDX-License-Identifier")) ||
                                    line.contains(QStringLiteral("Licensed under"), Qt::CaseInsensitive);
                if (!notice || seenUnknown2.contains(line))
                    continue;
                seenUnknown2.insert(line);
                ComponentFinding f;
                f.id = QStringLiteral("embedded-unknown-notice-%1").arg(++unknownOrdinal);
                f.name = trComp("Unidentified copyright/license notice (embedded text)");
                f.componentType = QStringLiteral("unknown");
                f.identificationState = QStringLiteral("unknown");
                f.confidence = QStringLiteral("heuristic");
                f.versionConfidence = QStringLiteral("unknown");
                f.source = QStringLiteral("heuristic-unmatched");
                ComponentEvidence ev;
                ev.kind = QStringLiteral("embedded_config_text");
                ev.detail = trComp("Static text notice in '%1': %2").arg(te.path.left(200), line.left(240));
                ev.provenance = te.provenance;
                ev.nodeIndex = te.nodeIndex;
                ev.path = te.path;
                ev.confidence = QStringLiteral("heuristic");
                ev.evidenceId = QStringLiteral("embedded:%1:notice:%2").arg(te.nodeIndex).arg(unknownOrdinal);
                f.evidenceDetails.append(ev);
                f.evidence.append(ev.detail);
                f.evidenceIds.append(ev.evidenceId);
                f.sourcePaths.append(te.path);
                f.observedLicenseNotices.append(line.left(300));
                ++result.unknownCount;
                ++result.unknownVersionCount;
                result.components.push_back(std::move(f));
            }
        }
        result.ok = true;
        return result;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        result.ok = false;
        result.error = trComp("Embedded component analysis failed: %1").arg(QString::fromUtf8(e.what()));
        return result;
    }
}

ComponentInventoryDiff compareComponentInventories(const ComponentInventoryResult &oldInventory,
                                                   const ComponentInventoryResult &newInventory,
                                                   const CancellationToken &token)
{
    ComponentInventoryDiff diff;
    if (!oldInventory.ok || !newInventory.ok) {
        diff.error = trComp("Both component inventories must be available for comparison.");
        return diff;
    }
    try {
        QHash<QString, const ComponentFinding *> oldById, newById;
        for (const auto &c : oldInventory.components)
            oldById.insert(c.id, &c);
        for (const auto &c : newInventory.components)
            newById.insert(c.id, &c);
        QSet<QString> ids;
        for (auto it = oldById.cbegin(); it != oldById.cend(); ++it)
            ids.insert(it.key());
        for (auto it = newById.cbegin(); it != newById.cend(); ++it)
            ids.insert(it.key());
        QStringList sorted(ids.cbegin(), ids.cend());
        sorted.sort();
        for (const QString &id : sorted) {
            token.throwIfCancelled();
            const ComponentFinding *o = oldById.value(id, nullptr);
            const ComponentFinding *n = newById.value(id, nullptr);
            ComponentVersionDelta d;
            d.componentId = id;
            d.name = (n ? n->name : o->name).left(200);
            if (!o) {
                d.change = QStringLiteral("added");
                d.newVersion = n->version;
                d.newIdentificationState = n->identificationState;
                d.newConfidence = n->confidence;
                ++diff.added;
            } else if (!n) {
                d.change = QStringLiteral("removed");
                d.oldVersion = o->version;
                d.oldIdentificationState = o->identificationState;
                d.oldConfidence = o->confidence;
                ++diff.removed;
            } else {
                d.oldVersion = o->version;
                d.newVersion = n->version;
                d.oldIdentificationState = o->identificationState;
                d.newIdentificationState = n->identificationState;
                d.oldConfidence = o->confidence;
                d.newConfidence = n->confidence;
                const bool versionChanged = o->version != n->version;
                const bool stateChanged = o->identificationState != n->identificationState || o->confidence != n->confidence;
                const bool advisoryChanged = o->advisoryIds != n->advisoryIds;
                const bool conflict = n->conflictDetected != o->conflictDetected || n->versionConfidence == QStringLiteral("conflicting");
                if (conflict) {
                    ++diff.conflictCount;
                    d.details += n->conflicts;
                }
                if (versionChanged) {
                    ++diff.versionChanged;
                    d.details.append(trComp("Version changed from '%1' to '%2'.").arg(o->version, n->version));
                }
                if (stateChanged) {
                    ++diff.identificationChanged;
                    d.details.append(trComp("Identification state/confidence changed from %1/%2 to %3/%4.")
                                         .arg(o->identificationState, o->confidence, n->identificationState, n->confidence));
                }
                if (advisoryChanged) {
                    ++diff.advisoryChanged;
                    d.details.append(trComp("Offline advisory indicator set changed."));
                }
                if (conflict) {
                    d.change = QStringLiteral("conflict");
                } else if (versionChanged) {
                    d.change = QStringLiteral("version_changed");
                } else if (advisoryChanged) {
                    d.change = QStringLiteral("advisory_changed");
                } else if (stateChanged) {
                    d.change = QStringLiteral("identification_changed");
                } else {
                    d.change = QStringLiteral("unchanged");
                    ++diff.unchanged;
                }
                if (d.change == QStringLiteral("unchanged") && o->evidenceDetails.size() != n->evidenceDetails.size())
                    d.details.append(trComp("Evidence item count changed from %1 to %2.").arg(o->evidenceDetails.size()).arg(n->evidenceDetails.size()));
            }
            diff.entries.append(std::move(d));
        }
        diff.ok = true;
        diff.oldSummary = oldInventory.summary;
        diff.newSummary = newInventory.summary;
        diff.summary = trComp("Component inventory comparison: %1 added, %2 removed, %3 version changed, %4 identification state changed, %5 advisory indicator changed, %6 conflict(s), %7 unchanged. Differences are observed metadata changes only and do not assert vulnerability introduction or removal.")
                           .arg(diff.added)
                           .arg(diff.removed)
                           .arg(diff.versionChanged)
                           .arg(diff.identificationChanged)
                           .arg(diff.advisoryChanged)
                           .arg(diff.conflictCount)
                           .arg(diff.unchanged);
        return diff;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        diff.ok = false;
        diff.error = trComp("Component inventory comparison failed: %1").arg(QString::fromUtf8(e.what()));
        return diff;
    }
}

QJsonObject componentInventoryDiffToJson(const ComponentInventoryDiff &diff)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.component-inventory-diff.v1"));
    o.insert(QStringLiteral("ok"), diff.ok);
    o.insert(QStringLiteral("error"), diff.error);
    o.insert(QStringLiteral("summary"), diff.summary);
    o.insert(QStringLiteral("oldSummary"), diff.oldSummary);
    o.insert(QStringLiteral("newSummary"), diff.newSummary);
    o.insert(QStringLiteral("added"), diff.added);
    o.insert(QStringLiteral("removed"), diff.removed);
    o.insert(QStringLiteral("versionChanged"), diff.versionChanged);
    o.insert(QStringLiteral("identificationChanged"), diff.identificationChanged);
    o.insert(QStringLiteral("advisoryChanged"), diff.advisoryChanged);
    o.insert(QStringLiteral("conflictCount"), diff.conflictCount);
    o.insert(QStringLiteral("unchanged"), diff.unchanged);
    QJsonArray entries;
    for (const ComponentVersionDelta &d : diff.entries) {
        QJsonObject eo;
        eo.insert(QStringLiteral("componentId"), d.componentId);
        eo.insert(QStringLiteral("name"), d.name);
        eo.insert(QStringLiteral("change"), d.change);
        eo.insert(QStringLiteral("oldVersion"), d.oldVersion);
        eo.insert(QStringLiteral("newVersion"), d.newVersion);
        eo.insert(QStringLiteral("oldIdentificationState"), d.oldIdentificationState);
        eo.insert(QStringLiteral("newIdentificationState"), d.newIdentificationState);
        eo.insert(QStringLiteral("oldConfidence"), d.oldConfidence);
        eo.insert(QStringLiteral("newConfidence"), d.newConfidence);
        eo.insert(QStringLiteral("details"), QJsonArray::fromStringList(d.details));
        entries.append(eo);
    }
    o.insert(QStringLiteral("entries"), entries);
    return o;
}

QJsonObject componentInventoryToJson(const ComponentInventoryResult &result, const QString &imageName, const QString &imageSha256)
{
    QJsonObject root = componentInventorySummaryJson(result);
    root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.component-inventory.v1"));
    root.insert(QStringLiteral("imageName"), imageName);
    root.insert(QStringLiteral("imageSha256"), imageSha256);
    QJsonArray comps;
    for (const ComponentFinding &c : result.components) {
        QJsonObject o;
        o.insert(QStringLiteral("id"), c.id);
        o.insert(QStringLiteral("name"), c.name);
        o.insert(QStringLiteral("vendor"), c.vendor);
        o.insert(QStringLiteral("componentType"), c.componentType);
        o.insert(QStringLiteral("version"), c.version);
        o.insert(QStringLiteral("versionConfidence"), c.versionConfidence);
        o.insert(QStringLiteral("identificationState"), c.identificationState);
        o.insert(QStringLiteral("confidence"), c.confidence);
        o.insert(QStringLiteral("source"), c.source);
        o.insert(QStringLiteral("evidence"), QJsonArray::fromStringList(c.evidence));
        o.insert(QStringLiteral("observedLicenseNotices"), QJsonArray::fromStringList(c.observedLicenseNotices));
        o.insert(QStringLiteral("advisoryIds"), QJsonArray::fromStringList(c.advisoryIds));
        if (!c.evidenceIds.isEmpty())
            o.insert(QStringLiteral("evidenceIds"), QJsonArray::fromStringList(c.evidenceIds));
        if (!c.sourcePaths.isEmpty())
            o.insert(QStringLiteral("sourcePaths"), QJsonArray::fromStringList(c.sourcePaths));
        if (!c.conflicts.isEmpty())
            o.insert(QStringLiteral("conflicts"), QJsonArray::fromStringList(c.conflicts));
        if (!c.provenanceSummary.isEmpty())
            o.insert(QStringLiteral("provenanceSummary"), c.provenanceSummary);
        o.insert(QStringLiteral("conflictDetected"), c.conflictDetected);
        QJsonArray ev;
        for (const ComponentEvidence &e : c.evidenceDetails) {
            QJsonObject eo;
            eo.insert(QStringLiteral("kind"), e.kind);
            eo.insert(QStringLiteral("detail"), e.detail);
            eo.insert(QStringLiteral("offset"), formatOffset(e.offset));
            eo.insert(QStringLiteral("provenance"), e.provenance);
            eo.insert(QStringLiteral("matchedPattern"), e.matchedPattern);
            if (!e.evidenceId.isEmpty())
                eo.insert(QStringLiteral("evidenceId"), e.evidenceId);
            if (e.nodeIndex >= 0)
                eo.insert(QStringLiteral("nodeIndex"), e.nodeIndex);
            if (!e.path.isEmpty())
                eo.insert(QStringLiteral("path"), e.path);
            if (!e.confidence.isEmpty())
                eo.insert(QStringLiteral("confidence"), e.confidence);
            ev.append(eo);
        }
        o.insert(QStringLiteral("evidenceDetails"), ev);
        comps.append(o);
    }
    root.insert(QStringLiteral("components"), comps);
    QJsonArray advs;
    for (const AdvisoryMatch &a : result.advisories) {
        QJsonObject o;
        o.insert(QStringLiteral("advisoryId"), a.advisoryId);
        o.insert(QStringLiteral("componentId"), a.componentId);
        o.insert(QStringLiteral("componentName"), a.componentName);
        o.insert(QStringLiteral("matchedVersion"), a.matchedVersion);
        o.insert(QStringLiteral("matchState"), a.matchState);
        o.insert(QStringLiteral("summary"), a.summary);
        o.insert(QStringLiteral("source"), a.source);
        o.insert(QStringLiteral("applicabilityNote"), a.applicabilityNote);
        advs.append(o);
    }
    root.insert(QStringLiteral("advisories"), advs);
    root.insert(QStringLiteral("limitations"), trComp("Component identity/version evidence may be stale, duplicated or unused; string-only matches are probable, not proof of active use. Advisory version matches do not confirm vulnerability applicability. License notices are observed text only and are not legal conclusions."));
    return root;
}

QByteArray exportSpdxSbom(const ComponentInventoryResult &result, const QString &imageName, const QString &imageSha256,
                          const SbomOptions &options)
{
    const QString sha = imageSha256.trimmed().toLower();
    QJsonObject root;
    root.insert(QStringLiteral("spdxVersion"), QStringLiteral("SPDX-2.3"));
    root.insert(QStringLiteral("dataLicense"), QStringLiteral("CC0-1.0"));
    root.insert(QStringLiteral("SPDXID"), QStringLiteral("SPDXRef-DOCUMENT"));
    root.insert(QStringLiteral("name"), QStringLiteral("FirmwareScope SBOM: %1").arg(imageName.left(120)));
    root.insert(QStringLiteral("documentNamespace"), QStringLiteral("https://firmwarescope.local/spdx/%1").arg(sha.size() == 64 ? sha : QStringLiteral("unknown")));
    root.insert(QStringLiteral("creationInfo"), QJsonObject{{QStringLiteral("created"), sbomTimestamp(options)},
                                                            {QStringLiteral("creators"), QJsonArray{QStringLiteral("Tool: FirmwareScope %1").arg(options.toolVersion)}}});
    QJsonObject imagePkg;
    imagePkg.insert(QStringLiteral("SPDXID"), QStringLiteral("SPDXRef-FirmwareImage"));
    imagePkg.insert(QStringLiteral("name"), imageName.left(200));
    imagePkg.insert(QStringLiteral("downloadLocation"), QStringLiteral("NOASSERTION"));
    imagePkg.insert(QStringLiteral("filesAnalyzed"), false);
    imagePkg.insert(QStringLiteral("licenseConcluded"), QStringLiteral("NOASSERTION"));
    imagePkg.insert(QStringLiteral("licenseDeclared"), QStringLiteral("NOASSERTION"));
    imagePkg.insert(QStringLiteral("copyrightText"), QStringLiteral("NOASSERTION"));
    imagePkg.insert(QStringLiteral("comment"), result.summary.left(1024));
    if (sha.size() == 64 && sha.contains(QRegularExpression(QStringLiteral("^[0-9a-f]{64}$")))) {
        imagePkg.insert(QStringLiteral("checksums"), QJsonArray{QJsonObject{{QStringLiteral("algorithm"), QStringLiteral("SHA256")},
                                                                            {QStringLiteral("checksumValue"), sha}}});
    }
    QJsonArray packages{imagePkg};
    QJsonArray relationships;
    relationships.append(QJsonObject{{QStringLiteral("spdxElementId"), QStringLiteral("SPDXRef-DOCUMENT")},
                                     {QStringLiteral("relationshipType"), QStringLiteral("DESCRIBES")},
                                     {QStringLiteral("relatedSpdxElement"), QStringLiteral("SPDXRef-FirmwareImage")}});
    QSet<QString> usedIds{QStringLiteral("SPDXRef-DOCUMENT"), QStringLiteral("SPDXRef-FirmwareImage")};
    for (const ComponentFinding &c : result.components) {
        if (!sbomComponentIncluded(c, options))
            continue;
        QString id = spdxIdFor(QStringLiteral("Component-%1").arg(c.id));
        if (usedIds.contains(id)) {
            int suffix = 2;
            while (usedIds.contains(id + QLatin1Char('-') + QString::number(suffix)))
                ++suffix;
            id += QLatin1Char('-') + QString::number(suffix);
        }
        usedIds.insert(id);
        QJsonObject p;
        p.insert(QStringLiteral("SPDXID"), id);
        p.insert(QStringLiteral("name"), c.name.left(200));
        if (!c.version.isEmpty())
            p.insert(QStringLiteral("versionInfo"), c.version.left(64));
        p.insert(QStringLiteral("downloadLocation"), QStringLiteral("NOASSERTION"));
        p.insert(QStringLiteral("filesAnalyzed"), false);
        p.insert(QStringLiteral("licenseConcluded"), QStringLiteral("NOASSERTION"));
        p.insert(QStringLiteral("licenseDeclared"), QStringLiteral("NOASSERTION"));
        p.insert(QStringLiteral("copyrightText"), QStringLiteral("NOASSERTION"));
        p.insert(QStringLiteral("comment"),
                 trComp("identificationState=%1; confidence=%2; versionConfidence=%3; componentType=%4; source=%5; evidence=%6; evidenceIds=%7; sourcePaths=%8; conflicts=%9; provenance=%10; observed license text (not a legal conclusion)=%11; advisories=%12")
                     .arg(c.identificationState, c.confidence, c.versionConfidence, c.componentType, c.source,
                          c.evidence.value(0).left(300), c.evidenceIds.join(QStringLiteral(", ")).left(240),
                          c.sourcePaths.join(QStringLiteral(", ")).left(240), c.conflicts.join(QStringLiteral(" | ")).left(240),
                          c.provenanceSummary.left(240), c.observedLicenseNotices.join(QStringLiteral(", ")).left(240),
                          c.advisoryIds.join(QStringLiteral(", ")).left(240)));
        packages.append(p);
        const bool confirmed = c.identificationState == QStringLiteral("confirmed_present");
        relationships.append(QJsonObject{{QStringLiteral("spdxElementId"), QStringLiteral("SPDXRef-FirmwareImage")},
                                         {QStringLiteral("relationshipType"), confirmed ? QStringLiteral("CONTAINS") : QStringLiteral("OTHER")},
                                         {QStringLiteral("relatedSpdxElement"), id},
                                         {QStringLiteral("comment"), trComp("%1 component evidence (%2)").arg(c.identificationState, c.confidence).left(240)}});
    }
    root.insert(QStringLiteral("packages"), packages);
    root.insert(QStringLiteral("relationships"), relationships);
    root.insert(QStringLiteral("comment"), trComp("Generated offline by FirmwareScope from firmware evidence and local reference databases. No license or vulnerability determination is asserted; no network lookup occurred."));
    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

QByteArray exportCycloneDxSbom(const ComponentInventoryResult &result, const QString &imageName, const QString &imageSha256,
                               const SbomOptions &options)
{
    const QString sha = imageSha256.trimmed().toLower();
    QJsonObject root;
    root.insert(QStringLiteral("bomFormat"), QStringLiteral("CycloneDX"));
    root.insert(QStringLiteral("specVersion"), QStringLiteral("1.5"));
    root.insert(QStringLiteral("version"), 1);
    QJsonObject meta;
    meta.insert(QStringLiteral("timestamp"), sbomTimestamp(options));
    meta.insert(QStringLiteral("tools"), QJsonArray{QJsonObject{{QStringLiteral("vendor"), QStringLiteral("FirmwareScope")},
                                                                {QStringLiteral("name"), QStringLiteral("FirmwareScope")},
                                                                {QStringLiteral("version"), options.toolVersion}}});
    QJsonObject rootComp;
    rootComp.insert(QStringLiteral("type"), QStringLiteral("firmware"));
    rootComp.insert(QStringLiteral("bom-ref"), QStringLiteral("firmware-image"));
    rootComp.insert(QStringLiteral("name"), imageName.left(200));
    if (sha.size() == 64 && sha.contains(QRegularExpression(QStringLiteral("^[0-9a-f]{64}$")))) {
        rootComp.insert(QStringLiteral("hashes"), QJsonArray{QJsonObject{{QStringLiteral("alg"), QStringLiteral("SHA-256")},
                                                                         {QStringLiteral("content"), sha}}});
    }
    rootComp.insert(QStringLiteral("properties"), QJsonArray{QJsonObject{{QStringLiteral("name"), QStringLiteral("firmwarescope:inventorySummary")},
                                                                         {QStringLiteral("value"), result.summary.left(1024)}}});
    meta.insert(QStringLiteral("component"), rootComp);
    root.insert(QStringLiteral("metadata"), meta);
    QJsonArray comps;
    QJsonArray depends;
    for (const ComponentFinding &c : result.components) {
        if (!sbomComponentIncluded(c, options))
            continue;
        QJsonObject o;
        o.insert(QStringLiteral("type"), cycloneType(c.componentType));
        const QString ref = QStringLiteral("component:%1").arg(c.id);
        o.insert(QStringLiteral("bom-ref"), ref);
        o.insert(QStringLiteral("name"), c.name.left(200));
        if (!c.version.isEmpty())
            o.insert(QStringLiteral("version"), c.version.left(64));
        if (!c.vendor.isEmpty())
            o.insert(QStringLiteral("supplier"), QJsonObject{{QStringLiteral("name"), c.vendor.left(160)}});
        o.insert(QStringLiteral("description"), trComp("FirmwareScope component identification state=%1; confidence=%2; versionConfidence=%3; source=%4")
                                                    .arg(c.identificationState, c.confidence, c.versionConfidence, c.source)
                                                    .left(512));
        QJsonArray props;
        auto prop = [&](const QString &name, const QString &value) {
            props.append(QJsonObject{{QStringLiteral("name"), QStringLiteral("firmwarescope:") + name},
                                     {QStringLiteral("value"), value.left(1024)}});
        };
        prop(QStringLiteral("identificationState"), c.identificationState);
        prop(QStringLiteral("confidence"), c.confidence);
        prop(QStringLiteral("versionConfidence"), c.versionConfidence);
        prop(QStringLiteral("componentType"), c.componentType);
        prop(QStringLiteral("source"), c.source);
        prop(QStringLiteral("evidence"), c.evidence.join(QStringLiteral(" | ")).left(1024));
        if (!c.evidenceIds.isEmpty())
            prop(QStringLiteral("evidenceIds"), c.evidenceIds.join(QStringLiteral(", ")).left(1024));
        if (!c.sourcePaths.isEmpty())
            prop(QStringLiteral("sourcePaths"), c.sourcePaths.join(QStringLiteral(", ")).left(1024));
        if (!c.conflicts.isEmpty())
            prop(QStringLiteral("conflicts"), c.conflicts.join(QStringLiteral(" | ")).left(1024));
        if (!c.provenanceSummary.isEmpty())
            prop(QStringLiteral("provenanceSummary"), c.provenanceSummary.left(1024));
        prop(QStringLiteral("conflictDetected"), c.conflictDetected ? QStringLiteral("true") : QStringLiteral("false"));
        if (!c.observedLicenseNotices.isEmpty())
            prop(QStringLiteral("observedLicenseNotices"), c.observedLicenseNotices.join(QStringLiteral(" | ")).left(512));
        if (!c.advisoryIds.isEmpty())
            prop(QStringLiteral("advisoryIds"), c.advisoryIds.join(QStringLiteral(", ")).left(512));
        o.insert(QStringLiteral("properties"), props);
        comps.append(o);
        depends.append(ref);
    }
    root.insert(QStringLiteral("components"), comps);
    root.insert(QStringLiteral("dependencies"), QJsonArray{QJsonObject{{QStringLiteral("ref"), QStringLiteral("firmware-image")},
                                                                       {QStringLiteral("dependsOn"), depends}}});
    root.insert(QStringLiteral("properties"), QJsonArray{QJsonObject{{QStringLiteral("name"), QStringLiteral("firmwarescope:referenceDbVersion")},
                                                                     {QStringLiteral("value"), result.referenceDbVersion}},
                                                         QJsonObject{{QStringLiteral("name"), QStringLiteral("firmwarescope:limitations")},
                                                                     {QStringLiteral("value"), trComp("Evidence-based inventory only; identification/version confidence and advisory matches are unverified against runtime use.")}}});
    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

bool validateSpdxSbom(const QByteArray &json, QString *error)
{
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &pe);
    auto fail = [&](const QString &msg) {
        if (error)
            *error = msg;
        return false;
    };
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return fail(QStringLiteral("SPDX document is not valid JSON object"));
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("spdxVersion")).toString() != QStringLiteral("SPDX-2.3"))
        return fail(QStringLiteral("SPDX spdxVersion must be SPDX-2.3"));
    if (root.value(QStringLiteral("SPDXID")).toString() != QStringLiteral("SPDXRef-DOCUMENT"))
        return fail(QStringLiteral("SPDX document SPDXID must be SPDXRef-DOCUMENT"));
    if (root.value(QStringLiteral("dataLicense")).toString().isEmpty() || root.value(QStringLiteral("name")).toString().isEmpty() ||
        root.value(QStringLiteral("documentNamespace")).toString().isEmpty())
        return fail(QStringLiteral("SPDX document requires dataLicense, name and documentNamespace"));
    const QJsonObject ci = root.value(QStringLiteral("creationInfo")).toObject();
    if (ci.value(QStringLiteral("created")).toString().isEmpty() || ci.value(QStringLiteral("creators")).toArray().isEmpty())
        return fail(QStringLiteral("SPDX creationInfo requires created and creators"));
    QSet<QString> ids{QStringLiteral("SPDXRef-DOCUMENT")};
    const QJsonArray packages = root.value(QStringLiteral("packages")).toArray();
    if (packages.isEmpty())
        return fail(QStringLiteral("SPDX document has no packages"));
    for (const QJsonValue &v : packages) {
        const QJsonObject p = v.toObject();
        const QString id = p.value(QStringLiteral("SPDXID")).toString();
        if (!id.startsWith(QStringLiteral("SPDXRef-")) || ids.contains(id) || p.value(QStringLiteral("name")).toString().isEmpty())
            return fail(QStringLiteral("SPDX package requires unique SPDXRef id and name"));
        ids.insert(id);
        if (p.value(QStringLiteral("downloadLocation")).toString().isEmpty() || !p.contains(QStringLiteral("filesAnalyzed")))
            return fail(QStringLiteral("SPDX package missing downloadLocation/filesAnalyzed"));
        for (const QJsonValue &cv : p.value(QStringLiteral("checksums")).toArray()) {
            const QJsonObject c = cv.toObject();
            if (c.value(QStringLiteral("algorithm")).toString().isEmpty() || c.value(QStringLiteral("checksumValue")).toString().isEmpty())
                return fail(QStringLiteral("SPDX checksum entry is incomplete"));
        }
    }
    for (const QJsonValue &v : root.value(QStringLiteral("relationships")).toArray()) {
        const QJsonObject r = v.toObject();
        if (!ids.contains(r.value(QStringLiteral("spdxElementId")).toString()) ||
            !ids.contains(r.value(QStringLiteral("relatedSpdxElement")).toString()) ||
            r.value(QStringLiteral("relationshipType")).toString().isEmpty())
            return fail(QStringLiteral("SPDX relationship references unknown SPDXID or lacks type"));
    }
    if (error)
        error->clear();
    return true;
}

bool validateCycloneDxSbom(const QByteArray &json, QString *error)
{
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &pe);
    auto fail = [&](const QString &msg) {
        if (error)
            *error = msg;
        return false;
    };
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return fail(QStringLiteral("CycloneDX document is not valid JSON object"));
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("bomFormat")).toString() != QStringLiteral("CycloneDX"))
        return fail(QStringLiteral("CycloneDX bomFormat is invalid"));
    if (root.value(QStringLiteral("specVersion")).toString() != QStringLiteral("1.5"))
        return fail(QStringLiteral("CycloneDX specVersion must be 1.5"));
    if (!root.contains(QStringLiteral("version")) || root.value(QStringLiteral("version")).toInt() <= 0)
        return fail(QStringLiteral("CycloneDX version must be a positive integer"));
    const QJsonObject meta = root.value(QStringLiteral("metadata")).toObject();
    if (meta.value(QStringLiteral("timestamp")).toString().isEmpty() || meta.value(QStringLiteral("component")).toObject().isEmpty())
        return fail(QStringLiteral("CycloneDX metadata requires timestamp and component"));
    const QJsonObject rootComp = meta.value(QStringLiteral("component")).toObject();
    if (rootComp.value(QStringLiteral("type")).toString() != QStringLiteral("firmware") ||
        rootComp.value(QStringLiteral("name")).toString().isEmpty() || rootComp.value(QStringLiteral("bom-ref")).toString().isEmpty())
        return fail(QStringLiteral("CycloneDX metadata.component requires type=firmware, name and bom-ref"));
    QSet<QString> refs{rootComp.value(QStringLiteral("bom-ref")).toString()};
    for (const QJsonValue &v : root.value(QStringLiteral("components")).toArray()) {
        const QJsonObject c = v.toObject();
        const QString ref = c.value(QStringLiteral("bom-ref")).toString();
        if (ref.isEmpty() || c.value(QStringLiteral("name")).toString().isEmpty() || refs.contains(ref))
            return fail(QStringLiteral("CycloneDX component requires unique bom-ref and name"));
        if (!allowedCycloneTypes().contains(c.value(QStringLiteral("type")).toString()))
            return fail(QStringLiteral("CycloneDX component type is not supported by the schema"));
        refs.insert(ref);
    }
    for (const QJsonValue &v : root.value(QStringLiteral("dependencies")).toArray()) {
        const QJsonObject d = v.toObject();
        const QString ref = d.value(QStringLiteral("ref")).toString();
        if (ref.isEmpty() || !refs.contains(ref))
            return fail(QStringLiteral("CycloneDX dependency references unknown bom-ref"));
        for (const QJsonValue &dv : d.value(QStringLiteral("dependsOn")).toArray()) {
            if (!refs.contains(dv.toString()))
                return fail(QStringLiteral("CycloneDX dependency target references unknown bom-ref"));
        }
    }
    if (error)
        error->clear();
    return true;
}

} // namespace fs
