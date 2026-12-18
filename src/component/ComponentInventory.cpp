#include "component/ComponentInventory.h"

#include "core/Hash.h"
#include "binary/Binary.h"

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
        QJsonArray ev;
        for (const ComponentEvidence &e : c.evidenceDetails) {
            QJsonObject eo;
            eo.insert(QStringLiteral("kind"), e.kind);
            eo.insert(QStringLiteral("detail"), e.detail);
            eo.insert(QStringLiteral("offset"), formatOffset(e.offset));
            eo.insert(QStringLiteral("provenance"), e.provenance);
            eo.insert(QStringLiteral("matchedPattern"), e.matchedPattern);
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
                 trComp("identificationState=%1; confidence=%2; versionConfidence=%3; componentType=%4; source=%5; evidence=%6; observed license text (not a legal conclusion)=%7; advisories=%8")
                     .arg(c.identificationState, c.confidence, c.versionConfidence, c.componentType, c.source,
                          c.evidence.value(0).left(400), c.observedLicenseNotices.join(QStringLiteral(", ")).left(240),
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
