#include "research/SourceProvenance.h"

#include "core/Version.h"

#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QMap>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>
#include <functional>

namespace fs {
namespace {

QString trProv(const char *text)
{
    return QCoreApplication::translate("SourceProvenance", text);
}

constexpr qsizetype kMaxReferenceFileBytes = 8 * 1024 * 1024;

bool validSha(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{64}$"));
    return re.match(s).hasMatch();
}

QStringList boundedStringArray(const QJsonValue &value, int maxItems, int maxLength, const QString &field, QStringList &warnings,
                               const QString &entryId)
{
    QStringList out;
    if (value.isUndefined() || value.isNull())
        return out;
    if (!value.isArray()) {
        warnings.append(trProv("Reference '%1' field '%2' is not an array and was ignored.").arg(entryId, field));
        return out;
    }
    for (const QJsonValue &v : value.toArray()) {
        if (out.size() >= maxItems) {
            warnings.append(trProv("Reference '%1' field '%2' exceeded %3 item bound; remaining entries ignored.").arg(entryId, field).arg(maxItems));
            break;
        }
        if (!v.isString())
            continue;
        const QString s = v.toString().trimmed().left(maxLength);
        if (!s.isEmpty() && !out.contains(s))
            out.append(s);
    }
    return out;
}

QString readBoundedRegularFile(const QString &path, qsizetype maxBytes, QByteArray &out, QString *error)
{
    const QFileInfo fi(path);
    if (path.trimmed().isEmpty())
        return trProv("Path is empty.");
    if (!fi.exists())
        return trProv("File does not exist: %1").arg(path);
    if (fi.isSymLink())
        return trProv("Symbolic links are not accepted: %1").arg(path);
    if (!fi.isFile())
        return trProv("Not a regular file: %1").arg(path);
    if (fi.size() < 0 || fi.size() > static_cast<qint64>(maxBytes))
        return trProv("File exceeds configured read bound (%1 bytes): %2").arg(maxBytes).arg(path);
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return trProv("Cannot open file read-only: %1").arg(path);
    out = f.read(maxBytes + 1);
    f.close();
    if (out.size() > maxBytes)
        return trProv("File exceeded configured read bound while reading: %1").arg(path);
    if (error)
        error->clear();
    return {};
}

QString shortSha(const QString &sha)
{
    return sha.left(16);
}

QString baseNameOf(const QString &path)
{
    const qsizetype slash = path.lastIndexOf(QLatin1Char('/'));
    return slash >= 0 ? path.mid(slash + 1) : path;
}

} // namespace

QString sourceAssociationKey(SourceAssociationClass cls)
{
    switch (cls) {
    case SourceAssociationClass::SourceExplicitlyIdentified: return QStringLiteral("source_explicitly_identified");
    case SourceAssociationClass::ExactReproducibleBinary: return QStringLiteral("exact_reproducible_binary");
    case SourceAssociationClass::StrongComponentIdentification: return QStringLiteral("strong_component_identification");
    case SourceAssociationClass::ProbableSourceAssociation: return QStringLiteral("probable_source_association");
    case SourceAssociationClass::ExternalReferenceOnly: return QStringLiteral("external_reference_only");
    case SourceAssociationClass::ConflictingEvidence: return QStringLiteral("conflicting_evidence");
    case SourceAssociationClass::InsufficientEvidence: return QStringLiteral("insufficient_evidence");
    }
    return QStringLiteral("insufficient_evidence");
}

QString sourceAssociationLabel(SourceAssociationClass cls)
{
    switch (cls) {
    case SourceAssociationClass::SourceExplicitlyIdentified: return trProv("Source explicitly identified by authoritative metadata");
    case SourceAssociationClass::ExactReproducibleBinary: return trProv("Exact reproducible binary match");
    case SourceAssociationClass::StrongComponentIdentification: return trProv("Strong component identification evidence");
    case SourceAssociationClass::ProbableSourceAssociation: return trProv("Probable source association");
    case SourceAssociationClass::ExternalReferenceOnly: return trProv("External reference only");
    case SourceAssociationClass::ConflictingEvidence: return trProv("Conflicting evidence");
    case SourceAssociationClass::InsufficientEvidence: return trProv("Insufficient evidence");
    }
    return trProv("Insufficient evidence");
}

SourceReferenceDatabase parseSourceReferencesJson(const QByteArray &bytes, QString *error)
{
    SourceReferenceDatabase db;
    auto fail = [&](const QString &message) {
        db.ok = false;
        db.error = message;
        if (error)
            *error = message;
        return db;
    };
    if (bytes.size() > kMaxReferenceFileBytes)
        return fail(trProv("Source reference metadata exceeds the 8 MiB bound."));
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError)
        return fail(trProv("Source reference JSON is malformed: %1").arg(pe.errorString()));
    if (!doc.isObject())
        return fail(trProv("Source reference JSON root must be an object."));
    const QJsonObject root = doc.object();
    const QString schema = root.value(QStringLiteral("schema")).toString();
    if (schema != db.schema)
        return fail(trProv("Unsupported source reference schema '%1' (expected '%2').").arg(schema.left(120), db.schema));
    db.sourceLabel = root.value(QStringLiteral("sourceLabel")).toString().trimmed().left(300);
    db.provenance = root.value(QStringLiteral("provenance")).toString().trimmed().left(600);
    if (!root.value(QStringLiteral("entries")).isArray() && !root.value(QStringLiteral("references")).isArray())
        return fail(trProv("Source reference JSON requires an 'entries' or 'references' array."));
    const QJsonArray arr = root.value(QStringLiteral("entries")).isArray() ? root.value(QStringLiteral("entries")).toArray()
                                                                           : root.value(QStringLiteral("references")).toArray();
    if (arr.size() > 2000)
        return fail(trProv("Source reference database exceeds the 2000-entry bound."));
    QSet<QString> ids;
    int index = 0;
    for (const QJsonValue &v : arr) {
        ++index;
        if (!v.isObject()) {
            db.warnings.append(trProv("Reference entry %1 is not an object and was ignored.").arg(index));
            continue;
        }
        const QJsonObject o = v.toObject();
        SourceReferenceEntry e;
        e.id = o.value(QStringLiteral("id")).toString().trimmed().left(120);
        if (e.id.isEmpty())
            e.id = QStringLiteral("reference-%1").arg(index);
        if (ids.contains(e.id))
            return fail(trProv("Duplicate source reference id '%1'.").arg(e.id));
        ids.insert(e.id);
        auto str = [&](const QString &key, int maxLen = 240) {
            return o.value(key).toString().trimmed().left(maxLen);
        };
        e.componentId = str(QStringLiteral("componentId"), 120);
        e.componentName = str(QStringLiteral("componentName"), 200);
        e.sourceProject = str(QStringLiteral("sourceProject"), 240);
        e.sourceVersion = str(QStringLiteral("sourceVersion"), 120);
        e.licenseMetadata = str(QStringLiteral("licenseMetadata"), 200);
        e.referenceUrlOrNote = str(QStringLiteral("referenceUrlOrNote"), 400);
        e.provenance = str(QStringLiteral("provenance"), 400);
        if (e.componentName.isEmpty() && e.componentId.isEmpty() && e.sourceProject.isEmpty()) {
            db.warnings.append(trProv("Reference '%1' has no component name, component id or source project and was ignored.").arg(e.id));
            continue;
        }
        e.copyrightNotices = boundedStringArray(o.value(QStringLiteral("copyrightNotices")), 16, 300, QStringLiteral("copyrightNotices"), db.warnings, e.id);
        e.versionStrings = boundedStringArray(o.value(QStringLiteral("versionStrings")), 16, 200, QStringLiteral("versionStrings"), db.warnings, e.id);
        e.buildIds = boundedStringArray(o.value(QStringLiteral("buildIds")), 8, 200, QStringLiteral("buildIds"), db.warnings, e.id);
        e.compilerMetadata = boundedStringArray(o.value(QStringLiteral("compilerMetadata")), 8, 200, QStringLiteral("compilerMetadata"), db.warnings, e.id);
        e.sourcePaths = boundedStringArray(o.value(QStringLiteral("sourcePaths")), 16, 300, QStringLiteral("sourcePaths"), db.warnings, e.id);
        e.exportedSymbols = boundedStringArray(o.value(QStringLiteral("exportedSymbols")), 128, 200, QStringLiteral("exportedSymbols"), db.warnings, e.id);
        e.importedSymbols = boundedStringArray(o.value(QStringLiteral("importedSymbols")), 128, 200, QStringLiteral("importedSymbols"), db.warnings, e.id);
        e.binarySha256 = boundedStringArray(o.value(QStringLiteral("binarySha256")), 32, 64, QStringLiteral("binarySha256"), db.warnings, e.id);
        for (QString &sha : e.binarySha256) {
            sha = sha.toLower();
            if (!validSha(sha))
                return fail(trProv("Reference '%1' contains an invalid binary SHA-256 value.").arg(e.id));
        }
        db.entries.append(e);
    }
    db.ok = true;
    if (error)
        error->clear();
    return db;
}

SourceReferenceDatabase loadSourceReferencesFile(const QString &path, QString *error)
{
    QByteArray bytes;
    QString err;
    const QString readErr = readBoundedRegularFile(path, kMaxReferenceFileBytes, bytes, &err);
    if (!readErr.isEmpty()) {
        SourceReferenceDatabase db;
        db.error = readErr;
        if (error)
            *error = readErr;
        return db;
    }
    if (!err.isEmpty()) {
        SourceReferenceDatabase db;
        db.error = err;
        if (error)
            *error = err;
        return db;
    }
    return parseSourceReferencesJson(bytes, error);
}

namespace {

struct Candidate {
    QString firmwareSha;
    QString artifactSha;
    QString artifactKind;
    QString artifactPath;
    QString artifactName;
    bool exactBinaryMatch = false;
    bool packageMatch = false; // exact package name + reference version
    bool packageNameWithoutVersion = false;
    bool packageConflict = false;
    bool componentPresence = false;
    bool componentVersionMatch = false;
    bool componentVersionConflict = false;
    bool componentReferencedOnly = false;
    bool versionStringMatch = false;
    bool copyrightMatch = false;
    bool licenseMatch = false;
    bool sourcePathMatch = false;
    bool compilerMatch = false;
    bool buildIdMatch = false;
    bool pathNameMatch = false;
    QStringList exportedMatched;
    QStringList importedMatched;
    QStringList evidence;
    QStringList contradictions;
};

bool binaryLike(const Candidate &c)
{
    if (c.artifactSha.isEmpty())
        return false;
    const QString kind = c.artifactKind.toLower();
    const QString path = c.artifactPath.toLower();
    if (kind == QStringLiteral("embedded.text_file") || kind == QStringLiteral("embedded.symlink") ||
        kind == QStringLiteral("embedded.hardlink") || kind == QStringLiteral("embedded.certificate"))
        return false;
    if (path.endsWith(QStringLiteral(".conf")) || path.endsWith(QStringLiteral(".sh")) || path.endsWith(QStringLiteral(".txt")) ||
        path.endsWith(QStringLiteral(".json")) || path.endsWith(QStringLiteral(".html")) || path.endsWith(QStringLiteral(".js")) ||
        path.endsWith(QStringLiteral(".css")) || path.endsWith(QStringLiteral(".xml")))
        return false;
    return kind.startsWith(QStringLiteral("executable")) || kind == QStringLiteral("embedded.executable") ||
           kind == QStringLiteral("embedded.file") || kind == QStringLiteral("embedded.library") ||
           kind == QStringLiteral("embedded.kernel") || kind == QStringLiteral("uefi.file") ||
           kind.startsWith(QStringLiteral("uefi.section")) || path.contains(QStringLiteral(".so")) ||
           path.endsWith(QStringLiteral(".ko")) || path.endsWith(QStringLiteral(".bin"));
}

} // namespace

SourceProvenanceResult matchSourceReferences(const CorpusIndex &corpus, const SourceReferenceDatabase &references,
                                             const SourceMatchOptions &options, const CancellationToken &token)
{
    SourceProvenanceResult result;
    result.referenceSourceLabel = references.sourceLabel;
    result.referenceProvenance = references.provenance;
    result.limitation = trProv("Associations are static evidence-link classifications against explicitly authorized local reference metadata. Shared strings, names or symbol subsets never establish that a binary was built from a particular source revision. Only an exact match to a registered reproducible reference binary hash establishes that specific binary build match; metadata and warnings remain untrusted input.");
    if (!corpus.isOpen()) {
        result.error = trProv("Corpus is not open.");
        return result;
    }
    if (!references.ok) {
        result.error = references.error.isEmpty() ? trProv("Source reference database is not valid.") : references.error;
        return result;
    }
    const int maxMatches = std::clamp(options.maxMatches, 1, 10000);
    const int maxQuery = std::clamp(options.maxQueryResults, 1, 500);
    result.warnings = references.warnings;

    const QVector<CorpusFirmwareRecord> firmwares = corpus.firmwares();
    QHash<QString, QVector<CorpusArtifactRecord>> artifactCache;
    qint64 cachedArtifacts = 0;
    bool artifactCacheCapped = false;
    auto firmwareArtifacts = [&](const QString &sha) -> const QVector<CorpusArtifactRecord> & {
        static const QVector<CorpusArtifactRecord> empty;
        auto it = artifactCache.find(sha);
        if (it != artifactCache.end())
            return *it;
        if (cachedArtifacts > options.maxFirmwareArtifactCache) {
            artifactCacheCapped = true;
            return empty;
        }
        QVector<CorpusArtifactRecord> list = corpus.artifactsForFirmware(sha, 50000);
        cachedArtifacts += list.size();
        artifactCache.insert(sha, list);
        return artifactCache[sha];
    };
    auto findArtifactInFirmware = [&](const QString &firmwareSha, const QString &shaOrPath, bool bySha) -> const CorpusArtifactRecord * {
        const QVector<CorpusArtifactRecord> &list = firmwareArtifacts(firmwareSha);
        for (const CorpusArtifactRecord &a : list) {
            if (bySha) {
                if (a.sha256 == shaOrPath)
                    return &a;
            } else if (!shaOrPath.isEmpty()) {
                if (a.path == shaOrPath || a.path.endsWith(QLatin1Char('/') + shaOrPath) || a.path.endsWith(shaOrPath))
                    return &a;
            }
        }
        return nullptr;
    };
    // Package cache, bounded across the corpus.
    QHash<QString, QVector<CorpusPackageRecord>> packagesByFirmware;
    QHash<QString, QVector<QPair<QString, CorpusPackageRecord>>> packagesByName;
    qint64 totalPackages = 0;
    for (const CorpusFirmwareRecord &f : firmwares) {
        token.throwIfCancelled();
        if (totalPackages > 100000) {
            result.warnings.append(trProv("Package metadata cache bound reached; package evidence is partial."));
            break;
        }
        const QVector<CorpusPackageRecord> pkgs = corpus.packagesForFirmware(f.sha256);
        totalPackages += pkgs.size();
        packagesByFirmware.insert(f.sha256, pkgs);
        for (const CorpusPackageRecord &p : pkgs)
            packagesByName[p.name.trimmed().toLower()].append({f.sha256, p});
    }

    QVector<SourceEvidenceMatch> allMatches;
    int totalCandidates = 0;
    for (const SourceReferenceEntry &ref : references.entries) {
        token.throwIfCancelled();
        ++result.referencesEvaluated;
        QHash<QString, Candidate> candidates;
        auto ensure = [&](const QString &firmwareSha, const QString &artifactSha, const QString &path, const QString &kind,
                          const QString &name) -> Candidate & {
            QString key = firmwareSha + QLatin1Char('|');
            if (!artifactSha.isEmpty())
                key += artifactSha;
            else
                key += QStringLiteral("component:") + (path.isEmpty() ? (kind + QLatin1Char(':') + name) : path);
            auto it = candidates.find(key);
            if (it != candidates.end())
                return it.value();
            Candidate c;
            c.firmwareSha = firmwareSha;
            c.artifactSha = artifactSha;
            c.artifactPath = path;
            c.artifactKind = kind;
            c.artifactName = name;
            if (!artifactSha.isEmpty() && (c.artifactPath.isEmpty() || c.artifactKind.isEmpty())) {
                if (const CorpusArtifactRecord *a = findArtifactInFirmware(firmwareSha, artifactSha, true)) {
                    c.artifactPath = a->path;
                    c.artifactKind = a->kind;
                    c.artifactName = a->name;
                }
            }
            candidates.insert(key, c);
            return candidates[key];
        };
        auto addEvidence = [](Candidate &c, const QString &text) {
            if (c.evidence.size() < 32 && !text.isEmpty())
                c.evidence.append(text.left(500));
        };

        // 1. Exact reproducible reference binary hashes.
        for (const QString &sha : ref.binarySha256.mid(0, 16)) {
            const QVector<CorpusArtifactRecord> occs = corpus.occurrencesForHash(sha, nullptr);
            for (const CorpusArtifactRecord &o : occs.mid(0, 64)) {
                Candidate &c = ensure(o.firmwareSha, o.sha256, o.path, o.kind, o.name);
                c.exactBinaryMatch = true;
                addEvidence(c, trProv("Artifact SHA-256 %1 matches authorized reference binary hash for '%2'.").arg(o.sha256.left(64), ref.componentName.isEmpty() ? ref.componentId : ref.componentName));
            }
        }
        // 2. Indexed component inventory records.
        QSet<QString> componentSeen;
        auto collectComponents = [&](const CorpusQuery &q) {
            const CorpusQueryResult qr = corpus.query(q, nullptr);
            for (const CorpusComponentRecord &comp : qr.components) {
                const QString key = comp.firmwareSha + QLatin1Char('|') + comp.layer + QLatin1Char('|') + comp.componentId;
                if (componentSeen.contains(key))
                    continue;
                componentSeen.insert(key);
                const bool nameMatch = !ref.componentName.isEmpty() && comp.name.compare(ref.componentName, Qt::CaseInsensitive) == 0;
                const bool idMatch = !ref.componentId.isEmpty() && comp.componentId.compare(ref.componentId, Qt::CaseInsensitive) == 0;
                if (!nameMatch && !idMatch)
                    continue;
                const bool referenced = comp.identificationState == QStringLiteral("referenced_only") || comp.confidence == QStringLiteral("reference_only");
                QString artifactSha;
                QString artifactPath;
                for (const QString &sp : comp.sourcePaths.mid(0, 8)) {
                    if (const CorpusArtifactRecord *a = findArtifactInFirmware(comp.firmwareSha, sp.trimmed(), false)) {
                        artifactSha = a->sha256;
                        artifactPath = a->path;
                        break;
                    }
                }
                if (artifactSha.isEmpty() && !referenced) {
                    // If no source path links to a stored artifact, use the first matching occurrence whose path contains the component id/name.
                    for (const CorpusArtifactRecord &a : firmwareArtifacts(comp.firmwareSha)) {
                        if (!comp.sourcePaths.isEmpty())
                            break;
                        if (!comp.componentId.isEmpty() && a.path.contains(comp.componentId, Qt::CaseInsensitive)) {
                            artifactSha = a.sha256;
                            artifactPath = a.path;
                            break;
                        }
                    }
                }
                Candidate &c = ensure(comp.firmwareSha, artifactSha, artifactPath, artifactSha.isEmpty() ? QStringLiteral("component_metadata") : QString(),
                                      comp.name);
                if (referenced) {
                    c.componentReferencedOnly = true;
                    addEvidence(c, trProv("Component inventory marks '%1' as referenced_only/reference_only (not confirmed present).").arg(comp.name.left(120)));
                    continue;
                }
                c.componentPresence = true;
                addEvidence(c, trProv("Component inventory finding '%1' (%2, identification %3, confidence %4) in firmware %5.")
                                   .arg(comp.name.left(120), comp.componentId.left(80), comp.identificationState.left(80), comp.confidence.left(40), shortSha(comp.firmwareSha)));
                if (!comp.version.trimmed().isEmpty() && !ref.sourceVersion.trimmed().isEmpty()) {
                    if (comp.version.trimmed().compare(ref.sourceVersion.trimmed(), Qt::CaseInsensitive) == 0) {
                        c.componentVersionMatch = true;
                        addEvidence(c, trProv("Component metadata version '%1' matches reference sourceVersion '%2'.").arg(comp.version.left(80), ref.sourceVersion.left(80)));
                    } else {
                        c.componentVersionConflict = true;
                        c.contradictions.append(trProv("Component metadata reports version '%1' conflicting with reference sourceVersion '%2'.").arg(comp.version.left(80), ref.sourceVersion.left(80)));
                    }
                }
                if (!artifactSha.isEmpty())
                    addEvidence(c, trProv("Component source path links to artifact %1 (%2).").arg(shortSha(artifactSha), artifactPath.left(200)));
            }
        };
        if (!ref.componentName.isEmpty()) {
            CorpusQuery q;
            q.mode = QStringLiteral("components");
            q.componentName = ref.componentName.left(200);
            q.limit = maxQuery;
            collectComponents(q);
        }
        if (!ref.componentId.isEmpty() && ref.componentId.compare(ref.componentName, Qt::CaseInsensitive) != 0) {
            CorpusQuery q;
            q.mode = QStringLiteral("components");
            q.componentId = ref.componentId.left(64);
            q.limit = maxQuery;
            collectComponents(q);
        }
        // 3. Explicit package metadata.
        for (const QString &lookup : {ref.componentName, ref.componentId}) {
            if (lookup.trimmed().isEmpty())
                continue;
            const QVector<QPair<QString, CorpusPackageRecord>> pkgs = packagesByName.value(lookup.trimmed().toLower());
            for (const auto &pair : pkgs) {
                const CorpusPackageRecord &p = pair.second;
                if (p.name.compare(ref.componentName, Qt::CaseInsensitive) != 0 &&
                    (ref.componentId.isEmpty() || p.name.compare(ref.componentId, Qt::CaseInsensitive) != 0))
                    continue;
                const CorpusArtifactRecord *a = findArtifactInFirmware(pair.first, p.sourcePath.trimmed(), false);
                Candidate &c = ensure(pair.first, a ? a->sha256 : QString(), a ? a->path : p.sourcePath, a ? QString() : QStringLiteral("package_metadata"), p.name);
                addEvidence(c, trProv("Package inventory record: manager '%1', name '%2', version '%3', path '%4' in firmware %5.")
                                   .arg(p.manager.left(40), p.name.left(120), p.version.left(80), p.sourcePath.left(200), shortSha(pair.first)));
                if (!ref.sourceVersion.trimmed().isEmpty()) {
                    if (p.version.trimmed().compare(ref.sourceVersion.trimmed(), Qt::CaseInsensitive) == 0) {
                        c.packageMatch = true;
                        c.componentPresence = true;
                        addEvidence(c, trProv("Package metadata name and version exactly match the authorized reference component identity."));
                    } else if (!p.version.trimmed().isEmpty()) {
                        c.packageConflict = true;
                        c.contradictions.append(trProv("Installed package metadata reports '%1' version '%2', conflicting with reference sourceVersion '%3'.").arg(p.name.left(120), p.version.left(80), ref.sourceVersion.left(80)));
                    }
                } else {
                    c.packageNameWithoutVersion = true;
                    c.componentPresence = true;
                }
            }
        }
        // 4. Exported/imported symbol matching.
        auto matchSymbols = [&](const QStringList &symbols, const QString &requiredDirection, const QString &label) {
            for (const QString &sym : symbols.mid(0, options.maxSymbolsPerReference)) {
                if (sym.trimmed().isEmpty())
                    continue;
                CorpusQuery q;
                q.mode = QStringLiteral("symbols");
                q.symbol = sym.left(240);
                q.limit = maxQuery;
                const CorpusQueryResult qr = corpus.query(q, nullptr);
                for (const CorpusSymbolRecord &s : qr.symbols) {
                    if (s.name != sym)
                        continue;
                    if (s.direction != requiredDirection)
                        continue;
                    if (s.artifactSha.isEmpty())
                        continue;
                    Candidate &c = ensure(s.firmwareSha, s.artifactSha, s.sourcePath, QString(), QString());
                    if (requiredDirection == QStringLiteral("export")) {
                        if (!c.exportedMatched.contains(sym))
                            c.exportedMatched.append(sym);
                    } else {
                        if (!c.importedMatched.contains(sym))
                            c.importedMatched.append(sym);
                    }
                    addEvidence(c, trProv("%1 symbol '%2' matched in artifact %3 (%4).").arg(label, sym.left(200), shortSha(s.artifactSha), s.sourcePath.left(160)));
                }
            }
        };
        matchSymbols(ref.exportedSymbols, QStringLiteral("export"), QStringLiteral("Exported"));
        matchSymbols(ref.importedSymbols, QStringLiteral("import"), QStringLiteral("Imported"));
        // 5. String-derived evidence (version strings, copyright notices, license metadata, embedded source paths).
        auto matchStrings = [&](const QString &term, int maxTermLength, const std::function<void(Candidate &, const QString &)> &assign, const QString &label) {
            const QString needle = term.trimmed().left(maxTermLength);
            if (needle.size() < 3)
                return;
            CorpusQuery q;
            q.mode = QStringLiteral("strings");
            q.text = needle.left(120);
            q.limit = maxQuery;
            const CorpusQueryResult qr = corpus.query(q, nullptr);
            for (const CorpusStringRecord &s : qr.strings) {
                if (!s.value.contains(needle, Qt::CaseInsensitive))
                    continue;
                if (s.artifactSha.isEmpty())
                    continue;
                Candidate &c = ensure(s.firmwareSha, s.artifactSha, s.sourcePath, QString(), QString());
                assign(c, s.value);
                addEvidence(c, trProv("%1 matched embedded text in artifact %2 (%3): '%4'.")
                                   .arg(label, shortSha(s.artifactSha), s.sourcePath.left(140), s.value.left(120)));
            }
        };
        for (const QString &vs : ref.versionStrings.mid(0, 8))
            matchStrings(vs, 160, [](Candidate &c, const QString &) { c.versionStringMatch = true; }, trProv("Version string"));
        for (const QString &notice : ref.copyrightNotices.mid(0, options.maxNoticesPerReference))
            matchStrings(notice, 120, [](Candidate &c, const QString &) { c.copyrightMatch = true; }, trProv("Copyright notice"));
        if (!ref.licenseMetadata.isEmpty())
            matchStrings(ref.licenseMetadata, 80, [](Candidate &c, const QString &) { c.licenseMatch = true; }, trProv("License metadata text"));
        for (const QString &sp : ref.sourcePaths.mid(0, 4))
            matchStrings(sp, 160, [](Candidate &c, const QString &) { c.sourcePathMatch = true; }, trProv("Embedded source path"));
        // 6. Build ID and compiler metadata matching against artifact metadata.
        for (const QString &bid : ref.buildIds.mid(0, 4)) {
            if (bid.trimmed().isEmpty())
                continue;
            CorpusQuery q;
            q.mode = QStringLiteral("artifacts");
            q.text = bid.left(120);
            q.limit = maxQuery;
            const CorpusQueryResult qr = corpus.query(q, nullptr);
            for (const CorpusArtifactRecord &a : qr.artifacts) {
                const QString metaBuild = a.metadata.value(QStringLiteral("buildId")).toString();
                if (metaBuild.isEmpty() || metaBuild.compare(bid, Qt::CaseInsensitive) != 0)
                    continue;
                Candidate &c = ensure(a.firmwareSha, a.sha256, a.path, a.kind, a.name);
                c.buildIdMatch = true;
                addEvidence(c, trProv("Build identifier metadata '%1' matched in artifact %2 (%3).").arg(metaBuild.left(80), shortSha(a.sha256), a.path.left(160)));
            }
        }
        for (const QString &cm : ref.compilerMetadata.mid(0, 2)) {
            if (cm.trimmed().isEmpty())
                continue;
            CorpusQuery q;
            q.mode = QStringLiteral("artifacts");
            q.text = cm.left(100);
            q.limit = maxQuery;
            const CorpusQueryResult qr = corpus.query(q, nullptr);
            for (const CorpusArtifactRecord &a : qr.artifacts) {
                const QString meta = a.metadata.value(QStringLiteral("compilerComment")).toString();
                if (meta.isEmpty() || !meta.contains(cm, Qt::CaseInsensitive))
                    continue;
                Candidate &c = ensure(a.firmwareSha, a.sha256, a.path, a.kind, a.name);
                c.compilerMatch = true;
                addEvidence(c, trProv("Compiler metadata matched in artifact %1 (%2): '%3'.").arg(shortSha(a.sha256), a.path.left(140), meta.left(120)));
            }
        }
        // 7. Weak path/name match for the component name.
        const QString pathNeedle = !ref.componentName.isEmpty() ? ref.componentName : ref.sourceProject;
        if (pathNeedle.trimmed().size() >= 3) {
            CorpusQuery q;
            q.mode = QStringLiteral("artifacts");
            q.text = pathNeedle.left(100);
            q.limit = std::min(maxQuery, 60);
            const CorpusQueryResult qr = corpus.query(q, nullptr);
            for (const CorpusArtifactRecord &a : qr.artifacts) {
                // UEFI paths contain parser-generated section descriptions (for example an
                // "AMD ZLIB GUID-defined section" label). Match only actual embedded file basenames
                // or artifact names, never generated section descriptions.
                const bool generatedUefiPath = a.path.startsWith(QStringLiteral("uefi/")) || a.kind.startsWith(QStringLiteral("uefi."));
                if (generatedUefiPath && !a.name.contains(pathNeedle, Qt::CaseInsensitive))
                    continue;
                if (!baseNameOf(a.path).contains(pathNeedle, Qt::CaseInsensitive) && !a.name.contains(pathNeedle, Qt::CaseInsensitive))
                    continue;
                Candidate &c = ensure(a.firmwareSha, a.sha256, a.path, a.kind, a.name);
                c.pathNameMatch = true;
                addEvidence(c, trProv("Artifact basename/name contains component identifier '%1'. This alone is weak evidence.").arg(pathNeedle.left(120)));
            }
        }
        if (artifactCacheCapped) {
            result.warnings.append(trProv("Firmware artifact cache bound reached while matching reference '%1'; some artifact metadata lookups were skipped.").arg(ref.id));
            artifactCacheCapped = false;
        }
        // Classify candidates for this reference.
        QVector<Candidate> candList(candidates.cbegin(), candidates.cend());
        std::sort(candList.begin(), candList.end(), [](const Candidate &a, const Candidate &b) {
            const QString ka = a.firmwareSha + QLatin1Char('|') + a.artifactSha + QLatin1Char('|') + a.artifactPath;
            const QString kb = b.firmwareSha + QLatin1Char('|') + b.artifactSha + QLatin1Char('|') + b.artifactPath;
            return ka < kb;
        });
        int emittedForRef = 0;
        for (const Candidate &c : candList) {
            token.throwIfCancelled();
            ++result.candidatesEvaluated;
            ++totalCandidates;
            SourceEvidenceMatch m;
            m.referenceId = ref.id;
            m.firmwareSha = c.firmwareSha;
            m.artifactSha = c.artifactSha;
            m.artifactKind = c.artifactKind;
            m.artifactPath = c.artifactPath;
            m.componentId = ref.componentId;
            m.componentName = ref.componentName;
            m.referenceProject = ref.sourceProject;
            m.referenceVersion = ref.sourceVersion;
            m.referenceProvenance = ref.provenance.isEmpty() ? references.provenance : ref.provenance;
            m.evidence = c.evidence;
            m.contradictions = c.contradictions;
            m.exactBinaryMatch = c.exactBinaryMatch;
            m.explicitMetadataMatch = c.packageMatch;
            m.componentPresenceEstablished = c.componentPresence && !c.componentReferencedOnly;
            const int contentSignals = (c.versionStringMatch ? 1 : 0) + (c.copyrightMatch ? 1 : 0) + (c.sourcePathMatch ? 1 : 0) +
                                       (c.compilerMatch ? 1 : 0) + (c.buildIdMatch ? 1 : 0);
            const bool strongSymbols = c.exportedMatched.size() >= 2 ||
                                       (ref.exportedSymbols.size() == 1 && c.exportedMatched.size() == 1);
            const int strongSignals = contentSignals + (strongSymbols ? 1 : 0) + (c.licenseMatch ? 1 : 0);
            const bool hasArtifact = !c.artifactSha.isEmpty();
            const bool binary = binaryLike(c);
            auto setClass = [&](SourceAssociationClass cls) {
                m.associationClass = cls;
                m.associationKey = sourceAssociationKey(cls);
                m.associationLabel = sourceAssociationLabel(cls);
            };
            if (c.exactBinaryMatch) {
                setClass(SourceAssociationClass::ExactReproducibleBinary);
                m.limitation = trProv("Exact hash match to an explicitly authorized reproducible reference binary. This links the matched bytes to the registered reference build only; it does not prove all source files, build flags or provenance beyond the reference entry.");
                if (!c.contradictions.isEmpty())
                    m.limitation += QLatin1Char(' ') + trProv("Contradictory metadata observations are retained in contradictions.");
            } else if (!c.contradictions.isEmpty()) {
                setClass(SourceAssociationClass::ConflictingEvidence);
                m.limitation = trProv("Observed metadata contradicts the reference entry (for example a different explicit version). No single source association is asserted; inspect contradictions.");
            } else if (c.packageMatch) {
                setClass(SourceAssociationClass::SourceExplicitlyIdentified);
                m.limitation = trProv("Authoritative package/inventory metadata explicitly names the component and version matching the authorized reference entry. Declared metadata does not prove the binary was compiled from a specific source revision or that the source is unmodified.");
            } else if (hasArtifact && binary && (strongSignals >= 2 || (strongSignals >= 1 && (c.componentVersionMatch || c.componentPresence))) &&
                       !(c.componentReferencedOnly && strongSignals == 0)) {
                setClass(SourceAssociationClass::StrongComponentIdentification);
                m.limitation = trProv("Multiple independent static signals (symbols, version/copyright/source-path strings, build/compiler metadata, component inventory) corroborate component identity. This is not proof that the binary was built from a specific source revision; shared strings or symbols alone are insufficient.");
            } else if (c.exportedMatched.size() >= 1 || c.importedMatched.size() >= 1 || c.componentVersionMatch || c.componentPresence ||
                       c.packageNameWithoutVersion || (hasArtifact && binary && strongSignals >= 1)) {
                setClass(SourceAssociationClass::ProbableSourceAssociation);
                m.limitation = trProv("Only partial or weak static signals matched. This is a probable source association candidate only; it is not source attribution, build provenance or vulnerability evidence.");
            } else if (c.componentReferencedOnly || (hasArtifact && (c.pathNameMatch || c.versionStringMatch || c.copyrightMatch || c.sourcePathMatch || c.licenseMatch || c.compilerMatch || c.buildIdMatch))) {
                setClass(SourceAssociationClass::ExternalReferenceOnly);
                m.limitation = trProv("The name/string/reference appears in captured evidence without corroborating component, package or symbol identification. Component presence and source association are not established.");
            } else {
                setClass(SourceAssociationClass::InsufficientEvidence);
                m.limitation = trProv("Candidate evidence is insufficient to classify a source association.");
            }
            if (c.exactBinaryMatch || c.packageMatch ||
                (m.associationClass == SourceAssociationClass::StrongComponentIdentification && hasArtifact && binary))
                m.componentPresenceEstablished = true;
            allMatches.append(m);
            ++emittedForRef;
            if (allMatches.size() >= maxMatches) {
                result.warnings.append(trProv("Match output bound (%1) reached; additional source association matches were dropped.").arg(maxMatches));
                break;
            }
        }
        if (emittedForRef == 0 && options.includeInsufficientEntries) {
            SourceEvidenceMatch m;
            m.referenceId = ref.id;
            m.associationClass = SourceAssociationClass::InsufficientEvidence;
            m.associationKey = sourceAssociationKey(m.associationClass);
            m.associationLabel = sourceAssociationLabel(m.associationClass);
            m.componentId = ref.componentId;
            m.componentName = ref.componentName;
            m.referenceProject = ref.sourceProject;
            m.referenceVersion = ref.sourceVersion;
            m.referenceProvenance = ref.provenance.isEmpty() ? references.provenance : ref.provenance;
            m.limitation = trProv("No indexed artifact, component, package, symbol or string evidence matched this authorized reference entry within the configured query bounds.");
            allMatches.append(m);
        }
        if (allMatches.size() >= maxMatches)
            break;
    }
    // Cross-reference conflict detection: one artifact associated with divergent reference identities.
    QHash<QString, QVector<int>> byArtifact;
    for (int i = 0; i < allMatches.size(); ++i) {
        const SourceEvidenceMatch &m = allMatches[i];
        if (m.artifactSha.isEmpty())
            continue;
        if (m.associationClass == SourceAssociationClass::SourceExplicitlyIdentified ||
            m.associationClass == SourceAssociationClass::ExactReproducibleBinary ||
            m.associationClass == SourceAssociationClass::StrongComponentIdentification)
            byArtifact[m.artifactSha].append(i);
    }
    for (auto it = byArtifact.constBegin(); it != byArtifact.constEnd(); ++it) {
        const QVector<int> &indices = it.value();
        QSet<QString> identities;
        for (int idx : indices)
            identities.insert((allMatches[idx].referenceProject + QLatin1Char('|') + allMatches[idx].referenceVersion).toLower());
        if (identities.size() <= 1)
            continue;
        for (int idx : indices) {
            SourceEvidenceMatch &m = allMatches[idx];
            if (m.associationClass == SourceAssociationClass::ConflictingEvidence)
                continue;
            const QString original = m.associationKey;
            m.associationClass = SourceAssociationClass::ConflictingEvidence;
            m.associationKey = sourceAssociationKey(m.associationClass);
            m.associationLabel = sourceAssociationLabel(m.associationClass);
            m.contradictions.append(trProv("Artifact %1 also matches other authorized reference entries with differing project/version identity (previous class %2).").arg(m.artifactSha.left(64), original));
            m.limitation = trProv("Multiple authorized reference entries with divergent source project/version metadata match this artifact. Source attribution is withheld as conflicting; inspect all matched references.");
        }
    }
    auto rank = [](SourceAssociationClass cls) {
        switch (cls) {
        case SourceAssociationClass::ExactReproducibleBinary: return 7;
        case SourceAssociationClass::SourceExplicitlyIdentified: return 6;
        case SourceAssociationClass::StrongComponentIdentification: return 5;
        case SourceAssociationClass::ProbableSourceAssociation: return 4;
        case SourceAssociationClass::ConflictingEvidence: return 3;
        case SourceAssociationClass::ExternalReferenceOnly: return 2;
        case SourceAssociationClass::InsufficientEvidence: return 1;
        }
        return 0;
    };
    std::sort(allMatches.begin(), allMatches.end(), [&](const SourceEvidenceMatch &a, const SourceEvidenceMatch &b) {
        const int ra = rank(a.associationClass);
        const int rb = rank(b.associationClass);
        if (ra != rb)
            return ra > rb;
        if (a.referenceId != b.referenceId)
            return a.referenceId < b.referenceId;
        if (a.firmwareSha != b.firmwareSha)
            return a.firmwareSha < b.firmwareSha;
        if (a.artifactSha != b.artifactSha)
            return a.artifactSha < b.artifactSha;
        return a.artifactPath < b.artifactPath;
    });
    if (allMatches.size() > maxMatches)
        allMatches.resize(maxMatches);
    result.matches = allMatches;
    result.matchesProduced = static_cast<int>(result.matches.size());
    for (const SourceEvidenceMatch &m : result.matches)
        result.classCounts[m.associationKey] += 1;
    result.ok = true;
    result.summary = trProv("Evaluated %1 authorized source reference(s); %2 candidate observation(s); %3 classified match(es): %4 exact reproducible binary, %5 explicitly identified, %6 strong identification, %7 probable, %8 external reference only, %9 conflicting, %10 insufficient evidence.")
                         .arg(result.referencesEvaluated)
                         .arg(result.candidatesEvaluated)
                         .arg(result.matchesProduced)
                         .arg(result.classCounts.value(QStringLiteral("exact_reproducible_binary")))
                         .arg(result.classCounts.value(QStringLiteral("source_explicitly_identified")))
                         .arg(result.classCounts.value(QStringLiteral("strong_component_identification")))
                         .arg(result.classCounts.value(QStringLiteral("probable_source_association")))
                         .arg(result.classCounts.value(QStringLiteral("external_reference_only")))
                         .arg(result.classCounts.value(QStringLiteral("conflicting_evidence")))
                         .arg(result.classCounts.value(QStringLiteral("insufficient_evidence")));
    Q_UNUSED(totalCandidates);
    return result;
}

QJsonObject sourceProvenanceResultToJson(const SourceProvenanceResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.source-provenance.v1"));
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("toolVersion"), QString::fromLatin1(kAppVersion));
    o.insert(QStringLiteral("referenceSourceLabel"), r.referenceSourceLabel);
    o.insert(QStringLiteral("referenceProvenance"), r.referenceProvenance);
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("limitation"), r.limitation);
    o.insert(QStringLiteral("referencesEvaluated"), r.referencesEvaluated);
    o.insert(QStringLiteral("candidatesEvaluated"), r.candidatesEvaluated);
    o.insert(QStringLiteral("matchesProduced"), r.matchesProduced);
    QJsonObject counts;
    for (auto it = r.classCounts.constBegin(); it != r.classCounts.constEnd(); ++it)
        counts.insert(it.key(), it.value());
    o.insert(QStringLiteral("classCounts"), counts);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    QJsonArray arr;
    for (const SourceEvidenceMatch &m : r.matches) {
        arr.append(QJsonObject{
            {QStringLiteral("referenceId"), m.referenceId},
            {QStringLiteral("associationClass"), m.associationKey},
            {QStringLiteral("associationLabel"), m.associationLabel},
            {QStringLiteral("firmwareSha"), m.firmwareSha},
            {QStringLiteral("artifactSha"), m.artifactSha},
            {QStringLiteral("artifactKind"), m.artifactKind},
            {QStringLiteral("artifactPath"), m.artifactPath},
            {QStringLiteral("componentId"), m.componentId},
            {QStringLiteral("componentName"), m.componentName},
            {QStringLiteral("referenceProject"), m.referenceProject},
            {QStringLiteral("referenceVersion"), m.referenceVersion},
            {QStringLiteral("referenceProvenance"), m.referenceProvenance},
            {QStringLiteral("evidence"), QJsonArray::fromStringList(m.evidence)},
            {QStringLiteral("contradictions"), QJsonArray::fromStringList(m.contradictions)},
            {QStringLiteral("exactBinaryMatch"), m.exactBinaryMatch},
            {QStringLiteral("explicitMetadataMatch"), m.explicitMetadataMatch},
            {QStringLiteral("componentPresenceEstablished"), m.componentPresenceEstablished},
            {QStringLiteral("limitation"), m.limitation},
        });
    }
    o.insert(QStringLiteral("matches"), arr);
    return o;
}

QJsonObject sourceReferenceDatabaseToJson(const SourceReferenceDatabase &db)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), db.schema);
    o.insert(QStringLiteral("ok"), db.ok);
    o.insert(QStringLiteral("error"), db.error);
    o.insert(QStringLiteral("sourceLabel"), db.sourceLabel);
    o.insert(QStringLiteral("provenance"), db.provenance);
    QJsonArray arr;
    for (const SourceReferenceEntry &e : db.entries) {
        arr.append(QJsonObject{
            {QStringLiteral("id"), e.id},
            {QStringLiteral("componentId"), e.componentId},
            {QStringLiteral("componentName"), e.componentName},
            {QStringLiteral("sourceProject"), e.sourceProject},
            {QStringLiteral("sourceVersion"), e.sourceVersion},
            {QStringLiteral("licenseMetadata"), e.licenseMetadata},
            {QStringLiteral("copyrightNotices"), QJsonArray::fromStringList(e.copyrightNotices)},
            {QStringLiteral("versionStrings"), QJsonArray::fromStringList(e.versionStrings)},
            {QStringLiteral("buildIds"), QJsonArray::fromStringList(e.buildIds)},
            {QStringLiteral("compilerMetadata"), QJsonArray::fromStringList(e.compilerMetadata)},
            {QStringLiteral("sourcePaths"), QJsonArray::fromStringList(e.sourcePaths)},
            {QStringLiteral("exportedSymbols"), QJsonArray::fromStringList(e.exportedSymbols)},
            {QStringLiteral("importedSymbols"), QJsonArray::fromStringList(e.importedSymbols)},
            {QStringLiteral("binarySha256"), QJsonArray::fromStringList(e.binarySha256)},
        });
    }
    o.insert(QStringLiteral("entries"), arr);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(db.warnings));
    return o;
}

} // namespace fs
