#include "research/ExecutableSimilarity.h"

#include "comparison/ExecutableCompare.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QSet>
#include <QSqlQuery>

#include <algorithm>
#include <cmath>

namespace fs {
namespace {

QString trSim(const char *text)
{
    return QCoreApplication::translate("ExecutableSimilarity", text);
}

QStringList jsonStringArray(const QJsonValue &value)
{
    QStringList out;
    for (const QJsonValue &v : value.toArray()) {
        if (out.size() >= 4096)
            break;
        const QString s = v.toString().trimmed();
        if (!s.isEmpty())
            out.append(s);
    }
    return out;
}

bool isMetadataSectionName(const QString &name)
{
    return name.startsWith(QStringLiteral(".debug")) || name.startsWith(QStringLiteral(".note")) ||
           name == QStringLiteral(".comment") || name == QStringLiteral(".GCC.command.line") ||
           name.startsWith(QStringLiteral(".gnu_debuglink")) || name.startsWith(QStringLiteral(".zdebug")) ||
           name.startsWith(QStringLiteral(".plt"));
}

bool isBoilerplateExportedSymbol(const QString &name)
{
    if (name.startsWith(QLatin1Char('_')))
        return true;
    static const QSet<QString> boilerplate = {
        QStringLiteral("main"),
        QStringLiteral("frame_dummy"),
        QStringLiteral("register_tm_clones"),
        QStringLiteral("deregister_tm_clones"),
        QStringLiteral("_GLOBAL__sub_I_main"),
    };
    return boilerplate.contains(name);
}

QString normalizedContentHash(const NormalizedExecutable &norm)
{
    QStringList sectionTokens;
    for (const NormalizedSection &s : norm.sections) {
        if (s.metadata || s.sha256.isEmpty() || isMetadataSectionName(s.name) || s.size == 0 ||
            s.sha256.startsWith(QStringLiteral("nobits:")) || s.sha256.startsWith(QStringLiteral("unmapped:")))
            continue;
        sectionTokens.append(s.name + QLatin1Char(':') + s.sha256);
    }
    QStringList segmentTokens;
    if (sectionTokens.isEmpty()) {
        for (const NormalizedSegment &seg : norm.segments) {
            if (seg.type == 1 && seg.size > 0 && seg.sha256.size() == 64)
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

CorpusArtifactRecord artifactFromNormalized(const NormalizedExecutable &norm)
{
    CorpusArtifactRecord a;
    a.sha256 = norm.rawSha256;
    a.kind = norm.formatKey.contains(QStringLiteral("elf"))  ? QStringLiteral("executable.elf")
             : norm.formatKey.contains(QStringLiteral("te")) ? QStringLiteral("executable.te")
             : norm.formatKey.contains(QStringLiteral("pe")) ? QStringLiteral("executable.pe")
                                                             : QStringLiteral("executable");
    a.size = 0;
    a.metadata.insert(QStringLiteral("formatKey"), norm.formatKey);
    a.metadata.insert(QStringLiteral("architecture"), norm.architecture);
    a.metadata.insert(QStringLiteral("endianness"), norm.endianness);
    a.metadata.insert(QStringLiteral("bits"), norm.bits);
    a.metadata.insert(QStringLiteral("soname"), norm.soname);
    a.metadata.insert(QStringLiteral("buildId"), norm.buildId.left(256));
    a.metadata.insert(QStringLiteral("compilerComment"), norm.compilerComment.left(256));
    a.metadata.insert(QStringLiteral("strippedForSymbols"), norm.strippedForSymbols);
    a.metadata.insert(QStringLiteral("symbolCount"), static_cast<double>(norm.symbolCount));
    a.metadata.insert(QStringLiteral("functionSymbolCount"), static_cast<double>(norm.functionSymbolCount));
    a.metadata.insert(QStringLiteral("rawSha256"), norm.rawSha256);
    a.metadata.insert(QStringLiteral("normalizedContentSha256"), normalizedContentHash(norm));
    a.metadata.insert(QStringLiteral("importedSymbols"), QJsonArray::fromStringList(norm.importedSymbols.mid(0, 1024)));
    a.metadata.insert(QStringLiteral("exportedSymbols"), QJsonArray::fromStringList(norm.exportedSymbols.mid(0, 1024)));
    a.metadata.insert(QStringLiteral("needed"), QJsonArray::fromStringList(norm.needed.mid(0, 256)));
    QJsonArray sections;
    for (const NormalizedSection &s : norm.sections) {
        if (sections.size() >= 256)
            break;
        QJsonObject so;
        so.insert(QStringLiteral("name"), s.name.left(100));
        so.insert(QStringLiteral("sha256"), s.sha256);
        so.insert(QStringLiteral("size"), static_cast<double>(s.size));
        so.insert(QStringLiteral("executable"), s.executable);
        so.insert(QStringLiteral("writable"), s.writable);
        so.insert(QStringLiteral("metadata"), s.metadata || isMetadataSectionName(s.name));
        sections.append(so);
    }
    a.metadata.insert(QStringLiteral("sections"), sections);
    return a;
}

struct SectionFeature {
    QString name;
    QString sha256;
    qint64 size = 0;
    bool executable = false;
    bool metadata = false;
};

struct Features {
    QString rawSha;
    QString normalizedHash;
    QString format;
    QString arch;
    QString endianness;
    int bits = 0;
    QString soname;
    QString buildId;
    QString compiler;
    bool stripped = true;
    qint64 size = 0;
    int symbolCount = 0;
    QVector<SectionFeature> sections;
    QSet<QString> imports;
    QSet<QString> exports;
    QSet<QString> libraries;
    QSet<QString> importedLibraries;
};

void parseImportToken(const QString &raw, QSet<QString> &imports, QSet<QString> &libraries)
{
    QString s = raw.trimmed();
    if (s.startsWith(QStringLiteral("lib:"))) {
        const QString lib = s.mid(4).trimmed();
        if (!lib.isEmpty())
            libraries.insert(lib.left(200));
        return;
    }
    if (s.startsWith(QStringLiteral("sym:")))
        s = s.mid(4);
    if (s.contains(QLatin1Char('!'))) {
        const QString lib = s.section(QLatin1Char('!'), 0, 0).trimmed();
        if (!lib.isEmpty())
            libraries.insert(lib.left(200));
        s = s.section(QLatin1Char('!'), 1);
    }
    s = s.trimmed();
    if (!s.isEmpty() && s.size() <= 240)
        imports.insert(s);
}

Features parseFeatures(const CorpusArtifactRecord &artifact)
{
    Features f;
    const QJsonObject &m = artifact.metadata;
    f.rawSha = artifact.sha256.trimmed().toLower();
    if (f.rawSha.isEmpty())
        f.rawSha = m.value(QStringLiteral("rawSha256")).toString();
    f.normalizedHash = m.value(QStringLiteral("normalizedContentSha256")).toString();
    f.format = m.value(QStringLiteral("formatKey")).toString();
    f.arch = m.value(QStringLiteral("architecture")).toString();
    f.endianness = m.value(QStringLiteral("endianness")).toString();
    f.bits = m.value(QStringLiteral("bits")).toInt();
    f.soname = m.value(QStringLiteral("soname")).toString();
    f.buildId = m.value(QStringLiteral("buildId")).toString();
    f.compiler = m.value(QStringLiteral("compilerComment")).toString();
    f.stripped = m.value(QStringLiteral("strippedForSymbols")).toBool(true);
    f.symbolCount = static_cast<int>(m.value(QStringLiteral("symbolCount")).toDouble());
    f.size = static_cast<qint64>(artifact.size);
    for (const QString &lib : jsonStringArray(m.value(QStringLiteral("needed")))) {
        f.libraries.insert(lib.left(200));
        f.importedLibraries.insert(lib.left(200));
    }
    for (const QJsonValue &v : m.value(QStringLiteral("sections")).toArray()) {
        if (f.sections.size() >= 256)
            break;
        const QJsonObject so = v.toObject();
        SectionFeature sf;
        sf.name = so.value(QStringLiteral("name")).toString();
        sf.sha256 = so.value(QStringLiteral("sha256")).toString();
        sf.executable = so.value(QStringLiteral("executable")).toBool();
        sf.size = static_cast<qint64>(so.value(QStringLiteral("size")).toDouble());
        sf.metadata = so.value(QStringLiteral("metadata")).toBool() || isMetadataSectionName(sf.name);
        f.sections.append(sf);
    }
    for (const QString &raw : jsonStringArray(m.value(QStringLiteral("importedSymbols"))))
        parseImportToken(raw, f.imports, f.libraries);
    for (const QString &raw : jsonStringArray(m.value(QStringLiteral("exportedSymbols")))) {
        QString s = raw.trimmed();
        if (s.startsWith(QStringLiteral("sym:")))
            s = s.mid(4);
        if (s.contains(QLatin1Char('!')))
            s = s.section(QLatin1Char('!'), 1);
        if (!s.isEmpty() && s.size() <= 240 && !s.contains(QStringLiteral(".so")) && !isBoilerplateExportedSymbol(s))
            f.exports.insert(s);
    }
    return f;
}

void addEvidence(ExecutableSimilarityResult &r, int maxEvidence, const QString &kind, const QString &detail,
                 const QString &oldValue = {}, const QString &newValue = {})
{
    if (r.evidence.size() >= maxEvidence)
        return;
    r.evidence.append(detail);
    SimilarityEvidence e;
    e.kind = kind;
    e.detail = detail.left(600);
    e.oldValue = oldValue.left(300);
    e.newValue = newValue.left(300);
    r.evidenceDetails.append(e);
}

double ratio(qint64 a, qint64 b, double fallback)
{
    if (a <= 0 || b <= 0)
        return fallback;
    const double minV = static_cast<double>(std::min(a, b));
    const double maxV = static_cast<double>(std::max(a, b));
    return maxV > 0.0 ? minV / maxV : fallback;
}

QSet<QString> setIntersection(const QSet<QString> &a, const QSet<QString> &b)
{
    QSet<QString> out;
    for (const QString &s : a) {
        if (b.contains(s))
            out.insert(s);
    }
    return out;
}

QSet<QString> setUnion(const QSet<QString> &a, const QSet<QString> &b)
{
    QSet<QString> out = a;
    for (const QString &s : b)
        out.insert(s);
    return out;
}

QString shortSetList(const QSet<QString> &set, int maxItems)
{
    QStringList items(set.cbegin(), set.cend());
    items.sort();
    if (items.size() > maxItems)
        items = items.mid(0, maxItems);
    return items.join(QStringLiteral(", "));
}

} // namespace

QString similarityLevelKey(SimilarityLevel level)
{
    switch (level) {
    case SimilarityLevel::ExactContent: return QStringLiteral("exact_content");
    case SimilarityLevel::ExactNormalizedContent: return QStringLiteral("exact_normalized_content");
    case SimilarityLevel::StructuralSimilarity: return QStringLiteral("structural_similarity");
    case SimilarityLevel::MetadataSimilarity: return QStringLiteral("metadata_similarity");
    case SimilarityLevel::ImportedFunctionSimilarity: return QStringLiteral("imported_function_similarity");
    case SimilarityLevel::PartialMatchEvidence: return QStringLiteral("partial_match_evidence");
    case SimilarityLevel::Inconclusive: return QStringLiteral("inconclusive_relationship");
    }
    return QStringLiteral("inconclusive_relationship");
}

QString similarityLevelLabel(SimilarityLevel level)
{
    switch (level) {
    case SimilarityLevel::ExactContent: return trSim("Exact full-content identity");
    case SimilarityLevel::ExactNormalizedContent: return trSim("Exact normalized-content identity");
    case SimilarityLevel::StructuralSimilarity: return trSim("Structural similarity");
    case SimilarityLevel::MetadataSimilarity: return trSim("Metadata similarity");
    case SimilarityLevel::ImportedFunctionSimilarity: return trSim("Imported/exported function-level similarity");
    case SimilarityLevel::PartialMatchEvidence: return trSim("Partial matching evidence");
    case SimilarityLevel::Inconclusive: return trSim("Inconclusive relationship");
    }
    return trSim("Inconclusive relationship");
}

int similarityLevelRank(SimilarityLevel level)
{
    switch (level) {
    case SimilarityLevel::ExactContent: return 7;
    case SimilarityLevel::ExactNormalizedContent: return 6;
    case SimilarityLevel::StructuralSimilarity: return 5;
    case SimilarityLevel::ImportedFunctionSimilarity: return 4;
    case SimilarityLevel::MetadataSimilarity: return 3;
    case SimilarityLevel::PartialMatchEvidence: return 2;
    case SimilarityLevel::Inconclusive: return 1;
    }
    return 1;
}

ExecutableSimilarityResult compareExecutableMetadata(const CorpusArtifactRecord &oldArtifact,
                                                     const CorpusArtifactRecord &newArtifact,
                                                     const CancellationToken &token)
{
    token.throwIfCancelled();
    ExecutableSimilarityResult r;
    r.ok = true;
    r.oldSha256 = oldArtifact.sha256;
    r.newSha256 = newArtifact.sha256;
    r.oldFirmwareSha = oldArtifact.firmwareSha;
    r.newFirmwareSha = newArtifact.firmwareSha;
    r.oldPath = oldArtifact.path;
    r.newPath = newArtifact.path;
    r.sizeRatio = ratio(static_cast<qint64>(oldArtifact.size), static_cast<qint64>(newArtifact.size), 0.0);

    const Features a = parseFeatures(oldArtifact);
    const Features b = parseFeatures(newArtifact);
    r.oldFormat = a.format;
    r.newFormat = b.format;
    r.oldArchitecture = a.arch;
    r.newArchitecture = b.arch;
    r.sameArchitecture = !a.arch.isEmpty() && a.arch == b.arch && a.bits == b.bits && a.endianness == b.endianness &&
                         !a.format.isEmpty() && a.format == b.format;
    r.limitation = trSim("Similarity is derived from hashes, section metadata, imports/exports and build metadata only; no disassembly or execution is performed. Matching bytes, sections, strings or symbols do not prove behavioral equivalence, source identity or vulnerability status.");

    const int maxEvidence = 64;
    if (!r.sameArchitecture) {
        addEvidence(r, maxEvidence, QStringLiteral("architecture"),
                    trSim("Format/architecture differs: %1 %2-bit %3 %4 vs %5 %6-bit %7 %8; instruction-level equivalence is not evaluated.")
                        .arg(a.format)
                        .arg(a.bits)
                        .arg(a.arch)
                        .arg(a.endianness)
                        .arg(b.format)
                        .arg(b.bits)
                        .arg(b.arch)
                        .arg(b.endianness),
                    QStringLiteral("%1 %2-bit %3 %4").arg(a.format).arg(a.bits).arg(a.arch, a.endianness),
                    QStringLiteral("%1 %2-bit %3 %4").arg(b.format).arg(b.bits).arg(b.arch, b.endianness));
    }

    if (!a.rawSha.isEmpty() && a.rawSha == b.rawSha) {
        r.level = SimilarityLevel::ExactContent;
        r.byteIdentical = true;
        r.matchedContentSections = 0;
        for (const SectionFeature &s : a.sections) {
            if (!s.metadata && !s.sha256.isEmpty())
                ++r.matchedContentSections;
        }
        addEvidence(r, maxEvidence, QStringLiteral("content_hash"),
                    trSim("Full-file SHA-256 values are identical: %1.").arg(a.rawSha.left(64)), a.rawSha, b.rawSha);
    } else {
        // Compare content sections regardless of architecture only for evidence counting, not equivalence.
        QMap<QString, SectionFeature> aSections;
        QMap<QString, SectionFeature> bSections;
        int aContent = 0;
        int bContent = 0;
        for (const SectionFeature &s : a.sections) {
            if (s.metadata || s.sha256.isEmpty() || s.sha256.startsWith(QStringLiteral("nobits:")) || s.size <= 0)
                continue;
            aSections.insert(s.name, s);
            ++aContent;
        }
        for (const SectionFeature &s : b.sections) {
            if (s.metadata || s.sha256.isEmpty() || s.sha256.startsWith(QStringLiteral("nobits:")) || s.size <= 0)
                continue;
            bSections.insert(s.name, s);
            ++bContent;
        }
        QSet<QString> aNames;
        QSet<QString> bNames;
        for (auto it = aSections.constBegin(); it != aSections.constEnd(); ++it)
            aNames.insert(it.key());
        for (auto it = bSections.constBegin(); it != bSections.constEnd(); ++it)
            bNames.insert(it.key());
        int sameNameMatched = 0;
        int changed = 0;
        qint64 matchedContentBytes = 0;
        qint64 totalContentBytes = 0;
        qint64 matchedExecutableBytes = 0;
        qint64 totalExecutableBytes = 0;
        QStringList matchedNames;
        QStringList changedNames;
        for (const SectionFeature &s : a.sections) {
            if (!s.metadata && !s.sha256.startsWith(QStringLiteral("nobits:")) && s.size > 0) {
                totalContentBytes += s.size;
                if (s.executable)
                    totalExecutableBytes += s.size;
            }
        }
        for (const QString &name : aNames) {
            const SectionFeature sa = aSections.value(name);
            if (!bSections.contains(name)) {
                ++r.removedSections;
                continue;
            }
            const SectionFeature sb = bSections.value(name);
            if (sa.sha256 == sb.sha256) {
                ++sameNameMatched;
                matchedContentBytes += std::min(sa.size, sb.size);
                if (sa.executable || sb.executable)
                    matchedExecutableBytes += std::min(sa.size, sb.size);
                if (matchedNames.size() < 8)
                    matchedNames.append(name);
                addEvidence(r, maxEvidence, QStringLiteral("section_hash"),
                            trSim("Section '%1' content SHA-256 matches (%2; %3 bytes%4).")
                                .arg(name.left(80), sa.sha256.left(16))
                                .arg(sa.size)
                                .arg(sa.executable ? trSim(", executable") : QString()),
                            sa.sha256, sb.sha256);
            } else {
                ++changed;
                if (changedNames.size() < 8)
                    changedNames.append(name);
                addEvidence(r, maxEvidence, QStringLiteral("section_hash"),
                            trSim("Section '%1' exists in both executables but its content hash differs.").arg(name.left(80)),
                            sa.sha256, sb.sha256);
            }
        }
        for (const QString &name : bNames) {
            if (!aSections.contains(name))
                ++r.addedSections;
        }
        // Detect content preserved under a renamed/moved section by hash.
        int crossNameMatched = 0;
        for (auto it = aSections.constBegin(); it != aSections.constEnd(); ++it) {
            if (bSections.contains(it.key()))
                continue;
            for (auto bt = bSections.constBegin(); bt != bSections.constEnd(); ++bt) {
                if (aSections.contains(bt.key()))
                    continue;
                if (!it.value().sha256.isEmpty() && it.value().sha256 == bt.value().sha256) {
                    ++crossNameMatched;
                    matchedContentBytes += std::min(it.value().size, bt.value().size);
                    if (it.value().executable || bt.value().executable)
                        matchedExecutableBytes += std::min(it.value().size, bt.value().size);
                    if (r.evidence.size() < maxEvidence)
                        addEvidence(r, maxEvidence, QStringLiteral("section_hash"),
                                    trSim("Section content hash matches across renamed sections '%1' and '%2'.").arg(it.key().left(60), bt.key().left(60)),
                                    it.value().sha256, bt.value().sha256);
                    break;
                }
            }
        }
        r.matchedContentSections = sameNameMatched + crossNameMatched;
        r.changedContentSections = changed;
        const int unionSections = std::max(1, aContent + bContent - r.matchedContentSections);
        r.sectionOverlap = static_cast<double>(r.matchedContentSections) / static_cast<double>(unionSections);
        const bool significantExecutableMatch = matchedExecutableBytes >= 64 && totalExecutableBytes > 0 &&
                                                matchedExecutableBytes * 2 >= totalExecutableBytes;
        Q_UNUSED(matchedNames);
        Q_UNUSED(changedNames);

        QSet<QString> filteredAImport = a.imports;
        QSet<QString> filteredBImport = b.imports;
        for (const QString &s : a.imports) {
            if (s.startsWith(QLatin1Char('_')))
                filteredAImport.remove(s);
        }
        for (const QString &s : b.imports) {
            if (s.startsWith(QLatin1Char('_')))
                filteredBImport.remove(s);
        }
        const QSet<QString> sharedExports = setIntersection(a.exports, b.exports);
        const QSet<QString> sharedImports = setIntersection(filteredAImport, filteredBImport);
        const QSet<QString> sharedLibraries = setIntersection(a.libraries, b.libraries);
        r.sharedImports = static_cast<int>(sharedImports.size());
        r.sharedExports = static_cast<int>(sharedExports.size());
        r.sharedLibraries = static_cast<int>(sharedLibraries.size());
        const int importUnion = std::max(1, static_cast<int>(setUnion(filteredAImport, filteredBImport).size()));
        const int exportUnion = std::max(1, static_cast<int>(setUnion(a.exports, b.exports).size()));
        r.symbolOverlap = static_cast<double>(r.sharedExports + r.sharedImports) /
                          static_cast<double>(importUnion + exportUnion > 0 ? importUnion + exportUnion : 1);

        const QString normA = a.normalizedHash.isEmpty() ? QString() : a.normalizedHash;
        const QString normB = b.normalizedHash.isEmpty() ? QString() : b.normalizedHash;

        if (r.sameArchitecture && !normA.isEmpty() && normA == normB && aContent > 0) {
            r.level = SimilarityLevel::ExactNormalizedContent;
            addEvidence(r, maxEvidence, QStringLiteral("normalized_content_hash"),
                        trSim("Normalized content SHA-256 values are identical (%1) while full-file hashes differ (layout/metadata or symbol-table difference).")
                            .arg(normA.left(64)),
                        normA, normB);
        } else if (r.sameArchitecture && significantExecutableMatch) {
            r.level = SimilarityLevel::StructuralSimilarity;
            addEvidence(r, maxEvidence, QStringLiteral("section_summary"),
                        trSim("Section content evidence: %1 matched, %2 changed, %3 added, %4 removed (section overlap %5; matched executable bytes %6 of %7).")
                            .arg(r.matchedContentSections)
                            .arg(r.changedContentSections)
                            .arg(r.addedSections)
                            .arg(r.removedSections)
                            .arg(QString::number(r.sectionOverlap, 'f', 2))
                            .arg(matchedExecutableBytes)
                            .arg(totalExecutableBytes));
        }
        // Symbol and library evidence is reported alongside content/section evidence so
        // imported-function-level results always explain which shared symbols contributed.
        if (r.sharedExports > 0)
            addEvidence(r, maxEvidence, QStringLiteral("export_symbol"),
                        trSim("Shared exported symbol names (%1): %2").arg(r.sharedExports).arg(shortSetList(sharedExports, 10)),
                        shortSetList(sharedExports, 10), shortSetList(sharedExports, 10));
        if (r.sharedImports > 0)
            addEvidence(r, maxEvidence, QStringLiteral("import_symbol"),
                        trSim("Shared imported symbol names (%1): %2").arg(r.sharedImports).arg(shortSetList(sharedImports, 10)),
                        shortSetList(sharedImports, 10), shortSetList(sharedImports, 10));
        if (r.sharedLibraries > 0)
            addEvidence(r, maxEvidence, QStringLiteral("library_dependency"),
                        trSim("Shared library dependencies (%1): %2").arg(r.sharedLibraries).arg(shortSetList(sharedLibraries, 10)),
                        shortSetList(sharedLibraries, 10), shortSetList(sharedLibraries, 10));

        if (r.level != SimilarityLevel::ExactNormalizedContent && r.level != SimilarityLevel::StructuralSimilarity) {
            const bool sameBuild = !a.buildId.isEmpty() && a.buildId == b.buildId;
            const bool sameSoname = !a.soname.isEmpty() && a.soname == b.soname;
            const bool similarSize = r.sizeRatio >= 0.95 && oldArtifact.size > 0 && newArtifact.size > 0;
            const bool sharedLayout = !aSections.isEmpty() && aNames == bNames;
            if (sameBuild) {
                addEvidence(r, maxEvidence, QStringLiteral("build_id"),
                            trSim("Build identifier metadata is identical (%1); this does not prove the same source revision.").arg(a.buildId.left(80)),
                            a.buildId, b.buildId);
            }
            if (sameSoname)
                addEvidence(r, maxEvidence, QStringLiteral("soname"), trSim("Shared library soname metadata: %1.").arg(a.soname.left(120)), a.soname, b.soname);
            if (sharedLayout)
                addEvidence(r, maxEvidence, QStringLiteral("section_layout"),
                            trSim("Content section name layout matches (%1 sections) but section content hashes do not fully match.").arg(aNames.size()));
            if (similarSize && (sharedLayout || r.sharedLibraries > 0))
                addEvidence(r, maxEvidence, QStringLiteral("size_ratio"), trSim("Executable sizes are within 5% (%1 vs %2 bytes).").arg(oldArtifact.size).arg(newArtifact.size));

            const bool nonExecutableContentMatched = r.matchedContentSections > 0 && matchedContentBytes >= 64;
            if (nonExecutableContentMatched && r.evidence.size() < maxEvidence)
                addEvidence(r, maxEvidence, QStringLiteral("section_summary"),
                            trSim("Non-executable content sections matched (%1 section(s), %2 bytes) without a significant executable-section match; this is weaker than structural code evidence.")
                                .arg(r.matchedContentSections)
                                .arg(matchedContentBytes));
            if (r.sameArchitecture && !r.byteIdentical) {
                const bool strongExports = r.sharedExports > 0 && !a.exports.isEmpty() && !b.exports.isEmpty();
                const bool strongImports = r.sharedImports >= 3 && r.symbolOverlap >= 0.6 &&
                                           r.sharedLibraries >= 1 && r.sizeRatio >= 0.8;
                if (strongExports || strongImports) {
                    r.level = SimilarityLevel::ImportedFunctionSimilarity;
                } else if (sameBuild || sameSoname || (r.sharedExports + r.sharedImports > 0) || r.sharedLibraries > 0) {
                    r.level = SimilarityLevel::MetadataSimilarity;
                } else if (nonExecutableContentMatched || (sharedLayout && similarSize)) {
                    r.level = SimilarityLevel::PartialMatchEvidence;
                } else {
                    r.level = SimilarityLevel::Inconclusive;
                }
            } else if (!r.sameArchitecture) {
                // Cross-architecture: metadata-level only, never instruction equivalence.
                if (sameBuild || sameSoname || r.sharedExports > 0 || r.sharedImports > 0 || r.sharedLibraries > 0 ||
                    (!a.format.isEmpty() && a.format == b.format && r.sizeRatio >= 0.95 && sharedLayout)) {
                    r.level = SimilarityLevel::MetadataSimilarity;
                    addEvidence(r, maxEvidence, QStringLiteral("cross_architecture_limit"),
                                trSim("Cross-architecture comparison is metadata-level only; matching instructions are not compared."));
                } else {
                    r.level = SimilarityLevel::Inconclusive;
                }
            } else {
                r.level = SimilarityLevel::Inconclusive;
            }
        }
    }

    r.levelKey = similarityLevelKey(r.level);
    r.levelLabel = similarityLevelLabel(r.level);
    if (r.level == SimilarityLevel::Inconclusive) {
        r.summary = trSim("No matching content, section, symbol or build metadata evidence was found within the supported comparison classes.");
        r.limitation += QLatin1Char(' ') + trSim("An inconclusive result means this metadata comparison found no evidence; it does not prove unrelated origin.");
    } else {
        r.summary = trSim("%1 (%2): %3 evidence item(s).")
                        .arg(r.levelLabel, r.levelKey)
                        .arg(r.evidenceDetails.size());
    }
    return r;
}

ExecutableSimilarityResult compareExecutablePayloadsSimilarity(const QByteArray &oldPayload, const QByteArray &newPayload,
                                                               const CancellationToken &token)
{
    ExecutableSimilarityResult r;
    const NormalizedExecutable a = normalizeExecutable(
        Bytes(reinterpret_cast<const uint8_t *>(oldPayload.constData()), static_cast<size_t>(oldPayload.size())), token);
    const NormalizedExecutable b = normalizeExecutable(
        Bytes(reinterpret_cast<const uint8_t *>(newPayload.constData()), static_cast<size_t>(newPayload.size())), token);
    if (!a.ok || !b.ok) {
        r.ok = false;
        r.error = trSim("At least one executable payload could not be normalized for comparison.");
        r.levelKey = similarityLevelKey(SimilarityLevel::Inconclusive);
        r.levelLabel = similarityLevelLabel(SimilarityLevel::Inconclusive);
        return r;
    }
    CorpusArtifactRecord oa = artifactFromNormalized(a);
    CorpusArtifactRecord ob = artifactFromNormalized(b);
    oa.size = static_cast<uint64_t>(oldPayload.size());
    ob.size = static_cast<uint64_t>(newPayload.size());
    return compareExecutableMetadata(oa, ob, token);
}

namespace {

struct IndexedFeatures {
    CorpusArtifactRecord artifact;
    Features features;
};

QMap<QString, QVector<int>> buildTokenIndex(const QVector<IndexedFeatures> &items, int maxPostings, bool forPairs)
{
    QMap<QString, QVector<int>> index;
    index.clear();
    for (int i = 0; i < items.size(); ++i) {
        const Features &f = items[i].features;
        QSet<QString> tokens;
        if (!f.rawSha.isEmpty())
            tokens.insert(QStringLiteral("h:") + f.rawSha);
        if (!f.normalizedHash.isEmpty())
            tokens.insert(QStringLiteral("n:") + f.normalizedHash);
        if (!f.buildId.isEmpty())
            tokens.insert(QStringLiteral("b:") + f.buildId.left(160));
        if (!f.soname.isEmpty())
            tokens.insert(QStringLiteral("o:") + f.soname.left(160));
        for (const SectionFeature &s : f.sections) {
            if (!s.metadata && !s.sha256.isEmpty())
                tokens.insert(QStringLiteral("s:") + s.sha256);
        }
        for (const QString &e : f.exports) {
            if (tokens.size() >= 512)
                break;
            tokens.insert(QStringLiteral("e:") + e);
        }
        for (const QString &im : f.imports) {
            if (tokens.size() >= 768)
                break;
            tokens.insert(QStringLiteral("x:") + im);
        }
        for (const QString &lib : f.libraries)
            tokens.insert(QStringLiteral("l:") + lib);
        if (forPairs) {
            QStringList layout;
            for (const SectionFeature &s : f.sections) {
                if (!s.metadata && !s.sha256.isEmpty())
                    layout.append(s.name);
            }
            layout.sort();
            if (!layout.isEmpty())
                tokens.insert(QStringLiteral("y:") + f.arch + QLatin1Char('|') + f.format + QLatin1Char('|') + layout.join(QLatin1Char(',')));
        }
        for (const QString &t : tokens) {
            QVector<int> &list = index[t];
            if (list.size() < maxPostings)
                list.append(i);
        }
    }
    return index;
}

bool sameFirmware(const CorpusArtifactRecord &a, const CorpusArtifactRecord &b)
{
    return a.firmwareSha == b.firmwareSha && !a.firmwareSha.isEmpty();
}

} // namespace

QVector<ExecutableSimilarityResult> findSimilarExecutables(const CorpusIndex &corpus, const QString &targetSha256,
                                                           const ExecutableSimilarityOptions &options, QString *error,
                                                           const CancellationToken &token)
{
    QVector<ExecutableSimilarityResult> results;
    if (!corpus.isOpen()) {
        if (error)
            *error = trSim("Corpus is not open.");
        return results;
    }
    const QString targetSha = targetSha256.trimmed().toLower();
    const QVector<CorpusArtifactRecord> all = corpus.executableArtifacts(20000, error);
    if (all.isEmpty())
        return results;
    QVector<IndexedFeatures> items;
    items.reserve(all.size());
    int targetIndex = -1;
    for (int i = 0; i < all.size(); ++i) {
        IndexedFeatures item;
        item.artifact = all[i];
        item.features = parseFeatures(all[i]);
        items.append(item);
        if (targetIndex < 0 && all[i].sha256.compare(targetSha, Qt::CaseInsensitive) == 0)
            targetIndex = i;
    }
    if (targetIndex < 0) {
        if (error)
            *error = trSim("Target executable artifact SHA-256 is not indexed in this corpus: %1").arg(targetSha.left(64));
        return results;
    }
    const int maxPostings = std::clamp(options.maxPostingsPerToken, 1, 512);
    const int maxCandidates = std::clamp(options.maxCandidates, 1, 2000);
    const int maxResults = std::clamp(options.maxResults, 1, 2000);
    const int maxPairs = std::clamp(options.maxPairs, 1, 10000);
    const QMap<QString, QVector<int>> index = buildTokenIndex(items, maxPostings, false);
    const Features &tf = items[targetIndex].features;
    QSet<QString> targetTokens;
    if (!tf.rawSha.isEmpty())
        targetTokens.insert(QStringLiteral("h:") + tf.rawSha);
    if (!tf.normalizedHash.isEmpty())
        targetTokens.insert(QStringLiteral("n:") + tf.normalizedHash);
    if (!tf.buildId.isEmpty())
        targetTokens.insert(QStringLiteral("b:") + tf.buildId.left(160));
    if (!tf.soname.isEmpty())
        targetTokens.insert(QStringLiteral("o:") + tf.soname.left(160));
    for (const SectionFeature &s : tf.sections) {
        if (!s.metadata && !s.sha256.isEmpty())
            targetTokens.insert(QStringLiteral("s:") + s.sha256);
    }
    for (const QString &e : tf.exports)
        targetTokens.insert(QStringLiteral("e:") + e);
    for (const QString &im : tf.imports)
        targetTokens.insert(QStringLiteral("x:") + im);
    for (const QString &lib : tf.libraries)
        targetTokens.insert(QStringLiteral("l:") + lib);
    QHash<int, int> scores;
    for (const QString &t : targetTokens) {
        const QVector<int> postings = index.value(t);
        for (int idx : postings) {
            if (idx == targetIndex)
                continue;
            if (options.crossFirmwareOnly && sameFirmware(items[idx].artifact, items[targetIndex].artifact))
                continue;
            scores[idx] += 1;
        }
    }
    QVector<QPair<int, int>> ranked; // candidate index, score
    ranked.reserve(scores.size());
    for (auto it = scores.constBegin(); it != scores.constEnd(); ++it)
        ranked.append({it.key(), it.value()});
    std::sort(ranked.begin(), ranked.end(), [&](const QPair<int, int> &x, const QPair<int, int> &y) {
        if (x.second != y.second)
            return x.second > y.second;
        const IndexedFeatures &ix = items[x.first];
        const IndexedFeatures &iy = items[y.first];
        const QString kx = ix.artifact.firmwareSha + QLatin1Char('|') + ix.artifact.sha256 + QLatin1Char('|') + ix.artifact.path;
        const QString ky = iy.artifact.firmwareSha + QLatin1Char('|') + iy.artifact.sha256 + QLatin1Char('|') + iy.artifact.path;
        return kx < ky;
    });
    if (ranked.size() > maxCandidates)
        ranked.resize(maxCandidates);
    QSet<QString> emittedContentKeys;
    for (const auto &pair : ranked) {
        token.throwIfCancelled();
        const QString contentKey = items[pair.first].artifact.firmwareSha + QLatin1Char('|') + items[pair.first].artifact.sha256;
        if (emittedContentKeys.contains(contentKey))
            continue;
        ExecutableSimilarityResult r = compareExecutableMetadata(items[targetIndex].artifact, items[pair.first].artifact, token);
        if (r.level != SimilarityLevel::Inconclusive) {
            emittedContentKeys.insert(contentKey);
            results.append(r);
        }
    }
    std::sort(results.begin(), results.end(), [](const ExecutableSimilarityResult &x, const ExecutableSimilarityResult &y) {
        const int rx = similarityLevelRank(x.level);
        const int ry = similarityLevelRank(y.level);
        if (rx != ry)
            return rx > ry;
        if (x.evidenceDetails.size() != y.evidenceDetails.size())
            return x.evidenceDetails.size() > y.evidenceDetails.size();
        if (x.newFirmwareSha != y.newFirmwareSha)
            return x.newFirmwareSha < y.newFirmwareSha;
        if (x.newSha256 != y.newSha256)
            return x.newSha256 < y.newSha256;
        return x.newPath < y.newPath;
    });
    if (results.size() > maxResults)
        results.resize(maxResults);
    Q_UNUSED(maxPairs);
    return results;
}

QVector<ExecutableSimilarityResult> findSimilarExecutablePairs(const CorpusIndex &corpus,
                                                               const ExecutableSimilarityOptions &options,
                                                               QString *error, const CancellationToken &token)
{
    QVector<ExecutableSimilarityResult> results;
    if (!corpus.isOpen()) {
        if (error)
            *error = trSim("Corpus is not open.");
        return results;
    }
    const QVector<CorpusArtifactRecord> all = corpus.executableArtifacts(20000, error);
    if (all.size() < 2)
        return results;
    QVector<IndexedFeatures> items;
    items.reserve(all.size());
    for (const CorpusArtifactRecord &a : all) {
        IndexedFeatures item;
        item.artifact = a;
        item.features = parseFeatures(a);
        items.append(item);
    }
    const int maxPostings = std::clamp(options.maxPostingsPerToken, 1, 512);
    const int maxPairs = std::clamp(options.maxPairs, 1, 10000);
    const int maxResults = std::clamp(options.maxResults, 1, 2000);
    QMap<QString, QVector<int>> index = buildTokenIndex(items, maxPostings, true);
    // Process most specific tokens first so common dependencies do not consume the pair budget.
    QVector<QPair<int, QString>> tokens;
    tokens.reserve(index.size());
    for (auto it = index.constBegin(); it != index.constEnd(); ++it) {
        if (it.value().size() >= 2)
            tokens.append({it.value().size(), it.key()});
    }
    std::sort(tokens.begin(), tokens.end(), [](const QPair<int, QString> &x, const QPair<int, QString> &y) {
        if (x.first != y.first)
            return x.first < y.first;
        return x.second < y.second;
    });
    const qint64 n = items.size();
    QSet<qint64> seenPairs;
    QVector<QPair<int, int>> pairList;
    for (const auto &tok : tokens) {
        if (pairList.size() >= maxPairs)
            break;
        const QVector<int> &postings = index.value(tok.second);
        for (int i = 0; i < postings.size() && pairList.size() < maxPairs; ++i) {
            for (int j = i + 1; j < postings.size() && pairList.size() < maxPairs; ++j) {
                const int lo = std::min(postings[i], postings[j]);
                const int hi = std::max(postings[i], postings[j]);
                if (lo == hi)
                    continue;
                if (options.crossFirmwareOnly && sameFirmware(items[lo].artifact, items[hi].artifact))
                    continue;
                const qint64 key = static_cast<qint64>(lo) * n + static_cast<qint64>(hi);
                if (seenPairs.contains(key))
                    continue;
                seenPairs.insert(key);
                pairList.append({lo, hi});
            }
        }
    }
    QSet<QString> emittedPairs;
    for (const auto &pair : pairList) {
        token.throwIfCancelled();
        const QString sa = items[pair.first].artifact.sha256;
        const QString sb = items[pair.second].artifact.sha256;
        const QString pairKey = sa <= sb ? sa + QLatin1Char('|') + sb : sb + QLatin1Char('|') + sa;
        if (emittedPairs.contains(pairKey))
            continue;
        ExecutableSimilarityResult r = compareExecutableMetadata(items[pair.first].artifact, items[pair.second].artifact, token);
        if (r.level != SimilarityLevel::Inconclusive) {
            emittedPairs.insert(pairKey);
            results.append(r);
        }
    }
    std::sort(results.begin(), results.end(), [](const ExecutableSimilarityResult &x, const ExecutableSimilarityResult &y) {
        const int rx = similarityLevelRank(x.level);
        const int ry = similarityLevelRank(y.level);
        if (rx != ry)
            return rx > ry;
        if (x.evidenceDetails.size() != y.evidenceDetails.size())
            return x.evidenceDetails.size() > y.evidenceDetails.size();
        const QString kx = x.oldFirmwareSha + x.oldSha256 + x.newFirmwareSha + x.newSha256;
        const QString ky = y.oldFirmwareSha + y.oldSha256 + y.newFirmwareSha + y.newSha256;
        return kx < ky;
    });
    if (results.size() > maxResults)
        results.resize(maxResults);
    return results;
}

QJsonObject executableSimilarityToJson(const ExecutableSimilarityResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("level"), r.levelKey);
    o.insert(QStringLiteral("levelLabel"), r.levelLabel);
    o.insert(QStringLiteral("levelRank"), similarityLevelRank(r.level));
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("oldSha256"), r.oldSha256);
    o.insert(QStringLiteral("newSha256"), r.newSha256);
    o.insert(QStringLiteral("oldFirmwareSha"), r.oldFirmwareSha);
    o.insert(QStringLiteral("newFirmwareSha"), r.newFirmwareSha);
    o.insert(QStringLiteral("oldPath"), r.oldPath);
    o.insert(QStringLiteral("newPath"), r.newPath);
    o.insert(QStringLiteral("oldFormat"), r.oldFormat);
    o.insert(QStringLiteral("newFormat"), r.newFormat);
    o.insert(QStringLiteral("oldArchitecture"), r.oldArchitecture);
    o.insert(QStringLiteral("newArchitecture"), r.newArchitecture);
    o.insert(QStringLiteral("sameArchitecture"), r.sameArchitecture);
    o.insert(QStringLiteral("instructionComparisonPerformed"), r.instructionComparisonPerformed);
    o.insert(QStringLiteral("byteIdentical"), r.byteIdentical);
    o.insert(QStringLiteral("matchedContentSections"), r.matchedContentSections);
    o.insert(QStringLiteral("changedContentSections"), r.changedContentSections);
    o.insert(QStringLiteral("addedSections"), r.addedSections);
    o.insert(QStringLiteral("removedSections"), r.removedSections);
    o.insert(QStringLiteral("sharedImports"), r.sharedImports);
    o.insert(QStringLiteral("sharedExports"), r.sharedExports);
    o.insert(QStringLiteral("sharedLibraries"), r.sharedLibraries);
    o.insert(QStringLiteral("sectionOverlap"), r.sectionOverlap);
    o.insert(QStringLiteral("symbolOverlap"), r.symbolOverlap);
    o.insert(QStringLiteral("sizeRatio"), r.sizeRatio);
    o.insert(QStringLiteral("evidence"), QJsonArray::fromStringList(r.evidence));
    QJsonArray details;
    for (const SimilarityEvidence &e : r.evidenceDetails) {
        details.append(QJsonObject{{QStringLiteral("kind"), e.kind},
                                   {QStringLiteral("detail"), e.detail},
                                   {QStringLiteral("oldValue"), e.oldValue},
                                   {QStringLiteral("newValue"), e.newValue}});
    }
    o.insert(QStringLiteral("evidenceDetails"), details);
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

QJsonObject executableSimilarityReportToJson(const QVector<ExecutableSimilarityResult> &results, const QString &schema)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), schema);
    o.insert(QStringLiteral("ok"), true);
    o.insert(QStringLiteral("resultCount"), static_cast<int>(results.size()));
    QJsonObject counts;
    for (const ExecutableSimilarityResult &r : results) {
        const QString key = r.levelKey.isEmpty() ? similarityLevelKey(r.level) : r.levelKey;
        counts.insert(key, counts.value(key).toInt() + 1);
    }
    o.insert(QStringLiteral("levelCounts"), counts);
    QJsonArray arr;
    for (const ExecutableSimilarityResult &r : results)
        arr.append(executableSimilarityToJson(r));
    o.insert(QStringLiteral("results"), arr);
    o.insert(QStringLiteral("limitation"), trSim("Similarity levels summarize inspectable static evidence only. Identical bytes or shared symbols are not behavioral equivalence, source provenance or vulnerability proof."));
    return o;
}

} // namespace fs
