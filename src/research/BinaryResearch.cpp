#include "research/BinaryResearch.h"

#include "comparison/ExecutableCompare.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMap>
#include <QSet>
#include <QSqlQuery>

#include <algorithm>
#include <cmath>
#include <limits>

namespace fs {
namespace {

QString trBi(const char *text)
{
    return QCoreApplication::translate("BinaryResearch", text);
}

constexpr int kMaxFeatureSections = 512;
constexpr int kMaxFeatureSymbols = 4096;
constexpr int kMaxFeatureLibraries = 512;
constexpr int kMaxIndexedTokensPerRecord = 2048;
constexpr int kMaxPostingsPerTokenStored = 1024;
constexpr int kMaxExactGroupArtifacts = 128;
constexpr int kExactFailureLimit = 64;

bool validSha256(const QString &text)
{
    if (text.size() != 64)
        return false;
    for (const QChar c : text) {
        const ushort u = c.unicode();
        if (!((u >= '0' && u <= '9') || (u >= 'a' && u <= 'f')))
            return false;
    }
    return true;
}

QStringList boundedStringArray(const QJsonValue &value, int maxItems, int maxLength = 240)
{
    QStringList out;
    if (!value.isArray())
        return out;
    for (const QJsonValue &v : value.toArray()) {
        if (out.size() >= maxItems)
            break;
        if (!v.isString())
            continue;
        const QString s = v.toString().trimmed().left(maxLength);
        if (!s.isEmpty() && !out.contains(s))
            out.append(s);
    }
    return out;
}

QStringList boundedUniqueSorted(QStringList values, int maxItems)
{
    QStringList out;
    QSet<QString> seen;
    for (const QString &raw : values) {
        if (out.size() >= maxItems)
            break;
        const QString s = raw.trimmed();
        if (s.isEmpty() || s.size() > 260 || seen.contains(s))
            continue;
        seen.insert(s);
        out.append(s);
    }
    out.sort();
    return out;
}

bool isMetadataSectionName(const QString &name)
{
    const QString n = name.toLower();
    return n.startsWith(QStringLiteral(".debug")) || n.startsWith(QStringLiteral(".zdebug")) ||
           n.startsWith(QStringLiteral(".note")) || n == QStringLiteral(".comment") ||
           n == QStringLiteral(".gcc.command.line") || n == QStringLiteral(".symtab") ||
           n == QStringLiteral(".strtab") || n == QStringLiteral(".shstrtab") ||
           n.startsWith(QStringLiteral(".gnu_debuglink")) || n.startsWith(QStringLiteral(".gnu_debugaltlink")) ||
           n == QStringLiteral(".dynstr") || n == QStringLiteral(".dynsym") || n == QStringLiteral(".hash") ||
           n == QStringLiteral(".gnu.hash") || n.startsWith(QStringLiteral(".rela.")) ||
           n.startsWith(QStringLiteral(".rel.")) || n.startsWith(QStringLiteral(".llvm"));
}

bool normalizedContentHashValid(const QString &hash)
{
    return validSha256(hash);
}

QString computeNormalizedContentHash(const NormalizedExecutable &norm)
{
    int contentSections = 0;
    for (const NormalizedSection &s : norm.sections) {
        if (!s.metadata && !s.sha256.isEmpty() && !isMetadataSectionName(s.name) && s.size > 0 &&
            !s.sha256.startsWith(QStringLiteral("nobits:")) && !s.sha256.startsWith(QStringLiteral("unmapped:")))
            ++contentSections;
    }
    QStringList segmentTokens;
    if (contentSections == 0) {
        for (const NormalizedSegment &seg : norm.segments) {
            if (seg.type == 1 && seg.size > 0 && validSha256(seg.sha256))
                segmentTokens.append(QStringLiteral("PT_LOAD:") + seg.sha256);
        }
    }
    if (contentSections == 0 && segmentTokens.isEmpty())
        return {}; // no supported content-section/segment evidence: an empty digest would falsely identify unrelated binaries
    QCryptographicHash h(QCryptographicHash::Sha256);
    h.addData(norm.formatKey.toUtf8());
    h.addData("|");
    h.addData(norm.architecture.toUtf8());
    h.addData("|");
    h.addData(QByteArray::number(norm.bits));
    h.addData("|");
    h.addData(norm.endianness.toUtf8());
    for (const NormalizedSection &s : norm.sections) {
        if (s.metadata || s.sha256.isEmpty() || isMetadataSectionName(s.name) || s.size == 0 ||
            s.sha256.startsWith(QStringLiteral("nobits:")) || s.sha256.startsWith(QStringLiteral("unmapped:")))
            continue;
        h.addData("|");
        h.addData(s.name.toUtf8());
        h.addData(":");
        h.addData(s.sha256.toUtf8());
    }
    if (contentSections == 0) {
        h.addData("|basis:pt_load_segments");
        for (const QString &t : segmentTokens) {
            h.addData("|");
            h.addData(t.toUtf8());
        }
    }
    return QString::fromLatin1(h.result().toHex());
}

bool isBoilerplateImportedSymbol(const QString &name)
{
    return name.startsWith(QLatin1Char('_')) || name.isEmpty() || name.size() > 220;
}

bool isBoilerplateExportedSymbol(const QString &name)
{
    if (name.isEmpty() || name.size() > 220 || name.startsWith(QLatin1Char('_')))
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

QString normalizeLibraryName(const QString &raw, bool peStyle)
{
    QString s = raw.trimmed();
    if (s.startsWith(QStringLiteral("lib:")))
        s = s.mid(4).trimmed();
    const qsizetype bang = s.indexOf(QLatin1Char('!'));
    if (bang > 0)
        s = s.left(bang);
    const qsizetype slash = s.lastIndexOf(QLatin1Char('/'));
    if (slash >= 0)
        s = s.mid(slash + 1);
    if (peStyle || s.endsWith(QStringLiteral(".dll"), Qt::CaseInsensitive))
        s = s.toLower();
    s = s.trimmed().left(200);
    return s;
}

QStringList extractLibraryNames(const QStringList &rawImports, const QStringList &needed, bool peStyle)
{
    QStringList libs;
    auto add = [&](const QString &raw) {
        if (libs.size() >= kMaxFeatureLibraries)
            return;
        const QString lib = normalizeLibraryName(raw, peStyle);
        if (!lib.isEmpty() && !libs.contains(lib))
            libs.append(lib);
    };
    for (const QString &n : needed)
        add(n);
    for (const QString &raw : rawImports) {
        if (raw.startsWith(QStringLiteral("lib:"))) {
            add(raw);
            continue;
        }
        if (raw.startsWith(QStringLiteral("sym:")))
            continue;
        const qsizetype bang = raw.indexOf(QLatin1Char('!'));
        if (bang > 0)
            add(raw.left(bang));
    }
    libs.sort();
    return libs;
}

QStringList extractImportedSymbols(const QStringList &rawImports)
{
    QStringList symbols;
    QSet<QString> seen;
    for (const QString &raw : rawImports) {
        if (symbols.size() >= kMaxFeatureSymbols)
            break;
        QString s = raw.trimmed();
        if (s.startsWith(QStringLiteral("lib:")))
            continue;
        if (s.startsWith(QStringLiteral("sym:")))
            s = s.mid(4);
        else if (s.contains(QLatin1Char('!')))
            s = s.section(QLatin1Char('!'), 1);
        s = s.trimmed().left(220);
        if (s.isEmpty() || seen.contains(s))
            continue;
        seen.insert(s);
        symbols.append(s);
    }
    symbols.sort();
    return symbols;
}

QStringList extractExportedSymbols(const QStringList &rawExports)
{
    QStringList symbols;
    QSet<QString> seen;
    for (const QString &raw : rawExports) {
        if (symbols.size() >= kMaxFeatureSymbols)
            break;
        QString s = raw.trimmed();
        if (s.startsWith(QStringLiteral("sym:")))
            s = s.mid(4);
        if (s.contains(QLatin1Char('!')))
            s = s.section(QLatin1Char('!'), 1);
        s = s.trimmed().left(220);
        if (s.isEmpty() || seen.contains(s))
            continue;
        seen.insert(s);
        symbols.append(s);
    }
    symbols.sort();
    return symbols;
}

int sizeBucket(uint64_t size)
{
    if (size == 0)
        return 0;
    int bucket = 0;
    while (size > 1 && bucket < 62) {
        size >>= 1;
        ++bucket;
    }
    return bucket + 1; // 0 reserved for zero size
}

QString contentBasisFor(const BinaryFeatureRecord &record)
{
    if (!record.contentIdentityBasis.isEmpty())
        return record.contentIdentityBasis;
    for (const BinarySectionFeature &s : record.sections) {
        if (!s.metadata && !isMetadataSectionName(s.name) && s.size > 0 && validSha256(s.sha256) &&
            !s.sha256.startsWith(QStringLiteral("nobits:")) && !s.sha256.startsWith(QStringLiteral("unmapped:")))
            return QStringLiteral("sections");
    }
    for (const BinarySegmentFeature &seg : record.segments) {
        if (seg.type == 1 && seg.size > 0 && validSha256(seg.sha256))
            return QStringLiteral("pt_load_segments");
    }
    return QStringLiteral("unavailable");
}

QStringList tokensForRecord(const BinaryFeatureRecord &record, const QString &dimension)
{
    QStringList out;
    const bool useSegments = contentBasisFor(record) == QStringLiteral("pt_load_segments");
    if (dimension == QStringLiteral("section_content")) {
        if (useSegments) {
            for (const BinarySegmentFeature &seg : record.segments) {
                if (out.size() >= kMaxFeatureSections)
                    break;
                if (seg.type != 1 || seg.size == 0 || !validSha256(seg.sha256))
                    continue;
                if (!out.contains(seg.sha256))
                    out.append(seg.sha256);
            }
        } else {
            for (const BinarySectionFeature &s : record.sections) {
                if (out.size() >= kMaxFeatureSections)
                    break;
                if (s.metadata || isMetadataSectionName(s.name) || s.size == 0 || s.sha256.isEmpty() ||
                    s.sha256.startsWith(QStringLiteral("nobits:")) || s.sha256.startsWith(QStringLiteral("unmapped:")))
                    continue;
                if (validSha256(s.sha256) && !out.contains(s.sha256))
                    out.append(s.sha256);
            }
        }
    } else if (dimension == QStringLiteral("section_layout")) {
        if (useSegments) {
            for (const BinarySegmentFeature &seg : record.segments) {
                if (out.size() >= kMaxFeatureSections)
                    break;
                if (seg.type != 1 || seg.size == 0)
                    continue;
                const QString token = QStringLiteral("PT_LOAD|b%1|%2%3")
                                          .arg(sizeBucket(seg.size))
                                          .arg(seg.executable ? QStringLiteral("x") : QStringLiteral("d"))
                                          .arg(seg.writable ? QStringLiteral("w") : QStringLiteral("r"));
                if (!out.contains(token))
                    out.append(token);
            }
        } else {
            for (const BinarySectionFeature &s : record.sections) {
                if (out.size() >= kMaxFeatureSections)
                    break;
                if (s.metadata || isMetadataSectionName(s.name) || s.name.trimmed().isEmpty())
                    continue;
                const QString token = QStringLiteral("%1|b%2|%3%4")
                                          .arg(s.name.left(100))
                                          .arg(sizeBucket(s.size))
                                          .arg(s.executable ? QStringLiteral("x") : QStringLiteral("d"))
                                          .arg(s.writable ? QStringLiteral("w") : QStringLiteral("r"));
                if (!out.contains(token))
                    out.append(token);
            }
        }
    } else if (dimension == QStringLiteral("imports")) {
        for (const QString &s : record.importedSymbols) {
            if (out.size() >= kMaxFeatureSymbols)
                break;
            if (isBoilerplateImportedSymbol(s))
                continue;
            if (!out.contains(s))
                out.append(s);
        }
    } else if (dimension == QStringLiteral("exports")) {
        for (const QString &s : record.exportedSymbols) {
            if (out.size() >= kMaxFeatureSymbols)
                break;
            if (isBoilerplateExportedSymbol(s))
                continue;
            if (!out.contains(s))
                out.append(s);
        }
    } else if (dimension == QStringLiteral("libraries")) {
        const bool peStyle = record.formatKey.contains(QStringLiteral("pe")) || record.formatKey.contains(QStringLiteral("te"));
        for (const QString &raw : record.dependencyLibraries) {
            if (out.size() >= kMaxFeatureLibraries)
                break;
            const QString s = normalizeLibraryName(raw, peStyle);
            if (!s.isEmpty() && !out.contains(s))
                out.append(s);
        }
    } else if (dimension == QStringLiteral("build_metadata")) {
        if (!record.soname.trimmed().isEmpty() && out.size() < 16)
            out.append(QStringLiteral("soname:") + record.soname.trimmed().left(160));
        if (!record.interpreter.trimmed().isEmpty() && out.size() < 16)
            out.append(QStringLiteral("interpreter:") + record.interpreter.trimmed().left(200));
        if (!record.compilerComment.trimmed().isEmpty() && out.size() < 16) {
            QString compiler = record.compilerComment.simplified().toLower().left(200);
            out.append(QStringLiteral("compiler:") + compiler);
        }
        if (!record.buildId.trimmed().isEmpty() && out.size() < 16)
            out.append(QStringLiteral("build_id:") + record.buildId.trimmed().toLower().left(128));
    }
    out.sort();
    out.removeDuplicates();
    return out;
}

QStringList dimensionKeys()
{
    return {QStringLiteral("section_content"), QStringLiteral("section_layout"), QStringLiteral("imports"),
            QStringLiteral("exports"), QStringLiteral("libraries"), QStringLiteral("build_metadata")};
}

QString dimensionLabel(const QString &key)
{
    if (key == QStringLiteral("section_content"))
        return trBi("Supported non-metadata section content hashes");
    if (key == QStringLiteral("section_layout"))
        return trBi("Non-metadata section names, size buckets and access flags");
    if (key == QStringLiteral("imports"))
        return trBi("Normalized imported symbol identities");
    if (key == QStringLiteral("exports"))
        return trBi("Normalized exported symbol identities");
    if (key == QStringLiteral("libraries"))
        return trBi("Declared library dependencies");
    if (key == QStringLiteral("build_metadata"))
        return trBi("SONAME, interpreter, compiler and build-ID metadata tokens");
    return key;
}

double weightForDimension(const BinarySimilarityOptions &options, const QString &key)
{
    if (key == QStringLiteral("section_content"))
        return std::max(0.0, options.weightSectionContent);
    if (key == QStringLiteral("section_layout"))
        return std::max(0.0, options.weightSectionLayout);
    if (key == QStringLiteral("imports"))
        return std::max(0.0, options.weightImports);
    if (key == QStringLiteral("exports"))
        return std::max(0.0, options.weightExports);
    if (key == QStringLiteral("libraries"))
        return std::max(0.0, options.weightLibraries);
    if (key == QStringLiteral("build_metadata"))
        return std::max(0.0, options.weightBuildMetadata);
    return 0.0;
}

bool isStructuralDimension(const QString &key)
{
    return key == QStringLiteral("section_content") || key == QStringLiteral("section_layout");
}

int relationRank(const QString &relation)
{
    if (relation == QStringLiteral("exact_full_content"))
        return 9;
    if (relation == QStringLiteral("exact_normalized_content"))
        return 8;
    if (relation == QStringLiteral("exact_segment_content"))
        return 7;
    if (relation == QStringLiteral("exact_section_content"))
        return 7;
    if (relation == QStringLiteral("high_similarity_candidate"))
        return 6;
    if (relation == QStringLiteral("partial_similarity_candidate"))
        return 5;
    if (relation == QStringLiteral("cross_architecture_metadata_candidate"))
        return 4;
    if (relation == QStringLiteral("cross_format_metadata_candidate"))
        return 4;
    if (relation == QStringLiteral("weak_similarity_candidate"))
        return 3;
    if (relation == QStringLiteral("inconclusive_insufficient_features"))
        return 2;
    if (relation == QStringLiteral("inconclusive_architecture_boundary"))
        return 2;
    if (relation == QStringLiteral("inconclusive_format_boundary"))
        return 2;
    if (relation == QStringLiteral("inconclusive_compatible"))
        return 1;
    return 0;
}

QString relationLabel(const QString &relation)
{
    if (relation == QStringLiteral("exact_full_content"))
        return trBi("Exact full executable byte identity");
    if (relation == QStringLiteral("exact_normalized_content"))
        return trBi("Exact normalized supported-content identity");
    if (relation == QStringLiteral("exact_segment_content"))
        return trBi("Identical supported loadable segment-content set (sections unavailable)");
    if (relation == QStringLiteral("exact_section_content"))
        return trBi("Identical supported non-metadata section-content set");
    if (relation == QStringLiteral("high_similarity_candidate"))
        return trBi("High structural similarity candidate");
    if (relation == QStringLiteral("partial_similarity_candidate"))
        return trBi("Partial structural similarity candidate");
    if (relation == QStringLiteral("weak_similarity_candidate"))
        return trBi("Weak structural similarity candidate");
    if (relation == QStringLiteral("cross_architecture_metadata_candidate"))
        return trBi("Cross-architecture metadata/interface candidate");
    if (relation == QStringLiteral("cross_format_metadata_candidate"))
        return trBi("Cross-format metadata/interface candidate");
    if (relation == QStringLiteral("inconclusive_insufficient_features"))
        return trBi("Inconclusive: insufficient comparable feature coverage");
    if (relation == QStringLiteral("inconclusive_architecture_boundary"))
        return trBi("Inconclusive across architecture boundary");
    if (relation == QStringLiteral("inconclusive_format_boundary"))
        return trBi("Inconclusive across executable-format boundary");
    return trBi("Inconclusive: no documented threshold met");
}

QStringList sampleList(const QSet<QString> &set, int maxItems)
{
    QStringList items(set.cbegin(), set.cend());
    items.sort();
    if (items.size() > maxItems)
        items = items.mid(0, maxItems);
    return items;
}

QJsonObject binarySectionToJson(const BinarySectionFeature &s)
{
    return QJsonObject{{QStringLiteral("name"), s.name.left(100)},
                       {QStringLiteral("size"), static_cast<double>(s.size)},
                       {QStringLiteral("sha256"), s.sha256},
                       {QStringLiteral("executable"), s.executable},
                       {QStringLiteral("writable"), s.writable},
                       {QStringLiteral("metadata"), s.metadata}};
}

BinarySectionFeature binarySectionFromJson(const QJsonObject &o)
{
    BinarySectionFeature s;
    s.name = o.value(QStringLiteral("name")).toString().trimmed().left(100);
    s.size = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("size")).toDouble(0.0)));
    s.sha256 = o.value(QStringLiteral("sha256")).toString().trimmed().left(128);
    s.executable = o.value(QStringLiteral("executable")).toBool(false);
    s.writable = o.value(QStringLiteral("writable")).toBool(false);
    s.metadata = o.value(QStringLiteral("metadata")).toBool(false);
    return s;
}

QStringList normalizedOptionalStrings(const QJsonValue &value, int maxItems)
{
    return boundedStringArray(value, maxItems);
}

} // namespace

BinaryFeatureRecord extractBinaryFeaturesFromPayload(const QByteArray &payload, const CancellationToken &token)
{
    BinaryFeatureRecord r;
    token.throwIfCancelled();
    if (payload.isEmpty()) {
        r.error = trBi("Executable payload is empty.");
        return r;
    }
    if (static_cast<uint64_t>(payload.size()) > 128ULL * 1024 * 1024) {
        r.error = trBi("Executable payload exceeds the 128 MiB feature extraction bound.");
        return r;
    }
    const NormalizedExecutable norm = normalizeExecutable(
        Bytes(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size())), token);
    token.throwIfCancelled();
    if (!norm.ok) {
        r.error = norm.error.isEmpty() ? trBi("Executable payload could not be normalized.") : norm.error.left(500);
        r.limitations = norm.warnings.mid(0, 16);
        return r;
    }
    r.ok = true;
    r.artifactSha = norm.rawSha256;
    r.rawSha256 = norm.rawSha256;
    r.size = static_cast<uint64_t>(payload.size());
    r.formatKey = norm.formatKey;
    r.formatLabel = norm.formatLabel;
    r.architecture = norm.architecture;
    r.endianness = norm.endianness;
    r.bits = norm.bits;
    r.normalizedContentSha256 = computeNormalizedContentHash(norm);
    r.soname = norm.soname.left(160);
    r.interpreter = norm.interpreter.left(256);
    r.buildId = norm.buildId.left(256);
    r.compilerComment = norm.compilerComment.left(256);
    r.rpath = norm.rpath.mid(0, 16);
    r.runpath = norm.runpath.mid(0, 16);
    r.needed = norm.needed.mid(0, 256);
    const bool peStyle = norm.formatKey.contains(QStringLiteral("pe")) || norm.formatKey.contains(QStringLiteral("te"));
    r.dependencyLibraries = extractLibraryNames(norm.importedSymbols.mid(0, kMaxFeatureSymbols), r.needed, peStyle);
    r.importedSymbols = extractImportedSymbols(norm.importedSymbols.mid(0, kMaxFeatureSymbols));
    r.exportedSymbols = extractExportedSymbols(norm.exportedSymbols.mid(0, kMaxFeatureSymbols));
    r.strippedForSymbols = norm.strippedForSymbols;
    r.symbolCount = static_cast<int>(std::min<uint64_t>(norm.symbolCount, 1000000ULL));
    r.functionSymbolCount = static_cast<int>(std::min<uint64_t>(norm.functionSymbolCount, 1000000ULL));
    r.artifactKind = norm.formatKey.contains(QStringLiteral("elf"))  ? QStringLiteral("executable.elf")
                     : norm.formatKey.contains(QStringLiteral("te")) ? QStringLiteral("executable.te")
                     : norm.formatKey.contains(QStringLiteral("pe")) ? QStringLiteral("executable.pe")
                                                                     : QStringLiteral("executable");
    for (const NormalizedSection &s : norm.sections) {
        if (r.sections.size() >= kMaxFeatureSections)
            break;
        if (s.name.trimmed().isEmpty() && s.size == 0 && s.sha256.isEmpty())
            continue; // ELF section header 0 / empty null section is not a feature-bearing section
        BinarySectionFeature sf;
        sf.name = s.name.left(100);
        sf.size = s.size;
        sf.sha256 = s.sha256.left(128);
        sf.executable = s.executable;
        sf.writable = s.writable;
        sf.metadata = s.metadata || isMetadataSectionName(s.name);
        r.sections.append(sf);
    }
    for (const NormalizedSegment &seg : norm.segments) {
        if (r.segments.size() >= 64)
            break;
        BinarySegmentFeature sf;
        sf.type = seg.type;
        sf.size = seg.size;
        sf.sha256 = seg.sha256.left(128);
        sf.executable = seg.executable;
        sf.writable = seg.writable;
        r.segments.append(sf);
    }
    r.contentIdentityBasis = contentBasisFor(r);
    r.limitations = norm.warnings.mid(0, 16);
    if (r.sections.isEmpty() && r.contentIdentityBasis == QStringLiteral("pt_load_segments"))
        r.limitations.append(trBi("No ELF section table was present (for example sstrip-stripped firmware); supported PT_LOAD segment bytes are used for content identity instead."));
    else if (r.sections.isEmpty())
        r.limitations.append(trBi("No normalized section metadata was available; section dimensions are unavailable."));
    if (r.importedSymbols.isEmpty())
        r.limitations.append(trBi("No imported symbols were extracted; imports coverage may be unavailable for this format or evidence."));
    if (r.exportedSymbols.isEmpty())
        r.limitations.append(trBi("No exported symbols were extracted; exports coverage may be unavailable (stripped or unsupported metadata)."));
    if (r.dependencyLibraries.isEmpty())
        r.limitations.append(trBi("No declared library dependencies were extracted."));
    return r;
}

BinaryFeatureRecord extractBinaryFeaturesFromArtifact(const CorpusArtifactRecord &artifact, const CancellationToken &token)
{
    token.throwIfCancelled();
    BinaryFeatureRecord r;
    const QJsonObject &m = artifact.metadata;
    r.firmwareSha = artifact.firmwareSha.left(64).toLower();
    r.artifactSha = artifact.sha256.trimmed().toLower().left(64);
    r.path = artifact.path.left(1024);
    r.artifactKind = artifact.kind.left(120);
    r.size = artifact.size;
    r.rawSha256 = m.value(QStringLiteral("rawSha256")).toString().trimmed().toLower().left(64);
    if (r.rawSha256.isEmpty())
        r.rawSha256 = r.artifactSha;
    r.formatKey = m.value(QStringLiteral("formatKey")).toString().trimmed().left(80);
    r.formatLabel = m.value(QStringLiteral("formatLabel")).toString().trimmed().left(160);
    r.architecture = m.value(QStringLiteral("architecture")).toString().trimmed().left(80);
    r.endianness = m.value(QStringLiteral("endianness")).toString().trimmed().left(16);
    r.bits = std::clamp(m.value(QStringLiteral("bits")).toInt(0), 0, 128);
    r.normalizedContentSha256 = m.value(QStringLiteral("normalizedContentSha256")).toString().trimmed().left(64);
    r.soname = m.value(QStringLiteral("soname")).toString().trimmed().left(160);
    r.interpreter = m.value(QStringLiteral("interpreter")).toString().trimmed().left(256);
    r.buildId = m.value(QStringLiteral("buildId")).toString().trimmed().left(256);
    r.compilerComment = m.value(QStringLiteral("compilerComment")).toString().trimmed().left(256);
    r.needed = boundedStringArray(m.value(QStringLiteral("needed")), 256, 200);
    r.rpath = boundedStringArray(m.value(QStringLiteral("rpath")), 16, 512);
    r.runpath = boundedStringArray(m.value(QStringLiteral("runpath")), 16, 512);
    const QStringList rawImports = boundedStringArray(m.value(QStringLiteral("importedSymbols")), kMaxFeatureSymbols, 260);
    const QStringList rawExports = boundedStringArray(m.value(QStringLiteral("exportedSymbols")), kMaxFeatureSymbols, 260);
    const bool peStyle = r.formatKey.contains(QStringLiteral("pe")) || r.formatKey.contains(QStringLiteral("te"));
    r.dependencyLibraries = extractLibraryNames(rawImports, r.needed, peStyle);
    r.importedSymbols = extractImportedSymbols(rawImports);
    r.exportedSymbols = extractExportedSymbols(rawExports);
    r.strippedForSymbols = m.value(QStringLiteral("strippedForSymbols")).toBool(true);
    r.symbolCount = std::clamp(static_cast<int>(m.value(QStringLiteral("symbolCount")).toDouble(0.0)), 0, 1000000);
    r.functionSymbolCount = std::clamp(static_cast<int>(m.value(QStringLiteral("functionSymbolCount")).toDouble(0.0)), 0, 1000000);
    for (const QJsonValue &v : m.value(QStringLiteral("sections")).toArray()) {
        if (r.sections.size() >= kMaxFeatureSections)
            break;
        if (!v.isObject())
            continue;
        BinarySectionFeature s = binarySectionFromJson(v.toObject());
        if (s.name.isEmpty() && s.size == 0 && s.sha256.isEmpty())
            continue;
        s.metadata = s.metadata || isMetadataSectionName(s.name);
        r.sections.append(s);
    }
    for (const QJsonValue &v : m.value(QStringLiteral("segments")).toArray()) {
        if (r.segments.size() >= 64)
            break;
        if (!v.isObject())
            continue;
        const QJsonObject so = v.toObject();
        BinarySegmentFeature seg;
        seg.type = static_cast<uint32_t>(std::clamp(so.value(QStringLiteral("type")).toInt(0), 0, 0x7FFFFFFF));
        seg.size = static_cast<uint64_t>(std::max(0.0, so.value(QStringLiteral("size")).toDouble(0.0)));
        seg.sha256 = so.value(QStringLiteral("sha256")).toString().trimmed().left(128);
        seg.executable = so.value(QStringLiteral("executable")).toBool(false);
        seg.writable = so.value(QStringLiteral("writable")).toBool(false);
        r.segments.append(seg);
    }
    r.contentIdentityBasis = contentBasisFor(r);
    if (r.artifactSha.isEmpty() || !validSha256(r.artifactSha)) {
        r.error = trBi("Indexed artifact SHA-256 is missing or invalid.");
        return r;
    }
    if (r.formatKey.isEmpty()) {
        r.error = trBi("Indexed artifact has no normalized executable format metadata.");
        return r;
    }
    r.ok = true;
    r.limitations.append(trBi("Features were derived from indexed artifact metadata only; original executable bytes are not stored in this corpus record."));
    if (r.sections.isEmpty() && r.contentIdentityBasis == QStringLiteral("pt_load_segments"))
        r.limitations.append(trBi("No section metadata was indexed (for example sstrip-stripped ELF); supported PT_LOAD segment bytes are used for content identity instead."));
    else if (r.sections.isEmpty())
        r.limitations.append(trBi("No section metadata was indexed; section dimensions are unavailable."));
    if (r.importedSymbols.isEmpty())
        r.limitations.append(trBi("No imported symbols were indexed; imports coverage may be unavailable."));
    if (r.exportedSymbols.isEmpty())
        r.limitations.append(trBi("No exported symbols were indexed; exports coverage may be unavailable (stripped or unsupported)."));
    if (!r.normalizedContentSha256.isEmpty() && !normalizedContentHashValid(r.normalizedContentSha256))
        r.limitations.append(trBi("Indexed normalized-content digest is not a SHA-256 value and was not used for exact identity."));
    return r;
}

QHash<QString, QStringList> binaryFeatureDimensionTokens(const BinaryFeatureRecord &record)
{
    QHash<QString, QStringList> out;
    for (const QString &dim : dimensionKeys())
        out.insert(dim, tokensForRecord(record, dim));
    return out;
}

QJsonObject binaryFeaturesToJson(const BinaryFeatureRecord &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), r.schemaVersion);
    o.insert(QStringLiteral("schemaVersion"), r.schemaVersionNumber);
    o.insert(QStringLiteral("extractionAlgorithm"), r.extractionAlgorithm);
    o.insert(QStringLiteral("extractionConfig"), r.extractionConfig);
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error.left(500));
    o.insert(QStringLiteral("firmwareSha256"), r.firmwareSha.left(64).toLower());
    o.insert(QStringLiteral("artifactSha256"), r.artifactSha.left(64).toLower());
    o.insert(QStringLiteral("path"), r.path.left(1000));
    o.insert(QStringLiteral("artifactKind"), r.artifactKind.left(120));
    o.insert(QStringLiteral("formatKey"), r.formatKey.left(80));
    o.insert(QStringLiteral("formatLabel"), r.formatLabel.left(160));
    o.insert(QStringLiteral("architecture"), r.architecture.left(80));
    o.insert(QStringLiteral("endianness"), r.endianness.left(16));
    o.insert(QStringLiteral("bits"), r.bits);
    o.insert(QStringLiteral("size"), static_cast<double>(r.size));
    o.insert(QStringLiteral("rawSha256"), r.rawSha256.left(64));
    o.insert(QStringLiteral("normalizedContentSha256"), r.normalizedContentSha256.left(64));
    o.insert(QStringLiteral("soname"), r.soname.left(160));
    o.insert(QStringLiteral("interpreter"), r.interpreter.left(256));
    o.insert(QStringLiteral("buildId"), r.buildId.left(256));
    o.insert(QStringLiteral("compilerComment"), r.compilerComment.left(256));
    o.insert(QStringLiteral("needed"), QJsonArray::fromStringList(r.needed.mid(0, 256)));
    o.insert(QStringLiteral("rpath"), QJsonArray::fromStringList(r.rpath.mid(0, 16)));
    o.insert(QStringLiteral("runpath"), QJsonArray::fromStringList(r.runpath.mid(0, 16)));
    o.insert(QStringLiteral("dependencyLibraries"), QJsonArray::fromStringList(r.dependencyLibraries.mid(0, kMaxFeatureLibraries)));
    o.insert(QStringLiteral("importedSymbols"), QJsonArray::fromStringList(r.importedSymbols.mid(0, kMaxFeatureSymbols)));
    o.insert(QStringLiteral("exportedSymbols"), QJsonArray::fromStringList(r.exportedSymbols.mid(0, kMaxFeatureSymbols)));
    o.insert(QStringLiteral("strippedForSymbols"), r.strippedForSymbols);
    o.insert(QStringLiteral("symbolCount"), r.symbolCount);
    o.insert(QStringLiteral("functionSymbolCount"), r.functionSymbolCount);
    QJsonArray sections;
    for (const BinarySectionFeature &s : r.sections.mid(0, kMaxFeatureSections))
        sections.append(binarySectionToJson(s));
    o.insert(QStringLiteral("sections"), sections);
    QJsonArray segments;
    for (const BinarySegmentFeature &seg : r.segments.mid(0, 64)) {
        segments.append(QJsonObject{{QStringLiteral("type"), static_cast<int>(seg.type)},
                                    {QStringLiteral("size"), static_cast<double>(seg.size)},
                                    {QStringLiteral("sha256"), seg.sha256},
                                    {QStringLiteral("executable"), seg.executable},
                                    {QStringLiteral("writable"), seg.writable}});
    }
    o.insert(QStringLiteral("segments"), segments);
    o.insert(QStringLiteral("contentIdentityBasis"), r.contentIdentityBasis);
    o.insert(QStringLiteral("limitations"), QJsonArray::fromStringList(r.limitations.mid(0, 24)));
    return o;
}

BinaryFeatureRecord binaryFeaturesFromJson(const QJsonObject &o)
{
    BinaryFeatureRecord r;
    r.schemaVersion = o.value(QStringLiteral("schema")).toString().left(80);
    r.schemaVersionNumber = o.value(QStringLiteral("schemaVersion")).toInt(0);
    r.extractionAlgorithm = o.value(QStringLiteral("extractionAlgorithm")).toString().left(120);
    r.extractionConfig = o.value(QStringLiteral("extractionConfig")).toString().left(160);
    r.ok = o.value(QStringLiteral("ok")).toBool(false);
    r.error = o.value(QStringLiteral("error")).toString().left(500);
    r.firmwareSha = o.value(QStringLiteral("firmwareSha256")).toString().trimmed().toLower().left(64);
    r.artifactSha = o.value(QStringLiteral("artifactSha256")).toString().trimmed().toLower().left(64);
    r.path = o.value(QStringLiteral("path")).toString().left(1000);
    r.artifactKind = o.value(QStringLiteral("artifactKind")).toString().left(120);
    r.formatKey = o.value(QStringLiteral("formatKey")).toString().trimmed().left(80);
    r.formatLabel = o.value(QStringLiteral("formatLabel")).toString().trimmed().left(160);
    r.architecture = o.value(QStringLiteral("architecture")).toString().trimmed().left(80);
    r.endianness = o.value(QStringLiteral("endianness")).toString().trimmed().left(16);
    r.bits = std::clamp(o.value(QStringLiteral("bits")).toInt(0), 0, 128);
    r.size = static_cast<uint64_t>(std::max(0.0, o.value(QStringLiteral("size")).toDouble(0.0)));
    r.rawSha256 = o.value(QStringLiteral("rawSha256")).toString().trimmed().toLower().left(64);
    r.normalizedContentSha256 = o.value(QStringLiteral("normalizedContentSha256")).toString().trimmed().left(64);
    r.soname = o.value(QStringLiteral("soname")).toString().trimmed().left(160);
    r.interpreter = o.value(QStringLiteral("interpreter")).toString().trimmed().left(256);
    r.buildId = o.value(QStringLiteral("buildId")).toString().trimmed().left(256);
    r.compilerComment = o.value(QStringLiteral("compilerComment")).toString().trimmed().left(256);
    r.needed = boundedStringArray(o.value(QStringLiteral("needed")), 256, 200);
    r.rpath = boundedStringArray(o.value(QStringLiteral("rpath")), 16, 512);
    r.runpath = boundedStringArray(o.value(QStringLiteral("runpath")), 16, 512);
    r.dependencyLibraries = boundedStringArray(o.value(QStringLiteral("dependencyLibraries")), kMaxFeatureLibraries, 200);
    r.importedSymbols = boundedStringArray(o.value(QStringLiteral("importedSymbols")), kMaxFeatureSymbols, 220);
    r.exportedSymbols = boundedStringArray(o.value(QStringLiteral("exportedSymbols")), kMaxFeatureSymbols, 220);
    r.strippedForSymbols = o.value(QStringLiteral("strippedForSymbols")).toBool(true);
    r.symbolCount = std::clamp(o.value(QStringLiteral("symbolCount")).toInt(0), 0, 1000000);
    r.functionSymbolCount = std::clamp(o.value(QStringLiteral("functionSymbolCount")).toInt(0), 0, 1000000);
    for (const QJsonValue &v : o.value(QStringLiteral("sections")).toArray()) {
        if (r.sections.size() >= kMaxFeatureSections)
            break;
        if (!v.isObject())
            continue;
        BinarySectionFeature s = binarySectionFromJson(v.toObject());
        if (s.name.isEmpty() && s.size == 0 && s.sha256.isEmpty())
            continue;
        s.metadata = s.metadata || isMetadataSectionName(s.name);
        r.sections.append(s);
    }
    for (const QJsonValue &v : o.value(QStringLiteral("segments")).toArray()) {
        if (r.segments.size() >= 64)
            break;
        if (!v.isObject())
            continue;
        const QJsonObject so = v.toObject();
        BinarySegmentFeature seg;
        seg.type = static_cast<uint32_t>(std::clamp(so.value(QStringLiteral("type")).toInt(0), 0, 0x7FFFFFFF));
        seg.size = static_cast<uint64_t>(std::max(0.0, so.value(QStringLiteral("size")).toDouble(0.0)));
        seg.sha256 = so.value(QStringLiteral("sha256")).toString().trimmed().left(128);
        seg.executable = so.value(QStringLiteral("executable")).toBool(false);
        seg.writable = so.value(QStringLiteral("writable")).toBool(false);
        r.segments.append(seg);
    }
    r.contentIdentityBasis = o.value(QStringLiteral("contentIdentityBasis")).toString().left(40);
    if (r.contentIdentityBasis.isEmpty())
        r.contentIdentityBasis = contentBasisFor(r);
    r.limitations = boundedStringArray(o.value(QStringLiteral("limitations")), 24, 400);
    return r;
}

bool validateBinaryFeaturesJson(const QJsonObject &object, QString *error)
{
    auto fail = [&](const QString &message) {
        if (error)
            *error = message;
        return false;
    };
    if (object.value(QStringLiteral("schema")).toString() != QString::fromLatin1(kBinaryFeatureSchema))
        return fail(trBi("Binary feature document schema identifier is not supported."));
    const int version = object.value(QStringLiteral("schemaVersion")).toInt(0);
    if (version != kBinaryFeatureSchemaVersion)
        return fail(trBi("Binary feature schema version is not supported: %1.").arg(version));
    if (object.value(QStringLiteral("extractionAlgorithm")).toString() != QString::fromLatin1(kBinaryFeatureAlgorithm))
        return fail(trBi("Binary feature extraction algorithm identifier is not supported."));
    const QString raw = object.value(QStringLiteral("rawSha256")).toString();
    if (!raw.isEmpty() && !validSha256(raw))
        return fail(trBi("Binary feature raw SHA-256 is malformed."));
    const QString artifact = object.value(QStringLiteral("artifactSha256")).toString();
    if (!artifact.isEmpty() && !validSha256(artifact))
        return fail(trBi("Binary feature artifact SHA-256 is malformed."));
    const QString norm = object.value(QStringLiteral("normalizedContentSha256")).toString();
    if (!norm.isEmpty() && !validSha256(norm))
        return fail(trBi("Binary feature normalized-content SHA-256 is malformed."));
    if (object.value(QStringLiteral("bits")).toInt(0) < 0 || object.value(QStringLiteral("bits")).toInt(0) > 128)
        return fail(trBi("Binary feature bit width is outside supported bounds."));
    if (object.value(QStringLiteral("sections")).toArray().size() > kMaxFeatureSections)
        return fail(trBi("Binary feature section count exceeds the supported bound."));
    if (object.value(QStringLiteral("segments")).toArray().size() > 64)
        return fail(trBi("Binary feature segment count exceeds the supported bound."));
    if (object.value(QStringLiteral("importedSymbols")).toArray().size() > kMaxFeatureSymbols ||
        object.value(QStringLiteral("exportedSymbols")).toArray().size() > kMaxFeatureSymbols)
        return fail(trBi("Binary feature symbol count exceeds the supported bound."));
    if (error)
        error->clear();
    return true;
}

BinarySimilarityResult compareBinaryFeatures(const BinaryFeatureRecord &oldFeatures, const BinaryFeatureRecord &newFeatures,
                                             const BinarySimilarityOptions &options, const CancellationToken &token)
{
    token.throwIfCancelled();
    BinarySimilarityResult r;
    r.oldArtifactSha256 = oldFeatures.artifactSha;
    r.newArtifactSha256 = newFeatures.artifactSha;
    r.oldFirmwareSha = oldFeatures.firmwareSha;
    r.newFirmwareSha = newFeatures.firmwareSha;
    r.oldPath = oldFeatures.path;
    r.newPath = newFeatures.path;
    r.oldSize = oldFeatures.size;
    r.newSize = newFeatures.size;
    r.oldFormat = oldFeatures.formatKey;
    r.newFormat = newFeatures.formatKey;
    r.oldArchitecture = oldFeatures.architecture;
    r.newArchitecture = newFeatures.architecture;
    r.limitation = trBi("Scores are deterministic weighted Jaccard evidence indicators over documented static feature dimensions, not probabilities, calibrated confidence, source-code identity, ancestry or behavioral equivalence. Cross-architecture comparisons never compare machine instructions or section code bytes as equivalent behavior.");
    if (!oldFeatures.ok || !newFeatures.ok) {
        r.relation = QStringLiteral("unavailable");
        r.relationLabel = relationLabel(r.relation);
        r.explanation = trBi("At least one binary feature record is unavailable or invalid.");
        if (!oldFeatures.ok && !oldFeatures.error.isEmpty())
            r.error = oldFeatures.error;
        else if (!newFeatures.ok)
            r.error = newFeatures.error;
        else
            r.error = trBi("Feature extraction was incomplete.");
        return r;
    }
    r.ok = true;
    r.sameArchitecture = !oldFeatures.architecture.isEmpty() && oldFeatures.architecture == newFeatures.architecture &&
                         oldFeatures.bits == newFeatures.bits && oldFeatures.bits > 0 &&
                         oldFeatures.endianness == newFeatures.endianness && !oldFeatures.endianness.isEmpty();
    r.sameFormat = !oldFeatures.formatKey.isEmpty() && oldFeatures.formatKey == newFeatures.formatKey;
    r.instructionComparisonPerformed = r.sameArchitecture && r.sameFormat;
    r.architecturesCompatible = r.sameArchitecture;
    const double strong = std::clamp(options.strongThreshold, 0.01, 1.0);
    const double partial = std::clamp(options.partialThreshold, 0.0, strong);
    const double weak = std::clamp(options.weakThreshold, 0.0, partial);
    const double minCoverage = 0.25;
    r.thresholdPolicy = trBi("policy %1: compared-dimension weight must be >= 0.25; strong >= 0.75, partial >= 0.50, weak >= 0.30 (defaults unless configured; thresholds are heuristic research policy, not calibrated probabilities).").arg(QString::fromLatin1(kBinarySimilarityPolicy));

    const QHash<QString, QStringList> oldTokens = binaryFeatureDimensionTokens(oldFeatures);
    const QHash<QString, QStringList> newTokens = binaryFeatureDimensionTokens(newFeatures);
    double comparedWeight = 0.0;
    double totalWeight = 0.0;
    double weightedSum = 0.0;
    int matchesEmitted = 0;
    int conflictsEmitted = 0;
    for (const QString &key : dimensionKeys()) {
        token.throwIfCancelled();
        BinarySimilarityDimension d;
        d.key = key;
        d.label = dimensionLabel(key);
        d.weight = weightForDimension(options, key);
        totalWeight += d.weight;
        const QStringList oldList = oldTokens.value(key);
        const QStringList newList = newTokens.value(key);
        d.availableOld = !oldList.isEmpty();
        d.availableNew = !newList.isEmpty();
        d.oldCount = static_cast<int>(oldList.size());
        d.newCount = static_cast<int>(newList.size());
        if (isStructuralDimension(key) && !r.instructionComparisonPerformed) {
            d.skippedForArchitectureBoundary = true;
            d.explanation = trBi("Skipped: architecture or executable-format boundary prevents structural/code comparison.");
            r.unavailableDimensions.append(key);
            r.dimensions.append(d);
            continue;
        }
        if (!d.availableOld || !d.availableNew) {
            d.explanation = !d.availableOld && !d.availableNew ? trBi("Unavailable on both sides: no tokens in this dimension.")
                            : !d.availableOld                  ? trBi("Unavailable on the old side; not scored to avoid treating missing evidence as absence.")
                                                               : trBi("Unavailable on the new side; not scored to avoid treating missing evidence as absence.");
            r.unavailableDimensions.append(key);
            r.dimensions.append(d);
            continue;
        }
        const QSet<QString> a(oldList.cbegin(), oldList.cend());
        const QSet<QString> b(newList.cbegin(), newList.cend());
        QSet<QString> shared;
        QSet<QString> oldOnly;
        QSet<QString> newOnly;
        for (const QString &s : a) {
            if (b.contains(s))
                shared.insert(s);
            else
                oldOnly.insert(s);
        }
        for (const QString &s : b) {
            if (!a.contains(s))
                newOnly.insert(s);
        }
        const int unionCount = static_cast<int>(shared.size() + oldOnly.size() + newOnly.size());
        d.compared = true;
        d.shared = static_cast<int>(shared.size());
        d.score = unionCount > 0 ? static_cast<double>(d.shared) / static_cast<double>(unionCount) : 0.0;
        d.sharedSamples = sampleList(shared, std::clamp(options.maxSamplesPerDimension, 1, 32));
        d.oldOnlySamples = sampleList(oldOnly, std::clamp(options.maxSamplesPerDimension, 1, 32));
        d.newOnlySamples = sampleList(newOnly, std::clamp(options.maxSamplesPerDimension, 1, 32));
        d.explanation = trBi("Jaccard %1 score %2: %3 shared / %4 union tokens (%5 old, %6 new).")
                            .arg(key)
                            .arg(QString::number(d.score, 'f', 4))
                            .arg(d.shared)
                            .arg(unionCount)
                            .arg(d.oldCount)
                            .arg(d.newCount);
        comparedWeight += d.weight;
        weightedSum += d.weight * d.score;
        r.comparedDimensions.append(key);
        for (const QString &s : d.sharedSamples) {
            if (matchesEmitted >= std::max(0, options.maxTotalMatchSamples))
                break;
            r.matchingFeatures.append(key + QLatin1Char(':') + s.left(200));
            ++matchesEmitted;
        }
        for (const QString &s : d.oldOnlySamples) {
            if (conflictsEmitted >= std::max(0, options.maxTotalConflictSamples))
                break;
            r.conflictingFeatures.append(QStringLiteral("old:") + key + QLatin1Char(':') + s.left(200));
            ++conflictsEmitted;
        }
        for (const QString &s : d.newOnlySamples) {
            if (conflictsEmitted >= std::max(0, options.maxTotalConflictSamples))
                break;
            r.conflictingFeatures.append(QStringLiteral("new:") + key + QLatin1Char(':') + s.left(200));
            ++conflictsEmitted;
        }
        r.dimensions.append(d);
    }
    r.featureCoverage = totalWeight > 0.0 ? std::clamp(comparedWeight / totalWeight, 0.0, 1.0) : 0.0;
    r.score = comparedWeight > 0.0 ? std::clamp(weightedSum / comparedWeight, 0.0, 1.0) : 0.0;
    r.featureCoverageSufficient = comparedWeight >= minCoverage;
    const bool rawEqual = validSha256(oldFeatures.rawSha256) && oldFeatures.rawSha256 == newFeatures.rawSha256;
    const bool normEqual = validSha256(oldFeatures.normalizedContentSha256) &&
                           oldFeatures.normalizedContentSha256 == newFeatures.normalizedContentSha256;
    r.byteIdentical = rawEqual;
    r.normalizedContentIdentical = normEqual && r.instructionComparisonPerformed;
    r.oldContentIdentityBasis = contentBasisFor(oldFeatures);
    r.newContentIdentityBasis = contentBasisFor(newFeatures);
    const bool oldSections = oldTokens.value(QStringLiteral("section_content")).size() > 0;
    const bool newSections = newTokens.value(QStringLiteral("section_content")).size() > 0;
    if (oldSections && newSections && r.oldContentIdentityBasis == r.newContentIdentityBasis) {
        const QSet<QString> a(oldTokens.value(QStringLiteral("section_content")).cbegin(), oldTokens.value(QStringLiteral("section_content")).cend());
        const QSet<QString> b(newTokens.value(QStringLiteral("section_content")).cbegin(), newTokens.value(QStringLiteral("section_content")).cend());
        if (r.oldContentIdentityBasis == QStringLiteral("pt_load_segments"))
            r.exactSegmentContentMatch = r.instructionComparisonPerformed && a == b;
        else
            r.exactSectionContentMatch = r.instructionComparisonPerformed && a == b;
    }
    if (rawEqual) {
        r.identityClass = QStringLiteral("exact_full_bytes");
        r.relation = QStringLiteral("exact_full_content");
        r.score = 1.0;
        r.thresholdUsed = 1.0;
        r.explanation = trBi("Full executable SHA-256 values are identical (%1). This is exact byte identity of the compared artifact bytes; container provenance may differ.").arg(oldFeatures.rawSha256.left(64));
    } else if (r.normalizedContentIdentical) {
        r.identityClass = QStringLiteral("exact_normalized_content");
        r.relation = QStringLiteral("exact_normalized_content");
        r.score = 1.0;
        r.thresholdUsed = 1.0;
        r.explanation = trBi("Normalized supported content SHA-256 values are identical (%1) for the same format/architecture while full-file hashes differ (for example layout, metadata or symbol-table differences).").arg(oldFeatures.normalizedContentSha256.left(64));
    } else if (r.exactSectionContentMatch) {
        r.identityClass = QStringLiteral("exact_section_content");
        r.relation = QStringLiteral("exact_section_content");
        r.score = 1.0;
        r.thresholdUsed = 1.0;
        r.explanation = trBi("The set of supported non-metadata section-content hashes is identical for the same format/architecture; section names, layout, metadata or full bytes differ. This is exact supported-section byte identity, not whole-executable identity.");
    } else if (r.exactSegmentContentMatch) {
        r.identityClass = QStringLiteral("exact_segment_content");
        r.relation = QStringLiteral("exact_segment_content");
        r.score = 1.0;
        r.thresholdUsed = 1.0;
        r.explanation = trBi("The set of supported PT_LOAD segment-content hashes is identical for the same format/architecture while section tables are unavailable; layout, metadata or full bytes differ. This is exact supported-segment byte identity, not whole-executable identity.");
    } else if (!r.instructionComparisonPerformed) {
        if (r.featureCoverageSufficient && comparedWeight > 0.0 && r.score >= weak) {
            r.identityClass = QStringLiteral("approximate_evidence");
            r.relation = r.sameArchitecture ? QStringLiteral("cross_format_metadata_candidate") : QStringLiteral("cross_architecture_metadata_candidate");
            r.thresholdUsed = weak;
            r.explanation = trBi("Cross-architecture/format comparison compares only metadata, interface and library evidence (%1 dimension(s)); weighted Jaccard %2 meets the weak candidate threshold %3. Machine instructions and section code bytes were not compared.").arg(r.comparedDimensions.size()).arg(QString::number(r.score, 'f', 4), QString::number(weak, 'f', 2));
        } else {
            r.identityClass = QStringLiteral("none");
            r.relation = r.sameArchitecture ? QStringLiteral("inconclusive_format_boundary") : QStringLiteral("inconclusive_architecture_boundary");
            r.thresholdUsed = weak;
            r.explanation = trBi("Cross-architecture/format comparison is metadata/interface-only and did not meet the weak candidate threshold or lacked sufficient comparable feature coverage (%1 dimension(s), coverage %2).").arg(r.comparedDimensions.size()).arg(QString::number(r.featureCoverage, 'f', 2));
        }
    } else if (!r.featureCoverageSufficient || comparedWeight <= 0.0) {
        r.identityClass = QStringLiteral("none");
        r.relation = QStringLiteral("inconclusive_insufficient_features");
        r.thresholdUsed = weak;
        r.explanation = trBi("Comparable feature coverage is insufficient (compared weight %1 < 0.25; %2 dimension(s) compared). No similarity threshold is applied and no match is claimed.").arg(QString::number(comparedWeight, 'f', 2)).arg(r.comparedDimensions.size());
    } else if (r.score >= strong) {
        r.identityClass = QStringLiteral("approximate_evidence");
        r.relation = QStringLiteral("high_similarity_candidate");
        r.thresholdUsed = strong;
        r.explanation = trBi("Weighted Jaccard similarity %1 across %2 dimension(s) meets the documented high candidate threshold %3 (coverage %4). This is structural evidence, not probability of common origin or equivalence.").arg(QString::number(r.score, 'f', 4)).arg(r.comparedDimensions.size()).arg(QString::number(strong, 'f', 2)).arg(QString::number(r.featureCoverage, 'f', 2));
    } else if (r.score >= partial) {
        r.identityClass = QStringLiteral("approximate_evidence");
        r.relation = QStringLiteral("partial_similarity_candidate");
        r.thresholdUsed = partial;
        r.explanation = trBi("Weighted Jaccard similarity %1 across %2 dimension(s) meets the documented partial candidate threshold %3 (coverage %4). Some dimensions match and some conflict; inspect matching/conflicting features.").arg(QString::number(r.score, 'f', 4)).arg(r.comparedDimensions.size()).arg(QString::number(partial, 'f', 2)).arg(QString::number(r.featureCoverage, 'f', 2));
    } else if (r.score >= weak) {
        r.identityClass = QStringLiteral("approximate_evidence");
        r.relation = QStringLiteral("weak_similarity_candidate");
        r.thresholdUsed = weak;
        r.explanation = trBi("Weighted Jaccard similarity %1 across %2 dimension(s) meets only the weak candidate threshold %3 (coverage %4). Treat as low-specificity evidence only.").arg(QString::number(r.score, 'f', 4)).arg(r.comparedDimensions.size()).arg(QString::number(weak, 'f', 2)).arg(QString::number(r.featureCoverage, 'f', 2));
    } else {
        r.identityClass = QStringLiteral("none");
        r.relation = QStringLiteral("inconclusive_compatible");
        r.thresholdUsed = weak;
        r.explanation = trBi("Weighted Jaccard similarity %1 across %2 dimension(s) is below the weak candidate threshold %3 (coverage %4). No match is claimed; this does not prove unrelated origin.").arg(QString::number(r.score, 'f', 4)).arg(r.comparedDimensions.size()).arg(QString::number(weak, 'f', 2)).arg(QString::number(r.featureCoverage, 'f', 2));
    }
    r.relationLabel = relationLabel(r.relation);
    return r;
}

BinarySimilarityResult compareBinaryPayloads(const QByteArray &oldPayload, const QByteArray &newPayload,
                                             const BinarySimilarityOptions &options, const CancellationToken &token)
{
    const BinaryFeatureRecord a = extractBinaryFeaturesFromPayload(oldPayload, token);
    const BinaryFeatureRecord b = extractBinaryFeaturesFromPayload(newPayload, token);
    if (!a.ok || !b.ok) {
        BinarySimilarityResult r = compareBinaryFeatures(a, b, options, token);
        r.ok = false;
        r.relation = QStringLiteral("unavailable");
        r.relationLabel = relationLabel(r.relation);
        return r;
    }
    return compareBinaryFeatures(a, b, options, token);
}

BinaryFeatureIndex::BinaryFeatureIndex(const QVector<BinaryFeatureRecord> &records)
{
    for (const BinaryFeatureRecord &record : records)
        add(record);
}

bool BinaryFeatureIndex::add(const BinaryFeatureRecord &record)
{
    if (!record.ok || !validSha256(record.artifactSha))
        return false;
    const int index = static_cast<int>(records_.size());
    records_.append(record);
    if (validSha256(record.rawSha256)) {
        QVector<int> &list = byRawSha_[record.rawSha256];
        if (list.size() < kMaxPostingsPerTokenStored && !list.contains(index))
            list.append(index);
    }
    if (validSha256(record.normalizedContentSha256)) {
        QVector<int> &list = byNormalizedSha_[record.normalizedContentSha256];
        if (list.size() < kMaxPostingsPerTokenStored && !list.contains(index))
            list.append(index);
    }
    for (const BinarySectionFeature &s : record.sections) {
        if (s.metadata || !validSha256(s.sha256))
            continue;
        QVector<int> &list = bySectionHash_[s.sha256];
        if (list.size() < kMaxPostingsPerTokenStored && !list.contains(index))
            list.append(index);
    }
    const QHash<QString, QStringList> tokens = binaryFeatureDimensionTokens(record);
    int tokenCount = 0;
    for (const QString &dim : dimensionKeys()) {
        for (const QString &t : tokens.value(dim)) {
            if (tokenCount >= kMaxIndexedTokensPerRecord)
                break;
            const QString key = dim + QLatin1Char('|') + t.left(220);
            QVector<int> &list = byToken_[key];
            if (list.size() < kMaxPostingsPerTokenStored && !list.contains(index))
                list.append(index);
            ++tokenCount;
        }
        if (tokenCount >= kMaxIndexedTokensPerRecord)
            break;
    }
    return true;
}

bool BinaryFeatureIndex::findTarget(const QVector<BinaryFeatureRecord> &records, const QString &artifactSha256,
                                    const QString &firmwareSha256, const QString &path, int *outIndex) const
{
    const QString sha = artifactSha256.trimmed().toLower();
    const QString fw = firmwareSha256.trimmed().toLower();
    const QString cleanPath = path.trimmed();
    int fallback = -1;
    for (int i = 0; i < records.size(); ++i) {
        const BinaryFeatureRecord &r = records[i];
        if (r.artifactSha.compare(sha, Qt::CaseInsensitive) != 0)
            continue;
        if (!fw.isEmpty() && r.firmwareSha.compare(fw, Qt::CaseInsensitive) != 0)
            continue;
        if (!cleanPath.isEmpty() && r.path != cleanPath)
            continue;
        if (fw.isEmpty() && cleanPath.isEmpty())
            return outIndex ? (*outIndex = i, true) : true;
        if (r.firmwareSha.compare(fw, Qt::CaseInsensitive) == 0 && (cleanPath.isEmpty() || r.path == cleanPath))
            return outIndex ? (*outIndex = i, true) : true;
        if (fallback < 0)
            fallback = i;
    }
    if (fallback >= 0) {
        if (outIndex)
            *outIndex = fallback;
        return true;
    }
    return false;
}

BinaryCandidateSearchResult BinaryFeatureIndex::search(const QString &targetArtifactSha256, const BinaryCandidateOptions &options,
                                                       const QString &targetFirmwareSha256, const QString &targetPath,
                                                       const CancellationToken &token) const
{
    token.throwIfCancelled();
    BinaryCandidateSearchResult out;
    out.targetArtifactSha256 = targetArtifactSha256.trimmed().toLower();
    out.targetFirmwareSha256 = targetFirmwareSha256.trimmed().toLower();
    out.targetPath = targetPath.trimmed().left(1000);
    out.indexedFeatureCount = size();
    out.limitation = trBi("Candidate retrieval uses a bounded inverted token index and compares only generated candidates; truncation and postings bounds are reported. Exact full-byte groups are handled by exact-match research. Retrieval recall is not guaranteed when bounds truncate candidate generation or when metadata features are absent.");
    int targetIndex = -1;
    if (!validSha256(out.targetArtifactSha256)) {
        out.error = trBi("Target artifact SHA-256 is invalid.");
        return out;
    }
    if (!findTarget(records_, out.targetArtifactSha256, out.targetFirmwareSha256, out.targetPath, &targetIndex)) {
        out.error = trBi("Target artifact is not present in the binary feature index: %1").arg(out.targetArtifactSha256.left(64));
        return out;
    }
    const BinaryFeatureRecord &target = records_[targetIndex];
    out.targetPath = target.path;
    out.targetFirmwareSha256 = target.firmwareSha;
    const int maxCandidates = std::clamp(options.maxCandidates, 1, 5000);
    const int maxComparisons = std::clamp(options.maxComparisons, 1, 10000);
    const int maxResults = std::clamp(options.maxResults, 1, 2000);
    const int maxPostings = std::clamp(options.maxPostingsPerToken, 1, 4096);
    const double minSizeRatio = std::clamp(options.minSizeRatio, 0.0, 1.0);
    const QHash<QString, QStringList> targetTokens = binaryFeatureDimensionTokens(target);
    QHash<int, int> sharedTokenCount;
    QHash<int, QStringList> bases;
    QSet<int> exactNormCandidates;
    QSet<int> exactRawCandidates;
    if (validSha256(target.rawSha256)) {
        for (int idx : byRawSha_.value(target.rawSha256)) {
            if (idx != targetIndex) {
                exactRawCandidates.insert(idx);
                bases[idx].append(QStringLiteral("same_raw_sha256"));
            }
        }
    }
    if (validSha256(target.normalizedContentSha256)) {
        for (int idx : byNormalizedSha_.value(target.normalizedContentSha256)) {
            if (idx != targetIndex) {
                exactNormCandidates.insert(idx);
                bases[idx].append(QStringLiteral("same_normalized_content_sha256"));
            }
        }
    }
    for (const BinarySectionFeature &s : target.sections) {
        if (s.metadata || !validSha256(s.sha256))
            continue;
        for (int idx : bySectionHash_.value(s.sha256)) {
            if (idx != targetIndex)
                bases[idx].append(QStringLiteral("shared_section_hash"));
        }
    }
    int tokensUsed = 0;
    for (const QString &dim : dimensionKeys()) {
        for (const QString &t : targetTokens.value(dim)) {
            if (tokensUsed++ >= kMaxIndexedTokensPerRecord) {
                out.truncated = true;
                if (out.truncationReasons.size() < 8)
                    out.truncationReasons.append(trBi("Target token traversal hit the per-record token bound."));
                break;
            }
            const QVector<int> postings = byToken_.value(dim + QLatin1Char('|') + t.left(220));
            if (postings.size() > maxPostings) {
                out.truncated = true;
                if (out.truncationReasons.size() < 8)
                    out.truncationReasons.append(trBi("A token posting list exceeded the configured posting bound; some candidates may not have been generated."));
            }
            const int take = std::min<int>(static_cast<int>(postings.size()), maxPostings);
            for (int i = 0; i < take; ++i) {
                const int idx = postings[i];
                if (idx == targetIndex)
                    continue;
                ++sharedTokenCount[idx];
            }
        }
        if (tokensUsed >= kMaxIndexedTokensPerRecord)
            break;
    }
    QSet<int> allCandidates = exactRawCandidates;
    for (auto it = sharedTokenCount.constBegin(); it != sharedTokenCount.constEnd(); ++it)
        allCandidates.insert(it.key());
    for (auto it = bases.constBegin(); it != bases.constEnd(); ++it)
        allCandidates.insert(it.key());
    QVector<int> filtered;
    filtered.reserve(allCandidates.size());
    int filteredOutArchitecture = 0;
    int filteredOutSize = 0;
    int filteredOutSameFirmware = 0;
    for (int idx : allCandidates) {
        const BinaryFeatureRecord &r = records_[idx];
        if (!r.ok)
            continue;
        if (!options.includeSameFirmware && !target.firmwareSha.isEmpty() && r.firmwareSha == target.firmwareSha) {
            ++filteredOutSameFirmware;
            continue;
        }
        if (!options.includeCrossArchitectureMetadata) {
            const bool compatible = r.formatKey == target.formatKey && r.architecture == target.architecture &&
                                    r.bits == target.bits && r.endianness == target.endianness;
            if (!compatible) {
                ++filteredOutArchitecture;
                continue;
            }
        }
        if (!options.includeSameArtifactOccurrence && r.artifactSha == target.artifactSha &&
            r.firmwareSha == target.firmwareSha && r.path == target.path)
            continue;
        if (target.size > 0 && r.size > 0 && minSizeRatio > 0.0) {
            const double ratio = static_cast<double>(std::min(target.size, r.size)) / static_cast<double>(std::max(target.size, r.size));
            if (ratio < minSizeRatio) {
                ++filteredOutSize;
                continue;
            }
        }
        filtered.append(idx);
    }
    out.candidatesGenerated = static_cast<int>(filtered.size());
    out.candidateBasis.append(trBi("Architecture/format filter removed %1 candidate(s); size-ratio filter removed %2; same-firmware filter removed %3.").arg(filteredOutArchitecture).arg(filteredOutSize).arg(filteredOutSameFirmware));
    if (filtered.size() > maxCandidates) {
        out.truncated = true;
        out.truncationReasons.append(trBi("Candidate generation produced %1 candidate(s); only the top %2 by indexed shared-token count were scored.").arg(filtered.size()).arg(maxCandidates));
    }
    std::sort(filtered.begin(), filtered.end(), [&](int x, int y) {
        const bool ex = exactRawCandidates.contains(x);
        const bool ey = exactRawCandidates.contains(y);
        if (ex != ey)
            return ex;
        const int sx = sharedTokenCount.value(x);
        const int sy = sharedTokenCount.value(y);
        if (sx != sy)
            return sx > sy;
        const BinaryFeatureRecord &rx = records_[x];
        const BinaryFeatureRecord &ry = records_[y];
        const QString kx = rx.firmwareSha + QLatin1Char('|') + rx.artifactSha + QLatin1Char('|') + rx.path;
        const QString ky = ry.firmwareSha + QLatin1Char('|') + ry.artifactSha + QLatin1Char('|') + ry.path;
        return kx < ky;
    });
    if (filtered.size() > maxCandidates)
        filtered.resize(maxCandidates);
    const int compareCount = std::min<int>(static_cast<int>(filtered.size()), maxComparisons);
    if (compareCount < filtered.size()) {
        out.truncated = true;
        out.truncationReasons.append(trBi("Only %1 of %2 generated candidate(s) were compared under the comparison bound.").arg(compareCount).arg(filtered.size()));
    }
    out.candidatesCompared = compareCount;
    for (int i = 0; i < compareCount; ++i) {
        token.throwIfCancelled();
        const int idx = filtered[i];
        const BinaryFeatureRecord &cand = records_[idx];
        BinarySimilarityResult r = compareBinaryFeatures(target, cand, {}, token);
        if (!r.ok)
            continue;
        QStringList basis = bases.value(idx);
        const int st = sharedTokenCount.value(idx);
        if (st > 0)
            basis.append(QStringLiteral("shared_indexed_tokens:%1").arg(st));
        if (!r.exactSectionContentMatch && r.dimensions.size() > 0) {
            QStringList dims;
            for (const BinarySimilarityDimension &d : r.dimensions) {
                if (d.compared && d.shared > 0)
                    dims.append(d.key + QLatin1Char('=') + QString::number(d.score, 'f', 2));
            }
            if (!dims.isEmpty())
                basis.append(QStringLiteral("dimension_jaccard:%1").arg(dims.join(QLatin1Char(','))));
        }
        basis.removeDuplicates();
        r.retrievalReasons = basis.mid(0, 12);
        out.results.append(r);
    }
    std::sort(out.results.begin(), out.results.end(), [](const BinarySimilarityResult &a, const BinarySimilarityResult &b) {
        const int ra = relationRank(a.relation);
        const int rb = relationRank(b.relation);
        if (ra != rb)
            return ra > rb;
        if (std::abs(a.score - b.score) > 1e-12)
            return a.score > b.score;
        if (a.newFirmwareSha != b.newFirmwareSha)
            return a.newFirmwareSha < b.newFirmwareSha;
        if (a.newArtifactSha256 != b.newArtifactSha256)
            return a.newArtifactSha256 < b.newArtifactSha256;
        return a.newPath < b.newPath;
    });
    if (out.results.size() > maxResults) {
        out.truncated = true;
        out.truncationReasons.append(trBi("Result list was capped at %1 entry/entries from %2 compared candidate(s).").arg(maxResults).arg(compareCount));
        out.results.resize(maxResults);
    }
    out.resultCount = static_cast<int>(out.results.size());
    out.ok = true;
    out.explanation = trBi("Indexed %1 feature record(s); generated %2 candidate(s), compared %3 and returned %4 result(s)%5.").arg(out.indexedFeatureCount).arg(out.candidatesGenerated).arg(out.candidatesCompared).arg(out.resultCount).arg(out.truncated ? trBi(" with explicit truncation") : QString());
    return out;
}

QJsonObject binarySimilarityDimensionToJson(const BinarySimilarityDimension &d)
{
    return QJsonObject{{QStringLiteral("key"), d.key},
                       {QStringLiteral("label"), d.label},
                       {QStringLiteral("availableOld"), d.availableOld},
                       {QStringLiteral("availableNew"), d.availableNew},
                       {QStringLiteral("compared"), d.compared},
                       {QStringLiteral("skippedForArchitectureBoundary"), d.skippedForArchitectureBoundary},
                       {QStringLiteral("weight"), d.weight},
                       {QStringLiteral("score"), d.score},
                       {QStringLiteral("shared"), d.shared},
                       {QStringLiteral("oldCount"), d.oldCount},
                       {QStringLiteral("newCount"), d.newCount},
                       {QStringLiteral("sharedSamples"), QJsonArray::fromStringList(d.sharedSamples)},
                       {QStringLiteral("oldOnlySamples"), QJsonArray::fromStringList(d.oldOnlySamples)},
                       {QStringLiteral("newOnlySamples"), QJsonArray::fromStringList(d.newOnlySamples)},
                       {QStringLiteral("explanation"), d.explanation}};
}

QJsonObject binarySimilarityResultToJson(const BinarySimilarityResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), r.schema);
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("algorithm"), r.algorithm);
    o.insert(QStringLiteral("featureSchema"), r.featureSchema);
    o.insert(QStringLiteral("policyVersion"), r.policyVersion);
    o.insert(QStringLiteral("oldArtifactSha256"), r.oldArtifactSha256);
    o.insert(QStringLiteral("newArtifactSha256"), r.newArtifactSha256);
    o.insert(QStringLiteral("oldFirmwareSha"), r.oldFirmwareSha);
    o.insert(QStringLiteral("newFirmwareSha"), r.newFirmwareSha);
    o.insert(QStringLiteral("oldPath"), r.oldPath);
    o.insert(QStringLiteral("newPath"), r.newPath);
    o.insert(QStringLiteral("oldSize"), static_cast<double>(r.oldSize));
    o.insert(QStringLiteral("newSize"), static_cast<double>(r.newSize));
    o.insert(QStringLiteral("oldFormat"), r.oldFormat);
    o.insert(QStringLiteral("newFormat"), r.newFormat);
    o.insert(QStringLiteral("oldArchitecture"), r.oldArchitecture);
    o.insert(QStringLiteral("newArchitecture"), r.newArchitecture);
    o.insert(QStringLiteral("sameArchitecture"), r.sameArchitecture);
    o.insert(QStringLiteral("sameFormat"), r.sameFormat);
    o.insert(QStringLiteral("architecturesCompatible"), r.architecturesCompatible);
    o.insert(QStringLiteral("byteIdentical"), r.byteIdentical);
    o.insert(QStringLiteral("normalizedContentIdentical"), r.normalizedContentIdentical);
    o.insert(QStringLiteral("exactSectionContentMatch"), r.exactSectionContentMatch);
    o.insert(QStringLiteral("exactSegmentContentMatch"), r.exactSegmentContentMatch);
    o.insert(QStringLiteral("oldContentIdentityBasis"), r.oldContentIdentityBasis);
    o.insert(QStringLiteral("newContentIdentityBasis"), r.newContentIdentityBasis);
    o.insert(QStringLiteral("instructionComparisonPerformed"), r.instructionComparisonPerformed);
    o.insert(QStringLiteral("featureCoverageSufficient"), r.featureCoverageSufficient);
    o.insert(QStringLiteral("identityClass"), r.identityClass);
    o.insert(QStringLiteral("relation"), r.relation);
    o.insert(QStringLiteral("relationLabel"), r.relationLabel);
    o.insert(QStringLiteral("score"), r.score);
    o.insert(QStringLiteral("scoreKind"), QStringLiteral("weighted_jaccard_not_probability"));
    o.insert(QStringLiteral("featureCoverage"), r.featureCoverage);
    o.insert(QStringLiteral("thresholdUsed"), r.thresholdUsed);
    o.insert(QStringLiteral("thresholdPolicy"), r.thresholdPolicy);
    QJsonArray dims;
    for (const BinarySimilarityDimension &d : r.dimensions)
        dims.append(binarySimilarityDimensionToJson(d));
    o.insert(QStringLiteral("dimensions"), dims);
    o.insert(QStringLiteral("comparedDimensions"), QJsonArray::fromStringList(r.comparedDimensions));
    o.insert(QStringLiteral("unavailableDimensions"), QJsonArray::fromStringList(r.unavailableDimensions));
    o.insert(QStringLiteral("matchingFeatures"), QJsonArray::fromStringList(r.matchingFeatures));
    o.insert(QStringLiteral("conflictingFeatures"), QJsonArray::fromStringList(r.conflictingFeatures));
    o.insert(QStringLiteral("retrievalReasons"), QJsonArray::fromStringList(r.retrievalReasons));
    o.insert(QStringLiteral("explanation"), r.explanation);
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

QJsonObject binaryCandidateSearchToJson(const BinaryCandidateSearchResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), r.schema);
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("algorithm"), r.algorithm);
    o.insert(QStringLiteral("featureSchema"), r.featureSchema);
    o.insert(QStringLiteral("policyVersion"), r.policyVersion);
    o.insert(QStringLiteral("targetArtifactSha256"), r.targetArtifactSha256);
    o.insert(QStringLiteral("targetFirmwareSha256"), r.targetFirmwareSha256);
    o.insert(QStringLiteral("targetPath"), r.targetPath);
    o.insert(QStringLiteral("indexedFeatureCount"), r.indexedFeatureCount);
    o.insert(QStringLiteral("candidatesGenerated"), r.candidatesGenerated);
    o.insert(QStringLiteral("candidatesCompared"), r.candidatesCompared);
    o.insert(QStringLiteral("resultCount"), r.resultCount);
    o.insert(QStringLiteral("candidateBasis"), QJsonArray::fromStringList(r.candidateBasis));
    o.insert(QStringLiteral("truncated"), r.truncated);
    o.insert(QStringLiteral("truncationReasons"), QJsonArray::fromStringList(r.truncationReasons));
    QJsonArray arr;
    for (const BinarySimilarityResult &res : r.results)
        arr.append(binarySimilarityResultToJson(res));
    o.insert(QStringLiteral("results"), arr);
    o.insert(QStringLiteral("explanation"), r.explanation);
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

QJsonObject binarySimilarityReportToJson(const QVector<BinarySimilarityResult> &results, const QString &schema)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), schema);
    o.insert(QStringLiteral("ok"), true);
    o.insert(QStringLiteral("algorithm"), QString::fromLatin1(kBinarySimilarityAlgorithm));
    o.insert(QStringLiteral("featureSchema"), QString::fromLatin1(kBinaryFeatureSchema));
    o.insert(QStringLiteral("policyVersion"), QString::fromLatin1(kBinarySimilarityPolicy));
    o.insert(QStringLiteral("resultCount"), static_cast<int>(results.size()));
    QJsonObject relations;
    for (const BinarySimilarityResult &r : results)
        relations.insert(r.relation, relations.value(r.relation).toInt() + 1);
    o.insert(QStringLiteral("relationCounts"), relations);
    QJsonArray arr;
    for (const BinarySimilarityResult &r : results)
        arr.append(binarySimilarityResultToJson(r));
    o.insert(QStringLiteral("results"), arr);
    o.insert(QStringLiteral("limitation"), trBi("Similarity relations and scores summarize static comparable feature evidence only; they are not probabilities of origin, source-code identity, ancestry, vulnerability or behavioral equivalence."));
    return o;
}

namespace {

void addExactOccurrences(const CorpusIndex &corpus, const QString &artifactSha, const QHash<QString, CorpusFirmwareRecord> &firmwares,
                         const CancellationToken &token, int *artifactCount, QSet<QString> *seenKeys,
                         QVector<BinaryExactMatchOccurrence> &out)
{
    if (*artifactCount >= kMaxExactGroupArtifacts || !validSha256(artifactSha))
        return;
    ++*artifactCount;
    const QVector<CorpusArtifactRecord> occ = corpus.occurrencesForHash(artifactSha);
    int added = 0;
    for (const CorpusArtifactRecord &a : occ) {
        token.throwIfCancelled();
        if (added >= 64)
            break;
        const QString key = a.firmwareSha + QLatin1Char('|') + a.sha256 + QLatin1Char('|') + a.path + QLatin1Char('|') + QString::number(a.occurrenceId);
        if (seenKeys->contains(key))
            continue;
        seenKeys->insert(key);
        BinaryExactMatchOccurrence o;
        o.artifactSha256 = a.sha256;
        o.firmwareSha = a.firmwareSha;
        const auto fw = firmwares.constFind(a.firmwareSha);
        o.firmwareLabel = fw != firmwares.constEnd() ? fw->label.left(160) : QString();
        o.kind = a.kind.left(120);
        o.scope = a.scope.left(400);
        o.path = a.path.left(1000);
        o.name = a.name.left(300);
        o.origin = a.origin.left(80);
        o.derived = a.derived;
        o.sourceOffset = a.sourceOffset;
        o.provenance = a.provenance.left(800);
        out.append(o);
        ++added;
    }
}

QJsonObject exactOccurrenceToJson(const BinaryExactMatchOccurrence &o)
{
    return QJsonObject{{QStringLiteral("artifactSha256"), o.artifactSha256},
                       {QStringLiteral("firmwareSha"), o.firmwareSha},
                       {QStringLiteral("firmwareLabel"), o.firmwareLabel},
                       {QStringLiteral("kind"), o.kind},
                       {QStringLiteral("scope"), o.scope},
                       {QStringLiteral("path"), o.path},
                       {QStringLiteral("name"), o.name},
                       {QStringLiteral("origin"), o.origin},
                       {QStringLiteral("derived"), o.derived},
                       {QStringLiteral("sourceOffset"), o.sourceOffset == kInvalidOffset ? QString() : QStringLiteral("0x%1").arg(o.sourceOffset, 0, 16)},
                       {QStringLiteral("provenance"), o.provenance}};
}

} // namespace

BinaryExactMatchResult findExactBinaryMatches(const CorpusIndex &corpus, const QString &artifactSha256,
                                              const QString &firmwareSha256, const QString &path,
                                              const CancellationToken &token)
{
    BinaryExactMatchResult out;
    out.targetArtifactSha256 = artifactSha256.trimmed().toLower();
    out.targetFirmwareSha256 = firmwareSha256.trimmed().toLower();
    out.targetPath = path.trimmed().left(1000);
    out.limitation = trBi("Exact groups report equivalent indexed hashes or identical supported non-metadata section-content token sets only. They do not prove source identity, behavioral equivalence, runtime use or provenance intent; metadata-only similarity is never included.");
    if (!corpus.isOpen()) {
        out.error = trBi("Corpus is not open.");
        return out;
    }
    if (!validSha256(out.targetArtifactSha256)) {
        out.error = trBi("Target artifact SHA-256 is invalid.");
        return out;
    }
    const QVector<CorpusBinaryFeatureRecord> stored = corpus.allBinaryFeatures(50000);
    QVector<BinaryFeatureRecord> features;
    features.reserve(stored.size());
    int invalid = 0;
    for (const CorpusBinaryFeatureRecord &rec : stored) {
        QJsonParseError pe;
        const QJsonDocument doc = QJsonDocument::fromJson(rec.featureJson.toUtf8(), &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
            ++invalid;
            continue;
        }
        BinaryFeatureRecord f = binaryFeaturesFromJson(doc.object());
        if (f.ok)
            features.append(f);
    }
    int targetIndex = -1;
    const BinaryFeatureIndex index(features);
    if (!index.findTarget(features, out.targetArtifactSha256, out.targetFirmwareSha256, out.targetPath, &targetIndex)) {
        out.error = trBi("Target artifact is not present in indexed binary features: %1").arg(out.targetArtifactSha256.left(64));
        return out;
    }
    out.targetFound = true;
    const BinaryFeatureRecord &target = features[targetIndex];
    out.targetPath = target.path;
    out.targetFirmwareSha256 = target.firmwareSha;
    QHash<QString, CorpusFirmwareRecord> firmwares;
    for (const CorpusFirmwareRecord &f : corpus.firmwares())
        firmwares.insert(f.sha256, f);
    QSet<QString> seenKeys;
    // 1. Exact full bytes: every occurrence of the artifact SHA.
    {
        BinaryExactMatchGroup g;
        g.identityClass = QStringLiteral("exact_full_bytes");
        g.explanation = trBi("Identical full artifact SHA-256 values across all indexed occurrences. Container paths and provenance are preserved per occurrence.");
        int n = 0;
        addExactOccurrences(corpus, target.artifactSha, firmwares, token, &n, &seenKeys, g.occurrences);
        if (out.targetFirmwareSha256.isEmpty() && out.targetArtifactSha256 == target.artifactSha && g.occurrences.isEmpty()) {
            // Feature row exists without an artifact occurrence (should not happen for indexed data).
            out.error = trBi("Exact full-byte group has no occurrence metadata.");
        }
        if (!g.occurrences.isEmpty())
            out.groups.append(g);
    }
    // 2. Exact normalized supported content (same format/architecture).
    {
        BinaryExactMatchGroup g;
        g.identityClass = QStringLiteral("exact_normalized_content");
        g.explanation = trBi("Identical normalized supported-content SHA-256 values for the same format/architecture; full-file bytes differ. Symbol tables, metadata or layout may differ.");
        int n = 0;
        QSet<QString> artifactShas;
        artifactShas.insert(target.artifactSha);
        for (const BinaryFeatureRecord &f : features) {
            if (n >= kMaxExactGroupArtifacts || g.occurrences.size() >= 128)
                break;
            if (!validSha256(target.normalizedContentSha256) || f.normalizedContentSha256 != target.normalizedContentSha256)
                continue;
            if (f.formatKey != target.formatKey || f.architecture != target.architecture || f.bits != target.bits ||
                f.endianness != target.endianness)
                continue;
            if (f.artifactSha == target.artifactSha || artifactShas.contains(f.artifactSha))
                continue;
            artifactShas.insert(f.artifactSha);
            addExactOccurrences(corpus, f.artifactSha, firmwares, token, &n, &seenKeys, g.occurrences);
        }
        if (!g.occurrences.isEmpty())
            out.groups.append(g);
    }
    // 3. Identical supported non-metadata section content set (not normalized names/layout).
    {
        const QString targetBasis = contentBasisFor(target);
        const QStringList targetSections = binaryFeatureDimensionTokens(target).value(QStringLiteral("section_content"));
        if (!targetSections.isEmpty() && targetBasis != QStringLiteral("unavailable")) {
            const QSet<QString> targetSet(targetSections.cbegin(), targetSections.cend());
            const bool segmentBasis = targetBasis == QStringLiteral("pt_load_segments");
            BinaryExactMatchGroup g;
            g.identityClass = segmentBasis ? QStringLiteral("exact_segment_content") : QStringLiteral("exact_section_content");
            g.explanation = segmentBasis
                                ? trBi("Identical sets of supported PT_LOAD segment-content SHA-256 hashes for the same format/architecture when section tables are unavailable; layout, metadata or whole files differ.")
                                : trBi("Identical sets of supported non-metadata section-content SHA-256 hashes for the same format/architecture; section names, layout, metadata or whole files differ.");
            int n = 0;
            QSet<QString> artifactShas;
            artifactShas.insert(target.artifactSha);
            for (const BinaryFeatureRecord &f : features) {
                if (n >= kMaxExactGroupArtifacts || g.occurrences.size() >= 128)
                    break;
                if (f.artifactSha == target.artifactSha || artifactShas.contains(f.artifactSha))
                    continue;
                if (f.formatKey != target.formatKey || f.architecture != target.architecture || f.bits != target.bits ||
                    f.endianness != target.endianness)
                    continue;
                if (validSha256(target.normalizedContentSha256) && f.normalizedContentSha256 == target.normalizedContentSha256)
                    continue; // already reported in exact normalized group
                if (contentBasisFor(f) != targetBasis)
                    continue;
                const QStringList list = binaryFeatureDimensionTokens(f).value(QStringLiteral("section_content"));
                if (list.isEmpty())
                    continue;
                const QSet<QString> set(list.cbegin(), list.cend());
                if (set != targetSet)
                    continue;
                artifactShas.insert(f.artifactSha);
                addExactOccurrences(corpus, f.artifactSha, firmwares, token, &n, &seenKeys, g.occurrences);
            }
            if (!g.occurrences.isEmpty())
                out.groups.append(g);
        }
    }
    for (BinaryExactMatchGroup &g : out.groups) {
        std::sort(g.occurrences.begin(), g.occurrences.end(), [](const BinaryExactMatchOccurrence &a, const BinaryExactMatchOccurrence &b) {
            const QString ka = a.firmwareSha + QLatin1Char('|') + a.artifactSha256 + QLatin1Char('|') + a.path + QLatin1Char('|') + a.scope;
            const QString kb = b.firmwareSha + QLatin1Char('|') + b.artifactSha256 + QLatin1Char('|') + b.path + QLatin1Char('|') + b.scope;
            return ka < kb;
        });
    }
    out.ok = true;
    return out;
}

QJsonObject binaryExactMatchToJson(const BinaryExactMatchResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), r.schema);
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("targetArtifactSha256"), r.targetArtifactSha256);
    o.insert(QStringLiteral("targetFirmwareSha256"), r.targetFirmwareSha256);
    o.insert(QStringLiteral("targetPath"), r.targetPath);
    o.insert(QStringLiteral("targetFound"), r.targetFound);
    o.insert(QStringLiteral("groupCount"), static_cast<int>(r.groups.size()));
    QJsonArray groups;
    for (const BinaryExactMatchGroup &g : r.groups) {
        QJsonArray occ;
        for (const BinaryExactMatchOccurrence &oc : g.occurrences)
            occ.append(exactOccurrenceToJson(oc));
        groups.append(QJsonObject{{QStringLiteral("identityClass"), g.identityClass},
                                  {QStringLiteral("explanation"), g.explanation},
                                  {QStringLiteral("occurrenceCount"), static_cast<int>(g.occurrences.size())},
                                  {QStringLiteral("occurrences"), occ}});
    }
    o.insert(QStringLiteral("groups"), groups);
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

namespace {

QString mdSafe(const QString &text)
{
    QString s = text;
    s.replace(QLatin1Char('|'), QStringLiteral("\\|"));
    s.replace(QLatin1Char('\n'), QLatin1Char(' '));
    s.replace(QLatin1Char('\r'), QLatin1Char(' '));
    return s.left(500);
}

QByteArray similarityMarkdownBody(const BinarySimilarityResult &r)
{
    QString out;
    out += QStringLiteral("- Old artifact: `%1` (%2 bytes, %3 %4, `%5`)").arg(r.oldArtifactSha256).arg(r.oldSize).arg(r.oldFormat).arg(r.oldArchitecture).arg(r.oldPath.left(200));
    out += QStringLiteral("\n- New artifact: `%1` (%2 bytes, %3 %4, `%5`)").arg(r.newArtifactSha256).arg(r.newSize).arg(r.newFormat).arg(r.newArchitecture).arg(r.newPath.left(200));
    out += QStringLiteral("\n- Relation: **%1** (`%2`), score %3, coverage %4, threshold %5").arg(r.relationLabel).arg(r.relation).arg(QString::number(r.score, 'f', 4)).arg(QString::number(r.featureCoverage, 'f', 2)).arg(QString::number(r.thresholdUsed, 'f', 2));
    out += QStringLiteral("\n- Architecture/format: sameArchitecture=%1, sameFormat=%2, instructionComparisonPerformed=%3\n\n").arg(r.sameArchitecture ? QStringLiteral("yes") : QStringLiteral("no")).arg(r.sameFormat ? QStringLiteral("yes") : QStringLiteral("no")).arg(r.instructionComparisonPerformed ? QStringLiteral("yes") : QStringLiteral("no"));
    out += r.explanation + QStringLiteral("\n\n");
    out += QStringLiteral("| Dimension | Compared | Weight | Score | Shared | Old | New | Explanation |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for (const BinarySimilarityDimension &d : r.dimensions) {
        out += QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 | %7 | %8 |\n")
                   .arg(mdSafe(d.key))
                   .arg(d.compared ? QStringLiteral("yes") : QStringLiteral("no"))
                   .arg(QString::number(d.weight, 'f', 2))
                   .arg(QString::number(d.score, 'f', 4))
                   .arg(d.shared)
                   .arg(d.oldCount)
                   .arg(d.newCount)
                   .arg(mdSafe(d.explanation));
    }
    out += QStringLiteral("\n**Matching feature samples:** ");
    out += r.matchingFeatures.isEmpty() ? QStringLiteral("none (or omitted by bound)") : mdSafe(r.matchingFeatures.join(QStringLiteral(", ")));
    out += QStringLiteral("\n\n**Conflicting feature samples:** ");
    out += r.conflictingFeatures.isEmpty() ? QStringLiteral("none (or omitted by bound)") : mdSafe(r.conflictingFeatures.join(QStringLiteral(", ")));
    out += QStringLiteral("\n\n**Policy:** %1\n\n**Limitation:** %2\n").arg(r.thresholdPolicy).arg(r.limitation);
    return out.toUtf8();
}

} // namespace

QByteArray renderBinarySimilarityMarkdown(const BinarySimilarityResult &r)
{
    QString out;
    out += QStringLiteral("# FirmwareScope binary similarity report\n\n");
    out += QStringLiteral("- Schema: `%1` / algorithm `%2`\n- Feature schema `%3` / policy `%4`\n- Tool: FirmwareScope\n\n").arg(r.schema).arg(r.algorithm).arg(r.featureSchema).arg(r.policyVersion);
    if (!r.ok) {
        out += QStringLiteral("Comparison unavailable: %1\n\n%2\n").arg(r.error).arg(r.limitation);
        return out.toUtf8();
    }
    out += similarityMarkdownBody(r);
    return out.toUtf8();
}

QByteArray renderBinaryCandidateSearchMarkdown(const BinaryCandidateSearchResult &r)
{
    QString out;
    out += QStringLiteral("# FirmwareScope binary candidate research report\n\n");
    out += QStringLiteral("- Schema: `%1`\n- Algorithm: `%2`; feature schema: `%3`; policy: `%4`\n").arg(r.schema).arg(r.algorithm).arg(r.featureSchema).arg(r.policyVersion);
    out += QStringLiteral("- Target artifact: `%1`; firmware: `%2`; path: `%3`\n").arg(r.targetArtifactSha256).arg(r.targetFirmwareSha256).arg(r.targetPath);
    out += QStringLiteral("- Indexed feature records: %1; candidates generated: %2; compared: %3; results: %4; truncated: %5\n\n").arg(r.indexedFeatureCount).arg(r.candidatesGenerated).arg(r.candidatesCompared).arg(r.resultCount).arg(r.truncated ? QStringLiteral("yes") : QStringLiteral("no"));
    if (!r.ok)
        out += QStringLiteral("Search unavailable: %1\n\n").arg(r.error);
    out += r.explanation + QStringLiteral("\n\n");
    if (!r.candidateBasis.isEmpty())
        out += QStringLiteral("**Candidate filtering:** ") + mdSafe(r.candidateBasis.join(QStringLiteral(" "))) + QStringLiteral("\n\n");
    if (!r.truncationReasons.isEmpty()) {
        out += QStringLiteral("**Truncation:**\n");
        for (const QString &t : r.truncationReasons)
            out += QStringLiteral("- %1\n").arg(mdSafe(t));
        out += QLatin1Char('\n');
    }
    for (const BinarySimilarityResult &res : r.results) {
        out += QStringLiteral("## %1 — `%2`\n\n").arg(res.relationLabel).arg(res.newArtifactSha256.left(16));
        out += similarityMarkdownBody(res);
        if (!res.retrievalReasons.isEmpty())
            out += QStringLiteral("\n**Candidate retrieval basis:** %1\n").arg(mdSafe(res.retrievalReasons.join(QStringLiteral("; "))));
        out += QLatin1Char('\n');
    }
    out += QStringLiteral("## Limitations\n\n%1\n").arg(r.limitation);
    return out.toUtf8();
}

QByteArray renderBinaryExactMatchMarkdown(const BinaryExactMatchResult &r)
{
    QString out;
    out += QStringLiteral("# FirmwareScope exact binary match report\n\n");
    out += QStringLiteral("- Schema: `%1`\n- Target artifact: `%2` (firmware scope `%3`, path `%4`)\n- Target found: %5\n\n").arg(r.schema).arg(r.targetArtifactSha256).arg(r.targetFirmwareSha256.isEmpty() ? QStringLiteral("all") : r.targetFirmwareSha256).arg(r.targetPath).arg(r.targetFound ? QStringLiteral("yes") : QStringLiteral("no"));
    if (!r.ok)
        out += QStringLiteral("Exact match research unavailable: %1\n\n").arg(r.error);
    for (const BinaryExactMatchGroup &g : r.groups) {
        out += QStringLiteral("## %1\n\n%2\n\n").arg(g.identityClass).arg(g.explanation);
        out += QStringLiteral("| Artifact | Firmware | Role | Path | Origin |\n| --- | --- | --- | --- | --- |\n");
        for (const BinaryExactMatchOccurrence &o : g.occurrences.mid(0, 200)) {
            out += QStringLiteral("| `%1` | `%2` (%3) | %4 / %5 | %6 | %7 |\n")
                       .arg(o.artifactSha256.left(16))
                       .arg(o.firmwareSha.left(16))
                       .arg(mdSafe(o.firmwareLabel))
                       .arg(mdSafe(o.kind))
                       .arg(mdSafe(o.scope))
                       .arg(mdSafe(o.path))
                       .arg(mdSafe(o.origin));
        }
        out += QLatin1Char('\n');
    }
    out += QStringLiteral("## Limitations\n\n%1\n").arg(r.limitation);
    return out.toUtf8();
}

} // namespace fs
