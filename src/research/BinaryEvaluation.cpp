#include "research/BinaryEvaluation.h"

#include "core/Hash.h"
#include "research/BinaryResearch.h"
#include "research/FunctionCompare.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trEval(const char *text)
{
    return QCoreApplication::translate("BinaryEvaluation", text);
}

bool readBoundedFile(const QString &path, uint64_t maxBytes, QByteArray &out, QString *error)
{
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        if (error)
            *error = trEval("Evaluation input is missing, not a regular file or is a symbolic link: %1").arg(path.left(500));
        return false;
    }
    if (fi.size() < 0 || static_cast<uint64_t>(fi.size()) > maxBytes) {
        if (error)
            *error = trEval("Evaluation input exceeds the %1-byte bound: %2").arg(maxBytes).arg(path.left(500));
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = trEval("Cannot open evaluation input read-only: %1").arg(path.left(500));
        return false;
    }
    out = f.read(static_cast<qint64>(maxBytes) + 1);
    if (static_cast<uint64_t>(out.size()) > maxBytes) {
        if (error)
            *error = trEval("Evaluation input exceeded bounds while reading: %1").arg(path.left(500));
        return false;
    }
    return true;
}

double safeRatio(int numerator, int denominator)
{
    return denominator > 0 ? static_cast<double>(numerator) / static_cast<double>(denominator) : 0.0;
}

double f1Score(double precision, double recall)
{
    return (precision + recall) > 0.0 ? 2.0 * precision * recall / (precision + recall) : 0.0;
}

bool relationIsCandidate(const QString &relation)
{
    return relation == QStringLiteral("exact_full_content") || relation == QStringLiteral("exact_normalized_content") ||
           relation == QStringLiteral("exact_section_content") || relation == QStringLiteral("exact_segment_content") ||
           relation == QStringLiteral("high_similarity_candidate") ||
           relation == QStringLiteral("partial_similarity_candidate") || relation == QStringLiteral("weak_similarity_candidate") ||
           relation == QStringLiteral("cross_architecture_metadata_candidate") ||
           relation == QStringLiteral("cross_format_metadata_candidate");
}

bool relationIsExactFull(const QString &relation)
{
    return relation == QStringLiteral("exact_full_content");
}

bool functionClassMatches(const QString &expected, const QString &kindKey)
{
    if (expected == QStringLiteral("match"))
        return kindKey == QStringLiteral("exact_content") || kindKey == QStringLiteral("exact_normalized_content") ||
               kindKey == QStringLiteral("plausible_match") || kindKey == QStringLiteral("ambiguous_candidate");
    if (expected == QStringLiteral("exact"))
        return kindKey == QStringLiteral("exact_content") || kindKey == QStringLiteral("exact_normalized_content");
    if (expected == QStringLiteral("plausible"))
        return kindKey == QStringLiteral("plausible_match");
    if (expected == QStringLiteral("ambiguous"))
        return kindKey == QStringLiteral("ambiguous_candidate");
    return false;
}

} // namespace

BinaryEvaluationResult evaluateBinaryDataset(const QString &manifestPath, const QString &fixtureDir, int maxEntries,
                                             int maxPairs, const CancellationToken &token)
{
    BinaryEvaluationResult r;
    r.datasetPath = manifestPath.left(2000);
    r.limitation = trEval("Evaluation metrics are measured only against manifest-declared ground truth over deterministic synthetic source-controlled fixtures. They are not a general accuracy guarantee, probability calibration, source-code equivalence proof or real-firmware representativeness claim. Fixtures are parsed statically and never executed. Pair labels reflect source/build provenance; similarity scores remain evidence indicators.");
    r.methodology = trEval("For every declared pair, versioned normalized features are extracted statically and compared by the documented weighted-Jaccard policy. Candidate prediction is any non-inconclusive relation (including metadata/interface candidates across architecture/format boundaries); exact prediction is exact full-byte content only. Precision/recall/F1 are computed from declared related-variant/exact-duplicate positives and unrelated negatives; thresholds sweep same-architecture/format pairs only. Candidate retrieval recall checks whether the known related new artifact appears in bounded inverted-index search results for the old artifact. Cross-architecture/format pairs are checked for explicit instruction-comparison boundary violations. Optional function metrics are restricted to listed expected old function names (scopeOnly=true).");
    const int entryLimit = std::clamp(maxEntries, 1, 512);
    const int pairLimit = std::clamp(maxPairs, 1, 20000);
    token.throwIfCancelled();
    QByteArray manifestBytes;
    QString err;
    if (!readBoundedFile(manifestPath, 4ULL * 1024 * 1024, manifestBytes, &err)) {
        r.error = err;
        return r;
    }
    r.datasetSha256 = QString::fromLatin1(QCryptographicHash::hash(manifestBytes, QCryptographicHash::Sha256).toHex());
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(manifestBytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        r.error = trEval("Evaluation manifest is not valid JSON: %1").arg(pe.errorString().left(200));
        return r;
    }
    const QJsonObject root = doc.object();
    r.datasetSchema = root.value(QStringLiteral("schema")).toString();
    if (r.datasetSchema != QString::fromLatin1(kBinaryEvalDatasetSchema)) {
        r.error = trEval("Evaluation manifest schema is not supported (expected %1).").arg(QString::fromLatin1(kBinaryEvalDatasetSchema));
        return r;
    }
    r.datasetName = root.value(QStringLiteral("name")).toString().trimmed().left(200);
    r.sourceProvenance = root.value(QStringLiteral("sourceProvenance")).toString().trimmed().left(2000);
    const QFileInfo manifestInfo(manifestPath);
    const QString manifestDir = manifestInfo.absolutePath();
    const QString sourceRootValue = root.value(QStringLiteral("sourceRoot")).toString().trimmed();
    const QString sourceRoot = sourceRootValue.isEmpty() ? QString() : QDir(manifestDir).absoluteFilePath(sourceRootValue);
    QHash<QString, BinaryEvalEntry> entries;
    QHash<QString, BinaryFeatureRecord> features;
    QHash<QString, QByteArray> payloads;
    const QJsonArray entryArray = root.value(QStringLiteral("entries")).toArray();
    int entryIndex = 0;
    for (const QJsonValue &ev : entryArray) {
        token.throwIfCancelled();
        if (++entryIndex > entryLimit) {
            r.truncated = true;
            r.warnings.append(trEval("Entry list exceeded the %1-entry evaluation bound; remaining entries were ignored.").arg(entryLimit));
            break;
        }
        if (!ev.isObject())
            continue;
        const QJsonObject eo = ev.toObject();
        BinaryEvalEntry e;
        e.id = eo.value(QStringLiteral("id")).toString().trimmed().left(120);
        const QString relPath = eo.value(QStringLiteral("path")).toString().trimmed().left(1000);
        e.manifestSourcePath = eo.value(QStringLiteral("sourcePath")).toString().trimmed().left(1000);
        e.declaredArchitecture = eo.value(QStringLiteral("architecture")).toString().trimmed().left(80);
        e.declaredFormat = eo.value(QStringLiteral("format")).toString().trimmed().left(80);
        e.family = eo.value(QStringLiteral("family")).toString().trimmed().left(120);
        e.transformation = eo.value(QStringLiteral("transformation")).toString().trimmed().left(120);
        e.description = eo.value(QStringLiteral("description")).toString().trimmed().left(400);
        if (e.id.isEmpty() || entries.contains(e.id)) {
            r.warnings.append(trEval("Skipped evaluation entry with missing or duplicate id."));
            continue;
        }
        QString resolved;
        if (QFileInfo(relPath).isAbsolute()) {
            resolved = relPath;
        } else if (!fixtureDir.trimmed().isEmpty() && QFileInfo(QDir(fixtureDir).absoluteFilePath(relPath)).exists()) {
            resolved = QDir(fixtureDir).absoluteFilePath(relPath);
        } else if (!sourceRoot.isEmpty() && !e.manifestSourcePath.isEmpty() && QFileInfo(QDir(sourceRoot).absoluteFilePath(e.manifestSourcePath)).exists()) {
            resolved = QDir(sourceRoot).absoluteFilePath(e.manifestSourcePath);
        } else if (!sourceRoot.isEmpty() && QFileInfo(QDir(sourceRoot).absoluteFilePath(relPath)).exists()) {
            resolved = QDir(sourceRoot).absoluteFilePath(relPath);
        } else if (QFileInfo(QDir(manifestDir).absoluteFilePath(relPath)).exists()) {
            resolved = QDir(manifestDir).absoluteFilePath(relPath);
        } else {
            resolved = fixtureDir.isEmpty() ? QDir(manifestDir).absoluteFilePath(relPath) : QDir(fixtureDir).absoluteFilePath(relPath);
        }
        e.path = QFileInfo(resolved).absoluteFilePath();
        QByteArray payload;
        if (!readBoundedFile(e.path, 128ULL * 1024 * 1024, payload, &err)) {
            r.error = err;
            return r;
        }
        e.sha256 = QString::fromLatin1(QCryptographicHash::hash(payload, QCryptographicHash::Sha256).toHex());
        BinaryFeatureRecord f = extractBinaryFeaturesFromPayload(payload, token);
        if (!f.ok) {
            r.error = trEval("Feature extraction failed for evaluation entry '%1': %2").arg(e.id, f.error.left(300));
            return r;
        }
        f.path = QStringLiteral("eval:") + e.id;
        f.firmwareSha.clear();
        if (!e.declaredArchitecture.isEmpty() && f.architecture != e.declaredArchitecture)
            r.warnings.append(trEval("Evaluation entry '%1' declared architecture '%2' but static extraction observed '%3'.").arg(e.id, e.declaredArchitecture, f.architecture));
        if (!e.declaredFormat.isEmpty() && f.formatKey != e.declaredFormat)
            r.warnings.append(trEval("Evaluation entry '%1' declared format '%2' but static extraction observed '%3'.").arg(e.id, e.declaredFormat, f.formatKey));
        entries.insert(e.id, e);
        features.insert(e.id, f);
        payloads.insert(e.id, payload);
        ++r.architectureEntryCounts[f.architecture.isEmpty() ? QStringLiteral("unknown") : f.architecture];
    }
    r.entryCount = static_cast<int>(entries.size());
    const QJsonArray pairArray = root.value(QStringLiteral("pairs")).toArray();
    int pairIndex = 0;
    for (const QJsonValue &pv : pairArray) {
        token.throwIfCancelled();
        if (++pairIndex > pairLimit) {
            r.truncated = true;
            r.warnings.append(trEval("Pair list exceeded the %1-pair evaluation bound; remaining pairs were ignored.").arg(pairLimit));
            break;
        }
        if (!pv.isObject())
            continue;
        const QJsonObject po = pv.toObject();
        const QString oldId = po.value(QStringLiteral("old")).toString().trimmed().left(120);
        const QString newId = po.value(QStringLiteral("new")).toString().trimmed().left(120);
        const QString label = po.value(QStringLiteral("label")).toString().trimmed().left(60);
        const QString transformation = po.value(QStringLiteral("transformation")).toString().trimmed().left(120);
        if (!entries.contains(oldId) || !entries.contains(newId)) {
            r.warnings.append(trEval("Skipped evaluation pair referencing unknown entry id '%1' -> '%2'.").arg(oldId.left(60), newId.left(60)));
            continue;
        }
        if (label != QStringLiteral("exact_duplicate") && label != QStringLiteral("related_variant") && label != QStringLiteral("unrelated")) {
            r.warnings.append(trEval("Skipped evaluation pair with unsupported label '%1'.").arg(label.left(40)));
            continue;
        }
        const BinaryFeatureRecord &fa = features[oldId];
        const BinaryFeatureRecord &fb = features[newId];
        const BinarySimilarityResult sim = compareBinaryFeatures(fa, fb, {}, token);
        const bool crossArch = fa.architecture != fb.architecture || fa.bits != fb.bits || fa.endianness != fb.endianness;
        const bool crossFmt = fa.formatKey != fb.formatKey;
        if (crossArch)
            ++r.crossArchitecturePairs;
        if (crossFmt)
            ++r.crossFormatPairs;
        if ((crossArch || crossFmt) &&
            (sim.instructionComparisonPerformed || sim.relation == QStringLiteral("exact_normalized_content") ||
             sim.relation == QStringLiteral("exact_section_content") || sim.relation == QStringLiteral("exact_segment_content") ||
             sim.relation == QStringLiteral("high_similarity_candidate") || sim.relation == QStringLiteral("partial_similarity_candidate") ||
             sim.relation == QStringLiteral("weak_similarity_candidate"))) {
            ++r.boundaryViolations;
            if (r.boundaryViolationDetails.size() < 16)
                r.boundaryViolationDetails.append(QStringLiteral("%1->%2:%3").arg(oldId, newId, sim.relation));
        }
        BinaryEvalPairResult pr;
        pr.oldId = oldId;
        pr.newId = newId;
        pr.groundTruth = label;
        pr.transformation = transformation.isEmpty() ? label : transformation;
        pr.relation = sim.relation;
        pr.relationLabel = sim.relationLabel;
        pr.predictedCandidate = relationIsCandidate(sim.relation);
        pr.predictedExactFull = relationIsExactFull(sim.relation);
        pr.groundTruthPositive = label != QStringLiteral("unrelated");
        pr.score = sim.score;
        pr.featureCoverage = sim.featureCoverage;
        pr.architectureCompatible = sim.instructionComparisonPerformed;
        pr.instructionComparisonPerformed = sim.instructionComparisonPerformed;
        pr.retrievalReasons = sim.retrievalReasons;
        pr.limitation = sim.limitation;
        r.pairs.append(pr);
        ++r.labelCounts[label];
        ++r.transformationCounts[pr.transformation];
        if (pr.groundTruthPositive)
            ++r.relatedPairCount;
        else
            ++r.unrelatedPairCount;
        if (label == QStringLiteral("exact_duplicate"))
            ++r.exactDuplicatePairCount;
        if (pr.predictedCandidate && pr.groundTruthPositive)
            ++r.truePositive;
        else if (pr.predictedCandidate && !pr.groundTruthPositive)
            ++r.falsePositive;
        else if (!pr.predictedCandidate && !pr.groundTruthPositive)
            ++r.trueNegative;
        else
            ++r.falseNegative;
        const bool exactTruth = label == QStringLiteral("exact_duplicate");
        const bool exactPred = pr.predictedExactFull;
        if (exactTruth)
            ++r.exactGroundTruthCount;
        if (exactPred && exactTruth)
            ++r.exactTruePositive;
        else if (exactPred && !exactTruth)
            ++r.exactFalsePositive;
        else if (!exactPred && exactTruth)
            ++r.exactFalseNegative;
    }
    r.pairCount = static_cast<int>(r.pairs.size());
    r.precision = safeRatio(r.truePositive, r.truePositive + r.falsePositive);
    r.recall = safeRatio(r.truePositive, r.truePositive + r.falseNegative);
    r.f1 = f1Score(r.precision, r.recall);
    r.accuracy = safeRatio(r.truePositive + r.trueNegative, r.pairCount);
    r.exactPrecision = safeRatio(r.exactTruePositive, r.exactTruePositive + r.exactFalsePositive);
    r.exactRecall = safeRatio(r.exactTruePositive, r.exactTruePositive + r.exactFalseNegative);
    r.exactF1 = f1Score(r.exactPrecision, r.exactRecall);
    const QVector<double> thresholdValues = {0.30, 0.40, 0.50, 0.60, 0.70, 0.75, 0.80, 0.90};
    for (double threshold : thresholdValues) {
        BinaryEvalThresholdMetrics m;
        m.threshold = threshold;
        for (const BinaryEvalPairResult &pr : r.pairs) {
            if (!pr.architectureCompatible)
                continue; // threshold sweep only for same-architecture/format structural comparisons
            const bool pred = pr.score >= threshold;
            if (pred && pr.groundTruthPositive)
                ++m.truePositive;
            else if (pred && !pr.groundTruthPositive)
                ++m.falsePositive;
            else if (!pred && !pr.groundTruthPositive)
                ++m.trueNegative;
            else
                ++m.falseNegative;
        }
        m.precision = safeRatio(m.truePositive, m.truePositive + m.falsePositive);
        m.recall = safeRatio(m.truePositive, m.truePositive + m.falseNegative);
        m.f1 = f1Score(m.precision, m.recall);
        m.accuracy = safeRatio(m.truePositive + m.trueNegative, m.truePositive + m.falsePositive + m.trueNegative + m.falseNegative);
        r.thresholds.append(m);
    }
    // Candidate retrieval recall: for related pairs with compatible architecture/format, check whether the
    // known new fixture id appears in bounded inverted-index results for the old fixture id.
    QVector<BinaryFeatureRecord> indexRecords;
    indexRecords.reserve(features.size());
    for (const BinaryFeatureRecord &f : features)
        indexRecords.append(f);
    const BinaryFeatureIndex index(indexRecords);
    for (const BinaryEvalPairResult &pr : r.pairs) {
        if (!pr.groundTruthPositive || !pr.architectureCompatible)
            continue;
        const BinaryFeatureRecord &oldF = features[pr.oldId];
        const BinaryFeatureRecord &newF = features[pr.newId];
        BinaryCandidateOptions copts;
        copts.maxCandidates = 64;
        copts.maxComparisons = 128;
        copts.maxResults = 32;
        copts.includeCrossArchitectureMetadata = false;
        copts.includeSameFirmware = true;
        const BinaryCandidateSearchResult cr = index.search(oldF.artifactSha, copts, QString(), oldF.path, token);
        ++r.candidateQueries;
        bool hit = false;
        for (const BinarySimilarityResult &res : cr.results) {
            if (res.newPath == newF.path) {
                hit = true;
                break;
            }
        }
        if (hit)
            ++r.candidateHits;
    }
    r.candidateRetrievalRecall = safeRatio(r.candidateHits, r.candidateQueries);

    // Optional function correspondence evaluation over listed expected mappings only.
    const QJsonArray functionPairs = root.value(QStringLiteral("functionPairs")).toArray();
    r.functionMetrics.scopeOnly = true;
    r.functionMetrics.scopeNote = trEval("Only expected old function names listed in the manifest are counted as prediction scope; unlisted function matches are not counted in TP/FP/FN. This measures declared correspondence tasks, not all-function classification.");
    for (const QJsonValue &fv : functionPairs) {
        token.throwIfCancelled();
        if (!fv.isObject())
            continue;
        const QJsonObject fo = fv.toObject();
        const QString oldId = fo.value(QStringLiteral("old")).toString().trimmed().left(120);
        const QString newId = fo.value(QStringLiteral("new")).toString().trimmed().left(120);
        if (!entries.contains(oldId) || !entries.contains(newId)) {
            r.functionMetrics.warnings.append(trEval("Skipped function evaluation pair with unknown entry id."));
            continue;
        }
        ++r.functionMetrics.pairsEvaluated;
        QVector<QPair<QString, QPair<QString, QString>>> expected; // oldName -> newName, class
        QHash<QString, QPair<QString, QString>> expectedByOld;
        for (const QJsonValue &ev : fo.value(QStringLiteral("expected")).toArray()) {
            if (!ev.isObject())
                continue;
            const QJsonObject eo = ev.toObject();
            const QString oldName = eo.value(QStringLiteral("oldName")).toString().trimmed().left(200);
            const QString newName = eo.value(QStringLiteral("newName")).toString().trimmed().left(200);
            const QString cls = eo.value(QStringLiteral("class")).toString().trimmed().left(40);
            if (oldName.isEmpty() || newName.isEmpty())
                continue;
            expectedByOld.insert(oldName, {newName, cls.isEmpty() ? QStringLiteral("match") : cls});
            ++r.functionMetrics.expectedMappings;
        }
        const FunctionCompareResult cmp = compareFunctions(payloads.value(oldId), payloads.value(newId), {}, token);
        if (!cmp.ok) {
            ++r.functionMetrics.pairsIncomparable;
            for (auto it = expectedByOld.constBegin(); it != expectedByOld.constEnd(); ++it) {
                BinaryFunctionEvalPair fe;
                fe.oldId = oldId;
                fe.newId = newId;
                fe.oldName = it.key();
                fe.newName = it.value().first;
                fe.expectedClass = it.value().second;
                fe.status = QStringLiteral("false_negative");
                fe.detail = cmp.error.left(300);
                r.functionMetrics.entries.append(fe);
                ++r.functionMetrics.falseNegative;
            }
            continue;
        }
        QHash<QString, FunctionMatch> predictedByOld;
        QSet<QString> ambiguousOld;
        for (const FunctionMatch &m : cmp.entries) {
            if (!expectedByOld.contains(m.oldName))
                continue;
            // Prefer exact/strong match over only-old entry when multiple entries exist for same old function.
            if (m.kind == FunctionMatchKind::OnlyOld || m.kind == FunctionMatchKind::OnlyNew)
                continue;
            if (!predictedByOld.contains(m.oldName) || functionMatchKindKey(m.kind) == QStringLiteral("exact_content")) {
                predictedByOld.insert(m.oldName, m);
            }
            if (m.kind == FunctionMatchKind::AmbiguousCandidate)
                ambiguousOld.insert(m.oldName);
        }
        for (auto it = expectedByOld.constBegin(); it != expectedByOld.constEnd(); ++it) {
            const QString oldName = it.key();
            const QString expNew = it.value().first;
            const QString expClass = it.value().second;
            BinaryFunctionEvalPair fe;
            fe.oldId = oldId;
            fe.newId = newId;
            fe.oldName = oldName;
            fe.newName = expNew;
            fe.expectedClass = expClass;
            if (!predictedByOld.contains(oldName)) {
                fe.status = QStringLiteral("false_negative");
                fe.detail = trEval("No function correspondence entry was predicted for this expected old function.");
                ++r.functionMetrics.falseNegative;
            } else {
                const FunctionMatch &m = predictedByOld.value(oldName);
                fe.predictedKind = functionMatchKindKey(m.kind);
                fe.predictedNewName = m.newName;
                const bool sameTarget = expNew == m.newName || m.newName.isEmpty();
                const bool classOk = functionClassMatches(expClass, fe.predictedKind);
                if (sameTarget && classOk) {
                    fe.status = QStringLiteral("true_positive");
                    ++r.functionMetrics.truePositive;
                } else {
                    fe.status = QStringLiteral("false_positive");
                    fe.detail = trEval("Predicted correspondence did not match expected target/class (expected %1/%2, predicted %3/%4).")
                                    .arg(expNew.left(120), expClass.left(40), m.newName.left(120), fe.predictedKind);
                    ++r.functionMetrics.falsePositive;
                }
            }
            r.functionMetrics.entries.append(fe);
        }
    }
    r.functionMetrics.precision = safeRatio(r.functionMetrics.truePositive, r.functionMetrics.truePositive + r.functionMetrics.falsePositive);
    r.functionMetrics.recall = safeRatio(r.functionMetrics.truePositive, r.functionMetrics.truePositive + r.functionMetrics.falseNegative);
    r.functionMetrics.f1 = f1Score(r.functionMetrics.precision, r.functionMetrics.recall);
    r.ok = true;
    return r;
}

QJsonObject binaryEvaluationToJson(const BinaryEvaluationResult &r)
{
    auto qhashToJson = [](const QHash<QString, int> &hash) {
        QJsonObject o;
        QStringList keys = hash.keys();
        keys.sort();
        for (const QString &k : keys)
            o.insert(k, hash.value(k));
        return o;
    };
    QJsonObject o;
    o.insert(QStringLiteral("schema"), r.schema);
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("datasetName"), r.datasetName);
    o.insert(QStringLiteral("datasetSchema"), r.datasetSchema);
    o.insert(QStringLiteral("datasetPathOmitted"), !r.datasetPath.isEmpty());
    o.insert(QStringLiteral("datasetSha256"), r.datasetSha256);
    o.insert(QStringLiteral("sourceProvenance"), r.sourceProvenance);
    o.insert(QStringLiteral("featureSchema"), r.featureSchema);
    o.insert(QStringLiteral("featureAlgorithm"), r.featureAlgorithm);
    o.insert(QStringLiteral("similarityAlgorithm"), r.similarityAlgorithm);
    o.insert(QStringLiteral("similarityPolicy"), r.similarityPolicy);
    o.insert(QStringLiteral("entryCount"), r.entryCount);
    o.insert(QStringLiteral("pairCount"), r.pairCount);
    o.insert(QStringLiteral("relatedPairCount"), r.relatedPairCount);
    o.insert(QStringLiteral("unrelatedPairCount"), r.unrelatedPairCount);
    o.insert(QStringLiteral("exactDuplicatePairCount"), r.exactDuplicatePairCount);
    o.insert(QStringLiteral("labelCounts"), qhashToJson(r.labelCounts));
    o.insert(QStringLiteral("transformationCounts"), qhashToJson(r.transformationCounts));
    o.insert(QStringLiteral("architectureEntryCounts"), qhashToJson(r.architectureEntryCounts));
    o.insert(QStringLiteral("matchingMetrics"), QJsonObject{{QStringLiteral("truePositive"), r.truePositive},
                                                            {QStringLiteral("falsePositive"), r.falsePositive},
                                                            {QStringLiteral("trueNegative"), r.trueNegative},
                                                            {QStringLiteral("falseNegative"), r.falseNegative},
                                                            {QStringLiteral("precision"), r.precision},
                                                            {QStringLiteral("recall"), r.recall},
                                                            {QStringLiteral("f1"), r.f1},
                                                            {QStringLiteral("accuracy"), r.accuracy}});
    o.insert(QStringLiteral("exactMetrics"), QJsonObject{{QStringLiteral("groundTruthExactPairs"), r.exactGroundTruthCount},
                                                         {QStringLiteral("truePositive"), r.exactTruePositive},
                                                         {QStringLiteral("falsePositive"), r.exactFalsePositive},
                                                         {QStringLiteral("falseNegative"), r.exactFalseNegative},
                                                         {QStringLiteral("precision"), r.exactPrecision},
                                                         {QStringLiteral("recall"), r.exactRecall},
                                                         {QStringLiteral("f1"), r.exactF1}});
    o.insert(QStringLiteral("candidateRetrieval"), QJsonObject{{QStringLiteral("queries"), r.candidateQueries},
                                                               {QStringLiteral("hits"), r.candidateHits},
                                                               {QStringLiteral("recall"), r.candidateRetrievalRecall}});
    o.insert(QStringLiteral("boundaryChecks"), QJsonObject{{QStringLiteral("crossArchitecturePairs"), r.crossArchitecturePairs},
                                                           {QStringLiteral("crossFormatPairs"), r.crossFormatPairs},
                                                           {QStringLiteral("violations"), r.boundaryViolations},
                                                           {QStringLiteral("violationDetails"), QJsonArray::fromStringList(r.boundaryViolationDetails)}});
    QJsonArray pairs;
    for (const BinaryEvalPairResult &p : r.pairs) {
        pairs.append(QJsonObject{{QStringLiteral("oldId"), p.oldId},
                                 {QStringLiteral("newId"), p.newId},
                                 {QStringLiteral("groundTruth"), p.groundTruth},
                                 {QStringLiteral("transformation"), p.transformation},
                                 {QStringLiteral("relation"), p.relation},
                                 {QStringLiteral("relationLabel"), p.relationLabel},
                                 {QStringLiteral("predictedCandidate"), p.predictedCandidate},
                                 {QStringLiteral("predictedExactFull"), p.predictedExactFull},
                                 {QStringLiteral("groundTruthPositive"), p.groundTruthPositive},
                                 {QStringLiteral("score"), p.score},
                                 {QStringLiteral("featureCoverage"), p.featureCoverage},
                                 {QStringLiteral("architectureCompatible"), p.architectureCompatible},
                                 {QStringLiteral("instructionComparisonPerformed"), p.instructionComparisonPerformed},
                                 {QStringLiteral("limitation"), p.limitation}});
    }
    o.insert(QStringLiteral("pairs"), pairs);
    QJsonArray thresholds;
    for (const BinaryEvalThresholdMetrics &m : r.thresholds) {
        thresholds.append(QJsonObject{{QStringLiteral("threshold"), m.threshold},
                                      {QStringLiteral("truePositive"), m.truePositive},
                                      {QStringLiteral("falsePositive"), m.falsePositive},
                                      {QStringLiteral("trueNegative"), m.trueNegative},
                                      {QStringLiteral("falseNegative"), m.falseNegative},
                                      {QStringLiteral("precision"), m.precision},
                                      {QStringLiteral("recall"), m.recall},
                                      {QStringLiteral("f1"), m.f1},
                                      {QStringLiteral("accuracy"), m.accuracy}});
    }
    o.insert(QStringLiteral("thresholds"), thresholds);
    QJsonArray fentries;
    for (const BinaryFunctionEvalPair &fe : r.functionMetrics.entries) {
        fentries.append(QJsonObject{{QStringLiteral("oldId"), fe.oldId},
                                    {QStringLiteral("newId"), fe.newId},
                                    {QStringLiteral("oldName"), fe.oldName},
                                    {QStringLiteral("newName"), fe.newName},
                                    {QStringLiteral("expectedClass"), fe.expectedClass},
                                    {QStringLiteral("predictedKind"), fe.predictedKind},
                                    {QStringLiteral("predictedNewName"), fe.predictedNewName},
                                    {QStringLiteral("status"), fe.status},
                                    {QStringLiteral("detail"), fe.detail}});
    }
    o.insert(QStringLiteral("functionMetrics"), QJsonObject{{QStringLiteral("pairsEvaluated"), r.functionMetrics.pairsEvaluated},
                                                            {QStringLiteral("pairsIncomparable"), r.functionMetrics.pairsIncomparable},
                                                            {QStringLiteral("expectedMappings"), r.functionMetrics.expectedMappings},
                                                            {QStringLiteral("truePositive"), r.functionMetrics.truePositive},
                                                            {QStringLiteral("falsePositive"), r.functionMetrics.falsePositive},
                                                            {QStringLiteral("falseNegative"), r.functionMetrics.falseNegative},
                                                            {QStringLiteral("precision"), r.functionMetrics.precision},
                                                            {QStringLiteral("recall"), r.functionMetrics.recall},
                                                            {QStringLiteral("f1"), r.functionMetrics.f1},
                                                            {QStringLiteral("scopeOnly"), r.functionMetrics.scopeOnly},
                                                            {QStringLiteral("scopeNote"), r.functionMetrics.scopeNote},
                                                            {QStringLiteral("entries"), fentries},
                                                            {QStringLiteral("warnings"), QJsonArray::fromStringList(r.functionMetrics.warnings)}});
    o.insert(QStringLiteral("truncated"), r.truncated);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    o.insert(QStringLiteral("methodology"), r.methodology);
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

} // namespace fs
