#include "research/SupplyChainEvaluation.h"

#include "component/ComponentInventory.h"
#include "core/Hash.h"
#include "formats/EmbeddedFirmware.h"
#include "research/BinaryResearch.h"
#include "research/CorpusIndex.h"
#include "research/DependencyResearch.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QMap>
#include <QSet>
#include <QTemporaryDir>

#include <algorithm>
#include <cmath>

namespace fs {
namespace {

QString trSC(const char *text)
{
    return QCoreApplication::translate("SupplyChainEvaluation", text);
}

QStringList jsonStrings(const QJsonValue &v, int maxItems, int maxLen)
{
    QStringList out;
    for (const QJsonValue &x : v.toArray()) {
        if (out.size() >= maxItems)
            break;
        const QString s = x.toString().trimmed().left(maxLen);
        if (!s.isEmpty() && !out.contains(s))
            out.append(s);
    }
    return out;
}

QString jsonString(const QJsonObject &o, const char *key, int maxLen = 400)
{
    return o.value(QString::fromLatin1(key)).toString().trimmed().left(maxLen);
}

bool readRegularBounded(const QString &path, uint64_t maxBytes, QByteArray &out, QString *error)
{
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        if (error)
            *error = trSC("Fixture is missing, not a regular file or is a symbolic link: %1").arg(path.left(300));
        return false;
    }
    if (fi.size() < 0 || static_cast<uint64_t>(fi.size()) > maxBytes) {
        if (error)
            *error = trSC("Fixture exceeds the bounded read size: %1").arg(path.left(300));
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = trSC("Cannot open fixture read-only: %1").arg(path.left(300));
        return false;
    }
    out = f.read(static_cast<qint64>(maxBytes) + 1);
    if (static_cast<uint64_t>(out.size()) > maxBytes) {
        if (error)
            *error = trSC("Fixture exceeded its bounded read size while reading.");
        return false;
    }
    return true;
}

QByteArray cpioHex(quint64 value)
{
    return QByteArray::number(value, 16).rightJustified(8, '0');
}

QByteArray buildCpio(const QVector<QPair<QString, QByteArray>> &entries)
{
    QByteArray out;
    quint32 inode = 1;
    auto appendEntry = [&](const QString &name, const QByteArray &data) {
        const QByteArray encoded = name.toUtf8() + QByteArray(1, '\0');
        QByteArray h;
        h += "070701";
        h += cpioHex(inode++);
        h += cpioHex(0100644);
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(1);
        h += cpioHex(1700000000);
        h += cpioHex(static_cast<quint32>(data.size()));
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(static_cast<quint32>(encoded.size()));
        h += cpioHex(0);
        out += h;
        out += encoded;
        while (out.size() % 4 != 0)
            out.append('\0');
        out += data;
        while (out.size() % 4 != 0)
            out.append('\0');
    };
    for (const auto &entry : entries)
        appendEntry(entry.first, entry.second);
    appendEntry(QStringLiteral("TRAILER!!!"), {});
    return out;
}

double ratioMetric(int numerator, int denominator)
{
    return denominator > 0 ? static_cast<double>(numerator) / static_cast<double>(denominator) : 0.0;
}

double f1Metric(double precision, double recall)
{
    return precision + recall > 0.0 ? 2.0 * precision * recall / (precision + recall) : 0.0;
}

QJsonObject componentResultToJson(const ComponentEvalCaseResult &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id},
                       {QStringLiteral("description"), r.description},
                       {QStringLiteral("expectedPositives"), r.expectedPositives},
                       {QStringLiteral("truePositive"), r.truePositive},
                       {QStringLiteral("falsePositive"), r.falsePositive},
                       {QStringLiteral("falseNegative"), r.falseNegative},
                       {QStringLiteral("trueNegativeCase"), r.trueNegativeCase},
                       {QStringLiteral("exactCaseMatch"), r.exactCaseMatch},
                       {QStringLiteral("precision"), r.precision},
                       {QStringLiteral("recall"), r.recall},
                       {QStringLiteral("f1"), r.f1},
                       {QStringLiteral("conflictExpectedCount"), r.conflictExpectedCount},
                       {QStringLiteral("conflictDetectedCount"), r.conflictDetectedCount},
                       {QStringLiteral("predictedComponents"), QJsonArray::fromStringList(r.predictedComponents)},
                       {QStringLiteral("missingExpected"), QJsonArray::fromStringList(r.missingExpected)},
                       {QStringLiteral("unexpectedPredicted"), QJsonArray::fromStringList(r.unexpectedPredicted)},
                       {QStringLiteral("stateOrVersionMismatches"), QJsonArray::fromStringList(r.stateOrVersionMismatches)},
                       {QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings)}};
}

QJsonObject dependencyResultToJson(const DependencyEvalCaseResult &r)
{
    return QJsonObject{{QStringLiteral("id"), r.id},
                       {QStringLiteral("description"), r.description},
                       {QStringLiteral("expectedCount"), r.expectedCount},
                       {QStringLiteral("truePositive"), r.truePositive},
                       {QStringLiteral("falsePositive"), r.falsePositive},
                       {QStringLiteral("falseNegative"), r.falseNegative},
                       {QStringLiteral("precision"), r.precision},
                       {QStringLiteral("recall"), r.recall},
                       {QStringLiteral("f1"), r.f1},
                       {QStringLiteral("ambiguousEdgeCount"), r.ambiguousEdgeCount},
                       {QStringLiteral("unresolvedEdgeCount"), r.unresolvedEdgeCount},
                       {QStringLiteral("totalGraphNodes"), r.totalGraphNodes},
                       {QStringLiteral("totalGraphEdges"), r.totalGraphEdges},
                       {QStringLiteral("truncated"), r.truncated},
                       {QStringLiteral("missingExpected"), QJsonArray::fromStringList(r.missingExpected)},
                       {QStringLiteral("unexpectedPredicted"), QJsonArray::fromStringList(r.unexpectedPredicted)},
                       {QStringLiteral("stateMismatches"), QJsonArray::fromStringList(r.stateMismatches)},
                       {QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings)}};
}

} // namespace

SupplyChainEvaluationResult evaluateSupplyChainDataset(const QString &manifestPath, const QString &fixtureDir,
                                                       const SupplyChainEvalOptions &options, const CancellationToken &token)
{
    token.throwIfCancelled();
    SupplyChainEvaluationResult out;
    out.datasetPath = manifestPath.left(2000);
    out.limitation = trSC("Metrics are measured only against manifest-declared ground truth over a small deterministic synthetic dataset. They are not production accuracy guarantees, probability calibration, source-code evidence or proof of vulnerability/behavior. Component evaluation excludes generated unknown copyright/license notice findings; dependency evaluation checks only declared resolution states within one synthetic firmware scope; ambiguity cases verify explicit marker/state detection, not semantic disambiguation. Fixtures are never executed.");
    out.methodology = trSC("Component cases build a bounded in-memory EmbeddedAnalysisResult (text evidence lines, package manifests, executable imported/exported symbols), execute the real analyzeEmbeddedComponents() pipeline with the bundled reference DB, and score exact component id/state/version/conflict matches (predicted non-unknown components form the evaluated universe). Dependency cases generate deterministic newc CPIO fixtures from supplied safe fixture files/text, index them in a temporary schema-v4 CorpusIndex, execute analyzeCorpusDependencies(), and score expected declared edges within an explicit scope. Ambiguity cases assert expected multi-candidate/conflict states from component/dependency results or a bounded duplicate-candidate BinaryFeatureIndex top-tie check.");
    const int maxCases = std::clamp(options.maxCases, 1, 256);
    const uint64_t maxFixtureBytes = std::clamp<uint64_t>(options.maxFixtureBytes, 1024ULL, 256ULL * 1024 * 1024);
    QByteArray manifestBytes;
    QString err;
    if (!readRegularBounded(manifestPath, 8ULL * 1024 * 1024, manifestBytes, &err)) {
        out.error = err;
        return out;
    }
    out.datasetSha256 = QString::fromLatin1(QCryptographicHash::hash(manifestBytes, QCryptographicHash::Sha256).toHex());
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(manifestBytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        out.error = trSC("Supply-chain evaluation manifest is not valid JSON: %1").arg(pe.errorString().left(200));
        return out;
    }
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("schema")).toString() != QString::fromLatin1(kSupplyChainEvalDatasetSchema)) {
        out.error = trSC("Supply-chain evaluation manifest schema is not supported (expected %1).").arg(QString::fromLatin1(kSupplyChainEvalDatasetSchema));
        return out;
    }
    out.datasetName = root.value(QStringLiteral("name")).toString().trimmed().left(200);
    out.sourceProvenance = root.value(QStringLiteral("sourceProvenance")).toString().trimmed().left(2000);

    // ------------------------------------------------------------------
    // Component identification cases through analyzeEmbeddedComponents().
    // ------------------------------------------------------------------
    const QJsonArray componentCases = root.value(QStringLiteral("componentCases")).toArray();
    int compCaseIndex = 0;
    for (const QJsonValue &cv : componentCases) {
        token.throwIfCancelled();
        if (++compCaseIndex > maxCases) {
            out.warnings.append(trSC("Component case bound reached; remaining cases were ignored."));
            break;
        }
        if (!cv.isObject())
            continue;
        const QJsonObject co = cv.toObject();
        ComponentEvalCaseResult cr;
        cr.id = jsonString(co, "id", 120);
        cr.description = jsonString(co, "description", 400);
        if (cr.id.isEmpty()) {
            out.warnings.append(trSC("Skipped component case without id."));
            continue;
        }
        EmbeddedAnalysisResult analysis;
        analysis.ok = true;
        int nodeIndex = 0;
        for (const QJsonValue &tv : co.value(QStringLiteral("textEvidence")).toArray()) {
            if (!tv.isObject() || analysis.configs.size() >= 64)
                continue;
            const QJsonObject to = tv.toObject();
            EmbeddedTextFinding f;
            f.nodeIndex = nodeIndex++;
            f.path = jsonString(to, "path", 512);
            f.classification = QStringLiteral("config");
            f.evidenceLines = jsonStrings(to.value(QStringLiteral("lines")), 32, 512);
            f.summary = f.evidenceLines.join(QLatin1Char(' ')).left(300);
            analysis.configs.append(f);
        }
        for (const QJsonValue &pv : co.value(QStringLiteral("packages")).toArray()) {
            if (!pv.isObject() || analysis.packages.size() >= 64)
                continue;
            const QJsonObject po = pv.toObject();
            EmbeddedPackageRecord p;
            p.nodeIndex = nodeIndex++;
            p.manager = jsonString(po, "manager", 40);
            if (p.manager.isEmpty())
                p.manager = QStringLiteral("opkg");
            p.name = jsonString(po, "name", 160);
            p.version = jsonString(po, "version", 80);
            p.architecture = jsonString(po, "architecture", 64);
            p.status = jsonString(po, "status", 120);
            p.depends = jsonString(po, "depends", 500);
            p.sourcePath = jsonString(po, "sourcePath", 512);
            if (p.sourcePath.isEmpty())
                p.sourcePath = QStringLiteral("/var/lib/%1/status").arg(p.manager);
            analysis.packages.append(p);
        }
        for (const QJsonValue &ev : co.value(QStringLiteral("executables")).toArray()) {
            if (!ev.isObject() || analysis.executables.size() >= 64)
                continue;
            const QJsonObject eo = ev.toObject();
            EmbeddedExecutable e;
            e.nodeIndex = nodeIndex++;
            e.path = jsonString(eo, "path", 512);
            e.format = jsonString(eo, "format", 40);
            if (e.format.isEmpty())
                e.format = QStringLiteral("ELF64");
            e.arch = jsonString(eo, "architecture", 40);
            e.bits = eo.value(QStringLiteral("bits")).toInt(64);
            e.importedSymbols = jsonStrings(eo.value(QStringLiteral("importedSymbols")), 128, 180);
            e.exportedSymbols = jsonStrings(eo.value(QStringLiteral("exportedSymbols")), 128, 180);
            e.needed = jsonStrings(eo.value(QStringLiteral("needed")), 32, 120);
            e.soname = jsonString(eo, "soname", 120);
            e.compilerComment = jsonString(eo, "compilerComment", 160);
            analysis.executables.append(e);
        }
        QVector<ComponentEvalExpectation> expected;
        QSet<QString> expectedIds;
        for (const QJsonValue &xv : co.value(QStringLiteral("expected")).toArray()) {
            if (!xv.isObject())
                continue;
            const QJsonObject xo = xv.toObject();
            ComponentEvalExpectation e;
            e.componentId = jsonString(xo, "componentId", 80);
            e.state = jsonString(xo, "state", 48);
            e.version = jsonString(xo, "version", 80);
            e.conflictExpected = xo.value(QStringLiteral("conflict")).toBool(false);
            if (e.componentId.isEmpty() || e.state.isEmpty())
                continue;
            expected.append(e);
            expectedIds.insert(e.componentId);
            if (e.conflictExpected)
                ++cr.conflictExpectedCount;
        }
        const ComponentInventoryResult inv = analyzeEmbeddedComponents(analysis, EmbeddedComponentOptions{}, token);
        if (!inv.ok) {
            out.warnings.append(trSC("Component case '%1' analysis failed: %2").arg(cr.id.left(80), inv.error.left(200)));
            out.componentResults.append(cr);
            continue;
        }
        QMap<QString, ComponentFinding> predicted;
        for (const ComponentFinding &c : inv.components) {
            if (c.id.startsWith(QStringLiteral("embedded-unknown-notice-")) || c.id.startsWith(QStringLiteral("unknown-notice-")))
                continue;
            predicted.insert(c.id, c);
            cr.predictedComponents.append(c.id + QLatin1Char(':') + c.identificationState +
                                          (c.version.isEmpty() ? QString() : QLatin1Char(':') + c.version) +
                                          (c.conflictDetected ? QStringLiteral(":conflict") : QString()));
            if (c.conflictDetected)
                ++cr.conflictDetectedCount;
        }
        cr.warnings = inv.warnings.mid(0, 12);
        cr.expectedPositives = static_cast<int>(expected.size());
        for (const ComponentEvalExpectation &e : expected) {
            const auto it = predicted.constFind(e.componentId);
            if (it == predicted.constEnd()) {
                ++cr.falseNegative;
                cr.missingExpected.append(e.componentId);
                continue;
            }
            const ComponentFinding &p = it.value();
            QStringList mismatches;
            if (p.identificationState != e.state)
                mismatches.append(QStringLiteral("state expected %1 got %2").arg(e.state, p.identificationState));
            if (!e.version.isEmpty() && p.version != e.version)
                mismatches.append(QStringLiteral("version expected %1 got %2").arg(e.version, p.version));
            if (e.conflictExpected != p.conflictDetected)
                mismatches.append(QStringLiteral("conflict expected %1 got %2").arg(e.conflictExpected ? QStringLiteral("true") : QStringLiteral("false"), p.conflictDetected ? QStringLiteral("true") : QStringLiteral("false")));
            if (mismatches.isEmpty()) {
                ++cr.truePositive;
            } else {
                ++cr.falseNegative;
                ++cr.falsePositive;
                cr.missingExpected.append(e.componentId);
                cr.stateOrVersionMismatches.append(e.componentId + QStringLiteral(": ") + mismatches.join(QStringLiteral("; ")));
            }
        }
        for (auto it = predicted.constBegin(); it != predicted.constEnd(); ++it) {
            if (!expectedIds.contains(it.key())) {
                ++cr.falsePositive;
                cr.unexpectedPredicted.append(it.key());
            }
        }
        cr.trueNegativeCase = expected.isEmpty() && cr.falsePositive == 0 && predicted.isEmpty();
        cr.exactCaseMatch = cr.falsePositive == 0 && cr.falseNegative == 0;
        cr.precision = ratioMetric(cr.truePositive, cr.truePositive + cr.falsePositive);
        cr.recall = ratioMetric(cr.truePositive, cr.truePositive + cr.falseNegative);
        cr.f1 = f1Metric(cr.precision, cr.recall);
        out.componentExpectedTotal += cr.expectedPositives;
        out.componentTruePositive += cr.truePositive;
        out.componentFalsePositive += cr.falsePositive;
        out.componentFalseNegative += cr.falseNegative;
        if (cr.trueNegativeCase)
            ++out.componentTrueNegativeCases;
        if (cr.exactCaseMatch)
            ++out.componentExactCaseMatches;
        out.componentResults.append(cr);
    }
    out.componentCaseCount = static_cast<int>(out.componentResults.size());
    out.componentPrecision = ratioMetric(out.componentTruePositive, out.componentTruePositive + out.componentFalsePositive);
    out.componentRecall = ratioMetric(out.componentTruePositive, out.componentTruePositive + out.componentFalseNegative);
    out.componentF1 = f1Metric(out.componentPrecision, out.componentRecall);
    out.componentCaseAccuracy = ratioMetric(out.componentExactCaseMatches, out.componentCaseCount);

    // ------------------------------------------------------------------
    // Dependency resolution cases through real CorpusIndex + CPIO fixtures.
    // ------------------------------------------------------------------
    const QJsonArray dependencyCases = root.value(QStringLiteral("dependencyCases")).toArray();
    int depCaseIndex = 0;
    for (const QJsonValue &dv : dependencyCases) {
        token.throwIfCancelled();
        if (++depCaseIndex > maxCases) {
            out.warnings.append(trSC("Dependency case bound reached; remaining cases were ignored."));
            break;
        }
        if (!dv.isObject())
            continue;
        const QJsonObject dobj = dv.toObject();
        DependencyEvalCaseResult dr;
        dr.id = jsonString(dobj, "id", 120);
        dr.description = jsonString(dobj, "description", 400);
        if (dr.id.isEmpty()) {
            out.warnings.append(trSC("Skipped dependency case without id."));
            continue;
        }
        QVector<QPair<QString, QByteArray>> cpioEntries;
        QString caseErr;
        for (const QJsonValue &ev : dobj.value(QStringLiteral("cpioEntries")).toArray()) {
            if (!ev.isObject() || cpioEntries.size() >= 128) {
                continue;
            }
            const QJsonObject eo = ev.toObject();
            QString path = jsonString(eo, "path", 300);
            if (path.isEmpty())
                continue;
            if (!path.startsWith(QStringLiteral("./")))
                path = QStringLiteral("./") + path;
            QByteArray bytes;
            const QString fixtureFile = jsonString(eo, "fixtureFile", 300);
            if (!fixtureFile.isEmpty()) {
                const QString resolved = QDir(fixtureDir).absoluteFilePath(fixtureFile);
                if (!readRegularBounded(resolved, maxFixtureBytes, bytes, &caseErr)) {
                    dr.warnings.append(caseErr);
                    break;
                }
            } else {
                bytes = eo.value(QStringLiteral("text")).toString().toUtf8();
            }
            cpioEntries.append({path, bytes});
        }
        struct ExpectedDep {
            QString fromContains;
            QString declarationKind;
            QString targetName;
            QString state;
            int candidateCount = -1;
        };
        QVector<ExpectedDep> expected;
        for (const QJsonValue &xv : dobj.value(QStringLiteral("expected")).toArray()) {
            if (!xv.isObject())
                continue;
            const QJsonObject xo = xv.toObject();
            ExpectedDep e;
            e.fromContains = jsonString(xo, "fromContains", 300);
            e.declarationKind = jsonString(xo, "declarationKind", 80);
            e.targetName = jsonString(xo, "targetName", 240);
            e.state = jsonString(xo, "state", 100);
            e.candidateCount = xo.contains(QStringLiteral("candidateCount")) ? xo.value(QStringLiteral("candidateCount")).toInt(-1) : -1;
            if (e.fromContains.isEmpty() || e.targetName.isEmpty() || e.state.isEmpty())
                continue;
            expected.append(e);
        }
        struct ScopeRule {
            QString fromContains;
            QString targetName;
        };
        QVector<ScopeRule> scope;
        for (const QJsonValue &sv : dobj.value(QStringLiteral("scope")).toArray()) {
            if (!sv.isObject())
                continue;
            const QJsonObject so = sv.toObject();
            ScopeRule s;
            s.fromContains = jsonString(so, "fromContains", 300);
            s.targetName = jsonString(so, "targetName", 240);
            if (!s.fromContains.isEmpty() && !s.targetName.isEmpty())
                scope.append(s);
        }
        if (scope.isEmpty()) {
            for (const ExpectedDep &e : expected)
                scope.append({e.fromContains, e.targetName});
        }
        if (!caseErr.isEmpty()) {
            dr.warnings.append(caseErr);
            for (const ExpectedDep &e : expected)
                dr.missingExpected.append(e.fromContains + QStringLiteral(" -> ") + e.targetName);
            dr.expectedCount = static_cast<int>(expected.size());
            dr.falseNegative = dr.expectedCount;
            out.dependencyExpectedTotal += dr.expectedCount;
            out.dependencyFalseNegative += dr.falseNegative;
            out.dependencyResults.append(dr);
            continue;
        }
        QTemporaryDir temp;
        if (!temp.isValid() || cpioEntries.isEmpty()) {
            dr.warnings.append(trSC("Dependency case fixture could not be prepared."));
            out.dependencyResults.append(dr);
            continue;
        }
        const QString cpioPath = temp.filePath(QStringLiteral("fixture.cpio"));
        QFile cf(cpioPath);
        const QByteArray cpio = buildCpio(cpioEntries);
        if (!cf.open(QIODevice::WriteOnly) || cf.write(cpio) != cpio.size() || !cf.flush()) {
            dr.warnings.append(trSC("Cannot write temporary synthetic CPIO fixture."));
            out.dependencyResults.append(dr);
            continue;
        }
        cf.close();
        CorpusIndex corpus;
        QString corpErr;
        if (!corpus.createNew(temp.filePath(QStringLiteral("corpus")), &corpErr)) {
            dr.warnings.append(corpErr);
            out.dependencyResults.append(dr);
            continue;
        }
        CorpusAddOptions ca;
        ca.label = QStringLiteral("Supply chain eval fixture: ") + dr.id;
        ca.provenance = QStringLiteral("deterministic synthetic evaluation fixture; never executed");
        ca.deterministicTimestamp = true;
        ca.maxArtifacts = 1000;
        ca.maxStrings = 2000;
        CorpusFirmwareRecord fw;
        if (!corpus.addFirmware(cpioPath, ca, &fw, nullptr, &corpErr, token)) {
            dr.warnings.append(corpErr);
            out.dependencyResults.append(dr);
            continue;
        }
        const DependencyResearchResult dep = analyzeCorpusDependencies(corpus, fw.sha256, DependencyResearchOptions{}, token);
        if (!dep.ok) {
            dr.warnings.append(dep.error);
            out.dependencyResults.append(dr);
            continue;
        }
        dr.totalGraphNodes = dep.nodeCount;
        dr.totalGraphEdges = dep.declarationCount;
        dr.ambiguousEdgeCount = dep.ambiguousCount;
        dr.unresolvedEdgeCount = dep.missingCount;
        dr.truncated = dep.truncated;
        dr.warnings += dep.warnings.mid(0, 8);
        QHash<QString, DependencyNode> nodeById;
        for (const DependencyNode &n : dep.nodes)
            nodeById.insert(n.id, n);
        struct PredEdge {
            const DependencyDeclarationEdge *edge = nullptr;
            QString fromText;
            bool matched = false;
        };
        QVector<PredEdge> pred;
        for (const DependencyDeclarationEdge &e : dep.edges) {
            PredEdge p;
            p.edge = &e;
            const DependencyNode n = nodeById.value(e.fromNodeId);
            p.fromText = n.kind == QStringLiteral("package") ? n.id : (n.path.isEmpty() ? n.id : n.path);
            pred.append(p);
        }
        auto inScope = [&](const PredEdge &p) {
            for (const ScopeRule &s : scope) {
                if (p.fromText.contains(s.fromContains, Qt::CaseInsensitive) && p.edge->targetName == s.targetName)
                    return true;
            }
            return false;
        };
        dr.expectedCount = static_cast<int>(expected.size());
        for (const ExpectedDep &x : expected) {
            bool matched = false;
            for (PredEdge &p : pred) {
                if (p.matched || !inScope(p))
                    continue;
                if (!p.fromText.contains(x.fromContains, Qt::CaseInsensitive) || p.edge->targetName != x.targetName)
                    continue;
                const bool kindOk = x.declarationKind.isEmpty() || p.edge->declarationKind == x.declarationKind;
                const bool stateOk = p.edge->stateKey == x.state;
                const bool countOk = x.candidateCount < 0 || static_cast<int>(p.edge->candidateNodeIds.size()) == x.candidateCount;
                if (kindOk && stateOk && countOk) {
                    p.matched = true;
                    matched = true;
                    ++dr.truePositive;
                    break;
                }
            }
            if (!matched) {
                ++dr.falseNegative;
                dr.missingExpected.append(x.fromContains + QStringLiteral(" -> ") + x.targetName + QStringLiteral(" [") + x.declarationKind + QLatin1Char('/') + x.state + QLatin1Char(']'));
            }
        }
        for (const PredEdge &p : pred) {
            if (!inScope(p) || p.matched)
                continue;
            ++dr.falsePositive;
            QString text = p.fromText + QStringLiteral(" -> ") + p.edge->targetName + QStringLiteral(" [") + p.edge->declarationKind + QLatin1Char('/') + p.edge->stateKey;
            if (!p.edge->candidateNodeIds.isEmpty())
                text += QStringLiteral("; candidates=") + QString::number(p.edge->candidateNodeIds.size());
            text += QLatin1Char(']');
            dr.unexpectedPredicted.append(text);
        }
        dr.precision = ratioMetric(dr.truePositive, dr.truePositive + dr.falsePositive);
        dr.recall = ratioMetric(dr.truePositive, dr.truePositive + dr.falseNegative);
        dr.f1 = f1Metric(dr.precision, dr.recall);
        out.dependencyExpectedTotal += dr.expectedCount;
        out.dependencyTruePositive += dr.truePositive;
        out.dependencyFalsePositive += dr.falsePositive;
        out.dependencyFalseNegative += dr.falseNegative;
        out.dependencyResults.append(dr);
    }
    out.dependencyCaseCount = static_cast<int>(out.dependencyResults.size());
    out.dependencyPrecision = ratioMetric(out.dependencyTruePositive, out.dependencyTruePositive + out.dependencyFalsePositive);
    out.dependencyRecall = ratioMetric(out.dependencyTruePositive, out.dependencyTruePositive + out.dependencyFalseNegative);
    out.dependencyF1 = f1Metric(out.dependencyPrecision, out.dependencyRecall);

    // ------------------------------------------------------------------
    // Explicit ambiguity cases.
    // ------------------------------------------------------------------
    auto findComponentCase = [&](const QString &id) -> const ComponentEvalCaseResult * {
        for (const ComponentEvalCaseResult &r : out.componentResults)
            if (r.id == id)
                return &r;
        return nullptr;
    };
    auto findDependencyCase = [&](const QString &id) -> const DependencyEvalCaseResult * {
        for (const DependencyEvalCaseResult &r : out.dependencyResults)
            if (r.id == id)
                return &r;
        return nullptr;
    };
    const QJsonArray ambiguityCases = root.value(QStringLiteral("ambiguityCases")).toArray();
    int ambIndex = 0;
    for (const QJsonValue &av : ambiguityCases) {
        token.throwIfCancelled();
        if (++ambIndex > maxCases) {
            out.warnings.append(trSC("Ambiguity case bound reached; remaining cases were ignored."));
            break;
        }
        if (!av.isObject())
            continue;
        const QJsonObject ao = av.toObject();
        AmbiguityEvalCaseResult ar;
        ar.id = jsonString(ao, "id", 120);
        ar.kind = jsonString(ao, "kind", 60);
        ar.description = jsonString(ao, "description", 400);
        ar.expectedCandidates = ao.value(QStringLiteral("expectedCandidates")).toInt(1);
        if (ar.id.isEmpty())
            continue;
        if (ar.kind == QStringLiteral("component_conflict") || ar.kind == QStringLiteral("component_multi_candidate")) {
            const QString ref = jsonString(ao, "componentCase", 120);
            const ComponentEvalCaseResult *cr = findComponentCase(ref);
            if (!cr) {
                ar.detail = trSC("Referenced component case was not evaluated: %1").arg(ref.left(100));
            } else if (ar.kind == QStringLiteral("component_conflict")) {
                ar.detected = cr->conflictDetectedCount >= std::max(1, ar.expectedCandidates);
                ar.detectedCandidates = cr->conflictDetectedCount;
                ar.detail = trSC("Detected %1 conflict-marked component(s) in case '%2'.").arg(cr->conflictDetectedCount).arg(cr->id);
            } else {
                ar.detected = cr->truePositive >= std::max(1, ar.expectedCandidates) && cr->falsePositive == 0;
                ar.detectedCandidates = cr->truePositive;
                ar.detail = trSC("Matched %1 expected component identities without unexpected positives in case '%2'.").arg(cr->truePositive).arg(cr->id);
            }
        } else if (ar.kind == QStringLiteral("dependency_ambiguous") || ar.kind == QStringLiteral("dependency_unresolved")) {
            const QString ref = jsonString(ao, "dependencyCase", 120);
            const DependencyEvalCaseResult *dr = findDependencyCase(ref);
            if (!dr) {
                ar.detail = trSC("Referenced dependency case was not evaluated: %1").arg(ref.left(100));
            } else if (ar.kind == QStringLiteral("dependency_ambiguous")) {
                ar.detected = dr->ambiguousEdgeCount >= std::max(1, ar.expectedCandidates);
                ar.detectedCandidates = dr->ambiguousEdgeCount;
                ar.detail = trSC("Dependency case '%1' reported %2 ambiguous edge(s), %3 unresolved edge(s).").arg(dr->id).arg(dr->ambiguousEdgeCount).arg(dr->unresolvedEdgeCount);
            } else {
                ar.detected = dr->unresolvedEdgeCount >= std::max(1, ar.expectedCandidates);
                ar.detectedCandidates = dr->unresolvedEdgeCount;
                ar.detail = trSC("Dependency case '%1' reported %2 unresolved-from-scope edge(s).").arg(dr->id).arg(dr->unresolvedEdgeCount);
            }
        } else if (ar.kind == QStringLiteral("binary_top_tie")) {
            const QString fixtureFile = jsonString(ao, "fixtureFile", 300);
            const int duplicates = std::clamp(ao.value(QStringLiteral("duplicates")).toInt(3), 2, 8);
            QByteArray bytes;
            QString ferr;
            if (fixtureFile.isEmpty() || fixtureDir.isEmpty() ||
                !readRegularBounded(QDir(fixtureDir).absoluteFilePath(fixtureFile), maxFixtureBytes, bytes, &ferr)) {
                ar.detail = ferr.isEmpty() ? trSC("binary_top_tie case requires fixtureDir and fixtureFile.") : ferr;
            } else {
                QVector<BinaryFeatureRecord> records;
                for (int i = 0; i < duplicates; ++i) {
                    BinaryFeatureRecord f = extractBinaryFeaturesFromPayload(bytes, token);
                    if (!f.ok) {
                        ar.detail = trSC("Feature extraction failed for top-tie fixture: %1").arg(f.error.left(200));
                        break;
                    }
                    f.path = QStringLiteral("eval:tie:%1").arg(i);
                    f.firmwareSha.clear();
                    records.append(f);
                }
                if (!records.isEmpty() && records.size() == duplicates) {
                    const BinaryFeatureIndex index(records);
                    BinaryCandidateOptions bo;
                    bo.maxCandidates = 16;
                    bo.maxComparisons = 16;
                    bo.maxResults = 8;
                    bo.includeSameFirmware = true;
                    const BinaryCandidateSearchResult search = index.search(records.front().artifactSha, bo, QString(), records.front().path, token);
                    if (search.ok && !search.results.isEmpty()) {
                        const QString topRel = search.results.front().relation;
                        const double topScore = search.results.front().score;
                        for (const BinarySimilarityResult &res : search.results) {
                            if (res.relation == topRel && std::abs(res.score - topScore) < 1e-12)
                                ++ar.detectedCandidates;
                        }
                        ar.detected = ar.detectedCandidates >= std::max(2, ar.expectedCandidates);
                        ar.detail = trSC("Bounded candidate search for %1 duplicate fixture occurrence(s) produced %2 equal top-ranked candidate(s) (%3, score %4); ambiguity is displayed rather than silently choosing one.").arg(duplicates).arg(ar.detectedCandidates).arg(topRel).arg(QString::number(topScore, 'f', 4));
                    } else if (!search.ok) {
                        ar.detail = search.error;
                    }
                }
            }
        } else {
            ar.detail = trSC("Unsupported ambiguity case kind: %1").arg(ar.kind.left(60));
            out.warnings.append(ar.detail);
        }
        if (ar.detected)
            ++out.ambiguityDetected;
        out.ambiguityResults.append(ar);
    }
    out.ambiguityCaseCount = static_cast<int>(out.ambiguityResults.size());
    out.ambiguityRecall = ratioMetric(out.ambiguityDetected, out.ambiguityCaseCount);
    out.ok = true;
    return out;
}

QJsonObject supplyChainEvaluationToJson(const SupplyChainEvaluationResult &r)
{
    QJsonArray comp, dep, amb;
    for (const ComponentEvalCaseResult &c : r.componentResults)
        comp.append(componentResultToJson(c));
    for (const DependencyEvalCaseResult &d : r.dependencyResults)
        dep.append(dependencyResultToJson(d));
    for (const AmbiguityEvalCaseResult &a : r.ambiguityResults) {
        amb.append(QJsonObject{{QStringLiteral("id"), a.id},
                               {QStringLiteral("kind"), a.kind},
                               {QStringLiteral("description"), a.description},
                               {QStringLiteral("detected"), a.detected},
                               {QStringLiteral("expectedCandidates"), a.expectedCandidates},
                               {QStringLiteral("detectedCandidates"), a.detectedCandidates},
                               {QStringLiteral("detail"), a.detail}});
    }
    QJsonObject o;
    o.insert(QStringLiteral("schema"), r.schema);
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("datasetName"), r.datasetName);
    o.insert(QStringLiteral("datasetPathOmitted"), !r.datasetPath.isEmpty());
    o.insert(QStringLiteral("datasetSha256"), r.datasetSha256);
    o.insert(QStringLiteral("sourceProvenance"), r.sourceProvenance);
    o.insert(QStringLiteral("componentMetrics"), QJsonObject{{QStringLiteral("cases"), r.componentCaseCount},
                                                             {QStringLiteral("expectedPositives"), r.componentExpectedTotal},
                                                             {QStringLiteral("truePositive"), r.componentTruePositive},
                                                             {QStringLiteral("falsePositive"), r.componentFalsePositive},
                                                             {QStringLiteral("falseNegative"), r.componentFalseNegative},
                                                             {QStringLiteral("trueNegativeCases"), r.componentTrueNegativeCases},
                                                             {QStringLiteral("exactCaseMatches"), r.componentExactCaseMatches},
                                                             {QStringLiteral("precision"), r.componentPrecision},
                                                             {QStringLiteral("recall"), r.componentRecall},
                                                             {QStringLiteral("f1"), r.componentF1},
                                                             {QStringLiteral("caseAccuracy"), r.componentCaseAccuracy}});
    o.insert(QStringLiteral("dependencyMetrics"), QJsonObject{{QStringLiteral("cases"), r.dependencyCaseCount},
                                                              {QStringLiteral("expectedEdges"), r.dependencyExpectedTotal},
                                                              {QStringLiteral("truePositive"), r.dependencyTruePositive},
                                                              {QStringLiteral("falsePositive"), r.dependencyFalsePositive},
                                                              {QStringLiteral("falseNegative"), r.dependencyFalseNegative},
                                                              {QStringLiteral("precision"), r.dependencyPrecision},
                                                              {QStringLiteral("recall"), r.dependencyRecall},
                                                              {QStringLiteral("f1"), r.dependencyF1}});
    o.insert(QStringLiteral("ambiguityMetrics"), QJsonObject{{QStringLiteral("cases"), r.ambiguityCaseCount},
                                                             {QStringLiteral("detected"), r.ambiguityDetected},
                                                             {QStringLiteral("recall"), r.ambiguityRecall}});
    o.insert(QStringLiteral("componentCases"), comp);
    o.insert(QStringLiteral("dependencyCases"), dep);
    o.insert(QStringLiteral("ambiguityCases"), amb);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    o.insert(QStringLiteral("methodology"), r.methodology);
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

} // namespace fs
