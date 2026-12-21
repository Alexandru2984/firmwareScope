#include "forensics/ResearchCaseIntegration.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trRCE(const char *text)
{
    return QCoreApplication::translate("ResearchCaseIntegration", text);
}

QString bounded(const QString &text, int maxLen)
{
    const QString t = text.trimmed();
    return t.size() > maxLen ? t.left(maxLen) + QStringLiteral("...") : t;
}

bool isSha256Hex(const QString &value)
{
    if (value.size() != 64)
        return false;
    for (const QChar c : value) {
        const ushort u = c.unicode();
        const bool digit = (u >= '0' && u <= '9') || (u >= 'a' && u <= 'f');
        if (!digit)
            return false;
    }
    return true;
}

bool expectedSchemasForKind(const QString &kind, QStringList &schemas)
{
    schemas.clear();
    if (kind == QStringLiteral("binary_exact"))
        schemas << QStringLiteral("firmwarescope.binary-exact-matches.v1");
    else if (kind == QStringLiteral("binary_features"))
        schemas << QStringLiteral("firmwarescope.binary-features.v1");
    else if (kind == QStringLiteral("binary_similar"))
        schemas << QStringLiteral("firmwarescope.binary-similarity.v1")
                << QStringLiteral("firmwarescope.binary-similarity-report.v1");
    else if (kind == QStringLiteral("binary_search"))
        schemas << QStringLiteral("firmwarescope.binary-candidates.v1");
    else if (kind == QStringLiteral("function_compare"))
        schemas << QStringLiteral("firmwarescope.function-compare.v1");
    else if (kind == QStringLiteral("dependency_research"))
        schemas << QStringLiteral("firmwarescope.dependency-research.v1");
    else if (kind == QStringLiteral("dependency_graph"))
        schemas << QStringLiteral("firmwarescope.dependency-graph-view.v1");
    else if (kind == QStringLiteral("dependency_impact"))
        schemas << QStringLiteral("firmwarescope.dependency-impact.v1");
    else if (kind == QStringLiteral("sbom_compare"))
        schemas << QStringLiteral("firmwarescope.sbom-document-compare.v1")
                << QStringLiteral("firmwarescope.sbom-evolution.v1");
    else if (kind == QStringLiteral("component_lineage"))
        schemas << QStringLiteral("firmwarescope.component-lineage.v1");
    else if (kind == QStringLiteral("advisory_match"))
        schemas << QStringLiteral("firmwarescope.advisory-research.v1");
    else if (kind == QStringLiteral("binary_eval"))
        schemas << QStringLiteral("firmwarescope.binary-eval-result.v1");
    else if (kind == QStringLiteral("supply_chain_eval"))
        schemas << QStringLiteral("firmwarescope.supply-chain-eval-result.v1");
    else if (kind == QStringLiteral("development_workspace") || kind == QStringLiteral("development_source_revision"))
        schemas << QStringLiteral("firmwarescope.dev.source-inspection.v1") << QStringLiteral("firmwarescope.dev.source-revision.v1");
    else if (kind == QStringLiteral("development_build"))
        schemas << QStringLiteral("firmwarescope.dev.build-manifest.v1");
    else if (kind == QStringLiteral("development_build_comparison"))
        schemas << QStringLiteral("firmwarescope.dev.build-comparison.v1");
    else if (kind == QStringLiteral("development_validation"))
        schemas << QStringLiteral("firmwarescope.dev.validation-result.v1");
    else if (kind == QStringLiteral("development_validation_comparison"))
        schemas << QStringLiteral("firmwarescope.dev.validation-comparison.v1");
    else if (kind == QStringLiteral("development_artifact_inspection"))
        schemas << QStringLiteral("firmwarescope.dev.artifact-inspection.v1");
    else if (kind == QStringLiteral("development_build_matrix"))
        schemas << QStringLiteral("firmwarescope.dev.build-matrix.v1");
    else if (kind == QStringLiteral("development_validation_matrix"))
        schemas << QStringLiteral("firmwarescope.dev.validation-matrix.v1");
    else
        return false;
    return true;
}

struct HashRefs {
    QStringList firmware;
    QStringList artifact;

    void addUnique(QStringList &list, const QString &hash)
    {
        const QString h = hash.trimmed().toLower();
        if (!isSha256Hex(h) || list.contains(h) || list.size() >= 32)
            return;
        list.append(h);
    }
};

void collectHashes(const QJsonValue &value, HashRefs &out, int depth)
{
    if (depth > 4)
        return;
    if (value.isObject()) {
        const QJsonObject o = value.toObject();
        static const QSet<QString> firmwareKeys = {
            QStringLiteral("firmwareSha"), QStringLiteral("firmwareSha256"), QStringLiteral("targetFirmwareSha256"),
            QStringLiteral("oldFirmwareSha"), QStringLiteral("newFirmwareSha")};
        static const QSet<QString> artifactKeys = {
            QStringLiteral("artifactSha"), QStringLiteral("artifactSha256"), QStringLiteral("targetArtifactSha256"),
            QStringLiteral("oldArtifactSha256"), QStringLiteral("newArtifactSha256"), QStringLiteral("oldSha256"),
            QStringLiteral("newSha256"), QStringLiteral("rawSha256"), QStringLiteral("normalizedContentSha256"),
            QStringLiteral("primaryArtifactSha256")};
        for (auto it = o.constBegin(); it != o.constEnd(); ++it) {
            if (it.value().isString()) {
                if (firmwareKeys.contains(it.key()))
                    out.addUnique(out.firmware, it.value().toString());
                else if (artifactKeys.contains(it.key()))
                    out.addUnique(out.artifact, it.value().toString());
            } else {
                collectHashes(it.value(), out, depth + 1);
            }
        }
    } else if (value.isArray()) {
        for (const QJsonValue &v : value.toArray())
            collectHashes(v, out, depth + 1);
    }
}

} // namespace

QStringList supportedResearchEvidenceKinds()
{
    return {QStringLiteral("binary_exact"), QStringLiteral("binary_features"), QStringLiteral("binary_similar"),
            QStringLiteral("binary_search"), QStringLiteral("function_compare"), QStringLiteral("dependency_research"),
            QStringLiteral("dependency_graph"), QStringLiteral("dependency_impact"), QStringLiteral("sbom_compare"),
            QStringLiteral("component_lineage"), QStringLiteral("advisory_match"), QStringLiteral("binary_eval"),
            QStringLiteral("supply_chain_eval"), QStringLiteral("development_workspace"), QStringLiteral("development_source_revision"),
            QStringLiteral("development_build"), QStringLiteral("development_build_comparison"),
            QStringLiteral("development_validation"), QStringLiteral("development_validation_comparison"),
            QStringLiteral("development_artifact_inspection"), QStringLiteral("development_build_matrix"),
            QStringLiteral("development_validation_matrix")};
}

bool researchEvidenceKindExpectsSchema(const QString &kind, const QString &schema)
{
    QStringList schemas;
    if (!expectedSchemasForKind(kind, schemas))
        return false;
    return schemas.contains(schema);
}

ResearchCaseEvidenceResult convertResearchReportToCaseEvidence(const QJsonObject &report, const QByteArray &reportBytes,
                                                               const QString &caseId, const QString &kind, const QString &title,
                                                               const QString &createdAt)
{
    ResearchCaseEvidenceResult out;
    const QString cid = caseId.trimmed();
    const QString k = kind.trimmed();
    if (cid.isEmpty() || cid.size() > 128) {
        out.error = trRCE("A valid investigation case id is required.");
        return out;
    }
    QStringList expectedSchemas;
    if (!expectedSchemasForKind(k, expectedSchemas)) {
        out.error = trRCE("Unsupported research evidence kind '%1'. Supported kinds: %2.")
                        .arg(k.left(60), supportedResearchEvidenceKinds().join(QStringLiteral(", ")));
        return out;
    }
    const QString schema = report.value(QStringLiteral("schema")).toString().trimmed();
    if (!expectedSchemas.contains(schema)) {
        out.error = trRCE("Research report schema '%1' does not match evidence kind '%2' (expected one of: %3).")
                        .arg(schema.left(100), k, expectedSchemas.join(QStringLiteral(", ")));
        return out;
    }
    if (!report.value(QStringLiteral("ok")).toBool(false)) {
        out.error = trRCE("Research report is not a successful result (ok!=true) and was not recorded as evidence.");
        return out;
    }
    const QByteArray digestBytes = reportBytes.isEmpty()
                                       ? QJsonDocument(report).toJson(QJsonDocument::Compact)
                                       : reportBytes;
    const QString reportSha = QString::fromLatin1(QCryptographicHash::hash(digestBytes, QCryptographicHash::Sha256).toHex());
    out.reportSchema = schema;
    out.reportSha256 = reportSha;

    const QString summary = bounded(report.value(QStringLiteral("summary")).toString().isEmpty()
                                        ? report.value(QStringLiteral("explanation")).toString()
                                        : report.value(QStringLiteral("summary")).toString(),
                                    1200);
    const QString limitation = bounded(report.value(QStringLiteral("limitation")).toString(), 1000);
    const QString methodology = bounded(report.value(QStringLiteral("methodology")).toString(), 1200);
    out.summary = summary.isEmpty() ? bounded(schema, 200) : summary;
    if (!limitation.isEmpty())
        out.limitations.append(limitation);
    for (const QJsonValue &lv : report.value(QStringLiteral("limitations")).toArray()) {
        if (out.limitations.size() >= 8)
            break;
        const QString s = bounded(lv.toString(), 500);
        if (!s.isEmpty() && !out.limitations.contains(s))
            out.limitations.append(s);
    }

    HashRefs hashes;
    collectHashes(report, hashes, 0);
    // Timeline entries carry firmware hashes under a generic "sha256" key.
    for (const QJsonValue &tv : report.value(QStringLiteral("timeline")).toArray()) {
        if (!tv.isObject())
            continue;
        const QJsonObject to = tv.toObject();
        hashes.addUnique(hashes.firmware, to.value(QStringLiteral("sha256")).toString());
        hashes.addUnique(hashes.firmware, to.value(QStringLiteral("parentSha")).toString());
    }

    QJsonObject metadata;
    metadata.insert(QStringLiteral("schema"), QString::fromLatin1(kResearchCaseEvidenceSchema));
    metadata.insert(QStringLiteral("researchKind"), k);
    metadata.insert(QStringLiteral("reportSchema"), schema);
    metadata.insert(QStringLiteral("reportSha256"), reportSha);
    metadata.insert(QStringLiteral("reportBytes"), static_cast<double>(digestBytes.size()));
    metadata.insert(QStringLiteral("reportDigestBasis"), reportBytes.isEmpty() ? QStringLiteral("canonical_compact_json")
                                                                               : QStringLiteral("file_bytes"));
    metadata.insert(QStringLiteral("autoGeneratedFinding"), false);
    metadata.insert(QStringLiteral("requiresAnalystInterpretation"), true);
    metadata.insert(QStringLiteral("summary"), out.summary);
    metadata.insert(QStringLiteral("limitation"), limitation);
    metadata.insert(QStringLiteral("methodology"), methodology);
    metadata.insert(QStringLiteral("linkedFirmwareSha256"), QJsonArray::fromStringList(hashes.firmware));
    metadata.insert(QStringLiteral("linkedArtifactSha256"), QJsonArray::fromStringList(hashes.artifact));
    metadata.insert(QStringLiteral("limitations"), QJsonArray::fromStringList(out.limitations));
    QJsonObject reportRef{{QStringLiteral("schema"), schema},
                          {QStringLiteral("sha256"), reportSha},
                          {QStringLiteral("digestBasis"), metadata.value(QStringLiteral("reportDigestBasis")).toString()}};
    metadata.insert(QStringLiteral("reportReference"), reportRef);
    const QString limitationNote = trRCE("Metadata-only reference to a FirmwareScope research report; the report itself is not embedded in the case bundle and no executable payload is stored. Attaching this record does not create a hypothesis or finding, and report classifications remain static research observations that require analyst interpretation.");

    CaseEvidenceRecord e;
    e.id = QStringLiteral("res-") + reportSha.left(24);
    e.caseId = cid;
    e.kind = k;
    e.domain = QStringLiteral("static_artifact");
    const QString requestedTitle = title.trimmed();
    e.title = bounded(requestedTitle.isEmpty() ? trRCE("Research evidence: %1").arg(k) : requestedTitle, 240);
    QStringList desc;
    desc << trRCE("Research kind: %1; report schema: %2; report SHA-256: %3.").arg(k, schema, reportSha);
    if (!summary.isEmpty())
        desc << trRCE("Report summary: %1").arg(summary);
    if (!limitation.isEmpty())
        desc << trRCE("Report limitation: %1").arg(limitation);
    desc << limitationNote;
    e.description = bounded(desc.join(QLatin1Char('\n')), 8000);
    e.sha256 = !hashes.firmware.isEmpty() ? hashes.firmware.first()
                                          : (!hashes.artifact.isEmpty() ? hashes.artifact.first() : QString());
    e.sourceRef = QStringLiteral("research:%1:sha256:%2").arg(k, reportSha).left(240);
    e.availability = QStringLiteral("available");
    e.metadata = metadata;
    e.createdAt = createdAt.trimmed();

    if (e.kind.size() > 64) {
        out.error = trRCE("Research evidence kind exceeds the corpus evidence field bound.");
        return out;
    }
    if (e.title.size() > 256 || e.description.size() > 8192 || e.sourceRef.size() > 256 ||
        QJsonDocument(e.metadata).toJson(QJsonDocument::Compact).size() > 512 * 1024) {
        out.error = trRCE("Generated research evidence metadata exceeds corpus bounds.");
        return out;
    }
    out.evidence = e;
    out.metadata = metadata;
    out.ok = true;
    return out;
}

ResearchCaseEvidenceResult recordResearchReportInCase(CorpusIndex &corpus, const QString &caseId, const QString &kind,
                                                      const QJsonObject &report, const QByteArray &reportBytes,
                                                      const QString &title, const QString &createdAt)
{
    ResearchCaseEvidenceResult out = convertResearchReportToCaseEvidence(report, reportBytes, caseId, kind, title, createdAt);
    if (!out.ok)
        return out;
    QString err;
    const auto existing = corpus.caseEvidenceItem(out.evidence.id, &err);
    if (existing) {
        out.ok = false;
        out.error = trRCE("A case evidence record already exists for this report reference (%1). Existing evidence was not overwritten.").arg(out.evidence.id);
        return out;
    }
    if (!err.isEmpty()) {
        out.ok = false;
        out.error = err;
        return out;
    }
    CaseEvidenceRecord record = out.evidence;
    if (record.createdAt.isEmpty())
        record.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    if (!corpus.addCaseEvidence(record, &err)) {
        out.ok = false;
        out.error = err.isEmpty() ? trRCE("Cannot record research evidence in case.") : err;
        return out;
    }
    out.evidence = record;
    return out;
}

ResearchCaseEvidenceResult recordResearchReportFileInCase(CorpusIndex &corpus, const QString &caseId, const QString &kind,
                                                          const QString &reportPath, const QString &title,
                                                          const QString &createdAt, const CancellationToken &token)
{
    token.throwIfCancelled();
    ResearchCaseEvidenceResult out;
    const QFileInfo fi(reportPath);
    if (reportPath.trimmed().isEmpty() || !fi.exists() || fi.isSymLink() || !fi.isFile()) {
        out.error = trRCE("Research report path must be an existing regular, non-symlink file: %1").arg(reportPath.left(300));
        return out;
    }
    constexpr qint64 kMaxReportBytes = 32LL * 1024 * 1024;
    if (fi.size() <= 0 || fi.size() > kMaxReportBytes) {
        out.error = trRCE("Research report file is empty or exceeds the 32 MiB read bound.");
        return out;
    }
    QFile f(reportPath);
    if (!f.open(QIODevice::ReadOnly)) {
        out.error = trRCE("Cannot open research report read-only: %1").arg(reportPath.left(300));
        return out;
    }
    const QByteArray bytes = f.read(kMaxReportBytes + 1);
    if (bytes.size() > kMaxReportBytes) {
        out.error = trRCE("Research report file exceeded its bounded read size while reading.");
        return out;
    }
    token.throwIfCancelled();
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        out.error = trRCE("Research report is not valid JSON: %1").arg(pe.errorString().left(200));
        return out;
    }
    return recordResearchReportInCase(corpus, caseId, kind, doc.object(), bytes, title, createdAt);
}

} // namespace fs
