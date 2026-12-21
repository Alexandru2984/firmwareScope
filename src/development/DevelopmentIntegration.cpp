#include "development/DevelopmentIntegration.h"

#include "development/DevelopmentBuild.h"
#include "development/DevelopmentValidation.h"
#include "development/DevelopmentMatrix.h"
#include "lab/LabCommon.h"

#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>

#include <algorithm>

namespace fs {
namespace {

QJsonObject parseJson(const QString &text)
{
    const QJsonDocument d = QJsonDocument::fromJson(text.toUtf8());
    return d.isObject() ? d.object() : QJsonObject{};
}

QJsonArray jsonMid(const QJsonArray &array, int maxItems)
{
    QJsonArray out;
    for (int i = 0; i < array.size() && i < maxItems; ++i)
        out.append(array.at(i));
    return out;
}

bool addLab(CorpusIndex &corpus, CorpusLabRecord rec, QString *error)
{
    const QByteArray bytes = QJsonDocument(rec.metadata).toJson(QJsonDocument::Compact);
    if (bytes.size() > 900 * 1024) {
        rec.metadata.insert(QStringLiteral("metadataTruncated"), true);
        rec.metadata.insert(QStringLiteral("metadataOriginalBytes"), bytes.size());
        // Strip largest optional arrays while preserving identity/summary fields.
        for (const QString &key : {QStringLiteral("sourceFiles"), QStringLiteral("files"), QStringLiteral("diagnostics"),
                                   QStringLiteral("toolchain"), QStringLiteral("profile"), QStringLiteral("toolchainChecks")})
            rec.metadata.remove(key);
        rec.metadata.insert(QStringLiteral("omittedLargeFieldsForCorpusBound"), true);
    }
    if (QJsonDocument(rec.metadata).toJson(QJsonDocument::Compact).size() > 1000 * 1024) {
        rec.metadata = QJsonObject{{QStringLiteral("id"), rec.id.left(160)}, {QStringLiteral("kind"), rec.kind.left(64)}, {QStringLiteral("title"), rec.title.left(500)}, {QStringLiteral("sha256"), rec.sha256.left(64)}, {QStringLiteral("truncated"), true}};
    }
    return corpus.addLabRecord(rec, error);
}

QJsonObject compactBuildManifestForCorpus(const QJsonObject &manifest, int maxSourceFiles)
{
    QJsonObject m = manifest;
    const QJsonArray files = m.value(QStringLiteral("sourceFiles")).toArray();
    m.insert(QStringLiteral("sourceFileCount"), files.size());
    m.insert(QStringLiteral("sourceFiles"), jsonMid(files, maxSourceFiles));
    m.insert(QStringLiteral("sourceFilesTruncated"), files.size() > maxSourceFiles);
    if (m.value(QStringLiteral("diagnostics")).toArray().size() > 64)
        m.insert(QStringLiteral("diagnostics"), jsonMid(m.value(QStringLiteral("diagnostics")).toArray(), 64));
    return m;
}

} // namespace

bool indexDevelopmentWorkspaceInCorpus(CorpusIndex &corpus, const DevelopmentWorkspaceContext &context, QString *error)
{
    if (!corpus.isOpen()) {
        if (error)
            *error = trDev("Research corpus is not open.");
        return false;
    }
    if (!context.ok) {
        if (error)
            *error = trDev("Development workspace context is not valid.");
        return false;
    }
    const DevelopmentProjectManifest &m = context.manifest;
    QJsonObject metadata{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.project-index.v1")},
                         {QStringLiteral("workspaceId"), m.workspaceId},
                         {QStringLiteral("projectId"), m.projectId},
                         {QStringLiteral("projectName"), m.projectName},
                         {QStringLiteral("templateId"), m.templateId},
                         {QStringLiteral("architecture"), m.architecture},
                         {QStringLiteral("trustClass"), m.trustClass},
                         {QStringLiteral("buildAuthorized"), m.buildAuthorized},
                         {QStringLiteral("revisionLabel"), m.revisionLabel},
                         {QStringLiteral("moduleName"), m.moduleName},
                         {QStringLiteral("moduleInf"), m.moduleInf},
                         {QStringLiteral("platformDsc"), m.platformDsc},
                         {QStringLiteral("packageName"), m.packageName},
                         {QStringLiteral("sourceDigest"), context.inspection.sourceDigest},
                         {QStringLiteral("sourceFileCount"), context.inspection.fileCount},
                         {QStringLiteral("packageCount"), context.inspection.packageCount},
                         {QStringLiteral("moduleCount"), context.inspection.moduleCount},
                         {QStringLiteral("platformCount"), context.inspection.platformCount},
                         {QStringLiteral("declaredSourceFiles"), QJsonArray::fromStringList(m.declaredSourceFiles.mid(0, 256))},
                         {QStringLiteral("diagnosticMarkerCount"), static_cast<int>(m.diagnosticMarkers.size())},
                         {QStringLiteral("expectedMarkerCount"), static_cast<int>(m.expectedSerialMarkers.size())},
                         {QStringLiteral("limitation"), trDev("Project identity and bounded source metadata only; source bytes are not copied into the corpus.")}};
    CorpusLabRecord rec;
    rec.id = QStringLiteral("dev:project:") + labSafeName(m.workspaceId, 64);
    rec.kind = QStringLiteral("development_project");
    rec.title = trDev("Development project %1 (%2)").arg(m.projectId.left(80), m.projectName.left(100));
    rec.sha256 = context.inspection.sourceDigest;
    rec.artifactKind = QStringLiteral("development_project");
    rec.schema = QString::fromLatin1(kDevelopmentSourceInspectionSchema);
    rec.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    rec.metadata = metadata;
    if (!addLab(corpus, rec, error))
        return false;
    QJsonObject rev{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.source-revision.v1")},
                    {QStringLiteral("projectId"), m.projectId},
                    {QStringLiteral("revisionLabel"), m.revisionLabel},
                    {QStringLiteral("sourceDigest"), context.inspection.sourceDigest},
                    {QStringLiteral("fileCount"), context.inspection.fileCount},
                    {QStringLiteral("capturedAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
                    {QStringLiteral("declaredSourceFiles"), QJsonArray::fromStringList(m.declaredSourceFiles.mid(0, 128))},
                    {QStringLiteral("node"), trDev("Metadata-only source revision identity; source bytes are not stored in the corpus.")}};
    CorpusLabRecord revRec;
    revRec.id = QStringLiteral("dev:source:") + context.inspection.sourceDigest.left(16);
    revRec.kind = QStringLiteral("development_source_revision");
    revRec.title = trDev("Development source revision %1 (%2)").arg(m.revisionLabel.left(60), context.inspection.sourceDigest.left(16));
    revRec.sha256 = context.inspection.sourceDigest;
    revRec.artifactKind = QStringLiteral("development_source_revision");
    revRec.schema = QStringLiteral("firmwarescope.dev.source-revision.v1");
    revRec.createdAt = rev.value(QStringLiteral("capturedAt")).toString();
    revRec.metadata = rev;
    return addLab(corpus, revRec, error);
}

bool indexDevelopmentBuildInCorpus(CorpusIndex &corpus, DevelopmentStore &store, const QString &buildId, QString *error)
{
    if (!corpus.isOpen() || !store.isOpen()) {
        if (error)
            *error = trDev("Both an open research corpus and development store are required for build indexing.");
        return false;
    }
    DevelopmentBuildRecord build;
    if (!store.build(buildId, build, error))
        return false;
    const QJsonObject manifest = parseJson(build.manifestJson);
    if (manifest.isEmpty()) {
        if (error)
            *error = trDev("Build record manifest JSON is unreadable.");
        return false;
    }
    const QString projectId = manifest.value(QStringLiteral("projectId")).toString();
    const QString artifactId = manifest.value(QStringLiteral("sourceToArtifact")).toObject().value(QStringLiteral("links")).toArray().isEmpty()
                                   ? QString()
                                   : manifest.value(QStringLiteral("sourceToArtifact")).toObject().value(QStringLiteral("links")).toArray().first().toObject().value(QStringLiteral("artifactId")).toString();
    const QVector<DevelopmentBuildArtifactRecord> artifacts = store.buildArtifacts(buildId, error);
    QString primarySha = build.manifestJson.contains(QStringLiteral("primaryArtifactSha256"))
                             ? manifest.value(QStringLiteral("primaryArtifactSha256")).toString()
                             : (artifacts.isEmpty() ? QString() : artifacts.first().sha256);
    QJsonObject metadata = compactBuildManifestForCorpus(manifest, 64);
    metadata.insert(QStringLiteral("buildId"), build.id);
    metadata.insert(QStringLiteral("profileId"), build.profileId);
    metadata.insert(QStringLiteral("state"), build.state);
    metadata.insert(QStringLiteral("backend"), build.backend);
    metadata.insert(QStringLiteral("durationMs"), static_cast<double>(build.durationMs));
    metadata.insert(QStringLiteral("artifactCount"), artifacts.size());
    metadata.insert(QStringLiteral("corpusRetention"), trDev("Metadata-only build record; produced artifact bytes are not copied into the corpus. Existing laboratory artifact records may reference hashes only."));
    CorpusLabRecord rec;
    rec.id = QStringLiteral("dev:build:") + labSafeName(build.id, 72);
    rec.kind = QStringLiteral("development_build");
    rec.title = trDev("Development build %1 (%2/%3)").arg(build.id.left(60), projectId.left(60), build.state.left(24));
    rec.sha256 = primarySha.left(64);
    rec.artifactKind = QStringLiteral("development_build");
    rec.labId = labSafeName(build.id, 64);
    rec.schema = QString::fromLatin1(kDevelopmentBuildManifestSchema);
    rec.createdAt = build.finishedAt.isEmpty() ? build.createdAt : build.finishedAt;
    rec.metadata = metadata;
    if (!addLab(corpus, rec, error))
        return false;
    for (const DevelopmentBuildArtifactRecord &a : artifacts) {
        CorpusLabRecord ar;
        ar.id = QStringLiteral("dev:artifact:") + labSafeName(a.id, 48) + QLatin1Char(':') + a.sha256.left(16);
        ar.kind = QStringLiteral("development_artifact");
        ar.title = trDev("Development build artifact %1").arg(a.id.left(100));
        ar.sha256 = a.sha256.left(64);
        ar.artifactKind = a.kind.left(64);
        ar.labId = labSafeName(build.id, 64);
        ar.schema = QStringLiteral("firmwarescope.dev.build-artifact-ref.v1");
        ar.createdAt = rec.createdAt;
        ar.metadata = QJsonObject{{QStringLiteral("schema"), ar.schema},
                                  {QStringLiteral("artifactId"), a.id.left(96)},
                                  {QStringLiteral("kind"), a.kind.left(64)},
                                  {QStringLiteral("sha256"), a.sha256.left(64)},
                                  {QStringLiteral("size"), static_cast<double>(a.size)},
                                  {QStringLiteral("buildId"), build.id},
                                  {QStringLiteral("projectId"), projectId.left(96)},
                                  {QStringLiteral("sourceDigest"), manifest.value(QStringLiteral("sourceDigest")).toString()},
                                  {QStringLiteral("relativePath"), QDir(QFileInfo(store.path()).absolutePath() + QStringLiteral("/..")).relativeFilePath(a.path).left(500)},
                                  {QStringLiteral("metadata"), parseJson(a.metadataJson)}};
        if (!addLab(corpus, ar, error))
            return false;
    }
    const QJsonObject sta = manifest.value(QStringLiteral("sourceToArtifact")).toObject();
    if (!sta.isEmpty() && !sta.value(QStringLiteral("links")).toArray().isEmpty()) {
        const QString linkSha = sta.value(QStringLiteral("links")).toArray().first().toObject().value(QStringLiteral("artifactSha256")).toString();
        CorpusLabRecord rr;
        rr.id = QStringLiteral("dev:source-artifact:") + labSafeName(build.id, 56);
        rr.kind = QStringLiteral("development_source_to_artifact");
        rr.title = trDev("Source-to-artifact provenance for build %1").arg(build.id.left(60));
        rr.sha256 = linkSha.left(64);
        rr.artifactKind = QStringLiteral("source_artifact_relationship");
        rr.labId = labSafeName(build.id, 64);
        rr.schema = QStringLiteral("firmwarescope.dev.source-to-artifact.v1");
        rr.createdAt = rec.createdAt;
        rr.metadata = QJsonObject{{QStringLiteral("schema"), rr.schema}, {QStringLiteral("buildId"), build.id}, {QStringLiteral("sourceDigest"), manifest.value(QStringLiteral("sourceDigest")).toString()}, {QStringLiteral("relationship"), sta}, {QStringLiteral("artifactId"), artifactId}};
        if (!addLab(corpus, rr, error))
            return false;
    }
    return true;
}

bool indexDevelopmentValidationInCorpus(CorpusIndex &corpus, DevelopmentStore &store, const QString &validationId, QString *error)
{
    if (!corpus.isOpen() || !store.isOpen()) {
        if (error)
            *error = trDev("Both an open research corpus and development store are required for validation indexing.");
        return false;
    }
    DevelopmentValidationRecord val;
    if (!store.validation(validationId, val, error))
        return false;
    const QJsonObject result = parseJson(val.resultJson);
    QJsonObject metadata = result;
    if (metadata.size() > 512)
        metadata = QJsonObject{{QStringLiteral("schema"), result.value(QStringLiteral("schema")).toString()},
                               {QStringLiteral("validationId"), val.id},
                               {QStringLiteral("buildId"), val.buildId},
                               {QStringLiteral("state"), val.state},
                               {QStringLiteral("truncated"), true}};
    metadata.insert(QStringLiteral("validationId"), val.id);
    metadata.insert(QStringLiteral("buildId"), val.buildId);
    metadata.insert(QStringLiteral("state"), val.state);
    metadata.insert(QStringLiteral("recordedAt"), val.createdAt);
    metadata.insert(QStringLiteral("corpusRetention"), trDev("Metadata-only validation result; serial raw logs remain in the development workspace and are not copied into the corpus."));
    const QString artifactSha = result.value(QStringLiteral("artifact")).toObject().value(QStringLiteral("sha256")).toString();
    CorpusLabRecord rec;
    rec.id = QStringLiteral("dev:validation:") + labSafeName(val.id, 64);
    rec.kind = QStringLiteral("development_validation");
    rec.title = trDev("Development validation %1 (%2)").arg(val.id.left(60), val.state.left(24));
    rec.sha256 = artifactSha.left(64);
    rec.artifactKind = QStringLiteral("development_validation");
    rec.labId = labSafeName(val.buildId, 64);
    rec.schema = QString::fromLatin1(kDevelopmentValidationResultSchema);
    rec.createdAt = val.createdAt;
    rec.metadata = metadata;
    return addLab(corpus, rec, error);
}

bool indexDevelopmentComparisonInCorpus(CorpusIndex &corpus, DevelopmentStore &store, const QString &comparisonId, QString *error)
{
    if (!corpus.isOpen() || !store.isOpen()) {
        if (error)
            *error = trDev("Both an open research corpus and development store are required for comparison indexing.");
        return false;
    }
    DevelopmentComparisonRecord cmp;
    if (!store.comparison(comparisonId, cmp, error))
        return false;
    const QJsonObject result = parseJson(cmp.resultJson);
    CorpusLabRecord rec;
    rec.id = QStringLiteral("dev:comparison:") + labSafeName(cmp.id, 64);
    rec.kind = QStringLiteral("development_comparison");
    rec.title = trDev("Development comparison %1 (%2 vs %3)").arg(cmp.kind.left(48), cmp.leftId.left(32), cmp.rightId.left(32));
    rec.artifactKind = cmp.kind.left(64);
    rec.schema = result.value(QStringLiteral("schema")).toString().left(128);
    rec.createdAt = cmp.createdAt;
    rec.metadata = QJsonObject{{QStringLiteral("schema"), rec.schema}, {QStringLiteral("comparisonId"), cmp.id}, {QStringLiteral("kind"), cmp.kind}, {QStringLiteral("leftId"), cmp.leftId}, {QStringLiteral("rightId"), cmp.rightId}, {QStringLiteral("result"), result}};
    return addLab(corpus, rec, error);
}

bool storeDevelopmentBuildComparison(DevelopmentStore &store, const QString &leftBuildId, const QString &rightBuildId,
                                     QJsonObject *resultOut, QString *error)
{
    if (!store.isOpen() || store.isReadOnly()) {
        if (error)
            *error = trDev("Development store must be open writable to record a build comparison.");
        return false;
    }
    DevelopmentBuildRecord left, right;
    if (!store.build(leftBuildId, left, error) || !store.build(rightBuildId, right, error))
        return false;
    QJsonObject result = compareDevelopmentBuilds(left, right);
    if (!result.value(QStringLiteral("ok")).toBool(false)) {
        if (error)
            *error = trDev("Build comparison failed: %1").arg(result.value(QStringLiteral("error")).toString().left(300));
        return false;
    }
    const QByteArray keyBytes = QByteArrayLiteral("build|") + leftBuildId.toUtf8() + '|' + rightBuildId.toUtf8() + '|' +
                                QJsonDocument(result).toJson(QJsonDocument::Compact);
    const QString id = QStringLiteral("cmp-build-") + labSha256Bytes(keyBytes).left(16);
    DevelopmentComparisonRecord existing;
    QString lerr;
    if (store.comparison(id, existing, &lerr)) {
        result.insert(QStringLiteral("comparisonId"), existing.id);
        result.insert(QStringLiteral("kind"), existing.kind);
        result.insert(QStringLiteral("createdAt"), existing.createdAt);
    } else {
        DevelopmentComparisonRecord rec;
        rec.id = id;
        rec.kind = QStringLiteral("build");
        rec.leftId = leftBuildId;
        rec.rightId = rightBuildId;
        rec.resultJson = QString::fromUtf8(QJsonDocument(result).toJson(QJsonDocument::Compact));
        rec.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        if (!store.insertComparison(rec, error))
            return false;
        result.insert(QStringLiteral("comparisonId"), rec.id);
        result.insert(QStringLiteral("kind"), rec.kind);
        result.insert(QStringLiteral("createdAt"), rec.createdAt);
    }
    if (resultOut)
        *resultOut = result;
    if (error)
        error->clear();
    return true;
}

bool storeDevelopmentValidationComparison(DevelopmentStore &store, const QString &leftValidationId,
                                          const QString &rightValidationId, QJsonObject *resultOut, QString *error)
{
    if (!store.isOpen() || store.isReadOnly()) {
        if (error)
            *error = trDev("Development store must be open writable to record a validation comparison.");
        return false;
    }
    DevelopmentValidationRecord left, right;
    if (!store.validation(leftValidationId, left, error) || !store.validation(rightValidationId, right, error))
        return false;
    const QJsonObject leftResult = parseJson(left.resultJson);
    const QJsonObject rightResult = parseJson(right.resultJson);
    QJsonObject result = compareDevelopmentValidationResults(leftResult, rightResult);
    if (!result.value(QStringLiteral("ok")).toBool(false)) {
        if (error)
            *error = trDev("Validation comparison failed: %1").arg(result.value(QStringLiteral("error")).toString().left(300));
        return false;
    }
    const QByteArray keyBytes = QByteArrayLiteral("validation|") + leftValidationId.toUtf8() + '|' + rightValidationId.toUtf8() + '|' +
                                QJsonDocument(result).toJson(QJsonDocument::Compact);
    const QString id = QStringLiteral("cmp-validation-") + labSha256Bytes(keyBytes).left(16);
    DevelopmentComparisonRecord existing;
    QString lerr;
    if (store.comparison(id, existing, &lerr)) {
        result.insert(QStringLiteral("comparisonId"), existing.id);
        result.insert(QStringLiteral("kind"), existing.kind);
        result.insert(QStringLiteral("createdAt"), existing.createdAt);
    } else {
        DevelopmentComparisonRecord rec;
        rec.id = id;
        rec.kind = QStringLiteral("validation");
        rec.leftId = leftValidationId;
        rec.rightId = rightValidationId;
        rec.resultJson = QString::fromUtf8(QJsonDocument(result).toJson(QJsonDocument::Compact));
        rec.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        if (!store.insertComparison(rec, error))
            return false;
        result.insert(QStringLiteral("comparisonId"), rec.id);
        result.insert(QStringLiteral("kind"), rec.kind);
        result.insert(QStringLiteral("createdAt"), rec.createdAt);
    }
    if (resultOut)
        *resultOut = result;
    if (error)
        error->clear();
    return true;
}

bool buildDevelopmentArtifactInspection(const QString &workspaceRoot, const DevelopmentStore &store, const QString &buildId,
                                        const QString &artifactId, QJsonObject &reportOut, bool *currentHashMatches, QString *error)
{
    if (!store.isOpen()) {
        if (error)
            *error = trDev("Development store is not open.");
        return false;
    }
    DevelopmentBuildRecord rec;
    if (!store.build(buildId, rec, error))
        return false;
    const QVector<DevelopmentBuildArtifactRecord> arts = store.buildArtifacts(buildId, error);
    const DevelopmentBuildArtifactRecord *chosen = nullptr;
    for (const DevelopmentBuildArtifactRecord &a : arts) {
        if (artifactId.isEmpty() ? a.kind == QStringLiteral("uefi_application") : a.id == artifactId) {
            chosen = &a;
            break;
        }
    }
    if (!chosen && artifactId.isEmpty() && !arts.isEmpty())
        chosen = &arts.first();
    if (!chosen) {
        if (error)
            *error = trDev("Requested build artifact was not found in the registered build.");
        return false;
    }
    QString currentSha;
    const bool readOk = labSha256File(chosen->path, 32 * 1024 * 1024, currentSha, nullptr);
    const bool currentOk = readOk && currentSha.compare(chosen->sha256, Qt::CaseInsensitive) == 0;
    if (currentHashMatches)
        *currentHashMatches = currentOk;
    const QJsonObject manifest = parseJson(rec.manifestJson);
    reportOut = QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.artifact-inspection.v1")},
        {QStringLiteral("formatVersion"), 1},
        {QStringLiteral("ok"), currentOk},
        {QStringLiteral("error"), currentOk ? QString() : trDev("Registered artifact is missing or changed since the recorded build; metadata is shown for provenance only.")},
        {QStringLiteral("buildId"), buildId},
        {QStringLiteral("artifactId"), chosen->id},
        {QStringLiteral("artifactKind"), chosen->kind},
        {QStringLiteral("sha256"), chosen->sha256},
        {QStringLiteral("currentSha256"), readOk ? currentSha : QString()},
        {QStringLiteral("verifiedCurrent"), currentOk},
        {QStringLiteral("size"), static_cast<double>(chosen->size)},
        {QStringLiteral("relativePath"), QDir(workspaceRoot).relativeFilePath(chosen->path).left(500)},
        {QStringLiteral("summary"), trDev("Artifact %1 (%2) for build %3; SHA-256 %4; current file verified=%5.").arg(chosen->id.left(80), chosen->kind.left(48), buildId.left(80), chosen->sha256.left(24), currentOk ? QStringLiteral("yes") : QStringLiteral("no"))},
        {QStringLiteral("limitation"), trDev("Artifact inspection reports recorded metadata and static PE/executable analysis only; it does not prove runtime behavior, source statement correspondence or security equivalence. Original artifact bytes are not modified.")},
        {QStringLiteral("metadata"), parseJson(chosen->metadataJson)},
        {QStringLiteral("artifactAnalysis"), manifest.value(QStringLiteral("artifactAnalysis")).toObject()},
        {QStringLiteral("sourceToArtifact"), manifest.value(QStringLiteral("sourceToArtifact")).toObject()},
        {QStringLiteral("buildProvenance"), QJsonObject{{QStringLiteral("buildId"), buildId}, {QStringLiteral("profileId"), rec.profileId}, {QStringLiteral("sourceDigest"), rec.sourceDigest}, {QStringLiteral("profileHash"), rec.profileHash}, {QStringLiteral("toolchain"), manifest.value(QStringLiteral("toolchain")).toObject()}}},
    };
    if (error)
        error->clear();
    return true;
}

bool indexDevelopmentBuildMatrixInCorpus(CorpusIndex &corpus, DevelopmentStore &store, const QString &matrixId, QString *error)
{
    if (!corpus.isOpen() || !store.isOpen()) {
        if (error)
            *error = trDev("Research corpus and development store must be open for build matrix indexing.");
        return false;
    }
    DevelopmentBuildMatrix matrix;
    if (!loadDevelopmentBuildMatrix(store, matrixId, matrix, error))
        return false;
    const QJsonObject mo = developmentBuildMatrixToJson(matrix);
    const QByteArray bytes = QJsonDocument(mo).toJson(QJsonDocument::Compact);
    CorpusLabRecord rec;
    rec.id = QStringLiteral("dev:bmat:") + labSafeName(matrix.id, 64);
    rec.kind = QStringLiteral("development_build_matrix");
    rec.title = trDev("Development build matrix %1 (%2 items)").arg(matrix.name.left(100), QString::number(matrix.items.size()));
    rec.sha256 = labSha256Bytes(bytes);
    rec.artifactKind = QStringLiteral("development_build_matrix");
    rec.schema = matrix.schema;
    rec.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    rec.metadata = QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.build-matrix-corpus.v1")},
                               {QStringLiteral("matrixId"), matrix.id},
                               {QStringLiteral("name"), matrix.name.left(200)},
                               {QStringLiteral("projectId"), matrix.projectId},
                               {QStringLiteral("state"), matrix.state},
                               {QStringLiteral("summary"), matrix.summary},
                               {QStringLiteral("itemCount"), static_cast<int>(matrix.items.size())},
                               {QStringLiteral("items"), [&]() { QJsonArray arr; for (const auto &i : matrix.items) if (arr.size() < 64) arr.append(developmentBuildMatrixItemToJson(i)); return arr; }()},
                               {QStringLiteral("matrixSha256"), rec.sha256},
                               {QStringLiteral("limitation"), trDev("Metadata-only build matrix records reference original artifacts by hash; no source trees, artifact bytes or external toolchain installations are copied into the corpus.")}};
    return addLab(corpus, rec, error);
}

bool indexDevelopmentValidationMatrixInCorpus(CorpusIndex &corpus, DevelopmentStore &store, const QString &matrixId, QString *error)
{
    if (!corpus.isOpen() || !store.isOpen()) {
        if (error)
            *error = trDev("Research corpus and development store must be open for validation matrix indexing.");
        return false;
    }
    DevelopmentValidationMatrix matrix;
    if (!loadDevelopmentValidationMatrix(store, matrixId, matrix, error))
        return false;
    const QJsonObject mo = developmentValidationMatrixToJson(matrix);
    const QByteArray bytes = QJsonDocument(mo).toJson(QJsonDocument::Compact);
    CorpusLabRecord rec;
    rec.id = QStringLiteral("dev:vmat:") + labSafeName(matrix.id, 64);
    rec.kind = QStringLiteral("development_validation_matrix");
    rec.title = trDev("Development validation matrix %1 (%2 items)").arg(matrix.name.left(100), QString::number(matrix.items.size()));
    rec.sha256 = labSha256Bytes(bytes);
    rec.artifactKind = QStringLiteral("development_validation_matrix");
    rec.schema = matrix.schema;
    rec.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    rec.metadata = QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.validation-matrix-corpus.v1")},
                               {QStringLiteral("matrixId"), matrix.id},
                               {QStringLiteral("name"), matrix.name.left(200)},
                               {QStringLiteral("projectId"), matrix.projectId},
                               {QStringLiteral("buildMatrixId"), matrix.buildMatrixId},
                               {QStringLiteral("state"), matrix.state},
                               {QStringLiteral("summary"), matrix.summary},
                               {QStringLiteral("itemCount"), static_cast<int>(matrix.items.size())},
                               {QStringLiteral("items"), [&]() { QJsonArray arr; for (const auto &i : matrix.items) if (arr.size() < 64) arr.append(developmentValidationMatrixItemToJson(i)); return arr; }()},
                               {QStringLiteral("matrixSha256"), rec.sha256},
                               {QStringLiteral("limitation"), trDev("Metadata-only validation matrix records reference bounded virtual observations by validation id; raw serial logs and firmware/artifact bytes are not copied into the corpus.")}};
    return addLab(corpus, rec, error);
}

QJsonObject buildDevelopmentWorkspaceReport(DevelopmentStore &store, const DevelopmentProjectManifest &manifest,
                                            const DevelopmentSourceInspection &inspection, QString *error)
{
    QJsonObject report{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.workspace-report.v1")},
                       {QStringLiteral("ok"), false},
                       {QStringLiteral("error"), QString()},
                       {QStringLiteral("generatedAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
                       {QStringLiteral("metadataOnly"), true},
                       {QStringLiteral("limitations"), QJsonArray{QStringLiteral("Workspace report is metadata-only: it contains project/source hashes, descriptors summaries, build/validation/comparison records and limitations, never source tree payloads, firmware bytes, credentials or private environment variables. Static descriptor findings do not prove evaluated EDK II semantics; validation observations are bounded virtual-machine results.")}}};
    if (!store.isOpen()) {
        report.insert(QStringLiteral("error"), trDev("Development store is not open."));
        if (error)
            *error = report.value(QStringLiteral("error")).toString();
        return report;
    }
    QJsonArray diagnostics;
    for (const DescriptorDiagnostic &d : inspection.diagnostics.mid(0, 128))
        diagnostics.append(descriptorDiagnosticToJson(d));
    QJsonArray files;
    for (const DevelopmentFileEntry &f : inspection.files.mid(0, 256))
        files.append(QJsonObject{{QStringLiteral("path"), f.path}, {QStringLiteral("kind"), f.kind}, {QStringLiteral("size"), static_cast<double>(f.size)}, {QStringLiteral("sha256"), f.sha256}});
    QJsonObject sourceInfo{{QStringLiteral("schema"), inspection.schema},
                           {QStringLiteral("ok"), inspection.ok},
                           {QStringLiteral("sourceDigest"), inspection.sourceDigest},
                           {QStringLiteral("counts"), QJsonObject{{QStringLiteral("files"), inspection.fileCount},
                                                                  {QStringLiteral("packages"), inspection.packageCount},
                                                                  {QStringLiteral("modules"), inspection.moduleCount},
                                                                  {QStringLiteral("platforms"), inspection.platformCount},
                                                                  {QStringLiteral("flashDefinitions"), inspection.flashDefinitionCount},
                                                                  {QStringLiteral("sourceFiles"), inspection.sourceFileCount}}},
                           {QStringLiteral("files"), files},
                           {QStringLiteral("filesTruncated"), inspection.fileCount > 256},
                           {QStringLiteral("descriptorPaths"), [&]() {
                                QJsonArray arr;
                                for (auto it = inspection.descriptors.constBegin(); it != inspection.descriptors.constEnd(); ++it) {
                                    if (arr.size() >= 128)
                                        break;
                                    const QJsonObject d = it.value().toObject();
                                    arr.append(QJsonObject{{QStringLiteral("path"), it.key()},
                                                           {QStringLiteral("kind"), d.value(QStringLiteral("kind")).toString()},
                                                           {QStringLiteral("ok"), d.value(QStringLiteral("ok")).toBool()},
                                                           {QStringLiteral("sha256"), d.value(QStringLiteral("sha256")).toString()},
                                                           {QStringLiteral("diagnosticCount"), d.value(QStringLiteral("diagnostics")).toArray().size()}});
                                }
                                return arr;
                            }()},
                           {QStringLiteral("dependencyNodes"), inspection.nodes.size()},
                           {QStringLiteral("dependencyEdges"), inspection.edges.size()},
                           {QStringLiteral("diagnostics"), diagnostics},
                           {QStringLiteral("diagnosticsTruncated"), inspection.diagnostics.size() > 128},
                           {QStringLiteral("truncated"), inspection.truncated},
                           {QStringLiteral("limitations"), QJsonArray::fromStringList(inspection.limitations)}};
    QJsonArray profileArr;
    for (const DevelopmentBuildProfileRecord &p : store.listBuildProfiles())
        profileArr.append(parseJson(p.profileJson));
    QJsonArray toolArr;
    for (const DevelopmentToolchainRecord &t : store.listToolchains())
        toolArr.append(QJsonObject{{QStringLiteral("id"), t.id}, {QStringLiteral("name"), t.name}, {QStringLiteral("kind"), t.kind}, {QStringLiteral("sourceRoot"), t.sourceRoot}, {QStringLiteral("registeredAt"), t.registeredAt}, {QStringLiteral("validatedAt"), t.validatedAt}, {QStringLiteral("validation"), parseJson(t.validationJson)}});
    QJsonArray buildArr;
    for (const DevelopmentBuildRecord &b : store.listBuilds(100)) {
        const QJsonObject m = parseJson(b.manifestJson);
        buildArr.append(QJsonObject{{QStringLiteral("id"), b.id}, {QStringLiteral("profileId"), b.profileId}, {QStringLiteral("state"), b.state}, {QStringLiteral("backend"), b.backend}, {QStringLiteral("startedAt"), b.startedAt}, {QStringLiteral("finishedAt"), b.finishedAt}, {QStringLiteral("durationMs"), static_cast<double>(b.durationMs)}, {QStringLiteral("sourceDigest"), b.sourceDigest}, {QStringLiteral("profileHash"), b.profileHash}, {QStringLiteral("artifactCount"), m.value(QStringLiteral("artifacts")).toArray().size()}, {QStringLiteral("artifacts"), jsonMid(m.value(QStringLiteral("artifacts")).toArray(), 32)}, {QStringLiteral("sourceToArtifact"), m.value(QStringLiteral("sourceToArtifact")).toObject()}, {QStringLiteral("diagnostics"), jsonMid(m.value(QStringLiteral("diagnostics")).toArray(), 32)}, {QStringLiteral("error"), b.error.left(400)}});
    }
    QJsonArray valArr;
    for (const DevelopmentValidationRecord &v : store.listValidations()) {
        const QJsonObject r = parseJson(v.resultJson);
        valArr.append(QJsonObject{{QStringLiteral("id"), v.id}, {QStringLiteral("buildId"), v.buildId}, {QStringLiteral("profileId"), v.profileId}, {QStringLiteral("state"), v.state}, {QStringLiteral("createdAt"), v.createdAt}, {QStringLiteral("artifact"), r.value(QStringLiteral("artifact")).toObject()}, {QStringLiteral("assertions"), jsonMid(r.value(QStringLiteral("assertions")).toArray(), 32)}, {QStringLiteral("missingAssertions"), r.value(QStringLiteral("missingAssertions")).toArray()}, {QStringLiteral("runtime"), r.value(QStringLiteral("runtime")).toObject()}, {QStringLiteral("firmware"), r.value(QStringLiteral("firmware")).toObject()}});
    }
    QJsonArray cmpArr;
    for (const DevelopmentComparisonRecord &c : store.listComparisons().mid(0, 64)) {
        const QJsonObject r = parseJson(c.resultJson);
        cmpArr.append(QJsonObject{{QStringLiteral("id"), c.id}, {QStringLiteral("kind"), c.kind}, {QStringLiteral("leftId"), c.leftId}, {QStringLiteral("rightId"), c.rightId}, {QStringLiteral("createdAt"), c.createdAt}, {QStringLiteral("result"), r}});
    }
    QJsonArray revArr;
    for (const DevelopmentSourceRevisionRecord &r : store.listSourceRevisions(64))
        revArr.append(QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("revisionLabel"), r.revisionLabel}, {QStringLiteral("sourceDigest"), r.sourceDigest}, {QStringLiteral("capturedAt"), r.capturedAt}});
    report.insert(QStringLiteral("project"), developmentProjectManifestToJson(manifest));
    report.insert(QStringLiteral("workspaceTrust"), developmentTrustClassDescription(inspection.trustClass));
    report.insert(QStringLiteral("sourceInspection"), sourceInfo);
    QJsonArray bmArr, vmArr;
    for (const DevelopmentBuildMatrixRecord &bm : store.listBuildMatrices(32))
        bmArr.append(parseJson(bm.matrixJson));
    for (const DevelopmentValidationMatrixRecord &vm : store.listValidationMatrices(32))
        vmArr.append(parseJson(vm.matrixJson));
    report.insert(QStringLiteral("store"), QJsonObject{{QStringLiteral("schemaVersion"), store.schemaVersion()},
                                                       {QStringLiteral("buildProfiles"), profileArr},
                                                       {QStringLiteral("buildMatrices"), bmArr},
                                                       {QStringLiteral("validationMatrices"), vmArr},
                                                       {QStringLiteral("toolchains"), toolArr},
                                                       {QStringLiteral("builds"), buildArr},
                                                       {QStringLiteral("validations"), valArr},
                                                       {QStringLiteral("comparisons"), cmpArr},
                                                       {QStringLiteral("sourceRevisions"), revArr},
                                                       {QStringLiteral("preferences"), store.preferences()}});
    report.insert(QStringLiteral("summary"), trDev("Development workspace %1: %2 file(s), %3 build(s), %4 validation(s), %5 comparison(s).").arg(manifest.projectId.left(80)).arg(inspection.fileCount).arg(buildArr.size()).arg(valArr.size()).arg(cmpArr.size()));
    report.insert(QStringLiteral("ok"), true);
    report.insert(QStringLiteral("error"), QString());
    if (error)
        error->clear();
    return report;
}

QString renderDevelopmentWorkspaceReportMarkdown(const QJsonObject &report)
{
    QString md;
    md += QStringLiteral("# FirmwareScope Development Studio workspace report\n\n");
    md += report.value(QStringLiteral("summary")).toString() + QStringLiteral("\n\n");
    const QJsonObject project = report.value(QStringLiteral("project")).toObject();
    md += QStringLiteral("## Project\n\n");
    md += QStringLiteral("- Project id: `%1`\n- Name: %2\n- Template: `%3`\n- Architecture: `%4`\n- Trust class: `%5`\n- Build authorized: `%6`\n- Revision: `%7`\n- Module: `%8` (`%9`)\n\n")
              .arg(project.value(QStringLiteral("projectId")).toString().left(96), project.value(QStringLiteral("projectName")).toString().left(200),
                   project.value(QStringLiteral("templateId")).toString().left(96), project.value(QStringLiteral("architecture")).toString().left(32),
                   project.value(QStringLiteral("trustClass")).toString().left(80), project.value(QStringLiteral("buildAuthorized")).toBool() ? QStringLiteral("yes") : QStringLiteral("no"),
                   project.value(QStringLiteral("revisionLabel")).toString().left(120), project.value(QStringLiteral("moduleName")).toString().left(96),
                   project.value(QStringLiteral("moduleInf")).toString().left(200));
    const QJsonObject source = report.value(QStringLiteral("sourceInspection")).toObject();
    md += QStringLiteral("## Source inspection (declaration-level)\n\n");
    md += QStringLiteral("- Source digest: `%1`\n- Files: %2; packages: %3; modules: %4; platforms: %5; flash definitions: %6\n- Dependency graph: %7 node(s), %8 edge(s)\n- Diagnostics: %9\n\n")
              .arg(source.value(QStringLiteral("sourceDigest")).toString().left(64))
              .arg(source.value(QStringLiteral("counts")).toObject().value(QStringLiteral("files")).toInt())
              .arg(source.value(QStringLiteral("counts")).toObject().value(QStringLiteral("packages")).toInt())
              .arg(source.value(QStringLiteral("counts")).toObject().value(QStringLiteral("modules")).toInt())
              .arg(source.value(QStringLiteral("counts")).toObject().value(QStringLiteral("platforms")).toInt())
              .arg(source.value(QStringLiteral("counts")).toObject().value(QStringLiteral("flashDefinitions")).toInt())
              .arg(source.value(QStringLiteral("dependencyNodes")).toInt())
              .arg(source.value(QStringLiteral("dependencyEdges")).toInt())
              .arg(source.value(QStringLiteral("diagnostics")).toArray().size());
    const QJsonObject store = report.value(QStringLiteral("store")).toObject();
    md += QStringLiteral("## Builds\n\n");
    const QJsonArray builds = store.value(QStringLiteral("builds")).toArray();
    if (builds.isEmpty())
        md += QStringLiteral("No recorded builds.\n\n");
    else {
        md += QStringLiteral("| Build | Profile | State | Source digest | Artifacts | Diagnostics | Duration ms |\n| --- | --- | --- | --- | --- | --- | --- |\n");
        for (const QJsonValue &bv : builds) {
            const QJsonObject b = bv.toObject();
            md += QStringLiteral("| %1 | %2 | %3 | `%4` | %5 | %6 | %7 |\n")
                      .arg(b.value(QStringLiteral("id")).toString().left(80))
                      .arg(b.value(QStringLiteral("profileId")).toString().left(80))
                      .arg(b.value(QStringLiteral("state")).toString().left(24))
                      .arg(b.value(QStringLiteral("sourceDigest")).toString().left(16))
                      .arg(b.value(QStringLiteral("artifactCount")).toInt())
                      .arg(b.value(QStringLiteral("diagnostics")).toArray().size())
                      .arg(static_cast<qint64>(b.value(QStringLiteral("durationMs")).toDouble()));
        }
        md += QLatin1Char('\n');
    }
    md += QStringLiteral("## Isolated virtual validations\n\n");
    const QJsonArray vals = store.value(QStringLiteral("validations")).toArray();
    if (vals.isEmpty())
        md += QStringLiteral("No recorded validations.\n\n");
    else {
        md += QStringLiteral("| Validation | Build | State | Artifact SHA-256 | Assertions | Missing |\n| --- | --- | --- | --- | --- | --- |\n");
        for (const QJsonValue &vv : vals) {
            const QJsonObject v = vv.toObject();
            md += QStringLiteral("| %1 | %2 | %3 | `%4` | %5 | %6 |\n")
                      .arg(v.value(QStringLiteral("id")).toString().left(80), v.value(QStringLiteral("buildId")).toString().left(80),
                           v.value(QStringLiteral("state")).toString().left(24), v.value(QStringLiteral("artifact")).toObject().value(QStringLiteral("sha256")).toString().left(16))
                      .arg(v.value(QStringLiteral("assertions")).toArray().size())
                      .arg(v.value(QStringLiteral("missingAssertions")).toArray().size());
        }
        md += QLatin1Char('\n');
    }
    md += QStringLiteral("## Comparisons\n\n");
    const QJsonArray cmps = store.value(QStringLiteral("comparisons")).toArray();
    if (cmps.isEmpty())
        md += QStringLiteral("No recorded comparisons.\n\n");
    else {
        for (const QJsonValue &cv : cmps) {
            const QJsonObject c = cv.toObject();
            md += QStringLiteral("- `%1` (%2): `%3` vs `%4` — %5\n")
                      .arg(c.value(QStringLiteral("id")).toString().left(80), c.value(QStringLiteral("kind")).toString().left(48),
                           c.value(QStringLiteral("leftId")).toString().left(60), c.value(QStringLiteral("rightId")).toString().left(60),
                           c.value(QStringLiteral("result")).toObject().value(QStringLiteral("conclusion")).toString().left(300));
        }
        md += QLatin1Char('\n');
    }
    md += QStringLiteral("## Limitations\n\n");
    for (const QJsonValue &lv : report.value(QStringLiteral("limitations")).toArray())
        md += QStringLiteral("- ") + lv.toString() + QLatin1Char('\n');
    return md;
}

} // namespace fs
