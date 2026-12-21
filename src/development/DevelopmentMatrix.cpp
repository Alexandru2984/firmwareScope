#include "development/DevelopmentMatrix.h"

#include "development/DevelopmentBuild.h"
#include "development/DevelopmentCapabilities.h"
#include "development/DevelopmentToolchain.h"
#include "development/DevelopmentValidation.h"
#include "development/DevelopmentWorkspace.h"
#include "lab/LabCommon.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QSet>
#include <QUuid>

#include <algorithm>
#include <atomic>
#include <future>
#include <mutex>
#include <vector>

namespace fs {
namespace {

QString trMat(const char *text)
{
    return QCoreApplication::translate("DevelopmentMatrix", text);
}

QString nowIsoMat()
{
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

QString matrixIdNow(const QString &prefix)
{
    return prefix + QLatin1Char('-') + QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss")) +
           QLatin1Char('-') + QUuid::createUuid().toString(QUuid::Id128).left(8);
}

QJsonArray arrayFromList(const QStringList &list)
{
    return QJsonArray::fromStringList(list);
}

QJsonObject summaryForBuildItems(const QVector<DevelopmentBuildMatrixItem> &items)
{
    QJsonObject counts;
    for (const QString &s : {QStringLiteral("planned"), QStringLiteral("ready"), QStringLiteral("unsupported"), QStringLiteral("unavailable"),
                             QStringLiteral("running"), QStringLiteral("completed"), QStringLiteral("failed"), QStringLiteral("cancelled"), QStringLiteral("timed_out")})
        counts.insert(s, 0);
    int cacheHits = 0, cacheMisses = 0;
    for (const auto &i : items) {
        if (counts.contains(i.state))
            counts[i.state] = counts.value(i.state).toInt() + 1;
        if (i.cacheHit)
            ++cacheHits;
        else if (i.state == QStringLiteral("completed"))
            ++cacheMisses;
    }
    return QJsonObject{{QStringLiteral("total"), static_cast<int>(items.size())},
                       {QStringLiteral("counts"), counts},
                       {QStringLiteral("completed"), counts.value(QStringLiteral("completed")).toInt()},
                       {QStringLiteral("cacheHits"), cacheHits},
                       {QStringLiteral("newExecutions"), cacheMisses}};
}

QJsonObject summaryForValidationItems(const QVector<DevelopmentValidationMatrixItem> &items)
{
    QJsonObject counts;
    for (const QString &s : {QStringLiteral("planned"), QStringLiteral("ready"), QStringLiteral("unsupported"), QStringLiteral("unavailable"),
                             QStringLiteral("running"), QStringLiteral("completed"), QStringLiteral("failed"), QStringLiteral("cancelled"), QStringLiteral("timed_out")})
        counts.insert(s, 0);
    int passed = 0, failed = 0;
    for (const auto &i : items) {
        if (counts.contains(i.state))
            counts[i.state] = counts.value(i.state).toInt() + 1;
        if (i.validationState == QStringLiteral("passed"))
            ++passed;
        else if (!i.validationState.isEmpty() && i.state == QStringLiteral("completed"))
            ++failed;
    }
    return QJsonObject{{QStringLiteral("total"), static_cast<int>(items.size())},
                       {QStringLiteral("counts"), counts},
                       {QStringLiteral("passed"), passed},
                       {QStringLiteral("failedValidation"), failed}};
}

QString aggregateBuildState(const QVector<DevelopmentBuildMatrixItem> &items)
{
    int failed = 0, cancelled = 0, timedOut = 0, completed = 0, unavailable = 0, unsupported = 0, running = 0, ready = 0;
    for (const auto &i : items) {
        if (i.state == QStringLiteral("failed"))
            ++failed;
        else if (i.state == QStringLiteral("cancelled"))
            ++cancelled;
        else if (i.state == QStringLiteral("timed_out"))
            ++timedOut;
        else if (i.state == QStringLiteral("completed"))
            ++completed;
        else if (i.state == QStringLiteral("unavailable"))
            ++unavailable;
        else if (i.state == QStringLiteral("unsupported"))
            ++unsupported;
        else if (i.state == QStringLiteral("running"))
            ++running;
        else if (i.state == QStringLiteral("ready") || i.state == QStringLiteral("planned"))
            ++ready;
    }
    if (cancelled > 0)
        return QStringLiteral("cancelled");
    if (timedOut > 0 && failed == 0)
        return QStringLiteral("timed_out");
    if (running > 0 || ready > 0)
        return QStringLiteral("planned");
    if (failed > 0 || timedOut > 0)
        return completed > 0 ? QStringLiteral("partial") : QStringLiteral("failed");
    if (unavailable > 0 || unsupported > 0)
        return QStringLiteral("completed_with_unavailable");
    return completed > 0 ? QStringLiteral("completed") : QStringLiteral("planned");
}

QString aggregateValidationState(const QVector<DevelopmentValidationMatrixItem> &items)
{
    int failed = 0, cancelled = 0, timedOut = 0, completed = 0, unavailable = 0, unsupported = 0, running = 0, ready = 0;
    for (const auto &i : items) {
        if (i.state == QStringLiteral("failed"))
            ++failed;
        else if (i.state == QStringLiteral("cancelled"))
            ++cancelled;
        else if (i.state == QStringLiteral("timed_out"))
            ++timedOut;
        else if (i.state == QStringLiteral("completed"))
            ++completed;
        else if (i.state == QStringLiteral("unavailable"))
            ++unavailable;
        else if (i.state == QStringLiteral("unsupported"))
            ++unsupported;
        else if (i.state == QStringLiteral("running"))
            ++running;
        else if (i.state == QStringLiteral("ready") || i.state == QStringLiteral("planned"))
            ++ready;
    }
    if (cancelled > 0)
        return QStringLiteral("cancelled");
    if (timedOut > 0 && failed == 0)
        return QStringLiteral("timed_out");
    if (running > 0 || ready > 0)
        return QStringLiteral("planned");
    if (failed > 0 || timedOut > 0)
        return completed > 0 ? QStringLiteral("partial") : QStringLiteral("failed");
    if (unavailable > 0 || unsupported > 0)
        return QStringLiteral("completed_with_unavailable");
    return completed > 0 ? QStringLiteral("completed") : QStringLiteral("planned");
}

} // namespace

QJsonObject developmentBuildMatrixItemToJson(const DevelopmentBuildMatrixItem &i)
{
    return QJsonObject{{QStringLiteral("id"), i.id}, {QStringLiteral("architecture"), i.architecture}, {QStringLiteral("backend"), i.backend}, {QStringLiteral("profileId"), i.profileId}, {QStringLiteral("toolchainId"), i.toolchainId}, {QStringLiteral("sourceRevision"), i.sourceRevision}, {QStringLiteral("state"), i.state}, {QStringLiteral("reason"), i.reason.left(500)}, {QStringLiteral("buildId"), i.buildId}, {QStringLiteral("artifactId"), i.artifactId}, {QStringLiteral("artifactSha256"), i.artifactSha256}, {QStringLiteral("cacheHit"), i.cacheHit}, {QStringLiteral("cacheSourceBuildId"), i.cacheSourceBuildId}, {QStringLiteral("durationMs"), static_cast<double>(i.durationMs)}, {QStringLiteral("error"), i.error.left(600)}, {QStringLiteral("details"), i.details}, {QStringLiteral("diagnostics"), i.diagnostics}};
}

DevelopmentBuildMatrixItem developmentBuildMatrixItemFromJson(const QJsonObject &o)
{
    DevelopmentBuildMatrixItem i;
    i.id = o.value(QStringLiteral("id")).toString().left(96);
    i.architecture = normalizedDevelopmentArchitecture(o.value(QStringLiteral("architecture")).toString()).left(32);
    i.backend = o.value(QStringLiteral("backend")).toString().left(80);
    i.profileId = o.value(QStringLiteral("profileId")).toString().left(96);
    i.toolchainId = o.value(QStringLiteral("toolchainId")).toString().left(96);
    i.sourceRevision = o.value(QStringLiteral("sourceRevision")).toString().left(120);
    i.state = o.value(QStringLiteral("state")).toString().left(32);
    i.reason = o.value(QStringLiteral("reason")).toString().left(500);
    i.buildId = o.value(QStringLiteral("buildId")).toString().left(96);
    i.artifactId = o.value(QStringLiteral("artifactId")).toString().left(128);
    i.artifactSha256 = o.value(QStringLiteral("artifactSha256")).toString().left(64);
    i.cacheHit = o.value(QStringLiteral("cacheHit")).toBool(false);
    i.cacheSourceBuildId = o.value(QStringLiteral("cacheSourceBuildId")).toString().left(96);
    i.durationMs = static_cast<qint64>(o.value(QStringLiteral("durationMs")).toDouble());
    i.error = o.value(QStringLiteral("error")).toString().left(600);
    i.details = o.value(QStringLiteral("details")).toObject();
    i.diagnostics = o.value(QStringLiteral("diagnostics")).toArray();
    return i;
}

QJsonObject developmentBuildMatrixToJson(const DevelopmentBuildMatrix &m)
{
    QJsonArray items;
    for (const auto &i : m.items)
        items.append(developmentBuildMatrixItemToJson(i));
    return QJsonObject{{QStringLiteral("schema"), m.schema}, {QStringLiteral("formatVersion"), m.formatVersion}, {QStringLiteral("id"), m.id}, {QStringLiteral("name"), m.name.left(200)}, {QStringLiteral("projectId"), m.projectId}, {QStringLiteral("sourceRevision"), m.sourceRevision}, {QStringLiteral("state"), m.state}, {QStringLiteral("ok"), m.state == QStringLiteral("completed") || m.state == QStringLiteral("completed_with_unavailable")}, {QStringLiteral("allowCache"), m.allowCache}, {QStringLiteral("maxConcurrency"), m.maxConcurrency}, {QStringLiteral("createdAt"), m.createdAt}, {QStringLiteral("updatedAt"), m.updatedAt}, {QStringLiteral("summary"), m.summary}, {QStringLiteral("items"), items}, {QStringLiteral("limitations"), arrayFromList({trMat("Planned items are capability preflight records; unsupported and unavailable combinations are never executed and never count as successful builds."), trMat("Matrix build reuse uses verified exact cache identity and revalidated artifact hashes; cached completions are labelled separately from newly executed builds."), trMat("Architecture-specific build success and static artifact inspection do not prove runtime behavior or cross-architecture semantic equivalence.")})}};
}

DevelopmentBuildMatrix developmentBuildMatrixFromJson(const QJsonObject &o)
{
    DevelopmentBuildMatrix m;
    m.schema = o.value(QStringLiteral("schema")).toString(m.schema).left(120);
    m.formatVersion = o.value(QStringLiteral("formatVersion")).toInt(1);
    m.id = o.value(QStringLiteral("id")).toString().left(96);
    m.name = o.value(QStringLiteral("name")).toString().left(200);
    m.projectId = o.value(QStringLiteral("projectId")).toString().left(96);
    m.sourceRevision = o.value(QStringLiteral("sourceRevision")).toString().left(120);
    m.state = o.value(QStringLiteral("state")).toString().left(40);
    m.allowCache = o.value(QStringLiteral("allowCache")).toBool(false);
    m.maxConcurrency = std::clamp(o.value(QStringLiteral("maxConcurrency")).toInt(1), 1, 4);
    m.createdAt = o.value(QStringLiteral("createdAt")).toString().left(64);
    m.updatedAt = o.value(QStringLiteral("updatedAt")).toString().left(64);
    m.summary = o.value(QStringLiteral("summary")).toObject();
    for (const QJsonValue &v : o.value(QStringLiteral("items")).toArray())
        m.items.append(developmentBuildMatrixItemFromJson(v.toObject()));
    return m;
}

QJsonObject developmentValidationMatrixItemToJson(const DevelopmentValidationMatrixItem &i)
{
    return QJsonObject{{QStringLiteral("id"), i.id}, {QStringLiteral("buildId"), i.buildId}, {QStringLiteral("architecture"), i.architecture}, {QStringLiteral("platformId"), i.platformId}, {QStringLiteral("validationProfileId"), i.validationProfileId}, {QStringLiteral("state"), i.state}, {QStringLiteral("validationState"), i.validationState}, {QStringLiteral("validationId"), i.validationId}, {QStringLiteral("reason"), i.reason.left(500)}, {QStringLiteral("error"), i.error.left(600)}, {QStringLiteral("durationMs"), static_cast<double>(i.durationMs)}, {QStringLiteral("details"), i.details}};
}

DevelopmentValidationMatrixItem developmentValidationMatrixItemFromJson(const QJsonObject &o)
{
    DevelopmentValidationMatrixItem i;
    i.id = o.value(QStringLiteral("id")).toString().left(96);
    i.buildId = o.value(QStringLiteral("buildId")).toString().left(96);
    i.architecture = normalizedDevelopmentArchitecture(o.value(QStringLiteral("architecture")).toString()).left(32);
    i.platformId = o.value(QStringLiteral("platformId")).toString().left(96);
    i.validationProfileId = o.value(QStringLiteral("validationProfileId")).toString().left(96);
    i.state = o.value(QStringLiteral("state")).toString().left(32);
    i.validationState = o.value(QStringLiteral("validationState")).toString().left(32);
    i.validationId = o.value(QStringLiteral("validationId")).toString().left(96);
    i.reason = o.value(QStringLiteral("reason")).toString().left(500);
    i.error = o.value(QStringLiteral("error")).toString().left(600);
    i.durationMs = static_cast<qint64>(o.value(QStringLiteral("durationMs")).toDouble());
    i.details = o.value(QStringLiteral("details")).toObject();
    return i;
}

QJsonObject developmentValidationMatrixToJson(const DevelopmentValidationMatrix &m)
{
    QJsonArray items;
    for (const auto &i : m.items)
        items.append(developmentValidationMatrixItemToJson(i));
    return QJsonObject{{QStringLiteral("schema"), m.schema}, {QStringLiteral("formatVersion"), m.formatVersion}, {QStringLiteral("id"), m.id}, {QStringLiteral("name"), m.name.left(200)}, {QStringLiteral("projectId"), m.projectId}, {QStringLiteral("buildMatrixId"), m.buildMatrixId}, {QStringLiteral("state"), m.state}, {QStringLiteral("ok"), m.state == QStringLiteral("completed") || m.state == QStringLiteral("completed_with_unavailable")}, {QStringLiteral("maxConcurrency"), m.maxConcurrency}, {QStringLiteral("createdAt"), m.createdAt}, {QStringLiteral("updatedAt"), m.updatedAt}, {QStringLiteral("summary"), m.summary}, {QStringLiteral("items"), items}, {QStringLiteral("limitations"), arrayFromList({trMat("Unsupported or unavailable architecture/platform combinations are recorded explicitly and are never classified as successful validations."), trMat("Isolated virtual observations are bounded software-emulation evidence, not physical hardware behavior, security absence or proof of general behavioral equivalence.")})}};
}

DevelopmentValidationMatrix developmentValidationMatrixFromJson(const QJsonObject &o)
{
    DevelopmentValidationMatrix m;
    m.schema = o.value(QStringLiteral("schema")).toString(m.schema).left(120);
    m.formatVersion = o.value(QStringLiteral("formatVersion")).toInt(1);
    m.id = o.value(QStringLiteral("id")).toString().left(96);
    m.name = o.value(QStringLiteral("name")).toString().left(200);
    m.projectId = o.value(QStringLiteral("projectId")).toString().left(96);
    m.buildMatrixId = o.value(QStringLiteral("buildMatrixId")).toString().left(96);
    m.state = o.value(QStringLiteral("state")).toString().left(40);
    m.maxConcurrency = std::clamp(o.value(QStringLiteral("maxConcurrency")).toInt(1), 1, 4);
    m.createdAt = o.value(QStringLiteral("createdAt")).toString().left(64);
    m.updatedAt = o.value(QStringLiteral("updatedAt")).toString().left(64);
    m.summary = o.value(QStringLiteral("summary")).toObject();
    for (const QJsonValue &v : o.value(QStringLiteral("items")).toArray())
        m.items.append(developmentValidationMatrixItemFromJson(v.toObject()));
    return m;
}

DevelopmentBuildMatrix planDevelopmentBuildMatrix(const QString &workspaceDir, const QString &name,
                                                  const QVector<QJsonObject> &requestedItems,
                                                  const QString &sourceRevision, int maxConcurrency, bool allowCache,
                                                  const CancellationToken &token, QString *error)
{
    DevelopmentBuildMatrix matrix;
    matrix.id = matrixIdNow(QStringLiteral("bmat"));
    matrix.name = name.trimmed().isEmpty() ? trMat("Build matrix") : name.trimmed().left(200);
    matrix.sourceRevision = sourceRevision.left(120);
    matrix.createdAt = nowIsoMat();
    matrix.updatedAt = matrix.createdAt;
    matrix.state = QStringLiteral("planned");
    matrix.allowCache = allowCache;
    matrix.maxConcurrency = std::clamp(maxConcurrency, 1, 4);
    if (name.size() > 200) {
        if (error)
            *error = trMat("Build matrix name exceeds the 200-character bound.");
        return matrix;
    }
    if (requestedItems.isEmpty() || requestedItems.size() > 64) {
        if (error)
            *error = trMat("Build matrix requires 1 to 64 explicitly selected items.");
        return matrix;
    }
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspaceDir, store, &ctx, true, false, CancellationToken{})) {
        if (error)
            *error = ctx.error.isEmpty() ? trMat("Cannot open development workspace.") : ctx.error;
        return matrix;
    }
    matrix.projectId = ctx.manifest.projectId;
    if (matrix.sourceRevision.isEmpty())
        matrix.sourceRevision = ctx.manifest.revisionLabel;
    int idx = 0;
    for (const QJsonObject &req : requestedItems) {
        token.throwIfCancelled();
        DevelopmentBuildMatrixItem item;
        item.id = req.value(QStringLiteral("id")).toString().trimmed().left(96);
        if (item.id.isEmpty())
            item.id = QStringLiteral("item-%1").arg(++idx);
        item.architecture = normalizedDevelopmentArchitecture(req.value(QStringLiteral("architecture")).toString()).left(32);
        item.backend = req.value(QStringLiteral("backend")).toString().trimmed().left(80);
        item.profileId = req.value(QStringLiteral("profileId")).toString().trimmed().left(96);
        item.sourceRevision = req.value(QStringLiteral("sourceRevision")).toString().trimmed().isEmpty()
                                  ? matrix.sourceRevision
                                  : req.value(QStringLiteral("sourceRevision")).toString().trimmed().left(120);
        item.state = QStringLiteral("planned");
        auto mark = [&](const QString &state, const QString &reason) {
            item.state = state;
            item.reason = reason.left(500);
        };
        if (item.profileId.isEmpty()) {
            mark(QStringLiteral("unsupported"), trMat("Matrix item does not select a registered build profile."));
            matrix.items.append(item);
            continue;
        }
        DevelopmentBuildProfileRecord prec;
        QString perr;
        if (!store.buildProfile(item.profileId, prec, &perr)) {
            mark(QStringLiteral("unavailable"), trMat("Build profile '%1' is not registered in this workspace store.").arg(item.profileId.left(80)));
            matrix.items.append(item);
            continue;
        }
        const DevelopmentBuildProfile profile = developmentBuildProfileFromJson(QJsonDocument::fromJson(prec.profileJson.toUtf8()).object(), &perr);
        if (!perr.isEmpty() || profile.projectId != ctx.manifest.projectId) {
            mark(QStringLiteral("unavailable"), perr.isEmpty() ? trMat("Build profile project does not match workspace project.") : perr);
            matrix.items.append(item);
            continue;
        }
        if (item.architecture.isEmpty())
            item.architecture = profile.architecture;
        if (item.backend.isEmpty())
            item.backend = profile.backend;
        item.toolchainId = profile.toolchainId;
        if (item.architecture != profile.architecture || item.backend != profile.backend) {
            mark(QStringLiteral("unsupported"), trMat("Matrix request architecture/backend does not match the selected build profile."));
            matrix.items.append(item);
            continue;
        }
        if (!isKnownDevelopmentArchitecture(item.architecture)) {
            mark(QStringLiteral("unsupported"), trMat("Unsupported architecture '%1'.").arg(item.architecture.left(32)));
            matrix.items.append(item);
            continue;
        }
        QString comboErr;
        if (!developmentBackendSupportsArchitecture(item.backend, item.architecture, &comboErr)) {
            mark(QStringLiteral("unsupported"), comboErr);
            matrix.items.append(item);
            continue;
        }
        DevelopmentToolchainRecord tc;
        if (!store.toolchain(profile.toolchainId, tc, &perr)) {
            mark(QStringLiteral("unavailable"), trMat("Registered toolchain '%1' was not found in this workspace store.").arg(profile.toolchainId.left(80)));
            matrix.items.append(item);
            continue;
        }
        const QJsonObject validation = validateDevelopmentToolchain(tc, profile.backend, &perr, token);
        item.details.insert(QStringLiteral("profileHash"), developmentBuildProfileHash(profile));
        item.details.insert(QStringLiteral("toolchainValidation"), validation);
        if (validation.value(QStringLiteral("status")).toString() != QStringLiteral("valid") ||
            !validation.value(QStringLiteral("backendReady")).toBool(false)) {
            QStringList issues;
            for (const QJsonValue &v : validation.value(QStringLiteral("issues")).toArray())
                issues.append(v.toString());
            mark(QStringLiteral("unavailable"), trMat("Trusted toolchain/backend not ready (status=%1): %2")
                                                    .arg(validation.value(QStringLiteral("status")).toString(),
                                                         issues.isEmpty() ? trMat("backend not ready") : issues.join(QStringLiteral("; ")).left(400)));
            matrix.items.append(item);
            continue;
        }
        if (!ctx.manifest.buildAuthorized || ctx.manifest.trustClass != QLatin1String(kTrustOwnerAuthored)) {
            mark(QStringLiteral("unavailable"), trMat("Workspace is not explicitly authorized for controlled build execution."));
            matrix.items.append(item);
            continue;
        }
        mark(QStringLiteral("ready"), trMat("Preflight passed: profile, architecture/backend compatibility and registered trusted toolchain validate."));
        matrix.items.append(item);
    }
    matrix.summary = summaryForBuildItems(matrix.items);
    matrix.state = aggregateBuildState(matrix.items);
    if (matrix.state == QStringLiteral("planned") && !std::any_of(matrix.items.cbegin(), matrix.items.cend(), [](const DevelopmentBuildMatrixItem &i) { return i.state == QStringLiteral("ready"); }))
        matrix.state = QStringLiteral("completed_with_unavailable");
    DevelopmentBuildMatrixRecord rec;
    rec.id = matrix.id;
    rec.projectId = matrix.projectId;
    rec.name = matrix.name;
    rec.state = matrix.state;
    rec.createdAt = matrix.createdAt;
    rec.updatedAt = matrix.updatedAt;
    rec.matrixJson = QString::fromUtf8(QJsonDocument(developmentBuildMatrixToJson(matrix)).toJson(QJsonDocument::Compact));
    QString serr;
    if (!store.upsertBuildMatrix(rec, &serr)) {
        if (error)
            *error = serr;
        store.close();
        return matrix;
    }
    store.close();
    if (error)
        error->clear();
    return matrix;
}

bool loadDevelopmentBuildMatrix(const DevelopmentStore &store, const QString &matrixId,
                                DevelopmentBuildMatrix &out, QString *error)
{
    DevelopmentBuildMatrixRecord rec;
    if (!store.buildMatrix(matrixId, rec, error))
        return false;
    out = developmentBuildMatrixFromJson(QJsonDocument::fromJson(rec.matrixJson.toUtf8()).object());
    return !out.id.isEmpty();
}

DevelopmentBuildMatrix runDevelopmentBuildMatrix(const QString &workspaceDir, const QString &matrixId, bool allowCache,
                                                 int maxConcurrency, const CancellationToken &token,
                                                 const std::function<void(const QString &, int)> &progress, QString *error)
{
    DevelopmentBuildMatrix matrix;
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspaceDir, store, &ctx, true, false, CancellationToken{})) {
        if (error)
            *error = ctx.error.isEmpty() ? trMat("Cannot open development workspace.") : ctx.error;
        return matrix;
    }
    DevelopmentBuildMatrixRecord rec;
    if (!store.buildMatrix(matrixId, rec, error) || !loadDevelopmentBuildMatrix(store, matrixId, matrix, error)) {
        store.close();
        return matrix;
    }
    if (matrix.projectId != ctx.manifest.projectId) {
        if (error)
            *error = trMat("Build matrix project does not match workspace project.");
        store.close();
        return matrix;
    }
    const int workers = std::clamp(maxConcurrency > 0 ? maxConcurrency : matrix.maxConcurrency, 1, 4);
    matrix.maxConcurrency = workers;
    matrix.allowCache = allowCache;
    const bool cacheAllowed = allowCache && matrix.allowCache;
    for (auto &item : matrix.items) {
        if (item.state != QStringLiteral("unavailable") && item.state != QStringLiteral("unsupported")) {
            item.state = QStringLiteral("planned");
            item.buildId.clear();
            item.artifactId.clear();
            item.artifactSha256.clear();
            item.cacheHit = false;
            item.cacheSourceBuildId.clear();
            item.durationMs = 0;
            item.diagnostics = QJsonArray{};
        }
        item.error.clear();
    }
    if (token.cancelled()) {
        for (auto &item : matrix.items) {
            if (item.state == QStringLiteral("planned"))
                item.state = QStringLiteral("cancelled");
        }
        matrix.state = QStringLiteral("cancelled");
    } else {
        QHash<QString, DevelopmentBuildProfile> profiles;
        for (const auto &item : matrix.items) {
            if (!profiles.contains(item.profileId)) {
                DevelopmentBuildProfileRecord pr;
                if (store.buildProfile(item.profileId, pr, nullptr))
                    profiles.insert(item.profileId, developmentBuildProfileFromJson(QJsonDocument::fromJson(pr.profileJson.toUtf8()).object()));
            }
        }
        // Safe cache reuse: exact cache key + current workspace source digest + revalidated artifact hash.
        if (cacheAllowed) {
            const QVector<DevelopmentBuildRecord> prior = store.listBuilds(500, nullptr);
            for (auto &item : matrix.items) {
                if (item.state != QStringLiteral("planned") || !profiles.contains(item.profileId))
                    continue;
                const DevelopmentBuildProfile &p = profiles[item.profileId];
                const QJsonObject cacheIdentity{{QStringLiteral("projectId"), ctx.manifest.projectId},
                                                {QStringLiteral("sourceDigest"), ctx.inspection.sourceDigest},
                                                {QStringLiteral("architecture"), item.architecture},
                                                {QStringLiteral("backend"), item.backend},
                                                {QStringLiteral("profileHash"), developmentBuildProfileHash(p)},
                                                {QStringLiteral("toolchainId"), item.toolchainId}};
                const QString cacheKey = labSha256Bytes(QJsonDocument(cacheIdentity).toJson(QJsonDocument::Compact));
                for (const DevelopmentBuildRecord &br : prior) {
                    if (br.state != QStringLiteral("completed"))
                        continue;
                    const QJsonObject m = QJsonDocument::fromJson(br.manifestJson.toUtf8()).object();
                    if (m.value(QStringLiteral("cacheKey")).toString() != cacheKey)
                        continue;
                    const QVector<DevelopmentBuildArtifactRecord> arts = store.buildArtifacts(br.id, nullptr);
                    const DevelopmentBuildArtifactRecord *app = nullptr;
                    for (const auto &a : arts) {
                        if (a.kind == QStringLiteral("uefi_application")) {
                            app = &a;
                            break;
                        }
                    }
                    if (!app || !labPathInside(ctx.workspaceRoot, app->path) || !QFileInfo::exists(app->path))
                        continue;
                    QString currentSha;
                    if (!labSha256File(app->path, 32 * 1024 * 1024, currentSha, nullptr) || currentSha.compare(app->sha256, Qt::CaseInsensitive) != 0)
                        continue;
                    item.state = QStringLiteral("completed");
                    item.cacheHit = true;
                    item.cacheSourceBuildId = br.id;
                    item.buildId = br.id;
                    item.artifactId = app->id;
                    item.artifactSha256 = app->sha256;
                    item.durationMs = 0;
                    item.reason = trMat("Reused verified cached build artifact with identical input identity; not an independent new execution.");
                    item.details.insert(QStringLiteral("cacheKey"), cacheKey);
                    break;
                }
            }
        }
        QVector<QString> profilesCacheKeys;
        Q_UNUSED(profilesCacheKeys)
        std::atomic<int> nextIndex{0};
        std::atomic<int> completedCount{0};
        const int runnable = static_cast<int>(std::count_if(matrix.items.cbegin(), matrix.items.cend(), [](const DevelopmentBuildMatrixItem &i) { return i.state == QStringLiteral("planned"); }));
        std::mutex lock;
        auto worker = [&]() {
            for (;;) {
                if (token.cancelled())
                    break;
                const int idx = nextIndex.fetch_add(1);
                if (idx >= matrix.items.size())
                    break;
                if (matrix.items[idx].state != QStringLiteral("planned"))
                    continue;
                {
                    std::lock_guard<std::mutex> g(lock);
                    matrix.items[idx].state = QStringLiteral("running");
                    matrix.items[idx].reason = trMat("Executing controlled build item.");
                    if (progress)
                        progress(trMat("Building %1 (%2/%3)").arg(matrix.items[idx].id.left(80), matrix.items[idx].architecture, matrix.items[idx].backend), runnable > 0 ? int((completedCount.load() * 90) / runnable) : 0);
                }
                DevelopmentBuildResult r = runDevelopmentBuild(workspaceDir, matrix.items[idx].profileId, token);
                std::lock_guard<std::mutex> g(lock);
                auto &it = matrix.items[idx];
                it.durationMs = r.durationMs;
                it.details.insert(QStringLiteral("buildState"), r.state);
                if (r.state == QStringLiteral("completed") && r.ok) {
                    it.state = QStringLiteral("completed");
                    it.buildId = r.buildId;
                    it.artifactSha256 = r.outputSha256;
                    it.error.clear();
                    it.reason = trMat("Controlled build completed and artifact registered.");
                    for (const auto &a : r.artifacts) {
                        if (a.kind == QStringLiteral("uefi_application")) {
                            it.artifactId = a.id;
                            it.artifactSha256 = a.sha256;
                            break;
                        }
                    }
                } else if (r.state == QStringLiteral("cancelled")) {
                    it.state = QStringLiteral("cancelled");
                    it.error = r.error.left(500);
                    it.reason = trMat("Build was cancelled; temporary resources cleaned.");
                } else if (r.state == QStringLiteral("timed_out")) {
                    it.state = QStringLiteral("timed_out");
                    it.error = r.error.left(500);
                    it.reason = trMat("Build timed out at the configured bound.");
                } else {
                    it.state = QStringLiteral("failed");
                    it.error = r.error.left(500);
                    it.reason = r.error.left(500);
                    if (r.buildId.size() > 0)
                        it.buildId = r.buildId;
                }
                QJsonArray diags;
                for (const auto &d : r.diagnostics.mid(0, 32))
                    diags.append(descriptorDiagnosticToJson(d));
                it.diagnostics = diags;
                ++completedCount;
                if (progress)
                    progress(trMat("Completed item %1: %2").arg(it.id.left(80), it.state), runnable > 0 ? int(10 + (completedCount.load() * 85) / runnable) : 100);
            }
        };
        std::vector<std::future<void>> futures;
        for (int w = 0; w < std::min(workers, std::max(1, runnable)); ++w)
            futures.push_back(std::async(std::launch::async, worker));
        for (auto &f : futures)
            f.get();
        for (auto &item : matrix.items) {
            if (item.state == QStringLiteral("planned") || item.state == QStringLiteral("running")) {
                item.state = token.cancelled() ? QStringLiteral("cancelled") : QStringLiteral("cancelled");
                item.reason = trMat("Matrix execution ended before this item could complete.");
            }
        }
        matrix.state = aggregateBuildState(matrix.items);
        matrix.summary = summaryForBuildItems(matrix.items);
        matrix.updatedAt = nowIsoMat();
        QJsonObject mo = developmentBuildMatrixToJson(matrix);
        rec.state = matrix.state;
        rec.updatedAt = matrix.updatedAt;
        rec.matrixJson = QString::fromUtf8(QJsonDocument(mo).toJson(QJsonDocument::Compact));
        QString serr;
        if (!store.upsertBuildMatrix(rec, &serr)) {
            if (error)
                *error = serr;
            store.close();
            return matrix;
        }
    }
    store.close();
    if (error)
        error->clear();
    if (progress)
        progress(trMat("Build matrix finished: %1").arg(matrix.state), 100);
    return matrix;
}

DevelopmentValidationMatrix planDevelopmentValidationMatrix(const QString &workspaceDir, const QString &name,
                                                            const QVector<QJsonObject> &requestedItems,
                                                            const QString &buildMatrixId, int maxConcurrency,
                                                            const CancellationToken &token, QString *error)
{
    DevelopmentValidationMatrix matrix;
    matrix.id = matrixIdNow(QStringLiteral("vmat"));
    matrix.name = name.trimmed().isEmpty() ? trMat("Validation matrix") : name.trimmed().left(200);
    matrix.buildMatrixId = buildMatrixId.left(96);
    matrix.maxConcurrency = std::clamp(maxConcurrency, 1, 4);
    matrix.createdAt = nowIsoMat();
    matrix.updatedAt = matrix.createdAt;
    matrix.state = QStringLiteral("planned");
    if (name.size() > 200 || requestedItems.isEmpty() || requestedItems.size() > 64) {
        if (error)
            *error = trMat("Validation matrix requires a bounded name and 1 to 64 explicitly selected items.");
        return matrix;
    }
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspaceDir, store, &ctx, true, false, CancellationToken{})) {
        if (error)
            *error = ctx.error.isEmpty() ? trMat("Cannot open development workspace.") : ctx.error;
        return matrix;
    }
    matrix.projectId = ctx.manifest.projectId;
    const QVector<DevelopmentVirtualPlatformCapability> platforms = developmentVirtualPlatforms(ctx.workspaceRoot, token);
    int idx = 0;
    for (const QJsonObject &req : requestedItems) {
        token.throwIfCancelled();
        DevelopmentValidationMatrixItem item;
        item.id = req.value(QStringLiteral("id")).toString().trimmed().left(96);
        if (item.id.isEmpty())
            item.id = QStringLiteral("vitem-%1").arg(++idx);
        item.buildId = req.value(QStringLiteral("buildId")).toString().trimmed().left(96);
        item.platformId = req.value(QStringLiteral("platformId")).toString().trimmed().left(96);
        item.validationProfileId = req.value(QStringLiteral("validationProfileId")).toString().trimmed().left(96);
        item.architecture = normalizedDevelopmentArchitecture(req.value(QStringLiteral("architecture")).toString()).left(32);
        item.state = QStringLiteral("planned");
        auto mark = [&](const QString &state, const QString &reason) {
            item.state = state;
            item.reason = reason.left(500);
        };
        DevelopmentBuildRecord br;
        if (item.buildId.isEmpty() || !store.build(item.buildId, br, nullptr)) {
            mark(QStringLiteral("unavailable"), trMat("Registered build '%1' was not found.").arg(item.buildId.left(80)));
            matrix.items.append(item);
            continue;
        }
        if (br.state != QStringLiteral("completed")) {
            mark(QStringLiteral("unavailable"), trMat("Build '%1' is not completed (state=%2).").arg(item.buildId.left(80), br.state.left(24)));
            matrix.items.append(item);
            continue;
        }
        const QJsonObject manifest = QJsonDocument::fromJson(br.manifestJson.toUtf8()).object();
        const QJsonObject profileObj = manifest.value(QStringLiteral("profile")).toObject();
        const QString buildArch = normalizedDevelopmentArchitecture(manifest.value(QStringLiteral("architecture")).toString().isEmpty()
                                                                        ? profileObj.value(QStringLiteral("architecture")).toString(QStringLiteral("X64"))
                                                                        : manifest.value(QStringLiteral("architecture")).toString());
        const QJsonObject analysis = manifest.value(QStringLiteral("artifactAnalysis")).toObject();
        if (item.architecture.isEmpty())
            item.architecture = buildArch;
        if (item.architecture != buildArch) {
            mark(QStringLiteral("unsupported"), trMat("Requested architecture does not match the produced build artifact architecture."));
            matrix.items.append(item);
            continue;
        }
        DevelopmentValidationProfile vp;
        QString verr;
        if (item.validationProfileId.isEmpty() || !loadDevelopmentValidationProfile(store, item.validationProfileId, vp, &verr)) {
            mark(QStringLiteral("unavailable"), verr.isEmpty() ? trMat("Validation profile was not found.") : verr);
            matrix.items.append(item);
            continue;
        }
        if (vp.projectId != ctx.manifest.projectId) {
            mark(QStringLiteral("unavailable"), trMat("Validation profile project does not match workspace project."));
            matrix.items.append(item);
            continue;
        }
        if (item.platformId.isEmpty())
            item.platformId = vp.platformId;
        if (!vp.platformId.isEmpty() && vp.platformId != item.platformId) {
            mark(QStringLiteral("unsupported"), trMat("Requested virtual platform '%1' does not match validation profile platform '%2'.").arg(item.platformId.left(80), vp.platformId.left(80)));
            matrix.items.append(item);
            continue;
        }
        if (vp.architecture != item.architecture) {
            mark(QStringLiteral("unsupported"), trMat("Validation profile architecture '%1' does not match build architecture '%2'.").arg(vp.architecture, item.architecture));
            matrix.items.append(item);
            continue;
        }
        const DevelopmentVirtualPlatformCapability *platform = findDevelopmentVirtualPlatform(platforms, item.platformId);
        if (!platform) {
            mark(QStringLiteral("unavailable"), trMat("Virtual platform '%1' is not registered.").arg(vp.platformId.left(80)));
            matrix.items.append(item);
            continue;
        }
        if (platform->architecture != item.architecture) {
            mark(QStringLiteral("unsupported"), trMat("Virtual platform architecture '%1' does not match build architecture '%2'.").arg(platform->architecture, item.architecture));
            matrix.items.append(item);
            continue;
        }
        if (!platform->runnable) {
            mark(QStringLiteral("unavailable"), trMat("Virtual platform unavailable: %1").arg(platform->missingPrerequisites.join(QStringLiteral("; ")).left(400)));
            matrix.items.append(item);
            continue;
        }
        if (platform->architecture != QStringLiteral("X64") || platform->id != QStringLiteral("x86_64_q35_ovmf")) {
            mark(QStringLiteral("unavailable"), trMat("Virtual platform '%1' is discovered but no verified runner integration is enabled for it in this build.").arg(platform->id.left(80)));
            matrix.items.append(item);
            continue;
        }
        const QString artArch = analysis.value(QStringLiteral("architectureKey")).toString().toLower();
        if (!artArch.isEmpty() && item.architecture == QStringLiteral("X64") && artArch != QStringLiteral("x64")) {
            mark(QStringLiteral("unsupported"), trMat("Artifact PE architecture '%1' is incompatible with selected platform architecture '%2'.").arg(artArch, item.architecture));
            matrix.items.append(item);
            continue;
        }
        if (!ctx.manifest.buildAuthorized || ctx.manifest.trustClass != QLatin1String(kTrustOwnerAuthored)) {
            mark(QStringLiteral("unavailable"), trMat("Workspace is not explicitly authorized for isolated validation."));
            matrix.items.append(item);
            continue;
        }
        item.details.insert(QStringLiteral("validationProfileHash"), developmentValidationProfileHash(vp));
        item.details.insert(QStringLiteral("platformId"), platform->id);
        mark(QStringLiteral("ready"), trMat("Preflight passed: completed build architecture, trusted platform/firmware and structured validation profile are compatible."));
        matrix.items.append(item);
    }
    matrix.summary = summaryForValidationItems(matrix.items);
    matrix.state = aggregateValidationState(matrix.items);
    if (matrix.state == QStringLiteral("planned") && !std::any_of(matrix.items.cbegin(), matrix.items.cend(), [](const DevelopmentValidationMatrixItem &i) { return i.state == QStringLiteral("ready"); }))
        matrix.state = QStringLiteral("completed_with_unavailable");
    DevelopmentValidationMatrixRecord rec;
    rec.id = matrix.id;
    rec.projectId = matrix.projectId;
    rec.buildMatrixId = matrix.buildMatrixId;
    rec.name = matrix.name;
    rec.state = matrix.state;
    rec.createdAt = matrix.createdAt;
    rec.updatedAt = matrix.updatedAt;
    rec.matrixJson = QString::fromUtf8(QJsonDocument(developmentValidationMatrixToJson(matrix)).toJson(QJsonDocument::Compact));
    QString serr;
    if (!store.upsertValidationMatrix(rec, &serr)) {
        if (error)
            *error = serr;
        store.close();
        return matrix;
    }
    store.close();
    if (error)
        error->clear();
    return matrix;
}

bool loadDevelopmentValidationMatrix(const DevelopmentStore &store, const QString &matrixId,
                                     DevelopmentValidationMatrix &out, QString *error)
{
    DevelopmentValidationMatrixRecord rec;
    if (!store.validationMatrix(matrixId, rec, error))
        return false;
    out = developmentValidationMatrixFromJson(QJsonDocument::fromJson(rec.matrixJson.toUtf8()).object());
    return !out.id.isEmpty();
}

DevelopmentValidationMatrix runDevelopmentValidationMatrix(const QString &workspaceDir, const QString &matrixId,
                                                           int maxConcurrency, const CancellationToken &token,
                                                           const std::function<void(const QString &, int)> &progress, QString *error)
{
    DevelopmentValidationMatrix matrix;
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    if (!openDevelopmentWorkspace(workspaceDir, store, &ctx, true, false, CancellationToken{})) {
        if (error)
            *error = ctx.error.isEmpty() ? trMat("Cannot open development workspace.") : ctx.error;
        return matrix;
    }
    DevelopmentValidationMatrixRecord rec;
    if (!store.validationMatrix(matrixId, rec, error) || !loadDevelopmentValidationMatrix(store, matrixId, matrix, error)) {
        store.close();
        return matrix;
    }
    if (matrix.projectId != ctx.manifest.projectId) {
        if (error)
            *error = trMat("Validation matrix project does not match workspace project.");
        store.close();
        return matrix;
    }
    const int workers = std::clamp(maxConcurrency > 0 ? maxConcurrency : matrix.maxConcurrency, 1, 4);
    matrix.maxConcurrency = workers;
    for (auto &item : matrix.items) {
        if (item.state != QStringLiteral("unavailable") && item.state != QStringLiteral("unsupported")) {
            item.state = QStringLiteral("planned");
            item.error.clear();
            item.validationState.clear();
            item.validationId.clear();
            item.durationMs = 0;
            item.details = QJsonObject{};
        }
    }
    if (token.cancelled()) {
        for (auto &item : matrix.items) {
            if (item.state == QStringLiteral("planned"))
                item.state = QStringLiteral("cancelled");
        }
        matrix.state = QStringLiteral("cancelled");
    } else {
        std::atomic<int> nextIndex{0};
        std::atomic<int> completedCount{0};
        const int runnable = static_cast<int>(std::count_if(matrix.items.cbegin(), matrix.items.cend(), [](const DevelopmentValidationMatrixItem &i) { return i.state == QStringLiteral("planned"); }));
        std::mutex lock;
        auto worker = [&]() {
            for (;;) {
                if (token.cancelled())
                    break;
                const int idx = nextIndex.fetch_add(1);
                if (idx >= matrix.items.size())
                    break;
                if (matrix.items[idx].state != QStringLiteral("planned"))
                    continue;
                {
                    std::lock_guard<std::mutex> g(lock);
                    matrix.items[idx].state = QStringLiteral("running");
                    matrix.items[idx].reason = trMat("Executing isolated virtual validation item.");
                    if (progress)
                        progress(trMat("Validating %1 (%2/%3)").arg(matrix.items[idx].id.left(80), matrix.items[idx].architecture, matrix.items[idx].platformId), runnable > 0 ? int((completedCount.load() * 90) / runnable) : 0);
                }
                DevelopmentValidationResult r = runDevelopmentValidation(workspaceDir, matrix.items[idx].buildId, matrix.items[idx].validationProfileId, token);
                std::lock_guard<std::mutex> g(lock);
                auto &it = matrix.items[idx];
                it.durationMs = r.durationMs;
                it.validationState = r.state;
                it.validationId = r.validationId;
                if (r.state == QStringLiteral("passed") && r.ok) {
                    it.state = QStringLiteral("completed");
                    it.error.clear();
                    it.reason = trMat("Isolated virtual validation completed with all declared assertions observed.");
                } else if (r.state == QStringLiteral("cancelled")) {
                    it.state = QStringLiteral("cancelled");
                    it.error = r.error.left(500);
                    it.reason = trMat("Validation was cancelled; temporary processes cleaned.");
                } else if (r.state == QStringLiteral("timed_out")) {
                    it.state = QStringLiteral("timed_out");
                    it.error = r.error.left(500);
                    it.reason = trMat("Validation timed out at the configured bound.");
                } else {
                    it.state = QStringLiteral("failed");
                    it.error = r.error.left(500);
                    it.reason = r.error.isEmpty() ? trMat("Validation did not satisfy all declared assertions.") : r.error.left(500);
                }
                if (!r.result.isEmpty()) {
                    it.details.insert(QStringLiteral("runtime"), r.result.value(QStringLiteral("runtime")).toObject());
                    it.details.insert(QStringLiteral("assertions"), r.result.value(QStringLiteral("assertions")).toArray());
                    it.details.insert(QStringLiteral("missingAssertions"), r.result.value(QStringLiteral("missingAssertions")).toArray());
                    it.details.insert(QStringLiteral("firmware"), r.result.value(QStringLiteral("firmware")).toObject());
                }
                ++completedCount;
                if (progress)
                    progress(trMat("Completed validation item %1: %2").arg(it.id.left(80), it.state), runnable > 0 ? int(10 + (completedCount.load() * 85) / runnable) : 100);
            }
        };
        std::vector<std::future<void>> futures;
        for (int w = 0; w < std::min(workers, std::max(1, runnable)); ++w)
            futures.push_back(std::async(std::launch::async, worker));
        for (auto &f : futures)
            f.get();
        for (auto &item : matrix.items) {
            if (item.state == QStringLiteral("planned") || item.state == QStringLiteral("running")) {
                item.state = QStringLiteral("cancelled");
                item.reason = trMat("Validation matrix execution ended before this item could complete.");
            }
        }
        matrix.state = aggregateValidationState(matrix.items);
        matrix.summary = summaryForValidationItems(matrix.items);
        matrix.updatedAt = nowIsoMat();
        rec.state = matrix.state;
        rec.updatedAt = matrix.updatedAt;
        rec.matrixJson = QString::fromUtf8(QJsonDocument(developmentValidationMatrixToJson(matrix)).toJson(QJsonDocument::Compact));
        QString serr;
        if (!store.upsertValidationMatrix(rec, &serr)) {
            if (error)
                *error = serr;
            store.close();
            return matrix;
        }
    }
    store.close();
    if (error)
        error->clear();
    if (progress)
        progress(trMat("Validation matrix finished: %1").arg(matrix.state), 100);
    return matrix;
}

QJsonObject compareDevelopmentBuildMatrix(const DevelopmentStore &store, const DevelopmentBuildMatrix &matrix, QString *error)
{
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.build-matrix-comparison.v1")},
                    {QStringLiteral("ok"), true},
                    {QStringLiteral("matrixId"), matrix.id},
                    {QStringLiteral("matrixState"), matrix.state},
                    {QStringLiteral("rows"), QJsonArray{}},
                    {QStringLiteral("limitations"), QJsonArray::fromStringList({trMat("Comparison reports recorded static artifact metadata, hashes, provenance and measured local durations only. Matching output or format does not prove semantic or instruction-level equivalence across architectures or backends.")})}};
    QJsonArray rows;
    QSet<QString> hashes;
    int completed = 0;
    for (const auto &item : matrix.items) {
        QJsonObject row{{QStringLiteral("itemId"), item.id}, {QStringLiteral("architecture"), item.architecture}, {QStringLiteral("backend"), item.backend}, {QStringLiteral("profileId"), item.profileId}, {QStringLiteral("state"), item.state}, {QStringLiteral("cacheHit"), item.cacheHit}, {QStringLiteral("buildId"), item.buildId}, {QStringLiteral("artifactId"), item.artifactId}, {QStringLiteral("artifactSha256"), item.artifactSha256}, {QStringLiteral("durationMs"), static_cast<double>(item.durationMs)}, {QStringLiteral("observedValidationExpectation"), trMat("Separately recorded by validation history; build matrix does not claim runtime validation.")}};
        DevelopmentBuildRecord br;
        if (!item.buildId.isEmpty() && store.build(item.buildId, br, nullptr)) {
            const QJsonObject m = QJsonDocument::fromJson(br.manifestJson.toUtf8()).object();
            const QJsonObject a = m.value(QStringLiteral("artifactAnalysis")).toObject();
            row.insert(QStringLiteral("artifactFormat"), a.value(QStringLiteral("formatKey")).toString());
            row.insert(QStringLiteral("executableArchitecture"), a.value(QStringLiteral("architectureKey")).toString());
            row.insert(QStringLiteral("subsystem"), a.value(QStringLiteral("subsystem")).toString());
            row.insert(QStringLiteral("sectionCount"), a.value(QStringLiteral("sectionCount")).toInt());
            row.insert(QStringLiteral("artifactSize"), a.value(QStringLiteral("artifactSize")).toDouble(0));
            QJsonArray sectionNames;
            for (const QJsonValue &sv : a.value(QStringLiteral("sections")).toArray())
                sectionNames.append(sv.toObject().value(QStringLiteral("name")).toString());
            row.insert(QStringLiteral("sections"), sectionNames);
            row.insert(QStringLiteral("sourceDigest"), m.value(QStringLiteral("sourceDigest")).toString());
            row.insert(QStringLiteral("profileHash"), m.value(QStringLiteral("profileHash")).toString());
            row.insert(QStringLiteral("backendIdentity"), m.value(QStringLiteral("backendIdentity")).toObject());
            row.insert(QStringLiteral("sourceToArtifact"), m.value(QStringLiteral("sourceToArtifact")).toObject());
            if (item.state == QStringLiteral("completed")) {
                ++completed;
                if (!item.artifactSha256.isEmpty())
                    hashes.insert(item.artifactSha256);
            }
        } else {
            row.insert(QStringLiteral("note"), item.reason);
        }
        rows.append(row);
    }
    out.insert(QStringLiteral("rows"), rows);
    out.insert(QStringLiteral("completedItems"), completed);
    out.insert(QStringLiteral("distinctCompletedArtifactHashes"), hashes.size());
    out.insert(QStringLiteral("identicalArtifactHashesAcrossCompletedItems"), completed > 1 && hashes.size() == 1);
    out.insert(QStringLiteral("conclusion"), completed == 0 ? trMat("No completed build artifacts are available for comparison.")
                                                            : trMat("%1 completed item(s) compared across static artifact metadata and provenance; %2 distinct completed artifact hash(es). Architectural/build differences remain explicit and no semantic equivalence is inferred.").arg(completed).arg(hashes.size()));
    if (error)
        error->clear();
    return out;
}

QJsonObject compareDevelopmentValidationMatrix(const DevelopmentStore &store, const DevelopmentValidationMatrix &matrix, QString *error)
{
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.validation-matrix-comparison.v1")},
                    {QStringLiteral("ok"), true},
                    {QStringLiteral("matrixId"), matrix.id},
                    {QStringLiteral("matrixState"), matrix.state},
                    {QStringLiteral("rows"), QJsonArray{}},
                    {QStringLiteral("limitations"), QJsonArray::fromStringList({trMat("Comparison reports bounded virtual-experiment observations, assertion outcomes and measured durations only. It does not establish physical-hardware behavior, security equivalence or general cross-architecture semantic equivalence.")})}};
    QJsonArray rows;
    int passed = 0, completed = 0;
    QSet<QString> observedSignatures;
    for (const auto &item : matrix.items) {
        QJsonObject row{{QStringLiteral("itemId"), item.id}, {QStringLiteral("architecture"), item.architecture}, {QStringLiteral("platformId"), item.platformId}, {QStringLiteral("buildId"), item.buildId}, {QStringLiteral("validationProfileId"), item.validationProfileId}, {QStringLiteral("state"), item.state}, {QStringLiteral("validationState"), item.validationState}, {QStringLiteral("validationId"), item.validationId}, {QStringLiteral("durationMs"), static_cast<double>(item.durationMs)}, {QStringLiteral("reason"), item.reason.left(400)}};
        DevelopmentValidationRecord vr;
        if (!item.validationId.isEmpty() && store.validation(item.validationId, vr, nullptr)) {
            const QJsonObject r = QJsonDocument::fromJson(vr.resultJson.toUtf8()).object();
            const QJsonObject runtime = r.value(QStringLiteral("runtime")).toObject();
            const QJsonArray markers = runtime.value(QStringLiteral("markersObserved")).toArray();
            row.insert(QStringLiteral("assertions"), r.value(QStringLiteral("assertions")).toArray());
            row.insert(QStringLiteral("missingAssertions"), r.value(QStringLiteral("missingAssertions")).toArray());
            row.insert(QStringLiteral("observedMarkers"), markers);
            row.insert(QStringLiteral("markerCount"), runtime.value(QStringLiteral("markerCount")).toInt());
            row.insert(QStringLiteral("firmware"), r.value(QStringLiteral("firmware")).toObject());
            row.insert(QStringLiteral("architectureResult"), r.value(QStringLiteral("architecture")).toString());
            row.insert(QStringLiteral("platformIdResult"), r.value(QStringLiteral("platformId")).toString());
            if (item.state == QStringLiteral("completed")) {
                ++completed;
                if (item.validationState == QStringLiteral("passed"))
                    ++passed;
            }
            QStringList sortedMarkers;
            for (const QJsonValue &m : markers)
                sortedMarkers.append(m.toString());
            sortedMarkers.sort();
            observedSignatures.insert(sortedMarkers.join(QLatin1Char('|')));
        } else {
            row.insert(QStringLiteral("note"), item.reason.left(400));
        }
        rows.append(row);
    }
    out.insert(QStringLiteral("rows"), rows);
    out.insert(QStringLiteral("completedItems"), completed);
    out.insert(QStringLiteral("passedItems"), passed);
    out.insert(QStringLiteral("distinctObservedMarkerSets"), observedSignatures.size());
    out.insert(QStringLiteral("conclusion"), completed == 0 ? trMat("No completed virtual validation results are available for comparison.")
                                                            : trMat("%1 completed virtual validation item(s), %2 passed declared assertions; observations are virtual software-emulation evidence only and do not prove cross-architecture behavioral equivalence.").arg(completed).arg(passed));
    if (error)
        error->clear();
    return out;
}

QString renderDevelopmentBuildMatrixMarkdown(const DevelopmentBuildMatrix &matrix)
{
    QString out = QStringLiteral("# FirmwareScope build matrix %1\n\n").arg(matrix.name);
    out += QStringLiteral("- ID: `%1`\n- Project: `%2`\n- State: `%3`\n- Source revision: `%4`\n- Max concurrency: %5\n- Cache reuse requested: %6\n- Summary: completed %7, cache hits %8, new executions %9, unavailable %10, unsupported %11\n\n")
               .arg(matrix.id, matrix.projectId, matrix.state, matrix.sourceRevision)
               .arg(matrix.maxConcurrency)
               .arg(matrix.allowCache ? QStringLiteral("yes") : QStringLiteral("no"))
               .arg(matrix.summary.value(QStringLiteral("completed")).toInt())
               .arg(matrix.summary.value(QStringLiteral("cacheHits")).toInt())
               .arg(matrix.summary.value(QStringLiteral("newExecutions")).toInt())
               .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unavailable")).toInt())
               .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unsupported")).toInt());
    out += QStringLiteral("| Item | Architecture | Backend | Profile | State | Cache | Build | Artifact SHA-256 |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for (const auto &i : matrix.items)
        out += QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 | %7 | %8 |\n").arg(i.id.left(40), i.architecture, i.backend, i.profileId.left(40), i.state, i.cacheHit ? QStringLiteral("hit") : QStringLiteral("new/na"), i.buildId.left(48), i.artifactSha256.left(16));
    out += QStringLiteral("\nLimitations: unsupported and unavailable combinations are never executed; cached completions are not independent executions; static build success does not prove runtime behavior or semantic equivalence.\n");
    return out;
}

QString renderDevelopmentValidationMatrixMarkdown(const DevelopmentValidationMatrix &matrix)
{
    QString out = QStringLiteral("# FirmwareScope validation matrix %1\n\n").arg(matrix.name);
    out += QStringLiteral("- ID: `%1`\n- Project: `%2`\n- State: `%3`\n- Build matrix: `%4`\n- Summary: passed %5, completed %6, unavailable %7, unsupported %8\n\n")
               .arg(matrix.id, matrix.projectId, matrix.state, matrix.buildMatrixId)
               .arg(matrix.summary.value(QStringLiteral("passed")).toInt())
               .arg(matrix.summary.value(QStringLiteral("completed")).toInt())
               .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unavailable")).toInt())
               .arg(matrix.summary.value(QStringLiteral("counts")).toObject().value(QStringLiteral("unsupported")).toInt());
    out += QStringLiteral("| Item | Architecture | Platform | Build | Validation Profile | State | Validation | Validation ID |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    for (const auto &i : matrix.items)
        out += QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 | %7 | %8 |\n").arg(i.id.left(40), i.architecture, i.platformId.left(32), i.buildId.left(40), i.validationProfileId.left(32), i.state, i.validationState, i.validationId.left(40));
    out += QStringLiteral("\nLimitations: virtual observations are bounded software-emulation evidence only, not physical hardware measurements or proof of behavioral equivalence. Unsupported combinations are never classified as successful validations.\n");
    return out;
}

QString renderDevelopmentMatrixComparisonMarkdown(const QJsonObject &comparison)
{
    QString out = QStringLiteral("# FirmwareScope matrix comparison\n\nSchema: `%1`\n\nConclusion: %2\n\n")
                      .arg(comparison.value(QStringLiteral("schema")).toString(), comparison.value(QStringLiteral("conclusion")).toString());
    const QJsonArray rows = comparison.value(QStringLiteral("rows")).toArray();
    out += QStringLiteral("| Item | Architecture | Backend/Platform | State | Artifact/Validation | Hash/Validation State | Duration ms |\n| --- | --- | --- | --- | --- | --- | --- |\n");
    for (const QJsonValue &rv : rows) {
        const QJsonObject r = rv.toObject();
        out += QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 | %7 |\n")
                   .arg(r.value(QStringLiteral("itemId")).toString().left(40), r.value(QStringLiteral("architecture")).toString(),
                        r.value(QStringLiteral("backend")).toString().isEmpty() ? r.value(QStringLiteral("platformId")).toString() : r.value(QStringLiteral("backend")).toString(),
                        r.value(QStringLiteral("state")).toString(), r.value(QStringLiteral("buildId")).toString().left(40),
                        r.value(QStringLiteral("artifactSha256")).toString().isEmpty() ? r.value(QStringLiteral("validationState")).toString() : r.value(QStringLiteral("artifactSha256")).toString().left(16))
                   .arg(r.value(QStringLiteral("durationMs")).toDouble());
    }
    for (const QJsonValue &l : comparison.value(QStringLiteral("limitations")).toArray())
        out += QStringLiteral("\n- %1").arg(l.toString());
    out += QLatin1Char('\n');
    return out;
}

} // namespace fs
