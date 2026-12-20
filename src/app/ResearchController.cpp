#include "app/AppController.h"

#include "ai/BinaryResearchContext.h"

#include "core/Hash.h"
#include "forensics/ResearchCaseIntegration.h"
#include "core/Version.h"
#include "formats/EmbeddedFirmware.h"
#include "reporting/Reporting.h"
#include "research/BinaryResearch.h"
#include "research/ComponentLineage.h"
#include "research/DependencyResearch.h"
#include "research/CorpusIndex.h"
#include "research/ExecutableSimilarity.h"
#include "research/FilesystemEvolution.h"
#include "research/FunctionCompare.h"
#include "research/ResearchDossier.h"
#include "research/ResearchGraph.h"
#include "research/ResearchQueries.h"
#include "research/SbomEvolution.h"
#include "research/SourceProvenance.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGuiApplication>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QWindow>

#include <algorithm>

namespace fs {
namespace {

QString trAppR(const char *text)
{
    return QCoreApplication::translate("AppController", text);
}

void attachDialog(QFileDialog &dialog)
{
    if (QWindow *active = QGuiApplication::focusWindow()) {
        dialog.setWindowModality(Qt::WindowModal);
        (void)dialog.winId();
        if (QWindow *dw = dialog.windowHandle())
            dw->setTransientParent(active);
    } else {
        dialog.setWindowModality(Qt::ApplicationModal);
    }
}

QString chooseResearchOpenFile(const QString &title, const QString &initial, const QString &filter)
{
    QFileDialog dialog(nullptr, title);
    dialog.setAcceptMode(QFileDialog::AcceptOpen);
    dialog.setFileMode(QFileDialog::ExistingFile);
    dialog.setNameFilter(filter);
    if (!initial.isEmpty()) {
        const QFileInfo fi(initial);
        if (fi.exists() && fi.isDir())
            dialog.setDirectory(initial);
        else if (!fi.absolutePath().isEmpty())
            dialog.setDirectory(fi.absolutePath());
    }
    attachDialog(dialog);
    if (dialog.exec() != QDialog::Accepted)
        return {};
    return dialog.selectedFiles().value(0);
}

QString chooseResearchSaveFile(const QString &title, const QString &initialName, const QString &filter)
{
    QFileDialog dialog(nullptr, title);
    dialog.setAcceptMode(QFileDialog::AcceptSave);
    dialog.setFileMode(QFileDialog::AnyFile);
    dialog.setNameFilter(filter);
    dialog.setOption(QFileDialog::DontConfirmOverwrite, false);
    if (!initialName.isEmpty())
        dialog.selectFile(initialName);
    attachDialog(dialog);
    if (dialog.exec() != QDialog::Accepted)
        return {};
    return dialog.selectedFiles().value(0);
}

QString chooseResearchDirectory(const QString &title, const QString &initial)
{
    QFileDialog dialog(nullptr, title);
    dialog.setFileMode(QFileDialog::Directory);
    dialog.setOption(QFileDialog::ShowDirsOnly, true);
    dialog.setAcceptMode(QFileDialog::AcceptOpen);
    if (!initial.isEmpty() && QFileInfo(initial).isDir())
        dialog.setDirectory(initial);
    attachDialog(dialog);
    if (dialog.exec() != QDialog::Accepted)
        return {};
    return dialog.selectedFiles().value(0);
}

QVariantList queryRows(const CorpusQueryResult &qr)
{
    QVariantList rows;
    for (const CorpusArtifactRecord &a : qr.artifacts) {
        QVariantMap r;
        r.insert(QStringLiteral("kind"), QStringLiteral("artifact"));
        r.insert(QStringLiteral("title"), a.path.isEmpty() ? a.name : a.path);
        r.insert(QStringLiteral("detail"), QStringLiteral("%1 · %2 · %3 bytes · firmware %4")
                                               .arg(a.kind, a.metadata.value(QStringLiteral("guid")).toString().isEmpty()
                                                                ? a.origin
                                                                : QStringLiteral("guid ") + a.metadata.value(QStringLiteral("guid")).toString().left(36))
                                               .arg(a.size)
                                               .arg(a.firmwareSha.left(12)));
        r.insert(QStringLiteral("subtitle"), a.provenance.left(240));
        r.insert(QStringLiteral("sha256"), a.sha256);
        r.insert(QStringLiteral("firmwareSha"), a.firmwareSha);
        r.insert(QStringLiteral("artifactKind"), a.kind);
        r.insert(QStringLiteral("path"), a.path);
        r.insert(QStringLiteral("occurrenceId"), static_cast<double>(a.occurrenceId));
        rows.append(r);
    }
    for (const CorpusComponentRecord &c : qr.components) {
        QVariantMap r;
        r.insert(QStringLiteral("kind"), QStringLiteral("component"));
        r.insert(QStringLiteral("title"), c.name.isEmpty() ? c.componentId : c.name);
        r.insert(QStringLiteral("detail"), QStringLiteral("%1 · %2 · version %3 (%4) · %5/%6 · firmware %7")
                                               .arg(c.layer, c.componentId, c.version.isEmpty() ? trAppR("unknown") : c.version, c.versionConfidence,
                                                    c.identificationState, c.confidence, c.firmwareSha.left(12)));
        r.insert(QStringLiteral("subtitle"), c.provenanceSummary.left(260));
        r.insert(QStringLiteral("componentId"), c.componentId);
        r.insert(QStringLiteral("layer"), c.layer);
        r.insert(QStringLiteral("version"), c.version);
        r.insert(QStringLiteral("identificationState"), c.identificationState);
        r.insert(QStringLiteral("firmwareSha"), c.firmwareSha);
        rows.append(r);
    }
    for (const CorpusSymbolRecord &s : qr.symbols) {
        QVariantMap r;
        r.insert(QStringLiteral("kind"), QStringLiteral("symbol"));
        r.insert(QStringLiteral("title"), s.name);
        r.insert(QStringLiteral("detail"), QStringLiteral("%1 · %2 · artifact %3 · firmware %4").arg(s.direction, s.kind, s.artifactSha.left(12), s.firmwareSha.left(12)));
        r.insert(QStringLiteral("subtitle"), s.sourcePath.left(260));
        r.insert(QStringLiteral("symbol"), s.name);
        r.insert(QStringLiteral("firmwareSha"), s.firmwareSha);
        rows.append(r);
    }
    for (const CorpusStringRecord &s : qr.strings) {
        QVariantMap r;
        r.insert(QStringLiteral("kind"), QStringLiteral("string"));
        r.insert(QStringLiteral("title"), s.value);
        r.insert(QStringLiteral("detail"), QStringLiteral("%1 · artifact %2 · firmware %3").arg(s.kind, s.artifactSha.left(12), s.firmwareSha.left(12)));
        r.insert(QStringLiteral("subtitle"), s.sourcePath.left(260));
        r.insert(QStringLiteral("firmwareSha"), s.firmwareSha);
        rows.append(r);
    }
    for (const CorpusFirmwareRecord &f : qr.firmwares) {
        QVariantMap r;
        r.insert(QStringLiteral("kind"), QStringLiteral("firmware"));
        r.insert(QStringLiteral("title"), f.label);
        r.insert(QStringLiteral("detail"), QStringLiteral("%1 · %2 · %3 · %4 bytes").arg(f.sha256.left(16), f.versionLabel, f.formatKey).arg(f.size));
        r.insert(QStringLiteral("subtitle"), f.provenance.left(240));
        r.insert(QStringLiteral("firmwareSha"), f.sha256);
        r.insert(QStringLiteral("sha256"), f.sha256);
        rows.append(r);
    }
    return rows;
}

QVariantMap similarityRows(const QVector<ExecutableSimilarityResult> &results)
{
    QVariantList rows;
    for (const ExecutableSimilarityResult &r : results) {
        QVariantMap m;
        m.insert(QStringLiteral("kind"), QStringLiteral("similarity"));
        m.insert(QStringLiteral("title"), QStringLiteral("%1 → %2").arg(r.oldPath.left(120), r.newPath.left(120)));
        m.insert(QStringLiteral("detail"), QStringLiteral("%1 · %2 → %3 · %4 evidence item(s)")
                                               .arg(r.levelLabel, r.oldFirmwareSha.left(12), r.newFirmwareSha.left(12))
                                               .arg(r.evidenceDetails.size()));
        m.insert(QStringLiteral("subtitle"), r.evidence.mid(0, 3).join(QStringLiteral(" | ")).left(320));
        m.insert(QStringLiteral("level"), r.levelKey);
        m.insert(QStringLiteral("levelLabel"), r.levelLabel);
        m.insert(QStringLiteral("oldFirmwareSha"), r.oldFirmwareSha);
        m.insert(QStringLiteral("newFirmwareSha"), r.newFirmwareSha);
        m.insert(QStringLiteral("oldPath"), r.oldPath);
        m.insert(QStringLiteral("newPath"), r.newPath);
        m.insert(QStringLiteral("oldSha256"), r.oldSha256);
        m.insert(QStringLiteral("newSha256"), r.newSha256);
        m.insert(QStringLiteral("evidence"), r.evidence);
        m.insert(QStringLiteral("limitation"), r.limitation);
        rows.append(m);
    }
    return QVariantMap{{QStringLiteral("rows"), rows}};
}

QVariantMap lineagePayload(const ComponentLineageResult &result)
{
    QVariantMap info = componentLineageToJson(result).toVariantMap();
    QVariantList componentRows;
    for (const LineageComponentHistory &h : result.components) {
        QVariantMap m;
        m.insert(QStringLiteral("kind"), QStringLiteral("lineage_component"));
        m.insert(QStringLiteral("title"), h.name.isEmpty() ? h.componentId : h.name);
        m.insert(QStringLiteral("detail"), QStringLiteral("%1 · %2 · %3/%4 · %5 observation(s)")
                                               .arg(h.componentId, h.state, h.confidence, h.layer)
                                               .arg(h.appearances.size()));
        m.insert(QStringLiteral("subtitle"), h.evidence.mid(0, 3).join(QStringLiteral(" | ")).left(340));
        m.insert(QStringLiteral("componentId"), h.componentId);
        m.insert(QStringLiteral("state"), h.state);
        m.insert(QStringLiteral("confidence"), h.confidence);
        m.insert(QStringLiteral("limitation"), h.limitation);
        componentRows.append(m);
    }
    QVariantList timelineRows;
    for (const FirmwareTimelineEntry &t : result.timeline) {
        QVariantMap m;
        m.insert(QStringLiteral("kind"), QStringLiteral("timeline"));
        m.insert(QStringLiteral("title"), QStringLiteral("%1 · %2").arg(t.order).arg(t.label));
        m.insert(QStringLiteral("detail"), QStringLiteral("%1 · version %2 · release %3 · basis %4").arg(t.sha256.left(16), t.versionLabel, t.releaseDate, t.chronologyBasis));
        m.insert(QStringLiteral("subtitle"), QStringLiteral("parent %1 · %2 component(s) · %3 artifact(s)").arg(t.parentSha.isEmpty() ? trAppR("none") : t.parentSha.left(16)).arg(t.componentCount).arg(t.artifactCount));
        m.insert(QStringLiteral("firmwareSha"), t.sha256);
        timelineRows.append(m);
    }
    return QVariantMap{{QStringLiteral("info"), info}, {QStringLiteral("components"), componentRows}, {QStringLiteral("timeline"), timelineRows}};
}

QVariantMap sbomRows(const SbomEvolutionResult &result)
{
    QVariantList rows;
    for (const SbomComponentDelta &d : result.components) {
        if (d.change == QStringLiteral("unchanged"))
            continue;
        QVariantMap m;
        m.insert(QStringLiteral("kind"), QStringLiteral("sbom_component"));
        m.insert(QStringLiteral("title"), QStringLiteral("%1 · %2").arg(d.componentId, d.change));
        m.insert(QStringLiteral("detail"), QStringLiteral("version %1 → %2 · state %3 → %4 · confidence %5 → %6")
                                               .arg(d.oldVersion.isEmpty() ? trAppR("unknown") : d.oldVersion, d.newVersion.isEmpty() ? trAppR("unknown") : d.newVersion,
                                                    d.oldIdentificationState, d.newIdentificationState, d.oldConfidence, d.newConfidence));
        m.insert(QStringLiteral("subtitle"), d.details.mid(0, 2).join(QStringLiteral(" | ")).left(320));
        rows.append(m);
    }
    for (const SbomPackageDelta &d : result.packages) {
        if (d.change == QStringLiteral("unchanged"))
            continue;
        QVariantMap m;
        m.insert(QStringLiteral("kind"), QStringLiteral("sbom_package"));
        m.insert(QStringLiteral("title"), QStringLiteral("%1 %2 · %3").arg(d.manager, d.name, d.change));
        m.insert(QStringLiteral("detail"), QStringLiteral("version %1 → %2 · declared depends %3 → %4")
                                               .arg(d.oldVersion.isEmpty() ? trAppR("none") : d.oldVersion, d.newVersion.isEmpty() ? trAppR("none") : d.newVersion,
                                                    d.oldDepends.isEmpty() ? trAppR("none") : d.oldDepends.left(120),
                                                    d.newDepends.isEmpty() ? trAppR("none") : d.newDepends.left(120)));
        m.insert(QStringLiteral("subtitle"), d.details.mid(0, 2).join(QStringLiteral(" | ")).left(320));
        rows.append(m);
    }
    return QVariantMap{{QStringLiteral("rows"), rows}};
}

QVariantMap fsRows(const FilesystemEvolutionResult &result)
{
    QVariantList rows;
    for (const FsEntryChange &c : result.entries) {
        if (c.change == QStringLiteral("unchanged"))
            continue;
        QVariantMap m;
        m.insert(QStringLiteral("kind"), QStringLiteral("fs_") + c.category);
        m.insert(QStringLiteral("title"), c.change + QStringLiteral(" · ") + (c.newPath.isEmpty() ? c.oldPath : c.newPath));
        QString detail = c.category;
        if (!c.oldPath.isEmpty() && !c.newPath.isEmpty() && c.oldPath != c.newPath)
            detail += QStringLiteral(" · from ") + c.oldPath;
        if (c.executableClassification.isEmpty() == false)
            detail += QStringLiteral(" · exec ") + c.executableClassification;
        if (!c.libraryChanges.isEmpty())
            detail += QStringLiteral(" · libs ") + c.libraryChanges.join(QStringLiteral(",")).left(120);
        if (c.modeChanged)
            detail += QStringLiteral(" · mode %1→%2").arg(c.oldMode, c.newMode);
        if (c.ownershipChanged)
            detail += QStringLiteral(" · owner changed");
        if (c.linkTargetChanged)
            detail += QStringLiteral(" · symlink target %1→%2").arg(c.oldLinkTarget.left(40), c.newLinkTarget.left(40));
        if (c.hardlinkRelationshipChanged)
            detail += QStringLiteral(" · hardlink relationship changed");
        m.insert(QStringLiteral("detail"), detail);
        m.insert(QStringLiteral("subtitle"), c.evidence.mid(0, 2).join(QStringLiteral(" | ")).left(320));
        m.insert(QStringLiteral("textDiff"), c.textDiff.mid(0, 16).join(QStringLiteral("\n")).left(1200));
        rows.append(m);
    }
    return QVariantMap{{QStringLiteral("rows"), rows}};
}

QString evidenceRefFirmwareId(const QString &sha)
{
    return QStringLiteral("firmware:") + sha.left(16);
}

} // namespace

void AppController::setResearchState(const QString &state, const QString &task, const QString &message, const QString &error)
{
    researchInfo_.insert(QStringLiteral("state"), state);
    researchInfo_.insert(QStringLiteral("task"), task);
    researchInfo_.insert(QStringLiteral("message"), message.left(600));
    researchInfo_.insert(QStringLiteral("error"), error.left(600));
    if (state == QStringLiteral("running"))
        setStatusText(message.left(240));
    emit researchChanged();
}

void AppController::refreshResearchDossierFirmwareRows()
{
    QSet<QString> selected;
    for (const QVariant &v : researchDossierFirmwares_) {
        const QVariantMap m = v.toMap();
        if (m.value(QStringLiteral("selected")).toBool())
            selected.insert(m.value(QStringLiteral("sha256")).toString());
    }
    QVariantList rows;
    for (const QVariant &v : researchFirmwares_) {
        const QVariantMap f = v.toMap();
        const QString sha = f.value(QStringLiteral("sha256")).toString();
        QVariantMap row;
        row.insert(QStringLiteral("sha256"), sha);
        row.insert(QStringLiteral("label"), f.value(QStringLiteral("label")).toString());
        row.insert(QStringLiteral("versionLabel"), f.value(QStringLiteral("versionLabel")).toString());
        row.insert(QStringLiteral("formatKey"), f.value(QStringLiteral("formatKey")).toString());
        row.insert(QStringLiteral("manufacturer"), f.value(QStringLiteral("manufacturer")).toString());
        row.insert(QStringLiteral("size"), f.value(QStringLiteral("size")));
        row.insert(QStringLiteral("selected"), selected.contains(sha));
        rows.append(row);
    }
    researchDossierFirmwares_ = rows;
    researchDossierInfo_.insert(QStringLiteral("selectedCount"), 0);
    int count = 0;
    for (const QVariant &v : researchDossierFirmwares_)
        if (v.toMap().value(QStringLiteral("selected")).toBool())
            ++count;
    researchDossierInfo_.insert(QStringLiteral("selectedCount"), count);
}

bool AppController::refreshResearchCorpusState(bool resetDossier)
{
    if (researchCorpusDir_.isEmpty())
        return false;
    CorpusIndex idx;
    QString err;
    if (!idx.open(researchCorpusDir_, &err)) {
        researchFirmwares_.clear();
        researchDossierFirmwares_.clear();
        setResearchState(QStringLiteral("failed"), QStringLiteral("corpus"), trAppR("Cannot open corpus: %1").arg(err.left(240)), err);
        return false;
    }
    const QJsonObject summary = corpusSummaryToJson(idx.summary());
    researchInfo_.insert(QStringLiteral("summary"), summary.toVariantMap());
    researchInfo_.insert(QStringLiteral("rootPath"), idx.rootPath());
    researchInfo_.insert(QStringLiteral("schemaVersion"), idx.schemaVersion());
    researchInfo_.insert(QStringLiteral("firmwareCount"), summary.value(QStringLiteral("firmwareCount")).toInt());
    researchInfo_.insert(QStringLiteral("uniqueArtifactCount"), summary.value(QStringLiteral("uniqueArtifactCount")).toInt());
    researchInfo_.insert(QStringLiteral("sharedArtifactCount"), summary.value(QStringLiteral("sharedArtifactCount")).toInt());
    researchInfo_.insert(QStringLiteral("componentCount"), summary.value(QStringLiteral("componentCount")).toInt());
    researchInfo_.insert(QStringLiteral("packageCount"), summary.value(QStringLiteral("packageCount")).toInt());
    researchInfo_.insert(QStringLiteral("symbolCount"), summary.value(QStringLiteral("symbolCount")).toInt());
    researchInfo_.insert(QStringLiteral("databaseSizeBytes"), summary.value(QStringLiteral("databaseSizeBytes")).toDouble());
    QVariantList firmwareRows;
    for (const CorpusFirmwareRecord &f : idx.firmwares()) {
        QVariantMap m = corpusFirmwareToJson(f).toVariantMap();
        m.insert(QStringLiteral("title"), f.label);
        m.insert(QStringLiteral("detail"), QStringLiteral("%1 · %2 · %3 · %4 artifact(s)")
                                               .arg(f.sha256.left(16), f.versionLabel.isEmpty() ? trAppR("unversioned") : f.versionLabel, f.formatKey)
                                               .arg(f.artifactCount));
        m.insert(QStringLiteral("subtitle"), QStringLiteral("%1 %2 %3 · %4")
                                                 .arg(f.manufacturer, f.deviceFamily, f.deviceModel, f.provenance)
                                                 .left(300));
        firmwareRows.append(m);
    }
    researchFirmwares_ = firmwareRows;
    if (resetDossier) {
        researchDossierFirmwares_.clear();
        researchDossierNotes_.clear();
        researchDossierFindings_.clear();
        researchDossierQuestions_.clear();
        researchDossierInspection_ = {};
        researchDossierInfo_.insert(QStringLiteral("state"), QStringLiteral("idle"));
        researchDossierInfo_.insert(QStringLiteral("message"), QString());
        researchDossierInfo_.insert(QStringLiteral("error"), QString());
        emit researchDossierChanged();
    }
    refreshResearchDossierFirmwareRows();
    emit researchChanged();
    return true;
}

void AppController::researchCreateCorpusDialog()
{
    const QString dir = chooseResearchDirectory(trAppR("Create FirmwareScope research corpus directory"), researchCorpusDir_);
    if (!dir.isEmpty())
        (void)researchCreateCorpusAtPath(dir);
}

bool AppController::researchCreateCorpusAtPath(const QString &directory)
{
    cancelJobsByTag(QStringLiteral("research"));
    CorpusIndex idx;
    QString err;
    if (!idx.createNew(directory, &err)) {
        setResearchState(QStringLiteral("failed"), QStringLiteral("create"), trAppR("Cannot create corpus: %1").arg(err.left(240)), err);
        showMessage(QStringLiteral("error"), trAppR("Cannot create corpus: %1").arg(err));
        return false;
    }
    const bool changed = researchCorpusDir_ != idx.rootPath();
    researchCorpusDir_ = idx.rootPath();
    saveSetting(QStringLiteral("workspace/lastCorpus"), researchCorpusDir_);
    refreshLastWorkspaceInfo();
    emit onboardingChanged();
    if (changed) {
        researchQueryRows_.clear();
        researchQueryMeta_.clear();
        researchSimilarityInfo_.clear();
        researchSimilarityRows_.clear();
        researchLineageInfo_.clear();
        researchLineageRows_.clear();
        researchTimelineRows_.clear();
        researchFsDiffInfo_.clear();
        researchFsDiffRows_.clear();
        researchSbomDiffInfo_.clear();
        researchSbomDiffRows_.clear();
        researchProvenanceInfo_.clear();
        researchProvenanceRows_.clear();
        researchAdvancedInfo_.clear();
        researchAdvancedJson_.clear();
        researchGraphInfo_.clear();
        researchGraphView_.clear();
        researchGraphNodes_.clear();
        researchGraphFocus_.clear();
        researchGraphSelected_.clear();
        researchGraphSelection_.clear();
        researchBinaryInfo_.clear();
        researchBinaryRows_.clear();
        researchFunctionCompareInfo_.clear();
        researchFunctionRows_.clear();
        researchDependencyInfo_.clear();
        researchDependencyRows_.clear();
        researchDependencyImpactInfo_.clear();
        researchDependencyGraph_.clear();
        researchFunctionOldPath_.clear();
        researchFunctionNewPath_.clear();
        emit researchQueryChanged();
        emit researchAnalysisChanged();
        emit researchGraphChanged();
        emit researchGraphSelectionChanged();
    }
    refreshResearchCorpusState(true);
    setResearchState(QStringLiteral("done"), QStringLiteral("create"), trAppR("Created research corpus at %1.").arg(researchCorpusDir_));
    recordTimeline(QStringLiteral("research"), trAppR("Created research corpus"), researchCorpusDir_.left(240));
    showMessage(QStringLiteral("info"), trAppR("Created research corpus at %1 (schema v%2).").arg(researchCorpusDir_).arg(idx.schemaVersion()));
    return true;
}

void AppController::researchOpenCorpusDialog()
{
    const QString dir = chooseResearchDirectory(trAppR("Open FirmwareScope research corpus directory"), researchCorpusDir_);
    if (!dir.isEmpty())
        (void)researchOpenCorpusAtPath(dir);
}

bool AppController::researchOpenCorpusAtPath(const QString &directory)
{
    cancelJobsByTag(QStringLiteral("research"));
    CorpusIndex idx;
    QString err;
    if (!idx.open(directory, &err)) {
        setResearchState(QStringLiteral("failed"), QStringLiteral("open"), trAppR("Cannot open corpus: %1").arg(err.left(240)), err);
        showMessage(QStringLiteral("error"), trAppR("Cannot open research corpus: %1").arg(err));
        return false;
    }
    const bool changed = researchCorpusDir_ != idx.rootPath();
    researchCorpusDir_ = idx.rootPath();
    if (changed) {
        researchQueryRows_.clear();
        researchQueryMeta_.clear();
        researchSimilarityInfo_.clear();
        researchSimilarityRows_.clear();
        researchLineageInfo_.clear();
        researchLineageRows_.clear();
        researchTimelineRows_.clear();
        researchFsDiffInfo_.clear();
        researchFsDiffRows_.clear();
        researchSbomDiffInfo_.clear();
        researchSbomDiffRows_.clear();
        researchProvenanceInfo_.clear();
        researchProvenanceRows_.clear();
        researchAdvancedInfo_.clear();
        researchAdvancedJson_.clear();
        researchGraphInfo_.clear();
        researchGraphView_.clear();
        researchGraphNodes_.clear();
        researchGraphFocus_.clear();
        researchGraphSelected_.clear();
        researchGraphSelection_.clear();
        researchBinaryInfo_.clear();
        researchBinaryRows_.clear();
        researchFunctionCompareInfo_.clear();
        researchFunctionRows_.clear();
        researchDependencyInfo_.clear();
        researchDependencyRows_.clear();
        researchDependencyImpactInfo_.clear();
        researchDependencyGraph_.clear();
        researchFunctionOldPath_.clear();
        researchFunctionNewPath_.clear();
        emit researchQueryChanged();
        emit researchAnalysisChanged();
        emit researchGraphChanged();
        emit researchGraphSelectionChanged();
    }
    refreshResearchCorpusState(changed);
    const int count = researchInfo_.value(QStringLiteral("firmwareCount")).toInt();
    setResearchState(QStringLiteral("done"), QStringLiteral("open"), trAppR("Opened research corpus %1 (%2 firmware image(s)).").arg(researchCorpusDir_).arg(count));
    recordTimeline(QStringLiteral("research"), trAppR("Opened research corpus"), trAppR("%1 firmware image(s)").arg(count));
    showMessage(QStringLiteral("info"), trAppR("Opened research corpus (%1 indexed firmware image(s), schema v%2).").arg(count).arg(idx.schemaVersion()));
    return true;
}

void AppController::researchRefreshCorpus()
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open or create a research corpus first."));
        return;
    }
    if (refreshResearchCorpusState(false)) {
        setResearchState(QStringLiteral("done"), QStringLiteral("refresh"), trAppR("Refreshed corpus index summary."));
        showMessage(QStringLiteral("info"), trAppR("Corpus summary refreshed: %1 firmware image(s).").arg(researchInfo_.value(QStringLiteral("firmwareCount")).toInt()));
    }
}

void AppController::researchAddFirmwareDialog(const QString &manufacturer, const QString &family, const QString &model,
                                              const QString &versionLabel, const QString &releaseDate, const QString &provenance)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open or create a research corpus before adding firmware."));
        return;
    }
    const QString path = chooseResearchOpenFile(trAppR("Add authorized local firmware to research corpus"), QString(),
                                                trAppR("Firmware and binary images (*.bin *.rom *.cap *.fd *.img *.cpio *.gz *.xz *.zst *.efi *.iso);;All files (*)"));
    if (path.isEmpty())
        return;
    researchAddFirmwareToPath(path, manufacturer, family, model, versionLabel, releaseDate, provenance);
}

void AppController::researchAddFirmwareToPath(const QString &path, const QString &manufacturer, const QString &family,
                                              const QString &model, const QString &versionLabel, const QString &releaseDate,
                                              const QString &provenance)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open or create a research corpus before adding firmware."));
        return;
    }
    if (path.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("No firmware path was selected."));
        return;
    }
    struct AddResult {
        CorpusFirmwareRecord record;
        bool inserted = false;
        QString error;
    };
    auto result = std::make_shared<AddResult>();
    const QString corpusDir = researchCorpusDir_;
    CorpusAddOptions opts;
    opts.manufacturer = manufacturer;
    opts.deviceFamily = family;
    opts.deviceModel = model;
    opts.versionLabel = versionLabel;
    opts.releaseDate = releaseDate;
    opts.provenance = provenance;
    opts.label = QFileInfo(path).fileName().left(300);
    setResearchState(QStringLiteral("running"), QStringLiteral("add-firmware"), trAppR("Indexing firmware %1 into the corpus (metadata and hashes only)…").arg(QFileInfo(path).fileName()));
    startJob(trAppR("Index firmware into research corpus: %1").arg(QFileInfo(path).fileName()), QStringLiteral("research"), [result, corpusDir, path, opts](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trAppR("Opening corpus database…"));
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 report(10, trAppR("Hashing and indexing firmware (embedded/UEFI artifacts, components, symbols, analyses)…"));
                 if (!idx.addFirmware(path, opts, &result->record, &result->inserted, &err, token, [&](uint64_t done, uint64_t total) {
                         const int pct = total ? 10 + static_cast<int>(85.0 * static_cast<double>(done) / static_cast<double>(total)) : 50;
                         report(std::clamp(pct, 10, 95), trAppR("Indexing firmware metadata and content-addressed artifacts…"));
                     })) {
                     result->error = err;
                     return;
                 }
                 if (result->record.truncated)
                     report(99, trAppR("Indexing complete with explicit partial/truncation limitations."));
                 report(100, trAppR("Firmware indexed")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     setResearchState(QStringLiteral("failed"), QStringLiteral("add-firmware"), trAppR("Firmware indexing failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Firmware indexing failed: %1").arg(result->error));
                     return;
                 }
                 refreshResearchCorpusState(false);
                 const QString msg = trAppR("%1 firmware %2 (%3 artifacts, %4 components, status %5)")
                                         .arg(result->inserted ? trAppR("Indexed") : trAppR("Updated"), result->record.sha256.left(16))
                                         .arg(result->record.artifactCount)
                                         .arg(result->record.componentCount)
                                         .arg(result->record.importStatus);
                 setResearchState(QStringLiteral("done"), QStringLiteral("add-firmware"), msg);
                 recordTimeline(QStringLiteral("research"), trAppR("Indexed firmware into corpus"), msg.left(240));
                 showMessage(result->record.truncated ? QStringLiteral("warning") : QStringLiteral("info"), msg); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Corpus indexing cancelled.") : error;
                 setResearchState(QStringLiteral("failed"), QStringLiteral("add-firmware"), msg, msg);
                 showMessage(QStringLiteral("warning"), msg); });
}

void AppController::researchRemoveFirmware(const QString &sha256)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus first."));
        return;
    }
    CorpusIndex idx;
    QString err;
    if (!idx.open(researchCorpusDir_, &err)) {
        setResearchState(QStringLiteral("failed"), QStringLiteral("remove"), err, err);
        showMessage(QStringLiteral("error"), err);
        return;
    }
    const QString clean = sha256.trimmed().toLower();
    if (!idx.removeFirmware(clean, &err)) {
        setResearchState(QStringLiteral("failed"), QStringLiteral("remove"), err, err);
        showMessage(QStringLiteral("error"), trAppR("Cannot remove corpus entry: %1").arg(err));
        return;
    }
    refreshResearchCorpusState(false);
    const QString msg = trAppR("Removed corpus index entry %1; the original firmware source file was not modified or deleted.").arg(clean.left(16));
    setResearchState(QStringLiteral("done"), QStringLiteral("remove"), msg);
    recordTimeline(QStringLiteral("research"), trAppR("Removed corpus index entry"), clean.left(64));
    showMessage(QStringLiteral("info"), msg);
}

void AppController::researchVerifyFirmware(const QString &sha256)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus first."));
        return;
    }
    CorpusIndex idx;
    QString err;
    if (!idx.open(researchCorpusDir_, &err)) {
        setResearchState(QStringLiteral("failed"), QStringLiteral("verify"), err, err);
        showMessage(QStringLiteral("error"), err);
        return;
    }
    const CorpusVerifyResult v = idx.verifyFirmware(sha256, CancellationToken{});
    researchInfo_.insert(QStringLiteral("lastVerification"), corpusVerifyToJson(v).toVariantMap());
    emit researchChanged();
    showMessage(v.ok ? QStringLiteral("info") : QStringLiteral("warning"),
                v.ok ? trAppR("Firmware source verified: %1").arg(v.detail)
                     : trAppR("Firmware source verification (%1): %2").arg(v.status, v.detail));
}

void AppController::researchRunQuery(const QString &mode, const QString &text, const QString &artifactType,
                                     const QString &firmwareSha, bool unresolvedOnly)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open or create a research corpus before searching."));
        return;
    }
    struct QueryResult {
        QVariantList rows;
        QVariantMap meta;
        QString error;
    };
    auto result = std::make_shared<QueryResult>();
    const QString corpusDir = researchCorpusDir_;
    setResearchState(QStringLiteral("running"), QStringLiteral("query"), trAppR("Running bounded corpus query…"));
    startJob(trAppR("Research corpus query"), QStringLiteral("research"), [result, corpusDir, mode, text, artifactType, firmwareSha, unresolvedOnly](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trAppR("Querying indexed corpus metadata…"));
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 CorpusQuery q;
                 q.mode = mode.trimmed().toLower();
                 q.text = text;
                 q.artifactType = artifactType;
                 q.firmwareSha = firmwareSha.trimmed().toLower();
                 q.unresolvedOnly = unresolvedOnly;
                 q.limit = 400;
                 const CorpusQueryResult qr = idx.query(q, &err, token);
                 if (!qr.ok) {
                     result->error = qr.error.isEmpty() ? err : qr.error;
                     return;
                 }
                 result->rows = queryRows(qr);
                 result->meta = QVariantMap{{QStringLiteral("mode"), qr.mode},
                                            {QStringLiteral("total"), qr.total},
                                            {QStringLiteral("limit"), qr.limit},
                                            {QStringLiteral("offset"), qr.offset},
                                            {QStringLiteral("hasMore"), qr.hasMore},
                                            {QStringLiteral("rowCount"), static_cast<int>(result->rows.size())},
                                            {QStringLiteral("text"), text.left(160)},
                                            {QStringLiteral("artifactType"), artifactType.left(80)},
                                            {QStringLiteral("firmwareSha"), firmwareSha.left(64)}};
                 report(100, trAppR("Query complete")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     setResearchState(QStringLiteral("failed"), QStringLiteral("query"), trAppR("Query failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Corpus query failed: %1").arg(result->error));
                     return;
                 }
                 researchQueryRows_ = result->rows;
                 researchQueryMeta_ = result->meta;
                 emit researchQueryChanged();
                 const QString msg = trAppR("Query returned %1 row(s) of %2 total (%3 mode)." )
                                         .arg(result->rows.size()).arg(result->meta.value(QStringLiteral("total")).toInt()).arg(result->meta.value(QStringLiteral("mode")).toString());
                 setResearchState(QStringLiteral("done"), QStringLiteral("query"), msg); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Corpus query cancelled.") : error;
                 setResearchState(QStringLiteral("failed"), QStringLiteral("query"), msg, msg); });
}

void AppController::researchRunSimilarity(bool pairs, const QString &targetSha)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before similarity analysis."));
        return;
    }
    if (!pairs && targetSha.trimmed().size() != 64) {
        showMessage(QStringLiteral("warning"), trAppR("Select a target executable artifact SHA-256 or run all pairs."));
        return;
    }
    struct SimResult {
        QVariantMap info;
        QVariantList rows;
        QString error;
    };
    auto result = std::make_shared<SimResult>();
    const QString corpusDir = researchCorpusDir_;
    setResearchState(QStringLiteral("running"), QStringLiteral("similarity"), trAppR("Running bounded executables similarity over corpus metadata…"));
    startJob(trAppR("Cross-firmware executable similarity"), QStringLiteral("research"), [result, corpusDir, pairs, targetSha](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trAppR("Selecting bounded executable candidates…"));
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 ExecutableSimilarityOptions opts;
                 opts.maxResults = 200;
                 QVector<ExecutableSimilarityResult> results;
                 if (pairs)
                     results = findSimilarExecutablePairs(idx, opts, &err, token);
                 else
                     results = findSimilarExecutables(idx, targetSha.trimmed().toLower(), opts, &err, token);
                 if (!err.isEmpty()) {
                     result->error = err;
                     return;
                 }
                 QJsonObject reportJson = executableSimilarityReportToJson(results, QStringLiteral("firmwarescope.executable-similarity.v1"));
                 if (!pairs)
                     reportJson.insert(QStringLiteral("targetSha256"), targetSha.trimmed().toLower());
                 result->info = reportJson.toVariantMap();
                 result->rows = similarityRows(results).value(QStringLiteral("rows")).toList();
                 result->info.insert(QStringLiteral("summary"), trAppR("%1 evidence-backed similarity result(s) across indexed executables.").arg(results.size()));
                 report(100, trAppR("Similarity analysis complete")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     setResearchState(QStringLiteral("failed"), QStringLiteral("similarity"), trAppR("Similarity analysis failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Similarity analysis failed: %1").arg(result->error));
                     return;
                 }
                 researchSimilarityInfo_ = result->info;
                 researchSimilarityRows_ = result->rows;
                 emit researchAnalysisChanged();
                 const QString msg = trAppR("Executable similarity produced %1 result(s); levels are static evidence classes, not behavioral equivalence.").arg(result->rows.size());
                 setResearchState(QStringLiteral("done"), QStringLiteral("similarity"), msg); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Similarity analysis cancelled.") : error;
                 setResearchState(QStringLiteral("failed"), QStringLiteral("similarity"), msg, msg); });
}

void AppController::researchRunLineage()
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before lineage analysis."));
        return;
    }
    struct LineageResult {
        QVariantMap info;
        QVariantList components;
        QVariantList timeline;
        QString error;
    };
    auto result = std::make_shared<LineageResult>();
    const QString corpusDir = researchCorpusDir_;
    setResearchState(QStringLiteral("running"), QStringLiteral("lineage"), trAppR("Building component lineage and observed revision timeline…"));
    startJob(trAppR("Component lineage and firmware timeline"), QStringLiteral("research"), [result, corpusDir](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trAppR("Analyzing observed component appearances and content evidence…"));
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 const ComponentLineageResult lineage = analyzeComponentLineage(idx, LineageOptions{}, token);
                 if (!lineage.ok) {
                     result->error = lineage.error;
                     return;
                 }
                 const QVariantMap payload = lineagePayload(lineage);
                 result->info = payload.value(QStringLiteral("info")).toMap();
                 result->components = payload.value(QStringLiteral("components")).toList();
                 result->timeline = payload.value(QStringLiteral("timeline")).toList();
                 report(100, trAppR("Lineage analysis complete")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     setResearchState(QStringLiteral("failed"), QStringLiteral("lineage"), trAppR("Lineage analysis failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Lineage analysis failed: %1").arg(result->error));
                     return;
                 }
                 researchLineageInfo_ = result->info;
                 researchLineageRows_ = result->components;
                 researchTimelineRows_ = result->timeline;
                 emit researchAnalysisChanged();
                 const QString msg = trAppR("Timeline: %1 firmware image(s) (%2); %3 component histories; %4 explicit and %5 heuristic content relation(s).")
                                         .arg(result->timeline.size()).arg(researchLineageInfo_.value(QStringLiteral("timelineBasis")).toString())
                                         .arg(result->components.size())
                                         .arg(researchLineageInfo_.value(QStringLiteral("explicitRelations")).toInt())
                                         .arg(researchLineageInfo_.value(QStringLiteral("heuristicRelations")).toInt());
                 setResearchState(QStringLiteral("done"), QStringLiteral("lineage"), msg); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Lineage analysis cancelled.") : error;
                 setResearchState(QStringLiteral("failed"), QStringLiteral("lineage"), msg, msg); });
}

void AppController::researchRunFilesystemDiff(const QString &oldSha256, const QString &newSha256)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before filesystem comparison."));
        return;
    }
    if (oldSha256.trimmed().isEmpty() || newSha256.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Select two indexed firmware images for filesystem comparison."));
        return;
    }
    struct FsResult {
        QVariantMap info;
        QVariantList rows;
        QString error;
    };
    auto result = std::make_shared<FsResult>();
    const QString corpusDir = researchCorpusDir_;
    setResearchState(QStringLiteral("running"), QStringLiteral("filesystem"), trAppR("Comparing embedded filesystem trees in background…"));
    startJob(trAppR("Embedded filesystem evolution comparison"), QStringLiteral("research"), [result, corpusDir, oldSha256, newSha256](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 const auto oldRec = idx.firmware(oldSha256.trimmed().toLower(), &err);
                 const auto newRec = idx.firmware(newSha256.trimmed().toLower(), &err);
                 if (!oldRec || !newRec) {
                     result->error = trAppR("Both selected firmware images must be indexed in the corpus.");
                     return;
                 }
                 report(10, trAppR("Parsing old embedded filesystem tree…"));
                 std::shared_ptr<FileByteSource> oldSrc;
                 std::shared_ptr<FileByteSource> newSrc;
                 try {
                     oldSrc = FileByteSource::open(oldRec->sourcePath);
                     newSrc = FileByteSource::open(newRec->sourcePath);
                 } catch (const std::exception &e) {
                     result->error = trAppR("Cannot open firmware source read-only: %1").arg(QString::fromUtf8(e.what()));
                     return;
                 }
                 EmbeddedProbeOptions eopts;
                 eopts.limits.maxNodes = 30000;
                 eopts.limits.maxFiles = 15000;
                 const EmbeddedImageResult oldImage = analyzeEmbeddedImage(oldSrc, eopts, token);
                 if (!oldImage.ok) {
                     result->error = trAppR("Old firmware embedded parse failed: %1").arg(oldImage.error);
                     return;
                 }
                 report(35, trAppR("Parsing new embedded filesystem tree…"));
                 const EmbeddedImageResult newImage = analyzeEmbeddedImage(newSrc, eopts, token);
                 if (!newImage.ok) {
                     result->error = trAppR("New firmware embedded parse failed: %1").arg(newImage.error);
                     return;
                 }
                 report(55, trAppR("Analyzing embedded Linux metadata/packages…"));
                 const EmbeddedAnalysisResult oldAnalysis = analyzeEmbeddedLinux(oldImage, eopts.limits, token);
                 const EmbeddedAnalysisResult newAnalysis = analyzeEmbeddedLinux(newImage, eopts.limits, token);
                 report(75, trAppR("Comparing paths, content hashes, permissions, links and packages…"));
                 const FilesystemEvolutionResult cmp = compareEmbeddedFilesystems(oldImage, newImage, FilesystemEvolutionOptions{}, token, &oldAnalysis, &newAnalysis);
                 if (!cmp.ok) {
                     result->error = cmp.error;
                     return;
                 }
                 result->info = filesystemEvolutionToJson(cmp).toVariantMap();
                 result->rows = fsRows(cmp).value(QStringLiteral("rows")).toList();
                 report(100, trAppR("Filesystem comparison complete")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     setResearchState(QStringLiteral("failed"), QStringLiteral("filesystem"), trAppR("Filesystem comparison failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Filesystem comparison failed: %1").arg(result->error));
                     return;
                 }
                 researchFsDiffInfo_ = result->info;
                 researchFsDiffRows_ = result->rows;
                 emit researchAnalysisChanged();
                 const QString msg = researchFsDiffInfo_.value(QStringLiteral("summary")).toString();
                 setResearchState(QStringLiteral("done"), QStringLiteral("filesystem"), msg); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Filesystem comparison cancelled.") : error;
                 setResearchState(QStringLiteral("failed"), QStringLiteral("filesystem"), msg, msg); });
}

void AppController::researchRunSbomDiff(const QString &oldSha256, const QString &newSha256)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before SBOM comparison."));
        return;
    }
    if (oldSha256.trimmed().isEmpty() || newSha256.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Select two indexed firmware images for SBOM evolution."));
        return;
    }
    struct SbomPayload {
        QVariantMap info;
        QVariantList rows;
        QString error;
    };
    auto result = std::make_shared<SbomPayload>();
    const QString corpusDir = researchCorpusDir_;
    setResearchState(QStringLiteral("running"), QStringLiteral("sbom"), trAppR("Comparing component and package SBOM metadata across firmware revisions…"));
    startJob(trAppR("SBOM evolution comparison"), QStringLiteral("research"), [result, corpusDir, oldSha256, newSha256](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trAppR("Loading observed component and package records…"));
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 const SbomEvolutionResult diff = compareCorpusSbomEvolution(idx, oldSha256, newSha256, SbomEvolutionOptions{}, token, &err);
                 if (!diff.ok) {
                     result->error = diff.error.isEmpty() ? err : diff.error;
                     return;
                 }
                 result->info = sbomEvolutionToJson(diff).toVariantMap();
                 result->rows = sbomRows(diff).value(QStringLiteral("rows")).toList();
                 report(100, trAppR("SBOM comparison complete")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     setResearchState(QStringLiteral("failed"), QStringLiteral("sbom"), trAppR("SBOM comparison failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("SBOM comparison failed: %1").arg(result->error));
                     return;
                 }
                 researchSbomDiffInfo_ = result->info;
                 researchSbomDiffRows_ = result->rows;
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("done"), QStringLiteral("sbom"), researchSbomDiffInfo_.value(QStringLiteral("summary")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("SBOM comparison cancelled.") : error;
                 setResearchState(QStringLiteral("failed"), QStringLiteral("sbom"), msg, msg); });
}

void AppController::researchRunProvenanceDialog()
{
    const QString path = chooseResearchOpenFile(trAppR("Select authorized local source reference metadata"),
                                                QString(), trAppR("Source reference metadata (*.json);;All files (*)"));
    if (!path.isEmpty())
        researchRunProvenance(path);
}

void AppController::researchRunProvenance(const QString &referencesPath)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before matching source references."));
        return;
    }
    if (referencesPath.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Select a local authorized source reference JSON file."));
        return;
    }
    struct ProvPayload {
        QVariantMap info;
        QVariantList rows;
        QString error;
    };
    auto result = std::make_shared<ProvPayload>();
    const QString corpusDir = researchCorpusDir_;
    setResearchState(QStringLiteral("running"), QStringLiteral("provenance"), trAppR("Matching local authorized source references against corpus evidence…"));
    startJob(trAppR("Source-to-binary evidence matching"), QStringLiteral("research"), [result, corpusDir, referencesPath](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trAppR("Loading local source reference metadata…"));
                 QString err;
                 const SourceReferenceDatabase refs = loadSourceReferencesFile(referencesPath, &err);
                 if (!refs.ok) {
                     result->error = refs.error.isEmpty() ? err : refs.error;
                     return;
                 }
                 CorpusIndex idx;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 report(35, trAppR("Matching component/artifact evidence conservatively…"));
                 const SourceProvenanceResult match = matchSourceReferences(idx, refs, SourceMatchOptions{}, token);
                 if (!match.ok) {
                     result->error = match.error;
                     return;
                 }
                 const QJsonObject json = sourceProvenanceResultToJson(match);
                 result->info = json.toVariantMap();
                 QVariantList rows;
                 for (const SourceEvidenceMatch &m : match.matches) {
                     QVariantMap r;
                     r.insert(QStringLiteral("kind"), QStringLiteral("provenance"));
                     r.insert(QStringLiteral("title"), QStringLiteral("%1 · %2").arg(m.associationLabel, m.referenceProject.isEmpty() ? m.componentName : m.referenceProject));
                     r.insert(QStringLiteral("detail"), QStringLiteral("ref %1 · firmware %2 · artifact %3 · %4")
                                                           .arg(m.referenceId.left(40), m.firmwareSha.left(12), m.artifactSha.left(12), m.artifactPath.left(120)));
                     r.insert(QStringLiteral("subtitle"), (m.evidence.mid(0, 2).join(QStringLiteral(" | ")) + QStringLiteral(" | ") + m.limitation).left(360));
                     r.insert(QStringLiteral("associationKey"), m.associationKey);
                     r.insert(QStringLiteral("firmwareSha"), m.firmwareSha);
                     rows.append(r);
                 }
                 result->info.insert(QStringLiteral("summary"), match.summary);
                 result->rows = rows;
                 report(100, trAppR("Source evidence matching complete")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     setResearchState(QStringLiteral("failed"), QStringLiteral("provenance"), trAppR("Source matching failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Source matching failed: %1").arg(result->error));
                     return;
                 }
                 researchProvenanceInfo_ = result->info;
                 researchProvenanceRows_ = result->rows;
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("done"), QStringLiteral("provenance"), researchProvenanceInfo_.value(QStringLiteral("summary")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Source matching cancelled.") : error;
                 setResearchState(QStringLiteral("failed"), QStringLiteral("provenance"), msg, msg); });
}

void AppController::researchRunAdvancedQuery(const QString &kind, const QString &value)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before running advanced queries."));
        return;
    }
    struct AdvPayload {
        QVariantMap info;
        QString json;
        QString error;
    };
    auto result = std::make_shared<AdvPayload>();
    const QString corpusDir = researchCorpusDir_;
    setResearchState(QStringLiteral("running"), QStringLiteral("advanced"), trAppR("Executing structured research query '%1'…").arg(kind.left(60)));
    startJob(trAppR("Advanced research query"), QStringLiteral("research"), [result, corpusDir, kind, value](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 report(25, trAppR("Executing structured corpus research query…"));
                 const ResearchQueryResponse response = executeResearchQuery(idx, ResearchQueryRequest{kind, value}, token);
                 if (!response.ok) {
                     result->error = response.error;
                     return;
                 }
                 const QJsonObject wrapper = researchQueryResponseToJson(response);
                 result->info = wrapper.toVariantMap();
                 result->json = QString::fromUtf8(QJsonDocument(wrapper).toJson(QJsonDocument::Indented));
                 report(100, trAppR("Advanced query complete")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     setResearchState(QStringLiteral("failed"), QStringLiteral("advanced"), trAppR("Advanced query failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Advanced query failed: %1").arg(result->error));
                     return;
                 }
                 researchAdvancedInfo_ = result->info;
                 researchAdvancedJson_ = result->json;
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("done"), QStringLiteral("advanced"), researchAdvancedInfo_.value(QStringLiteral("summary")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Advanced query cancelled.") : error;
                 setResearchState(QStringLiteral("failed"), QStringLiteral("advanced"), msg, msg); });
}

QVariantMap AppController::researchGraphViewFromInfo(const QVariantMap &info, const QVariantMap &selectedNode) const
{
    QVariantMap view;
    const QVariantList nodes = info.value(QStringLiteral("nodes")).toList();
    const QVariantList edges = info.value(QStringLiteral("edges")).toList();
    static const QStringList typeOrder = {
        QStringLiteral("firmware"),
        QStringLiteral("firmware_revision"),
        QStringLiteral("device_model"),
        QStringLiteral("filesystem"),
        QStringLiteral("container"),
        QStringLiteral("executable"),
        QStringLiteral("function"),
        QStringLiteral("component"),
        QStringLiteral("certificate"),
        QStringLiteral("acpi_object"),
        QStringLiteral("source_reference"),
        QStringLiteral("analysis_artifact"),
        QStringLiteral("finding"),
        QStringLiteral("artifact"),
    };
    QHash<QString, int> colByType;
    for (int i = 0; i < typeOrder.size(); ++i)
        colByType.insert(typeOrder[i], i);
    QHash<int, int> rowByCol;
    const int maxViewNodes = 320;
    QSet<QString> included;
    QVariantList viewNodes;
    for (int i = 0; i < nodes.size() && viewNodes.size() < maxViewNodes; ++i) {
        const QVariantMap n = nodes.at(i).toMap();
        const QString type = n.value(QStringLiteral("type")).toString();
        const int col = colByType.value(type, 12);
        const int row = rowByCol.value(col, 0);
        rowByCol.insert(col, row + 1);
        QVariantMap vn;
        vn.insert(QStringLiteral("id"), n.value(QStringLiteral("id")));
        vn.insert(QStringLiteral("kind"), type);
        vn.insert(QStringLiteral("label"), n.value(QStringLiteral("label")).toString().left(120));
        const QString shaBrief = !n.value(QStringLiteral("artifactSha")).toString().isEmpty()
                                     ? n.value(QStringLiteral("artifactSha")).toString().left(12)
                                     : n.value(QStringLiteral("firmwareSha")).toString().left(12);
        vn.insert(QStringLiteral("subtitle"), (type + QLatin1Char(' ') + shaBrief).left(80));
        vn.insert(QStringLiteral("confidence"), n.value(QStringLiteral("evidenceClass")).toString());
        vn.insert(QStringLiteral("confirmed"), n.value(QStringLiteral("evidenceClass")).toString() == QStringLiteral("authoritative_structural"));
        vn.insert(QStringLiteral("x"), static_cast<double>(col) * 286.0);
        vn.insert(QStringLiteral("y"), static_cast<double>(row) * 92.0);
        vn.insert(QStringLiteral("w"), 252.0);
        vn.insert(QStringLiteral("h"), 68.0);
        viewNodes.append(vn);
        included.insert(n.value(QStringLiteral("id")).toString());
    }
    QVariantList viewEdges;
    for (const QVariant &ev : edges) {
        const QVariantMap e = ev.toMap();
        if (!included.contains(e.value(QStringLiteral("source")).toString()) || !included.contains(e.value(QStringLiteral("target")).toString()))
            continue;
        QVariantMap ve;
        ve.insert(QStringLiteral("from"), e.value(QStringLiteral("source")));
        ve.insert(QStringLiteral("to"), e.value(QStringLiteral("target")));
        ve.insert(QStringLiteral("kind"), e.value(QStringLiteral("type")));
        ve.insert(QStringLiteral("confirmed"), e.value(QStringLiteral("authoritative")).toBool());
        ve.insert(QStringLiteral("confidence"), e.value(QStringLiteral("evidenceClass")).toString());
        viewEdges.append(ve);
    }
    view.insert(QStringLiteral("nodes"), viewNodes);
    view.insert(QStringLiteral("edges"), viewEdges);
    view.insert(QStringLiteral("nodeCount"), static_cast<int>(viewNodes.size()));
    view.insert(QStringLiteral("edgeCount"), static_cast<int>(viewEdges.size()));
    view.insert(QStringLiteral("truncated"), info.value(QStringLiteral("truncated")).toBool() || nodes.size() > viewNodes.size());
    Q_UNUSED(selectedNode);
    return view;
}

void AppController::applyResearchGraphJson(const QJsonObject &json, const QString &focus)
{
    researchGraphInfo_ = json.toVariantMap();
    researchGraphFocus_ = focus;
    QVariantList nodeRows;
    for (const QVariant &v : researchGraphInfo_.value(QStringLiteral("nodes")).toList()) {
        const QVariantMap n = v.toMap();
        QVariantMap row;
        row.insert(QStringLiteral("kind"), n.value(QStringLiteral("type")));
        row.insert(QStringLiteral("title"), n.value(QStringLiteral("label")));
        row.insert(QStringLiteral("detail"), QStringLiteral("%1 · %2 · %3")
                                                 .arg(n.value(QStringLiteral("type")).toString(), n.value(QStringLiteral("id")).toString(),
                                                      n.value(QStringLiteral("evidenceClass")).toString()));
        row.insert(QStringLiteral("subtitle"), n.value(QStringLiteral("provenance")).toString().left(320));
        row.insert(QStringLiteral("id"), n.value(QStringLiteral("id")));
        row.insert(QStringLiteral("firmwareSha"), n.value(QStringLiteral("firmwareSha")));
        nodeRows.append(row);
    }
    researchGraphNodes_ = nodeRows;
    researchGraphSelected_.clear();
    researchGraphSelection_.clear();
    researchGraphView_ = researchGraphViewFromInfo(researchGraphInfo_);
    emit researchGraphChanged();
    emit researchGraphSelectionChanged();
}

void AppController::researchLoadGraph(const QString &focusNode, int depth, const QString &nodeType, const QString &text,
                                      const QString &edgeType, bool onlyAuthoritative, int limit)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before loading the knowledge graph."));
        return;
    }
    struct GraphPayload {
        QJsonObject json;
        QString focus;
        QString error;
    };
    auto result = std::make_shared<GraphPayload>();
    const QString corpusDir = researchCorpusDir_;
    result->focus = focusNode.trimmed();
    setResearchState(QStringLiteral("running"), QStringLiteral("graph"), trAppR("Building bounded corpus knowledge graph neighborhood…"));
    startJob(trAppR("Corpus research knowledge graph"), QStringLiteral("research"), [result, corpusDir, focusNode, depth, nodeType, text, edgeType, onlyAuthoritative, limit](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trAppR("Indexing corpus graph nodes and typed relationships…"));
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 ResearchGraphOptions options;
                 options.maxNodes = 900;
                 options.maxEdges = 2200;
                 options.maxExecutablesPerFirmware = 40;
                 options.maxFilesPerFirmware = 40;
                 options.maxComponentsPerFirmware = 60;
                 if (!focusNode.trimmed().isEmpty()) {
                     options.focusNodeId = focusNode.trimmed();
                     options.focusDepth = std::clamp(depth, 0, 3);
                 }
                 ResearchGraphInputs inputs;
                 inputs.corpus = &idx;
                 ResearchGraphResult graph = buildResearchKnowledgeGraph(inputs, options, token);
                 if (!graph.ok) {
                     result->error = graph.error;
                     return;
                 }
                 if (!nodeType.trimmed().isEmpty() || !text.trimmed().isEmpty() || !edgeType.trimmed().isEmpty() || onlyAuthoritative) {
                     ResearchGraphQuery q;
                     q.nodeType = nodeType.trimmed();
                     q.text = text.trimmed();
                     q.edgeType = edgeType.trimmed();
                     q.onlyAuthoritative = onlyAuthoritative;
                     q.maxNodes = limit > 0 ? std::clamp(limit, 1, 800) : 200;
                     q.maxEdges = std::max(100, q.maxNodes * 3);
                     graph = queryResearchKnowledgeGraph(graph, q, token);
                     if (!graph.ok) {
                         result->error = graph.error;
                         return;
                     }
                 } else if (limit > 0) {
                     ResearchGraphQuery q;
                     q.maxNodes = std::clamp(limit, 1, 800);
                     q.maxEdges = std::max(100, q.maxNodes * 3);
                     graph = queryResearchKnowledgeGraph(graph, q, token);
                     if (!graph.ok) {
                         result->error = graph.error;
                         return;
                     }
                 }
                 result->json = researchKnowledgeGraphToJson(graph);
                 report(100, trAppR("Knowledge graph ready")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     setResearchState(QStringLiteral("failed"), QStringLiteral("graph"), trAppR("Knowledge graph failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Knowledge graph failed: %1").arg(result->error));
                     return;
                 }
                 applyResearchGraphJson(result->json, result->focus);
                 const QString msg = researchGraphInfo_.value(QStringLiteral("summary")).toString();
                 if (msg.isEmpty())
                     setResearchState(QStringLiteral("done"), QStringLiteral("graph"), trAppR("Knowledge graph loaded (%1 node(s), %2 edge(s)).")
                                                                                         .arg(researchGraphInfo_.value(QStringLiteral("nodeCount")).toInt())
                                                                                         .arg(researchGraphInfo_.value(QStringLiteral("edgeCount")).toInt()));

                 else
                     setResearchState(QStringLiteral("done"), QStringLiteral("graph"), msg); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Knowledge graph load cancelled.") : error;
                 setResearchState(QStringLiteral("failed"), QStringLiteral("graph"), msg, msg); });
}

void AppController::researchSelectGraphNode(const QString &nodeId)
{
    researchGraphSelected_ = nodeId.trimmed();
    researchGraphSelection_.clear();
    if (!researchGraphSelected_.isEmpty()) {
        QVariantMap node;
        for (const QVariant &v : researchGraphInfo_.value(QStringLiteral("nodes")).toList()) {
            const QVariantMap n = v.toMap();
            if (n.value(QStringLiteral("id")).toString() == researchGraphSelected_) {
                node = n;
                break;
            }
        }
        if (!node.isEmpty()) {
            QVariantList related;
            for (const QVariant &ev : researchGraphInfo_.value(QStringLiteral("edges")).toList()) {
                const QVariantMap e = ev.toMap();
                if (e.value(QStringLiteral("source")).toString() == researchGraphSelected_ ||
                    e.value(QStringLiteral("target")).toString() == researchGraphSelected_) {
                    if (related.size() < 32)
                        related.append(e);
                }
            }
            researchGraphSelection_ = node;
            researchGraphSelection_.insert(QStringLiteral("relatedEdges"), related);
        }
    }
    emit researchGraphSelectionChanged();
}

void AppController::researchExpandGraphNode(const QString &nodeId)
{
    if (nodeId.trimmed().isEmpty())
        return;
    researchLoadGraph(nodeId.trimmed(), 1, QString(), QString(), QString(), false, 180);
}

void AppController::researchOpenFirmware(const QString &sha256)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("No research corpus is open."));
        return;
    }
    CorpusIndex idx;
    QString err;
    if (!idx.open(researchCorpusDir_, &err)) {
        showMessage(QStringLiteral("error"), trAppR("Cannot open corpus: %1").arg(err));
        return;
    }
    const auto rec = idx.firmware(sha256.trimmed().toLower(), &err);
    if (!rec) {
        showMessage(QStringLiteral("warning"), trAppR("Firmware is not indexed in the open corpus: %1").arg(sha256.left(64)));
        return;
    }
    const QFileInfo fi(rec->sourcePath);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        showMessage(QStringLiteral("warning"), trAppR("Original firmware source is missing or no longer a safe regular file: %1").arg(rec->sourcePath.left(200)));
        return;
    }
    if (openImagePath(rec->sourcePath)) {
        setCurrentPage(QStringLiteral("explorer"));
        recordTimeline(QStringLiteral("research"), trAppR("Opened corpus firmware in workspace"), rec->label.left(120) + QStringLiteral(" · ") + rec->sha256.left(16));
    }
}

void AppController::researchCancel()
{
    cancelJobsByTag(QStringLiteral("research"));
}

void AppController::researchToggleDossierFirmware(const QString &sha256)
{
    const QString clean = sha256.trimmed().toLower();
    for (int i = 0; i < researchDossierFirmwares_.size(); ++i) {
        QVariantMap m = researchDossierFirmwares_.at(i).toMap();
        if (m.value(QStringLiteral("sha256")).toString() == clean) {
            m.insert(QStringLiteral("selected"), !m.value(QStringLiteral("selected")).toBool());
            researchDossierFirmwares_[i] = m;
        }
    }
    refreshResearchDossierFirmwareRows();
    emit researchDossierChanged();
}

void AppController::researchAddDossierNote(const QString &text)
{
    const QString clean = text.trimmed().left(4000);
    if (clean.isEmpty())
        return;
    researchDossierNotes_.append(QVariantMap{{QStringLiteral("id"), QStringLiteral("note-%1").arg(++researchDossierSequence_)},
                                             {QStringLiteral("text"), clean}});
    researchDossierInfo_.insert(QStringLiteral("noteCount"), static_cast<int>(researchDossierNotes_.size()));
    emit researchDossierChanged();
}

void AppController::researchAddDossierQuestion(const QString &text)
{
    const QString clean = text.trimmed().left(1000);
    if (clean.isEmpty())
        return;
    researchDossierQuestions_.append(clean);
    researchDossierInfo_.insert(QStringLiteral("unresolvedQuestionCount"), static_cast<int>(researchDossierQuestions_.size()));
    emit researchDossierChanged();
}

void AppController::researchAddDossierFinding(const QString &title, const QString &statement, const QString &classification,
                                              const QString &evidenceRefs, const QString &contradictions)
{
    if (title.trimmed().isEmpty() && statement.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("A dossier finding requires a title or statement."));
        return;
    }
    QStringList refs;
    for (const QString &part : evidenceRefs.split(QRegularExpression(QStringLiteral("[,;\\n]+")), Qt::SkipEmptyParts)) {
        const QString r = part.trimmed().left(120);
        if (!r.isEmpty() && !refs.contains(r))
            refs.append(r);
    }
    if (refs.isEmpty()) {
        for (const QVariant &v : researchDossierFirmwares_) {
            const QVariantMap f = v.toMap();
            if (f.value(QStringLiteral("selected")).toBool()) {
                refs.append(evidenceRefFirmwareId(f.value(QStringLiteral("sha256")).toString()));
                break;
            }
        }
    }
    const QStringList contradictionList = contradictions.split(QRegularExpression(QStringLiteral("[;\\n]+")), Qt::SkipEmptyParts);
    QStringList cleanedContradictions;
    for (const QString &c : contradictionList)
        cleanedContradictions.append(c.trimmed().left(1000));
    researchDossierFindings_.append(QVariantMap{
        {QStringLiteral("id"), QStringLiteral("finding-%1").arg(++researchDossierSequence_)},
        {QStringLiteral("title"), title.trimmed().left(300)},
        {QStringLiteral("statement"), statement.trimmed().left(4000)},
        {QStringLiteral("classification"), classification.trimmed().isEmpty() ? QStringLiteral("unresolved") : classification.trimmed().left(40)},
        {QStringLiteral("evidenceRefs"), refs},
        {QStringLiteral("contradictions"), cleanedContradictions},
        {QStringLiteral("limitations"), QStringList{QStringLiteral("Analyst-entered finding; requires independent evidence review.")}},
    });
    researchDossierInfo_.insert(QStringLiteral("findingCount"), static_cast<int>(researchDossierFindings_.size()));
    emit researchDossierChanged();
}

void AppController::researchClearDossierItems()
{
    researchDossierNotes_.clear();
    researchDossierFindings_.clear();
    researchDossierQuestions_.clear();
    researchDossierInspection_ = {};
    researchDossierInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")}, {QStringLiteral("message"), QStringLiteral("Cleared dossier notes/findings/questions.")}};
    refreshResearchDossierFirmwareRows();
    emit researchDossierChanged();
}

void AppController::researchExportDossierDialog(const QString &format, bool includeLineage, bool includeSimilarity,
                                                bool includeSbomDiff, bool includeGraph)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before exporting a dossier."));
        return;
    }
    const bool markdown = format.compare(QStringLiteral("markdown"), Qt::CaseInsensitive) == 0 || format.compare(QStringLiteral("md"), Qt::CaseInsensitive) == 0;
    const QString path = chooseResearchSaveFile(trAppR("Export reproducible research dossier"),
                                                markdown ? QStringLiteral("research-dossier.md") : QStringLiteral("research-dossier.json"),
                                                markdown ? trAppR("Markdown report (*.md)") : trAppR("JSON dossier/bundle (*.json)"));
    if (!path.isEmpty())
        researchExportDossierToPath(path, format, includeLineage, includeSimilarity, includeSbomDiff, includeGraph);
}

void AppController::researchExportDossierToPath(const QString &path, const QString &format, bool includeLineage,
                                                bool includeSimilarity, bool includeSbomDiff, bool includeGraph)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before exporting a dossier."));
        return;
    }
    if (path.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("No dossier output path was selected."));
        return;
    }
    QStringList selected;
    for (const QVariant &v : researchDossierFirmwares_) {
        const QVariantMap m = v.toMap();
        if (m.value(QStringLiteral("selected")).toBool())
            selected.append(m.value(QStringLiteral("sha256")).toString());
    }
    if (selected.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Select at least one corpus firmware for the research dossier."));
        return;
    }
    struct DossierResult {
        QVariantMap inspection;
        QVariantMap info;
        QString error;
    };
    auto result = std::make_shared<DossierResult>();
    const QString corpusDir = researchCorpusDir_;
    const QVariantList notesCopy = researchDossierNotes_;
    const QVariantList findingsCopy = researchDossierFindings_;
    const QVariantList questionsCopy = researchDossierQuestions_;
    const bool markdown = format.compare(QStringLiteral("markdown"), Qt::CaseInsensitive) == 0 || format.compare(QStringLiteral("md"), Qt::CaseInsensitive) == 0;
    setResearchState(QStringLiteral("running"), QStringLiteral("dossier"), trAppR("Building reproducible research dossier (%1 selected firmware)…").arg(selected.size()));
    startJob(trAppR("Export research dossier"), QStringLiteral("research"), [result, corpusDir, path, format, markdown, selected, notesCopy, findingsCopy, questionsCopy, includeLineage, includeSimilarity, includeSbomDiff, includeGraph](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 ResearchDossierInput input;
                 input.methodology = QStringLiteral("Offline static assembly from indexed corpus metadata, content hashes, selected analysis results, analyst notes/findings and explicit limitations. No firmware bytes, extracted executables or secrets are embedded.");
                 QJsonArray fingerprint;
                 for (const QString &sha : selected) {
                     const auto rec = idx.firmware(sha, &err);
                     if (!rec) {
                         result->error = trAppR("Selected firmware is not indexed in the corpus: %1").arg(sha.left(64));
                         return;
                     }
                     DossierFirmwareRef f;
                     f.sha256 = rec->sha256;
                     f.label = rec->label;
                     f.manufacturer = rec->manufacturer;
                     f.deviceFamily = rec->deviceFamily;
                     f.deviceModel = rec->deviceModel;
                     f.versionLabel = rec->versionLabel;
                     f.architecture = rec->architecture;
                     f.formatKey = rec->formatKey;
                     f.operatingSystem = rec->operatingSystem;
                     f.provenance = rec->provenance;
                     f.size = rec->size;
                     f.parserVersion = rec->parserVersion;
                     f.limitations = rec->limitations;
                     f.externalTools = rec->externalTools;
                     input.firmwares.append(f);
                     fingerprint.append(rec->sha256 + QLatin1Char('|') + rec->label);
                     DossierEvidenceRef ev;
                     ev.id = evidenceRefFirmwareId(rec->sha256);
                     ev.kind = QStringLiteral("firmware_image");
                     ev.description = QStringLiteral("Indexed firmware '%1' (%2), format %3, %4 bytes, provenance: %5")
                                          .arg(rec->label.left(160), rec->sha256, rec->formatKey.left(60)).arg(rec->size).arg(rec->provenance.left(200));
                     ev.firmwareSha = rec->sha256;
                     ev.classification = QStringLiteral("confirmed_observation");
                     ev.source = QStringLiteral("FirmwareScope research corpus record (metadata only)");
                     ev.limitation = QStringLiteral("Hash/metadata only; original firmware bytes are not embedded.");
                     input.evidence.append(ev);
                     if (input.title.isEmpty())
                         input.title = QStringLiteral("Research dossier: %1").arg(rec->label.left(120));
                     for (auto it = rec->externalTools.constBegin(); it != rec->externalTools.constEnd(); ++it)
                         input.toolVersions.append(QStringLiteral("%1: %2").arg(it.key().left(64), it.value().toString().left(160)));
                 }
                 input.scope = QStringLiteral("GUI research dossier over %1 selected corpus firmware image(s).").arg(selected.size());
                 input.corpusFingerprint = QString::fromLatin1(QCryptographicHash::hash(QJsonDocument(fingerprint).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
                 for (const QVariant &v : notesCopy) {
                     const QVariantMap m = v.toMap();
                     input.notes.append(DossierNote{m.value(QStringLiteral("id")).toString(), m.value(QStringLiteral("text")).toString(), {}, {}});
                 }
                 for (const QVariant &v : findingsCopy) {
                     const QVariantMap m = v.toMap();
                     DossierFinding f;
                     f.id = m.value(QStringLiteral("id")).toString();
                     f.title = m.value(QStringLiteral("title")).toString();
                     f.statement = m.value(QStringLiteral("statement")).toString();
                     f.classification = m.value(QStringLiteral("classification")).toString();
                     for (const QString &r : m.value(QStringLiteral("evidenceRefs")).toStringList())
                         f.evidenceRefs.append(r);
                     if (f.evidenceRefs.isEmpty() && !input.firmwares.isEmpty())
                         f.evidenceRefs.append(evidenceRefFirmwareId(input.firmwares.first().sha256));
                     for (const QString &c : m.value(QStringLiteral("contradictions")).toStringList())
                         f.contradictions.append(c);
                     for (const QString &l : m.value(QStringLiteral("limitations")).toStringList())
                         f.limitations.append(l);
                     input.findings.append(f);
                 }
                 for (const QVariant &q : questionsCopy)
                     input.unresolvedQuestions.append(q.toString());
                 if (includeLineage) {
                     report(25, trAppR("Computing component lineage for dossier…"));
                     const ComponentLineageResult lineage = analyzeComponentLineage(idx, LineageOptions{}, token);
                     if (!lineage.ok) {
                         result->error = lineage.error;
                         return;
                     }
                     DossierComparison c;
                     c.id = QStringLiteral("auto-component-lineage");
                     c.kind = QStringLiteral("component_lineage");
                     c.title = QStringLiteral("Component lineage and observed firmware revision timeline");
                     c.limitation = lineage.limitation;
                     c.payload = componentLineageToJson(lineage);
                     input.comparisons.append(c);
                 }
                 if (includeSimilarity) {
                     report(40, trAppR("Computing bounded executable similarity for dossier…"));
                     QString serr;
                     const QVector<ExecutableSimilarityResult> sim = findSimilarExecutablePairs(idx, ExecutableSimilarityOptions{}, &serr, token);
                     if (!serr.isEmpty()) {
                         result->error = serr;
                         return;
                     }
                     DossierComparison c;
                     c.id = QStringLiteral("auto-executable-similarity");
                     c.kind = QStringLiteral("executable_similarity");
                     c.title = QStringLiteral("Bounded cross-firmware executable similarity candidates");
                     c.limitation = QStringLiteral("Similarity levels are static evidence classes; matching content or symbols does not prove behavioral equivalence or source identity.");
                     c.payload = executableSimilarityReportToJson(sim);
                     input.comparisons.append(c);
                 }
                 if (includeSbomDiff && input.firmwares.size() >= 2) {
                     report(55, trAppR("Computing SBOM evolution for dossier…"));
                     const SbomEvolutionResult sbom = compareCorpusSbomEvolution(idx, input.firmwares[0].sha256, input.firmwares[1].sha256, SbomEvolutionOptions{}, token, &err);
                     if (!sbom.ok) {
                         result->error = sbom.error.isEmpty() ? err : sbom.error;
                         return;
                     }
                     DossierComparison c;
                     c.id = QStringLiteral("auto-sbom-evolution");
                     c.kind = QStringLiteral("sbom_evolution");
                     c.title = QStringLiteral("SBOM component/package metadata evolution");
                     c.oldFirmwareSha = input.firmwares[0].sha256;
                     c.newFirmwareSha = input.firmwares[1].sha256;
                     c.limitation = sbom.limitation;
                     c.payload = sbomEvolutionToJson(sbom);
                     input.comparisons.append(c);
                 }
                 if (includeGraph) {
                     report(70, trAppR("Building bounded research knowledge graph snapshot…"));
                     ResearchGraphInputs gi;
                     gi.corpus = &idx;
                     gi.findings = &input.findings;
                     gi.evidence = &input.evidence;
                     ResearchGraphResult graph = buildResearchKnowledgeGraph(gi, ResearchGraphOptions{}, token);
                     if (!graph.ok) {
                         result->error = graph.error;
                         return;
                     }
                     DossierComparison c;
                     c.id = QStringLiteral("auto-research-graph");
                     c.kind = QStringLiteral("research_graph");
                     c.title = QStringLiteral("Bounded corpus knowledge graph snapshot");
                     c.limitation = graph.limitation;
                     c.payload = researchKnowledgeGraphToJson(graph);
                     input.comparisons.append(c);
                 }
                 report(85, trAppR("Serializing and validating metadata-only dossier…"));
                 const ResearchDossier dossier = buildResearchDossier(input, token);
                 if (!dossier.ok) {
                     result->error = dossier.error;
                     return;
                 }
                 QByteArray bytes;
                 if (markdown) {
                     bytes = renderResearchDossierMarkdown(dossier);
                 } else {
                     bytes = serializeResearchDossier(dossier);
                     const DossierInspection inspection = inspectResearchDossier(bytes, &err);
                     if (!inspection.ok) {
                         result->error = trAppR("Internal dossier validation failed: %1").arg(err);
                         return;
                     }
                     result->inspection = dossierInspectionToJson(inspection).toVariantMap();
                 }
                 QString werr;
                 if (!writeResearchDossierFile(path, bytes, false, &werr)) {
                     result->error = werr;
                     return;
                 }
                 result->info = QVariantMap{
                     {QStringLiteral("output"), QFileInfo(path).absoluteFilePath()},
                     {QStringLiteral("format"), markdown ? QStringLiteral("markdown") : QStringLiteral("json")},
                     {QStringLiteral("bytes"), static_cast<int>(bytes.size())},
                     {QStringLiteral("sha256"), QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex())},
                     {QStringLiteral("firmwareCount"), static_cast<int>(dossier.firmwares.size())},
                     {QStringLiteral("evidenceCount"), static_cast<int>(dossier.evidence.size())},
                     {QStringLiteral("findingCount"), static_cast<int>(dossier.findings.size())},
                     {QStringLiteral("comparisonCount"), static_cast<int>(dossier.comparisons.size())},
                     {QStringLiteral("noteCount"), static_cast<int>(dossier.notes.size())},
                     {QStringLiteral("warnings"), dossier.warnings},
                     {QStringLiteral("containsFirmwareBytes"), false},
                     {QStringLiteral("containsExtractedExecutables"), false},
                 };
                 report(100, trAppR("Research dossier exported")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     researchDossierInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
                     researchDossierInfo_.insert(QStringLiteral("error"), result->error.left(400));
                     researchDossierInfo_.insert(QStringLiteral("message"), trAppR("Dossier export failed: %1").arg(result->error.left(240)));
                     emit researchDossierChanged();
                     setResearchState(QStringLiteral("failed"), QStringLiteral("dossier"), trAppR("Dossier export failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Research dossier export failed: %1").arg(result->error));
                     return;
                 }
                 researchDossierInfo_ = result->info;
                 researchDossierInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
                 researchDossierInfo_.insert(QStringLiteral("message"), trAppR("Research dossier exported (%1 bytes); metadata/evidence links only.").arg(result->info.value(QStringLiteral("bytes")).toInt()));
                 researchDossierInspection_ = result->inspection;
                 emit researchDossierChanged();
                 setResearchState(QStringLiteral("done"), QStringLiteral("dossier"), researchDossierInfo_.value(QStringLiteral("message")).toString());
                 recordTimeline(QStringLiteral("research"), trAppR("Exported research dossier"), researchDossierInfo_.value(QStringLiteral("output")).toString().left(240));
                 showMessage(QStringLiteral("info"), researchDossierInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Dossier export cancelled.") : error;
                 researchDossierInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
                 researchDossierInfo_.insert(QStringLiteral("error"), msg.left(400));
                 emit researchDossierChanged();
                 setResearchState(QStringLiteral("failed"), QStringLiteral("dossier"), msg, msg);
                 showMessage(QStringLiteral("warning"), msg); });
}

void AppController::researchInspectDossierDialog()
{
    const QString path = chooseResearchOpenFile(trAppR("Inspect research dossier"), QString(), trAppR("Research dossiers/bundles (*.json);;All files (*)"));
    if (!path.isEmpty())
        (void)researchInspectDossierPath(path);
}

bool AppController::researchInspectDossierPath(const QString &path)
{
    const DossierInspection inspection = readResearchDossierFile(path);
    researchDossierInspection_ = dossierInspectionToJson(inspection).toVariantMap();
    if (inspection.ok) {
        researchDossierInfo_.insert(QStringLiteral("state"), QStringLiteral("inspected"));
        researchDossierInfo_.insert(QStringLiteral("message"), trAppR("Dossier validated: %1 firmware, %2 evidence link(s), %3 finding(s), %4 comparison(s); metadata-only structure.")
                                                                   .arg(inspection.firmwareCount)
                                                                   .arg(inspection.evidenceCount)
                                                                   .arg(inspection.findingCount)
                                                                   .arg(inspection.comparisonCount));
        researchDossierInfo_.insert(QStringLiteral("output"), QFileInfo(path).absoluteFilePath());
        researchDossierInfo_.insert(QStringLiteral("inspectedTitle"), inspection.title);
        recordTimeline(QStringLiteral("research"), trAppR("Inspected research dossier"), inspection.title.left(200));
        showMessage(QStringLiteral("info"), researchDossierInfo_.value(QStringLiteral("message")).toString());
    } else {
        researchDossierInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        researchDossierInfo_.insert(QStringLiteral("error"), inspection.error.left(400));
        researchDossierInfo_.insert(QStringLiteral("message"), trAppR("Dossier inspection failed: %1").arg(inspection.error.left(240)));
        showMessage(QStringLiteral("error"), trAppR("Research dossier inspection failed: %1").arg(inspection.error));
    }
    emit researchDossierChanged();
    return inspection.ok;
}

namespace {

QVariantList binaryCandidateRows(const BinaryCandidateSearchResult &result)
{
    QVariantList rows;
    for (const BinarySimilarityResult &r : result.results) {
        QStringList dimensionText;
        for (const BinarySimilarityDimension &d : r.dimensions) {
            if (d.compared)
                dimensionText.append(QStringLiteral("%1=%2 (%3 shared/%4 old/%5 new)").arg(d.key, QString::number(d.score, 'f', 2)).arg(d.shared).arg(d.oldCount).arg(d.newCount));
            else
                dimensionText.append(QStringLiteral("%1=not_compared%2").arg(d.key, d.skippedForArchitectureBoundary ? QStringLiteral("[architecture_or_format_boundary]") : QStringLiteral("[unavailable]")));
        }
        QVariantMap row;
        row.insert(QStringLiteral("kind"), r.relation);
        row.insert(QStringLiteral("title"), QStringLiteral("%1 · %2 (%3)").arg(r.relationLabel, r.newArtifactSha256.left(16), QString::number(r.score, 'f', 3)));
        row.insert(QStringLiteral("subtitle"), QStringLiteral("firmware=%1 path=%2 size=%3 · coverage %4 · instructionComparison=%5")
                                                   .arg(r.newFirmwareSha.left(12), r.newPath.left(120))
                                                   .arg(r.newSize)
                                                   .arg(QString::number(r.featureCoverage, 'f', 2))
                                                   .arg(r.instructionComparisonPerformed ? QStringLiteral("yes") : QStringLiteral("no")));
        row.insert(QStringLiteral("relation"), r.relation);
        row.insert(QStringLiteral("relationLabel"), r.relationLabel);
        row.insert(QStringLiteral("score"), r.score);
        row.insert(QStringLiteral("featureCoverage"), r.featureCoverage);
        row.insert(QStringLiteral("oldArtifactSha"), r.oldArtifactSha256);
        row.insert(QStringLiteral("newArtifactSha"), r.newArtifactSha256);
        row.insert(QStringLiteral("newFirmwareSha"), r.newFirmwareSha);
        row.insert(QStringLiteral("newPath"), r.newPath);
        row.insert(QStringLiteral("newSize"), static_cast<double>(r.newSize));
        row.insert(QStringLiteral("sameArchitecture"), r.sameArchitecture);
        row.insert(QStringLiteral("instructionComparisonPerformed"), r.instructionComparisonPerformed);
        row.insert(QStringLiteral("dimensions"), dimensionText.join(QStringLiteral(" | ")));
        row.insert(QStringLiteral("matchingFeatures"), r.matchingFeatures.join(QStringLiteral("\n")));
        row.insert(QStringLiteral("conflictingFeatures"), r.conflictingFeatures.join(QStringLiteral("\n")));
        row.insert(QStringLiteral("retrievalReasons"), r.retrievalReasons.join(QStringLiteral(", ")));
        row.insert(QStringLiteral("detail"), r.explanation + QLatin1Char('\n') + dimensionText.join(QLatin1Char('\n')) + QLatin1Char('\n') + r.limitation);
        row.insert(QStringLiteral("limitation"), r.limitation);
        rows.append(row);
    }
    return rows;
}

} // namespace

QList<AiContextSection> AppController::buildBinaryResearchAssistantSections(QString &scopeTitle, QString &error)
{
    BinaryResearchAssistantInput input;
    input.binaryInfo = QJsonObject::fromVariantMap(researchBinaryInfo_);
    input.functionCompareInfo = QJsonObject::fromVariantMap(researchFunctionCompareInfo_);
    input.dependencyInfo = QJsonObject::fromVariantMap(researchDependencyInfo_);
    input.dependencyGraph = QJsonObject::fromVariantMap(researchDependencyGraph_);
    input.dependencyImpactInfo = QJsonObject::fromVariantMap(researchDependencyImpactInfo_);
    input.sbomDiffInfo = QJsonObject::fromVariantMap(researchSbomDiffInfo_);
    input.componentLineageInfo = QJsonObject::fromVariantMap(researchLineageInfo_);
    if (!researchCorpusDir_.trimmed().isEmpty())
        input.corpusLabel = QFileInfo(researchCorpusDir_).fileName();
    return ::fs::buildBinaryResearchAssistantSections(input, scopeTitle, error);
}

void AppController::researchRecordCurrentResultInCase(const QString &caseId, const QString &title)
{
    if (researchCorpusDir_.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before recording research evidence in a case."));
        return;
    }
    const QString cid = caseId.trimmed();
    if (cid.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Enter an investigation case id to record research evidence."));
        return;
    }
    struct Candidate {
        QString kind;
        QJsonObject report;
    };
    const auto done = [](const QVariantMap &m) {
        return m.value(QStringLiteral("state")).toString() == QStringLiteral("done");
    };
    Candidate chosen;
    if (done(researchBinaryInfo_)) {
        const QJsonObject o = QJsonObject::fromVariantMap(researchBinaryInfo_);
        const QString schema = o.value(QStringLiteral("schema")).toString();
        if (schema == QStringLiteral("firmwarescope.binary-exact-matches.v1"))
            chosen = {QStringLiteral("binary_exact"), o};
        else if (schema == QStringLiteral("firmwarescope.binary-features.v1"))
            chosen = {QStringLiteral("binary_features"), o};
        else if (schema == QStringLiteral("firmwarescope.binary-candidates.v1"))
            chosen = {QStringLiteral("binary_search"), o};
        else if (schema == QStringLiteral("firmwarescope.binary-similarity.v1") ||
                 schema == QStringLiteral("firmwarescope.binary-similarity-report.v1"))
            chosen = {QStringLiteral("binary_similar"), o};
    }
    if (chosen.kind.isEmpty() && done(researchFunctionCompareInfo_))
        chosen = {QStringLiteral("function_compare"), QJsonObject::fromVariantMap(researchFunctionCompareInfo_)};
    if (chosen.kind.isEmpty() && done(researchDependencyInfo_))
        chosen = {QStringLiteral("dependency_research"), QJsonObject::fromVariantMap(researchDependencyInfo_)};
    if (chosen.kind.isEmpty() && done(researchSbomDiffInfo_))
        chosen = {QStringLiteral("sbom_compare"), QJsonObject::fromVariantMap(researchSbomDiffInfo_)};
    if (chosen.kind.isEmpty() && done(researchLineageInfo_))
        chosen = {QStringLiteral("component_lineage"), QJsonObject::fromVariantMap(researchLineageInfo_)};
    if (chosen.kind.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("No completed binary or supply-chain research result is loaded to record as case evidence."));
        return;
    }
    CorpusIndex corpus;
    QString err;
    if (!corpus.open(researchCorpusDir_, &err)) {
        showMessage(QStringLiteral("error"), trAppR("Cannot open the research corpus for case evidence: %1").arg(err.left(240)));
        return;
    }
    const QString createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    const ResearchCaseEvidenceResult result = recordResearchReportInCase(corpus, cid, chosen.kind, chosen.report, QByteArray{}, title, createdAt);
    if (!result.ok) {
        showMessage(QStringLiteral("error"), trAppR("Cannot record research evidence: %1").arg(result.error.left(300)));
        return;
    }
    researchInfo_.insert(QStringLiteral("message"), trAppR("Recorded %1 metadata-only evidence reference %2 in case %3; no hypothesis or finding was created.").arg(chosen.kind, result.evidence.id, cid));
    emit researchChanged();
    showMessage(QStringLiteral("success"), trAppR("Research evidence %1 recorded in case %2.").arg(result.evidence.id, cid));
}

void AppController::researchRunBinarySearch(const QString &targetSha)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before binary candidate search."));
        return;
    }
    const QString target = targetSha.trimmed().toLower();
    if (target.size() != 64) {
        showMessage(QStringLiteral("warning"), trAppR("Enter a 64-character executable artifact SHA-256 target."));
        return;
    }
    struct Payload {
        QVariantMap info;
        QVariantList rows;
        QString error;
    };
    auto result = std::make_shared<Payload>();
    const QString corpusDir = researchCorpusDir_;
    researchBinaryInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")}, {QStringLiteral("kind"), QStringLiteral("candidate_search")}, {QStringLiteral("target"), target}};
    emit researchAnalysisChanged();
    setResearchState(QStringLiteral("running"), QStringLiteral("binary-search"), trAppR("Running bounded indexed binary candidate search…"));
    startJob(trAppR("Binary candidate search"), QStringLiteral("research"), [result, corpusDir, target](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trAppR("Loading versioned binary feature records…"));
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 const QVector<CorpusBinaryFeatureRecord> stored = idx.allBinaryFeatures(50000, &err);
                 if (!err.isEmpty()) {
                     result->error = err;
                     return;
                 }
                 QVector<BinaryFeatureRecord> features;
                 int invalid = 0;
                 for (const CorpusBinaryFeatureRecord &rec : stored) {
                     token.throwIfCancelled();
                     const QJsonObject fj = QJsonDocument::fromJson(rec.featureJson.toUtf8()).object();
                     BinaryFeatureRecord f = binaryFeaturesFromJson(fj);
                     if (!f.ok) {
                         ++invalid;
                         continue;
                     }
                     f.firmwareSha = rec.firmwareSha;
                     f.artifactSha = rec.artifactSha;
                     features.append(f);
                 }
                 report(35, trAppR("Building bounded inverted feature index…"));
                 BinaryFeatureIndex index(features);
                 BinaryCandidateOptions opts;
                 opts.maxCandidates = 256;
                 opts.maxComparisons = 512;
                 opts.maxResults = 120;
                 const BinaryCandidateSearchResult search = index.search(target, opts, QString(), QString(), token);
                 if (!search.ok) {
                     result->error = search.error;
                     return;
                 }
                 QJsonObject json = binaryCandidateSearchToJson(search);
                 if (invalid > 0)
                     json.insert(QStringLiteral("invalidFeatureRecordsSkipped"), invalid);
                 result->info = json.toVariantMap();
                 result->info.insert(QStringLiteral("state"), QStringLiteral("done"));
                 result->info.insert(QStringLiteral("kind"), QStringLiteral("candidate_search"));
                 result->info.insert(QStringLiteral("summary"), trAppR("Candidate search: %1 generated, %2 compared, %3 result(s)%4; scores are weighted Jaccard evidence indicators, not probabilities.").arg(search.candidatesGenerated).arg(search.candidatesCompared).arg(search.resultCount).arg(search.truncated ? trAppR(" (truncated)") : QString()));
                 result->rows = binaryCandidateRows(search);
                 report(100, trAppR("Binary candidate search complete")); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     researchBinaryInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("error"), result->error.left(400)}};
                     researchBinaryRows_.clear();
                     emit researchAnalysisChanged();
                     setResearchState(QStringLiteral("failed"), QStringLiteral("binary-search"), trAppR("Binary candidate search failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Binary candidate search failed: %1").arg(result->error));
                     return;
                 }
                 researchBinaryInfo_ = result->info;
                 researchBinaryRows_ = result->rows;
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("done"), QStringLiteral("binary-search"), researchBinaryInfo_.value(QStringLiteral("summary")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Binary candidate search cancelled.") : error;
                 researchBinaryInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("error"), msg.left(400)}};
                 researchBinaryRows_.clear();
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("failed"), QStringLiteral("binary-search"), msg, msg); });
}

void AppController::researchRunBinaryExact(const QString &artifactSha)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before exact match research."));
        return;
    }
    const QString target = artifactSha.trimmed().toLower();
    if (target.size() != 64) {
        showMessage(QStringLiteral("warning"), trAppR("Enter a 64-character executable artifact SHA-256 target."));
        return;
    }
    struct Payload {
        QVariantMap info;
        QVariantList rows;
        QString error;
    };
    auto result = std::make_shared<Payload>();
    const QString corpusDir = researchCorpusDir_;
    researchBinaryInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")}, {QStringLiteral("kind"), QStringLiteral("exact_matches")}, {QStringLiteral("target"), target}};
    emit researchAnalysisChanged();
    setResearchState(QStringLiteral("running"), QStringLiteral("binary-exact"), trAppR("Resolving exact binary identity groups and occurrence provenance…"));
    startJob(trAppR("Exact binary match research"), QStringLiteral("research"), [result, corpusDir, target](const CancellationToken &token, const std::function<void(int, const QString &)> &) {
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 const BinaryExactMatchResult exact = findExactBinaryMatches(idx, target, QString(), QString(), token);
                 if (!exact.ok) {
                     result->error = exact.error;
                     return;
                 }
                 result->info = binaryExactMatchToJson(exact).toVariantMap();
                 result->info.insert(QStringLiteral("state"), QStringLiteral("done"));
                 result->info.insert(QStringLiteral("kind"), QStringLiteral("exact_matches"));
                 result->info.insert(QStringLiteral("summary"), trAppR("Exact matching: %1 group(s) over full bytes, normalized content or supported section-content set. Provenance paths are preserved.").arg(exact.groups.size()));
                 for (const BinaryExactMatchGroup &g : exact.groups) {
                     for (const BinaryExactMatchOccurrence &o : g.occurrences) {
                         QVariantMap row;
                         row.insert(QStringLiteral("kind"), g.identityClass);
                         row.insert(QStringLiteral("title"), QStringLiteral("%1 · artifact %2").arg(g.identityClass, o.artifactSha256.left(16)));
                         row.insert(QStringLiteral("subtitle"), QStringLiteral("firmware %1 (%2) · path %3").arg(o.firmwareSha.left(12), o.firmwareLabel.left(60), o.path.left(140)));
                         row.insert(QStringLiteral("detail"), g.explanation + QLatin1Char('\n') + o.provenance + QLatin1Char('\n') + exact.limitation);
                         row.insert(QStringLiteral("firmwareSha"), o.firmwareSha);
                         row.insert(QStringLiteral("firmwareLabel"), o.firmwareLabel);
                         row.insert(QStringLiteral("artifactSha"), o.artifactSha256);
                         row.insert(QStringLiteral("path"), o.path);
                         row.insert(QStringLiteral("provenance"), o.provenance);
                         row.insert(QStringLiteral("origin"), o.origin);
                         row.insert(QStringLiteral("scope"), o.scope);
                         result->rows.append(row);
                     }
                 } }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     researchBinaryInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("error"), result->error.left(400)}};
                     researchBinaryRows_.clear();
                     emit researchAnalysisChanged();
                     setResearchState(QStringLiteral("failed"), QStringLiteral("binary-exact"), trAppR("Exact binary match research failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Exact binary match research failed: %1").arg(result->error));
                     return;
                 }
                 researchBinaryInfo_ = result->info;
                 researchBinaryRows_ = result->rows;
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("done"), QStringLiteral("binary-exact"), researchBinaryInfo_.value(QStringLiteral("summary")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Exact binary match cancelled.") : error;
                 researchBinaryInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("error"), msg.left(400)}};
                 researchBinaryRows_.clear();
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("failed"), QStringLiteral("binary-exact"), msg, msg); });
}

void AppController::researchRunFunctionCompare(const QString &oldPath, const QString &newPath)
{
    const QString op = oldPath.trimmed();
    const QString np = newPath.trimmed();
    researchFunctionOldPath_ = op;
    researchFunctionNewPath_ = np;
    if (op.isEmpty() || np.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Provide two local executable paths for static function comparison."));
        return;
    }
    struct Payload {
        QVariantMap info;
        QVariantList rows;
        QString error;
    };
    auto result = std::make_shared<Payload>();
    researchFunctionCompareInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")}, {QStringLiteral("oldPath"), op}, {QStringLiteral("newPath"), np}};
    emit researchAnalysisChanged();
    setResearchState(QStringLiteral("running"), QStringLiteral("function-compare"), trAppR("Running bounded static function comparison…"));
    startJob(trAppR("Function correspondence comparison"), QStringLiteral("research"), [result, op, np](const CancellationToken &token, const std::function<void(int, const QString &)> &) {
                 const QFileInfo ofi(op);
                 const QFileInfo nfi(np);
                 if (!ofi.exists() || ofi.isSymLink() || !ofi.isFile() || !nfi.exists() || nfi.isSymLink() || !nfi.isFile()) {
                     result->error = trAppR("Both function comparison inputs must be regular, non-symlink files.");
                     return;
                 }
                 if (ofi.size() > 128LL * 1024 * 1024 || nfi.size() > 128LL * 1024 * 1024) {
                     result->error = trAppR("Executable input exceeds the 128 MiB static feature bound.");
                     return;
                 }
                 QFile of(op), nf(np);
                 if (!of.open(QIODevice::ReadOnly) || !nf.open(QIODevice::ReadOnly)) {
                     result->error = trAppR("Cannot open local executable inputs read-only.");
                     return;
                 }
                 const QByteArray oldBytes = of.readAll();
                 const QByteArray newBytes = nf.readAll();
                 FunctionCompareOptions opts;
                 opts.maxFunctions = 2000;
                 const FunctionCompareResult cmp = compareFunctions(oldBytes, newBytes, opts, token);
                 result->info = functionCompareToJson(cmp).toVariantMap();
                 result->info.insert(QStringLiteral("state"), QStringLiteral("done"));
                 result->info.insert(QStringLiteral("oldPath"), op);
                 result->info.insert(QStringLiteral("newPath"), np);
                 if (!cmp.ok) {
                     result->info.insert(QStringLiteral("summary"), trAppR("Function comparison unavailable/incomparable: %1").arg(cmp.error.left(500)));
                     return;
                 }
                 result->info.insert(QStringLiteral("summary"), trAppR("Function comparison: %1 old, %2 new; %3 exact-content, %4 exact-normalized, %5 plausible, %6 ambiguous candidate(s), %7 unmatched old, %8 unmatched new. Static evidence only.").arg(cmp.oldFunctionCount).arg(cmp.newFunctionCount).arg(cmp.exactContentMatches).arg(cmp.exactNormalizedMatches).arg(cmp.plausibleMatches).arg(cmp.ambiguousCandidates).arg(cmp.unmatchedOld).arg(cmp.unmatchedNew));
                 for (const FunctionMatch &m : cmp.entries) {
                     QVariantMap row;
                     row.insert(QStringLiteral("kind"), functionMatchKindKey(m.kind));
                     row.insert(QStringLiteral("title"), QStringLiteral("%1 -> %2").arg(m.oldName.isEmpty() ? trAppR("(no old match)") : m.oldName.left(120), m.newName.isEmpty() ? trAppR("(no new match)") : m.newName.left(120)));
                     row.insert(QStringLiteral("subtitle"), QStringLiteral("%1 · confidence %2 · similarity %3 · old 0x%4 (%5 B) -> new 0x%6 (%7 B)").arg(m.classificationLabel, m.confidenceLabel, QString::number(m.similarity, 'f', 3)).arg(m.oldEntry, 0, 16).arg(m.oldSize).arg(m.newEntry, 0, 16).arg(m.newSize));
                     row.insert(QStringLiteral("detail"), m.evidence.join(QLatin1Char('\n')) + QLatin1Char('\n') + m.limitation);
                     row.insert(QStringLiteral("oldExcerpt"), m.oldNormalizedExcerpt);
                     row.insert(QStringLiteral("newExcerpt"), m.newNormalizedExcerpt);
                     row.insert(QStringLiteral("oldName"), m.oldName);
                     row.insert(QStringLiteral("newName"), m.newName);
                     row.insert(QStringLiteral("similarity"), m.similarity);
                     row.insert(QStringLiteral("confidenceLabel"), m.confidenceLabel);
                     row.insert(QStringLiteral("evidence"), m.evidence.join(QStringLiteral(" | ")));
                     row.insert(QStringLiteral("callRelationshipsChanged"), m.callRelationshipsChanged);
                     row.insert(QStringLiteral("limitation"), m.limitation);
                     result->rows.append(row);
                 } }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     researchFunctionCompareInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("error"), result->error.left(400)}};
                     researchFunctionRows_.clear();
                     emit researchAnalysisChanged();
                     setResearchState(QStringLiteral("failed"), QStringLiteral("function-compare"), trAppR("Function comparison failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Function comparison failed: %1").arg(result->error));
                     return;
                 }
                 researchFunctionCompareInfo_ = result->info;
                 researchFunctionRows_ = result->rows;
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("done"), QStringLiteral("function-compare"), researchFunctionCompareInfo_.value(QStringLiteral("summary")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Function comparison cancelled.") : error;
                 researchFunctionCompareInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("error"), msg.left(400)}};
                 researchFunctionRows_.clear();
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("failed"), QStringLiteral("function-compare"), msg, msg); });
}

void AppController::researchRunDependencyResearch(const QString &firmwareSha)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before dependency research."));
        return;
    }
    const QString sha = firmwareSha.trimmed().toLower();
    if (sha.size() != 64) {
        showMessage(QStringLiteral("warning"), trAppR("Select an indexed 64-character firmware SHA-256 scope."));
        return;
    }
    struct Payload {
        QVariantMap info;
        QVariantList rows;
        QVariantMap graph;
        QString error;
    };
    auto result = std::make_shared<Payload>();
    const QString corpusDir = researchCorpusDir_;
    researchDependencyInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("running")}, {QStringLiteral("firmwareSha"), sha}};
    researchDependencyImpactInfo_.clear();
    researchDependencyGraph_.clear();
    emit researchAnalysisChanged();
    setResearchState(QStringLiteral("running"), QStringLiteral("binary-deps"), trAppR("Analyzing declared executable and package dependencies within selected firmware scope…"));
    startJob(trAppR("Declared dependency research"), QStringLiteral("research"), [result, corpusDir, sha](const CancellationToken &token, const std::function<void(int, const QString &)> &) {
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 const DependencyResearchResult dep = analyzeCorpusDependencies(idx, sha, DependencyResearchOptions{}, token);
                 if (!dep.ok) {
                     result->error = dep.error;
                     return;
                 }
                 result->info = dependencyResearchToJson(dep).toVariantMap();
                 result->info.insert(QStringLiteral("state"), QStringLiteral("done"));
                 result->info.insert(QStringLiteral("summary"), dep.summary);
                 result->graph = dependencyGraphLayoutToJson(dep, 160, 240).toVariantMap();
                 for (const DependencyDeclarationEdge &e : dep.edges) {
                     QVariantMap row;
                     row.insert(QStringLiteral("kind"), e.stateKey);
                     row.insert(QStringLiteral("title"), QStringLiteral("%1 -> %2").arg(e.fromNodeId.left(100), e.targetName.left(120)));
                     row.insert(QStringLiteral("subtitle"), QStringLiteral("%1 · %2 · %3 candidate(s)").arg(dependencyEdgeStateLabel(e.state), e.declarationKind).arg(e.candidateNodeIds.size()));
                     row.insert(QStringLiteral("detail"), e.resolutionBasis + QLatin1Char('\n') + e.provenance + QLatin1Char('\n') + e.limitation);
                     row.insert(QStringLiteral("fromNodeId"), e.fromNodeId);
                     row.insert(QStringLiteral("toNodeId"), e.toNodeId);
                     row.insert(QStringLiteral("targetName"), e.targetName);
                     row.insert(QStringLiteral("stateKey"), e.stateKey);
                     row.insert(QStringLiteral("stateLabel"), dependencyEdgeStateLabel(e.state));
                     row.insert(QStringLiteral("declarationKind"), e.declarationKind);
                     row.insert(QStringLiteral("candidateNodeIds"), QVariant::fromValue(e.candidateNodeIds));
                     row.insert(QStringLiteral("provenance"), e.provenance);
                     row.insert(QStringLiteral("limitation"), e.limitation);
                     result->rows.append(row);
                 } }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     researchDependencyInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("error"), result->error.left(400)}};
                     researchDependencyRows_.clear();
                     researchDependencyGraph_.clear();
                     emit researchAnalysisChanged();
                     setResearchState(QStringLiteral("failed"), QStringLiteral("binary-deps"), trAppR("Dependency research failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Dependency research failed: %1").arg(result->error));
                     return;
                 }
                 researchDependencyInfo_ = result->info;
                 researchDependencyRows_ = result->rows;
                 researchDependencyGraph_ = result->graph;
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("done"), QStringLiteral("binary-deps"), researchDependencyInfo_.value(QStringLiteral("summary")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Dependency research cancelled.") : error;
                 researchDependencyInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("error"), msg.left(400)}};
                 researchDependencyRows_.clear();
                 researchDependencyGraph_.clear();
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("failed"), QStringLiteral("binary-deps"), msg, msg); });
}

void AppController::researchRunDependencyImpact(const QString &firmwareSha, const QString &nodeId, int depth)
{
    if (researchCorpusDir_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Open a research corpus before dependency impact projection."));
        return;
    }
    const QString sha = firmwareSha.trimmed().toLower();
    const QString target = nodeId.trimmed();
    if (sha.size() != 64 || target.isEmpty()) {
        showMessage(QStringLiteral("warning"), trAppR("Select a firmware SHA-256 scope and a dependency node id for impact projection."));
        return;
    }
    struct Payload {
        QVariantMap info;
        QString error;
    };
    auto result = std::make_shared<Payload>();
    const QString corpusDir = researchCorpusDir_;
    setResearchState(QStringLiteral("running"), QStringLiteral("binary-deps-impact"), trAppR("Projecting bounded reverse declared dependencies…"));
    startJob(trAppR("Dependency impact projection"), QStringLiteral("research"), [result, corpusDir, sha, target, depth](const CancellationToken &token, const std::function<void(int, const QString &)> &) {
                 CorpusIndex idx;
                 QString err;
                 if (!idx.open(corpusDir, &err)) {
                     result->error = err;
                     return;
                 }
                 const DependencyResearchResult dep = analyzeCorpusDependencies(idx, sha, DependencyResearchOptions{}, token);
                 if (!dep.ok) {
                     result->error = dep.error;
                     return;
                 }
                 const DependencyImpactProjection impact = projectDependencyImpact(dep, target, depth, 200);
                 if (!impact.ok) {
                     result->error = impact.error;
                     return;
                 }
                 result->info = dependencyImpactToJson(impact).toVariantMap();
                 result->info.insert(QStringLiteral("state"), QStringLiteral("done"));
                 result->info.insert(QStringLiteral("summary"), impact.explanation); }, [this, result]() {
                 if (!result->error.isEmpty()) {
                     researchDependencyImpactInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("error"), result->error.left(400)}};
                     emit researchAnalysisChanged();
                     setResearchState(QStringLiteral("failed"), QStringLiteral("binary-deps-impact"), trAppR("Dependency impact projection failed: %1").arg(result->error.left(240)), result->error);
                     showMessage(QStringLiteral("error"), trAppR("Dependency impact projection failed: %1").arg(result->error));
                     return;
                 }
                 researchDependencyImpactInfo_ = result->info;
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("done"), QStringLiteral("binary-deps-impact"), researchDependencyImpactInfo_.value(QStringLiteral("summary")).toString()); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppR("Dependency impact projection cancelled.") : error;
                 researchDependencyImpactInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("failed")}, {QStringLiteral("error"), msg.left(400)}};
                 emit researchAnalysisChanged();
                 setResearchState(QStringLiteral("failed"), QStringLiteral("binary-deps-impact"), msg, msg); });
}

void AppController::setResearchBinaryTab(int tab)
{
    const int clamped = std::clamp(tab, 0, 3);
    if (researchBinaryTab_ == clamped)
        return;
    researchBinaryTab_ = clamped;
    emit researchAnalysisChanged();
}

} // namespace fs
