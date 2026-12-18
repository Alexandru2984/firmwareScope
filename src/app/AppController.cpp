#include "app/AppController.h"

#include "ai/Retrieval.h"
#include "app/HexView.h"
#include "app/VisualItems.h"
#include "tools/ToolManager.h"
#include "core/Hash.h"
#include "core/Version.h"
#include "extraction/Extraction.h"
#include "graph/RelationshipGraph.h"
#include "knowledge/Knowledge.h"
#include "reporting/Reporting.h"
#include "search/Search.h"

#include <QClipboard>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFuture>
#include <QGuiApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPalette>
#include <QPointer>
#include <QStandardPaths>
#include <QTranslator>
#include <QUuid>
#include <QWindow>
#include <QtConcurrent/QtConcurrentRun>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <functional>

namespace fs {
namespace {

QString trApp(const char *text)
{
    return QCoreApplication::translate("AppController", text);
}

void attachDialogToActiveWindow(QFileDialog &dialog)
{
    if (QWindow *active = QGuiApplication::focusWindow()) {
        dialog.setWindowModality(Qt::WindowModal);
        (void)dialog.winId();
        if (QWindow *dialogWindow = dialog.windowHandle())
            dialogWindow->setTransientParent(active);
    } else {
        dialog.setWindowModality(Qt::ApplicationModal);
    }
}

void setDialogInitialPath(QFileDialog &dialog, const QString &initial, bool selectSuggestedFile)
{
    const QString trimmed = initial.trimmed();
    if (trimmed.isEmpty())
        return;
    const QFileInfo fi(trimmed);
    if (fi.exists() && fi.isDir()) {
        dialog.setDirectory(trimmed);
        return;
    }
    const QString dir = fi.absolutePath();
    if (!dir.isEmpty())
        dialog.setDirectory(dir);
    if (selectSuggestedFile && !fi.fileName().isEmpty())
        dialog.selectFile(fi.fileName());
}

QString chooseOpenFile(const QString &title, const QString &initial, const QString &filter)
{
    QFileDialog dialog(nullptr, title);
    dialog.setAcceptMode(QFileDialog::AcceptOpen);
    dialog.setFileMode(QFileDialog::ExistingFile);
    dialog.setNameFilter(filter);
    setDialogInitialPath(dialog, initial, false);
    attachDialogToActiveWindow(dialog);
    if (dialog.exec() != QDialog::Accepted)
        return {};
    return dialog.selectedFiles().value(0);
}

QStringList chooseOpenFiles(const QString &title, const QString &initial, const QString &filter)
{
    QFileDialog dialog(nullptr, title);
    dialog.setAcceptMode(QFileDialog::AcceptOpen);
    dialog.setFileMode(QFileDialog::ExistingFiles);
    dialog.setNameFilter(filter);
    setDialogInitialPath(dialog, initial, false);
    attachDialogToActiveWindow(dialog);
    if (dialog.exec() != QDialog::Accepted)
        return {};
    return dialog.selectedFiles();
}

QString chooseSaveFile(const QString &title, const QString &initial, const QString &filter)
{
    QFileDialog dialog(nullptr, title);
    dialog.setAcceptMode(QFileDialog::AcceptSave);
    dialog.setFileMode(QFileDialog::AnyFile);
    dialog.setNameFilter(filter);
    dialog.setOption(QFileDialog::DontConfirmOverwrite, false);
    setDialogInitialPath(dialog, initial, true);
    attachDialogToActiveWindow(dialog);
    if (dialog.exec() != QDialog::Accepted)
        return {};
    return dialog.selectedFiles().value(0);
}

QString chooseDirectory(const QString &title, const QString &initial)
{
    QFileDialog dialog(nullptr, title);
    dialog.setFileMode(QFileDialog::Directory);
    dialog.setOption(QFileDialog::ShowDirsOnly, true);
    dialog.setAcceptMode(QFileDialog::AcceptOpen);
    setDialogInitialPath(dialog, initial, false);
    attachDialogToActiveWindow(dialog);
    if (dialog.exec() != QDialog::Accepted)
        return {};
    return dialog.selectedFiles().value(0);
}

QString byteSizeText(uint64_t size)
{
    if (size < 1024)
        return QStringLiteral("%1 B").arg(size);
    if (size < 1024ull * 1024)
        return QStringLiteral("%1 KiB").arg(QString::number(size / 1024.0, 'f', 1));
    return QStringLiteral("%1 MiB").arg(QString::number(size / (1024.0 * 1024.0), 'f', 2));
}

QString htmlEscape(const QString &s)
{
    return s.toHtmlEscaped();
}

bool parseHexOrDec(const QString &text, uint64_t defaultValue, uint64_t &out, bool hexDefault)
{
    QString t = text.trimmed();
    if (t.isEmpty()) {
        out = defaultValue;
        return true;
    }
    bool ok = false;
    if (t.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) {
        t = t.mid(2);
        out = t.toULongLong(&ok, 16);
    } else if (hexDefault) {
        out = t.toULongLong(&ok, 16);
    } else {
        out = t.toULongLong(&ok, 10);
    }
    return ok;
}

QVariantList fieldList(const QList<QPair<QString, QString>> &pairs)
{
    QVariantList list;
    list.reserve(pairs.size());
    for (const auto &[k, v] : pairs)
        list.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}});
    return list;
}

QVariantMap baseInspectorMap()
{
    QVariantMap m;
    m.insert(QStringLiteral("title"), QString());
    m.insert(QStringLiteral("subtitle"), QString());
    m.insert(QStringLiteral("badge"), QString());
    m.insert(QStringLiteral("fields"), QVariantList());
    m.insert(QStringLiteral("actions"), QVariantList());
    m.insert(QStringLiteral("noteEditor"), false);
    m.insert(QStringLiteral("noteKey"), QString());
    m.insert(QStringLiteral("noteText"), QString());
    m.insert(QStringLiteral("noteHint"), QString());
    m.insert(QStringLiteral("scope"), QString());
    m.insert(QStringLiteral("sourceIndex"), -1);
    m.insert(QStringLiteral("graphGuid"), QString());
    return m;
}

QVariantMap actionMap(const QString &id, const QString &label, bool primary = false, bool enabled = true)
{
    return QVariantMap{{QStringLiteral("id"), id}, {QStringLiteral("label"), label}, {QStringLiteral("primary"), primary}, {QStringLiteral("enabled"), enabled}};
}

QString execDisasmArch(const QString &archKey, QString &label)
{
    if (archKey == QStringLiteral("x64")) {
        label = QStringLiteral("x64");
        return QStringLiteral("x64");
    }
    if (archKey == QStringLiteral("x86")) {
        label = QStringLiteral("x86-32");
        return QStringLiteral("x86-32");
    }
    if (archKey == QStringLiteral("arm")) {
        label = QStringLiteral("arm");
        return QStringLiteral("arm");
    }
    if (archKey == QStringLiteral("thumb")) {
        label = QStringLiteral("thumb");
        return QStringLiteral("thumb");
    }
    if (archKey == QStringLiteral("arm64")) {
        label = QStringLiteral("arm64");
        return QStringLiteral("arm64");
    }
    label.clear();
    return {};
}

FirmwareNode *findDepexOwner(FirmwareNode *node)
{
    while (node && node->type != NodeType::File)
        node = node->parent;
    return node;
}

std::vector<ExecutableRecord> collectExecutableRecords(const FirmwareImage &image, const CancellationToken &token)
{
    std::vector<ExecutableRecord> out;
    if (!image.root)
        return out;
    if (image.detection.kind == FormatKind::Pe || image.detection.kind == FormatKind::Te || image.detection.kind == FormatKind::Elf) {
        token.throwIfCancelled();
        ExecutableInfo e = inspectExecutable(image.source->all(), token);
        if (e.valid)
            out.push_back({nullptr, std::move(e)});
        return out;
    }
    std::vector<FirmwareNode *> stack = {image.root.get()};
    while (!stack.empty() && out.size() < 256) {
        token.throwIfCancelled();
        FirmwareNode *n = stack.back();
        stack.pop_back();
        for (auto it = n->children.rbegin(); it != n->children.rend(); ++it)
            stack.push_back(it->get());
        if (n->type != NodeType::Section && n->type != NodeType::CompressedSection && n->type != NodeType::GuidDefinedSection)
            continue;
        if (!n->source || n->payloadSize() < 4 || n->payloadSize() > 64ULL * 1024 * 1024)
            continue;
        if (!n->source->inRange(n->payloadOffset(), n->payloadSize()))
            continue;
        const Bytes head = n->source->read(n->payloadOffset(), 4);
        const bool magic = (head[0] == 'M' && head[1] == 'Z') || (head[0] == 'V' && head[1] == 'Z') || (head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F');
        if (!magic)
            continue;
        ExecutableInfo e = inspectExecutable(n->source->read(n->payloadOffset(), n->payloadSize()), token);
        if (e.valid)
            out.push_back({n, std::move(e)});
    }
    return out;
}

QString excerptHtml(const std::shared_ptr<const ByteSource> &source, uint64_t changedStart, uint64_t changedLen)
{
    if (!source || source->size() == 0)
        return QStringLiteral("<div style=\"opacity:0.6\">(empty stream)</div>");
    const uint64_t total = source->size();
    uint64_t rowStart = 0;
    uint64_t highlightStart = 0;
    uint64_t highlightEnd = 0;
    uint64_t displayLen = 0;
    if (changedLen == 0) {
        const uint64_t anchor = std::min(changedStart, total);
        rowStart = (anchor >= 64 ? anchor - 64 : 0) & ~uint64_t(15);
        displayLen = std::min<uint64_t>(160, total - rowStart);
    } else {
        const uint64_t start = std::min(changedStart, total - 1);
        const uint64_t take = std::min<uint64_t>(changedLen, 160);
        const uint64_t windowStart = start >= 48 ? start - 48 : 0;
        rowStart = windowStart & ~uint64_t(15);
        highlightStart = start;
        highlightEnd = start + take;
        displayLen = std::min<uint64_t>(total - rowStart, (highlightEnd - rowStart) + 48 + (highlightEnd - rowStart) % 16);
    }
    QString html = QStringLiteral("<div style=\"font-family:'DejaVu Sans Mono','Courier New',monospace; font-size:12px; line-height:1.5; white-space:pre; color:inherit;\">");
    for (uint64_t row = rowStart; row < rowStart + displayLen; row += 16) {
        const uint64_t len = std::min<uint64_t>(16, std::min(total - row, rowStart + displayLen - row));
        const Bytes bytes = source->read(row, len);
        QString line = QStringLiteral("<span style=\"opacity:0.60\">%1</span>  ").arg(formatOffset(row));
        QString ascii = QStringLiteral("  ");
        for (uint64_t k = 0; k < len; ++k) {
            const uint64_t off = row + k;
            const bool hl = changedLen > 0 && off >= highlightStart && off < highlightEnd;
            const QString hexPair = QStringLiteral("%1").arg(bytes[static_cast<size_t>(k)], 2, 16, QLatin1Char('0')).toUpper();
            if (hl) {
                line += QStringLiteral("<span style=\"background-color:#d97706;color:#111827;font-weight:700;\">") + hexPair + QStringLiteral("</span> ");
            } else {
                line += hexPair + QLatin1Char(' ');
            }
            const uint8_t b = bytes[static_cast<size_t>(k)];
            QString ch = (b >= 0x20 && b <= 0x7E) ? QString(QChar(b)).toHtmlEscaped() : QStringLiteral(".");
            if (hl)
                ascii += QStringLiteral("<span style=\"background-color:#d97706;color:#111827;font-weight:700;\">") + ch + QStringLiteral("</span>");
            else
                ascii += ch;
        }
        html += line + QLatin1Char('\n') + ascii + QLatin1Char('\n');
        if (len < 16)
            break;
    }
    if (changedLen > 160)
        html += QStringLiteral("<span style=\"opacity:0.6\">... changed region truncated in this preview (first 160 bytes highlighted) ...</span>\n");
    html += QStringLiteral("</div>");
    return html;
}

QString dependencyGraphSvg(const QVariantMap &graph)
{
    struct N {
        QString id, name, guid;
        double x = 0, y = 0, w = 230, h = 62;
        bool unresolved = false, cycle = false;
        int files = 0;
    };
    std::vector<N> nodes;
    for (const QVariant &v : graph.value(QStringLiteral("nodes")).toList()) {
        const QVariantMap m = v.toMap();
        N n;
        n.id = m.value(QStringLiteral("id")).toString();
        n.name = m.value(QStringLiteral("name")).toString();
        n.guid = m.value(QStringLiteral("guid")).toString();
        n.x = m.value(QStringLiteral("x")).toDouble();
        n.y = m.value(QStringLiteral("y")).toDouble();
        n.w = m.value(QStringLiteral("w"), 230.0).toDouble();
        n.h = m.value(QStringLiteral("h"), 62.0).toDouble();
        n.unresolved = m.value(QStringLiteral("unresolved")).toBool();
        n.cycle = m.value(QStringLiteral("cycle")).toBool();
        n.files = m.value(QStringLiteral("fileCount")).toInt();
        nodes.push_back(n);
    }
    double maxX = 0, maxY = 0;
    for (const N &n : nodes) {
        maxX = std::max(maxX, n.x + n.w);
        maxY = std::max(maxY, n.y + n.h);
    }
    const int width = static_cast<int>(std::max(320.0, maxX + 40.0));
    const int height = static_cast<int>(std::max(160.0, maxY + 50.0));
    auto findNode = [&](const QString &id) -> const N * {
        for (const N &n : nodes)
            if (n.id == id)
                return &n;
        return nullptr;
    };
    QString svg = QStringLiteral("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"%1\" height=\"%2\" viewBox=\"0 0 %1 %2\">\n").arg(width).arg(height);
    svg += QStringLiteral("<defs><marker id=\"arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\"><path d=\"M 0 0 L 10 5 L 0 10 z\" fill=\"#549aa8\"/></marker></defs>\n");
    svg += QStringLiteral("<rect width=\"100%\" height=\"100%\" fill=\"#0b1117\"/>\n");
    svg += QStringLiteral("<text x=\"20\" y=\"24\" fill=\"#9fb0c0\" font-family=\"DejaVu Sans, Arial, sans-serif\" font-size=\"12\">FirmwareScope dependency graph - static dependency-expression references; no execution order is inferred.</text>\n");
    for (const QVariant &v : graph.value(QStringLiteral("edges")).toList()) {
        const QVariantMap e = v.toMap();
        const N *a = findNode(e.value(QStringLiteral("from")).toString());
        const N *b = findNode(e.value(QStringLiteral("to")).toString());
        if (!a || !b)
            continue;
        const QString kind = e.value(QStringLiteral("kind")).toString();
        const QString color = kind == QStringLiteral("cycle") ? QStringLiteral("#ff6b6b") : QStringLiteral("#549aa8");
        const double x1 = a->x + a->w, y1 = a->y + a->h / 2.0, x2 = b->x, y2 = b->y + b->h / 2.0;
        const double dx = std::max(30.0, std::abs(x2 - x1) * 0.45);
        svg += QStringLiteral("<path d=\"M %1 %2 C %3 %2, %4 %5, %6 %5\" fill=\"none\" stroke=\"%7\" stroke-width=\"1.6\" marker-end=\"url(#arrow)\"/>\n")
                   .arg(x1, 0, 'f', 1)
                   .arg(y1, 0, 'f', 1)
                   .arg(x1 + dx, 0, 'f', 1)
                   .arg(x2 - dx, 0, 'f', 1)
                   .arg(y2, 0, 'f', 1)
                   .arg(x2, 0, 'f', 1)
                   .arg(color);
    }
    for (const N &n : nodes) {
        const QString border = n.unresolved ? QStringLiteral("#f0a63a") : n.cycle ? QStringLiteral("#ff6b6b")
                                                                                  : QStringLiteral("#335a66");
        const QString fill = n.unresolved ? QStringLiteral("#3a2a16") : n.cycle ? QStringLiteral("#3a1d20")
                                                                                : QStringLiteral("#14222c");
        svg += QStringLiteral("<rect x=\"%1\" y=\"%2\" width=\"%3\" height=\"%4\" rx=\"6\" fill=\"%5\" stroke=\"%6\" stroke-width=\"1.2\"/>\n")
                   .arg(n.x, 0, 'f', 1)
                   .arg(n.y, 0, 'f', 1)
                   .arg(n.w, 0, 'f', 1)
                   .arg(n.h, 0, 'f', 1)
                   .arg(fill, border);
        const QString title = htmlEscape(n.name.isEmpty() ? n.guid : n.name).left(40);
        const QString sub = n.unresolved ? QStringLiteral("Unresolved reference") : n.guid;
        const QString meta = QStringLiteral("%1 file(s)%2%3").arg(std::max(1, n.files)).arg(n.cycle ? QStringLiteral(" | cycle") : QString()).arg(n.unresolved ? QStringLiteral(" | no matching file") : QString());
        svg += QStringLiteral("<text x=\"%1\" y=\"%2\" fill=\"#e6edf3\" font-family=\"DejaVu Sans, Arial, sans-serif\" font-size=\"12\" font-weight=\"bold\">%3</text>\n").arg(n.x + 9, 0, 'f', 1).arg(n.y + 19, 0, 'f', 1).arg(title);
        svg += QStringLiteral("<text x=\"%1\" y=\"%2\" fill=\"#93a6b8\" font-family=\"DejaVu Sans Mono, monospace\" font-size=\"9\">%3</text>\n").arg(n.x + 9, 0, 'f', 1).arg(n.y + 34, 0, 'f', 1).arg(htmlEscape(sub.left(34)));
        svg += QStringLiteral("<text x=\"%1\" y=\"%2\" fill=\"#93a6b8\" font-family=\"DejaVu Sans, Arial, sans-serif\" font-size=\"9\">%3</text>\n").arg(n.x + 9, 0, 'f', 1).arg(n.y + 49, 0, 'f', 1).arg(htmlEscape(meta));
    }
    svg += QStringLiteral("</svg>\n");
    return svg;
}

QVariantMap makeReportResult(const std::shared_ptr<const ByteSource> &source, const QString &path, const QString &sha, const QString &name,
                             ReportFormat format, QString *error)
{
    QVariantMap out;
    ParseOptions po;
    auto image = parseFirmware(source, po);
    AcpiScanResult acpi = scanAcpiInFirmware(*image);
    std::vector<ExecutableInfo> exes;
    std::vector<ExecutableRecord> recs = collectExecutableRecords(*image, {});
    for (const ExecutableRecord &r : recs)
        exes.push_back(r.info);
    EntropyResult entropy = computeEntropy(*source, EntropyOptions{4096});
    StringScanResult strings = extractStrings(*source, StringOptions{}, {});
    SignatureScanResult signatures = scanSignatures(*source, SignatureOptions{}, {});
    StatisticsResult stats = computeStatistics(*source, StatisticsOptions{}, {});
    ReviewInputs ri;
    ri.image = image.get();
    ri.acpi = &acpi;
    ri.executables = &exes;
    if (entropy.ok)
        ri.entropy = &entropy;
    std::vector<Finding> findings = buildSecurityReview(ri);
    ReportInput in;
    in.imageLabel = name;
    in.imagePath = path;
    in.sha256 = sha;
    in.image = image.get();
    in.acpi = &acpi;
    in.executables = &exes;
    in.entropy = &entropy;
    in.strings = &strings;
    in.signatures = &signatures;
    in.statistics = &stats;
    in.findings = &findings;
    QString err;
    const QByteArray bytes = renderReport(in, format, {}, &err);
    if (!err.isEmpty()) {
        if (error)
            *error = err;
        return out;
    }
    out.insert(QStringLiteral("bytes"), bytes);
    out.insert(QStringLiteral("imageSha256"), sha);
    return out;
}

const QStringList kRawDiffRoles = {
    QStringLiteral("index"),
    QStringLiteral("kind"),
    QStringLiteral("kindLabel"),
    QStringLiteral("offsetA"),
    QStringLiteral("offsetB"),
    QStringLiteral("lengthA"),
    QStringLiteral("lengthB"),
    QStringLiteral("summary"),
};
const QStringList kStructDiffRoles = {
    QStringLiteral("index"),
    QStringLiteral("kind"),
    QStringLiteral("kindLabel"),
    QStringLiteral("category"),
    QStringLiteral("nodeType"),
    QStringLiteral("name"),
    QStringLiteral("guid"),
    QStringLiteral("details"),
    QStringLiteral("oldOffset"),
    QStringLiteral("newOffset"),
    QStringLiteral("oldSize"),
    QStringLiteral("newSize"),
    QStringLiteral("confidence"),
    QStringLiteral("depth"),
};
const QStringList kDisasmRoles = {
    QStringLiteral("index"),
    QStringLiteral("address"),
    QStringLiteral("bytes"),
    QStringLiteral("mnemonic"),
    QStringLiteral("operands"),
    QStringLiteral("branch"),
    QStringLiteral("call"),
    QStringLiteral("indirect"),
    QStringLiteral("target"),
    QStringLiteral("offset"),
    QStringLiteral("annotation"),
};
const QStringList kGhidraCompareRoles = {
    QStringLiteral("index"),
    QStringLiteral("kind"),
    QStringLiteral("kindLabel"),
    QStringLiteral("oldName"),
    QStringLiteral("newName"),
    QStringLiteral("oldEntry"),
    QStringLiteral("newEntry"),
    QStringLiteral("oldOffset"),
    QStringLiteral("newOffset"),
    QStringLiteral("confidence"),
    QStringLiteral("details"),
    QStringLiteral("pseudocodeChanged"),
    QStringLiteral("instructionsChanged"),
};
const QStringList kAssistantMessageRoles = {
    QStringLiteral("role"),
    QStringLiteral("text"),
    QStringLiteral("model"),
    QStringLiteral("status"),
    QStringLiteral("error"),
    QStringLiteral("evidenceValid"),
    QStringLiteral("evidenceInvalid"),
    QStringLiteral("evidenceTitles"),
    QStringLiteral("durationText"),
    QStringLiteral("time"),
};
const QStringList kAssistantEvidenceRoles = {QStringLiteral("id"), QStringLiteral("title"), QStringLiteral("valid"),
                                             QStringLiteral("kind"), QStringLiteral("confidence"), QStringLiteral("preview")};
const QStringList kProjectImageRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("label"),
    QStringLiteral("path"),
    QStringLiteral("sha256"),
    QStringLiteral("size"),
    QStringLiteral("status"),
    QStringLiteral("linked"),
    QStringLiteral("shortSha"),
};
const QStringList kProjectBookmarkRoles = {QStringLiteral("index"), QStringLiteral("id"), QStringLiteral("imageSha"), QStringLiteral("imageLabel"), QStringLiteral("nodeKey"), QStringLiteral("label")};
const QStringList kProjectNoteRoles = {QStringLiteral("index"), QStringLiteral("id"), QStringLiteral("imageSha"), QStringLiteral("imageLabel"), QStringLiteral("nodeKey"), QStringLiteral("text")};
const QStringList kProjectGuidRoles = {QStringLiteral("index"), QStringLiteral("id"), QStringLiteral("guid"), QStringLiteral("label"), QStringLiteral("source")};
const QStringList kProjectSearchRoles = {QStringLiteral("index"), QStringLiteral("id"), QStringLiteral("name"), QStringLiteral("query"), QStringLiteral("mode")};
const QStringList kExportHistoryRoles = {QStringLiteral("index"), QStringLiteral("id"), QStringLiteral("imageSha"), QStringLiteral("format"), QStringLiteral("path"), QStringLiteral("exportedAt")};
const QStringList kKnowledgeRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("imageSha"),
    QStringLiteral("shortSha"),
    QStringLiteral("kind"),
    QStringLiteral("name"),
    QStringLiteral("stableKey"),
    QStringLiteral("navTarget"),
    QStringLiteral("preview"),
    QStringLiteral("createdAt"),
};

} // namespace

// ---------------------------------------------------------------------------
// Background job manager
// ---------------------------------------------------------------------------

class JobManager : public QObject {
    Q_OBJECT
public:
    struct Job {
        int id = 0;
        QString title;
        QString tag;
        QString state = QStringLiteral("running");
        int progress = 0;
        QString message;
        CancellationToken token;
        QFuture<void> future;
        std::function<void()> onSuccess;
        std::function<void(const QString &)> onError;
    };

    explicit JobManager(QObject *parent = nullptr)
        : QObject(parent) {}
    ~JobManager() override { shutdown(); }

    int start(const QString &title, const QString &tag,
              std::function<void(const CancellationToken &, const std::function<void(int, const QString &)> &)> work,
              std::function<void()> onSuccess, std::function<void(const QString &)> onError)
    {
        auto job = std::make_shared<Job>();
        job->id = nextId_++;
        job->title = title;
        job->tag = tag;
        job->message = tr("Running...");
        job->onSuccess = std::move(onSuccess);
        job->onError = std::move(onError);
        jobs_.insert(job->id, job);
        order_.append(job->id);
        QPointer<JobManager> self(this);
        job->future = QtConcurrent::run([job, work = std::move(work), self]() {
            QString err;
            bool cancelledFlag = false;
            try {
                work(job->token, [job, self](int pct, const QString &msg) {
                    if (!self)
                        return;
                    QMetaObject::invokeMethod(self, [self, job, pct, msg]() {
                        if (!self)
                            return;
                        job->progress = std::clamp(pct, 0, 100);
                        if (!msg.isEmpty())
                            job->message = msg;
                        emit self->jobsChanged(); }, Qt::QueuedConnection);
                });
            } catch (const Cancelled &) {
                cancelledFlag = true;
            } catch (const std::exception &e) {
                err = QString::fromUtf8(e.what());
            } catch (...) {
                err = QStringLiteral("Unknown worker failure");
            }
            if (!self)
                return;
            QMetaObject::invokeMethod(self, [self, job, cancelledFlag, err]() {
                if (self)
                    self->complete(job, cancelledFlag, err); }, Qt::QueuedConnection);
        });
        emit busyChanged(activeCount());
        emit jobsChanged();
        return job->id;
    }

    void cancel(int id)
    {
        const auto it = jobs_.find(id);
        if (it == jobs_.end())
            return;
        auto job = it.value();
        if (job->state == QStringLiteral("running") || job->state == QStringLiteral("cancelling")) {
            job->state = QStringLiteral("cancelling");
            job->token.cancel();
            emit jobsChanged();
        }
    }

    void cancelByTag(const QString &tag)
    {
        if (tag.isEmpty())
            return;
        QStringList ids;
        for (auto &job : jobs_) {
            if (job->tag == tag && (job->state == QStringLiteral("running") || job->state == QStringLiteral("cancelling")))
                ids << QString::number(job->id);
        }
        for (const QString &id : ids)
            cancel(id.toInt());
    }

    void shutdown()
    {
        if (shuttingDown_)
            return;
        shuttingDown_ = true;
        std::vector<QFuture<void>> futures;
        for (auto &job : jobs_) {
            job->token.cancel();
            futures.push_back(job->future);
        }
        for (QFuture<void> &f : futures) {
            if (f.isRunning() || !f.isFinished())
                f.waitForFinished();
        }
        jobs_.clear();
        order_.clear();
    }

    [[nodiscard]] int activeCount() const
    {
        int count = 0;
        for (const auto &job : jobs_) {
            if (job->state == QStringLiteral("running") || job->state == QStringLiteral("cancelling"))
                ++count;
        }
        return count;
    }

    [[nodiscard]] QVariantList snapshot(int maxCount = 48, const QString &filterText = QString(),
                                        const QString &filterState = QStringLiteral("all")) const
    {
        QVariantList out;
        const QString needle = filterText.trimmed();
        int listed = 0;
        for (auto it = order_.rbegin(); it != order_.rend() && listed < maxCount; ++it) {
            const auto jt = jobs_.find(*it);
            if (jt == jobs_.end())
                continue;
            const auto &job = jt.value();
            if (filterState == QStringLiteral("active")) {
                if (job->state != QStringLiteral("running") && job->state != QStringLiteral("cancelling"))
                    continue;
            } else if (filterState == QStringLiteral("finished")) {
                if (job->state == QStringLiteral("running") || job->state == QStringLiteral("cancelling"))
                    continue;
            } else if (filterState != QStringLiteral("all") && !filterState.isEmpty() && job->state != filterState) {
                continue;
            }
            if (!needle.isEmpty() && !job->title.contains(needle, Qt::CaseInsensitive) &&
                !job->tag.contains(needle, Qt::CaseInsensitive) && !job->message.contains(needle, Qt::CaseInsensitive))
                continue;
            QVariantMap m;
            m.insert(QStringLiteral("id"), job->id);
            m.insert(QStringLiteral("title"), job->title);
            m.insert(QStringLiteral("tag"), job->tag);
            m.insert(QStringLiteral("state"), job->state);
            m.insert(QStringLiteral("cancellable"), job->state == QStringLiteral("running") || job->state == QStringLiteral("cancelling"));
            m.insert(QStringLiteral("progress"), job->progress);
            m.insert(QStringLiteral("message"), job->message);
            out.append(m);
            ++listed;
        }
        return out;
    }

    [[nodiscard]] bool isCancelled(const QString &err) const { return err == QStringLiteral("__fs_cancelled__"); }

signals:
    void jobsChanged();
    void busyChanged(int activeCount);

private:
    void complete(const std::shared_ptr<Job> &job, bool cancelledFlag, const QString &err)
    {
        if (shuttingDown_)
            return;
        const auto it = jobs_.find(job->id);
        if (it == jobs_.end() || it.value() != job)
            return;
        const bool cancelled = cancelledFlag || job->token.cancelled() || job->state == QStringLiteral("cancelling");
        if (cancelled) {
            job->state = QStringLiteral("cancelled");
            job->message = tr("Cancelled");
        } else if (!err.isEmpty()) {
            job->state = QStringLiteral("failed");
            job->message = err.left(260);
        } else {
            job->state = QStringLiteral("done");
            job->progress = 100;
            job->message = tr("Completed");
        }
        emit busyChanged(activeCount());
        emit jobsChanged();
        // Callbacks may start new jobs; keep the job alive locally.
        if (cancelled) {
            if (job->onError)
                job->onError(QStringLiteral("__fs_cancelled__"));
        } else if (!err.isEmpty()) {
            if (job->onError)
                job->onError(err);
        } else if (job->onSuccess) {
            job->onSuccess();
        }
        // Bound job history.
        while (order_.size() > 128) {
            const int oldest = order_.first();
            const auto jt = jobs_.find(oldest);
            if (jt != jobs_.end() && (jt.value()->state == QStringLiteral("running") || jt.value()->state == QStringLiteral("cancelling")))
                break;
            order_.removeFirst();
            jobs_.remove(oldest);
        }
    }

    QHash<int, std::shared_ptr<Job>> jobs_;
    QList<int> order_;
    int nextId_ = 1;
    bool shuttingDown_ = false;
};

// ---------------------------------------------------------------------------
// AppController lifecycle and settings
// ---------------------------------------------------------------------------

AppController::AppController(QObject *parent)
    : QObject(parent)
{
    jobs_ = std::make_unique<JobManager>(nullptr);
    connect(jobs_.get(), &JobManager::jobsChanged, this, &AppController::jobsChanged);
    connect(jobs_.get(), &JobManager::busyChanged, this, [this](int count) {
        if (busyJobs_ == count)
            return;
        busyJobs_ = count;
        emit busyChanged();
    });

    rawDiffModel_ = new RecordListModel(kRawDiffRoles, this);
    structDiffModel_ = new RecordListModel(kStructDiffRoles, this);
    structDiffProxy_ = new SearchFilterProxy(this);
    structDiffProxy_->setSource(structDiffModel_);
    disasmModel_ = new RecordListModel(kDisasmRoles, this);
    ghidraCompareModel_ = new RecordListModel(kGhidraCompareRoles, this);
    ghidraCompareProxy_ = new SearchFilterProxy(this);
    ghidraCompareProxy_->setSource(ghidraCompareModel_);

    assistantModel_ = new RecordListModel(kAssistantMessageRoles, this);
    assistantEvidenceModel_ = new RecordListModel(kAssistantEvidenceRoles, this);
    projectImagesModel_ = new RecordListModel(kProjectImageRoles, this);
    projectBookmarksModel_ = new RecordListModel(kProjectBookmarkRoles, this);
    projectNotesModel_ = new RecordListModel(kProjectNoteRoles, this);
    projectGuidModel_ = new RecordListModel(kProjectGuidRoles, this);
    projectSearchesModel_ = new RecordListModel(kProjectSearchRoles, this);
    exportHistoryModel_ = new RecordListModel(kExportHistoryRoles, this);
    knowledgeModel_ = new RecordListModel(kKnowledgeRoles, this);

    loadSettings();
    refreshTheme();
    applyLanguageTranslator();
    if (QGuiApplication *gui = qobject_cast<QGuiApplication *>(QCoreApplication::instance())) {
        connect(gui, &QGuiApplication::paletteChanged, this, [this](const QPalette &) {
            if (themeMode_ == QStringLiteral("system")) {
                refreshTheme();
                emit themeChanged();
            }
        });
    }

    aiClient_ = new AiClient(this);
    connect(aiClient_, &AiClient::streamDelta, this, [this](const QString &delta) {
        ImageDocument *doc = activeDocument();
        if (!doc || streamingRow_ < 0)
            return;
        const QVariantMap rec = assistantModel_->recordAt(streamingRow_);
        const QString text = rec.value(QStringLiteral("text")).toString() + delta;
        assistantModel_->updateRecord(streamingRow_, QVariantMap{{QStringLiteral("text"), text}});
        if (streamingRow_ < doc->chatHistory_.size())
            doc->chatHistory_[streamingRow_][QStringLiteral("text")] = text;
    });
    connect(aiClient_, &AiClient::finished, this, [this](const AiResponse &response) {
        aiBusy_ = false;
        emit aiBusyChanged();
        ImageDocument *doc = activeDocument();
        if (streamingRow_ >= 0) {
            QVariantMap rec = assistantModel_->recordAt(streamingRow_);
            if (response.ok) {
                rec.insert(QStringLiteral("text"), response.content);
                rec.insert(QStringLiteral("status"), QStringLiteral("done"));
                rec.insert(QStringLiteral("error"), QString());
                rec.insert(QStringLiteral("model"), response.model);
                rec.insert(QStringLiteral("durationText"),
                           trApp("%1 ms%2").arg(response.durationMs).arg(response.completionTokens >= 0 ? trApp(" | %1 completion tokens").arg(response.completionTokens) : QString()));
                QStringList invalidList;
                const QStringList valid = validateEvidenceReferences(response.content, pendingBundle_, &invalidList);
                rec.insert(QStringLiteral("evidenceValid"), valid);
                rec.insert(QStringLiteral("evidenceInvalid"), invalidList);
                aiLastStats_ = rec.value(QStringLiteral("durationText")).toString();
                aiLastError_.clear();
                recordTimeline(QStringLiteral("ai"), trApp("Local AI response received"),
                               trApp("%1 · %2 citation(s) valid · %3 invalid").arg(response.model).arg(valid.size()).arg(invalidList.size()));
                QList<QVariantMap> evidenceRows;
                for (const QString &id : valid) {
                    evidenceRows.append(QVariantMap{
                        {QStringLiteral("id"), id},
                        {QStringLiteral("title"), pendingBundle_.evidenceTitles.value(id, trApp("Unresolved evidence reference"))},
                        {QStringLiteral("valid"), true},
                        {QStringLiteral("kind"), pendingBundle_.evidenceTypes.value(id, QStringLiteral("context"))},
                        {QStringLiteral("confidence"), pendingBundle_.evidenceConfidences.value(id, QStringLiteral("unverified"))},
                        {QStringLiteral("preview"), pendingBundle_.evidencePreviews.value(id)},
                    });
                }
                for (const QString &id : invalidList) {
                    evidenceRows.append(QVariantMap{
                        {QStringLiteral("id"), id},
                        {QStringLiteral("title"), trApp("Citation not present in the supplied context")},
                        {QStringLiteral("valid"), false},
                        {QStringLiteral("kind"), QStringLiteral("invalid_citation")},
                        {QStringLiteral("confidence"), QStringLiteral("unverified")},
                        {QStringLiteral("preview"), trApp("The model cited an evidence ID that was not present in the supplied bounded context.")},
                    });
                }
                assistantEvidenceModel_->setRecords(evidenceRows);
                if (doc && aiSaveToProject_ && project_.isOpen() && doc->projectImageId > 0) {
                    QString err;
                    if (!project_.addAiMessage(doc->sha256_, QStringLiteral("assistant"), response.content, response.model, &err)) {
                        showMessage(QStringLiteral("warning"), err);
                    }
                }
            } else {
                const QString state = response.cancelled ? QStringLiteral("cancelled") : QStringLiteral("error");
                rec.insert(QStringLiteral("status"), state);
                rec.insert(QStringLiteral("error"), response.error);
                rec.insert(QStringLiteral("durationText"), trApp("%1 ms").arg(response.durationMs));
                if (!response.content.isEmpty() && (rec.value(QStringLiteral("text")).toString().isEmpty() || response.content.size() > rec.value(QStringLiteral("text")).toString().size())) {
                    rec.insert(QStringLiteral("text"), response.content);
                    QStringList invalidList;
                    const QStringList valid = validateEvidenceReferences(response.content, pendingBundle_, &invalidList);
                    rec.insert(QStringLiteral("evidenceValid"), valid);
                    rec.insert(QStringLiteral("evidenceInvalid"), invalidList);
                }
                aiLastError_ = response.error;
                aiLastStats_.clear();
            }
            assistantModel_->updateRecord(streamingRow_, rec);
            if (doc && streamingRow_ < doc->chatHistory_.size()) {
                if (!response.ok) {
                    doc->chatHistory_[streamingRow_][QStringLiteral("text")] = rec.value(QStringLiteral("text")).toString();
                }
                doc->chatHistory_[streamingRow_][QStringLiteral("status")] = rec.value(QStringLiteral("status")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("error")] = rec.value(QStringLiteral("error")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("durationText")] = rec.value(QStringLiteral("durationText")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("evidenceValid")] = rec.value(QStringLiteral("evidenceValid"));
                doc->chatHistory_[streamingRow_][QStringLiteral("evidenceInvalid")] = rec.value(QStringLiteral("evidenceInvalid"));
            }
        }
        streamingRow_ = -1;
        updateAssistantStatus();
        emit assistantChanged();
        updateInspector();
    });
    connect(aiClient_, &AiClient::modelsFetched, this, [this](const QStringList &models, const QString &error) {
        aiModels_.clear();
        for (const QString &m : models)
            aiModels_.append(m);
        if (!error.isEmpty()) {
            aiLastError_ = error;
        } else {
            aiLastError_.clear();
            if (aiModelName_.isEmpty() && !models.isEmpty()) {
                aiModelName_ = models.first();
                saveSetting(QStringLiteral("ai/model"), aiModelName_);
                emit aiSettingsChanged();
            }
        }
        emit aiModelsChanged();
        updateAssistantStatus();
        emit assistantChanged();
    });

    refreshProjectModels();
    updateAssistantStatus();
    updateInspector();
    checkGhidraInstallation();
    refreshManagedTools();
}

AppController::~AppController()
{
    if (jobs_)
        jobs_->shutdown();
    for (ImageDocument *doc : documents_) {
        if (doc)
            doc->closed = true;
    }
    documents_.clear();
}

void AppController::loadSettings()
{
    themeMode_ = settings_.value(QStringLiteral("ui/theme"), QStringLiteral("dark")).toString();
    if (themeMode_ != QStringLiteral("dark") && themeMode_ != QStringLiteral("light") && themeMode_ != QStringLiteral("system"))
        themeMode_ = QStringLiteral("dark");
    language_ = settings_.value(QStringLiteral("ui/language"), QStringLiteral("en")).toString();
    if (language_ != QStringLiteral("ro"))
        language_ = QStringLiteral("en");
    bytesPerRow_ = std::clamp(settings_.value(QStringLiteral("hex/bytesPerRow"), 16).toInt(), 4, 64);
    grouping_ = std::clamp(settings_.value(QStringLiteral("hex/grouping"), 1).toInt(), 1, 32);
    sidebarWidth_ = std::clamp(settings_.value(QStringLiteral("ui/sidebarWidth"), 214).toInt(), 176, 380);
    inspectorWidth_ = std::clamp(settings_.value(QStringLiteral("ui/inspectorWidth"), 342).toInt(), 260, 620);
    dockHeight_ = std::clamp(settings_.value(QStringLiteral("ui/dockHeight"), 164).toInt(), 72, 340);
    aiProvider_ = settings_.value(QStringLiteral("ai/provider"), QStringLiteral("ollama")).toString();
    aiEndpoint_ = settings_.value(QStringLiteral("ai/endpoint"), QStringLiteral("http://127.0.0.1:11434")).toString();
    aiModelName_ = settings_.value(QStringLiteral("ai/model"), QString()).toString();
    aiContextBudget_ = std::clamp(settings_.value(QStringLiteral("ai/contextBudget"), 4096).toInt(), 64, 32768);
    aiMaxTokens_ = std::clamp(settings_.value(QStringLiteral("ai/maxTokens"), 512).toInt(), 1, 8192);
    aiTimeoutMs_ = std::clamp(settings_.value(QStringLiteral("ai/timeoutMs"), 180000).toInt(), 1000, 600000);
    aiTemperature_ = std::clamp(settings_.value(QStringLiteral("ai/temperature"), 0.2).toDouble(), 0.0, 2.0);
    aiStreaming_ = settings_.value(QStringLiteral("ai/streaming"), true).toBool();
    aiSaveToProject_ = settings_.value(QStringLiteral("ai/saveToProject"), false).toBool();
    ghidraInstallDir_ = settings_.value(QStringLiteral("ghidra/installDir"), QString()).toString();
}

void AppController::saveSetting(const QString &key, const QVariant &value)
{
    settings_.setValue(key, value);
}

void AppController::refreshTheme()
{
    bool dark = themeMode_ == QStringLiteral("dark");
    if (themeMode_ == QStringLiteral("system")) {
        const QPalette pal = QGuiApplication::palette();
        dark = pal.color(QPalette::Window).lightness() < 128;
    }
    QVariantMap t;
    if (dark) {
        t.insert(QStringLiteral("dark"), true);
        t.insert(QStringLiteral("bg"), QStringLiteral("#0b1117"));
        t.insert(QStringLiteral("surface"), QStringLiteral("#101922"));
        t.insert(QStringLiteral("surface2"), QStringLiteral("#14202b"));
        t.insert(QStringLiteral("surface3"), QStringLiteral("#1a2835"));
        t.insert(QStringLiteral("border"), QStringLiteral("#223240"));
        t.insert(QStringLiteral("borderStrong"), QStringLiteral("#30465a"));
        t.insert(QStringLiteral("text"), QStringLiteral("#e6edf3"));
        t.insert(QStringLiteral("muted"), QStringLiteral("#8fa2b5"));
        t.insert(QStringLiteral("faint"), QStringLiteral("#5f7387"));
        t.insert(QStringLiteral("accent"), QStringLiteral("#f0a63a"));
        t.insert(QStringLiteral("accentText"), QStringLiteral("#1a1206"));
        t.insert(QStringLiteral("secondary"), QStringLiteral("#3cc8b4"));
        t.insert(QStringLiteral("success"), QStringLiteral("#4cc38a"));
        t.insert(QStringLiteral("warning"), QStringLiteral("#f0a63a"));
        t.insert(QStringLiteral("danger"), QStringLiteral("#ff6b6b"));
        t.insert(QStringLiteral("selection"), QStringLiteral("#1c3a4a"));
        t.insert(QStringLiteral("derived"), QStringLiteral("#b58cd8"));
    } else {
        t.insert(QStringLiteral("dark"), false);
        t.insert(QStringLiteral("bg"), QStringLiteral("#ece8df"));
        t.insert(QStringLiteral("surface"), QStringLiteral("#f8f5ee"));
        t.insert(QStringLiteral("surface2"), QStringLiteral("#f1ece1"));
        t.insert(QStringLiteral("surface3"), QStringLiteral("#e7e0d2"));
        t.insert(QStringLiteral("border"), QStringLiteral("#d0c7b6"));
        t.insert(QStringLiteral("borderStrong"), QStringLiteral("#b3a892"));
        t.insert(QStringLiteral("text"), QStringLiteral("#18232d"));
        t.insert(QStringLiteral("muted"), QStringLiteral("#556575"));
        t.insert(QStringLiteral("faint"), QStringLiteral("#7c8a97"));
        t.insert(QStringLiteral("accent"), QStringLiteral("#b45309"));
        t.insert(QStringLiteral("accentText"), QStringLiteral("#fffaf0"));
        t.insert(QStringLiteral("secondary"), QStringLiteral("#0f766e"));
        t.insert(QStringLiteral("success"), QStringLiteral("#15803d"));
        t.insert(QStringLiteral("warning"), QStringLiteral("#b45309"));
        t.insert(QStringLiteral("danger"), QStringLiteral("#b91c1c"));
        t.insert(QStringLiteral("selection"), QStringLiteral("#dbe9e6"));
        t.insert(QStringLiteral("derived"), QStringLiteral("#6d28d9"));
    }
    t.insert(QStringLiteral("monoFont"), QStringLiteral("DejaVu Sans Mono"));
    t.insert(QStringLiteral("uiFont"), QStringLiteral("DejaVu Sans"));
    theme_ = t;
}

void AppController::applyLanguageTranslator()
{
    if (translator_) {
        QCoreApplication::removeTranslator(translator_);
        translator_->deleteLater();
        translator_ = nullptr;
    }
    if (language_ == QStringLiteral("ro")) {
        auto *tr = new QTranslator(this);
        if (tr->load(QStringLiteral(":/i18n/firmwareScope_ro.qm"))) {
            QCoreApplication::installTranslator(tr);
            translator_ = tr;
        } else {
            delete tr;
        }
    }
}

void AppController::setThemeMode(const QString &mode)
{
    const QString m = mode.trimmed().toLower();
    if (m != QStringLiteral("dark") && m != QStringLiteral("light") && m != QStringLiteral("system"))
        return;
    if (themeMode_ == m)
        return;
    themeMode_ = m;
    saveSetting(QStringLiteral("ui/theme"), m);
    refreshTheme();
    emit themeModeChanged();
    emit themeChanged();
}

void AppController::setLanguage(const QString &language)
{
    const QString lang = language.trimmed().toLower() == QStringLiteral("ro") ? QStringLiteral("ro") : QStringLiteral("en");
    if (language_ == lang)
        return;
    language_ = lang;
    saveSetting(QStringLiteral("ui/language"), lang);
    applyLanguageTranslator();
    emit languageChanged();
    emit languageChangeRequested();
    updateAssistantStatus();
    updateInspector();
}

void AppController::setBytesPerRow(int value)
{
    const int v = std::clamp(value, 4, 64);
    if (v == bytesPerRow_)
        return;
    bytesPerRow_ = v;
    saveSetting(QStringLiteral("hex/bytesPerRow"), v);
    emit bytesPerRowChanged();
}

void AppController::setGrouping(int value)
{
    const int v = std::clamp(value, 1, 32);
    if (v == grouping_)
        return;
    grouping_ = v;
    saveSetting(QStringLiteral("hex/grouping"), v);
    emit groupingChanged();
}

void AppController::setSidebarWidth(int value)
{
    const int v = std::clamp(value, 176, 380);
    if (v == sidebarWidth_)
        return;
    sidebarWidth_ = v;
    saveSetting(QStringLiteral("ui/sidebarWidth"), v);
    emit layoutChanged();
}

void AppController::setInspectorWidth(int value)
{
    const int v = std::clamp(value, 260, 620);
    if (v == inspectorWidth_)
        return;
    inspectorWidth_ = v;
    saveSetting(QStringLiteral("ui/inspectorWidth"), v);
    emit layoutChanged();
}

void AppController::setDockHeight(int value)
{
    const int v = std::clamp(value, 72, 340);
    if (v == dockHeight_)
        return;
    dockHeight_ = v;
    saveSetting(QStringLiteral("ui/dockHeight"), v);
    emit layoutChanged();
}

QStringList AppController::layoutPresets() const
{
    const QVariantMap map = settings_.value(QStringLiteral("ui/layoutPresets")).toMap();
    QStringList names = map.keys();
    names.sort();
    return names;
}

void AppController::saveLayoutPreset(const QString &name)
{
    const QString trimmed = name.trimmed().left(40);
    if (trimmed.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Enter a layout preset name first."));
        return;
    }
    QVariantMap map = settings_.value(QStringLiteral("ui/layoutPresets")).toMap();
    if (map.size() >= 32 && !map.contains(trimmed)) {
        showMessage(QStringLiteral("warning"), trApp("Layout preset limit reached (32); remove one before adding another."));
        return;
    }
    map.insert(trimmed, QVariantMap{{QStringLiteral("sidebarWidth"), sidebarWidth_},
                                    {QStringLiteral("inspectorWidth"), inspectorWidth_},
                                    {QStringLiteral("dockHeight"), dockHeight_}});
    saveSetting(QStringLiteral("ui/layoutPresets"), map);
    emit layoutChanged();
    recordTimeline(QStringLiteral("layout"), trApp("Saved layout preset %1").arg(trimmed),
                   trApp("sidebar %1 px · inspector %2 px · dock %3 px").arg(sidebarWidth_).arg(inspectorWidth_).arg(dockHeight_));
}

void AppController::applyLayoutPreset(const QString &name)
{
    const QVariantMap map = settings_.value(QStringLiteral("ui/layoutPresets")).toMap();
    const auto it = map.constFind(name);
    if (it == map.constEnd()) {
        showMessage(QStringLiteral("info"), trApp("Layout preset '%1' was not found.").arg(name));
        return;
    }
    const QVariantMap values = it->toMap();
    sidebarWidth_ = std::clamp(values.value(QStringLiteral("sidebarWidth"), sidebarWidth_).toInt(), 176, 380);
    inspectorWidth_ = std::clamp(values.value(QStringLiteral("inspectorWidth"), inspectorWidth_).toInt(), 260, 620);
    dockHeight_ = std::clamp(values.value(QStringLiteral("dockHeight"), dockHeight_).toInt(), 72, 340);
    saveSetting(QStringLiteral("ui/sidebarWidth"), sidebarWidth_);
    saveSetting(QStringLiteral("ui/inspectorWidth"), inspectorWidth_);
    saveSetting(QStringLiteral("ui/dockHeight"), dockHeight_);
    emit layoutChanged();
    showMessage(QStringLiteral("info"), trApp("Applied layout preset '%1'.").arg(name));
}

void AppController::removeLayoutPreset(const QString &name)
{
    QVariantMap map = settings_.value(QStringLiteral("ui/layoutPresets")).toMap();
    if (!map.remove(name))
        return;
    saveSetting(QStringLiteral("ui/layoutPresets"), map);
    emit layoutChanged();
}

void AppController::resetLayout()
{
    sidebarWidth_ = 214;
    inspectorWidth_ = 342;
    dockHeight_ = 164;
    saveSetting(QStringLiteral("ui/sidebarWidth"), sidebarWidth_);
    saveSetting(QStringLiteral("ui/inspectorWidth"), inspectorWidth_);
    saveSetting(QStringLiteral("ui/dockHeight"), dockHeight_);
    emit layoutChanged();
}

// ---------------------------------------------------------------------------
// Image documents, tabs and loading
// ---------------------------------------------------------------------------

ImageDocument *AppController::documentAt(int index) const
{
    return (index >= 0 && index < static_cast<int>(documents_.size())) ? documents_[static_cast<size_t>(index)] : nullptr;
}

ImageDocument *AppController::documentForSize(int index) const
{
    return documentAt(index);
}

ImageDocument *AppController::activeDocument() const
{
    return documentAt(activeIndex_);
}

QString AppController::appVersion() const
{
    return QString::fromLatin1(kAppVersion);
}

QVariantList AppController::images() const
{
    QVariantList list;
    int idx = 0;
    for (ImageDocument *doc : documents_) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("name"), doc->name());
        m.insert(QStringLiteral("path"), doc->path());
        m.insert(QStringLiteral("sha256"), doc->sha256());
        m.insert(QStringLiteral("size"), doc->fileSize());
        m.insert(QStringLiteral("format"), doc->detectionDescription());
        m.insert(QStringLiteral("tabLabel"), doc->name().size() > 24 ? doc->name().left(21) + QStringLiteral("...") : doc->name());
        list.append(m);
    }
    return list;
}

void AppController::activateDocument(int index, bool force)
{
    const int oldIndex = activeIndex_;
    activeIndex_ = index;
    ImageDocument *doc = activeDocument();
    selectedAcpiIndex_ = selectedFindingIndex_ = selectedStringIndex_ = selectedSignatureIndex_ = -1;
    selectedGraphGuid_.clear();
    Q_UNUSED(oldIndex);
    if (doc) {
        doc->hexHighlightStart_ = kInvalidOffset;
        doc->hexHighlightLength_ = 0;
    }
    restoreChatForActiveDocument();
    if (doc) {
        hexSelStart_ = 0;
        hexSelLength_ = doc->fileSource_->size() > 0 ? 1 : 0;
        refreshHexInspection();
        if (doc->projectImageId > 0 || project_.isOpen())
            refreshDocMarks(doc);
    } else {
        hexSelStart_ = hexSelLength_ = 0;
        hexInspection_.clear();
        emit hexInspectionChanged();
    }
    setHexSearchState({}, -1, QString());
    emit activeImageChanged();
    updateInspector();
    Q_UNUSED(force);
}

void AppController::setActiveImageIndex(int index)
{
    if (index < 0 || index >= static_cast<int>(documents_.size()) || index == activeIndex_)
        return;
    if (aiBusy_) {
        showMessage(QStringLiteral("info"), trApp("Cancel or wait for the active local AI request before switching images."));
        return;
    }
    activateDocument(index, true);
}

void AppController::setActiveIndexInternal(int index)
{
    activateDocument(index, false);
}

void AppController::openImageDialog()
{
    const QStringList files = chooseOpenFiles(trApp("Open firmware or binary image"), QString(),
                                              trApp("Firmware and binary images (*.bin *.rom *.cap *.fd *.wph *.img *.efi *.exe *.dll *.elf *.so *.acpi *.dat);;All files (*)"));
    for (const QString &path : files)
        openImagePath(path);
}

bool AppController::openImagePath(const QString &path)
{
    const QFileInfo fi(path);
    if (path.trimmed().isEmpty() || !fi.exists() || !fi.isFile()) {
        showMessage(QStringLiteral("error"), trApp("Input is not an existing regular file: %1").arg(path));
        return false;
    }
    startLoadJob(fi.absoluteFilePath());
    return true;
}

void AppController::startLoadJob(const QString &path)
{
    struct LoadResult {
        std::shared_ptr<FileByteSource> source;
        std::shared_ptr<FirmwareImage> image;
        QString sha;
        AcpiScanResult acpi;
        StructureScanResult structures;
        std::vector<ExecutableRecord> records;
        std::vector<Finding> findings;
    };
    auto result = std::make_shared<LoadResult>();
    const QString fileName = QFileInfo(path).fileName();
    setStatusText(trApp("Opening %1...").arg(fileName));
    startJob(trApp("Open image: %1").arg(fileName), QStringLiteral("load"), [result, path, fileName](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(2, trApp("Opening and hashing %1...").arg(fileName));
                 auto source = FileByteSource::open(path);
                 result->source = source;
                 result->sha = sha256Hex(*source, token, [&](uint64_t done, uint64_t total) {
                     report(2 + static_cast<int>(13.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Computing SHA-256..."));
                 });
                 report(16, trApp("Parsing firmware structures..."));
                 result->image = parseFirmware(source, ParseOptions{}, token, [&](uint64_t done, uint64_t total) {
                     report(16 + static_cast<int>(28.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Parsing firmware structures..."));
                 });
                 report(46, trApp("Scanning ACPI tables..."));
                 result->acpi = scanAcpiInFirmware(*result->image, token, [&](uint64_t done, uint64_t total) {
                     report(46 + static_cast<int>(24.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Scanning ACPI tables..."));
                 });
                 report(70, trApp("Scanning platform structure metadata..."));
                 result->structures = scanFirmwareStructures(*source, {}, token, [&](uint64_t done, uint64_t total) {
                     report(70 + static_cast<int>(10.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Scanning platform structure metadata..."));
                 });
                 report(80, trApp("Discovering executable images..."));
                 result->records = collectExecutableRecords(*result->image, token);
                 std::vector<ExecutableInfo> infos;
                 for (const ExecutableRecord &rec : result->records)
                     infos.push_back(rec.info);
                 report(82, trApp("Building integrity and security review..."));
                 ReviewInputs ri;
                 ri.image = result->image.get();
                 ri.acpi = &result->acpi;
                 ri.executables = &infos;
                 result->findings = buildSecurityReview(ri);
                 report(100, trApp("Loaded")); }, [this, result, path]() {
                 if (!result->source || !result->image)
                     return;
                 auto *doc = new ImageDocument(nextDocId_++, path, result->source, result->image, result->sha, this);
                 doc->applyStructuresResult(result->structures);
                 std::vector<ExecutableInfo> infos;
                 for (const ExecutableRecord &rec : result->records)
                     infos.push_back(rec.info);
                 doc->replaceBaseline(result->acpi, infos, result->records, result->findings);
                 documents_.push_back(doc);
                 // Link to an open project image with the same verified hash, if present.
                 if (project_.isOpen()) {
                     for (const ProjectImage &pi : cachedProjectImages_) {
                         if (pi.sha256.compare(doc->sha256_, Qt::CaseInsensitive) == 0) {
                             doc->projectImageId = pi.id;
                             break;
                         }
                     }
                     refreshDocMarks(doc);
                     if (doc->projectImageId > 0)
                         indexDocumentKnowledge(doc, false);
                 }
                 emit imagesChanged();
                 activateDocument(static_cast<int>(documents_.size()) - 1, true);
                 emit imagesChanged();
                 recordTimeline(QStringLiteral("image"), trApp("Opened %1").arg(doc->name()),
                                trApp("%1 · SHA-256 %2").arg(doc->detectionDescription(), doc->sha256_.left(16)));
                 setStatusText(trApp("Opened %1 (%2)").arg(doc->name(), doc->detectionDescription()));
                 showMessage(QStringLiteral("info"), trApp("Opened %1: %2, %3 node(s), %4 finding(s).").arg(doc->name(), doc->detectionDescription())
                                 .arg(doc->image_->stats.nodeCount).arg(doc->findings_.size())); }, [this, fileName](const QString &error) {
                 if (jobs_ && error == QStringLiteral("__fs_cancelled__")) {
                     setStatusText(trApp("Opening %1 cancelled.").arg(fileName));
                     return;
                 }
                 setStatusText(trApp("Failed to open %1.").arg(fileName));
                 showMessage(QStringLiteral("error"), trApp("Failed to open %1: %2").arg(fileName, error)); });
}

void AppController::closeImage(int index)
{
    ImageDocument *doc = documentAt(index);
    if (!doc)
        return;
    if (aiBusy_ && doc == activeDocument()) {
        showMessage(QStringLiteral("warning"), trApp("Cancel or wait for the active local AI request before closing this image."));
        return;
    }
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    cancelJobsByTag(tag);
    cancelJobsByTag(QStringLiteral("ghidra:%1").arg(doc->docId));
    doc->closed = true;
    const bool wasActive = index == activeIndex_;
    documents_.erase(documents_.begin() + index);
    // Comparison references are reset when any image closes to avoid stale indices.
    const bool compareAffected = (compareAIndex_ >= 0 || compareBIndex_ >= 0);
    compareAIndex_ = compareBIndex_ = -1;
    rawReady_ = structReady_ = false;
    rawResult_ = RawCompareResult{};
    structResult_ = StructuralCompareResult{};
    rawDiffModel_->clear();
    structDiffModel_->clear();
    rawSummary_.clear();
    structSummary_.clear();
    compareDetail_.clear();
    selectedRawRow_ = selectedStructRow_ = -1;
    rawSourceA_.reset();
    rawSourceB_.reset();
    if (compareAffected) {
        emit compareSelectionChanged();
        emit rawCompareChanged();
        emit structCompareChanged();
        emit compareDetailChanged();
    }
    int newActive = activeIndex_;
    if (documents_.empty())
        newActive = -1;
    else if (index < activeIndex_)
        newActive = activeIndex_ - 1;
    else if (index == activeIndex_)
        newActive = std::min(index, static_cast<int>(documents_.size()) - 1);
    activeIndex_ = newActive;
    emit imagesChanged();
    if (wasActive || documents_.empty()) {
        activateDocument(activeIndex_, true);
    } else {
        activeIndex_ = newActive;
    }
    doc->deleteLater();
}

void AppController::setStatusText(const QString &text)
{
    statusText_ = text;
    emit statusTextChanged();
}

void AppController::showMessage(const QString &level, const QString &text)
{
    messages_.append(QVariantMap{{QStringLiteral("time"), QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"))},
                                 {QStringLiteral("level"), level},
                                 {QStringLiteral("text"), text}});
    while (messages_.size() > 200)
        messages_.removeFirst();
    emit messagesChanged();
    setStatusText(text);
}

// ---------------------------------------------------------------------------
// Background job wrappers
// ---------------------------------------------------------------------------

void AppController::startJob(const QString &title, const QString &tag,
                             std::function<void(const CancellationToken &, const std::function<void(int, const QString &)> &)> work,
                             std::function<void()> onSuccess, std::function<void(const QString &)> onError)
{
    jobs_->start(title, tag, std::move(work), std::move(onSuccess), std::move(onError));
}

void AppController::cancelJobsByTag(const QString &tag)
{
    if (jobs_)
        jobs_->cancelByTag(tag);
}

QVariantList AppController::jobs() const
{
    return jobs_ ? jobs_->snapshot(48, jobFilterText_, jobFilterState_) : QVariantList{};
}

void AppController::setJobFilterText(const QString &text)
{
    const QString bounded = text.left(160);
    if (jobFilterText_ == bounded)
        return;
    jobFilterText_ = bounded;
    emit jobsChanged();
}

void AppController::setJobFilterState(const QString &state)
{
    const QString allowed = state == QStringLiteral("active") || state == QStringLiteral("finished") ||
                                    state == QStringLiteral("done") || state == QStringLiteral("failed") ||
                                    state == QStringLiteral("cancelled")
                                ? state
                                : QStringLiteral("all");
    if (jobFilterState_ == allowed)
        return;
    jobFilterState_ = allowed;
    emit jobsChanged();
}

void AppController::recordTimeline(const QString &category, const QString &title, const QString &detail)
{
    QVariantMap ev;
    ev.insert(QStringLiteral("time"), QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")));
    ev.insert(QStringLiteral("category"), category.left(32));
    ev.insert(QStringLiteral("title"), title.left(220));
    ev.insert(QStringLiteral("detail"), detail.left(500));
    ImageDocument *doc = activeDocument();
    ev.insert(QStringLiteral("image"), doc ? doc->name_ : QString());
    timeline_.prepend(ev);
    while (timeline_.size() > 200)
        timeline_.removeLast();
    emit timelineChanged();
}

void AppController::clearTimeline()
{
    timeline_.clear();
    emit timelineChanged();
}

void AppController::rebuildDocFindings(ImageDocument *doc)
{
    if (!doc || doc->closed || !doc->image_)
        return;
    std::vector<ExecutableInfo> infos;
    for (const ExecutableRecord &rec : doc->execRecords_)
        infos.push_back(rec.info);
    ReviewInputs ri;
    ri.image = doc->image_.get();
    ri.acpi = &doc->acpi_;
    ri.executables = &infos;
    if (doc->entropyReady && doc->entropy_.ok)
        ri.entropy = &doc->entropy_;
    doc->applyFindingsResult(buildSecurityReview(ri));
}

// ---------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------

void AppController::setCompareAIndex(int index)
{
    if (index < -1 || index >= static_cast<int>(documents_.size()) || compareAIndex_ == index)
        return;
    compareAIndex_ = index;
    emit compareSelectionChanged();
}

void AppController::setCompareBIndex(int index)
{
    if (index < -1 || index >= static_cast<int>(documents_.size()) || compareBIndex_ == index)
        return;
    compareBIndex_ = index;
    emit compareSelectionChanged();
}

void AppController::runRawCompare()
{
    ImageDocument *docA = documentAt(compareAIndex_);
    ImageDocument *docB = documentAt(compareBIndex_);
    if (!docA || !docB) {
        rawCompareState_ = QStringLiteral("failed");
        rawCompareError_ = trApp("Select two open images (A and B) in the compare workspace.");
        rawSummary_.clear();
        rawSummary_.insert(QStringLiteral("error"), rawCompareError_);
        emit rawCompareChanged();
        return;
    }
    cancelJobsByTag(QStringLiteral("compare"));
    const quint64 gen = ++compareGeneration_;
    rawSourceA_ = docA->fileSource_;
    rawSourceB_ = docB->fileSource_;
    rawNameA_ = docA->name();
    rawNameB_ = docB->name();
    rawShaA_ = docA->sha256_;
    rawShaB_ = docB->sha256_;
    rawReady_ = false;
    rawCompareState_ = QStringLiteral("running");
    rawCompareError_.clear();
    rawSummary_.clear();
    emit rawCompareChanged();
    auto result = std::make_shared<RawCompareResult>();
    startJob(trApp("Raw binary comparison"), QStringLiteral("compare"), [result, a = rawSourceA_, b = rawSourceB_](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Comparing bytes..."));
                 *result = compareRaw(*a, *b, {}, token, [&](uint64_t done, uint64_t total) {
                     report(5 + static_cast<int>(90.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Comparing bytes..."));
                 });
                 if (!result->ok)
                     throw std::runtime_error(result->error.toStdString()); }, [this, gen, result]() {
                 if (gen != compareGeneration_)
                     return;
                 rawResult_ = *result;
                 rawReady_ = true;
                 rawCompareState_ = QStringLiteral("done");
                 rawCompareError_.clear();
                 recordTimeline(QStringLiteral("compare"), trApp("Raw comparison completed"),
                                trApp("%1 vs %2 · %3 changed byte(s)").arg(rawNameA_, rawNameB_).arg(rawResult_.changedBytesA));
                 QList<QVariantMap> rows;
                 constexpr size_t kRowCap = 20000;
                 const size_t count = std::min<size_t>(rawResult_.segments.size(), kRowCap);
                 for (size_t i = 0; i < count; ++i) {
                     const RawDiffSegment &s = rawResult_.segments[i];
                     QVariantMap m;
                     m.insert(QStringLiteral("index"), static_cast<int>(i));
                     m.insert(QStringLiteral("kind"), rawChangeKey(s.kind));
                     m.insert(QStringLiteral("kindLabel"), rawChangeLabel(s.kind));
                     m.insert(QStringLiteral("offsetA"), formatOffset(s.offsetA));
                     m.insert(QStringLiteral("offsetB"), formatOffset(s.offsetB));
                     m.insert(QStringLiteral("lengthA"), static_cast<double>(s.lengthA));
                     m.insert(QStringLiteral("lengthB"), static_cast<double>(s.lengthB));
                     m.insert(QStringLiteral("summary"), trApp("A[%1 +%2]  B[%3 +%4]").arg(formatOffset(s.offsetA)).arg(s.lengthA).arg(formatOffset(s.offsetB)).arg(s.lengthB));
                     rows.append(m);
                 }
                 rawDiffModel_->setRecords(rows);
                 rawSummary_.clear();
                 rawSummary_.insert(QStringLiteral("equalBytes"), static_cast<double>(rawResult_.equalBytes));
                 rawSummary_.insert(QStringLiteral("changedBytesA"), static_cast<double>(rawResult_.changedBytesA));
                 rawSummary_.insert(QStringLiteral("changedBytesB"), static_cast<double>(rawResult_.changedBytesB));
                 rawSummary_.insert(QStringLiteral("removedBytes"), static_cast<double>(rawResult_.removedBytes));
                 rawSummary_.insert(QStringLiteral("insertedBytes"), static_cast<double>(rawResult_.insertedBytes));
                 rawSummary_.insert(QStringLiteral("segmentCount"), static_cast<double>(rawResult_.segmentCount));
                 rawSummary_.insert(QStringLiteral("truncated"), rawResult_.truncated || rawResult_.segments.size() > count);
                 rawSummary_.insert(QStringLiteral("approximate"), rawResult_.approximate);
                 rawSummary_.insert(QStringLiteral("algorithmNote"), rawResult_.algorithmNote);
                 rawSummary_.insert(QStringLiteral("nameA"), rawNameA_);
                 rawSummary_.insert(QStringLiteral("nameB"), rawNameB_);
                 rawSummary_.insert(QStringLiteral("shaA"), rawShaA_);
                 rawSummary_.insert(QStringLiteral("shaB"), rawShaB_);
                 emit rawCompareChanged();
                 // Select the first non-equal segment for immediate navigation.
                 selectedRawRow_ = -1;
                 for (size_t i = 0; i < count; ++i) {
                     if (rawResult_.segments[i].kind != RawChangeKind::Equal) {
                         selectRawDiffRow(static_cast<int>(i));
                         break;
                     }
                 }
                 if (project_.isOpen()) {
                     QJsonObject summary;
                     summary.insert(QStringLiteral("mode"), QStringLiteral("raw"));
                     summary.insert(QStringLiteral("segmentCount"), static_cast<double>(rawResult_.segmentCount));
                     summary.insert(QStringLiteral("equalBytes"), static_cast<double>(rawResult_.equalBytes));
                     summary.insert(QStringLiteral("changedBytesA"), static_cast<double>(rawResult_.changedBytesA));
                     summary.insert(QStringLiteral("removedBytes"), static_cast<double>(rawResult_.removedBytes));
                     summary.insert(QStringLiteral("insertedBytes"), static_cast<double>(rawResult_.insertedBytes));
                     summary.insert(QStringLiteral("truncated"), rawResult_.truncated);
                     QString historyErr;
                     project_.addComparisonRecord(rawShaA_, rawShaB_, QStringLiteral("raw"),
                                                  QString::fromUtf8(QJsonDocument(summary).toJson(QJsonDocument::Compact)), &historyErr);
                     if (!historyErr.isEmpty())
                         showMessage(QStringLiteral("warning"), trApp("Comparison history could not be stored: %1").arg(historyErr));
                 }
                 showMessage(QStringLiteral("info"), trApp("Raw comparison completed: %1 equal, %2 changed (A), %3 only in A, %4 only in B.")
                                 .arg(rawResult_.equalBytes).arg(rawResult_.changedBytesA).arg(rawResult_.removedBytes).arg(rawResult_.insertedBytes)); }, [this, gen](const QString &error) {
                 if (gen != compareGeneration_)
                     return;
                 if (error == QStringLiteral("__fs_cancelled__")) {
                     rawCompareState_ = QStringLiteral("failed");
                     rawCompareError_ = trApp("Comparison cancelled.");
                 } else {
                     rawCompareState_ = QStringLiteral("failed");
                     rawCompareError_ = error;
                 }
                 rawSummary_.clear();
                 rawSummary_.insert(QStringLiteral("error"), rawCompareError_);
                 emit rawCompareChanged(); });
}

void AppController::runStructuralCompare()
{
    ImageDocument *docA = documentAt(compareAIndex_);
    ImageDocument *docB = documentAt(compareBIndex_);
    if (!docA || !docB) {
        structCompareState_ = QStringLiteral("failed");
        structCompareError_ = trApp("Select two open images (A and B) in the compare workspace.");
        structSummary_.clear();
        structSummary_.insert(QStringLiteral("error"), structCompareError_);
        emit structCompareChanged();
        return;
    }
    cancelJobsByTag(QStringLiteral("compare"));
    const quint64 gen = ++compareGeneration_;
    structNameA_ = docA->name();
    structNameB_ = docB->name();
    structShaA_ = docA->sha256_;
    structShaB_ = docB->sha256_;
    auto srcA = docA->fileSource_;
    auto srcB = docB->fileSource_;
    structReady_ = false;
    revisionResult_ = RevisionComparisonResult{};
    structCompareState_ = QStringLiteral("running");
    structCompareError_.clear();
    structSummary_.clear();
    auto result = std::make_shared<RevisionComparisonResult>();
    auto stringsA = docA->stringsReady ? std::make_shared<StringScanResult>(docA->strings_) : nullptr;
    auto stringsB = docB->stringsReady ? std::make_shared<StringScanResult>(docB->strings_) : nullptr;
    auto ghidraA = !docA->ghidraAnalyses_.empty() ? std::make_shared<GhidraAnalysisResult>(docA->ghidraAnalyses_.back()) : nullptr;
    auto ghidraB = !docB->ghidraAnalyses_.empty() ? std::make_shared<GhidraAnalysisResult>(docB->ghidraAnalyses_.back()) : nullptr;
    const QString labelA = docA->name();
    const QString labelB = docB->name();
    emit structCompareChanged();
    startJob(trApp("Structural firmware comparison"), QStringLiteral("compare"), [result, srcA, srcB, stringsA, stringsB, ghidraA, ghidraB, labelA, labelB](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Parsing image A..."));
                 auto a = parseFirmware(srcA, ParseOptions{}, token);
                 report(25, trApp("Parsing image B..."));
                 auto b = parseFirmware(srcB, ParseOptions{}, token);
                 std::optional<StringScanResult> localA, localB;
                 const StringScanResult *strA = nullptr;
                 const StringScanResult *strB = nullptr;
                 if (stringsA) {
                     strA = stringsA.get();
                 } else {
                     report(35, trApp("Extracting strings from A..."));
                     localA = extractStrings(*srcA, StringOptions{4, 1024, 5000, true, true, true, true}, token);
                     strA = &*localA;
                 }
                 if (stringsB) {
                     strB = stringsB.get();
                 } else {
                     report(45, trApp("Extracting strings from B..."));
                     localB = extractStrings(*srcB, StringOptions{4, 1024, 5000, true, true, true, true}, token);
                     strB = &*localB;
                 }
                 report(55, trApp("Comparing firmware structures, strings and imported functions..."));
                 RevisionComparisonInput input;
                 input.oldImage = a.get();
                 input.newImage = b.get();
                 input.oldStrings = strA;
                 input.newStrings = strB;
                 input.oldGhidra = ghidraA ? ghidraA.get() : nullptr;
                 input.newGhidra = ghidraB ? ghidraB.get() : nullptr;
                 input.oldLabel = labelA;
                 input.newLabel = labelB;
                 *result = compareRevisions(input, token);
                 if (!result->ok)
                     throw std::runtime_error(result->error.toStdString());
                 report(100, trApp("Revision comparison complete")); }, [this, gen, result]() {
                 if (gen != compareGeneration_)
                     return;
                 revisionResult_ = *result;
                 structResult_ = revisionResult_.structural;
                 structResult_.comparable = structResult_.firmwareVolumesCompared > 0;
                 structReady_ = true;
                 structCompareState_ = QStringLiteral("done");
                 structCompareError_.clear();
                 recordTimeline(QStringLiteral("compare"), trApp("Structural revision comparison completed"),
                                trApp("%1 vs %2 · %3 change entry(ies)").arg(structNameA_, structNameB_).arg(structResult_.entries.size()));
                 QList<QVariantMap> rows;
                 int idx = 0;
                 for (const StructuralDiffEntry &e : structResult_.entries) {
                     QVariantMap m;
                     m.insert(QStringLiteral("index"), idx++);
                     m.insert(QStringLiteral("kind"), structuralChangeKey(e.kind));
                     m.insert(QStringLiteral("kindLabel"), structuralChangeLabel(e.kind));
                     m.insert(QStringLiteral("category"), e.category);
                     m.insert(QStringLiteral("nodeType"), e.nodeType);
                     m.insert(QStringLiteral("name"), e.name);
                     m.insert(QStringLiteral("guid"), e.guid);
                     m.insert(QStringLiteral("details"), e.details);
                     m.insert(QStringLiteral("oldOffset"), e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset));
                     m.insert(QStringLiteral("newOffset"), e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset));
                     m.insert(QStringLiteral("oldSize"), static_cast<double>(e.oldSize));
                     m.insert(QStringLiteral("newSize"), static_cast<double>(e.newSize));
                     m.insert(QStringLiteral("confidence"), e.confidence);
                     m.insert(QStringLiteral("depth"), e.depth);
                     rows.append(m);
                 }
                 structDiffModel_->setRecords(rows);
                 structSummary_.clear();
                 structSummary_.insert(QStringLiteral("added"), static_cast<double>(structResult_.added));
                 structSummary_.insert(QStringLiteral("removed"), static_cast<double>(structResult_.removed));
                 structSummary_.insert(QStringLiteral("contentChanged"), static_cast<double>(structResult_.contentChanged));
                 structSummary_.insert(QStringLiteral("metadataChanged"), static_cast<double>(structResult_.metadataChanged));
                 structSummary_.insert(QStringLiteral("moved"), static_cast<double>(structResult_.moved));
                 structSummary_.insert(QStringLiteral("unchanged"), static_cast<double>(structResult_.unchangedCount));
                 structSummary_.insert(QStringLiteral("entriesTotal"), static_cast<double>(structResult_.entriesTotal));
                 structSummary_.insert(QStringLiteral("filesCompared"), static_cast<double>(structResult_.filesCompared));
                 structSummary_.insert(QStringLiteral("volumesCompared"), static_cast<double>(structResult_.firmwareVolumesCompared));
                 structSummary_.insert(QStringLiteral("truncated"), structResult_.truncated);
                 structSummary_.insert(QStringLiteral("comparable"), structResult_.comparable);
                 structSummary_.insert(QStringLiteral("warnings"), structResult_.warnings);
                 structSummary_.insert(QStringLiteral("evidenceSummary"), revisionResult_.evidenceSummary);
                 structSummary_.insert(QStringLiteral("stringsCompared"), revisionResult_.stringsCompared);
                 structSummary_.insert(QStringLiteral("stringsOnlyA"), static_cast<double>(revisionResult_.strings.onlyA));
                 structSummary_.insert(QStringLiteral("stringsOnlyB"), static_cast<double>(revisionResult_.strings.onlyB));
                 structSummary_.insert(QStringLiteral("stringsCommon"), static_cast<double>(revisionResult_.strings.commonUnique));
                 structSummary_.insert(QStringLiteral("functionsCompared"), revisionResult_.functionsCompared);
                 structSummary_.insert(QStringLiteral("functionSymbolMatches"), revisionResult_.functions.symbolMatches);
                 structSummary_.insert(QStringLiteral("functionNormalizedMatches"), revisionResult_.functions.normalizedMatches);
                 structSummary_.insert(QStringLiteral("functionApproxMatches"), revisionResult_.functions.structuralMatches);
                 structSummary_.insert(QStringLiteral("functionAmbiguousMatches"), revisionResult_.functions.ambiguousMatches);
                 structSummary_.insert(QStringLiteral("functionOnlyOld"), revisionResult_.functions.onlyOld);
                 structSummary_.insert(QStringLiteral("functionOnlyNew"), revisionResult_.functions.onlyNew);
                 structSummary_.insert(QStringLiteral("executableChanges"), static_cast<double>(revisionResult_.executableChanges));
                 structSummary_.insert(QStringLiteral("relocationChanges"), static_cast<double>(revisionResult_.relocationChanges));
                 structSummary_.insert(QStringLiteral("paddingOnlyChanges"), static_cast<double>(revisionResult_.paddingOnlyChanges));
                 structSummary_.insert(QStringLiteral("compressionOnlyChanges"), static_cast<double>(revisionResult_.compressionOnlyChanges));
                 structSummary_.insert(QStringLiteral("methodology"), revisionResult_.methodology);
                 structSummary_.insert(QStringLiteral("nameA"), structNameA_);
                 structSummary_.insert(QStringLiteral("nameB"), structNameB_);
                 structSummary_.insert(QStringLiteral("shaA"), structShaA_);
                 structSummary_.insert(QStringLiteral("shaB"), structShaB_);
                 emit structCompareChanged();
                 selectedStructRow_ = structResult_.entries.empty() ? -1 : 0;
                 if (selectedStructRow_ >= 0)
                     selectStructDiffRow(0);
                 if (project_.isOpen()) {
                     QJsonObject summary;
                     summary.insert(QStringLiteral("mode"), QStringLiteral("structural"));
                     summary.insert(QStringLiteral("filesCompared"), static_cast<double>(structResult_.filesCompared));
                     summary.insert(QStringLiteral("volumesCompared"), static_cast<double>(structResult_.firmwareVolumesCompared));
                     summary.insert(QStringLiteral("added"), static_cast<double>(structResult_.added));
                     summary.insert(QStringLiteral("removed"), static_cast<double>(structResult_.removed));
                     summary.insert(QStringLiteral("contentChanged"), static_cast<double>(structResult_.contentChanged));
                     summary.insert(QStringLiteral("metadataChanged"), static_cast<double>(structResult_.metadataChanged));
                     summary.insert(QStringLiteral("moved"), static_cast<double>(structResult_.moved));
                     summary.insert(QStringLiteral("methodology"), revisionResult_.methodology);
                     QString historyErr;
                     project_.addComparisonRecord(structShaA_, structShaB_, QStringLiteral("structural"),
                                                  QString::fromUtf8(QJsonDocument(summary).toJson(QJsonDocument::Compact)), &historyErr);
                     if (!historyErr.isEmpty())
                         showMessage(QStringLiteral("warning"), trApp("Comparison history could not be stored: %1").arg(historyErr));
                 }
                 showMessage(QStringLiteral("info"), trApp("Structural comparison completed: %1 added, %2 removed, %3 content changed, %4 metadata changed, %5 moved.")
                                 .arg(structResult_.added).arg(structResult_.removed).arg(structResult_.contentChanged)
                                 .arg(structResult_.metadataChanged).arg(structResult_.moved)); }, [this, gen](const QString &error) {
                 if (gen != compareGeneration_)
                     return;
                 structCompareState_ = QStringLiteral("failed");
                 structCompareError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Comparison cancelled.") : error;
                 structSummary_.clear();
                 structSummary_.insert(QStringLiteral("error"), structCompareError_);
                 emit structCompareChanged(); });
}

void AppController::selectRawDiffRow(int row)
{
    if (!rawReady_ || row < 0 || row >= static_cast<int>(rawResult_.segments.size()))
        return;
    selectedRawRow_ = row;
    const RawDiffSegment &s = rawResult_.segments[static_cast<size_t>(row)];
    const QString kind = rawChangeKey(s.kind);
    const QString label = rawChangeLabel(s.kind);
    QVariantMap d;
    d.insert(QStringLiteral("index"), row);
    d.insert(QStringLiteral("mode"), QStringLiteral("raw"));
    d.insert(QStringLiteral("kind"), kind);
    d.insert(QStringLiteral("kindLabel"), label);
    d.insert(QStringLiteral("title"), label);
    d.insert(QStringLiteral("offsetA"), formatOffset(s.offsetA));
    d.insert(QStringLiteral("offsetB"), formatOffset(s.offsetB));
    d.insert(QStringLiteral("offsetAValue"), static_cast<double>(s.offsetA));
    d.insert(QStringLiteral("offsetBValue"), static_cast<double>(s.offsetB));
    d.insert(QStringLiteral("lengthA"), static_cast<double>(s.lengthA));
    d.insert(QStringLiteral("lengthB"), static_cast<double>(s.lengthB));
    d.insert(QStringLiteral("summary"), trApp("Segment %1: %2 - A[%3 +%4], B[%5 +%6]").arg(row + 1).arg(label, formatOffset(s.offsetA)).arg(s.lengthA).arg(formatOffset(s.offsetB)).arg(s.lengthB));
    d.insert(QStringLiteral("leftTitle"), trApp("A: %1").arg(rawNameA_));
    d.insert(QStringLiteral("rightTitle"), trApp("B: %1").arg(rawNameB_));
    d.insert(QStringLiteral("leftHtml"), excerptHtml(rawSourceA_, s.offsetA, s.kind == RawChangeKind::Inserted ? 0 : s.lengthA));
    d.insert(QStringLiteral("rightHtml"), excerptHtml(rawSourceB_, s.offsetB, s.kind == RawChangeKind::Removed ? 0 : s.lengthB));
    compareDetail_ = d;
    emit compareDetailChanged();
    updateInspector();
}

void AppController::selectStructDiffRow(int row)
{
    if (!structReady_ || row < 0 || row >= static_cast<int>(structResult_.entries.size()))
        return;
    selectedStructRow_ = row;
    const StructuralDiffEntry &e = structResult_.entries[static_cast<size_t>(row)];
    QVariantMap d;
    d.insert(QStringLiteral("index"), row);
    d.insert(QStringLiteral("mode"), QStringLiteral("structural"));
    d.insert(QStringLiteral("kind"), structuralChangeKey(e.kind));
    d.insert(QStringLiteral("kindLabel"), structuralChangeLabel(e.kind));
    d.insert(QStringLiteral("category"), e.category);
    d.insert(QStringLiteral("title"), e.name.isEmpty() ? e.nodeType : e.name);
    d.insert(QStringLiteral("nodeType"), e.nodeType);
    d.insert(QStringLiteral("guid"), e.guid);
    d.insert(QStringLiteral("key"), e.key);
    d.insert(QStringLiteral("oldStableKey"), e.oldStableKey);
    d.insert(QStringLiteral("newStableKey"), e.newStableKey);
    d.insert(QStringLiteral("depth"), e.depth);
    d.insert(QStringLiteral("compressionOnly"), e.compressionOnly);
    d.insert(QStringLiteral("paddingOnly"), e.paddingOnly);
    d.insert(QStringLiteral("relocationMetadataChanged"), e.relocationMetadataChanged);
    d.insert(QStringLiteral("details"), e.details);
    d.insert(QStringLiteral("oldOffset"), e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset));
    d.insert(QStringLiteral("newOffset"), e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset));
    d.insert(QStringLiteral("oldSize"), static_cast<double>(e.oldSize));
    d.insert(QStringLiteral("newSize"), static_cast<double>(e.newSize));
    d.insert(QStringLiteral("confidence"), e.confidence);
    d.insert(QStringLiteral("oldIntegrity"), e.oldIntegrity);
    d.insert(QStringLiteral("newIntegrity"), e.newIntegrity);
    d.insert(QStringLiteral("summary"), trApp("%1: %2 (%3)").arg(structuralChangeLabel(e.kind), e.name.isEmpty() ? e.nodeType : e.name, e.confidence));
    {
        const QString keyA = e.oldStableKey;
        const QString keyB = e.newStableKey;
        const ImageDocument *docA = documentAt(compareAIndex_);
        const ImageDocument *docB = documentAt(compareBIndex_);
        const uint64_t offA = e.oldOffset == kInvalidOffset ? 0 : e.oldOffset;
        const uint64_t lenA = e.oldSize;
        const uint64_t offB = e.newOffset == kInvalidOffset ? 0 : e.newOffset;
        const uint64_t lenB = e.newSize;
        d.insert(QStringLiteral("leftTitle"), trApp("A: %1").arg(docA ? docA->name() : QString()));
        d.insert(QStringLiteral("rightTitle"), trApp("B: %1").arg(docB ? docB->name() : QString()));
        d.insert(QStringLiteral("leftHtml"), docA && docA->fileSource_ && docA->fileSource_->size() > 0
                                                 ? excerptHtml(docA->fileSource_, offA, e.kind == StructuralChangeKind::Added ? 0 : std::max<uint64_t>(1, lenA))
                                                 : QString());
        d.insert(QStringLiteral("rightHtml"), docB && docB->fileSource_ && docB->fileSource_->size() > 0
                                                  ? excerptHtml(docB->fileSource_, offB, e.kind == StructuralChangeKind::Removed ? 0 : std::max<uint64_t>(1, lenB))
                                                  : QString());
        Q_UNUSED(keyA);
        Q_UNUSED(keyB);
    }
    d.insert(QStringLiteral("fields"), fieldList({
                                           {trApp("Change"), structuralChangeLabel(e.kind)},
                                           {trApp("Change category"), e.category},
                                           {trApp("Node type"), e.nodeType},
                                           {trApp("Name"), e.name},
                                           {trApp("GUID"), e.guid.isEmpty() ? trApp("Not applicable") : e.guid},
                                           {trApp("Identity key"), e.key},
                                           {trApp("Depth"), QString::number(e.depth)},
                                           {trApp("Compression-only"), e.compressionOnly ? trApp("yes (decoded content byte-identical)") : trApp("no")},
                                           {trApp("Padding-only"), e.paddingOnly ? trApp("yes (parsed sections byte-identical)") : trApp("no")},
                                           {trApp("Relocation metadata changed"), e.relocationMetadataChanged ? trApp("yes (relocation-only equivalence not claimed)") : trApp("no")},
                                           {trApp("Old physical offset"), e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset)},
                                           {trApp("New physical offset"), e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset)},
                                           {trApp("Old / new size"), QStringLiteral("%1 / %2 bytes").arg(e.oldSize).arg(e.newSize)},
                                           {trApp("Confidence"), e.confidence},
                                           {trApp("Old integrity"), e.oldIntegrity.isEmpty() ? QStringLiteral("-") : e.oldIntegrity},
                                           {trApp("New integrity"), e.newIntegrity.isEmpty() ? QStringLiteral("-") : e.newIntegrity},
                                           {trApp("Old content SHA-256"), e.oldHash.isEmpty() ? QStringLiteral("-") : e.oldHash},
                                           {trApp("New content SHA-256"), e.newHash.isEmpty() ? QStringLiteral("-") : e.newHash},
                                           {trApp("Details"), e.details},
                                       }));
    compareDetail_ = d;
    emit compareDetailChanged();
    updateInspector();
}

void AppController::exportStructuralComparison(const QString &format)
{
    if (!structReady_) {
        showMessage(QStringLiteral("warning"), trApp("Run a structural comparison before exporting."));
        return;
    }
    ReportFormat fmt = ReportFormat::Json;
    if (!parseReportFormat(format, fmt) || (fmt != ReportFormat::Json && fmt != ReportFormat::Csv && fmt != ReportFormat::Html)) {
        showMessage(QStringLiteral("warning"), trApp("Structural comparison export supports JSON, CSV and HTML."));
        return;
    }
    const QString filter = fmt == ReportFormat::Json ? trApp("JSON files (*.json)") : fmt == ReportFormat::Csv ? trApp("CSV files (*.csv)")
                                                                                                               : trApp("HTML reports (*.html)");
    QString path = chooseSaveFile(trApp("Export structural comparison"), QDir::home().filePath(QStringLiteral("firmware-comparison.") + reportFormatKey(fmt)), filter);
    if (path.isEmpty())
        return;
    QString err;
    QByteArray bytes;
    if (fmt == ReportFormat::Json || fmt == ReportFormat::Html)
        bytes = renderRevisionComparisonExport(revisionResult_, fmt, structNameA_, structNameB_, structShaA_, structShaB_, &err);
    else
        bytes = renderComparisonExport(structResult_, fmt, structNameA_, structNameB_, structShaA_, structShaB_, &err);
    if (!err.isEmpty() || !writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("Could not export comparison: %1").arg(err));
        return;
    }
    if (project_.isOpen()) {
        QString dbErr;
        project_.addExportRecord(structShaA_, reportFormatKey(fmt), path, &dbErr);
        refreshProjectModels();
    }
    showMessage(QStringLiteral("info"), trApp("Exported structural comparison to %1").arg(path));
}

void AppController::navigateComparisonToTree(const QString &side)
{
    const bool sideB = side.compare(QStringLiteral("B"), Qt::CaseInsensitive) == 0;
    if (compareDetail_.value(QStringLiteral("mode")).toString() != QStringLiteral("structural")) {
        showMessage(QStringLiteral("info"), trApp("Select a structural difference row first to reveal its tree node."));
        return;
    }
    const QString key = compareDetail_.value(sideB ? QStringLiteral("newStableKey") : QStringLiteral("oldStableKey")).toString();
    if (key.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("This difference has no tree node on image %1 (the node was added or removed).").arg(sideB ? QStringLiteral("B") : QStringLiteral("A")));
        return;
    }
    const int docIndex = sideB ? compareBIndex_ : compareAIndex_;
    ImageDocument *doc = documentAt(docIndex);
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("The comparison image is no longer open."));
        return;
    }
    const int nodeId = doc->treeModel_->nodeIdForStableKey(key);
    if (nodeId < 0) {
        showMessage(QStringLiteral("warning"), trApp("The comparison evidence node is not present in image %1's current tree.").arg(sideB ? QStringLiteral("B") : QStringLiteral("A")));
        return;
    }
    if (activeIndex_ != docIndex) {
        if (aiBusy_) {
            showMessage(QStringLiteral("warning"), trApp("Cancel or wait for the active local AI request before switching images."));
            return;
        }
        activateDocument(docIndex, true);
        doc = documentAt(docIndex);
    }
    doc->treeModel_->selectStableKey(key);
    setCurrentPage(QStringLiteral("explorer"));
    selectTreeNode(nodeId);
    updateInspector();
}

void AppController::navigateComparisonToHex(const QString &side)
{
    const bool sideB = side.compare(QStringLiteral("B"), Qt::CaseInsensitive) == 0;
    const bool structural = compareDetail_.value(QStringLiteral("mode")).toString() == QStringLiteral("structural");
    if (!structural && compareDetail_.value(QStringLiteral("mode")).toString() != QStringLiteral("raw")) {
        showMessage(QStringLiteral("info"), trApp("Select a comparison difference row first."));
        return;
    }
    const int docIndex = sideB ? compareBIndex_ : compareAIndex_;
    ImageDocument *doc = documentAt(docIndex);
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("The comparison image is no longer open."));
        return;
    }
    if (activeIndex_ != docIndex) {
        if (aiBusy_) {
            showMessage(QStringLiteral("warning"), trApp("Cancel or wait for the active local AI request before switching images."));
            return;
        }
        activateDocument(docIndex, true);
        doc = documentAt(docIndex);
    }
    if (!doc)
        return;

    std::shared_ptr<const ByteSource> stream = doc->fileSource_;
    QString provenance = trApp("Original image bytes (physical offsets)");
    bool derived = false;
    uint64_t offset = 0;
    uint64_t length = 1;
    if (structural) {
        const QString key = compareDetail_.value(sideB ? QStringLiteral("newStableKey") : QStringLiteral("oldStableKey")).toString();
        FirmwareNode *node = nullptr;
        if (!key.isEmpty()) {
            const int nodeId = doc->treeModel_->nodeIdForStableKey(key);
            if (nodeId >= 0)
                node = doc->treeModel_->node(nodeId);
        }
        if (node) {
            if (node->derived && node->source) {
                stream = node->source;
                derived = true;
                provenance = node->provenance;
            }
            offset = node->sourceOffset;
            length = node->size;
        } else {
            const QString offText = compareDetail_.value(sideB ? QStringLiteral("newOffset") : QStringLiteral("oldOffset")).toString();
            bool ok = false;
            const qulonglong parsed = offText.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? offText.mid(2).toULongLong(&ok, 16) : 0;
            offset = ok ? static_cast<uint64_t>(parsed) : 0;
            const double sizeValue = compareDetail_.value(sideB ? QStringLiteral("newSize") : QStringLiteral("oldSize")).toDouble();
            length = std::max<uint64_t>(1, static_cast<uint64_t>(std::max(0.0, sizeValue)));
        }
    } else {
        offset = static_cast<uint64_t>(std::max(0.0, compareDetail_.value(sideB ? QStringLiteral("offsetBValue") : QStringLiteral("offsetAValue")).toDouble()));
        length = static_cast<uint64_t>(std::max(0.0, compareDetail_.value(sideB ? QStringLiteral("lengthB") : QStringLiteral("lengthA")).toDouble()));
        if (length == 0)
            length = 1;
    }
    if (!stream || stream->size() == 0) {
        showMessage(QStringLiteral("warning"), trApp("No byte stream is available for this comparison evidence."));
        return;
    }
    const uint64_t total = stream->size();
    const uint64_t start = std::min(offset, total - 1);
    const uint64_t take = std::max<uint64_t>(1, std::min<uint64_t>(std::max<uint64_t>(1, length), total - start));
    doc->setHexHighlight(start, take);
    hexSelStart_ = start;
    hexSelLength_ = take;
    setHexSearchState({}, -1, QString());
    doc->setHexSource(stream, provenance, derived, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    setCurrentPage(QStringLiteral("hex"));
    doc->requestHexJump(start, take);
    updateInspector();
}

// ---------------------------------------------------------------------------
// Disassembly
// ---------------------------------------------------------------------------

void AppController::runDisassembly(const QString &arch, const QString &offsetText, const QString &lengthText, const QString &baseText)
{
    ImageDocument *doc = activeDocument();
    auto fail = [&](const QString &error) {
        disasmState_ = QStringLiteral("failed");
        disasmError_ = error;
        disasmSummary_.clear();
        disasmSummary_.insert(QStringLiteral("error"), error);
        disasmModel_->clear();
        lastDisasm_ = DisasmResult{};
        selectedDisasmRow_ = -1;
        selectedDisasmInstruction_.clear();
        emit disasmChanged();
        if (currentPage_ == QStringLiteral("disassembly"))
            updateInspector();
    };
    if (!doc) {
        fail(trApp("Open a firmware image and select an executable before disassembling."));
        return;
    }
    std::shared_ptr<const ByteSource> payloadSource = doc->fileSource_;
    FirmwareNode *payloadNode = nullptr;
    QString payloadName = doc->name();
    if (doc->selectedExecutableIndex_ >= 0 && doc->selectedExecutableIndex_ < static_cast<int>(doc->execRecords_.size())) {
        const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(doc->selectedExecutableIndex_)];
        payloadNode = rec.node;
        payloadName = rec.info.format + QStringLiteral(" ") + rec.info.arch;
        if (rec.node) {
            const auto slice = std::make_shared<SliceByteSource>(rec.node->source, rec.node->payloadOffset(), rec.node->payloadSize(), "executable-payload");
            payloadSource = slice;
        }
    }
    const uint64_t payloadSize = payloadSource->size();
    uint64_t offset = 0, length = 256, base = 0;
    if (!parseHexOrDec(offsetText, 0, offset, true) || !parseHexOrDec(lengthText, 256, length, false) || !parseHexOrDec(baseText, 0, base, true)) {
        fail(trApp("Disassembly offset/length/base values must be numeric (offset and base accept hexadecimal, e.g. 0x1000)."));
        return;
    }
    if (offset >= payloadSize && payloadSize > 0) {
        fail(trApp("Disassembly offset %1 lies outside the %2-byte executable payload.").arg(formatOffset(offset)).arg(payloadSize));
        return;
    }
    length = std::clamp<uint64_t>(length, 1, 65536);
    if (length > payloadSize - std::min(offset, payloadSize))
        length = payloadSize - std::min(offset, payloadSize);
    QString archMessage;
    DisasmOptions options;
    options.arch = arch;
    if (options.arch == QStringLiteral("auto") || options.arch.isEmpty()) {
        const QString key = doc->selectedExecutableIndex_ >= 0 ? doc->execRecords_[static_cast<size_t>(doc->selectedExecutableIndex_)].info.archKey : QString();
        const QString mapped = execDisasmArch(key, archMessage);
        if (mapped.isEmpty()) {
            fail(trApp("Automatic architecture selection is not reliable here. Choose an architecture explicitly (x86-16, x86-32, x64, arm, thumb or arm64)."));
            return;
        }
        options.arch = mapped;
    }
    options.offset = offset;
    options.length = length;
    options.baseAddress = base;
    options.maxInstructions = 4096;
    const Bytes data = payloadSource->read(0, payloadSize);
    const DisasmResult result = disassemble(data, options, {});
    lastDisasm_ = result;
    lastDisasmContext_.clear();
    if (!result.ok) {
        fail(result.error);
        return;
    }
    disasmModel_->clear();
    QList<QVariantMap> rows;
    int idx = 0;
    for (const Instruction &ins : result.instructions) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("address"), QStringLiteral("0x%1").arg(ins.address, 8, 16, QLatin1Char('0')).toUpper());
        m.insert(QStringLiteral("bytes"), bytesToHex(Bytes(reinterpret_cast<const uint8_t *>(ins.bytes.constData()), static_cast<size_t>(ins.bytes.size())), true, true));
        m.insert(QStringLiteral("mnemonic"), ins.mnemonic);
        m.insert(QStringLiteral("operands"), ins.operands);
        m.insert(QStringLiteral("branch"), ins.branch);
        m.insert(QStringLiteral("call"), ins.call);
        m.insert(QStringLiteral("indirect"), ins.indirect);
        QString target;
        if (ins.hasTarget)
            target = formatOffset(ins.target) + (ins.targetResolved ? QString() : trApp(" (outside selected range)"));
        else if (ins.indirect)
            target = trApp("<indirect>");
        m.insert(QStringLiteral("target"), target);
        m.insert(QStringLiteral("offset"), formatOffset(offset + ins.offset));
        m.insert(QStringLiteral("annotation"), ins.returnInstruction ? trApp("return") : (ins.call ? trApp("call") : (ins.branch ? trApp("branch") : QString())));
        rows.append(m);
    }
    disasmModel_->setRecords(rows);
    disasmState_ = QStringLiteral("done");
    disasmError_.clear();
    disasmSummary_.clear();
    disasmSummary_.insert(QStringLiteral("ok"), true);
    disasmSummary_.insert(QStringLiteral("arch"), result.archUsed);
    disasmSummary_.insert(QStringLiteral("executable"), payloadName);
    disasmSummary_.insert(QStringLiteral("rangeOffset"), formatOffset(offset));
    disasmSummary_.insert(QStringLiteral("rangeLength"), double(length));
    disasmSummary_.insert(QStringLiteral("baseAddress"), formatOffset(base));
    disasmSummary_.insert(QStringLiteral("instructionCount"), static_cast<int>(result.instructions.size()));
    disasmSummary_.insert(QStringLiteral("bytesConsumed"), static_cast<double>(result.bytesConsumed));
    disasmSummary_.insert(QStringLiteral("truncated"), result.truncated);
    disasmSummary_.insert(QStringLiteral("note"), result.truncated ? result.error : trApp("Static linear disassembly. Addresses, mnemonics and operands are produced by Capstone; execution never occurs."));
    disasmNode_ = payloadNode;
    disasmDocId_ = doc->docId;
    disasmPayloadBase_ = payloadNode ? payloadNode->payloadOffset() : 0;
    selectedDisasmRow_ = -1;
    selectedDisasmInstruction_.clear();
    QStringList ctx;
    ctx << QStringLiteral("Executable/context: %1").arg(payloadName)
        << QStringLiteral("Architecture: %1; selected range offset %2, length %3; base address %4").arg(result.archUsed, formatOffset(offset)).arg(length).arg(formatOffset(base))
        << QStringLiteral("Static Capstone disassembly (not execution; no decompilation):");
    const size_t shown = std::min<size_t>(result.instructions.size(), 300);
    for (size_t i = 0; i < shown; ++i) {
        const Instruction &ins = result.instructions[i];
        ctx << QStringLiteral("%1  %2  %3 %4").arg(formatOffset(ins.address), bytesToHex(Bytes(reinterpret_cast<const uint8_t *>(ins.bytes.constData()), static_cast<size_t>(ins.bytes.size())), true, true), ins.mnemonic, ins.operands);
    }
    if (result.instructions.size() > shown)
        ctx << QStringLiteral("... %1 further instructions omitted from this context").arg(result.instructions.size() - shown);
    if (result.truncated)
        ctx << result.error;
    lastDisasmContext_ = ctx.join(QLatin1Char('\n'));
    emit disasmChanged();
    if (currentPage_ == QStringLiteral("disassembly"))
        updateInspector();
}

void AppController::disassembleSelectedExecutable()
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image first."));
        return;
    }
    if (doc->selectedExecutableIndex_ < 0 || doc->selectedExecutableIndex_ >= static_cast<int>(doc->execRecords_.size())) {
        showMessage(QStringLiteral("warning"), trApp("Select an executable in the Executables workspace first."));
        return;
    }
    const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(doc->selectedExecutableIndex_)];
    const ExecutableInfo &e = rec.info;
    QString label;
    const QString arch = execDisasmArch(e.archKey, label);
    if (arch.isEmpty()) {
        setCurrentPage(QStringLiteral("disassembly"));
        runDisassembly(QStringLiteral("auto"), QStringLiteral("0"), QStringLiteral("256"), QStringLiteral("0"));
        return;
    }
    const uint64_t payloadSize = rec.node ? rec.node->payloadSize() : e.size;
    uint64_t offset = e.entryPointOffset != kInvalidOffset && e.entryPointOffset < payloadSize ? e.entryPointOffset : 0;
    const uint64_t length = std::min<uint64_t>(384, payloadSize > offset ? payloadSize - offset : 256);
    const uint64_t base = (e.hasImageBase ? e.imageBase : 0) + e.entryPoint + (e.entryPointOffset != kInvalidOffset && offset != e.entryPointOffset ? 0 : 0);
    // The base corresponds to the virtual address of the disassembled start (entry point when available).
    const uint64_t startBase = (e.hasImageBase ? e.imageBase : 0) + (e.entryPointOffset != kInvalidOffset ? e.entryPoint : 0);
    Q_UNUSED(base);
    setCurrentPage(QStringLiteral("disassembly"));
    runDisassembly(arch, formatOffset(offset), QString::number(length), formatOffset(startBase));
}

void AppController::selectDisasmRow(int row)
{
    if (row < 0 || row >= disasmModel_->count())
        return;
    selectedDisasmRow_ = row;
    selectedDisasmInstruction_ = disasmModel_->recordAt(row);
    if (currentPage_ == QStringLiteral("disassembly"))
        updateInspector();
}

void AppController::showDisasmInstructionInHex()
{
    ImageDocument *doc = activeDocument();
    if (!doc || selectedDisasmInstruction_.isEmpty() || disasmDocId_ != doc->docId || lastDisasm_.instructions.empty()) {
        showMessage(QStringLiteral("info"), trApp("Select a disassembled instruction first."));
        return;
    }
    if (selectedDisasmRow_ < 0 || selectedDisasmRow_ >= static_cast<int>(lastDisasm_.instructions.size()))
        return;
    const Instruction &ins = lastDisasm_.instructions[static_cast<size_t>(selectedDisasmRow_)];
    const uint64_t streamOffset = disasmPayloadBase_ + lastDisasm_.sourceOffset + ins.offset;
    std::shared_ptr<const ByteSource> stream;
    bool derived = false;
    QString provenance;
    if (disasmNode_) {
        stream = disasmNode_->source;
        derived = disasmNode_->derived;
        provenance = derived ? disasmNode_->provenance : trApp("Original image bytes (physical offsets)");
        if (!derived) {
            stream = doc->fileSource_;
            provenance = trApp("Original image bytes (physical offsets)");
        }
    } else {
        stream = doc->fileSource_;
        provenance = trApp("Original image bytes (physical offsets)");
    }
    if (!stream || !stream->inRange(streamOffset, ins.bytes.size())) {
        showMessage(QStringLiteral("warning"), trApp("The instruction bytes cannot be mapped reliably to a hex byte stream."));
        return;
    }
    doc->setHexHighlight(streamOffset, static_cast<uint64_t>(ins.bytes.size()));
    hexSelStart_ = streamOffset;
    hexSelLength_ = std::max<uint64_t>(1, static_cast<uint64_t>(ins.bytes.size()));
    setHexSearchState({}, -1, QString());
    doc->setHexSource(stream, provenance, derived, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    setCurrentPage(QStringLiteral("hex"));
}

// ---------------------------------------------------------------------------
// Ghidra comparison
// ---------------------------------------------------------------------------

void AppController::compareGhidraAcrossImages()
{
    ImageDocument *docA = documentAt(compareAIndex_);
    ImageDocument *docB = documentAt(compareBIndex_);
    if (!docA || !docB) {
        ghidraCompareState_ = QStringLiteral("failed");
        ghidraCompareError_ = trApp("Select images A and B on the Compare page, then run Ghidra analysis on a module in each image.");
        ghidraCompareSummary_.clear();
        ghidraCompareModel_->clear();
        emit ghidraCompareChanged();
        return;
    }
    if (docA->ghidraAnalyses_.empty() || docB->ghidraAnalyses_.empty()) {
        ghidraCompareState_ = QStringLiteral("failed");
        ghidraCompareError_ = trApp("Both selected images need at least one completed Ghidra analysis. Run 'Analyze selected executable with Ghidra' in each image first.");
        ghidraCompareSummary_.clear();
        ghidraCompareModel_->clear();
        emit ghidraCompareChanged();
        return;
    }
    const GhidraAnalysisResult &a = docA->ghidraAnalyses_.back();
    const GhidraAnalysisResult &b = docB->ghidraAnalyses_.back();
    ghidraCompareNameA_ = docA->name();
    ghidraCompareNameB_ = docB->name();
    ghidraComparison_ = compareGhidraAnalyses(a, b);
    QList<QVariantMap> rows;
    int idx = 0;
    for (const GhidraFunctionMatch &m : ghidraComparison_.entries) {
        QVariantMap r;
        r.insert(QStringLiteral("index"), idx++);
        r.insert(QStringLiteral("kind"), ghidraMatchKey(m.kind));
        r.insert(QStringLiteral("kindLabel"), ghidraMatchLabel(m.kind));
        r.insert(QStringLiteral("oldName"), m.oldName);
        r.insert(QStringLiteral("newName"), m.newName);
        r.insert(QStringLiteral("oldEntry"), formatOffset(m.oldEntry));
        r.insert(QStringLiteral("newEntry"), m.newName.isEmpty() ? QStringLiteral("-") : formatOffset(m.newEntry));
        r.insert(QStringLiteral("oldOffset"), m.oldFileOffset ? formatOffset(*m.oldFileOffset) : QStringLiteral("-"));
        r.insert(QStringLiteral("newOffset"), m.newFileOffset ? formatOffset(*m.newFileOffset) : QStringLiteral("-"));
        r.insert(QStringLiteral("confidence"), m.confidence);
        r.insert(QStringLiteral("details"), m.details);
        r.insert(QStringLiteral("pseudocodeChanged"), m.pseudocodeChanged);
        r.insert(QStringLiteral("instructionsChanged"), m.instructionsChanged);
        rows.append(r);
    }
    ghidraCompareModel_->setRecords(rows);
    ghidraCompareSummary_.clear();
    ghidraCompareSummary_.insert(QStringLiteral("entries"), static_cast<int>(ghidraComparison_.entries.size()));
    ghidraCompareSummary_.insert(QStringLiteral("symbolMatches"), ghidraComparison_.symbolMatches);
    ghidraCompareSummary_.insert(QStringLiteral("normalizedMatches"), ghidraComparison_.normalizedMatches);
    ghidraCompareSummary_.insert(QStringLiteral("structuralMatches"), ghidraComparison_.structuralMatches);
    ghidraCompareSummary_.insert(QStringLiteral("ambiguousMatches"), ghidraComparison_.ambiguousMatches);
    ghidraCompareSummary_.insert(QStringLiteral("onlyOld"), ghidraComparison_.onlyOld);
    ghidraCompareSummary_.insert(QStringLiteral("onlyNew"), ghidraComparison_.onlyNew);
    ghidraCompareSummary_.insert(QStringLiteral("oldExecutable"), a.executableName);
    ghidraCompareSummary_.insert(QStringLiteral("newExecutable"), b.executableName);
    ghidraCompareSummary_.insert(QStringLiteral("nameA"), docA->name());
    ghidraCompareSummary_.insert(QStringLiteral("nameB"), docB->name());
    ghidraCompareSummary_.insert(QStringLiteral("shaA"), docA->sha256_);
    ghidraCompareSummary_.insert(QStringLiteral("shaB"), docB->sha256_);
    ghidraCompareSummary_.insert(QStringLiteral("warnings"), ghidraComparison_.warnings);
    ghidraCompareState_ = QStringLiteral("done");
    ghidraCompareError_.clear();
    emit ghidraCompareChanged();
    selectedGhidraCompareRow_ = ghidraComparison_.entries.empty() ? -1 : 0;
    if (selectedGhidraCompareRow_ >= 0)
        selectGhidraCompareRow(0);
    else {
        ghidraCompareDetail_.clear();
        emit ghidraCompareDetailChanged();
    }
    showMessage(QStringLiteral("info"), trApp("Ghidra analysis comparison completed: %1 symbol, %2 normalized-sequence, %3 approximate and %4 ambiguous matches.")
                                            .arg(ghidraComparison_.symbolMatches)
                                            .arg(ghidraComparison_.normalizedMatches)
                                            .arg(ghidraComparison_.structuralMatches)
                                            .arg(ghidraComparison_.ambiguousMatches));
}

void AppController::selectGhidraCompareRow(int row)
{
    if (row < 0 || row >= static_cast<int>(ghidraComparison_.entries.size()))
        return;
    selectedGhidraCompareRow_ = row;
    const GhidraFunctionMatch &m = ghidraComparison_.entries[static_cast<size_t>(row)];
    QVariantMap d;
    d.insert(QStringLiteral("index"), row);
    d.insert(QStringLiteral("kind"), ghidraMatchKey(m.kind));
    d.insert(QStringLiteral("kindLabel"), ghidraMatchLabel(m.kind));
    d.insert(QStringLiteral("title"), m.oldName.isEmpty() ? m.newName : m.oldName);
    d.insert(QStringLiteral("confidence"), m.confidence);
    d.insert(QStringLiteral("similarity"), m.similarity);
    d.insert(QStringLiteral("details"), m.details);
    d.insert(QStringLiteral("oldName"), m.oldName);
    d.insert(QStringLiteral("newName"), m.newName);
    d.insert(QStringLiteral("oldEntry"), m.oldName.isEmpty() ? QStringLiteral("-") : formatOffset(m.oldEntry));
    d.insert(QStringLiteral("newEntry"), m.newName.isEmpty() ? QStringLiteral("-") : formatOffset(m.newEntry));
    d.insert(QStringLiteral("oldFileOffset"), m.oldFileOffset ? formatOffset(*m.oldFileOffset) : QStringLiteral("-"));
    d.insert(QStringLiteral("newFileOffset"), m.newFileOffset ? formatOffset(*m.newFileOffset) : QStringLiteral("-"));
    d.insert(QStringLiteral("oldPseudocode"), m.oldPseudocode);
    d.insert(QStringLiteral("newPseudocode"), m.newPseudocode);
    d.insert(QStringLiteral("pseudocodeChanged"), m.pseudocodeChanged);
    d.insert(QStringLiteral("instructionsChanged"), m.instructionsChanged);
    d.insert(QStringLiteral("constantsChanged"), m.constantsChanged);
    d.insert(QStringLiteral("callRelationshipsChanged"), m.callRelationshipsChanged);
    d.insert(QStringLiteral("nameA"), ghidraCompareNameA_);
    d.insert(QStringLiteral("nameB"), ghidraCompareNameB_);
    ghidraCompareDetail_ = d;
    emit ghidraCompareDetailChanged();
}

// ---------------------------------------------------------------------------
// Inspector, selections and contextual actions
// ---------------------------------------------------------------------------

QVariantMap AppController::baseInspector(const QString &title, const QString &subtitle) const
{
    QVariantMap m = baseInspectorMap();
    m.insert(QStringLiteral("title"), title);
    m.insert(QStringLiteral("subtitle"), subtitle);
    return m;
}

QVariantMap AppController::makeNodeInspector(ImageDocument *doc, FirmwareNode *node, int nodeId)
{
    QVariantMap m = baseInspectorMap();
    if (!doc || !node)
        return m;
    const QVariantMap info = doc->treeModel_->nodeInfo(nodeId);
    inspectorScope_ = QStringLiteral("explorer");
    inspectorNodeId_ = nodeId;
    inspectorKey_ = info.value(QStringLiteral("stableKey")).toString();
    m.insert(QStringLiteral("kind"), QStringLiteral("node"));
    m.insert(QStringLiteral("scope"), QStringLiteral("explorer"));
    m.insert(QStringLiteral("title"), info.value(QStringLiteral("name")).toString());
    m.insert(QStringLiteral("subtitle"), info.value(QStringLiteral("type")).toString());
    m.insert(QStringLiteral("badge"), info.value(QStringLiteral("integrity")).toString());
    m.insert(QStringLiteral("sourceIndex"), nodeId);
    m.insert(QStringLiteral("fields"), fieldList({
                                           {trApp("Type"), info.value(QStringLiteral("type")).toString()},
                                           {trApp("GUID"), info.value(QStringLiteral("guid")).toString().isEmpty() ? trApp("Not applicable") : info.value(QStringLiteral("guid")).toString()},
                                           {trApp("Physical offset"), info.value(QStringLiteral("physicalOffset")).toString()},
                                           {trApp("Logical offset"), info.value(QStringLiteral("logicalOffset")).toString()},
                                           {trApp("Source stream"), info.value(QStringLiteral("derived")).toBool() ? trApp("Derived / decoded byte stream (not an original physical offset)") : trApp("Original image bytes (physical offsets)")},
                                           {trApp("Provenance"), info.value(QStringLiteral("provenance")).toString()},
                                           {trApp("Size"), trApp("%1 bytes (%2)").arg(info.value(QStringLiteral("sizeText")).toString(), QString::number(static_cast<qulonglong>(info.value(QStringLiteral("size")).toDouble())))},
                                           {trApp("Header / payload"), trApp("%1 / %2 bytes").arg(static_cast<qulonglong>(info.value(QStringLiteral("headerSize")).toDouble())).arg(static_cast<qulonglong>(info.value(QStringLiteral("payloadSize")).toDouble()))},
                                           {trApp("Integrity"), info.value(QStringLiteral("integrity")).toString()},
                                           {trApp("Supported"), info.value(QStringLiteral("supported")).toBool() ? trApp("yes") : trApp("no (raw bytes remain available)")},
                                           {trApp("Attributes"), info.value(QStringLiteral("attributes")).toString()},
                                           {trApp("Warnings"), info.value(QStringLiteral("warnings")).toStringList().join(QStringLiteral(" | "))},
                                           {trApp("Detail"), info.value(QStringLiteral("detail")).toString()},
                                           {trApp("Stable node key"), info.value(QStringLiteral("stableKey")).toString()},
                                       }));
    QVariantList actions;
    actions.append(actionMap(QStringLiteral("view_hex"), trApp("View in Hex"), true));
    actions.append(actionMap(QStringLiteral("extract_full"), trApp("Extract full node")));
    if (info.value(QStringLiteral("payloadSize")).toDouble() > 0)
        actions.append(actionMap(QStringLiteral("extract_payload"), trApp("Extract payload")));
    if (info.value(QStringLiteral("hasDecoded")).toBool())
        actions.append(actionMap(QStringLiteral("extract_decoded"), trApp("Extract decoded data")));
    const bool bookmarked = doc->treeModel_->bookmarkedKeys().contains(inspectorKey_);
    actions.append(actionMap(QStringLiteral("toggle_bookmark"), bookmarked ? trApp("Remove bookmark") : trApp("Bookmark node")));
    if (info.value(QStringLiteral("parentId")).toInt() >= 0)
        actions.append(actionMap(QStringLiteral("goto_parent"), trApp("Select parent")));
    actions.append(actionMap(QStringLiteral("ask"), trApp("Explain with Assistant")));
    m.insert(QStringLiteral("actions"), actions);
    const bool noteAllowed = project_.isOpen() && doc->projectImageId > 0;
    m.insert(QStringLiteral("noteEditor"), noteAllowed);
    m.insert(QStringLiteral("noteKey"), inspectorKey_);
    m.insert(QStringLiteral("noteHint"), noteAllowed ? trApp("Project-local note for this node. Notes are stored in the project database, never in the firmware file.")
                                                     : trApp("Open a project and add this image to the project to persist bookmarks and notes."));
    if (noteAllowed) {
        QString noteText;
        QString err;
        const auto notes = project_.notes(doc->projectImageId, &err);
        for (auto it = notes.rbegin(); it != notes.rend(); ++it) {
            if (it->nodeKey == inspectorKey_) {
                noteText = it->text;
                break;
            }
        }
        m.insert(QStringLiteral("noteText"), noteText);
    }
    return m;
}

QVariantMap AppController::makeHexInspector() const
{
    QVariantMap m = baseInspectorMap();
    m.insert(QStringLiteral("kind"), QStringLiteral("hex"));
    m.insert(QStringLiteral("scope"), QStringLiteral("hex"));
    m.insert(QStringLiteral("title"), trApp("Byte inspector"));
    ImageDocument *doc = activeDocument();
    m.insert(QStringLiteral("subtitle"), doc ? (doc->hexDerived_ ? trApp("Derived stream - logical offsets") : trApp("Original image - physical offsets")) : QString());
    QVariantList fields;
    for (const QVariant &v : hexInspection_.value(QStringLiteral("fields")).toList()) {
        const QVariantMap fm = v.toMap();
        fields.append(QVariantMap{{QStringLiteral("name"), fm.value(QStringLiteral("name"))}, {QStringLiteral("value"), fm.value(QStringLiteral("value"))}});
    }
    m.insert(QStringLiteral("fields"), fields);
    QVariantList actions;
    actions.append(actionMap(QStringLiteral("copy_hex"), trApp("Copy hex")));
    actions.append(actionMap(QStringLiteral("copy_spaced"), trApp("Copy spaced hex")));
    actions.append(actionMap(QStringLiteral("copy_ascii"), trApp("Copy ASCII")));
    actions.append(actionMap(QStringLiteral("copy_c"), trApp("Copy C array")));
    actions.append(actionMap(QStringLiteral("save_search"), trApp("Save last hex search")));
    actions.append(actionMap(QStringLiteral("ask"), trApp("Explain selection with Assistant")));
    m.insert(QStringLiteral("actions"), actions);
    return m;
}

void AppController::updateInspector()
{
    ImageDocument *doc = activeDocument();
    QVariantMap m = baseInspectorMap();
    inspectorScope_.clear();
    inspectorNodeId_ = -1;

    if (currentPage_ == QStringLiteral("overview")) {
        m = baseInspector(trApp("Image overview"), trApp("Current image summary"));
        m.insert(QStringLiteral("kind"), QStringLiteral("overview"));
        m.insert(QStringLiteral("scope"), QStringLiteral("summary"));
        QVariantList fields;
        auto add = [&](const QString &k, const QString &v) { fields.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}}); };
        if (doc) {
            const QVariantMap s = doc->summary_;
            add(trApp("Name"), s.value(QStringLiteral("name")).toString());
            add(trApp("SHA-256"), doc->sha256_);
            add(trApp("Format"), s.value(QStringLiteral("format")).toString());
            add(trApp("Detection confidence"), s.value(QStringLiteral("confidence")).toString());
            add(trApp("Detection evidence"), s.value(QStringLiteral("evidence")).toString());
            add(trApp("Parser version"), s.value(QStringLiteral("parserVersion")).toString());
            add(trApp("Firmware volumes / files / sections"), QStringLiteral("%1 / %2 / %3").arg(static_cast<qint64>(s.value(QStringLiteral("firmwareVolumeCount")).toDouble())).arg(static_cast<qint64>(s.value(QStringLiteral("fileCount")).toDouble())).arg(static_cast<qint64>(s.value(QStringLiteral("sectionCount")).toDouble())));
            add(trApp("Decoded sections / bytes"), QStringLiteral("%1 / %2").arg(static_cast<qint64>(s.value(QStringLiteral("decodedSectionCount")).toDouble())).arg(s.value(QStringLiteral("decompressedText")).toString()));
            add(trApp("ACPI tables"), QString::number(s.value(QStringLiteral("acpiTableCount")).toInt()));
            add(trApp("Validated executables"), QString::number(s.value(QStringLiteral("executableCount")).toInt()));
            add(trApp("Findings (high / medium / low / info)"), QStringLiteral("%1 / %2 / %3 / %4").arg(s.value(QStringLiteral("findingsHigh")).toInt()).arg(s.value(QStringLiteral("findingsMedium")).toInt()).arg(s.value(QStringLiteral("findingsLow")).toInt()).arg(s.value(QStringLiteral("findingsInfo")).toInt()));
            add(trApp("Bookmark / note hint"), trApp("Select a node in the Firmware Explorer to bookmark it or attach a project note."));
            m.insert(QStringLiteral("actions"), QVariantList{actionMap(QStringLiteral("ask"), trApp("Explain firmware summary with Assistant"))});
        } else {
            add(trApp("Status"), trApp("No image is open."));
            add(trApp("Getting started"), trApp("Open a firmware or binary image, or drop a path into 'Open image'. Analysis is offline and read-only."));
        }
        m.insert(QStringLiteral("fields"), fields);
    } else if (currentPage_ == QStringLiteral("explorer")) {
        if (doc && doc->treeModel_->currentNodeId() >= 0) {
            const int nodeId = doc->treeModel_->currentNodeId();
            FirmwareNode *node = doc->treeModel_->node(nodeId);
            m = makeNodeInspector(doc, node, nodeId);
        } else {
            m = baseInspector(trApp("Firmware Explorer"), trApp("Select a node"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), trApp("Open an image to explore firmware volumes, files and sections.")}}));
        }
    } else if (currentPage_ == QStringLiteral("hex")) {
        m = makeHexInspector();
    } else if (currentPage_ == QStringLiteral("compare")) {
        m = baseInspector(trApp("Comparison detail"), trApp("Binary and structural differences"));
        if (!compareDetail_.isEmpty()) {
            m.insert(QStringLiteral("kind"), QStringLiteral("comparison"));
            m.insert(QStringLiteral("scope"), QStringLiteral("comparison"));
            m.insert(QStringLiteral("title"), compareDetail_.value(QStringLiteral("title")).toString());
            m.insert(QStringLiteral("subtitle"), compareDetail_.value(QStringLiteral("kindLabel")).toString());
            m.insert(QStringLiteral("badge"), compareDetail_.value(QStringLiteral("confidence")).toString());
            QVariantList fields;
            if (compareDetail_.value(QStringLiteral("mode")).toString() == QStringLiteral("raw")) {
                auto add = [&](const QString &k, const QString &v) { fields.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}}); };
                add(trApp("Mode"), trApp("Raw binary comparison"));
                add(trApp("Kind"), compareDetail_.value(QStringLiteral("kindLabel")).toString());
                add(trApp("Offset in A"), compareDetail_.value(QStringLiteral("offsetA")).toString());
                add(trApp("Offset in B"), compareDetail_.value(QStringLiteral("offsetB")).toString());
                add(trApp("Length in A"), QString::number(static_cast<qulonglong>(compareDetail_.value(QStringLiteral("lengthA")).toDouble())));
                add(trApp("Length in B"), QString::number(static_cast<qulonglong>(compareDetail_.value(QStringLiteral("lengthB")).toDouble())));
                add(trApp("Summary"), compareDetail_.value(QStringLiteral("summary")).toString());
            } else {
                for (const QVariant &v : compareDetail_.value(QStringLiteral("fields")).toList()) {
                    const QVariantMap fm = v.toMap();
                    fields.append(QVariantMap{{QStringLiteral("name"), fm.value(QStringLiteral("name"))}, {QStringLiteral("value"), fm.value(QStringLiteral("value"))}});
                }
            }
            m.insert(QStringLiteral("fields"), fields);
            QVariantList actions;
            if (compareDetail_.value(QStringLiteral("mode")).toString() == QStringLiteral("raw")) {
                actions.append(actionMap(QStringLiteral("compare_hex_A"), trApp("Show segment A in Hex"), true));
                actions.append(actionMap(QStringLiteral("compare_hex_B"), trApp("Show segment B in Hex")));
            } else {
                actions.append(actionMap(QStringLiteral("compare_tree_A"), trApp("Reveal A in Firmware Explorer"), true));
                actions.append(actionMap(QStringLiteral("compare_tree_B"), trApp("Reveal B in Firmware Explorer")));
                actions.append(actionMap(QStringLiteral("compare_hex_A"), trApp("Show A bytes in Hex")));
                actions.append(actionMap(QStringLiteral("compare_hex_B"), trApp("Show B bytes in Hex")));
            }
            actions.append(actionMap(QStringLiteral("ask"), trApp("Explain difference with Assistant")));
            m.insert(QStringLiteral("actions"), actions);
        } else {
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Raw comparison"), trApp("Select images A and B and run a raw comparison.")},
                                                          {trApp("Structural comparison"), trApp("Select images A and B and run a structural comparison.")},
                                                          {trApp("Limits"), trApp("Raw comparison resynchronizes within a bounded lookahead. Structural comparison covers parsed UEFI volumes, files and sections and labels duplicate-GUID pairings and moves conservatively.")}}));
        }
    } else if (currentPage_ == QStringLiteral("executables")) {
        if (doc && doc->selectedExecutableIndex_ >= 0 && !doc->executableDetail_.isEmpty()) {
            m = baseInspector(doc->executableDetail_.value(QStringLiteral("name")).toString(), trApp("Executable detail"));
            m.insert(QStringLiteral("kind"), QStringLiteral("executable"));
            m.insert(QStringLiteral("scope"), QStringLiteral("executable"));
            m.insert(QStringLiteral("badge"), doc->executableDetail_.value(QStringLiteral("format")).toString());
            m.insert(QStringLiteral("fields"), doc->executableDetail_.value(QStringLiteral("fields")).toList());
            m.insert(QStringLiteral("actions"), QVariantList{
                                                    actionMap(QStringLiteral("disasm_exec"), trApp("Open static disassembly"), true),
                                                    actionMap(QStringLiteral("ghidra_exec"), trApp("Analyze with Ghidra (headless)")),
                                                    actionMap(QStringLiteral("ask"), trApp("Explain executable with Assistant")),
                                                });
        } else {
            m = baseInspector(trApp("Executables"), trApp("Static executable inspection"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), trApp("No executable is selected. Validated PE32/PE32+, UEFI TE and ELF images are listed in the workspace.")},
                                                          {trApp("Limits"), trApp("Firmware executables are not assumed to behave like operating-system executables. Signatures and certificate trust chains are not verified.")}}));
        }
    } else if (currentPage_ == QStringLiteral("disassembly")) {
        m = baseInspector(trApp("Disassembly"), trApp("Capstone static linear disassembly"));
        if (!selectedDisasmInstruction_.isEmpty()) {
            m.insert(QStringLiteral("kind"), QStringLiteral("disassembly"));
            m.insert(QStringLiteral("scope"), QStringLiteral("disassembly"));
            m.insert(QStringLiteral("title"), selectedDisasmInstruction_.value(QStringLiteral("mnemonic")).toString() + QStringLiteral(" ") + selectedDisasmInstruction_.value(QStringLiteral("operands")).toString());
            m.insert(QStringLiteral("subtitle"), selectedDisasmInstruction_.value(QStringLiteral("address")).toString());
            m.insert(QStringLiteral("fields"), fieldList({
                                                   {trApp("Virtual address"), selectedDisasmInstruction_.value(QStringLiteral("address")).toString()},
                                                   {trApp("Bytes"), selectedDisasmInstruction_.value(QStringLiteral("bytes")).toString()},
                                                   {trApp("Mnemonic"), selectedDisasmInstruction_.value(QStringLiteral("mnemonic")).toString()},
                                                   {trApp("Operands"), selectedDisasmInstruction_.value(QStringLiteral("operands")).toString()},
                                                   {trApp("Offset in payload"), selectedDisasmInstruction_.value(QStringLiteral("offset")).toString()},
                                                   {trApp("Control flow"), selectedDisasmInstruction_.value(QStringLiteral("target")).toString().isEmpty() ? selectedDisasmInstruction_.value(QStringLiteral("annotation")).toString() : selectedDisasmInstruction_.value(QStringLiteral("target")).toString()},
                                                   {trApp("Note"), trApp("Linear static disassembly only. No decompilation, function-boundary inference or execution is performed.")},
                                               }));
            m.insert(QStringLiteral("actions"), QVariantList{
                                                    actionMap(QStringLiteral("show_in_hex"), trApp("Show instruction bytes in Hex"), true),
                                                    actionMap(QStringLiteral("copy_bytes"), trApp("Copy instruction bytes")),
                                                    actionMap(QStringLiteral("ask"), trApp("Explain disassembly with Assistant")),
                                                });
        } else {
            QVariantList fields;
            auto add = [&](const QString &k, const QString &v) { fields.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}}); };
            if (!disasmSummary_.isEmpty()) {
                add(trApp("State"), disasmState_);
                add(trApp("Architecture"), disasmSummary_.value(QStringLiteral("arch")).toString());
                add(trApp("Context"), disasmSummary_.value(QStringLiteral("executable")).toString());
                add(trApp("Range"), trApp("offset %1, length %2, base %3").arg(disasmSummary_.value(QStringLiteral("rangeOffset")).toString(), QString::number(disasmSummary_.value(QStringLiteral("rangeLength")).toDouble()), disasmSummary_.value(QStringLiteral("baseAddress")).toString()));
                add(trApp("Instructions"), QString::number(disasmSummary_.value(QStringLiteral("instructionCount")).toInt()));
                add(trApp("Note"), disasmSummary_.value(QStringLiteral("note")).toString());
                if (disasmState_ == QStringLiteral("done"))
                    m.insert(QStringLiteral("actions"), QVariantList{actionMap(QStringLiteral("ask"), trApp("Explain disassembly with Assistant"))});
            } else {
                add(trApp("Status"), trApp("Run disassembly from an executable or enter an architecture, offset, length and base address."));
                add(trApp("Supported architectures"), trApp("x86-16, x86-32, x64, arm, thumb and arm64, subject to the linked Capstone build."));
            }
            m.insert(QStringLiteral("fields"), fields);
        }
    } else if (currentPage_ == QStringLiteral("acpi")) {
        if (doc && selectedAcpiIndex_ >= 0 && selectedAcpiIndex_ < static_cast<int>(doc->acpi_.tables.size())) {
            const AcpiTable &t = doc->acpi_.tables[static_cast<size_t>(selectedAcpiIndex_)];
            m = baseInspector(t.signature + QStringLiteral(" - ") + t.summary, formatOffset(t.offset));
            m.insert(QStringLiteral("kind"), QStringLiteral("acpi"));
            m.insert(QStringLiteral("scope"), QStringLiteral("acpi"));
            m.insert(QStringLiteral("badge"), t.checksumValid ? trApp("checksum valid") : trApp("checksum mismatch"));
            m.insert(QStringLiteral("sourceIndex"), selectedAcpiIndex_);
            QVariantList fields;
            fields.append(QVariantMap{{QStringLiteral("name"), trApp("Detected table")}, {QStringLiteral("value"), t.summary}});
            for (const AcpiField &f : t.fields)
                fields.append(QVariantMap{{QStringLiteral("name"), f.name}, {QStringLiteral("value"), f.value}});
            if (!t.warnings.isEmpty())
                fields.append(QVariantMap{{QStringLiteral("name"), trApp("Warnings")}, {QStringLiteral("value"), t.warnings.join(QStringLiteral(" | "))}});
            fields.append(QVariantMap{{QStringLiteral("name"), trApp("Note")}, {QStringLiteral("value"), trApp("Fields are decoded from actual table bytes. AML payloads are not executed and physical table addresses are not dereferenced.")}});
            m.insert(QStringLiteral("fields"), fields);
            m.insert(QStringLiteral("actions"), QVariantList{actionMap(QStringLiteral("ask"), trApp("Explain ACPI table with Assistant"))});
        } else {
            m = baseInspector(trApp("ACPI Explorer"), trApp("Detected and validated tables"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), doc ? trApp("Select a detected ACPI table to inspect its fields.") : trApp("No image is open.")},
                                                          {trApp("Detection policy"), trApp("Embedded tables are reported only when a recognized signature, in-bounds length and valid checksum are present. AML is never executed.")}}));
        }
    } else if (currentPage_ == QStringLiteral("graph")) {
        if (doc && !selectedGraphGuid_.isEmpty()) {
            m = baseInspector(selectedGraphGuid_, trApp("Module relationship node"));
            m.insert(QStringLiteral("kind"), QStringLiteral("graph"));
            m.insert(QStringLiteral("scope"), QStringLiteral("graph"));
            m.insert(QStringLiteral("graphGuid"), selectedGraphGuid_);
            QStringList incoming, outgoing;
            bool unresolved = false, cycle = false;
            int fileCount = 0;
            QString name;
            for (const QVariant &v : doc->dependencyGraph_.value(QStringLiteral("nodes")).toList()) {
                const QVariantMap nm = v.toMap();
                if (nm.value(QStringLiteral("id")).toString() == selectedGraphGuid_) {
                    unresolved = nm.value(QStringLiteral("unresolved")).toBool();
                    cycle = nm.value(QStringLiteral("cycle")).toBool();
                    fileCount = nm.value(QStringLiteral("fileCount")).toInt();
                    name = nm.value(QStringLiteral("name")).toString();
                    break;
                }
            }
            for (const QVariant &v : doc->dependencyGraph_.value(QStringLiteral("edges")).toList()) {
                const QVariantMap em = v.toMap();
                if (em.value(QStringLiteral("from")).toString() == selectedGraphGuid_)
                    outgoing << em.value(QStringLiteral("to")).toString();
                if (em.value(QStringLiteral("to")).toString() == selectedGraphGuid_)
                    incoming << em.value(QStringLiteral("from")).toString();
            }
            m.insert(QStringLiteral("title"), name.isEmpty() ? selectedGraphGuid_ : name);
            m.insert(QStringLiteral("subtitle"), trApp("Dependency expression GUID reference"));
            m.insert(QStringLiteral("badge"), unresolved ? trApp("unresolved") : cycle ? trApp("cycle")
                                                                                       : trApp("resolved"));
            m.insert(QStringLiteral("fields"), fieldList({
                                                   {trApp("GUID"), selectedGraphGuid_},
                                                   {trApp("Matching firmware files"), unresolved ? trApp("None - unresolved reference") : QString::number(fileCount)},
                                                   {trApp("Cycle membership"), cycle ? trApp("Part of a referenced-GUID cycle") : trApp("No cycle detected")},
                                                   {trApp("References (outgoing)"), outgoing.isEmpty() ? trApp("None") : outgoing.join(QLatin1Char('\n'))},
                                                   {trApp("Referenced by (incoming)"), incoming.isEmpty() ? trApp("None") : incoming.join(QLatin1Char('\n'))},
                                                   {trApp("Evidence"), trApp("Edges come from parsed PUSH/BEFORE/AFTER GUIDs in statically decoded DXE/MM dependency expressions. File order does not establish execution order.")},
                                               }));
            QVariantList actions;
            if (doc->treeModel_->nodeIdForGuid(selectedGraphGuid_) >= 0)
                actions.append(actionMap(QStringLiteral("goto_node"), trApp("Locate file in Firmware Explorer"), true));
            actions.append(actionMap(QStringLiteral("ask"), trApp("Explain dependency with Assistant")));
            m.insert(QStringLiteral("actions"), actions);
        } else {
            m = baseInspector(trApp("Dependency Graph"), trApp("Static GUID relationship view"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), trApp("Select a node in the graph or run analysis after opening an image with DXE/MM dependency expressions.")},
                                                          {trApp("Evidence policy"), trApp("Only GUIDs parsed from valid dependency expressions are shown. Confirmed edges reference file GUIDs present in the image; unresolved references are marked explicitly.")}}));
        }
    } else if (currentPage_ == QStringLiteral("ghidra")) {
        if (doc && doc->selectedGhidraFunction_ >= 0 && !doc->ghidraFunctionDetail_.isEmpty()) {
            const QVariantMap d = doc->ghidraFunctionDetail_;
            m = baseInspector(d.value(QStringLiteral("name")).toString(), trApp("Ghidra function (structured import)"));
            m.insert(QStringLiteral("kind"), QStringLiteral("ghidra"));
            m.insert(QStringLiteral("scope"), QStringLiteral("ghidra"));
            m.insert(QStringLiteral("badge"), d.value(QStringLiteral("decompilationAvailable")).toBool() ? trApp("decompiled") : trApp("no pseudocode"));
            m.insert(QStringLiteral("fields"), fieldList({
                                                   {trApp("Function"), d.value(QStringLiteral("name")).toString()},
                                                   {trApp("Ghidra entry address"), d.value(QStringLiteral("entry")).toString()},
                                                   {trApp("RVA (derived)"), d.value(QStringLiteral("rva")).toString()},
                                                   {trApp("File offset (mapped)"), d.value(QStringLiteral("fileOffset")).toString()},
                                                   {trApp("Signature"), d.value(QStringLiteral("signature")).toString()},
                                                   {trApp("Parameters"), d.value(QStringLiteral("parameters")).toString()},
                                                   {trApp("Body size"), trApp("%1 bytes").arg(static_cast<qulonglong>(d.value(QStringLiteral("bodySize")).toDouble()))},
                                                   {trApp("Instructions / basic blocks"), QStringLiteral("%1 / %2").arg(d.value(QStringLiteral("instructionCount")).toInt()).arg(d.value(QStringLiteral("blockCount")).toInt())},
                                                   {trApp("Constants"), d.value(QStringLiteral("constants")).toString()},
                                                   {trApp("Callers"), d.value(QStringLiteral("callers")).toString()},
                                                   {trApp("Callees"), d.value(QStringLiteral("callees")).toString()},
                                                   {trApp("Note"), trApp("Ghidra function names, boundaries and decompiled pseudocode are tool results and may be heuristic. File offsets are shown only when the validated executable section table maps the virtual address reliably.")},
                                               }));
            m.insert(QStringLiteral("actions"), QVariantList{
                                                    actionMap(QStringLiteral("ask"), trApp("Explain function with Assistant"), true),
                                                    actionMap(QStringLiteral("copy_pseudocode"), trApp("Copy decompiled pseudocode")),
                                                    actionMap(QStringLiteral("launch_ghidra"), trApp("Open isolated project in Ghidra GUI")),
                                                });
        } else {
            m = baseInspector(trApp("Ghidra integration"), trApp("Optional headless analysis"));
            QVariantList fields;
            auto add = [&](const QString &k, const QString &v) { fields.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}}); };
            if (doc && !doc->ghidraInfo_.isEmpty()) {
                add(trApp("State"), doc->ghidraState_);
                add(trApp("Executable"), doc->ghidraInfo_.value(QStringLiteral("executable")).toString());
                add(trApp("Ghidra version"), doc->ghidraInfo_.value(QStringLiteral("ghidraVersion")).toString());
                add(trApp("Export format"), doc->ghidraInfo_.value(QStringLiteral("executableFormat")).toString() + QStringLiteral(" / ") + doc->ghidraInfo_.value(QStringLiteral("language")).toString());
                add(trApp("Program entry point"), doc->ghidraInfo_.value(QStringLiteral("programEntryPoint")).toString());
                add(trApp("Sections exported"), QString::number(doc->ghidraInfo_.value(QStringLiteral("sectionCount")).toInt()));
                add(trApp("Source hash provenance"), doc->ghidraInfo_.value(QStringLiteral("sourceHashVerified")).toBool()
                                                         ? trApp("Export SHA-256 matches selected payload")
                                                         : trApp("Not embedded in export; payload identity from adapter context"));
                add(trApp("Analysis cache"), doc->ghidraInfo_.value(QStringLiteral("cacheHit")).toBool()
                                                 ? trApp("Validated cache hit (artifact hash, Ghidra version and analysis parameters matched)")
                                                 : trApp("Fresh headless run"));
                add(trApp("Project"), doc->ghidraInfo_.value(QStringLiteral("projectDir")).toString());
                add(trApp("Export JSON"), doc->ghidraInfo_.value(QStringLiteral("exportJsonPath")).toString());
                add(trApp("Log"), doc->ghidraInfo_.value(QStringLiteral("logPath")).toString());
            } else {
                add(trApp("Status"), trApp("Select an executable and run headless analysis after configuring a Ghidra installation in Settings."));
                add(trApp("Workflow"), trApp("FirmwareScope extracts only the explicitly selected executable into an isolated application-owned directory, invokes the trusted packaged export script with an argument array, and imports structured results. Ghidra is never installed automatically."));
            }
            m.insert(QStringLiteral("fields"), fields);
        }
    } else if (currentPage_ == QStringLiteral("strings")) {
        if (doc && selectedStringIndex_ >= 0 && selectedStringIndex_ < doc->stringsModel_->count()) {
            const QVariantMap r = doc->stringsModel_->recordAt(selectedStringIndex_);
            m = baseInspector(trApp("Extracted string"), r.value(QStringLiteral("encoding")).toString() + QStringLiteral(" @ ") + r.value(QStringLiteral("offset")).toString());
            m.insert(QStringLiteral("kind"), QStringLiteral("string"));
            m.insert(QStringLiteral("scope"), QStringLiteral("string"));
            m.insert(QStringLiteral("fields"), fieldList({
                                                   {trApp("Offset"), r.value(QStringLiteral("offset")).toString()},
                                                   {trApp("Encoding (heuristic)"), r.value(QStringLiteral("encoding")).toString()},
                                                   {trApp("Byte length"), QString::number(r.value(QStringLiteral("length")).toInt())},
                                                   {trApp("Text"), r.value(QStringLiteral("text")).toString()},
                                                   {trApp("Note"), trApp("Strings are untrusted data extracted from the image. Encoding classification is heuristic and text is never executed.")},
                                               }));
            m.insert(QStringLiteral("actions"), QVariantList{actionMap(QStringLiteral("copy_text"), trApp("Copy string")), actionMap(QStringLiteral("ask"), trApp("Explain string with Assistant"))});
        } else {
            m = baseInspector(trApp("Strings"), trApp("Extracted text candidates"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), trApp("Run string extraction and select a row to inspect it.")}}));
        }
    } else if (currentPage_ == QStringLiteral("security")) {
        if (doc && selectedFindingIndex_ >= 0 && selectedFindingIndex_ < static_cast<int>(doc->findings_.size())) {
            const Finding &f = doc->findings_[static_cast<size_t>(selectedFindingIndex_)];
            m = baseInspector(f.title, f.id + QStringLiteral(" - ") + f.category);
            m.insert(QStringLiteral("kind"), QStringLiteral("finding"));
            m.insert(QStringLiteral("scope"), QStringLiteral("finding"));
            m.insert(QStringLiteral("badge"), f.severity);
            m.insert(QStringLiteral("sourceIndex"), selectedFindingIndex_);
            m.insert(QStringLiteral("fields"), fieldList({
                                                   {trApp("Finding ID"), f.id},
                                                   {trApp("Severity"), f.severity},
                                                   {trApp("Confidence"), f.confidence},
                                                   {trApp("Category"), f.category},
                                                   {trApp("Description"), f.description},
                                                   {trApp("Evidence"), f.evidence},
                                                   {trApp("Source region"), f.source},
                                                   {trApp("Offset / length"), QStringLiteral("%1 / %2 bytes").arg(formatOffset(f.offset)).arg(f.length)},
                                                   {trApp("Specification reference"), f.specRef.isEmpty() ? trApp("Not applicable") : f.specRef},
                                                   {trApp("Recommended investigation"), f.recommendation},
                                                   {trApp("Scope note"), trApp("Findings are evidence-based offline observations, not exploit reports or security certifications. Signature verification is not performed.")},
                                               }));
            m.insert(QStringLiteral("actions"), QVariantList{actionMap(QStringLiteral("ask"), trApp("Explain finding with Assistant"))});
        } else {
            m = baseInspector(trApp("Security Review"), trApp("Evidence-based integrity and security observations"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), doc ? trApp("Select a finding to inspect its evidence and guidance.") : trApp("Open an image to run the review.")},
                                                          {trApp("Interpretation"), trApp("Confirmed structural integrity errors, parser limitations, heuristic observations and signature-status notes are kept distinct. High entropy alone is never reported as encryption or malicious behavior.")}}));
        }
    } else if (currentPage_ == QStringLiteral("assistant")) {
        m = baseInspector(trApp("Local AI Assistant"), trApp("Privacy-first, loopback-only explanation"));
        m.insert(QStringLiteral("kind"), QStringLiteral("assistant"));
        m.insert(QStringLiteral("scope"), QStringLiteral("summary"));
        QVariantList fields;
        auto add = [&](const QString &k, const QString &v) { fields.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}}); };
        add(trApp("Provider / model"), aiProvider_ + QStringLiteral(" / ") + (aiModelName_.isEmpty() ? trApp("(no model selected)") : aiModelName_));
        add(trApp("Endpoint (loopback only)"), aiEndpoint_);
        add(trApp("Prepared context"), assistantContextInfo_.value(QStringLiteral("title")).toString().isEmpty() ? trApp("No context prepared yet. Use a contextual Ask button or choose a context in the Assistant workspace.") : assistantContextInfo_.value(QStringLiteral("title")).toString());
        if (hasPendingBundle_) {
            add(trApp("Evidence IDs / estimated tokens"), QStringLiteral("%1 / %2").arg(pendingBundle_.evidenceIds.size()).arg(pendingBundle_.estimatedTokens));
            add(trApp("Context budget"), trApp("%1 tokens%2").arg(aiContextBudget_).arg(pendingBundle_.truncated ? trApp(" (truncated to fit)") : QString()));
            add(trApp("Provenance"), trApp("Only the bounded evidence bundle is sent to the configured loopback inference endpoint. No firmware image is uploaded and no remote endpoint is accepted."));
        }
        if (!aiLastError_.isEmpty())
            add(trApp("Last error"), aiLastError_);
        m.insert(QStringLiteral("fields"), fields);
    } else if (currentPage_ == QStringLiteral("reports")) {
        m = baseInspector(trApp("Reports"), trApp("Structured, reproducible exports"));
        m.insert(QStringLiteral("fields"), fieldList({
                                               {trApp("Formats"), trApp("JSON, CSV, self-contained HTML, plain text and PDF through native Qt/FirmwareScope rendering.")},
                                               {trApp("Contents"), trApp("Exports recompute the analysis from the read-only source in the background and include image SHA-256, parser version, findings, parameters and explicit limitations.")},
                                               {trApp("Overwrite policy"), trApp("The native save dialog asks before an existing report is replaced. Extraction operations never overwrite existing files.")},
                                               {trApp("PDF limitation"), trApp("PDF reports use built-in Helvetica/Courier fonts with Latin-1 text; non-Latin glyphs are transliterated or replaced.")},
                                           }));
    } else if (currentPage_ == QStringLiteral("settings")) {
        m = baseInspector(trApp("Settings"), trApp("Application, analysis and integration preferences"));
        m.insert(QStringLiteral("fields"), fieldList({
                                               {trApp("Persistence"), trApp("Preferences are stored locally with QSettings. FirmwareScope never contacts remote services.")},
                                               {trApp("Languages"), trApp("English and Romanian. Changing the language reloads the QML presentation and keeps the open documents.")},
                                               {trApp("Ghidra"), trApp("Optional. Configure an existing installation directory; FirmwareScope validates analyzeHeadless and Java and never downloads or installs Ghidra or Java.")},
                                               {trApp("AI Assistant"), trApp("Optional and disabled until a local model is selected. Only loopback endpoints are accepted.")},
                                           }));
    }

    inspector_ = m;
    emit inspectorChanged();
}

QVariantMap AppController::buildEffectiveInspector() const
{
    return inspector_;
}

void AppController::setCurrentPage(const QString &page)
{
    if (page.trimmed().isEmpty())
        return;
    if (currentPage_ == page) {
        updateInspector();
        return;
    }
    currentPage_ = page;
    emit currentPageChanged();
    if (page == QStringLiteral("assistant"))
        updateAssistantStatus();
    if (page == QStringLiteral("relationships"))
        refreshRelationshipGraph();
    updateInspector();
}

void AppController::selectTreeNode(int nodeId)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    if (doc->treeModel_->node(nodeId) == nullptr)
        return;
    doc->treeModel_->selectNode(nodeId);
    attachHexSourceFromNode(doc, nodeId, false);
    updateInspector();
}

void AppController::selectAcpiRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc || row < 0 || row >= static_cast<int>(doc->acpi_.tables.size()))
        return;
    selectedAcpiIndex_ = row;
    updateInspector();
}

void AppController::selectExecutableRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    doc->selectExecutable(row);
    updateInspector();
}

void AppController::selectFindingRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc || row < 0 || row >= static_cast<int>(doc->findings_.size()))
        return;
    selectedFindingIndex_ = row;
    updateInspector();
}

void AppController::selectStringRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc || row < 0 || row >= doc->stringsModel_->count())
        return;
    selectedStringIndex_ = row;
    updateInspector();
}

void AppController::selectSignatureRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc || row < 0 || row >= doc->signaturesModel_->count())
        return;
    selectedSignatureIndex_ = row;
    updateInspector();
}

void AppController::selectGraphNode(const QString &guid)
{
    selectedGraphGuid_ = guid;
    updateInspector();
}

// ---------------------------------------------------------------------------
// Relationship graph workspace
// ---------------------------------------------------------------------------

QVariantMap AppController::findRelationshipNode(const QString &id) const
{
    if (id.isEmpty())
        return {};
    for (const QVariant &v : relationshipGraph_.value(QStringLiteral("nodes")).toList()) {
        const QVariantMap n = v.toMap();
        if (n.value(QStringLiteral("id")).toString() == id)
            return n;
    }
    return {};
}

void AppController::refreshRelationshipList()
{
    relationshipList_.clear();
    const QString needle = relationshipSearch_.trimmed();
    for (const QVariant &v : relationshipGraph_.value(QStringLiteral("nodes")).toList()) {
        if (relationshipList_.size() >= 500)
            break;
        const QVariantMap n = v.toMap();
        if (!relationshipShowInferred_ && !n.value(QStringLiteral("confirmed"), true).toBool())
            continue;
        const QString kind = n.value(QStringLiteral("kind")).toString();
        if (relationshipFilterKind_ == QStringLiteral("inferred")) {
            if (n.value(QStringLiteral("confirmed"), true).toBool())
                continue;
        } else if (relationshipFilterKind_ != QStringLiteral("all") && !relationshipFilterKind_.isEmpty() &&
                   kind != relationshipFilterKind_) {
            continue;
        }
        if (!needle.isEmpty()) {
            const QString haystack = n.value(QStringLiteral("label")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("subtitle")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("provenance")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("annotationText")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("stableKey")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("guid")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("id")).toString() + QLatin1Char(' ') + kind;
            if (!haystack.contains(needle, Qt::CaseInsensitive))
                continue;
        }
        relationshipList_.append(n);
    }
}

void AppController::updateRelationshipSelection()
{
    relationshipSelection_.clear();
    if (relationshipSelectedId_.isEmpty())
        return;
    QVariantMap selected = findRelationshipNode(relationshipSelectedId_);
    if (selected.isEmpty())
        return;
    QVariantList related;
    for (const QVariant &v : relationshipGraph_.value(QStringLiteral("edges")).toList()) {
        const QVariantMap e = v.toMap();
        if (e.value(QStringLiteral("from")).toString() == relationshipSelectedId_ ||
            e.value(QStringLiteral("to")).toString() == relationshipSelectedId_) {
            related.append(e);
            if (related.size() >= 64)
                break;
        }
    }
    selected.insert(QStringLiteral("edges"), related);
    relationshipSelection_ = selected;
}

void AppController::refreshRelationshipGraph()
{
    ImageDocument *doc = activeDocument();
    relationshipGraph_.clear();
    relationshipList_.clear();
    relationshipSelection_.clear();
    relationshipSummary_.clear();
    if (!doc || !doc->image_ || !doc->image_->root) {
        relationshipStatus_ = trApp("No firmware image open. Open an image to explore its evidence relationship graph.");
        relationshipImageSha_.clear();
        emit relationshipGraphChanged();
        emit relationshipSelectionChanged();
        return;
    }
    if (relationshipImageSha_ != doc->sha256_) {
        relationshipImageSha_ = doc->sha256_;
        relationshipExpanded_.clear();
        relationshipExpanded_.insert(QStringLiteral("image:root"));
        relationshipSelectedId_.clear();
    }
    if (relationshipExpanded_.isEmpty())
        relationshipExpanded_.insert(QStringLiteral("image:root"));

    RelationshipGraphInputs inputs;
    inputs.image = doc->image_.get();
    inputs.imageLabel = doc->name_;
    inputs.imageSha256 = doc->sha256_;
    inputs.acpi = &doc->acpi_;
    inputs.ghidra = &doc->ghidraAnalyses_;
    if (structReady_) {
        ImageDocument *other = nullptr;
        if (doc->sha256_.compare(structShaA_, Qt::CaseInsensitive) == 0)
            other = documentForSha(structShaB_);
        else if (doc->sha256_.compare(structShaB_, Qt::CaseInsensitive) == 0)
            other = documentForSha(structShaA_);
        if (other && other != doc && other->image_ && other->image_->root) {
            inputs.otherImage = other->image_.get();
            inputs.otherImageLabel = other->name_;
            inputs.otherImageSha256 = other->sha256_;
            inputs.comparison = &structResult_;
        }
    }
    if (project_.isOpen() && doc->projectImageId > 0) {
        QString err;
        for (const ProjectBookmark &b : project_.bookmarks(doc->projectImageId, &err)) {
            if (!b.nodeKey.isEmpty())
                inputs.annotations[b.nodeKey].append(b.label.isEmpty() ? trApp("Bookmark") : b.label);
        }
        for (const ProjectNote &n : project_.notes(doc->projectImageId, &err)) {
            if (!n.nodeKey.isEmpty() && !n.text.trimmed().isEmpty())
                inputs.annotations[n.nodeKey].append(n.text.trimmed());
        }
    }
    relationshipGraph_ = buildRelationshipGraph(inputs, relationshipExpanded_, CancellationToken{});
    const int nodeCount = relationshipGraph_.value(QStringLiteral("nodeCount")).toInt();
    const int edgeCount = relationshipGraph_.value(QStringLiteral("edgeCount")).toInt();
    relationshipSummary_ = relationshipGraph_;
    relationshipSummary_.insert(QStringLiteral("selectedId"), relationshipSelectedId_);
    relationshipSummary_.insert(QStringLiteral("expandedCount"), static_cast<int>(relationshipExpanded_.size()));
    relationshipSummary_.insert(QStringLiteral("hasNode"), !findRelationshipNode(relationshipSelectedId_).isEmpty());
    if (!relationshipSelectedId_.isEmpty() && findRelationshipNode(relationshipSelectedId_).isEmpty())
        relationshipSelectedId_.clear();
    relationshipStatus_ = trApp("%1 node(s) · %2 edge(s) · %3 expanded node(s)%4")
                              .arg(nodeCount)
                              .arg(edgeCount)
                              .arg(relationshipExpanded_.size())
                              .arg(relationshipGraph_.value(QStringLiteral("truncated")).toBool() ? trApp(" · bounded/truncated") : QString());
    refreshRelationshipList();
    updateRelationshipSelection();
    emit relationshipGraphChanged();
    emit relationshipSelectionChanged();
}

void AppController::resetRelationshipGraph()
{
    relationshipExpanded_.clear();
    relationshipExpanded_.insert(QStringLiteral("image:root"));
    relationshipSelectedId_.clear();
    relationshipSearch_.clear();
    relationshipFilterKind_ = QStringLiteral("all");
    relationshipShowInferred_ = true;
    emit relationshipFilterChanged();
    refreshRelationshipGraph();
}

void AppController::setRelationshipSearch(const QString &text)
{
    const QString bounded = text.left(200);
    if (relationshipSearch_ == bounded)
        return;
    relationshipSearch_ = bounded;
    refreshRelationshipList();
    emit relationshipFilterChanged();
    emit relationshipGraphChanged();
}

void AppController::setRelationshipFilterKind(const QString &kind)
{
    const QString k = kind.trimmed().isEmpty() ? QStringLiteral("all") : kind.trimmed().left(64);
    if (relationshipFilterKind_ == k)
        return;
    relationshipFilterKind_ = k;
    refreshRelationshipList();
    emit relationshipFilterChanged();
    emit relationshipGraphChanged();
}

void AppController::setRelationshipShowInferred(bool value)
{
    if (relationshipShowInferred_ == value)
        return;
    relationshipShowInferred_ = value;
    refreshRelationshipList();
    emit relationshipFilterChanged();
    emit relationshipGraphChanged();
}

void AppController::selectRelationshipNode(const QString &id)
{
    relationshipSelectedId_ = id.left(256);
    updateRelationshipSelection();
    if (relationshipSummary_.contains(QStringLiteral("selectedId")))
        relationshipSummary_.insert(QStringLiteral("selectedId"), relationshipSelectedId_);
    emit relationshipGraphChanged();
    emit relationshipSelectionChanged();
}

void AppController::expandRelationshipNode(const QString &id)
{
    if (id.isEmpty() || id.startsWith(QStringLiteral("more:")) || id.startsWith(QStringLiteral("annotation:")) ||
        id.startsWith(QStringLiteral("symbol:")) || id.startsWith(QStringLiteral("ghidra:")))
        return;
    if (relationshipExpanded_.contains(id))
        relationshipExpanded_.remove(id);
    else
        relationshipExpanded_.insert(id);
    relationshipSelectedId_ = id;
    refreshRelationshipGraph();
}

void AppController::toggleRelationshipNode(const QString &id)
{
    expandRelationshipNode(id);
}

void AppController::navigateRelationshipNodeToTree()
{
    const QVariantMap node = findRelationshipNode(relationshipSelectedId_);
    if (node.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select a relationship node first."));
        return;
    }
    const QString kind = node.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("acpi-group")) {
        setCurrentPage(QStringLiteral("acpi"));
        return;
    }
    if (kind == QStringLiteral("acpi-table")) {
        setCurrentPage(QStringLiteral("acpi"));
        selectAcpiRow(node.value(QStringLiteral("tableIndex")).toInt());
        return;
    }
    if (kind == QStringLiteral("ghidra-function")) {
        setCurrentPage(QStringLiteral("ghidra"));
        return;
    }
    const QString stableKey = node.value(QStringLiteral("stableKey")).toString();
    if (!stableKey.isEmpty()) {
        navigateToEvidence(QStringLiteral("node:") + stableKey);
        return;
    }
    if (kind == QStringLiteral("image"))
        setCurrentPage(QStringLiteral("overview"));
    else
        showMessage(QStringLiteral("info"), trApp("This relationship node has no direct firmware-tree target."));
}

void AppController::navigateRelationshipNodeToHex()
{
    const QVariantMap node = findRelationshipNode(relationshipSelectedId_);
    if (node.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select a relationship node first."));
        return;
    }
    const QString kind = node.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("acpi-table")) {
        navigateRelationshipNodeToTree();
        return;
    }
    if (kind == QStringLiteral("ghidra-function")) {
        setCurrentPage(QStringLiteral("ghidra"));
        return;
    }
    if (kind == QStringLiteral("image")) {
        ImageDocument *doc = activeDocument();
        if (doc) {
            setCurrentPage(QStringLiteral("hex"));
            attachHexSourceFromNode(doc, doc->treeModel_->currentNodeId(), false);
        }
        return;
    }
    const QString imageSha = node.value(QStringLiteral("imageSha256")).toString();
    if (!imageSha.isEmpty()) {
        for (int i = 0; i < static_cast<int>(documents_.size()); ++i) {
            if (documents_[static_cast<size_t>(i)] && documents_[static_cast<size_t>(i)]->sha256_.compare(imageSha, Qt::CaseInsensitive) == 0 && activeIndex_ != i)
                setActiveImageIndex(i);
        }
    }
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    const QString stableKey = node.value(QStringLiteral("stableKey")).toString();
    if (stableKey.isEmpty())
        return;
    const int nodeId = doc->treeModel_->nodeIdForStableKey(stableKey);
    if (nodeId < 0) {
        showMessage(QStringLiteral("warning"), trApp("The selected relationship node is no longer present in the current firmware tree."));
        return;
    }
    doc->treeModel_->selectStableKey(stableKey);
    selectTreeNode(nodeId);
    attachHexSourceFromNode(doc, nodeId, true);
    setCurrentPage(QStringLiteral("hex"));
}

void AppController::navigateRelationshipNodeToSource()
{
    const QVariantMap node = findRelationshipNode(relationshipSelectedId_);
    if (node.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select a relationship node first."));
        return;
    }
    const QString kind = node.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("annotation") || kind == QStringLiteral("module-guid") ||
        kind == QStringLiteral("imported-symbol") || kind == QStringLiteral("exported-symbol")) {
        const QString stableKey = node.value(QStringLiteral("stableKey")).toString();
        if (!stableKey.isEmpty()) {
            navigateToEvidence(QStringLiteral("node:") + stableKey);
            return;
        }
    }
    navigateRelationshipNodeToTree();
}

void AppController::explainRelationshipNode()
{
    const QVariantMap node = findRelationshipNode(relationshipSelectedId_);
    if (node.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select a relationship node first."));
        return;
    }
    const QString kind = node.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("acpi-table")) {
        setCurrentPage(QStringLiteral("acpi"));
        selectAcpiRow(node.value(QStringLiteral("tableIndex")).toInt());
        askAssistant(QStringLiteral("acpi"));
        return;
    }
    if (kind == QStringLiteral("ghidra-function")) {
        ImageDocument *doc = activeDocument();
        const QString fnName = node.value(QStringLiteral("functionName")).toString();
        const QString moduleGuid = node.value(QStringLiteral("moduleGuid")).toString();
        if (doc) {
            for (int ai = static_cast<int>(doc->ghidraAnalyses_.size()) - 1; ai >= 0; --ai) {
                const GhidraAnalysisResult &analysis = doc->ghidraAnalyses_[static_cast<size_t>(ai)];
                if (!moduleGuid.isEmpty() && analysis.moduleGuid.compare(moduleGuid, Qt::CaseInsensitive) != 0)
                    continue;
                for (int row = 0; row < static_cast<int>(analysis.functions.size()); ++row) {
                    if (analysis.functions[static_cast<size_t>(row)].name == fnName) {
                        doc->selectGhidraAnalysis(ai);
                        doc->selectGhidraFunction(row);
                        askAssistant(QStringLiteral("ghidra"));
                        return;
                    }
                }
            }
        }
        showMessage(QStringLiteral("info"), trApp("The referenced imported Ghidra function is not present in the current analysis."));
        return;
    }
    const QString stableKey = node.value(QStringLiteral("stableKey")).toString();
    ImageDocument *doc = activeDocument();
    if (!stableKey.isEmpty() && doc) {
        if (const int nodeId = doc->treeModel_->nodeIdForStableKey(stableKey); nodeId >= 0) {
            doc->treeModel_->selectNode(nodeId);
            selectTreeNode(nodeId);
            askAssistant(kind == QStringLiteral("file") ? QStringLiteral("module") : QStringLiteral("node"));
            return;
        }
    }
    askAssistant(QStringLiteral("summary"));
}

void AppController::selectGhidraFunctionRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    doc->selectGhidraFunction(row);
    updateInspector();
}

void AppController::selectGhidraSymbolRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    doc->selectGhidraSymbol(row);
    updateInspector();
}

void AppController::navigateGhidraFunctionToHex()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->ghidraCurrentAnalysis_ < 0 || doc->ghidraCurrentAnalysis_ >= static_cast<int>(doc->ghidraAnalyses_.size()) ||
        doc->selectedGhidraFunction_ < 0 || doc->ghidraFunctionDetail_.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select an analyzed Ghidra function first."));
        return;
    }
    const double off = doc->ghidraFunctionDetail_.value(QStringLiteral("fileOffsetValue")).toDouble();
    const uint64_t length = std::max<uint64_t>(1, static_cast<uint64_t>(std::max(0.0, doc->ghidraFunctionDetail_.value(QStringLiteral("bodySize")).toDouble())));
    if (off < 0) {
        showMessage(QStringLiteral("warning"), trApp("This function's address has no unambiguous file-backed mapping to the selected executable payload."));
        return;
    }
    const GhidraAnalysisResult &analysis = doc->ghidraAnalyses_[static_cast<size_t>(doc->ghidraCurrentAnalysis_)];
    std::shared_ptr<const ByteSource> stream = doc->fileSource_;
    uint64_t base = static_cast<uint64_t>(std::llround(off));
    bool derived = false;
    QString provenance = trApp("Original image bytes (physical offsets)");
    for (const ExecutableRecord &rec : doc->execRecords_) {
        QString recName;
        if (rec.node && !rec.node->name.isEmpty())
            recName = rec.node->name;
        if (rec.node && rec.node->guid)
            recName = QString::fromStdString(rec.node->guid->toString());
        if (recName != analysis.executableName && rec.node)
            continue;
        if (rec.node && rec.node->source && rec.node->payloadSize() > 0) {
            stream = rec.node->source;
            base = rec.node->payloadOffset() + static_cast<uint64_t>(std::llround(off));
            derived = rec.node->derived;
            provenance = derived ? rec.node->provenance : trApp("Original image bytes (physical offsets)");
        } else {
            stream = doc->fileSource_;
            base = static_cast<uint64_t>(std::llround(off));
        }
        break;
    }
    if (!stream || !stream->inRange(base, 1)) {
        showMessage(QStringLiteral("warning"), trApp("The mapped function offset lies outside the available executable byte stream."));
        return;
    }
    const uint64_t take = std::max<uint64_t>(1, std::min<uint64_t>(length, stream->size() - base));
    doc->setHexHighlight(base, take);
    hexSelStart_ = base;
    hexSelLength_ = take;
    setHexSearchState({}, -1, QString());
    doc->setHexSource(stream, provenance, derived, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    setCurrentPage(QStringLiteral("hex"));
    doc->requestHexJump(base, take);
    updateInspector();
}

void AppController::navigateGhidraSymbolToHex()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->ghidraCurrentAnalysis_ < 0 || doc->ghidraCurrentAnalysis_ >= static_cast<int>(doc->ghidraAnalyses_.size()) ||
        doc->selectedGhidraSymbol_ < 0 || doc->ghidraSymbolDetail_.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select an imported Ghidra symbol first."));
        return;
    }
    const double off = doc->ghidraSymbolDetail_.value(QStringLiteral("fileOffsetValue")).toDouble();
    if (off < 0) {
        showMessage(QStringLiteral("warning"), trApp("This symbol's address has no unambiguous file-backed mapping."));
        return;
    }
    const GhidraAnalysisResult &analysis = doc->ghidraAnalyses_[static_cast<size_t>(doc->ghidraCurrentAnalysis_)];
    std::shared_ptr<const ByteSource> stream = doc->fileSource_;
    uint64_t base = static_cast<uint64_t>(std::llround(off));
    bool derived = false;
    QString provenance = trApp("Original image bytes (physical offsets)");
    for (const ExecutableRecord &rec : doc->execRecords_) {
        QString recName;
        if (rec.node && !rec.node->name.isEmpty())
            recName = rec.node->name;
        if (rec.node && rec.node->guid)
            recName = QString::fromStdString(rec.node->guid->toString());
        if (recName != analysis.executableName && rec.node)
            continue;
        if (rec.node && rec.node->source && rec.node->payloadSize() > 0) {
            stream = rec.node->source;
            base = rec.node->payloadOffset() + static_cast<uint64_t>(std::llround(off));
            derived = rec.node->derived;
            provenance = derived ? rec.node->provenance : trApp("Original image bytes (physical offsets)");
        }
        break;
    }
    if (!stream || !stream->inRange(base, 1)) {
        showMessage(QStringLiteral("warning"), trApp("The mapped symbol offset lies outside the available executable byte stream."));
        return;
    }
    doc->setHexHighlight(base, 16);
    hexSelStart_ = base;
    hexSelLength_ = std::min<uint64_t>(16, stream->size() - base);
    setHexSearchState({}, -1, QString());
    doc->setHexSource(stream, provenance, derived, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    setCurrentPage(QStringLiteral("hex"));
    doc->requestHexJump(base, hexSelLength_);
    updateInspector();
}

void AppController::navigateGhidraToExecutableTree()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->ghidraCurrentAnalysis_ < 0 || doc->ghidraCurrentAnalysis_ >= static_cast<int>(doc->ghidraAnalyses_.size())) {
        showMessage(QStringLiteral("info"), trApp("Run Ghidra analysis on an executable first."));
        return;
    }
    const QString name = doc->ghidraAnalyses_[static_cast<size_t>(doc->ghidraCurrentAnalysis_)].executableName;
    for (int i = 0; i < static_cast<int>(doc->execRecords_.size()); ++i) {
        const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(i)];
        QString recName;
        if (rec.node && !rec.node->name.isEmpty())
            recName = rec.node->name;
        if (rec.node && rec.node->guid)
            recName = QString::fromStdString(rec.node->guid->toString());
        if (rec.node && recName == name) {
            const int nodeId = doc->treeModel_->nodeIdForPointer(rec.node);
            if (nodeId >= 0) {
                doc->treeModel_->revealNode(nodeId);
                selectTreeNode(nodeId);
                setCurrentPage(QStringLiteral("explorer"));
                updateInspector();
                return;
            }
        }
    }
    showMessage(QStringLiteral("info"), trApp("No matching firmware tree node is available for this analyzed executable."));
}

void AppController::selectGhidraAnalysisRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    doc->selectGhidraAnalysis(row);
    updateInspector();
}

void AppController::copyText(const QString &text)
{
    if (QClipboard *clipboard = QGuiApplication::clipboard())
        clipboard->setText(text);
}

void AppController::saveInspectorNote(const QString &text)
{
    ImageDocument *doc = activeDocument();
    const QString trimmed = text.trimmed();
    if (!doc || inspectorKey_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("Select a firmware tree node before saving a note."));
        return;
    }
    if (!project_.isOpen() || doc->projectImageId <= 0) {
        showMessage(QStringLiteral("warning"), trApp("Open a project and add this image to the project before saving notes."));
        return;
    }
    if (trimmed.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("A note cannot be empty."));
        return;
    }
    if (trimmed.size() > 4000) {
        showMessage(QStringLiteral("warning"), trApp("Note is too long for the inspector editor (maximum 4000 characters)."));
        return;
    }
    QString err;
    if (!project_.addNote(doc->projectImageId, inspectorKey_, trimmed, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshDocMarks(doc);
    refreshProjectModels();
    updateInspector();
    showMessage(QStringLiteral("info"), trApp("Saved project-local note for the selected node."));
}

void AppController::gotoNodeFromInspector()
{
    ImageDocument *doc = activeDocument();
    if (!doc || inspectorKey_.isEmpty())
        return;
    const int id = doc->treeModel_->nodeIdForStableKey(inspectorKey_);
    if (id >= 0) {
        doc->treeModel_->selectStableKey(inspectorKey_);
        setCurrentPage(QStringLiteral("explorer"));
        selectTreeNode(id);
    } else {
        showMessage(QStringLiteral("warning"), trApp("The bookmarked or referenced node is not present in the active image."));
    }
}

void AppController::inspectorAction(const QString &actionId)
{
    ImageDocument *doc = activeDocument();
    if (actionId == QStringLiteral("compare_tree_A")) {
        navigateComparisonToTree(QStringLiteral("A"));
        return;
    }
    if (actionId == QStringLiteral("compare_tree_B")) {
        navigateComparisonToTree(QStringLiteral("B"));
        return;
    }
    if (actionId == QStringLiteral("compare_hex_A")) {
        navigateComparisonToHex(QStringLiteral("A"));
        return;
    }
    if (actionId == QStringLiteral("compare_hex_B")) {
        navigateComparisonToHex(QStringLiteral("B"));
        return;
    }
    if (actionId == QStringLiteral("ask")) {
        askAssistant(QStringLiteral("inspector"));
        return;
    }
    if (actionId == QStringLiteral("view_hex")) {
        if (!doc)
            return;
        const int nodeId = doc->treeModel_->currentNodeId();
        attachHexSourceFromNode(doc, nodeId, true);
        setCurrentPage(QStringLiteral("hex"));
        return;
    }
    if (actionId == QStringLiteral("extract_full") || actionId == QStringLiteral("extract_payload") || actionId == QStringLiteral("extract_decoded")) {
        if (!doc)
            return;
        FirmwareNode *node = doc->treeModel_->node(inspectorNodeId_);
        if (!node)
            return;
        std::shared_ptr<const ByteSource> src;
        uint64_t offset = 0, length = 0;
        QString suggested;
        QString kindLabel;
        if (actionId == QStringLiteral("extract_full")) {
            src = node->source;
            offset = node->sourceOffset;
            length = node->size;
            suggested = suggestedFileName(*node);
            kindLabel = trApp("full node");
        } else if (actionId == QStringLiteral("extract_payload")) {
            src = node->source;
            offset = node->payloadOffset();
            length = node->payloadSize();
            suggested = suggestedFileName(*node, QStringLiteral(".payload"));
            kindLabel = trApp("payload");
        } else {
            src = node->decodedSource;
            offset = 0;
            length = node->decodedSource ? node->decodedSource->size() : 0;
            suggested = suggestedFileName(*node, QStringLiteral(".decoded"));
            kindLabel = trApp("decoded payload");
        }
        if (!src) {
            showMessage(QStringLiteral("warning"), trApp("This node has no extracted byte stream for that operation."));
            return;
        }
        const QString dir = chooseDirectory(trApp("Select existing extraction destination directory"), QDir::homePath());
        if (dir.isEmpty())
            return;
        const QString docTag = QStringLiteral("extract:%1").arg(doc->docId);
        startJob(trApp("Extract %1").arg(kindLabel), docTag, [src, offset, length, dir, suggested](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                     report(20, trApp("Writing extracted bytes..."));
                     const ExtractionResult r = extractBytes(*src, offset, length, dir, suggested, ExtractionOptions{}, token);
                     if (!r.ok)
                         throw std::runtime_error(r.error.toStdString()); }, [this, kindLabel]() { showMessage(QStringLiteral("info"), trApp("Extracted %1 to the selected destination directory.").arg(kindLabel)); }, [this](const QString &error) {
                     if (error == QStringLiteral("__fs_cancelled__"))
                         showMessage(QStringLiteral("warning"), trApp("Extraction cancelled."));
                     else
                         showMessage(QStringLiteral("error"), trApp("Extraction failed: %1").arg(error)); });
        return;
    }
    if (actionId == QStringLiteral("toggle_bookmark")) {
        if (!doc || inspectorKey_.isEmpty())
            return;
        const bool exists = doc->treeModel_->bookmarkedKeys().contains(inspectorKey_);
        QSet<QString> marks = doc->treeModel_->bookmarkedKeys();
        if (exists) {
            marks.remove(inspectorKey_);
            if (project_.isOpen() && doc->projectImageId > 0) {
                QString err;
                for (const ProjectBookmark &b : project_.bookmarks(doc->projectImageId, &err)) {
                    if (b.nodeKey == inspectorKey_) {
                        project_.removeBookmark(b.id, &err);
                        break;
                    }
                }
            }
        } else {
            marks.insert(inspectorKey_);
            if (project_.isOpen() && doc->projectImageId > 0) {
                QString err;
                if (!project_.addBookmark(doc->projectImageId, inspectorKey_, doc->treeModel_->nodeInfo(doc->treeModel_->currentNodeId()).value(QStringLiteral("name")).toString(), &err))
                    showMessage(QStringLiteral("warning"), trApp("Bookmark kept in memory only: %1").arg(err));
            }
        }
        doc->treeModel_->setMarks(marks, doc->treeModel_->notedKeys());
        refreshProjectModels();
        recordTimeline(QStringLiteral("annotation"), exists ? trApp("Removed bookmark") : trApp("Bookmarked node"),
                       doc->treeModel_->nodeInfo(doc->treeModel_->currentNodeId()).value(QStringLiteral("name")).toString());
        updateInspector();
        return;
    }
    if (actionId == QStringLiteral("goto_parent")) {
        if (!doc)
            return;
        const QVariantMap info = doc->treeModel_->nodeInfo(inspectorNodeId_);
        const int parentId = info.value(QStringLiteral("parentId")).toInt();
        if (parentId >= 0) {
            doc->treeModel_->revealNode(parentId);
            selectTreeNode(parentId);
        }
        return;
    }
    if (actionId == QStringLiteral("copy_hex") || actionId == QStringLiteral("copy_spaced") || actionId == QStringLiteral("copy_ascii") || actionId == QStringLiteral("copy_c")) {
        if (!doc || !doc->hexSource_ || hexSelLength_ == 0)
            return;
        const uint64_t take = std::min<uint64_t>(hexSelLength_, 16ULL * 1024 * 1024);
        const Bytes data = doc->hexSource_->read(hexSelStart_, take);
        if (actionId == QStringLiteral("copy_hex")) {
            copyText(bytesToHex(data, false, false));
        } else if (actionId == QStringLiteral("copy_spaced")) {
            copyText(bytesToHex(data, true, true));
        } else if (actionId == QStringLiteral("copy_ascii")) {
            QString a;
            for (uint8_t b : data)
                a.append((b >= 0x20 && b <= 0x7E) ? QChar(b) : QChar('.'));
            copyText(a);
        } else {
            QStringList parts;
            for (uint8_t b : data)
                parts << QStringLiteral("0x%1").arg(b, 2, 16, QLatin1Char('0'));
            copyText(QStringLiteral("{ ") + parts.join(QStringLiteral(", ")) + QStringLiteral(" }"));
        }
        return;
    }
    if (actionId == QStringLiteral("save_search")) {
        saveHexSearch();
        return;
    }
    if (actionId == QStringLiteral("goto_node")) {
        if (!doc || inspectorScope_ != QStringLiteral("graph") || selectedGraphGuid_.isEmpty())
            return;
        const int id = doc->treeModel_->nodeIdForGuid(selectedGraphGuid_);
        if (id >= 0) {
            doc->treeModel_->revealNode(id);
            setCurrentPage(QStringLiteral("explorer"));
            selectTreeNode(id);
        }
        return;
    }
    if (actionId == QStringLiteral("show_in_hex")) {
        showDisasmInstructionInHex();
        return;
    }
    if (actionId == QStringLiteral("copy_bytes")) {
        if (!selectedDisasmInstruction_.isEmpty())
            copyText(selectedDisasmInstruction_.value(QStringLiteral("bytes")).toString());
        return;
    }
    if (actionId == QStringLiteral("disasm_exec")) {
        disassembleSelectedExecutable();
        return;
    }
    if (actionId == QStringLiteral("ghidra_exec")) {
        runGhidraOnSelectedExecutable();
        return;
    }
    if (actionId == QStringLiteral("copy_pseudocode")) {
        copyGhidraPseudocode();
        return;
    }
    if (actionId == QStringLiteral("launch_ghidra")) {
        launchGhidraGui();
        return;
    }
    if (actionId == QStringLiteral("copy_text")) {
        if (inspectorScope_ == QStringLiteral("string") && doc && selectedStringIndex_ >= 0)
            copyText(doc->stringsModel_->recordAt(selectedStringIndex_).value(QStringLiteral("text")).toString());
        return;
    }
    if (actionId == QStringLiteral("goto_from_inspector")) {
        gotoNodeFromInspector();
        return;
    }
}

// ---------------------------------------------------------------------------
// Hex workspace
// ---------------------------------------------------------------------------

void AppController::attachHexSourceFromNode(ImageDocument *doc, int nodeId, bool jump)
{
    if (!doc)
        return;
    FirmwareNode *node = doc->treeModel_->node(nodeId);
    if (!node)
        return;
    std::shared_ptr<const ByteSource> stream;
    QString provenance;
    bool derived = false;
    if (node->derived) {
        stream = node->source;
        provenance = node->provenance;
        derived = true;
    } else {
        stream = doc->fileSource_;
        provenance = trApp("Original image bytes (physical offsets)");
        derived = false;
    }
    if (!stream)
        return;
    uint64_t start = node->derived ? node->sourceOffset : node->sourceOffset;
    if (node->type == NodeType::Image)
        start = 0;
    const uint64_t length = node->type == NodeType::Image && !node->derived ? stream->size() : node->size;
    const uint64_t clampedStart = stream->size() ? std::min(start, stream->size() - 1) : 0;
    const uint64_t clampedLen = std::max<uint64_t>(1, std::min<uint64_t>(length, stream->size() - clampedStart));
    doc->setHexHighlight(clampedStart, clampedLen);
    hexSelStart_ = clampedStart;
    hexSelLength_ = clampedLen;
    setHexSearchState({}, -1, QString());
    doc->setHexSource(stream, provenance, derived, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    if (jump && stream->size() > 0)
        doc->requestHexJump(clampedStart, clampedLen);
}

void AppController::refreshHexInspection()
{
    ImageDocument *doc = activeDocument();
    hexInspection_.clear();
    if (!doc || !doc->hexSource_) {
        hexInspection_.insert(QStringLiteral("fields"), QVariantList{});
        return;
    }
    QVariantList header;
    header.append(QVariantMap{{QStringLiteral("name"), trApp("Byte stream")}, {QStringLiteral("value"), doc->hexDerived_ ? trApp("Derived / decoded data (logical offsets, not original physical offsets)") : trApp("Original image bytes (physical offsets)")}});
    header.append(QVariantMap{{QStringLiteral("name"), trApp("Provenance")}, {QStringLiteral("value"), doc->hexProvenance_}});
    const uint64_t total = doc->hexSource_->size();
    if (hexSelLength_ == 0 || hexSelStart_ >= total) {
        header.append(QVariantMap{{QStringLiteral("name"), trApp("Selection")}, {QStringLiteral("value"), trApp("No bytes selected. Click, drag or use the keyboard in the hex viewer to inspect bytes.")}});
        hexInspection_.insert(QStringLiteral("fields"), header);
        return;
    }
    hexSelStart_ = std::min<uint64_t>(hexSelStart_, total - 1);
    const uint64_t requested = hexSelLength_;
    uint64_t take = std::min<uint64_t>(hexSelLength_, total - hexSelStart_);
    if (take > 4ULL * 1024 * 1024)
        take = 1024 * 1024;
    const Bytes bytes = doc->hexSource_->read(hexSelStart_, take);
    const HexInspection inspection = inspectBytes(bytes, doc->hexDisplayBase_ + hexSelStart_);
    for (const InspectionField &f : inspection.fields)
        header.append(QVariantMap{{QStringLiteral("name"), f.name}, {QStringLiteral("value"), f.value}});
    if (requested > take)
        header.append(QVariantMap{{QStringLiteral("name"), trApp("Large selection notice")}, {QStringLiteral("value"), trApp("Inspector shows and hashes the first %1 bytes of a %2-byte selection. Copy actions use the full selection.").arg(take).arg(requested)}});
    hexInspection_.insert(QStringLiteral("fields"), header);
    hexInspection_.insert(QStringLiteral("offset"), static_cast<double>(doc->hexDisplayBase_ + hexSelStart_));
    hexInspection_.insert(QStringLiteral("length"), static_cast<double>(take));
}

void AppController::updateHexSelection(quint64 start, quint64 length)
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->hexSource_)
        return;
    const uint64_t total = doc->hexSource_->size();
    if (total == 0) {
        hexSelStart_ = 0;
        hexSelLength_ = 0;
    } else {
        hexSelStart_ = std::min<uint64_t>(start, total - 1);
        hexSelLength_ = std::min<uint64_t>(length, total - hexSelStart_);
    }
    refreshHexInspection();
    emit hexInspectionChanged();
    if (currentPage_ == QStringLiteral("hex"))
        updateInspector();
}

QVariantList AppController::hexSearchHits() const
{
    QVariantList list;
    for (const auto &hit : hexSearchHits_) {
        list.append(QVariantMap{{QStringLiteral("offset"), formatOffset(hit.first)}, {QStringLiteral("length"), static_cast<double>(hit.second)}});
    }
    return list;
}

void AppController::setHexSearchState(const QVector<QPair<uint64_t, uint64_t>> &hits, int active, const QString &status)
{
    hexSearchHits_ = hits;
    hexSearchActive_ = (active >= 0 && active < hits.size()) ? active : -1;
    hexSearchStatus_ = status;
    if (ImageDocument *doc = activeDocument())
        doc->setHexSearchHits(hits, hexSearchActive_);
    emit hexSearchChanged();
    if (currentPage_ == QStringLiteral("hex"))
        updateInspector();
}

void AppController::searchHex(const QString &query, const QString &mode)
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->hexSource_) {
        hexSearchStatus_ = trApp("No byte stream is available to search.");
        emit hexSearchChanged();
        return;
    }
    lastHexQuery_ = query;
    lastHexMode_ = mode;
    BytePattern pattern;
    if (mode == QStringLiteral("text")) {
        const QByteArray utf8 = query.toUtf8();
        if (utf8.isEmpty()) {
            setHexSearchState({}, -1, trApp("Enter text to search for."));
            return;
        }
        pattern.bytes = utf8;
        pattern.mask = QByteArray(utf8.size(), static_cast<char>(0xFF));
        pattern.valid = true;
    } else if (mode == QStringLiteral("utf16le")) {
        const QByteArray bytes = query.toUtf8().isEmpty() ? QByteArray() : [&]() {
            QByteArray out;
            const ushort *u = query.utf16();
            for (qsizetype i = 0; i < query.size(); ++i) {
                out.append(static_cast<char>(u[i] & 0xFF));
                out.append(static_cast<char>(u[i] >> 8));
            }
            return out;
        }();
        if (bytes.isEmpty()) {
            setHexSearchState({}, -1, trApp("Enter text to search for."));
            return;
        }
        pattern.bytes = bytes;
        pattern.mask = QByteArray(bytes.size(), static_cast<char>(0xFF));
        pattern.valid = true;
    } else {
        pattern = parseBytePattern(query);
        if (!pattern.valid) {
            setHexSearchState({}, -1, pattern.error);
            return;
        }
    }
    if (pattern.bytes.size() > 256) {
        setHexSearchState({}, -1, trApp("Search pattern is too long (maximum 256 bytes)."));
        return;
    }
    const uint64_t plen = static_cast<uint64_t>(pattern.bytes.size());
    auto source = doc->hexSource_;
    const QPointer<ImageDocument> docPtr(doc);
    const quint64 gen = compareGeneration_ + 1;
    cancelJobsByTag(QStringLiteral("hexsearch"));
    setHexSearchState({}, -1, trApp("Searching byte stream..."));
    auto hits = std::make_shared<QVector<QPair<uint64_t, uint64_t>>>();
    startJob(trApp("Hex search"), QStringLiteral("hexsearch"), [hits, source, pattern, plen](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 const SearchResult r = searchBytes(*source, pattern, 0, 2000, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100, trApp("Searching byte stream..."));
                 });
                 if (!r.ok)
                     throw std::runtime_error(r.error.toStdString());
                 for (uint64_t hit : r.hits)
                     hits->append({hit, plen}); }, [this, hits, docPtr]() {
                 if (!docPtr || docPtr->closed || activeDocument() != docPtr.data())
                     return;
                 if (hits->isEmpty()) {
                     setHexSearchState({}, -1, trApp("No matches found for the current query."));
                     return;
                 }
                 setHexSearchState(*hits, 0, trApp("Hit 1 of %1 at %2").arg(hits->size()).arg(formatOffset(hits->first().first)));
                 docPtr->requestHexJump(hits->first().first, hits->first().second); }, [this, docPtr](const QString &error) {
                 if (!docPtr || docPtr->closed || activeDocument() != docPtr.data())
                     return;
                 if (error == QStringLiteral("__fs_cancelled__"))
                     setHexSearchState({}, -1, trApp("Search cancelled."));
                 else
                     setHexSearchState({}, -1, trApp("Search failed: %1").arg(error)); });
    Q_UNUSED(gen);
}

void AppController::hexNextHit()
{
    ImageDocument *doc = activeDocument();
    if (!doc || hexSearchHits_.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Run a hex search first."));
        return;
    }
    const int next = hexSearchActive_ < 0 ? 0 : (hexSearchActive_ + 1) % hexSearchHits_.size();
    setHexSearchState(hexSearchHits_, next, trApp("Hit %1 of %2 at %3").arg(next + 1).arg(hexSearchHits_.size()).arg(formatOffset(hexSearchHits_[next].first)));
    doc->requestHexJump(hexSearchHits_[next].first, hexSearchHits_[next].second);
}

void AppController::hexPrevHit()
{
    ImageDocument *doc = activeDocument();
    if (!doc || hexSearchHits_.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Run a hex search first."));
        return;
    }
    const int prev = hexSearchActive_ <= 0 ? static_cast<int>(hexSearchHits_.size()) - 1 : hexSearchActive_ - 1;
    setHexSearchState(hexSearchHits_, prev, trApp("Hit %1 of %2 at %3").arg(prev + 1).arg(hexSearchHits_.size()).arg(formatOffset(hexSearchHits_[prev].first)));
    doc->requestHexJump(hexSearchHits_[prev].first, hexSearchHits_[prev].second);
}

void AppController::saveHexSearch()
{
    if (!project_.isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before saving search queries."));
        return;
    }
    if (lastHexQuery_.trimmed().isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Run a hex search before saving it."));
        return;
    }
    QString err;
    const QString name = trApp("Hex search: %1").arg(lastHexQuery_.left(40));
    if (!project_.addSavedSearch(name, lastHexQuery_, lastHexMode_.isEmpty() ? QStringLiteral("hex") : lastHexMode_, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
    showMessage(QStringLiteral("info"), trApp("Saved search query to the project."));
}

// ---------------------------------------------------------------------------
// On-demand analysis jobs
// ---------------------------------------------------------------------------

void AppController::runStrings()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->stringsState_ == QStringLiteral("running"))
        return;
    const QPointer<ImageDocument> ptr(doc);
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    auto source = doc->fileSource_;
    doc->setStringsState(QStringLiteral("running"));
    doc->setStringsError(QString());
    auto result = std::make_shared<StringScanResult>();
    startJob(trApp("Extract strings"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = extractStrings(*source, StringOptions{4, 1024, 20000, true, true, true, true}, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                            report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100, trApp("Scanning strings..."));
                                                                                                                                                        }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applyStringsResult(*result);
                 if (ptr->projectImageId > 0)
                     indexDocumentKnowledge(ptr.data(), false);
                 showMessage(QStringLiteral("info"), trApp("String extraction completed: %1 candidate(s).").arg(ptr->strings_.totalFound)); }, [ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 ptr->setStringsState(QStringLiteral("failed"));
                 ptr->setStringsError(error == QStringLiteral("__fs_cancelled__") ? trApp("Cancelled.") : error); });
}

void AppController::runEntropy()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->entropyState_ == QStringLiteral("running"))
        return;
    const QPointer<ImageDocument> ptr(doc);
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    auto source = doc->fileSource_;
    doc->setEntropyState(QStringLiteral("running"));
    doc->setEntropyError(QString());
    auto result = std::make_shared<EntropyResult>();
    startJob(trApp("Entropy analysis"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = computeEntropy(*source, EntropyOptions{4096}, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                             report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100, trApp("Computing window entropy..."));
                                                                                                                                                         }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applyEntropyResult(*result, 4096);
                 rebuildDocFindings(ptr.data());
                 if (ptr->entropy_.ok)
                     showMessage(QStringLiteral("info"), trApp("Entropy analysis completed: mean %1, max %2 bits/byte over %3 windows.")
                                     .arg(ptr->entropy_.meanEntropy, 0, 'f', 3).arg(ptr->entropy_.maxEntropy, 0, 'f', 3).arg(ptr->entropy_.points.size()));
                 else
                     showMessage(QStringLiteral("error"), ptr->entropy_.error); }, [ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 ptr->setEntropyState(QStringLiteral("failed"));
                 ptr->setEntropyError(error == QStringLiteral("__fs_cancelled__") ? trApp("Cancelled.") : error); });
}

void AppController::runSignatures()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->signaturesState_ == QStringLiteral("running"))
        return;
    const QPointer<ImageDocument> ptr(doc);
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    auto source = doc->fileSource_;
    doc->setSignaturesState(QStringLiteral("running"));
    auto result = std::make_shared<SignatureScanResult>();
    startJob(trApp("Signature scan"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = scanSignatures(*source, SignatureOptions{5000}, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                           report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100, trApp("Scanning signatures..."));
                                                                                                                                                       }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applySignaturesResult(*result);
                 showMessage(QStringLiteral("info"), trApp("Signature scan completed: %1 hit(s).").arg(ptr->signatures_.hits.size())); }, [ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 ptr->setSignaturesState(QStringLiteral("failed"));
                 ptr->setAnalysisError(error == QStringLiteral("__fs_cancelled__") ? trApp("Cancelled.") : error); });
}

void AppController::runStatistics()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->statsState_ == QStringLiteral("running"))
        return;
    const QPointer<ImageDocument> ptr(doc);
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    auto source = doc->fileSource_;
    doc->setStatsState(QStringLiteral("running"));
    auto result = std::make_shared<StatisticsResult>();
    startJob(trApp("Byte statistics"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = computeStatistics(*source, StatisticsOptions{}, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                            report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100, trApp("Computing byte statistics..."));
                                                                                                                                                        }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applyStatisticsResult(*result);
                 showMessage(QStringLiteral("info"), trApp("Byte statistics completed: %1 duplicate block group(s).").arg(ptr->statistics_.duplicateGroups)); }, [ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 ptr->setStatsState(QStringLiteral("failed"));
                 ptr->setAnalysisError(error == QStringLiteral("__fs_cancelled__") ? trApp("Cancelled.") : error); });
}

void AppController::refreshBaseline()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->findingsState_ == QStringLiteral("running"))
        return;
    const QPointer<ImageDocument> ptr(doc);
    const QString tag = QStringLiteral("image:%1").arg(doc->docId);
    auto source = doc->fileSource_;
    doc->setAcpiState(QStringLiteral("running"));
    doc->setExecutablesState(QStringLiteral("running"));
    doc->setFindingsState(QStringLiteral("running"));
    doc->setAnalysisError(QString());
    auto acpi = std::make_shared<AcpiScanResult>();
    auto records = std::make_shared<std::vector<ExecutableRecord>>();
    startJob(trApp("Refresh baseline review"), tag, [acpi, records, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Parsing firmware structures..."));
                 auto image = parseFirmware(source, ParseOptions{}, token);
                 report(35, trApp("Scanning ACPI tables..."));
                 *acpi = scanAcpiInFirmware(*image, token, [&](uint64_t done, uint64_t total) {
                     report(35 + static_cast<int>(45.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Scanning ACPI tables..."));
                 });
                 report(80, trApp("Discovering executables..."));
                 *records = collectExecutableRecords(*image, token); }, [this, ptr, acpi, records]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applyAcpiResult(*acpi);
                 ptr->applyExecutablesResult(*records);
                 rebuildDocFindings(ptr.data());
                 showMessage(QStringLiteral("info"), trApp("Baseline review refreshed: %1 ACPI table(s), %2 executable(s), %3 finding(s).")
                                 .arg(ptr->acpi_.tables.size()).arg(ptr->execRecords_.size()).arg(ptr->findings_.size())); }, [ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 const QString text = error == QStringLiteral("__fs_cancelled__") ? trApp("Cancelled.") : error;
                 ptr->setAcpiState(QStringLiteral("failed"));
                 ptr->setExecutablesState(QStringLiteral("failed"));
                 ptr->setFindingsState(QStringLiteral("failed"));
                 ptr->setAnalysisError(text); });
}

// ---------------------------------------------------------------------------
// Ghidra workflow
// ---------------------------------------------------------------------------

void AppController::checkGhidraInstallation()
{
    const GhidraInstallationInfo info = discoverGhidra(ghidraInstallDir_);
    ghidraInstallation_.clear();
    ghidraInstallation_.insert(QStringLiteral("valid"), info.valid);
    ghidraInstallation_.insert(QStringLiteral("compatible"), info.compatible);
    ghidraInstallation_.insert(QStringLiteral("installDir"), info.installDir);
    ghidraInstallation_.insert(QStringLiteral("headlessScript"), info.headlessScript);
    ghidraInstallation_.insert(QStringLiteral("guiLauncher"), info.guiLauncher);
    ghidraInstallation_.insert(QStringLiteral("javaPath"), info.javaPath);
    ghidraInstallation_.insert(QStringLiteral("ghidraVersion"), info.ghidraVersion);
    ghidraInstallation_.insert(QStringLiteral("javaVersion"), info.javaVersion);
    ghidraInstallation_.insert(QStringLiteral("requiredJavaMajor"), info.requiredJavaMajor);
    ghidraInstallation_.insert(QStringLiteral("compatibilityNote"), info.compatibilityNote);
    ghidraInstallation_.insert(QStringLiteral("error"), info.error);
    emit ghidraSettingsChanged();
}

void AppController::refreshManagedTools()
{
    const ManagedToolScan scan = scanManagedTools(QString(), true);
    managedTools_ = scan.toVariantList();
    managedToolsSummary_.clear();
    managedToolsSummary_.insert(QStringLiteral("root"), scan.managedRoot);
    managedToolsSummary_.insert(QStringLiteral("registryPath"), scan.registryPath);
    managedToolsSummary_.insert(QStringLiteral("registryOk"), scan.registryOk);
    managedToolsSummary_.insert(QStringLiteral("registryWritten"), scan.registryWritten);
    managedToolsSummary_.insert(QStringLiteral("error"), scan.error);
    managedToolsSummary_.insert(QStringLiteral("count"), managedTools_.size());
    emit managedToolsChanged();
}

void AppController::setGhidraInstallDir(const QString &dir)
{
    if (ghidraInstallDir_ == dir)
        return;
    ghidraInstallDir_ = dir.trimmed();
    saveSetting(QStringLiteral("ghidra/installDir"), ghidraInstallDir_);
    checkGhidraInstallation();
    emit ghidraSettingsChanged();
}

void AppController::runGhidraOnSelectedExecutable()
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image first."));
        return;
    }
    if (doc->ghidraState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("A Ghidra analysis is already running for this image."));
        return;
    }
    if (doc->selectedExecutableIndex_ < 0 || doc->selectedExecutableIndex_ >= static_cast<int>(doc->execRecords_.size())) {
        showMessage(QStringLiteral("warning"), trApp("Select an executable in the Executables workspace first."));
        return;
    }
    const GhidraInstallationInfo install = discoverGhidra(ghidraInstallDir_);
    if (!install.valid) {
        doc->setGhidraState(QStringLiteral("unavailable"), install.error);
        showMessage(QStringLiteral("warning"), trApp("Ghidra is unavailable: %1").arg(install.error));
        updateInspector();
        return;
    }
    const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(doc->selectedExecutableIndex_)];
    const uint64_t payloadSize = rec.node ? rec.node->payloadSize() : doc->fileSource_->size();
    if (payloadSize > 64ULL * 1024 * 1024) {
        showMessage(QStringLiteral("warning"), trApp("The selected executable payload exceeds the 64 MiB Ghidra import bound."));
        return;
    }
    QByteArray payload;
    if (rec.node && rec.node->source) {
        payload = toQByteArray(rec.node->source->read(rec.node->payloadOffset(), rec.node->payloadSize()));
    } else {
        payload = toQByteArray(doc->fileSource_->all());
    }
    GhidraAnalyzeRequest request;
    request.installDir = ghidraInstallDir_;
    request.executableName = rec.node ? rec.node->name : doc->name_;
    if (request.executableName.isEmpty())
        request.executableName = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : doc->name_;
    request.payload = payload;
    request.executable = rec.info;
    request.imageSha256 = doc->sha256_;
    request.imageLabel = doc->name_;
    request.moduleGuid = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : QString();
    request.provenance = rec.node ? rec.node->provenance : trApp("Original image bytes");
    request.nodeSourceKind = (rec.node && rec.node->derived) ? QStringLiteral("derived") : QStringLiteral("original");
    request.nodePhysicalOffset = rec.node ? rec.node->physicalOffset : 0;
    request.nodeLogicalOffset = rec.node ? rec.node->logicalOffset : 0;
    request.nodeSize = rec.node ? rec.node->size : payloadSize;
    request.baseDataDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    request.timeoutMs = 300000;
    request.analysisTimeoutSec = 180;

    const QString tag = QStringLiteral("ghidra:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->setGhidraState(QStringLiteral("running"), QString());
    updateInspector();
    auto result = std::make_shared<GhidraAnalysisResult>();
    startJob(trApp("Ghidra headless analysis: %1").arg(request.executableName), tag, [result, request](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = runGhidraHeadless(request, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                                                                      report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 0, trApp("Running Ghidra headless analyzer in an isolated project..."));
                                                                                                                                                                                                  }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applyGhidraResult(*result);
                 if (result->ok) {
                     if (ptr->projectImageId > 0)
                         indexDocumentKnowledge(ptr.data(), false);
                     recordTimeline(QStringLiteral("ghidra"), trApp("Ghidra analysis imported %1 function(s)").arg(result->functions.size()),
                                    trApp("%1 · Ghidra %2%3").arg(result->executableName, result->ghidraVersion,
                                                                  result->cacheHit ? trApp(" · cache") : QString()));
                     showMessage(QStringLiteral("info"), trApp("Ghidra analysis imported: %1 function(s) from %2.").arg(result->functions.size()).arg(result->executableName));
                 } else {
                     showMessage(QStringLiteral("error"), trApp("Ghidra analysis failed: %1").arg(result->error));
                 }
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 ptr->setGhidraState(QStringLiteral("failed"), error == QStringLiteral("__fs_cancelled__") ? trApp("Ghidra analysis cancelled.") : error);
                 showMessage(QStringLiteral("warning"), trApp("Ghidra analysis did not complete: %1").arg(ptr->ghidraInfo_.value(QStringLiteral("error")).toString()));
                 updateInspector(); });
}

void AppController::launchGhidraGui()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->ghidraCurrentAnalysis_ < 0 || doc->ghidraCurrentAnalysis_ >= static_cast<int>(doc->ghidraAnalyses_.size())) {
        showMessage(QStringLiteral("info"), trApp("Run a completed Ghidra analysis first; FirmwareScope will then open its isolated project in the Ghidra GUI."));
        return;
    }
    QString error;
    if (!launchGhidraProject(doc->ghidraAnalyses_[static_cast<size_t>(doc->ghidraCurrentAnalysis_)], &error)) {
        showMessage(QStringLiteral("error"), error);
        return;
    }
    showMessage(QStringLiteral("info"), trApp("Launched the Ghidra GUI for the isolated module project. FirmwareScope itself remains read-only."));
}

void AppController::copyGhidraPseudocode()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->ghidraFunctionDetail_.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select a Ghidra-analyzed function first."));
        return;
    }
    const QString code = doc->ghidraFunctionDetail_.value(QStringLiteral("decompiled")).toString();
    if (code.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("No decompiled pseudocode is available for the selected function."));
        return;
    }
    copyText(code);
    showMessage(QStringLiteral("info"), trApp("Copied Ghidra-decompiled pseudocode to the clipboard. It is not a deterministic parser finding."));
}

// ---------------------------------------------------------------------------
// Local AI assistant settings and context
// ---------------------------------------------------------------------------

AiSettings AppController::currentAiSettings() const
{
    AiSettings s;
    s.provider = aiProvider_.trimmed().toLower();
    s.endpoint = aiEndpoint_.trimmed();
    s.model = aiModelName_.trimmed();
    s.contextBudgetTokens = aiContextBudget_;
    s.maxTokens = aiMaxTokens_;
    s.temperature = aiTemperature_;
    s.timeoutMs = aiTimeoutMs_;
    s.streaming = aiStreaming_;
    return s;
}

void AppController::updateAssistantStatus()
{
    assistantStatus_.clear();
    assistantStatus_.insert(QStringLiteral("provider"), aiProvider_);
    assistantStatus_.insert(QStringLiteral("endpoint"), aiEndpoint_);
    assistantStatus_.insert(QStringLiteral("model"), aiModelName_);
    assistantStatus_.insert(QStringLiteral("busy"), aiBusy_);
    assistantStatus_.insert(QStringLiteral("configured"), !aiModelName_.trimmed().isEmpty());
    assistantStatus_.insert(QStringLiteral("lastError"), aiLastError_);
    assistantStatus_.insert(QStringLiteral("lastStats"), aiLastStats_);
    assistantStatus_.insert(QStringLiteral("modelsCount"), aiModels_.size());
    assistantStatus_.insert(QStringLiteral("loopbackOnly"), true);
    assistantStatus_.insert(QStringLiteral("contextBudgetTokens"), aiContextBudget_);
    assistantStatus_.insert(QStringLiteral("maxTokens"), aiMaxTokens_);
    assistantStatus_.insert(QStringLiteral("timeoutMs"), aiTimeoutMs_);
    assistantStatus_.insert(QStringLiteral("temperature"), aiTemperature_);
    assistantStatus_.insert(QStringLiteral("streaming"), aiStreaming_);
    assistantStatus_.insert(QStringLiteral("saveToProject"), aiSaveToProject_);
}

void AppController::setAssistantDraft(const QString &text)
{
    if (assistantDraft_ == text)
        return;
    assistantDraft_ = text;
    emit assistantDraftChanged();
}

void AppController::setAiProvider(const QString &provider)
{
    const QString p = provider.trimmed().toLower();
    if ((p != QStringLiteral("ollama") && p != QStringLiteral("llamacpp")) || aiProvider_ == p)
        return;
    const QString oldDefault = aiProvider_ == QStringLiteral("ollama") ? QStringLiteral("http://127.0.0.1:11434") : QStringLiteral("http://127.0.0.1:8080");
    aiProvider_ = p;
    if (aiEndpoint_ == oldDefault)
        aiEndpoint_ = p == QStringLiteral("ollama") ? QStringLiteral("http://127.0.0.1:11434") : QStringLiteral("http://127.0.0.1:8080");
    saveSetting(QStringLiteral("ai/provider"), aiProvider_);
    saveSetting(QStringLiteral("ai/endpoint"), aiEndpoint_);
    aiLastError_.clear();
    aiModels_.clear();
    emit aiModelsChanged();
    updateAssistantStatus();
    emit aiSettingsChanged();
    emit assistantChanged();
}

void AppController::setAiEndpoint(const QString &endpoint)
{
    if (aiEndpoint_ == endpoint)
        return;
    aiEndpoint_ = endpoint.trimmed();
    saveSetting(QStringLiteral("ai/endpoint"), aiEndpoint_);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiModel(const QString &model)
{
    if (aiModelName_ == model)
        return;
    aiModelName_ = model.trimmed();
    saveSetting(QStringLiteral("ai/model"), aiModelName_);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiContextBudget(int value)
{
    const int v = std::clamp(value, 64, 32768);
    if (v == aiContextBudget_)
        return;
    aiContextBudget_ = v;
    saveSetting(QStringLiteral("ai/contextBudget"), v);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiMaxTokens(int value)
{
    const int v = std::clamp(value, 1, 8192);
    if (v == aiMaxTokens_)
        return;
    aiMaxTokens_ = v;
    saveSetting(QStringLiteral("ai/maxTokens"), v);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiTimeoutMs(int value)
{
    const int v = std::clamp(value, 1000, 600000);
    if (v == aiTimeoutMs_)
        return;
    aiTimeoutMs_ = v;
    saveSetting(QStringLiteral("ai/timeoutMs"), v);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiTemperature(double value)
{
    const double v = std::clamp(value, 0.0, 2.0);
    if (qFuzzyCompare(v + 1.0, aiTemperature_ + 1.0))
        return;
    aiTemperature_ = v;
    saveSetting(QStringLiteral("ai/temperature"), v);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiStreaming(bool value)
{
    if (aiStreaming_ == value)
        return;
    aiStreaming_ = value;
    saveSetting(QStringLiteral("ai/streaming"), value);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::setAiSaveToProject(bool value)
{
    if (aiSaveToProject_ == value)
        return;
    aiSaveToProject_ = value;
    saveSetting(QStringLiteral("ai/saveToProject"), value);
    updateAssistantStatus();
    emit aiSettingsChanged();
}

void AppController::refreshAiModels()
{
    aiLastError_.clear();
    updateAssistantStatus();
    emit assistantChanged();
    aiClient_->requestModels(currentAiSettings());
}

QList<AiContextSection> AppController::buildAssistantSections(const QString &scopeRequested, QString &scopeTitle, QString &error)
{
    QList<AiContextSection> sections;
    scopeTitle.clear();
    error.clear();
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->image_) {
        error = trApp("No firmware image is open.");
        return sections;
    }
    QString scope = scopeRequested.trimmed().toLower();
    if (scope.isEmpty() || scope == QStringLiteral("inspector") || scope == QStringLiteral("auto")) {
        if (currentPage_ == QStringLiteral("overview") || currentPage_ == QStringLiteral("reports") || currentPage_ == QStringLiteral("settings") || currentPage_ == QStringLiteral("assistant"))
            scope = QStringLiteral("summary");
        else if (currentPage_ == QStringLiteral("explorer"))
            scope = QStringLiteral("node");
        else if (currentPage_ == QStringLiteral("hex"))
            scope = QStringLiteral("hex");
        else if (currentPage_ == QStringLiteral("compare"))
            scope = QStringLiteral("comparison");
        else if (currentPage_ == QStringLiteral("executables"))
            scope = QStringLiteral("executable");
        else if (currentPage_ == QStringLiteral("disassembly"))
            scope = QStringLiteral("disassembly");
        else if (currentPage_ == QStringLiteral("acpi"))
            scope = QStringLiteral("acpi");
        else if (currentPage_ == QStringLiteral("graph"))
            scope = QStringLiteral("graph");
        else if (currentPage_ == QStringLiteral("ghidra"))
            scope = QStringLiteral("ghidra");
        else if (currentPage_ == QStringLiteral("strings"))
            scope = QStringLiteral("string");
        else if (currentPage_ == QStringLiteral("security"))
            scope = QStringLiteral("finding");
        else
            scope = QStringLiteral("summary");
    }
    if (scope == QStringLiteral("metadata"))
        scope = QStringLiteral("node");
    else if (scope == QStringLiteral("diff"))
        scope = QStringLiteral("comparison");
    else if (scope == QStringLiteral("function") || scope == QStringLiteral("decompiler"))
        scope = QStringLiteral("ghidra");
    else if (scope == QStringLiteral("security"))
        scope = QStringLiteral("findings");
    if (scope == QStringLiteral("inspector") || scope.isEmpty())
        scope = QStringLiteral("summary");
    auto add = [&](const QString &id, const QString &title, const QString &content, int priority = 50,
                   const QString &locator = {}, const QString &address = {}) {
        if (content.trimmed().isEmpty())
            return;
        AiContextSection section;
        section.id = id;
        section.title = title;
        section.content = content;
        section.priority = priority;
        section.locator = locator.left(512);
        section.address = address.left(256);
        if (scope == QStringLiteral("ghidra")) {
            section.evidenceType = QStringLiteral("ghidra_interpretation");
            section.confidence = QStringLiteral("tool_interpretation");
        } else if (scope == QStringLiteral("comparison")) {
            section.evidenceType = QStringLiteral("comparison_result");
            section.confidence = id.contains(QStringLiteral("structural")) ? QStringLiteral("probable") : QStringLiteral("confirmed");
        } else if (scope == QStringLiteral("disassembly")) {
            section.evidenceType = QStringLiteral("disassembly_interpretation");
            section.confidence = QStringLiteral("tool_interpretation");
        } else if (scope == QStringLiteral("string") || scope == QStringLiteral("signature")) {
            section.evidenceType = QStringLiteral("heuristic_observation");
            section.confidence = QStringLiteral("heuristic");
        } else if (scope == QStringLiteral("findings") || scope == QStringLiteral("finding")) {
            section.evidenceType = QStringLiteral("parser_finding");
            section.confidence = QStringLiteral("confirmed");
        } else {
            section.evidenceType = QStringLiteral("parser_fact");
            section.confidence = QStringLiteral("confirmed");
        }
        section.preview = content.simplified().left(180);
        if (section.preview.size() < content.simplified().size())
            section.preview += QStringLiteral("...");
        sections.append(std::move(section));
    };
    if (scope == QStringLiteral("summary")) {
        scopeTitle = trApp("Firmware summary");
        QStringList lines;
        const QVariantMap s = doc->summary_;
        lines << trApp("File: %1").arg(doc->name_)
              << trApp("SHA-256: %1").arg(doc->sha256_)
              << trApp("Detected format: %1 (confidence: %2)").arg(doc->detectionDescription(), doc->detectionConfidence_)
              << trApp("Detection evidence: %1").arg(doc->detectionEvidence())
              << trApp("Parser version: %1").arg(doc->parserVersion())
              << trApp("Firmware volumes: %1; FFS files: %2; sections: %3; decoded sections: %4; unsupported sections: %5")
                     .arg(static_cast<qint64>(s.value(QStringLiteral("firmwareVolumeCount")).toDouble()))
                     .arg(static_cast<qint64>(s.value(QStringLiteral("fileCount")).toDouble()))
                     .arg(static_cast<qint64>(s.value(QStringLiteral("sectionCount")).toDouble()))
                     .arg(static_cast<qint64>(s.value(QStringLiteral("decodedSectionCount")).toDouble()))
                     .arg(static_cast<qint64>(s.value(QStringLiteral("unsupportedSectionCount")).toDouble()))
              << trApp("ACPI tables detected: %1; validated executables: %2; findings: %3")
                     .arg(static_cast<int>(doc->acpi_.tables.size()))
                     .arg(static_cast<int>(doc->execRecords_.size()))
                     .arg(static_cast<int>(doc->findings_.size()));
        if (!doc->image_->warnings.isEmpty())
            lines << trApp("Image-level parser notices: %1").arg(doc->image_->warnings.join(QStringLiteral(" | ")));
        add(QStringLiteral("image:summary"), trApp("Firmware image summary"), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("imageSha256=%1;size=%2").arg(doc->sha256_).arg(doc->image_->imageSize));
        if (doc->entropyReady && doc->entropy_.ok) {
            add(QStringLiteral("entropy:summary"), trApp("Entropy summary"),
                trApp("Window size %1 bytes; mean %2, min %3, max %4 bits/byte; %5 windows at or above 7.5 bits/byte. High entropy is not proof of encryption.")
                    .arg(doc->entropy_.windowSize)
                    .arg(doc->entropy_.meanEntropy, 0, 'f', 3)
                    .arg(doc->entropy_.minEntropy, 0, 'f', 3)
                    .arg(doc->entropy_.maxEntropy, 0, 'f', 3)
                    .arg(doc->entropy_.highEntropyWindows),
                30);
            if (!sections.isEmpty() && sections.last().id == QStringLiteral("entropy:summary")) {
                sections.last().evidenceType = QStringLiteral("heuristic_observation");
                sections.last().confidence = QStringLiteral("heuristic");
            }
        }
    } else if (scope == QStringLiteral("module")) {
        const int nodeId = doc->treeModel_->currentNodeId();
        FirmwareNode *node = doc->treeModel_->node(nodeId);
        if (!node) {
            error = trApp("Select a firmware file or module node in the Explorer first.");
            return sections;
        }
        const QVariantMap info = doc->treeModel_->nodeInfo(nodeId);
        const QString stableKey = info.value(QStringLiteral("stableKey")).toString();
        const QString displayName = info.value(QStringLiteral("name")).toString().isEmpty()
                                        ? (node->guid ? QString::fromStdString(node->guid->toString()) : trApp("unnamed module"))
                                        : info.value(QStringLiteral("name")).toString();
        scopeTitle = trApp("Selected module: %1").arg(displayName);
        QStringList lines;
        lines << trApp("Type: %1; name: %2; GUID: %3").arg(info.value(QStringLiteral("type")).toString(), displayName, info.value(QStringLiteral("guid")).toString())
              << trApp("Module role: %1 (%2)").arg(node->moduleRole.isEmpty() ? trApp("not classified as a firmware module") : node->moduleRole, node->moduleRoleEvidence.isEmpty() ? trApp("no file-type role evidence") : node->moduleRoleEvidence)
              << trApp("FFS file type: %1 (0x%2); attributes: %3; state evidence in parser metadata")
                     .arg(fileTypeLabel(static_cast<uint8_t>(node->fileType)))
                     .arg(node->fileType, 2, 16, QLatin1Char('0'))
                     .arg(info.value(QStringLiteral("attributes")).toString())
              << trApp("Physical offset: %1; logical offset: %2; size: %3 bytes; header: %4 bytes")
                     .arg(info.value(QStringLiteral("physicalOffset")).toString(), info.value(QStringLiteral("logicalOffset")).toString())
                     .arg(static_cast<qulonglong>(info.value(QStringLiteral("size")).toDouble()))
                     .arg(static_cast<qulonglong>(info.value(QStringLiteral("headerSize")).toDouble()))
              << trApp("Provenance: %1; integrity: %2; parsing warnings: %3")
                     .arg(info.value(QStringLiteral("provenance")).toString(), info.value(QStringLiteral("integrity")).toString())
                     .arg(info.value(QStringLiteral("warnings")).toStringList().isEmpty() ? trApp("none") : info.value(QStringLiteral("warnings")).toStringList().join(QStringLiteral(" | ")));
        int childCount = 0;
        for (const auto &child : node->children) {
            if (childCount >= 24) {
                lines << trApp("... further child entries omitted from module context");
                break;
            }
            lines << trApp("Child %1: %2 %3; size %4 bytes; integrity %5")
                         .arg(QString::fromLatin1(nodeTypeKey(child->type)), child->name,
                              child->guid ? QString::fromStdString(child->guid->toString()) : QString())
                         .arg(child->size)
                         .arg(child->integrity);
            ++childCount;
        }
        if (node->source && node->payloadSize() > 0) {
            const Bytes preview = node->source->read(node->payloadOffset(), std::min<uint64_t>(node->payloadSize(), 128));
            lines << trApp("Payload preview (first %1 byte(s), unparsed bytes): %2").arg(preview.size()).arg(bytesToHex(preview, true, true));
        }
        lines << trApp("Evidence classification: deterministic parser facts derived from FFS file type and tree structure only. No runtime behavior, execution order, vulnerability or signature-authenticity conclusion is implied.");
        add(QStringLiteral("module:%1").arg(stableKey), trApp("Selected module: %1").arg(displayName), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("nodeStableKey=%1;moduleRole=%2;physicalOffset=%3;logicalOffset=%4;size=%5")
                .arg(stableKey, node->moduleRole, info.value(QStringLiteral("physicalOffset")).toString(),
                     info.value(QStringLiteral("logicalOffset")).toString(), QString::number(static_cast<qulonglong>(info.value(QStringLiteral("size")).toDouble()))));
        if (!sections.isEmpty() && info.value(QStringLiteral("integrity")).toString() != QStringLiteral("valid"))
            sections.last().confidence = QStringLiteral("probable");
    } else if (scope == QStringLiteral("modules")) {
        scopeTitle = trApp("Cross-module firmware summary");
        QStringList summaryLines;
        const QVariantMap s = doc->summary_;
        summaryLines << trApp("Image: %1; SHA-256: %2; format: %3").arg(doc->name_, doc->sha256_, doc->detectionDescription())
                     << trApp("Firmware volumes: %1; FFS files: %2; sections: %3; decoded sections: %4; validated executables: %5; ACPI tables: %6; findings: %7")
                            .arg(static_cast<qint64>(s.value(QStringLiteral("firmwareVolumeCount")).toDouble()))
                            .arg(static_cast<qint64>(s.value(QStringLiteral("fileCount")).toDouble()))
                            .arg(static_cast<qint64>(s.value(QStringLiteral("sectionCount")).toDouble()))
                            .arg(static_cast<qint64>(s.value(QStringLiteral("decodedSectionCount")).toDouble()))
                            .arg(static_cast<int>(doc->execRecords_.size()))
                            .arg(static_cast<int>(doc->acpi_.tables.size()))
                            .arg(static_cast<int>(doc->findings_.size()));
        QList<QVariantMap> moduleRows;
        QHash<QString, int> guidCounts;
        QHash<QString, int> roleCounts;
        if (doc->image_ && doc->image_->root) {
            std::vector<std::pair<const FirmwareNode *, QString>> stack;
            stack.push_back({doc->image_->root.get(), QString()});
            const QString rootKey = firmwareNodeStableKey(doc->image_->root.get(), QString());
            stack.back().second = rootKey;
            int visited = 0;
            while (!stack.empty() && visited < 4000) {
                const auto entry = stack.back();
                stack.pop_back();
                const FirmwareNode *node = entry.first;
                if (!node)
                    continue;
                ++visited;
                const QString parentKey = entry.second;
                const QString nodeKey = firmwareNodeStableKey(node, parentKey);
                if (node->type == NodeType::File) {
                    const QString guid = node->guid ? QString::fromStdString(node->guid->toString()) : QString();
                    if (!guid.isEmpty())
                        ++guidCounts[guid.toUpper()];
                    const QString role = node->moduleRole.isEmpty() ? QStringLiteral("unclassified") : node->moduleRole;
                    ++roleCounts[role];
                    bool hasExecutable = false;
                    bool hasCompressed = false;
                    int sectionCount = 0;
                    for (const auto &child : node->children) {
                        if (child->type == NodeType::Section)
                            ++sectionCount;
                        if (child->type == NodeType::Section ||
                            child->type == NodeType::CompressedSection || child->type == NodeType::GuidDefinedSection) {
                            if (child->sectionType == 0x10 || child->sectionType == 0x11)
                                hasExecutable = true;
                            if (child->type == NodeType::CompressedSection || child->type == NodeType::GuidDefinedSection || child->derived)
                                hasCompressed = true;
                        }
                    }
                    QVariantMap row;
                    row.insert(QStringLiteral("key"), nodeKey);
                    row.insert(QStringLiteral("name"), node->name.isEmpty() ? (node->guid ? guid : trApp("unnamed module")) : node->name);
                    row.insert(QStringLiteral("guid"), guid);
                    row.insert(QStringLiteral("role"), role);
                    row.insert(QStringLiteral("type"), fileTypeLabel(static_cast<uint8_t>(node->fileType)));
                    row.insert(QStringLiteral("physical"), formatOffset(node->physicalOffset));
                    row.insert(QStringLiteral("logical"), formatOffset(node->logicalOffset));
                    row.insert(QStringLiteral("size"), static_cast<qulonglong>(node->size));
                    row.insert(QStringLiteral("integrity"), node->integrity);
                    row.insert(QStringLiteral("sections"), sectionCount);
                    row.insert(QStringLiteral("executable"), hasExecutable);
                    row.insert(QStringLiteral("compressed"), hasCompressed);
                    moduleRows.append(row);
                }
                const int childStart = static_cast<int>(stack.size());
                for (const auto &child : node->children)
                    stack.push_back({child.get(), nodeKey});
                Q_UNUSED(childStart);
            }
        }
        QStringList roleParts;
        for (auto it = roleCounts.constBegin(); it != roleCounts.constEnd(); ++it)
            roleParts << QStringLiteral("%1=%2").arg(it.key()).arg(it.value());
        roleParts.sort();
        int duplicateGuids = 0;
        for (auto it = guidCounts.constBegin(); it != guidCounts.constEnd(); ++it) {
            if (it.value() > 1)
                ++duplicateGuids;
        }
        summaryLines << trApp("Module roles observed: %1").arg(roleParts.isEmpty() ? trApp("none") : roleParts.join(QStringLiteral(", ")))
                     << trApp("Modules listed in this context: %1 of %2 file(s); duplicate GUID groups: %3")
                            .arg(std::min<int>(48, moduleRows.size()))
                            .arg(moduleRows.size())
                            .arg(duplicateGuids)
                     << trApp("Cross-module relation note: file ordering and containment are structural parser facts only; no execution order, dependency satisfaction or vulnerability claim is implied.");
        add(QStringLiteral("modules:summary"), trApp("Cross-module firmware summary"), summaryLines.join(QLatin1Char('\n')), 10,
            QStringLiteral("imageSha256=%1;files=%2;listed=%3").arg(doc->sha256_).arg(moduleRows.size()).arg(std::min<int>(48, moduleRows.size())));
        for (int i = 0; i < std::min<int>(48, moduleRows.size()); ++i) {
            const QVariantMap &r = moduleRows[i];
            QStringList lines;
            lines << trApp("Module: %1; GUID: %2; FFS type: %3; role: %4").arg(r.value(QStringLiteral("name")).toString(), r.value(QStringLiteral("guid")).toString(), r.value(QStringLiteral("type")).toString(), r.value(QStringLiteral("role")).toString())
                  << trApp("Physical offset: %1; logical offset: %2; size: %3 bytes; integrity: %4")
                         .arg(r.value(QStringLiteral("physical")).toString(), r.value(QStringLiteral("logical")).toString())
                         .arg(r.value(QStringLiteral("size")).toULongLong())
                         .arg(r.value(QStringLiteral("integrity")).toString())
                  << trApp("Sections: %1; executable section present: %2; decoded/compressed layer present: %3")
                         .arg(r.value(QStringLiteral("sections")).toInt())
                         .arg(r.value(QStringLiteral("executable")).toBool() ? trApp("yes") : trApp("no"))
                         .arg(r.value(QStringLiteral("compressed")).toBool() ? trApp("yes") : trApp("no"));
            add(QStringLiteral("module:%1").arg(r.value(QStringLiteral("key")).toString()), trApp("Module: %1").arg(r.value(QStringLiteral("name")).toString()),
                lines.join(QLatin1Char('\n')), 20 + i,
                QStringLiteral("nodeStableKey=%1;physicalOffset=%2;size=%3").arg(r.value(QStringLiteral("key")).toString(), r.value(QStringLiteral("physical")).toString(), QString::number(r.value(QStringLiteral("size")).toULongLong())));
        }
        if (moduleRows.isEmpty()) {
            add(QStringLiteral("modules:none"), trApp("Cross-module firmware summary"),
                trApp("No FFS module files were parsed from this image. This is a parser-scope observation, not a conclusion about image safety."), 15);
        }
    } else if (scope == QStringLiteral("revision")) {
        if (!structReady_) {
            error = trApp("Run a structural comparison between two firmware images first.");
            return sections;
        }
        scopeTitle = trApp("Firmware revision comparison summary");
        QStringList lines;
        lines << trApp("Revision comparison: %1 (SHA-256 %2) vs %3 (SHA-256 %4)").arg(structNameA_, structShaA_, structNameB_, structShaB_)
              << trApp("Added: %1; removed: %2; content changed: %3; metadata changed: %4; moved/relocated: %5; unchanged: %6")
                     .arg(structResult_.added)
                     .arg(structResult_.removed)
                     .arg(structResult_.contentChanged)
                     .arg(structResult_.metadataChanged)
                     .arg(structResult_.moved)
                     .arg(structResult_.unchangedCount);
        if (revisionResult_.ok && !revisionResult_.evidenceSummary.isEmpty())
            lines << trApp("Detailed revision evidence summary: %1").arg(revisionResult_.evidenceSummary);
        if (revisionResult_.ok) {
            lines << trApp("Executable changes: %1; relocation changes: %2; padding-only changes: %3; compression-only changes: %4")
                         .arg(revisionResult_.executableChanges)
                         .arg(revisionResult_.relocationChanges)
                         .arg(revisionResult_.paddingOnlyChanges)
                         .arg(revisionResult_.compressionOnlyChanges);
            if (revisionResult_.functionsCompared)
                lines << trApp("Function comparison: entries %1; symbol identity matches %2; normalized matches %3; structural approx %4; ambiguous %5; only old %6; only new %7")
                             .arg(static_cast<int>(revisionResult_.functions.entries.size()))
                             .arg(revisionResult_.functions.symbolMatches)
                             .arg(revisionResult_.functions.normalizedMatches)
                             .arg(revisionResult_.functions.structuralMatches)
                             .arg(revisionResult_.functions.ambiguousMatches)
                             .arg(revisionResult_.functions.onlyOld)
                             .arg(revisionResult_.functions.onlyNew);
        }
        int shown = 0;
        for (const StructuralDiffEntry &e : structResult_.entries) {
            if (shown >= 40) {
                lines << trApp("... further structural changes omitted from this context (bounded)");
                break;
            }
            ++shown;
            lines << trApp("%1 | %2 | %3 | GUID %4 | A offset %5 | B offset %6 | confidence %7 | %8")
                         .arg(structuralChangeLabel(e.kind), e.nodeType, e.name, e.guid,
                              e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset),
                              e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset), e.confidence, e.details);
        }
        if (structResult_.entries.empty())
            lines << trApp("No structural difference entries were reported for the selected images; this does not prove behavioral equivalence.");
        lines << trApp("Interpretation rule: structural comparison reports parser-observed changes; relocated content matching is probabilistic where marked and cannot establish runtime behavior.");
        add(QStringLiteral("revision:summary"), trApp("Firmware revision summary"), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("shaA=%1;shaB=%2;entries=%3;shown=%4").arg(structShaA_, structShaB_).arg(structResult_.entries.size()).arg(shown));
    } else if (scope == QStringLiteral("node")) {
        const int nodeId = doc->treeModel_->currentNodeId();
        FirmwareNode *node = doc->treeModel_->node(nodeId);
        if (!node) {
            error = trApp("Select a firmware tree node first.");
            return sections;
        }
        scopeTitle = trApp("Selected firmware node");
        const QVariantMap info = doc->treeModel_->nodeInfo(nodeId);
        QStringList lines;
        lines << trApp("Type: %1").arg(info.value(QStringLiteral("type")).toString())
              << trApp("Name: %1").arg(info.value(QStringLiteral("name")).toString())
              << trApp("GUID: %1").arg(info.value(QStringLiteral("guid")).toString())
              << trApp("Physical offset: %1").arg(info.value(QStringLiteral("physicalOffset")).toString())
              << trApp("Logical offset: %1").arg(info.value(QStringLiteral("logicalOffset")).toString())
              << trApp("Source stream: %1").arg(info.value(QStringLiteral("derived")).toBool() ? trApp("derived/decoded (not a physical offset in the original image)") : trApp("original image (physical offsets)"))
              << trApp("Provenance: %1").arg(info.value(QStringLiteral("provenance")).toString())
              << trApp("Size: %1 bytes; header: %2 bytes; payload: %3 bytes").arg(static_cast<qulonglong>(info.value(QStringLiteral("size")).toDouble())).arg(static_cast<qulonglong>(info.value(QStringLiteral("headerSize")).toDouble())).arg(static_cast<qulonglong>(info.value(QStringLiteral("payloadSize")).toDouble()))
              << trApp("Integrity: %1; supported: %2").arg(info.value(QStringLiteral("integrity")).toString(), info.value(QStringLiteral("supported")).toBool() ? trApp("yes") : trApp("no"))
              << trApp("Attributes: %1").arg(info.value(QStringLiteral("attributes")).toString())
              << trApp("Detail: %1").arg(info.value(QStringLiteral("detail")).toString());
        if (!info.value(QStringLiteral("warnings")).toStringList().isEmpty())
            lines << trApp("Warnings: %1").arg(info.value(QStringLiteral("warnings")).toStringList().join(QStringLiteral(" | ")));
        if (node->source && node->payloadSize() > 0) {
            const Bytes preview = node->source->read(node->payloadOffset(), std::min<uint64_t>(node->payloadSize(), 256));
            lines << trApp("Payload preview (first %1 byte(s), unparsed bytes):").arg(preview.size()) << bytesToHex(preview, true, true);
        }
        add(QStringLiteral("node:%1").arg(info.value(QStringLiteral("stableKey")).toString()), trApp("Selected node: %1").arg(info.value(QStringLiteral("name")).toString()), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("nodeStableKey=%1;physicalOffset=%2;logicalOffset=%3;size=%4;derived=%5")
                .arg(info.value(QStringLiteral("stableKey")).toString(), info.value(QStringLiteral("physicalOffset")).toString(),
                     info.value(QStringLiteral("logicalOffset")).toString(), info.value(QStringLiteral("size")).toString(),
                     info.value(QStringLiteral("derived")).toBool() ? QStringLiteral("yes") : QStringLiteral("no")));
        if (!sections.isEmpty() && info.value(QStringLiteral("integrity")).toString() != QStringLiteral("valid"))
            sections.last().confidence = QStringLiteral("probable");
    } else if (scope == QStringLiteral("hex")) {
        if (hexSelLength_ == 0 || !doc->hexSource_) {
            error = trApp("Select one or more bytes in the Hex Viewer first.");
            return sections;
        }
        scopeTitle = trApp("Hex byte selection");
        QStringList lines;
        lines << trApp("Stream: %1").arg(doc->hexDerived_ ? trApp("derived/decoded stream (logical offsets)") : trApp("original image bytes (physical offsets)"))
              << trApp("Provenance: %1").arg(doc->hexProvenance_);
        for (const QVariant &v : hexInspection_.value(QStringLiteral("fields")).toList()) {
            const QVariantMap fm = v.toMap();
            lines << QStringLiteral("%1: %2").arg(fm.value(QStringLiteral("name")).toString(), fm.value(QStringLiteral("value")).toString());
        }
        add(QStringLiteral("hex:selection"), trApp("Selected byte range"), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("offset=0x%1;length=0x%2;derived=%3").arg(hexSelStart_, 0, 16).arg(hexSelLength_, 0, 16).arg(doc->hexDerived_ ? QStringLiteral("yes") : QStringLiteral("no")));
    } else if (scope == QStringLiteral("acpi")) {
        if (selectedAcpiIndex_ < 0 || selectedAcpiIndex_ >= static_cast<int>(doc->acpi_.tables.size())) {
            error = trApp("Select a detected ACPI table first.");
            return sections;
        }
        const AcpiTable &t = doc->acpi_.tables[static_cast<size_t>(selectedAcpiIndex_)];
        scopeTitle = trApp("ACPI table %1").arg(t.signature);
        QStringList lines;
        lines << trApp("Table: %1 (%2)").arg(t.signature, t.summary)
              << trApp("Offset: %1; declared length: %2 bytes; checksum: %3%4").arg(formatOffset(t.offset)).arg(t.declaredLength).arg(t.checksumValid ? trApp("valid") : trApp("mismatch")).arg(t.truncated ? trApp("; truncated in source") : QString());
        for (const AcpiField &f : t.fields)
            lines << QStringLiteral("%1: %2").arg(f.name, f.value);
        if (!t.warnings.isEmpty())
            lines << trApp("Warnings: %1").arg(t.warnings.join(QStringLiteral(" | ")));
        lines << trApp("Note: fields are decoded from actual table bytes. AML is not executed and physical table addresses are not dereferenced.");
        add(QStringLiteral("acpi:%1").arg(selectedAcpiIndex_), trApp("ACPI table %1").arg(t.signature), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("offset=0x%1;length=0x%2;checksum=%3").arg(t.offset, 0, 16).arg(t.declaredLength, 0, 16).arg(t.checksumValid ? QStringLiteral("valid") : QStringLiteral("mismatch")));
        if (!sections.isEmpty() && (!t.checksumValid || t.truncated || !t.warnings.isEmpty()))
            sections.last().confidence = QStringLiteral("probable");
    } else if (scope == QStringLiteral("executable")) {
        if (doc->selectedExecutableIndex_ < 0 || doc->executableDetail_.isEmpty()) {
            error = trApp("Select an executable image first.");
            return sections;
        }
        scopeTitle = trApp("Selected executable");
        QStringList lines;
        lines << trApp("Executable: %1").arg(doc->executableDetail_.value(QStringLiteral("name")).toString());
        for (const QVariant &v : doc->executableDetail_.value(QStringLiteral("fields")).toList()) {
            const QVariantMap fm = v.toMap();
            lines << QStringLiteral("%1: %2").arg(fm.value(QStringLiteral("name")).toString(), fm.value(QStringLiteral("value")).toString());
        }
        lines << trApp("Note: static header, section and import/export inspection only. Firmware executables are not assumed to behave like operating-system programs, and signatures are not verified.");
        const ExecutableRecord &selectedRec = doc->execRecords_[static_cast<size_t>(doc->selectedExecutableIndex_)];
        const QString entryLocator = selectedRec.info.entryPointOffset == kInvalidOffset
                                         ? QStringLiteral("fileOffset=unmapped")
                                         : QStringLiteral("fileOffset=0x%1").arg(selectedRec.info.entryPointOffset, 0, 16);
        add(QStringLiteral("executable:%1").arg(doc->selectedExecutableIndex_), trApp("Executable inspection"), lines.join(QLatin1Char('\n')), 10,
            entryLocator + QStringLiteral(";size=0x%1;format=%2").arg(selectedRec.info.size, 0, 16).arg(selectedRec.info.format),
            formatOffset(selectedRec.info.entryPoint));
        if (!sections.isEmpty() && (selectedRec.info.truncated || !selectedRec.info.warnings.isEmpty()))
            sections.last().confidence = QStringLiteral("probable");
    } else if (scope == QStringLiteral("disassembly")) {
        if (disasmState_ != QStringLiteral("done") || lastDisasmContext_.isEmpty()) {
            error = trApp("Run a disassembly first.");
            return sections;
        }
        scopeTitle = trApp("Static disassembly range");
        add(QStringLiteral("disasm:range"), trApp("Capstone disassembly"), lastDisasmContext_, 10,
            QStringLiteral("offset=%1;length=%2").arg(disasmSummary_.value(QStringLiteral("rangeOffset")).toString(), QString::number(static_cast<quint64>(disasmSummary_.value(QStringLiteral("rangeLength")).toDouble()))),
            disasmSummary_.value(QStringLiteral("baseAddress")).toString());
    } else if (scope == QStringLiteral("ghidra")) {
        if (doc->ghidraCurrentAnalysis_ < 0 || doc->ghidraCurrentAnalysis_ >= static_cast<int>(doc->ghidraAnalyses_.size()) || doc->selectedGhidraFunction_ < 0 || doc->ghidraFunctionDetail_.isEmpty()) {
            error = trApp("Run Ghidra analysis and select an analyzed function first.");
            return sections;
        }
        const GhidraAnalysisResult &res = doc->ghidraAnalyses_[static_cast<size_t>(doc->ghidraCurrentAnalysis_)];
        const QVariantMap d = doc->ghidraFunctionDetail_;
        scopeTitle = trApp("Ghidra function");
        QStringList lines;
        lines << trApp("Firmware image SHA-256: %1; label: %2").arg(doc->sha256_, doc->name_)
              << trApp("Module GUID: %1; provenance: %2; source kind: %3").arg(res.moduleGuid, res.provenance, res.nodeSourceKind)
              << trApp("Ghidra project: %1; exported by trusted FirmwareScopeExport.java; Ghidra version: %2").arg(res.projectDir, res.ghidraVersion)
              << trApp("Payload SHA-256: %1; executable format: %2; language: %3; compiler: %4").arg(res.payloadSha256, res.executableFormat, res.languageId, res.compilerSpec)
              << trApp("Export SHA-256 provenance: %1; program SHA-256: %2; program MD5: %3; image base: %4; entry point: %5; sections: %6")
                     .arg(res.sourceHashVerified ? trApp("matches selected payload") : trApp("absent from export (context only)"),
                          res.programSha256.isEmpty() ? trApp("not exported") : res.programSha256,
                          res.programMd5.isEmpty() ? trApp("not exported") : res.programMd5,
                          formatOffset(res.imageBase),
                          res.programEntryPoint ? formatOffset(*res.programEntryPoint) : trApp("not exported"))
                     .arg(res.sections.size())
              << trApp("Original node physical/logical offset: %1 / %2; node size: %3 bytes").arg(formatOffset(res.nodePhysicalOffset), formatOffset(res.nodeLogicalOffset)).arg(res.nodeSize)
              << trApp("Function: %1; entry address: %2; RVA: %3; file offset mapping: %4").arg(d.value(QStringLiteral("name")).toString(), d.value(QStringLiteral("entry")).toString(), d.value(QStringLiteral("rva")).toString(), d.value(QStringLiteral("fileOffset")).toString())
              << trApp("Signature: %1; parameters: %2").arg(d.value(QStringLiteral("signature")).toString(), d.value(QStringLiteral("parameters")).toString())
              << trApp("Callers: %1").arg(d.value(QStringLiteral("callers")).toString())
              << trApp("Callees: %1").arg(d.value(QStringLiteral("callees")).toString())
              << trApp("Cross references: %1").arg(d.value(QStringLiteral("xrefs")).toString())
              << trApp("Constants: %1; labels: %2").arg(d.value(QStringLiteral("constants")).toString(), d.value(QStringLiteral("labels")).toString())
              << trApp("Ghidra-decompiled pseudocode (tool-generated interpretation, not verified C source):") << d.value(QStringLiteral("decompiled")).toString()
              << trApp("Exported instructions (address | bytes | mnemonic operands | file offset):");
        int count = 0;
        for (const QVariant &v : doc->ghidraInstructionsModel_->records()) {
            if (++count > 400) {
                lines << trApp("... further instructions omitted from context");
                break;
            }
            const QVariantMap im = v.toMap();
            lines << QStringLiteral("%1 | %2 | %3 %4 | %5").arg(im.value(QStringLiteral("address")).toString(), im.value(QStringLiteral("bytes")).toString(), im.value(QStringLiteral("mnemonic")).toString(), im.value(QStringLiteral("operands")).toString(), im.value(QStringLiteral("fileOffset")).toString());
        }
        add(QStringLiteral("ghidra:function:%1").arg(d.value(QStringLiteral("name")).toString()), trApp("Ghidra function: %1").arg(d.value(QStringLiteral("name")).toString()), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("fileOffset=%1;entry=%2;payloadSha256=%3").arg(d.value(QStringLiteral("fileOffset")).toString(), d.value(QStringLiteral("entry")).toString(), res.payloadSha256),
            d.value(QStringLiteral("entry")).toString());
    } else if (scope == QStringLiteral("comparison")) {
        if (!rawReady_ && !structReady_) {
            error = trApp("Run a raw or structural comparison first.");
            return sections;
        }
        scopeTitle = trApp("Firmware comparison");
        if (rawReady_) {
            QStringList lines;
            lines << trApp("Raw comparison: %1 vs %2").arg(rawNameA_, rawNameB_)
                  << trApp("SHA-256 A: %1; SHA-256 B: %2").arg(rawShaA_, rawShaB_)
                  << trApp("Equal bytes: %1; changed in A: %2; changed in B: %3; only in A: %4; only in B: %5")
                         .arg(rawResult_.equalBytes)
                         .arg(rawResult_.changedBytesA)
                         .arg(rawResult_.changedBytesB)
                         .arg(rawResult_.removedBytes)
                         .arg(rawResult_.insertedBytes)
                  << trApp("Algorithm note: %1").arg(rawResult_.algorithmNote);
            if (!compareDetail_.isEmpty() && compareDetail_.value(QStringLiteral("mode")).toString() == QStringLiteral("raw")) {
                lines << trApp("Selected segment: %1").arg(compareDetail_.value(QStringLiteral("summary")).toString());
                lines << trApp("Selected A excerpt (HTML with highlighted bytes):") << compareDetail_.value(QStringLiteral("leftHtml")).toString();
                lines << trApp("Selected B excerpt (HTML with highlighted bytes):") << compareDetail_.value(QStringLiteral("rightHtml")).toString();
            }
            add(QStringLiteral("comparison:raw"), trApp("Raw binary comparison"), lines.join(QLatin1Char('\n')), 10,
                QStringLiteral("shaA=%1;shaB=%2;selectedOffsetA=%3;selectedOffsetB=%4").arg(rawShaA_, rawShaB_, compareDetail_.value(QStringLiteral("offsetA")).toString(), compareDetail_.value(QStringLiteral("offsetB")).toString()));
        }
        if (structReady_) {
            QStringList lines;
            lines << trApp("Structural comparison: %1 vs %2").arg(structNameA_, structNameB_)
                  << trApp("SHA-256 A: %1; SHA-256 B: %2").arg(structShaA_, structShaB_)
                  << trApp("Firmware volumes compared: %1; files compared: %2; unchanged matched files: %3")
                         .arg(structResult_.firmwareVolumesCompared)
                         .arg(structResult_.filesCompared)
                         .arg(structResult_.unchangedCount)
                  << trApp("Added: %1; removed: %2; content changed: %3; metadata changed: %4; moved/relocated: %5")
                         .arg(structResult_.added)
                         .arg(structResult_.removed)
                         .arg(structResult_.contentChanged)
                         .arg(structResult_.metadataChanged)
                         .arg(structResult_.moved);
            if (!structResult_.warnings.isEmpty())
                lines << trApp("Warnings: %1").arg(structResult_.warnings.join(QStringLiteral(" | ")));
            int count = 0;
            for (const StructuralDiffEntry &e : structResult_.entries) {
                if (++count > 60) {
                    lines << trApp("... further structural differences omitted from context");
                    break;
                }
                lines << trApp("%1 | %2 | %3 | GUID %4 | A offset %5 | B offset %6 | confidence %7 | %8")
                             .arg(structuralChangeLabel(e.kind), e.nodeType, e.name, e.guid,
                                  e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset),
                                  e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset), e.confidence, e.details);
            }
            if (!compareDetail_.isEmpty() && compareDetail_.value(QStringLiteral("mode")).toString() == QStringLiteral("structural"))
                lines << trApp("Currently selected structural difference: %1").arg(compareDetail_.value(QStringLiteral("summary")).toString());
            lines << trApp("Matching note: duplicate GUIDs are paired deterministically; content-identical moves are probable, not certain, identity matches.");
            if (revisionResult_.ok && !revisionResult_.evidenceSummary.isEmpty())
                lines << trApp("Detailed revision evidence summary: %1").arg(revisionResult_.evidenceSummary);
            add(QStringLiteral("comparison:structural"), trApp("Structural firmware comparison"), lines.join(QLatin1Char('\n')), 10,
                QStringLiteral("shaA=%1;shaB=%2;entries=%3;selectedOldOffset=%4;selectedNewOffset=%5")
                    .arg(structShaA_, structShaB_)
                    .arg(structResult_.entries.size())
                    .arg(compareDetail_.value(QStringLiteral("oldOffset")).toString(), compareDetail_.value(QStringLiteral("newOffset")).toString()));
        }
    } else if (scope == QStringLiteral("findings") || scope == QStringLiteral("security")) {
        scopeTitle = trApp("Security and integrity findings");
        QStringList lines;
        lines << trApp("Review scope: evidence-based offline structural and static observations. Not a security certification; signatures are not verified.");
        int count = 0;
        for (const Finding &f : doc->findings_) {
            if (++count > 60) {
                lines << trApp("... further findings omitted from context");
                break;
            }
            QStringList findingLines;
            findingLines << trApp("[%1] severity=%2 confidence=%3 category=%4 offset=%5").arg(f.id, f.severity, f.confidence, f.category, formatOffset(f.offset))
                         << trApp("  Title: %1").arg(f.title)
                         << trApp("  Description: %1").arg(f.description)
                         << trApp("  Evidence: %1").arg(f.evidence)
                         << trApp("  Reference: %1").arg(f.specRef)
                         << trApp("  Guidance: %1").arg(f.recommendation);
            add(QStringLiteral("finding:%1").arg(f.id), trApp("Finding %1: %2").arg(f.id, f.title), findingLines.join(QLatin1Char('\n')), 10 + count,
                QStringLiteral("offset=0x%1;length=0x%2").arg(f.offset, 0, 16).arg(f.length, 0, 16));
        }
        if (count == 0)
            add(QStringLiteral("findings:none"), trApp("Security review"), trApp("No evidence-based findings were produced for this image. Absence of findings is not a security certification."), 10);
    } else if (scope == QStringLiteral("finding")) {
        if (selectedFindingIndex_ < 0 || selectedFindingIndex_ >= static_cast<int>(doc->findings_.size())) {
            error = trApp("Select a finding in Security Review first.");
            return sections;
        }
        const Finding &f = doc->findings_[static_cast<size_t>(selectedFindingIndex_)];
        scopeTitle = trApp("Selected finding");
        QStringList lines;
        lines << trApp("Finding ID: %1").arg(f.id)
              << trApp("Severity: %1; confidence: %2; category: %3").arg(f.severity, f.confidence, f.category)
              << trApp("Offset: %1; length: %2 bytes; source: %3").arg(formatOffset(f.offset)).arg(f.length).arg(f.source)
              << trApp("Title: %1").arg(f.title)
              << trApp("Description: %1").arg(f.description)
              << trApp("Evidence: %1").arg(f.evidence)
              << trApp("Specification reference: %1").arg(f.specRef)
              << trApp("Recommended investigation: %1").arg(f.recommendation);
        add(QStringLiteral("finding:%1").arg(f.id), trApp("Integrity finding %1").arg(f.id), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("offset=0x%1;length=0x%2;nodeId=%3").arg(f.offset, 0, 16).arg(f.length, 0, 16).arg(f.nodeId));
    } else if (scope == QStringLiteral("string")) {
        if (selectedStringIndex_ < 0 || selectedStringIndex_ >= doc->stringsModel_->count()) {
            error = trApp("Select an extracted string first.");
            return sections;
        }
        const QVariantMap r = doc->stringsModel_->recordAt(selectedStringIndex_);
        scopeTitle = trApp("Selected string");
        add(QStringLiteral("string:%1").arg(r.value(QStringLiteral("offset")).toString()), trApp("Extracted string"),
            trApp("Offset: %1\nEncoding (heuristic): %2\nByte length: %3\nText (untrusted data from the image): %4")
                .arg(r.value(QStringLiteral("offset")).toString(), r.value(QStringLiteral("encoding")).toString())
                .arg(r.value(QStringLiteral("length")).toInt())
                .arg(r.value(QStringLiteral("text")).toString()),
            10, QStringLiteral("offset=%1;length=%2").arg(r.value(QStringLiteral("offset")).toString()).arg(r.value(QStringLiteral("length")).toInt()));
    } else if (scope == QStringLiteral("signature")) {
        if (selectedSignatureIndex_ < 0 || selectedSignatureIndex_ >= doc->signaturesModel_->count()) {
            error = trApp("Select a signature hit first.");
            return sections;
        }
        const QVariantMap r = doc->signaturesModel_->recordAt(selectedSignatureIndex_);
        scopeTitle = trApp("Selected signature hit");
        add(QStringLiteral("signature:%1").arg(r.value(QStringLiteral("offset")).toString()), trApp("Signature candidate"),
            trApp("Offset: %1\nCandidate: %2\nCategory: %3\nConfidence: %4\nDetail: %5")
                .arg(r.value(QStringLiteral("offset")).toString(), r.value(QStringLiteral("name")).toString(), r.value(QStringLiteral("category")).toString(),
                     r.value(QStringLiteral("confidence")).toString(), r.value(QStringLiteral("detail")).toString()),
            10);
    } else if (scope == QStringLiteral("graph")) {
        if (selectedGraphGuid_.isEmpty()) {
            error = trApp("Select a node in the Dependency Graph first.");
            return sections;
        }
        scopeTitle = trApp("Dependency graph node");
        QStringList lines;
        lines << trApp("Selected GUID: %1").arg(selectedGraphGuid_);
        for (const QVariant &v : doc->dependencyGraph_.value(QStringLiteral("nodes")).toList()) {
            const QVariantMap nm = v.toMap();
            if (nm.value(QStringLiteral("id")).toString() == selectedGraphGuid_) {
                lines << trApp("Name: %1; matching files: %2; unresolved: %3; cycle membership: %4")
                             .arg(nm.value(QStringLiteral("name")).toString())
                             .arg(nm.value(QStringLiteral("fileCount")).toInt())
                             .arg(nm.value(QStringLiteral("unresolved")).toBool() ? trApp("yes") : trApp("no"))
                             .arg(nm.value(QStringLiteral("cycle")).toBool() ? trApp("yes") : trApp("no"));
                break;
            }
        }
        for (const QVariant &v : doc->dependencyGraph_.value(QStringLiteral("edges")).toList()) {
            const QVariantMap em = v.toMap();
            if (em.value(QStringLiteral("from")).toString() == selectedGraphGuid_)
                lines << trApp("Outgoing reference: %1 -> %2 (%3)").arg(selectedGraphGuid_, em.value(QStringLiteral("to")).toString(), em.value(QStringLiteral("kind")).toString());
            if (em.value(QStringLiteral("to")).toString() == selectedGraphGuid_)
                lines << trApp("Incoming reference: %1 -> %2 (%3)").arg(em.value(QStringLiteral("from")).toString(), selectedGraphGuid_, em.value(QStringLiteral("kind")).toString());
        }
        lines << trApp("Evidence: GUID references parsed statically from DXE/MM dependency expressions. No execution order is inferred from file order.");
        add(QStringLiteral("graph:%1").arg(selectedGraphGuid_), trApp("Dependency graph node"), lines.join(QLatin1Char('\n')), 10);
    } else {
        error = trApp("Unknown assistant context scope.");
    }
    return sections;
}

void AppController::askAssistant(const QString &scope)
{
    if (aiBusy_) {
        showMessage(QStringLiteral("info"), trApp("Cancel or wait for the current local AI request before preparing a new context."));
        return;
    }
    ImageDocument *doc = activeDocument();
    QString title, error;
    QList<AiContextSection> sections;
    if (doc)
        sections = buildAssistantSections(scope, title, error);
    else
        error = trApp("No firmware image is open.");
    pendingBundle_ = AiContextBundle{};
    hasPendingBundle_ = false;
    pendingCandidateSections_ = sections;
    assistantContextInfo_.clear();
    if (error.isEmpty()) {
        pendingBundle_ = buildAssistantContext(title, doc->name_, doc->sha256_, sections, aiContextBudget_);
        hasPendingBundle_ = true;
        assistantContextInfo_.insert(QStringLiteral("scopeKey"), scope);
        assistantContextInfo_.insert(QStringLiteral("scope"), title);
        assistantContextInfo_.insert(QStringLiteral("title"), title);
        assistantContextInfo_.insert(QStringLiteral("artifactLabel"), doc->name_);
        assistantContextInfo_.insert(QStringLiteral("artifactSha256"), doc->sha256_);
        assistantContextInfo_.insert(QStringLiteral("evidenceCount"), static_cast<int>(pendingBundle_.evidenceIds.size()));
        assistantContextInfo_.insert(QStringLiteral("omittedCount"), static_cast<int>(pendingBundle_.omittedIds.size()));
        assistantContextInfo_.insert(QStringLiteral("estimatedTokens"), pendingBundle_.estimatedTokens);
        assistantContextInfo_.insert(QStringLiteral("truncated"), pendingBundle_.truncated);
        assistantContextInfo_.insert(QStringLiteral("error"), QString());
        assistantContextInfo_.insert(QStringLiteral("evidenceIds"), pendingBundle_.includedIds);
        assistantDraft_ = language_ == QStringLiteral("ro")
                              ? trApp("Explica dovezile selectate. Citează fiecare afirmație tehnică cu [ev:<id>] și separă faptele confirmate de interpretări și ipoteze.")
                              : trApp("Explain the selected evidence. Cite every technical claim with [ev:<id>] and separate confirmed facts from interpretations and hypotheses.");
        emit assistantDraftChanged();
    } else {
        assistantContextInfo_.insert(QStringLiteral("scopeKey"), scope);
        assistantContextInfo_.insert(QStringLiteral("scope"), scope);
        assistantContextInfo_.insert(QStringLiteral("title"), QString());
        assistantContextInfo_.insert(QStringLiteral("evidenceCount"), 0);
        assistantContextInfo_.insert(QStringLiteral("omittedCount"), 0);
        assistantContextInfo_.insert(QStringLiteral("estimatedTokens"), 0);
        assistantContextInfo_.insert(QStringLiteral("truncated"), false);
        assistantContextInfo_.insert(QStringLiteral("error"), error);
        aiLastError_ = error;
    }
    updateAssistantStatus();
    setCurrentPage(QStringLiteral("assistant"));
    emit assistantChanged();
}

void AppController::restoreChatForActiveDocument()
{
    ImageDocument *doc = activeDocument();
    if (doc && doc->chatHistory_.isEmpty() && project_.isOpen() && doc->projectImageId > 0) {
        QString err;
        const auto saved = project_.aiMessages(doc->sha256_, &err);
        for (const ProjectAiMessage &m : saved) {
            QVariantMap rec;
            rec.insert(QStringLiteral("role"), m.role);
            rec.insert(QStringLiteral("text"), m.content);
            rec.insert(QStringLiteral("model"), m.model);
            rec.insert(QStringLiteral("status"), QStringLiteral("done"));
            rec.insert(QStringLiteral("error"), QString());
            rec.insert(QStringLiteral("evidenceValid"), QStringList());
            rec.insert(QStringLiteral("evidenceInvalid"), QStringList());
            rec.insert(QStringLiteral("durationText"), QString());
            rec.insert(QStringLiteral("time"), m.createdAt);
            doc->chatHistory_.append(rec);
        }
    }
    writeChatToModel();
    assistantEvidenceModel_->clear();
    if (doc) {
        for (auto it = doc->chatHistory_.rbegin(); it != doc->chatHistory_.rend(); ++it) {
            if (it->value(QStringLiteral("role")).toString() == QStringLiteral("assistant")) {
                QList<QVariantMap> rows;
                const QVariantMap titles = it->value(QStringLiteral("evidenceTitles")).toMap();
                for (const QVariant &id : it->value(QStringLiteral("evidenceValid")).toStringList())
                    rows.append(QVariantMap{{QStringLiteral("id"), id.toString()},
                                            {QStringLiteral("title"), titles.value(id.toString(), id.toString())},
                                            {QStringLiteral("valid"), true},
                                            {QStringLiteral("kind"), QString()},
                                            {QStringLiteral("confidence"), QString()},
                                            {QStringLiteral("preview"), trApp("Restored from saved conversation history; prepare the context again to rebuild the bounded evidence preview.")}});
                for (const QVariant &id : it->value(QStringLiteral("evidenceInvalid")).toStringList())
                    rows.append(QVariantMap{{QStringLiteral("id"), id.toString()},
                                            {QStringLiteral("title"), trApp("Citation not present in the supplied context")},
                                            {QStringLiteral("valid"), false},
                                            {QStringLiteral("kind"), QStringLiteral("invalid_citation")},
                                            {QStringLiteral("confidence"), QStringLiteral("unverified")},
                                            {QStringLiteral("preview"), QString()}});
                assistantEvidenceModel_->setRecords(rows);
                break;
            }
        }
    }
}

void AppController::writeChatToModel()
{
    QList<QVariantMap> rows;
    if (ImageDocument *doc = activeDocument())
        rows = doc->chatHistory_;
    assistantModel_->setRecords(rows);
}

void AppController::appendAssistantMessage(const QString &role, const QString &text, const QString &model, const QString &evidenceJson,
                                           const QString &invalidJson, const QString &status)
{
    Q_UNUSED(evidenceJson);
    Q_UNUSED(invalidJson);
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    QVariantMap rec;
    rec.insert(QStringLiteral("role"), role);
    rec.insert(QStringLiteral("text"), text);
    rec.insert(QStringLiteral("model"), model);
    rec.insert(QStringLiteral("status"), status);
    rec.insert(QStringLiteral("error"), QString());
    rec.insert(QStringLiteral("evidenceValid"), QStringList());
    rec.insert(QStringLiteral("evidenceInvalid"), QStringList());
    rec.insert(QStringLiteral("durationText"), QString());
    rec.insert(QStringLiteral("time"), QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")));
    doc->chatHistory_.append(rec);
    assistantModel_->appendRecord(rec);
    if (aiSaveToProject_ && project_.isOpen() && doc->projectImageId > 0) {
        QString err;
        if (!project_.addAiMessage(doc->sha256_, role, text, model, &err))
            showMessage(QStringLiteral("warning"), err);
    }
}

void AppController::sendAssistantMessage(const QString &text)
{
    if (aiBusy_) {
        showMessage(QStringLiteral("info"), trApp("A local AI request is already in progress."));
        return;
    }
    ImageDocument *doc = activeDocument();
    const QString question = text.trimmed();
    if (!doc) {
        aiLastError_ = trApp("No firmware image is open.");
        updateAssistantStatus();
        emit assistantChanged();
        return;
    }
    if (question.isEmpty()) {
        aiLastError_ = trApp("Enter a question for the local assistant.");
        updateAssistantStatus();
        emit assistantChanged();
        return;
    }
    if (!hasPendingBundle_) {
        // Build a bounded firmware-summary context on demand.
        QString title, error;
        const QList<AiContextSection> sections = buildAssistantSections(QStringLiteral("summary"), title, error);
        if (!error.isEmpty()) {
            aiLastError_ = error;
            updateAssistantStatus();
            emit assistantChanged();
            return;
        }
        pendingCandidateSections_ = sections;
        pendingBundle_ = buildAssistantContext(title, doc->name_, doc->sha256_, sections, aiContextBudget_);
        hasPendingBundle_ = true;
        assistantContextInfo_.insert(QStringLiteral("scope"), title);
        assistantContextInfo_.insert(QStringLiteral("title"), title);
        assistantContextInfo_.insert(QStringLiteral("artifactLabel"), doc->name_);
        assistantContextInfo_.insert(QStringLiteral("artifactSha256"), doc->sha256_);
        assistantContextInfo_.insert(QStringLiteral("evidenceCount"), static_cast<int>(pendingBundle_.evidenceIds.size()));
        assistantContextInfo_.insert(QStringLiteral("omittedCount"), static_cast<int>(pendingBundle_.omittedIds.size()));
        assistantContextInfo_.insert(QStringLiteral("estimatedTokens"), pendingBundle_.estimatedTokens);
        assistantContextInfo_.insert(QStringLiteral("truncated"), pendingBundle_.truncated);
        assistantContextInfo_.insert(QStringLiteral("error"), QString());
    }
    // Deterministic bounded evidence retrieval runs against the prepared candidate sections
    // using the actual question before the bundle is serialized for generation.
    if (!pendingCandidateSections_.isEmpty() && question.size() >= 2) {
        const AiRetrievalResult retrieved = retrieveEvidenceForQuestion(question, pendingCandidateSections_, 16);
        if (!retrieved.sections.isEmpty()) {
            const QString scopeKey = assistantContextInfo_.value(QStringLiteral("scopeKey")).toString();
            pendingBundle_ = buildAssistantContext(scopeKey.isEmpty() ? QStringLiteral("selected") : scopeKey,
                                                   doc->name_, doc->sha256_, retrieved.sections, aiContextBudget_);
            hasPendingBundle_ = true;
            assistantContextInfo_.insert(QStringLiteral("evidenceCount"), static_cast<int>(pendingBundle_.evidenceIds.size()));
            assistantContextInfo_.insert(QStringLiteral("omittedCount"), static_cast<int>(pendingBundle_.omittedIds.size()));
            assistantContextInfo_.insert(QStringLiteral("estimatedTokens"), pendingBundle_.estimatedTokens);
            assistantContextInfo_.insert(QStringLiteral("truncated"), pendingBundle_.truncated);
            assistantContextInfo_.insert(QStringLiteral("evidenceIds"), pendingBundle_.includedIds);
        }
    }
    AiSettings settings = currentAiSettings();
    QString error;
    if (!validateAiSettings(settings, &error) || settings.model.trimmed().isEmpty()) {
        if (settings.model.trimmed().isEmpty())
            error = trApp("Select or enter a local model before sending a request.");
        aiLastError_ = error;
        updateAssistantStatus();
        emit assistantChanged();
        return;
    }
    const bool romanian = language_ == QStringLiteral("ro");
    const QString userMessage = buildAssistantUserMessage(question, pendingBundle_, romanian);
    AiRequest request;
    request.model = settings.model;
    request.maxTokens = settings.maxTokens;
    request.temperature = settings.temperature;
    request.stream = settings.streaming;
    request.messages.append({QStringLiteral("system"), buildAssistantSystemPrompt(romanian)});
    // Include a short bounded slice of the conversation history for continuity.
    const int historyCount = std::min<int>(6, static_cast<int>(doc->chatHistory_.size()));
    for (int i = static_cast<int>(doc->chatHistory_.size()) - historyCount; i < static_cast<int>(doc->chatHistory_.size()); ++i) {
        const QVariantMap &h = doc->chatHistory_[i];
        const QString role = h.value(QStringLiteral("role")).toString();
        if ((role == QStringLiteral("user") || role == QStringLiteral("assistant")) && h.value(QStringLiteral("status")).toString() == QStringLiteral("done"))
            request.messages.append({role, h.value(QStringLiteral("text")).toString().left(8000)});
    }
    request.messages.append({QStringLiteral("user"), userMessage});

    aiLastError_.clear();
    aiLastStats_.clear();
    emit aiBusyChanged();
    emit assistantChanged();
    appendAssistantMessage(QStringLiteral("user"), question, settings.model);
    QVariantMap placeholder;
    placeholder.insert(QStringLiteral("role"), QStringLiteral("assistant"));
    placeholder.insert(QStringLiteral("text"), QString());
    placeholder.insert(QStringLiteral("model"), settings.model);
    placeholder.insert(QStringLiteral("status"), QStringLiteral("streaming"));
    placeholder.insert(QStringLiteral("error"), QString());
    placeholder.insert(QStringLiteral("evidenceValid"), QStringList());
    placeholder.insert(QStringLiteral("evidenceInvalid"), QStringList());
    placeholder.insert(QStringLiteral("durationText"), QString());
    placeholder.insert(QStringLiteral("time"), QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")));
    doc->chatHistory_.append(placeholder);
    streamingRow_ = doc->chatHistory_.size() - 1;
    assistantModel_->appendRecord(placeholder);
    aiBusy_ = true;
    saveSetting(QStringLiteral("ai/model"), settings.model);
    updateAssistantStatus();
    emit aiBusyChanged();
    emit assistantChanged();
    updateInspector();
    aiClient_->send(settings, request);
}

void AppController::cancelAiRequest()
{
    if (!aiBusy_)
        return;
    aiClient_->cancel();
}

void AppController::clearAssistantConversation()
{
    if (aiBusy_) {
        showMessage(QStringLiteral("warning"), trApp("Cancel the active local AI request before clearing the conversation."));
        return;
    }
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    doc->chatHistory_.clear();
    writeChatToModel();
    assistantEvidenceModel_->clear();
    if (aiSaveToProject_ && project_.isOpen() && doc->projectImageId > 0) {
        QString err;
        if (!project_.clearAiMessages(doc->sha256_, &err))
            showMessage(QStringLiteral("warning"), err);
    }
    aiLastError_.clear();
    aiLastStats_.clear();
    updateAssistantStatus();
    emit assistantChanged();
    updateInspector();
    showMessage(QStringLiteral("info"), trApp("Cleared the assistant conversation for the active image."));
}

void AppController::navigateToEvidence(const QString &id)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    const bool nodeEvidence = id.startsWith(QStringLiteral("node:")) || id.startsWith(QStringLiteral("module:"));
    if (nodeEvidence) {
        const QString key = id.mid(id.startsWith(QStringLiteral("node:")) ? 5 : 7);
        const int nodeId = doc->treeModel_->nodeIdForStableKey(key);
        if (nodeId >= 0) {
            doc->treeModel_->selectStableKey(key);
            setCurrentPage(QStringLiteral("explorer"));
            selectTreeNode(nodeId);
        } else {
            showMessage(QStringLiteral("warning"), trApp("Evidence node is no longer present in the current image tree."));
        }
    } else if (id == QStringLiteral("hex:selection")) {
        setCurrentPage(QStringLiteral("hex"));
    } else if (id.startsWith(QStringLiteral("acpi:"))) {
        const int row = id.mid(5).toInt();
        setCurrentPage(QStringLiteral("acpi"));
        selectAcpiRow(row);
    } else if (id.startsWith(QStringLiteral("executable:"))) {
        const int row = id.mid(11).toInt();
        setCurrentPage(QStringLiteral("executables"));
        selectExecutableRow(row);
    } else if (id.startsWith(QStringLiteral("finding:"))) {
        const QString fid = id.mid(8);
        for (int i = 0; i < static_cast<int>(doc->findings_.size()); ++i) {
            if (doc->findings_[static_cast<size_t>(i)].id == fid) {
                setCurrentPage(QStringLiteral("security"));
                selectFindingRow(i);
                break;
            }
        }
    } else if (id == QStringLiteral("findings:all")) {
        setCurrentPage(QStringLiteral("security"));
    } else if (id == QStringLiteral("disasm:range")) {
        setCurrentPage(QStringLiteral("disassembly"));
    } else if (id.startsWith(QStringLiteral("ghidra:function:"))) {
        const QString needle = id.mid(int(std::strlen("ghidra:function:")));
        for (int ai = static_cast<int>(doc->ghidraAnalyses_.size()) - 1; ai >= 0; --ai) {
            const GhidraAnalysisResult &analysis = doc->ghidraAnalyses_[static_cast<size_t>(ai)];
            for (int row = 0; row < static_cast<int>(analysis.functions.size()); ++row) {
                if (analysis.functions[static_cast<size_t>(row)].name == needle) {
                    doc->selectGhidraAnalysis(ai);
                    doc->selectGhidraFunction(row);
                    setCurrentPage(QStringLiteral("ghidra"));
                    updateInspector();
                    return;
                }
            }
        }
        setCurrentPage(QStringLiteral("ghidra"));
        showMessage(QStringLiteral("info"), trApp("The referenced Ghidra function is not present in the currently imported analyses."));
    } else if (id == QStringLiteral("comparison:raw") || id == QStringLiteral("comparison:structural")) {
        setCurrentPage(QStringLiteral("compare"));
    } else if (id.startsWith(QStringLiteral("graph:"))) {
        setCurrentPage(QStringLiteral("graph"));
        selectGraphNode(id.mid(6));
    } else if (id == QStringLiteral("image:summary") || id == QStringLiteral("summary")) {
        setCurrentPage(QStringLiteral("overview"));
    } else if (id.startsWith(QStringLiteral("string:")) || id.startsWith(QStringLiteral("signature:"))) {
        if (id.startsWith(QStringLiteral("string:"))) {
            for (int row = 0; row < doc->stringsModel_->count(); ++row) {
                if (doc->stringsModel_->recordAt(row).value(QStringLiteral("offset")).toString() == id.mid(7)) {
                    setCurrentPage(QStringLiteral("strings"));
                    selectStringRow(row);
                    return;
                }
            }
            setCurrentPage(QStringLiteral("strings"));
        } else {
            for (int row = 0; row < doc->signaturesModel_->count(); ++row) {
                if (doc->signaturesModel_->recordAt(row).value(QStringLiteral("offset")).toString() == id.mid(10)) {
                    setCurrentPage(QStringLiteral("security"));
                    selectedSignatureIndex_ = row;
                    updateInspector();
                    return;
                }
            }
            setCurrentPage(QStringLiteral("security"));
        }
    } else {
        showMessage(QStringLiteral("info"), trApp("No direct navigation target is registered for evidence '%1'.").arg(id));
    }
}

// ---------------------------------------------------------------------------
// Project workspace
// ---------------------------------------------------------------------------

void AppController::setProjectStatus(const QString &text)
{
    projectStatusText_ = text;
    emit projectStatusChanged();
    setStatusText(text);
}

void AppController::refreshProjectModels()
{
    cachedProjectImages_.clear();
    if (!project_.isOpen()) {
        projectImagesModel_->clear();
        projectBookmarksModel_->clear();
        projectNotesModel_->clear();
        projectGuidModel_->clear();
        projectSearchesModel_->clear();
        exportHistoryModel_->clear();
        knowledgeModel_->clear();
        knowledgeSummary_.clear();
        knowledgeStatus_ = trApp("No project is open. Open or create a project, then index an image to build unified searchable knowledge.");
        emit knowledgeChanged();
        projectInfo_.clear();
        projectInfo_.insert(QStringLiteral("open"), false);
        emit projectChanged();
        return;
    }
    QString err;
    cachedProjectImages_ = project_.images(&err);
    QList<QVariantMap> imageRows;
    QHash<qint64, QString> labelsById;
    QHash<QString, QString> labelsBySha;
    int idx = 0;
    for (const ProjectImage &pi : cachedProjectImages_) {
        labelsById.insert(pi.id, pi.label.isEmpty() ? QFileInfo(pi.path).fileName() : pi.label);
        labelsBySha.insert(pi.sha256, labelsById.value(pi.id));
        imageRows.append(QVariantMap{
            {QStringLiteral("index"), idx++},
            {QStringLiteral("id"), pi.id},
            {QStringLiteral("label"), labelsById.value(pi.id)},
            {QStringLiteral("path"), pi.path},
            {QStringLiteral("sha256"), pi.sha256},
            {QStringLiteral("size"), static_cast<double>(pi.size)},
            {QStringLiteral("status"), pi.status},
            {QStringLiteral("shortSha"), pi.sha256.left(16)},
            {QStringLiteral("linked"), false},
        });
    }
    projectImagesModel_->setRecords(imageRows);
    QList<QVariantMap> bookmarkRows, noteRows;
    idx = 0;
    for (const ProjectImage &pi : cachedProjectImages_) {
        const auto bookmarks = project_.bookmarks(pi.id, &err);
        for (const ProjectBookmark &b : bookmarks)
            bookmarkRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), b.id}, {QStringLiteral("imageSha"), pi.sha256}, {QStringLiteral("imageLabel"), labelsById.value(pi.id)}, {QStringLiteral("nodeKey"), b.nodeKey}, {QStringLiteral("label"), b.label}});
        const auto notes = project_.notes(pi.id, &err);
        for (const ProjectNote &n : notes)
            noteRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), n.id}, {QStringLiteral("imageSha"), pi.sha256}, {QStringLiteral("imageLabel"), labelsById.value(pi.id)}, {QStringLiteral("nodeKey"), n.nodeKey}, {QStringLiteral("text"), n.text}});
    }
    projectBookmarksModel_->setRecords(bookmarkRows);
    projectNotesModel_->setRecords(noteRows);
    QList<QVariantMap> guidRows;
    idx = 0;
    for (const ProjectGuidLabel &g : project_.guidLabels(&err))
        guidRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), g.id}, {QStringLiteral("guid"), g.guid}, {QStringLiteral("label"), g.label}, {QStringLiteral("source"), g.source}});
    projectGuidModel_->setRecords(guidRows);
    QList<QVariantMap> searchRows;
    idx = 0;
    for (const ProjectSavedSearch &s : project_.savedSearches(&err))
        searchRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), s.id}, {QStringLiteral("name"), s.name}, {QStringLiteral("query"), s.query}, {QStringLiteral("mode"), s.mode}});
    projectSearchesModel_->setRecords(searchRows);
    QList<QVariantMap> exportRows;
    idx = 0;
    for (const ProjectExportRecord &e : project_.exportHistory(&err))
        exportRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), e.id}, {QStringLiteral("imageSha"), e.imageSha}, {QStringLiteral("format"), e.format}, {QStringLiteral("path"), e.path}, {QStringLiteral("exportedAt"), e.exportedAt}});
    exportHistoryModel_->setRecords(exportRows);
    refreshProjectInfo();
    knowledgeOffset_ = 0;
    refreshKnowledgeSearch();
    emit projectChanged();
}

void AppController::refreshProjectInfo()
{
    projectInfo_.clear();
    projectInfo_.insert(QStringLiteral("open"), project_.isOpen());
    projectInfo_.insert(QStringLiteral("path"), project_.path());
    projectInfo_.insert(QStringLiteral("imageCount"), projectImagesModel_->count());
    projectInfo_.insert(QStringLiteral("bookmarkCount"), projectBookmarksModel_->count());
    projectInfo_.insert(QStringLiteral("noteCount"), projectNotesModel_->count());
    projectInfo_.insert(QStringLiteral("guidLabelCount"), projectGuidModel_->count());
    projectInfo_.insert(QStringLiteral("savedSearchCount"), projectSearchesModel_->count());
    projectInfo_.insert(QStringLiteral("schemaVersion"), project_.isOpen() ? project_.schemaVersion() : 0);
    projectInfo_.insert(QStringLiteral("status"), projectStatusText_);
}

void AppController::refreshKnowledgeSearch()
{
    knowledgeStatus_.clear();
    knowledgeTotal_ = 0;
    knowledgeSummary_.clear();
    if (!knowledgeModel_)
        return;
    if (!project_.isOpen()) {
        knowledgeModel_->clear();
        knowledgeSummary_.insert(QStringLiteral("total"), 0);
        knowledgeSummary_.insert(QStringLiteral("counts"), QVariantMap{});
        knowledgeSummary_.insert(QStringLiteral("offset"), 0);
        knowledgeSummary_.insert(QStringLiteral("hasMore"), false);
        knowledgeStatus_ = trApp("No project is open. Open or create a project, then index an image to build unified searchable knowledge.");
        emit knowledgeChanged();
        return;
    }
    if (!projectSupportsKnowledge(project_)) {
        knowledgeModel_->clear();
        knowledgeStatus_ = trApp("The open project schema does not support the knowledge layer.");
        emit knowledgeChanged();
        return;
    }
    ProjectKnowledgeQuery q;
    q.text = knowledgeQuery_.trimmed();
    q.kind = knowledgeKind_.trimmed();
    q.limit = 100;
    q.offset = knowledgeOffset_;
    QString err;
    const ProjectKnowledgePage page = project_.searchKnowledge(q, &err);
    if (!err.isEmpty()) {
        knowledgeModel_->clear();
        knowledgeStatus_ = trApp("Knowledge search failed: %1").arg(err);
        knowledgeSummary_.insert(QStringLiteral("total"), 0);
        emit knowledgeChanged();
        return;
    }
    if (page.total > 0 && page.offset >= page.total && page.offset > 0) {
        knowledgeOffset_ = static_cast<int>(((page.total - 1) / page.limit) * page.limit);
        refreshKnowledgeSearch();
        return;
    }
    knowledgeTotal_ = static_cast<int>(page.total);
    QList<QVariantMap> rows;
    int idx = 0;
    for (const ProjectKnowledgeEntity &e : page.items) {
        const QJsonObject payload = QJsonDocument::fromJson(e.payloadJson.toUtf8()).object();
        const QString navTarget = payload.value(QStringLiteral("navTarget")).toString();
        QString preview = e.searchText;
        if (preview.isEmpty())
            preview = e.name;
        preview.replace(QLatin1Char('\n'), QLatin1Char(' '));
        rows.append(QVariantMap{
            {QStringLiteral("index"), idx++},
            {QStringLiteral("id"), e.id},
            {QStringLiteral("imageSha"), e.imageSha},
            {QStringLiteral("shortSha"), e.imageSha.left(16)},
            {QStringLiteral("kind"), e.kind},
            {QStringLiteral("name"), e.name},
            {QStringLiteral("stableKey"), e.stableKey},
            {QStringLiteral("navTarget"), navTarget},
            {QStringLiteral("preview"), preview.left(320)},
            {QStringLiteral("createdAt"), e.createdAt},
        });
    }
    knowledgeModel_->setRecords(rows);
    const QHash<QString, qint64> counts = project_.knowledgeCounts(QString(), &err);
    QVariantMap countMap;
    for (auto it = counts.constBegin(); it != counts.constEnd(); ++it)
        countMap.insert(it.key(), static_cast<double>(it.value()));
    knowledgeSummary_.insert(QStringLiteral("total"), static_cast<double>(page.total));
    knowledgeSummary_.insert(QStringLiteral("pageCount"), page.items.size());
    knowledgeSummary_.insert(QStringLiteral("offset"), page.offset);
    knowledgeSummary_.insert(QStringLiteral("hasMore"), page.hasMore);
    knowledgeSummary_.insert(QStringLiteral("counts"), countMap);
    knowledgeSummary_.insert(QStringLiteral("kind"), knowledgeKind_);
    knowledgeSummary_.insert(QStringLiteral("query"), knowledgeQuery_);
    knowledgeSummary_.insert(QStringLiteral("schemaVersion"), project_.schemaVersion());
    if (page.items.isEmpty())
        knowledgeStatus_ = knowledgeQuery_.trimmed().isEmpty() && (knowledgeKind_.isEmpty() || knowledgeKind_ == QStringLiteral("all"))
                               ? trApp("No knowledge entities indexed yet. Use “Index active image” to build the searchable knowledge layer.")
                               : trApp("No knowledge entities match the current filters.");
    else
        knowledgeStatus_ = trApp("Showing %1-%2 of %3 knowledge entities%4")
                               .arg(page.offset + 1)
                               .arg(page.offset + page.items.size())
                               .arg(page.total)
                               .arg(page.hasMore ? trApp(" (more pages available)") : QString());
    emit knowledgeChanged();
}

void AppController::setKnowledgeQuery(const QString &text)
{
    const QString bounded = text.left(256);
    if (knowledgeQuery_ == bounded)
        return;
    knowledgeQuery_ = bounded;
    emit knowledgeChanged();
}

void AppController::setKnowledgeKind(const QString &kind)
{
    const QString bounded = kind.trimmed().left(64);
    if (knowledgeKind_ == bounded)
        return;
    knowledgeKind_ = bounded;
    emit knowledgeChanged();
}

void AppController::searchKnowledge()
{
    const QString q = knowledgeQuery_.trimmed();
    if (!q.isEmpty()) {
        for (int i = 0; i < knowledgeHistory_.size(); ++i) {
            if (knowledgeHistory_[i].toString().compare(q, Qt::CaseInsensitive) == 0) {
                knowledgeHistory_.removeAt(i);
                break;
            }
        }
        knowledgeHistory_.prepend(q.left(256));
        while (knowledgeHistory_.size() > 12)
            knowledgeHistory_.removeLast();
    }
    knowledgeOffset_ = 0;
    refreshKnowledgeSearch();
}

bool AppController::saveKnowledgeSearch(const QString &name)
{
    if (!project_.isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before saving knowledge searches."));
        return false;
    }
    const QString query = knowledgeQuery_.trimmed();
    if (query.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Enter a knowledge search query before saving it."));
        return false;
    }
    const QString label = name.trimmed().isEmpty() ? trApp("Knowledge: %1").arg(query.left(40)) : name.trimmed().left(80);
    QString err;
    if (!project_.addSavedSearch(label, query, QStringLiteral("knowledge"), &err)) {
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    refreshProjectModels();
    recordTimeline(QStringLiteral("search"), trApp("Saved knowledge search %1").arg(label), query);
    showMessage(QStringLiteral("info"), trApp("Saved knowledge search query to the project."));
    return true;
}

void AppController::applySavedSearch(int row)
{
    if (!projectSearchesModel_ || row < 0 || row >= projectSearchesModel_->count())
        return;
    const QVariantMap rec = projectSearchesModel_->recordAt(row);
    const QString query = rec.value(QStringLiteral("query")).toString();
    const QString mode = rec.value(QStringLiteral("mode")).toString();
    if (mode == QStringLiteral("knowledge") || mode == QStringLiteral("text") || mode == QStringLiteral("all")) {
        knowledgeQuery_ = query.left(256);
        knowledgeOffset_ = 0;
        setCurrentPage(QStringLiteral("knowledge"));
        searchKnowledge();
        return;
    }
    if (!activeDocument()) {
        showMessage(QStringLiteral("info"), trApp("Open an image before applying a byte-search query."));
        return;
    }
    setCurrentPage(QStringLiteral("hex"));
    searchHex(query, mode.isEmpty() ? QStringLiteral("text") : mode);
}

void AppController::removeSavedSearch(int row)
{
    if (!project_.isOpen() || !projectSearchesModel_ || row < 0 || row >= projectSearchesModel_->count())
        return;
    const QVariantMap rec = projectSearchesModel_->recordAt(row);
    const qint64 id = rec.value(QStringLiteral("id")).toLongLong();
    QString err;
    if (!project_.removeSavedSearch(id, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
    showMessage(QStringLiteral("info"), trApp("Removed saved search from the project."));
}

void AppController::knowledgeNextPage()
{
    if (knowledgeOffset_ + 100 < knowledgeTotal_) {
        knowledgeOffset_ += 100;
        refreshKnowledgeSearch();
    }
}

void AppController::knowledgePrevPage()
{
    if (knowledgeOffset_ > 0) {
        knowledgeOffset_ = std::max(0, knowledgeOffset_ - 100);
        refreshKnowledgeSearch();
    }
}

void AppController::knowledgeClearFilters()
{
    knowledgeQuery_.clear();
    knowledgeKind_.clear();
    knowledgeOffset_ = 0;
    refreshKnowledgeSearch();
}

ImageDocument *AppController::documentForSha(const QString &sha) const
{
    for (ImageDocument *doc : documents_) {
        if (doc && !doc->closed && doc->sha256_.compare(sha, Qt::CaseInsensitive) == 0)
            return doc;
    }
    return nullptr;
}

bool AppController::indexDocumentKnowledge(ImageDocument *doc, bool announce)
{
    if (!doc || doc->closed || !doc->image_) {
        if (announce)
            showMessage(QStringLiteral("warning"), trApp("Open a firmware image before indexing knowledge."));
        return false;
    }
    if (!project_.isOpen() || doc->projectImageId <= 0) {
        if (announce)
            showMessage(QStringLiteral("warning"), trApp("Add the active image to an open project before indexing knowledge."));
        return false;
    }
    if (!projectSupportsKnowledge(project_)) {
        if (announce)
            showMessage(QStringLiteral("warning"), trApp("The open project schema does not support knowledge indexing."));
        return false;
    }
    KnowledgeBuildInput input;
    input.imageSha = doc->sha256_;
    input.imageLabel = doc->name();
    input.image = doc->image_.get();
    std::vector<ExecutableInfo> executables;
    executables.reserve(doc->execRecords_.size());
    for (const ExecutableRecord &rec : doc->execRecords_)
        executables.push_back(rec.info);
    if (!executables.empty())
        input.executables = &executables;
    if (doc->findingsReady)
        input.findings = &doc->findings_;
    if (doc->stringsReady)
        input.strings = &doc->strings_;
    const bool includeGhidra = !doc->ghidraAnalyses_.empty();
    if (includeGhidra)
        input.ghidraAnalyses = &doc->ghidraAnalyses_;
    const KnowledgeBuildResult built = buildKnowledgeEntities(input, 6000);
    if (!built.ok) {
        if (announce)
            showMessage(QStringLiteral("error"), trApp("Knowledge indexing failed: %1").arg(built.error));
        return false;
    }
    QString err;
    if (!storeKnowledgeEntities(project_, built.entities, &err)) {
        if (announce)
            showMessage(QStringLiteral("error"), trApp("Could not store knowledge index: %1").arg(err));
        return false;
    }
    QJsonObject details;
    details.insert(QStringLiteral("entities"), built.entities.size());
    details.insert(QStringLiteral("nodeEntities"), built.nodeEntities);
    details.insert(QStringLiteral("stringEntities"), built.stringEntities);
    details.insert(QStringLiteral("findingEntities"), built.findingEntities);
    details.insert(QStringLiteral("analysisEntities"), built.analysisEntities);
    details.insert(QStringLiteral("truncated"), built.truncated);
    details.insert(QStringLiteral("ghidraIncluded"), includeGhidra);
    project_.addAnalysisHistory(doc->sha256_, QStringLiteral("knowledge-index"), QStringLiteral("done"),
                                QString::fromUtf8(QJsonDocument(details).toJson(QJsonDocument::Compact)),
                                trApp("Bounded metadata index; no binary payload stored"), &err);
    knowledgeOffset_ = 0;
    refreshKnowledgeSearch();
    if (announce) {
        showMessage(QStringLiteral("info"), trApp("Indexed %1 knowledge entities for %2%3.")
                                                .arg(built.entities.size())
                                                .arg(doc->name(), built.truncated ? trApp(" (bounded; some entries omitted)") : QString()));
    }
    return true;
}

void AppController::indexActiveImageKnowledge()
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open a firmware image first."));
        return;
    }
    indexDocumentKnowledge(doc, true);
}

void AppController::navigateKnowledgeRow(int row)
{
    if (!knowledgeModel_ || row < 0 || row >= knowledgeModel_->count()) {
        showMessage(QStringLiteral("info"), trApp("Select a knowledge entity first."));
        return;
    }
    const QVariantMap rec = knowledgeModel_->recordAt(row);
    const QString sha = rec.value(QStringLiteral("imageSha")).toString();
    const QString target = rec.value(QStringLiteral("navTarget")).toString();
    ImageDocument *doc = documentForSha(sha);
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("The image for this knowledge entity is not currently open. Open or relink it in the project first."));
        return;
    }
    const int docIndex = static_cast<int>(std::find(documents_.begin(), documents_.end(), doc) - documents_.begin());
    if (activeIndex_ != docIndex) {
        if (aiBusy_) {
            showMessage(QStringLiteral("warning"), trApp("Cancel or wait for the active local AI request before switching images."));
            return;
        }
        activateDocument(docIndex, true);
        doc = documentAt(docIndex);
        if (!doc)
            return;
    }
    if (target == QStringLiteral("image:summary") || target.isEmpty()) {
        setCurrentPage(QStringLiteral("overview"));
        updateInspector();
        return;
    }
    if (target.startsWith(QStringLiteral("node:")) || target.startsWith(QStringLiteral("finding:")) ||
        target.startsWith(QStringLiteral("offset:")) || target.startsWith(QStringLiteral("comparison:")) ||
        target.startsWith(QStringLiteral("graph:")) || target.startsWith(QStringLiteral("hex:"))) {
        if (target.startsWith(QStringLiteral("offset:"))) {
            const QStringList parts = target.split(QLatin1Char(':'));
            bool okOff = false, okLen = false;
            const qint64 offset = parts.size() > 1 ? parts[1].toLongLong(&okOff) : 0;
            const int length = parts.size() > 2 ? parts[2].toInt(&okLen) : 64;
            if (okOff)
                goToHexOffset(offset, okLen ? length : 64);
            return;
        }
        navigateToEvidence(target);
        return;
    }
    if (target.startsWith(QStringLiteral("executable:"))) {
        const int index = target.mid(11).toInt();
        if (index >= 0 && index < static_cast<int>(doc->execRecords_.size())) {
            setCurrentPage(QStringLiteral("executables"));
            selectExecutableRow(index);
        }
        return;
    }
    if (target.startsWith(QStringLiteral("ghidra:function:")) || target.startsWith(QStringLiteral("ghidra:symbol:"))) {
        const bool function = target.startsWith(QStringLiteral("ghidra:function:"));
        const QString needle = target.mid(function ? int(std::strlen("ghidra:function:")) : int(std::strlen("ghidra:symbol:")));
        for (int ai = static_cast<int>(doc->ghidraAnalyses_.size()) - 1; ai >= 0; --ai) {
            const GhidraAnalysisResult &analysis = doc->ghidraAnalyses_[static_cast<size_t>(ai)];
            if (function) {
                for (int rowIndex = 0; rowIndex < static_cast<int>(analysis.functions.size()); ++rowIndex) {
                    if (analysis.functions[static_cast<size_t>(rowIndex)].name == needle) {
                        doc->selectGhidraAnalysis(ai);
                        doc->selectGhidraFunction(rowIndex);
                        setCurrentPage(QStringLiteral("ghidra"));
                        updateInspector();
                        return;
                    }
                }
            } else {
                for (int rowIndex = 0; rowIndex < static_cast<int>(analysis.symbols.size()); ++rowIndex) {
                    if (analysis.symbols[static_cast<size_t>(rowIndex)].name == needle) {
                        doc->selectGhidraAnalysis(ai);
                        doc->selectGhidraSymbol(rowIndex);
                        setCurrentPage(QStringLiteral("ghidra"));
                        updateInspector();
                        return;
                    }
                }
            }
        }
        showMessage(QStringLiteral("info"), trApp("The referenced Ghidra item is not available in the currently imported analyses. Re-run or re-import the analysis."));
        return;
    }
    showMessage(QStringLiteral("info"), trApp("No navigation target is available for this knowledge entity."));
}

void AppController::refreshDocMarks(ImageDocument *doc)
{
    if (!doc)
        return;
    QSet<QString> bookmarked, noted;
    if (project_.isOpen() && doc->projectImageId > 0) {
        QString err;
        for (const ProjectBookmark &b : project_.bookmarks(doc->projectImageId, &err))
            bookmarked.insert(b.nodeKey);
        for (const ProjectNote &n : project_.notes(doc->projectImageId, &err))
            noted.insert(n.nodeKey);
    }
    doc->treeModel_->setMarks(bookmarked, noted);
}

void AppController::newProjectDialog()
{
    const QString path = chooseSaveFile(trApp("Create FirmwareScope project"), QDir::home().filePath(QStringLiteral("analysis.fsproj")), trApp("FirmwareScope projects (*.fsproj)"));
    if (path.isEmpty())
        return;
    createProjectAtPath(path);
}

bool AppController::createProjectAtPath(const QString &path)
{
    if (project_.isOpen())
        closeProject();
    QString err;
    if (!project_.createNew(path, &err)) {
        setProjectStatus(trApp("Could not create project: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        refreshProjectModels();
        return false;
    }
    for (ImageDocument *doc : documents_) {
        doc->projectImageId = 0;
        for (const ProjectImage &pi : project_.images()) {
            if (pi.sha256.compare(doc->sha256_, Qt::CaseInsensitive) == 0) {
                doc->projectImageId = pi.id;
                break;
            }
        }
        refreshDocMarks(doc);
    }
    setProjectStatus(trApp("Created project %1 (schema version %2).").arg(path).arg(project_.schemaVersion()));
    refreshProjectModels();
    recordTimeline(QStringLiteral("project"), trApp("Created project %1").arg(QFileInfo(path).fileName()), path);
    updateInspector();
    return true;
}

void AppController::openProjectDialog()
{
    const QString path = chooseOpenFile(trApp("Open FirmwareScope project"), QDir::homePath(), trApp("FirmwareScope projects (*.fsproj);;SQLite databases (*.sqlite *.db);;All files (*)"));
    if (path.isEmpty())
        return;
    openProjectAtPath(path);
}

bool AppController::openProjectAtPath(const QString &path)
{
    if (project_.isOpen())
        closeProject();
    QString err;
    if (!project_.open(path, &err)) {
        setProjectStatus(trApp("Could not open project: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        refreshProjectModels();
        return false;
    }
    refreshProjectModels();
    for (ImageDocument *doc : documents_) {
        doc->projectImageId = 0;
        for (const ProjectImage &pi : cachedProjectImages_) {
            if (pi.sha256.compare(doc->sha256_, Qt::CaseInsensitive) == 0) {
                doc->projectImageId = pi.id;
                break;
            }
        }
        refreshDocMarks(doc);
    }
    restoreChatForActiveDocument();
    setProjectStatus(trApp("Opened project %1 (%2 image(s), schema version %3).").arg(path).arg(cachedProjectImages_.size()).arg(project_.schemaVersion()));
    recordTimeline(QStringLiteral("project"), trApp("Opened project %1").arg(QFileInfo(path).fileName()),
                   trApp("%1 image(s) · schema v%2").arg(cachedProjectImages_.size()).arg(project_.schemaVersion()));
    updateInspector();
    return true;
}

void AppController::closeProject()
{
    if (!project_.isOpen()) {
        setProjectStatus(trApp("No project is open."));
        return;
    }
    project_.close();
    for (ImageDocument *doc : documents_) {
        doc->projectImageId = 0;
        doc->chatHistory_.clear();
        refreshDocMarks(doc);
    }
    restoreChatForActiveDocument();
    setProjectStatus(trApp("Closed project. Project-loaded AI conversation history was cleared from the workspace."));
    refreshProjectModels();
    updateInspector();
}

void AppController::addActiveImageToProject()
{
    ImageDocument *doc = activeDocument();
    if (!project_.isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Create or open a project before adding an image."));
        return;
    }
    if (!doc)
        return;
    if (doc->projectImageId > 0) {
        setProjectStatus(trApp("The active image is already part of this project."));
        return;
    }
    QString err;
    qint64 id = 0;
    const QFileInfo fi(doc->path_);
    if (!project_.addImage(doc->path_, doc->sha256_, static_cast<qint64>(doc->image_->imageSize), fi.lastModified().toMSecsSinceEpoch(), doc->name_, &err, &id)) {
        setProjectStatus(trApp("Could not add image: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return;
    }
    doc->projectImageId = id;
    const QSet<QString> marks = doc->treeModel_->bookmarkedKeys();
    for (const QString &key : marks) {
        QString bErr;
        project_.addBookmark(id, key, QString(), &bErr);
    }
    refreshProjectModels();
    refreshDocMarks(doc);
    indexDocumentKnowledge(doc, false);
    setProjectStatus(trApp("Added %1 to project. The original file is referenced by path and SHA-256; it is not copied into the database.").arg(doc->name_));
    updateInspector();
}

void AppController::verifyProjectImage(int row)
{
    if (!project_.isOpen() || row < 0 || row >= cachedProjectImages_.size())
        return;
    const qint64 id = cachedProjectImages_[row].id;
    QString err;
    const QString status = project_.verifyImage(id, &err);
    refreshProjectModels();
    if (!err.isEmpty())
        setProjectStatus(trApp("Image verification error: %1").arg(err));
    else
        setProjectStatus(trApp("Image verification result: %1. SHA-256 is re-hashed from the referenced file; 'modified' means the bytes changed.").arg(status));
}

void AppController::relinkProjectImage(int row)
{
    if (!project_.isOpen() || row < 0 || row >= cachedProjectImages_.size())
        return;
    const qint64 id = cachedProjectImages_[row].id;
    const QString path = chooseOpenFile(trApp("Relink missing or moved source image"), QDir::homePath(), trApp("Firmware and binary images (*.bin *.rom *.cap *.fd *.img *.efi *.exe *.dll *.elf);;All files (*)"));
    if (path.isEmpty())
        return;
    QString err;
    if (!project_.relinkImage(id, path, &err)) {
        setProjectStatus(trApp("Relink failed: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
    for (ImageDocument *doc : documents_) {
        if (doc->projectImageId == id) {
            refreshDocMarks(doc);
            restoreChatForActiveDocument();
        }
    }
    setProjectStatus(trApp("Relinked image after verifying that its SHA-256 matches the project record."));
    updateInspector();
}

void AppController::removeProjectImage(int row)
{
    if (!project_.isOpen() || row < 0 || row >= cachedProjectImages_.size())
        return;
    const ProjectImage pi = cachedProjectImages_[row];
    QString err;
    if (!project_.removeImage(pi.id, &err)) {
        setProjectStatus(trApp("Could not remove image from project: %1").arg(err));
        return;
    }
    for (ImageDocument *doc : documents_) {
        if (doc->projectImageId == pi.id) {
            doc->projectImageId = 0;
            refreshDocMarks(doc);
        }
    }
    refreshProjectModels();
    setProjectStatus(trApp("Removed %1 from the project database. The firmware file on disk was not modified or deleted.").arg(pi.label.isEmpty() ? pi.path : pi.label));
    updateInspector();
}

void AppController::addGuidLabelFromUi(const QString &guid, const QString &label)
{
    if (!project_.isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open or create a project before adding user-defined GUID labels."));
        return;
    }
    QString err;
    if (!project_.addGuidLabel(guid, label, QStringLiteral("User-defined"), &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
    showMessage(QStringLiteral("info"), trApp("Stored user-defined GUID label in the project. User labels are kept separate from standardized identifiers."));
}

void AppController::removeGuidLabelRow(int row)
{
    if (!project_.isOpen() || row < 0 || row >= projectGuidModel_->count())
        return;
    const qint64 id = projectGuidModel_->recordAt(row).value(QStringLiteral("id")).toLongLong();
    QString err;
    if (!project_.removeGuidLabel(id, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
}

// ---------------------------------------------------------------------------
// Reports, manifests and graph export
// ---------------------------------------------------------------------------

void AppController::exportReportDialog(const QString &format)
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before exporting a report."));
        return;
    }
    ReportFormat fmt = ReportFormat::Html;
    if (!parseReportFormat(format, fmt)) {
        showMessage(QStringLiteral("warning"), trApp("Unsupported report format '%1'. Use json, csv, html, pdf or txt.").arg(format));
        return;
    }
    const QString ext = reportFormatKey(fmt);
    QString filter;
    switch (fmt) {
    case ReportFormat::Json: filter = trApp("JSON reports (*.json)"); break;
    case ReportFormat::Csv: filter = trApp("CSV reports (*.csv)"); break;
    case ReportFormat::Html: filter = trApp("HTML reports (*.html)"); break;
    case ReportFormat::Pdf: filter = trApp("PDF reports (*.pdf)"); break;
    case ReportFormat::Text: filter = trApp("Text reports (*.txt)"); break;
    }
    const QString suggested = QFileInfo(doc->name_).completeBaseName() + QStringLiteral("_report.") + ext;
    const QString path = chooseSaveFile(trApp("Export analysis report"), QDir::home().filePath(suggested), filter);
    if (path.isEmpty())
        return;
    exportReportToPath(format, path);
}

void AppController::previewReport(const QString &format)
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before previewing a report."));
        return;
    }
    ReportFormat fmt = ReportFormat::Html;
    if (!parseReportFormat(format, fmt)) {
        showMessage(QStringLiteral("warning"), trApp("Unsupported report format '%1'. Use json, csv, html, pdf or txt.").arg(format));
        return;
    }
    auto source = doc->fileSource_;
    const QString imagePath = doc->path_;
    const QString sha = doc->sha256_;
    const QString name = doc->name_;
    const QString formatKey = reportFormatKey(fmt);
    reportPreviewState_ = QStringLiteral("running");
    reportPreview_.clear();
    reportPreview_.insert(QStringLiteral("format"), formatKey);
    emit reportPreviewChanged();
    cancelJobsByTag(QStringLiteral("reportpreview"));
    auto preview = std::make_shared<QVariantMap>();
    startJob(trApp("Preview %1 report").arg(formatKey), QStringLiteral("reportpreview"), [source, imagePath, sha, name, fmt, preview](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(15, trApp("Recomputing deterministic report content from the read-only snapshot..."));
                 token.throwIfCancelled();
                 QString err;
                 const QVariantMap rendered = makeReportResult(source, imagePath, sha, name, fmt, &err);
                 token.throwIfCancelled();
                 if (!err.isEmpty())
                     throw std::runtime_error(err.toStdString());
                 const QByteArray bytes = rendered.value(QStringLiteral("bytes")).toByteArray();
                 preview->insert(QStringLiteral("format"), reportFormatKey(fmt));
                 preview->insert(QStringLiteral("byteCount"), static_cast<double>(bytes.size()));
                 preview->insert(QStringLiteral("truncated"), bytes.size() > 12000);
                 if (fmt == ReportFormat::Pdf)
                     preview->insert(QStringLiteral("text"), trApp("PDF is a binary document format (%1 bytes). Export the PDF to inspect its rendered layout.").arg(bytes.size()));
                 else
                     preview->insert(QStringLiteral("text"), QString::fromUtf8(bytes.left(12000)));
                 report(100, trApp("Report preview ready")); }, [this, preview]() {
                 reportPreview_ = *preview;
                 reportPreviewState_ = QStringLiteral("done");
                 emit reportPreviewChanged(); }, [this](const QString &error) {
                 reportPreviewState_ = QStringLiteral("failed");
                 reportPreview_.insert(QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? trApp("Preview cancelled.") : error);
                 emit reportPreviewChanged(); });
}

void AppController::exportReportToPath(const QString &format, const QString &path)
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before exporting a report."));
        return;
    }
    ReportFormat fmt = ReportFormat::Html;
    if (!parseReportFormat(format, fmt)) {
        showMessage(QStringLiteral("warning"), trApp("Unsupported report format."));
        return;
    }
    auto source = doc->fileSource_;
    const QString imagePath = doc->path_;
    const QString sha = doc->sha256_;
    const QString name = doc->name_;
    const QString formatKey = reportFormatKey(fmt);
    setStatusText(trApp("Generating %1 report...").arg(formatKey));
    startJob(trApp("Export %1 report: %2").arg(formatKey, name), QStringLiteral("export"), [source, imagePath, sha, name, fmt, path](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Recomputing analysis from the read-only source..."));
                 token.throwIfCancelled();
                 QString err;
                 const QVariantMap rendered = makeReportResult(source, imagePath, sha, name, fmt, &err);
                 token.throwIfCancelled();
                 if (!err.isEmpty())
                     throw std::runtime_error(err.toStdString());
                 report(80, trApp("Writing report file..."));
                 if (!writeReportFile(path, rendered.value(QStringLiteral("bytes")).toByteArray(), true, &err))
                     throw std::runtime_error(err.toStdString());
                 report(100, trApp("Report exported")); }, [this, sha, formatKey, path]() {
                 if (project_.isOpen()) {
                     QString dbErr;
                     project_.addExportRecord(sha, formatKey, path, &dbErr);
                     refreshProjectModels();
                 }
                 recordTimeline(QStringLiteral("export"), trApp("Exported %1 report").arg(formatKey), path);
                 showMessage(QStringLiteral("info"), trApp("Exported %1 report to %2").arg(formatKey, path)); }, [this](const QString &error) { showMessage(QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? trApp("Report export cancelled.") : trApp("Report export failed: %1").arg(error)); });
}

void AppController::exportManifestDialog()
{
    if (!project_.isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before exporting a project manifest."));
        return;
    }
    const QString path = chooseSaveFile(trApp("Export project manifest (metadata only)"), QDir::home().filePath(QStringLiteral("project-manifest.json")), trApp("JSON manifests (*.json)"));
    if (path.isEmpty())
        return;
    QString err;
    if (!project_.exportManifest(path, &err)) {
        showMessage(QStringLiteral("error"), trApp("Manifest export failed: %1").arg(err));
        return;
    }
    QString dbErr;
    if (!project_.addExportRecord(QStringLiteral(""), QStringLiteral("manifest"), path, &dbErr))
        showMessage(QStringLiteral("warning"), trApp("Manifest exported, but export history could not be recorded: %1").arg(dbErr));
    refreshProjectModels();
    showMessage(QStringLiteral("info"), trApp("Exported project manifest (no firmware bytes, no AI conversation history) to %1").arg(path));
}

void AppController::importManifestDialog()
{
    const QString manifest = chooseOpenFile(trApp("Select project manifest to import"), QDir::homePath(), trApp("JSON manifests (*.json)"));
    if (manifest.isEmpty())
        return;
    const QString target = chooseSaveFile(trApp("Create new project from manifest"), QDir::home().filePath(QStringLiteral("imported.fsproj")), trApp("FirmwareScope projects (*.fsproj)"));
    if (target.isEmpty())
        return;
    if (project_.isOpen())
        closeProject();
    QString err;
    if (!project_.importManifest(manifest, target, &err)) {
        setProjectStatus(trApp("Manifest import failed: %1").arg(err));
        showMessage(QStringLiteral("error"), trApp("Manifest import failed: %1").arg(err));
        refreshProjectModels();
        return;
    }
    refreshProjectModels();
    for (ImageDocument *doc : documents_) {
        doc->projectImageId = 0;
        for (const ProjectImage &pi : cachedProjectImages_) {
            if (pi.sha256.compare(doc->sha256_, Qt::CaseInsensitive) == 0) {
                doc->projectImageId = pi.id;
                break;
            }
        }
        refreshDocMarks(doc);
    }
    setProjectStatus(trApp("Imported manifest into new project %1. Source firmware files must be relinked if their paths are not valid on this machine.").arg(target));
    updateInspector();
}

void AppController::backupProjectDialog()
{
    if (!project_.isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before creating a database backup."));
        return;
    }
    const QString path = chooseSaveFile(trApp("Back up project database"), QDir::home().filePath(QStringLiteral("firmwarescope-backup.sqlite")),
                                        trApp("SQLite backup files (*.sqlite *.db);;All files (*)"));
    if (path.isEmpty())
        return;
    QString err;
    if (!project_.backupProject(path, &err)) {
        setProjectStatus(trApp("Project backup failed: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return;
    }
    setProjectStatus(trApp("Created consistent project database backup at %1 (includes annotations, knowledge, caches, profiles and history; never firmware bytes).").arg(path));
    showMessage(QStringLiteral("info"), trApp("Project backup written to %1.").arg(path));
}

void AppController::restoreBackupDialog()
{
    const QString backup = chooseOpenFile(trApp("Select project database backup"), QDir::homePath(), trApp("SQLite backup files (*.sqlite *.db);;All files (*)"));
    if (backup.isEmpty())
        return;
    const QString target = chooseSaveFile(trApp("Restore backup as new project"), QDir::home().filePath(QStringLiteral("restored.fsproj")),
                                          trApp("FirmwareScope projects (*.fsproj)"));
    if (target.isEmpty())
        return;
    if (project_.isOpen())
        closeProject();
    QString err;
    if (!ProjectStore::restoreBackup(backup, target, &err)) {
        setProjectStatus(trApp("Backup restore failed: %1").arg(err));
        showMessage(QStringLiteral("error"), trApp("Backup restore failed: %1").arg(err));
        refreshProjectModels();
        return;
    }
    if (!openProjectAtPath(target))
        return;
    setProjectStatus(trApp("Restored project backup into new project %1. Source image files still need relinking if their paths changed.").arg(target));
    showMessage(QStringLiteral("info"), trApp("Restored validated project backup to %1.").arg(target));
}

bool AppController::pruneProjectCaches()
{
    if (!project_.isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before pruning caches and history."));
        return false;
    }
    QString err;
    qint64 removed = 0;
    if (!project_.pruneCaches(128, 16LL * 1024 * 1024, 100, &removed, &err)) {
        setProjectStatus(trApp("Cache cleanup failed: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    refreshProjectModels();
    setProjectStatus(trApp("Pruned %1 cached analysis/history record(s); limits: 128 cache entries, 16 MiB cache, 100 history entries.").arg(removed));
    showMessage(QStringLiteral("info"), trApp("Pruned %1 cached analysis/history record(s).").arg(removed));
    return true;
}

void AppController::exportDependencyGraph(const QString &format)
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->dependencyGraph_.value(QStringLiteral("nodeCount")).toInt() == 0) {
        showMessage(QStringLiteral("info"), trApp("No dependency graph nodes are available to export."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    if (fmt != QStringLiteral("svg") && fmt != QStringLiteral("json")) {
        showMessage(QStringLiteral("warning"), trApp("Dependency graph export supports SVG and structured JSON."));
        return;
    }
    const QString path = chooseSaveFile(trApp("Export dependency graph"), QDir::home().filePath(doc->name_ + QStringLiteral("_dependencies.") + fmt),
                                        fmt == QStringLiteral("svg") ? trApp("SVG vector graphics (*.svg)") : trApp("JSON files (*.json)"));
    if (path.isEmpty())
        return;
    QByteArray bytes;
    if (fmt == QStringLiteral("svg")) {
        bytes = dependencyGraphSvg(doc->dependencyGraph_).toUtf8();
    } else {
        QVariantMap g = doc->dependencyGraph_;
        g.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.dependency-graph.v1"));
        g.insert(QStringLiteral("imageSha256"), doc->sha256_);
        g.insert(QStringLiteral("imageName"), doc->name_);
        g.insert(QStringLiteral("note"), trApp("Graph edges are GUID references parsed statically from DXE/MM dependency expressions. File order and graph layout do not imply execution order."));
        bytes = QJsonDocument::fromVariant(g).toJson(QJsonDocument::Indented);
    }
    QString err;
    if (!writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("Dependency graph export failed: %1").arg(err));
        return;
    }
    if (project_.isOpen()) {
        QString dbErr;
        project_.addExportRecord(doc->sha256_, fmt, path, &dbErr);
        refreshProjectModels();
    }
    showMessage(QStringLiteral("info"), trApp("Exported dependency graph as %1 to %2").arg(fmt.toUpper(), path));
}

void AppController::cancelJob(int id)
{
    if (jobs_)
        jobs_->cancel(id);
}

void AppController::goToHexOffset(qint64 offset, int length)
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->fileSource_ || doc->fileSource_->size() == 0)
        return;
    const uint64_t total = doc->fileSource_->size();
    const uint64_t start = std::min<uint64_t>(offset > 0 ? static_cast<uint64_t>(offset) : 0, total - 1);
    const uint64_t take = std::max<uint64_t>(1, std::min<uint64_t>(length > 0 ? static_cast<uint64_t>(length) : 64, total - start));
    doc->setHexHighlight(start, take);
    hexSelStart_ = start;
    hexSelLength_ = take;
    setHexSearchState({}, -1, QString());
    doc->setHexSource(doc->fileSource_, trApp("Original image bytes (physical offsets)"), false, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    setCurrentPage(QStringLiteral("hex"));
    doc->requestHexJump(start, take);
}

} // namespace fs

#include "AppController.moc"
