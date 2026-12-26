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
#include <QJsonArray>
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
    QString html = QStringLiteral("<div style=\"font-family:'DejaVu Sans Mono','Courier New',monospace; font-size:12px; line-height:1.5; white-space:pre;\">");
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
    // Deterministic offline 0.5 evidence: internal AML heuristic only, never an external tool,
    // so report bytes remain reproducible across machines with different installed toolchains.
    AmlAnalysisOptions amlOpts;
    amlOpts.useExternal = false;
    const AmlAnalysisResult aml = analyzeAml(acpi, amlOpts);
    const SecurityInventoryResult securityInventory = buildSecurityInventory(*image, acpi, &exes, &aml);
    ComponentInventoryOptions componentOpts;
    const ComponentInventoryResult components = analyzeComponents(*image, &acpi, &exes, &aml, &strings, componentOpts);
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
    in.aml = &aml;
    in.securityInventory = &securityInventory;
    in.components = &components;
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
const QStringList kAmlObjectRoles = {
    QStringLiteral("index"),
    QStringLiteral("kind"),
    QStringLiteral("name"),
    QStringLiteral("simpleName"),
    QStringLiteral("tableSignature"),
    QStringLiteral("tableIndex"),
    QStringLiteral("offset"),
    QStringLiteral("offsetApproximate"),
    QStringLiteral("detail"),
    QStringLiteral("sourceLine"),
    QStringLiteral("references"),
    QStringLiteral("powerRelated"),
    QStringLiteral("securityRelated"),
    QStringLiteral("external"),
    QStringLiteral("fromExternalTool"),
    QStringLiteral("confidence"),
};
const QStringList kAmlReferenceRoles = {
    QStringLiteral("index"),
    QStringLiteral("from"),
    QStringLiteral("to"),
    QStringLiteral("fromTable"),
    QStringLiteral("toTable"),
    QStringLiteral("kind"),
    QStringLiteral("resolved"),
};
const QStringList kSecurityInventoryRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("category"),
    QStringLiteral("label"),
    QStringLiteral("detail"),
    QStringLiteral("parseState"),
    QStringLiteral("confidence"),
    QStringLiteral("fileGuid"),
    QStringLiteral("fileName"),
    QStringLiteral("provenance"),
    QStringLiteral("offset"),
    QStringLiteral("sourceOffset"),
    QStringLiteral("length"),
    QStringLiteral("derived"),
    QStringLiteral("fields"),
    QStringLiteral("search"),
};
const QStringList kComponentInventoryRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("name"),
    QStringLiteral("vendor"),
    QStringLiteral("componentType"),
    QStringLiteral("version"),
    QStringLiteral("versionConfidence"),
    QStringLiteral("identificationState"),
    QStringLiteral("confidence"),
    QStringLiteral("source"),
    QStringLiteral("evidence"),
    QStringLiteral("licenseNotice"),
    QStringLiteral("advisoryIds"),
    QStringLiteral("search"),
};
const QStringList kEmbeddedNodeRoles = {
    QStringLiteral("index"),
    QStringLiteral("nodeIndex"),
    QStringLiteral("parent"),
    QStringLiteral("depth"),
    QStringLiteral("path"),
    QStringLiteral("name"),
    QStringLiteral("kind"),
    QStringLiteral("kindLabel"),
    QStringLiteral("formatId"),
    QStringLiteral("description"),
    QStringLiteral("size"),
    QStringLiteral("sizeText"),
    QStringLiteral("linkTarget"),
    QStringLiteral("fileType"),
    QStringLiteral("sha256"),
    QStringLiteral("derived"),
    QStringLiteral("executable"),
    QStringLiteral("sourceOffset"),
    QStringLiteral("originalOffset"),
    QStringLiteral("provenance"),
    QStringLiteral("warnings"),
    QStringLiteral("search"),
};
const QStringList kEmbeddedAnalysisRoles = {
    QStringLiteral("index"),
    QStringLiteral("kind"),
    QStringLiteral("path"),
    QStringLiteral("detail"),
    QStringLiteral("format"),
    QStringLiteral("arch"),
    QStringLiteral("size"),
    QStringLiteral("extra"),
    QStringLiteral("search"),
};
const QStringList kEmbeddedComponentRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("name"),
    QStringLiteral("vendor"),
    QStringLiteral("componentType"),
    QStringLiteral("version"),
    QStringLiteral("versionConfidence"),
    QStringLiteral("identificationState"),
    QStringLiteral("confidence"),
    QStringLiteral("source"),
    QStringLiteral("evidence"),
    QStringLiteral("licenseNotice"),
    QStringLiteral("advisoryIds"),
    QStringLiteral("conflicts"),
    QStringLiteral("provenanceSummary"),
    QStringLiteral("evidenceIds"),
    QStringLiteral("sourcePaths"),
    QStringLiteral("search"),
};
const QStringList kResearchArtifactRoles = {
    QStringLiteral("index"),
    QStringLiteral("embeddedNodeIndex"),
    QStringLiteral("kind"),
    QStringLiteral("path"),
    QStringLiteral("formatKey"),
    QStringLiteral("size"),
    QStringLiteral("sizeText"),
    QStringLiteral("provenance"),
    QStringLiteral("sha256"),
    QStringLiteral("shaState"),
    QStringLiteral("physicalOffsetText"),
    QStringLiteral("derived"),
    QStringLiteral("executable"),
    QStringLiteral("confidence"),
    QStringLiteral("evidence"),
    QStringLiteral("search"),
};
const QStringList kResearchRangeRoles = {
    QStringLiteral("index"),
    QStringLiteral("space"),
    QStringLiteral("kind"),
    QStringLiteral("start"),
    QStringLiteral("startHex"),
    QStringLiteral("length"),
    QStringLiteral("lengthHex"),
    QStringLiteral("endHex"),
    QStringLiteral("label"),
    QStringLiteral("evidence"),
    QStringLiteral("artifactId"),
    QStringLiteral("provenance"),
    QStringLiteral("truncated"),
    QStringLiteral("overflow"),
    QStringLiteral("search"),
};
const QStringList kResearchBootRoles = {
    QStringLiteral("index"),
    QStringLiteral("rowKind"),
    QStringLiteral("id"),
    QStringLiteral("fromId"),
    QStringLiteral("toId"),
    QStringLiteral("name"),
    QStringLiteral("detail"),
    QStringLiteral("evidence"),
    QStringLiteral("resolved"),
    QStringLiteral("property"),
    QStringLiteral("formatKey"),
    QStringLiteral("architecture"),
    QStringLiteral("search"),
};
const QStringList kResearchDtRoles = {
    QStringLiteral("index"),
    QStringLiteral("treeIndex"),
    QStringLiteral("nodeIndex"),
    QStringLiteral("path"),
    QStringLiteral("name"),
    QStringLiteral("depth"),
    QStringLiteral("kind"),
    QStringLiteral("label"),
    QStringLiteral("compatible"),
    QStringLiteral("properties"),
    QStringLiteral("phandle"),
    QStringLiteral("search"),
};
const QStringList kResearchExecRoles = {
    QStringLiteral("index"),
    QStringLiteral("path"),
    QStringLiteral("format"),
    QStringLiteral("formatKey"),
    QStringLiteral("arch"),
    QStringLiteral("bits"),
    QStringLiteral("endianness"),
    QStringLiteral("entryPoint"),
    QStringLiteral("loadInfo"),
    QStringLiteral("ghidraLanguageHint"),
    QStringLiteral("ghidraCompilerHint"),
    QStringLiteral("segments"),
    QStringLiteral("sections"),
    QStringLiteral("imports"),
    QStringLiteral("exports"),
    QStringLiteral("abi"),
    QStringLiteral("compilerComment"),
    QStringLiteral("sha256"),
    QStringLiteral("search"),
};
const QStringList kCryptoRoles = {
    QStringLiteral("index"),
    QStringLiteral("source"),
    QStringLiteral("state"),
    QStringLiteral("stateLabel"),
    QStringLiteral("subject"),
    QStringLiteral("issuer"),
    QStringLiteral("sha256"),
    QStringLiteral("signatureValid"),
    QStringLiteral("chainTrusted"),
    QStringLiteral("validityOk"),
    QStringLiteral("errors"),
    QStringLiteral("warnings"),
    QStringLiteral("search"),
};
const QStringList kDependencyRoles = {
    QStringLiteral("index"),
    QStringLiteral("guid"),
    QStringLiteral("name"),
    QStringLiteral("fileTypeKey"),
    QStringLiteral("moduleRole"),
    QStringLiteral("depexState"),
    QStringLiteral("hasDepex"),
    QStringLiteral("depexValid"),
    QStringLiteral("depexComplete"),
    QStringLiteral("expressions"),
    QStringLiteral("resolved"),
    QStringLiteral("unresolved"),
    QStringLiteral("warnings"),
    QStringLiteral("search"),
};
const QStringList kUpdateRoles = {
    QStringLiteral("group"), // protections | microcode | modules
    QStringLiteral("change"),
    QStringLiteral("changeLabel"),
    QStringLiteral("name"),
    QStringLiteral("detail"),
    QStringLiteral("guid"),
};

const QStringList kSemanticRoles = {
    QStringLiteral("index"),
    QStringLiteral("componentId"),
    QStringLiteral("layer"),
    QStringLiteral("nodeType"),
    QStringLiteral("name"),
    QStringLiteral("guid"),
    QStringLiteral("changeClass"),
    QStringLiteral("confidence"),
    QStringLiteral("potentialFunctional"),
    QStringLiteral("requiresInvestigation"),
    QStringLiteral("oldOffset"),
    QStringLiteral("newOffset"),
    QStringLiteral("oldSize"),
    QStringLiteral("newSize"),
    QStringLiteral("oldStableKey"),
    QStringLiteral("newStableKey"),
    QStringLiteral("details"),
    QStringLiteral("search"),
};
const QStringList kGhidraBatchRoles = {
    QStringLiteral("index"),
    QStringLiteral("name"),
    QStringLiteral("guid"),
    QStringLiteral("format"),
    QStringLiteral("arch"),
    QStringLiteral("size"),
    QStringLiteral("selected"),
    QStringLiteral("state"),
    QStringLiteral("stateDetail"),
    QStringLiteral("functionCount"),
    QStringLiteral("cacheHit"),
    QStringLiteral("offset"),
};
const QStringList kGhidraBatchHistoryRoles = {
    QStringLiteral("index"),
    QStringLiteral("time"),
    QStringLiteral("imageLabel"),
    QStringLiteral("profileName"),
    QStringLiteral("summary"),
    QStringLiteral("succeeded"),
    QStringLiteral("cached"),
    QStringLiteral("failed"),
    QStringLiteral("unsupported"),
    QStringLiteral("cancelled"),
    QStringLiteral("durationMs"),
    QStringLiteral("state"),
    QStringLiteral("detail"),
};
const QStringList kCrossProjectSearchRoles = {
    QStringLiteral("index"),
    QStringLiteral("projectId"),
    QStringLiteral("projectName"),
    QStringLiteral("projectPath"),
    QStringLiteral("imageSha"),
    QStringLiteral("shortSha"),
    QStringLiteral("kind"),
    QStringLiteral("name"),
    QStringLiteral("stableKey"),
    QStringLiteral("navTarget"),
    QStringLiteral("preview"),
};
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
    intelWorkspace_ = defaultIntelligenceWorkspace();
    intelInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")},
                             {QStringLiteral("progress"), 0},
                             {QStringLiteral("message"), QString()},
                             {QStringLiteral("error"), QString()}};
    intelPreview_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("idle")}};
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
    updateModel_ = new RecordListModel(kUpdateRoles, this);
    semanticModel_ = new RecordListModel(kSemanticRoles, this);
    semanticProxy_ = new SearchFilterProxy(this);
    semanticProxy_->setSource(semanticModel_);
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
    crossProjectSearchModel_ = new RecordListModel(kCrossProjectSearchRoles, this);
    ghidraBatchModel_ = new RecordListModel(kGhidraBatchRoles, this);
    ghidraBatchHistoryModel_ = new RecordListModel(kGhidraBatchHistoryRoles, this);
    ghidraBatchProfiles_ = ghidraBatchProfilesFromSettings();
    refreshGhidraBatchModels();
    amlObjectsModel_ = new RecordListModel(kAmlObjectRoles, this);
    amlReferencesModel_ = new RecordListModel(kAmlReferenceRoles, this);
    amlObjectsProxy_ = new SearchFilterProxy(this);
    amlObjectsProxy_->setSource(amlObjectsModel_);
    securityInventoryModel_ = new RecordListModel(kSecurityInventoryRoles, this);
    securityInventoryProxy_ = new SearchFilterProxy(this);
    securityInventoryProxy_->setSource(securityInventoryModel_);
    componentInventoryModel_ = new RecordListModel(kComponentInventoryRoles, this);
    componentInventoryProxy_ = new SearchFilterProxy(this);
    componentInventoryProxy_->setSource(componentInventoryModel_);
    embeddedNodeModel_ = new RecordListModel(kEmbeddedNodeRoles, this);
    embeddedNodeProxy_ = new SearchFilterProxy(this);
    embeddedNodeProxy_->setSource(embeddedNodeModel_);
    embeddedAnalysisModel_ = new RecordListModel(kEmbeddedAnalysisRoles, this);
    embeddedAnalysisProxy_ = new SearchFilterProxy(this);
    embeddedAnalysisProxy_->setSource(embeddedAnalysisModel_);
    embeddedComponentsModel_ = new RecordListModel(kEmbeddedComponentRoles, this);
    researchArtifactModel_ = new RecordListModel(kResearchArtifactRoles, this);
    researchRangeModel_ = new RecordListModel(kResearchRangeRoles, this);
    researchBootModel_ = new RecordListModel(kResearchBootRoles, this);
    researchDeviceTreeModel_ = new RecordListModel(kResearchDtRoles, this);
    researchExecutableModel_ = new RecordListModel(kResearchExecRoles, this);
    cryptoModel_ = new RecordListModel(kCryptoRoles, this);
    dependencyModel_ = new RecordListModel(kDependencyRoles, this);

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
        if (streamingRow_ < 0)
            return;
        const QVariantMap rec = assistantModel_->recordAt(streamingRow_);
        const QString text = rec.value(QStringLiteral("text")).toString() + delta;
        assistantModel_->updateRecord(streamingRow_, QVariantMap{{QStringLiteral("text"), text}});
        if (doc && streamingRow_ < doc->chatHistory_.size())
            doc->chatHistory_[streamingRow_][QStringLiteral("text")] = text;
        else if (!doc && streamingRow_ < labChatHistory_.size())
            labChatHistory_[streamingRow_][QStringLiteral("text")] = text;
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
                if (doc && aiSaveToProject_) {
                    if (ProjectStore *docStore = storeForDocument(doc)) {
                        QString err;
                        if (!docStore->addAiMessage(doc->sha256_, QStringLiteral("assistant"), response.content, response.model, &err))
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
                if (!response.ok)
                    doc->chatHistory_[streamingRow_][QStringLiteral("text")] = rec.value(QStringLiteral("text")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("status")] = rec.value(QStringLiteral("status")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("error")] = rec.value(QStringLiteral("error")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("durationText")] = rec.value(QStringLiteral("durationText")).toString();
                doc->chatHistory_[streamingRow_][QStringLiteral("evidenceValid")] = rec.value(QStringLiteral("evidenceValid"));
                doc->chatHistory_[streamingRow_][QStringLiteral("evidenceInvalid")] = rec.value(QStringLiteral("evidenceInvalid"));
            } else if (!doc && streamingRow_ < labChatHistory_.size()) {
                labChatHistory_[streamingRow_][QStringLiteral("text")] = rec.value(QStringLiteral("text")).toString();
                labChatHistory_[streamingRow_][QStringLiteral("status")] = rec.value(QStringLiteral("status")).toString();
                labChatHistory_[streamingRow_][QStringLiteral("error")] = rec.value(QStringLiteral("error")).toString();
                labChatHistory_[streamingRow_][QStringLiteral("durationText")] = rec.value(QStringLiteral("durationText")).toString();
                labChatHistory_[streamingRow_][QStringLiteral("evidenceValid")] = rec.value(QStringLiteral("evidenceValid"));
                labChatHistory_[streamingRow_][QStringLiteral("evidenceInvalid")] = rec.value(QStringLiteral("evidenceInvalid"));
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
    refreshAmlModels();
    refreshSecurityInventoryModels();
    refreshComponentInventoryModels();
    refreshEmbeddedModels();
    refreshCryptoModels();
    refreshDependencyModels();
    updateAssistantStatus();
    updateInspector();
    checkGhidraInstallation();
    refreshManagedTools();
    initializeWorkspaceFeatures();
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
    if (aiProvider_ != QStringLiteral("ollama") && aiProvider_ != QStringLiteral("llamacpp"))
        aiProvider_ = QStringLiteral("ollama");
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
    selectedAmlTableIndex_ = -1;
    acpiAslText_.clear();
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
        refreshDocMarks(doc);
    } else {
        hexSelStart_ = hexSelLength_ = 0;
        hexInspection_.clear();
        emit hexInspectionChanged();
    }
    setHexSearchState({}, -1, QString());
    refreshAmlModels();
    refreshSecurityInventoryModels();
    refreshComponentInventoryModels();
    refreshEmbeddedModels();
    refreshCryptoModels();
    refreshDependencyModels();
    refreshGhidraBatchModels();
    updateAcpiAslText();
    emit acpiAslChanged();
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
                 // Link to the active project image with the same verified hash, if present.
                 if (ProjectSession *activeSession = activeProjectSession(); activeSession && activeSession->store && activeSession->store->isOpen()) {
                     for (const ProjectImage &pi : cachedProjectImages_) {
                         if (pi.sha256.compare(doc->sha256_, Qt::CaseInsensitive) == 0) {
                             doc->projectImageId = pi.id;
                             doc->projectSessionId = activeSession->id;
                             break;
                         }
                     }
                     refreshDocMarks(doc);
                     if (doc->projectImageId > 0)
                         indexDocumentKnowledge(doc, false);
                     refreshProjectTabs();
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
    cancelJobsByTag(QStringLiteral("compare-raw"));
    const quint64 gen = ++rawCompareGeneration_;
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
    startJob(trApp("Raw binary comparison"), QStringLiteral("compare-raw"), [result, a = rawSourceA_, b = rawSourceB_](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Comparing bytes..."));
                 *result = compareRaw(*a, *b, {}, token, [&](uint64_t done, uint64_t total) {
                     report(5 + static_cast<int>(90.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Comparing bytes..."));
                 });
                 if (!result->ok)
                     throw std::runtime_error(result->error.toStdString()); }, [this, gen, result]() {
                 if (gen != rawCompareGeneration_)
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
                 if (projectStore().isOpen()) {
                     QJsonObject summary;
                     summary.insert(QStringLiteral("mode"), QStringLiteral("raw"));
                     summary.insert(QStringLiteral("segmentCount"), static_cast<double>(rawResult_.segmentCount));
                     summary.insert(QStringLiteral("equalBytes"), static_cast<double>(rawResult_.equalBytes));
                     summary.insert(QStringLiteral("changedBytesA"), static_cast<double>(rawResult_.changedBytesA));
                     summary.insert(QStringLiteral("removedBytes"), static_cast<double>(rawResult_.removedBytes));
                     summary.insert(QStringLiteral("insertedBytes"), static_cast<double>(rawResult_.insertedBytes));
                     summary.insert(QStringLiteral("truncated"), rawResult_.truncated);
                     QString historyErr;
                     projectStore().addComparisonRecord(rawShaA_, rawShaB_, QStringLiteral("raw"),
                                                  QString::fromUtf8(QJsonDocument(summary).toJson(QJsonDocument::Compact)), &historyErr);
                     if (!historyErr.isEmpty())
                         showMessage(QStringLiteral("warning"), trApp("Comparison history could not be stored: %1").arg(historyErr));
                 }
                 showMessage(QStringLiteral("info"), trApp("Raw comparison completed: %1 equal, %2 changed (A), %3 only in A, %4 only in B.")
                                 .arg(rawResult_.equalBytes).arg(rawResult_.changedBytesA).arg(rawResult_.removedBytes).arg(rawResult_.insertedBytes)); }, [this, gen](const QString &error) {
                 if (gen != rawCompareGeneration_)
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
    updateSummary_ = UpdateSummary{};
    refreshUpdateSummary();
    structCompareState_ = QStringLiteral("running");
    structCompareError_.clear();
    structSummary_.clear();
    auto result = std::make_shared<RevisionComparisonResult>();
    auto stringsA = docA->stringsReady ? std::make_shared<StringScanResult>(docA->strings_) : nullptr;
    auto stringsB = docB->stringsReady ? std::make_shared<StringScanResult>(docB->strings_) : nullptr;
    auto ghidraA = !docA->ghidraAnalyses_.empty() ? std::make_shared<GhidraAnalysisResult>(docA->ghidraAnalyses_.back()) : nullptr;
    auto ghidraB = !docB->ghidraAnalyses_.empty() ? std::make_shared<GhidraAnalysisResult>(docB->ghidraAnalyses_.back()) : nullptr;
    auto amlA = docA->amlState_ == QStringLiteral("done") ? std::make_shared<AmlAnalysisResult>(docA->aml_) : nullptr;
    auto amlB = docB->amlState_ == QStringLiteral("done") ? std::make_shared<AmlAnalysisResult>(docB->aml_) : nullptr;
    auto structuresA = docA->structuresState_ == QStringLiteral("done") ? std::make_shared<StructureScanResult>(docA->structures_) : nullptr;
    auto structuresB = docB->structuresState_ == QStringLiteral("done") ? std::make_shared<StructureScanResult>(docB->structures_) : nullptr;
    auto semantic = std::make_shared<SemanticComparisonResult>();
    auto update = std::make_shared<UpdateSummary>();
    const QString labelA = docA->name();
    const QString labelB = docB->name();
    emit structCompareChanged();
    startJob(trApp("Structural firmware comparison"), QStringLiteral("compare"), [result, semantic, update, srcA, srcB, stringsA, stringsB, ghidraA, ghidraB, amlA, amlB, structuresA, structuresB, labelA, labelB](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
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
                 report(85, trApp("Classifying semantic changes, ACPI tables/methods, dependency expressions and AMD directories..."));
                 AcpiScanResult acpiA = scanAcpiInFirmware(*a, token);
                 AcpiScanResult acpiB = scanAcpiInFirmware(*b, token);
                 AmlAnalysisOptions fallbackOpts;
                 fallbackOpts.useExternal = false;
                 AmlAnalysisResult localAmlA, localAmlB;
                 const AmlAnalysisResult *useAmlA = amlA.get();
                 const AmlAnalysisResult *useAmlB = amlB.get();
                 if (!useAmlA) {
                     localAmlA = analyzeAml(acpiA, fallbackOpts, token);
                     useAmlA = &localAmlA;
                 }
                 if (!useAmlB) {
                     localAmlB = analyzeAml(acpiB, fallbackOpts, token);
                     useAmlB = &localAmlB;
                 }
                 StructureScanResult localStructA, localStructB;
                 const StructureScanResult *useStructA = structuresA.get();
                 const StructureScanResult *useStructB = structuresB.get();
                 if (!useStructA) {
                     localStructA = scanFirmwareStructures(*srcA, {}, token);
                     useStructA = &localStructA;
                 }
                 if (!useStructB) {
                     localStructB = scanFirmwareStructures(*srcB, {}, token);
                     useStructB = &localStructB;
                 }
                 SemanticComparisonInputs semIn;
                 semIn.oldImage = a.get();
                 semIn.newImage = b.get();
                 semIn.structural = &result->structural;
                 semIn.oldAcpi = &acpiA;
                 semIn.newAcpi = &acpiB;
                 semIn.oldAml = useAmlA;
                 semIn.newAml = useAmlB;
                 semIn.oldStructures = useStructA;
                 semIn.newStructures = useStructB;
                 *semantic = compareSemantic(semIn, token);
                 if (!semantic->ok)
                     throw std::runtime_error(semantic->error.toStdString());
                 report(95, trApp("Summarizing module versions, microcode and protections..."));
                 *update = summarizeUpdate(*a, *b, token);
                 report(100, trApp("Revision and semantic comparison complete")); }, [this, gen, result, semantic, update]() {
                 if (gen != compareGeneration_)
                     return;
                 revisionResult_ = *result;
                 semanticResult_ = *semantic;
                 refreshSemanticModels();
                 updateSummary_ = std::move(*update);
                 refreshUpdateSummary();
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
                 structSummary_.insert(QStringLiteral("semanticSummary"), semanticResult_.summary);
                 structSummary_.insert(QStringLiteral("semanticPotentialFunctionalChanges"), semanticResult_.potentialFunctionalChanges);
                 structSummary_.insert(QStringLiteral("semanticAcpiModified"), semanticResult_.acpiTablesModified);
                 structSummary_.insert(QStringLiteral("nameA"), structNameA_);
                 structSummary_.insert(QStringLiteral("nameB"), structNameB_);
                 structSummary_.insert(QStringLiteral("shaA"), structShaA_);
                 structSummary_.insert(QStringLiteral("shaB"), structShaB_);
                 emit structCompareChanged();
                 selectedStructRow_ = structResult_.entries.empty() ? -1 : 0;
                 if (selectedStructRow_ >= 0)
                     selectStructDiffRow(0);
                 if (projectStore().isOpen()) {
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
                     projectStore().addComparisonRecord(structShaA_, structShaB_, QStringLiteral("structural"),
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
                 semanticResult_ = SemanticComparisonResult{};
                 refreshSemanticModels();
                 updateSummary_ = UpdateSummary{};
                 refreshUpdateSummary();
                 structSummary_.clear();
                 structSummary_.insert(QStringLiteral("error"), structCompareError_);
                 emit structCompareChanged(); });
}

void AppController::refreshSemanticModels()
{
    QList<QVariantMap> rows;
    int idx = 0;
    for (const SemanticComponentEntry &e : semanticResult_.entries) {
        if (rows.size() >= 30000)
            break;
        const QString oldOff = e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset);
        const QString newOff = e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset);
        rows.append(QVariantMap{
            {QStringLiteral("index"), idx++},
            {QStringLiteral("componentId"), e.componentId},
            {QStringLiteral("layer"), e.layer},
            {QStringLiteral("nodeType"), e.nodeType},
            {QStringLiteral("name"), e.name},
            {QStringLiteral("guid"), e.guid},
            {QStringLiteral("changeClass"), e.changeClass},
            {QStringLiteral("confidence"), e.confidence},
            {QStringLiteral("potentialFunctional"), e.potentialFunctionalChange},
            {QStringLiteral("requiresInvestigation"), e.requiresFurtherInvestigation},
            {QStringLiteral("oldOffset"), oldOff},
            {QStringLiteral("newOffset"), newOff},
            {QStringLiteral("oldSize"), static_cast<double>(e.oldSize)},
            {QStringLiteral("newSize"), static_cast<double>(e.newSize)},
            {QStringLiteral("oldStableKey"), e.oldStableKey},
            {QStringLiteral("newStableKey"), e.newStableKey},
            {QStringLiteral("details"), e.details},
            {QStringLiteral("search"), e.layer + QLatin1Char(' ') + e.nodeType + QLatin1Char(' ') + e.name + QLatin1Char(' ') + e.guid + QLatin1Char(' ') + e.changeClass + QLatin1Char(' ') + e.confidence + QLatin1Char(' ') + e.details},
        });
    }
    semanticModel_->setRecords(rows);
    semanticProxy_->setFilterText(semanticFilter_);
    semanticSummary_.clear();
    semanticSummary_.insert(QStringLiteral("ok"), semanticResult_.ok);
    semanticSummary_.insert(QStringLiteral("error"), semanticResult_.error);
    semanticSummary_.insert(QStringLiteral("summary"), semanticResult_.summary);
    semanticSummary_.insert(QStringLiteral("methodology"), semanticResult_.methodology);
    semanticSummary_.insert(QStringLiteral("truncated"), semanticResult_.truncated);
    semanticSummary_.insert(QStringLiteral("warnings"), semanticResult_.warnings);
    semanticSummary_.insert(QStringLiteral("entryCount"), static_cast<int>(semanticResult_.entries.size()));
    semanticSummary_.insert(QStringLiteral("acpiTableComparisonCount"), static_cast<int>(semanticResult_.acpiTables.size()));
    semanticSummary_.insert(QStringLiteral("potentialFunctionalChanges"), semanticResult_.potentialFunctionalChanges);
    semanticSummary_.insert(QStringLiteral("metadataOnly"), semanticResult_.metadataOnly);
    semanticSummary_.insert(QStringLiteral("recompressedEquivalent"), semanticResult_.recompressedEquivalent);
    semanticSummary_.insert(QStringLiteral("structuralChanges"), semanticResult_.structuralChanges);
    semanticSummary_.insert(QStringLiteral("acpiTablesModified"), semanticResult_.acpiTablesModified);
    semanticSummary_.insert(QStringLiteral("acpiMethodsAdded"), semanticResult_.acpiMethodsAdded);
    semanticSummary_.insert(QStringLiteral("acpiMethodsRemoved"), semanticResult_.acpiMethodsRemoved);
    semanticSummary_.insert(QStringLiteral("depexChanges"), semanticResult_.depexChanges);
    semanticSummary_.insert(QStringLiteral("amdDirectoryChanges"), semanticResult_.amdDirectoryChanges);
    semanticSummary_.insert(QStringLiteral("countsByLayer"), QVariantMap([&]() {
                                QVariantMap m;
                                for (auto it = semanticResult_.countsByLayer.constBegin(); it != semanticResult_.countsByLayer.constEnd(); ++it)
                                    m.insert(it.key(), it.value());
                                return m;
                            }()));
    emit semanticFilterChanged();
}

void AppController::setSemanticFilter(const QString &text)
{
    const QString bounded = text.left(160);
    if (semanticFilter_ == bounded)
        return;
    semanticFilter_ = bounded;
    if (semanticProxy_)
        semanticProxy_->setFilterText(semanticFilter_);
    emit semanticFilterChanged();
}

void AppController::refreshUpdateSummary()
{
    QList<QVariantMap> rows;
    const auto add = [&rows](const char *group, const QString &change, const QString &label, const QString &name, const QString &detail, const QString &guid) {
        rows.append({{QStringLiteral("group"), QString::fromLatin1(group)}, {QStringLiteral("change"), change}, {QStringLiteral("changeLabel"), label}, {QStringLiteral("name"), name}, {QStringLiteral("detail"), detail}, {QStringLiteral("guid"), guid}});
    };
    for (const UpdateProtectionChange &p : updateSummary_.protections)
        add("protections", p.change, updateProtectionLabel(p), p.subject, p.detail, p.guid);
    for (const UpdateMicrocodeChange &m : updateSummary_.microcode)
        add("microcode", m.change, updateMicrocodeLabel(m.change), QString(), updateMicrocodeText(m), QString());
    for (const UpdateModuleChange &m : updateSummary_.modules) {
        const QString version = updateVersionText(m);
        QStringList detail{m.fileType, updateSizeText(m)};
        if (!version.isEmpty())
            detail << trApp("version %1").arg(version);
        add("modules", m.change, updateModuleChangeLabel(m.change), updateModuleName(m), detail.join(QStringLiteral(" · ")), m.guid);
    }
    updateModel_->setRecords(rows);
    updateSummaryInfo_ = {{QStringLiteral("ok"), updateSummary_.ok},
                          {QStringLiteral("error"), updateSummary_.error},
                          {QStringLiteral("headline"), updateSummary_.ok ? updateSummary_.headline() : QString()},
                          {QStringLiteral("protectionsLost"), updateSummary_.protectionCount(QStringLiteral("lost"))},
                          {QStringLiteral("limitations"), updateSummary_.limitations}};
}

void AppController::exportUpdateSummary(const QString &format)
{
    ReportFormat fmt = ReportFormat::Html;
    if (!updateSummary_.ok || !parseReportFormat(format, fmt)) {
        showMessage(QStringLiteral("info"), trApp("Compare two versions first."));
        return;
    }
    const QString suggested = QFileInfo(structNameB_).completeBaseName() + QStringLiteral("_update.") + reportFormatKey(fmt);
    const QString path = chooseSaveFile(trApp("Export update summary"), QDir::home().filePath(suggested), trApp("Comparison reports (*.json *.html)"));
    if (path.isEmpty())
        return;
    QString err;
    const QByteArray bytes = renderUpdateSummary(updateSummary_, fmt, structNameA_, structNameB_, structShaA_, structShaB_, &err);
    if (!err.isEmpty() || !writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("Could not export comparison: %1").arg(err));
        return;
    }
    if (projectStore().isOpen()) {
        QString dbErr;
        projectStore().addExportRecord(structShaA_, QStringLiteral("update-summary-") + reportFormatKey(fmt), path, &dbErr);
        refreshProjectModels();
    }
    recordTimeline(QStringLiteral("compare"), trApp("Exported update summary"), path);
    showMessage(QStringLiteral("info"), trApp("Exported the update summary to %1").arg(path));
}

void AppController::exportSemanticComparisonDialog(const QString &format)
{
    if (!semanticResult_.ok) {
        showMessage(QStringLiteral("info"), trApp("Run a structural comparison first."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    if (fmt != QStringLiteral("json") && fmt != QStringLiteral("html")) {
        showMessage(QStringLiteral("warning"), trApp("Semantic comparison export supports JSON and HTML."));
        return;
    }
    const QString suggested = QFileInfo(structNameA_).completeBaseName() + QStringLiteral("_semantic_") + QFileInfo(structNameB_).completeBaseName() + QLatin1Char('.') + fmt;
    const QString path = chooseSaveFile(trApp("Export semantic comparison"), QDir::home().filePath(suggested), trApp("Comparison reports (*.json *.html)"));
    if (path.isEmpty())
        return;
    QByteArray bytes;
    if (fmt == QStringLiteral("json")) {
        QJsonObject root = semanticComparisonToJson(semanticResult_);
        bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    } else {
        bytes = renderSemanticComparisonHtml(semanticResult_, structNameA_, structNameB_);
    }
    QString err;
    if (!writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("Semantic comparison export failed: %1").arg(err));
        return;
    }
    if (projectStore().isOpen()) {
        QString dbErr;
        projectStore().addExportRecord(structShaA_, QStringLiteral("semantic-comparison-") + fmt, path, &dbErr);
        projectStore().addComparisonRecord(structShaA_, structShaB_, QStringLiteral("semantic"), QString::fromUtf8(QJsonDocument(semanticComparisonToJson(semanticResult_)).toJson(QJsonDocument::Compact)), &dbErr);
        refreshProjectModels();
    }
    recordTimeline(QStringLiteral("compare"), trApp("Exported semantic comparison (%1)").arg(fmt), path);
    showMessage(QStringLiteral("info"), trApp("Exported semantic comparison (%1 bytes) to %2").arg(bytes.size()).arg(path));
}

void AppController::navigateSemanticEntry(int row, const QString &side)
{
    if (!semanticModel_ || row < 0 || row >= semanticModel_->count())
        return;
    const QVariantMap rec = semanticModel_->recordAt(row);
    const bool oldSide = side.compare(QStringLiteral("A"), Qt::CaseInsensitive) == 0;
    const QString stableKey = oldSide ? rec.value(QStringLiteral("oldStableKey")).toString() : rec.value(QStringLiteral("newStableKey")).toString();
    if (stableKey.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("This semantic entry has no direct tree evidence target on side %1.").arg(oldSide ? QStringLiteral("A") : QStringLiteral("B")));
        return;
    }
    const int docIndex = oldSide ? compareAIndex_ : compareBIndex_;
    ImageDocument *doc = documentAt(docIndex);
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("The referenced comparison image is no longer open."));
        return;
    }
    if (docIndex != activeIndex_)
        setActiveImageIndex(docIndex);
    const int nodeId = doc->treeModel_->nodeIdForStableKey(stableKey);
    if (nodeId < 0) {
        showMessage(QStringLiteral("warning"), trApp("The referenced semantic evidence node is not present in the image tree."));
        return;
    }
    doc->treeModel_->revealNode(nodeId);
    doc->treeModel_->selectStableKey(stableKey);
    setCurrentPage(QStringLiteral("explorer"));
    selectTreeNode(nodeId);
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
    if (projectStore().isOpen()) {
        QString dbErr;
        projectStore().addExportRecord(structShaA_, reportFormatKey(fmt), path, &dbErr);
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
    // The base corresponds to the virtual address of the disassembled start (entry point when available).
    const uint64_t startBase = (e.hasImageBase ? e.imageBase : 0) + (e.entryPointOffset != kInvalidOffset ? e.entryPoint : 0);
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
    ProjectStore *noteStore = storeForDocument(doc);
    const bool noteAllowed = noteStore != nullptr;
    m.insert(QStringLiteral("noteEditor"), noteAllowed);
    m.insert(QStringLiteral("noteKey"), inspectorKey_);
    m.insert(QStringLiteral("noteHint"), noteAllowed ? trApp("Project-local note for this node. Notes are stored in the project database, never in the firmware file.")
                                                     : trApp("Open a project and add this image to the project to persist bookmarks and notes."));
    if (noteAllowed) {
        QString noteText;
        QString err;
        const auto notes = noteStore->notes(doc->projectImageId, &err);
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
    recordPageVisit(page);
    emit currentPageChanged();
    if (page == QStringLiteral("assistant"))
        updateAssistantStatus();
    if (page == QStringLiteral("relationships"))
        refreshRelationshipGraph();
    if (page == QStringLiteral("securityinventory")) {
        if (ImageDocument *doc = activeDocument(); doc && doc->securityInventoryState_ == QStringLiteral("idle"))
            runSecurityInventory();
    }
    if (page == QStringLiteral("components")) {
        if (ImageDocument *doc = activeDocument(); doc && doc->componentInventoryState_ == QStringLiteral("idle"))
            runComponentInventory();
    }
    if (page == QStringLiteral("embedded")) {
        if (ImageDocument *doc = activeDocument(); doc && doc->embeddedState_ == QStringLiteral("idle"))
            runEmbeddedAnalysis();
    }
    if (page == QStringLiteral("layout")) {
        if (ImageDocument *doc = activeDocument(); doc && doc->researchState_ == QStringLiteral("idle"))
            runEmbeddedResearch();
    }
    if (page == QStringLiteral("intelligence"))
        intelRefreshHistory();
    if (page == QStringLiteral("ghidra")) {
        refreshGhidraBatchModels();
        refreshGhidraProjects();
    }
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
    selectedAmlTableIndex_ = row;
    updateAcpiAslText();
    emit acpiAslChanged();
    updateInspector();
}

void AppController::selectAmlTable(int tableIndex)
{
    ImageDocument *doc = activeDocument();
    if (!doc || tableIndex < 0 || tableIndex >= static_cast<int>(doc->acpi_.tables.size()))
        return;
    selectedAmlTableIndex_ = tableIndex;
    selectedAcpiIndex_ = tableIndex;
    updateAcpiAslText();
    emit acpiAslChanged();
    updateInspector();
}

void AppController::setAmlQuery(const QString &text)
{
    const QString bounded = text.left(160);
    if (amlQuery_ == bounded)
        return;
    amlQuery_ = bounded;
    if (amlObjectsProxy_)
        amlObjectsProxy_->setFilterText(amlQuery_);
    emit amlChanged();
}

void AppController::refreshAmlModels()
{
    ImageDocument *doc = activeDocument();
    amlInfo_.clear();
    amlInfo_.insert(QStringLiteral("state"), doc ? doc->amlState_ : QStringLiteral("idle"));
    amlInfo_.insert(QStringLiteral("error"), doc ? doc->amlError_ : QString());
    if (doc) {
        for (auto it = doc->amlSummary_.constBegin(); it != doc->amlSummary_.constEnd(); ++it)
            amlInfo_.insert(it.key(), it.value());
    }
    QList<QVariantMap> objectRows;
    QList<QVariantMap> referenceRows;
    if (doc) {
        int idx = 0;
        for (const AmlObject &o : doc->aml_.objects) {
            if (objectRows.size() >= 12000)
                break;
            objectRows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("kind"), o.kind},
                {QStringLiteral("name"), o.name},
                {QStringLiteral("simpleName"), o.simpleName},
                {QStringLiteral("tableSignature"), o.tableSignature},
                {QStringLiteral("tableIndex"), o.tableIndex},
                {QStringLiteral("offset"), formatOffset(o.amlOffset)},
                {QStringLiteral("offsetApproximate"), o.offsetApproximate},
                {QStringLiteral("detail"), o.detail},
                {QStringLiteral("sourceLine"), o.sourceLine},
                {QStringLiteral("references"), o.references.join(QStringLiteral(", "))},
                {QStringLiteral("powerRelated"), o.powerRelated},
                {QStringLiteral("securityRelated"), o.securityRelated},
                {QStringLiteral("external"), o.external},
                {QStringLiteral("fromExternalTool"), o.fromExternalTool},
                {QStringLiteral("confidence"), o.confidence},
            });
        }
        idx = 0;
        for (const AmlCrossReference &ref : doc->aml_.crossReferences) {
            if (referenceRows.size() >= 5000)
                break;
            referenceRows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("from"), ref.fromName},
                {QStringLiteral("to"), ref.toName},
                {QStringLiteral("fromTable"), ref.fromTable},
                {QStringLiteral("toTable"), ref.toTable},
                {QStringLiteral("kind"), ref.kind},
                {QStringLiteral("resolved"), ref.resolved},
            });
        }
    }
    amlObjectsModel_->setRecords(objectRows);
    amlReferencesModel_->setRecords(referenceRows);
    amlObjectsProxy_->setFilterText(amlQuery_);
    emit amlChanged();
}

void AppController::updateAcpiAslText()
{
    ImageDocument *doc = activeDocument();
    QString text;
    int tableIndex = selectedAmlTableIndex_ >= 0 ? selectedAmlTableIndex_ : selectedAcpiIndex_;
    if (doc && tableIndex >= 0 && tableIndex < static_cast<int>(doc->acpi_.tables.size())) {
        const AcpiTable &table = doc->acpi_.tables[static_cast<size_t>(tableIndex)];
        const AcpiTableDisassembly *found = nullptr;
        for (const AcpiTableDisassembly &d : doc->aml_.disassemblies) {
            if (d.tableIndex == tableIndex) {
                found = &d;
                break;
            }
        }
        if (found && found->status == QStringLiteral("ok") && !found->aslText.isEmpty()) {
            text = found->aslText;
            if (found->truncated)
                text += QStringLiteral("\n") + trApp("... ASL preview truncated at the configured byte bound; backend %1.").arg(found->backend);
        } else if (found) {
            text = trApp("Table %1 (%2, OEM table id %3): status %4 · backend %5 · %6 object(s)%7")
                       .arg(table.signature, table.oemTableId, found->status, found->backend)
                       .arg(found->objectCount)
                       .arg(found->error.isEmpty() ? QString() : QStringLiteral(" · ") + found->error);
        } else {
            text = trApp("ACPICA/AML analysis has not been run for %1 (%2). Select “Analyze ACPICA/AML” or internal heuristic fallback.").arg(table.signature, table.oemTableId);
        }
    }
    if (text == acpiAslText_)
        return;
    acpiAslText_ = text;
    emit acpiAslChanged();
}

void AppController::analyzeAcpiAml(bool useExternal)
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open a firmware image before running ACPICA/AML analysis."));
        return;
    }
    if (doc->amlState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("ACPICA/AML analysis is already running for this image."));
        return;
    }
    if (doc->acpi_.tables.empty()) {
        showMessage(QStringLiteral("info"), trApp("No ACPI tables are available on the active image for AML analysis."));
        return;
    }
    auto acpi = std::make_shared<AcpiScanResult>(doc->acpi_);
    AmlAnalysisOptions options;
    options.useExternal = useExternal;
    const QString appData = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (!appData.isEmpty()) {
        const QString runtimeRoot = QDir(appData).absoluteFilePath(QStringLiteral("acpi-runtime"));
        QDir().mkpath(runtimeRoot);
        options.tempDir = runtimeRoot;
    }
    const QString tag = QStringLiteral("aml:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->amlError_.clear();
    doc->setAmlState(QStringLiteral("running"), QString());
    refreshAmlModels();
    updateInspector();
    auto result = std::make_shared<AmlAnalysisResult>();
    startJob(trApp("ACPICA/AML analysis"), tag, [result, acpi, options](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = analyzeAml(*acpi, options, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                                       report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 0,
                                                                                                                                                                              trApp("Analyzing ACPI tables %1/%2...").arg(done).arg(total));
                                                                                                                                                                   }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->applyAmlResult(*result);
                 if (activeDocument() == ptr.data()) {
                     refreshAmlModels();
                     updateAcpiAslText();
                     emit acpiAslChanged();
                     if (currentPage_ == QStringLiteral("relationships"))
                         refreshRelationshipGraph();
                 }
                 recordTimeline(QStringLiteral("acpi"), trApp("ACPICA/AML analysis completed"),
                                QStringLiteral("%1 · %2 object(s) · %3").arg(result->backend).arg(result->objects.size()).arg(result->summary.left(180)));
                 if (result->ok)
                     showMessage(QStringLiteral("info"), trApp("ACPI/AML analysis finished: %1").arg(result->summary));
                 else
                     showMessage(QStringLiteral("warning"), trApp("ACPI/AML analysis incomplete: %1").arg(result->error));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->setAmlState(QStringLiteral("failed"), error == QStringLiteral("__fs_cancelled__") ? trApp("ACPICA/AML analysis cancelled.") : error);
                 if (activeDocument() == ptr.data())
                     refreshAmlModels();
                 updateInspector(); });
}

void AppController::cancelAcpiAmlAnalysis()
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    cancelJobsByTag(QStringLiteral("aml:%1").arg(doc->docId));
}

void AppController::refreshSecurityInventoryModels()
{
    ImageDocument *doc = activeDocument();
    securityInventoryInfo_.clear();
    securityInventoryInfo_.insert(QStringLiteral("state"), doc ? doc->securityInventoryState_ : QStringLiteral("idle"));
    securityInventoryInfo_.insert(QStringLiteral("error"), doc ? doc->securityInventoryError_ : QString());
    QList<QVariantMap> rows;
    if (doc) {
        const SecurityInventoryResult &inv = doc->securityInventory_;
        securityInventoryInfo_.insert(QStringLiteral("summary"), inv.summary);
        securityInventoryInfo_.insert(QStringLiteral("itemCount"), static_cast<int>(inv.items.size()));
        securityInventoryInfo_.insert(QStringLiteral("signatureListCount"), inv.signatureListCount);
        securityInventoryInfo_.insert(QStringLiteral("certificateCount"), inv.certificateCount);
        securityInventoryInfo_.insert(QStringLiteral("parsedCertificateCount"), inv.parsedCertificateCount);
        securityInventoryInfo_.insert(QStringLiteral("secureBootReferenceCount"), inv.secureBootReferenceCount);
        securityInventoryInfo_.insert(QStringLiteral("tpmReferenceCount"), inv.tpmReferenceCount);
        securityInventoryInfo_.insert(QStringLiteral("firmwareUpdateReferenceCount"), inv.firmwareUpdateReferenceCount);
        securityInventoryInfo_.insert(QStringLiteral("rollbackReferenceCount"), inv.rollbackReferenceCount);
        securityInventoryInfo_.insert(QStringLiteral("executableSignatureMetadataCount"), inv.executableSignatureMetadataCount);
        securityInventoryInfo_.insert(QStringLiteral("securityModuleCount"), inv.securityModuleCount);
        securityInventoryInfo_.insert(QStringLiteral("acpiReferenceCount"), inv.acpiReferenceCount);
        securityInventoryInfo_.insert(QStringLiteral("warnings"), inv.warnings);
        securityInventoryInfo_.insert(QStringLiteral("cryptographicallyVerifiedCount"), 0);
        securityInventoryInfo_.insert(QStringLiteral("trustEstablishedCount"), 0);
        securityInventoryInfo_.insert(QStringLiteral("runtimeConfigurationVerifiedCount"), 0);
        int idx = 0;
        for (const SecurityInventoryItem &i : inv.items) {
            if (rows.size() >= 1000)
                break;
            const QString fields = i.fields.join(QStringLiteral(" · "));
            const QString search = i.category + QLatin1Char(' ') + i.label + QLatin1Char(' ') + i.detail + QLatin1Char(' ') + i.parseState + QLatin1Char(' ') + i.confidence + QLatin1Char(' ') + fields + QLatin1Char(' ') + i.provenance + QLatin1Char(' ') + i.fileGuid + QLatin1Char(' ') + i.fileName;
            rows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("id"), i.id},
                {QStringLiteral("category"), i.category},
                {QStringLiteral("label"), i.label},
                {QStringLiteral("detail"), i.detail},
                {QStringLiteral("parseState"), i.parseState},
                {QStringLiteral("confidence"), i.confidence},
                {QStringLiteral("fileGuid"), i.fileGuid},
                {QStringLiteral("fileName"), i.fileName},
                {QStringLiteral("provenance"), i.provenance},
                {QStringLiteral("offset"), formatOffset(i.offset)},
                {QStringLiteral("sourceOffset"), formatOffset(i.sourceOffset)},
                {QStringLiteral("length"), static_cast<double>(i.length)},
                {QStringLiteral("derived"), i.derived},
                {QStringLiteral("fields"), fields},
                {QStringLiteral("search"), search},
            });
        }
    }
    securityInventoryModel_->setRecords(rows);
    securityInventoryProxy_->setFilterText(securityInventoryFilter_);
    emit securityInventoryChanged();
}

void AppController::setSecurityInventoryFilter(const QString &text)
{
    const QString bounded = text.left(160);
    if (securityInventoryFilter_ == bounded)
        return;
    securityInventoryFilter_ = bounded;
    if (securityInventoryProxy_)
        securityInventoryProxy_->setFilterText(securityInventoryFilter_);
    emit securityInventoryChanged();
}

void AppController::refreshComponentInventoryModels()
{
    ImageDocument *doc = activeDocument();
    componentInventoryInfo_.clear();
    componentInventoryInfo_.insert(QStringLiteral("state"), doc ? doc->componentInventoryState_ : QStringLiteral("idle"));
    componentInventoryInfo_.insert(QStringLiteral("error"), doc ? doc->componentInventoryError_ : QString());
    QList<QVariantMap> rows;
    if (doc) {
        const ComponentInventoryResult &inv = doc->componentInventory_;
        componentInventoryInfo_.insert(QStringLiteral("summary"), inv.summary);
        componentInventoryInfo_.insert(QStringLiteral("componentCount"), static_cast<int>(inv.components.size()));
        componentInventoryInfo_.insert(QStringLiteral("confirmedCount"), inv.confirmedCount);
        componentInventoryInfo_.insert(QStringLiteral("probableCount"), inv.probableCount);
        componentInventoryInfo_.insert(QStringLiteral("referencedCount"), inv.referencedCount);
        componentInventoryInfo_.insert(QStringLiteral("unknownCount"), inv.unknownCount);
        componentInventoryInfo_.insert(QStringLiteral("unknownVersionCount"), inv.unknownVersionCount);
        componentInventoryInfo_.insert(QStringLiteral("advisoryCount"), static_cast<int>(inv.advisories.size()));
        componentInventoryInfo_.insert(QStringLiteral("advisoryPotentialCount"), inv.advisoryPotentialCount);
        componentInventoryInfo_.insert(QStringLiteral("advisoryConfirmedVersionCount"), inv.advisoryConfirmedVersionCount);
        componentInventoryInfo_.insert(QStringLiteral("referenceDbVersion"), inv.referenceDbVersion);
        componentInventoryInfo_.insert(QStringLiteral("warnings"), inv.warnings);
        int idx = 0;
        for (const ComponentFinding &c : inv.components) {
            const QString evidence = c.evidence.join(QStringLiteral(" · "));
            const QString notices = c.observedLicenseNotices.join(QStringLiteral(" · "));
            const QString adv = c.advisoryIds.join(QStringLiteral(", "));
            rows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("id"), c.id},
                {QStringLiteral("name"), c.name},
                {QStringLiteral("vendor"), c.vendor},
                {QStringLiteral("componentType"), c.componentType},
                {QStringLiteral("version"), c.version},
                {QStringLiteral("versionConfidence"), c.versionConfidence},
                {QStringLiteral("identificationState"), c.identificationState},
                {QStringLiteral("confidence"), c.confidence},
                {QStringLiteral("source"), c.source},
                {QStringLiteral("evidence"), evidence},
                {QStringLiteral("licenseNotice"), notices},
                {QStringLiteral("advisoryIds"), adv},
                {QStringLiteral("search"), c.id + QLatin1Char(' ') + c.name + QLatin1Char(' ') + c.vendor + QLatin1Char(' ') + c.componentType + QLatin1Char(' ') + c.version + QLatin1Char(' ') + c.identificationState + QLatin1Char(' ') + evidence + QLatin1Char(' ') + notices + QLatin1Char(' ') + adv},
            });
        }
    }
    componentInventoryModel_->setRecords(rows);
    componentInventoryProxy_->setFilterText(componentInventoryFilter_);
    emit componentInventoryChanged();
}

void AppController::setComponentInventoryFilter(const QString &text)
{
    const QString bounded = text.left(160);
    if (componentInventoryFilter_ == bounded)
        return;
    componentInventoryFilter_ = bounded;
    if (componentInventoryProxy_)
        componentInventoryProxy_->setFilterText(componentInventoryFilter_);
    emit componentInventoryChanged();
}

void AppController::runSecurityInventory()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->image_) {
        showMessage(QStringLiteral("warning"), trApp("Open a firmware image before running the security inventory."));
        return;
    }
    if (doc->securityInventoryState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("Security inventory analysis is already running for this image."));
        return;
    }
    auto image = doc->image_;
    auto acpi = std::make_shared<AcpiScanResult>(doc->acpi_);
    auto exes = std::make_shared<std::vector<ExecutableInfo>>();
    for (const ExecutableRecord &r : doc->execRecords_)
        exes->push_back(r.info);
    auto aml = std::make_shared<AmlAnalysisResult>(doc->aml_);
    const QString tag = QStringLiteral("security:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->securityInventoryState_ = QStringLiteral("running");
    doc->securityInventoryError_.clear();
    refreshSecurityInventoryModels();
    auto result = std::make_shared<SecurityInventoryResult>();
    startJob(trApp("UEFI security inventory"), tag, [result, image, acpi, exes, aml](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Scanning bounded firmware payloads for security metadata..."));
                 *result = buildSecurityInventory(*image, *acpi, exes.get(), aml.get(), token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(10.0 + 85.0 * static_cast<double>(done) / static_cast<double>(total)) : 95, trApp("Scanning security payloads..."));
                 });
                 report(100, trApp("Security inventory complete")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->applySecurityInventoryResult(*result);
                 if (activeDocument() == ptr.data()) {
                     refreshSecurityInventoryModels();
                     if (currentPage_ == QStringLiteral("relationships"))
                         refreshRelationshipGraph();
                 }
                 recordTimeline(QStringLiteral("security"), trApp("UEFI security inventory completed"),
                                trApp("%1 item(s) · %2 certificate(s) · 0 verified/trusted/runtime-verified").arg(result->items.size()).arg(result->certificateCount));
                 showMessage(QStringLiteral("info"), trApp("Security inventory finished: %1 item(s), %2 signature list(s), %3 certificate(s); no signature/trust/runtime verification was performed.").arg(result->items.size()).arg(result->signatureListCount).arg(result->certificateCount));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->securityInventoryState_ = QStringLiteral("failed");
                 ptr->securityInventoryError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Security inventory cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshSecurityInventoryModels();
                 updateInspector(); });
}

void AppController::cancelSecurityInventoryAnalysis()
{
    if (ImageDocument *doc = activeDocument())
        cancelJobsByTag(QStringLiteral("security:%1").arg(doc->docId));
}

void AppController::runComponentInventory()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->image_) {
        showMessage(QStringLiteral("warning"), trApp("Open a firmware image before running third-party component inventory."));
        return;
    }
    if (doc->componentInventoryState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("Component inventory analysis is already running for this image."));
        return;
    }
    auto image = doc->image_;
    auto acpi = std::make_shared<AcpiScanResult>(doc->acpi_);
    auto exes = std::make_shared<std::vector<ExecutableInfo>>();
    for (const ExecutableRecord &r : doc->execRecords_)
        exes->push_back(r.info);
    auto aml = std::make_shared<AmlAnalysisResult>(doc->aml_);
    const QString tag = QStringLiteral("components:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->componentInventoryState_ = QStringLiteral("running");
    doc->componentInventoryError_.clear();
    refreshComponentInventoryModels();
    auto result = std::make_shared<ComponentInventoryResult>();
    startJob(trApp("Third-party component inventory"), tag, [result, image, acpi, exes, aml](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Extracting bounded strings and matching local component reference database..."));
                 ComponentInventoryOptions options;
                 *result = analyzeComponents(*image, acpi.get(), exes.get(), aml.get(), nullptr, options, token,
                                             [&](uint64_t done, uint64_t total) {
                                                 report(total ? static_cast<int>(10.0 + 85.0 * static_cast<double>(done) / static_cast<double>(total)) : 95, trApp("Matching component evidence..."));
                                             });
                 report(100, trApp("Component inventory complete")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->applyComponentInventoryResult(*result);
                 if (activeDocument() == ptr.data()) {
                     refreshComponentInventoryModels();
                     if (currentPage_ == QStringLiteral("relationships"))
                         refreshRelationshipGraph();
                 }
                 recordTimeline(QStringLiteral("components"), trApp("Component inventory completed"),
                                trApp("%1 finding(s) · %2 confirmed · %3 probable · %4 referenced").arg(result->components.size()).arg(result->confirmedCount).arg(result->probableCount).arg(result->referencedCount));
                 showMessage(QStringLiteral("info"), trApp("Component inventory finished: %1").arg(result->summary));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->componentInventoryState_ = QStringLiteral("failed");
                 ptr->componentInventoryError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Component inventory cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshComponentInventoryModels();
                 updateInspector(); });
}

void AppController::cancelComponentInventoryAnalysis()
{
    if (ImageDocument *doc = activeDocument())
        cancelJobsByTag(QStringLiteral("components:%1").arg(doc->docId));
}

void AppController::exportSbomDialog(const QString &format)
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before exporting an SBOM."));
        return;
    }
    if (doc->componentInventoryState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run the component inventory before exporting an SBOM."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    QString ext = QStringLiteral("json");
    QString tag = QStringLiteral("components");
    if (fmt == QStringLiteral("spdx")) {
        ext = QStringLiteral("spdx.json");
        tag = QStringLiteral("spdx");
    } else if (fmt == QStringLiteral("cyclonedx")) {
        ext = QStringLiteral("cdx.json");
        tag = QStringLiteral("cyclonedx");
    } else if (fmt != QStringLiteral("json")) {
        showMessage(QStringLiteral("warning"), trApp("Unsupported SBOM format '%1'. Use spdx, cyclonedx or json.").arg(format));
        return;
    }
    const QString suggested = QFileInfo(doc->name_).completeBaseName() + QStringLiteral("_sbom.") + ext;
    const QString path = chooseSaveFile(trApp("Export %1 SBOM").arg(tag), QDir::home().filePath(suggested), trApp("JSON SBOM documents (*.json)"));
    if (path.isEmpty())
        return;
    exportSbomToPath(fmt, path);
}

void AppController::exportSbomToPath(const QString &format, const QString &path)
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->componentInventoryState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run the component inventory before exporting an SBOM."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    QByteArray bytes;
    QString err;
    QString exportKey;
    if (fmt == QStringLiteral("spdx")) {
        exportKey = QStringLiteral("spdx");
        bytes = exportSpdxSbom(doc->componentInventory_, doc->name_, doc->sha256_, SbomOptions{});
        if (!validateSpdxSbom(bytes, &err)) {
            showMessage(QStringLiteral("error"), trApp("Generated SPDX SBOM failed validation: %1").arg(err));
            return;
        }
    } else if (fmt == QStringLiteral("cyclonedx")) {
        exportKey = QStringLiteral("cyclonedx");
        bytes = exportCycloneDxSbom(doc->componentInventory_, doc->name_, doc->sha256_, SbomOptions{});
        if (!validateCycloneDxSbom(bytes, &err)) {
            showMessage(QStringLiteral("error"), trApp("Generated CycloneDX SBOM failed validation: %1").arg(err));
            return;
        }
    } else if (fmt == QStringLiteral("json")) {
        exportKey = QStringLiteral("component-inventory");
        bytes = QJsonDocument(componentInventoryToJson(doc->componentInventory_, doc->name_, doc->sha256_)).toJson(QJsonDocument::Indented);
    } else {
        showMessage(QStringLiteral("warning"), trApp("Unsupported SBOM format '%1'. Use spdx, cyclonedx or json.").arg(format));
        return;
    }
    if (!writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("SBOM export failed: %1").arg(err));
        return;
    }
    if (ProjectStore *docStore = storeForDocument(doc)) {
        QString dbErr;
        docStore->addExportRecord(doc->sha256_, exportKey, path, &dbErr);
        refreshProjectModels();
    }
    recordTimeline(QStringLiteral("export"), trApp("Exported %1 SBOM").arg(exportKey), path);
    showMessage(QStringLiteral("info"), trApp("Exported %1 SBOM (%2 bytes) to %3").arg(exportKey).arg(bytes.size()).arg(path));
}

void AppController::setEmbeddedNodeFilter(const QString &text)
{
    const QString bounded = text.left(160);
    if (embeddedNodeFilter_ == bounded)
        return;
    embeddedNodeFilter_ = bounded;
    if (embeddedNodeProxy_)
        embeddedNodeProxy_->setFilterText(embeddedNodeFilter_);
    emit embeddedChanged();
}

void AppController::setEmbeddedAnalysisFilter(const QString &text)
{
    const QString bounded = text.left(160);
    if (embeddedAnalysisFilter_ == bounded)
        return;
    embeddedAnalysisFilter_ = bounded;
    if (embeddedAnalysisProxy_)
        embeddedAnalysisProxy_->setFilterText(embeddedAnalysisFilter_);
    emit embeddedChanged();
}

void AppController::refreshEmbeddedModels()
{
    ImageDocument *doc = activeDocument();
    embeddedInfo_.clear();
    embeddedInfo_.insert(QStringLiteral("state"), doc ? doc->embeddedState_ : QStringLiteral("idle"));
    embeddedInfo_.insert(QStringLiteral("error"), doc ? doc->embeddedError_ : QString());
    embeddedInfo_.insert(QStringLiteral("analysisState"), doc ? doc->embeddedAnalysisState_ : QStringLiteral("idle"));
    embeddedInfo_.insert(QStringLiteral("analysisError"), doc ? doc->embeddedAnalysisError_ : QString());
    embeddedInfo_.insert(QStringLiteral("componentsState"), doc ? doc->embeddedComponentsState_ : QStringLiteral("idle"));
    embeddedExtractionInfo_.clear();
    embeddedComponentsInfo_.clear();
    QList<QVariantMap> nodeRows;
    QList<QVariantMap> analysisRows;
    QList<QVariantMap> componentRows;
    if (doc) {
        const EmbeddedImageResult &e = doc->embedded_;
        embeddedInfo_.insert(QStringLiteral("formatKey"), e.formatKey);
        embeddedInfo_.insert(QStringLiteral("formatLabel"), e.formatLabel);
        embeddedInfo_.insert(QStringLiteral("confidence"), QString::fromLatin1(confidenceKey(e.confidence)));
        embeddedInfo_.insert(QStringLiteral("evidence"), e.evidence);
        embeddedInfo_.insert(QStringLiteral("summary"), e.summary);
        embeddedInfo_.insert(QStringLiteral("nodeCount"), static_cast<int>(e.nodes.size()));
        embeddedInfo_.insert(QStringLiteral("fileCount"), e.fileCount);
        embeddedInfo_.insert(QStringLiteral("filesystemCount"), e.filesystemCount);
        embeddedInfo_.insert(QStringLiteral("executableCandidateCount"), e.executableCandidateCount);
        embeddedInfo_.insert(QStringLiteral("nestedImageCount"), e.nestedImageCount);
        embeddedInfo_.insert(QStringLiteral("bytesRead"), static_cast<double>(e.bytesRead));
        embeddedInfo_.insert(QStringLiteral("bytesDecompressed"), static_cast<double>(e.bytesDecompressed));
        embeddedInfo_.insert(QStringLiteral("truncated"), e.truncated);
        embeddedInfo_.insert(QStringLiteral("warnings"), e.warnings);
        int row = 0;
        for (const EmbeddedNode &n : e.nodes) {
            if (nodeRows.size() >= 20000)
                break;
            const QString kindLabel = embeddedNodeKindLabel(n.kind);
            const QString warningText = n.warnings.join(QStringLiteral(" · "));
            nodeRows.append(QVariantMap{
                {QStringLiteral("index"), row++},
                {QStringLiteral("nodeIndex"), n.index},
                {QStringLiteral("parent"), n.parent},
                {QStringLiteral("depth"), n.depth},
                {QStringLiteral("path"), n.path},
                {QStringLiteral("name"), n.name},
                {QStringLiteral("kind"), embeddedNodeKindKey(n.kind)},
                {QStringLiteral("kindLabel"), kindLabel},
                {QStringLiteral("formatId"), n.formatId},
                {QStringLiteral("description"), n.description},
                {QStringLiteral("size"), static_cast<double>(n.size)},
                {QStringLiteral("sizeText"), byteSizeText(n.size)},
                {QStringLiteral("linkTarget"), n.linkTarget},
                {QStringLiteral("fileType"), n.fileType},
                {QStringLiteral("sha256"), n.sha256},
                {QStringLiteral("derived"), n.derived},
                {QStringLiteral("executable"), n.executable},
                {QStringLiteral("sourceOffset"), formatOffset(n.sourceOffset)},
                {QStringLiteral("originalOffset"), n.originalOffset == kInvalidOffset ? QString() : formatOffset(n.originalOffset)},
                {QStringLiteral("provenance"), n.provenance},
                {QStringLiteral("warnings"), warningText},
                {QStringLiteral("search"), n.path + QLatin1Char(' ') + n.name + QLatin1Char(' ') + kindLabel + QLatin1Char(' ') + n.formatId + QLatin1Char(' ') + n.fileType + QLatin1Char(' ') + n.linkTarget + QLatin1Char(' ') + warningText},
            });
        }
        const EmbeddedAnalysisResult &a = doc->embeddedAnalysis_;
        embeddedInfo_.insert(QStringLiteral("analysisSummary"), a.summary);
        embeddedInfo_.insert(QStringLiteral("declaredFileCount"), a.declaredFileCount);
        embeddedInfo_.insert(QStringLiteral("referenceOnlyCount"), a.referenceOnlyCount);
        embeddedInfo_.insert(QStringLiteral("executableCount"), static_cast<int>(a.executables.size()));
        embeddedInfo_.insert(QStringLiteral("libraryCount"), static_cast<int>(a.sharedLibraries.size()));
        embeddedInfo_.insert(QStringLiteral("kernelModuleCount"), static_cast<int>(a.kernelModules.size()));
        embeddedInfo_.insert(QStringLiteral("packageCount"), static_cast<int>(a.packages.size()));
        embeddedInfo_.insert(QStringLiteral("certificateCount"), static_cast<int>(a.certificates.size()));
        embeddedInfo_.insert(QStringLiteral("configCount"), static_cast<int>(a.configs.size()));
        embeddedInfo_.insert(QStringLiteral("startupScriptCount"), static_cast<int>(a.startupScripts.size()));
        embeddedInfo_.insert(QStringLiteral("webAssetCount"), static_cast<int>(a.webAssets.size()));
        embeddedInfo_.insert(QStringLiteral("kernelVersion"), a.kernelVersion);
        embeddedInfo_.insert(QStringLiteral("busyboxVersion"), a.busyboxVersion);
        embeddedInfo_.insert(QStringLiteral("osReleasePrettyName"), a.osReleasePrettyName);
        embeddedInfo_.insert(QStringLiteral("osReleaseVersion"), a.osReleaseVersion);
        embeddedInfo_.insert(QStringLiteral("initSystemHints"), a.initSystemHints);
        embeddedInfo_.insert(QStringLiteral("referenceCount"), static_cast<int>(a.references.size()));
        embeddedInfo_.insert(QStringLiteral("analysisWarnings"), a.warnings);
        embeddedInfo_.insert(QStringLiteral("analysisTruncated"), a.truncated);
        auto addExeRows = [&](const QVector<EmbeddedExecutable> &list, const QString &kind) {
            for (const EmbeddedExecutable &ex : list) {
                if (analysisRows.size() >= 6000)
                    break;
                const QString extra = ex.soname.isEmpty() ? ex.needed.join(QStringLiteral(", ")) : ex.soname;
                analysisRows.append(QVariantMap{
                    {QStringLiteral("index"), static_cast<int>(analysisRows.size())},
                    {QStringLiteral("kind"), kind},
                    {QStringLiteral("path"), ex.path},
                    {QStringLiteral("detail"), ex.compilerComment},
                    {QStringLiteral("format"), ex.format},
                    {QStringLiteral("arch"), ex.arch},
                    {QStringLiteral("size"), static_cast<double>(ex.size)},
                    {QStringLiteral("extra"), extra},
                    {QStringLiteral("search"), kind + QLatin1Char(' ') + ex.path + QLatin1Char(' ') + ex.format + QLatin1Char(' ') + ex.arch + QLatin1Char(' ') + extra},
                });
            }
        };
        addExeRows(a.executables, QStringLiteral("executable"));
        addExeRows(a.sharedLibraries, QStringLiteral("library"));
        addExeRows(a.kernelModules, QStringLiteral("kernel-module"));
        for (const EmbeddedPackageRecord &p : a.packages) {
            if (analysisRows.size() >= 6000)
                break;
            const QString detail = QStringLiteral("%1 %2 (%3)").arg(p.manager, p.name, p.version);
            analysisRows.append(QVariantMap{
                {QStringLiteral("index"), static_cast<int>(analysisRows.size())},
                {QStringLiteral("kind"), QStringLiteral("package")},
                {QStringLiteral("path"), p.sourcePath},
                {QStringLiteral("detail"), detail},
                {QStringLiteral("format"), p.manager},
                {QStringLiteral("arch"), p.architecture},
                {QStringLiteral("size"), 0.0},
                {QStringLiteral("extra"), p.status},
                {QStringLiteral("search"), detail + QLatin1Char(' ') + p.sourcePath + QLatin1Char(' ') + p.status},
            });
        }
        for (const EmbeddedCertificateRef &cert : a.certificates) {
            if (analysisRows.size() >= 6000)
                break;
            const QString detail = cert.subject.isEmpty() ? cert.path : cert.subject;
            analysisRows.append(QVariantMap{
                {QStringLiteral("index"), static_cast<int>(analysisRows.size())},
                {QStringLiteral("kind"), QStringLiteral("certificate")},
                {QStringLiteral("path"), cert.path},
                {QStringLiteral("detail"), detail},
                {QStringLiteral("format"), cert.format},
                {QStringLiteral("arch"), QString()},
                {QStringLiteral("size"), 0.0},
                {QStringLiteral("extra"), cert.issuer},
                {QStringLiteral("search"), QStringLiteral("certificate ") + cert.path + QLatin1Char(' ') + detail + QLatin1Char(' ') + cert.issuer},
            });
        }
        for (const EmbeddedServiceReference &ref : a.references) {
            if (analysisRows.size() >= 6000)
                break;
            const QString detail = ref.reference + QStringLiteral(" [") + ref.kind + (ref.targetPresentInImage ? QStringLiteral(", present]") : QStringLiteral(", reference-only]"));
            analysisRows.append(QVariantMap{
                {QStringLiteral("index"), static_cast<int>(analysisRows.size())},
                {QStringLiteral("kind"), QStringLiteral("reference")},
                {QStringLiteral("path"), ref.sourcePath},
                {QStringLiteral("detail"), detail},
                {QStringLiteral("format"), ref.confidence},
                {QStringLiteral("arch"), QString()},
                {QStringLiteral("size"), 0.0},
                {QStringLiteral("extra"), ref.evidence},
                {QStringLiteral("search"), detail + QLatin1Char(' ') + ref.sourcePath + QLatin1Char(' ') + ref.evidence},
            });
        }
        const ComponentInventoryResult &ec = doc->embeddedComponents_;
        embeddedComponentsInfo_.insert(QStringLiteral("state"), doc->embeddedComponentsState_);
        embeddedComponentsInfo_.insert(QStringLiteral("summary"), ec.summary);
        embeddedComponentsInfo_.insert(QStringLiteral("componentCount"), static_cast<int>(ec.components.size()));
        embeddedComponentsInfo_.insert(QStringLiteral("confirmedCount"), ec.confirmedCount);
        embeddedComponentsInfo_.insert(QStringLiteral("probableCount"), ec.probableCount);
        embeddedComponentsInfo_.insert(QStringLiteral("unknownCount"), ec.unknownCount);
        int cidx = 0;
        for (const ComponentFinding &c : ec.components) {
            if (componentRows.size() >= 2000)
                break;
            const QString evidence = c.evidence.join(QStringLiteral(" · "));
            const QString conflicts = c.conflicts.join(QStringLiteral(" · "));
            const QString notices = c.observedLicenseNotices.join(QStringLiteral(" · "));
            componentRows.append(QVariantMap{
                {QStringLiteral("index"), cidx++},
                {QStringLiteral("id"), c.id},
                {QStringLiteral("name"), c.name},
                {QStringLiteral("vendor"), c.vendor},
                {QStringLiteral("componentType"), c.componentType},
                {QStringLiteral("version"), c.version},
                {QStringLiteral("versionConfidence"), c.versionConfidence},
                {QStringLiteral("identificationState"), c.identificationState},
                {QStringLiteral("confidence"), c.confidence},
                {QStringLiteral("source"), c.source},
                {QStringLiteral("evidence"), evidence},
                {QStringLiteral("licenseNotice"), notices},
                {QStringLiteral("advisoryIds"), c.advisoryIds.join(QStringLiteral(", "))},
                {QStringLiteral("conflicts"), conflicts},
                {QStringLiteral("provenanceSummary"), c.provenanceSummary},
                {QStringLiteral("evidenceIds"), c.evidenceIds.join(QStringLiteral(", "))},
                {QStringLiteral("sourcePaths"), c.sourcePaths.join(QStringLiteral(", "))},
                {QStringLiteral("search"), c.id + QLatin1Char(' ') + c.name + QLatin1Char(' ') + c.vendor + QLatin1Char(' ') + c.version + QLatin1Char(' ') + evidence + QLatin1Char(' ') + conflicts},
            });
        }
        const EmbeddedExtractionResult &ex = doc->lastEmbeddedExtraction_;
        if (!ex.destination.isEmpty() || !ex.error.isEmpty()) {
            embeddedExtractionInfo_.insert(QStringLiteral("ok"), ex.ok);
            embeddedExtractionInfo_.insert(QStringLiteral("cancelled"), ex.cancelled);
            embeddedExtractionInfo_.insert(QStringLiteral("error"), ex.error);
            embeddedExtractionInfo_.insert(QStringLiteral("destination"), ex.destination);
            embeddedExtractionInfo_.insert(QStringLiteral("metadataPath"), ex.metadataPath);
            embeddedExtractionInfo_.insert(QStringLiteral("filesWritten"), ex.filesWritten);
            embeddedExtractionInfo_.insert(QStringLiteral("directoriesCreated"), ex.directoriesCreated);
            embeddedExtractionInfo_.insert(QStringLiteral("skippedSymlinks"), ex.skippedSymlinks);
            embeddedExtractionInfo_.insert(QStringLiteral("skippedSpecial"), ex.skippedSpecial);
            embeddedExtractionInfo_.insert(QStringLiteral("hardlinksCreated"), ex.hardlinksCreated);
            embeddedExtractionInfo_.insert(QStringLiteral("bytesWritten"), static_cast<double>(ex.bytesWritten));
            embeddedExtractionInfo_.insert(QStringLiteral("truncated"), ex.truncated);
        }
    }
    embeddedNodeModel_->setRecords(nodeRows);
    embeddedNodeProxy_->setFilterText(embeddedNodeFilter_);
    embeddedAnalysisModel_->setRecords(analysisRows);
    embeddedAnalysisProxy_->setFilterText(embeddedAnalysisFilter_);
    embeddedComponentsModel_->setRecords(componentRows);
    emit embeddedChanged();
    refreshResearchWorkspace();
}

void AppController::runEmbeddedAnalysis()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->fileSource_) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before running embedded format analysis."));
        return;
    }
    if (doc->embeddedState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("Embedded format analysis is already running for this image."));
        return;
    }
    auto source = doc->fileSource_;
    const QString tag = QStringLiteral("embedded:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->embeddedState_ = QStringLiteral("running");
    doc->embeddedError_.clear();
    refreshEmbeddedModels();
    auto result = std::make_shared<EmbeddedImageResult>();
    startJob(trApp("Embedded firmware format analysis"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Probing containers, filesystems, archives and compressed wrappers..."));
                 EmbeddedProbeOptions opts;
                 *result = analyzeEmbeddedImage(source, opts, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(10.0 + 85.0 * static_cast<double>(done) / static_cast<double>(total)) : 95,
                            trApp("Analyzing embedded structures..."));
                 });
                 report(100, trApp("Embedded format analysis complete")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->embedded_ = *result;
                 ptr->embeddedState_ = result->ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->embeddedError_ = result->ok ? QString() : result->error;
                 ptr->embeddedAnalysisState_ = QStringLiteral("idle");
                 ptr->embeddedComponentsState_ = QStringLiteral("idle");
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 recordTimeline(QStringLiteral("embedded"), trApp("Embedded format analysis completed"),
                                trApp("%1 · %2 node(s) · %3 file(s) · %4 filesystem(s)")
                                    .arg(result->formatKey).arg(result->nodes.size()).arg(result->fileCount).arg(result->filesystemCount));
                 showMessage(result->ok ? QStringLiteral("info") : QStringLiteral("warning"),
                             result->ok ? trApp("Embedded analysis finished: %1").arg(result->summary) : result->error);
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->embeddedState_ = QStringLiteral("failed");
                 ptr->embeddedError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Embedded format analysis cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 updateInspector(); });
}

void AppController::runEmbeddedLinuxAnalysis()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->fileSource_) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before running embedded Linux content analysis."));
        return;
    }
    if (doc->embeddedAnalysisState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("Embedded Linux content analysis is already running for this image."));
        return;
    }
    struct EmbeddedLinuxPack {
        EmbeddedImageResult embedded;
        EmbeddedAnalysisResult analysis;
        EmbeddedResearchResult research;
        ComponentInventoryResult components;
    };
    auto source = doc->fileSource_;
    const QString tag = QStringLiteral("embeddedlinux:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->embeddedAnalysisState_ = QStringLiteral("running");
    doc->embeddedAnalysisError_.clear();
    refreshEmbeddedModels();
    auto pack = std::make_shared<EmbeddedLinuxPack>();
    startJob(trApp("Embedded Linux filesystem content analysis"), tag, [pack, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Parsing embedded container/filesystem tree..."));
                 EmbeddedProbeOptions opts;
                 pack->embedded = analyzeEmbeddedImage(source, opts, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(5.0 + 25.0 * static_cast<double>(done) / static_cast<double>(total)) : 28,
                            trApp("Parsing embedded structures..."));
                 });
                 token.throwIfCancelled();
                 report(30, trApp("Inspecting ELF metadata, configurations, packages and certificates..."));
                 pack->analysis = analyzeEmbeddedLinux(pack->embedded, opts.limits, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(30.0 + 50.0 * static_cast<double>(done) / static_cast<double>(total)) : 78,
                            trApp("Analyzing embedded Linux content..."));
                 });
                 token.throwIfCancelled();
                 report(80, trApp("Building unified embedded research model for components and provenance..."));
                 EmbeddedResearchOptions researchOpts;
                 researchOpts.probe = opts;
                 pack->research = analyzeEmbeddedResearch(source, researchOpts, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(80.0 + 10.0 * static_cast<double>(done) / static_cast<double>(total)) : 90,
                            trApp("Building embedded research layout/boot-chain model..."));
                 });
                 token.throwIfCancelled();
                 report(91, trApp("Linking embedded component evidence and provenance..."));
                 EmbeddedComponentOptions compOpts;
                 pack->components = analyzeEmbeddedComponents(pack->analysis, compOpts, token, {},
                                                               pack->research.ok ? &pack->research : nullptr);
                 report(100, trApp("Embedded Linux analysis complete")); }, [this, ptr, pack]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->embedded_ = pack->embedded;
                 ptr->embeddedState_ = pack->embedded.ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->embeddedError_ = pack->embedded.ok ? QString() : pack->embedded.error;
                 ptr->embeddedAnalysis_ = pack->analysis;
                 ptr->embeddedAnalysisState_ = pack->analysis.ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->embeddedAnalysisError_ = pack->analysis.ok ? QString() : pack->analysis.error;
                 ptr->embeddedComponents_ = pack->components;
                 ptr->embeddedComponentsState_ = pack->components.ok ? QStringLiteral("done") : QStringLiteral("failed");
                 if (pack->research.ok) {
                     ptr->research_ = pack->research;
                     ptr->researchState_ = QStringLiteral("done");
                     ptr->researchError_.clear();
                 } else if (ptr->researchState_ != QStringLiteral("done")) {
                     ptr->researchState_ = QStringLiteral("failed");
                     ptr->researchError_ = pack->research.error;
                 }
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 recordTimeline(QStringLiteral("embedded"), trApp("Embedded Linux content analysis completed"),
                                trApp("%1 executable(s) · %2 libraries · %3 package(s) · %4 certificate(s)")
                                    .arg(pack->analysis.executables.size()).arg(pack->analysis.sharedLibraries.size())
                                    .arg(pack->analysis.packages.size()).arg(pack->analysis.certificates.size()));
                 showMessage(pack->analysis.ok ? QStringLiteral("info") : QStringLiteral("warning"),
                             pack->analysis.ok ? trApp("Embedded Linux analysis finished: %1").arg(pack->analysis.summary)
                                               : (pack->analysis.error.isEmpty() ? pack->embedded.error : pack->analysis.error));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->embeddedAnalysisState_ = QStringLiteral("failed");
                 ptr->embeddedAnalysisError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Embedded Linux analysis cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 updateInspector(); });
}

void AppController::cancelEmbeddedAnalysis()
{
    if (ImageDocument *doc = activeDocument()) {
        cancelJobsByTag(QStringLiteral("embedded:%1").arg(doc->docId));
        cancelJobsByTag(QStringLiteral("embeddedlinux:%1").arg(doc->docId));
    }
}

namespace {
QString researchSizeText(uint64_t bytes)
{
    if (bytes < 1024)
        return QStringLiteral("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024)
        return QStringLiteral("%1 KiB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1);
    return QStringLiteral("%1 MiB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 2);
}
} // namespace

void AppController::refreshResearchWorkspace()
{
    ImageDocument *doc = activeDocument();
    researchWorkspaceInfo_.clear();
    researchWorkspaceInfo_.insert(QStringLiteral("state"), doc ? doc->researchState_ : QStringLiteral("idle"));
    researchWorkspaceInfo_.insert(QStringLiteral("error"), doc ? doc->researchError_ : QString());
    researchWorkspaceInfo_.insert(QStringLiteral("hasDocument"), doc != nullptr);
    researchWorkspaceInfo_.insert(QStringLiteral("evidencePolicy"),
                                  trApp("Declared, observed, inferred and unknown evidence classes are kept distinct. Static metadata never proves runtime boot behavior."));
    QList<QVariantMap> artifactRows;
    QList<QVariantMap> rangeRows;
    QList<QVariantMap> bootRows;
    QList<QVariantMap> dtRows;
    QList<QVariantMap> execRows;
    if (doc && doc->research_.ok) {
        const EmbeddedResearchResult &r = doc->research_;
        researchWorkspaceInfo_.insert(QStringLiteral("formatKey"), r.formatKey);
        researchWorkspaceInfo_.insert(QStringLiteral("formatLabel"), r.formatLabel);
        researchWorkspaceInfo_.insert(QStringLiteral("summary"), r.summary);
        researchWorkspaceInfo_.insert(QStringLiteral("imageSha256"), r.imageSha256);
        researchWorkspaceInfo_.insert(QStringLiteral("truncated"), r.truncated);
        researchWorkspaceInfo_.insert(QStringLiteral("artifactCount"), static_cast<int>(r.artifacts.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("rangeCount"), static_cast<int>(r.addressRanges.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("deviceTreeCount"), static_cast<int>(r.deviceTrees.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("fitCount"), static_cast<int>(r.fitImages.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("uImageCount"), static_cast<int>(r.uImages.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("ifdCount"), static_cast<int>(r.intelDescriptors.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("cbfsCount"), static_cast<int>(r.cbfsImages.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("partitionTableCount"), static_cast<int>(r.partitionTables.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("executableCount"), static_cast<int>(r.executables.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("bootComponentCount"), static_cast<int>(r.bootComponents.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("bootRelationshipCount"), static_cast<int>(r.bootRelationships.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("topologyNodeCount"), static_cast<int>(r.topologyNodes.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("topologyEdgeCount"), static_cast<int>(r.topologyEdges.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("warnings"), r.warnings);
        researchWorkspaceInfo_.insert(QStringLiteral("limitations"), r.limitations);
        researchWorkspaceInfo_.insert(QStringLiteral("supportMatrixCount"), static_cast<int>(r.supportMatrix.size()));
        for (const ArtifactRecord &a : r.artifacts.mid(0, 8000)) {
            const QString sizeText = researchSizeText(a.size);
            const QString offsetText = a.physicalOffset != kInvalidOffset
                                           ? QStringLiteral("0x%1").arg(a.physicalOffset, 0, 16)
                                           : (a.derived ? trApp("derived stream") : trApp("not directly mapped"));
            const QString shaState = a.sha256.isEmpty() ? (a.hashTruncated ? trApp("hash omitted/truncated") : trApp("not hashed")) : QStringLiteral("sha256");
            artifactRows.append(QVariantMap{
                {QStringLiteral("index"), a.index},
                {QStringLiteral("embeddedNodeIndex"), a.embeddedNodeIndex},
                {QStringLiteral("kind"), a.kind},
                {QStringLiteral("path"), a.path.isEmpty() ? a.name : a.path},
                {QStringLiteral("formatKey"), a.formatKey},
                {QStringLiteral("size"), static_cast<double>(a.size)},
                {QStringLiteral("sizeText"), sizeText},
                {QStringLiteral("provenance"), a.provenance},
                {QStringLiteral("sha256"), a.sha256},
                {QStringLiteral("shaState"), shaState},
                {QStringLiteral("physicalOffsetText"), offsetText},
                {QStringLiteral("derived"), a.derived},
                {QStringLiteral("executable"), a.executable},
                {QStringLiteral("confidence"), a.confidence},
                {QStringLiteral("evidence"), a.evidence},
            });
        }
        for (const AddressRangeRecord &range : r.addressRanges.mid(0, 5000)) {
            const QString startHex = QStringLiteral("0x%1").arg(range.start, 0, 16);
            const QString lenHex = QStringLiteral("0x%1").arg(range.length, 0, 16);
            rangeRows.append(QVariantMap{
                {QStringLiteral("index"), range.index},
                {QStringLiteral("space"), range.space},
                {QStringLiteral("kind"), range.kind},
                {QStringLiteral("start"), static_cast<double>(range.start)},
                {QStringLiteral("startHex"), startHex},
                {QStringLiteral("length"), static_cast<double>(range.length)},
                {QStringLiteral("lengthHex"), lenHex},
                {QStringLiteral("endHex"), range.overflow ? trApp("overflow") : QStringLiteral("0x%1").arg(range.endExclusive, 0, 16)},
                {QStringLiteral("label"), range.label},
                {QStringLiteral("evidence"), researchEvidenceKey(range.evidence)},
                {QStringLiteral("artifactId"), range.artifactId},
                {QStringLiteral("provenance"), range.provenance},
                {QStringLiteral("truncated"), range.truncated},
                {QStringLiteral("overflow"), range.overflow},
            });
        }
        int bootCap = 0;
        for (const BootComponent &c : r.bootComponents) {
            if (bootCap++ >= 2500)
                break;
            QStringList details;
            details << c.kind;
            if (!c.formatKey.isEmpty())
                details << c.formatKey;
            if (!c.architecture.isEmpty())
                details << trApp("arch=%1").arg(c.architecture);
            if (!c.loadAddress.isEmpty())
                details << trApp("load=%1").arg(c.loadAddress);
            if (!c.entryPoint.isEmpty())
                details << trApp("entry=%1").arg(c.entryPoint);
            if (!c.compression.isEmpty() && c.compression != QStringLiteral("none"))
                details << trApp("compression=%1").arg(c.compression);
            if (!c.present)
                details << trApp("not present in image");
            bootRows.append(QVariantMap{
                {QStringLiteral("index"), bootRows.size()},
                {QStringLiteral("rowKind"), QStringLiteral("component")},
                {QStringLiteral("id"), c.id},
                {QStringLiteral("fromId"), c.id},
                {QStringLiteral("toId"), QString()},
                {QStringLiteral("name"), c.name},
                {QStringLiteral("detail"), details.join(QStringLiteral(" · ")) + (c.limitations.isEmpty() ? QString() : QStringLiteral(" · ") + c.limitations.join(QStringLiteral("; ")).left(300))},
                {QStringLiteral("evidence"), researchEvidenceKey(c.evidence)},
                {QStringLiteral("resolved"), c.resolved},
                {QStringLiteral("property"), QString()},
                {QStringLiteral("formatKey"), c.formatKey},
                {QStringLiteral("architecture"), c.architecture},
            });
        }
        for (const BootRelationship &rel : r.bootRelationships) {
            if (bootCap++ >= 6000)
                break;
            bootRows.append(QVariantMap{
                {QStringLiteral("index"), bootRows.size()},
                {QStringLiteral("rowKind"), QStringLiteral("relationship")},
                {QStringLiteral("id"), rel.id},
                {QStringLiteral("fromId"), rel.fromId},
                {QStringLiteral("toId"), rel.resolved ? rel.toId : trApp("unresolved:%1").arg(rel.targetName)},
                {QStringLiteral("name"), rel.kind},
                {QStringLiteral("detail"), (rel.property.isEmpty() ? QString() : trApp("property=%1 · ").arg(rel.property)) + rel.explanation},
                {QStringLiteral("evidence"), researchEvidenceKey(rel.evidence)},
                {QStringLiteral("resolved"), rel.resolved},
                {QStringLiteral("property"), rel.property},
                {QStringLiteral("formatKey"), QString()},
                {QStringLiteral("architecture"), QString()},
            });
        }
        for (const PlatformTopologyNodeRecord &t : r.topologyNodes) {
            if (bootCap++ >= 7000)
                break;
            bootRows.append(QVariantMap{
                {QStringLiteral("index"), bootRows.size()},
                {QStringLiteral("rowKind"), QStringLiteral("topology-node")},
                {QStringLiteral("id"), t.id},
                {QStringLiteral("fromId"), t.id},
                {QStringLiteral("toId"), QString()},
                {QStringLiteral("name"), t.path.isEmpty() ? t.name : t.path},
                {QStringLiteral("detail"), t.kind + (t.label.isEmpty() ? QString() : QStringLiteral(" · ") + t.label)},
                {QStringLiteral("evidence"), QStringLiteral("declared")},
                {QStringLiteral("resolved"), true},
                {QStringLiteral("property"), QString()},
                {QStringLiteral("formatKey"), QStringLiteral("firmware.fdt")},
                {QStringLiteral("architecture"), QString()},
            });
        }
        for (const PlatformTopologyEdgeRecord &e : r.topologyEdges) {
            if (bootCap++ >= 9000)
                break;
            bootRows.append(QVariantMap{
                {QStringLiteral("index"), bootRows.size()},
                {QStringLiteral("rowKind"), QStringLiteral("topology-edge")},
                {QStringLiteral("id"), QStringLiteral("topoedge:%1").arg(e.index)},
                {QStringLiteral("fromId"), e.fromId},
                {QStringLiteral("toId"), e.toId},
                {QStringLiteral("name"), e.kind},
                {QStringLiteral("detail"), (e.property.isEmpty() ? QString() : trApp("property=%1 · ").arg(e.property)) + e.detail},
                {QStringLiteral("evidence"), researchEvidenceKey(e.evidence)},
                {QStringLiteral("resolved"), true},
                {QStringLiteral("property"), e.property},
                {QStringLiteral("formatKey"), QString()},
                {QStringLiteral("architecture"), QString()},
            });
        }
        int dtCap = 0;
        for (int ti = 0; ti < r.deviceTrees.size(); ++ti) {
            const DeviceTreeDocument &dt = r.deviceTrees.at(ti);
            const QString artifactId = r.deviceTreeArtifacts.value(ti);
            for (const DtNode &n : dt.nodes) {
                if (dtCap++ >= 6000)
                    break;
                QString kind = QStringLiteral("node");
                for (const PlatformTopologyNodeRecord &t : r.topologyNodes) {
                    if (t.dtNodeIndex == n.index && t.sourceArtifactId == artifactId) {
                        kind = t.kind;
                        break;
                    }
                }
                QStringList props;
                for (const DtProperty &prop : n.properties) {
                    props << prop.name + QLatin1Char('=') + prop.valueSummary.left(240);
                    if (props.size() >= 24 || props.join(QStringLiteral("; ")).size() > 1800)
                        break;
                }
                dtRows.append(QVariantMap{
                    {QStringLiteral("index"), dtRows.size()},
                    {QStringLiteral("treeIndex"), ti},
                    {QStringLiteral("nodeIndex"), n.index},
                    {QStringLiteral("path"), n.path},
                    {QStringLiteral("name"), n.name.isEmpty() ? QStringLiteral("/") : n.name},
                    {QStringLiteral("depth"), n.depth},
                    {QStringLiteral("kind"), kind},
                    {QStringLiteral("label"), n.model.isEmpty() ? (n.compatible.isEmpty() ? QString() : n.compatible.front()) : n.model},
                    {QStringLiteral("compatible"), n.compatible.join(QStringLiteral(", "))},
                    {QStringLiteral("properties"), props.join(QStringLiteral("; ")).left(2200)},
                    {QStringLiteral("phandle"), n.phandle ? QStringLiteral("0x%1").arg(*n.phandle, 0, 16) : QString()},
                });
            }
        }
        for (const ExecutableResearchRecord &ex : r.executables.mid(0, 2000)) {
            const ExecutableInfo &e = ex.info;
            execRows.append(QVariantMap{
                {QStringLiteral("index"), ex.index},
                {QStringLiteral("path"), ex.path},
                {QStringLiteral("format"), e.format},
                {QStringLiteral("formatKey"), e.formatKey},
                {QStringLiteral("arch"), e.arch},
                {QStringLiteral("bits"), e.bits},
                {QStringLiteral("endianness"), e.endianness},
                {QStringLiteral("entryPoint"), QStringLiteral("0x%1").arg(e.entryPoint, 0, 16)},
                {QStringLiteral("loadInfo"), e.hasImageBase ? trApp("base=0x%1").arg(e.imageBase, 0, 16) : trApp("base unspecified")},
                {QStringLiteral("ghidraLanguageHint"), ex.ghidraLanguageHint},
                {QStringLiteral("ghidraCompilerHint"), ex.ghidraCompilerHint},
                {QStringLiteral("segments"), static_cast<int>(e.segments.size())},
                {QStringLiteral("sections"), static_cast<int>(e.sections.size())},
                {QStringLiteral("imports"), static_cast<int>(e.imports.size())},
                {QStringLiteral("exports"), static_cast<int>(e.exports.size())},
                {QStringLiteral("abi"), ex.abiLabel},
                {QStringLiteral("compilerComment"), ex.compilerComment},
                {QStringLiteral("sha256"), ex.sha256},
            });
        }
    }
    researchArtifactModel_->setRecords(artifactRows);
    researchRangeModel_->setRecords(rangeRows);
    researchBootModel_->setRecords(bootRows);
    researchDeviceTreeModel_->setRecords(dtRows);
    researchExecutableModel_->setRecords(execRows);
    emit researchWorkspaceChanged();
}

void AppController::runEmbeddedResearch()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->fileSource_) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before running embedded research."));
        return;
    }
    if (doc->researchState_ == QStringLiteral("running"))
        return;
    auto source = doc->fileSource_;
    const QString tag = QStringLiteral("embeddedresearch:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->researchState_ = QStringLiteral("running");
    doc->researchError_.clear();
    refreshResearchWorkspace();
    auto result = std::make_shared<EmbeddedResearchResult>();
    startJob(trApp("Embedded layout, device-tree and boot-chain research"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(8, trApp("Probing bounded artifacts and regions..."));
                 EmbeddedResearchOptions opts;
                 *result = analyzeEmbeddedResearch(source, opts, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(8.0 + 86.0 * static_cast<double>(done) / static_cast<double>(total)) : 94,
                            trApp("Building address ranges, device-tree semantics and boot-chain evidence..."));
                 });
                 report(100, trApp("Embedded research complete")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->research_ = *result;
                 ptr->researchState_ = result->ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->researchError_ = result->ok ? QString() : result->error;
                 if (activeDocument() == ptr.data())
                     refreshResearchWorkspace();
                 recordTimeline(QStringLiteral("embedded"),
                                trApp("Embedded research and boot-chain model completed"),
                                trApp("%1 · %2 artifact(s) · %3 range(s) · %4 boot component(s)")
                                    .arg(result->formatKey).arg(result->artifacts.size()).arg(result->addressRanges.size()).arg(result->bootComponents.size()));
                 showMessage(result->ok ? QStringLiteral("info") : QStringLiteral("warning"),
                             result->ok ? trApp("Embedded research finished: %1").arg(result->summary) : result->error);
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->researchState_ = QStringLiteral("failed");
                 ptr->researchError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Embedded research cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshResearchWorkspace();
                 updateInspector(); });
}

void AppController::cancelEmbeddedResearch()
{
    if (ImageDocument *doc = activeDocument())
        cancelJobsByTag(QStringLiteral("embeddedresearch:%1").arg(doc->docId));
}

bool AppController::extractEmbeddedToPath(const QString &parentDir)
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->embedded_.ok || doc->embeddedState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run embedded format analysis before extracting filesystems."));
        return false;
    }
    if (parentDir.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("No extraction destination parent directory was selected."));
        return false;
    }
    const QString tag = QStringLiteral("extractembed:%1").arg(doc->docId);
    cancelJobsByTag(tag);
    const QPointer<ImageDocument> ptr(doc);
    const EmbeddedImageResult imageCopy = doc->embedded_;
    const QString label = doc->name_;
    const QString imageSha = doc->sha256_;
    auto result = std::make_shared<EmbeddedExtractionResult>();
    startJob(trApp("Extract embedded filesystems"), tag, [result, imageCopy, parentDir, label](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Extracting bounded filesystem entries to a new directory..."));
                 EmbeddedExtractionOptions opts;
                 *result = extractEmbeddedFilesystem(imageCopy, parentDir, label, opts, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(10.0 + 85.0 * static_cast<double>(done) / static_cast<double>(total)) : 95,
                            trApp("Writing safe extracted files..."));
                 });
                 report(100, trApp("Embedded filesystem extraction finished")); }, [this, ptr, result, imageSha]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->lastEmbeddedExtraction_ = *result;
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 if (result->ok) {
                     recordTimeline(QStringLiteral("export"), trApp("Extracted embedded filesystems"),
                                    trApp("%1 file(s), %2 directory(ies), %3 symlink(s) metadata-only -> %4")
                                        .arg(result->filesWritten).arg(result->directoriesCreated).arg(result->skippedSymlinks).arg(result->destination));
                     showMessage(QStringLiteral("info"), trApp("Extracted %1 file(s) (%2 bytes) to %3; %4 symlink(s) and %5 special file(s) were recorded as metadata only.")
                                                           .arg(result->filesWritten).arg(result->bytesWritten).arg(result->destination)
                                                           .arg(result->skippedSymlinks).arg(result->skippedSpecial));
                 } else {
                     showMessage(QStringLiteral("error"), result->error.isEmpty() ? trApp("Embedded filesystem extraction failed.") : result->error);
                 }
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 EmbeddedExtractionResult fail;
                 fail.error = error == QStringLiteral("__fs_cancelled__") ? trApp("Embedded extraction cancelled; temporary workspace removed.") : error;
                 fail.cancelled = error == QStringLiteral("__fs_cancelled__");
                 ptr->lastEmbeddedExtraction_ = fail;
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 updateInspector(); });
    return true;
}

void AppController::extractEmbeddedDialog()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->embeddedState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run embedded format analysis before extracting filesystems."));
        return;
    }
    const QString parent = chooseDirectory(trApp("Select destination parent directory for safe extraction"), QDir::homePath());
    if (parent.isEmpty())
        return;
    extractEmbeddedToPath(parent);
}

void AppController::navigateEmbeddedNodeToHex(int nodeIndex)
{
    ImageDocument *doc = activeDocument();
    if (!doc || nodeIndex < 0 || nodeIndex >= static_cast<int>(doc->embedded_.nodes.size())) {
        showMessage(QStringLiteral("warning"), trApp("Select a valid embedded node to inspect in Hex view."));
        return;
    }
    const EmbeddedNode &node = doc->embedded_.nodes[static_cast<size_t>(nodeIndex)];
    if (!node.content || node.content->size == 0) {
        showMessage(QStringLiteral("info"), trApp("Embedded node '%1' has no materialized byte content (link/special/directory metadata only).").arg(node.path.isEmpty() ? node.name : node.path));
        return;
    }
    QString err;
    const uint64_t maxBytes = 64ULL * 1024 * 1024;
    const QByteArray bytes = readEmbeddedNodeAll(node, &err, CancellationToken{}, maxBytes);
    if (!err.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("Embedded node content could not be read within bounds: %1").arg(err));
        return;
    }
    const QString provenance = trApp("Embedded node '%1' content (%2); %3").arg(node.path.isEmpty() ? node.name : node.path, node.derived ? trApp("decoded/derived bytes, not original physical bytes") : trApp("mapped slice; not original whole image"), node.provenance);
    auto source = std::make_shared<VectorByteSource>(bytes, provenance.toStdString());
    doc->setHexSource(source, provenance, true, 0);
    doc->setHexHighlight(0, static_cast<uint64_t>(bytes.size()));
    doc->hexProvenance_ = provenance;
    doc->hexDerived_ = true;
    hexSelStart_ = 0;
    hexSelLength_ = static_cast<uint64_t>(bytes.size());
    setCurrentPage(QStringLiteral("hex"));
    refreshHexInspection();
    updateInspector();
    showMessage(QStringLiteral("info"), trApp("Loaded embedded node '%1' (%2 bytes) into Hex view as read-only derived content; original image bytes remain unchanged.")
                                            .arg(node.path.isEmpty() ? node.name : node.path)
                                            .arg(bytes.size()));
}

void AppController::exportEmbeddedSbomDialog(const QString &format)
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->embeddedComponentsState_ != QStringLiteral("done") || !doc->embeddedComponents_.ok) {
        showMessage(QStringLiteral("warning"), trApp("Run embedded Linux/content analysis before exporting an embedded component SBOM."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    QString ext = QStringLiteral("json");
    if (fmt == QStringLiteral("spdx"))
        ext = QStringLiteral("spdx.json");
    else if (fmt == QStringLiteral("cyclonedx"))
        ext = QStringLiteral("cdx.json");
    const QString path = chooseSaveFile(trApp("Export embedded %1 SBOM").arg(fmt),
                                        QDir::home().filePath(QFileInfo(doc->name_).completeBaseName() + QStringLiteral("_embedded_sbom.") + ext),
                                        trApp("JSON SBOM documents (*.json)"));
    if (path.isEmpty())
        return;
    exportEmbeddedSbomToPath(format, path);
}

void AppController::exportEmbeddedSbomToPath(const QString &format, const QString &path)
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->embeddedComponentsState_ != QStringLiteral("done") || !doc->embeddedComponents_.ok) {
        showMessage(QStringLiteral("warning"), trApp("Run embedded Linux/content analysis before exporting an embedded component SBOM."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    QByteArray bytes;
    QString err;
    QString key;
    if (fmt == QStringLiteral("spdx")) {
        key = QStringLiteral("embedded-spdx");
        bytes = exportSpdxSbom(doc->embeddedComponents_, doc->name_, doc->sha256_, SbomOptions{});
        if (!validateSpdxSbom(bytes, &err)) {
            showMessage(QStringLiteral("error"), trApp("Generated embedded SPDX SBOM failed validation: %1").arg(err));
            return;
        }
    } else if (fmt == QStringLiteral("cyclonedx")) {
        key = QStringLiteral("embedded-cyclonedx");
        bytes = exportCycloneDxSbom(doc->embeddedComponents_, doc->name_, doc->sha256_, SbomOptions{});
        if (!validateCycloneDxSbom(bytes, &err)) {
            showMessage(QStringLiteral("error"), trApp("Generated embedded CycloneDX SBOM failed validation: %1").arg(err));
            return;
        }
    } else if (fmt == QStringLiteral("json")) {
        key = QStringLiteral("embedded-components");
        bytes = QJsonDocument(componentInventoryToJson(doc->embeddedComponents_, doc->name_, doc->sha256_)).toJson(QJsonDocument::Indented);
    } else {
        showMessage(QStringLiteral("warning"), trApp("Unsupported embedded SBOM format '%1'. Use spdx, cyclonedx or json.").arg(format));
        return;
    }
    if (!writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("Embedded SBOM export failed: %1").arg(err));
        return;
    }
    if (ProjectStore *docStore = storeForDocument(doc)) {
        QString dbErr;
        docStore->addExportRecord(doc->sha256_, key, path, &dbErr);
        refreshProjectModels();
    }
    recordTimeline(QStringLiteral("export"), trApp("Exported %1 SBOM").arg(key), path);
    showMessage(QStringLiteral("info"), trApp("Exported %1 embedded SBOM (%2 bytes) to %3").arg(key).arg(bytes.size()).arg(path));
}

void AppController::refreshCryptoModels()
{
    ImageDocument *doc = activeDocument();
    cryptoInfo_.clear();
    cryptoInfo_.insert(QStringLiteral("state"), doc ? doc->cryptoState_ : QStringLiteral("idle"));
    cryptoInfo_.insert(QStringLiteral("error"), doc ? doc->cryptoError_ : QString());
    QList<QVariantMap> rows;
    if (doc) {
        const CryptoImageVerificationResult &r = doc->cryptoVerification_;
        cryptoInfo_.insert(QStringLiteral("summary"), r.summary);
        cryptoInfo_.insert(QStringLiteral("ok"), r.ok);
        cryptoInfo_.insert(QStringLiteral("certificateCount"), static_cast<int>(r.certificates.size()));
        cryptoInfo_.insert(QStringLiteral("verifiedTrustedCount"), r.verifiedTrustedCount);
        cryptoInfo_.insert(QStringLiteral("verifiedUntrustedCount"), r.verifiedUntrustedCount);
        cryptoInfo_.insert(QStringLiteral("invalidCount"), r.invalidCount);
        cryptoInfo_.insert(QStringLiteral("unsupportedOrMalformedCount"), r.unsupportedOrMalformedCount);
        cryptoInfo_.insert(QStringLiteral("warnings"), r.warnings);
        int idx = 0;
        for (const CryptoCertificateReport &c : r.certificates) {
            if (rows.size() >= 512)
                break;
            const CertificateVerificationResult &v = c.verification;
            const QString errors = v.errors.join(QStringLiteral(" · "));
            const QString warnings = v.warnings.join(QStringLiteral(" · "));
            rows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("source"), c.source},
                {QStringLiteral("state"), cryptoEvidenceStateKey(v.state)},
                {QStringLiteral("stateLabel"), cryptoEvidenceStateLabel(v.state)},
                {QStringLiteral("subject"), v.subject},
                {QStringLiteral("issuer"), v.issuer},
                {QStringLiteral("sha256"), v.sha256},
                {QStringLiteral("signatureValid"), v.signatureValid},
                {QStringLiteral("chainTrusted"), v.chainTrusted},
                {QStringLiteral("validityOk"), v.validityOk},
                {QStringLiteral("errors"), errors},
                {QStringLiteral("warnings"), warnings},
                {QStringLiteral("search"), c.source + QLatin1Char(' ') + cryptoEvidenceStateKey(v.state) + QLatin1Char(' ') + v.subject + QLatin1Char(' ') + v.issuer + QLatin1Char(' ') + errors},
            });
        }
    }
    cryptoModel_->setRecords(rows);
    emit cryptoChanged();
}

void AppController::verifySecurityCertificatesDialog()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->securityInventoryState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run the UEFI security inventory before verifying certificates."));
        return;
    }
    const QString path = chooseOpenFile(trApp("Select explicit trust anchor certificate"), QDir::homePath(),
                                        trApp("PEM/DER certificates (*.pem *.crt *.cer *.der);;All files (*)"));
    if (path.isEmpty())
        return;
    verifySecurityCertificatesWithAnchor(path);
}

void AppController::verifySecurityCertificatesWithAnchor(const QString &anchorPath)
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->securityInventoryState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run the UEFI security inventory before verifying certificates."));
        return;
    }
    if (doc->cryptoState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("Certificate verification is already running for this image."));
        return;
    }
    auto inventory = std::make_shared<SecurityInventoryResult>(doc->securityInventory_);
    const QString tag = QStringLiteral("crypto:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->cryptoState_ = QStringLiteral("running");
    doc->cryptoError_.clear();
    refreshCryptoModels();
    auto result = std::make_shared<CryptoImageVerificationResult>();
    startJob(trApp("Offline certificate verification"), tag, [result, inventory, anchorPath](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Loading explicit trust anchors and verifying certificate signatures/chains..."));
                 CryptoVerifyOptions opts;
                 if (!anchorPath.trimmed().isEmpty())
                     opts.trustAnchorPaths = {anchorPath};
                 *result = verifyImageCertificates(*inventory, {}, opts, token);
                 report(100, trApp("Certificate verification finished")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->cryptoVerification_ = *result;
                 ptr->cryptoState_ = result->ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->cryptoError_ = result->ok ? QString() : result->error;
                 if (activeDocument() == ptr.data())
                     refreshCryptoModels();
                 recordTimeline(QStringLiteral("security"), trApp("Offline certificate verification completed"),
                                trApp("%1 trusted · %2 valid-untrusted · %3 invalid/chain-failed")
                                    .arg(result->verifiedTrustedCount).arg(result->verifiedUntrustedCount).arg(result->invalidCount));
                 showMessage(QStringLiteral("info"), trApp("Certificate verification: %1").arg(result->summary));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->cryptoState_ = QStringLiteral("failed");
                 ptr->cryptoError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Certificate verification cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshCryptoModels();
                 updateInspector(); });
}

void AppController::cancelCryptoVerification()
{
    if (ImageDocument *doc = activeDocument())
        cancelJobsByTag(QStringLiteral("crypto:%1").arg(doc->docId));
}

void AppController::refreshDependencyModels()
{
    ImageDocument *doc = activeDocument();
    dependencyInfo_.clear();
    dependencyInfo_.insert(QStringLiteral("state"), doc ? doc->dependencyState_ : QStringLiteral("idle"));
    dependencyInfo_.insert(QStringLiteral("error"), doc ? doc->dependencyError_ : QString());
    QList<QVariantMap> rows;
    if (doc) {
        const FirmwareDependencyResult &d = doc->dependencies_;
        dependencyInfo_.insert(QStringLiteral("summary"), d.summary);
        dependencyInfo_.insert(QStringLiteral("moduleCount"), d.moduleCount);
        dependencyInfo_.insert(QStringLiteral("depexModuleCount"), d.depexModuleCount);
        dependencyInfo_.insert(QStringLiteral("validDepexCount"), d.validDepexCount);
        dependencyInfo_.insert(QStringLiteral("completeDepexCount"), d.completeDepexCount);
        dependencyInfo_.insert(QStringLiteral("resolvedDependencyEdges"), d.resolvedDependencyEdges);
        dependencyInfo_.insert(QStringLiteral("unresolvedReferenceCount"), d.unresolvedReferenceCount);
        dependencyInfo_.insert(QStringLiteral("cycleCount"), d.cycleCount);
        dependencyInfo_.insert(QStringLiteral("limitation"), d.limitation);
        dependencyInfo_.insert(QStringLiteral("warnings"), d.warnings);
        int idx = 0;
        for (const DependencyModule &m : d.modules) {
            if (rows.size() >= 1200)
                break;
            const QString depexState = !m.hasDepex ? QStringLiteral("none") : m.depexValid ? (m.depexComplete ? QStringLiteral("valid-complete") : QStringLiteral("valid-partial"))
                                                                                           : QStringLiteral("invalid-partial");
            const QString expressions = m.depexExpressions.join(QStringLiteral(" | "));
            const QString resolved = m.resolvedDependencyGuids.join(QStringLiteral(", "));
            const QString unresolved = m.unresolvedReferenceGuids.join(QStringLiteral(", "));
            rows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("guid"), m.guid},
                {QStringLiteral("name"), m.name},
                {QStringLiteral("fileTypeKey"), m.fileTypeKey},
                {QStringLiteral("moduleRole"), m.moduleRole},
                {QStringLiteral("depexState"), depexState},
                {QStringLiteral("hasDepex"), m.hasDepex},
                {QStringLiteral("depexValid"), m.depexValid},
                {QStringLiteral("depexComplete"), m.depexComplete},
                {QStringLiteral("expressions"), expressions},
                {QStringLiteral("resolved"), resolved},
                {QStringLiteral("unresolved"), unresolved},
                {QStringLiteral("warnings"), m.warnings.join(QStringLiteral(" · "))},
                {QStringLiteral("search"), m.name + QLatin1Char(' ') + m.guid + QLatin1Char(' ') + m.fileTypeKey + QLatin1Char(' ') + m.moduleRole + QLatin1Char(' ') + depexState + QLatin1Char(' ') + expressions},
            });
        }
    }
    dependencyModel_->setRecords(rows);
    emit dependencyChanged();
}

void AppController::runDependencyAnalysis()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->image_ || !doc->image_->root) {
        showMessage(QStringLiteral("warning"), trApp("Open a parsed UEFI firmware image before running dependency analysis."));
        return;
    }
    if (doc->dependencyState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("UEFI dependency analysis is already running for this image."));
        return;
    }
    auto image = doc->image_;
    const QString tag = QStringLiteral("dependencies:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->dependencyState_ = QStringLiteral("running");
    doc->dependencyError_.clear();
    refreshDependencyModels();
    auto result = std::make_shared<FirmwareDependencyResult>();
    startJob(trApp("UEFI dependency and boot-stage analysis"), tag, [result, image](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Parsing dependency expressions and resolving static module references..."));
                 *result = analyzeFirmwareDependencies(*image, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(10.0 + 85.0 * static_cast<double>(done) / static_cast<double>(total)) : 95,
                            trApp("Analyzing dependency expressions..."));
                 });
                 report(100, trApp("UEFI dependency analysis complete")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->dependencies_ = *result;
                 ptr->dependencyState_ = result->ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->dependencyError_ = result->ok ? QString() : result->error;
                 if (activeDocument() == ptr.data()) {
                     refreshDependencyModels();
                     if (currentPage_ == QStringLiteral("relationships") || currentPage_ == QStringLiteral("graph"))
                         refreshRelationshipGraph();
                 }
                 recordTimeline(QStringLiteral("dependencies"), trApp("UEFI dependency analysis completed"),
                                result->summary.left(300));
                 showMessage(result->ok ? QStringLiteral("info") : QStringLiteral("warning"),
                             result->ok ? result->summary : result->error);
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->dependencyState_ = QStringLiteral("failed");
                 ptr->dependencyError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("UEFI dependency analysis cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshDependencyModels();
                 updateInspector(); });
}

void AppController::cancelDependencyAnalysis()
{
    if (ImageDocument *doc = activeDocument())
        cancelJobsByTag(QStringLiteral("dependencies:%1").arg(doc->docId));
}

void AppController::setBundleInspection(const InvestigationBundleInspection &inspection)
{
    investigationBundleInfo_ = investigationBundleInspectionToJson(inspection).toVariantMap();
    investigationBundleInfo_.insert(QStringLiteral("state"), inspection.ok ? QStringLiteral("done") : QStringLiteral("failed"));
    emit bundleChanged();
}

bool AppController::exportInvestigationBundleToPath(const QString &path)
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->image_) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before exporting an investigation bundle."));
        return false;
    }
    if (path.trimmed().isEmpty())
        return false;
    struct BundleSnapshot {
        std::shared_ptr<FirmwareImage> image;
        EmbeddedImageResult embedded;
        EmbeddedAnalysisResult embeddedAnalysis;
        ComponentInventoryResult embeddedComponents;
        SecurityInventoryResult security;
        ComponentInventoryResult components;
        CryptoImageVerificationResult crypto;
        FirmwareDependencyResult dependencies;
        std::vector<Finding> findings;
        QString path;
        QString name;
        QString sha;
        uint64_t size = 0;
        QString formatKey;
        QString formatLabel;
    };
    auto snap = std::make_shared<BundleSnapshot>();
    snap->image = doc->image_;
    snap->embedded = doc->embedded_;
    snap->embeddedAnalysis = doc->embeddedAnalysis_;
    snap->embeddedComponents = doc->embeddedComponents_;
    snap->security = doc->securityInventory_;
    snap->components = doc->componentInventory_;
    snap->crypto = doc->cryptoVerification_;
    snap->dependencies = doc->dependencies_;
    snap->findings = doc->findings_;
    snap->path = doc->path_;
    snap->name = doc->name_;
    snap->sha = doc->sha256_;
    snap->size = doc->image_->imageSize;
    snap->formatKey = doc->embedded_.ok ? doc->embedded_.formatKey : doc->image_->detection.id;
    snap->formatLabel = doc->embedded_.ok ? doc->embedded_.formatLabel : doc->image_->detection.description;
    const bool hasSecurity = doc->securityInventoryState_ == QStringLiteral("done") && doc->securityInventory_.ok;
    const bool hasComponents = doc->componentInventoryState_ == QStringLiteral("done") && doc->componentInventory_.ok;
    const bool hasEmbedded = doc->embeddedState_ == QStringLiteral("done") && doc->embedded_.ok;
    const bool hasEmbeddedAnalysis = doc->embeddedAnalysisState_ == QStringLiteral("done") && doc->embeddedAnalysis_.ok;
    const bool hasEmbeddedComponents = doc->embeddedComponentsState_ == QStringLiteral("done") && doc->embeddedComponents_.ok;
    const bool hasCrypto = doc->cryptoState_ == QStringLiteral("done") && doc->cryptoVerification_.ok;
    const bool hasDeps = doc->dependencyState_ == QStringLiteral("done") && doc->dependencies_.ok;
    const QString tag = QStringLiteral("bundle:%1").arg(doc->docId);
    cancelJobsByTag(tag);
    investigationBundleInfo_.clear();
    investigationBundleInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    emit bundleChanged();
    auto exported = std::make_shared<InvestigationBundleInspection>();
    auto byteCount = std::make_shared<qsizetype>(0);
    startJob(trApp("Export investigation bundle"), tag, [snap, path, exported, byteCount, hasSecurity, hasComponents, hasEmbedded, hasEmbeddedAnalysis, hasEmbeddedComponents, hasCrypto, hasDeps](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(15, trApp("Assembling bounded metadata and evidence links..."));
                 InvestigationBundleInputs in;
                 in.imageLabel = snap->name;
                 in.imagePath = snap->path;
                 in.imageSha256 = snap->sha;
                 in.imageSize = snap->size;
                 in.formatKey = snap->formatKey;
                 in.formatLabel = snap->formatLabel;
                 in.firmware = snap->image.get();
                 in.security = hasSecurity ? &snap->security : nullptr;
                 in.components = hasComponents ? &snap->components : nullptr;
                 in.embedded = hasEmbedded ? &snap->embedded : nullptr;
                 in.embeddedAnalysis = hasEmbeddedAnalysis ? &snap->embeddedAnalysis : nullptr;
                 in.embeddedComponents = hasEmbeddedComponents ? &snap->embeddedComponents : nullptr;
                 in.crypto = hasCrypto ? &snap->crypto : nullptr;
                 in.dependencies = hasDeps ? &snap->dependencies : nullptr;
                 in.findings = &snap->findings;
                 const QJsonObject bundle = buildInvestigationBundle(in, token);
                 const QByteArray bytes = serializeInvestigationBundle(bundle);
                 token.throwIfCancelled();
                 report(75, trApp("Writing bounded investigation bundle..."));
                 QString err;
                 if (!writeInvestigationBundleFile(path, bytes, false, &err))
                     throw std::runtime_error(err.toStdString());
                 *byteCount = bytes.size();
                 *exported = inspectInvestigationBundle(bytes, &err);
                 if (!exported->ok)
                     throw std::runtime_error(err.toStdString());
                 report(100, trApp("Investigation bundle exported")); }, [this, exported, byteCount, path]() {
                 setBundleInspection(*exported);
                 investigationBundleInfo_.insert(QStringLiteral("outputPath"), QFileInfo(path).absoluteFilePath());
                 investigationBundleInfo_.insert(QStringLiteral("bytes"), static_cast<double>(*byteCount));
                 emit bundleChanged();
                 recordTimeline(QStringLiteral("export"), trApp("Exported investigation bundle"),
                                trApp("%1 evidence link(s) · %2 byte(s)").arg(exported->evidenceCount).arg(*byteCount));
                 showMessage(QStringLiteral("info"), trApp("Exported investigation bundle (%1 bytes, %2 evidence link(s)) to %3; no firmware bytes were embedded.")
                                                       .arg(*byteCount).arg(exported->evidenceCount).arg(path));
                 updateInspector(); }, [this](const QString &error) {
                 investigationBundleInfo_.clear();
                 investigationBundleInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
                 investigationBundleInfo_.insert(QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? trApp("Investigation bundle export cancelled.") : error);
                 emit bundleChanged();
                 showMessage(QStringLiteral("error"), investigationBundleInfo_.value(QStringLiteral("error")).toString()); });
    return true;
}

void AppController::exportInvestigationBundleDialog()
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before exporting an investigation bundle."));
        return;
    }
    const QString path = chooseSaveFile(trApp("Export investigation bundle (metadata only)"),
                                        QDir::home().filePath(QFileInfo(doc->name_).completeBaseName() + QStringLiteral("_investigation.bundle.json")),
                                        trApp("JSON investigation bundles (*.json)"));
    if (path.isEmpty())
        return;
    exportInvestigationBundleToPath(path);
}

bool AppController::inspectInvestigationBundlePath(const QString &path)
{
    if (path.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("No investigation bundle path was selected."));
        return false;
    }
    const InvestigationBundleInspection inspection = readInvestigationBundleFile(path);
    setBundleInspection(inspection);
    if (inspection.ok) {
        recordTimeline(QStringLiteral("bundle"), trApp("Inspected investigation bundle"),
                       trApp("%1 evidence link(s) · source %2").arg(inspection.evidenceCount).arg(inspection.sourceLabel.left(100)));
        showMessage(QStringLiteral("info"), trApp("Investigation bundle is structurally valid: %1 evidence link(s), %2 component(s), %3 finding(s); inspection does not extract or execute content.")
                                                .arg(inspection.evidenceCount)
                                                .arg(inspection.componentCount)
                                                .arg(inspection.findingCount));
    } else {
        showMessage(QStringLiteral("error"), trApp("Investigation bundle inspection failed: %1").arg(inspection.error));
    }
    return inspection.ok;
}

void AppController::inspectInvestigationBundleDialog()
{
    const QString path = chooseOpenFile(trApp("Select investigation bundle to inspect"), QDir::homePath(),
                                        trApp("JSON investigation bundles (*.json);;All files (*)"));
    if (path.isEmpty())
        return;
    inspectInvestigationBundlePath(path);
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
    inputs.aml = doc->amlState_ == QStringLiteral("done") ? &doc->aml_ : nullptr;
    inputs.security = doc->securityInventoryState_ == QStringLiteral("done") ? &doc->securityInventory_ : nullptr;
    inputs.components = doc->componentInventoryState_ == QStringLiteral("done") ? &doc->componentInventory_ : nullptr;
    inputs.dependencies = doc->dependencyState_ == QStringLiteral("done") ? &doc->dependencies_ : nullptr;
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
    if (ProjectStore *docStore = storeForDocument(doc)) {
        QString err;
        for (const ProjectBookmark &b : docStore->bookmarks(doc->projectImageId, &err)) {
            if (!b.nodeKey.isEmpty())
                inputs.annotations[b.nodeKey].append(b.label.isEmpty() ? trApp("Bookmark") : b.label);
        }
        for (const ProjectNote &n : docStore->notes(doc->projectImageId, &err)) {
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
    ProjectStore *docStore = storeForDocument(doc);
    if (!docStore) {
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
    if (!docStore->addNote(doc->projectImageId, inspectorKey_, trimmed, &err)) {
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
            if (ProjectStore *docStore = storeForDocument(doc)) {
                QString err;
                for (const ProjectBookmark &b : docStore->bookmarks(doc->projectImageId, &err)) {
                    if (b.nodeKey == inspectorKey_) {
                        docStore->removeBookmark(b.id, &err);
                        break;
                    }
                }
            }
        } else {
            marks.insert(inspectorKey_);
            if (ProjectStore *docStore = storeForDocument(doc)) {
                QString err;
                if (!docStore->addBookmark(doc->projectImageId, inspectorKey_, doc->treeModel_->nodeInfo(doc->treeModel_->currentNodeId()).value(QStringLiteral("name")).toString(), &err))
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
    uint64_t start = node->sourceOffset;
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
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before saving search queries."));
        return;
    }
    if (lastHexQuery_.trimmed().isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Run a hex search before saving it."));
        return;
    }
    QString err;
    const QString name = trApp("Hex search: %1").arg(lastHexQuery_.left(40));
    if (!projectStore().addSavedSearch(name, lastHexQuery_, lastHexMode_.isEmpty() ? QStringLiteral("hex") : lastHexMode_, &err)) {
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
                 if (activeDocument() == ptr.data()) {
                     refreshAmlModels();
                     refreshSecurityInventoryModels();
                     refreshComponentInventoryModels();
                     updateAcpiAslText();
                     emit acpiAslChanged();
                 }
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

QVariantList AppController::ghidraBatchProfilesFromSettings() const
{
    QVariantList profiles;
    const QString raw = settings_.value(QStringLiteral("ghidra/batchProfiles")).toString();
    if (!raw.isEmpty()) {
        const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8());
        if (doc.isArray()) {
            for (const QJsonValue &v : doc.array()) {
                const QJsonObject o = v.toObject();
                const QString name = o.value(QStringLiteral("name")).toString().trimmed().left(64);
                if (name.isEmpty())
                    continue;
                QVariantMap m;
                m.insert(QStringLiteral("name"), name);
                const QString params = o.contains(QStringLiteral("analysisParameters"))
                                           ? o.value(QStringLiteral("analysisParameters")).toString()
                                           : QStringLiteral("default");
                m.insert(QStringLiteral("analysisParameters"), params.trimmed().isEmpty() ? QStringLiteral("default") : params.trimmed().left(128));
                m.insert(QStringLiteral("maxConcurrency"), std::clamp(o.contains(QStringLiteral("maxConcurrency")) ? o.value(QStringLiteral("maxConcurrency")).toInt() : 2, 1, 4));
                m.insert(QStringLiteral("timeoutMs"), std::clamp(o.contains(QStringLiteral("timeoutMs")) ? o.value(QStringLiteral("timeoutMs")).toInt() : 300000, 1000, 3600000));
                m.insert(QStringLiteral("analysisTimeoutSec"), std::clamp(o.contains(QStringLiteral("analysisTimeoutSec")) ? o.value(QStringLiteral("analysisTimeoutSec")).toInt() : 180, 5, 3600));
                m.insert(QStringLiteral("useCache"), o.contains(QStringLiteral("useCache")) ? o.value(QStringLiteral("useCache")).toBool() : true);
                profiles.append(m);
                if (profiles.size() >= 24)
                    break;
            }
        }
    }
    bool hasDefault = false;
    for (const QVariant &v : profiles) {
        if (v.toMap().value(QStringLiteral("name")).toString() == QStringLiteral("default"))
            hasDefault = true;
    }
    if (!hasDefault) {
        QVariantMap def;
        def.insert(QStringLiteral("name"), QStringLiteral("default"));
        def.insert(QStringLiteral("analysisParameters"), QStringLiteral("default"));
        def.insert(QStringLiteral("maxConcurrency"), 2);
        def.insert(QStringLiteral("timeoutMs"), 300000);
        def.insert(QStringLiteral("analysisTimeoutSec"), 180);
        def.insert(QStringLiteral("useCache"), true);
        profiles.prepend(def);
    }
    return profiles;
}

void AppController::persistGhidraBatchProfiles(const QVariantList &profiles)
{
    QJsonArray arr;
    for (const QVariant &v : profiles) {
        const QVariantMap m = v.toMap();
        QJsonObject o;
        o.insert(QStringLiteral("name"), m.value(QStringLiteral("name")).toString());
        o.insert(QStringLiteral("analysisParameters"), m.value(QStringLiteral("analysisParameters")).toString());
        o.insert(QStringLiteral("maxConcurrency"), m.value(QStringLiteral("maxConcurrency"), 2).toInt());
        o.insert(QStringLiteral("timeoutMs"), m.value(QStringLiteral("timeoutMs"), 300000).toInt());
        o.insert(QStringLiteral("analysisTimeoutSec"), m.value(QStringLiteral("analysisTimeoutSec"), 180).toInt());
        o.insert(QStringLiteral("useCache"), m.value(QStringLiteral("useCache"), true).toBool());
        arr.append(o);
    }
    settings_.setValue(QStringLiteral("ghidra/batchProfiles"), QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Compact)));
    settings_.sync();
}

void AppController::setGhidraBatchHistorySearch(const QString &text)
{
    const QString bounded = text.trimmed().left(128);
    if (ghidraBatchHistorySearch_ == bounded)
        return;
    ghidraBatchHistorySearch_ = bounded;
    refreshGhidraBatchHistoryModel();
}

void AppController::refreshGhidraBatchHistoryModel()
{
    if (!ghidraBatchHistoryModel_)
        return;
    QList<QVariantMap> rows;
    int idx = 0;
    const QString needle = ghidraBatchHistorySearch_.trimmed();
    for (const QVariant &v : ghidraBatchHistory_) {
        const QVariantMap m = v.toMap();
        if (!needle.isEmpty()) {
            const QString hay = QStringLiteral("%1 %2 %3 %4 %5")
                                    .arg(m.value(QStringLiteral("imageLabel")).toString(),
                                         m.value(QStringLiteral("profileName")).toString(),
                                         m.value(QStringLiteral("summary")).toString(),
                                         m.value(QStringLiteral("state")).toString(),
                                         m.value(QStringLiteral("detail")).toString());
            if (!hay.contains(needle, Qt::CaseInsensitive))
                continue;
        }
        QVariantMap row = m;
        row.insert(QStringLiteral("index"), idx++);
        rows.append(row);
    }
    ghidraBatchHistoryModel_->setRecords(rows);
    emit ghidraBatchHistoryChanged();
}

void AppController::refreshGhidraBatchModels()
{
    if (!ghidraBatchModel_)
        return;
    ImageDocument *doc = activeDocument();
    QList<QVariantMap> rows;
    int selectionCount = 0;
    QHash<QString, QVariantMap> resultByKey;
    for (const GhidraBatchItemResult &item : ghidraBatch_.items) {
        QVariantMap m;
        m.insert(QStringLiteral("state"), item.state);
        m.insert(QStringLiteral("stateDetail"), item.stateDetail);
        m.insert(QStringLiteral("functionCount"), static_cast<int>(item.result.functions.size()));
        m.insert(QStringLiteral("cacheHit"), item.result.cacheHit);
        resultByKey.insert(item.executableName + QLatin1Char('|') + item.moduleGuid, m);
    }
    if (doc) {
        for (int i = 0; i < static_cast<int>(doc->execRecords_.size()); ++i) {
            const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(i)];
            const QString name = rec.node ? rec.node->name : doc->name_;
            const QString guid = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : QString();
            const bool selected = doc->ghidraBatchSelection_.contains(i);
            if (selected)
                ++selectionCount;
            const QVariantMap last = resultByKey.value((name.isEmpty() ? doc->name_ : name) + QLatin1Char('|') + guid);
            rows.append(QVariantMap{
                {QStringLiteral("index"), i},
                {QStringLiteral("name"), name.isEmpty() ? (guid.isEmpty() ? trApp("Embedded executable") : guid) : name},
                {QStringLiteral("guid"), guid},
                {QStringLiteral("format"), rec.info.format},
                {QStringLiteral("arch"), rec.info.arch},
                {QStringLiteral("size"), static_cast<qulonglong>(rec.info.size)},
                {QStringLiteral("selected"), selected},
                {QStringLiteral("state"), last.value(QStringLiteral("state"))},
                {QStringLiteral("stateDetail"), last.value(QStringLiteral("stateDetail"))},
                {QStringLiteral("functionCount"), last.value(QStringLiteral("functionCount"))},
                {QStringLiteral("cacheHit"), last.value(QStringLiteral("cacheHit"))},
                {QStringLiteral("offset"), formatOffset(rec.node ? rec.node->physicalOffset : 0)},
            });
        }
    }
    ghidraBatchModel_->setRecords(rows);
    ghidraBatchInfo_.clear();
    ghidraBatchInfo_.insert(QStringLiteral("state"), ghidraBatchState_);
    ghidraBatchInfo_.insert(QStringLiteral("error"), ghidraBatchError_);
    ghidraBatchInfo_.insert(QStringLiteral("profileName"), ghidraBatchProfileName_);
    ghidraBatchInfo_.insert(QStringLiteral("maxConcurrency"), ghidraBatchConcurrency_);
    ghidraBatchInfo_.insert(QStringLiteral("useCache"), ghidraBatchUseCache_);
    ghidraBatchInfo_.insert(QStringLiteral("analysisParameters"), ghidraBatchAnalysisParameters_);
    ghidraBatchInfo_.insert(QStringLiteral("timeoutMs"), ghidraBatchTimeoutMs_);
    ghidraBatchInfo_.insert(QStringLiteral("analysisTimeoutSec"), ghidraBatchAnalysisTimeoutSec_);
    ghidraBatchInfo_.insert(QStringLiteral("selectionCount"), selectionCount);
    ghidraBatchInfo_.insert(QStringLiteral("candidateCount"), static_cast<int>(rows.size()));
    ghidraBatchInfo_.insert(QStringLiteral("succeeded"), ghidraBatch_.succeeded);
    ghidraBatchInfo_.insert(QStringLiteral("cached"), ghidraBatch_.cached);
    ghidraBatchInfo_.insert(QStringLiteral("failed"), ghidraBatch_.failed);
    ghidraBatchInfo_.insert(QStringLiteral("unsupported"), ghidraBatch_.unsupported);
    ghidraBatchInfo_.insert(QStringLiteral("cancelled"), ghidraBatch_.cancelledCount);
    ghidraBatchInfo_.insert(QStringLiteral("durationMs"), static_cast<double>(ghidraBatch_.durationMs));
    ghidraBatchInfo_.insert(QStringLiteral("summary"),
                            ghidraBatchState_ == QStringLiteral("idle")
                                ? trApp("Select one or more executable modules to run bounded-concurrency Ghidra headless analysis.")
                                : trApp("Batch %1: %2 succeeded, %3 cached, %4 failed, %5 unsupported, %6 cancelled · %7 ms")
                                      .arg(ghidraBatchState_)
                                      .arg(ghidraBatch_.succeeded)
                                      .arg(ghidraBatch_.cached)
                                      .arg(ghidraBatch_.failed)
                                      .arg(ghidraBatch_.unsupported)
                                      .arg(ghidraBatch_.cancelledCount)
                                      .arg(ghidraBatch_.durationMs));
    emit ghidraBatchChanged();
}

void AppController::setGhidraBatchModuleSelected(int execIndex, bool selected)
{
    ImageDocument *doc = activeDocument();
    if (!doc || execIndex < 0 || execIndex >= static_cast<int>(doc->execRecords_.size()))
        return;
    if (selected)
        doc->ghidraBatchSelection_.insert(execIndex);
    else
        doc->ghidraBatchSelection_.remove(execIndex);
    refreshGhidraBatchModels();
}

void AppController::selectAllGhidraBatchModules(bool selected)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    if (selected) {
        for (int i = 0; i < static_cast<int>(doc->execRecords_.size()); ++i)
            doc->ghidraBatchSelection_.insert(i);
    } else {
        doc->ghidraBatchSelection_.clear();
    }
    refreshGhidraBatchModels();
}

void AppController::setGhidraBatchConcurrency(int concurrency)
{
    ghidraBatchConcurrency_ = std::clamp(concurrency, 1, 4);
    refreshGhidraBatchModels();
}

void AppController::setGhidraBatchUseCache(bool enabled)
{
    ghidraBatchUseCache_ = enabled;
    refreshGhidraBatchModels();
}

void AppController::setGhidraBatchAnalysisParameters(const QString &parameters)
{
    ghidraBatchAnalysisParameters_ = parameters.trimmed().isEmpty() ? QStringLiteral("default") : parameters.trimmed().left(128);
    refreshGhidraBatchModels();
}

void AppController::setGhidraBatchTimeoutMs(int timeoutMs)
{
    ghidraBatchTimeoutMs_ = std::clamp(timeoutMs, 1000, 3600000);
    refreshGhidraBatchModels();
}

void AppController::setGhidraBatchAnalysisTimeoutSec(int seconds)
{
    ghidraBatchAnalysisTimeoutSec_ = std::clamp(seconds, 5, 3600);
    refreshGhidraBatchModels();
}

bool AppController::saveGhidraBatchProfile(const QString &name)
{
    const QString trimmed = name.trimmed().left(64);
    if (trimmed.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("Enter a profile name to save the Ghidra batch settings."));
        return false;
    }
    QVariantList profiles = ghidraBatchProfilesFromSettings();
    QVariantMap m;
    m.insert(QStringLiteral("name"), trimmed);
    m.insert(QStringLiteral("analysisParameters"), ghidraBatchAnalysisParameters_);
    m.insert(QStringLiteral("maxConcurrency"), ghidraBatchConcurrency_);
    m.insert(QStringLiteral("timeoutMs"), ghidraBatchTimeoutMs_);
    m.insert(QStringLiteral("analysisTimeoutSec"), ghidraBatchAnalysisTimeoutSec_);
    m.insert(QStringLiteral("useCache"), ghidraBatchUseCache_);
    bool replaced = false;
    for (int i = 0; i < profiles.size(); ++i) {
        if (profiles[i].toMap().value(QStringLiteral("name")).toString() == trimmed) {
            profiles[i] = m;
            replaced = true;
            break;
        }
    }
    if (!replaced) {
        if (profiles.size() >= 24) {
            showMessage(QStringLiteral("warning"), trApp("At most 24 Ghidra batch profiles can be stored."));
            return false;
        }
        profiles.append(m);
    }
    ghidraBatchProfiles_ = profiles;
    persistGhidraBatchProfiles(profiles);
    ghidraBatchProfileName_ = trimmed;
    refreshGhidraBatchModels();
    showMessage(QStringLiteral("info"), trApp("Saved Ghidra batch profile '%1'.").arg(trimmed));
    return true;
}

bool AppController::applyGhidraBatchProfile(const QString &name)
{
    for (const QVariant &v : ghidraBatchProfilesFromSettings()) {
        const QVariantMap m = v.toMap();
        if (m.value(QStringLiteral("name")).toString() != name)
            continue;
        ghidraBatchProfileName_ = name;
        ghidraBatchAnalysisParameters_ = m.value(QStringLiteral("analysisParameters")).toString();
        ghidraBatchConcurrency_ = std::clamp(m.value(QStringLiteral("maxConcurrency"), 2).toInt(), 1, 4);
        ghidraBatchTimeoutMs_ = std::clamp(m.value(QStringLiteral("timeoutMs"), 300000).toInt(), 1000, 3600000);
        ghidraBatchAnalysisTimeoutSec_ = std::clamp(m.value(QStringLiteral("analysisTimeoutSec"), 180).toInt(), 5, 3600);
        ghidraBatchUseCache_ = m.value(QStringLiteral("useCache"), true).toBool();
        refreshGhidraBatchModels();
        return true;
    }
    return false;
}

bool AppController::removeGhidraBatchProfile(const QString &name)
{
    if (name == QStringLiteral("default"))
        return false;
    QVariantList kept;
    bool removed = false;
    for (const QVariant &v : ghidraBatchProfilesFromSettings()) {
        if (v.toMap().value(QStringLiteral("name")).toString() == name) {
            removed = true;
            continue;
        }
        kept.append(v);
    }
    if (!removed)
        return false;
    ghidraBatchProfiles_ = kept;
    persistGhidraBatchProfiles(kept);
    if (ghidraBatchProfileName_ == name) {
        ghidraBatchProfileName_ = QStringLiteral("default");
        applyGhidraBatchProfile(QStringLiteral("default"));
    } else {
        refreshGhidraBatchModels();
    }
    return true;
}

void AppController::runGhidraBatchOnSelection()
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open a firmware image before running a Ghidra batch."));
        return;
    }
    if (ghidraBatchState_ == QStringLiteral("running") || ghidraBatchState_ == QStringLiteral("paused")) {
        showMessage(QStringLiteral("info"), trApp("A Ghidra batch is already running for this image."));
        return;
    }
    const GhidraInstallationInfo install = discoverGhidra(ghidraInstallDir_);
    if (!install.valid) {
        showMessage(QStringLiteral("warning"), trApp("Ghidra is unavailable: %1").arg(install.error));
        return;
    }
    if (doc->ghidraBatchSelection_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("Select at least one executable module for the Ghidra batch."));
        return;
    }
    GhidraBatchRequest request;
    request.installDir = ghidraInstallDir_;
    request.imageSha256 = doc->sha256_;
    request.imageLabel = doc->name_;
    request.baseDataDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    request.profile.name = ghidraBatchProfileName_;
    request.profile.analysisParameters = ghidraBatchAnalysisParameters_;
    request.profile.maxConcurrency = ghidraBatchConcurrency_;
    request.profile.timeoutMs = ghidraBatchTimeoutMs_;
    request.profile.analysisTimeoutSec = ghidraBatchAnalysisTimeoutSec_;
    request.profile.useCache = ghidraBatchUseCache_;
    QList<int> selected = doc->ghidraBatchSelection_.values();
    std::sort(selected.begin(), selected.end());
    for (int idx : selected) {
        if (idx < 0 || idx >= static_cast<int>(doc->execRecords_.size()))
            continue;
        const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(idx)];
        const uint64_t payloadSize = rec.node ? rec.node->payloadSize() : doc->fileSource_->size();
        GhidraBatchItem item;
        item.executableName = rec.node ? rec.node->name : doc->name_;
        if (item.executableName.isEmpty())
            item.executableName = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : doc->name_;
        item.moduleGuid = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : QString();
        item.executable = rec.info;
        item.provenance = rec.node ? rec.node->provenance : trApp("Original image bytes");
        item.nodeSourceKind = (rec.node && rec.node->derived) ? QStringLiteral("derived") : QStringLiteral("original");
        item.nodePhysicalOffset = rec.node ? rec.node->physicalOffset : 0;
        item.nodeLogicalOffset = rec.node ? rec.node->logicalOffset : 0;
        item.nodeSize = rec.node ? rec.node->size : payloadSize;
        if (payloadSize <= 64ULL * 1024 * 1024) {
            if (rec.node && rec.node->source)
                item.payload = toQByteArray(rec.node->source->read(rec.node->payloadOffset(), rec.node->payloadSize()));
            else
                item.payload = toQByteArray(doc->fileSource_->all());
        }
        request.items.push_back(std::move(item));
    }
    if (request.items.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("No selectable executable modules remain for the Ghidra batch."));
        return;
    }
    ghidraBatchPause_->store(false);
    ghidraBatch_ = GhidraBatchResult{};
    ghidraBatchState_ = QStringLiteral("running");
    ghidraBatchError_.clear();
    refreshGhidraBatchModels();
    const QString tag = QStringLiteral("ghidrabatch:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    auto result = std::make_shared<GhidraBatchResult>();
    auto pauseGate = ghidraBatchPause_;
    const QString profileLabel = request.profile.name;
    startJob(trApp("Ghidra multi-module batch: %1 module(s)").arg(request.items.size()).arg(request.profile.maxConcurrency), tag, [result, request, pauseGate](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = runGhidraBatch(request, token, pauseGate, [&](uint64_t done, uint64_t total) {
                                                                                                                                                                                                                                                              report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 0,
                                                                                                                                                                                                                                                                     QStringLiteral("Ghidra batch %1/%2 module(s) complete").arg(done).arg(total));
                                                                                                                                                                                                                                                          }); }, [this, ptr, result, profileLabel]() {
                 if (ghidraBatchState_ == QStringLiteral("cancelling") || ghidraBatchState_ == QStringLiteral("running") || ghidraBatchState_ == QStringLiteral("paused"))
                     ghidraBatchState_ = result->cancelled ? QStringLiteral("cancelled") : (result->ok ? QStringLiteral("done") : QStringLiteral("failed"));
                 ghidraBatch_ = *result;
                 ghidraBatchError_ = result->error;
                 int imported = 0;
                 if (ptr && !ptr->closed) {
                     for (const GhidraBatchItemResult &item : result->items) {
                         if (item.state == QStringLiteral("done") || item.state == QStringLiteral("cached")) {
                             if (item.result.ok) {
                                 ptr->applyGhidraResult(item.result);
                                 ++imported;
                             }
                         }
                     }
                     if (imported == 0 && ptr->ghidraAnalyses_.empty() && !result->items.isEmpty()) {
                         const GhidraBatchItemResult &first = result->items.front();
                         ptr->setGhidraState(QStringLiteral("failed"), first.stateDetail.isEmpty() ? result->error : first.stateDetail);
                     }
                     if (imported > 0)
                         indexDocumentKnowledge(ptr.data(), false);
                     QString err;
                     if (ProjectStore *docStore = storeForDocument(ptr.data())) {
                         QJsonObject detail;
                         detail.insert(QStringLiteral("profile"), profileLabel);
                         detail.insert(QStringLiteral("succeeded"), result->succeeded);
                         detail.insert(QStringLiteral("cached"), result->cached);
                         detail.insert(QStringLiteral("failed"), result->failed);
                         detail.insert(QStringLiteral("unsupported"), result->unsupported);
                         detail.insert(QStringLiteral("cancelled"), result->cancelledCount);
                         detail.insert(QStringLiteral("imported"), imported);
                         detail.insert(QStringLiteral("durationMs"), static_cast<double>(result->durationMs));
                         docStore->addAnalysisHistory(ptr->sha256_, QStringLiteral("ghidra-batch"), ghidraBatchState_,
                                                      QString::fromUtf8(QJsonDocument(detail).toJson(QJsonDocument::Compact)),
                                                      trApp("Ghidra headless batch profile %1").arg(profileLabel), &err);
                     }
                 }
                 QVariantMap hist;
                 hist.insert(QStringLiteral("time"), QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")));
                 hist.insert(QStringLiteral("imageLabel"), ptr ? ptr->name_ : QString());
                 hist.insert(QStringLiteral("profileName"), profileLabel);
                 hist.insert(QStringLiteral("succeeded"), result->succeeded);
                 hist.insert(QStringLiteral("cached"), result->cached);
                 hist.insert(QStringLiteral("failed"), result->failed);
                 hist.insert(QStringLiteral("unsupported"), result->unsupported);
                 hist.insert(QStringLiteral("cancelled"), result->cancelledCount);
                 hist.insert(QStringLiteral("durationMs"), static_cast<double>(result->durationMs));
                 hist.insert(QStringLiteral("state"), ghidraBatchState_);
                 hist.insert(QStringLiteral("detail"), result->error);
                 hist.insert(QStringLiteral("summary"), trApp("%1 done, %2 cached, %3 failed, %4 unsupported, %5 cancelled · imported %6 · %7 ms")
                                                            .arg(result->succeeded).arg(result->cached).arg(result->failed)
                                                            .arg(result->unsupported).arg(result->cancelledCount).arg(imported).arg(result->durationMs));
                 ghidraBatchHistory_.prepend(hist);
                 while (ghidraBatchHistory_.size() > 50)
                 ghidraBatchHistory_.removeLast();
                 refreshGhidraBatchModels();
                 refreshGhidraBatchHistoryModel();
                 refreshGhidraProjects();
                 if (currentPage_ == QStringLiteral("relationships"))
                     refreshRelationshipGraph();
                 recordTimeline(QStringLiteral("ghidra"), trApp("Ghidra batch finished: %1").arg(ghidraBatchState_),
                                trApp("%1 imported · %2 cached · %3 failed · %4 unsupported").arg(imported).arg(result->cached).arg(result->failed).arg(result->unsupported));
                 showMessage(result->cancelled ? QStringLiteral("warning") : (result->failed > 0 ? QStringLiteral("warning") : QStringLiteral("info")),
                             trApp("Ghidra batch %1: %2 module(s) imported, %3 cached, %4 failed, %5 unsupported, %6 cancelled.")
                                 .arg(ghidraBatchState_)
                                 .arg(imported).arg(result->cached).arg(result->failed).arg(result->unsupported).arg(result->cancelledCount));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 ghidraBatchState_ = error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed");
                 ghidraBatchError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Ghidra batch cancelled.") : error;
                 ghidraBatch_.error = ghidraBatchError_;
                 refreshGhidraBatchModels();
                 showMessage(QStringLiteral("error"), trApp("Ghidra batch failed: %1").arg(ghidraBatchError_));
                 if (ptr)
                     updateInspector(); });
}

void AppController::retryFailedGhidraBatch()
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    QSet<int> retry;
    for (int i = 0; i < static_cast<int>(doc->execRecords_.size()); ++i) {
        const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(i)];
        const QString name = rec.node ? rec.node->name : doc->name_;
        const QString guid = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : QString();
        for (const GhidraBatchItemResult &item : ghidraBatch_.items) {
            if (item.executableName == (name.isEmpty() ? doc->name_ : name) && item.moduleGuid == guid &&
                (item.state == QStringLiteral("failed") || item.state == QStringLiteral("cancelled") || item.state == QStringLiteral("unsupported"))) {
                retry.insert(i);
                break;
            }
        }
    }
    if (retry.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("No failed, cancelled or unsupported modules are available to retry."));
        return;
    }
    doc->ghidraBatchSelection_ = retry;
    refreshGhidraBatchModels();
    runGhidraBatchOnSelection();
}

void AppController::pauseGhidraBatch()
{
    if (ghidraBatchState_ != QStringLiteral("running"))
        return;
    ghidraBatchPause_->store(true);
    ghidraBatchState_ = QStringLiteral("paused");
    ghidraBatchError_ = trApp("Batch is paused before starting further modules; in-flight headless modules are bounded by their timeout.");
    ghidraBatchInfo_.insert(QStringLiteral("state"), ghidraBatchState_);
    ghidraBatchInfo_.insert(QStringLiteral("error"), ghidraBatchError_);
    emit ghidraBatchChanged();
}

void AppController::resumeGhidraBatch()
{
    if (ghidraBatchState_ != QStringLiteral("paused"))
        return;
    ghidraBatchPause_->store(false);
    ghidraBatchState_ = QStringLiteral("running");
    ghidraBatchError_.clear();
    ghidraBatchInfo_.insert(QStringLiteral("state"), ghidraBatchState_);
    ghidraBatchInfo_.insert(QStringLiteral("error"), ghidraBatchError_);
    emit ghidraBatchChanged();
}

void AppController::cancelGhidraBatch()
{
    if (ghidraBatchState_ != QStringLiteral("running") && ghidraBatchState_ != QStringLiteral("paused"))
        return;
    ghidraBatchPause_->store(false);
    ghidraBatchState_ = QStringLiteral("cancelling");
    if (ImageDocument *doc = activeDocument()) {
        cancelJobsByTag(QStringLiteral("ghidrabatch:%1").arg(doc->docId));
        if (doc->closed)
            return;
    }
    ghidraBatchInfo_.insert(QStringLiteral("state"), ghidraBatchState_);
    emit ghidraBatchChanged();
}

void AppController::invalidateSelectedGhidraCache()
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    const GhidraInstallationInfo install = discoverGhidra(ghidraInstallDir_);
    const QString baseDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    QSet<int> indices = doc->ghidraBatchSelection_;
    if (indices.isEmpty()) {
        for (int i = 0; i < static_cast<int>(doc->execRecords_.size()); ++i)
            indices.insert(i);
    }
    if (indices.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("No executable modules are available to invalidate from the Ghidra cache."));
        return;
    }
    int invalidated = 0;
    QStringList errors;
    for (int idx : indices) {
        if (idx < 0 || idx >= static_cast<int>(doc->execRecords_.size()))
            continue;
        const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(idx)];
        const uint64_t payloadSize = rec.node ? rec.node->payloadSize() : doc->fileSource_->size();
        if (payloadSize > 64ULL * 1024 * 1024)
            continue;
        QByteArray payload;
        if (rec.node && rec.node->source)
            payload = toQByteArray(rec.node->source->read(rec.node->payloadOffset(), rec.node->payloadSize()));
        else
            payload = toQByteArray(doc->fileSource_->all());
        const QString sha = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size())));
        QString err;
        if (invalidateGhidraCache(baseDir, sha, install.ghidraVersion, ghidraBatchAnalysisParameters_, &err))
            ++invalidated;
        else if (!err.isEmpty())
            errors.append(err);
    }
    refreshGhidraProjects();
    showMessage(errors.isEmpty() ? QStringLiteral("info") : QStringLiteral("warning"),
                trApp("Invalidated %1 Ghidra cache entr(ies) for the selected module profile%2.")
                    .arg(invalidated)
                    .arg(errors.isEmpty() ? QString() : trApp("; issues: %1").arg(errors.mid(0, 3).join(QStringLiteral(" | ")))));
}

void AppController::clearAllGhidraCache()
{
    const QString baseDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    QString err;
    const int removed = clearGhidraCache(baseDir, &err);
    refreshGhidraProjects();
    showMessage(err.isEmpty() ? QStringLiteral("info") : QStringLiteral("warning"),
                err.isEmpty() ? trApp("Cleared %1 application-owned Ghidra cache entr(ies); isolated projects and payload snapshots were preserved.").arg(removed)
                              : trApp("Ghidra cache cleanup issue after %1 entr(ies): %2").arg(removed).arg(err));
}

void AppController::refreshGhidraProjects()
{
    const QString baseDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    QString err;
    const QVector<GhidraProjectRecord> projects = listGhidraProjects(baseDir, &err);
    QVariantList out;
    for (const GhidraProjectRecord &p : projects) {
        QVariantMap m;
        m.insert(QStringLiteral("projectName"), p.projectName);
        m.insert(QStringLiteral("projectDir"), p.projectDir);
        m.insert(QStringLiteral("modifiedAt"), p.modifiedAt);
        m.insert(QStringLiteral("hasExport"), p.hasExport);
        m.insert(QStringLiteral("hasLog"), p.hasLog);
        out.append(m);
        if (out.size() >= 100)
            break;
    }
    ghidraProjects_ = out;
    emit ghidraBatchChanged();
}

bool AppController::removeGhidraProject(const QString &projectName)
{
    const QString baseDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    QString err;
    if (!fs::removeGhidraProject(baseDir, projectName, &err)) {
        showMessage(QStringLiteral("error"), trApp("Ghidra project cleanup failed: %1").arg(err));
        return false;
    }
    refreshGhidraProjects();
    showMessage(QStringLiteral("info"), trApp("Removed application-owned Ghidra project '%1'.").arg(projectName));
    return true;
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
    const QString requestedLower = scopeRequested.trimmed().toLower();
    if (requestedLower == QStringLiteral("laboratory")) {
        scopeTitle = trApp("Laboratory observations");
        return buildLaboratoryAssistantSections(QStringLiteral("laboratory"), scopeTitle, error);
    }
    if (requestedLower == QStringLiteral("investigation")) {
        scopeTitle = trApp("Investigation case evidence");
        return buildInvestigationAssistantSections(scopeTitle, error);
    }
    const bool autoDevelopmentScope = (requestedLower.isEmpty() || requestedLower == QStringLiteral("inspector") ||
                                       requestedLower == QStringLiteral("auto")) &&
                                      (currentPage_ == QStringLiteral("development") || currentPage_ == QStringLiteral("architecture") ||
                                       currentPage_ == QStringLiteral("matrix"));
    if (requestedLower == QStringLiteral("development") || requestedLower == QStringLiteral("architecture") || autoDevelopmentScope) {
        scopeTitle = trApp("Development Studio evidence");
        return buildDevelopmentAssistantSections(scopeTitle, error);
    }
    const bool autoBinaryScope = (requestedLower.isEmpty() || requestedLower == QStringLiteral("inspector") ||
                                  requestedLower == QStringLiteral("auto")) &&
                                 currentPage_ == QStringLiteral("binary");
    if (requestedLower == QStringLiteral("binary") || autoBinaryScope) {
        scopeTitle = trApp("Binary research evidence");
        return buildBinaryResearchAssistantSections(scopeTitle, error);
    }
    if (!doc || !doc->image_) {
        error = trApp("No firmware image is open.");
        return sections;
    }
    QString scope = requestedLower;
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
        else if (currentPage_ == QStringLiteral("securityinventory"))
            scope = QStringLiteral("securityinventory");
        else if (currentPage_ == QStringLiteral("components"))
            scope = QStringLiteral("components");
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
        if (doc->amlState_ == QStringLiteral("done"))
            lines << trApp("AML namespace analysis: %1 object(s), backend %2, %3 iasl/fallback/failed table(s); static evidence only")
                         .arg(doc->aml_.objects.size())
                         .arg(doc->aml_.backend)
                         .arg(QStringLiteral("%1/%2/%3").arg(doc->aml_.disassembledCount).arg(doc->aml_.fallbackCount).arg(doc->aml_.failedCount));
        if (doc->securityInventoryState_ == QStringLiteral("done"))
            lines << trApp("Security inventory: %1 item(s), %2 signature list(s), %3 certificate(s); verified/trusted/runtime = %4/%5/%6")
                         .arg(doc->securityInventory_.items.size())
                         .arg(doc->securityInventory_.signatureListCount)
                         .arg(doc->securityInventory_.certificateCount)
                         .arg(doc->securityInventory_.cryptographicallyVerifiedCount)
                         .arg(doc->securityInventory_.trustEstablishedCount)
                         .arg(doc->securityInventory_.runtimeConfigurationVerifiedCount);
        if (doc->componentInventoryState_ == QStringLiteral("done"))
            lines << trApp("Component inventory: %1 finding(s) (%2 confirmed, %3 probable, %4 referenced), %5 advisory match indicator(s); no version/license is invented")
                         .arg(doc->componentInventory_.components.size())
                         .arg(doc->componentInventory_.confirmedCount)
                         .arg(doc->componentInventory_.probableCount)
                         .arg(doc->componentInventory_.referencedCount)
                         .arg(doc->componentInventory_.advisories.size());
        if (doc->researchState_ == QStringLiteral("done") && doc->research_.ok)
            lines << trApp("Embedded research: %1; %2 artifact(s), %3 address range(s), %4 device tree(s), %5 boot component(s), %6 relationship(s); static evidence only, not proof of runtime boot behavior")
                         .arg(doc->research_.formatKey)
                         .arg(doc->research_.artifacts.size())
                         .arg(doc->research_.addressRanges.size())
                         .arg(doc->research_.deviceTrees.size())
                         .arg(doc->research_.bootComponents.size())
                         .arg(doc->research_.bootRelationships.size());
        if (semanticResult_.ok)
            lines << trApp("Semantic comparison: %1; potential functional changes require further investigation and are not vulnerability findings")
                         .arg(semanticResult_.summary);
        add(QStringLiteral("image:summary"), trApp("Firmware image summary"), lines.join(QLatin1Char('\n')), 10,
            QStringLiteral("imageSha256=%1;size=%2").arg(doc->sha256_).arg(doc->image_->imageSize));
        if (doc->researchState_ == QStringLiteral("done") && doc->research_.ok) {
            QStringList researchLines;
            researchLines << trApp("Embedded research evidence classes: declared, observed, inferred and unknown are distinct; runtime boot behavior is not established.");
            int shown = 0;
            for (const BootComponent &c : doc->research_.bootComponents) {
                if (++shown > 40)
                    break;
                researchLines << trApp("%1 [%2] %3 (%4)").arg(researchEvidenceKey(c.evidence), c.kind, c.name, c.formatKey);
            }
            shown = 0;
            for (const BootRelationship &rel : doc->research_.bootRelationships) {
                if (++shown > 50)
                    break;
                researchLines << trApp("%1 --%2[%3]--> %4").arg(rel.fromId, rel.kind, researchEvidenceKey(rel.evidence), rel.resolved ? rel.toId : QStringLiteral("unresolved:%1").arg(rel.targetName));
            }
            add(QStringLiteral("embedded:research"), trApp("Embedded layout, device-tree and boot-chain evidence"),
                researchLines.join(QLatin1Char('\n')), 35, QStringLiteral("researchSchema=%1").arg(doc->research_.schema));
        }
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
        if (doc->amlState_ == QStringLiteral("done") && doc->aml_.ok) {
            QStringList amlLines;
            amlLines << trApp("AML backend: %1 (external iasl used: %2; version: %3)")
                            .arg(doc->aml_.backend, doc->aml_.usedExternal ? trApp("yes") : trApp("no"),
                                 doc->aml_.iaslVersion.isEmpty() ? trApp("not available") : doc->aml_.iaslVersion)
                     << trApp("Static namespace objects in this table (never executed):");
            int shown = 0;
            for (const AmlObject &obj : doc->aml_.objects) {
                if (obj.tableIndex != selectedAcpiIndex_)
                    continue;
                if (shown++ >= 60) {
                    amlLines << trApp("... further namespace objects omitted from context");
                    break;
                }
                amlLines << QStringLiteral("%1 %2 @ AML %3%4%5%6 | %7")
                                .arg(obj.kind, obj.name, formatOffset(obj.amlOffset),
                                     obj.offsetApproximate ? QStringLiteral("~") : QString(),
                                     obj.powerRelated ? trApp(" [power-related]") : QString(),
                                     obj.securityRelated ? trApp(" [security-related]") : QString(),
                                     obj.fromExternalTool ? trApp("ACPICA iasl tool interpretation") : trApp("internal heuristic observation"));
            }
            if (shown == 0)
                amlLines << trApp("No namespace objects were extracted for this table.");
            amlLines << trApp("Interpretation limit: namespace names and offsets are static observations only; absence of an object or power/security label does not prove safe or malicious behavior.");
            add(QStringLiteral("acpi:aml:%1").arg(selectedAcpiIndex_), trApp("AML namespace objects for %1").arg(t.signature),
                amlLines.join(QLatin1Char('\n')), 12,
                QStringLiteral("acpiTableIndex=%1;backend=%2;objects=%3").arg(selectedAcpiIndex_).arg(doc->aml_.backend).arg(doc->aml_.objects.size()));
            if (!sections.isEmpty()) {
                if (doc->aml_.usedExternal) {
                    sections.last().evidenceType = QStringLiteral("tool_interpretation");
                    sections.last().confidence = QStringLiteral("tool_interpretation");
                } else {
                    sections.last().evidenceType = QStringLiteral("heuristic_observation");
                    sections.last().confidence = QStringLiteral("heuristic");
                }
            }
        }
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
            if (semanticResult_.ok) {
                QStringList semLines;
                semLines << trApp("Semantic comparison methodology: %1").arg(semanticResult_.methodology)
                         << trApp("Summary: %1").arg(semanticResult_.summary)
                         << trApp("Counts by class: potential functional changes %1, metadata-only %2, recompressed-equivalent (probable) %3, structural %4, moved-unchanged (probable) %5, added %6, removed %7")
                                .arg(semanticResult_.potentialFunctionalChanges)
                                .arg(semanticResult_.metadataOnly)
                                .arg(semanticResult_.recompressedEquivalent)
                                .arg(semanticResult_.structuralChanges)
                                .arg(semanticResult_.movedUnchanged)
                                .arg(semanticResult_.added)
                                .arg(semanticResult_.removed)
                         << trApp("ACPI: %1 table(s) modified, %2 unchanged, %3 added, %4 removed; methods added: %5; methods removed: %6")
                                .arg(semanticResult_.acpiTablesModified)
                                .arg(semanticResult_.acpiTablesUnchanged)
                                .arg(semanticResult_.acpiTablesAdded)
                                .arg(semanticResult_.acpiTablesRemoved)
                                .arg(semanticResult_.acpiMethodsAdded)
                                .arg(semanticResult_.acpiMethodsRemoved)
                         << trApp("Executable import/export changes: %1; metadata-only executable changes: %2; dependency-expression changes: %3; AMD directory changes: %4")
                                .arg(semanticResult_.executableImportExportChanges)
                                .arg(semanticResult_.executableMetadataChanges)
                                .arg(semanticResult_.depexChanges)
                                .arg(semanticResult_.amdDirectoryChanges);
                int shown = 0;
                for (const SemanticComponentEntry &e : semanticResult_.entries) {
                    if (shown++ >= 50) {
                        semLines << trApp("... further semantic entries omitted from context");
                        break;
                    }
                    semLines << QStringLiteral("%1 | %2 | %3 | %4 | %5 | old %6 -> new %7 | %8")
                                    .arg(e.changeClass, e.layer, e.nodeType, e.name, e.confidence,
                                         e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset),
                                         e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset), e.details);
                }
                if (!semanticResult_.acpiTables.isEmpty()) {
                    semLines << trApp("ACPI table comparisons (signature/oemTableId/change/backend):");
                    int tShown = 0;
                    for (const AcpiTableComparison &t : semanticResult_.acpiTables) {
                        if (t.change == QStringLiteral("unchanged"))
                            continue;
                        if (tShown++ >= 30) {
                            semLines << trApp("... further ACPI table differences omitted from context");
                            break;
                        }
                        semLines << QStringLiteral("%1 / %2 | %3 | %4 -> %5 | methods +%6 -%7 | %8")
                                        .arg(t.signature, t.oemTableId, t.change, t.oldBackend, t.newBackend)
                                        .arg(t.methodsAdded.mid(0, 12).join(QStringLiteral(", ")), t.methodsRemoved.mid(0, 12).join(QStringLiteral(", ")), t.details.left(220));
                    }
                }
                for (const QString &w : semanticResult_.warnings)
                    semLines << trApp("Warning: %1").arg(w);
                semLines << trApp("Interpretation limit: hash/metadata/structure similarity does not prove behavioral equivalence; potential functional changes require further investigation and are not vulnerability findings.");
                add(QStringLiteral("comparison:semantic"), trApp("Semantic firmware comparison"), semLines.join(QLatin1Char('\n')), 11,
                    QStringLiteral("shaA=%1;shaB=%2;semanticEntries=%3;potentialFunctional=%4")
                        .arg(structShaA_, structShaB_)
                        .arg(semanticResult_.entries.size())
                        .arg(semanticResult_.potentialFunctionalChanges));
                if (!sections.isEmpty()) {
                    sections.last().evidenceType = QStringLiteral("comparison_result");
                    sections.last().confidence = QStringLiteral("probable");
                }
            }
        }
    } else if (scope == QStringLiteral("securityinventory")) {
        if (doc->securityInventoryState_ != QStringLiteral("done")) {
            error = trApp("Run the UEFI security inventory first.");
            return sections;
        }
        scopeTitle = trApp("UEFI security inventory");
        const SecurityInventoryResult &inv = doc->securityInventory_;
        QStringList summaryLines;
        summaryLines << trApp("Summary: %1").arg(inv.summary)
                     << trApp("Explicit verification counts: cryptographically verified=%1, trust established=%2, runtime configuration verified=%3. These are always zero for offline structural inspection.")
                            .arg(inv.cryptographicallyVerifiedCount)
                            .arg(inv.trustEstablishedCount)
                            .arg(inv.runtimeConfigurationVerifiedCount)
                     << trApp("Interpretation limit: detected certificates and metadata lists are structural observations only; no signature verification, trust-chain validation or runtime configuration inspection was performed.");
        add(QStringLiteral("security:inventory:summary"), trApp("Security inventory summary"), summaryLines.join(QLatin1Char('\n')), 10,
            QStringLiteral("items=%1;signatureLists=%2;certificates=%3;verified=%4")
                .arg(inv.items.size())
                .arg(inv.signatureListCount)
                .arg(inv.certificateCount)
                .arg(inv.cryptographicallyVerifiedCount));
        if (!sections.isEmpty()) {
            sections.last().evidenceType = QStringLiteral("parser_fact");
            sections.last().confidence = QStringLiteral("confirmed");
        }
        int count = 0;
        for (int i = 0; i < static_cast<int>(inv.items.size()); ++i) {
            if (++count > 24) {
                add(QStringLiteral("security:inventory:more"), trApp("Additional security items"),
                    trApp("... %1 further security inventory item(s) omitted from this bounded context.").arg(static_cast<int>(inv.items.size()) - 24), 60);
                if (!sections.isEmpty()) {
                    sections.last().evidenceType = QStringLiteral("heuristic_observation");
                    sections.last().confidence = QStringLiteral("heuristic");
                }
                break;
            }
            const SecurityInventoryItem &item = inv.items[static_cast<size_t>(i)];
            QStringList lines;
            lines << trApp("Category: %1; label: %2").arg(item.category, item.label)
                  << trApp("Parse state: %1; evidence confidence: %2; cryptographic verification: %3; trust established: %4; runtime verified: %5")
                         .arg(item.parseState, item.confidence,
                              item.signatureCryptographicallyVerified ? trApp("yes") : trApp("no (not performed)"),
                              item.trustEstablished ? trApp("yes") : trApp("no (not performed)"),
                              item.runtimeConfigurationVerified ? trApp("yes") : trApp("no (not performed)"))
                  << trApp("Offset: %1; source offset: %2; length: %3 bytes; derived stream: %4; file GUID: %5; provenance: %6")
                         .arg(formatOffset(item.offset), formatOffset(item.sourceOffset))
                         .arg(item.length)
                         .arg(item.derived ? trApp("yes") : trApp("no"), item.fileGuid.isEmpty() ? trApp("unknown") : item.fileGuid, item.provenance)
                  << trApp("Detail: %1").arg(item.detail);
            if (!item.fields.isEmpty())
                lines << trApp("Fields: %1").arg(item.fields.join(QStringLiteral(" | ")).left(600));
            lines << trApp("Interpretation limit: metadata presence is not proof that a protection is enabled or that a signature is valid.");
            add(QStringLiteral("security:item:%1").arg(i), trApp("Security item: %1").arg(item.label), lines.join(QLatin1Char('\n')), 20 + count,
                QStringLiteral("offset=0x%1;length=0x%2;fileGuid=%3;parseState=%4")
                    .arg(item.offset, 0, 16)
                    .arg(item.length, 0, 16)
                    .arg(item.fileGuid, item.parseState));
            if (!sections.isEmpty()) {
                const bool parsed = item.parseState == QStringLiteral("parsed") || item.parseState == QStringLiteral("parsed_with_warnings");
                sections.last().evidenceType = parsed ? QStringLiteral("parser_fact") : QStringLiteral("heuristic_observation");
                sections.last().confidence = parsed ? QStringLiteral("probable") : QStringLiteral("heuristic");
            }
        }
    } else if (scope == QStringLiteral("components")) {
        if (doc->componentInventoryState_ != QStringLiteral("done")) {
            error = trApp("Run the third-party component inventory first.");
            return sections;
        }
        scopeTitle = trApp("Third-party component inventory");
        const ComponentInventoryResult &inv = doc->componentInventory_;
        QStringList summaryLines;
        summaryLines << trApp("Summary: %1").arg(inv.summary)
                     << trApp("Reference database version: %1; loaded user reference entries: %2; loaded advisory entries: %3")
                            .arg(inv.referenceDbVersion.isEmpty() ? trApp("unknown") : inv.referenceDbVersion)
                            .arg(inv.loadedUserEntries)
                            .arg(inv.loadedAdvisoryEntries)
                     << trApp("Interpretation limit: component names are matched against a local reference database; versions are only reported when explicit evidence matched. Presence or absence is not proof of licensing, vulnerability or firmware behavior.");
        add(QStringLiteral("components:summary"), trApp("Component inventory summary"), summaryLines.join(QLatin1Char('\n')), 10,
            QStringLiteral("components=%1;confirmed=%2;probable=%3;referenced=%4;advisories=%5")
                .arg(inv.components.size())
                .arg(inv.confirmedCount)
                .arg(inv.probableCount)
                .arg(inv.referencedCount)
                .arg(inv.advisories.size()));
        if (!sections.isEmpty()) {
            sections.last().evidenceType = QStringLiteral("parser_fact");
            sections.last().confidence = QStringLiteral("confirmed");
        }
        int count = 0;
        for (int i = 0; i < static_cast<int>(inv.components.size()); ++i) {
            if (++count > 24) {
                add(QStringLiteral("components:more"), trApp("Additional component findings"),
                    trApp("... %1 further component finding(s) omitted from this bounded context.").arg(static_cast<int>(inv.components.size()) - 24), 60);
                if (!sections.isEmpty()) {
                    sections.last().evidenceType = QStringLiteral("heuristic_observation");
                    sections.last().confidence = QStringLiteral("heuristic");
                }
                break;
            }
            const ComponentFinding &c = inv.components[static_cast<size_t>(i)];
            QStringList lines;
            lines << trApp("Component: %1; vendor: %2; type: %3").arg(c.name, c.vendor.isEmpty() ? trApp("unknown/not established") : c.vendor, c.componentType.isEmpty() ? trApp("unknown") : c.componentType)
                  << trApp("Version: %1 (confidence: %2); identification state: %3; confidence: %4; source: %5")
                         .arg(c.version.isEmpty() ? trApp("not established") : c.version, c.versionConfidence, c.identificationState,
                              c.confidence, c.source.isEmpty() ? trApp("unknown") : c.source)
                  << trApp("Evidence: %1").arg(c.evidence.join(QStringLiteral(" | ")).left(600));
            if (!c.observedLicenseNotices.isEmpty())
                lines << trApp("Observed license/copyright notices (raw untrusted strings only; no legal conclusion): %1")
                             .arg(c.observedLicenseNotices.join(QStringLiteral(" | ")).left(600));
            if (!c.advisoryIds.isEmpty())
                lines << trApp("Related advisory identifiers (version-match indicators only, not vulnerability confirmation): %1").arg(c.advisoryIds.join(QStringLiteral(", ")));
            add(QStringLiteral("component:%1").arg(i), trApp("Component: %1").arg(c.name.isEmpty() ? c.id : c.name), lines.join(QLatin1Char('\n')), 20 + count,
                QStringLiteral("componentId=%1;version=%2;identification=%3").arg(c.id, c.version.isEmpty() ? QStringLiteral("unknown") : c.version, c.identificationState));
            if (!sections.isEmpty()) {
                const bool confirmed = c.identificationState == QStringLiteral("confirmed_present");
                sections.last().evidenceType = confirmed ? QStringLiteral("parser_fact") : QStringLiteral("heuristic_observation");
                sections.last().confidence = confirmed ? QStringLiteral("confirmed") : QStringLiteral("probable");
            }
        }
        if (!inv.advisories.isEmpty()) {
            QStringList advLines;
            advLines << trApp("Imported offline advisory version-match indicators. These do not confirm vulnerability applicability:");
            int shown = 0;
            for (const AdvisoryMatch &a : inv.advisories) {
                if (++shown > 20) {
                    advLines << trApp("... further advisory indicators omitted from context");
                    break;
                }
                advLines << QStringLiteral("%1 | %2 %3 | match state: %4 | %5 | source: %6 | applicability: %7")
                                .arg(a.advisoryId, a.componentName, a.matchedVersion, a.matchState, a.summary, a.source, a.applicabilityNote);
            }
            add(QStringLiteral("components:advisories"), trApp("Advisory version-match indicators"), advLines.join(QLatin1Char('\n')), 50,
                QStringLiteral("advisoryMatches=%1").arg(inv.advisories.size()));
            if (!sections.isEmpty()) {
                sections.last().evidenceType = QStringLiteral("heuristic_observation");
                sections.last().confidence = QStringLiteral("heuristic");
            }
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
    const bool labScope = scope.trimmed().toLower() == QStringLiteral("laboratory");
    const bool investigationScope = scope.trimmed().toLower() == QStringLiteral("investigation");
    const bool binaryScope = scope.trimmed().toLower() == QStringLiteral("binary");
    const bool developmentScope = scope.trimmed().toLower() == QStringLiteral("development") ||
                                  scope.trimmed().toLower() == QStringLiteral("architecture");
    QString title, error;
    QList<AiContextSection> sections;
    if (doc)
        sections = buildAssistantSections(scope, title, error);
    else if (binaryScope) {
        sections = buildBinaryResearchAssistantSections(title, error);
        labAssistantLabel_ = trApp("Binary research evidence");
        labAssistantSha_.clear();
    } else if (investigationScope) {
        sections = buildInvestigationAssistantSections(title, error);
        labAssistantLabel_ = trApp("Investigation case evidence");
        labAssistantSha_ = investigationArtifactSha_;
    } else if (developmentScope) {
        sections = buildDevelopmentAssistantSections(title, error);
        labAssistantLabel_ = trApp("Development Studio evidence");
        labAssistantSha_.clear();
    } else if (labScope) {
        sections = buildLaboratoryAssistantSections(scope, title, error);
        labAssistantLabel_ = trApp("Laboratory observations");
        labAssistantSha_.clear();
        if (!labExperimentInfo_.value(QStringLiteral("firmwareCodeSha256")).toString().isEmpty())
            labAssistantSha_ = labExperimentInfo_.value(QStringLiteral("firmwareCodeSha256")).toString();
    } else
        error = trApp("No firmware image is open.");
    pendingBundle_ = AiContextBundle{};
    hasPendingBundle_ = false;
    pendingCandidateSections_ = sections;
    assistantContextInfo_.clear();
    if (error.isEmpty()) {
        const QString artifactLabel = doc ? doc->name_ : labAssistantLabel_;
        const QString artifactSha = doc ? doc->sha256_ : labAssistantSha_;
        pendingBundle_ = buildAssistantContext(title, artifactLabel, artifactSha, sections, aiContextBudget_);
        hasPendingBundle_ = true;
        assistantContextInfo_.insert(QStringLiteral("scopeKey"), scope);
        assistantContextInfo_.insert(QStringLiteral("scope"), title);
        assistantContextInfo_.insert(QStringLiteral("title"), title);
        assistantContextInfo_.insert(QStringLiteral("artifactLabel"), artifactLabel);
        assistantContextInfo_.insert(QStringLiteral("artifactSha256"), artifactSha);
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
    if (doc && doc->chatHistory_.isEmpty()) {
        ProjectStore *docStore = storeForDocument(doc);
        if (!docStore)
            return;
        QString err;
        const auto saved = docStore->aiMessages(doc->sha256_, &err);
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
    if (!doc) {
        assistantModel_->setRecords(labChatHistory_.mid(std::max<int>(0, static_cast<int>(labChatHistory_.size()) - 200)));
        assistantEvidenceModel_->clear();
        return;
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
    if (doc) {
        doc->chatHistory_.append(rec);
    } else {
        labChatHistory_.append(rec);
        while (labChatHistory_.size() > 200)
            labChatHistory_.removeFirst();
    }
    assistantModel_->appendRecord(rec);
    if (doc && aiSaveToProject_) {
        if (ProjectStore *docStore = storeForDocument(doc)) {
            QString err;
            if (!docStore->addAiMessage(doc->sha256_, role, text, model, &err))
                showMessage(QStringLiteral("warning"), err);
        }
    }
}

void AppController::sendAssistantMessage(const QString &text)
{
    if (aiBusy_) {
        showMessage(QStringLiteral("info"), trApp("A local AI request is already in progress."));
        return;
    }
    ImageDocument *doc = activeDocument();
    const bool labContext = assistantContextInfo_.value(QStringLiteral("scopeKey")).toString() == QStringLiteral("laboratory") || currentPage_ == QStringLiteral("laboratory");
    const bool investigationContext = assistantContextInfo_.value(QStringLiteral("scopeKey")).toString() == QStringLiteral("investigation") || currentPage_ == QStringLiteral("investigation");
    const bool binaryContext = assistantContextInfo_.value(QStringLiteral("scopeKey")).toString() == QStringLiteral("binary") || currentPage_ == QStringLiteral("binary");
    const bool noDocContext = labContext || investigationContext || binaryContext;
    const QString question = text.trimmed();
    if (!doc && !noDocContext) {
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
        // Build a bounded firmware-summary or laboratory context on demand.
        QString title, error;
        QList<AiContextSection> sections;
        if (binaryContext && !doc)
            sections = buildBinaryResearchAssistantSections(title, error);
        else if (doc)
            sections = buildAssistantSections(QStringLiteral("summary"), title, error);
        else if (investigationContext)
            sections = buildInvestigationAssistantSections(title, error);
        else
            sections = buildLaboratoryAssistantSections(QStringLiteral("laboratory"), title, error);
        if (!error.isEmpty()) {
            aiLastError_ = error;
            updateAssistantStatus();
            emit assistantChanged();
            return;
        }
        const QString artifactLabel = doc ? doc->name_ : (binaryContext ? trApp("Binary research evidence") : (investigationContext ? trApp("Investigation case evidence") : trApp("Laboratory observations")));
        const QString artifactSha = doc ? doc->sha256_ : (binaryContext ? QString() : (investigationContext ? investigationArtifactSha_ : labAssistantSha_));
        pendingCandidateSections_ = sections;
        pendingBundle_ = buildAssistantContext(title, artifactLabel, artifactSha, sections, aiContextBudget_);
        hasPendingBundle_ = true;
        assistantContextInfo_.insert(QStringLiteral("scopeKey"), doc ? QStringLiteral("summary")
                                                                     : (binaryContext ? QStringLiteral("binary")
                                                                                      : (investigationContext ? QStringLiteral("investigation")
                                                                                                              : QStringLiteral("laboratory"))));
        assistantContextInfo_.insert(QStringLiteral("scope"), title);
        assistantContextInfo_.insert(QStringLiteral("title"), title);
        assistantContextInfo_.insert(QStringLiteral("artifactLabel"), artifactLabel);
        assistantContextInfo_.insert(QStringLiteral("artifactSha256"), artifactSha);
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
            const bool isInvestigation = scopeKey == QStringLiteral("investigation");
            pendingBundle_ = buildAssistantContext(scopeKey.isEmpty() ? QStringLiteral("selected") : scopeKey,
                                                   doc ? doc->name_ : (isInvestigation ? trApp("Investigation case evidence") : trApp("Laboratory observations")),
                                                   doc ? doc->sha256_ : (isInvestigation ? investigationArtifactSha_ : labAssistantSha_), retrieved.sections, aiContextBudget_);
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
    const QList<QVariantMap> &historyRef = doc ? doc->chatHistory_ : labChatHistory_;
    const int historyCount = std::min<int>(6, static_cast<int>(historyRef.size()));
    for (int i = static_cast<int>(historyRef.size()) - historyCount; i < static_cast<int>(historyRef.size()); ++i) {
        const QVariantMap &h = historyRef[i];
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
    if (doc) {
        doc->chatHistory_.append(placeholder);
        streamingRow_ = doc->chatHistory_.size() - 1;
    } else {
        labChatHistory_.append(placeholder);
        streamingRow_ = labChatHistory_.size() - 1;
    }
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
    if (!doc) {
        labChatHistory_.clear();
        assistantModel_->clear();
        assistantEvidenceModel_->clear();
        aiLastError_.clear();
        aiLastStats_.clear();
        updateAssistantStatus();
        emit assistantChanged();
        updateInspector();
        showMessage(QStringLiteral("info"), trApp("Cleared the laboratory assistant conversation."));
        return;
    }
    doc->chatHistory_.clear();
    writeChatToModel();
    assistantEvidenceModel_->clear();
    if (aiSaveToProject_) {
        if (ProjectStore *docStore = storeForDocument(doc)) {
            QString err;
            if (!docStore->clearAiMessages(doc->sha256_, &err))
                showMessage(QStringLiteral("warning"), err);
        }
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

bool AppController::projectOpen() const
{
    const ProjectSession *s = activeProjectSession();
    return s && s->store && s->store->isOpen();
}

QString AppController::projectPath() const
{
    const ProjectSession *s = activeProjectSession();
    return s && s->store ? s->store->path() : QString();
}

ProjectSession *AppController::activeProjectSession() const
{
    if (activeProjectSession_ < 0 || activeProjectSession_ >= static_cast<int>(projectSessions_.size()))
        return nullptr;
    return projectSessions_[static_cast<size_t>(activeProjectSession_)].get();
}

ProjectSession *AppController::projectSessionById(int sessionId) const
{
    if (sessionId <= 0)
        return nullptr;
    for (const auto &session : projectSessions_) {
        if (session && session->id == sessionId)
            return session.get();
    }
    return nullptr;
}

ProjectStore &AppController::projectStore()
{
    ProjectSession *s = activeProjectSession();
    if (s && s->store)
        return *s->store;
    return fallbackProject_;
}

const ProjectStore &AppController::projectStore() const
{
    const ProjectSession *s = activeProjectSession();
    if (s && s->store)
        return *s->store;
    return fallbackProject_;
}

ProjectStore *AppController::storeForDocument(const ImageDocument *doc) const
{
    if (!doc || doc->projectSessionId <= 0 || doc->projectImageId <= 0)
        return nullptr;
    auto *self = const_cast<AppController *>(this);
    ProjectSession *s = self->projectSessionById(doc->projectSessionId);
    if (!s || !s->store || !s->store->isOpen())
        return nullptr;
    return s->store.get();
}

void AppController::refreshProjectTabs()
{
    QVariantList tabs;
    for (size_t i = 0; i < projectSessions_.size(); ++i) {
        const ProjectSession *s = projectSessions_[i].get();
        if (!s || !s->store)
            continue;
        int docCount = 0;
        for (const ImageDocument *doc : documents_) {
            if (doc && !doc->closed && doc->projectSessionId == s->id)
                ++docCount;
        }
        QVariantMap m;
        m.insert(QStringLiteral("index"), static_cast<int>(i));
        m.insert(QStringLiteral("id"), s->id);
        m.insert(QStringLiteral("name"), QFileInfo(s->store->path()).fileName());
        m.insert(QStringLiteral("path"), s->store->path());
        m.insert(QStringLiteral("active"), static_cast<int>(i) == activeProjectSession_);
        m.insert(QStringLiteral("open"), s->store->isOpen());
        m.insert(QStringLiteral("imageCount"), static_cast<int>(s->store->images().size()));
        m.insert(QStringLiteral("documentCount"), docCount);
        m.insert(QStringLiteral("status"), s->statusText);
        tabs.append(m);
    }
    projectTabs_ = tabs;
    emit projectTabsChanged();
}

void AppController::bindUnownedDocumentsToActiveProject()
{
    ProjectSession *session = activeProjectSession();
    if (!session || !session->store || !session->store->isOpen())
        return;
    const QVector<ProjectImage> images = session->store->images();
    for (ImageDocument *doc : documents_) {
        if (!doc || doc->closed || doc->projectSessionId != 0)
            continue;
        for (const ProjectImage &pi : images) {
            if (pi.sha256.compare(doc->sha256_, Qt::CaseInsensitive) == 0) {
                doc->projectSessionId = session->id;
                doc->projectImageId = pi.id;
                break;
            }
        }
        if (doc->projectSessionId == session->id)
            refreshDocMarks(doc);
    }
}

bool AppController::activateProjectSession(int index)
{
    if (index < 0 || index >= static_cast<int>(projectSessions_.size()))
        return false;
    ProjectSession *previous = activeProjectSession();
    if (previous && activeIndex_ >= 0)
        previous->activeDocumentIndex = activeIndex_;
    const bool changed = activeProjectSession_ != index;
    activeProjectSession_ = index;
    ProjectSession *session = activeProjectSession();
    if (!session)
        return false;
    projectStatusText_ = session->statusText;
    int target = -1;
    if (session->activeDocumentIndex >= 0 && session->activeDocumentIndex < static_cast<int>(documents_.size())) {
        ImageDocument *candidate = documents_[static_cast<size_t>(session->activeDocumentIndex)];
        if (candidate && !candidate->closed && candidate->projectSessionId == session->id)
            target = session->activeDocumentIndex;
    }
    if (target < 0) {
        for (int i = 0; i < static_cast<int>(documents_.size()); ++i) {
            ImageDocument *candidate = documents_[static_cast<size_t>(i)];
            if (candidate && !candidate->closed && candidate->projectSessionId == session->id) {
                target = i;
                break;
            }
        }
    }
    if (changed) {
        emit projectStatusChanged();
        if (target >= 0 && target != activeIndex_ && !aiBusy_)
            activateDocument(target, true);
        else if (target < 0 && activeDocument() && activeDocument()->projectSessionId != 0 &&
                 activeDocument()->projectSessionId != session->id && !aiBusy_)
            activateDocument(-1, true);
        refreshProjectModels();
        updateInspector();
    }
    emit projectTabsChanged();
    return true;
}

bool AppController::selectProjectTab(int index)
{
    return activateProjectSession(index);
}

bool AppController::closeProjectTab(int index)
{
    if (index < 0 || index >= static_cast<int>(projectSessions_.size()))
        return false;
    ProjectSession *closing = projectSessions_[static_cast<size_t>(index)].get();
    if (!closing)
        return false;
    const int closingId = closing->id;
    for (ImageDocument *doc : documents_) {
        if (doc && doc->projectSessionId == closingId) {
            doc->projectSessionId = 0;
            doc->projectImageId = 0;
            doc->chatHistory_.clear();
            refreshDocMarks(doc);
        }
    }
    if (closing->store)
        closing->store->close();
    projectSessions_.erase(projectSessions_.begin() + index);
    if (activeProjectSession_ > index)
        --activeProjectSession_;
    else if (activeProjectSession_ == index)
        activeProjectSession_ = std::min(index, static_cast<int>(projectSessions_.size()) - 1);
    if (activeProjectSession_ < 0) {
        projectStatusText_ = trApp("No project is open. Open or create a project, then index an image to build unified searchable knowledge.");
        refreshProjectModels();
        restoreChatForActiveDocument();
        updateInspector();
        refreshProjectTabs();
        return true;
    }
    ProjectSession *now = activeProjectSession();
    projectStatusText_ = now ? now->statusText : QString();
    refreshProjectModels();
    restoreChatForActiveDocument();
    updateInspector();
    refreshProjectTabs();
    emit projectStatusChanged();
    return true;
}

void AppController::setProjectStatus(const QString &text)
{
    projectStatusText_ = text;
    if (ProjectSession *s = activeProjectSession())
        s->statusText = text;
    emit projectStatusChanged();
    setStatusText(text);
}

void AppController::refreshProjectModels()
{
    cachedProjectImages_.clear();
    if (!projectStore().isOpen()) {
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
        refreshProjectTabs();
        emit projectChanged();
        return;
    }
    QString err;
    cachedProjectImages_ = projectStore().images(&err);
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
        const auto bookmarks = projectStore().bookmarks(pi.id, &err);
        for (const ProjectBookmark &b : bookmarks)
            bookmarkRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), b.id}, {QStringLiteral("imageSha"), pi.sha256}, {QStringLiteral("imageLabel"), labelsById.value(pi.id)}, {QStringLiteral("nodeKey"), b.nodeKey}, {QStringLiteral("label"), b.label}});
        const auto notes = projectStore().notes(pi.id, &err);
        for (const ProjectNote &n : notes)
            noteRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), n.id}, {QStringLiteral("imageSha"), pi.sha256}, {QStringLiteral("imageLabel"), labelsById.value(pi.id)}, {QStringLiteral("nodeKey"), n.nodeKey}, {QStringLiteral("text"), n.text}});
    }
    projectBookmarksModel_->setRecords(bookmarkRows);
    projectNotesModel_->setRecords(noteRows);
    QList<QVariantMap> guidRows;
    idx = 0;
    for (const ProjectGuidLabel &g : projectStore().guidLabels(&err))
        guidRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), g.id}, {QStringLiteral("guid"), g.guid}, {QStringLiteral("label"), g.label}, {QStringLiteral("source"), g.source}});
    projectGuidModel_->setRecords(guidRows);
    QList<QVariantMap> searchRows;
    idx = 0;
    for (const ProjectSavedSearch &s : projectStore().savedSearches(&err))
        searchRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), s.id}, {QStringLiteral("name"), s.name}, {QStringLiteral("query"), s.query}, {QStringLiteral("mode"), s.mode}});
    projectSearchesModel_->setRecords(searchRows);
    QList<QVariantMap> exportRows;
    idx = 0;
    for (const ProjectExportRecord &e : projectStore().exportHistory(&err))
        exportRows.append(QVariantMap{{QStringLiteral("index"), idx++}, {QStringLiteral("id"), e.id}, {QStringLiteral("imageSha"), e.imageSha}, {QStringLiteral("format"), e.format}, {QStringLiteral("path"), e.path}, {QStringLiteral("exportedAt"), e.exportedAt}});
    exportHistoryModel_->setRecords(exportRows);
    refreshProjectTabs();
    refreshProjectInfo();
    knowledgeOffset_ = 0;
    refreshKnowledgeSearch();
    emit projectChanged();
}

void AppController::refreshProjectInfo()
{
    projectInfo_.clear();
    projectInfo_.insert(QStringLiteral("open"), projectStore().isOpen());
    projectInfo_.insert(QStringLiteral("path"), projectStore().path());
    projectInfo_.insert(QStringLiteral("imageCount"), projectImagesModel_->count());
    projectInfo_.insert(QStringLiteral("bookmarkCount"), projectBookmarksModel_->count());
    projectInfo_.insert(QStringLiteral("noteCount"), projectNotesModel_->count());
    projectInfo_.insert(QStringLiteral("guidLabelCount"), projectGuidModel_->count());
    projectInfo_.insert(QStringLiteral("savedSearchCount"), projectSearchesModel_->count());
    projectInfo_.insert(QStringLiteral("schemaVersion"), projectStore().isOpen() ? projectStore().schemaVersion() : 0);
    projectInfo_.insert(QStringLiteral("status"), projectStatusText_);
}

void AppController::refreshKnowledgeSearch()
{
    knowledgeStatus_.clear();
    knowledgeTotal_ = 0;
    knowledgeSummary_.clear();
    if (!knowledgeModel_)
        return;
    if (!projectStore().isOpen()) {
        knowledgeModel_->clear();
        knowledgeSummary_.insert(QStringLiteral("total"), 0);
        knowledgeSummary_.insert(QStringLiteral("counts"), QVariantMap{});
        knowledgeSummary_.insert(QStringLiteral("offset"), 0);
        knowledgeSummary_.insert(QStringLiteral("hasMore"), false);
        knowledgeStatus_ = trApp("No project is open. Open or create a project, then index an image to build unified searchable knowledge.");
        emit knowledgeChanged();
        return;
    }
    if (!projectSupportsKnowledge(projectStore())) {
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
    const ProjectKnowledgePage page = projectStore().searchKnowledge(q, &err);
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
    const QHash<QString, qint64> counts = projectStore().knowledgeCounts(QString(), &err);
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
    knowledgeSummary_.insert(QStringLiteral("schemaVersion"), projectStore().schemaVersion());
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
    if (!projectStore().isOpen()) {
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
    if (!projectStore().addSavedSearch(label, query, QStringLiteral("knowledge"), &err)) {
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
    if (!projectStore().isOpen() || !projectSearchesModel_ || row < 0 || row >= projectSearchesModel_->count())
        return;
    const QVariantMap rec = projectSearchesModel_->recordAt(row);
    const qint64 id = rec.value(QStringLiteral("id")).toLongLong();
    QString err;
    if (!projectStore().removeSavedSearch(id, &err)) {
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
    ProjectStore *docStore = storeForDocument(doc);
    if (!docStore) {
        if (announce)
            showMessage(QStringLiteral("warning"), trApp("Add the active image to an open project before indexing knowledge."));
        return false;
    }
    if (!projectSupportsKnowledge(*docStore)) {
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
    if (!doc->acpi_.tables.empty())
        input.acpi = &doc->acpi_;
    if (doc->aml_.ok || !doc->aml_.objects.isEmpty())
        input.aml = &doc->aml_;
    if (doc->componentInventory_.ok)
        input.components = &doc->componentInventory_;
    if (doc->embedded_.ok)
        input.embedded = &doc->embedded_;
    if (doc->embeddedAnalysis_.ok)
        input.embeddedAnalysis = &doc->embeddedAnalysis_;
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
    if (!storeKnowledgeEntities(*docStore, built.entities, &err)) {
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
    docStore->addAnalysisHistory(doc->sha256_, QStringLiteral("knowledge-index"), QStringLiteral("done"),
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
    if (target.startsWith(QStringLiteral("acpi:"))) {
        const int row = target.mid(5).toInt();
        setCurrentPage(QStringLiteral("acpi"));
        if (row >= 0)
            selectAcpiRow(row);
        return;
    }
    if (target.startsWith(QStringLiteral("embedded:"))) {
        setCurrentPage(QStringLiteral("embedded"));
        return;
    }
    if (target.startsWith(QStringLiteral("component:"))) {
        setCurrentPage(QStringLiteral("components"));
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

void AppController::searchAcrossProjects(const QString &query)
{
    const QString qtext = query.trimmed().left(256);
    QList<QVariantMap> rows;
    crossProjectSearchInfo_.clear();
    crossProjectSearchInfo_.insert(QStringLiteral("query"), qtext);
    if (qtext.isEmpty()) {
        crossProjectSearchModel_->setRecords({});
        crossProjectSearchInfo_.insert(QStringLiteral("status"), trApp("Enter a query to search indexed knowledge across all open project tabs."));
        crossProjectSearchInfo_.insert(QStringLiteral("projectCount"), static_cast<int>(projectSessions_.size()));
        crossProjectSearchInfo_.insert(QStringLiteral("hitCount"), 0);
        emit crossProjectSearchChanged();
        return;
    }
    const int perProjectLimit = 30;
    int searchedProjects = 0;
    int totalHits = 0;
    int idx = 0;
    for (const auto &session : projectSessions_) {
        if (!session || !session->store || !session->store->isOpen())
            continue;
        if (!projectSupportsKnowledge(*session->store))
            continue;
        ++searchedProjects;
        ProjectKnowledgeQuery q;
        q.text = qtext;
        q.limit = perProjectLimit;
        q.offset = 0;
        QString err;
        const ProjectKnowledgePage page = session->store->searchKnowledge(q, &err);
        if (!err.isEmpty())
            continue;
        totalHits += static_cast<int>(page.total);
        const QString pname = QFileInfo(session->store->path()).fileName();
        for (const ProjectKnowledgeEntity &e : page.items) {
            const QJsonObject payload = QJsonDocument::fromJson(e.payloadJson.toUtf8()).object();
            QString preview = e.searchText.isEmpty() ? e.name : e.searchText;
            preview.replace(QLatin1Char('\n'), QLatin1Char(' '));
            rows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("projectId"), session->id},
                {QStringLiteral("projectName"), pname},
                {QStringLiteral("projectPath"), session->store->path()},
                {QStringLiteral("imageSha"), e.imageSha},
                {QStringLiteral("shortSha"), e.imageSha.left(16)},
                {QStringLiteral("kind"), e.kind},
                {QStringLiteral("name"), e.name},
                {QStringLiteral("stableKey"), e.stableKey},
                {QStringLiteral("navTarget"), payload.value(QStringLiteral("navTarget")).toString()},
                {QStringLiteral("preview"), preview.left(260)},
            });
        }
    }
    crossProjectSearchModel_->setRecords(rows);
    crossProjectSearchInfo_.insert(QStringLiteral("projectCount"), searchedProjects);
    crossProjectSearchInfo_.insert(QStringLiteral("totalHits"), totalHits);
    crossProjectSearchInfo_.insert(QStringLiteral("shownHits"), static_cast<int>(rows.size()));
    crossProjectSearchInfo_.insert(QStringLiteral("status"),
                                   trApp("Cross-project search: %1 of %2 matching knowledge entities across %3 open project tab(s) (bounded to %4 per project).")
                                       .arg(rows.size())
                                       .arg(totalHits)
                                       .arg(searchedProjects)
                                       .arg(perProjectLimit));
    emit crossProjectSearchChanged();
}

void AppController::clearCrossProjectSearch()
{
    if (crossProjectSearchModel_)
        crossProjectSearchModel_->setRecords({});
    crossProjectSearchInfo_.clear();
    crossProjectSearchInfo_.insert(QStringLiteral("status"), trApp("Search indexed knowledge in every open project tab."));
    emit crossProjectSearchChanged();
}

void AppController::openCrossProjectSearchHit(int row)
{
    if (!crossProjectSearchModel_ || row < 0 || row >= crossProjectSearchModel_->count())
        return;
    const QVariantMap rec = crossProjectSearchModel_->recordAt(row);
    const int projectId = rec.value(QStringLiteral("projectId")).toInt();
    for (size_t i = 0; i < projectSessions_.size(); ++i) {
        if (projectSessions_[i] && projectSessions_[i]->id == projectId) {
            if (static_cast<int>(i) != activeProjectSession_)
                activateProjectSession(static_cast<int>(i));
            break;
        }
    }
    const QString sha = rec.value(QStringLiteral("imageSha")).toString();
    ImageDocument *doc = documentForSha(sha);
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("The image for this cross-project result is not currently open. Open or add it to its project tab first."));
        return;
    }
    const int docIndex = static_cast<int>(std::find(documents_.begin(), documents_.end(), doc) - documents_.begin());
    if (docIndex != activeIndex_)
        activateDocument(docIndex, true);
    const QString target = rec.value(QStringLiteral("navTarget")).toString();
    if (target.isEmpty() || target == QStringLiteral("image:summary")) {
        setCurrentPage(QStringLiteral("overview"));
        updateInspector();
        return;
    }
    if (target.startsWith(QStringLiteral("node:")) || target.startsWith(QStringLiteral("module:")) ||
        target.startsWith(QStringLiteral("finding:")) || target.startsWith(QStringLiteral("acpi:")) ||
        target.startsWith(QStringLiteral("executable:")) || target.startsWith(QStringLiteral("ghidra:")) ||
        target.startsWith(QStringLiteral("disasm:")) || target.startsWith(QStringLiteral("hex:"))) {
        navigateToEvidence(target);
        return;
    }
    showMessage(QStringLiteral("info"), trApp("No navigation target is available for this cross-project knowledge entity."));
}

void AppController::refreshDocMarks(ImageDocument *doc)
{
    if (!doc)
        return;
    QSet<QString> bookmarked, noted;
    if (ProjectStore *docStore = storeForDocument(doc)) {
        QString err;
        for (const ProjectBookmark &b : docStore->bookmarks(doc->projectImageId, &err))
            bookmarked.insert(b.nodeKey);
        for (const ProjectNote &n : docStore->notes(doc->projectImageId, &err))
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
    if (static_cast<int>(projectSessions_.size()) >= kMaxProjectSessions) {
        setProjectStatus(trApp("Cannot open more than %1 project tabs at once. Close a project tab first.").arg(kMaxProjectSessions));
        showMessage(QStringLiteral("warning"), projectStatusText_);
        return false;
    }
    for (const auto &existing : projectSessions_) {
        if (existing && existing->store && QFileInfo(existing->store->path()).absoluteFilePath() == QFileInfo(path).absoluteFilePath()) {
            setProjectStatus(trApp("Project %1 is already open in another tab.").arg(QFileInfo(path).fileName()));
            return false;
        }
    }
    auto session = std::make_unique<ProjectSession>();
    session->id = nextProjectSessionId_++;
    session->store = std::make_unique<ProjectStore>();
    QString err;
    if (!session->store->createNew(path, &err)) {
        setProjectStatus(trApp("Could not create project: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    if (ProjectSession *previous = activeProjectSession(); previous && activeIndex_ >= 0)
        previous->activeDocumentIndex = activeIndex_;
    projectSessions_.push_back(std::move(session));
    const int newIndex = static_cast<int>(projectSessions_.size()) - 1;
    activeProjectSession_ = newIndex;
    ProjectSession *created = activeProjectSession();
    created->statusText = trApp("Created project %1 (schema version %2).").arg(path).arg(created->store->schemaVersion());
    bindUnownedDocumentsToActiveProject();
    if (ImageDocument *current = activeDocument(); current && current->projectSessionId != 0 && current->projectSessionId != created->id && !aiBusy_)
        activateDocument(-1, true);
    setProjectStatus(created->statusText);
    refreshProjectModels();
    refreshProjectTabs();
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
    for (size_t i = 0; i < projectSessions_.size(); ++i) {
        ProjectSession *existing = projectSessions_[i].get();
        if (existing && existing->store && QFileInfo(existing->store->path()).absoluteFilePath() == QFileInfo(path).absoluteFilePath()) {
            return activateProjectSession(static_cast<int>(i));
        }
    }
    if (static_cast<int>(projectSessions_.size()) >= kMaxProjectSessions) {
        setProjectStatus(trApp("Cannot open more than %1 project tabs at once. Close a project tab first.").arg(kMaxProjectSessions));
        showMessage(QStringLiteral("warning"), projectStatusText_);
        return false;
    }
    auto session = std::make_unique<ProjectSession>();
    session->id = nextProjectSessionId_++;
    session->store = std::make_unique<ProjectStore>();
    QString err;
    if (!session->store->open(path, &err)) {
        setProjectStatus(trApp("Could not open project: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        refreshProjectModels();
        return false;
    }
    if (ProjectSession *previous = activeProjectSession(); previous && activeIndex_ >= 0)
        previous->activeDocumentIndex = activeIndex_;
    projectSessions_.push_back(std::move(session));
    const int newIndex = static_cast<int>(projectSessions_.size()) - 1;
    activeProjectSession_ = newIndex;
    ProjectSession *opened = activeProjectSession();
    bindUnownedDocumentsToActiveProject();
    refreshProjectModels();
    refreshProjectTabs();
    if (ImageDocument *current = activeDocument(); current && current->projectSessionId != 0 && current->projectSessionId != opened->id && !aiBusy_)
        activateDocument(-1, true);
    for (ImageDocument *doc : documents_) {
        if (doc && doc->projectSessionId == opened->id)
            refreshDocMarks(doc);
    }
    restoreChatForActiveDocument();
    const QString status = trApp("Opened project %1 (%2 image(s), schema version %3).").arg(path).arg(cachedProjectImages_.size()).arg(opened->store->schemaVersion());
    setProjectStatus(status);
    recordTimeline(QStringLiteral("project"), trApp("Opened project %1").arg(QFileInfo(path).fileName()),
                   trApp("%1 image(s) · schema v%2").arg(cachedProjectImages_.size()).arg(opened->store->schemaVersion()));
    saveSetting(QStringLiteral("workspace/lastProject"), opened->store->path());
    refreshLastWorkspaceInfo();
    emit onboardingChanged();
    updateInspector();
    return true;
}

void AppController::closeProject()
{
    if (activeProjectSession_ < 0) {
        setProjectStatus(trApp("No project is open."));
        return;
    }
    const QString closedName = projectPath().isEmpty() ? QString() : QFileInfo(projectPath()).fileName();
    closeProjectTab(activeProjectSession_);
    if (!closedName.isEmpty())
        setProjectStatus(trApp("Closed project tab %1. Open images remain available as unassigned documents.").arg(closedName));
    refreshProjectModels();
    updateInspector();
}

void AppController::addActiveImageToProject()
{
    ImageDocument *doc = activeDocument();
    ProjectSession *session = activeProjectSession();
    if (!session || !session->store || !session->store->isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Create or open a project before adding an image."));
        return;
    }
    if (!doc)
        return;
    if (doc->projectSessionId != 0 && doc->projectSessionId != session->id) {
        showMessage(QStringLiteral("info"), trApp("The active image belongs to another project tab. Switch to that project tab or close its project to add the image here."));
        return;
    }
    if (doc->projectSessionId == session->id && doc->projectImageId > 0) {
        setProjectStatus(trApp("The active image is already part of this project."));
        return;
    }
    QString err;
    qint64 id = 0;
    const QFileInfo fi(doc->path_);
    if (!session->store->addImage(doc->path_, doc->sha256_, static_cast<qint64>(doc->image_->imageSize), fi.lastModified().toMSecsSinceEpoch(), doc->name_, &err, &id)) {
        setProjectStatus(trApp("Could not add image: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return;
    }
    doc->projectImageId = id;
    doc->projectSessionId = session->id;
    const QSet<QString> marks = doc->treeModel_->bookmarkedKeys();
    for (const QString &key : marks) {
        QString bErr;
        session->store->addBookmark(id, key, QString(), &bErr);
    }
    refreshProjectModels();
    refreshDocMarks(doc);
    indexDocumentKnowledge(doc, false);
    setProjectStatus(trApp("Added %1 to project. The original file is referenced by path and SHA-256; it is not copied into the database.").arg(doc->name_));
    updateInspector();
}

void AppController::verifyProjectImage(int row)
{
    if (!projectStore().isOpen() || row < 0 || row >= cachedProjectImages_.size())
        return;
    const qint64 id = cachedProjectImages_[row].id;
    QString err;
    const QString status = projectStore().verifyImage(id, &err);
    refreshProjectModels();
    if (!err.isEmpty())
        setProjectStatus(trApp("Image verification error: %1").arg(err));
    else
        setProjectStatus(trApp("Image verification result: %1. SHA-256 is re-hashed from the referenced file; 'modified' means the bytes changed.").arg(status));
}

void AppController::relinkProjectImage(int row)
{
    if (!projectStore().isOpen() || row < 0 || row >= cachedProjectImages_.size())
        return;
    const qint64 id = cachedProjectImages_[row].id;
    const QString path = chooseOpenFile(trApp("Relink missing or moved source image"), QDir::homePath(), trApp("Firmware and binary images (*.bin *.rom *.cap *.fd *.img *.efi *.exe *.dll *.elf);;All files (*)"));
    if (path.isEmpty())
        return;
    QString err;
    if (!projectStore().relinkImage(id, path, &err)) {
        setProjectStatus(trApp("Relink failed: %1").arg(err));
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
    for (ImageDocument *doc : documents_) {
        if (doc->projectImageId == id && doc->projectSessionId == activeProjectSession()->id) {
            refreshDocMarks(doc);
            restoreChatForActiveDocument();
        }
    }
    setProjectStatus(trApp("Relinked image after verifying that its SHA-256 matches the project record."));
    updateInspector();
}

void AppController::removeProjectImage(int row)
{
    if (!projectStore().isOpen() || row < 0 || row >= cachedProjectImages_.size())
        return;
    const ProjectImage pi = cachedProjectImages_[row];
    QString err;
    if (!projectStore().removeImage(pi.id, &err)) {
        setProjectStatus(trApp("Could not remove image from project: %1").arg(err));
        return;
    }
    for (ImageDocument *doc : documents_) {
        if (doc->projectImageId == pi.id && doc->projectSessionId == activeProjectSession()->id) {
            doc->projectImageId = 0;
            doc->projectSessionId = 0;
            refreshDocMarks(doc);
        }
    }
    refreshProjectModels();
    setProjectStatus(trApp("Removed %1 from the project database. The firmware file on disk was not modified or deleted.").arg(pi.label.isEmpty() ? pi.path : pi.label));
    updateInspector();
}

void AppController::addGuidLabelFromUi(const QString &guid, const QString &label)
{
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open or create a project before adding user-defined GUID labels."));
        return;
    }
    QString err;
    if (!projectStore().addGuidLabel(guid, label, QStringLiteral("User-defined"), &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
    showMessage(QStringLiteral("info"), trApp("Stored user-defined GUID label in the project. User labels are kept separate from standardized identifiers."));
}

void AppController::removeGuidLabelRow(int row)
{
    if (!projectStore().isOpen() || row < 0 || row >= projectGuidModel_->count())
        return;
    const qint64 id = projectGuidModel_->recordAt(row).value(QStringLiteral("id")).toLongLong();
    QString err;
    if (!projectStore().removeGuidLabel(id, &err)) {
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
                 if (projectStore().isOpen()) {
                     QString dbErr;
                     projectStore().addExportRecord(sha, formatKey, path, &dbErr);
                     refreshProjectModels();
                 }
                 recordTimeline(QStringLiteral("export"), trApp("Exported %1 report").arg(formatKey), path);
                 showMessage(QStringLiteral("info"), trApp("Exported %1 report to %2").arg(formatKey, path)); }, [this](const QString &error) { showMessage(QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? trApp("Report export cancelled.") : trApp("Report export failed: %1").arg(error)); });
}

void AppController::exportManifestDialog()
{
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before exporting a project manifest."));
        return;
    }
    const QString path = chooseSaveFile(trApp("Export project manifest (metadata only)"), QDir::home().filePath(QStringLiteral("project-manifest.json")), trApp("JSON manifests (*.json)"));
    if (path.isEmpty())
        return;
    QString err;
    if (!projectStore().exportManifest(path, &err)) {
        showMessage(QStringLiteral("error"), trApp("Manifest export failed: %1").arg(err));
        return;
    }
    QString dbErr;
    if (!projectStore().addExportRecord(QStringLiteral(""), QStringLiteral("manifest"), path, &dbErr))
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
    if (projectStore().isOpen())
        closeProject();
    QString err;
    if (!projectStore().importManifest(manifest, target, &err)) {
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
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before creating a database backup."));
        return;
    }
    const QString path = chooseSaveFile(trApp("Back up project database"), QDir::home().filePath(QStringLiteral("firmwarescope-backup.sqlite")),
                                        trApp("SQLite backup files (*.sqlite *.db);;All files (*)"));
    if (path.isEmpty())
        return;
    QString err;
    if (!projectStore().backupProject(path, &err)) {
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
    if (projectStore().isOpen())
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
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before pruning caches and history."));
        return false;
    }
    QString err;
    qint64 removed = 0;
    if (!projectStore().pruneCaches(128, 16LL * 1024 * 1024, 100, &removed, &err)) {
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
    if (projectStore().isOpen()) {
        QString dbErr;
        projectStore().addExportRecord(doc->sha256_, fmt, path, &dbErr);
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
