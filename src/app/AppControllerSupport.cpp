#include "app/AppControllerSupport.h"

#include <QFileDialog>
#include <QFileInfo>
#include <QGuiApplication>
#include <QWindow>

namespace fs {

namespace {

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

} // namespace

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

QVariantList fieldList(const QList<QPair<QString, QString>> &pairs)
{
    QVariantList list;
    list.reserve(pairs.size());
    for (const auto &[k, v] : pairs)
        list.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}});
    return list;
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

} // namespace fs
