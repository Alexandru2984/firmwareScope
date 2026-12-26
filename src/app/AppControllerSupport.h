#pragma once

#include "app/AppController.h"

#include <QCoreApplication>

// Helpers shared by the source files that implement AppController.

namespace fs {

inline QString trApp(const char *text)
{
    return QCoreApplication::translate("AppController", text);
}

[[nodiscard]] QString chooseOpenFile(const QString &title, const QString &initial, const QString &filter);
[[nodiscard]] QStringList chooseOpenFiles(const QString &title, const QString &initial, const QString &filter);
[[nodiscard]] QString chooseSaveFile(const QString &title, const QString &initial, const QString &filter);
[[nodiscard]] QString chooseDirectory(const QString &title, const QString &initial);
[[nodiscard]] QVariantList fieldList(const QList<QPair<QString, QString>> &pairs);
[[nodiscard]] std::vector<ExecutableRecord> collectExecutableRecords(const FirmwareImage &image, const CancellationToken &token);

} // namespace fs
