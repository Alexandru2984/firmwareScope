#pragma once

#include <QJsonObject>
#include <QString>

namespace fs {

/// Writes text to standard output, terminated by exactly one newline when it has none.
void outLine(const QString &text);
/// Writes an error to standard error, as compact JSON or as plain text.
void errorOut(const QString &message, bool json);
[[nodiscard]] QString prettyJson(const QJsonObject &object);
/// Tool identity embedded in machine-readable output.
[[nodiscard]] QJsonObject toolObj();

} // namespace fs
