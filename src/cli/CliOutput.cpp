#include "cli/CliOutput.h"

#include "core/Version.h"
#include "firmware/FirmwareParser.h"

#include <QJsonDocument>

#include <iostream>

namespace fs {

void outLine(const QString &text)
{
    std::cout << text.toUtf8().constData();
    if (!text.endsWith(QLatin1Char('\n')))
        std::cout << '\n';
    std::cout.flush();
}

void errorOut(const QString &message, bool json)
{
    if (json) {
        QJsonObject o;
        o.insert(QStringLiteral("ok"), false);
        o.insert(QStringLiteral("error"), message);
        std::cerr << QJsonDocument(o).toJson(QJsonDocument::Compact).constData() << '\n';
    } else {
        std::cerr << "Error: " << message.toUtf8().constData() << '\n';
    }
    std::cerr.flush();
}

QString prettyJson(const QJsonObject &o)
{
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Indented));
}

QJsonObject toolObj()
{
    return QJsonObject{{QStringLiteral("name"), QString::fromLatin1(kAppName)}, {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}, {QStringLiteral("parserVersion"), QString::fromLatin1(kParserVersion)}};
}

} // namespace fs
