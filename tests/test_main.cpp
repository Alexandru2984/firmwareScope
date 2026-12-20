#include <catch2/catch_session.hpp>
#include <QCoreApplication>

#include "core/Version.h"

#include <vector>
#include <string>

int main(int argc, char **argv)
{
    std::vector<std::string> storage;
    storage.reserve(static_cast<size_t>(argc));
    std::vector<char *> qtArgv;
    qtArgv.reserve(static_cast<size_t>(argc) + 1);
    for (int i = 0; i < argc; ++i) {
        storage.emplace_back(argv[i] ? argv[i] : "");
    }
    for (std::string &s : storage)
        qtArgv.push_back(s.data());
    qtArgv.push_back(nullptr);
    int qtArgc = argc;
    QCoreApplication app(qtArgc, qtArgv.data());
    QCoreApplication::setOrganizationName(QStringLiteral("FirmwareScope"));
    QCoreApplication::setApplicationName(QStringLiteral("FirmwareScopeTests"));
    QCoreApplication::setApplicationVersion(QString::fromLatin1(fs::kAppVersion));
    return Catch::Session().run(argc, argv);
}
