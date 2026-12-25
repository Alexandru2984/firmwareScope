#include "app/OfflineNetwork.h"

#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkRequest>

namespace fs {
namespace {

class OfflineNetworkAccessManager final : public QNetworkAccessManager {
public:
    using QNetworkAccessManager::QNetworkAccessManager;

protected:
    QNetworkReply *createRequest(Operation, const QNetworkRequest &, QIODevice *) override
    {
        // An empty URL yields a regular failed reply without opening any connection or file.
        return QNetworkAccessManager::createRequest(GetOperation, QNetworkRequest(), nullptr);
    }
};

} // namespace

QNetworkAccessManager *OfflineNetworkAccessManagerFactory::create(QObject *parent)
{
    auto *manager = new OfflineNetworkAccessManager(parent);
    manager->setProxy(QNetworkProxy::NoProxy);
    return manager;
}

} // namespace fs
