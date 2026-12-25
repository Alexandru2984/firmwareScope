#pragma once

#include <QQmlNetworkAccessManagerFactory>

namespace fs {

/// Denies every network request issued by the QML engine (image sources, rich-text resources,
/// XMLHttpRequest). The interface only loads compiled-in qrc resources, which never use a network
/// access manager. The local AI client owns a separate loopback-only manager.
class OfflineNetworkAccessManagerFactory final : public QQmlNetworkAccessManagerFactory {
public:
    QNetworkAccessManager *create(QObject *parent) override;
};

} // namespace fs
