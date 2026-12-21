#pragma once

#include "core/Cancellation.h"
#include "development/DevelopmentStore.h"
#include "development/DevelopmentTypes.h"
#include "lab/LabTypes.h"

#include <QJsonObject>
#include <functional>
#include <QString>
#include <QStringList>

namespace fs {

struct DevelopmentValidationProfile {
    QString schema = QStringLiteral("firmwarescope.dev.validation-profile.v1");
    int formatVersion = 1;
    QString id;
    QString name;
    QString projectId;
    QString architecture = QStringLiteral("X64");
    QString platformId = QStringLiteral("x86_64_q35_ovmf");
    QStringList expectedMarkers; // FSDEV:... or FSLAB:... typed markers expected before completion
    QStringList expectedSerialContains; // bounded literal text substrings expected in observed serial lines
    QString completionMarker = QStringLiteral("FSDEV:DONE:0");
    QString ovmfCodePath; // optional explicit system-trusted OVMF path; empty auto-discovers trusted system OVMF
    QString ovmfVarsPath;
    QString machine = QStringLiteral("q35");
    QString acceleration = QStringLiteral("tcg");
    QString cpuModel = QStringLiteral("qemu64");
    int cpuCount = 1;
    int memoryMiB = 256;
    int timeoutMs = 20000;
};

[[nodiscard]] QJsonObject developmentValidationProfileToJson(const DevelopmentValidationProfile &profile);
[[nodiscard]] DevelopmentValidationProfile developmentValidationProfileFromJson(const QJsonObject &object, QString *error = nullptr);
[[nodiscard]] bool validateDevelopmentValidationProfile(const DevelopmentValidationProfile &profile, QString *error = nullptr);
[[nodiscard]] bool saveDevelopmentValidationProfile(DevelopmentStore &store, const DevelopmentValidationProfile &profile,
                                                    bool allowReplace = false, QString *error = nullptr);
[[nodiscard]] bool loadDevelopmentValidationProfile(const DevelopmentStore &store, const QString &id,
                                                    DevelopmentValidationProfile &out, QString *error = nullptr);
[[nodiscard]] QString developmentValidationProfileHash(const DevelopmentValidationProfile &profile);

struct DevelopmentValidationResult {
    bool ok = false; // true only when validation state == passed and record persisted
    QString state; // passed | failed | incomplete | cancelled | timed_out | error
    QString error;
    QString validationId;
    QString buildId;
    QString validationProfileId;
    QString projectId;
    qint64 durationMs = 0;
    QJsonObject result; // firmwarescope.dev.validation-result.v1
    QJsonObject experimentSummary;
    QString serialLogPath;
    QString experimentResultPath;
    QStringList limitations;
    QStringList warnings;
    DevelopmentValidationRecord record;
};

/// Executes a bounded isolated QEMU/OVMF validation of a previously completed, registered build's
/// artifact. Verifies artifact path/hash, current workspace build authorization, trusted OVMF
/// catalog entries, validated QEMU/OVMF profile and structured assertions. Writes validation
/// history and returns the recorded metadata/result. Never uses network/passthrough/host sharing.
[[nodiscard]] DevelopmentValidationResult runDevelopmentValidation(
    const QString &workspaceDir, const QString &buildId, const QString &validationProfileId,
    const CancellationToken &token = {}, const std::function<void(const QString &, int)> &progress = {});

/// Compare two recorded validation results (JSON objects from resultJson/result). Reports observed
/// marker/assertion/duration/state/environment differences; timing differences are not hardware
/// performance claims and small observed output sets do not prove behavioral equivalence.
[[nodiscard]] QJsonObject compareDevelopmentValidationResults(const QJsonObject &left, const QJsonObject &right);

} // namespace fs
