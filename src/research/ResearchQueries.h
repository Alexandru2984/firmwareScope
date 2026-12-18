#pragma once

#include "core/Cancellation.h"
#include "research/ComponentLineage.h"
#include "research/CorpusIndex.h"
#include "research/ExecutableSimilarity.h"

#include <QJsonObject>
#include <QString>

namespace fs {

struct ResearchQueryRequest {
    QString kind; // artifact | firmware_with_artifact | guid | component_versions | certificate | same_content_paths |
        // similar_executables | first_appearance | unresolved_components | acpi_method | library_component | component
    QString value;
    QString firmwareSha;
    QString componentId;
    QString manufacturer;
    QString deviceFamily;
    QString architecture;
    QString formatKey;
    QString versionLabel;
    QString artifactType;
    QString evidenceClass;
    QString path;
    bool approximate = false;
    int limit = 200;
    int offset = 0;
};

struct ResearchQueryResponse {
    bool ok = false;
    QString error;
    QString kind;
    QString summary;
    QJsonObject result;
    QStringList warnings;
};

[[nodiscard]] ResearchQueryResponse executeResearchQuery(const CorpusIndex &corpus, const ResearchQueryRequest &request,
                                                         const CancellationToken &token = {});
[[nodiscard]] QJsonObject researchQueryResponseToJson(const ResearchQueryResponse &response);

} // namespace fs
