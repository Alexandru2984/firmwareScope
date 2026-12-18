#include "reporting/InvestigationBundle.h"

#include "core/Hash.h"
#include "core/Version.h"
#include "reporting/Reporting.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QFileInfo>
#include <QRegularExpression>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sys/stat.h>

namespace fs {
namespace {

QString trBundle(const char *text)
{
    return QCoreApplication::translate("InvestigationBundle", text);
}

constexpr qsizetype kMaxBundleBytes = 32 * 1024 * 1024;
constexpr qsizetype kMaxSectionBytes = 4 * 1024 * 1024;

QString bundleTimestamp(const QString &overrideTs)
{
    if (!overrideTs.trimmed().isEmpty())
        return overrideTs.trimmed().left(64);
    const QByteArray epoch = qgetenv("SOURCE_DATE_EPOCH");
    if (!epoch.isEmpty()) {
        bool ok = false;
        const qint64 secs = epoch.trimmed().toLongLong(&ok);
        if (ok)
            return QDateTime::fromSecsSinceEpoch(secs, Qt::UTC).toString(Qt::ISODate);
    }
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
}

qint64 compactSize(const QJsonObject &o)
{
    return QJsonDocument(o).toJson(QJsonDocument::Compact).size();
}

QJsonObject boundedSection(const QJsonObject &full, const QJsonObject &summary, bool *truncatedOut)
{
    if (compactSize(full) <= kMaxSectionBytes)
        return full;
    if (truncatedOut)
        *truncatedOut = true;
    QJsonObject out = summary;
    out.insert(QStringLiteral("sectionTruncated"), true);
    out.insert(QStringLiteral("sectionTruncationNote"),
               trBundle("Full section exceeded the bundle per-section bound; bounded summary retained."));
    return out;
}

QString arrayJoin(const QJsonArray &array, int maxItems = 8)
{
    QStringList parts;
    for (int i = 0; i < array.size() && i < maxItems; ++i)
        parts.append(array.at(i).toString().left(200));
    return parts.join(QStringLiteral(", "));
}

} // namespace

QJsonObject buildInvestigationBundle(const InvestigationBundleInputs &inputs, const CancellationToken &token,
                                     const ProgressFn &progress)
{
    QJsonObject bundle;
    bundle.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.investigation-bundle.v1"));
    bundle.insert(QStringLiteral("bundleFormatVersion"), 1);
    bundle.insert(QStringLiteral("exportedAt"), bundleTimestamp(inputs.timestamp));
    bundle.insert(QStringLiteral("generatedBy"), QJsonObject{{QStringLiteral("name"), QString::fromLatin1(kAppName)},
                                                             {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}});
    const QFileInfo sourceInfo(inputs.imagePath);
    QJsonObject source;
    source.insert(QStringLiteral("label"), inputs.imageLabel.isEmpty() ? sourceInfo.fileName() : inputs.imageLabel.left(300));
    source.insert(QStringLiteral("fileName"), sourceInfo.fileName().left(300));
    source.insert(QStringLiteral("sha256"), inputs.imageSha256.trimmed().toLower().left(128));
    source.insert(QStringLiteral("size"), static_cast<double>(inputs.imageSize));
    source.insert(QStringLiteral("formatKey"), inputs.formatKey);
    source.insert(QStringLiteral("formatLabel"), inputs.formatLabel);
    bundle.insert(QStringLiteral("source"), source);
    bundle.insert(QStringLiteral("safetyNote"),
                  trBundle("Bundle contains metadata and evidence links only; no firmware bytes, extracted file contents, secrets or executable payloads are embedded. Importers must treat all fields as untrusted data."));

    bool truncated = false;
    QJsonObject summary;
    QStringList warnings;
    if ((inputs.firmware && inputs.firmware->root) || inputs.embedded || inputs.embeddedAnalysis) {
        // Firmware summary.
        if (inputs.firmware) {
            const FirmwareImage &fw = *inputs.firmware;
            QJsonObject fs;
            fs.insert(QStringLiteral("parserVersion"), fw.parserVersion);
            fs.insert(QStringLiteral("detectionId"), fw.detection.id);
            fs.insert(QStringLiteral("detectionDescription"), fw.detection.description);
            fs.insert(QStringLiteral("detectionConfidence"), QString::fromLatin1(confidenceKey(fw.detection.confidence)));
            fs.insert(QStringLiteral("nodeCount"), static_cast<double>(fw.stats.nodeCount));
            fs.insert(QStringLiteral("fileCount"), static_cast<double>(fw.stats.fileCount));
            fs.insert(QStringLiteral("firmwareVolumeCount"), static_cast<double>(fw.stats.firmwareVolumeCount));
            fs.insert(QStringLiteral("sectionCount"), static_cast<double>(fw.stats.sectionCount));
            fs.insert(QStringLiteral("executableSectionCount"), static_cast<double>(fw.stats.executableSectionCount));
            fs.insert(QStringLiteral("warningCount"), static_cast<int>(fw.warnings.size()));
            summary.insert(QStringLiteral("firmware"), fs);
        }
        if (inputs.security) {
            QJsonObject sec;
            sec.insert(QStringLiteral("ok"), inputs.security->ok);
            sec.insert(QStringLiteral("summary"), inputs.security->summary.left(1000));
            sec.insert(QStringLiteral("itemCount"), static_cast<int>(inputs.security->items.size()));
            sec.insert(QStringLiteral("securityModuleCount"), inputs.security->securityModuleCount);
            sec.insert(QStringLiteral("signatureListCount"), inputs.security->signatureListCount);
            sec.insert(QStringLiteral("certificateCount"), inputs.security->certificateCount);
            sec.insert(QStringLiteral("parsedCertificateCount"), inputs.security->parsedCertificateCount);
            sec.insert(QStringLiteral("secureBootReferenceCount"), inputs.security->secureBootReferenceCount);
            sec.insert(QStringLiteral("tpmReferenceCount"), inputs.security->tpmReferenceCount);
            sec.insert(QStringLiteral("cryptographicallyVerifiedCount"), inputs.security->cryptographicallyVerifiedCount);
            sec.insert(QStringLiteral("trustEstablishedCount"), inputs.security->trustEstablishedCount);
            sec.insert(QStringLiteral("runtimeConfigurationVerifiedCount"), inputs.security->runtimeConfigurationVerifiedCount);
            QJsonArray items;
            for (int i = 0; i < static_cast<int>(inputs.security->items.size()) && i < 2048; ++i) {
                token.throwIfCancelled();
                const SecurityInventoryItem &it = inputs.security->items[static_cast<size_t>(i)];
                QJsonObject io;
                io.insert(QStringLiteral("id"), it.id);
                io.insert(QStringLiteral("category"), it.category);
                io.insert(QStringLiteral("label"), it.label.left(300));
                io.insert(QStringLiteral("parseState"), it.parseState);
                io.insert(QStringLiteral("confidence"), it.confidence);
                io.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(it.sourceOffset, 0, 16));
                io.insert(QStringLiteral("provenance"), it.provenance.left(400));
                io.insert(QStringLiteral("signatureCryptographicallyVerified"), it.signatureCryptographicallyVerified);
                io.insert(QStringLiteral("trustEstablished"), it.trustEstablished);
                io.insert(QStringLiteral("runtimeConfigurationVerified"), it.runtimeConfigurationVerified);
                items.append(io);
            }
            sec.insert(QStringLiteral("items"), items);
            if (inputs.security->items.size() > 2048)
                truncated = true;
            summary.insert(QStringLiteral("securityInventory"), sec);
        }
        if (inputs.dependencies) {
            summary.insert(QStringLiteral("dependencyAnalysis"), QJsonObject{{QStringLiteral("ok"), inputs.dependencies->ok},
                                                                             {QStringLiteral("summary"), inputs.dependencies->summary.left(1000)},
                                                                             {QStringLiteral("moduleCount"), inputs.dependencies->moduleCount},
                                                                             {QStringLiteral("depexModuleCount"), inputs.dependencies->depexModuleCount},
                                                                             {QStringLiteral("resolvedDependencyEdges"), inputs.dependencies->resolvedDependencyEdges},
                                                                             {QStringLiteral("cycleCount"), inputs.dependencies->cycleCount}});
            bundle.insert(QStringLiteral("dependencyAnalysis"),
                          boundedSection(dependencyAnalysisToJson(*inputs.dependencies),
                                         summary.value(QStringLiteral("dependencyAnalysis")).toObject(), &truncated));
        }
        if (inputs.crypto) {
            const QJsonObject cj = cryptoImageVerificationToJson(*inputs.crypto);
            summary.insert(QStringLiteral("cryptographicVerification"),
                           QJsonObject{{QStringLiteral("ok"), inputs.crypto->ok},
                                       {QStringLiteral("summary"), inputs.crypto->summary.left(1000)},
                                       {QStringLiteral("verifiedTrustedCount"), inputs.crypto->verifiedTrustedCount},
                                       {QStringLiteral("verifiedUntrustedCount"), inputs.crypto->verifiedUntrustedCount},
                                       {QStringLiteral("invalidCount"), inputs.crypto->invalidCount},
                                       {QStringLiteral("unsupportedOrMalformedCount"), inputs.crypto->unsupportedOrMalformedCount}});
            bundle.insert(QStringLiteral("cryptographicVerification"),
                          boundedSection(cj, summary.value(QStringLiteral("cryptographicVerification")).toObject(), &truncated));
        }
        if (inputs.components) {
            summary.insert(QStringLiteral("components"),
                           QJsonObject{{QStringLiteral("ok"), inputs.components->ok},
                                       {QStringLiteral("summary"), inputs.components->summary.left(1000)},
                                       {QStringLiteral("componentCount"), static_cast<int>(inputs.components->components.size())},
                                       {QStringLiteral("advisoryCount"), static_cast<int>(inputs.components->advisories.size())}});
            const QJsonObject cj = componentInventoryToJson(*inputs.components, inputs.imageLabel, inputs.imageSha256);
            bundle.insert(QStringLiteral("components"), boundedSection(cj, summary.value(QStringLiteral("components")).toObject(), &truncated));
        }
        if (inputs.embedded) {
            QJsonObject full = embeddedImageToJson(*inputs.embedded, inputs.imageLabel, inputs.imageSha256);
            QJsonArray boundedNodes;
            int maxNodes = std::clamp(inputs.maxEmbeddedNodes, 16, 20000);
            for (int i = 0; i < full.value(QStringLiteral("nodes")).toArray().size() && i < maxNodes; ++i)
                boundedNodes.append(full.value(QStringLiteral("nodes")).toArray().at(i));
            full.insert(QStringLiteral("nodes"), boundedNodes);
            if (inputs.embedded->nodes.size() > maxNodes) {
                full.insert(QStringLiteral("nodesTruncated"), true);
                truncated = true;
            }
            QJsonObject es = embeddedImageSummary(*inputs.embedded).isEmpty()
                                 ? QJsonObject{}
                                 : QJsonObject::fromVariantMap(embeddedImageSummary(*inputs.embedded));
            summary.insert(QStringLiteral("embedded"), es);
            bundle.insert(QStringLiteral("embedded"), boundedSection(full, es, &truncated));
        }
        if (inputs.embeddedAnalysis) {
            summary.insert(QStringLiteral("embeddedAnalysis"),
                           QJsonObject{{QStringLiteral("ok"), inputs.embeddedAnalysis->ok},
                                       {QStringLiteral("summary"), inputs.embeddedAnalysis->summary.left(1000)},
                                       {QStringLiteral("referenceOnlyCount"), inputs.embeddedAnalysis->referenceOnlyCount},
                                       {QStringLiteral("executableCount"), static_cast<int>(inputs.embeddedAnalysis->executables.size())},
                                       {QStringLiteral("packageCount"), static_cast<int>(inputs.embeddedAnalysis->packages.size())}});
            bundle.insert(QStringLiteral("embeddedAnalysis"),
                          boundedSection(embeddedAnalysisToJson(*inputs.embeddedAnalysis),
                                         summary.value(QStringLiteral("embeddedAnalysis")).toObject(), &truncated));
        }
        if (inputs.embeddedComponents) {
            summary.insert(QStringLiteral("embeddedComponents"),
                           QJsonObject{{QStringLiteral("ok"), inputs.embeddedComponents->ok},
                                       {QStringLiteral("summary"), inputs.embeddedComponents->summary.left(1000)},
                                       {QStringLiteral("componentCount"), static_cast<int>(inputs.embeddedComponents->components.size())}});
            bundle.insert(QStringLiteral("embeddedComponents"),
                          boundedSection(componentInventoryToJson(*inputs.embeddedComponents, inputs.imageLabel, inputs.imageSha256),
                                         summary.value(QStringLiteral("embeddedComponents")).toObject(), &truncated));
        }
    }
    // Findings.
    QJsonArray findings;
    if (inputs.findings) {
        for (size_t i = 0; i < inputs.findings->size() && i < 2000; ++i) {
            token.throwIfCancelled();
            const Finding &f = (*inputs.findings)[i];
            QJsonObject fo;
            fo.insert(QStringLiteral("id"), f.id);
            fo.insert(QStringLiteral("category"), f.category);
            fo.insert(QStringLiteral("severity"), f.severity);
            fo.insert(QStringLiteral("confidence"), f.confidence);
            fo.insert(QStringLiteral("title"), f.title.left(400));
            fo.insert(QStringLiteral("description"), f.description.left(2000));
            fo.insert(QStringLiteral("evidence"), f.evidence.left(4000));
            fo.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(f.offset, 0, 16));
            fo.insert(QStringLiteral("length"), static_cast<double>(f.length));
            findings.append(fo);
        }
        if (inputs.findings->size() > 2000) {
            truncated = true;
            warnings.append(trBundle("Findings capped at 2000 entries in the bundle."));
        }
    }
    bundle.insert(QStringLiteral("findings"), findings);
    bundle.insert(QStringLiteral("notes"), QJsonArray::fromStringList([&]() {
                      QStringList clipped;
                      for (const QString &n : inputs.notes) {
                          if (clipped.size() >= 256)
                              break;
                          clipped.append(n.left(4000));
                      }
                      return clipped;
                  }()));
    bundle.insert(QStringLiteral("bookmarks"), QJsonArray::fromStringList([&]() {
                      QStringList clipped;
                      for (const QString &b : inputs.bookmarks) {
                          if (clipped.size() >= 256)
                              break;
                          clipped.append(b.left(400));
                      }
                      return clipped;
                  }()));

    // Flatten evidence links from component evidence details (both UEFI and embedded inventories).
    QJsonArray evidenceIndex;
    auto addComponentEvidence = [&](const ComponentInventoryResult *inv, const QString &layer) {
        if (!inv)
            return;
        for (const ComponentFinding &c : inv->components) {
            for (const ComponentEvidence &e : c.evidenceDetails) {
                if (evidenceIndex.size() >= 8000) {
                    truncated = true;
                    return;
                }
                QJsonObject eo;
                eo.insert(QStringLiteral("id"), e.evidenceId.isEmpty() ? QStringLiteral("%1:%2:%3").arg(layer, c.id).arg(evidenceIndex.size()) : e.evidenceId);
                eo.insert(QStringLiteral("layer"), layer);
                eo.insert(QStringLiteral("componentId"), c.id);
                eo.insert(QStringLiteral("kind"), e.kind);
                eo.insert(QStringLiteral("detail"), e.detail.left(600));
                eo.insert(QStringLiteral("provenance"), e.provenance.left(400));
                eo.insert(QStringLiteral("path"), e.path.left(500));
                eo.insert(QStringLiteral("nodeIndex"), e.nodeIndex);
                eo.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(e.offset, 0, 16));
                eo.insert(QStringLiteral("confidence"), e.confidence);
                eo.insert(QStringLiteral("identificationState"), c.identificationState);
                evidenceIndex.append(eo);
            }
        }
    };
    addComponentEvidence(inputs.components, QStringLiteral("uefi"));
    addComponentEvidence(inputs.embeddedComponents, QStringLiteral("embedded"));
    if (inputs.security) {
        for (const SecurityInventoryItem &it : inputs.security->items) {
            if (evidenceIndex.size() >= 8000) {
                truncated = true;
                break;
            }
            QJsonObject eo;
            eo.insert(QStringLiteral("id"), it.id);
            eo.insert(QStringLiteral("layer"), QStringLiteral("security"));
            eo.insert(QStringLiteral("componentId"), QString());
            eo.insert(QStringLiteral("kind"), it.category);
            eo.insert(QStringLiteral("detail"), it.label.left(400));
            eo.insert(QStringLiteral("provenance"), it.provenance.left(400));
            eo.insert(QStringLiteral("path"), QString());
            eo.insert(QStringLiteral("nodeIndex"), -1);
            eo.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(it.sourceOffset, 0, 16));
            eo.insert(QStringLiteral("confidence"), it.confidence);
            eo.insert(QStringLiteral("identificationState"), it.parseState);
            evidenceIndex.append(eo);
        }
    }
    if (inputs.findings) {
        for (size_t i = 0; i < inputs.findings->size() && i < 500 && evidenceIndex.size() < 8000; ++i) {
            const Finding &f = (*inputs.findings)[i];
            QJsonObject eo;
            eo.insert(QStringLiteral("id"), QStringLiteral("finding:%1").arg(f.id));
            eo.insert(QStringLiteral("layer"), QStringLiteral("finding"));
            eo.insert(QStringLiteral("componentId"), QString());
            eo.insert(QStringLiteral("kind"), f.category);
            eo.insert(QStringLiteral("detail"), f.title.left(400));
            eo.insert(QStringLiteral("provenance"), f.source.left(200));
            eo.insert(QStringLiteral("path"), QString());
            eo.insert(QStringLiteral("nodeIndex"), -1);
            eo.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(f.offset, 0, 16));
            eo.insert(QStringLiteral("confidence"), f.confidence);
            eo.insert(QStringLiteral("identificationState"), QStringLiteral("observed"));
            evidenceIndex.append(eo);
        }
    }
    if (inputs.embedded) {
        for (const EmbeddedNode &node : inputs.embedded->nodes) {
            if (evidenceIndex.size() >= 8000) {
                truncated = true;
                break;
            }
            if (node.kind == EmbeddedNodeKind::Directory || node.kind == EmbeddedNodeKind::Other)
                continue;
            QJsonObject eo;
            eo.insert(QStringLiteral("id"), QStringLiteral("embedded:node:%1").arg(node.index));
            eo.insert(QStringLiteral("layer"), QStringLiteral("embedded"));
            eo.insert(QStringLiteral("componentId"), QString());
            eo.insert(QStringLiteral("kind"), QStringLiteral("embedded_") + embeddedNodeKindKey(node.kind));
            eo.insert(QStringLiteral("detail"), (node.path.isEmpty() ? node.name : node.path).left(600));
            eo.insert(QStringLiteral("provenance"), node.provenance.left(400));
            eo.insert(QStringLiteral("path"), node.path.left(500));
            eo.insert(QStringLiteral("nodeIndex"), node.index);
            eo.insert(QStringLiteral("offset"), formatOffset(node.sourceOffset));
            eo.insert(QStringLiteral("confidence"), node.warnings.isEmpty() ? QStringLiteral("confirmed") : QStringLiteral("probable"));
            eo.insert(QStringLiteral("identificationState"), embeddedNodeKindKey(node.kind));
            evidenceIndex.append(eo);
        }
    }
    bundle.insert(QStringLiteral("evidenceIndex"), evidenceIndex);
    bundle.insert(QStringLiteral("summary"), summary);
    bundle.insert(QStringLiteral("truncated"), truncated);
    bundle.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(warnings));
    bundle.insert(QStringLiteral("limitations"),
                  trBundle("Offline static evidence bundle only. No firmware bytes are included; hashes and metadata do not prove authenticity, runtime state, vulnerability or license obligations. Re-open original firmware separately for byte-level inspection."));
    if (progress)
        progress(1, 1);
    return bundle;
}

QByteArray serializeInvestigationBundle(const QJsonObject &bundle)
{
    return QJsonDocument(bundle).toJson(QJsonDocument::Indented);
}

InvestigationBundleInspection inspectInvestigationBundle(const QByteArray &bytes, QString *error)
{
    InvestigationBundleInspection out;
    auto fail = [&](const QString &msg) {
        out.ok = false;
        out.error = msg;
        if (error)
            *error = msg;
        return out;
    };
    if (bytes.isEmpty())
        return fail(trBundle("Investigation bundle is empty."));
    if (bytes.size() > kMaxBundleBytes)
        return fail(trBundle("Investigation bundle exceeds the %1-byte bound.").arg(kMaxBundleBytes));
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return fail(trBundle("Investigation bundle is not a valid JSON object: %1").arg(pe.errorString()));
    const QJsonObject root = doc.object();
    out.schema = root.value(QStringLiteral("schema")).toString();
    if (out.schema != QStringLiteral("firmwarescope.investigation-bundle.v1"))
        return fail(trBundle("Unsupported investigation bundle schema '%1'.").arg(out.schema.left(120)));
    if (root.value(QStringLiteral("bundleFormatVersion")).toInt(-1) != 1)
        return fail(trBundle("Unsupported investigation bundle format version."));
    if (!root.value(QStringLiteral("source")).isObject())
        return fail(trBundle("Investigation bundle is missing its source descriptor."));
    const QJsonObject source = root.value(QStringLiteral("source")).toObject();
    out.sourceLabel = source.value(QStringLiteral("label")).toString().left(300);
    out.sourceSha256 = source.value(QStringLiteral("sha256")).toString().left(128);
    out.sourceSize = static_cast<uint64_t>(std::max(0.0, source.value(QStringLiteral("size")).toDouble()));
    out.formatKey = source.value(QStringLiteral("formatKey")).toString().left(120);
    out.formatLabel = source.value(QStringLiteral("formatLabel")).toString().left(200);
    out.exportedAt = root.value(QStringLiteral("exportedAt")).toString().left(80);
    if (!out.sourceSha256.isEmpty()) {
        static const QRegularExpression shaRe(QStringLiteral("^[0-9a-f]{64}$"));
        if (!shaRe.match(out.sourceSha256).hasMatch())
            return fail(trBundle("Investigation bundle source SHA-256 is not a 64-character lowercase hex digest."));
    }
    auto sectionCount = [&](const QString &key) -> int {
        const QJsonValue v = root.value(key);
        return v.isObject() ? 1 : 0;
    };
    out.hasSecurity = sectionCount(QStringLiteral("securityInventory")) > 0 || root.value(QStringLiteral("summary")).toObject().contains(QStringLiteral("securityInventory"));
    out.hasComponents = root.value(QStringLiteral("components")).isObject() || root.value(QStringLiteral("summary")).toObject().contains(QStringLiteral("components"));
    out.hasEmbedded = root.value(QStringLiteral("embedded")).isObject();
    out.hasEmbeddedAnalysis = root.value(QStringLiteral("embeddedAnalysis")).isObject();
    out.hasCryptoVerification = root.value(QStringLiteral("cryptographicVerification")).isObject();
    out.hasDependencies = root.value(QStringLiteral("dependencyAnalysis")).isObject();
    out.truncated = root.value(QStringLiteral("truncated")).toBool(false);
    if (!root.value(QStringLiteral("evidenceIndex")).isArray())
        return fail(trBundle("Investigation bundle is missing its evidence index array."));
    const QJsonArray evidence = root.value(QStringLiteral("evidenceIndex")).toArray();
    if (evidence.size() > 10000)
        return fail(trBundle("Investigation bundle evidence index exceeds 10000 entries."));
    out.evidenceCount = evidence.size();
    for (const QJsonValue &v : evidence) {
        if (!v.isObject())
            return fail(trBundle("Investigation bundle evidence index contains a non-object entry."));
        const QJsonObject e = v.toObject();
        if (e.value(QStringLiteral("id")).toString().isEmpty())
            return fail(trBundle("Investigation bundle evidence entry is missing an id."));
    }
    const QJsonObject summary = root.value(QStringLiteral("summary")).toObject();
    if (root.value(QStringLiteral("components")).isObject()) {
        const QJsonArray comps = root.value(QStringLiteral("components")).toObject().value(QStringLiteral("components")).toArray();
        out.componentCount = comps.size();
    } else if (root.value(QStringLiteral("embeddedComponents")).isObject()) {
        out.componentCount = root.value(QStringLiteral("embeddedComponents")).toObject().value(QStringLiteral("components")).toArray().size();
    }
    out.findingCount = root.value(QStringLiteral("findings")).toArray().size();
    out.warningCount = root.value(QStringLiteral("warnings")).toArray().size();
    for (const QJsonValue &w : root.value(QStringLiteral("warnings")).toArray())
        out.warnings.append(w.toString().left(500));
    out.sectionSummary = summary;
    out.ok = true;
    if (error)
        error->clear();
    return out;
}

InvestigationBundleInspection readInvestigationBundleFile(const QString &path, const QString &sourcePath)
{
    InvestigationBundleInspection out;
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        out.error = trBundle("Investigation bundle file is missing, not a regular file or is a symbolic link: %1").arg(path);
        if (!sourcePath.isEmpty())
            out.error += trBundle(" (source reference: %1)").arg(sourcePath.left(200));
        return out;
    }
    if (fi.size() <= 0 || fi.size() > kMaxBundleBytes) {
        out.error = trBundle("Investigation bundle file is empty or exceeds the %1-byte bound.").arg(kMaxBundleBytes);
        return out;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        out.error = trBundle("Cannot open investigation bundle '%1': %2").arg(path, f.errorString());
        return out;
    }
    const QByteArray bytes = f.read(kMaxBundleBytes + 1);
    if (bytes.size() > kMaxBundleBytes) {
        out.error = trBundle("Investigation bundle exceeded its bounded read size.");
        return out;
    }
    return inspectInvestigationBundle(bytes, &out.error);
}

QJsonObject investigationBundleInspectionToJson(const InvestigationBundleInspection &inspection)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.investigation-bundle-inspection.v1"));
    o.insert(QStringLiteral("ok"), inspection.ok);
    o.insert(QStringLiteral("error"), inspection.error);
    o.insert(QStringLiteral("bundleSchema"), inspection.schema);
    o.insert(QStringLiteral("sourceLabel"), inspection.sourceLabel);
    o.insert(QStringLiteral("sourceSha256"), inspection.sourceSha256);
    o.insert(QStringLiteral("sourceSize"), static_cast<double>(inspection.sourceSize));
    o.insert(QStringLiteral("formatKey"), inspection.formatKey);
    o.insert(QStringLiteral("formatLabel"), inspection.formatLabel);
    o.insert(QStringLiteral("exportedAt"), inspection.exportedAt);
    o.insert(QStringLiteral("hasSecurityInventory"), inspection.hasSecurity);
    o.insert(QStringLiteral("hasComponents"), inspection.hasComponents);
    o.insert(QStringLiteral("hasEmbedded"), inspection.hasEmbedded);
    o.insert(QStringLiteral("hasEmbeddedAnalysis"), inspection.hasEmbeddedAnalysis);
    o.insert(QStringLiteral("hasCryptoVerification"), inspection.hasCryptoVerification);
    o.insert(QStringLiteral("hasDependencyAnalysis"), inspection.hasDependencies);
    o.insert(QStringLiteral("truncated"), inspection.truncated);
    o.insert(QStringLiteral("evidenceCount"), inspection.evidenceCount);
    o.insert(QStringLiteral("componentCount"), inspection.componentCount);
    o.insert(QStringLiteral("findingCount"), inspection.findingCount);
    o.insert(QStringLiteral("warningCount"), inspection.warningCount);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(inspection.warnings));
    o.insert(QStringLiteral("sectionSummary"), inspection.sectionSummary);
    o.insert(QStringLiteral("safetyNote"), trBundle("Inspection validates bundle structure only. No content is extracted or executed and no embedded metadata is trusted as instructions."));
    return o;
}

bool writeInvestigationBundleFile(const QString &path, const QByteArray &bytes, bool overwrite, QString *error)
{
    if (bytes.isEmpty() || bytes.size() > kMaxBundleBytes) {
        if (error)
            *error = trBundle("Bundle payload is empty or exceeds the %1-byte bound.").arg(kMaxBundleBytes);
        return false;
    }
    const QFileInfo fi(path);
    if (path.trimmed().isEmpty() || fi.fileName().isEmpty()) {
        if (error)
            *error = trBundle("No investigation bundle output path was provided.");
        return false;
    }
    struct stat st {};
    if (::lstat(QFile::encodeName(fi.absoluteFilePath()).constData(), &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            if (error)
                *error = trBundle("Investigation bundle destination is a symbolic link; refusing to write: %1").arg(fi.absoluteFilePath());
            return false;
        }
        if (!S_ISREG(st.st_mode)) {
            if (error)
                *error = trBundle("Investigation bundle destination is not a regular file: %1").arg(fi.absoluteFilePath());
            return false;
        }
        if (!overwrite) {
            if (error)
                *error = trBundle("Investigation bundle already exists; refusing to overwrite: %1").arg(fi.absoluteFilePath());
            return false;
        }
    }
    return writeReportFile(path, bytes, overwrite, error);
}

} // namespace fs
