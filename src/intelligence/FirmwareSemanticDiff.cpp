#include "intelligence/FirmwareSemanticDiff.h"

#include "intelligence/UefiIntelligence.h"

#include <QCoreApplication>
#include <QHash>
#include <QJsonArray>
#include <QSet>

#include <algorithm>
#include <utility>

namespace fs {
namespace {

QString trSem(const char *text)
{
    return QCoreApplication::translate("FirmwareSemantics", text);
}

QJsonArray arr(const QStringList &items)
{
    QJsonArray out;
    for (const QString &s : items)
        out.append(s);
    return out;
}

QStringList jsonStrings(const QJsonValue &v)
{
    QStringList out;
    for (const QJsonValue &item : v.toArray()) {
        if (out.size() >= 2048)
            break;
        if (item.isString())
            out.append(item.toString());
    }
    return out;
}

int severityRank(const QString &s)
{
    if (s == QStringLiteral("high"))
        return 0;
    if (s == QStringLiteral("medium"))
        return 1;
    if (s == QStringLiteral("low"))
        return 2;
    return 3;
}

bool isBootConfigPath(const QString &path)
{
    const QString p = path.toLower();
    static const QStringList keys = {QStringLiteral("boot"), QStringLiteral("grub"), QStringLiteral("syslinux"),
                                     QStringLiteral("uefi"), QStringLiteral("secureboot"), QStringLiteral("startup.nsh"),
                                     QStringLiteral("bds"), QStringLiteral("nvram"), QStringLiteral("refind"),
                                     QStringLiteral("loader.conf"), QStringLiteral("startup"), QStringLiteral("setup")};
    for (const QString &k : keys)
        if (p.contains(k))
            return true;
    return false;
}

// Conservative version ordering: only returns a result when both versions consist of a dotted
// numeric sequence (optional leading v/V). Anything else is left uncertain, never guessed.
bool parseVersionNumbers(const QString &raw, QVector<quint64> &out)
{
    QString s = raw.trimmed();
    if (s.size() > 64 || s.isEmpty())
        return false;
    if (s.startsWith(QLatin1Char('v')) || s.startsWith(QLatin1Char('V')))
        s.remove(0, 1);
    if (s.isEmpty())
        return false;
    out.clear();
    for (const QString &part : s.split(QLatin1Char('.'), Qt::KeepEmptyParts)) {
        if (part.isEmpty() || part.size() > 10 || out.size() >= 8)
            return false;
        qsizetype digits = 0;
        while (digits < part.size() && part.at(digits) >= QLatin1Char('0') && part.at(digits) <= QLatin1Char('9'))
            ++digits;
        if (digits == 0)
            return false;
        bool ok = false;
        const quint64 n = part.left(digits).toULongLong(&ok);
        if (!ok)
            return false;
        out.append(n);
        if (digits < part.size()) {
            // Optional single trailing revision letter (e.g. OpenSSL 1.1.1w); ordered after the
            // bare numeric version and between letters. Longer/mixed suffixes stay uncertain.
            if (part.size() - digits != 1)
                return false;
            const QChar c = part.at(digits).toLower();
            if (c < QLatin1Char('a') || c > QLatin1Char('z'))
                return false;
            out.append(100ULL + static_cast<quint64>(c.unicode() - QLatin1Char('a').unicode()));
        }
    }
    return !out.isEmpty();
}

int compareVersionVectors(QVector<quint64> a, QVector<quint64> b)
{
    const qsizetype n = std::max(a.size(), b.size());
    while (a.size() < n)
        a.append(0);
    while (b.size() < n)
        b.append(0);
    for (qsizetype i = 0; i < n; ++i) {
        if (a.at(i) != b.at(i))
            return a.at(i) < b.at(i) ? -1 : 1;
    }
    return 0;
}

QString moduleKey(const UefiModuleRecord &m)
{
    if (!m.guid.trimmed().isEmpty())
        return QStringLiteral("guid:") + m.guid.trimmed().toLower();
    if (!m.artifactPath.trimmed().isEmpty())
        return QStringLiteral("path:") + normalizeFirmwarePath(m.artifactPath);
    return QStringLiteral("id:") + m.id;
}

QString volumeKey(const UefiVolumeRecord &v)
{
    if (!v.guid.trimmed().isEmpty())
        return QStringLiteral("guid:") + v.guid.trimmed().toLower();
    if (!v.id.trimmed().isEmpty())
        return QStringLiteral("id:") + v.id;
    return QStringLiteral("offset:%1").arg(v.physicalOffset);
}

QJsonObject moduleChangeJson(const SemanticModuleChange &c)
{
    return QJsonObject{{QStringLiteral("moduleId"), c.moduleId},
                       {QStringLiteral("guid"), c.guid},
                       {QStringLiteral("name"), c.name},
                       {QStringLiteral("path"), c.path},
                       {QStringLiteral("change"), c.change},
                       {QStringLiteral("role"), c.role},
                       {QStringLiteral("oldSha256"), c.oldSha256},
                       {QStringLiteral("newSha256"), c.newSha256},
                       {QStringLiteral("details"), arr(c.details)},
                       {QStringLiteral("classification"), c.classification},
                       {QStringLiteral("confidence"), c.confidence},
                       {QStringLiteral("provenance"), c.provenance},
                       {QStringLiteral("limitations"), arr(c.limitations)},
                       {QStringLiteral("bootChainRelevant"), c.bootChainRelevant},
                       {QStringLiteral("hasCertificateTableMetadata"), c.hasCertificateTableMetadata},
                       {QStringLiteral("oldHasCertificateTableMetadata"), c.oldHasCertificateTableMetadata},
                       {QStringLiteral("architectures"), arr(c.architectures)},
                       {QStringLiteral("oldArchitectures"), arr(c.oldArchitectures)},
                       {QStringLiteral("executableFormats"), arr(c.executableFormats)},
                       {QStringLiteral("oldExecutableFormats"), arr(c.oldExecutableFormats)},
                       {QStringLiteral("componentIds"), arr(c.componentIds)},
                       {QStringLiteral("depexPresent"), c.depexPresent},
                       {QStringLiteral("oldDepexPresent"), c.oldDepexPresent},
                       {QStringLiteral("depexSummary"), c.depexSummary},
                       {QStringLiteral("oldDepexSummary"), c.oldDepexSummary},
                       {QStringLiteral("securityState"), c.securityState},
                       {QStringLiteral("oldSecurityState"), c.oldSecurityState}};
}

SemanticModuleChange moduleChangeFromJson(const QJsonObject &o)
{
    SemanticModuleChange c;
    c.moduleId = o.value(QStringLiteral("moduleId")).toString();
    c.guid = o.value(QStringLiteral("guid")).toString();
    c.name = o.value(QStringLiteral("name")).toString();
    c.path = o.value(QStringLiteral("path")).toString();
    c.change = o.value(QStringLiteral("change")).toString();
    c.role = o.value(QStringLiteral("role")).toString();
    c.oldSha256 = o.value(QStringLiteral("oldSha256")).toString();
    c.newSha256 = o.value(QStringLiteral("newSha256")).toString();
    c.details = jsonStrings(o.value(QStringLiteral("details")));
    c.classification = o.value(QStringLiteral("classification")).toString();
    c.confidence = o.value(QStringLiteral("confidence")).toString();
    c.provenance = o.value(QStringLiteral("provenance")).toString();
    c.limitations = jsonStrings(o.value(QStringLiteral("limitations")));
    c.bootChainRelevant = o.value(QStringLiteral("bootChainRelevant")).toBool();
    c.hasCertificateTableMetadata = o.value(QStringLiteral("hasCertificateTableMetadata")).toBool();
    c.oldHasCertificateTableMetadata = o.value(QStringLiteral("oldHasCertificateTableMetadata")).toBool();
    c.architectures = jsonStrings(o.value(QStringLiteral("architectures")));
    c.oldArchitectures = jsonStrings(o.value(QStringLiteral("oldArchitectures")));
    c.executableFormats = jsonStrings(o.value(QStringLiteral("executableFormats")));
    c.oldExecutableFormats = jsonStrings(o.value(QStringLiteral("oldExecutableFormats")));
    c.componentIds = jsonStrings(o.value(QStringLiteral("componentIds")));
    c.depexPresent = o.value(QStringLiteral("depexPresent")).toBool();
    c.oldDepexPresent = o.value(QStringLiteral("oldDepexPresent")).toBool();
    c.depexSummary = o.value(QStringLiteral("depexSummary")).toString();
    c.oldDepexSummary = o.value(QStringLiteral("oldDepexSummary")).toString();
    c.securityState = o.value(QStringLiteral("securityState")).toString();
    c.oldSecurityState = o.value(QStringLiteral("oldSecurityState")).toString();
    return c;
}

} // namespace

QJsonObject SemanticModuleChange::toJson() const
{
    return moduleChangeJson(*this);
}

QJsonObject SemanticVolumeChange::toJson() const
{
    return QJsonObject{{QStringLiteral("volumeId"), volumeId}, {QStringLiteral("guid"), guid}, {QStringLiteral("name"), name}, {QStringLiteral("change"), change}, {QStringLiteral("details"), arr(details)}, {QStringLiteral("classification"), classification}, {QStringLiteral("confidence"), confidence}};
}

QJsonObject SemanticBootStageChange::toJson() const
{
    return QJsonObject{{QStringLiteral("key"), key}, {QStringLiteral("label"), label}, {QStringLiteral("change"), change}, {QStringLiteral("addedModuleIds"), arr(addedModuleIds)}, {QStringLiteral("removedModuleIds"), arr(removedModuleIds)}, {QStringLiteral("classification"), classification}, {QStringLiteral("confidence"), confidence}, {QStringLiteral("limitations"), arr(limitations)}};
}

QJsonObject SemanticDependencyChange::toJson() const
{
    return QJsonObject{{QStringLiteral("fromModuleId"), fromModuleId}, {QStringLiteral("toModuleId"), toModuleId}, {QStringLiteral("targetGuid"), targetGuid}, {QStringLiteral("kind"), kind}, {QStringLiteral("change"), change}, {QStringLiteral("confidence"), confidence}, {QStringLiteral("provenance"), provenance}, {QStringLiteral("limitation"), limitation}};
}

QJsonObject SemanticExecutableChange::toJson() const
{
    return QJsonObject{{QStringLiteral("path"), path}, {QStringLiteral("change"), change}, {QStringLiteral("oldArchitecture"), oldArchitecture}, {QStringLiteral("newArchitecture"), newArchitecture}, {QStringLiteral("oldFormat"), oldFormat}, {QStringLiteral("newFormat"), newFormat}, {QStringLiteral("hardeningRemoved"), arr(hardeningRemoved)}, {QStringLiteral("hardeningAdded"), arr(hardeningAdded)}, {QStringLiteral("metadataChanges"), arr(metadataChanges)}, {QStringLiteral("classification"), classification}, {QStringLiteral("confidence"), confidence}, {QStringLiteral("limitations"), arr(limitations)}};
}

QJsonObject SemanticConfigChange::toJson() const
{
    return QJsonObject{{QStringLiteral("path"), path}, {QStringLiteral("change"), change}, {QStringLiteral("oldSha256"), oldSha256}, {QStringLiteral("newSha256"), newSha256}, {QStringLiteral("bootRelated"), bootRelated}, {QStringLiteral("classification"), classification}, {QStringLiteral("confidence"), confidence}, {QStringLiteral("summary"), summary}, {QStringLiteral("limitations"), arr(limitations)}};
}

QJsonObject SemanticCertificateChange::toJson() const
{
    return QJsonObject{{QStringLiteral("path"), path}, {QStringLiteral("change"), change}, {QStringLiteral("oldSubject"), oldSubject}, {QStringLiteral("newSubject"), newSubject}, {QStringLiteral("oldNotAfter"), oldNotAfter}, {QStringLiteral("newNotAfter"), newNotAfter}, {QStringLiteral("classification"), classification}, {QStringLiteral("confidence"), confidence}, {QStringLiteral("details"), arr(details)}, {QStringLiteral("limitations"), arr(limitations)}};
}

QJsonObject SemanticComponentChange::toJson() const
{
    return QJsonObject{{QStringLiteral("componentId"), componentId}, {QStringLiteral("name"), name}, {QStringLiteral("change"), change}, {QStringLiteral("oldVersion"), oldVersion}, {QStringLiteral("newVersion"), newVersion}, {QStringLiteral("classification"), classification}, {QStringLiteral("confidence"), confidence}, {QStringLiteral("details"), arr(details)}, {QStringLiteral("limitations"), arr(limitations)}};
}

QJsonObject SemanticFindingChange::toJson() const
{
    return QJsonObject{{QStringLiteral("findingId"), findingId}, {QStringLiteral("ruleId"), ruleId}, {QStringLiteral("title"), title}, {QStringLiteral("change"), change}, {QStringLiteral("severity"), severity}, {QStringLiteral("confidence"), confidence}, {QStringLiteral("path"), path}, {QStringLiteral("classification"), classification}, {QStringLiteral("limitations"), arr(limitations)}};
}

QJsonObject SemanticSecurityCheck::toJson() const
{
    return QJsonObject{{QStringLiteral("ruleId"), ruleId}, {QStringLiteral("severity"), severity}, {QStringLiteral("confidence"), confidence}, {QStringLiteral("title"), title}, {QStringLiteral("explanation"), explanation}, {QStringLiteral("recommendation"), recommendation}, {QStringLiteral("affectedModuleId"), affectedModuleId}, {QStringLiteral("affectedPath"), affectedPath}, {QStringLiteral("evidence"), arr(evidence)}, {QStringLiteral("limitations"), arr(limitations)}};
}

QJsonObject SemanticUncertainMatch::toJson() const
{
    return QJsonObject{{QStringLiteral("kind"), kind}, {QStringLiteral("description"), description}, {QStringLiteral("confidence"), confidence}, {QStringLiteral("references"), arr(references)}, {QStringLiteral("limitations"), arr(limitations)}};
}

QJsonObject SemanticDiffResult::toJson() const
{
    QJsonArray mods, vols, stages, deps, exes, cfgs, certs, comps, finds, checks, uncertain;
    for (const SemanticModuleChange &c : moduleChanges)
        mods.append(c.toJson());
    for (const SemanticVolumeChange &c : volumeChanges)
        vols.append(c.toJson());
    for (const SemanticBootStageChange &c : bootStageChanges)
        stages.append(c.toJson());
    for (const SemanticDependencyChange &c : dependencyChanges)
        deps.append(c.toJson());
    for (const SemanticExecutableChange &c : executableChanges)
        exes.append(c.toJson());
    for (const SemanticConfigChange &c : configChanges)
        cfgs.append(c.toJson());
    for (const SemanticCertificateChange &c : certificateChanges)
        certs.append(c.toJson());
    for (const SemanticComponentChange &c : componentChanges)
        comps.append(c.toJson());
    for (const SemanticFindingChange &c : findingChanges)
        finds.append(c.toJson());
    for (const SemanticSecurityCheck &c : securityChecks)
        checks.append(c.toJson());
    for (const SemanticUncertainMatch &c : uncertainMatches)
        uncertain.append(c.toJson());
    return QJsonObject{{QStringLiteral("schema"), schema},
                       {QStringLiteral("ok"), ok},
                       {QStringLiteral("error"), error},
                       {QStringLiteral("toolVersion"), toolVersion},
                       {QStringLiteral("baselineSha256"), baselineSha256},
                       {QStringLiteral("targetSha256"), targetSha256},
                       {QStringLiteral("baselineSnapshotDigest"), baselineSnapshotDigest},
                       {QStringLiteral("targetSnapshotDigest"), targetSnapshotDigest},
                       {QStringLiteral("scanConfigDigest"), scanConfigDigest},
                       {QStringLiteral("truncated"), truncated},
                       {QStringLiteral("summary"), summary},
                       {QStringLiteral("moduleChanges"), mods},
                       {QStringLiteral("volumeChanges"), vols},
                       {QStringLiteral("bootStageChanges"), stages},
                       {QStringLiteral("dependencyChanges"), deps},
                       {QStringLiteral("executableChanges"), exes},
                       {QStringLiteral("configChanges"), cfgs},
                       {QStringLiteral("certificateChanges"), certs},
                       {QStringLiteral("componentChanges"), comps},
                       {QStringLiteral("findingChanges"), finds},
                       {QStringLiteral("securityChecks"), checks},
                       {QStringLiteral("uncertainMatches"), uncertain},
                       {QStringLiteral("warnings"), arr(warnings)},
                       {QStringLiteral("limitations"), arr(limitations)}};
}

SemanticDiffResult SemanticDiffResult::fromJson(const QJsonObject &o)
{
    SemanticDiffResult r;
    r.schema = o.value(QStringLiteral("schema")).toString(r.schema);
    r.ok = o.value(QStringLiteral("ok")).toBool();
    r.error = o.value(QStringLiteral("error")).toString();
    r.toolVersion = o.value(QStringLiteral("toolVersion")).toString();
    r.baselineSha256 = o.value(QStringLiteral("baselineSha256")).toString();
    r.targetSha256 = o.value(QStringLiteral("targetSha256")).toString();
    r.baselineSnapshotDigest = o.value(QStringLiteral("baselineSnapshotDigest")).toString();
    r.targetSnapshotDigest = o.value(QStringLiteral("targetSnapshotDigest")).toString();
    r.scanConfigDigest = o.value(QStringLiteral("scanConfigDigest")).toString();
    r.truncated = o.value(QStringLiteral("truncated")).toBool();
    r.summary = o.value(QStringLiteral("summary")).toObject();
    for (const QJsonValue &v : o.value(QStringLiteral("moduleChanges")).toArray())
        r.moduleChanges.append(moduleChangeFromJson(v.toObject()));
    for (const QJsonValue &v : o.value(QStringLiteral("volumeChanges")).toArray()) {
        const QJsonObject x = v.toObject();
        SemanticVolumeChange c;
        c.volumeId = x.value(QStringLiteral("volumeId")).toString();
        c.guid = x.value(QStringLiteral("guid")).toString();
        c.name = x.value(QStringLiteral("name")).toString();
        c.change = x.value(QStringLiteral("change")).toString();
        c.details = jsonStrings(x.value(QStringLiteral("details")));
        c.classification = x.value(QStringLiteral("classification")).toString();
        c.confidence = x.value(QStringLiteral("confidence")).toString();
        r.volumeChanges.append(c);
    }
    for (const QJsonValue &v : o.value(QStringLiteral("bootStageChanges")).toArray()) {
        const QJsonObject x = v.toObject();
        SemanticBootStageChange c;
        c.key = x.value(QStringLiteral("key")).toString();
        c.label = x.value(QStringLiteral("label")).toString();
        c.change = x.value(QStringLiteral("change")).toString();
        c.addedModuleIds = jsonStrings(x.value(QStringLiteral("addedModuleIds")));
        c.removedModuleIds = jsonStrings(x.value(QStringLiteral("removedModuleIds")));
        c.classification = x.value(QStringLiteral("classification")).toString();
        c.confidence = x.value(QStringLiteral("confidence")).toString();
        c.limitations = jsonStrings(x.value(QStringLiteral("limitations")));
        r.bootStageChanges.append(c);
    }
    for (const QJsonValue &v : o.value(QStringLiteral("dependencyChanges")).toArray()) {
        const QJsonObject x = v.toObject();
        SemanticDependencyChange c;
        c.fromModuleId = x.value(QStringLiteral("fromModuleId")).toString();
        c.toModuleId = x.value(QStringLiteral("toModuleId")).toString();
        c.targetGuid = x.value(QStringLiteral("targetGuid")).toString();
        c.kind = x.value(QStringLiteral("kind")).toString();
        c.change = x.value(QStringLiteral("change")).toString();
        c.confidence = x.value(QStringLiteral("confidence")).toString();
        c.provenance = x.value(QStringLiteral("provenance")).toString();
        c.limitation = x.value(QStringLiteral("limitation")).toString();
        r.dependencyChanges.append(c);
    }
    for (const QJsonValue &v : o.value(QStringLiteral("executableChanges")).toArray()) {
        const QJsonObject x = v.toObject();
        SemanticExecutableChange c;
        c.path = x.value(QStringLiteral("path")).toString();
        c.change = x.value(QStringLiteral("change")).toString();
        c.oldArchitecture = x.value(QStringLiteral("oldArchitecture")).toString();
        c.newArchitecture = x.value(QStringLiteral("newArchitecture")).toString();
        c.oldFormat = x.value(QStringLiteral("oldFormat")).toString();
        c.newFormat = x.value(QStringLiteral("newFormat")).toString();
        c.hardeningRemoved = jsonStrings(x.value(QStringLiteral("hardeningRemoved")));
        c.hardeningAdded = jsonStrings(x.value(QStringLiteral("hardeningAdded")));
        c.metadataChanges = jsonStrings(x.value(QStringLiteral("metadataChanges")));
        c.classification = x.value(QStringLiteral("classification")).toString();
        c.confidence = x.value(QStringLiteral("confidence")).toString();
        c.limitations = jsonStrings(x.value(QStringLiteral("limitations")));
        r.executableChanges.append(c);
    }
    for (const QJsonValue &v : o.value(QStringLiteral("configChanges")).toArray()) {
        const QJsonObject x = v.toObject();
        SemanticConfigChange c;
        c.path = x.value(QStringLiteral("path")).toString();
        c.change = x.value(QStringLiteral("change")).toString();
        c.oldSha256 = x.value(QStringLiteral("oldSha256")).toString();
        c.newSha256 = x.value(QStringLiteral("newSha256")).toString();
        c.bootRelated = x.value(QStringLiteral("bootRelated")).toBool();
        c.classification = x.value(QStringLiteral("classification")).toString();
        c.confidence = x.value(QStringLiteral("confidence")).toString();
        c.summary = x.value(QStringLiteral("summary")).toString();
        c.limitations = jsonStrings(x.value(QStringLiteral("limitations")));
        r.configChanges.append(c);
    }
    for (const QJsonValue &v : o.value(QStringLiteral("certificateChanges")).toArray()) {
        const QJsonObject x = v.toObject();
        SemanticCertificateChange c;
        c.path = x.value(QStringLiteral("path")).toString();
        c.change = x.value(QStringLiteral("change")).toString();
        c.oldSubject = x.value(QStringLiteral("oldSubject")).toString();
        c.newSubject = x.value(QStringLiteral("newSubject")).toString();
        c.oldNotAfter = x.value(QStringLiteral("oldNotAfter")).toString();
        c.newNotAfter = x.value(QStringLiteral("newNotAfter")).toString();
        c.classification = x.value(QStringLiteral("classification")).toString();
        c.confidence = x.value(QStringLiteral("confidence")).toString();
        c.details = jsonStrings(x.value(QStringLiteral("details")));
        c.limitations = jsonStrings(x.value(QStringLiteral("limitations")));
        r.certificateChanges.append(c);
    }
    for (const QJsonValue &v : o.value(QStringLiteral("componentChanges")).toArray()) {
        const QJsonObject x = v.toObject();
        SemanticComponentChange c;
        c.componentId = x.value(QStringLiteral("componentId")).toString();
        c.name = x.value(QStringLiteral("name")).toString();
        c.change = x.value(QStringLiteral("change")).toString();
        c.oldVersion = x.value(QStringLiteral("oldVersion")).toString();
        c.newVersion = x.value(QStringLiteral("newVersion")).toString();
        c.classification = x.value(QStringLiteral("classification")).toString();
        c.confidence = x.value(QStringLiteral("confidence")).toString();
        c.details = jsonStrings(x.value(QStringLiteral("details")));
        c.limitations = jsonStrings(x.value(QStringLiteral("limitations")));
        r.componentChanges.append(c);
    }
    for (const QJsonValue &v : o.value(QStringLiteral("findingChanges")).toArray()) {
        const QJsonObject x = v.toObject();
        SemanticFindingChange c;
        c.findingId = x.value(QStringLiteral("findingId")).toString();
        c.ruleId = x.value(QStringLiteral("ruleId")).toString();
        c.title = x.value(QStringLiteral("title")).toString();
        c.change = x.value(QStringLiteral("change")).toString();
        c.severity = x.value(QStringLiteral("severity")).toString();
        c.confidence = x.value(QStringLiteral("confidence")).toString();
        c.path = x.value(QStringLiteral("path")).toString();
        c.classification = x.value(QStringLiteral("classification")).toString();
        c.limitations = jsonStrings(x.value(QStringLiteral("limitations")));
        r.findingChanges.append(c);
    }
    for (const QJsonValue &v : o.value(QStringLiteral("securityChecks")).toArray()) {
        const QJsonObject x = v.toObject();
        SemanticSecurityCheck c;
        c.ruleId = x.value(QStringLiteral("ruleId")).toString();
        c.severity = x.value(QStringLiteral("severity")).toString();
        c.confidence = x.value(QStringLiteral("confidence")).toString();
        c.title = x.value(QStringLiteral("title")).toString();
        c.explanation = x.value(QStringLiteral("explanation")).toString();
        c.recommendation = x.value(QStringLiteral("recommendation")).toString();
        c.affectedModuleId = x.value(QStringLiteral("affectedModuleId")).toString();
        c.affectedPath = x.value(QStringLiteral("affectedPath")).toString();
        c.evidence = jsonStrings(x.value(QStringLiteral("evidence")));
        c.limitations = jsonStrings(x.value(QStringLiteral("limitations")));
        r.securityChecks.append(c);
    }
    for (const QJsonValue &v : o.value(QStringLiteral("uncertainMatches")).toArray()) {
        const QJsonObject x = v.toObject();
        SemanticUncertainMatch c;
        c.kind = x.value(QStringLiteral("kind")).toString();
        c.description = x.value(QStringLiteral("description")).toString();
        c.confidence = x.value(QStringLiteral("confidence")).toString();
        c.references = jsonStrings(x.value(QStringLiteral("references")));
        c.limitations = jsonStrings(x.value(QStringLiteral("limitations")));
        r.uncertainMatches.append(c);
    }
    r.warnings = jsonStrings(o.value(QStringLiteral("warnings")));
    r.limitations = jsonStrings(o.value(QStringLiteral("limitations")));
    return r;
}

QString SemanticDiffResult::analyticalDigest() const
{
    return intelligenceJsonDigest(toJson());
}

QString semanticClassificationLabel(const QString &key)
{
    if (key == QStringLiteral("structural_change"))
        return trSem("structural change");
    if (key == QStringLiteral("potential_security_regression"))
        return trSem("potential security regression");
    if (key == QStringLiteral("uncertain_heuristic"))
        return trSem("uncertain heuristic match");
    return key;
}

SemanticDiffResult compareFirmwareSemantics(const FirmwareAnalysisSnapshot &baseline,
                                            const FirmwareAnalysisSnapshot &target,
                                            const SemanticDiffOptions &options, const CancellationToken &token)
{
    SemanticDiffResult out;
    out.baselineSha256 = baseline.sha256;
    out.targetSha256 = target.sha256;
    out.baselineSnapshotDigest = baseline.analyticalDigest();
    out.targetSnapshotDigest = target.analyticalDigest();
    out.scanConfigDigest = intelligenceJsonDigest(baseline.scanConfig.toJson());
    if (out.scanConfigDigest != intelligenceJsonDigest(target.scanConfig.toJson()))
        out.warnings.append(trSem("Baseline and target analyses used different scan configurations; semantic differences may reflect configuration changes rather than firmware changes."));
    if (baseline.rulesetDigest != target.rulesetDigest)
        out.warnings.append(trSem("Baseline and target analyses used different security rule sets/datasets; finding differences are not directly comparable."));
    const int cap = std::clamp(options.maxChangesPerCategory <= 0 ? 2000 : options.maxChangesPerCategory, 1, 10000);
    const int checkCap = std::clamp(options.maxSecurityChecks <= 0 ? 500 : options.maxSecurityChecks, 1, 4000);
    const int uncertainCap = std::clamp(options.maxUncertain <= 0 ? 200 : options.maxUncertain, 1, 2000);
    auto capped = [&](const QString &kind) {
        out.truncated = true;
        if (out.warnings.size() < 64) {
            const QString w = trSem("Semantic difference cap reached while recording %1; remaining entries were omitted.").arg(kind);
            if (!out.warnings.contains(w))
                out.warnings.append(w);
        }
    };

    out.limitations << trSem("Semantic differential analysis operates only on deterministic static snapshots; it never executes, emulates or modifies firmware and does not establish runtime behavior.");
    out.limitations << trSem("Potential security regression classifications are conservative review prompts, not proof of vulnerability, compromise, maliciousness or missing security controls.");
    out.limitations << trSem("Absence of semantic differences or resolved findings does not establish security, equivalence, authenticity or absence of compromise.");
    out.limitations << trSem("UEFI Depex dependency edges are declared static expressions; runtime dispatch order, trust and Secure Boot enforcement were not verified.");
    out.limitations << trSem("Component version ordering is only asserted for clear dotted numeric versions; all other version changes remain uncertain metadata differences.");
    out.limitations << trSem("Certificate presence, subject and validity metadata do not establish signature validity, trust chains or firmware authenticity.");
    out.limitations << trSem("Heuristic uncertain matches are explicitly separated and must not be treated as confirmed renames or equivalence.");

    try {
        token.throwIfCancelled();

        // ---------------- UEFI volumes / modules / depex / boot stages ----------------
        const UefiIntelligence oldU = baseline.uefi.isEmpty() ? UefiIntelligence{} : UefiIntelligence::fromJson(baseline.uefi);
        const UefiIntelligence newU = target.uefi.isEmpty() ? UefiIntelligence{} : UefiIntelligence::fromJson(target.uefi);
        const bool oldHasUefi = oldU.isUefi && !baseline.uefi.isEmpty();
        const bool newHasUefi = newU.isUefi && !target.uefi.isEmpty();

        QHash<QString, UefiVolumeRecord> oldVols, newVols;
        if (oldHasUefi)
            for (const UefiVolumeRecord &v : oldU.volumes)
                oldVols.insert(volumeKey(v), v);
        if (newHasUefi)
            for (const UefiVolumeRecord &v : newU.volumes)
                newVols.insert(volumeKey(v), v);
        QStringList volKeys = oldVols.keys();
        for (auto it = newVols.constBegin(); it != newVols.constEnd(); ++it)
            if (!oldVols.contains(it.key()))
                volKeys.append(it.key());
        std::sort(volKeys.begin(), volKeys.end());
        for (const QString &k : std::as_const(volKeys)) {
            token.throwIfCancelled();
            if (out.volumeChanges.size() >= cap) {
                capped(QStringLiteral("UEFI volume changes"));
                break;
            }
            const bool ho = oldVols.contains(k);
            const bool hn = newVols.contains(k);
            SemanticVolumeChange c;
            if (ho)
                c.volumeId = oldVols.value(k).id;
            if (hn && (c.volumeId.isEmpty() || !ho))
                c.volumeId = newVols.value(k).id;
            c.guid = hn ? newVols.value(k).guid : oldVols.value(k).guid;
            c.name = hn ? newVols.value(k).name : oldVols.value(k).name;
            if (ho && !hn) {
                c.change = QStringLiteral("removed");
                c.details << trSem("Firmware volume present only in baseline (%1 bytes, file count %2).")
                                 .arg(oldVols.value(k).size)
                                 .arg(oldVols.value(k).fileCount);
            } else if (!ho && hn) {
                c.change = QStringLiteral("added");
                c.details << trSem("Firmware volume present only in target (%1 bytes, file count %2).")
                                 .arg(newVols.value(k).size)
                                 .arg(newVols.value(k).fileCount);
            } else {
                const UefiVolumeRecord &o = oldVols.value(k);
                const UefiVolumeRecord &n = newVols.value(k);
                if (o.size == n.size && o.headerLength == n.headerLength && o.layoutIndex == n.layoutIndex &&
                    o.attributes == n.attributes && o.fileCount == n.fileCount && o.moduleIds == n.moduleIds)
                    continue;
                c.change = QStringLiteral("modified");
                if (o.size != n.size)
                    c.details << trSem("Volume size %1 -> %2 bytes.").arg(o.size).arg(n.size);
                if (o.headerLength != n.headerLength)
                    c.details << trSem("Volume header length %1 -> %2 bytes.").arg(o.headerLength).arg(n.headerLength);
                if (o.layoutIndex != n.layoutIndex)
                    c.details << trSem("Volume layout index %1 -> %2.").arg(o.layoutIndex).arg(n.layoutIndex);
                if (o.attributes != n.attributes)
                    c.details << trSem("Declared volume attributes changed: [%1] -> [%2].").arg(o.attributes.join(QStringLiteral(", ")), n.attributes.join(QStringLiteral(", ")));
                if (o.fileCount != n.fileCount)
                    c.details << trSem("Parsed file count %1 -> %2.").arg(o.fileCount).arg(n.fileCount);
                if (o.moduleIds != n.moduleIds)
                    c.details << trSem("Module id membership changed within layout projection.");
            }
            out.volumeChanges.append(std::move(c));
        }

        QHash<QString, UefiModuleRecord> oldMods, newMods;
        if (oldHasUefi)
            for (const UefiModuleRecord &m : oldU.modules)
                oldMods.insert(moduleKey(m), m);
        if (newHasUefi)
            for (const UefiModuleRecord &m : newU.modules)
                newMods.insert(moduleKey(m), m);
        QStringList modKeys = oldMods.keys();
        for (auto it = newMods.constBegin(); it != newMods.constEnd(); ++it)
            if (!oldMods.contains(it.key()))
                modKeys.append(it.key());
        std::sort(modKeys.begin(), modKeys.end());
        for (const QString &k : std::as_const(modKeys)) {
            token.throwIfCancelled();
            if (out.moduleChanges.size() >= cap) {
                capped(QStringLiteral("UEFI module changes"));
                break;
            }
            const bool ho = oldMods.contains(k);
            const bool hn = newMods.contains(k);
            const UefiModuleRecord &sample = hn ? newMods.value(k) : oldMods.value(k);
            SemanticModuleChange c;
            c.moduleId = hn ? newMods.value(k).id : oldMods.value(k).id;
            c.guid = sample.guid;
            c.name = sample.name;
            c.path = sample.artifactPath;
            c.role = sample.role;
            if (ho) {
                const UefiModuleRecord &o = oldMods.value(k);
                c.oldSha256 = o.sha256;
                c.oldArchitectures = o.architectures;
                c.oldExecutableFormats = o.executableFormats;
                c.oldDepexPresent = o.depexPresent;
                c.oldDepexSummary = o.depexSummary;
                c.oldSecurityState = o.securityState;
                c.oldHasCertificateTableMetadata = o.hasCertificateTableMetadata;
            }
            if (hn) {
                const UefiModuleRecord &n = newMods.value(k);
                c.newSha256 = n.sha256;
                c.architectures = n.architectures;
                c.executableFormats = n.executableFormats;
                c.depexPresent = n.depexPresent;
                c.depexSummary = n.depexSummary;
                c.securityState = n.securityState;
                c.hasCertificateTableMetadata = n.hasCertificateTableMetadata;
                c.componentIds = n.componentIds;
                c.bootChainRelevant = n.bootChainRelevant;
                c.provenance = n.provenance;
            } else {
                c.provenance = oldMods.value(k).provenance;
                c.bootChainRelevant = oldMods.value(k).bootChainRelevant;
            }
            c.limitations << trSem("UEFI module observations come from parsed FFS/section structure; signature validity, trust and runtime loading were not verified.");
            if (ho && !hn) {
                c.change = QStringLiteral("removed");
                c.details << trSem("FFS module observed only in baseline (role %1, file type %2, size %3 bytes).")
                                 .arg(sample.role, sample.fileTypeKey)
                                 .arg(sample.size);
                if (c.bootChainRelevant)
                    c.details << trSem("Module role is part of the declared boot-stage projection; removal may change boot chain composition and requires verification.");
            } else if (!ho && hn) {
                c.change = QStringLiteral("added");
                c.details << trSem("FFS module observed only in target (role %1, file type %2, size %3 bytes).")
                                 .arg(sample.role, sample.fileTypeKey)
                                 .arg(sample.size);
                c.limitations << trSem("A newly observed module is a structural change; unexpectedness and trust cannot be established from static presence alone.");
            } else {
                const UefiModuleRecord &o = oldMods.value(k);
                const UefiModuleRecord &n = newMods.value(k);
                if (o.sha256 == n.sha256 && o.role == n.role && o.architectures == n.architectures &&
                    o.executableFormats == n.executableFormats && o.sectionCount == n.sectionCount &&
                    o.compressedSectionCount == n.compressedSectionCount && o.depexPresent == n.depexPresent &&
                    o.depexSummary == n.depexSummary && o.securityState == n.securityState &&
                    o.componentIds == n.componentIds && o.bootChainRelevant == n.bootChainRelevant)
                    continue;
                c.change = QStringLiteral("modified");
                if (o.sha256 != n.sha256)
                    c.details << trSem("Module content hash changed (%1 -> %2); byte-level equivalence not assumed.")
                                     .arg(o.sha256.isEmpty() ? trSem("unavailable") : o.sha256.left(16),
                                          n.sha256.isEmpty() ? trSem("unavailable") : n.sha256.left(16));
                if (o.role != n.role)
                    c.details << trSem("Declared module role changed %1 -> %2.").arg(o.role, n.role);
                if (o.architectures != n.architectures)
                    c.details << trSem("Observed architectures changed [%1] -> [%2].").arg(o.architectures.join(QStringLiteral(", ")), n.architectures.join(QStringLiteral(", ")));
                if (o.executableFormats != n.executableFormats)
                    c.details << trSem("Observed executable formats changed [%1] -> [%2].").arg(o.executableFormats.join(QStringLiteral(", ")), n.executableFormats.join(QStringLiteral(", ")));
                if (o.sectionCount != n.sectionCount)
                    c.details << trSem("Section count %1 -> %2.").arg(o.sectionCount).arg(n.sectionCount);
                if (o.compressedSectionCount != n.compressedSectionCount)
                    c.details << trSem("Compressed section count %1 -> %2.").arg(o.compressedSectionCount).arg(n.compressedSectionCount);
                if (o.depexPresent != n.depexPresent || o.depexSummary != n.depexSummary)
                    c.details << trSem("Depex metadata changed (present %1 -> %2).").arg(o.depexPresent ? trSem("yes") : trSem("no"), n.depexPresent ? trSem("yes") : trSem("no"));
                if (o.securityState != n.securityState)
                    c.details << trSem("Observed signature metadata state changed %1 -> %2 (metadata observation only).").arg(o.securityState, n.securityState);
                if (o.componentIds != n.componentIds)
                    c.details << trSem("Linked component evidence ids changed [%1] -> [%2].").arg(o.componentIds.join(QStringLiteral(", ")), n.componentIds.join(QStringLiteral(", ")));
            }
            out.moduleChanges.append(std::move(c));
        }

        // Heuristic uncertain matches: same artifact path but GUID/identity changed, and same
        // module name with different identity/offset. Never merged into structural identity.
        if (oldHasUefi || newHasUefi) {
            QHash<QString, UefiModuleRecord> oldByPath, newByPath;
            for (const UefiModuleRecord &m : oldU.modules)
                if (!m.artifactPath.isEmpty())
                    oldByPath.insert(normalizeFirmwarePath(m.artifactPath), m);
            for (const UefiModuleRecord &m : newU.modules)
                if (!m.artifactPath.isEmpty())
                    newByPath.insert(normalizeFirmwarePath(m.artifactPath), m);
            QStringList paths = oldByPath.keys();
            paths.sort();
            for (const QString &p : std::as_const(paths)) {
                token.throwIfCancelled();
                if (!newByPath.contains(p))
                    continue;
                const UefiModuleRecord &o = oldByPath[p];
                const UefiModuleRecord &n = newByPath[p];
                if (moduleKey(o) == moduleKey(n))
                    continue;
                if (out.uncertainMatches.size() >= uncertainCap) {
                    capped(QStringLiteral("uncertain matches"));
                    break;
                }
                SemanticUncertainMatch u;
                u.kind = QStringLiteral("same_path_different_module_identity");
                u.description = trSem("Module path '%1' exists in both images but GUID/identity changed (%2 -> %3); offset/path reuse may not indicate the same component.")
                                    .arg(p.left(200), o.guid.isEmpty() ? trSem("no GUID") : o.guid, n.guid.isEmpty() ? trSem("no GUID") : n.guid);
                u.confidence = QStringLiteral("heuristic");
                u.references << p;
                u.limitations << trSem("Path/key reuse is not evidence of code identity, removal or malicious replacement.");
                out.uncertainMatches.append(std::move(u));
            }
        }

        if (oldHasUefi && newHasUefi) {
            // Depex / dependency edge deltas.
            auto depKey = [](const UefiDependencyEdge &e) {
                return e.fromModuleId + QLatin1Char('|') + e.kind + QLatin1Char('|') + e.toModuleId + QLatin1Char('|') + e.targetGuid;
            };
            QHash<QString, UefiDependencyEdge> oldDeps, newDeps;
            for (const UefiDependencyEdge &e : oldU.dependencies)
                oldDeps.insert(depKey(e), e);
            for (const UefiDependencyEdge &e : newU.dependencies)
                newDeps.insert(depKey(e), e);
            QStringList keys = oldDeps.keys();
            for (auto it = newDeps.constBegin(); it != newDeps.constEnd(); ++it)
                if (!oldDeps.contains(it.key()))
                    keys.append(it.key());
            std::sort(keys.begin(), keys.end());
            for (const QString &k : std::as_const(keys)) {
                token.throwIfCancelled();
                if (out.dependencyChanges.size() >= cap) {
                    capped(QStringLiteral("dependency changes"));
                    break;
                }
                const bool ho = oldDeps.contains(k);
                const bool hn = newDeps.contains(k);
                const UefiDependencyEdge &e = hn ? newDeps.value(k) : oldDeps.value(k);
                SemanticDependencyChange c;
                c.fromModuleId = e.fromModuleId;
                c.toModuleId = e.toModuleId;
                c.targetGuid = e.targetGuid;
                c.kind = e.kind;
                c.change = hn ? QStringLiteral("added") : QStringLiteral("removed");
                c.confidence = e.confidence;
                c.provenance = e.provenance;
                c.limitation = trSem("Declared Depex/static dependency metadata only; runtime dispatch order and enforcement were not verified.");
                if (ho && hn)
                    continue;
                out.dependencyChanges.append(std::move(c));
            }
            // Boot-stage projection deltas.
            QHash<QString, UefiBootStageRecord> oldStages, newStages;
            for (const UefiBootStageRecord &s : oldU.bootStages)
                oldStages.insert(s.key, s);
            for (const UefiBootStageRecord &s : newU.bootStages)
                newStages.insert(s.key, s);
            QStringList keys2 = oldStages.keys();
            for (auto it = newStages.constBegin(); it != newStages.constEnd(); ++it)
                if (!oldStages.contains(it.key()))
                    keys2.append(it.key());
            keys2.sort();
            for (const QString &k : std::as_const(keys2)) {
                token.throwIfCancelled();
                if (out.bootStageChanges.size() >= cap) {
                    capped(QStringLiteral("boot stage changes"));
                    break;
                }
                const bool ho = oldStages.contains(k);
                const bool hn = newStages.contains(k);
                const UefiBootStageRecord &s = hn ? newStages.value(k) : oldStages.value(k);
                SemanticBootStageChange c;
                c.key = k;
                c.label = s.label;
                c.limitations << trSem("Boot-stage projection is derived from declared module/FFS type metadata; it does not prove which modules execute or enforce policy.");
                if (ho && !hn) {
                    c.change = QStringLiteral("removed");
                    c.removedModuleIds = oldStages.value(k).moduleIds;
                } else if (!ho && hn) {
                    c.change = QStringLiteral("added");
                    c.addedModuleIds = newStages.value(k).moduleIds;
                } else {
                    const UefiBootStageRecord &o = oldStages.value(k);
                    const UefiBootStageRecord &n = newStages.value(k);
                    if (o.moduleIds == n.moduleIds)
                        continue;
                    c.change = QStringLiteral("changed");
                    QSet<QString> oldSet(o.moduleIds.cbegin(), o.moduleIds.cend());
                    QSet<QString> newSet(n.moduleIds.cbegin(), n.moduleIds.cend());
                    for (const QString &id : n.moduleIds)
                        if (!oldSet.contains(id))
                            c.addedModuleIds.append(id);
                    for (const QString &id : o.moduleIds)
                        if (!newSet.contains(id))
                            c.removedModuleIds.append(id);
                }
                out.bootStageChanges.append(std::move(c));
            }
        }

        // ---------------- Executable metadata / hardening deltas ----------------
        QHash<QString, FirmwareBinaryRecord> oldBins, newBins;
        for (const FirmwareBinaryRecord &b : baseline.binaries)
            if (!b.path.isEmpty())
                oldBins.insert(b.path, b);
        for (const FirmwareBinaryRecord &b : target.binaries)
            if (!b.path.isEmpty())
                newBins.insert(b.path, b);
        QStringList binPaths = oldBins.keys();
        for (auto it = newBins.constBegin(); it != newBins.constEnd(); ++it)
            if (!oldBins.contains(it.key()))
                binPaths.append(it.key());
        std::sort(binPaths.begin(), binPaths.end());
        for (const QString &p : std::as_const(binPaths)) {
            token.throwIfCancelled();
            if (out.executableChanges.size() >= cap) {
                capped(QStringLiteral("executable changes"));
                break;
            }
            const bool ho = oldBins.contains(p);
            const bool hn = newBins.contains(p);
            const FirmwareBinaryRecord &s = hn ? newBins.value(p) : oldBins.value(p);
            SemanticExecutableChange c;
            c.path = p;
            c.limitations << trSem("Executable format, hardening indicators and metadata are static parser observations; runtime exploitability and enforcement were not verified.");
            if (!ho) {
                c.change = QStringLiteral("added");
                c.newArchitecture = s.architecture;
                c.newFormat = s.formatKey;
                c.metadataChanges << trSem("Newly observed executable format %1 (%2).").arg(s.formatKey, s.architecture);
            } else if (!hn) {
                c.change = QStringLiteral("removed");
                c.oldArchitecture = s.architecture;
                c.oldFormat = s.formatKey;
            } else {
                const FirmwareBinaryRecord &o = oldBins.value(p);
                const FirmwareBinaryRecord &n = newBins.value(p);
                c.oldArchitecture = o.architecture;
                c.newArchitecture = n.architecture;
                c.oldFormat = o.formatKey;
                c.newFormat = n.formatKey;
                if (o.architecture != n.architecture)
                    c.metadataChanges << trSem("Architecture %1 -> %2.").arg(o.architecture, n.architecture);
                if (o.formatKey != n.formatKey)
                    c.metadataChanges << trSem("Format %1 -> %2.").arg(o.formatKey, n.formatKey);
                if (o.subsystem != n.subsystem)
                    c.metadataChanges << trSem("Subsystem %1 -> %2.").arg(o.subsystem, n.subsystem);
                if (o.peTimestamp != n.peTimestamp)
                    c.metadataChanges << trSem("PE COFF timestamp metadata %1 -> %2 (not trusted release chronology).")
                                             .arg(o.peTimestamp)
                                             .arg(n.peTimestamp);
                if (o.isPie != n.isPie)
                    c.metadataChanges << trSem("PIE indicator %1 -> %2.").arg(o.isPie ? trSem("present") : trSem("absent"), n.isPie ? trSem("present") : trSem("absent"));
                QHash<QString, QString> oldH, newH;
                for (const FirmwareHardeningIndicator &h : o.hardening)
                    oldH.insert(h.id, h.status);
                for (const FirmwareHardeningIndicator &h : n.hardening)
                    newH.insert(h.id, h.status);
                QStringList hkeys = oldH.keys();
                for (auto it = newH.constBegin(); it != newH.constEnd(); ++it)
                    if (!oldH.contains(it.key()))
                        hkeys.append(it.key());
                std::sort(hkeys.begin(), hkeys.end());
                for (const QString &hk : std::as_const(hkeys)) {
                    const QString ov = oldH.value(hk, QStringLiteral("not_reported"));
                    const QString nv = newH.value(hk, QStringLiteral("not_reported"));
                    if (ov == nv)
                        continue;
                    if (ov == QStringLiteral("present") && nv == QStringLiteral("absent"))
                        c.hardeningRemoved.append(hk);
                    else if (ov == QStringLiteral("absent") && nv == QStringLiteral("present"))
                        c.hardeningAdded.append(hk);
                    else if (ov == QStringLiteral("not_reported") || nv == QStringLiteral("not_reported"))
                        c.metadataChanges << trSem("Hardening indicator %1 observation state changed (%2 -> %3); not assumed absent.").arg(hk, ov, nv);
                }
                if (o.sha256 == n.sha256 && c.metadataChanges.isEmpty() && c.hardeningRemoved.isEmpty() && c.hardeningAdded.isEmpty())
                    continue;
                c.change = QStringLiteral("modified");
                if (!c.hardeningRemoved.isEmpty()) {
                    c.classification = QStringLiteral("potential_security_regression");
                    c.confidence = QStringLiteral("heuristic");
                    c.limitations << trSem("Loss of a previously observed static hardening indicator is a conservative review prompt; it does not prove exploitability or a vulnerability.");
                    if (out.securityChecks.size() < checkCap) {
                        SemanticSecurityCheck sc;
                        sc.ruleId = QStringLiteral("FSI-SEM-007");
                        sc.severity = QStringLiteral("low");
                        sc.confidence = QStringLiteral("heuristic");
                        sc.title = trSem("Previously observed executable hardening indicator is no longer observed");
                        sc.explanation = trSem("Target executable metadata for '%1' no longer reports static hardening indicator(s): %2. Static metadata observation only.").arg(p.left(200), c.hardeningRemoved.join(QStringLiteral(", ")));
                        sc.recommendation = trSem("Review build/linker flags and executable metadata with trusted tooling; do not infer exploitability from this observation alone.");
                        sc.affectedPath = p;
                        sc.evidence << trSem("baseline hardening indicators present; target reports absent for listed indicator id(s)");
                        sc.limitations << trSem("Hardening indicator status is a parser observation of declared header/metadata flags; runtime enforcement was not verified.");
                        out.securityChecks.append(std::move(sc));
                    }
                }
            }
            out.executableChanges.append(std::move(c));
        }

        // ---------------- Configuration artifact deltas ----------------
        auto collectConfigs = [](const FirmwareAnalysisSnapshot &s) {
            QHash<QString, QString> m;
            for (const QString &p : s.configPaths) {
                const QString n = normalizeFirmwarePath(p);
                if (!n.isEmpty())
                    m.insert(n, QString());
            }
            for (const FirmwareInventoryEntry &e : s.inventory) {
                if (e.category == QStringLiteral("config")) {
                    const QString n = normalizeFirmwarePath(e.path);
                    if (!n.isEmpty())
                        m.insert(n, e.sha256);
                }
            }
            return m;
        };
        const QHash<QString, QString> oldCfg = collectConfigs(baseline);
        const QHash<QString, QString> newCfg = collectConfigs(target);
        QStringList cfgPaths = oldCfg.keys();
        for (auto it = newCfg.constBegin(); it != newCfg.constEnd(); ++it)
            if (!oldCfg.contains(it.key()))
                cfgPaths.append(it.key());
        std::sort(cfgPaths.begin(), cfgPaths.end());
        for (const QString &p : std::as_const(cfgPaths)) {
            token.throwIfCancelled();
            if (out.configChanges.size() >= cap) {
                capped(QStringLiteral("configuration artifact changes"));
                break;
            }
            const bool ho = oldCfg.contains(p);
            const bool hn = newCfg.contains(p);
            SemanticConfigChange c;
            c.path = p;
            c.oldSha256 = oldCfg.value(p);
            c.newSha256 = newCfg.value(p);
            c.bootRelated = isBootConfigPath(p);
            c.limitations << trSem("Configuration artifact presence/hash is metadata only; configuration semantics, activation and security impact were not evaluated.");
            if (ho && !hn) {
                c.change = QStringLiteral("removed");
                c.summary = trSem("Configuration artifact observed only in baseline.");
            } else if (!ho && hn) {
                c.change = QStringLiteral("added");
                c.summary = trSem("Configuration artifact observed only in target.");
            } else {
                if (c.oldSha256 == c.newSha256)
                    continue;
                c.change = QStringLiteral("modified");
                c.summary = trSem("Configuration artifact content hash changed (%1 -> %2).")
                                .arg(c.oldSha256.isEmpty() ? trSem("unavailable") : c.oldSha256.left(16),
                                     c.newSha256.isEmpty() ? trSem("unavailable") : c.newSha256.left(16));
            }
            if (c.bootRelated && out.securityChecks.size() < checkCap) {
                SemanticSecurityCheck sc;
                sc.ruleId = QStringLiteral("FSI-SEM-005");
                sc.severity = c.change == QStringLiteral("removed") ? QStringLiteral("medium") : QStringLiteral("low");
                sc.confidence = QStringLiteral("heuristic");
                sc.title = trSem("Boot/security-related configuration artifact changed");
                sc.explanation = trSem("Boot/security-related configuration path '%1' was %2 between baseline and target. This is a review prompt based on path/change metadata only; configuration content semantics were not evaluated.").arg(p.left(200), c.change);
                sc.recommendation = trSem("Review the configuration diff and verify the change intentionally preserves required boot-chain and security policy.");
                sc.affectedPath = p;
                sc.evidence << c.summary;
                sc.limitations << trSem("Path keyword classification is heuristic; a changed config file is not proof of a weakness or compromise.");
                out.securityChecks.append(std::move(sc));
                c.classification = QStringLiteral("potential_security_regression");
                c.confidence = QStringLiteral("heuristic");
            }
            out.configChanges.append(std::move(c));
        }

        // ---------------- Certificate metadata deltas ----------------
        QHash<QString, FirmwareCertificateRecord> oldCerts, newCerts;
        for (const FirmwareCertificateRecord &c : baseline.certificates) {
            const QString k = normalizeFirmwarePath(c.path);
            if (!k.isEmpty() && !oldCerts.contains(k))
                oldCerts.insert(k, c);
        }
        for (const FirmwareCertificateRecord &c : target.certificates) {
            const QString k = normalizeFirmwarePath(c.path);
            if (!k.isEmpty() && !newCerts.contains(k))
                newCerts.insert(k, c);
        }
        QStringList certPaths = oldCerts.keys();
        for (auto it = newCerts.constBegin(); it != newCerts.constEnd(); ++it)
            if (!oldCerts.contains(it.key()))
                certPaths.append(it.key());
        std::sort(certPaths.begin(), certPaths.end());
        for (const QString &p : std::as_const(certPaths)) {
            token.throwIfCancelled();
            if (out.certificateChanges.size() >= cap) {
                capped(QStringLiteral("certificate metadata changes"));
                break;
            }
            const bool ho = oldCerts.contains(p);
            const bool hn = newCerts.contains(p);
            SemanticCertificateChange c;
            c.path = p;
            c.limitations << trSem("Certificate presence, subject and validity metadata are parsed observations only; signature verification, trust chains and firmware authenticity were not established.");
            if (ho && !hn) {
                c.change = QStringLiteral("removed");
                c.oldSubject = oldCerts.value(p).subject;
                c.oldNotAfter = oldCerts.value(p).notAfter;
                c.details << trSem("Certificate metadata observed only in baseline.");
            } else if (!ho && hn) {
                c.change = QStringLiteral("added");
                c.newSubject = newCerts.value(p).subject;
                c.newNotAfter = newCerts.value(p).notAfter;
                c.details << trSem("Certificate metadata observed only in target; presence does not establish trust.");
            } else {
                const FirmwareCertificateRecord &o = oldCerts.value(p);
                const FirmwareCertificateRecord &n = newCerts.value(p);
                if (o.sha256 == n.sha256 && o.subject == n.subject && o.issuer == n.issuer && o.notAfter == n.notAfter && o.notBefore == n.notBefore)
                    continue;
                c.change = QStringLiteral("changed");
                c.oldSubject = o.subject;
                c.newSubject = n.subject;
                c.oldNotAfter = o.notAfter;
                c.newNotAfter = n.notAfter;
                c.details << trSem("Certificate metadata hash/subject/issuer/validity changed; cryptographic verification and trust establishment were not performed.");
            }
            if (c.change != QStringLiteral("added") && out.securityChecks.size() < checkCap) {
                SemanticSecurityCheck sc;
                sc.ruleId = QStringLiteral("FSI-SEM-006");
                sc.severity = c.change == QStringLiteral("removed") ? QStringLiteral("medium") : QStringLiteral("low");
                sc.confidence = QStringLiteral("heuristic");
                sc.title = trSem("Embedded certificate metadata removed or changed");
                sc.explanation = trSem("Embedded X.509 certificate metadata at '%1' was %2. This metadata observation does not establish signature invalidity, trust loss or compromise.").arg(p.left(200), c.change);
                sc.recommendation = trSem("Verify firmware signing, certificate chains and trust policy with dedicated trusted tooling.");
                sc.affectedPath = p;
                sc.evidence << c.details;
                sc.limitations << trSem("Certificate metadata is not proof that any artifact was signed by this certificate or that trust was established.");
                out.securityChecks.append(std::move(sc));
                c.classification = QStringLiteral("potential_security_regression");
                c.confidence = QStringLiteral("heuristic");
            }
            out.certificateChanges.append(std::move(c));
        }

        // ---------------- Component inventory deltas ----------------
        auto compKey = [](const FirmwareComponentRecord &c) {
            return c.id.trimmed().isEmpty() ? QStringLiteral("name:") + c.name.toLower() : c.id;
        };
        QHash<QString, FirmwareComponentRecord> oldComps, newComps;
        for (const FirmwareComponentRecord &c : baseline.components)
            oldComps.insert(compKey(c), c);
        for (const FirmwareComponentRecord &c : target.components)
            newComps.insert(compKey(c), c);
        QStringList ckeys = oldComps.keys();
        for (auto it = newComps.constBegin(); it != newComps.constEnd(); ++it)
            if (!oldComps.contains(it.key()))
                ckeys.append(it.key());
        std::sort(ckeys.begin(), ckeys.end());
        for (const QString &k : std::as_const(ckeys)) {
            token.throwIfCancelled();
            if (out.componentChanges.size() >= cap) {
                capped(QStringLiteral("component changes"));
                break;
            }
            const bool ho = oldComps.contains(k);
            const bool hn = newComps.contains(k);
            const FirmwareComponentRecord &s = hn ? newComps.value(k) : oldComps.value(k);
            SemanticComponentChange c;
            c.componentId = k;
            c.name = s.name;
            c.limitations << trSem("Component identity/version is inferred from static evidence with recorded confidence; it is not a package-manager or vendor-authenticated inventory.");
            if (ho && !hn) {
                c.change = QStringLiteral("removed");
                c.oldVersion = oldComps.value(k).version;
                c.details << trSem("Component evidence observed only in baseline (version %1, confidence %2).")
                                 .arg(c.oldVersion.isEmpty() ? trSem("unknown") : c.oldVersion, oldComps.value(k).confidence);
            } else if (!ho && hn) {
                c.change = QStringLiteral("added");
                c.newVersion = newComps.value(k).version;
                c.details << trSem("Component evidence observed only in target (version %1, confidence %2).")
                                 .arg(c.newVersion.isEmpty() ? trSem("unknown") : c.newVersion, newComps.value(k).confidence);
            } else {
                const FirmwareComponentRecord &o = oldComps.value(k);
                const FirmwareComponentRecord &n = newComps.value(k);
                c.oldVersion = o.version;
                c.newVersion = n.version;
                if (o.version == n.version && o.identificationState == n.identificationState && o.confidence == n.confidence &&
                    o.versionConfidence == n.versionConfidence && o.advisoryIds == n.advisoryIds)
                    continue;
                c.change = o.version != n.version ? QStringLiteral("version_changed") : QStringLiteral("identification_changed");
                if (o.version != n.version) {
                    c.details << trSem("Observed version string '%1' -> '%2' (confidence %3 -> %4).")
                                     .arg(o.version.isEmpty() ? trSem("unknown") : o.version, n.version.isEmpty() ? trSem("unknown") : n.version,
                                          o.versionConfidence, n.versionConfidence);
                    QVector<quint64> ov, nv;
                    const bool comparable = parseVersionNumbers(o.version, ov) && parseVersionNumbers(n.version, nv);
                    if (!comparable) {
                        if (out.uncertainMatches.size() < uncertainCap) {
                            SemanticUncertainMatch u;
                            u.kind = QStringLiteral("unparsable_version_order");
                            u.description = trSem("Component '%1' version strings '%2' -> '%3' cannot be ordered as dotted numeric versions; regression direction is uncertain.")
                                                .arg(n.name.left(120), o.version.left(60), n.version.left(60));
                            u.confidence = QStringLiteral("heuristic");
                            u.references << k;
                            u.limitations << trSem("No version ordering or regression is asserted for unparsable/non-numeric version schemes.");
                            out.uncertainMatches.append(std::move(u));
                        }
                        c.classification = QStringLiteral("uncertain_heuristic");
                        c.confidence = QStringLiteral("heuristic");
                    } else {
                        const int cmp = compareVersionVectors(ov, nv);
                        if (cmp > 0) {
                            c.classification = QStringLiteral("potential_security_regression");
                            c.confidence = n.versionConfidence.isEmpty() ? QStringLiteral("heuristic") : QStringLiteral("probable");
                            c.details << trSem("Dotted numeric version decreased (%1 -> %2); potential version regression based on metadata only.").arg(o.version, n.version);
                            c.limitations << trSem("A lower observed version string is a review prompt only; vendor backports, build identifiers and advisory applicability were not verified.");
                            if (out.securityChecks.size() < checkCap) {
                                SemanticSecurityCheck sc;
                                sc.ruleId = QStringLiteral("FSI-SEM-004");
                                sc.severity = QStringLiteral("medium");
                                sc.confidence = QStringLiteral("probable");
                                sc.title = trSem("Observed component version decreased");
                                sc.explanation = trSem("Component '%1' observed version changed from '%2' to '%3' (dotted numeric ordering). This is metadata-only and does not establish a vulnerability or regression.").arg(n.name.left(160), o.version.left(60), n.version.left(60));
                                sc.recommendation = trSem("Confirm component version provenance and vendor security advisories/backport status before drawing conclusions.");
                                sc.affectedPath = n.sourcePaths.isEmpty() ? QString() : n.sourcePaths.first().left(300);
                                sc.evidence << trSem("baseline version=%1; target version=%2; version confidence=%3").arg(o.version.left(60), n.version.left(60), n.versionConfidence);
                                sc.limitations << trSem("Version string ordering does not prove a security regression; vendor backporting and advisory applicability are unverified.");
                                out.securityChecks.append(std::move(sc));
                            }
                        } else {
                            c.classification = QStringLiteral("structural_change");
                            c.confidence = std::min(o.versionConfidence.isEmpty() ? QStringLiteral("probable") : o.versionConfidence,
                                                    n.versionConfidence.isEmpty() ? QStringLiteral("probable") : n.versionConfidence);
                        }
                    }
                }
                if (o.identificationState != n.identificationState)
                    c.details << trSem("Identification state %1 -> %2.").arg(o.identificationState, n.identificationState);
                if (o.confidence != n.confidence)
                    c.details << trSem("Identification confidence %1 -> %2.").arg(o.confidence, n.confidence);
                if (o.versionConfidence != n.versionConfidence)
                    c.details << trSem("Version confidence %1 -> %2.").arg(o.versionConfidence, n.versionConfidence);
                if (o.advisoryIds != n.advisoryIds)
                    c.details << trSem("Offline advisory correlation id set changed [%1] -> [%2] (applicability unverified).").arg(o.advisoryIds.join(QStringLiteral(", ")), n.advisoryIds.join(QStringLiteral(", ")));
                if (c.details.isEmpty())
                    c.details << trSem("Observed component metadata changed; no vulnerability introduction/removal is asserted.");
            }
            out.componentChanges.append(std::move(c));
        }

        // ---------------- Security finding set deltas ----------------
        QHash<QString, FirmwareFinding> oldFind, newFind;
        for (const FirmwareFinding &f : baseline.findings)
            if (!oldFind.contains(f.id))
                oldFind.insert(f.id, f);
        for (const FirmwareFinding &f : target.findings)
            if (!newFind.contains(f.id))
                newFind.insert(f.id, f);
        auto mkFind = [&](const FirmwareFinding &f, const QString &change) {
            SemanticFindingChange c;
            c.findingId = f.id;
            c.ruleId = f.ruleId;
            c.title = f.title;
            c.change = change;
            c.severity = f.severity;
            c.confidence = f.confidence;
            c.path = f.affectedPath;
            c.limitations << trSem("Static finding set difference under recorded rules/config; newly observed findings are not proof of exploitability, compromise or regression.");
            if (change == QStringLiteral("introduced") && (f.severity == QStringLiteral("high") || f.severity == QStringLiteral("medium"))) {
                c.classification = QStringLiteral("potential_security_regression");
                c.limitations << trSem("Severity/confidence are static rule metadata; verify the finding independently in context.");
            } else if (change == QStringLiteral("resolved")) {
                c.limitations << trSem("A resolved finding may reflect changed content, changed configuration or parsing/coverage differences; it is not proof that a weakness was fixed.");
            }
            return c;
        };
        for (auto it = oldFind.constBegin(); it != oldFind.constEnd(); ++it) {
            token.throwIfCancelled();
            if (newFind.contains(it.key()))
                continue;
            if (out.findingChanges.size() >= cap) {
                capped(QStringLiteral("finding changes"));
                break;
            }
            out.findingChanges.append(mkFind(it.value(), QStringLiteral("resolved")));
        }
        for (auto it = newFind.constBegin(); it != newFind.constEnd(); ++it) {
            token.throwIfCancelled();
            if (oldFind.contains(it.key()))
                continue;
            if (out.findingChanges.size() >= cap) {
                capped(QStringLiteral("finding changes"));
                break;
            }
            out.findingChanges.append(mkFind(it.value(), QStringLiteral("introduced")));
        }
        std::sort(out.findingChanges.begin(), out.findingChanges.end(), [](const SemanticFindingChange &a, const SemanticFindingChange &b) {
            if (a.change != b.change)
                return a.change < b.change;
            if (severityRank(a.severity) != severityRank(b.severity))
                return severityRank(a.severity) < severityRank(b.severity);
            if (a.ruleId != b.ruleId)
                return a.ruleId < b.ruleId;
            if (a.path != b.path)
                return a.path < b.path;
            return a.findingId < b.findingId;
        });

        // ---------------- Conservative security review checks ----------------
        for (const SemanticModuleChange &m : out.moduleChanges) {
            if (out.securityChecks.size() >= checkCap)
                break;
            token.throwIfCancelled();
            auto hasExec = [](const QStringList &formats, const QStringList &secs) {
                for (const QString &f : formats)
                    if (f == QStringLiteral("pe32") || f == QStringLiteral("pe32plus") || f == QStringLiteral("pe32+") || f == QStringLiteral("te"))
                        return true;
                for (const QString &x : secs)
                    if (x == QStringLiteral("pe32") || x == QStringLiteral("te"))
                        return true;
                return false;
            };
            const bool executable = hasExec(m.executableFormats, QStringList()) || hasExec(m.oldExecutableFormats, QStringList());
            if (m.change == QStringLiteral("added") && executable) {
                SemanticSecurityCheck sc;
                sc.ruleId = QStringLiteral("FSI-SEM-002");
                sc.severity = m.bootChainRelevant ? QStringLiteral("medium") : QStringLiteral("low");
                sc.confidence = QStringLiteral("heuristic");
                sc.title = trSem("New UEFI executable module observed in target image");
                sc.explanation = trSem("Target image contains a UEFI executable/Ffs module '%1' (GUID %2, role %3) not present by identity in baseline. Unexpected module additions warrant review; presence is not evidence of maliciousness.")
                                     .arg(m.name.left(160), m.guid.isEmpty() ? trSem("unknown") : m.guid.left(80), m.role);
                sc.recommendation = trSem("Verify the added module's origin, signing policy and expected firmware build contents using trusted sources.");
                sc.affectedModuleId = m.moduleId;
                sc.affectedPath = m.path;
                sc.evidence << trSem("module sha256=%1; formats=[%2]; architectures=[%3]; signature metadata state=%4")
                                   .arg(m.newSha256.left(64), m.executableFormats.join(QStringLiteral(", ")), m.architectures.join(QStringLiteral(", ")),
                                        m.hasCertificateTableMetadata ? trSem("certificate table metadata present (not verified)") : trSem("none observed"));
                sc.limitations << trSem("Unexpectedness is heuristic: baseline/target may be different legitimate firmware versions or configurations. Module addition is not proof of compromise or maliciousness.");
                out.securityChecks.append(std::move(sc));
            }
            if (m.bootChainRelevant && (m.change == QStringLiteral("added") || m.change == QStringLiteral("removed") || m.change == QStringLiteral("modified"))) {
                if (out.securityChecks.size() >= checkCap)
                    break;
                SemanticSecurityCheck sc;
                sc.ruleId = QStringLiteral("FSI-SEM-001");
                sc.severity = m.change == QStringLiteral("modified") ? QStringLiteral("medium") : QStringLiteral("low");
                sc.confidence = QStringLiteral("heuristic");
                sc.title = trSem("Declared boot-stage UEFI module set or content changed");
                sc.explanation = trSem("Boot-stage-relevant UEFI module '%1' (role %2, GUID %3) was %4 between baseline and target. Declared role metadata places it in a boot-chain projection, but runtime participation and policy enforcement were not verified.")
                                     .arg(m.name.left(160), m.role, m.guid.isEmpty() ? trSem("unknown") : m.guid.left(80), m.change);
                sc.recommendation = trSem("Review boot-chain module changes against expected signed firmware release contents and verify boot policy independently.");
                sc.affectedModuleId = m.moduleId;
                sc.affectedPath = m.path;
                sc.evidence << m.details.mid(0, 8);
                sc.limitations << trSem("Boot-stage projection is derived from file-type/role metadata only; a change is not proof of compromise, maliciousness, bypass or security regression.");
                out.securityChecks.append(std::move(sc));
            }
            if (m.change == QStringLiteral("modified") && m.oldHasCertificateTableMetadata && !m.hasCertificateTableMetadata) {
                if (out.securityChecks.size() >= checkCap)
                    break;
                SemanticSecurityCheck sc;
                sc.ruleId = QStringLiteral("FSI-SEM-003");
                sc.severity = QStringLiteral("medium");
                sc.confidence = QStringLiteral("heuristic");
                sc.title = trSem("UEFI module certificate-table signature metadata no longer observed");
                sc.explanation = trSem("Baseline module '%1' (GUID %2) exposed PE/TE certificate-table metadata; the matching target module does not. This is metadata disappearance only and does not prove the module is unsigned or untrusted.")
                                     .arg(m.name.left(160), m.guid.isEmpty() ? trSem("unknown") : m.guid.left(80));
                sc.recommendation = trSem("Verify module signing and authentication policy with dedicated trusted verification tools.");
                sc.affectedModuleId = m.moduleId;
                sc.affectedPath = m.path;
                sc.evidence << trSem("old security state=%1; new security state=%2").arg(m.oldSecurityState, m.securityState);
                sc.limitations << trSem("Absence of observed certificate-table metadata does not prove the module is unsigned, untrusted or malicious; signatures may be stored or enforced elsewhere.");
                out.securityChecks.append(std::move(sc));
            }
        }

        std::sort(out.securityChecks.begin(), out.securityChecks.end(), [](const SemanticSecurityCheck &a, const SemanticSecurityCheck &b) {
            if (a.ruleId != b.ruleId)
                return a.ruleId < b.ruleId;
            if (severityRank(a.severity) != severityRank(b.severity))
                return severityRank(a.severity) < severityRank(b.severity);
            if (a.affectedPath != b.affectedPath)
                return a.affectedPath < b.affectedPath;
            if (a.affectedModuleId != b.affectedModuleId)
                return a.affectedModuleId < b.affectedModuleId;
            return a.title < b.title;
        });

        QJsonObject summary;
        int added = 0, removed = 0, modified = 0, uncertainHeuristic = 0, potentialRegressions = 0;
        for (const SemanticModuleChange &m : out.moduleChanges) {
            if (m.change == QStringLiteral("added"))
                ++added;
            else if (m.change == QStringLiteral("removed"))
                ++removed;
            else if (m.change == QStringLiteral("modified"))
                ++modified;
            if (m.classification == QStringLiteral("potential_security_regression"))
                ++potentialRegressions;
            if (m.classification == QStringLiteral("uncertain_heuristic"))
                ++uncertainHeuristic;
        }
        for (const SemanticExecutableChange &c : out.executableChanges)
            if (c.classification == QStringLiteral("potential_security_regression"))
                ++potentialRegressions;
        for (const SemanticConfigChange &c : out.configChanges)
            if (c.classification == QStringLiteral("potential_security_regression"))
                ++potentialRegressions;
        for (const SemanticCertificateChange &c : out.certificateChanges)
            if (c.classification == QStringLiteral("potential_security_regression"))
                ++potentialRegressions;
        for (const SemanticComponentChange &c : out.componentChanges) {
            if (c.classification == QStringLiteral("potential_security_regression"))
                ++potentialRegressions;
            if (c.classification == QStringLiteral("uncertain_heuristic"))
                ++uncertainHeuristic;
        }
        for (const SemanticFindingChange &c : out.findingChanges)
            if (c.classification == QStringLiteral("potential_security_regression"))
                ++potentialRegressions;
        int findingsIntroduced = 0, findingsResolved = 0;
        for (const SemanticFindingChange &f : out.findingChanges) {
            if (f.change == QStringLiteral("introduced"))
                ++findingsIntroduced;
            else if (f.change == QStringLiteral("resolved"))
                ++findingsResolved;
        }
        summary.insert(QStringLiteral("modulesAdded"), added);
        summary.insert(QStringLiteral("modulesRemoved"), removed);
        summary.insert(QStringLiteral("modulesModified"), modified);
        summary.insert(QStringLiteral("volumesChanged"), static_cast<int>(out.volumeChanges.size()));
        summary.insert(QStringLiteral("bootStageChanges"), static_cast<int>(out.bootStageChanges.size()));
        summary.insert(QStringLiteral("dependencyChanges"), static_cast<int>(out.dependencyChanges.size()));
        summary.insert(QStringLiteral("executableChanges"), static_cast<int>(out.executableChanges.size()));
        summary.insert(QStringLiteral("configChanges"), static_cast<int>(out.configChanges.size()));
        summary.insert(QStringLiteral("certificateChanges"), static_cast<int>(out.certificateChanges.size()));
        summary.insert(QStringLiteral("componentChanges"), static_cast<int>(out.componentChanges.size()));
        summary.insert(QStringLiteral("findingsIntroduced"), findingsIntroduced);
        summary.insert(QStringLiteral("findingsResolved"), findingsResolved);
        summary.insert(QStringLiteral("securityChecks"), static_cast<int>(out.securityChecks.size()));
        summary.insert(QStringLiteral("uncertainMatches"), static_cast<int>(out.uncertainMatches.size() + uncertainHeuristic));
        summary.insert(QStringLiteral("potentialSecurityRegressions"), potentialRegressions);
        summary.insert(QStringLiteral("truncated"), out.truncated);
        out.summary = summary;
        out.ok = true;
        return out;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        out.ok = false;
        out.error = trSem("Semantic differential analysis failed within bounds: %1").arg(QString::fromUtf8(e.what()).left(200));
        return out;
    }
}

SemanticDiffResult compareFirmwareSemanticsForComparison(const FirmwareAnalysisSnapshot &baseline,
                                                         const FirmwareAnalysisSnapshot &target,
                                                         const FirmwareComparisonResult &baseComparison,
                                                         const SemanticDiffOptions &options, const CancellationToken &token)
{
    SemanticDiffResult r = compareFirmwareSemantics(baseline, target, options, token);
    if (!baseComparison.warnings.isEmpty()) {
        for (const QString &w : baseComparison.warnings) {
            if (r.warnings.size() >= 64)
                break;
            if (!r.warnings.contains(w))
                r.warnings.append(w);
        }
    }
    return r;
}

} // namespace fs
