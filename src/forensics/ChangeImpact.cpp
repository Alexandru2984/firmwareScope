#include "forensics/ChangeImpact.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>

#include <algorithm>

namespace fs {
namespace {

QString trImpact(const char *text)
{
    return QCoreApplication::translate("ChangeImpact", text);
}

QStringList knownDomains()
{
    return {QStringLiteral("acpi"), QStringLiteral("uefi_modules"), QStringLiteral("executable_metadata"),
            QStringLiteral("dependency_declarations"), QStringLiteral("firmware_configuration_metadata"),
            QStringLiteral("embedded_filesystems"), QStringLiteral("software_components"),
            QStringLiteral("boot_related_structures"), QStringLiteral("platform_initialization"),
            QStringLiteral("experimental_observations")};
}

QString domainTitle(const QString &d)
{
    if (d == QStringLiteral("acpi"))
        return trImpact("ACPI tables and AML methods");
    if (d == QStringLiteral("uefi_modules"))
        return trImpact("UEFI modules and structural containers");
    if (d == QStringLiteral("executable_metadata"))
        return trImpact("Executable metadata, imports and exports");
    if (d == QStringLiteral("dependency_declarations"))
        return trImpact("Dependency declarations");
    if (d == QStringLiteral("firmware_configuration_metadata"))
        return trImpact("Firmware configuration/metadata-only changes");
    if (d == QStringLiteral("embedded_filesystems"))
        return trImpact("Embedded filesystems and files");
    if (d == QStringLiteral("software_components"))
        return trImpact("Software components and packages");
    if (d == QStringLiteral("boot_related_structures"))
        return trImpact("Boot-related structural candidates");
    if (d == QStringLiteral("platform_initialization"))
        return trImpact("Platform-initialization structural candidates");
    if (d == QStringLiteral("experimental_observations"))
        return trImpact("Virtual experiment observations");
    return d;
}

QString domainLimitation(const QString &d)
{
    if (d == QStringLiteral("boot_related_structures") || d == QStringLiteral("platform_initialization"))
        return trImpact("Grouping into this domain is a name/layer heuristic only. It does not establish boot order, initialization timing, dispatch behavior or runtime relevance.");
    if (d == QStringLiteral("experimental_observations"))
        return trImpact("Virtual experiment differences are bounded guest/QMP/serial observations from isolated virtual machines; they do not prove physical hardware behavior, causation or complete behavioral equivalence.");
    return trImpact("This domain lists observed structural or metadata changes only. Potential functional relevance requires further evidence and is not a vulnerability, performance, security-fix or vendor-intent conclusion.");
}

bool isStructuralClass(const QString &changeClass)
{
    return changeClass == QStringLiteral("added") || changeClass == QStringLiteral("removed") || changeClass == QStringLiteral("modified") || changeClass == QStringLiteral("structural_change") || changeClass == QStringLiteral("potential_functional_change") || changeClass == QStringLiteral("modified_header") || changeClass == QStringLiteral("modified_payload") || changeClass == QStringLiteral("modified_header_and_payload") || changeClass == QStringLiteral("moved_unchanged") || changeClass == QStringLiteral("recompressed_equivalent") || changeClass == QStringLiteral("metadata_only");
}

bool isPotentialClass(const QString &changeClass, bool flag, bool requiresFurther)
{
    return flag || requiresFurther || changeClass == QStringLiteral("potential_functional_change") || changeClass == QStringLiteral("modified_payload") || changeClass == QStringLiteral("modified_header_and_payload");
}

bool nameLooksBoot(const QString &name, const QString &details)
{
    const QString n = (name + QLatin1Char(' ') + details).toLower();
    return n.contains(QStringLiteral("boot")) || n.contains(QStringLiteral("bds")) || n.contains(QStringLiteral("bootmanager")) || n.contains(QStringLiteral("bootpolicy")) || n.contains(QStringLiteral("bootlogo"));
}

bool nameLooksPlatformInit(const QString &name, const QString &details)
{
    const QString n = (name + QLatin1Char(' ') + details).toLower();
    return n.contains(QStringLiteral("platformpei")) || n.contains(QStringLiteral("secmain")) || n.contains(QStringLiteral("dxecore")) || n.contains(QStringLiteral("peicore")) || n.contains(QStringLiteral("platformdxe")) || n.contains(QStringLiteral("cpusec")) || n.contains(QStringLiteral("platforminit"));
}

ChangeImpactDomain &domainFor(QVector<ChangeImpactDomain> &domains, const QString &name)
{
    for (ChangeImpactDomain &d : domains)
        if (d.domain == name)
            return d;
    ChangeImpactDomain d;
    d.domain = name;
    d.title = domainTitle(name);
    d.limitation = domainLimitation(name);
    domains.append(d);
    return domains.last();
}

void addRow(QVector<ChangeImpactDomain> &domains, const ChangeImpactRow &row, int &totalRows, bool &truncated)
{
    if (totalRows >= 4000) {
        truncated = true;
        return;
    }
    if (row.domain.isEmpty())
        return;
    ChangeImpactDomain &d = domainFor(domains, row.domain);
    if (d.rows.size() >= 2000) {
        truncated = true;
        return;
    }
    d.rows.append(row);
    d.rowCount = d.rows.size();
    for (const QString &ev : row.evidenceRefs)
        if (!d.evidenceRefs.contains(ev) && d.evidenceRefs.size() < 512)
            d.evidenceRefs.append(ev);
    ++totalRows;
}

} // namespace

QStringList changeImpactDomainNames()
{
    return knownDomains();
}

FirmwareChangeImpact buildFirmwareChangeImpact(const QJsonObject &semanticComparisonJson, const QString &oldLabel, const QString &newLabel,
                                               const QJsonArray &embeddedDelta, const QJsonArray &componentDelta,
                                               const QJsonArray &experimentComparisons, const QStringList &seedEvidenceRefs)
{
    FirmwareChangeImpact out;
    out.oldLabel = oldLabel.left(256);
    out.newLabel = newLabel.left(256);
    if (!seedEvidenceRefs.isEmpty()) {
        for (const QString &ev : seedEvidenceRefs)
            if (out.evidenceRefs.size() < 512 && !out.evidenceRefs.contains(ev.left(160)))
                out.evidenceRefs.append(ev.left(160));
    }
    const QString schema = semanticComparisonJson.value(QStringLiteral("schema")).toString();
    const bool semanticValid = semanticComparisonJson.isEmpty() || schema == QStringLiteral("firmwarescope.semantic-comparison.v1");
    if (!semanticValid) {
        out.error = trImpact("Unsupported semantic comparison schema '%1'.").arg(schema.left(80));
        return out;
    }
    if (semanticComparisonJson.value(QStringLiteral("ok")).isBool() && !semanticComparisonJson.value(QStringLiteral("ok")).toBool() && !semanticComparisonJson.value(QStringLiteral("error")).toString().isEmpty()) {
        out.error = trImpact("Semantic comparison input is not successful: %1").arg(semanticComparisonJson.value(QStringLiteral("error")).toString().left(300));
        return out;
    }
    static const QStringList allDomains = knownDomains();
    for (const QString &d : allDomains) {
        ChangeImpactDomain dom;
        dom.domain = d;
        dom.title = domainTitle(d);
        dom.limitation = domainLimitation(d);
        dom.summary = trImpact("No recorded changes were classified into this domain.");
        out.domains.append(dom);
    }
    int total = 0;
    bool truncated = false;
    const auto add = [&](const ChangeImpactRow &row) { addRow(out.domains, row, total, truncated); };

    // Semantic component entries.
    const QJsonArray entries = semanticComparisonJson.value(QStringLiteral("entries")).toArray();
    for (int i = 0; i < entries.size(); ++i) {
        const QJsonObject e = entries.at(i).toObject();
        const QString changeClass = e.value(QStringLiteral("changeClass")).toString();
        if (changeClass.isEmpty())
            continue;
        const QString layer = e.value(QStringLiteral("layer")).toString();
        const QString name = e.value(QStringLiteral("name")).toString();
        const QString guid = e.value(QStringLiteral("guid")).toString();
        const QString details = e.value(QStringLiteral("details")).toString();
        const QString id = e.value(QStringLiteral("componentId")).toString().isEmpty()
                               ? QStringLiteral("semantic-entry-%1").arg(i)
                               : e.value(QStringLiteral("componentId")).toString();
        ChangeImpactRow row;
        row.id = id.left(200);
        row.label = (name.isEmpty() ? guid : name) + (guid.isEmpty() ? QString() : QStringLiteral(" [") + guid.left(64) + QLatin1Char(']'));
        row.label = row.label.left(256);
        row.changeClass = changeClass.left(64);
        row.confidence = e.value(QStringLiteral("confidence")).toString().left(32);
        row.source = QStringLiteral("static_semantic_comparison");
        row.oldHash = e.value(QStringLiteral("oldHash")).toString().left(128);
        row.newHash = e.value(QStringLiteral("newHash")).toString().left(128);
        row.detail = details.left(1024);
        row.evidenceRefs.append(QStringLiteral("semantic-entry:%1").arg(id.left(120)));
        const bool potential = isPotentialClass(changeClass, e.value(QStringLiteral("potentialFunctionalChange")).toBool(false),
                                                e.value(QStringLiteral("requiresFurtherInvestigation")).toBool(false));
        row.potentialFunctionalRelevance = potential;
        row.requiresInvestigation = e.value(QStringLiteral("requiresFurtherInvestigation")).toBool(false) || potential;
        row.confirmedStructuralChange = isStructuralClass(changeClass);
        if (layer == QStringLiteral("acpi_table") || layer == QStringLiteral("acpi_object")) {
            row.domain = QStringLiteral("acpi");
        } else if (layer == QStringLiteral("executable")) {
            row.domain = QStringLiteral("executable_metadata");
        } else if (layer == QStringLiteral("dependency_expression")) {
            row.domain = QStringLiteral("dependency_declarations");
        } else if (layer == QStringLiteral("component")) {
            row.domain = QStringLiteral("software_components");
        } else if (layer == QStringLiteral("filesystem") || layer == QStringLiteral("embedded")) {
            row.domain = QStringLiteral("embedded_filesystems");
        } else if (changeClass == QStringLiteral("metadata_only")) {
            row.domain = QStringLiteral("firmware_configuration_metadata");
        } else if (nameLooksBoot(name, details)) {
            row.domain = QStringLiteral("boot_related_structures");
        } else if (nameLooksPlatformInit(name, details)) {
            row.domain = QStringLiteral("platform_initialization");
        } else {
            row.domain = QStringLiteral("uefi_modules");
        }
        add(row);
    }
    // ACPI table comparisons.
    const QJsonArray tables = semanticComparisonJson.value(QStringLiteral("acpiTables")).toArray();
    for (int i = 0; i < tables.size(); ++i) {
        const QJsonObject t = tables.at(i).toObject();
        const QString change = t.value(QStringLiteral("change")).toString();
        if (change.isEmpty() || change == QStringLiteral("unchanged"))
            continue;
        ChangeImpactRow row;
        row.domain = QStringLiteral("acpi");
        row.id = QStringLiteral("acpi:%1:%2:%3").arg(t.value(QStringLiteral("signature")).toString(), t.value(QStringLiteral("oemTableId")).toString()).arg(i);
        row.label = QStringLiteral("%1 / %2").arg(t.value(QStringLiteral("signature")).toString(), t.value(QStringLiteral("oemTableId")).toString()).left(256);
        row.changeClass = change.left(64);
        row.confidence = QStringLiteral("structural");
        row.source = QStringLiteral("acpi_table_comparison");
        row.oldHash = t.value(QStringLiteral("oldPayloadHash")).toString().left(128);
        row.newHash = t.value(QStringLiteral("newPayloadHash")).toString().left(128);
        const QStringList added = t.value(QStringLiteral("methodsAdded")).toVariant().toStringList();
        const QStringList removed = t.value(QStringLiteral("methodsRemoved")).toVariant().toStringList();
        row.detail = trImpact("ACPI table %1: methods +%2/-%3; old length %4, new length %5.")
                         .arg(change)
                         .arg(added.size())
                         .arg(removed.size())
                         .arg(t.value(QStringLiteral("oldLength")).toInt())
                         .arg(t.value(QStringLiteral("newLength")).toInt());
        row.evidenceRefs.append(QStringLiteral("semantic-acpi:%1:%2").arg(t.value(QStringLiteral("signature")).toString(), t.value(QStringLiteral("oemTableId")).toString()));
        row.confirmedStructuralChange = true;
        row.potentialFunctionalRelevance = !added.isEmpty() || !removed.isEmpty() || change == QStringLiteral("modified_payload") || change == QStringLiteral("modified_header_and_payload");
        row.requiresInvestigation = row.potentialFunctionalRelevance;
        add(row);
    }
    auto addDeltaArray = [&](const QJsonArray &arr, const QString &domain, const QString &source, const QString &idPrefix) {
        for (int i = 0; i < arr.size(); ++i) {
            const QJsonValue v = arr.at(i);
            const QJsonObject o = v.isObject() ? v.toObject() : QJsonObject{{QStringLiteral("change"), v.toString()}};
            ChangeImpactRow row;
            row.domain = domain;
            const QString label = o.value(QStringLiteral("path")).toString(o.value(QStringLiteral("name")).toString(o.value(QStringLiteral("componentId")).toString()));
            row.id = idPrefix + QStringLiteral(":%1").arg(i);
            row.label = label.isEmpty() ? row.id : label.left(256);
            row.changeClass = o.value(QStringLiteral("change")).toString(o.value(QStringLiteral("changeClass")).toString(QStringLiteral("observed"))).left(64);
            row.confidence = o.value(QStringLiteral("confidence")).toString(QStringLiteral("recorded")).left(32);
            row.source = source;
            row.detail = o.value(QStringLiteral("details")).toString(o.value(QStringLiteral("note")).toString()).left(1024);
            row.confirmedStructuralChange = isStructuralClass(row.changeClass);
            row.potentialFunctionalRelevance = o.value(QStringLiteral("potentialFunctionalRelevance")).toBool(false);
            row.requiresInvestigation = row.potentialFunctionalRelevance;
            row.evidenceRefs.append(idPrefix + QLatin1Char(':') + row.label.left(120));
            add(row);
        }
    };
    addDeltaArray(embeddedDelta, QStringLiteral("embedded_filesystems"), QStringLiteral("embedded_delta"), QStringLiteral("embedded-change"));
    addDeltaArray(componentDelta, QStringLiteral("software_components"), QStringLiteral("component_delta"), QStringLiteral("component-change"));
    for (int i = 0; i < experimentComparisons.size(); ++i) {
        const QJsonObject c = experimentComparisons.at(i).isObject() ? experimentComparisons.at(i).toObject()
                                                                     : QJsonObject{{QStringLiteral("summary"), experimentComparisons.at(i).toString()}};
        ChangeImpactRow row;
        row.domain = QStringLiteral("experimental_observations");
        row.id = QStringLiteral("experiment-comparison:%1").arg(i);
        row.label = QStringLiteral("%1 vs %2").arg(c.value(QStringLiteral("leftExperimentId")).toString(), c.value(QStringLiteral("rightExperimentId")).toString()).left(256);
        row.changeClass = QStringLiteral("observed_virtual_difference");
        row.confidence = QStringLiteral("guest_observation");
        row.source = QStringLiteral("experiment_comparison");
        const QStringList phasesAdded = c.value(QStringLiteral("phasesAdded")).toVariant().toStringList();
        const QStringList phasesRemoved = c.value(QStringLiteral("phasesRemoved")).toVariant().toStringList();
        row.detail = trImpact("Recorded virtual observation comparison: phases added %1, removed %2, ACPI unchanged %3, serial line differences %4. Nondeterministic timing fields are not semantic changes.")
                         .arg(phasesAdded.join(QStringLiteral(",")))
                         .arg(phasesRemoved.join(QStringLiteral(",")))
                         .arg(c.value(QStringLiteral("acpiUnchanged")).toInt())
                         .arg(c.value(QStringLiteral("serialLinesDifferent")).toInt());
        row.evidenceRefs.append(QStringLiteral("experiment-comparison:%1").arg(i));
        row.confirmedStructuralChange = false;
        row.potentialFunctionalRelevance = !phasesAdded.isEmpty() || !phasesRemoved.isEmpty();
        row.requiresInvestigation = row.potentialFunctionalRelevance;
        add(row);
    }
    for (ChangeImpactDomain &d : out.domains) {
        int structural = 0, potential = 0;
        for (const ChangeImpactRow &r : d.rows) {
            if (r.confirmedStructuralChange)
                ++structural;
            if (r.potentialFunctionalRelevance)
                ++potential;
        }
        d.structuralChangeCount = structural;
        d.potentialRelevanceCount = potential;
        d.rowCount = d.rows.size();
        if (!d.rows.isEmpty()) {
            d.summary = trImpact("%1 recorded row(s): %2 structural/metadata class and %3 marked potential relevance requiring further evidence.")
                            .arg(d.rowCount)
                            .arg(structural)
                            .arg(potential);
        }
    }
    out.totalRows = total;
    out.truncated = truncated || semanticComparisonJson.value(QStringLiteral("truncated")).toBool(false);
    out.evidenceRefs << QStringLiteral("input:semantic-comparison");
    out.limitations = {
        trImpact("Change-impact grouping is an evidence-linked projection of static structural/metadata classifications and optional recorded summaries. It never proves runtime behavior, performance, vulnerability, security fixes, hardware compatibility or vendor intent."),
        trImpact("Confirmed structural change means a recorded parser/comparison class, not confirmed functional impact. Potential functional relevance requires further investigation and may be wrong."),
        trImpact("Boot-related and platform-initialization grouping uses name/layer heuristics only and does not assert boot order, dispatch sequence, execution or causality."),
        trImpact("Embedded/component/experiment deltas are included only when supplied explicitly; absent domains are not proof that no changes exist."),
    };
    out.summary = QJsonObject{{QStringLiteral("domainCount"), out.domains.size()}, {QStringLiteral("rowCount"), out.totalRows}, {QStringLiteral("truncated"), out.truncated}, {QStringLiteral("evidenceRefCount"), out.evidenceRefs.size()}};
    out.ok = true;
    return out;
}

QJsonObject firmwareChangeImpactToJson(const FirmwareChangeImpact &impact)
{
    QJsonArray domains;
    for (const ChangeImpactDomain &d : impact.domains) {
        QJsonArray rows;
        for (const ChangeImpactRow &r : d.rows) {
            rows.append(QJsonObject{
                {QStringLiteral("id"), r.id},
                {QStringLiteral("label"), r.label},
                {QStringLiteral("domain"), r.domain},
                {QStringLiteral("changeClass"), r.changeClass},
                {QStringLiteral("confidence"), r.confidence},
                {QStringLiteral("source"), r.source},
                {QStringLiteral("confirmedStructuralChange"), r.confirmedStructuralChange},
                {QStringLiteral("potentialFunctionalRelevance"), r.potentialFunctionalRelevance},
                {QStringLiteral("requiresInvestigation"), r.requiresInvestigation},
                {QStringLiteral("detail"), r.detail},
                {QStringLiteral("oldHash"), r.oldHash},
                {QStringLiteral("newHash"), r.newHash},
                {QStringLiteral("evidenceRefs"), QJsonArray::fromStringList(r.evidenceRefs)},
            });
        }
        domains.append(QJsonObject{{QStringLiteral("domain"), d.domain}, {QStringLiteral("title"), d.title}, {QStringLiteral("summary"), d.summary}, {QStringLiteral("limitation"), d.limitation}, {QStringLiteral("structuralChangeCount"), d.structuralChangeCount}, {QStringLiteral("potentialRelevanceCount"), d.potentialRelevanceCount}, {QStringLiteral("rowCount"), d.rowCount}, {QStringLiteral("evidenceRefs"), QJsonArray::fromStringList(d.evidenceRefs)}, {QStringLiteral("rows"), rows}});
    }
    return QJsonObject{
        {QStringLiteral("schema"), impact.schema},
        {QStringLiteral("ok"), impact.ok},
        {QStringLiteral("error"), impact.error},
        {QStringLiteral("oldLabel"), impact.oldLabel},
        {QStringLiteral("newLabel"), impact.newLabel},
        {QStringLiteral("totalRows"), impact.totalRows},
        {QStringLiteral("truncated"), impact.truncated},
        {QStringLiteral("domains"), domains},
        {QStringLiteral("summary"), impact.summary},
        {QStringLiteral("evidenceRefs"), QJsonArray::fromStringList(impact.evidenceRefs)},
        {QStringLiteral("warnings"), QJsonArray::fromStringList(impact.warnings)},
        {QStringLiteral("limitations"), QJsonArray::fromStringList(impact.limitations)},
    };
}

} // namespace fs
