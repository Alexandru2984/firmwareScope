#include "comparison/UpdateSummary.h"

#include "executables/Executable.h"
#include "firmware/StructureScanner.h"
#include "formats/EmbeddedResearch.h"
#include "guid/GuidDatabase.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDate>
#include <QHash>
#include <QJsonArray>

#include <algorithm>
#include <map>
#include <optional>
#include <set>
#include <utility>

namespace fs {
namespace {

constexpr qsizetype kMaxEntries = 20000;
constexpr uint64_t kMaxExecutableBytes = 64ULL * 1024 * 1024;
constexpr uint32_t kSectionPe32 = 0x10;
constexpr uint32_t kSectionVersion = 0x14;
constexpr uint32_t kFileVolumeImage = 0x0B;
constexpr uint32_t kFilePad = 0xF0;
constexpr uint16_t kDllNxCompat = 0x0100;

QString trUp(const char *text)
{
    return QCoreApplication::translate("UpdateSummary", text);
}

struct ExecutableFacts {
    int count = 0;
    int nxCompatible = 0;
    int writableCode = 0;
    int signedImages = 0;
};

struct Module {
    const FirmwareNode *node = nullptr;
    QByteArray digest;
    QString version;
    ExecutableFacts executables;
};

void hashBytes(QCryptographicHash &hash, const ByteSource &source, uint64_t offset, uint64_t size, const CancellationToken &token)
{
    constexpr uint64_t kChunk = 1024 * 1024;
    for (uint64_t done = 0; done < size;) {
        token.throwIfCancelled();
        const Bytes part = source.read(offset + done, std::min(kChunk, size - done));
        if (part.empty())
            return;
        hash.addData(QByteArrayView(part.data(), static_cast<qsizetype>(part.size())));
        done += part.size();
    }
}

void hashNumber(QCryptographicHash &hash, uint64_t value)
{
    const QByteArray text = QByteArray::number(static_cast<qulonglong>(value)) + '|';
    hash.addData(text);
}

// Hashes leaf sections in their decoded form, so the compression of a module does not matter.
void hashContent(QCryptographicHash &hash, const FirmwareNode &node, const CancellationToken &token)
{
    if (node.hasChildren()) {
        for (const auto &child : node.children)
            hashContent(hash, *child, token);
        // Bytes after the last section belong to no node but are still part of the module.
        const FirmwareNode &last = *node.children.back();
        if (!last.source)
            return;
        const uint64_t limit = last.source == node.source ? node.payloadOffset() + node.payloadSize() : last.source->size();
        const uint64_t end = alignUp(last.sourceOffset + last.size, 4);
        if (end < limit)
            hashBytes(hash, *last.source, end, limit - end, token);
        return;
    }
    if (!node.source)
        return;
    hashNumber(hash, node.sectionType);
    hashNumber(hash, node.payloadSize());
    hashBytes(hash, *node.source, node.payloadOffset(), node.payloadSize(), token);
}

bool containsVolume(const FirmwareNode &node)
{
    return std::any_of(node.children.cbegin(), node.children.cend(), [](const auto &child) {
        return child->type == NodeType::FirmwareVolume || containsVolume(*child);
    });
}

void readSections(const FirmwareNode &node, Module &module, const CancellationToken &token)
{
    for (const auto &child : node.children) {
        token.throwIfCancelled();
        if (child->hasChildren()) {
            readSections(*child, module, token);
            continue;
        }
        if (child->type != NodeType::Section || !child->source)
            continue;
        if (child->sectionType == kSectionVersion && module.version.isEmpty() && child->payloadSize() > 2) {
            // A UINT16 build number precedes the string.
            const uint64_t size = std::min<uint64_t>(child->payloadSize() - 2, 512);
            module.version = ucs2Text(child->source->read(child->payloadOffset() + 2, size), 120);
        } else if (child->sectionType == kSectionPe32 && child->payloadSize() <= kMaxExecutableBytes) {
            const ExecutableInfo info = inspectExecutable(child->source->read(child->payloadOffset(), child->payloadSize()), token);
            if (!info.valid)
                continue;
            ExecutableFacts &facts = module.executables;
            ++facts.count;
            facts.nxCompatible += (info.dllCharacteristics & kDllNxCompat) != 0;
            facts.signedImages += info.hasCertificateTable;
            facts.writableCode += std::any_of(info.sections.cbegin(), info.sections.cend(), [](const ExecutableSection &s) {
                return s.writable && s.executable;
            });
        }
    }
}

using ModuleKey = std::pair<QString, uint32_t>;
using ModuleMap = std::map<ModuleKey, std::vector<Module>>;

void collectModules(const FirmwareNode &node, ModuleMap &modules, const CancellationToken &token)
{
    for (const auto &child : node.children) {
        token.throwIfCancelled();
        // Volume containers are represented by the files of their volumes.
        if (child->type == NodeType::File && child->guid && child->fileType != kFilePad && !containsVolume(*child)) {
            QCryptographicHash hash(QCryptographicHash::Sha256);
            hashContent(hash, *child, token);
            Module module;
            module.node = child.get();
            module.digest = hash.result();
            modules[{QString::fromStdString(child->guid->toString()), child->fileType}].push_back(std::move(module));
        } else {
            collectModules(*child, modules, token);
        }
    }
}

QString moduleName(const FirmwareNode &file)
{
    if (!file.name.isEmpty())
        return file.name;
    const std::optional<GuidEntry> known = GuidDatabase::builtin().lookup(*file.guid);
    return known ? known->name : QString::fromStdString(file.guid->toString());
}

void compareProtections(const Module &oldModule, const Module &newModule, UpdateSummary &out)
{
    const ExecutableFacts &a = oldModule.executables;
    const ExecutableFacts &b = newModule.executables;
    // Without the same number of executables the counts below do not describe the same images.
    if (a.count == 0 || a.count != b.count)
        return;
    const auto add = [&](const char *kind, bool lost, const QString &detail) {
        const UpdateProtectionChange p{lost ? QStringLiteral("lost") : QStringLiteral("gained"), QString::fromLatin1(kind),
                                       moduleName(*newModule.node), QString::fromStdString(newModule.node->guid->toString()), detail};
        const bool known = std::any_of(out.protections.cbegin(), out.protections.cend(), [&p](const UpdateProtectionChange &o) {
            return o.change == p.change && o.kind == p.kind && o.guid == p.guid && o.subject == p.subject;
        });
        if (!known)
            out.protections.append(p);
    };
    if (a.nxCompatible != b.nxCompatible) {
        const bool lost = b.nxCompatible < a.nxCompatible;
        add("nx-compatible", lost, lost ? trUp("The module no longer declares NX compatibility.") : trUp("The module now declares NX compatibility."));
    }
    if (a.writableCode != b.writableCode) {
        const bool lost = b.writableCode > a.writableCode;
        add("write-xor-execute", lost, lost ? trUp("The module now has a section that is writable and executable.") : trUp("The module no longer has a section that is writable and executable."));
    }
    if (a.signedImages != b.signedImages) {
        const bool lost = b.signedImages < a.signedImages;
        add("certificate-table", lost, lost ? trUp("The module no longer carries an Authenticode certificate table.") : trUp("The module now carries an Authenticode certificate table."));
    }
}

void compareModules(const ModuleMap &oldModules, const ModuleMap &newModules, UpdateSummary &out, const CancellationToken &token)
{
    QVector<UpdateModuleChange> removed, added, changed;
    QHash<QString, qsizetype> seen; // position of an equal entry in its list
    const auto record = [&](Module *a, Module *b) {
        QVector<UpdateModuleChange> &list = !a ? added : !b ? removed
                                                            : changed;
        const FirmwareNode &file = b ? *b->node : *a->node;
        UpdateModuleChange c;
        c.change = !a ? QStringLiteral("added") : !b ? QStringLiteral("removed")
                                                     : QStringLiteral("changed");
        c.name = moduleName(file);
        c.guid = QString::fromStdString(file.guid->toString());
        c.fileType = fileTypeLabel(static_cast<uint8_t>(file.fileType));
        if (a) {
            readSections(*a->node, *a, token);
            c.oldSize = a->node->size;
            c.oldVersion = a->version;
        }
        if (b) {
            readSections(*b->node, *b, token);
            c.newSize = b->node->size;
            c.newVersion = b->version;
        }
        if (a && b)
            compareProtections(*a, *b, out);
        // Code that runs from flash is relocated in every volume, so copies are matched by what the
        // reader sees and not by their bytes.
        const QString identity = QStringList{c.change, c.name, c.guid, c.fileType, c.oldVersion, c.newVersion, QString::number(c.oldSize), QString::number(c.newSize)}.join(QChar(0x1F));
        if (const auto known = seen.constFind(identity); known != seen.cend()) {
            ++list[*known].copies;
            return;
        }
        seen.insert(identity, list.size());
        list.append(std::move(c));
    };

    for (const auto &[key, oldList] : oldModules) {
        const auto match = newModules.find(key);
        const std::vector<Module> newList = match == newModules.end() ? std::vector<Module>{} : match->second;
        // Pair identical copies first and the remaining ones in image order.
        QHash<QByteArray, int> available;
        for (const Module &m : newList)
            ++available[m.digest];
        QHash<QByteArray, int> paired;
        std::vector<Module> oldLeft, newLeft;
        for (const Module &m : oldList) {
            if (available.value(m.digest) > 0) {
                --available[m.digest];
                ++paired[m.digest];
            } else {
                oldLeft.push_back(m);
            }
        }
        for (const Module &m : newList) {
            if (paired.value(m.digest) > 0)
                --paired[m.digest];
            else
                newLeft.push_back(m);
        }
        out.unchangedModules += oldLeft.empty() && newLeft.empty();
        for (size_t i = 0; i < std::max(oldLeft.size(), newLeft.size()); ++i)
            record(i < oldLeft.size() ? &oldLeft[i] : nullptr, i < newLeft.size() ? &newLeft[i] : nullptr);
    }
    for (const auto &[key, newList] : newModules) {
        if (oldModules.contains(key))
            continue;
        for (Module m : newList)
            record(nullptr, &m);
    }
    for (QVector<UpdateModuleChange> *list : {&removed, &added, &changed}) {
        std::stable_sort(list->begin(), list->end(), [](const UpdateModuleChange &a, const UpdateModuleChange &b) {
            const int byName = a.name.compare(b.name, Qt::CaseInsensitive);
            return byName != 0 ? byName < 0 : a.guid < b.guid;
        });
        out.modules += *list;
    }
}

struct Microcode {
    uint32_t revision = 0;
    QString date;
};
using MicrocodeMap = std::map<std::pair<uint32_t, uint32_t>, Microcode>;

void addMicrocode(const ByteSource &source, MicrocodeMap &out, bool &truncated, const CancellationToken &token)
{
    StructureScanOptions options;
    options.maxMicrocodeScanBytes = 256ULL * 1024 * 1024;
    const StructureScanResult scan = scanFirmwareStructures(source, options, token);
    truncated = truncated || scan.truncatedScan;
    for (const FirmwareStructure &s : scan.structures) {
        if (s.kind != QLatin1String("intel-microcode") || !s.supported)
            continue;
        const Bytes header = source.read(s.physicalOffset, 28);
        const auto field = [&](size_t offset) { return loadU32(header.data() + offset, Endian::Little); };
        const uint32_t revision = field(4);
        Microcode &entry = out[{field(12), field(24)}];
        if (entry.revision != 0 && static_cast<int32_t>(entry.revision) >= static_cast<int32_t>(revision))
            continue;
        const uint32_t packed = field(8); // MMDDYYYY in BCD
        const QString digits = QStringLiteral("%1").arg(packed, 8, 16, QLatin1Char('0'));
        entry.revision = revision;
        entry.date = QDate::fromString(digits, QStringLiteral("MMddyyyy")).toString(Qt::ISODate);
    }
}

// The scanner looks at 16-byte aligned offsets. Flash images inside a capsule can start at any
// offset, so every stream is scanned at the alignment of each volume found in it.
void addVolumeMicrocode(const FirmwareNode &node, std::set<std::pair<const ByteSource *, uint64_t>> &scanned, MicrocodeMap &out,
                        bool &truncated, const CancellationToken &token)
{
    for (const auto &child : node.children) {
        token.throwIfCancelled();
        const uint64_t alignment = child->sourceOffset % 16;
        if (child->type == NodeType::FirmwareVolume && child->source && scanned.emplace(child->source.get(), alignment).second)
            addMicrocode(SliceByteSource(child->source, alignment, child->source->size() - alignment), out, truncated, token);
        addVolumeMicrocode(*child, scanned, out, truncated, token);
    }
}

MicrocodeMap collectMicrocode(const FirmwareImage &image, UpdateSummary &out, const CancellationToken &token)
{
    MicrocodeMap result;
    addMicrocode(*image.source, result, out.truncated, token);
    std::set<std::pair<const ByteSource *, uint64_t>> scanned{{image.source.get(), 0}};
    addVolumeMicrocode(*image.root, scanned, result, out.truncated, token);
    return result;
}

void compareMicrocode(const MicrocodeMap &oldMap, const MicrocodeMap &newMap, UpdateSummary &out)
{
    const bool shared = std::any_of(oldMap.cbegin(), oldMap.cend(), [&newMap](const auto &entry) { return newMap.contains(entry.first); });
    if (!oldMap.empty() && !newMap.empty() && !shared)
        out.limitations.append(trUp("The images carry microcode for different processors, so they may belong to different boards."));
    MicrocodeMap keys = oldMap;
    keys.insert(newMap.cbegin(), newMap.cend());
    for (const auto &[key, unused] : keys) {
        const auto a = oldMap.find(key);
        const auto b = newMap.find(key);
        UpdateMicrocodeChange c;
        c.processorSignature = key.first;
        c.platformMask = key.second;
        if (a != oldMap.end()) {
            c.oldRevision = a->second.revision;
            c.oldDate = a->second.date;
        }
        if (b != newMap.end()) {
            c.newRevision = b->second.revision;
            c.newDate = b->second.date;
        }
        if (c.oldRevision == c.newRevision)
            continue;
        if (a == oldMap.end())
            c.change = QStringLiteral("added");
        else if (b == newMap.end())
            c.change = QStringLiteral("removed");
        else
            c.change = static_cast<int32_t>(c.newRevision) > static_cast<int32_t>(c.oldRevision) ? QStringLiteral("newer") : QStringLiteral("older");
        if (c.change == QLatin1String("older"))
            out.protections.append({QStringLiteral("lost"), QStringLiteral("microcode"), trUp("Processor microcode"), QString(), updateMicrocodeText(c)});
        out.microcode.append(std::move(c));
    }
}

struct HostFlashAccess {
    bool descriptorWrite = false;
    bool meWrite = false;
};

std::optional<HostFlashAccess> readHostFlashAccess(const ByteSource &source, const CancellationToken &token)
{
    const IntelDescriptorInfo info = parseIntelDescriptor(source, 0, source.size(), token);
    if (!info.ok || info.masterBase <= info.regionBase || !source.inRange(info.masterBase, 4))
        return std::nullopt;
    // FLMSTR1 belongs to the host. Descriptors with sixteen region slots (100 Series and later) keep
    // its write bits at 20, older ones at 24.
    const uint32_t master = loadU32(source.read(info.masterBase, 4).data(), Endian::Little);
    const unsigned shift = info.masterBase - info.regionBase >= 64 ? 20 : 24;
    return HostFlashAccess{((master >> shift) & 1u) != 0, ((master >> (shift + 2)) & 1u) != 0};
}

void compareFlashAccess(const FirmwareImage &oldImage, const FirmwareImage &newImage, UpdateSummary &out, const CancellationToken &token)
{
    const std::optional<HostFlashAccess> a = readHostFlashAccess(*oldImage.source, token);
    const std::optional<HostFlashAccess> b = readHostFlashAccess(*newImage.source, token);
    if (!a || !b)
        return;
    const auto add = [&](const char *kind, bool lost, const QString &detail) {
        out.protections.append({lost ? QStringLiteral("lost") : QStringLiteral("gained"), QString::fromLatin1(kind), trUp("Intel flash descriptor"), QString(), detail});
    };
    if (a->descriptorWrite != b->descriptorWrite)
        add("descriptor-write", b->descriptorWrite, b->descriptorWrite ? trUp("The host may now write the flash descriptor region.") : trUp("The host may no longer write the flash descriptor region."));
    if (a->meWrite != b->meWrite)
        add("me-write", b->meWrite, b->meWrite ? trUp("The host may now write the Intel ME region.") : trUp("The host may no longer write the Intel ME region."));
}

} // namespace

int UpdateSummary::moduleCount(const QString &change) const
{
    return static_cast<int>(std::count_if(modules.cbegin(), modules.cend(), [&](const UpdateModuleChange &m) { return m.change == change; }));
}

int UpdateSummary::protectionCount(const QString &change) const
{
    return static_cast<int>(std::count_if(protections.cbegin(), protections.cend(), [&](const UpdateProtectionChange &p) { return p.change == change; }));
}

QString UpdateSummary::headline() const
{
    return trUp("Modules: %1 added, %2 removed, %3 changed, %4 unchanged. Microcode changes: %5. Protections lost: %6, gained: %7.")
        .arg(moduleCount(QStringLiteral("added")))
        .arg(moduleCount(QStringLiteral("removed")))
        .arg(moduleCount(QStringLiteral("changed")))
        .arg(unchangedModules)
        .arg(microcode.size())
        .arg(protectionCount(QStringLiteral("lost")))
        .arg(protectionCount(QStringLiteral("gained")));
}

UpdateSummary summarizeUpdate(const FirmwareImage &oldImage, const FirmwareImage &newImage, const CancellationToken &token)
{
    UpdateSummary out;
    if (!oldImage.root || !newImage.root || !oldImage.source || !newImage.source) {
        out.error = trUp("Both images must be parsed before they are compared.");
        return out;
    }
    ModuleMap oldModules, newModules;
    collectModules(*oldImage.root, oldModules, token);
    collectModules(*newImage.root, newModules, token);
    if (oldModules.empty() || newModules.empty()) {
        out.error = trUp("At least one image has no parsed UEFI modules, so the versions cannot be summarized. Use the raw comparison instead.");
        return out;
    }
    compareModules(oldModules, newModules, out, token);
    compareMicrocode(collectMicrocode(oldImage, out, token), collectMicrocode(newImage, out, token), out);
    compareFlashAccess(oldImage, newImage, out, token);
    std::stable_partition(out.protections.begin(), out.protections.end(), [](const UpdateProtectionChange &p) { return p.change == QLatin1String("lost"); });
    if (out.modules.size() > kMaxEntries) {
        out.modules.resize(kMaxEntries);
        out.truncated = true;
    }
    out.truncated = out.truncated || oldImage.stats.nodeLimitReached || newImage.stats.nodeLimitReached;
    out.limitations += QStringList{
        trUp("A changed module differs in at least one decoded byte. Rebuilt or relocated code counts as changed even when it behaves the same."),
        trUp("Protections are read from static metadata. The summary does not verify signatures, revocation lists or run-time settings such as Secure Boot and flash locks."),
        trUp("Regions that could not be parsed, such as Intel ME and AMD PSP firmware or encrypted parts, are not compared here."),
    };
    if (out.truncated)
        out.limitations.prepend(trUp("A size limit was reached, so this summary is incomplete."));
    out.ok = true;
    return out;
}

QString updateModuleChangeLabel(const QString &change)
{
    if (change == QLatin1String("added"))
        return trUp("Added");
    if (change == QLatin1String("removed"))
        return trUp("Removed");
    return trUp("Changed");
}

QString updateModuleName(const UpdateModuleChange &m)
{
    return m.copies == 1 ? m.name : QStringLiteral("%1 (x%2)").arg(m.name).arg(m.copies);
}

QString updateSizeText(const UpdateModuleChange &m)
{
    if (m.change == QLatin1String("added"))
        return trUp("%1 bytes").arg(m.newSize);
    if (m.change == QLatin1String("removed") || m.oldSize == m.newSize)
        return trUp("%1 bytes").arg(m.oldSize);
    return trUp("%1 -> %2 bytes").arg(m.oldSize).arg(m.newSize);
}

QString updateVersionText(const UpdateModuleChange &m)
{
    if (m.change == QLatin1String("added") || m.oldVersion == m.newVersion)
        return m.newVersion;
    if (m.change == QLatin1String("removed"))
        return m.oldVersion;
    return QStringLiteral("%1 -> %2").arg(m.oldVersion.isEmpty() ? trUp("none") : m.oldVersion, m.newVersion.isEmpty() ? trUp("none") : m.newVersion);
}

QString updateMicrocodeLabel(const QString &change)
{
    if (change == QLatin1String("newer"))
        return trUp("Updated");
    if (change == QLatin1String("older"))
        return trUp("Downgraded");
    return updateModuleChangeLabel(change);
}

QString updateProtectionLabel(const UpdateProtectionChange &change)
{
    return change.change == QLatin1String("lost") ? trUp("Lost") : trUp("Gained");
}

QString updateMicrocodeText(const UpdateMicrocodeChange &c)
{
    const auto revision = [](uint32_t value, const QString &date) {
        const QString text = QStringLiteral("0x%1").arg(value, 0, 16);
        return date.isEmpty() ? text : QStringLiteral("%1 (%2)").arg(text, date);
    };
    const QString cpu = trUp("CPU %1, platform mask %2")
                            .arg(QStringLiteral("0x%1").arg(c.processorSignature, 0, 16), QStringLiteral("0x%1").arg(c.platformMask, 0, 16));
    const QString oldText = revision(c.oldRevision, c.oldDate);
    const QString newText = revision(c.newRevision, c.newDate);
    if (c.change == QLatin1String("added"))
        return trUp("%1: added at revision %2").arg(cpu, newText);
    if (c.change == QLatin1String("removed"))
        return trUp("%1: removed, was revision %2").arg(cpu, oldText);
    if (c.change == QLatin1String("older"))
        return trUp("%1: downgraded from revision %2 to %3").arg(cpu, oldText, newText);
    return trUp("%1: updated from revision %2 to %3").arg(cpu, oldText, newText);
}

QJsonObject updateSummaryToJson(const UpdateSummary &s)
{
    QJsonArray protections, microcode, modules;
    for (const UpdateProtectionChange &p : s.protections)
        protections.append(QJsonObject{{QStringLiteral("change"), p.change}, {QStringLiteral("kind"), p.kind}, {QStringLiteral("subject"), p.subject}, {QStringLiteral("guid"), p.guid}, {QStringLiteral("detail"), p.detail}});
    const auto hex = [](uint32_t value) { return value == 0 ? QJsonValue() : QJsonValue(QStringLiteral("0x%1").arg(value, 0, 16)); };
    for (const UpdateMicrocodeChange &m : s.microcode)
        microcode.append(QJsonObject{{QStringLiteral("change"), m.change}, {QStringLiteral("processorSignature"), hex(m.processorSignature)}, {QStringLiteral("platformMask"), QStringLiteral("0x%1").arg(m.platformMask, 0, 16)}, {QStringLiteral("oldRevision"), hex(m.oldRevision)}, {QStringLiteral("newRevision"), hex(m.newRevision)}, {QStringLiteral("oldDate"), m.oldDate}, {QStringLiteral("newDate"), m.newDate}});
    for (const UpdateModuleChange &m : s.modules)
        modules.append(QJsonObject{{QStringLiteral("change"), m.change}, {QStringLiteral("name"), m.name}, {QStringLiteral("guid"), m.guid}, {QStringLiteral("fileType"), m.fileType}, {QStringLiteral("oldSize"), static_cast<double>(m.oldSize)}, {QStringLiteral("newSize"), static_cast<double>(m.newSize)}, {QStringLiteral("oldVersion"), m.oldVersion}, {QStringLiteral("newVersion"), m.newVersion}, {QStringLiteral("copies"), m.copies}});
    return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.update-summary.v1")},
                       {QStringLiteral("ok"), s.ok},
                       {QStringLiteral("error"), s.error},
                       {QStringLiteral("truncated"), s.truncated},
                       {QStringLiteral("headline"), s.ok ? s.headline() : QString()},
                       {QStringLiteral("unchangedModules"), static_cast<double>(s.unchangedModules)},
                       {QStringLiteral("protections"), protections},
                       {QStringLiteral("microcode"), microcode},
                       {QStringLiteral("modules"), modules},
                       {QStringLiteral("limitations"), QJsonArray::fromStringList(s.limitations)}};
}

} // namespace fs
