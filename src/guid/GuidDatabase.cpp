#include "guid/GuidDatabase.h"

#include <QCoreApplication>

namespace fs {

GuidDatabase::GuidDatabase()
{
    const auto add = [&](const char *canonical, const char *name, const char *category, const char *description,
                         const char *source) {
        if (const auto g = Guid::parse(canonical)) {
            GuidEntry e;
            e.guid = *g;
            e.name = QString::fromLatin1(name);
            e.category = QString::fromLatin1(category);
            e.description = QCoreApplication::translate("GuidDatabase", description);
            e.source = QString::fromLatin1(source);
            e.standard = true;
            entries_.push_back(std::move(e));
        }
    };
    add("7A9354D9-0468-444A-81CE-0BF617D890DF", "EFI Firmware File System (FFS1)",
        "Firmware volume", "Original EFI firmware file system GUID used by firmware volume headers.",
        "EDK2 public PiFirmwareVolume.h / PI Specification");
    add("8C8CE578-8A3D-4F1C-9935-896185C32DD3", "EFI Firmware File System 2 (FFS2)",
        "Firmware volume", "Firmware file system 2 GUID used by UEFI PI firmware volumes.",
        "EDK2 public PiFirmwareVolume.h / PI Specification");
    add("5473C07A-3DCB-4DCA-BD6F-1E9689E7349A", "EFI Firmware File System 3 (FFS3)",
        "Firmware volume", "Firmware file system 3 GUID used by UEFI PI firmware volumes.",
        "EDK2 public PiFirmwareVolume.h / PI Specification");
    add("EE4E5898-3914-4259-9D6E-DC7BD79403CF", "LZMA custom decompression",
        "GUID-defined section processing", "GUID identifying an LZMA-compressed GUID-defined firmware section. FirmwareScope decodes this format with liblzma.",
        "EDK2 LzmaCustomDecompressLib public header");
    add("D42AE6BD-1352-4BFB-909A-CA72A6EAE889", "LZMA with x86 BCJ filter",
        "GUID-defined section processing", "GUID associated with LZMA plus x86 branch-converter processing. FirmwareScope recognizes it but does not decode it in this build.",
        "EDK2 LzmaF86CustomDecompressLib public header");
    add("CE3233F5-2CD6-4D87-9152-4A238BB6D1C4", "AMD ZLIB custom decompression",
        "GUID-defined section processing", "AMD vendor GUID for zlib-compressed GUID-defined sections with a 256-byte size header. FirmwareScope decodes it with zlib after validating the declared compressed size.",
        "AMD platform firmware GUID; cross-referenced with UEFITool NE (BSD-2-Clause)");
    add("A31280AD-481E-41B6-95E8-127F4C984779", "Tiano custom decompression",
        "GUID-defined section processing", "GUID associated with Tiano-compatible compression. FirmwareScope decodes this format with a bounded audited EDK2-derived decoder.",
        "EDK2 TianoCustomDecompressLib public header");
    add("6DCBD5ED-E82D-4C44-BDA1-7194199AD92A", "FMP capsule",
        "Capsule", "Firmware Management Protocol capsule GUID used by UEFI capsule updates.",
        "EDK2 public FirmwareManagementProtocol.h / UEFI Specification");
}

const GuidDatabase &GuidDatabase::builtin()
{
    static const GuidDatabase db;
    return db;
}

std::optional<GuidEntry> GuidDatabase::lookup(const Guid &guid) const
{
    for (const GuidEntry &e : entries_) {
        if (e.guid == guid)
            return e;
    }
    return std::nullopt;
}

std::vector<GuidEntry> GuidDatabase::search(const QString &query) const
{
    const QString q = query.trimmed();
    if (q.isEmpty())
        return entries_;
    std::vector<GuidEntry> out;
    for (const GuidEntry &e : entries_) {
        const QString haystack = QString::fromStdString(e.guid.toString()) + QLatin1Char(' ') + e.name + QLatin1Char(' ') + e.category + QLatin1Char(' ') + e.description + QLatin1Char(' ') + e.source;
        if (haystack.contains(q, Qt::CaseInsensitive))
            out.push_back(e);
    }
    return out;
}

void GuidDatabase::addUserLabel(const Guid &guid, const QString &label, const QString &source)
{
    GuidEntry e;
    e.guid = guid;
    e.name = label;
    e.category = QCoreApplication::translate("GuidDatabase", "User label");
    e.description = QCoreApplication::translate("GuidDatabase", "Label supplied locally by the user. It is not a verified vendor identification.");
    e.source = source.isEmpty() ? QCoreApplication::translate("GuidDatabase", "User-defined") : source;
    e.standard = false;
    entries_.push_back(std::move(e));
}

} // namespace fs
