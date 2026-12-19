/* Owner-authored UEFI laboratory observer application for FirmwareScope.
 * Uses documented read-only UEFI interfaces to report bounded virtual environment metadata:
 * system table, memory map, protocol availability, ACPI table headers, SMBIOS strings and a
 * deterministic controlled event marker. It never reads host memory, writes NVRAM, performs
 * boot modifications or accesses physical hardware. */
#include "efi_min.h"
#ifdef LAB_INSTRUMENTED
#include "phase_markers.h"
#else
#define LAB_PHASE(name) ((void)0)
#define LAB_INSTRUMENTED_BANNER "reference"
#endif

#ifdef LAB_INSTRUMENTED
#define LAB_VARIANT_STRING "instrumented"
#else
#define LAB_VARIANT_STRING "reference"
#endif

static const EFI_GUID g_acpi20 = {0x8868e871, 0xe4f1, 0x11d3, {0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81}};
static const EFI_GUID g_acpi10 = {0xeb9d2d30, 0x2d88, 0x11d3, {0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d}};
static const EFI_GUID g_smbios = {0xeb9d2d31, 0x2d88, 0x11d3, {0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d}};
static const EFI_GUID g_smbios3 = {0xf2fd1544, 0x9794, 0x4a2c, {0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94}};
static const EFI_GUID g_loadedImage = {0x5b1b31a1, 0x9562, 0x11d2, {0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b}};
static const EFI_GUID g_devicePath = {0x09576e91, 0x6d3f, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b}};
static const EFI_GUID g_serialIo = {0xbb25cf6f, 0xf1d4, 0x11d2, {0x9a, 0x0c, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0xfd}};

static unsigned char g_map_buffer[96 * 1024];

#ifdef LAB_INSTRUMENTED
static void efi_phase_marker(const char *name)
{
    char line[96];
    char *p = line;
    char *end = line + sizeof(line) - 1;
    p = efi_append(p, end, "PHASE:");
    p = efi_append(p, end, name);
    *p = 0;
    efi_emit(line);
}
#endif

static const char *mem_type_name(uint32_t type)
{
    switch (type) {
    case 0: return "reserved";
    case 1: return "loader_code";
    case 2: return "loader_data";
    case 3: return "boot_services_code";
    case 4: return "boot_services_data";
    case 5: return "runtime_services_code";
    case 6: return "runtime_services_data";
    case 7: return "conventional_memory";
    case 8: return "unusable_memory";
    case 9: return "acpi_reclaim";
    case 10: return "acpi_nvs";
    case 11: return "mmio";
    case 12: return "mmio_port_space";
    case 13: return "pal_code";
    case 14: return "persistent_memory";
    default: return "unknown";
    }
}

static void emit_system_info(EFI_SYSTEM_TABLE *st)
{
    char line[256];
    char *p = line;
    char *end = line + sizeof(line) - 1;
    p = efi_append(p, end, "SYS:FW_VENDOR=");
    if (st->FirmwareVendor) {
        for (size_t i = 0; i < 40 && st->FirmwareVendor[i]; ++i) {
            unsigned short c = st->FirmwareVendor[i];
            if (p < end) *p++ = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
        }
    }
    p = efi_append(p, end, ";FW_REV=0x");
    p = efi_append_hex(p, end, st->FirmwareRevision, 8);
    p = efi_append(p, end, ";ST_REV=0x");
    p = efi_append_hex(p, end, st->Hdr.Revision, 8);
    p = efi_append(p, end, ";TABLES=");
    p = efi_append_u64(p, end, (uint64_t)st->NumberOfTableEntries);
    *p = 0;
    efi_emit(line);
}

static void emit_memory_map(EFI_SYSTEM_TABLE *st)
{
    if (!st->BootServices) return;
    EFI_GET_MEMORY_MAP get_map = (EFI_GET_MEMORY_MAP)st->BootServices->f[EFI_BS_GET_MEMORY_MAP];
    if (!get_map) return;
    UINTN mapSize = sizeof(g_map_buffer);
    UINTN mapKey = 0;
    UINTN descSize = 0;
    uint32_t descVer = 0;
    EFI_STATUS status = get_map(&mapSize, (EFI_MEMORY_DESCRIPTOR *)g_map_buffer, &mapKey, &descSize, &descVer);
    if (status == EFI_BUFFER_TOO_SMALL || mapSize > sizeof(g_map_buffer)) {
        char line[128];
        char *p = line;
        char *end = line + sizeof(line) - 1;
        p = efi_append(p, end, "WARN:MEMORY_MAP_TOO_LARGE:");
        p = efi_append_u64(p, end, (uint64_t)mapSize);
        *p = 0;
        efi_emit(line);
        return;
    }
    if (status != EFI_SUCCESS || descSize < 40 || descSize > 256) {
        efi_emit("WARN:MEMORY_MAP_UNAVAILABLE");
        return;
    }
    UINTN count = mapSize / descSize;
    if (count > 1024) count = 1024;
    uint64_t totalPages = 0;
    for (UINTN i = 0; i < count; ++i) {
        const EFI_MEMORY_DESCRIPTOR *d = (const EFI_MEMORY_DESCRIPTOR *)(g_map_buffer + i * descSize);
        if (d->Type == 7) totalPages += d->NumberOfPages;
        char line[192];
        char *p = line;
        char *end = line + sizeof(line) - 1;
        p = efi_append(p, end, "MEM:");
        p = efi_append_u64(p, end, (uint64_t)i);
        p = efi_append(p, end, ":");
        p = efi_append_u64(p, end, d->Type);
        p = efi_append(p, end, ":");
        p = efi_append(p, end, mem_type_name(d->Type));
        p = efi_append(p, end, ":");
        p = efi_append_hex(p, end, d->PhysicalStart, 1);
        p = efi_append(p, end, ":");
        p = efi_append_u64(p, end, d->NumberOfPages);
        p = efi_append(p, end, ":");
        p = efi_append_hex(p, end, d->Attribute, 1);
        *p = 0;
        efi_emit(line);
    }
    char line[160];
    char *p = line;
    char *end = line + sizeof(line) - 1;
    p = efi_append(p, end, "MEM:SUMMARY:");
    p = efi_append_u64(p, end, (uint64_t)count);
    p = efi_append(p, end, ":");
    p = efi_append_u64(p, end, (uint64_t)descSize);
    p = efi_append(p, end, ":");
    p = efi_append_u64(p, end, (uint64_t)descVer);
    p = efi_append(p, end, ":");
    p = efi_append_u64(p, end, totalPages);
    *p = 0;
    efi_emit(line);
}

static EFI_CONFIGURATION_TABLE *find_config_table(EFI_SYSTEM_TABLE *st, const EFI_GUID *guid)
{
    if (!st->ConfigurationTable) return NULL;
    for (UINTN i = 0; i < st->NumberOfTableEntries && i < 4096; ++i) {
        if (efi_guid_eq(&st->ConfigurationTable[i].VendorGuid, guid))
            return &st->ConfigurationTable[i];
    }
    return NULL;
}

static void emit_acpi_table_line(int index, int root, const unsigned char *table, uint64_t phys)
{
    if (!table) return;
    if (!efi_is_printable(table, 4)) return;
    uint32_t len = *(const uint32_t *)(table + 4);
    uint8_t rev = table[8];
    if (len < 36 || len > 2 * 1024 * 1024) return;
    unsigned char sum = 0;
    for (uint32_t i = 0; i < len; ++i) sum = (unsigned char)(sum + table[i]);
    char line[220];
    char *p = line;
    char *end = line + sizeof(line) - 1;
    p = efi_append(p, end, root ? "ACPI:ROOT:" : "ACPI:TABLE:");
    if (!root) { p = efi_append_u64(p, end, (uint64_t)index); p = efi_append(p, end, ":"); }
    for (int i = 0; i < 4 && p < end; ++i) *p++ = (char)table[i];
    p = efi_append(p, end, ":");
    p = efi_append_hex(p, end, phys, 1);
    p = efi_append(p, end, ":");
    p = efi_append_u64(p, end, (uint64_t)len);
    p = efi_append(p, end, ":");
    p = efi_append_u64(p, end, (uint64_t)rev);
    p = efi_append(p, end, ":");
    p = efi_append(p, end, sum == 0 ? "1" : "0");
    p = efi_append(p, end, ":");
    p = efi_append_hex_bytes(p, end, table + 10, 6);
    p = efi_append(p, end, ":");
    p = efi_append_hex_bytes(p, end, table + 16, 8);
    p = efi_append(p, end, ":");
    p = efi_append_hex(p, end, *(const uint32_t *)(table + 24), 1);
    *p = 0;
    efi_emit(line);
}

static void emit_acpi(EFI_SYSTEM_TABLE *st)
{
    EFI_CONFIGURATION_TABLE *ct = find_config_table(st, &g_acpi20);
    int version2 = 1;
    if (!ct) { ct = find_config_table(st, &g_acpi10); version2 = 0; }
    if (!ct || !ct->VendorTable) { efi_emit("WARN:ACPI_RSDP_NOT_FOUND"); return; }
    const unsigned char *rsdp = (const unsigned char *)ct->VendorTable;
    if (!efi_is_printable(rsdp, 4) || memcmp(rsdp, "RSD ", 4) != 0) { efi_emit("WARN:ACPI_RSDP_BAD_SIGNATURE"); return; }
    unsigned char rsdp_sum = 0;
    int rsdp_len = (rsdp[15] >= 2 && version2) ? 36 : 20;
    for (int i = 0; i < rsdp_len; ++i) rsdp_sum = (unsigned char)(rsdp_sum + rsdp[i]);
    const unsigned char *root = NULL;
    uint64_t root_phys = 0;
    if (version2 && rsdp[15] >= 2) {
        root_phys = *(const uint64_t *)(rsdp + 24);
        root = (const unsigned char *)(uintptr_t)root_phys;
    } else {
        root_phys = (uint64_t)(*(const uint32_t *)(rsdp + 16));
        root = (const unsigned char *)(uintptr_t)root_phys;
    }
    if (!root) return;
    if (!efi_is_printable(root, 4)) { efi_emit("WARN:ACPI_ROOT_TABLE_BAD"); return; }
    emit_acpi_table_line(-1, 1, root, root_phys);
    uint32_t root_len = *(const uint32_t *)(root + 4);
    if (root_len < 36 || root_len > 1024 * 1024) { efi_emit("WARN:ACPI_ROOT_LENGTH_INVALID"); return; }
    int is_xsdt = memcmp(root, "XSDT", 4) == 0;
    uint32_t count = (root_len - 36) / (is_xsdt ? 8u : 4u);
    if (count > 64) count = 64;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t phys = is_xsdt ? *(const uint64_t *)(root + 36 + i * 8) : (uint64_t)(*(const uint32_t *)(root + 36 + i * 4));
        const unsigned char *t = (const unsigned char *)(uintptr_t)phys;
        if (t) emit_acpi_table_line((int)i, 0, t, phys);
    }
    (void)rsdp_sum;
}

static void emit_smbios(EFI_SYSTEM_TABLE *st)
{
    EFI_CONFIGURATION_TABLE *ct3 = find_config_table(st, &g_smbios3);
    EFI_CONFIGURATION_TABLE *ct = find_config_table(st, &g_smbios);
    const unsigned char *entry = NULL;
    int is3 = 0;
    if (ct3 && ct3->VendorTable) { entry = (const unsigned char *)ct3->VendorTable; is3 = 1; }
    else if (ct && ct->VendorTable) entry = (const unsigned char *)ct->VendorTable;
    if (!entry) { efi_emit("WARN:SMBIOS_ENTRY_NOT_FOUND"); return; }
    int major = 0, minor = 0;
    uint32_t tableLimit = 0;
    uint64_t tableAddr = 0;
    if (is3 && efi_is_printable(entry, 5) && memcmp(entry, "_SM3_", 5) == 0) {
        major = entry[7]; minor = entry[8];
        tableLimit = *(const uint32_t *)(entry + 12);
        tableAddr = *(const uint64_t *)(entry + 16);
    } else if (!is3 && memcmp(entry, "_SM_", 4) == 0) {
        major = entry[6]; minor = entry[7];
        tableLimit = *(const uint16_t *)(entry + 22);
        tableAddr = (uint64_t)(*(const uint32_t *)(entry + 24));
        is3 = 0;
    } else {
        is3 = 0; entry = (ct && ct->VendorTable) ? (const unsigned char *)ct->VendorTable : NULL;
        if (entry && memcmp(entry, "_SM_", 4) == 0) {
            major = entry[6]; minor = entry[7];
            tableLimit = *(const uint16_t *)(entry + 22);
            tableAddr = (uint64_t)(*(const uint32_t *)(entry + 24));
        } else {
            efi_emit("WARN:SMBIOS_ENTRY_BAD_SIGNATURE");
            return;
        }
    }
    if (tableLimit == 0 || tableLimit > 512 * 1024) tableLimit = 64 * 1024;
    uint32_t maxSize = tableLimit;
    {
        char line[128];
        char *p = line;
        char *end = line + sizeof(line) - 1;
        p = efi_append(p, end, "SMBIOS:ENTRY:");
        p = efi_append_u64(p, end, (uint64_t)major);
        p = efi_append(p, end, ".");
        p = efi_append_u64(p, end, (uint64_t)minor);
        p = efi_append(p, end, ":");
        p = efi_append_hex(p, end, tableAddr, 1);
        p = efi_append(p, end, ":");
        p = efi_append_u64(p, end, (uint64_t)maxSize);
        *p = 0;
        efi_emit(line);
    }
    if (!tableAddr) return;
    const unsigned char *p = (const unsigned char *)(uintptr_t)tableAddr;
    uint32_t offset = 0;
    int index = 0;
    while (offset + 4 < maxSize && index < 96) {
        uint8_t type = p[offset];
        uint8_t len = p[offset + 1];
        if (type == 127) break;
        if (len < 4 || offset + len + 2 > maxSize) break;
        uint16_t handle = *(const uint16_t *)(p + offset + 2);
        uint32_t consumed = offset + len;
        char strings[16][80];
        int strCount = 0;
        while (consumed < maxSize && p[consumed] != 0) {
            uint32_t start = consumed;
            while (consumed < maxSize && p[consumed] != 0) ++consumed;
            uint32_t slen = consumed - start;
            if (strCount < 16 && slen > 0) {
                size_t out = 0;
                for (uint32_t si = 0; si < slen && out < 78; ++si) {
                    unsigned char c = p[start + si];
                    if (c < 0x20 || c > 0x7e) c = '?';
                    if (c == '|') c = '/';
                    strings[strCount][out++] = (char)c;
                }
                strings[strCount][out] = 0;
                ++strCount;
            }
            if (consumed < maxSize) ++consumed;
        }
        if (consumed >= maxSize) break;
        consumed += (strCount == 0) ? 2u : 1u;
        if (consumed > maxSize) break;
        char line[900];
        char *q = line;
        char *end = line + sizeof(line) - 1;
        q = efi_append(q, end, "SMBIOS:STRUCT:");
        q = efi_append_u64(q, end, (uint64_t)index);
        q = efi_append(q, end, ":");
        q = efi_append_u64(q, end, (uint64_t)type);
        q = efi_append(q, end, ":");
        q = efi_append_u64(q, end, (uint64_t)handle);
        q = efi_append(q, end, ":");
        q = efi_append_u64(q, end, (uint64_t)len);
        q = efi_append(q, end, ":");
        if (strCount == 0) {
            q = efi_append(q, end, "(none)");
        } else {
            for (int si = 0; si < strCount; ++si) {
                if (si > 0) q = efi_append(q, end, "|");
                q = efi_append(q, end, strings[si]);
            }
        }
        *q = 0;
        efi_emit(line);
        offset = consumed;
        ++index;
            }
}

static void emit_protocols(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE *st)
{
    if (!st->BootServices) return;
    EFI_HANDLE_PROTOCOL handleProtocol = (EFI_HANDLE_PROTOCOL)st->BootServices->f[EFI_BS_HANDLE_PROTOCOL];
    EFI_LOCATE_PROTOCOL locateProtocol = (EFI_LOCATE_PROTOCOL)st->BootServices->f[EFI_BS_LOCATE_PROTOCOL];
    void *iface = NULL;
    if (handleProtocol && imageHandle && handleProtocol(imageHandle, (EFI_GUID *)&g_loadedImage, &iface) == EFI_SUCCESS && iface)
        efi_emit("PROTOCOL:LOADED_IMAGE");
    iface = NULL;
    if (handleProtocol && imageHandle && handleProtocol(imageHandle, (EFI_GUID *)&g_devicePath, &iface) == EFI_SUCCESS && iface)
        efi_emit("PROTOCOL:DEVICE_PATH");
    iface = NULL;
    if (locateProtocol && locateProtocol((EFI_GUID *)&g_serialIo, NULL, &iface) == EFI_SUCCESS && iface)
        efi_emit("PROTOCOL:SERIAL_IO");
    if (st->ConOut) efi_emit("PROTOCOL:SIMPLE_TEXT_OUTPUT");
}

EFI_STATUS efi_main(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE *systemTable)
{
    g_st = systemTable;
    efi_emit("APP:START:" LAB_VARIANT_STRING);
    efi_emit("APP:ID=lab-observer-" LAB_VARIANT_STRING);
    efi_emit("OBS:VIRTUAL_HARDWARE_ONLY");
    LAB_PHASE("entry");
    emit_system_info(systemTable);
    emit_protocols(imageHandle, systemTable);
    LAB_PHASE("protocols");
    emit_memory_map(systemTable);
    LAB_PHASE("memory_map");
    emit_acpi(systemTable);
    LAB_PHASE("acpi");
    emit_smbios(systemTable);
    LAB_PHASE("smbios");
    efi_emit("EVENT:LAB_PROBE:observer:");
    efi_emit("DONE:0");
    LAB_PHASE("done");
    for (;;)
        __asm__ volatile("hlt");
    return EFI_SUCCESS;
}
