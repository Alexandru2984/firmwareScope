/* Minimal documented UEFI x86_64 definitions for owner-authored FirmwareScope laboratory apps.
 * This is original code based on publicly documented UEFI 2.x table layouts. It performs only
 * read-only observations and console output inside an isolated virtual machine. */
#pragma once
#include <stdint.h>
#include <stddef.h>

typedef uint64_t EFI_STATUS;
typedef uint64_t EFI_PHYSICAL_ADDRESS;
typedef uint64_t EFI_VIRTUAL_ADDRESS;
typedef uint64_t UINTN;
typedef uint16_t CHAR16;
typedef void *EFI_HANDLE;
typedef struct { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; } EFI_GUID;

#define EFI_SUCCESS 0
#define EFI_BUFFER_TOO_SMALL (0x8000000000000000ULL | 5)

typedef struct {
  uint64_t Signature;
  uint32_t Revision;
  uint32_t HeaderSize;
  uint32_t CRC32;
  uint32_t Reserved;
} EFI_TABLE_HEADER;

typedef struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;
struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
  EFI_STATUS (*Reset)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *, uint8_t);
  EFI_STATUS (*OutputString)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *, CHAR16 *);
  void *TestString;
  void *QueryMode;
  void *SetMode;
  void *SetAttribute;
  void *ClearScreen;
  void *SetCursorPosition;
  void *EnableCursor;
  void *Mode;
};

typedef struct {
  uint32_t Type;
  uint32_t Pad;
  EFI_PHYSICAL_ADDRESS PhysicalStart;
  EFI_VIRTUAL_ADDRESS VirtualStart;
  uint64_t NumberOfPages;
  uint64_t Attribute;
} EFI_MEMORY_DESCRIPTOR;

typedef EFI_STATUS (*EFI_GET_MEMORY_MAP)(UINTN *, EFI_MEMORY_DESCRIPTOR *, UINTN *, UINTN *, uint32_t *);
typedef EFI_STATUS (*EFI_HANDLE_PROTOCOL)(EFI_HANDLE, EFI_GUID *, void **);
typedef EFI_STATUS (*EFI_LOCATE_PROTOCOL)(EFI_GUID *, void *, void **);

/* BootServices method slots follow the documented UEFI Boot Services Table order after Hdr. */
typedef struct {
  EFI_TABLE_HEADER Hdr;
  void *f[43];
} EFI_BOOT_SERVICES;

#define EFI_BS_GET_MEMORY_MAP 4
#define EFI_BS_HANDLE_PROTOCOL 16
#define EFI_BS_LOCATE_PROTOCOL 37

typedef struct {
  EFI_GUID VendorGuid;
  void *VendorTable;
} EFI_CONFIGURATION_TABLE;

typedef struct {
  EFI_TABLE_HEADER Hdr;
  CHAR16 *FirmwareVendor;
  uint32_t FirmwareRevision;
  EFI_HANDLE ConsoleInHandle;
  void *ConIn;
  EFI_HANDLE ConsoleOutHandle;
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;
  EFI_HANDLE StandardErrorHandle;
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *StdErr;
  void *RuntimeServices;
  EFI_BOOT_SERVICES *BootServices;
  UINTN NumberOfTableEntries;
  EFI_CONFIGURATION_TABLE *ConfigurationTable;
} EFI_SYSTEM_TABLE;

static CHAR16 g_efi_wbuf[1024];
static EFI_SYSTEM_TABLE *g_st;

void *memcpy(void *dst, const void *src, size_t n) { unsigned char *d = (unsigned char *)dst; const unsigned char *s = (const unsigned char *)src; while (n--) *d++ = *s++; return dst; }
void *memset(void *dst, int c, size_t n) { unsigned char *d = (unsigned char *)dst; while (n--) *d++ = (unsigned char)c; return dst; }
void *memmove(void *dst, const void *src, size_t n) { unsigned char *d = (unsigned char *)dst; const unsigned char *s = (const unsigned char *)src; if (d < s) { while (n--) *d++ = *s++; } else { d += n; s += n; while (n--) *--d = *--s; } return dst; }
int memcmp(const void *a, const void *b, size_t n) { const unsigned char *x = (const unsigned char *)a; const unsigned char *y = (const unsigned char *)b; while (n--) { if (*x != *y) return (int)*x - (int)*y; ++x; ++y; } return 0; }

static inline size_t efi_strlen(const char *s) { size_t n = 0; if (!s) return 0; while (s[n]) ++n; return n; }
static inline void efi_put_ascii(const char *s) {
  if (!g_st || !g_st->ConOut || !g_st->ConOut->OutputString || !s) return;
  size_t n = efi_strlen(s);
  if (n > 1022) n = 1022;
  for (size_t i = 0; i < n; ++i) g_efi_wbuf[i] = (CHAR16)(unsigned char)s[i];
  g_efi_wbuf[n] = 0;
  g_st->ConOut->OutputString(g_st->ConOut, g_efi_wbuf);
}
/* Emits one FSLAB line with CRLF. Body must be printable ASCII and not contain CR/LF. */
static inline void efi_emit(const char *body) {
  efi_put_ascii("FSLAB:");
  efi_put_ascii(body ? body : "");
  efi_put_ascii("\r\n");
}
static inline char *efi_append(char *p, char *end, const char *s) { while (*s && p < end) *p++ = *s++; return p; }
static inline char *efi_append_hex(char *p, char *end, uint64_t value, int minDigits) {
  static const char hex[] = "0123456789abcdef";
  char tmp[17]; int n = 0;
  if (value == 0) tmp[n++] = '0';
  while (value && n < 16) { tmp[n++] = hex[value & 15]; value >>= 4; }
  while (n < minDigits && n < 16) tmp[n++] = '0';
  while (n > 0 && p < end) *p++ = tmp[--n];
  return p;
}
static inline char *efi_append_u64(char *p, char *end, uint64_t value) {
  char tmp[24]; int n = 0;
  if (value == 0) tmp[n++] = '0';
  while (value && n < 23) { tmp[n++] = (char)('0' + (value % 10)); value /= 10; }
  while (n > 0 && p < end) *p++ = tmp[--n];
  return p;
}
static inline char *efi_append_hex_bytes(char *p, char *end, const unsigned char *bytes, int count) {
  static const char hex[] = "0123456789abcdef";
  for (int i = 0; i < count && p + 2 <= end; ++i) { *p++ = hex[(bytes[i] >> 4) & 15]; *p++ = hex[bytes[i] & 15]; }
  return p;
}
static inline int efi_guid_eq(const EFI_GUID *a, const EFI_GUID *b) { return memcmp(a, b, sizeof(EFI_GUID)) == 0; }
static inline int efi_is_printable(const unsigned char *p, int n) { for (int i = 0; i < n; ++i) if (p[i] < 0x20 || p[i] > 0x7e) return 0; return 1; }
