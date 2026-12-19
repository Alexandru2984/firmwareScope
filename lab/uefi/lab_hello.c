/* Owner-authored hello UEFI laboratory application. Output only; never touches hardware. */
#include "efi_min.h"

EFI_STATUS efi_main(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE *systemTable)
{
    (void)imageHandle;
    g_st = systemTable;
    efi_emit("APP:START:hello");
    efi_emit("EVENT:LAB_PROBE:hello");
    efi_emit("DONE:0");
    for (;;)
        __asm__ volatile("hlt");
    return EFI_SUCCESS;
}
