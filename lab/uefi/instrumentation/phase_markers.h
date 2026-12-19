/* Source-level laboratory instrumentation overlay, kept separate from the reference application.
 * Build with -DLAB_INSTRUMENTED=1 to enable these harmless diagnostic phase markers. */
#pragma once
#ifdef LAB_INSTRUMENTED
#define LAB_PHASE(name) efi_phase_marker(name)
#else
#define LAB_PHASE(name) ((void)0)
#endif
#define LAB_INSTRUMENTED_BANNER "instrumented"
