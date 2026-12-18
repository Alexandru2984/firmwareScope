# Third-party notices

## EDK2 UEFI/Tiano decompressor adaptation

`src/firmware/UefiDecompress.cpp` is a bounded C++ adaptation of:

- `MdePkg/Library/BaseUefiDecompressLib/BaseUefiDecompressLib.c`
- `MdePkg/Library/BaseUefiDecompressLib/BaseUefiDecompressLibInternals.h`

Upstream repository: <https://github.com/tianocore/edk2>  
Upstream commit: `6f73fbea977818342dd3992aa443f867957ad1c4`  
License: BSD-2-Clause-Patent (full text in `LICENSE.txt`).

The upstream copyright and SPDX notice are retained in the adapted source file. FirmwareScope
modifications add checked table construction/traversal, bounded input/output/ratio/time checks,
cancellation checks and structured errors; no upstream executable code is invoked and no EDK2 build
system or binaries are vendored.

Test vectors for UEFI standard and Tiano streams were produced during development with the
corresponding EDK2 BaseTools `EfiCompress.c` (`b4e2cf092a2179ff693e24b12281ee99d230e031`) and
`TianoCompress.c` reference compressors, then embedded as deterministic synthetic fixture data.
