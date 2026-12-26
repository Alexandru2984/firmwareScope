# Real Image Validation

FirmwareScope 1.6.0, taken from the extracted package, was run on 18 published firmware images. The
results were compared with independent tools. No image is stored in this repository, because the
vendors own them; the table at the end lists the sources and hashes.

## Method

- **UEFI structure:** `firmwareScope inspect --json` against the report of UEFIExtract 0.40.0, compared by
  `tools/crosscheck_uefitool.py`. It compares the number of volumes, files and sections, every file GUID
  with the number of times it occurs, and the number of sections of each type.
- **Microcode:** `firmwareScope compare --summary --json` against the Intel microcode entries that
  UEFIExtract lists. Entries with a wrong checksum are left out, and the newest revision is compared for
  each processor signature and platform mask.
- **Volumes, second opinion:** binwalk 2.4.3 on Protectli Vault KBL, StarFighter MkII and V54x v0.9.1.
  FirmwareScope found every UEFI volume that binwalk reported.

## Results

Where two numbers are given, the first is FirmwareScope and the second is UEFIExtract. The microcode
column counts the processors compared; all of them agree.

| Image | Volumes | Files | Sections | Microcode | File GUIDs |
| --- | ---: | ---: | ---: | ---: | --- |
| Acer Veriton GN100 SoC FW 0x2009e0f | 1 | 16 | 55 | – | identical |
| Adlink COM-HPC-mPTL 0.12.10 | 28 | 781 | 2700 | 2 | identical |
| ASUS PRIME B760M-A D4 1805 | 13 | 674 | 1680 | 3 | identical |
| ASUS PRIME Z790-P 1805 | 13 | 690 | 1732 | 3 | identical |
| Dasharo Protectli Vault KBL v1.0.14 | 2 | 22 | 77 | 4 | identical |
| Dell Alienware 15 DA15265 1.10.0 | 10 | 857 | 2677 | – | identical |
| Dell Latitude 5530, Precision 3570 1.41.0 | – | – | – | – | no reference |
| Framework Laptop 16 AMD Ryzen AI 300 0.0.4.2 | 9 | 923 | 2787 | – | identical |
| HP ZBook Studio G10 Mobile Workstation PC V99 0x10d0100 | 10 | 1077 / 1076 | 3649 | 4 | one difference |
| HP Consumer NB Next Gen AI PC 252182528 | 1 | 19 | 67 | – | identical |
| Lenovo ThinkPad T14s 2-in-1 Gen 2 / T14s Gen 7 0.1.10 | 45 | 862 | 2916 | 2 | identical |
| Lenovo N7506 16 | 25 | 716 | 2453 | 1 | identical |
| MSI MS_C931 SoC FW 11100 | 1 | 16 | 55 | – | identical |
| NovaCustom NS50_70MU 1.6.0 | 8 | 304 | 1078 | 2 | identical |
| Dasharo NovaCustom V54x MTL v0.9.0 | 12 | 438 | 1575 | 1 | identical |
| Dasharo NovaCustom V54x MTL v0.9.1 | 12 | 444 | 1602 | 1 | identical |
| Star Labs StarFighter MkII coreboot 26.10 | 5 | 128 | 441 | 3 | identical |
| Star Labs StarBook Horizon coreboot 26.11 | 5 | 125 | 440 | 1 | identical |

16 of the 17 images that have a reference report match exactly.

- **HP ZBook Studio G10:** FirmwareScope lists one more file, `AAF32C78-947B-439A-A180-2E144EC37792` at
  `0xd80388`. Its header checksum and integrity byte are wrong, and FirmwareScope marks it as invalid.
- **Dell Latitude 5530, Precision 3570:** UEFIExtract cannot parse this file. FirmwareScope recognizes the
  capsule header and reports that it found no firmware volume in the payload.

## Limits

- The comparison covers structure, not the meaning of the content or the security findings.
- UEFIExtract is a reference, not a specification. A mistake made by both tools would not show up here.
- Eighteen images are a sample. They do not prove that every image from these vendors is parsed correctly.

## Sources

The hash is the SHA-256 of the firmware file, after it was taken out of the downloaded archive.

| Image | Source | SHA-256 |
| --- | --- | --- |
| Acer Veriton GN100 SoC FW 0x2009e0f | [LVFS](https://fwupd.org/downloads/cdcbebff17a786cd91099a607312a866f2fece31aaca36f6efab353d763c593d-GN100_socfw_2.158.15.cab) | `5da8472ff37fc0ce1223534c71b4402c7d2fdf6572b15ae767e042f557612e2a` |
| Adlink COM-HPC-mPTL 0.12.10 | [LVFS](https://fwupd.org/downloads/08e2a2676a3cd24e1b539ee4eef3c957d11833ae945e0562f73c1ff39183de68-COM-HPC-mPTL_01210-Firmware.cab) | `da59fa8e42fcb4d88f9752929664f25305cc7821026f175d168a51281830023a` |
| ASUS PRIME B760M-A D4 1805 | Vendor download | `f6349f220a0deb9a8264ac624b9beaa4f7cc6328d00627da60365013a1247c8b` |
| ASUS PRIME Z790-P 1805 | Vendor download | `b655c5e7c23f22948f2fbdfcbfe77cfe1fe4fcfce29a642ec8d40fa0e1c961fa` |
| Dasharo Protectli Vault KBL v1.0.14 | Project release | `144a1d2883e6cfcf88d29daa4e1db9a65b0c026fd15ce7237a947b72866b080a` |
| Dell Alienware 15 DA15265 1.10.0 | [LVFS](https://fwupd.org/downloads/f4f1e35db5f8632bb584eaf2a71c544ee3a260c41b2fdda9c8991e32af2328f7-Alienware_15_DA15265_1.10.0.cab) | `763d4d559af8732d4200649851aa86ed0311ecb3478008543c6e5e93ba19ed50` |
| Dell Latitude 5530, Precision 3570 1.41.0 | [LVFS](https://fwupd.org/downloads/f34561c43c3d6749edad098b55284899d1278ef516450c346ba65bae4d8a1922-SouthPeakMlk15Adl_16.1_DVT_L0QS_firmware.lvfs.cab) | `48b350f58bd863489b9a3cbd931f2523e92c934252ccb3e9b2e95f814bba191d` |
| Framework Laptop 16 AMD Ryzen AI 300 0.0.4.2 | [LVFS](https://fwupd.org/downloads/94ef6cfafae29494f518828778e501935773704bc62d33ee3f09335880922f64-Framework_Laptop_16_Amd_RyzenAI300_4.02.cab) | `8915103161833f53ff58b5f51910ac35305c15e3cd0043f27f9e46049474dd82` |
| HP ZBook Studio G10 Mobile Workstation PC V99 0x10d0100 | [LVFS](https://fwupd.org/downloads/fbe277a594c74a543b4b1fd20f3a372e8af70bdb97f1c479c31b8467ee99cc65-V99_01130100.cab) | `014bb7c9ef6a6b6e8a656d432b58bec39f5067a22dec39656b34219180062701` |
| HP Consumer NB Next Gen AI PC 252182528 | [LVFS](https://fwupd.org/downloads/ce3eafe1a5df4e57bc6f3ef1d312082d1705169321bd8c4a90f371beed0264a8-08E6AF08.cab) | `4839a7856e1c9c4402eaa7be29282fd689a55299d7f16137401573585d13c970` |
| Lenovo ThinkPad T14s 2-in-1 Gen 2 / T14s Gen 7 0.1.10 | [LVFS](https://fwupd.org/downloads/a997b2e62ae7404545a492ba78ea31f8e0d2f8408718547b9b0bc2588110dd87-N4USG10W.cab) | `da480e614dc7a152cea477052e8762da1a4e965c7a9e7ee3c5399985c41e4119` |
| Lenovo N7506 16 | [LVFS](https://fwupd.org/downloads/41341790cb8d812737558c6da77cbf28e994098f0c456d55f16c7571e7ebd820-N7506_WACN16WW_Capsule.cab) | `202ac60fc43a3c444893fe42870228845ab1c086cf565cedd92d9ae82cb63d4b` |
| MSI MS_C931 SoC FW 11100 | [LVFS](https://fwupd.org/downloads/2a2b2885cd31bbb1ee5bc097f0093cb7efb25de82e8cf6efc4152c282847776d-MSI-EdgeXpert_C931-EC9311N1MSI401B0.cab) | `f19fe8f7ce5b1d82ce8938ef1385eff7f449e1cb70a420a717caaab96d0f3e62` |
| NovaCustom NS50_70MU 1.6.0 | [LVFS](https://fwupd.org/downloads/baec3d022df01193a3c1d5aa268e1e4c4847e0c0c25b6d561b1301e787cfc7a7-novacustom_ns5x_tgl_v1.6.0.cab) | `cafeab01019877d5942243b3f036420ad12209a24dfd2141d074cd7a7d292031` |
| Dasharo NovaCustom V54x MTL v0.9.0 | Project release | `d31e3047ff945bce39b41e2e3f2b606f79a0447fbd533089ff8e31a909e03b41` |
| Dasharo NovaCustom V54x MTL v0.9.1 | Project release | `430c0f7a099ef068a20de80e22b58d94e2614b782990dc5a91e1d8affc25cbf1` |
| Star Labs StarFighter MkII coreboot 26.10 | [LVFS](https://fwupd.org/downloads/755a5c0b99a2c2a1b5b97b9c41eeeaa06ba989db78a301ba441b65d33e004cf2-F2-26.10.cab) | `0b76bbe0dac765d13654b88ac4049f9246ef3fa8608f4619758d4bac0d8d9922` |
| Star Labs StarBook Horizon coreboot 26.11 | [LVFS](https://fwupd.org/downloads/ccc630f6fdcce3cccd5035b92eb14e7fb17c36679b93159842277b4ef0b717a6-adl_horizon.cab) | `bf9599ebbf19bb68ec3e4cd2d49235934efe2dca3542bbd240a4ff61b2cffdd6` |
