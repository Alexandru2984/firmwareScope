# Native Offscreen Screenshot Campaign Manifest (1.0.0-rc.2)

- **Generated:** `2026-12-20T13:51:33.659718+00:00`
- **Tool:** `tools/NativeScreenshotTool.cpp` (`firmware_screenshots`, Release build); capture driver `tools/run_native_screenshot_campaign.py`
- **Capture method:** actual QML application rendered offscreen via QQuickWindow::grabWindow() software renderer
- **Data provenance:** FirmwareScope synthetic demo workspace, repository-committed synthetic embedded/ACPI/PE fixtures and a deterministic fake Ghidra export; no vendor firmware, real hardware data, credentials or private paths are shown in the image content
- **Images:** **69** PNG captures across logical viewports 1280x720, 1366x768, 1920x1080, 2560x1440 and requested Qt scale factors 1.0, 1.25, 1.5, 2.0; views: acpi, compare, embedded, explorer, ghidra, hex, investigation, knowledge, laboratory, overview, reports, research, security, settings
- **Result:** `ok=true`; 0 failed captures; 0 QML warnings; synthetic fake-Ghidra batch completed in every run (`ghidraSyntheticRunCompleted=true`).
- **Location:** local gitignored artifacts under `.artifacts/rc2/screenshots/` with `manifest.json` and four per-run `capture-*.json` files; **not committed or uploaded**. Total PNG bytes: 17,419,220.
- **Note:** Offscreen software rendering is not physical desktop, screen-reader or multi-monitor acceptance. Screenshots are stored locally under .artifacts/ (gitignored) and not committed or uploaded.

## Campaign runs

| Run | Requested scale | Logical viewport(s) | Views requested | Captures | Synthetic Ghidra batch |
| ---: | ---: | --- | --- | ---: | --- |
| 1 | 1.0 | 1920x1080,1280x720,1366x768,2560x1440 | all | 56 | completed |
| 2 | 1.25 | 1366x768 | overview,explorer,compare,ghidra,embedded | 5 | completed |
| 3 | 1.5 | 1920x1080 | overview,explorer,ghidra,settings | 4 | completed |
| 4 | 2.0 | 1280x720 | overview,explorer,reports,acpi | 4 | completed |

## Coverage by view (all runs)

| View | Captures |
| --- | ---: |
| `acpi` | 5 |
| `compare` | 5 |
| `embedded` | 5 |
| `explorer` | 7 |
| `ghidra` | 6 |
| `hex` | 4 |
| `investigation` | 4 |
| `knowledge` | 4 |
| `laboratory` | 4 |
| `overview` | 7 |
| `reports` | 5 |
| `research` | 4 |
| `security` | 4 |
| `settings` | 5 |

## Captured images (provenance: synthetic demo/fixtures)

| File | View | Logical viewport | Pixel size | Requested scale / DPR | PNG bytes | SHA-256 |
| --- | --- | --- | --- | --- | ---: | --- |
| `acpi-1280x720-s1p00.png` | `acpi` | 1280×720 | 1280×720 | 1 / 1 | 168,734 | `c8e28315d1b196aec3634642a76189e1e26698ca8fd0626ba04b86c1007c6cb8` |
| `acpi-1280x720-s2p00.png` | `acpi` | 1280×720 | 2560×1440 | 2 / 2 | 439,156 | `0fee74020705cfa318fc7388c26452fcea9775640d1d39201747efb776445ead` |
| `acpi-1366x768-s1p00.png` | `acpi` | 1366×768 | 1366×768 | 1 / 1 | 173,798 | `738c51bf3e9b9c2a929d4a4032c172c61dd84f60483d6d5a19921ffdd886215e` |
| `acpi-1920x1080-s1p00.png` | `acpi` | 1920×1080 | 1920×1080 | 1 / 1 | 198,978 | `8db91737460f62edf2446d6f7bb2fe4ecf1e036d78311386357e96390d5c688f` |
| `acpi-2560x1440-s1p00.png` | `acpi` | 2560×1440 | 2560×1440 | 1 / 1 | 210,105 | `cced8d7086c93d4872ad25fd58c5363598f6bf886644860b871c2f4da78a4299` |
| `compare-1280x720-s1p00.png` | `compare` | 1280×720 | 1280×720 | 1 / 1 | 170,791 | `56c2552b6a204d1a62811d9e78ec860b0dc70cbeb3d7277153e6ebce60c4fedc` |
| `compare-1366x768-s1p00.png` | `compare` | 1366×768 | 1366×768 | 1 / 1 | 180,348 | `a3ccac2770ae9529d88908d6180e104b9d167f11fdd4b7dc3785292895e2725a` |
| `compare-1366x768-s1p25.png` | `compare` | 1366×768 | 1708×960 | 1.25 / 1.25 | 265,158 | `a3cf0614de21b7050ed004b37da379e34f6fec08aeb26589c6afdf2b0c8e231f` |
| `compare-1920x1080-s1p00.png` | `compare` | 1920×1080 | 1920×1080 | 1 / 1 | 289,167 | `13d7abf16d3bdd10adf93d8b7affc159580f22d46470bb0e61dea2eb63a2017b` |
| `compare-2560x1440-s1p00.png` | `compare` | 2560×1440 | 2560×1440 | 1 / 1 | 380,139 | `d8a2eea918ca72ff42247985ba35871621d85c283b5cb2401f32b876229e1a7f` |
| `embedded-1280x720-s1p00.png` | `embedded` | 1280×720 | 1280×720 | 1 / 1 | 158,730 | `eb3abbf5fb56ed6dae585b036a3f869b91e76f49421d3114d52d77ea7d329c6a` |
| `embedded-1366x768-s1p00.png` | `embedded` | 1366×768 | 1366×768 | 1 / 1 | 169,365 | `f96e8455dd6943a4aa9a1be931a11fd988a876753a5f4198149447619edaf49b` |
| `embedded-1366x768-s1p25.png` | `embedded` | 1366×768 | 1708×960 | 1.25 / 1.25 | 247,745 | `e3d9452f892cac1e80f9e270eb0dcc7fa4349f06ad97929e2a97720615eb36c2` |
| `embedded-1920x1080-s1p00.png` | `embedded` | 1920×1080 | 1920×1080 | 1 / 1 | 226,184 | `4cbf1a619ffcf5c4fca0f56ca37d380f94810d2e6f983057e96831e601020f0a` |
| `embedded-2560x1440-s1p00.png` | `embedded` | 2560×1440 | 2560×1440 | 1 / 1 | 255,080 | `132550826549dfaf09e824962a54d7a5bfce0f6367ea057c0d29745887719f09` |
| `explorer-1280x720-s1p00.png` | `explorer` | 1280×720 | 1280×720 | 1 / 1 | 165,456 | `fac72a54dc10e8a59cd914f879ce0894e451c013dadad36f7fc30644f0867636` |
| `explorer-1280x720-s2p00.png` | `explorer` | 1280×720 | 2560×1440 | 2 / 2 | 422,991 | `8546bb40ecfa640ebcb7211697647c213d79b1397f6b3220fb44c6f5b7829d20` |
| `explorer-1366x768-s1p00.png` | `explorer` | 1366×768 | 1366×768 | 1 / 1 | 170,622 | `ec301191ad14c846b1e886c64188e1dadc2c442fbbee7c8fd28da5db968b2f1c` |
| `explorer-1366x768-s1p25.png` | `explorer` | 1366×768 | 1708×960 | 1.25 / 1.25 | 256,620 | `f5e29d6afdd5506652c23c9eb4696176d6c895b5da6b47613c733116ffc5f856` |
| `explorer-1920x1080-s1p00.png` | `explorer` | 1920×1080 | 1920×1080 | 1 / 1 | 204,745 | `0209fe0f0c932bffb6537eb0f7d29510689f26660562262adb0daf80f95488a9` |
| `explorer-1920x1080-s1p50.png` | `explorer` | 1920×1080 | 2880×1620 | 1.5 / 1.5 | 379,512 | `13c661a8de1d77cd9ee40c0b7b8498c343e10e3f3588b81ca09d5bd5b6b3eb5b` |
| `explorer-2560x1440-s1p00.png` | `explorer` | 2560×1440 | 2560×1440 | 1 / 1 | 225,106 | `dca88b605f970465463e388c0901ac27da075c3d45decc9558ab9f4d59ba3b19` |
| `ghidra-1280x720-s1p00.png` | `ghidra` | 1280×720 | 1280×720 | 1 / 1 | 176,563 | `577307108c5a92e8f9cd1ad2152bf2ca9013f73e29a432eb0ef9825a940a7211` |
| `ghidra-1366x768-s1p00.png` | `ghidra` | 1366×768 | 1366×768 | 1 / 1 | 199,784 | `22de47237b09a5d82f87e6d700b511241332086fc84a7f6ff8f887e61eb17781` |
| `ghidra-1366x768-s1p25.png` | `ghidra` | 1366×768 | 1708×960 | 1.25 / 1.25 | 295,745 | `94a9867f7620e9818b94938c177100197b6f21ae52d4ace4cff75222c94311d8` |
| `ghidra-1920x1080-s1p00.png` | `ghidra` | 1920×1080 | 1920×1080 | 1 / 1 | 260,029 | `39e922f130e12c817a96b47b947078a8a23bacb549020e6e574b1ac995bdad07` |
| `ghidra-1920x1080-s1p50.png` | `ghidra` | 1920×1080 | 2880×1620 | 1.5 / 1.5 | 476,226 | `a904b9ce71946fa91e290b35029c1e7c2b6a4331b29a0ed7d164a071b06e0d7e` |
| `ghidra-2560x1440-s1p00.png` | `ghidra` | 2560×1440 | 2560×1440 | 1 / 1 | 288,735 | `85bdbbd1342243c6479c989c86dccad32ee214c46fb0e377c712572dc51f88dc` |
| `hex-1280x720-s1p00.png` | `hex` | 1280×720 | 1280×720 | 1 / 1 | 193,029 | `558199792a67a707e5a1bee121fe22dc4532f82817cd843a78ff168328a6b6da` |
| `hex-1366x768-s1p00.png` | `hex` | 1366×768 | 1366×768 | 1 / 1 | 210,970 | `e142a85504405824d65ebd3b210fd474c7644077bebddf4637aa70cf85cce7b9` |
| `hex-1920x1080-s1p00.png` | `hex` | 1920×1080 | 1920×1080 | 1 / 1 | 266,313 | `3bebaad509577612dbcf44304bce6789a575b1367cc0046c185b38f64b88bab9` |
| `hex-2560x1440-s1p00.png` | `hex` | 2560×1440 | 2560×1440 | 1 / 1 | 324,732 | `98ff7ca2810676a210838c39f413b23531582468ebb4b4f0d835d9f6ac0441bb` |
| `investigation-1280x720-s1p00.png` | `investigation` | 1280×720 | 1280×720 | 1 / 1 | 139,123 | `2a8295e19e86adafcdfa7048cd3eef67cb0e936831471ca0ea3c9e472613a979` |
| `investigation-1366x768-s1p00.png` | `investigation` | 1366×768 | 1366×768 | 1 / 1 | 168,899 | `6a8bf1d772df8a496e0f7422ba297de3fb3c209cb729fb9e03564a351a06b432` |
| `investigation-1920x1080-s1p00.png` | `investigation` | 1920×1080 | 1920×1080 | 1 / 1 | 228,771 | `4571e9461e42e71ce2b2ce28ac5942ef06a6883d5f1badd4c38b5cf5867d089e` |
| `investigation-2560x1440-s1p00.png` | `investigation` | 2560×1440 | 2560×1440 | 1 / 1 | 252,838 | `3f8910fd098066a009e550aa0d78f86b9a66871d53c3406f17f33abeaab31d47` |
| `knowledge-1280x720-s1p00.png` | `knowledge` | 1280×720 | 1280×720 | 1 / 1 | 166,703 | `6bf86e9aec4c712c94d7e74244b75d7cb7f0e966681b736c19c29693edbb8e1c` |
| `knowledge-1366x768-s1p00.png` | `knowledge` | 1366×768 | 1366×768 | 1 / 1 | 185,133 | `d297a664c4c5557898e568762d62c304fc1dc0d7ae04a92f5fd48e86a7100dae` |
| `knowledge-1920x1080-s1p00.png` | `knowledge` | 1920×1080 | 1920×1080 | 1 / 1 | 257,465 | `cd54a24d8eb2e0967b7727e9512035b992a2344f93282cd38ab0e2edf5cc91b4` |
| `knowledge-2560x1440-s1p00.png` | `knowledge` | 2560×1440 | 2560×1440 | 1 / 1 | 268,735 | `661ee1fa7c2a50e3a37929d08b07e75fa3d29bf7e824f658f0e69025680ea161` |
| `laboratory-1280x720-s1p00.png` | `laboratory` | 1280×720 | 1280×720 | 1 / 1 | 171,297 | `d34bcaeafb78f8675f9ddc876cc4a032770539637f233a6e990f70b0fd40e3ce` |
| `laboratory-1366x768-s1p00.png` | `laboratory` | 1366×768 | 1366×768 | 1 / 1 | 189,618 | `809002fd9b806f1ef188d326c3aa83f5fded348201dfbe7cfc47f043f16be374` |
| `laboratory-1920x1080-s1p00.png` | `laboratory` | 1920×1080 | 1920×1080 | 1 / 1 | 215,440 | `aec02b641533cc44894def8f4957285563466eb1c1976c293223545d14fe6b55` |
| `laboratory-2560x1440-s1p00.png` | `laboratory` | 2560×1440 | 2560×1440 | 1 / 1 | 225,659 | `33a7048874dd713d71adbbbee89e76fbe7331288e7919cd18e0ebdd7310806a4` |
| `overview-1280x720-s1p00.png` | `overview` | 1280×720 | 1280×720 | 1 / 1 | 182,311 | `7578d3cb077a86399910f0405d93eb49f1d27bf4cd3e3e5944d1fe0e0174ccd5` |
| `overview-1280x720-s2p00.png` | `overview` | 1280×720 | 2560×1440 | 2 / 2 | 462,361 | `66b0ca9c719354e8637d5fdea0818d32beb75be8f62813be62362b5556039a32` |
| `overview-1366x768-s1p00.png` | `overview` | 1366×768 | 1366×768 | 1 / 1 | 195,950 | `e0509e9175601165139ddd4ae61c4fbac656bd8ae10e8b9f518ef304e11ab595` |
| `overview-1366x768-s1p25.png` | `overview` | 1366×768 | 1708×960 | 1.25 / 1.25 | 288,799 | `424c44b6380bafde04ec9d4eee04ed3c01a8ba121e7cd001f9474dac6fcc9f76` |
| `overview-1920x1080-s1p00.png` | `overview` | 1920×1080 | 1920×1080 | 1 / 1 | 290,946 | `dd739fa5513659b344b30a85f86ac5f544783b161997edf749002ae3a1eb6ee3` |
| `overview-1920x1080-s1p50.png` | `overview` | 1920×1080 | 2880×1620 | 1.5 / 1.5 | 533,182 | `e15544f32563adb94d49c964c5179418fd82ebb7a79c5120330482aeccddf34f` |
| `overview-2560x1440-s1p00.png` | `overview` | 2560×1440 | 2560×1440 | 1 / 1 | 373,032 | `7e6b9f0f27d035e228baff9afc73927aab9e84e150d0ad655ea453ffc36e67ee` |
| `reports-1280x720-s1p00.png` | `reports` | 1280×720 | 1280×720 | 1 / 1 | 191,755 | `66717f988bc17652071ae47a0c93134fd11ec9368a76bfa8efdea860da9fe1ea` |
| `reports-1280x720-s2p00.png` | `reports` | 1280×720 | 2560×1440 | 2 / 2 | 488,343 | `2f870c8e26340bcfe9a30172be9fa3f8cdea178b027192269ae8b8ecfa5272d2` |
| `reports-1366x768-s1p00.png` | `reports` | 1366×768 | 1366×768 | 1 / 1 | 201,816 | `275aeb88490bb04fb6b5e6351b0230547a5937bc5ecaf31238130fdbd1366da3` |
| `reports-1920x1080-s1p00.png` | `reports` | 1920×1080 | 1920×1080 | 1 / 1 | 266,507 | `3aaefac5e0ff8f21d50e7ac7d57808d4c048c087595cb085642be686aac30b7f` |
| `reports-2560x1440-s1p00.png` | `reports` | 2560×1440 | 2560×1440 | 1 / 1 | 334,796 | `4c25b9a14e83c462a99e4d05b87d4b8c4bfc60f79a971735382556532638198b` |
| `research-1280x720-s1p00.png` | `research` | 1280×720 | 1280×720 | 1 / 1 | 137,197 | `acb9ffedb2eaa10d64eba96220512d236179d553d558b41412381248252a7a4b` |
| `research-1366x768-s1p00.png` | `research` | 1366×768 | 1366×768 | 1 / 1 | 145,936 | `4c6959baaaae8cc0550c26ecfd16b67aa4d900604658d1b7b965349e2778422e` |
| `research-1920x1080-s1p00.png` | `research` | 1920×1080 | 1920×1080 | 1 / 1 | 189,092 | `1eeea3f1d0d35d02ada73aa393256c206313f34d7d7a578474f2c0475f84f2ec` |
| `research-2560x1440-s1p00.png` | `research` | 2560×1440 | 2560×1440 | 1 / 1 | 200,987 | `5f844f9b364631d52e756c7fdb30da49b2aa2007277b92a6d07c3a0b011b37f0` |
| `security-1280x720-s1p00.png` | `security` | 1280×720 | 1280×720 | 1 / 1 | 178,333 | `25166082c5822d20802cf8a6fd3065f666b0af7db5095f36495d5bdc105c117d` |
| `security-1366x768-s1p00.png` | `security` | 1366×768 | 1366×768 | 1 / 1 | 186,255 | `0b1ca9723ae54ae39bf33ff90932b0f6263fa0d28f352805f98da39bb725035c` |
| `security-1920x1080-s1p00.png` | `security` | 1920×1080 | 1920×1080 | 1 / 1 | 203,636 | `b18cee1016bb70bda6751677656e4469f8008449fcafc90ad67af2ab074d0593` |
| `security-2560x1440-s1p00.png` | `security` | 2560×1440 | 2560×1440 | 1 / 1 | 212,271 | `6bfb56a4fc9c5fc941acead94144670a6e6d1c1fba3e51d08a317ef5b002802d` |
| `settings-1280x720-s1p00.png` | `settings` | 1280×720 | 1280×720 | 1 / 1 | 188,199 | `dc850c765978a945e2c63b5570c93d3eabfac1d0531a08238e36a227511a7db7` |
| `settings-1366x768-s1p00.png` | `settings` | 1366×768 | 1366×768 | 1 / 1 | 211,625 | `0545161a4780eca6b5a23066e93feac35d7618d1e145667bf4606fbce1d1adbe` |
| `settings-1920x1080-s1p00.png` | `settings` | 1920×1080 | 1920×1080 | 1 / 1 | 301,018 | `e250ccf2c45eebbe8e935837cc0a73745cef8e79150fcf21691deb276029cbda` |
| `settings-1920x1080-s1p50.png` | `settings` | 1920×1080 | 2880×1620 | 1.5 / 1.5 | 563,857 | `d6613a36630d6be399bee3d715f91e123bbd4e8c307a4c8f473b5f7a9f54099f` |
| `settings-2560x1440-s1p00.png` | `settings` | 2560×1440 | 2560×1440 | 1 / 1 | 370,679 | `a03bf4ca607e27321d7415de87fe0644d8be7660caae9fe993137cf1e1d09e54` |

## What was reviewed and fixed from rendered captures

- ACPI summary strip overlapped the table/detail workspace and header captions clipped; fixed by wrapping the summary with `Flow` and eliding/hiding secondary header captions at narrow widths.
- Embedded & Filesystems controls/stat labels clipped and the three-pane workspace overflowed under the inspector at 1280×720; fixed with wrapping control `Flow`, horizontal workspace scrolling and clipped/elided secondary labels.
- Ghidra action buttons, batch settings/profile controls and history header overflowed; fixed by vertically scrollable page, wrapping `Flow` rows, responsive left pane/comparison list and extra status text.
- Central page area now clips overflow so narrow pages cannot paint under the inspector (verified in 1280×720 and 1366×768 captures).

## Honest limitations

- Captures use Qt `offscreen` software rendering with `QT_SCALE_FACTOR` on a virtual window; they are **not** physical desktop, real HiDPI monitor, multi-monitor, screen-reader or keyboard-only acceptance. Those remain owner/manual gates in `docs/owner-acceptance-kit-rc2.md`.
- All visible data is synthetic demo/fixture data and deterministic fake Ghidra output; no vendor firmware, real hardware, credentials or private paths are rendered. The visible temporary paths in the Ghidra screenshot are isolated synthetic run paths.
- Screenshots and JSON manifests are local qualification artifacts (gitignored), not committed binaries or public uploads. Reproduce with `python3 tools/run_native_screenshot_campaign.py --tool build/release/tests/firmware_screenshots --output .artifacts/rc2/screenshots`.
