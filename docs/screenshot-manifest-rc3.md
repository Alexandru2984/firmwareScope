# Native Offscreen Screenshot Campaign Manifest (1.0.0-rc.3)

- **Generated:** `2026-12-20T15:29:44.618759+00:00`
- **Tool:** `tools/NativeScreenshotTool.cpp` (`firmware_screenshots`, Release build); capture driver `tools/run_native_screenshot_campaign.py`
- **Capture method:** actual QML application rendered offscreen via `QQuickWindow::grabWindow()` software renderer
- **Data provenance:** FirmwareScope synthetic demo workspace, repository-committed synthetic embedded/ACPI/PE fixtures and a deterministic fake Ghidra export; no vendor firmware, real hardware data, credentials or private paths are shown in the image content
- **Images:** **69** PNG captures across logical viewports 1280x720, 1366x768, 1920x1080, 2560x1440 and requested Qt scale factors 1.0, 1.25, 1.5, 2.0; views: acpi, compare, embedded, explorer, ghidra, hex, investigation, knowledge, laboratory, overview, reports, research, security, settings
- **Result:** `ok=true`; 0 failed captures; 0 QML warnings; synthetic fake-Ghidra batch completed in every run (`ghidraSyntheticRunCompleted=true`).
- **Location:** local gitignored artifacts under `.artifacts/rc3/screenshots/` with `manifest.json` and four per-run `capture-*.json` files; **not committed or uploaded**. Total PNG bytes: 17,483,795.
- **Note:** Offscreen software rendering is not physical desktop, screen-reader or multi-monitor acceptance. Screenshots are stored locally under `.artifacts/` (gitignored) and not committed or uploaded.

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

## Review of rc.2 captures and demonstrated fixes carried into rc.3

- Reviewed all **69 rc.2 captures** (`.artifacts/rc2/screenshots/`, 14 views, 4 viewports, 4 scale runs). Confirmed rc.2 ACPI/Embedded/Ghidra fixes remained intact and identified three remaining narrow-width clipping/usability defects, fixed only where demonstrated:
  1. **Research Corpus (1280×720, 1366×768):** corpus/filter rows, provenance/Add firmware row and tab strip overflowed beyond the central page under the inspector. Fixed by wrapping controls into rows, shrinking the left pane responsively (`225..300` px), allowing row minimum widths to shrink, and compacting tabs (label `Graph` for the knowledge-graph tab).
  2. **Security Review (1280×720, 1366×768):** the explanatory caption inside the filter Panel clipped/overlapped the findings header because the Panel height was fixed at 62 px. Fixed by sizing the Panel from its content implicit height and allowing the wrapped caption to expand.
  3. **Virtual Firmware Lab (1280×720, 1366×768):** WORKSPACE path/actions and right-hand tab/tools content overflowed/clipped, squeezing the build explanation into a thin column. Fixed by splitting the workspace path/actions and source rows, making the left status pane responsive (`230..280` px) with shrinkable/safe text, compacting Lab tabs, and giving the source/build explanation full-width wrapped rows.
- New rc.3 captures confirm the fixes at 1280×720, 1366×768 and 1920×1080 with no QML warnings; physical desktop/HiDPI/screen-reader acceptance remains owner-manual.

## Captured images (provenance: synthetic demo/fixtures)

| File | View | Logical viewport | Pixel size | Requested scale / DPR | PNG bytes | SHA-256 |
| --- | --- | --- | --- | --- | ---: | --- |
| `acpi-1280x720-s1p00.png` | `acpi` | 1280×720 | 1280×720 | 1 / 1 | 169,210 | `c3a743d5be7fbc39a2d3467cc04bf210e2b3baf7d5979e6bec4ef4c4049c3a78` |
| `acpi-1280x720-s2p00.png` | `acpi` | 1280×720 | 2560×1440 | 2 / 2 | 438,252 | `729420e9a9b197acbfb429bba078d0139cd877ab604eda0f5388544a2ed7a08a` |
| `acpi-1366x768-s1p00.png` | `acpi` | 1366×768 | 1366×768 | 1 / 1 | 174,271 | `0f5abe2dd78b1ccdd53ac28679837f3d9968b8321838a80d506e3713a9c99d7a` |
| `acpi-1920x1080-s1p00.png` | `acpi` | 1920×1080 | 1920×1080 | 1 / 1 | 199,459 | `df6a9bd265220b859e681de7cc59472e64623e95c8f92ef07a8cfd8f96975e75` |
| `acpi-2560x1440-s1p00.png` | `acpi` | 2560×1440 | 2560×1440 | 1 / 1 | 210,649 | `d51521c1e0003f98d3627757777dc8f69d8d4ce0a0ba1dd237cf6835adee7c07` |
| `compare-1280x720-s1p00.png` | `compare` | 1280×720 | 1280×720 | 1 / 1 | 171,242 | `8a46a293eb4c21f14027976dbc0437d5ba5f5a71d7cd67d856e26edd615adf31` |
| `compare-1366x768-s1p00.png` | `compare` | 1366×768 | 1366×768 | 1 / 1 | 180,837 | `97148240273bb590b458068c757bea909d9a20f19324636469cd8cfbf51b7fc0` |
| `compare-1366x768-s1p25.png` | `compare` | 1366×768 | 1708×960 | 1.25 / 1.25 | 265,055 | `6c89cb2fb16b9bdef966579517b94d4a2408817f78172ede9f5d9d3122794c35` |
| `compare-1920x1080-s1p00.png` | `compare` | 1920×1080 | 1920×1080 | 1 / 1 | 289,623 | `c0f42528aee84e6cbd8e67cbb054d541e183cc249967415bf5402ba90063cd92` |
| `compare-2560x1440-s1p00.png` | `compare` | 2560×1440 | 2560×1440 | 1 / 1 | 380,601 | `d40ac5806380f36d81df15a1c8df42a02fb0f74cbdc9fd38af1202c3f17da05f` |
| `embedded-1280x720-s1p00.png` | `embedded` | 1280×720 | 1280×720 | 1 / 1 | 159,203 | `c1b0526eec6ec2488f6632dd0f22f48104ac99f134c51615fce17d75c33e9c46` |
| `embedded-1366x768-s1p00.png` | `embedded` | 1366×768 | 1366×768 | 1 / 1 | 169,827 | `157d7952602011db16d10068814db5c8f6805994333a3380da45e1d71e23724e` |
| `embedded-1366x768-s1p25.png` | `embedded` | 1366×768 | 1708×960 | 1.25 / 1.25 | 247,664 | `b4927594eaca8f7cbce2bc0e68464a3521cc5ac15d29d6b8da6dcd705afdffab` |
| `embedded-1920x1080-s1p00.png` | `embedded` | 1920×1080 | 1920×1080 | 1 / 1 | 226,700 | `361e1e3dedadeb7a4328c868783da27051f227454bde451ca05049920dd412ce` |
| `embedded-2560x1440-s1p00.png` | `embedded` | 2560×1440 | 2560×1440 | 1 / 1 | 255,557 | `fb95a9d5a647c692bcb4ccea3f792206786d2b737abfcb61c4cf8d749d0dfab4` |
| `explorer-1280x720-s1p00.png` | `explorer` | 1280×720 | 1280×720 | 1 / 1 | 165,919 | `aaf1583e39703acba68cabe7378406333de0d885a99168b70b702efe2bcd9aa9` |
| `explorer-1280x720-s2p00.png` | `explorer` | 1280×720 | 2560×1440 | 2 / 2 | 421,976 | `3bf183b38914470877666562ee7f03b3038aef73e8b178e61405cdb0340beda8` |
| `explorer-1366x768-s1p00.png` | `explorer` | 1366×768 | 1366×768 | 1 / 1 | 171,097 | `a0f76501f68541f2066d156c053d25de3adafbf8b87dced5cdf064267fe62903` |
| `explorer-1366x768-s1p25.png` | `explorer` | 1366×768 | 1708×960 | 1.25 / 1.25 | 256,525 | `655e71b925bcd4453367ec5a4cbe1e884f109b488b80ff84e431ec34925e409a` |
| `explorer-1920x1080-s1p00.png` | `explorer` | 1920×1080 | 1920×1080 | 1 / 1 | 205,215 | `cf693ec11ceefcbbd2f622acbcb1a34dd13ca1c56c8cd40985ef9900291daaa1` |
| `explorer-1920x1080-s1p50.png` | `explorer` | 1920×1080 | 2880×1620 | 1.5 / 1.5 | 378,672 | `7ea9c9cd823975d9d5d5483af9a51e729a5395ec0996d936882ab74c8d846fa2` |
| `explorer-2560x1440-s1p00.png` | `explorer` | 2560×1440 | 2560×1440 | 1 / 1 | 225,549 | `42acb501594ce1360a13cd03d8639a80ca451ad29178a62ea6cdcd511a911bc7` |
| `ghidra-1280x720-s1p00.png` | `ghidra` | 1280×720 | 1280×720 | 1 / 1 | 177,092 | `0f77bf58e5aeefd86eee82861bc0b0422954ab14f9d5a292fbc0f3d1a6d7af2f` |
| `ghidra-1366x768-s1p00.png` | `ghidra` | 1366×768 | 1366×768 | 1 / 1 | 200,424 | `04d2851caa8426d0e3ac25de03a5843c0c88d1bab669e2e4fc3494b681b1e790` |
| `ghidra-1366x768-s1p25.png` | `ghidra` | 1366×768 | 1708×960 | 1.25 / 1.25 | 295,650 | `776a7765943b015850ff150acac87d5b9777947212ef88b9976db26cc195acaa` |
| `ghidra-1920x1080-s1p00.png` | `ghidra` | 1920×1080 | 1920×1080 | 1 / 1 | 260,558 | `e26efb72b81390320156268673c295ad33c7e03c4511de663a87eb44d84d7418` |
| `ghidra-1920x1080-s1p50.png` | `ghidra` | 1920×1080 | 2880×1620 | 1.5 / 1.5 | 475,565 | `12ef6b1df8aacbdfde2a76d3c97ff5ef93fbcca72ac8b5e407f1dac7cb6fc191` |
| `ghidra-2560x1440-s1p00.png` | `ghidra` | 2560×1440 | 2560×1440 | 1 / 1 | 289,286 | `76cc4792060ca7fa18839ea3d6f6041a8a97c8b22b0851cf5ca0607d0140ce21` |
| `hex-1280x720-s1p00.png` | `hex` | 1280×720 | 1280×720 | 1 / 1 | 193,493 | `6e51fe196fde87cf123034cd7d8f2c916bc9719d6e90db7e0575330a05f36128` |
| `hex-1366x768-s1p00.png` | `hex` | 1366×768 | 1366×768 | 1 / 1 | 211,423 | `b200b4bbd2af6af323562e3a2326c0e9032897f4c93659baca6753626825f23e` |
| `hex-1920x1080-s1p00.png` | `hex` | 1920×1080 | 1920×1080 | 1 / 1 | 266,750 | `7624bb8d6ee06f1bac7dd0c05973f0cf0ffefc736e509d3ef0de2b4dd46fb80f` |
| `hex-2560x1440-s1p00.png` | `hex` | 2560×1440 | 2560×1440 | 1 / 1 | 325,235 | `64c4705366e7191fc7804cd5b0b735c49e85ed09a01ac33a5da100fda1d59f6f` |
| `investigation-1280x720-s1p00.png` | `investigation` | 1280×720 | 1280×720 | 1 / 1 | 139,600 | `b558e81e098a2596e4a135dd87e48b0f4f6699a05ad7880535f9bc0cd60778f2` |
| `investigation-1366x768-s1p00.png` | `investigation` | 1366×768 | 1366×768 | 1 / 1 | 169,373 | `5700b2a49c8c08c232e6c8461e5ce23871d8253bfc5928f9cfa6061d3537f220` |
| `investigation-1920x1080-s1p00.png` | `investigation` | 1920×1080 | 1920×1080 | 1 / 1 | 229,221 | `4aa89d82aaa72eb846c02883575969a19a68dc19149c2730ada3bf664a609124` |
| `investigation-2560x1440-s1p00.png` | `investigation` | 2560×1440 | 2560×1440 | 1 / 1 | 253,273 | `5c2d5a821a1888b05e33ee8b6402673412777c7d93c9c8bc65587893e20ea8aa` |
| `knowledge-1280x720-s1p00.png` | `knowledge` | 1280×720 | 1280×720 | 1 / 1 | 167,102 | `93c54c50a682c6e1fc071325a1c60e2bb6c2bc8ee5c096777f5e6bc0e5cd5e0c` |
| `knowledge-1366x768-s1p00.png` | `knowledge` | 1366×768 | 1366×768 | 1 / 1 | 185,605 | `ad00a7ca3c664102e572ad3b7d4313616bb44531a58775c55a420998e87ea8fe` |
| `knowledge-1920x1080-s1p00.png` | `knowledge` | 1920×1080 | 1920×1080 | 1 / 1 | 257,995 | `06c23adad4605c4da7915d920864222d2984e662c84a520c74a156bdba88667e` |
| `knowledge-2560x1440-s1p00.png` | `knowledge` | 2560×1440 | 2560×1440 | 1 / 1 | 269,259 | `c61f76ff2358705a3dc88d3742a261408e185d8cf64159efa81079404bc4b309` |
| `laboratory-1280x720-s1p00.png` | `laboratory` | 1280×720 | 1280×720 | 1 / 1 | 182,698 | `ed9621c33a3e78129e7c1abcee11068205861b3780201236eadbfdf977c1aa63` |
| `laboratory-1366x768-s1p00.png` | `laboratory` | 1366×768 | 1366×768 | 1 / 1 | 193,468 | `bc5c73d46575575107067208c32d67c613f91daf1e517b6c758fa4e09ba15e72` |
| `laboratory-1920x1080-s1p00.png` | `laboratory` | 1920×1080 | 1920×1080 | 1 / 1 | 213,708 | `5b8a28015b28fd2d2892ee09285a3a9d90bb100fde0be198f118ea43671cd596` |
| `laboratory-2560x1440-s1p00.png` | `laboratory` | 2560×1440 | 2560×1440 | 1 / 1 | 224,761 | `ef51fdf68a1758b1966129742b8469a473b5faa6483ad036e3c1ccc50685b6e3` |
| `overview-1280x720-s1p00.png` | `overview` | 1280×720 | 1280×720 | 1 / 1 | 182,756 | `6daf80114081a75c13bc3d4a4c10c4676d0efbf4c48d048b52ad752ef2157969` |
| `overview-1280x720-s2p00.png` | `overview` | 1280×720 | 2560×1440 | 2 / 2 | 461,442 | `f9ce194984ecbcda1ef07f15358fcab347c5101ff6c25cabae2803bae332f572` |
| `overview-1366x768-s1p00.png` | `overview` | 1366×768 | 1366×768 | 1 / 1 | 196,400 | `95d34da99e7e4fa8015082db2a400ca57537c8c59501bfe532f99679c390f6ff` |
| `overview-1366x768-s1p25.png` | `overview` | 1366×768 | 1708×960 | 1.25 / 1.25 | 288,750 | `d94d9978381327e1a2aba9456f191586bda54af87ac09a53e009caaa35ce3197` |
| `overview-1920x1080-s1p00.png` | `overview` | 1920×1080 | 1920×1080 | 1 / 1 | 291,609 | `a9fdd261e2c83676fb4eb8caeaf87efb2678cd9ec470af1b771af02c4ab60c3f` |
| `overview-1920x1080-s1p50.png` | `overview` | 1920×1080 | 2880×1620 | 1.5 / 1.5 | 532,538 | `219f2f66bfeda23e602aa83872374f789035a78ba17932629db84414f97c3a04` |
| `overview-2560x1440-s1p00.png` | `overview` | 2560×1440 | 2560×1440 | 1 / 1 | 373,895 | `f0a229d26a15ee9902dc8715e721ce0a0099ac7600f67a7fa3d350a9863472d2` |
| `reports-1280x720-s1p00.png` | `reports` | 1280×720 | 1280×720 | 1 / 1 | 192,226 | `4a03aea27ada70368a107ddf231cd5d03e68d5f211c0ae1722f36de044162072` |
| `reports-1280x720-s2p00.png` | `reports` | 1280×720 | 2560×1440 | 2 / 2 | 487,528 | `100873c90b22d4d1225afcfbe18a861c93c95f11c87a4c78734d20398d8c95a1` |
| `reports-1366x768-s1p00.png` | `reports` | 1366×768 | 1366×768 | 1 / 1 | 202,320 | `1b789f9215c442e26ed1f00a1dc5737a710f35c81495406cd70e54402b119a10` |
| `reports-1920x1080-s1p00.png` | `reports` | 1920×1080 | 1920×1080 | 1 / 1 | 266,936 | `26889d4dad4dcc909054860669bc8c3ae295291545c499fa8486d07de5c561bf` |
| `reports-2560x1440-s1p00.png` | `reports` | 2560×1440 | 2560×1440 | 1 / 1 | 335,320 | `1bea74e3a978dc985560a97b12255c07ae60d8b29ec5776a0fc2a94f5f834ec1` |
| `research-1280x720-s1p00.png` | `research` | 1280×720 | 1280×720 | 1 / 1 | 153,999 | `2324591accea96dfb765f102e33bb8465097c9f56e5e4aef2b718854e0129d2b` |
| `research-1366x768-s1p00.png` | `research` | 1366×768 | 1366×768 | 1 / 1 | 160,686 | `b097931be1ec0f599068dec70168f1667cc4f1d6c1c1dfc857f9d66ad1d27ae2` |
| `research-1920x1080-s1p00.png` | `research` | 1920×1080 | 1920×1080 | 1 / 1 | 189,688 | `0fa759f34ffcab8247409a43c87cc01fcb9e96d5a3ff68181f3b46f7dd95de8d` |
| `research-2560x1440-s1p00.png` | `research` | 2560×1440 | 2560×1440 | 1 / 1 | 201,129 | `b71cbc5590c7e92ddee0421bf5f3c2b997766c46e50435c7d0c4916fead54b13` |
| `security-1280x720-s1p00.png` | `security` | 1280×720 | 1280×720 | 1 / 1 | 180,416 | `4ec004987ce418bd462733e1f4d2ae4e4bf7fbb946f0208df7026ad611d59d69` |
| `security-1366x768-s1p00.png` | `security` | 1366×768 | 1366×768 | 1 / 1 | 187,949 | `a8733c91aa00651672616b717ce247ffcce14619bc5061ea70e60879dc39e7dd` |
| `security-1920x1080-s1p00.png` | `security` | 1920×1080 | 1920×1080 | 1 / 1 | 204,005 | `43824ef994f03606710b6ebf9716d3760abaae54c7172b014694fb3b84161945` |
| `security-2560x1440-s1p00.png` | `security` | 2560×1440 | 2560×1440 | 1 / 1 | 212,638 | `5449d81becf8502856579371832ab645bcd72e0f1fa3410b94b8806c4790992e` |
| `settings-1280x720-s1p00.png` | `settings` | 1280×720 | 1280×720 | 1 / 1 | 188,673 | `0d321e70f179f07c37721f60523a66d57fe71bfe8f532f5a30c50ca969d3c82c` |
| `settings-1366x768-s1p00.png` | `settings` | 1366×768 | 1366×768 | 1 / 1 | 212,109 | `f7db495a3aaf7342aa0a9ad50da916eb5118757e446f1e54f07ea125e83b5bff` |
| `settings-1920x1080-s1p00.png` | `settings` | 1920×1080 | 1920×1080 | 1 / 1 | 301,350 | `0e90d935a1214c2e170e648d903527b128421a04633fec169a801e7806c0a065` |
| `settings-1920x1080-s1p50.png` | `settings` | 1920×1080 | 2880×1620 | 1.5 / 1.5 | 563,810 | `17585e46020d5401f65935a7ffccb824ab7874c0d3d82be209ef90f13c21c721` |
| `settings-2560x1440-s1p00.png` | `settings` | 2560×1440 | 2560×1440 | 1 / 1 | 370,981 | `faf6152197867aefb33015c10f92e9eb028513ebb5d9d3e0ac25a24348522bab` |

## Honest limitations

- Captures use Qt `offscreen` software rendering with `QT_SCALE_FACTOR` on a virtual window; they are **not** physical desktop, real HiDPI monitor, multi-monitor, screen-reader or keyboard-only acceptance. Those remain owner/manual gates in `docs/owner-acceptance-kit-rc3.md`.
- All visible data is synthetic demo/fixture data and deterministic fake Ghidra output; no vendor firmware, real hardware, credentials or private paths are rendered. The visible temporary paths in the Ghidra screenshot are isolated synthetic run paths.
- Screenshots and JSON manifests are local qualification artifacts (gitignored), not committed binaries or public uploads. Reproduce with `python3 tools/run_native_screenshot_campaign.py --tool build/release/tests/firmware_screenshots --output .artifacts/rc3/screenshots`.
