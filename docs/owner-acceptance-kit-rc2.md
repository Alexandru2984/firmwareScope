# FirmwareScope 1.0.0-rc.2 Owner Acceptance Kit

This kit separates checks already automated locally/CI from checks that only a human/owner can
perform. **No human/owner gate is marked passed by automated or offscreen work.**

## 1. Candidate artifact and launch commands

Verified locally from an extracted Linux x86_64 package:
`FirmwareScope-1.0.0-rc.2-Linux-x86_64.tar.gz` — **7,367,524 bytes**, SHA-256
`4e744b06b6e4b952b6a1f81443bf6fdb38583542ca604e49284723ae97000ef0` (reproducible archive A=B;
local copy under `.artifacts/rc2/package/`; never use an unchecked archive):

```sh
sha256sum -c FirmwareScope-1.0.0-rc.2-Linux-x86_64.tar.gz.sha256
tar -xzf FirmwareScope-1.0.0-rc.2-Linux-x86_64.tar.gz -C /tmp/fs-rc2 --strip-components=1
/tmp/fs-rc2/usr/bin/firmwareScope --version        # FirmwareScope 1.0.0-rc.2
/tmp/fs-rc2/usr/bin/firmwareScope doctor --json    # ok=true, projectSchemaVersion=4
/tmp/fs-rc2/usr/bin/firmwareScope workspace demo --output /tmp/fs-demo --json
/tmp/fs-rc2/usr/bin/firmwareScope                                          # GUI
```

Use an isolated user/config directory if testing on a shared workstation:
`HOME=/tmp/fs-owner-home XDG_CONFIG_HOME=/tmp/fs-owner-config XDG_DATA_HOME=/tmp/fs-owner-data
XDG_CACHE_HOME=/tmp/fs-owner-cache /tmp/fs-rc2/usr/bin/firmwareScope`.
Never run with sudo, never point it at raw block devices or `/dev/mem`, never flash hardware.
Use only synthetic/authorized read-only firmware.

## 2. Already verified by automation (do not repeat manually unless investigating)

| Check | Evidence location |
| --- | --- |
| Debug/Release builds, CTest, Catch2, offscreen GUI/QML warning gate | `docs/checkpoint.md`, `docs/testing.md` |
| Workspace backup/verify/restore, historical schema migration, fault injection | `docs/qualification-rc2.md`, `docs/fault-injection-rc2.md` |
| Ghidra/GUI lifecycle stress, Qt 6.4 reproduction and repair | `docs/crash-investigation-rc2.md` |
| Real Ghidra 12.2/JDK 25 acceptance, real QEMU/OVMF acceptance, ACPICA iasl | `docs/checkpoint.md`, `docs/qualification-rc2.md` |
| HardwareScope 0.10.0 bidirectional metadata acceptance (external artifact) | `docs/hardwarescope-integration-rc2.md` |
| Endurance profiles and resource trajectories | `docs/endurance-rc2.md` |
| Native rendered screenshots at virtual desktop sizes/scales | `docs/screenshot-manifest-rc2.md` |
| Dependency inventory/CycloneDX BOM and package checksum | `docs/dependency-inventory.md`, `docs/checkpoint.md` |

## 3. Physical desktop and manual interaction checklist (owner-executed)

Record each item as `Passed / Failed / Blocked` with host OS, desktop, GPU, scale and screenshot
if a defect is found.

### A. Startup, window and layout

- [ ] Launch from desktop menu and from terminal; main window opens with no QML/console errors.
- [ ] Confirm icon/desktop metadata and version `1.0.0-rc.2` in Settings/About.
- [ ] Resize to 1024×680 minimum and common sizes 1280×720, 1366×768, 1920×1080, 2560×1440;
      confirm sidebar/inspector/dock handles remain usable and pages do not paint under the
      inspector. (Known limitation: wide multi-pane pages such as Embedded and Ghidra use
      internal scrolling at small widths — verify controls remain reachable.)
- [ ] Move window across two monitors; verify dialogs open parented to the main window.

### B. Keyboard, focus and accessibility

- [ ] Tab/Shift+Tab through top bar, sidebar, page controls, inspector and bottom dock; visible
      focus indicator on every focused control.
- [ ] Use Ctrl+O, Ctrl+W, Ctrl+E, Ctrl+H, Ctrl+K, Ctrl+B, Ctrl+R, Ctrl+Shift+F, Ctrl+Tab,
      Alt+Left/Right, F5, F1; Escape closes onboarding/search overlays.
- [ ] Keyboard-only complete onboarding, demo creation, project open/save, case creation,
      template selection, workspace backup and settings change.
- [ ] Start Orca (or preferred screen reader): confirm sidebar/list rows, buttons, dialog labels,
      workspace backup status and global search results announce useful names/roles.
- [ ] Check `en` and `ro` at 100%/150%/200% scaling: no clipped primary actions, unreadable
      tables or overlapping summary strips; verify technical identifiers remain legible.

### C. Representative native workflows (use synthetic demo/fixtures)

1. **First run + demo**: click Create synthetic demo workspace; confirm clearly labelled
   synthetic data, Overview/Explorer/Hex load; close/reopen project and confirm explicit reopen.
2. **Multi-project**: create/open a second synthetic project, switch tabs, close one tab; verify
   active image selection and inspector update without stale data.
3. **Firmware/research**: inspect tree/hex, run strings/entropy/security, run structural compare
   between two copies, verify global search Ctrl+Shift+F returns scoped results and navigates.
4. **Ghidra**: with a compatible local Ghidra configured, run a batch, cancel a slow batch,
   close the image during a batch, reopen; verify no orphan Java processes remain.
5. **Virtual lab/campaign**: run a trusted OVMF owner-lab experiment; pause/resume/cancel; verify
   cleanup, trust refusal for copied OVMF without explicit flag, dossier inspection.
6. **Forensics/cases**: create a template case, add evidence/hypothesis/finding links, export a
   metadata-only bundle, verify/tamper/inspect, import into a new corpus, verify history.
7. **Backup/restore**: create workspace backup, verify, restore into a new directory, reopen
   restored project/corpus; confirm an existing target is refused and original workspace files
   are unchanged.
8. **Settings/exports**: change theme/language/layout widths; export JSON/HTML/CSV report and
   evidence bundle; confirm no silent overwrite; confirm AI settings require explicit loopback
   endpoint and no data is sent without pressing Send.
9. **Shutdown**: close while a background job runs; reopen; confirm no crash, stale result or
   orphan child process.

## 4. Manual defect record template

Copy into the owner's local review notes (do not paste confidential firmware data):

```text
Date/host/OS/desktop/GPU:
FirmwareScope version/package SHA-256:
Checklist item:
Steps to reproduce (minimal, synthetic data preferred):
Expected result:
Actual result:
Screenshot/log path (redact private paths):
Severity (blocker/crash, data loss, misleading result, usability, cosmetic):
```

## 5. Native Romanian review

Run `python3 tools/generate_romanian_review.py --csv-output .artifacts/rc2/romanian-review-rc2.csv
--summary-output .artifacts/rc2/romanian-review-rc2-summary.json`; review the grouped CSV locally
(see `docs/romanian-review-rc2.md`). Every row remains `unreviewed` until a native speaker edits
it. After editing `translations/firmwareScope_ro.ts`, rebuild the `.qm` with Qt `lrelease` and
run `python3 tools/check_localization.py translations/firmwareScope_ro.ts
translations/firmwareScope_ro.qm`.

## 6. External HardwareScope and distribution gates

- HardwareScope live round trip was exercised against the locally supplied 0.10.0 package; two
  contract issues (float canonicalization and legacy conversion payload) require coordinated
  clarification, and HardwareScope's own telemetry export bug remains external.
- Project license selection, production signing key, public upload/GitHub release, repository
  publication and third-party redistribution decisions remain owner-only and are **not done**.
