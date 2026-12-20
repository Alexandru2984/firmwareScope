# FirmwareScope 1.0.0-rc.3 Owner Acceptance Kit

This kit separates checks already automated locally/CI from checks that only a human/owner can
perform. **No human/owner gate is marked passed by automated or offscreen work.**

## 1. Candidate artifact and launch commands

Verified locally from an extracted Linux x86_64 package:
`FirmwareScope-1.0.0-rc.3-Linux-x86_64.tar.gz` — **7,402,124 bytes**, SHA-256
`236b87318c5281f5e20b3ed48389e74f4cd4c3a5884fe9f25a3a6c79d0085401` (reproducible archive A=B; local copy under
`.artifacts/rc3/package/`; never use an unchecked archive):

```sh
sha256sum -c FirmwareScope-1.0.0-rc.3-Linux-x86_64.tar.gz.sha256
tar -xzf FirmwareScope-1.0.0-rc.3-Linux-x86_64.tar.gz -C /tmp/fs-rc3 --strip-components=1
/tmp/fs-rc3/usr/bin/firmwareScope --version        # FirmwareScope 1.0.0-rc.3
/tmp/fs-rc3/usr/bin/firmwareScope doctor --json    # ok=true, projectSchemaVersion=4
/tmp/fs-rc3/usr/bin/firmwareScope workspace demo --output /tmp/fs-demo --json
/tmp/fs-rc3/usr/bin/firmwareScope                  # GUI
```

Use an isolated user/config directory if testing on a shared workstation:

```sh
HOME=/tmp/fs-owner-home XDG_CONFIG_HOME=/tmp/fs-owner-config \
XDG_DATA_HOME=/tmp/fs-owner-data XDG_CACHE_HOME=/tmp/fs-owner-cache \
/tmp/fs-rc3/usr/bin/firmwareScope
```

Never run with sudo, never point it at raw block devices or `/dev/mem`, never flash hardware.
Use only synthetic/authorized read-only firmware.

### Verified focused interoperability examples

```sh
# Frozen Exchange v1 canonical vectors and 32 document cases (optional HardwareScope binary):
python3 tools/run_interop_conformance.py --firmware-scope /tmp/fs-rc3/usr/bin/firmwareScope \
  --hardwarescope-bin /path/to/hardwarescope --output /tmp/fs-rc3-conformance.json

# Validate a corrected minimal HardwareScope telemetry fixture (accepted) and invalid empty-unit fixture (rejected):
/tmp/fs-rc3/usr/bin/firmwareScope interop validate tests/fixtures/interop/conformance/documents/hardwarescope_telemetry_expected_minimal.json --json
/tmp/fs-rc3/usr/bin/firmwareScope interop validate tests/fixtures/interop/conformance/documents/hardwarescope_telemetry_invalid_minimal.json --json

# Formal legacy conversion (deterministic, source preserved in payload.legacySource):
/tmp/fs-rc3/usr/bin/firmwareScope observation convert tests/fixtures/interop/legacy_virtual_observation.json

# Full real bidirectional acceptance against a pinned HardwareScope 0.10.0 artifact:
python3 tools/run_hardwarescope_interop_acceptance.py --firmware-scope /tmp/fs-rc3/usr/bin/firmwareScope \
  --hardware-scope /path/to/hardwarescope --output /tmp/fs-rc3-interop.json
```

Expected honest outcomes are recorded in `docs/qualification-rc3.md` and
`docs/hardwarescope-contract-handoff-rc3.md`: FirmwareScope C++ passes all 80 vectors/32 cases
and rejects invalid inputs; HardwareScope 0.10.0 still has externally documented Rust mismatches
and its live telemetry export fails its own validator (not a FirmwareScope failure).

## 2. Already verified by automation (do not repeat manually unless investigating)

| Check | Evidence location |
| --- | --- |
| Debug/Release builds, CTest, Catch2, offscreen GUI/QML warning gate | `docs/checkpoint.md`, `docs/testing.md` |
| Exchange canonicalization vectors, legacy conversion, telemetry rejection, case-bundle canonical identity | `docs/exchange-canonicalization.md`, `docs/qualification-rc3.md` |
| Real bidirectional HardwareScope 0.10.0 acceptance + external Rust differential handoff | `docs/hardwarescope-contract-handoff-rc3.md`, `docs/qualification-rc3.md` |
| Workspace backup/verify/restore, historical schema migration, fault injection | `docs/qualification-rc3.md`, `docs/fault-injection-rc2.md` |
| Qt 6.4.2 layout repair/stress and native Gui under background activity | `docs/crash-investigation-rc2.md`, `docs/qualification-rc3.md` |
| Real Ghidra 12.2/JDK 25 acceptance, real QEMU/OVMF acceptance, ACPICA iasl | `docs/qualification-rc3.md`, `docs/testing.md` |
| Paced endurance profiles and resource trajectories | `docs/qualification-rc3.md`, `docs/performance.md` |
| Native offscreen screenshots at virtual desktop sizes/scales and rc.3 comparison review | `docs/screenshot-manifest-rc3.md` (local `.artifacts/rc3/screenshots/`) |
| Dependency inventory/CycloneDX BOM and package checksum | `docs/dependency-inventory.md`, `docs/qualification-rc3.md` |

## 3. Physical desktop and manual interaction checklist (owner-executed)

Record each item as `Passed / Failed / Blocked` with host OS, desktop, GPU, scale and screenshot
if a defect is found.

### A. Startup, window and layout

- [ ] Launch from desktop menu and from terminal; main window opens with no QML/console errors.
- [ ] Confirm icon/desktop metadata and version `1.0.0-rc.3` in Settings/About.
- [ ] Resize to 1024×680 minimum and common sizes 1280×720, 1366×768, 1920×1080, 2560×1440;
      confirm sidebar/inspector/dock handles remain usable and pages do not paint under the
      inspector. Specifically confirm rc.3 fixes on Research Corpus, Security Review and Virtual
      Firmware Lab at 1280×720/1366×768 (controls/tabs reachable, no clipped captions).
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
   between two copies, verify global search Ctrl+Shift+F returns scoped results and navigates;
   test Research tabs and narrow-width layout with/without firmware list entries.
4. **Ghidra**: with a compatible local Ghidra configured, run a batch, cancel a slow batch,
   close the image during a batch, reopen; verify no orphan Java processes remain.
5. **Virtual lab/campaign**: run a trusted OVMF owner-lab experiment; pause/resume/cancel; verify
   cleanup, trust refusal for copied OVMF without explicit flag, dossier inspection.
6. **Forensics/cases**: create a template case, add evidence/hypothesis/finding links, export a
   metadata-only bundle, verify/tamper/inspect, import into a new corpus, verify history.
7. **Backup/restore**: create workspace backup, verify, restore into a new directory, reopen
   restored project/corpus; confirm an existing target is refused and original workspace files
   are unchanged.
8. **Interop exchange**: validate/convert legacy and telemetry fixtures via CLI above; optionally
   import a real HardwareScope export into an isolated corpus and confirm duplicate suppression.
9. **Settings/exports**: change theme/language/layout widths; export JSON/HTML/CSV report and
   evidence bundle; confirm no silent overwrite; confirm AI settings require explicit loopback
   endpoint and no data is sent without pressing Send.
10. **Shutdown**: close while a background job runs; reopen; confirm no crash, stale result or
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

Run `python3 tools/generate_romanian_review.py`; this writes
`.artifacts/rc3/romanian-review-rc3.csv` and `-summary.json` locally (see
`docs/romanian-review-rc3.md`). The table has **389** prioritized rows, all `unreviewed`, with the
8 new rc.3 messages sorted first in their groups. Every row remains `unreviewed` until a native
speaker edits it. After editing `translations/firmwareScope_ro.ts`, rebuild the `.qm` with Qt
`lrelease` and run `python3 tools/check_localization.py translations/firmwareScope_ro.ts
translations/firmwareScope_ro.qm`.

## 6. External HardwareScope and distribution gates

- HardwareScope 0.10.0 live acceptance used the pinned read-only artifact (source commit
  `428ef9d`, binary SHA-256 `762910de…1ee733e`, archive SHA-256 `087574bf…9eab44a`). FirmwareScope
  converted documents validate identically in both implementations; external Rust mismatches
  (exact binary64 parsing, underflow rejection, malformed legacy acceptance, legacy conversion
  payload shape, telemetry validation and telemetry exporter empty units/name/limit defect) require
  coordinated HardwareScope fixes before live telemetry acceptance or full cross-validator parity.
  ACPI/SMBIOS live export required unprivileged permissions unavailable on this host; fixtures
  covered those categories.
- Project license selection, production signing key, public upload/GitHub release, repository
  publication and third-party redistribution decisions remain owner-only and are **not done**.
