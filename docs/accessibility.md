# Accessibility, High-DPI and Manual Desktop Checklist

## 1.0.0-rc.3 accessibility/usability fixes

- Reviewed all 69 rc.2 offscreen captures and fixed only demonstrated narrow-width defects:
  Research Corpus (corpus/filter/provenance controls, responsive left pane, compact tab strip),
  Security Review (caption no longer clipped by fixed-height panel), and Virtual Firmware Lab
  (workspace/source rows, responsive status pane, compact tabs, full-width wrapped build
  explanation). All 14 views/69 captures were re-rendered for rc.3 with 0 QML warnings at
  1280×720, 1366×768, 1920×1080, 2560×1440 and 1.25/1.5/2.0 scales.
- The constant-model/positioner Qt 6.4.2 layout hardening is preserved; Qt 6.4.2 container stress
  (1000/1000 targeted + 98/98 full-suite: 96 scripted + 2 extra) passed with the QML warning
  gate, including page navigation during concurrent background analyses.
- Physical keyboard-only, screen-reader, multi-monitor and real HiDPI acceptance remain
  owner-manual (`docs/owner-acceptance-kit-rc3.md`).

## 1.0.0-rc.2 accessibility/usability fixes

- Rendered offscreen QML screenshots at 1280×720, 1366×768, 1920×1080, 2560×1440 and 1.25/1.5/2.0 scale factors exposed and fixed: ACPI summary label/control overlap (wrapping `Flow`, elided table/detail header captions at narrow widths), Embedded controls/stat clipping (wrapping controls and horizontally scrollable three-pane workspace, hide secondary captions on narrow widths), Ghidra action/batch/history control overflow (wrapping `Flow` rows, vertically scrollable page, responsive left pane and comparison list), and page overflow painting under the inspector (central `clip`).
- Qt 6.4.2 layout engine crash hardening (constant `Repeater` models or plain positioners; no dynamic delegates inside layout-owned containers) is also an accessibility/stability requirement for future QML changes. New Ghidra detail-selection and batch cancel/close/reopen lifecycle tests run under the QML warning gate.
- These rendered checks are offscreen virtual displays, not physical keyboard-only/screen-reader/multi-monitor/HiDPI acceptance. The owner manual acceptance kit is `docs/owner-acceptance-kit-rc2.md`; every physical check remains delegated to the owner.


## 1.0.0-rc.1 accessibility updates

- Global search overlay opened with Ctrl+Shift+F: accessible search text/scope controls, Esc closes, Tab focus order, exact/substring text badges (not color-only), result rows exposed as ListItem with names; onboarding overlay uses native focusable buttons/check label, Esc/Continue offline, no color-only status; back/forward navigation accessible top-bar buttons + Alt+Left/Right history; workspace backup/health panel uses textual state/errors/warnings; template selector labeled.
- Offscreen QML warning-gate tests include onboarding/search/workspace/template/navigation workflow. Physical keyboard-only traversal, screen-reader announcements, multi-monitor, real dialog focus and 100/150/200% HiDPI remain manual acceptance (not automated claims).



## 0.7.0 accessibility notes (Research workspace)

- The Research page uses native controls for corpus selection/creation, queries, evidence lists, filters, dossier authoring/export/inspection and textual node/result lists; the knowledge graph reuses the native `RelationshipGraphView` and its accessible node-list pattern. Offscreen QML warning tests exercise the page/workflow; physical desktop, screen-reader and HiDPI checks remain manual with no automated certification.


## 0.6.0 accessibility notes (new workspaces)

- Embedded & Filesystems page uses native Qt Quick text/list controls, explicit focusable buttons and a filterable node/content list; evidence detail and extraction/sidecar status use plain text wrapping. Graph/Relationship and Security Inventory additions expose textual summaries alongside visual controls. Reports bundle controls are standard keyboard-focusable TechButtons.
- Offscreen QML tests exercise the new page and workflows for QML warnings; physical desktop/screen-reader, manual keyboard navigation across native dialogs and display scaling remain manual checklist items and are not claimed as automated.


FirmwareScope uses native Qt Quick controls and a native painted graph/hex surface. Automated
offscreen tests cover keyboard navigation, textual alternatives for painted views, plain-text
rendering of untrusted firmware strings and layout behavior; physical desktop accessibility remains
a manual review item and is not claimed as automated verification.

## Implemented accessibility features

- Native controls (`TechButton`, `TextField`, `ComboBox`, `CheckBox`, `Slider`, `ScrollBar`) with
  explicit keyboard focus, Enter/Space activation and visible focus styling.
- Keyboard shortcuts documented in Settings (also reachable with `F1`): open, close tab, switch
  image tab, Explorer, Hex, Knowledge, Assistant, Relationships, refresh baseline, workspace page
  cycling and tree navigation/expansion.
- Relationship and dependency graphs have an accessible textual node list with provenance,
  confidence, edges and double-click expansion; solid versus dashed edges and confirmed versus
  inferred/tool interpretation labels are textual as well as visual.
- Firmware-derived strings, labels, pseudocode and notes are rendered as plain text (not HTML),
  with escaping in exported HTML/PDF contexts.
- Explicit empty, running, failed, cancelled, unsupported and truncated states; progress is exposed
  in the Jobs dock with filterable history.
- Layout presets store bounded sidebar/inspector/dock dimensions locally; reset restores defaults.
  The interface uses scalable Qt text/layout metrics and was tested offscreen at normal and 1.5×
  scale factor in earlier milestones.
- Colors also carry labels (status text, edge dash style, confidence terms), so color is not the
  only signal for confirmed vs inferred evidence.

## Manual desktop checklist (not yet performed in this environment)

Run on a physical Linux desktop session with the packaged or user-space binary:

1. Start with `QT_SCALE_FACTOR=1.0`, `1.5` and `2.0` on a HiDPI display; verify no clipped labels,
   splitter handles remain usable and dialogs fit the screen.
2. With Orca (or another screen reader), focus each page and verify control names/roles, jobs dock
   progress/error announcements, dialogs, the relationship graph textual list and citation links.
3. Keyboard-only traversal: Tab/Shift+Tab through sidebar, work area, inspector, dock and dialogs;
   confirm visible focus, no traps, Escape closes dialogs and `F1` opens shortcut help.
4. High-contrast / light and dark themes; verify focus rings, warning/error states and selected
   graph nodes remain distinguishable without color alone.
5. Native open/save dialogs, overwrite confirmation and cancellation paths on the target desktop
   environment (GTK/KDE/X11/Wayland).
6. Screen-magnifier and reduced-motion preferences; check wheel/drag graph panning and no
   animation-dependent actions.
7. Verify Java/Ghidra/llama-server optional workflows remain clearly labeled unavailable when not
   installed; never imply a tool or AI result was verified when it was skipped.

Record desktop/version, scale factor, assistive technology, exact steps and outcomes before making
accessibility compatibility claims.

## 0.5.0 accessibility notes (new panels)

- Project tabs and image tabs are keyboard/click selectable; each project tab has an explicit close control and width-capped eliding label. The project strip is visible only when a project tab is open.
- ACPICA/AML, Security Inventory, Components & SBOM, semantic comparison and Ghidra batch panels use native text labels, high-contrast theme colors, bounded scrollable lists and explicit empty/error state text. Ghidra batch module rows expose selected/state text in addition to color, and tables report explicit truncation limits.
- Physical desktop, screen-reader, HiDPI and native dialog verification for these additions remains part of the manual checklist above and was not performed automatically.
