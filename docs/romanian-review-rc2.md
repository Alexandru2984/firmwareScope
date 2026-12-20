# Romanian Localization Review Support (1.0.0-rc.2)

## Status

- `translations/firmwareScope_ro.ts` / `.qm`: **6,542 messages complete (0 unfinished)**, all
  source placeholders/newlines preserved by `tools/check_localization.py`.
- Translation quality is **NOT** certified. Translations are machine-assisted/drafted; no
  native-speaker review has been performed in this milestone. No reviewer, acceptance signature
  or linguistic approval is claimed.

## Review package

`tools/generate_romanian_review.py` extracts a prioritized, grouped review table from the real TS
catalog without altering it. The local (gitignored) outputs produced for this candidate are:

- `.artifacts/rc2/romanian-review-rc2.csv` — 389 rows (45 per group except two smaller groups),
  UTF-8 BOM CSV columns: `review_id, priority_group, group_title, context, ui_location,
  source_en, translation_ro, placeholders, review_status, owner_suggestion`.
- `.artifacts/rc2/romanian-review-rc2-summary.json` — schema
  `firmwarescope.romanian-review-guide.v1`, catalog path, counts per group, and explicit
  `reviewStatus: unreviewed-by-native-speaker`.

Every row is initialized `review_status=unreviewed` and `owner_suggestion` empty. Priorities:

| Group | Focus | Matching source messages | Included rows |
| --- | --- | ---: | ---: |
| `onboarding_navigation` | First-run onboarding, demo workspace, navigation, settings | 2,344 | 45 |
| `destructive_warnings` | Delete/remove/refuse/overwrite/cancel warnings | 260 | 45 |
| `trust_verification` | Signature/integrity/trust/verification states | 795 | 45 |
| `error_diagnostics` | Errors, failures, limits, diagnostics | 587 | 45 |
| `firmware_analysis` | UEFI/ACPI/AML/executable/embedded terminology | 1,028 | 45 |
| `virtual_lab` | Isolated virtual laboratory/campaign restrictions | 248 | 45 |
| `investigation_forensics` | Cases/evidence/hypotheses/findings/reports | 214 | 45 |
| `privacy_redaction` | Privacy/redaction/secret/loopback AI boundary | 34 | 34 |
| `backup_restore` | Workspace health/backup/verify/restore wording | 40 | 40 |

The grouping uses keyword searches and is a starting point; reviewers should also inspect
unmatched catalog entries. Rows deliberately retain context names (e.g. `Main`, `SettingsPage`,
`WorkspaceTools`) so a reviewer can locate the UI element.

## Reviewer workflow

1. Open the local CSV (e.g. LibreOffice) and filter one `priority_group` at a time.
2. For each row compare `source_en`, `translation_ro`, placeholders and the UI location. Mark
   `review_status` (`unreviewed`, `needs-change`, `approved`) and write a concrete Romanian
   correction in `owner_suggestion`; never remove/alter placeholders (`%1`, `%2`, HTML tags).
3. Apply approved edits to `translations/firmwareScope_ro.ts`, rebuild `.qm` with
   `lrelease translations/firmwareScope_ro.ts -qm translations/firmwareScope_ro.qm`, run
   `python3 tools/check_localization.py ...`, and re-run the application at `ro` locale.
4. Keep the completed CSV local unless the owner chooses to share it.

## Limitations

- No native speaker has reviewed these terms; technical terms (e.g. AML, GUID, NVRAM, SBOM) may
  intentionally remain English in the catalog.
- Automated checks verify structure/placeholders, not grammar, diacritics, register or clipping of
  long Romanian strings in the physical UI.
