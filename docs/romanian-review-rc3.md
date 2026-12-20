# Romanian Localization Review Kit (1.0.0-rc.3)

Machine-assisted Romanian translations are structurally validated but **not linguistically
approved**. Native-speaker review remains an explicit owner gate; nothing in rc.3 claims
Romanian localization completeness.

## Current catalog state

- Catalog: `translations/firmwareScope_ro.ts` (`ro_RO`), compiled `translations/firmwareScope_ro.qm`.
- Gate: `python3 tools/check_localization.py translations/firmwareScope_ro.ts translations/firmwareScope_ro.qm` → **6,550 messages complete (0 unfinished), placeholders/newlines preserved**.
- rc.3 added 8 messages: `Graph` (Research tab label shortened to fit narrow panes), a case-bundle
  canonical-document mismatch error, and six formal legacy-conversion diagnostics/errors.
- These translations remain machine-assisted and require native review. No translation was
  marked approved.

## Prioritized review table (389 rows)

Generate the local CSV with:

```sh
python3 tools/generate_romanian_review.py
# writes .artifacts/rc3/romanian-review-rc3.csv and -summary.json (gitignored)
```

The generator extracts a bounded, prioritized owner-facing table from the real TS catalog:
**389 rows** (`RO-RC3-0001` … `RO-RC3-0389`, all `review_status=unreviewed`, `owner_suggestion`
blank). It covers nine priority groups: onboarding/navigation, destructive warnings, trust and
verification, error diagnostics, firmware analysis, virtual laboratory, investigation/forensics,
privacy/redaction, and backup/restore. Up to 45 rows per group are included, except the two
smaller privacy/backup groups.

rc.3-specific priority items are sorted first in their groups so they are easy to locate:

| Group | Source string (en) | Why prioritized |
| --- | --- | --- |
| `onboarding_navigation` | `Graph` | Replacement Research tab label chosen after screenshot review showed the previous label truncated/overflowing at 1280×720 |
| `investigation_forensics` | `Case bundle observation document does not match its canonical representation.` | New rejection path for tampered/mismatched bundle observation pairs |
| `error_diagnostics` | `Required legacy field is missing.` | Formal legacy conversion rejection |
| `error_diagnostics` | `Legacy field '%1' must be a JSON array.` | Formal legacy conversion type rejection |
| `error_diagnostics` | `Legacy field '%1' must be a JSON object.` | Formal legacy conversion type rejection |
| `error_diagnostics` | `Legacy numeric field '%1' must be a finite number.` | Formal legacy conversion numeric bounds |
| `error_diagnostics` | `Legacy qmpEvents entries must be strings or objects with a string event field.` | Formal legacy conversion QMP event validation |
| `error_diagnostics` | `Converted legacy document exceeds its size limit.` | Formal legacy conversion output bound |

## Reviewer workflow

1. Open `.artifacts/rc3/romanian-review-rc3.csv` in spreadsheet/editor (UTF-8 BOM for Excel).
2. Review `source_en` against `translation_ro`, checking UI context (`ui_location`,
   `priority_group`) and placeholder preservation listed in the `placeholders` column.
3. Enter proposed wording in `owner_suggestion` (or edit the TS directly only when authorized),
   then run `lrelease translations/firmwareScope_ro.ts -qm translations/firmwareScope_ro.qm`
   and `python3 tools/check_localization.py translations/firmwareScope_ro.ts translations/firmwareScope_ro.qm`.
4. Record reviewer identity/date separately when approving; this repository has no approval flag
   set and makes no native-review claim.

Physical desktop/keyboard-only/screen-reader/HiDPI acceptance also remains owner-manual; see
`docs/owner-acceptance-kit-rc3.md`.
