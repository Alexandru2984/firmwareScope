# CLI Reference, Output Policy and Stability Contract

FirmwareScope is headless-capable: CLI subcommands run with `QCoreApplication` and never require a GUI/QML initialization, desktop session or network. JSON goes to stdout; human diagnostics/errors go to stderr. `--json` emits one machine-readable JSON object for success (stdout) and `{"ok":false,"error":"..."}` to stderr on failure. Never parse human-mode text for automation.

## Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | Success |
| 2 | Input/open/validation failure (missing/unsafe file, invalid document, refused overwrite target as input-side failure where applicable) |
| 3 | Analysis/experiment/forensics operation failed or returned unhealthy/diagnostic findings |
| 4 | Comparison could not complete |
| 5 | Output/export write failure, including no-clobber refusal without `--force` |
| 64 | Usage error (unknown command/option, missing required argument) |
| 130 | Cancelled by SIGINT/SIGTERM/pre-cancelled operation |

`workspace health` returns `0` only when inspection completes and `healthy=true`; completed inspection with findings returns `3` while still printing structured diagnostics. `workspace verify`/`restore` return nonzero for invalid/tampered backups or existing targets. Cancellation writes a structured error and exits `130`; partial results are not published.

## Command families and output schemas

The complete option help is printed by `firmwareScope --help` and command-family help (`interop`, `workspace`, `case`, `campaign`, etc.). All commands accept bounded arguments; paths are regular-file checked for sensitive reads, JSON outputs include `"tool"` (`name`, `version`, optional `parserVersion`) and a schema identifier.

| Family | Commands | Representative schemas |
| --- | --- | --- |
| Static analysis | `inspect`, `hash`, `strings`, `entropy`, `validate`, `compare`, `compare-exec`, `formats`, `embedded`, `embedded-analyze`, `extract-embedded`, `embedded-components`, `component-diff`, `deps`, `acpi`, `security`, `sbom`, `report` | `firmwarescope.cli.inspect.v1`, `firmwarescope.cli.compare.v1`, `firmwarescope.cli.acpi.v1`, etc. |
| Bundles/verification | `bundle export|inspect`, `verify cert|pkcs7|image`, `report`, `dossier export|inspect` | `firmwarescope.investigation-bundle.v1`, `firmwarescope.report.v1`, `firmwarescope.research-dossier.v1` |
| Research corpus | `corpus ...`, `research query`, `similar`, `function-compare`, `lineage`, `fs-diff`, `sbom-diff`, `source-match`, `graph`, `dossier` | existing 0.7/0.8 schemas preserved; corpus v3 additive fields |
| Virtual lab | `lab tools|ovmf|toolchain|source|build|build-compare|profile|run|status|recover|cancel|logs|replay|observe|correlate|export|compare|graph|dossier|corpus` | `firmwarescope.lab.*`, existing schemas preserved |
| 0.9 interop/forensics | `interop catalog|validate|export`, `observation import|export|list|show|convert`, `platform compare|resolve`, `impact`, `case ...` (incl. bundle), `campaign ...`, `evidence digest` | `firmwarescope.cli.*`, `firmwarescope.hardwarescope.exchange.v1`, `firmwarescope.platform.discrepancy-matrix.v1`, `firmwarescope.change-impact.v1`, etc. |
| 1.0 workspace/tools | `workspace demo|health|backup|verify|restore`, `search`, `case templates [--id ID]`, `case create --template ID|--template-file FILE`, `doctor --json` extended with dependency/forensics/lab data | `firmwarescope.workspace-health.v1`, `firmwarescope.workspace-backup.v1`, `firmwarescope.workspace-backup-result.v1`, `firmwarescope.workspace-backup-verification.v1`, `firmwarescope.workspace-restore-result.v1`, `firmwarescope.global-search.v1`, `firmwarescope.cli.case-templates.v1`, `firmwarescope.synthetic-demo-workspace.v1` |

`doctor --json` performs only local discovery/probes (no requests to remote hosts) and is safe for automated environment diagnostics.

## 1.0 compatibility policy

- Existing 0.7/0.8/0.9 CLI command names, option names and documented JSON fields in the above families remain compatible for the 1.0 series. Additive fields/schemas are allowed; removing/renaming fields or changing exit semantics requires a major-version/documentation migration.
- Schema identifiers are versioned (`*.v1`, `*.v2`, etc.). Experimental/opt-in gates are explicit (e.g., live AI eval env vars; `integration:real_ghidra_acceptance` skip 77); skipped/mock outcomes are not validation.
- JSON numbers are finite; string fields are bounded; arrays/collections have explicit caps. Human formatting/ordering may improve without breaking JSON consumers.
- CLI never executes imported firmware, never opens raw devices and never sends data to non-loopback endpoints. `--force` only permits overwriting explicit output files; it never bypasses workspace restore/import target no-clobber or trust checks.
- Use `tools/run_forensics_cli_acceptance.py` and documented tutorials as executable CLI examples. Shell commands in docs are examples for the user's terminal, not instructions for FirmwareScope to execute content.

## Determinism and locale

JSON output is deterministic for fixed inputs (sorted/ordered queries, canonical digests for evidence/interop). Human UI strings are localized; JSON schema keys/error codes remain stable ASCII identifiers. Timestamps, where recorded, are UTC ISO-8601 with explicit `Z`. Local path fields appear only where a user requested a path; share reports/bundles deliberately as they may contain local metadata unless redacted.


## 1.3.0-dev `dev` commands

`firmwareScope dev <template|workspace|toolchain|build-profile|build|artifact|
validation-profile|validation|corpus> ...` provides the headless Development Studio workflow with
`--json` output and the same bounded exit codes (`0,2,3,4,5,64,130`). Commands include template
list/preview; workspace create/open/inspect/authorize/deauthorize/search/report; toolchain
inspect/register/list/validate; build-profile save/list/show; controlled build run/history/show/
compare; artifact list/inspect; validation-profile create/save/list/show; validation run/history/
show/compare; and metadata-only corpus index. Unknown options/subcommands fail with usage code 64
without executing anything; unauthorized builds fail preflight with code 3 and structured
`preflight_authorization_required` diagnostics. `tools/run_development_acceptance.py` is the
end-to-end CLI acceptance gate (skips with 77 when optional real tools are absent). See
`docs/development-studio.md` for the complete command list and JSON schemas.


## 1.4.0-dev architecture and matrix commands

`dev arch list [--workspace DIR] --json` reports architecture capability records; `dev platform list
[--workspace DIR] --json` reports virtual platforms; `dev toolchain inspect` includes `edk2Readiness`.
`dev matrix plan --workspace DIR --spec FILE --json`, `dev matrix run --workspace DIR --matrix ID
[--cache] [--concurrency N] --json`, `dev matrix show|list|compare ...` manage persistent bounded build
matrices. `dev validation-matrix plan|run|show|list|compare` manage isolated validation matrices.
`dev validation-profile create` accepts `--architecture` and `--platform`. Unsupported/unavailable items
are explicit states, never success; run returns non-zero for failed/partial/cancelled matrices. Spec JSON
is bounded (512 KiB, 1–64 items, concurrency 1–4); unknown options exit 64.

## 1.5.0-dev firmware intelligence commands

`firmwareScope intel analyze <image> [--workspace DIR] [--component-db FILE] [--advisory-db FILE]
[--rules FILE] [--format json|html] [--output FILE [--force]] [--sbom spdx|cyclonedx --sbom-output
FILE [--force]] [--max-nodes N] [--max-depth N] [--max-findings N] [--max-input-bytes N]
[--timeout-ms N] [--enable-rule ID]... [--disable-rule ID]... [--no-entropy] [--no-binary]
[--no-heuristics] [--json]` ingests a regular non-symlink image into a project-local workspace,
prints text or a JSON envelope containing deterministic analytical snapshot/cache metadata, or
writes JSON/HTML reports and validated SBOMs atomically with no clobber unless `--force`.

`intel report|findings|sbom|preview (<image>|<sha256>|<cache-key>)` operate on a fresh/cached
analysis or stored history. `intel compare <baseline> <target>` analyzes/caches both and persists a
deterministic comparison; `intel list|show|comparisons|show-comparison|rules` inspect history,
persisted comparisons and built-in/custom rule metadata. Exit codes remain 0/2/3/4/5/64/130
(ok/input/analysis/compare/export/usage/cancelled). Bounded option validation rejects malformed
integers/options; unsupported/partial formats are reported as structured warnings/status, not
simulated successes. All temporary snapshot directories are project-local owned `intel-*` dirs
cleaned automatically.


## 1.6.0-dev UEFI, Ghidra, forensics, graph and semantic commands

`intel uefi (<image>|<sha256>|<cache-key>) [--workspace DIR] [--output FILE [--force]] [--json]`
prints structured UEFI volumes/modules/sections/Depex/boot stages/vendor structures from a fresh or
stored analysis (`firmwarescope.cli.intel.uefi.v1`).

`intel graph [(<image>|<sha256>|<cache-key>)] [--workspace DIR] [--investigation ID]
[--include-annotations] [--query TEXT] [--kind KIND] [--no-inferred] [--max-nodes N]
[--format json|dot] [--output FILE [--force]] [--json]` builds a bounded deterministic graph
(default 420 nodes/preview max 2000, hard caps/truncation warnings) for an analysis or investigation
evidence (by SHA-256/cache key); JSON nodes/edges/layout/limitations or Graphviz DOT export.

`intel semantic-diff <baseline> <target> [--workspace DIR] [analysis limit/dataset/rule options]
[--format json|html] [--output FILE [--force]] [--json]` compares two images/SHA-256/cache keys and
returns `firmwarescope.semantic.intelligence-diff.v1` (structural changes, conservative review
checks, uncertain heuristic matches, limitations), also persisted in comparison results.

`intel ghidra (<image>|<sha256>|<cache-key>) --module <id|GUID|artifact-path> [--workspace DIR]
[--ghidra-dir DIR] [--timeout-ms N (1000..3600000)] [--analysis-timeout N (5..3600 s)]
[--no-cache] [--json]` re-verifies the source SHA-256/size, safely extracts a bounded PE32/PE32+
UEFI module payload, and invokes the isolated headless adapter. `ghidra-env [--ghidra-dir DIR]
[--json]` reports `available|unavailable|incompatible`; `ghidra-runs [--sha SHA]
[--snapshot-digest D] [--workspace DIR] [--json]` lists stored runs (host project paths/volatile
timing omitted). Unavailable/incompatible/unsupported/cancelled runs return non-zero with explicit
state JSON and never fabricate results; tool output is attributed interpretation.

Forensics workspace commands:
`intel investigations [--workspace DIR] [--json]`;
`intel investigation-create <title> [--description TEXT] [--workspace DIR] [--json]`;
`intel investigation-show <id> ...`;
`intel investigation-link <id> (<sha256>|<cache-key>) [--label TEXT] [--role ROLE] ...`;
`intel investigation-unlink <id> <cache-key> ...`;
`intel annotation-add <id> --text TEXT [--classification note|observation|hypothesis|conclusion|todo]
[--target-type TYPE] [--target-id ID] [--target-path PATH] [--author NAME] [--tags a,b]
[--event-time ISO-8601] [--workspace DIR] [--json]`;
`intel annotation-list <id> ...`; `intel annotation-remove <annotation-id> ...`;
`intel timeline <id> [--max-events N] [--workspace DIR] [--json]`;
`intel forensic-report <id> [--format json|html] [--output FILE [--force]] [--workspace DIR] [--json]`
writes deterministic forensic JSON/HTML separating immutable analytical evidence/digest, mutable
analyst annotations and volatile execution metadata. Evidence links verify SHA-256/snapshot digest
against stored analyses; timeline timestamps come only from parsed metadata or analyst dates.
