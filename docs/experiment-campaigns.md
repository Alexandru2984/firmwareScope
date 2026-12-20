# Isolated Experiment Campaigns and Regression Matrices (0.9.0)

## 1.0.0-rc.3 verification status

Isolation/trust/campaign semantics are unchanged. rc.3 real sequential QEMU/OVMF phases were run
before/after the paced 20-minute standard endurance workload, and real legacy conversion +
virtual-laboratory metadata exchange was re-verified against the pinned HardwareScope 0.10.0
artifact in isolated scratch stores (`docs/qualification-rc3.md`,
`docs/hardwarescope-contract-handoff-rc3.md`). No KVM/other arch/network/USB/passthrough/host
sharing/physical hardware claim was added.

## 1.0.0-rc.2 verification status

Campaign isolation restrictions and cache/regression semantics are unchanged from 0.9.0/rc.1. rc.2 real acceptance ran both sequential QEMU/OVMF phases before/after the 20-minute standard endurance workload (see `docs/endurance-rc2.md`/`docs/checkpoint.md`), and the interop acceptance used an actual isolated QEMU/OVMF experiment result to export a real `virtual_laboratory_observation` consumed by HardwareScope 0.10.0. No KVM/other arch/network/USB/passthrough/host sharing/physical hardware claim.

## 1.0.0-rc.1 verification status

Campaign implementation/isolation restrictions are preserved unchanged. Release candidate real QEMU 10.2.1/system OVMF 2025.11 acceptance re-verified reference/instrumented runs, campaign creation with 3 experiments (2 executed + 1 cache hit), regression classification (1 configuration + 1 semantic difference, 0 observed regressions, 0 failures), explicit trust block/allow and timeout cleanup (3,324 ms, `timed_out`, `processCleanedUp=true`). Workspace backup intentionally excludes external lab workspace/campaign files unless indexed into corpus metadata; see limitations. No KVM/other arch/physical hardware claim.



FirmwareScope 0.9.0 orchestrates repeatable isolated QEMU/OVMF experiments across owner-trusted workspace builds through `src/lab/LabCampaign.{h,cpp}` and CLI `campaign ...` / QML Laboratory *Campaigns* tab. It preserves the 0.8.0 fixed non-networked QEMU isolation model: no arbitrary extra QEMU arguments, no network/USB/host-sharing/passthrough/display, no physical hardware, no firmware flashing, no privileged execution; profiles are still validated against system/local-build/explicit-user trust rules and imported profiles never authorize execution.

## Manifest and variants

`LabCampaignManifest` (`firmwarescope.lab.campaign.v1`, formatVersion 1) contains id, name, description, createdAt, a validated `baseProfile` (`firmwarescope.lab.experiment-profile.v1`), 1–8 bounded variants and resource limits. A variant (`label` unique safe token; `appVariant` `reference|instrumented`; validated `machine`/`acceleration`/`cpuModel`/entry mode tokens; `cpuCount` 1–16; `memoryMiB`; `repeats` 1–8; `timeoutMs`; optional metadata) defines the bounded variation from the base profile. Validation rejects unsafe/duplicate labels, invalid tokens, out-of-range counts/repeats/timeouts, too many variants/experiments, unbounded budgets and mismatched trusted artifacts. Storage paths reject symlinks/unsafe names; results/manifests are atomic no-clobber writes. `campaign create --profile` or `--manifest` writes `workspace/campaigns/<id>/campaign-manifest.json` and an initial result/plan file; refusal to overwrite existing campaign directories is tested.

## Budgets, scheduling, cancellation and recovery

`estimateLabCampaignResources` computes experiment count/repeats, peak memory, disk estimate and timeout budget, and `estimateFits*` flags. Missing/over-budget memory, timeout or disk budgets cause rejection **before any QEMU launch** (real tests use `exceeds configured budget` and verify no execution). `runLabCampaign` runs items with bounded `std::thread` concurrency (bounded by override/manifest and budget), deterministic cache-key inputs, per-item timeouts, optional pause/resume/stop controls, cancellation checking, and atomic `campaign-result.json` updates after each item. Every item records state (`queued`, `running`, `completed`, `failed`, `timed_out`, `cancelled`, `interrupted`, `skipped`), timing/phase/marker/ACPI/SMBIOS/NVRAM summary, configuration, cache provenance and warnings; failures are reported honestly, never counted as success.

`reconcileInterruptedCampaign` repairs a crashed/abnormally terminated campaign by marking previously running/queued items `interrupted`, setting campaign state `interrupted`/`ok=false` and explaining why; it never kills unrelated host processes. Real timeout acceptance produced `state=timed_out`, `processCleanedUp=true` (3,340 ms in the latest Release acceptance). Unit tests cover cancellation/stale worker rejection, corrupt/partial cache refusal and PID cleanup inherited from the 0.8.0 lab lifecycle.

## Deterministic result cache

Cache keys (`labExperimentCacheKey`) are canonical SHA-256 over profile/artifact/QEMU-version/executable-hash/effective execution inputs; changing timeout, memory, CPU, QEMU version or code hash changes the key. Only **complete, untruncated, all-expected-markers-present** results are cacheable. Cache entries under `workspace/campaign-cache/<key>/` include result bytes, digest and metadata; `readLabExperimentCacheEntry` revalidates digest/schema and rejects tampered or incomplete entries. Cache hits are projected as `cached=true`, `executed=false`, `executionMode=cached`, with explicit provenance and note that the result is reused, **not a new execution**. Real acceptance run created 3 experiments (2 reference repeats + 1 instrumented), reported **2 executed + 1 cached** completed, and `campaign regression` preserved cache provenance.

## Regression matrix and campaign comparison

`analyzeLabCampaignRegression` (`firmwarescope.lab.campaign-regression.v1`) compares completed items against a deterministic baseline when available, separating configuration differences (changed application/config/memory/entry mode), semantic marker/phase/ACPI/SMBIOS observation differences, nondeterministic timing/serial byte differences, failed items, cached items and no-observed-difference cases. It reports `baselineAvailable`, baseline index, counts and limitations; a changed serial timing or virtual observation is **not** called a firmware regression/vulnerability. `compareLabCampaignResults` compares two campaign results' item metadata with the same conservative separation. Real acceptance regression summary: 1 cached item, 2 compared items, 1 configuration difference, 1 semantic difference (instrumented vs reference), 0 observed regressions, 0 failed experiments; synthetic CLI acceptance covers dry-run planning (0 executed), status listing and compare.

## CLI, QML and verification

CLI: `campaign create`, `campaign run [--dry-run] [--concurrency N] [--qemu PATH] [--corpus DIR] [--force-rerun] [--trust-user-firmware --trust-firmware REASON]`, `campaign status|list`, `campaign reconcile`, `campaign regression`, `campaign compare`. Runs can index campaign metadata/results into a corpus (schema v3 `experiment_campaigns`/`campaign_experiment_links`), and the research graph adds `experiment_campaign` nodes and `contains_experiment` edges (including placeholders for recorded experiment IDs). QML Laboratory *Campaigns* tab creates/plans/runs/reconciles campaigns through background `laboratory` jobs; `tst_gui` `investigationWorkspaceAndCampaignWorkflow` covers creation, dry-run planning and reconciliation.

`tools/run_real_qemu_acceptance.py` extends the 0.8.0 acceptance workflow with campaign acceptance using local QEMU 10.2.1/system OVMF 2025.11/MinGW-w64; `tools/run_forensics_cli_acceptance.py` covers synthetic campaign validation/planning/status/regression/compare. Cache tamper/incomplete refusal and budget failures are covered by `tests/unit/test_forensics.cpp`.

Limitations: local real acceptance used QEMU 10.2.1 TCG x86_64 with trusted OVMF/lab fixtures only; no KVM/other architectures/physical hardware. Campaign scheduling/cancellation is bounded and unit-tested, but large-scale stress/performance under many concurrent QEMU processes was not performed. Cache reuse is valid only for identical recorded inputs/digests/QEMU executable; it does not establish conceptual/experimental repeatability across different hosts or firmware builds. Regression classification is deterministic metadata comparison and does not prove causal firmware change.
