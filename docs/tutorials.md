# Practical Tutorials (Synthetic and Authorized Inputs Only)

All tutorials use clearly labelled synthetic data or read-only authorized local inputs. Never flash experimental firmware onto physical hardware. Commands assume a Release binary `build/release/firmwareScope`; substitute your path as needed. No tutorial requires network access, an account, proprietary firmware or AI.

## Tutorial A — Inspect a firmware artifact and generate a static report

```sh
build/release/firmwareScope workspace demo --output /tmp/opencode/fs-demo-a --json
build/release/firmwareScope inspect /tmp/opencode/fs-demo-a/synthetic-demo-firmware.fv --json > /tmp/opencode/demo-inspect.json
build/release/firmwareScope report /tmp/opencode/fs-demo-a/synthetic-demo-firmware.fv --format html --output /tmp/opencode/demo-report.html
```

Open the project `/tmp/opencode/fs-demo-a/synthetic-demo.fsproj` in the GUI, select a node in Firmware Explorer, then inspect its metadata/evidence in the right inspector. The synthetic firmware volume contains labelled synthetic sections only; `inspect` output records SHA-256, detection/evidence, parser version, structure nodes and explicit limitations. No code from the sample is executed.

## Tutorial B — Compare two firmware revisions

Use two authorized read-only images (or create two synthetic demo workspaces and use their `synthetic-demo-firmware.fv` files). In the GUI open both images, choose them in **Binary Compare** and press **Compare versions** for a summary of what changed. For the evidence, run the raw comparison or select a structural difference row and use **Reveal in tree/Hex** to inspect the evidence. From the CLI:

```sh
build/release/firmwareScope compare OLD.fv NEW.fv --summary
build/release/firmwareScope compare OLD.fv NEW.fv --structural --json > /tmp/opencode/struct-compare.json
build/release/firmwareScope impact --semantic /tmp/opencode/struct-compare.json --old-label R2 --new-label R3 --json > /tmp/opencode/impact.json
```

Confirm the output labels observed structural/metadata differences separately from potential functional relevance and limitations; differences never prove vendor intent, security fixes, vulnerability or hardware compatibility.

## Tutorial C — Inspect an embedded filesystem and export an SBOM

```sh
build/release/firmwareScope embedded-analyze /tmp/opencode/vendor/openwrt/rootfs.img --json > /tmp/opencode/embedded.json
build/release/firmwareScope sbom IMAGE.bin --format spdx --output /tmp/opencode/image.spdx.json
```

The first command parses bounded embedded structure/Linux metadata read-only; it does not mount or execute the filesystem. The SBOM command creates SPDX 2.3 or CycloneDX 1.5 metadata; component references and identifications retain evidence/confidence and never imply vulnerability applicability or a license conclusion. Extraction (GUI **Extract embedded…** / `extract-embedded`) requires an explicit destination, refuses traversal/symlinks/overwrites and never executes extracted content.

## Tutorial D — Build and run a trusted owner-authored UEFI app in the isolated lab

Requires local optional QEMU, trusted OVMF and MinGW-w64. Never use untrusted firmware.

```sh
build/release/firmwareScope lab tools --json
build/release/firmwareScope lab build --kind lab-app --workspace /tmp/opencode/fs-lab-d --variant reference --json
build/release/firmwareScope lab profile create --workspace /tmp/opencode/fs-lab-d --name "OVMF demo" --id ovmf-demo \
  --code /usr/share/OVMF/OVMF_CODE_4M.fd --vars /usr/share/OVMF/OVMF_VARS_4M.fd \
  --variant reference --expected FSLAB:DONE:0 --output /tmp/opencode/fs-lab-d/profile.json --json
build/release/firmwareScope lab run --workspace /tmp/opencode/fs-lab-d --profile /tmp/opencode/fs-lab-d/profile.json --json
```

The fixed invocation uses `q35`/`tcg`, no network/USB/host sharing/passthrough/display, read-only code/ESP copies and a private variable-store copy. Results record markers, QMP events, guest ACPI/SMBIOS/memory/NVRAM summaries and `processCleanedUp`. Virtualization is not an absolute security boundary.

## Tutorial E — Repeatable virtual experiment campaign

```sh
build/release/firmwareScope campaign create --workspace /tmp/opencode/fs-lab-d --profile /tmp/opencode/fs-lab-d/profile.json \
  --id demo-campaign --name "Synthetic campaign" --variant reference:reference:1:256:2 --variant instrumented:instrumented:1:256:1 \
  --max-concurrency 1 --memory-budget-mib 1024 --timeout-budget-ms 120000 --json
build/release/firmwareScope campaign run --workspace /tmp/opencode/fs-lab-d \
  --campaign-dir /tmp/opencode/fs-lab-d/campaigns/demo-campaign --concurrency 1 --json
build/release/firmwareScope campaign regression --campaign-dir /tmp/opencode/fs-lab-d/campaigns/demo-campaign --json
```

The second reference repeat may be served from the deterministic cache (`cached=true, executed=false`) only if complete and untruncated. Regression output separates configuration differences, semantic marker/phase/ACPI/SMBIOS differences, nondeterministic timing differences, failures and cache reuse; it never calls a changed virtual observation a firmware defect.

## Tutorial F — Import hardware metadata and create an investigation

```sh
build/release/firmwareScope workspace demo --output /tmp/opencode/fs-demo-f --json
build/release/firmwareScope corpus create /tmp/opencode/fs-corpus-f
build/release/firmwareScope observation import --corpus /tmp/opencode/fs-corpus-f --input tests/fixtures/interop/hardware_observation.json --json
build/release/firmwareScope case create --corpus /tmp/opencode/fs-corpus-f --id demo-case --title "Synthetic case" \
  --description "Synthetic metadata-only investigation" --status open --template firmware-revision-review --json
build/release/firmwareScope case add-evidence --corpus /tmp/opencode/fs-corpus-f --case demo-case --evidence-id ev-1 \
  --kind observation_summary --domain synthetic_fixture --title "Synthetic observation" --observation SHA_FROM_IMPORT --json
```

The exchange fixture is metadata-only and synthetic; platform observations are compared with explicit domain separation. Add hypotheses/findings/links only as analyst-authored interpretation; missing/redacted evidence stays unavailable.

## Tutorial G — Redact, sign with ephemeral test key and verify a bundle

```sh
openssl genpkey -algorithm ED25519 -out /tmp/opencode/demo-test-key.pem
openssl pkey -in /tmp/opencode/demo-test-key.pem -pubout -outform DER | sha256sum
build/release/firmwareScope case bundle export --corpus /tmp/opencode/fs-corpus-f --case demo-case \
  --output /tmp/opencode/demo-case-bundle.json --title "Synthetic portable bundle" --redact --redact-notes \
  --sign-key /tmp/opencode/demo-test-key.pem --signer demo-test --json
build/release/firmwareScope case bundle verify /tmp/opencode/demo-case-bundle.json --json
build/release/firmwareScope case bundle inspect /tmp/opencode/demo-case-bundle.json --json
```

Replace the public-key digest with the actual SHA-256 you observed and add `--trusted-key-sha256 DIGEST --require-trusted-signer` to test explicit trust. Without that list the signature can be `valid` while signer status is `unknown`; this is intentional. Never commit private keys; the repository contains none.

## Tutorial H — Back up a research workspace and restore separately

```sh
build/release/firmwareScope workspace backup --output /tmp/opencode/fs-backup-h \
  --project /tmp/opencode/fs-demo-a/synthetic-demo.fsproj --corpus /tmp/opencode/fs-demo-a/synthetic-demo-corpus --json
build/release/firmwareScope workspace verify /tmp/opencode/fs-backup-h --json
build/release/firmwareScope workspace restore /tmp/opencode/fs-backup-h /tmp/opencode/fs-restored-h --json
build/release/firmwareScope workspace health --project /tmp/opencode/fs-restored-h/project.fsproj \
  --corpus /tmp/opencode/fs-restored-h/corpus --verify-digests --json
```

The backup includes metadata databases and manifest digests only; firmware bytes are not copied. Restore never overwrites the source/backup and writes to a new directory. Relink image paths if you move the original firmware files.
