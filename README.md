# Affectra SBOM upload

Uploads the SBOMs your build produces to [Affectra](https://affectra.eu), into the
release they describe. You name the release by **product**, optionally a **variant**,
and **version**. Whatever does not exist yet is created, so a new version needs no
setup. Re-running a job is safe: uploading the same file again changes nothing.

## Quick start

With trusted publishing, which needs no secret. An admin of your organization trusts
the repository once, under **Trusted publishers** in Affectra.

```yaml
on:
  push:
    tags: ["v*"]

permissions: {}

jobs:
  sbom:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write # lets the job prove to Affectra which repository it runs in
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      # ... build, and write your SBOMs (Syft, cdxgen, Yocto, ESP-IDF, ...)
      - uses: affectra/upload-sbom@40b36514d359dd8395a41f2f5c1b724f78a5aa3a # v2.5.0
        with:
          organization: acme
          product: Gateway
          version: ${{ github.ref_name }}
          sbom: build/sbom/*.cdx.json
```

This uploads to the hosted service, `https://api.affectra.eu`. For your own Affectra
instance, add `url:` with its API address.

Required inputs:

| Input | |
|---|---|
| `organization` | Your organization's slug, as in its URLs |
| `product` | Product name. Created if missing |
| `version` | Release version. Created if missing |
| `sbom` | Files to upload, one path or glob per line |

### A firmware SBOM and an AI BOM

A release that ships a machine learning model can have the model's AI BOM (CycloneDX
ML-BOM, or SPDX 3 with the AI and Dataset profiles) next to the firmware SBOM. Both are
SBOMs to this action: list them in `sbom`, one per line, and they go to the same release.

```yaml
      - uses: affectra/upload-sbom@40b36514d359dd8395a41f2f5c1b724f78a5aa3a # v2.5.0
        with:
          organization: acme
          product: Door camera
          version: ${{ github.ref_name }}
          sbom: |
            build/sbom/firmware.cdx.json
            build/sbom/person-detect.aibom.cdx.json
```

Affectra shows the model card, the datasets and the models it was derived from on the
release's **AI models** tab.

### A signed model

To show that the shipped model is the one you trained, sign the trained model's files
with OpenSSF model signing (`model_signing`, 1.0 or later) in the workflow, keyless with
the job's OIDC token, and pass the signature as `model-signature`. It goes to the same
release after the SBOMs and the build provenance. Affectra takes whole files hashed with
SHA-256 (the default), up to 1024 files and 1 MiB per signature.

```yaml
    permissions:
      contents: read
      id-token: write
    steps:
      # ... train or download the model into build/model ...
      - run: |
          pip install model-signing==1.1.1
          model_signing sign sigstore --use_ambient_credentials --signature build/model.sig build/model
      - uses: affectra/upload-sbom@v2
        with:
          organization: acme
          product: Door camera
          version: ${{ github.ref_name }}
          sbom: |
            build/sbom/firmware.cdx.json
            build/sbom/person-detect.aibom.cdx.json
          model-signature: build/model.sig
```

Affectra lists the signed files on the release's **Artifacts** tab, "Model files, signed by"
this workflow, and links them to the model in the AI BOM by digest.

### A system made of other releases

A machine is often several releases: container images, an OS image, firmware, a model,
each built and versioned on its own. Upload each as its own product, then name them as
the parts of the machine's release with `parts`, one `product[/variant]@version role [name]`
per line. The role is `image`, `os`, `firmware`, `model`, `agent` or `other`. Affectra then
shows the parts' findings on the machine's release and writes a system BOM that links
their SBOMs.

```yaml
      - uses: affectra/upload-sbom@v2
        with:
          organization: acme
          product: Robot
          version: ${{ github.ref_name }}
          sbom: build/sbom/host.cdx.json
          parts: |
            robot-backend@${{ github.ref_name }} image backend
            robot-bridge@${{ github.ref_name }} image
            motor-firmware/rev-b@2.1 firmware motor board
```

The parts go last, after the uploads, and replace the release's list of parts. Each part
must already be in Affectra, so run their uploads first, for example in earlier jobs.

### Keep the evidence receipts

For each SBOM, Affectra answers with a signed receipt that it recorded the file. The action
writes each receipt to a JSON file and lists the paths in `evidence-receipts`. Keep them
outside Affectra, for example with the build:

```yaml
      - uses: affectra/upload-sbom@v2
        id: affectra
        with:
          organization: acme
          product: Gateway
          version: ${{ github.ref_name }}
          sbom: build/sbom/*.cdx.json
      - uses: actions/upload-artifact@v4
        if: steps.affectra.outputs.evidence-receipts != ''
        with:
          name: affectra-evidence-receipts
          path: ${{ steps.affectra.outputs.evidence-receipts }}
```

GitHub deletes artifacts after their retention period, 90 days by default. To keep receipts
longer, attach them to the release or store them in your archive. A receipt names your
organization; anyone who can read the repository can download its artifacts.
[Match-time evidence](https://docs.affectra.eu/guides/match-time-evidence/) explains what a
receipt proves.

## Documentation

Everything else is in the Affectra documentation:

- [Upload SBOMs from GitHub Actions](https://docs.affectra.eu/guides/upload-github-actions/):
  trusted publishing, API keys, variants, signing, build provenance, model signatures, build
  configs, errors.
- [Inputs and outputs](https://docs.affectra.eu/reference/upload-sbom/): every input
  and output of this action.
- [AI models and datasets](https://docs.affectra.eu/guides/ai-models/): AI BOMs, and
  finding the releases that ship a model or were trained on a dataset.

## Development

`action.yml` runs `upload.sh` (bash, curl, jq; cosign for `sign: true`). CI runs `shellcheck upload.sh test/run.sh` and `test/run.sh`
(upload.sh against a fake server in `test/fake_server.py`; needs python3).
Without `api-key`, the script fetches the job's OIDC token from
`$ACTIONS_ID_TOKEN_REQUEST_URL` (fresh for each file, since tokens are short-lived).
The end-to-end test against a running Affectra stack is in the Affectra repository's
`e2e` job, which uses this action from `main`.

The Affectra documentation renders the inputs and outputs from a copy of `action.yml`
at a release tag (`just docs-sync-action <tag>` in the Affectra repository), so change
an input's description here and tag a release for the docs to pick it up.

Releasing: tag `v1.2.3` and push it, then move the major tag for a final release
(`git tag -f v1 && git push -f origin v1`). Never move a version tag. Breaking
changes to inputs or outputs need a new major version (`v2`).
