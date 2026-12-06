---
title: Verify release artifacts
description: Confirm the images and the agent tarball you are about to run were built by the Praxis release pipeline.
---

Do this before a deployment goes into service, and again after any upgrade.
Verification proves that what you are running came from the published source
through the published pipeline, rather than trusting a tag or a download page.

Everything here uses public artifacts. No account or credential is needed for a
public release.

## What a release publishes

Releases before `1.1.0` publish two container images, the first two below.
From `1.1.0` a release publishes three:

```text
ghcr.io/cytechlabs/praxis-backend
ghcr.io/cytechlabs/praxis-frontend
ghcr.io/cytechlabs/praxis-openbao
```

and, under the matching `agent-vX.Y.Z` tag, the fleet agent as signed tarballs.
The agent is never a container image.

Each release also attaches the agent checksums and their signature, and
`release-index.json`, which is the machine-readable record of the release:
source commit, every component, image digests, SBOM filenames, and the agent
artifact checksums. Releases before `1.1.0` attach one CycloneDX SBOM per image
and describe each image with one digest (index schema
`praxis.release-index/1`); those instructions still apply to older tags.

From `1.1.0` each image is one OCI index over a `linux/amd64` and a `linux/arm64`
image. The tag (`1.1.0`) resolves to the index for your platform; each platform
image also has its own immutable tag (`1.1.0-amd64`, `1.1.0-arm64`) and its own
digest. A release attaches six platform SBOMs, one per image and architecture,
named `sbom-<image>-<architecture>-<version>.cdx.json`, for example
`sbom-openbao-arm64-1.1.0.cdx.json`, and a `praxis.release-index/2` index. The
attestations sit at two levels:

| Digest | Build provenance | SBOM attestation |
|---|---|---|
| Each image index (three) | yes | no |
| Each platform image (six) | yes | yes |

## Tags move; digests do not

```text
ghcr.io/cytechlabs/praxis-backend:1.1.0                  a tag
ghcr.io/cytechlabs/praxis-backend@sha256:<64 hex chars>  a digest
```

`X.Y.Z` is not repointed once published. `X.Y` moves to the newest patch in that
line and `latest` moves to the newest stable release, so neither is a stable
description of what you are running.

**Deploy digests.** Verification anchors to a digest, and pinning one is what
makes a later verification meaningful.

## Verify an image

Resolve the digest without pulling the layers, then compare it against the
release index:

```sh
docker buildx imagetools inspect ghcr.io/cytechlabs/praxis-backend:1.1.0
```

Pull by digest and confirm the build provenance:

```sh
docker pull ghcr.io/cytechlabs/praxis-backend@sha256:<digest>

gh attestation verify \
    oci://ghcr.io/cytechlabs/praxis-backend@sha256:<digest> \
    --repo cytechlabs/praxis
```

Praxis signs with keyless GitHub OIDC attestations, so there is no public key to
distribute and no signing key to protect. The identity being verified is the
publishing workflow itself, recorded in a public transparency log. Verification
fails, correctly, if someone republished the same tag from somewhere else.

`gh attestation verify` needs GitHub CLI 2.49 or newer.

To pin the signer identity explicitly rather than by repository:

```sh
cosign verify-attestation \
    --type slsaprovenance \
    --certificate-identity-regexp '^https://github.com/cytechlabs/praxis/.github/workflows/publish.yml@refs/tags/v.*$' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    ghcr.io/cytechlabs/praxis-backend@sha256:<digest>
```

Repeat for `praxis-frontend` and, from `1.1.0`, `praxis-openbao`.

For a `1.1.0` image, the digest above is the index digest and carries build
provenance only. Take each platform image's digest from the release index (see
below) or from `docker buildx imagetools inspect`, and verify provenance and the
SBOM on that digest:

```sh
gh attestation verify \
    oci://ghcr.io/cytechlabs/praxis-backend@sha256:<platform-digest> \
    --repo cytechlabs/praxis --predicate-type https://slsa.dev/provenance/v1

gh attestation verify \
    oci://ghcr.io/cytechlabs/praxis-backend@sha256:<platform-digest> \
    --repo cytechlabs/praxis --predicate-type https://cyclonedx.org/bom
```

Do the same for each image and each architecture you deploy. The pinned
PostgreSQL, Caddy and Prometheus images are third-party images and are not
covered by these attestations.

## Check the SBOM describes what you pulled

```sh
gh release download v1.1.0 --pattern 'sbom-*.cdx.json'

jq -r '.metadata.component.name' sbom-backend-amd64-1.1.0.cdx.json
```

The image named there must be the platform image digest you pulled. For releases
before `1.1.0` the file is `sbom-backend-<version>.cdx.json` and describes the
image digest. An SBOM that names a
different image is from another build; do not ship it.

The SBOM is itself attested, so you can confirm it came from the release rather
than from the download page. From `1.1.0` the attestation is on the platform image
digest; before that, on the image digest:

```sh
gh attestation verify oci://ghcr.io/cytechlabs/praxis-backend@sha256:<platform-digest> \
    --repo cytechlabs/praxis --predicate-type https://cyclonedx.org/bom
```

## Read the release index

```sh
gh release download v1.1.0 --pattern release-index.json

jq -r '.source.commit, (.components[] | "\(.name) \(.digest // "n/a")")' \
    release-index.json

# 1.1.0 and later: each image's platform images and SBOM files
jq -r '.components[] | select(.kind == "container-image") | .name as $n
    | .platforms[] | "\($n) \(.architecture) \(.digest // "n/a") \(.sbom.file)"' \
    release-index.json
```

On a `praxis.release-index/2` index, `digest` of an image is the index digest and
each entry of `platforms` has its own `digest`, `sbom` and `attestations`. The
index carries a machine-readable mapping from schema 1 for tools that read both.

Every component of a release is built from one source commit, including the
agent. The publishing pipeline resolves the agent tag to the commit it actually
names and refuses to publish if it is not the same commit the application was
verified at, so the index describes one whole product rather than parts from
two builds.

## Verify the agent tarball

The agent ships a `checksums.txt` covering the per-architecture tarballs and
their SBOMs, plus a keyless cosign signature over that file. Verify in two
steps, and **verify before extracting**.

```sh
cosign verify-blob \
    --certificate checksums.txt.pem \
    --signature   checksums.txt.sig \
    --certificate-identity-regexp '^https://github.com/cytechlabs/praxis/.github/workflows/agent-release.yml@refs/tags/agent-v.*$' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    checksums.txt

sha256sum -c checksums.txt
```

The first step anchors trust to the workflow identity that built the release.
The second anchors the tarballs and SBOMs to that signed file. A tarball that
fails either check should be discarded, not installed.

Confirm what you installed afterwards:

```sh
praxis-agent version --json
```

The JSON form carries the full 40-character commit SHA, which is the identifier
to quote in a bug report. `stamped: false` means the binary is a local build
rather than a published release artifact. Agent release builds are reproducible,
so version, commit, and Go toolchain fully identify a binary; there is no build
timestamp to compare.

## When verification fails

| Symptom | Usual cause |
|---|---|
| `gh attestation verify` fails on an image you believe is good | Verifying a tag instead of a digest, or the wrong `--repo`. Use `oci://...@sha256:<digest>`. |
| `unauthorized: unauthenticated` on an anonymous pull | The package is not public yet. |
| SBOM names a different image | The SBOM is from another build. Do not deploy it. |
| `cosign verify-blob` fails on the agent | The signature does not match the identity for this repository, or the files are from different releases. Re-download all three together. |

A verification failure is a stop, not a warning. Do not deploy an artifact whose
provenance you could not confirm.
