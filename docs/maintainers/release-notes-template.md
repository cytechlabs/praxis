# Release notes template

The publish workflow creates the GitHub Release with a generated release index
as the body: source commit, image digests, SBOM files, agent artifact checksums,
and the security gates that ran. That part is machine-generated on purpose, so
it cannot describe artifacts that were not published.

This template is the human summary. After the release exists, edit it and put
this above the generated index, filling in the `<…>` placeholders. Keep it
public-facing: describe capabilities, not internal issue IDs or process details.

---

## Praxis `<vX.Y.Z>`

`<One or two sentences: what this release is and who should upgrade.>`

### Highlights

- `<Capability-area change, in product terms.>`
- `<…>`

### Container images

```sh
docker pull ghcr.io/cytechlabs/praxis-backend:<X.Y.Z>
docker pull ghcr.io/cytechlabs/praxis-frontend:<X.Y.Z>
docker pull ghcr.io/cytechlabs/praxis-openbao:<X.Y.Z>
```

Pin the release in `.env`:

```sh
PRAXIS_VERSION=<X.Y.Z>
```

Stable releases also publish `:<X.Y>` and `:latest` tags. Those move; the
digests in the release index below do not. See
[docs/maintainers/ghcr-release-operations.md](ghcr-release-operations.md).

### Fleet agent

Agent artifacts are published under the matching `agent-v<X.Y.Z>` tag:

- `praxis-agent-v<X.Y.Z>-linux-amd64.tar.gz`
- `praxis-agent-v<X.Y.Z>-linux-arm64.tar.gz`
- `praxis-agent-v<X.Y.Z>-linux-amd64-sbom.cdx.json`
- `praxis-agent-v<X.Y.Z>-linux-arm64-sbom.cdx.json`
- `checksums.txt`, `checksums.txt.sig`, `checksums.txt.pem`

The tarballs are built reproducibly with a pinned Go toolchain: rebuilding
the release tag produces artifacts with the same checksums.

Verify before installing (see
[agent/packaging/README.md](../../agent/packaging/README.md)):

```sh
cosign verify-blob \
    --certificate checksums.txt.pem \
    --signature   checksums.txt.sig \
    --certificate-identity-regexp '^https://github.com/cytechlabs/praxis/.github/workflows/agent-release.yml@refs/tags/agent-v.*$' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    checksums.txt
sha256sum -c checksums.txt
```

### Supply chain

- `release-index.json` is the machine-readable release record: source commit,
  image digests, SBOM files, agent artifact checksums, and the gates that ran.
- Each image is an OCI index over `linux/amd64` and `linux/arm64`. Six CycloneDX
  1.6 SBOMs, one per image and architecture, are attached to this release
  (`sbom-<backend|frontend|openbao>-<amd64|arm64>-<X.Y.Z>.cdx.json`), generated
  from the published platform digests rather than from the tags. The agent's
  per-architecture SBOMs are CycloneDX 1.5.
- Build provenance is attested for each index and each platform image; the SBOM
  is attested on each platform image only. Keyless GitHub OIDC, no public key to
  distribute. Digests are in `release-index.json` (schema
  `praxis.release-index/2`):

  ```sh
  gh attestation verify oci://ghcr.io/cytechlabs/praxis-<image>@sha256:<digest> \
      --repo cytechlabs/praxis --predicate-type https://slsa.dev/provenance/v1
  gh attestation verify oci://ghcr.io/cytechlabs/praxis-<image>@sha256:<platform-digest> \
      --repo cytechlabs/praxis --predicate-type https://cyclonedx.org/bom
  ```

- Trivy ran against all three production images at release time; no unaccepted
  `CRITICAL` findings. SARIF reports for `HIGH` and below are in the
  `security-reports` build artifact on the corresponding CI run.

### Upgrade notes

`<Link to the version-specific upgrade notes, e.g. docs/upgrade-notes-1-1.md,
and call out any migration or configuration steps.>`

### Known limitations

- `<Carry forward from the changelog / upgrade notes.>`

### Verification checklist

Confirm before publishing (full runbook:
[docs/maintainers/release-checklist.md](release-checklist.md)):

- [ ] Package versions aligned to `<X.Y.Z>` (root, frontend, backend).
- [ ] CI green on the tagged ref; publish `verify` and `build` gates passed.
- [ ] GHCR image tags and digests present and matching `release-index.json`.
- [ ] SBOM / Trivy / SARIF reviewed; image attestations verify.
- [ ] Agent tarball checksums and cosign signature verified.
- [ ] Post-publish smoke passed with `PRAXIS_VERSION=<X.Y.Z>`.
