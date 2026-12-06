"""PRA-318: the whole-product publication contract.

The application ships as three GHCR container images plus a release record that
tells a consumer what was published and how to verify it. Almost none of that
is exercised until a tag is pushed, and by then a mistake is public. These
tests are the earlier check.

They cover three things:

- **A publish path that cannot fire by accident.** The workflow must keep its
  validation jobs read-only, refuse to publish from a fork or a non-tag ref,
  pin every action by commit, and never overwrite a published version.
- **The public package contract.** Deployments pin ``praxis-backend``,
  ``praxis-frontend``, and ``praxis-openbao`` by name and the release record
  identifies them by digest, so all survive here as assertions rather than
  conventions.
- **A release index that cannot describe artifacts that were not built.**
  ``build_release_index.py`` is driven with mismatched, stale, and incomplete
  inputs to confirm it fails instead of publishing a plausible-looking record.
"""

import ast
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
PUBLISH_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "publish.yml"
BUILD_INDEX = REPO_ROOT / "scripts" / "build_release_index.py"
ABSENCE = REPO_ROOT / "scripts" / "check-release-absence.sh"
TAG_COMMIT = REPO_ROOT / "scripts" / "check-tag-commit.sh"
PROMOTE = REPO_ROOT / "scripts" / "promote-release-images.sh"
READINESS = REPO_ROOT / "scripts" / "check-release-readiness.sh"
GHCR_RUNBOOK = REPO_ROOT / "docs" / "maintainers" / "ghcr-release-operations.md"

REGISTRY = "ghcr.io"
OWNER = "cytechlabs"
BACKEND_PACKAGE = "praxis-backend"
FRONTEND_PACKAGE = "praxis-frontend"
OPENBAO_PACKAGE = "praxis-openbao"
PACKAGES = (BACKEND_PACKAGE, FRONTEND_PACKAGE, OPENBAO_PACKAGE)
SHORT_NAMES = ("backend", "frontend", "openbao")
COMPOSE_PROD = REPO_ROOT / "docker-compose.prod.yml"

ARCHES = ("amd64", "arm64")
PLATFORM_DIGESTS = {"amd64": "sha256:" + "c" * 64, "arm64": "sha256:" + "d" * 64}

DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
COMMIT = "45eff6954a3e471f241c1af51d901280fec29c86"
SPEC_VERSION = "1.6"

# Resolved once, and used as an absolute path, so a test that isolates PATH to
# remove `docker` or `gh` does not have to keep `/usr/bin` on it just to start
# the shell.
BASH = shutil.which("bash")


def _workflow_text() -> str:
    return PUBLISH_WORKFLOW.read_text(encoding="utf-8")


def _job_block(name: str) -> str:
    """Return the body of one job from the publish workflow.

    The backend image carries no YAML parser, so the workflow is read as text
    and sliced on indentation: a job body is every line indented deeper than
    the ``  <name>:`` header that opens it."""
    lines = _workflow_text().splitlines()
    header = f"  {name}:"
    try:
        start = lines.index(header)
    except ValueError:  # pragma: no cover - guarded by the assertion below
        raise AssertionError(f"job {name!r} not found in {PUBLISH_WORKFLOW}") from None
    body = []
    for line in lines[start + 1 :]:
        if line.strip() and not line.startswith("    "):
            break
        body.append(line)
    return "\n".join(body)


def _permissions(job: str) -> list:
    """Return the entries of a job's ``permissions:`` mapping."""
    lines = job.splitlines()
    start = next(
        (i for i, line in enumerate(lines) if line.strip() == "permissions:"), None
    )
    assert start is not None, "job declares no permissions block"
    entries = []
    for line in lines[start + 1 :]:
        if not line.strip():
            continue
        if len(line) - len(line.lstrip()) <= 4:
            break
        entries.append(line.split("#", 1)[0].strip())
    return entries


# --------------------------------------------------------------- publish path


def test_publish_workflow_defaults_to_no_permissions():
    assert re.search(r"^permissions: \{\}$", _workflow_text(), re.MULTILINE)


def test_publish_workflow_triggers_only_on_application_tags():
    """Agent releases are tagged ``agent-vX.Y.Z``. This workflow must not fire
    on those, or an agent release would republish the application images."""
    text = _workflow_text()
    tag_patterns = re.findall(r"^\s+- '(v?[^']*\*[^']*)'", text, re.MULTILINE)
    assert tag_patterns == ["v*.*.*", "v*.*.*-*"]


def test_publish_workflow_exposes_a_dry_run_that_defaults_to_true():
    """A manual run must not publish unless the operator asks for it."""
    text = _workflow_text()
    dispatch = text.split("workflow_dispatch:", 1)[1].split("\npermissions:", 1)[0]
    assert "dry_run:" in dispatch
    assert "type: boolean" in dispatch
    assert "default: true" in dispatch


def test_validation_jobs_hold_read_only_tokens():
    """Everything up to the publish decision runs without write access, so a
    fault in the build or scan path cannot reach the registry."""
    for job in ("verify", "paid-pin", "build", "validation-index"):
        assert _permissions(_job_block(job)) == ["contents: read"], job


def test_build_job_never_pushes():
    """The build job produces the images the publish job promotes. If it could
    push, the read-only boundary above would be decorative."""
    build = _job_block("build")
    assert "push: false" in build
    assert "push: true" not in build


def test_publish_job_runs_no_dockerfile_build():
    """The bytes that reach the registry must be the bytes that passed the
    vulnerability gate. A second build of the same commit can differ, because
    base images and package repositories move, and the release index would then
    claim a gate result that the published images never earned."""
    publish = _job_block("publish")
    assert "docker/build-push-action" not in publish
    assert "docker build" not in publish
    assert "Dockerfile" not in publish
    # It promotes what the gate accepted instead.
    assert "docker load --input" in publish
    assert "scripts/promote-release-images.sh platform" in publish
    assert "scripts/promote-release-images.sh index" in publish


def test_only_the_build_job_builds_images():
    """One build per release. Anything else reintroduces the drift above."""
    text = _workflow_text()
    assert text.count("docker/build-push-action@") == len(PACKAGES)
    assert _job_block("build").count("docker/build-push-action@") == len(PACKAGES)


def test_gate_scans_the_archive_that_is_promoted():
    """Scanning the archive, rather than a daemon image that merely shares a
    tag with it, is what makes the gate a statement about the promoted bytes.
    Every platform is archived, scanned and promoted as its own archive."""
    build = _job_block("build")
    publish = _job_block("publish")
    assert 'docker save --output "images/${short}-${ARCH}.tar"' in build
    assert 'docker load --input "images/release-images-${VERSION}-${arch}/' in publish
    for name in SHORT_NAMES:
        archive = f"images/{name}-${{{{ matrix.arch }}}}.tar"
        assert f"input: {archive}" in build, archive
        # Uploaded for the publish job to consume.
        assert f"\n            {archive}\n" in build, archive
    assert build.index("docker save --output") < build.index("input: images/")
    # Every gate blocks on the same posture.
    assert build.count("severity: CRITICAL") == len(SHORT_NAMES)
    assert build.count("exit-code: '1'") == len(SHORT_NAMES)
    # And they are the artifact the publish job consumes.
    artifact = "release-images-${{ needs.verify.outputs.version }}-${{ matrix.arch }}"
    assert artifact in build
    assert "release-images-${{ needs.verify.outputs.version }}-*" in publish


def test_the_build_matrix_runs_each_platform_on_a_native_runner():
    """A platform image built by emulation would be a different artifact from
    the one the architecture's own toolchain produces, and the scan would
    describe the emulated one."""
    build = _job_block("build")
    assert "runs-on: ${{ matrix.runner }}" in build
    assert "- arch: amd64\n            runner: ubuntu-latest" in build
    assert "- arch: arm64\n            runner: ubuntu-24.04-arm" in build
    assert "fail-fast: false" in build
    assert "qemu" not in _workflow_text().lower()
    # Each build targets its own platform and the runner is checked against it.
    assert build.count("platforms: linux/${{ matrix.arch }}") == len(PACKAGES)
    assert "this runner is $native, the leg builds $ARCH" in build
    assert "docker image inspect --format '{{.Os}}/{{.Architecture}}'" in build


def test_promoted_images_are_the_gated_references():
    """Every archive has to carry the exact reference, platform and image id
    the gate accepted, and the publish job refuses to continue if it does not.
    It also proves the downloaded archives are the scanned bytes first."""
    publish = _job_block("publish")
    assert "sha256sum --check --strict" in publish
    assert publish.index("sha256sum --check --strict") < publish.index(
        "docker load --input"
    )
    # The daemon image id is a config digest or a manifest digest depending on
    # the image store, so the check reads the config back out of the image.
    assert (
        "{{.Id}}"
        not in publish.split("docker load --input", 1)[1].split(
            "Promote the platform images", 1
        )[0]
    )
    assert "docker save" in publish and "config_digest" in publish
    assert "the gate accepted" in publish
    assert 'ref="${REGISTRY}/${OWNER}/${package}:${VERSION}-${arch}"' in publish


def test_digests_sbom_and_attestations_derive_from_the_promotion():
    """Everything recorded about a published image traces back to the digest
    the promotion produced, not to a tag that could be repointed."""
    publish = _job_block("publish")
    for step in SHORT_NAMES:
        for arch in ARCHES:
            digest = f"steps.platforms.outputs.{step}_{arch}_digest"
            # SBOM scanned by platform digest.
            assert (
                "image-ref: ${{ env.REGISTRY }}/${{ env.OWNER }}/${{ env.%s_PACKAGE }}@${{ %s }}"
                % (step.upper(), digest)
                in publish
            ), (step, arch)
            # Attested by platform digest.
            assert "subject-digest: ${{ %s }}" % digest in publish, (step, arch)
        # The index is attested and recorded by its own digest.
        assert (
            "subject-digest: ${{ steps.promote.outputs.%s_digest }}" % step in publish
        ), step
        # Recorded in the index by digest.
        assert "_DIGEST}" in publish


def test_backend_variant_is_decided_once_and_gated():
    """The read-only job used to build a free backend while publish built a
    paid one, so the published paid image was never scanned. The variant is now
    resolved in the gate job and consumed by the single build."""
    verify = _job_block("verify")
    assert "praxis_ee=1" in verify
    assert "praxis_ee=0" in verify

    build = _job_block("build")
    assert "PRAXIS_EE=${{ needs.verify.outputs.praxis_ee }}" in build
    assert "if: ${{ needs.verify.outputs.praxis_ee == '1' }}" in build
    # No variant decision survives in the publish job.
    assert "PRAXIS_EE" not in _job_block("publish")
    # Each platform leg builds the same variant.
    assert "PRAXIS_EE" not in _job_block("validation-index")


def test_publish_job_holds_only_release_registry_and_attestation_permissions():
    assert sorted(_permissions(_job_block("publish"))) == [
        "attestations: write",
        "contents: write",
        "id-token: write",
        "packages: write",
    ]


def test_publish_job_is_gated_on_the_upstream_repository_and_publish_mode():
    """Prevents a fork, or a validation run, from reaching the registry."""
    publish = _job_block("publish")
    condition = publish.split("if:", 1)[1].split("runs-on:", 1)[0]
    assert "github.repository == 'cytechlabs/praxis'" in condition
    assert "needs.verify.outputs.publish == 'true'" in condition


def test_publish_job_refuses_a_non_tag_ref():
    publish = _job_block("publish")
    assert "refusing to publish from non-tag ref" in publish


def test_publish_job_refuses_to_overwrite_published_artifacts():
    """A version tag is immutable by policy: neither the GitHub Release nor an
    already published image version may be replaced by a re-run."""
    publish = _job_block("publish")
    assert "check-release-absence.sh release" in publish
    assert "check-release-absence.sh image" in publish
    # The absence checks run before anything is promoted.
    assert publish.index("check-release-absence.sh") < publish.index(
        "scripts/promote-release-images.sh"
    )


def test_registry_tooling_is_installed_before_it_is_used():
    """The image absence check reads the registry through buildx. Invoking it
    before buildx exists turned a tooling failure into 'nothing is there'."""
    publish = _job_block("publish")
    assert publish.index("docker/setup-buildx-action@") < publish.index(
        "check-release-absence.sh"
    )
    assert publish.index("docker/login-action@") < publish.index(
        "check-release-absence.sh"
    )


def test_publish_job_requires_the_matching_agent_release():
    """The index is the whole-product record. Publishing it without the agent
    release it names would ship a knowingly incomplete release."""
    publish = _job_block("publish")
    assert "is not available" in publish
    assert "before releasing the application" in publish
    assert "--agent-checksums" in publish
    # Required before any image is promoted.
    assert publish.index("Require the matching agent release") < publish.index(
        "scripts/promote-release-images.sh"
    )


def test_publish_job_binds_the_agent_tag_to_the_same_commit():
    """Matching version numbers do not establish a shared source commit. A
    stale or independently moved agent tag can carry the right version and
    still point somewhere else, which would put two source states behind one
    whole-product release record."""
    publish = _job_block("publish")
    assert "scripts/check-tag-commit.sh" in publish
    check = publish.split("scripts/check-tag-commit.sh", 1)[1].splitlines()[0]
    assert "$AGENT_TAG" in check
    assert "$COMMIT" in check
    # Checked before the manifest is downloaded and before anything is pushed.
    assert publish.index("scripts/check-tag-commit.sh") < publish.index(
        "gh release download"
    )
    assert publish.index("scripts/check-tag-commit.sh") < publish.index(
        "scripts/promote-release-images.sh"
    )


def test_publish_workflow_pins_every_action_to_a_commit():
    """A tag is mutable; a workflow that holds write tokens and an OIDC
    identity must pin to immutable commits."""
    uses = re.findall(r"uses:\s*(\S+)", _workflow_text())
    assert uses, "workflow declares no actions"
    for ref in uses:
        _, _, version = ref.partition("@")
        assert re.fullmatch(
            r"[0-9a-f]{40}", version
        ), f"{ref} is not pinned to a full commit SHA"


def test_pinned_actions_name_their_upstream_version():
    """A bare 40 character hash is unmaintainable without knowing what it is."""
    for line in _workflow_text().splitlines():
        if "uses:" in line and "@" in line:
            assert re.search(
                r"#\s*v\S+", line
            ), f"pinned action carries no version comment: {line.strip()}"


def test_release_artifacts_are_bound_to_the_verified_commit():
    """Both downstream jobs check out the commit the gate verified, and
    confirm it, rather than resolving the ref a second time."""
    for job in ("build", "publish"):
        body = _job_block(job)
        assert "ref: ${{ needs.verify.outputs.commit }}" in body, job
        assert "expected the verified commit" in body, job


def test_paid_capability_token_is_referenced_only_where_the_wheel_is_fetched():
    """The wheel is fetched twice: once by the pin job that checks the paid
    release, and by each leg that builds from it. Never by the publish job."""
    text = _workflow_text()
    assert text.count("PRAXIS_EE_DEPLOY_TOKEN") == 2
    assert "PRAXIS_EE_DEPLOY_TOKEN" in _job_block("build")
    assert "PRAXIS_EE_DEPLOY_TOKEN" in _job_block("paid-pin")
    assert "PRAXIS_EE_DEPLOY_TOKEN" not in _job_block("publish")
    assert "PRAXIS_EE" not in _job_block("validation-index")


def test_paid_capability_wheel_is_fetched_only_when_requested():
    """A tag push never asks for the paid variant, so it must never reach the
    private artifact."""
    build = _job_block("build")
    fetch = build.split("Fetch paid capability wheel", 1)[1]
    assert (
        "if: ${{ needs.verify.outputs.praxis_ee == '1' }}" in fetch.split("run:", 1)[0]
    )
    assert "deploy token is not configured" in build


def test_paid_capability_wheel_is_selected_per_platform_by_the_helper():
    """Each platform leg bundles the one wheel it can install, chosen by
    ``scripts/select-paid-wheel.py`` (covered in test_pra471_paid_wheel_selection),
    instead of whatever the paid release happens to contain."""
    build = _job_block("build")
    fetch = build.split("Fetch paid capability wheel", 1)[1].split("- name:", 1)[0]
    assert "scripts/select-paid-wheel.py" in fetch
    assert fetch.index("gh release download") < fetch.index("select-paid-wheel.py")


def test_each_built_image_is_smoked_on_its_own_platform_before_archiving():
    build = _job_block("build")
    smoke = build.split("Smoke each built image on its own platform", 1)[1].split(
        "- name:", 1
    )[0]
    for package in ("BACKEND_PACKAGE", "FRONTEND_PACKAGE", "OPENBAO_PACKAGE"):
        assert f"${{{package}}}" in smoke, package
    assert "platform.machine()" in smoke
    assert "process.arch" in smoke
    assert "bao version" in smoke
    assert build.index("Smoke each built image on its own platform") < build.index(
        "Archive the built images"
    )


def test_paid_capability_secret_is_never_a_build_argument():
    """A build argument reaches image metadata, provenance, and build logs."""
    for match in re.findall(r"build-args:\s*\|\n((?:\s+\S+\n)+)", _workflow_text()):
        assert "secrets." not in match, f"secret passed as a build argument: {match}"


# ------------------------------------------------------------ package contract


def test_published_package_names_are_the_documented_public_ones():
    """Deployments pin these names. Renaming a package breaks every pull."""
    text = _workflow_text()
    assert f"BACKEND_PACKAGE: {BACKEND_PACKAGE}" in text
    assert f"FRONTEND_PACKAGE: {FRONTEND_PACKAGE}" in text
    assert f"OPENBAO_PACKAGE: {OPENBAO_PACKAGE}" in text
    assert f"REGISTRY: {REGISTRY}" in text
    assert f"OWNER: {OWNER}" in text


def test_production_deployment_pulls_the_published_packages():
    """Every first-party image the release overlay names is one that ships."""
    named = set(
        re.findall(
            rf"image: {REGISTRY}/{OWNER}/([a-z-]+):\$\{{PRAXIS_VERSION:-latest\}}",
            COMPOSE_PROD.read_text(encoding="utf-8"),
        )
    )
    assert named == set(PACKAGES)


def test_every_image_is_described_and_gated_in_a_dry_run():
    """The read-only run must exercise every image on every platform exactly
    like a publication: built, archived, scanned, described by an SBOM, and
    indexed, with no registry write."""
    build = _job_block("build")
    index = _job_block("validation-index")
    for name in SHORT_NAMES:
        package = f"{name.upper()}_PACKAGE"
        assert f"output: sbom-{name}-${{{{ matrix.arch }}}}-" in build, name
        assert f'--image-ref "${{{package}}}=' in index, name
        for arch in ARCHES:
            assert f'--platform-ref "${{{package}}}/{arch}=' in index, (name, arch)
            assert (
                f'--platform-sbom "${{{package}}}/{arch}=sbom-{name}-{arch}-' in index
            ), (name, arch)
            assert f'--platform-record "${{{package}}}/{arch}=' in index
            assert f'--platform-archive "${{{package}}}/{arch}=' in index
    assert "file: ./vault/Dockerfile.openbao-runtime" in build
    # Nothing in the read-only path can write to the registry.
    for job in (build, index):
        assert "docker push" not in job
        assert "promote-release-images" not in job
        assert "push: true" not in job
    assert "--mode validate" in index


def test_the_validation_index_reads_the_evidence_of_both_platform_legs():
    index = _job_block("validation-index")
    assert "needs: [verify, build]" in index
    assert "release-validation-${{ needs.verify.outputs.version }}-*" in index
    assert "release-scan-evidence-${{ needs.verify.outputs.version }}-*" in index
    assert "merge-multiple: true" in index
    # Publication waits for the index to validate.
    assert "needs: [verify, build, validation-index]" in _job_block("publish")


def test_publish_job_checks_promotes_and_releases_every_image():
    publish = _job_block("publish")
    assert (
        'for package in "$BACKEND_PACKAGE" "$FRONTEND_PACKAGE" "$OPENBAO_PACKAGE"; do'
        in publish
    )
    # Each platform tag and the index tag are checked, and pushed once each.
    assert (
        'scripts/check-release-absence.sh image "${REGISTRY}/${OWNER}/${package}:${VERSION}-${arch}"'
        in publish
    )
    assert publish.count("scripts/promote-release-images.sh platform") == 1
    assert publish.count("scripts/promote-release-images.sh index") == len(PACKAGES)
    released = publish.split("files: |", 1)[1]
    assert 'echo "${short}_${arch}_digest=$digest"' in publish
    for name in SHORT_NAMES:
        package = f"{name.upper()}_PACKAGE"
        assert f'echo "{name}_digest=${name}_digest"' in publish, name
        assert f'--image-digest "${{{package}}}=' in publish, name
        assert f'--image-tags "${{{package}}}=' in publish, name
        for arch in ARCHES:
            assert f'--platform-digest "${{{package}}}/{arch}=' in publish, (name, arch)
            assert f"sbom-{name}-{arch}-" in released, (name, arch)


def test_moving_tags_are_limited_to_stable_releases():
    """A prerelease must never take over ``latest`` or the major.minor tag."""
    promotion = PROMOTE.read_text(encoding="utf-8")
    guarded = promotion.split('if [ "${is_stable}" = "true" ]', 1)
    assert len(guarded) == 2, "moving tags are not guarded by the stable check"
    assert ":latest" not in guarded[0], "latest is pushed outside the stable guard"
    assert "major_minor}" not in guarded[0]
    assert ":latest" in guarded[1]
    assert "${major_minor}" in guarded[1]


def test_sboms_are_generated_from_the_published_digest():
    """A tag can be repointed between the push and the scan; a digest cannot.
    The published SBOM has to describe the bytes that were pushed, per
    platform."""
    publish = _job_block("publish")
    for step in SHORT_NAMES:
        for arch in ARCHES:
            expected = (
                "image-ref: ${{ env.REGISTRY }}/${{ env.OWNER }}/"
                "${{ env.%s_PACKAGE }}@${{ steps.platforms.outputs.%s_%s_digest }}"
                % (step.upper(), step, arch)
            )
            assert expected in publish, (step, arch)


def test_publish_job_attests_provenance_and_sbom_for_every_image():
    """Provenance covers each platform image and the index; the SBOM covers
    each platform image, which is what each SBOM describes."""
    publish = _job_block("publish")
    per_image = 3 + 2
    assert publish.count("actions/attest@") == per_image * len(PACKAGES)
    assert publish.count("push-to-registry: true") == per_image * len(PACKAGES)


def test_attestations_use_one_maintained_action_in_both_modes():
    """``actions/attest`` supersedes the ``attest-build-provenance`` and
    ``attest-sbom`` wrappers. It picks its mode from the inputs: no
    ``sbom-path`` and no predicate means SLSA build provenance."""
    text = _workflow_text()
    assert "actions/attest-sbom@" not in text
    assert "actions/attest-build-provenance@" not in text

    for step in SHORT_NAMES:
        for label in [*ARCHES, "index"]:
            provenance = text.split(f"Attest {step} {label} provenance", 1)[1].split(
                "- name:", 1
            )[0]
            assert "actions/attest@" in provenance
            assert (
                "sbom-path" not in provenance
            ), "provenance mode must not pass an SBOM"
            assert (
                "predicate" not in provenance
            ), "provenance mode must not pass a predicate"

        for arch in ARCHES:
            sbom = text.split(f"Attest {step} {arch} SBOM", 1)[1].split("- name:", 1)[0]
            assert "actions/attest@" in sbom
            assert f"sbom-path: sbom-{step}-{arch}-" in sbom


def test_agent_release_is_consumed_not_rebuilt():
    """The agent has its own release contract. This workflow reads its
    published manifest and must not build or sign agent artifacts."""
    text = _workflow_text()
    assert "agent-v${{ needs.verify.outputs.base_version }}" in text
    assert "checksums.txt" in text
    assert "cosign" not in text
    assert "agent/Makefile" not in text


# ------------------------------------------------------------ readiness script


def test_readiness_check_requires_the_release_publication_surface():
    """The readiness gate runs before a tag is cut; it has to know about the
    files the publish path depends on."""
    text = READINESS.read_text(encoding="utf-8")
    assert "docs/maintainers/ghcr-release-operations.md" in text
    assert "scripts/build_release_index.py" in text
    assert "scripts/check-release-absence.sh" in text
    assert "scripts/check-tag-commit.sh" in text
    assert "scripts/promote-release-images.sh" in text
    # Every image the workflow builds has its Dockerfile checked.
    assert "backend/Dockerfile.prod" in text
    assert "frontend-next/Dockerfile.prod" in text
    assert "vault/Dockerfile.openbao-runtime" in text
    assert ".github/workflows/publish.yml" in text


def test_publish_workflow_runs_the_readiness_check_before_building():
    """Package metadata that disagrees with the tag would name every artifact
    for a version that was never released."""
    verify = _job_block("verify")
    assert "scripts/check-release-readiness.sh" in verify
    assert verify.index("check-release-readiness.sh") < verify.index("pytest")


# --------------------------------------------------------------- release index


def _config(package: str, arch: str) -> tuple:
    """The image config bytes of a synthetic image and their digest."""
    body = json.dumps({"os": "linux", "architecture": arch, "image": package})
    return body.encode(), "sha256:" + hashlib.sha256(body.encode()).hexdigest()


def _archive(
    tmp_path: Path,
    package: str,
    arch: str,
    version: str = "1.0.0",
    config_arch: str = "",
    tag_package: str = "",
) -> tuple:
    """A docker-save style archive and its producer record, as the build leg
    writes them. Returns (archive path, record path, record dict)."""
    short = package.removeprefix("praxis-")
    reference = f"{REGISTRY}/{OWNER}/{tag_package or package}:{version}-{arch}"
    config, config_digest = _config(package, config_arch or arch)
    if config_arch:
        config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
    manifest = json.dumps(
        [{"Config": "config.json", "RepoTags": [reference], "Layers": []}]
    ).encode()
    images = tmp_path / "images"
    images.mkdir(exist_ok=True)
    archive = images / f"{short}-{arch}.tar"
    with tarfile.open(archive, "w") as tar:
        for name, data in (("manifest.json", manifest), ("config.json", config)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    record = {
        "schema": "praxis.platform-record/1",
        "image": package,
        "os": "linux",
        "architecture": arch,
        "reference": f"{REGISTRY}/{OWNER}/{package}:{version}-{arch}",
        "archive": archive.name,
        "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "config_digest": config_digest,
        # The classic image store reports the config digest as the image id.
        "docker_image_id": config_digest,
    }
    path = tmp_path / f"producer-{short}-{arch}.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return archive, path, record


def _sbom(
    reference: str, spec_version: str = SPEC_VERSION, arch: str = "amd64"
) -> dict:
    """A CycloneDX document shaped like the scanner's image output."""
    repository, _, digest = reference.partition("@")
    purl = f"pkg:oci/{repository.rsplit('/', 1)[-1]}@{digest or 'sha256:0'}"
    if digest:
        purl += f"?arch={arch}&repository_url={repository.replace('/', '%2F')}"
    package = repository.rsplit("/", 1)[-1].split(":", 1)[0]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "metadata": {
            "component": {
                "bom-ref": purl,
                "type": "container",
                "name": reference,
                "purl": purl,
                # The scanner records the config digest of the image it read.
                "properties": [
                    {
                        "name": "aquasecurity:trivy:ImageID",
                        "value": _config(package, arch)[1],
                    }
                ],
            }
        },
        "components": [],
    }


def _write_sbom(tmp_path: Path, name: str, document: dict) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _run_index(tmp_path: Path, *args: str):
    return subprocess.run(
        [
            sys.executable,
            str(BUILD_INDEX),
            "--repository",
            "cytechlabs/praxis",
            "--registry",
            REGISTRY,
            "--owner",
            OWNER,
            "--sbom-spec-version",
            SPEC_VERSION,
            "--workflow",
            ".github/workflows/publish.yml",
            "--run-id",
            "12345",
            "--out-json",
            str(tmp_path / "release-index.json"),
            "--out-markdown",
            str(tmp_path / "release-index.md"),
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        # These tests assert on both success and failure, so a non-zero exit is
        # a result to inspect rather than an error to raise.
        check=False,
    )


def _publish_args(
    tmp_path: Path,
    version: str = "1.0.0",
    digest: str = DIGEST,
    agent: bool = True,
) -> list:
    """The minimum a publish run must supply. Publishing requires the agent
    release manifest, so it is part of the baseline rather than an extra."""
    args = [
        "--mode",
        "publish",
        "--version",
        version,
        "--tag",
        f"v{version}",
        "--commit",
        COMMIT,
        "--index-attestations",
        "provenance",
        "--platform-attestations",
        "provenance,sbom",
    ]
    for name, package in zip(SHORT_NAMES, PACKAGES):
        reference = f"{REGISTRY}/{OWNER}/{package}@{digest}"
        args += [
            "--image-ref",
            f"{package}={reference}",
            "--image-digest",
            f"{package}={digest}",
            "--image-tags",
            f"{package}={version},latest",
        ]
        for arch in ARCHES:
            platform_digest = PLATFORM_DIGESTS[arch]
            platform_reference = f"{REGISTRY}/{OWNER}/{package}@{platform_digest}"
            sbom = _write_sbom(
                tmp_path,
                f"sbom-{name}-{arch}.cdx.json",
                _sbom(platform_reference, arch=arch),
            )
            args += _platform_flags(
                tmp_path, package, arch, platform_reference, sbom, platform_digest
            )
    if agent:
        base_version = version.split("-")[0]
        args += [
            "--agent-tag",
            f"agent-v{base_version}",
            "--agent-version",
            f"v{base_version}",
            "--agent-checksums",
            str(_agent_manifest(tmp_path, version=f"v{base_version}")),
        ]
    return args


def _platform_flags(
    tmp_path: Path,
    package: str,
    arch: str,
    reference: str,
    sbom: Path,
    digest: str = "",
    version: str = "1.0.0",
) -> list:
    key = f"{package}/{arch}"
    archive, record, _ = _archive(tmp_path, package, arch, version)
    args = [
        "--platform-ref",
        f"{key}={reference}",
        "--platform-sbom",
        f"{key}={sbom}",
        "--platform-record",
        f"{key}={record}",
        "--platform-archive",
        f"{key}={archive}",
    ]
    if digest:
        args += ["--platform-digest", f"{key}={digest}"]
    return args


def _agent_manifest(
    tmp_path: Path, version: str = "v1.0.0", complete: bool = True
) -> Path:
    names = [
        f"praxis-agent-{version}-linux-amd64.tar.gz",
        f"praxis-agent-{version}-linux-arm64.tar.gz",
        f"praxis-agent-{version}-linux-amd64-sbom.cdx.json",
        f"praxis-agent-{version}-linux-arm64-sbom.cdx.json",
    ]
    if not complete:
        names = names[:2]
    path = tmp_path / "checksums.txt"
    path.write_text(
        "".join(f"{'c' * 64}  {name}\n" for name in names), encoding="utf-8"
    )
    return path


def test_index_records_published_images_by_digest(tmp_path):
    result = _run_index(tmp_path, *_publish_args(tmp_path))
    assert result.returncode == 0, result.stderr

    index = json.loads((tmp_path / "release-index.json").read_text(encoding="utf-8"))
    assert index["mode"] == "publish"
    assert index["source"]["commit"] == COMMIT
    assert index["tag"] == "v1.0.0"

    images = {
        c["name"]: c for c in index["components"] if c["kind"] == "container-image"
    }
    assert set(images) == set(PACKAGES)
    for image in images.values():
        assert image["digest"] == DIGEST
        assert image["pull_by_digest"] == f"{image['repository']}@{DIGEST}"
        # Provenance is attested on the index; the SBOM only on each platform
        # image, so the record must not claim an index SBOM attestation.
        assert image["attestations"] == ["provenance"]
        assert "sbom" not in image, "the SBOM is described per platform"
        platforms = {p["architecture"]: p for p in image["platforms"]}
        assert set(platforms) == set(ARCHES)
        for arch, platform in platforms.items():
            assert platform["os"] == "linux"
            assert platform["attestations"] == ["provenance", "sbom"]
            assert platform["digest"] == PLATFORM_DIGESTS[arch]
            assert platform["digest"] != image["digest"]
            assert platform["pull_by_digest"] == (
                f"{image['repository']}@{PLATFORM_DIGESTS[arch]}"
            )
            _, _, record = _archive(tmp_path, image["name"], arch)
            assert platform["scanned_archive_sha256"] == record["archive_sha256"]
            assert platform["image_id"] == record["config_digest"]
            assert platform["sbom"]["spec_version"] == SPEC_VERSION
            assert platform["sbom"]["file"] == (
                f"sbom-{image['name'].removeprefix('praxis-')}-{arch}.cdx.json"
            )
    assert index["schema"] == "praxis.release-index/2"

    markdown = (tmp_path / "release-index.md").read_text(encoding="utf-8")
    assert DIGEST in markdown
    assert f"docker pull {REGISTRY}/{OWNER}/{BACKEND_PACKAGE}@{DIGEST}" in markdown
    for arch in ARCHES:
        assert f"`{BACKEND_PACKAGE}` linux/{arch}" in markdown


def test_index_rejects_a_tag_that_disagrees_with_the_version(tmp_path):
    args = _publish_args(tmp_path)
    args[args.index("--tag") + 1] = "v9.9.9"
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "does not match" in result.stderr


def test_index_rejects_an_abbreviated_commit(tmp_path):
    """How many characters git needs to abbreviate a hash depends on the local
    object count, so a short hash does not identify a source state."""
    args = _publish_args(tmp_path)
    args[args.index("--commit") + 1] = COMMIT[:12]
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "40 character commit" in result.stderr


def test_index_rejects_a_published_image_without_a_digest(tmp_path):
    args = _publish_args(tmp_path)
    index = args.index("--image-digest")
    del args[index : index + 2]
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "identified by digest" in result.stderr


def test_index_rejects_an_sbom_generated_from_a_different_image(tmp_path):
    """The defect this guards: an SBOM from an earlier build, renamed to look
    like this release's, would be attached and attested as authoritative."""
    args = _publish_args(tmp_path)
    stale = f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}@{OTHER_DIGEST}"
    _write_sbom(tmp_path, "sbom-backend-amd64.cdx.json", _sbom(stale))
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "expected the published image" in result.stderr


def test_index_rejects_an_sbom_whose_identifiers_disagree_with_its_name(tmp_path):
    """A document can name the right image while its purl still points at the
    build it was actually generated from."""
    args = _publish_args(tmp_path)
    digest = PLATFORM_DIGESTS["amd64"]
    reference = f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}@{digest}"
    document = _sbom(reference)
    document["metadata"]["component"]["purl"] = document["metadata"]["component"][
        "purl"
    ].replace(digest, OTHER_DIGEST)
    _write_sbom(tmp_path, "sbom-backend-amd64.cdx.json", document)
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "purl reports" in result.stderr


def test_index_rejects_an_sbom_at_the_wrong_spec_version(tmp_path):
    """The release record states a spec version. A generator change that moved
    it must fail the release rather than make the record wrong."""
    args = _publish_args(tmp_path)
    reference = f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}@{PLATFORM_DIGESTS['amd64']}"
    _write_sbom(
        tmp_path, "sbom-backend-amd64.cdx.json", _sbom(reference, spec_version="1.4")
    )
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "specVersion" in result.stderr


def test_index_rejects_a_missing_sbom(tmp_path):
    args = _publish_args(tmp_path)
    (tmp_path / "sbom-frontend-arm64.cdx.json").unlink()
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "does not exist" in result.stderr


def test_index_rejects_an_image_with_no_sbom_at_all(tmp_path):
    args = _publish_args(tmp_path)
    index = args.index(
        f"{FRONTEND_PACKAGE}/arm64=" + str(tmp_path / "sbom-frontend-arm64.cdx.json")
    )
    del args[index - 1 : index + 1]
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert f"{FRONTEND_PACKAGE} has no --platform-sbom for linux/arm64" in result.stderr


def _without_image(args: list, package: str) -> list:
    kept = list(args)
    for index in range(len(kept) - 1, 0, -1):
        if kept[index].startswith((f"{package}=", f"{package}/")) and kept[
            index - 1
        ].startswith(("--image-", "--platform-")):
            del kept[index - 1 : index + 1]
    return kept


@pytest.mark.parametrize("package", PACKAGES)
def test_index_rejects_a_release_that_omits_a_product_image(tmp_path, package):
    result = _run_index(tmp_path, *_without_image(_publish_args(tmp_path), package))
    assert result.returncode != 0
    assert f"no --image-ref for {package}" in result.stderr
    assert not (tmp_path / "release-index.json").exists()


def _validation_images(tmp_path: Path, version: str = "1.0.0") -> list:
    """The image and platform flags for every image of a dry run."""
    args = []
    for name, package in zip(SHORT_NAMES, PACKAGES):
        args += ["--image-ref", f"{package}={REGISTRY}/{OWNER}/{package}:{version}"]
        for arch in ARCHES:
            reference = f"{REGISTRY}/{OWNER}/{package}:{version}-{arch}"
            sbom = _write_sbom(
                tmp_path,
                f"sbom-{name}-{arch}.cdx.json",
                _sbom(reference, arch=arch),
            )
            args += _platform_flags(tmp_path, package, arch, reference, sbom)
    return args


def test_index_rejects_tags_that_omit_the_release_version(tmp_path):
    """``latest`` alone would leave the release with no immutable name."""
    args = _publish_args(tmp_path)
    args[args.index(f"{BACKEND_PACKAGE}=1.0.0,latest")] = f"{BACKEND_PACKAGE}=latest"
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "does not include the release version" in result.stderr


@pytest.mark.parametrize("flag", ["--index-attestations", "--platform-attestations"])
def test_index_requires_attestations_when_publishing(tmp_path, flag):
    args = _publish_args(tmp_path)
    index = args.index(flag)
    del args[index : index + 2]
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert f"{flag} is required" in result.stderr


def test_verification_guide_separates_index_and_platform_attestations(tmp_path):
    """The guide must not tell a consumer to expect an SBOM attestation on the
    index digest, because none is issued there."""
    result = _run_index(tmp_path, *_publish_args(tmp_path))
    assert result.returncode == 0, result.stderr
    guide = (tmp_path / "release-index.md").read_text(encoding="utf-8")
    section = guide.split("### Verifying an image", 1)[1].split("### Fleet agent", 1)[0]
    provenance = "--predicate-type https://slsa.dev/provenance/v1"
    cyclonedx = "--predicate-type https://cyclonedx.org/bom"
    commands = re.findall(
        r"gh attestation verify oci://(\S+) \\\n\s+--repo \S+ (--predicate-type \S+)",
        section,
    )
    index_commands = {
        (ref, flag) for ref, flag in commands if ref.endswith(f"@{DIGEST}")
    }
    # One provenance command per index digest, and never an SBOM one.
    assert index_commands
    assert {flag for _, flag in index_commands} == {provenance}
    for arch in ARCHES:
        digest = PLATFORM_DIGESTS[arch]
        for package in PACKAGES:
            ref = f"{REGISTRY}/{OWNER}/{package}@{digest}"
            assert (ref, provenance) in commands, (package, arch)
            assert (ref, cyclonedx) in commands, (package, arch)
    assert "no SBOM of its own" in section


def _validate(tmp_path: Path, images: list):
    return _run_index(
        tmp_path,
        "--mode",
        "validate",
        "--version",
        "1.0.0",
        "--tag",
        "v1.0.0",
        "--commit",
        COMMIT,
        *images,
    )


def _swap_values(args: list, first: str, second: str) -> list:
    """Exchange the references and SBOMs recorded under two image names, so
    each pair stays internally consistent: the SBOM still names its reference."""
    swapped = list(args)
    suffixes = [""] + [f"/{arch}" for arch in ARCHES]
    for flag in ("--image-ref", "--platform-ref", "--platform-sbom"):
        for suffix in suffixes:
            positions = {
                args[i + 1].split("=", 1)[0]: i + 1
                for i in range(len(args) - 1)
                if args[i] == flag
            }
            if f"{first}{suffix}" not in positions:
                continue
            a, b = positions[f"{first}{suffix}"], positions[f"{second}{suffix}"]
            value_a = args[a].split("=", 1)[1]
            value_b = args[b].split("=", 1)[1]
            swapped[a] = f"{first}{suffix}={value_b}"
            swapped[b] = f"{second}{suffix}={value_a}"
    return swapped


def test_validation_index_accepts_each_image_under_its_own_reference(tmp_path):
    result = _validate(tmp_path, _validation_images(tmp_path))
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "first,second",
    [
        (BACKEND_PACKAGE, FRONTEND_PACKAGE),
        (BACKEND_PACKAGE, OPENBAO_PACKAGE),
        (FRONTEND_PACKAGE, OPENBAO_PACKAGE),
    ],
)
def test_validation_index_rejects_swapped_components_with_matching_sboms(
    tmp_path, first, second
):
    """The pairs below are self-consistent: each SBOM names the reference it is
    recorded beside. Only the binding to the component's own name catches it."""
    images = _swap_values(_validation_images(tmp_path), first, second)
    result = _validate(tmp_path, images)
    assert result.returncode != 0
    assert "expected" in result.stderr
    assert not (tmp_path / "release-index.json").exists()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda ref: ref.replace(f"{REGISTRY}/", "registry.example.com/"),
        lambda ref: ref.replace(f"/{OWNER}/", "/someone-else/"),
        lambda ref: ref.rsplit(":", 1)[0] + ":1.0.1",
        lambda ref: ref.rsplit(":", 1)[0] + ":latest",
        lambda ref: ref.rsplit(":", 1)[0],
    ],
    ids=["registry", "owner", "version", "latest", "untagged"],
)
def test_validation_index_rejects_a_reference_that_is_not_the_exact_image(
    tmp_path, mutate
):
    args = _validation_images(tmp_path)
    for i, value in enumerate(args):
        if value.startswith(f"{BACKEND_PACKAGE}=") and args[i - 1] == "--image-ref":
            args[i] = f"{BACKEND_PACKAGE}={mutate(value.split('=', 1)[1])}"
    result = _validate(tmp_path, args)
    assert result.returncode != 0
    assert "expected" in result.stderr


def test_validation_index_rejects_an_image_the_product_does_not_ship(tmp_path):
    args = _validation_images(tmp_path) + [
        "--image-ref",
        f"praxis-extra={REGISTRY}/{OWNER}/praxis-extra:1.0.0",
    ]
    result = _validate(tmp_path, args)
    assert result.returncode != 0
    assert "not an image this product ships" in result.stderr


@pytest.mark.parametrize(
    "first,second",
    [(BACKEND_PACKAGE, FRONTEND_PACKAGE), (FRONTEND_PACKAGE, OPENBAO_PACKAGE)],
)
def test_published_index_rejects_swapped_components_with_matching_sboms(
    tmp_path, first, second
):
    args = _swap_values(_publish_args(tmp_path), first, second)
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "expected the published digest reference" in result.stderr
    assert not (tmp_path / "release-index.json").exists()


def test_published_index_rejects_a_reference_from_another_owner(tmp_path):
    args = _publish_args(tmp_path)
    for i, value in enumerate(args):
        if (
            value.startswith(f"{BACKEND_PACKAGE}={REGISTRY}")
            and args[i - 1] == "--image-ref"
        ):
            args[i] = value.replace(f"/{OWNER}/", "/someone-else/")
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "expected the published digest reference" in result.stderr


def test_every_image_has_a_persistent_high_report_beside_the_critical_gate():
    """The gate blocks on CRITICAL; the report records HIGH and CRITICAL,
    including unfixed findings, as a file, and never blocks. Each platform leg
    produces its own."""
    build = _job_block("build")
    arch = "${{ matrix.arch }}"
    version = "${{ needs.verify.outputs.version }}"
    for name in SHORT_NAMES:
        report = f"scan-evidence/trivy-report-{name}-{arch}-{version}.json"
        start = build.index(f"output: {report}")
        step = build[build.rindex("      - name:", 0, start) : start + 400]
        assert f"input: images/{name}-{arch}.tar" in step
        assert "format: json" in step
        assert "severity: HIGH,CRITICAL" in step
        assert "exit-code: '0'" in step
        assert "ignore-unfixed: false" in step
        # Written next to the gate's own output, and before the gate runs, so a
        # failing gate still leaves the report behind.
        gate = f"output: scan-evidence/trivy-gate-{name}-{arch}-{version}.txt"
        assert gate in build, name
        assert start < build.index(gate)
    assert build.count("severity: HIGH,CRITICAL") == len(SHORT_NAMES)


def test_scan_evidence_is_retained_in_every_mode_even_when_the_gate_fails():
    build = _job_block("build")
    upload = build.index("name: release-scan-evidence-")
    step = build[build.rindex("      - name:", 0, upload) : upload + 300]
    # Every public mode keeps it; a paid run keeps nothing public.
    assert "!cancelled() && needs.verify.outputs.praxis_ee != '1'" in step
    assert "path: scan-evidence/" in step
    assert "if-no-files-found: error" in step
    assert "-${{ matrix.arch }}" in step.split("path:", 1)[0]
    retention = re.search(r"retention-days: (\d+)", step)
    assert retention and int(retention.group(1)) >= 90
    # Not conditioned on publishing: a dry run keeps its evidence too.
    assert "needs.verify.outputs.publish" not in step
    # The archives, image ids and scanner version are recorded with it.
    assert 'sha256sum ./*-"${ARCH}".tar' in build
    assert "docker image inspect --format '{{.Id}}'" in build
    assert "scanner: trivy" in build
    # The upload follows every gate.
    assert upload > build.rindex("Trivy gate (")


def test_the_release_index_links_the_scan_evidence_in_both_modes():
    for job in ("validation-index", "publish"):
        assert (
            "container scan evidence per platform, HIGH and CRITICAL including unfixed"
            in _job_block(job)
        )


def test_validation_run_records_that_nothing_was_published(tmp_path):
    """A dry run has no registry digest. Reporting the local build's hash as
    one would put an unpullable reference in the release record."""
    result = _run_index(
        tmp_path,
        "--mode",
        "validate",
        "--version",
        "1.0.0",
        "--tag",
        "v1.0.0",
        "--commit",
        COMMIT,
        *_validation_images(tmp_path),
    )
    assert result.returncode == 0, result.stderr

    index = json.loads((tmp_path / "release-index.json").read_text(encoding="utf-8"))
    assert index["mode"] == "validate"
    images = [c for c in index["components"] if c["kind"] == "container-image"]
    assert {c["name"] for c in images} == set(PACKAGES)
    for image in images:
        assert image["digest"] is None
        assert image["tags"] == []
        assert image["attestations"] == []
        assert {p["architecture"] for p in image["platforms"]} == set(ARCHES)
        for platform in image["platforms"]:
            assert platform["digest"] is None
            assert platform["pull_by_digest"] is None
            assert platform["reference"].endswith(f"1.0.0-{platform['architecture']}")

    markdown = (tmp_path / "release-index.md").read_text(encoding="utf-8")
    assert "No image, tag, release, or attestation was" in markdown
    assert "docker pull" not in markdown


def test_validation_run_refuses_to_claim_a_digest(tmp_path):
    result = _run_index(
        tmp_path,
        "--mode",
        "validate",
        "--version",
        "1.0.0",
        "--tag",
        "v1.0.0",
        "--commit",
        COMMIT,
        *_validation_images(tmp_path),
        "--image-digest",
        f"{BACKEND_PACKAGE}={DIGEST}",
    )
    assert result.returncode != 0
    assert "nothing was" in result.stderr


def test_validation_run_refuses_to_claim_a_platform_digest(tmp_path):
    result = _validate(
        tmp_path,
        [
            *_validation_images(tmp_path),
            "--platform-digest",
            f"{BACKEND_PACKAGE}/amd64={PLATFORM_DIGESTS['amd64']}",
        ],
    )
    assert result.returncode != 0
    assert "nothing was published" in result.stderr


# --------------------------------------------------------- platform coverage


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("package", PACKAGES)
def test_index_rejects_an_image_missing_a_platform(tmp_path, package, arch):
    """An index that lacks a platform describes a stack that cannot be
    installed there."""
    args = _publish_args(tmp_path)
    for index in range(len(args) - 1, 0, -1):
        if args[index].startswith(f"{package}/{arch}=") and args[index - 1].startswith(
            "--platform-"
        ):
            del args[index - 1 : index + 1]
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert f"{package} has no" in result.stderr
    assert f"linux/{arch}" in result.stderr
    assert not (tmp_path / "release-index.json").exists()


def test_index_rejects_an_unknown_platform(tmp_path):
    args = _publish_args(tmp_path) + [
        "--platform-ref",
        f"{BACKEND_PACKAGE}/s390x={REGISTRY}/{OWNER}/{BACKEND_PACKAGE}@{DIGEST}",
    ]
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "NAME/ARCH" in result.stderr


def test_index_rejects_the_same_digest_recorded_for_both_platforms(tmp_path):
    """Recording one platform image twice would describe a stack that has no
    second architecture."""
    args = _publish_args(tmp_path)
    amd64 = PLATFORM_DIGESTS["amd64"]
    arm64 = PLATFORM_DIGESTS["arm64"]
    args = [
        value.replace(arm64, amd64) if f"{BACKEND_PACKAGE}/arm64=" in value else value
        for value in args
    ]
    # The SBOM names the reference it is recorded beside, so only the digest
    # comparison can catch it.
    _write_sbom(
        tmp_path,
        "sbom-backend-arm64.cdx.json",
        _sbom(f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}@{amd64}", arch="arm64"),
    )
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "same digest" in result.stderr


def test_index_rejects_a_platform_digest_equal_to_the_index_digest(tmp_path):
    args = _publish_args(tmp_path, digest=PLATFORM_DIGESTS["amd64"])
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "not a platform image" in result.stderr


def test_validation_index_rejects_swapped_platforms(tmp_path):
    """The amd64 reference and SBOM recorded as arm64 and the reverse: each
    pair is self-consistent, and only the binding to the platform's own tag
    catches it."""
    args = _validation_images(tmp_path)
    for flag in ("--platform-ref", "--platform-sbom"):
        positions = {
            args[i + 1].split("=", 1)[0]: i + 1
            for i in range(len(args) - 1)
            if args[i] == flag
        }
        a = positions[f"{BACKEND_PACKAGE}/amd64"]
        b = positions[f"{BACKEND_PACKAGE}/arm64"]
        args[a], args[b] = (
            f"{BACKEND_PACKAGE}/amd64={args[b].split('=', 1)[1]}",
            f"{BACKEND_PACKAGE}/arm64={args[a].split('=', 1)[1]}",
        )
    result = _validate(tmp_path, args)
    assert result.returncode != 0
    assert "expected" in result.stderr


def test_index_rejects_an_sbom_of_the_other_architecture(tmp_path):
    """An SBOM generated from the arm64 image must not be attached to amd64,
    even when its primary component names the amd64 reference."""
    args = _publish_args(tmp_path)
    reference = f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}@{PLATFORM_DIGESTS['amd64']}"
    _write_sbom(tmp_path, "sbom-backend-amd64.cdx.json", _sbom(reference, arch="arm64"))
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "describes architecture 'arm64'" in result.stderr


# ------------------------------------------------- producer records, archives


def _replace_flag_value(args: list, flag: str, key: str, value) -> list:
    out = list(args)
    for i, item in enumerate(out):
        if item == flag and out[i + 1].startswith(f"{key}="):
            out[i + 1] = f"{key}={value}"
            return out
    raise AssertionError((flag, key))


def _args_for(mode: str, tmp_path: Path) -> list:
    if mode == "publish":
        return _publish_args(tmp_path)
    return [
        "--mode",
        "validate",
        "--version",
        "1.0.0",
        "--tag",
        "v1.0.0",
        "--commit",
        COMMIT,
        *_validation_images(tmp_path),
    ]


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_both_modes_verify_every_archive_against_its_record(tmp_path, mode):
    result = _run_index(tmp_path, *_args_for(mode, tmp_path))
    assert result.returncode == 0, result.stderr
    index = json.loads((tmp_path / "release-index.json").read_text(encoding="utf-8"))
    hashes = [
        p["scanned_archive_sha256"]
        for c in index["components"]
        if c["kind"] == "container-image"
        for p in c["platforms"]
    ]
    assert len(hashes) == len(set(hashes)) == len(PACKAGES) * len(ARCHES)


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_a_tampered_archive_is_refused(tmp_path, mode):
    """One flipped byte after the scan: the record's hash no longer matches."""
    args = _args_for(mode, tmp_path)
    archive = tmp_path / "images" / "backend-amd64.tar"
    data = bytearray(archive.read_bytes())
    data[-1] ^= 0xFF
    archive.write_bytes(bytes(data))
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "hashes to" in result.stderr
    assert not (tmp_path / "release-index.json").exists()


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_the_wrong_archive_for_a_platform_is_refused(tmp_path, mode):
    """Another image's genuine archive, with its own matching hash, under
    this image's record: the record names a different archive."""
    args = _args_for(mode, tmp_path)
    other = tmp_path / "images" / "frontend-amd64.tar"
    args = _replace_flag_value(
        args, "--platform-archive", f"{BACKEND_PACKAGE}/amd64", other
    )
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "was supplied for" in result.stderr


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_swapped_records_between_platforms_are_refused(tmp_path, mode):
    args = _args_for(mode, tmp_path)
    amd, arm = (
        tmp_path / "producer-backend-amd64.json",
        tmp_path / "producer-backend-arm64.json",
    )
    args = _replace_flag_value(
        args, "--platform-record", f"{BACKEND_PACKAGE}/amd64", arm
    )
    args = _replace_flag_value(
        args, "--platform-record", f"{BACKEND_PACKAGE}/arm64", amd
    )
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "expected" in result.stderr


@pytest.mark.parametrize("mode", ["publish", "validate"])
@pytest.mark.parametrize(
    "field,value,message",
    [
        ("config_digest", "sha256:" + "0" * 64, "image config is"),
        ("archive_sha256", "0" * 64, "hashes to"),
        ("architecture", "arm64", "architecture"),
        ("image", "praxis-frontend", "image is"),
        ("reference", "ghcr.io/cytechlabs/praxis-backend:9.9.9-amd64", "reference"),
        ("schema", "praxis.platform-record/0", "schema"),
        ("os", "windows", "os is"),
    ],
)
def test_a_record_that_disagrees_with_the_archive_is_refused(
    tmp_path, mode, field, value, message
):
    args = _args_for(mode, tmp_path)
    record = tmp_path / "producer-backend-amd64.json"
    data = json.loads(record.read_text(encoding="utf-8"))
    data[field] = value
    record.write_text(json.dumps(data), encoding="utf-8")
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert message in result.stderr


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_a_record_with_missing_architecture_evidence_is_refused(tmp_path, mode):
    args = _args_for(mode, tmp_path)
    record = tmp_path / "producer-backend-arm64.json"
    data = json.loads(record.read_text(encoding="utf-8"))
    del data["architecture"]
    record.write_text(json.dumps(data), encoding="utf-8")
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "architecture" in result.stderr


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_an_archive_whose_config_is_another_architecture_is_refused(tmp_path, mode):
    """A record and archive that agree with each other but describe an arm64
    image under the amd64 name."""
    args = _args_for(mode, tmp_path)
    _archive(tmp_path, BACKEND_PACKAGE, "amd64", config_arch="arm64")
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "linux/arm64, expected linux/amd64" in result.stderr or (
        "is linux/arm64" in result.stderr
    )


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_an_archive_tagged_for_another_image_is_refused(tmp_path, mode):
    args = _args_for(mode, tmp_path)
    _archive(tmp_path, BACKEND_PACKAGE, "amd64", tag_package=FRONTEND_PACKAGE)
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "is not tagged" in result.stderr


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_an_sbom_of_another_image_config_is_refused(tmp_path, mode):
    """The SBOM names the right image but its ImageID is a different build's."""
    args = _args_for(mode, tmp_path)
    sbom = tmp_path / "sbom-backend-amd64.cdx.json"
    document = json.loads(sbom.read_text(encoding="utf-8"))
    document["metadata"]["component"]["properties"][0]["value"] = "sha256:" + "9" * 64
    sbom.write_text(json.dumps(document), encoding="utf-8")
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "records image id" in result.stderr


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_an_sbom_without_an_image_id_is_refused(tmp_path, mode):
    args = _args_for(mode, tmp_path)
    sbom = tmp_path / "sbom-openbao-arm64.cdx.json"
    document = json.loads(sbom.read_text(encoding="utf-8"))
    document["metadata"]["component"]["properties"] = []
    sbom.write_text(json.dumps(document), encoding="utf-8")
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "records image id" in result.stderr


def test_a_published_sbom_without_architecture_evidence_is_refused(tmp_path):
    args = _publish_args(tmp_path)
    sbom = tmp_path / "sbom-backend-arm64.cdx.json"
    document = json.loads(sbom.read_text(encoding="utf-8"))
    component = document["metadata"]["component"]
    component["purl"] = component["purl"].replace("arch=arm64&", "")
    sbom.write_text(json.dumps(document), encoding="utf-8")
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "records no architecture" in result.stderr


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_one_archive_recorded_under_two_names_is_refused(tmp_path, mode):
    """The same genuine build supplied for two platforms, each with a record
    that names it: the archives and configs may not repeat across the six."""
    args = _args_for(mode, tmp_path)
    shared = tmp_path / "images" / "backend-amd64.tar"
    record = json.loads(
        (tmp_path / "producer-backend-amd64.json").read_text(encoding="utf-8")
    )
    record["architecture"] = "arm64"
    record["reference"] = record["reference"].replace("-amd64", "-arm64")
    (tmp_path / "producer-backend-arm64.json").write_text(
        json.dumps(record), encoding="utf-8"
    )
    args = _replace_flag_value(
        args, "--platform-archive", f"{BACKEND_PACKAGE}/arm64", shared
    )
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0


def test_a_missing_record_or_archive_is_refused(tmp_path):
    for flag in ("--platform-record", "--platform-archive"):
        args = _publish_args(tmp_path)
        index = args.index(flag)
        del args[index : index + 2]
        result = _run_index(tmp_path, *args)
        assert result.returncode != 0
        assert f"{flag}" in result.stderr


def test_the_index_carries_its_schema_migration(tmp_path):
    """A consumer of v1 can migrate from the index itself."""
    result = _run_index(tmp_path, *_publish_args(tmp_path))
    assert result.returncode == 0, result.stderr
    index = json.loads((tmp_path / "release-index.json").read_text(encoding="utf-8"))
    migration = index["schema_migration"]
    assert index["schema"] == "praxis.release-index/2"
    assert migration["from"] == "praxis.release-index/1"
    image = migration["container-image"]
    assert image["removed"] == {"sbom": "platforms[].sbom"}
    assert set(image["added"]["platforms[]"]) >= {
        "architecture",
        "scanned_archive_sha256",
        "image_id",
        "sbom",
        "attestations",
    }
    # Every field the migration says was kept is still on the image.
    component = next(
        (c for c in index["components"] if c["kind"] == "container-image"), None
    )
    assert component is not None, "no container-image component in the index"
    for field in image["kept"]:
        assert field in component, field


def test_validation_mode_cannot_write_to_a_registry():
    """Dry run and validation index: no login, no push, no write token, and the
    index builder itself has no network client."""
    for job in ("build", "validation-index"):
        body = _job_block(job)
        assert "docker/login-action" not in body, job
        assert "docker push" not in body, job
        assert "imagetools create" not in body, job
        assert "packages: write" not in body, job
        assert "actions/attest@" not in body, job
        assert "gh release" not in body or job == "build", job
    source = BUILD_INDEX.read_text(encoding="utf-8")
    for module in ("socket", "urllib.request", "http.client", "requests", "subprocess"):
        assert f"import {module}" not in source, module


def test_index_records_each_platform_as_one_immutable_mapping(tmp_path):
    """One index per image, mapping to the verified platform digests and the
    evidence that scanned them."""
    result = _run_index(tmp_path, *_publish_args(tmp_path))
    assert result.returncode == 0, result.stderr
    index = json.loads((tmp_path / "release-index.json").read_text(encoding="utf-8"))
    images = [c for c in index["components"] if c["kind"] == "container-image"]
    assert len(images) == len(PACKAGES)
    for image in images:
        assert image["digest"] and image["pull_by_digest"]
        assert [p["architecture"] for p in image["platforms"]] == list(ARCHES)
        assert len({p["digest"] for p in image["platforms"]}) == len(ARCHES)


# ----------------------------------------------------------- agent integration


def test_index_consumes_the_published_agent_manifest(tmp_path):
    result = _run_index(tmp_path, *_publish_args(tmp_path))
    assert result.returncode == 0, result.stderr

    index = json.loads((tmp_path / "release-index.json").read_text(encoding="utf-8"))
    agent = next(
        (c for c in index["components"] if c["kind"] == "release-archive"), None
    )
    assert agent is not None, "the index records no agent component"
    assert agent["status"] == "published"
    assert agent["release_tag"] == "agent-v1.0.0"
    assert len(agent["artifacts"]) == 4
    assert agent["signature"]["manifest"] == "checksums.txt"


def test_index_refuses_to_publish_without_the_agent_manifest(tmp_path):
    """The index is the whole-product release record. Publishing one that
    admits the agent is outstanding is still publishing an incomplete record,
    so the agent release has to exist first."""
    args = _publish_args(tmp_path)
    index = args.index("--agent-checksums")
    del args[index : index + 2]
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "publish and verify the agent release" in result.stderr


def test_index_refuses_to_publish_without_naming_an_agent_release(tmp_path):
    args = _publish_args(tmp_path)
    for flag in ("--agent-checksums", "--agent-version", "--agent-tag"):
        index = args.index(flag)
        del args[index : index + 2]
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "agent-tag is required when publishing" in result.stderr


def test_index_rejects_an_incomplete_agent_manifest(tmp_path):
    """A manifest missing an architecture would publish a release record that
    silently ships fewer artifacts than it claims."""
    args = _publish_args(tmp_path)
    _agent_manifest(tmp_path, complete=False)
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "incomplete" in result.stderr


def test_index_rejects_an_agent_manifest_from_another_version(tmp_path):
    """Consuming the previous release's manifest would attach last version's
    checksums to this release."""
    args = _publish_args(tmp_path)
    _agent_manifest(tmp_path, version="v0.9.0")
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "incomplete" in result.stderr


def test_validation_index_may_record_an_unpublished_agent_as_pending(tmp_path):
    """A dry run records nothing permanently, so it may describe an agent
    release that has not been cut yet rather than refusing to run."""
    result = _run_index(
        tmp_path,
        "--mode",
        "validate",
        "--version",
        "1.0.0",
        "--tag",
        "v1.0.0",
        "--commit",
        COMMIT,
        *_validation_images(tmp_path),
        "--agent-tag",
        "agent-v1.0.0",
        "--agent-version",
        "v1.0.0",
    )
    assert result.returncode == 0, result.stderr

    index = json.loads((tmp_path / "release-index.json").read_text(encoding="utf-8"))
    agent = next(
        (c for c in index["components"] if c["kind"] == "release-archive"), None
    )
    assert agent is not None, "the index records no agent component"
    assert agent["status"] == "pending"
    assert agent["artifacts"] == []

    markdown = (tmp_path / "release-index.md").read_text(encoding="utf-8")
    assert "was not published" in markdown


def test_index_rejects_an_agent_tag_that_disagrees_with_its_version(tmp_path):
    args = _publish_args(tmp_path)
    args[args.index("agent-v1.0.0")] = "agent-v0.9.0"
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "does not match agent release" in result.stderr


# ------------------------------------------------------------------- hygiene


def test_index_publishes_no_local_paths(tmp_path):
    """The index is public. Runner and workspace paths are not."""
    result = _run_index(tmp_path, *_publish_args(tmp_path))
    assert result.returncode == 0, result.stderr

    for name in ("release-index.json", "release-index.md"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert str(tmp_path) not in text, f"{name} leaks the working directory"
        assert "praxis-ee" not in text, f"{name} names a private artifact"
        assert "sbom-backend-amd64.cdx.json" in text


def test_index_requires_report_links_rather_than_report_contents(tmp_path):
    """Large scanner output is linked, so a malformed local path cannot be
    smuggled into the public record as a report location."""
    result = _run_index(
        tmp_path,
        *_publish_args(tmp_path),
        "--report",
        "scan reports=/home/runner/work/praxis/trivy.sarif",
    )
    assert result.returncode != 0
    assert "https URL" in result.stderr


# ------------------------------------------------------- absence check (closed)


def _stub(directory: Path, name: str, body: str) -> None:
    """Put a fake `gh` or `docker` on PATH so each answer can be replayed."""
    path = directory / name
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(0o755)


def _link_system_tools(stub_dir: Path, *names: str) -> None:
    """Make real utilities reachable from an isolated PATH.

    Isolation exists to remove one tool, not to strip the shell of `grep` and
    friends. Linking the utilities a script legitimately uses keeps the removal
    surgical."""
    for name in names:
        real = shutil.which(name)
        assert real, f"{name} is required to run this test"
        (stub_dir / name).symlink_to(real)


def _shell_env(stub_dir: Path, isolated: bool) -> dict:
    """Environment for a stubbed script run.

    The default keeps the system directories, because most of these scripts use
    `grep`, `sed`, `sort`, and `awk`.

    ``isolated`` drops them, leaving only the stub directory. A test whose whole
    premise is "this tool is not installed" cannot establish that while the
    runner's real `docker` or `gh` is still two directories away on PATH: it
    would silently exercise the real client instead, which is how these passed
    locally and failed in CI. Bash is invoked by absolute path so isolation does
    not have to retain `/usr/bin` merely to start the shell."""
    path = str(stub_dir) if isolated else f"{stub_dir}:/usr/bin:/bin"
    return {"PATH": path, "HOME": str(stub_dir)}


def _run_absence(stub_dir: Path, *args: str, isolated: bool = False):
    return subprocess.run(
        [BASH, str(ABSENCE), *args],
        capture_output=True,
        text=True,
        timeout=60,
        env=_shell_env(stub_dir, isolated),
        # These tests assert on both success and failure, so a non-zero exit is
        # a result to inspect rather than an error to raise.
        check=False,
    )


NOT_FOUND_GH = 'echo "gh: Not Found (HTTP 404)" >&2; exit 1'
FOUND_GH = 'echo "{\\"tag_name\\": \\"v1.0.0\\"}"; exit 0'


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_absence_check_allows_publication_when_the_release_is_missing(tmp_path):
    _stub(tmp_path, "gh", NOT_FOUND_GH)
    result = _run_absence(tmp_path, "release", "cytechlabs/praxis", "v1.0.0")
    assert result.returncode == 0, result.stderr
    assert "no release v1.0.0 exists" in result.stdout


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_absence_check_refuses_when_the_release_exists(tmp_path):
    _stub(tmp_path, "gh", FOUND_GH)
    result = _run_absence(tmp_path, "release", "cytechlabs/praxis", "v1.0.0")
    assert result.returncode != 0
    assert "already exists" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
@pytest.mark.parametrize(
    "failure",
    [
        'echo "error connecting to api.github.com" >&2; exit 1',
        'echo "gh: Bad credentials (HTTP 401)" >&2; exit 1',
        'echo "gh: API rate limit exceeded (HTTP 403)" >&2; exit 1',
        'echo "gh: Server Error (HTTP 500)" >&2; exit 1',
        "exit 127",
    ],
)
def test_absence_check_fails_closed_on_an_operational_error(tmp_path, failure):
    """The defect this guards: treating any failure as "not found" means an
    expired token or a network blip silently authorises an overwrite."""
    _stub(tmp_path, "gh", failure)
    result = _run_absence(tmp_path, "release", "cytechlabs/praxis", "v1.0.0")
    assert result.returncode != 0
    assert "could not determine" in result.stderr
    assert "already exists" not in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_absence_check_allows_publication_when_the_image_tag_is_missing(tmp_path):
    _stub(
        tmp_path,
        "docker",
        'echo "ERROR: ghcr.io/cytechlabs/praxis-backend:1.0.0: not found" >&2; exit 1',
    )
    result = _run_absence(
        tmp_path, "image", f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}:1.0.0"
    )
    assert result.returncode == 0, result.stderr
    assert "no image" in result.stdout


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_absence_check_refuses_when_the_image_version_exists(tmp_path):
    _stub(
        tmp_path,
        "docker",
        'echo "Name: ghcr.io/cytechlabs/praxis-backend:1.0.0"; exit 0',
    )
    result = _run_absence(
        tmp_path, "image", f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}:1.0.0"
    )
    assert result.returncode != 0
    assert "already exists" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_absence_check_allows_the_first_publish_of_a_new_package(tmp_path):
    """A package that has never been published cannot be described by the
    registry at all, and its refusal looks like an authorization failure. Only
    GitHub confirming the package does not exist resolves that."""
    _stub(
        tmp_path,
        "docker",
        'echo "ERROR: failed to authorize: 403 Forbidden" >&2; exit 1',
    )
    _stub(tmp_path, "gh", NOT_FOUND_GH)
    result = _run_absence(
        tmp_path, "image", f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}:1.0.0"
    )
    assert result.returncode == 0, result.stderr
    assert "has never been published" in result.stdout


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
@pytest.mark.parametrize(
    "package_answer",
    [
        'echo "{\\"name\\": \\"praxis-backend\\"}"; exit 0',  # package does exist
        'echo "gh: Bad credentials (HTTP 401)" >&2; exit 1',  # cannot tell
    ],
)
def test_absence_check_fails_closed_when_the_registry_will_not_answer(
    tmp_path, package_answer
):
    """A registry authorization failure is not evidence of absence."""
    _stub(
        tmp_path,
        "docker",
        'echo "ERROR: failed to authorize: 403 Forbidden" >&2; exit 1',
    )
    _stub(tmp_path, "gh", package_answer)
    result = _run_absence(
        tmp_path, "image", f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}:1.0.0"
    )
    assert result.returncode != 0
    assert "could not determine" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_absence_check_fails_closed_when_the_registry_client_is_absent(tmp_path):
    """Ask an uninstalled tool whether something exists and it will not say
    no; it will fail, which is not the same answer."""
    _stub(tmp_path, "gh", NOT_FOUND_GH)
    result = _run_absence(
        tmp_path,
        "image",
        f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}:1.0.0",
        isolated=True,
    )
    assert result.returncode != 0
    assert "docker is not installed" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_absence_check_fails_closed_when_the_github_client_is_absent(tmp_path):
    """The registry could not answer and the fallback cannot run either, so
    nothing here establishes that the package is free."""
    _stub(
        tmp_path,
        "docker",
        'echo "ERROR: failed to authorize: 403 Forbidden" >&2; exit 1',
    )
    # The script classifies the registry's answer with grep before it reaches
    # the gh check, so grep stays reachable. Only gh is removed.
    _link_system_tools(tmp_path, "grep")
    result = _run_absence(
        tmp_path,
        "image",
        f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}:1.0.0",
        isolated=True,
    )
    assert result.returncode != 0
    assert "gh is not installed" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_absence_check_rejects_a_malformed_image_reference(tmp_path):
    _stub(tmp_path, "docker", "exit 0")
    result = _run_absence(tmp_path, "image", "praxis-backend:1.0.0")
    assert result.returncode != 0
    assert "expected" in result.stderr


# ------------------------------------------------------------ promotion output


# What `docker push` actually prints. The last line is the trap: it ends in a
# digest, so any of this reaching the helper's stdout looks digest-shaped to a
# caller that only greps.
PUSH_OUTPUT = """echo "The push refers to repository [${2%:*}]"
echo "b2d5eeeaba3a: Preparing"
echo "5f70bf18a086: Layer already exists"
echo "b2d5eeeaba3a: Pushed"
echo "${2##*:}: digest: sha256:cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe size: 2402\""""

PUSHED_DIGEST = "sha256:" + "cafebabe" * 8
INDEX_DIGEST = "sha256:" + "1234abcd" * 8
AMD64_DIGEST = "sha256:" + "a1" * 32
ARM64_DIGEST = "sha256:" + "b2" * 32
REPOSITORY = f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}"


def _docker_stub(
    tmp_path: Path,
    repo_digests: str = f"ghcr.io/cytechlabs/praxis-backend@{PUSHED_DIGEST}",
    push_status: int = 0,
    members: tuple = (("amd64", AMD64_DIGEST), ("arm64", ARM64_DIGEST)),
    create_status: int = 0,
) -> Path:
    """A `docker` that talks like the real one: chatty pushes, quiet inspects,
    and an index the registry reads back."""
    log = tmp_path / "pushed.txt"
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.list.v2+json",
        "digest": INDEX_DIGEST,
        "manifests": [
            {"digest": digest, "platform": {"os": "linux", "architecture": arch}}
            for arch, digest in members
        ],
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    _stub(
        tmp_path,
        "docker",
        f"""
case "$1" in
  push)
    {PUSH_OUTPUT}
    echo "$2" >> {log}
    exit {push_status}
    ;;
  tag) exit 0 ;;
  image) printf '%b\\n' "{repo_digests}"; exit 0 ;;
  buildx)
    # buildx imagetools create|inspect
    case "$3" in
      create) echo "create $*" >> {log}; exit {create_status} ;;
      inspect)
        cat {tmp_path}/manifest.json
        exit 0 ;;
    esac ;;
esac
exit 0
""".strip(),
    )
    return log


def _run_promote(stub_dir: Path, *args: str, isolated: bool = False):
    return subprocess.run(
        [BASH, str(PROMOTE), *args],
        capture_output=True,
        text=True,
        timeout=60,
        env=_shell_env(stub_dir, isolated),
        # These tests assert on both success and failure, so a non-zero exit is
        # a result to inspect rather than an error to raise.
        check=False,
    )


def _promote_index(tmp_path: Path, stable: str = "true", major_minor: str = "1.0"):
    return _run_promote(
        tmp_path,
        "index",
        REPOSITORY,
        "1.0.0",
        stable,
        major_minor,
        AMD64_DIGEST,
        ARM64_DIGEST,
    )


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_platform_promotion_reports_only_the_digest_on_stdout(tmp_path):
    """The regression this exists for: the caller captures stdout into a
    single-line workflow output. If push progress shares that channel, the
    digest variable silently becomes a transcript that still contains something
    digest-shaped, so asserting "a digest appears somewhere" would not catch
    it. The whole of stdout has to be the digest and nothing else."""
    _docker_stub(tmp_path)
    result = _run_promote(tmp_path, "platform", REPOSITORY, "1.0.0", "amd64")
    assert result.returncode == 0, result.stderr

    assert re.fullmatch(
        r"sha256:[0-9a-f]{64}", result.stdout.strip()
    ), f"stdout is not exactly one digest: {result.stdout!r}"
    assert result.stdout.strip() == PUSHED_DIGEST
    # The progress was not discarded, just routed away from the digest channel.
    assert "The push refers to repository" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
@pytest.mark.parametrize("arch", ARCHES)
def test_platform_promotion_pushes_only_the_immutable_platform_tag(tmp_path, arch):
    """A platform push must never take a tag a consumer pulls by default."""
    log = _docker_stub(tmp_path)
    result = _run_promote(tmp_path, "platform", REPOSITORY, "1.0.0", arch)
    assert result.returncode == 0, result.stderr
    assert log.read_text(encoding="utf-8").split() == [f"{REPOSITORY}:1.0.0-{arch}"]


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_platform_promotion_refuses_an_unsupported_architecture(tmp_path):
    _docker_stub(tmp_path)
    result = _run_promote(tmp_path, "platform", REPOSITORY, "1.0.0", "s390x")
    assert result.returncode != 0
    assert "unsupported architecture" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_promotion_refuses_an_ambiguous_digest(tmp_path):
    """Two digests for one repository means the daemon holds a stale record;
    picking either one would put a guess in the release record."""
    _docker_stub(
        tmp_path,
        repo_digests=f"{REPOSITORY}@{PUSHED_DIGEST}\\n{REPOSITORY}@{DIGEST}",
    )
    result = _run_promote(tmp_path, "platform", REPOSITORY, "1.0.0", "amd64")
    assert result.returncode != 0
    assert "exactly one digest" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_promotion_refuses_when_no_digest_was_recorded(tmp_path):
    _docker_stub(tmp_path, repo_digests="")
    result = _run_promote(tmp_path, "platform", REPOSITORY, "1.0.0", "amd64")
    assert result.returncode != 0
    assert "exactly one digest" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_promotion_fails_when_the_push_fails(tmp_path):
    _docker_stub(tmp_path, push_status=1)
    result = _run_promote(tmp_path, "platform", REPOSITORY, "1.0.0", "arm64")
    assert result.returncode != 0
    assert not re.fullmatch(r"sha256:[0-9a-f]{64}", result.stdout.strip())


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_index_promotion_creates_the_index_from_exactly_the_two_digests(tmp_path):
    log = _docker_stub(tmp_path)
    result = _promote_index(tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == INDEX_DIGEST
    created = log.read_text(encoding="utf-8")
    assert f"{REPOSITORY}@{AMD64_DIGEST}" in created
    assert f"{REPOSITORY}@{ARM64_DIGEST}" in created
    # No other source can become a member.
    assert created.count("@sha256:") == 2


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_index_promotion_adds_moving_tags_only_for_a_stable_release(tmp_path):
    log = _docker_stub(tmp_path)
    result = _promote_index(tmp_path, stable="false", major_minor="")
    assert result.returncode == 0, result.stderr
    created = log.read_text(encoding="utf-8")
    assert f"--tag {REPOSITORY}:1.0.0" in created
    assert ":latest" not in created
    assert f"{REPOSITORY}:1.0 " not in created

    log.unlink()
    result = _promote_index(tmp_path)
    assert result.returncode == 0, result.stderr
    created = log.read_text(encoding="utf-8")
    assert f"--tag {REPOSITORY}:1.0.0" in created
    assert f"--tag {REPOSITORY}:1.0 " in created
    assert f"--tag {REPOSITORY}:latest" in created


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_index_promotion_requires_a_major_minor_for_a_stable_release(tmp_path):
    _docker_stub(tmp_path)
    result = _promote_index(tmp_path, major_minor="")
    assert result.returncode != 0
    assert "major.minor" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
@pytest.mark.parametrize(
    "members",
    [
        (("amd64", AMD64_DIGEST),),
        (("amd64", AMD64_DIGEST), ("arm64", ARM64_DIGEST), ("arm", DIGEST)),
        (("amd64", AMD64_DIGEST), ("arm64", OTHER_DIGEST)),
        (("amd64", ARM64_DIGEST), ("arm64", AMD64_DIGEST)),
    ],
    ids=["missing-platform", "extra-member", "foreign-digest", "swapped-platforms"],
)
def test_index_promotion_refuses_an_index_that_is_not_the_two_platforms(
    tmp_path, members
):
    """What the registry stored is what is checked, not what was requested."""
    _docker_stub(tmp_path, members=members)
    result = _promote_index(tmp_path)
    assert result.returncode != 0
    assert "index members are" in result.stderr
    assert not re.fullmatch(r"sha256:[0-9a-f]{64}", result.stdout.strip())


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_index_promotion_refuses_one_digest_recorded_for_both_platforms(tmp_path):
    _docker_stub(tmp_path)
    result = _run_promote(
        tmp_path, "index", REPOSITORY, "1.0.0", "false", "", AMD64_DIGEST, AMD64_DIGEST
    )
    assert result.returncode != 0
    assert "identical" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_index_promotion_refuses_a_malformed_digest(tmp_path):
    _docker_stub(tmp_path)
    result = _run_promote(
        tmp_path, "index", REPOSITORY, "1.0.0", "false", "", "latest", ARM64_DIGEST
    )
    assert result.returncode != 0
    assert "not a sha256 digest" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_index_promotion_fails_when_creation_fails(tmp_path):
    _docker_stub(tmp_path, create_status=1)
    result = _promote_index(tmp_path)
    assert result.returncode != 0
    assert not re.fullmatch(r"sha256:[0-9a-f]{64}", result.stdout.strip())


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
@pytest.mark.parametrize("mode", ["platform", "index"])
def test_promotion_fails_closed_without_docker(tmp_path, mode):
    args = (
        ("platform", REPOSITORY, "1.0.0", "amd64")
        if mode == "platform"
        else ("index", REPOSITORY, "1.0.0", "false", "", AMD64_DIGEST, ARM64_DIGEST)
    )
    result = _run_promote(tmp_path, *args, isolated=True)
    assert result.returncode != 0
    assert "docker is not installed" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_promotion_has_no_single_image_mode(tmp_path):
    """The old form pushed one local image and its moving tags. A platform
    image under `latest` would be a single-architecture default."""
    _docker_stub(tmp_path)
    result = _run_promote(tmp_path, REPOSITORY, "1.0.0", "true", "1.0")
    assert result.returncode != 0
    assert "usage" in result.stderr


# ---------------------------------------------------------- tag commit binding


LIGHTWEIGHT_COMMIT = COMMIT
ANNOTATED_TAG_OBJECT = "b" * 40


def _gh_tag_stub(
    tmp_path: Path,
    ref_answer: str,
    tag_answer: str = "",
    ref_status: int = 0,
    tag_status: int = 0,
) -> None:
    """A `gh` that answers the two calls a tag resolution makes.

    The ref endpoint yields `<sha> <type>`; for an annotated tag the tag-object
    endpoint then yields the commit it points at."""
    _stub(
        tmp_path,
        "gh",
        f"""
for arg in "$@"; do
  case "$arg" in
    */git/ref/tags/*) printf '%s\\n' "{ref_answer}"; exit {ref_status} ;;
    */git/tags/*)     printf '%s\\n' "{tag_answer}"; exit {tag_status} ;;
  esac
done
echo "unexpected invocation: $*" >&2
exit 1
""".strip(),
    )


def _run_tag_check(
    stub_dir: Path,
    tag: str = "agent-v1.0.0",
    expected: str = COMMIT,
    isolated: bool = False,
):
    return subprocess.run(
        [BASH, str(TAG_COMMIT), "cytechlabs/praxis", tag, expected],
        capture_output=True,
        text=True,
        timeout=60,
        env=_shell_env(stub_dir, isolated),
        # These tests assert on both success and failure, so a non-zero exit is
        # a result to inspect rather than an error to raise.
        check=False,
    )


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_tag_check_accepts_a_matching_lightweight_tag(tmp_path):
    _gh_tag_stub(tmp_path, f"{LIGHTWEIGHT_COMMIT} commit")
    result = _run_tag_check(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "resolves to" in result.stdout


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_tag_check_accepts_a_matching_annotated_tag(tmp_path):
    """An annotated tag's ref names a tag object, not a commit. Comparing the
    ref's sha directly would reject every annotated release tag."""
    _gh_tag_stub(tmp_path, f"{ANNOTATED_TAG_OBJECT} tag", tag_answer=COMMIT)
    result = _run_tag_check(tmp_path)
    assert result.returncode == 0, result.stderr
    assert COMMIT in result.stdout


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_tag_check_rejects_a_tag_cut_from_another_commit(tmp_path):
    """The defect this guards: an agent tag with the right version but an
    older commit would enter a release index claiming one source commit."""
    _gh_tag_stub(tmp_path, f"{'c' * 40} commit")
    result = _run_tag_check(tmp_path)
    assert result.returncode != 0
    assert "was not cut from" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_tag_check_rejects_an_annotated_tag_peeling_elsewhere(tmp_path):
    _gh_tag_stub(tmp_path, f"{ANNOTATED_TAG_OBJECT} tag", tag_answer="d" * 40)
    result = _run_tag_check(tmp_path)
    assert result.returncode != 0
    assert "was not cut from" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_tag_check_fails_closed_on_a_missing_tag(tmp_path):
    _gh_tag_stub(tmp_path, "gh: Not Found (HTTP 404)", ref_status=1)
    result = _run_tag_check(tmp_path)
    assert result.returncode != 0
    assert "does not exist" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
@pytest.mark.parametrize(
    "failure",
    [
        "error connecting to api.github.com",
        "gh: Bad credentials (HTTP 401)",
        "gh: Server Error (HTTP 500)",
    ],
)
def test_tag_check_fails_closed_on_a_resolution_error(tmp_path, failure):
    _gh_tag_stub(tmp_path, failure, ref_status=1)
    result = _run_tag_check(tmp_path)
    assert result.returncode != 0
    assert "could not resolve" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_tag_check_fails_closed_when_an_annotated_tag_cannot_be_peeled(tmp_path):
    _gh_tag_stub(
        tmp_path,
        f"{ANNOTATED_TAG_OBJECT} tag",
        tag_answer="gh: Server Error (HTTP 500)",
        tag_status=1,
    )
    result = _run_tag_check(tmp_path)
    assert result.returncode != 0
    assert "could not peel" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_tag_check_rejects_an_unsupported_object_type(tmp_path):
    """A tag pointing at a tree or blob resolves to something that is not a
    source state at all."""
    _gh_tag_stub(tmp_path, f"{'e' * 40} tree")
    result = _run_tag_check(tmp_path)
    assert result.returncode != 0
    assert "unsupported object type" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_tag_check_fails_closed_without_the_github_client(tmp_path):
    result = _run_tag_check(tmp_path, isolated=True)
    assert result.returncode != 0
    assert "gh is not installed" in result.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_tag_check_rejects_an_abbreviated_expected_commit(tmp_path):
    _gh_tag_stub(tmp_path, f"{COMMIT} commit")
    result = _run_tag_check(tmp_path, expected=COMMIT[:12])
    assert result.returncode != 0
    assert "40 character sha" in result.stderr


def test_publish_workflow_uses_the_shared_absence_check(tmp_path):
    """Keeping the classification in one tested script is what stops the
    workflow from re-growing an untested `|| true`."""
    publish = _job_block("publish")
    assert "|| true" not in publish
    # The release, each image index tag, and each per-platform tag.
    assert publish.count("scripts/check-release-absence.sh") == 3


def test_runbook_documents_the_operator_surface():
    """The runbook is the only place a new operator learns the GHCR specifics
    the workflow assumes."""
    text = GHCR_RUNBOOK.read_text(encoding="utf-8")
    for expected in (
        f"{REGISTRY}/{OWNER}/{BACKEND_PACKAGE}",
        f"{REGISTRY}/{OWNER}/{FRONTEND_PACKAGE}",
        "GITHUB_TOKEN",
        "gh attestation verify",
        "docker buildx imagetools inspect",
        "package visibility",
    ):
        assert expected in text, f"runbook does not cover {expected!r}"


@pytest.mark.parametrize(
    "path",
    [
        PUBLISH_WORKFLOW,
        BUILD_INDEX,
        GHCR_RUNBOOK,
    ],
)
def test_release_surface_stays_ascii(path):
    """These files are copied into terminals, release bodies, and runbooks."""
    text = path.read_text(encoding="utf-8")
    offending = sorted({ch for ch in text if ord(ch) > 127})
    assert not offending, f"{path.name} contains non-ASCII characters {offending}"


# ------------------------------------------------ paid dry run in a public repo


def _step_block(job: str, name: str) -> str:
    body = _job_block(job)
    return body.split(f"- name: {name}", 1)[1].split("\n      - ", 1)[0]


def _upload_steps(job: str) -> list:
    body = _job_block(job)
    return [
        block
        for block in re.split(r"\n      - ", body)
        if "actions/upload-artifact@" in block
    ]


def test_a_paid_run_uploads_nothing_from_any_job():
    """Paid bytes and paid metadata (SBOMs, reports, hashes naming the paid
    component) stay in the build runner: this repository is public, so its
    Actions artifacts are readable by anyone who can read it."""
    steps = _upload_steps("build")
    assert len(steps) == 3
    for block in steps:
        assert "needs.verify.outputs.praxis_ee != '1'" in block, block[:80]
    assert "images/backend-${{ matrix.arch }}.tar" in "".join(steps)
    # The summary reads counts out of the paid reports, so it is withheld too.
    summary = _step_block("build", "Summarize scan evidence")
    assert "needs.verify.outputs.praxis_ee != '1'" in summary
    # Nothing downstream consumes what a paid run does not upload.
    index = _job_block("validation-index")
    assert "needs.verify.outputs.praxis_ee != '1'" in index.split("runs-on:", 1)[0]
    publish = _job_block("publish").split("runs-on:", 1)[0]
    assert "needs.verify.outputs.praxis_ee != '1'" in publish


def test_paid_publication_is_refused_until_private_staging_exists():
    """Handing a paid image to the publish job needs an artifact, which would be
    public and would come before the publication boundary."""
    verify = _job_block("verify")
    refusal = verify.split("praxis_ee=1", 1)[1].split("else", 1)[0]
    assert '[ "$publish" = "true" ]' in refusal
    assert "no private image staging is configured" in refusal
    assert "exit 1" in refusal


def test_no_artifact_carries_the_private_wheel_or_its_staging_directory():
    text = _workflow_text()
    for block in re.findall(r"upload-artifact@.*?(?=\n      - |\n  [a-z])", text, re.S):
        assert "ee-wheels" not in block
        assert "ee-staging" not in block
        assert ".whl" not in block
    assert text.count("upload-artifact@") == 4


def test_each_leg_verifies_its_own_archives_in_every_mode():
    build = _job_block("build")
    step = _step_block("build", "Verify the archives against their records and SBOMs")
    assert "if:" not in step.split("run:", 1)[0]
    assert "scripts/verify-platform-archives.py" in step
    # After the SBOMs exist and before anything is uploaded for others.
    assert build.index("- name: SBOM (openbao)") < build.index(
        "Verify the archives against their records and SBOMs"
    )
    assert build.index(
        "Verify the archives against their records and SBOMs"
    ) < build.index("Upload the gated images")


def test_a_paid_dry_run_says_what_it_withholds():
    step = _step_block("build", "Say what a paid dry run withholds")
    assert "needs.verify.outputs.praxis_ee == '1'" in step
    assert "secrets." not in step


def test_the_paid_token_is_not_echoed():
    step = _step_block("build", "Fetch paid capability wheel")
    assert 'echo "$GH_TOKEN' not in step and "echo $GH_TOKEN" not in step
    assert "set -x" not in step


VERIFY = REPO_ROOT / "scripts" / "verify-platform-archives.py"


def _run_verify(tmp_path: Path, arch: str):
    return subprocess.run(
        [
            sys.executable,
            "-I",
            str(VERIFY),
            "--registry",
            REGISTRY,
            "--owner",
            OWNER,
            "--version",
            "1.0.0",
            "--arch",
            arch,
            "--images",
            str(tmp_path / "images"),
            "--evidence",
            str(tmp_path),
            "--sboms",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _leg_inputs(tmp_path: Path, arch: str) -> None:
    for short, package in zip(SHORT_NAMES, PACKAGES):
        _archive(tmp_path, package, arch)
        # The leg's own producer record name and SBOM name.
        (tmp_path / f"producer-{short}-{arch}.json").rename(
            tmp_path / f"producer-{short}-{arch}-1.0.0.json"
        )
        reference = f"{REGISTRY}/{OWNER}/{package}:1.0.0-{arch}"
        _write_sbom(
            tmp_path, f"sbom-{short}-{arch}-1.0.0.cdx.json", _sbom(reference, arch=arch)
        )


@pytest.mark.parametrize("arch", ARCHES)
def test_a_leg_verifies_its_archives_without_any_upload(tmp_path, arch):
    _leg_inputs(tmp_path, arch)
    result = _run_verify(tmp_path, arch)
    assert result.returncode == 0, result.stderr
    assert result.stdout.count("verified ") == len(PACKAGES)


@pytest.mark.parametrize("arch", ARCHES)
def test_a_leg_refuses_a_tampered_archive(tmp_path, arch):
    _leg_inputs(tmp_path, arch)
    archive = tmp_path / "images" / f"openbao-{arch}.tar"
    data = bytearray(archive.read_bytes())
    data[-1] ^= 0xFF
    archive.write_bytes(bytes(data))
    result = _run_verify(tmp_path, arch)
    assert result.returncode != 0
    assert "hashes to" in result.stderr


def test_a_leg_refuses_an_sbom_of_another_image_config(tmp_path):
    _leg_inputs(tmp_path, "arm64")
    sbom = tmp_path / "sbom-backend-arm64-1.0.0.cdx.json"
    document = json.loads(sbom.read_text(encoding="utf-8"))
    document["metadata"]["component"]["properties"][0]["value"] = "sha256:" + "7" * 64
    sbom.write_text(json.dumps(document), encoding="utf-8")
    result = _run_verify(tmp_path, "arm64")
    assert result.returncode != 0
    assert "records image id" in result.stderr


def test_the_paid_release_is_pinned_once_before_both_legs():
    """One release tag and one expected version, held as secrets so they never
    reach the public run page or logs, are checked for every architecture
    before any leg starts. Each leg must reproduce the pinned wheel-set hash."""
    pin = _job_block("paid-pin")
    assert "secrets.PRAXIS_EE_RELEASE_TAG" in pin
    assert "secrets.PRAXIS_EE_WHEEL_VERSION" in pin
    assert "--check-all-arches" in pin
    assert "--expected-version" in pin
    assert "pin: ${{ steps.pin.outputs.pin }}" in pin
    # Only a hash leaves the job.
    assert 'echo "pin=$pin"' in pin
    assert "needs.verify.outputs.praxis_ee == '1'" in pin.split("runs-on:", 1)[0]
    build = _job_block("build")
    assert "needs: [verify, paid-pin]" in build
    fetch = _step_block("build", "Fetch paid capability wheel")
    assert "PIN: ${{ needs.paid-pin.outputs.pin }}" in fetch
    assert '[ "$seen" != "$PIN" ]' in fetch
    assert '--expected-version "$PAID_VERSION"' in fetch
    # The tag is the pinned one, not whatever is newest.
    assert 'gh release download "$PAID_TAG"' in fetch
    assert "latest" not in fetch


def test_the_paid_path_keeps_names_and_versions_out_of_public_logs():
    for block in (
        _step_block("build", "Fetch paid capability wheel"),
        _step_block("paid-pin", "Resolve and check the pinned release"),
    ):
        assert "--quiet" in block
        assert not re.search(r"(^|\s)ls\s", block)
        assert "set -x" not in block
        assert ">/dev/null" in block
        # The download's own output, which names assets, is discarded.
        assert "--dir ee-staging >/dev/null 2>&1" in block
    dockerfile = (REPO_ROOT / "backend" / "Dockerfile.prod").read_text(encoding="utf-8")
    assert "pip install -q --no-cache-dir --no-index --no-deps" in dockerfile


def test_a_paid_run_disables_the_build_record_and_summary_for_every_build_step():
    """docker/build-push-action uploads a .dockerbuild record and writes a build
    summary unless told not to; for a paid run both would be public."""
    text = _workflow_text()
    build = _job_block("build")
    head = build.split("    steps:", 1)[0]
    for name in ("DOCKER_BUILD_RECORD_UPLOAD", "DOCKER_BUILD_SUMMARY"):
        line = re.search(rf"^\s+{name}: (.+)$", head, re.M)
        assert line, name
        assert "needs.verify.outputs.praxis_ee == '1' && 'false'" in line.group(1)
        # Nothing re-enables it lower down.
        assert build.count(f"{name}:") == 1
    steps = re.split(r"\n      - ", build.split("    steps:", 1)[1])
    builders = [x for x in steps if "docker/build-push-action@" in x]
    assert len(builders) == 3  # backend, frontend, OpenBao runtime
    for block in builders:
        assert "push: false" in block
        assert "load: true" in block
        assert "env:" not in block  # job-level setting applies unchanged
    # No other job builds, so no other job can upload a record.
    assert text.count("docker/build-push-action@") == 3


# ----------------------------------------- containerd image store (amd64 runner)


def _oci_archive(
    tmp_path: Path,
    package: str,
    arch: str,
    config_digest_override: str = "",
    layers: tuple = (b"layer-one", b"layer-two"),
    manifest_layers: tuple = None,
    annotations: dict = None,
    set_record_id: bool = True,
) -> str:
    """Rewrite a leg archive the way `docker save` writes it with the containerd
    image store: manifest.json naming ordered layer blobs, plus an OCI layout
    whose manifest points at the same config and layers. Returns the digest of
    the image manifest, which is what that store reports as the image id.
    `manifest_layers` lets the OCI manifest disagree with manifest.json."""
    short = package.removeprefix("praxis-")
    archive = tmp_path / "images" / f"{short}-{arch}.tar"
    members = {}
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            members[member.name] = tar.extractfile(member).read()
    config_digest = (
        config_digest_override
        or "sha256:" + hashlib.sha256(members["config.json"]).hexdigest()
    )

    def blob_name(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    for data in tuple(layers) + tuple(manifest_layers or ()):
        members[f"blobs/sha256/{blob_name(data)}"] = data
    saved = json.loads(members["manifest.json"])
    saved[0]["Layers"] = [f"blobs/sha256/{blob_name(d)}" for d in layers]
    members["manifest.json"] = json.dumps(saved).encode()
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"digest": config_digest, "size": 1},
            "layers": [
                {"digest": f"sha256:{blob_name(d)}", "size": len(d)}
                for d in (layers if manifest_layers is None else manifest_layers)
            ],
        }
    ).encode()
    digest = blob_name(manifest)
    members[f"blobs/sha256/{digest}"] = manifest
    descriptor = {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": f"sha256:{digest}",
        "size": len(manifest),
    }
    if annotations:
        descriptor["annotations"] = annotations
    members["index.json"] = json.dumps(
        {"schemaVersion": 2, "manifests": [descriptor]}
    ).encode()
    with tarfile.open(archive, "w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    record_path = tmp_path / f"producer-{short}-{arch}-1.0.0.json"
    if not record_path.exists():
        record_path = tmp_path / f"producer-{short}-{arch}.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    record["archive_sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    if set_record_id:
        record["docker_image_id"] = f"sha256:{digest}"
    record_path.write_text(json.dumps(record), encoding="utf-8")
    return f"sha256:{digest}"


def _set_sbom_image_id(tmp_path: Path, short: str, arch: str, value: str) -> None:
    path = tmp_path / f"sbom-{short}-{arch}-1.0.0.cdx.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["metadata"]["component"]["properties"][0]["value"] = value
    path.write_text(json.dumps(document), encoding="utf-8")


def test_a_containerd_store_sbom_id_is_the_archives_own_manifest_digest(tmp_path):
    """Hosted run 47633209176 (amd64): the scanner read the daemon id, which the
    containerd store reports as the manifest digest, not the config digest."""
    _leg_inputs(tmp_path, "amd64")
    manifest = _oci_archive(tmp_path, "praxis-backend", "amd64")
    _set_sbom_image_id(tmp_path, "backend", "amd64", manifest)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode == 0, result.stderr


def test_a_classic_store_sbom_id_is_still_the_config_digest(tmp_path):
    _leg_inputs(tmp_path, "arm64")
    _oci_archive(tmp_path, "praxis-backend", "arm64")
    result = _run_verify(tmp_path, "arm64")
    assert result.returncode == 0, result.stderr


def test_a_manifest_of_another_image_is_not_accepted(tmp_path):
    """The identity gate is unchanged for mismatched bytes: a manifest digest is
    accepted only when its blob is in this archive and points at its config."""
    _leg_inputs(tmp_path, "amd64")
    _oci_archive(tmp_path, "praxis-backend", "amd64")
    other = _oci_archive(tmp_path, "praxis-frontend", "amd64")
    _set_sbom_image_id(tmp_path, "backend", "amd64", other)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "records image id" in result.stderr


def test_a_manifest_naming_a_different_config_is_not_accepted(tmp_path):
    _leg_inputs(tmp_path, "amd64")
    forged = _oci_archive(
        tmp_path,
        "praxis-backend",
        "amd64",
        config_digest_override="sha256:" + "5" * 64,
        set_record_id=False,
    )
    _set_sbom_image_id(tmp_path, "backend", "amd64", forged)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "records image id" in result.stderr


def test_an_unrelated_digest_is_still_refused_on_an_oci_archive(tmp_path):
    _leg_inputs(tmp_path, "amd64")
    _oci_archive(tmp_path, "praxis-backend", "amd64")
    _set_sbom_image_id(tmp_path, "backend", "amd64", "sha256:" + "9" * 64)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "records image id" in result.stderr


def test_a_record_with_a_foreign_daemon_id_is_refused(tmp_path):
    _leg_inputs(tmp_path, "amd64")
    _oci_archive(tmp_path, "praxis-backend", "amd64")
    path = tmp_path / "producer-backend-amd64-1.0.0.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    record["docker_image_id"] = "sha256:" + "8" * 64
    path.write_text(json.dumps(record), encoding="utf-8")
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "docker_image_id" in result.stderr


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_the_index_accepts_the_manifest_id_in_both_modes_and_records_the_config(
    tmp_path, mode
):
    args = _args_for(mode, tmp_path)
    manifest = _oci_archive(tmp_path, "praxis-backend", "amd64")
    sbom = tmp_path / "sbom-backend-amd64.cdx.json"
    document = json.loads(sbom.read_text(encoding="utf-8"))
    document["metadata"]["component"]["properties"][0]["value"] = manifest
    sbom.write_text(json.dumps(document), encoding="utf-8")
    result = _run_index(tmp_path, *args)
    assert result.returncode == 0, result.stderr
    index = json.loads((tmp_path / "release-index.json").read_text(encoding="utf-8"))
    backend = next(
        (c for c in index["components"] if c["name"] == BACKEND_PACKAGE), None
    )
    assert backend is not None, f"no {BACKEND_PACKAGE} component in the index"
    amd64 = next(
        (p for p in backend["platforms"] if p["architecture"] == "amd64"), None
    )
    assert amd64 is not None, "no amd64 platform on the backend component"
    # The index still binds the config digest, never the daemon's manifest id.
    assert amd64["image_id"] == _config(BACKEND_PACKAGE, "amd64")[1]
    assert amd64["image_id"] != manifest


@pytest.mark.parametrize("mode", ["publish", "validate"])
def test_the_index_refuses_another_images_manifest_id_in_both_modes(tmp_path, mode):
    args = _args_for(mode, tmp_path)
    _oci_archive(tmp_path, "praxis-backend", "amd64")
    other = _oci_archive(tmp_path, "praxis-frontend", "amd64")
    sbom = tmp_path / "sbom-backend-amd64.cdx.json"
    document = json.loads(sbom.read_text(encoding="utf-8"))
    document["metadata"]["component"]["properties"][0]["value"] = other
    sbom.write_text(json.dumps(document), encoding="utf-8")
    result = _run_index(tmp_path, *args)
    assert result.returncode != 0
    assert "records image id" in result.stderr


def _set_record_id(tmp_path: Path, short: str, arch: str, value) -> None:
    path = tmp_path / f"producer-{short}-{arch}-1.0.0.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    if value is ...:
        record.pop("docker_image_id", None)
    else:
        record["docker_image_id"] = value
    path.write_text(json.dumps(record), encoding="utf-8")


@pytest.mark.parametrize("value", [..., None, "", 7])
def test_a_record_without_a_usable_daemon_id_is_refused(tmp_path, value):
    """The producer id is required: absent, null, empty or not a string."""
    _leg_inputs(tmp_path, "arm64")
    _set_record_id(tmp_path, "backend", "arm64", value)
    result = _run_verify(tmp_path, "arm64")
    assert result.returncode != 0
    assert "docker_image_id" in result.stderr


@pytest.mark.parametrize("store", ["classic", "containerd"])
def test_both_valid_daemon_id_forms_are_accepted(tmp_path, store):
    _leg_inputs(tmp_path, "amd64")
    manifest = _oci_archive(tmp_path, "praxis-backend", "amd64", set_record_id=False)
    value = _config("praxis-backend", "amd64")[1] if store == "classic" else manifest
    _set_record_id(tmp_path, "backend", "amd64", value)
    _set_sbom_image_id(tmp_path, "backend", "amd64", value)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode == 0, result.stderr


def test_same_config_with_different_layers_is_not_the_tagged_image(tmp_path):
    """A manifest naming the scanned config but other layer blobs does not
    describe the tagged image in manifest.json."""
    _leg_inputs(tmp_path, "amd64")
    forged = _oci_archive(
        tmp_path,
        "praxis-backend",
        "amd64",
        manifest_layers=(b"layer-one", b"something-else"),
    )
    _set_record_id(tmp_path, "backend", "amd64", forged)
    _set_sbom_image_id(tmp_path, "backend", "amd64", forged)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "docker_image_id" in result.stderr


def test_same_layers_in_another_order_is_not_the_tagged_image(tmp_path):
    _leg_inputs(tmp_path, "amd64")
    forged = _oci_archive(
        tmp_path,
        "praxis-backend",
        "amd64",
        manifest_layers=(b"layer-two", b"layer-one"),
    )
    _set_record_id(tmp_path, "backend", "amd64", forged)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "docker_image_id" in result.stderr


@pytest.mark.parametrize(
    "annotations",
    [
        {"io.containerd.image.name": f"{REGISTRY}/{OWNER}/praxis-frontend:1.0.0-amd64"},
        {"org.opencontainers.image.ref.name": "1.0.0-arm64"},
    ],
)
def test_a_manifest_named_for_an_unrelated_tag_is_refused(tmp_path, annotations):
    _leg_inputs(tmp_path, "amd64")
    forged = _oci_archive(tmp_path, "praxis-backend", "amd64", annotations=annotations)
    _set_record_id(tmp_path, "backend", "amd64", forged)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "docker_image_id" in result.stderr


def test_a_manifest_named_for_the_tagged_image_is_accepted(tmp_path):
    _leg_inputs(tmp_path, "amd64")
    reference = f"{REGISTRY}/{OWNER}/praxis-backend:1.0.0-amd64"
    manifest = _oci_archive(
        tmp_path,
        "praxis-backend",
        "amd64",
        annotations={
            "io.containerd.image.name": reference,
            "org.opencontainers.image.ref.name": "1.0.0-amd64",
        },
    )
    _set_sbom_image_id(tmp_path, "backend", "amd64", manifest)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode == 0, result.stderr


def test_the_tagged_entry_must_be_the_one_selected_in_manifest_json(tmp_path):
    """Two tags in the archive: the manifest is bound to the entry selected by
    the build reference, never to another entry's layers."""
    _leg_inputs(tmp_path, "amd64")
    manifest = _oci_archive(tmp_path, "praxis-backend", "amd64")
    archive = tmp_path / "images" / "backend-amd64.tar"
    members = {}
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            members[member.name] = tar.extractfile(member).read()
    saved = json.loads(members["manifest.json"])
    saved[0]["RepoTags"] = [f"{REGISTRY}/{OWNER}/praxis-backend:other"]
    members["manifest.json"] = json.dumps(saved).encode()
    with tarfile.open(archive, "w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    record = tmp_path / "producer-backend-amd64-1.0.0.json"
    document = json.loads(record.read_text(encoding="utf-8"))
    document["archive_sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    record.write_text(json.dumps(document), encoding="utf-8")
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "is not tagged" in result.stderr
    assert manifest


# ------------------------------- the publish job's reload check, actually run

STUB_DOCKER = r"""#!/usr/bin/env bash
# Controlled stand-in for the docker CLI: no daemon, no registry.
set -euo pipefail
case "$1 $2" in
  "load --input") echo "load $3" >> "$STUB_DIR/calls"; exit 0 ;;
esac
if [ "$1 $2" = "image inspect" ]; then
  fmt="$4"; ref="$5"
  case "$fmt" in
    *Os*) echo "linux/${ref##*-}" ;;
    # What the daemon calls the image id differs by store; the check under
    # test must not depend on it.
    *Id*) if [ "$STUB_STORE" = containerd ]; then echo "sha256:$(printf 'f%.0s' $(seq 1 64))"; else echo "sha256:$(printf 'e%.0s' $(seq 1 64))"; fi ;;
  esac
  exit 0
fi
if [ "$1" = save ]; then
  ref="$2"; out="$4"; key="$(printf '%s' "$ref" | tr '/:' '__')"
  work="$(mktemp -d)"
  cp "$STUB_DIR/config-$key.json" "$work/cfg.json"
  printf '[{"Config":"cfg.json","RepoTags":["%s"],"Layers":[]}]' "$ref" > "$work/manifest.json"
  tar -C "$work" -cf "$out" manifest.json cfg.json
  exit 0
fi
echo "unexpected docker call: $*" >&2
exit 99
"""


def _reload_script() -> str:
    block = _step_block("publish", "Load the gated images")
    body = block.split("run: |\n", 1)[1]
    return "\n".join(
        line[10:] if line.startswith(" " * 10) else line for line in body.splitlines()
    )


def _run_reload(tmp_path: Path, store: str, tamper: str = ""):
    stub = tmp_path / "bin"
    stub.mkdir()
    docker = stub / "docker"
    docker.write_text(STUB_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    state = tmp_path / "state"
    state.mkdir()
    evidence = tmp_path / "scan-evidence"
    evidence.mkdir()
    for short, package in zip(SHORT_NAMES, PACKAGES):
        for arch in ARCHES:
            body, digest = _config(package, arch)
            reference = f"{REGISTRY}/{OWNER}/{package}:1.0.0-{arch}"
            key = re.sub(r"[/:]", "_", reference)
            loaded = body if f"{package}/{arch}" != tamper else body + b" "
            (state / f"config-{key}.json").write_bytes(loaded)
            (evidence / f"producer-{short}-{arch}-1.0.0.json").write_text(
                json.dumps({"config_digest": digest}), encoding="utf-8"
            )
    script = tmp_path / "reload.sh"
    script.write_text(_reload_script(), encoding="utf-8")
    env = {
        "PATH": f"{stub}:/usr/bin:/bin",
        "STUB_DIR": str(state),
        "STUB_STORE": store,
        "VERSION": "1.0.0",
        "REGISTRY": REGISTRY,
        "OWNER": OWNER,
        "BACKEND_PACKAGE": "praxis-backend",
        "FRONTEND_PACKAGE": "praxis-frontend",
        "OPENBAO_PACKAGE": "praxis-openbao",
    }
    return (
        subprocess.run(
            ["bash", str(script)],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        ),
        state,
    )


@pytest.mark.skipif(shutil.which("jq") is None, reason="needs jq, as the runner has")
@pytest.mark.parametrize("store", ["classic", "containerd"])
def test_the_reload_check_passes_on_a_matching_config_whatever_the_store_id(
    tmp_path, store
):
    result, state = _run_reload(tmp_path, store)
    assert result.returncode == 0, result.stderr
    calls = (state / "calls").read_text(encoding="utf-8").splitlines()
    assert len(calls) == len(ARCHES) * len(PACKAGES)


@pytest.mark.skipif(shutil.which("jq") is None, reason="needs jq, as the runner has")
@pytest.mark.parametrize("store", ["classic", "containerd"])
@pytest.mark.parametrize("tamper", ["praxis-backend/amd64", "praxis-openbao/arm64"])
def test_the_reload_check_refuses_a_mismatching_config_before_promotion(
    tmp_path, store, tamper
):
    result, _ = _run_reload(tmp_path, store, tamper=tamper)
    assert result.returncode != 0
    assert "the gate accepted" in result.stderr
    assert "unexpected docker call" not in result.stderr
    # Nothing after the reload is reached: the step is what stops promotion.
    publish = _job_block("publish")
    assert publish.index("Load the gated images") < publish.index(
        "Promote the platform images"
    )


# ----------------------------------------------- layer members are hashed, always


def _rewrite_archive(tmp_path: Path, short: str, arch: str, mutate) -> None:
    archive = tmp_path / "images" / f"{short}-{arch}.tar"
    members = {}
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            members[member.name] = tar.extractfile(member).read()
    mutate(members)
    with tarfile.open(archive, "w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    record = tmp_path / f"producer-{short}-{arch}-1.0.0.json"
    document = json.loads(record.read_text(encoding="utf-8"))
    document["archive_sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    record.write_text(json.dumps(document), encoding="utf-8")


def _layer_name(data: bytes) -> str:
    return f"blobs/sha256/{hashlib.sha256(data).hexdigest()}"


def _id_form(tmp_path: Path, form: str) -> None:
    """Record and SBOM carry either the config digest (classic store) or the
    manifest digest (containerd store)."""
    manifest = _oci_archive(tmp_path, "praxis-backend", "amd64")
    value = _config("praxis-backend", "amd64")[1] if form == "config" else manifest
    _set_record_id(tmp_path, "backend", "amd64", value)
    _set_sbom_image_id(tmp_path, "backend", "amd64", value)


@pytest.mark.parametrize("form", ["config", "manifest"])
def test_a_missing_layer_member_is_refused_for_both_id_forms(tmp_path, form):
    _leg_inputs(tmp_path, "amd64")
    _id_form(tmp_path, form)
    _rewrite_archive(
        tmp_path, "backend", "amd64", lambda m: m.pop(_layer_name(b"layer-two"))
    )
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "missing the layer" in result.stderr


@pytest.mark.parametrize("form", ["config", "manifest"])
def test_a_layer_whose_bytes_do_not_match_its_name_is_refused(tmp_path, form):
    _leg_inputs(tmp_path, "amd64")
    _id_form(tmp_path, form)

    def corrupt(members):
        members[_layer_name(b"layer-one")] = b"layer-one but different"

    _rewrite_archive(tmp_path, "backend", "amd64", corrupt)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "not its own name" in result.stderr


@pytest.mark.parametrize("form", ["config", "manifest"])
def test_intact_layers_are_accepted_for_both_id_forms(tmp_path, form):
    _leg_inputs(tmp_path, "amd64")
    _id_form(tmp_path, form)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode == 0, result.stderr


def _classic_archive(tmp_path: Path, layer_bytes: bytes, present: bool) -> None:
    """A genuine classic docker save: layers under <id>/layer.tar, no OCI
    layout, the config digest as the image id."""

    def classic(members):
        saved = json.loads(members["manifest.json"])
        saved[0]["Layers"] = ["abc123/layer.tar"]
        members["manifest.json"] = json.dumps(saved).encode()
        if present:
            members["abc123/layer.tar"] = layer_bytes

    _rewrite_archive(tmp_path, "backend", "amd64", classic)


def test_a_classic_non_oci_archive_still_verifies(tmp_path):
    _leg_inputs(tmp_path, "amd64")
    _classic_archive(tmp_path, b"any layer bytes", present=True)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode == 0, result.stderr


def test_a_classic_archive_missing_its_layer_is_refused(tmp_path):
    _leg_inputs(tmp_path, "amd64")
    _classic_archive(tmp_path, b"", present=False)
    result = _run_verify(tmp_path, "amd64")
    assert result.returncode != 0
    assert "missing the layer" in result.stderr


def test_each_layer_is_hashed_once_per_verification(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("bri", BUILD_INDEX)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _leg_inputs(tmp_path, "amd64")
    _oci_archive(tmp_path, "praxis-backend", "amd64")

    def repeat(members):
        saved = json.loads(members["manifest.json"])
        saved[0]["Layers"] = saved[0]["Layers"] + [saved[0]["Layers"][0]]
        members["manifest.json"] = json.dumps(saved).encode()

    _rewrite_archive(tmp_path, "backend", "amd64", repeat)
    seen = []
    real = module._hash_member
    module._hash_member = lambda tar, name: (seen.append(name), real(tar, name))[1]
    try:
        # A repeated layer in the list is still one member, hashed once; the
        # OCI manifest then disagrees with the list, which is refused after.
        with pytest.raises(SystemExit):
            module._verify_platform_archive(
                "praxis-backend",
                "amd64",
                f"{REGISTRY}/{OWNER}/praxis-backend:1.0.0-amd64",
                tmp_path / "producer-backend-amd64-1.0.0.json",
                tmp_path / "images" / "backend-amd64.tar",
            )
    finally:
        module._hash_member = real
    assert sorted(seen) == sorted(set(seen))
    assert len(seen) == 2


# ------------------------------------------- job scheduling across the needs chain

# What GitHub does with a job `if` that has no status function: it adds
# success(), and success() is false when any transitive ancestor was skipped.
# The optional paid-pin job is skipped on every public run and is an ancestor of
# build, so a job that relied on the implicit check was skipped (run
# 47663449460: both builds passed, validation index skipped).
_STATUS_FUNCTIONS = ("success()", "failure()", "always()", "cancelled()")
_NEEDS = {
    "paid-pin": ["verify"],
    "build": ["verify", "paid-pin"],
    "validation-index": ["verify", "build"],
    "publish": ["verify", "build", "validation-index"],
}


def _job_condition(job: str) -> str:
    header = _job_block(job).split("    steps:", 1)[0]
    match = re.search(r"^    if: (.*?)(?=^    [a-z-]+:|\Z)", header, re.M | re.S)
    assert match, f"{job} has no if"
    text = " ".join(match.group(1).replace(">-", " ").split())
    return text.removeprefix("${{").removesuffix("}}").strip()


def _ancestors(job: str) -> set:
    found, pending = set(), list(_NEEDS[job])
    while pending:
        parent = pending.pop()
        if parent not in found:
            found.add(parent)
            pending += _NEEDS.get(parent, [])
    return found


def _python_expression(condition: str) -> str:
    """Translate a workflow `if` into the Python the evaluator understands."""
    expression = condition.replace("!cancelled()", "(not _cancelled)")
    expression = re.sub(r"needs\.([a-z-]+)\.result", r"_r['\1']", expression)
    expression = re.sub(r"needs\.verify\.outputs\.(\w+)", r"_o['\1']", expression)
    expression = expression.replace("github.repository", "_repo")
    return expression.replace("&&", " and ").replace("||", " or ")


def _would_run(job: str, results: dict, outputs: dict, cancelled: bool = False) -> bool:
    condition = _job_condition(job)
    explicit = any(fn in condition for fn in _STATUS_FUNCTIONS)
    if not explicit:
        # Implicit success(): every transitive ancestor must have succeeded.
        if cancelled or any(results[a] != "success" for a in _ancestors(job)):
            return False
    expression = _python_expression(condition)
    environment = {
        "_r": results,
        "_o": outputs,
        "_cancelled": cancelled,
        "_repo": "cytechlabs/praxis",
    }
    return bool(_evaluate(ast.parse(expression, mode="eval").body, environment))


def _evaluate(node: ast.AST, environment: dict):
    """Evaluate the boolean subset the workflow conditions use, and nothing else.

    Any other construct raises, so a condition that grows beyond what this
    model understands fails the test instead of being guessed at.
    """
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return environment[node.id]
    if isinstance(node, ast.Subscript):
        return _evaluate(node.value, environment)[_evaluate(node.slice, environment)]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not _evaluate(node.operand, environment)
    if isinstance(node, ast.BoolOp):
        # Short-circuit and return the deciding operand itself, as GitHub and
        # Python do: `(x || '0')` is '0' when x is empty, not a boolean.
        stop_on_truthy = isinstance(node.op, ast.Or)
        result = None
        for operand in node.values:
            result = _evaluate(operand, environment)
            if bool(result) == stop_on_truthy:
                return result
        return result
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        left = _evaluate(node.left, environment)
        right = _evaluate(node.comparators[0], environment)
        if isinstance(node.ops[0], ast.Eq):
            return left == right
        if isinstance(node.ops[0], ast.NotEq):
            return left != right
    raise AssertionError(f"unsupported condition syntax: {ast.dump(node)}")


def test_condition_evaluator_keeps_short_circuit_operand_values():
    """`(x || '0') == '0'` compares the operand, so an empty output reads as '0'."""
    expression = _python_expression("(needs.verify.outputs.praxis_ee || '0') == '0'")

    def run(value):
        return _evaluate(
            ast.parse(expression, mode="eval").body, {"_o": {"praxis_ee": value}}
        )

    assert run("") is True
    assert run("0") is True
    assert run("1") is False
    # `and` yields its first falsy operand, `or` its first truthy one.
    for source, expected in (
        ("'a' and ''", ""),
        ("'a' and 'b'", "b"),
        ("'' or 'b'", "b"),
        ("'' or ''", ""),
        ("'a' or 'b'", "a"),
    ):
        assert _evaluate(ast.parse(source, mode="eval").body, {}) == expected, source


def _scenario(publish: str, paid: str, **results):
    base = {
        "verify": "success",
        "paid-pin": "success" if paid == "1" else "skipped",
        "build": "success",
        "validation-index": "success",
    }
    base.update(results)
    outputs = {"publish": publish, "praxis_ee": paid}
    return {
        job: _would_run(job, base, outputs, base.pop("_cancelled", False))
        for job in ("build", "validation-index", "publish")
    }


def test_a_public_dry_run_builds_and_validates_but_does_not_publish():
    ran = _scenario("false", "0")
    assert ran == {"build": True, "validation-index": True, "publish": False}


def test_a_public_tag_runs_the_whole_chain_despite_the_skipped_paid_pin():
    ran = _scenario("true", "0")
    assert ran == {"build": True, "validation-index": True, "publish": True}


@pytest.mark.parametrize("outcome", ["failure", "cancelled", "skipped"])
def test_a_failed_or_missing_build_stops_everything_downstream(outcome):
    for publish in ("false", "true"):
        ran = _scenario(publish, "0", build=outcome, **{"validation-index": "skipped"})
        assert ran["validation-index"] is False and ran["publish"] is False


def test_a_failed_validation_index_blocks_publication():
    ran = _scenario("true", "0", **{"validation-index": "failure"})
    assert ran["publish"] is False


def test_a_failed_verify_stops_everything():
    ran = _scenario("true", "0", verify="failure")
    assert ran == {"build": False, "validation-index": False, "publish": False}


def test_a_cancelled_run_schedules_nothing_new():
    for publish in ("false", "true"):
        results = {
            "verify": "success",
            "paid-pin": "skipped",
            "build": "success",
            "validation-index": "success",
        }
        outputs = {"publish": publish, "praxis_ee": "0"}
        for job in ("build", "validation-index", "publish"):
            assert _would_run(job, results, outputs, cancelled=True) is False


def test_a_paid_dry_run_builds_privately_and_runs_nothing_downstream():
    ran = _scenario("false", "1")
    assert ran == {"build": True, "validation-index": False, "publish": False}


def test_a_paid_publication_never_reaches_publish():
    """verify refuses it; even if it were let through, publish would not run."""
    ran = _scenario("true", "1")
    assert ran["publish"] is False and ran["validation-index"] is False


def test_the_old_implicit_condition_would_have_skipped_the_public_dry_run():
    """The model reproduces the hosted failure for the pre-fix predicate."""
    results = {
        "verify": "success",
        "paid-pin": "skipped",
        "build": "success",
        "validation-index": "success",
    }
    old = "needs.verify.outputs.praxis_ee != '1'"
    assert not any(fn in old for fn in _STATUS_FUNCTIONS)
    assert any(results[a] != "success" for a in _ancestors("validation-index"))


def test_every_job_that_follows_the_optional_pin_uses_explicit_status_checks():
    for job in ("build", "validation-index", "publish"):
        condition = _job_condition(job)
        assert "!cancelled()" in condition, job
        assert "needs.verify.result == 'success'" in condition, job
    assert "needs.build.result == 'success'" in _job_condition("validation-index")
    publish = _job_condition("publish")
    for requirement in (
        "needs.build.result == 'success'",
        "needs.validation-index.result == 'success'",
        "needs.verify.outputs.publish == 'true'",
        "needs.verify.outputs.praxis_ee != '1'",
        "github.repository == 'cytechlabs/praxis'",
    ):
        assert requirement in publish
    assert " || " not in publish
