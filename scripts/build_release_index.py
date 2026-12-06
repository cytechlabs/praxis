#!/usr/bin/env python3
"""Build the public release index for a whole-product Praxis release.

The index is the release record. It names every shipped component, binds each
one to the source commit and version it was built from, and points at the SBOM,
provenance, and checksum material a consumer needs to verify it. It is
generated from the release run's own outputs rather than written by hand, so it
cannot describe an artifact that was never produced.

Nothing here publishes. The script reads what the release workflow built,
refuses to describe an incomplete or mismatched set, and writes two files:

- a machine-readable JSON record, and
- a public markdown summary suitable for a release body.

Every input is checked before either file is written:

- every container image the product ships is described, in both modes, for
  every supported platform, and each reference is that image's own registry,
  owner, name, version and platform (or published digest), so components and
  platforms cannot be swapped;
- version, tag, and commit agree and are well formed;
- each published image resolves to an immutable ``sha256:`` digest;
- each platform image has its own SBOM, CycloneDX at the expected spec
  version, whose primary component names the exact platform image reference
  that was scanned and, when it carries one, the matching architecture, so an
  SBOM produced from some other build or platform cannot be attached; and
- when published, each image is one OCI index whose members are exactly the
  verified platform digests, with the scanned archive hash and image config
  digest recorded beside each; and
- the agent checksum manifest lists every artifact expected for this version.

A publish run additionally requires a digest, tag list, and attestations for
every image (provenance on the index, provenance and SBOM on each platform
image, recorded at the level they were issued), and the complete manifest of the matching agent release: the
record it produces is the whole-product release record, so a knowingly
incomplete one is not publishable. A validation run may describe an agent
release that has not been cut yet, and records that nothing was published
rather than inventing digests for images that were never pushed.

Exits non-zero with a specific message on the first failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote

# Version 2 describes each container image as one OCI index over per-platform
# images. Everything version 1 carried per image is kept (name, kind, registry,
# repository, digest, tags, pull_by_digest, attestations) with `digest` now the
# index digest; the single `sbom` object is replaced by one per platform under
# `platforms`.
SCHEMA = "praxis.release-index/2"
# Machine readable v1 -> v2 mapping, carried in every index so a consumer can
# migrate without reading this file. `image_id` is the image config digest.
SCHEMA_MIGRATION = {
    "from": "praxis.release-index/1",
    "container-image": {
        "kept": [
            "name",
            "kind",
            "registry",
            "repository",
            "tags",
            "pull_by_digest",
        ],
        "changed": {
            "digest": "now the digest of the image index, not of one image",
            "attestations": "now only those issued on the index (provenance)",
        },
        "removed": {"sbom": "platforms[].sbom"},
        "added": {
            "platforms[]": [
                "os",
                "architecture",
                "reference",
                "digest",
                "pull_by_digest",
                "scanned_archive_sha256",
                "image_id",
                "sbom",
                "attestations",
            ]
        },
    },
}
PRODUCT = "Praxis"

VERSION_RE = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-[0-9A-Za-z.-]+)?$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
PACKAGE_RE = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$")

GATE_STATUSES = ("passed", "skipped")

# Every container image a release ships. A record that omits one would describe
# a product that cannot be installed from it, so it is refused.
PRODUCT_IMAGES = ("praxis-backend", "praxis-frontend", "praxis-openbao")

# Every platform each image is shipped for. An index that lacks one describes a
# stack that cannot be installed on that architecture, so it is refused.
IMAGE_PLATFORMS = ("amd64", "arm64")
PLATFORM_OS = "linux"
SBOM_IMAGE_ID = "aquasecurity:trivy:ImageID"
PLATFORM_RECORD_SCHEMA = "praxis.platform-record/1"

# The agent is released under its own tag by its own workflow. This is the
# artifact set that release publishes; the index consumes it rather than
# rebuilding or redefining it.
AGENT_ARCHITECTURES = ("amd64", "arm64")
AGENT_MANIFEST = "checksums.txt"
AGENT_SIGNATURE = "checksums.txt.sig"
AGENT_CERTIFICATE = "checksums.txt.pem"


def _fail(message: str) -> None:
    print(f"release-index: {message}", file=sys.stderr)
    raise SystemExit(1)


def _split_pair(value: str, flag: str) -> Tuple[str, str]:
    """Split a ``name=value`` command-line pair."""
    if "=" not in value:
        _fail(f"{flag} expects name=value, got {value!r}")
    name, _, rest = value.partition("=")
    name = name.strip()
    rest = rest.strip()
    if not name or not rest:
        _fail(f"{flag} expects a non-empty name and value, got {value!r}")
    return name, rest


def _collect_pairs(values: List[str], flag: str) -> Dict[str, str]:
    collected: Dict[str, str] = {}
    for value in values or []:
        name, rest = _split_pair(value, flag)
        if name in collected:
            _fail(f"{flag} given twice for {name!r}")
        collected[name] = rest
    return collected


def _purl_version(purl: str) -> str:
    """Return the version segment of a purl.

    A purl is ``pkg:<type>/<name>@<version>?<qualifiers>#<subpath>``; the
    version ends at the first qualifier or subpath separator."""
    if "@" not in purl:
        return ""
    tail = purl.rsplit("@", 1)[1]
    return re.split(r"[?#]", tail, maxsplit=1)[0]


def _purl_qualifiers(purl: str) -> Dict[str, str]:
    if "?" not in purl:
        return {}
    qualifiers = re.split(r"[?#]", purl)[1]
    pairs: Dict[str, str] = {}
    for part in qualifiers.split("&"):
        if "=" in part:
            key, value = part.split("=", 1)
            pairs[key] = unquote(value)
    return pairs


def _load_json(path: Path, label: str) -> dict:
    if not path.is_file():
        _fail(f"{label} {path.name} does not exist")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        _fail(f"{label} {path.name} is not valid JSON: {exc}")
    return {}  # unreachable; _fail raises


def _verify_image_sbom(
    path: Path,
    reference: str,
    spec_version: str,
    architecture: str = "",
    image_id: str = "",
    daemon_ids: Tuple[str, ...] = (),
) -> None:
    """Check that one SBOM describes the exact image it is published beside.

    The binding that matters is the primary component: a CycloneDX document
    generated from a different build is otherwise indistinguishable from the
    right one once it is renamed."""
    document = _load_json(path, "SBOM")

    if document.get("bomFormat") != "CycloneDX":
        _fail(f"{path.name} bomFormat is {document.get('bomFormat')!r}, expected 'CycloneDX'")
    if document.get("specVersion") != spec_version:
        _fail(
            f"{path.name} specVersion is {document.get('specVersion')!r}, "
            f"expected {spec_version!r}"
        )

    component = document.get("metadata", {}).get("component")
    if not isinstance(component, dict):
        _fail(f"{path.name} has no metadata.component")

    if component.get("type") != "container":
        _fail(
            f"{path.name} primary component type is {component.get('type')!r}, "
            "expected 'container'"
        )
    if component.get("name") != reference:
        _fail(
            f"{path.name} describes {component.get('name')!r}, "
            f"expected the published image {reference!r}"
        )

    _verify_sbom_purl(path, component, reference, architecture)
    _verify_sbom_image_id(path, component, image_id, daemon_ids)


def _verify_sbom_purl(
    path: Path, component: dict, reference: str, architecture: str
) -> None:
    """Check the primary component's purl against the image and platform."""
    # When the image was scanned by digest, the purl carries that digest too.
    # Catching a disagreement here means the document cannot claim one image in
    # its name and another in its identifiers.
    if "@sha256:" in reference:
        digest = reference.split("@", 1)[1]
        purl = component.get("purl") or ""
        if _purl_version(purl) != digest:
            _fail(
                f"{path.name} purl reports {_purl_version(purl)!r}, "
                f"expected the published digest {digest!r}"
            )
        repository = reference.split("@", 1)[0]
        qualifiers = _purl_qualifiers(purl)
        if qualifiers.get("repository_url") != repository:
            _fail(
                f"{path.name} purl repository_url is "
                f"{qualifiers.get('repository_url')!r}, expected {repository!r}"
            )
    # A scanner that records the architecture must record this platform's, and
    # an image scanned by digest must record one: that purl is the only place
    # the document itself says which platform it describes.
    recorded = _purl_qualifiers(component.get("purl") or "").get("arch")
    if architecture and recorded and recorded != architecture:
        _fail(
            f"{path.name} describes architecture {recorded!r}, expected "
            f"{architecture!r}"
        )
    if architecture and "@sha256:" in reference and not recorded:
        _fail(f"{path.name} records no architecture for {reference!r}")


def _verify_sbom_image_id(
    path: Path, component: dict, image_id: str, daemon_ids: Tuple[str, ...]
) -> None:
    """Check the image id the scanner recorded against the scanned archive."""
    # The scanner records the config digest of the image it read. It has to be
    # the config of the archive that was scanned, which carries the platform.
    if image_id:
        recorded_ids = [
            prop.get("value")
            for prop in component.get("properties", [])
            if isinstance(prop, dict) and prop.get("name") == SBOM_IMAGE_ID
        ]
        if len(recorded_ids) != 1 or recorded_ids[0] not in (image_id, *daemon_ids):
            _fail(
                f"{path.name} records image id(s) {recorded_ids!r}, expected the "
                f"scanned image config {image_id!r}"
                + (f" or its manifest {list(daemon_ids)!r}" if daemon_ids else "")
            )


def _hash_member(tar: tarfile.TarFile, name: str) -> str:
    """sha256 of one archive member, streamed."""
    handle = tar.extractfile(name)
    if handle is None:
        raise KeyError(name)
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(1 << 20), b""):
        digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _verified_layers(
    tar: tarfile.TarFile, entry: dict, archive_name: str
) -> List[str]:
    """The ordered layer digests of the selected image, from the layer bytes.

    Every layer member that manifest.json names must exist and is hashed once,
    streaming. A layer stored under `blobs/sha256/<hex>` must hash to its own
    name, so a corrupt or truncated archive is refused whichever image id form
    is later accepted. Classic (non-OCI) archives name layers by directory
    (`<id>/layer.tar`); those cannot be checked against a name, but must exist,
    and their hash is what an OCI manifest would be compared with."""
    members = set(tar.getnames())
    hashed: Dict[str, str] = {}
    layers: List[str] = []
    for layer in entry.get("Layers") or []:
        if not isinstance(layer, str) or layer not in members:
            _fail(f"{archive_name} is missing the layer {layer!r} its manifest names")
        if layer not in hashed:
            try:
                hashed[layer] = _hash_member(tar, layer)
            except (tarfile.TarError, KeyError, OSError) as error:
                _fail(f"{archive_name} layer {layer!r} is unreadable: {error}")
        parts = layer.split("/")
        if (
            len(parts) == 3
            and parts[0] == "blobs"
            and parts[1] == "sha256"
            and hashed[layer] != f"sha256:{parts[2]}"
        ):
            _fail(
                f"{archive_name} layer {layer!r} hashes to {hashed[layer]}, "
                "not its own name"
            )
        layers.append(hashed[layer])
    return layers


def _archive_manifest_digests(
    archive_path: Path, config_digest: str, reference: str, layers: List[str]
) -> Tuple[str, ...]:
    """Digests of the image manifest, inside the archive, of the tagged image.

    The scanner records the local image id the Docker daemon reports. With the
    classic image store that is the config digest; with the containerd image
    store (the amd64 hosted runner) it is the digest of the image manifest.
    Both are properties of the same bytes, so the manifest digest is accepted
    only when it is the hash of a manifest blob in this very archive that
    describes the image `reference` selects in manifest.json: the same config
    AND the same ordered layer blobs, and, where the layout names the image,
    that name. A manifest of another image, one with the same config but other
    layers, one named for another tag, or one claimed without its blob, is not
    in the result."""
    found: List[str] = []
    try:
        with tarfile.open(archive_path) as tar:
            names = set(tar.getnames())
            entries = json.load(tar.extractfile("manifest.json"))
            if not isinstance(entries, list):
                return ()
            selected = [e for e in entries if reference in (e.get("RepoTags") or [])]
            if len(selected) != 1:
                return ()

            def blob(digest: str) -> bytes:
                algo, _, hexdigest = digest.partition(":")
                member = f"blobs/{algo}/{hexdigest}"
                if algo != "sha256" or member not in names:
                    return b""
                data = tar.extractfile(member).read()
                if hashlib.sha256(data).hexdigest() != hexdigest:
                    return b""
                return data

            def named_for_another_image(annotations: dict) -> bool:
                tag = reference.rpartition(":")[2]
                image_name = annotations.get("io.containerd.image.name")
                ref_name = annotations.get("org.opencontainers.image.ref.name")
                if image_name is not None and image_name != reference:
                    return True
                return ref_name is not None and ref_name not in (reference, tag)

            if "index.json" not in names:
                return ()
            pending = [json.load(tar.extractfile("index.json"))]
            visited = 0
            while pending and visited < 64:
                visited += 1
                node = pending.pop()
                for entry in node.get("manifests") or []:
                    if named_for_another_image(entry.get("annotations") or {}):
                        continue
                    digest = entry.get("digest", "")
                    data = blob(digest)
                    if not data:
                        continue
                    child = json.loads(data)
                    if child.get("manifests"):
                        pending.append(child)
                        continue
                    if (child.get("config") or {}).get("digest") != config_digest:
                        continue
                    if [l.get("digest") for l in child.get("layers") or []] != layers:
                        continue
                    found.append(digest)
    except (tarfile.TarError, KeyError, AttributeError, ValueError, OSError):
        return ()
    return tuple(sorted(set(found)))


def _verify_record_identity(
    record: dict,
    record_path: Path,
    name: str,
    arch: str,
    local_reference: str,
    archive_path: Path,
) -> None:
    """Check that a producer record names this image, platform and archive."""
    if record.get("schema") != PLATFORM_RECORD_SCHEMA:
        _fail(f"{record_path.name} schema is {record.get('schema')!r}")
    for field, expected in (
        ("image", name),
        ("architecture", arch),
        ("os", PLATFORM_OS),
        ("reference", local_reference),
    ):
        if record.get(field) != expected:
            _fail(
                f"{record_path.name} {field} is {record.get(field)!r}, expected "
                f"{expected!r} for {name}/{arch}"
            )
    if record.get("archive") != archive_path.name:
        _fail(
            f"{record_path.name} names archive {record.get('archive')!r}, but "
            f"{archive_path.name!r} was supplied for {name}/{arch}"
        )


def _verify_platform_archive(
    name: str,
    arch: str,
    local_reference: str,
    record_path: Path,
    archive_path: Path,
) -> Tuple[str, str, Tuple[str, ...]]:
    """Join one platform's producer record to the archive that was scanned.

    The build leg writes the record next to the archive. Nothing in it is
    trusted: the archive is hashed here, and its own manifest and config are
    read, so a record or SBOM carried over from another image, platform or
    build disagrees with the bytes. Returns (archive sha256 hex, config digest,
    manifest digests the daemon may report for the tagged image)."""
    record = _load_json(record_path, "platform record")
    _verify_record_identity(record, record_path, name, arch, local_reference, archive_path)

    if not archive_path.is_file():
        _fail(f"archive {archive_path.name} for {name}/{arch} does not exist")
    digest = hashlib.sha256()
    with archive_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    archive_sha = digest.hexdigest()
    if record.get("archive_sha256") != archive_sha:
        _fail(
            f"{archive_path.name} hashes to {archive_sha}, the record for "
            f"{name}/{arch} says {record.get('archive_sha256')!r}"
        )

    try:
        with tarfile.open(archive_path) as tar:
            manifest = json.load(tar.extractfile("manifest.json"))
            if not isinstance(manifest, list) or len(manifest) != 1:
                _fail(f"{archive_path.name} does not hold exactly one image")
            entry = manifest[0]
            config_bytes = tar.extractfile(entry["Config"]).read()
            layers = _verified_layers(tar, entry, archive_path.name)
    except (tarfile.TarError, KeyError, AttributeError, ValueError, OSError) as error:
        _fail(f"{archive_path.name} is not a readable image archive: {error}")

    config_digest = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
    if record.get("config_digest") != config_digest:
        _fail(
            f"{archive_path.name} image config is {config_digest}, the record for "
            f"{name}/{arch} says {record.get('config_digest')!r}"
        )
    if local_reference not in (entry.get("RepoTags") or []):
        _fail(f"{archive_path.name} is not tagged {local_reference!r}")
    try:
        config = json.loads(config_bytes)
    except ValueError as error:
        _fail(f"{archive_path.name} image config is not JSON: {error}")
    if (config.get("os"), config.get("architecture")) != (PLATFORM_OS, arch):
        _fail(
            f"{archive_path.name} is {config.get('os')}/{config.get('architecture')}, "
            f"expected {PLATFORM_OS}/{arch}"
        )
    manifest_digests = _archive_manifest_digests(
        archive_path, config_digest, local_reference, layers
    )
    daemon_id = record.get("docker_image_id")
    if not isinstance(daemon_id, str) or daemon_id not in (
        config_digest,
        *manifest_digests,
    ):
        _fail(
            f"{record_path.name} docker_image_id {daemon_id!r} is missing, or is "
            f"neither the config nor the manifest of the tagged image in "
            f"{archive_path.name}"
        )
    return archive_sha, config_digest, manifest_digests


# The checks scripts/verify-platform-archives.py runs per build leg; it uses
# these names so it does not reach into the module's private helpers.
verify_image_sbom = _verify_image_sbom
verify_platform_archive = _verify_platform_archive


def _parse_agent_manifest(path: Path, version: str) -> List[dict]:
    """Read the agent release checksum manifest into index entries.

    The manifest is the agent release's own published output. Consuming it
    keeps one source of truth for those checksums instead of recomputing them
    from a rebuild that might not be the released one."""
    if not path.is_file():
        _fail(f"agent checksum manifest {path.name} does not exist")

    entries: List[dict] = []
    seen: Dict[str, str] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            _fail(f"agent checksum manifest line {number} is malformed")
        checksum, name = parts[0], parts[1].lstrip("*").strip()
        if not SHA256_RE.fullmatch(checksum):
            _fail(f"agent checksum manifest line {number} has a malformed sha256")
        if "/" in name or name != Path(name).name:
            _fail(f"agent checksum manifest line {number} names a path, not an artifact")
        if name in seen:
            _fail(f"agent checksum manifest lists {name} twice")
        seen[name] = checksum
        entries.append({"name": name, "sha256": checksum})

    expected = []
    for arch in AGENT_ARCHITECTURES:
        expected.append(f"praxis-agent-{version}-linux-{arch}.tar.gz")
        expected.append(f"praxis-agent-{version}-linux-{arch}-sbom.cdx.json")
    missing = [name for name in expected if name not in seen]
    if missing:
        _fail(
            "agent checksum manifest is incomplete for "
            f"{version}; missing {', '.join(missing)}"
        )

    return entries


def _published_image_identity(
    name: str,
    reference: str,
    repository: str,
    digest: Optional[str],
    tag_list: str,
    version: str,
) -> List[str]:
    """Check how a published image is named, and return the tags it carries.

    A published image is identified by its digest; the tags are convenience
    labels that must at least include the version being released, or the
    release would have no immutable name in the registry."""
    if not digest:
        _fail(f"no --image-digest for {name}; a published image is identified by digest")
    if not DIGEST_RE.fullmatch(digest):
        _fail(f"--image-digest for {name} is not a sha256 digest: {digest!r}")

    expected_reference = f"{repository}@{digest}"
    if reference != expected_reference:
        _fail(
            f"--image-ref for {name} is {reference!r}, expected the published "
            f"digest reference {expected_reference!r}"
        )

    tags = [tag.strip() for tag in tag_list.split(",") if tag.strip()]
    if not tags:
        _fail(f"no --image-tags for {name}; a published image carries at least its version")
    if version not in tags:
        _fail(f"--image-tags for {name} does not include the release version {version!r}")
    return tags


def _platform_pairs(values: List[str], flag: str) -> Dict[Tuple[str, str], str]:
    """Collect ``NAME/ARCH=value`` pairs keyed by (image name, architecture)."""
    collected: Dict[Tuple[str, str], str] = {}
    for key, value in _collect_pairs(values, flag).items():
        name, slash, arch = key.partition("/")
        if not slash or not name or arch not in IMAGE_PLATFORMS:
            _fail(
                f"{flag} expects NAME/ARCH=value with ARCH one of "
                f"{', '.join(IMAGE_PLATFORMS)}, got {key!r}"
            )
        collected[(name, arch)] = value
    return collected


def _expected_platform_reference(
    name: str,
    arch: str,
    repository: str,
    version: str,
    digest: Optional[str],
    index_digest: Optional[str],
    publishing: bool,
    seen_digests: Dict[str, str],
) -> str:
    """The reference a platform image must carry, refusing a bad digest."""
    if not publishing:
        if digest:
            _fail(
                f"--platform-digest given for {name}/{arch} in a validation run; "
                "nothing was published"
            )
        return f"{repository}:{version}-{arch}"
    if not digest or not DIGEST_RE.fullmatch(digest):
        _fail(f"--platform-digest for {name}/{arch} is not a sha256 digest")
    if digest == index_digest:
        _fail(f"{name}/{arch} digest equals the index digest; it is not a platform image")
    if digest in seen_digests:
        _fail(
            f"{name}/{arch} and {name}/{seen_digests[digest]} carry the same "
            "digest; a platform image was recorded twice"
        )
    seen_digests[digest] = arch
    return f"{repository}@{digest}"


def _platform_components(
    name: str,
    repository: str,
    args: argparse.Namespace,
    publishing: bool,
    index_digest: Optional[str],
    maps: Dict[str, Dict[Tuple[str, str], str]],
    seen: Dict[str, Dict[str, str]],
) -> List[dict]:
    """Describe each platform image of one product image, refusing any gap."""
    platforms: List[dict] = []
    seen_digests: Dict[str, str] = {}
    for arch in IMAGE_PLATFORMS:
        key = (name, arch)
        missing = [
            flag for flag, mapping in maps.items() if key not in mapping
        ]
        if missing:
            _fail(
                f"{name} has no {', '.join(sorted(missing))} for {PLATFORM_OS}/{arch}; "
                "every image is described for every supported platform"
            )
        reference = maps["--platform-ref"][key]
        digest = maps.get("--platform-digest", {}).get(key)
        expected_reference = _expected_platform_reference(
            name, arch, repository, args.version, digest, index_digest,
            publishing, seen_digests,
        )
        if reference != expected_reference:
            _fail(
                f"--platform-ref for {name}/{arch} is {reference!r}, expected "
                f"{expected_reference!r}"
            )

        archive_sha, image_id, daemon_ids = _verify_platform_archive(
            name,
            arch,
            f"{repository}:{args.version}-{arch}",
            Path(maps["--platform-record"][key]),
            Path(maps["--platform-archive"][key]),
        )
        # Across every image and platform: two entries sharing bytes or a
        # config means one build was recorded under two names.
        for label, value in (("archive", archive_sha), ("image config", image_id)):
            earlier = seen[label].get(value)
            if earlier:
                _fail(
                    f"{name}/{arch} and {earlier} carry the same {label}; "
                    "one platform image was recorded twice"
                )
            seen[label][value] = f"{name}/{arch}"

        sbom_path = maps["--platform-sbom"][key]
        _verify_image_sbom(
            Path(sbom_path),
            reference,
            args.sbom_spec_version,
            arch,
            image_id,
            daemon_ids,
        )
        platforms.append(
            {
                "os": PLATFORM_OS,
                "architecture": arch,
                "reference": reference,
                "digest": digest,
                "pull_by_digest": f"{repository}@{digest}" if digest else None,
                "scanned_archive_sha256": archive_sha,
                "image_id": image_id,
                "sbom": {
                    "file": Path(sbom_path).name,
                    "format": "CycloneDX",
                    "spec_version": args.sbom_spec_version,
                    "location": "release-asset" if publishing else "workflow-artifact",
                },
                "attestations": (
                    sorted(args.platform_attestations) if publishing else []
                ),
            }
        )
    return platforms


def _check_image_names(
    references: Dict[str, str],
    digests: Dict[str, str],
    tag_lists: Dict[str, str],
    maps: Dict[str, Dict[Tuple[str, str], str]],
    platform_digests: Dict[Tuple[str, str], str],
) -> None:
    """Refuse an image flag that names no --image-ref, or a set of images that
    is not exactly the one this product ships."""
    for flag, given in (("--image-digest", digests), ("--image-tags", tag_lists)):
        unknown = sorted(set(given) - set(references))
        if unknown:
            _fail(f"{flag} names {unknown[0]!r}, which has no --image-ref")
    for flag, mapping in {**maps, "--platform-digest": platform_digests}.items():
        unknown = sorted({name for name, _ in mapping} - set(references))
        if unknown:
            _fail(f"{flag} names {unknown[0]!r}, which has no --image-ref")

    unexpected = sorted(set(references) - set(PRODUCT_IMAGES))
    if unexpected:
        _fail(
            f"--image-ref names {unexpected[0]!r}, which is not an image this "
            f"product ships ({', '.join(PRODUCT_IMAGES)})"
        )

    missing = sorted(set(PRODUCT_IMAGES) - set(references))
    if missing:
        _fail(
            f"no --image-ref for {', '.join(missing)}; "
            "a release describes every image it ships"
        )


def _image_components(args: argparse.Namespace, publishing: bool) -> List[dict]:
    references = _collect_pairs(args.image_ref, "--image-ref")
    if not references:
        _fail("no --image-ref given; a release describes at least one image")

    digests = _collect_pairs(args.image_digest, "--image-digest")
    tag_lists = _collect_pairs(args.image_tags, "--image-tags")
    maps = {
        "--platform-ref": _platform_pairs(args.platform_ref, "--platform-ref"),
        "--platform-sbom": _platform_pairs(args.platform_sbom, "--platform-sbom"),
        "--platform-record": _platform_pairs(args.platform_record, "--platform-record"),
        "--platform-archive": _platform_pairs(
            args.platform_archive, "--platform-archive"
        ),
    }
    platform_digests = _platform_pairs(args.platform_digest, "--platform-digest")

    _check_image_names(references, digests, tag_lists, maps, platform_digests)

    components: List[dict] = []
    seen: Dict[str, Dict[str, str]] = {"archive": {}, "image config": {}}
    for name in sorted(references):
        if not PACKAGE_RE.fullmatch(name):
            _fail(f"{name!r} is not a valid package name")

        reference = references[name]
        repository = f"{args.registry}/{args.owner}/{name}"

        digest = digests.get(name)
        if publishing:
            tags = _published_image_identity(
                name, reference, repository, digest, tag_lists.get(name, ""), args.version
            )
        elif digest:
            _fail(
                f"--image-digest given for {name} in a validation run; nothing was "
                "published, so there is no immutable digest to record"
            )
        else:
            # The reference must be this component's own registry, owner, name
            # and version. Without it a swapped pair is self-consistent and
            # would be described as the wrong component.
            expected_reference = f"{repository}:{args.version}"
            if reference != expected_reference:
                _fail(
                    f"--image-ref for {name} is {reference!r}, expected "
                    f"{expected_reference!r}"
                )
            tags = []

        merged = dict(maps)
        if publishing:
            merged["--platform-digest"] = platform_digests
        else:
            claimed = sorted(arch for (n, arch) in platform_digests if n == name)
            if claimed:
                _fail(
                    f"--platform-digest given for {name}/{claimed[0]} in a validation "
                    "run; nothing was published"
                )
        platforms = _platform_components(
            name, repository, args, publishing, digest, merged, seen
        )

        components.append(
            {
                "name": name,
                "kind": "container-image",
                "registry": args.registry,
                "repository": repository,
                "digest": digest,
                "tags": tags,
                "pull_by_digest": f"{repository}@{digest}" if digest else None,
                "platforms": platforms,
                "attestations": sorted(args.index_attestations) if publishing else [],
            }
        )
    return components


def _agent_component(args: argparse.Namespace, publishing: bool) -> Optional[dict]:
    """Describe the agent release this application release ships alongside.

    A published index is the whole-product release record, so publishing
    requires the matching agent release to exist already and its manifest to be
    complete. A validation run may describe an agent release that has not been
    cut yet, because nothing is being recorded permanently."""
    if not args.agent_tag:
        if publishing:
            _fail(
                "--agent-tag is required when publishing; the release record must "
                "name the agent release it ships with"
            )
        return None

    agent_version = args.agent_version or f"v{args.version}"
    if not VERSION_RE.fullmatch(agent_version.lstrip("v")):
        _fail(f"--agent-version {agent_version!r} is not a version")
    if args.agent_tag != f"agent-{agent_version}":
        _fail(
            f"--agent-tag {args.agent_tag!r} does not match agent release "
            f"{agent_version!r}"
        )

    component = {
        "name": "praxis-agent",
        "kind": "release-archive",
        "release_tag": args.agent_tag,
        "release_url": (
            f"https://github.com/{args.repository}/releases/tag/{args.agent_tag}"
        ),
        "version": agent_version,
    }

    if args.agent_checksums:
        component["status"] = "published"
        component["artifacts"] = _parse_agent_manifest(Path(args.agent_checksums), agent_version)
        component["signature"] = {
            "scheme": "sigstore-keyless",
            "manifest": AGENT_MANIFEST,
            "signature": AGENT_SIGNATURE,
            "certificate": AGENT_CERTIFICATE,
        }
    elif publishing:
        # Publishing an index that admits it is incomplete is still publishing
        # an incomplete release record. Cut and verify the agent release first.
        _fail(
            f"no --agent-checksums for {args.agent_tag}; publish and verify the "
            "agent release before releasing the application"
        )
    else:
        # Saying so is the point: an index that quietly omitted the agent would
        # read as a complete release record for a product that ships one.
        component["status"] = "pending"
        component["artifacts"] = []
        component["note"] = (
            "The agent release for this version was not published when this index "
            "was generated. Verify it from its own release tag."
        )
    return component


def _gates(values: List[str]) -> List[dict]:
    gates: List[dict] = []
    for value in values or []:
        parts = value.split("|")
        if len(parts) != 3:
            _fail(f"--gate expects name|status|detail, got {value!r}")
        name, status, detail = (part.strip() for part in parts)
        if not name or not detail:
            _fail(f"--gate needs a name and a detail, got {value!r}")
        if status not in GATE_STATUSES:
            _fail(f"--gate status {status!r} is not one of {', '.join(GATE_STATUSES)}")
        gates.append({"name": name, "status": status, "detail": detail})
    return gates


def _reports(values: List[str]) -> List[dict]:
    reports: List[dict] = []
    for value in values or []:
        name, location = _split_pair(value, "--report")
        if not location.startswith("https://"):
            _fail(f"--report location must be an https URL, got {location!r}")
        reports.append({"name": name, "location": location})
    return reports


def _build_index(args: argparse.Namespace) -> dict:
    publishing = args.mode == "publish"

    if not VERSION_RE.fullmatch(args.version):
        _fail(f"--version {args.version!r} is not a release version")
    if args.tag != f"v{args.version}":
        _fail(f"--tag {args.tag!r} does not match --version {args.version!r}")
    if not COMMIT_RE.fullmatch(args.commit):
        _fail(f"--commit {args.commit!r} is not a full 40 character commit sha")
    if not REPOSITORY_RE.fullmatch(args.repository):
        _fail(f"--repository {args.repository!r} is not owner/name")
    if publishing and not args.index_attestations:
        _fail("--index-attestations is required when publishing")
    if publishing and not args.platform_attestations:
        _fail("--platform-attestations is required when publishing")

    components = _image_components(args, publishing)
    agent = _agent_component(args, publishing)
    if agent:
        components.append(agent)

    index = {
        "schema": SCHEMA,
        "schema_migration": SCHEMA_MIGRATION,
        "mode": args.mode,
        "product": PRODUCT,
        "version": args.version,
        "tag": args.tag,
        "source": {
            "repository": args.repository,
            "commit": args.commit,
            "tag": args.tag,
            "url": f"https://github.com/{args.repository}/tree/{args.commit}",
        },
        "build": {
            "workflow": args.workflow,
            "run_id": args.run_id,
            "run_url": (
                f"https://github.com/{args.repository}/actions/runs/{args.run_id}"
                if args.run_id
                else None
            ),
        },
        "components": components,
        "security_gates": _gates(args.gate),
        "reports": _reports(args.report),
    }
    return index


def _markdown_image_verification(images: List[dict], repository: str) -> List[str]:
    """Render how to verify the attestations of the published images."""
    provenance = "https://slsa.dev/provenance/v1"
    cyclonedx = "https://cyclonedx.org/bom"
    index_kinds = ", ".join(images[0]["attestations"])
    lines = [
        "### Verifying an image",
        "",
        "Attestations are issued to this repository's release workflow through",
        "GitHub OIDC; there is no long lived signing key to distribute or rotate.",
        "They sit at two levels, and each command below verifies one of them.",
        "",
        f"The image index (what a tag such as `{images[0]['tags'][0]}` resolves to) carries",
        f"{index_kinds} only. It has no SBOM of its own; its SBOMs are the per",
        "platform ones, attested on the platform image digests.",
        "",
        "Index provenance, for each image:",
        "",
        "```sh",
    ]
    for image in images:
        lines += [
            f"gh attestation verify oci://{image['pull_by_digest']} \\",
            f"    --repo {repository} --predicate-type {provenance}",
        ]
    lines += [
        "```",
        "",
        "Platform image provenance and SBOM, for each platform image listed above",
        "(the digest is the one in its `docker pull` reference):",
        "",
        "```sh",
    ]
    for image in images:
        for platform in image["platforms"]:
            for kind, predicate in (("provenance", provenance), ("sbom", cyclonedx)):
                if kind in platform["attestations"]:
                    lines += [
                        f"gh attestation verify oci://{platform['pull_by_digest']} \\",
                        f"    --repo {repository} --predicate-type {predicate}",
                    ]
    lines += ["```", ""]
    return lines


def _markdown_images(images: List[dict], mode: str, repository: str) -> List[str]:
    """Render the container image sections of the public summary."""
    if not images:
        return []

    lines = ["### Container images", ""]
    if mode == "publish":
        lines += ["| Image | Digest | Tags |", "| --- | --- | --- |"]
        for image in images:
            tags = ", ".join(f"`{tag}`" for tag in image["tags"])
            lines.append(f"| `{image['repository']}` | `{image['digest']}` | {tags} |")
        lines += [
            "",
            "Tags move between releases; digests do not. Deploy the digest:",
            "",
            "```sh",
        ]
        lines += [f"docker pull {image['pull_by_digest']}" for image in images]
        lines += ["```", ""]
    else:
        lines += [f"- `{image['repository']}` built, not pushed" for image in images]
        lines.append("")

    lines += ["### Platform images and SBOMs", ""]
    for image in images:
        for platform in image["platforms"]:
            sbom = platform["sbom"]
            where = platform["pull_by_digest"] or platform["reference"]
            lines.append(
                f"- `{image['name']}` {platform['os']}/{platform['architecture']}: "
                f"`{where}`, `{sbom['file']}` ({sbom['format']} {sbom['spec_version']})"
            )
    lines.append("")

    if mode == "publish" and images[0]["attestations"]:
        lines += _markdown_image_verification(images, repository)
    return lines


def _markdown_agent(agent: dict) -> List[str]:
    """Render the fleet agent section of the public summary."""
    lines = ["### Fleet agent", ""]
    if agent["status"] != "published":
        lines += [
            f"The agent release `{agent['release_tag']}` was not published when this "
            "index was generated. Verify the agent from its own release tag.",
            "",
        ]
        return lines

    lines += [
        f"Published under `{agent['release_tag']}`: {agent['release_url']}",
        "",
        "| Artifact | SHA-256 |",
        "| --- | --- |",
    ]
    for artifact in agent["artifacts"]:
        lines.append(f"| `{artifact['name']}` | `{artifact['sha256']}` |")
    lines += [
        "",
        f"`{agent['signature']['manifest']}` is signed with keyless Sigstore. "
        f"Verify it with `{agent['signature']['signature']}` and "
        f"`{agent['signature']['certificate']}` from that release before "
        "trusting the checksums above.",
        "",
    ]
    return lines


def _markdown(index: dict) -> str:
    """Render the public summary.

    Everything here is derived from the validated index, so the summary cannot
    describe a component the record does not contain."""
    version = index["version"]
    repository = index["source"]["repository"]
    lines: List[str] = []

    if index["mode"] != "publish":
        lines += [
            f"## Release validation for {PRODUCT} {version}",
            "",
            "This is a validation run. No image, tag, release, or attestation was",
            "published.",
            "",
        ]
    else:
        lines += [f"## {PRODUCT} {version} release index", ""]

    lines += [
        f"- Source: `{repository}` at commit `{index['source']['commit']}`",
        f"- Release tag: `{index['tag']}`",
    ]
    if index["build"]["run_url"]:
        lines.append(f"- Built by: {index['build']['run_url']}")
    lines.append("")

    images = [c for c in index["components"] if c["kind"] == "container-image"]
    lines += _markdown_images(images, index["mode"], repository)

    agent = next((c for c in index["components"] if c["kind"] == "release-archive"), None)
    if agent:
        lines += _markdown_agent(agent)

    if index["security_gates"]:
        lines += ["### Security gates", "", "| Gate | Status | Detail |", "| --- | --- | --- |"]
        for gate in index["security_gates"]:
            lines.append(f"| {gate['name']} | {gate['status']} | {gate['detail']} |")
        lines.append("")

    if index["reports"]:
        lines += ["### Reports", ""]
        for report in index["reports"]:
            lines.append(f"- [{report['name']}]({report['location']})")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    """Validate the release inputs and write the index, or fail loudly."""
    parser = argparse.ArgumentParser(description="Build the public release index.")
    parser.add_argument("--mode", required=True, choices=("publish", "validate"))
    parser.add_argument("--version", required=True, help="release version, e.g. 1.0.0")
    parser.add_argument("--tag", required=True, help="release tag, e.g. v1.0.0")
    parser.add_argument("--commit", required=True, help="full 40 character source commit")
    parser.add_argument("--repository", required=True, help="owner/name of the source repository")
    parser.add_argument("--registry", required=True, help="container registry host")
    parser.add_argument("--owner", required=True, help="registry namespace owning the packages")
    parser.add_argument("--sbom-spec-version", required=True, help="expected CycloneDX spec version")
    parser.add_argument("--workflow", required=True, help="workflow path that produced the release")
    parser.add_argument("--run-id", default="", help="workflow run id")
    parser.add_argument(
        "--image-ref",
        action="append",
        default=[],
        metavar="NAME=REFERENCE",
        help="image reference that was built and scanned",
    )
    parser.add_argument(
        "--image-digest",
        action="append",
        default=[],
        metavar="NAME=sha256:...",
        help="immutable digest of a published image",
    )
    parser.add_argument(
        "--image-tags",
        action="append",
        default=[],
        metavar="NAME=tag[,tag]",
        help="tags a published image was pushed under",
    )
    for flag, meta, text in (
        ("--platform-ref", "NAME/ARCH=REFERENCE", "platform image that was built and scanned"),
        ("--platform-digest", "NAME/ARCH=sha256:...", "digest of a published platform image"),
        ("--platform-sbom", "NAME/ARCH=PATH", "CycloneDX SBOM generated from that platform image"),
        ("--platform-record", "NAME/ARCH=PATH", "producer record written beside the scanned archive"),
        ("--platform-archive", "NAME/ARCH=PATH", "the scanned image archive, verified byte for byte"),
    ):
        parser.add_argument(flag, action="append", default=[], metavar=meta, help=text)
    parser.add_argument(
        "--index-attestations",
        default="",
        help="comma separated attestation kinds issued for every image index",
    )
    parser.add_argument(
        "--platform-attestations",
        default="",
        help="comma separated attestation kinds issued for every platform image",
    )
    parser.add_argument("--agent-tag", default="", help="agent release tag to reference")
    parser.add_argument("--agent-version", default="", help="agent release version, e.g. v1.0.0")
    parser.add_argument(
        "--agent-checksums",
        default="",
        help="agent release checksum manifest to consume, when it is published",
    )
    parser.add_argument(
        "--gate",
        action="append",
        default=[],
        metavar="NAME|STATUS|DETAIL",
        help="security gate this release ran",
    )
    parser.add_argument(
        "--report",
        action="append",
        default=[],
        metavar="NAME=URL",
        help="link to a large report rather than copying it into the index",
    )
    parser.add_argument("--out-json", required=True, type=Path)
    parser.add_argument("--out-markdown", required=True, type=Path)
    args = parser.parse_args()

    for name in ("index_attestations", "platform_attestations"):
        setattr(
            args,
            name,
            [part.strip() for part in getattr(args, name).split(",") if part.strip()],
        )

    index = _build_index(args)

    args.out_json.write_text(json.dumps(index, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    args.out_markdown.write_text(_markdown(index), encoding="utf-8")

    published = [c["name"] for c in index["components"]]
    print(
        f"release-index: {args.mode} index for {args.version} "
        f"({', '.join(published)}) written to {args.out_json.name} and "
        f"{args.out_markdown.name}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
