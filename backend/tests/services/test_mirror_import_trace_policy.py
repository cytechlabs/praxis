"""Air-gap import holds every final mirror tree to the ``project/trace/`` policy
before activating it, installs a bundle completely or not at all, and lets one
attempt at a time work on a bundle.

Bundles are built by the real exporter from synthetic trees, with GPG faked as
in the other importer tests. A bundle from an instance without the policy is
made by switching the exporter's check off for that one export. Delta assembly
is verified against real manifest fingerprints.
"""

from __future__ import annotations

import os
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import NamedTuple

import pytest

from app.db.models import (
    AirgapImport,
    ContentChannel,
    ContentChannelRepo,
    ContentProfile,
    ContentProfileChannel,
    MirrorRepo,
    MirrorSigningKey,
    MirrorSyncRun,
)
from app.services import mirror_gpg, mirror_manifest
from app.services.airgap import importer as imp_module
from app.services.airgap import tar_assembler
from app.services.airgap.importer import (
    AirgapImportOrchestrator,
    BundleAlreadyImported,
    BundleDescriptorRebindMismatch,
    DeltaAssemblyMismatch,
    DestinationOccupied,
    MirrorTreeRefused,
)
from app.services.airgap.orchestrator import AirgapExportOrchestrator
from app.services.mirror_trace import tree_has_exposing_trace
from tests.helpers import mirror_trace_layouts as layouts
from tests.services.test_pra160_airgap_importer import (  # noqa: F401; pylint: disable=unused-import
    _move_to_import_staging,
    _pin_trust_key,
    _seed_export_disk,
    _seed_export_side,
    patch_gpg,
)

FIRST = "ubuntu-jammy"
SECOND = "zz-second"
HOST = "project/trace/host"
ASSEMBLY = ".airgap-import-assembly"


class Bundle(NamedTuple):
    bundle_id: str
    path: Path


class Site:
    """An exporting and an importing mirror volume over one test database."""

    def __init__(self, db, tmp_path: Path, monkeypatch) -> None:
        self.db = db
        self.monkeypatch = monkeypatch
        self.source = tmp_path / "source-mirrors"
        self.target = tmp_path / "import-mirrors"
        self.staging = tmp_path / "import-staging"
        self.emitted: list = []
        monkeypatch.setenv("PRAXIS_AIRGAP_BUNDLE_ROOT", str(tmp_path / "bundles"))
        monkeypatch.setenv("PRAXIS_AIRGAP_IMPORT_STAGING", str(self.staging))
        monkeypatch.setattr(
            imp_module, "safe_emit", lambda **event: self.emitted.append(event)
        )
        _, run = _seed_export_side(db)
        _seed_export_disk(self.source, FIRST, run.id)
        self.runs = {FIRST: run}
        _pin_trust_key(db)

    def add_second_mirror(self) -> None:
        """A second mirror in the same channel, with a signing key of its own."""
        fingerprint = "EE" + "0" * 38
        known = mirror_gpg.import_public_and_extract_fingerprint

        def extract(home, armored):
            return fingerprint if "OTHER" in armored else known(home, armored)

        self.monkeypatch.setattr(
            mirror_gpg, "import_public_and_extract_fingerprint", extract
        )
        mirror = MirrorRepo(
            slug=SECOND,
            display_name="Second",
            package_family="deb",
            upstream_url="http://repo.example.invalid/second",
            distribution="jammy",
            components='["main"]',
            architectures='["amd64"]',
            sync_schedule_cron="0 2 * * *",
            last_sync_status="ok",
            current_disk_bytes=0,
        )
        self.db.add(mirror)
        self.db.commit()
        run = MirrorSyncRun(
            mirror_repo_id=mirror.id,
            started_at=datetime.utcnow(),
            finished_at=datetime.utcnow(),
            status="ok",
            run_kind="sync",
            byte_count=1,
            package_count=1,
            manifest_sha256="b" * 64,
            manifest_path="/snapshots/second.manifest.json",
        )
        channel = self.db.query(ContentChannel).filter_by(slug="base").one()
        self.db.add(run)
        self.db.add(ContentChannelRepo(channel_id=channel.id, mirror_id=mirror.id))
        self.db.add(
            MirrorSigningKey(
                mirror_repo_id=mirror.id,
                status="active",
                gpg_fingerprint=fingerprint,
                key_uid=f"Praxis Mirror Signing {SECOND}",
                vault_path=f"praxis/mirror-signing-keys/{SECOND}/synthetic",
                armored_public_key="-----BEGIN PGP PUBLIC KEY BLOCK-----\nOTHER\n",
            )
        )
        self.db.commit()
        _seed_export_disk(self.source, SECOND, run.id)
        self.runs[SECOND] = run

    def export(self, files=None, *, parent: Bundle = None, unchecked=False) -> Bundle:
        """Write ``files`` into the source trees and export them, as a delta of
        ``parent`` if given.
        """
        self.monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(self.source))
        for slug, entries in (files or {}).items():
            for name, text in entries.items():
                layouts.write(self.source / slug / "live" / name, text)
        for slug, run in self.runs.items():
            manifest = mirror_manifest.build_manifest(
                slug=slug,
                run_id=run.id,
                package_family="deb",
                root=self.source / slug / "live",
            )
            run.manifest_sha256 = mirror_manifest.manifest_sha256(manifest)
            sidecar = self.source / slug / "snapshots" / f"{run.id}.manifest.json"
            sidecar.write_bytes(mirror_manifest.serialize_manifest(manifest))
        self.db.commit()
        exporter = AirgapExportOrchestrator(self.db)
        with self.monkeypatch.context() as patch:
            if unchecked:
                patch.setattr(
                    tar_assembler, "tree_has_exposing_trace", lambda root: False
                )
            row = exporter.create_descriptor_export(
                profile_slugs=["prod-base"],
                snapshot_selector_base="latest",
                snapshot_overrides=None,
                kind="delta" if parent else "full",
                parent_bundle_id=parent.bundle_id if parent else None,
                actor_user_id=None,
            )
            built = exporter.build_bundle_payload(
                bundle_id=row.bundle_id, actor_user_id=None
            )
        staged = _move_to_import_staging(Path(built.bundle_path), self.staging)
        return Bundle(row.bundle_id, staged)

    def load(self, bundle: Bundle, *, unchecked=False, force=False) -> AirgapImport:
        """Import ``bundle``; ``unchecked`` installs it as an instance without
        the policy did.
        """
        self.monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(self.target))
        with self.monkeypatch.context() as patch:
            if unchecked:
                patch.setattr(imp_module, "tree_has_exposing_trace", lambda root: False)
            return AirgapImportOrchestrator(self.db).run_import(
                path=str(bundle.path), force=force, actor_user_id=None
            )

    def live(self, bundle: Bundle, slug: str = FIRST) -> Path:
        return (
            self.target
            / imp_module.derive_imported_slug(bundle.bundle_id, slug)
            / ("live")
        )

    def files(self) -> dict:
        """Everything on the importing volume, with what identifies each file."""
        found = {}
        for path in sorted(self.target.rglob("*")):
            name = path.relative_to(self.target).as_posix()
            # The volume's layout descriptor belongs to no attempt.
            if name in (ASSEMBLY, "praxis-mirror.json"):
                continue
            if path.is_symlink():
                found[name] = ("link", str(path.readlink()))
            elif path.is_file():
                status = path.stat()
                found[name] = (status.st_ino, status.st_mtime_ns, path.read_bytes())
            else:
                found[name] = "directory"
        return found

    def records(self) -> dict:
        """Every mirror, run, channel, pin and profile row."""
        self.db.expire_all()
        wanted = {
            MirrorRepo: ("id", "slug", "enabled", "source_mode", "last_sync_status"),
            MirrorSyncRun: ("id", "mirror_repo_id", "status", "manifest_sha256"),
            ContentChannel: ("id", "slug"),
            ContentChannelRepo: ("channel_id", "mirror_id", "pinned_run_id"),
            ContentProfile: ("id", "slug"),
            ContentProfileChannel: ("profile_id", "channel_id"),
        }
        return {
            model.__name__: sorted(
                tuple(getattr(row, column) for column in columns)
                for row in self.db.query(model).all()
            )
            for model, columns in wanted.items()
        }

    def row(self, bundle: Bundle) -> AirgapImport:
        self.db.expire_all()
        return self.db.query(AirgapImport).filter_by(bundle_id=bundle.bundle_id).one()

    def neighbours(self) -> list:
        """Scratch belonging to somebody else, in both scratch locations."""
        return [
            layouts.write(self.staging / "someone-else" / "keep", "keep"),
            layouts.write(self.target / ASSEMBLY / "someone-else" / "keep", "keep"),
        ]

    def scratch(self) -> list:
        """Names of the scratch directories left in either location."""
        found = []
        for base in (self.staging, self.target / ASSEMBLY):
            if base.is_dir():
                found += sorted(p.name for p in base.iterdir() if p.is_dir())
        return found

    def destination(self, bundle: Bundle, slug: str = FIRST) -> Path:
        return self.live(bundle, slug).parent

    def refuse(self, bundle: Bundle, *, reason="trace_policy", force=False):
        """Import ``bundle``, which must be refused leaving everything as it was."""
        neighbours = self.neighbours()
        files, records = self.files(), self.records()
        self.emitted.clear()

        with pytest.raises(MirrorTreeRefused) as refused:
            self.load(bundle, force=force)

        assert refused.value.code == "mirror_trace_policy_refused"
        assert refused.value.context["reason"] == reason
        assert self.files() == files
        assert self.records() == records
        row = self.row(bundle)
        assert row.status == "failed"
        assert row.finished_at is not None
        assert not row.target_mirror_slugs
        assert row.error_text == str(refused.value)
        assert "Nothing was installed" in row.error_text
        assert "export a new full bundle" in row.error_text.lower()
        told = row.error_text + repr(refused.value.context) + repr(self.emitted)
        assert layouts.MARK not in told
        assert [event["action"] for event in self.emitted] == ["airgap_import.failed"]
        assert bundle.path.is_file()
        assert all(path.read_text() == "keep" for path in neighbours)
        assert self.scratch() == ["someone-else", "someone-else"]
        return refused.value


@pytest.fixture
def site(db, mock_vault, patch_gpg, tmp_path, monkeypatch):
    return Site(db, tmp_path, monkeypatch)


def _many(count: int) -> dict:
    return {f"project/trace/many/{number}": layouts.CLEAN for number in range(count)}


LARGE_CLEAN = "healthy line\n" * 250_000  # a few megabytes

REFUSED_CONTENT = {
    "naming_a_user": {HOST: layouts.EXPOSING},
    "nested": {"project/trace/a/b/host": layouts.EXPOSING},
    "late_in_a_large_file": {HOST: LARGE_CLEAN + layouts.EXPOSING},
    "among_many_files": {**_many(1500), HOST: layouts.EXPOSING},
}


@pytest.mark.parametrize("content", REFUSED_CONTENT)
def test_a_full_bundle_with_a_refused_tree_installs_nothing(site, content):
    bundle = site.export({FIRST: REFUSED_CONTENT[content]}, unchecked=True)

    refused = site.refuse(bundle)

    assert refused.context["mirror_slug"] == FIRST
    assert refused.context["kind"] == "full"
    assert not site.destination(bundle).exists()
    # The same bytes are refused again.
    site.refuse(bundle, force=True)
    assert site.db.query(AirgapImport).count() == 1


def test_large_harmless_trace_trees_import_in_full_and_delta(site):
    full = site.export({FIRST: {**_many(1500), HOST: LARGE_CLEAN}})
    assert site.load(full).status == "ok"
    delta = site.export({FIRST: {"pool/new": "healthy"}}, parent=full)

    assert site.load(delta).status == "ok"

    live = site.live(delta)
    for requested in ("pool/new", HOST, "project/trace/many/1499", "Release"):
        assert not layouts.withheld(live, requested), requested


def test_a_clean_re_export_imports_after_a_refusal(site):
    site.refuse(site.export({FIRST: {HOST: layouts.EXPOSING}}, unchecked=True))

    clean = site.export({FIRST: {HOST: layouts.CLEAN}})

    assert site.load(clean).status == "ok"
    assert (site.live(clean) / HOST).read_text() == layouts.CLEAN


def test_healthy_full_and_delta_bundles_stay_usable(site):
    full = site.export({FIRST: {HOST: layouts.CLEAN, "pool/kept": "from full"}})
    assert site.load(full).status == "ok"
    parent_files = site.files()

    first = site.export({FIRST: {"pool/first": "from first delta"}}, parent=full)
    assert site.load(first).status == "ok"
    second = site.export(
        {FIRST: {"Release": "Suite: jammy\nVersion: 2\n"}}, parent=first
    )
    row = site.load(second)

    assert row.status == "ok"
    live = site.live(second)
    assert (live / HOST).read_text() == layouts.CLEAN
    assert (live / "pool/kept").read_text() == "from full"
    assert (live / "pool/first").read_text() == "from first delta"
    assert (live / "Release").read_text() == "Suite: jammy\nVersion: 2\n"
    (slug,) = row.target_mirror_slugs
    mirror = site.db.query(MirrorRepo).filter_by(slug=slug).one()
    run = site.db.query(MirrorSyncRun).filter_by(mirror_repo_id=mirror.id).one()
    pin = site.db.query(ContentChannelRepo).filter_by(mirror_id=mirror.id).one()
    assert pin.pinned_run_id == run.id
    assert (site.target / slug / "snapshots").is_dir()
    # The parents were only read, and no scratch is left anywhere.
    after = site.files()
    assert {name: after[name] for name in parent_files} == parent_files
    assert site.scratch() == []


@pytest.mark.parametrize("content", REFUSED_CONTENT)
def test_a_delta_bringing_a_refused_file_leaves_the_parent_in_place(site, content):
    full = site.export({FIRST: {"project/trace/other": layouts.CLEAN}})
    site.load(full)
    delta = site.export({FIRST: REFUSED_CONTENT[content]}, parent=full, unchecked=True)

    refused = site.refuse(delta)

    assert refused.context["kind"] == "delta"
    assert not site.destination(delta).exists()
    assert site.row(full).status == "ok"


def test_a_delta_on_a_contaminated_parent_is_refused(site):
    """The delta's own files are fine; the tree it would activate is not."""
    full = site.export({FIRST: {HOST: layouts.EXPOSING}}, unchecked=True)
    site.load(full, unchecked=True)
    delta = site.export({FIRST: {"pool/new": "healthy"}}, parent=full, unchecked=True)

    site.refuse(delta)

    assert (site.live(full) / HOST).read_text() == layouts.EXPOSING
    assert not site.destination(delta).exists()


def test_a_delta_that_replaces_the_contaminated_file_is_usable(site):
    full = site.export({FIRST: {HOST: layouts.EXPOSING}}, unchecked=True)
    site.load(full, unchecked=True)
    parent_files = site.files()
    delta = site.export({FIRST: {HOST: layouts.CLEAN}}, parent=full)

    assert site.load(delta).status == "ok"

    assert (site.live(delta) / HOST).read_text() == layouts.CLEAN
    after = site.files()
    assert {name: after[name] for name in parent_files} == parent_files


@pytest.mark.parametrize("kind", ["full", "delta"])
def test_one_refused_mirror_keeps_every_mirror_of_the_bundle_out(
    site, monkeypatch, kind
):
    site.add_second_mirror()
    parent = None
    if kind == "delta":
        parent = site.export()
        site.load(parent)
    bundle = site.export(
        {FIRST: {"pool/new": "healthy"}, SECOND: {HOST: layouts.EXPOSING}},
        parent=parent,
        unchecked=True,
    )
    verdicts = []
    check = imp_module.tree_has_exposing_trace

    def recording(root):
        verdicts.append(check(root))
        return verdicts[-1]

    monkeypatch.setattr(imp_module, "tree_has_exposing_trace", recording)

    refused = site.refuse(bundle)

    # The healthy mirror was checked first and still was not installed.
    assert verdicts == [False, True]
    assert refused.context["mirror_slug"] == SECOND
    assert not site.destination(bundle, FIRST).exists()
    assert not site.destination(bundle, SECOND).exists()


# ---------------------------------------------------------------------------
# What a delta installs: the files of the signed manifest, and nothing else
# ---------------------------------------------------------------------------


def _replace_with_link(path: Path, target) -> None:
    if path.is_dir():
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()
    layouts.link(path, target)


def _installed_parent(site) -> Bundle:
    full = site.export(
        {
            FIRST: {
                HOST: layouts.CLEAN,
                "pool/kept": "kept",
                "pool/duplicate": "kept",
                "pool/a/x": "same",
                "pool/b/x": "same",
            }
        }
    )
    site.load(full)
    return full


def _signed(site, slug: str = FIRST) -> dict:
    """What the source tree, and so the last export's signed manifest, holds."""
    tree = site.source / slug / "live"
    return {
        path.relative_to(tree).as_posix(): path.read_bytes()
        for path in tree.rglob("*")
        if path.is_file()
    }


def _installed(site, bundle: Bundle) -> dict:
    """Every entry of an installed tree but its directories; no links."""
    tree = site.live(bundle)
    assert not [path for path in tree.rglob("*") if path.is_symlink()]
    return {
        path.relative_to(tree).as_posix(): path.read_bytes()
        for path in tree.rglob("*")
        if not path.is_dir()
    }


def test_a_delta_installs_the_signed_names_a_parent_holds_as_links(site):
    full = _installed_parent(site)
    parent = site.live(full)
    elsewhere = f"../../../../{parent.parent.name}/live/pool/.store/host"
    layouts.write(parent / "pool/.store/host", layouts.CLEAN)
    layouts.write(parent / "pool/.store/packages", "Package: hello\n")
    _replace_with_link(parent / "pool/duplicate", "kept")
    _replace_with_link(parent / "pool/b", "a")
    _replace_with_link(parent / "main/Packages", parent / "pool/.store/packages")
    _replace_with_link(parent / HOST, elsewhere)
    parent_files = site.files()
    delta = site.export({FIRST: {"pool/new": "healthy"}}, parent=full)

    assert site.load(delta).status == "ok"

    installed = _installed(site, delta)
    assert installed == _signed(site)
    assert "pool/.store/packages" not in installed
    for requested in ("pool/duplicate", "pool/b/x", "main/Packages", HOST):
        assert not layouts.withheld(site.live(delta), requested), requested
    after = site.files()
    assert {name: after[name] for name in parent_files} == parent_files
    # The result is an ordinary parent.
    further = site.export({FIRST: {"pool/more": "healthy"}}, parent=delta)
    assert site.load(further).status == "ok"
    assert _installed(site, further) == _signed(site)


ALIASES = {
    "pool/alias": "kept",
    "shortcut": "pool",
    "pool/later": "not-there",
    "pool/loop": "loop",
    "pool/out": "/etc",
    "pool/relative-out": "../../../../elsewhere",
    "pool/beside": "../../snapshots",
    "pool/top": "..",
    "project/trace/away": "/etc",
    "project/trace/added": "../../pool/local-note",
    "project/trace/broken": "not-there",
}


def test_aliases_and_files_added_to_a_parent_are_not_installed(site):
    full = _installed_parent(site)
    parent = site.live(full)
    layouts.write(parent / "pool/local-note", layouts.EXPOSING)
    os.mkfifo(parent / "pool/pipe")
    for name, target in ALIASES.items():
        layouts.link(parent / name, target)
    delta = site.export({FIRST: {"pool/new": "healthy"}}, parent=full)

    assert site.load(delta).status == "ok"

    assert _installed(site, delta) == _signed(site)
    assert not tree_has_exposing_trace(site.live(delta))
    # The parent keeps what was added to it.
    assert (parent / "pool/local-note").read_text() == layouts.EXPOSING
    assert all((parent / name).is_symlink() for name in ALIASES)
    assert site.scratch() == []


def test_a_delta_replaces_a_parent_link_without_writing_through_it(site):
    full = _installed_parent(site)
    layouts.link(site.live(full) / "pool/slot", "kept")
    layouts.link(site.live(full) / "pool/area", "a")
    parent_files = site.files()
    delta = site.export(
        {FIRST: {"pool/slot": "from delta", "pool/area/y": "under it"}}, parent=full
    )

    assert site.load(delta).status == "ok"

    assert _installed(site, delta) == _signed(site)
    after = site.files()
    assert {name: after[name] for name in parent_files} == parent_files


def _held_outside(parent: Path, outside: Path) -> None:
    _replace_with_link(parent / "pool/duplicate", outside)


def _held_outside_relatively(parent: Path, outside: Path) -> None:
    _replace_with_link(
        parent / "pool/duplicate", os.path.relpath(outside, parent / "pool")
    )


def _directory_held_outside(parent: Path, outside: Path) -> None:
    layouts.write(outside.parent / "elsewhere/x", "same")
    _replace_with_link(parent / "pool/b", outside.parent / "elsewhere")


def _held_nowhere(parent: Path, _outside: Path) -> None:
    _replace_with_link(parent / "pool/duplicate", "not-there")


def _held_in_a_loop(parent: Path, _outside: Path) -> None:
    _replace_with_link(parent / "pool/duplicate", "duplicate")


def _held_as_a_directory(parent: Path, _outside: Path) -> None:
    _replace_with_link(parent / "pool/duplicate", "a")


def _held_with_other_bytes(parent: Path, _outside: Path) -> None:
    _replace_with_link(parent / "pool/duplicate", "a/x")


@pytest.mark.parametrize(
    "spoil",
    [
        _held_outside,
        _held_outside_relatively,
        _directory_held_outside,
        _held_nowhere,
        _held_in_a_loop,
        _held_as_a_directory,
        _held_with_other_bytes,
    ],
)
def test_a_signed_name_without_its_bytes_inside_the_parent_refuses(
    site, tmp_path, spoil
):
    """Even where what lies outside has the very bytes that were signed."""
    full = _installed_parent(site)
    outside = layouts.write(tmp_path / "outside/kept", "kept")
    spoil(site.live(full), outside)
    delta = site.export({FIRST: {"pool/new": "healthy"}}, parent=full)
    files, records = site.files(), site.records()

    with pytest.raises(DeltaAssemblyMismatch):
        site.load(delta)

    assert site.files() == files
    assert site.records() == records
    assert site.row(delta).status == "failed"
    assert site.scratch() == []


def test_a_signed_trace_name_held_as_a_link_is_held_to_the_policy(site):
    full = site.export({FIRST: {HOST: layouts.EXPOSING}}, unchecked=True)
    site.load(full, unchecked=True)
    parent = site.live(full)
    layouts.write(parent / "pool/.store/host", layouts.EXPOSING)
    _replace_with_link(parent / HOST, "../../pool/.store/host")
    delta = site.export({FIRST: {"pool/new": "healthy"}}, parent=full, unchecked=True)

    site.refuse(delta)


def test_a_delta_that_does_not_assemble_leaves_nothing_behind(site):
    full = site.export()
    site.load(full)
    delta = site.export({FIRST: {"pool/new": "healthy"}}, parent=full)
    (site.live(full) / "main/Packages").write_text("changed on the importing side\n")
    files, records = site.files(), site.records()

    with pytest.raises(DeltaAssemblyMismatch):
        site.load(delta)

    assert site.files() == files
    assert site.records() == records
    assert site.row(delta).status == "failed"
    assert site.scratch() == []


@pytest.mark.parametrize("added", ["alias", "file"])
def test_without_a_file_list_the_signed_fingerprint_still_decides(
    site, monkeypatch, added
):
    full = _installed_parent(site)
    parent = site.live(full)
    if added == "alias":
        layouts.link(parent / "pool/alias", "kept")
    else:
        layouts.write(parent / "pool/extra", "added locally")
    delta = site.export({FIRST: {"pool/new": "healthy"}}, parent=full)
    monkeypatch.setattr(imp_module, "_signed_names", lambda *args: None)

    if added == "alias":
        assert site.load(delta).status == "ok"
        assert _installed(site, delta) == _signed(site)
    else:
        with pytest.raises(DeltaAssemblyMismatch):
            site.load(delta)


@pytest.mark.parametrize(
    "name",
    [
        "../outside",
        "inside/../../outside",
        "/etc/hostname",
        "",
        ".",
        "inside/below",
        "absent",
        "nul\0",
    ],
)
def test_only_a_plain_name_with_a_file_inside_the_layer_counts(tmp_path, name):
    layouts.write(tmp_path / "layer/inside", "one")
    layouts.write(tmp_path / "outside", "two")
    layer = (tmp_path / "layer").resolve()

    assert imp_module._layer_file(layer, name) is None
    assert imp_module._layer_file(layer, "inside") == layer / "inside"


# ---------------------------------------------------------------------------
# All or nothing
# ---------------------------------------------------------------------------


def _two_mirror_bundle(site, kind: str) -> Bundle:
    site.add_second_mirror()
    parent = None
    if kind == "delta":
        parent = site.export()
        site.load(parent)
    return site.export(
        {FIRST: {"pool/new": "one"}, SECOND: {"pool/new": "two"}}, parent=parent
    )


class Injected(RuntimeError):
    pass


def _during_second_promotion(patch, db, action) -> None:
    promote = imp_module._promote_mirror_tree

    def wrapped(**kwargs):
        if kwargs["original_slug"] == SECOND:
            action()
        promote(**kwargs)

    patch.setattr(imp_module, "_promote_mirror_tree", wrapped)


def _fail(error=Injected):
    raise error("injected")


def _fail_second_promotion(patch, db):
    _during_second_promotion(patch, db, _fail)


def _fail_half_way_through_a_promotion(patch, db):
    move = shutil.move

    def wrapped(source, target):
        if SECOND in str(target) and str(target).endswith("/live"):
            _fail()
        return move(source, target)

    patch.setattr(imp_module.shutil, "move", wrapped)


def _fail_after_the_rows(patch, db):
    add = imp_module._add_import_rows

    def wrapped(*args):
        add(*args)
        _fail()

    patch.setattr(imp_module, "_add_import_rows", wrapped)


def _at_commit(patch, db, action) -> None:
    """Run ``action`` in place of the commit that would mark the import ``ok``."""
    mark = AirgapImportOrchestrator._mark_ok
    commit = db.commit

    def wrapped(self, row, slugs):
        mark(self, row, slugs)

        def instead():
            patch.setattr(db, "commit", commit)
            action(commit)

        patch.setattr(db, "commit", instead)

    patch.setattr(AirgapImportOrchestrator, "_mark_ok", wrapped)


def _fail_the_commit(patch, db):
    _at_commit(patch, db, lambda commit: _fail())


FAILURES = {
    "second_promotion": _fail_second_promotion,
    "half_a_promotion": _fail_half_way_through_a_promotion,
    "after_the_rows": _fail_after_the_rows,
    "the_commit": _fail_the_commit,
}


@pytest.mark.parametrize("point", FAILURES)
@pytest.mark.parametrize("kind", ["full", "delta"])
def test_a_failure_part_way_is_rolled_back_and_can_be_retried(
    site, monkeypatch, kind, point
):
    bundle = _two_mirror_bundle(site, kind)
    neighbours = site.neighbours()
    files, records = site.files(), site.records()

    with monkeypatch.context() as patch:
        FAILURES[point](patch, site.db)
        with pytest.raises(Injected):
            site.load(bundle)

    assert site.files() == files
    assert site.records() == records
    row = site.row(bundle)
    assert row.status == "failed"
    assert not row.target_mirror_slugs
    assert site.scratch() == ["someone-else", "someone-else"]
    assert all(path.read_text() == "keep" for path in neighbours)

    assert site.load(bundle, force=True).status == "ok"
    assert (site.live(bundle, FIRST) / "pool/new").read_text() == "one"
    assert (site.live(bundle, SECOND) / "pool/new").read_text() == "two"


def test_an_interrupted_import_is_rolled_back_and_can_be_taken_over(site, monkeypatch):
    bundle = _two_mirror_bundle(site, "full")
    files, records = site.files(), site.records()

    with monkeypatch.context() as patch:
        _during_second_promotion(patch, site.db, lambda: _fail(KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            site.load(bundle)

    assert site.files() == files
    assert site.records() == records
    assert site.row(bundle).status == "extracting"
    assert site.scratch() == []
    assert site.load(bundle, force=True).status == "ok"


def test_a_commit_that_took_effect_keeps_what_it_installed(site, monkeypatch):
    bundle = _two_mirror_bundle(site, "full")

    def commit_then_lose_the_answer(commit):
        commit()
        _fail()

    with monkeypatch.context() as patch:
        _at_commit(patch, site.db, commit_then_lose_the_answer)
        row = site.load(bundle)

    assert row.status == "ok"
    assert len(row.target_mirror_slugs) == 2
    assert (site.live(bundle, SECOND) / "pool/new").read_text() == "two"


def test_an_installed_import_is_never_marked_failed(site, monkeypatch):
    """The commit takes effect, reports failure, and cannot be checked."""
    bundle = _two_mirror_bundle(site, "full")

    def commit_then_lose_the_answer(commit):
        commit()
        _fail()

    def cannot_tell(db, *_args):
        db.rollback()
        return False

    with monkeypatch.context() as patch:
        _at_commit(patch, site.db, commit_then_lose_the_answer)
        patch.setattr(imp_module, "_undo_import", cannot_tell)
        with pytest.raises(Injected):
            site.load(bundle)

    assert site.row(bundle).status == "ok"
    assert (site.live(bundle, SECOND) / "pool/new").read_text() == "two"


def test_a_swapped_bundle_leaves_no_staging_behind(site, monkeypatch):
    bundle = site.export()
    deserialize = imp_module.deserialize_descriptor
    orchestrator = AirgapImportOrchestrator(site.db)
    site.monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(site.target))
    row = orchestrator.pre_flight_check(
        path=str(bundle.path), force=False, actor_user_id=None
    )

    def swapped(body):
        descriptor = deserialize(body)
        descriptor.bundle_id = "ffffffff-ffff-ffff-ffff-ffffffffffff"
        return descriptor

    monkeypatch.setattr(imp_module, "deserialize_descriptor", swapped)

    with pytest.raises(BundleDescriptorRebindMismatch):
        orchestrator.execute_import(row=row, actor_user_id=None)

    assert site.scratch() == []
    assert site.row(bundle).status == "failed"


def test_nothing_is_removed_while_the_outcome_is_unknown(tmp_path):
    kept = layouts.write(tmp_path / "claimed/file", "kept")

    class Unreachable:
        def rollback(self):
            raise OSError("database unreachable")

    assert not imp_module._undo_import(Unreachable(), "bundle", ["slug"], [kept.parent])
    assert kept.read_text() == "kept"


@pytest.mark.parametrize("kind", ["full", "delta"])
def test_an_occupied_destination_is_left_alone(site, kind):
    bundle = _two_mirror_bundle(site, kind)
    foreign = layouts.write(site.destination(bundle, SECOND) / "live/keep", "keep")
    files, records = site.files(), site.records()

    with pytest.raises(DestinationOccupied) as refused:
        site.load(bundle)

    assert refused.value.code == "import_destination_exists"
    assert site.files() == files
    assert site.records() == records
    assert not site.destination(bundle, FIRST).exists()
    assert foreign.read_text() == "keep"
    assert site.row(bundle).status == "failed"

    foreign.unlink()
    foreign.parent.rmdir()
    foreign.parent.parent.rmdir()
    assert site.load(bundle, force=True).status == "ok"


# ---------------------------------------------------------------------------
# One attempt at a time
# ---------------------------------------------------------------------------


def _refused_as_running(site, bundle) -> None:
    with pytest.raises(BundleAlreadyImported) as refused:
        site.load(bundle, force=True)
    assert refused.value.context["reason"] == "import_in_progress"


def test_a_retry_during_promotion_is_refused_and_changes_nothing(site, monkeypatch):
    bundle = _two_mirror_bundle(site, "full")
    seen = []

    def retry():
        before = site.files(), site.scratch()
        _refused_as_running(site, bundle)
        assert (site.files(), site.scratch()) == before
        seen.append(True)

    with monkeypatch.context() as patch:
        _during_second_promotion(patch, site.db, retry)
        assert site.load(bundle).status == "ok"

    assert seen == [True]
    assert (site.live(bundle, FIRST) / "pool/new").read_text() == "one"
    assert site.row(bundle).status == "ok"


def test_a_retry_during_verification_is_refused(site, monkeypatch):
    bundle = site.export()
    verify = imp_module.verify_and_stage
    seen = []

    def verifying(**kwargs):
        verified = verify(**kwargs)
        _refused_as_running(site, bundle)
        assert verified.staging_root.is_dir()
        seen.append(True)
        return verified

    monkeypatch.setattr(imp_module, "verify_and_stage", verifying)

    assert site.load(bundle).status == "ok"
    assert seen == [True]


def test_a_second_runner_leaves_a_claimed_row_alone(site):
    bundle = site.export()
    site.monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(site.target))
    orchestrator = AirgapImportOrchestrator(site.db)
    row = orchestrator.pre_flight_check(
        path=str(bundle.path), force=False, actor_user_id=None
    )

    with imp_module._claim_bundle(site.db, bundle.bundle_id) as held:
        assert held
        with pytest.raises(BundleAlreadyImported):
            orchestrator.execute_import(row=row, actor_user_id=None)
        _refused_as_running(site, bundle)

    assert site.row(bundle).status == "verifying"
    assert orchestrator.execute_import(row=row, actor_user_id=None).status == "ok"
    # Running the same row again does nothing to what was installed.
    files = site.files()
    with pytest.raises(RuntimeError, match="expected row at status='verifying'"):
        orchestrator.execute_import(row=row, actor_user_id=None)
    assert site.files() == files


def test_a_queued_attempt_is_not_taken_over_at_once(site):
    bundle = site.export()
    site.monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(site.target))
    AirgapImportOrchestrator(site.db).pre_flight_check(
        path=str(bundle.path), force=False, actor_user_id=None
    )

    _refused_as_running(site, bundle)

    row = site.row(bundle)
    row.started_at = datetime.utcnow() - timedelta(minutes=5)
    site.db.commit()
    assert site.load(bundle, force=True).status == "ok"


def test_an_attempt_that_died_while_extracting_can_be_retried(site):
    bundle = site.export()
    site.monkeypatch.setenv("PRAXIS_MIRROR_ROOT", str(site.target))
    row = AirgapImportOrchestrator(site.db).pre_flight_check(
        path=str(bundle.path), force=False, actor_user_id=None
    )
    row.status = "extracting"
    site.db.commit()
    with pytest.raises(BundleAlreadyImported):
        site.load(bundle)

    assert site.load(bundle, force=True).status == "ok"


def test_each_attempt_stages_apart_and_removes_only_its_own(site, monkeypatch):
    bundle = site.export()
    leftover = layouts.write(
        site.staging / f"{bundle.bundle_id}.leftover" / "keep", "keep"
    )
    new_root = imp_module._new_staging_root
    roots = []

    def recording(bundle_id):
        roots.append(new_root(bundle_id))
        return roots[-1]

    monkeypatch.setattr(imp_module, "_new_staging_root", recording)
    with monkeypatch.context() as patch:
        _fail_after_the_rows(patch, site.db)
        with pytest.raises(Injected):
            site.load(bundle)

    assert site.load(bundle, force=True).status == "ok"

    assert len(set(roots)) == 2
    assert not any(root.exists() for root in roots)
    assert leftover.read_text() == "keep"
