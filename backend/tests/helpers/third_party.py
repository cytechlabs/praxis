"""Builders shared by the repository update discovery tests (PRA-189)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta

import pytest

from app.db.models import (
    Credential,
    Group,
    HostFacts,
    Package,
    PackageUpdate,
    System,
    Tag,
)
from app.services import update_origin_service as origins
from tests.conftest import unique_test_ip

GITLAB_REPO = "https://packages.gitlab.com/gitlab/gitlab-ce/ubuntu"
GRAFANA_REPO = "https://apt.grafana.com"


def policy_text(
    name,
    version,
    repo,
    channel,
    priority=500,
    installed="17.5.1-ce.0",
    candidate=None,
    extra_sources=(),
    header=None,
    source_priority=500,
):
    """``apt-cache policy`` output in the shape APT prints it.

    ``extra_sources`` are ``(repo, channel[, priority])`` rows for other
    repositories carrying the same version.
    """
    lines = [
        f"{header or name}:",
        f"  Installed: {installed}",
        f"  Candidate: {candidate or version}",
        "  Version table:",
        f"     {version} {priority}",
        f"        {source_priority} {repo} {channel} amd64 Packages",
    ]
    for extra in extra_sources:
        extra_repo, extra_channel = extra[0], extra[1]
        extra_priority = extra[2] if len(extra) > 2 else 500
        lines.append(
            f"        {extra_priority} {extra_repo} {extra_channel} amd64 Packages"
        )
    lines += [f" *** {installed} 100", "        100 /var/lib/dpkg/status", ""]
    return "\n".join(lines)


def installed_policy(name, installed, repos, header=None, candidate=None):
    """``apt-cache policy`` output whose table lists the INSTALLED revision with
    each of ``repos`` (``(repo, channel)``) as a source that carries it."""
    lines = [
        f"{header or name}:",
        f"  Installed: {installed}",
        f"  Candidate: {candidate or installed}",
        "  Version table:",
        f" *** {installed} 500",
    ]
    for repo, channel in repos:
        lines.append(f"        500 {repo} {channel} amd64 Packages")
    lines += ["        100 /var/lib/dpkg/status", ""]
    return "\n".join(lines)


GITLAB_SERVICES = (
    "alertmanager",
    "gitaly",
    "gitlab-exporter",
    "gitlab-kas",
    "gitlab-workhorse",
    "logrotate",
    "nginx",
    "postgresql",
    "puma",
    "redis",
    "sidekiq",
)
HOST_NOW = 1_800_000_000


def gitlab_status_text(down=(), missing=(), uptime=60):
    """``gitlab-ctl status`` output for an all-in-one installation."""
    lines = []
    for name in GITLAB_SERVICES:
        if name in missing:
            continue
        state = "down" if name in down else "run"
        tail = (
            f"{uptime}s, normally up"
            if state == "down"
            else f"(pid 1234) {uptime}s; run: log: (pid 1233) {uptime}s"
        )
        lines.append(f"{state}: {name}: {tail}")
    return "\n".join(lines) + "\n"


def gitlab_answer(
    cmd,
    *,
    backup_age=3600,
    config_age=3600,
    pending="",
    status=None,
    backup_version="17.5.1",
    backup_edition="ce",
    backup_size=4096,
    backup_ts_skew=60,
    free_kib=50 * 1024 * 1024,
    ready="200",
):
    """Canned output for the read-only GitLab host checks, or None when ``cmd`` is
    not one of them. The defaults describe a healthy single-node host whose
    backups were taken from the version installed by ``add_candidate``."""
    if cmd[0] != "sh" or len(cmd) < 3:
        return None
    script = cmd[2]
    if script.startswith("gitlab-ctl status"):
        return status if status is not None else gitlab_status_text()
    if "PRAXIS_DATA" in script:
        edition = "-ee" if backup_edition == "ee" else ""
        data = conf = ""
        if backup_age is not None:
            mtime = HOST_NOW - backup_age
            name = f"{mtime - backup_ts_skew}_2027_01_15_{backup_version}{edition}_gitlab_backup.tar"
            data = f"{mtime}.0 {backup_size} {name}\n"
        if config_age is not None:
            mtime = HOST_NOW - config_age
            conf = f"{mtime}.0 {backup_size} gitlab_config_{mtime - backup_ts_skew}_2027_01_15.tar\n"
        return f"PRAXIS_DATA\n{data}PRAXIS_CONFIG\n{conf}PRAXIS_NOW\n{HOST_NOW}\n"
    if "gitlab-psql" in script:
        return f"{pending}PRAXIS_QUERY_OK\n"
    if "PRAXIS_DF" in script:
        out = ""
        for path in re.findall(r"PRAXIS_DF (\S+)'", script):
            row = (
                f"/dev/vda1 104857600 1048576 {free_kib} 2% /\n"
                if free_kib is not None
                else ""
            )
            out += f"PRAXIS_DF {path}\n{row}"
        return out
    if "-/readiness" in script:
        return f"PRAXIS_READY https 000\nPRAXIS_READY http {ready}\n"
    return None


@pytest.fixture
def group(db):
    g = Group(name="pra189-group", description="t")
    db.add(g)
    db.flush()
    return g


@pytest.fixture
def cred(db):
    c = Credential(
        name="pra189-cred", auth_method="password", username="root", vault_path="x"
    )
    db.add(c)
    db.flush()
    return c


@pytest.fixture
def make_host(db, seed_distro, group, cred, admin_user):
    n = {"i": 0}

    def make(manager="apt", topology="single"):
        n["i"] += 1
        s = System(
            hostname=f"pra189-{n['i']}.example.com",
            ip_address=unique_test_ip(),
            distro_id=seed_distro.id,
            os_version="22.04",
            status="Active",
            group_id=group.id,
            credentials_id=cred.id,
        )
        db.add(s)
        db.flush()
        db.add(
            HostFacts(
                system_id=s.id,
                schema_version=1,
                collected_at=datetime.utcnow(),
                source_transport="ssh",
                package_manager="apt" if manager == "apt" else "dnf",
                distro_id_facts="ubuntu" if manager == "apt" else "rhel",
            )
        )
        db.flush()
        declare_topology(db, s, admin_user, topology)
        return s

    return make


def declare_topology(db, host, user, topology):
    """Declare the installation shape with the host tags the GitLab mapping reads;
    ``None`` leaves the topology undeclared."""
    names = {"single": "gitlab-single-node", "multi": "gitlab-multi-node"}
    host.tags[:] = []
    for key in ("single", "multi") if topology == "both" else (topology,):
        if key is None:
            continue
        name = names[key]
        tag = db.query(Tag).filter(Tag.name == name).first()
        if tag is None:
            tag = Tag(name=name, created_by=user.id)
            db.add(tag)
            db.flush()
        host.tags.append(tag)
    db.flush()


def add_candidate(
    db,
    host,
    name="gitlab-ce",
    installed="17.5.1-ce.0",
    offered="17.5.4-ce.0",
    *,
    repo=GITLAB_REPO,
    channel="jammy/main",
    priority=500,
    held=False,
    age=timedelta(0),
    listing_state="fresh",
    ptype="deb",
    arch="amd64",
    install_origin=None,
    sources=None,
):
    """A host package with one repository candidate, as a verified scan leaves it."""
    rpm = ptype == "rpm"
    pkg = Package(
        system_id=host.id,
        name=name,
        installed_version=installed,
        package_type=ptype,
        architecture=arch,
        epoch=0 if rpm else None,
        is_held=held,
        install_origin_repo=install_origin,
        install_origin_evidence="dnf_from_repo" if install_origin else None,
        install_origin_identity=(
            origins.package_identity(ptype, 0 if rpm else None, installed, arch)
            if install_origin
            else None
        ),
    )
    db.add(pkg)
    db.flush()
    upd = PackageUpdate(
        package_id=pkg.id,
        system_id=host.id,
        available_version=offered,
        available_arch=arch,
        available_epoch=0 if rpm else None,
        update_type="normal",
        discovered_on=datetime.utcnow(),
        observed_at=None if listing_state is None else datetime.utcnow() - age,
        listing_state=listing_state,
        source="listing",
        origin_repo=repo,
        origin_channel=channel,
        origin_priority=priority,
        origin_sources=sources,
        origin_sources_complete=True if sources else None,
        origin_instances=(
            len({(x["repo"], x["channel"]) for x in sources}) if sources else None
        ),
    )
    db.add(upd)
    db.flush()
    return pkg, upd


def trust(db, origin=GITLAB_REPO, manager="apt", **kw):
    """A trusted origin. Tests that are not about the installed origin accept
    an unknown or different one, as an administrator would after review."""
    kw.setdefault("allow_installed_origin_change", True)
    return origins.create_trust(
        db,
        label=kw.pop("label", "t"),
        package_manager=manager,
        origin=origin,
        actor={},
        **kw,
    )


def manual_finding(db, system, package, advisory_id, required, origin="manual"):
    """An advisory the operator imported by hand and its applicable finding for
    ``package`` on ``system``, as the security-only selection reads it."""
    from app.db.models import (
        PatchAdvisory,
        PatchAdvisoryFixedPackage,
        PatchAdvisoryHostApplicability,
    )

    adv = PatchAdvisory(
        source_kind="debian_security",
        source_advisory_id=advisory_id,
        advisory_class="security",
        severity="high",
        title=advisory_id,
        distro_family="debian",
        digest=advisory_id.lower(),
        origin=origin,
    )
    db.add(adv)
    db.flush()
    target = PatchAdvisoryFixedPackage(
        advisory_id=adv.id,
        distro_id="debian",
        distro_release="12",
        package_name=package.name,
        package_kind="binary",
        fixed_version=required,
        vendor_state="fixed",
    )
    db.add(target)
    db.flush()
    db.add(
        PatchAdvisoryHostApplicability(
            system_id=system.id,
            advisory_id=adv.id,
            fixed_package_id=target.id,
            package_name=package.name,
            package_arch=package.architecture or "",
            installed_version=package.installed_version,
            required_version=required,
            state="applicable",
            evaluated_at=datetime.utcnow(),
            evidence={"vendor": {"distro_id": "debian"}, "installed": {}},
        )
    )
    db.flush()
    return adv
