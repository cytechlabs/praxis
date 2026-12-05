"""Builders shared by the Grafana application tests (PRA-463)."""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy.orm import sessionmaker

from app.db.models import Package, PackageUpdate, Tag
from app.services import application_mapping_service as mappings
from app.services import governed_application_service as governed
from app.services import grafana_update_service as grafana
from app.services import patch_execution_dispatch_service as dispatch
from app.services import third_party_update_service as discovery
from app.services import update_origin_service as origins
from app.services import vendor_artifact_service as artifacts
from app.services.advisory_feeds import cve_list
from tests.helpers.third_party import (
    GRAFANA_REPO,
    HOST_NOW,
    add_candidate,
    policy_text,
    trust,
)
from tests.helpers.vendor_repo import (
    VendorRepository,
    listing,
    package_files,
    signing_key,
)
from tests.services.test_pra189_third_party_dispatch import Recorder

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "third_party" / "grafana"
DOC = mappings.get_mapping("grafana")
CFG = grafana.config(DOC)
STABLE = "stable/main"
INSTALLED = "11.6.14"
OFFERED = "11.6.14-04"
OFFERED_RELEASE = "11.6.14+security-04"
# What a stock installation's own plugins declare.
STOCK_RANGE = ">=11.6.11-0 <12 || >=12.0.10-0 <12.1 || >=12.1.7-0 <12.2 || >=12.2.5-0"


@pytest.fixture(autouse=True)
def refusals_in_test_transaction(db, monkeypatch):
    """The product writes what a dispatch refused in a transaction of its own.
    A test's hosts exist only in the test's transaction, so that session is
    bound to it here. Independence from a rollback is tested with committed
    hosts."""
    monkeypatch.setattr(
        governed,
        "SessionLocal",
        sessionmaker(
            bind=db.connection(),
            autoflush=False,
            join_transaction_mode="create_savepoint",
        ),
    )


# The revisions the synthetic vendor repository publishes.
PUBLISHED = {
    ("apt", "amd64"): (
        "11.6.13",
        "11.6.14",
        "11.6.14-01",
        "11.6.14-03",
        "11.6.14-04",
        "11.6.15",
    ),
    ("rpm", "x86_64"): (
        "11.6.13-1",
        "11.6.14-1",
        "11.6.14^security_01-1",
        "11.6.14^security_04-1",
        "11.6.15-1",
        "12.1.0-1",
    ),
}


@pytest.fixture(autouse=True)
def vendor_repository(monkeypatch):
    """The vendor repository a test's backend fetches artifacts from: synthetic
    packages under metadata signed with a key made for the run. The product's
    authentication, parsing and comparison run unchanged; only the network and
    the pinned key are the test's."""
    repository = VendorRepository()
    for (manager, arch), versions in PUBLISHED.items():
        for name in ("grafana", "grafana-enterprise"):
            for version in versions:
                repository.publish(manager, name, version, arch)
    _home, fingerprint, public = signing_key()
    monkeypatch.setattr(artifacts, "fetch", repository.fetch)
    monkeypatch.setattr(
        artifacts, "trust_anchor", lambda _cfg: (public, frozenset([fingerprint]))
    )
    artifacts.forget()
    yield repository
    artifacts.forget()


def import_records(db, *names, origin="feed"):
    """Store fixture CVE records as the CVE List feed (or an upload) would."""
    now = datetime.utcnow()
    for name in names:
        path = FIXTURES / f"{name}.json"
        if not path.exists():
            path = FIXTURES / "official" / f"{name}.json"
        payload = cve_list.normalize_cve_record(json.loads(path.read_text()))
        cve_list.upsert_record(db, payload, now=now, origin=origin)
    db.flush()


def declare_instances(db, host, user, shape="single"):
    """Declare how many instances the installation has, with the host tags the
    Grafana mapping reads; ``None`` leaves it undeclared."""
    names = {"single": "grafana-single-instance", "clustered": "grafana-clustered"}
    host.tags[:] = []
    for key in ("single", "clustered") if shape == "both" else (shape,):
        if key is None:
            continue
        tag = db.query(Tag).filter(Tag.name == names[key]).first()
        if tag is None:
            tag = Tag(name=names[key], created_by=user.id)
            db.add(tag)
            db.flush()
        host.tags.append(tag)
    db.flush()


def candidate(db, host, *, edition="oss", **kw):
    """A server candidate from the vendor's stable APT repository."""
    kw.setdefault("name", "grafana" if edition == "oss" else "grafana-enterprise")
    kw.setdefault("installed", INSTALLED)
    kw.setdefault("offered", OFFERED)
    kw.setdefault("repo", GRAFANA_REPO)
    kw.setdefault("channel", STABLE)
    return add_candidate(db, host, **kw)


def rpm_candidate(db, host, *, edition="oss", **kw):
    """A server candidate whose installed revision the package manager recorded
    as coming from the vendor's repository."""
    kw.setdefault("installed", "11.6.14-1")
    kw.setdefault("offered", "11.6.14^security_04-1")
    kw.setdefault("repo", "grafana")
    kw.setdefault("install_origin", "grafana")
    return candidate(
        db,
        host,
        edition=edition,
        channel=None,
        priority=None,
        ptype="rpm",
        arch="x86_64",
        **kw,
    )


def service_text(active="active", pid=1011, exe=None, listen=("owned",)):
    exe = CFG["runtime"]["executable"] if exe is None else exe
    running = active == "active" and pid
    rows = "".join(f"{who} 4242\n" for who in listen) if running else ""
    return (
        f"PRAXIS_ACTIVE\n{active}\nPRAXIS_PID\n{pid if running else 0}\n"
        f"PRAXIS_EXE\n{exe if running else ''}\nPRAXIS_LISTEN\n{rows}"
        "PRAXIS_SERVICE_END\n"
    )


DATABASE = CFG["runtime"]["database_file"]


def config_text(
    ini=(), env=(), cmd=None, read=("ini", "env", "cmd", "fds"), opened=None
):
    """What the configuration command prints. ``opened`` is ``(kind, path)`` per
    SQLite file the server holds open; by default the packaged one."""
    cmd = (
        [
            "config /etc/grafana/grafana.ini",
            "paths.data /var/lib/grafana",
            "paths.plugins /var/lib/grafana/plugins",
        ]
        if cmd is None
        else cmd
    )
    out = "PRAXIS_CONFIG\n"
    for source, rows in (("ini", ini), ("env", env), ("cmd", cmd)):
        if source in read:
            out += f"read {source}\n" + "".join(f"{source} {r}\n" for r in rows)
    if "fds" in read:
        held = [("same", DATABASE)] if opened is None else opened
        out += "read fds\n" + "".join(f"open {kind} {path}\n" for kind, path in held)
    return out


def plugin_line(name, declared=STOCK_RANGE, raw=None):
    body = (
        raw
        if raw is not None
        else json.dumps(
            {
                "id": name,
                "dependencies": (
                    {"grafanaDependency": declared} if declared is not None else {}
                ),
            }
        )
    )
    return f"plugin {name} {base64.b64encode(body.encode()).decode()}"


def plugins_text(*lines, complete=True):
    return (
        "PRAXIS_PLUGINS\n"
        + "".join(f"{x}\n" for x in lines)
        + ("listed\n" if complete else "")
    )


def backups_text(version=INSTALLED, data_age=3600, config_age=3600, size=4096):
    out = "PRAXIS_DATA\n"
    if data_age is not None:
        at = HOST_NOW - data_age
        out += f"{at} {size} grafana_db_{at - 5}_{version}.db\n"
    out += "PRAXIS_CONFIG\n"
    if config_age is not None:
        at = HOST_NOW - config_age
        out += f"{at} {size} grafana_config_{at - 5}.tar.gz\n"
    return out + f"PRAXIS_NOW\n{HOST_NOW}\n"


def health_text(version=INSTALLED, code="200", database="ok"):
    if code == "000":
        return "PRAXIS_HEALTH\n\nPRAXIS_HTTP 000\n"
    body = {"database": database}
    if version is not None:
        body["version"] = version
    return f"PRAXIS_HEALTH\n{json.dumps(body, indent=2)}\nPRAXIS_HTTP {code}\n"


def _given(value, default):
    return value if value is not None else default()


def _artifact_answer(script, installation, files):
    if isinstance(files, str):
        return files
    manager, name, revision = installation or (
        ("rpm", "grafana", "11.6.14-1")
        if "/etc/sysconfig/" in script
        else ("apt", "grafana", INSTALLED)
    )
    return listing(manager, package_files(manager, name, revision), change=files)


def _free_space_answer(script, free_kib):
    return "".join(
        f"PRAXIS_DF {path}\n/dev/vda1 104857600 1048576 {free_kib} 2% /\n"
        for path in re.findall(r"PRAXIS_DF (\S+)'", script)
    )


def _locations_answer(locations, installed_location):
    # Counts of a lookup that succeeded.
    return (
        f"PRAXIS_LOCATIONS installed {installed_location or locations} 0\n"
        f"PRAXIS_LOCATIONS offered {locations} 0\n"
    )


def grafana_answer(
    cmd,
    *,
    version=INSTALLED,
    service=None,
    configuration=None,
    plugins=None,
    backups=None,
    free_kib=50 * 1024 * 1024,
    health=None,
    locations="1 0",
    installed_location=None,
    installation=None,
    files=None,
):
    """Canned output for the read-only Grafana checks made before an install, or
    None when ``cmd`` is not one of them. The defaults describe a healthy
    single-instance host with fresh backups of the installed release, holding
    exactly what the vendor's package installs. ``installation`` is the
    ``(manager, name, version)`` the host holds; ``files`` changes what is on
    disk, or is the listing text itself."""
    if cmd[0] != "sh" or len(cmd) < 3:
        return None
    script = cmd[2]
    # The first marker the script carries decides which check it is.
    checks = (
        (
            "PRAXIS_ARTIFACT_END",
            lambda: _artifact_answer(script, installation, files),
        ),
        ("PRAXIS_SERVICE_END", lambda: _given(service, service_text)),
        ("PRAXIS_CONFIG; if", lambda: _given(configuration, config_text)),
        (
            "PRAXIS_PLUGINS",
            lambda: _given(
                plugins, lambda: plugins_text(plugin_line("grafana-lokiexplore-app"))
            ),
        ),
        ("grafana_db_", lambda: _given(backups, lambda: backups_text(version))),
        ("PRAXIS_DF", lambda: _free_space_answer(script, free_kib)),
        ("PRAXIS_HEALTH", lambda: _given(health, lambda: health_text(version))),
        ("PRAXIS_LOCATIONS", lambda: _locations_answer(locations, installed_location)),
    )
    for marker, answer in checks:
        if marker in script:
            return answer()
    return None


def verification_outputs(
    *,
    code=OFFERED_RELEASE,
    arrived=1000,
    started=1002,
    service=None,
    health=None,
    revision=OFFERED,
    arch="amd64",
):
    """What the four verification commands print on a host."""
    return [
        service if service is not None else service_text(),
        f"{code}\n\nPRAXIS_CTIME\n{arrived}\nPRAXIS_STARTED\n{started}\n",
        health if health is not None else health_text(code),
        f"installed\t{revision}\t{arch}\n" if revision else "",
    ]


class GrafanaHost(Recorder):
    """A dispatch transport answering the Grafana checks of a healthy host."""

    def __init__(self, answers=None, installation=None, **kw):
        super().__init__(**kw)
        self.answers = answers or {}
        self.installation = installation

    def __call__(self, system, cmd):
        stdout = grafana_answer(
            cmd, **{"installation": self.installation, **self.answers}
        )
        if stdout is not None:
            self.calls.append(list(cmd))
            return dispatch.DispatchResult(
                exit_code=0, stdout=stdout, transport_name="fake"
            )
        return super().__call__(system, cmd)


def server_rows(db, host):
    """The installed server package of a host and its candidate."""
    pkg = (
        db.query(Package)
        .filter(
            Package.system_id == host.id,
            Package.name.in_(["grafana", "grafana-enterprise"]),
        )
        .one()
    )
    return pkg, db.query(PackageUpdate).filter_by(package_id=pkg.id).one()


def host_for(db, host, **answers):
    """A transport describing the installation and offer the inventory holds."""
    pkg, upd = server_rows(db, host)
    installation = (
        "rpm" if pkg.package_type == "rpm" else "apt",
        pkg.name,
        pkg.installed_version,
    )
    if pkg.package_type != "rpm":
        return GrafanaHost(
            answers,
            installation,
            policy=policy_text(
                pkg.name,
                upd.available_version,
                upd.origin_repo,
                upd.origin_channel,
                installed=pkg.installed_version,
            ),
        )
    head = f"{pkg.name}\t{pkg.architecture}\t"
    return GrafanaHost(
        answers,
        installation,
        rpm_installed=f"{head}(none)\t{pkg.installed_version}\n",
        rpm_origin=f"{head}0:{pkg.installed_version}\t{pkg.install_origin_repo}\n\n",
        rpm_offered=f"{head}0:{upd.available_version}\t{upd.origin_repo}\n\n",
    )


def check_host(db, host, transport=None, **answers):
    """Run the product's host check against a described host and record it."""
    if not origins.list_trusts(db):
        pkg, upd = server_rows(db, host)
        manager = "rpm" if pkg.package_type == "rpm" else "apt"
        trust(db, origin=upd.origin_repo or GRAFANA_REPO, manager=manager)
    return discovery.check_application_host(
        db,
        host,
        "grafana",
        run=transport or host_for(db, host, **answers),
        actor={},
    )
