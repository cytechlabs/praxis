"""Hosts, facts and packages for the enrichment tests."""

from __future__ import annotations

from datetime import datetime

from app.db.models import (
    Credential,
    CveHostMatch,
    CveRecord,
    Group,
    HostFacts,
    Package,
    System,
)
from tests.conftest import unique_test_ip


class Lab:
    def __init__(self, db, distro) -> None:
        self.db = db
        self.distro = distro
        self.group = Group(name="enrichment-lab", description="t")
        self.cred = Credential(
            name="enrichment-cred",
            auth_method="password",
            username="root",
            vault_path="x",
        )
        db.add_all([self.group, self.cred])
        db.flush()

    def host(self, name: str, distro: str, release: str, *, facts: bool = True):
        system = System(
            hostname=f"{name}.example",
            ip_address=unique_test_ip(),
            distro_id=self.distro.id,
            os_version=release,
            last_audited=datetime.utcnow(),
            status="Active",
            group_id=self.group.id,
            credentials_id=self.cred.id,
        )
        self.db.add(system)
        self.db.flush()
        if facts:
            self.db.add(
                HostFacts(
                    system_id=system.id,
                    schema_version=1,
                    collected_at=datetime.utcnow(),
                    source_transport="agent",
                    distro_id_facts=distro,
                    distro_release=release,
                )
            )
        self.db.flush()
        return system

    def pkg(self, system, name: str, version: str, **kw):
        row = Package(
            system_id=system.id,
            name=name,
            installed_version=version,
            package_type=kw.pop("package_type", "deb"),
            last_audited=datetime.utcnow(),
            **kw,
        )
        self.db.add(row)
        self.db.flush()
        return row

    def deb(self, system, name: str, version: str, source=None, **kw):
        """A Debian package with the source package the inventory observed."""
        kw.setdefault("architecture", "amd64")
        kw.setdefault("source_name", source or name)
        kw.setdefault("source_version", version)
        return self.pkg(system, name, version, **kw)

    def rpm(self, system, name: str, version: str, epoch: int = 0, **kw):
        kw.setdefault("architecture", "x86_64")
        return self.pkg(system, name, version, package_type="rpm", epoch=epoch, **kw)


def matches(db, system, cve_id=None):
    """The host's CVE matches by ``(cve, package)``."""
    query = (
        db.query(CveHostMatch, CveRecord)
        .join(CveRecord, CveRecord.id == CveHostMatch.record_id)
        .filter(CveHostMatch.system_id == system.id)
    )
    if cve_id:
        query = query.filter(CveRecord.cve_id == cve_id)
    return {(r.cve_id, m.package_name): m for m, r in query}
