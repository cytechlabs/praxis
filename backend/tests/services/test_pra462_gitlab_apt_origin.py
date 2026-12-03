"""PRA-462 - the installed origin of an APT package stays unknown.

dpkg records no source and an ``apt-cache policy`` listing only says which
repositories offer a revision today. A package rebuilt locally or downloaded by
hand under a version string the official repository also lists produces the same
listing, so a listing is an availability hint and never acquisition evidence.
The generic installed-origin gate therefore keeps an APT package's origin
unknown, and an APT GitLab host cannot be confirmed as the official package on
that evidence.
"""

from __future__ import annotations

import pytest

from app.db.models import Package
from app.services import origin_normalize as normalize
from app.services import third_party_update_service as discovery
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    GITLAB_REPO,
    add_candidate,
    cred,
    group,
    installed_policy,
    make_host,
)
from tests.services.test_pra189_third_party_discovery import _scan_service
from tests.services.test_pra462_gitlab_pilot import import_records

CHANNEL = "jammy/main"
INSTALLED = "17.5.4-ce.0"


def installed_line(version=INSTALLED, name="gitlab-ce", arch="amd64"):
    return f"{name}\t{version}\tinstall ok installed\t{arch}\t\n"


def scan(db, host, policy, installed=None):
    svc, seen = _scan_service(db, installed or installed_line(), "", policy)
    assert svc.scan_packages(host.id)["status"] == "success"
    return seen


def test_a_listing_that_carries_the_installed_revision_records_no_origin(db, make_host):
    host = make_host()
    policy = installed_policy("gitlab-ce", INSTALLED, [(GITLAB_REPO, CHANNEL)])
    seen = scan(db, host, policy)
    pkg = db.query(Package).filter_by(system_id=host.id, name="gitlab-ce").one()
    assert pkg.install_origin_repo is None
    assert pkg.install_origin_evidence is None
    assert pkg.install_origin_identity is None
    # No lookup is made for the installed revision: the scan has nothing to ask.
    assert not [c for c in seen if "apt-cache policy" in c and "gitlab-ce" in c]


def test_a_locally_rebuilt_same_version_package_is_not_confirmed_as_official(
    db, make_host
):
    import_records(db, "CVE-2099-10001")
    host = make_host()
    # The listing carries the installed revision under the official repository,
    # exactly as it would for a package rebuilt locally with the same version.
    add_candidate(db, host, installed=INSTALLED, offered="17.5.5-ce.0")
    db.flush()
    items = [
        i for i in discovery.describe_applications(db, host) if i["role"] == "server"
    ]
    vendor = items[0]["assessment"]["vendor"]
    assert vendor["identity"]["installed"]["status"] == "unknown"
    assert vendor["claimed"] is False
    assert vendor["state"] == "insufficient_evidence"


@pytest.mark.parametrize(
    "version,identity",
    [
        ("17.5.4-ce.0", "0:17.5.4-ce.0.amd64"),
        ("0:17.5.4-ce.0", "0:17.5.4-ce.0.amd64"),
        ("1:17.5.4-ce.0", "1:17.5.4-ce.0.amd64"),
    ],
)
def test_the_exact_identity_keeps_a_nonzero_epoch_and_treats_none_as_zero(
    version, identity
):
    assert normalize.deb_identity(version, "amd64") == identity
    assert normalize.package_identity("deb", None, version, "amd64") == identity


def test_an_identity_without_a_version_or_architecture_is_none():
    assert normalize.deb_identity(None, "amd64") is None
    assert normalize.deb_identity("17.5.4-ce.0", None) is None
