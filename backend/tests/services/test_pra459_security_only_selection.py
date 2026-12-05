"""PRA-459 - security-only plan preview and publisher-fed findings.

A security-only preview must select a publisher-fed finding only when the vendor
has published a fix, the package is not held, and the host's own repository
candidate, from a verified and recent listing, meets that fix. Everything else
stays visible as unresolved with its reason. Operator-imported findings keep
their existing rule.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import List, Optional

import pytest

from app.db.models import (
    Credential,
    Group,
    Package,
    PackageUpdate,
    PatchAdvisory,
    PatchAdvisoryFixedPackage,
    PatchAdvisoryHostApplicability,
    PatchUpdatePlanSelectedPackage,
    System,
)
from app.services import patch_policy_service, patch_update_plan_service
from app.services.patch_update_plan_service import (
    SELECTION_REASON_NO_AVAILABLE_UPDATE,
    SELECTION_REASON_POLICY_SECURITY_ADVISORY,
    SELECTION_STATE_SELECTED,
    SELECTION_STATE_UNRESOLVABLE,
)


@pytest.fixture
def lab(db, seed_distro, admin_user):
    group = Group(name="pra459-selection", description="t")
    cred = Credential(
        name="pra459-sel-cred", auth_method="password", username="root", vault_path="x"
    )
    db.add_all([group, cred])
    db.flush()
    counter = {"n": 0}

    class Lab:
        @staticmethod
        def host(*, listing_state="fresh", observed_hours_ago=1):
            counter["n"] += 1
            now = datetime.utcnow()
            s = System(
                hostname=f"sel459-{counter['n']}.example",
                ip_address=f"10.59.0.{counter['n']}",
                distro_id=seed_distro.id,
                os_version="12",
                status="Active",
                group_id=group.id,
                credentials_id=cred.id,
                update_listing_state=listing_state,
                update_listing_observed_at=now - timedelta(hours=observed_hours_ago),
                update_listing_checked_at=now,
            )
            db.add(s)
            db.flush()
            return s

        @staticmethod
        def package(
            system,
            name,
            version,
            *,
            arch="amd64",
            held=False,
            ptype="deb",
            epoch=None,
        ):
            p = Package(
                system_id=system.id,
                name=name,
                installed_version=version,
                package_type=ptype,
                architecture=arch,
                epoch=epoch,
                is_held=held,
                last_audited=datetime.utcnow(),
            )
            db.add(p)
            db.flush()
            return p

        @staticmethod
        def candidate(
            system,
            package,
            version,
            *,
            epoch=None,
            listing_state="fresh",
            source="listing",
        ):
            u = PackageUpdate(
                package_id=package.id,
                system_id=system.id,
                available_version=version,
                available_epoch=epoch,
                available_arch=package.architecture,
                observed_at=datetime.utcnow(),
                listing_state=listing_state,
                source=source,
                update_type="security",
                discovered_on=datetime.utcnow(),
            )
            db.add(u)
            db.flush()
            return u

        @staticmethod
        def finding(
            system,
            package,
            advisory_id,
            *,
            required,
            origin="feed",
            distro="debian",
        ):
            adv = PatchAdvisory(
                source_kind=(
                    "debian_security" if distro == "debian" else "redhat_updateinfo"
                ),
                source_advisory_id=advisory_id,
                advisory_class="security",
                severity="high",
                title=advisory_id,
                distro_family="debian" if distro == "debian" else "rhel",
                digest=advisory_id.lower(),
                origin=origin,
            )
            db.add(adv)
            db.flush()
            target = PatchAdvisoryFixedPackage(
                advisory_id=adv.id,
                distro_id=distro,
                distro_release="12" if distro == "debian" else "9.4",
                package_name=package.name,
                package_kind="binary",
                fixed_version=required,
                vendor_state="fixed" if required else "affected",
            )
            db.add(target)
            db.flush()
            row = PatchAdvisoryHostApplicability(
                system_id=system.id,
                advisory_id=adv.id,
                fixed_package_id=target.id,
                package_name=package.name,
                package_arch=package.architecture or "",
                installed_version=package.installed_version,
                required_version=required,
                state="applicable",
                evaluated_at=datetime.utcnow(),
                evidence={"vendor": {"distro_id": distro}, "installed": {}},
            )
            db.add(row)
            db.flush()
            adv.linked_target_id = target.id  # test convenience, not persisted
            return adv

    return Lab()


_PREVIEWS = {"n": 0}
_POLICIES = {}


def _preview(db, admin_user, host) -> List[PatchUpdatePlanSelectedPackage]:
    """A fresh plan preview; the host keeps one policy across repeated previews."""
    _PREVIEWS["n"] += 1
    tag = f"{host.id}-{_PREVIEWS['n']}"
    pol = _POLICIES.get(host.id)
    if pol is None or db.get(type(pol), pol.id) is None:
        pol = patch_policy_service.create_policy(
            db,
            actor_user_id=admin_user.id,
            slug=f"sel459-{host.id}",
            name=f"sel459-{host.id}",
            scope_kind="security_only",
            scope_packages=None,
            rollout_cadence="immediate",
        )
        patch_policy_service.bind_host(
            db, policy_id=pol.id, system_id=host.id, actor_user_id=admin_user.id
        )
        _POLICIES[host.id] = pol
    plan = patch_update_plan_service.create_plan(
        db,
        actor_user_id=admin_user.id,
        policy_id=pol.id,
        name=f"plan-{tag}",
        target_system_ids=[host.id],
    )
    plan_host = patch_update_plan_service.list_plan_hosts(db, plan.id)[0]
    return (
        db.query(PatchUpdatePlanSelectedPackage)
        .filter(PatchUpdatePlanSelectedPackage.plan_host_id == plan_host.id)
        .order_by(
            PatchUpdatePlanSelectedPackage.package_name.asc(),
            PatchUpdatePlanSelectedPackage.id.asc(),
        )
        .all()
    )


def _only(rows):
    assert len(rows) == 1, [(r.package_name, r.state) for r in rows]
    return rows[0]


def test_a_verified_fixed_candidate_is_admitted(db, admin_user, lab):
    host = lab.host()
    pkg = lab.package(host, "libssl3", "3.0.11-1~deb12u2")
    lab.candidate(host, pkg, "3.0.13-1~deb12u1")
    lab.finding(host, pkg, "CVE-2024-0727", required="3.0.13-1~deb12u1")
    row = _only(_preview(db, admin_user, host))
    assert row.state == SELECTION_STATE_SELECTED
    assert row.selection_reason == SELECTION_REASON_POLICY_SECURITY_ADVISORY
    assert row.available_version_snapshot == "3.0.13-1~deb12u1"
    assert row.details["eligibility"] == "eligible"


def test_a_candidate_newer_than_the_fix_is_admitted(db, admin_user, lab):
    host = lab.host()
    pkg = lab.package(host, "libssl3", "3.0.11-1~deb12u2")
    lab.candidate(host, pkg, "3.0.15-1~deb12u1")
    lab.finding(host, pkg, "CVE-2024-0727", required="3.0.13-1~deb12u1")
    assert _only(_preview(db, admin_user, host)).state == SELECTION_STATE_SELECTED


@pytest.mark.parametrize(
    "case",
    [
        "vendor_pending",
        "candidate_behind",
        "no_candidate",
        "stale",
        "failed_listing",
        "unverified_listing",
        "unverified_candidate",
        "held",
    ],
)
def test_nonqualifying_feed_candidates_are_excluded_with_a_reason(
    db, admin_user, lab, case
):
    kwargs = {}
    if case == "stale":
        kwargs["observed_hours_ago"] = 100
    if case == "failed_listing":
        kwargs["listing_state"] = "failed"
    if case == "unverified_listing":
        kwargs["listing_state"] = "unverified"
    host = lab.host(**kwargs)
    pkg = lab.package(host, "libssl3", "3.0.11-1~deb12u2", held=(case == "held"))
    required = None if case == "vendor_pending" else "3.0.13-1~deb12u1"
    if case == "candidate_behind":
        lab.candidate(host, pkg, "3.0.12-1~deb12u1")
    elif case == "unverified_candidate":
        lab.candidate(
            host,
            pkg,
            "3.0.13-1~deb12u1",
            listing_state="unverified",
            source="security_scan",
        )
    elif case != "no_candidate":
        lab.candidate(host, pkg, "3.0.13-1~deb12u1")
    lab.finding(host, pkg, "CVE-2024-0727", required=required)

    row = _only(_preview(db, admin_user, host))
    # Not dropped: the finding stays visible, just never selected for patching.
    assert row.state == SELECTION_STATE_UNRESOLVABLE
    assert row.selection_reason == SELECTION_REASON_NO_AVAILABLE_UPDATE
    message = row.details["message"]
    expected = {
        "vendor_pending": "vendor has not published a fix",
        "candidate_behind": "no repository candidate meets the vendor fix",
        "no_candidate": "no repository candidate meets the vendor fix",
        "stale": "older than 72h",
        "failed_listing": "listing was failed",
        "unverified_listing": "listing was unverified",
        "unverified_candidate": "listing that was unverified",
        "held": "the package is held",
    }[case]
    assert expected in message
    if case == "held":
        # The repository is fine; the operator's hold is what excludes it.
        assert row.details["eligibility"] == "eligible"
    else:
        assert row.details["eligibility"] != "eligible"


def test_rpm_candidate_epoch_is_never_inferred_from_the_installed_package(
    db, admin_user, lab
):
    host = lab.host()
    pkg = lab.package(host, "mutt", "2.2.6-1.el9", arch="x86_64", ptype="rpm", epoch=5)
    candidate = lab.candidate(host, pkg, "2.2.6-2.el9", epoch=None)
    lab.finding(host, pkg, "RHSA-2024:2290", required="5:2.2.6-2.el9", distro="rhel")
    assert _only(_preview(db, admin_user, host)).state == SELECTION_STATE_UNRESOLVABLE
    candidate.available_epoch = 0  # the candidate's own epoch is lower than the fix's
    db.flush()
    lower = _only(_preview(db, admin_user, host))
    assert lower.state == SELECTION_STATE_UNRESOLVABLE
    assert lower.selection_reason == SELECTION_REASON_NO_AVAILABLE_UPDATE
    assert "no repository candidate meets the vendor fix" in lower.details["message"]
    host2 = lab.host()
    pkg2 = lab.package(
        host2, "mutt", "2.2.6-1.el9", arch="x86_64", ptype="rpm", epoch=5
    )
    lab.candidate(host2, pkg2, "2.2.6-2.el9", epoch=5)
    lab.finding(host2, pkg2, "RHSA-2024:2291", required="5:2.2.6-2.el9", distro="rhel")
    assert _only(_preview(db, admin_user, host2)).state == SELECTION_STATE_SELECTED


def test_a_multilib_package_is_selected_only_when_every_architecture_qualifies(
    db, admin_user, lab
):
    host = lab.host()
    amd = lab.package(host, "libc6", "2.36-9", arch="amd64")
    i386 = lab.package(host, "libc6", "2.36-9", arch="i386")
    lab.candidate(host, amd, "2.36-10")
    lab.candidate(host, i386, "2.36-9")  # no newer build offered for i386
    adv = lab.finding(host, amd, "CVE-2024-2961", required="2.36-10")
    db.add(
        PatchAdvisoryHostApplicability(
            system_id=host.id,
            advisory_id=adv.id,
            package_name="libc6",
            package_arch="i386",
            fixed_package_id=adv.linked_target_id,
            installed_version="2.36-9",
            required_version="2.36-10",
            state="applicable",
            evaluated_at=datetime.utcnow(),
            evidence={"vendor": {"distro_id": "debian"}},
        )
    )
    db.flush()
    row = _only(_preview(db, admin_user, host))  # one row per package and advisory
    assert row.state == SELECTION_STATE_UNRESOLVABLE
    assert "i386" in row.details["message"] and "amd64" not in row.details["message"]
    assert row.details["architectures"] == ["amd64", "i386"]

    host2 = lab.host()
    a2 = lab.package(host2, "libc6", "2.36-9", arch="amd64")
    i2 = lab.package(host2, "libc6", "2.36-9", arch="i386")
    lab.candidate(host2, a2, "2.36-10")
    lab.candidate(host2, i2, "2.36-10")
    adv2 = lab.finding(host2, a2, "CVE-2024-2962", required="2.36-10")
    db.add(
        PatchAdvisoryHostApplicability(
            system_id=host2.id,
            advisory_id=adv2.id,
            package_name="libc6",
            package_arch="i386",
            fixed_package_id=adv2.linked_target_id,
            installed_version="2.36-9",
            required_version="2.36-10",
            state="applicable",
            evaluated_at=datetime.utcnow(),
            evidence={"vendor": {"distro_id": "debian"}},
        )
    )
    db.flush()
    assert _only(_preview(db, admin_user, host2)).state == SELECTION_STATE_SELECTED


def test_operator_imported_findings_keep_their_existing_rule(db, admin_user, lab):
    host = lab.host(listing_state="failed", observed_hours_ago=500)
    pkg = lab.package(host, "openssl", "1.0.0", held=True)
    lab.candidate(host, pkg, "1.0.1", listing_state=None, source=None)
    lab.finding(host, pkg, "USN-1234-1", required="1.0.1", origin="manual")
    row = _only(_preview(db, admin_user, host))
    # An imported advisory with a recorded candidate is selected as before.
    assert row.state == SELECTION_STATE_SELECTED
    assert "eligibility" not in row.details


def _sibling_row(db, host, adv, arch, state, reason=None):
    db.add(
        PatchAdvisoryHostApplicability(
            system_id=host.id,
            advisory_id=adv.id,
            package_name="libc6",
            package_arch=arch,
            installed_version="2.36-9",
            required_version="2.36-10",
            state=state,
            reason=reason,
            evaluated_at=datetime.utcnow(),
            evidence={"vendor": {"distro_id": "debian"}},
        )
    )
    db.flush()


def test_an_unknown_sibling_architecture_blocks_selecting_the_package_by_name(
    db, admin_user, lab
):
    host = lab.host()
    amd = lab.package(host, "libc6", "2.36-9", arch="amd64")
    i386 = lab.package(host, "libc6", "2.36-9", arch="i386")
    lab.candidate(host, amd, "2.36-10")  # amd64 alone would qualify
    lab.candidate(host, i386, "2.36-10")
    adv = lab.finding(host, amd, "CVE-2024-2970", required="2.36-10")
    _sibling_row(db, host, adv, "i386", "unknown", "no fix published for this build")
    row = _only(_preview(db, admin_user, host))
    assert row.state == SELECTION_STATE_UNRESOLVABLE
    message = row.details["message"]
    assert "i386" in message and "unknown" in message
    assert "no fix published for this build" in message


def test_an_unassessed_sibling_architecture_blocks_a_publisher_finding(
    db, admin_user, lab
):
    host = lab.host()
    amd = lab.package(host, "libc6", "2.36-9", arch="amd64")
    lab.package(host, "libc6", "2.36-9", arch="i386")  # no finding row at all
    lab.candidate(host, amd, "2.36-10")
    lab.finding(host, amd, "CVE-2024-2971", required="2.36-10")
    row = _only(_preview(db, admin_user, host))
    assert row.state == SELECTION_STATE_UNRESOLVABLE
    assert "i386" in row.details["message"]
    assert "not been assessed" in row.details["message"]


def test_a_sibling_that_needs_nothing_does_not_block(db, admin_user, lab):
    host = lab.host()
    amd = lab.package(host, "libc6", "2.36-9", arch="amd64")
    lab.package(host, "libc6", "2.36-10", arch="i386")
    lab.candidate(host, amd, "2.36-10")
    adv = lab.finding(host, amd, "CVE-2024-2972", required="2.36-10")
    _sibling_row(db, host, adv, "i386", "fixed")
    assert _only(_preview(db, admin_user, host)).state == SELECTION_STATE_SELECTED


def test_a_withdrawn_advisory_is_excluded_before_the_host_is_recomputed(
    db, admin_user, lab
):
    host = lab.host()
    pkg = lab.package(host, "libssl3", "3.0.11-1~deb12u2")
    lab.candidate(host, pkg, "3.0.13-1~deb12u1")
    adv = lab.finding(host, pkg, "CVE-2024-2973", required="3.0.13-1~deb12u1")
    adv.withdrawn_at = datetime.utcnow()  # the applicability row is still there
    adv.withdrawn_reason = "withdrawn by the publisher"
    db.flush()
    assert _preview(db, admin_user, host) == []


# -- a publisher correction that raises the fix, with reassessment paused ----------------


@pytest.fixture
def corrected_feed(db, lab, monkeypatch):
    import socket

    from app.db.models import HostFacts
    from app.services.advisory_feeds import sync as feed_sync
    from tests.helpers.advisory_publishers import Publishers

    monkeypatch.delenv("ADVISORY_FEEDS_OFFLINE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    monkeypatch.setattr(feed_sync, "safe_emit", lambda **kw: None)
    pub = Publishers()
    host = lab.host()
    host.last_audited = datetime.utcnow()
    db.add(
        HostFacts(
            system_id=host.id,
            schema_version=1,
            collected_at=datetime.utcnow(),
            source_transport="agent",
            distro_id_facts="debian",
            distro_release="12",
        )
    )
    pkg = Package(
        system_id=host.id,
        name="libssl3",
        installed_version="1",
        package_type="deb",
        architecture="amd64",
        source_name="openssl",
        source_version="1",
        last_audited=datetime.utcnow(),
    )
    db.add(pkg)
    db.flush()
    lab.candidate(host, pkg, "2")  # the repository offers revision 2
    for release in ("bookworm", "trixie"):
        pub.debian["openssl"]["CVE-2024-0727"]["releases"][release][
            "fixed_version"
        ] = "2"
    pub.publish_debian()

    def sync(*, paused=False):
        real = feed_sync.drain_recompute_queue
        if paused:
            monkeypatch.setattr(feed_sync, "drain_recompute_queue", lambda *a, **k: [])
        try:
            return feed_sync.run_sync(
                db, "debian_security", trigger="manual", fetcher=pub.fetcher()
            )
        finally:
            monkeypatch.setattr(feed_sync, "drain_recompute_queue", real)

    feed_sync.configure_source(
        db,
        "debian_security",
        enabled=True,
        scope={"releases": ["bookworm"], "options": {"resolved_since_year": 2023}},
    )
    assert sync().status == "success"
    return host, pub, sync


def _host_row(client, host, package="libssl3"):
    """The host endpoint's row for a package, as the UI receives it."""
    rows = client.get(f"/systems/{host.id}/patch-advisories").json()
    mine = [r for r in rows if r["package_name"] == package]
    assert len(mine) == 1, rows
    return mine[0]


def test_a_publisher_correction_is_rejected_before_and_after_reassessment(
    db, admin_user, corrected_feed, authed_client
):
    from app.services import patch_advisory_service as svc

    host, pub, sync = corrected_feed
    svc.drain_recompute_queue(db)
    first = [r for r in _preview(db, admin_user, host) if r.package_name == "libssl3"]
    assert [r.state for r in first] == [SELECTION_STATE_SELECTED]  # fix 2, candidate 2
    before = _host_row(authed_client, host)
    assert before["evidence"]["eligibility"] == "eligible"
    assert before["evidence"]["vendor"]["fixed_version"] == "2"
    old_revision = before["evidence"]["vendor"]["source_revision"]
    old_observed = before["evidence"]["vendor"]["observed_at"]
    assert old_revision and old_observed
    assert before["advisory_revision"] == old_revision

    # The publisher raises the fix from 2 to 3. The refresh commits it, but the
    # host's reassessment is paused, so the stored finding still says 2.
    for release in ("bookworm", "trixie"):
        pub.debian["openssl"]["CVE-2024-0727"]["releases"][release][
            "fixed_version"
        ] = "3"
    pub.publish_debian()
    assert sync(paused=True).status == "success"
    stale = (
        db.query(PatchAdvisoryHostApplicability)
        .filter_by(system_id=host.id, package_name="libssl3")
        .one()
    )
    assert stale.required_version == "2"  # materialized state is still the old one
    paused = [r for r in _preview(db, admin_user, host) if r.package_name == "libssl3"]
    assert [r.state for r in paused] == [SELECTION_STATE_UNRESOLVABLE]
    assert paused[0].details["eligibility"] == "pending_reassessment"
    assert "not been reassessed" in paused[0].details["message"]

    # The host endpoint says the same thing as the preview, and everything it
    # displays about a statement belongs to one statement.
    row = _host_row(authed_client, host)
    evidence = row["evidence"]
    assert evidence["eligibility"] == "pending_reassessment"
    assert (
        evidence["pending"]["reason"]
        == paused[0].details["message"].split("not selected: ", 1)[1]
    )
    vendor = evidence["vendor"]
    assert vendor["superseded"] is True and vendor["fixed_version"] == "2"
    assert vendor["source_revision"] == old_revision == row["advisory_revision"]
    assert vendor["observed_at"] == old_observed  # the old statement's own time
    current = evidence["pending"]["current"]
    assert current["source_revision"] and current["source_revision"] != old_revision
    assert current["observed_at"] and current["observed_at"] > old_observed

    # Reassessment completes: the finding now needs 3 and the repository has 2.
    svc.drain_recompute_queue(db)
    done = [r for r in _preview(db, admin_user, host) if r.package_name == "libssl3"]
    assert [r.state for r in done] == [SELECTION_STATE_UNRESOLVABLE]
    assert done[0].details["eligibility"] == "repository_behind"
    assert done[0].details["required_version"] == "3"
    after = _host_row(authed_client, host)
    assert after["required_version"] == "3"
    evidence = after["evidence"]
    assert evidence["eligibility"] == "repository_behind"
    assert "pending" not in evidence
    assert evidence["vendor"]["fixed_version"] == "3"
    assert "superseded" not in evidence["vendor"]
    # revision and time are now the corrected statement's, as a pair
    assert evidence["vendor"]["source_revision"] == current["source_revision"]
    assert evidence["vendor"]["observed_at"] == current["observed_at"]
    assert after["advisory_revision"] == current["source_revision"]


def test_a_finding_whose_target_now_has_a_different_fix_is_pending_reassessment(
    db, lab
):
    from app.services import patch_advisory_service as svc

    host = lab.host()
    pkg = lab.package(host, "libssl3", "1")
    lab.candidate(host, pkg, "2")
    adv = lab.finding(host, pkg, "CVE-2024-3001", required="2")
    row = (
        db.query(PatchAdvisoryHostApplicability)
        .filter_by(system_id=host.id, advisory_id=adv.id)
        .one()
    )
    verdict = patch_update_plan_service._feed_candidate_verdict

    def judged():
        evidence = svc.build_host_evidence(db, host.id, [row])[row.id]
        return evidence, verdict(evidence, pkg)

    # the target still exists with the fix the finding was built from
    evidence, result = judged()
    assert result["qualifies"] and "pending" not in evidence
    # the same target, edited in place to a different fix
    target = db.get(PatchAdvisoryFixedPackage, row.fixed_package_id)
    target.fixed_version = "3"
    db.flush()
    evidence, result = judged()
    assert not result["qualifies"]
    assert result["eligibility"] == evidence["eligibility"] == "pending_reassessment"
    assert result["reason"] == evidence["pending"]["reason"]
    assert "changed to 3" in result["reason"]
    # the target is gone, or was never recorded
    row.fixed_package_id = None
    db.flush()
    evidence, result = judged()
    assert not result["qualifies"] and evidence["eligibility"] == "pending_reassessment"
    # an operator import is not judged by the check
    adv.origin = "manual"
    db.flush()
    assert svc.superseded_reason(row, adv, {}) is None
