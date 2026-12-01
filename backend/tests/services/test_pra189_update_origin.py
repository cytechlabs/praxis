"""PRA-189 - candidate origin evidence and operator repository trust."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.db.access_models import AuditEvent
from app.db.models import UpdateOriginTrust
from app.services import update_origin_service as origins

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "third_party"


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _trust(manager, origin, *, channels=None, enabled=True, tid=1):
    return UpdateOriginTrust(
        id=tid,
        label="t",
        package_manager=manager,
        origin=origin,
        channels=channels,
        enabled=enabled,
    )


def test_apt_origin_drops_credentials_query_and_default_port():
    got = origins.normalize_apt_origin(
        "HTTPS://user:pw@Packages.Example.com:443/repo/ubuntu/?token=x#frag"
    )
    assert got == "https://packages.example.com/repo/ubuntu"
    assert "pw" not in got and "token" not in got
    assert (
        origins.normalize_apt_origin("http://mirror.local:8080/deb/")
        == "http://mirror.local:8080/deb"
    )


@pytest.mark.parametrize(
    "value", ["", None, "gopher://x/y", "https:///nohost", "https://a b/c", "not a url"]
)
def test_apt_origin_rejects_unusable_values(value):
    assert origins.normalize_apt_origin(value) is None


def test_rpm_repo_id_rejects_markers_and_junk():
    assert origins.normalize_rpm_repo_id("gitlab_gitlab-ce") == "gitlab_gitlab-ce"
    assert origins.normalize_rpm_repo_id("@commandline") is None
    assert origins.normalize_rpm_repo_id("bad id;rm") is None


def test_real_policy_output_is_parsed_per_architecture_with_flat_repositories():
    policy = origins.parse_apt_policy(_fixture("apt_policy_multiarch.txt"))
    # APT prints the native architecture bare and others qualified.
    assert set(policy) == {"vendorapp", "vendorlib", "vendorlib:i386"}
    app = policy["vendorapp"]
    assert app.installed == "1.0.0-1" and app.candidate == "1.0.4-1"
    row = app.versions["1.0.4-1"]
    assert row.priority == 500
    assert [(s.repo, s.channel, s.priority) for s in row.sources] == [
        ("http://127.0.0.1:8001", "./", 500)
    ]
    # The installed record's local dpkg status line names no repository.
    assert [s.repo for s in app.versions["1.0.0-1"].sources] == [
        "http://127.0.0.1:8001"
    ]
    native = origins.apt_policy_entry(policy, "vendorlib", "amd64")
    foreign = origins.apt_policy_entry(policy, "vendorlib", "i386")
    assert native is policy["vendorlib"] and foreign is policy["vendorlib:i386"]
    assert (
        origins.apt_origin_for(policy, "vendorlib", "i386", "1.0.4-1").priority == 500
    )
    assert origins.apt_origin_for(policy, "vendorlib", "i386", "9.9") is None


def test_policy_reports_pin_priority_and_tied_repositories():
    pinned = origins.parse_apt_policy(_fixture("apt_policy_pinned.txt"))["vendorapp"]
    row = pinned.versions["1.0.4-1"]
    assert row.priority == 1001 and {s.priority for s in row.sources} == {500}
    two = origins.parse_apt_policy(_fixture("apt_policy_two_repos.txt"))["vendorapp"]
    tied = origins.top_sources(two.versions["1.0.4-1"])
    assert {s.repo for s in tied} == {"http://127.0.0.1:8001", "http://localhost:8002"}


def test_policy_reports_unequal_priorities_between_sources():
    entry = origins.parse_apt_policy(_fixture("apt_policy_unequal_priorities.txt"))
    row = entry["vendorapp"].versions["1.0.4-1"]
    assert row.priority == 600
    assert [(s.repo, s.priority) for s in row.sources] == [
        ("http://localhost:8002", 600),
        ("http://127.0.0.1:8001", 500),
    ]
    # Only one source is on top, which is not what makes the version unambiguous.
    assert len(origins.top_sources(row)) == 1


def test_policy_parse_hides_credentials_and_reads_normal_suites():
    text = (
        "gitlab-ce:\n  Installed: 16.0.0-ce.0\n  Candidate: 16.1.0-ce.0\n"
        "  Version table:\n     16.1.0-ce.0 500\n"
        "        500 https://user:s3cret@packages.gitlab.com/gitlab/gitlab-ce/ubuntu/ jammy/main amd64 Packages\n"
        " *** 16.0.0-ce.0 100\n        100 /var/lib/dpkg/status\n"
        "ghost:\n  Installed: (none)\n  Candidate: (none)\n"
    )
    policy = origins.parse_apt_policy(text)
    src = origins.apt_origin_for(policy, "gitlab-ce", None, "16.1.0-ce.0").sources[0]
    assert src.repo == "https://packages.gitlab.com/gitlab/gitlab-ce/ubuntu"
    assert src.channel == "jammy/main"
    assert "s3cret" not in repr(policy)
    assert origins.apt_origin_for(policy, "gitlab-ce", None, "16.0.0-ce.0") is None
    assert policy["ghost"].installed is None and policy["ghost"].candidate is None


def test_policy_commands_name_the_architecture_quote_and_bound():
    cmds = origins.apt_policy_commands(
        [
            ("curl", "amd64"),
            ("bad;name", "amd64"),
            ("$(id)", "amd64"),
            ("curl", "amd64"),
            ("libc6", "i386"),
            ("x", "a b"),
        ]
    )
    assert len(cmds) == 1
    assert "curl:amd64 libc6:i386" in cmds[0]
    assert "bad" not in cmds[0] and "$(" not in cmds[0] and "a b" not in cmds[0]
    many = [(f"pkg{i}", "amd64") for i in range(2000)]
    assert len(origins.apt_policy_commands(many)) == origins.MAX_POLICY_CALLS


def test_trust_matches_on_path_boundaries_only():
    entries = [_trust("apt", "https://packages.gitlab.com/gitlab/gitlab-ce")]
    ok = origins.evaluate_trust(
        entries,
        "apt",
        "https://packages.gitlab.com/gitlab/gitlab-ce/ubuntu",
        "jammy/main",
    )
    assert ok[0] == origins.TRUST_TRUSTED
    sibling = origins.evaluate_trust(
        entries, "apt", "https://packages.gitlab.com/gitlab/gitlab-ce-evil/ubuntu", None
    )
    assert sibling[0] == origins.TRUST_UNTRUSTED
    other_manager = origins.evaluate_trust(entries, "rpm", "gitlab_gitlab-ce", None)
    assert other_manager[0] == origins.TRUST_UNTRUSTED


def test_trust_channels_disabled_and_unknown():
    entry = _trust("apt", "https://apt.grafana.com", channels=["stable"])
    assert (
        origins.evaluate_trust(
            [entry], "apt", "https://apt.grafana.com", "stable/main"
        )[0]
        == "trusted"
    )
    state, _, reason = origins.evaluate_trust(
        [entry], "apt", "https://apt.grafana.com", "beta/main"
    )
    assert state == "untrusted" and "channel" in reason
    off = _trust("rpm", "grafana", enabled=False)
    state, matched, reason = origins.evaluate_trust([off], "rpm", "grafana", None)
    assert state == "untrusted" and matched is off and "disabled" in reason
    assert origins.evaluate_trust([entry], "apt", None, None)[0] == "unknown"
    assert origins.evaluate_trust([entry], None, "x", None)[0] == "unknown"


def test_the_installed_origin_review_is_an_audited_administrator_setting(db):
    row = origins.create_trust(
        db,
        label="a",
        package_manager="rpm",
        origin="vendor",
        actor={"username": "root"},
    )
    assert row.allow_installed_origin_change is False
    origins.update_trust(
        db,
        row.id,
        changes={"allow_installed_origin_change": True},
        actor={"username": "root"},
    )
    event = (
        db.query(AuditEvent)
        .filter(AuditEvent.action == "update_origin_trust.updated")
        .filter(AuditEvent.target_id == str(row.id))
        .one()
    )
    assert "allow_installed_origin_change" in event.context_json
    assert origins.trust_to_read(row)["allow_installed_origin_change"] is True


def test_create_update_delete_are_validated_and_audited(db):
    actor = {"user_id": None, "username": "root", "ip": "10.0.0.1"}
    row = origins.create_trust(
        db,
        label="GitLab CE",
        package_manager="apt",
        origin="https://user:pw@packages.gitlab.com/gitlab/gitlab-ce/",
        channels=["jammy", "jammy"],
        actor=actor,
    )
    assert row.origin == "https://packages.gitlab.com/gitlab/gitlab-ce"
    assert row.channels == ["jammy"]
    with pytest.raises(origins.OriginTrustError) as dup:
        origins.create_trust(
            db,
            label="again",
            package_manager="apt",
            origin="https://packages.gitlab.com/gitlab/gitlab-ce",
        )
    assert dup.value.code == "conflict"
    for bad in (
        dict(package_manager="apt", origin="file:///srv/repo"),
        dict(package_manager="rpm", origin="bad id"),
        dict(package_manager="rpm", origin="ok", channels=["stable"]),
        dict(package_manager="zypper", origin="x"),
    ):
        with pytest.raises(origins.OriginTrustError):
            origins.create_trust(db, label="x", actor=actor, **bad)

    updated = origins.update_trust(
        db, row.id, changes={"enabled": False, "label": "GitLab"}, actor=actor
    )
    assert updated.enabled is False and updated.label == "GitLab"
    origins.delete_trust(db, row.id, actor=actor)
    assert db.query(UpdateOriginTrust).count() == 0

    actions = [
        e.action
        for e in db.query(AuditEvent)
        .filter(AuditEvent.action.like("update_origin_trust.%"))
        .order_by(AuditEvent.id)
    ]
    assert actions == [
        "update_origin_trust.created",
        "update_origin_trust.updated",
        "update_origin_trust.deleted",
    ]
    events = db.query(AuditEvent).filter(
        AuditEvent.action.like("update_origin_trust.%")
    )
    assert all("pw" not in (e.context_json or "") for e in events)


def test_update_with_no_change_is_not_audited(db):
    row = origins.create_trust(
        db, label="a", package_manager="rpm", origin="grafana", actor={}
    )
    before = db.query(AuditEvent).count()
    origins.update_trust(db, row.id, changes={"enabled": True}, actor={})
    assert db.query(AuditEvent).count() == before
    with pytest.raises(origins.OriginTrustError) as missing:
        origins.update_trust(db, 987654, changes={}, actor={})
    assert missing.value.code == "not_found"


# -- bounded evidence is never silently shortened ---------------------------------


def _row(*sources, complete=True):
    return origins.PolicyVersion(
        "1.1", 500, [origins.PolicySource(p, r, c) for p, r, c in sources], complete
    )


def test_duplicate_instances_collapse_and_the_cap_is_on_distinct_identities():
    cap = origins.MAX_ORIGIN_SOURCES
    # Each instance listed twice (for example once per architecture).
    doubled = [(500, f"https://m{i}.example.com/x", "s/main") for i in range(cap)] * 2
    kept, distinct, complete = origins.distinct_sources(_row(*doubled))
    assert (len(kept), distinct, complete) == (cap, cap, True)

    over = doubled + [(400, "https://last.example.com/x", "s/main")]
    kept, distinct, complete = origins.distinct_sources(_row(*over))
    assert (len(kept), distinct, complete) == (cap, cap + 1, False)
    # The one that was dropped is the last, which is why completeness is stored.
    assert "https://last.example.com/x" not in {s.repo for s in kept}


def test_the_same_repository_in_two_channels_is_two_instances():
    kept, distinct, complete = origins.distinct_sources(
        _row(
            (500, "https://a.example.com/x", "s/main"),
            (500, "https://a.example.com/x", "s/universe"),
        )
    )
    assert distinct == 2 and complete is True


def test_a_source_line_that_cannot_be_read_marks_the_version_incomplete():
    text = (
        "pkg:\n  Installed: 1.0\n  Candidate: 1.1\n  Version table:\n"
        "     1.1 500\n"
        "        500 https://ok.example.com/x s/main amd64 Packages\n"
        "        500 gopher://odd.example.com/x s/main amd64 Packages\n"
        " *** 1.0 100\n        100 /var/lib/dpkg/status\n"
    )
    versions = origins.parse_apt_policy(text)["pkg"].versions
    assert versions["1.1"].complete is False and len(versions["1.1"].sources) == 1
    # The installed record's local status file is expected, not unreadable.
    assert versions["1.0"].complete is True


def test_an_overlong_channel_or_an_unknown_line_marks_the_version_incomplete():
    long_channel = "c" * (origins.MAX_CHANNEL_LENGTH + 5)
    text = (
        "pkg:\n  Installed: 1.0\n  Candidate: 1.1\n  Version table:\n     1.1 500\n"
        f"        500 https://ok.example.com/x {long_channel}/main amd64 Packages\n"
    )
    assert origins.parse_apt_policy(text)["pkg"].versions["1.1"].complete is False
    odd = text.replace(long_channel, "s") + "        ??? unexpected line\n"
    assert origins.parse_apt_policy(odd)["pkg"].versions["1.1"].complete is False


def test_the_policy_plan_reports_what_it_will_not_query(monkeypatch):
    monkeypatch.setattr(origins, "POLICY_BATCH_SIZE", 2)
    monkeypatch.setattr(origins, "MAX_POLICY_CALLS", 2)
    batches, unqueried = origins.apt_policy_plan(
        [(f"p{i}", "amd64") for i in range(5)]
        + [("bad;name", "amd64"), ("p0", "amd64")]
    )
    assert [ids for _cmd, ids in batches] == [
        ["p0:amd64", "p1:amd64"],
        ["p2:amd64", "p3:amd64"],
    ]
    assert unqueried == ["bad;name:amd64", "p4:amd64"]
