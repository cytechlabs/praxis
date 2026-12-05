"""PRA-189 - application mapping schema, shipped pilots and evaluation."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from app.cli import mappings as cli
from app.services import application_mapping_service as svc


def _doc(mapping_id="gitlab"):
    return copy.deepcopy(svc.get_mapping(mapping_id))


def test_both_pilots_ship_and_validate():
    ids = {d["id"] for d in svc.list_mappings()}
    assert {"gitlab", "grafana"} <= ids
    for doc in svc.list_mappings():
        assert svc.validate_mapping(doc) == []
        # Every capability is declared on its own.
        assert set(doc["capabilities"]) == set(svc.CAPABILITIES)


def test_summary_is_generic_and_hides_the_matching_pattern():
    summary = svc.mapping_summary(svc.get_mapping("grafana"))
    assert "upstream_pattern" not in json.dumps(summary)
    assert {c: v["status"] for c, v in summary["capabilities"].items()} == {
        "detection": "supported",
        "guided_upgrade": "partial",
        "package_update": "partial",
        "verification": "partial",
    }


@pytest.mark.parametrize(
    "mutate,fragment",
    [
        (lambda d: d.update(schema_version=2), "schema_version"),
        (lambda d: d.update(unexpected=1), "unknown key"),
        (lambda d: d.update(id="Bad Id"), "id:"),
        (
            lambda d: d["editions"][0]["packages"].append(
                dict(manager="apt", name="gitlab-ce")
            ),
            "mapped twice",
        ),
        (lambda d: d["editions"][0]["packages"][0].update(manager="zypper"), "manager"),
        (
            lambda d: d["trusted_origins"][0].update(
                origin="HTTPS://packages.gitlab.com/x/"
            ),
            "normal form",
        ),
        (lambda d: d["trusted_origins"][0].update(origin="file:///srv"), "origin"),
        (
            lambda d: d["version"].update(upstream_pattern="(unclosed"),
            "upstream_pattern",
        ),
        (
            lambda d: d["version"].update(upstream_pattern="^\\d+"),
            "group named upstream",
        ),
        (
            lambda d: d["version"]["supported_range"].update(min="20.0.0"),
            "below max_exclusive",
        ),
        (lambda d: d["fix_sources"][1].update(ingested=True), "ingested"),
        (lambda d: d["fix_sources"][1].update(url="http://x"), "https"),
        (lambda d: d["fix_sources"][1].pop("license"), "license"),
        (lambda d: d["upgrade_constraints"].update(downgrade="allowed"), "downgrade"),
        (lambda d: d["upgrade_constraints"]["required_stops"].reverse(), "ascending"),
        (
            lambda d: d["running_version_evidence"][1].update(collected=True),
            "only the package inventory",
        ),
        (lambda d: d["capabilities"].pop("verification"), "must be declared"),
        (lambda d: d["capabilities"]["package_update"].pop("reason"), "reason"),
        (
            lambda d: d["capabilities"]["detection"].update(status="unsupported"),
            "without detection",
        ),
        (lambda d: d["capabilities"].update(extra={}), "unknown capability"),
        (
            lambda d: d["installation_types"].update(unsupported=["package"]),
            "both supported and unsupported",
        ),
    ],
)
def test_invalid_mappings_are_rejected_with_the_reason(mutate, fragment):
    doc = _doc()
    mutate(doc)
    errors = svc.validate_mapping(doc)
    assert any(fragment in e for e in errors), errors


def test_verification_cannot_be_supported_without_collected_evidence():
    doc = _doc()
    doc["capabilities"]["verification"] = {"status": "supported"}
    for item in doc["running_version_evidence"]:
        item["collected"] = False
    assert any("collected evidence" in e for e in svc.validate_mapping(doc))


def test_package_matching_is_per_manager_and_exact():
    assert svc.find_mapping_for_package("apt", "gitlab-ce")[0]["id"] == "gitlab"
    assert (
        svc.find_mapping_for_package("rpm", "grafana-enterprise")[1]["id"]
        == "enterprise"
    )
    assert svc.find_mapping_for_package("apt", "gitlab") is None
    assert svc.find_mapping_for_package(None, "gitlab-ce") is None


@pytest.mark.parametrize(
    "installed,candidate,code,stop",
    [
        # Patch and packaging revision updates inside one series.
        ("17.5.1-ce.0", "17.5.4-ce.0", "", None),
        ("17.5.4-ce.0", "17.5.4-ce.1", "", None),
        # Leaving a series is guided, with the stop to reach named first.
        ("17.5.5-ce.0", "17.8.7-ce.0", "cross_series_guided", None),
        ("17.4.0-ce.0", "17.8.0-ce.0", "skips_required_stop", "17.5.5"),
        ("17.9.0-ce.0", "18.3.0-ce.0", "skips_required_stop", "17.11.7"),
        ("17.0.5-ce.0", "17.2.0-ce.0", "skips_required_stop", "17.1.8"),
        ("17.2.0-ce.0", "17.3.7-ce.0", "cross_series_guided", None),
        # Installed in a stop series below its required patch level.
        ("17.5.2-ce.0", "17.8.7-ce.0", "stop_patch_required", "17.5.5"),
        ("17.11.2-ce.0", "18.0.1-ce.0", "stop_patch_required", "17.11.7"),
        ("17.11.7-ce.0", "18.0.1-ce.0", "cross_series_guided", None),
        # Native ordering is separate from the upstream gates.
        ("17.8.0-ce.0", "17.5.0-ce.0", "downgrade", None),
        ("17.8.0-ce.1", "17.8.0-ce.0", "downgrade", None),
        ("17.8.0-ce.0", "17.8.0-ce.0", "same_version", None),
        ("1:17.8.0-ce.0", "17.9.0-ce.0", "downgrade", None),
        ("17.8.0-ce.0", "1:17.8.0-ce.0", "epoch_change", None),
        ("16.0.0-ce.0", "17.3.0-ce.0", "outside_supported_range", None),
        ("weird", "17.3.0-ce.0", "version_unreadable", None),
    ],
)
def test_gitlab_qualification(installed, candidate, code, stop):
    verdict = svc.qualify_update(_doc("gitlab"), "apt", installed, candidate)
    assert verdict["code"] == code
    assert verdict["qualified"] is (code == "")
    assert verdict["required_stop"] == stop


def test_gitlab_stops_match_the_vendor_upgrade_path_page():
    stops = {
        s["series"]: s.get("patch")
        for s in svc.get_mapping("gitlab")["upgrade_constraints"]["required_stops"]
    }
    # Patch levels the vendor lists for 17; none are published for 18 and later.
    assert stops["17.1"] == 8 and stops["17.3"] == 7 and stops["17.5"] == 5
    assert stops["17.8"] == 7 and stops["17.11"] == 7
    assert [s for s in stops if s.startswith(("18.", "19."))] == [
        "18.2",
        "18.5",
        "18.8",
        "18.11",
        "19.2",
        "19.5",
        "19.8",
        "19.11",
    ]
    assert all(stops[s] is None for s in stops if s.startswith(("18.", "19.")))


def test_rpm_qualification_needs_known_epochs_and_orders_natively():
    doc = svc.get_mapping("grafana")
    q = svc.qualify_update
    assert q(doc, "rpm", "10.4.2-1", "10.4.9-1")["code"] == "epoch_unknown"
    assert (
        q(doc, "rpm", "10.4.2-1", "10.4.9-1", installed_epoch=0)["code"]
        == "epoch_unknown"
    )
    ok = q(doc, "rpm", "10.4.2-1", "10.4.9-1", installed_epoch=0, candidate_epoch=0)
    assert ok["qualified"] is True
    # A higher epoch outranks a lower upstream version natively, but is never
    # applied as a package update.
    bump = q(doc, "rpm", "10.4.9-1", "10.4.2-1", installed_epoch=0, candidate_epoch=1)
    assert bump["code"] in ("downgrade", "epoch_change") and not bump["qualified"]
    # A release (packaging revision) bump of the same upstream is an update.
    rel = q(doc, "rpm", "10.4.2-1", "10.4.2-2", installed_epoch=0, candidate_epoch=0)
    assert rel["qualified"] is True
    assert (
        q(doc, "rpm", "10.4.2-2", "10.4.2-1", installed_epoch=0, candidate_epoch=0)[
            "code"
        ]
        == "downgrade"
    )
    assert q(doc, "zypper", "1", "2")["code"] == "version_unreadable"


def test_grafana_patch_updates_qualify_and_leaving_the_series_is_guided():
    doc = svc.get_mapping("grafana")
    assert svc.qualify_update(doc, "apt", "10.4.2", "10.4.9-01")["qualified"] is True
    for candidate in ("10.5.0", "11.0.0"):
        assert (
            svc.qualify_update(doc, "apt", "10.4.2", candidate)["code"]
            == "cross_series_guided"
        )
    # A mapping that allows leaving a series still holds back a major upgrade.
    relaxed = copy.deepcopy(doc)
    relaxed["upgrade_constraints"]["cross_series"] = "allow"
    assert svc.qualify_update(relaxed, "apt", "10.4.2", "10.5.0")["qualified"] is True
    assert (
        svc.qualify_update(relaxed, "apt", "10.4.2-1", "11.0.0-1")["code"]
        == "major_upgrade"
    )
    assert (
        svc.qualify_update(doc, "apt", "10.4.2", "20.0.0")["code"]
        == "outside_supported_range"
    )


def test_detection_reads_edition_and_installed_upstream():
    found = svc.detect_installations(
        svc.get_mapping("gitlab"),
        "apt",
        [("gitlab-ee", "17.5.1-ee.0"), ("curl", "7.81.0")],
    )
    assert len(found) == 1
    assert found[0]["edition_id"] == "ee" and found[0]["installed_upstream"] == "17.5.1"
    assert (
        found[0]["in_supported_range"] is True
        and found[0]["installation_type"] == "package"
    )
    assert (
        svc.detect_installations(
            svc.get_mapping("gitlab"), "rpm", [("gitlab-ee-x", "1")]
        )
        == []
    )


def test_cli_runs_offline_without_any_database_settings(tmp_path):
    """The contributor commands are entry points an operator or CI runs with no
    database credentials, so they must import and run with none configured."""
    import os
    import subprocess
    import sys

    backend = Path(__file__).resolve().parents[2]
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    for args, expect in (
        (["list"], 0),
        (
            [
                "validate",
                "app/application_mappings/gitlab.json",
                "app/application_mappings/grafana.json",
            ],
            0,
        ),
        (
            [
                "qualify",
                "gitlab",
                "--installed",
                "17.5.1-ce.0",
                "--candidate",
                "17.5.4-ce.0",
            ],
            0,
        ),
        (
            [
                "qualify",
                "gitlab",
                "--installed",
                "17.5.5-ce.0",
                "--candidate",
                "17.8.7-ce.0",
            ],
            2,
        ),
    ):
        done = subprocess.run(
            [sys.executable, "-m", "app.cli.mappings", *args],
            cwd=backend,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert done.returncode == expect, (args, done.stderr[-800:])
        assert "DATABASE" not in done.stderr and "POSTGRES" not in done.stderr


def test_cli_validate_list_and_qualify(tmp_path, capsys):
    good = tmp_path / "ok.json"
    good.write_text(json.dumps(svc.get_mapping("grafana")))
    bad = tmp_path / "bad.json"
    broken = _doc()
    broken["fix_sources"][1]["ingested"] = True
    bad.write_text(json.dumps(broken))
    assert cli.main(["validate", str(good)]) == 0
    assert cli.main(["validate", str(good), str(bad)]) == 2
    out = capsys.readouterr().out
    assert f"{bad}: INVALID" in out and "ingested" in out
    assert cli.main(["validate", str(tmp_path / "missing.json")]) == 3
    notjson = tmp_path / "x.json"
    notjson.write_text("{")
    assert cli.main(["validate", str(notjson)]) == 2
    assert cli.main(["list"]) == 0 and "gitlab:" in capsys.readouterr().out
    assert (
        cli.main(
            ["qualify", "gitlab", "--installed", "17.5.1", "--candidate", "17.5.9"]
        )
        == 0
    )
    assert (
        cli.main(
            ["qualify", "gitlab", "--installed", "17.4.0", "--candidate", "17.8.0"]
        )
        == 2
    )
    assert cli.main(["qualify", "nope", "--installed", "1", "--candidate", "2"]) == 3
    assert cli.main(["bogus"]) == 3
