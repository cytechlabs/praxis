"""Contracts of test helpers that analyzer cleanups depend on (PR 78).

A scripted verification helper must fail when its script has the wrong length or
when the product runs more or fewer commands than a valid script answers, the
canned Grafana host must keep answering each check as before, and the stand-ins
that look unusual to an analyzer must keep the shape of what they replace.
"""

from __future__ import annotations

import inspect
import subprocess
from functools import partial

import pytest

from app.services import alert_service
from app.services import third_party_update_service as discovery
from app.services.mirror_publication import Publication
from app.services.transport.ssh import SSHTransport
from tests.helpers import grafana as grafana_lab
from tests.helpers import pra461_channels
from tests.helpers.reboots import fake_ssh
from tests.helpers.third_party import (  # noqa: F401; pylint: disable=unused-import
    add_candidate,
    cred,
    group,
    make_host,
)
from tests.services import test_pra462_gitlab_acquisition as acquisition
from tests.services import test_pra462_gitlab_dispatch as gitlab_dispatch
from tests.services import test_pra462_gitlab_pilot as gitlab_pilot
from tests.services import test_pra463_grafana_pilot as grafana_pilot
from tests.services.test_mirror_publication import CHANGED, RELEASE, _partial_copy

# -- scripted verifications ----------------------------------------------------

_GITLAB = {
    "pilot": gitlab_pilot.verify_scripted,
    "acquisition": acquisition.verify,
    "dispatch": partial(gitlab_dispatch.verify_after_deployment, package="17.5.4-ce.0"),
}


@pytest.mark.parametrize("change", ["one_too_few", "one_too_many"])
@pytest.mark.parametrize("helper", list(_GITLAB))
def test_a_gitlab_script_of_the_wrong_length_is_refused(
    db, make_host, monkeypatch, helper, change
):
    host = make_host()
    add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    original = gitlab_pilot.verification_outputs

    def resized(**kw):
        outputs = original(**kw)
        return outputs[:-1] if change == "one_too_few" else [*outputs, "extra"]

    # The acquisition module holds its own reference to the script builder.
    monkeypatch.setattr(gitlab_pilot, "verification_outputs", resized)
    monkeypatch.setattr(acquisition, "verification_outputs", resized)
    with pytest.raises(AssertionError):
        _GITLAB[helper](db, host)


@pytest.mark.parametrize("change", ["one_too_few", "one_too_many"])
def test_a_grafana_script_of_the_wrong_length_is_refused(db, make_host, change):
    host = make_host()
    grafana_lab.candidate(db, host)
    outputs = grafana_lab.verification_outputs()
    outputs = outputs[:-1] if change == "one_too_few" else [*outputs, "extra"]
    with pytest.raises(AssertionError):
        grafana_pilot.verify(db, host, outputs)


def _grafana_verify(db, host):
    return grafana_pilot.verify(db, host, grafana_lab.verification_outputs())


def _gitlab_host(db, make_host):
    host = make_host()
    add_candidate(db, host, installed="17.5.4-ce.0", offered="17.5.4-ce.1")
    return host


def _grafana_host(db, make_host):
    host = make_host()
    grafana_lab.candidate(db, host)
    return host


# Each discovery helper with its host and the number of commands it scripts.
_HELPERS = {
    **{name: (_gitlab_host, run, 5) for name, run in _GITLAB.items()},
    "grafana": (_grafana_host, _grafana_verify, 4),
}


@pytest.mark.parametrize(
    "extra", [-1, 0, 1], ids=["too_few", "as_scripted", "too_many"]
)
@pytest.mark.parametrize("helper", list(_HELPERS))
def test_a_command_count_that_differs_from_a_valid_script_fails_after_the_run(
    db, make_host, monkeypatch, helper, extra
):
    make_target, run, scripted = _HELPERS[helper]
    host = make_target(db, make_host)
    real_answers = discovery._answers  # pylint: disable=protected-access
    real_verify = discovery.verify_application
    made, returned = [], []

    def answers(runner, system, argvs):
        """The product's own command loop, running one command fewer or more.
        The verdict still receives one answer for each command it asked for."""
        assert len(argvs) == scripted
        run_argvs = [*argvs, argvs[-1]][: scripted + extra]

        def counted(target, argv):
            made.append(argv)
            return runner(target, argv)

        outputs = real_answers(counted, system, run_argvs)
        return [*outputs, None][:scripted]

    def verify_application(*args, **kwargs):
        result = real_verify(*args, **kwargs)
        returned.append(result)
        return result

    monkeypatch.setattr(discovery, "_answers", answers)
    monkeypatch.setattr(discovery, "verify_application", verify_application)
    if extra:
        with pytest.raises(AssertionError):
            run(db, host)
    else:
        run(db, host)
    # The script was accepted and the verifier completed, so a failure here can
    # only come from the checks that follow the run.
    assert len(made) == scripted + extra
    assert len(returned) == 1


# -- the canned Grafana host ----------------------------------------------------


def _answer(script, **kw):
    return grafana_lab.grafana_answer(["sh", "-c", script], **kw)


@pytest.mark.parametrize(
    "marker,option,default",
    [
        ("PRAXIS_SERVICE_END", "service", grafana_lab.service_text),
        ("PRAXIS_CONFIG; if", "configuration", grafana_lab.config_text),
        (
            "PRAXIS_PLUGINS",
            "plugins",
            lambda: grafana_lab.plugins_text(
                grafana_lab.plugin_line("grafana-lokiexplore-app")
            ),
        ),
        (
            "grafana_db_",
            "backups",
            lambda: grafana_lab.backups_text(grafana_lab.INSTALLED),
        ),
        (
            "PRAXIS_HEALTH",
            "health",
            lambda: grafana_lab.health_text(grafana_lab.INSTALLED),
        ),
    ],
)
def test_each_grafana_check_keeps_its_default_and_takes_any_override(
    marker, option, default
):
    assert _answer(marker) == default()
    assert _answer(marker, **{option: "given"}) == "given"
    # An empty answer is an answer, not a request for the default.
    assert _answer(marker, **{option: ""}) == ""


def test_grafana_computed_answers_and_marker_precedence():
    assert _answer("PRAXIS_ARTIFACT_END", files="") == ""
    assert _answer("PRAXIS_ARTIFACT_END PRAXIS_SERVICE_END", files="first") == "first"
    assert _answer("PRAXIS_SERVICE_END PRAXIS_HEALTH", service="a", health="b") == "a"
    assert _answer("echo PRAXIS_DF /var/lib/grafana'", free_kib=7) == (
        "PRAXIS_DF /var/lib/grafana\n/dev/vda1 104857600 1048576 7 2% /\n"
    )
    assert _answer("PRAXIS_LOCATIONS") == (
        "PRAXIS_LOCATIONS installed 1 0 0\nPRAXIS_LOCATIONS offered 1 0 0\n"
    )
    assert _answer("PRAXIS_LOCATIONS", installed_location="0 1").startswith(
        "PRAXIS_LOCATIONS installed 0 1 0\n"
    )
    assert _answer("uname -r") is None
    assert grafana_lab.grafana_answer(["dpkg", "-l", "PRAXIS_HEALTH"]) is None
    assert grafana_lab.grafana_answer(["sh", "PRAXIS_HEALTH"]) is None


# -- stand-ins an analyzer reads differently ------------------------------------


def test_the_fake_channel_post_takes_the_products_keywords(monkeypatch):
    # The receiver is already bound on the fake, so the two compare directly.
    real = inspect.signature(alert_service._post)  # pylint: disable=protected-access
    channels = pra461_channels.install(monkeypatch)
    assert list(inspect.signature(channels.post).parameters) == list(real.parameters)
    body = b'{"event_type": "e", "title": "t", "message": "m"}'
    post = alert_service._post  # pylint: disable=protected-access
    assert post(url="https://ops.example.invalid/x", body=body, secret="s") == (
        200,
        None,
    )
    assert post(url="https://ops.example.invalid/x", body=body, secret=None)[0] == 200
    assert [p["channel"] for p in channels] == ["ops", "ops"]


def test_the_fake_ssh_command_keeps_the_real_transport_signature(db, monkeypatch):
    real = inspect.signature(SSHTransport.run_command)
    fake_ssh(monkeypatch, db, [])
    fake = inspect.signature(SSHTransport.run_command)

    def shape(signature):
        # The receiver's name differs; everything a caller can pass must not.
        return [
            (p.name, p.kind, p.default) for p in list(signature.parameters.values())[1:]
        ]

    assert shape(fake) == shape(real)


def test_the_publication_copy_states_check_and_the_wrapper_forwards_it(
    tmp_path, monkeypatch
):
    seen = []

    def recorder(argv, **kwargs):
        seen.append(kwargs)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", recorder)
    _partial_copy(monkeypatch, "exit-status")
    publication = Publication.__new__(Publication)
    publication.tree = tmp_path / "live"
    publication.staging = tmp_path / "staging"
    publication.staging.mkdir()
    source = tmp_path / "work"
    source.mkdir()
    # What the wrapper replaces on disk after the copy.
    for name in (CHANGED, RELEASE):
        (publication.staging / name).parent.mkdir(parents=True, exist_ok=True)
        (publication.staging / name).write_text("copied")
    monkeypatch.setattr("shutil.which", lambda _name: "/usr/bin/rsync")

    with pytest.raises(Exception, match="rsync exited rc=23"):
        publication.build(source)
    assert [kw["check"] for kw in seen] == [False]
