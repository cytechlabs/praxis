"""Bundled secrets init keeps credential material off stdout and stderr.

Runs ``vault/scripts/init-vault.sh`` against a mocked ``bao`` (no server) that
returns synthetic placeholders and echoes them on BOTH streams, the way a CLI
that prints a token table or quotes its input would. The real ``jq`` is used,
because token validation is a jq program. Broker TLS provisioning (covered
elsewhere) is stubbed out.

The script's fixed ``/vault/data`` and ``/tmp`` paths are rewritten into the
per-test directory in a copy of the script.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

_SCRIPTS = Path(__file__).resolve().parents[3] / "vault" / "scripts"

if not (_SCRIPTS / "init-vault.sh").exists():  # pragma: no cover - repo layout
    pytest.skip("vault/scripts/init-vault.sh not found", allow_module_level=True)
if not shutil.which("jq"):  # pragma: no cover - CI runners ship jq
    pytest.skip("jq is not installed", allow_module_level=True)

_MARK = "PLACEHOLDER"
_ROOT = f"{_MARK}-root-token"
_BACKEND = f"{_MARK}-backend-token"
_KEYS = [f"{_MARK}-unseal-key-{n}" for n in (1, 2, 3)]
_INIT_JSON = json.dumps({"unseal_keys_b64": _KEYS, "root_token": _ROOT})

# Logs each call, emits every placeholder on both streams for credential-bearing
# commands, and fails the step named in FAKE_FAIL with exit status 7.
_FAKE_BAO = f"""#!/usr/bin/env python3
import json, os, sys

args = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as log:
    log.write(json.dumps(args) + "\\n")

step = " ".join(args[:2])
if args[0] == "login":
    step = "login"
noise = " ".join({[_ROOT, _BACKEND, *_KEYS]!r}) + " " + " ".join(args[1:])


def failing():
    return os.environ.get("FAKE_FAIL") == step


if step == "status -format=json":
    print(json.dumps({{"initialized": os.environ["FAKE_INITIALIZED"] == "true"}}))
elif step in ("operator init", "token create"):
    sys.stderr.write(noise + "\\n")
    if failing():
        print(noise)
        sys.exit(7)
    if step == "operator init":
        print(os.environ["FAKE_INIT_JSON"])
    else:
        print(os.environ["FAKE_TOKEN_JSON"])
elif step in ("operator unseal", "login"):
    print(noise)
    sys.stderr.write(noise + "\\n")
    if failing():
        sys.exit(7)
elif step == "secrets list":
    print("{{}}")
elif args[0] == "write" and any(a.startswith("-field=") for a in args):
    print("public-material")
elif args[-1] == "-":
    sys.stdin.read()
"""


class _Harness:
    def __init__(self, root: Path):
        self.data = root / "data"
        self.recovery = root / "recovery"
        self.calls_file = root / "calls"
        scripts = root / "scripts"
        binp = root / "bin"
        for path in (self.data, scripts, binp, root / "tmp"):
            path.mkdir()

        source = (_SCRIPTS / "init-vault.sh").read_text()
        # /tmp first: the per-test directory may itself live under /tmp.
        source = source.replace("/tmp/", f"{root / 'tmp'}/")
        source = source.replace("/vault/data", str(self.data))
        self.script = scripts / "init-vault.sh"
        self.script.write_text(source)
        (scripts / "vault-status.sh").write_text(
            (_SCRIPTS / "vault-status.sh").read_text()
        )
        (scripts / "broker-tls.sh").write_text("provision_broker_tls() { :; }\n")

        exe = binp / "bao"
        exe.write_text(_FAKE_BAO)
        exe.chmod(exe.stat().st_mode | stat.S_IEXEC)

        self.env = dict(os.environ)
        self.env.update(
            PATH=f"{binp}{os.pathsep}{os.environ['PATH']}",
            PRAXIS_VAULT_RECOVERY_DIR=str(self.recovery),
            FAKE_CALLS=str(self.calls_file),
            FAKE_INITIALIZED="false",
            FAKE_INIT_JSON=_INIT_JSON,
            FAKE_TOKEN_JSON=json.dumps({"auth": {"client_token": _BACKEND}}),
            FAKE_FAIL="",
        )

    def run(self, **env: str) -> subprocess.CompletedProcess:
        self.env.update(env)
        return subprocess.run(
            ["sh", str(self.script)],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.calls_file.read_text().splitlines()]

    def seed_recovery(self, init_json: str = _INIT_JSON) -> None:
        self.recovery.mkdir(exist_ok=True)
        (self.recovery / "init-keys.json").write_text(init_json)
        (self.recovery / "root-token").write_text(_ROOT + "\n")


@pytest.fixture(name="harness")
def _harness_fixture(tmp_path):
    return _Harness(tmp_path)


def _assert_no_credentials(result: subprocess.CompletedProcess) -> None:
    # Booleans keep a failure report from reprinting the captured streams.
    leaked_stdout = _MARK in result.stdout
    leaked_stderr = _MARK in result.stderr
    assert not leaked_stdout, "credential placeholder reached stdout"
    assert not leaked_stderr, "credential placeholder reached stderr"


def test_first_init_completes_setup_without_printing_credentials(harness):
    result = harness.run()

    assert result.returncode == 0, result.stderr
    _assert_no_credentials(result)
    assert "Vault initialization complete!" in result.stdout

    keys_file = harness.recovery / "init-keys.json"
    token_file = harness.recovery / "root-token"
    assert json.loads(keys_file.read_text())["unseal_keys_b64"] == _KEYS
    assert token_file.read_text() == _ROOT + "\n"
    for path in (keys_file, token_file):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert (harness.data / "backend-token").read_text() == _BACKEND + "\n"

    calls = harness.calls()
    assert [c[2] for c in calls if c[:2] == ["operator", "unseal"]] == _KEYS
    assert ["login", _ROOT] in calls
    enabled = {c[2] for c in calls if c[:2] == ["secrets", "enable"]}
    assert enabled == {
        "-path=praxis",
        "-path=ssh-client-signer",
        "-path=praxis-agent-ca",
        "-path=praxis-broker-ca",
    }

    # No credential is stored anywhere beyond the three intended files.
    root = harness.data.parent
    holders = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file()
        and path.parent.name not in ("bin", "scripts")
        and path != harness.calls_file
        and _MARK in path.read_text()
    }
    assert holders == {
        "recovery/init-keys.json",
        "recovery/root-token",
        "data/backend-token",
    }


def test_restart_unseals_from_recovery_without_printing_credentials(harness):
    harness.seed_recovery()

    result = harness.run(FAKE_INITIALIZED="true")

    assert result.returncode == 0, result.stderr
    _assert_no_credentials(result)
    calls = harness.calls()
    assert [c[2] for c in calls if c[:2] == ["operator", "unseal"]] == _KEYS
    assert not [
        c for c in calls if c[:2] in (["operator", "init"], ["token", "create"])
    ]
    assert (harness.recovery / "root-token").read_text() == _ROOT + "\n"


@pytest.mark.parametrize(
    "step", ["operator init", "operator unseal", "login", "token create"]
)
def test_first_init_failure_propagates_status_safely(harness, step):
    result = harness.run(FAKE_FAIL=step)

    assert result.returncode == 7
    _assert_no_credentials(result)
    assert "failed (exit 7)" in result.stderr
    assert "initialization complete" not in result.stdout
    assert not (harness.data / "backend-token").exists()
    # Nothing runs after the failed step.
    last = harness.calls()[-1]
    assert (last[0] if step == "login" else " ".join(last[:2])) == step


@pytest.mark.parametrize("step", ["operator unseal", "login"])
def test_restart_failure_propagates_status_safely(harness, step):
    harness.seed_recovery()

    result = harness.run(FAKE_INITIALIZED="true", FAKE_FAIL=step)

    assert result.returncode == 7
    _assert_no_credentials(result)
    assert "failed (exit 7)" in result.stderr


@pytest.mark.parametrize(
    "init_json",
    [f"{_MARK}-not-json", json.dumps({"unseal_keys_b64": _KEYS[0]})],
    ids=["unparseable", "wrong-type"],
)
@pytest.mark.parametrize("initialized", ["false", "true"])
def test_malformed_key_material_fails_without_quoting_it(
    harness, init_json, initialized
):
    if initialized == "true":
        harness.seed_recovery(init_json)

    result = harness.run(FAKE_INITIALIZED=initialized, FAKE_INIT_JSON=init_json)

    assert result.returncode != 0
    _assert_no_credentials(result)
    assert "command output withheld" in result.stderr
    assert not [c for c in harness.calls() if c[:2] == ["operator", "unseal"]]


# JSON values that must never be accepted where a token is expected.
_BAD_VALUES = {
    "null": None,
    "empty": "",
    "blank": "   ",
    "option-n": "-n",
    "option-e": "-e",
    "stdin-dash": "-",
    "option-flag": f"-{_MARK}",
    "embedded-newline": f"{_MARK}-a\n{_MARK}-b",
    "trailing-newline": f"{_MARK}-a\n",
    "number": 12345,
    "boolean": True,
    "array": [_BACKEND],
    "object": {"value": _BACKEND},
}


def _bad_documents(wrap, good: str) -> dict[str, str]:
    valid = json.dumps(wrap(good))
    docs = {name: json.dumps(wrap(value)) for name, value in _BAD_VALUES.items()}
    docs.update(
        {
            "no-output": "",
            "missing-field": "{}",
            "unparseable": f"{_MARK}-not-json",
            "top-level-array": f"[{valid}]",
            "top-level-string": json.dumps(good),
            "two-records": f"{valid}\n{valid}",
            "valid-then-empty": f"{valid}\n{{}}",
            "empty-then-valid": f"{{}}\n{valid}",
            "valid-then-garbage": f"{valid}\n{_MARK}-not-json",
        }
    )
    return docs


_BAD_BACKEND = _bad_documents(lambda v: {"auth": {"client_token": v}}, _BACKEND)
_BAD_BACKEND["auth-is-string"] = json.dumps({"auth": _BACKEND})
_BAD_ROOT = _bad_documents(lambda v: {"unseal_keys_b64": _KEYS, "root_token": v}, _ROOT)


@pytest.mark.parametrize("case", sorted(_BAD_BACKEND))
def test_unusable_backend_token_fails_and_is_not_stored(harness, case):
    result = harness.run(FAKE_TOKEN_JSON=_BAD_BACKEND[case])

    assert result.returncode != 0
    _assert_no_credentials(result)
    assert "validating the backend service token" in result.stderr
    assert not (harness.data / "backend-token").exists()


@pytest.mark.parametrize("case", sorted(_BAD_ROOT))
def test_unusable_root_token_fails_now_and_on_restart(harness, case):
    result = harness.run(FAKE_INIT_JSON=_BAD_ROOT[case])

    assert result.returncode != 0
    _assert_no_credentials(result)
    assert "validating the root token" in result.stderr
    assert (harness.recovery / "root-token").read_text() == ""
    assert not [c for c in harness.calls() if c[0] == "login"]

    # The next start must not pass by skipping or by using a cached login.
    (harness.recovery / "init-keys.json").write_text(_INIT_JSON)
    restart = harness.run(FAKE_INITIALIZED="true")

    assert restart.returncode == 1
    _assert_no_credentials(restart)
    assert "root token file in the recovery dir is empty or unusable" in restart.stderr
    assert not [c for c in harness.calls() if c[0] == "login"]


def test_token_files_hold_exact_bytes(harness):
    # Backslash sequences that some shells' echo would rewrite.
    root = f"{_MARK}\\n\\c\\t%s"
    backend = f"{_MARK}\\\\\\c%d-n"

    result = harness.run(
        FAKE_INIT_JSON=json.dumps({"unseal_keys_b64": _KEYS, "root_token": root}),
        FAKE_TOKEN_JSON=json.dumps({"auth": {"client_token": backend}}),
    )

    assert result.returncode == 0
    _assert_no_credentials(result)
    assert (harness.recovery / "root-token").read_bytes() == f"{root}\n".encode()
    assert (harness.data / "backend-token").read_bytes() == f"{backend}\n".encode()
    assert ["login", root] in harness.calls()


@pytest.mark.parametrize("bad", ["-n", "-e", "-", "", "two words", None, 7])
@pytest.mark.parametrize("initialized", ["false", "true"])
def test_unusable_unseal_key_reaches_no_cli_call(harness, initialized, bad):
    # One bad key rejects the whole set, including the good ones before it.
    document = json.dumps({"unseal_keys_b64": [_KEYS[0], bad], "root_token": _ROOT})
    if initialized == "true":
        harness.seed_recovery(document)

    result = harness.run(FAKE_INITIALIZED=initialized, FAKE_INIT_JSON=document)

    assert result.returncode != 0
    _assert_no_credentials(result)
    assert "reading unseal keys" in result.stderr
    assert not [c for c in harness.calls() if c[:2] == ["operator", "unseal"]]


@pytest.mark.parametrize(
    "content", ["-n\n", "-\n", "-e", "null\n", "a b\n", f"{_MARK}\n{_MARK}\n", "\n"]
)
def test_unusable_root_token_file_is_not_passed_to_login(harness, content):
    harness.seed_recovery()
    (harness.recovery / "root-token").write_text(content)

    result = harness.run(FAKE_INITIALIZED="true")

    assert result.returncode == 1
    _assert_no_credentials(result)
    assert "empty or unusable" in result.stderr
    assert not [c for c in harness.calls() if c[0] == "login"]


def test_missing_recovery_keys_fails_closed(harness):
    result = harness.run(FAKE_INITIALIZED="true")

    assert result.returncode == 1
    assert "Unseal keys file not found" in result.stdout
