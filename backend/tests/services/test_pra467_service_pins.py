"""PRA-467: bundled service pins and their synchronized guidance.

No Docker daemon needed. Locks the qualified PostgreSQL, OpenBao, and Caddy
images, keeps the operator documentation and upgrade smokes in step with the
Compose pins, and keeps the existing-volume constraints that make an in-place
upgrade valid. The upgrade smokes and the guide's snapshot script are also run
against a recording stand-in for ``docker``, with inert sentinel settings.

The runtime proof lives in ``scripts/test-openbao-upgrade-smoke.sh`` and
``scripts/test-service-upgrade-smoke.sh`` (Docker-based, run locally).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
COMPOSE = REPO / "docker-compose.yml"
COMPOSE_PROD = REPO / "docker-compose.prod.yml"
HARDENING = REPO / "docs" / "production-hardening.md"
VAULT_DOC = REPO / "backend" / "docs" / "vault-integration.md"
BAO_SMOKE = REPO / "scripts" / "test-openbao-upgrade-smoke.sh"
SERVICE_SMOKE = REPO / "scripts" / "test-service-upgrade-smoke.sh"

if not COMPOSE.exists() or not COMPOSE_PROD.exists():  # pragma: no cover - layout
    pytest.skip(
        "compose files not available (repo root missing)", allow_module_level=True
    )

POSTGRES = "postgres:15.20-alpine"
OPENBAO = "openbao/openbao:2.6.6"
CADDY = "caddy:2.11.9-alpine"


def _service_block(path: Path, name: str) -> str:
    """The body of one two-space-indented service in a Compose file."""
    match = re.search(
        rf"^  {re.escape(name)}:\n((?:(?:    .*)?\n)+)",
        path.read_text(),
        re.MULTILINE,
    )
    assert match, f"service {name} not found in {path.name}"
    return match.group(1)


def _image(path: Path, service: str) -> str:
    images = re.findall(
        r"^    image:\s*(\S+)$", _service_block(path, service), re.MULTILINE
    )
    assert len(images) == 1, f"{service} must declare exactly one image, got {images}"
    return images[0]


def _default(script: Path, variable: str) -> str:
    match = re.search(
        rf'^{variable}="\$\{{{variable}:-([^}}]+)\}}"$',
        script.read_text(),
        re.MULTILINE,
    )
    assert match, f"{script.name} has no default for {variable}"
    return match.group(1)


@pytest.mark.parametrize(
    "path, service, expected",
    [
        (COMPOSE, "db", POSTGRES),
        (COMPOSE, "vault", OPENBAO),
        (COMPOSE_PROD, "caddy", CADDY),
    ],
    ids=["postgres", "openbao", "caddy"],
)
def test_bundled_service_pin(path: Path, service: str, expected: str):
    """Each service runs exactly the qualified image."""
    assert _image(path, service) == expected


def test_production_overlay_does_not_override_data_tier_images():
    """The base file is the only place the data-tier images are chosen."""
    for service in ("db", "vault"):
        assert "image:" not in _service_block(COMPOSE_PROD, service)


def test_existing_volume_constraints():
    """In-place upgrade of existing volumes needs the same major and layout."""
    db = _service_block(COMPOSE, "db")
    assert _image(COMPOSE, "db").startswith("postgres:15.")
    assert "postgres_data:/var/lib/postgresql/data" in db
    # The backup sidecar dumps with a client of the server's major version.
    assert "postgresql15-client" in _service_block(COMPOSE, "db_backup")
    vault = _service_block(COMPOSE, "vault")
    assert "vault_data:/vault/data" in vault
    assert "vault_recovery:/vault/recovery" in vault
    assert "caddy_data:/data" in _service_block(COMPOSE_PROD, "caddy")


def test_hardening_guide_names_the_pinned_images():
    """Operator guidance moves together with the pins."""
    text = HARDENING.read_text()
    for image in (POSTGRES, OPENBAO, CADDY):
        assert f"`{image}`" in text, f"production hardening omits {image}"
    # The only other PostgreSQL image the guide may name is the upgrade origin.
    assert set(re.findall(r"postgres:15\.\d+-alpine", text)) == {
        POSTGRES,
        _default(SERVICE_SMOKE, "PREVIOUS_POSTGRES_IMAGE"),
    }


def test_vault_integration_doc_names_the_pinned_runtime():
    """The secrets integration notes name the shipped runtime."""
    text = VAULT_DOC.read_text()
    assert f"`{OPENBAO}`" in text
    assert re.search(r"\*\*OpenBao[\s>]+2\.6\.6\*\*", text)


def test_openbao_smoke_targets_the_pin_from_an_earlier_one():
    """The smoke defaults to the shipped runtime and upgrades into it."""
    assert _default(BAO_SMOKE, "OPENBAO_IMAGE") == OPENBAO
    assert _default(BAO_SMOKE, "PREVIOUS_OPENBAO_IMAGE") != OPENBAO


@pytest.mark.parametrize(
    "path, pattern, expected",
    [
        (COMPOSE, r"^ +image: (postgres:[^ \n]+)$", POSTGRES),
        (COMPOSE, r"^ +image: (openbao/openbao:[^ \n]+)$", OPENBAO),
        (COMPOSE_PROD, r"^ +image: (caddy:[^ \n]+)$", CADDY),
    ],
    ids=["postgres", "openbao", "caddy"],
)
def test_service_smoke_reads_exactly_one_target(
    path: Path, pattern: str, expected: str
):
    """The service smoke derives its targets from the Compose files."""
    assert re.findall(pattern, path.read_text(), re.MULTILINE) == [expected]


@pytest.mark.parametrize("script", [BAO_SMOKE, SERVICE_SMOKE], ids=lambda p: p.name)
def test_upgrade_smokes_never_mount_the_checkout(script: Path):
    """Containers receive copies of tracked files, never the working tree."""
    text = script.read_text()
    assert not re.search(r"(-v|--volume|src=|source=)\s*\"?\$\{?REPO", text)


# ---------------------------------------------------------------- behaviour

RUN_ID = "0123456789abcdef"
SENTINEL = "inert-sentinel-value"
SENTINEL_SETTINGS = (
    "DATABASE_URL",
    "VAULT_ADDR",
    "VAULT_TOKEN",
    "SECRET_KEY",
    "POSTGRES_PASSWORD",
    "PRAXIS_BACKUP_PASSPHRASE",
    "COMPOSE_FILE",
    "COMPOSE_PROJECT_NAME",
    "DOCKER_CONFIG",
    "DOCKER_HOST",
)
needs_shell = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("git")), reason="bash and git required"
)


def _fake_docker(directory: Path, body: str) -> Path:
    """A ``docker`` that records each call and its environment, then runs ``body``."""
    directory.mkdir(parents=True, exist_ok=True)
    calls = directory / "calls.log"
    environment = directory / "environment.log"
    fake = directory / "docker"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        f"printf '%s\\n' \"$*\" >> '{calls}'\n"
        f"env >> '{environment}'\n"
        f"{body}\n"
    )
    fake.chmod(0o755)
    calls.touch()
    environment.touch()
    return directory


def _run(script: Path, fake: Path, tmp_path: Path, *args: str, **settings: str):
    env = {name: SENTINEL for name in SENTINEL_SETTINGS}
    env.update(PATH=f"{fake}:{os.environ['PATH']}", TMPDIR=str(tmp_path))
    env.update(settings)
    return subprocess.run(
        ["bash", str(script), *args],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _mutations(fake: Path) -> list[str]:
    verbs = re.compile(
        r"^(run|create|start|stop|rm|volume (create|rm)|network (create|rm)"
        r"|image rm|compose .*\b(up|down|stop|start|create|rm)\b)"
    )
    return [c for c in (fake / "calls.log").read_text().splitlines() if verbs.match(c)]


@needs_shell
@pytest.mark.parametrize("script", [BAO_SMOKE, SERVICE_SMOKE], ids=lambda p: p.name)
def test_upgrade_smokes_pass_no_caller_settings_to_docker(script, tmp_path):
    """Inherited application and Docker client settings stop at the entry point."""
    fake = _fake_docker(tmp_path / "bin", "exit 1")
    result = _run(script, fake, tmp_path)
    assert result.returncode != 0
    assert "could not list existing Docker resources" in result.stderr
    seen = (fake / "environment.log").read_text()
    assert "DOCKER_CONFIG=" in seen
    assert SENTINEL not in seen
    names = {line.split("=", 1)[0] for line in seen.splitlines()}
    assert names <= {
        "PATH",
        "TMPDIR",
        "LANG",
        "HOME",
        "DOCKER_CONFIG",
        "PWD",
        "OLDPWD",
        "SHLVL",
        "_",
    }


@needs_shell
@pytest.mark.parametrize(
    "script, taken",
    [
        (BAO_SMOKE, f"praxis-openbao-smoke-{RUN_ID}-live-data"),
        (SERVICE_SMOKE, f"praxis-svc-smoke-{RUN_ID}-stack_postgres_data"),
    ],
    ids=["openbao", "services"],
)
def test_upgrade_smokes_refuse_a_run_id_in_use(script, taken, tmp_path):
    """A colliding run changes nothing, so it cannot remove another run's data."""
    fake = _fake_docker(
        tmp_path / "bin", f'[[ "$1 $2" = "volume ls" ]] && echo "{taken}"; exit 0'
    )
    result = _run(script, fake, tmp_path, SMOKE_RUN_ID=RUN_ID)
    assert result.returncode != 0
    assert "already in use, nothing was changed" in result.stderr
    assert _mutations(fake) == []


@needs_shell
def test_openbao_smoke_stages_tracked_scripts_and_removes_anonymous_volumes(tmp_path):
    """Untracked and ignored files stay behind; a failed start leaves no volume."""
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(BAO_SMOKE, repo / "scripts" / BAO_SMOKE.name)
    shutil.copytree(REPO / "vault" / "config", repo / "vault" / "config")
    scripts = repo / "vault" / "scripts"
    scripts.mkdir()
    for name in ("startup.sh", "init-vault.sh", "broker-tls.sh", "vault-status.sh"):
        shutil.copy(REPO / "vault" / "scripts" / name, scripts / name)
    (repo / ".gitignore").write_text("vault/scripts/ignored.sh\n")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    (scripts / "ignored.sh").write_text("echo ignored\n")
    (scripts / "untracked.sh").write_text("echo untracked\n")

    anonymous = "a" * 64
    staged = tmp_path / "staged.log"
    removed = tmp_path / "removed"
    fake = _fake_docker(
        tmp_path / "bin",
        f"""case "$*" in
    "volume inspect {anonymous}") [[ ! -e '{removed}' ]] ;;
    "volume inspect "*) exit 1 ;;
    "volume rm {anonymous}") touch '{removed}' ;;
    inspect*Mounts*) echo "{anonymous}" ;;
    cp*) find "$2" -type f >> '{staged}' ;;
    start*) exit 1 ;;
esac""",
    )
    result = _run(repo / "scripts" / BAO_SMOKE.name, fake, tmp_path)
    assert result.returncode != 0
    names = {Path(line).name for line in staged.read_text().splitlines()}
    assert {"vault.hcl", "startup.sh", "init-vault.sh"} <= names
    assert not names & {"ignored.sh", "untracked.sh"}
    assert f"anonymous volume inventoried: {anonymous}" in result.stdout
    assert removed.exists()
    assert "cleanup complete" in result.stdout


def _snapshot_script(tmp_path: Path) -> Path:
    blocks = re.findall(
        r"^```bash\n(#!/usr/bin/env bash\n# praxis-volume-snapshot\.sh.*?)^```$",
        HARDENING.read_text(),
        re.MULTILINE | re.DOTALL,
    )
    assert len(blocks) == 1
    script = tmp_path / "praxis-volume-snapshot.sh"
    script.write_text(blocks[0])
    return script


_PROJECT = """case "$*" in
    "compose "*" config --services") printf 'db\\nvault\\ncaddy\\n' ;;
    "compose "*" ps -aq "*) echo "{container}" ;;
    "inspect "*compose.project*) echo demo ;;
    "inspect "*Destination*) echo "demo_volume" ;;
    "volume inspect demo_volume") exit 0 ;;
    "volume inspect demo_snapshot_incomplete") exit 0 ;;
    "volume inspect "*) exit 1 ;;
    run*) exit 1 ;;
esac"""


@needs_shell
@pytest.mark.parametrize(
    "args, container, reason",
    [
        (("create",), "", "expected one db container"),
        (("restore", "demo_snapshot_absent"), "c1", "does not exist"),
        (("restore", "demo_snapshot_incomplete"), "c1", "is not a complete snapshot"),
        (("create",), "c1", "does not hold complete postgres_data content"),
    ],
    ids=["no-containers", "absent", "incomplete", "missing-content"],
)
def test_snapshot_script_refuses_before_changing_anything(
    args, container, reason, tmp_path
):
    """No volume is created and no service stopped when validation fails."""
    fake = _fake_docker(tmp_path / "bin", _PROJECT.format(container=container))
    result = _run(
        _snapshot_script(tmp_path),
        fake,
        tmp_path,
        *args,
        PRAXIS_COMPOSE_ARGS="-p demo -f docker-compose.yml",
    )
    assert result.returncode != 0
    assert reason in result.stderr
    # Probes with only read-only mounts are all a refusal may start.
    assert [c for c in _mutations(fake) if not _read_only_run(c)] == []


def _read_only_run(call: str) -> bool:
    mounts = re.findall(r" -v (\S+)", call)
    return call.startswith("run ") and all(mount.endswith(":ro") for mount in mounts)


def test_snapshot_guidance_names_no_fixed_project():
    """Volume names come from the deployed project, not from an assumed one."""
    text = HARDENING.read_text()
    assert "P=praxis" not in text
    assert "_pre_upgrade" not in text


@needs_shell
@pytest.mark.parametrize(
    "selection",
    ["", "-f docker-compose.yml", "-p demo"],
    ids=["unset", "no-project", "no-files"],
)
def test_snapshot_script_requires_an_explicit_selection(selection, tmp_path):
    """There is no default project or file set to fall back to."""
    fake = _fake_docker(tmp_path / "bin", "exit 0")
    result = _run(
        _snapshot_script(tmp_path),
        fake,
        tmp_path,
        "create",
        PRAXIS_COMPOSE_ARGS=selection,
    )
    assert result.returncode != 0
    assert "set PRAXIS_COMPOSE_ARGS" in result.stderr
    assert (fake / "calls.log").read_text() == ""


def _upgrade_blocks() -> list[str]:
    section = HARDENING.read_text().split("## Bundled Service Version Upgrades", 1)[1]
    section = section.split("\n## ", 1)[0]
    found = re.findall(r"^( *)```bash\n(.*?)^ *```$", section, re.MULTILINE | re.DOTALL)
    return [re.sub(rf"(?m)^{indent}", "", body) for indent, body in found]


def _block(marker: str) -> str:
    matches = [block for block in _upgrade_blocks() if marker in block]
    assert len(matches) == 1, marker
    return matches[0]


SELECTED_FILES = "-f docker-compose.yml -f docker-compose.prod.yml -f site.yml"


def _selection(project: str) -> str:
    block = _block("\nsnapshot() {")
    assert "\nproject=''\n" in block
    default = "files=(-f docker-compose.yml -f docker-compose.prod.yml)"
    assert default in block
    block = block.replace("\nproject=''\n", f"\nproject='{project}'\n")
    return block.replace(default, f"files=({SELECTED_FILES})")


def _guide_run(tmp_path: Path, project: str, command: str):
    fake = _fake_docker(tmp_path / "bin", "[[ $1 == info ]] || exit 1")
    _snapshot_script(tmp_path)
    (tmp_path / "scripts").mkdir(exist_ok=True)
    shutil.copy(REPO / "scripts" / "backup-bundle.sh", tmp_path / "scripts")
    script = tmp_path / "commands.sh"
    script.write_text(_selection(project) + command)
    result = _run(script, fake, tmp_path, PRAXIS_BACKUP_PASSPHRASE=SENTINEL)
    calls = (fake / "calls.log").read_text().splitlines()
    (fake / "calls.log").write_text("")
    return result, calls


GUIDE_COMMANDS = {
    "upgrade": "compose up -d\n",
    "snapshot": "snapshot create\n",
    "bundle": "scripts/backup-bundle.sh",
}


def _command(name: str) -> str:
    if name != "bundle":
        return GUIDE_COMMANDS[name]
    return _block(GUIDE_COMMANDS[name]).replace("/path/to/off-host-staging", "out")


@needs_shell
@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl required")
@pytest.mark.parametrize("name", GUIDE_COMMANDS)
def test_guide_commands_act_on_the_selected_project_and_files(name, tmp_path):
    """Upgrade, snapshot, and bundle commands carry one -p and one file list."""
    _, calls = _guide_run(tmp_path, "site-a", _command(name))
    composed = [call for call in calls if call.startswith("compose ")]
    assert composed
    for call in composed:
        assert call.startswith(f"compose -p site-a {SELECTED_FILES} --profile "), call


@needs_shell
@pytest.mark.parametrize("name", GUIDE_COMMANDS)
def test_guide_commands_refuse_an_unfilled_project(name, tmp_path):
    """Nothing reaches Docker until the operator has named the project."""
    result, calls = _guide_run(tmp_path, "", _command(name))
    assert result.returncode != 0
    assert "set project first" in result.stderr
    assert calls == []


def test_upgrade_commands_never_bypass_the_selection():
    """Outside the selection and the script, nothing invokes Compose directly."""
    for block in _upgrade_blocks():
        if "\nsnapshot() {" in block or block.startswith("#!/usr/bin/env bash"):
            continue
        assert "docker compose" not in block, block
        assert "praxis-volume-snapshot.sh" not in block, block
        if "-bundle.sh" in block:
            assert re.search(
                r'-p "\$\{(new_)?project:\?[^}]*\}" "\$\{files\[@\]\}"', block
            )
