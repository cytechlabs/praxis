"""PRA-471: bundled services are recreated without downloading anything.

No Docker daemon needed. A container's writable layer is discarded on
recreation, so a package installed by a startup command is fetched again every
time and a disconnected control plane cannot bring the service back. The bundle
restore is run against a recording stand-in for ``docker``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
COMPOSE = REPO / "docker-compose.yml"
RUNTIME = REPO / "vault" / "Dockerfile.openbao-runtime"
RESTORE = REPO / "scripts" / "restore-bundle.sh"
BUNDLE_SCRIPTS = [
    REPO / "scripts" / "backup-bundle.sh",
    REPO / "scripts" / "restore-bundle.sh",
]

if not COMPOSE.exists():  # pragma: no cover - layout
    pytest.skip(
        "compose file not available (repo root missing)", allow_module_level=True
    )

needs_sh = pytest.mark.skipif(not shutil.which("sh"), reason="sh required")

_PACKAGE_INSTALL = re.compile(
    r"\b(apk\s+(add|update|upgrade|fetch)|apt(-get)?\s+(install|update)"
    r"|(dnf|yum|microdnf)\s+install|pip3?\s+install)\b"
)


def _service(name: str) -> str:
    """One service's body with comment lines removed."""
    match = re.search(
        rf"^  {re.escape(name)}:\n((?:(?:    .*)?\n)+)",
        COMPOSE.read_text(),
        re.MULTILINE,
    )
    assert match, f"service {name} not found"
    return "\n".join(
        line
        for line in match.group(1).splitlines()
        if not line.lstrip().startswith("#")
    )


def _image(name: str) -> str:
    match = re.search(r"^    image:\s*(\S+)$", _service(name), re.MULTILINE)
    assert match, f"service {name} declares no image"
    return match.group(1)


def test_backup_sidecar_installs_nothing_at_startup():
    assert not _PACKAGE_INSTALL.search(_service("db_backup"))


def test_backup_sidecar_runs_the_database_image():
    """The client tools match the server, and no further image is needed."""
    assert _image("db_backup") == _image("db")


def test_backup_sidecar_creates_no_anonymous_data_volume():
    assert re.search(
        r"^    tmpfs:\n      - /var/lib/postgresql/data$",
        _service("db_backup"),
        re.MULTILINE,
    )


def test_backup_sidecar_still_schedules_the_nightly_dump():
    body = _service("db_backup")
    assert "echo '0 2 * * * /scripts/backup.sh'" in body
    assert "crond -f" in body


@pytest.mark.parametrize("script", BUNDLE_SCRIPTS, ids=lambda p: p.name)
def test_bundle_helper_is_an_image_the_stack_already_has(script: Path):
    helpers = re.findall(r'^HELPER_IMAGE="([^"]+)"$', script.read_text(), re.MULTILINE)
    assert helpers == [_image("db")]


def test_no_bundled_service_installs_packages_at_startup():
    for path in (COMPOSE, REPO / "docker-compose.prod.yml"):
        lines = [
            line
            for line in path.read_text().splitlines()
            if not line.lstrip().startswith("#")
        ]
        assert not [line for line in lines if _PACKAGE_INSTALL.search(line)], path


def test_vault_is_built_not_pulled_and_its_startup_installs_nothing():
    body = _service("vault")
    assert not re.search(r"^    image:", body, re.MULTILINE)
    assert "dockerfile: Dockerfile.openbao-runtime" in body
    assert not _PACKAGE_INSTALL.search(body)


def test_secrets_runtime_installs_its_tools_when_built():
    text = RUNTIME.read_text()
    assert re.search(r"^FROM openbao/openbao:\S+@sha256:[0-9a-f]{64}$", text, re.M)
    run = re.search(
        r"^RUN apk add --no-cache(?: \\\n| )(.*?)\n(?=\S)", text, re.M | re.S
    )
    assert run, "no build-time apk install"
    packages = re.sub(r"[\\\n]", " ", run.group(1))
    for tool in ("jq", "openssl"):
        assert re.search(rf"(^|\s){tool}(\s|$)", packages), tool
    # The root user is only for the install; the image runs as openbao.
    assert text.index("USER root") < text.index("apk add") < text.rindex("USER openbao")


def test_secrets_runtime_raises_busybox_to_the_fixed_release_or_fails_the_build():
    """The base ships busybox r31; r32 is published in the same Alpine branch.
    The floor makes an unavailable fix a build failure, not a silent skip."""
    text = RUNTIME.read_text()
    for package in ("busybox", "busybox-binsh", "ssl_client"):
        assert f"'{package}>=1.37.0-r32'" in text, package
    # Build time only: nothing here is a startup command.
    assert text.count("apk add") == 1


def _logical_lines(script: Path) -> list[str]:
    text = script.read_text().replace("\\\n", " ")
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


@pytest.mark.parametrize("script", BUNDLE_SCRIPTS, ids=lambda p: p.name)
def test_bundle_helpers_never_pull_and_have_no_network(script: Path):
    helpers = [l for l in _logical_lines(script) if re.search(r"\bdocker run\b", l)]
    assert helpers
    for line in helpers:
        assert "--pull never --network none " in line, line


def test_restore_never_pulls_or_builds():
    started = [
        line
        for line in _logical_lines(RESTORE)
        if re.match(r"compose (up|create)\b", line)
    ]
    assert len(started) == 3
    for line in started:
        assert "--pull never --no-build" in line, line


def _sidecar_entrypoint() -> str:
    match = re.search(r'entrypoint: /bin/sh -c "(.*?)"\n', _service("db_backup"), re.S)
    assert match, "db_backup entrypoint not found"
    return re.sub(r"\\\n\s*", " ", match.group(1))


def _fake_crontab(tmp_path: Path):
    """A ``crontab`` that keeps its table in a file. Like the real tool it reads
    the whole new table before replacing the old one."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    table = tmp_path / "crontab"
    fake = bin_dir / "crontab"
    fake.write_text(
        "#!/bin/sh\n"
        f'if [ "$1" = "-l" ]; then [ -f {table} ] && exec cat {table}; exit 1; fi\n'
        f'new=$(cat); printf "%s\\n" "$new" > {table}\n'
    )
    fake.chmod(0o755)
    return bin_dir, table


def _start_sidecar(bin_dir: Path):
    # crond is the long-running process; stop after the install step.
    subprocess.run(
        ["/bin/sh", "-c", _sidecar_entrypoint().replace("crond -f", "true")],
        env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"},
        check=True,
    )


@needs_sh
def test_backup_sidecar_keeps_exactly_one_daily_entry_across_restarts(tmp_path):
    """The container filesystem survives a restart, so the entry must be
    installed idempotently while unrelated jobs are preserved."""
    bin_dir, table = _fake_crontab(tmp_path)
    other = "*/5 * * * * /usr/local/bin/other-job"
    checksum = "*/10 * * * * sha256sum /scripts/backup.sh > /backups/backup.sh.sha256"
    # Two copies of the managed line, as earlier restarts left them.
    managed = "0 2 * * * /scripts/backup.sh"
    table.write_text(f"{other}\n{managed}\n{checksum}\n{managed}\n")
    for _ in range(3):  # the first start and two restarts
        _start_sidecar(bin_dir)
    lines = table.read_text().splitlines()
    assert lines.count(managed) == 1
    assert other in lines
    assert checksum in lines  # mentions the script but is not the managed entry
    assert len(lines) == 3


@needs_sh
def test_backup_sidecar_installs_the_entry_when_no_crontab_exists(tmp_path):
    bin_dir, table = _fake_crontab(tmp_path)
    _start_sidecar(bin_dir)
    assert table.read_text().splitlines() == ["0 2 * * * /scripts/backup.sh"]


# ------------------------------------------------------- restore preflight

HELPER = "postgres:15.20-alpine"
RELEASED = "ghcr.io/cytechlabs/praxis-openbao:test"
BACKEND = "ghcr.io/cytechlabs/praxis-backend:test"
PROXY = "caddy:test"
AMD64 = "linux/amd64"
ARM64 = "linux/arm64"
PASSPHRASE = "inert-test-passphrase"

needs_tools = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("bash", "openssl", "tar", "sha256sum")),
    reason="bash, openssl, tar, and sha256sum required",
)

# A stateful stand-in for ``docker``: a four service project with a bundled and a
# proxy profile, the images and platforms the host holds, the containers the
# target already has, and a daemon platform. It answers the queries the restore
# makes and records every call.
FAKE_DOCKER = r"""#!__PYTHON__
import json, os, sys
state = json.load(open(os.environ["FAKE_STATE"]))
args = sys.argv[1:]
with open(state["calls"], "a") as log:
    log.write(" ".join(args) + "\n")
services = state["services"]
joined = " ".join(args)
if any(fragment in joined for fragment in state.get("fail", [])):
    sys.stderr.write("injected failure\n")
    sys.exit(1)


def profile_flags(a):
    return [a[i + 1] for i in range(len(a) - 1) if a[i] == "--profile"]


def env_file_profiles(a):
    for i in range(len(a) - 1):
        if a[i] == "--env-file":
            for line in open(a[i + 1]):
                if line.startswith("COMPOSE_PROFILES="):
                    return line.split("=", 1)[1].strip().split(",")
    return []


if args[:1] == ["info"]:
    sys.exit(0)
if args[:1] == ["version"]:
    print(state["daemon"])
    sys.exit(0)
if args[:2] == ["image", "inspect"]:
    image = args[-1]
    if image not in state["images"]:
        sys.exit(1)
    if "--format" in args:
        print(state["images"][image] + "/")
    sys.exit(0)
if args[:1] == ["ps"]:
    if "-aq" in args:
        print("c0")
    elif "--format" in args:
        print("\n".join(state["existing"]))
    sys.exit(0)
if args[:1] == ["volume"]:
    print("vol")
    sys.exit(0)
if args[:1] == ["compose"]:
    rest = args[1:]
    # The database readiness probe is a SELECT 1 program on stdin (exec ... sh -s)
    # and is answered the way a ready database answers; every other operation
    # still succeeds silently.
    if "exec" in rest and rest[-2:] == ["sh", "-s"] and "SELECT 1" in sys.stdin.read():
        print("1")
        sys.exit(0)
    if "config" not in rest:
        sys.exit(0)
    flags = profile_flags(rest)
    if not flags:
        flags = (os.environ.get("COMPOSE_PROFILES", "").split(",") if
                 os.environ.get("COMPOSE_PROFILES") else env_file_profiles(rest))
    active = {
        n: s for n, s in services.items()
        if "*" in flags or not s["profiles"] or set(s["profiles"]) & set(flags)
    }
    if "--profiles" in rest:
        print("\n".join(sorted({p for s in services.values() for p in s["profiles"]})))
    elif "--services" in rest:
        print("\n".join(sorted(active)))
    elif "--images" in rest:
        print("\n".join(sorted({s["image"] for s in active.values()})))
    else:
        print("name: t\nservices:")
        for n, s in sorted(active.items()):
            print(f"  {n}:\n    image: {s['image']}")
            if s.get("platform"):
                print(f"    platform: {s['platform']}")
    sys.exit(0)
sys.exit(0)
"""

RELAY = "example.invalid/relay:1"
TOOL = "example.invalid/tool:1"

SERVICES = {
    "db": {"profiles": ["bundled"], "image": HELPER},
    "vault": {"profiles": ["bundled"], "image": RELEASED},
    "backend": {"profiles": [], "image": BACKEND},
    # Shares the backend's tag, as agent-broker does.
    "broker": {"profiles": [], "image": BACKEND},
    "caddy": {"profiles": ["proxy"], "image": PROXY},
}
# A service in two profiles, and one in a profile of its own.
DUAL = {"relay": {"profiles": ["proxy", "maintenance"], "image": RELAY}}
MAINTENANCE = {"tool": {"profiles": ["maintenance"], "image": TOOL}}


def _bundle(tmp_path: Path) -> Path:
    """The smallest bundle that passes the integrity checks."""
    staging = tmp_path / "staging"
    (staging / "components").mkdir(parents=True)
    component = staging / "components" / "postgres.dump"
    component.write_text("synthetic")
    digest = hashlib.sha256(component.read_bytes()).hexdigest()
    (staging / "manifest.json").write_text(
        '{"components":[{"name":"postgres","file":"components/postgres.dump",'
        f'"sha256":"{digest}","size_bytes":9}}]}}'
    )
    plain = tmp_path / "bundle.tar"
    with tarfile.open(plain, "w") as archive:
        for name in ("manifest.json", "components"):
            archive.add(staging / name, arcname=name)
    sealed = tmp_path / "bundle.enc"
    subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-salt"]
        + ["-in", str(plain), "-out", str(sealed), "-pass", "env:P"],
        env={**os.environ, "P": PASSPHRASE},
        check=True,
    )
    return sealed


def _restore(
    tmp_path: Path,
    *,
    images: dict | None = None,
    platforms: dict | None = None,
    existing: list | None = None,
    env: dict | None = None,
    env_file: str | None = None,
    extra_services: dict | None = None,
    fail: list | None = None,
    args: list | None = None,
):
    """Run the restore against the stand-in; ``images`` maps image to platform
    for every image the host holds (all of them, as amd64, by default)."""
    services = json.loads(json.dumps({**SERVICES, **(extra_services or {})}))
    for name, platform in (platforms or {}).items():
        services[name]["platform"] = platform
    held = (
        images if images is not None else {s["image"]: AMD64 for s in services.values()}
    )
    calls = tmp_path / "calls.log"
    calls.write_text("")
    state = tmp_path / "state.json"
    state.write_text(
        json.dumps(
            {
                "calls": str(calls),
                "services": services,
                "images": held,
                "existing": existing or [],
                "daemon": AMD64,
                "fail": fail or [],
            }
        )
    )
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "docker"
    fake.write_text(FAKE_DOCKER.replace("__PYTHON__", sys.executable))
    fake.chmod(0o755)
    command = [
        "bash",
        str(RESTORE),
        "--bundle",
        str(_bundle(tmp_path)),
        "-p",
        "t",
        "--yes",
        *(args or []),
    ]
    if env_file:
        envf = tmp_path / "env"
        envf.write_text(env_file + "\n")
        command += ["--env-file", str(envf)]
    result = subprocess.run(
        command,
        env={
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "TMPDIR": str(tmp_path),
            "PRAXIS_BACKUP_PASSPHRASE": PASSPHRASE,
            "FAKE_STATE": str(state),
            **(env or {}),
        },
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return result, calls.read_text().splitlines()


def _changes(calls: list[str]) -> list[str]:
    return [c for c in calls if re.search(r"(^run | (down|up|create|stop|rm)\b)", c)]


def _profiles_of(call: str) -> tuple:
    return tuple(re.findall(r"--profile (\S+)", call))


def _compose_calls(calls: list[str], *verbs: str) -> list[str]:
    return [
        c
        for c in calls
        if c.startswith("compose ") and any(f" {v}" in c for v in verbs)
    ]


@needs_tools
def test_bundled_only_target_restores_without_a_proxy(tmp_path):
    """No proxy configured and none running: the proxy image is not demanded and
    no step is given the proxy profile."""
    held = {RELEASED: AMD64, BACKEND: AMD64, HELPER: AMD64}  # no caddy image
    result, calls = _restore(tmp_path, images=held)
    assert result.returncode == 0, result.stderr
    assert "effective profiles: bundled" in result.stdout
    actions = _compose_calls(calls, "down", "create", "up", "exec")
    assert actions, calls
    assert {_profiles_of(c) for c in actions} == {("bundled",)}
    assert {_profiles_of(c) for c in _compose_calls(calls, "config --images")} == {
        ("bundled",)
    }


@needs_tools
@pytest.mark.parametrize(
    "kwargs",
    [
        {"env": {"COMPOSE_PROFILES": "bundled,proxy"}},
        {"env_file": "COMPOSE_PROFILES=bundled,proxy"},
        {"existing": ["caddy", "db"]},
    ],
    ids=["environment", "env-file", "running-proxy"],
)
def test_proxy_target_is_checked_and_restored_with_one_profile_set(kwargs, tmp_path):
    result, calls = _restore(tmp_path, **kwargs)
    assert result.returncode == 0, result.stderr
    assert "effective profiles: bundled proxy" in result.stdout
    actions = _compose_calls(calls, "down", "create", "up", "exec")
    assert actions, calls
    # The preflight, the teardown, creation, startup and exec all use the same
    # set, so the check can never describe a different stack from the one made.
    sets = {_profiles_of(c) for c in actions + _compose_calls(calls, "config --images")}
    assert sets == {("bundled", "proxy")}


@needs_tools
@pytest.mark.parametrize(
    "kwargs",
    [
        {"env": {"COMPOSE_PROFILES": "bundled,proxy"}},
        {"existing": ["caddy"]},
    ],
    ids=["configured-proxy", "running-proxy"],
)
def test_a_missing_proxy_image_stops_a_proxy_restore_before_any_change(
    kwargs, tmp_path
):
    held = {RELEASED: AMD64, BACKEND: AMD64, HELPER: AMD64}
    result, calls = _restore(tmp_path, images=held, **kwargs)
    assert result.returncode != 0
    assert "not on this host; nothing was changed" in result.stderr
    assert PROXY in result.stderr
    assert _changes(calls) == []


@needs_tools
@pytest.mark.parametrize("missing", [RELEASED, BACKEND, HELPER])
def test_restore_refuses_a_missing_image_before_changing_anything(missing, tmp_path):
    held = {s["image"]: AMD64 for s in SERVICES.values() if s["image"] != missing}
    held.pop(missing, None)
    result, calls = _restore(tmp_path, images=held)
    assert result.returncode != 0
    assert "not on this host; nothing was changed" in result.stderr
    assert missing in result.stderr
    assert _changes(calls) == []


@needs_tools
@pytest.mark.parametrize(
    "kwargs, wrong",
    [
        (
            {"images": {RELEASED: ARM64, BACKEND: AMD64, HELPER: AMD64, PROXY: AMD64}},
            RELEASED,
        ),
        (
            {"images": {RELEASED: AMD64, BACKEND: AMD64, HELPER: ARM64, PROXY: AMD64}},
            HELPER,
        ),
        (
            {
                "images": {
                    RELEASED: AMD64,
                    BACKEND: AMD64,
                    HELPER: AMD64,
                    PROXY: AMD64,
                },
                "env": {"DOCKER_DEFAULT_PLATFORM": ARM64},
            },
            BACKEND,
        ),
        (
            {
                "images": {
                    RELEASED: AMD64,
                    BACKEND: AMD64,
                    HELPER: AMD64,
                    PROXY: AMD64,
                },
                "platforms": {"backend": ARM64},
            },
            BACKEND,
        ),
    ],
    ids=["service", "helper", "default-platform-override", "service-platform-override"],
)
def test_restore_refuses_a_wrong_platform_image_before_changing_anything(
    kwargs, wrong, tmp_path
):
    result, calls = _restore(tmp_path, **kwargs)
    assert result.returncode != 0
    assert "wrong platform; nothing was changed" in result.stderr
    assert wrong in result.stderr
    assert _changes(calls) == []


@needs_tools
def test_restore_honours_a_service_platform_override_that_the_image_satisfies(tmp_path):
    held = {RELEASED: AMD64, BACKEND: ARM64, HELPER: AMD64, PROXY: AMD64}
    # backend and agent-broker share one tag, so both carry the override.
    result, calls = _restore(
        tmp_path, images=held, platforms={"backend": ARM64, "broker": ARM64}
    )
    assert result.returncode == 0, result.stderr
    assert _changes(calls)


@needs_tools
def test_restore_reports_missing_and_wrong_platform_images_together(tmp_path):
    held = {RELEASED: ARM64, HELPER: AMD64, PROXY: AMD64}  # backend absent
    result, calls = _restore(tmp_path, images=held)
    assert result.returncode != 0
    assert "wrong platform" in result.stderr and "not on this host" in result.stderr
    assert _changes(calls) == []


@needs_tools
def test_restore_proceeds_when_every_needed_image_is_present(tmp_path):
    result, calls = _restore(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "nothing was changed" not in result.stderr
    assert _changes(calls)
    assert not [c for c in calls if re.search(r" (pull|build)( |$)", c)]


# ----------------------------------------------------- platform pairs, profiles


def _held(**platforms):
    """Every image of the default topology, as amd64 unless overridden."""
    held = {s["image"]: AMD64 for s in SERVICES.values()}
    held.update(platforms)
    return held


@needs_tools
def test_a_shared_tag_is_checked_for_each_service_that_runs_it(tmp_path):
    """backend is arm64 and broker (same tag, default platform) is amd64: the
    one local image cannot be both, so the restore stops before any change."""
    for platform in (ARM64, AMD64):
        case = tmp_path / platform.replace("/", "-")
        case.mkdir()
        result, calls = _restore(
            case,
            images=_held(**{BACKEND: platform}),
            platforms={"backend": ARM64},
        )
        assert result.returncode != 0, platform
        assert "wrong platform; nothing was changed" in result.stderr
        assert BACKEND in result.stderr
        assert _changes(calls) == []


@needs_tools
def test_the_standalone_helper_is_checked_at_the_default_platform(tmp_path):
    """db is arm64 and shares its tag with the helper, which always runs at the
    default platform (amd64)."""
    result, calls = _restore(
        tmp_path, images=_held(**{HELPER: ARM64}), platforms={"db": ARM64}
    )
    assert result.returncode != 0
    assert f"{HELPER} is {ARM64}, needs {AMD64}" in result.stderr
    assert _changes(calls) == []


@needs_tools
def test_a_shared_tag_satisfying_every_pair_proceeds(tmp_path):
    result, calls = _restore(
        tmp_path,
        images=_held(**{BACKEND: ARM64}),
        platforms={"backend": ARM64, "broker": ARM64},
    )
    assert result.returncode == 0, result.stderr
    assert _changes(calls)


def _restored_with(calls: list) -> set:
    return {
        _profiles_of(c) for c in _compose_calls(calls, "down", "create", "up", "exec")
    }


@needs_tools
def test_explicit_proxy_does_not_start_an_unselected_maintenance_service(tmp_path):
    """relay is in proxy and maintenance; tool is in maintenance only. Selecting
    proxy runs relay but must not switch maintenance on."""
    held = _held(**{RELAY: AMD64})  # no tool image on the host
    result, calls = _restore(
        tmp_path,
        images=held,
        extra_services={**DUAL, **MAINTENANCE},
        env={"COMPOSE_PROFILES": "bundled,proxy"},
    )
    assert result.returncode == 0, result.stderr
    assert _restored_with(calls) == {("bundled", "proxy")}
    assert TOOL not in result.stderr


@needs_tools
def test_a_selected_maintenance_profile_is_preserved(tmp_path):
    held = _held(**{RELAY: AMD64, TOOL: AMD64})
    result, calls = _restore(
        tmp_path,
        images=held,
        extra_services={**DUAL, **MAINTENANCE},
        args=["--profile", "maintenance"],
    )
    assert result.returncode == 0, result.stderr
    assert _restored_with(calls) == {("bundled", "maintenance")}


@needs_tools
def test_the_maintenance_image_is_required_only_when_selected(tmp_path):
    held = _held(**{RELAY: AMD64})  # tool missing
    result, calls = _restore(
        tmp_path,
        images=held,
        extra_services=MAINTENANCE,
        env={"COMPOSE_PROFILES": "bundled,maintenance"},
    )
    assert result.returncode != 0
    assert TOOL in result.stderr
    assert _changes(calls) == []


@needs_tools
def test_an_existing_maintenance_only_service_is_restored_with_its_profile(tmp_path):
    held = _held(**{TOOL: AMD64})
    result, calls = _restore(
        tmp_path, images=held, extra_services=MAINTENANCE, existing=["tool", "db"]
    )
    assert result.returncode == 0, result.stderr
    assert _restored_with(calls) == {("bundled", "maintenance")}


@needs_tools
def test_an_existing_service_is_refused_when_its_profile_would_start_unselected_ones(
    tmp_path,
):
    """tool exists, but maintenance is shared with relay, which nobody selected
    and the target does not have: nothing is inferred, nothing is changed."""
    held = _held(**{RELAY: AMD64, TOOL: AMD64})
    result, calls = _restore(
        tmp_path,
        images=held,
        extra_services={**DUAL, **MAINTENANCE},
        existing=["tool"],
    )
    assert result.returncode != 0
    assert "'tool' cannot be restored without starting services" in result.stderr
    assert _changes(calls) == []


@needs_tools
def test_an_existing_dual_service_is_covered_by_the_profile_that_starts_only_what_exists(
    tmp_path,
):
    held = _held(**{RELAY: AMD64})
    result, calls = _restore(
        tmp_path,
        images=held,
        extra_services={**DUAL, **MAINTENANCE},
        existing=["relay", "caddy"],
    )
    assert result.returncode == 0, result.stderr
    assert _restored_with(calls) == {("bundled", "proxy")}


@needs_tools
@pytest.mark.parametrize(
    "fragment",
    [
        "config --services",
        "config --profiles",
        "--profile * config",
        "ps -a",
        "config --images",
        "version",
    ],
)
def test_a_failed_profile_query_stops_the_restore_before_any_change(fragment, tmp_path):
    result, calls = _restore(
        tmp_path,
        extra_services=MAINTENANCE,
        existing=["tool"],
        fail=[fragment],
    )
    assert result.returncode != 0, fragment
    assert "nothing was changed" in result.stderr or "cannot" in result.stderr
    assert _changes(calls) == []
