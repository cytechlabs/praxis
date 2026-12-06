"""PRA-471: one compatible paid wheel per platform image.

A paid release may carry one wheel per architecture. Each platform build leg
must bundle exactly the wheel its interpreter and architecture can install.
These tests drive ``scripts/select-paid-wheel.py`` with synthetic wheels whose
metadata is written locally, so nothing here contacts the private release or
claims the real wheel installs.
"""

import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SELECT = REPO_ROOT / "scripts" / "select-paid-wheel.py"
PUBLISH = REPO_ROOT / ".github" / "workflows" / "publish.yml"
BACKEND_DOCKERFILE = REPO_ROOT / "backend" / "Dockerfile.prod"

pytest.importorskip("packaging")


def _wheel(
    directory: Path,
    tag: str,
    version: str = "1.2.0",
    name: str = "praxis_ee",
    meta_name: str = "praxis-ee",
    meta_version: str = "",
    wheel_tags: tuple = (),
) -> Path:
    """A minimal wheel: file name tags plus the metadata pip reads."""
    path = directory / f"{name}-{version}-{tag}.whl"
    dist_info = f"{name}-{version}.dist-info"
    declared = wheel_tags or tuple(
        f"{py}-{abi}-{plat}"
        for py in tag.split("-")[0].split(".")
        for abi in tag.split("-")[1].split(".")
        for plat in tag.split("-")[2].split(".")
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            f"{dist_info}/METADATA",
            f"Metadata-Version: 2.1\nName: {meta_name}\nVersion: {meta_version or version}\n",
        )
        archive.writestr(
            f"{dist_info}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: synthetic\nRoot-Is-Purelib: false\n"
            + "".join(f"Tag: {t}\n" for t in declared),
        )
        archive.writestr(f"{name}/__init__.py", "")
    return path


def _select(
    tmp_path: Path,
    arch: str,
    python: str = "3.14",
    expected: str = "1.2.0",
    quiet: bool = False,
):
    return subprocess.run(
        [
            sys.executable,
            "-I",
            str(SELECT),
            "--source",
            str(tmp_path / "staging"),
            "--dest",
            str(tmp_path / f"out-{arch}"),
            "--arch",
            arch,
            "--python",
            python,
            "--expected-version",
            expected,
            *(["--quiet"] if quiet else []),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.fixture
def staging(tmp_path):
    (tmp_path / "staging").mkdir()
    return tmp_path / "staging"


def _copied(tmp_path: Path, arch: str) -> list:
    out = tmp_path / f"out-{arch}"
    return sorted(p.name for p in out.glob("*.whl")) if out.exists() else []


def test_one_wheel_per_architecture_in_the_same_release(tmp_path, staging):
    """Each leg takes its own architecture's wheel and nothing else."""
    x86 = _wheel(staging, "cp314-cp314-manylinux_2_28_x86_64")
    arm = _wheel(staging, "cp314-cp314-manylinux_2_28_aarch64")
    result = _select(tmp_path, "amd64")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == x86.name
    assert _copied(tmp_path, "amd64") == [x86.name]

    result = _select(tmp_path, "arm64")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == arm.name
    assert _copied(tmp_path, "arm64") == [arm.name]


def test_a_pure_python_wheel_serves_both_architectures(tmp_path, staging):
    wheel = _wheel(staging, "py3-none-any")
    for arch in ("amd64", "arm64"):
        result = _select(tmp_path, arch)
        assert result.returncode == 0, result.stderr
        assert _copied(tmp_path, arch) == [wheel.name]


def test_a_native_wheel_is_preferred_over_the_pure_one(tmp_path, staging):
    _wheel(staging, "py3-none-any")
    native = _wheel(staging, "cp314-cp314-manylinux_2_17_aarch64")
    result = _select(tmp_path, "arm64")
    assert result.returncode == 0, result.stderr
    assert _copied(tmp_path, "arm64") == [native.name]


def test_a_stable_abi_wheel_built_for_an_older_python_is_compatible(tmp_path, staging):
    wheel = _wheel(staging, "cp312-abi3-manylinux2014_x86_64")
    result = _select(tmp_path, "amd64")
    assert result.returncode == 0, result.stderr
    assert _copied(tmp_path, "amd64") == [wheel.name]


@pytest.mark.parametrize(
    "arch,tag",
    [
        ("arm64", "cp314-cp314-manylinux_2_28_x86_64"),
        ("amd64", "cp314-cp314-manylinux_2_28_aarch64"),
        ("amd64", "cp313-cp313-manylinux_2_28_x86_64"),
        ("amd64", "cp314-cp314-musllinux_1_2_x86_64"),
        ("amd64", "cp314-cp314-manylinux_2_39_x86_64"),
        ("amd64", "cp314-cp314-win_amd64"),
    ],
    ids=[
        "x86-wheel-on-arm",
        "arm-wheel-on-amd",
        "wrong-interpreter",
        "musl",
        "glibc-too-new",
        "other-os",
    ],
)
def test_no_compatible_wheel_stops_the_leg_and_copies_nothing(
    tmp_path, staging, arch, tag
):
    _wheel(staging, tag)
    result = _select(tmp_path, arch)
    assert result.returncode == 1
    assert "no wheel" in result.stderr
    assert _copied(tmp_path, arch) == []


def test_two_equally_good_wheels_are_refused(tmp_path, staging):
    """Two builds of one version for the same tag: choosing would be a guess."""
    tags = ("cp314-cp314-manylinux_2_28_x86_64",)
    _wheel(staging, "1-" + tags[0], wheel_tags=tags)
    _wheel(staging, "2-" + tags[0], wheel_tags=tags)
    result = _select(tmp_path, "amd64")
    assert result.returncode == 1
    assert "equally compatible" in result.stderr
    assert _copied(tmp_path, "amd64") == []


def test_a_mixed_version_release_is_refused_on_every_leg(tmp_path, staging):
    """The x86 wheel is the pinned version and the arm wheel is another. Both
    legs must refuse, including the one whose own wheel is correct, so the two
    images of one index can never carry different paid builds."""
    _wheel(staging, "cp314-cp314-manylinux_2_28_x86_64", version="1.2.0")
    _wheel(staging, "cp314-cp314-manylinux_2_28_aarch64", version="1.3.0")
    for arch in ("amd64", "arm64"):
        result = _select(tmp_path, arch)
        assert result.returncode == 1, arch
        assert "pinned release" in result.stderr, arch
        assert _copied(tmp_path, arch) == [], arch


def test_the_preflight_checks_every_architecture_and_copies_nothing(tmp_path, staging):
    _wheel(staging, "cp314-cp314-manylinux_2_28_x86_64")
    _wheel(staging, "cp314-cp314-manylinux_2_28_aarch64")
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SELECT),
            "--source",
            str(staging),
            "--check-all-arches",
            "--expected-version",
            "1.2.0",
            "--quiet",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"
    assert not list(tmp_path.glob("out-*"))


@pytest.mark.parametrize("missing", ["x86_64", "aarch64"])
def test_the_preflight_refuses_a_release_missing_an_architecture(
    tmp_path, staging, missing
):
    present = "aarch64" if missing == "x86_64" else "x86_64"
    _wheel(staging, f"cp314-cp314-manylinux_2_28_{present}")
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SELECT),
            "--source",
            str(staging),
            "--check-all-arches",
            "--expected-version",
            "1.2.0",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 1
    assert "no wheel" in result.stderr


def test_quiet_mode_withholds_names_versions_and_paths(tmp_path, staging):
    """Public logs must not carry the private wheel's name or version."""
    wheel = _wheel(staging, "cp314-cp314-manylinux_2_28_x86_64", version="7.8.9")
    result = _select(tmp_path, "amd64", expected="1.2.0", quiet=True)
    assert result.returncode == 1
    output = result.stdout + result.stderr
    assert "version-drift" in output
    for private in (wheel.name, "7.8.9", "praxis_ee", str(tmp_path)):
        assert private not in output
    ok = _select(tmp_path, "arm64", expected="7.8.9", quiet=True)
    assert ok.returncode == 1  # no arm wheel
    assert "praxis_ee" not in ok.stdout + ok.stderr


def test_an_invalid_expected_version_is_refused(tmp_path, staging):
    _wheel(staging, "py3-none-any")
    result = _select(tmp_path, "amd64", expected="not a version")
    assert result.returncode == 1
    assert "usage" in result.stderr or "expected-version" in result.stderr


def test_a_renamed_wheel_is_caught_by_its_own_metadata(tmp_path, staging):
    """An arm wheel renamed to look like an x86 one is not trusted."""
    _wheel(
        staging,
        "cp314-cp314-manylinux_2_28_x86_64",
        wheel_tags=("cp314-cp314-manylinux_2_28_aarch64",),
    )
    result = _select(tmp_path, "amd64")
    assert result.returncode == 1
    assert "disagree" in result.stderr


def test_a_wheel_for_another_distribution_is_refused(tmp_path, staging):
    _wheel(staging, "py3-none-any", meta_name="something-else")
    result = _select(tmp_path, "amd64")
    assert result.returncode == 1
    assert "expected 'praxis-ee'" in result.stderr


def test_a_version_that_disagrees_with_the_file_name_is_refused(tmp_path, staging):
    _wheel(staging, "py3-none-any", meta_version="9.9.9")
    result = _select(tmp_path, "amd64")
    assert result.returncode == 1
    assert "disagrees" in result.stderr


def test_a_file_that_is_not_a_wheel_is_refused(tmp_path, staging):
    (staging / "praxis_ee-1.2.0-py3-none-any.whl").write_text("nope", encoding="utf-8")
    result = _select(tmp_path, "amd64")
    assert result.returncode == 1
    assert "not a readable wheel" in result.stderr


def test_an_empty_source_is_refused(tmp_path, staging):
    result = _select(tmp_path, "amd64")
    assert result.returncode == 1
    assert "no wheel" in result.stderr


def test_a_destination_that_already_holds_a_wheel_is_refused(tmp_path, staging):
    wheel = _wheel(staging, "py3-none-any")
    (tmp_path / "out-amd64").mkdir()
    (tmp_path / "out-amd64" / "praxis_ee-0.1.0-py3-none-any.whl").write_text("x")
    result = _select(tmp_path, "amd64")
    assert result.returncode == 1
    assert "already holds" in result.stderr
    assert wheel.name not in _copied(tmp_path, "amd64")


def test_the_selector_targets_the_interpreter_the_image_runs():
    """The wheel is chosen for the same Python the backend image installs it
    into, so a base-image bump has to move both."""
    base = re.search(
        r"^FROM python:(\d+\.\d+)", BACKEND_DOCKERFILE.read_text(), re.MULTILINE
    )
    assert base
    workflow = PUBLISH.read_text(encoding="utf-8")
    fetch = workflow.split("- name: Fetch paid capability wheel", 1)[1]
    call = fetch.split("scripts/select-paid-wheel.py", 1)[1].split("\n\n", 1)[0]
    assert f"--python {base.group(1)}" in call
    assert '--arch "${{ matrix.arch }}"' in call
    assert '--expected-version "$PAID_VERSION"' in call
    assert "--dest backend/ee-wheels" in call
    # Only the selected wheel reaches the Docker build context.
    assert "--source ee-staging" in call
    assert "--dir ee-staging" in workflow
    assert "--dir backend/ee-wheels" not in workflow


def test_attestation_levels_are_passed_to_the_index_builder():
    workflow = PUBLISH.read_text(encoding="utf-8")
    assert "--index-attestations 'provenance'" in workflow
    assert "--platform-attestations 'provenance,sbom'" in workflow
    assert "--attestations '" not in workflow
