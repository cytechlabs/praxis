"""PRA-471: the pull request scan lane covers every image the release ships.

The OpenBao runtime is built from ``vault/Dockerfile.openbao-runtime`` and
published as its own image, so the lane that gates a change must build, gate,
report and describe it exactly as it does the backend and frontend images.
The workflow is read as text (the backend image carries no YAML parser).
"""

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
CI = REPO_ROOT / ".github" / "workflows" / "ci.yml"
IMAGES = ("backend", "frontend", "openbao")
RUNTIME_DOCKERFILE = "vault/Dockerfile.openbao-runtime"


def _job(name: str) -> str:
    lines = CI.read_text(encoding="utf-8").splitlines()
    start = lines.index(f"  {name}:")
    body = []
    for line in lines[start + 1 :]:
        if line.strip() and not line.startswith("    "):
            break
        body.append(line)
    return "\n".join(body)


def _steps(job: str) -> list:
    """Each step of a job as its own text block."""
    return re.split(r"\n(?=      - )", job)


def _step(job: str, *needles: str) -> str:
    matches = [s for s in _steps(job) if all(n in s for n in needles)]
    assert len(matches) == 1, (needles, len(matches))
    return matches[0]


def test_the_runtime_is_built_in_the_smoke_and_the_scan_lane():
    for job in ("docker-build", "security-scan"):
        assert f"docker build -f {RUNTIME_DOCKERFILE} " in _job(job), job
    scan = _job("security-scan")
    assert f"-f {RUNTIME_DOCKERFILE} -t praxis-openbao:scan vault/" in scan


@pytest.mark.parametrize("name", IMAGES)
def test_every_image_has_a_blocking_critical_gate(name):
    step = _step(_job("security-scan"), "Trivy gate", f"image-ref: praxis-{name}:scan")
    assert "severity: CRITICAL" in step
    assert "exit-code: '1'" in step
    assert "ignore-unfixed: true" in step
    assert "vuln-type: os,library" in step


def test_gates_are_exactly_one_per_image_with_the_same_pinned_action():
    scan = _job("security-scan")
    gates = [s for s in _steps(scan) if "name: Trivy gate" in s]
    assert len(gates) == len(IMAGES)
    actions = set(re.findall(r"uses: (aquasecurity/trivy-action@\S+)", scan))
    assert actions == {"aquasecurity/trivy-action@v0.36.0"}


@pytest.mark.parametrize("name", IMAGES)
def test_every_image_keeps_its_high_findings_unfixed_included(name):
    step = _step(
        _job("security-scan"), "Trivy report", f"image-ref: praxis-{name}:scan"
    )
    assert "severity: HIGH,CRITICAL" in step
    assert "ignore-unfixed: false" in step
    assert "format: json" in step
    assert f"output: trivy-high-{name}.json" in step
    # Recording never blocks, and it still runs when a gate has failed.
    assert "exit-code: '0'" in step
    assert "if: always()" in step


@pytest.mark.parametrize("name", IMAGES)
def test_every_image_is_described_and_retained(name):
    upload = _step(_job("security-scan"), "actions/upload-artifact")
    assert "if: always()" in upload
    for artifact in (
        f"sbom-{name}.cdx.json",
        f"trivy-{name}.sarif",
        f"trivy-high-{name}.json",
    ):
        assert f"            {artifact}\n" in upload, artifact
    assert f"output: sbom-{name}.cdx.json" in _job("security-scan")
    assert f"output: trivy-{name}.sarif" in _job("security-scan")


def test_the_gate_and_the_report_scan_the_same_image():
    scan = _job("security-scan")
    for name in IMAGES:
        build = scan.index(f"-t praxis-{name}:scan")
        assert build < scan.index(f"image-ref: praxis-{name}:scan")


def test_every_image_also_builds_on_a_native_arm64_runner():
    """The release ships linux/arm64, so a change that breaks that build has to
    fail the pull request, on a native runner rather than emulation."""
    arm = _job("docker-build-arm64")
    assert "runs-on: ubuntu-24.04-arm" in arm
    for dockerfile in (
        "backend/Dockerfile.prod",
        "frontend-next/Dockerfile.prod",
        RUNTIME_DOCKERFILE,
    ):
        assert f"docker build -f {dockerfile} " in arm, dockerfile
    assert "qemu" not in arm.lower()


def test_the_existing_amd64_build_check_keeps_its_name():
    """A matrix would have renamed the check and silently orphaned a required
    status entry."""
    amd = _job("docker-build")
    assert "name: Docker Build\n" in amd
    assert "matrix" not in amd
