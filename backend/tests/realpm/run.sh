#!/bin/sh
# Verify the discovery parsers, probes and install identity against real APT and
# DNF in disposable containers. Run from backend/ on a host with Docker:
#
#   PYTEST_IMAGE=<image with the backend test dependencies> \
#   DOCKER_NETWORK=<network that reaches the DATABASE_URL host> \
#   DATABASE_URL=... sh tests/realpm/run.sh
#
# Phase 1 builds a throwaway third-party repository inside debian:12 and
# rockylinux:9, records what the package managers print, and has the product
# parse it and build the install command. Phase 2 runs that exact command in
# a fresh container and checks what was installed. No container mounts the
# Docker socket or the working tree writable.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
backend=$(CDPATH='' cd -- "$here/../.." && pwd)
fx="$backend/tests/fixtures/third_party"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
: "${PYTEST_IMAGE:?set PYTEST_IMAGE}" "${DATABASE_URL:?set DATABASE_URL}"

pytest_run() { # phase
  docker run --rm ${DOCKER_NETWORK:+--network "$DOCKER_NETWORK"} \
    -e DATABASE_URL -e SECRET_KEY=dev-test-secret -e ENVIRONMENT=testing \
    -e PRAXIS_REAL_PM_DIR=/out --user "$(id -u):$(id -g)" -e HOME=/tmp/home \
    --mount "type=bind,src=$backend,dst=/source,readonly" \
    --mount "type=bind,src=$out,dst=/out" --entrypoint /bin/sh "$PYTEST_IMAGE" -ec '
      mkdir -p /tmp/home /tmp/work && cp -R /source /tmp/work/backend && cd /tmp/work/backend
      pip install -q --no-deps -e . 2>/dev/null || true
      exec pytest tests/realpm -q -k "$0" --tb=short -p no:cacheprovider' "$1"
}
guest() { # image script outfile [install-command]
  docker run --rm -e "PRODUCT_INSTALL=${4:-}" \
    --mount "type=bind,src=$fx,dst=/fx,readonly" "$1" sh "/fx/$2" > "$out/$3" 2>&1
}

guest debian:12 real_apt_environment.sh apt.out
guest rockylinux:9 real_rpm_environment.sh rpm.out
pytest_run phase1
guest debian:12 real_apt_environment.sh apt.final.out "$(cat "$out/apt.install")"
guest rockylinux:9 real_rpm_environment.sh rpm.final.out "$(cat "$out/rpm.install")"
pytest_run phase2
echo "real package manager verification passed"
