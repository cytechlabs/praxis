#!/bin/sh
# Disposable installation smoke for the GitLab pilot. Installs the official
# gitlab-ce Linux package into a throwaway container, runs the read-only checks
# the product builds before an update, upgrades with the exact pinned command the
# product builds, runs the verification checks, and leaves what the host printed
# for tests/realpm/test_pra462_gitlab_installation.py to judge. Nothing mounts
# the Docker socket, and the source tree is mounted read-only.
#
#   PYTEST_IMAGE=<image with the backend test dependencies> \
#   [GITLAB_OLD=17.5.1-ce.0 GITLAB_NEW=17.5.4-ce.0 GITLAB_SMOKE_MEMORY=7g] \
#   OUT=<empty directory> sh tests/realpm/gitlab_installation.sh
#
# The package is about 1.3 GB per release and the instance needs several GB of
# memory and some minutes to configure. The container is removed on exit.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
backend=$(CDPATH='' cd -- "$here/../.." && pwd)
: "${PYTEST_IMAGE:?set PYTEST_IMAGE}" "${OUT:?set OUT to an empty directory}"
old=${GITLAB_OLD:-17.5.1-ce.0}
new=${GITLAB_NEW:-17.5.4-ce.0}
mem=${GITLAB_SMOKE_MEMORY:-7g}
name=praxis-gitlab-smoke-$$
local=praxis-gitlab-smoke-local-$$
trap 'docker rm -f "$name" "$local" >/dev/null 2>&1 || true' EXIT
mkdir -p "$OUT"

echo "== dump the commands the product builds"
docker run --rm -i --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
  -e DATABASE_URL=postgresql://x:x@localhost/x -e SECRET_KEY=dev-test-secret -e ENVIRONMENT=testing \
  -e PYTHONPATH=/source --mount "type=bind,src=$backend,dst=/source,readonly" \
  --mount "type=bind,src=$OUT,dst=/out" --entrypoint python "$PYTEST_IMAGE" - "$new" <<'PY'
import sys
from app.services import application_mapping_service as m
from app.services import gitlab_update_service as g
from app.services.patch_execution_dispatch_service import build_apt_command

cfg = g.config(m.get_mapping("gitlab"))
for i, argv in enumerate(g.pre_install_argvs(cfg)):
    open(f"/out/pre.{i}.sh", "w").write(argv[2])
for i, argv in enumerate(g.verification_argvs(cfg, manager="apt", name="gitlab-ce")):
    open(f"/out/verify.{i}.sh", "w").write(argv[2])
from app.services.update_origin_service import apt_policy_plan

from app.services.package_service import PKG_COMMANDS

batches, _unqueried = apt_policy_plan([("gitlab-ce", "amd64")])
open("/out/aptpolicy.sh", "w").write(batches[0][0])
open("/out/inventory.sh", "w").write(PKG_COMMANDS["apt"]["list_installed"])
open("/out/install.sh", "w").write(" ".join(build_apt_command([("gitlab-ce:amd64", sys.argv[1])])))
PY

for f in pre.0.sh pre.1.sh pre.2.sh pre.3.sh pre.4.sh verify.0.sh verify.1.sh verify.2.sh verify.3.sh verify.4.sh aptpolicy.sh inventory.sh install.sh; do
  [ -s "$OUT/$f" ] || { echo "the product produced no $f" >&2; exit 1; }
done

guest() { docker exec -i "$name" sh -ec "$1"; }

# Run the product's own pre-install commands on the host and judge what they
# printed with the product's evaluation. Prints the blockers; fails if any.
record_pre() { # prefix
  for i in 0 1 2 3 4; do
    docker exec -i "$name" sh -c "$(cat "$OUT/pre.$i.sh")" > "$OUT/$1.$i.out" 2>&1 || echo "exit $?" >> "$OUT/$1.$i.exit"
  done
}
gate() { # prefix installed-version
  docker run --rm -i --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
    -e DATABASE_URL=postgresql://x:x@localhost/x -e SECRET_KEY=dev-test-secret -e ENVIRONMENT=testing \
    -e PYTHONPATH=/source --mount "type=bind,src=$backend,dst=/source,readonly" \
    --mount "type=bind,src=$OUT,dst=/out" --entrypoint python "$PYTEST_IMAGE" - "$1" "$2" <<'PY'
import json
import sys

from app.services import application_mapping_service as m
from app.services import gitlab_update_service as g

prefix, installed = sys.argv[1], sys.argv[2]
cfg = g.config(m.get_mapping("gitlab"))
outputs = [open(f"/out/{prefix}.{i}.out", encoding="utf-8").read() for i in range(5)]
blockers = g.evaluate_pre_install(
    cfg, outputs, installed_version=installed, manager="apt", name="gitlab-ce"
)
json.dump(blockers, open(f"/out/{prefix}.blockers.json", "w"), indent=1)
for b in blockers:
    print(" -", b["code"], b["message"])
sys.exit(1 if blockers else 0)
PY
}

echo "== start the disposable container"
docker run -d --name "$name" --memory "$mem" debian:12 sleep infinity >/dev/null
guest 'export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq ca-certificates curl gnupg perl procps tzdata >/dev/null
install -d /usr/share/keyrings
curl -fsSL https://packages.gitlab.com/gitlab/gitlab-ce/gpgkey | gpg --dearmor > /usr/share/keyrings/gitlab_gitlab-ce-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/gitlab_gitlab-ce-archive-keyring.gpg] https://packages.gitlab.com/gitlab/gitlab-ce/debian/ bookworm main" > /etc/apt/sources.list.d/gitlab_gitlab-ce.list
apt-get update -qq >/dev/null'

# The package's own post-install step waits for the service supervisor, so it
# is started as soon as the package has unpacked it.
docker exec -d "$name" sh -c 'until [ -x /opt/gitlab/embedded/bin/runsvdir-start ]; do sleep 2; done; exec /opt/gitlab/embedded/bin/runsvdir-start'

echo "== install $old with automatic configuration deferred"
guest "export DEBIAN_FRONTEND=noninteractive
mkdir -p /etc/gitlab && touch /etc/gitlab/skip-auto-reconfigure
cat > /etc/gitlab/gitlab.rb <<'RB'
external_url 'http://localhost'
package['modify_kernel_parameters'] = false
puma['worker_processes'] = 0
sidekiq['concurrency'] = 5
prometheus_monitoring['enable'] = false
gitlab_kas['enable'] = false
RB
apt-get install -y -qq gitlab-ce=$old >/dev/null"

echo "== configure"
guest 'gitlab-ctl reconfigure >/tmp/reconfigure.log 2>&1 || { tail -30 /tmp/reconfigure.log; exit 1; }'

wait_ready() { guest 'i=0; until [ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 15 http://127.0.0.1/-/readiness)" = 200 ]; do i=$((i+1)); [ $i -gt 90 ] && exit 1; sleep 10; done'; }
wait_ready

echo "== make a data backup and a configuration backup the way the vendor documents"
guest 'gitlab-backup create >/tmp/backup.log 2>&1 || { tail -20 /tmp/backup.log; exit 1; }; gitlab-ctl backup-etc >/dev/null'
guest 'ls -l /var/opt/gitlab/backups /etc/gitlab/config_backup' > "$OUT/backups.listing"

guest 'gitlab-ctl status' > "$OUT/status.old.raw" || true
guest 'cat /opt/gitlab/embedded/service/gitlab-rails/VERSION' > "$OUT/version.old"
guest 'dpkg-query -W -f="\${Version}\n" gitlab-ce' > "$OUT/installed.old"
# What the scan's own inventory command prints, and its exit status, on the host
# before the upgrade; then again with the real dpkg-query unable to read its
# database (a real producer failure, which must be the command's failure).
rc=0
docker exec -i "$name" sh -c "$(cat "$OUT/inventory.sh")" > "$OUT/inventory.old.out" 2>&1 || rc=$?
echo "$rc" > "$OUT/inventory.old.rc"
# A status file dpkg-query cannot parse: it prints diagnostics and fails.
docker exec -i "$name" sh -c 'mkdir -p /tmp/baddb/info /tmp/baddb/updates && cat > /tmp/baddb/status' <<'STATUS'
Package: curl
Status: install ok installed
Architecture: amd64
Version: 7.88.1-10
Maintainer: x <x@example.com>
Description: d

Package: gitlab-ce
Status: install ok installed
Architecture: amd64
Version: 17.5.1-ce.0
broken-field-line
STATUS
rc=0
docker exec -e DPKG_ADMINDIR=/tmp/baddb -i "$name" sh -c "$(cat "$OUT/inventory.sh")" > "$OUT/inventory.broken.out" 2>&1 || rc=$?
echo "$rc" > "$OUT/inventory.broken.rc"
# A stanza that parses but lacks fields: it warns, exits zero and still lists.
docker exec -i "$name" sh -c 'mkdir -p /tmp/warndb/info /tmp/warndb/updates && cat > /tmp/warndb/status' <<'STATUS'
Package: curl
Status: install ok installed
Architecture: amd64
Version: 7.88.1-10
Maintainer: x <x@example.com>
Description: d

Package: gitlab-ce
Status: install ok installed
Architecture: amd64
Version: 17.5.1-ce.0
STATUS
rc=0
docker exec -e DPKG_ADMINDIR=/tmp/warndb -i "$name" sh -c "$(cat "$OUT/inventory.sh")" > "$OUT/inventory.warning.out" 2>&1 || rc=$?
echo "$rc" > "$OUT/inventory.warning.rc"
# A database directory dpkg-query cannot find: it prints nothing and exits zero.
rc=0
docker exec -e DPKG_ADMINDIR=/nonexistent -i "$name" sh -c "$(cat "$OUT/inventory.sh")" > "$OUT/inventory.empty.out" 2>&1 || rc=$?
echo "$rc" > "$OUT/inventory.empty.rc"

echo "== gate the upgrade on the product's own prerequisite checks"
# Background migrations right after the first configuration can take minutes, so
# the checks are repeated until the host confirms every prerequisite. The upgrade
# is never started while any check still reports a blocker.
passed=0
for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do
  record_pre pre
  if gate pre "$(cat "$OUT/installed.old")"; then passed=1; break; fi
  echo "prerequisites not yet confirmed (attempt $attempt); waiting"
  sleep 30
done
[ "$passed" = 1 ] || { echo "the prerequisite checks never passed; the upgrade was not attempted" >&2; exit 1; }
[ "$(cat "$OUT/pre.2.out")" = "PRAXIS_QUERY_OK" ] || { echo "background migrations were not confirmed finished" >&2; exit 1; }

echo "== record APT's listing as the governed dispatch sees it just before the upgrade"
# The dispatch accepts a candidate only when APT's own Candidate is the selected
# revision, so the target is pinned for the listing and the pin is removed again.
guest "printf 'Package: gitlab-ce\\nPin: version $new\\nPin-Priority: 1001\\n' > /etc/apt/preferences.d/praxis-smoke-pin"
docker exec -i "$name" sh -c "$(cat "$OUT/aptpolicy.sh")" > "$OUT/aptpolicy.pre.out" 2>&1 || echo "exit $?" >> "$OUT/aptpolicy.pre.exit"
guest 'rm -f /etc/apt/preferences.d/praxis-smoke-pin'

echo "== upgrade with the exact pinned command the product builds"
guest 'rm -f /etc/gitlab/skip-auto-reconfigure'
guest "export DEBIAN_FRONTEND=noninteractive; $(cat "$OUT/install.sh") >/tmp/upgrade.log 2>&1 || { tail -30 /tmp/upgrade.log; exit 1; }"
wait_ready
guest 'dpkg-query -W -f="\${Version}\n" gitlab-ce' > "$OUT/installed.new"
rc=0
docker exec -i "$name" sh -c "$(cat "$OUT/inventory.sh")" > "$OUT/inventory.new.out" 2>&1 || rc=$?
echo "$rc" > "$OUT/inventory.new.rc"
# A package the host holds is still installed: dpkg prints "hold ok installed".
guest 'apt-mark hold zlib1g >/dev/null'
rc=0
docker exec -i "$name" sh -c "$(cat "$OUT/inventory.sh")" > "$OUT/inventory.held.out" 2>&1 || rc=$?
echo "$rc" > "$OUT/inventory.held.rc"
guest 'apt-mark unhold zlib1g >/dev/null'
guest 'cat /opt/gitlab/embedded/service/gitlab-rails/VERSION' > "$OUT/version.new"

echo "== record what the host prints for the verification checks"
for i in 0 1 2 3 4; do
  docker exec -i "$name" sh -c "$(cat "$OUT/verify.$i.sh")" > "$OUT/verify.$i.out" 2>&1 || echo "exit $?" >> "$OUT/verify.$i.exit"
done

echo "== record APT's listing for the installed package, with the command the scan runs"
docker exec -i "$name" sh -c "$(cat "$OUT/aptpolicy.sh")" > "$OUT/aptpolicy.out" 2>&1 || echo "exit $?" >> "$OUT/aptpolicy.exit"

echo "== stop a service and record the verification and pre-install checks again"
guest 'gitlab-ctl stop puma >/dev/null'
for i in 0 1 2 3 4; do
  docker exec -i "$name" sh -c "$(cat "$OUT/verify.$i.sh")" > "$OUT/verify_down.$i.out" 2>&1 || true
done
record_pre pre_down
guest 'gitlab-ctl status' > "$OUT/status.down.raw" || true
echo "== a package built locally under the official version string, on a second host"
# Nothing here comes from the vendor: a stand-in package carries the same name,
# version and architecture, on a host that lists the official repository.
docker run -d --name "$local" debian:12 sleep infinity >/dev/null
lguest() { docker exec -i "$local" sh -ec "$1"; }
lguest 'export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq ca-certificates curl gnupg >/dev/null
install -d /usr/share/keyrings
curl -fsSL https://packages.gitlab.com/gitlab/gitlab-ce/gpgkey | gpg --dearmor > /usr/share/keyrings/gitlab_gitlab-ce-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/gitlab_gitlab-ce-archive-keyring.gpg] https://packages.gitlab.com/gitlab/gitlab-ce/debian/ bookworm main" > /etc/apt/sources.list.d/gitlab_gitlab-ce.list
apt-get update -qq >/dev/null'
lguest "mkdir -p /tmp/pkg/DEBIAN
printf 'Package: gitlab-ce\\nVersion: $new\\nArchitecture: amd64\\nMaintainer: local <local@localhost>\\nDescription: locally built stand-in\\n' > /tmp/pkg/DEBIAN/control
dpkg-deb --build /tmp/pkg /tmp/gitlab-ce-local.deb >/dev/null
dpkg -i /tmp/gitlab-ce-local.deb >/dev/null"
rc=0
docker exec -i "$local" sh -c "$(cat "$OUT/inventory.sh")" > "$OUT/local.inventory.out" 2>&1 || rc=$?
echo "$rc" > "$OUT/local.inventory.rc"
docker exec -i "$local" sh -c "$(cat "$OUT/aptpolicy.sh")" > "$OUT/local.aptpolicy.out" 2>&1 || echo "exit $?" >> "$OUT/local.aptpolicy.exit"
echo "gitlab installation smoke recorded in $OUT"
