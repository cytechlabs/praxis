#!/bin/sh
# Disposable installation smoke for the Grafana pilot. Installs a Grafana server
# package from the vendor's stable APT or RPM repository into a throwaway systemd
# container, lists its files against the authenticated official artifact (and
# again with one file changed), runs the read-only checks the product builds
# before an update, takes the documented backups, upgrades with the exact pinned command the product
# builds, runs the verification checks, stops the service, and leaves what the
# host printed for tests/realpm/test_pra463_grafana_installation.py to judge.
# Nothing mounts the Docker socket, and the source tree is mounted read-only.
#
#   PYTEST_IMAGE=<image with the backend test dependencies> \
#   [GRAFANA_FAMILY=apt|rpm] [GRAFANA_PACKAGE=grafana|grafana-enterprise] \
#   [GRAFANA_OLD=... GRAFANA_NEW=... GRAFANA_PIN='11.6.14*'] \
#   OUT=<empty directory> sh tests/realpm/grafana_installation.sh
#
# The container runs systemd with a private writable cgroup namespace and may
# trace its own processes, which is what root has on an ordinary host and is
# needed to read the service's environment. The container and image are removed
# on exit.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
backend=$(CDPATH='' cd -- "$here/../.." && pwd)
: "${PYTEST_IMAGE:?set PYTEST_IMAGE}" "${OUT:?set OUT to an empty directory}"
family=${GRAFANA_FAMILY:-apt}
package=${GRAFANA_PACKAGE:-grafana}
pin=${GRAFANA_PIN:-11.6.14\*}
case $family in
apt) old=${GRAFANA_OLD:-11.6.14}; new=${GRAFANA_NEW:-11.6.14-04}; last=5 ;;
rpm) old=${GRAFANA_OLD:-11.6.14-1}; new=${GRAFANA_NEW:-11.6.14^security_04-1}; last=6 ;;
*) echo "GRAFANA_FAMILY must be apt or rpm" >&2; exit 2 ;;
esac
name=praxis-grafana-smoke-$$
image=praxis-grafana-smoke-image-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; docker rmi "$image" >/dev/null 2>&1 || true' EXIT
mkdir -p "$OUT"

product() { # python-arguments, with the program on stdin
  docker run --rm -i --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
    -e DATABASE_URL=postgresql://x:x@localhost/x -e SECRET_KEY=dev-test-secret -e ENVIRONMENT=testing \
    -e PYTHONPATH=/source --mount "type=bind,src=$backend,dst=/source,readonly" \
    --mount "type=bind,src=$OUT,dst=/out" --entrypoint python "$PYTEST_IMAGE" - "$@"
}

echo "== dump the commands the product builds"
product "$package" "$new" "$family" "$old" <<'PY'
import shlex
import sys

from app.services import application_mapping_service as m
from app.services import grafana_update_service as g
from app.services import third_party_update_service as t
from app.services.package_service import PKG_COMMANDS
from app.services.patch_execution_dispatch_service import (
    build_apt_command,
    build_dnf_command,
)
from app.services.update_origin_service import apt_policy_plan

package, new, family, old = sys.argv[1:5]
candidate = {
    "name": package,
    "architecture": "x86_64" if family == "rpm" else "amd64",
    "installed_version": old,
    "installed_epoch": 0 if family == "rpm" else None,
    "offered_version": new,
    "offered_epoch": 0 if family == "rpm" else None,
}


def write(name, text):
    with open(f"/out/{name}.sh", "w", encoding="utf-8") as handle:
        handle.write(text)


cfg = g.config(m.get_mapping("grafana"))
# The artifact listings, each built from the vendor's authenticated artifact.
for which, revision in (("old", old), ("new", new)):
    comparison = g.ArtifactCheck(
        cfg,
        manager=family,
        name=package,
        version=revision,
        epoch=0 if family == "rpm" else None,
        architecture=candidate["architecture"],
    )
    if comparison.argv is None:
        sys.exit(comparison.problem)
    write(f"artifact.{which}", comparison.argv[2])
for i, argv in enumerate(
    g.pre_install_argvs(cfg, manager=family, candidate=candidate)
):
    write(f"pre.{i}", argv[2])
for i, argv in enumerate(g.verification_argvs(cfg, manager=family, name=package)):
    write(f"verify.{i}", argv[2])
if family == "apt":
    batches, _unqueried = apt_policy_plan([(package, "amd64")])
    write("aptpolicy", batches[0][0])
    write("inventory", PKG_COMMANDS["apt"]["list_installed"])
    write("install", " ".join(build_apt_command([(f"{package}:amd64", new)])))
else:
    snapshot = {
        "package_manager": "rpm",
        "package_architecture": "x86_64",
        "offered_architecture": "x86_64",
        "mapping_id": "grafana",
        "installed_version": old,
        "installed_epoch": 0,
        "offered_version": new,
        "offered_epoch": 0,
    }
    for i, argv in enumerate(t.probe_argvs("rpm", package, snapshot)):
        write(f"probe.{i}", shlex.join(argv))
    write("inventory", PKG_COMMANDS["dnf"]["list_installed"])
    write("updates", PKG_COMMANDS["dnf"]["check_updates"])
    # The installed-origin query the scan issues; the judging test compares it.
    write(
        "origin",
        "dnf -q repoquery --installed --qf "
        "'%{name}\\t%{arch}\\t%{epoch}:%{version}-%{release}\\t%{from_repo}\\n' "
        "2>/dev/null",
    )
    spec = t.install_spec("rpm", package, new, snapshot)
    write("install", shlex.join(build_dnf_command([spec])))
PY

pre_ids=$(seq 0 "$last")
for f in $(for i in $pre_ids; do echo "pre.$i"; done) artifact.old artifact.new verify.0 verify.1 verify.2 verify.3 inventory install; do
  [ -s "$OUT/$f.sh" ] || { echo "the product produced no $f.sh" >&2; exit 1; }
done

echo "== build the disposable host image"
if [ "$family" = apt ]; then
  docker build -q -t "$image" - >/dev/null <<'DOCKERFILE'
FROM debian:12-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv ca-certificates wget curl procps sqlite3 && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /etc/apt/keyrings && wget -q -O /etc/apt/keyrings/grafana.asc https://apt.grafana.com/gpg-full.key && echo "deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main" > /etc/apt/sources.list.d/grafana.list
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKERFILE
else
  docker build -q -t "$image" - >/dev/null <<'DOCKERFILE'
FROM almalinux:9
RUN dnf -y install systemd sqlite procps-ng tar gzip createrepo_c dnf-plugins-core && dnf clean all
RUN printf '%s\n' '[grafana]' 'name=grafana' 'baseurl=https://rpm.grafana.com' 'repo_gpgcheck=1' 'enabled=1' 'gpgcheck=1' 'gpgkey=https://rpm.grafana.com/gpg.key' 'sslverify=1' 'sslcacert=/etc/pki/tls/certs/ca-bundle.crt' > /etc/yum.repos.d/grafana.repo && rpm --import https://rpm.grafana.com/gpg.key
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/sbin/init"]
DOCKERFILE
fi

docker run -d --name "$name" --security-opt writable-cgroups=true --cgroupns=private \
  --cap-add SYS_PTRACE --tmpfs /run --tmpfs /run/lock "$image" >/dev/null

guest() { docker exec -i "$name" sh -ec "$1"; }
# Run one recorded product command on the host, keeping its output and any
# non-zero exit status.
record() { # command-name output-name
  docker exec -i "$name" sh -c "$(cat "$OUT/$1.sh")" > "$OUT/$2.out" 2>"$OUT/$2.err" || echo "exit $?" > "$OUT/$2.exit"
}

# Run the product's own pre-install commands on the host.
record_pre() { # prefix
  for i in $pre_ids; do record "pre.$i" "$1.$i"; done
}
# Judge what they printed with the product's evaluation. Prints the blockers and
# fails if there are any.
gate() { # prefix
  product "$1" "$old" "$new" "$package" "$family" <<'PY'
import json
import sys

from app.services import application_mapping_service as m
from app.services import grafana_update_service as g

prefix, installed, offered, package, family = sys.argv[1:6]
cfg = g.config(m.get_mapping("grafana"))
count = 7 if family == "rpm" else 6
outputs = [open(f"/out/{prefix}.{i}.out", encoding="utf-8").read() for i in range(count)]
blockers = g.evaluate_pre_install(
    cfg, outputs, installed_version=installed, manager=family, name=package,
    offered_version=offered,
)
with open(f"/out/{prefix}.blockers.json", "w", encoding="utf-8") as handle:
    json.dump(blockers, handle, indent=1)
for b in blockers:
    print(" -", b["code"], b["message"])
sys.exit(1 if blockers else 0)
PY
}
# Judge an artifact listing the host printed with the product's comparison,
# against the artifact authenticated again. Fails unless the state is the one
# expected.
compare() { # listing-output revision expected-status
  product "$1" "$2" "$3" "$package" "$family" <<'PY'
import sys

from app.services import application_mapping_service as m
from app.services import grafana_update_service as g

listing, revision, expected, package, family = sys.argv[1:6]
comparison = g.ArtifactCheck(
    g.config(m.get_mapping("grafana")),
    manager=family,
    name=package,
    version=revision,
    epoch=0 if family == "rpm" else None,
    architecture="x86_64" if family == "rpm" else "amd64",
)
with open(f"/out/{listing}.out", encoding="utf-8") as handle:
    check, _facts = comparison.judge(handle.read())
print(" -", check["status"], check["detail"])
sys.exit(0 if check["status"] == expected else 1)
PY
}
record_verify() { # prefix
  for i in 0 1 2 3; do record "verify.$i" "$1.$i"; done
}
# What a scan and the dispatch probes read about the installed and offered
# package.
record_listing() { # suffix
  record inventory "inventory.$1"
  if [ "$family" = apt ]; then
    record aptpolicy "aptpolicy.$1"
  else
    record updates "updates.$1"
    record origin "origin.$1"
    for i in 0 1 2; do record "probe.$i" "probe.$i.$1"; done
  fi
}
installed_revision() {
  if [ "$family" = apt ]; then
    guest "dpkg-query -W -f='\${Version}\n' $package"
  else
    guest "rpm -q --qf '%{VERSION}-%{RELEASE}\n' $package"
  fi
}
wait_healthy() { guest 'i=0; until [ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 http://127.0.0.1:3000/api/health)" = 200 ]; do i=$((i+1)); [ $i -gt 60 ] && exit 1; sleep 3; done'; }

guest 'i=0; until systemctl show -p Version >/dev/null 2>&1; do i=$((i+1)); [ $i -gt 30 ] && exit 1; sleep 1; done'

echo "== install $package $old from the vendor's stable repository"
if [ "$family" = apt ]; then
  guest "apt-get update -qq >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $package=$old >/dev/null"
else
  guest "dnf -q -y install '$package-0:$old' >/dev/null"
fi
guest 'systemctl daemon-reload; systemctl enable --now grafana-server >/dev/null 2>&1'
wait_healthy
echo "$package" > "$OUT/installed.package"
echo "$family" > "$OUT/installed.family"
installed_revision > "$OUT/installed.old"
guest 'cat /usr/share/grafana/VERSION; echo' > "$OUT/version.old"
sleep 20 # background plugin installation of a first start
guest 'ls /var/lib/grafana/plugins 2>/dev/null || true' > "$OUT/plugins.listing"

echo "== the installed files are the official artifact's, and one changed file shows"
record artifact.old artifact.old
compare artifact.old "$old" pass
guest 'cp -p /usr/share/grafana/conf/defaults.ini /tmp/defaults.ini.keep; echo "; changed" >> /usr/share/grafana/conf/defaults.ini'
record artifact.old artifact.modified
compare artifact.modified "$old" fail
guest 'cp -p /tmp/defaults.ini.keep /usr/share/grafana/conf/defaults.ini'

echo "== what the package manager offers without and with the series pin"
if [ "$family" = apt ]; then
  record aptpolicy aptpolicy.unpinned
  guest "printf 'Package: grafana grafana-enterprise\\nPin: version $pin\\nPin-Priority: 900\\n' > /etc/apt/preferences.d/grafana-series"
  record_listing old
  guest "apt list --upgradable 2>/dev/null | grep -E '^$package/' || true" > "$OUT/upgradable.old"
else
  record updates updates.unpinned
  guest "echo 'includepkgs=grafana-$pin grafana-enterprise-$pin' >> /etc/yum.repos.d/grafana.repo"
  record_listing old
fi

echo "== without backups the update is refused"
record_pre pre_nobackup
if gate pre_nobackup; then echo "the checks passed without a backup" >&2; exit 1; fi

echo "== take the backups the way the operator guide documents"
guest 'ts=$(date +%s); v=$(cat /usr/share/grafana/VERSION)
install -d -m 700 /var/backups/grafana
sqlite3 /var/lib/grafana/grafana.db ".backup /var/backups/grafana/grafana_db_${ts}_${v}.db"
tar -czf "/var/backups/grafana/grafana_config_${ts}.tar.gz" -C /etc grafana'

echo "== a plugin that does not support the offered release is refused"
guest 'mkdir -p /var/lib/grafana/plugins/example-old-panel
printf "%s" "{\"id\":\"example-old-panel\",\"type\":\"panel\",\"dependencies\":{\"grafanaDependency\":\"<11.0.0\"}}" > /var/lib/grafana/plugins/example-old-panel/plugin.json'
record_pre pre_plugin
if gate pre_plugin; then echo "an incompatible plugin passed" >&2; exit 1; fi
guest 'rm -rf /var/lib/grafana/plugins/example-old-panel'

# The server really runs on another database file, copied from the packaged one,
# while the documented backup of the packaged file (now stale) is still in place
# and fresh. Both ways of naming another file are tried.
other_database() { # prefix file how
  guest 'systemctl stop grafana-server; cp -p /etc/grafana/grafana.ini /tmp/grafana.ini.keep'
  guest "[ -d \$(dirname $2) ] || install -d -o grafana -g grafana \$(dirname $2); cp -p /var/lib/grafana/grafana.db $2"
  case $3 in
  ini) guest "sed -i 's/^\\[database\\]\$/[database]\\npath = $(basename "$2")/' /etc/grafana/grafana.ini" ;;
  env) guest "cp -p $environment /tmp/grafana.env.keep; echo GF_DATABASE_PATH=$2 >> $environment" ;;
  esac
  guest 'systemctl daemon-reload; systemctl start grafana-server'
  wait_healthy
  sleep 5
  record_pre "$1"
  if gate "$1"; then echo "a server running on $2 passed" >&2; exit 1; fi
  guest 'systemctl stop grafana-server; cp -p /tmp/grafana.ini.keep /etc/grafana/grafana.ini'
  if [ "$3" = env ]; then guest "cp -p /tmp/grafana.env.keep $environment"; fi
  guest "rm -f $2; systemctl daemon-reload; systemctl start grafana-server"
  wait_healthy
  sleep 5
}
if [ "$family" = apt ]; then environment=/etc/default/grafana-server
else environment=/etc/sysconfig/grafana-server; fi

echo "== a [database] path naming another file is refused"
other_database pre_inipath /var/lib/grafana/live.db ini

echo "== GF_DATABASE_PATH naming another file is refused"
other_database pre_envpath /srv/gfdb/live.db env

echo "== a configured external database is refused"
guest 'cp -p /etc/grafana/grafana.ini /tmp/grafana.ini.keep
sed -i "s/^\[database\]$/[database]\ntype = mysql\npassword = PRAXIS-SMOKE-SECRET/" /etc/grafana/grafana.ini'
record_pre pre_extdb
if gate pre_extdb; then echo "an external database passed" >&2; exit 1; fi
guest 'cp -p /tmp/grafana.ini.keep /etc/grafana/grafana.ini'

echo "== an installed package whose service is stopped is refused"
guest 'systemctl stop grafana-server'
record_pre pre_down
record_verify verify_stopped
if gate pre_down; then echo "a stopped service passed" >&2; exit 1; fi
guest 'systemctl start grafana-server'
wait_healthy

if [ "$family" = rpm ]; then
  echo "== a repository id that points somewhere else is refused"
  guest 'cp -p /etc/yum.repos.d/grafana.repo /tmp/grafana.repo.keep
mkdir -p /srv/mirror
cd /srv/mirror
dnf -q download "'"$package-0:$new"'" >/dev/null
createrepo_c -q /srv/mirror
printf "%s\n" "[grafana]" "name=grafana" "baseurl=file:///srv/mirror" "enabled=1" "gpgcheck=1" > /etc/yum.repos.d/grafana.repo'
  record_pre pre_mirror
  if gate pre_mirror; then echo "a repository pointing elsewhere passed" >&2; exit 1; fi
  guest 'cp -p /tmp/grafana.repo.keep /etc/yum.repos.d/grafana.repo; rm -rf /srv/mirror; dnf -q makecache --repo grafana >/dev/null'
fi

echo "== gate the upgrade on the artifact and the product's own prerequisite checks"
record artifact.old artifact.old
compare artifact.old "$old" pass
record_pre pre
gate pre || { echo "the prerequisite checks did not pass; the upgrade was not attempted" >&2; exit 1; }

echo "== upgrade with the exact pinned command the product builds"
sleep 2
guest "export DEBIAN_FRONTEND=noninteractive; $(cat "$OUT/install.sh") >/tmp/upgrade.log 2>&1 || { tail -30 /tmp/upgrade.log; exit 1; }"
sleep 10
wait_healthy
if [ "$family" = rpm ]; then
  # What the upgrade itself leaves running, then after the documented restart.
  record_verify verify_as_installed
  guest 'systemctl daemon-reload; systemctl restart grafana-server'
  wait_healthy
fi
installed_revision > "$OUT/installed.new"
guest 'cat /usr/share/grafana/VERSION; echo' > "$OUT/version.new"
record artifact.new artifact.new
compare artifact.new "$new" pass
record_listing new
record_verify verify

echo "== the same installation with the service stopped again"
guest 'systemctl stop grafana-server'
record_verify verify_down

echo "== done; judge with PRAXIS_GRAFANA_SMOKE_DIR=$OUT pytest tests/realpm/test_pra463_grafana_installation.py"
