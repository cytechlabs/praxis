#!/usr/bin/env bash
# Upgrade, rollback, and clean-install qualification for the bundled PostgreSQL,
# OpenBao, and Caddy pins, run through the production Compose entry points
# (docker-compose.yml + docker-compose.prod.yml, profiles bundled and proxy).
#
# "Previous" is the stack with the earlier service pins, including the earlier
# secrets container and backup sidecar, which installed their tools at startup;
# "target" is whatever each named service of this checkout pins, with the OpenBao
# version taken from the base of the runtime Dockerfile. db and db_backup must pin
# the same image. Everything is synthetic and disposable.
#
# Isolation: the script restarts itself with only PATH, TMPDIR, and the settings
# listed below, a private HOME, and an empty Docker client config, so no
# application setting or registry credential of the caller reaches Docker,
# Compose, or the backup tools. It talks to the default local Docker socket.
# Every resource carries a random run ID; a run refuses an ID already in use.
#
# Tracked files only are copied into a temporary directory and Compose runs
# from that copy. No container mounts the checkout. The bundled vault service
# chmods its scripts, so its config and scripts are copied into container-owned
# volumes; other source mounts are read-only mounts of the temporary copy. Host
# ports are loopback-only alternates.
#
# Scenarios (select with SCENARIOS="stack migrate clean proxy"):
#
#   stack    Previous stack, seeded through the application. Pre-upgrade backup
#            bundle and volume snapshot, taken with the script printed in
#            docs/production-hardening.md, including its refusals. Upgrade db,
#            then db_backup, then vault, then caddy, verifying after each; every
#            verification dumps through the sidecar and restores that dump into a
#            scratch database. Full restart. BYO TLS.
#            Interrupt restores and require the live content to survive. Restore
#            the snapshot under the previous pins, return to the preserved
#            upgraded state, and restore again. Upgrade all three at once.
#            Observe an in-place image downgrade. Restore the backup bundle
#            under the previous and under the target pins.
#   migrate  Restore each committed old-schema fixture into the previous
#            PostgreSQL, add rows, move to the target PostgreSQL, and let the
#            backend migrate to head.
#   clean    Install the target pins on empty volumes, then restart.
#   proxy    Run previous and target Caddy with the shipped Caddyfile in front
#            of a stub upstream: long-idle streaming, delayed responses, idle
#            WebSocket, and large bodies; compare adapted configuration.
#
# This is a heavy Docker smoke and is NOT part of the CI lanes. The CI-runnable
# source contract is backend/tests/services/test_pra467_service_pins.py.
#
# Usage:  scripts/test-service-upgrade-smoke.sh
# Env:    PREVIOUS_POSTGRES_IMAGE  (default postgres:15.18-alpine)
#         PREVIOUS_BACKUP_IMAGE    (default alpine:3.19.9)
#         PREVIOUS_OPENBAO_IMAGE   (default openbao/openbao:2.6.1)
#         PREVIOUS_CADDY_IMAGE     (default caddy:2.11.4-alpine)
#         BACKEND_IMAGE, FRONTEND_IMAGE, OPENBAO_RUNTIME_IMAGE
#                                  prebuilt release images; built from the staged
#                                  copy (and removed afterwards) if unset
#         HTTPS_PORT HTTP_PORT BROKER_PORT  loopback ports (28467 28468 28469)
#         SUBNET_PREFIX            first two octets plus third for the small
#                                  subnets the smoke creates (default 10.213.67);
#                                  explicit so it does not depend on free space
#                                  in the daemon's default address pools
#         SCENARIOS                (default "stack migrate clean proxy")
#         KEEP_ON_FAILURE=1        leave resources behind for inspection
#         SMOKE_RUN_ID             16 hex digits (default random)
#         SMOKE_WAIT_TIMEOUT       seconds to wait for services (default 300)

set -euo pipefail

# Compose gives shell variables precedence over .env, and every tool started
# below inherits this environment. Start again with an explicit allowlist.
SMOKE_SETTINGS=(PREVIOUS_POSTGRES_IMAGE PREVIOUS_BACKUP_IMAGE PREVIOUS_OPENBAO_IMAGE PREVIOUS_CADDY_IMAGE
    STUB_IMAGE BACKEND_IMAGE FRONTEND_IMAGE OPENBAO_RUNTIME_IMAGE HTTPS_PORT HTTP_PORT BROKER_PORT
    SUBNET_PREFIX SCENARIOS KEEP_ON_FAILURE SMOKE_RUN_ID SMOKE_WAIT_TIMEOUT)
if [[ "${1:-}" != "--isolated-env" ]]; then
    kept=("PATH=$PATH" "TMPDIR=${TMPDIR:-/tmp}" "LANG=C.UTF-8")
    for name in "${SMOKE_SETTINGS[@]}"; do
        if [[ -n "${!name+set}" ]]; then kept+=("$name=${!name}"); fi
    done
    exec env -i "${kept[@]}" bash "$0" --isolated-env
fi
for name in $(compgen -e); do
    case " PATH TMPDIR LANG PWD OLDPWD SHLVL _ ${SMOKE_SETTINGS[*]} " in
        *" $name "*) ;;
        *) echo "[service-upgrade-smoke] FAIL: unexpected inherited setting $name" >&2; exit 1 ;;
    esac
done

REPO="$(cd "$(dirname "$0")/.." && pwd)"
PREVIOUS_POSTGRES_IMAGE="${PREVIOUS_POSTGRES_IMAGE:-postgres:15.18-alpine}"
PREVIOUS_OPENBAO_IMAGE="${PREVIOUS_OPENBAO_IMAGE:-openbao/openbao:2.6.1}"
PREVIOUS_CADDY_IMAGE="${PREVIOUS_CADDY_IMAGE:-caddy:2.11.4-alpine}"
PREVIOUS_BACKUP_IMAGE="${PREVIOUS_BACKUP_IMAGE:-alpine:3.19.9}"
HELPER_IMAGE="alpine:3.19.9"
STUB_IMAGE="${STUB_IMAGE:-node:24.24.0-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8}"
HTTPS_PORT="${HTTPS_PORT:-28467}"
HTTP_PORT="${HTTP_PORT:-28468}"
BROKER_PORT="${BROKER_PORT:-28469}"
SUBNET_PREFIX="${SUBNET_PREFIX:-10.213.67}"
SCENARIOS="${SCENARIOS:-stack migrate clean proxy}"
WAIT_TIMEOUT="${SMOKE_WAIT_TIMEOUT:-300}"
RUN_ID="${SMOKE_RUN_ID:-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')}"

# Version each image reports, derived from its tag.
tag_version() { local t="${1%@*}"; t="${t##*:}"; printf '%s' "${t%-alpine}"; }

BASE="praxis-svc-smoke-$RUN_ID"
PROJECTS=()
EXTRA_VOLUMES=()
EXTRA_CONTAINERS=()
EXTRA_NETWORKS=()
BUILT_IMAGES=()
P="$BASE"

log() { echo "[service-upgrade-smoke] $*"; }
fail() { echo "[service-upgrade-smoke] FAIL: $*" >&2; exit 1; }

[[ "$RUN_ID" =~ ^[0-9a-f]{16}$ ]] || fail "SMOKE_RUN_ID must be 16 hex digits"

# service_lines FILE SERVICE: the body of that named service.
service_lines() {
    awk -v want="  $2:" '
        /^[^ #]/ { section = $0 }
        /^  [^ #]/ { inside = (section == "services:" && $0 == want); next }
        inside { print }
    ' "$1" || fail "could not read $1"
}

# service_image FILE SERVICE: the one image that named service declares.
service_image() {
    local images
    images=$(service_lines "$1" "$2" | sed -nE 's/^    image:[[:space:]]*//p' | sed -E 's/[[:space:]]+(#.*)?$//')
    [[ -n "$images" && "$images" != *[[:space:]]* ]] \
        || fail "service $2 in ${1##*/} must declare exactly one image"
    printf '%s' "$images"
}

# runtime_base DOCKERFILE: the one base image of the secrets runtime, which is
# where the shipped OpenBao version is decided.
runtime_base() {
    local bases
    bases=$(sed -nE 's/^FROM[[:space:]]+//p' "$1") || fail "could not read $1"
    [[ "$bases" =~ ^openbao/openbao:[^[:space:]@]+@sha256:[0-9a-f]{64}$ ]] \
        || fail "${1##*/} must have exactly one official OpenBao base pinned by tag and digest"
    printf '%s' "$bases"
}

# assert_runtime_build FILE: that file builds the secrets service from the
# runtime Dockerfile and no other.
assert_runtime_build() {
    local body
    body=$(service_lines "$1" vault)
    [[ "$(grep -cE '^      context: \./vault$' <<<"$body")" = 1 &&
       "$(grep -cE '^      dockerfile: Dockerfile\.openbao-runtime$' <<<"$body")" = 1 ]] \
        || fail "service vault in ${1##*/} must build vault/Dockerfile.openbao-runtime"
}

TARGET_POSTGRES_IMAGE=$(service_image "$REPO/docker-compose.yml" db)
TARGET_BACKUP_IMAGE=$(service_image "$REPO/docker-compose.yml" db_backup)
TARGET_OPENBAO_IMAGE=$(runtime_base "$REPO/vault/Dockerfile.openbao-runtime")
TARGET_CADDY_IMAGE=$(service_image "$REPO/docker-compose.prod.yml" caddy)
# The sidecar dumps and restores with the database image's own client tools.
[[ "$TARGET_BACKUP_IMAGE" = "$TARGET_POSTGRES_IMAGE" ]] \
    || fail "db and db_backup must pin the same image: db=$TARGET_POSTGRES_IMAGE db_backup=$TARGET_BACKUP_IMAGE"
# The secrets service is built from the runtime Dockerfile in source and release
# form; an image in the base file would silently take the build's place.
assert_runtime_build "$REPO/docker-compose.yml"
assert_runtime_build "$REPO/docker-compose.prod.yml"
! grep -qE '^    image:' <<<"$(service_lines "$REPO/docker-compose.yml" vault)" \
    || fail "service vault in docker-compose.yml must not declare an image"
[[ "$(service_image "$REPO/docker-compose.prod.yml" vault)" = "ghcr.io/cytechlabs/praxis-openbao:\${PRAXIS_VERSION:-latest}" ]] \
    || fail "service vault in docker-compose.prod.yml must name the released runtime"
log "targets: db=$TARGET_POSTGRES_IMAGE db_backup=$TARGET_BACKUP_IMAGE vault=$TARGET_OPENBAO_IMAGE caddy=$TARGET_CADDY_IMAGE"

STAGE="$(mktemp -d -t praxis-svc-smoke-XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/home" "$STAGE/docker-config"
printf '{"auths":{}}\n' > "$STAGE/docker-config/config.json"
export HOME="$STAGE/home" DOCKER_CONFIG="$STAGE/docker-config"

# Names and project labels of existing Docker resources that fall under this run.
resources_of_this_run() {
    local listing
    listing=$(docker ps -a --format '{{.Names}} {{.Label "com.docker.compose.project"}}' &&
        docker volume ls --format '{{.Name}} {{.Label "com.docker.compose.project"}} {{.Label "praxis.snapshot.project"}}' &&
        docker network ls --format '{{.Name}}' &&
        docker image ls --format '{{.Repository}}') || return 1
    tr ' ' '\n' <<<"$listing" | { grep -E "^${BASE}([-_]|\$)" || true; } | sort -u
}

# A run creates, and later removes, only names under its own ID.
existing=$(resources_of_this_run) || fail "could not list existing Docker resources"
[[ -z "$existing" ]] || fail "run ID $RUN_ID is already in use, nothing was changed: $(tr '\n' ' ' <<<"$existing")"

compose_p() {
    local project="$1"; shift
    docker compose -p "$project" --project-directory "$STAGE" \
        -f "$STAGE/docker-compose.yml" -f "$STAGE/docker-compose.prod.yml" \
        -f "$STAGE/isolation.yml" -f "$STAGE/pins.yml" \
        --profile bundled --profile proxy "$@"
}
compose() { compose_p "$P" "$@"; }

# Images declare anonymous volumes. `down` without -v orphans them, and after a
# recreate Compose carries them over by name, so `down -v` skips them as well.
# Record the ones mounted by this run's containers, whatever state a start left
# them in, and remove exactly those at the end.
remember_mounts() {
    local id="$1" names name
    names=$(docker inspect "$id" --format '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}') || return 1
    for name in $names; do
        if [[ "$name" =~ ^[0-9a-f]{64}$ && " ${EXTRA_VOLUMES[*]-} " != *" $name "* ]]; then
            EXTRA_VOLUMES+=("$name")
            log "  anonymous volume inventoried: $name"
        fi
    done
}

remember_anonymous_volumes() {
    local project="${1:-$P}" ids id
    ids=$(docker ps -aq --filter "label=com.docker.compose.project=$project") || return 1
    for id in $ids; do remember_mounts "$id" || return 1; done
}

cleanup() {
    local rc=$? project item ids id_list left=()
    trap - EXIT
    set +e
    # Inventory before anything is torn down.
    for project in "${PROJECTS[@]:-}"; do
        [[ -n "$project" ]] && { remember_anonymous_volumes "$project" || left+=("inventory:$project"); }
    done
    for item in "${EXTRA_CONTAINERS[@]:-}"; do
        [[ -n "$item" ]] && docker inspect "$item" >/dev/null 2>&1 && remember_mounts "$item"
    done
    if [[ $rc -ne 0 ]]; then
        compose ps -a >&2
        compose logs --no-color --tail=40 backend vault db caddy >&2
        if [[ "${KEEP_ON_FAILURE:-0}" = "1" ]]; then
            log "kept resources named $BASE*, the inventoried anonymous volumes, and $STAGE" >&2
            exit "$rc"
        fi
    fi
    set_pins >/dev/null 2>&1
    for project in "${PROJECTS[@]:-}"; do
        [[ -n "$project" ]] || continue
        compose_p "$project" down -v --remove-orphans >/dev/null 2>&1
        ids=$(docker ps -aq --filter "label=com.docker.compose.project=$project")
        [[ -n "$ids" ]] && mapfile -t id_list <<<"$ids" && docker rm -f -v "${id_list[@]}" >/dev/null 2>&1
        for item in $(docker volume ls -q --filter "label=com.docker.compose.project=$project") \
                    $(docker volume ls -q --filter "label=praxis.snapshot.project=$project"); do
            EXTRA_VOLUMES+=("$item")
        done
        for item in $(docker network ls -q --filter "label=com.docker.compose.project=$project"); do
            EXTRA_NETWORKS+=("$item")
        done
    done
    for item in "${EXTRA_CONTAINERS[@]:-}"; do [[ -n "$item" ]] && docker rm -f -v "$item" >/dev/null 2>&1; done
    for item in "${EXTRA_VOLUMES[@]:-}"; do
        [[ -n "$item" ]] || continue
        docker volume rm "$item" >/dev/null 2>&1
        docker volume inspect "$item" >/dev/null 2>&1 && left+=("volume:$item")
    done
    for item in "${EXTRA_NETWORKS[@]:-}"; do [[ -n "$item" ]] && docker network rm "$item" >/dev/null 2>&1; done
    for item in "${BUILT_IMAGES[@]:-}"; do [[ -n "$item" ]] && docker image rm "$item" >/dev/null 2>&1; done
    item=$(resources_of_this_run) || left+=("listing-failed")
    [[ -n "$item" ]] && left+=($item)
    if [[ ${#left[@]} -gt 0 ]]; then
        log "cleanup incomplete: ${left[*]}" >&2
        [[ $rc -ne 0 ]] || rc=1
    else
        log "cleanup complete: no resource of run $RUN_ID remains"
    fi
    rm -rf "$STAGE"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# set_pins [db] [db_backup] [vault] [caddy]: the named services run their previous
# pin; every other service runs what the Compose files in this checkout declare.
# The previous secrets container and backup sidecar differ in more than their
# images: they installed their tools at startup, and the sidecar had no tmpfs.
set_pins() {
    {
        if [[ $# -eq 0 ]]; then
            echo "services: {}"
        else
            echo "services:"
            for svc in "$@"; do
                case "$svc" in
                    db)    echo "  db: {image: \"$PREVIOUS_POSTGRES_IMAGE\"}" ;;
                    vault)
                        echo "  vault:"
                        echo "    image: \"$PREVIOUS_OPENBAO_IMAGE\""
                        echo "    command: [\"sh\", \"-c\", \"apk add --no-cache jq openssl && ls -la /vault/scripts && chmod +x /vault/scripts/*.sh && sh /vault/scripts/startup.sh\"]"
                        ;;
                    caddy) echo "  caddy: {image: \"$PREVIOUS_CADDY_IMAGE\"}" ;;
                    db_backup)
                        echo "  db_backup:"
                        echo "    image: \"$PREVIOUS_BACKUP_IMAGE\""
                        echo "    tmpfs: !reset []"
                        echo "    entrypoint:"
                        echo "      - /bin/sh"
                        echo "      - -c"
                        echo "      - \"apk add --no-cache bash postgresql15-client && crontab -l | { cat; echo '0 2 * * * /scripts/backup.sh'; } | crontab - && crond -f\""
                        ;;
                    *)     fail "no previous pin for service $svc" ;;
                esac
            done
        fi
    } > "$STAGE/pins.yml"
}

# ---------------------------------------------------------------- staging

stage_tree() {
    local file paths=(docker-compose.yml docker-compose.prod.yml prometheus.yml
        vault caddy scripts/backup.sh scripts/backup-bundle.sh
        scripts/restore-bundle.sh backend/tests/fixtures/upgrade
        docs/production-hardening.md)
    if [[ -z "${BACKEND_IMAGE:-}" ]]; then paths+=(backend); fi
    if [[ -z "${FRONTEND_IMAGE:-}" ]]; then paths+=(frontend-next); fi
    # Untracked and ignored files never enter the stage.
    (cd "$REPO" && git ls-files -z -- "${paths[@]}" |
        while IFS= read -r -d '' file; do
            if [[ -e "$file" ]]; then printf '%s\0' "$file"; fi
        done | tar --null -T - -cf -) | tar -xf - -C "$STAGE"
    mkdir -p "$STAGE/certs" "$STAGE/bundles"

    if [[ -z "${BACKEND_IMAGE:-}" ]]; then
        BACKEND_IMAGE="${BASE}-backend:local"
        docker build -q -f "$STAGE/backend/Dockerfile.prod" -t "$BACKEND_IMAGE" "$STAGE/backend" >/dev/null
        BUILT_IMAGES+=("$BACKEND_IMAGE")
    fi
    if [[ -z "${FRONTEND_IMAGE:-}" ]]; then
        FRONTEND_IMAGE="${BASE}-frontend:local"
        docker build -q -f "$STAGE/frontend-next/Dockerfile.prod" -t "$FRONTEND_IMAGE" "$STAGE/frontend-next" >/dev/null
        BUILT_IMAGES+=("$FRONTEND_IMAGE")
    fi

    if [[ -z "${OPENBAO_RUNTIME_IMAGE:-}" ]]; then
        OPENBAO_RUNTIME_IMAGE="${BASE}-openbao:local"
        docker build -q -f "$STAGE/vault/Dockerfile.openbao-runtime" -t "$OPENBAO_RUNTIME_IMAGE" "$STAGE/vault" >/dev/null
        BUILT_IMAGES+=("$OPENBAO_RUNTIME_IMAGE")
    fi

    cat > "$STAGE/isolation.yml" <<EOF
services:
  backend:
    image: "$BACKEND_IMAGE"
    environment:
      - PRAXIS_PUBLIC_URL=http://backend:8000
  agent-broker:
    image: "$BACKEND_IMAGE"
    ports: !override ["127.0.0.1:${BROKER_PORT}:8443"]
  frontend:
    image: "$FRONTEND_IMAGE"
  vault:
    image: "$OPENBAO_RUNTIME_IMAGE"
    volumes: !override
      - vault_config_src:/vault/config
      - vault_scripts_src:/vault/scripts
      - vault_data:/vault/data
      - vault_recovery:/vault/recovery
  db_backup:
    volumes: !override
      - ./scripts:/scripts:ro
      - backup_data:/backups
  prometheus:
    ports: !override []
    volumes: !override
      - ./prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - prometheus_data:/prometheus
  caddy:
    ports: !override ["127.0.0.1:${HTTPS_PORT}:443", "127.0.0.1:${HTTP_PORT}:80"]
volumes:
  vault_config_src:
  vault_scripts_src:
networks:
  frontend_net:
    ipam: {config: [{subnet: "${SUBNET_PREFIX}.0/27"}]}
  backend_net:
    ipam: {config: [{subnet: "${SUBNET_PREFIX}.32/27"}]}
EOF

    ADMIN_PASS="Smoke-$(openssl rand -hex 12)-Aa1!"
    PROBE_SECRET="probe-$(openssl rand -hex 12)"
    printf '%s' "$ADMIN_PASS" > "$STAGE/adminpass"
    ( umask 077; cat > "$STAGE/.env" <<EOF
COMPOSE_PROFILES=bundled
SECRET_KEY=$(openssl rand -hex 32)
ADMIN_USERNAME=praxisadmin
ADMIN_PASSWORD=$ADMIN_PASS
ADMIN_EMAIL=admin@example.com
POSTGRES_PASSWORD=$(openssl rand -hex 18)
ACCESS_TOKEN_EXPIRE_MINUTES=240
PRAXIS_DOMAIN=localhost
PRAXIS_TLS_MODE=internal
EOF
    )
    export PRAXIS_BACKUP_PASSPHRASE="$(openssl rand -hex 24)"
    set_pins
    assert_rendered_config
    extract_snapshot_script
}

# What Compose renders must point only at the bundled services and carry only the
# synthetic values written above.
assert_rendered_config() {
    compose config --format json > "$STAGE/rendered.json" || fail "compose config failed"
    python3 -I - "$STAGE/rendered.json" "$STAGE/.env" <<'PY' || fail "rendered configuration is not the synthetic bundled one"
import json, sys
services = json.load(open(sys.argv[1]))["services"]
synthetic = dict(line.rstrip("\n").split("=", 1) for line in open(sys.argv[2]) if "=" in line)
base = "postgresql://postgres:%s@db:5432/praxis" % synthetic["POSTGRES_PASSWORD"]
for name in ("backend", "agent-broker"):
    got = services[name]["environment"]
    assert got["DATABASE_URL"] == base, name + ": DATABASE_URL"
    assert got["VAULT_ADDR"] == "http://vault:8200", name + ": VAULT_ADDR"
    assert not got.get("VAULT_TOKEN"), name + ": VAULT_TOKEN"
    assert got["SECRET_KEY"] == synthetic["SECRET_KEY"], name + ": SECRET_KEY"
assert services["backend"]["environment"]["TEST_DATABASE_URL"] == base + "_test", "TEST_DATABASE_URL"
assert services["db"]["environment"]["POSTGRES_PASSWORD"] == synthetic["POSTGRES_PASSWORD"], "POSTGRES_PASSWORD"
PY
    log "rendered configuration uses only the bundled services and synthetic values"
}

# The operator guide's snapshot script, byte for byte.
extract_snapshot_script() {
    awk '/^```bash$/ { inside = 1; text = ""; next }
         /^```$/ { if (inside && text ~ /^#!\/usr\/bin\/env bash\n# praxis-volume-snapshot\.sh/) { printf "%s", text; found++ }
                   inside = 0; next }
         inside { text = text $0 "\n" }
         END { exit found != 1 }' "$STAGE/docs/production-hardening.md" > "$STAGE/praxis-volume-snapshot.sh" \
        || fail "the guide must carry exactly one snapshot script"
    bash -n "$STAGE/praxis-volume-snapshot.sh" || fail "the snapshot script does not parse"
}

# Copy the tracked vault config and scripts into the project's own volumes.
seed_vault_sources() {
    compose create --no-build vault >"$STAGE/create.log" 2>&1 || { tail -20 "$STAGE/create.log" >&2; fail "could not create the vault container"; }
    local id
    id=$(compose ps -aq vault)
    docker cp "$STAGE/vault/config/." "$id:/vault/config" >/dev/null
    docker cp "$STAGE/vault/scripts/." "$id:/vault/scripts" >/dev/null
    remember_anonymous_volumes
}

# Same, for a project that another tool will create: pre-create the two source
# volumes with the labels Compose expects.
precreate_vault_sources() {
    local project="$1" logical helper
    for logical in vault_config_src vault_scripts_src; do
        ! docker volume inspect "${project}_${logical}" >/dev/null 2>&1 \
            || fail "volume ${project}_${logical} already exists"
        docker volume create \
            --label "com.docker.compose.project=$project" \
            --label "com.docker.compose.volume=$logical" "${project}_${logical}" >/dev/null
    done
    helper="${project}-seed"
    docker create --name "$helper" -v "${project}_vault_config_src:/c" \
        -v "${project}_vault_scripts_src:/s" "$HELPER_IMAGE" true >/dev/null
    EXTRA_CONTAINERS+=("$helper")
    docker cp "$STAGE/vault/config/." "$helper:/c" >/dev/null
    docker cp "$STAGE/vault/scripts/." "$helper:/s" >/dev/null
    docker rm -f -v "$helper" >/dev/null
}

up() {
    local rc=0
    remember_anonymous_volumes
    compose up -d --no-build --wait --wait-timeout "$WAIT_TIMEOUT" "$@" >"$STAGE/up.log" 2>&1 || rc=$?
    remember_anonymous_volumes
    [[ $rc -eq 0 ]] || { tail -20 "$STAGE/up.log" >&2; fail "compose up $* did not become healthy"; }
}

down() {
    remember_anonymous_volumes
    compose down "$@" >/dev/null 2>&1 || fail "compose down $* failed"
}

# ---------------------------------------------------------------- probes

# psql_db [DATABASE]: run the SQL on stdin, in the application database by default.
psql_db() { compose exec -T db psql -X -v ON_ERROR_STOP=1 -U postgres -d "${1:-praxis}" -qtA; }
sql() { printf '%s\n' "$1" | psql_db; }

web() {
    curl -sS --max-time 30 --cacert "$STAGE/caddy-root.crt" \
        --resolve "localhost:${HTTPS_PORT}:127.0.0.1" "$@"
}
URL="https://localhost:${HTTPS_PORT}"
status_of() { web -o /dev/null -w '%{http_code}' "$@"; }

fetch_caddy_root() {
    local _t
    for _t in $(seq 1 60); do
        if compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > "$1" 2>/dev/null && [[ -s "$1" ]]; then
            return 0
        fi
        sleep 1
    done
    fail "caddy internal root certificate never appeared"
}

wait_ingress() {
    local _t
    for _t in $(seq 1 90); do
        [[ "$(status_of "$URL/api/backend/health" 2>/dev/null)" = "200" ]] && return 0
        sleep 1
    done
    fail "ingress never served backend health"
}

login() {
    local _t code
    for _t in $(seq 1 12); do
        code=$(web -o "$STAGE/login.json" -w '%{http_code}' \
            --data-urlencode "username=praxisadmin" \
            --data-urlencode "password@$STAGE/adminpass" "$URL/api/backend/auth/login")
        if [[ "$code" = "200" ]]; then
            python3 -I -c 'import json,sys; print("Authorization: Bearer "+json.load(open(sys.argv[1]))["access_token"])' \
                "$STAGE/login.json" > "$STAGE/auth.hdr"
            rm -f "$STAGE/login.json"
            return 0
        fi
        [[ "$code" = "429" ]] || fail "login returned HTTP $code"
        sleep 10
    done
    fail "login stayed rate limited"
}

# create_credential NAME SECRET: writes a secret into OpenBao through the app.
create_credential() {
    local code
    printf '{"name":"%s","auth_method":"password","username":"probe","password":"%s"}' "$1" "$2" > "$STAGE/body.json"
    code=$(web -o "$STAGE/resp.json" -w '%{http_code}' -H "@$STAGE/auth.hdr" \
        -H 'Content-Type: application/json' --data-binary "@$STAGE/body.json" "$URL/api/backend/credentials")
    [[ "$code" = "201" ]] || fail "creating credential $1 returned HTTP $code"
    python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$STAGE/resp.json"
}

expect_secret() {
    web -H "@$STAGE/auth.hdr" "$URL/api/backend/credentials/$1/secret" > "$STAGE/resp.json"
    python3 -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["data"].get("password")==sys.argv[2] else 1)' \
        "$STAGE/resp.json" "$2" || fail "credential $1 secret did not read back through the application"
}

bao_in() { compose exec -T vault sh -ec "export VAULT_ADDR=http://127.0.0.1:8200; $1"; }

bao_identity() {
    bao_in '
        export VAULT_TOKEN=$(cat /vault/recovery/root-token)
        {
            bao read -field=public_key ssh-client-signer/config/ca
            bao read -field=certificate praxis-agent-ca/cert/ca
            bao read -field=certificate praxis-broker-ca/cert/ca
            cat /vault/data/ssh-ca-public-key /vault/data/agent-ca-cert.pem /vault/data/broker/ca.crt \
                /vault/data/broker/server.crt /vault/data/broker/server.key /vault/data/backend-token
        } | sha256sum | cut -d" " -f1
    '
}

db_fingerprint() {
    psql_db "${1:-praxis}" <<'EOF'
SELECT 'items', count(*), md5(string_agg(id || '|' || code || '|' || doc::text || '|' || name || '|' || amount, ',' ORDER BY id)) FROM upgrade_probe.items;
SELECT 'credentials', count(*), md5(string_agg(c::text, ',' ORDER BY c.id)) FROM public.credentials c;
SELECT 'users', count(*), md5(string_agg(u.id || '|' || u.username || '|' || u.email || '|' || u.hashed_password, ',' ORDER BY u.id)) FROM public."user" u;
SELECT 'whitelist', count(*) FROM public.command_whitelist;
SELECT 'alembic', version_num FROM public.alembic_version;
EOF
}

# Structural checks on every permanent btree index, and no collation drift.
db_integrity() {
    local checked drift
    checked=$(sql "SELECT count(upgrade_probe.bt_index_check(c.oid, true)::text) FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_am a ON a.oid = c.relam WHERE a.amname = 'btree' AND c.relpersistence = 'p' AND i.indisready AND i.indisvalid")
    [[ "$checked" -gt 100 ]] || fail "expected to check many btree indexes, checked $checked"
    drift=$(sql "SELECT (SELECT count(*) FROM pg_collation WHERE collversion IS NOT NULL AND collversion IS DISTINCT FROM pg_collation_actual_version(oid)) + (SELECT count(*) FROM pg_database WHERE datcollversion IS NOT NULL AND datcollversion IS DISTINCT FROM pg_database_collation_actual_version(oid))")
    [[ "$drift" = "0" ]] || fail "collation versions drifted ($drift)"
    log "  database integrity: $checked btree indexes verified, no collation drift"
}

# Object types whose indexes the PostgreSQL 15.19 and 15.20 release notes ask
# operators to rebuild. The application schema carries none of them.
assert_schema_needs_no_reindex() {
    local found
    found=$(psql_db <<'EOF'
SELECT 'bpchar_btree=' || count(*) FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_am a ON a.oid = c.relam JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute t ON t.attrelid = c.oid WHERE n.nspname = 'public' AND a.amname = 'btree' AND t.atttypid = 'bpchar'::regtype;
SELECT 'non_btree=' || count(*) FROM pg_class c JOIN pg_am a ON a.oid = c.relam JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'i' AND a.amname <> 'btree';
SELECT 'extensions=' || coalesce(string_agg(extname, '+' ORDER BY extname), '') FROM pg_extension WHERE extname NOT IN ('plpgsql', 'amcheck');
SELECT 'replication_slots=' || count(*) FROM pg_replication_slots;
EOF
)
    found=$(echo "$found" | tr '\n' ' ')
    log "  application schema: $found"
    [[ "$found" = "bpchar_btree=0 non_btree=0 extensions= replication_slots=0 " ]] \
        || fail "application schema now has objects covered by the PostgreSQL reindex notes"
}

# A char(n) btree index built before PostgreSQL 15.20 carries a metapage flag the
# newer release rejects. Prove the check sees it, find it with the documented
# query, and clear it with the documented command.
reindex_after_db_upgrade() {
    local out affected
    if out=$(sql "SELECT upgrade_probe.bt_index_check('upgrade_probe.items_code'::regclass)" 2>&1); then
        fail "expected the pre-upgrade char(n) index to need a rebuild"
    fi
    grep -q "deduplication is safe" <<<"$out" || fail "unexpected index check result: $out"
    affected=$(sql "SELECT i.indexrelid::regclass FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_am a ON a.oid = c.relam JOIN pg_attribute t ON t.attrelid = c.oid WHERE a.amname = 'btree' AND t.atttypid = 'bpchar'::regtype")
    [[ "$affected" = "upgrade_probe.items_code" ]] || fail "documented query returned: $affected"
    compose exec -T db sh -c 'reindexdb -q -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-praxis}"' \
        >/dev/null || fail "documented reindexdb command failed"
    log "  ok: pre-upgrade char(n) index was flagged, listed by the documented query, and rebuilt by reindexdb"
}

broker_tls_ok() {
    compose exec -T vault cat /vault/data/broker/ca.crt > "$STAGE/broker-ca.crt"
    local out
    out=$(openssl s_client -connect "127.0.0.1:${BROKER_PORT}" -servername localhost \
        -CAfile "$STAGE/broker-ca.crt" -verify_return_error </dev/null 2>&1 || true)
    grep -q "Verify return code: 0 (ok)" <<<"$out" || fail "broker TLS did not verify against the persisted broker CA"
}

ws_status() {
    status_of --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
        -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: c3ludGhldGljLXByb2JlIQ==' \
        "$URL/api/backend/sessions/999999999/ws?token=invalid" 2>/dev/null || true
}

check_ingress() {
    local redirect headers path code
    redirect=$(curl -sS --max-time 15 -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: localhost' "http://127.0.0.1:${HTTP_PORT}/login")
    [[ "$redirect" = "308 https://localhost/login" ]] || fail "unexpected HTTP redirect: $redirect"
    for path in /login /help /help/production-hardening /api/backend/health; do
        code=$(status_of "$URL$path")
        [[ "$code" = "200" ]] || fail "GET $path returned $code"
    done
    headers=$(web -D - -o /dev/null -H 'Accept-Encoding: gzip' "$URL/login" | tr -d '\r' | tr '[:upper:]' '[:lower:]')
    for h in "x-content-type-options: nosniff" "x-frame-options: deny" "referrer-policy: strict-origin-when-cross-origin" \
             "strict-transport-security: max-age=31536000" "content-security-policy: default-src 'self'" "content-encoding: gzip"; do
        grep -qF "$h" <<<"$headers" || fail "missing response header: $h"
    done
    web "$URL/help/production-hardening" > "$STAGE/help.html"
    grep -qF "$TARGET_POSTGRES_IMAGE" "$STAGE/help.html" || fail "bundled offline help does not name the pinned PostgreSQL image"
    [[ "$(status_of "$URL/api/backend/auth/me")" = "401" ]] || fail "unauthenticated /auth/me was not refused"
    compose exec -T caddy test -s /var/log/caddy/access.log || fail "caddy access log is empty"
}

check_services() {
    local svc state health
    while read -r svc state health; do
        [[ "$state" = "running" ]] || fail "service $svc is $state"
        [[ -z "$health" || "$health" = "healthy" ]] || fail "service $svc health is $health"
    done < <(compose ps -a --format '{{.Service}} {{.State}} {{.Health}}')
    [[ "$(compose ps -q | wc -l)" -eq 8 ]] || fail "expected 8 running services"
}

wait_sidecar() {
    local _t
    for _t in $(seq 1 90); do
        compose exec -T db_backup sh -c 'command -v bash && command -v pg_dump && pgrep crond && crontab -l | grep -qF "0 2 * * * /scripts/backup.sh"' >/dev/null 2>&1 && return 0
        sleep 2
    done
    fail "db_backup sidecar never became ready with its tools and nightly schedule"
}

# check_runtime BASE: under the target pin the secrets container runs the built
# runtime, which carries its tools and installs nothing at startup.
check_runtime() {
    local id got
    [[ "$1" = "$TARGET_OPENBAO_IMAGE" ]] || return 0
    id=$(compose ps -q vault)
    got=$(docker inspect "$id" --format '{{.Config.Image}}')
    [[ "$got" = "$OPENBAO_RUNTIME_IMAGE" ]] || fail "vault runs $got, wanted $OPENBAO_RUNTIME_IMAGE"
    compose exec -T vault sh -c 'command -v jq && command -v openssl' >/dev/null || fail "the runtime lacks jq or openssl"
    got=$(docker inspect "$id" --format '{{json .Config.Cmd}}')
    [[ "$got" != *"apk "* ]] || fail "the target secrets container installs packages at startup"
    log "  secrets runtime: built from $1, no startup install"
}

# check_sidecar IMAGE: the running sidecar is that image. The target sidecar's
# client is the database image's own; the previous one is whatever the same major
# version its startup install resolved to.
check_sidecar() {
    local id got client
    wait_sidecar
    id=$(compose ps -q db_backup)
    got=$(docker inspect "$id" --format '{{.Config.Image}}')
    [[ "$got" = "$1" ]] || fail "db_backup runs $got, wanted $1"
    client=$(compose exec -T db_backup pg_dump --version | tr -d '\r' | awk '{print $3}')
    if [[ "$1" = "$TARGET_BACKUP_IMAGE" ]]; then
        [[ "$client" = "$(tag_version "$1")" ]] || fail "target sidecar has pg_dump $client"
    else
        [[ "$client" = 15.* ]] || fail "previous sidecar has pg_dump $client"
    fi
    log "  backup sidecar: $got, pg_dump $client"
}

# Dump through the sidecar's shipped script, restore that very dump with the
# sidecar's own pg_restore into an empty database, and compare the content.
backup_roundtrip() {
    local out dump want got
    want=$(db_fingerprint)
    out=$(compose exec -T db_backup bash /scripts/backup.sh 2>/dev/null) || fail "backup sidecar dump failed"
    dump=$(tr -d '\r' <<<"$out" | sed -n 's/^Backup completed: //p')
    [[ "$dump" = /backups/*.dump ]] || fail "the backup script reported no dump: $out"
    sql "DROP DATABASE IF EXISTS restore_probe" >/dev/null
    sql "CREATE DATABASE restore_probe TEMPLATE template0" >/dev/null
    compose exec -T db_backup sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_restore --exit-on-error -h db -U "$POSTGRES_USER" -d restore_probe "$1"' sh "$dump" \
        >"$STAGE/pg_restore.log" 2>&1 || { tail -20 "$STAGE/pg_restore.log" >&2; fail "restoring $dump failed"; }
    got=$(db_fingerprint restore_probe)
    [[ "$got" = "$want" ]] || { diff <(echo "$want") <(echo "$got") >&2; fail "restored dump differs from its source"; }
    sql "DROP DATABASE restore_probe" >/dev/null
    log "  ok: sidecar dump restored into an empty database with matching content"
}

# verify LABEL DB_IMAGE BACKUP_IMAGE VAULT_IMAGE CADDY_IMAGE
verify() {
    local label="$1" want_db want_bao want_caddy got
    want_db=$(tag_version "$2"); want_bao=$(tag_version "$4"); want_caddy=$(tag_version "$5")
    log "verify: $label"
    wait_ingress
    check_services
    got=$(sql "SHOW server_version"); [[ "$got" = "$want_db" ]] || fail "PostgreSQL is $got, wanted $want_db"
    got=$(bao_in 'bao version'); [[ "$got" = "OpenBao v$want_bao "* ]] || fail "wanted OpenBao $want_bao, got $got"
    got=$(compose exec -T caddy caddy version); [[ "$got" = "v$want_caddy "* ]] || fail "wanted Caddy $want_caddy, got $got"
    log "  running: PostgreSQL $want_db, OpenBao $want_bao, Caddy $want_caddy"
    check_ingress
    got=$(ws_status); log "  websocket route with an invalid ticket: HTTP $got"
    [[ "$got" = "$BASE_WS_STATUS" ]] || fail "websocket route status changed ($BASE_WS_STATUS -> $got)"
    login
    expect_secret "$CRED_ID" "$PROBE_SECRET"
    [[ "$(bao_in 'VAULT_TOKEN=$(cat /vault/data/backend-token) bao kv get -field=v praxis/smoke-probe')" = "$PROBE_SECRET" ]] \
        || fail "direct KV probe did not read back"
    [[ "$(bao_identity)" = "$BASE_IDENTITY" ]] || fail "OpenBao CA, token, or broker TLS identity changed"
    [[ "$(db_fingerprint)" = "$BASE_FINGERPRINT" ]] || { diff <(echo "$BASE_FINGERPRINT") <(db_fingerprint) >&2; fail "database content changed"; }
    db_integrity
    broker_tls_ok
    fetch_caddy_root "$STAGE/caddy-root.now"
    cmp -s "$STAGE/caddy-root.now" "$STAGE/caddy-root.crt" || fail "caddy internal CA changed"
    check_runtime "$4"
    check_sidecar "$3"
    backup_roundtrip
    log "  ok: ingress, TLS chain, login, app and direct secrets, identity, data, broker TLS, nightly dump path"
}

seed() {
    fetch_caddy_root "$STAGE/caddy-root.crt"
    wait_ingress
    login
    CRED_ID=$(create_credential smoke-probe "$PROBE_SECRET")
    bao_in "VAULT_TOKEN=\$(cat /vault/data/backend-token) bao kv put praxis/smoke-probe v=$PROBE_SECRET >/dev/null"
    psql_db <<'EOF'
CREATE SCHEMA upgrade_probe;
CREATE EXTENSION amcheck SCHEMA upgrade_probe;
CREATE TABLE upgrade_probe.items (id int PRIMARY KEY, code char(8) NOT NULL, doc jsonb NOT NULL, name text COLLATE "und-x-icu" NOT NULL, amount numeric(12,2) NOT NULL);
INSERT INTO upgrade_probe.items SELECT g, 'c' || (g % 97), jsonb_build_object('k', g % 500, 'tag', md5(g::text)), md5((g * 7)::text) || ' ' || chr(224 + g % 20), g * 1.25 FROM generate_series(1, 50000) g;
CREATE INDEX items_code ON upgrade_probe.items (code);
CREATE INDEX items_name ON upgrade_probe.items (name);
CREATE INDEX items_doc ON upgrade_probe.items USING gin (doc);
EOF
    BASE_WS_STATUS=$(ws_status)
    BASE_IDENTITY=$(bao_identity)
    BASE_FINGERPRINT=$(db_fingerprint)
    log "seeded: application credential, direct KV, 50000 probe rows"
    log "$(echo "$BASE_FINGERPRINT" | tr '\n' ' ')"
}

# ------------------------------------------------------- volume snapshot script

volume_snapshot() {
    local args="-p $P --project-directory $STAGE -f $STAGE/docker-compose.yml -f $STAGE/docker-compose.prod.yml"
    args="$args -f $STAGE/isolation.yml -f $STAGE/pins.yml --profile bundled --profile proxy"
    (cd "$STAGE" && PRAXIS_COMPOSE_ARGS="$args" bash praxis-volume-snapshot.sh "$@")
}

# snapshot_name OUTPUT PREFIX: the snapshot a run of the script reported.
snapshot_name() {
    local name
    name=$(sed -n "s/^$2: //p" <<<"$1")
    [[ -n "$name" ]] || fail "the snapshot script reported no '$2' line: $1"
    printf '%s' "$name"
}

run_volumes() { docker volume ls --format '{{.Name}}' | { grep -E "^${BASE}[-_]" || true; } | sort; }

container_states() {
    local ids id_list
    ids=$(compose ps -aq)
    [[ -n "$ids" ]] || return 0
    mapfile -t id_list <<<"$ids"
    docker inspect "${id_list[@]}" --format '{{.Id}} {{.State.Status}} {{.State.StartedAt}}' | sort
}

# expect_refusal REASON ARGS...: the script exits non-zero for that reason and
# changes neither a container nor the set of volumes.
expect_refusal() {
    local reason="$1" states volumes out; shift
    states=$(container_states); volumes=$(run_volumes)
    if out=$(volume_snapshot "$@" 2>&1); then fail "the snapshot script accepted: $*"; fi
    grep -qF "$reason" <<<"$out" || fail "snapshot script $* failed for another reason: $out"
    [[ "$(container_states)" = "$states" ]] || fail "refused snapshot script $* touched containers"
    [[ "$(run_volumes)" = "$volumes" ]] || fail "refused snapshot script $* changed the volumes"
}

# copy_snapshot FROM TO SCRIPT: a damaged duplicate of a good snapshot.
copy_snapshot() {
    ! docker volume inspect "$2" >/dev/null 2>&1 || fail "volume $2 already exists"
    docker volume create "$2" >/dev/null
    EXTRA_VOLUMES+=("$2")
    docker run --rm -v "$1:/from:ro" -v "$2:/to" "$HELPER_IMAGE" sh -ec "cp -a /from/. /to/; cd /to; $3"
}

check_snapshot_refusals() {
    local good="$1" stack="$P"
    expect_refusal "does not exist" verify "${P}_snapshot_upgrade_absent"
    expect_refusal "does not exist" restore "${P}_snapshot_upgrade_absent"
    copy_snapshot "$good" "${P}-incomplete" "rm COMPLETE"
    expect_refusal "is not a complete snapshot" restore "${P}-incomplete"
    copy_snapshot "$good" "${P}-altered" "echo changed >> data/vault_data/backend-token"
    expect_refusal "content for vault_data has changed" restore "${P}-altered"
    copy_snapshot "$good" "${P}-foreign" "sed -i 's/^project .*/project another/' COMPLETE"
    expect_refusal "different project or set of volumes" restore "${P}-foreign"

    P="${BASE}-absent"
    expect_refusal "expected one db container" create
    P="$stack"
    log "  ok: snapshot script refused absent, incomplete, altered, and foreign snapshots, and a project without containers"
}

# Containers over volumes that were never initialized. Runs before any other
# project, because the projects share the explicit subnets.
check_empty_volume_refusal() {
    P="${BASE}-empty"; PROJECTS+=("$P")
    compose create --no-build db vault caddy >"$STAGE/create.log" 2>&1 \
        || { tail -20 "$STAGE/create.log" >&2; fail "could not create the empty project"; }
    remember_anonymous_volumes
    expect_refusal "does not hold complete postgres_data content" create
    down -v
    log "  ok: snapshot script refused volumes that were never initialized"
}

# A docker wrapper that fails a chosen `docker run` a set number of times.
write_fault_wrapper() {
    local real
    real=$(command -v docker)
    mkdir -p "$STAGE/fault"
    cat > "$STAGE/fault/docker" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" = run ]]; then
    for arg in "\$@"; do
        if [[ "\$arg" = "\$FAULT_MOUNT" ]] && (( \$(<"$STAGE/fault/left") > 0 )); then
            echo \$(( \$(<"$STAGE/fault/left") - 1 )) > "$STAGE/fault/left"
            # An interrupted overwrite leaves the target emptied.
            if [[ "\$arg" = *:/live ]]; then "$real" run --rm -v "\$arg" "$HELPER_IMAGE" find /live -mindepth 1 -delete; fi
            echo "injected failure on \$arg" >&2
            exit 1
        fi
    done
fi
exec "$real" "\$@"
EOF
    chmod +x "$STAGE/fault/docker"
}

# faulted_snapshot MOUNT TIMES ARGS...: run the script with that fault, which must
# make it exit non-zero. Prints the script output.
faulted_snapshot() {
    local mount="$1" times="$2" out; shift 2
    echo "$times" > "$STAGE/fault/left"
    if out=$(PATH="$STAGE/fault:$PATH" FAULT_MOUNT="$mount" volume_snapshot "$@" 2>&1); then
        fail "the snapshot script succeeded despite a failing $mount"
    fi
    [[ "$(<"$STAGE/fault/left")" = "0" ]] || fail "fault on $mount did not fire as planned: $out"
    printf '%s\n' "$out"
}

assert_post_writes_present() {
    [[ "$(sql "SELECT to_regclass('upgrade_probe.post_upgrade') IS NOT NULL")" = "t" ]] || fail "post-upgrade table is missing"
    bao_in 'VAULT_TOKEN=$(cat /vault/data/backend-token) bao kv get praxis/smoke-post >/dev/null' \
        || fail "post-upgrade secret is missing"
    expect_secret "$POST_ID" "$POST_SECRET"
}

verify_upgraded_with_writes() {
    local base="$BASE_FINGERPRINT"
    BASE_FINGERPRINT="$POST_FINGERPRINT"
    verify "$1" "$TARGET_POSTGRES_IMAGE" "$TARGET_BACKUP_IMAGE" "$TARGET_OPENBAO_IMAGE" "$TARGET_CADDY_IMAGE"
    assert_post_writes_present
    BASE_FINGERPRINT="$base"
}

# Interrupted restores over the upgraded stack must leave its content in place.
check_interrupted_restores() {
    local good="$1" volumes out kept
    write_fault_wrapper

    volumes=$(run_volumes)
    faulted_snapshot "${P}_vault_recovery:/src:ro" 1 create >/dev/null
    [[ "$(run_volumes)" = "$volumes" ]] || fail "an interrupted create left a snapshot behind"
    up
    verify_upgraded_with_writes "after an interrupted create"

    faulted_snapshot "${P}_vault_recovery:/src:ro" 1 restore "$good" >/dev/null
    [[ "$(run_volumes)" = "$volumes" ]] || fail "an interrupted preservation left a snapshot behind"
    up
    verify_upgraded_with_writes "after a restore interrupted while preserving"

    out=$(faulted_snapshot "${P}_vault_recovery:/live" 1 restore "$good")
    grep -q "previous live content is back in place" <<<"$out" || fail "live content was not put back: $out"
    kept=$(snapshot_name "$out" "Previous live content preserved in")
    docker volume inspect "$kept" >/dev/null || fail "the preserved snapshot was removed"
    up
    verify_upgraded_with_writes "after a restore interrupted while overwriting"

    out=$(faulted_snapshot "${P}_vault_recovery:/live" 2 restore "$good")
    grep -q "Could not put it back" <<<"$out" || fail "unexpected result of a double failure: $out"
    [[ -z "$(compose ps -q --status running)" ]] || fail "services were started over partly restored volumes"
    kept=$(snapshot_name "$out" "Previous live content preserved in")
    volume_snapshot restore "$kept" >/dev/null || fail "could not restore the preserved content"
    up
    verify_upgraded_with_writes "recovered from the preserved snapshot"
    log "  ok: interrupted create, preservation, overwrite, and put-back all kept the live content recoverable"
}

# A restore that cannot get one of its images has to refuse while the target is
# still whole: same containers, same volumes.
check_restore_preflight() {
    local states volumes out
    states=$(container_states); volumes=$(run_volumes)
    printf 'services:\n  vault: {image: "%s-absent-image:none"}\n' "$BASE" > "$STAGE/absent.yml"
    if out=$(bash "$STAGE/scripts/restore-bundle.sh" --bundle "$BUNDLE" -p "$P" --env-file "$STAGE/.env" --yes \
        -f "$STAGE/docker-compose.yml" -f "$STAGE/docker-compose.prod.yml" \
        -f "$STAGE/isolation.yml" -f "$STAGE/pins.yml" -f "$STAGE/absent.yml" 2>&1); then
        fail "restore accepted a configuration with a missing image"
    fi
    grep -qF "not on this host; nothing was changed" <<<"$out" || fail "restore failed for another reason: $out"
    grep -qF "${BASE}-absent-image:none" <<<"$out" || fail "restore did not name the missing image: $out"
    [[ "$(container_states)" = "$states" ]] || fail "the refused restore touched containers"
    [[ "$(run_volumes)" = "$volumes" ]] || fail "the refused restore changed the volumes"
    log "  ok: restore refused a missing image before changing the running target"
}

# ---------------------------------------------------------------- stack

check_byo_tls() {
    local served want
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
        -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" \
        -keyout "$STAGE/certs/key.pem" -out "$STAGE/certs/fullchain.pem" >/dev/null 2>&1
    chmod 644 "$STAGE/certs/key.pem"
    sed -i 's/^PRAXIS_TLS_MODE=.*/PRAXIS_TLS_MODE=byo/' "$STAGE/.env"
    up --no-deps --force-recreate caddy
    cp "$STAGE/caddy-root.crt" "$STAGE/caddy-root.keep"
    cp "$STAGE/certs/fullchain.pem" "$STAGE/caddy-root.crt"
    wait_ingress
    want=$(openssl x509 -in "$STAGE/certs/fullchain.pem" -noout -fingerprint -sha256)
    served=$(openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername localhost </dev/null 2>/dev/null \
        | openssl x509 -noout -fingerprint -sha256)
    [[ "$served" = "$want" ]] || fail "$1: BYO certificate was not served"
    check_ingress
    cp "$STAGE/caddy-root.keep" "$STAGE/caddy-root.crt"
    sed -i 's/^PRAXIS_TLS_MODE=.*/PRAXIS_TLS_MODE=internal/' "$STAGE/.env"
    up --no-deps --force-recreate caddy
    wait_ingress
    log "  ok: BYO TLS served and verified on $1, then back to the internal CA"
}

container_ids() { compose ps -q | sort | tr '\n' ' '; }

scenario_stack() {
    local before out good kept
    check_empty_volume_refusal
    P="${BASE}-stack"; PROJECTS+=("$P")
    log "=== stack: previous pins on empty volumes"
    set_pins db db_backup vault caddy
    seed_vault_sources
    up
    seed
    assert_schema_needs_no_reindex
    verify "previous stack" "$PREVIOUS_POSTGRES_IMAGE" "$PREVIOUS_BACKUP_IMAGE" "$PREVIOUS_OPENBAO_IMAGE" "$PREVIOUS_CADDY_IMAGE"
    check_byo_tls "previous Caddy"

    log "=== pre-upgrade backup bundle and the guide's volume snapshot"
    wait_sidecar
    BASE_FINGERPRINT=$(db_fingerprint)
    bash "$STAGE/scripts/backup-bundle.sh" -p "$P" -o "$STAGE/bundles" --include-recovery \
        -f "$STAGE/docker-compose.yml" -f "$STAGE/docker-compose.prod.yml" \
        -f "$STAGE/isolation.yml" -f "$STAGE/pins.yml" >/dev/null || fail "backup bundle failed"
    BUNDLE=$(ls "$STAGE"/bundles/*.bundle.enc)
    out=$(volume_snapshot create 2>&1) || fail "snapshot create failed: $out"
    good=$(snapshot_name "$out" "Snapshot complete")
    volume_snapshot verify "$good" >/dev/null || fail "the new snapshot does not verify"
    up
    check_snapshot_refusals "$good"

    log "=== documented pre-upgrade validation of the Caddyfile with the target image"
    set_pins
    compose run --rm --no-deps caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile \
        >/dev/null 2>&1 || fail "target Caddy rejects the shipped Caddyfile"

    log "=== service by service: db"
    set_pins db_backup vault caddy
    up --no-deps db
    wait_ingress
    reindex_after_db_upgrade
    verify "db upgraded, previous sidecar" "$TARGET_POSTGRES_IMAGE" "$PREVIOUS_BACKUP_IMAGE" "$PREVIOUS_OPENBAO_IMAGE" "$PREVIOUS_CADDY_IMAGE"

    log "=== service by service: db_backup"
    set_pins vault caddy
    local dumps
    dumps=$(compose exec -T db_backup sh -c 'sha256sum /backups/*.dump')
    up --no-deps db_backup
    verify "db and sidecar upgraded" "$TARGET_POSTGRES_IMAGE" "$TARGET_BACKUP_IMAGE" "$PREVIOUS_OPENBAO_IMAGE" "$PREVIOUS_CADDY_IMAGE"
    compose exec -T db_backup sh -c 'sha256sum -c -s' <<<"$dumps" \
        || fail "dumps written by the previous sidecar did not survive its replacement"
    log "  ok: dumps from the previous sidecar are unchanged under the target sidecar"

    log "=== service by service: vault"
    set_pins caddy
    up --no-deps vault
    verify "db, sidecar, and vault upgraded" "$TARGET_POSTGRES_IMAGE" "$TARGET_BACKUP_IMAGE" "$TARGET_OPENBAO_IMAGE" "$PREVIOUS_CADDY_IMAGE"

    log "=== service by service: caddy"
    set_pins
    up --no-deps caddy
    verify "all services upgraded" "$TARGET_POSTGRES_IMAGE" "$TARGET_BACKUP_IMAGE" "$TARGET_OPENBAO_IMAGE" "$TARGET_CADDY_IMAGE"

    log "=== normal combined entry point, then a full recreate"
    before=$(container_ids)
    up
    [[ "$(container_ids)" = "$before" ]] || fail "a plain up -d recreated containers after the stepwise upgrade"
    down
    up
    verify "target stack after down/up" "$TARGET_POSTGRES_IMAGE" "$TARGET_BACKUP_IMAGE" "$TARGET_OPENBAO_IMAGE" "$TARGET_CADDY_IMAGE"
    check_byo_tls "target Caddy"
    compose exec -T -e PRAXIS_TLS_MODE=acme -e PRAXIS_ACME_EMAIL=ops@example.com caddy \
        caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 \
        || fail "target Caddy rejects the acme mode configuration"
    log "  ok: acme mode configuration validates (no issuance attempted)"

    log "=== writes after the upgrade"
    POST_SECRET="post-$(openssl rand -hex 8)"
    POST_ID=$(create_credential smoke-post-upgrade "$POST_SECRET")
    expect_secret "$POST_ID" "$POST_SECRET"
    sql "CREATE TABLE upgrade_probe.post_upgrade AS SELECT 1 AS v" >/dev/null
    bao_in 'VAULT_TOKEN=$(cat /vault/data/backend-token) bao kv put praxis/smoke-post v=1 >/dev/null'
    POST_FINGERPRINT=$(db_fingerprint)

    log "=== bundle restore preflight against the running upgraded stack"
    check_restore_preflight

    log "=== interrupted snapshot and restore runs on the upgraded stack"
    check_interrupted_restores "$good"

    log "=== rollback: restore the snapshot, then start the previous pins"
    out=$(volume_snapshot restore "$good" 2>&1) || fail "rollback restore failed: $out"
    kept=$(snapshot_name "$out" "Previous live content preserved in")
    set_pins db db_backup vault caddy
    up
    verify "restored previous stack" "$PREVIOUS_POSTGRES_IMAGE" "$PREVIOUS_BACKUP_IMAGE" "$PREVIOUS_OPENBAO_IMAGE" "$PREVIOUS_CADDY_IMAGE"
    [[ "$(sql "SELECT to_regclass('upgrade_probe.post_upgrade') IS NULL")" = "t" ]] || fail "post-upgrade table survived the restore"
    bao_in '! VAULT_TOKEN=$(cat /vault/data/backend-token) bao kv get praxis/smoke-post >/dev/null 2>&1' \
        || fail "post-upgrade secret survived the restore"
    [[ "$(status_of -H "@$STAGE/auth.hdr" "$URL/api/backend/credentials/$POST_ID")" = "404" ]] \
        || fail "post-upgrade credential survived the restore"
    log "  ok: post-upgrade writes are gone, pre-upgrade state is intact"

    log "=== return to the preserved upgraded state, then roll back again"
    out=$(volume_snapshot restore "$kept" 2>&1) || fail "restoring the preserved state failed: $out"
    set_pins
    up
    verify_upgraded_with_writes "preserved upgraded state"
    volume_snapshot restore "$good" >/dev/null || fail "second rollback restore failed"
    set_pins db db_backup vault caddy
    up
    verify "restored previous stack again" "$PREVIOUS_POSTGRES_IMAGE" "$PREVIOUS_BACKUP_IMAGE" "$PREVIOUS_OPENBAO_IMAGE" "$PREVIOUS_CADDY_IMAGE"

    log "=== combined upgrade: everything at once through the normal entry point"
    set_pins
    up
    wait_ingress
    reindex_after_db_upgrade
    verify "combined upgrade" "$TARGET_POSTGRES_IMAGE" "$TARGET_BACKUP_IMAGE" "$TARGET_OPENBAO_IMAGE" "$TARGET_CADDY_IMAGE"

    log "=== observation: in-place image downgrade on upgraded volumes (not the documented rollback)"
    set_pins db db_backup vault caddy
    up
    verify "in-place downgrade" "$PREVIOUS_POSTGRES_IMAGE" "$PREVIOUS_BACKUP_IMAGE" "$PREVIOUS_OPENBAO_IMAGE" "$PREVIOUS_CADDY_IMAGE"
    down -v

    restore_bundle "previous" db db_backup vault caddy
    restore_bundle "target"
}

# What the restore script itself left running, before any later `up`: every
# service of the target's profile set, and the proxy only when it is configured.
assert_restored_set() {
    local expect_proxy="$1" service state count=0 caddy=0
    while read -r service state; do
        count=$((count + 1))
        [[ "$state" = running ]] || fail "straight after restore, $service is $state"
        [[ "$service" != caddy ]] || caddy=1
    done < <(compose ps -a --format '{{.Service}} {{.State}}')
    if [[ "$expect_proxy" = 1 ]]; then
        [[ "$caddy" = 1 && "$count" -eq 8 ]] || fail "a proxy-enabled restore left $count services (caddy: $caddy), expected 8 with caddy"
    else
        [[ "$caddy" = 0 && "$count" -eq 7 ]] || fail "a bundled-only restore left $count services (caddy: $caddy), expected 7 without caddy"
    fi
    log "  straight after restore, before any up: $count services running, proxy $([[ $caddy = 1 ]] && echo present || echo absent)"
}

# The documented restore tool, applied to the pre-upgrade bundle.
restore_bundle() {
    local label="$1"; shift
    P="${BASE}-restore-$label"; PROJECTS+=("$P")
    log "=== restore the pre-upgrade bundle into a fresh project under the $label pins"
    set_pins "$@"
    precreate_vault_sources "$P"
    # The previous-pin restore is a bundled-only target and the target-pin
    # restore is a proxy-enabled one, both fresh, so each shape is restored
    # and looked at before anything else can start a missing service.
    local profiles=bundled expect_proxy=0
    if [[ $# -eq 0 ]]; then profiles=bundled,proxy; expect_proxy=1; fi
    sed "s/^COMPOSE_PROFILES=.*/COMPOSE_PROFILES=$profiles/" "$STAGE/.env" > "$STAGE/restore.env"
    bash "$STAGE/scripts/restore-bundle.sh" --bundle "$BUNDLE" -p "$P" --env-file "$STAGE/restore.env" --yes \
        -f "$STAGE/docker-compose.yml" -f "$STAGE/docker-compose.prod.yml" \
        -f "$STAGE/isolation.yml" -f "$STAGE/pins.yml" > "$STAGE/restore.log" 2>&1 \
        || { tail -40 "$STAGE/restore.log" >&2; fail "bundle restore failed under $label pins"; }
    assert_restored_set "$expect_proxy"
    up
    # A bundle does not carry caddy_data, so a fresh project has a new internal CA.
    fetch_caddy_root "$STAGE/caddy-root.crt"
    wait_ingress
    login
    expect_secret "$CRED_ID" "$PROBE_SECRET"
    [[ "$(bao_identity)" = "$BASE_IDENTITY" ]] || fail "OpenBao identity differs after bundle restore"
    [[ "$(db_fingerprint)" = "$BASE_FINGERPRINT" ]] || fail "database content differs after bundle restore"
    db_integrity
    if [[ $# -eq 0 ]]; then check_sidecar "$TARGET_BACKUP_IMAGE"; else check_sidecar "$PREVIOUS_BACKUP_IMAGE"; fi
    backup_roundtrip
    log "  ok: bundle restore under $label pins: $(sql 'SHOW server_version'), $(bao_in 'bao version' | cut -d' ' -f1,2)"
    down -v
}

# ---------------------------------------------------------------- migrate

scenario_migrate() {
    local fixture name from to head
    for fixture in "$STAGE"/backend/tests/fixtures/upgrade/*.sql; do
        name=$(basename "$fixture" .sql)
        P="${BASE}-mig-${name//_/-}"; PROJECTS+=("$P")
        log "=== migrate: $name fixture, populated on $PREVIOUS_POSTGRES_IMAGE"
        set_pins db
        seed_vault_sources
        up db
        sql "DROP SCHEMA public CASCADE; CREATE SCHEMA public;" >/dev/null
        psql_db < "$fixture" >/dev/null
        psql_db >/dev/null <<'EOF'
SET search_path = public;
INSERT INTO groups (id, name, description, created_at, updated_at) SELECT 900000 + g, 'mig-group-' || g, md5(g::text), now(), now() FROM generate_series(1, 2000) g;
INSERT INTO credentials (id, name, auth_method, username, vault_path, created_at, updated_at) SELECT 900000 + g, 'mig-cred-' || g, 'password', 'u' || g, 'credentials/mig-' || g, now(), now() FROM generate_series(1, 2000) g;
EOF
        local rows_sql="SELECT md5(string_agg(g.id || g.name || g.description, ',' ORDER BY g.id)) FROM public.groups g WHERE g.name LIKE 'mig-group-%' UNION ALL SELECT md5(string_agg(c.id || c.name || c.username || c.vault_path, ',' ORDER BY c.id)) FROM public.credentials c WHERE c.name LIKE 'mig-cred-%'"
        local rows_before
        rows_before=$(sql "$rows_sql")
        from=$(sql "SELECT version_num FROM public.alembic_version")
        set_pins
        up --no-deps db
        [[ "$(sql 'SHOW server_version')" = "$(tag_version "$TARGET_POSTGRES_IMAGE")" ]] || fail "db did not move to the target"
        up vault backend
        to=$(sql "SELECT version_num FROM public.alembic_version")
        head=$(compose exec -T backend alembic heads | awk '{print $1}')
        [[ "$to" = "$head" && "$to" != "$from" ]] || fail "$name: migrated $from -> $to, head is $head"
        [[ "$(sql "$rows_sql")" = "$rows_before" ]] \
            || fail "$name: seeded rows changed across migration"
        compose restart backend >/dev/null 2>&1
        up backend
        log "  ok: $from -> $to on PostgreSQL $(sql 'SHOW server_version'); 4000 seeded rows intact"
        down -v
    done
}

# ---------------------------------------------------------------- clean

scenario_clean() {
    P="${BASE}-clean"; PROJECTS+=("$P")
    log "=== clean install of the target pins through the normal entry points"
    set_pins
    seed_vault_sources
    up
    seed
    assert_schema_needs_no_reindex
    verify "clean install" "$TARGET_POSTGRES_IMAGE" "$TARGET_BACKUP_IMAGE" "$TARGET_OPENBAO_IMAGE" "$TARGET_CADDY_IMAGE"
    down
    up
    verify "clean install after down/up" "$TARGET_POSTGRES_IMAGE" "$TARGET_BACKUP_IMAGE" "$TARGET_OPENBAO_IMAGE" "$TARGET_CADDY_IMAGE"
    down -v
}

# ---------------------------------------------------------------- proxy

scenario_proxy() {
    local label image net stub caddy client mode block=64
    log "=== proxy behaviour: shipped Caddyfile, stub upstream, previous and target"
    cat > "$STAGE/stub.js" <<'EOF'
const http = require('http'), crypto = require('crypto');
const server = http.createServer((req, res) => {
  if (req.url === '/gap') {
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.write('data: first\n\n');
    setTimeout(() => res.end('data: second\n\n'), 75000);
  } else if (req.url === '/late') {
    setTimeout(() => res.end('late'), 75000);
  } else if (req.url === '/echo') {
    const h = crypto.createHash('sha256'); let n = 0;
    req.on('data', (d) => { h.update(d); n += d.length; });
    req.on('end', () => res.end(n + ' ' + h.digest('hex')));
  } else if (req.url === '/big') {
    res.writeHead(200, { 'content-type': 'application/octet-stream' });
    res.end(Buffer.alloc(32 * 1024 * 1024, 7));
  } else { res.end('ok'); }
});
server.on('upgrade', (req, sock) => {
  const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  sock.on('data', (d) => { const len = d[1] & 127, mask = d.subarray(2, 6), body = Buffer.from(d.subarray(6, 6 + len));
    body.forEach((_, i) => { body[i] ^= mask[i % 4]; }); sock.write(Buffer.concat([Buffer.from([0x81, len]), body])); });
  sock.on('error', () => {});
});
server.requestTimeout = 0;
server.listen(3000);
EOF
    cat > "$STAGE/client.js" <<'EOF'
const https = require('https'), fs = require('fs'), crypto = require('crypto');
const ca = fs.readFileSync('/tmp/root.crt');
const base = { host: 'caddy.test', port: 443, servername: 'caddy.test', ca, agent: false };
const call = (path, opts = {}, body) => new Promise((ok) => {
  const req = https.request({ ...base, path, ...opts }, (res) => {
    const parts = []; res.on('data', (d) => parts.push(d));
    res.on('end', () => ok({ status: res.statusCode, body: Buffer.concat(parts), complete: res.complete }));
    res.on('aborted', () => ok({ status: res.statusCode, body: Buffer.concat(parts), complete: false }));
  });
  req.on('error', (e) => ok({ error: e.code || e.message }));
  req.end(body);
});
const ws = () => new Promise((ok) => {
  const req = https.request({ ...base, path: '/ws', headers: { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': crypto.randomBytes(16).toString('base64') } });
  req.on('upgrade', (res, sock) => {
    setTimeout(() => { const mask = Buffer.from([1, 2, 3, 4]), msg = Buffer.from('after-idle');
      msg.forEach((_, i) => { msg[i] ^= mask[i % 4]; }); sock.write(Buffer.concat([Buffer.from([0x81, 0x80 | msg.length]), mask, msg])); }, 75000);
    sock.on('data', (d) => { ok(d.subarray(2).toString()); sock.destroy(); });
    sock.on('close', () => ok('closed'));
  });
  req.on('response', (r) => ok('HTTP ' + r.statusCode));
  req.on('error', (e) => ok(e.code || e.message));
  req.end();
});
(async () => {
  const upload = crypto.randomBytes(32 * 1024 * 1024);
  const [gap, late, sock, echo, big] = await Promise.all([call('/gap'), call('/late'), ws(),
    call('/echo', { method: 'POST', headers: { 'content-length': upload.length } }, upload), call('/big')]);
  const out = {
    stream_75s_gap: gap.complete && gap.body.includes('second') ? 'delivered' : 'cut ' + JSON.stringify(gap.error || gap.status),
    response_after_75s: late.error || late.status + ' ' + late.body,
    websocket_75s_idle: sock,
    upload_32MiB: echo.body && echo.body.toString() === upload.length + ' ' + crypto.createHash('sha256').update(upload).digest('hex') ? 'intact' : 'bad',
    download_32MiB: big.body && big.body.length === upload.length ? 'intact' : 'bad',
  };
  console.log(JSON.stringify(out));
  process.exit(JSON.stringify(out) === JSON.stringify({ stream_75s_gap: 'delivered', response_after_75s: '200 late', websocket_75s_idle: 'after-idle', upload_32MiB: 'intact', download_32MiB: 'intact' }) ? 0 : 1);
})();
EOF
    local pids=()
    for label in previous target; do
        if [[ "$label" = previous ]]; then image="$PREVIOUS_CADDY_IMAGE"; else image="$TARGET_CADDY_IMAGE"; fi
        net="${BASE}-proxy-$label"; stub="${net}-stub"; caddy="${net}-caddy"; client="${net}-client"
        docker network create --subnet "${SUBNET_PREFIX}.${block}/27" "$net" >/dev/null; EXTRA_NETWORKS+=("$net")
        block=$((block + 32))
        docker create --name "$stub" --network "$net" --network-alias frontend "$STUB_IMAGE" node /tmp/stub.js >/dev/null
        EXTRA_CONTAINERS+=("$stub")
        docker cp "$STAGE/stub.js" "$stub:/tmp/stub.js" >/dev/null
        docker start "$stub" >/dev/null
        docker create --name "$caddy" --network "$net" --network-alias caddy.test \
            -e PRAXIS_DOMAIN=caddy.test -e PRAXIS_TLS_MODE=internal "$image" >/dev/null
        EXTRA_CONTAINERS+=("$caddy")
        remember_mounts "$caddy"
        docker cp "$STAGE/caddy/Caddyfile" "$caddy:/etc/caddy/Caddyfile" >/dev/null
        docker cp "$STAGE/caddy/tls" "$caddy:/etc/caddy/tls" >/dev/null
        docker start "$caddy" >/dev/null
        for _ in $(seq 1 60); do
            docker cp "$caddy:/data/caddy/pki/authorities/local/root.crt" "$STAGE/proxy-$label.crt" >/dev/null 2>&1 && break
            sleep 1
        done
        sleep 3
        docker create --name "$client" --network "$net" "$STUB_IMAGE" node /tmp/client.js >/dev/null
        EXTRA_CONTAINERS+=("$client")
        docker cp "$STAGE/proxy-$label.crt" "$client:/tmp/root.crt" >/dev/null
        docker cp "$STAGE/client.js" "$client:/tmp/client.js" >/dev/null
        for mode in internal byo acme; do
            docker exec -e PRAXIS_TLS_MODE="$mode" -e PRAXIS_ACME_EMAIL=ops@example.com "$caddy" \
                caddy adapt --config /etc/caddy/Caddyfile --adapter caddyfile 2>/dev/null > "$STAGE/adapt-$label-$mode.json"
            [[ -s "$STAGE/adapt-$label-$mode.json" ]] || fail "$label Caddy could not adapt $mode mode"
        done
        docker start -a "$client" > "$STAGE/proxy-$label.out" 2>&1 &
        pids+=("$!:$label")
    done
    local entry rc=0
    for entry in "${pids[@]}"; do
        wait "${entry%%:*}" || rc=1
        log "  ${entry##*:}: $(cat "$STAGE/proxy-${entry##*:}.out")"
    done
    [[ $rc -eq 0 ]] || fail "proxy behaviour differs from what Praxis relies on"
    for mode in internal byo acme; do
        cmp -s "$STAGE/adapt-previous-$mode.json" "$STAGE/adapt-target-$mode.json" \
            || fail "adapted $mode configuration differs between Caddy versions"
    done
    log "  ok: adapted internal, byo, and acme configuration is identical across both versions"
}

# ---------------------------------------------------------------- main

log "previous: $PREVIOUS_POSTGRES_IMAGE $PREVIOUS_BACKUP_IMAGE $PREVIOUS_OPENBAO_IMAGE $PREVIOUS_CADDY_IMAGE"
log "target:   $TARGET_POSTGRES_IMAGE $TARGET_BACKUP_IMAGE $TARGET_OPENBAO_IMAGE $TARGET_CADDY_IMAGE"
stage_tree
for scenario in $SCENARIOS; do
    "scenario_$scenario"
done
log "PASS: $SCENARIOS"
