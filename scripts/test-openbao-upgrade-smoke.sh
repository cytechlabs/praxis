#!/usr/bin/env bash
# Existing-volume upgrade smoke for the bundled secrets runtime.
#
# An operator upgrading an EXISTING install keeps the same `vault_data` /
# `vault_recovery` volumes, so the pinned OpenBao must read a barrier, tokens,
# and engine state written by whatever ran there before. This smoke proves that
# from both earlier bundled runtimes, plus the way back and a clean install.
#
# Throwaway containers over throwaway volumes: no host ports, no compose, and no
# bind mounts. Only tracked vault config and scripts are copied into each
# container, so untracked or ignored files never reach one and nothing in the
# checkout is writable from inside one.
#
# The script restarts itself with only PATH, TMPDIR, and the settings below, a
# private HOME, and an empty Docker client config. Every resource carries a
# random run ID, and a run refuses an ID that is already in use.
#
# Phases:
#
#   A  Provision volumes with HashiCorp Vault 1.15.4. The move to OpenBao was a
#      pure `vault ` -> `bao ` rename in the scripts, so inverting it on the
#      CURRENT scripts reproduces the old ones without needing git history.
#   B  Boot the previously pinned OpenBao on a copy of those volumes and write
#      more data, producing an authentic volume from the previous pin.
#   C  Take a cold snapshot, then boot the target OpenBao on the same volumes.
#      Old tokens, KV data, SSH CA, agent CA, and broker TLS must be preserved,
#      and KV write, SSH signing, and certificate issue must work.
#   D  Replace the target container again (the sealed-restart path).
#   E  Roll back: restore the cold snapshot into empty volumes and boot the
#      previous pin. Pre-upgrade data is back and post-upgrade writes are gone.
#   F  Boot the target OpenBao directly on the untouched Vault 1.15.4 volumes.
#   G  Clean install: boot the target OpenBao on empty volumes.
#
# This is a heavy Docker smoke (pulls three images); it is NOT part of the CI
# lanes. Run it before a release that touches the bundled secrets runtime. The
# CI-runnable source contracts live in
# backend/tests/services/test_pra311_openbao_runtime_contract.py and
# backend/tests/services/test_pra467_service_pins.py.
#
# Usage:  scripts/test-openbao-upgrade-smoke.sh
# Env:    OLD_VAULT_IMAGE         (default hashicorp/vault:1.15.4)
#         PREVIOUS_OPENBAO_IMAGE  (default openbao/openbao:2.6.1)
#         OPENBAO_IMAGE           (default openbao/openbao:2.6.6; the base the
#                                 runtime Dockerfile must name)
#         OPENBAO_RUNTIME_IMAGE   prebuilt target runtime; built from the staged
#                                 Dockerfile (and removed afterwards) if unset
#         SMOKE_RUN_ID            16 hex digits (default random)

set -euo pipefail

SMOKE_SETTINGS=(OLD_VAULT_IMAGE PREVIOUS_OPENBAO_IMAGE OPENBAO_IMAGE OPENBAO_RUNTIME_IMAGE SMOKE_RUN_ID)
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
        *) echo "[openbao-upgrade-smoke] FAIL: unexpected inherited setting $name" >&2; exit 1 ;;
    esac
done

OLD_VAULT_IMAGE="${OLD_VAULT_IMAGE:-hashicorp/vault:1.15.4}"
PREVIOUS_OPENBAO_IMAGE="${PREVIOUS_OPENBAO_IMAGE:-openbao/openbao:2.6.1}"
OPENBAO_IMAGE="${OPENBAO_IMAGE:-openbao/openbao:2.6.6}"
HELPER_IMAGE="alpine:3.19.9"

REPO="$(cd "$(dirname "$0")/.." && pwd)"
RUN_ID="${SMOKE_RUN_ID:-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')}"
PROJ="praxis-openbao-smoke-$RUN_ID"
CONTAINER="${PROJ}-server"
VOLUMES=()
ANONYMOUS=()
SERVER_CREATED=0
BUILT_IMAGE=""

log() { echo "[openbao-upgrade-smoke] $*"; }
fail() { echo "[openbao-upgrade-smoke] FAIL: $*" >&2; exit 1; }

[[ "$RUN_ID" =~ ^[0-9a-f]{16}$ ]] || fail "SMOKE_RUN_ID must be 16 hex digits"

STAGE="$(mktemp -d -t praxis-openbao-smoke-XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/home" "$STAGE/docker-config"
printf '{"auths":{}}\n' > "$STAGE/docker-config/config.json"
export HOME="$STAGE/home" DOCKER_CONFIG="$STAGE/docker-config"

resources_of_this_run() {
    local listing
    listing=$(docker ps -a --format '{{.Names}}' && docker volume ls --format '{{.Name}}' &&
        docker image ls --format '{{.Repository}}') || return 1
    { grep -E "^${PROJ}-" <<<"$listing" || true; }
}

# A run creates, and later removes, only names under its own ID.
existing=$(resources_of_this_run) || fail "could not list existing Docker resources"
[[ -z "$existing" ]] || fail "run ID $RUN_ID is already in use, nothing was changed: $(tr '\n' ' ' <<<"$existing")"

# The images declare anonymous volumes. Record the ones this run's container
# mounts, in whatever state a start left it, before removing it.
remember_server_mounts() {
    local names name
    names=$(docker inspect "$CONTAINER" --format '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}') || return 1
    for name in $names; do
        if [[ "$name" =~ ^[0-9a-f]{64}$ && " ${ANONYMOUS[*]-} " != *" $name "* ]]; then
            ANONYMOUS+=("$name")
            log "  anonymous volume inventoried: $name"
        fi
    done
}

remove_server() {
    [ "$SERVER_CREATED" = 1 ] || return 0
    remember_server_mounts || return 1
    docker rm -f -v "$CONTAINER" >/dev/null || return 1
    SERVER_CREATED=0
}

cleanup() {
    local rc=$? item left=()
    trap - EXIT
    set +e
    remove_server || left+=("container:$CONTAINER")
    for item in "${ANONYMOUS[@]:-}" "${VOLUMES[@]:-}"; do
        [[ -n "$item" ]] || continue
        docker volume inspect "$item" >/dev/null 2>&1 && docker volume rm "$item" >/dev/null 2>&1
        docker volume inspect "$item" >/dev/null 2>&1 && left+=("volume:$item")
    done
    [[ -z "$BUILT_IMAGE" ]] || docker image rm "$BUILT_IMAGE" >/dev/null 2>&1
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

new_volume() {
    # `docker volume create` succeeds on an existing volume, so refuse first.
    ! docker volume inspect "${PROJ}-$1" >/dev/null 2>&1 || fail "volume ${PROJ}-$1 already exists"
    docker volume create "${PROJ}-$1" >/dev/null
    VOLUMES+=("${PROJ}-$1")
}

# new_pair NAME: empty data + recovery volumes.
new_pair() { new_volume "$1-data"; new_volume "$1-rec"; }

# copy_pair FROM TO: cold copy of a stopped pair into a new pair.
copy_pair() {
    new_pair "$2"
    for part in data rec; do
        docker run --rm \
            -v "${PROJ}-$1-${part}:/from:ro" -v "${PROJ}-$2-${part}:/to" \
            "$HELPER_IMAGE" cp -a /from/. /to/
    done
}

# Boot a secrets container the way compose does: root (the startup scripts need
# it to chown), IPC_LOCK, the tracked config and scripts, and a volume pair. The
# target runtime carries its tools; earlier images installed them at startup.
boot() {
    _image="$1"; _scripts="$2"; _pair="$3"
    _start="chmod +x /vault/scripts/*.sh && sh /vault/scripts/startup.sh"
    [ "$_image" = "$OPENBAO_RUNTIME_IMAGE" ] || _start="apk add --no-cache jq openssl >/dev/null && $_start"
    remove_server
    docker create --name "$CONTAINER" --user 0:0 --cap-add IPC_LOCK \
        -e VAULT_ADDR=http://127.0.0.1:8200 \
        -e PRAXIS_VAULT_RECOVERY_DIR=/vault/recovery \
        -v "${PROJ}-${_pair}-data:/vault/data" \
        -v "${PROJ}-${_pair}-rec:/vault/recovery" \
        "$_image" \
        sh -c "$_start" >/dev/null
    SERVER_CREATED=1
    remember_server_mounts
    # Copying the `vault` directory into / works whether or not the image
    # already ships /vault or any of its subdirectories.
    docker cp "$STAGE/$_scripts/vault" "$CONTAINER:/" >/dev/null
    docker start "$CONTAINER" >/dev/null
    wait_provisioned
}

# startup.sh logs "initialization complete; supervising" only after init returns
# 0, i.e. unsealed AND all engines, tokens, and files provisioned.
wait_provisioned() {
    _t=0
    while [ "$_t" -lt 120 ]; do
        if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" != "true" ]; then
            docker logs "$CONTAINER" 2>&1 | tail -30 >&2
            fail "secrets container exited during startup"
        fi
        if docker logs "$CONTAINER" 2>&1 | grep -q "initialization complete; supervising"; then
            return 0
        fi
        _t=$((_t + 1)); sleep 1
    done
    docker logs "$CONTAINER" 2>&1 | tail -30 >&2
    fail "secrets container did not finish provisioning in time"
}

# Stop cleanly before a snapshot, so file storage is quiescent.
stop_server() {
    docker stop -t 30 "$CONTAINER" >/dev/null
    remove_server
}

in_server() { docker exec "$CONTAINER" sh -ec "export VAULT_ADDR=http://127.0.0.1:8200; $1"; }

require_version() {
    _line=$(docker exec "$CONTAINER" sh -c "$1 version" | head -1)
    log "runtime: $_line"
}

kv_put() {
    in_server "VAULT_TOKEN=\$(cat /vault/data/backend-token) $1 kv put praxis/$2 value=$3 >/dev/null"
}

kv_expect() {
    in_server "got=\$(VAULT_TOKEN=\$(cat /vault/data/backend-token) bao kv get -field=value praxis/$1); [ \"\$got\" = $2 ]" \
        || fail "persisted secret praxis/$1 did not read back"
}

kv_expect_absent() {
    in_server "! VAULT_TOKEN=\$(cat /vault/data/backend-token) bao kv get praxis/$1 >/dev/null 2>&1" \
        || fail "praxis/$1 should not exist"
}

# Digest of identity material as served and as written. The backend token is
# part of the digest, which stays inside this script and is never printed.
identity() {
    in_server '
        export VAULT_TOKEN=$(cat /vault/recovery/root-token)
        {
            bao read -field=public_key ssh-client-signer/config/ca
            bao read -field=certificate praxis-agent-ca/cert/ca
            bao read -field=certificate praxis-broker-ca/cert/ca
            cat /vault/data/ssh-ca-public-key /vault/data/agent-ca-cert.pem \
                /vault/data/broker/ca.crt /vault/data/broker/server.crt \
                /vault/data/broker/server.key /vault/data/backend-token \
                /vault/recovery/init-keys.json
        } | sha256sum | cut -d" " -f1
    '
}

# Everything the application relies on, exercised with the persisted backend
# service token.
assert_service() {
    in_server '
        export VAULT_TOKEN=$(cat /vault/data/backend-token)

        pol=$(bao token lookup -format=json | jq -r ".data.policies | sort | join(\",\")")
        case "$pol" in *backend-service*) ;; *) echo "token lost backend-service policy: $pol" >&2; exit 1;; esac

        bao kv put praxis/probe-write v=ok >/dev/null
        [ "$(bao kv get -field=v praxis/probe-write)" = ok ]

        apk add --no-cache openssh-keygen >/dev/null
        rm -f /tmp/uk /tmp/uk.pub
        ssh-keygen -t rsa -b 2048 -f /tmp/uk -N "" -q
        bao write -field=signed_key ssh-client-signer/sign/praxis-user \
            public_key=@/tmp/uk.pub valid_principals=testuser > /tmp/uk-cert.pub
        ssh-keygen -L -f /tmp/uk-cert.pub | grep -q "testuser"
        ssh-keygen -L -f /tmp/uk-cert.pub | grep -q "rsa-sha2-256"

        openssl ecparam -name prime256v1 -genkey -noout -out /tmp/agent.key
        openssl req -new -key /tmp/agent.key -subj "/CN=probe.agent.praxis.internal" -out /tmp/agent.csr
        bao write -field=certificate praxis-agent-ca/sign/agent csr=@/tmp/agent.csr \
            common_name=probe.agent.praxis.internal uri_sans=praxis://system/1 ttl=10m > /tmp/agent.crt
        openssl verify -CAfile /vault/data/agent-ca-cert.pem /tmp/agent.crt >/dev/null

        bao write -field=certificate praxis-broker-ca/issue/server \
            common_name=backend alt_names=localhost,backend ip_sans=127.0.0.1 ttl=1h > /tmp/broker.crt
        openssl verify -CAfile /vault/data/broker/ca.crt /tmp/broker.crt >/dev/null
        openssl verify -CAfile /vault/data/broker/ca.crt /vault/data/broker/server.crt >/dev/null
        rm -f /tmp/uk /tmp/uk.pub /tmp/uk-cert.pub /tmp/agent.key /tmp/agent.csr /tmp/agent.crt /tmp/broker.crt
    ' || fail "secrets behaviour assertions failed"

    docker exec "$CONTAINER" sh -c '
        for f in /vault/data/backend-token /vault/data/ssh-ca-public-key /vault/data/agent-ca-cert.pem \
                 /vault/data/broker/server.crt /vault/data/broker/server.key /vault/data/broker/ca.crt \
                 /vault/recovery/root-token /vault/recovery/init-keys.json; do
            [ -s "$f" ] || { echo "MISSING $f" >&2; exit 1; }
        done
        [ ! -e /vault/data/root-token ] && [ ! -e /vault/data/init-keys.json ]
    ' || fail "expected runtime and operator recovery files are not where they belong"
}

# Stage exactly the tracked inputs. Untracked and ignored files stay behind.
for _tree in current vault-cli; do
    mkdir -p "$STAGE/$_tree"
    (cd "$REPO" && git ls-files -z -- vault/config vault/scripts vault/Dockerfile.openbao-runtime |
        tar --null -T - -cf -) | tar -xf - -C "$STAGE/$_tree"
    for _required in config/vault.hcl scripts/startup.sh scripts/init-vault.sh; do
        [ -f "$STAGE/$_tree/vault/$_required" ] || fail "tracked vault/$_required is missing"
    done
done
sed -i 's/\bbao /vault /g' "$STAGE"/vault-cli/vault/scripts/*.sh

DOCKERFILE="$STAGE/current/vault/Dockerfile.openbao-runtime"
[ -f "$DOCKERFILE" ] || fail "tracked vault/Dockerfile.openbao-runtime is missing"
grep -q "^FROM $OPENBAO_IMAGE@sha256:" "$DOCKERFILE" || fail "the runtime Dockerfile is not based on $OPENBAO_IMAGE"
if [[ -z "${OPENBAO_RUNTIME_IMAGE:-}" ]]; then
    OPENBAO_RUNTIME_IMAGE="${PROJ}-runtime:local"
    log "building the target runtime from the staged Dockerfile"
    docker build -q -f "$DOCKERFILE" -t "$OPENBAO_RUNTIME_IMAGE" "$STAGE/current/vault" >/dev/null \
        || fail "could not build the target runtime"
    BUILT_IMAGE="$OPENBAO_RUNTIME_IMAGE"
fi

# ---------------------------------------------------------------- PHASE A
log "PHASE A: provision volumes with $OLD_VAULT_IMAGE"
new_pair vault-era
boot "$OLD_VAULT_IMAGE" vault-cli vault-era
require_version vault
kv_put vault from-vault written-by-vault
VAULT_IDENTITY=$(in_server 'cat /vault/data/ssh-ca-public-key /vault/data/agent-ca-cert.pem /vault/data/broker/ca.crt /vault/data/backend-token | sha256sum | cut -d" " -f1')
stop_server

# ---------------------------------------------------------------- PHASE B
log "PHASE B: previous pin $PREVIOUS_OPENBAO_IMAGE on a copy of the Vault volumes"
copy_pair vault-era live
boot "$PREVIOUS_OPENBAO_IMAGE" current live
require_version bao
kv_expect from-vault written-by-vault
kv_put bao from-previous written-by-previous-pin
assert_service
PREVIOUS_IDENTITY=$(identity)
stop_server

# ---------------------------------------------------------------- PHASE C
log "PHASE C: cold snapshot, then target $OPENBAO_IMAGE on the same volumes"
copy_pair live snapshot
boot "$OPENBAO_RUNTIME_IMAGE" current live
require_version bao
kv_expect from-vault written-by-vault
kv_expect from-previous written-by-previous-pin
assert_service
[ "$(identity)" = "$PREVIOUS_IDENTITY" ] || fail "CA, token, or TLS identity changed across the upgrade"
kv_put bao from-target written-by-target
stop_server

# ---------------------------------------------------------------- PHASE D
log "PHASE D: replace the target container on the upgraded volumes (sealed restart)"
boot "$OPENBAO_RUNTIME_IMAGE" current live
kv_expect from-vault written-by-vault
kv_expect from-previous written-by-previous-pin
kv_expect from-target written-by-target
assert_service
[ "$(identity)" = "$PREVIOUS_IDENTITY" ] || fail "identity changed across a restart"
stop_server

# ---------------------------------------------------------------- PHASE E
log "PHASE E: restore the cold snapshot into empty volumes under $PREVIOUS_OPENBAO_IMAGE"
copy_pair snapshot restored
boot "$PREVIOUS_OPENBAO_IMAGE" current restored
require_version bao
kv_expect from-vault written-by-vault
kv_expect from-previous written-by-previous-pin
kv_expect_absent from-target
assert_service
[ "$(identity)" = "$PREVIOUS_IDENTITY" ] || fail "identity changed across the restore"
stop_server

# ---------------------------------------------------------------- PHASE F
log "PHASE F: target $OPENBAO_IMAGE directly on the Vault 1.15.4 volumes"
boot "$OPENBAO_RUNTIME_IMAGE" current vault-era
kv_expect from-vault written-by-vault
assert_service
[ "$(in_server 'cat /vault/data/ssh-ca-public-key /vault/data/agent-ca-cert.pem /vault/data/broker/ca.crt /vault/data/backend-token | sha256sum | cut -d" " -f1')" = "$VAULT_IDENTITY" ] \
    || fail "identity changed on the direct upgrade from Vault"
stop_server

# ---------------------------------------------------------------- PHASE G
log "PHASE G: clean install of $OPENBAO_IMAGE on empty volumes"
new_pair clean
boot "$OPENBAO_RUNTIME_IMAGE" current clean
kv_put bao from-clean written-on-clean-install
assert_service
CLEAN_IDENTITY=$(identity)
stop_server
boot "$OPENBAO_RUNTIME_IMAGE" current clean
kv_expect from-clean written-on-clean-install
[ "$(identity)" = "$CLEAN_IDENTITY" ] || fail "identity changed across a clean-install restart"

log "PASS: upgrades from $OLD_VAULT_IMAGE and $PREVIOUS_OPENBAO_IMAGE to $OPENBAO_IMAGE, snapshot rollback, and clean install."
