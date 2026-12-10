#!/usr/bin/env bash
# PRA-264: restore a full-app-state encrypted bundle (from scripts/backup-bundle.sh)
# into a FRESH bundled Praxis deployment.
#
# Restore is OFFLINE and destructive to the target project's volumes: it brings up
# a fresh bundled stack with empty volumes, populates vault_data / recordings_data /
# mirror_data (and vault_recovery when present in the bundle) from the bundle,
# restores PostgreSQL, then starts the full stack and waits for backend health.
#
# Fail-closed: the bundle's ciphertext is verified against its .sha256 sidecar
# (if present) BEFORE decryption; decryption uses the operator passphrase; every
# component is re-checksummed against the manifest and a single mismatch or a
# missing/corrupt manifest aborts the restore before anything is applied.
#
# Nothing is pulled or built. Every image the target needs must already be on the
# host (pulled, loaded, or built beforehand); a missing one aborts the restore
# before the target is touched.
#
# The same service set is used for the image check and every restore step: the
# bundled profile plus the profiles the operator selected (--profile, else
# COMPOSE_PROFILES from the environment, the env file or .env, for example
# proxy), and whatever profile is needed to restore a service the target
# already has. A profile is never switched on only because another service
# shares it; if an existing service cannot be covered without starting a
# service nobody selected, the restore stops before changing anything and asks
# for an explicit --profile.
#
# A working vault restore needs the unseal keys. If the bundle was created
# WITHOUT --include-recovery, the restored vault comes up SEALED — the restore
# still populates everything else, warns loudly, and the operator must supply the
# unseal keys out of band. See docs/backup-restore.md.
#
# Usage:
#   PRAXIS_BACKUP_PASSPHRASE='<passphrase>' \
#     scripts/restore-bundle.sh --bundle <file.bundle.enc> [options]
#
# Options:
#   -b, --bundle FILE        encrypted bundle to restore (required)
#   -p, --project NAME       target compose project (default: praxis). Use a
#                            fresh/dedicated project for a clean restore.
#   -f, --compose-file FILE  compose file (repeatable; default: docker-compose.yml
#                            + docker-compose.prod.yml)
#       --env-file FILE      env file passed to docker compose (SECRET_KEY etc.)
#       --profile NAME       compose profile to restore (repeatable; replaces
#                            COMPOSE_PROFILES; bundled is always included)
#   -y, --yes                do not prompt before wiping the target project volumes
#   -h, --help               this help
#
# Exit codes: 0 = restored + backend healthy. Non-zero = restore aborted (fail
# closed); the target project is left as-is for inspection.

set -euo pipefail

cd "$(dirname "$0")/.."

# ------------------------------------------------------------------ args
BUNDLE=""
PROJECT="${COMPOSE_PROJECT_NAME:-praxis}"
ENV_FILE=""
ASSUME_YES=0
COMPOSE_FILES=()
EXTRA_PROFILES=()

usage() { sed -n '2,44p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        -b|--bundle)       BUNDLE="$2"; shift 2 ;;
        -p|--project)      PROJECT="$2"; shift 2 ;;
        -f|--compose-file) COMPOSE_FILES+=(-f "$2"); shift 2 ;;
        --env-file)        ENV_FILE="$2"; shift 2 ;;
        --profile)         EXTRA_PROFILES+=("$2"); shift 2 ;;
        -y|--yes)          ASSUME_YES=1; shift ;;
        -h|--help)         usage 0 ;;
        *) echo "ERR: unknown argument: $1" >&2; usage 1 >&2 ;;
    esac
done

[[ -n "${BUNDLE}" ]] || { echo "ERR: --bundle is required" >&2; usage 1 >&2; }
[[ -f "${BUNDLE}" ]] || { echo "ERR: bundle not found: ${BUNDLE}" >&2; exit 1; }
if [[ ${#COMPOSE_FILES[@]} -eq 0 ]]; then
    COMPOSE_FILES=(-f docker-compose.yml -f docker-compose.prod.yml)
fi

for tool in docker openssl tar sha256sum timeout; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERR: '$tool' not on PATH" >&2; exit 1; }
done
[[ -n "${PRAXIS_BACKUP_PASSPHRASE:-}" ]] || { echo "ERR: PRAXIS_BACKUP_PASSPHRASE must be set to decrypt the bundle." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "ERR: docker daemon not reachable" >&2; exit 1; }

# The tag matches db and db_backup, so no extra image is pulled.
HELPER_IMAGE="postgres:15.20-alpine"
ENV_ARGS=()
[[ -n "${ENV_FILE}" ]] && ENV_ARGS=(--env-file "${ENV_FILE}")
# One effective profile set drives the image preflight and every restore action
# (create, down, up, exec, logs). It starts as the bundled profile and is
# extended by resolve_profiles, so the preflight can never check a different
# stack from the one that is then created.
PROFILE_ARGS=(--profile bundled)
compose_plain() { docker compose "${ENV_ARGS[@]}" -p "${PROJECT}" "${COMPOSE_FILES[@]}" "$@"; }
compose() { compose_plain "${PROFILE_ARGS[@]}" "$@"; }
# The operator's explicit selection, as Compose itself would read it: --profile
# options, else COMPOSE_PROFILES from the environment, the env file, or the
# project's .env.
selected_profiles() {
    local file value=""
    if [[ ${#EXTRA_PROFILES[@]} -gt 0 ]]; then
        (IFS=,; printf '%s' "${EXTRA_PROFILES[*]}")
        return 0
    fi
    if [[ -n "${COMPOSE_PROFILES:-}" ]]; then
        printf '%s' "${COMPOSE_PROFILES}"
        return 0
    fi
    if [[ -n "${ENV_FILE}" ]]; then file="${ENV_FILE}"; else file="$(dirname "${COMPOSE_FILES[1]}")/.env"; fi
    if [[ -f "${file}" ]]; then
        value="$(grep -E '^[[:space:]]*COMPOSE_PROFILES=' "${file}" | tail -n1 \
            | sed -E "s/^[[:space:]]*COMPOSE_PROFILES=//; s/^[\"']//; s/[\"']\$//" || true)"
    fi
    printf '%s' "${value}"
}
# Builds PROFILE_ARGS. Every query is captured before it is used, so a failing
# `docker compose` aborts the restore (the caller treats a non-zero return as
# "nothing was changed") instead of being read as an empty answer.
resolve_profiles() {
    local selected name names=() current active defined existing need svc profile all with newly covered
    PROFILE_ARGS=(--profile bundled)
    selected="$(selected_profiles)" || return 1
    IFS=, read -r -a names <<< "${selected}"
    for name in "${names[@]+"${names[@]}"}"; do
        name="${name// /}"
        [[ -n "${name}" && "${name}" != "bundled" ]] && PROFILE_ARGS+=(--profile "${name}")
    done

    current="$(compose config --services | sort -u)" || return 1
    if [[ ${#EXTRA_PROFILES[@]} -eq 0 ]]; then
        # The selection must reproduce what Compose runs for this environment.
        active="$(compose_plain config --services | sort -u)" || return 1
        [[ -z "$(comm -23 <(printf '%s\n' "${active}") <(printf '%s\n' "${current}"))" ]] \
            || { echo "ERR: cannot reproduce the selected profiles; pass them with --profile." >&2; return 1; }
    fi

    # Services the target already has must be restored with it. A profile is
    # added for one only when it starts nothing that is neither selected nor
    # already there.
    defined="$(compose_plain --profile '*' config --services | sort -u)" || return 1
    existing="$(docker ps -a --filter "label=com.docker.compose.project=${PROJECT}" \
        --format '{{.Label "com.docker.compose.service"}}' | sort -u)" || return 1
    need="$(comm -12 <(printf '%s\n' "${existing}") <(printf '%s\n' "${defined}"))" || return 1
    need="$(comm -23 <(printf '%s\n' "${need}") <(printf '%s\n' "${current}"))" || return 1
    [[ -n "${need}" ]] || return 0
    all="$(compose config --profiles | sort -u)" || return 1
    while IFS= read -r svc; do
        [[ -n "${svc}" ]] || continue
        ! grep -qxF "${svc}" <<< "${current}" || continue   # an earlier profile covered it
        covered=0
        while IFS= read -r profile; do
            [[ -n "${profile}" && "${profile}" != "bundled" ]] || continue
            with="$(compose --profile "${profile}" config --services | sort -u)" || return 1
            grep -qxF "${svc}" <<< "${with}" || continue
            newly="$(comm -13 <(printf '%s\n' "${current}") <(printf '%s\n' "${with}"))" || return 1
            newly="$(comm -23 <(printf '%s\n' "${newly}") <(printf '%s\n' "${existing}"))" || return 1
            [[ -z "${newly}" ]] || continue
            PROFILE_ARGS+=(--profile "${profile}")
            current="${with}"
            covered=1
            break
        done <<< "${all}"
        [[ ${covered} -eq 1 ]] || grep -qxF "${svc}" <<< "${current}" \
            || { echo "ERR: the target's existing service '${svc}' cannot be restored without starting services that were not selected; pass --profile." >&2; return 1; }
    done <<< "${need}"
}

resolve_volume() {
    docker volume ls -q \
        --filter "label=com.docker.compose.project=${PROJECT}" \
        --filter "label=com.docker.compose.volume=$1" 2>/dev/null | head -n1
}

STAGING="$(mktemp -d -t praxis-restore-XXXXXX)"
trap 'rm -rf "${STAGING}" 2>/dev/null || true' EXIT

# ------------------------------------------------------------------ 1. verify ciphertext
SIDECAR="${BUNDLE}.sha256"
if [[ -f "${SIDECAR}" ]]; then
    echo "==> verifying bundle checksum against sidecar"
    EXPECT=$(awk '{print $1}' "${SIDECAR}")
    ACTUAL=$(sha256sum "${BUNDLE}" | awk '{print $1}')
    if [[ "${EXPECT}" != "${ACTUAL}" ]]; then
        echo "ERR: bundle checksum MISMATCH — refusing to restore a corrupt/tampered bundle." >&2
        exit 1
    fi
else
    echo "WARN: no .sha256 sidecar next to the bundle; relying on decrypt + manifest checksums." >&2
fi

# ------------------------------------------------------------------ 2. decrypt + unpack
echo "==> decrypting bundle"
if ! openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
        -in "${BUNDLE}" -out "${STAGING}/bundle.tar" \
        -pass env:PRAXIS_BACKUP_PASSPHRASE 2>/dev/null; then
    echo "ERR: decryption failed (wrong passphrase or corrupt bundle). Fail closed." >&2
    exit 1
fi
tar xf "${STAGING}/bundle.tar" -C "${STAGING}"
MANIFEST="${STAGING}/manifest.json"
[[ -f "${MANIFEST}" ]] || { echo "ERR: bundle has no manifest.json — refusing to restore." >&2; exit 1; }

# ------------------------------------------------------------------ 3. verify components vs manifest
# Minimal, dependency-free JSON walk: pull "name","file","sha256" triples.
echo "==> verifying component checksums against manifest"
mapfile -t COMP_LINES < <(tr -d '\n' < "${MANIFEST}" \
    | grep -oE '\{"name":"[^"]*","file":"[^"]*","sha256":"[0-9a-f]*"[^}]*\}' \
    | sed -E 's/.*"name":"([^"]*)","file":"([^"]*)","sha256":"([0-9a-f]*)".*/\1|\2|\3/')
[[ ${#COMP_LINES[@]} -gt 0 ]] || { echo "ERR: manifest lists no components." >&2; exit 1; }

RECOVERY_PRESENT=0
for line in "${COMP_LINES[@]}"; do
    name="${line%%|*}"; rest="${line#*|}"; relfile="${rest%%|*}"; want="${rest##*|}"
    path="${STAGING}/${relfile}"
    [[ -f "${path}" ]] || { echo "ERR: manifest component missing from bundle: ${relfile}" >&2; exit 1; }
    got=$(sha256sum "${path}" | awk '{print $1}')
    if [[ "${got}" != "${want}" ]]; then
        echo "ERR: checksum mismatch for '${name}' (${relfile}) — fail closed." >&2
        exit 1
    fi
    [[ "${name}" == "vault_recovery" ]] && RECOVERY_PRESENT=1
done
echo "    all components verified (${#COMP_LINES[@]}); recovery material present: $([[ ${RECOVERY_PRESENT} -eq 1 ]] && echo yes || echo no)"

# ------------------------------------------------------------------ 4. image preflight
# Everything after this wipes and recreates the target. A host that cannot supply
# an image has to find that out now, while the target is untouched. Checked: the
# images of the one effective service set every later step uses, and the helper
# image used below.
resolve_profiles \
    || { echo "ERR: could not resolve the target's profiles; nothing was changed." >&2; exit 1; }
PROFILE_NAMES="${PROFILE_ARGS[*]}"
echo "==> effective profiles: ${PROFILE_NAMES//--profile /}"
echo "==> checking that every required image is on this host"
REQUIRED="$(compose config --images)" \
    || { echo "ERR: could not resolve the images of the target configuration; nothing was changed." >&2; exit 1; }
# The platform an image must have is the one Compose would run it as: the
# service's own `platform:`, else DOCKER_DEFAULT_PLATFORM, else the daemon's.
# Services that share a tag can differ, and the standalone helper always runs
# at the default platform, so every distinct (image, platform) pair is checked.
# `config` prints normalised YAML, so image and platform are read per service.
DAEMON_PLATFORM="$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}' 2>/dev/null)" \
    || { echo "ERR: could not read the daemon platform; nothing was changed." >&2; exit 1; }
DEFAULT_PLATFORM="${DOCKER_DEFAULT_PLATFORM:-${DAEMON_PLATFORM}}"
SERVICE_PLATFORMS="$(compose config | awk '
    function flush() { if (img != "") print img "|" plat; img = ""; plat = "" }
    /^services:/ { ins = 1; next }
    /^[^ #]/ { flush(); ins = 0 }
    ins && /^  [^ ]/ { flush() }
    ins && /^    image:/ { img = $2; gsub(/["\047]/, "", img) }
    ins && /^    platform:/ { plat = $2; gsub(/["\047]/, "", plat) }
    END { flush() }')" \
    || { echo "ERR: could not resolve the platforms of the target configuration; nothing was changed." >&2; exit 1; }
platform_matches() {
    local want="$1" have="$2" wos warch wvar hos harch hvar
    IFS=/ read -r wos warch wvar <<< "${want}"
    IFS=/ read -r hos harch hvar <<< "${have}"
    [[ -n "${warch}" ]] || warch="${DAEMON_PLATFORM#*/}"
    case "${warch}" in x86_64|x86-64) warch=amd64 ;; aarch64) warch=arm64 ;; esac
    [[ "${wos}" == "${hos}" && "${warch}" == "${harch}" ]] || return 1
    [[ -z "${wvar}" || "${wvar}" == "${hvar}" ]]
}
PAIRS=()
while IFS='|' read -r image plat; do
    [[ -n "${image}" ]] && PAIRS+=("${image}|${plat:-${DEFAULT_PLATFORM}}")
done <<< "${SERVICE_PLATFORMS}"
while IFS= read -r image; do   # an image the config lists but no service line named
    [[ -n "${image}" ]] || continue
    grep -qxF "${image}" <<< "$(cut -d'|' -f1 <<< "${SERVICE_PLATFORMS}")" \
        || PAIRS+=("${image}|${DEFAULT_PLATFORM}")
done <<< "${REQUIRED}"
PAIRS+=("${HELPER_IMAGE}|${DEFAULT_PLATFORM}")
MISSING=()
WRONG_PLATFORM=()
while IFS='|' read -r image want; do
    [[ -n "${image}" ]] || continue
    if ! have="$(docker image inspect --format '{{.Os}}/{{.Architecture}}/{{.Variant}}' "${image}" 2>/dev/null)"; then
        grep -qxF "${image}" <<< "$(printf '%s\n' "${MISSING[@]+"${MISSING[@]}"}")" || MISSING+=("${image}")
        continue
    fi
    platform_matches "${want}" "${have%/}" \
        || WRONG_PLATFORM+=("${image} is ${have%/}, needs ${want}")
done < <(printf '%s\n' "${PAIRS[@]}" | sort -u)
if [[ ${#WRONG_PLATFORM[@]} -gt 0 ]]; then
    echo "ERR: these images are on this host for the wrong platform; nothing was changed:" >&2
    printf '       %s\n' "${WRONG_PLATFORM[@]}" >&2
    echo "     Load images built for the platform the stack runs on (or the platform" >&2
    echo "     set by a service's platform: or DOCKER_DEFAULT_PLATFORM), then run the restore again." >&2
fi
if [[ ${#MISSING[@]} -gt 0 ]]; then
    echo "ERR: these images are not on this host; nothing was changed:" >&2
    printf '       %s\n' "${MISSING[@]}" >&2
    echo "     Pull them, or load them from an archive on a disconnected host, with the" >&2
    echo "     same PRAXIS_VERSION and compose files, then run the restore again." >&2
fi
if [[ ${#MISSING[@]} -gt 0 || ${#WRONG_PLATFORM[@]} -gt 0 ]]; then
    exit 1
fi

# ------------------------------------------------------------------ 5. confirm destructive restore
EXISTING=$(docker ps -aq --filter "label=com.docker.compose.project=${PROJECT}" 2>/dev/null || true)
if [[ ${ASSUME_YES} -ne 1 ]]; then
    echo "==> This will WIPE and restore the '${PROJECT}' compose project's volumes." >&2
    read -r -p "    Type 'restore' to proceed: " CONFIRM
    [[ "${CONFIRM}" == "restore" ]] || { echo "aborted." >&2; exit 1; }
fi

# Fresh target: tear down any existing project (removing volumes), then create the
# stack so the named volumes exist EMPTY before we populate them.
if [[ -n "${EXISTING}" ]]; then
    echo "==> tearing down existing '${PROJECT}' project (down -v)"
    compose down -v
fi
echo "==> creating fresh stack (volumes only, not started)"
compose create --pull never --no-build

# ------------------------------------------------------------------ 6. restore volumes (before services start)
restore_volume() {
    local logical="$1" relfile="$2" volname
    volname=$(resolve_volume "$logical")
    [[ -n "${volname}" ]] || { echo "ERR: volume '${logical}' not created for project '${PROJECT}'" >&2; exit 1; }
    echo "==> [vol] restoring ${logical}"
    # Wipe then extract, so the restored volume is exactly the snapshot.
    docker run --rm --pull never --network none \
        -v "${volname}:/dst" -v "${STAGING}/components:/comp:ro" "${HELPER_IMAGE}" \
        sh -c "rm -rf /dst/* /dst/..?* /dst/.[!.]* 2>/dev/null; tar xzf '/comp/${relfile}' -C /dst"
}
restore_volume vault_data      vault_data.tar.gz
restore_volume recordings_data recordings_data.tar.gz
restore_volume mirror_data     mirror_data.tar.gz
if [[ ${RECOVERY_PRESENT} -eq 1 ]]; then
    restore_volume vault_recovery vault_recovery.tar.gz
fi

# ------------------------------------------------------------------ 7. restore Postgres
echo "==> starting db and restoring PostgreSQL"
compose up -d --pull never --no-build db
# Use the db CONTAINER's POSTGRES_USER / POSTGRES_DB (set by compose from the
# --env-file), NOT whatever happens to be in the host shell. Single-quoting the
# `sh -c` payload defers ${POSTGRES_USER}/${POSTGRES_DB} expansion into the db
# container, so a customer whose custom role/name lives only in the env file
# restores against the right role/database instead of the postgres/praxis
# defaults.
# The image's bootstrap server listens on the Unix socket only and is replaced
# by the permanent server, so pg_isready on the socket can pass and then the
# server vanish. Ready means an authenticated SELECT 1 on the permanent TCP
# loopback endpoint as the configured role and database. The password is read
# from the db container's own environment, never from an argument list.
db_ready() {
    # The host-side timeout (with a finite kill-after) bounds the whole probe, so
    # a hung compose exec or a query that never answers cannot stall the wait.
    # The exit status is checked before the output, so stdout alone is not trusted.
    local out
    # The container-side program travels on stdin through a quoted here-document,
    # so nothing in it is expanded on the host.
    out="$(timeout -k 5 10 docker compose "${ENV_ARGS[@]}" -p "${PROJECT}" "${COMPOSE_FILES[@]}" "${PROFILE_ARGS[@]}" exec -T db sh -s 2>/dev/null <<'PROBE'
PGPASSWORD=$POSTGRES_PASSWORD PGCONNECT_TIMEOUT=3 PGOPTIONS="-c statement_timeout=3000" exec psql -X -qAtw -h 127.0.0.1 -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-praxis}" -c "SELECT 1"
PROBE
    )" || return 1
    [[ "${out}" == "1" ]]
}
for _ in $(seq 1 60); do
    if db_ready; then break; fi
    sleep 2
done
db_ready || { echo "ERR: db never became ready" >&2; exit 1; }
# pg_restore --clean --if-exists into the (fresh, empty) app DB. Stream the dump
# in over stdin so no host path is translated / no dump lingers in a volume.
# The single quotes are deliberate: ${POSTGRES_USER} and ${POSTGRES_DB} must be
# expanded by the shell inside the db container (the env-file values live
# there), never by this host shell. Stdin carries the dump, so the program
# cannot be sent on stdin as the readiness probe is.
compose exec -T db sh -c 'pg_restore --clean --if-exists -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-praxis}"' < "${STAGING}/components/postgres.dump" # skipcq: SH-2016

# ------------------------------------------------------------------ 8. start the rest + health
echo "==> starting the full stack"
compose up -d --pull never --no-build
echo "==> waiting for backend /health"
HEALTHY=0
for _ in $(seq 1 90); do
    if compose exec -T backend python -c "
import urllib.request, sys
try:
    r = urllib.request.urlopen('http://localhost:8000/health', timeout=3)
    sys.exit(0 if r.status == 200 else 1)
except Exception:
    sys.exit(1)" >/dev/null 2>&1; then HEALTHY=1; break; fi
    sleep 2
done
if [[ ${HEALTHY} -ne 1 ]]; then
    echo "ERR: backend did not become healthy after restore." >&2
    if [[ ${RECOVERY_PRESENT} -ne 1 ]]; then
        echo "     The bundle had NO recovery material, so vault is likely still SEALED." >&2
        echo "     Supply the unseal keys into the ${PROJECT} vault_recovery volume and retry." >&2
    fi
    compose logs --tail=120 backend vault db >&2 || true
    exit 1
fi

echo "==> restore complete; backend healthy."
if [[ ${RECOVERY_PRESENT} -ne 1 ]]; then
    echo "    NOTE: bundle had no recovery material; vault was expected to need out-of-band unseal keys."
fi
