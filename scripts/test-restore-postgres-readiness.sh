#!/usr/bin/env bash
# Focused test for the permanent-database readiness wait in
# scripts/restore-bundle.sh. It runs the real restore script end to end on a
# synthetic encrypted bundle. Only `docker`, `timeout` (scaled down) and
# `sleep` are replaced on PATH; the docker stand-in runs the exec payloads
# locally against a real PostgreSQL in a throwaway cluster, with a custom role
# and database and dynamically generated credentials. Proves:
#   1. a socket-only bootstrap server replaced later by the permanent TCP
#      server is waited out, then exactly one pg_restore streams the dump and
#      the restore completes;
#   2. a hung probe is cut off by the host-side wall-clock timeout;
#   3. when the database never becomes ready (bootstrap only), or on a live
#      permanent server a probe prints 1 but fails, ignores TERM, or uses the
#      wrong password, the restore exits non-zero with 60 attempts, zero
#      pg_restore calls and a dump that was never opened;
#   4. no credential appears in any argument list or output.
# Needs PostgreSQL server binaries (PG_BIN, PATH, or /usr/lib/postgresql/*/bin),
# openssl and python3; prints a SKIP line and exits 0 when any is missing. Usage: scripts/test-restore-postgres-readiness.sh

set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/restore-bundle.sh"

PG_BIN="${PG_BIN:-}"
if [[ -z "$PG_BIN" ]]; then
    if command -v initdb >/dev/null 2>&1; then
        PG_BIN="$(dirname "$(command -v initdb)")"
    elif [[ -d /usr/lib/postgresql ]]; then
        # Guarded: under pipefail a missing directory would otherwise abort the run.
        PG_BIN="$({ find /usr/lib/postgresql -maxdepth 2 -name bin -type d 2>/dev/null || true; } | sort -V | tail -n1)"
    fi
fi
if [[ -z "$PG_BIN" || ! -x "$PG_BIN/initdb" ]]; then echo "SKIP: no PostgreSQL server binaries (set PG_BIN)"; exit 0; fi
for tool in openssl python3 tar sha256sum timeout; do
    command -v "$tool" >/dev/null 2>&1 || { echo "SKIP: $tool not on PATH"; exit 0; }
done
REAL_TIMEOUT="$(command -v timeout)"
export PATH="$PG_BIN:$PATH"

WORK="$(mktemp -d)"
# Ask the kernel for a free port; nothing is shared with other clusters.
PGPORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
export PGPORT WORK REAL_TIMEOUT
cleanup() {
    pg_ctl -D "$WORK/data" -m immediate stop >/dev/null 2>&1 || true
    jobs -p | xargs -r kill 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

FAILURES=0
pass() { printf '  ok   %s\n' "$1"; }
fail() { printf '  FAIL %s\n' "$1"; FAILURES=$((FAILURES + 1)); }
# check "description" <command...>: pass when the command succeeds.
check() {
    local description="$1"
    shift
    if "$@"; then pass "$description"; else fail "$description"; fi
}
line_count() { wc -l < "$1" | tr -d ' '; }

# Synthetic, per-run credentials. They live in the environment and in files,
# never in an argument list.
export POSTGRES_USER=praxis_admin POSTGRES_DB=praxis_custom
GOOD_PASSWORD="$(openssl rand -hex 16)"
BAD_PASSWORD="$(openssl rand -hex 16)"
PRAXIS_BACKUP_PASSPHRASE="$(openssl rand -hex 16)"
export POSTGRES_PASSWORD="$GOOD_PASSWORD" PRAXIS_BACKUP_PASSPHRASE
{ printf '%s\n' "$GOOD_PASSWORD" "$BAD_PASSWORD" "$PRAXIS_BACKUP_PASSPHRASE"; } > "$WORK/secrets"
printf '%s' "$GOOD_PASSWORD" > "$WORK/pw"

initdb -D "$WORK/data" -U "$POSTGRES_USER" --auth-host=scram-sha-256 --auth-local=trust --pwfile="$WORK/pw" >/dev/null
start_bootstrap() { pg_ctl -D "$WORK/data" -o "-c listen_addresses='' -k $WORK -p $PGPORT" -w -l "$WORK/boot.log" start >/dev/null; }
start_permanent() { pg_ctl -D "$WORK/data" -o "-c listen_addresses=127.0.0.1 -k $WORK -p $PGPORT" -w -l "$WORK/perm.log" start >/dev/null; }
stop_pg() { pg_ctl -D "$WORK/data" -m fast -w stop >/dev/null 2>&1 || true; }

# Dump source.
start_permanent
export PGPASSWORD="$GOOD_PASSWORD"
createdb -h 127.0.0.1 -U "$POSTGRES_USER" "$POSTGRES_DB"
psql -qX -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c 'create table t(i int); insert into t values (1),(2),(3)' >/dev/null
pg_dump -Fc -h 127.0.0.1 -U "$POSTGRES_USER" "$POSTGRES_DB" > "$WORK/postgres.dump"
psql -qX -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c 'drop table t' >/dev/null
stop_pg
unset PGPASSWORD

# Two synthetic bundles. "good" lists a regular dump in its manifest. "fifo"
# carries the dump as a named pipe (not listed, so verification never opens
# it), which lets the test see whether the restore ever opened it.
build_bundle() { # name with_regular_dump(1|0)
    local dir="$WORK/b-$1" name entries=""
    mkdir -p "$dir/components" "$WORK/empty"
    for name in vault_data recordings_data mirror_data; do
        tar czf "$dir/components/$name.tar.gz" -C "$WORK/empty" .
    done
    if [[ "$2" -eq 1 ]]; then cp "$WORK/postgres.dump" "$dir/components/postgres.dump"; else mkfifo "$dir/components/postgres.dump"; fi
    for name in vault_data recordings_data mirror_data; do
        entries+="{\"name\":\"$name\",\"file\":\"components/$name.tar.gz\",\"sha256\":\"$(sha256sum "$dir/components/$name.tar.gz" | cut -d' ' -f1)\"},"
    done
    if [[ "$2" -eq 1 ]]; then
        entries+="{\"name\":\"postgres\",\"file\":\"components/postgres.dump\",\"sha256\":\"$(sha256sum "$dir/components/postgres.dump" | cut -d' ' -f1)\"},"
    fi
    printf '{"components":[%s]}\n' "${entries%,}" > "$dir/manifest.json"
    tar cf "$WORK/$1.tar" -C "$dir" manifest.json components
    openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -in "$WORK/$1.tar" -out "$WORK/$1.bundle.enc" -pass env:PRAXIS_BACKUP_PASSPHRASE
    sha256sum "$WORK/$1.bundle.enc" > "$WORK/$1.bundle.enc.sha256"
}
build_bundle good 1
build_bundle fifo 0

# --- stand-ins on PATH ------------------------------------------------------
# docker: answers the restore script's preflight and lifecycle calls, and runs
# the db exec payload locally (WORK/mode selects a misbehaving probe, and
# WORK/hang makes it block). timeout: records the requested budget and scales
# it down so the test stays fast. sleep: counts attempts and runs an optional
# per-attempt hook. pg_restore: counts calls in front of the real binary.
mkdir -p "$WORK/bin" "$WORK/tmp"
cat > "$WORK/bin/docker" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$WORK/args.log"
case "$1" in
    info|run) exit 0 ;;
    version) echo linux/amd64; exit 0 ;;
    ps) exit 0 ;;
    volume) echo stubvol; exit 0 ;;
    image) echo linux/amd64/; exit 0 ;;
    compose) shift ;;
    *) exit 1 ;;
esac
sub=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -p|-f|--env-file|--profile) shift 2 ;;
        -*) shift ;;
        *) sub="$1"; shift; break ;;
    esac
done
case "$sub" in
    config)
        case "$*" in
            *--services*) echo db ;;
            *--images*) echo postgres:15.20-alpine ;;
            *--profiles*) ;;
            *) printf 'services:\n  db:\n    image: postgres:15.20-alpine\n' ;;
        esac
        exit 0 ;;
    create|up|down|logs) exit 0 ;;
    exec) ;;
    *) exit 1 ;;
esac
[[ "$1" == -T ]] && shift
service="$1"; shift
[[ "$service" == db ]] || exit 0
if [[ -e "$WORK/hang" ]]; then exec /bin/sleep 600; fi
case "$(cat "$WORK/mode" 2>/dev/null || true)" in
    fake1fail) echo 1; exit 1 ;;
    ignoreterm) trap '' TERM; echo 1; while :; do /bin/sleep 1; done ;;
esac
exec "$@"
STUB
cat > "$WORK/bin/timeout" <<'STUB'
#!/usr/bin/env bash
echo "$1 $2 $3" >> "$WORK/timeouts"
shift 3
exec "$REAL_TIMEOUT" -k 0.3 0.3 "$@"
STUB
cat > "$WORK/bin/sleep" <<'STUB'
#!/usr/bin/env bash
echo s >> "$WORK/sleeps"
if [[ -x "$WORK/hook" ]]; then "$WORK/hook" "$(wc -l < "$WORK/sleeps" | tr -d ' ')"; fi
STUB
cat > "$WORK/bin/pg_restore" <<STUB
#!/usr/bin/env bash
echo call >> "\$WORK/restore.calls"
PGHOST="\$WORK" exec "$PG_BIN/pg_restore" "\$@"
STUB
chmod +x "$WORK/bin/"*

# Per-attempt hooks (run by the sleep stand-in with the attempt number).
hook_none() { rm -f "$WORK/hook"; }
hook_swap_at_3() {   # the bootstrap server is replaced by the permanent one
    cat > "$WORK/hook" <<'HOOK'
#!/usr/bin/env bash
[[ "$1" -eq 3 ]] || exit 0
pg_ctl -D "$WORK/data" -m fast -w stop >/dev/null
pg_ctl -D "$WORK/data" -o "-c listen_addresses=127.0.0.1 -k $WORK -p $PGPORT" -w -l "$WORK/perm.log" start >/dev/null
HOOK
    chmod +x "$WORK/hook"
}
hook_unhang_at_2() {
    cat > "$WORK/hook" <<'HOOK'
#!/usr/bin/env bash
[[ "$1" -eq 2 ]] || exit 0
rm -f "$WORK/hang"
HOOK
    chmod +x "$WORK/hook"
}

# Run the real restore script on a bundle; output goes to WORK/out.
run_restore() { # bundle name
    : > "$WORK/restore.calls"; : > "$WORK/args.log"; : > "$WORK/sleeps"; : > "$WORK/timeouts"
    (
        export PATH="$WORK/bin:$PATH" TMPDIR="$WORK/tmp"
        "$SCRIPT" --bundle "$WORK/$1.bundle.enc" --project t -f "$WORK/compose.yml" -y
    ) > "$WORK/out" 2>&1
}
keep_logs() { cat "$WORK/args.log" "$WORK/out" >> "$WORK/logs.keep"; }

# Never-ready case: the restore must fail after 60 attempts without running
# pg_restore, and the dump pipe must never have been opened for reading.
never_ready_case() { # description
    local rc=0 watcher
    rm -f "$WORK/dump.found" "$WORK/dump.opened"
    (
        until dump="$(compgen -G "$WORK/tmp/praxis-restore-*/components/postgres.dump")"; do sleep 0.05; done
        touch "$WORK/dump.found"
        echo data > "$dump"
        touch "$WORK/dump.opened"
    ) &
    watcher=$!
    run_restore fifo || rc=$?
    check "$1: restore exits non-zero" test "$rc" -ne 0
    check "$1: error reported" grep -q 'db never became ready' "$WORK/out"
    check "$1: bounded 60-attempt cadence" test "$(line_count "$WORK/sleeps")" -ge 60
    check "$1: zero pg_restore calls" test ! -s "$WORK/restore.calls"
    check "$1: observer found the extracted dump pipe" test -e "$WORK/dump.found"
    check "$1: observer still waiting on the pipe" kill -0 "$watcher"
    check "$1: dump never opened for reading" test ! -e "$WORK/dump.opened"
    kill "$watcher" 2>/dev/null || true
    wait "$watcher" 2>/dev/null || true
    keep_logs
}

: > "$WORK/logs.keep"
printf 'services: {}\n' > "$WORK/compose.yml"

echo "== bootstrap on the socket only, permanent TCP server arrives later"
start_bootstrap
socket_ready() { pg_isready -h "$WORK" -p "$PGPORT" -U "$POSTGRES_USER" > /dev/null; }
check "socket-only bootstrap passes pg_isready (a socket check would proceed)" socket_ready
hook_swap_at_3
rc=0; run_restore good || rc=$?
check "restore script succeeds" test "$rc" -eq 0
check "restore reports completion" grep -q 'restore complete' "$WORK/out"
check "waited through the bootstrap window" test "$(line_count "$WORK/sleeps")" -ge 3
check "exactly one pg_restore" test "$(line_count "$WORK/restore.calls")" -eq 1
check "every probe ran under a 10s timeout with a 5s kill-after" test "$(sort -u "$WORK/timeouts")" = "-k 5 10"
rows="$(PGPASSWORD="$GOOD_PASSWORD" psql -qAtX -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c 'select count(*) from t')"
check "rows restored into the custom database" test "$rows" = 3
keep_logs
stop_pg

echo "== hung probes are bounded by the wall-clock timeout"
start_permanent
echo hung > "$WORK/hang"
hook_unhang_at_2
rc=0; run_restore good || rc=$?
check "restore recovers after two hung probes" test "$rc" -eq 0
check "exactly one pg_restore after the hung probes" test "$(line_count "$WORK/restore.calls")" -eq 1
keep_logs
rm -f "$WORK/hang"
stop_pg
hook_none

echo "== never ready (bootstrap only)"
start_bootstrap
never_ready_case "bootstrap-only"
stop_pg

echo "== live permanent server, misleading or failing probes"
start_permanent
echo fake1fail > "$WORK/mode"
never_ready_case "stdout 1 then failure"
echo ignoreterm > "$WORK/mode"
never_ready_case "TERM-ignoring probe with stdout 1"
rm -f "$WORK/mode"
POSTGRES_PASSWORD="$BAD_PASSWORD" never_ready_case "wrong password"
stop_pg

echo "== secrets"
check "no credential in any argument list or output" test "$(grep -c -F -f "$WORK/secrets" "$WORK/logs.keep" || true)" -eq 0

echo
if [[ $FAILURES -eq 0 ]]; then echo "all passed"; else echo "$FAILURES failed"; exit 1; fi
