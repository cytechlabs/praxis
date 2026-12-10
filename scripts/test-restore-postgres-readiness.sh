#!/usr/bin/env bash
# Focused test for the permanent-database readiness wait in
# scripts/restore-bundle.sh. The production "restore PostgreSQL" step is cut out
# of that file unmodified and run with only `compose` and `sleep` replaced, so
# its `sh -c` payloads run locally against a real PostgreSQL in a throwaway
# cluster. Proves, with a custom role and database:
#   1. a socket-only bootstrap server that is replaced later by the permanent
#      TCP server is waited out, then exactly one pg_restore streams the dump;
#   2. a never-ready server fails with zero pg_restore calls and the dump is
#      never opened;
#   3. on a live permanent server, a probe that prints 1 but fails, one that
#      ignores TERM, and a wrong password never count as ready (zero
#      pg_restore calls, dump never opened);
#   3b. a hung probe is cut off by the host-side wall-clock timeout;
#   4. the password never appears in any argument list or output.
# Needs PostgreSQL server binaries (PG_BIN, PATH, or /usr/lib/postgresql/*/bin);
# skips otherwise. Usage: scripts/test-restore-postgres-readiness.sh

set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/restore-bundle.sh"

PG_BIN="${PG_BIN:-}"
if [[ -z "$PG_BIN" ]]; then
    if command -v initdb >/dev/null 2>&1; then PG_BIN="$(dirname "$(command -v initdb)")"
    else PG_BIN="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -n1 || true)"; fi
fi
[[ -x "$PG_BIN/initdb" ]] || { echo "SKIP: no PostgreSQL server binaries (set PG_BIN)"; exit 0; }
export PATH="$PG_BIN:$PATH"
command -v python3 >/dev/null || { echo "SKIP: python3 needed to pick a free port"; exit 0; }

WORK="$(mktemp -d)"
# Ask the kernel for a free port; nothing is shared with other clusters.
PGPORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
export PGPORT
cleanup() { pg_ctl -D "$WORK/data" -m immediate stop >/dev/null 2>&1 || true; jobs -p | xargs -r kill 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
FAILURES=0
pass() { printf '  ok   %s\n' "$1"; }
fail() { printf '  FAIL %s\n' "$1"; FAILURES=$((FAILURES + 1)); }

# Production step: from its announcement to just before the next section.
sed -n '/^echo "==> starting db and restoring PostgreSQL"$/,/^# -* 8\. /p' "$SCRIPT" | sed '$d' > "$WORK/step7.sh"
grep -q 'pg_restore' "$WORK/step7.sh" || { echo "ERR: could not extract the restore step" >&2; exit 1; }

export POSTGRES_USER=praxis_admin POSTGRES_DB=praxis_custom
export POSTGRES_PASSWORD="pw-$RANDOM$RANDOM-synthetic"
PWFILE="$WORK/pw"; printf '%s' "$POSTGRES_PASSWORD" > "$PWFILE"

initdb -D "$WORK/data" -U "$POSTGRES_USER" --auth-host=scram-sha-256 --auth-local=trust --pwfile="$PWFILE" >/dev/null
start_bootstrap() { pg_ctl -D "$WORK/data" -o "-c listen_addresses='' -k $WORK -p $PGPORT" -w -l "$WORK/boot.log" start >/dev/null; }
start_permanent() { pg_ctl -D "$WORK/data" -o "-c listen_addresses=127.0.0.1 -k $WORK -p $PGPORT" -w -l "$WORK/perm.log" start >/dev/null; }
stop_pg() { pg_ctl -D "$WORK/data" -m fast -w stop >/dev/null 2>&1 || true; }

# Dump source.
start_permanent
export PGPASSWORD="$POSTGRES_PASSWORD"
createdb -h 127.0.0.1 -U "$POSTGRES_USER" "$POSTGRES_DB"
psql -qX -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c 'create table t(i int); insert into t values (1),(2),(3)' >/dev/null
pg_dump -Fc -h 127.0.0.1 -U "$POSTGRES_USER" "$POSTGRES_DB" > "$WORK/postgres.dump"
psql -qX -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c 'drop table t' >/dev/null
stop_pg
unset PGPASSWORD

# Stand-ins on PATH. `docker` runs the exec payload locally (a hang flag makes
# it block); `timeout` records the requested budget and scales it to 1s so the
# test stays fast; pg_restore counts calls in front of the real binary.
mkdir "$WORK/bin"
cat > "$WORK/bin/docker" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$WORK/args.log"
for a in "$@"; do case "$a" in up) exit 0 ;; esac; done
while [[ $# -gt 0 && "$1" != exec ]]; do shift; done
shift 3
if [[ -e "$WORK/hang" ]]; then exec sleep 600; fi
case "$(cat "$WORK/mode" 2>/dev/null)" in
    fake1fail) echo 1; exit 1 ;;
    ignoreterm) trap '' TERM; echo 1; while :; do sleep 1; done ;;
esac
exec "$@"
STUB
cat > "$WORK/bin/timeout" <<'STUB'
#!/usr/bin/env bash
echo "$1 $2 $3" >> "$WORK/timeouts"; shift 3
exec "$REAL_TIMEOUT" -k 0.3 0.3 "$@"
STUB
cat > "$WORK/bin/pg_restore" <<WRAP
#!/usr/bin/env bash
echo call >> "$WORK/restore.calls"
export PGHOST="$WORK"
exec "$PG_BIN/pg_restore" "\$@"
WRAP
chmod +x "$WORK/bin/"*
REAL_TIMEOUT="$(command -v timeout)"; export REAL_TIMEOUT WORK

# Run the production step with only `sleep` replaced (SLEEP_HOOK sees the count).
run_step() {
    : > "$WORK/restore.calls"; : > "$WORK/args.log"; : > "$WORK/sleeps"; : > "$WORK/timeouts"
    ( PATH="$WORK/bin:$PATH"; STAGING="$WORK/stage"; PROJECT=t; ENV_ARGS=(); COMPOSE_FILES=(-f x); PROFILE_ARGS=(--profile bundled)
      compose() { docker compose -p "$PROJECT" "$@"; }
      sleep() { echo s >> "$WORK/sleeps"; [[ -z "${SLEEP_HOOK:-}" ]] || "$SLEEP_HOOK" "$(wc -l < "$WORK/sleeps")"; }
      # shellcheck disable=SC1090
      source "$WORK/step7.sh" ) > "$WORK/out" 2>&1
}
mkdir -p "$WORK/stage/components"

echo "== bootstrap on the socket only, permanent TCP server arrives later"
cp "$WORK/postgres.dump" "$WORK/stage/components/postgres.dump"
start_bootstrap
pg_isready -h "$WORK" -p "$PGPORT" -U "$POSTGRES_USER" >/dev/null && pass "socket-only bootstrap passes pg_isready (old check would proceed)" || fail "bootstrap not up"
swap() { if [[ "$1" -eq 3 ]]; then stop_pg; start_permanent; fi; }
SLEEP_HOOK=swap run_step && rc=0 || rc=$?
[[ $rc -eq 0 ]] && pass "step succeeded" || fail "step failed: $(cat "$WORK/out")"
[[ "$(wc -l < "$WORK/sleeps")" -ge 3 ]] && pass "waited through the bootstrap window ($(wc -l < "$WORK/sleeps") sleeps)" || fail "did not wait"
[[ "$(wc -l < "$WORK/restore.calls")" -eq 1 ]] && pass "exactly one pg_restore" || fail "pg_restore calls: $(wc -l < "$WORK/restore.calls")"
PGPASSWORD="$POSTGRES_PASSWORD" psql -qAtX -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c 'select count(*) from t' > "$WORK/rows" 2>&1 || true
[[ "$(cat "$WORK/rows")" == 3 ]] && pass "rows restored into custom database" || fail "rows: $(cat "$WORK/rows")"
[[ "$(sort -u "$WORK/timeouts")" == "-k 5 10" ]] && pass "every probe ran under a 10s timeout with a 5s kill-after" || fail "timeouts: $(sort -u "$WORK/timeouts")"
cp "$WORK/args.log" "$WORK/args.keep"; cp "$WORK/out" "$WORK/out.keep"

echo "== hung probes are bounded by the wall-clock timeout"
echo "hung" > "$WORK/hang"
unhang() { if [[ "$1" -eq 2 ]]; then rm -f "$WORK/hang"; fi; }
start=$SECONDS
SLEEP_HOOK=unhang run_step && rc=0 || rc=$?
[[ $rc -eq 0 ]] && pass "step recovered after two hung probes" || fail "step failed: $(cat "$WORK/out")"
[[ $((SECONDS - start)) -lt 30 ]] && pass "hung probes did not outlive their timeout" || fail "took $((SECONDS - start))s"
stop_pg

never_ready_case() {   # name; env (mode/password) is set by the caller
    rm -f "$WORK/stage/components/postgres.dump" "$WORK/dump.opened"; mkfifo "$WORK/stage/components/postgres.dump"
    ( echo data > "$WORK/stage/components/postgres.dump" && touch "$WORK/dump.opened" ) &
    local writer=$!
    SLEEP_HOOK= run_step && rc=0 || rc=$?
    [[ $rc -ne 0 ]] && pass "$1: step exits non-zero" || fail "$1: step succeeded"
    grep -q 'db never became ready' "$WORK/out" && pass "$1: error reported" || fail "$1: no error: $(cat "$WORK/out")"
    [[ "$(wc -l < "$WORK/sleeps")" -ge 60 ]] && pass "$1: bounded 60-attempt cadence" || fail "$1: sleeps: $(wc -l < "$WORK/sleeps")"
    [[ ! -s "$WORK/restore.calls" ]] && pass "$1: zero pg_restore calls" || fail "$1: pg_restore was called"
    kill -0 "$writer" 2>/dev/null && [[ ! -e "$WORK/dump.opened" ]] && pass "$1: dump never opened for reading" || fail "$1: dump was consumed"
    kill "$writer" 2>/dev/null || true; wait "$writer" 2>/dev/null || true
    cat "$WORK/args.log" >> "$WORK/args.keep"; cat "$WORK/out" >> "$WORK/out.keep"
}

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
POSTGRES_PASSWORD=wrong-synthetic never_ready_case "wrong password"
stop_pg

echo "== secrets"
grep -qF -f "$PWFILE" "$WORK/args.keep" "$WORK/out.keep" && fail "password leaked into args or output" || pass "password absent from args and output"

echo
if [[ $FAILURES -eq 0 ]]; then echo "all passed"; else echo "$FAILURES failed"; exit 1; fi
