---
title: Upgrade notes for 1.0
description: What changes when you move an earlier deployment to 1.0.2, the starting point for 1.1.
---

These notes cover moving to `1.0.2`. Three paths are supported: `1.0.0` to
`1.0.2`, `1.0.1` to `1.0.2`, and a prerelease or local development build to
`1.0.2`. There is no supported upgrade from a tagged release older than `1.0.0`,
because none exists. From `1.0.2`, continue with the
[upgrade notes for 1.1](upgrade-notes-1-1.md).

If you are installing fresh, follow the
[installation guide](install.md)
instead; you do not need this document.

## Before you upgrade

- **Back up the database.** Run `scripts/backup.sh` and confirm the dump
  completes. See
  [backup and restore](backup-restore.md)
  for the backup and restore procedure.
- **Note your current versions.** Record the image tags (or the commit) you are
  upgrading from, so you can roll back by re-pinning `PRAXIS_VERSION`.
- **Check the recordings volume ownership.** Interactive sessions now require a
  working recording. See
  [Breaking change: session recording is mandatory](#breaking-change-session-recording-is-mandatory).
- **Read the known limitations** at the bottom of this document before
  committing to the upgrade.

## Upgrade steps

1. **Pin the target version.** Check out the `v1.0.2` Compose files and set the
   `PRAXIS_VERSION` entry in `.env` to `1.0.2`.

2. **Pull (or build) the release images and recreate the services.** Pulling
   alone leaves the old containers running.

   ```sh
   # Published images (--profile proxy starts Caddy, the browser ingress):
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile bundled --profile proxy pull
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile bundled --profile proxy up -d

   # Or, to build locally (the build needs network access):
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile bundled --profile proxy up -d --build
   ```

   Do not build on a disconnected host. The `1.0.2` bundled stack also installs
   operating system packages when `vault` and `db_backup` start, so staged
   images alone do not make it run without internet access. `1.1.0` removes
   that need; see
   [disconnected hosts and staged images](install.md#disconnected-hosts-and-staged-images).

3. **Confirm the running version and health.** The new backend applies database
   migrations when it starts. Before running anything inside it, check that the
   services are healthy and that the health response reports version `1.0.2`.

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile bundled --profile proxy ps
   curl -fsS https://praxis.example.com/api/backend/health
   ```

   Use your own address.

4. **Reconcile lifecycle / EOL reference data.** A fresh database loads this via
   migration; an existing database may have drifted from the shipped seed:

   ```sh
   docker compose exec -T backend python -m app.scripts.update_eol_data
   # Confirm nothing is left pending:
   docker compose exec -T backend python -m app.scripts.update_eol_data --dry-run
   #   -> summary should report "0 new, 0 pruned"
   ```

5. **Confirm the supported worker posture.** Keep `UVICORN_WORKERS=1` (the
   default) while browser interactive SSH sessions are enabled. The production
   entrypoint refuses to start with more than one worker unless you explicitly
   set the unsupported `ALLOW_UNSAFE_MULTIWORKER_SESSIONS=1` override.

6. **Verify health again.** Confirm the services still report healthy:

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile bundled --profile proxy ps
   #   -> backend and frontend should be "healthy"
   ```

7. **Run the smoke gates** (see [safe upgrade](guide-safe-upgrade.md)
   for the full set): fresh-install / upgrade / backup-restore smokes and the
   demo walkthrough if you want a visual confirmation of the lifecycle story.

## Moving from 1.0.1 to 1.0.2

`1.0.2` is a maintenance release. It adds no new required configuration, and
the upgrade is the ordinary pinned-version upgrade above.

The one schema change adds four nullable columns to `systems`
(`apt_metadata_state`, `apt_metadata_refreshed_at`,
`apt_metadata_checked_at`, `apt_metadata_detail`). Existing rows are not
rewritten: each host reads as not yet checked until its next package scan
records APT metadata freshness. The downgrade drops the columns and discards
that recorded freshness, which a later scan re-creates.

Moving from `1.0.0` directly to `1.0.2` applies the `1.0.1` migrations first,
so the duplicate-address check described below applies to that path as well.

**Revoked agents.** An agent that was disabled or revoked is now cut off on its
live tunnel and refused new operations; it does not need a restart on the
control plane to take effect.

**Downloads.** A file download that fails before any data is sent now returns an
error status instead of HTTP 200.

## Moving from 1.0.0 to 1.0.1

`1.0.1` is a maintenance release. It adds no new required configuration, and
the upgrade is the ordinary pinned-version upgrade above.

One schema change needs attention before you start.

**Host addresses must be unique.** `systems.ip_address` gains a uniqueness
constraint. Praxis has always treated a duplicate address as invalid, but only
in the application, so a database written by an older release can still hold
two hosts with the same address. The migration refuses to run while any
duplicate exists rather than choosing a row to keep:

```text
Cannot add the unique constraint on systems.ip_address while duplicate
addresses exist. ... No data has been changed.
  10.0.0.11/32 used by 2 systems: host-a, host-b
```

Nothing is modified when the migration refuses, and the database stays on the
`1.0.0` schema. Check for duplicates before upgrading:

```sh
docker compose exec -T db psql -U postgres -d praxis -c \
  "SELECT ip_address, count(*), string_agg(hostname, ', ') FROM systems \
   GROUP BY ip_address HAVING count(*) > 1;"
```

Resolve each address by correcting or decommissioning the duplicate hosts, then
run the upgrade again.

**Rolling back past this release** re-pins `PRAXIS_VERSION` as described in
[Rolling back](#rolling-back). If you also downgrade the schema, the
`systems.description` column is dropped, and the downgrade refuses while any
host carries description text so operator-entered text is not destroyed
silently. Clear those descriptions deliberately if you intend to lose them.

Clear `ADMIN_PASSWORD` from `.env` once your first administrator has signed in.
From `1.0.1` the bootstrap administrator is provisioned once per installation
and is not recreated on later restarts, but an older release rolled back onto
the same database will recreate it while that value is still set.

## Breaking change: privileged access baseline

Praxis 1.0 ships **no standing user-facing privileged escalation**: no
Praxis-issued root shell, no password-sudo path, no break-glass root profile, no
raw sudoers authoring, and no sudo inheritance. The upgrade migration corrects the
incompatible defaults that earlier builds seeded:

- Every fleet role's raw `sudoers_snippet` is **cleared**, and privileged OS
  groups (`wheel`/`sudo`/`root`/`admin`) are **stripped** from every role, both
  built-in **and** custom. The built-in `admin` and `maintainer` roles no longer
  carry `ALL=(ALL) NOPASSWD:ALL`. Raw sudoers text is **not** preserved as dormant
  config; if you genuinely need the prior policy text, recover it from your
  **pre-upgrade database backup**.
- The fleet-role API now rejects any request that sets a raw sudoers snippet or a
  privileged OS group.

**Clearing the database is not enough; you must reconcile hosts.** Any
`/etc/sudoers.d/praxis-<login>` drop-in already deployed by an earlier build
stays on the host until reconciliation removes it. The migration flags every live
managed account for privilege reconciliation; run a fleet reconcile after
upgrading to remove the on-host drop-ins:

```sh
docker compose exec -T backend python -c \
  "from app.db.session import SessionLocal; from app.services import fleet_reconciliation_service as f; \
   db=SessionLocal(); print(f.reconcile_pending_privilege(db)); db.close()"
#   -> {'provisioned': N, 'removed': .., 'errors': E, 'hosts': H, 'still_pending': P}
```

Any host that is unreachable stays flagged (and is surfaced as `error` /
unreconciled) and is retried on the next reconcile, so the stale sudo privilege
is never silently left live. Check what is still outstanding with
`fleet_reconciliation_service.privilege_reconcile_status(db)`, which reports the
count of hosts/accounts still pending drop-in removal. Interactive root on managed
hosts is now **out-of-band** under your ops runbook, not a Praxis-issued grant.

## Breaking change: session recording is mandatory

An interactive browser SSH session is opened only once its recording is running.
If the recording cannot start, the session is refused, and its row in the session
ledger is marked `errored` with the reason `recording_unavailable`. Praxis no
longer falls back to an unrecorded shell, because a shell with no recording is an
audit gap rather than a degraded feature.

The backend image now pre-creates `/data/praxis/recordings` owned by the backend
user (UID/GID 1000), so Docker gives a newly initialized `recordings_data` volume
the correct ownership. That applies only when Docker initializes the volume. If
your `recordings_data` volume already holds recordings and is owned by `root`,
the ownership survives the upgrade and every interactive session is then refused
with `recording_unavailable`.

Check the ownership before opening a session:

```sh
docker compose exec -T backend stat -c '%u:%g' /data/praxis/recordings
#   -> 1000:1000 is correct
#   -> 0:0 needs the repair below
```

If it reports `0:0`, repair the ownership in place:

```sh
docker compose exec -T --user root backend chown -R 1000:1000 /data/praxis/recordings
```

**Do not delete and recreate the volume.** It holds the recorded sessions for
every host your operators have connected to, and those cast files are audit
records. The `chown` above preserves them.

Confirm the repair as the backend user, which is who actually writes recordings
(`docker compose exec` runs as that user unless you override it):

```sh
docker compose exec -T backend sh -c \
  'touch /data/praxis/recordings/.write-check \
   && rm /data/praxis/recordings/.write-check \
   && echo writable'
#   -> writable
```

No restart is needed. The next session opens and records normally.

## Rolling back

Re-pin `PRAXIS_VERSION` to the version you recorded before upgrading and
`pull` + `up -d` again. Note that database migrations are **not** automatically
reversed; if a migration ran, restore the pre-upgrade database backup before
starting the older image.

## Known limitations in 1.0

- **Single-instance backend only.** Horizontal scale-out is not supported, and
  Docker Swarm is explicitly out of scope for 1.0.
- **Single worker with interactive SSH.** Interactive session runtime is
  process-local, so multi-worker interactive SSH sessions are not supported;
  keep `UVICORN_WORKERS=1`.
- **Bring your own OIDC provider.** Praxis does not bundle an identity provider.
- **Manual release smokes.** The prod-overlay, end-to-end, upgrade, and
  backup/restore smokes are manual release gates, not blocking CI lanes.
- **Free edition host cap.** The open-core free edition is capped at 15 managed
  hosts; larger fleets require a license.
