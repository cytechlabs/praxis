"""Publisher advisory feed sync and applicability evidence.

Adds what a scheduled publisher refresh and evidence-backed applicability need:

* ``patch_advisory_feed_sources``: operator configuration (enable, schedule,
  scope) and observed state per publisher feed, including the last good
  snapshot's timestamps, resume cursor, conditional-request validators and the
  persisted freshness state.
* ``patch_advisory_feed_runs``: one row per refresh attempt, with a partial
  unique index that allows only one running attempt per source.
* ``patch_advisories``: ``origin`` (manual import or feed), the publisher
  ``source_revision``, ``vendor_observed_at`` (when the publisher's statement was
  last committed) and ``withdrawn_at`` / ``withdrawn_reason``.
* ``patch_advisory_fixed_packages``: ``package_kind`` (binary or source),
  ``arch``, ``module``, ``vendor_state`` (fixed, affected, not_affected),
  ``backport`` and vendor ``evidence``. The target uniqueness now includes kind,
  architecture and module. Existing rows with no fixed version become
  ``affected``, which is how the resolver already treated them.
* ``patch_advisory_host_applicability``: the separated ``evidence`` document, the
  ``advisory_revision`` it was evaluated against, and the architecture of the
  installed package so a multilib host keeps one row per architecture.
* ``packages``: ``epoch``, ``architecture``, ``source_name`` and
  ``source_version`` so installed revisions map onto vendor statements. Existing
  rows start NULL (unknown) until the next inventory scan.
* ``package_updates``: the candidate's own epoch and architecture and the
  provenance of the listing that produced it (observation time, verification
  state, source), so a candidate is never judged by the installed package's
  epoch and a partial or cached scan cannot pass for a verified one.
* ``patch_advisory_recompute_queue``: hosts whose applicability must be
  recomputed, written in the same transaction as the catalog change.
* ``patch_advisory_host_assessments``: the latest completed assessment of each
  host and whether the catalog covers its release.
* ``systems``: the latest available-updates listing observation, so repository
  candidates from a missing, stale or failed listing stay unknown.

Existing operator data is preserved. The downgrade removes advisories created by
a feed sync (``origin='feed'``) because their targets cannot be represented under
the previous schema; they are re-created by the next sync. It never converts or
deletes operator-imported advisories silently: if any manual advisory carries
per-architecture, modular, source-package or not-affected targets that the
previous schema cannot hold, the downgrade stops before changing anything and
lists them.

Revision ID: advisory_feed_sync
Revises: system_apt_metadata_freshness
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "advisory_feed_sync"
down_revision: Union[str, None] = "system_apt_metadata_freshness"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SOURCE_KINDS = "('ubuntu_usn', 'debian_security', 'redhat_updateinfo')"


def _add(table: str, column: sa.Column) -> None:
    op.add_column(table, column)


def upgrade() -> None:
    # -- systems: update-listing observation --------------------------------
    _add("systems", sa.Column("update_listing_state", sa.String(20), nullable=True))
    _add(
        "systems",
        sa.Column("update_listing_observed_at", sa.DateTime(), nullable=True),
    )
    _add(
        "systems",
        sa.Column("update_listing_checked_at", sa.DateTime(), nullable=True),
    )

    # -- packages: identity columns -----------------------------------------
    _add("packages", sa.Column("epoch", sa.Integer(), nullable=True))
    _add("packages", sa.Column("architecture", sa.String(32), nullable=True))
    _add("packages", sa.Column("source_name", sa.String(255), nullable=True))
    _add("packages", sa.Column("source_version", sa.String(255), nullable=True))

    # -- package_updates: candidate identity and provenance -------------------
    _add("package_updates", sa.Column("available_epoch", sa.Integer(), nullable=True))
    _add("package_updates", sa.Column("available_arch", sa.String(32), nullable=True))
    _add("package_updates", sa.Column("observed_at", sa.DateTime(), nullable=True))
    _add("package_updates", sa.Column("listing_state", sa.String(20), nullable=True))
    _add("package_updates", sa.Column("source", sa.String(16), nullable=True))

    # -- patch_advisories ---------------------------------------------------
    _add(
        "patch_advisories",
        sa.Column("origin", sa.String(16), nullable=False, server_default="manual"),
    )
    _add(
        "patch_advisories", sa.Column("source_revision", sa.String(128), nullable=True)
    )
    _add("patch_advisories", sa.Column("withdrawn_at", sa.DateTime(), nullable=True))
    _add(
        "patch_advisories",
        sa.Column("vendor_observed_at", sa.DateTime(), nullable=True),
    )
    _add(
        "patch_advisories",
        sa.Column("withdrawn_reason", sa.String(255), nullable=True),
    )
    op.create_check_constraint(
        "patch_advisories_origin_vocab",
        "patch_advisories",
        "origin IN ('manual', 'feed')",
    )
    op.create_index(
        "ix_patch_advisories_origin_kind",
        "patch_advisories",
        ["origin", "source_kind"],
    )

    # -- patch_advisory_fixed_packages --------------------------------------
    fixed = "patch_advisory_fixed_packages"
    _add(
        fixed,
        sa.Column(
            "package_kind", sa.String(8), nullable=False, server_default="binary"
        ),
    )
    _add(fixed, sa.Column("arch", sa.String(32), nullable=False, server_default=""))
    _add(fixed, sa.Column("module", sa.String(128), nullable=False, server_default=""))
    _add(
        fixed,
        sa.Column(
            "vendor_state", sa.String(16), nullable=False, server_default="fixed"
        ),
    )
    _add(fixed, sa.Column("backport", sa.String(16), nullable=True))
    _add(fixed, sa.Column("evidence", postgresql.JSONB(), nullable=True))
    # A target with no published fix is a vendor-confirmed affected release.
    op.execute(
        "UPDATE patch_advisory_fixed_packages SET vendor_state = 'affected' "
        "WHERE fixed_version IS NULL"
    )
    op.drop_constraint("uq_patch_advisory_fixed_packages_target", fixed, type_="unique")
    op.create_unique_constraint(
        "uq_patch_advisory_fixed_packages_target",
        fixed,
        [
            "advisory_id",
            "distro_id",
            "distro_release",
            "package_name",
            "package_kind",
            "arch",
            "module",
        ],
    )
    op.create_check_constraint(
        "patch_advisory_fixed_packages_kind_vocab",
        fixed,
        "package_kind IN ('binary', 'source')",
    )
    op.create_check_constraint(
        "patch_advisory_fixed_packages_vendor_state_vocab",
        fixed,
        "vendor_state IN ('fixed', 'affected', 'not_affected')",
    )
    op.create_check_constraint(
        "patch_advisory_fixed_packages_backport_vocab",
        fixed,
        "backport IS NULL OR backport IN ('vendor_backport', 'upstream')",
    )

    # -- patch_advisory_host_applicability ----------------------------------
    applic = "patch_advisory_host_applicability"
    _add(
        applic,
        sa.Column("package_arch", sa.String(32), nullable=False, server_default=""),
    )
    op.drop_constraint(
        "uq_patch_advisory_host_applicability_target", applic, type_="unique"
    )
    op.create_unique_constraint(
        "uq_patch_advisory_host_applicability_target",
        applic,
        ["system_id", "advisory_id", "package_name", "package_arch"],
    )
    _add(applic, sa.Column("evidence", postgresql.JSONB(), nullable=True))
    _add(applic, sa.Column("advisory_revision", sa.String(128), nullable=True))

    # -- feed sources -------------------------------------------------------
    op.create_table(
        "patch_advisory_feed_sources",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("source_kind", sa.String(32), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("interval_hours", sa.Integer(), nullable=False, server_default="24"),
        sa.Column("scope", postgresql.JSONB(), nullable=True),
        sa.Column(
            "config_generation", sa.BigInteger(), nullable=False, server_default="1"
        ),
        sa.Column("last_attempt_at", sa.DateTime(), nullable=True),
        sa.Column("last_success_at", sa.DateTime(), nullable=True),
        sa.Column("last_source_timestamp", sa.DateTime(), nullable=True),
        sa.Column("last_revision", sa.String(128), nullable=True),
        sa.Column("last_status", sa.String(24), nullable=True),
        sa.Column("last_error", sa.String(500), nullable=True),
        sa.Column("last_run_id", sa.Integer(), nullable=True),
        sa.Column("cursor", postgresql.JSONB(), nullable=True),
        sa.Column("validators", postgresql.JSONB(), nullable=True),
        sa.Column("advisory_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("withdrawn_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("coverage", postgresql.JSONB(), nullable=True),
        sa.Column(
            "freshness_state", sa.String(16), nullable=False, server_default="disabled"
        ),
        sa.Column("freshness_changed_at", sa.DateTime(), nullable=True),
        sa.Column("enabled_at", sa.DateTime(), nullable=True),
        sa.Column("stale_since", sa.DateTime(), nullable=True),
        sa.Column("recovered_at", sa.DateTime(), nullable=True),
        sa.Column("next_due_at", sa.DateTime(), nullable=True),
        sa.Column(
            "config_updated_by",
            sa.Integer(),
            sa.ForeignKey("user.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("config_updated_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("source_kind", name="uq_patch_advisory_feed_sources_kind"),
        sa.CheckConstraint(
            f"source_kind IN {SOURCE_KINDS}",
            name="patch_advisory_feed_sources_kind_vocab",
        ),
        sa.CheckConstraint(
            "interval_hours >= 1 AND interval_hours <= 168",
            name="patch_advisory_feed_sources_interval_range",
        ),
        sa.CheckConstraint(
            "freshness_state IN ('disabled', 'never', 'fresh', 'stale')",
            name="patch_advisory_feed_sources_freshness_vocab",
        ),
    )
    op.create_index(
        "ix_patch_advisory_feed_sources_id", "patch_advisory_feed_sources", ["id"]
    )

    # -- feed runs ----------------------------------------------------------
    op.create_table(
        "patch_advisory_feed_runs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "source_id",
            sa.Integer(),
            sa.ForeignKey("patch_advisory_feed_sources.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("trigger", sa.String(16), nullable=False),
        sa.Column(
            "triggered_by",
            sa.Integer(),
            sa.ForeignKey("user.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("heartbeat_at", sa.DateTime(), nullable=True),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.Column("source_timestamp", sa.DateTime(), nullable=True),
        sa.Column("revision", sa.String(128), nullable=True),
        sa.Column("imported_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("refreshed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unchanged_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("withdrawn_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("bytes_fetched", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("error", sa.String(500), nullable=True),
        sa.Column("details", postgresql.JSONB(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "trigger IN ('scheduled', 'manual')",
            name="patch_advisory_feed_runs_trigger_vocab",
        ),
        sa.CheckConstraint(
            "status IN ('running', 'success', 'unchanged', 'failed', "
            "'interrupted', 'skipped_offline')",
            name="patch_advisory_feed_runs_status_vocab",
        ),
    )
    op.create_index(
        "ix_patch_advisory_feed_runs_id", "patch_advisory_feed_runs", ["id"]
    )
    op.create_index(
        "ix_patch_advisory_feed_runs_source_started",
        "patch_advisory_feed_runs",
        ["source_id", sa.text("started_at DESC")],
    )
    op.create_index(
        "uq_patch_advisory_feed_runs_one_running",
        "patch_advisory_feed_runs",
        ["source_id"],
        unique=True,
        postgresql_where=sa.text("status = 'running'"),
    )

    # -- durable recompute queue and host assessments ------------------------
    op.create_table(
        "patch_advisory_recompute_queue",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "system_id",
            sa.Integer(),
            sa.ForeignKey("systems.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("generation", sa.BigInteger(), nullable=False, server_default="1"),
        sa.Column("queued_at", sa.DateTime(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.String(500), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            "system_id", name="uq_patch_advisory_recompute_queue_system"
        ),
    )
    op.create_index(
        "ix_patch_advisory_recompute_queue_id", "patch_advisory_recompute_queue", ["id"]
    )
    op.create_table(
        "patch_advisory_host_assessments",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "system_id",
            sa.Integer(),
            sa.ForeignKey("systems.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("assessed_at", sa.DateTime(), nullable=False),
        sa.Column("inventory_at", sa.DateTime(), nullable=True),
        sa.Column("distro_id", sa.String(64), nullable=True),
        sa.Column("release", sa.String(64), nullable=True),
        sa.Column("covered", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("counts", postgresql.JSONB(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            "system_id", name="uq_patch_advisory_host_assessments_system"
        ),
    )
    op.create_index(
        "ix_patch_advisory_host_assessments_id",
        "patch_advisory_host_assessments",
        ["id"],
    )


def _refuse_lossy_downgrade() -> None:
    """Stop before any change when operator-imported advisories cannot be
    converted to the previous schema without losing information."""
    bind = op.get_bind()
    rows = bind.execute(
        sa.text(
            "SELECT DISTINCT a.id, a.source_kind, a.source_advisory_id "
            "FROM patch_advisories a JOIN patch_advisory_fixed_packages f "
            "ON f.advisory_id = a.id WHERE a.origin = 'manual' AND ("
            "f.package_kind <> 'binary' OR f.arch <> '' OR f.module <> '' "
            "OR f.vendor_state = 'not_affected') ORDER BY a.id"
        )
    ).fetchall()
    if not rows:
        return
    listed = ", ".join(f"{r.source_kind}/{r.source_advisory_id}" for r in rows[:20])
    more = f" and {len(rows) - 20} more" if len(rows) > 20 else ""
    raise RuntimeError(
        f"Downgrade refused: {len(rows)} operator-imported advisories carry "
        "per-architecture, modular, source-package or not-affected targets that "
        "the previous schema cannot hold without losing information "
        f"({listed}{more}). Nothing was changed. Export them (GET "
        "/patch/advisories/{id}) and remove them from the catalog deliberately "
        "before retrying, or stay on this revision."
    )


def downgrade() -> None:
    _refuse_lossy_downgrade()

    op.drop_index(
        "ix_patch_advisory_host_assessments_id",
        table_name="patch_advisory_host_assessments",
    )
    op.drop_table("patch_advisory_host_assessments")
    op.drop_index(
        "ix_patch_advisory_recompute_queue_id",
        table_name="patch_advisory_recompute_queue",
    )
    op.drop_table("patch_advisory_recompute_queue")

    op.drop_index(
        "uq_patch_advisory_feed_runs_one_running",
        table_name="patch_advisory_feed_runs",
    )
    op.drop_index(
        "ix_patch_advisory_feed_runs_source_started",
        table_name="patch_advisory_feed_runs",
    )
    op.drop_index(
        "ix_patch_advisory_feed_runs_id", table_name="patch_advisory_feed_runs"
    )
    op.drop_table("patch_advisory_feed_runs")
    op.drop_index(
        "ix_patch_advisory_feed_sources_id", table_name="patch_advisory_feed_sources"
    )
    op.drop_table("patch_advisory_feed_sources")

    # Feed advisories cannot be represented under the previous schema; their
    # fixed-package and applicability rows go with them (ON DELETE CASCADE).
    # Operator-imported advisories were verified convertible above.
    op.execute("DELETE FROM patch_advisories WHERE origin = 'feed'")

    applic = "patch_advisory_host_applicability"
    op.drop_column(applic, "advisory_revision")
    op.drop_column(applic, "evidence")
    # The applicability table is derived. Rows that differ only by architecture
    # cannot coexist under the previous uniqueness and are recomputed.
    op.execute(
        "DELETE FROM patch_advisory_host_applicability a "
        "USING patch_advisory_host_applicability b "
        "WHERE a.system_id = b.system_id AND a.advisory_id = b.advisory_id "
        "AND a.package_name = b.package_name AND a.id > b.id"
    )
    op.drop_constraint(
        "uq_patch_advisory_host_applicability_target", applic, type_="unique"
    )
    op.create_unique_constraint(
        "uq_patch_advisory_host_applicability_target",
        applic,
        ["system_id", "advisory_id", "package_name"],
    )
    op.drop_column(applic, "package_arch")

    fixed = "patch_advisory_fixed_packages"
    op.drop_constraint(
        "patch_advisory_fixed_packages_backport_vocab", fixed, type_="check"
    )
    op.drop_constraint(
        "patch_advisory_fixed_packages_vendor_state_vocab", fixed, type_="check"
    )
    op.drop_constraint("patch_advisory_fixed_packages_kind_vocab", fixed, type_="check")
    op.drop_constraint("uq_patch_advisory_fixed_packages_target", fixed, type_="unique")
    op.create_unique_constraint(
        "uq_patch_advisory_fixed_packages_target",
        fixed,
        ["advisory_id", "distro_id", "distro_release", "package_name"],
    )
    op.drop_column(fixed, "evidence")
    op.drop_column(fixed, "backport")
    op.drop_column(fixed, "vendor_state")
    op.drop_column(fixed, "module")
    op.drop_column(fixed, "arch")
    op.drop_column(fixed, "package_kind")

    op.drop_index("ix_patch_advisories_origin_kind", table_name="patch_advisories")
    op.drop_constraint(
        "patch_advisories_origin_vocab", "patch_advisories", type_="check"
    )
    op.drop_column("patch_advisories", "withdrawn_reason")
    op.drop_column("patch_advisories", "vendor_observed_at")
    op.drop_column("patch_advisories", "withdrawn_at")
    op.drop_column("patch_advisories", "source_revision")
    op.drop_column("patch_advisories", "origin")

    op.drop_column("package_updates", "source")
    op.drop_column("package_updates", "listing_state")
    op.drop_column("package_updates", "observed_at")
    op.drop_column("package_updates", "available_arch")
    op.drop_column("package_updates", "available_epoch")

    op.drop_column("packages", "source_version")
    op.drop_column("packages", "source_name")
    op.drop_column("packages", "architecture")
    op.drop_column("packages", "epoch")

    op.drop_column("systems", "update_listing_checked_at")
    op.drop_column("systems", "update_listing_observed_at")
    op.drop_column("systems", "update_listing_state")
