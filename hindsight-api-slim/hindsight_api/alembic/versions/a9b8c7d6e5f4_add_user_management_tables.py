"""Add user management tables (users, api_keys, user_bank_permissions).

These three tables live in ``public.*`` and back the per-bank RBAC feature
(``HINDSIGHT_API_USER_AUTH_SESSION_SECRET`` enables it). They are not
schema-prefixed because they are deployment-global, not per-tenant.

PostgreSQL only — Oracle deployments do not use the user-auth extension.

Guarded by ``_should_install_public_tables()`` so the DDL runs exactly once
per deployment: on the base run (no ``target_schema``) or the run that
explicitly targets ``public`` — which is what every single-tenant deployment
migrates by default (the single-tenant runtime always migrates an *explicit*
schema, defaulting to ``public``; it never runs with ``target_schema`` unset).
A naive ``not target_schema`` guard would therefore never fire in the common
case and the tables would never be created — this is the identical bug fixed
by ``b2d4f6a8c1e3_repair_maintenance_routines_public.py`` for
``e5f6a7b8c9d0``'s ``public.*`` routines; this migration uses that same
corrected guard from the start. ``CREATE TABLE IF NOT EXISTS`` is idempotent
and per-schema advisory locks serialize concurrent runs that target
``public``, so re-running this on every tenant-schema migration that happens
to target ``public`` is safe.

Revision ID: a9b8c7d6e5f4
Revises: b57a7c9e0d13
Create Date: 2026-07-01
"""

from collections.abc import Sequence

from alembic import context, op

from hindsight_api.alembic._dialect import run_for_dialect

revision: str = "a9b8c7d6e5f4"
down_revision: str | Sequence[str] | None = "b57a7c9e0d13"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _should_install_public_tables() -> bool:
    """True for the run that must (re)create the shared ``public.*`` user-auth tables.

    These tables physically live in ``public``, so they are installed exactly
    once — on the base run (no ``target_schema``) or the run that explicitly
    targets ``public``. Every other tenant schema run skips it.
    """
    target_schema = context.config.get_main_option("target_schema")
    return not target_schema or target_schema == "public"


def _pg_upgrade() -> None:
    if not _should_install_public_tables():
        return

    op.execute(
        """
        CREATE TABLE IF NOT EXISTS public.users (
            id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
            email       TEXT        NOT NULL UNIQUE,
            password_hash TEXT      NOT NULL,
            role        TEXT        NOT NULL DEFAULT 'member'
                            CHECK (role IN ('admin', 'member')),
            is_active   BOOLEAN     NOT NULL DEFAULT TRUE,
            created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE IF NOT EXISTS public.api_keys (
            id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id     UUID        NOT NULL
                            REFERENCES public.users(id) ON DELETE CASCADE,
            name        TEXT        NOT NULL,
            key_prefix  TEXT        NOT NULL,
            key_hash    TEXT        NOT NULL UNIQUE,
            created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
            last_used_at TIMESTAMPTZ
        )
        """
    )

    op.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_user ON public.api_keys(user_id)")

    op.execute(
        """
        CREATE TABLE IF NOT EXISTS public.user_bank_permissions (
            id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id     UUID        NOT NULL
                            REFERENCES public.users(id) ON DELETE CASCADE,
            schema_name TEXT        NOT NULL,
            bank_id     TEXT        NOT NULL,
            permission  TEXT        NOT NULL CHECK (permission IN ('read', 'write')),
            created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (user_id, schema_name, bank_id)
        )
        """
    )

    op.execute("CREATE INDEX IF NOT EXISTS idx_ubp_user ON public.user_bank_permissions(user_id)")


def _pg_downgrade() -> None:
    if not _should_install_public_tables():
        return

    op.execute("DROP INDEX IF EXISTS public.idx_ubp_user")
    op.execute("DROP TABLE IF EXISTS public.user_bank_permissions")
    op.execute("DROP INDEX IF EXISTS public.idx_api_keys_user")
    op.execute("DROP TABLE IF EXISTS public.api_keys")
    op.execute("DROP TABLE IF EXISTS public.users")


def upgrade() -> None:
    run_for_dialect(pg=_pg_upgrade)


def downgrade() -> None:
    run_for_dialect(pg=_pg_downgrade)
