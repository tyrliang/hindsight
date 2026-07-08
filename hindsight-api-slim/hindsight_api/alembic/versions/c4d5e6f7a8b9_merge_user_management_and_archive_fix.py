"""Merge user_management and archive_search_vector_fix heads.

Revision ID: c4d5e6f7a8b9
Revises: a9b8c7d6e5f4, e7c3a9f1b2d5
Create Date: 2026-07-08

``a9b8c7d6e5f4`` (adds ``public.users``/``api_keys``/``user_bank_permissions``)
and ``e7c3a9f1b2d5`` (drops ``search_vector`` from
``invalidated_memory_units``) both branched off ``b57a7c9e0d13`` and were
merged onto ``main`` independently, leaving two parallel Alembic heads. This
is a structural merge revision with no schema changes — its only job is to
unify the DAG so ``alembic upgrade heads`` is unambiguous again.
"""

from collections.abc import Sequence

from hindsight_api.alembic._dialect import run_for_dialect

revision: str = "c4d5e6f7a8b9"
down_revision: str | Sequence[str] | None = ("a9b8c7d6e5f4", "e7c3a9f1b2d5")
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _pg_upgrade() -> None:
    pass


def _pg_downgrade() -> None:
    pass


def _oracle_upgrade() -> None:
    pass


def _oracle_downgrade() -> None:
    pass


def upgrade() -> None:
    run_for_dialect(pg=_pg_upgrade, oracle=_oracle_upgrade)


def downgrade() -> None:
    run_for_dialect(pg=_pg_downgrade, oracle=_oracle_downgrade)
