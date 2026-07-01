"""Tests for the UserAuth extension: UserStore, UserAuthOperationValidator, and
the /v1/auth /v1/users REST surface.

DB-backed tests use a lightweight `create_database_backend("postgresql")`
connection against the shared `pg0_db_url` fixture (see test_entity_resolver.py
for the same pattern) rather than the full `memory`/`api_client` fixtures —
UserStore needs only `public.users`/`public.api_keys`/`public.user_bank_permissions`
(created by migration a9b8c7d6e5f4, applied by pg0_db_url's migration run) and
never touches embeddings/cross-encoder/LLM machinery.
"""

import hashlib
import secrets
import time
import uuid

import pytest

from hindsight_api.engine.db import create_database_backend
from hindsight_api.extensions.builtin.user_auth import UserAuthOperationValidator, UserStore
from hindsight_api.extensions.operation_validator import BankListContext
from hindsight_api.models import RequestContext
from hindsight_api.pg0 import resolve_database_url

# public.users is a real global table (deliberately not schema-partitioned —
# auth identity is deployment-wide, not per-tenant). TestLastAdminProtection
# asserts on the GLOBAL admin count seen by _lock_active_admin_ids, which
# races if another test in this module creates/deletes an admin concurrently
# on a different xdist worker. Pin the whole module to one worker, matching
# the established pattern (see test_worker.py, test_recall_time_range.py).
pytestmark = pytest.mark.xdist_group("user_auth_tests")


# =============================================================================
# UserStore fixture: a real backend + isolated schema value, function-scoped
# so each test starts with a clean set of rows (users/api_keys/permissions
# created by one test never leak into another).
# =============================================================================


@pytest.fixture
async def backend(pg0_db_url):
    resolved_url = await resolve_database_url(pg0_db_url)
    b = create_database_backend("postgresql")
    await b.initialize(resolved_url, min_size=1, max_size=3, command_timeout=30)
    try:
        yield b
    finally:
        await b.shutdown()


@pytest.fixture
def schema():
    # Unique per test so permission-scoping tests never collide across the
    # shared pg0 instance.
    return f"test_userauth_{uuid.uuid4().hex[:8]}"


@pytest.fixture
async def store(backend, schema):
    """A UserStore wired to a real backend, whose `create_user` calls are
    tracked so exactly the rows this test creates are deleted afterward —
    never a table-wide diff.

    `public.users` is a real global table shared by every parallel xdist
    worker (auth tables are deliberately not schema-partitioned). A
    before/after diff of the whole table races: a concurrently running test
    can create rows between one test's "before" snapshot and its "after"
    diff, and get its own rows deleted out from under it. Tracking exactly
    the ids this test created and deleting only those eliminates the
    destructive-delete race regardless of how many other tests run in
    parallel. Only tests that request `store` (and therefore `backend`) ever
    touch Postgres — pure unit tests (password hashing, token mint/verify,
    `_decide` truth table) never do.
    """
    real_store = UserStore(backend, session_secret=secrets.token_urlsafe(32), schema=schema)
    original_create_user = real_store.create_user
    created_ids: list[str] = []

    async def tracked_create_user(email, password, role="member"):
        row = await original_create_user(email, password, role=role)
        created_ids.append(str(row["id"]))
        return row

    real_store.create_user = tracked_create_user  # type: ignore[method-assign]
    yield real_store

    if created_ids:
        async with backend.acquire() as conn:
            await conn.execute("DELETE FROM public.users WHERE id::text = ANY($1::text[])", created_ids)


async def _make_user(store: UserStore, email: str | None = None, role: str = "member") -> dict:
    email = email or f"{uuid.uuid4().hex[:10]}@example.com"
    return await store.create_user(email, "correcthorsebatterystaple", role=role)


# =============================================================================
# Password hashing
# =============================================================================


class TestPasswordHashing:
    def test_correct_password_verifies(self):
        stored = UserStore.hash_password("correct-password")
        assert UserStore.verify_password("correct-password", stored)

    def test_wrong_password_rejected(self):
        stored = UserStore.hash_password("correct-password")
        assert not UserStore.verify_password("wrong-password", stored)

    def test_malformed_stored_hash_returns_false_not_exception(self):
        # Garbage stored value (e.g. corrupted row, or someone pasted a plain
        # password) must fail verification, never raise, so a bad row can't
        # turn into a 500 on login.
        assert UserStore.verify_password("anything", "not-a-valid-hash") is False
        assert UserStore.verify_password("anything", "") is False
        assert UserStore.verify_password("anything", "pbkdf2_sha256$bad$parts") is False


# =============================================================================
# API key generation
# =============================================================================


class TestApiKeyGeneration:
    def test_generated_key_shape(self):
        full, key_hash, prefix = UserStore.generate_api_key()
        assert full.startswith("hsk_")
        assert prefix == full[:12]
        assert key_hash == hashlib.sha256(full.encode()).hexdigest()

    def test_generated_keys_are_unique(self):
        keys = {UserStore.generate_api_key()[0] for _ in range(20)}
        assert len(keys) == 20


# =============================================================================
# Session tokens (pure — no DB required)
# =============================================================================


class TestSessionTokens:
    def _store(self) -> UserStore:
        # UserStore.__init__ only stashes attributes; None backend is fine
        # for token mint/verify, which never touch the DB.
        return UserStore(backend=None, session_secret=secrets.token_urlsafe(32), schema="public")  # type: ignore[arg-type]

    def test_round_trips_to_same_user_id(self):
        store = self._store()
        user_id = str(uuid.uuid4())
        token = store.mint_session_token(user_id)
        assert token.startswith("hst_")
        assert store.verify_session_token(token) == user_id

    def test_tampered_signature_rejected(self):
        store = self._store()
        token = store.mint_session_token(str(uuid.uuid4()))
        tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
        assert store.verify_session_token(tampered) is None

    def test_wrong_secret_rejected(self):
        store_a = self._store()
        store_b = self._store()  # different random secret
        token = store_a.mint_session_token(str(uuid.uuid4()))
        assert store_b.verify_session_token(token) is None

    def test_expired_token_rejected(self, monkeypatch):
        store = self._store()
        user_id = str(uuid.uuid4())
        token = store.mint_session_token(user_id)
        assert store.verify_session_token(token) == user_id  # sanity: valid now

        # Jump the clock past SESSION_MAX_AGE_SECONDS (86400s)
        real_time = time.time

        def fake_future_time():
            return real_time() + 86400 + 60

        monkeypatch.setattr(time, "time", fake_future_time)
        assert store.verify_session_token(token) is None

    def test_future_issued_token_rejected(self):
        # Hand-craft a token with an issued timestamp far in the future —
        # simulates clock skew abuse / a forged token.
        import base64
        import hmac

        store = self._store()
        user_id = str(uuid.uuid4())
        future_issued = int(time.time()) + 3600  # 1 hour in the future
        payload = f"{user_id}.{future_issued}"
        sig = hmac.new(store._session_secret, payload.encode(), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
        forged = f"hst_{user_id}.{future_issued}.{sig_b64}"

        assert store.verify_session_token(forged) is None

    def test_malformed_token_rejected(self):
        store = self._store()
        assert store.verify_session_token("not-a-token") is None
        assert store.verify_session_token("hst_") is None
        assert store.verify_session_token("hst_only.one.dot.extra") is None  # non-integer "issued" segment
        assert store.verify_session_token("hsk_wrongprefix.123.sig") is None


# =============================================================================
# resolve_credential (DB-backed)
# =============================================================================


@pytest.mark.asyncio
class TestResolveCredential:
    async def test_resolves_valid_session_token(self, store):
        user = await _make_user(store)
        token = store.mint_session_token(str(user["id"]))

        resolved = await store.resolve_credential(token)

        assert resolved is not None
        assert resolved.id == str(user["id"])
        assert resolved.api_key_id is None

    async def test_resolves_valid_api_key_and_bumps_last_used(self, store):
        user = await _make_user(store)
        key_result = await store.create_api_key(str(user["id"]), "test-key")

        resolved = await store.resolve_credential(key_result["key"])

        assert resolved is not None
        assert resolved.id == str(user["id"])
        assert resolved.api_key_id == str(key_result["id"])

        keys = await store.list_api_keys(str(user["id"]))
        assert keys[0]["last_used_at"] is not None

    async def test_unknown_credential_returns_none(self, store):
        assert await store.resolve_credential("hsk_totallybogus") is None
        assert await store.resolve_credential("garbage-not-even-prefixed") is None

    async def test_session_token_for_nonexistent_user_returns_none(self, store):
        token = store.mint_session_token(str(uuid.uuid4()))  # never created
        assert await store.resolve_credential(token) is None

    async def test_deactivated_user_credential_rejected(self, store):
        user = await _make_user(store)
        token = store.mint_session_token(str(user["id"]))
        assert await store.resolve_credential(token) is not None  # active: works

        await store.update_user(str(user["id"]), is_active=False)

        assert await store.resolve_credential(token) is None


# =============================================================================
# load_permissions
# =============================================================================


@pytest.mark.asyncio
class TestLoadPermissions:
    async def test_write_permission_counts_as_both_readable_and_writable(self, store):
        user = await _make_user(store)
        await store.set_permissions(str(user["id"]), [("bank-w", "write")])

        readable, writable = await store.load_permissions(str(user["id"]))

        assert readable == ["bank-w"]
        assert writable == ["bank-w"]

    async def test_read_permission_only_readable(self, store):
        user = await _make_user(store)
        await store.set_permissions(str(user["id"]), [("bank-r", "read")])

        readable, writable = await store.load_permissions(str(user["id"]))

        assert readable == ["bank-r"]
        assert writable == []

    async def test_no_permissions_returns_empty_lists(self, store):
        user = await _make_user(store)
        readable, writable = await store.load_permissions(str(user["id"]))
        assert readable == []
        assert writable == []

    async def test_set_permissions_is_full_replace(self, store):
        user = await _make_user(store)
        await store.set_permissions(str(user["id"]), [("bank-a", "write"), ("bank-b", "read")])
        readable, _ = await store.load_permissions(str(user["id"]))
        assert set(readable) == {"bank-a", "bank-b"}

        await store.set_permissions(str(user["id"]), [])  # clear all

        readable, writable = await store.load_permissions(str(user["id"]))
        assert readable == []
        assert writable == []


# =============================================================================
# Last-admin protection
# =============================================================================


@pytest.mark.asyncio
class TestLastAdminProtection:
    async def test_cannot_demote_sole_admin(self, store):
        admin = await _make_user(store, role="admin")
        with pytest.raises(ValueError):
            await store.update_user(str(admin["id"]), role="member")

    async def test_cannot_deactivate_sole_admin(self, store):
        admin = await _make_user(store, role="admin")
        with pytest.raises(ValueError):
            await store.update_user(str(admin["id"]), is_active=False)

    async def test_cannot_delete_sole_admin(self, store):
        admin = await _make_user(store, role="admin")
        with pytest.raises(ValueError):
            await store.delete_user(str(admin["id"]))

    async def test_demote_succeeds_with_second_admin(self, store):
        admin1 = await _make_user(store, role="admin")
        await _make_user(store, role="admin")  # second admin

        await store.update_user(str(admin1["id"]), role="member")  # should not raise

        refreshed = await store.get_user(str(admin1["id"]))
        assert refreshed["role"] == "member"

    async def test_delete_succeeds_with_second_admin(self, store):
        admin1 = await _make_user(store, role="admin")
        await _make_user(store, role="admin")

        await store.delete_user(str(admin1["id"]))  # should not raise

        assert await store.get_user(str(admin1["id"])) is None

    async def test_unrelated_member_update_unaffected_by_admin_guard(self, store):
        await _make_user(store, role="admin")
        member = await _make_user(store, role="member")

        # Deactivating a non-admin member must never trip the last-admin check.
        await store.update_user(str(member["id"]), is_active=False)
        refreshed = await store.get_user(str(member["id"]))
        assert refreshed["is_active"] is False


# =============================================================================
# create_user duplicate email
# =============================================================================


@pytest.mark.asyncio
class TestCreateUserValidation:
    async def test_duplicate_email_raises_value_error(self, store):
        email = f"dup-{uuid.uuid4().hex[:8]}@example.com"
        await store.create_user(email, "password123", role="member")

        with pytest.raises(ValueError):
            await store.create_user(email, "different-password", role="member")


# =============================================================================
# UserAuthOperationValidator._decide truth table (pure — no DB)
# =============================================================================


class TestDecideTruthTable:
    def test_internal_always_accepts(self):
        rc = RequestContext(internal=True)
        assert UserAuthOperationValidator._decide(rc, "any-bank", need_write=True).allowed
        assert UserAuthOperationValidator._decide(rc, "any-bank", need_write=False).allowed

    def test_internal_accepts_even_with_no_permissions_set(self):
        rc = RequestContext(internal=True, allowed_bank_ids=None, writable_bank_ids=None)
        assert UserAuthOperationValidator._decide(rc, "b1", need_write=True).allowed

    def test_admin_always_accepts(self):
        rc = RequestContext(is_admin=True)
        assert UserAuthOperationValidator._decide(rc, "any-bank", need_write=True).allowed
        assert UserAuthOperationValidator._decide(rc, "any-bank", need_write=False).allowed

    def test_admin_accepts_even_with_empty_permission_lists(self):
        rc = RequestContext(is_admin=True, allowed_bank_ids=[], writable_bank_ids=[])
        assert UserAuthOperationValidator._decide(rc, "b1", need_write=True).allowed

    def test_default_context_fails_closed_on_read(self):
        rc = RequestContext()
        result = UserAuthOperationValidator._decide(rc, "b1", need_write=False)
        assert not result.allowed
        assert result.status_code == 403

    def test_default_context_fails_closed_on_write(self):
        rc = RequestContext()
        result = UserAuthOperationValidator._decide(rc, "b1", need_write=True)
        assert not result.allowed
        assert result.status_code == 403

    def test_read_only_member_can_read_granted_bank(self):
        rc = RequestContext(allowed_bank_ids=["b1"], writable_bank_ids=[])
        assert UserAuthOperationValidator._decide(rc, "b1", need_write=False).allowed

    def test_read_only_member_cannot_write_granted_bank(self):
        rc = RequestContext(allowed_bank_ids=["b1"], writable_bank_ids=[])
        assert not UserAuthOperationValidator._decide(rc, "b1", need_write=True).allowed

    def test_read_only_member_cannot_read_ungranted_bank(self):
        rc = RequestContext(allowed_bank_ids=["b1"], writable_bank_ids=[])
        assert not UserAuthOperationValidator._decide(rc, "b2", need_write=False).allowed

    def test_write_member_can_read_and_write_granted_bank(self):
        rc = RequestContext(allowed_bank_ids=["b1"], writable_bank_ids=["b1"])
        assert UserAuthOperationValidator._decide(rc, "b1", need_write=False).allowed
        assert UserAuthOperationValidator._decide(rc, "b1", need_write=True).allowed

    def test_write_member_cannot_touch_ungranted_bank(self):
        rc = RequestContext(allowed_bank_ids=["b1"], writable_bank_ids=["b1"])
        assert not UserAuthOperationValidator._decide(rc, "b2", need_write=False).allowed
        assert not UserAuthOperationValidator._decide(rc, "b2", need_write=True).allowed

    def test_empty_allowed_list_rejects_everything(self):
        # Distinguishes "granted nothing" ([]) from "never populated" (None) —
        # both must reject, but for different reasons; this covers the
        # explicit-empty-list branch specifically.
        rc = RequestContext(allowed_bank_ids=[], writable_bank_ids=[])
        assert not UserAuthOperationValidator._decide(rc, "b1", need_write=False).allowed


# =============================================================================
# filter_bank_list
# =============================================================================


@pytest.mark.asyncio
class TestFilterBankList:
    async def test_admin_sees_all_banks(self):
        validator = UserAuthOperationValidator({})
        rc = RequestContext(is_admin=True)
        banks = [{"bank_id": "b1"}, {"bank_id": "b2"}]
        ctx = BankListContext(banks=banks, request_context=rc)

        result = await validator.filter_bank_list(ctx)

        assert result.banks == banks

    async def test_internal_sees_all_banks(self):
        validator = UserAuthOperationValidator({})
        rc = RequestContext(internal=True)
        banks = [{"bank_id": "b1"}, {"bank_id": "b2"}]
        ctx = BankListContext(banks=banks, request_context=rc)

        result = await validator.filter_bank_list(ctx)

        assert result.banks == banks

    async def test_member_sees_only_granted_banks(self):
        validator = UserAuthOperationValidator({})
        rc = RequestContext(allowed_bank_ids=["b1"])
        banks = [{"bank_id": "b1"}, {"bank_id": "b2"}]
        ctx = BankListContext(banks=banks, request_context=rc)

        result = await validator.filter_bank_list(ctx)

        assert result.banks == [{"bank_id": "b1"}]

    async def test_member_with_no_permissions_sees_no_banks(self):
        validator = UserAuthOperationValidator({})
        rc = RequestContext(allowed_bank_ids=None)
        banks = [{"bank_id": "b1"}, {"bank_id": "b2"}]
        ctx = BankListContext(banks=banks, request_context=rc)

        result = await validator.filter_bank_list(ctx)

        assert result.banks == []


# =============================================================================
# Migration guard regression test (a9b8c7d6e5f4 / _should_install_public_tables)
#
# The single-tenant runtime always migrates an *explicit* schema (defaulting
# to "public"), never `target_schema=None`. An earlier draft of this
# migration used `_is_base_schema_run()` (`not target_schema`), which never
# fires on that path — the exact bug that b2d4f6a8c1e3 had to repair for
# e5f6a7b8c9d0's public.* routines. This test proves the CURRENT guard
# (`_should_install_public_tables`) actually creates the tables on a fresh
# database migrated with schema="public" — the real production path — not
# just on a base run with no target_schema (which the broken guard also
# handles, making a naive test hollow).
#
# Uses a throwaway database created via CREATE DATABASE on the admin
# connection (not the shared pg0_db_url database, which already has these
# tables from its own setup and would pass even with the broken guard).
# =============================================================================


@pytest.mark.asyncio
async def test_migration_creates_user_tables_on_explicit_public_schema_run(pg0_db_url):
    """Regression test for the #2056-class bug: migrating with schema="public"
    (the real single-tenant production path) must create public.users,
    public.api_keys, and public.user_bank_permissions — not just a base run
    with no target_schema.
    """
    import asyncpg

    from hindsight_api.migrations import run_migrations

    resolved_admin_url = await resolve_database_url(pg0_db_url)
    db_name = f"userauth_migtest_{uuid.uuid4().hex[:8]}"

    admin_conn = await asyncpg.connect(resolved_admin_url)
    try:
        await admin_conn.execute(f'CREATE DATABASE "{db_name}"')
    finally:
        await admin_conn.close()

    # Build the throwaway DB's URL by swapping the database name in the path.
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(resolved_admin_url)
    throwaway_url = urlunsplit((parts.scheme, parts.netloc, f"/{db_name}", parts.query, parts.fragment))

    try:
        # pgcrypto (gen_random_uuid) and vector (embedding columns elsewhere
        # in the migration chain) must exist before running migrations, same
        # as every real deployment's bootstrap.
        setup_conn = await asyncpg.connect(throwaway_url)
        try:
            await setup_conn.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")
            await setup_conn.execute("CREATE EXTENSION IF NOT EXISTS vector")
        finally:
            await setup_conn.close()

        # THE REAL PRODUCTION PATH: explicit schema="public", exactly what
        # DefaultTenantExtension/UserAuthTenantExtension.list_tenants() feeds
        # into run_migrations_for_schemas() on every single-tenant startup.
        run_migrations(throwaway_url, schema="public")

        verify_conn = await asyncpg.connect(throwaway_url)
        try:
            for table in ("users", "api_keys", "user_bank_permissions"):
                exists = await verify_conn.fetchval("SELECT to_regclass($1) IS NOT NULL", f"public.{table}")
                assert exists, (
                    f"public.{table} was not created by an explicit schema='public' migration run — "
                    "this is the exact _should_install_public_tables regression this test guards against"
                )
        finally:
            await verify_conn.close()
    finally:
        admin_conn = await asyncpg.connect(resolved_admin_url)
        try:
            await admin_conn.execute(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)')
        finally:
            await admin_conn.close()
