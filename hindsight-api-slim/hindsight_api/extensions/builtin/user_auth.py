"""User-backed auth: per-user login, personal API keys, per-bank RBAC.

Fills the tenant/validator extension framework with a real user-management
implementation for single-deployment (single-schema) setups: every user
authenticates against the same configured schema (``config.database_schema``)
but is granted read/write on a per-bank basis via ``public.user_bank_permissions``.

Mutually exclusive with ``SupabaseTenantExtension`` (per-user-schema
isolation) — this extension always resolves to one shared schema.

Enable via:
    HINDSIGHT_API_USER_AUTH_SESSION_SECRET=<random-secret>

which auto-wires both ``UserAuthTenantExtension`` and
``UserAuthOperationValidator`` (see main.py / server.py) unless an explicit
TENANT/OPERATION_VALIDATOR extension is already configured.

Credential types (single Bearer path, disambiguated by prefix):
    - ``hst_...``  — stateless session token minted by POST /v1/auth/login,
      24h TTL, HMAC-signed with the session secret. No server-side storage.
    - ``hsk_...``  — personal API key, hashed (sha256) and stored in
      ``public.api_keys``. Never expires; revoke to invalidate.

Every request — including the session fast-path — reloads the live user row
and permissions from the database, so disabling a user or changing grants
takes effect immediately rather than at token expiry.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from hindsight_api.config import get_config
from hindsight_api.engine.db_utils import acquire_with_retry
from hindsight_api.extensions.operation_validator import (
    BankListContext,
    BankListResult,
    BankReadContext,
    BankWriteContext,
    ConsolidateContext,
    MentalModelGetContext,
    MentalModelRefreshContext,
    OperationValidatorExtension,
    PrecheckContext,
    PrecheckOperation,
    RecallContext,
    ReflectContext,
    RetainContext,
    ValidationResult,
)
from hindsight_api.extensions.tenant import AuthenticationError, Tenant, TenantContext, TenantExtension
from hindsight_api.models import RequestContext

if TYPE_CHECKING:
    from hindsight_api.engine.db.base import DatabaseBackend

logger = logging.getLogger(__name__)

__all__ = ["UserStore", "UserAuthTenantExtension", "UserAuthOperationValidator", "ResolvedUser"]

# Session tokens are stateless and fixed-TTL; no configurable env var per the
# locked decision (personal hsk_ keys never expire — revoke to invalidate).
SESSION_MAX_AGE_SECONDS = 86400

_PBKDF2_ITERATIONS = 600_000
_PBKDF2_ALGO = "pbkdf2_sha256"
_SESSION_TOKEN_PREFIX = "hst_"
_API_KEY_PREFIX = "hsk_"
# Minimum length for the HMAC signing secret — short values are brute-forceable
# against a captured session token (forges arbitrary-user sessions).
_MIN_SESSION_SECRET_LENGTH = 32


@dataclass
class ResolvedUser:
    """A user identity resolved from either credential type."""

    id: str
    email: str
    role: str
    is_active: bool
    api_key_id: str | None = None  # set when resolved via a personal API key


class UserStore:
    """Single source of credential/identity/permission logic.

    Shared by ``UserAuthTenantExtension`` (request-time auth) and
    ``user_routes.py`` (management REST API) so both always see the same
    hashing, token, and query behavior.
    """

    def __init__(self, backend: "DatabaseBackend", session_secret: str, schema: str):
        self._backend = backend
        self._session_secret = session_secret.encode("utf-8")
        self._schema = schema

    # -------------------------------------------------------------------
    # Password hashing (stdlib pbkdf2, no external dependency)
    # -------------------------------------------------------------------

    @staticmethod
    def hash_password(password: str) -> str:
        salt = secrets.token_bytes(16)
        derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
        import base64

        return f"{_PBKDF2_ALGO}${_PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(derived).decode()}"

    @staticmethod
    def verify_password(password: str, stored: str) -> bool:
        import base64

        try:
            algo, iterations_s, salt_b64, hash_b64 = stored.split("$", 3)
            if algo != _PBKDF2_ALGO:
                return False
            iterations = int(iterations_s)
            salt = base64.b64decode(salt_b64)
            expected = base64.b64decode(hash_b64)
        except (ValueError, TypeError):
            return False
        derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(derived, expected)

    # -------------------------------------------------------------------
    # Personal API keys
    # -------------------------------------------------------------------

    @staticmethod
    def generate_api_key() -> tuple[str, str, str]:
        """Return (full_key, key_hash, key_prefix). full_key is shown once."""
        full = _API_KEY_PREFIX + secrets.token_urlsafe(30)
        key_hash = hashlib.sha256(full.encode("utf-8")).hexdigest()
        key_prefix = full[:12]
        return full, key_hash, key_prefix

    # -------------------------------------------------------------------
    # Session tokens (stateless HMAC)
    # -------------------------------------------------------------------

    def mint_session_token(self, user_id: str) -> str:
        import base64

        issued = int(time.time())
        payload = f"{user_id}.{issued}"
        sig = hmac.new(self._session_secret, payload.encode("utf-8"), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
        return f"{_SESSION_TOKEN_PREFIX}{user_id}.{issued}.{sig_b64}"

    def verify_session_token(self, token: str) -> str | None:
        import base64

        if not token.startswith(_SESSION_TOKEN_PREFIX):
            return None
        body = token[len(_SESSION_TOKEN_PREFIX) :]
        parts = body.rsplit(".", 2)
        if len(parts) != 3:
            return None
        user_id, issued_s, sig_b64 = parts
        try:
            issued = int(issued_s)
        except ValueError:
            return None
        now = int(time.time())
        if issued > now + 60:  # small clock-skew tolerance, reject future tokens
            return None
        if now - issued > SESSION_MAX_AGE_SECONDS:
            return None
        payload = f"{user_id}.{issued}"
        expected_sig = hmac.new(self._session_secret, payload.encode("utf-8"), hashlib.sha256).digest()
        try:
            provided_sig = base64.urlsafe_b64decode(sig_b64 + "==")
        except Exception:
            return None
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        return user_id

    # -------------------------------------------------------------------
    # Credential resolution
    # -------------------------------------------------------------------

    async def resolve_credential(self, credential: str) -> ResolvedUser | None:
        """Resolve a Bearer credential (session token or personal API key) to a live user.

        Always re-reads the user row so deactivation/role changes take effect
        immediately rather than at token expiry.
        """
        api_key_id: str | None = None

        if credential.startswith(_SESSION_TOKEN_PREFIX):
            user_id = self.verify_session_token(credential)
            if user_id is None:
                return None
        else:
            key_hash = hashlib.sha256(credential.encode("utf-8")).hexdigest()
            async with acquire_with_retry(self._backend) as conn:
                key_row = await conn.fetchrow("SELECT id, user_id FROM public.api_keys WHERE key_hash = $1", key_hash)
                if key_row is None:
                    return None
                user_id = str(key_row["user_id"])
                api_key_id = str(key_row["id"])
                # Best-effort last_used_at bump; never fail auth over this.
                try:
                    await conn.execute("UPDATE public.api_keys SET last_used_at = now() WHERE id = $1", key_row["id"])
                except Exception:  # noqa: BLE001
                    logger.debug("Failed to update api_keys.last_used_at for key %s", api_key_id)

        async with acquire_with_retry(self._backend) as conn:
            user_row = await conn.fetchrow("SELECT id, email, role, is_active FROM public.users WHERE id = $1", user_id)
        if user_row is None or not user_row["is_active"]:
            return None

        return ResolvedUser(
            id=str(user_row["id"]),
            email=user_row["email"],
            role=user_row["role"],
            is_active=user_row["is_active"],
            api_key_id=api_key_id,
        )

    async def load_permissions(self, user_id: str) -> tuple[list[str], list[str]]:
        """Return (readable_bank_ids, writable_bank_ids) for the configured schema."""
        async with acquire_with_retry(self._backend) as conn:
            rows = await conn.fetch(
                "SELECT bank_id, permission FROM public.user_bank_permissions WHERE user_id = $1 AND schema_name = $2",
                user_id,
                self._schema,
            )
        readable = [r["bank_id"] for r in rows]
        writable = [r["bank_id"] for r in rows if r["permission"] == "write"]
        return readable, writable

    # -------------------------------------------------------------------
    # User CRUD
    # -------------------------------------------------------------------

    async def count_users(self) -> int:
        async with acquire_with_retry(self._backend) as conn:
            return await conn.fetchval("SELECT COUNT(*) FROM public.users")

    async def create_user(self, email: str, password: str, role: str = "member") -> dict[str, Any]:
        password_hash = self.hash_password(password)
        async with acquire_with_retry(self._backend) as conn:
            try:
                row = await conn.fetchrow(
                    """
                    INSERT INTO public.users (email, password_hash, role)
                    VALUES ($1, $2, $3)
                    RETURNING id, email, role, is_active, created_at
                    """,
                    email,
                    password_hash,
                    role,
                )
            except Exception as exc:  # noqa: BLE001 — surfaced as 409 by the route
                if "duplicate key" in str(exc).lower() or "unique" in str(exc).lower():
                    raise ValueError(f"User with email '{email}' already exists") from exc
                raise
        return dict(row)

    async def list_users(self) -> list[dict[str, Any]]:
        async with acquire_with_retry(self._backend) as conn:
            rows = await conn.fetch(
                "SELECT id, email, role, is_active, created_at FROM public.users ORDER BY created_at"
            )
        return [dict(r) for r in rows]

    async def get_user(self, user_id: str) -> dict[str, Any] | None:
        async with acquire_with_retry(self._backend) as conn:
            row = await conn.fetchrow(
                "SELECT id, email, role, is_active, created_at FROM public.users WHERE id = $1", user_id
            )
        return dict(row) if row else None

    async def _lock_active_admin_ids(self, conn) -> set[str]:
        """Lock every active-admin row FOR UPDATE and return their ids.

        Must be called (and awaited) before any read of the admin count used
        to decide a demote/deactivate/delete — locking only the target row
        lets two concurrent last-admin changes both observe count > 1 and
        both commit, leaving zero admins. Locking the whole admin set first
        serializes concurrent callers on this query.
        """
        rows = await conn.fetch("SELECT id FROM public.users WHERE role = 'admin' AND is_active = TRUE FOR UPDATE")
        return {str(r["id"]) for r in rows}

    async def update_user(
        self,
        user_id: str,
        email: str | None = None,
        password: str | None = None,
        role: str | None = None,
        is_active: bool | None = None,
    ) -> dict[str, Any]:
        async with acquire_with_retry(self._backend) as conn:
            async with conn.transaction():
                admin_ids = await self._lock_active_admin_ids(conn)
                current = await conn.fetchrow(
                    "SELECT role, is_active FROM public.users WHERE id = $1 FOR UPDATE", user_id
                )
                if current is None:
                    raise LookupError(f"User '{user_id}' not found")

                becoming_non_admin = role is not None and role != "admin" and current["role"] == "admin"
                becoming_inactive = is_active is False and current["is_active"]
                if (becoming_non_admin or becoming_inactive) and user_id in admin_ids and len(admin_ids) <= 1:
                    raise ValueError("Cannot demote or deactivate the last active admin")

                sets: list[str] = ["updated_at = now()"]
                params: list[Any] = []
                if email is not None:
                    params.append(email)
                    sets.append(f"email = ${len(params)}")
                if password is not None:
                    params.append(self.hash_password(password))
                    sets.append(f"password_hash = ${len(params)}")
                if role is not None:
                    params.append(role)
                    sets.append(f"role = ${len(params)}")
                if is_active is not None:
                    params.append(is_active)
                    sets.append(f"is_active = ${len(params)}")

                params.append(user_id)
                try:
                    row = await conn.fetchrow(
                        f"UPDATE public.users SET {', '.join(sets)} WHERE id = ${len(params)} "
                        "RETURNING id, email, role, is_active, created_at",
                        *params,
                    )
                except Exception as exc:  # noqa: BLE001
                    if "duplicate key" in str(exc).lower() or "unique" in str(exc).lower():
                        raise ValueError(f"User with email '{email}' already exists") from exc
                    raise
        return dict(row)

    async def delete_user(self, user_id: str) -> None:
        async with acquire_with_retry(self._backend) as conn:
            async with conn.transaction():
                admin_ids = await self._lock_active_admin_ids(conn)
                current = await conn.fetchrow(
                    "SELECT role, is_active FROM public.users WHERE id = $1 FOR UPDATE", user_id
                )
                if current is None:
                    raise LookupError(f"User '{user_id}' not found")
                if user_id in admin_ids and len(admin_ids) <= 1:
                    raise ValueError("Cannot delete the last active admin")
                await conn.execute("DELETE FROM public.users WHERE id = $1", user_id)

    # -------------------------------------------------------------------
    # Bank permissions
    # -------------------------------------------------------------------

    async def get_permissions(self, user_id: str) -> list[dict[str, str]]:
        async with acquire_with_retry(self._backend) as conn:
            rows = await conn.fetch(
                "SELECT bank_id, permission FROM public.user_bank_permissions "
                "WHERE user_id = $1 AND schema_name = $2 ORDER BY bank_id",
                user_id,
                self._schema,
            )
        return [{"bank_id": r["bank_id"], "permission": r["permission"]} for r in rows]

    async def set_permissions(self, user_id: str, permissions: list[tuple[str, str]]) -> None:
        """Replace-all permissions for this user in the configured schema."""
        async with acquire_with_retry(self._backend) as conn:
            async with conn.transaction():
                await conn.execute(
                    "DELETE FROM public.user_bank_permissions WHERE user_id = $1 AND schema_name = $2",
                    user_id,
                    self._schema,
                )
                if permissions:
                    await conn.executemany(
                        "INSERT INTO public.user_bank_permissions (user_id, schema_name, bank_id, permission) "
                        "VALUES ($1, $2, $3, $4)",
                        [(user_id, self._schema, bank_id, perm) for bank_id, perm in permissions],
                    )

    # -------------------------------------------------------------------
    # API key CRUD
    # -------------------------------------------------------------------

    async def create_api_key(self, user_id: str, name: str) -> dict[str, Any]:
        full_key, key_hash, key_prefix = self.generate_api_key()
        async with acquire_with_retry(self._backend) as conn:
            row = await conn.fetchrow(
                """
                INSERT INTO public.api_keys (user_id, name, key_prefix, key_hash)
                VALUES ($1, $2, $3, $4)
                RETURNING id, name, key_prefix, created_at
                """,
                user_id,
                name,
                key_prefix,
                key_hash,
            )
        return {**dict(row), "key": full_key}

    async def list_api_keys(self, user_id: str) -> list[dict[str, Any]]:
        async with acquire_with_retry(self._backend) as conn:
            rows = await conn.fetch(
                "SELECT id, name, key_prefix, created_at, last_used_at FROM public.api_keys "
                "WHERE user_id = $1 ORDER BY created_at",
                user_id,
            )
        return [dict(r) for r in rows]

    async def revoke_api_key(self, user_id: str, key_id: str) -> bool:
        async with acquire_with_retry(self._backend) as conn:
            result = await conn.execute("DELETE FROM public.api_keys WHERE id = $1 AND user_id = $2", key_id, user_id)
        # asyncpg execute() returns a status string like "DELETE 1"
        return result.endswith(" 0") is False


class UserAuthTenantExtension(TenantExtension):
    """Tenant extension backed by ``UserStore``: single shared schema, per-user identity.

    Configuration:
        HINDSIGHT_API_USER_AUTH_SESSION_SECRET=<random-secret>  (required)
        HINDSIGHT_API_USER_AUTH_SCHEMA=<schema>  (optional, defaults to database_schema)

    Bootstrap (first-run admin), read from process env directly (not the
    extension config dict, since these are one-shot startup values):
        HINDSIGHT_API_USER_AUTH_ADMIN_EMAIL
        HINDSIGHT_API_USER_AUTH_ADMIN_PASSWORD
    """

    def __init__(self, config: dict[str, str]):
        super().__init__(config)
        self._session_secret = config.get("session_secret")
        if not self._session_secret:
            raise ValueError("HINDSIGHT_API_USER_AUTH_SESSION_SECRET is required when using UserAuthTenantExtension")
        if len(self._session_secret) < _MIN_SESSION_SECRET_LENGTH:
            raise ValueError(
                f"HINDSIGHT_API_USER_AUTH_SESSION_SECRET must be at least {_MIN_SESSION_SECRET_LENGTH} "
                "characters — it HMAC-signs session tokens and a short value is brute-forceable. "
                'Generate one with: python -c "import secrets; print(secrets.token_urlsafe(32))"'
            )
        self._schema = config.get("schema", get_config().database_schema)
        self._store: UserStore | None = None

    @property
    def store(self) -> UserStore:
        if self._store is None:
            raise RuntimeError("UserAuthTenantExtension not started yet (store is None)")
        return self._store

    async def on_startup(self) -> None:
        # `_get_backend()` is a private accessor on the concrete MemoryEngine
        # (not part of MemoryEngineInterface) but is the auto-initializing
        # entry point used ~60x internally — safer than reading `._backend`
        # directly, which is None until `initialize()` has run.
        engine = self.context.get_memory_engine()
        backend = await engine._get_backend()  # type: ignore[attr-defined]
        self._store = UserStore(backend, self._session_secret, self._schema)

        # UserAuth is PostgreSQL-only: the migration (a9b8c7d6e5f4) and every
        # UserStore query hard-code `public.*` raw SQL with no Oracle path.
        if backend.backend_type != "postgresql":
            raise RuntimeError(f"UserAuthTenantExtension requires a PostgreSQL backend, got '{backend.backend_type}'.")

        # The user-auth tables (public.users, public.api_keys,
        # public.user_bank_permissions) are installed by the migration only
        # on the run that targets the ``public`` schema — see
        # a9b8c7d6e5f4_add_user_management_tables.py. If this deployment
        # configured a non-"public" HINDSIGHT_API_DATABASE_SCHEMA (or
        # migrations were otherwise never applied to "public"), those tables
        # never get created and every auth query would 500 with an opaque
        # "relation does not exist". Fail fast with an actionable message
        # instead of leaving that failure mode implicit. Check all three —
        # a partial/manually-created schema must not pass this preflight.
        async with acquire_with_retry(backend) as conn:
            missing = [
                table
                for table in ("users", "api_keys", "user_bank_permissions")
                if not await conn.fetchval(f"SELECT to_regclass('public.{table}') IS NOT NULL")
            ]
        if missing:
            raise RuntimeError(
                f"UserAuthTenantExtension requires public.{{{', '.join(missing)}}}, which are only "
                "installed by the migration run that targets the 'public' schema. This deployment's "
                "configured schema is not 'public' (or migrations were not run against 'public'), so "
                "those tables don't exist. Run migrations with the default schema, or run "
                "`hindsight-admin` against the 'public' schema before enabling user-auth."
            )

        import os

        if await self._store.count_users() == 0:
            admin_email = os.getenv("HINDSIGHT_API_USER_AUTH_ADMIN_EMAIL")
            admin_password = os.getenv("HINDSIGHT_API_USER_AUTH_ADMIN_PASSWORD")
            if admin_email and admin_password:
                await self._store.create_user(admin_email, admin_password, role="admin")
                logger.info("Bootstrapped initial admin user '%s'", admin_email)
            else:
                logger.warning(
                    "No users exist and HINDSIGHT_API_USER_AUTH_ADMIN_EMAIL/"
                    "HINDSIGHT_API_USER_AUTH_ADMIN_PASSWORD are not set — "
                    "use `hindsight-admin create-user --admin` to bootstrap one."
                )

    async def authenticate(self, context: RequestContext) -> TenantContext:
        if context.api_key is None:
            raise AuthenticationError("Missing credential")

        resolved = await self.store.resolve_credential(context.api_key)
        if resolved is None:
            raise AuthenticationError("Invalid or inactive credential")

        context.user_id = context.tenant_id = resolved.id
        context.api_key_id = resolved.api_key_id

        if resolved.role == "admin":
            context.is_admin = True
            context.allowed_bank_ids = None
            context.writable_bank_ids = None
        else:
            context.is_admin = False
            readable, writable = await self.store.load_permissions(resolved.id)
            context.allowed_bank_ids = readable
            context.writable_bank_ids = writable

        return TenantContext(schema_name=self._schema)

    async def list_tenants(self) -> list[Tenant]:
        return [Tenant(schema=self._schema)]

    async def authenticate_mcp(self, context: RequestContext) -> TenantContext:
        return await self.authenticate(context)


class UserAuthOperationValidator(OperationValidatorExtension):
    """Enforces per-bank read/write RBAC using ``RequestContext`` populated by
    ``UserAuthTenantExtension``. Pure in-memory — no DB access of its own.
    """

    @staticmethod
    def _decide(rc: RequestContext, bank_id: str, need_write: bool) -> ValidationResult:
        if rc.internal:
            # Worker task: already authorized at enqueue time.
            return ValidationResult.accept()
        if rc.is_admin:
            return ValidationResult.accept()

        allowed = rc.writable_bank_ids if need_write else rc.allowed_bank_ids
        # Fail CLOSED: a non-admin/non-internal request with no populated
        # permission set means the auth context was never set (default
        # RequestContext, misconfig, or an auth-skip path like legacy
        # mcp_authenticated). Reject rather than grant-all.
        if allowed is not None and bank_id in allowed:
            return ValidationResult.accept()
        kind = "write" if need_write else "read"
        return ValidationResult.reject(f"No {kind} access to bank '{bank_id}'", status_code=403)

    # -- retain/recall/reflect -------------------------------------------------

    async def validate_retain(self, ctx: RetainContext) -> ValidationResult:
        return self._decide(ctx.request_context, ctx.bank_id, need_write=True)

    async def validate_recall(self, ctx: RecallContext) -> ValidationResult:
        return self._decide(ctx.request_context, ctx.bank_id, need_write=False)

    async def validate_reflect(self, ctx: ReflectContext) -> ValidationResult:
        return self._decide(ctx.request_context, ctx.bank_id, need_write=False)

    # -- consolidation / mental models -----------------------------------------

    async def validate_consolidate(self, ctx: ConsolidateContext) -> ValidationResult:
        return self._decide(ctx.request_context, ctx.bank_id, need_write=True)

    async def validate_mental_model_get(self, ctx: MentalModelGetContext) -> ValidationResult:
        return self._decide(ctx.request_context, ctx.bank_id, need_write=False)

    async def validate_mental_model_refresh(self, ctx: MentalModelRefreshContext) -> ValidationResult:
        return self._decide(ctx.request_context, ctx.bank_id, need_write=True)

    # -- bank management --------------------------------------------------------

    async def validate_bank_read(self, ctx: BankReadContext) -> ValidationResult:
        return self._decide(ctx.request_context, ctx.bank_id, need_write=False)

    async def validate_bank_write(self, ctx: BankWriteContext) -> ValidationResult:
        return self._decide(ctx.request_context, ctx.bank_id, need_write=True)

    async def filter_bank_list(self, ctx: BankListContext) -> BankListResult:
        rc = ctx.request_context
        if rc.internal or rc.is_admin:
            return BankListResult(banks=ctx.banks)
        allowed = set(rc.allowed_bank_ids or [])
        return BankListResult(banks=[b for b in ctx.banks if b["bank_id"] in allowed])

    # -- precheck (cheap, pre-body-parse) ---------------------------------------

    _WRITE_PRECHECK_OPS = frozenset(
        {
            PrecheckOperation.RETAIN,
            PrecheckOperation.FILES_RETAIN,
            PrecheckOperation.MENTAL_MODEL_CREATE,
            PrecheckOperation.MENTAL_MODEL_REFRESH,
        }
    )
    _READ_PRECHECK_OPS = frozenset(
        {
            PrecheckOperation.RECALL,
            PrecheckOperation.REFLECT,
            PrecheckOperation.DRY_RUN_EXTRACT,
        }
    )

    async def precheck(self, ctx: PrecheckContext) -> ValidationResult:
        if ctx.operation in self._WRITE_PRECHECK_OPS:
            return self._decide(ctx.request_context, ctx.bank_id, need_write=True)
        if ctx.operation in self._READ_PRECHECK_OPS:
            return self._decide(ctx.request_context, ctx.bank_id, need_write=False)
        return ValidationResult.accept()
