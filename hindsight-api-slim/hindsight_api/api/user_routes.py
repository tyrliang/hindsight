"""User management REST routes for the UserAuth extension.

Registered by ``create_app`` only when the configured tenant extension is a
``UserAuthTenantExtension`` (see http.py). These routes talk directly to
``UserStore`` (which only touches ``public.*``) and deliberately bypass
``memory._authenticate_tenant`` / the OperationValidator hooks — user/API-key
administration is not a bank-scoped operation.

Auth model for this router only (independent of the bank-scoped Bearer auth
used by every other route):
    - ``get_current_user``: resolves any valid credential (session token or
      personal API key) to the calling user; 401 if missing/invalid/inactive.
    - ``require_admin``: additionally requires ``role == "admin"``; 403 otherwise.
    - "self or admin": the target ``user_id`` matches the caller, or the caller
      is an admin; 403 otherwise.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from hindsight_api.extensions.builtin.user_auth import UserStore

if TYPE_CHECKING:
    from hindsight_api import MemoryEngine


# =============================================================================
# Request/response models
# =============================================================================


class LoginRequest(BaseModel):
    email: str
    password: str


class LoginUserInfo(BaseModel):
    id: str
    email: str
    role: str


class LoginResponse(BaseModel):
    token: str
    user: LoginUserInfo


class LogoutResponse(BaseModel):
    success: bool = True


class PermissionEntry(BaseModel):
    bank_id: str
    permission: str


class MeResponse(BaseModel):
    id: str
    email: str
    role: str
    is_admin: bool
    permissions: list[PermissionEntry] = Field(default_factory=list)


class UserInfo(BaseModel):
    id: str
    email: str
    role: str
    is_active: bool
    created_at: str | None = None


class ListUsersResponse(BaseModel):
    users: list[UserInfo]


class CreateUserRequest(BaseModel):
    email: str
    password: str
    role: str = "member"


class UpdateUserRequest(BaseModel):
    email: str | None = None
    password: str | None = None
    role: str | None = None
    is_active: bool | None = None


class DeleteResponse(BaseModel):
    success: bool = True


class PermissionsResponse(BaseModel):
    permissions: list[PermissionEntry]


class SetPermissionsRequest(BaseModel):
    permissions: list[PermissionEntry]


class ApiKeyInfo(BaseModel):
    id: str
    name: str
    key_prefix: str
    created_at: str | None = None
    last_used_at: str | None = None


class ListApiKeysResponse(BaseModel):
    api_keys: list[ApiKeyInfo]


class CreateApiKeyRequest(BaseModel):
    name: str


class CreateApiKeyResponse(BaseModel):
    id: str
    name: str
    key_prefix: str
    key: str = Field(description="Full API key — shown once, never retrievable again")


_VALID_PERMISSIONS = {"read", "write"}
_VALID_ROLES = {"admin", "member"}


def _serialize_user(row: dict) -> UserInfo:
    created_at = row.get("created_at")
    return UserInfo(
        id=str(row["id"]),
        email=row["email"],
        role=row["role"],
        is_active=row["is_active"],
        created_at=created_at.isoformat() if created_at is not None else None,
    )


def _serialize_api_key(row: dict) -> ApiKeyInfo:
    created_at = row.get("created_at")
    last_used_at = row.get("last_used_at")
    return ApiKeyInfo(
        id=str(row["id"]),
        name=row["name"],
        key_prefix=row["key_prefix"],
        created_at=created_at.isoformat() if created_at is not None else None,
        last_used_at=last_used_at.isoformat() if last_used_at is not None else None,
    )


def _validate_permissions_payload(permissions: list[PermissionEntry]) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    for p in permissions:
        if p.permission not in _VALID_PERMISSIONS:
            raise HTTPException(
                status_code=400, detail=f"Invalid permission '{p.permission}' — must be 'read' or 'write'"
            )
        result.append((p.bank_id, p.permission))
    return result


def register_user_management_routes(app, memory: "MemoryEngine") -> None:
    """Mount /v1/auth/* and /v1/users/* routes backed by the UserAuth extension's store."""
    router = APIRouter(tags=["User Management"])
    tenant_extension = memory._tenant_extension  # type: ignore[attr-defined]

    def _get_store() -> UserStore:
        return tenant_extension.store

    async def get_current_user(authorization: str | None = Header(default=None)) -> dict:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
        credential = authorization[len("Bearer ") :].strip()
        resolved = await _get_store().resolve_credential(credential)
        if resolved is None:
            raise HTTPException(status_code=401, detail="Invalid or inactive credential")
        return {"id": resolved.id, "email": resolved.email, "role": resolved.role}

    async def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
        if current_user["role"] != "admin":
            raise HTTPException(status_code=403, detail="Admin role required")
        return current_user

    def _require_self_or_admin(current_user: dict, target_user_id: str) -> None:
        if current_user["role"] != "admin" and current_user["id"] != target_user_id:
            raise HTTPException(status_code=403, detail="Not authorized for this user")

    # -------------------------------------------------------------------
    # Session auth
    # -------------------------------------------------------------------

    @router.post("/v1/auth/login", response_model=LoginResponse)
    async def login(body: LoginRequest) -> LoginResponse:
        store = _get_store()
        row = await _fetch_user_by_email(store, body.email)
        if row is None or not row["is_active"] or not store.verify_password(body.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid email or password")
        token = store.mint_session_token(str(row["id"]))
        return LoginResponse(token=token, user=LoginUserInfo(id=str(row["id"]), email=row["email"], role=row["role"]))

    @router.post("/v1/auth/logout", response_model=LogoutResponse)
    async def logout() -> LogoutResponse:
        # Stateless tokens — nothing to invalidate server-side; client discards it.
        return LogoutResponse()

    @router.get("/v1/auth/me", response_model=MeResponse)
    async def me(current_user: dict = Depends(get_current_user)) -> MeResponse:
        store = _get_store()
        if current_user["role"] == "admin":
            return MeResponse(id=current_user["id"], email=current_user["email"], role="admin", is_admin=True)
        perms = await store.get_permissions(current_user["id"])
        return MeResponse(
            id=current_user["id"],
            email=current_user["email"],
            role=current_user["role"],
            is_admin=False,
            permissions=[PermissionEntry(**p) for p in perms],
        )

    # -------------------------------------------------------------------
    # User CRUD (admin only)
    # -------------------------------------------------------------------

    @router.get("/v1/users", response_model=ListUsersResponse)
    async def list_users(_: dict = Depends(require_admin)) -> ListUsersResponse:
        rows = await _get_store().list_users()
        return ListUsersResponse(users=[_serialize_user(r) for r in rows])

    @router.post("/v1/users", response_model=UserInfo, status_code=201)
    async def create_user(body: CreateUserRequest, _: dict = Depends(require_admin)) -> UserInfo:
        if body.role not in _VALID_ROLES:
            raise HTTPException(status_code=400, detail=f"Invalid role '{body.role}'")
        try:
            row = await _get_store().create_user(body.email, body.password, role=body.role)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return _serialize_user(row)

    @router.patch("/v1/users/{user_id}", response_model=UserInfo)
    async def update_user(user_id: str, body: UpdateUserRequest, _: dict = Depends(require_admin)) -> UserInfo:
        if body.role is not None and body.role not in _VALID_ROLES:
            raise HTTPException(status_code=400, detail=f"Invalid role '{body.role}'")
        try:
            row = await _get_store().update_user(
                user_id, email=body.email, password=body.password, role=body.role, is_active=body.is_active
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return _serialize_user(row)

    @router.delete("/v1/users/{user_id}", response_model=DeleteResponse)
    async def delete_user(user_id: str, _: dict = Depends(require_admin)) -> DeleteResponse:
        try:
            await _get_store().delete_user(user_id)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return DeleteResponse()

    # -------------------------------------------------------------------
    # Bank permissions (admin only)
    # -------------------------------------------------------------------

    @router.get("/v1/users/{user_id}/permissions", response_model=PermissionsResponse)
    async def get_user_permissions(user_id: str, _: dict = Depends(require_admin)) -> PermissionsResponse:
        perms = await _get_store().get_permissions(user_id)
        return PermissionsResponse(permissions=[PermissionEntry(**p) for p in perms])

    @router.put("/v1/users/{user_id}/permissions", response_model=PermissionsResponse)
    async def set_user_permissions(
        user_id: str, body: SetPermissionsRequest, _: dict = Depends(require_admin)
    ) -> PermissionsResponse:
        pairs = _validate_permissions_payload(body.permissions)
        await _get_store().set_permissions(user_id, pairs)
        perms = await _get_store().get_permissions(user_id)
        return PermissionsResponse(permissions=[PermissionEntry(**p) for p in perms])

    # -------------------------------------------------------------------
    # API keys (self or admin)
    # -------------------------------------------------------------------

    @router.get("/v1/users/{user_id}/api-keys", response_model=ListApiKeysResponse)
    async def list_api_keys(user_id: str, current_user: dict = Depends(get_current_user)) -> ListApiKeysResponse:
        _require_self_or_admin(current_user, user_id)
        rows = await _get_store().list_api_keys(user_id)
        return ListApiKeysResponse(api_keys=[_serialize_api_key(r) for r in rows])

    @router.post("/v1/users/{user_id}/api-keys", response_model=CreateApiKeyResponse)
    async def create_api_key(
        user_id: str, body: CreateApiKeyRequest, current_user: dict = Depends(get_current_user)
    ) -> CreateApiKeyResponse:
        _require_self_or_admin(current_user, user_id)
        result = await _get_store().create_api_key(user_id, body.name)
        return CreateApiKeyResponse(
            id=str(result["id"]), name=result["name"], key_prefix=result["key_prefix"], key=result["key"]
        )

    @router.delete("/v1/users/{user_id}/api-keys/{key_id}", response_model=DeleteResponse)
    async def revoke_api_key(
        user_id: str, key_id: str, current_user: dict = Depends(get_current_user)
    ) -> DeleteResponse:
        _require_self_or_admin(current_user, user_id)
        await _get_store().revoke_api_key(user_id, key_id)
        return DeleteResponse()

    app.include_router(router)


async def _fetch_user_by_email(store: UserStore, email: str) -> dict | None:
    """Look up a user row (including password_hash) by email for login."""
    from hindsight_api.engine.db_utils import acquire_with_retry

    async with acquire_with_retry(store._backend) as conn:  # noqa: SLF001 — same module family
        row = await conn.fetchrow(
            "SELECT id, email, password_hash, role, is_active FROM public.users WHERE email = $1", email
        )
    return dict(row) if row else None
