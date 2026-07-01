# Hindsight with per-user login, personal API keys, and per-bank RBAC

Full standalone stack (API + Control Plane + Postgres/pgvector) with the
user-management feature enabled: per-user email/password login, self-service
personal API keys, and admin-managed per-bank read/write permissions.

**This builds the `hindsight` image from source** (this branch), not the
published `ghcr.io/vectorize-io/hindsight` tag — the feature hasn't shipped
in a release yet.

## Architecture

```
┌─────────────────────────┐        ┌──────────────────────────┐
│ hindsight (API + CP)    │───────▶│ postgres (pgvector/pg16)  │
│  :8888 API, :9999 CP    │        │  public.users/api_keys/   │
└─────────────────────────┘        │  user_bank_permissions    │
                                    └──────────────────────────┘
```

Both the API and Control Plane run in one container (the standalone image),
built from `docker/standalone/Dockerfile` at the repo root. Postgres runs as
a separate service with pgvector preinstalled (no embedded pg0 — this stack
uses a real external database, matching a production topology).

## Quick start

```bash
cd docker/docker-compose/user-management
cp .env.example .env
# edit .env: set a real HINDSIGHT_API_LLM_API_KEY, and change the three
# REPLACE-WITH-* secrets (DB password, session secret, admin password)

docker compose up --build
```

First boot:

1. Postgres starts and reports healthy.
2. Hindsight runs database migrations against it — creates the normal schema
   plus `public.users`, `public.api_keys`, `public.user_bank_permissions`.
3. Since no users exist yet, the API bootstraps an admin account from
   `HINDSIGHT_API_USER_AUTH_ADMIN_EMAIL`/`_ADMIN_PASSWORD` in `.env`.
4. The Control Plane starts in user-auth mode (email/password login screen
   instead of a shared access key).

Build takes a few minutes the first time (npm + pip installs, no local ML
models are preloaded since this stack uses remote embeddings/reranker).

## Try it out

1. Open **http://localhost:9999** — you'll see an email/password login form
   (not the single access-key field).
2. Log in with the admin email/password from `.env`.
3. Create a memory bank from the dashboard, or via the API:
   ```bash
   curl -X PUT http://localhost:8888/v1/default/banks/demo-bank \
     -H "Content-Type: application/json" \
     -d '{}' \
     -H "Authorization: Bearer $(curl -s -X POST http://localhost:8888/v1/auth/login \
       -H 'Content-Type: application/json' \
       -d '{"email":"admin@example.com","password":"<your admin password>"}' \
       | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
   ```
4. Go to **Users** in the nav (admin-only) → **Add User** → create a member
   account.
5. Click the shield icon on that user's row → grant **Read** (or **Read &
   write**) on `demo-bank`.
6. Log out, log back in as the member. The bank selector now shows only
   `demo-bank`. Recall works; retain is refused with a 403 toast if the
   member only has read access.
7. Go to **API Keys** (top nav, any logged-in user) → **Generate Key** to
   create a personal `hsk_...` key for programmatic access — shown once, then
   only the prefix is ever displayed again.

## Verifying the API directly

```bash
# Login
curl -s -X POST http://localhost:8888/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"<your admin password>"}'
# → {"token":"hst_...","user":{"id":"...","email":"...","role":"admin"}}

# /version reports the feature is on
curl -s http://localhost:8888/version | python3 -m json.tool | grep -A1 user_auth
# → "user_auth": true
```

## Recovery: locked out of the admin account

If you lose the admin password and need a new admin without wiping the
database:

```bash
docker compose exec hindsight hindsight-admin create-user \
  --email recovery-admin@example.com --admin
# prompts for a password (hidden input) — never pass --password inline,
# it would leak into shell history / process list
```

## Configuration reference

See `.env.example` in this directory for every variable this stack reads,
and the repo-root `.env.example` for the full set of optional dataplane
settings (alternate LLM/embeddings/reranker providers, vector extension
choice, OpenTelemetry tracing, etc.) — anything not overridden here inherits
Hindsight's normal defaults.

Two settings are specific to this feature:

| Variable | Where | Purpose |
|---|---|---|
| `HINDSIGHT_API_USER_AUTH_SESSION_SECRET` | dataplane | Enables `UserAuthTenantExtension` + per-bank RBAC enforcement. ≥32 chars, HMAC-signs session tokens. |
| `HINDSIGHT_CP_USER_AUTH` | control plane | Switches the CP login screen to email/password and forwards each user's own session token to the API on every proxied call. Must be set alongside the dataplane secret above — setting only one leaves the two sides out of sync (CP prompts for credentials the API won't accept, or vice versa). |

## Stopping / resetting

```bash
docker compose down          # stop, keep the postgres volume (users/banks persist)
docker compose down -v       # stop and wipe everything, including all users/banks
```
