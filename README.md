# Identity Stack

A comprehensive reference project demonstrating a provider-independent identity platform — a canonical Postgres identity store with pluggable identity-provider adapters, built on vendor-agnostic libraries (py-identity-model, terraform-provider-descope). Descope is the default provider; Ory, Keycloak and Zitadel are supported beside it, and Keycloak and Zitadel run locally in Docker. [docs/providers.md](docs/providers.md) compares them feature by feature.

## Architecture

```
┌────────────────────────────────────┐
│  React 19 Frontend (Vite + TS)     │
│  - Tailwind CSS v4 + shadcn/ui     │
│  - Sidebar layout + dark mode      │
│  - react-oidc-context (OIDC auth)  │
│  - Tenant switcher                 │
│  - Role-based UI rendering         │
└───────────────┬────────────────────┘
                │ REST API
┌───────────────▼────────────────────┐
│  FastAPI Backend (Python 3.12+)    │
│  - py-identity-model (token authN) │
│  - RBAC + Descope FGA (authZ)      │
│  - Canonical identity store +      │
│    IdP sync adapters               │
│  - Multi-tenant data isolation     │
└───────┬───────────────────┬────────┘
        │                   │
┌───────▼────────┐  ┌───────▼─────────────┐
│  PostgreSQL    │  │  Terraform (IaC)    │
│  Canonical     │  │  terraform-         │
│  identity      │  │  provider-descope   │
│  store         │  │  provisions         │
│                │  │  Descope config     │
└────────────────┘  └─────────────────────┘
```

Identity providers are **sync targets** behind an adapter interface: API-originated writes go to Postgres first, then sync to the provider; out-of-band changes (console edits, SCIM) arrive via webhooks and reconciliation. Adapters live in `backend/app/services/adapters/` (Descope, Ory and a no-op; the services are wired to the Descope adapter today). Adding a provider means implementing one adapter, not rewriting the application.

The backend runs in one of two **deployment modes** (`DEPLOYMENT_MODE`): *standalone* (it validates tokens itself) or *gateway* (a [Tyk](tyk/README.md) gateway terminates auth at the edge). See [docs/deployment.md](docs/deployment.md).

## Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| Frontend | React 19 + Vite + TypeScript | SPA |
| UI Framework | Tailwind CSS v4 + shadcn/ui (Radix) | Design system and components |
| Routing | React Router 7 | Client-side routing |
| Auth (Frontend) | react-oidc-context + oidc-client-ts | Vendor-agnostic OIDC |
| Backend | FastAPI (Python 3.12+) | REST API |
| Auth (Backend) | py-identity-model (5.0.0 pre-release, pinned to a commit) | Vendor-agnostic token validation; enforces each provider's signing-algorithm allowlist, refuses HMAC algorithms and weak keys, and pulls cryptography>=50 (PYSEC-2026-3552/3553/3554 fixes) |
| Data | PostgreSQL + SQLModel / SQLAlchemy 2 + Alembic | Canonical identity store, migrations |
| Observability | OpenTelemetry | Tracing (OTLP export) |
| IaC | Terraform + descope provider (official `descope/descope`) | Descope project configuration |
| Testing | Vitest (frontend) · pytest + Playwright (backend) | Unit and E2E |

## Prerequisites

- Node.js 22+
- Python 3.12+ and [uv](https://docs.astral.sh/uv/)
- PostgreSQL (or use Docker Compose, which runs `postgres:16-alpine`)
- Docker, for `make test-unit`, `make test-integration` and the Compose stack
- Terraform 1.6+ and an HCP Terraform login (`infra/main.tf` uses a `cloud {}` block)
- A Descope account with a management key

## Getting Started

### 1. Clone and setup

```bash
git clone git@github.com:jamescrowley321/identity-stack.git
cd identity-stack
```

### 2. Provision the Descope project

`terraform init` downloads the official [Descope provider](https://registry.terraform.io/providers/descope/descope/latest) from the registry (`descope/descope ~> 1.5`). Tenants are not managed by Terraform: the official provider has no tenant resource, so `infra/` looks the tenant IDs up by name through the Descope management API (`infra/lookups.tf`; see [`infra/PROVIDERS.md`](infra/PROVIDERS.md)).

```bash
cd infra
export DESCOPE_MANAGEMENT_KEY=your-management-key
export TF_VAR_descope_project_id=your-project-id   # required, no default
terraform init
TF_WORKSPACE=identity-stack-dev terraform apply -var-file=environments/dev.tfvars
```

`e2e_test_email` and `descope_expired_token` have no defaults either, so Terraform asks for them unless they are set (`infra/variables.tf`). The tenant IDs are looked up by tenant name (`descope_tenant_names` in `infra/tenants.tf`), except that the Acme access key is first bound to `descope_acme_tenant_id` when it is set (dev sets it), so a look-alike tenant cannot take the key. Terraform imports the existing project and manages its session settings, permissions and roles, the FGA schema, access keys and the CI secrets (`infra/github.tf`). After applying, retrieve the integration-test credentials:

```bash
terraform output integration_test_access_key_id         # → DESCOPE_CLIENT_ID
terraform output integration_test_access_key_cleartext   # → DESCOPE_CLIENT_SECRET
```

### 3. Run the backend

```bash
cd backend
cp .env.example .env
# Edit .env: DATABASE_URL, DESCOPE_PROJECT_ID and DESCOPE_MANAGEMENT_KEY are
# required, and the app refuses to start without them.
uv sync --locked
uv run uvicorn app.main:app --reload --env-file .env
```

The backend reads only the process environment, so pass `--env-file` (or export the variables) when you run it outside Compose. `make dev-backend` does not load `backend/.env` either.

### 4. Run the frontend

```bash
cd frontend
cp .env.example .env
# Edit .env with your VITE_DESCOPE_PROJECT_ID
npm install
npm run dev
```

### Or use Docker Compose

```bash
# Create a .env in the project root. Required for the stack to start:
#   POSTGRES_PASSWORD=choose-a-strong-password   # compose ABORTS if this is unset
#   DESCOPE_PROJECT_ID=your-project-id
#   DESCOPE_MANAGEMENT_KEY=your-management-key
# See backend/.env.example for the full set (internal sync + webhook secrets).
# Gateway mode also needs TYK_GATEWAY_SECRET — see tyk/README.md.
docker compose up --build
```

The frontend is available at http://localhost:3000 and the backend at http://localhost:8000.

### Using the Makefile

`make` is the canonical dev/test entry point (`make help` lists everything):

```bash
make setup          # install backend + frontend deps
make dev-backend    # backend dev server (:8000)
make dev-frontend   # frontend dev server (:3000)
make dev-gateway    # full stack with the Tyk gateway profile
make test-all       # lint + unit + frontend + integration
```

See [docs/local-development.md](docs/local-development.md) for the test stack (ports 15432/16379) and Compose profiles.

## Documentation

Detailed docs live in [`docs/`](docs/):

- [Architecture](docs/architecture.md) — canonical store, deployment modes, sync flows
- [Identity providers compared](docs/providers.md) — Descope, Ory, Keycloak and Zitadel side by side, each cell backed by a test, a fixture or an issue
- [Local development](docs/local-development.md) — the `make` workflow + test stack
- [Deployment](docs/deployment.md) — standalone vs. gateway + Terraform
- [Environment variables](docs/environment-variables.md) — full reference with defaults
- [Security](docs/security.md) — token validation, RBAC/FGA, headers, rate limiting, CI scanning
- [Conventions](docs/conventions.md) — the backend's numbered house rules, with [ADRs](docs/adr/README.md)
- [Gateway (Tyk)](tyk/README.md) — gateway config + routing

## API Endpoints

The tables below cover the main routes. The full, current list is in the interactive docs at `/docs` (Scalar) and `/redoc`, or in `/openapi.json`.

### Authentication
| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/auth/logout` | Log out with the provider that issued the token: Descope management logout, or Ory RP-initiated logout |
| POST | `/api/validate-id-token` | Validate an ID token server-side |
| GET | `/api/me` | Return ClaimsPrincipal from py-identity-model |
| GET | `/api/claims` | Return raw access token claims |
| GET | `/api/identity` | Resolve the caller to their canonical identity (just-in-time provisioning for `JIT_ENABLED_PROVIDERS`) |
| GET | `/api/health` | Health check |

### Tenant Management
| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/tenants` | Create a new tenant (requires a project-level `owner`/`admin` role) |
| GET | `/api/tenants` | List tenants the current user belongs to (from JWT) |
| GET | `/api/tenants/current` | Get current tenant context (`dct` claim) |
| GET | `/api/tenants/{id}/resources` | List tenant-scoped resources |
| POST | `/api/tenants/{id}/resources` | Create a tenant-scoped resource |

### Role Management (RBAC)
| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/roles/me` | Get current user's roles and permissions in active tenant |
| POST | `/api/roles/assign` | Assign roles to a user (requires owner/admin) |
| POST | `/api/roles/remove` | Remove roles from a user (requires owner/admin) |
| GET, POST | `/api/roles` | List or create role definitions (requires owner/admin) |
| PUT, DELETE | `/api/roles/{name}` | Update or delete a role definition (requires owner/admin) |
| GET, POST | `/api/permissions` | List or create permission definitions (requires owner/admin) |
| PUT, DELETE | `/api/permissions/{name}` | Update or delete a permission definition (requires owner/admin) |

### Access checks
| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/access-checks/documents-read` | Return the request's tenant to a caller who holds `documents:read` in it |
| GET | `/api/access-checks/settings-manage` | Return the request's tenant to a caller who holds `settings:manage` in it |

Both answer a principal of any provider from the tenant resolver alone. The handlers call no provider; the resolver asks the provider's membership lookup only for a token that needs its sole membership confirmed (an organization-bound Keycloak token).

### User Profile & Attributes
| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/profile` | Load current user's profile and custom attributes |
| PATCH | `/api/profile` | Update a custom attribute (`department`, `job_title`, `avatar_url`) |
| GET | `/api/tenants/current/settings` | Load current tenant's custom attributes |
| PATCH | `/api/tenants/current/settings` | Update tenant attributes (requires owner/admin) |

### Access Keys
| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/keys` | Create an access key (returns secret once, requires owner/admin) |
| GET | `/api/keys` | List access keys for the current tenant |
| GET | `/api/keys/{id}` | Load a single access key |
| POST | `/api/keys/{id}/deactivate` | Revoke an access key |
| POST | `/api/keys/{id}/activate` | Reactivate an access key |
| DELETE | `/api/keys/{id}` | Permanently delete an access key |

All access key operations require owner/admin role and verify the key belongs to the caller's tenant.

### Member Management
| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/members` | List members in current tenant |
| POST | `/api/members/invite` | Invite user by email with role assignment |
| POST | `/api/members/{id}/deactivate` | Deactivate a member |
| POST | `/api/members/{id}/activate` | Reactivate a member |
| DELETE | `/api/members/{id}` | Remove a member permanently |

All member operations require the owner/admin role.

### Documents (FGA demo)
| Method | Path | Description |
|--------|------|-------------|
| POST, GET | `/api/documents` | Create a document, or list the ones the caller can view |
| GET, PUT, DELETE | `/api/documents/{id}` | Read, update or delete a document (FGA `can_view` / `can_edit` / `can_delete`) |
| POST | `/api/documents/{id}/share` | Share a document (FGA `owner`) |
| DELETE | `/api/documents/{id}/share/{user_id}` | Revoke a share (FGA `owner`) |

Tenant isolation is enforced via the `dct` (Descope current tenant) JWT claim. Users can only access resources belonging to their active tenant.

### Canonical Identity & Provider Sync

The backend owns a canonical Postgres identity store; identity providers are sync targets behind an adapter interface. These endpoints manage the canonical model and its provider integrations:

| Area | Routes | Description |
|------|--------|-------------|
| Providers | `GET`/`POST /api/providers`, `PATCH /api/providers/{id}`, `GET /api/providers/{id}/capabilities` | Register, list and deactivate IdP configurations; read a provider's capabilities (requires `operator`) |
| Canonical Users | `GET /api/users` | List canonical users, optionally filtered by status (requires `operator`) |
| IdP Links | n/a (internal) | Links between canonical users and external identities; created by trusted provisioning, sync and seeding flows. Manual HTTP IdP-link endpoints are currently disabled. |
| Sync Status | `GET /api/sync/status`, `GET /api/events/recent` | Per-provider sync state, each provider's last reconciliation pass, pending pushes and recent inbound sync events (requires `operator`) |
| Reconciliation | `POST /api/internal/reconciliation/run` | Run a full reconciliation between Postgres and the provider it is pushed to, Descope or Keycloak (guarded by `DESCOPE_FLOW_SYNC_SECRET`) |
| Internal sync | `POST /api/internal/users/sync`, `POST /api/internal/webhooks/descope`, `GET /api/internal/identity` | Flow sync, Descope webhooks and identity resolution, each guarded by a shared secret (see [docs/architecture.md](docs/architecture.md#sync-flows)) |

The `operator` role is not one of the roles Terraform defines (`infra/rbac.tf`).

Fine-grained authorization (ReBAC) is managed through the `/api/fga` endpoints (schema, relations, check; owner/admin only) and enforced with `require_fga(...)` dependencies.

> **Frontend note:** the SPA has no pages for these areas yet. Its pages are the dashboard, roles, profile, tenant settings, access keys, members and FGA management.

### RBAC

Four roles are defined via Terraform (`infra/rbac.tf`):

| Role | Description | Key Permissions |
|------|-------------|-----------------|
| `owner` | Full access including billing | All permissions |
| `admin` | Full access except billing | All except `billing.manage` |
| `member` | Standard read/write access | Read and update projects, read/write documents, invite members |
| `viewer` | Read-only access | Read projects and documents |

Backend endpoints enforce authorization via `require_role()` and `require_permission()` dependency factories. Frontend uses `<RequireRole>` and `<RequirePermission>` components for conditional UI rendering.

### Security Headers

All API responses include security headers via `SecurityHeadersMiddleware`:

| Header | Value |
|--------|-------|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `X-XSS-Protection` | `0` (disabled in favor of CSP) |
| `Content-Security-Policy` | `default-src 'self'` (configurable via `CSP_POLICY`) |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` (production only) |

Set `ENVIRONMENT=production` to enable HSTS and strict CSP. Override CSP with `CSP_POLICY` env var.

### Rate Limiting

API endpoints are rate limited via [slowapi](https://github.com/laurentS/slowapi) to protect against abuse:

| Tier | Limit | Endpoints |
|------|-------|-----------|
| Auth-sensitive | 10/minute | Every route decorated with `@limiter.limit(RATE_LIMIT_AUTH)`: logout, `POST /api/validate-id-token`, the internal sync endpoints, and most write routes (keys, member invites, roles, permissions, providers, documents, FGA) |
| Default | 60/minute | All other API endpoints |
| Exempt | No limit | `GET /api/health` |

Rate limits are applied per-route per-key. The key is the user's `sub` claim when the request already carries validated claims, and the client IP otherwise (`middleware/rate_limit.py`). In `gateway` mode the backend does not add `SlowAPIMiddleware`, since Tyk handles rate limiting.

When a limit is exceeded, the API returns `429 Too Many Requests` with a `Retry-After` header.

Configure limits via environment variables:

```bash
RATE_LIMIT_DEFAULT=60/minute   # Default limit for all endpoints
RATE_LIMIT_AUTH=10/minute      # Stricter limit for auth-sensitive endpoints
```

## Project Structure

```
identity-stack/
├── frontend/          # React + Vite + TypeScript
│   ├── src/
│   │   ├── pages/     # Route pages
│   │   ├── components/# UI components
│   │   │   ├── auth/  # RequireRole, RequirePermission
│   │   │   ├── layout/# App shell, sidebar, header
│   │   │   └── ui/   # shadcn/ui components
│   │   ├── config/    # OIDC configuration
│   │   ├── contexts/  # Identity context
│   │   └── hooks/     # Custom React hooks, including the API client (useApiClient)
│   └── ...
├── backend/           # FastAPI + py-identity-model
│   ├── app/
│   │   ├── middleware/ # Token validation, rate limiting, security headers
│   │   ├── dependencies/# Auth dependencies
│   │   ├── routers/   # API routes
│   │   ├── models/    # DB models
│   │   ├── repositories/ # SQL against the canonical model
│   │   ├── errors/    # IdentityError + RFC 9457 problem details
│   │   └── services/  # Business logic + provider sync adapters
│   ├── migrations/    # Alembic
│   └── ...
├── infra/             # Terraform (official descope provider)
│   ├── main.tf
│   ├── project.tf
│   ├── access_key.tf
│   ├── management_key.tf
│   ├── tenants.tf     # Default tenant definitions
│   ├── rbac.tf        # Permissions and role definitions
│   ├── fga.tf         # Fine-grained authorization (ReBAC) schema
│   ├── github.tf
│   ├── variables.tf
│   ├── outputs.tf
│   ├── environments/
│   └── ory/           # separate Terraform root for the Ory project
├── tyk/               # Tyk gateway config (gateway mode)
├── scripts/           # Profile integration test scripts
├── docker-compose.yml
├── docker-compose.gateway.yml
└── docker-compose.test.yml
```
