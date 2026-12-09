# Vaelspire Architecture & Crate Extraction Map

Vaelspire on the `prototype` branch is organized into four strict downward-only layers. Submodules (`submodules/rs-db`, `submodules/rs-retry`, `submodules/rs-config`) live **only** on `prototype`; `dev` never contains `.gitmodules` or `submodules/`.

## 1. Crate Taxonomy & Dependency DAG

```mermaid
flowchart TD
    VS["Layer 4: Vaelspire App & CLI (vaelspire*)<br/>crates/vaelspire/{vaelspire-app, vaelspire-cli} + ui/"]
    VL["Layer 3: Laravel Integration (vaelx-laravel-*)<br/>crates/vaelx-laravel/{vaelx-laravel-config, vaelx-laravel-resilience, vaelx-laravel-dbapi, vaelx-laravel-auth}"]
    VX["Layer 2: Reusable App Extensions (vaelx-*) — NO web framework deps<br/>rs-vaelx-auth ({vaelx-auth-core, vaelx-auth, vaelx-auth-store-sqlite, vaelx-auth-store-postgres, vaelx-auth-oidc, vaelx-auth-verify})"]
    NT["Layer 1: Foundation Primitives (neotales-*)<br/>{neotales-dbapi, neotales-migration, neotales-retry, neotales-config, neotales-notification-sinks}"]
    LR["laravel-rust 0.2.0 (default-features = false, ZERO sqlx)"]

    VS --> VL
    VS --> VX
    VL --> VX
    VL --> NT
    VL --> LR
    VX --> NT
```

### Layer Rules

1. **`neotales-*` (Layer 1 — Foundation Primitives)**
   - Runtime- and framework-agnostic crates (`neotales-dbapi*`, `neotales-migration*`, `neotales-config`, `neotales-retry`, `neotales-resilience`, `neotales-resilience-http`, `neotales-notification-sinks`).
   - Prototyped via git submodules (`submodules/rs-db`, `submodules/rs-retry`, `submodules/rs-config`) on `prototype`.
2. **`vaelx-*` (Layer 2 — Application Extensions / Modules)**
   - Reusable building blocks (`vaelx` = extensions/modules for applications) to bootstrap `vael*` applications.
   - **Hard rule:** `vaelx-*` crates MUST NEVER depend on `laravel-rust`, `axum`, `actix`, or `sqlx`. Non-Laravel consumers use `vaelx-auth*` directly and ignore `vaelx-laravel-auth`.
3. **`vaelx-laravel-*` (Layer 3 — Laravel for Rust Integration)**
   - High-level Laravel `ServiceProvider`s, container bindings, typed models & query builders (`DbModel` / `ModelQuery` over `neotales-dbapi`), config bridges (`neotales-config`), resilience middleware/HTTP retry (`neotales-retry` + `neotales-resilience`), guards, and **relocatable routes**.
   - Future `vaelx-axum-*` adapters can mirror this layer for Axum without changing `vaelx-*`.
4. **`vaelspire*` (Layer 4 — Product Application)**
   - Vaelspire-specific standalone server, OIDC 1.0 IdP HTTP endpoints, SCIM 2.0, SAML metadata, `/forward-auth`, `/metrics`, Org SSO, GDPR, Alerts routing, CLI (`vaelspire-cli`), and preserved Obsidian Forge SvelteKit UI (`ui/`).

## 2. Extraction Map (Where Crates Will Live)

| Workspace Path | Crate Name | Future Repository |
| --- | --- | --- |
| `submodules/rs-db` | `neotales-dbapi*`, `neotales-migration*` | `neotales/rs-db` |
| `submodules/rs-retry` | `neotales-retry`, `neotales-resilience`, `neotales-resilience-http` | `neotales/rs-retry` |
| `submodules/rs-config` | `neotales-config` | `neotales/rs-config` |
| *(extracted)* | `vaelx-auth-core` | `neotales/rs-vaelx-auth` (`auth-core/`) |
| *(extracted)* | `vaelx-auth` | `neotales/rs-vaelx-auth` (`auth/`) |
| *(extracted)* | `vaelx-auth-store-sqlite` | `neotales/rs-vaelx-auth` (`auth-store-sqlite/`) |
| *(extracted)* | `vaelx-auth-store-postgres` | `neotales/rs-vaelx-auth` (`auth-store-postgres/`) |
| *(extracted)* | `vaelx-auth-oidc` | `neotales/rs-vaelx-auth` (`auth-oidc/`) |
| *(extracted)* | `vaelx-auth-verify` | `neotales/rs-vaelx-auth` (`auth-verify/`) |
| *(extracted)* | `neotales-notification-sinks` | `neotales/rs-notification-sinks` |
| *(extracted)* | `vaelx-laravel-config` | `neotales/rs-vaelx-laravel-config` |
| *(extracted)* | `vaelx-laravel-resilience` | `neotales/rs-vaelx-laravel-resilience` |
| *(extracted)* | `vaelx-laravel-dbapi` | `neotales/rs-vaelx-laravel-dbapi` |
| *(extracted)* | `vaelx-laravel-auth` | `neotales/rs-vaelx-auth` (`laravel-auth/`) |
| `crates/vaelspire/vaelspire-app` | `vaelspire-app` | `neotales/vaelspire` (`dev`) |
| `crates/vaelspire/vaelspire-cli` | `vaelspire-cli` | `neotales/vaelspire` (`dev`) |

## 3. Conditional Migrations & Relocatable Routing

- **Conditional per-feature migrations:** `vaelx-auth-store-sqlite` and `vaelx-auth-store-postgres` register independent `MigrationModule`s (`auth_core`, `auth_audit`, `auth_rbac`, `auth_groups`, `auth_api_keys`, `auth_mfa`, `auth_passkeys`, `auth_social`) on a shared `neotales_migrations` ledger via `MigrationRegistry`. Applications only create tables for enabled features, and enabling additional features later never causes checksum drift (`HistoryDrift`/`Modified`).
- **Relocatable routing:** `vaelx_laravel_auth::register_routes` and `VaelspireRoutes` register relative paths (`/sign-up`, `/sign-in`, `/forward-auth`, etc.) and accept any prefix (`""`/`"/"` for root, `"/auth"`, `"/identity/v1"`, etc.) inside any `laravel::routing::Router` group or middleware stack.
