# AGENTS.md — Vaelspire Engineering Rules

## 1. Periodic `laravel-rust` Upstream Watch (Every Few Days)

- **Cadence:** Every few days, check `crates.io` (`laravel-rust`) and `https://github.com/laravel/rust-framework` for new releases (current baseline: `0.2.0`).
- **Action on New Releases:**
  1. Inspect release notes, `Cargo.toml` feature flags, and API diffs against `docs/laravel-rust-audit.md`.
  2. Update the pinned `laravel-rust` version in workspace `Cargo.toml` and `Cargo.lock`.
  3. Adapt `vaelx-laravel-*` and `vaelspire*` for any breaking changes and verify `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
  4. Verify whether any audited gap (e.g., `unsafe` usage in `dotenv.rs`, SQLx coupling, bcrypt-only hashing, unjittered client retry) was fixed upstream or still requires our `vaelx-laravel-*` replacement.

## 2. Branch & Submodule Hygiene

- **`archive`:** Orphaned snapshot of the legacy codebase. Treat as read-only reference.
- **`dev`:** Clean mainline. **NEVER** commit `.gitmodules` or `submodules/` into `dev`.
- **`prototype`:** Active prototyping branch where submodules (`submodules/rs-db`, `submodules/rs-retry`, etc.) and extraction-candidate crates live. When crates stabilize, extract them to their own repositories (`neotales/vaelx-auth`, `neotales/vaelx-laravel`, etc.) before promoting changes to `dev`.

## 3. Crate Taxonomy & Dependency DAG

Dependencies MUST flow strictly downward:

- **`neotales-*`** — Lower-level, runtime- and framework-agnostic primitives (`neotales-dbapi`, `neotales-migration`, `neotales-config`, `neotales-retry`, `neotales-resilience`, `neotales-notification-sinks`).
- **`vaelx-*`** — Reusable application primitives and shared modules (`vaelx-auth-core`, `vaelx-auth-migrations`, `vaelx-auth`, `vaelx-auth-dbapi`, `vaelx-auth-oidc`, `vaelx-auth-verify`).
  - **Hard Rule:** `vaelx-*` crates MUST NOT depend on `laravel-rust` (or Axum/Actix). Other frameworks must be able to use `vaelx-auth*` directly and ignore `vaelx-laravel-auth`.
- **`vaelx-laravel-*`** — Laravel for Rust integration (`vaelx-laravel-config`, `vaelx-laravel-resilience`, `vaelx-laravel-dbapi`, `vaelx-laravel-auth`).
- **`vaelspire*`** — Vaelspire-specific application, UI, and CLI (`vaelspire-app`, `vaelspire-cli`).

## 4. Coding & Architecture Standards

- **`#![forbid(unsafe_code)]`** in every workspace crate. Never call Laravel's unsafe `.env` global exporter (`dotenv::export`); load bootstrap config with `neotales-config` and pass via `Application::configure().replace_env(...)`.
- **Disable `laravel-rust`'s `database` feature:** Always depend on `laravel-rust` with `default-features = false` (never enable `database` / SQLx). Use `neotales-dbapi` + `neotales-migration` + `vaelx-laravel-dbapi` instead.
- **Conditional Migrations:** `vaelx-auth-migrations` MUST keep per-feature migration modules separate so applications only create tables for enabled auth features without checksum drift.
- **Relocatable Routes:** All `vaelx-laravel-*` and `vaelspire*` route registrars MUST register relative paths so callers can mount them at root (`/`) or behind any `.prefix(...)` / middleware group.
- **UI Continuity:** Preserve Vaelspire's Obsidian Forge palette (`#0c0a09`, `#dc2626`, `#ea580c`, `#f59e0b`), dragon-spire emblem, and SvelteKit console UX.
- **Verification Gate:** Every change must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
