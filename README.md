# Vaelspire

Identity and authentication platform by Neotales, re-architected around **Laravel for Rust** (`laravel-rust`), `neotales-*` primitives (`neotales-dbapi`, `neotales-config`, `neotales-retry`, `neotales-resilience`), and reusable `vaelx-*` application modules.

## Branch Layout

- `archive` — Orphaned read-only snapshot of the legacy pre-Laravel-Rust Vaelspire codebase.
- `dev` — Clean mainline integration branch (never includes `.gitmodules` or `submodules/`).
- `prototype` — Active prototyping branch containing experimental crates, submodules (`rs-db`, `rs-retry`), and extraction candidates before they move to dedicated repositories (`neotales/vaelx-auth`, `neotales/vaelx-laravel`, etc.).

## Crate Naming & Boundaries

- `neotales-*` — Lower-level, runtime/framework-agnostic primitives (`rs-db`, `rs-config`, `rs-retry`, `rs-notification-sinks`).
- `vaelx-*` — Reusable application primitives and shared modules (`vaelx-auth*`) that **never** depend on a web framework.
- `vaelx-laravel-*` — High-level Laravel for Rust integration (`vaelx-laravel-config`, `vaelx-laravel-resilience`, `vaelx-laravel-dbapi`, `vaelx-laravel-auth`).
- `vaelspire*` — Vaelspire-specific application, UI, and CLI crates.
