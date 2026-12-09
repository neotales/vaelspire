# `laravel-rust` (`0.2.0`) Standards & Security Audit

Baseline audited: **`laravel-rust` `0.2.0`** (with `laravel-rust-core`, `laravel-rust-database`, `laravel-rust-http`, `laravel-rust-client`, `laravel-rust-cache`).

> Per [AGENTS.md](../AGENTS.md), check `crates.io` (`laravel-rust`) and `https://github.com/laravel/rust-framework` every few days for new releases and re-verify every item below against upstream diffs.

---

## Summary Matrix

| Area | Upstream `laravel-rust 0.2.0` Behavior | Neotales / Vaelspire Standard | Our Replacement / Mitigation |
| --- | --- | --- | --- |
| **`unsafe` code** | `unsafe { std::env::set_var }` in `dotenv.rs`; `Pin::new_unchecked`/`ManuallyDrop::drop` in `kernel.rs`, `boundary.rs`, `limits.rs`, `pipeline.rs`, `table.rs`; `unsafe impl Send/Sync` in `model/{loaded,morph}.rs` | `#![forbid(unsafe_code)]` in all workspace crates; never mutate global process env unsafely | All workspace crates forbid `unsafe_code`; disable `database` feature; load bootstrap config with `neotales-config` and pass via `Application::configure().replace_env(...)` |
| **Database & ORM** | Hard-coupled to `sqlx` (`database-{sqlite,postgres,mysql}`); `laravel::db::Backend` is `private::Sealed`; `FailedJobs::Database` rejected without `database` feature | Driver-neutral `neotales-dbapi` + `neotales-migration`, bounded `RowLimit`, redacted `Debug`, multi-dialect, modular conditional migrations | Depend on `laravel-rust` with `default-features = false`; `vaelx-laravel-dbapi` provides `DbapiManager`, session/cache/queue/lock stores, `MigrationRegistry`, and `DbModel` / `ModelQuery` parity over `neotales-dbapi` |
| **Configuration** | `laravel::config` supports `.env` + `std::env` only; relies on `inventory` macro discovery; no TOML/YAML/JSON/INI/CLI layering, no `origin()` provenance, no reload | Multi-format ordered layering, strict non-coercing types, per-key provenance, atomic reload | `neotales-config` + `vaelx-laravel-config` (`LaravelConfigBridge`, `NeotalesConfigServiceProvider`, `NeotalesConfigReload`) |
| **Password Hashing** | `laravel::hash` is bcrypt-only (`$2y$`/`$2a$`/`$2b$`) with 72-byte truncation (`MAX_PASSWORD_BYTES`) | Argon2id PHC primary hashing + transparent legacy bcrypt verification & rehash signaling | `vaelx-auth` password hashing engine with `spawn_blocking` Argon2id and legacy bcrypt upgrade |
| **HTTP Client Retry** | `laravel::http::client::Backoff` offers fixed and unjittered doubling only — no jitter, no max cap, no elapsed budget, no circuit breaker/bulkhead, no idempotency guard | Decorrelated jitter, max backoff cap, elapsed budget, circuit breakers, bulkheads, mandatory idempotency opt-in | `neotales-retry` + `neotales-resilience` + `neotales-resilience-http` + `vaelx-laravel-resilience` (`ResilientHttpClient`, queue/schedule resilience) |
| **Encryption** | `laravel::crypt` defaults to AES-256-CBC + HMAC-SHA256 for PHP Laravel parity and lacks explicit `zeroize` key hygiene | AEAD-only (`aes-gcm`) for stored secrets with explicit `zeroize` on key buffers | `vaelx-auth` uses `aes-gcm` + `zeroize` (`MfaFactor`); if Laravel `Encrypter` is ever used, explicitly select `Cipher::Aes256Gcm` |
| **Auth Scope** | `laravel::auth` is single-tenant session/basic auth only | Multi-tenant isolation, keyed BLAKE3 session/token digests, MFA (TOTP + recovery codes), Passkeys, API keys, RBAC/groups, OIDC IdP, SCIM, immutable audit trails | `vaelx-auth*` + `vaelx-laravel-auth` + `vaelspire-app` |
| **Ambient Globals & Discovery** | `laravel::config()`, `laravel::resolve()`, `laravel::foundation::host()` panic outside task-local `Context`; `#[singleton]`/`#[config::section]` use global `inventory` | Explicit dependency injection in domain crates; deterministic explicit registration | All `vaelx-*` crates use explicit constructors/traits; `vaelx-laravel-*` registers bindings explicitly inside `ServiceProvider::register` |
| **HTML Escaping Visibility** | `laravel::html::escape` is `pub(crate)` in `laravel-rust 0.2.0` | Reusable explicit HTML/attribute escaping in custom view adapters | Custom escaper in adapter crates (`vaelx-laravel-*` / `vaelspire-app`) |
| **Rate-Limit Cache Visibility** | `laravel::cache::Repository::compare_and_swap` is `pub(crate)` and `Repository::store` is private in `0.2.0`, preventing third-party rate limiters from sharing Laravel's default `Repository` | Driver-agnostic GCRA rate limiting over any pluggable CAS store (`InMemoryRateLimitStore`, `DbapiCacheStore`, Redis) | `neotales-resilience::GcraRateLimiter` (`RateLimitStore`) + `vaelx-laravel-resilience::{CacheRateLimitStore, VaelThrottle}` |

---

## Detailed Evidence (Verified in Local Cargo Registry Source for `0.2.0`)

1. **Unsafe Global Environment Mutation (`dotenv.rs` + `console.rs`)**:
   - `laravel-rust-core-0.2.0/src/config/dotenv.rs:70-74`: `pub unsafe fn export(vars: &[(String, String)])` calls `unsafe { std::env::set_var(key, value) }`.
   - `laravel-rust-0.2.0/src/foundation/console.rs:63`: `unsafe { dotenv::export(&self.dotenv) }` invokes it during startup unless `replace_env(...)` replaces the startup environment.
   - **Rule:** Always pass a constructed `laravel::config::Env` via `Application::configure().replace_env(...)` (handled automatically by `vaelx_laravel_config::LaravelConfigBridge`).

2. **Unsafe `Send`/`Sync` & Pin Projections (`laravel-rust-database`, `laravel-rust-http`, `laravel-rust`)**:
   - `laravel-rust-database-0.2.0/src/model/loaded.rs:426-429, 645-646` and `morph.rs:417-420`: `unsafe impl<T: Model> Send/Sync`.
   - `laravel-rust-0.2.0/src/foundation/kernel.rs:160-161, 241-252, 274-287`, `laravel-rust-http-0.2.0/src/errors/boundary.rs:128-132`, `limits.rs:383-384`, `pipeline.rs:410-412`, `table.rs:900`: manual `Pin::new_unchecked` and `ManuallyDrop::drop`.
   - **Rule:** Our `DbModel` relation loaders and async wrappers in `vaelx-laravel-dbapi` use 100% safe Rust (`#![forbid(unsafe_code)]`) without any `unsafe impl Send/Sync`.

3. **Sealed `laravel::db::Backend` & `FailedJobs::Database` Coupling**:
   - `laravel::db::Backend` implements `private::Sealed` only for `sqlx::Database` types.
   - `laravel::queue::Worker::new` rejects `FailedJobs::Database` when the `database` feature is disabled; `vaelx-laravel-dbapi` attaches `DbapiFailedJobs` directly to `DbapiQueueDriver` so failed jobs still persist via `neotales-dbapi` with zero `sqlx`.

4. **Bcrypt-Only Password Hashing (`laravel-rust-0.2.0/src/hash.rs`)**:
   - Uses `$2y$`/`$2a$`/`$2b$` bcrypt with `MAX_PASSWORD_BYTES` = 72 bytes. Passwords longer than 72 bytes cannot be hashed/verified safely. `vaelx-auth` uses Argon2id (with `spawn_blocking`) and automatically flags legacy bcrypt hashes for upgrade on sign-in.

5. **Unjittered Client Backoff (`laravel-rust-client-0.2.0/src/http/client/retry.rs`)**:
   - `Backoff::delay` computes `base * 2^(attempt-1)` with no randomness/jitter, no max delay cap, and no circuit-breaker or idempotency gate. `vaelx-laravel-resilience` provides `ResilientHttpClient` backed by `neotales-retry` (`Delay::JitteredExponential`), `neotales-resilience` (`CircuitBreaker`, `Bulkhead`, `RetryPolicy`), and `neotales-resilience-http` (`retry_status`, `retry_after`, `may_retry_method`).
