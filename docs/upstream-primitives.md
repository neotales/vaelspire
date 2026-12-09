# Upstream Primitive Gaps & Enhancements

Notes on low-level primitives discovered during `vaelspire` `prototype` integration that belong in Layer 1 (`submodules/rs-db`, `submodules/rs-retry`, `submodules/rs-config`).

## 1. `neotales/rs-retry` (`submodules/rs-retry`)

- **`Pipeline::execute_async` is `!Send` (`resilience/src/exec.rs`)**:
  - `Pipeline::execute_async` currently boxes a `!Send` `BoxFuture`, preventing `.await` inside `Send`-required async traits such as `laravel::queue::Middleware::handle` and `laravel::schedule::Schedule::call`.
  - **Workaround today (`vaelx-laravel-resilience`):** Composes `neotales_retry::RetryPolicy::run_async` (which is `Send`) with `neotales_resilience::Bulkhead` and a `Send`-safe `CircuitBreaker` built on `BreakerState`.
  - **Upstream candidate:** Add a `Send` variant (`Pipeline::execute_async_send` or `Send`-bounded future wrapper) in `neotales-resilience`.
- **Server-directed `Retry-After` override in `RetryPolicy::run_async`**:
  - `neotales-resilience-http::retry_after` parses `Retry-After` cleanly, while `RetryPolicy` computes waits solely from `Delay`. Allowing the retry predicate or a delay-hint callback to return `max(computed_wait, retry_after)` keeps jittered backoff + server backpressure unified inside `neotales-retry` / `neotales-resilience-http`.

## 2. `neotales/rs-config` (`submodules/rs-config`)

- **`reload` feature gate in `src/source/file.rs`**:
  - In `neotales-config` `0.0.0-alpha.0`, `src/source/file.rs` references `crate::reload::is_true_not_found` without `#[cfg(feature = "reload")]`, requiring `reload` to be enabled when compiling file sources.
  - **Workaround today (`vaelx-laravel-config`):** Enables `reload` in default features (or verify whether `submodules/rs-config` HEAD has already fixed this).

## 3. `neotales/rs-db` (`submodules/rs-db`)

- **Model / Table Metadata Ergonomics (`neotales-dbapi-macros`)**:
  - `#[derive(Table, FromRow)]` already generates `TABLE`, `SCHEMA`, `primary_key()`, `columns()`, and `TypedCol<T>` constants. Adding a trait (or optional `#[db(model)]` metadata for `created_at` / `updated_at` / `deleted_at` / `to_named_row()`) in `neotales-dbapi-macros` would reduce boilerplate in `vaelx-laravel-dbapi`'s `DbModel` parity layer.
- **Modular Multi-Module Migration Coordinator (`neotales-migration`)**:
  - Currently `vaelx-laravel-dbapi::MigrationRegistry` implements topological dependency ordering (`depends_on`), disjoint `managed_objects` validation, and non-destructive disabled-module planning (`Pending` / `UpToDate` / `DisabledNotApplied` / `DisabledPreviouslyApplied`) over `neotales-migration-*`. Moving the dependency-DAG planner into `neotales-migration` itself would let non-Laravel consumers (`vaelx-auth-store-*`, Axum, CLIs) share the exact same planner.
