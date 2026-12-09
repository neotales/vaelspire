# Vaelspire Performance & Memory Review

**Scope:** [`crates/vaelspire/vaelspire-app`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/Cargo.toml) (`vaelspire-app`), [`crates/vaelspire/vaelspire-cli`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-cli/Cargo.toml) (`vaelspire-cli`), workspace build/deployment manifests ([`Cargo.toml`](file:///home/dev/work/vaelspire/Cargo.toml), [`Cargo.lock`](file:///home/dev/work/vaelspire/Cargo.lock), [`Dockerfile`](file:///home/dev/work/vaelspire/Dockerfile)), and test suites under [`crates/vaelspire/vaelspire-app/tests/`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/tests/proxy_outpost.rs) and [`ui/e2e/`](file:///home/dev/work/vaelspire/ui/e2e/playwright.config.ts).  
**Method & Environment Limitation:** Complete static code, schema, dependency-graph, and test-coverage inspection across 100% of source files in `crates/vaelspire/`. Dynamic execution (`cargo test`, `cargo build --release`, RSS/binary-size profiling, and microbenchmarks) **could not be executed** in this environment because `run_command` failed at process spawn (`fork/exec /home/dev/.local/bin/agy.1796496476537360908.old: no such file or directory`). All findings below are strictly verified against directly observed source lines, DDL, lockfile dependencies, and test definitions; runtime timings/RSS numbers are intentionally omitted where not measured.

---

## Executive Summary

| Severity | Count | Key Themes |
| --- | ---: | --- |
| **Critical** | 3 | Unbounded reverse-proxy response buffering (`OOM` vector), unauthenticated/unbounded `sso_pending` map + `O(N)` mutex retain + uncached upstream discovery, and missing hot-path DB indexes + N+1 fan-out in RBAC & SCIM |
| **High** | 9 | Missing HTTP server/body timeouts (Slowloris), global `std::sync::Mutex` contention & cliff evictions in `AnomalyDetector` (plus unwired spray detection), `/forward-auth` hot-path amplification, unbounded list queries & unbatched SCIM group sync, per-request DNS lookups & unbounded outbound JSON reads, missing DB pool/WAL/FK pragma controls, missing graceful shutdown/drain, multi-version & all-driver binary bloat, and missing concurrency/soak/bounds test coverage |
| **Medium** | 8 | Embedded UI double-lookup/heap copy/no caching, per-query SQL translation allocations, multi-node OIDC/rate-limit state drift, redundant RBAC evaluation in `user_is_admin`, retrying non-idempotent OIDC token exchange, GDPR `COUNT(*)`/`OFFSET` scans & ignored erasure errors, `400` vs `413` status & `metadata_xml` cap mismatch, and full app boot on read-only CLI commands |
| **Low** | 5 | Hot-path micro-allocations (`query_params`, header formatting, `format!` in loops), disconnected default `VaelspireRoutes` helpers, silent GDPR alert drop metric gap, CLI `auth_audit.created_at` type mismatch, and duplicated DDL in `ext_store.rs` |
| **Total** | **25** | |

---

## Findings

### Critical

#### C-1: Unbounded Upstream Response Buffering & Silent Read-Error Truncation in `/outpost/{slug}` Reverse Proxy
- **Locations:**
  - [`crates/vaelspire/vaelspire-app/src/proxy.rs:906-907`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L906-L907)
  - [`crates/vaelspire/vaelspire-app/src/proxy.rs:744-747`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L744-L747)
- **Evidence:**
  ```rust
  let resp_bytes = upstream_resp.bytes().await.unwrap_or_default();
  Response::from_http((status, resp_headers, Body::from(resp_bytes)).into_response())
  ```
  `forward_to_upstream` calls `upstream_resp.bytes().await` with **no maximum byte cap** and **no streaming**, buffering the entire upstream HTTP response body into contiguous memory before sending the first byte to the downstream caller. Simultaneously, `outpost_proxy` buffers the entire incoming request body (`read_body_bytes` up to `1 MiB`) rather than streaming. Furthermore, `.unwrap_or_default()` silently masks network read failures / truncated streams and returns the upstream status (e.g., `200 OK`) with an empty body.
- **Impact:** Any large download (artifacts, backups, exports), chunked/SSE stream, or malicious/misconfigured upstream reachable through `/outpost/{slug}` can exhaust process RAM and OOM-kill Vaelspire under minimal concurrency.
- **Recommendation:**
  1. Stream both request bodies (`BodyDataStream` -> `reqwest::Body::wrap_stream`) and upstream responses (`Body::from_stream(upstream_resp.bytes_stream())`) instead of materializing full buffers in RAM.
  2. Enforce a configurable upstream response timeout and optional max buffered body limit when buffering is explicitly required; return `502 Bad Gateway` on upstream stream setup errors rather than `.unwrap_or_default()`.

#### C-2: Unauthenticated Memory-Exhaustion DoS & O(N) Mutex Stall in `VaelspireState::sso_pending` + Uncached Upstream Discovery
- **Locations:**
  - [`crates/vaelspire/vaelspire-app/src/state.rs:53`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/state.rs#L53) (`sso_pending: Arc<Mutex<HashMap<String, PendingSsoState>>>`)
  - [`crates/vaelspire/vaelspire-app/src/state.rs:98`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/state.rs#L98)
  - [`crates/vaelspire/vaelspire-app/src/routes.rs:275`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/routes.rs#L275) (`/auth/sso/{idp_id}/start` mounted with no `VaelThrottle`)
  - [`crates/vaelspire/vaelspire-app/src/org.rs:1068`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L1068), [`org.rs:1093-1110`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L1093-L1110), [`org.rs:1131-1174`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L1131-L1174)
- **Evidence:**
  `GET /auth/sso/{idp_id}/start` is unauthenticated and unthrottled. On every hit, `sso_start`:
  1. Calls `fetch_upstream_oidc_endpoints(&state.http_client, &issuer).await` (`org.rs:1068`), triggering an uncached outbound HTTPS fetch to `/.well-known/openid-configuration` (with unbounded `resp.json::<serde_json::Value>().await` at `org.rs:1150`).
  2. Locks `state.sso_pending` (`std::sync::Mutex`), executes `guard.retain(|_, v| v.expires_at > now_inst)` (`org.rs:1099`) scanning the entire `HashMap`, and inserts a `PendingSsoState` with a 600-second TTL (`org.rs:1107`) without any capacity bound or `shrink_to_fit`.
- **Impact:** Flooding `/auth/sso/{idp_id}/start` within a 10-minute window grows `sso_pending` unboundedly to OOM, turns every insert into an O(N) scan inside a blocking `std::sync::Mutex` on Tokio worker threads, and amplifies requests into an outbound discovery storm against the upstream IdP. Even after a traffic spike subsides, `HashMap` bucket capacity stays allocated permanently and expired states remain until the next `sso_start`.
- **Recommendation:**
  1. Replace the unbounded `HashMap` with a bounded FIFO/LRU + TTL structure (e.g., `MAX_PENDING_SSO_STATES` ceiling such as `10_000` with oldest-entry eviction or `429`/`503` shedding), or store ephemeral PKCE state in an encrypted/HMAC-signed short-lived `HttpOnly` cookie (zero server RAM, works across replicas).
  2. Apply `VaelThrottle` rate limiting to `/auth/sso/{idp_id}/start`.
  3. Cache upstream OIDC discovery metadata per `(idp_id, issuer_url)` with a TTL (e.g., 5–15 minutes) and single-flight coalescing.

#### C-3: Missing Hot-Path DB Indexes & Unbounded N+1 Query Fan-Out in RBAC and SCIM
- **Locations:**
  - Missing indexes in [`crates/vaelspire/vaelspire-app/src/migrations.rs:97-106`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/migrations.rs#L97-L106), [`migrations.rs:234-256`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/migrations.rs#L234-L256), [`migrations.rs:363-377`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/migrations.rs#L363-L377) (and mirrored in [`ext_store.rs`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/ext_store.rs#L86-L393))
  - N+1 in [`crates/vaelspire/vaelspire-app/src/rbac.rs:89-164`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/rbac.rs#L89-L164)
  - N+1 + unbounded query in [`crates/vaelspire/vaelspire-app/src/scim.rs:388-445`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/scim.rs#L388-L445)
  - Unindexed hot-path scan in [`crates/vaelspire/vaelspire-app/src/proxy.rs:67-81`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L67-L81), [`proxy.rs:476`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L476)
- **Evidence:**
  1. **Missing indexes on critical lookups:**
     - `vs_group_member` declares only `PRIMARY KEY (group_id, user_id)` (`migrations.rs:100`). Every `resolve_effective_access` (`rbac.rs:92, 112, 123`) and `erase_user_gdpr` (`gdpr.rs:60`) filters by `gm.user_id = ?`, forcing a **full table scan** across all group memberships.
     - `vs_group_role` declares only `PRIMARY KEY (group_id, role_id)` (`migrations.rs:105`), lacking a reverse index on `(role_id, group_id)` used by `EXISTS (... WHERE gr.role_id = r.id ...)` (`rbac.rs:112, 123`).
     - `vs_proxy_app` has no index on `tenant_id` (`migrations.rs:363-377`), forcing `list_proxy_apps_for_tenant` (`proxy.rs:76`) to full-scan and sort on every `/forward-auth` request.
     - `vs_org_domain` (`migrations.rs:234-241`) and `vs_org_idp` (`migrations.rs:242-256`) have no indexes on `tenant_id`, causing full scans in `load_verified_domains`, `list_org_domains`, `discover_home_realm`, and `list_org_idps`.
     - `vs_app_role_permission(permission_id)` and `vs_user_role(role_id)` lack reverse indexes for `ON DELETE CASCADE` checks.
  2. **N+1 loops:**
     - `resolve_effective_access` executes 1 group query + 1 role query + **`K` sequential permission queries** (`for rid in role_ids { fetch_all(..., "WHERE rp.role_id = ?", ...).await? }` at `rbac.rs:145-164`) on every `/forward-auth`, `/outpost/{slug}`, `/oauth2/userinfo`, `/saml/sso`, `/account/export`, and `require_admin` fallback.
     - `scim::list_groups` runs an unbounded `SELECT id, name, external_id FROM vs_group WHERE tenant_id = ?` (`scim.rs:423-427`) and then runs **`load_group_members(&*pool, gid).await` inside a loop** (`scim.rs:442`), issuing `1 + G` unbounded SQL queries and materializing `G * M` member JSON objects in memory at once.
- **Impact:** Latency and DB pool saturation scale linearly with role count, group count, and tenant row count directly on the `/forward-auth` and SCIM directory critical paths.
- **Recommendation:**
  1. Add a versioned v2 migration in `migrations.rs` (and update `ext_store.rs`) creating `idx_vs_group_member_user (user_id, group_id)`, `idx_vs_group_role_role (role_id, group_id)`, `idx_vs_proxy_app_tenant (tenant_id, enabled, name)`, `idx_vs_org_domain_tenant (tenant_id, verified_at)`, `idx_vs_org_idp_tenant (tenant_id, enabled)`, `idx_vs_app_role_perm_perm (permission_id)`, and `idx_vs_user_role_role (role_id)`.
  2. Collapse `resolve_effective_access` permissions lookup into a single set-based SQL query (joining `vs_app_permission` / `vs_app_role_permission` directly with the user's direct + group roles, or using a single parameterized `IN (?, ...)` query across all 4 dialects).
  3. Paginate `scim::list_groups` (`startIndex`/`count`, capped max `500`) and fetch members for the paged group IDs in one batch query (`WHERE group_id IN (...)`).

---

### High

#### H-1: Missing HTTP Server Read/Header/Request Timeouts & Slowloris Protection
- **Locations:**
  - [`crates/vaelspire/vaelspire-cli/src/lib.rs:642-658`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-cli/src/lib.rs#L642-L658)
  - [`crates/vaelspire/vaelspire-app/src/lib.rs:203-247`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/lib.rs#L203-L247)
  - [`crates/vaelspire/vaelspire-app/src/http_util.rs:41-46`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/http_util.rs#L41-L46)
  - [`crates/vaelspire/vaelspire-app/src/config.rs:548-635`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/config.rs#L548-L635)
- **Evidence:**
  Neither `VaelspireBootstrapConfig` nor `build_application` nor `run_serve` sets HTTP header read timeouts, request body read timeouts, handler execution timeouts, idle keep-alive timeouts, or max concurrent in-flight connections. In `http_util::read_body_bytes`, `axum::body::to_bytes(request.into_http().into_body(), MAX_BODY_BYTES).await` has no `tokio::time::timeout`.
- **Impact:** Slowloris / slow-POST clients dribbling 1 byte every few seconds can pin handler futures, DB connections, and TCP file descriptors indefinitely while staying within `MAX_BODY_BYTES`.
- **Recommendation:**
  1. Add configurable `request_timeout_secs`, `body_read_timeout_secs`, and `max_concurrent_requests` to `VaelspireBootstrapConfig` and `ServeArgs`.
  2. Wrap `to_bytes(...)` in `read_body_bytes` with `tokio::time::timeout` (returning `408 Request Timeout` on expiry), and attach middleware timeout / concurrency limit layers in `build_application` (or configure `laravel::Application::serve` listener/hyper settings if exposed; if `laravel-rust 0.2.0` hides hyper `Builder` settings, bind `TcpListener` with `axum`/`hyper_util` or extend `laravel-rust` upstream).

#### H-2: Global `std::sync::Mutex` Contention, Unbounded Per-Key Growth, Cliff Evictions & Unwired Spray Detection in `AnomalyDetector`
- **Locations:**
  - [`crates/vaelspire/vaelspire-app/src/security.rs:239-309`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/security.rs#L239-L309)
  - [`crates/vaelspire/vaelspire-app/src/proxy.rs:317-356`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L317-L356), [`proxy.rs:368-370`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L368-L370)
  - [`crates/vaelspire/vaelspire-app/src/lib.rs:107-113`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/lib.rs#L107-L113)
- **Evidence:**
  1. **Single global lock on `/forward-auth`:** `proxy.rs:333` calls `state.anomaly.record_success(...)` on **every** session-authenticated `/forward-auth` and `/outpost` request, serializing all tenants and Tokio workers on one `std::sync::Mutex<DetectorState>`.
  2. **Unbounded inner collections:** `known_devices: HashMap<Id, HashSet<(String, u64)>>` (`security.rs:248`) has no per-user cap or TTL. A single user/cookie replayed with rotating `User-Agent` headers grows that user's `HashSet` without bound and fires `NewDeviceOrIp` alerts on every request. In `record_failure` (`security.rs:270-288`), the per-IP `VecDeque<(Instant, u64)>` has no per-IP cap inside the 300s window and allocates a fresh `HashSet<u64>` scanning the whole `VecDeque` under the lock (`security.rs:286`).
  3. **Cliff eviction & stale keys:** At `failures_by_ip.len() > 10_000` (`security.rs:274`) or `known_devices.len() > 50_000` (`security.rs:301`), `.clear()` wipes **all** state synchronously under the lock (freeing up to 50k `HashSet`s on a Tokio worker thread and temporarily blinding anomaly detection across every IP/user), without releasing bucket capacity (`shrink_to_fit`). Idle IPs in `failures_by_ip` are never pruned until the cliff triggers.
  4. **Hardcoded `peer_ip = None` & unwired `record_failure`:** `proxy.rs:326-332` calls `extract_client_ip(None, headers, ...)`; whenever `ip_source != Direct` and `trusted_proxies` is non-empty (default loopback CIDRs), `security.rs:165` returns `None` unconditionally. Additionally, `AnomalyDetector::record_failure` has zero call sites in `vaelspire-app` or `vaelspire-cli`, leaving password-spray detection unimplemented on `/sign-in`.
- **Recommendation:**
  1. Shard `DetectorState` (e.g., 64-shard `DashMap` or sharded `Mutex` array) or move to bounded LRU+TTL caches (`moka` / fixed-capacity ring buffers) with explicit per-user device caps (e.g., max 32 entries) and per-IP failure caps (store a small fixed `u64` fingerprint set/HyperLogLog or cap at e.g. 64 recent fingerprints).
  2. Pass actual peer `SocketAddr` / `ConnectInfo` into `extract_client_ip` (never `None`), and wire `record_failure` + `notify_anomaly_with_metrics` into failed `/sign-in` responses in `MetricsMiddleware` or auth handlers.

#### H-3: `/forward-auth` Hot-Path Amplification: Double Tenant Resolution, `HeaderMap` Clone, Uncached DB Reads & JWT-to-API-Key Lookup Order
- **Locations:**
  - [`crates/vaelspire/vaelspire-app/src/lib.rs:100-117`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/lib.rs#L100-L117) (`MetricsMiddleware`)
  - [`crates/vaelspire/vaelspire-app/src/proxy.rs:447-538`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L447-L538) (`forward_auth_inner`)
  - [`crates/vaelspire/vaelspire-app/src/proxy.rs:358-430`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L358-L430) (`resolve_identity_for_proxy`)
  - [`crates/vaelspire/vaelspire-app/src/http_util.rs:139-195`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/http_util.rs#L139-L195) (`authenticate_request`, `authenticate_headers`, `require_user`)
- **Evidence:**
  Every single `/forward-auth` call currently performs:
  1. `MetricsMiddleware` (`lib.rs:102-104`) clones `request.method()` and allocates `request.uri().path().to_owned()` on **every** HTTP request before calling `next.run(request)`, only to test `ends_with("/sign-in")`.
  2. **Double tenant resolution:** `forward_auth_inner` (`proxy.rs:453`), `authenticate_request` (`http_util.rs:143`), and `require_user` (`http_util.rs:190`) call `resolve_for_headers(...)`, and then `authenticate_headers(&scoped, ...)` (`http_util.rs:151`) calls `auth.resolve_for_headers(headers)` a **second time**! With `tenant_auto_create: true` (`config.rs:722`), this duplicates tenant lookup/cloning on every authenticated request.
  3. **Full `HeaderMap` clone:** `proxy.rs:458` executes `let headers = request.headers().clone();` even though `forward_auth_inner` only needs `&HeaderMap`.
  4. **Uncached `vs_proxy_app` query + 3x JSON deserialization per app:** `proxy.rs:476` loads all proxy apps for the tenant and runs `serde_json::from_str` on `required_roles_json`, `required_groups_json`, and `skip_paths_json` on every request—even for `skip_paths`!
  5. **Extra `VaelUserModel::find_by_id` query:** `proxy.rs:367` queries the user row again just for `email` after session/API-key auth already loaded the identity.
  6. **OIDC JWT bearer DB miss:** `authenticate_headers` (`http_util.rs:157-161`) tries `authenticate_api_key(raw_key)` against the DB before `proxy.rs:398` checks `state.oidc.userinfo(bearer, ...)`, causing a wasted DB lookup on every OIDC JWT `/forward-auth` call.
- **Recommendation:**
  1. In `MetricsMiddleware`, compute `let is_sign_in_post = request.method() == Method::POST && request.uri().path().ends_with("/sign-in");` as a `bool` before `next.run(request)` (zero allocations).
  2. Split `authenticate_headers` into `authenticate_scoped_headers(scoped: &VaelAuth, headers: &HeaderMap)` so `resolve_for_headers` runs at most once per request; borrow `request.headers()` instead of cloning `HeaderMap`.
  3. Add a short-TTL (or version/write-invalidated) per-tenant in-memory cache for `ProxyApp` rules (and pre-parsed `required_roles`/`required_groups`/`skip_paths`), and cache or read `EffectiveAccess` + `email` with short TTL (e.g., 5–30s, invalidated on RBAC/SCIM/GDPR mutation).
  4. Fast-path OIDC JWTs (e.g., check `<api_key_prefix>_` prefix vs 3-segment JWT `.` structure) before hitting the API-key DB table.

#### H-4: Unbounded List Queries, Ignored SCIM Pagination & Unbatched Group Member Loops
- **Locations:**
  - [`crates/vaelspire/vaelspire-app/src/rbac.rs:249-253`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/rbac.rs#L249-L253), [`rbac.rs:337-341`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/rbac.rs#L337-L341), [`rbac.rs:498-502`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/rbac.rs#L498-L502)
  - [`crates/vaelspire/vaelspire-app/src/org.rs:440-444`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L440-L444), [`org.rs:686-714`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L686-L714)
  - [`crates/vaelspire/vaelspire-app/src/proxy.rs:72-79`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L72-L79), [`proxy.rs:1103`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L1103)
  - [`crates/vaelspire/vaelspire-app/src/scim.rs:121, 148-154`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/scim.rs#L121), [`scim.rs:508-523`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/scim.rs#L508-L523), [`scim.rs:574-599`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/scim.rs#L574-L599)
  - [`crates/vaelspire/vaelspire-cli/src/mgmt.rs:468`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-cli/src/mgmt.rs#L468)
- **Evidence:**
  1. `rbac::{list_roles, list_permissions, list_groups}`, `org::{list_org_domains, list_org_idps}`, `scim::list_groups`, and `proxy::list_proxy_apps_for_tenant` all run unbounded `SELECT` queries without `LIMIT` or pagination. `list_org_idps` (`org.rs:688-714`) also selects full `client_secret` and `metadata_xml` columns into memory only to evaluate `.is_empty()`. `redirect_check` (`proxy.rs:1103`) loads all proxy apps including roles/groups/skip_paths just to check `external_host`.
  2. `scim::list_users` (`scim.rs:149`) and `mgmt::list_users_cmd` (`mgmt.rs:468`) hardcode `LIMIT 200` and ignore `startIndex`/`count` query parameters (even though `ServiceProviderConfig` at `scim.rs:121` declares `"maxResults": 500`), silently truncating directories >200 users.
  3. `scim::create_group` (`scim.rs:508-523`) and `scim::patch_group` (`scim.rs:574-599, 638-659`) accept uncapped `members` arrays inside the 1 MiB JSON body (~25,000 UUID entries) and execute 1 individual autocommit SQL `INSERT`/`DELETE` per member.
- **Recommendation:**
  1. Add `limit` (default 100, clamped `<= 500`) and `offset`/`cursor` pagination to all admin and SCIM list endpoints; honor RFC 7644 `startIndex` and `count` (clamped `<= 500`) in `scim::list_users` and `scim::list_groups`, and add `--limit`/`--offset` to `vaelspire user list`.
  2. In `list_org_idps`, project `LENGTH(client_secret) > 0 AS has_client_secret` / `CASE` in SQL instead of fetching secret blobs. In `redirect_check`, select only `external_host`.
  3. Cap `members` / `Operations` per SCIM request (e.g., max 1,000 items) and batch `sync_group_member_list` inside a single DB transaction (`conn.begin_async`) using multi-row `INSERT`s.

#### H-5: Per-Request DNS Lookups, Fail-Open SSRF & Unbounded Outbound JSON Reads
- **Locations:**
  - [`crates/vaelspire/vaelspire-app/src/proxy.rs:636-664`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L636-L664), [`proxy.rs:837`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L837)
  - [`crates/vaelspire/vaelspire-app/src/org.rs:293-327`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L293-L327), [`org.rs:589-603`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L589-L603), [`org.rs:1150`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L1150), [`org.rs:1309-1333`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L1309-L1333)
- **Evidence:**
  1. `forward_to_upstream` invokes `validate_upstream_runtime` (`proxy.rs:837`) on **every** `/outpost/{slug}` request, calling `tokio::net::lookup_host((host, port)).await` (`proxy.rs:653`). This dispatches blocking `getaddrinfo` work on Tokio's blocking pool on every request, silently returns `Ok(())` if `lookup_host` errors (`if let Ok(resolved)`), and then lets `reqwest` perform a second independent DNS lookup (TOCTOU window + 2x DNS overhead).
  2. All outbound `ResilientHttpClient` JSON endpoints — `verify_dns_txt_over_doh` (`org.rs:313-316`), `fetch_upstream_oidc_endpoints` (`org.rs:1150`), and `exchange_sso_code_for_email` (`org.rs:1309-1312, 1330-1333`) — read `resp.json::<serde_json::Value>().await` with **no response body size cap**. Additionally, `verify_org_domain` (`org.rs:590-594`) forwards arbitrary admin-supplied `doh_url` without SSRF IP/metadata filtering.
- **Recommendation:**
  1. Pin resolved safe `SocketAddr`s via a custom `reqwest::dns::Resolve` (or `reqwest::ClientBuilder::resolve`) with a short-TTL DNS cache so DNS resolution happens once, avoids blocking-pool saturation on every request, and eliminates TOCTOU/fail-open behavior (return `Err` if DNS lookup fails). Disable automatic HTTP redirects on the outpost `reqwest::Client` (or validate redirect hops).
  2. Cap all outbound `ResilientHttpClient` JSON reads (e.g., stream up to `256 KiB` before `serde_json::from_slice`) and validate `doh_url` + upstream `org_idp` `issuer_url` against SSRF rules.

#### H-6: Missing Database Pool Tuning, SQLite WAL / `busy_timeout` Controls & `PRAGMA foreign_keys = ON` Safeguards
- **Locations:**
  - [`crates/vaelspire/vaelspire-app/src/config.rs:548-635`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/config.rs#L548-L635), [`config.rs:1057-1146`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/config.rs#L1057-L1146)
  - [`crates/vaelspire/vaelspire-app/src/migrations.rs:78-106`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/migrations.rs#L78-L106)
  - [`crates/vaelspire/vaelspire-app/src/scim.rs:696-706`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/scim.rs#L696-L706)
- **Evidence:**
  1. `VaelspireBootstrapConfig` provides no configuration knobs for database pool `max_connections`, `min_connections`, `acquire_timeout`, `idle_timeout`, or SQLite PRAGMAs (`journal_mode=WAL`, `busy_timeout`, `synchronous=NORMAL`, `foreign_keys=ON`). Notice `dbapi_config` (`config.rs:1066, 1145`) passes `sqlite://` paths straight to `DbapiConfig::sqlite(path)` without stripping query parameters or configuring WAL/busy timeout.
  2. `vaelspire_rbac` relies on `ON DELETE CASCADE` (`migrations.rs:78-106`) to remove `vs_group_member` and `vs_group_role` rows when `scim::delete_group` deletes from `vs_group` (`scim.rs:696-706`). In SQLite, `ON DELETE CASCADE` is silently ignored unless `PRAGMA foreign_keys = ON` is enabled on every pooled connection.
- **Recommendation:**
  1. Expose pool sizing/timeout and SQLite PRAGMA options in `VaelspireBootstrapConfig` and configure `DbapiConfig` accordingly (e.g., WAL mode, `busy_timeout >= 5000ms`, `synchronous = NORMAL`, `foreign_keys = ON` on every SQLite connection).
  2. In `scim::delete_group`, explicitly delete `vs_group_member` and `vs_group_role` inside a transaction (alongside `ON DELETE CASCADE`) so cleanup never silently orphans rows regardless of SQLite pragma settings.

#### H-7: Missing Graceful Shutdown, Background Task Drain & Pool Close; Unnecessary Background Spawns in CLI
- **Locations:**
  - [`crates/vaelspire/vaelspire-cli/Cargo.toml:34`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-cli/Cargo.toml#L34) (`tokio` `"signal"` feature declared)
  - [`crates/vaelspire/vaelspire-cli/src/lib.rs:642-658`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-cli/src/lib.rs#L642-L658)
  - [`crates/vaelspire/vaelspire-app/src/state.rs:86`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/state.rs#L86) (`spawn_dispatcher(64)`)
  - [`crates/vaelspire/vaelspire-cli/src/mgmt.rs:355-361`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-cli/src/mgmt.rs#L355-L361)
- **Evidence:**
  1. Although `vaelspire-cli/Cargo.toml:34` enables Tokio's `signal` feature, `run_serve` (`vaelspire-cli/src/lib.rs:655`) calls `app.serve(bind_addr).await` with no `SIGINT`/`SIGTERM` shutdown coordinator, no drain timeout for in-flight `/outpost` or auth requests, no flush/shutdown call for `state.alerts` (`AlertHandle`), and no explicit `DbapiManager` pool close on exit. Queued security/GDPR alerts in the capacity-64 channel are lost on process termination, and DB pools disconnect abruptly.
  2. `boot_cli_runtime` (`mgmt.rs:355`) calls `build_application`, which calls `VaelspireState::initialize`, spawning the `AlertHandle` background dispatcher task (`state.rs:86`) and running full DB migrations/OIDC client loading for every one-shot CLI subcommand before immediately exiting.
- **Recommendation:**
  1. Wire explicit `SIGINT`/`SIGTERM` signal handling in `run_serve` (plus configurable drain deadline), shut down/flush `AlertHandle` and close `DbapiManager` pools cleanly before returning `ExitCode`.
  2. Provide a lightweight `VaelAuth` + `DbapiManager` bootstrap path for non-server CLI commands that avoids spawning the `AlertHandle` background dispatcher, `ResilientHttpClient`, or preloading `vs_oidc_client` into memory.

#### H-8: Binary Size & Dependency Bloat Across Default and Feature Builds
- **Locations:**
  - [`Cargo.toml:17-57`](file:///home/dev/work/vaelspire/Cargo.toml#L17-L57)
  - [`crates/vaelspire/vaelspire-app/Cargo.toml:11-50`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/Cargo.toml#L11-L50)
  - [`Cargo.lock:2040-2520`](file:///home/dev/work/vaelspire/Cargo.lock#L2040-L2520), [`Cargo.lock:5075-5352`](file:///home/dev/work/vaelspire/Cargo.lock#L5075-L5352)
  - [`Dockerfile:1-12`](file:///home/dev/work/vaelspire/Dockerfile#L1-L12)
- **Evidence:**
  1. **All DB drivers compiled unconditionally:** `Cargo.lock:5268-5333` shows `vaelx-laravel-auth` and `vaelx-laravel-dbapi` unconditionally depend on `neotales-dbapi-{d1,libsql,mssql,mysql,postgres,sqlite}`, `neotales-migration-{libsql,mssql,mysql,postgres,sqlite}`, `vaelx-auth-store-{mssql,mysql,postgres,sqlite}`, `tiberius`, `rusqlite`, `libsql-sqlite3-parser`, and `worker`, even when `vaelspire-app` disables `postgres`/`mysql`/`mssql`/`libsql`/`d1`.
  2. **Duplicate major versions & 3 TLS/crypto stacks:** `Cargo.lock` links `reqwest 0.12.28` (`vaelspire-*`) alongside `reqwest 0.13.5` (`laravel-rust`); `ed25519-dalek 2.2.0` alongside `3.0.0`; `sha2 0.10.9` alongside `0.11.3`; `hmac 0.12.1` alongside `0.13.0`; `base64 0.21.7`, `0.22.1`, and `0.23.1`; and when `passkey` is enabled, `webauthn-rs-core` adds `openssl-sys` on top of `rustls` + `aws-lc-rs`.
  3. **Uncompressed release/UI artifacts:** Workspace `Cargo.toml` defines no `[profile.release]` (`lto`, `codegen-units = 1`, `strip = true`), `Dockerfile:3` copies `target/release/vaelspire` directly, and `vaelspire-app/Cargo.toml:33` enables `rust-embed = "8"` without `compression`.
- **Recommendation:**
  1. Feature-gate DB backends inside `vaelx-laravel-dbapi` and `vaelx-laravel-auth` so default SQLite builds do not compile `tiberius`, `libsql`, `worker`, Postgres, or MySQL drivers.
  2. Align `reqwest`, `ed25519-dalek` (`3.0`), `sha2`, `hmac`, and `base64` major versions across workspace and `vaelx-*` crates; enable `rust-embed` `compression` feature for `embed-ui`; add `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`) to workspace `Cargo.toml`.

#### H-9: Missing Concurrency, Memory-Bounds, Payload-Limit, Soak, and Real-Server E2E Test Coverage
- **Locations:**
  - [`crates/vaelspire/vaelspire-app/tests/live_databases.rs:131-153`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/tests/live_databases.rs#L131-L153)
  - [`crates/vaelspire/vaelspire-app/tests/multi_tenant.rs:46-200`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/tests/multi_tenant.rs#L46-L200)
  - [`crates/vaelspire/vaelspire-app/tests/proxy_outpost.rs:98-293`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/tests/proxy_outpost.rs#L98-L293)
  - [`ui/e2e/playwright.config.ts:15-42`](file:///home/dev/work/vaelspire/ui/e2e/playwright.config.ts#L15-L42)
- **Evidence:**
  All observed integration and Playwright E2E tests execute sequentially (`workers: 1`, `fullyParallel: false`) against single-request happy paths, and `ui/e2e/playwright.config.ts:41` explicitly sets `VAELSPIRE_RATE_LIMIT_ENABLED: 'false'`. There are **zero** tests verifying:
  - Concurrent `/forward-auth`, `/sign-in`, `/oauth2/token`, or SCIM writes against file-backed SQLite WAL (`SQLITE_BUSY` / lock contention / pool starvation).
  - SQLite `PRAGMA foreign_keys = ON` cascade deletion on `scim::delete_group` or RBAC deletes.
  - Capacity/eviction bounds and memory stability for `sso_pending`, `AnomalyDetector`, and `InMemoryRateLimitStore`.
  - HTTP rate limiting (`429`) on `/sign-in`, `/oauth2/token`, and `/forward-auth`.
  - Body size enforcement (`>1 MiB`), Slowloris/read timeouts, `/outpost` large/chunked upstream response memory caps, or outbound DoH/OIDC oversized response handling.
  - Scale/N+1 bounds on RBAC (`resolve_effective_access` with 50+ roles) or SCIM (`>200` users, `1,000+` groups/members).
  - `embed-ui` cache headers / allocation / asset routing in `vaelspire-app` tests, or `vaelspire serve` TCP lifecycle & `SIGTERM` graceful shutdown.
  - Additionally, `live_databases.rs:148-152` prints a message and passes green when DB env vars are unset (silent skip outside the `live-databases` CI job).
- **Recommendation:** See the **Test Architecture & Tiering Plan** section below.

---

### Medium

#### M-1: Embedded UI Static Asset Serving Double-Lookup, Full Heap Copy & Missing Cache Headers
- **Location:** [`crates/vaelspire/vaelspire-app/src/routes.rs:619-644`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/routes.rs#L619-L644)
- **Evidence:** `ui_asset` calls `EmbeddedUiAssets::get(clean).is_none()` (`routes.rs:622`) and then `serve_embedded_file(clean)` calls `EmbeddedUiAssets::get(clean)` a second time (`routes.rs:630`). Line 637 calls `file.data.into_owned()`, allocating and copying static `'static` bytes into a new `Vec<u8>` on every request. No `Cache-Control`, `ETag`/`If-None-Match` (`304`), or `immutable` headers are emitted, and missing static extensions (e.g., `/_app/missing.js`) silently return `200 OK` with `index.html`.
- **Recommendation:** Look up `EmbeddedUiAssets::get(clean)` once, serve `Bytes::from_static` / `Cow<'static, [u8]>` zero-copy when `Cow::Borrowed`, set `Cache-Control: public, max-age=31536000, immutable` on `/_app/immutable/*` (and `ETag` + `no-cache` on `index.html`), and return `404` when a path has a static asset prefix/extension rather than falling back to `index.html`.

#### M-2: Per-Query SQL Translation Allocations & Fragile `?` Replacement in `ext_store.rs`
- **Locations:** [`crates/vaelspire/vaelspire-app/src/ext_store.rs:561-623`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/ext_store.rs#L561-L623), [`ext_store.rs:627-791`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/ext_store.rs#L627-L791)
- **Evidence:** `translate_sql` scans SQL and allocates a new `String` on every Postgres query (`replace_placeholders`) and up to 2 `String`s on every MSSQL query (`replace_placeholders` / `.to_owned()` + `rewrite_mssql_select_limit`), even for queries with no `LIMIT` or no `?`. `replace_placeholders` blindly replaces every `'?'` character (unsafe if SQL literals or PG JSONB `?` operators appear). `render_insert_ignore`, `render_upsert`, and `render_mssql_upsert` also allocate multiple intermediate `Vec`/`String`s on every call.
- **Recommendation:** Pre-translate/cache static SQL templates per dialect (or cache by `(Dialect, &'static str)`), make `rewrite_mssql_select_limit` return `Cow<str>` when no `LIMIT` exists, and guard placeholder replacement against string literals.

#### M-3: Multi-Replica State Divergence & Ignored OIDC Client DB Errors
- **Locations:**
  - [`crates/vaelspire/vaelspire-app/src/oidc_http.rs:38-94`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/oidc_http.rs#L38-L94), [`oidc_http.rs:762`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/oidc_http.rs#L762)
  - [`crates/vaelspire/vaelspire-app/src/state.rs:51, 97`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/state.rs#L51), [`crates/vaelspire/vaelspire-app/src/lib.rs:198-200`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/lib.rs#L198-L200)
- **Evidence:** `state.oidc` reloads `vs_oidc_client` only once at startup (`lib.rs:159`); `admin_create_oidc_client` discards DB persistence failures (`let _ = persist_oidc_client(&*pool, &reg.client).await;` at `oidc_http.rs:762`) and sibling instances never observe newly created/deleted clients or in-memory auth codes/refresh tokens/revocations. Likewise, `rate_limit_store` hardcodes `InMemoryRateLimitStore` (`state.rs:97`) with no option for `DbapiCacheStore`/Redis.
- **Recommendation:** Return `500` if `persist_oidc_client` fails, fall back to DB on `OidcProvider` client cache miss (and invalidate/poll on delete), and allow configuring a shared rate-limit store backend when running >1 instance.

#### M-4: `user_is_admin` Runs Full `resolve_effective_access` Only to Check `"admin"` Role
- **Location:** [`crates/vaelspire/vaelspire-app/src/http_util.rs:165-184`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/http_util.rs#L165-L184)
- **Evidence:** When `user` lacks `"admin"` scope or native `vaelx` role, `user_is_admin` calls `resolve_effective_access(p, auth.tenant_id(), user.id, None).await` (`http_util.rs:177`), executing group queries, role queries, and N+1 permission queries only to check `acc.roles.iter().any(|r| r == "admin")` and discard groups and permissions.
- **Recommendation:** Add a targeted `has_effective_role(pool, tenant_id, user_id, "admin")` `SELECT 1 ... LIMIT 1` query checking direct `vs_user_role` or `vs_group_member` -> `vs_group_role` without querying `vs_app_permission`.

#### M-5: Retrying Single-Use Authorization Code `POST` in Upstream OIDC SSO Callback
- **Location:** [`crates/vaelspire/vaelspire-app/src/org.rs:1305-1308`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L1305-L1308)
- **Evidence:** `exchange_sso_code_for_email` calls `client.send_with_idempotency(tok_req, true)` on a `POST` to the upstream OIDC `token_endpoint` exchanging a single-use `authorization_code`. If the upstream consumes the code and returns a transient `5xx` or read timeout, retrying the `POST` guarantees `invalid_grant` and doubles outbound load.
- **Recommendation:** Pass `false` (`client.send(tok_req)`) for non-idempotent `authorization_code` exchanges.

#### M-6: GDPR Export `COUNT(*)` / `OFFSET` Linear Scan, Unbound `LIMIT`/`OFFSET` Interpolation & Ignored Erasure Errors
- **Locations:** [`crates/vaelspire/vaelspire-app/src/gdpr.rs:35-73`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/gdpr.rs#L35-L73), [`gdpr.rs:168-220`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/gdpr.rs#L168-L220)
- **Evidence:** `load_paged_audit_events` issues `SELECT COUNT(*) AS cnt FROM auth_audit WHERE actor_id = ?` (`gdpr.rs:177`) plus `LIMIT {clamped_limit} OFFSET {offset}` interpolated directly into the SQL string (`gdpr.rs:186-193`) — defeating prepared-statement plan caching on Postgres/MySQL/MSSQL and scanning `offset` rows without an upper bound on `offset`. In `erase_user_gdpr`, `change_email`, `vs_group_member`, and `vs_user_role` errors are ignored (`let _ = ...`) outside a transaction.
- **Recommendation:** Bind `limit`/`offset` (or adopt keyset cursor pagination by `id` / `created_at`) and run `vs_group_member` + `vs_user_role` cleanup in a transaction propagating errors cleanly.

#### M-7: Payload-Limit Status Code (`400` vs `413`) and Unvalidated `metadata_xml` Size vs MySQL Schema
- **Locations:** [`crates/vaelspire/vaelspire-app/src/http_util.rs:41-46`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/http_util.rs#L41-L46), [`org.rs:649`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/org.rs#L649), [`migrations.rs:292`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/migrations.rs#L292)
- **Evidence:** `read_body_bytes` maps all `axum::body::to_bytes` errors (including `LengthLimitError` > 1 MiB) to `400 Bad Request ("invalid request body")` instead of `413 Payload Too Large`. Separately, `CreateOrgIdpBody.metadata_xml` accepts up to 1 MiB in JSON while `vs_org_idp.metadata_xml` in MySQL is `VARCHAR(4096)` (`migrations.rs:292`).
- **Recommendation:** Inspect `Error` source or wrap with `tower_http::limit::RequestBodyLimitLayer` to return `413 Payload Too Large`; validate `metadata_xml` size consistently and widen MySQL column to `MEDIUMTEXT`/`TEXT` if larger SAML metadata is intended.

#### M-8: One-Shot CLI Subcommands Pay Full Server Boot & Background Task Overhead
- **Locations:** [`crates/vaelspire/vaelspire-cli/src/mgmt.rs:355-361`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-cli/src/mgmt.rs#L355-L361), [`crates/vaelspire/vaelspire-cli/src/lib.rs:594-617`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-cli/src/lib.rs#L594-L617)
- **Evidence:** `boot_cli_runtime` and `Command::Migrate` invoke `build_application`, running `VaelspireState::initialize` (constructing `OidcProvider`, `ResilientHttpClient` TLS roots, `AlertHandle` dispatcher task) and `VaelspireStateProvider::boot` (migrations + preloading all `vs_oidc_client` rows) even for simple queries like `vaelspire audit tail` or `vaelspire org policy-show`.
- **Recommendation:** Separate DB/auth container initialization for management commands from HTTP server/OIDC/alert-dispatcher initialization.

---

### Low

#### L-1: Hot-Path Micro-Allocations in `query_params`, `build_identity_headers`, `path_matches_prefix`, and `has_required_access`
- **Locations:** [`http_util.rs:74-80`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/http_util.rs#L74-L80), [`proxy.rs:111-119`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L111-L119), [`proxy.rs:160-177`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L160-L177), [`proxy.rs:268-297`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/proxy.rs#L268-L297)
- **Evidence:** `query_params` allocates an owned `BTreeMap<String, String>` for all query parameters; `build_identity_headers` formats `user_id.to_string()` and `tenant_id.to_string()` twice each; `path_matches_prefix` allocates `format!("{norm}/")` per match check; `has_required_access` allocates `format!("{aid}:{req}")` inside an O(R × H) nested loop.
- **Recommendation:** Use zero-allocation prefix checks (`p.strip_prefix(norm).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))`), `strip_prefix` + `strip_prefix(':')` for `app_id:role`, stack/reused UUID formatting, and direct `url::form_urlencoded::parse` lookup helpers.

#### L-2: `VaelspireRoutes::{mount_all, mount_oidc, mount_platform}` Create Disconnected Rate-Limit/Metrics State
- **Location:** [`crates/vaelspire/vaelspire-app/src/routes.rs:54-58`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/routes.rs#L54-L58), [`routes.rs:117-124`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/routes.rs#L117-L124), [`routes.rs:153-160`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/routes.rs#L153-L160)
- **Evidence:** Calling `mount_all`, `mount_oidc`, or `mount_platform` directly allocates fresh `InMemoryRateLimitStore` and `Metrics` instances separate from `VaelspireState`. (`build_application` correctly calls `mount_all_with`.)
- **Recommendation:** Deprecate or forward those helpers to resolve shared `VaelspireState` or take explicit `&VaelspireState` so callers cannot accidentally split rate-limit buckets and counters.

#### L-3: `notify_gdpr_erasure` Silently Drops Alert Queue Backpressure
- **Location:** [`crates/vaelspire/vaelspire-app/src/alerts.rs:110`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/alerts.rs#L110)
- **Evidence:** Unlike `notify_anomaly_with_metrics` (`alerts.rs:88-92`), `notify_gdpr_erasure` ignores `handle.try_notify(event)` return value without incrementing `alert_dispatch_failures_total`.
- **Recommendation:** Pass `Some(&state.metrics)` and increment `record_alert_dispatch_failure()` when `try_notify` returns `false`.

#### L-4: `vaelspire audit tail` Reads `auth_audit.created_at` Only as `String`
- **Location:** [`crates/vaelspire/vaelspire-cli/src/mgmt.rs:1008`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-cli/src/mgmt.rs#L1008) vs [`crates/vaelspire/vaelspire-app/src/gdpr.rs:202-209`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/gdpr.rs#L202-L209)
- **Evidence:** `gdpr.rs` decodes `auth_audit.created_at` as `i64` microseconds first before falling back to `String`, whereas `mgmt.rs:1008` only calls `r.read::<String>("created_at")`, silently yielding `""` on integer-microsecond schemas.
- **Recommendation:** Extract a shared timestamp-cell decoder helper and reuse it in both `gdpr.rs` and `mgmt.rs`.

#### L-5: Duplicated 4-Dialect DDL Definitions Between `migrations.rs` and `ext_store.rs`
- **Locations:** [`ext_store.rs:16-479`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/ext_store.rs#L16-L479) vs [`migrations.rs:14-563`](file:///home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/src/migrations.rs#L14-L563)
- **Evidence:** `ext_store::ensure_extended_schema` duplicates every table DDL string from `migrations.rs` (missing `public.` Postgres schema qualification and ledger tracking).
- **Recommendation:** Deprecate `ext_store::ensure_extended_schema` or share DDL constants with `migrations.rs` so index additions never drift.

---

## Test Architecture & Tiering Plan (Gaps & Recommendations)

### Observed Baseline Coverage vs. Gaps
- **What is proven today:** Sequential single-tenant and 2-tenant HTTP integration flows on in-memory SQLite (`multi_tenant.rs`, `proxy_outpost.rs`), conditional migration up/down (`migrations.rs`), SQL translation unit checks (`ext_store.rs`), CLI management happy-path against a SQLite file (`vaelspire-cli/src/lib.rs`), Playwright UI happy-path with `workers: 1` and rate limiting **disabled** (`ui/e2e/playwright.config.ts`), and conditional live DB smoke (`live_databases.rs`, silently skipped if env vars are unset).
- **What is NOT proven by anything in the suite:**
  1. Concurrent `/forward-auth`, `/sign-in`, `/oauth2/token`, or SCIM writes (races, `AnomalyDetector` mutex contention, SQLite WAL `SQLITE_BUSY` / lock contention).
  2. Boundedness / leak resistance of `sso_pending`, `AnomalyDetector`, and `InMemoryRateLimitStore` under thousands of unique keys or single-IP floods.
  3. Rate limiting (`429`) enforcement in integration/E2E tests (disabled in Playwright!).
  4. Payload limits (`>1 MiB` request body rejection), Slowloris read-timeout cancellation, `/outpost/{slug}` streaming / bounded memory under multi-megabyte or slow upstream responses, and DoH/OIDC oversized JSON protection.
  5. N+1 / index performance stability at scale (e.g., 50+ roles per user, 500+ groups × members, 1,000+ proxy apps, `>200` SCIM users).
  6. SQLite `PRAGMA foreign_keys = ON` enforcement on `ON DELETE CASCADE` (`scim::delete_group`, RBAC deletes).
  7. Real TCP server (`vaelspire serve`) `SIGTERM` graceful drain, alert dispatcher flush, `embed-ui` static caching/headers, and startup RSS / stripped release binary size gates.

### Proposed Suite Tiering

| Tier | Gate | Proposed Additions |
| --- | --- | --- |
| **fast** | Every commit (`cargo test --workspace`) | • `sso_pending` capacity cap + expiry eviction unit/integration test<br>• `AnomalyDetector` per-IP / per-user cap & non-cliff eviction test<br>• `read_body_bytes` >1 MiB `413` + timeout unit test; `/outpost` oversized/slow upstream rejection/streaming test against local mock TCP server<br>• Rate limit (`429`) integration test on `/sign-in`, `/oauth2/token`, `/forward-auth`<br>• SQLite file-backed `delete_group` cascade & `resolve_effective_access` query-count assertion test (verifying constant query count regardless of role count)<br>• `embed-ui` cache headers & asset 404/copy-avoidance test |
| **slow** | Pre-release / CI matrix | • Concurrent `tokio::JoinSet` contention test (e.g., 32–64 tasks hammering `/forward-auth`, `/sign-in`, and SCIM group updates against file-backed SQLite WAL)<br>• Real `vaelspire serve` subprocess E2E: `SIGTERM` graceful shutdown while `/outpost` request is in flight + alert sink flush verification<br>• Fail-loud mode (`VAEL_REQUIRE_LIVE_DB=1`) in CI for `live_databases.rs` + scaled RBAC/SCIM pagination (`>500` users/groups) on PG/MySQL/MSSQL<br>• Release binary size & startup RSS measurement check (`--features embed-ui` vs default) |
| **scheduled** | Nightly / Weekly | • Sustained soak & RSS stability run (15–30 min mixed `/forward-auth` + `/oauth2/token` + `/auth/sso/*/start` + SCIM churn, asserting flat RSS after warmup)<br>• Slowloris / trickle-body / chunked-upstream fuzz & load harness (`wrk` / `oha` / Criterion benchmark on `/forward-auth` p99 latency) |
