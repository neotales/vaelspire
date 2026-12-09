# Vaelspire Security Audit Report

**Target Workspace:** `/home/dev/work/vaelspire`
**Report Date:** 2026-12-07
**Scope Reviewed:**
- `crates/vaelspire/vaelspire-app/src/` (all modules) & `crates/vaelspire/vaelspire-app/tests/live_databases.rs`
- `crates/vaelspire/vaelspire-cli/src/` (`main.rs`, `lib.rs`, `mgmt.rs`, `status.rs`)
- `ui/src/` (`app.html`, `app.css`, `lib/api.ts`, `lib/passkey.ts`, and all SvelteKit routes)
- `Dockerfile`, `deploy/docker/` (`docker-compose.yml`, `Dockerfile.*`, `caddy/Caddyfile`, `traefik/*`, `demo-app/*`, `verify-e2e.sh`)
- `.github/workflows/ci.yml`, `Cargo.toml`, `Cargo.lock`, `deny.toml`, `ui/package.json`, `ui/pnpm-lock.yaml`, `ui/e2e/package-lock.json`
- Reference check of `examples/vaelspire-api-app/`

> **Execution Limitation:** Shell command execution (`run_command`) was unavailable in this session due to a host runner binary error, so `cargo test`, `cargo clippy`, `cargo deny check`, and git metadata queries were not executed dynamically. All findings below were verified directly via static source inspection of the files listed above. Upstream `crates.io` dependency internals (`vaelx-*`, `neotales-*`, `laravel-rust`) reside outside the workspace and were not audited at source level.

---

## Severity Summary

| Severity | Count | Key Themes |
| --- | ---: | --- |
| **Critical** | 4 | SAML signature bypass, static default keys / `cookie_secure = false`, cross-tenant erasure & RBAC/OIDC IDORs, missing CSRF + silent OIDC `GET` approval |
| **High** | 8 | Domain verification bypass, `/forward-auth` fail-open & `X-Vaelspire-App-Id` bypass, proxy header spoofing, `/outpost` path-traversal skip & cookie leak, upstream OIDC validation gaps, SSRF chains, arbitrary `acs_url` SAML dispatch, UI DOM XSS & open redirects |
| **Medium** | 9 | Plaintext `client_secret` at rest, `X-Forwarded-For` leftmost/empty-CIDR spoofing, org policy enforcement gaps, rate-limit coverage gaps, missing UI security headers, OIDC tenant/PKCE mismatches, container root/pinning/port exposure, CI supply-chain gaps, unbounded GDPR pagination offset |
| **Low** | 6 | Secret zeroization/CLI password flags, DB URL/webhook error redaction gaps, unauthenticated discovery/metrics disclosure, unquoted `ext_store` identifiers, non-constant-time equality & synthetic emails, RBAC namespace ambiguity & example app cookie flags |
| **Total** | **27** | |

---

## Critical Findings

### CRIT-01: SAML 2.0 Signature Verification Bypass via Unscoped `<ds:DigestValue>`, Missing Reference Binding, and Missing Canonicalization/Assertion Validation
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/saml.rs:145-173` (`build_signed_saml_response`)
  - `crates/vaelspire/vaelspire-app/src/saml.rs:189-215` (`verify_signed_saml_response`)
  - `crates/vaelspire/vaelspire-app/src/saml.rs:335-347` (`extract_element`, `extract_inner`)
- **Details:**
  `verify_signed_saml_response` uses naive substring lookups across the entire XML string rather than an XML parser:
  1. `extract_element(xml, "<ds:SignedInfo", "</ds:SignedInfo>")` and `extract_inner(xml, "<ds:DigestValue>", "</ds:DigestValue>")` both search from the beginning of `xml` independently. `<ds:DigestValue>` is **not** parsed from inside the verified `<ds:SignedInfo>` element. Any `<ds:DigestValue>` placed earlier in the document (outside `<ds:SignedInfo>`) satisfies `expected_digest == digest_b64.trim()` while `verifying_key.verify(signed_info.as_bytes(), &sig)` still validates the unmodified original `<ds:SignedInfo>`.
  2. `<ds:Reference URI="#{assertion_id}">` is never checked against `<saml:Assertion ID="...">`, allowing XML Signature Wrapping (XSW) where a decoy/original assertion sits first (or in a comment) and a forged assertion is processed by an XML consumer.
  3. `<ds:SignedInfo>` declares Exclusive XML Canonicalization (`http://www.w3.org/2001/10/xml-exc-c14n#`), yet both signing (`saml.rs:145, 157`) and verification (`saml.rs:209, 213`) hash/sign raw non-canonicalized bytes and omit `<ds:Transforms>` (`enveloped-signature` + `xml-exc-c14n#`).
  4. `verify_signed_saml_response` validates neither `SignatureMethod`/`DigestMethod` algorithms, `NotBefore`/`NotOnOrAfter` expiration bounds, `Audience`/`Recipient`/`Destination`, nor assertion ID replay.
- **Impact:** Complete SAML authentication and privilege forgery for any verifier relying on `verify_signed_saml_response`, and interoperability/signature-wrapping failures against standard SAML SPs.
- **Fix Recommendation:**
  - Replace substring extraction with a real XML DOM parser (forbidding DTD/XXE) and XML Exclusive Canonicalization (`xml-exc-c14n#`).
  - Extract `<ds:DigestValue>`, `<ds:Reference URI>`, `<ds:SignatureMethod>`, and `<ds:DigestMethod>` strictly from the verified `<ds:SignedInfo>` subtree; resolve the target `<saml:Assertion>` solely by exact `ID` match from `URI="#<id>"`; reject duplicate IDs or multiple `<saml:Assertion>` elements.
  - Validate `NotBefore`, `NotOnOrAfter`, `Audience`, `Recipient`, and enforce a bounded replay cache for `Assertion/@ID` / `Response/@ID`.
  - Include `<ds:Transforms>` (`enveloped-signature` and `xml-exc-c14n#`) in `build_signed_saml_response` and use constant-time comparison (`subtle::ConstantTimeEq`) for digest checks.

### CRIT-02: Hardcoded Static Cryptographic Keys, `cookie_secure = false`, `app.debug = true`, and Permissive Defaults in Production Config Hydration
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/config.rs:673-724` (`VaelspireBootstrapConfig::for_testing`)
  - `crates/vaelspire/vaelspire-app/src/config.rs:765-767` (`VaelspireBootstrapConfig::from_neotales_config`)
  - `crates/vaelspire/vaelspire-app/src/config.rs:1200` (`build_config_bridge`)
  - `crates/vaelspire/vaelspire-cli/src/lib.rs:132-134, 323-325` (`ServeArgs::insecure_http`, `apply_serve_overrides`)
- **Details:**
  `VaelspireBootstrapConfig::from_neotales_config` initializes `let mut out = Self::for_testing();` (`config.rs:766`) and only overrides fields explicitly present in config layers. Consequently, any deployment omitting explicit overrides silently inherits test defaults:
  - Static hardcoded `app_key` (`[0x33_u8; 32]`) and `digest_key` (`[0x42_u8; 32]`), from which `OidcProvider` signing keys, `derive_saml_signing_key`, and session/API-key/SCIM digests are derived (`state.rs:70, 75`).
  - `cookie_secure: false`: `vaelspire serve` checks `if serve.insecure_http { cfg.cookie_secure = false; }` (`vaelspire-cli/src/lib.rs:323-325`), which is a no-op because `cookie_secure` already defaults to `false`—meaning `Secure` is **disabled by default** even without `--insecure-http`.
  - `app_env: "testing"` causes `app.debug` to default to `true` (`config.rs:1200`).
  - `allowed_origins` retains `http://127.0.0.1:8080`, `http://localhost:8080`, and `http://localhost:3000`.
  - `tenant_auto_create` defaults to `true`.
- **Impact:** An attacker knowing the public source-code keys can forge OIDC Ed25519 JWTs, SAML Ed25519 assertions, session tokens, and encrypted Laravel cookies if `APP_KEY`/`VAELSPIRE_DIGEST_KEY` are omitted; session cookies are transmitted without the `Secure` attribute by default; unauthenticated requests can auto-create tenants when tenant headers/host maps are enabled.
- **Fix Recommendation:**
  - Create a separate `VaelspireBootstrapConfig::production_defaults()` with `cookie_secure: true`, `app_env: "production"`, `allowed_origins: Vec::new()`, `tenant_auto_create: false`, and `Option` key fields that **fail closed** (`BootstrapConfigError::InvalidKey`) if `APP_KEY` or `VAELSPIRE_DIGEST_KEY` is missing or invalid when not explicitly running in `testing`/`local` test helpers.
  - Enforce `APP_KEY` format and 32-byte decoded length validation (`base64:` + 32 bytes).
  - Reserve `for_testing()` strictly for `#[cfg(test)]` / explicit test builders.

### CRIT-03: Cross-Tenant Account Erasure & Cross-Tenant OIDC/RBAC IDORs
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/gdpr.rs:27-73` (`erase_user_gdpr`), `291-323` (`admin_erase_user`)
  - `crates/vaelspire/vaelspire-app/src/scim.rs:323-326` (`patch_user`), `366` (`delete_user`), `507-523` (`create_group`), `574-599` (`sync_group_member_list`)
  - `crates/vaelspire/vaelspire-app/src/oidc_http.rs:197-202` (`oidc_authorize_get`), `388-432` (`oidc_authorize_post`), `777-807` (`admin_delete_oidc_client`)
  - `crates/vaelspire/vaelspire-app/src/rbac.rs:105-128` (`resolve_effective_access`), `409-480` (`grant_permission_to_role`, `revoke_permission_from_role`), `581-726` (`add_group_member`, `remove_group_member`, `assign_role_to_group`, `assign_role_to_user`)
- **Details:**
  Multiple administrative and directory endpoints fail to verify tenant ownership of referenced IDs:
  1. **Cross-Tenant User Erasure:** `erase_user_gdpr` (`gdpr.rs:35-69`) ignores the result of `change_email(user_id, tenant_id, ...)` (`let _ = ...`) and calls `auth.store().delete_user(user_id, ...)` without checking `user.tenant_id == tenant_id`. Both `POST /admin/gdpr/erase/{user_id}` (`gdpr.rs:310`) and SCIM `DELETE`/`PATCH` (`scim.rs:324, 366`) allow an admin or SCIM token in Tenant A to permanently delete/anonymize any user in Tenant B.
  2. **Cross-Tenant OIDC Client Deletion & Authorization:** `admin_delete_oidc_client` (`oidc_http.rs:791-800`) deletes from `state.oidc` globally and executes `DELETE FROM vs_oidc_client WHERE client_id = ?` without `AND tenant_id = ?`. `oidc_authorize_get` and `oidc_authorize_post` also never verify `client.tenant_id == user.tenant_id`.
  3. **Cross-Tenant RBAC Manipulation:** `grant_permission_to_role`, `revoke_permission_from_role`, `add_group_member`, `remove_group_member`, `assign_role_to_group`, and `assign_role_to_user` ignore `_auth.tenant_id()` when mutating `vs_app_role_permission`, `vs_group_member`, `vs_group_role`, and `vs_user_role`. In `resolve_effective_access` (`rbac.rs:112, 123`), `vs_group_member` is joined without verifying `vs_group.tenant_id = r.tenant_id`, allowing a Tenant A admin who knows a Tenant B `group_id` to add users to Tenant B's group or link Tenant B's roles. Similarly, SCIM `create_group`/`patch_group` (`scim.rs:508, 574`) can add users from other tenants into `vs_group_member`.
- **Impact:** In multi-tenant deployments, a Tenant A administrator or SCIM token can destroy Tenant B user accounts, delete Tenant B OIDC clients, and manipulate Tenant B RBAC assignments.
- **Fix Recommendation:**
  - In `erase_user_gdpr`, fetch `VaelUserModel::find_by_id(pool, user_id)` first and return `Ok(false)` (or unauthorized/not-found) unless `user.tenant_id == tenant_id`; additionally scope `vs_group_member` deletion via `group_id IN (SELECT id FROM vs_group WHERE tenant_id = ?)`.
  - In `admin_delete_oidc_client`, verify `client.tenant_id == auth.tenant_id()` before deleting in memory and scope SQL to `WHERE client_id = ? AND tenant_id = ?`; enforce `client.tenant_id == user.tenant_id` in `oidc_authorize_get` and `oidc_authorize_post`.
  - In all RBAC and SCIM link handlers, verify that every target `role_id`, `perm_id`, `group_id`, and `user_id` exists in `auth.tenant_id()` before creating/deleting links, and enforce `g.tenant_id = r.tenant_id` in `resolve_effective_access`.

### CRIT-04: Missing CSRF & `Origin` Enforcement Across All `vaelspire-app` State-Changing Endpoints + Silent OIDC Approval via `GET /oauth2/authorize?approve=1`
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/lib.rs:215-218` (`build_application`)
  - `crates/vaelspire/vaelspire-app/src/http_util.rs:48-52` (`parse_json_body`), `147-163` (`authenticate_headers`)
  - `crates/vaelspire/vaelspire-app/src/oidc_http.rs:168-255` (`oidc_authorize_get`), `388-432` (`oidc_authorize_post`)
  - `crates/vaelspire/vaelspire-app/src/routes.rs:137-294`
- **Details:**
  1. `build_application` removes Laravel's `PreventRequestForgery` middleware (`lib.rs:218`) to allow SCIM/OIDC/API callers, leaving **every** cookie-authenticated mutation route in `vaelspire-app` (`/admin/*`, `/org/portal/*`, `/scim/v2/*`, `/account/erase`, `/oauth2/authorize` POST, `/outpost/*`) with **zero** CSRF token (`x-csrf-token` vs `neotales.csrf`) or `Origin`/`Referer` verification—even though `ui/src/lib/api.ts:189-194` sends `x-csrf-token` on those calls.
  2. `parse_json_body` (`http_util.rs:48-52`) parses JSON from raw bytes without requiring `Content-Type: application/json`, allowing `Content-Type: text/plain` simple `POST` requests without CORS preflight. When `VAELSPIRE_COOKIE_DOMAIN` is shared across subdomains (e.g., `.vaelspire.local` in `deploy/docker/docker-compose.yml:12`), any same-site subdomain (`SameSite=Lax` still sends cookies across subdomains of the same registrable site) can forge state-changing requests.
  3. `GET /oauth2/authorize?approve=1` (`oidc_http.rs:192, 214-254`) performs authorization code issuance and `302 Found` redirect on a **GET** request without any CSRF check. Because `SameSite=Lax` sends cookies on top-level `GET` navigations from **any third-party origin**, an attacker can trigger silent OIDC consent approval and authorization code issuance for a victim session.
- **Impact:** Cross-site silent OIDC authorization approval (login CSRF / code issuance without consent) from any external site, plus full CSRF against admin, RBAC, OIDC client, SCIM, Org Portal, and GDPR erasure endpoints from any same-site origin (or any origin if `SameSite=None`).
- **Fix Recommendation:**
  - Remove `?approve=1` handling from `GET /oauth2/authorize`; require consent approval exclusively via `POST /oauth2/authorize` with strict CSRF + `Origin` verification.
  - Enforce `vaelspire-app` CSRF middleware on all non-GET mutations whenever authenticated via `neotales.session` cookie (exempting only pure `Authorization: Bearer` / `X-Api-Key` / `vs_scim_` callers that carry no session cookie): verify `Origin` (or `Referer`) against `allowed_origins`/`issuer_url`, require `Content-Type: application/json` for JSON endpoints, and validate constant-time equality between `x-csrf-token` header and `neotales.csrf` cookie.

---

## High Findings

### HIGH-01: DNS Domain Ownership Verification Bypass & Arbitrary `doh_url` SSRF
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/org.rs:293-327` (`verify_dns_txt_over_doh`)
  - `crates/vaelspire/vaelspire-app/src/org.rs:548-635` (`verify_org_domain`)
  - `crates/vaelspire/vaelspire-app/src/migrations.rs:234-241` (`vs_org_domain` DDL)
  - `ui/src/routes/org/+page.svelte:98-107` (`handleVerifyDomain`)
- **Details:**
  `POST /org/portal/domains/{id}/verify` fails completely open in multiple ways:
  1. Sending an empty JSON body `{}` (neither `live_dns`, `doh_url`, nor `txt_value` set) skips both verification branches (`org.rs:589-611`) and immediately sets `verified_at = now`.
  2. Sending `txt_value` (which the UI itself does at `org/+page.svelte:101`) checks `supplied.trim() == expected` against the `verification_token` already returned to the caller by `POST/GET /org/portal/domains`—performing no DNS verification whatsoever.
  3. Supplying `doh_url` triggers an unvalidated outbound HTTP `GET` from `state.http_client` (`org.rs:299-316`) to an arbitrary URL, enabling both SSRF into internal/metadata endpoints and trivial verification spoofing via an attacker-controlled JSON endpoint.
  4. `vs_org_domain.domain` is globally `UNIQUE` (`migrations.rs:237`), allowing any tenant admin to squat/claim domains owned by other organizations.
- **Impact:** Any tenant admin can mark arbitrary unowned domains (e.g., third-party corporate domains) as DNS-verified, bypassing `VerifiedDomainsOnly` email policies, hijacking domain uniqueness, and triggering SSRF via `doh_url`.
- **Fix Recommendation:**
  - Always perform live DNS TXT verification on `_vaelspire-verify.<domain>` (removing the self-asserted `txt_value` and empty-body fallbacks).
  - Restrict `doh_url` to a server-configured allowlist (e.g., hardcoded Cloudflare/Google DoH or trusted operator-configured resolver) rather than an arbitrary client-supplied URL, and validate DNS records directly via TLS-authenticated DoH/DNS.
  - Scope `vs_org_domain` uniqueness appropriately (`UNIQUE(tenant_id, domain)` for unverified claims and prevent unverified domains from blocking verified ownership by another tenant).

### HIGH-02: `/forward-auth` & `/outpost/{slug}` Fail-Open RBAC on DB Error and Client-Spoofable `X-Vaelspire-App-Id` Policy Bypass
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:121-158` (`match_proxy_app`)
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:371-376`, `407-410` (`resolve_identity_for_proxy`)
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:459-482`, `505-513` (`forward_auth_inner`)
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:723-727` (`outpost_proxy`)
- **Details:**
  1. **Fail-Open on DB/Pool Errors:** In `forward_auth_inner` (`proxy.rs:473-481`), if `dbapi.default_pool()` fails or `list_proxy_apps_for_tenant` errors, `.unwrap_or_default()` turns `apps` into `Vec::new()`, yielding `matched_app = None` and allowing any authenticated user with `200 OK`. Furthermore, even when `matched_app` is found (`required_roles` or `required_groups` non-empty), `resolve_identity_for_proxy` converts DB errors in `resolve_effective_access` to `None` (`.await.ok()` at `proxy.rs:374, 408`), causing `if let Some(ref access) = ident.access && !has_required_access(...)` (`proxy.rs:505-507, 723-725`) to **skip the RBAC check and return `200 OK`**!
  2. **Client-Spoofable `X-Vaelspire-App-Id` Priority:** `match_proxy_app` (`proxy.rs:127-133`) gives `X-Vaelspire-App-Id` priority over `X-Forwarded-Host`. Neither `deploy/docker/caddy/Caddyfile` nor `deploy/docker/traefik/dynamic.yml` strips `X-Vaelspire-App-Id` from incoming client requests. Any authenticated user can send `X-Vaelspire-App-Id: <less-restricted-app>` (e.g., `portal`) while visiting `https://billing.vaelspire.local/invoices`, causing `/forward-auth` to evaluate `portal`'s empty role policy and grant `200 OK` access to `billing`.
- **Impact:** Any authenticated user (or unauthenticated user if combined with a permissive `skip_paths` on another app) can bypass `required_roles`/`required_groups` protections on reverse-proxied applications; transient DB failures silently grant unrestricted access.
- **Fix Recommendation:**
  - Fail closed (`503 Service Unavailable`) in `/forward-auth` if `enable_proxy_apps` is true and the DB pool or `list_proxy_apps_for_tenant` / `resolve_effective_access` fails.
  - When `matched_app` requires roles or groups and `ident.access` is `None`, deny access (`403`/`503`).
  - Do not allow an untrusted `X-Vaelspire-App-Id` request header to override `X-Forwarded-Host` matching (or enforce trusted-proxy verification and strip `X-Vaelspire-App-Id` at the edge proxy).

### HIGH-03: `/forward-auth` Identity Header Spoofing Through Reverse Proxies Due to Omitted Empty/Public-Skip Headers
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:258-306` (`build_identity_headers`)
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:493-497` (`forward_auth_inner` `public_skip` branch)
  - `deploy/docker/caddy/Caddyfile:13-43`
  - `deploy/docker/traefik/dynamic.yml:3-18`
- **Details:**
  `build_identity_headers` (`proxy.rs:278-298`) conditionally omits `x-vaelspire-email`, `x-vaelspire-roles`, `x-vaelspire-groups`, `x-vaelspire-permissions`, and `x-vaelspire-session-id`/`x-vaelspire-api-key-id` whenever they are `None` or empty. On `skip_paths` (`proxy.rs:493-496`), `/forward-auth` emits only `x-vaelspire-auth-method: public_skip` and `x-auth-method: public_skip`, omitting all user/tenant/role/group/permission headers.
  Reverse proxies configured with `copy_headers` (`Caddyfile:19, 30, 41`) or `authResponseHeaders` (`traefik/dynamic.yml:7-17`) only overwrite headers that are **present** in the `/forward-auth` response; any listed header absent from the response passes straight through from the client's original HTTP request to the backend application.
- **Impact:** A user with no roles or groups can spoof `X-Vaelspire-Roles: admin`, `X-Vaelspire-Groups: ops`, or `X-Vaelspire-Permissions: *` to backend applications; on `skip_paths`, unauthenticated clients can spoof `X-Vaelspire-User-Id`, `X-Vaelspire-Tenant-Id`, `X-Vaelspire-Email`, `X-Auth-User`, and roles/groups.
- **Fix Recommendation:**
  - Always explicitly emit every identity header (`x-vaelspire-user-id`, `x-auth-user`, `x-vaelspire-tenant-id`, `x-auth-tenant`, `x-vaelspire-email`, `x-vaelspire-roles`, `x-vaelspire-groups`, `x-vaelspire-permissions`, `x-vaelspire-session-id`, `x-vaelspire-api-key-id`) with `""` when empty or on `public_skip` so edge proxies overwrite client headers.
  - Configure Caddy (`header_up -X-Vaelspire-* -X-Auth-*` before `forward_auth`) and Traefik/NGINX to strip client-supplied identity headers before forwarding.

### HIGH-04: `/outpost/{slug}` Authentication Bypass via Unnormalized `skip_paths` Traversal & Master Session Cookie / Upstream `Set-Cookie` Leakage
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:111-119` (`path_matches_prefix`)
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:484-489` (`forward_auth_inner`)
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:681-702`, `840-908` (`outpost_proxy`, `forward_to_upstream`)
- **Details:**
  1. **Skip-Path Traversal Bypass:** `path_matches_prefix` performs a raw prefix check (`p == norm || p.starts_with(&format!("{norm}/"))`) without normalizing `.` / `..`, repeated slashes, or percent-encodings. For any `ProxyApp` with a `skip_paths` entry (e.g. `["/public"]` or `["/healthz"]`), an unauthenticated request to `/outpost/{slug}/public/../admin/secret` produces `downstream_path = "/public/../admin/secret"`, which matches `/public` (`is_skip = true`), bypasses auth/RBAC, and forwards `.../public/../admin/secret` directly to the upstream backend (`proxy.rs:840-844`), which normalizes `..` and serves `/admin/secret`. The same unnormalized matching applies to `X-Forwarded-Uri` in `/forward-auth` (`proxy.rs:468-489`).
  2. **Credential & Session Cookie Leakage:** `forward_to_upstream` (`proxy.rs:858-871`) strips only `host`, `content-length`, `connection`, `x-vaelspire-*`, and `x-auth-*`. It **forwards** `Cookie` (including the user's master `neotales.session` and `neotales.csrf` cookies), `Authorization`, `X-Api-Key`, and `X-Forwarded-*` headers verbatim to upstream applications.
  3. **Response `Set-Cookie` Injection:** `forward_to_upstream` (`proxy.rs:894-905`) copies upstream `Set-Cookie` headers verbatim onto Vaelspire's origin response, allowing a backend app behind `/outpost/{slug}` to set or overwrite `neotales.session` / `neotales.csrf` cookies on Vaelspire's own domain.
- **Impact:** Unauthenticated access to protected `/outpost/{slug}` routes whenever any `skip_paths` prefix exists; compromise of a user's master Vaelspire session cookie or API key by any proxied upstream app; session fixation / cookie injection from upstreams onto Vaelspire.
- **Fix Recommendation:**
  - Reject or canonically normalize URL paths (decode `%2e`/`%2f` carefully, resolve `.` and `..` segments, collapse `//`, reject any path traversing above root) before evaluating `skip_paths`, `path_prefix`, and constructing `target_url`.
  - Strip Vaelspire's `neotales.session`, `neotales.csrf`, `Authorization`, `X-Api-Key`, and client `X-Forwarded-*` headers (or strip the entire `Cookie` header unless explicitly allowlisted per app) before forwarding to upstreams.
  - Strip or scope upstream `Set-Cookie` headers (and hop-by-hop headers like `keep-alive`, `te`, `upgrade`, `proxy-*`) on responses from `/outpost/{slug}`.

### HIGH-05: Upstream OIDC SSO Missing `id_token` / `nonce` / `iss` / `aud` / `email_verified` Checks, Login CSRF, and Unbounded State Map
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/org.rs:1025-1110` (`sso_start`)
  - `crates/vaelspire/vaelspire-app/src/org.rs:1176-1343` (`sso_callback`, `exchange_sso_code_for_email`)
  - `crates/vaelspire/vaelspire-app/src/org.rs:1366-1393` (`jit_find_or_provision`)
  - `crates/vaelspire/vaelspire-app/src/state.rs:20-31, 52-53` (`PendingSsoState`, `sso_pending`)
- **Details:**
  1. `sso_start` requests `scope="openid email profile"` without a `nonce`, and `exchange_sso_code_for_email` completely ignores `id_token` (performing no JWS signature, `iss`, `aud`, `exp`, or `nonce` verification).
  2. It queries `userinfo_endpoint` and reads `ui_json["email"]` **without checking `ui_json["email_verified"] == true`** (`org.rs:1334-1342`), nor verifying HTTP `2xx` status on token/userinfo responses (`org.rs:1309-1312, 1330-1333`).
  3. `jit_find_or_provision` (`org.rs:1371-1373`) matches existing local accounts solely by `email` without persistent `(idp_id, sub)` identity binding.
  4. `PendingSsoState` (`state.rs:20-31`) is not bound to the initiating browser (via an `HttpOnly` state cookie) and does not store/verify `tenant_id`.
  5. `sso_pending` (`state.rs:53`, `org.rs:1094-1110`) has no maximum capacity bound, allowing unauthenticated requests to `/auth/sso/{idp_id}/start` to grow memory until OOM over the 600s TTL window.
- **Impact:** Account takeover if an upstream OIDC provider permits unverified or user-mutable `email` claims; Login CSRF forcing a victim into an attacker's upstream SSO session; unauthenticated memory-exhaustion DoS.
- **Fix Recommendation:**
  - Verify the upstream `id_token` signature against the upstream JWKS, validating `iss` (exact match to configured `issuer_url`), `aud` (contains `client_id`), `exp`/`iat`, and `nonce`.
  - Require `email_verified == true` from `id_token` or `userinfo` before matching or provisioning an account, and bind accounts by `(tenant_id, idp_id, sub)`.
  - Bind `sso_state` (and `tenant_id`) to a short-lived `HttpOnly; SameSite=Lax; Secure` cookie checked on `/callback`, check upstream HTTP status codes, and enforce a bounded LRU/max-capacity limit on `sso_pending` plus rate-limiting on `/auth/sso/{idp_id}/start`.

### HIGH-06: Unvalidated SSRF in Upstream OIDC Endpoints & Fail-Open / Redirect-Follow SSRF Bypass in Outpost Proxy
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/org.rs:725-795` (`create_org_idp`), `1065-1174` (`sso_start`, `fetch_upstream_oidc_endpoints`), `1276-1343` (`exchange_sso_code_for_email`)
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:560-664` (`is_disallowed_ssrf_ip`, `validate_upstream_url`, `validate_upstream_runtime`), `837-889` (`forward_to_upstream`)
- **Details:**
  1. **Upstream OIDC SSRF & Redirect Injection:** `create_org_idp` stores arbitrary `issuer_url` strings without scheme, host, or SSRF validation. Unauthenticated `GET /auth/sso/{idp_id}/start` immediately fetches `{issuer}/.well-known/openid-configuration` (`org.rs:1135-1149`), accepts arbitrary `authorization_endpoint` (no `http`/`https` scheme validation before returning it in `Location` header or JSON at `org.rs:1077, 1122-1126`), `token_endpoint`, and `userinfo_endpoint` without verifying host/origin or blocking private/metadata IPs. `sso_callback` then sends `client_secret` and `Bearer access_token` to those unvalidated endpoints (`org.rs:1298-1328`).
  2. **Outpost SSRF Bypasses:**
     - `validate_upstream_runtime` (`proxy.rs:653-662`) silently continues (`Ok(())`) if `tokio::net::lookup_host` returns `Err`.
     - DNS lookup in `validate_upstream_runtime` is decoupled from `reqwest`'s connection (DNS rebinding TOCTOU).
     - `state.http_client` uses `reqwest`'s default redirect policy (following up to 10 `3xx` redirects), allowing a benign upstream to redirect Vaelspire to `http://169.254.169.254/...` or `http://127.0.0.1:...` without re-checking SSRF rules (`proxy.rs:887`).
     - `is_disallowed_ssrf_ip` (`proxy.rs:560-592`) misses IPv4 reserved/benchmarking/documentation CIDRs (`192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`) and IPv6 transition ranges (`::/96`, `64:ff9b::/96`, `2001::/32`, `2002::/16`).
- **Impact:** SSRF against internal network services and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) triggered via OIDC IdP discovery/callback, DoH `doh_url`, or Outpost HTTP redirects/DNS rebinding; credential (`client_secret` / `access_token`) exfiltration and unsafe `Location` redirects.
- **Fix Recommendation:**
  - Require `https://` (except explicit dev flag for `localhost`) and run unified SSRF validation (blocking private/loopback/link-local/metadata/transition CIDRs, resolving & pinning IPs, disabling automatic redirects or validating every redirect hop) across `create_org_idp`, `fetch_upstream_oidc_endpoints`, `token_endpoint`, `userinfo_endpoint`, `doh_url`, and `outpost_proxy`.
  - In `validate_upstream_runtime`, fail closed on DNS resolution failure (`lookup_host` returning `Err` or empty), and disable redirect following (`Policy::none()`) or validate every redirect target before following.

### HIGH-07: Arbitrary `acs_url` SAML Assertion Disclosure & Prefix-Check Bug on `GET /saml/sso`
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/saml.rs:218-320` (`saml_sso`)
- **Details:**
  `GET /saml/sso` accepts `acs_url`, `audience`, and `relay_state` directly from URL query parameters and checks only:
  `!(acs_url.starts_with("https://") || acs_url.starts_with("http://127.0.0.1")) || audience.trim().is_empty()` (`saml.rs:233-234`).
  1. There is **no registered SP / ACS URL allowlist**: any `https://...` URL (e.g., `https://attacker.example/collect`) is accepted, and `saml_sso` returns an HTML form with `<body onload="document.forms[0].submit()">` (`saml.rs:297`) that immediately auto-POSTs the signed SAML assertion (including user `email`, `user_id`, `roles`, and `groups`) to the attacker's URL on a top-level `GET` request (which carries `SameSite=Lax` cookies).
  2. `acs_url.starts_with("http://127.0.0.1")` fails to validate host boundary (`/` or `:`), permitting `http://127.0.0.1.attacker.example/...` over plaintext HTTP.
- **Impact:** Cross-site assertion/PII/RBAC-attribute exfiltration via top-level `GET` navigation to `/saml/sso?acs_url=https://attacker.example/...&audience=...`; potential SP login hijack against SPs that fail to enforce strict `Recipient` checks matching their own ACS URL.
- **Fix Recommendation:**
  - Maintain a tenant-scoped registry of allowed SAML Service Providers (`entity_id` / `audience` -> pinned `acs_url` list) and reject `saml_sso` requests whose `(audience, acs_url)` pair is not explicitly registered.
  - Parse `acs_url` with `url::Url` rather than `.starts_with(...)` and require exact `https` (allowing `http` strictly for parsed `127.0.0.1` / `::1` in non-production testing).

### HIGH-08: Client-Side DOM XSS (`javascript:` URI) & Protocol-Relative (`//`) Open Redirects in Embedded SvelteKit UI
- **Locations:**
  - `ui/src/routes/consent/+page.svelte:43-52` (`denyAuthorization`)
  - `ui/src/routes/+layout.svelte:45-52` (`$effect` redirect)
  - `ui/src/routes/login/+page.svelte:23-34` (`resolveSafeNext`), `59`, `84`
- **Details:**
  1. **DOM XSS & Open Redirect in `/ui/consent`:** `ui/src/routes/consent/+page.svelte` reads `redirect_uri` directly from `page.url.searchParams` without validating against registered OIDC client metadata. Clicking **Deny** runs `const target = new URL(redirectUri); target.searchParams.set('error', 'access_denied'); window.location.href = target.toString();` (`consent/+page.svelte:48-51`). A link to `/ui/consent?client_id=x&redirect_uri=javascript:alert(document.domain)//` parses with `new URL(...)`, appends `?error=access_denied` inside the JS `//` comment, and executes arbitrary JavaScript in Vaelspire's origin upon clicking Deny. Any `https://evil.example` URL similarly causes an unvalidated open redirect.
  2. **Open Redirect via `//` or `/\` in Login & Layout:** Both `+layout.svelte:47` and `login/+page.svelte:26` accept `if (next && next.startsWith('/'))` and redirect directly without consulting `/auth/redirect-check` or rejecting `//` / `/\`. Protocol-relative paths like `?next=//evil.example` redirect browsers off-site after login (or immediately for logged-in users).
- **Impact:** Arbitrary JavaScript execution (DOM XSS) in the Vaelspire console origin (enabling session CSRF/API abuse, API key creation, admin actions) via `/ui/consent`; phishing open redirects via `/ui/login?next=//...` and `/ui/consent`.
- **Fix Recommendation:**
  - Validate `consent/+page.svelte` request parameters (`client_id`, `redirect_uri`) against the backend before rendering or redirecting, and restrict `denyAuthorization` redirects to parsed `http:`/`https:` URLs validated via `/auth/redirect-check` (or strictly relative safe paths).
  - Replace `next.startsWith('/')` in `+layout.svelte` and `login/+page.svelte` with a shared `isSafeRelativePath(next)` guard (`next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/\\')` and no control chars) or route **all** `next` values through `/auth/redirect-check`.

---

## Medium Findings

### MED-01: Plaintext Storage of Upstream OIDC `client_secret` in `vs_org_idp`
- **Locations:** `crates/vaelspire/vaelspire-app/src/org.rs:759`, `1224`; `crates/vaelspire/vaelspire-app/src/migrations.rs:249, 291, 333`
- **Details:** `create_org_idp` stores upstream OIDC `client_secret` as plaintext text in `vs_org_idp.client_secret` (`org.rs:759`), and `sso_callback` reads it back in plaintext (`org.rs:1224`), contrary to Vaelspire's own AEAD (`aes-gcm`) encryption standard (`docs/laravel-rust-audit.md`).
- **Impact:** Database read access, SQL backups, or snapshot leaks expose all tenant upstream IdP client secrets in cleartext.
- **Fix Recommendation:** Encrypt `client_secret` at rest using AES-256-GCM with a domain-separated key derived from `digest_key` (or dedicated KEK), zeroize plaintext secret buffers, and store versioned `nonce || ciphertext` blobs.

### MED-02: Untrusted Proxy Header Parsing (`X-Forwarded-For` Leftmost Trust, Fail-Open Empty CIDR List) & Broken Anomaly IP Detection
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/security.rs:155-186` (`extract_client_ip`), `270-308` (`AnomalyDetector`)
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:326-332` (`check_and_record_session_anomaly`)
- **Details:**
  1. `extract_client_ip` skips CIDR verification entirely when `trusted_proxies.is_empty()` (`security.rs:164`), failing open to client-supplied headers if an operator sets `VAELSPIRE_TRUSTED_PROXIES=""` while configuring `ip_source != Direct`.
  2. For `IpSource::XForwardedFor`, `extract_client_ip` takes the **first** (leftmost) IP (`s.split(',').next()` at `security.rs:176`), which is client-spoofable unless edge proxies strip incoming `X-Forwarded-For` headers rather than appending.
  3. `proxy.rs:326` calls `extract_client_ip(None, ...)` (`peer_ip = None`). Because `trusted_proxies` defaults to `default_loopback_cidrs()` (non-empty), `let peer = peer_ip?;` (`security.rs:165`) always returns `None`, disabling IP extraction for `NewDeviceOrIp` anomaly detection and anomaly alerts.
  4. `AnomalyDetector::record_failure` (`security.rs:270`) is never called from sign-in handlers, and `AnomalyDetector` clears its entire state maps at 10k / 50k entries (`security.rs:275, 302`).
- **Impact:** Spoofed IP attribution in anomaly alerts; non-functional `PasswordSpray` / subnet `NewDeviceOrIp` anomaly detection; global detector state wipe under spray/rotation floods.
- **Fix Recommendation:**
  - Fail closed to `peer_ip` when `trusted_proxies` is empty for non-`Direct` sources; parse `X-Forwarded-For` right-to-left skipping trusted proxy CIDRs.
  - Pass the actual TCP peer `SocketAddr` into `extract_client_ip` in `proxy.rs:326`, wire `record_failure` into sign-in failures, and evict oldest entries (LRU/TTL) instead of clearing whole maps.

### MED-03: Organization Policy (`email_policy`, `session_*`, `break_glass_enabled`) Not Enforced on Core `/sign-up` & `/sign-in`
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/routes.rs:112-114` (`mount_auth`)
  - `crates/vaelspire/vaelspire-app/src/org.rs:346-417` (`update_org_policy`), `1005, 1021` (`discover_home_realm`)
- **Details:** `vs_org_policy` allows admins to configure `business_domains_only` / `verified_domains_only`, custom session timeouts, and `break_glass_enabled = false`. However, `/sign-up` and `/sign-in` are delegated directly to `vaelx_laravel_auth::register_routes` (`routes.rs:113`) without middleware enforcing `vs_org_policy`: users can register with `gmail.com` on `/sign-up` even under `verified_domains_only`, and local password login still works when `break_glass_enabled = false`.
- **Impact:** Security policy controls configured in the Org Portal (`email_policy`, `break_glass_enabled`, per-org session timeouts) are purely advisory for core `/sign-up` and `/sign-in` endpoints.
- **Fix Recommendation:** Attach middleware/hooks around `mount_auth` `/sign-up` and `/sign-in` to enforce `vs_org_policy.email_policy` (against `vs_org_domain` verified domains) and `break_glass_enabled` (while permitting designated break-glass admin fallback), and apply org session policy on session issuance.

### MED-04: Incomplete Rate-Limiting Coverage Across Auth, OIDC, SSO, and Outpost Endpoints
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/lib.rs:119-135, 219-236` (`AuthMutationThrottle`)
  - `crates/vaelspire/vaelspire-app/src/routes.rs:137-150, 174-181, 195, 221-222, 264, 275`
- **Details:** `AuthMutationThrottle` only wraps `POST /sign-in` and `POST /sign-up`. Sensitive and resource-intensive endpoints—including `/password/change`, `/passkey/login/*`, `/api-keys`, `/oauth2/authorize`, `/oauth2/introspect`, `/oauth2/revoke`, `/auth/discover`, `/auth/sso/{idp_id}/start` (which triggers outbound OIDC discovery HTTP requests), `/saml/sso`, and `/outpost/{slug}`—have no rate limiting.
- **Impact:** Susceptibility to credential stuffing on passkey/password-change/client-secret endpoints, email/domain enumeration on `/auth/discover`, and outbound HTTP/CPU amplification via unthrottled `/auth/sso/*/start` and `/outpost/*`.
- **Fix Recommendation:** Apply appropriate `VaelThrottle` buckets to `/password/change`, `/passkey/*`, `/oauth2/authorize`, `/oauth2/introspect`, `/oauth2/revoke`, `/auth/discover`, `/auth/sso/*`, `/saml/sso`, and `/outpost/*`.

### MED-05: Missing Clickjacking & Browser Security Headers on Embedded UI & HTML Responses
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/routes.rs:613-644` (`ui_index`, `ui_asset`, `serve_embedded_file`)
  - `crates/vaelspire/vaelspire-app/src/saml.rs:306-319` (`saml_sso` HTML POST page)
- **Details:** Neither `serve_embedded_file` nor `saml_sso` sets `X-Frame-Options: DENY`, `Content-Security-Policy` (including `frame-ancestors 'none'` and strict `script-src`), `X-Content-Type-Options: nosniff`, or `Referrer-Policy`.
- **Impact:** `/ui/consent`, `/ui/admin`, `/ui/account`, and `/ui/org` can be framed by malicious sites for clickjacking (especially dangerous around single-click OAuth consent and account actions).
- **Fix Recommendation:** Add a security-headers middleware (or header set in `serve_embedded_file` and HTML responses) emitting `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'` (adapting inline script/hash for SAML auto-POST or using external/CSP-hashed script), `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer` (especially on OAuth/SAML flows).

### MED-06: OIDC Multi-Tenant Header Mismatch in `/oauth2/userinfo`, Ignored `require_pkce` Toggle, & Silent Client Persistence Error
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/oidc_http.rs:543-579` (`oidc_userinfo`)
  - `crates/vaelspire/vaelspire-app/src/oidc_http.rs:701-712, 735-775` (`CreateOidcClientBody`, `admin_create_oidc_client`)
  - `ui/src/routes/admin/+page.svelte:48, 91-103, 329-332`
- **Details:**
  1. `oidc_userinfo` (`oidc_http.rs:549-567`) resolves `auth.tenant_id()` from incoming request headers (`Host` / `VAELSPIRE_TENANT_HEADER`) rather than `info.tenant_id` from the validated access token (unlike `proxy.rs:402-406`). A caller presenting a valid token for Tenant A with Tenant B's tenant header queries RBAC roles/groups in Tenant B.
  2. `ui/src/routes/admin/+page.svelte:329-332` exposes a "Require PKCE S256" toggle (`requirePkce`), but `handleCreateClient` (`admin/+page.svelte:91-103`) does not send `require_pkce`, and `CreateOidcClientBody` (`oidc_http.rs:702-712`) has no `require_pkce` field (silently ignoring `require_pkce` in JSON bodies such as `live_databases.rs:59`).
  3. `admin_create_oidc_client` (`oidc_http.rs:762`) ignores database persistence errors (`let _ = persist_oidc_client(...)`), causing clients to live only in memory and vanish on restart.
  4. Note also: `/oauth2/introspect` and `/oauth2/revoke` (`oidc_http.rs:590-641`) rely on `vaelx_auth_oidc::authenticate_client`; verify upstream whether unauthenticated public clients (`confidential: false`) are blocked from introspecting arbitrary tokens.
- **Impact:** Cross-tenant RBAC claim leakage in `/oauth2/userinfo` when multi-tenant header/host routing is enabled; misleading PKCE configuration UX and silent OIDC client loss on restart.
- **Fix Recommendation:**
  - Derive the tenant ID in `oidc_userinfo` from `info.tenant_id` (not request headers) before calling `resolve_effective_access`.
  - Wire `require_pkce` explicitly through `CreateOidcClientBody` and `admin/+page.svelte` (defaulting to `true`, and enforcing PKCE S256 for public clients), and propagate persistence errors from `persist_oidc_client`.

### MED-07: Root Container Execution, Unpinned Base Images/Packages, & Exposed Internal Vaelspire Port in Docker Assets
- **Locations:**
  - `Dockerfile:1-12`
  - `deploy/docker/Dockerfile.vaelspire:1-15`
  - `deploy/docker/Dockerfile.api-app:1-12`
  - `deploy/docker/demo-app/Dockerfile:1-7`
  - `deploy/docker/docker-compose.yml:6-24, 78-79, 90, 108`
- **Details:**
  1. Root `Dockerfile` and `deploy/docker/demo-app/Dockerfile` have no `USER` instruction, running processes as `UID 0 (root)` inside the container.
  2. All Dockerfiles and Compose services use mutable tags (`registry.fedoraproject.org/fedora:45`, `python:3.12-alpine`, `caddy:2-alpine`, `traefik:v3.3`) with no `@sha256:` digest pins and unpinned `dnf install` packages.
  3. `Dockerfile` copies a pre-built host binary `target/release/vaelspire` without a multi-stage reproducible build or CA certificate package.
  4. `deploy/docker/docker-compose.yml:22-23` publishes `18082:8080` directly on `0.0.0.0`, bypassing Caddy/Traefik so external callers can hit `/forward-auth` directly with spoofed `X-Forwarded-*` headers (`VAELSPIRE_TRUSTED_PROXIES` trusts all RFC1918 networks and `VAELSPIRE_COOKIE_SECURE` is `"false"`).
- **Impact:** Larger container compromise blast radius (UID 0), non-reproducible/unverified base image pulls, and forward-auth header spoofing against directly exposed port `18082`.
- **Fix Recommendation:**
  - Add a dedicated non-root `USER` (e.g. `10001:10001`) to root `Dockerfile` and `demo-app/Dockerfile`, install `ca-certificates`, and consider multi-stage builds.
  - Pin base images in Dockerfiles and Compose files to immutable `@sha256:...` digests.
  - Do not publish Vaelspire (`8080`) or `api-app` (`8090`) directly to public interfaces behind a reverse proxy (or bind `127.0.0.1` in local dev Compose), and narrow `VAELSPIRE_TRUSTED_PROXIES` to the actual proxy subnet/IPs.

### MED-08: GitHub Actions CI Supply-Chain Risks (Unpinned Action Tags/`@stable`, Missing `permissions:`, Silent `cargo-deny` Skip, Lockfile Mismatch)
- **Locations:**
  - `.github/workflows/ci.yml:17, 25, 28, 32, 66-69, 76, 90, 106, 114, 123-124, 155, 159, 163-164, 170, 176`
  - `deny.toml:33`
- **Details:**
  1. `.github/workflows/ci.yml` defines no `permissions:` block at workflow or job scope (inheriting repository default `GITHUB_TOKEN` permissions).
  2. Every Action uses mutable branch/major tags instead of 40-char commit SHAs: `actions/checkout@v4`, `dtolnay/rust-toolchain@stable`, `Swatinem/rust-cache@v2`, `actions/setup-node@v4`.
  3. `cargo install --locked cargo-deny || true` (`ci.yml:25`) followed by `if command -v cargo-deny ... cargo deny check` (`ci.yml:67-69`) silently skips all vulnerability, license, and source checks if installation fails.
  4. `deny.toml:33` sets `wildcards = "allow"`.
  5. `ui-e2e` runs `npm ci` (`ci.yml:170`) inside `ui/`—which uses `pnpm-lock.yaml` and has **no** `package-lock.json`—and runs `npm install` (`ci.yml:176`, allowing lockfile drift and postinstall script execution) in `ui/e2e/`.
  6. CI service images (`postgres:17-alpine`, `mysql:8.4`, `mcr.microsoft.com/mssql/server:2022-latest`) are unpinned tags.
- **Impact:** Supply-chain exposure to upstream Action tag hijacking, excessive `GITHUB_TOKEN` scope, silent vulnerability-scan skips, and unverified JS dependency resolution.
- **Fix Recommendation:**
  - Add top-level `permissions: contents: read` in `.github/workflows/ci.yml`.
  - Pin all GitHub Actions and service Docker images to full commit SHAs / SHA256 digests.
  - Remove `|| true` and make `cargo deny check` a mandatory failing gate; set `wildcards = "deny"` in `deny.toml`.
  - Use `pnpm/action-setup` + `pnpm install --frozen-lockfile --ignore-scripts` in `ui/`, and `npm ci --ignore-scripts` in `ui/e2e/`.

### MED-09: Unbounded `offset` Integer Formatting & Potential DoS in GDPR Audit Export
- **Locations:** `crates/vaelspire/vaelspire-app/src/gdpr.rs:168-197, 233-240` (`load_paged_audit_events`, `export_own_account`)
- **Details:** `export_own_account` parses `offset` as `u64` without an upper clamp (unlike `limit.clamp(1, 1000)`) and formats it directly into SQL (`OFFSET {offset}` / `OFFSET {offset} ROWS`). Values above `i64::MAX` can cause signed-integer overflow errors in SQLite/PostgreSQL/MSSQL, and large offsets trigger expensive full-index scans on `auth_audit`.
- **Impact:** Authenticated user DoS / 500 error on `/account/export?offset=...`.
- **Fix Recommendation:** Clamp `offset` to a reasonable maximum (`offset.min(100_000)` or cursor-based pagination) and bind `limit`/`offset` as `i64` parameters where dialect syntax permits.

---

## Low Findings

### LOW-01: Secrets Hygiene Gaps (CLI Password Flags, Transient Un-Zeroized Buffers, Unvalidated `APP_KEY`)
- **Locations:**
  - `crates/vaelspire/vaelspire-cli/src/lib.rs:188-190, 302-304, 490-501`
  - `crates/vaelspire/vaelspire-cli/src/mgmt.rs:143, 159`
  - `crates/vaelspire/vaelspire-app/src/config.rs:730-754, 813-815`
  - `crates/vaelspire/vaelspire-app/src/org.rs:918-952`; `scim.rs:232-245`
- **Details:**
  - CLI flags `--password` and `--admin-password` expose credentials in OS process listings (`ps`) and shell history.
  - `random_keys()`, `generate_keygen_output()`, `parse_digest_key_hex()`, `create_scim_token()`, and `scim::create_user()` (`raw_pw`) leave transient key/password/token buffers as plain `Vec<u8>`/`String`/`[u8; 32]` rather than `Zeroizing<_>`.
  - `APP_KEY` (`config.rs:813-815`) accepts any arbitrary string without validating `base64:` prefix or 32-byte decoded key length.
- **Fix Recommendation:** Add `--password-stdin` / `--password-file` / interactive prompt support; wrap transient secret material in `Zeroizing<_>`; validate `APP_KEY` decodes to 32 bytes.

### LOW-02: Secret & URL Redaction Gaps in `redact_database_url` and Alert Error Reporting
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/config.rs:1267-1312` (`redact_database_url`)
  - `crates/vaelspire/vaelspire-app/src/routes.rs:599` (`admin_alerts_test`)
  - `crates/vaelspire/vaelspire-cli/src/mgmt.rs:1085` (`run_alert_action`)
- **Details:**
  - `redact_database_url` only redacts query keys named `auth_token` or `token` (not `password`, `pwd`, `secret`, `access_token`) and returns unparseable non-URL strings (such as ADO.NET `Password=...` DSNs) completely unredacted (`config.rs:1269-1271`).
  - `admin_alerts_test` and `vaelspire alert test` serialize raw sink `error` strings (`o.result.as_ref().err()`), which may include outbound webhook URLs containing embedded Slack/Discord/ntfy secret tokens.
- **Fix Recommendation:** Redact additional credential query/DSN parameters and mask unparseable connection strings containing `password`/`pwd`/`secret`/`token`; sanitize URLs/credentials before returning sink transport errors.

### LOW-03: Unauthenticated Operational & Discovery Information Disclosure
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/routes.rs:356-376` (`ready`), `478-547` (`vaelspire_discovery`, `prometheus_metrics`)
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:1090-1124` (`redirect_check`)
  - `crates/vaelspire/vaelspire-app/src/org.rs:960-1023` (`discover_home_realm`)
- **Details:**
  - `GET /metrics` exposes request/auth/anomaly counters unauthenticated; `GET /ready` and `GET /.well-known/vaelspire` expose `tenant_id`, privacy settings (`pii_log_mode`, `audit_ip_mode`, `ip_source`), configured alert sink names, and cookie names without auth.
  - `GET /auth/redirect-check` allows unauthenticated probing of internal `allowed_origins` and registered `vs_proxy_app.external_host` entries.
- **Fix Recommendation:** Gate `/.well-known/vaelspire` sensitive posture fields (alert sinks, privacy modes, cookie config) and `/metrics` behind admin auth, a dedicated scrape token, or internal-only listener/allowlist, and avoid returning `tenant_id` on unauthenticated `/ready`.

### LOW-04: Public `ext_store` SQL Helpers Lack Identifier Validation/Quoting, Naive `?` Translator, and Silent Index-0 Fallback
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/ext_store.rs:561-617` (`replace_placeholders`, `translate_sql`)
  - `crates/vaelspire/vaelspire-app/src/ext_store.rs:627-830` (`render_insert_ignore`, `exec_insert_ignore`, `render_upsert`, `render_mssql_upsert`, `exec_upsert`)
  - `crates/vaelspire/vaelspire-cli/src/mgmt.rs:820-843` (`insert_rbac_entity`)
- **Details:** All current callers pass static literal table/column identifiers and bound `Parameter` values, so no SQL injection exists today. However, `ext_store.rs` exports `pub` query builders that interpolate `table`, `columns`, `key_columns`, and `update_columns` unquoted without identifier validation; `render_mssql_upsert` (`ext_store.rs:768, 775`) silently falls back to `.unwrap_or(0)` if a column name is absent from `columns`; `replace_placeholders` replaces `?` inside string literals if any were introduced.
- **Fix Recommendation:** Assert ASCII identifier format (`[a-zA-Z_][a-zA-Z0-9_]*`) and quote identifiers per dialect (`"..."` / `` `...` `` / `[...]`), return an error instead of `.unwrap_or(0)` in `render_mssql_upsert`, and skip quoted literals in `replace_placeholders`.

### LOW-05: Non-Constant-Time Equality Checks & Synthetic Fallback Email Issuance
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/saml.rs:214` (`verify_signed_saml_response`), `242-244` (`saml_sso`)
  - `crates/vaelspire/vaelspire-app/src/oidc_http.rs:227-229` (`oidc_authorize_get`), `402-404` (`oidc_authorize_post`)
  - `crates/vaelspire/vaelspire-app/src/org.rs:321, 605`
- **Details:**
  - Digest and verification-token equality checks use standard `==` instead of constant-time `subtle::ConstantTimeEq`.
  - If `resolve_user_email` returns `None`, `saml_sso`, `oidc_authorize_get`, and `oidc_authorize_post` synthesize `{user.id}@vaelspire.local` in signed SAML assertions / OIDC user claims.
- **Fix Recommendation:** Use `subtle::ConstantTimeEq` for digest/secret comparisons; fail with an error (or omit the `email` claim when unavailable) instead of synthesizing an unowned `@vaelspire.local` email address.

### LOW-06: RBAC Org-Wide vs Per-App Role Name Ambiguity & `vaelspire-api-app` Example Cookie/CSRF Hygiene
- **Locations:**
  - `crates/vaelspire/vaelspire-app/src/proxy.rs:160-177` (`has_required_access`)
  - `examples/vaelspire-api-app/src/lib.rs:255-260` (`auth_login`)
  - `examples/vaelspire-api-app/src/client.rs:192, 432-449`
- **Details:**
  - In `has_required_access` (`proxy.rs:164-168`), an org-wide role with the same bare name as a `ProxyApp`'s `required_roles` entry satisfies an app-scoped `ProxyApp` (`app_id: Some("billing")` also accepts org-wide `"billing-admin"`).
  - In the example `vaelspire-api-app`, `auth_login` manually sets `neotales.csrf=...; Path=/; SameSite=Lax` without `Secure`, and `fetch_csrf_token` falls back to a static string `"vaelspire-api-app-csrf"` if `Set-Cookie` is absent.
- **Fix Recommendation:** Document or enforce strict app-prefix matching when `ProxyApp::app_id` is set; remove the static CSRF fallback in `examples/vaelspire-api-app` and mirror the upstream cookie's `Secure` attribute.

---

## Verified / Accepted Controls (Ruled Out)

- **`unsafe` Code & Unsafe Global Env Mutation:** `#![forbid(unsafe_code)]` is enforced via `[workspace.lints.rust]` (`Cargo.toml:51`) and crate roots (`vaelspire-app/src/lib.rs:1`, `vaelspire-cli/src/main.rs:1`, `vaelspire-cli/src/lib.rs:1`, `vaelspire-api-app/src/lib.rs:1`). Config loads safely via `neotales-config` and `Application::configure().replace_env(...)` (`config.rs:1226`), avoiding `laravel-rust`'s unsafe `dotenv::export` and disabling `laravel-rust`'s `database` feature (`Cargo.toml:18`).
- **SQL Value Parameterization:** All HTTP/CLI queries across `oidc_http.rs`, `org.rs`, `proxy.rs`, `rbac.rs`, `scim.rs`, `gdpr.rs`, and `mgmt.rs` bind user inputs through typed `neotales_dbapi::Parameter` values (`id_param`, `text_param`, `opt_text_param`, `bytes_param`, `i64_param`).
- **SvelteKit Template Escaping & Embedded Asset Lookup:** None of the Svelte components in `ui/src/` (or `examples/vaelspire-api-app/src/ui.html`) use `{@html}`, `innerHTML`, `outerHTML`, or `eval`. Embedded asset serving (`routes.rs:629`) resolves keys from compile-time `rust-embed` memory rather than filesystem paths, preventing directory traversal.
- **SAML Key Domain Separation:** `derive_saml_signing_key` (`saml.rs:46-52`) derives the Ed25519 signing seed via SHA-256 with a domain prefix (`b"vaelspire-saml-ed25519-v1:" || digest_key`) rather than reusing raw digest keys.
- **CI Workflow Expression Safety:** `.github/workflows/ci.yml` contains no `${{ github.event.* }}` interpolations inside `run:` shell commands, preventing PR-title/branch-name command injection.

---

## Not Audited / External Boundaries

- **Upstream Workspace Crates (`crates.io`):** `vaelx-auth`, `vaelx-auth-core`, `vaelx-auth-oidc`, `vaelx-auth-verify`, `vaelx-laravel-auth`, `vaelx-laravel-resilience`, `vaelx-laravel-dbapi`, `neotales-*`, and `laravel-rust` reside outside `/home/dev/work/vaelspire`. OIDC PKCE `S256` enforcement, authorization code single-use/replay invalidation, refresh token rotation, Argon2id parameters, MFA/WebAuthn verification, and `vaelx-laravel-auth` internal CSRF/cookie flags (`HttpOnly`/`SameSite`) rely on those external crates and were not audited at source level here.
- **Dynamic Verification & Advisory Databases:** Due to `run_command` failing on the host runner binary during this session, `cargo test --workspace`, `cargo deny check` (CVE advisory check against `Cargo.lock`), `pnpm audit` / `npm audit`, and container runtime tests were not executed.
