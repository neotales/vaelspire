# Upstream Social & OIDC Login Providers: Setup Costs, Protocol Quirks, and Automated Testing Architecture

**Date:** 2026-12-07  
**Target Codebase:** `/home/dev/work/vaelspire/crates/vaelspire/vaelspire-app/` (`org.rs`, `routes.rs`, `state.rs`, `migrations.rs`, `config.rs`)  
**Scope:** Current-state audit of Vaelspire upstream SSO, 2025/2026 cost/verification/rate-limit/protocol research for 10 social/enterprise identity providers, and a safe, zero-flakiness, TOS-compliant 3-layer automated testing architecture.

---

## 1. Executive Summary & Current Vaelspire Upstream SSO Audit

> **Product Requirement Note (2026-12-08):** Vaelspire's upcoming social / upstream OAuth 2.0 roadmap MUST support **GitHub** and **X (Twitter)** at the very least as built-in pure OAuth 2.0 presets alongside standard OIDC discovery providers (`Google`, `GitLab`, `Entra ID`, `Okta`, etc.). Specifically, that requires:
> - **GitHub:** pure OAuth 2.0 authorization/token endpoints (no discovery doc / `id_token`), `Accept: application/json` header negotiation, and `GET /user/emails` (`user:email`) filtering for `primary == true && verified == true` + stringified integer `id` binding.
> - **X (Twitter):** pure OAuth 2.0 + mandatory PKCE `S256`, `Authorization: Basic` confidential client auth (no duplicate `client_id` in POST body), and `GET /2/users/me?user.fields=confirmed_email` (fail-closed if unverified/omitted), plus optional mock/paid integration gating noted in Section 4.

Vaelspire already exposes self-service organization IdP configuration and upstream OIDC SSO endpoints in [`crates/vaelspire/vaelspire-app/src/org.rs`](../../crates/vaelspire/vaelspire-app/src/org.rs) and [`routes.rs`](../../crates/vaelspire/vaelspire-app/src/routes.rs). However, an inspection of the current implementation reveals **seven structural and security gaps** that work against a simple OIDC mock but will fail or create account-takeover vulnerabilities against real-world social and enterprise providers.

### 1.1 Observed Current Implementation (`vaelspire-app`)

- **Database Schema ([`migrations.rs#L242-L256`](../../crates/vaelspire/vaelspire-app/src/migrations.rs#L242-L256)):** `vs_org_idp` stores `id`, `tenant_id`, `name`, `protocol` (`"oidc"` or `"saml"`), `issuer_url`, `client_id`, `client_secret` (stored as plain `TEXT`/`VARCHAR`/`NVARCHAR`), `metadata_xml`, `jit_provisioning`, `default_role`, `group_claim`, `enabled`, and `created_at`.
  - No columns exist for provider driver/preset (`google`, `github`, `microsoft`, `apple`, `discord`, `gitlab`, `x`, `meta`, `linkedin`, `slack`), explicit OAuth2 endpoint overrides, custom `scopes`, `response_mode` (`query` vs `form_post`), token client-authentication method (`client_secret_post`, `client_secret_basic`, `client_secret_jwt`, `none`), or Apple key material (`team_id`, `key_id`).
  - There is no federated identity link table (`(tenant_id, idp_id, external_sub) -> user_id`).
- **Route Registration ([`routes.rs#L263-L277`](../../crates/vaelspire/vaelspire-app/src/routes.rs#L263-L277)):**
  - `GET /auth/sso/{idp_id}/start` (`org::sso_start`)
  - `GET /auth/sso/{idp_id}/callback` (`org::sso_callback`) — **only `GET` is registered**.
  - Note: `PreventRequestForgery` is removed globally in [`lib.rs#L218`](../../crates/vaelspire/vaelspire-app/src/lib.rs#L218), which avoids Laravel `419` errors on callbacks, but `routes.rs` still returns `405 Method Not Allowed` for `POST` `form_post` callbacks.
- **Discovery & Health Check ([`org.rs#L797-L855`](../../crates/vaelspire/vaelspire-app/src/org.rs#L797-L855), [`org.rs#L1131-L1174`](../../crates/vaelspire/vaelspire-app/src/org.rs#L1131-L1174)):**
  - `test_org_idp` only checks that `issuer_url` begins with `https://` or `http://127.0.0.1` and `client_id` is non-empty; it performs no HTTP discovery or JWKS check.
  - `fetch_upstream_oidc_endpoints` unconditionally fetches `{issuer_url}/.well-known/openid-configuration` on every `/start` request, extracts `authorization_endpoint`, `token_endpoint`, and `userinfo_endpoint`, and drops `jwks_uri` and `issuer`.
- **SSO Start ([`org.rs#L1025-L1129`](../../crates/vaelspire/vaelspire-app/src/org.rs#L1025-L1129), [`state.rs#L20-L31`](../../crates/vaelspire/vaelspire-app/src/state.rs#L20-L31)):**
  - Generates 24-byte `state` and PKCE `S256` (`code_verifier`, `code_challenge`).
  - Hardcodes `scope=openid email profile` and unconditionally attaches `code_challenge` + `code_challenge_method=S256`.
  - **Does not generate or store an OIDC `nonce`**. `PendingSsoState` (`state.rs`) only holds `idp_id`, `code_verifier`, `token_endpoint`, `userinfo_endpoint`, and `expires_at` (600s TTL in an in-memory `Mutex<HashMap>`).
- **SSO Callback & User Resolution ([`org.rs#L1176-L1393`](../../crates/vaelspire/vaelspire-app/src/org.rs#L1176-L1393)):**
  - `exchange_sso_code_for_email` sends `client_secret` solely in the `application/x-www-form-urlencoded` body (`client_secret_post`) without `Accept: application/json`, without HTTP Basic Auth (`client_secret_basic`), and without dynamic `ES256` JWT generation.
  - Uses `client.send_with_idempotency(tok_req, true)` (`org.rs#L1306`), which can retry a single-use authorization code exchange after an ambiguous drop and hit `invalid_grant` if the first attempt already committed upstream.
  - **Completely ignores `tok_json["id_token"]`:** Performs zero JWKS signature verification (`RS256` / `ES256` / `EdDSA`), no `alg=none` rejection, and no `iss`, `aud`, `exp`, `nonce`, or `tid` validation. Notice [`crates/vaelspire/vaelspire-app/Cargo.toml`](../../crates/vaelspire/vaelspire-app/Cargo.toml) currently depends on `ed25519-dalek` and `vaelx-auth-verify` (Ed25519 for Vaelspire's own tokens), with no RSA/P-256 JWS library yet.
  - **Unconditionally calls `GET userinfo_endpoint` and trusts `ui_json["email"]` without checking `email_verified` / `verified`:** This is a critical account-takeover risk if an upstream provider returns an unverified email that matches an existing local user.
  - `jit_find_or_provision` (`org.rs#L1366-L1393`) looks up users solely by `email` (`auth.store().find_user(...)`) and does not yet apply `vs_org_idp.default_role` or `group_claim`.

### 1.2 Summary of Blocking Gaps

| # | Gap in Current `org.rs` / `routes.rs` | Impacted Providers | Security / Functional Consequence |
| :--- | :--- | :--- | :--- |
| 1 | No `id_token` / JWKS verification (`RS256`, `ES256`, `EdDSA`) | Google, Microsoft, Apple, Discord (OIDC), GitLab, LinkedIn, Slack, Meta Limited Login | Unable to verify signed identity assertions; no `nonce`/`iss`/`aud`/`exp`/`tid` checks |
| 2 | No `email_verified` / `verified` / `xms_edov` check | All 10 providers | Unverified upstream email can hijack an existing Vaelspire account via email-match JIT |
| 3 | Assumes `/.well-known/openid-configuration` + `userinfo_endpoint` | GitHub, X, Meta Classic, Apple (no userinfo) | Hard `502` failure at `/start` (pure OAuth2) or `/callback` (Apple has no userinfo) |
| 4 | `GET`-only callback route | Sign in with Apple (`response_mode=form_post`) | Apple `POST` callback returns `405 Method Not Allowed` |
| 5 | `client_secret_post` only; no `Accept: application/json`; no `ES256` JWT | X (`Basic` required), Apple (`ES256` JWT required), GitHub (`Accept: application/json`) | Token exchange fails on X, Apple, and GitHub |
| 6 | Unconditional PKCE (`S256`) + hardcoded `openid email profile` scopes | LinkedIn Web Apps (reject PKCE by default), GitHub (`user:email`), Meta (`public_profile,email`), X (`users.read users.email`) | Authorization redirect rejected upstream |
| 7 | Email-only user matching (no `(idp_id, external_sub)` link table) | Apple (first-login-only `user` + Private Relay), GitHub (private email), X (no email unless approved), all email changes | Account lockout or duplicate accounts when upstream email changes or is hidden |

---

## 2. Master Provider Matrix (2025/2026)

| Provider | Direct Cost | App Review / Verification Hurdles | Rate Limits & Sandbox | Protocol & Client Auth | Key Quirks for Vaelspire |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Google** | **$0** (`openid`, `email`, `profile`). *(CASA audit costs only apply if requesting restricted Gmail/Drive scopes.)* | *Internal* (Workspace): none. *Testing*: 100 test users, no review. *Production* (`openid email profile`): exempt from scope review; **Brand Verification** (domain + privacy policy + logo) removes unverified warning. | Dynamic new-user auth rate limits (`403 rate_limit_exceeded`). Unverified sensitive-scope cap: 100 users. Sandbox: `Testing` mode (100 emails) or Workspace `Internal`. | **OIDC** + PKCE (`S256`). `RS256` JWKS. `client_secret_post` or `basic`. | Verify `email_verified == true`. If restricting Workspace org via `hd`, validate `hd` in verified `id_token` (query param is a spoofable UX hint). 7-day refresh expiry in `Testing` only hits non-basic scopes. |
| **2. GitHub** | **$0** (OAuth App & GitHub App) | **None** for standard login. Optional verified badge / Marketplace listing requires domain verification + review ($0). | OAuth App: **2,000 token req/hr**; **5,000 API req/hr** per user (15k GHEC); max **10 active tokens**/user/app/scope. GitHub App install tokens scale >5k/hr. Sandbox: free test org + app. | **Pure OAuth2** (NO OIDC, NO `id_token`). Supports PKCE (`S256`). | Token endpoint requires **`Accept: application/json`** (else form-encoded). `/user` returns integer `id` and `email: null` when private -> must call `GET /user/emails` (`user:email` scope) and filter `primary && verified`; handle `@users.noreply.github.com`. Prefer GitHub App for expiring user tokens (8h). |
| **3. Microsoft Entra ID** | **$0** (Entra ID Free tenant & app reg). Entra External ID (CIAM): **50,000 MAU/mo free**, then ~$0.03/MAU. M365 Dev E5 sandbox now requires paid VS/Partner eligibility. | Single-tenant: none. Multi-tenant: unverified apps blocked by default in many orgs; **Publisher Verification** requires MAICPP/Partner Center (legal/DUNS), work/school tenant, DNS-verified Publisher Domain, MFA admin link. | Adaptive per-IP/tenant/app auth throttling (`429` + `Retry-After` / `AADSTS`). Sandbox: free Azure/Entra ID Free tenant or External ID free tier. | **OIDC v2.0** + PKCE (`S256`). `RS256` JWKS. `client_secret_post` or `basic`. | `/common/v2.0` discovery returns literal `"https://login.microsoftonline.com/{tenantid}/v2.0"` — must validate `iss` dynamically using `tid` claim! Personal MSA `tid` = `9188040d-6c67-4c5b-b112-36a304b66dad`. Check `xms_edov` / `verified_primary_email`; never trust `preferred_username` as verified email. |
| **4. Sign in with Apple** | **$99 USD/year** (Apple Developer Program required for Services ID, keys, domain verify). | Org enrollment requires **D-U-N-S Number** + legal entity verification; Individual requires gov ID. Web requires Services ID + domain TXT file (`apple-developer-domain-association.txt`) + SPF/DKIM for email relay. | Exact RPS unpublished; strict anti-abuse `429`. **Do not validate refresh tokens >1x/day** per user/device. Cache `/auth/keys`. No free web sandbox without $99 membership. | **OIDC-like** (`id_token` `RS256`, NO UserInfo endpoint). **Dynamic `ES256` JWT `client_secret`** (max 6-mo `exp`). | **`response_mode=form_post` (`POST`)** required when requesting `name`/`email`. `user` JSON (name) sent **only once** on very first login in POST body. `email_verified` & `is_private_email` can be **boolean OR string** (`"true"`/`"false"`). Handle `@privaterelay.appleid.com`. |
| **5. Discord** | **$0** | **None** for OAuth2/OIDC login (`identify`, `email`, `openid`). Bot verification (free via Stripe KYC) only needed at >100 guilds. | Global **50 req/sec**; dynamic per-route `X-RateLimit-*` buckets (`429` + `retry_after`). **~10,000 invalid requests/10m** triggers IP ban. Sandbox: free test app + server. | **OIDC** (`/.well-known/openid-configuration`) **and** OAuth2 (`/api/users/@me`). Supports PKCE (`S256`), `basic`, `post`, `none`. | Traditional `identify email` + `/users/@me` returns `id` (snowflake) and boolean `verified` (not `email_verified`). Requesting `openid` returns `id_token` + unlocks `/api/oauth2/userinfo`. Fail closed if `verified != true` (phone-only accounts lack verified email). |
| **6. GitLab** | **$0** (GitLab.com & Self-Managed Free tier; Minimal Access role uses 0 paid seats). | **None** (fully self-serve user/group OAuth apps). | GitLab.com authenticated API: **2,000 req/min**/user. Discovery & OAuth endpoints exempt from 60 req/hr unauthenticated IP cap. Sandbox: free GitLab.com group or Docker CE. | **Full OIDC** + PKCE (`S256`). `RS256` JWKS. `client_secret_post` or `basic`. | Configurable `issuer_url` (`gitlab.com` or self-managed domain); must verify `id_token.iss` matches configured instance. Emits `email_verified` (bool) and `groups` / `groups_direct` (maps to `OrgIdp.group_claim`). |
| **7. X (Twitter)** | **Pay-per-use credits** (Free/Basic/Pro retired). No monthly fee, **~$0.010 per `GET /2/users/me` call** (prepaid credits in `console.x.com`; 3M post-read/mo ceiling). | Self-serve project, **but** retrieving email requires enabling *"Request email from users"* (requires Privacy Policy & ToS URLs and portal approval/settings). | `GET /2/users/me`: **75 req / 15 min** per user token (`x-rate-limit-*` headers). Sandbox: prepaid pay-per-use console app (no free `/2/users/me` quota). | **Pure OAuth2 + PKCE mandatory** (NO OIDC, NO `id_token`). **Confidential apps require HTTP Basic Auth**. | Must send **`Authorization: Basic`** (not `client_secret` in POST body, and omit duplicate `client_id` from body) for Web Apps. Request `users.read users.email`, query `/2/users/me?user.fields=confirmed_email`; email lives in `data.confirmed_email` (omitted if unverified/disabled). |
| **8. Meta (Facebook)** | **$0** (Facebook Login, Limited Login, Graph API). | Serving non-role public users requires **Advanced Access**, which mandates **Meta Business Verification** (legal docs) + annual **Data Use Checkup**. `public_profile`+`email` skip screencast App Review in consumer login, NOT Business Verification. | Dynamic hourly per-app / per-user rolling limits (`429`, `X-App-Usage`). **Test Users creation disabled/restricted** in Dashboard; use Developer/Tester roles in Dev Mode. | Classic: **Pure OAuth2** (`dialog/oauth`, `graph.facebook.com/.../access_token`, `/me`). Limited Login (iOS): **OIDC** (`RS256` JWKS). | Classic `/me?fields=id,name,email` returns **no `email_verified` field** and omits `email` for phone-only / opt-out users. *Facebook Login for Business* forbids requesting `email`+`public_profile` alone. User `id` is app-scoped. |
| **9. LinkedIn** | **$0** | App must link to a real **LinkedIn Company Page** and be verified by a Page **Super Admin**. `Sign In with LinkedIn using OIDC` is self-serve once verified; does *not* verify workplace identity. | Dynamic **24h UTC-midnight** resetting per-app & per-member limits (`429`). Sandbox: free app linked to verified Company Page + test member account. | **OIDC** (`linkedin.com/oauth/.well-known/openid-configuration`). **`client_secret_post` only** (rejects Basic Auth). **PKCE disabled on standard Web Apps**. | **Critical:** Do **not** send `code_challenge` (PKCE) on standard Web Apps unless native PKCE is whitelisted (`/oauth/native-pkce/authorization`). Send `client_id`/`client_secret` in POST body (`client_secret_post`). Validates `email_verified` (bool) and `sub` (`id_token` / `/v2/userinfo`). |
| **10. Slack** | **$0** (free dev workspaces, free apps, $0 App Directory review). | Internal / direct workspace installs: none. Public **Slack Marketplace / App Directory**: free manual security & scope-minimization review. | `openid.connect.token`: **Tier 4 (100+ req/min)** per workspace/app sliding window (`429` + `Retry-After`). Sandbox: free Slack workspaces. | **OIDC** (`slack.com/.well-known/openid-configuration`). `client_secret_post` / `basic`. | API endpoints (`openid.connect.token`, `openid.connect.userInfo`) return **HTTP 200** even on errors with **`{"ok": false, "error": "..."}`** — must check `ok == true`! Claims include `https://slack.com/user_id` & `https://slack.com/team_id`; `sub` is workspace-scoped unless Enterprise Grid. |

---

## 3. Detailed Provider Dossiers (2025/2026)

### 3.1 Google (Google Identity / OAuth 2.0 & OIDC)
- **Registration & Cost:** **$0** via Google Cloud Console for client creation and basic identity scopes (`openid`, `email`, `profile`). Note: Third-party **CASA** (Cloud Application Security Assessment) annual audit costs only apply if an external app adds *restricted* scopes (e.g., Gmail/Drive read/write) and processes data on external servers; social login using only `openid`, `email`, and `profile` is explicitly exempt from CASA and full scope review.
- **Verification & App Review:**
  - *Internal* user type (requires a Google Workspace organization): zero review or branding verification needed; restricted to Workspace org members.
  - *External* in `Testing` mode: limited to **100 explicitly allowlisted test emails**; no verification required. Refresh tokens expire in **7 days** in Testing mode *only* when non-basic scopes are requested (basic `openid`/`email`/`profile` are exempt).
  - *External* in `Production` mode: requesting only `openid`, `email`, `profile` bypasses sensitive/restricted app review, though **Brand Verification** (verifying domain ownership, privacy policy, and logo) is required to show custom app branding instead of generic consent screens. Unverified apps requesting sensitive/restricted scopes hit a **100-user lifetime cap**.
- **Rate Limits & Sandbox:** Google enforces dynamic new-user authorization rate limits (`403 rate_limit_exceeded` on sharp spikes, increasable via Cloud Console quota request) and per-client token caps (e.g., 50 active refresh tokens per user/client). Free testing uses an External app in `Testing` mode (up to 100 accounts).
- **Protocol Quirks:**
  - Discovery: `https://accounts.google.com/.well-known/openid-configuration` (authorize `https://accounts.google.com/o/oauth2/v2/auth`, token `https://oauth2.googleapis.com/token`, userinfo `https://openidconnect.googleapis.com/v1/userinfo`, JWKS `https://www.googleapis.com/oauth2/v3/certs`).
  - **Mandatory checks:** Verify `email_verified == true` and bind accounts to immutable `sub` (not email). If an enterprise policy restricts login to a Google Workspace domain via `?hd=example.com`, **Vaelspire MUST verify the `hd` claim inside the cryptographically verified `id_token`** — query-string `hd=` is purely a UI hint and trivial to strip. Consumer `@gmail.com`/`@googlemail.com` accounts omit `hd`.
- **Sources:** Google Identity OIDC documentation & Google Cloud OAuth Verification Help Center (`support.google.com/cloud`, `developers.google.com/identity`) — vendor documentation (retrieved via web search).

### 3.2 GitHub (OAuth App vs. GitHub App)
- **Registration & Cost:** **$0** for creating both GitHub OAuth Apps and GitHub Apps; no API usage fees.
- **Verification & App Review:** None required for public login. Optional GitHub App Verification (blue badge) and GitHub Marketplace listing require domain ownership verification and security/listing review ($0).
- **Rate Limits & Sandbox:**
  - **OAuth Apps:** Strict cap of **2,000 access token requests/hour** per app; **5,000 API requests/hour** per user token (15,000 req/hr for GitHub Enterprise Cloud org-owned/approved apps); **10 active tokens** max per user/app/scope; **10 logins/hour** for the same user forces a fresh consent screen.
  - **GitHub Apps:** User access tokens draw from **5,000 req/hr** (15k GHEC), while installation tokens scale dynamically above 5,000 req/hr based on repository/user count.
  - Sandbox: Free GitHub organization + test OAuth App / GitHub App.
- **Protocol Quirks:**
  - **Pure OAuth 2.0 (NOT OIDC):** No `/.well-known/openid-configuration`, no `id_token`, no JWKS, no `nonce`.
  - Endpoints: `https://github.com/login/oauth/authorize`, `https://github.com/login/oauth/access_token`, `https://api.github.com/user`, `https://api.github.com/user/emails`.
  - **JSON negotiation:** `POST /login/oauth/access_token` returns `application/x-www-form-urlencoded` unless **`Accept: application/json`** is sent!
  - **PKCE:** GitHub supports `code_challenge` + `code_challenge_method=S256` (`plain` rejected) for both OAuth Apps and GitHub Apps.
  - **Private email & integer ID quirk:** `GET /user` returns integer `id` (not string `sub`) and `email: null` when users hide their public profile email. Vaelspire must request `user:email` (OAuth App) or `Email addresses: Read` (GitHub App) and call `GET /user/emails`, filtering strictly for **`primary == true && verified == true`**. Users enabling "Keep my email addresses private" have a verified primary email ending in `@users.noreply.github.com` (note for `EmailPolicy::BusinessDomainsOnly` / `VerifiedDomainsOnly`).
  - **OAuth App vs. GitHub App guidance:** Prefer **GitHub Apps** for new integrations when optional **8-hour expiring user tokens + 6-month refresh tokens** and minimal user permissions (without coarse repo scopes) are desired; support OAuth Apps for simple self-hosted/customer-configured GitHub apps.
- **Sources:** GitHub Docs (`docs.github.com/en/apps/oauth-apps`, `creating-github-apps`, `rest/users/emails`) — vendor documentation (retrieved via web search).

### 3.3 Microsoft Entra ID (formerly Azure AD)
- **Registration & Cost:** **$0** for Microsoft Entra ID App Registrations in a free Entra ID tenant. **Microsoft Entra External ID** (CIAM) provides **50,000 MAU/month free** (~$0.03/MAU thereafter; SMS/phone MFA add-ons billed separately). **Important 2024–2026 change:** The **Microsoft 365 Developer Program** instant E5 sandbox (25 licenses) is no longer freely open to arbitrary personal accounts — eligibility now requires a qualifying paid Visual Studio Pro/Enterprise subscription, ISV Success, Microsoft AI Cloud Partner Program (MAICPP), or Premier/Unified Support. Teams without those should use a **free Azure / Microsoft Entra ID Free** tenant ($0).
- **Verification & App Review:**
  - Single-tenant apps require zero review.
  - Multi-tenant apps: since Nov 2020, unverified multi-tenant apps show an `"unverified"` consent warning and are blocked by default under enterprise Risk-based Step-up Consent or strict User Consent policies. **Publisher Verification** requires an active **MAICPP (Partner Center)** account (business identity vetting / DUNS/legal profile), registration inside a work/school tenant (not personal MSA), a DNS-verified **Publisher Domain** matching the Partner Center legal domain, and MFA-verified admin linkage.
- **Rate Limits & Sandbox:** Adaptive per-IP, per-tenant, and per-app authentication throttling (`429` with `Retry-After` / `AADSTS` error codes); Graph `/me` follows Microsoft Graph resource throttling. Free sandbox: Entra ID Free tenant or Entra External ID 50k MAU free tier.
- **Protocol Quirks:**
  - Discovery (`common`): `https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration` (or `/organizations/v2.0`, `/consumers/v2.0`, or `/{tenant_id}/v2.0`).
  - **Dynamic `iss` + `tid` validation quirk:** Multi-tenant v2.0 discovery literally returns `"issuer": "https://login.microsoftonline.com/{tenantid}/v2.0"`. Comparing `id_token.iss == discovery.issuer` literally fails every login. Vaelspire must extract `tid` from the verified token and verify `iss == format!("https://login.microsoftonline.com/{tid}/v2.0")`.
  - **Personal MSA GUID:** Consumer Microsoft accounts carry `tid = "9188040d-6c67-4c5b-b112-36a304b66dad"`. Never infer tenant authorization from email domain — always check `tid` against an explicit tenant allowlist when restricting enterprise access!
  - **`email` & `xms_edov` verification quirk:** Entra ID may omit `email` and return `preferred_username` / `upn`, which is **not guaranteed** to be a verified or routable email. Even when `email` is present (e.g., B2B guests or unverified tenant domains), verify optional claim **`xms_edov`** (`true` = Email Domain Owner Verified) or `verified_primary_email` before auto-linking accounts by email!
- **Sources:** Microsoft Learn (`learn.microsoft.com/entra/identity-platform`, M365 Dev Program FAQ, Entra External ID pricing) — vendor documentation (retrieved via web search).

### 3.4 Sign in with Apple
- **Registration & Cost:** **$99 USD/year** mandatory **Apple Developer Program** membership to create App IDs, Services IDs, Sign in with Apple keys (`.p8`), and verify web return URLs/domains. There is no free production/web tier.
- **Verification & App Review:**
  - Organization accounts require a valid **D-U-N-S Number** (Dun & Bradstreet) and legal entity verification; Individual accounts require government ID verification.
  - Web flows require creating a **Services ID**, verifying domain ownership via `https://<domain>/.well-known/apple-developer-domain-association.txt`, and registering outbound mail domains + **SPF/DKIM** records if emailing `@privaterelay.appleid.com` addresses. App Store review applies only when distributing native iOS/macOS apps (Guideline 4.8).
- **Rate Limits & Sandbox:** Apple does not publish numeric RPS ceilings for `appleid.apple.com/auth/*`, but applies strict anti-abuse `429` throttling and explicitly warns developers **not to validate refresh tokens more than once per day per user/device**. Public JWKS at `https://appleid.apple.com/auth/keys` must be cached per HTTP `Cache-Control`. Testing requires a paid $99/yr Developer account, 2FA-enabled Apple ID, and public HTTPS domain (no local/free web sandbox).
- **Protocol Quirks:**
  - **No UserInfo endpoint:** All verified claims come from the `RS256` `id_token` (signed by `https://appleid.apple.com/auth/keys`, `iss: https://appleid.apple.com`, `aud: <SERVICES_ID>`).
  - **`response_mode=form_post` mandatory for `name`/`email` scopes:** Apple sends an `application/x-www-form-urlencoded` **`POST`** request to `redirect_uri` containing `code`, `state`, optional `id_token`, and optional `user`. (Current `routes.rs` only handles `GET`!)
  - **First-login-only `user` JSON object:** Name (`{"name":{"firstName":"...","lastName":"..."},"email":"..."}`) is delivered **only on the user's very first authorization** in the `user` POST field — never in `id_token` and never on subsequent logins. Vaelspire must capture and persist it immediately on first login.
  - **Dynamic `ES256` JWT `client_secret`:** Apple rejects static secrets; Vaelspire must sign a JWT (`alg: ES256`, header `kid`, payload `iss: TEAM_ID`, `sub: SERVICES_ID`, `aud: https://appleid.apple.com`, `iat`, `exp` <= 6 months) with the downloaded `.p8` P-256 private key for `POST https://appleid.apple.com/auth/token`.
  - **`email_verified` & `is_private_email` type quirk:** Apple may return `email_verified` and `is_private_email` as **booleans** (`true`/`false`) **or strings** (`"true"`/`"false"`); deserializers must accept both!
  - **Private Email Relay (`@privaterelay.appleid.com`):** Users can mask their real email; Vaelspire must key identity on `(idp_id, sub)` and decide how `EmailPolicy::BusinessDomainsOnly` / `VerifiedDomainsOnly` treats `@privaterelay.appleid.com`.
- **Sources:** Apple Developer Documentation (`developer.apple.com/documentation/sign_in_with_apple`, Enrollment / D-U-N-S docs) — vendor documentation (retrieved via web search).

### 3.5 Discord
- **Registration & Cost:** **$0** for app registration, OAuth2/OIDC login, and verification.
- **Verification & App Review:** None for social login (`identify`, `email`, `openid`). App Verification (free, identity KYC via Stripe) is only triggered when a Discord bot joins **>100 servers/guilds** or requests privileged gateway intents.
- **Rate Limits & Sandbox:** Global limit **50 requests/second**; dynamic per-route buckets via `X-RateLimit-Bucket`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` on `HTTP 429`. **Strict anti-abuse ban:** ~**10,000 invalid requests (`401`/`403`/`429`) per 10 minutes** causes temporary Cloudflare/IP bans. Free sandbox via Discord Developer Portal + test server.
- **Protocol Quirks:**
  - Discovery exists at `https://discord.com/.well-known/openid-configuration` (`issuer: https://discord.com`, authorize `https://discord.com/oauth2/authorize`, token `https://discord.com/api/oauth2/token`, userinfo `https://discord.com/api/oauth2/userinfo`). Supports `client_secret_basic`, `client_secret_post`, and PKCE (`S256`, `none` for public clients).
  - **OIDC vs. OAuth2 `/users/@me` duality:** Classic `identify email` scopes do **not** return an `id_token` and query `GET https://discord.com/api/users/@me`, which returns snowflake `id`, `username`, `global_name`, `email`, and boolean **`verified`** (not `email_verified`!). Adding `openid` scope causes `/api/oauth2/token` to issue an `id_token` and enables `/api/oauth2/userinfo`.
  - Users who registered by phone or never verified their email have `verified: false` / null `email`; Vaelspire must enforce `verified == true`.
- **Sources:** Discord Developer Docs (`discord.com/developers/docs/topics/oauth2`, `topics/rate-limits`, `openid-configuration` metadata) — vendor documentation (retrieved via web search).

### 3.6 GitLab (GitLab.com & Self-Managed)
- **Registration & Cost:** **$0** on GitLab.com and GitLab Self-Managed (included in Free tier; `Minimal Access` role on self-managed does not consume paid subscription seats).
- **Verification & App Review:** **None.** Self-serve creation in User Settings or Group Applications.
- **Rate Limits & Sandbox:** GitLab.com authenticated API limit is **2,000 requests/minute** per user (varies on specific endpoints); OIDC discovery (`/.well-known/openid-configuration`) and OAuth token endpoints are explicitly exempt from the unauthenticated 60 req/hr IP cap. Free sandbox via GitLab.com group/user app or local GitLab CE container.
- **Protocol Quirks:**
  - Full Doorkeeper OIDC implementation: `https://<host>/.well-known/openid-configuration` (`gitlab.com` or self-managed instance host).
  - Supports `openid`, `profile`, `email` scopes, PKCE (`S256`), `id_token`, and `/oauth/userinfo`.
  - **Dynamic instance issuer & group claims:** `issuer_url` is per-tenant (e.g., `https://git.corp.example`), so Vaelspire must validate `id_token.iss` matches the configured instance root. Emits `email_verified` (boolean) plus `groups` and `groups_direct` arrays, which map directly to `OrgIdp.group_claim` (`org.rs#L167`).
- **Sources:** GitLab Docs (`docs.gitlab.com/integration/openid_connect_identity_provider`, rate limits docs) — vendor documentation (retrieved via web search).

### 3.7 X (formerly Twitter)
- **Registration & Cost:** **Pay-per-use credit model** (replaced legacy Free, Basic $200/mo, and Pro $5,000/mo subscriptions). There is no fixed monthly fee or mandatory minimum spend, **but `GET /2/users/me` deducts prepaid credits at ~$0.010 per user resource returned** (rate card subject to console updates; standard pay-per-use caps at 3M post reads/mo before Enterprise). *Verify live pricing in `console.x.com` before enabling for tenants.*
- **Verification & App Review:** Self-serve Developer Console project creation, **but** retrieving email requires enabling *"Request email from users"* in User Authentication Settings (requires Privacy Policy URL and Terms of Service URL and portal eligibility).
- **Rate Limits & Sandbox:** `GET /2/users/me`: **75 requests per 15 minutes** per user token (`x-rate-limit-limit`, `x-rate-limit-remaining`, `x-rate-limit-reset`). No free live `/2/users/me` sandbox; live calls consume credit.
- **Protocol Quirks:**
  - **Pure OAuth 2.0 + PKCE mandatory (NO OIDC):** No discovery document, no `id_token`, no JWKS. Authorize at `https://x.com/i/oauth2/authorize`; token at `https://api.x.com/2/oauth2/token` (or `api.twitter.com/2/oauth2/token`).
  - **Strict `client_secret_basic` for Web Apps:** Confidential (Web) apps **MUST** pass `Authorization: Basic base64(client_id:client_secret)` and **MUST NOT** put `client_secret` (or duplicate `client_id`) in the POST form body, or X rejects the token exchange! (Current `org.rs#L1284-L1295` sends `client_secret` in the body and will fail against X.)
  - **Email scope & response shape:** Must request `users.read` + `users.email` and call `GET https://api.x.com/2/users/me?user.fields=confirmed_email`. Response nests fields under `{"data": {"id": "...", "name": "...", "username": "...", "confirmed_email": "..."}}` (omitted if no confirmed email exists).
- **Sources:** X Developer Documentation (`docs.x.com` / `developer.x.com` OAuth 2.0 & API pricing docs) — vendor documentation & developer pricing reports (retrieved via web search; exact console credit rules unverified by live account login).

### 3.8 Meta (Facebook Login / Limited Login)
- **Registration & Cost:** **$0** for Facebook Login, Limited Login, and Graph API identity lookups. (Paid Meta Verified / Meta One business subscriptions do not affect OAuth login fees.)
- **Verification & App Review:**
  - **Major operational hurdle — Business Verification required for public access:** While `public_profile` and `email` in consumer Facebook Login do not require screencast App Review, enabling **Advanced Access** (so any user outside App Admins/Developers/Testers can log in) **mandates Meta Business Verification** (legal entity documents matching Meta Business Portfolio) and an annual **Data Use Checkup**.
  - *Facebook Login for Business* cannot request `email` and `public_profile` alone — it requires at least one additional business asset permission plus App Review + Access Verification.
- **Rate Limits & Sandbox:** Dynamic rolling hourly rate limits (`429` + `X-App-Usage` / `X-Business-Use-Case-Usage`). **Test Users hurdle:** Meta restricted/disabled creating new simulated Test Users in the App Dashboard, forcing developers to test in Development Mode with real accounts assigned Developer/Tester roles (which face Meta anti-bot/MFA checks).
- **Protocol Quirks:**
  - **Classic Facebook Login is pure OAuth 2.0 (NOT OIDC):** Authorize at `https://www.facebook.com/v22.0/dialog/oauth`; token exchange via `GET https://graph.facebook.com/v22.0/oauth/access_token` (supports `client_secret` or PKCE `code_verifier`); user fetch via `GET https://graph.facebook.com/me?fields=id,name,email`.
  - **No `email_verified` claim on Graph `/me`:** `/me` either omits `email` (e.g., phone-only signup or user declined permission) or returns a string `email` with no `email_verified` boolean. Because Meta confirms emails before populating `email` in most flows yet provides no explicit verification claim on `/me`, Vaelspire should require explicit email-ownership verification or strict `(idp_id, sub)` linking rather than blindly auto-merging into existing password accounts!
  - **Limited Login (iOS ATT):** Returns an `RS256` OIDC `AuthenticationToken` verified via `https://limited.facebook.com/.well-known/oauth/openid/jwks/` (cannot call Graph API).
  - User `id` is **app-scoped** per Meta App ID.
- **Sources:** Meta for Developers Docs (`developers.facebook.com/docs/facebook-login`, Access Tiers, Business Verification, Limited Login) — vendor documentation (retrieved via web search).

### 3.9 LinkedIn (Sign In with LinkedIn using OpenID Connect)
- **Registration & Cost:** **$0** (self-serve product in LinkedIn Developer Portal).
- **Verification & App Review:** Creating/activating a LinkedIn app requires linking it to an authentic **LinkedIn Company Page** and having a **Company Page Super Admin** verify the app association in the Developer Portal. Once verified, enabling *Sign In with LinkedIn using OpenID Connect* is self-serve without full Marketing API App Review. Note: Microsoft Learn explicitly states OIDC Sign In with LinkedIn does **not** verify workplace or legal identity (separate *Verified on LinkedIn API* is required for that).
- **Rate Limits & Sandbox:** Dynamic **24-hour UTC-midnight** resetting per-application and per-member daily call limits (`429`; exact numbers not globally published, visible in portal analytics). No dedicated mock tenant — test via verified Company Page + test member account.
- **Protocol Quirks:**
  - Discovery: `https://www.linkedin.com/oauth/.well-known/openid-configuration` (`issuer: https://www.linkedin.com`, authorize `https://www.linkedin.com/oauth/v2/authorization`, token `https://www.linkedin.com/oauth/v2/accessToken`, userinfo `https://api.linkedin.com/v2/userinfo`, JWKS `https://www.linkedin.com/oauth/openid/jwks`).
  - **Rejects HTTP Basic Auth:** Must pass `client_id` and `client_secret` in the POST form body (`client_secret_post`).
  - **PKCE incompatibility on Web Apps:** Standard LinkedIn confidential Web Apps do **not** accept PKCE `code_challenge` on `/oauth/v2/authorization` unless LinkedIn support explicitly enables native PKCE (`/oauth/native-pkce/authorization`) for a public/native client. **Vaelspire's unconditional PKCE in `org.rs#L1090-L1091` will break standard LinkedIn Web Apps unless PKCE is made per-provider configurable!**
  - Claims: `id_token` + `/v2/userinfo` emit `sub`, `email`, `email_verified` (boolean), `name`, `given_name`, `family_name`, `picture` (using `openid profile email` scopes; legacy `r_liteprofile` / `r_emailaddress` are deprecated).
- **Sources:** Microsoft Learn LinkedIn Docs (`learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/sign-in-with-linkedin-v2`, OAuth2 PKCE & Access Control docs) — vendor documentation (retrieved via web search).

### 3.10 Slack (Sign in with Slack / OpenID Connect)
- **Registration & Cost:** **$0** (free Slack workspaces, free Developer Portal apps, $0 Marketplace review).
- **Verification & App Review:** None for internal or direct workspace OAuth installs. Public **Slack Marketplace (App Directory)** distribution requires a free manual security and least-privilege scope review + *Manage Distribution* setup.
- **Rate Limits & Sandbox:** `openid.connect.token` is **Tier 4** (**100+ requests/minute** per workspace/app sliding minute window; `429` with `Retry-After` header). Non-marketplace data-scraping restrictions (e.g., `conversations.history`) do not restrict Sign in with Slack OIDC. Free sandbox via free Slack workspaces (`api.slack.com/apps`).
- **Protocol Quirks:**
  - Discovery: `https://slack.com/.well-known/openid-configuration` (`issuer: https://slack.com`, authorize `https://slack.com/openid/connect/authorize`, token `https://slack.com/api/openid.connect.token`, userinfo `https://slack.com/api/openid.connect.userInfo`, JWKS `https://slack.com/openid/connect/keys`).
  - **`ok: true/false` HTTP 200 envelope quirk:** Slack Web API endpoints (`/api/openid.connect.token`, `/api/openid.connect.userInfo`) return **`HTTP 200 OK`** with `{"ok": false, "error": "..."}` on many application errors. Vaelspire must check `json["ok"].as_bool() == Some(true)` before reading tokens or claims!
  - **Namespaced claims & workspace scoping:** Emits `https://slack.com/user_id` and `https://slack.com/team_id` alongside `sub`, `email`, `email_verified`. Because Slack user IDs (`U...`) are workspace-scoped (unless Enterprise Grid), identity keys should preserve `(idp_id, sub)` or `(idp_id, team_id, user_id)` when distinguishing workspaces.
- **Sources:** Slack Developer Docs (`docs.slack.dev/authentication/sign-in-with-slack`, `openid.connect.token`, `openid.connect.userInfo`, rate limits) — vendor documentation (retrieved via web search).

---

## 4. Safe, Zero-Flakiness, TOS-Compliant 3-Layer Testing Architecture

Vaelspire should split upstream social/OIDC testing into three strict layers so every PR executes deterministic security and protocol tests in milliseconds with zero network flakiness and zero TOS risk.

```text
+------------------------------------------------------------------------------+
| Layer 1 (Every PR / `cargo test --workspace`)                                |
|   In-Process Mock OIDC / OAuth2 Server (`axum` on 127.0.0.1:0)               |
|   - Real EdDSA / RS256 / ES256 JWKS, discovery, PKCE S256, state, nonce      |
|   - Negative security suite (alg=none, bad sig, iss/aud/nonce/tid mismatch,  |
|     email_verified=false|"false", code replay, cross-tenant hijack)          |
|   - Mocked provider quirks (GitHub /user/emails, Apple form_post+ES256,      |
|     Microsoft {tenantid}+xms_edov, X Basic auth, Slack ok:false, LinkedIn)   |
+------------------------------------------------------------------------------+
| Layer 2 (Every PR / Contract Suite)                                          |
|   Sanitized Golden Payload Fixtures (`tests/fixtures/social/*.json`)         |
|   - Exact wire-format deserialization & claim-normalizer tests per provider  |
|   - PII/secret log redaction tests (`client_secret`, `.p8`, `id_token`)      |
+------------------------------------------------------------------------------+
| Layer 3 (Optional Scheduled Read-Only Health + Manual Pre-Release QA)        |
|   - Automated read-only `discovery` + `jwks` schema/reachability probe       |
|     (NO credentials, NO headless browser scraping, NO CAPTCHA/MFA bypass)    |
|   - Manual QA checklist against free/sandbox developer tenants               |
+------------------------------------------------------------------------------+
```

### 4.1 Layer 1: Every PR / CI — In-Process Mock OIDC & OAuth2 Provider Harness

Because [`org.rs#L836`](../../crates/vaelspire/vaelspire-app/src/org.rs#L836) already permits `http://127.0.0.1` issuer URLs for testing and [`VaelspireBootstrapConfig::for_testing()`](../../crates/vaelspire/vaelspire-app/src/config.rs#L673) initializes an in-memory SQLite instance plus `ResilientHttpClient`, Layer 1 should spin up an in-process Axum mock upstream server bound to `127.0.0.1:0` inside `vaelspire-app` integration tests (`#![forbid(unsafe_code)]`).

#### Required Capabilities of the Mock Server
1. **Multi-Algorithm Keyring & JWKS Rotation:** Generate ephemeral test keys (`EdDSA` via `ed25519-dalek`, plus `RS256` and `ES256` once upstream JWT verification dependencies are added) and expose `/.well-known/openid-configuration` + `/.well-known/jwks.json` with `kid` support.
2. **Protocol Mode Flags (`MockProviderMode`):**
   - `StandardOidc`: enforces `state`, `nonce`, PKCE `S256`, issues signed `id_token` + `/userinfo`.
   - `GitHubOAuth2`: no discovery endpoint (`404`), token endpoint returns form-urlencoded unless `Accept: application/json`, `/user` returns integer `id` + `email: null`, `/user/emails` returns array of `{email, primary, verified}`.
   - `MicrosoftCommonV2`: discovery publishes `"issuer": "https://login.microsoftonline.com/{tenantid}/v2.0"`, `id_token` emits concrete `iss` + `tid` + `xms_edov`.
   - `AppleFormPost`: `/authorize` issues HTML auto-submitting `POST` form (`response_mode=form_post`) to `redirect_uri` with `user` JSON only on first call; `/token` validates `client_secret` is an `ES256` JWT signed by test `.p8` key; no `/userinfo`; emits `email_verified` as `"true"` / `"false"` string or bool.
   - `XOAuth2`: rejects `client_secret` in POST body (`401`), requires `Authorization: Basic`, requires `code_verifier`, returns `{"data": {"id", "username", "confirmed_email"}}` at `/2/users/me`.
   - `LinkedInOidc`: rejects `Authorization: Basic`, optionally rejects `code_challenge` to verify PKCE-disable toggle works.
   - `SlackOidc`: returns HTTP `200` with `{"ok": false, "error": "invalid_auth"}` on fault injection, and `https://slack.com/team_id` claims on success.
   - `MetaGraphOAuth2`: returns `/me?fields=id,name,email` with no `email_verified` field (and supports omitting `email` for phone-only accounts).

#### Mandatory Positive & Negative Security Test Cases (PR Gate)

| Test ID | Scenario | Expected Vaelspire Behavior |
| :--- | :--- | :--- |
| `L1-POS-01` | Standard OIDC (`RS256` / `ES256` / `EdDSA`), PKCE `S256`, valid `nonce`, `email_verified: true` | `200 OK` + session cookie; user JIT-provisioned + `(idp_id, sub)` linked; `EmailPolicy` enforced |
| `L1-SEC-01` | `id_token` header tampered to `alg: "none"` with stripped signature | **Reject (`401`/`502`)**; no session issued, no user created |
| `L1-SEC-02` | `id_token` signed with untrusted/wrong key or modified payload bytes | **Reject (`401`/`502`)** |
| `L1-SEC-03` | `id_token` `iss` mismatch (e.g., `https://evil.example`) or Microsoft `tid` != `iss` GUID | **Reject (`401`/`502`)** |
| `L1-SEC-04` | `id_token` `aud` mismatch (token issued for another client ID) | **Reject (`401`/`502`)** |
| `L1-SEC-05` | `id_token` `exp` expired beyond clock skew, or `nonce` missing/mismatched | **Reject (`401`/`502`)** |
| `L1-SEC-06` | `email_verified: false`, `email_verified: "false"`, missing claim, or Microsoft `xms_edov: false` | **Reject (`403`)**; prevent pre-existing local account takeover |
| `L1-SEC-07` | Authorization `code` replayed on second `/callback` (or `state` replayed/expired) | **Reject (`400`)**; `sso_pending` single-use state consumed on first attempt |
| `L1-SEC-08` | Cross-tenant / cross-IdP hijack: `state` from Tenant A / IdP 1 replayed on Tenant B or IdP 2 callback | **Reject (`400`/`404`)**; tenant & `idp_id` bound in `PendingSsoState` |
| `L1-SEC-09` | Open-redirect / upstream `error=access_denied&state=...` callback | Clean error handling (`400`/`403`), `state` invalidated, no panic |
| `L1-SEC-10` | `EmailPolicy::BusinessDomainsOnly` / `VerifiedDomainsOnly` violated by upstream email (incl. `@gmail.com`, `@users.noreply.github.com`, `@privaterelay.appleid.com`) | **Reject (`403`)**; no JIT user created |
| `L1-PRV-01` | GitHub quirk: `/user` `email: null`, `/user/emails` has unverified primary + verified secondary, or only unverified primary | Selects `primary && verified` only; rejects if none verified |
| `L1-PRV-02` | Apple quirk: `POST /callback` (`form_post`), `user` present on 1st login, absent on 2nd login, `ES256` `client_secret` verified | 1st login captures name & links `(idp_id, sub)`; 2nd login authenticates by `sub` without requiring `user` |
| `L1-PRV-03` | Slack quirk: HTTP `200` `{"ok": false, "error": "invalid_code"}` | Treated as upstream failure (`502`), never empty-email panic |
| `L1-PRV-04` | X quirk: Basic auth verified; LinkedIn quirk: Basic auth rejected, POST body accepted, PKCE omitted when disabled | Token exchanges succeed under exact provider rules |

#### Concrete Rust Prototype Sketch (Handoff for `junior-developer` / `developer`)

> **Note:** Per `researcher` standards, this prototype lives here in the report so implementation stays cleanly separated from research. It compiles conceptually against workspace crates (`axum 0.8.9`, `tokio`, `serde_json`, `sha2`, `base64`, `url`, `ed25519-dalek` / `jsonwebtoken` once added).

```rust
// Conceptual Layer-1 harness sketch for crates/vaelspire/vaelspire-app/tests/social_sso_mock.rs
// Uses workspace axum + tokio + sha2 + base64; add RSA/P256 test signing once upstream JWT verifier lands.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use axum::{Router, extract::{Form, Query, State}, http::{HeaderMap, StatusCode}, response::IntoResponse, routing::{get, post}, Json};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MockQuirk {
    StandardOidc,
    GitHubNoOidcPrivateEmail,
    MicrosoftCommonTenantTemplate,
    AppleFormPostEs256,
    XBasicAuthRequired,
    SlackOkFalseEnvelope,
    LinkedInRejectBasicAndPkce,
}

#[derive(Clone)]
pub struct MockIdpState {
    pub issuer: String,
    pub mode: MockQuirk,
    pub fault_alg_none: bool,
    pub fault_email_unverified: bool,
    pub expected_client_id: String,
    pub expected_client_secret: String,
    pub issued_codes: Arc<Mutex<HashMap<String, IssuedCode>>>,
}

#[derive(Clone)]
pub struct IssuedCode {
    pub code_challenge: Option<String>,
    pub nonce: Option<String>,
    pub redirect_uri: String,
    pub consumed: bool,
}

pub async fn spawn_mock_idp(mode: MockQuirk) -> (String, Arc<MockIdpState>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let state = Arc::new(MockIdpState {
        issuer: issuer.clone(),
        mode,
        fault_alg_none: false,
        fault_email_unverified: false,
        expected_client_id: "test-client".into(),
        expected_client_secret: "test-secret".into(),
        issued_codes: Arc::new(Mutex::new(HashMap::new())),
    });

    let app = Router::new()
        .route("/.well-known/openid-configuration", get(mock_discovery))
        .route("/.well-known/jwks.json", get(mock_jwks))
        .route("/authorize", get(mock_authorize))
        .route("/token", post(mock_token))
        .route("/userinfo", get(mock_userinfo))
        .route("/user", get(mock_github_user))
        .route("/user/emails", get(mock_github_emails))
        .with_state(Arc::clone(&state));

    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    (issuer, state)
}

async fn mock_discovery(State(st): State<Arc<MockIdpState>>) -> impl IntoResponse {
    if matches!(st.mode, MockQuirk::GitHubNoOidcPrivateEmail | MockQuirk::XBasicAuthRequired) {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "no oidc discovery"}))).into_response();
    }
    let issuer = match st.mode {
        MockQuirk::MicrosoftCommonTenantTemplate => format!("{}/{{tenantid}}/v2.0", st.issuer),
        _ => st.issuer.clone(),
    };
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{}/authorize", st.issuer),
        "token_endpoint": format!("{}/token", st.issuer),
        "userinfo_endpoint": if st.mode == MockQuirk::AppleFormPostEs256 { Value::Null } else { Value::String(format!("{}/userinfo", st.issuer)) },
        "jwks_uri": format!("{}/.well-known/jwks.json", st.issuer),
    })).into_response()
}

async fn mock_token(
    State(st): State<Arc<MockIdpState>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    // Enforce provider-specific client authentication rules:
    let has_basic = headers.get("authorization").and_then(|v| v.to_str().ok()).is_some_and(|s| s.starts_with("Basic "));
    if st.mode == MockQuirk::XBasicAuthRequired && (!has_basic || form.contains_key("client_secret")) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response();
    }
    if st.mode == MockQuirk::LinkedInRejectBasicAndPkce && has_basic {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_client"}))).into_response();
    }
    if st.mode == MockQuirk::SlackOkFalseEnvelope && form.get("code").map(String::as_str) == Some("bad_code") {
        return (StatusCode::OK, Json(json!({"ok": false, "error": "invalid_code"}))).into_response();
    }

    let code = form.get("code").cloned().unwrap_or_default();
    let mut guard = st.issued_codes.lock().unwrap();
    let Some(entry) = guard.get_mut(&code) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))).into_response();
    };
    if entry.consumed {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))).into_response();
    }
    if let Some(challenge) = &entry.code_challenge {
        let verifier = form.get("code_verifier").map(String::as_str).unwrap_or("");
        let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        if &computed != challenge {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))).into_response();
        }
    }
    entry.consumed = true;
    Json(json!({ "access_token": format!("mock_at_{code}"), "token_type": "Bearer" })).into_response()
}

async fn mock_jwks() -> Json<Value> { Json(json!({"keys": []})) }
async fn mock_authorize(Query(_q): Query<HashMap<String, String>>) -> StatusCode { StatusCode::OK }
async fn mock_userinfo() -> Json<Value> { Json(json!({})) }
async fn mock_github_user() -> Json<Value> { Json(json!({"id": 42, "login": "octo", "email": null})) }
async fn mock_github_emails() -> Json<Value> { Json(json!([{"email": "dev@acme.test", "primary": true, "verified": true}])) }
```

### 4.2 Layer 2: Protocol & Golden Fixtures + Contract Tests

Maintain sanitized, version-pinned wire fixtures under `crates/vaelspire/vaelspire-app/tests/fixtures/social/` (zero real secrets or PII — use RFC 2606 domains like `acme.test` and synthetic IDs).

- **Claim Normalizer Contract Suite:** Pure unit tests feeding saved JSON/form fixtures into Vaelspire's provider response normalizer:
  - `apple_first_login_form_post.txt` (`code`, `state`, `user={"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"ada@privaterelay.appleid.com"}`) + `apple_id_token_claims.json` (`email_verified: "true"`, `is_private_email: "true"`).
  - `apple_repeat_login_form_post.txt` (omits `user` entirely; relies on `sub`).
  - `github_user_private.json` (`id: 123456`, `email: null`) + `github_emails.json` (unverified primary + verified secondary + noreply variants).
  - `microsoft_common_claims.json` (`iss: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"`, `tid`, `xms_edov: true/false`, `preferred_username` without `email`).
  - `x_users_me.json` (`{"data": {"id": "...", "username": "...", "confirmed_email": "..."}}`) + `x_users_me_no_email.json`.
  - `slack_userinfo_ok_false.json` (`{"ok": false, "error": "token_revoked"}`) + `slack_userinfo_ok.json` (`https://slack.com/team_id`).
  - `discord_users_me.json` (`verified: false` vs `verified: true`) + `discord_userinfo.json`.
  - `gitlab_userinfo_groups.json` (`email_verified: true`, `groups_direct: ["eng/platform"]`).
  - `linkedin_userinfo.json` (`sub`, `email`, `email_verified: true`).
  - `meta_graph_me_with_email.json` & `meta_graph_me_no_email.json`.
- **Log & Secret Redaction Tests:** Assert that `list_org_idps`, error responses, Prometheus labels, and `PiiLogMode::Masked` / `Off` logs never leak `client_secret`, Apple `.p8` keys, `code_verifier`, `access_token`, or raw `id_token`.

### 4.3 Layer 3: Optional Live Canary / Manual QA (TOS-Compliant)

#### Why Automated Headless-Browser Login Scraping MUST NOT Run in CI
1. **Terms of Service Violations:** Provider Terms of Service and API Policies (Google, Meta, X, Microsoft, Apple) prohibit automated scraping or programmatic interaction with account login pages.
2. **Anti-Bot Defenses & CI IP Reputation:** Datacenter IP ranges (GitHub Actions, AWS, GCP) and headless browsers (`navigator.webdriver`, missing human telemetry) trigger reCAPTCHA/hCaptcha/Cloudflare Turnstile, device verification ("unusual login activity"), and mandatory MFA/passkey/selfie checks, resulting in high CI flakiness and account/IP lockouts.
3. **Rule Alignment:** Vaelspire engineering standards prohibit bypassing CAPTCHAs or anti-bot gates.

#### What CAN Run Safely as Automated Read-Only Checks (Zero Credentials)
A scheduled weekly GitHub Actions job (or manual CLI command `vaelspire doctor --check-upstream-oidc`) can safely execute **unauthenticated, read-only HTTP `GET` health checks** against public OIDC metadata and JWKS endpoints to catch upstream schema/URL/algorithm drift early:
- `https://accounts.google.com/.well-known/openid-configuration` + `jwks_uri`
- `https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration` + `jwks_uri`
- `https://appleid.apple.com/auth/keys`
- `https://discord.com/.well-known/openid-configuration` + `jwks_uri`
- `https://gitlab.com/.well-known/openid-configuration` + `jwks_uri`
- `https://www.linkedin.com/oauth/.well-known/openid-configuration` + `jwks_uri`
- `https://slack.com/.well-known/openid-configuration` + `jwks_uri`
- `https://limited.facebook.com/.well-known/oauth/openid/jwks/`

*(Verify HTTP 200, valid JSON, non-empty `keys[]`, and expected `authorization_endpoint` / `token_endpoint` / `issuer` shape — at 1 run/week or per-release, well within every provider's rate limits.)*

#### Manual Pre-Release QA Sandbox Guide
When manually verifying a release candidate with real browsers and human MFA:
- **Google:** Cloud project in `Testing` mode ($0, up to 100 whitelisted Gmail/Workspace testers) or Workspace `Internal`.
- **Microsoft:** Free **Microsoft Entra ID Free** tenant ($0 via free Azure signup) + **Entra External ID** (50k MAU free). *(Do not rely on M365 Developer E5 sandboxes unless team holds a qualifying paid VS/Partner subscription.)*
- **GitHub / GitLab / Discord / Slack:** Dedicated free test apps and test orgs/servers/workspaces ($0).
- **LinkedIn:** Requires an authentic Company Page Super Admin verification ($0).
- **Meta:** App in **Development Mode** with team members assigned Tester/Developer roles ($0; avoids disabled simulated Test Users and defers Business Verification until public launch).
- **Apple & X (Release-Blocking Manual QA Only):** Apple requires an active **$99/yr** Developer account + Services ID + verified public HTTPS callback domain; X requires a funded pay-per-use credit balance in `console.x.com` (~$0.01 per `/2/users/me` login test) and portal email toggle enabled.

---

## 5. Recommended Implementation Handoff & Crate Boundaries

Per [`AGENTS.md`](../../AGENTS.md) dependency rules:
1. **`vaelx-auth-oidc` (or new `vaelx-auth-social` crate under `vaelx-*`):** Implement framework-agnostic `UpstreamProviderPreset`, `TokenAuthMethod`, `OidcIdTokenVerifier` (`RS256` / `ES256` / `EdDSA` JWKS verification + strict `iss`/`aud`/`exp`/`nonce`/`tid` checks + `alg=none` rejection), `AppleClientSecretSigner` (`ES256` JWT), and normalized `VerifiedSocialProfile { provider_sub, email, email_verified, name, raw_groups }` — **zero dependency on `laravel-rust` or `axum`**.
2. **`vaelspire-app/src/migrations.rs`:** Add versioned schema evolution (`vaelspire_org` v2) for:
   - Encrypted `client_secret` / Apple `.p8` key storage (AEAD `aes-gcm` + `zeroize`, matching `docs/laravel-rust-audit.md`), provider preset/endpoints/auth-method/PKCE/response-mode columns on `vs_org_idp`.
   - Federated identity mapping table `vs_user_identity (id, tenant_id, idp_id, external_sub, user_id, email_at_link, created_at, UNIQUE(tenant_id, idp_id, external_sub))` so logins bind permanently to `(idp_id, sub)` after initial verified-email verification/linking.
3. **`vaelspire-app/src/routes.rs` & `org.rs`:** Register both `GET` and `POST` on `/auth/sso/{idp_id}/callback`, persist `nonce` + `tenant_id` + `expected_issuer` in `PendingSsoState` (or DB/cache store for multi-replica deployments), handle OAuth `?error=` callbacks cleanly, enforce `email_verified` / `xms_edov`, and wire `default_role` / `group_claim` into JIT provisioning.
