# Changelog

All notable changes to Vaelspire are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and Vaelspire adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.0.0-alpha.0] - 2026-12-08

### Added
- **Obsidian Forge Brand Assets & Icons:** Replaced legacy inline placeholder graphics with high-contrast dragon-spire logo PNGs, transparent cutouts, Apple touch icon, and multi-resolution `favicon.ico` / PNGs (`16x16`, `32x32`, `64x64`).
- **Modular Published Crate Architecture:** Integrated published `neotales-*` (`neotales-config`, `neotales-dbapi`, `neotales-migration`, `neotales-notification-sinks`), `vaelx-*` (`vaelx-auth-core`, `vaelx-auth`, `vaelx-auth-store-sqlite`, `vaelx-auth-verify`, `vaelx-auth-oidc`), and `vaelx-laravel-*` crates with `#![forbid(unsafe_code)]` across the workspace.
- **Playwright Browser E2E Suite:** Expanded browser E2E tests covering brand/favicon loading, runtime console hygiene, member registration & API key issuance, RBAC denial, open-redirect blocking, PKCE OIDC client registration & `POST /oauth2/authorize` consent flow, XSS `javascript:` Deny protection, and a full local `Ed25519` mock OIDC SSO browser redirect flow with DNS-over-HTTPS verification.
- **Release & Container Pipeline:** Added release workflow building signed archive tarballs with `SHA256SUMS.txt` for Linux (`x86_64`, `aarch64`) and macOS (`x86_64`, `aarch64`), plus multi-architecture `ubuntu:24.04` container images published to GHCR (`ghcr.io/neotales/vaelspire`).
- **Audit & Architecture Reviews:** Documented security hardening, performance/memory analysis, and social IdP cost & automation strategy in `docs/reviews/`.

### Security & Hardening
- **Reverse-Proxy Forward-Auth Header Stripping:** Stripped incoming spoofed `X-Vaelspire-*` and `X-Auth-*` headers before `forward_auth` in sample Caddy and Traefik configurations.
- **Fail-Closed Proxy IP & Outpost Hardening:** Failed closed to peer IP when `trusted_proxies` is empty, removed untrusted `X-Vaelspire-App-Id` routing override, added dot-segment/encoded-slash path normalization, pooled `outpost_client` with `SsrfDnsResolver`, failed closed on RBAC/DB lookup errors, stripped sensitive headers, and streamed bounded bodies (`16 MiB`).
- **Enterprise Org SSO & Domain Verification:** Encrypted `vs_org_idp.client_secret` at rest (`aes-gcm` `enc:v1:...`), reclaimed stale unverified domain claims, removed DNS TXT bypasses, allowlisted DoH resolvers with SSRF validation, bound SSO flows with `nonce` and `HttpOnly; SameSite=Lax` state cookies, and verified upstream `id_token` JWS signatures (`EdDSA`, `ES256`, `ES384`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`).
- **Default P-384 (`ES384`) OIDC/SAML Signing, Pure-Rust Passkeys & Hybrid PQ TLS:** Upgraded `vaelx-auth*` (`0.0.0-alpha.2`), defaulted OIDC (`ES384` / `P-384`) and SAML (`ecdsa-sha384` + `SHA-384`) token signing with configurable `EdDSA` / `Ed25519` rollback/rotation support, upgraded WebAuthn passkeys to pure-Rust `webauthn-rs 0.6.2` (RustCrypto with `ES256`, `ES384`, and `RS256`), enabled `aws-lc-rs` hybrid post-quantum `X25519MLKEM768` outbound TLS via `rustls`, and added March 15, 2027 P-384 TLS notes to sample Caddy and Traefik configs.
- **CSRF & Consent Redirect Hardening:** Enforced `Sec-Fetch-Site`, `Origin`/`Referer` allowlists, and `neotales.csrf` double-submit checks on cookie-authenticated mutations; constrained UI redirects via `isSafeRelativePath` and `isSafeHttpUrl` and migrated OIDC consent approval to CSRF-protected `POST /oauth2/authorize`.
- **CLI Graceful Shutdown & Lightweight Management Runtime:** Added `SIGINT`/`SIGTERM` graceful shutdown with DB pool closure on `vaelspire serve`, lightweight DB/auth runtime for `migrate`/`admin`/`user` management subcommands, and `--limit`/`--offset` pagination on `vaelspire user list`.
