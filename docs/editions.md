# Vaelspire Editions

Vaelspire is one identity platform in two weights.

**Vaelspire Core** is the MIT-licensed open-source server in this repository. It is a single
binary you run yourself. It includes the authentication standards and the baseline controls needed
to recognize, constrain, and revoke bot and AI-agent identities.

**Vaelspire Business**, **Vaelspire Enterprise**, and **Vaelspire Managed Cloud** add org-scale
governance, enterprise integrations, compliance forensics, managed threat intelligence, and hosted
operations. They do not unlock a safer protocol. Core already speaks the protocol.

- **Business / Enterprise** — self-hosted commercial licenses, including air-gapped deployment.
- **Managed Cloud** — Neotales-hosted multi-tenant service: control plane, billing, custom domains,
  geo-replication, and an SLA.

This repository is Core only. Commercial modules are not mixed into the MIT tree.

## No Security Tax / No Protocol Tax

Vaelspire Core will not charge for baseline security hygiene or for core OAuth 2.1 and MCP
interoperability.

If a control is what a careful operator expects on a single tenant, or what another implementation
needs in order to interoperate, it is in Core. That includes classifying bots, blocking them,
binding a token to a resource, proving possession, device login, token exchange with attenuated
scope, ephemeral agent sessions, and revocation.

Paid editions sell coordination and operations:

- governance campaigns and lifecycle sync with HR and ITSM systems
- multi-party approval and workload identity federation
- compliance-oriented forensics and policy packs
- managed reputation feeds
- hosted multi-tenant operations, quotas, and SLAs

A dangerous feature may be **off by default**. That is an operator safety gate, not a license
check. Dynamic Client Registration is the example: it ships in Core, and it stays disabled until
you enable it.

## What Core includes

### Bot identity

Known agent inboxes are **allowed and tagged**, not rejected. You opt in if you want them blocked.
The built-in catalog includes `mail.grokbot.com`, `agentmail.to`, `mail.agentmail.to`,
`agentemail.co`, `botmail.ai`, `clawmail.dev`, and `agentinbox.ai`. You can add your own bot
domains.

Each account has:

- `account_kind` — `human`, `bot`, or `service_account`
- `is_bot` — true for bots and service accounts
- `bot_signal` — `none`, `email_domain`, `manual`, or `oauth_client`

Admins can set the kind explicitly. Tagging does not by itself ban the account.

### Blocklists

Global and per-organization rules, matched as an exact email, an exact domain, or a wildcard
domain. Rules apply at sign-up, sign-in, SCIM, and discovery. `revoke_existing` revokes sessions
and keys already held by a newly blocked principal.

### Forward-auth headers

After Vaelspire authenticates a call, `/forward-auth` strips spoofed identity headers and sets:

| Header | Value |
| --- | --- |
| `X-Vaelspire-Account-Kind` | `human`, `bot`, or `service_account` |
| `X-Vaelspire-Is-Bot` | `true` or `false` |
| `X-Vaelspire-Actor` | Delegated actor (`act`) when the token was exchanged |
| `X-Vaelspire-Agent-Session` | Ephemeral agent-session grant id |
| `X-Vaelspire-Token-Binding` | Token-binding / confirmation material, such as a DPoP `cnf.jkt` |

Applications behind the proxy should trust these headers and ignore client-supplied copies.

Protected sites and reverse-proxy outposts also support a per-app `allow_bots` policy (`true` by
default). Setting `allow_bots: false` (via API, `vaelspire proxy create --block-bots`, or the
Obsidian Forge Admin UI `"Human-only"` toggle) returns `403 Forbidden` to bot accounts and
delegated agent tokens (`act`), while unauthenticated non-browser `401 Unauthorized` responses from
`/forward-auth`, `/outpost/{slug}`, and `/oauth2/userinfo` emit RFC 9728 `WWW-Authenticate: Bearer
resource_metadata="..."` (or `DPoP error="use_dpop_nonce", resource_metadata="..."`) discovery
challenges.

### Standards

Core implements the specifications agents and MCP clients actually use:

| Spec | What you get |
| --- | --- |
| [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) | `/.well-known/oauth-protected-resource` plus `WWW-Authenticate: Bearer resource_metadata="..."` challenges on `401` API/proxy responses |
| [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) | `/.well-known/oauth-authorization-server` |
| [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) | `resource` is bound to the access-token `aud`. A mismatch is rejected. |
| [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252) | Loopback ephemeral-port `redirect_uri` matching (§7.3) for `http://127.0.0.1:<port>` and `http://[::1]:<port>` against portless registered URIs |
| Client ID Metadata Documents | URL `client_id` documents, fetched with SSRF protections on scheme, host, redirects, size, and schema. |
| [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) | Dynamic Client Registration at `/oauth2/register`, **off unless you enable it**. |
| [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) | Device authorization grant, user-code page at `/ui/device`, and the `vaelspire device-login` CLI helper (with automatic `DPoP-Nonce` retry). |
| [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) | Token exchange with `act` delegation claim, strict scope attenuation, cycle detection, and hard delegation depth cap (`MAX_DELEGATION_DEPTH = 5`). |
| [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) | DPoP (`cnf.jkt` bound into the token; `ES384`, `ES256`, `EdDSA`, `RS256` 2048-bit+), `DPoP-Nonce` challenge/verification (`--require-dpop-nonce` / `use_dpop_nonce`), and `dpop_jkt` on `/oauth2/authorize`. |
| [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) | `private_key_jwt` client authentication (`ES384`, `ES256`, `EdDSA`, `RS256` 2048-bit+), with assertion replay detection. |

OIDC discovery (`/.well-known/openid-configuration`) advertises the same agent grant types and
client authentication methods.

### Sessions, owners, and ceilings

- **`/agent-sessions`** — ephemeral grants. Deleting a grant revokes the device-flow and exchanged
  tokens that depend on it, including checks at `/oauth2/userinfo` and `/forward-auth`.
- **`owner_user_id`** — a bot or agent client can be owned by a user. When policy requires an
  owner, registration without one is rejected. Deactivating that user through SCIM, or erasing them
  under the GDPR endpoints, suspends the clients they own and revokes active grants.
- **`vs_revoked_token`** — database-backed `jti` revocation, so a revoked token stays revoked
  across restarts.
- **Bot max-TTL and forbidden scopes** — per-tenant ceilings on how long a bot token may live and
  which scopes a bot must not receive.
- **Bot rate limits** and **`restrict_bot_sensitive_actions`** — a separate requests-per-minute tier
  for bot traffic, and a switch that stops bot accounts and agent tokens from calling sensitive
  control-plane mutations.
- **Expired artifact reaper (`vaelspire cleanup` & `cleanup_interval_secs`)** — prunes expired
  temporary DCR clients (including in-memory OIDC registrations when running inside `vaelspire serve`),
  expired device codes, expired agent session grants, and expired `vs_revoked_token` rows on
  demand or on a configurable background interval (`VAELSPIRE_CLEANUP_INTERVAL_SECS`, default `300s`).

None of the rows above require a commercial license.

## What Business, Enterprise, and Managed Cloud add

These capabilities are for organizations that need process, integrations, or someone else to run
the service. They are not required to adopt Core or to interoperate with MCP.

**Non-human identity governance.** Periodic access recertification, orphan-bot cleanup workflows,
and lifecycle sync with HRIS and ITSM systems. Core already suspends an owner's clients when
Vaelspire itself is told the user is gone. Commercial editions connect that fact to the systems
where joiner-mover-leaver actually happens, and they run the review campaign.

**Step-up approvals.** Multi-approver and manager-chain approval, interactive approvals in Slack
and Microsoft Teams, and ticket-gated step-up through Jira, ServiceNow, or PagerDuty. Device-flow
consent for a single user remains in Core.

**Workload identity federation.** Trust external workload credentials instead of long-lived client
secrets: SPIFFE/SPIRE, AWS, GCP, and Azure IAM tokens, Kubernetes projected service-account tokens,
and claim mapping for multi-tenant CI.

**Policy-as-code.** Enforcement of rich authorization requests ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)
`authorization_details`) for spend, resource, geography, and time window; a maximum delegation hop
depth; and policy packs aligned to SOC 2, ISO 27001, and HIPAA. Packs are starter controls and
evidence mappings, not a compliance certification. Core still performs scope attenuation and
audience binding without these packs.

**Forensics.** Vaeltrail enterprise streaming to SIEM sinks, WORM retention, cross-organization
agent lineage, and auditor evidence packs. Core keeps a local audit log and Prometheus metrics.
Those are not removed or crippled in open source.

**Managed reputation.** Auto-updating disposable-domain, bot-domain, IP, and ASN feeds. Core
continues to honor the built-in catalog and any lists you write yourself if you do not use the
feed.

**Managed Cloud operations.** A hosted multi-tenant control plane, billing and usage quotas,
custom domains, geo-replication, and SLAs. Self-hosted Enterprise can add geo-replication under a
commercial license; the SLA applies to Managed Cloud, where Neotales runs the service.

## Choosing an edition

Use **Core** if you want a MIT IdP, including production use, and you will operate it. Bot tagging,
blocklists, MCP and OAuth interoperability, DPoP, device login, token exchange, and revocation are
already in that binary.

Look at **Business / Enterprise** when you need recertification, enterprise approval and ITSM
integrations, workload federation, compliance policy packs, or Vaeltrail forensics on infrastructure
you run.

Look at **Managed Cloud** when you want Neotales to host the control plane, meter usage, terminate
custom domains, replicate across regions, and carry an SLA.
