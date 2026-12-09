# Vaelspire Docker + Caddy & Traefik Reference Stacks

This directory ships two independent Compose stacks (one for Caddy, one for Traefik), each running:

- **Vaelspire** (`127.0.0.1:18082` direct, `auth.vaelspire.local` via proxy) with embedded Obsidian Forge console + SQLite persistence (`/data/vaelspire.db`).
- **3 Protected Backend Apps** (`portal`, `grafana`, `billing`) behind:
  - **Caddy 2 (`127.0.0.1:18080`)** using `forward_auth` ([caddy/compose.yaml](caddy/compose.yaml), [caddy/Caddyfile](caddy/Caddyfile))
  - **Traefik v3 (`127.0.0.1:18081`)** using `forwardAuth` ([traefik/compose.yaml](traefik/compose.yaml), [traefik/dynamic.yml](traefik/dynamic.yml))
- **`vaelspire-api-app` (`127.0.0.1:18090`, and `api-app.vaelspire.local`)**: standalone `axum` + `reqwest` application (`examples/vaelspire-api-app`) consuming Vaelspire's HTTP APIs for sign-up, login, API keys, SCIM users, RBAC groups/roles/permissions, and effective access checks.

## Quick Start with Cargo Tasks (`xtask`)

Cargo runs workspace tasks via `.cargo/config.toml` aliases backed by `xtask` (automatically building missing release binaries first):

```bash
# Start Traefik stack (http://auth.vaelspire.local:18081)
cargo traefik-up

# Start Caddy stack (http://auth.vaelspire.local:18080)
cargo caddy-up

# Inspect logs or tear down
cargo traefik-logs
cargo traefik-down --volumes
cargo caddy-down --volumes
```

Or use the VaelJS engineering scripts (`vjs` from `neotales/vaeljs` — see [eng/README.md](../../eng/README.md)):

```bash
vjs eng/doctor.ts         # check toolchain, compose, builds, and /etc/hosts
vjs eng/traefik-up.ts     # stand up Traefik stack + wait for /healthz
vjs eng/traefik-verify.ts # verify proxy discovery, /forward-auth challenge & sign-in
vjs eng/caddy-up.ts       # stand up Caddy stack + wait for /healthz
vjs eng/local.ts          # run bare local SQLite dev server without containers
```

Or invoke `compose.yaml` directly:

```bash
cargo build --release -p vaelspire-cli --features embed-ui,postgres,mysql,mssql
cargo build --release -p vaelspire-api-app

# Traefik stack
docker compose -f deploy/docker/traefik/compose.yaml up -d --build
docker compose -f deploy/docker/traefik/compose.yaml down -v

# Caddy stack
docker compose -f deploy/docker/caddy/compose.yaml up -d --build
docker compose -f deploy/docker/caddy/compose.yaml down -v
```

> **Production Note:** These Compose files bind loopback-only ports (`127.0.0.1`) and use fixed development keys (`APP_KEY`, `VAELSPIRE_DIGEST_KEY`, `VAELSPIRE_COOKIE_SECURE=false`) for deterministic local evaluation only. Generate fresh secrets with `vaelspire keygen` and serve behind TLS before production use.
