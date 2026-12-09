# Vaelspire Engineering Scripts (VaelJS)

Local developer standup and verification scripts written in erasable TypeScript for [VaelJS](https://vaeljs.com) (`vjs`, from [`github.com/neotales/vaeljs`](https://github.com/neotales/vaeljs)) using canonical `vael:*` built-ins only (`vael:exec`, `vael:fs`, `vael:fetch`, `vael:env`, `vael:ansi`, `vael:test`).

## Installing VaelJS (`vjs`)

Download a release archive from [neotales/vaeljs Releases](https://github.com/neotales/vaeljs/releases) or install via Cargo:

```bash
cargo install vaeljs --locked
```

## Available Scripts

| Script | Purpose |
| --- | --- |
| `vjs eng/doctor.ts` | Check `cargo`, `rustc`, `pnpm`, `vjs`, Compose runtime, builds, and `/etc/hosts` |
| `vjs eng/hosts.ts` | Print copy-pasteable `/etc/hosts` entries for `*.vaelspire.local` |
| `vjs eng/local.ts` | Build UI + debug binary, auto-keygen, migrate, bootstrap admin, and run `vaelspire serve` locally |
| `vjs eng/traefik-up.ts` | Build release UI/binaries (if missing) and launch `deploy/docker/traefik/compose.yaml` (`:18081`) |
| `vjs eng/traefik-down.ts` | Stop the Traefik compose stack |
| `vjs eng/traefik-logs.ts` | Tail Traefik stack logs |
| `vjs eng/traefik-config.ts` | Validate and print resolved `deploy/docker/traefik/compose.yaml` |
| `vjs eng/traefik-verify.ts` | Smoke-test Traefik proxy health, RFC 9728 / 8414 discovery, `/forward-auth`, and admin sign-in |
| `vjs eng/caddy-up.ts` | Build release UI/binaries (if missing) and launch `deploy/docker/caddy/compose.yaml` (`:18080`) |
| `vjs eng/caddy-down.ts` | Stop the Caddy compose stack |
| `vjs eng/caddy-logs.ts` | Tail Caddy stack logs |
| `vjs eng/caddy-config.ts` | Validate and print resolved `deploy/docker/caddy/compose.yaml` |
| `vjs eng/caddy-verify.ts` | Smoke-test Caddy proxy health, RFC 9728 / 8414 discovery, `/forward-auth`, and admin sign-in |
| `vjs test eng/standup.test.ts` | Run VaelJS unit tests for the standup helpers |

## Optional Environment Toggles

- `BUILD_BINS=1` — Force rebuilding `vaelspire` and `vaelspire-api-app` release binaries before `*-up.ts`
- `VOLUMES=1` — Remove named Compose volumes when running `traefik-down.ts` or `caddy-down.ts`
- `NO_DETACH=1` — Run `compose up` in the foreground instead of `-d`
- `NO_WAIT=1` — Skip polling `/healthz` after detached `compose up`
- `COMPOSE_CMD="..."` — Override the detected container compose command (e.g., `COMPOSE_CMD="podman compose"`)
- `PORT=8080`, `DB_PATH=...`, `BUILD_UI=1`, `REQUIRE_DPOP_NONCE=1` — Customize `eng/local.ts`
