import { bold, cyan, dim, green, red, yellow } from "vael:ansi";
import { sleep } from "vael:concurrency";
import { get as envGet, toObject as envToObject } from "vael:env";
import { cmd, execSync, runSync, whichSync } from "vael:exec";
import { fetch } from "vael:fetch";
import { exists, readTextFile } from "vael:fs";
import { dirname, join } from "vael:path";

export type StackName = "traefik" | "caddy";
export type ComposeAction = "up" | "down" | "logs" | "ps" | "config";

export interface StackInfo {
  readonly name: StackName;
  readonly label: string;
  readonly composeRelPath: string;
  readonly proxyPort: number;
  readonly authUrl: string;
  readonly directUrl: string;
  readonly apiAppUrl: string;
}

export interface ComposeCommand {
  readonly program: string;
  readonly prefix: readonly string[];
}

export interface HostsStatus {
  readonly configured: string[];
  readonly missing: string[];
}

export const STACKS: Record<StackName, StackInfo> = {
  traefik: {
    name: "traefik",
    label: "Traefik v3",
    composeRelPath: "deploy/docker/traefik/compose.yaml",
    proxyPort: 18081,
    authUrl: "http://auth.vaelspire.local:18081",
    directUrl: "http://127.0.0.1:18082",
    apiAppUrl: "http://127.0.0.1:18090",
  },
  caddy: {
    name: "caddy",
    label: "Caddy 2",
    composeRelPath: "deploy/docker/caddy/compose.yaml",
    proxyPort: 18080,
    authUrl: "http://auth.vaelspire.local:18080",
    directUrl: "http://127.0.0.1:18082",
    apiAppUrl: "http://127.0.0.1:18090",
  },
};

export const LOCAL_HOSTS: readonly string[] = [
  "auth.vaelspire.local",
  "portal.vaelspire.local",
  "grafana.vaelspire.local",
  "billing.vaelspire.local",
  "api-app.vaelspire.local",
];

const DEV_ADMIN_EMAIL = "admin@vaelspire.local";
const DEV_ADMIN_PASSWORD = "AdminPass123!";

export function logInfo(msg: string): void {
  console.log(`${cyan("[vaeljs]")} ${msg}`);
}

export function logOk(msg: string): void {
  console.log(`${green("[ok]")} ${msg}`);
}

export function logWarn(msg: string): void {
  console.warn(`${yellow("[warn]")} ${msg}`);
}

export function logErr(msg: string): void {
  console.error(`${red("[error]")} ${msg}`);
}

export function repoRoot(): string {
  const metaUrl = import.meta.url;
  if (!metaUrl.startsWith("file://")) {
    throw new Error(`Expected file:// import.meta.url, got: ${metaUrl}`);
  }
  const scriptPath = decodeURIComponent(metaUrl.slice("file://".length));
  const root = dirname(dirname(dirname(scriptPath)));
  if (!exists(join(root, "Cargo.toml"))) {
    throw new Error(`Could not locate repository root from ${scriptPath}`);
  }
  return root;
}

export function envFlag(name: string, defaultValue = false): boolean {
  const raw = envGet(name)?.trim().toLowerCase();
  if (raw === undefined || raw === "") {
    return defaultValue;
  }
  if (raw === "1" || raw === "true" || raw === "yes" || raw === "on") {
    return true;
  }
  if (raw === "0" || raw === "false" || raw === "no" || raw === "off") {
    return false;
  }
  throw new Error(`Invalid boolean env ${name}=${raw} (expected 1/0 or true/false)`);
}

export function envString(name: string, fallback: string): string {
  const raw = envGet(name)?.trim();
  return raw !== undefined && raw.length > 0 ? raw : fallback;
}

export function parseComposeOverride(raw: string): ComposeCommand {
  const parts = raw.trim().split(/\s+/).filter((p) => p.length > 0);
  if (parts.length === 0) {
    throw new Error("COMPOSE_CMD is set but empty");
  }
  return {
    program: parts[0],
    prefix: parts.slice(1),
  };
}

export function detectComposeCommand(): ComposeCommand {
  const override = envGet("COMPOSE_CMD");
  if (override !== undefined && override.trim().length > 0) {
    return parseComposeOverride(override);
  }
  const candidates: ReadonlyArray<ComposeCommand> = [
    { program: "docker", prefix: ["compose"] },
    { program: "podman", prefix: ["compose"] },
    { program: "docker-compose", prefix: [] },
    { program: "podman-compose", prefix: [] },
  ];
  for (const candidate of candidates) {
    if (whichSync(candidate.program) === null) {
      continue;
    }
    const probe = execSync(
      cmd(candidate.program, [...candidate.prefix, "version"], {
        stdin: "null",
        stdout: "null",
        stderr: "null",
      }),
    );
    if (probe.success) {
      return candidate;
    }
  }
  throw new Error("Neither `docker compose` nor `podman compose` was found on PATH");
}

export function buildComposeArgs(
  composeRelPath: string,
  action: ComposeAction,
  opts: { readonly detach: boolean; readonly volumes: boolean },
): string[] {
  const args = ["-f", composeRelPath];
  switch (action) {
    case "up":
      args.push("up");
      if (opts.detach) {
        args.push("-d");
      }
      args.push("--build");
      return args;
    case "down":
      args.push("down");
      if (opts.volumes) {
        args.push("-v");
      }
      return args;
    case "logs":
      args.push("logs", "-f");
      return args;
    case "ps":
      args.push("ps");
      return args;
    case "config":
      args.push("config");
      return args;
  }
}

export function runStep(
  program: string,
  args: readonly string[],
  cwd: string,
  envVars?: Record<string, string>,
): void {
  logInfo(`${dim("$")} ${program} ${args.join(" ")}`);
  const mergedEnv = envVars !== undefined ? { ...envToObject(), ...envVars } : undefined;
  const status = runSync(
    cmd(program, args, {
      cwd,
      env: mergedEnv,
      stdin: "inherit",
      stdout: "inherit",
      stderr: "inherit",
    }),
  );
  if (!status.success) {
    throw new Error(`Command failed (${status.code}): ${program} ${args.join(" ")}`);
  }
}

export function ensureUiBuilt(root: string, force: boolean): void {
  const uiDir = join(root, "ui");
  const buildDir = join(uiDir, "build");
  if (!force && exists(buildDir)) {
    return;
  }
  if (whichSync("pnpm") === null) {
    throw new Error("`pnpm` is required to build Obsidian Forge UI assets in ui/");
  }
  logInfo("Building Obsidian Forge SvelteKit assets (`ui/build`)...");
  runStep("pnpm", ["run", "build"], uiDir);
}

export function ensureReleaseBinaries(root: string, force: boolean): void {
  ensureUiBuilt(root, force);
  const cargo = envString("CARGO", "cargo");
  const vaelspireBin = join(root, "target", "release", "vaelspire");
  const apiAppBin = join(root, "target", "release", "vaelspire-api-app");

  if (force || !exists(vaelspireBin)) {
    logInfo("Building release `vaelspire` binary with embedded UI...");
    runStep(
      cargo,
      [
        "build",
        "--release",
        "-p",
        "vaelspire-cli",
        "--features",
        "embed-ui,postgres,mysql,mssql",
      ],
      root,
    );
  }
  if (force || !exists(apiAppBin)) {
    logInfo("Building release `vaelspire-api-app` binary...");
    runStep(cargo, ["build", "--release", "-p", "vaelspire-api-app"], root);
  }
}

export function formatHostsBlock(): string {
  return `127.0.0.1 ${LOCAL_HOSTS.join(" ")}`;
}

export function checkHostsFile(hostsPath = "/etc/hosts"): HostsStatus {
  const configured: string[] = [];
  const missing: string[] = [];
  if (!exists(hostsPath)) {
    return { configured, missing: [...LOCAL_HOSTS] };
  }
  const content = readTextFile(hostsPath);
  const tokens = new Set<string>();
  for (const rawLine of content.split(/\r?\n/)) {
    const noComment = rawLine.split("#")[0]?.trim() ?? "";
    if (noComment.length === 0) {
      continue;
    }
    for (const part of noComment.split(/\s+/).slice(1)) {
      tokens.add(part.toLowerCase());
    }
  }
  for (const host of LOCAL_HOSTS) {
    if (tokens.has(host)) {
      configured.push(host);
    } else {
      missing.push(host);
    }
  }
  return { configured, missing };
}

export async function waitForHttpReady(
  url: string,
  hostHeader?: string,
  timeoutMs = 45_000,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(url, {
        headers: hostHeader !== undefined ? { Host: hostHeader } : undefined,
        timeoutMs: 2500,
        allowPrivateIps: true,
      });
      if (resp.ok) {
        return true;
      }
    } catch {
      // Container still starting up; retry until deadline.
    }
    await sleep(1000);
  }
  return false;
}

function printStackEndpoints(info: StackInfo): void {
  const port = info.proxyPort;
  console.log("");
  logOk(`${bold(info.label)} compose stack is up.`);
  console.log(`  Console:     ${info.authUrl}/ui/`);
  console.log(`  Direct Auth: ${info.directUrl}/healthz`);
  console.log(`  API Demo:    ${info.apiAppUrl}/healthz`);
  console.log(`  Apps:        http://portal.vaelspire.local:${port} | http://grafana.vaelspire.local:${port} | http://billing.vaelspire.local:${port}`);
  console.log(`  Admin Login: ${DEV_ADMIN_EMAIL} / ${DEV_ADMIN_PASSWORD}`);
  console.log(`  Verify:      vjs eng/${info.name}-verify.ts`);
  const hosts = checkHostsFile();
  if (hosts.missing.length > 0) {
    console.log("");
    logWarn(`/etc/hosts is missing local domains (${hosts.missing.join(", ")}). Add:`);
    console.log(`  ${formatHostsBlock()}`);
  }
}

export async function runComposeStack(stack: StackName, action: ComposeAction): Promise<void> {
  const root = repoRoot();
  const info = STACKS[stack];
  const fullComposePath = join(root, info.composeRelPath);
  if (!exists(fullComposePath)) {
    throw new Error(`Missing compose file: ${fullComposePath}`);
  }

  const buildBins = envFlag("BUILD_BINS", false);
  const detach = !envFlag("NO_DETACH", false);
  const volumes = envFlag("VOLUMES", false);
  const noWait = envFlag("NO_WAIT", false);

  if (action === "up") {
    ensureReleaseBinaries(root, buildBins);
  }

  const compose = detectComposeCommand();
  const args = [
    ...compose.prefix,
    ...buildComposeArgs(info.composeRelPath, action, { detach, volumes }),
  ];
  runStep(compose.program, args, root);

  if (action === "up" && detach) {
    if (!noWait) {
      logInfo(`Waiting for ${info.label} proxy healthcheck on :${info.proxyPort}...`);
      const ready = await waitForHttpReady(
        `http://127.0.0.1:${info.proxyPort}/healthz`,
        `auth.vaelspire.local:${info.proxyPort}`,
      );
      if (!ready) {
        logWarn(`Timed out waiting for proxy healthcheck; check \`vjs eng/${stack}-logs.ts\`.`);
      }
    }
    printStackEndpoints(info);
  }
}

export async function verifyComposeStack(stack: StackName): Promise<void> {
  const info = STACKS[stack];
  const port = info.proxyPort;
  const proxyBase = `http://127.0.0.1:${port}`;
  const authHost = `auth.vaelspire.local:${port}`;

  logInfo(`Verifying ${info.label} stack (${proxyBase}, Host=${authHost})...`);

  const health = await fetch(`${proxyBase}/healthz`, {
    headers: { Host: authHost },
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  if (!health.ok) {
    throw new Error(`Proxy /healthz returned HTTP ${health.status}`);
  }
  logOk(`Proxy -> Vaelspire /healthz HTTP ${health.status}`);

  const apiHealth = await fetch(`${info.apiAppUrl}/healthz`, {
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  if (!apiHealth.ok) {
    throw new Error(`api-app /healthz returned HTTP ${apiHealth.status}`);
  }
  logOk(`vaelspire-api-app /healthz HTTP ${apiHealth.status}`);

  const prm = await fetch(`${proxyBase}/.well-known/oauth-protected-resource`, {
    headers: { Host: authHost },
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  if (!prm.ok) {
    throw new Error(`/.well-known/oauth-protected-resource returned HTTP ${prm.status}`);
  }
  const disc = await fetch(`${proxyBase}/.well-known/oauth-authorization-server`, {
    headers: { Host: authHost },
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  if (!disc.ok) {
    throw new Error(`/.well-known/oauth-authorization-server returned HTTP ${disc.status}`);
  }
  const discJson = disc.json<{ dpop_signing_alg_values_supported?: string[] }>();
  const algs = discJson.dpop_signing_alg_values_supported ?? [];
  for (const requiredAlg of ["ES384", "ES256", "EdDSA", "RS256"]) {
    if (!algs.includes(requiredAlg)) {
      throw new Error(`Missing expected DPoP alg '${requiredAlg}' in discovery: ${JSON.stringify(algs)}`);
    }
  }
  logOk(`RFC 9728 + RFC 8414 discovery verified (DPoP algs: ${algs.join(", ")})`);

  const fwd = await fetch(`${proxyBase}/forward-auth`, {
    headers: { Host: authHost },
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  const wwwAuth = fwd.header("www-authenticate") ?? "";
  if (fwd.status !== 401 || !wwwAuth.includes("resource_metadata=")) {
    throw new Error(`Expected 401 + WWW-Authenticate resource_metadata on /forward-auth, got ${fwd.status} (${wwwAuth})`);
  }
  logOk(`/forward-auth emits RFC 9728 WWW-Authenticate challenge`);

  const sessResp = await fetch(`${proxyBase}/session`, {
    headers: { Host: authHost },
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  const setCookies = sessResp.headerValues("set-cookie");
  let csrf = "";
  for (const cookie of setCookies) {
    const match = /neotales\.csrf=([^;]+)/.exec(cookie);
    if (match !== null) {
      csrf = match[1];
      break;
    }
  }
  if (csrf.length === 0) {
    throw new Error("Failed to obtain neotales.csrf cookie from /session");
  }
  const signIn = await fetch(`${proxyBase}/sign-in`, {
    method: "POST",
    headers: {
      Host: authHost,
      Origin: info.authUrl,
      Cookie: `neotales.csrf=${csrf}`,
      "X-CSRF-Token": csrf,
    },
    json: { email: DEV_ADMIN_EMAIL, password: DEV_ADMIN_PASSWORD },
    allowPrivateIps: true,
    timeoutMs: 5000,
  });
  if (!signIn.ok) {
    throw new Error(`Admin sign-in failed HTTP ${signIn.status}: ${signIn.text()}`);
  }
  logOk(`Admin CSRF sign-in verified (${DEV_ADMIN_EMAIL})`);
}

function parseKeygenOutput(output: string): { readonly appKey: string; readonly digestKey: string } {
  let appKey = "";
  let digestKey = "";
  for (const line of output.split(/\r?\n/)) {
    if (line.startsWith("APP_KEY=")) {
      appKey = line.slice("APP_KEY=".length).trim();
    } else if (line.startsWith("VAELSPIRE_DIGEST_KEY=")) {
      digestKey = line.slice("VAELSPIRE_DIGEST_KEY=".length).trim();
    }
  }
  if (appKey.length === 0 || digestKey.length === 0) {
    throw new Error("`vaelspire keygen` did not emit expected APP_KEY and VAELSPIRE_DIGEST_KEY");
  }
  return { appKey, digestKey };
}

export async function runLocalDev(): Promise<void> {
  const root = repoRoot();
  const port = envString("PORT", "8080");
  const dbPath = envString("DB_PATH", join(root, "target", "vaelspire-dev.db"));
  const buildUi = envFlag("BUILD_UI", false);
  const requireDpopNonce = envFlag("REQUIRE_DPOP_NONCE", false);
  const adminEmail = envString("ADMIN_EMAIL", DEV_ADMIN_EMAIL);
  const adminPassword = envString("ADMIN_PASSWORD", DEV_ADMIN_PASSWORD);

  ensureUiBuilt(root, buildUi);
  const cargo = envString("CARGO", "cargo");
  const binPath = join(root, "target", "debug", "vaelspire");
  if (buildUi || !exists(binPath)) {
    logInfo("Building debug `vaelspire` binary with embedded UI...");
    runStep(cargo, ["build", "-p", "vaelspire-cli", "--features", "embed-ui"], root);
  }

  let appKey = envGet("APP_KEY")?.trim() ?? "";
  let digestKey = envGet("VAELSPIRE_DIGEST_KEY")?.trim() ?? "";
  if (appKey.length === 0 || digestKey.length === 0) {
    const out = execSync(cmd(binPath, ["keygen"], { cwd: root })).validate();
    const generated = parseKeygenOutput(out.text());
    if (appKey.length === 0) appKey = generated.appKey;
    if (digestKey.length === 0) digestKey = generated.digestKey;
  }

  const baseArgs = [
    "--database-url",
    `sqlite://${dbPath}`,
    "--issuer-url",
    `http://127.0.0.1:${port}`,
  ];
  const devEnv: Record<string, string> = {
    APP_KEY: appKey,
    VAELSPIRE_DIGEST_KEY: digestKey,
  };

  runStep(binPath, [...baseArgs, "migrate"], root, devEnv);
  runStep(
    binPath,
    [...baseArgs, "admin", "bootstrap", "--email", adminEmail, "--password", adminPassword],
    root,
    devEnv,
  );

  const serveArgs = [
    ...baseArgs,
    "--bind",
    `127.0.0.1:${port}`,
    "--ui-mode",
    "embedded",
    "serve",
    "--insecure-http",
  ];
  if (requireDpopNonce) {
    serveArgs.push("--require-dpop-nonce");
  }

  console.log("");
  logOk(`Starting local Vaelspire server on http://127.0.0.1:${port}/ui/`);
  console.log(`  Database: sqlite://${dbPath}`);
  console.log(`  Admin:    ${adminEmail} / ${adminPassword}`);
  console.log("");
  runStep(binPath, serveArgs, root, devEnv);
}

export function runDoctor(): void {
  const root = repoRoot();
  logInfo(`Checking local Vaelspire prerequisites in ${root}`);

  let missingTools = 0;
  for (const tool of ["cargo", "rustc", "pnpm", "vjs"]) {
    const found = whichSync(tool);
    if (found !== null) {
      logOk(`${tool}: ${found}`);
    } else {
      logErr(`${tool}: not found on PATH`);
      missingTools += 1;
    }
  }

  try {
    const compose = detectComposeCommand();
    logOk(`compose: ${[compose.program, ...compose.prefix].join(" ")}`);
  } catch (err) {
    logWarn(`compose: ${err instanceof Error ? err.message : String(err)}`);
  }

  const paths: ReadonlyArray<readonly [string, string, boolean]> = [
    ["Traefik compose", STACKS.traefik.composeRelPath, true],
    ["Caddy compose", STACKS.caddy.composeRelPath, true],
    ["Embedded UI build", "ui/build", false],
    ["Release vaelspire", "target/release/vaelspire", false],
    ["Release api-app", "target/release/vaelspire-api-app", false],
  ];
  for (const [label, rel, required] of paths) {
    if (exists(join(root, rel))) {
      logOk(`${label}: ${rel}`);
    } else if (required) {
      logErr(`${label}: missing ${rel}`);
      missingTools += 1;
    } else {
      logWarn(`${label}: not built yet (${rel})`);
    }
  }

  const hosts = checkHostsFile();
  if (hosts.missing.length === 0) {
    logOk(`/etc/hosts: all ${LOCAL_HOSTS.length} *.vaelspire.local hosts present`);
  } else {
    logWarn(`/etc/hosts missing: ${hosts.missing.join(", ")} (run \`vjs eng/hosts.ts\`)`);
  }

  if (missingTools > 0) {
    throw new Error(`${missingTools} required prerequisite(s) missing`);
  }
}
