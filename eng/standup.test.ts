import assert from "vael:assert";
import { remove, set as envSet } from "vael:env";
import { exists, mkdir, remove as rmPath, writeTextFile } from "vael:fs";
import { join } from "vael:path";
import { test } from "vael:test";
import {
  buildComposeArgs,
  checkHostsFile,
  envFlag,
  formatHostsBlock,
  parseComposeOverride,
  repoRoot,
  STACKS,
} from "./lib/standup.ts";

test("repoRoot locates workspace Cargo.toml and both compose.yaml stacks exist", () => {
  const root = repoRoot();
  assert(exists(join(root, "Cargo.toml")), "Cargo.toml must exist at repo root");
  assert(
    exists(join(root, STACKS.traefik.composeRelPath)),
    `Missing ${STACKS.traefik.composeRelPath}`,
  );
  assert(
    exists(join(root, STACKS.caddy.composeRelPath)),
    `Missing ${STACKS.caddy.composeRelPath}`,
  );
});

test("buildComposeArgs generates expected compose flags for every action", () => {
  assert.equals(
    buildComposeArgs("deploy/docker/traefik/compose.yaml", "up", {
      detach: true,
      volumes: false,
    }),
    ["-f", "deploy/docker/traefik/compose.yaml", "up", "-d", "--build"],
  );
  assert.equals(
    buildComposeArgs("deploy/docker/caddy/compose.yaml", "up", {
      detach: false,
      volumes: false,
    }),
    ["-f", "deploy/docker/caddy/compose.yaml", "up", "--build"],
  );
  assert.equals(
    buildComposeArgs("deploy/docker/caddy/compose.yaml", "down", {
      detach: true,
      volumes: true,
    }),
    ["-f", "deploy/docker/caddy/compose.yaml", "down", "-v"],
  );
  assert.equals(
    buildComposeArgs("deploy/docker/traefik/compose.yaml", "logs", {
      detach: true,
      volumes: false,
    }),
    ["-f", "deploy/docker/traefik/compose.yaml", "logs", "-f"],
  );
  assert.equals(
    buildComposeArgs("deploy/docker/traefik/compose.yaml", "config", {
      detach: true,
      volumes: false,
    }),
    ["-f", "deploy/docker/traefik/compose.yaml", "config"],
  );
});

test("parseComposeOverride splits command and prefix args", () => {
  assert.equals(parseComposeOverride("docker compose"), {
    program: "docker",
    prefix: ["compose"],
  });
  assert.equals(parseComposeOverride("  podman-compose  "), {
    program: "podman-compose",
    prefix: [],
  });
  assert.throws(() => parseComposeOverride("   "));
});

test("envFlag handles truthy, falsy, unset, and invalid values", () => {
  const key = "VAELSPIRE_ENG_TEST_FLAG";
  remove(key);
  assert.strictEquals(envFlag(key, false), false);
  assert.strictEquals(envFlag(key, true), true);

  envSet(key, "1");
  assert.strictEquals(envFlag(key, false), true);
  envSet(key, "true");
  assert.strictEquals(envFlag(key, false), true);
  envSet(key, "off");
  assert.strictEquals(envFlag(key, true), false);
  envSet(key, "maybe");
  assert.throws(() => envFlag(key, false));
  remove(key);
});

test("formatHostsBlock and checkHostsFile detect configured and missing hosts", () => {
  const block = formatHostsBlock();
  assert(block.includes("127.0.0.1"));
  assert(block.includes("auth.vaelspire.local"));
  assert(block.includes("portal.vaelspire.local"));

  const tmpDir = join(repoRoot(), "target", "vaeljs-hosts-test");
  mkdir(tmpDir, { recursive: true });
  try {
    const hostsFile = join(tmpDir, "hosts");
    writeTextFile(
      hostsFile,
      [
        "127.0.0.1 localhost",
        "127.0.0.1 auth.vaelspire.local portal.vaelspire.local # partial",
        "# 127.0.0.1 billing.vaelspire.local",
      ].join("\n"),
    );
    const parsed = checkHostsFile(hostsFile);
    assert.equals(parsed.configured, [
      "auth.vaelspire.local",
      "portal.vaelspire.local",
    ]);
    assert.equals(parsed.missing, [
      "grafana.vaelspire.local",
      "billing.vaelspire.local",
      "api-app.vaelspire.local",
    ]);
  } finally {
    rmPath(tmpDir, { recursive: true });
  }
});
