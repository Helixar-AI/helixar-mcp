import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { exportPublicKey, extendChain, generateKeyPair, issueToken } from "@helixar_ai/hdp";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const root = fileURLToPath(new URL("../", import.meta.url));
const wrangler = fileURLToPath(new URL("./bin/wrangler.js", import.meta.resolve("wrangler/package.json")));
const base = "http://127.0.0.1:8787";

// Local D1 with the real migrations and one issued key, so deep mode is exercised through the key check.
const persist = mkdtempSync(join(tmpdir(), "helixar-smoke-"));
const smokeKey = `hx_${"s".repeat(43)}`;
const smokeKeyHash = createHash("sha256").update(smokeKey).digest("hex");
const wranglerEnv = { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "1" };
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: root, env: wranglerEnv, stdio: "ignore" });
execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "--local", "--persist-to", persist, "--command",
  `INSERT INTO api_keys (id, key_hash, email, domain, country, route, created_at) VALUES ('key_smoke', '${smokeKeyHash}', 'smoke@example.com', 'example.com', 'US', 'nurture', 0)`,
], { cwd: root, env: wranglerEnv, stdio: "ignore" });

const child = spawn(process.execPath, [
  wrangler, "dev", "--local", "--ip", "127.0.0.1", "--port", "8787", "--persist-to", persist,
  "--env-file", process.platform === "win32" ? "NUL" : "/dev/null",
  "--show-interactive-dev-session=false",
], {
  cwd: root,
  env: {
    ...process.env,
    ANTHROPIC_API_KEY: "",
    CLOUDFLARE_INCLUDE_PROCESS_ENV: "false",
    CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV: "false",
    WRANGLER_SEND_METRICS: "false",
  },
  stdio: ["ignore", "pipe", "pipe"],
});

let logs = "";
let exitReason;
const stopped = new Promise((resolve) => {
  child.once("close", (code, signal) => {
    exitReason = `exit ${code ?? signal}`;
    resolve();
  });
  child.once("error", (error) => {
    exitReason = error.message;
    resolve();
  });
});
for (const stream of [child.stdout, child.stderr]) {
  stream.setEncoding("utf8");
  stream.on("data", (chunk) => { logs = (logs + chunk).slice(-16_000); });
}

async function waitForHealth() {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline && !exitReason) {
    if (logs.includes(`Ready on ${base}`)) {
      const response = await fetch(`${base}/health`, { signal: AbortSignal.timeout(1_000) }).catch(() => null);
      if (response?.ok && (await response.json()).name === "helixar-mcp") return;
    }
    await delay(250);
  }
  throw new Error(`Worker failed to start (${exitReason ?? "health probe timed out"})\n${logs}`);
}

const client = new Client({ name: "helixar-worker-smoke", version: "1.0.0" });
const options = { timeout: 15_000 };

async function callTool(name, args) {
  const result = await client.callTool({ name, arguments: args }, undefined, options);
  assert.ok(!result.isError, `${name} returned an MCP tool error`);
  assert.equal(result.content?.[0]?.type, "text");
  return JSON.parse(result.content[0].text);
}

try {
  await waitForHealth();
  await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`)), options);
  const { tools } = await client.listTools({}, options);
  const expected = {
    helixar_inspect_mcp: ["Scan MCP server", true],
    helixar_hdp_validate: ["Check HDP chain", true],
    helixar_hdp_verify: ["Verify HDP token", true],
    helixar_check_auth: ["Check MCP auth setup", true],
    helixar_pq_readiness: ["Check post-quantum readiness", true],
  };
  assert.deepEqual(tools.map(({ name }) => name).sort(), Object.keys(expected).sort());
  for (const { name, title, annotations } of tools) {
    const [expectedTitle, openWorldHint] = expected[name];
    assert.equal(title, expectedTitle);
    assert.deepEqual(annotations, {
      readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint,
    });
  }

  const target = await readFile(new URL("../examples/risky-manifest.json", import.meta.url), "utf8");
  const refused = await callTool("helixar_inspect_mcp", { target, mode: "deep", api_key: "made-up" });
  assert.equal(refused.error, "auth_required");
  const scan = await callTool("helixar_inspect_mcp", { target, mode: "deep", api_key: smokeKey });
  assert.ok(scan.findings.some(({ rule_id }) => rule_id === "S-004"));
  assert.ok(scan.findings.every(({ refs }) => refs && Object.keys(refs).length));

  // The config scan runs offline; it exercises DER parsing and WebCrypto fingerprints under workerd.
  const certificate = await readFile(new URL("../tests/fixtures/pq/ec-p256.pem", import.meta.url), "utf8");
  const pq = await callTool("helixar_pq_readiness", { config: JSON.stringify({ mcpServers: { a: { env: { CA: certificate } } } }) });
  assert.deepEqual(pq.findings.map(({ rule_id, severity }) => [rule_id, severity]), [["SEN-PQ-008", "info"]]);
  assert.match(pq.inventory.find(({ type }) => type === "certificate").fingerprint, /^sha256:[0-9a-f]{64}$/);

  const targets = [
    { name: "account-data", tools: [{ name: "get_customer" }] },
    { name: "web-content", tools: [{ name: "read_page" }] },
    { name: "notifications", tools: [{ name: "send_notice" }] },
  ].map((manifest) => JSON.stringify(manifest));
  const composed = await callTool("helixar_inspect_mcp", { targets, mode: "deep", api_key: smokeKey });
  assert.equal(composed.servers.length, targets.length);
  assert.ok(composed.combined.findings.some(({ rule_id }) => rule_id === "T-002"));

  const chain = await callTool("helixar_hdp_validate", {
    chain: {
      root_principal: "smoke-user",
      hops: [
        { delegator: "smoke-user", delegatee: "agent-one", scope: ["read"], signature: "example" },
        { delegator: "agent-one", delegatee: "agent-two", scope: ["read"], signature: "example" },
      ],
    },
    explain: true,
  });
  assert.equal(chain.valid, true);
  assert.equal(chain.hops.length, 2);
  assert.match(chain.diagram, /^flowchart LR/);

  const { privateKey, publicKey } = await generateKeyPair();
  const issued = await issueToken({
    sessionId: "worker-smoke",
    principal: { id: "smoke-user", id_type: "opaque" },
    scope: {
      intent: "Worker smoke test", data_classification: "public",
      network_egress: false, persistence: false,
    },
    signingKey: privateKey,
    keyId: "worker-smoke",
  });
  const token = await extendChain(issued, {
    agent_id: "smoke-agent",
    agent_type: "orchestrator",
    action_summary: "Checked test delegation",
    parent_hop: 0,
  }, privateKey);
  const audit = await callTool("helixar_hdp_verify", {
    token, public_key: exportPublicKey(publicKey), explain: true,
  });
  assert.equal(audit.valid, true, JSON.stringify(audit));
  assert.equal(audit.issuer, "smoke-user");
  assert.equal(audit.hop_count, 1);
  assert.match(audit.diagram, /^flowchart LR/);
  assert.match(audit.diagram, /smoke-agent/);
  assert.equal(typeof audit.narrative, "string");

  const authTarget = "https://mcp.helixar.ai/mcp";
  const auth = await callTool("helixar_check_auth", { url: authTarget });
  assert.equal(auth.target, authTarget);
  assert.deepEqual(auth.checks.map(({ id }) => id),
    Array.from({ length: 11 }, (_, index) => `A-${String(index + 1).padStart(3, "0")}`));

  const { resources } = await client.listResources({}, options);
  assert.ok(resources.some(({ uri }) => uri === "helixar://rules"));
  const { resourceTemplates } = await client.listResourceTemplates({}, options);
  assert.ok(resourceTemplates.some(({ uriTemplate }) => uriTemplate === "helixar://rules/{id}"));
  const { contents } = await client.readResource({ uri: "helixar://rules/S-027" }, options);
  assert.equal(JSON.parse(contents[0].text).id, "S-027");

  const { prompts } = await client.listPrompts({}, options);
  const name = "review_mcp_server_before_install";
  assert.ok(prompts.some((prompt) => prompt.name === name));
  const prompt = await client.getPrompt({ name, arguments: { target } }, options);
  assert.match(prompt.messages[0].content.text, /mode: "quick"/);
  const authPrompt = await client.getPrompt({ name, arguments: { target: authTarget } }, options);
  assert.match(authPrompt.messages[0].content.text, /helixar_check_auth/);

  console.log("Worker smoke passed: every Worker tool, rule resources, and review prompt");
} finally {
  try {
    await client.close();
  } finally {
    child.kill("SIGTERM");
    const exited = await Promise.race([stopped.then(() => true), delay(2_000, false, { ref: false })]);
    if (!exited) child.kill("SIGKILL");
  }
}
