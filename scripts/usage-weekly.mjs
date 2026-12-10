#!/usr/bin/env node
// Weekly usage report for the hosted server: this week (last 7 days) against
// the 7 days before. Reads the Analytics Engine dataset written by the Worker
// (column layout in src/lib/usage-log.ts, toDataPoint) and the key table in D1.
//
// Needs CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN (Account Analytics: Read).
// D1 is read with wrangler (`wrangler login` or the same token with D1 read).
//
//   npm run usage:weekly            # Markdown to stdout
//   npm run usage:weekly -- --json  # JSON

import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const DATASET = "helixar_mcp_usage";
const account = process.env.CLOUDFLARE_ACCOUNT_ID;
const token = process.env.CLOUDFLARE_API_TOKEN;
if (!account || !token) {
  console.error("Set CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN (Account Analytics: Read).");
  process.exit(1);
}

async function sql(query) {
  const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/analytics_engine/sql`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}` },
    body: query,
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`Analytics Engine SQL ${res.status}: ${text.slice(0, 300)}`);
  return JSON.parse(text).data;
}

// Analytics Engine samples at high volume; SUM(_sample_interval) is the estimated count.
const windows = {
  this_week: "timestamp > NOW() - INTERVAL '7' DAY",
  last_week: "timestamp <= NOW() - INTERVAL '7' DAY AND timestamp > NOW() - INTERVAL '14' DAY",
};
const TOOL_CALL = "blob1 = 'tools/call'";

async function week(range) {
  const where = `FROM ${DATASET} WHERE ${range}`;
  const one = async (q) => Number((await sql(q))[0]?.n ?? 0);
  return {
    requests: await one(`SELECT SUM(_sample_interval) AS n ${where}`),
    sessions: await one(`SELECT SUM(_sample_interval) AS n ${where} AND blob1 = 'initialize'`),
    unique_callers: await one(`SELECT COUNT(DISTINCT blob8) AS n ${where} AND blob8 != ''`),
    unique_clients: await one(`SELECT COUNT(DISTINCT blob5) AS n ${where} AND blob5 != ''`),
    tool_calls: await one(`SELECT SUM(_sample_interval) AS n ${where} AND ${TOOL_CALL}`),
    tool_calling_callers: await one(`SELECT COUNT(DISTINCT blob8) AS n ${where} AND ${TOOL_CALL} AND blob8 != ''`),
    deep_calls: await one(`SELECT SUM(_sample_interval) AS n ${where} AND ${TOOL_CALL} AND blob3 = 'deep'`),
    keyed_deep_calls: await one(`SELECT SUM(_sample_interval) AS n ${where} AND ${TOOL_CALL} AND blob9 != ''`),
    active_keys: await one(`SELECT COUNT(DISTINCT blob9) AS n ${where} AND blob9 != ''`),
    by_tool: await sql(`SELECT blob2 AS tool, blob3 AS mode, SUM(_sample_interval) AS calls, SUM(IF(blob4 = 'ok', _sample_interval, 0)) AS ok ${where} AND ${TOOL_CALL} GROUP BY tool, mode ORDER BY calls DESC`),
    top_clients: await sql(`SELECT blob5 AS client, SUM(_sample_interval) AS sessions, COUNT(DISTINCT blob8) AS callers ${where} AND blob1 = 'initialize' GROUP BY client ORDER BY sessions DESC LIMIT 15`),
  };
}

function d1(query) {
  const wrangler = fileURLToPath(new URL("./bin/wrangler.js", import.meta.resolve("wrangler/package.json")));
  const out = execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "--remote", "--json", "--command", query], {
    encoding: "utf8", env: { ...process.env, WRANGLER_SEND_METRICS: "false" }, stdio: ["ignore", "pipe", "inherit"],
  });
  return JSON.parse(out)[0].results;
}

const now = Date.now();
const day = 24 * 60 * 60 * 1000;
const keys = (from, to) => d1(`SELECT route, COUNT(*) AS n FROM api_keys WHERE created_at > ${from} AND created_at <= ${to} GROUP BY route`);
const report = {
  generated_at: new Date(now).toISOString(),
  this_week: await week(windows.this_week),
  last_week: await week(windows.last_week),
  key_signups: { this_week: keys(now - 7 * day, now), last_week: keys(now - 14 * day, now - 7 * day) },
  keys_total: d1("SELECT route, COUNT(*) AS n FROM api_keys WHERE revoked_at IS NULL GROUP BY route"),
};

if (process.argv.includes("--json")) {
  console.log(JSON.stringify(report, null, 2));
} else {
  const t = report.this_week;
  const l = report.last_week;
  const change = (a, b) => (b ? `${a >= b ? "+" : ""}${Math.round(((a - b) / b) * 100)}%` : "n/a");
  const signups = (rows) => Object.fromEntries(rows.map(({ route, n }) => [route, n]));
  const [sThis, sLast] = [signups(report.key_signups.this_week), signups(report.key_signups.last_week)];
  const row = (label, a, b) => `| ${label} | ${a} | ${b} | ${change(a, b)} |`;
  console.log([
    `# Helixar MCP weekly usage (to ${report.generated_at.slice(0, 10)})`,
    "",
    "| Metric | This week | Last week | Change |",
    "|---|---:|---:|---:|",
    row("Requests", t.requests, l.requests),
    row("Sessions (initialize)", t.sessions, l.sessions),
    row("Caller-days (distinct callers per day, summed)", t.unique_callers, l.unique_callers),
    row("Distinct MCP clients (by client name)", t.unique_clients, l.unique_clients),
    row("Tool calls", t.tool_calls, l.tool_calls),
    row("Callers making tool calls", t.tool_calling_callers, l.tool_calling_callers),
    row("Deep-mode calls", t.deep_calls, l.deep_calls),
    row("Deep-mode calls with an issued key", t.keyed_deep_calls, l.keyed_deep_calls),
    row("Active keys", t.active_keys, l.active_keys),
    row("New keys: Essentials trial (NZ/AU)", sThis.essentials_trial ?? 0, sLast.essentials_trial ?? 0),
    row("New keys: nurture", sThis.nurture ?? 0, sLast.nurture ?? 0),
    "",
    "## Tool calls this week",
    "",
    "| Tool | Mode | Calls | OK |",
    "|---|---|---:|---:|",
    ...t.by_tool.map(({ tool, mode, calls, ok }) => `| ${tool || "(unknown)"} | ${mode || "-"} | ${calls} | ${ok} |`),
    "",
    "## Clients this week",
    "",
    "| Client | Sessions | Distinct callers |",
    "|---|---:|---:|",
    ...t.top_clients.map(({ client, sessions, callers }) => `| ${client || "(none)"} | ${sessions} | ${callers} |`),
    "",
    `Keys issued to date (not revoked): ${report.keys_total.map(({ route, n }) => `${route} ${n}`).join(", ") || "none"}.`,
    "",
    "Distinct callers are counted from a hash whose salt changes daily, so the same caller on two days counts twice; treat the weekly figure as caller-days.",
  ].join("\n"));
}
