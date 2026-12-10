// One structured log line per Worker request, so usage can be counted by
// JSON-RPC method, tool and client in Cloudflare Workers Logs.
//
// Records names and outcomes only. Argument values, API keys, URLs,
// manifests, tokens and configs are never logged: for a tool call only the
// names of the arguments supplied are kept, and `mode` only when it is one of
// the known enum values.

export interface UsageRecord {
  event: "mcp_request";
  http_method: string;
  path: "/" | "/health" | "/mcp" | "/keys" | "other";
  status: number;
  duration_ms: number;
  /** JSON-RPC methods in the body; more than one only for a batch. */
  rpc?: string[];
  tool?: string;
  mode?: "quick" | "deep";
  /** Names of the arguments supplied to a tool call, never their values. */
  args?: string[];
  /** For a tool call: "ok", "tool_error" (isError result) or "rpc_error". */
  outcome?: "ok" | "tool_error" | "rpc_error";
  /** clientInfo from initialize, e.g. "claude-ai" 1.0. */
  client?: string;
  client_version?: string;
  protocol_version?: string;
  user_agent?: string;
  /** One-way hash of IP and user agent with a salt that rotates daily (see lib/keys.ts). */
  caller?: string;
  /** Id of the issued key used for a deep-mode call; never the key. */
  key_id?: string;
}

const ARG_NAMES = new Set([
  "api_key", "command", "config", "context", "explain", "format", "mode",
  "public_key", "strict", "target", "targets", "token", "url",
]);

/** Printable ASCII, capped: keeps a log field from carrying arbitrary input. */
function label(value: unknown, max = 64): string | undefined {
  if (typeof value !== "string" || value.length === 0) return undefined;
  return value.replace(/[^\x20-\x7e]/g, "?").slice(0, max);
}

function pathOf(pathname: string): UsageRecord["path"] {
  if (pathname.startsWith("/keys/")) return "/keys";
  return pathname === "/" || pathname === "/health" || pathname === "/mcp" ? pathname : "other";
}

type Message = { method?: unknown; params?: Record<string, unknown> };

export function summarize(input: {
  httpMethod: string;
  pathname: string;
  status: number;
  durationMs: number;
  userAgent?: string | null;
  requestBody?: unknown;
  responseBody?: unknown;
  callerHash?: string;
  keyId?: string;
}): UsageRecord {
  const record: UsageRecord = {
    event: "mcp_request",
    http_method: label(input.httpMethod, 10) ?? "?",
    path: pathOf(input.pathname),
    status: input.status,
    duration_ms: Math.round(input.durationMs),
  };
  const ua = label(input.userAgent ?? undefined, 120);
  if (ua) record.user_agent = ua;
  if (input.callerHash) record.caller = input.callerHash;
  if (input.keyId) record.key_id = input.keyId;

  const messages = (Array.isArray(input.requestBody) ? input.requestBody : [input.requestBody])
    .filter((m): m is Message => !!m && typeof m === "object");
  const methods = messages.map((m) => label(m.method)).filter((m): m is string => !!m);
  if (methods.length) record.rpc = methods.slice(0, 10);

  const init = messages.find((m) => m.method === "initialize");
  if (init?.params) {
    const info = init.params.clientInfo as Record<string, unknown> | undefined;
    const client = label(info?.name);
    const version = label(info?.version, 32);
    const protocol = label(init.params.protocolVersion, 32);
    if (client) record.client = client;
    if (version) record.client_version = version;
    if (protocol) record.protocol_version = protocol;
  }

  const call = messages.find((m) => m.method === "tools/call");
  if (call?.params) {
    const tool = label(call.params.name);
    if (tool) record.tool = tool;
    const args = call.params.arguments;
    if (args && typeof args === "object" && !Array.isArray(args)) {
      const names = Object.keys(args).filter((name) => ARG_NAMES.has(name)).sort();
      if (names.length) record.args = names;
      const mode = (args as Record<string, unknown>).mode;
      if (mode === "quick" || mode === "deep") record.mode = mode;
    }
    const response = (Array.isArray(input.responseBody) ? input.responseBody[0] : input.responseBody) as
      | { error?: unknown; result?: { isError?: unknown } } | undefined;
    if (response?.error) record.outcome = "rpc_error";
    else if (response?.result) record.outcome = response.result.isError === true ? "tool_error" : "ok";
  }
  return record;
}

export interface AnalyticsDataset {
  writeDataPoint(point: { blobs?: string[]; doubles?: number[]; indexes?: string[] }): void;
}

/**
 * Analytics Engine row. Column order is fixed; scripts/usage-weekly.mjs reads it.
 * blob1 rpc method, blob2 tool, blob3 mode, blob4 outcome, blob5 client,
 * blob6 client_version, blob7 user_agent, blob8 caller, blob9 key_id,
 * blob10 http_method, blob11 path; double1 status, double2 duration_ms.
 */
export function toDataPoint(record: UsageRecord): { blobs: string[]; doubles: number[]; indexes: string[] } {
  return {
    blobs: [
      record.rpc?.join(",") ?? "", record.tool ?? "", record.mode ?? "", record.outcome ?? "",
      record.client ?? "", record.client_version ?? "", record.user_agent ?? "", record.caller ?? "",
      record.key_id ?? "", record.http_method, record.path,
    ],
    doubles: [record.status, record.duration_ms],
    indexes: [record.path],
  };
}
