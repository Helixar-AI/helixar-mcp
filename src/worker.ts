// Cloudflare Workers entry point for the Helixar MCP server.
//
// Adapts the same MCP `Server` used by the stdio transport in src/server.ts
// to the Streamable HTTP transport via the SDK's
// WebStandardStreamableHTTPServerTransport. The registry selects tools for
// the Worker surface and uses the Workers-specific guarded fetch implementation.

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  WebStandardStreamableHTTPServerTransport,
} from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { JSONRPCMessageSchema } from "@modelcontextprotocol/sdk/types.js";
import { SERVER_VERSION, registerHandlers } from "./registry.js";
import { summarize, toDataPoint, type AnalyticsDataset } from "./lib/usage-log.js";
import { requestContext, setKeyVerifier } from "./lib/auth-gate.js";
import { callerHash, checkKey, dailySalt } from "./lib/keys.js";
import { handleKeys, type KeysEnv, type WaitUntil } from "./keys-api.js";

export function buildWorkerServer(): Server {
  const server = new Server(
    { name: "helixar-security", version: SERVER_VERSION },
    { capabilities: { tools: {}, resources: {}, prompts: {} } },
  );
  registerHandlers(server, "worker");
  return server;
}

interface WorkerEnv extends KeysEnv {
  ANTHROPIC_API_KEY?: string;
  /** Workers Analytics Engine dataset for usage metrics. */
  USAGE?: AnalyticsDataset;
}

async function readJson(source: Request | Response): Promise<unknown> {
  try { return await source.clone().json(); } catch { return undefined; }
}

const SECURITY_HEADERS = {
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-content-type-options": "nosniff",
};

function withSecurityHeaders(response: Response): Response {
  // Some responses (Response.redirect) have immutable headers; copy first.
  const out = new Response(response.body, response);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) out.headers.set(name, value);
  return out;
}

// MCP (Streamable HTTP) requires servers to validate Origin. Clients such as
// Claude and ChatGPT connect server-side and send no Origin; browser pages are
// limited to helixar.ai and local development tools.
const MCP_BROWSER_ORIGINS = new Set(["https://helixar.ai", "https://www.helixar.ai"]);
const LOCAL_ORIGIN = /^http:\/\/(localhost|127\.0\.0\.1)(:\d{1,5})?$/;

export function originAllowed(origin: string | null): boolean {
  return origin === null || MCP_BROWSER_ORIGINS.has(origin) || LOCAL_ORIGIN.test(origin);
}

function rpcError(status: number, code: number, message: string, headers: Record<string, string> = {}): Response {
  return new Response(
    JSON.stringify({ jsonrpc: "2.0", id: null, error: { code, message } }),
    { status, headers: { "content-type": "application/json", ...headers } },
  );
}

function bearerKey(request: Request): string | undefined {
  const match = /^Bearer\s+(\S+)\s*$/i.exec(request.headers.get("authorization") ?? "");
  return match?.[1];
}

export default {
  async fetch(request: Request, env: WorkerEnv, ctx?: WaitUntil): Promise<Response> {
    const started = Date.now();
    // Hosted deep mode needs an issued key. Without the key database it fails closed.
    const db = env.DB;
    setKeyVerifier(db ? (key) => checkKey(db, key) : async () => ({ ok: false, reason: "unavailable" }));
    const requestBody = request.method === "POST" && new URL(request.url).pathname === "/mcp"
      ? readJson(request) : Promise.resolve(undefined);
    const store: { keyId?: string; bearerKey?: string } = { bearerKey: bearerKey(request) };
    const response = withSecurityHeaders(await requestContext.run(store, () => handle(request, env, ctx)));
    // Usage logging must never change or fail the response.
    const log = async () => {
      try {
        const body = await requestBody;
        const isToolCall = [body].flat().some((m) => (m as { method?: unknown } | null)?.method === "tools/call");
        const contentType = response.headers.get("content-type") ?? "";
        const responseBody = isToolCall && contentType.includes("application/json") ? await readJson(response) : undefined;
        const userAgent = request.headers.get("user-agent");
        const caller = db
          ? await callerHash(await dailySalt(db), request.headers.get("cf-connecting-ip") ?? "", userAgent ?? "").catch(() => undefined)
          : undefined;
        const record = summarize({
          httpMethod: request.method,
          pathname: new URL(request.url).pathname,
          status: response.status,
          durationMs: Date.now() - started,
          userAgent,
          requestBody: body,
          responseBody,
          callerHash: caller,
          keyId: store.keyId,
        });
        console.log(JSON.stringify(record));
        env.USAGE?.writeDataPoint(toDataPoint(record));
      } catch {
        // Ignore: a log line is not worth a failed request.
      }
    };
    if (ctx) ctx.waitUntil(log()); else await log();
    return response;
  },
};

async function handle(request: Request, env: WorkerEnv, ctx?: WaitUntil): Promise<Response> {
  const url = new URL(request.url);

  // Surface ANTHROPIC_API_KEY (configured via `wrangler secret put`) to the
  // narrate.ts client without leaking it into request handlers. Workers
  // doesn't have process.env in the Node sense; the SDK reads it on
  // construction, so we plant it on globalThis before tool dispatch.
  if (env.ANTHROPIC_API_KEY) {
    (globalThis as { process?: { env?: Record<string, string> } }).process ??= { env: {} };
    const proc = (globalThis as { process: { env: Record<string, string> } }).process;
    proc.env ??= {};
    proc.env.ANTHROPIC_API_KEY = env.ANTHROPIC_API_KEY;
  }

  // Root redirects to the marketing landing page so anyone who types the
  // bare domain into a browser doesn't stare at JSON. MCP clients hit /mcp
  // directly and never traverse this branch.
  if (url.pathname === "/") {
    return Response.redirect("https://helixar.ai/mcp/", 302);
  }

  // /health stays as a JSON probe for monitoring + smoke tests.
  if (url.pathname === "/health") {
    return new Response(
      JSON.stringify({ name: "helixar-mcp", status: "ok" }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  }

  if (url.pathname.startsWith("/keys/")) {
    return handleKeys(request, env, ctx);
  }

  if (url.pathname !== "/mcp") {
    return new Response("not found", { status: 404 });
  }

  // A fresh stateless server cannot send messages on a standalone GET
  // stream. The SDK still opens one by default, leaving Workers with an
  // idle stream and causing clients to reconnect when it is canceled.
  // MCP permits 405 when the server does not offer a GET SSE stream.
  if (request.method !== "POST") {
    return rpcError(405, -32000, "Method not allowed: use POST for stateless MCP requests", { allow: "POST" });
  }

  if (!originAllowed(request.headers.get("origin"))) {
    return rpcError(403, -32000, "Forbidden: origin not allowed");
  }

  // The SDK answers any non-JSON-RPC body with -32700. Valid JSON that is not
  // a JSON-RPC message is an invalid request (-32600); unparseable JSON is
  // left to the SDK (-32700).
  const body = await readJson(request);
  if (body !== undefined) {
    const messages = Array.isArray(body) ? body : [body];
    if (messages.length === 0 || !messages.every((m) => JSONRPCMessageSchema.safeParse(m).success)) {
      return rpcError(400, -32600, "Invalid Request: not a JSON-RPC 2.0 message");
    }
  }

  // Stateless transport — each request is independent. Tool calls don't
  // need session state, so we accept the cold-start cost in exchange for
  // not needing Durable Objects (yet).
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });
  const server = buildWorkerServer();

  try {
    await server.connect(transport);
    return await transport.handleRequest(request);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return new Response(
      JSON.stringify({ error: "transport_failed", message }),
      { status: 500, headers: { "content-type": "application/json" } },
    );
  } finally {
    // JSON responses are complete before handleRequest resolves, so the
    // per-request server can be closed without truncating a response.
    await server.close();
  }
}
