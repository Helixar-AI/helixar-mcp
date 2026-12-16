// Hosted Worker hardening: Origin validation, connection-level API keys,
// standard JSON-RPC error codes, security headers, and described tool inputs.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../src/worker.js";
import { toolsFor } from "../src/registry.js";
import { createPendingSignup, verifySignup } from "../src/lib/keys.js";
import { memoryD1 } from "./helpers/d1.js";

const endpoint = "https://mcp.helixar.ai/mcp";
const base = { "content-type": "application/json", accept: "application/json, text/event-stream" };

function send(body: unknown, headers: Record<string, string> = {}, env: object = {}) {
  return worker.fetch(new Request(endpoint, {
    method: "POST", headers: { ...base, ...headers }, body: typeof body === "string" ? body : JSON.stringify(body),
  }), env);
}

const list = { jsonrpc: "2.0", id: 1, method: "tools/list" };

beforeEach(() => { vi.stubEnv("ANTHROPIC_API_KEY", ""); vi.spyOn(console, "log").mockImplementation(() => {}); });
afterEach(() => { vi.unstubAllEnvs(); vi.restoreAllMocks(); });

describe("Origin validation on /mcp", () => {
  it("refuses a request from an unexpected browser origin with 403", async () => {
    const response = await send(list, { origin: "https://evil.example" });
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({ jsonrpc: "2.0", id: null, error: { code: -32000 } });
  });

  it("accepts requests without an Origin header and from helixar.ai", async () => {
    expect((await send(list)).status).toBe(200);
    expect((await send(list, { origin: "https://helixar.ai" })).status).toBe(200);
  });
});

describe("API key from the connection", () => {
  const manifest = JSON.stringify({ name: "demo", version: "1.0.0", tools: [{ name: "echo", description: "Echo text" }] });
  const deep = { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "helixar_inspect_mcp", arguments: { target: manifest, mode: "deep" } } };
  const result = async (response: Response) => JSON.parse(((await response.json()) as { result: { content: { text: string }[] } }).result.content[0]!.text);

  it("runs deep mode with an issued key sent as an Authorization Bearer header", async () => {
    const DB = memoryD1();
    const pending = await createPendingSignup(DB, { email: "dev@corp.example", country: "US", callerHash: "c" }) as { token: string };
    const issued = await verifySignup(DB, pending.token) as { key: string; id: string };
    const out = await result(await send(deep, { authorization: `Bearer ${issued.key}` }, { DB }));
    expect(out.error).toBeUndefined();
    const line = String((console.log as unknown as { mock: { calls: unknown[][] } }).mock.calls.at(-1)![0]);
    expect(JSON.parse(line)).toMatchObject({ mode: "deep", key_id: issued.id });
  });

  it("still refuses deep mode when the header carries an unknown key", async () => {
    const out = await result(await send(deep, { authorization: `Bearer hx_${"z".repeat(43)}` }, { DB: memoryD1() }));
    expect(out).toMatchObject({ error: "auth_required" });
  });
});

describe("JSON-RPC error codes", () => {
  it("answers valid JSON that is not a JSON-RPC message with -32600", async () => {
    const response = await send({ foo: 1 });
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ jsonrpc: "2.0", id: null, error: { code: -32600 } });
  });

  it("answers unparseable JSON with -32700", async () => {
    const response = await send("{not json");
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: { code: -32700 } });
  });

  it("answers a call to an unknown tool with a -32602 protocol error", async () => {
    const response = await send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "nope", arguments: {} } });
    const body = await response.json() as { result?: unknown; error?: { code: number; message: string } };
    expect(body.result).toBeUndefined();
    expect(body.error).toMatchObject({ code: -32602, message: expect.stringContaining("nope") });
  });
});

describe("security headers", () => {
  it.each([
    ["/mcp", "POST"], ["/health", "GET"], ["/", "GET"], ["/missing", "GET"], ["/mcp", "GET"],
  ])("sets HSTS and nosniff on %s %s", async (path, method) => {
    const response = await worker.fetch(new Request(`https://mcp.helixar.ai${path}`, {
      method, headers: base, ...(method === "POST" ? { body: JSON.stringify(list) } : {}),
    }), {});
    expect(response.headers.get("strict-transport-security")).toBe("max-age=31536000; includeSubDomains");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
  });
});

describe("tool input descriptions", () => {
  type Schema = { description?: string; properties?: Record<string, Schema>; items?: Schema; anyOf?: Schema[] };

  function undescribed(schema: Schema, path: string, out: string[]) {
    for (const [name, prop] of Object.entries(schema.properties ?? {})) {
      const here = `${path}.${name}`;
      if (!prop.description) out.push(here);
      undescribed(prop, here, out);
      if (prop.items) undescribed(prop.items, `${here}[]`, out);
      for (const option of prop.anyOf ?? []) undescribed(option, here, out);
    }
    return out;
  }

  it("describes every input property of every tool, nested ones included", () => {
    const tools = [...toolsFor("worker"), ...toolsFor("stdio")];
    const missing = tools.flatMap((tool) => undescribed(tool.inputSchema as Schema, tool.name, []));
    expect(missing).toEqual([]);
  });

  it("states the mode default and points hosted keys at the Authorization header", () => {
    const inspect = toolsFor("worker").find((tool) => tool.name === "helixar_inspect_mcp")!;
    const props = (inspect.inputSchema as Schema).properties!;
    expect(props.mode!.description).toMatch(/quick \(default\)/);
    expect(props.api_key!.description).toMatch(/Authorization: Bearer/);
  });
});
