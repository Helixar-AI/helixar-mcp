import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import worker from "../src/worker.js";

const endpoint = "https://mcp.helixar.ai/mcp";

function post(body: unknown): Promise<Response> {
  return worker.fetch(new Request(endpoint, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify(body),
  }), {});
}

describe("stateless Worker HTTP transport", () => {
  beforeEach(() => vi.stubEnv("ANTHROPIC_API_KEY", ""));
  afterEach(() => vi.unstubAllEnvs());

  it.each(["GET", "DELETE", "PUT", "HEAD", "OPTIONS"])(
    "declines %s without opening an idle SSE stream",
    async (method) => {
      const response = await worker.fetch(new Request(endpoint, {
        method,
        headers: { accept: "text/event-stream" },
      }), {});
      expect(response.status).toBe(405);
      expect(response.headers.get("allow")).toBe("POST");
      expect(response.headers.get("content-type")).toBe("application/json");
      expect(await response.json()).toMatchObject({
        jsonrpc: "2.0", id: null, error: { code: -32000 },
      });
    },
  );

  it("completes independent concurrent POST responses as JSON", async () => {
    const responses = await Promise.all([1, 2, 3].map((id) => post({
      jsonrpc: "2.0", id, method: "tools/list",
    })));
    for (const [index, response] of responses.entries()) {
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toBe("application/json");
      expect(response.headers.get("mcp-session-id")).toBeNull();
      expect(await response.json()).toMatchObject({
        id: index + 1,
        result: { tools: [
          { name: "helixar_inspect_mcp" },
          { name: "helixar_hdp_validate" },
          { name: "helixar_hdp_verify" },
          { name: "helixar_check_auth" },
          { name: "helixar_pq_readiness" },
        ] },
      });
    }
  });

  it("acknowledges notifications with an empty 202 response", async () => {
    const response = await post({ jsonrpc: "2.0", method: "notifications/initialized" });
    expect(response.status).toBe(202);
    expect(await response.text()).toBe("");
  });

  it("returns a completed error response for malformed JSON", async () => {
    const response = await worker.fetch(new Request(endpoint, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: "{",
    }), {});
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: { code: -32700 } });
  });

  it("supports a real MCP client through initialization, GET fallback and tool calls", async () => {
    const getStatuses: number[] = [];
    const transport = new StreamableHTTPClientTransport(new URL(endpoint), {
      fetch: async (input, init) => {
        const request = new Request(input, init);
        const response = await worker.fetch(request, {});
        if (request.method === "GET") getStatuses.push(response.status);
        return response;
      },
    });
    const client = new Client({ name: "worker-test", version: "1.0.0" });
    try {
      await client.connect(transport);
      expect((await client.listTools()).tools).toHaveLength(5);
      expect((await client.listResources()).resources[0]?.uri).toBe("helixar://rules");
      expect((await client.listResourceTemplates()).resourceTemplates[0]?.uriTemplate).toBe("helixar://rules/{id}");
      expect(JSON.parse((await client.readResource({ uri: "helixar://rules/S-001" })).contents[0]!.text as string).id).toBe("S-001");
      expect((await client.listPrompts()).prompts[0]?.name).toBe("review_mcp_server_before_install");
      expect((await client.getPrompt({ name: "review_mcp_server_before_install", arguments: { target: "example" } })).messages).toHaveLength(1);
      const result = await client.callTool({
        name: "helixar_hdp_validate",
        arguments: { chain: { root_principal: "user:a", hops: [] } },
      });
      expect(result.isError).not.toBe(true);
      expect(result.content).toEqual([expect.objectContaining({ type: "text" })]);
      expect(getStatuses).toEqual([405]);
    } finally {
      await client.close();
    }
  });
});

describe("Worker usage log", () => {
  beforeEach(() => vi.stubEnv("ANTHROPIC_API_KEY", ""));
  afterEach(() => { vi.unstubAllEnvs(); vi.restoreAllMocks(); });

  it("writes one line per request with the tool name and outcome, not the arguments", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const config = "-----BEGIN CERTIFICATE-----\nnot-a-real-cert\n-----END CERTIFICATE-----";
    const response = await post({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "helixar_pq_readiness", arguments: { config } } });
    expect(response.status).toBe(200);
    expect(log).toHaveBeenCalledTimes(1);
    const line = String(log.mock.calls[0]![0]);
    expect(JSON.parse(line)).toMatchObject({ event: "mcp_request", http_method: "POST", path: "/mcp", status: 200, rpc: ["tools/call"], tool: "helixar_pq_readiness", args: ["config"], outcome: "ok" });
    expect(line).not.toContain("not-a-real-cert");
  });

  it("logs a declined GET without reading a body", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await worker.fetch(new Request(endpoint, { method: "GET" }), {});
    expect(JSON.parse(String(log.mock.calls[0]![0]))).toMatchObject({ http_method: "GET", status: 405 });
  });
});

describe("hosted deep mode keys", () => {
  const manifest = JSON.stringify({ name: "demo", version: "1.0.0", tools: [{ name: "echo", description: "Echo text" }] });
  const deepCall = (api_key: string) => ({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "helixar_inspect_mcp", arguments: { target: manifest, mode: "deep", api_key } } });
  const result = async (response: Response) => JSON.parse(((await response.json()) as { result: { content: { text: string }[] } }).result.content[0]!.text);

  beforeEach(() => { vi.stubEnv("ANTHROPIC_API_KEY", ""); vi.spyOn(console, "log").mockImplementation(() => {}); });
  afterEach(() => { vi.unstubAllEnvs(); vi.restoreAllMocks(); });

  it("rejects a made-up key with the signup link", async () => {
    const { memoryD1 } = await import("./helpers/d1.js");
    const response = await worker.fetch(new Request(endpoint, {
      method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify(deepCall("anything")),
    }), { DB: memoryD1() });
    expect(await result(response)).toMatchObject({ error: "auth_required", message: expect.stringContaining("https://helixar.ai/mcp/") });
  });

  it("fails closed when the key database is not bound", async () => {
    expect(await result(await post(deepCall(`hx_${"a".repeat(43)}`)))).toMatchObject({ error: "auth_required", message: expect.stringContaining("unavailable") });
  });

  it("runs deep mode for an issued key and logs its id, not the key", async () => {
    const { memoryD1 } = await import("./helpers/d1.js");
    const { createPendingSignup, verifySignup } = await import("../src/lib/keys.js");
    const DB = memoryD1();
    const pending = await createPendingSignup(DB, { email: "dev@corp.example", country: "US", callerHash: "c" }) as { token: string };
    const issued = await verifySignup(DB, pending.token) as { key: string; id: string };
    const points: unknown[] = [];
    const response = await worker.fetch(new Request(endpoint, {
      method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify(deepCall(issued.key)),
    }), { DB, USAGE: { writeDataPoint: (p: unknown) => points.push(p) } });
    const out = await result(response);
    expect(out.error).toBeUndefined();
    expect(out.mode ?? out.assessment?.mode ?? "deep").toBe("deep");
    const line = String((console.log as unknown as { mock: { calls: unknown[][] } }).mock.calls.at(-1)![0]);
    expect(JSON.parse(line)).toMatchObject({ tool: "helixar_inspect_mcp", mode: "deep", key_id: issued.id, outcome: "ok" });
    expect(line).not.toContain(issued.key);
    expect(JSON.stringify(points)).toContain(issued.id);
    expect(JSON.stringify(points)).not.toContain(issued.key);
  });
});
