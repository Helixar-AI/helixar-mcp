import { describe, expect, it } from "vitest";
import { summarize } from "../../src/lib/usage-log.js";

const base = { httpMethod: "POST", pathname: "/mcp", status: 200, durationMs: 12.4 };

describe("usage log record", () => {
  it("records the tool, mode, argument names and outcome of a tool call without any argument value", () => {
    const secret = "sk-live-SECRET-VALUE";
    const record = summarize({
      ...base,
      userAgent: "claude-user/1.0",
      requestBody: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "helixar_inspect_mcp", arguments: { mode: "deep", api_key: secret, target: "https://private.example/mcp", unexpected: "x" } } },
      responseBody: { jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: secret }], isError: true } },
    });
    expect(record).toEqual({
      event: "mcp_request", http_method: "POST", path: "/mcp", status: 200, duration_ms: 12,
      user_agent: "claude-user/1.0", rpc: ["tools/call"], tool: "helixar_inspect_mcp", mode: "deep",
      args: ["api_key", "mode", "target"], outcome: "tool_error",
    });
    const line = JSON.stringify(record);
    expect(line).not.toContain(secret);
    expect(line).not.toContain("private.example");
    expect(line).not.toContain("unexpected");
  });

  it("records the client and protocol version from initialize", () => {
    expect(summarize({ ...base, requestBody: { method: "initialize", params: { protocolVersion: "2025-06-18", clientInfo: { name: "claude-ai", version: "0.1.0" } } } }))
      .toMatchObject({ rpc: ["initialize"], client: "claude-ai", client_version: "0.1.0", protocol_version: "2025-06-18" });
  });

  it("drops a mode outside the enum, marks JSON-RPC errors and buckets unknown paths", () => {
    const record = summarize({ ...base, pathname: "/wp-admin/x.php", requestBody: { method: "tools/call", params: { name: "helixar_check_auth", arguments: { mode: "anything else" } } }, responseBody: { error: { code: -32602 } } });
    expect(record.mode).toBeUndefined();
    expect(record).toMatchObject({ path: "other", outcome: "rpc_error" });
  });

  it("strips control characters and caps field length", () => {
    const record = summarize({ ...base, userAgent: "a\nb".padEnd(500, "c"), requestBody: { method: "initialize", params: { clientInfo: { name: "x\u0000y" } } } });
    expect(record.user_agent).toHaveLength(120);
    expect(record.user_agent!.startsWith("a?b")).toBe(true);
    expect(record.client).toBe("x?y");
  });
});
