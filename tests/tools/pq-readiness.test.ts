import { generateKeyPairSync } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { guardedFetch } from "#url-guard";
import type { TlsBackend, TlsProbeResult } from "../../src/lib/tls-probe-types.js";

const backend = vi.hoisted(() => ({ current: { available: true, name: "test" } as TlsBackend }));
vi.mock("#url-guard", () => ({ guardedFetch: vi.fn() }));
vi.mock("#tls-probe", () => ({ get tlsBackend() { return backend.current; } }));

const { pqReadiness } = await import("../../src/tools/pq-readiness.js");

const target = "https://resource.example/mcp";
const resource = "https://resource.example/.well-known/oauth-protected-resource/mcp";
const issuer = "https://auth.example";
const asMeta = "https://auth.example/.well-known/oauth-authorization-server";
const jwksUri = "https://keys.example/jwks.json";
const ok = (status: number, text = "", headers: Record<string, string> = {}) => ({ ok: true as const, status, text, headers });
const rsa1024 = Buffer.alloc(128, 0xff).toString("base64url");

function endpoint(jwks: unknown = { keys: [{ kty: "EC", crv: "P-256", x: "a", y: "b" }] }) {
  vi.mocked(guardedFetch).mockImplementation(async (url) => {
    if (url === target) return ok(401, "", { "www-authenticate": `Bearer resource_metadata="${resource}"` });
    if (url === resource) return ok(200, JSON.stringify({ resource: target, authorization_servers: [issuer] }));
    if (url === asMeta) return ok(200, JSON.stringify({ issuer, authorization_endpoint: `${issuer}/a`, token_endpoint: `${issuer}/t`, jwks_uri: jwksUri, id_token_signing_alg_values_supported: ["RS256", "none"] }));
    if (url === jwksUri) return ok(200, JSON.stringify(jwks));
    return { ok: false as const, reason: "unavailable" };
  });
}
const tlsResult = (over: Partial<TlsProbeResult> = {}): TlsProbeResult => ({
  reachable: true, max_version: "TLS1.3", hybrid_only: { ok: true, group: "X25519MLKEM768" }, mixed: { ok: true, group: "X25519MLKEM768" },
  chain: [], chain_verified: true, ...over,
});

beforeEach(() => {
  vi.resetAllMocks();
  backend.current = { available: true, name: "test", probe: vi.fn(async (url: URL) => url.hostname === "resource.example" ? tlsResult({ hybrid_only: { ok: false, failure_kind: "tls" }, mixed: { ok: true, group: "X25519" } }) : tlsResult()) };
});

describe("helixar_pq_readiness", () => {
  it("requires exactly one of url or config", async () => {
    expect(await pqReadiness({})).toMatchObject({ error: "invalid_input" });
    expect(await pqReadiness({ url: target, config: "{}" })).toMatchObject({ error: "invalid_input" });
    expect(await pqReadiness({ url: "http://resource.example/mcp" })).toMatchObject({ error: "invalid_input" });
  });

  it("scans an endpoint: discovery, advertised algorithms, JWKS and TLS for each host", async () => {
    endpoint({ keys: [{ kty: "RSA", n: rsa1024, e: "AQAB" }] });
    const out = await pqReadiness({ url: target });
    if ("error" in out) throw new Error(out.message);
    expect(out.hosts).toEqual(["resource.example:443", "auth.example:443", "keys.example:443"]);
    expect(out.findings.map((f) => [f.rule_id, f.severity, f.location])).toEqual([
      ["SEN-PQ-007", "critical", asMeta],
      ["SEN-PQ-002", "high", "resource.example:443"],
      ["SEN-PQ-006", "high", jwksUri],
      ["SEN-PQ-007", "high", jwksUri],
    ]);
    const status = Object.fromEntries(out.checks.map((c) => [c.id, c.status]));
    expect(status).toMatchObject({
      "SEN-PQ-001": "pass", "SEN-PQ-002": "finding", "SEN-PQ-003": "pass", "SEN-PQ-005": "pass",
      "SEN-PQ-006": "finding", "SEN-PQ-007": "finding", "SEN-PQ-008": "not_applicable", "SEN-PQ-ERR": "pass",
    });
    expect(out.summary).toEqual({ info: 0, low: 0, medium: 0, high: 3, critical: 1 });
    expect(out.findings[0]!.refs).toEqual({ owasp_agentic: ["ASI03"] });
    expect(guardedFetch).toHaveBeenCalledWith(jwksUri, expect.objectContaining({ maxBytes: 262_144, followRedirects: false }));
    expect(vi.mocked(guardedFetch).mock.calls.some(([, options]) => options?.method === "OPTIONS")).toBe(false);
    expect(out.sources.sentinel_catalogue).toBe("2026.12.0");
  });

  it("reports TLS checks as not run where the runtime cannot control TLS groups", async () => {
    endpoint();
    backend.current = { available: false, name: "workers", reason: "the hosted Workers runtime cannot choose TLS key-exchange groups" };
    const out = await pqReadiness({ url: target });
    if ("error" in out) throw new Error(out.message);
    const byId = Object.fromEntries(out.checks.map((c) => [c.id, c]));
    for (const id of ["SEN-PQ-001", "SEN-PQ-002", "SEN-PQ-003", "SEN-PQ-004"]) {
      expect(byId[id]).toMatchObject({ status: "not_checked", reason: expect.stringContaining("Workers") });
    }
    expect(out.findings.filter((f) => f.rule_id === "SEN-PQ-ERR")).toHaveLength(3);
    expect(out.findings.some((f) => ["SEN-PQ-001", "SEN-PQ-002", "SEN-PQ-003"].includes(f.rule_id))).toBe(false);
    expect(out.scope.tls_backend).toBe("workers");
  });

  it("records where authorization discovery stopped", async () => {
    vi.mocked(guardedFetch).mockResolvedValue(ok(200));
    const out = await pqReadiness({ url: target });
    if ("error" in out) throw new Error(out.message);
    expect(out.findings).toContainEqual(expect.objectContaining({ rule_id: "SEN-PQ-005", severity: "info", detail: expect.stringContaining("initial request") }));
    expect(out.checks.find((c) => c.id === "SEN-PQ-006")).toMatchObject({ status: "not_checked", reason: "authorization server metadata was not reached" });
  });

  it("scans a config and never returns key values", async () => {
    const pem = generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }) as string;
    const out = await pqReadiness({ config: JSON.stringify({ mcpServers: { a: { env: { KEY: pem } } } }) });
    if ("error" in out) throw new Error(out.message);
    expect(out).toMatchObject({ input: "config", summary: { critical: 1 } });
    expect(out.checks.find((c) => c.id === "SEN-PQ-001")?.status).toBe("not_applicable");
    expect(out.checks.find((c) => c.id === "SEN-PQ-009")?.status).toBe("pass");
    expect(JSON.stringify(out)).not.toContain(pem.split("\n")[1]!);
    expect(guardedFetch).not.toHaveBeenCalled();
  });
});
