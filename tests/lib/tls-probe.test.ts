import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

// The probe connects only to addresses url-guard has vetted; the test servers
// listen on loopback, so the vetting step is replaced with a fixed answer.
const resolution = vi.hoisted(() => ({ value: { ok: true, address: "127.0.0.1", family: 4 } as { ok: true; address: string; family: 4 } | { ok: false; reason: string } }));
vi.mock("../../src/lib/url-guard.js", () => ({ resolvePublicAddress: vi.fn(async () => resolution.value) }));

const { probeTls, supportsHybridGroups } = await import("../../src/lib/tls-probe.js");

let dir: string | undefined;
let key: Buffer;
let cert: Buffer;
try {
  dir = mkdtempSync(join(tmpdir(), "pq-tls-"));
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"), "-days", "1", "-subj", "/CN=localhost"], { stdio: "ignore" });
  key = readFileSync(join(dir, "k.pem"));
  cert = readFileSync(join(dir, "c.pem"));
} catch {
  dir = undefined;
}
const hybrid = supportsHybridGroups();
const servers: tls.Server[] = [];
async function serve(options: tls.TlsOptions): Promise<URL> {
  const server = tls.createServer({ key, cert, ...options }, (socket) => socket.end());
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return new URL(`https://localhost:${(server.address() as { port: number }).port}/mcp`);
}
const deadline = () => Date.now() + 10_000;

beforeAll(() => { resolution.value = { ok: true, address: "127.0.0.1", family: 4 }; });
afterAll(() => {
  for (const server of servers) server.close();
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe.skipIf(!dir)("TLS probe against local servers", () => {
  it("reads the version, the served chain and verification state", async () => {
    const result = await probeTls(await serve({}), deadline());
    expect(result).toMatchObject({ reachable: true, max_version: "TLS1.3", chain_verified: false });
    expect(result.chain).toHaveLength(1);
  });

  it("reports the highest version of a TLS 1.2-only server", async () => {
    const result = await probeTls(await serve({ maxVersion: "TLSv1.2" }), deadline());
    expect(result.max_version).toBe("TLS1.2");
    if (hybrid) expect(result.hybrid_only).toMatchObject({ ok: false, failure_kind: "tls" });
  });

  it.skipIf(!hybrid)("distinguishes hybrid-preferring, classical-only and classical-preferring servers", async () => {
    const preferring = await probeTls(await serve({ ecdhCurve: "X25519MLKEM768:X25519" }), deadline());
    // Node 22 completes ML-KEM handshakes but does not name the group; later releases do.
    expect(preferring.hybrid_only.ok).toBe(true);
    expect(preferring.mixed.ok).toBe(true);
    expect([undefined, "X25519MLKEM768"]).toContain(preferring.hybrid_only.group);
    expect([undefined, "X25519MLKEM768"]).toContain(preferring.mixed.group);
    const classical = await probeTls(await serve({ ecdhCurve: "X25519:P-256" }), deadline());
    expect(classical.hybrid_only).toMatchObject({ ok: false, failure_kind: "tls" });
    // OpenSSL group tuples make the server choose X25519 even when the client offers a hybrid share.
    const classicalFirst = await probeTls(await serve({ ecdhCurve: "X25519/X25519MLKEM768" }), deadline());
    expect(classicalFirst.hybrid_only.ok).toBe(true);
    expect(classicalFirst.mixed).toMatchObject({ ok: true, group: "X25519" });
  });

  it("marks hybrid checks unsupported when the TLS library cannot offer ML-KEM", async () => {
    const url = await serve({});
    const spy = vi.spyOn(tls, "createSecureContext").mockImplementationOnce(() => { throw new Error("Failed to set ECDH curve"); });
    const result = await probeTls(url, deadline());
    spy.mockRestore();
    expect(result.reachable).toBe(true);
    expect(result.hybrid_only).toMatchObject({ ok: false, failure_kind: "unsupported" });
  });

  it("does not connect to an address url-guard refuses", async () => {
    resolution.value = { ok: false, reason: "blocked_address: private/reserved range" };
    const result = await probeTls(new URL("https://internal.example/mcp"), deadline());
    resolution.value = { ok: true, address: "127.0.0.1", family: 4 };
    expect(result).toMatchObject({ reachable: false, error: "blocked_address: private/reserved range" });
  });
});
