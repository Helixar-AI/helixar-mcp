import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  classifyJoseAlg, classifyJwk, classifyTlsGroup, cleanName, ir8547Dates, severityFor, worstSeverity,
} from "../../../src/lib/pq/classify.js";
import { evaluateChain } from "../../../src/lib/pq/certs.js";
import { evaluateAdvertised, evaluateJwks } from "../../../src/lib/pq/jose.js";

const fixture = (name: string) => readFileSync(new URL(`../../fixtures/pq/${name}`, import.meta.url), "utf8");
function pemCerts(text: string): Uint8Array[] {
  return [...text.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)]
    .map((m) => new Uint8Array(Buffer.from(m[1]!.replace(/\s+/g, ""), "base64")));
}
const b64url = (bytes: number) => Buffer.alloc(bytes, 0xff).toString("base64url");

describe("pq classification", () => {
  it("classifies TLS groups and JOSE algorithms like Sentinel", () => {
    expect(classifyTlsGroup("X25519MLKEM768")).toMatchObject({ alg_class: "hybrid", parameter_set: "ML-KEM-768", classical_component: "X25519" });
    expect(classifyTlsGroup("prime256v1")).toMatchObject({ alg_class: "classical-priority", algorithm: "P-256" });
    expect(classifyTlsGroup("secp384r1").alg_class).toBe("classical-interim");
    expect(classifyJoseAlg("none")).toMatchObject({ alg_class: "deprecated" });
    expect(severityFor(classifyJoseAlg("none"))).toBe("critical");
    expect(classifyJoseAlg("ML-DSA-65").alg_class).toBe("post-quantum");
    expect(classifyJoseAlg("ML-DSA-65-ES256").alg_class).toBe("hybrid");
    expect(severityFor(classifyJoseAlg("RS256"))).toBe("medium");
    expect(classifyJwk({ kty: "RSA", n: b64url(128) })).toMatchObject({ algorithm: "RSA-1024", alg_class: "deprecated" });
    expect(classifyJwk({ kty: "AKP", alg: "ML-DSA-65", pub: b64url(1952) }).alg_class).toBe("post-quantum");
    expect(classifyJwk({ kty: "AKP", alg: "ML-DSA-65", pub: b64url(100) }).alg_class).toBe("unknown");
    expect(ir8547Dates(classifyJwk({ kty: "RSA", n: b64url(256) }))).toEqual({ deprecated_after: "2030", disallowed_after: "2035" });
    expect(worstSeverity([classifyJoseAlg("ES384"), classifyJoseAlg("ES256")])).toBe("medium");
    expect(worstSeverity([classifyJoseAlg("ML-DSA-44")])).toBeUndefined();
    expect(cleanName("a\u0000b<script>")).toBe("a?b?script?");
  });
});

describe("certificate chains (SEN-PQ-004)", () => {
  it("passes a post-quantum chain", async () => {
    const out = await evaluateChain(pemCerts(fixture("mldsa65.pem")), "h:443", true);
    expect(out.findings).toEqual([]);
    expect(out.assets[0]).toMatchObject({ type: "certificate", name: "certificate 0", alg_class: "post-quantum", fingerprint: expect.stringMatching(/^sha256:[0-9a-f]{64}$/) });
  });
  it("rates a P-256 chain medium and a SHA-1 / RSA-1024 chain high", async () => {
    const ec = await evaluateChain(pemCerts(fixture("ec-p256.pem")), "h:443", true);
    expect(ec.findings).toMatchObject([{ rule_id: "SEN-PQ-004", severity: "medium" }]);
    expect(ec.findings[0]!.detail).toContain("0: P-256 (classical-priority), signature ECDSA-SHA256 (classical-interim)");
    const weak = await evaluateChain(pemCerts(fixture("rsa1024-sha1.pem")), "h:443", false, "self-signed certificate");
    expect(weak.findings).toMatchObject([{ severity: "high", detail: expect.stringContaining("signature sha1WithRSAEncryption (deprecated); chain verified: no (self-signed certificate)") }]);
  });
  it("names an issuer-signed signature from the issuer key", async () => {
    const out = await evaluateChain(pemCerts(fixture("chain_rsa1024_leaf_p384_issuer.pem")), "h:443", true);
    expect(out.findings[0]).toMatchObject({ severity: "high" });
    expect(out.findings[0]!.detail).toContain("0: RSA-1024 (deprecated)");
    expect(out.findings[0]!.detail).toContain("1: P-384 (classical-interim)");
  });
});

describe("JOSE (SEN-PQ-006, SEN-PQ-007)", () => {
  it("reports alg none in advertised signing algorithms", () => {
    const out = evaluateAdvertised({ id_token_signing_alg_values_supported: ["RS256", "none"], token_endpoint_auth_signing_alg_values_supported: "bad" }, "https://as/meta");
    expect(out.findings).toMatchObject([{ rule_id: "SEN-PQ-007", severity: "critical" }]);
    expect(out.assets.map((a) => a.name)).toEqual(["RSA", "none"]);
  });
  it("reports a JWKS without post-quantum keys at the worst class it holds", async () => {
    const out = await evaluateJwks({ keys: [
      { kty: "RSA", n: b64url(128), e: "AQAB" },
      { kty: "EC", crv: "P-256", x: "a", y: "b" },
      { kty: "RSA", use: "enc", n: b64url(256), e: "AQAB" },
    ] }, "https://as/jwks");
    expect(out.findings.map((f) => [f.rule_id, f.severity])).toEqual([["SEN-PQ-007", "high"], ["SEN-PQ-006", "high"]]);
    expect(out.findings[1]!.detail).toContain("JWKS has 2 signing keys");
    expect(JSON.stringify(out)).not.toContain(b64url(128));
  });
  it("passes a JWKS that includes an ML-DSA key", async () => {
    const out = await evaluateJwks({ keys: [{ kty: "EC", crv: "P-256", x: "a", y: "b" }, { kty: "AKP", alg: "ML-DSA-65", pub: b64url(1952) }] }, "j");
    expect(out.findings).toEqual([]);
  });
});
