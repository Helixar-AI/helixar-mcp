import { describe, expect, it } from "vitest";
import { evaluateTls } from "../../../src/lib/pq/tls.js";
import type { TlsProbeResult } from "../../../src/lib/tls-probe-types.js";

const base: TlsProbeResult = {
  reachable: true, max_version: "TLS1.3",
  hybrid_only: { ok: true, group: "X25519MLKEM768" }, mixed: { ok: true, group: "X25519MLKEM768" },
  chain: [], chain_verified: true,
};
const ids = (result: TlsProbeResult) => evaluateTls(result, "h:443").findings.map((f) => [f.rule_id, f.severity]);

describe("TLS evaluation (SEN-PQ-001 to 003)", () => {
  it("passes a host that prefers hybrid key exchange", () => {
    expect(ids(base)).toEqual([]);
  });
  it("reports a refused hybrid-only handshake and a missing TLS 1.3", () => {
    expect(ids({ ...base, max_version: "TLS1.2", hybrid_only: { ok: false, failure_kind: "tls", error: "ERR_SSL_TLS_ALERT_HANDSHAKE_FAILURE" }, mixed: { ok: false, failure_kind: "tls" } }))
      .toEqual([["SEN-PQ-001", "high"], ["SEN-PQ-002", "high"]]);
  });
  it("reports a classical group chosen when both are offered", () => {
    expect(ids({ ...base, mixed: { ok: true, group: "X25519" } })).toEqual([["SEN-PQ-003", "low"]]);
  });
  it("does not report a classical group when the runtime cannot name the negotiated group", () => {
    // Node 22 completes ML-KEM handshakes but getEphemeralKeyInfo() returns no name for them.
    expect(ids({ ...base, hybrid_only: { ok: true }, mixed: { ok: true } })).toEqual([]);
  });
  it("reports a runtime without ML-KEM as a check that could not run, not as missing hybrid support", () => {
    const unsupported = { ok: false, failure_kind: "unsupported" as const, error: "TLS library 3.0.15 cannot offer ML-KEM groups" };
    expect(ids({ ...base, hybrid_only: unsupported, mixed: unsupported })).toEqual([["SEN-PQ-ERR", "info"]]);
  });
  it("reports an unreachable host as a check that could not run", () => {
    expect(ids({ ...base, reachable: false, error: "blocked_address: private/reserved range" })).toEqual([["SEN-PQ-ERR", "info"]]);
  });
});
