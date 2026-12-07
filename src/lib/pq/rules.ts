// SEN-PQ rule catalogue. IDs, titles, default severities and remediation follow
// the public catalogue of Sentinel's pq module (Helixar-AI/sentinel v1.1.0,
// rules.yaml catalogue 2026.12.0) so findings line up with Sentinel's SARIF and
// CBOM output.

import type { PqSeverity } from "./classify.js";

export const SENTINEL_PQ_CATALOGUE = "2026.12.0";
export const SENTINEL_PQ_SOURCE = "Sentinel pq module v1.1.0 (preview): https://github.com/Helixar-AI/sentinel#pq-module-preview";
export const CHECKLIST_PQ_SOURCE = "MCP Security Checklist 1.1.1, Post-Quantum Readiness: https://github.com/Helixar-AI/mcp-security-checklist/blob/main/docs/08-post-quantum.md";

export type PqRuleId =
  | "SEN-PQ-001" | "SEN-PQ-002" | "SEN-PQ-003" | "SEN-PQ-004" | "SEN-PQ-005"
  | "SEN-PQ-006" | "SEN-PQ-007" | "SEN-PQ-008" | "SEN-PQ-009" | "SEN-PQ-010" | "SEN-PQ-ERR";

export interface PqRule {
  id: PqRuleId;
  title: string;
  /** Catalogue severity. For policy rules a finding takes the worst algorithm class it covers. */
  severity: PqSeverity;
  severity_source: "fixed" | "policy";
  category: "cryptography";
  mode: "quick";
  input: "url" | "config" | "url+config";
  description: string;
  remediation: string;
  source: string;
}

const rule = (
  id: PqRuleId, severity: PqSeverity, severity_source: PqRule["severity_source"], input: PqRule["input"],
  title: string, description: string, remediation: string,
): PqRule => ({ id, title, severity, severity_source, category: "cryptography", mode: "quick", input, description, remediation, source: SENTINEL_PQ_SOURCE });

export const PQ_RULES: PqRule[] = [
  rule("SEN-PQ-001", "high", "fixed", "url", "TLS 1.3 not supported",
    "The endpoint does not complete a TLS 1.3 handshake. Hybrid post-quantum key exchange is only defined for TLS 1.3.",
    "Enable TLS 1.3 on the endpoint and its TLS terminator."),
  rule("SEN-PQ-002", "high", "fixed", "url", "No hybrid post-quantum key exchange supported",
    "The endpoint rejects a TLS 1.3 handshake that offers only hybrid ML-KEM groups. Session keys stay exposed to harvest-now, decrypt-later collection.",
    "Enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024) on the TLS terminator. Current Go, Caddy, BoringSSL and OpenSSL 3.5+ support it."),
  rule("SEN-PQ-003", "low", "fixed", "url", "Hybrid supported, but server negotiates a classical group when both are offered",
    "The server supports hybrid key exchange but prefers a classical group when a client offers both.",
    "Configure the server's group preference to rank hybrid groups first."),
  rule("SEN-PQ-004", "medium", "policy", "url", "Certificate key or signature in a classical or deprecated class",
    "A certificate in the served chain uses a quantum-vulnerable or deprecated key or signature algorithm. Severity follows the classification of the weakest algorithm found.",
    "Plan a move to post-quantum or composite certificates as CA support arrives; replace deprecated algorithms (RSA below 2048, SHA-1) now."),
  rule("SEN-PQ-005", "info", "fixed", "url", "Authorisation chain not discoverable",
    "The MCP authorisation discovery chain could not be followed to the end without credentials. The detail names the stage where it stopped.",
    "Publish RFC 9728 protected resource metadata and RFC 8414 authorisation server metadata, as the MCP authorisation specification describes."),
  rule("SEN-PQ-006", "medium", "policy", "url", "No post-quantum token-signing key in JWKS",
    "None of the token-signing keys published in the JWKS is post-quantum or composite, so issued tokens rely only on quantum-vulnerable signatures.",
    "Add an ML-DSA (RFC 9964) or composite signing key to the JWKS and issue tokens with it."),
  rule("SEN-PQ-007", "critical", "policy", "url+config", "Deprecated or unsafe token algorithm (none, RSA below 2048)",
    "A token signing algorithm that provides no or weak integrity is advertised or used: alg none, or an RSA key below 2048 bits.",
    "Remove alg none from every advertised list and retire RSA keys below 2048 bits."),
  rule("SEN-PQ-008", "critical", "fixed", "config", "Private key or certificate embedded in agent or MCP config",
    "Key material is stored inline in an agent or MCP configuration file. A private key there is a credential exposure; certificates and public keys are recorded at INFO.",
    "Move private keys to a secrets manager or OS keychain and reference them indirectly."),
  rule("SEN-PQ-009", "low", "fixed", "config", "Classical SSH key referenced by agent config",
    "An agent configuration uses or references an SSH key with a quantum-vulnerable algorithm.",
    "Track SSH keys for migration once post-quantum SSH signatures are available in your tooling."),
  rule("SEN-PQ-010", "info", "fixed", "config", "Agent token in config signed with a classical algorithm",
    "A token stored in an agent configuration is signed with a quantum-vulnerable algorithm. The token value is not recorded.",
    "Prefer short-lived tokens issued at runtime and plan a move to post-quantum or composite token signatures."),
  rule("SEN-PQ-ERR", "info", "fixed", "url", "PQ TLS check could not run",
    "A TLS check for a host could not complete, so its transport posture is unknown. The detail names the host and cause.",
    "Check network reachability, or run the local stdio server on a runtime whose TLS library offers ML-KEM groups (OpenSSL 3.5 or newer), then re-run."),
];

export function pqRule(id: PqRuleId): PqRule {
  return PQ_RULES.find((entry) => entry.id === id)!;
}
