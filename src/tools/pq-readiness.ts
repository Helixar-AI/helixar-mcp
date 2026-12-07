// helixar_pq_readiness: post-quantum readiness of an MCP deployment, following
// the opt-in pq module of Helixar-AI/sentinel (v1.1.0, preview) and section 08
// of the MCP Security Checklist.
//
// url:    TLS 1.3, hybrid ML-KEM key exchange, certificate chain, MCP
//         authorization discovery, advertised JOSE algorithms and JWKS keys.
//         TLS checks run only where the runtime controls TLS groups (stdio on
//         a TLS library with ML-KEM); the hosted Worker reports them as not run.
// config: key material, SSH keys and tokens in a pasted agent or MCP config.

import { z } from "zod";
import { tlsBackend } from "#tls-probe";
import { SEVERITY_ORDER, type PqSeverity } from "../lib/pq/classify.js";
import { MAX_CONFIG_BYTES } from "../lib/pq/configscan.js";
import { CHECKLIST_PQ_SOURCE, PQ_RULES, SENTINEL_PQ_CATALOGUE, SENTINEL_PQ_SOURCE, type PqRuleId } from "../lib/pq/rules.js";
import { scanConfigText, scanEndpoint, type ScanOutcome } from "../lib/pq/scanner.js";
import { CheckAuthInputSchema } from "./check-auth.js";

export const PqReadinessInputSchema = z.object({
  url: CheckAuthInputSchema.shape.url.optional()
    .describe("Public HTTPS MCP endpoint, without credentials, query or fragment"),
  config: z.string().min(1).max(MAX_CONFIG_BYTES).optional()
    .describe("Contents of an agent or MCP config file (JSON, dotenv or other text). Values are never returned."),
}).superRefine((value, ctx) => {
  if ((value.url !== undefined) === (value.config !== undefined)) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: "provide exactly one of url or config" });
  }
});
export type PqReadinessInput = z.infer<typeof PqReadinessInputSchema>;

export type PqCheckStatus = "pass" | "finding" | "not_checked" | "not_applicable";

const URL_SCOPE = {
  checked: [
    "highest TLS version each probed host accepts",
    "whether each host completes a TLS 1.3 handshake offering only X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024",
    "which group each host negotiates when hybrid and classical groups are offered together",
    "key and signature algorithms of the certificate chain each host sends, and whether it verifies",
    "MCP authorization discovery without credentials (RFC 9728, RFC 8414 / OpenID discovery), advertised JOSE signing algorithms and JWKS signing keys",
  ],
  not_checked: [
    "anything that needs credentials, and whether issued tokens use the advertised algorithms",
    "downgrade, fuzzing or any other active testing",
    "certificate expiry, revocation or hostname policy beyond chain verification",
    "authorization servers after the first advertised one; JWKS keys marked use: enc; more than 200 JWKS keys",
    "hosts that resolve to private, link-local, reserved or metadata addresses",
  ],
  does_not_prove: [
    "that other clients, network locations or server instances see the same thing: results show what this server observed at scan time",
    "that any algorithm is attackable today: ratings follow NIST IR 8547 and NSA CNSA 2.0 migration guidance",
  ],
};

const CONFIG_SCOPE = {
  checked: [
    "PEM blocks, base64 DER keys and certificates, OpenSSH private and public keys, SSH identity file names, and JWT headers (including alg none)",
  ],
  not_checked: [
    "files the config names (envFile, env_file, identity files): this server cannot read the caller's disk",
    "HDP tokens and key documents, key material in other encodings (hex, PKCS#12, values split across fields), and whether a credential is valid or in use",
  ],
  does_not_prove: [
    "that a config without findings holds no secrets: it means none of the encodings above were present",
  ],
};

function checks(outcome: ScanOutcome, mode: "url" | "config") {
  return PQ_RULES.map((rule) => {
    const applies = rule.input === "url+config" || rule.input === mode;
    let status: PqCheckStatus;
    let reason: string | undefined;
    if (!applies) status = "not_applicable";
    else if (outcome.findings.some((f) => f.rule_id === rule.id)) status = "finding";
    else if (outcome.evaluated.has(rule.id)) status = "pass";
    else { status = "not_checked"; reason = outcome.not_checked.get(rule.id) ?? "not reached"; }
    return { id: rule.id, title: rule.title, status, ...(reason ? { reason } : {}) };
  });
}

function summarize(outcome: ScanOutcome) {
  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0])) as Record<PqSeverity, number>;
  for (const finding of outcome.findings) counts[finding.severity]++;
  return counts;
}

function sortFindings(outcome: ScanOutcome) {
  const order = (id: PqRuleId) => PQ_RULES.findIndex((rule) => rule.id === id);
  return [...outcome.findings].sort((a, b) =>
    SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity) || order(a.rule_id) - order(b.rule_id));
}

function dedupeAssets(outcome: ScanOutcome) {
  const seen = new Set<string>();
  return outcome.assets.filter((entry) => {
    const key = JSON.stringify([entry.type, entry.name, entry.location, entry.fingerprint, entry.json_path]);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export async function pqReadiness(input: PqReadinessInput) {
  const parsed = PqReadinessInputSchema.safeParse(input);
  if (!parsed.success) {
    return { error: "invalid_input" as const, message: parsed.error.issues.map((issue) => issue.message).join("; ") };
  }
  const { url, config } = parsed.data;
  const mode = url !== undefined ? "url" as const : "config" as const;
  const outcome = url !== undefined ? await scanEndpoint(url, tlsBackend) : await scanConfigText(config!);
  return {
    ...(url !== undefined ? { target: url, hosts: outcome.hosts } : { input: "config" as const }),
    findings: sortFindings(outcome),
    checks: checks(outcome, mode),
    summary: summarize(outcome),
    inventory: dedupeAssets(outcome),
    ...("truncated" in outcome && outcome.truncated ? { truncated: true } : {}),
    scope: {
      ...(mode === "url" ? URL_SCOPE : CONFIG_SCOPE),
      ...(mode === "url" ? { tls_backend: tlsBackend.name } : {}),
    },
    sources: {
      sentinel: SENTINEL_PQ_SOURCE,
      sentinel_catalogue: SENTINEL_PQ_CATALOGUE,
      checklist: CHECKLIST_PQ_SOURCE,
      references: ["NIST IR 8547", "NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)", "NSA CNSA 2.0"],
    },
  };
}
