// Endpoint and config scans for post-quantum readiness. Follows the scope of
// Sentinel's pq module, within this server's limits: one authorization server
// (the first advertised), its JWKS, and TLS checks only where the runtime can
// control the key-exchange groups it offers.

import { budgetedRequest, probe, type Request } from "../auth-probe.js";
import type { TlsBackend } from "../tls-probe-types.js";
import { cleanName } from "./classify.js";
import { evaluateChain } from "./certs.js";
import { scanConfig } from "./configscan.js";
import { evaluateAdvertised, evaluateJwks } from "./jose.js";
import { makeFinding, push, type Evaluation } from "./model.js";
import type { PqRuleId } from "./rules.js";
import { evaluateTls } from "./tls.js";

export const PQ_MAX_REQUESTS = 10;
export const PQ_BUDGET_MS = 20_000;
export const MAX_JWKS_BYTES = 262_144;
export const MAX_TLS_HOSTS = 3;

export interface ScanOutcome extends Evaluation {
  /** Rules that ran to a result (pass or finding). */
  evaluated: Set<PqRuleId>;
  /** Why a rule that applies to this input did not run. */
  not_checked: Map<PqRuleId, string>;
  hosts: string[];
}

function hostLocation(url: URL): string {
  return `${url.hostname}:${url.port || "443"}`;
}

function httpsUrl(value: unknown): URL | undefined {
  if (typeof value !== "string") return undefined;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password ? url : undefined;
  } catch { return undefined; }
}

async function fetchJwks(url: URL, request: Request): Promise<unknown | string> {
  const response = await request(url.href, { maxBytes: MAX_JWKS_BYTES });
  if (!response) return "request budget exhausted";
  if (!response.ok) return response.reason;
  if (response.status < 200 || response.status >= 300) return `status ${response.status}`;
  try { return JSON.parse(response.text) as unknown; } catch { return "JWKS is not valid JSON"; }
}

export async function scanEndpoint(target: string, backend: TlsBackend): Promise<ScanOutcome> {
  const out: ScanOutcome = { assets: [], findings: [], evaluated: new Set(), not_checked: new Map(), hosts: [] };
  const merge = (part: Evaluation) => { out.assets.push(...part.assets); out.findings.push(...part.findings); };
  const deadlineMs = Date.now() + PQ_BUDGET_MS;
  const request = budgetedRequest(PQ_MAX_REQUESTS, PQ_BUDGET_MS);
  const targetUrl = new URL(target);
  const location = targetUrl.href;
  const tlsHosts = new Map<string, URL>([[hostLocation(targetUrl), targetUrl]]);

  // Authorization discovery (SEN-PQ-005), then advertised algorithms and JWKS (SEN-PQ-006, 007).
  const auth = await probe(target, { request, cors: false });
  const chain = auth.discovery;
  out.evaluated.add("SEN-PQ-005");
  if (chain.stopped_at) {
    push(out, makeFinding("SEN-PQ-005", `Authorisation chain stopped at ${chain.stopped_at}: ${cleanName(chain.reason ?? "unknown")}`, location));
  }
  const metadata = chain.authorization_server_metadata;
  const asUrl = httpsUrl(chain.authorization_server);
  if (asUrl) tlsHosts.set(hostLocation(asUrl), asUrl);
  if (metadata) {
    const metadataLocation = chain.authorization_server_metadata_url ?? chain.authorization_server ?? location;
    merge(evaluateAdvertised(metadata, metadataLocation));
    out.evaluated.add("SEN-PQ-007");
    const jwksUrl = httpsUrl(metadata.jwks_uri);
    if (!jwksUrl) {
      const reason = metadata.jwks_uri === undefined ? "metadata does not publish jwks_uri" : "jwks_uri is not an HTTPS URL";
      push(out, makeFinding("SEN-PQ-005", `Authorisation chain stopped at JWKS: ${reason} (authorisation server ${cleanName(chain.authorization_server)})`, location));
      out.not_checked.set("SEN-PQ-006", reason);
    } else {
      tlsHosts.set(hostLocation(jwksUrl), jwksUrl);
      const jwks = await fetchJwks(jwksUrl, request);
      if (typeof jwks === "string") {
        push(out, makeFinding("SEN-PQ-005", `Authorisation chain stopped at JWKS: ${cleanName(jwks)} (authorisation server ${cleanName(chain.authorization_server)})`, location));
        out.not_checked.set("SEN-PQ-006", `JWKS could not be read: ${cleanName(jwks)}`);
      } else {
        merge(await evaluateJwks(jwks, jwksUrl.href));
        out.evaluated.add("SEN-PQ-006");
      }
    }
  } else {
    out.not_checked.set("SEN-PQ-006", "authorization server metadata was not reached");
    out.not_checked.set("SEN-PQ-007", "authorization server metadata was not reached");
  }

  // TLS (SEN-PQ-001 to 004) for the target, the authorization server and the JWKS host.
  const hosts = [...tlsHosts.entries()].slice(0, MAX_TLS_HOSTS);
  out.hosts = hosts.map(([name]) => name);
  out.evaluated.add("SEN-PQ-ERR");
  if (!backend.available || !backend.probe) {
    const reason = backend.reason ?? "TLS checks are not available in this runtime";
    for (const id of ["SEN-PQ-001", "SEN-PQ-002", "SEN-PQ-003", "SEN-PQ-004"] as const) out.not_checked.set(id, reason);
    for (const [name] of hosts) push(out, makeFinding("SEN-PQ-ERR", `TLS checks for ${name} did not run: ${reason}`, name));
    return out;
  }
  const probeTls = backend.probe;
  const results = await Promise.all(hosts.map(async ([name, url]) => ({ name, result: await probeTls(url, deadlineMs) })));
  let hybridUnsupported: string | undefined;
  for (const { name, result } of results) {
    merge(evaluateTls(result, name));
    if (!result.reachable) continue;
    out.evaluated.add("SEN-PQ-001");
    if (result.hybrid_only.failure_kind === "unsupported") hybridUnsupported = result.hybrid_only.error;
    else if (result.hybrid_only.ok || result.hybrid_only.failure_kind === "tls") out.evaluated.add("SEN-PQ-002");
    if (result.hybrid_only.ok && result.mixed.ok && result.mixed.group) out.evaluated.add("SEN-PQ-003");
    else if (result.hybrid_only.ok && result.mixed.ok) out.not_checked.set("SEN-PQ-003", "this runtime's TLS library does not report the negotiated key-exchange group");
    else if (result.hybrid_only.failure_kind === "tls") out.not_checked.set("SEN-PQ-003", "hybrid key exchange is not supported, so there is no group preference to check");
    if (result.chain.length) {
      merge(await evaluateChain(result.chain, name, result.chain_verified, result.verify_error));
      out.evaluated.add("SEN-PQ-004");
    }
  }
  if (hybridUnsupported) {
    for (const id of ["SEN-PQ-002", "SEN-PQ-003"] as const) if (!out.evaluated.has(id)) out.not_checked.set(id, cleanName(hybridUnsupported));
  }
  for (const id of ["SEN-PQ-001", "SEN-PQ-002", "SEN-PQ-003", "SEN-PQ-004"] as const) {
    if (!out.evaluated.has(id) && !out.not_checked.has(id)) out.not_checked.set(id, "no host completed the handshake this check needs");
  }
  return out;
}

export async function scanConfigText(text: string): Promise<ScanOutcome & { format: "json" | "text"; truncated: boolean }> {
  const result = await scanConfig(text);
  return {
    ...result,
    evaluated: new Set<PqRuleId>(["SEN-PQ-007", "SEN-PQ-008", "SEN-PQ-009", "SEN-PQ-010"]),
    not_checked: new Map(),
    hosts: [],
  };
}
