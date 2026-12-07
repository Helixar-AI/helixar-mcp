// Advertised JOSE algorithms and JWKS evaluation (SEN-PQ-006, SEN-PQ-007).
// Keys are identified by their RFC 7638 thumbprint; key material is never copied.

import { sha256Hex } from "./der.js";
import { classifyJoseAlg, classifyJwk, type AlgClass, type Classification } from "./classify.js";
import { asset, makeFinding, push, type Evaluation } from "./model.js";

export const MAX_ADVERTISED_FIELDS = 50;
export const MAX_JWKS_KEYS = 200;

const SIGNING_FIELD = /^[a-z_]+_signing_alg_values_supported$/;
const ENCRYPTION_FIELD = /^[a-z_]+_encryption_alg_values_supported$/;
const PQ_CLASSES: AlgClass[] = ["post-quantum", "hybrid"];

/** Classify the algorithm lists advertised in authorisation server metadata. */
export function evaluateAdvertised(metadata: Record<string, unknown>, location: string): Evaluation {
  const out: Evaluation = { assets: [], findings: [] };
  const fields = Object.keys(metadata)
    .filter((key) => SIGNING_FIELD.test(key) || ENCRYPTION_FIELD.test(key))
    .sort()
    .slice(0, MAX_ADVERTISED_FIELDS);
  for (const field of fields) {
    const values = metadata[field];
    if (!Array.isArray(values)) continue;
    const signing = SIGNING_FIELD.test(field);
    const seen = new Set<string>();
    let none: Classification | undefined;
    for (const alg of values) {
      if (typeof alg !== "string" || seen.has(alg)) continue;
      seen.add(alg);
      const c = classifyJoseAlg(alg, signing ? "signature" : "key-exchange");
      out.assets.push(asset("algorithm", c, `${location}#${field}`, "advertised-alg"));
      if (signing && alg === "none") none = c;
    }
    if (none) push(out, makeFinding("SEN-PQ-007", `${field} advertises "none"`, location, [none]));
  }
  return out;
}

/** RFC 7638 thumbprint over the required members of a public JWK. */
export async function jwkThumbprint(key: Record<string, unknown>): Promise<string> {
  const required: Record<string, string[]> = { RSA: ["e", "kty", "n"], EC: ["crv", "kty", "x", "y"], OKP: ["crv", "kty", "x"], AKP: ["alg", "kty", "pub"] };
  const members = required[String(key.kty)] ?? ["kty"];
  const canonical = JSON.stringify(Object.fromEntries(members.map((m) => [m, key[m]])));
  return sha256Hex(canonical);
}

/** Classify every signing key of a JWKS and report readiness and weak keys. */
export async function evaluateJwks(jwks: unknown, location: string): Promise<Evaluation> {
  const out: Evaluation = { assets: [], findings: [] };
  const keys = jwks && typeof jwks === "object" ? (jwks as Record<string, unknown>).keys : undefined;
  if (!Array.isArray(keys)) return out;
  const signing: Classification[] = [];
  let skipped = 0;
  for (const key of keys.slice(0, MAX_JWKS_KEYS)) {
    if (!key || typeof key !== "object" || Array.isArray(key)) { skipped++; continue; }
    const jwk = key as Record<string, unknown>;
    if ("use" in jwk && jwk.use !== "sig") continue;
    const c = classifyJwk(jwk);
    const thumbprint = await jwkThumbprint(jwk);
    signing.push(c);
    out.assets.push(asset("public-key", c, location, "jwks", { fingerprint: thumbprint }));
    if (c.alg_class === "unknown") skipped++;
    const bits = /^RSA-(\d+)$/.exec(c.algorithm)?.[1];
    if (jwk.kty === "RSA" && bits && Number(bits) < 2048) {
      push(out, makeFinding("SEN-PQ-007", `JWKS key ${thumbprint} is ${c.algorithm}`, location, [c]));
    }
  }
  if (!signing.length) return out;
  const hasPq = signing.some((c) => PQ_CLASSES.includes(c.alg_class));
  if (!hasPq) {
    const counts = new Map<string, number>();
    for (const c of signing) if (c.alg_class !== "unknown") counts.set(c.alg_class, (counts.get(c.alg_class) ?? 0) + 1);
    const perClass = [...counts.keys()].sort().map((k) => `${k} ${counts.get(k)}`).join(", ");
    push(out, makeFinding("SEN-PQ-006",
      `JWKS has ${signing.length} signing keys and none is post-quantum or hybrid (${perClass || "no classified keys"}); ${skipped} skipped as malformed or unknown`,
      location, signing));
  }
  return out;
}
