// Certificate chain classification (SEN-PQ-004) from DER certificates, leaf first.
//
// Node's TLS stack completes the chain from the local trust store, so it can
// include a root the server never sent (Sentinel's Go helper sees only the
// served certificates). A self-issued certificate at the end of a longer chain
// is treated as the trust anchor: it is listed and inventoried, but neither its
// key nor its self-signature is rated, since clients trust it by configuration.

import { parseCertificate, sha256Hex, type CertFacts } from "./der.js";
import { classifyCertSignature, classifyKeyFacts, cleanName, unknown, type Classification } from "./classify.js";
import { asset, makeFinding, push, type Evaluation } from "./model.js";

export async function evaluateChain(chain: Uint8Array[], location: string, verified: boolean, verifyError?: string): Promise<Evaluation> {
  const out: Evaluation = { assets: [], findings: [] };
  if (!chain.length) return out;
  const parsed: (CertFacts | undefined)[] = chain.map((der) => parseCertificate(der));
  const keys: Classification[] = parsed.map((facts) => facts ? classifyKeyFacts(facts.key) : unknown("unparseable-certificate"));
  const classes: Classification[] = [];
  const lines: string[] = [];
  for (let i = 0; i < parsed.length; i++) {
    const facts = parsed[i];
    const key = keys[i]!;
    const issuer = parsed[i + 1] ? keys[i + 1] : undefined;
    const signature = facts ? classifyCertSignature(facts.signatureOid, issuer) : unknown("unparseable-certificate");
    const anchor = i > 0 && i === parsed.length - 1 && facts?.selfIssued === true;
    if (anchor) {
      lines.push(`${i}: ${key.algorithm} (${key.alg_class}), trust anchor, not rated`);
    } else {
      classes.push(key, signature);
      lines.push(`${i}: ${key.algorithm} (${key.alg_class}), signature ${signature.algorithm} (${signature.alg_class})`);
    }
    if (!facts) continue;
    const fingerprint = await sha256Hex(facts.spki);
    out.assets.push(asset("certificate", key, location, "certificate", { name: `certificate ${i}`, fingerprint }));
    out.assets.push(asset("algorithm", signature, location, "certificate"));
  }
  const verdict = verified ? "yes" : `no (${cleanName(verifyError ?? "unknown error")})`;
  push(out, makeFinding("SEN-PQ-004", `Certificate chain of ${location}: ${lines.join("; ")}; chain verified: ${verdict}`, location, classes));
  return out;
}
