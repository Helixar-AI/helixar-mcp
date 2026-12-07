// SEN-PQ-001 to 003 and SEN-PQ-ERR from one TLS probe result. Mirrors
// evaluate_tls in Sentinel's tlsprobe.py.

import type { TlsProbeResult } from "../tls-probe-types.js";
import { classifyTlsGroup, classifyTlsVersion, cleanName, type Classification } from "./classify.js";
import { asset, makeFinding, push, type Evaluation } from "./model.js";

export function evaluateTls(result: TlsProbeResult, location: string): Evaluation {
  const out: Evaluation = { assets: [], findings: [] };
  if (!result.reachable) {
    push(out, makeFinding("SEN-PQ-ERR", `TLS handshake to ${location} failed: ${cleanName(result.error ?? "unknown error")}`, location));
    return out;
  }
  const version = result.max_version ?? "unknown";
  if (version !== "TLS1.3") {
    let detail = `TLS 1.3 is not supported by ${location}; highest version accepted: ${cleanName(version)}`;
    if (version === "TLS1.0" || version === "TLS1.1" || version === "below TLS1.2") detail += " (deprecated: below TLS 1.2)";
    push(out, makeFinding("SEN-PQ-001", detail, location, [classifyTlsVersion(version)]));
  }
  let negotiated: Classification | undefined;
  for (const attempt of [result.mixed, result.hybrid_only]) {
    if (attempt.ok && attempt.group) { negotiated = classifyTlsGroup(attempt.group); break; }
  }
  const hybrid = result.hybrid_only;
  if (!hybrid.ok) {
    if (hybrid.failure_kind === "tls") {
      push(out, makeFinding("SEN-PQ-002",
        `No hybrid post-quantum key exchange is supported by ${location}: a handshake offering only X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 was refused`,
        location, negotiated ? [negotiated] : []));
    } else {
      push(out, makeFinding("SEN-PQ-ERR", `Hybrid key-exchange probe of ${location} could not complete: ${cleanName(hybrid.error ?? hybrid.failure_kind ?? "unknown error")}`, location));
    }
  } else if (result.mixed.ok && result.mixed.group) {
    // Without a group name (Node 22 does not name ML-KEM groups) the preference is unknown: no finding.
    const group = classifyTlsGroup(result.mixed.group ?? "");
    if (group.alg_class !== "hybrid") {
      push(out, makeFinding("SEN-PQ-003",
        `${location} supports hybrid key exchange but negotiated the classical group ${group.algorithm} when hybrid and classical groups were both offered`,
        location, [group]));
    }
  }
  out.assets.push(asset("protocol", classifyTlsVersion(version), location, "tls-handshake", { name: `TLS (${cleanName(version)})` }));
  if (negotiated) out.assets.push(asset("algorithm", negotiated, location, "tls-handshake"));
  return out;
}
