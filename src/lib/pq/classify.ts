// Algorithm classification and severity policy for the post-quantum checks.
// Mirrors the public tables of Sentinel's pq module (sentinel/pq/classify.py,
// catalogue 2026.12.0): ratings follow NIST IR 8547 and NSA CNSA 2.0 migration
// guidance. Deprecated ratings (SHA-1, RSA below 2048 bits, alg none) are
// weaknesses independent of quantum computing.

import type { KeyFacts } from "./der.js";

export type AlgClass =
  | "post-quantum"
  | "hybrid"
  | "classical-interim"
  | "classical-priority"
  | "deprecated"
  | "not-applicable"
  | "unknown";

export type Usage = "signature" | "key-exchange" | "protocol";
export type PqSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface Classification {
  alg_class: AlgClass;
  algorithm: string;
  usage: Usage;
  parameter_set?: string;
  nist_level?: number;
  security_bits?: number;
  classical_component?: string;
  quantum_vulnerable: boolean;
}

const SECURITY_BITS: Record<string, number> = {
  "RSA-2048": 112, "RSA-3072": 128, "RSA-4096": 128,
  "P-256": 128, X25519: 128, Ed25519: 128, "P-384": 192, "P-521": 256, Ed448: 224,
};

const MLDSA: Record<string, [level: number, publicKeyBytes: number]> = {
  "ML-DSA-44": [2, 1312], "ML-DSA-65": [3, 1952], "ML-DSA-87": [5, 2592],
};
const MLKEM_LEVELS: Record<string, number> = { "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5 };
const SLH_LEVELS: Record<string, number> = { "128": 1, "192": 3, "256": 5 };
const COMPOSITE_MIN_CLASSICAL_PK = 32;

export const HYBRID_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] as const;
const HYBRID: Record<string, [name: string, kem: string, classical: string]> = {
  x25519mlkem768: ["X25519MLKEM768", "ML-KEM-768", "X25519"],
  secp256r1mlkem768: ["SecP256r1MLKEM768", "ML-KEM-768", "P-256"],
  secp384r1mlkem1024: ["SecP384r1MLKEM1024", "ML-KEM-1024", "P-384"],
};
const CLASSICAL_GROUPS: Record<string, [name: string, cls: AlgClass]> = {
  x25519: ["X25519", "classical-priority"],
  secp256r1: ["P-256", "classical-priority"],
  prime256v1: ["P-256", "classical-priority"],
  "p-256": ["P-256", "classical-priority"],
  secp384r1: ["P-384", "classical-interim"],
  "p-384": ["P-384", "classical-interim"],
  secp521r1: ["P-521", "classical-interim"],
  "p-521": ["P-521", "classical-interim"],
};

const CURVES: Record<string, string> = {
  "p-256": "P-256", secp256r1: "P-256", prime256v1: "P-256", "1.2.840.10045.3.1.7": "P-256",
  "p-384": "P-384", secp384r1: "P-384", "1.3.132.0.34": "P-384",
  "p-521": "P-521", secp521r1: "P-521", "1.3.132.0.35": "P-521",
};
const EC_CLASSES: Record<string, AlgClass> = { "P-256": "classical-priority", "P-384": "classical-interim", "P-521": "classical-interim" };
const OKP = new Set(["Ed25519", "Ed448", "X25519", "X448"]);

const TLS_VERSIONS: Record<string, AlgClass> = {
  "TLS1.0": "deprecated", "TLS1.1": "deprecated", "TLS1.2": "not-applicable", "TLS1.3": "not-applicable",
};

const COMPOSITE_SUFFIX: Record<string, string> = { ES256: "P-256", ES384: "P-384", Ed25519: "Ed25519" };
const COMPOSITE_ALGS: Record<string, [ml: string, suffix: string]> = {
  "ML-DSA-44-ES256": ["ML-DSA-44", "ES256"],
  "ML-DSA-65-ES256": ["ML-DSA-65", "ES256"],
  "ML-DSA-65-ES384": ["ML-DSA-65", "ES384"],
  "ML-DSA-87-ES384": ["ML-DSA-87", "ES384"],
  "ML-DSA-44-Ed25519": ["ML-DSA-44", "Ed25519"],
  "ML-DSA-65-Ed25519": ["ML-DSA-65", "Ed25519"],
};
const JOSE_CLASSICAL: Record<string, [family: string, param: string]> = {
  ES256: ["EC", "P-256"], ES384: ["EC", "P-384"], ES512: ["EC", "P-521"],
  Ed25519: ["OKP", "Ed25519"], Ed448: ["OKP", "Ed448"],
};
const JOSE_RSA = new Set(["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"]);

export const OID_RSA = "1.2.840.113549.1.1.1";
export const OID_EC = "1.2.840.10045.2.1";
const OID_DSA = "1.2.840.10040.4.1";
const OID_FIXED: Record<string, [family: string, param: string]> = {
  "1.3.101.110": ["OKP", "X25519"],
  "1.3.101.111": ["OKP", "X448"],
  "1.3.101.112": ["OKP", "Ed25519"],
  "1.3.101.113": ["OKP", "Ed448"],
  "2.16.840.1.101.3.4.3.17": ["ML-DSA", "ML-DSA-44"],
  "2.16.840.1.101.3.4.3.18": ["ML-DSA", "ML-DSA-65"],
  "2.16.840.1.101.3.4.3.19": ["ML-DSA", "ML-DSA-87"],
  "2.16.840.1.101.3.4.4.1": ["ML-KEM", "ML-KEM-512"],
  "2.16.840.1.101.3.4.4.2": ["ML-KEM", "ML-KEM-768"],
  "2.16.840.1.101.3.4.4.3": ["ML-KEM", "ML-KEM-1024"],
};
const SLH_NAMES = [
  "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
  "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
  "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
];
const OID_SLH: Record<string, string> = Object.fromEntries(
  SLH_NAMES.map((name, i) => [`2.16.840.1.101.3.4.3.${20 + i}`, name]),
);
// RFC 10073 composites: oid -> (name, ML-DSA parameter set, classical component).
const OID_COMPOSITE: Record<string, [name: string, ml: string, classical: string]> = {
  "1.3.6.1.5.5.7.6.48": ["MLDSA65-Ed25519-SHA512", "ML-DSA-65", "Ed25519"],
  "1.3.6.1.5.5.7.6.49": ["MLDSA87-ECDSA-P384-SHA512", "ML-DSA-87", "P-384"],
};

// Certificate signature algorithms.
const SHA1_SIGNATURES: Record<string, string> = {
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1",
  "1.2.840.10040.4.3": "dsa-with-SHA1",
};
// The key size is not known from these OIDs alone, so they take the lowest
// classical class: naming a signature never raises a severity.
const CLASSICAL_SIGNATURES: Record<string, string> = {
  "1.2.840.113549.1.1.11": "RSA-SHA256",
  "1.2.840.113549.1.1.12": "RSA-SHA384",
  "1.2.840.113549.1.1.13": "RSA-SHA512",
  "1.2.840.113549.1.1.10": "RSA-PSS",
  "1.2.840.10045.4.3.2": "ECDSA-SHA256",
  "1.2.840.10045.4.3.3": "ECDSA-SHA384",
  "1.2.840.10045.4.3.4": "ECDSA-SHA512",
};

/** Server-supplied names are cut to a safe character set and length before they reach a result. */
export function cleanName(value: unknown): string {
  const text = String(value).replace(/[^\x20-\x7e]/g, "?").replace(/[`<>]/g, "?");
  return text.length > 96 ? `${text.slice(0, 93)}...` : text;
}

function make(alg_class: AlgClass, algorithm: string, usage: Usage, extra: Partial<Classification> = {}): Classification {
  return { alg_class, algorithm, usage, quantum_vulnerable: false, ...extra };
}

export function unknown(name: string, usage: Usage = "signature"): Classification {
  return make("unknown", cleanName(name), usage);
}

function ffcClass(size: number): AlgClass {
  if (size < 2048) return "deprecated";
  return size < 3072 ? "classical-priority" : "classical-interim";
}

function rsaSecurityBits(size: number): number | undefined {
  if (size < 2048) return undefined;
  return size < 3072 ? 112 : 128;
}

function mldsa(parameterSet: string, usage: Usage): Classification {
  return make("post-quantum", parameterSet, usage, { parameter_set: parameterSet, nist_level: MLDSA[parameterSet]![0] });
}

function composite(name: string, ml: string, classical: string, usage: Usage): Classification {
  return make("hybrid", name, usage, { parameter_set: ml, nist_level: MLDSA[ml]![0], classical_component: classical });
}

function rsaUnknownSize(usage: Usage): Classification {
  return make("classical-priority", "RSA", usage, { quantum_vulnerable: true });
}

export function classifyTlsGroup(name: string): Classification {
  const key = name.toLowerCase();
  const hybrid = HYBRID[key];
  if (hybrid) {
    const [canonical, kem, classical] = hybrid;
    return make("hybrid", canonical, "key-exchange", { parameter_set: kem, nist_level: MLKEM_LEVELS[kem]!, classical_component: classical });
  }
  const classical = CLASSICAL_GROUPS[key];
  if (classical) {
    const [canonical, cls] = classical;
    const bits = SECURITY_BITS[canonical];
    return make(cls, canonical, "key-exchange", { quantum_vulnerable: true, ...(bits ? { security_bits: bits } : {}) });
  }
  return unknown(name, "key-exchange");
}

export function classifyTlsVersion(version: string): Classification {
  const cls = TLS_VERSIONS[version];
  return cls ? make(cls, version, "protocol") : unknown(version, "protocol");
}

export function classifyPublicKey(family: string, sizeOrCurve: number | string, usage: Usage): Classification {
  const fam = family.toUpperCase();
  if (fam === "RSA" || fam === "DSA" || fam === "DH") {
    const size = Number(sizeOrCurve);
    if (!Number.isInteger(size) || size <= 0) return unknown(fam, usage);
    const name = `${fam}-${size}`;
    if (fam === "RSA") {
      const bits = rsaSecurityBits(size);
      return make(ffcClass(size), name, usage, { quantum_vulnerable: true, ...(bits ? { security_bits: bits } : {}) });
    }
    return make(fam === "DSA" ? "deprecated" : ffcClass(size), name, usage, { quantum_vulnerable: true });
  }
  if (fam === "EC") {
    const curve = CURVES[String(sizeOrCurve).toLowerCase()];
    if (!curve) return unknown(`EC-${sizeOrCurve}`, usage);
    return make(EC_CLASSES[curve]!, curve, usage, { security_bits: SECURITY_BITS[curve]!, quantum_vulnerable: true });
  }
  if (fam === "OKP") {
    const curve = String(sizeOrCurve);
    if (!OKP.has(curve)) return unknown(`OKP-${curve}`, usage);
    const bits = SECURITY_BITS[curve];
    return make("classical-priority", curve, curve.startsWith("X") ? "key-exchange" : usage, { quantum_vulnerable: true, ...(bits ? { security_bits: bits } : {}) });
  }
  if (fam === "ML-DSA") {
    const ps = /^\d+$/.test(String(sizeOrCurve)) ? `ML-DSA-${sizeOrCurve}` : String(sizeOrCurve);
    return MLDSA[ps] ? mldsa(ps, usage) : unknown(ps, usage);
  }
  if (fam === "SLH-DSA") {
    const ps = String(sizeOrCurve);
    const level = /(128|192|256)/.exec(ps)?.[1];
    return make("post-quantum", ps, usage, { parameter_set: ps, ...(level ? { nist_level: SLH_LEVELS[level]! } : {}) });
  }
  if (fam === "ML-KEM") {
    const ps = /^\d+$/.test(String(sizeOrCurve)) ? `ML-KEM-${sizeOrCurve}` : String(sizeOrCurve);
    const level = MLKEM_LEVELS[ps];
    return level ? make("post-quantum", ps, "key-exchange", { parameter_set: ps, nist_level: level }) : unknown(ps, usage);
  }
  return unknown(family, usage);
}

export function classifySpkiOid(oid: string, size?: number, curve?: string): Classification {
  const usage: Usage = "signature";
  if (oid === OID_RSA) return size === undefined ? rsaUnknownSize(usage) : classifyPublicKey("RSA", size, usage);
  if (oid === OID_EC) return curve === undefined ? unknown("EC", usage) : classifyPublicKey("EC", curve, usage);
  if (oid === OID_DSA) return classifyPublicKey("DSA", size ?? 1024, usage);
  const fixed = OID_FIXED[oid];
  if (fixed) return classifyPublicKey(fixed[0], fixed[1], usage);
  const slh = OID_SLH[oid];
  if (slh) return classifyPublicKey("SLH-DSA", slh, usage);
  const comp = OID_COMPOSITE[oid];
  if (comp) return composite(comp[0], comp[1], comp[2], usage);
  return unknown(oid, usage);
}

export function classifyKeyFacts(facts: KeyFacts): Classification {
  return classifySpkiOid(facts.oid, facts.rsaBits, facts.curveOid);
}

/** A certificate signature: SHA-1 is deprecated; otherwise the OID or, failing that, the issuer key. */
export function classifyCertSignature(oid: string, issuerKey?: Classification): Classification {
  const sha1 = SHA1_SIGNATURES[oid];
  if (sha1) return make("deprecated", sha1, "signature", { quantum_vulnerable: true });
  const fromOid = classifySpkiOid(oid);
  if (fromOid.alg_class !== "unknown") return fromOid;
  if (issuerKey) return issuerKey;
  const named = CLASSICAL_SIGNATURES[oid];
  if (named) return make("classical-interim", named, "signature", { quantum_vulnerable: true });
  return unknown(oid, "signature");
}

export function classifyJoseAlg(alg: string, usage: Usage = "signature"): Classification {
  if (alg === "none") return make("deprecated", "none", usage);
  if (MLDSA[alg]) return mldsa(alg, usage);
  const comp = COMPOSITE_ALGS[alg];
  if (comp) return composite(alg, comp[0], COMPOSITE_SUFFIX[comp[1]]!, usage);
  if (alg === "EdDSA") return make("classical-priority", "EdDSA", usage, { quantum_vulnerable: true });
  const classical = JOSE_CLASSICAL[alg];
  if (classical) return classifyPublicKey(classical[0], classical[1], usage);
  if (JOSE_RSA.has(alg)) return rsaUnknownSize(usage);
  return unknown(alg, usage);
}

function b64urlBytes(value: unknown): Uint8Array | undefined {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value)) return undefined;
  try {
    const padded = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
    return Uint8Array.from(binary, (c) => c.charCodeAt(0));
  } catch { return undefined; }
}

function bitLength(bytes: Uint8Array): number {
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]!));
}

export function classifyJwk(jwk: Record<string, unknown>): Classification {
  const usage: Usage = "signature";
  const kty = jwk.kty;
  if (kty === "RSA") {
    const n = b64urlBytes(jwk.n);
    const bits = n ? bitLength(n) : 0;
    return bits ? classifyPublicKey("RSA", bits, usage) : rsaUnknownSize(usage);
  }
  if (kty === "EC") return classifyPublicKey("EC", String(jwk.crv), usage);
  if (kty === "OKP") return classifyPublicKey("OKP", String(jwk.crv), usage);
  if (kty === "AKP") {
    const alg = jwk.alg;
    const pub = b64urlBytes(jwk.pub);
    if (typeof alg !== "string" || !pub) return unknown("AKP", usage);
    const ml = MLDSA[alg];
    if (ml) return pub.length === ml[1] ? mldsa(alg, usage) : unknown(alg, usage);
    const comp = COMPOSITE_ALGS[alg];
    if (comp) return pub.length >= MLDSA[comp[0]]![1] + COMPOSITE_MIN_CLASSICAL_PK ? classifyJoseAlg(alg, usage) : unknown(alg, usage);
    return unknown("AKP", usage);
  }
  return unknown(String(kty), usage);
}

/** NIST IR 8547 transition dates by classical strength, when they apply. */
export function ir8547Dates(c: Classification): { deprecated_after?: string; disallowed_after: string } | undefined {
  if (!c.quantum_vulnerable || c.security_bits === undefined) return undefined;
  if (c.security_bits === 112) return { deprecated_after: "2030", disallowed_after: "2035" };
  return c.security_bits >= 128 ? { disallowed_after: "2035" } : undefined;
}

const POLICY: Record<AlgClass, PqSeverity | undefined> = {
  "post-quantum": undefined,
  hybrid: undefined,
  "not-applicable": undefined,
  unknown: undefined,
  "classical-interim": "low",
  "classical-priority": "medium",
  deprecated: "high",
};

export const SEVERITY_ORDER: PqSeverity[] = ["info", "low", "medium", "high", "critical"];

/** Severity of one classification under the default Sentinel policy; undefined means it passes. */
export function severityFor(c: Classification): PqSeverity | undefined {
  if (c.algorithm === "none") return "critical";
  return POLICY[c.alg_class];
}

/** The worst severity across classifications, or undefined when all pass. */
export function worstSeverity(classes: Classification[]): PqSeverity | undefined {
  let worst: PqSeverity | undefined;
  for (const c of classes) {
    const severity = severityFor(c);
    if (severity && (!worst || SEVERITY_ORDER.indexOf(severity) > SEVERITY_ORDER.indexOf(worst))) worst = severity;
  }
  return worst;
}
