// Minimal DER reader for the key and certificate structures the post-quantum
// checks classify. It reads only algorithm identifiers, curve OIDs and RSA
// modulus sizes; it never returns key values. Pure TypeScript, so the same
// code runs on Node and on Workers.

export interface Tlv {
  tag: number;
  /** Offset of the tag byte in the source buffer. */
  start: number;
  /** Offset of the first content byte. */
  contentStart: number;
  /** Offset just past the content. */
  end: number;
}

const MAX_DEPTH = 16;

export function readTlv(buf: Uint8Array, offset: number, limit = buf.length): Tlv | undefined {
  if (offset + 2 > limit) return undefined;
  const tag = buf[offset]!;
  // Multi-byte tags do not occur in the structures read here.
  if ((tag & 0x1f) === 0x1f) return undefined;
  let lengthByte = buf[offset + 1]!;
  let cursor = offset + 2;
  let length: number;
  if (lengthByte < 0x80) {
    length = lengthByte;
  } else {
    lengthByte &= 0x7f;
    if (lengthByte === 0 || lengthByte > 4 || cursor + lengthByte > limit) return undefined;
    length = 0;
    for (let i = 0; i < lengthByte; i++) length = length * 256 + buf[cursor + i]!;
    cursor += lengthByte;
  }
  const end = cursor + length;
  if (end > limit) return undefined;
  return { tag, start: offset, contentStart: cursor, end };
}

/** The direct children of a constructed TLV. */
export function children(buf: Uint8Array, parent: Tlv): Tlv[] | undefined {
  const out: Tlv[] = [];
  let offset = parent.contentStart;
  while (offset < parent.end) {
    const child = readTlv(buf, offset, parent.end);
    if (!child) return undefined;
    out.push(child);
    offset = child.end;
  }
  return out;
}

export function decodeOid(buf: Uint8Array, tlv: Tlv): string | undefined {
  if (tlv.tag !== 0x06 || tlv.end === tlv.contentStart) return undefined;
  const parts: number[] = [];
  let value = 0;
  for (let i = tlv.contentStart; i < tlv.end; i++) {
    const byte = buf[i]!;
    value = value * 128 + (byte & 0x7f);
    if (value > Number.MAX_SAFE_INTEGER / 128) return undefined;
    if ((byte & 0x80) === 0) {
      if (parts.length === 0) {
        const first = value < 80 ? Math.floor(value / 40) : 2;
        parts.push(first, value - first * 40);
      } else {
        parts.push(value);
      }
      value = 0;
    }
  }
  return parts.join(".");
}

/** Bit length of a DER INTEGER, ignoring a leading sign byte. */
export function integerBits(buf: Uint8Array, tlv: Tlv): number | undefined {
  if (tlv.tag !== 0x02) return undefined;
  let i = tlv.contentStart;
  while (i < tlv.end && buf[i] === 0) i++;
  if (i === tlv.end) return 0;
  return (tlv.end - i - 1) * 8 + (32 - Math.clz32(buf[i]!));
}

/** An AlgorithmIdentifier: the algorithm OID and, if the parameter is an OID, that OID. */
export interface AlgorithmId { oid: string; paramOid?: string }

function algorithmId(buf: Uint8Array, tlv: Tlv): AlgorithmId | undefined {
  if (tlv.tag !== 0x30) return undefined;
  const parts = children(buf, tlv);
  const oid = parts?.[0] && decodeOid(buf, parts[0]);
  if (!oid) return undefined;
  const param = parts[1]?.tag === 0x06 ? decodeOid(buf, parts[1]) : undefined;
  return { oid, ...(param ? { paramOid: param } : {}) };
}

/** Facts about a public key read from a SubjectPublicKeyInfo. */
export interface KeyFacts {
  oid: string;
  curveOid?: string;
  rsaBits?: number;
}

const RSA_OID = "1.2.840.113549.1.1.1";

function rsaModulusBits(buf: Uint8Array, seq: Tlv): number | undefined {
  const parts = children(buf, seq);
  return parts?.[0] ? integerBits(buf, parts[0]) : undefined;
}

export function parseSpki(buf: Uint8Array, tlv: Tlv): KeyFacts | undefined {
  if (tlv.tag !== 0x30) return undefined;
  const parts = children(buf, tlv);
  if (!parts || parts.length < 2 || parts[1]!.tag !== 0x03) return undefined;
  const alg = algorithmId(buf, parts[0]!);
  if (!alg) return undefined;
  const facts: KeyFacts = { oid: alg.oid, ...(alg.paramOid ? { curveOid: alg.paramOid } : {}) };
  if (alg.oid === RSA_OID) {
    // BIT STRING: one unused-bits byte, then RSAPublicKey ::= SEQUENCE { n, e }.
    const inner = readTlv(buf, parts[1]!.contentStart + 1, parts[1]!.end);
    const bits = inner && rsaModulusBits(buf, inner);
    if (bits) facts.rsaBits = bits;
  }
  return facts;
}

export interface CertFacts {
  key: KeyFacts;
  signatureOid: string;
  /** Issuer and subject names are byte-identical. */
  selfIssued: boolean;
  /** The DER bytes of the SubjectPublicKeyInfo, for fingerprinting. */
  spki: Uint8Array;
}

/** Read the subject key and signature algorithm of an X.509 certificate. */
export function parseCertificate(der: Uint8Array): CertFacts | undefined {
  const cert = readTlv(der, 0);
  if (!cert || cert.tag !== 0x30) return undefined;
  const top = children(der, cert);
  if (!top || top.length < 3) return undefined;
  const signature = algorithmId(der, top[1]!);
  const tbs = children(der, top[0]!);
  if (!signature || !tbs) return undefined;
  // TBSCertificate: [0] version (optional), serial, signature, issuer, validity, subject, spki.
  const index = tbs[0]?.tag === 0xa0 ? 6 : 5;
  const spkiTlv = tbs[index];
  if (!spkiTlv) return undefined;
  const key = parseSpki(der, spkiTlv);
  if (!key) return undefined;
  const issuer = tbs[index - 3];
  const subject = tbs[index - 1];
  const selfIssued = !!issuer && !!subject && issuer.end - issuer.start === subject.end - subject.start &&
    der.subarray(issuer.start, issuer.end).every((byte, i) => byte === der[subject.start + i]);
  return { key, signatureOid: signature.oid, selfIssued, spki: der.slice(spkiTlv.start, spkiTlv.end) };
}

export function parsePublicKey(der: Uint8Array): KeyFacts | undefined {
  const tlv = readTlv(der, 0);
  return tlv ? parseSpki(der, tlv) : undefined;
}

/** PKCS#8 PrivateKeyInfo. */
export function parsePkcs8(der: Uint8Array): KeyFacts | undefined {
  const tlv = readTlv(der, 0);
  if (!tlv || tlv.tag !== 0x30) return undefined;
  const parts = children(der, tlv);
  if (!parts || parts.length < 3 || parts[0]!.tag !== 0x02 || parts[2]!.tag !== 0x04) return undefined;
  const alg = algorithmId(der, parts[1]!);
  if (!alg) return undefined;
  const facts: KeyFacts = { oid: alg.oid, ...(alg.paramOid ? { curveOid: alg.paramOid } : {}) };
  if (alg.oid === RSA_OID) {
    const inner = readTlv(der, parts[2]!.contentStart, parts[2]!.end);
    const fields = inner && children(der, inner);
    const bits = fields?.[1] && integerBits(der, fields[1]);
    if (bits) facts.rsaBits = bits;
  }
  return facts;
}

/** PKCS#1 RSAPrivateKey: version, n, ... */
export function parsePkcs1Private(der: Uint8Array): KeyFacts | undefined {
  const tlv = readTlv(der, 0);
  const parts = tlv && tlv.tag === 0x30 ? children(der, tlv) : undefined;
  const bits = parts?.[1] && integerBits(der, parts[1]);
  return bits ? { oid: RSA_OID, rsaBits: bits } : undefined;
}

/** PKCS#1 RSAPublicKey: n, e */
export function parsePkcs1Public(der: Uint8Array): KeyFacts | undefined {
  const tlv = readTlv(der, 0);
  const bits = tlv && tlv.tag === 0x30 ? rsaModulusBits(der, tlv) : undefined;
  return bits ? { oid: RSA_OID, rsaBits: bits } : undefined;
}

/** SEC 1 ECPrivateKey: version, privateKey, [0] parameters, [1] publicKey */
export function parseSec1(der: Uint8Array): KeyFacts | undefined {
  const tlv = readTlv(der, 0);
  const parts = tlv && tlv.tag === 0x30 ? children(der, tlv) : undefined;
  const params = parts?.find((part) => part.tag === 0xa0);
  const inner = params && readTlv(der, params.contentStart, params.end);
  const curveOid = inner && decodeOid(der, inner);
  return curveOid ? { oid: "1.2.840.10045.2.1", curveOid } : undefined;
}

/** Bounded check that a buffer is one well-formed DER element, used before trusting a base64 blob. */
export function isSingleDer(der: Uint8Array): boolean {
  const tlv = readTlv(der, 0);
  if (!tlv || tlv.end !== der.length || tlv.tag !== 0x30) return false;
  const walk = (node: Tlv, depth: number): boolean => {
    if (depth > MAX_DEPTH) return false;
    if ((node.tag & 0x20) === 0) return true;
    const kids = children(der, node);
    return kids !== undefined && kids.every((kid) => walk(kid, depth + 1));
  };
  return walk(tlv, 0);
}

export function base64ToBytes(text: string): Uint8Array | undefined {
  const clean = text.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) return undefined;
  try {
    const binary = atob(clean);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch { return undefined; }
}

export function base64UrlToBytes(text: string): Uint8Array | undefined {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) return undefined;
  const padded = text.replace(/-/g, "+").replace(/_/g, "/");
  return base64ToBytes(padded + "=".repeat((4 - (padded.length % 4)) % 4));
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return "sha256:" + [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
