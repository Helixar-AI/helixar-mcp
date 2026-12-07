// Key material in an agent or MCP configuration (SEN-PQ-007 for JWT alg none,
// SEN-PQ-008, SEN-PQ-009, SEN-PQ-010). Mirrors the detectors of Sentinel's
// configscan.py: PEM blocks, base64 DER blobs, OpenSSH keys, SSH identity file
// names and JWT headers. Values are never copied into a result: findings carry
// the JSON path, algorithm name and, for public material, a SHA-256 fingerprint.

import {
  base64ToBytes, base64UrlToBytes, isSingleDer, parseCertificate, parsePkcs1Private, parsePkcs1Public,
  parsePkcs8, parsePublicKey, parseSec1, readTlv, sha256Hex, type KeyFacts,
} from "./der.js";
import {
  classifyCertSignature, classifyJoseAlg, classifyKeyFacts, classifyPublicKey, classifySpkiOid, OID_RSA,
  unknown, type Classification,
} from "./classify.js";
import { asset, makeFinding, push, type Evaluation } from "./model.js";

export const MAX_CONFIG_BYTES = 262_144;
export const MAX_STRINGS = 5_000;
export const MAX_DEPTH = 32;
export const MAX_FINDINGS = 200;

const PEM_RE = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)(?:-----END \1-----|$)/g;
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const DER_MIN_B64_LEN = 56;
const SSH_PUB_RE = /\b(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)) (AAAA[0-9A-Za-z+/]+=*)/g;
const JWT_RE = /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g;
const SAFE_ALG_RE = /^[A-Za-z0-9._+-]{1,32}$/;
const DASH_I_RE = /(?:^|\s)-i\s+(\S+)/g;
const IDENTITY_NAME_RE = /^id_(rsa|ecdsa|ed25519|dsa)$/;
const IDENTITY_KEYS = new Set(["identityfile", "identity_file"]);

const IDENTITY_CLASSES: Record<string, Classification> = {
  rsa: classifySpkiOid(OID_RSA),
  ecdsa: { alg_class: "classical-priority", algorithm: "ECDSA", usage: "signature", quantum_vulnerable: true },
  ed25519: classifyPublicKey("OKP", "Ed25519", "signature"),
  dsa: classifyPublicKey("DSA", 1024, "signature"),
};

const LOCATION = "config";

// ── OpenSSH wire format ────────────────────────────────────────────────────

class SshReader {
  private offset = 0;
  constructor(private readonly buf: Uint8Array) {}
  bytes(): Uint8Array | undefined {
    if (this.offset + 4 > this.buf.length) return undefined;
    const len = ((this.buf[this.offset]! << 24) >>> 0) + (this.buf[this.offset + 1]! << 16) + (this.buf[this.offset + 2]! << 8) + this.buf[this.offset + 3]!;
    this.offset += 4;
    if (this.offset + len > this.buf.length) return undefined;
    const out = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return out;
  }
  text(): string | undefined {
    const raw = this.bytes();
    return raw && new TextDecoder().decode(raw);
  }
  skip(n: number): boolean { this.offset += n; return this.offset <= this.buf.length; }
}

function mpintBits(raw: Uint8Array | undefined): number | undefined {
  if (!raw) return undefined;
  let i = 0;
  while (i < raw.length && raw[i] === 0) i++;
  return i === raw.length ? undefined : (raw.length - i - 1) * 8 + (32 - Math.clz32(raw[i]!));
}

/** Classify an SSH public key blob (string keytype, then type-specific fields). */
function classifySshBlob(blob: Uint8Array): Classification {
  const reader = new SshReader(blob);
  const type = reader.text();
  if (type === "ssh-ed25519") return classifyPublicKey("OKP", "Ed25519", "signature");
  if (type === "ssh-rsa") {
    reader.bytes(); // e
    const bits = mpintBits(reader.bytes());
    return bits ? classifyPublicKey("RSA", bits, "signature") : classifySpkiOid(OID_RSA);
  }
  if (type === "ssh-dss") return classifyPublicKey("DSA", 1024, "signature");
  const curve = /^ecdsa-sha2-nistp(256|384|521)$/.exec(type ?? "")?.[1];
  if (curve) return classifyPublicKey("EC", `P-${curve}`, "signature");
  return unknown(type ?? "ssh-key");
}

function classifyOpenSshPrivate(body: Uint8Array): Classification {
  const magic = new TextEncoder().encode("openssh-key-v1\0");
  if (body.length < magic.length || magic.some((b, i) => body[i] !== b)) return unknown("openssh-private-key");
  const reader = new SshReader(body.subarray(magic.length));
  reader.text(); // ciphername
  reader.text(); // kdfname
  reader.bytes(); // kdfoptions
  if (!reader.skip(4)) return unknown("openssh-private-key"); // number of keys
  const publicBlob = reader.bytes();
  return publicBlob ? classifySshBlob(publicBlob) : unknown("openssh-private-key");
}

// ── Detectors ──────────────────────────────────────────────────────────────

interface Ctx { out: Evaluation; path: string }

async function keyResult(ctx: Ctx, label: string, c: Classification, privateKey: boolean, spki?: Uint8Array): Promise<void> {
  const fingerprint = !privateKey && spki ? await sha256Hex(spki) : undefined;
  ctx.out.assets.push(asset(privateKey ? "private-key" : "public-key", c, LOCATION, "config", { json_path: ctx.path, ...(fingerprint ? { fingerprint } : {}) }));
  push(ctx.out, makeFinding("SEN-PQ-008", `${label} at ${ctx.path} (algorithm: ${c.algorithm})`, LOCATION, [c], { json_path: ctx.path, material: privateKey ? "private" : "public" }));
}

async function certificateResult(ctx: Ctx, label: string, der: Uint8Array): Promise<boolean> {
  const facts = parseCertificate(der);
  if (!facts) return false;
  const key = classifyKeyFacts(facts.key);
  const signature = classifyCertSignature(facts.signatureOid);
  const fingerprint = await sha256Hex(facts.spki);
  ctx.out.assets.push(asset("certificate", key, LOCATION, "config", { name: "X.509 certificate", json_path: ctx.path, fingerprint }));
  ctx.out.assets.push(asset("algorithm", signature, LOCATION, "config", { json_path: ctx.path }));
  push(ctx.out, makeFinding("SEN-PQ-008", `${label} at ${ctx.path} (algorithm: ${key.algorithm})`, LOCATION, [key], { json_path: ctx.path, material: "public" }));
  return true;
}

function classify(facts: KeyFacts | undefined): Classification {
  return facts ? classifyKeyFacts(facts) : unknown("unknown");
}

async function detectPem(value: string, ctx: Ctx): Promise<void> {
  for (const match of value.matchAll(PEM_RE)) {
    const label = match[1]!;
    const der = base64ToBytes(match[2]!.replace(/^[A-Za-z-]+:.*$/gm, ""));
    if (label.endsWith("PRIVATE KEY")) {
      let c: Classification;
      let name = "PEM private key";
      if (label === "OPENSSH PRIVATE KEY") { c = der ? classifyOpenSshPrivate(der) : unknown("openssh-private-key"); name = "OpenSSH private key"; }
      else if (label === "PRIVATE KEY") c = classify(der && parsePkcs8(der));
      else if (label === "RSA PRIVATE KEY") c = classify(der && parsePkcs1Private(der));
      else if (label === "EC PRIVATE KEY") c = classify(der && parseSec1(der));
      else if (label === "DSA PRIVATE KEY") c = classifyPublicKey("DSA", 1024, "signature");
      else c = unknown(label === "ENCRYPTED PRIVATE KEY" ? "encrypted" : "unknown");
      await keyResult(ctx, name, c, true);
    } else if (label === "CERTIFICATE") {
      if (!der || !(await certificateResult(ctx, "PEM certificate", der))) await keyResult(ctx, "PEM certificate", unknown("unknown"), false);
    } else if (label === "PUBLIC KEY") {
      await keyResult(ctx, "PEM public key", classify(der && parsePublicKey(der)), false, der);
    } else if (label === "RSA PUBLIC KEY") {
      await keyResult(ctx, "PEM public key", classify(der && parsePkcs1Public(der)), false);
    }
  }
}

async function detectDer(value: string, ctx: Ctx): Promise<void> {
  const text = value.trim();
  if (text.length < DER_MIN_B64_LEN || !B64_RE.test(text)) return;
  const raw = base64ToBytes(text);
  if (!raw || raw[0] !== 0x30 || !isSingleDer(raw)) return;
  if (await certificateResult(ctx, "DER certificate", raw)) return;
  const privateKey = parsePkcs8(raw);
  if (privateKey) return keyResult(ctx, "DER private key", classifyKeyFacts(privateKey), true);
  const publicKey = parsePublicKey(raw);
  const tlv = readTlv(raw, 0);
  if (publicKey && tlv) await keyResult(ctx, "DER public key", classifyKeyFacts(publicKey), false, raw);
}

async function detectSshPublic(value: string, ctx: Ctx): Promise<void> {
  for (const match of value.matchAll(SSH_PUB_RE)) {
    const keyType = match[1]!;
    const blob = base64ToBytes(match[2]!);
    const c = blob ? classifySshBlob(blob) : keyType === "ssh-dss" ? classifyPublicKey("DSA", 1024, "signature") : unknown("unknown");
    const fingerprint = blob ? await sha256Hex(blob) : undefined;
    ctx.out.assets.push(asset("public-key", c, LOCATION, "config", { json_path: ctx.path, ...(fingerprint ? { fingerprint } : {}) }));
    push(ctx.out, makeFinding("SEN-PQ-009", `SSH public key (${keyType}) at ${ctx.path} (algorithm: ${c.algorithm})`, LOCATION, [c], { json_path: ctx.path }));
  }
}

function identityFamily(pathText: string): string | undefined {
  const base = pathText.trim().replace(/^['"]|['"]$/g, "").split(/[\\/]/).pop() ?? "";
  return IDENTITY_NAME_RE.exec(base)?.[1];
}

function detectSshIdentity(value: string, ctx: Ctx): void {
  const last = ctx.path.replace(/(\[\d+\])+$/, "").split(".").pop() ?? "";
  const inList = ctx.path.endsWith("]");
  const candidates: string[] = [];
  if (IDENTITY_KEYS.has(last.toLowerCase()) || inList) candidates.push(value);
  for (const match of value.matchAll(DASH_I_RE)) candidates.push(match[1]!);
  for (const candidate of candidates) {
    const family = identityFamily(candidate);
    if (!family) continue;
    const c = IDENTITY_CLASSES[family]!;
    ctx.out.assets.push(asset("private-key", c, LOCATION, "config", { json_path: ctx.path }));
    push(ctx.out, makeFinding("SEN-PQ-009", `SSH identity file reference at ${ctx.path} (algorithm inferred from file name: ${c.algorithm})`, LOCATION, [c], { json_path: ctx.path }));
    return;
  }
}

function jwtAlg(headerSegment: string): string | undefined {
  const bytes = base64UrlToBytes(headerSegment);
  if (!bytes) return undefined;
  try {
    const header: unknown = JSON.parse(new TextDecoder().decode(bytes));
    if (!header || typeof header !== "object" || typeof (header as { alg?: unknown }).alg !== "string") return undefined;
    const alg = (header as { alg: string }).alg;
    return SAFE_ALG_RE.test(alg) ? alg : "unknown";
  } catch { return undefined; }
}

async function detectJwt(value: string, ctx: Ctx): Promise<void> {
  for (const match of value.matchAll(JWT_RE)) {
    const header = match[1]!;
    const alg = jwtAlg(header);
    if (alg === undefined) continue;
    const c = classifyJoseAlg(alg);
    ctx.out.assets.push(asset("token", c, LOCATION, "config", { name: alg, json_path: ctx.path, fingerprint: await sha256Hex(header) }));
    if (alg === "none") push(ctx.out, makeFinding("SEN-PQ-007", `JWT at ${ctx.path} uses alg none`, LOCATION, [c], { json_path: ctx.path }));
    else if (c.quantum_vulnerable) push(ctx.out, makeFinding("SEN-PQ-010", `JWT at ${ctx.path} signed with ${alg}`, LOCATION, [c], { json_path: ctx.path }));
  }
}

async function detect(value: string, ctx: Ctx, pem = true): Promise<void> {
  const before = ctx.out.findings.length;
  if (pem) await detectPem(value, ctx);
  await detectDer(value, ctx);
  await detectSshPublic(value, ctx);
  detectSshIdentity(value, ctx);
  await detectJwt(value, ctx);
  // Private material first, so a reader sees the more serious finding for a value first.
  const added = ctx.out.findings.splice(before);
  added.sort((a, b) => Number(a.material !== "private") - Number(b.material !== "private"));
  ctx.out.findings.push(...added);
}

// ── Walking the config ─────────────────────────────────────────────────────

function* walk(node: unknown, path: string, depth: number): Generator<[string, string]> {
  if (depth > MAX_DEPTH) return;
  if (typeof node === "string") { yield [path, node]; return; }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) yield* walk(node[i], `${path}[${i}]`, depth + 1);
  } else if (node && typeof node === "object") {
    for (const [key, value] of Object.entries(node)) {
      const segment = /^[A-Za-z_$][A-Za-z0-9_$-]*$/.test(key) ? `.${key}` : `[${JSON.stringify(key).slice(0, 80)}]`;
      yield* walk(value, `${path}${segment}`, depth + 1);
    }
  }
}

/** Lines of a dotenv or other line-oriented config, each with a path. */
function* lines(text: string): Generator<[string, string]> {
  const env = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.*)$/;
  const all = text.split(/\r?\n/);
  let inPem = false;
  for (let i = 0; i < all.length; i++) {
    // PEM blocks are scanned whole; a short key's body fits on one line and
    // would otherwise be reported again as a base64 DER value.
    if (all[i]!.includes("-----BEGIN ")) inPem = true;
    if (inPem) {
      if (all[i]!.includes("-----END ")) inPem = false;
      continue;
    }
    const match = env.exec(all[i]!);
    if (match) yield [`$.${match[1]}`, match[2]!.trim().replace(/^['"]|['"]$/g, "")];
    else if (all[i]!.trim()) yield [`$[line ${i + 1}]`, all[i]!];
  }
}

export interface ConfigScanResult extends Evaluation { format: "json" | "text"; truncated: boolean }

export async function scanConfig(text: string): Promise<ConfigScanResult> {
  const out: Evaluation = { assets: [], findings: [] };
  let parsed: unknown;
  let format: "json" | "text" = "text";
  try { parsed = JSON.parse(text); format = "json"; } catch { /* not JSON: scan as text */ }
  if (format === "text") {
    // PEM blocks span lines, so they are found in one pass over the whole text.
    const ctx: Ctx = { out, path: "$" };
    await detectPem(text, ctx);
  }
  const source = format === "json" ? walk(parsed, "$", 0) : lines(text);
  let count = 0;
  let truncated = false;
  for (const [path, value] of source) {
    if (++count > MAX_STRINGS || out.findings.length >= MAX_FINDINGS) { truncated = true; break; }
    await detect(value, { out, path }, format === "json");
  }
  if (out.findings.length > MAX_FINDINGS) { out.findings.length = MAX_FINDINGS; truncated = true; }
  return { ...out, format, truncated };
}
