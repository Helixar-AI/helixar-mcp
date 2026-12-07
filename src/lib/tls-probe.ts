// Node runtime TLS probe for the post-quantum checks (SEN-PQ-001 to 004).
//
// Three handshakes per host, all to the address url-guard has vetted (public
// addresses only, never re-resolved):
//   1. default offer: highest TLS version accepted and the served chain;
//   2. TLS 1.3 offering only the hybrid ML-KEM groups;
//   3. TLS 1.3 offering hybrid and classical groups, to read the server's preference.
// Only handshakes are performed: no application data is sent.

import tls from "node:tls";
import { isIP } from "node:net";
import { resolvePublicAddress } from "./url-guard.js";
import { HYBRID_GROUPS } from "./pq/classify.js";
import type { HandshakeAttempt, TlsBackend, TlsProbeResult } from "./tls-probe-types.js";

export type { HandshakeAttempt, TlsBackend, TlsProbeResult } from "./tls-probe-types.js";

export const HANDSHAKE_TIMEOUT_MS = 3_000;
const HYBRID_ONLY = HYBRID_GROUPS.join(":");
const MIXED = `${HYBRID_GROUPS[0]}:X25519:P-256:P-384`;

/** Whether this runtime's TLS library can offer the hybrid ML-KEM groups. */
export function supportsHybridGroups(): boolean {
  try {
    tls.createSecureContext({ ecdhCurve: HYBRID_ONLY });
    return true;
  } catch {
    return false;
  }
}

interface Handshake {
  ok: boolean;
  protocol?: string;
  group?: string;
  chain?: Uint8Array[];
  authorized?: boolean;
  authorizationError?: string;
  error?: string;
  kind?: "tls" | "network";
}

const VERSION_NAMES: Record<string, string> = { TLSv1: "TLS1.0", "TLSv1.1": "TLS1.1", "TLSv1.2": "TLS1.2", "TLSv1.3": "TLS1.3" };

function peerChain(socket: tls.TLSSocket): Uint8Array[] {
  const chain: Uint8Array[] = [];
  let cert = socket.getPeerCertificate(true) as tls.DetailedPeerCertificate | undefined;
  const seen = new Set<string>();
  while (cert && cert.raw && chain.length < 10) {
    const fingerprint = cert.fingerprint256;
    if (seen.has(fingerprint)) break;
    seen.add(fingerprint);
    chain.push(new Uint8Array(cert.raw));
    cert = cert.issuerCertificate;
  }
  return chain;
}

function errorKind(err: NodeJS.ErrnoException): "tls" | "network" {
  const code = err.code ?? "";
  if (code.startsWith("ERR_SSL_") || /alert|handshake failure|wrong version|no protocols|unsupported protocol/i.test(err.message)) return "tls";
  return "network";
}

function handshake(address: string, port: number, servername: string | undefined, options: tls.ConnectionOptions, timeoutMs: number): Promise<Handshake> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: Handshake, socket?: tls.TLSSocket) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket?.destroy();
      resolve(result);
    };
    const socket = tls.connect({
      host: address,
      port,
      ...(servername ? { servername } : {}),
      // Collect the chain even when it does not verify; verification is recorded separately.
      rejectUnauthorized: false,
      ALPNProtocols: ["http/1.1"],
      ...options,
    }, () => {
      const info = socket.getEphemeralKeyInfo() as { name?: string } | null;
      finish({
        ok: true,
        protocol: socket.getProtocol() ?? undefined,
        group: info?.name,
        chain: peerChain(socket),
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : undefined,
      }, socket);
    });
    const timer = setTimeout(() => finish({ ok: false, error: `timeout after ${timeoutMs}ms`, kind: "network" }, socket), timeoutMs);
    socket.on("error", (err: NodeJS.ErrnoException) => finish({ ok: false, error: err.code ?? err.message, kind: errorKind(err) }, socket));
  });
}

function attempt(result: Handshake): HandshakeAttempt {
  return result.ok
    ? { ok: true, ...(result.group ? { group: result.group } : {}) }
    : { ok: false, failure_kind: result.kind ?? "network", ...(result.error ? { error: result.error } : {}) };
}

export async function probeTls(url: URL, deadlineMs: number): Promise<TlsProbeResult> {
  const unreachable = (error: string): TlsProbeResult => ({
    reachable: false, error, hybrid_only: { ok: false, failure_kind: "network" }, mixed: { ok: false, failure_kind: "network" }, chain: [], chain_verified: false,
  });
  const remaining = () => Math.min(HANDSHAKE_TIMEOUT_MS, deadlineMs - Date.now());
  if (remaining() <= 0) return unreachable("deadline_exceeded");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const resolved = await resolvePublicAddress(host, remaining());
  if (!resolved.ok) return unreachable(resolved.reason);
  const port = url.port ? Number(url.port) : 443;
  const servername = isIP(host) ? undefined : host;
  const hybridSupported = supportsHybridGroups();
  const timeout = remaining();
  if (timeout <= 0) return unreachable("deadline_exceeded");
  const [base, hybrid, mixed] = await Promise.all([
    handshake(resolved.address, port, servername, { minVersion: "TLSv1.2" }, timeout),
    hybridSupported
      ? handshake(resolved.address, port, servername, { minVersion: "TLSv1.3", ecdhCurve: HYBRID_ONLY }, timeout)
      : Promise.resolve(undefined),
    hybridSupported
      ? handshake(resolved.address, port, servername, { minVersion: "TLSv1.3", ecdhCurve: MIXED }, timeout)
      : Promise.resolve(undefined),
  ]);
  if (!base.ok && base.kind === "network") return unreachable(base.error ?? "unreachable");
  const unsupported: HandshakeAttempt = { ok: false, failure_kind: "unsupported", error: `TLS library ${process.versions.openssl} cannot offer ML-KEM groups` };
  return {
    reachable: true,
    max_version: base.ok ? VERSION_NAMES[base.protocol ?? ""] ?? base.protocol : "below TLS1.2",
    hybrid_only: hybrid ? attempt(hybrid) : unsupported,
    mixed: mixed ? attempt(mixed) : unsupported,
    chain: base.chain ?? [],
    chain_verified: base.authorized === true,
    ...(base.authorizationError ? { verify_error: base.authorizationError } : {}),
  };
}

export const tlsBackend: TlsBackend = {
  available: true,
  name: `node:tls (OpenSSL ${process.versions.openssl})`,
  probe: probeTls,
};
