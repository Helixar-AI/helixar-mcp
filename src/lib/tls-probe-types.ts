// Result shape shared by the Node and Workers TLS probes.

export interface HandshakeAttempt {
  ok: boolean;
  /** Negotiated key-exchange group, as the TLS library names it. */
  group?: string;
  /** tls: the server refused the handshake; network: it could not be reached; unsupported: this runtime cannot offer the groups. */
  failure_kind?: "tls" | "network" | "unsupported";
  error?: string;
}

export interface TlsProbeResult {
  reachable: boolean;
  error?: string;
  /** Highest version accepted, e.g. "TLS1.3", or "below TLS1.2" when only older versions answered. */
  max_version?: string;
  hybrid_only: HandshakeAttempt;
  mixed: HandshakeAttempt;
  /** DER certificates as served, leaf first. */
  chain: Uint8Array[];
  chain_verified: boolean;
  verify_error?: string;
}

export interface TlsBackend {
  available: boolean;
  /** Why TLS checks cannot run here, when they cannot. */
  reason?: string;
  /** Name and version of the TLS library used. */
  name: string;
  probe?: (url: URL, deadlineMs: number) => Promise<TlsProbeResult>;
}
