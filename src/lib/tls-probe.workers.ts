// Workers runtime: the platform's TLS stack does not let a script choose which
// key-exchange groups to offer, read the negotiated group, or read the served
// certificate chain, so the post-quantum TLS checks cannot run here.

import type { TlsBackend } from "./tls-probe-types.js";

export type { HandshakeAttempt, TlsBackend, TlsProbeResult } from "./tls-probe-types.js";

export const tlsBackend: TlsBackend = {
  available: false,
  name: "workers",
  reason: "the hosted Workers runtime cannot choose TLS key-exchange groups or read the certificate chain; run the local stdio server for TLS checks",
};
