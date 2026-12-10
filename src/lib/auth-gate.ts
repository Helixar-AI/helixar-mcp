// Single choke-point for the "deep mode requires a non-empty api_key" check.
//
// Every tool that exposes a quick/deep tier MUST call requireDeepAuth()
// before touching its rule set. Duplicating the check per tool invited
// drift (a new tool forgetting the check, or the check evolving in one
// place but not others). This module is that one place.
//
// The local stdio server accepts any non-empty, trimmed string: it is open
// source running on the caller's machine. The hosted Worker registers a key
// verifier (setKeyVerifier), and deep mode there needs a key issued at
// helixar.ai/mcp/ (checkDeepAuth).

import { AsyncLocalStorage } from "node:async_hooks";

export interface AuthRequiredError {
  error: "auth_required";
  message: string;
}

export type Mode = "quick" | "deep";

const GATE_MESSAGE =
  "deep mode requires an api_key — quick mode is the public/authless tier";

/**
 * Returns `null` when the mode/key combination is allowed to proceed.
 * Returns a structured `auth_required` error otherwise.
 *
 * The supplied `api_key` value is NEVER included in the returned message —
 * callers can log the result verbatim without leaking the caller's key
 * (or anything that looked like a key) back to the user.
 */
export function requireDeepAuth(
  mode: Mode,
  api_key: string | undefined,
): AuthRequiredError | null {
  if (mode === "deep" && !api_key?.trim()) {
    return { error: "auth_required", message: GATE_MESSAGE };
  }
  return null;
}

export const KEY_SIGNUP_URL = "https://helixar.ai/mcp/";

export type KeyVerdict = { ok: true; id: string } | { ok: false; reason: "unknown" | "revoked" | "unavailable" };
type KeyVerifier = (key: string) => Promise<KeyVerdict>;

let verifier: KeyVerifier | undefined;

/** Hosted server only: require deep-mode keys to pass this check. */
export function setKeyVerifier(fn: KeyVerifier | undefined): void {
  verifier = fn;
}

/** Per-request context, so the usage log can record which key (by id) made a call. */
export const requestContext = new AsyncLocalStorage<{ keyId?: string }>();

/**
 * requireDeepAuth, plus the hosted key check when a verifier is registered.
 * The key itself is never echoed back.
 */
export async function checkDeepAuth(mode: Mode, api_key: string | undefined): Promise<AuthRequiredError | null> {
  const basic = requireDeepAuth(mode, api_key);
  if (basic || mode !== "deep" || !verifier) {
    if (basic && verifier) return { error: "auth_required", message: `deep mode requires a free API key from ${KEY_SIGNUP_URL}; quick mode needs no key` };
    return basic;
  }
  const verdict = await verifier(api_key!.trim());
  if (verdict.ok) {
    const ctx = requestContext.getStore();
    if (ctx) ctx.keyId = verdict.id;
    return null;
  }
  const message = verdict.reason === "unavailable"
    ? "the API key service is temporarily unavailable; quick mode still works without a key"
    : verdict.reason === "revoked"
      ? `this API key has been revoked; get a new free key at ${KEY_SIGNUP_URL}`
      : `deep mode requires a free API key from ${KEY_SIGNUP_URL}; this key is not recognised`;
  return { error: "auth_required", message };
}
