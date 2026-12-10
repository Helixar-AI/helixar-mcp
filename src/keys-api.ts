// HTTP endpoints for free deep-mode API keys on the hosted Worker:
//   POST /keys/signup  { email, country, token, company_website, t }
//   POST /keys/verify  { token }
//   POST /keys/revoke  { id | email }   (admin, Authorization: Bearer ADMIN_TOKEN)
// The signup form and the key page live on helixar.ai/mcp/.

import {
  callerHash, countryError, createPendingSignup, dailySalt, emailError, normaliseEmail, revokeKey, verifySignup,
  type D1Like,
} from "./lib/keys.js";
import { sendEmail, submitToHubSpot, verifyTurnstile } from "./lib/outbound.js";

export interface KeysEnv {
  DB?: D1Like;
  TURNSTILE_SECRET_KEY?: string;
  AWS_ACCESS_KEY_ID?: string;
  AWS_SECRET_ACCESS_KEY?: string;
  SES_REGION?: string;
  SES_FROM?: string;
  ADMIN_TOKEN?: string;
}

export interface WaitUntil { waitUntil(promise: Promise<unknown>): void }

const ALLOWED_ORIGINS = new Set(["https://helixar.ai", "https://www.helixar.ai", "http://localhost:3000"]);
const MIN_FILL_MS = 1500;
const MAX_BODY_BYTES = 4096;
const KEY_PAGE = "https://helixar.ai/mcp/key/";

function corsHeaders(request: Request): Record<string, string> {
  const origin = request.headers.get("origin");
  return origin && ALLOWED_ORIGINS.has(origin)
    ? { "access-control-allow-origin": origin, "access-control-allow-methods": "POST", "access-control-allow-headers": "content-type", "access-control-max-age": "600", vary: "origin" }
    : { vary: "origin" };
}

function json(request: Request, status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...corsHeaders(request) },
  });
}

async function readBody(request: Request): Promise<Record<string, unknown> | undefined> {
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) return undefined;
  try {
    const value = JSON.parse(text) as unknown;
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
  } catch { return undefined; }
}

function verificationEmail(token: string): { subject: string; text: string } {
  return {
    subject: "Your free Helixar MCP API key",
    text: [
      "Confirm your email to get your free Helixar MCP API key:",
      "",
      `${KEY_PAGE}#token=${token}`,
      "",
      "The link works once and expires in 24 hours. Your key is shown once on that page.",
      "",
      "If you did not request a key, ignore this email; the request is deleted after 24 hours.",
      "",
      "Helixar MCP: https://github.com/Helixar-AI/helixar-mcp",
      "How we handle MCP data: https://helixar.ai/legal/mcp-data-handling/",
    ].join("\n"),
  };
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function handleKeys(request: Request, env: KeysEnv, ctx?: WaitUntil, fetcher: typeof fetch = fetch): Promise<Response> {
  const { pathname } = new URL(request.url);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(request) });
  if (request.method !== "POST") return json(request, 405, { ok: false, error: "method" });
  const db = env.DB;
  if (!db) return json(request, 503, { ok: false, error: "unavailable" });

  if (pathname === "/keys/signup") {
    if (!env.TURNSTILE_SECRET_KEY || !env.AWS_ACCESS_KEY_ID || !env.AWS_SECRET_ACCESS_KEY || !env.SES_FROM) {
      return json(request, 503, { ok: false, error: "unavailable" });
    }
    const data = await readBody(request);
    if (!data) return json(request, 400, { ok: false, error: "bad-json" });
    // Silent traps: report success so bots do not learn they were caught.
    if (String(data.company_website ?? "")) return json(request, 200, { ok: true });
    const startedAt = Number(data.t ?? 0);
    if (!startedAt || Date.now() - startedAt < MIN_FILL_MS) return json(request, 200, { ok: true });

    const email = normaliseEmail(data.email);
    const country = String(data.country ?? "").trim().toUpperCase();
    const fields: Record<string, string> = {};
    const ee = emailError(email);
    if (ee) fields.email = ee;
    const ce = countryError(country);
    if (ce) fields.country = ce;
    if (Object.keys(fields).length) return json(request, 400, { ok: false, error: "validation", fields });

    const token = String(data.token ?? "");
    if (!token) return json(request, 400, { ok: false, error: "captcha-missing" });
    const ip = request.headers.get("cf-connecting-ip");
    const captcha = await verifyTurnstile(env.TURNSTILE_SECRET_KEY, token, ip, fetcher);
    if (captcha === "failed") return json(request, 400, { ok: false, error: "captcha-failed" });
    if (captcha === "unreachable") return json(request, 502, { ok: false, error: "captcha-unreachable" });

    const caller = await callerHash(await dailySalt(db), ip ?? "", request.headers.get("user-agent") ?? "");
    const pending = await createPendingSignup(db, { email, country, callerHash: caller });
    if (!pending.ok) return json(request, 429, { ok: false, error: "rate_limited" });
    const sent = await sendEmail(
      { accessKeyId: env.AWS_ACCESS_KEY_ID, secretAccessKey: env.AWS_SECRET_ACCESS_KEY, region: env.SES_REGION ?? "us-east-1", from: env.SES_FROM },
      { to: email, ...verificationEmail(pending.token) },
      fetcher,
    );
    if (!sent) return json(request, 502, { ok: false, error: "email-unreachable" });
    console.log(JSON.stringify({ event: "key_signup", country }));
    return json(request, 200, { ok: true });
  }

  if (pathname === "/keys/verify") {
    const data = await readBody(request);
    const result = await verifySignup(db, String(data?.token ?? ""));
    if (!result.ok) return json(request, 400, { ok: false, error: result.error });
    const lead = submitToHubSpot({ email: result.email, route: result.route, country: result.country }, fetcher);
    if (ctx) ctx.waitUntil(lead); else await lead;
    console.log(JSON.stringify({ event: "key_issued", key_id: result.id, route: result.route, country: result.country }));
    return json(request, 200, { ok: true, key: result.key, route: result.route });
  }

  if (pathname === "/keys/revoke") {
    const auth = request.headers.get("authorization") ?? "";
    if (!env.ADMIN_TOKEN || !constantTimeEqual(auth, `Bearer ${env.ADMIN_TOKEN}`)) return json(request, 401, { ok: false, error: "unauthorized" });
    const data = await readBody(request);
    const target = String(data?.id ?? data?.email ?? "").trim();
    if (!target) return json(request, 400, { ok: false, error: "missing id or email" });
    return json(request, 200, { ok: true, revoked: await revokeKey(db, target) });
  }

  return json(request, 404, { ok: false, error: "not_found" });
}
