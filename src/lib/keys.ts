// Free deep-mode API keys for the hosted server: signup validation, routing,
// key issue and lookup. Keys are stored only as SHA-256 hashes. Storage is
// Cloudflare D1 (schema in migrations/0001_free_keys.sql); the interface
// below is the subset of D1 used here, so tests can supply SQLite.

export interface D1Result<T> { results: T[] }
export interface D1Statement {
  bind(...values: unknown[]): D1Statement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  run(): Promise<unknown>;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
}
export interface D1Like { prepare(sql: string): D1Statement }

export type Route = "essentials_trial" | "nurture";

export const SIGNUP_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_SIGNUPS_PER_EMAIL_PER_DAY = 3;
export const MAX_SIGNUPS_PER_CALLER_PER_HOUR = 5;
const LAST_USED_RESOLUTION_MS = 60 * 60 * 1000;

// Same lists as helixar.ai's form gateway (netlify/functions/guides-request.mjs).
const FREE_EMAIL_DOMAINS = new Set([
  "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "yahoo.co.in", "yahoo.fr", "yahoo.com.au", "ymail.com", "rocketmail.com",
  "hotmail.com", "hotmail.co.uk", "hotmail.fr", "hotmail.com.au", "outlook.com", "outlook.co.uk", "outlook.com.au", "live.com", "live.co.uk", "live.com.au",
  "msn.com", "aol.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "pm.me",
  "gmx.com", "gmx.net", "gmx.de", "web.de", "mail.com", "mail.ru", "yandex.com", "yandex.ru", "zoho.com", "fastmail.com", "hey.com",
  "tutanota.com", "tuta.io", "qq.com", "163.com", "126.com", "naver.com", "hanmail.net", "daum.net", "t-online.de", "orange.fr", "free.fr", "rediffmail.com", "xtra.co.nz",
]);
const DISPOSABLE_EMAIL_DOMAINS = new Set([
  "mailinator.com", "guerrillamail.com", "guerrillamail.info", "sharklasers.com", "10minutemail.com", "10minutemail.net",
  "tempmail.com", "temp-mail.org", "tempmailo.com", "throwawaymail.com", "yopmail.com", "trashmail.com", "trashmail.de",
  "getnada.com", "nada.email", "dispostable.com", "maildrop.cc", "fakeinbox.com", "mailnesia.com", "emailondeck.com",
  "mohmal.com", "mytemp.email", "moakt.com", "mailcatch.com", "spam4.me", "burnermail.io", "discard.email", "maileroo.com",
]);
const EMAIL_PATTERN = /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/;

export function normaliseEmail(value: unknown): string {
  return String(value ?? "").trim().toLowerCase();
}

export function emailError(email: string): string | null {
  if (!email) return "Enter your work email.";
  if (email.length > 254 || !EMAIL_PATTERN.test(email)) return "Enter a valid email address.";
  const domain = email.split("@")[1]!;
  if (DISPOSABLE_EMAIL_DOMAINS.has(domain)) return "Enter your work email: temporary inboxes aren't accepted.";
  if (FREE_EMAIL_DOMAINS.has(domain)) return "Please use your work email, not a personal address.";
  return null;
}

export function countryError(country: string): string | null {
  return /^[A-Z]{2}$/.test(country) ? null : "Select your country.";
}

/** NZ or AU by the country given, or by an email domain under .nz or .au. */
export function routeFor(country: string, domain: string): Route {
  return country === "NZ" || country === "AU" || /\.(nz|au)$/.test(domain) ? "essentials_trial" : "nurture";
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomBase64Url(bytes: number): string {
  const buf = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export const newKey = () => `hx_${randomBase64Url(32)}`;
export const newToken = () => randomBase64Url(32);
export const newKeyId = () => `key_${randomBase64Url(9)}`;

export type SignupOutcome =
  | { ok: true; token: string }
  | { ok: false; error: "rate_limited" };

/** Store a pending signup and return its one-time token, within the rate limits. */
export async function createPendingSignup(
  db: D1Like,
  input: { email: string; country: string; callerHash: string },
  now = Date.now(),
): Promise<SignupOutcome> {
  const perEmail = await db.prepare("SELECT COUNT(*) AS n FROM signups_pending WHERE email = ? AND created_at > ?")
    .bind(input.email, now - 24 * 60 * 60 * 1000).first<{ n: number }>();
  const perCaller = await db.prepare("SELECT COUNT(*) AS n FROM signups_pending WHERE caller_hash = ? AND created_at > ?")
    .bind(input.callerHash, now - 60 * 60 * 1000).first<{ n: number }>();
  if ((perEmail?.n ?? 0) >= MAX_SIGNUPS_PER_EMAIL_PER_DAY || (perCaller?.n ?? 0) >= MAX_SIGNUPS_PER_CALLER_PER_HOUR) {
    return { ok: false, error: "rate_limited" };
  }
  // Unverified signups are kept for at most a day.
  await db.prepare("DELETE FROM signups_pending WHERE expires_at < ?").bind(now - SIGNUP_TTL_MS).run();
  const token = newToken();
  await db.prepare("INSERT INTO signups_pending (token_hash, email, domain, country, caller_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(await sha256Hex(token), input.email, input.email.split("@")[1], input.country, input.callerHash, now, now + SIGNUP_TTL_MS)
    .run();
  return { ok: true, token };
}

export type VerifyOutcome =
  | { ok: true; key: string; id: string; route: Route; email: string; domain: string; country: string }
  | { ok: false; error: "invalid" | "expired" | "used" };

/** Exchange a one-time signup token for a new key. The key is returned once and stored only as a hash. */
export async function verifySignup(db: D1Like, token: string, now = Date.now()): Promise<VerifyOutcome> {
  if (!/^[A-Za-z0-9_-]{20,100}$/.test(token)) return { ok: false, error: "invalid" };
  const tokenHash = await sha256Hex(token);
  const row = await db.prepare("SELECT email, domain, country, expires_at, used_at FROM signups_pending WHERE token_hash = ?")
    .bind(tokenHash).first<{ email: string; domain: string; country: string; expires_at: number; used_at: number | null }>();
  if (!row) return { ok: false, error: "invalid" };
  if (row.used_at) return { ok: false, error: "used" };
  if (row.expires_at < now) return { ok: false, error: "expired" };
  // Claim the token first, so two concurrent requests cannot both issue a key.
  const claimed = await db.prepare("UPDATE signups_pending SET used_at = ? WHERE token_hash = ? AND used_at IS NULL")
    .bind(now, tokenHash).run() as { meta?: { changes?: number }; changes?: number };
  const changes = claimed?.meta?.changes ?? claimed?.changes;
  if (changes === 0) return { ok: false, error: "used" };
  const key = newKey();
  const id = newKeyId();
  const route = routeFor(row.country, row.domain);
  await db.prepare("INSERT INTO api_keys (id, key_hash, email, domain, country, route, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(id, await sha256Hex(key), row.email, row.domain, row.country, route, now).run();
  return { ok: true, key, id, route, email: row.email, domain: row.domain, country: row.country };
}

export type KeyCheck = { ok: true; id: string } | { ok: false; reason: "unknown" | "revoked" | "unavailable" };

export async function checkKey(db: D1Like, key: string, now = Date.now()): Promise<KeyCheck> {
  if (!/^hx_[A-Za-z0-9_-]{43}$/.test(key)) return { ok: false, reason: "unknown" };
  try {
    const row = await db.prepare("SELECT id, revoked_at, last_used_at FROM api_keys WHERE key_hash = ?")
      .bind(await sha256Hex(key)).first<{ id: string; revoked_at: number | null; last_used_at: number | null }>();
    if (!row) return { ok: false, reason: "unknown" };
    if (row.revoked_at) return { ok: false, reason: "revoked" };
    if (!row.last_used_at || now - row.last_used_at > LAST_USED_RESOLUTION_MS) {
      await db.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();
    }
    return { ok: true, id: row.id };
  } catch {
    return { ok: false, reason: "unavailable" };
  }
}

export async function revokeKey(db: D1Like, idOrEmail: string, now = Date.now()): Promise<number> {
  const result = await db.prepare("UPDATE api_keys SET revoked_at = ? WHERE (id = ? OR email = ?) AND revoked_at IS NULL")
    .bind(now, idOrEmail, idOrEmail.toLowerCase()).run() as { meta?: { changes?: number }; changes?: number };
  return result?.meta?.changes ?? result?.changes ?? 0;
}

const saltCache = new Map<string, string>();

/** The salt for a UTC day, created on first use; earlier days' salts are deleted. */
export async function dailySalt(db: D1Like, now = Date.now()): Promise<string> {
  const day = new Date(now).toISOString().slice(0, 10);
  const cached = saltCache.get(day);
  if (cached) return cached;
  await db.prepare("INSERT OR IGNORE INTO salts (day, salt) VALUES (?, ?)").bind(day, randomBase64Url(32)).run();
  const row = await db.prepare("SELECT salt FROM salts WHERE day = ?").bind(day).first<{ salt: string }>();
  await db.prepare("DELETE FROM salts WHERE day < ?").bind(day).run();
  saltCache.clear();
  saltCache.set(day, row!.salt);
  return row!.salt;
}

/** One-way caller hash for counting distinct callers in a day; not reversible once the day's salt is deleted. */
export async function callerHash(salt: string, ip: string, userAgent: string): Promise<string> {
  return (await sha256Hex(`${salt}|${ip}|${userAgent}`)).slice(0, 32);
}

export function _resetSaltCache(): void { saltCache.clear(); }
