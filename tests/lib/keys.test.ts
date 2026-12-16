import { describe, expect, it } from "vitest";
import {
  _resetSaltCache, callerHash, checkKey, createPendingSignup, dailySalt, emailError, revokeKey, routeFor, SIGNUP_TTL_MS, verifySignup,
} from "../../src/lib/keys.js";
import { memoryD1 } from "../helpers/d1.js";

const signup = { email: "dev@example.co.nz", country: "NZ", callerHash: "c1" };

describe("free key lifecycle", () => {
  it("issues a key once for a verified signup and stores only hashes", async () => {
    const db = memoryD1();
    const pending = await createPendingSignup(db, signup);
    expect(pending.ok).toBe(true);
    const token = (pending as { token: string }).token;
    const issued = await verifySignup(db, token);
    expect(issued).toMatchObject({ ok: true, route: "essentials_trial", email: "dev@example.co.nz", country: "NZ" });
    const key = (issued as { key: string }).key;
    expect(key).toMatch(/^hx_[A-Za-z0-9_-]{43}$/);
    expect(await verifySignup(db, token)).toEqual({ ok: false, error: "used" });
    const dump = JSON.stringify([db.raw.prepare("SELECT * FROM api_keys").all(), db.raw.prepare("SELECT * FROM signups_pending").all()]);
    expect(dump).not.toContain(key);
    expect(dump).not.toContain(token);
    expect(await checkKey(db, key)).toEqual({ ok: true, id: (issued as { id: string }).id });
  });

  it("rejects unknown, expired and revoked keys and tokens", async () => {
    const db = memoryD1();
    expect(await checkKey(db, "anything")).toEqual({ ok: false, reason: "unknown" });
    expect(await checkKey(db, `hx_${"a".repeat(43)}`)).toEqual({ ok: false, reason: "unknown" });
    expect(await verifySignup(db, "x".repeat(43))).toEqual({ ok: false, error: "invalid" });
    const old = await createPendingSignup(db, signup, Date.now() - SIGNUP_TTL_MS - 1000) as { token: string };
    expect(await verifySignup(db, old.token)).toEqual({ ok: false, error: "expired" });
    const fresh = await createPendingSignup(db, { ...signup, callerHash: "c2" }) as { token: string };
    const issued = await verifySignup(db, fresh.token) as { key: string; id: string };
    expect(await revokeKey(db, "DEV@example.co.nz")).toBe(1);
    expect(await checkKey(db, issued.key)).toEqual({ ok: false, reason: "revoked" });
  });

  it("limits signups per email per day and per caller per hour", async () => {
    const db = memoryD1();
    for (let i = 0; i < 3; i++) expect((await createPendingSignup(db, { ...signup, callerHash: `c${i}` })).ok).toBe(true);
    expect(await createPendingSignup(db, { ...signup, callerHash: "c9" })).toEqual({ ok: false, error: "rate_limited" });
    for (let i = 0; i < 5; i++) expect((await createPendingSignup(db, { ...signup, email: `u${i}@corp.example`, callerHash: "same" })).ok).toBe(true);
    expect((await createPendingSignup(db, { ...signup, email: "u9@corp.example", callerHash: "same" })).ok).toBe(false);
  });

  it("reports the key store as unavailable rather than accepting a key when the database fails", async () => {
    const broken = { prepare: () => { throw new Error("D1 down"); } };
    expect(await checkKey(broken as never, `hx_${"a".repeat(43)}`)).toEqual({ ok: false, reason: "unavailable" });
  });
});

describe("signup rules", () => {
  it("requires a work email", () => {
    expect(emailError("dev@corp.example")).toBeNull();
    expect(emailError("dev@gmail.com")).toMatch(/work email/);
    expect(emailError("dev@mailinator.com")).toMatch(/temporary/);
    expect(emailError("not-an-email")).toMatch(/valid/);
  });
  it("routes NZ and AU by country or email domain", () => {
    expect(routeFor("NZ", "corp.example")).toBe("essentials_trial");
    expect(routeFor("AU", "corp.example")).toBe("essentials_trial");
    expect(routeFor("US", "corp.co.nz")).toBe("essentials_trial");
    expect(routeFor("GB", "corp.com.au")).toBe("essentials_trial");
    expect(routeFor("US", "corp.example")).toBe("nurture");
  });
});

describe("daily caller salt", () => {
  it("keeps one salt per UTC day and deletes earlier days' salts", async () => {
    const db = memoryD1();
    _resetSaltCache();
    const day1 = Date.UTC(2026, 11, 10, 12);
    const s1 = await dailySalt(db, day1);
    expect(await dailySalt(db, day1 + 1000)).toBe(s1);
    _resetSaltCache();
    expect(await dailySalt(db, day1 + 1000)).toBe(s1);
    const s2 = await dailySalt(db, day1 + 24 * 3600 * 1000);
    expect(s2).not.toBe(s1);
    expect(db.raw.prepare("SELECT day FROM salts").all()).toEqual([{ day: "2026-12-11" }]);
    expect(await callerHash(s1, "203.0.113.9", "ua")).not.toBe(await callerHash(s2, "203.0.113.9", "ua"));
  });
});
