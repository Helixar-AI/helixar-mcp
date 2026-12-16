import { beforeEach, describe, expect, it, vi } from "vitest";
import { handleKeys, type KeysEnv } from "../src/keys-api.js";
import { _resetSaltCache } from "../src/lib/keys.js";
import { memoryD1 } from "./helpers/d1.js";

type Sent = { from: unknown; to: string; subject: string; text: string };

function mailer(error?: Error & { code?: string }) {
  const mails: Sent[] = [];
  return {
    mails,
    binding: {
      send: vi.fn(async (message: Sent) => {
        if (error) throw error;
        mails.push(message);
        return { messageId: "m-1" };
      }),
    },
  };
}

const configured = (email = mailer()): KeysEnv & { mails: Sent[] } => ({
  DB: memoryD1(), TURNSTILE_SECRET_KEY: "ts-secret", EMAIL: email.binding, EMAIL_FROM: "hello@helixar.ai",
  ADMIN_TOKEN: "admin-token", mails: email.mails,
});

function call(path: string, body: unknown, headers: Record<string, string> = {}) {
  return new Request(`https://mcp.helixar.ai${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: "https://helixar.ai", "cf-connecting-ip": "203.0.113.7", ...headers },
    body: JSON.stringify(body),
  });
}

function outbound(turnstile = true) {
  const sent: { url: string; body: string; headers: Headers }[] = [];
  const fetcher = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    sent.push({ url, body: String(init?.body ?? ""), headers: new Headers(init?.headers) });
    if (url.includes("turnstile")) return Response.json({ success: turnstile });
    return new Response("{}", { status: 200 });
  });
  return { fetcher: fetcher as unknown as typeof fetch, sent };
}

const form = { email: "dev@corp.example", country: "AU", token: "turnstile-token", company_website: "", t: Date.now() - 5000 };

describe("key signup and verification", () => {
  beforeEach(() => _resetSaltCache());

  it("emails a one-time link, then issues a key once and sends the lead to HubSpot", async () => {
    const env = configured();
    const { fetcher, sent } = outbound();
    const res = await handleKeys(call("/keys/signup", form), env, undefined, fetcher);
    expect(res.status).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBe("https://helixar.ai");
    expect(env.mails).toHaveLength(1);
    const email = env.mails[0]!;
    expect(email.from).toEqual({ email: "hello@helixar.ai", name: "Helixar" });
    expect(email.to).toBe("dev@corp.example");
    const token = /#token=([A-Za-z0-9_-]+)/.exec(email.text)![1]!;

    const verified = await handleKeys(call("/keys/verify", { token }), env, undefined, fetcher);
    const body = await verified.json() as { ok: boolean; key: string; route: string };
    expect(body).toMatchObject({ ok: true, route: "essentials_trial" });
    expect(body.key).toMatch(/^hx_/);
    expect(verified.headers.get("cache-control")).toBe("no-store");
    const lead = JSON.parse(sent.find((s) => s.url.startsWith("https://api.hsforms.com/"))!.body);
    expect(lead.fields).toEqual([{ objectTypeId: "0-1", name: "email", value: "dev@corp.example" }]);
    expect(lead.context.pageName).toBe("Helixar MCP free key: essentials_trial, AU");

    const again = await handleKeys(call("/keys/verify", { token }), env, undefined, fetcher);
    expect(await again.json()).toEqual({ ok: false, error: "used" });
  });

  it("rejects personal email and a failed captcha, and silently drops honeypot hits", async () => {
    const env = configured();
    const personal = await handleKeys(call("/keys/signup", { ...form, email: "me@gmail.com", country: "" }), env, undefined, outbound().fetcher);
    expect(await personal.json()).toMatchObject({ error: "validation", fields: { email: expect.stringMatching(/work email/), country: expect.any(String) } });
    const captcha = await handleKeys(call("/keys/signup", form), env, undefined, outbound(false).fetcher);
    expect(await captcha.json()).toEqual({ ok: false, error: "captcha-failed" });
    const trap = outbound();
    const honeypot = await handleKeys(call("/keys/signup", { ...form, company_website: "spam" }), env, undefined, trap.fetcher);
    expect(await honeypot.json()).toEqual({ ok: true });
    expect(trap.sent).toHaveLength(0);
  });

  it("reports email-unreachable when Email Service refuses the send", async () => {
    const refused = Object.assign(new Error("not ready"), { code: "E_EMAIL_SENDING_NOT_READY" });
    const res = await handleKeys(call("/keys/signup", form), configured(mailer(refused)), undefined, outbound().fetcher);
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ ok: false, error: "email-unreachable" });
  });

  it("does not grant CORS to other origins and refuses signups when not configured", async () => {
    const res = await handleKeys(call("/keys/signup", form, { origin: "https://evil.example" }), { DB: memoryD1() }, undefined, outbound().fetcher);
    expect(res.status).toBe(503);
    expect(res.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("revokes only with the admin token", async () => {
    const env = configured();
    expect((await handleKeys(call("/keys/revoke", { email: "dev@corp.example" }), env)).status).toBe(401);
    const ok = await handleKeys(call("/keys/revoke", { email: "dev@corp.example" }, { authorization: "Bearer admin-token" }), env);
    expect(await ok.json()).toEqual({ ok: true, revoked: 0 });
  });
});
