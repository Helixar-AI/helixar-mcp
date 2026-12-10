// Outbound calls for the free key signup: Cloudflare Turnstile verification,
// email through Amazon SES (API v2, AWS Signature Version 4 via WebCrypto),
// and the HubSpot form submission. Fixed hosts only; no user-supplied URLs.

const enc = new TextEncoder();

async function hmac(key: ArrayBuffer | Uint8Array, data: string): Promise<ArrayBuffer> {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return crypto.subtle.sign("HMAC", k, enc.encode(data));
}

const hex = (buf: ArrayBuffer) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (data: string) => hex(await crypto.subtle.digest("SHA-256", enc.encode(data)));

export interface SigV4Input {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
  accessKeyId: string;
  secretAccessKey: string;
  region: string;
  service: string;
  /** e.g. 20150830T123600Z */
  amzDate: string;
}

/** AWS Signature Version 4: returns the Authorization header value. */
export async function sigV4Authorization(input: SigV4Input): Promise<string> {
  const url = new URL(input.url);
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries({ ...input.headers, host: url.host, "x-amz-date": input.amzDate })) {
    headers[name.toLowerCase()] = value.trim().replace(/\s+/g, " ");
  }
  const names = Object.keys(headers).sort();
  const query = [...url.searchParams.entries()]
    .map(([k, v]) => [encodeURIComponent(k), encodeURIComponent(v)] as const)
    .sort(([a, x], [b, y]) => (a === b ? (x < y ? -1 : 1) : a < b ? -1 : 1))
    .map(([k, v]) => `${k}=${v}`).join("&");
  const canonical = [
    input.method, url.pathname || "/", query,
    names.map((n) => `${n}:${headers[n]}\n`).join(""),
    names.join(";"), await sha256(input.body),
  ].join("\n");
  const day = input.amzDate.slice(0, 8);
  const scope = `${day}/${input.region}/${input.service}/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", input.amzDate, scope, await sha256(canonical)].join("\n");
  let key = await hmac(enc.encode(`AWS4${input.secretAccessKey}`), day);
  key = await hmac(key, input.region);
  key = await hmac(key, input.service);
  key = await hmac(key, "aws4_request");
  const signature = hex(await hmac(key, toSign));
  return `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}`;
}

export interface SesConfig { accessKeyId: string; secretAccessKey: string; region: string; from: string }

export async function sendEmail(config: SesConfig, message: { to: string; subject: string; text: string }, fetcher: typeof fetch = fetch): Promise<boolean> {
  const url = `https://email.${config.region}.amazonaws.com/v2/email/outbound-emails`;
  const body = JSON.stringify({
    FromEmailAddress: config.from,
    Destination: { ToAddresses: [message.to] },
    Content: { Simple: { Subject: { Data: message.subject, Charset: "UTF-8" }, Body: { Text: { Data: message.text, Charset: "UTF-8" } } } },
  });
  const amzDate = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const headers = { "content-type": "application/json" };
  const authorization = await sigV4Authorization({
    method: "POST", url, headers, body, amzDate,
    accessKeyId: config.accessKeyId, secretAccessKey: config.secretAccessKey, region: config.region, service: "ses",
  });
  try {
    const res = await fetcher(url, { method: "POST", headers: { ...headers, "x-amz-date": amzDate, authorization }, body, redirect: "manual" });
    if (!res.ok) console.log(JSON.stringify({ event: "ses_error", status: res.status, detail: (await res.text()).slice(0, 300) }));
    return res.ok;
  } catch {
    return false;
  }
}

const TURNSTILE_VERIFY = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

export async function verifyTurnstile(secret: string, token: string, ip: string | null, fetcher: typeof fetch = fetch): Promise<"ok" | "failed" | "unreachable"> {
  const params = new URLSearchParams({ secret, response: token });
  if (ip) params.set("remoteip", ip);
  try {
    const res = await fetcher(TURNSTILE_VERIFY, { method: "POST", body: params, redirect: "manual" });
    const json = (await res.json()) as { success?: boolean; hostname?: string };
    return json.success ? "ok" : "failed";
  } catch {
    return "unreachable";
  }
}

// helixar.ai's existing "Guides & templates" HubSpot form (email field), as used by
// helixar-web/netlify/functions/guides-request.mjs. The page name carries the route
// and country so signups can be filtered in HubSpot without new form fields.
const HUBSPOT_ENDPOINT = "https://api.hsforms.com/submissions/v3/integration/submit/443423303/e99f4afd-1a10-45f3-b22a-91f781998319";

export async function submitToHubSpot(lead: { email: string; route: string; country: string }, fetcher: typeof fetch = fetch): Promise<boolean> {
  try {
    const res = await fetcher(HUBSPOT_ENDPOINT, {
      method: "POST",
      headers: { "content-type": "application/json" },
      redirect: "manual",
      body: JSON.stringify({
        fields: [{ objectTypeId: "0-1", name: "email", value: lead.email }],
        context: {
          pageName: `Helixar MCP free key: ${lead.route}, ${lead.country}`,
          pageUri: `https://helixar.ai/mcp/?route=${lead.route}&country=${lead.country}`,
        },
      }),
    });
    if (!res.ok) console.log(JSON.stringify({ event: "hubspot_error", status: res.status, detail: (await res.text()).slice(0, 300) }));
    return res.ok;
  } catch {
    return false;
  }
}
