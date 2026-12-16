// Outbound calls for the free key signup: Cloudflare Turnstile verification,
// email through the Cloudflare Email Service `send_email` binding,
// and the HubSpot form submission. Fixed hosts only; no user-supplied URLs.

/** The Workers `send_email` binding (Cloudflare Email Service). */
export interface SendEmailBinding {
  send(message: {
    from: string | { email: string; name: string };
    to: string;
    subject: string;
    text: string;
  }): Promise<{ messageId: string }>;
}

/** Sends a plain-text email; false on any Email Service error (the error code is logged). */
export async function sendEmail(
  binding: SendEmailBinding,
  from: string,
  message: { to: string; subject: string; text: string },
): Promise<boolean> {
  try {
    await binding.send({ from: { email: from, name: "Helixar" }, ...message });
    return true;
  } catch (err) {
    const code = (err as { code?: unknown })?.code;
    console.log(JSON.stringify({ event: "email_error", code: typeof code === "string" ? code : "unknown" }));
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
