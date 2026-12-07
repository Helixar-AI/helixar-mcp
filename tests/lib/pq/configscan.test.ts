import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { scanConfig } from "../../../src/lib/pq/configscan.js";

const jwt = (header: object) => `${Buffer.from(JSON.stringify(header)).toString("base64url")}.eyJzdWIiOiJ4In0.c2lnbmF0dXJl`;
const sshString = (b: Buffer) => { const len = Buffer.alloc(4); len.writeUInt32BE(b.length); return Buffer.concat([len, b]); };
function sshRsaBlob(bits: number): Buffer {
  const jwk = generateKeyPairSync("rsa", { modulusLength: bits }).publicKey.export({ format: "jwk" });
  const mpint = (v: string) => { const raw = Buffer.from(v, "base64url"); return sshString(raw[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), raw]) : raw); };
  return Buffer.concat([sshString(Buffer.from("ssh-rsa")), mpint(jwk.e!), mpint(jwk.n!)]);
}
function opensshPrivate(publicBlob: Buffer): string {
  const body = Buffer.concat([Buffer.from("openssh-key-v1\0"), sshString(Buffer.from("none")), sshString(Buffer.from("none")), sshString(Buffer.alloc(0)), Buffer.from([0, 0, 0, 1]), sshString(publicBlob), sshString(Buffer.alloc(8))]);
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body.toString("base64")}\n-----END OPENSSH PRIVATE KEY-----`;
}

describe("config scan (SEN-PQ-007 to 010)", () => {
  it("finds private keys, certificates and tokens without returning their values", async () => {
    const ed = generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }) as string;
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "pem", type: "pkcs1" }) as string;
    const ec = generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey.export({ format: "pem", type: "sec1" }) as string;
    const spki = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "der", type: "spki" }).toString("base64");
    const cert = readFileSync(new URL("../../fixtures/pq/ec-p256.pem", import.meta.url), "utf8");
    const token = jwt({ alg: "RS256", typ: "JWT" });
    const config = JSON.stringify({ mcpServers: { a: {
      env: { ED: ed, RSA: rsa, EC: ec, PUB: spki, CERT: cert, TOKEN: `Bearer ${token}`, NONE: jwt({ alg: "none" }) },
      args: ["-i", "~/.ssh/id_rsa"], identityFile: "~/.ssh/id_ed25519",
    } } });
    const out = await scanConfig(config);
    const summary = out.findings.map((f) => [f.rule_id, f.severity, f.json_path, f.algorithms?.[0]?.name]);
    expect(summary).toEqual(expect.arrayContaining([
      ["SEN-PQ-008", "critical", "$.mcpServers.a.env.ED", "Ed25519"],
      ["SEN-PQ-008", "critical", "$.mcpServers.a.env.RSA", "RSA-2048"],
      ["SEN-PQ-008", "critical", "$.mcpServers.a.env.EC", "P-384"],
      ["SEN-PQ-008", "info", "$.mcpServers.a.env.PUB", "P-256"],
      ["SEN-PQ-008", "info", "$.mcpServers.a.env.CERT", "P-256"],
      ["SEN-PQ-010", "info", "$.mcpServers.a.env.TOKEN", "RSA"],
      ["SEN-PQ-007", "critical", "$.mcpServers.a.env.NONE", "none"],
      ["SEN-PQ-009", "low", "$.mcpServers.a.args[1]", "RSA"],
      ["SEN-PQ-009", "low", "$.mcpServers.a.identityFile", "Ed25519"],
    ]));
    expect(out.findings).toHaveLength(9);
    const serialized = JSON.stringify(out);
    for (const secret of [ed, rsa, ec].map((pem) => pem.split("\n")[1]!)) expect(serialized).not.toContain(secret);
    expect(serialized).not.toContain(token);
    expect(out.assets.find((a) => a.json_path === "$.mcpServers.a.env.PUB")?.fingerprint).toMatch(/^sha256:/);
    expect(out.assets.filter((a) => a.type === "private-key").every((a) => a.fingerprint === undefined)).toBe(true);
  });

  it("reads OpenSSH keys and SSH public keys", async () => {
    const blob = sshRsaBlob(3072);
    const out = await scanConfig(JSON.stringify({ key: opensshPrivate(blob), authorized: `ssh-rsa ${blob.toString("base64")} me@host` }));
    expect(out.findings.map((f) => [f.rule_id, f.severity, f.algorithms?.[0]?.name])).toEqual([
      ["SEN-PQ-008", "critical", "RSA-3072"],
      ["SEN-PQ-009", "low", "RSA-3072"],
    ]);
  });

  it("scans dotenv text line by line and PEM blocks across lines", async () => {
    const ed = generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }) as string;
    const out = await scanConfig(`# agent env\nexport API_TOKEN="${jwt({ alg: "ES256" })}"\nSIGNING_KEY="${ed}"\n`);
    expect(out.format).toBe("text");
    expect(out.findings.map((f) => [f.rule_id, f.json_path])).toEqual([["SEN-PQ-008", "$"], ["SEN-PQ-010", "$.API_TOKEN"]]);
  });

  it("finds nothing in a config without key material", async () => {
    const out = await scanConfig(JSON.stringify({ mcpServers: { a: { command: "npx", args: ["-y", "server"], env: { HOME: "/home/x" } } } }));
    expect(out).toMatchObject({ findings: [], format: "json", truncated: false });
  });
});
