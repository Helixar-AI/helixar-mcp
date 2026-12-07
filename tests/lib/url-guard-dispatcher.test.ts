// The pinned dispatcher must be used with a fetch from the same undici version.
// Node's built-in fetch bundles its own undici (8.x on Node 26), which rejects
// an Agent from the undici 6.x package with "invalid onError method", so every
// guarded request failed on Node 24+ while passing on Node 22.
import { createServer, type Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { _createPinnedDispatcher, _guardFetch } from "../../src/lib/url-guard.js";

let server: Server;
let port: number;
beforeAll(async () => {
  server = createServer((_req, res) => { res.writeHead(401, { "www-authenticate": "Bearer" }); res.end("ok"); });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.address() as { port: number }).port;
});
afterAll(() => { server.close(); });

describe("pinned dispatcher", () => {
  it("completes a request through the fetch the guard uses", async () => {
    const dispatcher = _createPinnedDispatcher({ address: "127.0.0.1", family: 4 });
    try {
      const response = await _guardFetch(`http://pinned.test:${port}/mcp`, { dispatcher, redirect: "manual" });
      expect(response.status).toBe(401);
      expect(await response.text()).toBe("ok");
    } finally {
      await dispatcher.destroy();
    }
  });
});
