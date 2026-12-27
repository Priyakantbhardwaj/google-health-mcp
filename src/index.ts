/**
 * Cloudflare Worker entry point.
 *
 * Security model (multi-user self-hosted):
 *   - The MCP endpoint is at /mcp/<userId>/<MCP_SHARED_SECRET>.
 *   - MCP_SHARED_SECRET is a single worker-level secret set by the admin via
 *     `wrangler secret put`. Anyone without it gets a 404 (avoids confirming
 *     the route exists).
 *   - userId is a namespace, not an auth factor — security comes entirely from
 *     the shared secret. Treat the full URL like a password.
 *   - Each user's Google OAuth tokens are stored in KV under
 *     user:<userId>:refresh_token / user:<userId>:access_token_cache.
 *   - This server only ever reads from Google Health; there are no write
 *     tools, so the worst case of a leaked URL is read access to that
 *     user's health data, not data corruption.
 */

import { Hono } from "hono";
import { StreamableHTTPTransport } from "@hono/mcp";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WorkerEntrypoint } from "cloudflare:workers";
import { registerTools } from "./tools.js";
import { getDailyRollUp } from "./google-health-client.js";
import { DataType } from "./data-types.js";
import type { Env } from "./auth.js";

const app = new Hono<{ Bindings: Env }>();

const page = (title: string, body: string) =>
  `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${title}</title><body style="font:16px/1.6 system-ui;max-width:40rem;margin:3rem auto;padding:0 1rem"><h1>${title}</h1>${body}</body></html>`;

app.get("/", (c) =>
  c.html(
    page(
      "my-health",
      `<p>A private, personal app. It lets its owner read their own step and activity data from Google Health in their own AI assistant and dashboard. It is not offered to anyone else.</p><p><a href="/privacy">Privacy policy</a></p>`,
    ),
  ),
);

app.get("/privacy", (c) =>
  c.html(
    page(
      "my-health privacy policy",
      `<p>my-health is used only by its owner, with their own Google account.</p><ul><li><b>What it reads:</b> activity and fitness data from Google Health, such as daily steps. Access is read-only.</li><li><b>Why:</b> to show the owner their own data in their AI assistant (Claude) and personal dashboard.</li><li><b>What it stores:</b> the Google access tokens needed to read the data, in the owner's Cloudflare account. The server does not store the health data itself.</li><li><b>Sharing:</b> data goes only to the owner's own AI assistant and dashboard. It is not sold or used for advertising.</li><li><b>Stopping access:</b> the owner can remove access at any time at <a href="https://myaccount.google.com/connections">myaccount.google.com/connections</a>.</li></ul>`,
    ),
  ),
);

app.all("/mcp/:userId/:secret", async (c) => {
  const userId = c.req.param("userId");
  const providedSecret = c.req.param("secret");

  if (!c.env.MCP_SHARED_SECRET || providedSecret !== c.env.MCP_SHARED_SECRET) {
    // Deliberately vague 404 rather than 401/403.
    return c.notFound();
  }

  // Restrict userId to safe characters so it can't inject KV key separators.
  if (!/^[a-zA-Z0-9_-]+$/.test(userId)) {
    return c.notFound();
  }

  const server = new McpServer({
    name: "google-health-mcp",
    version: "0.1.0",
  });

  registerTools(server, c.env, userId);

  const transport = new StreamableHTTPTransport();
  await server.connect(transport);
  return transport.handleRequest(c);
});

/**
 * A private door for the owner's own website. It has no web address: only a Worker in the same
 * Cloudflare account that is bound to it by name can call it. It returns daily steps and nothing else.
 */
export class HealthSite extends WorkerEntrypoint<Env> {
  async steps(userId: string, startDate: string, endDate: string): Promise<unknown> {
    const day = /^\d{4}-\d{2}-\d{2}$/;
    if (!/^[a-zA-Z0-9_-]+$/.test(userId) || !day.test(startDate) || !day.test(endDate)) throw new Error("Bad request");
    return getDailyRollUp(this.env, userId, DataType.steps, startDate, endDate);
  }
}

export default app;
