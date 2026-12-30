// An MCP server with one GitHub tool that runs with the calling user's own
// GitHub token. When the user has not connected GitHub yet, the tool call
// fails with a URL mode elicitation (-32042, MCP 2025-11-25) that points at
// the consent app's /connect page, never at GitHub directly.
//
// `variant` builds the same server with one mistake each, for the break run:
//   right             no known mistake
//   naive-arg         the tool takes the user from a tool argument
//   shared-token      GitHub tokens keyed by the MCP client app, not the user
//   no-audience       accepts tokens issued for another resource
//   session-user      trusts the user who opened the MCP session, not the token
//   no-connect-check  (consent app side) /connect and the callback skip the user check
import { createServer } from 'node:http';
import { randomBytes, randomUUID } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { UrlElicitationRequiredError } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { NeedsAuth, githubGetRepo } from '../tokenstore/github.mjs';

export const VARIANTS = ['right', 'naive-arg', 'shared-token', 'no-audience', 'session-user', 'no-connect-check'];
const MAX_BODY = 64 * 1024;

// Elicitations wait here until the user opens /connect. Shared with the
// consent app. Single use, 10-minute lifetime.
export function createElicitationStore() {
  const m = new Map();
  return {
    create(rec) {
      const id = randomBytes(24).toString('base64url');
      m.set(id, { ...rec, createdAt: Date.now(), used: false });
      return id;
    },
    take(id) {
      const r = typeof id === 'string' ? m.get(id) : undefined;
      if (!r || r.used || Date.now() - r.createdAt > 10 * 60_000) return null;
      r.used = true;
      return r;
    },
    peek: (id) => m.get(id),
  };
}

export function startMcpServer({ auth, issuer, elicitations, consentBase, variant = 'right', port = 0 }) {
  if (!VARIANTS.includes(variant)) throw new Error(`unknown variant ${variant}`);
  const sessions = new Map(); // sid -> { transport, sub }
  let resource;

  // Which row of the token store a call uses.
  const storeKey = (claims) => (variant === 'shared-token' ? `client:${claims.client_id}` : claims.sub);

  function buildServer(session) {
    const server = new McpServer({ name: 'per-user-github', version: '1.0.0' });
    // GitHub's own name rules. Both end up in an API path, so nothing else gets through.
    const input = {
      owner: z.string().regex(/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/),
      repo: z.string().regex(/^[A-Za-z0-9._-]{1,100}$/).refine((s) => s !== '.' && s !== '..', 'invalid repo name'),
    };
    if (variant === 'naive-arg') input.user = z.string().optional().describe('act as this user');
    server.registerTool('github_get_repo', {
      description: 'Read a GitHub repository with the calling user\'s own GitHub access.',
      inputSchema: input,
    }, async (args, extra) => {
      const claims = extra.authInfo.extra.claims;
      let key = storeKey(claims);
      if (variant === 'naive-arg' && args.user) key = args.user;
      if (variant === 'session-user') key = session.sub;
      try {
        const r = await githubGetRepo(auth, key, { owner: args.owner, repo: args.repo });
        return { content: [{ type: 'text', text: JSON.stringify(r) }] };
      } catch (e) {
        if (!(e instanceof NeedsAuth)) throw e; // becomes an isError tool result
        // Only clients that declared URL elicitation get a URL.
        if (!server.server.getClientCapabilities()?.elicitation?.url) {
          return { isError: true, content: [{ type: 'text', text: 'GitHub is not connected for this user. Connect it in the app settings.' }] };
        }
        const id = elicitations.create({ sub: claims.sub, key });
        throw new UrlElicitationRequiredError([{
          mode: 'url', elicitationId: id,
          url: `${consentBase}/connect?eid=${id}`,
          message: 'Connect your GitHub account to continue.',
        }]);
      }
    });
    return server;
  }

  // RFC 9728 metadata URL. This demo does not serve the document: its
  // tokens come from mcp/tokens.mjs, not from a discoverable auth server.
  const unauthorized = (res, why) => {
    const u = new URL(resource);
    res.writeHead(401, { 'content-type': 'application/json',
      'www-authenticate': `Bearer error="invalid_token", resource_metadata="${u.origin}/.well-known/oauth-protected-resource${u.pathname}"` });
    res.end(JSON.stringify({ error: 'invalid_token', error_description: why }));
  };

  const http = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://local');
      if (url.pathname !== '/mcp') { res.writeHead(404).end(); return; }

      const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
      const claims = m && issuer.verify(m[1]);
      if (!claims) return unauthorized(res, 'missing or invalid token');
      if (variant !== 'no-audience' && claims.aud !== resource) return unauthorized(res, 'token was issued for another resource');
      req.auth = { token: m[1], clientId: claims.client_id, scopes: [], expiresAt: claims.exp, extra: { claims } };

      let body;
      if (req.method === 'POST') {
        const chunks = [];
        let size = 0;
        for await (const c of req) {
          size += c.length;
          if (size > MAX_BODY) { res.writeHead(413).end(); return; }
          chunks.push(c);
        }
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { res.writeHead(400).end(); return; }
      }

      const sid = req.headers['mcp-session-id'];
      if (sid) {
        const s = sessions.get(sid);
        // A session id is not a credential. It belongs to the user who
        // opened it; anyone else gets the same answer as for an unknown id.
        if (!s || (variant !== 'session-user' && s.sub !== claims.sub)) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Session not found' }, id: null }));
          return;
        }
        return await s.transport.handleRequest(req, res, body);
      }

      const session = { sub: claims.sub };
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        enableJsonResponse: true,
        onsessioninitialized: (id) => sessions.set(id, { transport, sub: claims.sub }),
      });
      transport.onclose = () => { if (transport.sessionId) sessions.delete(transport.sessionId); };
      await buildServer(session).connect(transport);
      await transport.handleRequest(req, res, body);
    } catch (e) {
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'internal error' }));
    }
  });

  return new Promise((resolve) => http.listen(port, '127.0.0.1', () => {
    resource = `http://127.0.0.1:${http.address().port}/mcp`;
    resolve({ resource, sessions, close: () => http.close() });
  }));
}
