// Creates the two throwaway GitHub Apps through GitHub's manifest flow, so
// each one is a single "Create GitHub App" click in the browser. The client
// id and secret are written to the env file (mode 600), never printed.
//   APP 1 "tokenstore": callback ${REDIRECT_BASE}/callback
//   APP 2 "arcade":     callback = the redirect URI Arcade shows for your
//                       GitHub provider (ARCADE_GH_CALLBACK)
// Separate apps keep one path's revocation from touching the other's tokens.
import { createServer } from 'node:http';
import { appendFileSync, chmodSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { loadEnv } from '../lib/env.mjs';

const envFile = loadEnv();
const ORG = process.env.GH_ORG || 'The-DevOps-Daily';
const base = process.env.REDIRECT_BASE || 'http://127.0.0.1:8787';
const suffix = randomBytes(3).toString('hex');
const apps = {
  tokenstore: { env: 'GH_APP', callback: `${base}/callback` },
  arcade: { env: 'ARCADE_GH', callback: process.env.ARCADE_GH_CALLBACK },
};
const states = new Map();

const manifest = (kind) => ({
  name: `dd-oauth-demo-${kind}-${suffix}`,
  url: 'https://github.com/The-DevOps-Daily',
  redirect_url: `${base}/manifest-done`,
  callback_urls: [apps[kind].callback],
  public: true, // user-to-server tokens for test accounts outside the org
  request_oauth_on_install: false,
  hook_attributes: { url: 'https://example.invalid/hook', active: false },
  default_permissions: { metadata: 'read' },
});

createServer(async (req, res) => {
  const u = new URL(req.url, base);
  if (u.pathname === '/') {
    const forms = Object.keys(apps).filter((k) => apps[k].callback).map((k) => {
      const state = randomBytes(12).toString('hex');
      states.set(state, k);
      const m = JSON.stringify(manifest(k)).replace(/"/g, '&quot;');
      return `<form method="post" action="https://github.com/organizations/${ORG}/settings/apps/new?state=${state}">
        <input type="hidden" name="manifest" value="${m}"><button>Create ${k} app</button></form>`;
    });
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end(forms.join('\n') || 'set ARCADE_GH_CALLBACK and restart');
  }
  if (u.pathname === '/manifest-done') {
    const kind = states.get(u.searchParams.get('state'));
    if (!kind) { res.writeHead(400); return res.end('unknown state'); }
    const r = await fetch(`https://api.github.com/app-manifests/${u.searchParams.get('code')}/conversions`,
      { method: 'POST', headers: { accept: 'application/vnd.github+json', 'user-agent': 'mcp-per-user-oauth-demo' } });
    const j = await r.json();
    if (!r.ok) { res.writeHead(500); return res.end(`conversion failed: ${r.status}`); }
    appendFileSync(envFile, `\n${apps[kind].env}_SLUG=${j.slug}\n${apps[kind].env}_CLIENT_ID=${j.client_id}\n${apps[kind].env}_CLIENT_SECRET=${j.client_secret}\n`);
    chmodSync(envFile, 0o600);
    console.log(`created ${kind} app ${j.slug} (id ${j.id}); credentials written to ${envFile}`);
    res.writeHead(200, { 'content-type': 'text/plain' });
    return res.end(`${kind} app created: ${j.html_url}`);
  }
  res.writeHead(404); res.end();
}).listen(8787, '127.0.0.1', () => console.log(`open ${base}/ in a browser signed in as an org owner`));
