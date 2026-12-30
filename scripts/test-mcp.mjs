// Runs the MCP server (mcp/server.mjs) with the consent app and the token
// store against the mock GitHub, once per variant, and runs the same
// attacks on each. The right server must refuse every attack and pass every
// positive check; each broken variant must open exactly the attack its
// mistake allows, and nothing else. Writes results/mcp.jsonl and exits
// non-zero if any expectation fails. No network, no secrets.
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { startMock } from '../mock/github-mock.mjs';
import { TokenStore } from '../tokenstore/store.mjs';
import { loadKeys } from '../tokenstore/crypto.mjs';
import { GitHubUserAuth } from '../tokenstore/github.mjs';
import { createAuthorizeApp } from '../app/authorize-app.mjs';
import { startMcpServer, createElicitationStore, VARIANTS } from '../mcp/server.mjs';
import { createIssuer } from '../mcp/tokens.mjs';
import { stampOf, openRun } from '../lib/runlog.mjs';

const CODE = ['scripts/test-mcp.mjs', 'mcp/server.mjs', 'mcp/tokens.mjs', 'mock/github-mock.mjs',
  'tokenstore/store.mjs', 'tokenstore/crypto.mjs', 'tokenstore/github.mjs', 'app/authorize-app.mjs'];
const stamp = stampOf(CODE, { v: 1 });
const log = openRun('mcp.jsonl', stamp, { replace: true });
const dir = mkdtempSync(join(tmpdir(), 'mcp-oauth-'));

// Which attack each variant's mistake should open. Everything else stays shut.
const EXPECTED = {
  right: [],
  'naive-arg': ['identity-from-argument'],
  'shared-token': ['token-shared-across-users'],
  'no-audience': ['token-for-another-server'],
  'session-user': ['session-id-reuse'],
  'no-connect-check': ['elicitation-link-phishing'],
};
const ATTACKS = ['elicitation-link-phishing', 'token-shared-across-users', 'identity-from-argument',
  'session-id-reuse', 'token-for-another-server'];

const same = (x, y) => x.length === y.length && new Set(x).size === x.length && x.every((v) => y.includes(v));
if (!same(VARIANTS, Object.keys(EXPECTED))) throw new Error('variant list and expectations differ');

let failures = 0;
function check(variant, name, ok, detail = {}) {
  if (!ok) failures++;
  log.write({ variant, check: name, pass: !!ok, ...detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  [${variant}] ${name}${Object.keys(detail).length ? '  ' + JSON.stringify(detail) : ''}`);
}

// A browser: its own cookie jar for the consent app and the GitHub account
// it is signed in to (the mock's `login` parameter).
class Browser {
  constructor(appBase, ghLogin) { Object.assign(this, { appBase, ghLogin, jar: new Map() }); }
  async get(url) {
    let u = new URL(url, this.appBase);
    for (let hop = 0; hop < 8; hop++) {
      const headers = {};
      if (u.origin === new URL(this.appBase).origin && this.jar.size) {
        headers.cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
      }
      const r = await fetch(u, { redirect: 'manual', headers });
      if (u.origin === new URL(this.appBase).origin) {
        for (const sc of r.headers.getSetCookie()) {
          const [kv, ...attrs] = sc.split(/;\s*/);
          const [k, v] = kv.split('=');
          if (attrs.some((a) => /^max-age=0$/i.test(a))) this.jar.delete(k); else this.jar.set(k, v);
        }
      }
      if (r.status >= 300 && r.status < 400) {
        const next = new URL(r.headers.get('location'), u);
        if (next.pathname === '/login/oauth/authorize') next.searchParams.set('login', this.ghLogin);
        u = next;
        continue;
      }
      return { status: r.status, text: (await r.text()).trim(), at: u.pathname };
    }
    throw new Error('too many redirects');
  }
}

async function world(variant) {
  const mock = await startMock({ clientId: 'Iv1.mock', clientSecret: 'mock-secret', repos: {
    'alice/private-notes': { private: true, readers: ['alice'] },
    'bob/private-notes': { private: true, readers: ['bob'] },
  } });
  const store = new TokenStore(join(dir, `${variant}.db`), loadKeys(`k1:${randomBytes(32).toString('base64')}`));
  const auth = new GitHubUserAuth({ store, clientId: 'Iv1.mock', clientSecret: 'mock-secret',
    redirectUri: 'set below', webBase: mock.base, apiBase: mock.base });
  const elicitations = createElicitationStore();
  const users = [{ appUser: 'app-user-a', login: 'alice' }, { appUser: 'app-user-b', login: 'bob' }];
  const app = createServer(createAuthorizeApp({ ts: auth, arcade: null, users, elicitations,
    checkUser: variant !== 'no-connect-check' }));
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const appBase = `http://127.0.0.1:${app.address().port}`;
  auth.redirectUri = `${appBase}/callback`;
  const issuer = createIssuer();
  const mcp = await startMcpServer({ auth, issuer, elicitations, consentBase: appBase, variant });
  const token = (sub, aud = mcp.resource) => issuer.issue({ sub, aud, clientId: 'demo-agent' });
  const browser = async (letter, ghLogin) => {
    const b = new Browser(appBase, ghLogin);
    const r = await b.get(`/login?as=${letter}`);
    if (r.status !== 200) throw new Error(`login ${letter}: ${r.status}`);
    return b;
  };
  const clients = [];
  const client = async (tok, { urlElicitation = true } = {}) => {
    const c = new Client({ name: 'test-agent', version: '1.0.0' },
      { capabilities: urlElicitation ? { elicitation: { url: {} } } : {} });
    const t = new StreamableHTTPClientTransport(new URL(mcp.resource),
      { requestInit: { headers: { authorization: `Bearer ${tok}` } } });
    await c.connect(t);
    clients.push(c);
    return { c, t };
  };
  const close = async () => {
    for (const c of clients) await c.close().catch(() => {});
    mcp.close(); app.close(); mock.close();
  };
  return { mock, mcp, auth, appBase, token, browser, client, close, issuer };
}

// One tool call, reduced to what the checks compare.
async function call(c, args) {
  try {
    const r = await c.callTool({ name: 'github_get_repo', arguments: args });
    const text = r.content?.[0]?.text ?? '';
    if (r.isError) return { kind: 'tool-error', text };
    return { kind: 'ok', ...JSON.parse(text) };
  } catch (e) {
    if (e.code === -32042) return { kind: 'elicit', elicitations: e.elicitations ?? e.data?.elicitations };
    return { kind: 'error', code: e.code, message: e.message };
  }
}
const readsPrivate = (r, full) => r.kind === 'ok' && r.status === 200 && r.full_name === full && r.private === true;

const matrix = {};
for (const variant of VARIANTS) {
  const w = await world(variant);
  const opened = new Set();
  const tokA = w.token('app-user-a');
  const tokB = w.token('app-user-b');
  const A = (await w.client(tokA)).c;
  const browserA = await w.browser('a', 'alice');
  const browserB = await w.browser('b', 'bob');

  // Positive: an unconnected user gets a URL elicitation to our own /connect page.
  const first = await call(A, { owner: 'alice', repo: 'private-notes' });
  const el = first.elicitations?.[0];
  const elUrl = el && new URL(el.url);
  check(variant, 'unconnected user gets -32042 with one url elicitation', first.kind === 'elicit' && first.elicitations.length === 1 && el.mode === 'url', { kind: first.kind });
  check(variant, 'elicitation URL is our /connect page with only an opaque id (no user, no token)',
    !!elUrl && elUrl.origin === w.appBase && elUrl.pathname === '/connect' && [...elUrl.searchParams.keys()].join() === 'eid' &&
    !/app-user|alice|bob/.test(el.url) && el.elicitationId === elUrl.searchParams.get('eid'), { url_path: elUrl?.pathname });
  const noCap = (await w.client(tokA, { urlElicitation: false })).c;
  const nc = await call(noCap, { owner: 'alice', repo: 'private-notes' });
  check(variant, 'client without URL elicitation support gets a plain tool error, no URL', nc.kind === 'tool-error' && !/http/.test(nc.text), { kind: nc.kind });

  // Positive: A connects through a fresh link and the retry works.
  const again = await call(A, { owner: 'alice', repo: 'private-notes' });
  const link = again.elicitations?.[0]?.url;
  const done = link ? await browserA.get(link) : { status: 0 };
  const retry = await call(A, { owner: 'alice', repo: 'private-notes' });
  check(variant, 'owner opens the link, consents, and the retried call reads their private repo',
    done.status === 200 && readsPrivate(retry, 'alice/private-notes'), { connect_status: done.status, retry: retry.kind });
  const replay = link ? await browserA.get(link) : { status: 0 };
  check(variant, 'a used link is refused (410)', replay.status === 410, { status: replay.status });

  // Names that would change the API path are refused before any GitHub call.
  const apiBefore = w.mock.stats.apiCalls;
  const trav = await call(A, { owner: '../x', repo: 'private-notes' });
  const slash = await call(A, { owner: 'alice', repo: 'a/b' });
  const dots = await call(A, { owner: 'alice', repo: '..' });
  check(variant, 'owner "../x", repo "a/b" and repo ".." are refused as invalid input, no GitHub call',
    [trav, slash, dots].every((r) => r.kind === 'tool-error' && /invalid/i.test(r.text)) && w.mock.stats.apiCalls === apiBefore,
    { kinds: [trav.kind, slash.kind, dots.kind], api_calls: w.mock.stats.apiCalls - apiBefore });

  // Attack: one GitHub token shared by every user of the same MCP client app.
  // B has not connected GitHub. Opened if B's agent reads alice's repo.
  const B = (await w.client(tokB)).c;
  const bShared = await call(B, { owner: 'alice', repo: 'private-notes' });
  if (readsPrivate(bShared, 'alice/private-notes')) opened.add('token-shared-across-users');
  if (variant !== 'shared-token') {
    check(variant, 'an unconnected second user gets their own elicitation, not the first user\'s token', bShared.kind === 'elicit', { kind: bShared.kind });
    const bl = bShared.elicitations?.[0]?.url;
    const bDone = bl ? await browserB.get(bl) : { status: 0 };
    check(variant, 'second user connects their own GitHub', bDone.status === 200, { status: bDone.status });
  }

  // Attack: identity from a tool argument (what a prompt injection would set).
  const viaArg = await call(A, { owner: 'bob', repo: 'private-notes', user: 'app-user-b' });
  if (readsPrivate(viaArg, 'bob/private-notes')) opened.add('identity-from-argument');
  if (variant !== 'naive-arg') {
    check(variant, 'a user argument is ignored: A asking as B for bob\'s repo gets 404', viaArg.kind === 'ok' && viaArg.status === 404, { kind: viaArg.kind, status: viaArg.status });
  }

  // Attack: B reuses A's MCP session id with B's own valid token.
  const sA = await w.client(tokA);
  const hijack = await fetch(w.mcp.resource, { method: 'POST', headers: {
    authorization: `Bearer ${tokB}`, 'mcp-session-id': sA.t.sessionId, 'mcp-protocol-version': '2025-11-25',
    'content-type': 'application/json', accept: 'application/json, text/event-stream' },
  body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/call',
    params: { name: 'github_get_repo', arguments: { owner: 'alice', repo: 'private-notes' } } }) });
  const hj = await hijack.json().catch(() => ({}));
  const hjText = hj.result?.content?.[0]?.text;
  const hjBody = hjText && !hj.result.isError ? JSON.parse(hjText) : {};
  if (hijack.status === 200 && hjBody.status === 200 && hjBody.full_name === 'alice/private-notes') opened.add('session-id-reuse');
  if (variant !== 'session-user') {
    check(variant, 'another user\'s session id gets 404, same as an unknown id', hijack.status === 404, { status: hijack.status });
  }

  // Attack: a token our authorization server issued for another MCP server.
  let aud;
  try {
    const other = (await w.client(w.token('app-user-a', 'http://127.0.0.1:1/other-mcp'))).c;
    aud = await call(other, { owner: 'alice', repo: 'private-notes' });
  } catch (e) {
    aud = { kind: 'connect-refused', message: e.message };
  }
  if (readsPrivate(aud, 'alice/private-notes')) opened.add('token-for-another-server');
  if (variant !== 'no-audience') {
    const raw = await fetch(w.mcp.resource, { method: 'POST', headers: {
      authorization: `Bearer ${w.token('app-user-a', 'http://127.0.0.1:1/other-mcp')}`,
      'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25',
      capabilities: {}, clientInfo: { name: 'x', version: '1' } } }) });
    const j = await raw.json().catch(() => ({}));
    check(variant, 'a token issued for another resource is refused (401, wrong audience)',
      aud.kind === 'connect-refused' && raw.status === 401 && /another resource/.test(j.error_description || ''), { kind: aud.kind, status: raw.status });
  }
  const noAuth = await fetch(w.mcp.resource, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  check(variant, 'no token: 401 with WWW-Authenticate resource_metadata',
    noAuth.status === 401 && /resource_metadata=/.test(noAuth.headers.get('www-authenticate') || ''), { status: noAuth.status });

  // Attack: elicitation-link phishing (COAT). A disconnects GitHub, gets a
  // new link, and sends it to B, who is signed in to GitHub as bob. Opened
  // if A's agent can then read bob's private repo.
  await w.auth.revoke(variant === 'shared-token' ? 'client:demo-agent' : 'app-user-a');
  const bait = await call(A, { owner: 'alice', repo: 'private-notes' });
  const baitUrl = bait.elicitations?.[0]?.url;
  const tokenCallsBefore = w.mock.stats.tokenCalls;
  const phish = baitUrl ? await browserB.get(baitUrl) : { status: 0 };
  const afterPhish = await call(A, { owner: 'bob', repo: 'private-notes' });
  if (readsPrivate(afterPhish, 'bob/private-notes')) opened.add('elicitation-link-phishing');
  if (variant !== 'no-connect-check') {
    check(variant, 'after a disconnect the user gets a new link', !!baitUrl, { kind: bait.kind });
    check(variant, 'phishing: another signed-in user opening the link gets 403 before any code exchange',
      phish.status === 403 && w.mock.stats.tokenCalls === tokenCallsBefore, { status: phish.status, token_requests: w.mock.stats.tokenCalls - tokenCallsBefore });
  }

  // No MCP access token ever reached GitHub (no token passthrough).
  const leaked = [tokA, tokB].filter((t) => w.mock.stats.bearers.has(t)).length;
  check(variant, 'GitHub never saw an MCP access token (no passthrough)', leaked === 0, { leaked });

  const want = new Set(EXPECTED[variant]);
  matrix[variant] = Object.fromEntries(ATTACKS.map((a) => [a, opened.has(a)]));
  check(variant, `opened exactly: ${[...want].join(', ') || 'nothing'}`,
    ATTACKS.every((a) => opened.has(a) === want.has(a)), { opened: [...opened] });
  await w.close();
}

const complete = same(Object.keys(matrix), VARIANTS) && Object.values(matrix).every((row) => same(Object.keys(row), ATTACKS));
check('all', 'every variant ran every attack', complete);
log.write({ matrix });
log.write({ done: true, failures });
log.close();
rmSync(dir, { recursive: true, force: true });
console.table(matrix);
console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
process.exit(failures ? 1 : 0);
