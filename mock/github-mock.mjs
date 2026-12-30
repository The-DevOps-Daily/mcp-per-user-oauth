// A small stand-in for github.com + api.github.com, used only by the offline
// tests. It follows GitHub App user-token rules: single-use codes, PKCE,
// expiring access tokens, rotating single-use refresh tokens, and grant
// revocation that kills every token of that user. Consent is automatic; the
// mock-only `login` query parameter picks which test user "clicks approve".
import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';

export function startMock({ clientId, clientSecret, accessTtlS = 28800, refreshTtlS = 15897600,
  repos = {} } = {}) {
  const codes = new Map();
  const access = new Map();
  const refresh = new Map();
  const tok = (p) => `${p}_${randomBytes(18).toString('hex')}`;
  const stats = { tokenCalls: 0, refreshCalls: 0, badRefresh: 0, apiCalls: 0, api401: 0, grantCalls: 0, bearers: new Set() };
  let grantStatus = null; // set to force an error status from the grant endpoint

  function issue(login) {
    const a = tok('ghu');
    const r = tok('ghr');
    const now = Date.now();
    access.set(a, { login, exp: now + accessTtlS * 1000 });
    refresh.set(r, { login, exp: now + refreshTtlS * 1000 });
    return { access_token: a, expires_in: accessTtlS, refresh_token: r,
      refresh_token_expires_in: refreshTtlS, token_type: 'bearer', scope: '' };
  }

  const json = (res, code, body) => {
    res.writeHead(code, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    let body = '';
    for await (const c of req) body += c;

    if (url.pathname === '/login/oauth/authorize') {
      const p = url.searchParams;
      if (p.get('client_id') !== clientId) return json(res, 400, { error: 'bad client' });
      const code = tok('code');
      codes.set(code, { login: p.get('login'), challenge: p.get('code_challenge'),
        redirect: p.get('redirect_uri'), exp: Date.now() + 600_000 });
      const to = new URL(p.get('redirect_uri'));
      to.searchParams.set('code', code);
      to.searchParams.set('state', p.get('state'));
      res.writeHead(302, { location: to.toString() });
      return res.end();
    }

    if (url.pathname === '/login/oauth/access_token' && req.method === 'POST') {
      stats.tokenCalls++;
      const p = new URLSearchParams(body);
      if (p.get('client_id') !== clientId || p.get('client_secret') !== clientSecret)
        return json(res, 200, { error: 'incorrect_client_credentials' });
      if (p.get('grant_type') === 'refresh_token') {
        stats.refreshCalls++;
        const r = refresh.get(p.get('refresh_token'));
        refresh.delete(p.get('refresh_token')); // single use
        if (!r || r.exp < Date.now()) {
          stats.badRefresh++;
          return json(res, 200, { error: 'bad_refresh_token' });
        }
        return json(res, 200, issue(r.login));
      }
      const c = codes.get(p.get('code'));
      codes.delete(p.get('code'));
      if (!c || c.exp < Date.now()) return json(res, 200, { error: 'bad_verification_code' });
      const ok = createHash('sha256').update(p.get('code_verifier') || '').digest('base64url') === c.challenge;
      if (!ok) return json(res, 200, { error: 'invalid_grant' });
      return json(res, 200, issue(c.login));
    }

    const grant = url.pathname.match(/^\/applications\/([^/]+)\/grant$/);
    if (grant && req.method === 'DELETE') {
      const basic = Buffer.from((req.headers.authorization || '').replace('Basic ', ''), 'base64').toString();
      if (basic !== `${clientId}:${clientSecret}`) return json(res, 401, {});
      stats.grantCalls++;
      if (grantStatus) return json(res, grantStatus, { message: 'forced' });
      const a = access.get(JSON.parse(body || '{}').access_token);
      if (!a || a.exp < Date.now()) return json(res, 404, { message: 'Not Found' }); // needs a live token
      for (const m of [access, refresh]) for (const [k, v] of m) if (v.login === a.login) m.delete(k);
      res.writeHead(204);
      return res.end();
    }

    // API: everything else needs a live access token.
    stats.apiCalls++;
    const bearer = (req.headers.authorization || '').replace('Bearer ', '');
    stats.bearers?.add(bearer);
    const a = access.get(bearer);
    if (!a || a.exp < Date.now()) {
      stats.api401++;
      return json(res, 401, { message: 'Bad credentials' });
    }
    if (url.pathname === '/user') return json(res, 200, { login: a.login });
    const m = url.pathname.match(/^\/repos\/([^/]+)\/([^/]+)$/);
    if (m) {
      const full = `${m[1]}/${m[2]}`;
      const r = repos[full];
      if (!r || (r.private && !r.readers.includes(a.login))) return json(res, 404, { message: 'Not Found' });
      return json(res, 200, { full_name: full, private: r.private });
    }
    return json(res, 404, { message: 'Not Found' });
  });

  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => {
    const base = `http://127.0.0.1:${server.address().port}`;
    resolve({ base, stats, close: () => server.close(),
      setGrantStatus: (code) => { grantStatus = code; },
      setAccessTtl: (sec) => { accessTtlS = sec; }, // for tokens issued from now on
      tokenWorks: (token) => { const a = access.get(token); return !!a && a.exp >= Date.now(); },
      revokeExternally: (login) => { // the user clicks "Revoke" in GitHub settings
        for (const m of [access, refresh]) for (const [k, v] of m) if (v.login === login) m.delete(k);
      } });
  }));
}
