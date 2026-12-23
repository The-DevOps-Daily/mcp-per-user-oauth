// GitHub App user-to-server OAuth (authorization code + PKCE), refresh with
// rotating single-use refresh tokens, and grant revocation. Base URLs are
// configurable so the offline tests can point at mock/github-mock.mjs.
import { createHash, randomBytes } from 'node:crypto';

export class NeedsAuth extends Error {
  constructor(userId, url, reason) {
    super(`user ${userId} must authorize: ${reason}`);
    this.userId = userId;
    this.url = url;
    this.reason = reason;
  }
}

const b64url = (b) => b.toString('base64url');

export class GitHubUserAuth {
  constructor({ store, clientId, clientSecret, redirectUri,
    webBase = 'https://github.com', apiBase = 'https://api.github.com',
    refreshSkewMs = 5 * 60_000, singleFlight = true }) {
    Object.assign(this, { store, clientId, clientSecret, redirectUri, webBase, apiBase, refreshSkewMs, singleFlight });
    this.inflight = new Map();
    this.provider = 'github';
    this.counters = { refreshes: 0, refreshFailures: 0 };
  }

  authorizeUrl(userId) {
    const state = b64url(randomBytes(24));
    const verifier = b64url(randomBytes(32));
    const challenge = b64url(createHash('sha256').update(verifier).digest());
    this.store.saveState(state, userId, this.provider, verifier);
    const u = new URL('/login/oauth/authorize', this.webBase);
    u.search = new URLSearchParams({ client_id: this.clientId, redirect_uri: this.redirectUri,
      state, code_challenge: challenge, code_challenge_method: 'S256' }).toString();
    return u.toString();
  }

  async tokenRequest(params) {
    const r = await fetch(new URL('/login/oauth/access_token', this.webBase), {
      method: 'POST',
      headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: this.clientId, client_secret: this.clientSecret, ...params }),
    });
    const j = await r.json();
    if (!r.ok || j.error) {
      const e = new Error(`token endpoint: ${j.error || r.status}`);
      e.code = j.error;
      throw e;
    }
    const now = Date.now();
    return {
      access_token: j.access_token,
      refresh_token: j.refresh_token,
      expires_at: j.expires_in ? now + j.expires_in * 1000 : null,
      refresh_expires_at: j.refresh_token_expires_in ? now + j.refresh_token_expires_in * 1000 : null,
      scopes: j.scope ?? '',
    };
  }

  // Called by the redirect handler. Returns the app user id it bound.
  async handleCallback({ code, state }) {
    const st = state && this.store.takeState(state);
    if (!st) throw new Error('unknown, reused or expired state');
    const t = await this.tokenRequest({ code, redirect_uri: this.redirectUri, code_verifier: st.verifier });
    const me = await fetch(new URL('/user', this.apiBase), { headers: this.headers(t.access_token) });
    t.login = (await me.json()).login;
    this.store.put(st.user_id, this.provider, t);
    return { userId: st.user_id, login: t.login };
  }

  headers(token) {
    return { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json',
      'x-github-api-version': '2022-11-28', 'user-agent': 'mcp-per-user-oauth-demo' };
  }

  async refresh(userId, rec) {
    this.counters.refreshes++;
    try {
      const t = await this.tokenRequest({ grant_type: 'refresh_token', refresh_token: rec.refresh_token });
      t.login = rec.login;
      this.store.put(userId, this.provider, t);
      return { ...t };
    } catch (e) {
      this.counters.refreshFailures++;
      if (e.code === 'bad_refresh_token') {
        this.store.delete(userId, this.provider);
        throw new NeedsAuth(userId, this.authorizeUrl(userId), 'refresh token rejected');
      }
      throw e;
    }
  }

  // The tool-call path: read, decrypt, refresh if close to expiry.
  async getAccessToken(userId) {
    const rec = this.store.get(userId, this.provider);
    if (!rec) throw new NeedsAuth(userId, this.authorizeUrl(userId), 'no token');
    if (rec.expires_at && rec.expires_at - Date.now() < this.refreshSkewMs) {
      if (!this.singleFlight) return (await this.refresh(userId, rec)).access_token;
      let p = this.inflight.get(userId);
      if (!p) {
        p = this.refresh(userId, rec).finally(() => this.inflight.delete(userId));
        this.inflight.set(userId, p);
      }
      return (await p).access_token;
    }
    return rec.access_token;
  }

  async revoke(userId) {
    const rec = this.store.get(userId, this.provider);
    if (!rec) return { revoked: false };
    const r = await fetch(new URL(`/applications/${this.clientId}/grant`, this.apiBase), {
      method: 'DELETE',
      headers: { ...this.headers(''), authorization: 'Basic ' +
        Buffer.from(`${this.clientId}:${this.clientSecret}`).toString('base64') },
      body: JSON.stringify({ access_token: rec.access_token }),
    });
    this.store.delete(userId, this.provider);
    return { revoked: r.status === 204, status: r.status };
  }
}

// One tool, called with whatever token the store returns for this user.
export async function githubGetRepo(auth, userId, { owner, repo }) {
  const token = await auth.getAccessToken(userId);
  const r = await fetch(new URL(`/repos/${owner}/${repo}`, auth.apiBase), { headers: auth.headers(token) });
  if (r.status === 401) {
    auth.store.delete(userId, auth.provider);
    throw new NeedsAuth(userId, auth.authorizeUrl(userId), 'token rejected by GitHub (401)');
  }
  const body = await r.json();
  return { status: r.status, full_name: body.full_name, private: body.private };
}
