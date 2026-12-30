// GitHub App user-to-server OAuth (authorization code + PKCE), refresh with
// rotating single-use refresh tokens, and grant revocation. Base URLs are
// configurable so the offline tests can point at mock/github-mock.mjs.
import { createHash, randomBytes } from 'node:crypto';

export class NeedsAuth extends Error {
  constructor(userId, reason) {
    super(`user ${userId} must authorize: ${reason}`);
    this.userId = userId;
    this.reason = reason;
  }
}

// Tool calls are blocked while a revocation has not been confirmed upstream.
export class RevocationPending extends Error {
  constructor(userId, detail) {
    super(`user ${userId}: revocation pending (${detail})`);
    this.userId = userId;
    this.detail = detail;
  }
}

const b64url = (b) => b.toString('base64url');
export const sha256 = (s) => createHash('sha256').update(s).digest('hex');

export class GitHubUserAuth {
  constructor({ store, clientId, clientSecret, redirectUri,
    webBase = 'https://github.com', apiBase = 'https://api.github.com',
    refreshSkewMs = 5 * 60_000, singleFlight = true }) {
    Object.assign(this, { store, clientId, clientSecret, redirectUri, webBase, apiBase, refreshSkewMs, singleFlight });
    this.inflight = new Map();
    this.provider = 'github';
    this.counters = { refreshes: 0, refreshFailures: 0 };
  }

  // `binding` is a random value the app also puts in an HttpOnly cookie in
  // the browser that starts the flow. Only its hash is stored.
  authorizeUrl(userId, binding) {
    const state = b64url(randomBytes(24));
    const verifier = b64url(randomBytes(32));
    const challenge = b64url(createHash('sha256').update(verifier).digest());
    this.store.saveState(state, userId, this.provider, verifier, binding ? sha256(binding) : '');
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

  // Called by the redirect handler with the binding cookie and the user of
  // the browser's own session. Both must match the state row before the code
  // is exchanged; otherwise a callback URL from someone else's consent
  // (login CSRF) would attach their GitHub account to this user.
  // `trustState` skips the user check; only the break run sets it.
  async handleCallback({ code, state }, { binding, sessionUser, trustState = false }) {
    const st = state && this.store.takeState(state);
    if (!st) throw new Error('unknown, reused or expired state');
    if (!binding || !st.binding_hash || sha256(binding) !== st.binding_hash) throw new Error('state not bound to this browser');
    if (!trustState && st.user_id !== sessionUser) throw new Error('state belongs to another user');
    const t = await this.tokenRequest({ code, redirect_uri: this.redirectUri, code_verifier: st.verifier });
    const me = await fetch(new URL('/user', this.apiBase), { headers: this.headers(t.access_token) });
    t.login = (await me.json()).login;
    this.store.putConsent(st.user_id, this.provider, t);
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
      if (!this.store.putRefresh(userId, this.provider, t)) throw new NeedsAuth(userId, 'revoked during refresh');
      // A revoke can start while the refresh is in flight: check the row again before handing it out.
      const cur = this.store.get(userId, this.provider);
      if (!cur) throw new NeedsAuth(userId, 'revoked during refresh');
      if (cur.revocation_pending) throw new RevocationPending(userId, 'revocation not confirmed upstream');
      return cur;
    } catch (e) {
      this.counters.refreshFailures++;
      if (e.code === 'bad_refresh_token') {
        // Another writer may have refreshed or re-consented, or a revoke may
        // be pending: then the row is not ours to delete.
        if (this.store.deleteIfUnchanged(userId, this.provider, rec.version)) {
          throw new NeedsAuth(userId, 'refresh token rejected');
        }
        throw new Error(`user ${userId}: token changed while refreshing, retry`);
      }
      throw e;
    }
  }

  async getAccessToken(userId) {
    return (await this.getTokenRecord(userId)).access_token;
  }

  // The tool-call path: read, decrypt, refresh if close to expiry. Returns the
  // token with the row version it came from.
  async getTokenRecord(userId) {
    const rec = this.store.get(userId, this.provider);
    if (!rec) throw new NeedsAuth(userId, 'no token');
    if (rec.revocation_pending) throw new RevocationPending(userId, 'not confirmed upstream');
    if (rec.expires_at && rec.expires_at - Date.now() < this.refreshSkewMs) {
      if (!this.singleFlight) return this.refresh(userId, rec);
      let p = this.inflight.get(userId);
      if (!p) {
        p = this.refresh(userId, rec).finally(() => this.inflight.delete(userId));
        this.inflight.set(userId, p);
      }
      return p;
    }
    return rec;
  }

  // Fail closed: block tool calls first, then delete the grant at GitHub.
  // The row goes away only when GitHub answers 204. Any other outcome keeps
  // the row, marked pending, so a retry can finish the job.
  async revoke(userId) {
    if (!this.store.markRevocationPending(userId, this.provider)) return { revoked: false, reason: 'no token' };
    await this.inflight.get(userId)?.catch(() => {});
    let rec = this.store.get(userId, this.provider);
    let refreshed = false;
    // GitHub only accepts a live token here, so refresh an expired one first.
    if (rec.expires_at && rec.expires_at - Date.now() < this.refreshSkewMs) {
      let t;
      try {
        t = await this.tokenRequest({ grant_type: 'refresh_token', refresh_token: rec.refresh_token });
      } catch (e) {
        throw new RevocationPending(userId, `refresh before revoke failed: ${e.code || e.message}`);
      }
      this.store.putRefresh(userId, this.provider, t);
      rec = { ...rec, ...t };
      refreshed = true;
    }
    let status;
    try {
      const r = await fetch(new URL(`/applications/${this.clientId}/grant`, this.apiBase), {
        method: 'DELETE',
        headers: { ...this.headers(''), authorization: 'Basic ' +
          Buffer.from(`${this.clientId}:${this.clientSecret}`).toString('base64') },
        body: JSON.stringify({ access_token: rec.access_token }),
      });
      status = r.status;
    } catch (e) {
      throw new RevocationPending(userId, `grant endpoint unreachable: ${e.message}`);
    }
    if (status !== 204) throw new RevocationPending(userId, `grant endpoint returned ${status}`);
    this.store.delete(userId, this.provider);
    return { revoked: true, status, refreshed };
  }
}

// One tool, called with whatever token the store returns for this user.
export async function githubGetRepo(auth, userId, { owner, repo }) {
  for (const s of [owner, repo]) {
    if (typeof s !== 'string' || !s || s === '.' || s === '..' || /[/\\]/.test(s)) throw new Error('invalid owner or repo');
  }
  const rec = await auth.getTokenRecord(userId);
  const path = `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const r = await fetch(new URL(path, auth.apiBase), { headers: auth.headers(rec.access_token) });
  if (r.status === 401) {
    if (auth.store.deleteIfUnchanged(userId, auth.provider, rec.version)) {
      throw new NeedsAuth(userId, 'token rejected by GitHub (401)');
    }
    throw new Error(`user ${userId}: rejected token was already replaced or is being revoked`);
  }
  const body = await r.json();
  return { status: r.status, full_name: body.full_name, private: body.private };
}
