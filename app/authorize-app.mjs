// The consent web app, separate from the script that wires real clients so
// the offline tests can drive it against the mock.
//   /login?as=a|b                demo login: the server picks the test user
//   /ts/start, /callback         hand-rolled flow, bound to this browser
//   /arcade/start, /arcade/verify  Arcade flow + custom user verifier
//   /connect?eid=                the URL an MCP URL elicitation points at
// Identity always comes from a server-side session, never from the request.
// `checkUser: false` builds the broken consent app for the break run.
import { randomBytes } from 'node:crypto';

const COOKIE = 'HttpOnly; SameSite=Lax; Path=/';
const rand = () => randomBytes(32).toString('hex');

export function createAuthorizeApp({ ts, arcade, users, elicitations, checkUser = true, log = () => {} }) {
  const sessions = new Map(); // sid -> { user, arcadeAuthId?, started: {} }
  const byLetter = { a: users[0].appUser, b: users[1].appUser };

  const cookie = (req, k) => (req.headers.cookie || '').split(/;\s*/)
    .map((c) => c.split('=')).find(([n]) => n === k)?.[1];
  const send = (res, code, text, headers = {}) => {
    res.writeHead(code, { 'content-type': 'text/plain', ...headers });
    res.end(text + '\n');
  };

  return async function handler(req, res) {
    let path = '?';
    try {
      let u;
      try { u = new URL(req.url, 'http://local'); } catch { return send(res, 400, 'bad request'); }
      path = u.pathname;
      if (u.pathname === '/login') {
        const user = byLetter[u.searchParams.get('as')];
        if (!user) return send(res, 400, 'unknown test user');
        const sid = rand();
        sessions.set(sid, { user, started: {} });
        return send(res, 200, `signed in as ${user}`, { 'set-cookie': `sid=${sid}; ${COOKIE}` });
      }
      const sid = cookie(req, 'sid');
      const session = sid && sessions.get(sid);
      if (!session) return send(res, 401, 'not signed in: open /login first');

      if (u.pathname === '/ts/start') {
        const binding = rand();
        session.flowKey = undefined;
        session.started.ts = Date.now();
        res.writeHead(302, { location: ts.authorizeUrl(session.user, binding),
          'set-cookie': `oauth_bind=${binding}; ${COOKIE}` });
        return res.end();
      }
      if (u.pathname === '/connect' && elicitations) {
        // The elicitation was made for the MCP user in its `sub`. Only that
        // same user, signed in here, may finish it (MCP spec: phishing).
        const rec = elicitations.peek(u.searchParams.get('eid'));
        if (checkUser && rec && rec.sub !== session.user) {
          log({ path: 'connect', event: 'other-user', app_user: session.user });
          return send(res, 403, 'this link was created for another user');
        }
        const taken = elicitations.take(u.searchParams.get('eid'));
        if (!taken) return send(res, 410, 'unknown, used or expired link');
        const binding = rand();
        session.flowKey = taken.key;
        session.started.ts = Date.now();
        res.writeHead(302, { location: ts.authorizeUrl(taken.key, binding),
          'set-cookie': `oauth_bind=${binding}; ${COOKIE}` });
        return res.end();
      }
      if (u.pathname === '/callback') {
        const r = await ts.handleCallback(Object.fromEntries(u.searchParams),
          { binding: cookie(req, 'oauth_bind'), sessionUser: session.flowKey ?? session.user, trustState: !checkUser });
        session.flowKey = undefined;
        log({ path: 'tokenstore', app_user: r.userId, login: r.login, ms_from_start: Date.now() - session.started.ts });
        return send(res, 200, `token store: ${r.userId} is now GitHub user ${r.login}`,
          { 'set-cookie': `oauth_bind=; Max-Age=0; ${COOKIE}` });
      }
      if (u.pathname === '/arcade/start') {
        const a = await arcade.auth.start(session.user, 'github');
        log({ path: 'arcade', event: 'start', app_user: session.user, status: a.status });
        if (a.status === 'completed') return send(res, 200, `arcade: ${session.user} was already authorized`);
        session.arcadeAuthId = a.id;
        session.started.arcade = Date.now();
        res.writeHead(302, { location: a.url });
        return res.end();
      }
      if (u.pathname === '/arcade/verify') {
        // Only a session that started a flow may confirm one, and only for
        // its own user. Arcade checks the flow against that user id.
        if (!session.arcadeAuthId) return send(res, 403, 'no Arcade flow started in this session');
        const c = await arcade.auth.confirmUser({ flow_id: u.searchParams.get('flow_id'), user_id: session.user });
        if (c.auth_id !== session.arcadeAuthId) {
          log({ path: 'arcade', event: 'verify-mismatch', app_user: session.user });
          return send(res, 403, 'flow does not belong to this session');
        }
        session.arcadeAuthId = null;
        const done = await arcade.auth.waitForCompletion(c.auth_id);
        log({ path: 'arcade', event: 'verified', app_user: session.user, status: done.status,
          ms_from_start: Date.now() - session.started.arcade });
        return send(res, 200, `arcade: ${session.user} status ${done.status}`);
      }
      send(res, 404, 'not found');
    } catch (e) {
      log({ error: e.message, path });
      send(res, 400, e.message);
    }
  };
}
