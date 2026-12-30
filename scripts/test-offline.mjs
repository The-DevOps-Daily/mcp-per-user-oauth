// Runs the hand-rolled token store against mock/github-mock.mjs and checks
// each failure mode with an exact expected outcome. No network, no secrets.
// Writes results/offline.jsonl. Exits non-zero if any check fails.
import { randomBytes } from 'node:crypto';
import { rmSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startMock } from '../mock/github-mock.mjs';
import { TokenStore } from '../tokenstore/store.mjs';
import { loadKeys } from '../tokenstore/crypto.mjs';
import { createServer } from 'node:http';
import { connect } from 'node:net';
import { GitHubUserAuth, NeedsAuth, RevocationPending, githubGetRepo } from '../tokenstore/github.mjs';
import { createAuthorizeApp } from '../app/authorize-app.mjs';
import { stampOf, openRun } from '../lib/runlog.mjs';

const CODE = ['scripts/test-offline.mjs', 'mock/github-mock.mjs', 'tokenstore/store.mjs',
  'tokenstore/crypto.mjs', 'tokenstore/github.mjs', 'app/authorize-app.mjs'];
const stamp = stampOf(CODE, { v: 1 });
const log = openRun('offline.jsonl', stamp, { replace: true });
const dir = mkdtempSync(join(tmpdir(), 'tokstore-'));
const clientId = 'Iv1.mock';
const clientSecret = 'mock-secret';
const repos = {
  'alice/private-notes': { private: true, readers: ['alice'] },
  'bob/private-notes': { private: true, readers: ['bob'] },
  'demo/public': { private: false, readers: [] },
};
let failures = 0;

function check(name, ok, detail = {}) {
  if (!ok) failures++;
  log.write({ check: name, pass: !!ok, ...detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${Object.keys(detail).length ? '  ' + JSON.stringify(detail) : ''}`);
}

async function setup(name, mockOpts = {}, authOpts = {}) {
  const mock = await startMock({ clientId, clientSecret, repos, ...mockOpts });
  const keyring = loadKeys(`k1:${randomBytes(32).toString('base64')}`);
  const store = new TokenStore(join(dir, `${name}.db`), keyring);
  const auth = new GitHubUserAuth({ store, clientId, clientSecret,
    redirectUri: 'http://127.0.0.1:8787/callback', webBase: mock.base, apiBase: mock.base, ...authOpts });
  return { mock, store, auth, keyring };
}

// Simulates the user's browser: follow the consent redirect, hand the
// code + state to the app's callback handler.
async function consent(auth, appUser, ghLogin) {
  const binding = randomBytes(16).toString('hex');
  const url = auth.authorizeUrl(appUser, binding) + `&login=${ghLogin}`;
  const r = await fetch(url, { redirect: 'manual' });
  const back = new URL(r.headers.get('location'));
  return { back, binding,
    result: await auth.handleCallback(Object.fromEntries(back.searchParams), { binding, sessionUser: appUser }) };
}

const caught = async (fn) => {
  try { await fn(); return null; } catch (e) { return e; }
};
const expectNeedsAuth = caught;
// Failures a refresh race is expected to produce; anything else is a bug.
const RACE_ERRORS = /token changed while refreshing|refresh token rejected|rejected token was already replaced/;
const unexpectedFailures = (settled) => settled.filter((x) => x.status === 'rejected' &&
  !(x.reason instanceof NeedsAuth || RACE_ERRORS.test(x.reason?.message))).map((x) => x.reason?.message ?? String(x.reason));

// 1. Two users, each sees only their own private repo.
{
  const { mock, auth, store } = await setup('two-users');
  await consent(auth, 'app-user-a', 'alice');
  await consent(auth, 'app-user-b', 'bob');
  const aOwn = await githubGetRepo(auth, 'app-user-a', { owner: 'alice', repo: 'private-notes' });
  const aOther = await githubGetRepo(auth, 'app-user-a', { owner: 'bob', repo: 'private-notes' });
  const bOwn = await githubGetRepo(auth, 'app-user-b', { owner: 'bob', repo: 'private-notes' });
  check('user A reads own private repo', aOwn.status === 200 && aOwn.private === true, { status: aOwn.status });
  check('user A cannot see user B private repo (404)', aOther.status === 404, { status: aOther.status });
  check('user B reads own private repo', bOwn.status === 200 && bOwn.private === true && bOwn.full_name === 'bob/private-notes', { status: bOwn.status });
  check('stored login matches consenting GitHub user',
    store.get('app-user-a', 'github').login === 'alice' && store.get('app-user-b', 'github').login === 'bob');

  // 2. Ciphertext is bound to its user: copy A's row onto B and decrypt.
  const rowA = store.rawRow('app-user-a', 'github');
  store.db.prepare('UPDATE tokens SET iv=?, ct=?, tag=?, kid=? WHERE user_id=?')
    .run(rowA.iv, rowA.ct, rowA.tag, rowA.kid, 'app-user-b');
  let swapErr = null;
  try { store.get('app-user-b', 'github'); } catch (e) { swapErr = e.message; }
  check('row copied to another user fails to decrypt (AAD)', /auth/i.test(swapErr || ''), { error: swapErr });
  const raw = JSON.stringify(rowA, (k, v) => (v instanceof Uint8Array ? Buffer.from(v).toString('latin1') : v));
  check('no plaintext ghu_/ghr_ token in the database row (decrypted row does have one)',
    !/gh[ur]_/.test(raw) && /^ghu_/.test(store.get('app-user-a', 'github').access_token));

  // 3. State is single use: replaying a callback is rejected.
  const { back, binding } = await consent(auth, 'app-user-a', 'alice');
  let replay = null;
  try { await auth.handleCallback(Object.fromEntries(back.searchParams), { binding, sessionUser: 'app-user-a' }); }
  catch (e) { replay = e.message; }
  check('replayed OAuth state is rejected', /state/.test(replay || ''), { error: replay });

  // 4. PKCE: a stolen code without the verifier fails at the token endpoint.
  const u = new URL(auth.authorizeUrl('app-user-a', 'b') + '&login=alice');
  const loc = new URL((await fetch(u, { redirect: 'manual' })).headers.get('location'));
  const r = await fetch(new URL('/login/oauth/access_token', mock.base), { method: 'POST',
    body: new URLSearchParams({ client_id: clientId, client_secret: clientSecret, code: loc.searchParams.get('code') }) });
  check('code without PKCE verifier is refused', (await r.json()).error === 'invalid_grant');
  mock.close();
}

// 5. Expiry: an expired access token is refreshed on the next call.
{
  const { mock, auth, store } = await setup('expiry', { accessTtlS: 1 }, { refreshSkewMs: 0 });
  await consent(auth, 'app-user-a', 'alice');
  const before = store.get('app-user-a', 'github');
  await new Promise((r) => setTimeout(r, 1200));
  const t0 = performance.now();
  const res = await githubGetRepo(auth, 'app-user-a', { owner: 'alice', repo: 'private-notes' });
  const ms = performance.now() - t0;
  const after = store.get('app-user-a', 'github');
  check('expired token refreshed transparently', res.status === 200 && auth.counters.refreshes === 1,
    { status: res.status, refreshes: auth.counters.refreshes, first_call_ms: +ms.toFixed(2) });
  check('refresh token rotated on refresh', before.refresh_token !== after.refresh_token);
  mock.close();
}

// 6. Refresh race: 10 concurrent tool calls for one user with an expired token.
for (const singleFlight of [false, true]) {
  const { mock, auth, store } = await setup(`race-${singleFlight}`, { accessTtlS: 1 },
    { refreshSkewMs: 0, singleFlight });
  await consent(auth, 'app-user-a', 'alice');
  await new Promise((r) => setTimeout(r, 1200));
  const settled = await Promise.allSettled(Array.from({ length: 10 }, () =>
    githubGetRepo(auth, 'app-user-a', { owner: 'alice', repo: 'private-notes' })));
  const ok = settled.filter((s) => s.status === 'fulfilled' && s.value.status === 200).length;
  const stillAuthed = !!store.get('app-user-a', 'github');
  const detail = { single_flight: singleFlight, ok_calls: ok, failed_calls: 10 - ok,
    refresh_requests: mock.stats.refreshCalls, bad_refresh: mock.stats.badRefresh, user_still_authorized: stillAuthed,
    unexpected: unexpectedFailures(settled) };
  if (singleFlight) check('single-flight refresh: 10/10 calls succeed, 1 refresh', ok === 10 && mock.stats.refreshCalls === 1, detail);
  else check('without single-flight the race breaks calls (expected failure mode)',
    ok >= 1 && ok < 10 && mock.stats.refreshCalls > 1 && mock.stats.badRefresh >= 1 && detail.unexpected.length === 0, detail);
  mock.close();
}

// 6b. Two app replicas share one database. Each has its own in-process
// single-flight, so they still race each other on the refresh token.
{
  const { mock, auth, store, keyring } = await setup('replicas', { accessTtlS: 1 }, { refreshSkewMs: 0 });
  const auth2 = new GitHubUserAuth({ store: new TokenStore(join(dir, 'replicas.db'), keyring), clientId,
    clientSecret, redirectUri: auth.redirectUri, webBase: mock.base, apiBase: mock.base, refreshSkewMs: 0 });
  await consent(auth, 'app-user-a', 'alice');
  await new Promise((r) => setTimeout(r, 1200));
  const settled = await Promise.allSettled([auth, auth2].flatMap((x) => Array.from({ length: 5 }, () =>
    githubGetRepo(x, 'app-user-a', { owner: 'alice', repo: 'private-notes' }))));
  const ok = settled.filter((s) => s.status === 'fulfilled' && s.value.status === 200).length;
  const unexpected = unexpectedFailures(settled);
  check('two replicas, in-process single-flight only: race still breaks calls (expected failure mode)',
    ok >= 1 && ok < 10 && mock.stats.refreshCalls === 2 && mock.stats.badRefresh >= 1 && unexpected.length === 0,
    { ok_calls: ok, failed_calls: 10 - ok, refresh_requests: mock.stats.refreshCalls,
      bad_refresh: mock.stats.badRefresh, user_still_authorized: !!store.get('app-user-a', 'github'), unexpected });
  mock.close();
}

// 7. Revoke one user: A loses access, B is untouched.
{
  const { mock, auth } = await setup('revoke');
  await consent(auth, 'app-user-a', 'alice');
  await consent(auth, 'app-user-b', 'bob');
  const oldA = auth.store.get('app-user-a', 'github').access_token;
  const rv = await auth.revoke('app-user-a');
  const a = await expectNeedsAuth(() => githubGetRepo(auth, 'app-user-a', { owner: 'alice', repo: 'private-notes' }));
  const b = await githubGetRepo(auth, 'app-user-b', { owner: 'bob', repo: 'private-notes' });
  const direct = await fetch(new URL('/user', mock.base), { headers: { authorization: `Bearer ${oldA}` } });
  check('revoke A: grant deleted upstream (204)', rv.revoked && rv.status === 204, rv);
  check('revoke A: next A call asks for authorization', a instanceof NeedsAuth, { reason: a?.reason });
  check('revoke A: old A token is dead at the provider (401)', direct.status === 401, { status: direct.status });
  check('revoke A: B still works', b.status === 200);

  // 8. User revokes the app in GitHub settings: our row still exists.
  mock.revokeExternally('bob');
  const e = await expectNeedsAuth(() => githubGetRepo(auth, 'app-user-b', { owner: 'bob', repo: 'private-notes' }));
  check('external revoke: first call gets 401 and turns into an auth prompt', e instanceof NeedsAuth, { reason: e?.reason });
  mock.close();
}

// 9. Consent web app: sessions, login CSRF, Arcade verifier binding.
{
  const { mock, auth, store } = await setup('app');
  const confirms = [];
  const flows = new Map(); // flow_id -> auth id, as Arcade would know it
  let n = 0;
  const fakeArcade = { auth: {
    start: async (user) => { const id = `auth-${++n}`; flows.set(`flow-${n}`, id); return { id, status: 'pending', url: `https://arcade.invalid/${id}` }; },
    confirmUser: async ({ flow_id, user_id }) => { confirms.push({ flow_id, user_id }); return { auth_id: flows.get(flow_id) }; },
    waitForCompletion: async () => ({ status: 'completed' }),
  } };
  const users = [{ appUser: 'app-user-a', login: 'alice' }, { appUser: 'app-user-b', login: 'bob' }];
  const server = createServer(createAuthorizeApp({ ts: auth, arcade: fakeArcade, users }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const raw = await new Promise((resolve) => {
    const sock = connect(server.address().port, '127.0.0.1', () => sock.write('GET //[x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n'));
    let d = '';
    sock.setEncoding('utf8');
    sock.on('data', (c) => { d += c; });
    sock.on('end', () => resolve(d));
    sock.on('error', (e) => resolve(String(e)));
  });
  const alive = (await fetch(base + '/login?as=a')).status;
  check('app: unparseable request URL gets the app 400 (not a crash), server stays up',
    /^HTTP\/1\.1 400/.test(raw) && raw.includes('bad request') && alive === 200, { first_line: raw.split('\r\n')[0], next_status: alive });
  // A browser: its own cookie jar.
  const browser = () => {
    const jar = new Map();
    return { jar, async get(path) {
      const r = await fetch(path.startsWith('http') ? path : base + path, { redirect: 'manual',
        headers: { cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; ') } });
      for (const c of r.headers.getSetCookie()) { const [kv] = c.split(';'); const [k, v] = kv.split('='); v ? jar.set(k, v) : jar.delete(k); }
      return r;
    } };
  };

  const anon = browser();
  check('app: /ts/start without a session is refused (401)', (await anon.get('/ts/start')).status === 401);
  check('app: /login with an unknown user is refused (400)', (await anon.get('/login?as=app-user-a%0d%0aSet-Cookie:x=1')).status === 400);

  const victim = browser();
  await victim.get('/login?as=a');
  const sidOk = /^[0-9a-f]{64}$/.test(victim.jar.get('sid') || '');
  check('app: session cookie is a random server-side id, no user input in Set-Cookie', sidOk && !victim.jar.has('app_user'));

  // Login CSRF: the attacker runs consent with their own GitHub account and
  // sends the resulting callback URL to the signed-in victim.
  const attacker = browser();
  await attacker.get('/login?as=b');
  const toGithub = (await attacker.get('/ts/start')).headers.get('location');
  const evilCallback = (await fetch(toGithub + '&login=mallory', { redirect: 'manual' })).headers.get('location');
  const tokenCallsBefore = mock.stats.tokenCalls;
  const hit = await victim.get(evilCallback.replace('http://127.0.0.1:8787', base));
  check('login CSRF: attacker callback in victim browser is refused before code exchange',
    hit.status === 400 && mock.stats.tokenCalls === tokenCallsBefore && !store.get('app-user-a', 'github'),
    { status: hit.status, token_requests: mock.stats.tokenCalls - tokenCallsBefore });
  // Same, while the victim has a flow of their own in progress (bind cookie set).
  await victim.get('/ts/start');
  const toGithub2 = (await attacker.get('/ts/start')).headers.get('location');
  const evilCallback2 = (await fetch(toGithub2 + '&login=mallory', { redirect: 'manual' })).headers.get('location');
  const hit2 = await victim.get(evilCallback2.replace('http://127.0.0.1:8787', base));
  check('login CSRF: refused even while the victim has its own flow open', hit2.status === 400 && !store.get('app-user-a', 'github'));
  // Library check: correct binding but another session user.
  const bnd = randomBytes(8).toString('hex');
  const back = new URL((await fetch(auth.authorizeUrl('app-user-b', bnd) + '&login=bob', { redirect: 'manual' })).headers.get('location'));
  const e = await caught(() => auth.handleCallback(Object.fromEntries(back.searchParams), { binding: bnd, sessionUser: 'app-user-a' }));
  check('callback with the right binding but another session user is refused', /another user/.test(e?.message || ''), { error: e?.message });

  // Legit flow, same browser from start to callback.
  const legit = browser();
  await legit.get('/login?as=a');
  const go = (await legit.get('/ts/start')).headers.get('location');
  const cb = (await fetch(go + '&login=alice', { redirect: 'manual' })).headers.get('location');
  const ok = await legit.get(cb.replace('http://127.0.0.1:8787', base));
  check('app: the same browser completes its own flow', ok.status === 200 && store.get('app-user-a', 'github')?.login === 'alice',
    { status: ok.status });

  // Arcade verifier.
  const idle = browser();
  await idle.get('/login?as=b');
  const v0 = await idle.get('/arcade/verify?flow_id=flow-1');
  check('arcade verify: session without a started flow is refused before confirmUser', v0.status === 403 && confirms.length === 0);
  const a = browser();
  await a.get('/login?as=a');
  await a.get('/arcade/start'); // flow-1 / auth-1
  await idle.get('/arcade/start'); // flow-2 / auth-2 for user B
  const v1 = await idle.get('/arcade/verify?flow_id=flow-1');
  check('arcade verify: flow started by another session is refused', v1.status === 403 && confirms.at(-1).user_id === 'app-user-b',
    { status: v1.status });
  const v2 = await a.get('/arcade/verify?flow_id=flow-1');
  check('arcade verify: own flow is confirmed for the session user', v2.status === 200 && confirms.at(-1).user_id === 'app-user-a');
  server.close();
  mock.close();
}

// 10. Revoke fails closed.
{
  const { mock, auth, store } = await setup('revoke-expired', { accessTtlS: 1 }, { refreshSkewMs: 0 });
  await consent(auth, 'app-user-a', 'alice');
  const expiredTok = store.get('app-user-a', 'github').access_token;
  await new Promise((r) => setTimeout(r, 1200));
  const direct = await fetch(new URL(`/applications/${clientId}/grant`, mock.base), { method: 'DELETE',
    headers: { authorization: 'Basic ' + Buffer.from(`${clientId}:${clientSecret}`).toString('base64') },
    body: JSON.stringify({ access_token: expiredTok }) });
  check('grant endpoint refuses an expired token (404), so revoke must refresh first', direct.status === 404);
  let rv;
  try { rv = await auth.revoke('app-user-a'); } catch (e) { rv = { error: e.message }; }
  check('revoke with an expired token: refresh, then 204, then row deleted',
    rv.revoked && rv.refreshed && !store.get('app-user-a', 'github'), rv);
  mock.close();
}
{
  const { mock, auth, store } = await setup('revoke-fail', { accessTtlS: 1 }, { refreshSkewMs: 0 });
  await consent(auth, 'app-user-a', 'alice');
  await new Promise((r) => setTimeout(r, 1200));
  mock.setAccessTtl(3600); // the token refreshed inside revoke must outlive the checks
  mock.setGrantStatus(500);
  const e = await caught(() => auth.revoke('app-user-a'));
  const row = store.get('app-user-a', 'github');
  check('grant endpoint 500: revoke throws RevocationPending and keeps the row marked pending',
    e instanceof RevocationPending && row?.revocation_pending === true, { error: e?.message });
  check('pending stays set after the refresh done inside revoke', row?.revocation_pending === true && mock.stats.refreshCalls === 1);
  check('the not-yet-revoked token still works upstream (why deleting the row would fail open)', mock.tokenWorks(row.access_token));
  const call = await caught(() => githubGetRepo(auth, 'app-user-a', { owner: 'alice', repo: 'private-notes' }));
  check('tool calls are blocked while revocation is pending', call instanceof RevocationPending);
  mock.setGrantStatus(null);
  const rv = await auth.revoke('app-user-a');
  check('retry after the outage: 204, row deleted, token dead upstream',
    rv.revoked && !store.get('app-user-a', 'github') && !mock.tokenWorks(row.access_token), rv);
  // A fresh consent after a failed revoke is new consent and clears pending.
  await consent(auth, 'app-user-b', 'bob');
  mock.setGrantStatus(503);
  const eb = await caught(() => auth.revoke('app-user-b'));
  const pendingBefore = store.get('app-user-b', 'github')?.revocation_pending === true;
  await consent(auth, 'app-user-b', 'bob');
  check('a new consent replaces a pending row', eb instanceof RevocationPending && pendingBefore &&
    store.get('app-user-b', 'github')?.revocation_pending === false);
  mock.close();
}

// 11. A rejected token deletes the row only if it is the same row version
// and no revocation is pending.
{
  const { mock, auth, store } = await setup('cond-401');
  await consent(auth, 'app-user-a', 'alice');
  const orig = auth.getTokenRecord.bind(auth);
  // 401 while a revoke became pending mid-call.
  auth.getTokenRecord = async (u) => { const r = await orig(u); store.markRevocationPending(u, 'github'); mock.revokeExternally('alice'); return r; };
  const e401 = await caught(() => githubGetRepo(auth, 'app-user-a', { owner: 'alice', repo: 'private-notes' }));
  check('401 on a revocation-pending row keeps the row for revoke()', /already replaced or is being revoked/.test(e401?.message) &&
    store.get('app-user-a', 'github')?.revocation_pending === true, { error: e401?.message });
  store.delete('app-user-a', 'github');
  await consent(auth, 'app-user-a', 'alice');
  // 401 for an old token after the user re-consented mid-call.
  auth.getTokenRecord = async (u) => { const r = await orig(u); mock.revokeExternally('alice'); await consent(auth, 'app-user-a', 'alice'); return r; };
  const eOld = await caught(() => githubGetRepo(auth, 'app-user-a', { owner: 'alice', repo: 'private-notes' }));
  auth.getTokenRecord = orig;
  let after;
  try { after = await githubGetRepo(auth, 'app-user-a', { owner: 'alice', repo: 'private-notes' }); } catch (e) { after = { error: e.message }; }
  check('401 for an old token does not delete the newer row', /already replaced/.test(eOld?.message) && after.status === 200 &&
    after.full_name === 'alice/private-notes', { ...after, first_error: eOld?.message });
  mock.close();
}
{
  const { mock, auth, store } = await setup('cond-refresh', { accessTtlS: 1 }, { refreshSkewMs: 0 });
  await consent(auth, 'app-user-a', 'alice');
  await new Promise((r) => setTimeout(r, 1200));
  const orig = auth.tokenRequest.bind(auth);
  // bad_refresh_token while a revoke became pending mid-refresh.
  auth.tokenRequest = async (p) => { store.markRevocationPending('app-user-a', 'github'); mock.revokeExternally('alice'); return orig(p); };
  const eRef = await caught(() => auth.refresh('app-user-a', store.get('app-user-a', 'github')));
  auth.tokenRequest = orig;
  check('bad_refresh_token on a revocation-pending row keeps the row', /token changed while refreshing/.test(eRef?.message) &&
    store.get('app-user-a', 'github')?.revocation_pending === true, { error: eRef?.message });
  store.delete('app-user-a', 'github');
  await consent(auth, 'app-user-a', 'alice');
  await new Promise((r) => setTimeout(r, 1200));
  mock.setAccessTtl(3600);
  // Another replica uses the refresh token first and stores its result.
  const stale = store.get('app-user-a', 'github');
  auth.tokenRequest = async (p) => { store.putRefresh('app-user-a', 'github', await orig(p)); return orig(p); };
  const e = await caught(() => auth.refresh('app-user-a', stale));
  auth.tokenRequest = orig;
  const row = store.get('app-user-a', 'github');
  check('bad_refresh_token after another writer refreshed keeps the newer row',
    !!row && mock.tokenWorks(row.access_token) && /token changed while refreshing/.test(e?.message), { error: e?.message });
  mock.close();
}

{
  const { mock, auth, store } = await setup('pending-mid-refresh', { accessTtlS: 1 }, { refreshSkewMs: 0 });
  await consent(auth, 'app-user-a', 'alice');
  await new Promise((r) => setTimeout(r, 1200));
  const orig = auth.tokenRequest.bind(auth);
  // A revoke starts while a successful refresh is in flight.
  auth.tokenRequest = async (p) => { const t = await orig(p); store.markRevocationPending('app-user-a', 'github'); return t; };
  const e = await caught(() => auth.refresh('app-user-a', store.get('app-user-a', 'github')));
  auth.tokenRequest = orig;
  check('a refresh that finishes after a revoke started does not hand out the token', e instanceof RevocationPending, { error: e?.message });
  mock.close();
}

log.close();
rmSync(dir, { recursive: true, force: true });
console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
process.exit(failures ? 1 : 0);
