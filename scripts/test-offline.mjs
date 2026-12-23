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
import { GitHubUserAuth, NeedsAuth, githubGetRepo } from '../tokenstore/github.mjs';
import { stampOf, openRun } from '../lib/runlog.mjs';

const CODE = ['scripts/test-offline.mjs', 'mock/github-mock.mjs', 'tokenstore/store.mjs',
  'tokenstore/crypto.mjs', 'tokenstore/github.mjs'];
const stamp = stampOf(CODE, { v: 1 });
rmSync(join(import.meta.dirname, '..', 'results', 'offline.jsonl'), { force: true });
const log = openRun('offline.jsonl', stamp);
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
  const url = auth.authorizeUrl(appUser) + `&login=${ghLogin}`;
  const r = await fetch(url, { redirect: 'manual' });
  const back = new URL(r.headers.get('location'));
  return { back, result: await auth.handleCallback(Object.fromEntries(back.searchParams)) };
}

const expectNeedsAuth = async (fn) => {
  try { await fn(); return null; } catch (e) { return e instanceof NeedsAuth ? e : e; }
};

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
  check('user B reads own private repo', bOwn.status === 200, { status: bOwn.status });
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
  const { back } = await consent(auth, 'app-user-a', 'alice');
  let replay = null;
  try { await auth.handleCallback(Object.fromEntries(back.searchParams)); } catch (e) { replay = e.message; }
  check('replayed OAuth state is rejected', /state/.test(replay || ''), { error: replay });

  // 4. PKCE: a stolen code without the verifier fails at the token endpoint.
  const u = new URL(auth.authorizeUrl('app-user-a') + '&login=alice');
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
    refresh_requests: mock.stats.refreshCalls, bad_refresh: mock.stats.badRefresh, user_still_authorized: stillAuthed };
  if (singleFlight) check('single-flight refresh: 10/10 calls succeed, 1 refresh', ok === 10 && mock.stats.refreshCalls === 1, detail);
  else check('without single-flight the race breaks calls (expected failure mode)', ok < 10, detail);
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
  check('two replicas, in-process single-flight only: race still breaks calls (expected failure mode)', ok < 10,
    { ok_calls: ok, failed_calls: 10 - ok, refresh_requests: mock.stats.refreshCalls,
      bad_refresh: mock.stats.badRefresh, user_still_authorized: !!store.get('app-user-a', 'github') });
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
  check('revoke A: grant deleted upstream (204)', rv.revoked, rv);
  check('revoke A: next A call asks for authorization', a instanceof NeedsAuth, { reason: a?.reason });
  check('revoke A: old A token is dead at the provider (401)', direct.status === 401, { status: direct.status });
  check('revoke A: B still works', b.status === 200);

  // 8. User revokes the app in GitHub settings: our row still exists.
  mock.revokeExternally('bob');
  const e = await expectNeedsAuth(() => githubGetRepo(auth, 'app-user-b', { owner: 'bob', repo: 'private-notes' }));
  check('external revoke: first call gets 401 and turns into an auth prompt', e instanceof NeedsAuth, { reason: e?.reason });
  mock.close();
}

log.close();
rmSync(dir, { recursive: true, force: true });
console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
process.exit(failures ? 1 : 0);
