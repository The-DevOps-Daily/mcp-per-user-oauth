// Local web app that runs the consent flow for both paths and both users.
//   /ts/start?user=<app user>      hand-rolled: redirect to GitHub consent
//   /callback                      hand-rolled: code exchange, store token
//   /arcade/start?user=<app user>  Arcade: auth.start, redirect to Arcade
//   /arcade/verify?flow_id=...     Arcade custom user verifier: confirmUser
// Each completed flow is logged to results/authflows.jsonl with its timings.
import { createServer } from 'node:http';
import { config, tokenStoreAuth, arcadeClient, ROOT } from '../lib/real.mjs';
import { stampOf, openRun } from '../lib/runlog.mjs';

const cfg = config();
const ts = tokenStoreAuth(cfg);
const arcade = arcadeClient();
const log = openRun('authflows.jsonl', stampOf(['scripts/10-authorize-server.mjs', 'tokenstore/github.mjs'], {}));
const started = new Map();
const cookie = (req, k) => (req.headers.cookie || '').split(/;\s*/).map((c) => c.split('=')).find(([n]) => n === k)?.[1];
const page = (res, code, text) => { res.writeHead(code, { 'content-type': 'text/plain' }); res.end(text + '\n'); };

createServer(async (req, res) => {
  const u = new URL(req.url, cfg.redirectBase);
  const user = u.searchParams.get('user');
  try {
    if (u.pathname === '/ts/start') {
      started.set(`ts:${user}`, Date.now());
      res.writeHead(302, { location: ts.authorizeUrl(user) });
      return res.end();
    }
    if (u.pathname === '/callback') {
      const r = await ts.handleCallback(Object.fromEntries(u.searchParams));
      log.write({ path: 'tokenstore', app_user: r.userId, login: r.login,
        ms_from_start: Date.now() - (started.get(`ts:${r.userId}`) ?? Date.now()) });
      return page(res, 200, `token store: ${r.userId} is now GitHub user ${r.login}. You can close this tab.`);
    }
    if (u.pathname === '/arcade/start') {
      started.set(`arcade:${user}`, Date.now());
      const a = await arcade.auth.start(user, 'github');
      log.write({ path: 'arcade', event: 'start', app_user: user, status: a.status, id: a.id });
      if (a.status === 'completed') return page(res, 200, `arcade: ${user} was already authorized`);
      res.writeHead(302, { location: a.url, 'set-cookie': `app_user=${user}; HttpOnly; SameSite=Lax; Path=/` });
      return res.end();
    }
    if (u.pathname === '/arcade/verify') {
      const who = cookie(req, 'app_user');
      if (!who) return page(res, 400, 'no app session cookie: start from /arcade/start');
      const c = await arcade.auth.confirmUser({ flow_id: u.searchParams.get('flow_id'), user_id: who });
      const done = await arcade.auth.waitForCompletion(c.auth_id);
      log.write({ path: 'arcade', event: 'verified', app_user: who, status: done.status,
        ms_from_start: Date.now() - (started.get(`arcade:${who}`) ?? Date.now()) });
      return page(res, 200, `arcade: ${who} status ${done.status}. You can close this tab.`);
    }
    page(res, 404, 'not found');
  } catch (e) {
    log.write({ error: e.message, path: u.pathname });
    page(res, 500, e.message);
  }
}).listen(8787, '127.0.0.1', () => {
  console.log(`listening on 127.0.0.1:8787 (env ${cfg.envFile}); open in the test user's browser:`);
  for (const { appUser, login } of cfg.users) {
    console.log(`  ${login}: ${cfg.redirectBase}/ts/start?user=${appUser}   ${cfg.redirectBase}/arcade/start?user=${appUser}`);
  }
});
