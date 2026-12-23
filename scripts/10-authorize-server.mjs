// Runs the consent web app (app/authorize-app.mjs) against real GitHub and
// Arcade. Each completed flow is logged to results/authflows.jsonl.
import { createServer } from 'node:http';
import { config, tokenStoreAuth, arcadeClient } from '../lib/real.mjs';
import { stampOf, openRun } from '../lib/runlog.mjs';
import { createAuthorizeApp } from '../app/authorize-app.mjs';

const cfg = config();
// The /login step is a local demo login: it must never be reachable off this machine.
const host = new URL(cfg.redirectBase).hostname;
if (!['127.0.0.1', 'localhost', '[::1]'].includes(host)) {
  console.error(`REDIRECT_BASE must be a loopback address (got ${host}); use ssh -L to reach it`);
  process.exit(1);
}
const log = openRun('authflows.jsonl', stampOf(['scripts/10-authorize-server.mjs', 'app/authorize-app.mjs',
  'tokenstore/github.mjs'], {}));
const handler = createAuthorizeApp({ ts: tokenStoreAuth(cfg), arcade: arcadeClient(), users: cfg.users, log: log.write });

createServer(handler).listen(8787, '127.0.0.1', () => {
  console.log(`listening on 127.0.0.1:8787 (env ${cfg.envFile}). In each test user's own browser profile:`);
  for (const [i, { login }] of cfg.users.entries()) {
    const as = 'ab'[i];
    console.log(`  ${login}: ${cfg.redirectBase}/login?as=${as}, then /ts/start and /arcade/start`);
  }
});
