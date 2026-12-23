// Checks the mock's refresh model against real GitHub: send the same refresh
// token 5 times at once and count how many are accepted. Then stores the
// token from the one that succeeded (if any). Uses user A only.
import { config, tokenStoreAuth } from '../lib/real.mjs';
import { stampOf, openRun } from '../lib/runlog.mjs';

const cfg = config();
const ts = tokenStoreAuth(cfg);
const A = cfg.users[0];
const log = openRun('refresh-race.jsonl', stampOf(['scripts/32-refresh-race.mjs', 'tokenstore/github.mjs'], {}));
const rec = ts.store.get(A.appUser, 'github');
const res = await Promise.allSettled(Array.from({ length: 5 }, () =>
  ts.tokenRequest({ grant_type: 'refresh_token', refresh_token: rec.refresh_token })));
const ok = res.filter((r) => r.status === 'fulfilled');
log.write({ app_user: A.appUser, attempts: 5, accepted: ok.length,
  errors: res.filter((r) => r.status === 'rejected').map((r) => r.reason.code || r.reason.message) });
if (ok.length) ts.store.putRefresh(A.appUser, 'github', { ...ok[ok.length - 1].value, login: rec.login });
// Does the second token from a duplicate refresh work, or only the last one?
for (const [i, r] of ok.entries()) {
  const s = (await fetch('https://api.github.com/user', { headers: ts.headers(r.value.access_token) })).status;
  log.write({ accepted_index: i, github_status: s });
}
log.close();
console.log('wrote results/refresh-race.jsonl');
