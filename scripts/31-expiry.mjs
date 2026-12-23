// Run more than 8 hours after authorizing (GitHub App user tokens expire
// after 8 h). Times the first call per user and path after expiry, and
// records whether it needed a refresh or a new consent.
import { config, tokenStoreAuth, arcadeClient, ARCADE_WHOAMI } from '../lib/real.mjs';
import { stampOf, openRun } from '../lib/runlog.mjs';

const cfg = config();
const ts = tokenStoreAuth(cfg);
const arcade = arcadeClient();
const log = openRun('expiry.jsonl', stampOf(['scripts/31-expiry.mjs', 'tokenstore/github.mjs'], {}));
for (const { appUser, login } of cfg.users) {
  const rec = ts.store.get(appUser, 'github');
  if (!rec) { log.write({ app_user: appUser, skipped: 'no token stored' }); continue; }
  const expired = rec.expires_at < Date.now();
  for (let i = 0; i < 2; i++) { // first call (refresh if expired), then a normal call
    let t0 = performance.now();
    const before = ts.counters.refreshes;
    const tok = await ts.getAccessToken(appUser);
    const me = await (await fetch('https://api.github.com/user', { headers: ts.headers(tok) })).json();
    log.write({ path: 'tokenstore', app_user: appUser, call: i, token_was_expired: i === 0 && expired,
      refreshed: ts.counters.refreshes > before, login_ok: me.login === login, ms: +(performance.now() - t0).toFixed(1) });
    t0 = performance.now();
    const r = await arcade.tools.execute({ tool_name: ARCADE_WHOAMI, input: {}, user_id: appUser });
    log.write({ path: 'arcade', app_user: appUser, call: i, success: r.success, error: r.output?.error?.kind ?? null,
      needs_auth: !!r.output?.authorization && r.output.authorization.status !== 'completed',
      server_ms: r.duration ?? null, ms: +(performance.now() - t0).toFixed(1) });
  }
}
log.close();
console.log('wrote results/expiry.jsonl');
