// Revoke user A on both paths and check that A loses access while B keeps it.
// Also checks whether A's old GitHub token is dead upstream after revocation.
// Run only after 20-bench.mjs; A must re-authorize afterwards.
import { config, tokenStoreAuth, arcadeClient, ARCADE_WHOAMI } from '../lib/real.mjs';
import { NeedsAuth } from '../tokenstore/github.mjs';
import { stampOf, openRun } from '../lib/runlog.mjs';

const cfg = config();
const [A, B] = cfg.users;
const ts = tokenStoreAuth(cfg);
const arcade = arcadeClient();
const log = openRun('revoke.jsonl', stampOf(['scripts/30-revoke.mjs', 'tokenstore/github.mjs'], {}));
const ghUser = async (tok) => (await fetch('https://api.github.com/user', { headers: ts.headers(tok) })).status;
const who = async (u) => {
  const r = await arcade.tools.execute({ tool_name: ARCADE_WHOAMI, input: {}, user_id: u });
  return { success: r.success, error: r.output?.error?.kind ?? null,
    needs_auth: !!r.output?.authorization && r.output.authorization.status !== 'completed' };
};

// Hand-rolled.
const oldTs = await ts.getAccessToken(A.appUser);
let t0 = performance.now();
const rv = await ts.revoke(A.appUser);
log.write({ path: 'tokenstore', step: 'revoke A', ...rv, ms: +(performance.now() - t0).toFixed(1) });
let aAfter;
try { await ts.getAccessToken(A.appUser); aAfter = 'still has token'; } catch (e) { aAfter = e instanceof NeedsAuth ? 'needs auth' : e.message; }
log.write({ path: 'tokenstore', step: 'A after revoke', result: aAfter, old_token_github_status: await ghUser(oldTs) });
log.write({ path: 'tokenstore', step: 'B after revoke', github_status: await ghUser(await ts.getAccessToken(B.appUser)) });

// Arcade: find A's GitHub connection and delete it.
const conns = [];
for await (const c of arcade.admin.userConnections.list({ user_id: A.appUser })) conns.push(c);
const gh = conns.filter((c) => (c.provider_type || c.provider_id || '').toLowerCase().includes('github'));
// If the project returns tokens, keep A's current one to test it upstream.
const st = await arcade.auth.start(A.appUser, 'github');
const oldArcadeToken = st.context?.token ?? null;
t0 = performance.now();
for (const c of gh) await arcade.admin.userConnections.delete(c.id);
log.write({ path: 'arcade', step: 'revoke A', connections_deleted: gh.length, ms: +(performance.now() - t0).toFixed(1),
  token_visible_to_app: !!oldArcadeToken });
log.write({ path: 'arcade', step: 'A after revoke', ...(await who(A.appUser)),
  old_token_github_status: oldArcadeToken ? await ghUser(oldArcadeToken) : 'not tested (token not returned)' });
log.write({ path: 'arcade', step: 'B after revoke', ...(await who(B.appUser)) });
log.close();
console.log('wrote results/revoke.jsonl');
