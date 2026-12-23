// Latency of one read-only GitHub tool call ("get repository") for two users
// through three paths, interleaved in a seeded random order per round:
//   direct      token already in memory, plain fetch (the floor, not an option)
//   tokenstore  store read + decrypt + expiry check, then the same fetch
//   arcade      Arcade tools.execute, Arcade holds and injects the token
// Rate-limited attempts are counted, never timed. Writes results/bench.jsonl.
// Arcade free tier: 2,000 tool calls a month. Default run = 2 x (5 + 100) = 210.
import { hostname } from 'node:os';
import { config, tokenStoreAuth, arcadeClient, ARCADE_GET_REPO, ARCADE_WHOAMI } from '../lib/real.mjs';
import { githubGetRepo } from '../tokenstore/github.mjs';
import { stampOf, openRun } from '../lib/runlog.mjs';
import { mulberry32, shuffle } from '../lib/stats.mjs';

const N = Number(process.env.BENCH_N || 100);
const WARMUP = 5;
const SEED = Number(process.env.BENCH_SEED || 20261230);
const cfg = config();
const [owner, repo] = cfg.publicRepo.split('/');
const ts = tokenStoreAuth(cfg);
const arcade = arcadeClient();
const RUN_FILE = process.env.BENCH_FILE || 'bench.jsonl';
const stamp = stampOf(['scripts/20-bench.mjs', 'tokenstore/github.mjs', 'tokenstore/store.mjs', 'lib/real.mjs'],
  { N, WARMUP, SEED, repo: cfg.publicRepo, tool: ARCADE_GET_REPO });
const log = openRun(RUN_FILE, stamp);
const rnd = mulberry32(SEED);

// The tool's input schema decides the argument names; fail loudly if it changed.
const def = await arcade.tools.get(ARCADE_GET_REPO);
const params = (def.input?.parameters || []).map((p) => p.name);
const input = JSON.parse(process.env.ARCADE_GET_REPO_INPUT || JSON.stringify({ owner, repo }));
for (const k of Object.keys(input)) if (!params.includes(k)) throw new Error(`${ARCADE_GET_REPO} has no "${k}" (has ${params})`);
log.write({ meta: true, host_label: process.env.RUNNER_LABEL || hostname(), N, WARMUP, SEED, repo: cfg.publicRepo,
  arcade_tool: ARCADE_GET_REPO, arcade_params: params, node: process.version });

// Identity check first: each path must act as the right GitHub user.
for (const { appUser, login } of cfg.users) {
  const t = await ts.getAccessToken(appUser);
  const me = await (await fetch('https://api.github.com/user', { headers: ts.headers(t) })).json();
  const a = await arcade.tools.execute({ tool_name: ARCADE_WHOAMI, input: {}, user_id: appUser });
  const aLogin = JSON.stringify(a.output?.value ?? {}).match(/"login":"([^"]+)"/)?.[1];
  log.write({ identity: true, app_user: appUser, expected: login, tokenstore: me.login, arcade: aLogin ?? null,
    arcade_success: a.success, arcade_error: a.output?.error?.kind ?? null });
  if (me.login !== login || aLogin !== login) throw new Error(`identity mismatch for ${appUser}: ts=${me.login} arcade=${aLogin}`);
}

const memTokens = new Map();
for (const { appUser } of cfg.users) memTokens.set(appUser, await ts.getAccessToken(appUser));

const paths = {
  async direct(u) {
    const r = await fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers: ts.headers(memTokens.get(u)) });
    await r.json();
    return { ok: r.status === 200, status: r.status, limited: r.status === 429 || (r.status === 403 && r.headers.get('x-ratelimit-remaining') === '0') };
  },
  async tokenstore(u) {
    const r = await githubGetRepo(ts, u, { owner, repo });
    return { ok: r.status === 200, status: r.status, limited: r.status === 429 };
  },
  async arcade(u) {
    const r = await arcade.tools.execute({ tool_name: ARCADE_GET_REPO, input, user_id: u });
    const kind = r.output?.error?.kind ?? null;
    return { ok: r.success === true && !kind, status: kind || r.status, limited: kind === 'UPSTREAM_RUNTIME_RATE_LIMIT',
      server_ms: r.duration ?? null, auth_needed: !!r.output?.authorization && r.output.authorization.status !== 'completed' };
  },
};

const cells = Object.keys(paths).flatMap((p) => cfg.users.map(({ appUser }) => [p, appUser]));
for (let round = -WARMUP; round < N; round++) {
  for (const [p, u] of shuffle(cells, rnd)) {
    const t0 = performance.now();
    let rec;
    try { rec = await paths[p](u); } catch (e) { rec = { ok: false, status: 'exception', error: e.message }; }
    const ms = performance.now() - t0;
    log.write({ path: p, app_user: u, round, warmup: round < 0, ...rec, ms: rec.limited ? null : +ms.toFixed(2) });
  }
  if (round % 20 === 0) console.log(`round ${round}`);
}
log.close();
console.log(`wrote results/${RUN_FILE}`);
