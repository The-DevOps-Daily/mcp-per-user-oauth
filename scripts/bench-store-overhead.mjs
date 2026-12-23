// What the token store adds to each tool call when no refresh is needed:
// SQLite read + AES-GCM decrypt + expiry check, versus a token already in
// memory. Writes results/store-overhead.jsonl. No network.
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir, cpus } from 'node:os';
import { join } from 'node:path';
import { TokenStore } from '../tokenstore/store.mjs';
import { loadKeys } from '../tokenstore/crypto.mjs';
import { GitHubUserAuth } from '../tokenstore/github.mjs';
import { stampOf, openRun } from '../lib/runlog.mjs';

const N = 5000;
const WARMUP = 500;
const USERS = 1000; // rows in the table, so the lookup is not on a 2-row table
const stamp = stampOf(['scripts/bench-store-overhead.mjs', 'tokenstore/store.mjs', 'tokenstore/crypto.mjs',
  'tokenstore/github.mjs'], { N, WARMUP, USERS });
rmSync(join(import.meta.dirname, '..', 'results', 'store-overhead.jsonl'), { force: true });
const log = openRun('store-overhead.jsonl', stamp);
const dir = mkdtempSync(join(tmpdir(), 'tokbench-'));
const store = new TokenStore(join(dir, 'b.db'), loadKeys(`k1:${randomBytes(32).toString('base64')}`));
const auth = new GitHubUserAuth({ store, clientId: 'x', clientSecret: 'y', redirectUri: 'http://127.0.0.1/cb' });
const memory = new Map();
for (let i = 0; i < USERS; i++) {
  const t = { access_token: `ghu_${randomBytes(18).toString('hex')}`, refresh_token: `ghr_${randomBytes(36).toString('hex')}`,
    expires_at: Date.now() + 8 * 3600_000, login: `user${i}` };
  store.putConsent(`u${i}`, 'github', t);
  memory.set(`u${i}`, t.access_token);
}
log.write({ meta: true, node: process.version, cpu: cpus()[0]?.model, cores: cpus().length, N, USERS });

for (const [name, fn] of [
  ['in-memory map', async (u) => memory.get(u)],
  ['token store (sqlite + decrypt)', (u) => auth.getAccessToken(u)],
]) {
  for (let i = 0; i < WARMUP; i++) await fn(`u${i % USERS}`);
  for (let i = 0; i < N; i++) {
    const u = `u${(i * 7919) % USERS}`;
    const t0 = process.hrtime.bigint();
    const tok = await fn(u);
    const us = Number(process.hrtime.bigint() - t0) / 1000;
    if (tok !== memory.get(u)) throw new Error('wrong token returned');
    log.write({ config: name, us });
  }
}
log.close();
rmSync(dir, { recursive: true, force: true });
console.log('wrote results/store-overhead.jsonl');
