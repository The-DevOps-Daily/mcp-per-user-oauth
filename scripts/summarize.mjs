// Reads every results/*.jsonl that exists and writes results/summary.md.
// Overhead is the median of per-round paired differences (same round, same
// user) against the direct call, not a difference of two medians.
import { existsSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { readRun } from '../lib/runlog.mjs';
import { median, p95, bootstrapCI } from '../lib/stats.mjs';

const R = join(import.meta.dirname, '..', 'results');
const has = (f) => existsSync(join(R, f));
const f1 = (x) => (Number.isFinite(x) ? x.toFixed(1) : 'n/a');
const ci = (xs, s) => bootstrapCI(xs, s).map(f1).join(' to ');
const out = ['# Results', ''];

if (has('offline.jsonl')) {
  const r = readRun('offline.jsonl');
  out.push(`## Offline checks (token store vs mock GitHub), stamp ${r[0].stamp}`, '',
    `${r.filter((x) => x.pass).length} of ${r.length} checks pass.`, '', '| Check | Pass | Detail |', '|---|---|---|');
  for (const x of r) {
    const { stamp, ts, check, pass, ...d } = x;
    out.push(`| ${check} | ${pass ? 'yes' : 'NO'} | ${Object.keys(d).length ? '`' + JSON.stringify(d) + '`' : ''} |`);
  }
  out.push('');
}

if (has('store-overhead.jsonl')) {
  const r = readRun('store-overhead.jsonl');
  const meta = r.find((x) => x.meta);
  out.push(`## Token store cost per call, no refresh (${meta.cpu}, ${meta.cores} cores, Node ${meta.node}), stamp ${r[0].stamp}`, '',
    '| Path | n | median µs (95% CI) | p95 µs (95% CI) |', '|---|---|---|---|');
  for (const c of [...new Set(r.filter((x) => x.config).map((x) => x.config))]) {
    const xs = r.filter((x) => x.config === c).map((x) => x.us);
    out.push(`| ${c} | ${xs.length} | ${f1(median(xs))} (${ci(xs, median)}) | ${f1(p95(xs))} (${ci(xs, p95)}) |`);
  }
  out.push('');
}

if (has('bench.jsonl')) {
  const r = readRun('bench.jsonl');
  const meta = r.find((x) => x.meta);
  const calls = r.filter((x) => x.path && !x.warmup);
  out.push(`## Tool call latency from ${meta.host_label}, ${meta.N} rounds, stamp ${r[0].stamp}`, '',
    '| Path | ok | failed | rate-limited | median ms (95% CI) | p95 ms (95% CI) | paired overhead vs direct, median ms (95% CI) |',
    '|---|---|---|---|---|---|---|');
  const byKey = new Map(calls.filter((x) => x.ok).map((x) => [`${x.path}|${x.app_user}|${x.round}`, x.ms]));
  const chart = [];
  for (const p of ['direct', 'tokenstore', 'arcade']) {
    const c = calls.filter((x) => x.path === p);
    const ok = c.filter((x) => x.ok).map((x) => x.ms);
    const diffs = c.filter((x) => x.ok && byKey.has(`direct|${x.app_user}|${x.round}`))
      .map((x) => x.ms - byKey.get(`direct|${x.app_user}|${x.round}`));
    out.push(`| ${p} | ${ok.length} | ${c.filter((x) => !x.ok && !x.limited).length} | ${c.filter((x) => x.limited).length} | ` +
      `${f1(median(ok))} (${ci(ok, median)}) | ${f1(p95(ok))} (${ci(ok, p95)}) | ` +
      `${p === 'direct' ? '0' : `${f1(median(diffs))} (${ci(diffs, median)})`} |`);
    chart.push({ name: p, samples: ok.map((v) => Math.round(v)), median: Math.round(median(ok)) });
    if (p === 'arcade') {
      const s = c.filter((x) => x.ok && x.server_ms != null).map((x) => x.server_ms);
      if (s.length) out.push('', `Arcade-reported execution duration: median ${f1(median(s))} (unit as returned by the API).`);
    }
  }
  writeFileSync(join(R, 'bench-chart.json'), JSON.stringify({ type: 'dots', unit: 'ms', series: chart }, null, 2));
  out.push('', 'Failures:', '', ...[...new Set(calls.filter((x) => !x.ok).map((x) => `- ${x.path}: ${x.status} ${x.error ?? ''}`))], '');
}

for (const f of ['authflows.jsonl', 'revoke.jsonl', 'expiry.jsonl', 'refresh-race.jsonl']) {
  if (!has(f)) continue;
  out.push(`## ${f}`, '', '```json', ...readRun(f).map((x) => JSON.stringify(x)), '```', '');
}
writeFileSync(join(R, 'summary.md'), out.join('\n'));
console.log(out.join('\n'));
