// Reads every results/*.jsonl that exists and writes results/summary.md.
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

if (has('mcp.jsonl')) {
  const r = readRun('mcp.jsonl');
  if (!r.some((x) => x.done)) throw new Error('mcp.jsonl has no completion record: the run did not finish');
  const checks = r.filter((x) => x.check);
  const m = r.find((x) => x.matrix).matrix;
  const attacks = Object.keys(Object.values(m)[0]);
  out.push(`## MCP server: attacks per variant, stamp ${r[0].stamp}`, '',
    `${checks.filter((x) => x.pass).length} of ${checks.length} checks pass. "open" means the tool returned a private repo to someone who should not reach it (another user, or another server replaying a token).`, '',
    `| Variant | ${attacks.join(' | ')} |`, `|---|${attacks.map(() => '---').join('|')}|`);
  for (const [v, row] of Object.entries(m)) out.push(`| ${v} | ${attacks.map((a) => (row[a] ? 'open' : 'refused')).join(' | ')} |`);
  out.push('', '| Variant | Check | Pass | Detail |', '|---|---|---|---|');
  for (const x of checks) {
    const { stamp, ts, variant, check, pass, ...d } = x;
    out.push(`| ${variant} | ${check} | ${pass ? 'yes' : 'NO'} | ${Object.keys(d).length ? '`' + JSON.stringify(d) + '`' : ''} |`);
  }
  out.push('');
}

writeFileSync(join(R, 'summary.md'), out.join('\n'));
console.log(out.join('\n'));
