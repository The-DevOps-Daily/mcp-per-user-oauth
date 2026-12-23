// Seeded PRNG (mulberry32) and order statistics used by every summary.
export function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Linear-interpolated quantile (R type 7) on a copy.
export function quantile(xs, q) {
  if (!xs.length) return NaN;
  const s = [...xs].sort((a, b) => a - b);
  const h = (s.length - 1) * q;
  const lo = Math.floor(h);
  const hi = Math.ceil(h);
  return s[lo] + (h - lo) * (s[hi] - s[lo]);
}

export const median = (xs) => quantile(xs, 0.5);
export const p95 = (xs) => quantile(xs, 0.95);

// Percentile bootstrap interval for a statistic.
export function bootstrapCI(xs, stat, { iters = 2000, seed = 42, level = 0.95 } = {}) {
  const rnd = mulberry32(seed);
  const n = xs.length;
  const out = new Array(iters);
  const buf = new Array(n);
  for (let i = 0; i < iters; i++) {
    for (let j = 0; j < n; j++) buf[j] = xs[Math.floor(rnd() * n)];
    out[i] = stat(buf);
  }
  const a = (1 - level) / 2;
  return [quantile(out, a), quantile(out, 1 - a)];
}

export function shuffle(arr, rnd) {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
