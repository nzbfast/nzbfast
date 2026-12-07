// visFit: fixed 60-second scrolling window and x-coordinate continuity.
// Lifted from web/dashboard.html, like stall_test.js.
//
// What it pins: visFit always returns FIT_MIN (60) regardless of viewport width,
// sample count, or frac; existing points stay continuous across
// (n, frac) -> (n + 1, frac - 1) transitions; and once n > FIT_MIN, older
// samples scroll off the left edge (x(0) < 0) instead of remaining pinned at 0.
const assert = require('assert');
const fs = require('fs');

const page = fs.readFileSync(__dirname + '/dashboard.html', 'utf8');

function lift(name) {
  const at = page.indexOf('function ' + name + '(');
  if (at < 0) throw new Error('no function ' + name);
  const i = page.indexOf('{', at);
  let depth = 0;
  for (let j = i; j < page.length; j++) {
    if (page[j] === '{') depth++;
    else if (page[j] === '}' && --depth === 0) return page.slice(at, j + 1);
  }
  throw new Error('unbalanced ' + name);
}

const mN = page.match(/const N = (\d+);/);
const mNmax = page.match(/const NMAX = (\d+), PXS = ([^;]+);/);
const mFit = page.match(/const FIT_MIN = (\d+);/);
assert(mN && mNmax && mFit, 'visFit constants are defined');

const { N, NMAX, PXS, FIT_MIN, visN, visFit } = new Function(
  `const N = ${mN[1]};\n` +
  `const NMAX = ${mNmax[1]}, PXS = ${mNmax[2]};\n` +
  `const FIT_MIN = ${mFit[1]};\n` +
  `${lift('visN')}\n` +
  `${lift('visFit')}\n` +
  `return { N, NMAX, PXS, FIT_MIN, visN, visFit };`
)();

function xAt(w, n, frac, i) {
  const vis = visFit(w, n, frac);
  const step = w / (vis - 1);
  return w - ((n - 1 - i) + frac) * step;
}

assert.strictEqual(FIT_MIN, 60, 'FIT_MIN is 60 samples');

for (const w of [1200, 1920]) {
  // visFit always returns FIT_MIN across sample counts, widths, and frac values
  for (const n of [1, 20, 59, 60, 61, 100, 180, 300, 500]) {
    assert.strictEqual(visFit(w, n), FIT_MIN, `2-arg visFit mismatch at w=${w}, n=${n}`);
    for (const frac of [0, 0.5, 1.0]) {
      assert.strictEqual(
        visFit(w, n, frac),
        FIT_MIN,
        `visFit mismatch at w=${w}, n=${n}, frac=${frac}`
      );
    }
  }

  // Continuity across (n, frac) -> (n + 1, frac - 1) below, at, and above FIT_MIN
  const cases = [
    [20, 1.0],
    [20, 0.75],
    [FIT_MIN - 1, 1.0],
    [FIT_MIN - 1, 0.75],
    [FIT_MIN, 1.0],
    [FIT_MIN, 0.75],
    [61, 1.0],
    [61, 0.75],
    [100, 1.0],
    [100, 0.75],
    [300, 1.0],
    [300, 0.75],
  ];

  for (const [n, frac] of cases) {
    for (let i = 0; i < n; i++) {
      const before = xAt(w, n, frac, i);
      const after = xAt(w, n + 1, frac - 1, i);
      assert(
        Math.abs(before - after) < 1e-9,
        `x(${i}) jumped at w=${w}, n=${n}, frac=${frac}: ${before} -> ${after}`
      );
    }
  }

  // For n > FIT_MIN, older samples scroll past the left edge (x(0) < 0)
  for (const n of [61, 100, 300]) {
    for (const frac of [0, 0.25, 0.75, 1.0]) {
      const x0 = xAt(w, n, frac, 0);
      assert(
        x0 < 0,
        `expected x(0) < 0 at w=${w}, n=${n}, frac=${frac}, got ${x0}`
      );
    }
  }
}

console.log('visfit_test: ok');
