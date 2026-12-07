// Unit tests for the queue row's stage bands (`node web/pipe_test.js`).
//
// Same approach as web/eta_test.js: pipeStages is lifted straight out of
// web/dashboard.html, so a copy here cannot drift from the one that ships.
//
// What it pins: download, verify and unpack run at the same time and are
// measured against different denominators (bytes, par2 blocks, extracted
// bytes). A band is therefore capped at the download fill - "verifying
// 36%" beside "35%" downloaded read as a bug - and a stage is only called
// behind once it trails by more than PIPE_LAG points.
const fs = require('fs');

const page = fs.readFileSync(__dirname + '/dashboard.html', 'utf8');

function lift(name) {
  const at = page.indexOf('function ' + name + '(');
  if (at < 0) throw new Error('no function ' + name + ' in dashboard.html');
  let i = page.indexOf('{', at), depth = 0, end = -1;
  for (let j = i; j < page.length; j++) {
    if (page[j] === '{') depth++;
    else if (page[j] === '}' && --depth === 0) { end = j + 1; break; }
  }
  if (end < 0) throw new Error('unbalanced body for ' + name);
  return page.slice(at, end);
}
const lag = page.match(/const PIPE_LAG=(\d+);/);
if (!lag) throw new Error('no PIPE_LAG in dashboard.html');
const pipeStages = new Function('const PIPE_LAG=' + lag[1] + '; return (' + lift('pipeStages') + ')')();

let failed = 0;
function is(got, want, what) {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  if (g === w) return;
  failed++;
  console.error(`FAIL ${what}\n  expected ${w}\n  got      ${g}`);
}
const st = (vd, vt, ew, es, bad) => ({ active: true,
  verify: { blocks_done: vd, blocks_total: vt, blocks_bad: bad || 0 },
  files: es ? [{ written: ew, size: es }] : [] });

is(pipeStages(35, null), { bands: [], behind: [], bad: 0, active: [] }, 'no stats: nothing');
is(pipeStages(35, { active: false }), { bands: [], behind: [], bad: 0, active: [] }, 'inactive: nothing');

// The screenshot: verify 36% beside a 35% download. Capped, not behind.
let g = pipeStages(35, st(36, 100, 36, 100));
is(g.bands, [{ k: 'verify', pct: 35 }, { k: 'extract', pct: 35 }], 'bands capped at the fill');
is(g.behind, [], 'within the lag: keeping up');
is(g.active, ['verify', 'extract'], 'both stages active');

// Unpack trailing by 20 points is behind; verify at 30 (5 back) is not.
g = pipeStages(50, st(45, 100, 30, 100));
is(g.behind, [{ k: 'extract', n: 20 }], 'unpack 20 behind');
is(g.bands, [{ k: 'verify', pct: 45 }, { k: 'extract', pct: 30 }], 'bands at their own place when behind');

// Exactly PIPE_LAG back is still keeping up.
is(pipeStages(50, st(40, 100, 0, 0)).behind, [], 'exactly the lag is not behind');

// A stage that has not started draws no band and is not "behind".
g = pipeStages(40, st(0, 100, 0, 100));
is(g.bands, [], 'not started: no bands');
is(g.behind, [], 'not started: not behind');

// Bad blocks are carried through.
is(pipeStages(40, st(38, 100, 0, 0, 3)).bad, 3, 'bad blocks counted');

if (failed) { console.error(`${failed} failed`); process.exit(1); }
console.log('pipe_test: ok');
