// Behaviour tests for the 18 Nov 2026 sweep's stale-snapshot fixes
// (`node web/stale_list_test.js [page.html]`).
//
// Same approach as web/fmt_test.js and web/capchip_test.js: the dashboard
// has no build step and no test runner, so this lifts the shipped
// functions out of web/dashboard.html and runs them against stubbed page
// globals, rather than keeping a copy that could drift.
//
// Every case here is one shape: the page acts on a list it read some time
// ago, and something else has changed that list since.
//   B179  watchlist Apply wrote its page-load rows as the WHOLE list,
//         deleting watches the wall (or another tab) added meanwhile.
//   B180  ...and rebuilt each row from a fixed field list, dropping
//         min_age/max_age and re-enabling a disabled watch.
//   B181  the ladder's apply and "Sort servers fastest-first" used the
//         index a server sat at when it was TESTED.
//   B183  Remove acted on a row index drawn before another window
//         deleted a server.
//   B187  an automatic archive-password ask cancelled whatever dialog
//         was up and never said which job it was for.
//   B188  a probe that never got an answer was cached as "no video file
//         to read here" for the life of the page.
//
// Negative control: point it at the pre-fix page and every case fails -
//   git show 4bbfcc3405:web/dashboard.html > /tmp/old.html
//   node web/stale_list_test.js /tmp/old.html
//
// Companion Rust reflection tests (assets.rs) hold the same lines in CI,
// where node is not assumed.
const fs = require('fs');
const vm = require('vm');

const page = fs.readFileSync(process.argv[2] || (__dirname + '/dashboard.html'), 'utf8');

function lift(name) {
  const at = page.indexOf('function ' + name + '(');
  if (at < 0) throw new Error('no function ' + name + ' in the page');
  // `async function` keeps its keyword.
  const from = page.slice(Math.max(0, at - 6), at) === 'async ' ? at - 6 : at;
  let i = page.indexOf('{', at), depth = 0, end = -1;
  for (let j = i; j < page.length; j++) {
    if (page[j] === '{') depth++;
    else if (page[j] === '}' && --depth === 0) { end = j + 1; break; }
  }
  if (end < 0) throw new Error('unbalanced body for ' + name);
  return page.slice(from, end);
}

let failed = 0, ran = 0;
function is(got, want, what) {
  ran++;
  const g = JSON.stringify(got), w = JSON.stringify(want);
  if (g === w) return;
  failed++;
  console.error(`FAIL ${what}\n  expected ${w}\n  got      ${g}`);
}
const tick = () => new Promise(r => setTimeout(r, 5));

function fakeEl(extra) {
  return Object.assign({
    style: {}, dataset: {}, value: '', textContent: '', innerHTML: '', type: 'text',
    checked: false, disabled: false, options: [], children: [],
    classList: { add() {}, remove() {}, contains() { return false; } },
    appendChild(c) { this.children.push(c); }, select() {}, focus() {},
    querySelector() { return null; }, querySelectorAll() { return []; },
  }, extra || {});
}

// A context with the page globals these functions touch. `calls` records
// every API call; `cfg` is what get_config answers.
function load(names, prelude) {
  const ctx = {
    calls: [], toasts: [], cfg: null, rows: [], els: {},
    setTimeout, clearTimeout, console, Promise, JSON, Map, Set, Object, String, Number, Array,
    encodeURIComponent,
  };
  ctx.t = (k, d, v) => String(d).replace(/\{(\w+)\}/g, (m, n) => (v && n in v) ? v[n] : m);
  ctx.tn = ctx.t;
  ctx.tErr = e => e || '';
  ctx.toast = (m, bad) => ctx.toasts.push([m, !!bad]);
  ctx.esc = s => String(s == null ? '' : s);
  ctx.escA = ctx.esc;
  ctx.jsArg = v => JSON.stringify(v == null ? '' : String(v));
  ctx.busy = async (btn, label, fn) => fn();
  ctx.api = async (mode, qs) => {
    ctx.calls.push([mode, qs || '']);
    if (mode === 'get_config') return ctx.cfg ? { config: { nzbfast: ctx.cfg } } : { status: false, error: 'busy' };
    return { status: true };
  };
  ctx.apiPost = async (mode, body) => { ctx.calls.push([mode, body]); return { status: true }; };
  ctx.setCfg = async (name, value) => { ctx.calls.push(['config', { name, value }]); return true; };
  ctx.confirm = () => true;
  ctx.renderWatchlist = () => {};
  ctx.refreshWatchStatus = () => {};
  ctx.loadSettings = () => {};
  ctx.fillLadderServers = () => {};
  ctx.modalOpen = () => {};
  ctx.modalClose = () => {};
  ctx.watchUnlock = () => {};
  ctx.tick = () => {};
  ctx.document = {
    querySelectorAll: () => ctx.rows,
    querySelector: () => null,
    getElementById: id => (ctx.els[id] ||= fakeEl()),
    createElement: () => fakeEl(),
  };
  vm.createContext(ctx);
  const src = [];
  for (const n of names) {
    try { src.push(lift(n)); } catch (e) { src.push(`function ${n}(){ throw new Error(${JSON.stringify(e.message)}); }`); }
  }
  vm.runInContext((prelude || '') + '\n' + src.join('\n') +
    '\nfunction __get(n){ return eval(n); }\nfunction __set(n,v){ eval(n+"=v"); }', ctx);
  return ctx;
}
// Synchronous on purpose: a missing function throws into the case's own
// try rather than escaping as an unhandled rejection.
const run = (ctx, expr) => vm.runInContext(expr, ctx);

// A watchlist row as watchRowHtml draws it, reduced to what saveWatchlist reads.
function wlRow(w) {
  const f = { title: w.title, kind: w.kind, year: String(w.year || ''), seasons: w.seasons || '',
    episodes: w.episodes || '', min: w.min_quality || 'any', target: w.target_quality || '1080p',
    category: w.category || '' };
  return {
    dataset: { id: String(w.id) },
    querySelector(sel) {
      const k = /data-k=(\w+)/.exec(sel)[1];
      if (k === 'upgrade') return { type: 'checkbox', checked: w.upgrade !== false };
      if (k === 'delete') return { type: 'checkbox', checked: !!w.delete_old };
      return { type: 'text', value: f[k] };
    },
  };
}

async function watchlistCases() {
  const X = { id: 1, kind: 'tv', title: 'X', seasons: '', episodes: '', min_quality: 'any',
    target_quality: '1080p', upgrade: true, delete_old: false, category: '',
    min_age: '2h', max_age: '10d', enabled: false };
  const Y = { id: 2, kind: 'movie', title: 'Y', year: 2020, min_quality: 'any', target_quality: '1080p',
    upgrade: true, delete_old: false, category: '', enabled: true };
  const posted = ctx => {
    const c = ctx.calls.filter(c => c[0] === 'config' && c[1].name === 'watchlist').pop();
    return c ? (c[1].value ? JSON.parse(c[1].value) : []) : null;
  };

  // B179 + B180: the page loaded [X]; the wall added Y since. Apply.
  let ctx = load(['saveWatchlist'], 'let wlOwn=[];');
  run(ctx, '__set("wlOwn", ' + JSON.stringify([X]) + ')');
  ctx.cfg = { watchlist: [X, Y] };
  ctx.rows = [wlRow(X)];
  await run(ctx, 'saveWatchlist(null)');
  const p = posted(ctx) || [];
  is(p.map(w => w.id).sort(), [1, 2], 'B179: an item added elsewhere survives an Apply');
  const x = p.find(w => w.id === 1) || {};
  is([x.min_age, x.max_age, x.enabled], ['2h', '10d', false], 'B180: fields the editor has no control for are kept');
  is(x.year, undefined, 'B180: a TV row carries no year');

  // Negative control on the merge: X deleted on this page stays deleted.
  ctx = load(['saveWatchlist'], 'let wlOwn=[];');
  run(ctx, '__set("wlOwn", ' + JSON.stringify([X]) + ')');
  ctx.cfg = { watchlist: [X, Y] };
  ctx.rows = [];
  await run(ctx, 'saveWatchlist(null)');
  is((posted(ctx) || []).map(w => w.id), [2], 'B179: a row removed here is not resurrected');

  // A refused re-read refuses the save rather than reading as "no watchlist".
  ctx = load(['saveWatchlist'], 'let wlOwn=[];');
  run(ctx, '__set("wlOwn", ' + JSON.stringify([X]) + ')');
  ctx.cfg = null;
  ctx.rows = [wlRow(X)];
  try { await run(ctx, 'saveWatchlist(null)'); } catch (e) {}
  is(posted(ctx), null, 'B179: a refused re-read writes nothing');
}

const SRV = h => ({ host: h + '.example', port: 563, username: 'u' });
const A = SRV('a'), B = SRV('b'), C = SRV('c');
const SRV_FNS = ['srvKey', 'srvIndexOf', 'srvHostDiffers', 'applyConns', 'sortServersBySpeed',
  'srvNowIndex', 'srvNowRecord', 'delServer', '_testSrv', 'testServer', 'measureCarry',
  'blockRefilled', 'runLadder'];

async function applyCase() {
  // B181: tested at [A,B,C]; the list is [C,B,A] now. Apply A's result.
  const ctx = load(SRV_FNS, 'var window={};');
  ctx.cfg = { servers: [C, B, A] };
  const kA = run(ctx, 'srvKey(' + JSON.stringify(A) + ')');
  await run(ctx, `applyConns(${JSON.stringify(kA)},20,null)`);
  const save = ctx.calls.find(c => c[0] === 'server_save');
  is(save ? [save[1].index, save[1].server.host] : null, [2, 'a.example'],
    'B181: apply lands on the server that was measured, at its index now');
}

async function sortCase() {
  // B181: sort twice. The second click must be a no-op permutation.
  const ctx = load(SRV_FNS, 'var window={};');
  const keys = run(ctx, `[${[A, B, C].map(s => 'srvKey(' + JSON.stringify(s) + ')').join(',')}]`);
  run(ctx, `window._ladderAll=[{idx:0,key:${JSON.stringify(keys[0])},peak:1},{idx:1,key:${JSON.stringify(keys[1])},peak:2},{idx:2,key:${JSON.stringify(keys[2])},peak:3}]`);
  ctx.cfg = { servers: [A, B, C] };
  await run(ctx, 'sortServersBySpeed(null)');
  ctx.cfg = { servers: [C, B, A] };
  await run(ctx, 'sortServersBySpeed(null)');
  is(ctx.calls.filter(c => c[0] === 'server_reorder').map(c => c[1].order), [[2, 1, 0], [0, 1, 2]],
    'B181: a second sort maps by identity, not by the stale indexes');
}

async function removeCase() {
  // B183: rows drawn as [A,B,C]; another window deleted A. Remove B.
  let ctx = load(SRV_FNS, 'let srvList=[], srvDrawn=[];');
  run(ctx, `__set("srvList", ${JSON.stringify([A, B, C])}); __set("srvDrawn", ${JSON.stringify([A, B, C])});`);
  ctx.cfg = { servers: [B, C] };
  await run(ctx, 'delServer(1,null)');
  is(ctx.calls.filter(c => c[0] === 'server_delete').map(c => c[1]), ['&value=0'],
    'B183: Remove deletes the server the row showed, at its index now');

  // ...and when that server is gone too, nothing is deleted.
  ctx = load(SRV_FNS, 'let srvList=[], srvDrawn=[];');
  run(ctx, `__set("srvList", ${JSON.stringify([A, B, C])}); __set("srvDrawn", ${JSON.stringify([A, B, C])});`);
  ctx.cfg = { servers: [C] };
  await run(ctx, 'delServer(1,null)');
  is(ctx.calls.filter(c => c[0] === 'server_delete').length, 0, 'B183: a vanished server is not substituted');

  // Two identical entries (the daemon accepts a duplicate host+port+
  // account): Remove on the second row must still delete one of them, not
  // refuse forever because the key names two servers.
  ctx = load(SRV_FNS, 'let srvList=[], srvDrawn=[];');
  run(ctx, `__set("srvList", ${JSON.stringify([A, B, B])}); __set("srvDrawn", ${JSON.stringify([A, B, B])});`);
  ctx.cfg = { servers: [A, B, B] };
  await run(ctx, 'delServer(2,null)');
  is(ctx.calls.filter(c => c[0] === 'server_delete').map(c => c[1]), ['&value=2'],
    'B183: a duplicate server can still be removed');
}

async function neonServerCases() {
  // N-API-03: rows drawn as [A,B,C]; another window deleted A. Test row 1 (B).
  let ctx = load(SRV_FNS, 'let srvList=[], srvDrawn=[], srvEditIdx=-1, srvEditKey="";');
  run(ctx, `__set("srvList", ${JSON.stringify([A, B, C])}); __set("srvDrawn", ${JSON.stringify([A, B, C])});`);
  ctx.cfg = { servers: [B, C] };
  await run(ctx, '_testSrv(1,false)');
  let t1 = ctx.calls.find(c => c[0] === 'server_test');
  is(t1 ? [t1[1].index, t1[1].server.host] : null, [0, 'b.example'],
    'N-API-03: a row Test borrows the password of the server it shows');
  ctx.calls.length = 0;
  ctx.cfg = { servers: [A, C] };
  await run(ctx, '_testSrv(1,false)');
  is(ctx.calls.filter(c => c[0] === 'server_test').length, 0,
    'N-API-03: a vanished row is not tested against a substitute');

  // The editor's Test and Measure, opened on B at index 1; A was deleted.
  const form = () => {
    for (const [id, v] of [['sv_host', 'b.example'], ['sv_port', '563'], ['sv_user', 'u']]) ctx.document.getElementById(id).value = v;
  };
  ctx = load(SRV_FNS.concat(['srvFormData', 'intOrBlank', 'carryOffNote']),
    'let srvList=[], srvDrawn=[], srvEditIdx=-1, srvEditKey="";');
  ctx.carryText = () => '';
  form();
  run(ctx, `__set("srvEditIdx", 1); __set("srvEditKey", srvKey(${JSON.stringify(B)}));`);
  ctx.cfg = { servers: [B, C] };
  await run(ctx, 'testServer(null)');
  t1 = ctx.calls.find(c => c[0] === 'server_test');
  is(t1 ? t1[1].index : null, 0, 'N-API-03: the editor Test resolves its server');
  await run(ctx, 'measureCarry(null,false)');
  const c1 = ctx.calls.find(c => c[0] === 'server_carry');
  is(c1 ? c1[1].index : null, 0, 'N-API-03: Measure resolves its server');
  // A brand-new server (-1) is still tested, with no resolve.
  ctx.calls.length = 0;
  run(ctx, '__set("srvEditIdx", -1); __set("srvEditKey", "");');
  await run(ctx, 'testServer(null)');
  t1 = ctx.calls.find(c => c[0] === 'server_test');
  is(t1 ? t1[1].index : null, -1, 'N-API-03: an unsaved server is still testable');
  is(ctx.calls.some(c => c[0] === 'get_config'), false, 'N-API-03: and needs no resolve');

  // Block refilled: two accounts on one host, reordered elsewhere.
  const P = { host: 'blk.example', port: 563, username: 'acctA', block_account: true };
  const Q = { host: 'blk.example', port: 563, username: 'acctB', block_account: true };
  ctx = load(SRV_FNS, 'let srvList=[], srvDrawn=[], srvEditIdx=-1, srvEditKey="";');
  run(ctx, `__set("srvList", ${JSON.stringify([P, Q])}); __set("srvDrawn", ${JSON.stringify([P, Q])});`);
  run(ctx, `__set("srvEditIdx", 1); __set("srvEditKey", srvKey(${JSON.stringify(Q)}));`);
  ctx.cfg = { servers: [Q, P] };
  await run(ctx, 'blockRefilled(null)');
  const br = ctx.calls.find(c => c[0] === 'server_block_refilled');
  is(br ? br[1] : null, '&value=blk.example&index=0', 'N-API-03: the refill zeroes the account the editor shows');

  // Ladder: drawn [U(unlimited), P(paid)]; another window deleted U, so P
  // now sits at 0. The <select> still says U at 0: nothing must run on P.
  const U = { host: 'unl.example', port: 563, username: 'u' };
  ctx = load(SRV_FNS.concat(['startLadderLive', 'stopLadderLive']), 'let srvList=[];');
  run(ctx, `__set("srvList", ${JSON.stringify([U, P])});`);
  const sel = ctx.document.getElementById('ladderSrv');
  sel.value = '0';
  sel.options = [{ dataset: { key: run(ctx, 'srvKey(' + JSON.stringify(U) + ')') }, textContent: 'unl.example' }];
  sel.selectedIndex = 0;
  ctx.cfg = { servers: [P] };
  await run(ctx, 'runLadder(null)');
  is(ctx.calls.filter(c => c[0] === 'connladder').length, 0, 'N-API-03: a vanished ladder server is not substituted');
  // ...and when the paid account is the one named, the confirm reads its CURRENT record.
  let asked = 0;
  ctx = load(SRV_FNS.concat(['startLadderLive', 'stopLadderLive']), 'let srvList=[];');
  ctx.confirm = () => { asked++; return false; };
  run(ctx, `__set("srvList", ${JSON.stringify([U, { ...P, block_account: false }])});`);
  const sel2 = ctx.document.getElementById('ladderSrv');
  sel2.value = '1';
  sel2.options = [{}, { dataset: { key: run(ctx, 'srvKey(' + JSON.stringify(P) + ')') }, textContent: 'blk.example' }];
  sel2.selectedIndex = 1;
  ctx.cfg = { servers: [P] };
  await run(ctx, 'runLadder(null)');
  is([asked, ctx.calls.filter(c => c[0] === 'connladder').length], [1, 0],
    'N-API-03: the paid-block confirm judges the server the test would dial');
}

async function passwordCases() {
  // B187: a speed-limit ask is open; two jobs then want a password.
  const ctx = load(['askText', 'askSettle', 'askOk', 'unlockJob', 'pwAskDrain'],
    'let askCtx=null; const pwAskQueue=[]; let lastQ={slots:[{nzo_id:"A",password_needed:true},{nzo_id:"B",password_needed:true}]};');
  const box = ctx.document.getElementById('asktext');
  const label = () => box.children.map(c => c.textContent).join('\n');
  let speed = 'pending';
  run(ctx, 'askText({text:"Speed limit:"})').then(v => { speed = v; });
  run(ctx, 'pwAskQueue.push({id:"A",name:"Alpha"},{id:"B",name:"Bravo"}); pwAskDrain()');
  await tick();
  is(speed, 'pending', 'B187: an automatic ask does not take over an open dialog');
  ctx.document.getElementById('askin').value = '5M';
  run(ctx, 'askOk()');
  await tick();
  is(speed, '5M', 'B187: the dialog that was up answers with what was typed');
  box.children = [];
  run(ctx, 'pwAskDrain()');
  await tick();
  is(/Alpha/.test(label()), true, 'B187: the ask names its job');
  box.children = [];
  ctx.document.getElementById('askin').value = 'pwA';
  run(ctx, 'askOk()');
  await tick(); await tick();
  const sets = ctx.calls.filter(c => c[0] === 'set_password').map(c => c[1].value);
  is(sets, ['A'], 'B187: the first password goes to the first job');
  is(/Bravo/.test(label()), true, 'B187: the second job is asked next, by name');
}

async function probeCases() {
  // B188: one failed request, then a working one 7 s later.
  const ctx = load(['probeFetch', 'probeUnsettled', 'probeBody'], 'const PROBE={}; let key="";');
  let now = 1000, answers = [];
  ctx.performance = { now: () => now };
  ctx.authHeaders = () => ({});
  ctx.pvBlock = () => '';
  ctx.probeLang = c => c; ctx.probeDur = () => '';
  ctx.fetch = () => { const a = answers.shift(); return a instanceof Error ? Promise.reject(a) : Promise.resolve(a); };
  const resp = (status, body) => ({ status, ok: status < 400,
    json: () => typeof body === 'string' ? Promise.reject(new SyntaxError('not json')) : Promise.resolve(body) });
  answers = [new Error('offline'), resp(200, { media: { container: 'mkv' } })];
  run(ctx, 'probeFetch("j1")'); await tick();
  now += 7000;
  run(ctx, 'probeFetch("j1")'); await tick();
  is(await run(ctx, '((PROBE.j1||{}).j||{}).media'), { container: 'mkv' },
    'B188: a request that never got an answer is asked again');

  // A proxy's 502 page is transient too...
  answers = [resp(502, '<html>bad gateway</html>'), resp(200, { media: { container: 'mp4' } })];
  run(ctx, 'probeFetch("j2")'); await tick();
  now += 7000;
  run(ctx, 'probeFetch("j2")'); await tick();
  is(await run(ctx, '((PROBE.j2||{}).j||{}).media'), { container: 'mp4' }, 'B188: a non-JSON 5xx is asked again');

  // ...but a refusal stays settled: no second request.
  answers = [resp(404, { error: 'no playable file on disk' }), resp(200, { media: { container: 'mkv' } })];
  run(ctx, 'probeFetch("j3")'); await tick();
  now += 7000;
  run(ctx, 'probeFetch("j3")'); await tick();
  is(answers.length, 1, 'B188: a 404 refusal is settled and not re-fetched');
  answers = [resp(401, 'API Key Required'), resp(200, { media: { container: 'mkv' } })];
  run(ctx, 'probeFetch("j4")'); await tick();
  now += 7000;
  run(ctx, 'probeFetch("j4")'); await tick();
  is(answers.length, 1, 'B188: a plaintext 401 stays settled');
}

(async () => {
  for (const f of [watchlistCases, applyCase, sortCase, removeCase, neonServerCases, passwordCases, probeCases]) {
    try { await f(); } catch (e) { failed++; console.error(`FAIL ${f.name} threw: ${e.message}`); }
  }
  if (failed) { console.error(`${failed} failure(s) over ${ran} checks run`); process.exit(1); }
  console.log(`stale_list_test: ${ran} checks passed`);
})();
