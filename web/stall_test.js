// stallMsg: the progress bar's one message for a download that is not
// moving. Lifted from web/dashboard.html, like eta_test.js.
//
// What it pins: a daemon-named cause (server down / full / refused) is
// always the message and always a warning; a job that received bytes and
// stopped says "Stalled"; a job that never received any says "Waiting for
// first data" and only turns into a warning after STALL_WARN_SECS; and a
// row jobEta does not call stalled (still connecting, or moving) has no
// stall message at all.
const assert = require('assert');
const fs = require('fs');

const page = fs.readFileSync(__dirname + '/dashboard.html', 'utf8');
function lift(name) {
  const at = page.indexOf('function ' + name + '(');
  if (at < 0) throw new Error('no function ' + name);
  let i = page.indexOf('{', at), depth = 0;
  for (let j = i; j < page.length; j++) {
    if (page[j] === '{') depth++;
    else if (page[j] === '}' && --depth === 0) return page.slice(at, j + 1);
  }
  throw new Error('unbalanced ' + name);
}
const m = page.match(/const STALL_WARN_SECS=(\d+);/);
assert(m, 'STALL_WARN_SECS is defined');
const t = (k, d, v) => d.replace(/\{(\w+)\}/g, (_, n) => v[n]);
const fmtEta = s => s + 's';
const actLine = s => 'cause:' + s.activity;
const stallMsg = new Function('t', 'fmtEta', 'actLine',
  'const STALL_WARN_SECS=' + m[1] + ';return (' + lift('stallMsg') + ')')(t, fmtEta, actLine);

const D = { status: 'Downloading', mb: '100', mbleft: '100' };
const is = (a, b, msg) => assert.deepStrictEqual(a, b, msg);

is(stallMsg({ ...D, activity: 'server_refused' }, 'stalled'),
  { warn: true, text: 'cause:server_refused' }, 'a named cause is the message');
is(stallMsg({ ...D, activity: 'server_capacity' }, 'unknown'),
  { warn: true, text: 'cause:server_capacity' }, '...whatever jobEta said');
is(stallMsg({ ...D, mbleft: '80', activity: 'waiting', activity_secs: 58 }, 'stalled'),
  { warn: true, text: 'Stalled · no data for 58s' }, 'bytes then nothing is a stall');
is(stallMsg({ ...D, activity: 'waiting', activity_secs: 5 }, 'stalled'),
  { warn: false, text: 'Waiting for first data · 5s' }, 'a fresh zero-byte job is neutral');
is(stallMsg({ ...D, activity: 'waiting', activity_secs: 58 }, 'stalled').warn,
  true, '...and turns amber past the threshold');
is(stallMsg({ ...D, activity: 'fetching' }, 'stalled'),
  { warn: false, text: 'Waiting for first data' }, 'no seconds, no duration');
is(stallMsg({ ...D, activity: 'connecting' }, 'unknown'), null, 'connecting is not a stall');
is(stallMsg({ ...D, activity: 'fetching' }, 'eta'), null, 'a moving job has no message');
is(stallMsg({ ...D, status: 'Queued', activity: 'server_refused' }, 'stalled'), null, 'only downloading rows');
console.log('stall_test: ok');
