// Unit tests for clean release title formatting (`node web/cleantitle_test.js`).
//
// Lifted straight out of web/dashboard.html, same pattern as
// web/pipe_test.js so the test exercises the exact code that ships.
const fs = require('fs');

const page = fs.readFileSync(__dirname + '/dashboard.html', 'utf8');

function lift(name) {
  const at = page.indexOf('function ' + name + '(');
  if (at < 0) throw new Error('no function ' + name + ' in dashboard.html');
  const i = page.indexOf('{', at);
  let depth = 0, end = -1;
  for (let j = i; j < page.length; j++) {
    if (page[j] === '{') depth++;
    else if (page[j] === '}' && --depth === 0) { end = j + 1; break; }
  }
  if (end < 0) throw new Error('unbalanced body for ' + name);
  return page.slice(at, end);
}

const cleanTitle = new Function('return (' + lift('cleanTitle') + ')')();

let failed = 0;
function is(raw, want) {
  const got = cleanTitle(raw);
  if (got === want) return;
  failed++;
  console.error(`FAIL ${raw}\n  expected ${JSON.stringify(want)}\n  got      ${JSON.stringify(got)}`);
}

is('Oppenheimer (2023) (2160p MA WEB-DL Hybrid H265 DV HDR DDP 5.1 English - HONE)', 'Oppenheimer (2023)');
is('Dune.Part.Three.2026.2160p.WEB-DL.DDP5.1.Atmos.H.265-FLUX', 'Dune Part Three (2026)');
is('Ben-Hur.1959.MULTI.2160p.WEB.H265-LOST', 'Ben-Hur (1959)');
is('Blade.Runner.2049.2017.2160p.UHD.BluRay.x265', 'Blade Runner 2049 (2017)');
is('2001.A.Space.Odyssey.1968.2160p.UHD.BluRay', '2001 A Space Odyssey (1968)');
is('1917.2019.2160p.UHD.BluRay.REMUX', '1917 (2019)');
is('Severance.S03E04.1080p.WEB-DL.DDP5.1.H.264-NTb', 'Severance \u00b7 S03E04');
is('Doctor.Who.2023.S01E01.1080p.WEB-DL', 'Doctor Who (2023) \u00b7 S01E01');
is('Severance.S03.2160p.WEB-DL-FLUX', 'Severance \u00b7 S03');
is('The.Daily.Show.2026.05.14.1080p.WEB', 'The Daily Show \u00b7 2026-05-14');
is('Old.Movie.1999.720p.BluRay.x264-OLD.nzb', 'Old Movie (1999)');
is('8a7f2c1b9e4d3a0f', '8a7f2c1b9e4d3a0f');

if (failed) { console.error(`${failed} failed`); process.exit(1); }
console.log('cleantitle_test: ok');
