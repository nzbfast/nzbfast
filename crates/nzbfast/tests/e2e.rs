//! End-to-end chaos suite (design: M4): the real `nzbfast` binary against
//! in-process mock NNTP servers, exercising the full pipeline - pipelined
//! pool, cross-server routing, live PAR2 verification, exact-fit repair,
//! store-mode direct extraction - under injected failures.
//!
//! PAR2 sets are created with the local `par2` binary (par2cmdline);
//! tests needing repair skip gracefully when it's absent.

mod scratch;

// The one non-repeating payload generator, shared with the `daemon`
// binary (sibling dir, the `harness`/`scratch` pattern). Reach for it
// rather than writing an eighth private copy - its header says why,
// and `payload` below says when a fixture needs it.
mod payloads;

// The ONE place this binary (and `daemon` and `leak_soak`) builds RAR
// fixtures through the engine's writer, named by SHAPE so the engine
// swap is one file rather than every test site. Sibling dir, the
// `payloads`/`harness` pattern.
mod rarfixtures;
use rarfixtures::Member;

// The forward guard on the trap `payloads` exists to escape: a repair
// that completed having rebuilt nothing from parity. e2e-only, unlike
// its three bare-named siblings, because `run_get_win` and `Fixture`
// are.
mod adoptguard;

// The shared daemon launcher. `e2e_qprog` is the only child that needs
// it - every other suite here drives the `get` CLI, which has no queue.
mod harness;

// The one `get` command spelling and the KILLABLE child the crash rows
// need (`run_get_spawn`). A sibling dir that makes this file SHORTER
// than it was without it - the dial constants and the `Command` builder
// went with it - which is the trade the size-gate baseline note asks
// for before a new top-level module.
mod e2e_getrun;
pub use e2e_getrun::{GET_CONNS, GET_WINDOW, GetRun, run_get_spawn, run_get_spawn_sub};

// §123 chip-6 surfaces (bytes-skew and friends) - a sibling-dir child
// so this file stays inside its size-gate baseline.
mod e2e_chaserepair;
mod e2e_chaseresume;
mod e2e_chip6;
// The non-RAR containers at the TOP level - a 7z or zip posted as the
// release itself, clean, split, over the cap, damaged and encrypted
// (sibling dir, size gate).
mod e2e_containers;
mod e2e_drop;
// A dead post that stalls before any article is unanimously refused
// (sibling dir, size gate).
mod e2e_deadstall;
// The one-pass writer's write-coalescing window, ARMED - the coverage
// that went with `COALESCE_CAP_DEFAULT` going back to 0 on 17 Sep 2026
// (sibling dir, size gate; its header carries the two round-44 defects
// these legs stand over).
mod e2e_wstage;
// Zero-length FileDescs (VIDEO_TS placeholders) - case 3 of the no-RAR
// deobfuscation family (sibling dir, size gate).
mod e2e_emptydesc;
// G2 + item 15 (TODO 358): never Completed over a packed main payload,
// and a packed extra named rather than failed (sibling dir, size gate).
mod e2e_faults;
mod e2e_g2;
mod e2e_holdstrace;
mod e2e_integrity;
// X5-24 (30 Aug 2026 ruling): the RESIDUAL half of the late-set pass -
// whether a recovery set the stream never activated may KEEP a member
// it rebuilt from parity alone (sibling dir, size gate). The other half
// of the same row is `e2e_residual`.
mod e2e_lateset;
// G1 (TODO 358): store sets with volumes bigger than a tight
// --mem-limit, completing out of order, both routes (sibling dir).
mod e2e_ladder;
// TODO 311: a post that ships one recovery set PER FILE (GH #63) -
// sibling dir, size gate.
mod e2e_multiset;
// The no-RAR deobfuscation matrix rows (bare files, real names only in
// the PAR2 FileDescs) - sibling dir, size gate. Rows recorded in
// research/NORAR-DEOBF-MATRIX-2026-08-29.md.
mod e2e_norar;
mod e2e_norar3;
mod e2e_norarpar2;
mod e2e_pathidentity;
// The checksum-sidecar DIALECT rows (M4-35/M4-36) - split out of
// e2e_norar when two lanes' growth crossed its size-gate ceiling.
mod e2e_norarsfv;
// Round A of the 26 Aug 2026 recovery research: the queue-progress axis
// on the fault matrix above - a broken post at the HEAD of a real
// daemon queue, with healthy jobs behind it (sibling dir, size gate).
mod e2e_qprog;
mod e2e_relpath;
// TODO 358 item 6: a destination that refuses writes halts the job with
// a verdict naming the refusal (sibling dir, size gate).
mod e2e_refused;
mod e2e_repair;
// X5-24 (30 Aug 2026 ruling): residual assignment after a TOTAL loss -
// the one file a fully obfuscated post lost whole, against the one
// recovery set nothing claimed (sibling dir, size gate).
mod e2e_residual;
mod e2e_resume;
mod e2e_sample;
// A post whose PAR2 files do not announce themselves: the sniffed
// recovery set, its adoption scan and its resume half, plus the
// payload that only looks like PAR2 (sibling dir, size gate).
mod e2e_sniffedpar2;
mod e2e_split;
mod e2e_tar;
mod e2e_vouch;
mod e2e_wave5_cost;
// yEnc encryption, both Tensai75 draft standards (NZBFAST_YENC_CRYPT=1):
// our own encoder halves post body-, control- and combined-encrypted
// fixtures, the real get path decrypts while assembling - sibling dir,
// size gate. Design memo + declared conventions:
// research/YENC-ENCRYPTION-DESIGN-2026-08-31.md.
mod e2e_yencrypt;
mod e2e_zipsplit;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use adoptguard::refuse_a_solve_that_solved_nothing;
use nzbkit::mock::{Chaos, MockServer, make_file_articles};
use nzbkit::rar::fixtures;

/// The suite's everyday filler. **It is one periodic sequence, and two
/// seeds are the SAME sequence shifted** - so a fixture that damages it
/// and then reaches the repair engine's adoption scan can green without
/// its recovery data ever being read.
///
/// Measured exactly (30 Aug 2026,
/// `research/E2E-PARITY-BUDGET-CENSUS-2026-08-30.md`): the byte at `i`
/// is `37i + seed + (i >> 9)` mod 256, and `37 * 512 == 0` mod 256, so
/// `payload(_, s + d)[i] == payload(_, s)[i + 512 * d]` for every `i`,
/// with no exceptions. Two consequences to hold in mind before using
/// this in a fixture with damage:
///  * SELF-PERIOD 131,072 (`d = 256`). Any file over 128 KiB carries
///    every block of its first `len - 131072` bytes a second time, so
///    the sliding scan can heal a hole out of the same file.
///  * CROSS-SEED. Two files `d` seeds apart share `len - 512 * d` bytes
///    verbatim - 99.7% for adjacent seeds at 180 KB.
///
/// Fine wherever nothing is damaged, and fine where the damage is well
/// inside the posted parity. Where a fixture's verdict turns on WHICH
/// mechanism healed it, or on damage the parity cannot cover, use
/// `payloads::unique_payload` instead - the sibling module both this
/// binary and `daemon` reach, whose header carries the measurement and
/// the seven private copies it replaced. Do NOT change this function:
/// 150-odd fixtures' PAR2 sets and MD5s are built on its bytes.
///
/// **NO SOURCE GATE HOLDS THIS, and that is a decision rather than an
/// oversight** (31 Aug 2026, follow-up 13c.1;
/// `research/PAYLOAD-TRAP-GATE-DECISION-2026-08-31.md` has the
/// measurement). Three screens were measured over the whole test tree:
/// a call to this plus a damage field is 59 tests, plus `add_par2` is
/// 22, plus a file at or over the 131,072-byte period is 17 - against a
/// defect population the census swept to ZERO, so even the sharpest is
/// 17 waivers and nothing enforced. Replayed over the tree where the
/// class was live it is 20 hits for 3 of the 4 real defects: the fourth
/// damaged its bytes by patching the wire directly rather than through
/// a `Chaos` field, and no screen keyed on how a fixture spells damage
/// can see it. What separates a defect from a sound fixture here is
/// what the fixture ASSERTS, which no scanner reads.
///
/// The guard that DOES hold it is
/// [`adoptguard::refuse_a_solve_that_solved_nothing`], which fires on
/// the mechanism - a repair that completed having rebuilt nothing from
/// parity - and so has no proxy to be wrong about.
fn payload(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| {
            (i as u8)
                .wrapping_mul(37)
                .wrapping_add(seed)
                .wrapping_add((i >> 9) as u8)
        })
        .collect()
}

struct Fixture {
    dir: PathBuf,
    articles: HashMap<String, Vec<u8>>,
    /// (filename, segments (id, bytes, number))
    nzb_files: Vec<(String, Vec<(String, u64, u32)>)>,
    /// Unix timestamp written to every `<file date>` (0 = undated,
    /// which the client treats as fresh). Retention tests backdate it.
    date: i64,
    /// Removes `dir` when the fixture drops, pass or fail.
    _scratch: scratch::ScratchDir,
}

impl Fixture {
    fn new(tag: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!("nzbfast-e2e-{tag}-{}", std::process::id()));
        let guard = scratch::ScratchDir::attach(&dir);
        Fixture {
            dir,
            articles: HashMap::new(),
            nzb_files: Vec::new(),
            date: 0,
            _scratch: guard,
        }
    }

    /// Add a file to the release: written to disk (for par2 create) and
    /// split into yEnc articles.
    fn add_file(&mut self, name: &str, data: &[u8], art_size: usize) {
        std::fs::write(self.dir.join(name), data).unwrap();
        let tag = format!("{}-{}", name.replace('.', "_"), self.nzb_files.len());
        let segs = make_file_articles(name, data, art_size, &tag, &mut self.articles);
        self.nzb_files.push((name.to_string(), segs));
    }

    /// A post whose `=ybegin size` LIES: one self-consistent part
    /// covering `data`, but a declared total of `declared` bytes. Real
    /// posters do misstate totals, so the decoder deliberately does not
    /// reject on it - the job must still not call the result complete.
    fn add_file_declaring(&mut self, name: &str, data: &[u8], declared: u64) {
        let tag = format!("{}-{}", name.replace('.', "_"), self.nzb_files.len());
        let article = nzbkit::yenc::encode(name, declared, Some((1, 1)), 1, data);
        let id = format!("{tag}-1@mock");
        self.articles.insert(format!("<{id}>"), article.clone());
        self.nzb_files
            .push((name.to_string(), vec![(id, article.len() as u64, 1)]));
    }

    /// `add_file` with the NZB subject decoupled from the yEnc-declared
    /// name (the obfuscated norm: garbage subjects, real yEnc names).
    /// The data lands on disk under the REAL name, so `add_par2` covers
    /// the names the poster's PAR2 set would.
    fn add_file_obfuscated(
        &mut self,
        subject: &str,
        yenc_name: &str,
        data: &[u8],
        art_size: usize,
    ) {
        std::fs::write(self.dir.join(yenc_name), data).unwrap();
        let tag = format!("{}-{}", subject.replace('.', "_"), self.nzb_files.len());
        let segs = make_file_articles(yenc_name, data, art_size, &tag, &mut self.articles);
        self.nzb_files.push((subject.to_string(), segs));
    }

    /// The shape where the PAR2 set and the post disagree about the name:
    /// the file is written to disk (and so covered by `add_par2*`) under
    /// its REAL name, while the articles declare an obfuscated one.
    ///
    /// The download therefore lands as the hash, nothing but a content
    /// match can tie it to the FileDesc name, and the repair writes the
    /// real name out as a SECOND file - which is what issue #9 was
    /// actually reporting. `add_file_obfuscated` cannot express this: it
    /// posts under the same name it writes, so source and target are one
    /// file and no duplicate can exist.
    fn add_file_renamed_by_par2(
        &mut self,
        real_name: &str,
        posted_name: &str,
        data: &[u8],
        art_size: usize,
    ) {
        // A tree FileDesc name ("VIDEO_TS/VTS_01_1.VOB") stages into a
        // subdirectory, so par2 create records the path - the
        // relpath-preserve fixtures lean on this; flat names see no
        // change.
        if let Some(parent) = std::path::Path::new(real_name).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(self.dir.join(parent)).unwrap();
        }
        std::fs::write(self.dir.join(real_name), data).unwrap();
        let tag = format!("{}-{}", posted_name.replace('.', "_"), self.nzb_files.len());
        let segs = make_file_articles(posted_name, data, art_size, &tag, &mut self.articles);
        self.nzb_files.push((posted_name.to_string(), segs));
    }

    /// Run `par2 create` over the named files and add the resulting .par2
    /// outputs as articles too. Returns false if par2 isn't available.
    fn add_par2(&mut self, redundancy: u32, files: &[&str], art_size: usize) -> bool {
        self.add_par2_opts(redundancy, None, files, art_size)
    }

    /// add_par2 with an explicit PAR2 block size (memory-budget tests use
    /// blocks far larger than articles to force partial-buffer pressure).
    fn add_par2_opts(
        &mut self,
        redundancy: u32,
        block_size: Option<u64>,
        files: &[&str],
        art_size: usize,
    ) -> bool {
        let mut cmd = Command::new("par2");
        cmd.arg("create");
        if let Some(bs) = block_size {
            cmd.arg(format!("-s{bs}"));
        }
        let st = cmd
            .arg(format!("-r{redundancy}"))
            .arg("-q")
            .arg("testset")
            .args(files)
            .current_dir(&self.dir)
            .status();
        match st {
            Ok(s) if s.success() => {}
            _ => return false,
        }
        let mut par2s: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .unwrap()
            .filter_map(|e| {
                let p = e.unwrap().path();
                (p.extension().is_some_and(|x| x == "par2")).then_some(p)
            })
            .collect();
        par2s.sort();
        for p in par2s {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            let data = std::fs::read(&p).unwrap();
            let tag = format!("{}-{}", name.replace('.', "_"), self.nzb_files.len());
            let segs = make_file_articles(&name, &data, art_size, &tag, &mut self.articles);
            self.nzb_files.push((name, segs));
            std::fs::remove_file(&p).unwrap();
        }
        true
    }

    /// `add_par2`, but the recovery set is posted the way an obfuscated
    /// poster posts it: hash subjects AND hash yEnc names, so nothing
    /// reaching the client - NZB subject or on-disk filename - carries a
    /// `.par2` anywhere. Issue #9's shape exactly.
    fn add_par2_obfuscated(&mut self, redundancy: u32, files: &[&str], art_size: usize) -> bool {
        let st = Command::new("par2")
            .arg("create")
            .arg(format!("-r{redundancy}"))
            .arg("-q")
            .arg("testset")
            .args(files)
            .current_dir(&self.dir)
            .status();
        match st {
            Ok(s) if s.success() => {}
            _ => return false,
        }
        let mut par2s: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .unwrap()
            .filter_map(|e| {
                let p = e.unwrap().path();
                (p.extension().is_some_and(|x| x == "par2")).then_some(p)
            })
            .collect();
        par2s.sort();
        for (i, p) in par2s.iter().enumerate() {
            let data = std::fs::read(p).unwrap();
            let hash = format!("Qk7{i:02}zXm9rTb");
            let tag = format!("obf-par2-{i}");
            let segs = make_file_articles(&hash, &data, art_size, &tag, &mut self.articles);
            self.nzb_files.push((hash, segs));
            std::fs::remove_file(p).unwrap();
        }
        true
    }

    fn write_nzb(&self) -> PathBuf {
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
        );
        for (name, segs) in &self.nzb_files {
            xml.push_str(&format!(
                "  <file poster=\"e2e@test\" date=\"{}\" subject=\"&quot;{name}&quot; yEnc (1/{})\">\n    <groups><group>mock.group</group></groups>\n    <segments>\n",
                self.date,
                segs.len()
            ));
            for (id, bytes, num) in segs {
                xml.push_str(&format!(
                    "      <segment bytes=\"{bytes}\" number=\"{num}\">{id}</segment>\n"
                ));
            }
            xml.push_str("    </segments>\n  </file>\n");
        }
        xml.push_str("</nzb>\n");
        let path = self.dir.join("test.nzb");
        std::fs::write(&path, xml).unwrap();
        path
    }

    fn write_config(&self, servers: &[&MockServer]) -> PathBuf {
        let with_retention: Vec<(&MockServer, u32)> = servers.iter().map(|&s| (s, 0)).collect();
        self.write_config_retention(&with_retention)
    }

    /// Config with per-server `retention_days` (0 = unlimited).
    fn write_config_retention(&self, servers: &[(&MockServer, u32)]) -> PathBuf {
        let entries: Vec<String> = servers
            .iter()
            .map(|(s, days)| {
                format!(
                    "{{\"host\":\"{}\",\"port\":{},\"tls\":false,\"retention_days\":{days}}}",
                    s.addr.ip(),
                    s.addr.port()
                )
            })
            .collect();
        let path = self.dir.join("config.json");
        std::fs::write(&path, format!("{{\"servers\":[{}]}}", entries.join(","))).unwrap();
        path
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Whether a `rar` on PATH can CREATE an archive, not merely start.
///
/// The guard this replaced ran `rar -inul` and asked whether the process
/// started, which every `rar` answers yes to - including one that cannot
/// write. That mattered the moment there WAS such a binary: substituting
/// `rarfast` for `rar` (research/CLI-SUBSTITUTION-2026-09-03.md, finding
/// G3) put a `rar` on PATH whose `a` command refused, and this test could
/// not skip on it because the guard had already said the tool was there.
/// So the probe is the thing the test needs: build a one-file archive in
/// a scratch directory and check a file came out.
fn rar_can_create() -> bool {
    let dir = std::env::temp_dir().join(format!(
        "nzbfast-rarprobe-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let ok = std::fs::write(dir.join("probe.txt"), b"probe\n").is_ok()
        && std::process::Command::new("rar")
            .current_dir(&dir)
            .args(["a", "-y", "-m0", "-idq", "probe.rar", "probe.txt"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        && dir.join("probe.rar").is_file();
    let _ = std::fs::remove_dir_all(&dir);
    ok
}

fn have_par2() -> bool {
    let ok = Command::new("par2")
        .arg("-V")
        .output()
        .is_ok_and(|o| o.status.success());
    // CI installs par2 on purpose (see pr-check.yml, both legs), so there a
    // missing one is a broken job, not a reason to quietly cover less. Every
    // caller of this SKIPS when it is false, which is exactly the shape that
    // reads as a green run with silently reduced coverage - the failure mode
    // this whole Windows pass kept turning up.
    assert!(
        ok || std::env::var_os("NZBFAST_REQUIRE_PAR2").is_none(),
        "NZBFAST_REQUIRE_PAR2 is set but `par2 -V` does not run - the PAR2 tests \
         would have skipped and the run would have looked green"
    );
    ok
}

/// Message-id prefixes of every obfuscated recovery volume the run
/// elected bootstrap, read back out of the banners it printed.
///
/// A bootstrap legitimately downloads - its articles are promoted to the
/// front so the set activates early - so its bodies are never evidence
/// that deferral failed. There can be MORE THAN ONE: the election
/// switches when a smaller volume sniffs while the current bootstrap is
/// still incomplete, and the demoted one may already have fetched bodies
/// off the promote. Taking only the first banner blamed a demoted volume
/// and exempted the real winner; taking every banner is what the design
/// actually allows. Volumes never elected stay strictly in scope, which
/// is where a genuine deferral leak shows up.
///
/// A log this cannot parse yields an EMPTY list, which exempts nothing
/// and so fails strict - never a silent green.
fn elected_bootstraps(log: &str) -> Vec<String> {
    let mut v: Vec<String> = log
        .lines()
        .filter(|l| l.contains("bootstrapping the PAR2 set from it"))
        .filter_map(|l| l.split_once('(')?.1.split_once(')'))
        .filter_map(|(hint, _)| hint.get(3..5)?.parse::<usize>().ok())
        .map(|i| format!("<obf-par2-{i}-"))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Run `nzbfast get` and return (stdout+stderr, success).
fn run_get(config: &Path, nzb: &Path, out: &Path, extra_env: &[(&str, &str)]) -> (String, bool) {
    run_get_args(config, nzb, out, extra_env, &[])
}

fn run_get_args(
    config: &Path,
    nzb: &Path,
    out: &Path,
    extra_env: &[(&str, &str)],
    extra_args: &[&str],
) -> (String, bool) {
    run_get_win(config, nzb, out, extra_env, extra_args, GET_WINDOW)
}

fn run_get_win(
    config: &Path,
    nzb: &Path,
    out: &Path,
    extra_env: &[(&str, &str)],
    extra_args: &[&str],
    window: u32,
) -> (String, bool) {
    let mut cmd = e2e_getrun::get_cmd(config, nzb, out, extra_env, extra_args, GET_CONNS, window);
    // `output_under_test` rather than a bare `Command::output`: cargo
    // removes and re-links the uplifted binary on every invocation, so
    // a spawn can answer NotFound for a file that is there before and
    // after - the measurement is in that function's own header, and
    // `fault_contract` is the leg that was seen failing this way.
    let child = harness::output_under_test(&mut cmd);
    // stdout and stderr are separate pipes with no shared clock - joined
    // bare this reads as one chronology and is not (measured 31 Aug 2026:
    // a PASSING run's stderr held earlier events than its stdout tail, so
    // the join ended on a failure-shaped block for a green test). Label
    // the seam; copy the comment along with the string if you copy this.
    let text = format!(
        "{}\n----- stderr (a SEPARATE stream: not in sequence with stdout above) -----\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    refuse_a_solve_that_solved_nothing(&text, out);
    (text, child.status.success())
}

/// A store-mode 3-volume RAR release of one inner file + par2 over the
/// volumes. Returns (fixture, inner file bytes, volume names).
fn rar_release(tag: &str, with_par2: bool) -> (Fixture, Vec<u8>, Vec<String>) {
    rar_release_r(tag, with_par2.then_some(20))
}

/// [`rar_release`] with the recovery percentage spelled out. The default
/// 20% covers two damaged articles; a test that damages one article in
/// EVERY volume needs more, because at this geometry (60 kB articles,
/// par2's own ~450 byte blocks) a single bad article costs ~134 blocks.
///
/// **These volumes carry NO data CRC**, and that is deliberate on both
/// sides. `fixtures::rar5_volume_n` omits it (`rar5_volume_n_crc` is the
/// variant that stamps one), so nothing downstream of the extractor
/// checksums the payload - which is why every damage-and-repair leg over
/// this fixture ends by comparing `out/movie.mkv` to `inner` byte for
/// byte rather than resting on the job's exit status. Keep that
/// assertion in any new leg: without it a repair that produced the wrong
/// bytes would still exit 0 here.
///
/// And do NOT "fix" this by switching to `rar5_volume_n_crc`. The
/// absence is load-bearing for the e2e_repair leg
/// `a_missing_external_par2_still_reaches_the_native_escalation`, which
/// pins the `nothing_done` guard in `try_rar_rr_repair_hinted` - a guard
/// whose whole job is to stop a set with neither a recovery record nor a
/// CRC being promoted into an extraction attempt over the damage.
fn rar_release_r(tag: &str, redundancy: Option<u32>) -> (Fixture, Vec<u8>, Vec<String>) {
    let mut fx = Fixture::new(tag);
    // WinRAR-true geometry: volume 0 (no volume-number field in its main
    // header) carries one byte more data than volume 1.
    let inner = payload(900_000, 7);
    let vols = fixtures::rar5_volume_set(&[
        &[("movie.mkv", 900_000, &inner[..350_001], false, true)],
        &[("movie.mkv", 900_000, &inner[350_001..700_001], true, true)],
        &[("movie.mkv", 900_000, &inner[700_001..], true, false)],
    ]);
    let names = ["r.part1.rar", "r.part2.rar", "r.part3.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    if let Some(r) = redundancy {
        assert!(fx.add_par2(r, &names, 60_000), "par2 create failed");
    }
    (fx, inner, names.iter().map(|s| s.to_string()).collect())
}

#[tokio::test(flavor = "multi_thread")]
async fn clean_store_rar_one_pass() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let (fx, inner, vol_names) = rar_release("clean", true);
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("clean download"), "no clean verdict:\n{log}");
    assert!(log.contains("extracted 1 file(s) in-stream"), "{log}");
    let extracted = std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(extracted, inner, "extracted bytes differ");
    for v in &vol_names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must not touch disk"
        );
    }
}

/// SPEC-onepass-obfuscated-store-sets Part A, acceptance 5: a uniform
/// single-file store set whose volume names are dotless hash garbage and
/// whose NZB file order is unrelated to volume order (the obfuscated-
/// remux norm - the live 143-volume case arrived effectively randomly).
/// Volume 0 is LAST in the NZB, so chain resolution can close nothing
/// until the end; the ~50 MB pile beat the 28.8 MiB holds cap of the
/// 64 MiB floor and demoted (`--mem-limit 64M`; `32M` to 31 Aug 2026 was
/// the SAME budget). The gate places each volume off its own headers.
#[tokio::test(flavor = "multi_thread")]
async fn obfuscated_uniform_store_set_one_pass_shuffled_order() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("arith-obf");
    // WinRAR-true geometry: constant volume size, so volume 0 (no
    // volume-number field in its main header) carries one byte more
    // data than the rest - the arithmetic gate validates exactly this.
    let dl = 500_000usize;
    let n_full = 99usize;
    let inner = payload((dl + 1) + (n_full - 1) * dl + 300_000, 47);
    let total = inner.len() as u64;
    let mut pos = 0usize;
    let mut vols: Vec<Vec<u8>> = (0..n_full)
        .map(|k| {
            let len = if k == 0 { dl + 1 } else { dl };
            let piece = &inner[pos..pos + len];
            pos += len;
            fixtures::rar5_volume_n_crc(
                &[(
                    "bTqmovie9m9z.mkv",
                    total,
                    piece,
                    k > 0,
                    true,
                    Some(crc32fast::hash(piece)),
                )],
                k as u64,
            )
        })
        .collect();
    vols.push(fixtures::rar5_volume_n_crc(
        &[(
            "bTqmovie9m9z.mkv",
            total,
            &inner[pos..],
            true,
            false,
            Some(crc32fast::hash(&inner)),
        )],
        n_full as u64,
    ));
    // Every volume but the last says another follows, as an archiver
    // stamps it - see `fixtures::rar5_seal_set`.
    fixtures::rar5_seal_set(&mut vols);
    let names: Vec<String> = (0..vols.len())
        .map(|k| format!("{:06x}fDakqqryd{k}", (k as u64 * 2654435761) & 0xffffff))
        .collect();
    // NZB order: seeded shuffle with volume 0 forced last.
    let mut order: Vec<usize> = (0..vols.len()).collect();
    let mut state = 0xDECAFu64;
    for i in (1..order.len()).rev() {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        order.swap(i, (state >> 33) as usize % (i + 1));
    }
    let z = order.iter().position(|&v| v == 0).unwrap();
    let last = order.len() - 1;
    order.swap(z, last);
    for &vi in &order {
        fx.add_file(&names[vi], &vols[vi], 60_000);
    }
    let par2_names: Vec<&str> = order.iter().map(|&vi| names[vi].as_str()).collect();
    assert!(fx.add_par2(10, &par2_names, 60_000), "par2 create failed");
    // Synthesized segment numbering, the fully-obfuscated norm: the NZB
    // lists each volume's segments in a scrambled order with sequential
    // numbers slapped on, so "segment 1" is NOT the offset-0 article and
    // the head prefetch (M3) cannot parse any volume's headers early -
    // each volume classifies only when its true offset-0 article arrives
    // in natural order, exactly like the live 143-volume case.
    for (fi, (name, segs)) in fx.nzb_files.iter_mut().enumerate() {
        if name.ends_with(".par2") {
            continue;
        }
        let mut st = 0xBADC0DEu64 ^ (fi as u64) << 7;
        for i in (1..segs.len()).rev() {
            st = st.wrapping_mul(6364136223846793005).wrapping_add(1);
            segs.swap(i, (st >> 33) as usize % (i + 1));
        }
        for (i, seg) in segs.iter_mut().enumerate() {
            seg.2 = i as u32 + 1;
        }
    }
    // A server that delivers at a plausible pace, not memcpy speed: the
    // decoders then keep up with arrivals, so pre-fix the unplaceable
    // spans really do pile up against the holds cap the way the live
    // 143-volume case did (at loopback speed the whole backlog drains
    // after volume 0's headers parse and nothing ever holds).
    let chaos = Chaos {
        delay_ms: 10,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get_args(&cfg, &nzb, &out, &[], &["--mem-limit", "64M"])
    })
    .await
    .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("clean download"), "no clean verdict:\n{log}");
    assert!(log.contains("extracted 1 file(s) in-stream"), "{log}");
    assert!(log.contains("one-pass"), "shape must say one-pass:\n{log}");
    assert!(!log.contains("partly on disk"), "set demoted:\n{log}");
    assert!(
        !log.contains("held-bytes cap"),
        "the pre-fix failure is back:\n{log}"
    );
    let extracted = std::fs::read(fx.dir.join("out/bTqmovie9m9z.mkv")).expect("extracted file");
    assert_eq!(extracted, inner, "extracted bytes differ");
    for n in &names {
        assert!(
            !fx.dir.join("out").join(n).exists(),
            "volume {n} must not touch disk"
        );
    }
}

/// Holds paging through the REAL `get` path: a split set whose big
/// MIDDLE volume downloads first cannot resolve any base until the head
/// volume's headers arrive - and the head's segment numbering is fully
/// scrambled, so its offset-0 sniff comes late (the rotation probe has
/// nothing to guess at on a true shuffle). The middle volume's window
/// exceeds the holds cap (--mem-limit 64M -> 28.8 MB), which used to
/// demote the whole set with "held-bytes cap"; now it pages to scratch
/// (the daemon-wired ceiling), the set extracts ONE-PASS, and the
/// scratch is gone at the end.
#[tokio::test(flavor = "multi_thread")]
async fn holds_over_the_cap_page_to_scratch_and_stay_one_pass() {
    let mut fx = Fixture::new("holds-page");
    let total_len = 6_000_000 + 36_000_000 + 5_000_000;
    let film = payload(total_len, 83);
    let vols = fixtures::rar5_volume_set(&[
        &[(
            "bigfilm.mkv",
            total_len as u64,
            &film[..6_000_000],
            false,
            true,
        )],
        &[(
            "bigfilm.mkv",
            total_len as u64,
            &film[6_000_000..42_000_000],
            true,
            true,
        )],
        &[(
            "bigfilm.mkv",
            total_len as u64,
            &film[42_000_000..],
            true,
            false,
        )],
    ]);
    // NZB order: the 36 MB middle volume FIRST, the anchors after - the
    // middle bytes are all landed before anything can place them.
    fx.add_file("x.part2.rar", &vols[1], 60_000);
    fx.add_file("x.part3.rar", &vols[2], 60_000);
    fx.add_file("x.part1.rar", &vols[0], 60_000);
    // Scramble BOTH anchor volumes' segment numbering (the fully-
    // obfuscated norm). The head's parse resolves forward, the tail's
    // anchors the backward chain - either one arriving early (the head
    // prefetch fetches every file's declared segment 1) would place the
    // middle volume before it piles. Scrambled, each anchor classifies
    // only when its true offset-0 arrives mid-stream, well after the
    // middle volume has piled past the RAM cap. Both anchors stay under
    // the ~7.2 MB per-slot unclassified spill, so neither goes Plain.
    for (name, segs) in fx.nzb_files.iter_mut() {
        if name != "x.part1.rar" && name != "x.part3.rar" {
            continue;
        }
        let mut st = 0xFEEDBEEFu64;
        for i in (1..segs.len()).rev() {
            st = st.wrapping_mul(6364136223846793005).wrapping_add(1);
            segs.swap(i, (st >> 33) as usize % (i + 1));
        }
        for (i, seg) in segs.iter_mut().enumerate() {
            seg.2 = i as u32 + 1;
        }
    }
    // Paced arrivals so the download follows ladder order: at memcpy
    // speed the head volume's offset-0 lands within the first moments
    // and the middle volume drains as it decodes - nothing ever holds
    // (the same loopback trap the obfuscated one-pass test documents).
    let chaos = Chaos {
        delay_ms: 5,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get_args(&cfg, &nzb, &out, &[], &["--mem-limit", "64M"])
    })
    .await
    .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        log.contains("paging to scratch"),
        "paging never engaged:\n{log}"
    );
    assert!(log.contains("extracted 1 file(s) in-stream"), "{log}");
    assert!(log.contains("one-pass"), "shape must say one-pass:\n{log}");
    assert!(!log.contains("partly on disk"), "set demoted:\n{log}");
    assert!(
        !log.contains("held-bytes cap"),
        "the paged set still demoted:\n{log}"
    );
    let extracted = std::fs::read(fx.dir.join("out/bigfilm.mkv")).expect("extracted file");
    assert_eq!(extracted, film, "extracted bytes differ");
    for n in ["x.part1.rar", "x.part2.rar", "x.part3.rar"] {
        assert!(
            !fx.dir.join("out").join(n).exists(),
            "volume {n} must not touch disk (one-pass)"
        );
    }
    // The scratch died with the extractor - nothing internal left over.
    let leftovers: Vec<String> = std::fs::read_dir(fx.dir.join("out"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".nzbfast-holds."))
        .collect();
    assert!(leftovers.is_empty(), "scratch left behind: {leftovers:?}");
}

/// Synthesized segment numbering that preserved posting order but
/// started mid-sequence (the rotated shape): the NZB's declared order
/// puts the yEnc offset-0 article dead LAST, so the M3 head prefetch
/// fetches a mid-file article and the slot cannot classify. The
/// extractor's offset-0 probe must front-load the true head through the
/// promote ladder - the rotation guess (size-X) resolved against the
/// slot's own article ladder - so the set classifies within a
/// round-trip and extracts ONE-PASS. Pre-probe this run held until the
/// per-slot spill and the volume materialized for the disk post-pass.
#[tokio::test(flavor = "multi_thread")]
async fn rotated_segment_numbering_offset0_promoted_one_pass() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("probe0-rot");
    let inner = payload(12_000_000, 31);
    let vol = fixtures::rar5_volume(&[("movie.mkv", 12_000_000, &inner, false, false)]);
    fx.add_file("release.rar", &vol, 40_000);
    assert!(
        fx.add_par2(10, &["release.rar"], 40_000),
        "par2 create failed"
    );
    // Rotate by one: declared segment k carries yEnc part k+1, and the
    // offset-0 article lands at the very end of the declared ladder;
    // sequential numbers slapped on, like the live post.
    for (name, segs) in fx.nzb_files.iter_mut() {
        if name.ends_with(".par2") {
            continue;
        }
        segs.rotate_left(1);
        for (i, seg) in segs.iter_mut().enumerate() {
            seg.2 = i as u32 + 1;
        }
    }
    // Paced arrivals, so holds really accumulate pre-classification the
    // way a real line does (at memcpy speed the run is over before the
    // probe's promote could matter either way).
    let chaos = Chaos {
        delay_ms: 5,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    // --mem-limit 64M puts the per-slot spill at ~7.2 MB: without the
    // probe the 12 MB slot trips it and demotes to a materialized
    // volume long before its offset-0 article (dead last) arrives.
    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get_args(&cfg, &nzb, &out, &[], &["--mem-limit", "64M"])
    })
    .await
    .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("clean download"), "no clean verdict:\n{log}");
    assert!(log.contains("extracted 1 file(s) in-stream"), "{log}");
    assert!(log.contains("one-pass"), "shape must say one-pass:\n{log}");
    assert!(!log.contains("partly on disk"), "set demoted:\n{log}");
    let extracted = std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(extracted, inner, "extracted bytes differ");
    assert!(
        !fx.dir.join("out/release.rar").exists(),
        "volume must not touch disk (one-pass)"
    );
}

/// Follow-up to the offset-0 probe, the obfuscated MULTI-volume shape:
/// NZB subjects are garbage (no filename hint) while the yEnc names are
/// real, and every volume's segment numbering is rotated by one, so each
/// volume's offset-0 article lands dead LAST in its declared ladder. The
/// probe's promote is keyed by the yEnc name (sanitize_filename of
/// slot.name), which the subject-hint map cannot resolve; pre-fix the
/// lookup fell to the every-volume ladder fallback, scaled each probe
/// across the whole set's concatenation and front-loaded the wrong
/// file's articles - each 12 MB slot then held past the ~7.2 MB per-slot
/// spill (--mem-limit 64M) and the set demoted to a disk post-pass. The
/// decode consumers now register each slot's observed yEnc name with
/// SeekCtl before the write that fires the probe, so the promote
/// resolves against the right slot's own ladder: one-pass.
#[tokio::test(flavor = "multi_thread")]
async fn obfuscated_subjects_rotated_multivolume_one_pass() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("probe0-obf-multi");
    // WinRAR-true geometry: volume 0 carries one byte more data.
    let total_len = 12_000_001 + 12_000_000 + 11_500_000;
    let film = payload(total_len, 59);
    let vols = fixtures::rar5_volume_set(&[
        &[(
            "realfilm.mkv",
            total_len as u64,
            &film[..12_000_001],
            false,
            true,
        )],
        &[(
            "realfilm.mkv",
            total_len as u64,
            &film[12_000_001..24_000_001],
            true,
            true,
        )],
        &[(
            "realfilm.mkv",
            total_len as u64,
            &film[24_000_001..],
            true,
            false,
        )],
    ]);
    let yenc_names = [
        "realpost.part1.rar",
        "realpost.part2.rar",
        "realpost.part3.rar",
    ];
    // Dotless hash garbage, like the live obfuscated posts.
    let subjects = ["9f3ac1d2e4b5", "0817aa93c2fe", "5d64e0b17c88"];
    for ((subject, yenc), vol) in subjects.iter().zip(&yenc_names).zip(&vols) {
        fx.add_file_obfuscated(subject, yenc, vol, 40_000);
    }
    assert!(fx.add_par2(10, &yenc_names, 40_000), "par2 create failed");
    // Rotate by one: declared segment k carries yEnc part k+1 and the
    // offset-0 article lands at the very end of each declared ladder;
    // sequential numbers slapped on, like the live posts.
    for (name, segs) in fx.nzb_files.iter_mut() {
        if name.ends_with(".par2") {
            continue;
        }
        segs.rotate_left(1);
        for (i, seg) in segs.iter_mut().enumerate() {
            seg.2 = i as u32 + 1;
        }
    }
    // Paced arrivals, so holds really accumulate pre-classification (at
    // memcpy speed the run is over before the probe could matter).
    let chaos = Chaos {
        delay_ms: 5,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    // --mem-limit 64M puts the per-slot spill at ~7.2 MB: a 12 MB slot
    // that cannot classify until its natural tail trips it and demotes.
    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get_args(&cfg, &nzb, &out, &[], &["--mem-limit", "64M"])
    })
    .await
    .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("clean download"), "no clean verdict:\n{log}");
    assert!(log.contains("extracted 1 file(s) in-stream"), "{log}");
    assert!(log.contains("one-pass"), "shape must say one-pass:\n{log}");
    assert!(!log.contains("partly on disk"), "set demoted:\n{log}");
    let extracted = std::fs::read(fx.dir.join("out/realfilm.mkv")).expect("extracted file");
    assert_eq!(extracted, film, "extracted bytes differ");
    for n in yenc_names.iter().chain(subjects.iter()) {
        assert!(
            !fx.dir.join("out").join(n).exists(),
            "volume {n} must not touch disk (one-pass)"
        );
    }
}

/// Encrypted RAR5 store set (the obfuscated-release norm): with the
/// password from the `Name{{pw}}.nzb` convention, the whole job must
/// complete on the NATIVE path - in-stream ciphertext assembly, live
/// PAR2 verify against volume bytes, one AES pass at finish - with unrar
/// forbidden by canary and no volume files ever touching disk.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_store_rar_decrypts_natively_without_unrar() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("encstore");
    let inner = payload(900_001, 23); // odd length: end-padding truncate
    let f = fixtures::encrypt_file("s3cretpw", &inner, 3);
    let n = f.cipher.len();
    // One CBC stream carved at odd (non-16-aligned) points, real-rar
    // style; every volume repeats the same crypt record.
    let (a, b) = (350_003, 700_006);
    let vols = [
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, 0..a, false, true)], Some(0)),
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, a..b, true, true)], Some(1)),
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, b..n, true, false)], Some(2)),
    ];
    let names = ["r.part1.rar", "r.part2.rar", "r.part3.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    assert!(fx.add_par2(20, &names, 60_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    // Password rides the filename convention (SAB/NZBGet compatible).
    let locked = fx.dir.join("release{{s3cretpw}}.nzb");
    std::fs::rename(&nzb, &locked).unwrap();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &locked, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed (unrar canary tripped?):\n{log}");
    assert!(log.contains("password taken from"), "{log}");
    assert!(
        log.contains("decrypted"),
        "no native decrypt notice:\n{log}"
    );
    assert!(!log.contains("unpacking archive with unrar"), "{log}");
    let extracted = std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(extracted.len(), inner.len(), "padding must be truncated");
    assert_eq!(extracted, inner, "decrypted bytes differ");
    for v in &names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must not touch disk"
        );
    }
}

/// The same shape in RAR4 (`rar -m0 -p`, the AES-128 + SHA-1 schedule):
/// posted split store set, password off the `Name{{pw}}.nzb` convention,
/// unrar forbidden by canary. RAR4 stores no password check, so this whole
/// job runs the UNVERIFIED route - ciphertext assembled at store offsets
/// during the download, one AES pass at finish, and the extracted file
/// published only because the archive's own plaintext CRC32 accepted it.
/// The end state must still be full one-pass extraction: exact payload,
/// not a volume on disk.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_rar4_store_set_decrypts_natively_without_unrar() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("encstore4");
    let inner = payload(900_001, 43); // odd length: end-padding truncate
    let f = fixtures::encrypt_file_v4("s3cretpw", &inner, 13);
    let n = f.cipher.len();
    // One CBC stream carved at odd (non-16-aligned) points, exactly as the
    // rars writer and WinRAR chunk a split RAR4 volume set.
    let (a, b) = (350_003, 700_006);
    let vols = [
        fixtures::rar4_volume_enc(&[("movie.mkv", &f, 0..a, false, true)]),
        fixtures::rar4_volume_enc(&[("movie.mkv", &f, a..b, true, true)]),
        fixtures::rar4_volume_enc(&[("movie.mkv", &f, b..n, true, false)]),
    ];
    let names = ["r4.part1.rar", "r4.part2.rar", "r4.part3.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    assert!(fx.add_par2(20, &names, 60_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let locked = fx.dir.join("release{{s3cretpw}}.nzb");
    std::fs::rename(&nzb, &locked).unwrap();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &locked, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed (unrar canary tripped?):\n{log}");
    assert!(log.contains("password taken from"), "{log}");
    assert!(
        log.contains("decrypted"),
        "no native decrypt notice:\n{log}"
    );
    assert!(!log.contains("unpacking archive with unrar"), "{log}");
    let extracted = std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(extracted.len(), inner.len(), "padding must be truncated");
    assert_eq!(extracted, inner, "decrypted bytes differ");
    for v in &names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must not touch disk"
        );
    }
}

/// The RAR4 `-hp` shape (encrypted HEADERS as well as data) end to end.
/// Nothing in the volume is readable without the password - not even the
/// file name - so this proves the mapper's header decryption, not just its
/// data path.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_rar4_header_encrypted_set_decrypts_natively_without_unrar() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("enchdrs4");
    let inner = payload(500_003, 44);
    let f = fixtures::encrypt_file_v4("hp4pass", &inner, 14);
    let n = f.cipher.len();
    let a = 260_001;
    let vols = [
        fixtures::rar4_volume_enc_headers(&[("movie.mkv", &f, 0..a, false, true)], "hp4pass", 5),
        fixtures::rar4_volume_enc_headers(&[("movie.mkv", &f, a..n, true, false)], "hp4pass", 5),
    ];
    let names = ["h4.part1.rar", "h4.part2.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    assert!(fx.add_par2(20, &names, 60_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let locked = fx.dir.join("release{{hp4pass}}.nzb");
    std::fs::rename(&nzb, &locked).unwrap();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &locked, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed (unrar canary tripped?):\n{log}");
    assert!(
        log.contains("decrypted"),
        "no native decrypt notice:\n{log}"
    );
    assert!(!log.contains("unpacking archive with unrar"), "{log}");
    assert_eq!(
        std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file"),
        inner
    );
    for v in &names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must not touch disk"
        );
    }
}

/// Same set, WRONG password: the job must fail (not exit 0 with garbage),
/// keep the verified volumes on disk for a retry, and still never touch
/// unrar when the canary forbids it.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_store_rar_wrong_password_keeps_volumes() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("encwrongpw");
    let inner = payload(400_000, 24);
    let f = fixtures::encrypt_file("rightpw", &inner, 5);
    let n = f.cipher.len();
    let vols = [
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, 0..n / 2, false, true)], Some(0)),
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, n / 2..n, true, false)], Some(1)),
    ];
    let names = ["w.part1.rar", "w.part2.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    assert!(fx.add_par2(20, &names, 60_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let locked = fx.dir.join("release{{wrongpw}}.nzb");
    std::fs::rename(&nzb, &locked).unwrap();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &locked, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    assert!(!ok, "wrong password must not exit 0:\n{log}");
    assert!(log.contains("wrong archive password"), "{log}");
    // The PAR2-verified volumes are the retry currency - byte-exact.
    for (name, vol) in names.iter().zip(&vols) {
        assert_eq!(
            &std::fs::read(fx.dir.join("out").join(name)).expect("volume on disk"),
            vol,
            "volume {name} must be byte-exact for a retry"
        );
    }
    assert!(!fx.dir.join("out/movie.mkv").exists(), "no garbage output");
}

/// Same set, NO password anywhere: the job must complete like an `-hp`
/// (encrypted-headers) set does - verified volumes kept on disk and the
/// 🔒 password prompt printed - NOT fail through an unrar attempt that
/// cannot succeed without a key. The demote reason used to be NotStore's
/// "compressed or encrypted entries", whose "compressed" substring steered
/// the finish ladder's unrar arm; MapBlocker::EncryptedNoPassword now
/// routes it to the locked-no-password arm.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_store_rar_no_password_keeps_volumes_and_prompts() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("encnopw");
    let inner = payload(400_000, 25);
    let f = fixtures::encrypt_file("neverseen", &inner, 6);
    let n = f.cipher.len();
    let vols = [
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, 0..n / 2, false, true)], Some(0)),
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, n / 2..n, true, false)], Some(1)),
    ];
    let names = ["k.part1.rar", "k.part2.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    assert!(fx.add_par2(20, &names, 60_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    assert!(
        ok,
        "locked set with no password must complete, not fail:\n{log}"
    );
    assert!(
        log.contains("password-protected and no password was found"),
        "missing the 🔒 prompt:\n{log}"
    );
    assert!(
        !log.contains("could not be unpacked"),
        "the pre-fix unrar-arm failure is back:\n{log}"
    );
    // The PAR2-verified volumes are the deliverable until a password lands.
    for (name, vol) in names.iter().zip(&vols) {
        assert_eq!(
            &std::fs::read(fx.dir.join("out").join(name)).expect("volume on disk"),
            vol,
            "volume {name} must be byte-exact for the unlock"
        );
    }
    assert!(!fx.dir.join("out/movie.mkv").exists(), "no garbage output");
}

/// A single non-volume RAR5 store archive of `files`, each its own AES
/// stream under one shared password (`rar -m0 -p` multi-file shape).
fn enc_store(pw: &str, files: &[(&str, &[u8])], seed: u8) -> Vec<u8> {
    let encs: Vec<fixtures::EncFile> = files
        .iter()
        .enumerate()
        .map(|(i, (_, b))| fixtures::encrypt_file(pw, b, seed.wrapping_add((i as u8) * 7 + 1)))
        .collect();
    let pieces: Vec<(&str, &fixtures::EncFile, std::ops::Range<usize>, bool, bool)> = files
        .iter()
        .zip(&encs)
        .map(|((name, _), f)| (*name, f, 0..f.cipher.len(), false, false))
        .collect();
    fixtures::rar5_volume_enc(&pieces, None)
}

/// The password-chain gauntlet, end to end through the real binary: a
/// 3-level encrypted nest where each level carries the NEXT level's
/// password in a sibling text file, wrapped in an unencrypted release
/// archive that is the only thing downloaded. From zero job passwords the
/// whole stack must auto-unlock (rc=0) with no manual-🔑 park, and produce
/// the innermost payload byte-exact.
#[tokio::test(flavor = "multi_thread")]
async fn nested_password_chain_auto_unlocks_end_to_end() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("pwchain");
    let inner = payload(300_000, 19);
    let stage3 = enc_store("charlie", &[("movie.mkv", &inner)], 40);
    let stage2 = enc_store(
        "bravo",
        &[("stage3.rar", &stage3), ("pw3.txt", b"charlie\n")],
        20,
    );
    let stage1 = enc_store(
        "alpha",
        &[("stage2.rar", &stage2), ("pw2.txt", b"bravo\n")],
        10,
    );
    // The downloaded release: an ordinary store archive holding the first
    // encrypted level and its password note.
    let outer = fixtures::rar5_volume(&[
        (
            "stage1.rar",
            stage1.len() as u64,
            stage1.as_slice(),
            false,
            false,
        ),
        ("pw1.txt", 6, &b"alpha\n"[..], false, false),
    ]);
    fx.add_file("release.rar", &outer, 120_000);
    assert!(
        fx.add_par2(15, &["release.rar"], 120_000),
        "par2 create failed"
    );

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "nested password chain must complete rc=0:\n{log}");
    let low = log.to_lowercase();
    // Key on the actual park messages (the 🔒 prompt, the daemon's unlock
    // notice), not a bare "password required" - the nested-prevalence
    // telemetry line legitimately prints the demote reason "encrypted
    // entries (password required)" on a run that then auto-unlocks.
    assert!(
        !log.contains("🔒"),
        "must not park for a manual key:\n{log}"
    );
    assert!(
        !low.contains("password required to unpack"),
        "must not park for a manual key:\n{log}"
    );
    assert!(
        !low.contains("no password was found"),
        "must not park for a manual key:\n{log}"
    );
    assert!(
        !low.contains("set a password"),
        "must not park for a manual key:\n{log}"
    );
    assert!(
        log.contains("auto-unlocked"),
        "expected auto-unlock notices:\n{log}"
    );

    // The innermost payload lands somewhere under the out tree, byte-exact.
    let mut found: Option<PathBuf> = None;
    let mut stack = vec![fx.dir.join("out")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(p);
            } else if p.file_name().is_some_and(|n| n == "movie.mkv") {
                found = Some(p);
            }
        }
    }
    let found = found.unwrap_or_else(|| panic!("movie.mkv must be produced:\n{log}"));
    assert_eq!(
        std::fs::read(&found).unwrap(),
        inner,
        "decrypted payload differs"
    );
}

/// Multi-file store set with a file boundary INSIDE a volume (E01's tail
/// and E02's head share v2) - the season-pack / movie+sample layout.
/// Regression for the 20 Jul Fable-audit whole-file-loss bug: volumes
/// grouped by their FIRST inner-file name, so E02's continuation volumes
/// formed a second group whose head piece lived in the first group; its
/// spans never base-resolved, and at finish() the fallback DELETED the
/// shared E02.mkv - in-stream PAR2 passed throughout (volume bytes were
/// all correct), so the job exited 0 with an entire file gone.
#[tokio::test(flavor = "multi_thread")]
async fn multi_file_store_set_extracts_both_files() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("multifile");
    let e01 = payload(500_000, 11);
    let e02 = payload(300_000, 12);
    let vols = fixtures::rar5_volume_set(&[
        // WinRAR-true: volume 0's piece is one byte longer than volume 1's.
        &[("E01.mkv", 500_000, &e01[..200_001], false, true)],
        &[("E01.mkv", 500_000, &e01[200_001..400_001], true, true)],
        &[
            ("E01.mkv", 500_000, &e01[400_001..], true, false),
            ("E02.mkv", 300_000, &e02[..100_000], false, true),
        ],
        &[("E02.mkv", 300_000, &e02[100_000..], true, false)],
    ]);
    let names = ["s.part1.rar", "s.part2.rar", "s.part3.rar", "s.part4.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    assert!(fx.add_par2(20, &names, 60_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("extracted 2 file(s) in-stream"), "{log}");
    assert!(
        !log.contains("fell back"),
        "direct extraction fell back:\n{log}"
    );
    let got1 = std::fs::read(fx.dir.join("out/E01.mkv")).expect("E01 extracted");
    let got2 = std::fs::read(fx.dir.join("out/E02.mkv")).expect("E02 extracted");
    assert_eq!(got1, e01, "E01 bytes differ");
    assert_eq!(got2, e02, "E02 bytes differ");
    for v in &names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must not touch disk"
        );
    }
}

/// Real WinRAR fixtures vendored with the rars fork - the inner layer of
/// the RAR-in-RAR tests, guaranteed extractable by the native unpack path.
fn rars_fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/rars/tests/fixtures/rar50")
}

/// RAR-in-RAR: a store-mode outer set whose PAYLOAD is itself a named
/// multi-volume RAR set (real WinRAR volumes). The outer set extracts
/// in-stream; the nested post-pass must then denest the inner set.
/// Regression: the daemon gated that pass on "no named .rar in the
/// output dir", which the inner payload itself tripped - the job exited
/// 0 with the inner volumes still packed.
///
/// The chasing decompressor is gated OFF for this run: with it on, the
/// compressed inner set decodes in-stream and the disk post-pass this
/// test exists to cover never engages (that path has its own e2e below).
#[tokio::test(flavor = "multi_thread")]
async fn store_rar_in_rar_denests_inner_payload() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("rarinrar");
    let fixdir = rars_fixture_dir();
    let i1 = std::fs::read(fixdir.join("multivol.part1.rar")).unwrap();
    let i2 = std::fs::read(fixdir.join("multivol.part2.rar")).unwrap();
    let i3 = std::fs::read(fixdir.join("multivol.part3.rar")).unwrap();
    let cut = i2.len() / 2;
    // Outer store set: inner volume files as entries, one boundary INSIDE
    // an outer volume (multivol.part2.rar spans both) - the season-pack
    // shape, with the payload files being a RAR set of their own.
    let vols = fixtures::rar5_volume_set(&[
        &[
            ("multivol.part1.rar", i1.len() as u64, &i1[..], false, false),
            (
                "multivol.part2.rar",
                i2.len() as u64,
                &i2[..cut],
                false,
                true,
            ),
        ],
        &[
            (
                "multivol.part2.rar",
                i2.len() as u64,
                &i2[cut..],
                true,
                false,
            ),
            ("multivol.part3.rar", i3.len() as u64, &i3[..], false, false),
        ],
    ]);
    let names = ["o.part1.rar", "o.part2.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 1500);
    }
    assert!(fx.add_par2(20, &names, 1500), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_NO_NESTED_CHASE", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("extracted 3 file(s) in-stream"), "{log}");
    // The nested pass must denest the inner set into its real payload.
    let payload = fx.dir.join("out/random_4k.bin");
    assert!(payload.exists(), "inner RAR set was not denested:\n{log}");
    assert_eq!(
        std::fs::metadata(&payload).unwrap().len(),
        4096,
        "denested payload has the wrong size:\n{log}"
    );
    // Outer volumes still never touch disk.
    for v in &names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "outer volume {v} must not touch disk:\n{log}"
        );
    }
}

/// The same RAR-in-RAR post with the chasing decompressor LIVE (the
/// default): the compressed inner set decodes while its bytes arrive -
/// the payload lands directly and NEITHER the outer volumes NOR the
/// inner .rar set ever touches disk. Real WinRAR volumes, an inner
/// volume boundary inside an outer volume, full daemon path.
#[tokio::test(flavor = "multi_thread")]
async fn store_rar_in_rar_chases_compressed_inner() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("rarinrar-chase");
    let fixdir = rars_fixture_dir();
    let i1 = std::fs::read(fixdir.join("multivol.part1.rar")).unwrap();
    let i2 = std::fs::read(fixdir.join("multivol.part2.rar")).unwrap();
    let i3 = std::fs::read(fixdir.join("multivol.part3.rar")).unwrap();
    let cut = i2.len() / 2;
    let vols = fixtures::rar5_volume_set(&[
        &[
            ("multivol.part1.rar", i1.len() as u64, &i1[..], false, false),
            (
                "multivol.part2.rar",
                i2.len() as u64,
                &i2[..cut],
                false,
                true,
            ),
        ],
        &[
            (
                "multivol.part2.rar",
                i2.len() as u64,
                &i2[cut..],
                true,
                false,
            ),
            ("multivol.part3.rar", i3.len() as u64, &i3[..], false, false),
        ],
    ]);
    let names = ["o.part1.rar", "o.part2.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 1500);
    }
    assert!(fx.add_par2(20, &names, 1500), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        !log.contains("fell back") && !log.contains("nested fallback"),
        "chase demoted:\n{log}"
    );
    let payload = fx.dir.join("out/random_4k.bin");
    assert!(payload.exists(), "chased payload missing:\n{log}");
    assert_eq!(
        std::fs::metadata(&payload).unwrap().len(),
        4096,
        "chased payload has the wrong size:\n{log}"
    );
    // One pass all the way down: no outer volume, no inner volume.
    for v in names.iter().copied().chain([
        "multivol.part1.rar",
        "multivol.part2.rar",
        "multivol.part3.rar",
    ]) {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "{v} must not touch disk:\n{log}"
        );
    }
}

/// Compressed set: direct extraction falls back and the on-disk unpack
/// runs exactly once - the nested post-pass must NOT re-process the
/// fallback volumes (that guard is what the RAR-in-RAR fix above
/// refined, not removed). Since spec Part B the successfully-unpacked
/// volumes are spent and deleted rather than left beside the payload.
/// Pinned on the top-chase kill switch: with the depth-0 chase on this
/// shape streams instead, but the disk path stays reachable (cap
/// demote, gate off) and its mechanics are what this test guards.
#[tokio::test(flavor = "multi_thread")]
async fn compressed_fallback_leftovers_not_reprocessed() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("comprleft");
    // Real compressed (m3) WinRAR archive - the mapper flags it NotStore
    // and the group falls back to materialized volumes.
    let arch = std::fs::read(rars_fixture_dir().join("m3_default.rar")).unwrap();
    fx.add_file("c.rar", &arch, 1500);
    assert!(fx.add_par2(20, &["c.rar"], 1500), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_NO_TOP_RAR_CHASE", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("compressed"), "no fallback notice:\n{log}");
    // Exactly ONE unpack over the fallback volumes - a second one means
    // the nested pass re-processed the leftover outer set.
    assert_eq!(
        log.matches("unpacking archive natively").count(),
        1,
        "outer volumes re-processed:\n{log}"
    );
    // Part B: the unpack succeeded, so the volume is spent and deleted -
    // only the payload remains.
    assert!(
        !fx.dir.join("out/c.rar").exists(),
        "spent volume must not survive the unpack:\n{log}"
    );
    assert!(
        fx.dir.join("out/bigtext_64k.bin").exists(),
        "compressed payload missing:\n{log}"
    );
}

/// Compressed OUTER wrapping a named inner RAR, on the DISK path
/// (pinned via the top-chase kill switch - with the depth-0 chase on,
/// this shape streams): the volumes fall back, the on-disk unpack
/// produces inner.rar BESIDE the leftover c.rar - and the nested
/// pass must park the leftovers, denest the inner set, and put the
/// leftovers back untouched. Regression: the leftover guard used to skip
/// the whole pass, exiting 0 with the payload still packed.
#[tokio::test(flavor = "multi_thread")]
async fn compressed_outer_wrapping_rar_denests_beside_leftovers() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    // Half-entropy payload: the store-mode inner rar built from it stays
    // compressible, so the outer writer really compresses (it silently
    // stores incompressible entries, which would dodge the fallback).
    let mut s = 0x243f6a8885a308d3u64;
    let doc: Vec<u8> = (0..300_000usize)
        .map(|i| {
            if i % 2 == 0 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            } else {
                0
            }
        })
        .collect();
    let inner = rarfixtures::stored_archive(&[Member::bare(b"movie.bin", &doc)]);
    let outer = rarfixtures::compressed_archive(&[
        Member::bare(b"inner.rar", &inner),
        Member::bare(b"readme.txt", b"the payload rides one level down"),
    ]);

    let mut fx = Fixture::new("comprnest");
    fx.add_file("c.rar", &outer, 1500);
    assert!(fx.add_par2(20, &["c.rar"], 1500), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_NO_TOP_RAR_CHASE", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("compressed"), "no fallback notice:\n{log}");
    // Two unpacks: the fallback over c.rar, the nested pass over inner.rar.
    assert_eq!(
        log.matches("unpacking archive natively").count(),
        2,
        "expected fallback unpack + nested denest:\n{log}"
    );
    let got = std::fs::read(fx.dir.join("out/movie.bin")).expect("denested payload");
    assert_eq!(got, doc, "denested payload bytes differ");
    assert_eq!(
        std::fs::read(fx.dir.join("out/readme.txt")).unwrap(),
        b"the payload rides one level down",
        "sibling payload damaged:\n{log}"
    );
    // Part B: the outer volume was spent by its successful unpack and
    // deleted; the scratch hold is gone too.
    assert!(
        !fx.dir.join("out/c.rar").exists(),
        "spent outer volume must not survive the unpack:\n{log}"
    );
    assert!(
        !fx.dir.join("out/.nzbfast-outer-hold").exists(),
        "scratch hold left behind:\n{log}"
    );
}

/// Same compressed-outer shape, but the payload archive rides in a
/// SUBFOLDER ("Sub/inner.rar") - the on-disk unpack writes real subdirs,
/// and both the leftover gate and the nested pass historically scanned
/// the top level only, so the subfoldered inner set stayed packed.
#[tokio::test(flavor = "multi_thread")]
async fn compressed_outer_with_subfolder_rar_payload_denests() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut s = 0x13198a2e03707344u64;
    let doc: Vec<u8> = (0..250_000usize)
        .map(|i| {
            if i % 2 == 0 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            } else {
                0
            }
        })
        .collect();
    let inner = rarfixtures::stored_archive(&[Member::bare(b"movie.bin", &doc)]);
    let outer = rarfixtures::compressed_archive(&[Member::bare(b"Sub/inner.rar", &inner)]);

    let mut fx = Fixture::new("comprsubnest");
    fx.add_file("c.rar", &outer, 1500);
    assert!(fx.add_par2(20, &["c.rar"], 1500), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    // Disk path pinned via the top-chase kill switch (see the sibling
    // test above for why).
    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_NO_TOP_RAR_CHASE", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("compressed"), "no fallback notice:\n{log}");
    let got =
        std::fs::read(fx.dir.join("out/Sub/movie.bin")).expect("subfoldered payload denested");
    assert_eq!(got, doc, "denested payload bytes differ");
    // Part B: the outer volume was spent by its successful unpack.
    assert!(
        !fx.dir.join("out/c.rar").exists(),
        "spent outer volume must not survive the unpack:\n{log}"
    );
    assert!(
        !fx.dir.join("out/.nzbfast-outer-hold").exists(),
        "scratch hold left behind:\n{log}"
    );
}

/// The top-level RAR chase (the RAR analogue of TODO 37 step 1): a
/// POSTED multi-volume COMPRESSED RAR5 set streams at depth 0 - payload
/// decoded in flight, volumes never on disk, unrar forbidden by canary.
/// Before the depth-gate lift this shape demoted to materialized
/// volumes and waited for the unrar ladder.
#[tokio::test(flavor = "multi_thread")]
async fn top_level_compressed_rar_extracts_one_pass() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    // Half-entropy payload: compressible enough that the writer keeps
    // the compressed method (it silently stores incompressible entries,
    // which would dodge the chase and test the store path instead).
    let mut s = 0x9e3779b97f4a7c15u64;
    let doc: Vec<u8> = (0..600_000usize)
        .map(|i| {
            if i % 2 == 0 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            } else {
                0
            }
        })
        .collect();
    let vols = rarfixtures::compressed_volume_set(&[Member::bare(b"movie.bin", &doc)], 80_000);
    assert!(
        vols.len() >= 3,
        "want a real multi-volume set, got {}",
        vols.len()
    );
    let mut fx = Fixture::new("toprarchase");
    let names: Vec<String> = (1..=vols.len()).map(|i| format!("c.part{i}.rar")).collect();
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 9_000);
    }
    let name_refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    assert!(fx.add_par2(20, &name_refs, 9_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed (unrar canary tripped?):\n{log}");
    assert!(log.contains("clean download"), "no clean verdict:\n{log}");
    assert!(
        log.contains("extracted 1 file(s) in-stream"),
        "payload did not stream:\n{log}"
    );
    assert!(
        !log.contains("unpacking archive"),
        "disk unpack ran - the chase demoted:\n{log}"
    );
    assert_eq!(
        std::fs::read(fx.dir.join("out/movie.bin")).expect("extracted file"),
        doc,
        "extracted bytes differ"
    );
    for n in &names {
        assert!(
            !fx.dir.join("out").join(n).exists(),
            "volume {n} must not touch disk"
        );
    }
}

/// Half-entropy bytes (xorshift byte, zero byte, ...): compressible
/// enough that the rars writer keeps the compressed method - it silently
/// stores incompressible entries, which would dodge the chase and test
/// the store path instead.
fn half_entropy(n: usize, mut s: u64) -> Vec<u8> {
    (0..n)
        .map(|i| {
            if i % 2 == 0 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            } else {
                0
            }
        })
        .collect()
}

/// Encrypted AND compressed at depth 0 (Increment E's second shape): a
/// posted multi-volume RAR5 whose single member is both deflated and
/// AES-encrypted, password riding the `Name{{pw}}.nzb` convention. With
/// the password in hand at start the chase gate admits the entry, and
/// the whole job must stream one-pass: payload decoded+decrypted in
/// flight, no volume ever on disk, unrar forbidden by canary.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_compressed_rar_extracts_one_pass() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let doc = half_entropy(600_000, 0x9e3779b97f4a7c15);
    let vols = rarfixtures::encrypted_compressed_volume_set(
        &[Member::bare(b"movie.bin", &doc)],
        80_000,
        b"s3cretpw",
    );
    assert!(
        vols.len() >= 3,
        "want a real multi-volume set, got {}",
        vols.len()
    );
    let mut fx = Fixture::new("topencchase");
    let names: Vec<String> = (1..=vols.len()).map(|i| format!("c.part{i}.rar")).collect();
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 9_000);
    }
    let name_refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    assert!(fx.add_par2(20, &name_refs, 9_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    // Password rides the filename convention (SAB/NZBGet compatible).
    let locked = fx.dir.join("release{{s3cretpw}}.nzb");
    std::fs::rename(&nzb, &locked).unwrap();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &locked, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed (unrar canary tripped?):\n{log}");
    assert!(log.contains("password taken from"), "{log}");
    assert!(log.contains("clean download"), "no clean verdict:\n{log}");
    assert!(
        log.contains("extracted 1 file(s) in-stream"),
        "payload did not stream:\n{log}"
    );
    assert!(
        !log.contains("unpacking archive"),
        "disk unpack ran - the chase demoted:\n{log}"
    );
    assert_eq!(
        std::fs::read(fx.dir.join("out/movie.bin")).expect("extracted file"),
        doc,
        "decrypted+decoded bytes differ"
    );
    for n in &names {
        assert!(
            !fx.dir.join("out").join(n).exists(),
            "volume {n} must not touch disk"
        );
    }
}

/// A DAMAGED posted compressed set exits the chase through the
/// materialize-for-repair door (the depth-0 twin of
/// `damaged_post_repairs_and_reextracts`): a data article goes missing
/// mid-volume, so the chased slots come down as byte-exact volume files
/// ("materializing volumes for repair"), PAR2 repairs them on disk, and
/// the re-extract pass must land the correct payload - rc=0 only for
/// that end state.
///
/// **`NZBFAST_NO_CHASE_REPAIR=1` since the 22 Aug 2026 row-26 flip**,
/// which is what this door now IS. A stock binary repairs this exact
/// shape in place and never writes a volume, at 2.03x payload of
/// device I/O against 3.06x for the ladder below - that ending is
/// pinned in `e2e_chaserepair`. The ladder stays reachable (the kill
/// switch, and a poster-side conflict that forfeits into it) and this
/// is the only leg that walks the whole of it at depth 0 on a
/// compressed set: materialize, repair on disk, re-extract, correct
/// bytes, spent volumes cleaned up. Without the switch the assertions
/// below all invert and the ladder goes untested.
#[tokio::test(flavor = "multi_thread")]
async fn top_level_compressed_rar_damaged_repairs_and_reextracts() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let doc = half_entropy(600_000, 0xa076_1d64_78bd_642f);
    let vols = rarfixtures::compressed_volume_set(&[Member::bare(b"movie.bin", &doc)], 80_000);
    assert!(
        vols.len() >= 3,
        "want a real multi-volume set, got {}",
        vols.len()
    );
    let mut fx = Fixture::new("toprardmg");
    let names: Vec<String> = (1..=vols.len()).map(|i| format!("c.part{i}.rar")).collect();
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 9_000);
    }
    let name_refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    assert!(fx.add_par2(20, &name_refs, 9_000), "par2 create failed");
    // Lose a DATA article inside part2's packed stream: the chase engine
    // blocks at the gap, verification reads the hole back bad, and the
    // mapped-repair gate declines the chased slot - forcing the
    // materialize + repair_dir + re-extract path this test pins. Since
    // 22 Aug 2026 that decline is the kill switch's doing rather than
    // the default's; see the doc comment.
    let victim = fx
        .articles
        .keys()
        .find(|k| k.contains("c_part2_rar") && k.ends_with("-3@mock>"))
        .expect("victim article")
        .clone();
    let chaos = Chaos {
        missing: [victim].into(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_NO_CHASE_REPAIR", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        log.contains("materializing volumes for repair"),
        "the kill switch did not disarm the in-place repair:\n{log}"
    );
    assert!(log.contains("repair complete"), "no repair:\n{log}");
    // The re-extract pass runs in protect-sources mode, which never
    // chases - a compressed set demotes there and exits through its
    // unrar-ladder fallback. What matters is the end state: payload on
    // disk, volumes spent.
    assert!(log.contains("re-extracting"), "no re-extract pass:\n{log}");
    assert_eq!(
        std::fs::read(fx.dir.join("out/movie.bin")).expect("extracted file"),
        doc,
        "extracted bytes differ after repair"
    );
    for n in &names {
        assert!(
            !fx.dir.join("out").join(n).exists(),
            "spent volume {n} must be cleaned up:\n{log}"
        );
    }
}

/// Build a real store-mode RAR5 (rars writer, whole-file CRC stored in
/// the header) around one payload file - the inner layer for the CRC
/// audit tests.
fn store_rar(name: &'static [u8], data: &[u8]) -> Vec<u8> {
    rarfixtures::stored_archive(&[Member::bare(name, data)])
}

/// Same damage with NO cure packed beside it: the job must fail loudly
/// (rc=1) with the corrupt output deleted - never exit 0 with silently
/// wrong bytes, which is exactly what this audit exists to prevent.
#[tokio::test(flavor = "multi_thread")]
async fn nested_prepacked_data_damage_fails_loudly_without_cure() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("crcloud");
    let movie = payload(300_000, 43);
    let mut damaged = store_rar(b"movie.bin", &movie);
    let n = damaged.len();
    damaged[n - 2000..n - 1900]
        .iter_mut()
        .for_each(|b| *b ^= 0x5a);
    let outer = fixtures::rar5_volume(&[(
        "inner.rar",
        damaged.len() as u64,
        &damaged[..],
        false,
        false,
    )]);
    fx.add_file("o.rar", &outer, 8000);
    assert!(
        fx.add_par2(20, &["o.rar"], 8000),
        "outer par2 create failed"
    );

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(
        !ok,
        "pre-packed damage with no cure must not exit 0:\n{log}"
    );
    assert!(
        log.contains("failed its stored CRC"),
        "CRC gate did not fire:\n{log}"
    );
    let corrupt_survived = std::fs::read(fx.dir.join("out/movie.bin")).is_ok_and(|b| b != movie);
    assert!(
        !corrupt_survived,
        "corrupt payload left on disk as output:\n{log}"
    );
}

/// A store volume whose headers do not describe a whole file - an honest
/// data area, an inflated `unpacked_size`, `split_after` set and no further
/// volume - must never come back as a finished job. Every byte arrives
/// exactly as posted, so PAR2 reports zero damage and the download itself
/// is clean; the archive is simply not all there. The in-stream gate
/// demotes the group and materializes the volume, and the job then has to
/// judge that on-disk set: either it unpacks (and the job succeeds) or it
/// does not (and the job fails). What it must not do is report success over
/// an output directory holding one loose .rar and no payload at all.
#[tokio::test(flavor = "multi_thread")]
async fn set_whose_headers_are_short_a_file_never_completes_empty() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("shorthdr");
    let data = payload(300_000, 11);
    // 900 KB declared, 300 KB posted, continues into a volume that does
    // not exist.
    let vol = fixtures::rar5_volume(&[("movie.mkv", 900_000, &data[..], false, true)]);
    fx.add_file("o.rar", &vol, 60_000);
    assert!(fx.add_par2(20, &["o.rar"], 60_000), "par2 create failed");

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    let payload_out = fx.dir.join("out/movie.mkv");
    if ok {
        // Success is only honest if the payload is actually there and whole.
        let got = std::fs::read(&payload_out).unwrap_or_else(|e| {
            panic!("job reported success with no payload in the output dir ({e}):\n{log}")
        });
        assert_eq!(
            got.len(),
            900_000,
            "job reported success over a short file:\n{log}"
        );
    } else {
        // Failing is the other honest answer, but a partial file must not
        // be left lying about as though it were the release.
        assert!(
            !payload_out.exists(),
            "failed job left a partial payload on disk:\n{log}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn redownload_reclaims_real_name() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    // Obfuscated plain post: the data file is posted under a hash-like
    // name; only the PAR2 FileDesc carries the real one. Regression: the
    // deobfuscation rename used to be skipped when the target already
    // existed, so a RE-download into the same folder stranded a full,
    // verified copy under its obfuscated post name (two 7 GB "hash"
    // files next to one correctly named mkv, 19 Jul field report).
    let mut fx = Fixture::new("rename2");
    let data = payload(400_000, 3);
    fx.add_file("9b7232da7042b6a8", &data, 60_000);
    std::fs::write(fx.dir.join("movie.mkv"), &data).unwrap();
    assert!(
        fx.add_par2(10, &["movie.mkv"], 60_000),
        "par2 create failed"
    );
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    for run in 1..=2 {
        let (cfg, nzb, out) = (cfg.clone(), nzb.clone(), out.clone());
        let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
            .await
            .unwrap();
        assert!(ok, "run {run} failed:\n{log}");
        assert!(
            fx.dir.join("out/movie.mkv").exists(),
            "run {run}: real name missing:\n{log}"
        );
        assert!(
            !fx.dir.join("out/9b7232da7042b6a8").exists(),
            "run {run}: obfuscated name survived:\n{log}"
        );
        assert_eq!(
            std::fs::read(fx.dir.join("out/movie.mkv")).unwrap(),
            data,
            "run {run}: bytes differ"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cross_server_union_completes() {
    // Server A is missing half the articles, server B the other half -
    // only the union can complete the download.
    let mut fx = Fixture::new("union");
    let data = payload(500_000, 3);
    fx.add_file("data.bin", &data, 40_000);
    let all_ids: Vec<String> = fx.articles.keys().cloned().collect();
    let mut chaos_a = Chaos::default();
    let mut chaos_b = Chaos::default();
    for (i, id) in all_ids.iter().enumerate() {
        if i % 2 == 0 {
            chaos_a.missing.insert(id.clone());
        } else {
            chaos_b.missing.insert(id.clone());
        }
    }
    let srv_a = MockServer::start(fx.articles.clone(), chaos_a).await;
    let srv_b = MockServer::start(fx.articles.clone(), chaos_b).await;
    let cfg = fx.write_config(&[&srv_a, &srv_b]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("all 1 files complete"), "{log}");
    assert_eq!(std::fs::read(fx.dir.join("out/data.bin")).unwrap(), data);
}

/// The one test that forces the EXTERNAL par2cmdline fallback
/// (`NZBFAST_NO_NATIVE_REPAIR`), and therefore the regression guard for the
/// handle discipline that fallback needs on Windows.
///
/// par2cmdline opens its targets with no sharing, so until `run_external_par2`
/// parked our writers this could not pass on Windows at all - par2 reported
///
///     Could not open ".\testset.par2": The process cannot access the file
///       because it is being used by another process.
///     Could not open "...\out\payload.bin": ...
///     Target: "payload.bin" - missing.  Repair is not possible.
///
/// and asked for 1600 more recovery blocks, because a whole-file "missing"
/// verdict needs the whole file's worth of recovery. It ran everywhere else
/// (Unix does not enforce sharing), which is exactly why the assertions here
/// were never weakened while the gate was on.
#[tokio::test(flavor = "multi_thread")]
async fn corrupt_article_detected_and_repaired() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("corrupt");
    let data = payload(600_000, 5);
    fx.add_file("payload.bin", &data, 50_000);
    assert!(fx.add_par2(20, &["payload.bin"], 50_000));
    // Corrupt two payload articles (mock flips a byte → yEnc CRC fails →
    // decode error → the span never lands → its blocks read back bad):
    // the offset-0 HEAD article - regression guard: with the sniff bytes
    // lost the slot never classifies, and its held spans must still reach
    // disk before repair (else par2 sees the whole target missing) - plus
    // an ordinary mid-file article. Runs with native repair DISABLED so
    // the par2cmdline fallback path stays covered end-to-end (the native
    // path is pinned by damaged_post_repairs_and_reextracts).
    let victim = |suffix: &str| {
        fx.articles
            .keys()
            .find(|k| k.contains("payload_bin") && k.ends_with(suffix))
            .unwrap()
            .clone()
    };
    let chaos = Chaos {
        corrupt: [victim("-1@mock>"), victim("-6@mock>")].into(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_NO_NATIVE_REPAIR", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("repair complete"), "no repair:\n{log}");
    assert!(
        !log.contains("(native"),
        "native repair ran despite NZBFAST_NO_NATIVE_REPAIR:\n{log}"
    );
    assert_eq!(
        std::fs::read(fx.dir.join("out/payload.bin")).unwrap(),
        data,
        "repaired bytes differ"
    );
}

/// TODO 111 experiment 1, the pricing leg: corrupt-article storm
/// priced END TO END, repair time included. One server corrupts every
/// 5th body it serves (a broken cache node) beside a clean server.
/// Off, every corrupt body it delivers is terminal damage and the run
/// pays verify + PAR2 repair; on (NZBFAST_CRC_RETRY=1, an alias for
/// NZBFAST_CRC_STEER since the TODO 114 graduation moved detection to
/// the decode consumer) each bad article is refetched from the clean
/// server and the run finishes clean, no repair at all.
///
/// IT IS IGNORED FOR ITS PRINTED PRICE, NOT FOR ITS ASSERTIONS, and the
/// distinction is the reason it is safe to run in a job (claim
/// `payout-crc-storm-rig-no-job`, 1 Sep 2026 - before that it ran in
/// none). Everything asserted here is FUNCTIONAL and deterministic: the
/// off leg must take damage and pay a repair, the on leg must finish
/// clean without one, and both must write the payload byte for byte.
/// The two walls are `println!`ed and never asserted, so nothing in
/// this test has a threshold that load can break - measured 10 runs for
/// 10 at load 16-20, off 2.14-2.23 s and on 273-282 ms. Do NOT promote
/// it into the parallel suite on the strength of that: the printed
/// price is the point of the rig, and a price measured beside 449 other
/// tests is not one. It runs in nightly `long-suites`' `e2e suite
/// (ignored rigs - complexity ratios and payout, quiet box)` step,
/// which takes the ignored population of this binary whole. Locally:
/// `--run-ignored only --no-capture`. See
/// research/E2E-IGNORED-PAYOUT-RIG-WIRED-2026-09-01.md.
///
/// The `#[ignore]` reason below is ONE LINE on purpose and this block
/// carries the detail instead, which is a `tools/doc-gate.py` constraint
/// rather than a style choice. Its `item_decls` decides an item is
/// documented by stepping back over lines that START with `#[`, so the
/// continuation lines of a multi-line attribute string hide the block
/// above them and the item reads as UNDOCUMENTED to the absorbed arm.
/// Measured 1 Sep 2026: a wrapped reason here made the gate report the
/// run above `corrupt_article_detected_and_repaired` as having absorbed
/// this test's comment, which it had not. A `//` line in the attribute
/// window does not fix it either - the gate says so itself, it detaches
/// the run rather than waiving the pair. The three `e2e_wave5_cost`
/// reasons ARE wrapped and pass only because no documented sibling above
/// them carries a hard join, so do not read those as evidence.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout price on a quiet box; the assertions are functional and load-proof. Runs in nightly `long-suites`' `e2e suite (ignored rigs - complexity ratios and payout, quiet box)` step; see the block above and research/E2E-IGNORED-PAYOUT-RIG-WIRED-2026-09-01.md"]
async fn payout_crc_retry_prices_corrupt_storm_end_to_end() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("crcstorm");
    let data = payload(6_000_000, 7);
    fx.add_file("payload.bin", &data, 32_000);
    assert!(fx.add_par2(30, &["payload.bin"], 32_000));
    let nzb = fx.write_nzb();
    for (env, tag) in [("0", "off"), ("1", "on")] {
        let a = MockServer::start(
            fx.articles.clone(),
            Chaos {
                corrupt_every: 5,
                ..Default::default()
            },
        )
        .await;
        let b = MockServer::start(fx.articles.clone(), Chaos::default()).await;
        let cfg = fx.write_config(&[&a, &b]);
        let out = fx.dir.join(format!("out-{tag}"));
        let (cfg2, nzb2, out2) = (cfg.clone(), nzb.clone(), out.clone());
        let t0 = std::time::Instant::now();
        let (log, ok) = tokio::task::spawn_blocking(move || {
            run_get(&cfg2, &nzb2, &out2, &[("NZBFAST_CRC_RETRY", env)])
        })
        .await
        .unwrap();
        let wall = t0.elapsed();
        assert!(ok, "{tag} leg failed:\n{log}");
        assert_eq!(
            std::fs::read(out.join("payload.bin")).unwrap(),
            data,
            "{tag} leg: output bytes differ"
        );
        if env == "0" {
            assert!(
                log.contains("repair complete"),
                "off leg took no damage - the storm never bit:\n{log}"
            );
        } else {
            assert!(
                !log.contains("repair complete"),
                "on leg still needed repair - the gate leaked damage:\n{log}"
            );
        }
        println!("crc-retry storm, {tag}: wall {wall:.2?}");
    }
}

/// TODO 114 consumer steer, functional and in the suite (the leg above
/// is wall-clock and stays ignored): a corrupt storm beside a clean
/// twin must finish byte-perfect with NO repair, through the real
/// binary end to end - pool defers the article's terminal accounting,
/// the decode consumer verdicts through note_decoded, the reject
/// requeues to the clean server. NZBFAST_CRC_STEER=1 is explicit
/// because the mock twins share a host, which the default's
/// different-host elsewhere rule correctly refuses.
#[tokio::test(flavor = "multi_thread")]
async fn crc_steer_corrupt_storm_finishes_clean_without_repair() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("crcsteer");
    let data = payload(600_000, 9);
    fx.add_file("payload.bin", &data, 32_000);
    assert!(fx.add_par2(20, &["payload.bin"], 32_000));
    let nzb = fx.write_nzb();
    let a = MockServer::start(
        fx.articles.clone(),
        Chaos {
            corrupt_every: 3,
            ..Default::default()
        },
    )
    .await;
    let b = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&a, &b]);
    let out = fx.dir.join("out");
    let (cfg2, nzb2, out2) = (cfg.clone(), nzb.clone(), out.clone());
    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg2, &nzb2, &out2, &[("NZBFAST_CRC_STEER", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "steer leg failed:\n{log}");
    assert_eq!(
        std::fs::read(out.join("payload.bin")).unwrap(),
        data,
        "steer leg: output bytes differ"
    );
    assert!(
        !log.contains("repair complete"),
        "consumer steer leaked damage into repair:\n{log}"
    );
}

/// The 2026-07 damaged-post bench scenario: a store-mode RAR set
/// direct-extracting when DATA articles turn out missing on the wire.
/// Volumes materialize for repair, par2 repairs them, and re-extraction
/// must yield the inner file - with the volumes cleaned up and rc=0 only
/// for that end state. (The original bug: re-extraction fed volumes in
/// read_dir order, hit the holds cap, and its fallback truncated the
/// repaired volumes it was reading - rc=0 with no mkv and a wrecked set.)
#[tokio::test(flavor = "multi_thread")]
async fn damaged_post_repairs_and_reextracts() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let (fx, inner, vol_names) = rar_release("damagedpost", true);
    // Poison mid-volume DATA articles across two volumes, AND part3's
    // offset-0 HEADER article: the headerless volume can't map, so the
    // M2c.1 mapped-repair gate declines and this test keeps pinning the
    // materialize + repair_dir + re-extract path (the mapped path has
    // its own test below).
    let victim = |file: &str, suffix: &str| {
        fx.articles
            .keys()
            .find(|k| k.contains(file) && k.ends_with(suffix))
            .unwrap()
            .clone()
    };
    let chaos = Chaos {
        missing: [
            victim("r_part2_rar", "-3@mock>"),
            victim("r_part3_rar", "-1@mock>"),
        ]
        .into(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("materializing volumes for repair"), "{log}");
    assert!(log.contains("repair complete"), "no repair:\n{log}");
    // The repair must be the in-process GF(2^16) path, not par2cmdline -
    // a silent fallback here would hide a native-repair regression.
    assert!(
        log.contains("(native"),
        "repair fell back to par2cmdline:\n{log}"
    );
    assert!(log.contains("re-extracting"), "no re-extract pass:\n{log}");
    assert!(
        !log.contains("not re-extractable"),
        "re-extraction fell back:\n{log}"
    );
    let mkv = std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(mkv, inner, "extracted bytes differ after repair");
    for v in &vol_names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} should be removed after re-extraction"
        );
    }
}

/// The mapped path with CORRUPT articles rather than missing ones. A
/// yEnc CRC failure is a DECODE error: the span never reaches the
/// extractor, so it leaves exactly the same hole a 430 would - and the
/// recovery set fills it exactly the same way.
///
/// This shape used to finish `Failed` with a byte-correct movie.mkv
/// sitting in the output directory. `covered_write_errors` gated the
/// mapped arm's `all_good` on the per-slot error counter, which counts
/// decode AND write errors together, so the very damage the repair had
/// just cured was read back as proof the repair could not be trusted.
/// Every victim below is a mid-volume DATA article, so all three volumes
/// keep their headers, all three map, and all three record a decode
/// error - the exact 3/3 case that failed.
#[tokio::test(flavor = "multi_thread")]
async fn corrupt_articles_repair_into_output_and_the_job_succeeds() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let (fx, inner, vol_names) = rar_release_r("mappedcorrupt", Some(30));
    let victim = |file: &str, suffix: &str| {
        fx.articles
            .keys()
            .find(|k| k.contains(file) && k.ends_with(suffix))
            .unwrap()
            .clone()
    };
    let chaos = Chaos {
        corrupt: [
            victim("r_part1_rar", "-3@mock>"),
            victim("r_part2_rar", "-4@mock>"),
            victim("r_part3_rar", "-2@mock>"),
        ]
        .into(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        log.contains("(native, mapped:"),
        "repair did not take the mapped path:\n{log}"
    );
    // The regression itself: a cured decode error must not be re-read as
    // an unverifiable write.
    assert!(
        !log.contains("hit a write error"),
        "decode errors the repair cured were charged as write errors:\n{log}"
    );
    let mkv = std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(mkv, inner, "extracted bytes differ after mapped repair");
    for v in &vol_names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must never exist on disk:\n{log}"
        );
    }
}

/// M2c.1: when every damaged file is a mapped store-mode slot, repair
/// goes straight INTO the extracted output through the block→payload
/// mapping - volume files must never exist on disk and no re-extract
/// pass may run.
#[tokio::test(flavor = "multi_thread")]
async fn damaged_post_repairs_into_output_without_volumes() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let (fx, inner, vol_names) = rar_release("mappedrepair", true);
    // Mid-volume DATA articles only - headers arrive, every volume maps.
    let victim = |file: &str, suffix: &str| {
        fx.articles
            .keys()
            .find(|k| k.contains(file) && k.ends_with(suffix))
            .unwrap()
            .clone()
    };
    let chaos = Chaos {
        missing: [
            victim("r_part2_rar", "-3@mock>"),
            victim("r_part2_rar", "-5@mock>"),
            victim("r_part3_rar", "-4@mock>"),
        ]
        .into(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        log.contains("(native, mapped:"),
        "repair did not take the mapped path:\n{log}"
    );
    assert!(
        !log.contains("materializing volumes for repair"),
        "volumes were materialized:\n{log}"
    );
    assert!(
        !log.contains("re-extracting"),
        "a re-extract pass ran:\n{log}"
    );
    let mkv = std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(mkv, inner, "extracted bytes differ after mapped repair");
    for v in &vol_names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must never exist on disk:\n{log}"
        );
    }
}

/// M2c.5 speculative prefetch: a slow download gives the watcher time to
/// fetch recovery volumes that may cover the WHOLE deficit before
/// settle. Repair must still run - `needed == 0` is a fetch answer, not
/// a damage verdict (gating repair on it shipped bad blocks as a
/// "clean download" with exit 0).
///
/// The mock refuses in the bare form (no echoed id), so the verdict
/// takes TWO asks since the 6 Aug soft-430 contract: the first refusal
/// defers and requeues, the confirming repeat declares. The pad file
/// below keeps the download running long past that second ask - in the
/// unpadded release the whole job was about one pipeline-depth long, so
/// the confirmation could never beat the drain and the watcher's poll
/// found the damage only after its stop flag (the 7 Aug nightly red).
/// The requeue jumping the queue (pool/session.rs) is what puts the
/// confirming ask one pipeline-depth after the first, instead of at
/// drain-end; this test is the end-to-end pin for that latency.
#[tokio::test(flavor = "multi_thread")]
async fn speculative_prefetch_covers_deficit_and_repair_still_runs() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let (mut fx, inner, _vol_names) = rar_release("specpre", true);
    let pad = payload(2_400_000, 11);
    fx.add_file("pad.bin", &pad, 60_000);
    let victim = fx
        .articles
        .keys()
        .find(|k| k.contains("r_part2_rar") && k.ends_with("-3@mock>"))
        .unwrap()
        .clone();
    let chaos = Chaos {
        missing: [victim].into(),
        // Slow every body so the download outlives the watcher's poll +
        // side fetch - the deferred Missing verdict lands mid-download.
        delay_ms: 150,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        log.contains("prefetching recovery volume"),
        "speculative prefetch never fired:\n{log}"
    );
    assert!(
        log.contains("repair complete"),
        "repair must run even when the prefetch covered the deficit:\n{log}"
    );
    assert!(
        !log.contains("clean download"),
        "damaged post must never report a clean download:\n{log}"
    );
    let mkv = std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(
        mkv, inner,
        "extracted bytes differ after prefetch-covered repair"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_connection_recovers() {
    let mut fx = Fixture::new("stall");
    let data = payload(400_000, 9);
    fx.add_file("s.bin", &data, 40_000);
    let victim = fx.articles.keys().next().unwrap().clone();
    let chaos = Chaos {
        stall: [victim].into(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_READ_TIMEOUT_SECS", "2")])
    })
    .await
    .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("all 1 files complete"), "{log}");
    assert_eq!(std::fs::read(fx.dir.join("out/s.bin")).unwrap(), data);
}

#[tokio::test(flavor = "multi_thread")]
async fn stall_watchdog_breaks_a_wedged_pool() {
    // A pool bug can leave an article non-terminal, wedging the whole job
    // AFTER its bytes download - fetch_all_multi never returns, silently
    // (seen on a 190 GB low-memory run: 3 h frozen, no output). Model the
    // frozen state with a body delay far longer than the watchdog window:
    // no bytes decode, work stays outstanding, and the watchdog must dump
    // pool state and abort so the process RETURNS (fails loud, resumable)
    // instead of hanging. Without the watchdog this job would only return
    // when the 20 s delay elapsed - the assertions below (a stall report +
    // a pool dump, and a non-success exit) are true only if it fired.
    let mut fx = Fixture::new("stallwd");
    let data = payload(400_000, 21);
    fx.add_file("w.bin", &data, 40_000);
    let chaos = Chaos {
        delay_ms: 20_000, // no body arrives within the watchdog window
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(
            &cfg,
            &nzb,
            &out,
            &[
                // > 5 s so the fire lands past the pool dump's startup
                // rate-limit; still well under the 20 s body delay.
                ("NZBFAST_STALL_ABORT_SECS", "8"),
                ("NZBFAST_READ_TIMEOUT_SECS", "60"),
            ],
        )
    })
    .await
    .unwrap();

    assert!(
        !ok,
        "a wedged job must fail loud, not report success: {log}"
    );
    assert!(
        log.contains("download stalled"),
        "watchdog should report the stall: {log}"
    );
    assert!(
        log.contains("[pool-debug]"),
        "watchdog should dump pool state: {log}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_segment_id_completes_without_hanging() {
    // TODO §7: a malformed NZB repeating a <segment> id charged the pool's
    // `pending` per occurrence but credited per id - the job sat at ~100%
    // forever and only abort() escaped. Deduped (main.rs build loop + the
    // pool's own guard), the job must simply complete with correct bytes.
    // The stall-watchdog backstop turns any regression into a fast loud
    // failure instead of a 3-minute hang.
    let mut fx = Fixture::new("dupseg");
    let data = payload(400_000, 13);
    fx.add_file("d.bin", &data, 40_000);
    let dup = fx.nzb_files[0].1[2].clone();
    fx.nzb_files[0].1.push(dup);
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_STALL_ABORT_SECS", "10")])
    })
    .await
    .unwrap();
    assert!(ok, "{log}");
    assert!(
        log.contains("repeats 1 segment id"),
        "dedupe notice missing:\n{log}"
    );
    assert!(log.contains("all 1 files complete"), "{log}");
    assert!(
        !log.contains("download stalled"),
        "watchdog fired - dedupe regressed:\n{log}"
    );
    assert_eq!(std::fs::read(fx.dir.join("out/d.bin")).unwrap(), data);
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_id_across_files_repairs_the_shorted_file() {
    // The nastier duplicate shape: one message-id listed by TWO files. The
    // first file owns the article (its bytes land there); the second file
    // genuinely lacks that segment, is reported missing - not hung - and
    // PAR2 repair fills the hole.
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("dupx");
    let a = payload(300_000, 17);
    let b = payload(300_000, 23);
    fx.add_file("a.bin", &a, 40_000);
    fx.add_file("b.bin", &b, 40_000);
    assert!(fx.add_par2(20, &["a.bin", "b.bin"], 40_000));
    // b.bin's 3rd segment now claims a.bin's 3rd article id; b's real
    // article for that span is unreferenced and never fetched.
    fx.nzb_files[1].1[2].0 = fx.nzb_files[0].1[2].0.clone();
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_STALL_ABORT_SECS", "10")])
    })
    .await
    .unwrap();
    assert!(ok, "{log}");
    assert!(
        !log.contains("download stalled"),
        "watchdog fired - dedupe regressed:\n{log}"
    );
    assert!(log.contains("repair complete"), "no repair:\n{log}");
    assert_eq!(
        std::fs::read(fx.dir.join("out/a.bin")).unwrap(),
        a,
        "a.bin bytes differ"
    );
    assert_eq!(
        std::fs::read(fx.dir.join("out/b.bin")).unwrap(),
        b,
        "b.bin bytes differ"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_connections_reconnect() {
    let mut fx = Fixture::new("drop");
    let data = payload(800_000, 11);
    fx.add_file("d.bin", &data, 30_000);
    let chaos = Chaos {
        drop_after: 3, // every connection dies after 3 bodies
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("all 1 files complete"), "{log}");
    assert_eq!(std::fs::read(fx.dir.join("out/d.bin")).unwrap(), data);
}

#[tokio::test(flavor = "multi_thread")]
async fn truncated_bodies_retry() {
    let mut fx = Fixture::new("trunc");
    let data = payload(300_000, 13);
    fx.add_file("t.bin", &data, 30_000);
    // Two servers: A truncates one article mid-body (connection cut);
    // B is healthy - the requeue must land it.
    let victim = fx.articles.keys().next().unwrap().clone();
    let chaos_a = Chaos {
        truncate: [victim].into(),
        ..Default::default()
    };
    let srv_a = MockServer::start(fx.articles.clone(), chaos_a).await;
    let srv_b = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv_a, &srv_b]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("all 1 files complete"), "{log}");
    assert_eq!(std::fs::read(fx.dir.join("out/t.bin")).unwrap(), data);
}

#[tokio::test(flavor = "multi_thread")]
async fn compressed_rar_falls_back_and_unrars() {
    // Opt-in: needs working rar + unrar + par2. RARLab binaries stall in
    // Gatekeeper assessment on headless Macs (observed: dyld_start hang
    // even de-quarantined + ad-hoc signed), so this never probes them -
    // set NZBFAST_TEST_RAR=1 on a machine where `rar` is known-good.
    // The unrar invocation itself is validated in situ on the bench
    // machines (6.48 GB REMUX unpacked in 3.8 s via the bundled unrar).
    let have = |c: &str| {
        std::env::var_os("PATH")
            .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(c).is_file()))
    };
    // rar-gate: the ask IS the `have("rar")` PATH closure above plus the
    // NZBFAST_TEST_RAR=1 opt-in - a real guard the gate cannot read, because
    // its sinks and probes are name-keyed and a closure has no name (TODO
    // 221, blind spot 2). Do NOT answer this by calling rar_can_create():
    // that probe SPAWNS rar, and the whole point of the opt-in is that these
    // binaries are never spawned unprompted on a headless Mac.
    if std::env::var_os("NZBFAST_TEST_RAR").is_none()
        || !have("rar")
        || !have("unrar")
        || !have_par2()
    {
        eprintln!("skipping: rar/unrar/par2 not all installed");
        return;
    }
    let mut fx = Fixture::new("compressed");
    let inner = payload(500_000, 19);
    std::fs::write(fx.dir.join("data.bin"), &inner).unwrap();
    // Compressed (-m3) multi-volume RAR5 set.
    let st = Command::new("rar")
        .args(["a", "-m3", "-v200k", "-ep", "arch", "data.bin"])
        .stdin(std::process::Stdio::null())
        .current_dir(&fx.dir)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let mut vols: Vec<String> = std::fs::read_dir(&fx.dir)
        .unwrap()
        .filter_map(|e| {
            let n = e.unwrap().file_name().to_string_lossy().to_string();
            n.ends_with(".rar").then_some(n)
        })
        .collect();
    vols.sort();
    assert!(vols.len() >= 2, "expected multi-volume, got {vols:?}");
    std::fs::remove_file(fx.dir.join("data.bin")).unwrap();
    for v in &vols {
        let bytes = std::fs::read(fx.dir.join(v)).unwrap();
        std::fs::write(fx.dir.join(v), &bytes).unwrap();
        let tag = format!("{}-{}", v.replace('.', "_"), fx.nzb_files.len());
        let segs = make_file_articles(v, &bytes, 60_000, &tag, &mut fx.articles);
        fx.nzb_files.push((v.clone(), segs));
    }
    let vol_refs: Vec<&str> = vols.iter().map(String::as_str).collect();
    assert!(fx.add_par2(15, &vol_refs, 60_000));

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");
    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("compressed"), "no fallback notice:\n{log}");
    assert!(log.contains("unrar complete"), "unrar didn't run:\n{log}");
    assert_eq!(
        std::fs::read(fx.dir.join("out/data.bin")).unwrap(),
        inner,
        "unpacked bytes differ"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn preflight_flags_impossible() {
    let mut fx = Fixture::new("impossible");
    let data = payload(500_000, 15);
    fx.add_file("gone.bin", &data, 40_000);
    // Every article missing on the only server; no recovery volumes.
    let chaos = Chaos {
        missing: fx.articles.keys().cloned().collect(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();

    let out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_nzbfast"))
            .env("NZBFAST_OPEN", "1")
            .arg("--config")
            .arg(&cfg)
            .arg("check")
            .arg(&nzb)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let log = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(log.contains("IMPOSSIBLE"), "{log}");
}

/// Issue #23 at the pre-flight boundary: the reporter's exact post -
/// payload whole, one absent article in a single-segment `.nfo`, 51
/// spare recovery blocks in the NZB.
///
/// The old verdict weighed 1 missing article against 51 blocks and
/// printed REPAIRABLE, a repair that can never happen: nothing covers a
/// `.nfo` the recovery set does not name. The downloader now completes
/// such a job and drops the file (f73cb362, 13332dfa), so pre-flight has
/// to predict THAT and not a heal.
///
/// The `.mkv` is here to hold the other half of the rule in place. A
/// version that simply stopped counting missing articles would pass on
/// the `.nfo` alone, so the second leg re-runs the same post with the
/// PAYLOAD article missing instead and demands the repair verdict back.
#[tokio::test(flavor = "multi_thread")]
async fn preflight_does_not_promise_a_repair_for_an_uncovered_nfo() {
    for gone in ["release_nfo", "release_mkv"] {
        let mut fx = Fixture::new(&format!("preflight_meta_{gone}"));
        fx.add_file("release.mkv", &payload(400_000, 9), 40_000);
        fx.add_file("release.nfo", b"scene notes", 40_000);
        // Recovery volumes never reach the STAT sample - they exist here
        // only for the block budget the verdict is weighed against.
        fx.add_file("release.vol000+51.par2", &payload(4_000, 3), 40_000);
        let chaos = Chaos {
            missing: fx
                .articles
                .keys()
                .filter(|k| k.contains(gone))
                .cloned()
                .collect(),
            ..Default::default()
        };
        assert!(!chaos.missing.is_empty(), "nothing selected for {gone}");
        let srv = MockServer::start(fx.articles.clone(), chaos).await;
        let cfg = fx.write_config(&[&srv]);
        let nzb = fx.write_nzb();

        let out = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_nzbfast"))
                .env("NZBFAST_OPEN", "1")
                .arg("--config")
                .arg(&cfg)
                .arg("check")
                .arg(&nzb)
                .arg("--sample")
                .arg("100")
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        let log = String::from_utf8_lossy(&out.stdout).to_string();
        if gone == "release_nfo" {
            assert!(log.contains("COMPLETE"), "{log}");
            assert!(!log.contains("REPAIRABLE"), "promised a repair:\n{log}");
            assert!(log.contains("release.nfo"), "unnamed metadata:\n{log}");
        } else {
            assert!(log.contains("REPAIRABLE"), "{log}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn kill9_resume_completes_without_refetching_everything() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    // Big enough that a mid-download SIGKILL leaves real progress behind.
    let mut fx = Fixture::new("resume");
    let data = payload(3_000_000, 21);
    fx.add_file("big.bin", &data, 25_000); // 120 articles
    assert!(fx.add_par2(10, &["big.bin"], 25_000));
    let total_articles = fx.articles.len() as u64;
    // Paced for the same reason as the direct-extract sibling below: an
    // unpaced server on a busy machine can finish all 120 articles before
    // the poll loop ever sees 40%, and a kill after completion leaves
    // nothing to resume.
    let srv = MockServer::start(
        fx.articles.clone(),
        Chaos {
            delay_ms: 10,
            ..Chaos::default()
        },
    )
    .await;
    let served = srv.served.clone();
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    // Run 1: kill -9 once ~40% of the articles have been served AND the
    // journal has recorded real progress for run 2 to resume from.
    {
        let cfg = cfg.clone();
        let nzb = nzb.clone();
        let out = out.clone();
        let served = served.clone();
        tokio::task::spawn_blocking(move || {
            // Paced at 2/2 rather than GET_CONNS/GET_WINDOW - see the
            // fixture comment above: an unpaced fleet can finish before
            // the poll loop below ever sees the kill threshold.
            let run = run_get_spawn(&cfg, &nzb, &out, &[], &[], 2, 2);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let journal = out.join(".nzbfast.journal");
            while served.load(std::sync::atomic::Ordering::Relaxed) < total_articles * 2 / 5
                || !std::fs::read_to_string(&journal).is_ok_and(|s| s.lines().count() > 1)
            {
                if std::time::Instant::now() > deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            run.kill9();
        })
        .await
        .unwrap();
    }
    let served_run1 = served.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        served_run1 >= total_articles * 2 / 5,
        "run 1 made no progress ({served_run1}/{total_articles})"
    );

    // Run 2: must resume, complete, verify clean, and not refetch what
    // run 1 already journaled.
    let (log, ok) = {
        let cfg = cfg.clone();
        let nzb = nzb.clone();
        let out = out.clone();
        tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
            .await
            .unwrap()
    };
    assert!(ok, "{log}");
    assert!(
        log.contains("article(s) already on disk"),
        "no resume banner:\n{log}"
    );
    assert!(
        log.contains("clean download") || log.contains("repair complete"),
        "{log}"
    );
    assert_eq!(std::fs::read(fx.dir.join("out/big.bin")).unwrap(), data);
    let served_total = served.load(std::sync::atomic::Ordering::Relaxed);
    let refetched = served_total - served_run1;
    // In-flight-at-kill articles (≤ conns × window + channel slack) may
    // refetch; the bulk must not.
    assert!(
        refetched < total_articles,
        "resume refetched everything ({refetched}/{total_articles})"
    );
    // Journal removed after the verified finish.
    assert!(!fx.dir.join("out/.nzbfast.journal").exists());
}

/// The 2026-07 bench4 "honest loss": kill -9 mid-download of a store-mode
/// RAR job being DIRECT-EXTRACTED. The bytes land in the extracted inner
/// file, not in any volume file, so the v1 journal covered nothing and a
/// resume refetched the whole pre-kill payload (15.3 GB vs NZBGet's
/// 0.2 GB). The placement journal must record where each article's bytes
/// physically went, the resume must copy them back into volume files
/// instead of refetching, and PAR2 must verify every restored byte.
#[tokio::test(flavor = "multi_thread")]
async fn kill9_resume_direct_extract_refetches_little() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("resume-rar");
    let inner = payload(3_000_000, 33);
    let n_vols = 4;
    let per = inner.len() / n_vols;
    let mut vol_names: Vec<String> = Vec::new();
    // WinRAR-true: volume 0's piece is one byte longer than the rest.
    let mut pos = 0usize;
    for i in 0..n_vols {
        let len = if i == 0 {
            per + 1
        } else if i < n_vols - 1 {
            per
        } else {
            inner.len() - pos
        };
        let part = &inner[pos..pos + len];
        pos += len;
        let vol = fixtures::rar5_volume_n_of(
            &[("movie.mkv", inner.len() as u64, part, i > 0, i < n_vols - 1)],
            i as u64,
            n_vols as u64,
        );
        let name = format!("r.part{}.rar", i + 1);
        fx.add_file(&name, &vol, 25_000);
        vol_names.push(name);
    }
    {
        let names: Vec<&str> = vol_names.iter().map(String::as_str).collect();
        assert!(fx.add_par2(20, &names, 25_000), "par2 create failed");
    }
    let total_articles = fx.articles.len() as u64;
    // Pace the network so decode and placement keep up with the request
    // counter. Unpaced, a machine busy with the rest of the suite can
    // serve 40% of the articles while the client has journaled nothing,
    // and the kill lands before the first placement record exists.
    let srv = MockServer::start(
        fx.articles.clone(),
        Chaos {
            delay_ms: 10,
            ..Chaos::default()
        },
    )
    .await;
    let served = srv.served.clone();
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    // Run 1: kill -9 once ~40% of the articles have been served AND the
    // direct extractor has journaled at least one placement.
    {
        let cfg = cfg.clone();
        let nzb = nzb.clone();
        let out = out.clone();
        let served = served.clone();
        tokio::task::spawn_blocking(move || {
            // Paced at 2/2 rather than GET_CONNS/GET_WINDOW - see the
            // fixture comment above: an unpaced machine can serve 40% of
            // the articles before the client has journaled anything.
            let run = run_get_spawn(&cfg, &nzb, &out, &[], &[], 2, 2);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let journal = out.join(".nzbfast.journal");
            while served.load(std::sync::atomic::Ordering::Relaxed) < total_articles * 2 / 5
                || !std::fs::read_to_string(&journal)
                    .is_ok_and(|s| s.lines().any(|line| line.starts_with("R ")))
            {
                if std::time::Instant::now() > deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            run.kill9();
        })
        .await
        .unwrap();
    }
    let served_run1 = served.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        served_run1 >= total_articles * 2 / 5,
        "run 1 made no progress ({served_run1}/{total_articles})"
    );
    // The core of the fix: direct-extracted articles ARE journal-covered
    // (placement lines). Pre-fix this count was zero.
    let journal_txt = std::fs::read_to_string(fx.dir.join("out/.nzbfast.journal")).unwrap();
    let placed_run1 = journal_txt.lines().filter(|l| l.starts_with("R ")).count() as u64;
    assert!(
        placed_run1 > 0,
        "no placement records after kill - direct-extracted articles not journaled:\n{journal_txt}"
    );
    // Every `R` needs its `H` content commitment, or the resume cannot
    // authenticate the record and refetches the article anyway. Only a
    // real journal can show this: the seam that decides it is the decode
    // loop's, where the wire CRC is absent for a delegated check, a post
    // with no pcrc32, the bare-LF fallback and every clamped article.
    let ids = |p: &str| -> std::collections::HashSet<&str> {
        journal_txt
            .lines()
            .filter_map(|l| l.strip_prefix(p)?.rsplit_once(' ').map(|(_, i)| i))
            .collect()
    };
    let owed: Vec<&str> = ids("R ").difference(&ids("H ")).copied().collect();
    assert!(owed.is_empty(), "placements with no commitment: {owed:?}");

    // Run 2: restore instead of refetch, verify, re-extract.
    let (log, ok) = {
        let cfg = cfg.clone();
        let nzb = nzb.clone();
        let out = out.clone();
        tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
            .await
            .unwrap()
    };
    assert!(ok, "{log}");
    assert!(
        log.contains("[resume] restored"),
        "no restore banner:\n{log}"
    );
    assert!(
        log.contains("article(s) already on disk"),
        "no resume banner:\n{log}"
    );
    assert!(
        log.contains("clean download") || log.contains("repair complete"),
        "{log}"
    );
    // Every journal-placed article was restored, not refetched: run 2's
    // article count stays within the un-journaled remainder (+1 slack for
    // a served-but-undecoded article at the kill boundary).
    let refetched = served.load(std::sync::atomic::Ordering::Relaxed) - served_run1;
    assert!(
        refetched <= total_articles - placed_run1 + 1,
        "resume refetched journaled articles ({refetched} of {total_articles}, {placed_run1} were placed)"
    );
    // End state: extracted output byte-identical, volumes cleaned up,
    // journal gone after the verified finish.
    assert_eq!(std::fs::read(fx.dir.join("out/movie.mkv")).unwrap(), inner);
    for v in &vol_names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} left behind after re-extraction:\n{log}"
        );
    }
    assert!(!fx.dir.join("out/.nzbfast.journal").exists());
}

/// Plaintext-once phase 2, end to end: an encrypted store set decrypts
/// in-stream (the default), its articles journal as D records once
/// their seams settle, and a SIGKILL mid-download resumes by
/// RE-ENCRYPTING the on-disk plaintext back into posted volume bytes -
/// refetching only what was never journaled. No PAR2 on purpose: the
/// restored bytes must be right on their own, and the final payload
/// equality is the proof.
#[tokio::test(flavor = "multi_thread")]
async fn kill9_resume_instream_encrypted_refetches_little() {
    let mut fx = Fixture::new("resume-enc-d");
    let inner = payload(6_000_000, 91);
    let enc = fixtures::encrypt_file("hunter2", &inner, 27);
    let cipher = enc.cipher.clone();
    let n_vols = 3;
    let per = cipher.len() / n_vols;
    for i in 0..n_vols {
        let end = if i == n_vols - 1 {
            cipher.len()
        } else {
            (i + 1) * per
        };
        let vol = fixtures::rar5_volume_enc(
            &[("movie.mkv", &enc, i * per..end, i > 0, i < n_vols - 1)],
            Some(i as u64),
        );
        fx.add_file(&format!("e.part{}.rar", i + 1), &vol, 25_000);
    }
    let total_articles = fx.articles.len() as u64;
    // Pace the network enough for decode/seam settlement to run before
    // the request counter reaches the kill threshold. Without this the
    // loop below can kill a fast local run after BODY writes complete but
    // before any decoder has had a chance to emit its first D record.
    let srv = MockServer::start(
        fx.articles.clone(),
        Chaos {
            delay_ms: 10,
            ..Chaos::default()
        },
    )
    .await;
    let served = srv.served.clone();
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    // Run 1: kill -9 once ~60% of the articles have been served.
    {
        let (cfg, nzb, out, served) = (cfg.clone(), nzb.clone(), out.clone(), served.clone());
        tokio::task::spawn_blocking(move || {
            // `--password` is a `get`-subcommand argument, not a global
            // one, so this goes through `run_get_spawn_sub` (whose
            // `sub_args` land after the subcommand's own flags) rather
            // than `run_get_spawn` - see `e2e_resume::kill9_run1`'s
            // identical note.
            let run = run_get_spawn_sub(&cfg, &nzb, &out, &[], &["--password", "hunter2"], 2, 2);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let journal = out.join(".nzbfast.journal");
            while served.load(std::sync::atomic::Ordering::Relaxed) < total_articles * 3 / 5
                || !std::fs::read_to_string(&journal)
                    .is_ok_and(|s| s.lines().any(|line| line.starts_with("D ")))
            {
                if std::time::Instant::now() > deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            run.kill9();
        })
        .await
        .unwrap();
    }
    let served_run1 = served.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        served_run1 >= total_articles * 3 / 5,
        "run 1 made no progress ({served_run1}/{total_articles})"
    );
    // The point of phase 2: in-stream decrypted articles ARE journaled
    // (D records), with their E facts alongside.
    let journal_txt = std::fs::read_to_string(fx.dir.join("out/.nzbfast.journal")).unwrap();
    let placed_run1 = journal_txt.lines().filter(|l| l.starts_with("D ")).count() as u64;
    assert!(
        placed_run1 > 0,
        "no D records after kill - plaintext-once articles not journaled:\n{journal_txt}"
    );
    assert!(
        journal_txt.lines().any(|l| l.starts_with("E ")),
        "no E record:\n{journal_txt}"
    );

    // Run 2: restore by re-encryption, refetch only the remainder.
    let (log, ok) = {
        let (cfg, nzb, out) = (cfg.clone(), nzb.clone(), out.clone());
        tokio::task::spawn_blocking(move || {
            // Same `--password`-is-subcommand-local reason as run 1
            // above; routed through `harness::output_under_test`.
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_nzbfast"));
            cmd.env("NZBFAST_OPEN", "1")
                .arg("--config")
                .arg(&cfg)
                .arg("get")
                .arg(&nzb)
                .arg("--out")
                .arg(&out)
                .arg("--password")
                .arg("hunter2")
                .arg("--connections")
                .arg("4")
                .arg("--window")
                .arg("3");
            let o = harness::output_under_test(&mut cmd);
            (
                // stdout/stderr are separate pipes with no shared clock -
                // label the seam so a bare join can't be misread as one
                // chronology. Copy the comment along with the string.
                format!(
                    "{}\n----- stderr (a SEPARATE stream: not in sequence with stdout above) -----\n{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
                o.status.success(),
            )
        })
        .await
        .unwrap()
    };
    assert!(ok, "{log}");
    assert!(
        log.contains("[resume] restored"),
        "no restore banner:\n{log}"
    );
    let refetched = served.load(std::sync::atomic::Ordering::Relaxed) - served_run1;
    assert!(
        refetched <= total_articles - placed_run1 + 2,
        "resume refetched journaled articles ({refetched} of {total_articles}, {placed_run1} placed)"
    );
    assert_eq!(std::fs::read(fx.dir.join("out/movie.mkv")).unwrap(), inner);
    assert!(!fx.dir.join("out/.nzbfast.journal").exists());
}

/// M14e tiers: a level-1 fill server serves ONLY the articles the
/// level-0 primary 430s - pay-per-GB economics enforced by the gate.
#[tokio::test(flavor = "multi_thread")]
async fn fill_server_fetches_only_missing() {
    let mut fx = Fixture::new("tiers");
    let data = payload(400_000, 21);
    fx.add_file("t.bin", &data, 40_000);
    let all_ids: Vec<String> = fx.articles.keys().cloned().collect();
    let n_total = all_ids.len() as u64;
    // Primary is missing exactly 3 articles.
    let mut chaos_a = Chaos::default();
    for id in all_ids.iter().take(3) {
        chaos_a.missing.insert(id.clone());
    }
    let srv_a = MockServer::start(fx.articles.clone(), chaos_a).await;
    let srv_b = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg_path = fx.dir.join("config.json");
    std::fs::write(
        &cfg_path,
        format!(
            "{{\"servers\":[{{\"host\":\"{}\",\"port\":{},\"tls\":false}},{{\"host\":\"{}\",\"port\":{},\"tls\":false,\"level\":1}}]}}",
            srv_a.addr.ip(),
            srv_a.addr.port(),
            srv_b.addr.ip(),
            srv_b.addr.port()
        ),
    )
    .unwrap();
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg_path, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("all 1 files complete"), "{log}");
    assert_eq!(std::fs::read(fx.dir.join("out/t.bin")).unwrap(), data);
    let a = srv_a.served.load(std::sync::atomic::Ordering::Relaxed);
    let b = srv_b.served.load(std::sync::atomic::Ordering::Relaxed);
    // The fill server may pick up a stale-article dup at the tail, but
    // must never take bulk work (primary was missing only 3).
    assert!(b <= 5, "fill server served {b} of {n_total} (primary {a})");
    assert!(a >= n_total - 3, "primary under-served: {a} of {n_total}");
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_everywhere_reported_not_hung() {
    // A missing article with NO par2: the download must terminate and
    // report, not hang (termination-race regression guard).
    let mut fx = Fixture::new("missing");
    let data = payload(300_000, 17);
    fx.add_file("m.bin", &data, 30_000);
    let victim = fx.articles.keys().next().unwrap().clone();
    let chaos = Chaos {
        missing: [victim].into(),
        ..Default::default()
    };
    let srv_a = MockServer::start(fx.articles.clone(), chaos.clone()).await;
    let srv_b = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv_a, &srv_b]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    // Terminates (doesn't hang) AND exits nonzero: an incomplete,
    // unrepairable download must read as FAILED (M14b - an *arr importing
    // a holey file would be worse than the hang this test guards against).
    assert!(!ok, "incomplete download must exit nonzero\n{log}");
    assert!(log.contains("1 missing"), "{log}");
    assert!(log.contains("download incomplete"), "{log}");
}

/// A wholly dead post must be DRIVEN to terminal-missing, not abandoned
/// by the stall watchdog.
///
/// 31 Jul, live: a 30-day-old post whose every article was gone (a STAT
/// probe found 0 of 306 alive on any of five servers) failed a manual
/// retry as "the connection pool stalled ... this is a fault on THIS
/// machine or its link, not evidence that anything is missing from the
/// post - most of the outstanding articles were never requested". Both
/// halves were wrong: the post really was missing, and the pool had not
/// wedged. The watchdog had aborted a run that was working perfectly.
///
/// The watchdog's freeze signal is DECODED BYTES, and a dead post decodes
/// zero bytes by definition - for as long as it takes to ask every server
/// for every article. `outstanding` was falling the whole time, which is
/// the pool making steady progress, but nothing reads it that way, so any
/// dead post whose 430 ladder outlasts the window is aborted mid-queue
/// and then described as a fault on the user's own machine.
///
/// Scaled down here (a short window, a 430 that costs a round trip like a
/// real one) but identical in shape: the run must ask for every article
/// and return the missing verdict, never the stall.
#[tokio::test(flavor = "multi_thread")]
async fn dead_post_is_driven_to_missing_not_abandoned_as_a_stall() {
    let mut fx = Fixture::new("deadpost-stall");
    let data = payload(2_000_000, 41);
    fx.add_file("gone.bin", &data, 10_000); // 200 articles
    // Old enough to be a takedown rather than a propagation gap.
    fx.date = unix_now() - 30 * 86_400;
    // Every article 430s everywhere, and each refusal costs a round trip.
    // 200 articles at 80 ms, 4 connections 3 deep, is many seconds of pure
    // refusals - well past the 1 s window set below, with zero bytes
    // decoded throughout. That ratio is the live one: the real post's 430
    // ladder simply outlasted the default 180 s.
    let chaos = Chaos {
        missing: fx.articles.keys().cloned().collect(),
        missing_delay_ms: 80,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");
    let n_articles = fx.articles.len();

    // Run twice: the second resumes from the journal, which is how the
    // live case was hit (a manual retry of a job that already failed).
    for pass in 1..=2 {
        let (cfg, nzb, out) = (cfg.clone(), nzb.clone(), out.clone());
        let (log, ok) = tokio::task::spawn_blocking(move || {
            run_get(&cfg, &nzb, &out, &[("NZBFAST_STALL_ABORT_SECS", "1")])
        })
        .await
        .unwrap();
        assert!(!ok, "pass {pass}: a dead post must exit nonzero\n{log}");
        assert!(
            !log.contains("download stalled"),
            "pass {pass}: the watchdog aborted a run that was resolving \
             articles steadily - a dead post decodes zero bytes by \
             definition, which is not a wedge:\n{log}"
        );
        assert!(
            !log.contains("recovered from a stalled pool"),
            "pass {pass}: the tail was abandoned:\n{log}"
        );
        // The verdict has to be about the post, not about this machine.
        assert!(
            !log.contains("fault on THIS machine"),
            "pass {pass}: a genuinely dead post was blamed on the user's \
             own link:\n{log}"
        );
    }
    // Every article was actually ASKED for - the live message's "most of
    // the outstanding articles were never requested" is the tell that the
    // queue was abandoned rather than driven to terminal.
    let asked: std::collections::HashSet<String> =
        srv.body_log.lock().unwrap().iter().cloned().collect();
    assert_eq!(
        asked.len(),
        n_articles,
        "only {} of {n_articles} article(s) were ever requested - the run \
         gave up on the rest",
        asked.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn retention_routes_old_post_around_short_server() {
    // Both servers carry every article, but server A's retention (10 days)
    // can't cover a 30-day-old post - it must serve ZERO bodies while B
    // (unlimited) serves everything (M14e per-server retention routing).
    let mut fx = Fixture::new("retention-old");
    let data = payload(2_000_000, 23);
    fx.add_file("old.bin", &data, 20_000); // 100 articles
    fx.date = unix_now() - 30 * 86_400;
    let srv_a = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let srv_b = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config_retention(&[(&srv_a, 10), (&srv_b, 0)]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("all 1 files complete"), "{log}");
    assert_eq!(
        srv_a.served.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "retention-excluded server must serve zero bodies:\n{log}"
    );
    assert!(srv_b.served.load(std::sync::atomic::Ordering::Relaxed) > 0);
    assert_eq!(std::fs::read(fx.dir.join("out/old.bin")).unwrap(), data);
}

#[tokio::test(flavor = "multi_thread")]
async fn retention_fresh_post_uses_short_retention_server() {
    // Same pair of servers, but the post is fresh - the 10-day server is
    // back inside its window and must take a share of the bulk again.
    let mut fx = Fixture::new("retention-fresh");
    let data = payload(2_000_000, 29);
    fx.add_file("fresh.bin", &data, 20_000); // 100 articles
    fx.date = unix_now();
    let srv_a = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let srv_b = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config_retention(&[(&srv_a, 10), (&srv_b, 0)]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("all 1 files complete"), "{log}");
    assert!(
        srv_a.served.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "short-retention server must serve fresh posts:\n{log}"
    );
    assert_eq!(std::fs::read(fx.dir.join("out/fresh.bin")).unwrap(), data);
}

#[tokio::test(flavor = "multi_thread")]
async fn retention_unservable_everywhere_reports_missing_not_hung() {
    // Every configured server is retention-excluded for this old post:
    // articles must be reported Missing immediately (never requested,
    // no hang on a queue nobody can pop).
    let mut fx = Fixture::new("retention-none");
    let data = payload(300_000, 31);
    fx.add_file("gone.bin", &data, 30_000);
    fx.date = unix_now() - 30 * 86_400;
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config_retention(&[(&srv, 10)]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    // Terminates promptly AND fails loudly (an unservable post is an
    // incomplete download - same contract as missing_everywhere).
    assert!(!ok, "unservable download must exit nonzero\n{log}");
    assert!(log.contains("missing"), "{log}");
    assert_eq!(
        srv.served.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "no BODY may be issued for unservable articles:\n{log}"
    );
}

/// M15: a tiny --mem-limit must degrade to settle read-back, never to
/// swap or failure. A single 20 MB PAR2 block straddles every article,
/// and the 64 MB budget's ~19 MB partials slice can never buffer it -
/// live verification must spill it to settle read-back, and the job must
/// STILL complete verified and byte-identical.
#[tokio::test(flavor = "multi_thread")]
async fn tiny_mem_budget_spills_and_completes() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("membudget");
    let data = payload(30_000_000, 23);
    fx.add_file("big.bin", &data, 300_000);
    // ONE 20 MB block: it can never fit the 64M budget's ~19 MB partials
    // slice, so spill is deterministic regardless of arrival order.
    assert!(
        fx.add_par2_opts(5, Some(30_000_000), &["big.bin"], 300_000),
        "par2 create failed"
    );
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    // Full-MD5 mode: boundary blocks are held as BYTES, so the 20 MB
    // block can't fit the budget slice and must spill to read-back.
    // (The default fast mode no longer buffers bytes at all - see the
    // companion test below.)
    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get_args(
            &cfg,
            &nzb,
            &out,
            &[("NZBFAST_FAST_VERIFY", "0")],
            &["--mem-limit", "64M"],
        )
    })
    .await
    .unwrap();
    assert!(ok, "{log}");
    // The budget forced spill (blocks left for read-back)…
    let spilled: u64 = log
        .split(" blocks to read-back")
        .next()
        .and_then(|pre| pre.rsplit('(').next())
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or(0);
    assert!(
        spilled > 0,
        "expected partial-buffer spill under 64M budget:\n{log}"
    );
    // …verification still passed without repair…
    assert!(log.contains("clean download - no repair"), "{log}");
    assert!(log.contains("[mem] peak RSS"), "{log}");
    // …and the bytes are perfect.
    assert_eq!(std::fs::read(fx.dir.join("out/big.bin")).unwrap(), data);
}

/// B1: the same 20 MB-block set under the same 64 M budget, default
/// (fast) verify - boundary fragments are tracked as composable CRC32s,
/// no bytes are buffered, so NOTHING spills and every block verifies
/// in-stream. This is the low-RAM win the CRC-parts design exists for.
#[tokio::test(flavor = "multi_thread")]
async fn tiny_mem_budget_fast_verify_never_spills() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("membudget-b1");
    let data = payload(30_000_000, 23);
    fx.add_file("big.bin", &data, 300_000);
    assert!(
        fx.add_par2_opts(5, Some(30_000_000), &["big.bin"], 300_000),
        "par2 create failed"
    );
    // A server that delivers at a plausible rate rather than at memcpy
    // speed. Trimming releases what the decoder has already READ, so a
    // mock that hands over 40 MB in 0.3 s is testing the case trimming
    // cannot help (arrivals outrunning decode, which correctly demotes),
    // not the case it exists for.
    let chaos = Chaos {
        delay_ms: 60,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get_args(&cfg, &nzb, &out, &[], &["--mem-limit", "64M"])
    })
    .await
    .unwrap();
    assert!(ok, "{log}");
    assert!(
        log.contains("(0 blocks to read-back)"),
        "fast verify must hold zero bytes and spill nothing:\n{log}"
    );
    assert!(log.contains("clean download - no repair"), "{log}");
    assert!(
        log.contains(" 0 by read-back"),
        "settle still re-reading:\n{log}"
    );
    // Instrument-first: every job reports its verified-CRC reuse
    // geometry, and this set is the mismatched shape the census exists
    // to catch - 100 articles of 300 kB against ONE 30 MB block, so not
    // a single article is a block and nothing could be reused. (The
    // counting rules themselves are pinned in nzbkit's live.rs.)
    assert!(
        log.contains("[crc-geometry] 0/100 articles"),
        "reuse geometry line missing or miscounted:\n{log}"
    );
    assert_eq!(std::fs::read(fx.dir.join("out/big.bin")).unwrap(), data);
}

/// B1 × M15b: the same oversized-block set, but activation is forced to
/// land LAST, so the backfill (not the decoders) feeds most of the block.
/// Backfilled spans are re-reads of bytes this run decoded under a passing
/// yEnc pcrc32, so they compose CRC parts exactly like fresh ones. Feeding
/// them as generic disk spans instead demanded a 30 MB byte buffer for the
/// block, blew the 19 MB partials slice of a 64 M budget, and dumped the
/// block back on settle read-back - the flake B1 showed whenever any
/// article happened to beat activation (4 of 6 runs, and on v1.0.6 too).
#[tokio::test(flavor = "multi_thread")]
async fn backfilled_spans_compose_crcs_under_a_tiny_budget() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("membudget-b1-backfill");
    let data = payload(30_000_000, 23);
    fx.add_file("big.bin", &data, 300_000);
    assert!(
        fx.add_par2_opts(5, Some(30_000_000), &["big.bin"], 300_000),
        "par2 create failed"
    );
    // Stall every par2-main article's first request: activation waits on
    // the pre-byte floor + retry, by which time the payload has landed.
    let par2_ids: Vec<String> = fx
        .nzb_files
        .iter()
        .filter(|(name, _)| name.ends_with(".par2"))
        .flat_map(|(_, segs)| segs.iter().map(|(id, _, _)| format!("<{id}>")))
        .collect();
    assert!(!par2_ids.is_empty());
    let chaos = Chaos {
        stall: par2_ids.into_iter().collect(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    // --window 1 for the same reason as the M15b test below: pipelining
    // would trap big.bin's offset-0 segment behind the stalled par2
    // article on one connection.
    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get_win(
            &cfg,
            &nzb,
            &out,
            &[("NZBFAST_READ_TIMEOUT_SECS", "2")],
            &["--mem-limit", "64M"],
            1,
        )
    })
    .await
    .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("backfilled"), "backfill never ran:\n{log}");
    assert!(
        log.contains("(0 blocks to read-back)"),
        "backfilled spans must compose CRCs, not buffer bytes:\n{log}"
    );
    assert!(
        log.contains(" 0 by read-back"),
        "settle still re-reading:\n{log}"
    );
    assert!(log.contains("clean download - no repair"), "{log}");
    assert_eq!(std::fs::read(fx.dir.join("out/big.bin")).unwrap(), data);
}

/// M15b: spans decoded BEFORE the PAR2 set activates are hashed by the
/// in-download backfill pass, not re-read at settle. Stalling the par2
/// main article's first request delays activation until every data
/// article has already landed - the worst case that used to re-read the
/// whole payload at settle must now settle with ZERO read-back.
#[tokio::test(flavor = "multi_thread")]
async fn pre_activation_spans_backfill_not_settle_readback() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("backfill");
    let data = payload(4_000_000, 27);
    fx.add_file("b.bin", &data, 60_000);
    assert!(fx.add_par2(10, &["b.bin"], 60_000), "par2 create failed");
    // Stall the FIRST request of every par2-main article: activation
    // can't happen until the pre-byte floor fires and the retry lands -
    // by which time the whole 4 MB payload has arrived pre-activation.
    let par2_ids: Vec<String> = fx
        .nzb_files
        .iter()
        .filter(|(name, _)| name.ends_with(".par2"))
        .flat_map(|(_, segs)| segs.iter().map(|(id, _, _)| format!("<{id}>")))
        .collect();
    assert!(!par2_ids.is_empty());
    let chaos = Chaos {
        stall: par2_ids.into_iter().collect(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    // --window 1: with pipelining, b.bin's offset-0 segment (queued right
    // after the par2 main) can ride the SAME connection as the stalled
    // par2 article and sit trapped behind it for the whole 2 s. The slot
    // then can't classify, every decoded span is held in memory instead
    // of written, and if the par2 retry decodes before the offset-0 retry
    // the backfill's coverage gate skips everything (fed == 0, flaky).
    // One request per connection guarantees the offset-0 article lands on
    // a free connection immediately, so all pre-activation spans are on
    // disk by the time the set activates.
    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get_win(
            &cfg,
            &nzb,
            &out,
            &[("NZBFAST_READ_TIMEOUT_SECS", "2")],
            &[],
            1,
        )
    })
    .await
    .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("backfilled"), "backfill never ran:\n{log}");
    assert!(
        log.contains(" 0 by read-back"),
        "settle still re-reading:\n{log}"
    );
    assert!(log.contains("clean download - no repair"), "{log}");
    assert_eq!(std::fs::read(fx.dir.join("out/b.bin")).unwrap(), data);
}

/// M7b.1: a `conntune.json` next to the config (written by the daemon's
/// idle ladder probes) caps a server's connections at the probed knee.
#[tokio::test(flavor = "multi_thread")]
async fn conntune_caps_connections() {
    let mut fx = Fixture::new("conntune");
    let data = payload(300_000, 21);
    fx.add_file("t.bin", &data, 40_000);
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    std::fs::write(
        cfg.with_file_name("conntune.json"),
        format!(
            "{{\"{}\":{{\"connections\":1,\"granted\":1,\"gbps\":0.5,\"checked\":{},\"source\":\"auto\"}}}}",
            srv.addr.ip(),
            unix_now()
        ),
    )
    .unwrap();
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");
    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(
        log.contains("connection auto-tune: 127.0.0.1 capped at 1 of "),
        "tuned cap not applied:\n{log}"
    );
    // The age is part of the line: it used to end "(measured sweet
    // spot)", which reads as the provider's verdict rather than as our
    // own probe of it.
    assert!(
        log.contains(", probed 0m ago") || log.contains(", probed 1m ago"),
        "cap note does not name the sample's age:\n{log}"
    );
    assert_eq!(std::fs::read(fx.dir.join("out/t.bin")).unwrap(), data);
}

/// A SUSPECT knee (a low reading still awaiting a second probe's
/// corroboration - James: a jittery ladder said 6 of his 18) must NOT
/// cap the job: it is recorded state, not applied state.
#[tokio::test(flavor = "multi_thread")]
async fn suspect_conntune_knee_is_not_applied() {
    let mut fx = Fixture::new("conntune_suspect");
    let data = payload(300_000, 22);
    fx.add_file("t.bin", &data, 40_000);
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    std::fs::write(
        cfg.with_file_name("conntune.json"),
        format!(
            "{{\"{}\":{{\"connections\":1,\"granted\":1,\"gbps\":0.5,\"checked\":{},\"source\":\"auto\",\"suspect\":true}}}}",
            srv.addr.ip(),
            unix_now()
        ),
    )
    .unwrap();
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");
    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(
        !log.contains("connection auto-tune:"),
        "a suspect knee was applied:\n{log}"
    );
    assert_eq!(std::fs::read(fx.dir.join("out/t.bin")).unwrap(), data);
}

/// auto_connections OFF in settings.json must lift a stored knee from
/// the very next job - off means off, the user's escape hatch from a
/// bad probe (the toggle used to stop only the PROBING, and the stale
/// cap kept applying with no way to override it short of deleting
/// conntune.json by hand).
#[tokio::test(flavor = "multi_thread")]
async fn auto_connections_off_lifts_the_conntune_cap() {
    let mut fx = Fixture::new("conntune_off");
    let data = payload(300_000, 23);
    fx.add_file("t.bin", &data, 40_000);
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    std::fs::write(
        cfg.with_file_name("conntune.json"),
        format!(
            "{{\"{}\":{{\"connections\":1,\"granted\":1,\"gbps\":0.5,\"checked\":{},\"source\":\"auto\"}}}}",
            srv.addr.ip(),
            unix_now()
        ),
    )
    .unwrap();
    std::fs::write(
        cfg.with_file_name("settings.json"),
        br#"{"auto_connections":false}"#,
    )
    .unwrap();
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");
    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(
        !log.contains("connection auto-tune:"),
        "knee applied with auto_connections off:\n{log}"
    );
    assert_eq!(std::fs::read(fx.dir.join("out/t.bin")).unwrap(), data);
}

/// A knee nothing has re-measured in four re-probe intervals
/// (`conntune::EXPIRE_SECS`) must stop capping.
///
/// The defect, measured on a bench box 23 Aug 2026: `STALE_SECS` was
/// read by the daemon's idle re-prober and by nothing else, so on a box
/// whose prober never runs - this test IS one, a plain CLI `get` - one
/// ladder capped every future job for good. The instance was a
/// fifteen-day-old `granted: 32` still holding a leg asking for 48 to
/// 32, on an account that handed out 64 the moment the knee was pinned
/// away. The store is the same shape as the applied-cap test above; the
/// only difference is the clock, which is the whole point.
#[tokio::test(flavor = "multi_thread")]
async fn an_expired_conntune_knee_stops_capping() {
    let mut fx = Fixture::new("conntune_expired");
    let data = payload(300_000, 24);
    fx.add_file("t.bin", &data, 40_000);
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    std::fs::write(
        cfg.with_file_name("conntune.json"),
        format!(
            "{{\"{}\":{{\"connections\":1,\"granted\":1,\"gbps\":0.5,\"checked\":{},\"source\":\"auto\"}}}}",
            srv.addr.ip(),
            unix_now() - (29 * 86_400)
        ),
    )
    .unwrap();
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");
    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "{log}");
    assert!(
        !log.contains("capped at 1 of "),
        "a 29-day-old knee is still capping:\n{log}"
    );
    // Not applied is not the same as not said. The number the job runs
    // at changed, and the only place a user could ever see why is here.
    assert!(
        log.contains("no longer capping"),
        "the lifted cap was lifted silently:\n{log}"
    );
    assert_eq!(std::fs::read(fx.dir.join("out/t.bin")).unwrap(), data);
}

/// M32 lean verify: article CRCs are skipped once PAR2 covers a slot,
/// so a corrupted article DECODES and lands - and the PAR2 block CRC32
/// (the single remaining in-stream layer) must catch it and repair to
/// byte-identical output. The accuracy trade is bounded, never absent.
#[tokio::test(flavor = "multi_thread")]
async fn lean_verify_catches_corruption_at_the_block_layer() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("lean");
    let data = payload(600_000, 9);
    fx.add_file("payload.bin", &data, 50_000);
    assert!(fx.add_par2(20, &["payload.bin"], 50_000));
    let victim = fx
        .articles
        .keys()
        .find(|k| k.contains("payload_bin") && k.ends_with("-6@mock>"))
        .unwrap()
        .clone();
    let chaos = Chaos {
        corrupt: [victim].into(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nzbfast"));
        cmd.env("NZBFAST_OPEN", "1");
        cmd.arg("--config")
            .arg(&cfg)
            .arg("get")
            .arg(&nzb)
            .arg("--out")
            .arg(&out)
            .arg("--verify")
            .arg("lean")
            .arg("--connections")
            .arg("4");
        let o = cmd.output().expect("run nzbfast");
        // stdout/stderr are separate pipes with no shared clock - label
        // the seam so a bare join can't be misread as one chronology.
        // Copy the comment along with the string.
        let text = format!(
            "{}\n----- stderr (a SEPARATE stream: not in sequence with stdout above) -----\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        (text, o.status.success())
    })
    .await
    .unwrap();
    assert!(ok, "{log}");
    assert!(log.contains("[verify] lean"), "lean banner missing:\n{log}");
    assert!(
        log.contains("repair complete"),
        "block layer missed the corruption:\n{log}"
    );
    assert_eq!(
        std::fs::read(fx.dir.join("out/payload.bin")).unwrap(),
        data,
        "repaired bytes differ"
    );
}

// ---------------------------------------------------------------------------
// Nested one-pass "worst case" gauntlet (spec: research/nested-one-pass-spec.md)
// ---------------------------------------------------------------------------

/// First byte offset of `needle` in `hay`, skipping `skip` earlier matches.
fn find_nth(hay: &[u8], needle: &[u8], skip: usize) -> Option<usize> {
    let mut seen = 0usize;
    let mut from = 0usize;
    while from + needle.len() <= hay.len() {
        let pos = hay[from..]
            .windows(needle.len())
            .position(|w| w == needle)?;
        let at = from + pos;
        if seen == skip {
            return Some(at);
        }
        seen += 1;
        from = at + 1;
    }
    None
}

impl Fixture {
    /// Bracketed message-id of the article that carries byte `off` of
    /// `file` (articles are fixed-size slices of the decoded bytes).
    fn seg_id_at(&self, file: &str, off: usize, art: usize) -> String {
        let (_, segs) = self
            .nzb_files
            .iter()
            .find(|(n, _)| n == file)
            .unwrap_or_else(|| panic!("no nzb file {file}"));
        let idx = off / art;
        format!("<{}>", segs[idx].0)
    }
}

/// Run `par2 create` over `files` inside `dir` and return the resulting
/// packet files as (name, bytes), removing them from `dir`. None = no
/// usable par2 binary (caller skips).
fn par2_create_collect(
    dir: &Path,
    base: &str,
    redundancy: u32,
    files: &[&str],
) -> Option<Vec<(String, Vec<u8>)>> {
    let st = Command::new("par2")
        .arg("create")
        .arg(format!("-r{redundancy}"))
        .arg("-q")
        .arg(base)
        .args(files)
        .current_dir(dir)
        .status()
        .ok()?;
    if !st.success() {
        return None;
    }
    let mut par2s: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.unwrap().path();
            (p.extension().is_some_and(|x| x == "par2")).then_some(p)
        })
        .collect();
    par2s.sort();
    let mut out = Vec::new();
    for p in par2s {
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let bytes = std::fs::read(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        out.push((name, bytes));
    }
    Some(out)
}

/// Gauntlet (a): a THREE-level store post - outer volumes wrapping a mid
/// RAR set wrapping one more archive wrapping the payload - with
/// articles lost at every level of the address space SIMULTANEOUSLY:
/// (i) innermost payload data, (ii) a level-1 volume's own RAR header
/// (the same article also takes out the outer entry header in front of
/// it), and (iii) an outer volume's mid-file entry header. All of it
/// heals through the outer PAR2 set's mapped in-stream repair - rebuilt
/// blocks re-enter via patch_volume_span and re-feed every parser down
/// the chain. Payload byte-exact, no archive from any level on disk, no
/// volume materialization, rc=0.
#[tokio::test(flavor = "multi_thread")]
async fn nested_three_level_triple_damage_repairs_in_stream() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("nest3dmg");
    // Full-entropy payload: the byte-search below locates the damage
    // targets, and the structured `payload()` pattern repeats - a 48-byte
    // marker from it can false-match near offset 0 and poison the sniff
    // article by accident.
    let mut prng = 0xdeadbeefcafef00du64;
    let final_payload: Vec<u8> = (0..200_000usize)
        .map(|_| {
            prng ^= prng << 13;
            prng ^= prng >> 7;
            prng ^= prng << 17;
            (prng >> 32) as u8
        })
        .collect();
    // Level 2: one archive holding the payload.
    let inner2 = fixtures::rar5_volume(&[("final.bin", 200_000, &final_payload, false, false)]);
    // Level 1: three volumes splitting that archive.
    let (t1, t2) = (inner2.len() / 3, 2 * inner2.len() / 3);
    let m = fixtures::rar5_volume_set(&[
        &[(
            "inner2.rar",
            inner2.len() as u64,
            &inner2[..t1],
            false,
            true,
        )],
        &[(
            "inner2.rar",
            inner2.len() as u64,
            &inner2[t1..t2],
            true,
            true,
        )],
        &[(
            "inner2.rar",
            inner2.len() as u64,
            &inner2[t2..],
            true,
            false,
        )],
    ]);
    // Level 0: two outer volumes; m.part2.rar spans the outer boundary.
    let cut = m[1].len() / 2;
    let outer = fixtures::rar5_volume_set(&[
        &[
            ("m.part1.rar", m[0].len() as u64, &m[0][..], false, false),
            ("m.part2.rar", m[1].len() as u64, &m[1][..cut], false, true),
        ],
        &[
            ("m.part2.rar", m[1].len() as u64, &m[1][cut..], true, false),
            ("m.part3.rar", m[2].len() as u64, &m[2][..], false, false),
        ],
    ]);
    let (o1, o2) = (&outer[0], &outer[1]);
    let art = 1500usize;
    fx.add_file("o.part1.rar", o1, art);
    fx.add_file("o.part2.rar", o2, art);
    assert!(
        fx.add_par2(30, &["o.part1.rar", "o.part2.rar"], art),
        "par2 create failed"
    );

    // (ii) inner header: m.part2.rar's own RAR header lives at the start
    // of o1's second entry DATA - the second "inner2.rar" occurrence in
    // o1 (the first is m1's header copy). The same article also carries
    // the outer entry header directly in front of it. Never article 0.
    let ih = find_nth(o1, b"inner2.rar", 1).expect("m2 header in o1");
    assert!(
        ih / art > 0,
        "inner-header victim must not be the sniff article"
    );
    // (iii) outer header: o2's second entry header (the only place the
    // string m.part3.rar appears in o2).
    let oh = find_nth(o2, b"m.part3.rar", 0).expect("entry header in o2");
    assert!(
        oh / art > 0,
        "outer-header victim must not be the sniff article"
    );
    // (i) innermost data: a payload slice that lands in o2's data area.
    let marker = &final_payload[120_000..120_048];
    let dm = find_nth(o2, marker, 0).expect("payload marker in o2");
    assert!(
        find_nth(o2, marker, 1).is_none(),
        "marker must be unique in o2"
    );
    assert!(
        find_nth(o1, marker, 0).is_none(),
        "marker must not appear in o1"
    );
    assert!(dm / art > 0, "data victim must not be the sniff article");
    let victims = [
        fx.seg_id_at("o.part1.rar", ih, art),
        fx.seg_id_at("o.part2.rar", oh, art),
        fx.seg_id_at("o.part2.rar", dm, art),
    ];
    let uniq: std::collections::HashSet<&String> = victims.iter().collect();
    assert_eq!(uniq.len(), 3, "victims must be three distinct articles");

    let chaos = Chaos {
        missing: victims.into_iter().collect(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    // The repair must be the mapped in-stream path - no volume files.
    assert!(
        log.contains("(native, mapped:"),
        "repair did not take the mapped path:\n{log}"
    );
    assert!(
        !log.contains("materializing volumes for repair"),
        "volumes were materialized:\n{log}"
    );
    let got = std::fs::read(fx.dir.join("out/final.bin")).expect("payload extracted");
    assert_eq!(
        got, final_payload,
        "payload bytes differ after 3-level repair"
    );
    for f in [
        "o.part1.rar",
        "o.part2.rar",
        "m.part1.rar",
        "m.part2.rar",
        "m.part3.rar",
        "inner2.rar",
    ] {
        assert!(
            !fx.dir.join("out").join(f).exists(),
            "{f} must never touch disk:\n{log}"
        );
    }
}

/// Gauntlet (b): a store outer wrapping [inner volumes damaged BEFORE
/// packing + the inner par2 set that can fix them] - the poster packed a
/// broken set together with its cure. The outer set verifies clean (the
/// damage IS the posted bytes); the level-1 volume with its signature
/// destroyed can't map, so the nested level demotes and materializes;
/// the disk post-pass must then run the INNER par2 set (skipping the
/// outer index whose volumes never touched disk), heal the volume, and
/// extract the payload. rc=0.
#[tokio::test(flavor = "multi_thread")]
async fn nested_inner_par2_repairs_poster_damaged_layer() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("nestinnerpar");
    let show = payload(300_000, 55);
    let iv = fixtures::rar5_volume_set(&[
        &[("show.mkv", 300_000, &show[..100_000], false, true)],
        &[("show.mkv", 300_000, &show[100_000..200_000], true, true)],
        &[("show.mkv", 300_000, &show[200_000..], true, false)],
    ]);
    // The inner par2 set is created over the INTACT volumes...
    let scratch = fx.dir.join("innerset");
    std::fs::create_dir_all(&scratch).unwrap();
    for (i, v) in iv.iter().enumerate() {
        std::fs::write(scratch.join(format!("i.part{}.rar", i + 1)), v).unwrap();
    }
    let Some(inner_pars) = par2_create_collect(
        &scratch,
        "innerset",
        30,
        &["i.part1.rar", "i.part2.rar", "i.part3.rar"],
    ) else {
        eprintln!("skipping: par2 create unavailable");
        return;
    };
    assert!(
        inner_pars.iter().any(|(_, b)| b.len() > 20_000),
        "inner par2 set carries no recovery volumes"
    );
    // ...then the poster destroys the middle volume's signature bytes
    // (the archive is unrecognizable, not merely corrupt) and packs the
    // damaged set + its par2 files into the outer archive.
    let mut iv2 = iv[1].clone();
    iv2[..8].fill(0);
    let mut entries: Vec<(&str, u64, &[u8], bool, bool)> = vec![
        ("i.part1.rar", iv[0].len() as u64, &iv[0], false, false),
        ("i.part2.rar", iv2.len() as u64, &iv2, false, false),
        ("i.part3.rar", iv[2].len() as u64, &iv[2], false, false),
    ];
    for (name, bytes) in &inner_pars {
        entries.push((name.as_str(), bytes.len() as u64, bytes, false, false));
    }
    let outer = fixtures::rar5_volume(&entries);
    fx.add_file("o.rar", &outer, 1500);
    assert!(fx.add_par2(20, &["o.rar"], 1500), "par2 create failed");

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    // The damaged level demoted (materialized), it did not fail the job.
    assert!(
        log.contains("nested fallback"),
        "no nested demotion:\n{log}"
    );
    // The INNER recovery set healed the damage - by whichever door got
    // there first. Since 30 Aug 2026 (F12, latesets.rs) a set that
    // lands on disk without activating is applied at settle, so the
    // nested pass may correctly find nothing left to repair.
    assert!(
        log.contains("[par2] nested set: repaired")
            || log.contains("never activated in-stream was applied"),
        "no repair pass healed the poster-damaged inner layer:\n{log}"
    );
    let got = std::fs::read(fx.dir.join("out/show.mkv")).expect("payload extracted");
    assert_eq!(got, show, "payload bytes differ after inner par2 repair");
}

/// Gauntlet (b2), closing (b)'s residual gap: the poster-damaged store
/// inner set again - but this time only the DATA was damaged before
/// packing, every header intact. The nested level maps and one-pass
/// extracts cleanly as far as structure goes, so before the in-stream
/// CRC gate this shipped a silently corrupt payload with rc=0 (the
/// outer par2 verifies the damage as posted, and the packed inner par2
/// never got a look because its covered volumes never materialized).
/// Now the child checks its routed output against the RAR5 header CRCs
/// at finish, the mismatch demotes the level to materialized volumes,
/// and the disk post-pass runs the packed inner par2 set to heal them.
/// Payload byte-exact, rc=0.
#[tokio::test(flavor = "multi_thread")]
async fn nested_inner_par2_repairs_data_damaged_store_layer() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("nestdatapar");
    let show = payload(300_000, 56);
    let whole = crc32fast::hash(&show);
    // Header CRCs where an archiver puts them: the whole unpacked
    // file's CRC32 on the FINAL fragment and none on the split
    // fragments before it, so the final volume's file header is four
    // bytes longer than theirs - the real asymmetry. The uniformity
    // assertion below still holds, because both split volumes lose the
    // same four bytes.
    // WinRAR-true geometry, and it is load-bearing for what this test
    // asserts: volume 0's main header has no volume-number field, so it is
    // one byte shorter and must carry one byte MORE data for the volume
    // FILES to come out the same size. Three equal 100_000-byte pieces
    // (what this used to do) make volume 0's file a byte short, i.e. a
    // NON-uniform set - and then the arithmetic gate's uniform premise gets
    // contradicted and the group demotes with "non-uniform store set"
    // instead of reaching the stored-CRC gate this test is about. Both
    // demotions are correct and both end in the same repaired payload, so
    // which one fires was decided by how far parsing had progressed when
    // `reresolve` ran - i.e. by timing, which made the assertion below
    // host- and load-dependent (it flipped when the daemon moved onto a
    // sized main thread, and it passed under full-suite load while failing
    // in isolation on Windows). A genuinely uniform set cannot take the
    // arithmetic path's failure branch, so the CRC gate is the only
    // demotion left and the assertion is deterministic everywhere. The last
    // volume is allowed to be short, as in any real set.
    const DL: usize = 100_000;
    let (a, b) = (DL + 1, DL + 1 + DL);
    let mut iv = fixtures::rar5_volume_set_crc_layout(
        &[
            &[(
                "show.mkv",
                300_000,
                &show[..a],
                false,
                true,
                Some(crc32fast::hash(&show[..a])),
            )],
            &[(
                "show.mkv",
                300_000,
                &show[a..b],
                true,
                true,
                Some(crc32fast::hash(&show[a..b])),
            )],
            &[("show.mkv", 300_000, &show[b..], true, false, Some(whole))],
        ],
        fixtures::Rar5Head::default(),
        fixtures::Rar5Crc::FinalFragment,
    );
    // The premise above, checked rather than assumed: if the fixture helper
    // ever changes its header layout this must fail loudly here, not turn
    // back into a timing-dependent assertion further down.
    assert_eq!(
        iv[0].len(),
        iv[1].len(),
        "fixture is not a uniform store set - volume 0 and 1 files must be the same size, \
         or the arithmetic gate demotes before the CRC gate this test is about"
    );
    // The inner par2 set is created over the INTACT volumes...
    let scratch = fx.dir.join("innerset");
    std::fs::create_dir_all(&scratch).unwrap();
    for (i, v) in iv.iter().enumerate() {
        std::fs::write(scratch.join(format!("i.part{}.rar", i + 1)), v).unwrap();
    }
    let Some(inner_pars) = par2_create_collect(
        &scratch,
        "innerset",
        30,
        &["i.part1.rar", "i.part2.rar", "i.part3.rar"],
    ) else {
        eprintln!("skipping: par2 create unavailable");
        return;
    };
    assert!(
        inner_pars.iter().any(|(_, b)| b.len() > 20_000),
        "inner par2 set carries no recovery volumes"
    );
    // ...then the poster flips bytes deep inside the middle volume's
    // DATA area - its RAR headers (and the header CRC of the original
    // payload) stay intact - and packs the damaged set + its par2 files
    // into the outer archive.
    let mid = iv[1].len() / 2;
    for b in &mut iv[1][mid..mid + 64] {
        *b ^= 0xA5;
    }
    let mut entries: Vec<(&str, u64, &[u8], bool, bool)> = vec![
        ("i.part1.rar", iv[0].len() as u64, &iv[0], false, false),
        ("i.part2.rar", iv[1].len() as u64, &iv[1], false, false),
        ("i.part3.rar", iv[2].len() as u64, &iv[2], false, false),
    ];
    for (name, bytes) in &inner_pars {
        entries.push((name.as_str(), bytes.len() as u64, bytes, false, false));
    }
    let outer = fixtures::rar5_volume(&entries);
    fx.add_file("o.rar", &outer, 1500);
    assert!(fx.add_par2(20, &["o.rar"], 1500), "par2 create failed");

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    // The CRC gate demoted the damaged level (it did not fail the job,
    // and it did not ship the corrupt payload silently).
    assert!(
        log.contains("nested fallback"),
        "no nested demotion:\n{log}"
    );
    assert!(
        log.contains("stored CRC"),
        "demotion did not come from the CRC gate:\n{log}"
    );
    // The INNER recovery set healed the damage - by whichever door got
    // there first. Since 30 Aug 2026 (F12, latesets.rs) a set that
    // lands on disk without activating is applied at settle, so the
    // nested pass may correctly find nothing left to repair.
    assert!(
        log.contains("[par2] nested set: repaired")
            || log.contains("never activated in-stream was applied"),
        "no repair pass healed the poster-damaged inner layer:\n{log}"
    );
    let got = std::fs::read(fx.dir.join("out/show.mkv")).expect("payload extracted");
    assert_eq!(got, show, "payload bytes differ after inner par2 repair");
}

/// Gauntlet (c): a store outer wrapping a COMPRESSED inner archive that
/// was damaged before packing but carries a RAR5 recovery record (and no
/// par2). The chase hits the corrupt packed stream, demotes, and
/// materializes the archive byte-exact; the disk post-pass exhausts
/// unrar, then the embedded recovery record rewrites the volume and
/// extraction succeeds. rc=0.
#[tokio::test(flavor = "multi_thread")]
async fn nested_recovery_record_heals_poster_damaged_inner() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    // Half-entropy payload: compresses ~2x, so the packed stream is real
    // LZ data and the corruption below lands inside it.
    let mut s = 0x9e3779b97f4a7c15u64;
    let doc: Vec<u8> = (0..300_000usize)
        .map(|i| {
            if i % 2 == 0 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            } else {
                0
            }
        })
        .collect();
    let intact =
        rarfixtures::compressed_archive_with_recovery(&[Member::bare(b"doc.bin", &doc)], Some(20));
    // Damage the packed stream (headers end well before offset 300; the
    // packed member of a 300 KB half-entropy input runs >100 KB).
    let mut damaged = intact.clone();
    damaged[300..380].fill(0xa5);

    let mut fx = Fixture::new("nestrr");
    let outer = fixtures::rar5_volume(&[(
        "inner.rar",
        damaged.len() as u64,
        &damaged[..],
        false,
        false,
    )]);
    fx.add_file("o.rar", &outer, 1500);
    assert!(fx.add_par2(20, &["o.rar"], 1500), "par2 create failed");

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        log.contains("rewritten from recovery record"),
        "recovery-record repair did not run:\n{log}"
    );
    let got = std::fs::read(fx.dir.join("out/doc.bin")).expect("payload extracted");
    assert_eq!(got, doc, "payload bytes differ after RR self-repair");
}

/// The shape the 6 Sep 2026 recovery-record census found in the wild and
/// nothing here drove: a TOP-LEVEL multivolume RAR5 set carrying a
/// recovery record in every volume, NO PAR2 anywhere, and one article
/// MISSING on the wire (not poster-damaged bytes: a hole the decoder
/// zero-fills). 200 of 2,354 fetched RAR releases carry no par2 volume
/// (research/RR-RECOVERY-RECORD-CENSUS-2026-09-06.md section 5), and for
/// those the record is the only parity there is. The set-less settle arm
/// (`settle/noset.rs`) must reach `try_rar_rr_repair_why`, the record
/// must rewrite the holed volume, and the job must go green with the
/// payload byte-exact. The nested gauntlet above covers the record on an
/// INNER archive behind a par2-covered outer, which is a different arm.
#[tokio::test(flavor = "multi_thread")]
async fn recovery_record_only_post_heals_a_wire_missing_article() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    // Half-entropy so the packed stream is real LZ data, as the nested
    // gauntlet uses; 300 KB packs ~2x, three 64 KiB-payload volumes.
    let mut s = 0x243f6a8885a308d3u64;
    let doc: Vec<u8> = (0..300_000usize)
        .map(|i| {
            if i % 2 == 0 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            } else {
                0
            }
        })
        .collect();
    let volumes = rarfixtures::compressed_volume_set_with_recovery(
        &[Member::unix(b"doc.bin", &doc)],
        64 * 1024,
        Some(20),
    );
    assert!(
        volumes.len() >= 3,
        "expected a multivolume set, got {}",
        volumes.len()
    );

    let mut fx = Fixture::new("rronly");
    for (i, bytes) in volumes.iter().enumerate() {
        fx.add_file(&format!("set.part{:02}.rar", i + 1), bytes, 1500);
    }
    assert!(
        fx.nzb_files.iter().all(|(n, _)| n.ends_with(".rar")),
        "NZB must carry only rar volumes"
    );
    // Lose one article from the MIDDLE of volume 2: past the volume's
    // headers, inside its payload, and before its recovery record. A
    // 1,500-byte hole is well inside a 20% record on a ~66 KB volume.
    let (_, segs) = &fx.nzb_files[1];
    let victim = format!("<{}>", segs[segs.len() / 2].0);
    assert!(
        fx.articles.contains_key(&victim),
        "victim article not in the fixture"
    );
    let chaos = Chaos {
        missing: [victim].into(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        log.contains("rewritten from recovery record"),
        "recovery-record repair did not run:\n{log}"
    );
    let got = std::fs::read(fx.dir.join("out/doc.bin")).expect("payload extracted");
    assert_eq!(
        got, doc,
        "payload bytes differ after RR repair of a wire hole"
    );
}

/// Gauntlet (e): a PAR-ONLY post - the poster created a rar, generated a
/// 100%-redundancy par2 set, deleted the rar, and posted only the pars.
/// The NZB carries no data slots at all; the whole rar is reconstructed
/// from recovery blocks alone - and since parity became a source, it is
/// FED through the normal arrival path and extracts in one pass: no
/// volume file on disk at any point, no disk re-extract. rc=0, payload
/// byte-exact.
#[tokio::test(flavor = "multi_thread")]
async fn par_only_post_reconstructs_rar_and_extracts() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("paronly");
    let movie = payload(250_000, 71);
    let rar = fixtures::rar5_volume(&[("movie.mkv", 250_000, &movie, false, false)]);
    // On disk for par2 create only - never added as articles.
    std::fs::write(fx.dir.join("r.rar"), &rar).unwrap();
    // 4 KB blocks: 100% redundancy over default-sized (tiny) blocks
    // costs minutes of RS time for no extra coverage.
    assert!(
        fx.add_par2_opts(100, Some(4096), &["r.rar"], 30_000),
        "par2 create failed"
    );
    assert!(
        fx.nzb_files.iter().all(|(n, _)| n.ends_with(".par2")),
        "NZB must carry only par2 files"
    );

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        log.contains("file missing entirely"),
        "whole-file loss not detected:\n{log}"
    );
    assert!(log.contains("repair complete"), "no repair ran:\n{log}");
    assert!(
        log.contains("recreated from parity"),
        "the mapped one-pass path did not run:\n{log}"
    );
    assert!(
        !log.contains("re-extracting"),
        "one-pass reconstruction must not take the disk re-extract ladder:\n{log}"
    );
    assert!(
        !log.contains("materializing volumes"),
        "one-pass reconstruction must not materialize volumes:\n{log}"
    );
    let got = std::fs::read(fx.dir.join("out/movie.mkv")).expect("payload extracted");
    assert_eq!(got, movie, "payload bytes differ after reconstruction");
    assert!(
        !fx.dir.join("out/r.rar").exists(),
        "reconstructed volume left behind:\n{log}"
    );
}

/// Par-only variant: the recovery set covers a bare payload file (no
/// archive). Reconstruction recreates the file itself, one-pass: the
/// fed slot classifies Plain and the write path lands it as the output
/// file, which IS the deliverable - whole-file MD5 from the par2
/// packets is the verify. rc=0.
#[tokio::test(flavor = "multi_thread")]
async fn par_only_post_reconstructs_bare_payload() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("paronlybare");
    let data = payload(180_000, 72);
    std::fs::write(fx.dir.join("p.bin"), &data).unwrap();
    assert!(
        fx.add_par2_opts(100, Some(4096), &["p.bin"], 30_000),
        "par2 create failed"
    );
    assert!(
        fx.nzb_files.iter().all(|(n, _)| n.ends_with(".par2")),
        "NZB must carry only par2 files"
    );

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("repair complete"), "no repair ran:\n{log}");
    assert!(
        log.contains("recreated from parity"),
        "the mapped one-pass path did not run:\n{log}"
    );
    assert!(
        !log.contains("re-extracting"),
        "a bare payload has nothing to re-extract:\n{log}"
    );
    assert_eq!(
        std::fs::read(fx.dir.join("out/p.bin")).expect("payload recreated"),
        data,
        "recreated payload differs"
    );
}

/// M4-23: the par-only post whose ONE recovery set names TWO files.
///
/// The two par-only tests above each cover exactly ONE file - one thing
/// to recreate and no assignment to get wrong - so their green says
/// nothing about how N recreated files are named, ordered or counted.
///
/// The lengths DIFFER on purpose - equal ones let a file-to-descriptor
/// mix-up produce byte-exact output anyway on any path that recreates
/// by index rather than by name. And both payloads are block-DISJOINT
/// rather than `payload(n, seed)`, one periodic sequence a change of
/// seed merely SHIFTS: two of its outputs share PAR2 blocks verbatim,
/// so the adoption scan can satisfy a repair the set's own Reed-Solomon
/// never ran (`payloads::unique_payload`).
#[tokio::test(flavor = "multi_thread")]
async fn par_only_post_reconstructs_two_files_from_one_set() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("paronlymulti");
    let a = payloads::unique_payload(180_000, 74);
    let b = payloads::unique_payload(96_000, 75);
    // On disk for `par2 create` only - never added as articles, so the
    // post carries no payload slot for either. One set over BOTH. 4 KB
    // blocks: 100% redundancy over default-sized (tiny) blocks costs
    // minutes of RS time for no extra coverage.
    std::fs::write(fx.dir.join("a.bin"), &a).unwrap();
    std::fs::write(fx.dir.join("b.bin"), &b).unwrap();
    assert!(
        fx.add_par2_opts(100, Some(4096), &["a.bin", "b.bin"], 30_000),
        "par2 create failed"
    );
    assert!(
        fx.nzb_files.iter().all(|(n, _)| n.ends_with(".par2")),
        "NZB must carry only par2 files"
    );
    // And gone before the job: left on disk they are donors the adoption
    // scan could satisfy the repair from, greening this either way.
    for n in ["a.bin", "b.bin"] {
        std::fs::remove_file(fx.dir.join(n)).unwrap();
    }

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(log.contains("repair complete"), "no repair ran:\n{log}");
    assert!(
        log.contains("recreated from parity"),
        "the mapped one-pass path did not run:\n{log}"
    );
    assert!(
        !log.contains("outside the PAR2 set"),
        "a file the recovery set covers was called uncovered:\n{log}"
    );
    for (n, want) in [("a.bin", &a), ("b.bin", &b)] {
        // Damage is charged once per FILE, not once per SET, or the
        // fetch plan asks for too little parity.
        assert!(
            log.contains(&format!("✘ {n} - file missing entirely")),
            "{n} was not charged as missing:\n{log}"
        );
        // And each lands under its OWN FileDesc name - not just the
        // first, and not swapped.
        assert_eq!(
            &std::fs::read(fx.dir.join("out").join(n))
                .unwrap_or_else(|e| panic!("{n} not recreated ({e}):\n{log}")),
            want,
            "recreated {n} differs"
        );
    }
}

/// The par-only shape as it is actually POSTED: the NZB still carries the
/// archive volumes, and every one of their articles answers 430 - the
/// poster's data files are gone from the servers, the 100%-recovery set is
/// whole. Repair recreates the volumes from parity and the payload comes
/// out byte-correct, so this is a rc=0 job.
///
/// It exited nonzero instead ("download incomplete: 4 file(s) with missing
/// segments... 576 of 577 segment(s) never arrived" - bench leg
/// a2-par-only, nzbfast 1.0.13, 2 Aug), because the coverage test counted a
/// slot as inside the recovery set only when the VERIFIER had reported on
/// it. A slot claims its set entry off arriving bytes, so a ghosted file
/// never claims one and read as "outside the PAR2 set" - the four files
/// named in that verdict were the four the repair had just rebuilt.
///
/// The two par-only tests above do not reach this: their NZBs carry only
/// par2 files, so there are no data slots to be wrongly judged.
#[tokio::test(flavor = "multi_thread")]
async fn par_only_ghosted_volumes_repaired_from_parity_exit_zero() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("paronlyghost");
    let movie = payload(250_000, 73);
    let rar = fixtures::rar5_volume(&[("movie.mkv", 250_000, &movie, false, false)]);
    // Posted like any release - and then ghosted below.
    fx.add_file("r.rar", &rar, 30_000);
    // Every article in the fixture so far belongs to the volume.
    let victims: Vec<String> = fx.articles.keys().cloned().collect();
    assert!(!victims.is_empty(), "the volume posted no articles");
    assert!(
        fx.add_par2_opts(100, Some(4096), &["r.rar"], 30_000),
        "par2 create failed"
    );

    let chaos = Chaos {
        missing: victims.into_iter().collect(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking({
        let (cfg, nzb, out) = (cfg.clone(), nzb.clone(), out.clone());
        move || run_get(&cfg, &nzb, &out, &[])
    })
    .await
    .unwrap();

    assert!(
        log.contains("file missing entirely"),
        "whole-file loss not detected, so this pins nothing:\n{log}"
    );
    assert!(log.contains("repair complete"), "no repair ran:\n{log}");
    assert!(
        !log.contains("outside the PAR2 set"),
        "a file the recovery set covers was called uncovered:\n{log}"
    );
    assert!(ok, "repair rebuilt every file, so the job is rc=0:\n{log}");
    assert_eq!(
        std::fs::read(fx.dir.join("out/movie.mkv")).expect("payload extracted"),
        movie,
        "payload bytes differ after reconstruction"
    );
    // The loss is still on the record - the census is what a user reads to
    // see the post itself was short, and rc=0 must not quietly erase it.
    assert!(
        log.contains("r.rar:") && log.contains("missing"),
        "the segment census was dropped from the log:\n{log}"
    );
    assert!(
        log.contains("rebuilt in full from PAR2 recovery data"),
        "nothing in the log says what became of the missing file:\n{log}"
    );
}

/// The same par-only rebuild, on an OBFUSCATED post: par2 was created
/// first and the file posted under a hash subject, so the slot's only
/// name bears no relation to the FileDesc the set declares (issue #9's
/// shape). A wholly-lost slot never learns a yEnc name, so it never
/// claims its FileDesc - and the completion gate used to read that as
/// "a file outside the PAR2 set is still incomplete" and fail a job
/// whose output parity had rebuilt and MD5-proved.
#[tokio::test(flavor = "multi_thread")]
async fn par_only_rebuild_greens_when_the_post_renamed_the_file() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("paronlyobf");
    let movie = payload(250_000, 73);
    let rar = fixtures::rar5_volume(&[("movie.mkv", 250_000, &movie, false, false)]);
    // On disk (and so to par2 create) it is `r.rar`; on the wire it is a
    // hash. That disagreement is the whole point of the fixture.
    fx.add_file_renamed_by_par2("r.rar", "Zz9kQr4tXm7pLw2", &rar, 30_000);
    let victims: Vec<String> = fx.articles.keys().cloned().collect();
    assert!(!victims.is_empty(), "the volume posted no articles");
    assert!(
        fx.add_par2_opts(100, Some(4096), &["r.rar"], 30_000),
        "par2 create failed"
    );

    let chaos = Chaos {
        missing: victims.into_iter().collect(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking({
        let (cfg, nzb, out) = (cfg.clone(), nzb.clone(), out.clone());
        move || run_get(&cfg, &nzb, &out, &[])
    })
    .await
    .unwrap();

    assert!(log.contains("repair complete"), "no repair ran:\n{log}");
    // The regression: the posted name is not a set name, so before the
    // reconciliation this said "outside the PAR2 set" and failed.
    assert!(
        !log.contains("outside the PAR2 set"),
        "a file the set covers and rebuilt was called uncovered because \
         the post renamed it:\n{log}"
    );
    assert!(
        ok,
        "parity rebuilt the whole file, so the job is rc=0:\n{log}"
    );
    assert_eq!(
        std::fs::read(fx.dir.join("out/movie.mkv")).expect("payload extracted"),
        movie,
        "payload bytes differ after reconstruction"
    );
}

/// Review H2 (2 Aug sweep): the MIXED set - a clean .nfo that arrives
/// and reports beside a compressed .rar whose every article 430'd, with
/// the one-pass chase off so the archive rides the after-download
/// ladder. Whatever route the rebuild takes (mapped parity recreation
/// absorbs this shape today; the disk re-extract gate is the backstop
/// when it cannot), rc=0 must mean the payload is UNPACKED on disk -
/// H2's finding was this exact shape greening with the recreated
/// archive still packed, because the disk gate read the .nfo's report
/// as proof nothing was recreated. The gate now keys on recreation
/// itself (any set file no slot claimed), and this pins the end-to-end
/// promise across whichever path serves the shape next.
#[tokio::test(flavor = "multi_thread")]
async fn mixed_set_wholly_missing_rar_is_unpacked_after_rebuild() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    if !rar_can_create() {
        eprintln!("skipping: no rar that can create an archive");
        return;
    }
    let mut fx = Fixture::new("mixedrecreate");
    let nfo = payload(9_000, 5);
    fx.add_file("info.nfo", &nfo, 30_000);
    // Everything posted after this point is the archive - the file to ghost.
    let nfo_articles: std::collections::HashSet<String> = fx.articles.keys().cloned().collect();
    // COMPRESSIBLE payload + -m5: a stored member would be repair-mapped
    // and never reach the gate under test.
    let build = fx.dir.join("build");
    std::fs::create_dir_all(&build).unwrap();
    let movie: Vec<u8> = b"one line of movie, the same every time\n".repeat(6_500);
    std::fs::write(build.join("movie.mkv"), &movie).unwrap();
    assert!(
        std::process::Command::new("rar")
            .current_dir(&build)
            .args(["a", "-m5", "-ep", "-idq", "r.rar", "movie.mkv"])
            .status()
            .unwrap()
            .success(),
        "rar create failed"
    );
    let rar = std::fs::read(build.join("r.rar")).unwrap();
    fx.add_file("r.rar", &rar, 30_000);
    let victims: std::collections::HashSet<String> = fx
        .articles
        .keys()
        .filter(|k| !nfo_articles.contains(*k))
        .cloned()
        .collect();
    assert!(!victims.is_empty(), "the volume posted no articles");
    assert!(
        fx.add_par2_opts(100, Some(4096), &["info.nfo", "r.rar"], 30_000),
        "par2 create failed"
    );

    let chaos = Chaos {
        missing: victims,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking({
        let (cfg, nzb, out) = (cfg.clone(), nzb.clone(), out.clone());
        move || run_get(&cfg, &nzb, &out, &[("NZBFAST_NO_TOP_RAR_CHASE", "1")])
    })
    .await
    .unwrap();

    assert!(
        log.contains("file missing entirely"),
        "whole-file loss not detected, so this pins nothing:\n{log}"
    );
    assert!(log.contains("repair complete"), "no repair ran:\n{log}");
    assert!(ok, "parity rebuilt the archive, so the job is rc=0:\n{log}");
    // The regression: rc=0 used to arrive with the recreated archive
    // still packed - usable output is what exit 0 promises.
    assert_eq!(
        std::fs::read(fx.dir.join("out/movie.mkv")).expect("payload extracted"),
        movie,
        "payload bytes differ after reconstruction"
    );
    assert_eq!(
        std::fs::read(fx.dir.join("out/info.nfo")).expect("nfo kept"),
        nfo,
        "the clean sidecar file was disturbed"
    );
}

/// Parity as a source, mixed shape: a 3-volume store set where volume 2
/// is WHOLLY missing (every article 430'd) while volumes 1/3 arrive and
/// map. The repair feeds the reconstructed volume through the normal
/// arrival path; the store mapping completes and the payload extracts
/// in one pass - no volume ever on disk, no re-extract.
#[tokio::test(flavor = "multi_thread")]
async fn store_set_wholly_missing_volume_recreated_one_pass() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("parsrc-miss");
    let inner = payload(900_000, 7);
    let vols = fixtures::rar5_volume_set(&[
        &[("movie.mkv", 900_000, &inner[..350_001], false, true)],
        &[("movie.mkv", 900_000, &inner[350_001..700_001], true, true)],
        &[("movie.mkv", 900_000, &inner[700_001..], true, false)],
    ]);
    let names = ["r.part1.rar", "r.part2.rar", "r.part3.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    // Volume 2 is ~1/3 of the set: 60% redundancy rebuilds it whole.
    assert!(fx.add_par2(60, &names, 60_000), "par2 create failed");
    let missing: std::collections::HashSet<String> = fx
        .articles
        .keys()
        .filter(|k| k.contains("r_part2_rar"))
        .cloned()
        .collect();
    assert!(!missing.is_empty(), "fixture must have vol2 articles");
    let chaos = Chaos {
        missing,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        log.contains("file missing entirely"),
        "whole-file loss not detected:\n{log}"
    );
    assert!(
        log.contains("recreated from parity"),
        "the mapped one-pass path did not run:\n{log}"
    );
    assert!(
        !log.contains("materializing volumes"),
        "one-pass reconstruction must not materialize volumes:\n{log}"
    );
    assert!(
        !log.contains("re-extracting"),
        "one-pass reconstruction must not take the disk re-extract ladder:\n{log}"
    );
    let got = std::fs::read(fx.dir.join("out/movie.mkv")).expect("payload extracted");
    assert_eq!(got, inner, "payload bytes differ");
    for v in &names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must not touch disk:\n{log}"
        );
    }
}

/// Missing AND damaged together: volume 2 wholly gone, volume 3 with a
/// mid-volume data article lost (header intact, so it maps). One repair
/// pass handles both - the missing volume feeds, the damaged one
/// patches through its mapping - and the set completes one-pass.
#[tokio::test(flavor = "multi_thread")]
async fn store_set_missing_plus_damaged_volumes_one_pass() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("parsrc-mixed");
    let inner = payload(900_000, 8);
    let vols = fixtures::rar5_volume_set(&[
        &[("movie.mkv", 900_000, &inner[..350_001], false, true)],
        &[("movie.mkv", 900_000, &inner[350_001..700_001], true, true)],
        &[("movie.mkv", 900_000, &inner[700_001..], true, false)],
    ]);
    let names = ["r.part1.rar", "r.part2.rar", "r.part3.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    assert!(fx.add_par2(60, &names, 60_000), "par2 create failed");
    let mut missing: std::collections::HashSet<String> = fx
        .articles
        .keys()
        .filter(|k| k.contains("r_part2_rar"))
        .cloned()
        .collect();
    // Volume 3's article 3 is mid-volume DATA (the offset-0 header
    // article must survive or the slot cannot map and the whole set
    // declines to the disk ladder - that path has its own test).
    missing.insert(
        fx.articles
            .keys()
            .find(|k| k.contains("r_part3_rar") && k.ends_with("-3@mock>"))
            .unwrap()
            .clone(),
    );
    let chaos = Chaos {
        missing,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "get failed:\n{log}");
    assert!(
        log.contains("recreated from parity"),
        "the mapped one-pass path did not run:\n{log}"
    );
    assert!(
        !log.contains("materializing volumes") && !log.contains("re-extracting"),
        "one-pass reconstruction must stay off the disk ladder:\n{log}"
    );
    let got = std::fs::read(fx.dir.join("out/movie.mkv")).expect("payload extracted");
    assert_eq!(got, inner, "payload bytes differ");
    for v in &names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must not touch disk:\n{log}"
        );
    }
}

/// Insufficient recovery for a wholly-missing volume: the mapped path
/// declines BEFORE fetching anything and the disk path prints exactly
/// today's unrepairable arithmetic. The job fails - parity as a source
/// must never change the insufficient-recovery outcome.
#[tokio::test(flavor = "multi_thread")]
async fn wholly_missing_volume_with_insufficient_recovery_fails_unchanged() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    // rar_release posts 20% redundancy; a whole volume is ~33% of the set.
    let (fx, _inner, _names) = rar_release("parsrc-short", true);
    let missing: std::collections::HashSet<String> = fx
        .articles
        .keys()
        .filter(|k| k.contains("r_part2_rar"))
        .cloned()
        .collect();
    let chaos = Chaos {
        missing,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(
        !ok,
        "20 percent recovery cannot rebuild a 33 percent volume:\n{log}"
    );
    assert!(
        log.contains("unrepairable"),
        "the disk path's shortfall arithmetic must still print:\n{log}"
    );
    assert!(
        !log.contains("recreated from parity"),
        "the mapped path must not claim a rebuild it cannot do:\n{log}"
    );
}

/// The compressed (chase) variant of the wholly-missing-volume shape:
/// a posted multi-volume COMPRESSED RAR5 set decoding in flight, one
/// volume wholly lost. The reconstructed volume feeds through the
/// normal arrival path and joins the chase mid-flight
/// (`chase_unblocks_on_patched_volume_span` generalized to a whole
/// volume) - payload decoded in-stream, volumes never on disk, unrar
/// forbidden by canary.
#[tokio::test(flavor = "multi_thread")]
async fn compressed_set_wholly_missing_volume_joins_chase_one_pass() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let doc = half_entropy(600_000, 0x9e3779b97f4a7c15);
    let vols = rarfixtures::compressed_volume_set(&[Member::bare(b"movie.bin", &doc)], 80_000);
    assert!(
        vols.len() >= 3,
        "want a real multi-volume set, got {}",
        vols.len()
    );
    let mut fx = Fixture::new("parsrc-chase");
    let names: Vec<String> = (1..=vols.len()).map(|i| format!("c.part{i}.rar")).collect();
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 9_000);
    }
    let name_refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    // One volume of an n-volume set plus fetch margin.
    assert!(fx.add_par2(60, &name_refs, 9_000), "par2 create failed");
    let missing: std::collections::HashSet<String> = fx
        .articles
        .keys()
        .filter(|k| k.contains("c_part2_rar"))
        .cloned()
        .collect();
    assert!(!missing.is_empty(), "fixture must have part2 articles");
    let chaos = Chaos {
        missing,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed (unrar canary tripped?):\n{log}");
    assert!(
        log.contains("recreated from parity"),
        "the mapped one-pass path did not run:\n{log}"
    );
    assert!(
        !log.contains("unpacking archive") && !log.contains("re-extracting"),
        "the chase must complete in-stream, not demote to disk:\n{log}"
    );
    assert_eq!(
        std::fs::read(fx.dir.join("out/movie.bin")).expect("extracted file"),
        doc,
        "extracted bytes differ"
    );
    for n in &names {
        assert!(
            !fx.dir.join("out").join(n).exists(),
            "volume {n} must not touch disk:\n{log}"
        );
    }
}

/// Payload LZMA2 cannot shrink (xorshift), so a 7z fixture's posted size
/// tracks its content size.
fn incompressible(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// An in-memory single-file `.7z`, LZMA2 default.
fn sevenz_container(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
    for &(n, d) in entries {
        w.push_archive_entry(sevenz_rust2::ArchiveEntry::new_file(n), Some(d))
            .unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// An in-memory single-file `.7z` with the payload STORED (Copy codec).
fn sevenz_store_container(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
    w.set_content_methods(vec![sevenz_rust2::EncoderConfiguration::new(
        sevenz_rust2::EncoderMethod::COPY,
    )]);
    for &(n, d) in entries {
        w.push_archive_entry(sevenz_rust2::ArchiveEntry::new_file(n), Some(d))
            .unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Increment A (one-pass encrypted plan, 2026-07-31): an encrypted RAR5
/// store set whose password rides a TEXT SIDECAR in the same NZB - the
/// wild shape for passworded posts - must complete on the native
/// one-pass path with NO password supplied anywhere: the blocked set
/// parks, the in-stream probe harvests the sidecar, and the verified
/// candidate re-keys the mapper with every byte still in RAM. Unrar
/// forbidden by canary; volumes must never touch disk.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_store_sidecar_password_probes_one_pass() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("encprobe");
    let inner = payload(900_001, 29);
    let f = fixtures::encrypt_file("pr0be-pw!", &inner, 7);
    let n = f.cipher.len();
    let (a, b) = (350_003, 700_006);
    let vols = [
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, 0..a, false, true)], Some(0)),
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, a..b, true, true)], Some(1)),
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, b..n, true, false)], Some(2)),
    ];
    let names = ["p.part1.rar", "p.part2.rar", "p.part3.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    // The password note, poster-style: prose noise around a labeled line.
    fx.add_file(
        "readme.txt",
        b"greetz to all\npassword: pr0be-pw!\nenjoy the show\n",
        60_000,
    );
    assert!(fx.add_par2(20, &names, 60_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed (unrar canary tripped?):\n{log}");
    assert!(log.contains("in-stream probe"), "probe never hit:\n{log}");
    assert!(
        log.contains("decrypted"),
        "no native decrypt notice:\n{log}"
    );
    assert!(
        !log.contains("unpacking archive"),
        "set demoted to disk:\n{log}"
    );
    let extracted = std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(extracted.len(), inner.len(), "padding must be truncated");
    assert!(extracted == inner, "decrypted bytes differ");
    for v in &names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must not touch disk"
        );
    }
}

/// Same probe, `-hp` shape: headers encrypted too, so NOTHING parses
/// until the probe finds the password - the type-4 crypt block's check
/// is captured password-less and the sidecar candidate re-keys from the
/// retained bytes. One pass, no volumes on disk.
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_headers_sidecar_password_probes_one_pass() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("enchpprobe");
    let inner = payload(600_001, 31);
    let f = fixtures::encrypt_file("hp-pr0be", &inner, 9);
    let n = f.cipher.len();
    let vols = [
        fixtures::rar5_volume_enc_headers(
            &[("movie.mkv", &f, 0..n / 2, false, true)],
            Some(0),
            "hp-pr0be",
            11,
        ),
        fixtures::rar5_volume_enc_headers(
            &[("movie.mkv", &f, n / 2..n, true, false)],
            Some(1),
            "hp-pr0be",
            12,
        ),
    ];
    let names = ["h.part1.rar", "h.part2.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    fx.add_file("release.nfo", b"pass = hp-pr0be\n", 60_000);
    assert!(fx.add_par2(20, &names, 60_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    assert!(ok, "get failed (unrar canary tripped?):\n{log}");
    assert!(log.contains("in-stream probe"), "probe never hit:\n{log}");
    let extracted = std::fs::read(fx.dir.join("out/movie.mkv")).expect("extracted file");
    assert!(extracted == inner, "decrypted bytes differ");
    for v in &names {
        assert!(
            !fx.dir.join("out").join(v).exists(),
            "volume {v} must not touch disk"
        );
    }
}

/// Probe MISS: an encrypted set whose sidecar holds only junk lands
/// like any locked set without a password - the job completes with
/// verified volumes on disk and the password prompt, no garbage
/// output, no unrar (canary).
#[tokio::test(flavor = "multi_thread")]
async fn encrypted_store_probe_miss_demotes_like_before() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("encprobemiss");
    let inner = payload(400_000, 33);
    let f = fixtures::encrypt_file("never-posted", &inner, 13);
    let n = f.cipher.len();
    let vols = [
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, 0..n / 2, false, true)], Some(0)),
        fixtures::rar5_volume_enc(&[("movie.mkv", &f, n / 2..n, true, false)], Some(1)),
    ];
    let names = ["m.part1.rar", "m.part2.rar"];
    for (name, vol) in names.iter().zip(&vols) {
        fx.add_file(name, vol, 60_000);
    }
    fx.add_file("notes.txt", b"just a greeting\nno secrets here\n", 60_000);
    assert!(fx.add_par2(20, &names, 60_000), "par2 create failed");
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || {
        run_get(&cfg, &nzb, &out, &[("NZBFAST_TEST_FORBID_UNRAR", "1")])
    })
    .await
    .unwrap();
    // A probe miss lands where every locked set lands: verified volumes
    // kept, 🔒 prompt, job complete. (This used to pin the OLD behavior -
    // NotStore's "compressed or encrypted entries" reason steered the
    // finish ladder into the unpack-or-fail arm and the job FAILED; the
    // MapBlocker::EncryptedNoPassword demote reason now routes a `-p`
    // no-password set to the same prompt arm `-hp` sets always reached.)
    assert!(
        ok,
        "a locked set with no password must complete, not fail:\n{log}"
    );
    assert!(
        log.contains("password-protected and no password was found"),
        "missing the 🔒 prompt:\n{log}"
    );
    assert!(
        !log.contains("could not be unpacked"),
        "the pre-fix unrar-arm failure is back:\n{log}"
    );
    assert!(
        !fx.dir.join("out/movie.mkv").exists(),
        "garbage output:\n{log}"
    );
    for (name, vol) in names.iter().zip(&vols) {
        assert_eq!(
            &std::fs::read(fx.dir.join("out").join(name)).expect("volume on disk"),
            vol,
            "verified volume {name} must stay byte-exact for the unlock"
        );
    }
}

/// A clean 3-volume store set whose PAR2 INDEX article arrives with a
/// flipped byte. Every payload article arrived and decoded, the film is
/// byte-correct, and the only casualty is recovery data that was never
/// needed - so the job succeeds.
///
/// It used to fail. `derrs` subtracted errors charged to SNIFFED par2
/// slots only, so an error on the NZB-named `.par2` fell through to
/// `all_good` and the run died on "could not write the download ... check
/// free space, permissions" - advice that was wrong on its face for a job
/// that had written everything. A post carrying no par2 at all has always
/// succeeded on this same code path; losing the par2 costs assurance, not
/// bytes, and the log says so instead of the exit code.
#[tokio::test(flavor = "multi_thread")]
async fn corrupt_par2_index_does_not_fail_a_complete_download() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let (fx, inner, _vols) = rar_release("par2-corrupt", true);
    let id = fx
        .articles
        .keys()
        .find(|k| k.contains("testset_par2"))
        .cloned()
        .expect("par2 index article");
    let chaos = Chaos {
        corrupt: [id].into_iter().collect(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");
    let dir = fx.dir.clone();

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(
        ok,
        "recovery-data damage failed a complete download:\n{log}"
    );
    let extracted = std::fs::read(dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(extracted, inner, "extracted bytes differ");
    // Succeeding is only half of it: a success that reads like a VERIFIED
    // success would hide that nothing checked these bytes.
    assert!(
        log.contains("recovery data this post carries did not survive"),
        "unverified success must say so:\n{log}"
    );
    assert!(
        log.contains("arrived corrupt"),
        "must name the cause:\n{log}"
    );
    assert!(
        log.contains("unverified"),
        "must say the download is unverified:\n{log}"
    );
    assert!(
        !log.contains("check free space"),
        "the old bogus failure advice is back:\n{log}"
    );
    // The payload census walks payload slots, so its count must not
    // include the broken .par2.
    assert!(log.contains("all 3 files complete"), "{log}");
}

/// The same job with the PAR2 index article 430'd rather than corrupted.
/// Same principle, different route: this one reached `all_good` through
/// the missing-segment census, which applied the same sniffed-only
/// exclusion, and failed with "download incomplete: 1 file(s) with
/// missing segments". The payload was whole in that run too.
#[tokio::test(flavor = "multi_thread")]
async fn missing_par2_index_does_not_fail_a_complete_download() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let (fx, inner, _vols) = rar_release("par2-missing", true);
    let ids: Vec<String> = fx
        .articles
        .keys()
        .filter(|k| k.contains("testset_par2"))
        .cloned()
        .collect();
    assert!(!ids.is_empty(), "no par2 index article in the fixture");
    let chaos = Chaos {
        missing: ids.into_iter().collect(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");
    let dir = fx.dir.clone();

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "a lost par2 index failed a complete download:\n{log}");
    let extracted = std::fs::read(dir.join("out/movie.mkv")).expect("extracted file");
    assert_eq!(extracted, inner, "extracted bytes differ");
    assert!(
        log.contains("recovery data this post carries did not survive"),
        "unverified success must say so:\n{log}"
    );
    assert!(log.contains("never arrived"), "must name the cause:\n{log}");
    assert!(
        !log.contains("download incomplete"),
        "recovery data is not payload:\n{log}"
    );
}

/// The guard on the two above: excluding recovery slots from the verdict
/// must not swallow damage to the PAYLOAD. Same corrupt par2 index, plus
/// a data article that never arrives - with no usable recovery set there
/// is nothing to repair from, so the job must still fail, and must fail
/// as an incomplete download rather than a verification story.
#[tokio::test(flavor = "multi_thread")]
async fn corrupt_par2_index_still_fails_a_damaged_payload() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let (fx, _inner, _vols) = rar_release("par2-corrupt-dmg", true);
    let par2_id = fx
        .articles
        .keys()
        .find(|k| k.contains("testset_par2"))
        .cloned()
        .expect("par2 index article");
    // EVERY payload article is gone - loss no parity can cover. One
    // missing article stopped being a fair fixture on 30 Aug 2026:
    // F11 routes a zero-file set (the corrupt index) to the set-less
    // path, which reads the volumes' own packet copies and genuinely
    // heals coverable loss - the right outcome, not a masking (this
    // fixture's set heals even two whole volumes). What this test pins
    // is the half that must never change: loss past the parity has to
    // FAIL, however mangled the index is.
    let data_ids: std::collections::HashSet<String> = fx
        .articles
        .keys()
        .filter(|k| k.contains("r_part"))
        .cloned()
        .collect();
    assert!(
        data_ids.len() > 1,
        "fixture shape moved - expected many payload articles"
    );
    let chaos = Chaos {
        corrupt: [par2_id].into_iter().collect(),
        missing: data_ids,
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(!ok, "a damaged payload must still fail:\n{log}");
    assert!(
        log.contains("download incomplete")
            || log.contains("recovery block")
            || log.contains("unrepairable")
            || log.contains("UNREPAIRABLE"),
        "payload loss must be reported as loss, not silence:\n{log}"
    );
}

/// 18 Nov 2026 sweep, B081 (deferred by the 9 Nov sweep for want of
/// exactly this run): the corrupt index again, plus ONE data article that
/// never arrives, chosen by segment number from the MIDDLE of
/// `r.part2.rar` - not its first article (the volume header, whose loss
/// demotes the set and heals on disk) and not its last (the end block).
/// The volume is direct-mapped, so `movie.mkv` is written in-stream with
/// a zero-filled hole. No set activated, so the job takes the set-less
/// arm, whose disk PAR2 pass rebuilds the VOLUME FILES on disk and used
/// to raise the job green on that alone: its uncovered-hole scan exempts
/// mapped and chased slots, and nothing patched the in-stream output. The
/// job Completed with the hole in `movie.mkv`. `!ok || bytes == inner` is
/// the property; this fixture's parity covers the article, so the heal is
/// also owed.
#[tokio::test(flavor = "multi_thread")]
async fn corrupt_par2_index_and_a_mid_volume_hole_never_greens_a_holed_payload() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let (fx, inner, _vols) = rar_release("par2-corrupt-mid", true);
    let par2_id = fx
        .articles
        .keys()
        .find(|k| k.contains("testset_par2"))
        .cloned()
        .expect("par2 index article");
    // By segment number, never by HashMap order (the old fixture's
    // `.find` could land on the header article, which is a different
    // shape). r.part2.rar is the second file added, so its tag is
    // `r_part2_rar-1`; ~350 KB at 60 kB articles is six of them.
    let mid = "<r_part2_rar-1-3@mock>".to_string();
    assert!(
        fx.articles.contains_key(&mid),
        "fixture shape moved: no {mid}"
    );
    assert!(
        fx.articles.contains_key("<r_part2_rar-1-5@mock>"),
        "fixture shape moved: {mid} is no longer a middle article"
    );
    let chaos = Chaos {
        corrupt: [par2_id].into_iter().collect(),
        missing: [mid].into_iter().collect(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");
    let dir = fx.dir.clone();

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    // The path under test, so a routing change cannot pass this vacuously.
    assert!(
        log.contains("no PAR2 set came from the NZB, but the downloaded files include one"),
        "the set-less disk PAR2 arm never ran:\n{log}"
    );
    let extracted = std::fs::read(dir.join("out/movie.mkv")).unwrap_or_default();
    if ok {
        let first_diff = extracted
            .iter()
            .zip(&inner)
            .position(|(a, b)| a != b)
            .or((extracted.len() != inner.len()).then_some(extracted.len().min(inner.len())));
        assert!(
            first_diff.is_none(),
            "Completed with a corrupt payload: movie.mkv ({} bytes) differs from the \
             source ({} bytes) from offset {first_diff:?}:\n{log}",
            extracted.len(),
            inner.len()
        );
    }
    // The fixture's 20% parity covers one article, and the disk set
    // repairs the volumes: the heal is owed, not just the refusal. And by
    // THIS route - the holed mapped volume put on disk and repaired in
    // place - not some other demote that happened to heal it.
    assert!(ok, "a coverable one-article hole failed the job:\n{log}");
    assert!(
        log.contains("materialized 1 holed in-stream volume(s)"),
        "the holed in-stream volume was not materialized for the disk set:\n{log}"
    );
    assert_eq!(extracted, inner, "extracted bytes differ");
}

/// Review H4: the NZB parser refuses a segment whose message-id is
/// wire-unsafe (CR/LF smuggling), but it used to drop the segment
/// SILENTLY - a file whose every segment was refused entered the
/// downloader with nothing to fetch and nothing missing, wrote zero
/// bytes, and the job finished green. A refused segment must count as
/// missing so the job fails (or repairs) instead.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_of_refused_segments_fails_the_job_not_greens_it() {
    let mut fx = Fixture::new("dropped-segs");
    fx.add_file("readme.txt", &payload(4096, 7), 2048);
    let nzb_path = fx.write_nzb();
    // Append a second file whose only segment id resolves to CR/LF -
    // the parser drops the segment and keeps the file.
    let mut xml = std::fs::read_to_string(&nzb_path).unwrap();
    let hostile = "  <file poster=\"e2e@test\" date=\"0\" subject=\"&quot;movie.mkv&quot; yEnc (1/1)\">\n    <groups><group>mock.group</group></groups>\n    <segments>\n      <segment bytes=\"2048\" number=\"1\">a@b&#13;&#10;POST&#13;&#10;c@d</segment>\n    </segments>\n  </file>\n</nzb>\n";
    xml = xml.replace("</nzb>\n", hostile);
    std::fs::write(&nzb_path, xml).unwrap();
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb_path, &out, &[]))
        .await
        .unwrap();
    assert!(
        !ok,
        "a file whose only segment was refused must not finish green:\n{log}"
    );
    assert!(
        log.contains("download incomplete"),
        "the refused segment must surface as incomplete:\n{log}"
    );
}

/// Review sweep 3 Aug M7: a self-consistent yEnc part geometry can still
/// leave most of the declared file unwritten. The decoder validates a
/// part against its OWN `=ypart` range and deliberately not against
/// `=ybegin size` (posters misstate totals), and the writer is sized
/// from that untrusted total - so a one-part post declaring 16 MiB and
/// shipping 64 KB used to retire every article counter to zero and
/// complete GREEN as 64 KB plus a 16 MiB hole. Completion now
/// reconciles the writer's covered intervals against the declared
/// range.
#[tokio::test(flavor = "multi_thread")]
async fn a_lying_total_size_does_not_complete_green() {
    let mut fx = Fixture::new("lyingsize");
    let real = incompressible(64 << 10, 7);
    fx.add_file_declaring("movie.mkv", &real, 16 << 20);
    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(
        !ok,
        "a file 16 MiB short of its declared size must not succeed:\n{log}"
    );
    assert!(
        log.contains("never written"),
        "the shortfall must be reported:\n{log}"
    );
}

/// Review sweep 2, 3 Aug M2: the M7 coverage census above was gated
/// GLOBALLY on `verifier.set().is_none() && deferred_arts == 0`, which
/// is a per-slot question asked once for the whole job. Any PAR2 set
/// anywhere therefore exempted every slot in the post - so a sparse
/// out-of-set sidecar sitting beside a perfectly healthy covered
/// payload completed green with a hole in it, which is exactly the
/// false-green M7 existed to close. The exemption is now per slot: the
/// covered payload sits the census out (the set speaks for it), the
/// out-of-set `.nfo` does not.
#[tokio::test(flavor = "multi_thread")]
async fn a_lying_total_size_is_caught_beside_a_healthy_par2_set() {
    if !have_par2() {
        eprintln!("skipping: par2 not installed");
        return;
    }
    let mut fx = Fixture::new("lyingsize-par2");
    // The healthy half: an ordinary file the recovery set covers.
    let good = payload(300_000, 21);
    fx.add_file("movie.mkv", &good, 60_000);
    assert!(
        fx.add_par2(20, &["movie.mkv"], 60_000),
        "par2 create failed"
    );
    // The sick half, posted OUTSIDE the set: one CRC-valid part of
    // 64 KB under a declared total of 16 MiB.
    fx.add_file_declaring("readme.nfo", &incompressible(64 << 10, 22), 16 << 20);

    let srv = MockServer::start(fx.articles.clone(), Chaos::default()).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(
        !ok,
        "a sparse out-of-set sidecar must fail the job even though the \
         set itself verified clean:\n{log}"
    );
    assert!(
        log.contains("readme.nfo") && log.contains("never written"),
        "the shortfall must name the sidecar:\n{log}"
    );
    // The regression that matters more than the fix: the covered file
    // must NOT be accused. Its bytes are the set's business, and a
    // census that failed healthy covered payload would be worse than
    // the false green it replaces.
    assert!(
        !log.contains("movie.mkv: every article arrived"),
        "the covered payload must sit the census out:\n{log}"
    );
}

/// Issue #23: a missing `.nfo` must not fail a download whose payload is
/// whole - and a missing payload file still must.
///
/// The reporter's every job died on one absent article in a
/// single-segment `.nfo`, while the video verified clean in-stream
/// against a recovery set with fifty spare blocks, and their own cleanup
/// settings would have deleted that .nfo seconds later. Downstream, the
/// job never reached history, so Sonarr fell back to a guessed path and
/// the import failed; it then retried every twenty minutes forever, and
/// with "report it to the indexer" set, told the indexer a good release
/// was dead. SABnzbd completes the identical NZB against the same
/// servers.
///
/// Both halves are asserted in one test on purpose: the rule is only
/// safe because it is narrow, and a version that spared everything would
/// pass the first assertion just as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_nfo_completes_the_job_but_a_missing_payload_file_still_fails() {
    // --- the reporter's shape: payload + a one-segment .nfo ---
    let mut fx = Fixture::new("nfo-spare");
    let video = payload(300_000, 7);
    fx.add_file("release.mkv", &video, 40_000);
    fx.add_file("release.nfo", b"scene notes, one article", 40_000);

    // The .nfo's only article is absent everywhere.
    let nfo_ids: Vec<String> = fx
        .nzb_files
        .iter()
        .find(|(n, _)| n == "release.nfo")
        .expect("nfo in fixture")
        .1
        .iter()
        .map(|(id, _, _)| format!("<{id}>"))
        .collect();
    assert_eq!(nfo_ids.len(), 1, "the reported shape is a SINGLE segment");
    let chaos = Chaos {
        missing: nfo_ids.iter().cloned().collect(),
        ..Default::default()
    };
    let srv = MockServer::start(fx.articles.clone(), chaos).await;
    let cfg = fx.write_config(&[&srv]);
    let nzb = fx.write_nzb();
    let out = fx.dir.join("out");

    let (log, ok) = tokio::task::spawn_blocking(move || run_get(&cfg, &nzb, &out, &[]))
        .await
        .unwrap();
    assert!(ok, "a missing .nfo failed the whole job (#23):\n{log}");
    // It completed, and it SAID what it completed without - "done" and
    // "everything arrived" are different claims.
    assert!(
        log.contains("without 1 metadata file(s)") && log.contains("release.nfo"),
        "the job completed silently about the missing .nfo:\n{log}"
    );
    // The payload is on disk and intact.
    let got = std::fs::read(fx.dir.join("out/release.mkv")).expect("payload missing");
    assert_eq!(got, video, "payload bytes differ");

    // --- the other half: payload short, same one-article gap ---
    let mut fx2 = Fixture::new("nfo-spare-neg");
    let video2 = payload(300_000, 9);
    fx2.add_file("release.mkv", &video2, 40_000);
    fx2.add_file("release.nfo", b"scene notes, one article", 40_000);
    let mkv_ids: Vec<String> = fx2
        .nzb_files
        .iter()
        .find(|(n, _)| n == "release.mkv")
        .expect("mkv in fixture")
        .1
        .iter()
        .map(|(id, _, _)| format!("<{id}>"))
        .collect();
    let chaos2 = Chaos {
        missing: [mkv_ids[0].clone()].into_iter().collect(),
        ..Default::default()
    };
    let srv2 = MockServer::start(fx2.articles.clone(), chaos2).await;
    let cfg2 = fx2.write_config(&[&srv2]);
    let nzb2 = fx2.write_nzb();
    let out2 = fx2.dir.join("out");
    let (log2, ok2) = tokio::task::spawn_blocking(move || run_get(&cfg2, &nzb2, &out2, &[]))
        .await
        .unwrap();
    assert!(
        !ok2,
        "a missing PAYLOAD article was spared - the rule is too wide:\n{log2}"
    );
    assert!(
        log2.contains("download incomplete"),
        "wrong verdict for a short payload:\n{log2}"
    );
}

/// `dups` and `part steers` off a run's `[pool]` summary line.
///
/// A line this cannot find, or a tally it cannot parse, is a PANIC and
/// never a zero. The bounds these feed are the whole point of the leg
/// below, and a reader that had quietly stopped matching would satisfy
/// every one of them for free - the failure mode that let the tv4-rot1
/// 2x ride five releases with no counter showing it.
fn pool_dups_and_steers(log: &str) -> (u64, u64) {
    let line = log
        .lines()
        .find(|l| l.contains("[pool]") && l.contains(" dups ("))
        .unwrap_or_else(|| panic!("no [pool] summary line in:\n{log}"));
    let tally = |head: &str, what: &str| -> u64 {
        head.rsplit(' ')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no {what} tally in: {line}"))
    };
    let dups = match line.split_once(" dups (") {
        Some((head, _)) => tally(head, "dup"),
        None => panic!("no dup tally in: {line}"),
    };
    // Absent from the line entirely when the run issued none, which is
    // what the steer=0 leg expects.
    let steers = match line.split_once(" part steers") {
        Some((head, _)) => tally(head, "steer"),
        None => 0,
    };
    (dups, steers)
}

/// 22 Aug 2026, tv4-rot1: an NZB whose segment ladder is rotated and
/// renumbered 1..N (the synthesized-numbering shape obfuscated posts
/// carry) pulled 2x its payload from five real providers on five
/// releases, with 0 reconnects and a near-empty dup tally. The TODO 114
/// part-identity gate compared the DECLARED segment number to the yEnc
/// part, mismatched on every article, and steered each one to another
/// server once - an extra BODY per article that no counter showed. The
/// mock never reproduced it because `crc_steer` auto-detects off for
/// same-host twins; NZBFAST_CRC_STEER=1 is the real-fleet shape. Pins:
/// the gate stands down once two servers agree on the undeclared part,
/// the steers it did issue are printed, and the output is byte-exact.
///
/// **The bounds below are DERIVED from the pipeline this leg dials, not
/// measured on one box** (TODO 286). The `+50` they replace was
/// calibrated here and failed twice on the public Windows runner, at
/// two different assertions on identical code: 126 BODYs against an
/// exact `articles`, and 180 against `articles + 50` with 53 steers
/// logged. Widening 50 was refused - that number pins against the 2x
/// the gate exists to prevent, and a bound raised until green tests
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn rotated_ladder_does_not_fetch_every_article_twice() {
    // Every bound below is arithmetic over the pipeline this leg dials,
    // read from the dials themselves so a change to them cannot leave a
    // bound behind: GET_CONNS sockets per SERVER, each holding
    // GET_WINDOW pipelined requests, over the two servers started
    // below. Nothing configured lets the fleet hold more bodies on the
    // wire at once than that.
    const SERVERS: u64 = 2;
    const INFLIGHT: u64 = GET_CONNS as u64 * GET_WINDOW as u64 * SERVERS;
    for steer in ["0", "1"] {
        let mut fx = Fixture::new("rot1census");
        // 500 articles, not the 125 this leg carried until TODO 286.
        // The steer window is a PIPELINE-sized prefix and does not scale
        // with the job - measured on the mac dev box at 125/250/500/1000
        // articles: 13-18, 13-15, 15-17, 12-18 steers, flat across an 8x
        // - so lengthening the job costs 0.45 s and moves the bound from
        // 1.77x of the payload to 1.19x, well clear of the 2x it pins
        // against. That is the honest way to buy the slack a slow runner
        // needs; widening the constant is not.
        let data = payload(16_000_000, 5);
        fx.add_file("payload.bin", &data, 32_000);
        for (_, segs) in fx.nzb_files.iter_mut() {
            segs.rotate_left(1);
            for (i, s) in segs.iter_mut().enumerate() {
                s.2 = i as u32 + 1;
            }
        }
        let nzb = fx.write_nzb();
        let a = MockServer::start(fx.articles.clone(), Chaos::default()).await;
        let b = MockServer::start(fx.articles.clone(), Chaos::default()).await;
        let cfg = fx.write_config(&[&a, &b]);
        let out = fx.dir.join("out");
        let (cfg2, nzb2, out2) = (cfg.clone(), nzb.clone(), out.clone());
        let (log, ok) = tokio::task::spawn_blocking(move || {
            run_get(&cfg2, &nzb2, &out2, &[("NZBFAST_CRC_STEER", steer)])
        })
        .await
        .unwrap();
        assert!(ok, "steer={steer} leg failed:\n{log}");
        assert_eq!(std::fs::read(out.join("payload.bin")).unwrap(), data);
        let articles = fx.articles.len() as u64;
        let requests: u64 = [&a, &b]
            .iter()
            .flat_map(|s| s.serve_counts().into_values())
            .sum();
        let (dups, steers) = pool_dups_and_steers(&log);
        // Every BODY on the wire is one of four things: the article
        // itself, a tail dup the pool CHOSE to race (its own tally), a
        // part steer (its own tally), or a re-ask after a connection
        // died under outstanding requests. Only the last has no
        // counter, and it is bounded by the configured pipeline: a
        // reset loses at most that connection's window, a whole-fleet
        // reset at most INFLIGHT. So this is the accounting identity
        // with one named, derived allowance - it fails on any extra
        // BODY nothing on the run can explain.
        //
        // It replaces `assert_eq!(requests, articles)`, which the
        // runner broke at 126 of 125: the tail fan-out is a designed
        // behaviour and a jittery box is exactly what arms it, so an
        // exact equality was pinning a race, not a rule.
        assert!(
            requests <= articles + dups + steers + INFLIGHT,
            "steer={steer}: {requests} BODYs unaccounted for {articles} articles \
             ({dups} dups + {steers} steers + {INFLIGHT} reset allowance)\n{log}"
        );
        if steer == "0" {
            assert_eq!(steers, 0, "no steer: the gate must not fire at all\n{log}");
            continue;
        }
        // Before the latch EVERY article steered once - 250 BODYs for
        // the 125 this leg used to carry. Still true at this length:
        // disabling the latch here steers 500 of 500 (measured). The
        // whole point of the gate is that the count is a bounded PREFIX
        // rather than a per-article tax.
        //
        // What bounds it: the gate stands down when the FIRST steered
        // article's refetch comes back from a second backbone carrying
        // the same undeclared part. Every body that reaches a decode
        // verdict before that one does steers too, so the population is
        // the pipeline - the INFLIGHT bodies already on the wire, plus
        // whatever is dispatched while the refetch itself traverses it.
        // The refetch cannot be starved behind the remaining queue: the
        // steer inbox drains to the queue FRONT (pool.rs), so it waits
        // for one worker top-up and one service. Two pipeline
        // generations is the structural expectation; the bound doubles
        // that again for a runner whose workers sit longer in a
        // pipelined read before topping up.
        //
        // Measured against it: 9-18 over 18 runs on the mac dev box at
        // this length, idle and at load average 40, and unmoved by
        // NZBFAST_CHANNEL_DEPTH swept 8 to 2048 - so the fetch->decode
        // channel is not the thing that sets it. 53 is the worst
        // observed anywhere, on the public Windows runner.
        //
        // FLOORED as well as capped, and that is not decoration: this
        // fixture is BUILT to trip the gate, so a zero here means the
        // tally stopped being printed or stopped being read, and a
        // ceiling arm that has quietly gone inert reads as a clean run
        // forever. Verified by renaming the emitter - without the floor
        // this arm passed and only the neighbouring string assertion
        // went red.
        let ceiling = 4 * INFLIGHT;
        assert!(
            steers > 0 && steers <= ceiling,
            "steer=1: {steers} part steers against a {ceiling}-body ceiling \
             ({GET_CONNS} conns x window {GET_WINDOW} x {SERVERS} servers x 4) - \
             zero means the tally is no longer read, over means the gate \
             is not standing down after one round trip\n{log}"
        );
        assert!(
            log.contains("part steers (gate stood down)"),
            "the steers the gate issued must be printed:\n{log}"
        );
    }
}
