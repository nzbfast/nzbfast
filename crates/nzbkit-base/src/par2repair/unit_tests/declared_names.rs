//! The name policy per door (18 Nov 2026 Mythos sweep, M01 and M06): the
//! CLI's doors resolve a member by its literal declared name and by the
//! parser's UniFileN spelling, and the daemon's doors keep the sanitized
//! rule and the FileDesc spelling byte for byte. A child module of
//! `unit_tests` for the same reasons as its neighbours.

use super::*;

fn cli_door(dir: &Path) -> RepairStatus {
    let mut o = |_: &[MemberSurvey]| AfterSurvey::Repair;
    repair_dir_set_surveyed_as(
        dir,
        &SET,
        &[],
        &mut o,
        RetentionCaller::new(CallerSite::ParfastRepair),
    )
    .expect("the repair runs")
    .expect("the observer said Repair")
}

fn daemon_door(dir: &Path) -> RepairStatus {
    repair_dir_set_with_donors_scoped(dir, &SET, &[], PacketScope::Flat, false, None)
        .expect("the repair runs")
}

fn landed(s: &RepairStatus) -> PathBuf {
    match s {
        RepairStatus::Repaired(r) => r.per_file[0].path.clone(),
        other => panic!("expected a repair: {other:?}"),
    }
}

/// One set over `name`, member absent, full parity on disk.
fn one_set(tag: &str, name: &str, extra: &[Vec<u8>]) -> (PathBuf, Vec<u8>) {
    let dir = tmpdir(tag);
    let data = payload(500, 77);
    let files: &[(&str, &[u8])] = &[(name, &data)];
    let mut index = par2_index(SET, BS, files);
    for p in extra {
        index.extend_from_slice(p);
    }
    std::fs::write(dir.join("s.par2"), index).unwrap();
    std::fs::write(
        dir.join("s.vol0+8.par2"),
        par2_volume(SET, BS, files, &(0..8).collect::<Vec<u32>>()),
    )
    .unwrap();
    (dir, data)
}

/// A Unicode Filename packet naming file 0 as `name`.
fn unifilen(name: &str) -> Vec<u8> {
    let mut body = fid(0).to_vec();
    for u in name.encode_utf16() {
        body.extend_from_slice(&u.to_le_bytes());
    }
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    pkt(SET, par2::TYPE_UNIFILEN, &body)
}

/// M01: a set declaring `.env`, with an UNRELATED user file `_env` beside
/// it. The CLI's door rebuilds `.env` where it is declared and never
/// touches `_env`; the daemon's door keeps today's sanitized landing,
/// which is where the downloader wrote such a member and must keep
/// finding it.
#[test]
fn the_cli_door_lands_a_dot_name_literally_and_the_daemon_door_does_not() {
    let (dir, data) = one_set("names-dot-cli", ".env", &[]);
    std::fs::write(dir.join("_env"), b"USER NOTES").unwrap();
    let s = cli_door(&dir);
    assert_eq!(landed(&s), dir.join(".env"));
    assert_eq!(std::fs::read(dir.join(".env")).unwrap(), data);
    assert_eq!(std::fs::read(dir.join("_env")).unwrap(), b"USER NOTES");

    let (dir, data) = one_set("names-dot-daemon", ".env", &[]);
    let s = daemon_door(&dir);
    assert_eq!(landed(&s), dir.join("_env"), "the downloader's spelling");
    assert_eq!(std::fs::read(dir.join("_env")).unwrap(), data);
    assert!(!dir.join(".env").exists());
}

/// The resurveying route's door resolves exactly as the surveying door.
#[test]
fn the_declared_door_resolves_like_the_surveying_door() {
    let (dir, data) = one_set("names-dot-declared", "tree/.git/config", &[]);
    let s = repair_dir_set_declared_as(
        &dir,
        &SET,
        &[],
        RetentionCaller::new(CallerSite::ParfastResurvey),
    )
    .unwrap();
    let want = dir.join("tree").join(".git").join("config");
    assert_eq!(landed(&s), want);
    assert_eq!(std::fs::read(&want).unwrap(), data);
}

/// A hostile declared name still lands INSIDE the directory on the
/// literal door: the fallback is the sanitized form, whole.
#[test]
fn the_cli_door_still_refuses_a_traversal_name() {
    // The set sits one level down in a directory of its own, so an
    // escape would land in `outer` (this test's own) and never in the
    // shared temp root.
    let (outer, _) = one_set("names-traversal", "../escape.bin", &[]);
    let dir = outer.join("set");
    std::fs::create_dir_all(&dir).unwrap();
    for f in ["s.par2", "s.vol0+8.par2"] {
        std::fs::rename(outer.join(f), dir.join(f)).unwrap();
    }
    let s = cli_door(&dir);
    let p = landed(&s);
    // `starts_with` alone is lexical, and `dir/../escape.bin` passes it.
    assert!(
        p.starts_with(&dir)
            && p.components()
                .all(|c| !matches!(c, std::path::Component::ParentDir)),
        "{p:?}"
    );
    assert!(p.is_file(), "the rebuild landed at {p:?}");
    assert!(!outer.join("escape.bin").exists());
}

/// M06: a settled UniFileN spelling is the target's name AND path on the
/// CLI's door, so the repair rebuilds the file its own verify checked;
/// the daemon's door keeps the FileDesc spelling.
#[test]
fn a_unicode_filename_names_the_cli_target_and_not_the_daemons() {
    let uni = "Bj\u{f6}rk.bin";
    let (dir, data) = one_set("names-uni-cli", "a.bin", &[unifilen(uni)]);
    let s = cli_door(&dir);
    assert_eq!(landed(&s), dir.join(uni));
    let RepairStatus::Repaired(r) = &s else {
        unreachable!()
    };
    assert_eq!(r.per_file[0].name, uni, "the parser's spelling");
    assert_eq!(std::fs::read(dir.join(uni)).unwrap(), data);
    assert!(!dir.join("a.bin").exists());

    let (dir, _) = one_set("names-uni-daemon", "a.bin", &[unifilen(uni)]);
    assert_eq!(landed(&daemon_door(&dir)), dir.join("a.bin"));
}

/// The parser's rule, contradiction included: two UniFileN packets that
/// DISAGREE about one file id annihilate, and the FileDesc name stands -
/// the same answer `Par2Set::parse` gives, so verify and repair still
/// agree on a set carrying both.
#[test]
fn contradicting_unicode_filenames_leave_the_filedesc_name() {
    let (dir, data) = one_set(
        "names-uni-contradicted",
        "a.bin",
        &[unifilen("one.bin"), unifilen("two.bin")],
    );
    assert_eq!(landed(&cli_door(&dir)), dir.join("a.bin"));
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), data);
    let index = std::fs::read(dir.join("s.par2")).unwrap();
    let set = par2::Par2Set::parse(&[&index]).unwrap();
    assert_eq!(set.files[0].name, "a.bin", "the parser agrees");
}
