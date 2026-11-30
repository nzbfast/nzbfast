//! Bug sweep 20 Nov 2026 (Mythos find, Opus verify), lane `unpack`:
//! findings unpack-1 and unpack-3. Both are files that ANSWER
//! `is_extractable_archive` yes while no arm of the ladder will ever
//! open them, and both read that yes as a verdict: unpack-1 as "an
//! archive nobody claimed" (the job fails), unpack-3 as "an input this
//! level spent" (the file is deleted).
use super::*;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nzbfast-sweep1120-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A RAR5 recovery volume (`rar -rv`): the `Rar!\x1aRev` marker, which
/// passes the bare `Rar!` magic test, then parity bytes.
fn rev_shaped_file() -> Vec<u8> {
    let mut out = b"Rar!\x1aRev".to_vec();
    out.extend(std::iter::repeat_n(0x5Au8, 64));
    out.extend_from_slice(&nzbkit::rar::fixtures::rar5_volume(&[]));
    out
}

fn payload(len: usize, mul: u8, add: u8) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i as u8).wrapping_mul(mul).wrapping_add(add))
        .collect()
}

/// unpack-1: the one-pass shape. The RAR5 volumes were consumed
/// in-stream and never touched the disk, so the output directory holds
/// the delivered payload and the `.rev` the post carried. No arm claims
/// anything at the level, and the stray-archive backstop used to read
/// the `.rev`'s `Rar!` head as "an archive no extractor claimed" and
/// fail a job whose every byte had arrived.
#[test]
fn a_lone_rar5_rev_beside_a_delivered_payload_does_not_fail_the_job() {
    let rev = rev_shaped_file();
    assert!(
        !is_extractable_archive(std::path::Path::new("/nonexistent/x.rev")),
        "sanity: a missing path is never an archive"
    );
    for depth in [1usize, 2] {
        let dir = tmpdir(&format!("lone-rev-{depth}"));
        let film = payload(120_000, 13, 5);
        std::fs::write(dir.join("film.mkv"), &film).unwrap();
        std::fs::write(dir.join("Rel.part01.rev"), &rev).unwrap();

        assert!(
            !is_extractable_archive(&dir.join("Rel.part01.rev")),
            "a RAR5 recovery volume is not an extractable archive"
        );
        let got = extract_nested(&dir, None, depth).unwrap();
        assert_eq!(
            got,
            NestOutcome::Produced,
            "depth {depth}: a lone .rev beside a delivered payload failed the job"
        );
        assert_eq!(std::fs::read(dir.join("film.mkv")).unwrap(), film);
        assert_eq!(
            std::fs::read(dir.join("Rel.part01.rev")).unwrap(),
            rev,
            "depth {depth}: the recovery volume was altered or removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// unpack-1, the offline door: `nzbfast extract` over a directory
/// holding a payload and a `.rev` exited 1 for the same reason.
#[test]
fn the_offline_extract_does_not_fail_on_a_lone_rar5_rev() {
    let dir = tmpdir("lone-rev-cli");
    let rev = rev_shaped_file();
    std::fs::write(dir.join("film.mkv"), payload(50_000, 7, 3)).unwrap();
    std::fs::write(dir.join("Rel.part01.rev"), &rev).unwrap();
    assert!(
        extract_local(&dir, None).unwrap(),
        "the offline extract failed on a lone .rev"
    );
    assert_eq!(std::fs::read(dir.join("Rel.part01.rev")).unwrap(), rev);
    let _ = std::fs::remove_dir_all(&dir);
}

/// unpack-3: `Book.epub.001` is a one-part byte split of an ebook (a
/// splitter script applied to a small file), and an epub is a zip, so
/// part 1 carries PK magic. `zip::is_container` says yes to it and
/// `zip::scan` deliberately skips it (its numeric stem is a final
/// payload name), and the plain-split joiner refuses a single part - so
/// no arm opens it. A clean `Audio.m4b` plain split beside it joins, the
/// level reports Produced, and the spent-intermediate sweep used to
/// count `Book.epub.001` as the one release set this level denested and
/// hard-delete the ebook's only copy.
#[test]
fn the_sweep_never_deletes_a_zip_magic_part_no_arm_opened() {
    use nzbkit::zip::fixtures::{Spec, zip_of};
    let dir = tmpdir("epub-part");
    let book = zip_of(&[Spec::stored("mimetype", b"application/epub+zip")]);
    std::fs::write(dir.join("Book.epub.001"), &book).unwrap();
    let audio = payload(250_000, 29, 11);
    let (a, b) = audio.split_at(125_000);
    std::fs::write(dir.join("Audio.m4b.001"), a).unwrap();
    std::fs::write(dir.join("Audio.m4b.002"), b).unwrap();

    let got = extract_nested(&dir, None, 1).unwrap();
    assert_eq!(got, NestOutcome::Produced);
    assert_eq!(
        std::fs::read(dir.join("Audio.m4b")).unwrap(),
        audio,
        "the unrelated plain split was joined"
    );
    assert_eq!(
        std::fs::read(dir.join("Book.epub.001")).ok(),
        Some(book),
        "the sweep deleted a file no arm ever opened"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
