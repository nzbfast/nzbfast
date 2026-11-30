//! Where `repair_dir_set_inner`'s patch writes: the in-place open of an
//! identified target ([`open_in_place`]), and the last stage, landing
//! every rebuild temp and every adopted whole-file donor on its target
//! ([`land_rebuilds`]).
//!
//! Its own file since the 18 Nov 2026 Mythos sweep (M05, M22), under the
//! size gate: `par2repair.rs` was at 3,945 of its 4,000 lines and the
//! fixes needed room. `land_rebuilds` is the free function that had
//! already been lifted out of the driver on 21 Sep 2026, moved bodily,
//! plus the M05 arm.

use super::*;

/// Rename every rebuild temp and every adopted whole-file donor onto its
/// target, and record what landed.
///
/// A free function rather than the tail of `repair_dir_set_inner` since
/// 21 Sep 2026, under the size gate - the caller sits on a baseline and
/// this block is the one self-contained stage of it that needed no state
/// to move with it. The body is verbatim except for the donor guard
/// named below, the cleanup of the temps a failed rename never reached
/// (A24), and the kept temps once a rename has landed (M05).
///
/// WHY A LANDING CHANGES WHAT A FAILED RENAME MAY DELETE (M05, 18 Nov
/// 2026). Targets that are each other's adoption sources - swapped or
/// rotated member names - are all staged to temps and landed here one at
/// a time, so the first rename REPLACES a file whose bytes a later temp
/// was built from. If that later rename then fails (a Windows sharing
/// violation, an AV lock, `chflags uchg` on macOS), its temp is the only
/// whole copy of those bytes left in the directory, and unlinking it
/// destroyed a member outright for every caller without backups - the
/// sweep reproduced it with the swapped pair, where the second run then
/// needed 851 recovery blocks it did not have. So once ANY rename in
/// this batch has landed, a failed one keeps its temp and every temp it
/// never reached, and the error names the one it kept. They are full,
/// verified copies under the `.<name>.nzbfast-repair.<n>.tmp` name, and
/// a rerun's adoption scan finds them by checksum like any other file.
/// Before the first landing nothing on disk has moved, every source is
/// still where it was, and the A24 cleanup stands exactly as it did.
///
/// ON A SHORT SET THAT IS NOT KNOWN UNTIL THE LOOP ENDS (review follow-up,
/// 18 Nov 2026). There a failed rename is a member that does not land
/// (`status::publish_failed` answers Ok) and the loop carries on, so a
/// LATER rename can land over the very file a failed temp was rebuilt
/// from: the swapped pair, short on a third member, with the
/// first-landing member locked, deleted that member's only copy and then
/// landed its partner over the original. That is the daemon's door (a
/// shortfall publish with `patch_existing`; the CLI stops at "Repair is
/// not possible"). So a failed rebuild temp is only REMOVED after the
/// loop, and only when nothing landed at all.
pub(super) fn land_rebuilds(
    mut renames: Vec<(PathBuf, usize)>,
    whole: adopt::WholeMatches,
    unpublished: &[usize],
    damaged: &mut Vec<usize>,
    targets: &[Target],
    shortfall: Option<usize>,
    report: &mut RepairReport,
) -> Result<(), RepairError> {
    renames.extend(whole.renames);
    status::drop_unpublished(unpublished, damaged, &mut renames);
    let temp_set: HashSet<usize> = renames.iter().map(|&(_, ti)| ti).collect();
    for &ti in damaged.iter() {
        if !temp_set.contains(&ti) {
            report.files_patched.push(targets[ti].file.name.clone());
        }
    }
    // An iterator held across the loop rather than consumed by it, so the
    // one arm that gives up (a failed rename on a set that is NOT short)
    // can clean up the rebuild temps it never reached. Consuming the list
    // orphaned every one of them under its `.nzbfast-repair.` name (A24).
    let mut pending = renames.into_iter();
    // Has any rename of this batch replaced a file yet? See the header.
    let mut landed = false;
    // Rebuild temps whose rename failed, kept or removed only once the
    // loop is over - see the header's SHORT SET paragraph.
    let mut failed: Vec<PathBuf> = Vec::new();
    while let Some((tmp, ti)) = pending.next() {
        let t = &targets[ti];
        // The member's own permission bits, onto its rebuild, BEFORE it
        // replaces the member (M22 review) - see [`keep_permissions`].
        let donor = whole.targets.contains(&ti);
        if !donor {
            keep_permissions(&t.path, &tmp);
        }
        // Rename straight over the target - no remove first.
        //
        // `fs::rename` replaces atomically on unix AND windows
        // (MOVEFILE_REPLACE_EXISTING), so the file is never absent. Removing
        // it first opened a window where a crash, or any rename failure, left
        // NO canonical file at all: the original had been deleted and the
        // rebuilt copy was still sitting under its temp name.
        if let Err(e) = std::fs::rename(&tmp, &t.path) {
            // ...AND `tmp` IS THE DONOR ITSELF on a whole-file match, so
            // it never goes on the list a cleanup reads. See
            // `adopt::WholeMatches` for what a donor costs when this arm
            // deletes one: read-only sweep finding 1, 21 Sep 2026. And a
            // rebuild temp may be the last copy of a member (M05).
            if !donor {
                writable_again(&tmp);
                failed.push(tmp.clone());
            }
            let e = if landed {
                kept_temp_error(e, &t.file.name, &tmp)
            } else {
                e
            };
            if let Err(e) = status::publish_failed(shortfall, &t.file.name, e.into()) {
                // Nothing lands after this - the call ends here - so the
                // decision is final. Before any landing, this failure's
                // temp and the ones never reached are removed (A24), the
                // donor guard again keeping a whole-file match's donor.
                // After one, they all stay (M05).
                if !landed {
                    remove_all(&failed);
                    for (rest, rti) in pending {
                        if !whole.targets.contains(&rti) {
                            let _ = std::fs::remove_file(&rest);
                        }
                    }
                }
                return Err(e);
            }
            continue;
        }
        landed = true;
        report.files_patched.push(t.file.name.clone());
        if !t.exists {
            report.files_created.push(t.file.name.clone());
        }
        if whole.targets.contains(&ti) {
            report.files_renamed.push(t.file.name.clone());
        }
    }
    // A short set's publish carries on past a failed rename, so whether
    // anything moved is only known now.
    if landed {
        for tmp in &failed {
            warn!(
                target: "repair",
                "kept {} - a verified rebuild whose rename failed after another member \
                 landed, so it may be the only copy of those bytes; a rerun adopts it",
                tmp.display()
            );
        }
    } else {
        remove_all(&failed);
    }
    Ok(())
}

fn remove_all(paths: &[PathBuf]) {
    for p in paths {
        let _ = std::fs::remove_file(p);
    }
}

/// Carry the member's permission bits onto the rebuild that is about to
/// replace it (M22 review, 18 Nov 2026).
///
/// A temp is a NEW file with the process's default mode, so landing it
/// over a member changed the member's permissions: since M22 sent a
/// read-only member down this route, a 0444 member came back 0644 - and
/// on the daemon a NAS user's read-only file quietly lost the property
/// they had set. `Permissions` is the unix mode and, on Windows, the
/// read-only attribute, so this carries both. Hard links and extended
/// attributes are not carried and cannot be: a rename installs a new
/// inode, which is what the reference does too. A member that does not
/// exist, or cannot be stat'd, leaves the temp's mode as it was - a
/// created member gets the default, as it always did.
///
/// A member that is a symlink carries nothing (N-PAR-02 fix trap): its
/// `metadata` is the LINK TARGET's, an outside file whose mode (0444,
/// say) has nothing to do with the regular file replacing the link.
fn keep_permissions(member: &Path, tmp: &Path) {
    if is_symlink(member) {
        return;
    }
    if let Ok(md) = std::fs::metadata(member) {
        let _ = std::fs::set_permissions(tmp, md.permissions());
    }
}

/// A temp [`keep_permissions`] may have made read-only, made writable
/// again after its rename failed: on Windows a read-only file cannot be
/// deleted, so the A24 cleanup would leak it. Unix unlinks by the
/// directory's permission, and a kept copy keeps the member's mode.
fn writable_again(tmp: &Path) {
    #[cfg(windows)]
    if let Ok(md) = std::fs::metadata(tmp) {
        let mut p = md.permissions();
        if p.readonly() {
            #[expect(
                clippy::permissions_set_readonly_false,
                reason = "the Windows read-only attribute, not a unix mode"
            )]
            p.set_readonly(false);
            let _ = std::fs::set_permissions(tmp, p);
        }
    }
    #[cfg(not(windows))]
    let _ = tmp;
}

/// Open an identified target for the in-place patch, or `None` when the
/// repair may not write it and the member should be rebuilt through a
/// temp instead (M22, 18 Nov 2026).
///
/// The in-place patch writes through the member's own inode, so a
/// mode-0444 member in a writable directory failed `Permission denied`
/// with a perfectly good repair in hand, where the reference writes a new
/// file and renames over the old one - which needs write permission on
/// the DIRECTORY only. The temp route is that, and it copies the verified
/// blocks out of the old file (still readable) before the rename. Only
/// `PermissionDenied` demotes: any other error is the patch's to report,
/// and a directory the repair cannot write fails at the temp's
/// `create_new` exactly as it failed here before. A member that stays
/// unreplaceable as well (`chflags uchg`) still fails, at the rename, and
/// with nothing landed its temp is cleaned up as A24 has it.
///
/// What moves for a caller: the repaired member is a NEW inode with the
/// process's default mode, as the reference leaves it, rather than the
/// old inode patched; and it now succeeds.
///
/// A member that is a SYMLINK demotes too (N-PAR-02 / F01, 19 Nov 2026
/// sweeps): the in-place open followed the link, so `set_len` and the
/// block writes landed on whatever it pointed at - outside the repair
/// directory - and the link stayed. The temp route reads the old blocks
/// through the link (a read harms nothing) and its rename replaces the
/// link itself, which is what the reference does. Two halves, because
/// the check alone is a TOCTOU window: `symlink_metadata` up front, and
/// `O_NOFOLLOW` on the open itself on unix, whose refusal is `ELOOP` on
/// linux and macOS but `EMLINK` on FreeBSD/DragonFly and `EFTYPE` on
/// NetBSD - all three demote. And no `create`: an identified target
/// existed when it was verified, so one that has vanished since goes
/// down the temp route too rather than being created through a link
/// that appeared in its place.
pub(super) fn open_in_place(path: &Path) -> Option<std::io::Result<File>> {
    if is_symlink(path) {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NOFOLLOW);
    match opts.open(path) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) if refused_a_link(&e) => None,
        r => Some(r),
    }
}

/// Whether `path` itself (not what it points at) is a symlink.
fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// The errno an `O_NOFOLLOW` open answers a symlink with, per platform
/// (see [`open_in_place`]).
#[cfg(unix)]
fn refused_a_link(e: &std::io::Error) -> bool {
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    if e.raw_os_error() == Some(libc::EMLINK) {
        return true;
    }
    #[cfg(target_os = "netbsd")]
    if e.raw_os_error() == Some(libc::EFTYPE) {
        return true;
    }
    e.raw_os_error() == Some(libc::ELOOP)
}

#[cfg(not(unix))]
fn refused_a_link(_: &std::io::Error) -> bool {
    false
}

/// The rename error, with where the verified rebuild of `name` was kept
/// (M05) - so the person reading `Repair Failed.` knows the bytes are
/// not lost and where they are. The kind is the rename's own, so every
/// caller that branches on it branches the same way.
fn kept_temp_error(e: std::io::Error, name: &str, tmp: &Path) -> std::io::Error {
    let kept = tmp.file_name().map_or_else(
        || tmp.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    std::io::Error::new(
        e.kind(),
        format!("{e} - the rebuilt copy of {name} is kept as {kept} for a rerun to adopt"),
    )
}
