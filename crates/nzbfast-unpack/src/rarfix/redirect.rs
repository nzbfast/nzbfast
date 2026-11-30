//! RAR5 file-copy and hard-link entries on the disk pass (30 Nov 2026
//! ruling on sweep A17).
//!
//! `rar -oi` stores a duplicate file as a FILE COPY entry and `rar -oh`
//! stores a hard link as a HARD LINK entry: a header with a redirection
//! record naming an earlier member and no data area at all. The vendored
//! engine's plain entry points skip every redirection entry and return
//! Ok, so such a set used to "extract" with those files simply missing.
//! The ruling: a file copy becomes a copy of its already-extracted
//! source, a hard link becomes a hard link where the platform and
//! filesystem allow one and a copy otherwise, and a source that is
//! missing, was not extracted, or resolves outside the output directory
//! FAILS the extraction. Symlinks and junctions are NOT part of it and
//! keep the skip they always had.
//!
//! This is the one route that writes them. Both in-stream routes hand a
//! set carrying one to the disk pass instead (`MapBlocker::LinkEntry` on
//! the stored mapper, the chase's redirection callback on the compressed
//! side), because their outputs are named by the extractor's child
//! levels and a member's bytes may already be gone from memory.
//!
//! Cost on a set without such an entry: one walk over the already-parsed
//! headers, which [`link_entries`] answers with an empty `Vec` and
//! nothing else here runs.

use super::*;

/// One file-copy or hard-link entry, in archive order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkEntry {
    /// The entry's own name: where the copy or link is written.
    pub(crate) name: String,
    /// The member it names, as stored in the redirection record.
    pub(crate) target: String,
    /// A hard link (`FSREDIR_HARDLINK`) rather than a file copy.
    pub(crate) hard: bool,
    /// The redirection record says its target is a directory, which a
    /// copy or link of a FILE can never honour.
    pub(crate) target_is_dir: bool,
}

/// The set's file-copy and hard-link entries, in archive order. Empty
/// for every set that has none, which is nearly all of them.
pub(crate) fn link_entries(archives: &[rars::Archive]) -> Vec<LinkEntry> {
    archives
        .iter()
        .filter_map(|a| match a {
            rars::Archive::Rar50Plus(a) => Some(a),
            _ => None,
        })
        .flat_map(|a| a.files())
        .filter_map(|f| {
            let r = f.redirection.as_ref()?;
            if !nzbkit::rar::rar5_redirect_copies_a_member(r.redirection_type) {
                return None;
            }
            Some(LinkEntry {
                name: String::from_utf8_lossy(&f.name).into_owned(),
                target: String::from_utf8_lossy(&r.target_name).into_owned(),
                hard: r.redirection_type == nzbkit::rar::RAR5_REDIR_HARD_LINK,
                // FHEXTRA_REDIR flag 0x0001: "target is a directory".
                target_is_dir: r.flags & 0x0001 != 0,
            })
        })
        .collect()
}

/// Refuse a set whose link entries could never be written, BEFORE a byte
/// of it is extracted - so a volume-eating pass has deleted nothing and
/// the job fails with its volumes intact. Each target must name a file
/// member (or an earlier link entry) that comes before it in archive
/// order, and both names must stay inside the output directory under the
/// same sanitizer every entry write goes through.
pub(crate) fn precheck(
    stage: &std::path::Path,
    archives: &[rars::Archive],
    links: &[LinkEntry],
) -> Result<()> {
    if links.is_empty() {
        return Ok(());
    }
    // Every path a member or an earlier link entry lands at, in order.
    let mut written: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut next_link = 0usize;
    for archive in archives {
        let rars::Archive::Rar50Plus(archive) = archive else {
            for m in archive.members() {
                if !m.meta.is_directory
                    && let Some(p) = sanitized_entry_path(stage, &m.meta.name_lossy())
                {
                    written.insert(p);
                }
            }
            continue;
        };
        for f in archive.files() {
            let name = String::from_utf8_lossy(&f.name).into_owned();
            match &f.redirection {
                Some(r) if nzbkit::rar::rar5_redirect_copies_a_member(r.redirection_type) => {
                    let link = &links[next_link];
                    next_link += 1;
                    let (dst, src) = link_paths(stage, link)?;
                    if !written.contains(&src) {
                        anyhow::bail!(
                            "archive entry '{}' is a {} of '{}', which is not a file \
                             extracted before it",
                            link.name,
                            link_kind(link),
                            link.target
                        );
                    }
                    written.insert(dst);
                }
                // A symlink or junction: skipped as before, writes nothing.
                Some(_) => {}
                None => {
                    if !f.is_directory()
                        && !f.is_split_before()
                        && let Some(p) = sanitized_entry_path(stage, &name)
                    {
                        written.insert(p);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Write every link entry under `stage`, in archive order, once the
/// engine has extracted the members they name. `resumed` holds the paths
/// of members this pass appended to in the PUBLISH directory rather than
/// staging (see `resumeout`), which is where such a source lives.
///
/// A copy is charged to the bomb guard like any extracted byte - a few
/// hundred bytes of headers can otherwise ask for the same large member a
/// thousand times. A hard link costs no space and charges nothing.
pub(crate) fn materialise(
    stage: &std::path::Path,
    publish: &std::path::Path,
    links: &[LinkEntry],
    resumed: &[PathBuf],
    budget: &BombBudget,
    written: &std::sync::Arc<std::sync::atomic::AtomicU64>,
) -> Result<()> {
    for link in links {
        let (dst, staged_src) = link_paths(stage, link)?;
        let src = if regular_file(&staged_src) {
            staged_src
        } else {
            match sanitized_entry_path(publish, &link.target) {
                Some(p) if resumed.contains(&p) && regular_file(&p) => p,
                _ => anyhow::bail!(
                    "archive entry '{}' is a {} of '{}', which was not extracted",
                    link.name,
                    link_kind(link),
                    link.target
                ),
            }
        };
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Whatever an earlier entry of the same name left here is
        // replaced, as the engine's own `File::create` replaces it for a
        // repeated data entry. Never a directory and never through a
        // link: staging is this pass's own fresh directory and no symlink
        // entry is ever created in it, so this is a belt, not the fence.
        match std::fs::symlink_metadata(&dst) {
            Ok(m) if m.is_dir() => anyhow::bail!(
                "archive entry '{}' would replace a directory of the same name",
                link.name
            ),
            Ok(_) => std::fs::remove_file(&dst)?,
            Err(_) => {}
        }
        if link.hard && std::fs::hard_link(&src, &dst).is_ok() {
            continue;
        }
        // A file copy, or a hard link the filesystem refused (FAT, a
        // cross-device resumed source, a host without links): a copy
        // carries the same bytes, which is what the ruling asks for.
        let mut from = std::fs::File::open(&src)?;
        let mut to = BombGuardWriter {
            inner: std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dst)?,
            written: written.clone(),
            budget: budget.clone(),
        };
        std::io::copy(&mut from, &mut to)?;
        std::io::Write::flush(&mut to)?;
    }
    Ok(())
}

/// The entry's destination and its source, both under `root`, or the
/// refusal that turns a traversal into a failed extraction.
fn link_paths(root: &std::path::Path, link: &LinkEntry) -> Result<(PathBuf, PathBuf)> {
    let escapes = |what: &str| {
        anyhow::anyhow!(
            "archive entry '{}' {what} escapes the output directory",
            link.name
        )
    };
    let dst = sanitized_entry_path(root, &link.name).ok_or_else(|| escapes("itself"))?;
    let src = sanitized_entry_path(root, &link.target)
        .ok_or_else(|| escapes(&format!("names a target '{}' that", link.target)))?;
    if link.target_is_dir {
        anyhow::bail!(
            "archive entry '{}' is a {} of a directory, which cannot be written",
            link.name,
            link_kind(link)
        );
    }
    if dst == src {
        anyhow::bail!("archive entry '{}' names itself", link.name);
    }
    Ok((dst, src))
}

fn regular_file(p: &std::path::Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
}

fn link_kind(link: &LinkEntry) -> &'static str {
    if link.hard { "hard link" } else { "file copy" }
}
