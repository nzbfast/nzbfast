//! Where an extractor writes an archive entry: the archive's own name,
//! sanitised component by component and capped, joined under the output
//! directory - or `None` for a hostile name.
//!
//! The ONE copy of that rule (18 Nov 2026 sweep B202). It was
//! `nzbfast_unpack::resumeout::sanitized_entry_path_for`, which the
//! extractors and the resume planner use; `nzbfast_core::diag`'s
//! delivery check sits a layer below that crate, so it rebuilt the path
//! from the RAW entry name instead, and a delivered zip read as
//! undelivered whenever the sanitiser had rewritten any name (a leading
//! dot, the Win32-illegal set, a trailing dot or space, a reserved DOS
//! stem) or held a ':' on unix. Both now call this.

use std::path::PathBuf;

/// Join an archive-entry name onto `dir` the way every extractor does.
/// `windows` is the host, as a parameter, so the Windows-only rules are
/// asserted by the suite on the boxes we develop on.
///
/// The notes inside are the extractor's own and name its callers
/// (`extract_one_zip`'s dedup, `resumeout::plan`): this value is their
/// filesystem-identity key.
pub fn entry_path_for(dir: &std::path::Path, name: &str, windows: bool) -> Option<PathBuf> {
    use std::path::Component;
    // RAR4-era archives store Windows-style separators; normalize so the
    // name splits into components on every platform. The ORIGINAL is
    // kept because the flat fallback at the foot of this function has
    // to be byte-identical to the in-stream side's, which is handed the
    // name as posted.
    let original = name;
    let name = name.replace('\\', "/");
    let entry = std::path::Path::new(name.trim_start_matches('/'));
    let mut target = dir.to_path_buf();
    let mut pushed = false;
    for component in entry.components() {
        match component {
            Component::Normal(part) => {
                // `Components` only parses a drive/UNC prefix at byte 0, so a
                // LATER component can still carry one ("sub/C:evil.dll") - and
                // `PathBuf::push` re-parses what it is given and CLEARS the
                // buffer when the pushed piece has a prefix, dropping the
                // staging dir entirely. Sanitize every component (which maps
                // ':' on Windows) so no entry name can escape.
                //
                // CAPPED, and the cap belongs HERE rather than at any of the
                // writers. This function's result is not only the path the
                // entry is written to, it IS the filesystem-identity key the
                // module compares on - `extract_one_zip`'s duplicate-target
                // dedup, and `resumeout::plan`'s "did the chase publish
                // exactly here" test. Capping at a writer would shorten one
                // end of that comparison and not the other, which splits the
                // key: two members that resolve to one path would stop being
                // seen as one and race on the pool, each verifying only its
                // own CRC over interleaved bytes. Both ends are this one
                // value, so they cannot part. Nothing that works today
                // changes either - an entry with a component over 255 bytes
                // is `ENAMETOOLONG` at `create_dir_all` or `File::create`
                // today, so every name this shortens is one the write
                // refused outright. It also spells an overlong FLAT member
                // exactly as `sanitize_out_name` does, so a resume that
                // falls back to byte zero today now matches.
                let part =
                    crate::disk::sanitize_filename_capped_for(&part.to_string_lossy(), windows);
                target.push(part);
                pushed = true;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    // Belt and braces: nothing above may leave `dir`.
    if !(pushed && target.starts_with(dir)) {
        return None;
    }
    // THE WHOLE-NAME BUDGET, and it answers with a NAME rather than
    // with `None`. Capping per component above bounds each piece and
    // says nothing about their sum: an entry carrying MANY legal
    // components joins to a path past the filesystem's own ceiling,
    // and there is no per-component shortening that fixes that. What
    // it cost while this was missing was measured on 31 Aug 2026 - an
    // entry of 8 components of 200 bytes took `extract_one_zip` down
    // with `ENAMETOOLONG` at `create_dir_all`, before a single byte of
    // the archive was written, so an ordinary sibling member in the
    // same zip was not extracted either. One awkward entry, and the
    // user gets nothing.
    //
    // Refusing here would have bought exactly that same outcome by a
    // shorter route (`None` -> the caller bails), so the answer is the
    // FLAT capped form - the identical fallback
    // `crate::disk::sanitize_out_name_for` takes for its own
    // whole-name cap, through the identical function, so the two
    // sanitizers spell an over-budget member the same way and
    // `resumeout::plan` matches instead of falling back to byte zero.
    // The archive still extracts; one member lands beside its tree
    // rather than inside it.
    //
    // ROOT-INDEPENDENT, deliberately, and that is the constraint that
    // rules out the obvious alternative of shortening components until
    // the joined path fits. This value is the filesystem-IDENTITY key
    // the module compares on (see the cap note above), and it is
    // computed under TWO different roots in one job - the staging dir
    // here, the publish dir in `resumeout::plan` - so a budget spent
    // against the root would have the two ends disagree about whether
    // to shorten and split the key. The measurement says a root-aware
    // budget could not be exact anyway: the kernel's ceiling applies
    // to the RESOLVED path, so an ancestor symlink moves it (8 bytes
    // through `/tmp` on this fleet's Macs) and no caller can compute
    // the real number from the string it holds.
    // `starts_with` above already proved the strip cannot fail; a
    // refactor that breaks that is a containment failure, so it takes
    // the hostile answer rather than the over-budget one. Borrowed,
    // not allocated: every component came back from
    // `sanitize_filename_capped_for` as a `String`.
    let rel = target.strip_prefix(dir).ok()?.to_string_lossy();
    if !crate::disk::relpath_within_total(&rel) {
        return Some(dir.join(crate::disk::sanitize_filename_capped_for(original, windows)));
    }
    Some(target)
}
