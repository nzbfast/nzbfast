//! The member NAME a repair target carries, per door - the engine half
//! of the 18 Nov 2026 Mythos sweep's root cause 1 (M01, M06).
//!
//! Two questions, answered once here so the target walk in
//! `repair_dir_set_inner` asks them in one line each:
//!
//!  * WHERE a name lands is `disk::member_path` under the door's
//!    [`NamePolicy`] (`DirContext::names`). The daemon's doors keep
//!    [`NamePolicy::Sanitized`], byte for byte the old
//!    `join_out_name(dir, &sanitize_out_name(name))`; the CLI's doors
//!    (`repair_dir_set_surveyed_as`, `repair_dir_set_declared_as`) set
//!    [`NamePolicy::Declared`]. `disk/membername.rs` carries the rule.
//!  * WHICH spelling is the name. `Par2Set::parse` takes a settled
//!    Unicode Filename (UniFileN) packet's spelling over the FileDesc's
//!    (M4-22), and `parfast` verifies through that parser, so a CLI
//!    repair that built its targets from the FileDesc name looked for a
//!    different file than its own verify had just checked: `r` exited 5
//!    on every UniFileN set whose two spellings differ, damaged, missing
//!    or intact (M06, sweep `E-F3`). Under Declared the target takes the
//!    parser's spelling by the parser's rule, below.
//!
//! The daemon's doors do NOT read UniFileN here, deliberately: that is
//! a change to which file a downloaded set's repair writes, and the
//! sweep's brief for this fix keeps the daemon's behaviour unchanged.

use super::catalog::{Crit, PacketCatalog};
use crate::disk::NamePolicy;
use std::collections::{HashMap, HashSet};

/// The settled UniFileN spelling of each file id in `set_id`, under
/// `policy`; empty under [`NamePolicy::Sanitized`].
///
/// The PARSER'S rule, so the two halves cannot disagree about a set
/// they both read: one packet per MD5 (a volume repeats the index's),
/// the first spelling an id meets claims it, and a second spelling that
/// DISAGREES annihilates the claim, latched, so the FileDesc's own name
/// stands (`par2.rs`, the `TYPE_UNIFILEN` arm and its `Claim`).
///
/// Reads what the catalog has SCANNED, which is the same reach the
/// target walk's FileDesc claims have at that point: a UniFileN that
/// only a later volume carries is not seen on the lazy surveying door,
/// and then the CLI's own load (which reads every sibling) disagrees by
/// name, which `parfast` answers by re-running on its declared door with
/// a complete catalog (`run_resurveying`).
pub(super) fn unicode_names(
    cat: &PacketCatalog,
    set_id: Option<[u8; 16]>,
    policy: NamePolicy,
) -> HashMap<[u8; 16], String> {
    if policy == NamePolicy::Sanitized {
        return HashMap::new();
    }
    let mut seen: HashSet<[u8; 16]> = HashSet::new();
    let mut claims: HashMap<[u8; 16], Option<String>> = HashMap::new();
    for (_, occ) in cat.walk() {
        if set_id.is_some_and(|w| w != occ.set_id) || !seen.insert(occ.md5) {
            continue;
        }
        if let Some(Crit::UniName(fid, name)) = cat.crit(&occ.md5) {
            match claims.get_mut(fid) {
                None => {
                    claims.insert(*fid, Some(name.clone()));
                }
                Some(held) => {
                    if held.as_deref() != Some(name.as_str()) {
                        *held = None;
                    }
                }
            }
        }
    }
    claims
        .into_iter()
        .filter_map(|(fid, n)| n.map(|n| (fid, n)))
        .collect()
}
