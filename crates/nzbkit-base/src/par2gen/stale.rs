//! What a create does about the PREVIOUS GENERATION of its own set: the
//! volumes an overwriting re-create leaves beside it, and the index an
//! extension (`-f`) builds on. Added 18 Nov 2026 for finding M03 of the
//! Mythos parfast sweep (lane F, F-F2), decision D2.
//!
//! # The defect
//!
//! A set id is the MD5 of the Main body (block size, count, sorted file
//! ids), and a file id hashes only a member's first 16 KiB, its length and
//! its name. So a member edited past its first 16 KiB at the same length
//! keeps the SAME set id - that is the spec, and par2cmdline is the same.
//! An overwriting re-create of such a member replaces only the names its
//! own layout produces; a different recovery count gives different names,
//! and every old volume it does not collide with stays beside the new set
//! under the same set id, carrying FileDesc and IFSC packets for the OLD
//! content and recovery slices computed from it. Measured with default
//! options (`-r5`, edit at byte 200,000, `-r10`): the create says Done,
//! and `parfast v` answers "Recovery will not be possible", exit 6, on an
//! intact file. par2cmdline 1.3.0 never gets here, because it refuses
//! every create over an existing set.
//!
//! # The rule (D2): remove only what CONFLICTS
//!
//! An overwriting create that is not an extension removes, once its own
//! set is committed, every same-base volume (`<base>.vol<a>+<b>.par2` or
//! `<base>.vol<a>-<b>.par2`) that was in the directory before it started,
//! that it did not itself write, that carries the new set's id and no
//! other, and whose own FileDesc or IFSC packets DISAGREE with the new
//! set's. A volume that still agrees is kept: it is a valid recovery
//! volume of the set as it now is (an unchanged member re-created at a
//! different count leaves exactly those). A volume of another set id is
//! somebody else's and is never opened for anything but this read. A
//! volume this module cannot frame is kept: deleting is the one act here
//! that cannot be taken back, so "cannot tell" always means "leave it".
//!
//! An EXTENSION (`-f`, a first exponent above zero) keeps every existing
//! volume on purpose, so it removes nothing, and instead REFUSES when the
//! index it is extending describes different content: a different set id
//! (refused before a byte is written), or the same set id with FileDesc or
//! IFSC packets that disagree with the new scan (refused after the scan,
//! before the commit, so the previous set is left exactly as it was).
//!
//! # Why after the commit, and in that order
//!
//! The removal runs inside [`super::control::CreateTrail::commit`] after
//! the LAST rename, the index's, has landed. Until then the previous index
//! is still the one a reader starts from, and its conflicting volumes are
//! the old set's own recovery data: removing them first and then dying
//! would leave the old set strictly worse off than it is today. After the
//! index lands they are recovery data for content that no longer exists,
//! and a crash between the index rename and the last removal leaves the
//! directory exactly as the create left it before this module existed.
//!
//! # What it reports
//!
//! Every volume it judged stale is reported through
//! [`super::control::CreateControl::stale_volumes`], removed or not, so a
//! caller can print one line per file (the CLI's wiring is its own).

use std::collections::HashMap;
use std::path::Path;

use super::Par2GenError;
use crate::par2::{Desc, TYPE_FILEDESC, TYPE_IFSC};

/// One earlier volume of a set that an overwriting re-create found
/// disagreeing with the set it had just committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleVolume {
    /// The volume's file name in the output directory.
    pub name: String,
    /// `None` when it was removed; the removal's error otherwise, in which
    /// case the file is still there and still poisons the set.
    pub error: Option<String>,
}

/// Does `name` have the shape of one of `base`'s recovery volumes:
/// `<base>.vol<digits>+<digits>.par2` or the same with `-`, the two
/// spellings a writer emits (`par2gen::VolumeNaming`)? Case-sensitive on
/// purpose: this decides what may be DELETED, and a name in another case
/// is not one this set's writer produced.
pub(super) fn is_same_base_volume(name: &str, base: &str) -> bool {
    name.strip_prefix(base)
        .and_then(|r| r.strip_prefix(".vol"))
        .and_then(|r| r.strip_suffix(".par2"))
        .and_then(|r| r.split_once(['+', '-']))
        .is_some_and(|(a, b)| {
            [a, b]
                .iter()
                .all(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
        })
}

/// Every same-base volume in `dir` now, by name. A directory that cannot
/// be listed has none as far as this is concerned: the create itself will
/// report the directory's real trouble when it writes.
pub(super) fn same_base_volumes(dir: &Path, base: &str) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| is_same_base_volume(n, base))
        .collect();
    v.sort();
    v
}

/// The FileDesc and IFSC packets a set describes its members with, by
/// file id, for comparing another file's copies against.
///
/// FileDescs are compared PARSED ([`Desc`] trims the name's NUL padding, so
/// one descriptor written by two producers with different padding reads
/// equal) and IFSC bodies as bytes, which have no padding to differ in.
pub(super) struct Generation {
    set_id: [u8; 16],
    /// `None` when only the set id is known yet (an extension's early
    /// check, before the member hashes exist).
    packets: Option<Described>,
}

struct Described {
    descs: HashMap<[u8; 16], Desc>,
    ifscs: HashMap<[u8; 16], Vec<u8>>,
}

/// What one existing file says about itself, against a [`Generation`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Verdict {
    /// It could be framed and at least one packet in it verified.
    readable: bool,
    /// Some packet (or recovery header) carries the generation's set id.
    ours: bool,
    /// Some packet (or recovery header) carries a different set id.
    foreign: bool,
    /// One of its FileDesc / IFSC packets under our set id disagrees.
    conflicts: bool,
}

impl Generation {
    /// The set `set_id` as `critical` (its own critical block) describes it.
    pub(super) fn of(set_id: [u8; 16], critical: &[u8]) -> Generation {
        let mut d = Described {
            descs: HashMap::new(),
            ifscs: HashMap::new(),
        };
        crate::par2::scan_packets(critical, |pkt| {
            if pkt.set_id != set_id {
                return;
            }
            if pkt.ptype == *TYPE_FILEDESC {
                if let Some((fid, desc)) = crate::par2::parse_filedesc(pkt.body) {
                    d.descs.insert(fid, desc);
                }
            } else if pkt.ptype == *TYPE_IFSC && pkt.body.len() >= 16 {
                let fid: [u8; 16] = pkt.body[..16].try_into().expect("16 bytes");
                d.ifscs.insert(fid, pkt.body.to_vec());
            }
        });
        Generation {
            set_id,
            packets: Some(d),
        }
    }

    /// The set as far as its id alone says.
    pub(super) fn id_only(set_id: [u8; 16]) -> Generation {
        Generation {
            set_id,
            packets: None,
        }
    }

    /// Read `path`'s packets without its recovery payload
    /// ([`crate::par2::sparse_frame`]: critical packets whole, recovery
    /// packets by header only) and say what they claim. Anything that
    /// cannot be framed strictly is `readable: false`, which every caller
    /// below reads as "leave it alone".
    fn judge(&self, path: &Path) -> Verdict {
        let mut v = Verdict::default();
        let Ok(f) = std::fs::File::open(path) else {
            return v;
        };
        let Some(frame) = f
            .metadata()
            .ok()
            .and_then(|md| crate::par2::sparse_frame(&f, md.len()))
        else {
            return v;
        };
        for r in &frame.recovery {
            if r.set_id == self.set_id {
                v.ours = true;
            } else {
                v.foreign = true;
            }
        }
        crate::par2::scan_packets(&frame.bytes, |pkt| {
            v.readable = true;
            if pkt.set_id != self.set_id {
                v.foreign = true;
                return;
            }
            v.ours = true;
            let Some(d) = &self.packets else {
                return;
            };
            if pkt.ptype == *TYPE_FILEDESC {
                let agrees = crate::par2::parse_filedesc(pkt.body)
                    .is_some_and(|(fid, desc)| d.descs.get(&fid) == Some(&desc));
                v.conflicts |= !agrees;
            } else if pkt.ptype == *TYPE_IFSC {
                let agrees = pkt.body.len() >= 16
                    && d.ifscs.get(&pkt.body[..16]).map(Vec::as_slice) == Some(pkt.body);
                v.conflicts |= !agrees;
            }
        });
        // A recovery header alone proves nothing: its packet was not hashed.
        v.ours &= v.readable;
        v
    }

    /// Is the volume at `path` another generation of this set that
    /// disagrees with it - and nothing else's? The one question the
    /// removal asks; see the module doc for why each half is required.
    pub(super) fn is_stale(&self, path: &Path) -> bool {
        let v = self.judge(path);
        v.readable && v.ours && !v.foreign && v.conflicts
    }

    /// Refuse to EXTEND the set whose index is `index_path` when that index
    /// describes different content from this generation: another set id
    /// outright, or this set id with a FileDesc or IFSC that disagrees. An
    /// index that is absent, unreadable or unframeable is not evidence
    /// either way, and the extension goes ahead (the old index is replaced
    /// at the commit as it always was).
    pub(super) fn refuse_changed_extension(&self, index_path: &Path) -> Result<(), Par2GenError> {
        let v = self.judge(index_path);
        if !v.readable || !(v.conflicts || (v.foreign && !v.ours)) {
            return Ok(());
        }
        Err(Par2GenError::Other(format!(
            "{} describes different content from the files now being protected, so it cannot \
             be extended; re-create the set without a first block number instead",
            index_path.display()
        )))
    }
}

#[cfg(test)]
mod tests;
