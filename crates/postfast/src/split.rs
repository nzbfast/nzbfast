//! `[source] split`, plane 7.K: one payload file posted as several raw
//! wire files and landed joined.
//!
//! The no-container split recipe. A poster who wants volumes but not an
//! archive cuts the file into contiguous parts and posts each one: no
//! rar bytes, no unpack pass, and a client that harvests blocks can put
//! it back together with no recovery spend at all, because every block
//! of the joined file exists in the post at its own offset.
//! `bench/capability-corpus` legs n18, n19 and n33 are the family.
//!
//! **Two directions, and the difference is which side of the cut a
//! recovery set describes.** `split_names = "join"` puts the whole file
//! in the set and leaves the parts to the naming plane - the MultiPar
//! join shape, where a client has to notice that several wire files are
//! ranges of one described member. `split_names = "parts"` puts the
//! PARTS in the set, as `name.001`, `name.002` and so on, and the
//! client joins what it has just named. The end state is the same file
//! either way, which is why one plane carries both.
//!
//! **A split profile carries exactly one `[source]` file**, refused by
//! the schema with the reason. With a split the wire files and the
//! source files are not one to one, so the positional walk every other
//! stage makes over the payload stops lining up, and the end state of a
//! MIXED post - one member joined out of parts, another named by the
//! wire - has no derivation this generator can state. Each of the three
//! legs is one logical file, which is what the shape is in the field.
//!
//! **This stage draws nothing.** The parts are slices of bytes that
//! were already drawn, so adding a split to a profile moves no payload
//! byte; it moves the wire names and message-ids, because there are
//! more files, which is correct - it is a different post.

use crate::assemble::SourceFile;
use crate::profile::{Profile, SplitNames};

/// What the split plane decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    /// The files that go on the WIRE: contiguous slices of the source,
    /// in order, named `<source>.001`, `<source>.002`, ...
    pub posted: Vec<SourceFile>,
    /// The files a recovery set DESCRIBES: the one whole source under
    /// `join`, and the parts under `parts`.
    pub described: Vec<SourceFile>,
}

/// The size of every part but the last when `len` bytes are cut into
/// `n` parts: the length divided by the count, rounded UP, so the last
/// part is the short one (Mythos 18 Nov sweep B151 - the floor cut put
/// the remainder on the last part and made it the LONG one, a shape no
/// splitter writes). One rule: [`apply`] cuts by it, the schema refuses
/// by it, and the fault plane maps a damage span to a part by it.
pub(crate) fn part_len(len: u64, n: u64) -> u64 {
    len.div_ceil(n.max(1))
}

/// Apply the split plane, or `None` when no source splits.
///
/// The part naming is `<name>.NNN`, 1-based and three digits, which is
/// the spelling every splitter in the field produces and the one a
/// client's own numeric-suffix ordering expects. It is used for the
/// wire file's `rel` in both directions: under `join` the naming plane
/// usually turns it into a token anyway, and under a descriptive wire
/// it is exactly what a real split post carries.
pub fn apply(profile: &Profile, sources: &[SourceFile]) -> Option<Split> {
    let spec = profile.source.files.first().filter(|f| f.split > 0)?;
    // The schema has refused every shape but this one: exactly one
    // source, at least two parts, and at least a byte in each.
    let whole = sources.first().expect("one source file");
    let n = spec.split as usize;
    let len = whole.bytes.len();
    let each = part_len(len as u64, n as u64) as usize;
    let mut posted = Vec::with_capacity(n);
    for i in 0..n {
        // Fixed-size parts and a SHORT tail, which is what a splitter
        // cutting at a fixed size writes and what the client's join rule
        // requires (`nzbfast_unpack::splitjoin` rule 4: every part but
        // the last one size, the last non-empty and no larger). The
        // schema has refused every count that would leave the tail
        // empty, so `start < len` for every part.
        let start = i * each;
        let end = ((i + 1) * each).min(len);
        // `base` from the source's own `base`, not from `rel`: a source
        // under a directory (`sub/movie.mkv`) would otherwise put the
        // tree on the wire as `sub/movie.mkv.001`, which is the one
        // thing `base` exists to keep off it (Gemini 14 Oct sweep M17).
        posted.push(SourceFile {
            base: format!("{}.{:03}", whole.base, i + 1),
            rel: format!("{}.{:03}", whole.rel, i + 1),
            bytes: whole.bytes[start..end].to_vec(),
        });
    }
    let described = match spec.split_names {
        SplitNames::Join => vec![whole.clone()],
        SplitNames::Parts => posted.clone(),
    };
    Some(Split { posted, described })
}

#[cfg(test)]
mod tests {
    use crate::Profile;
    use crate::rng::Rng;

    fn split(extra: &str) -> super::Split {
        let p = Profile::parse(&format!(
            "[layout]\nname = \"t\"\nseed = 2\n\n[source]\n\
             files = [{{ name = \"Feature.mkv\", bytes = 1000{extra} }}]\n"
        ))
        .expect("profile parses");
        let sources = crate::assemble::sources(&p, &mut Rng::for_profile(&p)).expect("sources");
        super::apply(&p, &sources).expect("the profile splits")
    }

    /// The parts are contiguous slices of the source and nothing else:
    /// concatenated they ARE the file, which is the only reason a client
    /// can join them.
    #[test]
    fn the_parts_concatenate_back_to_the_source() {
        let p = Profile::parse(
            "[layout]\nname = \"t\"\nseed = 2\n\n[source]\n\
             files = [{ name = \"Feature.mkv\", bytes = 1000, split = 4 }]\n",
        )
        .expect("profile parses");
        let sources = crate::assemble::sources(&p, &mut Rng::for_profile(&p)).expect("sources");
        let s = super::apply(&p, &sources).expect("the profile splits");
        let joined: Vec<u8> = s.posted.iter().flat_map(|f| f.bytes.clone()).collect();
        assert_eq!(joined, sources[0].bytes);
        assert_eq!(s.posted.len(), 4);
    }

    /// A length that does not divide evenly leaves the LAST part
    /// short, which is what a splitter cutting at a fixed size writes
    /// and what the client's join rule requires (every part but the
    /// last the same size, the last non-empty and no larger:
    /// `nzbfast_unpack::splitjoin` rule 4). Mythos 18 Nov sweep B151:
    /// this used to cut 333/333/334, a long tail no splitter writes and
    /// that rule declines.
    #[test]
    fn an_uneven_length_makes_the_last_part_the_short_one() {
        let s = split(", split = 3");
        assert_eq!(s.posted[0].bytes.len(), 334);
        assert_eq!(s.posted[1].bytes.len(), 334);
        assert_eq!(s.posted[2].bytes.len(), 332);
    }

    /// B151 over every (bytes, split) the schema accepts in a small
    /// range: the parts concatenate back to the source, every part but
    /// the last is one size, and the last is in `1..=` that size - rule
    /// 4's predicate, stated here so no accepted shape can violate it.
    #[test]
    fn every_accepted_split_has_equal_parts_and_a_short_non_empty_tail() {
        let mut checked = 0;
        for bytes in 2u64..=40 {
            for n in 2u32..=bytes as u32 {
                let p = Profile::parse(&format!(
                    "[layout]\nname = \"t\"\nseed = 2\n\n[source]\n\
                     files = [{{ name = \"F.mkv\", bytes = {bytes}, split = {n}, \
                     split_names = \"parts\" }}]\n",
                ));
                let Ok(p) = p else {
                    // Refused by the schema, which is the other half of
                    // the rule: a cut that would leave a part empty.
                    assert!(
                        (u64::from(n) - 1) * bytes.div_ceil(u64::from(n)) >= bytes,
                        "{bytes}/{n} was refused but cuts cleanly"
                    );
                    continue;
                };
                let sources =
                    crate::assemble::sources(&p, &mut Rng::for_profile(&p)).expect("sources");
                let s = super::apply(&p, &sources).expect("the profile splits");
                assert_eq!(s.posted.len(), n as usize, "{bytes}/{n}");
                let joined: Vec<u8> = s.posted.iter().flat_map(|f| f.bytes.clone()).collect();
                assert_eq!(joined, sources[0].bytes, "{bytes}/{n}");
                let chunk = s.posted[0].bytes.len();
                let last = s.posted[n as usize - 1].bytes.len();
                assert!(
                    s.posted[..n as usize - 1]
                        .iter()
                        .all(|f| f.bytes.len() == chunk),
                    "{bytes}/{n}"
                );
                assert!(
                    last >= 1 && last <= chunk,
                    "{bytes}/{n}: last {last} chunk {chunk}"
                );
                checked += 1;
            }
        }
        assert!(checked > 100, "the sweep reached only {checked} shapes");
    }

    /// The parts are named `.001`, `.002`, ... which is the spelling
    /// every splitter in the field produces.
    #[test]
    fn the_parts_are_numbered_from_one_in_three_digits() {
        let s = split(", split = 2");
        assert_eq!(s.posted[0].rel, "Feature.mkv.001");
        assert_eq!(s.posted[1].rel, "Feature.mkv.002");
    }

    /// Gemini 14 Oct sweep M17: a part's `base` is the SOURCE's base
    /// with the number on it. It was formatted from `rel`, so a source
    /// under a directory carried the tree onto the wire name.
    #[test]
    fn a_part_base_carries_no_directory() {
        let p = Profile::parse(
            "[layout]\nname = \"t\"\nseed = 2\n\n[source]\n\
             files = [{ name = \"sub/Feature.mkv\", bytes = 1000, split = 2 }]\n",
        )
        .expect("profile parses");
        let sources = crate::assemble::sources(&p, &mut Rng::for_profile(&p)).expect("sources");
        let s = super::apply(&p, &sources).expect("the profile splits");
        assert_eq!(s.posted[0].rel, "sub/Feature.mkv.001");
        assert_eq!(s.posted[0].base, "Feature.mkv.001");
        assert_eq!(s.posted[1].base, "Feature.mkv.002");
    }

    /// The two directions differ in exactly one thing: which side of
    /// the cut the recovery set is handed.
    #[test]
    fn join_describes_the_whole_file_and_parts_describes_the_parts() {
        let join = split(", split = 2");
        assert_eq!(join.described.len(), 1);
        assert_eq!(join.described[0].rel, "Feature.mkv");

        let parts = split(", split = 2, split_names = \"parts\"");
        assert_eq!(parts.described.len(), 2);
        assert_eq!(parts.described[0].rel, "Feature.mkv.001");
        assert_eq!(
            parts.posted, parts.described,
            "under `parts` the set describes exactly what is on the wire"
        );
    }
}
