//! parfast's integration tests, as ONE target.
//!
//! One binary rather than one per file, which is `tools/test-target-gate.py`'s
//! rule and the reason is arithmetic: a separate test target links its own
//! executable on every push, on both CI legs. A module costs nothing.
//!
//! Everything here needs the built `parfast` binary, the reference
//! `par2`, or both, and skips cleanly when they are absent.

/// Ctrl-C is the engine's clean cancel since 12 Sep 2026; this holds
/// what a cancelled run leaves on disk and what it exits with. Unix
/// only for the signal it sends - the Windows console handler is the
/// same forty lines behind the same gate, compiled by windows-clippy.
#[cfg(unix)]
mod cancel;
/// The create and argument findings of the 18 Nov 2026 Mythos sweep
/// (M08, M09, M38, M40, M41, M42, M45): the `--std-naming` own-volume
/// guard, listfile entries, the reference's refusals and shorthand, the
/// range checks before any layout, and the notices `-q` used to hide.
mod cli_mythos;
/// The create findings of the 18 Nov 2026 sweep: the volume-name guard,
/// the 2,000-member default block size, explicit geometry refusals,
/// byte-target redundancy, the announced volume count and names that
/// could never be read back.
mod create_18nov;
mod creator_packet;
/// `--digest-cache` through the binary: no store without the flag, one
/// record on first use, a validated hit after, and the same set bytes on
/// every run.
mod digest_cache;
/// The verify tier: the default per-block verdict and `--slow`'s
/// whole-file one answer the same on an honest set, by exit code, stdout
/// and repaired bytes.
mod fast_check;
/// The one door to `parfast::run_with` here, and the lock every
/// in-process test holds for its whole length: `run_with` sets process
/// globals, and `cargo test` runs this target in one process.
mod inproc;
/// The named `.par2` is junk and its volumes are not: the set the
/// reference repairs off the siblings and parfast used to decline, and
/// the two-set directory the rescue must not reach across.
mod junk_index;
/// The named-set reader of the 18 Nov 2026 Mythos sweep (M27, M03's
/// reader half, M24, M25): another set's Main is not evidence, and the
/// named index's critical packets decide.
mod named_set;
/// Root causes 1 and 2 of the 18 Nov 2026 Mythos sweep: members resolve
/// by their literal declared name and the UniFileN spelling, skipped
/// names are said on stderr, and a neighbour set cannot divert a repair.
mod names_mythos;
/// M04 of the 18 Nov 2026 Mythos sweep: a member cut short inside a run
/// of zeros, where `v`, `r` and `r --slow` must agree on what the cut
/// block is worth, and the reference measurements behind that.
mod partial_block;
/// `-p` deletes files, and this holds it to deleting only the ones the
/// run made - the 10 Sep 2026 data-loss defect.
mod purge;
/// Finding M03 of the 18 Nov 2026 Mythos sweep: an overwriting re-create
/// of edited content leaves no stale volume poisoning its own set, and
/// `-f` refuses to extend an index that describes different content.
mod recreate_generations;
/// What SABnzbd's own parser gets out of a repair: the extra-file
/// announcements it turns into renames and deletions, and the order
/// that makes them readable at all.
mod sab_parser;
/// TODO 334: the repair's load prints from the engine's scan report;
/// this holds it byte for byte against the whole-read load it replaced.
mod scan_load;
/// Every test's scratch directory, in one copy: the pid-scoped path
/// that stops two concurrent runs of this binary deleting each other's
/// working directory mid-create (16 Sep 2026).
mod scratch;
/// A set with ONE DOMINANT MEMBER - the shape whose absence from this
/// tree hid an 8.6x verify scheduling defect until 16 Sep 2026. Holds
/// every outer width to the same lines and the same verdicts.
mod skewed_set;
/// The repair + verify findings of the 18 Nov 2026 sweep: swapped
/// members, an appended neighbour, a verify donor, one verdict per
/// failed repair, and `-O -p`.
mod sweep_18nov;
/// The 19 Nov 2026 sweep's create and argument-parsing findings.
mod sweep_19nov_create;
mod sweep_19nov_vr;
/// The 9 Nov 2026 sweep's front-end findings that need the built binary
/// or a whole repair: `-a` keeping its donor, a non-UTF-8 argument
/// refused rather than a panic, and an inherited ignored SIGINT.
mod sweep_cli;
/// The verify + repair findings of the 9 Nov 2026 sweep: an undescribed
/// member, `-B` spellings, volume case, argv donors, crafted lengths,
/// Unrepairable backups and `-O` on an empty member.
mod sweep_vr;
/// The verify and repair P3 findings of the 18 Nov 2026 Mythos sweep:
/// set-name resolution, escaped names, backups, and verdicts that agree
/// with what repair will do.
mod verify_mythos;
// The whole module is unix-only, not just its one test: it reaches the
// engine fold by making a recovery volume unreadable, which is a
// `PermissionsExt` 0o000 and has no Windows equivalent. Gated on the
// `mod` line rather than the `#[test]`, because a `#[cfg(unix)]` test in
// a compiled module leaves its two helpers with no caller on Windows and
// `-D warnings` refuses the target (windows-clippy red, 10 Sep 2026).
#[cfg(unix)]
mod engine_fold;
#[cfg(unix)]
mod fd_limit;
// Unix-only for the same reason and gated the same way: it makes the
// output DIRECTORY read-only with a chmod, which Windows has no
// equivalent for.
#[cfg(unix)]
mod readonly_backup;
