# sevenz-rust2, vendored

sevenz-rust2 0.22.2 from crates.io, Apache-2.0, vendored under
`[patch.crates-io]` in the root `Cargo.toml`. Tests and examples were not
copied.

**This file is the whole list of what differs from upstream.** Re-apply
each item on the next bump, or drop it if upstream took it. To see the
diff for yourself:

```sh
diff -ru ~/.cargo/registry/src/*/sevenz-rust2-0.22.2/src vendor/sevenz-rust2/src
```

## 1. `src/encryption/aes.rs` - the decoder's input buffer

The AES decoder's `get_more_data` read its input through a 512-byte stack
array, so an encrypted 1 GiB Copy-method member cost two million read
syscalls and as many cipher calls. It now reads into a persistent 1 MiB
buffer. Measured in `research/RAR-PERF-AUDIT-2026-09-02.md`, round 10.

## 2. `src/write_entropy.rs` (new) - a caller-supplied entropy source

`AesEncoderOptions::new` drew its initialisation vector and its key
derivation salt from `getrandom::fill`, so one generator profile plus one
seed emitted a DIFFERENT archive on every run. `crates/postfast` builds
posting-layout fixtures that a catalog walk compares byte for byte, so
that made an encrypted 7z row impossible to write at all: the archives
would have differed in bytes carrying no meaning.

The new module adds a public `Entropy` (`Os` by default, `Seeded([u8;
32])` for a fixture) and a public `EntropyScope` a caller installs around
the whole archive build. The two draw sites in
`src/encoder_options.rs` go through it. **`Os` is still the default and
must stay that way** - a seeded salt hands the key derivation to anyone
holding the seed, and the seed travels in a public catalog. The module
header carries the full argument, including why it is a thread scope
rather than a parameter.

The design is copied from `vendor/rars/src/write_entropy.rs`, which
answered the identical problem for the RAR writers on the same day
(4 Sep 2026). `postfast` draws ONE seed per nesting level and hands it to
whichever writer that level selected, so a stack mixing the two formats
is reproducible the same way at every level.

**Its tests live in `crates/postfast/src/sevenz.rs`, module
`tests::entropy`, and NOT in this crate.** This crate is a
`[patch.crates-io]` path dependency of the nzbfast workspace rather than
a member of it, so `cargo test -p sevenz-rust2` runs nowhere in that repo
and a `#[cfg(test)]` module here would be a test set with no runner -
which is the trap `vendor/lzma-rust2/README-nzbfast.md` item 2 records
finding the hard way. Four properties are pinned there by name:
successive draws differ (a source handing back one constant would still
be reproducible, and would repeat an IV under one key), one seed gives
one sequence, a scope puts back what it replaced, and the DEFAULT still
varies per run. If this crate ever becomes a workspace member, move them
here.

## 3. `src/decoder.rs` - one thread for a small LZMA2 block

`add_decoder` built the multithreaded `Lzma2ReaderMt` for every LZMA2
block whenever the caller asked for more than one thread, and that
reader spawns a worker thread in its constructor. In a non-solid archive
every member is its own block, so a 4,096-file archive spawned 4,096
decoder threads, each of which decoded one small independent run on its
own. A block whose declared unpack size is at most `MT_MIN_UNPACK`
(1 MiB, the smallest independent block 7-Zip's MT encoder writes) now
takes the single-threaded `Lzma2Reader`. Measured 26 Sep 2026 on a
4,096-member non-solid 7z: 0.94B of 12.84B instructions
(`research/MANYSMALL-ZIP-7Z-PER-MEMBER-2026-09-26.md`). A size that lies
small only selects the slower, single-worker reader; the decode is
bounded the same way either way. Tested from
`crates/nzbfast-unpack/src/rarfix/sevenz.rs`, for the reason item 2
gives.

## 4. `src/reader.rs` - the stream map for a header with no kFilesInfo

Added 16 Sep 2026 (`49913e9b24`) and left off this list until 14 Oct,
when a sweep pointed out that the "whole list" claim above had stopped
being true. kFilesInfo is optional, but `calculate_stream_map` ran only
inside `read_files_info`, so a header carrying kMainStreamsInfo blocks
and no kFilesInfo parsed Ok with an EMPTY stream map, and the decode
paths then indexed it - an index-out-of-bounds panic on the 7z chase
thread, which has no catch_unwind. `read_header` now calculates the map
either way, and `build_decode_stack`, `build_decode_stack2`,
`BlockDecoder::entries` and `BlockDecoder::for_each_entries` use `.get()`
on the map and refuse a block naming more sub-streams than the archive
has files. Every hunk is marked `nzbfast:` at the site. Tested from
`crates/nzbkit/src/extract/sevenz.rs`, module `headerless_files_tests`,
for the reason item 2 gives. (`src/lib.rs` and `src/encoder_options.rs`
also differ from upstream; those hunks are item 2's.)

## 5. `src/reader.rs` + `src/decoder.rs` - declared sizes stay `u64`, and the CRC is always compared

Upstream cast every archive-declared size (`pack_sizes`, `unpack_sizes`,
`file.size`) to `usize` on its way into `BoundedReader`,
`Crc32VerifyingReader` and `add_decoder`. On a 32-bit target (the armv7
beta build) that is the size modulo 4 GiB, so a 7z member of 4 GiB or
more read short and failed its CRC, or at an exact multiple of 4 GiB
read as empty. Those readers now hold the `u64` and narrow only through
`clamp_to_remaining`, whose result never exceeds the caller's buffer.
`add_decoder` takes the `u64` too (its LZMA arm already wanted one).
The encoded header, which is buffered whole, refuses an unpack size
that does not fit a `usize` rather than truncating it.

`Crc32VerifyingReader` held its length as an `i64` and returned `Ok(0)`
whenever that read `<= 0`. So a declared size of 2^63 or more (negative
on the cast), and an inner reader that ran dry before the declared
length, both ended the stream with the CRC never compared. It now
compares the CRC exactly when the declared length has arrived (a
zero-length stream included), and an early end of the inner stream is
an `UnexpectedEof` error. nzbfast's own extract arms already refused a
short member by length (`copied != entry.size`), so for them this moves
the refusal into the library; the probes, postfast and `read_file` had
no such guard. Tests: `crates/nzbfast-unpack/src/rarfix/sevenz.rs`,
module `sevenz_crc_reader_tests`, which fail against the old reader.
The BCJ2 reader's twin of the 32-bit cast is fixed in
`vendor/lzma-rust2` (its README, item 11). Found by the 14 Oct 2026
Gemini sweep (H14).

## 6. `src/encryption/aes.rs` - the 7zAES key derivation, public

`aes256_sha256_key_iv(properties, password)` is a public wrapper over the
decoder's own `get_aes_key`: the property parse, the work-factor cap and
the one-entry key cache, unchanged. Added 9 Nov 2026 for the one-pass
direct map of header-encrypted (`-mhe`) stored 7z sets (TODO 358 item 9,
`crates/nzbkit/src/extract/sevenz_map.rs`), which places each member's
ciphertext at its output offset and decrypts it span by span as articles
arrive, so it needs the key without a decoder around it. Keeping the one
derivation here means the map cannot disagree with the decoder about
what a password derives. Re-exported from `src/encryption.rs` and
`src/lib.rs` (both lines marked by this item only). Tested from
`crates/nzbkit-base/src/rar.rs` (`SevenZCrypt`), for the reason item 2
gives.

## 7. `src/reader.rs` - a coder stream may be bound only once

`read_block` checked each bind pair's indices for range and nothing
else, so several bind pairs could name one `out_index`. The decode-stack
walk (`get_in_stream2`) follows every binding, so it built that coder's
whole subtree once per binding, and BCJ2 coders (four inputs each) whose
inputs fan into one another multiplied the walk by four per level: an
exponential decoder build out of a header of a few hundred bytes. The
depth guard there bounds the RECURSION DEPTH by the coder count, not the
number of visits, and its comment ("each coder is visited at most once")
was true only of a well-formed graph; it now says so. The parse now
refuses an in-stream or out-stream bound twice, through two `bool` maps
sized by the stream totals that are already bounded by the header's own
length. No writer emits a shared binding. Found by the 9 Nov 2026 sweep
(A19). Tested from `crates/nzbkit-base/src/nameprobe.rs`,
`sevenz_parse_refuses_a_coder_output_bound_twice`, for the reason item
2 gives; it fails against the old parse.

## 8. `src/reader.rs` - a block's files run to its last STREAM file

`calculate_stream_map` gives a stream-less entry (a directory or an empty
file) that sits BETWEEN two of a block's stream files to that block,
without counting it as one of the block's sub-streams - which is right.
But `BlockDecoder::for_each_entries` and `BlockDecoder::entries` then
took the block's files as `num_unpack_sub_streams` entries from its first
file, so each such entry pushed one stream file out of the span: the
walk visited the empty entry, never reached the block's last file, and
returned Ok. That file was silently not extracted, and the "empty files"
pass in `ArchiveReader::for_each_entries` does not catch it, since the
file has a block. Whether a given writer interleaves such entries was
not surveyed; the format permits it. Both now end the span at the
`num_unpack_sub_streams`-th stream-carrying file (`block_file_span`),
which is upstream's span exactly when no stream-less entry sits inside
it. `entry_count` still answers the sub-stream count. Found by the 9 Nov
2026 sweep (section C). Tested from `crates/nzbkit-base/src/nameprobe.rs`,
`sevenz_file_after_a_mid_block_empty_entry_is_extracted`, for the reason
item 2 gives; against the old span it extracts two of the three files.

## 9. `src/reader.rs` - an empty streamed entry is CRC-checked too

`BlockDecoder::for_each_entries` wrapped an entry in `BoundedReader` +
`Crc32VerifyingReader` only when `file.has_stream && file.size > 0`, so a
zero-length entry that HAS a stream got the bare empty reader and its
declared CRC was never compared - and nzbfast's 7z password probe, handed
that reader for an encrypted empty entry, read the first wrong password
as one that opens the archive (Gemini4 sweep VC-10, 10 Nov 2026). The
gate is now `file.has_stream`, so the verifying reader compares the CRC
of nothing against the declaration (item 5 made it do that for a
zero-length stream), and any nonzero declared CRC is refused.

THIS IS ONLY HALF OF THE FIX, and the half that is safe alone: a
`BoundedReader` of length 0 still returns `Ok(0)` without reading a byte
from the AES decoder, so an empty entry carries no evidence about the
password either way. The other half lives in nzbfast, in
`crates/nzbfast-unpack/src/rarfix/passwords.rs`: the key probe and
`sevenz_encrypted_entry_names` skip entries of size 0, so the probe
always tests a password against real ciphertext. Neither half is
complete without the other; keep both on the next bump.

## 10. `src/reader.rs` - at most 64 coders in a folder

`read_block` bounded a folder's coder count only by the header's own
length, and `build_decode_stack` and `read_encoded_header` wrap one
`Box<dyn Read>` per coder with no cap of their own (the 32 in
`build_decode_stack2` covers only that path). A stored header of a
couple of MiB declaring 60,000 to 230,000 chained Delta or Copy coders
therefore built that many nested boxes, and their recursive drop
overflowed the 2 MiB `nzb-7z-chase` thread's stack: SIGABRT of the whole
daemon, again on resume. An AES coder at the end of a header folder's
chain got the same build past nzbfast's packed-header probe, whose
one-coder rule runs after its AES check. The bind-pair and packed-stream
scans over such a folder were O(N^2) on top. The parse now refuses more
than 64 coders per folder (`MAX_CODERS_PER_FOLDER`), the same ceiling
7-Zip's own folder parser applies, so no archive 7-Zip writes or reads
is refused. Found by the 18 Nov 2026 Mythos sweep (B172). Tested from
`crates/nzbkit-base/src/nameprobe.rs`,
`sevenz_parse_refuses_more_than_64_coders_in_a_folder`, for the reason
item 2 gives; against the old parse the 65-coder case opens Ok.

## 11. `src/reader.rs` - a closure's stop ends the walk across blocks

`ArchiveReader::for_each_entries` discarded the `bool` the per-block
decoder returns, so a closure answering `Ok(false)` ("stop") was honoured
only inside one block and re-entered for the first entry of every later
block. nzbfast's 7z password probe (`nzbfast-unpack`
`rarfix/passwords.rs`, `sevenz_password_check_capped`) stops after its
first data entry: on a non-solid encrypted set it therefore read up to
its 64 MiB cap once PER BLOCK and took its verdict from the LAST block,
so a key proven by a small checked first entry could come back Unknown,
Unverifiable or Fails. The loop now returns as soon as a block reports a
stop. Every other in-tree caller returns only `Ok(true)` or an error, so
nothing relied on the old walk. Found by the 18 Nov 2026 Mythos sweep
(B173). Tested from `crates/nzbkit-base/src/nameprobe.rs`,
`sevenz_walk_stops_across_blocks_when_the_closure_says_so`, for the
reason item 2 gives; against the old loop the stopping walk sees both
blocks.

## 12. `src/reader.rs` - every sub-stream must belong to a file

`read_files_info` refused more streamed files than sub-streams but not
FEWER. A sub-stream no file claimed left its block at
`block_first_file_index == 0` in `calculate_stream_map`, which then
passed the files-range check, and `for_each_entries` decoded that block
into `files[0]` a second time: a second write over the first file's
target in `sevenz_pass`, a duplicate child slot in `sevenz_run`. It now
refuses the mismatch ("fewer streamed files than sub-streams"), as 7-Zip
does. The check runs in `read_files_info` and not in
`calculate_stream_map`, so the header-without-kFilesInfo path of item 4
is untouched. Found by the 19 Nov 2026 Neon sweep (N-UNP-23). Tested
from `crates/nzbkit-base/src/nameprobe.rs`,
`fewer_streamed_files_than_substreams_is_refused`; against the old
reader the archive opens and yields `a.bin` twice.

## 13. `src/reader.rs` - folder CRCs reach their files whatever kSubStreamsInfo says

Two halves of one defect. `read_sub_streams_info` copied a single-stream
folder's CRC (kUnpackInfo -> kCRC) into the per-file view only inside
`if nid == K_CRC`, so it happened only when kSubStreamsInfo ALSO carried
a kCRC. A valid non-solid archive keeps every CRC in kUnpackInfo, has
nothing left to declare in kSubStreamsInfo and omits that kCRC, so every
file came out `has_crc = false`: the one-pass direct mapper
(`crates/nzbkit/src/extract/sevenz_map.rs`) then delivered those bytes
with no CRC check at all, and the password probe
(`nzbfast-unpack` `rarfix/passwords.rs`) read a verifiable encrypted
archive as unverifiable. The walk now runs whether or not the kCRC is
there. And kSubStreamsInfo itself is OPTIONAL: 7-Zip's reader defaults
it to one sub-stream per folder, sized and CRC'd by the folder, where
this reader refused such an archive ("streams but no subStreamsInfo").
`read_files_info` now parses an empty section (`kEnd` alone) when none
was given, which is that default built by the same code as a declared
one. A header with no kFilesInfo keeps its zero-sub-stream blocks (item
4). Found by the 19 Nov 2026 Neon sweep (N-UNP-25, P1, and its sibling).
Tested from `crates/nzbkit-base/src/nameprobe.rs`,
`folder_crcs_reach_the_files_when_substreams_declare_no_crc` (against the
old reader both files read `has_crc = false`) and
`an_archive_without_substreams_info_opens_with_its_folder_crcs` (the old
reader refuses the open; the test also extracts byte-exact and proves a
flipped payload byte is caught).

## 14. `src/reader.rs` - several sub-streams need their kSize

A block declaring more than one sub-stream (kNumUnpackStream) with kSize
omitted fell through to the single-size arm and advanced one slot instead
of N, shifting every later block's size onto the wrong file and leaving
the last ones at 0 bytes (a silent truncation when there is no CRC).
7-Zip's writer always emits kSize in that case and its reader refuses the
header without it; so does this one now. Found by the 19 Nov 2026 Neon
sweep (N-UNP-24). Tested from `crates/nzbkit-base/src/nameprobe.rs`,
`substreams_without_their_sizes_are_refused`; against the old reader the
archive opens with sizes `[26, 0]`.

## 15. `src/reader.rs` - counts are bounded by what the header can carry, and nothing is reserved from a count

Every header count was bounded only by the header's raw length (`limit`)
and several were then reserved up front, infallibly. A packed header
decodes to at most 2 MiB (`nameprobe`'s `SEVENZ_END_MAX`) out of a few
hundred bytes, so: `reserve_exact(num_blocks)` took ~272 MiB (2 Mi
blocks of 136 bytes) before reading block 0, the files vector ~200 MiB
(plus its stream map and every caller's index), one complex coder
declaring two million out-streams 32 MiB of bind pairs, and the
pack-size and sub-stream vectors tens of MiB more. Now:

- a block costs at least three header bytes and a file at least two (its
  name's terminator; every writer emits kName), so `num blocks` is
  bounded by a third of the header and `num files` by half;
- a folder may declare at most 64 in- and 64 out-streams
  (`MAX_STREAMS_PER_FOLDER`), 7-Zip's own ceiling;
- blocks, pack sizes, pack CRCs and sub-stream sizes are PUSHED as they
  are read, so a count the header cannot back fails on a short read
  having allocated only what it parsed, and the sub-stream CRC vectors
  are sized only after kSize has paid for the count;
- the files vector is reserved fallibly.

Found by the 19 Nov 2026 Neon sweep (N-UNP-26, P1). Tested from
`crates/nzbkit-base/src/nameprobe.rs`,
`counts_beyond_what_the_header_can_carry_are_refused_by_name`: each of
the three declarations fits the old bound and is refused by name now;
with each old bound restored in turn, the matching assertion fails.
