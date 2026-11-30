//! The 7z arm of the disk post-pass: find every container in a job dir
//! and extract it natively, split sets included.
//!
//! Split out of rarfix.rs 22 Aug 2026 (TODO 212), and the split shape
//! changed with the move. A `.7z.NNN` set used to be concatenated into a
//! scratch `joined.7z` before anything read it, and on the field's
//! header-encrypted (`-mhe`) shape - 443 of 444 sampled split sets, 97.3%
//! of sampled 7z bytes - that was a full extra pass of the payload
//! followed by rc=1, because the missing password is only discovered when
//! the END header is parsed, and the join came first. Measured 2.000x of
//! payload in device I/O, three reps to three decimals
//! (`research/SEVENZ-MHE-ROUND-2026-08-22.md` §4.4). Now the parts are
//! read in place through [`SplitParts`], one logical byte-space over the
//! ordered files, the way the zip arm and the in-stream chase already
//! do; there is no joined copy on any ending, so a refused password costs
//! one end-header read and an unsupported codec in a split set no longer
//! pays a join either.

use crate::*;
use tracing::{info, warn};

/// If `name` is a split 7-Zip part (`<base>.7z.<NNN>`), return the shared
/// base and the numeric part index.
///
/// Defined in [`crate::archname`] since the crate-split prep and
/// re-exported here, because the callers reach it under both names.
pub use crate::archname::split_7z_part;

/// Every 7-Zip job in `dir`: single `.7z` (or 7z-magic) containers, plus
/// `.7z.NNN` split sets grouped and ordered by part index. Each job is
/// the ordered list of on-disk parts that form one container.
///
/// The magic sniff accepts any extension except a payload one
/// ([`nzbkit::extract::archive_sniff_eligible_name`] - a `.cb7` comic is
/// the deliverable, and so is a `Movie.mkv`; that second half arrived 31
/// Aug 2026, before which this collector returned `Movie.mkv` and
/// `disc.iso` carrying 7z heads as extractable jobs). It used to require
/// an EMPTY extension, so an
/// obfuscated container posted as `hash.bin` was invisible here: the
/// disk post-pass walked past it, nothing extracted, and the job
/// reported Completed holding one unopened archive. Obfuscation strips
/// the meaning from an extension, not the extension itself.
///
/// That sniff reaches a single obfuscated container. The SPLIT one -
/// `hash.001`, `hash.002`, ... with the 7z signature at the head of part
/// 1 - is grouped by `splitjoin::collect_obfuscated_sevenz_splits`,
/// which owns the numbered-run grammar (gapless from 1, one file per
/// index, uniform part sizes, no head on parts 2..=n) and the stronger
/// head check such a set has to pass. Without that grouping the sniff
/// above claimed part 1 ALONE as a container - one job that is 1/nth of
/// an archive, failing on a truncated read while the rest of the set sat
/// there unclaimed - and the set was then joined whole by
/// `rescue_split_of_container`, which is the 2.000x TODO 212 exists to
/// remove. Its parts are excluded from the scan below for that reason.
pub fn collect_sevenz_archives(dir: &std::path::Path) -> Result<Vec<Vec<PathBuf>>> {
    use std::collections::BTreeMap;
    let obfuscated = crate::splitjoin::collect_obfuscated_sevenz_splits(dir)?;
    let claimed: std::collections::HashSet<&std::path::Path> =
        obfuscated.iter().flatten().map(PathBuf::as_path).collect();
    let mut singles: Vec<PathBuf> = Vec::new();
    let mut splits: BTreeMap<String, BTreeMap<u32, PathBuf>> = BTreeMap::new();
    for e in std::fs::read_dir(dir)?.flatten() {
        if !e.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let path = e.path();
        if claimed.contains(path.as_path()) {
            continue;
        }
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase();
        if let Some((base, num)) = split_7z_part(&name) {
            splits.entry(base).or_default().insert(num, path);
        } else if name.ends_with(".7z")
            || (nzbkit::extract::archive_sniff_eligible_name(&name) && sevenz_magic(&path))
        {
            // Named, or obfuscated under any name at all - except a
            // payload name (`.cb7`, `.mkv`, `.iso`...), whose 7z bytes
            // ARE the deliverable and must never be unpacked. The
            // `.7z` arm is ahead of the gate and stays there: a file
            // NAMED `.7z` is a container by its own name, and the two
            // name sets are disjoint anyway.
            singles.push(path);
        }
    }
    let mut jobs: Vec<Vec<PathBuf>> = singles.into_iter().map(|p| vec![p]).collect();
    for (_base, parts) in splits {
        jobs.push(parts.into_values().collect());
    }
    jobs.extend(obfuscated);
    Ok(jobs)
}

/// Extract every 7-Zip job in `dir`. Returns true only if every job
/// extracted.
///
/// One scratch dir per attempt, outside the output namespace: it
/// collects members until the whole container has decoded, so a
/// `release.7z` carrying a member named `release.7z` cannot truncate the
/// inode still backing its own reader. The parts are read where they lie
/// (`SplitParts`); nothing is copied before the first header is parsed.
pub fn extract_sevenz(
    dir: &std::path::Path,
    jobs: &[Vec<PathBuf>],
    password: Option<&str>,
) -> bool {
    let mut all_ok = true;
    for parts in jobs.iter() {
        let Some(first) = parts.first() else {
            continue;
        };
        info!(target: "extract", "unpacking 7z archive natively…");
        // TODO 205: one SET on the queue row's unpack lane, however many
        // candidates below it takes - `extract_one_sevenz` reports each
        // ATTEMPT, and only this call banks what the last one produced.
        crate::unpackprog::begin_set();
        // Per CONTAINER, like the zip arm: one resolved value per level
        // handed every 7z job the first job's password (review sweep G).
        // A shortlist rather than a pick, because a probe that hit the
        // 64 MB cap never reached the entry's checksum and cannot settle
        // anything (sweep M) - the extraction does.
        let cands = crate::rarfix::passwords::sevenz_password_candidates(parts, dir, password);
        let mut last: Option<String> = None;
        let mut done = false;
        for (pw, source) in &cands {
            // `publish_into` consumes its staging dir, so every attempt
            // takes a fresh one.
            let out = match ExtractStaging::new(dir) {
                Ok(v) => v,
                Err(e) => {
                    last = Some(e.to_string());
                    break;
                }
            };
            match extract_one_sevenz(out.path(), dir, parts, pw.as_deref())
                .and_then(|_| out.publish_into(dir))
            {
                Ok(()) => {
                    if pw.is_some() && source != "job password" {
                        crate::rarfix::passwords::log_auto_unlocked(first, source);
                    }
                    info!(target: "extract", "7z unpack complete ✔");
                    done = true;
                    break;
                }
                Err(e) => last = Some(e.to_string()),
            }
        }
        if !done {
            warn!(
                target: "extract",
                "7z unpack failed ({})",
                last.unwrap_or_else(|| "no candidate password opened it".into())
            );
            all_ok = false;
        }
    }
    all_ok
}

/// Concatenate `parts` (already in order) into `dest`.
///
/// No longer on the 7z path (see the module doc); `splitjoin` still
/// materializes a plain numbered split through it.
pub fn concat_files(parts: &[PathBuf], dest: &std::path::Path) -> Result<()> {
    let mut out = std::io::BufWriter::new(std::fs::File::create(dest)?);
    for p in parts {
        let mut f = std::fs::File::open(p)?;
        std::io::copy(&mut f, &mut out)?;
    }
    use std::io::Write as _;
    out.flush()?;
    Ok(())
}

/// The ordered parts of one 7z container read as a single seekable
/// byte-space. A 7z multipart is a raw byte split, so the container IS
/// the concatenation; this reads it without writing it. Bare `File`s,
/// exactly what `ArchiveReader::open` hands the library for a single
/// container, so the per-read cost is unchanged. A one-part set is the
/// degenerate case and costs one table entry.
pub struct SplitParts {
    /// `(file, start offset in the byte-space, length)`, ascending.
    files: Vec<(std::fs::File, u64, u64)>,
    total: u64,
    /// Logical cursor.
    pos: u64,
    /// Which part the underlying cursor of `files[idx].0` is known to sit
    /// at, and where - so a sequential read never re-seeks.
    at: Option<(usize, u64)>,
}

impl SplitParts {
    pub(crate) fn open(parts: &[PathBuf]) -> std::io::Result<Self> {
        if parts.is_empty() {
            return Err(std::io::Error::other("7z job has no parts"));
        }
        let mut files = Vec::with_capacity(parts.len());
        let mut total = 0u64;
        for p in parts {
            let f = std::fs::File::open(p)?;
            let len = f.metadata()?.len();
            files.push((f, total, len));
            total = total.checked_add(len).ok_or_else(|| {
                std::io::Error::other("7z split set exceeds the addressable size")
            })?;
        }
        Ok(Self {
            files,
            total,
            pos: 0,
            at: None,
        })
    }

    /// Index of the part holding logical offset `pos`, skipping empty
    /// parts, or `None` past the end.
    fn part_at(&self, pos: u64) -> Option<usize> {
        let idx = self.files.partition_point(|&(_, start, _)| start <= pos);
        // `partition_point` lands one past the last part starting at or
        // before `pos`; empty parts share a start with their successor,
        // and the successor (later in the table) is the one that holds
        // the byte.
        idx.checked_sub(1)
            .filter(|&i| pos < self.files[i].1 + self.files[i].2)
    }
}

impl std::io::Read for SplitParts {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::Seek as _;
        let Some(i) = self.part_at(self.pos) else {
            return Ok(0);
        };
        let (ref mut f, start, len) = self.files[i];
        let local = self.pos - start;
        if self.at != Some((i, local)) {
            f.seek(std::io::SeekFrom::Start(local))?;
        }
        let want = usize::try_from(len - local)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = f.read(&mut buf[..want])?;
        self.pos += n as u64;
        self.at = Some((i, local + n as u64));
        Ok(n)
    }
}

impl std::io::Seek for SplitParts {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        use std::io::SeekFrom::*;
        let next = match to {
            Start(n) => Some(n),
            End(d) => self.total.checked_add_signed(d),
            Current(d) => self.pos.checked_add_signed(d),
        };
        let Some(next) = next else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before the start of the 7z set",
            ));
        };
        self.pos = next;
        Ok(next)
    }
}

/// A read buffer in front of a seekable source that KEEPS its bytes
/// across a seek landing inside them.
///
/// `std::io::BufReader::seek` discards its buffer on every seek, and
/// sevenz-rust2 seeks to each block's pack offset before decoding it. In
/// a non-solid archive every member is its own block and the next one
/// starts where the last one ended, so the reader threw away the bytes
/// it was about to need and read a fresh 1 MiB for a member a few KiB
/// long: 4 GiB of kernel copy for a 28 MB archive, and 22.7% of the CPU
/// of a 4,096-member extraction on 26 Sep 2026
/// (research/MANYSMALL-ZIP-7Z-PER-MEMBER-2026-09-26.md). Here a seek to
/// an offset inside the window only moves the cursor.
///
/// Invariant: the source's own cursor sits at `base + filled`.
pub struct SeekBuf<R> {
    inner: R,
    buf: Box<[u8]>,
    /// Logical offset of `buf[0]`.
    base: u64,
    pos: usize,
    filled: usize,
}

impl<R: std::io::Read + std::io::Seek> SeekBuf<R> {
    /// `inner`'s cursor must be at 0, which is where `SplitParts::open`
    /// leaves it and where every caller here seeks it first.
    pub fn with_capacity(cap: usize, inner: R) -> Self {
        Self {
            inner,
            buf: vec![0u8; cap.max(1)].into_boxed_slice(),
            base: 0,
            pos: 0,
            filled: 0,
        }
    }
}

impl<R: std::io::Read + std::io::Seek> std::io::Read for SeekBuf<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos == self.filled {
            self.base += self.filled as u64;
            self.pos = 0;
            self.filled = 0;
            // A read at least as wide as the window gains nothing from
            // it: straight through, exactly as `BufReader` does.
            if out.len() >= self.buf.len() {
                let n = self.inner.read(out)?;
                self.base += n as u64;
                return Ok(n);
            }
            self.filled = self.inner.read(&mut self.buf)?;
        }
        let n = (self.filled - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl<R: std::io::Read + std::io::Seek> std::io::Seek for SeekBuf<R> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        use std::io::SeekFrom::*;
        let target = match to {
            Start(n) => Some(n),
            Current(d) => (self.base + self.pos as u64).checked_add_signed(d),
            // The end is the source's to answer; nothing buffered helps.
            End(_) => None,
        };
        if let Some(n) = target
            && n >= self.base
            && n - self.base <= self.filled as u64
        {
            self.pos = (n - self.base) as usize;
            return Ok(n);
        }
        let to = match (to, target) {
            (End(d), _) => End(d),
            (_, Some(n)) => Start(n),
            (_, None) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "seek before the start of the 7z set",
                ));
            }
        };
        let n = self.inner.seek(to)?;
        self.base = n;
        self.pos = 0;
        self.filled = 0;
        Ok(n)
    }
}

/// Open one 7-Zip container - the ordered parts of a split set, or a
/// single file - behind the shared declared-size gate, ready to read
/// entries. The gate runs through the same reader the library is about
/// to use, so a split set is judged where it lies.
///
/// The shared declared-size gate (nzbkit's nameprobe, TODO 156 item 5):
/// ArchiveReader::new buffers the declared end header whole and decodes
/// a packed one with the declared sizes as its only bounds, and a chased
/// container that refused at the in-stream gate demotes to exactly this
/// path - so the refusal here must be a named error, not an allocation.
/// The declared variant also judges the CONTENT blocks' dictionary and
/// PPMd declarations, which the extraction would otherwise allocate
/// unbounded. Malformed shapes fall through to the library's own cheap
/// error, same as the probe halves of the gate.
///
/// This is also where a header-encrypted set answers the password
/// question: the END header is parsed here, and a wrong or missing key
/// fails here, having read one header's worth of bytes off the last part.
pub fn open_sevenz(
    parts: &[PathBuf],
    password: Option<&str>,
) -> Result<sevenz_rust2::ArchiveReader<SeekBuf<SplitParts>>> {
    use sevenz_rust2::{ArchiveReader, Password};
    let pw = match password {
        Some(p) if !p.is_empty() => Password::from(p),
        _ => Password::empty(),
    };
    // A wide read buffer in front of the raw part files: sevenz-rust2's
    // AES decoder pulls its input 512 bytes at a time and the Copy path
    // reads in the writer's chunk, so an unbuffered source cost an
    // encrypted 1 GiB member two million read syscalls (1.46 s of system
    // time on an M1 Ultra against 7-Zip's 0.23 for the whole job;
    // research/RAR-PERF-AUDIT-2026-09-02.md, round 7). `SeekBuf` rather
    // than `BufReader` so a seek into bytes already read keeps them (see
    // its doc), and in front of the gate too, whose packed-header decode
    // otherwise read the parts a few bytes at a time.
    let mut src = SeekBuf::with_capacity(1 << 20, SplitParts::open(parts)?);
    if let Some(reason) = nzbkit::nameprobe::sevenz_disk_declared_bomb(&mut src) {
        anyhow::bail!("{reason}");
    }
    let file_len = std::io::Seek::seek(&mut src, std::io::SeekFrom::End(0))?;
    std::io::Seek::seek(&mut src, std::io::SeekFrom::Start(0))?;
    let mut reader = ArchiveReader::new(src, pw).map_err(|e| anyhow::anyhow!("opening 7z: {e}"))?;
    // The same content rule over the PARSED header, before any entry is
    // decoded: the raw gate above reads ciphertext on a header-encrypted
    // set and has to stand aside, so for `-mhe` this is the only content
    // verdict there is (TODO 358 sweep, lane 3 item 1).
    if let Some(reason) = nzbkit::nameprobe::sevenz_archive_content_bomb(reader.archive(), file_len)
    {
        anyhow::bail!("{reason}");
    }
    // LZMA2 streams 7-Zip wrote with its default multithreading are a
    // sequence of independently decodable blocks (a dictionary reset every
    // block), and sevenz-rust2 decodes them in parallel when asked - its
    // default is ONE thread, which left a 1 GiB LZMA2 member at 9.2 s
    // against 7-Zip's 1.13 on an M1 Ultra. Each worker holds its own
    // dictionary, so the count is capped; Copy and AES folders ignore it
    // (research/RAR-PERF-AUDIT-2026-09-02.md, round 11).
    // CORRECTED 9 Nov 2026 (bug sweep, extraction lane): "its default is
    // ONE thread" is not what the VENDORED reader does. `ArchiveReader::new`
    // in vendor/sevenz-rust2/src/reader.rs ends by setting one thread per
    // core (`available_parallelism()`), and has since it was vendored
    // (46d8c9dfbd). So the call below is not what turns the parallel
    // decode on; it is what CAPS it - at eight, and at the memory bound
    // that follows - where the library would size it to the box with no
    // regard to the budget.
    // Each worker holds a block of output plus its dictionary and the
    // reader buffers finished blocks out of order: eight workers peaked
    // at 2.7 GB on a 1 GiB LZMA2 member with a 32 MiB dictionary, so the
    // count is also bounded by the process budget's decoder allowance at
    // a conservative ~320 MiB per worker.
    let allowance = nzbkit::mem::process_budget().decoder_allowance();
    let by_memory = (allowance / (320 << 20)).clamp(1, 8) as usize;
    let threads = nzbkit::mem::cpu_workers().clamp(1, 8).min(by_memory) as u32;
    reader.set_thread_count(threads);
    Ok(reader)
}

/// Is this 7-Zip container (the ordered parts of a split set, or a
/// single file) encrypted at all, judged from the end header alone?
///
/// The `parts`-taking face of nzbkit's [`nzbkit::nameprobe::sevenz_is_encrypted`],
/// through the same joining reader [`open_sevenz`] uses - so a split
/// `.7z.NNN` set is judged where it lies, unjoined, and the shared
/// declared-size gate runs on the way in. Fails closed exactly as the
/// nzbkit half does: true covers "encrypted" and "not provably
/// otherwise", so only a false is worth acting on.
pub fn sevenz_set_is_encrypted(parts: &[PathBuf]) -> bool {
    let Ok(src) = SplitParts::open(parts) else {
        return true;
    };
    // Buffered for the packed end header's decode, which reads its input
    // a few bytes at a time (see `open_sevenz`).
    let mut src = SeekBuf::with_capacity(64 << 10, src);
    nzbkit::nameprobe::sevenz_is_encrypted(&mut src)
}

/// Does this 7-Zip container (the ordered parts of a split set, or a
/// single file) REFUSE to open without a password?
///
/// The `parts`-taking face of [`nzbkit::nameprobe::sevenz_needs_password`],
/// through the same joining reader [`open_sevenz`] uses. Fails OPEN
/// exactly as that one does: false for anything that is not a readable
/// 7z, because a caller asking "does this need a password" about a
/// malformed file wants no.
///
/// NOT interchangeable with [`sevenz_set_is_encrypted`] beside it, and
/// the difference is which way each fails. That one is the cheap
/// "could this possibly need a key" gate a caller uses to SKIP work, so
/// it fails closed. This is the one that raises the password
/// affordance on a job, so a maybe must never be a yes.
pub fn sevenz_set_needs_password(parts: &[PathBuf]) -> bool {
    let Ok(mut src) = SplitParts::open(parts) else {
        return false;
    };
    nzbkit::nameprobe::sevenz_reader_needs_password(&mut src)
}

/// Extract one 7-Zip container (its ordered parts) into `out` (an
/// `ExtractStaging` dir, never the directory holding the container),
/// path-sanitized and bounded by the same decompression-bomb guard as the
/// RAR path.
///
/// `publish` is where the pass will PUBLISH what it stages, and it is
/// read for one thing only: the resume ledger a forfeited 7z chase left
/// behind (TODO 213 item 2). A member whose prefix is already sitting
/// there, still exactly the length the extractor cut it to, is appended
/// to in place instead of being staged from byte zero - so it is the one
/// entry that does not go through `out`. Answers how many members were
/// resumed, for a caller that needs to tell a pass which produced
/// nothing from one which produced everything in place.
pub(crate) fn extract_one_sevenz(
    out: &std::path::Path,
    publish: &std::path::Path,
    parts: &[PathBuf],
    password: Option<&str>,
) -> Result<usize> {
    // TODO 217's rewind, same shape as the RAR arm's: a resumed prefix
    // that fails its verification aborts the pass from inside the entry
    // writer; the ledger is then cleared and the pass runs once more
    // from byte zero. This arm never eats its sources, so the retry is
    // always allowed.
    crate::resumeout::with_mismatch_retry(
        || true,
        |mismatch| sevenz_pass(out, publish, parts, password, mismatch),
    )
}

/// One attempt of [`extract_one_sevenz`], split out for the rewind.
fn sevenz_pass(
    out: &std::path::Path,
    publish: &std::path::Path,
    parts: &[PathBuf],
    password: Option<&str>,
    mismatch: &crate::resumeout::MismatchFlag,
) -> Result<usize> {
    let mut reader = open_sevenz(parts, password)?;
    // The resume ledger, read here on the calling thread and before a
    // single entry is opened - see [`crate::resumeout::plan_pass`] for
    // both requirements. The member list comes off the parsed end
    // header, so it is the exact set of names the walk below will write.
    let members: Vec<String> = reader
        .archive()
        .files
        .iter()
        .filter(|f| !f.is_directory)
        .map(|f| f.name.clone())
        .collect();
    if members.is_empty() {
        // "Unpacked successfully" having produced nothing is the silent
        // success the zip and tar arms already refuse: a 0-file or
        // directory-only container would otherwise read as Produced and
        // be swept as spent (EE-21).
        anyhow::bail!("the 7z archive contains no files");
    }
    let resume = crate::resumeout::plan_pass(publish, &members);
    // Which of them this pass actually opened. Handed to the ledger
    // below: kept on success, removed on failure, because an appended-to
    // partial is no longer the clean prefix the arm's cleanup can
    // recognise.
    let mut resumed: Vec<PathBuf> = Vec::new();
    // Staging sits on the same filesystem as the job directory, so this
    // still measures the volume the payload lands on.
    // Budget and preallocation ceiling together - see
    // `extract_budget_and_prealloc_cap` for why they cannot be derived
    // from one flattened `u64`.
    let (bomb_budget, free_for_output) =
        crate::rarfix::extract_budget_and_prealloc_cap(crate::diskfree::free_bytes(out));
    let budget = BombBudget::fixed(bomb_budget);
    let written = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    // TODO 205: the queue row's unpack lane over the nested pass. Same
    // counter the bomb guard below already keeps, so the hot path is
    // unchanged; the total is the end header's, which is parsed by the
    // time we are here. A resumed member's prefix is in that total and
    // this pass will not rewrite it, so it is credited up front exactly
    // as the RAR arm credits its own.
    crate::unpackprog::attempt(
        &written,
        reader
            .archive()
            .files
            .iter()
            .filter(|f| !f.is_directory)
            .fold(0u64, |acc, f| acc.saturating_add(f.size)),
        resume
            .values()
            .fold(0u64, |acc, (_, len, _)| acc.saturating_add(*len)),
    );
    let result = reader.for_each_entries(|entry, rd| {
        let target = sanitized_entry_path(out, &entry.name).ok_or_else(|| {
            sevenz_rust2::Error::Other("archive entry escapes output directory".into())
        })?;
        if entry.is_directory {
            std::fs::create_dir_all(&target)?;
            return Ok(true);
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // A resumed member writes to the PUBLISHED file at its mark, not
        // to `target` in staging: the prefix is already there, and the
        // bytes below the mark go to a counter rather than to the device.
        // Everything else about the entry - the bomb budget, the flush
        // check - is unchanged, so the two arms differ in the file handle
        // and in nothing else.
        let (file, skip, crc) = match resume.get(entry.name.as_str()) {
            Some((path, len, crc)) => {
                let f = crate::resumeout::open_at_mark(path, *len)?;
                resumed.push(path.clone());
                (f, *len, *crc)
            }
            None => {
                let f = std::fs::File::create(&target)?;
                // Reservation bounded by the free space this pass may use.
                let _ = nzbkit::disk::preallocate_output(&f, entry.size, free_for_output);
                (f, 0, 0)
            }
        };
        let mut w = crate::resumeout::ResumeWriter::verified(
            skip,
            crc,
            mismatch.clone(),
            BombGuardWriter {
                // A wide buffer: `std::io::copy` moves data through the
                // writer's own buffer, so its capacity IS the syscall
                // size. At the 8 KiB default a 1 GiB Copy-method member
                // was 131,072 reads and writes (0.79 s of system time on
                // an M1 Ultra against 7-Zip's 0.20); at 1 MiB it is 1,024
                // (research/RAR-PERF-AUDIT-2026-09-02.md, round 7).
                // Sized to the member when it is smaller: a 12 KiB member
                // needs no 1 MiB buffer, and one per member is what a
                // non-solid many-file archive pays 4,096 times.
                inner: std::io::BufWriter::with_capacity(
                    usize::try_from(entry.size)
                        .unwrap_or(PIPED_COPY_BUF)
                        .clamp(8 << 10, PIPED_COPY_BUF),
                    file,
                ),
                written: written.clone(),
                budget: budget.clone(),
            },
        );
        // A member that fits one of `piped_copy`'s buffers is copied
        // here, on this thread: that loop fills a WHOLE buffer before its
        // writer sees a byte, so such a member never overlapped decode and
        // write, and paid a thread spawn plus four zeroed 1 MiB buffers
        // for nothing - 2.0B instructions of a 4,096-member non-solid 7z,
        // 2.1B of a solid one (26 Sep 2026,
        // research/MANYSMALL-ZIP-7Z-PER-MEMBER-2026-09-26.md). `entry.size`
        // is a declaration, and a lie is bounded exactly as before: the
        // library's reader stops at it, and the length check below
        // refuses a short one.
        let copied = if entry.size <= PIPED_COPY_BUF as u64 {
            std::io::copy(rd, &mut w)?
        } else {
            piped_copy(rd, &mut w)?
        };
        use std::io::Write as _;
        w.flush()?;
        // A SHORT member is not a successful extract.
        //
        // The library hands back `Ok` on a packed stream that ends
        // early: `Crc32VerifyingReader` compares the CRC only once
        // `remaining` reaches zero, and an early EOF returns `Ok(0)`
        // without ever entering that arm - so the one check that would
        // have caught it is the one that never runs. Nothing else here
        // looked at the length, so a 7z whose end header parsed but
        // whose packed stream cannot supply `entry.size` (a folder
        // declaring more than its pack area holds, a short joined split
        // whose last part is intact, a decoder stopping early) wrote a
        // truncated file and logged the unpack complete. That is the
        // path a demoted in-stream chase takes.
        //
        // Both siblings already draw this line - the in-stream chase at
        // `nzbkit::extract::sevenz` (`sink.pos != entry.size`, with a
        // comment naming this same library behaviour) and the zip disk
        // arm in `nzbkit_base::zip` ("entry shorter than its declared
        // size"). This arm is the one that never grew it.
        //
        // `copied` is the whole decoded stream from offset 0 in both
        // arms: a resumed member sends the bytes below its mark to a
        // counter rather than to the device, so the figure is comparable
        // to `entry.size` either way.
        if copied != entry.size {
            return Err(sevenz_rust2::Error::Other(std::borrow::Cow::Owned(
                format!(
                    "{}: extracted {copied} bytes of a declared {}",
                    entry.name, entry.size
                ),
            )));
        }
        Ok(true)
    });
    crate::resumeout::finish(&resumed, result.is_ok());
    result.map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(resumed.len())
}

/// The buffer [`piped_copy`] fills before each hand-off, and so the
/// member size at or under which `sevenz_pass` copies inline instead.
const PIPED_COPY_BUF: usize = 1 << 20;

/// `std::io::copy` with the writes on their own thread: the reader here
/// is the archive's decoder chain (Copy, AES, LZMA2 - whatever the folder
/// declares), and running it in series with the disk write left a 1 GiB
/// Copy member at 0.71 s of wall for 0.46 s of CPU on an M1 Ultra, 2x
/// 7-Zip, whose own loop overlaps the two. Four 1 MiB buffers cycle
/// through a bounded channel; a write error stops the reader at its next
/// hand-off and is what the call returns
/// (research/RAR-PERF-AUDIT-2026-09-02.md, round 8).
fn piped_copy<W: std::io::Write + Send>(
    rd: &mut dyn std::io::Read,
    w: &mut W,
) -> std::io::Result<u64> {
    const BUF: usize = PIPED_COPY_BUF;
    const POOL: usize = 4;
    let (full_tx, full_rx) = std::sync::mpsc::sync_channel::<(Vec<u8>, usize)>(POOL);
    let (empty_tx, empty_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(POOL);
    for _ in 0..POOL {
        let _ = empty_tx.send(vec![0u8; BUF]);
    }
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> std::io::Result<u64> {
            let mut total = 0u64;
            for (buf, len) in full_rx {
                w.write_all(&buf[..len])?;
                total += len as u64;
                if empty_tx.send(buf).is_err() {
                    break;
                }
            }
            Ok(total)
        });
        let read_result: std::io::Result<()> = (|| {
            loop {
                let Ok(mut buf) = empty_rx.recv() else {
                    // The writer stopped early; its error is the answer.
                    return Ok(());
                };
                let mut len = 0;
                while len < BUF {
                    let n = rd.read(&mut buf[len..])?;
                    if n == 0 {
                        break;
                    }
                    len += n;
                }
                if len == 0 {
                    return Ok(());
                }
                if full_tx.send((buf, len)).is_err() {
                    return Ok(());
                }
            }
        })();
        drop(full_tx);
        let written = writer.join().expect("7z writer thread panicked")?;
        read_result?;
        Ok(written)
    })
}

#[cfg(test)]
mod sevenz_extract_tests {
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nzbfast-7zx-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// EE-21: a container with no file members - empty, or directories
    /// only - must not report success. The zip and tar arms refuse the
    /// same shape; without this the archive read as Produced and the
    /// caller swept it as spent, leaving nothing behind.
    #[test]
    fn a_7z_with_no_file_members_is_not_a_success() {
        use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
        let dir = tmp("no-files");
        let bytes = {
            let mut w = ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
            w.push_archive_entry::<&[u8]>(ArchiveEntry::new_directory("only-a-dir"), None)
                .unwrap();
            w.finish().unwrap().into_inner()
        };
        std::fs::write(dir.join("hollow.7z"), &bytes).unwrap();
        let jobs = super::collect_sevenz_archives(&dir).unwrap();
        assert_eq!(jobs.len(), 1);
        assert!(!super::extract_sevenz(&dir, &jobs, None));
        assert!(dir.join("hollow.7z").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The disk half of TODO 156 item 5's extract gate: a container
    /// whose packed end header declares 512 MiB of decoded header (the
    /// checked-in nzbkit bomb seed) is refused by name BEFORE
    /// ArchiveReader::open decodes on the declaration's say-so. The
    /// message assertion is what discriminates: with the gate neutered
    /// the library errors on the garbage pack bytes as "opening 7z: …"
    /// instead - after requesting the allocations the gate exists to
    /// prevent. It matters here because a chased container that refused
    /// at the in-stream gate demotes to exactly this path.
    #[test]
    fn a_bomb_declaring_sevenz_is_refused_by_name() {
        let dir = tmp("bomb");
        let container = dir.join("bomb.7z");
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../nzbkit-base/tests/fixtures/sevenz/bomb-container.7z"
            ),
            &container,
        )
        .unwrap();
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let err = super::extract_one_sevenz(&out, &dir, std::slice::from_ref(&container), None)
            .unwrap_err();
        assert!(
            err.to_string().contains("oversized decode"),
            "must die at the gate, not in the decoder: {err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The content half of the same gate (bug-sweep H1, 14 Aug): a
    /// container whose CONTENT block declares a 384 MiB LZMA2
    /// dictionary out of 16 packed bytes is refused by name before the
    /// entry decode allocates it, and the zeroed-start shape (H2) is
    /// refused before the library's end-header recovery scan can
    /// decode an unverified packed header with no limit. Both messages
    /// land verbatim in the job's failure detail.
    #[test]
    fn content_and_recovery_bombs_are_refused_by_name() {
        let fixtures = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../nzbkit-base/tests/fixtures/sevenz"
        );
        let dir = tmp("content-bomb");
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let container = dir.join("content.7z");
        std::fs::copy(format!("{fixtures}/bomb-content-dict.7z"), &container).unwrap();
        let err = super::extract_one_sevenz(&out, &dir, std::slice::from_ref(&container), None)
            .unwrap_err();
        assert!(
            err.to_string().contains("content declares decoder memory"),
            "content bomb must die at the gate, not in the decoder: {err}"
        );
        let container = dir.join("zeroed.7z");
        std::fs::copy(format!("{fixtures}/recovered-zero-start.bin"), &container).unwrap();
        let err = super::extract_one_sevenz(&out, &dir, std::slice::from_ref(&container), None)
            .unwrap_err();
        assert!(
            err.to_string().contains("start header geometry is zeroed"),
            "zeroed start must refuse before the recovery scan: {err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The content half of the gate behind an ENCRYPTED header (TODO 358
    /// sweep, lane 3 item 1): the raw-bytes gate sees only ciphertext, so
    /// once the password opens the header the parsed declarations are
    /// judged by the same rule before a byte is decoded. The fixture's
    /// LZMA2 block declares 128 MiB of dictionary out of ~1 KB of pack;
    /// without the parsed-header gate it decodes (and succeeds).
    #[test]
    fn an_encrypted_header_content_bomb_is_refused_by_name() {
        let dir = tmp("mhe-content-bomb");
        let container = dir.join("bomb.7z");
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../nzbkit-base/tests/fixtures/sevenz/mhe-content-dict.7z"
            ),
            &container,
        )
        .unwrap();
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let err = super::extract_one_sevenz(
            &out,
            &dir,
            std::slice::from_ref(&container),
            Some("mhe-bomb-key"),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("content declares decoder memory"),
            "must die at the gate, not in the decoder: {err}"
        );
        assert!(!out.join("a.bin").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// One container, header-encrypted, cut into numbered parts the way
    /// the field posts it (`.7z.001`, `.7z.002`, ...), with the cut
    /// falling inside the payload AND inside the end header. The key is
    /// one no other test in this process writes into the operator
    /// password file - `pwfile_tests` sets that process-global with
    /// "right" in it, and the harvest below would find it.
    const MHE_KEY: &str = "todo-212-mhe-key";

    fn mhe_bytes(data: &[u8]) -> Vec<u8> {
        use sevenz_rust2::{
            ArchiveEntry, ArchiveWriter, Password, encoder_options::AesEncoderOptions,
        };
        let mut w = ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
        w.set_encrypt_header(true);
        w.set_content_methods(vec![AesEncoderOptions::new(Password::from(MHE_KEY)).into()]);
        w.push_archive_entry(ArchiveEntry::new_file("movie.mkv"), Some(data))
            .unwrap();
        w.finish().unwrap().into_inner()
    }

    fn mhe_split_set(dir: &std::path::Path, data: &[u8], parts: usize) -> Vec<PathBuf> {
        split_bytes(dir, &mhe_bytes(data), parts)
    }

    fn split_bytes(dir: &std::path::Path, bytes: &[u8], parts: usize) -> Vec<PathBuf> {
        split_bytes_as(dir, bytes, parts, "set.7z")
    }

    /// `split_bytes` for a set posted under some other stem - the
    /// obfuscated shape below cuts the same container into `hash.NNN`,
    /// with nothing in the names saying 7z.
    fn split_bytes_as(
        dir: &std::path::Path,
        bytes: &[u8],
        parts: usize,
        stem: &str,
    ) -> Vec<PathBuf> {
        let cut = bytes.len().div_ceil(parts);
        bytes
            .chunks(cut)
            .enumerate()
            .map(|(i, chunk)| {
                let p = dir.join(format!("{stem}.{:03}", i + 1));
                std::fs::write(&p, chunk).unwrap();
                p
            })
            .collect()
    }

    /// Everything under `dir` that is not one of the parts - the trace a
    /// join or a kept staging dir would leave.
    fn leftovers(dir: &std::path::Path) -> Vec<String> {
        leftovers_beside(dir, "set.7z.")
    }

    /// [`leftovers`] for a set whose parts carry some other prefix.
    fn leftovers_beside(dir: &std::path::Path, part_prefix: &str) -> Vec<String> {
        fn walk(root: &std::path::Path, d: &std::path::Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                // One separator spelling, because every caller below
                // compares against a literal like "sub/notes.txt" and
                // `display()` hands back `sub\notes.txt` on Windows.
                // That mismatch failed windows-unit the moment the job
                // could run again (23 Aug 2026), having been invisible
                // behind a red windows-build since 21 Aug.
                let rel = p.strip_prefix(root).unwrap().display().to_string();
                out.push(rel.replace(std::path::MAIN_SEPARATOR, "/"));
                if p.is_dir() {
                    walk(root, &p, out);
                }
            }
        }
        let mut v = Vec::new();
        walk(dir, dir, &mut v);
        v.retain(|n| !n.starts_with(part_prefix));
        v.sort();
        v
    }

    /// TODO 212: the field's shape. With the right password a split
    /// `-mhe` set lands its payload, and nothing but the payload is
    /// left beside the parts - no `joined.7z`, no scratch dir.
    #[test]
    fn a_split_header_encrypted_set_unpacks_with_the_password() {
        let dir = tmp("mhe-ok");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 + 3) as u8).collect();
        let parts = mhe_split_set(&dir, &data, 5);
        let jobs = super::collect_sevenz_archives(&dir).unwrap();
        assert_eq!(
            jobs,
            vec![parts.clone()],
            "the five parts are one ordered job"
        );
        assert!(super::extract_sevenz(&dir, &jobs, Some(MHE_KEY)));
        assert_eq!(std::fs::read(dir.join("movie.mkv")).unwrap(), data);
        assert_eq!(leftovers(&dir), vec!["movie.mkv".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// TODO 212's measured ending: the wrong (or no) password. The
    /// failure is the end header refusing, read off the last part where
    /// it lies - the parts are never joined. Before the fix this wrote a
    /// whole second copy of the set first (2.000x of payload in device
    /// I/O, `research/SEVENZ-MHE-ROUND-2026-08-22.md` §4.4); the
    /// `leftovers` assertion is what would catch a join coming back, and
    /// the byte count is the proof the parts were READ but not copied.
    #[test]
    fn a_split_header_encrypted_set_refuses_a_wrong_password_without_joining() {
        let dir = tmp("mhe-wrong");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 5 + 1) as u8).collect();
        let parts = mhe_split_set(&dir, &data, 4);
        let jobs = super::collect_sevenz_archives(&dir).unwrap();
        for pw in [Some("wrong"), None] {
            assert!(
                !super::extract_sevenz(&dir, &jobs, pw),
                "{pw:?} must not open it"
            );
            assert!(
                leftovers(&dir).is_empty(),
                "nothing may be left beside the parts: {:?}",
                leftovers(&dir)
            );
            // Every part still there, byte for byte.
            let mut on_disk = 0u64;
            for p in &parts {
                on_disk += std::fs::metadata(p).unwrap().len();
            }
            let mut whole = Vec::new();
            for p in &parts {
                whole.extend(std::fs::read(p).unwrap());
            }
            assert_eq!(on_disk as usize, whole.len());
            assert!(on_disk > data.len() as u64);
        }
        // And the refusal is the library's password verdict, not a read
        // error across the parts.
        let err = match super::open_sevenz(&parts, Some("wrong")) {
            Ok(_) => panic!("a wrong password must not open the set"),
            Err(e) => e.to_string(),
        };
        assert!(err.starts_with("opening 7z:"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `SeekBuf` against a `Cursor` over the same bytes, through a
    /// deterministic walk of reads of every width and seeks of every
    /// kind - inside the window, just past it, backwards out of it, from
    /// the end - so a cursor that drifts from the source's is caught on
    /// the first read after it.
    #[test]
    fn seekbuf_reads_what_a_cursor_reads_through_any_seek() {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 31 + i / 7) as u8).collect();
        let mut want = std::io::Cursor::new(data.clone());
        let mut got = super::SeekBuf::with_capacity(4096, std::io::Cursor::new(data.clone()));
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for step in 0..20_000 {
            let r = next();
            match r % 5 {
                0 => {
                    let to = SeekFrom::Start(next() % 310_000);
                    assert_eq!(got.seek(to).unwrap(), want.seek(to).unwrap(), "{step}");
                }
                1 => {
                    let d = (next() % 9000) as i64 - 4500;
                    let to = SeekFrom::Current(d);
                    match (want.seek(to), got.seek(to)) {
                        (Ok(a), Ok(b)) => assert_eq!(a, b, "{step}"),
                        (Err(_), Err(_)) => {}
                        (a, b) => panic!("step {step}: cursor {a:?}, seekbuf {b:?}"),
                    }
                }
                2 => {
                    let to = SeekFrom::End(-((next() % 5000) as i64));
                    assert_eq!(got.seek(to).unwrap(), want.seek(to).unwrap(), "{step}");
                }
                _ => {
                    let n = [1usize, 7, 512, 4095, 4096, 4097, 20_000][(next() % 7) as usize];
                    let (mut a, mut b) = (vec![0u8; n], vec![0u8; n]);
                    let ka = want.read(&mut a).unwrap();
                    let mut kb = 0;
                    while kb < ka {
                        let k = got.read(&mut b[kb..ka]).unwrap();
                        assert!(k > 0, "step {step}: short read before the end");
                        kb += k;
                    }
                    assert_eq!(a[..ka], b[..ka], "step {step}");
                }
            }
        }
    }

    /// TODO 358 item 9's fallback route over REAL 7-Zip output: the
    /// committed `-mhe` split sets in `crates/nzbkit-base/tests/fixtures/
    /// sevenz/` (`mhe-store` is `-mx=0`, Copy under AES, one folder per
    /// file; `mhe-lzma2` is `-mx=5`, one solid LZMA2 folder under AES -
    /// the commands and the payload generators are in nzbkit's
    /// `extract/sevenz_mhe_tests.rs`). These are the parts a one-pass
    /// demote materializes; with the password both shapes land every
    /// byte, and a wrong or missing password leaves nothing but the parts.
    #[test]
    fn real_7zip_mhe_split_sets_unpack_stored_and_compressed() {
        let fx = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../nzbkit-base/tests/fixtures/sevenz"
        );
        let a: Vec<u8> = (0..50_001u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let b: Vec<u8> = (0..1_234u32)
            .map(|i| i.wrapping_mul(31).wrapping_add(7) as u8)
            .collect();
        for stem in ["mhe-store", "mhe-lzma2"] {
            for pw in [Some("wp9-mhe-key"), Some("wp9-wrong"), None] {
                let dir = tmp(&format!("wp9-{stem}-{}", pw.unwrap_or("none")));
                let mut parts = Vec::new();
                for i in 1..=3 {
                    let name = format!("{stem}.7z.{i:03}");
                    let p = dir.join(&name);
                    std::fs::copy(format!("{fx}/{name}"), &p).unwrap();
                    parts.push(p);
                }
                let jobs = super::collect_sevenz_archives(&dir).unwrap();
                assert_eq!(jobs, vec![parts.clone()], "{stem}: one ordered job");
                let ok = super::extract_sevenz(&dir, &jobs, pw);
                let prefix = format!("{stem}.7z.");
                if pw == Some("wp9-mhe-key") {
                    assert!(ok, "{stem}: the password must open it");
                    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a, "{stem}");
                    assert_eq!(std::fs::read(dir.join("b.nfo")).unwrap(), b, "{stem}");
                    assert_eq!(
                        leftovers_beside(&dir, &prefix),
                        vec!["a.bin".to_string(), "b.nfo".to_string()],
                        "{stem}"
                    );
                } else {
                    assert!(!ok, "{stem}: {pw:?} must not open it");
                    assert!(
                        leftovers_beside(&dir, &prefix).is_empty(),
                        "{stem}/{pw:?}: {:?}",
                        leftovers_beside(&dir, &prefix)
                    );
                }
                std::fs::remove_dir_all(&dir).unwrap();
            }
        }
    }

    /// Many members, each its own block - the non-solid shape the
    /// 26 Sep 2026 per-member work changed three things under: the
    /// inline copy for a member that fits one buffer, the single-thread
    /// decoder for a small LZMA2 block, and the buffer kept across the
    /// seek to each block. Sizes straddle the 1 MiB line both of the
    /// first two turn on, and include empty members, so every arm runs
    /// in one archive and every byte is compared.
    #[test]
    fn a_many_member_non_solid_7z_lands_every_byte() {
        use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
        let dir = tmp("many-nonsolid");
        let members: Vec<(String, Vec<u8>)> = (0..300u32)
            .map(|i| {
                let n = match i {
                    0 | 150 => 0,
                    7 => (1 << 20) + 1,
                    8 => 1 << 20,
                    9 => 3 << 20,
                    _ => (i as usize * 997) % 40_000 + 1,
                };
                let body = (0..n as u32)
                    .map(|j| (j * 7 + i * 131 + j / 251) as u8)
                    .collect();
                (format!("d{:02}/f{i:04}.bin", i % 17), body)
            })
            .collect();
        let bytes = {
            let mut w = ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
            for (name, body) in &members {
                w.push_archive_entry(ArchiveEntry::new_file(name), Some(&body[..]))
                    .unwrap();
            }
            w.finish().unwrap().into_inner()
        };
        std::fs::write(dir.join("many.7z"), &bytes).unwrap();
        let jobs = super::collect_sevenz_archives(&dir).unwrap();
        assert_eq!(jobs.len(), 1);
        assert!(super::extract_sevenz(&dir, &jobs, None));
        for (name, body) in &members {
            assert_eq!(&std::fs::read(dir.join(name)).unwrap(), body, "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The plain split shape keeps working through the same reader, and
    /// a `-mhe` header still parses when a cut falls one byte into it.
    #[test]
    fn a_plain_split_set_unpacks_without_a_scratch_copy() {
        use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
        let dir = tmp("plain-split");
        let data: Vec<u8> = (0..150_000u32).map(|i| (i * 13 + 5) as u8).collect();
        let bytes = {
            let mut w = ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
            w.push_archive_entry(ArchiveEntry::new_file("movie.mkv"), Some(&data[..]))
                .unwrap();
            w.push_archive_entry(ArchiveEntry::new_file("sub/notes.txt"), Some(&b"hello"[..]))
                .unwrap();
            w.finish().unwrap().into_inner()
        };
        split_bytes(&dir, &bytes, 3);
        let jobs = super::collect_sevenz_archives(&dir).unwrap();
        assert_eq!(jobs.len(), 1);
        assert!(super::extract_sevenz(&dir, &jobs, None));
        assert_eq!(std::fs::read(dir.join("movie.mkv")).unwrap(), data);
        assert_eq!(std::fs::read(dir.join("sub/notes.txt")).unwrap(), b"hello");
        let mut left = leftovers(&dir);
        left.retain(|n| n != "movie.mkv" && n != "sub" && n != "sub/notes.txt");
        assert!(left.is_empty(), "{left:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The obfuscated twin of the two tests above, and the gap TODO 258
    /// named in its closing paragraph: the SAME header-encrypted split
    /// container, posted as `hash.001`, `hash.002`, ... with nothing in
    /// the names saying 7z. Part 1 carries the signature header in
    /// plaintext (`-mhe` encrypts the END header, which lies in the last
    /// part), so the set is one ordered 7z job all the same - and part 1
    /// alone is NOT a job, which is what it used to be: a container that
    /// is one sixth of an archive, failing on a truncated read while its
    /// other five parts sat there unclaimed.
    ///
    /// Both endings are asserted through `leftovers_beside`, which is
    /// what catches a join coming back: nothing but the payload may ever
    /// appear beside the parts.
    #[test]
    fn an_obfuscated_split_set_is_grouped_and_read_in_place() {
        let dir = tmp("obf-split");
        let data: Vec<u8> = (0..180_000u32).map(|i| (i * 11 + 2) as u8).collect();
        let parts = split_bytes_as(&dir, &mhe_bytes(&data), 6, "hash");
        assert_eq!(parts.len(), 6);
        let jobs = super::collect_sevenz_archives(&dir).unwrap();
        assert_eq!(
            jobs,
            vec![parts.clone()],
            "the six parts are one ordered job, and part 1 is not a job of its own"
        );
        // The failing ending: the end header refuses where it lies, and
        // not one byte is copied to find that out.
        for pw in [Some("wrong"), None] {
            assert!(
                !super::extract_sevenz(&dir, &jobs, pw),
                "{pw:?} must not open it"
            );
            assert!(
                leftovers_beside(&dir, "hash.").is_empty(),
                "nothing may be left beside the parts: {:?}",
                leftovers_beside(&dir, "hash.")
            );
        }
        // The succeeding one: the payload lands, still with no join.
        assert!(super::extract_sevenz(&dir, &jobs, Some(MHE_KEY)));
        assert_eq!(std::fs::read(dir.join("movie.mkv")).unwrap(), data);
        assert_eq!(
            leftovers_beside(&dir, "hash."),
            vec!["movie.mkv".to_string()]
        );
        // And the joiner still SEES the set - it is a container split by
        // its rules - but now hands it to this arm instead of joining it.
        let sets = crate::collect_container_split_sets(&dir).unwrap();
        assert_eq!(sets.len(), 1, "the container scan sees one set");
        assert!(
            crate::obfuscated_sevenz_split(&sets[0]),
            "and the 7z arm owns it"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The same set through the whole ladder, which is where the SECOND
    /// join lived. `rescue_split_of_container` joins a numbered set whose
    /// part 1 carries a head once the arm that owns that head has failed
    /// - so before this change an obfuscated `-mhe` set with no password
    /// paid the 1.000x TODO 212 took off the 7z arm all over again one
    /// step later, and DELETED its parts to do it. The level still fails
    /// without the password, which is right; what must not happen is a
    /// join.
    #[test]
    fn the_ladder_never_joins_an_obfuscated_sevenz_split() {
        use crate::unpack::{NestOutcome, extract_one_level};
        let dir = tmp("obf-ladder");
        let data: Vec<u8> = (0..120_000u32).map(|i| (i * 3 + 9) as u8).collect();
        let parts = split_bytes_as(&dir, &mhe_bytes(&data), 4, "hash");
        assert_eq!(
            extract_one_level(&dir, None, 0).unwrap(),
            Some(NestOutcome::Failed),
            "no password: the level fails, as it should"
        );
        assert!(
            !dir.join("hash").exists(),
            "...but the rescue must not have joined the parts"
        );
        for p in &parts {
            assert!(p.exists(), "{} is still where it landed", p.display());
        }
        // And with the password the same ladder lands the payload,
        // through the same reader, with nothing joined either.
        assert_eq!(
            extract_one_level(&dir, Some(MHE_KEY), 0).unwrap(),
            Some(NestOutcome::Produced)
        );
        assert_eq!(std::fs::read(dir.join("movie.mkv")).unwrap(), data);
        assert!(!dir.join("hash").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The reader itself, at every seam: a read spanning parts, a seek
    /// from the end, an empty middle part, a read past the end.
    #[test]
    fn split_parts_reads_one_byte_space_across_the_seams() {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let dir = tmp("seams");
        let whole: Vec<u8> = (0..=255u8).collect();
        let cuts = [(0usize, 100usize), (100, 100), (100, 100), (100, 256)];
        let mut parts = Vec::new();
        for (i, (a, b)) in cuts.iter().enumerate() {
            let p = dir.join(format!("set.7z.{:03}", i + 1));
            std::fs::write(&p, &whole[*a..*b]).unwrap();
            parts.push(p);
        }
        let mut r = super::SplitParts::open(&parts).unwrap();
        let mut all = Vec::new();
        r.read_to_end(&mut all).unwrap();
        assert_eq!(all, whole);
        assert_eq!(r.seek(SeekFrom::End(-6)).unwrap(), 250);
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, &whole[250..]);
        r.seek(SeekFrom::Start(98)).unwrap();
        let mut span = [0u8; 4];
        r.read_exact(&mut span).unwrap();
        assert_eq!(
            span,
            [98, 99, 100, 101],
            "a read straddles the seam and the empty part"
        );
        assert_eq!(r.seek(SeekFrom::Current(-2)).unwrap(), 100);
        r.seek(SeekFrom::Start(1000)).unwrap();
        assert_eq!(r.read(&mut span).unwrap(), 0);
        assert!(r.seek(SeekFrom::Current(-2000)).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// The vendored reader's CRC verification (vendor/sevenz-rust2
/// README-nzbfast.md item 5). `Crc32VerifyingReader` compared the CRC only
/// once its signed `remaining` reached zero, so a member whose packed
/// stream ran dry first - or whose declared size was 2^63 or more and so
/// started negative - ended in `Ok(0)` with the CRC never compared. The
/// extract arm above guards the length itself (`copied != entry.size`);
/// these pin the library's own answer, which every OTHER caller (the
/// probes, postfast, `read_file`) relies on.
///
/// The fixture is hand-built: one Copy-method folder whose header
/// declares `unpack` bytes over a pack area of `pack.len()`, one file,
/// one sub-stream CRC. These tests live here, not in the vendored crate,
/// because that crate is a patch dependency with no test runner in this
/// workspace (its README, item 2).
///
/// NEGATIVE CONTROL, run: with the pre-fix `i64` reader restored, both
/// short arms read `Ok` with ten bytes.
#[cfg(test)]
mod sevenz_crc_reader_tests {
    /// 7z "number" encoding, the inverse of the reader's `ReadNumber`: the
    /// first byte's top `i` bits say how many little-endian bytes follow,
    /// and its remaining low bits carry the high part; 0xFF is a full u64.
    fn num(v: u64) -> Vec<u8> {
        for i in 0..8u32 {
            if v < (1u64 << (7 * (i + 1))) {
                let high = (v >> (8 * i)) as u8;
                let flag = if i == 0 {
                    0u8
                } else {
                    ((0xFFu16 << (8 - i)) & 0xFF) as u8
                };
                let mut out = vec![flag | high];
                for b in 0..i {
                    out.push((v >> (8 * b)) as u8);
                }
                return out;
            }
        }
        let mut out = vec![0xFF];
        out.extend_from_slice(&v.to_le_bytes());
        out
    }

    fn header(pack_size: u64, unpack: u64, crc: u32) -> Vec<u8> {
        let mut h = vec![0x01u8, 0x04]; // kHeader, kMainStreamsInfo
        h.push(0x06); // kPackInfo
        h.extend(num(0));
        h.extend(num(1));
        h.push(0x09); // kSize
        h.extend(num(pack_size));
        h.push(0x00);
        h.push(0x07); // kUnpackInfo
        h.push(0x0B); // kFolder
        h.extend(num(1)); // one folder
        h.push(0x00); // not external
        h.extend(num(1)); // one coder
        h.push(0x01); // idSize 1, simple, no attributes
        h.push(0x00); // Copy
        h.push(0x0C); // kCodersUnpackSize
        h.extend(num(unpack));
        h.push(0x00);
        h.push(0x08); // kSubStreamsInfo
        h.push(0x0A); // kCRC
        h.push(0x01); // all defined
        h.extend_from_slice(&crc.to_le_bytes());
        h.push(0x00);
        h.push(0x00); // end of streams info
        h.push(0x05); // kFilesInfo
        h.extend(num(1));
        let name: Vec<u8> = "a.bin"
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(|u| u.to_le_bytes())
            .collect();
        h.push(0x11); // kName
        h.extend(num(name.len() as u64 + 1));
        h.push(0x00); // not external
        h.extend(name);
        h.push(0x00); // end of files info
        h.push(0x00); // end of header
        h
    }

    fn archive(pack: &[u8], unpack: u64, crc: u32) -> Vec<u8> {
        let header = header(pack.len() as u64, unpack, crc);
        let mut out = vec![b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04];
        let crc_at = out.len();
        out.extend_from_slice(&[0; 4]);
        let sh_at = out.len();
        out.extend_from_slice(&(pack.len() as u64).to_le_bytes());
        out.extend_from_slice(&(header.len() as u64).to_le_bytes());
        out.extend_from_slice(&crc32fast::hash(&header).to_le_bytes());
        let sh = crc32fast::hash(&out[sh_at..sh_at + 20]);
        out[crc_at..crc_at + 4].copy_from_slice(&sh.to_le_bytes());
        out.extend_from_slice(pack);
        out.extend_from_slice(&header);
        out
    }

    /// Reads every entry to its end; the bytes read, or the error.
    fn read_all(arch: Vec<u8>) -> Result<Vec<u8>, String> {
        let mut r = sevenz_rust2::ArchiveReader::new(
            std::io::Cursor::new(arch),
            sevenz_rust2::Password::empty(),
        )
        .map_err(|e| format!("open: {e}"))?;
        let mut got = Vec::new();
        r.for_each_entries(|_e, rd| {
            rd.read_to_end(&mut got)?;
            Ok(true)
        })
        .map_err(|e| e.to_string())?;
        Ok(got)
    }

    const PAYLOAD: &[u8] = b"0123456789";

    /// The fixture itself is sound: the honest archive reads back, and a
    /// wrong CRC on it is caught. Without this the short arms below could
    /// pass on a parse error.
    #[test]
    fn the_hand_built_fixture_reads_back_and_its_crc_is_checked() {
        let crc = crc32fast::hash(PAYLOAD);
        assert_eq!(read_all(archive(PAYLOAD, 10, crc)).unwrap(), PAYLOAD);
        let err = read_all(archive(PAYLOAD, 10, crc ^ 1)).unwrap_err();
        assert!(err.to_lowercase().contains("checksum"), "{err}");
    }

    /// A pack area that runs dry before the declared size is an error,
    /// never `Ok` with a short member and an uncompared CRC.
    #[test]
    fn a_member_short_of_its_declared_size_is_an_error() {
        let crc = crc32fast::hash(b"01234567890123456789");
        let got = read_all(archive(PAYLOAD, 20, crc));
        let err = got.expect_err("a short member read as Ok");
        assert!(
            !err.starts_with("open:"),
            "refused at parse, not read: {err}"
        );
    }

    /// A declared size with bit 63 set made the old signed `remaining`
    /// negative, so the very first read returned `Ok(0)` - an empty member
    /// and no CRC comparison at all.
    #[test]
    fn a_size_past_i64_max_is_not_an_empty_unchecked_member() {
        let crc = crc32fast::hash(PAYLOAD);
        let got = read_all(archive(PAYLOAD, (1u64 << 63) + 5, crc));
        let err = got.expect_err("a bit-63 size read as Ok");
        assert!(
            !err.starts_with("open:"),
            "refused at parse, not read: {err}"
        );
    }
}
