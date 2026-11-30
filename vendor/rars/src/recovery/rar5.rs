const CRC64_XZ_POLY: u64 = 0xc96c_5795_d787_0f42;
const CRC64_XZ_INIT: u64 = 0xffff_ffff_ffff_ffff;
pub(crate) const FIELD_SIZE: usize = 65_535;
const FIELD_MASK: u32 = 0xffff;
const PRIMITIVE_POLYNOMIAL: u32 = 0x1100b;
const MAX_WINRAR602_DATA_SHARDS: u64 = 200;
const KIB: u64 = 1024;
const RAR5_RECOVERY_CHUNK_FIXED_HEADER_SIZE: u64 = 0x48;
/// What a *declared* shard grid is allowed to cost before any of it is backed
/// by real bytes. A REV volume states its data-volume count in a `u16`, and the
/// metadata table for the maximum 65,535 slots still fits under the 1 MiB
/// header cap, so a sub-2 MiB `.rev` can ask reconstruction for 65,535
/// payload-sized buffers. Both bounds sit above any recovery set a machine
/// could serve anyway: reconstruction below holds the whole grid in RAM, so
/// past the byte bound it cannot run inside any sane memory budget - raising
/// the numbers is not the fix, stripe reconstruction is.
pub(crate) const MAX_RECONSTRUCTION_SHARDS: usize = 4_096;
const MAX_RECONSTRUCTION_BYTES: u64 = 8 * KIB * KIB * KIB;
/// Ceiling on a striped plan's `damaged * data_count` encoder cells (u16s),
/// i.e. 64 MB of matrix at 32M cells. The striped path holds only the
/// selected rows, so `data_count` alone costs nothing grid-shaped any more -
/// a 100 GB release split into 15 MB volumes is ~6,800 data volumes and must
/// plan - but a crafted header can still pair a wide slot count with a huge
/// damage list, and rows * columns is what that declaration actually
/// allocates. Any real repair is tens of damaged volumes against tens of
/// thousands of slots at most, orders of magnitude under this line.
const MAX_STRIPE_PLAN_CELLS: usize = 32 * 1024 * 1024;
/// Most parity one recovery record stores. A data shard is `group_count`
/// bytes, so once the protected region passes `data_shards * this` - about
/// 13 MB - a shard's parity row no longer fits one record and is split across
/// several, consecutive in the file. Below that there is exactly one group,
/// which is why every small archive repaired and every real one did not.
const RAR5_RECOVERY_PARITY_PER_RECORD_MAX: u64 = 64 * KIB;

use std::borrow::Cow;

#[cfg(feature = "parallel")]
mod fold_team;

use crate::write_progress::ProgressReporter;
use crate::{WriteOperation, WriteProgressEvent};

pub(super) fn shared_gf16() -> &'static Gf16 {
    static GF16: std::sync::OnceLock<Gf16> = std::sync::OnceLock::new();
    GF16.get_or_init(Gf16::new)
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    BadRecoveryChunk,
    OddShardSize,
    PlanOverflow,
    PrefixExceedsPlan,
    ReconstructionTooLarge,
    TooManyDamagedShards,
    ShardSizeMismatch,
    TooManyShards,
    SingularElement,
    /// The repair is arithmetically possible but the CALLER's budget cannot
    /// fund even a minimum stripe. Distinct from `ReconstructionTooLarge`,
    /// which is this crate's own ceiling on a whole-grid reconstruct: this
    /// one is answered by giving the repair a wider budget.
    RepairTooLarge,
    /// A group of the protected prefix has no usable recovery record, so
    /// whether it is damaged cannot be checked, and nothing else needed
    /// repair (nzbfast-local, sweep 18 Nov 2026 B168). Never "intact":
    /// the record did not say so. Worded so a caller that sorts "this
    /// volume has no recovery record" by its text sorts it there.
    UnverifiableGroup,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRecoveryChunk => f.write_str("RAR 5 recovery chunk is invalid"),
            Self::OddShardSize => f.write_str("RAR 5 recovery shard size is odd"),
            Self::PlanOverflow => f.write_str("RAR 5 recovery plan overflows"),
            Self::PrefixExceedsPlan => {
                f.write_str("RAR 5 recovery prefix exceeds planned shard capacity")
            }
            Self::ReconstructionTooLarge => {
                f.write_str("RAR 5 recovery shard grid exceeds the reconstruction budget")
            }
            Self::TooManyDamagedShards => {
                f.write_str("RAR 5 recovery data cannot repair this many damaged shards")
            }
            Self::ShardSizeMismatch => f.write_str("RAR 5 recovery shard sizes differ"),
            Self::TooManyShards => f.write_str("RAR 5 recovery shard count is invalid"),
            Self::SingularElement => f.write_str("RAR 5 recovery matrix is singular"),
            Self::RepairTooLarge => {
                f.write_str("RAR 5 recovery needs more working memory than the budget allows")
            }
            Self::UnverifiableGroup => f.write_str(
                "RAR 5 volume does not contain a usable recovery record for every group of its data",
            ),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InlineRecoveryPlan {
    pub data_shards: u64,
    pub recovery_shards: u64,
    pub group_count: u64,
    pub header_size: u64,
    pub shard_size: u64,
}

impl InlineRecoveryPlan {
    pub fn payload_size(self) -> Result<u64> {
        self.recovery_shards
            .checked_mul(self.shard_size)
            .ok_or(Error::PlanOverflow)
    }
}

pub fn plan_inline_recovery(
    archive_size: u64,
    recovery_percent: u64,
) -> Result<InlineRecoveryPlan> {
    let pct = recovery_percent.min(100);
    let data_shards = if archive_size >= 200 * KIB {
        MAX_WINRAR602_DATA_SHARDS
    } else {
        archive_size.div_ceil(KIB).max(1)
    };
    let mut recovery_shards = (2 * pct * data_shards) / 200;
    recovery_shards = recovery_shards.min(data_shards);
    if recovery_shards == 0 && archive_size < 200 * KIB {
        recovery_shards = 1;
    }
    let mut group_count = archive_size.div_ceil(data_shards);
    group_count += group_count & 1;
    let header_size = data_shards
        .checked_mul(8)
        .and_then(|value| value.checked_add(RAR5_RECOVERY_CHUNK_FIXED_HEADER_SIZE))
        .ok_or(Error::PlanOverflow)?;
    // A shard's parity row is stored as one record per group, each with its
    // own header, so the shard's on-disk span is every header plus the row.
    // This used to assume a single record, which is the same number only
    // below ~13 MB.
    let shard_size = group_count
        .div_ceil(RAR5_RECOVERY_PARITY_PER_RECORD_MAX)
        .max(1)
        .checked_mul(header_size)
        .and_then(|headers| headers.checked_add(group_count))
        .ok_or(Error::PlanOverflow)?;

    Ok(InlineRecoveryPlan {
        data_shards,
        recovery_shards,
        group_count,
        header_size,
        shard_size,
    })
}

/// One storage group: the slice `[offset, offset + len)` of EVERY data shard.
///
/// The recovery grid is not divided by group - the Reed-Solomon code still
/// runs column-wise over all `data_shards` for the whole `group_count` - but
/// the parity and the shard CRCs are STORED per group, so a group is the unit
/// both are read and repaired in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryGroup {
    pub offset: u64,
    pub len: u64,
}

/// The groups `plan` splits each data shard into, in file order.
///
/// Derived entirely from `group_count`, so no record is ever trusted to say
/// which group it belongs to - only checked against this layout.
pub fn recovery_groups(plan: InlineRecoveryPlan) -> Result<Vec<RecoveryGroup>> {
    let count = recovery_group_count(plan)?;
    let count_usize = usize::try_from(count).map_err(|_| Error::PlanOverflow)?;
    let mut groups = Vec::with_capacity(count_usize);
    for index in 0..count {
        let offset = index
            .checked_mul(RAR5_RECOVERY_PARITY_PER_RECORD_MAX)
            .ok_or(Error::PlanOverflow)?;
        let len = RAR5_RECOVERY_PARITY_PER_RECORD_MAX.min(plan.group_count - offset);
        groups.push(RecoveryGroup { offset, len });
    }
    Ok(groups)
}

/// How many groups `plan` splits each data shard into.
///
/// The count alone, without building the layout: `group_count` comes off the
/// wire, so a record parser needs this figure BEFORE it has anything to hold
/// it against, and materialising one `RecoveryGroup` per group to learn it
/// turned a ~90-byte crafted `{RB}` record into an arbitrarily large
/// allocation (`group_count = 2^50` asks for a 275 GB vector, which is an
/// abort wherever the allocator refuses rather than overcommits).
pub(crate) fn recovery_group_count(plan: InlineRecoveryPlan) -> Result<u64> {
    if plan.group_count == 0 {
        return Err(Error::BadRecoveryChunk);
    }
    Ok(plan.group_count.div_ceil(RAR5_RECOVERY_PARITY_PER_RECORD_MAX))
}

/// Bytes one recovery shard occupies on disk, its record headers included.
///
/// Pure arithmetic on purpose: this is the one plan figure
/// `parse_inline_recovery_chunk` reads from a record it has not yet
/// validated, so it must cost the same for every `group_count`.
pub fn shard_record_span(plan: InlineRecoveryPlan) -> Result<u64> {
    recovery_group_count(plan)?
        .checked_mul(plan.header_size)
        .and_then(|headers| headers.checked_add(plan.group_count))
        .ok_or(Error::PlanOverflow)
}

/// The prefix range group `group` covers inside data shard `shard`.
///
/// Clamped to `protected_size`: the last shard of the last group runs off the
/// end of the protected region and is zero-padded for the code's purposes,
/// but only the real bytes are ever read or written back.
fn group_shard_range(
    plan: InlineRecoveryPlan,
    group: RecoveryGroup,
    shard: usize,
    protected_size: u64,
) -> Result<std::ops::Range<usize>> {
    let start = (shard as u64)
        .checked_mul(plan.group_count)
        .and_then(|base| base.checked_add(group.offset))
        .ok_or(Error::PlanOverflow)?
        .min(protected_size);
    let end = start.saturating_add(group.len).min(protected_size);
    Ok(usize::try_from(start).map_err(|_| Error::PlanOverflow)?
        ..usize::try_from(end).map_err(|_| Error::PlanOverflow)?)
}

/// Assigns records to groups from where they sit in the file.
///
/// `records` is `(record_offset, shard_index, parity_len)`; the result is the
/// group index of each, or `None` for a record that does not land on a group
/// boundary or whose parity is not that group's length.
///
/// Position is COMPUTED, not counted: record `(shard_index, k)` sits at
/// `base + shard_index * shard_size + Σ_{j<k}(header_size + len_j)`. Counting
/// records as they are discovered would shift every record after a damaged
/// one into the wrong group and repair it against another group's parity -
/// silent corruption rather than a failed repair.
///
/// `area_floor` is the lowest offset the recovery area can possibly start at,
/// in the same coordinates as `records`: the end of the protected prefix when
/// the offsets are file-absolute, and 0 when they are relative to a recovery
/// buffer. It is what usually resolves the ambiguity described below.
pub fn assign_recovery_groups(
    plan: InlineRecoveryPlan,
    records: &[(u64, usize, u64)],
    area_floor: u64,
) -> Result<Vec<Option<usize>>> {
    let groups = recovery_groups(plan)?;
    let span = shard_record_span(plan)?;
    // Record boundaries within a shard are EVENLY spaced: every group but
    // the last is a full `RAR5_RECOVERY_PARITY_PER_RECORD_MAX`, so the
    // boundary of group `i` is `i` strides, and the last group's start is
    // one too. Computed rather than searched: a linear `position` over the
    // boundary table, once per record and again once per candidate shift,
    // was O(records x groups^2), and a hostile volume of tiny records
    // behind a wide gap made that hours (review of sweep 18 Nov 2026
    // B166; nzbfast-local, see vendor/rars/VENDORING.md).
    let stride = plan
        .header_size
        .checked_add(RAR5_RECOVERY_PARITY_PER_RECORD_MAX)
        .ok_or(Error::PlanOverflow)?;
    let group_count = groups.len() as u64;
    let boundary_index = |within: u64| -> Option<usize> {
        if stride == 0 || within % stride != 0 {
            return None;
        }
        let index = within / stride;
        (index < group_count).then_some(index as usize)
    };

    // The recovery area starts where shard 0's group 0 record does. Every
    // record knows its own shard_index, so each implies a base; the smallest
    // is the true one, since no record can precede group 0 of its own shard.
    let base = records
        .iter()
        .filter_map(|&(offset, shard_index, _)| {
            offset.checked_sub((shard_index as u64).checked_mul(span)?)
        })
        .min()
        .ok_or(Error::BadRecoveryChunk)?;

    let assign = |anchor: u64| -> Vec<Option<usize>> {
        records
            .iter()
            .map(|&(offset, shard_index, parity_len)| {
                let shard_base = (shard_index as u64)
                    .checked_mul(span)
                    .and_then(|value| anchor.checked_add(value))?;
                let within = offset.checked_sub(shard_base)?;
                let index = boundary_index(within)?;
                (groups[index].len == parity_len).then_some(index)
            })
            .collect()
    };
    let assigned = assign(base);

    // The base above is inferred from the earliest SURVIVING record, and a
    // record only survives if its CRC64 checks out. If every group-0 record
    // in the set is damaged, the first survivors are group-1 records, the
    // inferred base shifts forward by exactly one record boundary, and those
    // records are assigned to group 0. Nothing downstream can tell: in a set
    // of two or more FULL groups the parity lengths are equal, so the length
    // check above passes, and the repair then compares group 1's CRC table
    // against group 0's data, calls group 0 damaged, and rebuilds group 0's
    // ranges out of group 1's parity. With enough surviving rows to fund it
    // (a 100% recovery record is the clear case) both the buffered and the
    // streaming API return success having written the wrong bytes.
    //
    // Verifying the rebuilt shards afterwards does not catch it - they match
    // the table the repair used. So the ambiguity is settled here, before any
    // parity is applied: if shifting the base back by whole boundaries is
    // equally consistent with every surviving record, the layout is genuinely
    // undecidable and this fails closed. A healthy set is never ambiguous -
    // the last group's records pin it, since they cannot shift any further.
    let explained = |assignment: &[Option<usize>]| assignment.iter().filter(|g| g.is_some()).count();
    let here = explained(&assigned);
    if here > 0 {
        for k in 1..group_count {
            let Some(alternative) = k.checked_mul(stride).and_then(|shift| base.checked_sub(shift))
            else {
                break;
            };
            if alternative < area_floor {
                // The recovery area cannot start before the data it protects,
                // so this shift and every larger one are ruled out.
                break;
            }
            // An earlier base that accounts for at least as many surviving
            // records as this one is not distinguishable from it. A healthy
            // set is never in that position: shifting the whole layout back
            // pushes the LAST group's records off the end of the group table,
            // so the alternative always explains strictly fewer.
            if explained(&assign(alternative)) >= here {
                return Err(Error::BadRecoveryChunk);
            }
        }
    }
    Ok(assigned)
}

/// Places each found record in the group whose parity it carries.
fn group_records(
    found: &[FoundInlineRecoveryChunk],
    plan: InlineRecoveryPlan,
    area_floor: u64,
) -> Result<Vec<Vec<&InlineRecoveryChunk>>> {
    let groups = recovery_groups(plan)?;
    let records: Vec<(u64, usize, u64)> = found
        .iter()
        .map(|entry| {
            (
                entry.offset as u64,
                entry.chunk.shard_index,
                entry.chunk.parity.len() as u64,
            )
        })
        .collect();
    let assigned = assign_recovery_groups(plan, &records, area_floor)?;

    let mut by_group: Vec<Vec<&InlineRecoveryChunk>> = vec![Vec::new(); groups.len()];
    for (entry, group) in found.iter().zip(assigned) {
        if let Some(index) = group {
            by_group[index].push(&entry.chunk);
        }
    }
    Ok(by_group)
}

pub fn crc64_xz(data: &[u8]) -> u64 {
    crc64_update(data, CRC64_XZ_INIT) ^ CRC64_XZ_INIT
}

/// Seed for an incremental [`crc64_xz`]; the running state is finalized by
/// XOR-ing this value back out.
pub const CRC64_XZ_SEED: u64 = CRC64_XZ_INIT;

/// Slice-by-8 tables: table 0 is the classic one-byte table and table `n`
/// advances a state byte through `n` additional zero bytes, so eight input
/// bytes fold with eight independent lookups per iteration. Stored as eight
/// flat arrays rather than one nested one so each lookup is a single
/// bounds-checked index even in unoptimized builds.
const CRC64_TABLES: [[u64; 256]; 8] = build_crc64_table();
const CRC64_TABLE_0: [u64; 256] = CRC64_TABLES[0];
const CRC64_TABLE_1: [u64; 256] = CRC64_TABLES[1];
const CRC64_TABLE_2: [u64; 256] = CRC64_TABLES[2];
const CRC64_TABLE_3: [u64; 256] = CRC64_TABLES[3];
const CRC64_TABLE_4: [u64; 256] = CRC64_TABLES[4];
const CRC64_TABLE_5: [u64; 256] = CRC64_TABLES[5];
const CRC64_TABLE_6: [u64; 256] = CRC64_TABLES[6];
const CRC64_TABLE_7: [u64; 256] = CRC64_TABLES[7];

const fn build_crc64_table() -> [[u64; 256]; 8] {
    let mut table = [[0u64; 256]; 8];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u64;
        let mut bit = 0;
        while bit < 8 {
            let mask = 0u64.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (CRC64_XZ_POLY & mask);
            bit += 1;
        }
        table[0][index] = crc;
        index += 1;
    }
    let mut slice = 1;
    while slice < 8 {
        let mut index = 0;
        while index < 256 {
            let previous = table[slice - 1][index];
            table[slice][index] = (previous >> 8) ^ table[0][(previous & 0xff) as usize];
            index += 1;
        }
        slice += 1;
    }
    table
}

/// Folds `data` into a running CRC64 state.
///
/// Public so the streaming paths can hash a multi-gigabyte volume through a
/// fixed buffer: the whole-slice helpers ([`crc64_xz`], [`crc64_rar_state`])
/// would need the volume resident to be called at all. Seed with
/// [`CRC64_XZ_SEED`] for the XZ variant, or 0 for the RAR shard state.
pub fn crc64_update(data: &[u8], initial: u64) -> u64 {
    let mut crc = initial;
    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        // Destructure instead of `try_into` and index each slice-by table
        // directly: this keeps the loop cheap even in unoptimized builds,
        // where the generic conversion and nested-array indexing cost more
        // than the fold itself (a debug-build wall-clock guard in the test
        // suite watches exactly that).
        let [b0, b1, b2, b3, b4, b5, b6, b7] = *chunk else {
            unreachable!("chunks_exact(8) yields 8-byte chunks");
        };
        let low = (crc as u32).to_le_bytes();
        let high = ((crc >> 32) as u32).to_le_bytes();
        crc = CRC64_TABLE_7[usize::from(b0 ^ low[0])]
            ^ CRC64_TABLE_6[usize::from(b1 ^ low[1])]
            ^ CRC64_TABLE_5[usize::from(b2 ^ low[2])]
            ^ CRC64_TABLE_4[usize::from(b3 ^ low[3])]
            ^ CRC64_TABLE_3[usize::from(b4 ^ high[0])]
            ^ CRC64_TABLE_2[usize::from(b5 ^ high[1])]
            ^ CRC64_TABLE_1[usize::from(b6 ^ high[2])]
            ^ CRC64_TABLE_0[usize::from(b7 ^ high[3])];
    }
    for &byte in chunks.remainder() {
        crc = (crc >> 8) ^ CRC64_TABLE_0[usize::from((crc as u8) ^ byte)];
    }
    crc
}

/// The original bit-serial fold, kept as the differential reference for the
/// table implementation.
#[cfg(test)]
fn crc64_update_bitwise(data: &[u8], initial: u64) -> u64 {
    let mut crc = initial;
    for &byte in data {
        crc ^= byte as u64;
        for _ in 0..8 {
            let mask = 0u64.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (CRC64_XZ_POLY & mask);
        }
    }
    crc
}

pub fn crc64_rar_state(data: &[u8]) -> u64 {
    crc64_update(data, 0)
}

pub fn split_prefix_shard_ranges(
    prefix_len: usize,
    plan: InlineRecoveryPlan,
) -> Result<Vec<std::ops::Range<usize>>> {
    let data_shards = usize::try_from(plan.data_shards).map_err(|_| Error::PlanOverflow)?;
    let group_count = usize::try_from(plan.group_count).map_err(|_| Error::PlanOverflow)?;
    let capacity = data_shards
        .checked_mul(group_count)
        .ok_or(Error::PlanOverflow)?;
    if prefix_len > capacity {
        return Err(Error::PrefixExceedsPlan);
    }

    let mut ranges = Vec::with_capacity(data_shards);
    for shard_index in 0..data_shards {
        let start = shard_index
            .checked_mul(group_count)
            .ok_or(Error::PlanOverflow)?;
        let end = start.saturating_add(group_count).min(prefix_len);
        ranges.push(start..end);
    }
    Ok(ranges)
}

pub fn split_prefix_shards(prefix: &[u8], plan: InlineRecoveryPlan) -> Result<Vec<Vec<u8>>> {
    let group_count = usize::try_from(plan.group_count).map_err(|_| Error::PlanOverflow)?;
    let ranges = split_prefix_shard_ranges(prefix.len(), plan)?;
    let mut shards = Vec::with_capacity(ranges.len());
    for range in ranges {
        let mut shard = vec![0u8; group_count];
        if range.start < range.end {
            shard[..range.end - range.start].copy_from_slice(&prefix[range]);
        }
        shards.push(shard);
    }
    Ok(shards)
}

pub fn encode_inline_recovery_parity(
    archive_prefix: &[u8],
    recovery_percent: u64,
) -> Result<(InlineRecoveryPlan, Vec<Vec<u8>>)> {
    encode_inline_recovery_parity_with_progress(archive_prefix, recovery_percent, None, 1)
}

fn encode_inline_recovery_parity_with_progress(
    archive_prefix: &[u8],
    recovery_percent: u64,
    progress: Option<ProgressReporter<'_>>,
    pass: usize,
) -> Result<(InlineRecoveryPlan, Vec<Vec<u8>>)> {
    let plan = plan_inline_recovery(archive_prefix.len() as u64, recovery_percent)?;
    // Borrow every full-length shard straight out of the prefix; only the
    // final short one needs a buffer of its own. `split_prefix_shards` built
    // an owned copy of EVERY shard, which is a second whole copy of the
    // archive live beside the first: on a 4 GiB archive at 1% recovery that
    // measured 12.98 GB of peak RSS against 8.75 GB here, and the encode
    // itself 10.9% faster for not doing the copy.
    let shard_len = usize::try_from(plan.group_count).map_err(|_| Error::PlanOverflow)?;
    let ranges = split_prefix_shard_ranges(archive_prefix.len(), plan)?;
    let shards: Vec<Cow<'_, [u8]>> = ranges
        .into_iter()
        .map(|range| {
            if range.len() == shard_len {
                Cow::Borrowed(&archive_prefix[range])
            } else {
                // The tail shard is short, and a shard wholly past the end of
                // the prefix is empty - `split_prefix_shard_ranges` can return
                // an inverted range there, so the emptiness check guards the
                // slice as well as skipping a zero-length copy.
                let mut padded = vec![0u8; shard_len];
                if !range.is_empty() {
                    let filled = range.len();
                    padded[..filled].copy_from_slice(&archive_prefix[range]);
                }
                Cow::Owned(padded)
            }
        })
        .collect();
    let shard_refs: Vec<&[u8]> = shards.iter().map(|shard| shard.as_ref()).collect();
    let total_bytes = plan.payload_size()?;
    if let Some(progress) = progress {
        progress.report(WriteProgressEvent::OperationStarted {
            operation: WriteOperation::Recovery,
            total_bytes: Some(total_bytes),
            total_entries: None,
            pass,
        });
    }
    let parity = encode_parity_shards_with_progress(
        &shard_refs,
        usize::try_from(plan.recovery_shards).map_err(|_| Error::PlanOverflow)?,
        |completed| {
            if let Some(progress) = progress {
                progress.report(WriteProgressEvent::Advanced {
                    operation: WriteOperation::Recovery,
                    completed_bytes: completed,
                    total_bytes,
                    pass,
                });
            }
        },
    )?;
    if let Some(progress) = progress {
        progress.report(WriteProgressEvent::OperationFinished {
            operation: WriteOperation::Recovery,
            total_bytes: Some(total_bytes),
            total_entries: None,
            pass,
        });
    }
    Ok((plan, parity))
}

/// Where [`InlineRecoveryFolder`]'s CRC slices fall in the prefix: a slice
/// is the part of one data shard one group covers, so it is at most a
/// group long, never crosses a shard edge, and the last one ends with the
/// prefix. Every slice edge is also an even offset, so a chunk cut at one
/// never splits a symbol.
#[derive(Debug, Clone, Copy)]
struct SliceLayout {
    shard_len: usize,
    prefix_len: u64,
}

/// One slice-bounded chunk of a [`SliceLayout::walk`].
struct SliceStep<'a> {
    shard: usize,
    offset: usize,
    group: usize,
    chunk: &'a [u8],
    /// The chunk completes its slice, so the slice's CRC state is final.
    ends_slice: bool,
}

const SLICE_GROUP_LEN: usize = RAR5_RECOVERY_PARITY_PER_RECORD_MAX as usize;

impl SliceLayout {
    /// Hands `bytes`, which start at prefix position `start`, to `each` one
    /// slice-bounded chunk at a time, in order, and returns the position
    /// past them.
    fn walk<'a>(
        self,
        start: u64,
        mut bytes: &'a [u8],
        mut each: impl FnMut(SliceStep<'a>) -> Result<()>,
    ) -> Result<u64> {
        let mut position = start;
        while !bytes.is_empty() {
            if position >= self.prefix_len {
                return Err(Error::PrefixExceedsPlan);
            }
            let at = usize::try_from(position).map_err(|_| Error::PlanOverflow)?;
            let shard = at / self.shard_len;
            let offset = at % self.shard_len;
            let group = offset / SLICE_GROUP_LEN;
            let slice_end = ((group + 1) * SLICE_GROUP_LEN).min(self.shard_len);
            let take = bytes.len().min(slice_end - offset);
            let (chunk, rest) = bytes.split_at(take);
            bytes = rest;
            position += take as u64;
            each(SliceStep {
                shard,
                offset,
                group,
                chunk,
                ends_slice: offset + take == slice_end || position == self.prefix_len,
            })?;
        }
        Ok(position)
    }

    /// The first byte of the slice holding `position`. Bytes cut there
    /// start a slice whole, so their CRC needs no state from before the cut.
    #[cfg(feature = "parallel")]
    fn slice_start(self, position: u64) -> u64 {
        let offset = position % self.shard_len as u64;
        position - offset % SLICE_GROUP_LEN as u64
    }
}

/// The inline recovery record of an archive computed AS THE ARCHIVE PASSES,
/// for a writer that never holds it: the parity rows and the per-group
/// CRC states are accumulated from `push` calls in file order and the
/// record assembled at `finish`, byte-identical to
/// [`build_structural_inline_recovery_data`] over the same bytes (a test
/// holds it over odd chunk sizes). The plan needs the prefix LENGTH up
/// front, which a stored writer knows from its headers and member sizes.
///
/// Every shard is a contiguous range of the prefix, so a pushed chunk
/// belongs to one shard and one group at a time and folds straight into
/// every parity row at its offset; the working set is the parity rows
/// (the record's own size) plus one multiply table per row for the
/// current shard. The in-memory path copies the prefix into 200 shard
/// buffers first, which on a 1 GiB archive is the third gigabyte of a
/// 3.2 GB working set and most of the wall on a KVM guest. (nzbfast-local
/// addition, 6 Sep 2026; see VENDORING.md.)
pub struct InlineRecoveryFolder {
    plan: InlineRecoveryPlan,
    prefix_len: u64,
    shard_len: usize,
    position: u64,
    matrix: Vec<Vec<u16>>,
    /// The multiply tables of the shard `position` is in, one per row.
    tables: Vec<Option<Gf16MulTable>>,
    tables_for_shard: Option<usize>,
    parity: Vec<Vec<u8>>,
    /// CRC states per group, per shard, filled as slices complete.
    states_by_group: Vec<Vec<u64>>,
    /// The running CRC of the (group, shard) slice `position` is in.
    slice_crc: u64,
    /// The low byte of a symbol whose high byte has not arrived.
    carry: Option<u8>,
    /// Worker threads doing the CRC64 and the fold in large batches, when
    /// the prefix is big enough to pay for them; `None` folds inline.
    #[cfg(feature = "parallel")]
    team: Option<fold_team::FoldTeam>,
}

impl InlineRecoveryFolder {
    /// A folder that sizes its own fold team from the host's core count,
    /// which is what a caller with no width to ask for wants.
    pub fn new(prefix_len: u64, recovery_percent: u64) -> Result<Self> {
        Self::with_thread_cap(prefix_len, recovery_percent, None)
    }

    /// As [`Self::new`], with a ceiling on the fold team's width.
    ///
    /// `threads` is what the CALLER was asked for - `rarfast -mt<n>`, or
    /// the narrower of that and a `-mm<size>` estimate - and `None` leaves
    /// the host's core count as the ceiling, which is what `new` passes.
    /// Either way the team is still capped at [`fold_team::MAX_WORKERS`],
    /// past which no arm measured faster (see that module), and still
    /// starts no team at all below [`fold_team::MIN_PREFIX`] or under two
    /// workers - so `threads = Some(1)` folds serially, as asked.
    ///
    /// The width moves no byte: the team's jobs are disjoint and every one
    /// of them is a fold into the same rows in the same order, so an
    /// archive is identical whatever this is set to (a test holds it).
    /// (nzbfast-local addition, 16 Sep 2026; see VENDORING.md.)
    pub fn with_thread_cap(
        prefix_len: u64,
        recovery_percent: u64,
        threads: Option<usize>,
    ) -> Result<Self> {
        #[cfg(not(feature = "parallel"))]
        let _ = threads;
        let folder = Self::serial(prefix_len, recovery_percent)?;
        #[cfg(feature = "parallel")]
        let folder = {
            let mut folder = folder;
            if prefix_len >= fold_team::MIN_PREFIX {
                let workers = threads
                    .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from))
                    .min(fold_team::MAX_WORKERS);
                folder.start_team(workers, fold_team::BATCH_BYTES);
            }
            folder
        };
        Ok(folder)
    }

    /// A folder whose team has `workers` threads and hands them `batch`
    /// bytes at a time, whatever the prefix length (the tests' way in).
    #[cfg(all(test, feature = "parallel"))]
    fn with_team(
        prefix_len: u64,
        recovery_percent: u64,
        workers: usize,
        batch: usize,
    ) -> Result<Self> {
        let mut folder = Self::serial(prefix_len, recovery_percent)?;
        folder.start_team(workers, batch);
        assert!(folder.team.is_some(), "the test team did not start");
        Ok(folder)
    }

    #[cfg(feature = "parallel")]
    fn start_team(&mut self, workers: usize, batch: usize) {
        if workers < 2 || self.parity.is_empty() {
            return;
        }
        let layout = SliceLayout {
            shard_len: self.shard_len,
            prefix_len: self.prefix_len,
        };
        let parity = std::mem::take(&mut self.parity);
        let states = std::mem::take(&mut self.states_by_group);
        match fold_team::FoldTeam::start(layout, &self.matrix, parity, states, workers, batch) {
            Ok(team) => self.team = Some(team),
            // Fewer than two threads could be spawned: the rows come back
            // and the fold runs inline, as it would on a one-core box.
            Err((parity, states)) => {
                self.parity = parity;
                self.states_by_group = states;
            }
        }
    }

    fn serial(prefix_len: u64, recovery_percent: u64) -> Result<Self> {
        let plan = plan_inline_recovery(prefix_len, recovery_percent)?;
        let data_shards = usize::try_from(plan.data_shards).map_err(|_| Error::PlanOverflow)?;
        let recovery_shards =
            usize::try_from(plan.recovery_shards).map_err(|_| Error::PlanOverflow)?;
        let shard_len = usize::try_from(plan.group_count).map_err(|_| Error::PlanOverflow)?;
        let capacity = (data_shards as u64)
            .checked_mul(plan.group_count)
            .ok_or(Error::PlanOverflow)?;
        if prefix_len > capacity {
            return Err(Error::PrefixExceedsPlan);
        }
        let matrix = make_encoder_matrix(data_shards, recovery_shards)?;
        let group_count = if plan.group_count == 0 {
            1
        } else {
            recovery_groups(plan)?.len()
        };
        Ok(Self {
            plan,
            prefix_len,
            shard_len,
            position: 0,
            matrix,
            tables: Vec::new(),
            tables_for_shard: None,
            parity: vec![vec![0u8; shard_len]; recovery_shards],
            states_by_group: vec![vec![0u64; data_shards]; group_count],
            slice_crc: 0,
            carry: None,
            #[cfg(feature = "parallel")]
            team: None,
        })
    }

    /// The record's length, known from the plan before any byte is pushed.
    pub fn record_len(&self) -> Result<u64> {
        self.plan.payload_size()
    }

    /// The next bytes of the prefix, in file order.
    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        #[cfg(feature = "parallel")]
        if let Some(team) = self.team.as_mut() {
            return team.push(bytes);
        }
        let layout = SliceLayout {
            shard_len: self.shard_len,
            prefix_len: self.prefix_len,
        };
        let start = self.position;
        self.position = layout.walk(start, bytes, |step| {
            self.slice_crc = crc64_update(step.chunk, self.slice_crc);
            self.fold(step.shard, step.offset, step.chunk)?;
            if step.ends_slice {
                self.states_by_group[step.group][step.shard] = self.slice_crc;
                self.slice_crc = 0;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// XOR `chunk` times every row's coefficient for `shard` into the parity
    /// rows at `offset`, whole symbols at a time.
    fn fold(&mut self, shard: usize, offset: usize, chunk: &[u8]) -> Result<()> {
        if self.tables_for_shard != Some(shard) {
            self.tables = self
                .matrix
                .iter()
                .map(|row| {
                    let coefficient = row[shard];
                    (coefficient != 0).then(|| Gf16MulTable::new(coefficient))
                })
                .collect();
            self.tables_for_shard = Some(shard);
        }
        let mut offset = offset;
        let mut chunk = chunk;
        if let Some(low) = self.carry.take() {
            let Some((&high, rest)) = chunk.split_first() else {
                self.carry = Some(low);
                return Ok(());
            };
            self.fold_symbols(offset - 1, &[low, high]);
            offset += 1;
            chunk = rest;
        }
        let whole = chunk.len() / 2 * 2;
        self.fold_symbols(offset, &chunk[..whole]);
        if whole < chunk.len() {
            self.carry = Some(chunk[whole]);
        }
        Ok(())
    }

    /// Every row's share of `piece` (a whole pushed chunk, up to the
    /// writer's copy buffer). The chunk is cut into 64 KiB pieces and the
    /// PIECES run in parallel, each task folding its piece into every row:
    /// a task's working set is its piece plus the rows' matching 64 KiB
    /// columns, which stays in cache however many rows there are, and one
    /// chunk is a dozen tasks of a few hundred microseconds. Two shapes
    /// measured before this one on the 8-vCPU guest: the rows in parallel
    /// per 64 KiB piece (sixteen dispatches per chunk: system time 8 s over
    /// a gigabyte, slower than the serial fold) and the rows in parallel per
    /// chunk (each row streaming a megabyte of destination per chunk).
    fn fold_symbols(&mut self, offset: usize, piece: &[u8]) {
        let tables = &self.tables;
        let fold_piece = |(columns, source): (Vec<&mut [u8]>, &[u8])| {
            for (table, column) in tables.iter().zip(columns) {
                if let Some(table) = table {
                    table.fold_into(column, source);
                }
            }
        };
        // Each row's span for this chunk, cut into the pieces' columns and
        // regrouped per piece: piece `i` owns column `i` of every row.
        let pieces = piece.len().div_ceil(RECOVER_FOLD_CHUNK).max(1);
        let mut per_piece: Vec<Vec<&mut [u8]>> =
            (0..pieces).map(|_| Vec::with_capacity(tables.len())).collect();
        for row in self.parity.iter_mut() {
            for (index, column) in row[offset..offset + piece.len()]
                .chunks_mut(RECOVER_FOLD_CHUNK)
                .enumerate()
            {
                per_piece[index].push(column);
            }
        }
        #[cfg(feature = "parallel")]
        {
            use rayon::prelude::*;
            if STREAMED_FOLD_PARALLEL && pieces > 1 {
                per_piece
                    .into_par_iter()
                    .zip(piece.par_chunks(RECOVER_FOLD_CHUNK))
                    .for_each(fold_piece);
                return;
            }
        }
        per_piece
            .into_iter()
            .zip(piece.chunks(RECOVER_FOLD_CHUNK))
            .for_each(fold_piece);
    }

    /// The record over everything pushed, which must be the whole prefix.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        #[cfg(feature = "parallel")]
        if let Some(team) = self.team.take() {
            // The team folds a half symbol at the prefix's end itself, so
            // there is no carry left to settle here.
            let (parity, states) = team.finish()?;
            self.parity = parity;
            self.states_by_group = states;
            self.position = self.prefix_len;
        }
        if self.position != self.prefix_len {
            return Err(Error::PrefixExceedsPlan);
        }
        if let Some(low) = self.carry.take() {
            // The prefix ends inside a symbol; its high byte is the zero
            // padding of the last shard.
            let position = usize::try_from(self.position - 1).map_err(|_| Error::PlanOverflow)?;
            self.fold_symbols(position % self.shard_len, &[low, 0]);
        }
        let shard_ranges = split_prefix_shard_ranges(
            usize::try_from(self.prefix_len).map_err(|_| Error::PlanOverflow)?,
            self.plan,
        )?;
        let last_shard_data_len = shard_ranges.last().map_or(0usize, std::ops::Range::len);
        assemble_inline_recovery_record(
            self.plan,
            self.prefix_len,
            last_shard_data_len,
            &self.states_by_group,
            &self.parity,
        )
    }
}

pub fn build_structural_inline_recovery_data(
    archive_prefix: &[u8],
    recovery_percent: u64,
) -> Result<Vec<u8>> {
    build_structural_inline_recovery_data_with_progress(archive_prefix, recovery_percent, None, 1)
}

pub(crate) fn build_structural_inline_recovery_data_with_progress(
    archive_prefix: &[u8],
    recovery_percent: u64,
    progress: Option<ProgressReporter<'_>>,
    pass: usize,
) -> Result<Vec<u8>> {
    let (plan, parity) = encode_inline_recovery_parity_with_progress(
        archive_prefix,
        recovery_percent,
        progress,
        pass,
    )?;
    let shard_ranges = split_prefix_shard_ranges(archive_prefix.len(), plan)?;
    let data_shards = usize::try_from(plan.data_shards).map_err(|_| Error::PlanOverflow)?;
    // How much of the LAST data shard is real archive bytes (the rest is the
    // zero padding to `group_count`); each record's extent field is its
    // group's share of that - see the record header below.
    let last_shard_data_len = shard_ranges.last().map_or(0usize, std::ops::Range::len);
    // One record per (recovery shard, group), laid out shard-index-major:
    // every group of shard 0, then every group of shard 1. Writing a single
    // record carrying the whole parity row is what RARLab's own reader will
    // not accept above one group, and it is what our reader now rejects too.
    let groups = if plan.group_count == 0 {
        vec![RecoveryGroup { offset: 0, len: 0 }]
    } else {
        recovery_groups(plan)?
    };

    // Each group carries the CRC table for ITS OWN slice of every data shard,
    // which is what makes per-group damage detection possible on the way back
    // in.
    let mut states_by_group: Vec<Vec<u64>> = Vec::with_capacity(groups.len());
    for group in &groups {
        let mut states = Vec::with_capacity(data_shards);
        for shard in 0..data_shards {
            let range = group_shard_range(plan, *group, shard, archive_prefix.len() as u64)?;
            states.push(crc64_rar_state(&archive_prefix[range]));
        }
        states_by_group.push(states);
    }

    assemble_inline_recovery_record(
        plan,
        archive_prefix.len() as u64,
        last_shard_data_len,
        &states_by_group,
        &parity,
    )
}

/// The record bytes from a plan, the per-(group, shard) CRC states and the
/// parity rows - the half of [`build_structural_inline_recovery_data`] that
/// does not need the prefix, so a writer that never holds the prefix
/// ([`InlineRecoveryFolder`]) assembles the same record.
fn assemble_inline_recovery_record(
    plan: InlineRecoveryPlan,
    prefix_len: u64,
    last_shard_data_len: usize,
    states_by_group: &[Vec<u64>],
    parity: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let total_len = usize::try_from(plan.payload_size()?).map_err(|_| Error::PlanOverflow)?;
    let header_size = usize::try_from(plan.header_size).map_err(|_| Error::PlanOverflow)?;
    let shard_size = usize::try_from(plan.shard_size).map_err(|_| Error::PlanOverflow)?;
    let data_shards = usize::try_from(plan.data_shards).map_err(|_| Error::PlanOverflow)?;
    let recovery_shards = usize::try_from(plan.recovery_shards).map_err(|_| Error::PlanOverflow)?;
    let header_size_u32 = u32::try_from(plan.header_size).map_err(|_| Error::PlanOverflow)?;
    let data_shards_u16 = u16::try_from(plan.data_shards).map_err(|_| Error::PlanOverflow)?;
    let recovery_shards_u16 =
        u16::try_from(plan.recovery_shards).map_err(|_| Error::PlanOverflow)?;
    let groups = if plan.group_count == 0 {
        vec![RecoveryGroup { offset: 0, len: 0 }]
    } else {
        recovery_groups(plan)?
    };
    if states_by_group.len() != groups.len() {
        return Err(Error::PlanOverflow);
    }
    // The trailing state is ONE value for the whole archive, the same in
    // every record. rar 7.23 checks exactly that - it accepted rar's own
    // archive with every record's trailing value replaced by zero, or by an
    // arbitrary constant, once the record CRCs were recomputed, and refused
    // it as "corrupt" whenever two records disagreed. Until 6 Sep 2026 this
    // wrote a per-GROUP value (the CRC of shard 0's parity for that group),
    // which is one value only while there is one group, so every recovery
    // record over about 13 MB (200 shards x 64 KiB) tested as corrupt in rar
    // while our own reader, which ignores the field, read it fine. The value
    // kept is the CRC of shard 0's whole parity row: content-derived, and
    // identical to the old value on every single-group archive.
    // (nzbfast-local fix; see VENDORING.md.)
    let final_state = parity.first().map(|row| crc64_rar_state(row)).unwrap_or(0);
    let final_state_by_group: Vec<u64> = vec![final_state; groups.len()];

    let mut out = Vec::with_capacity(total_len);
    for (shard_index, payload) in parity.iter().enumerate() {
        if payload.len() as u64 != plan.group_count {
            return Err(Error::PlanOverflow);
        }
        for ((group, states), final_state) in groups
            .iter()
            .zip(states_by_group)
            .zip(&final_state_by_group)
        {
            let group_offset = usize::try_from(group.offset).map_err(|_| Error::PlanOverflow)?;
            let group_len = usize::try_from(group.len).map_err(|_| Error::PlanOverflow)?;
            let slice = payload
                .get(group_offset..group_offset + group_len)
                .ok_or(Error::PlanOverflow)?;
            let record_size = header_size
                .checked_add(group_len)
                .ok_or(Error::PlanOverflow)?;
            let record_size_u32 = u32::try_from(record_size).map_err(|_| Error::PlanOverflow)?;

            let chunk_start = out.len();
            out.extend_from_slice(b"{RB}");
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&record_size_u32.to_le_bytes());
            out.extend_from_slice(&header_size_u32.to_le_bytes());
            out.push(1);
            out.push(1);
            // The group's OFFSET within its shard and the group's LENGTH, as
            // RARLab writes them (dumped from rar 7.23's own records: 0,
            // 0x10000, 0x20000 and 65536, 65536, 36498 for a 32 MiB stored
            // archive). Until 6 Sep 2026 this wrote zero and the whole
            // shard's extent here, which coincide with the truth only while
            // the record holds a single group - so every recovery record
            // over about 13 MB (200 shards x 64 KiB) tested as "corrupt" in
            // rar 7.23 while our own reader, which computes the group from
            // the file offset, read it fine. (nzbfast-local fix; see
            // VENDORING.md.)
            // The extent field is the group's share of the last data
            // shard's REAL bytes - the group length for every group but the
            // one holding the padding (rar's records read 65536, 65536,
            // 36498 where the last group is 36702 long and the last shard
            // 204 bytes short). rar does not check it (a wrong value with
            // a right CRC tests fine); it is written as rar writes it.
            let group_extent = last_shard_data_len
                .saturating_sub(group_offset)
                .min(group_len);
            let group_extent_u32 = u32::try_from(group_extent).map_err(|_| Error::PlanOverflow)?;
            out.extend_from_slice(&group.offset.to_le_bytes());
            out.extend_from_slice(&group_extent_u32.to_le_bytes());
            out.extend_from_slice(&prefix_len.to_le_bytes());
            out.extend_from_slice(&plan.group_count.to_le_bytes());
            out.extend_from_slice(&plan.shard_size.to_le_bytes());
            out.extend_from_slice(&data_shards_u16.to_le_bytes());
            out.extend_from_slice(&recovery_shards_u16.to_le_bytes());
            out.extend_from_slice(
                &u16::try_from(shard_index)
                    .map_err(|_| Error::PlanOverflow)?
                    .to_le_bytes(),
            );
            for &state in states {
                out.extend_from_slice(&state.to_le_bytes());
            }
            out.extend_from_slice(&final_state.to_le_bytes());
            if out.len() - chunk_start != header_size {
                return Err(Error::PlanOverflow);
            }
            out.extend_from_slice(slice);
            if out.len() - chunk_start != record_size {
                return Err(Error::PlanOverflow);
            }

            let chunk_end = chunk_start
                .checked_add(record_size)
                .ok_or(Error::PlanOverflow)?;
            let crc_start = chunk_start.checked_add(0x0c).ok_or(Error::PlanOverflow)?;
            let crc = crc64_xz(out.get(crc_start..chunk_end).ok_or(Error::PlanOverflow)?);
            let crc_field_start = chunk_start.checked_add(0x04).ok_or(Error::PlanOverflow)?;
            let crc_field_end = chunk_start.checked_add(0x0c).ok_or(Error::PlanOverflow)?;
            out.get_mut(crc_field_start..crc_field_end)
                .ok_or(Error::PlanOverflow)?
                .copy_from_slice(&crc.to_le_bytes());
        }
        if out.len() - shard_index * shard_size != shard_size {
            return Err(Error::PlanOverflow);
        }
    }
    if out.len() != total_len {
        return Err(Error::PlanOverflow);
    }
    debug_assert_eq!(parity.len(), recovery_shards);
    debug_assert!(states_by_group.iter().all(|states| states.len() == data_shards));
    Ok(out)
}

#[derive(Debug, Clone)]
struct InlineRecoveryChunk {
    plan: InlineRecoveryPlan,
    /// This record's own size on disk, which is the discovery stride.
    /// Distinct from `plan.shard_size`, which spans every record of one
    /// recovery shard - the same number only when there is a single group.
    record_size: u64,
    protected_size: u64,
    shard_index: usize,
    /// CRC64 state per data shard for THIS RECORD'S GROUP's slice, not for
    /// the whole shard. Records of different groups carry different tables.
    data_shard_states: Vec<u64>,
    parity: Vec<u8>,
}

#[derive(Debug, Clone)]
struct FoundInlineRecoveryChunk {
    offset: usize,
    chunk: InlineRecoveryChunk,
}

pub fn repair_inline_recovery_prefix(
    archive_prefix: &[u8],
    recovery_data: &[u8],
) -> Result<Vec<u8>> {
    let found = find_inline_recovery_chunks(recovery_data)?;
    // Offsets are relative to `recovery_data`, so the area starts at 0.
    repair_prefix_with_chunks(archive_prefix, &found, 0)
}

/// Repairs `archive_prefix` one storage group at a time.
///
/// A group is the unit because everything the repair needs is stored per
/// group: the parity rows and the data-shard CRC table both describe a
/// group's slice of each shard, never the whole shard. Checking one group's
/// table against a whole shard - what this did before - reports all 200
/// shards damaged the moment an archive has more than one group.
///
/// Groups are also independent, which is worth having on its own: damage
/// confined to one group is repaired using that group's parity alone, so a
/// set that would be beyond the recovery shard count taken as a whole is
/// still repairable when the damage is spread across groups.
fn repair_prefix_with_chunks(
    archive_prefix: &[u8],
    found: &[FoundInlineRecoveryChunk],
    area_floor: u64,
) -> Result<Vec<u8>> {
    let first = found.first().ok_or(Error::BadRecoveryChunk)?;
    let plan = first.chunk.plan;
    let protected_size = archive_prefix.len() as u64;
    if first.chunk.protected_size != protected_size {
        return Err(Error::BadRecoveryChunk);
    }
    if found
        .iter()
        .any(|entry| entry.chunk.plan != plan || entry.chunk.protected_size != protected_size)
    {
        return Err(Error::BadRecoveryChunk);
    }

    let data_shards = usize::try_from(plan.data_shards).map_err(|_| Error::PlanOverflow)?;
    let groups = recovery_groups(plan)?;
    let by_group = group_records(found, plan, area_floor)?;

    let mut repaired = archive_prefix.to_vec();
    for (group, rows) in groups.iter().zip(&by_group) {
        let Some(reference) = rows.first() else {
            // No surviving parity for this group. Nothing can be done for it
            // here; if its data is damaged the caller's own verification is
            // what reports the archive still broken.
            continue;
        };
        if reference.data_shard_states.len() != data_shards {
            return Err(Error::BadRecoveryChunk);
        }
        // Every record of one group carries the same table. Disagreement is
        // an inconsistent set rather than a damaged one, and repairing on
        // either table would be a guess.
        if rows
            .iter()
            .any(|row| row.data_shard_states != reference.data_shard_states)
        {
            return Err(Error::BadRecoveryChunk);
        }

        let mut ranges = Vec::with_capacity(data_shards);
        for shard in 0..data_shards {
            ranges.push(group_shard_range(plan, *group, shard, protected_size)?);
        }
        let damaged: Vec<usize> = ranges
            .iter()
            .enumerate()
            .filter_map(|(index, range)| {
                (crc64_rar_state(&repaired[range.clone()])
                    != reference.data_shard_states[index])
                    .then_some(index)
            })
            .collect();
        if damaged.is_empty() {
            continue;
        }
        if damaged.len() > rows.len() {
            return Err(Error::TooManyDamagedShards);
        }

        let group_len = usize::try_from(group.len).map_err(|_| Error::PlanOverflow)?;
        let mut shards: Vec<Vec<u8>> = ranges
            .iter()
            .map(|range| {
                let mut shard = vec![0u8; group_len];
                shard[..range.len()].copy_from_slice(&repaired[range.clone()]);
                shard
            })
            .collect();
        let recovery_rows: Vec<_> = rows[..damaged.len()]
            .iter()
            .map(|row| (row.shard_index, row.parity.as_slice()))
            .collect();
        recover_damaged_shards(&mut shards, &damaged, &recovery_rows)?;

        for &index in &damaged {
            let range = ranges[index].clone();
            if range.is_empty() {
                continue;
            }
            repaired[range.clone()].copy_from_slice(&shards[index][..range.len()]);
        }
    }
    debug_assert_eq!(repaired.len(), archive_prefix.len());
    Ok(repaired)
}

/// Repair damaged RAR5 inline-recovery data shards without materializing the
/// whole protected prefix.
///
/// `read_range` receives byte ranges relative to the protected prefix and must
/// return the current bytes for each requested range. The returned pairs contain
/// only the damaged prefix ranges that need to be written back, in ascending
/// order and never overlapping, which is what lets a caller stream the repaired
/// file out in one pass.
///
/// Group-by-group, for the same reason [`repair_prefix_with_chunks`] is: the
/// parity rows and the CRC table both describe ONE GROUP's slice of each data
/// shard. This used to take the first record's table for the whole set and
/// stride by `plan.group_count` - a whole shard - so on any archive with more
/// than one group (over ~13 MB) every shard's CRC disagreed and the repair
/// reported damage it could not fund. The daemon reaches the streaming path
/// instead, so the cost here was a missed repair, never wrong bytes.
pub fn repair_inline_recovery_prefix_shards<F>(
    protected_size: usize,
    recovery_data: &[u8],
    mut read_range: F,
) -> Result<Vec<(std::ops::Range<usize>, Vec<u8>)>>
where
    F: FnMut(std::ops::Range<usize>) -> Result<Vec<u8>>,
{
    // Found, not parsed: which group a record carries the parity for is
    // decided by where it sits in the file, so its offset has to survive to
    // here. Compacting the records first would shift every survivor after a
    // CRC-failed one into the wrong group.
    let found = find_inline_recovery_chunks(recovery_data)?;
    let first = found.first().ok_or(Error::BadRecoveryChunk)?;
    let plan = first.chunk.plan;
    let protected = protected_size as u64;
    if first.chunk.protected_size != protected {
        return Err(Error::BadRecoveryChunk);
    }
    if found
        .iter()
        .any(|entry| entry.chunk.plan != plan || entry.chunk.protected_size != protected)
    {
        return Err(Error::BadRecoveryChunk);
    }

    let data_shards = usize::try_from(plan.data_shards).map_err(|_| Error::PlanOverflow)?;
    let groups = recovery_groups(plan)?;
    let by_group = group_records(&found, plan, 0)?;

    let mut patches: Vec<(std::ops::Range<usize>, Vec<u8>)> = Vec::new();
    for (group, rows) in groups.iter().zip(&by_group) {
        let Some(reference) = rows.first() else {
            // No surviving parity for this group, so nothing here can repair
            // it. The caller's own verification is what reports the file still
            // broken.
            continue;
        };
        if reference.data_shard_states.len() != data_shards {
            return Err(Error::BadRecoveryChunk);
        }
        // Every record of one group carries the same table. Disagreement is an
        // inconsistent set rather than a damaged one, and repairing on either
        // table would be a guess.
        if rows
            .iter()
            .any(|row| row.data_shard_states != reference.data_shard_states)
        {
            return Err(Error::BadRecoveryChunk);
        }
        // The GF16 kernel walks two-byte symbols, so an odd shard length would
        // read one past the end. Group lengths come from an even `group_count`
        // capped at 64 KiB, so this only fires on a forged plan.
        let shard_len = usize::try_from(group.len).map_err(|_| Error::PlanOverflow)?;
        if !shard_len.is_multiple_of(2) {
            return Err(Error::OddShardSize);
        }

        let mut ranges = Vec::with_capacity(data_shards);
        for shard in 0..data_shards {
            ranges.push(group_shard_range(plan, *group, shard, protected)?);
        }
        let mut damaged = Vec::new();
        for (index, range) in ranges.iter().enumerate() {
            let state = if range.is_empty() {
                0
            } else {
                let shard = read_range(range.clone())?;
                if shard.len() != range.len() {
                    return Err(Error::ShardSizeMismatch);
                }
                crc64_rar_state(&shard)
            };
            if state != reference.data_shard_states[index] {
                damaged.push(index);
            }
        }
        if damaged.is_empty() {
            continue;
        }
        if damaged.len() > rows.len() {
            return Err(Error::TooManyDamagedShards);
        }

        let recovery_rows: Vec<_> = rows[..damaged.len()]
            .iter()
            .map(|row| (row.shard_index, row.parity.as_slice()))
            .collect();
        if recovery_rows
            .iter()
            .any(|(_, parity)| parity.len() != shard_len)
        {
            return Err(Error::ShardSizeMismatch);
        }
        let repaired = solve_damaged_group_shards(
            plan,
            &ranges,
            shard_len,
            &damaged,
            &recovery_rows,
            &mut read_range,
        )?;
        for (&index, data) in damaged.iter().zip(repaired) {
            if ranges[index].is_empty() {
                continue;
            }
            patches.push((ranges[index].clone(), data));
        }
    }

    // Groups are walked outermost, so the patches come out shard-minor within
    // each group rather than in file order. Sorting is what keeps the caller's
    // single forward pass valid; the ranges are disjoint slices of the prefix,
    // so the order is total.
    patches.sort_by_key(|(range, _)| range.start);
    Ok(patches)
}

/// Solves one group's damaged shards from that group's parity rows, reading
/// the surviving shards through `read_range` rather than holding them.
///
/// `ranges` is every data shard's slice of this group, `shard_len` the group's
/// padded shard length. Returns one buffer per entry of `damaged`, trimmed to
/// the real (unpadded) bytes of that shard's range.
fn solve_damaged_group_shards<F>(
    plan: InlineRecoveryPlan,
    ranges: &[std::ops::Range<usize>],
    shard_len: usize,
    damaged: &[usize],
    recovery_rows: &[(usize, &[u8])],
    read_range: &mut F,
) -> Result<Vec<Vec<u8>>>
where
    F: FnMut(std::ops::Range<usize>) -> Result<Vec<u8>>,
{
    // Defence in depth: `parse_inline_recovery_chunk` refuses these counts
    // before a plan exists, but the whole encoder grid below is sized from
    // them and this kernel serves every in-memory repair entry point, so it
    // refuses on its own account rather than trusting its callers (the same
    // lesson `recover_damaged_shards` already learned).
    if ranges.len() > MAX_RECONSTRUCTION_SHARDS
        || plan.recovery_shards > MAX_RECONSTRUCTION_SHARDS as u64
    {
        return Err(Error::ReconstructionTooLarge);
    }
    let matrix = make_encoder_matrix(ranges.len(), plan.recovery_shards as usize)?;
    let equations: Vec<Vec<u16>> = recovery_rows
        .iter()
        .map(|&(row_index, _)| {
            damaged
                .iter()
                .map(|&data_index| matrix[row_index][data_index])
                .collect()
        })
        .collect();
    let gf = shared_gf16();
    let inverse = invert_linear_system_matrix(gf, &equations)?;
    let word_count = shard_len / 2;
    let mut rhs_by_row = recovery_rows
        .iter()
        .map(|(_, parity)| {
            parity
                .chunks_exact(2)
                .map(|word| u16::from_le_bytes([word[0], word[1]]))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let damaged_lookup = damaged_lookup(ranges.len(), damaged)?;

    for (data_index, range) in ranges.iter().enumerate() {
        if damaged_lookup[data_index] {
            continue;
        }
        let shard = read_padded_prefix_shard(range.clone(), shard_len, read_range)?;
        for (row_index, rhs) in rhs_by_row.iter_mut().enumerate() {
            let coeff = matrix[recovery_rows[row_index].0][data_index];
            if coeff == 0 {
                continue;
            }
            for (word_index, word) in shard.chunks_exact(2).enumerate() {
                let data_symbol = u16::from_le_bytes([word[0], word[1]]);
                rhs[word_index] ^= gf.mul(coeff, data_symbol);
            }
        }
    }

    let mut repaired = damaged
        .iter()
        .map(|&index| vec![0; ranges[index].len()])
        .collect::<Vec<_>>();
    for word_index in 0..word_count {
        let rhs = rhs_by_row
            .iter()
            .map(|row| row[word_index])
            .collect::<Vec<_>>();
        let solved = apply_inverse_matrix(gf, &inverse, &rhs)?;
        for (output, &symbol) in repaired.iter_mut().zip(&solved) {
            let byte_offset = word_index * 2;
            if byte_offset < output.len() {
                let bytes = symbol.to_le_bytes();
                let take = (output.len() - byte_offset).min(2);
                output[byte_offset..byte_offset + take].copy_from_slice(&bytes[..take]);
            }
        }
    }
    Ok(repaired)
}

fn damaged_lookup(data_count: usize, damaged: &[usize]) -> Result<Vec<bool>> {
    let mut lookup = vec![false; data_count];
    for &index in damaged {
        if index >= data_count {
            return Err(Error::TooManyDamagedShards);
        }
        lookup[index] = true;
    }
    Ok(lookup)
}

fn read_padded_prefix_shard<F>(
    range: std::ops::Range<usize>,
    shard_len: usize,
    read_range: &mut F,
) -> Result<Vec<u8>>
where
    F: FnMut(std::ops::Range<usize>) -> Result<Vec<u8>>,
{
    let mut shard = vec![0; shard_len];
    let bytes = read_range(range)?;
    if bytes.len() > shard_len {
        return Err(Error::ShardSizeMismatch);
    }
    shard[..bytes.len()].copy_from_slice(&bytes);
    Ok(shard)
}

pub fn repair_inline_recovery_archive(input: &[u8]) -> Result<Vec<u8>> {
    let chunks = find_inline_recovery_chunks(input)?;
    let first = chunks.first().ok_or(Error::BadRecoveryChunk)?;
    let protected_size =
        usize::try_from(first.chunk.protected_size).map_err(|_| Error::PlanOverflow)?;
    if protected_size > input.len() {
        return Err(Error::BadRecoveryChunk);
    }
    // The chunks go straight to the repair with the offsets they were found
    // at. Copying them into a packed buffer first would close the gaps left
    // by any record that failed its CRC, and record position is what decides
    // which group a record belongs to - a compacted buffer would silently
    // shift survivors into the wrong group.
    // Whole-archive offsets: the recovery area sits after the protected
    // prefix, which is the floor that resolves an ambiguous base.
    let repaired_prefix =
        repair_prefix_with_chunks(&input[..protected_size], &chunks, protected_size as u64)?;
    if repaired_prefix == input[..protected_size] {
        return Ok(input.to_vec());
    }
    let mut repaired = input.to_vec();
    repaired[..protected_size].copy_from_slice(&repaired_prefix);
    Ok(repaired)
}

fn find_inline_recovery_chunks(input: &[u8]) -> Result<Vec<FoundInlineRecoveryChunk>> {
    // Budget on total bytes CRC64'd, for the same reason nzbkit's PAR2 packet
    // scanner does: a rejected candidate resumes at start + 1, and validating
    // a candidate hashes everything from its marker to its declared end. So
    // `{RB}` cells sprinkled every few bytes, each declaring a record reaching
    // near EOF, re-hash almost the same span once per byte - O(n^2), and this
    // CRC64 is the bitwise one at 8 rounds per byte. A 16 MiB damaged volume
    // becomes terabytes of hashing, i.e. an unkillable job, from a file that
    // arrived straight off the wire.
    //
    // A legitimate set hashes each record exactly once and sums to about one
    // pass over the input, so 4x leaves ample headroom.
    let budget = (input.len() as u64).saturating_mul(4).max(16 * 1024 * 1024);
    let mut hashed: u64 = 0;
    let mut chunks = Vec::new();
    let mut offset = 0usize;
    while let Some(relative) = find_recovery_marker(&input[offset..]) {
        let start = offset + relative;
        if hashed > budget {
            // Hostile framing, not a real (even badly damaged) archive. Stop
            // with whatever verified so far; the caller then reports an
            // unrepairable volume instead of burning hours.
            break;
        }
        if let Ok(chunk) = parse_inline_recovery_chunk(&input[start..], &mut hashed) {
            // Stride by THIS RECORD, not by the shard's whole span. Striding
            // by the span skipped every record of every group after the
            // first, so a multi-group set was found one-group-deep and then
            // rejected for not adding up.
            let record_size = usize::try_from(chunk.record_size).map_err(|_| Error::PlanOverflow)?;
            if record_size > 0 && input.len().saturating_sub(start) >= record_size {
                chunks.push(FoundInlineRecoveryChunk {
                    offset: start,
                    chunk,
                });
                offset = start + record_size;
                continue;
            }
        }
        offset = start + 1;
    }
    if chunks.is_empty() {
        return Err(Error::BadRecoveryChunk);
    }
    Ok(chunks)
}

fn find_recovery_marker(input: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    while offset + 4 <= input.len() {
        let relative = input[offset..].iter().position(|&byte| byte == b'{')?;
        offset += relative;
        if input.get(offset..offset + 4) == Some(b"{RB}") {
            return Some(offset);
        }
        offset += 1;
    }
    None
}

/// Copies one found inline recovery record out of `input` verbatim.
///
/// NO CALLER TODAY, in any build or feature set. Left in place rather
/// than deleted on a CI-only pass (9 Sep 2026): it is the only statement
/// in this module of how a found chunk maps back to its bytes, and
/// removing library code is the fork owner's call, not a lint fix's.
/// If it is still unreferenced at the next re-vendor, delete it.
#[allow(dead_code)]
fn append_inline_recovery_chunk(
    input: &[u8],
    found: &FoundInlineRecoveryChunk,
    out: &mut Vec<u8>,
) -> Result<()> {
    let record_size =
        usize::try_from(found.chunk.record_size).map_err(|_| Error::PlanOverflow)?;
    let start = found.offset;
    let end = start.checked_add(record_size).ok_or(Error::PlanOverflow)?;
    out.extend_from_slice(input.get(start..end).ok_or(Error::BadRecoveryChunk)?);
    Ok(())
}

/// Rebuild every data shard, filling `None` slots from the recovery rows.
///
/// The whole grid is held in memory, so the slot count and the total byte size
/// are checked against `MAX_RECONSTRUCTION_SHARDS` and
/// `MAX_RECONSTRUCTION_BYTES` - and the missing slots against the number of
/// distinct recovery rows - before anything is allocated. Callers pass counts
/// straight out of an attacker-supplied header, so a grid that cannot be
/// afforded, or cannot be repaired, must be refused rather than reserved.
pub fn reconstruct_data_shards(
    data_shards: &[Option<&[u8]>],
    recovery_shards: &[(usize, &[u8])],
) -> Result<Vec<Vec<u8>>> {
    if data_shards.is_empty() {
        return Err(Error::TooManyShards);
    }
    let shard_len = recovery_shards
        .first()
        .map(|(_, shard)| shard.len())
        .or_else(|| data_shards.iter().flatten().map(|shard| shard.len()).max())
        .ok_or(Error::TooManyDamagedShards)?;
    if !shard_len.is_multiple_of(2) {
        return Err(Error::OddShardSize);
    }
    if recovery_shards
        .iter()
        .any(|(_, shard)| shard.len() != shard_len)
    {
        return Err(Error::ShardSizeMismatch);
    }

    // Everything below is sized from a *declared* slot count, so the
    // declaration has to be both affordable and useful before the first buffer
    // is reserved. The row bound matters as much as the slot bound: the encoder
    // matrix is (highest row + 1) x slots, so a single volume numbered near the
    // u16 ceiling sizes an allocation of its own.
    if data_shards.len() > MAX_RECONSTRUCTION_SHARDS
        || recovery_shards
            .iter()
            .any(|(row, _)| *row >= MAX_RECONSTRUCTION_SHARDS)
    {
        return Err(Error::ReconstructionTooLarge);
    }
    let total_bytes = (data_shards.len() as u64)
        .checked_mul(shard_len as u64)
        .ok_or(Error::PlanOverflow)?;
    if total_bytes > MAX_RECONSTRUCTION_BYTES {
        return Err(Error::ReconstructionTooLarge);
    }

    // A missing slot is only recoverable from an independent recovery row, so
    // more missing slots than distinct rows cannot be repaired however much is
    // allocated for the attempt - and the allocation is what a hostile volume
    // is really asking for. Duplicate rows restate one equation, so they add no
    // repair capacity and are dropped rather than counted.
    let mut seen_rows = std::collections::HashSet::with_capacity(recovery_shards.len());
    let distinct_rows: Vec<(usize, &[u8])> = recovery_shards
        .iter()
        .copied()
        .filter(|(row, _)| seen_rows.insert(*row))
        .collect();
    let missing_count = data_shards.iter().filter(|shard| shard.is_none()).count();
    if missing_count > distinct_rows.len() {
        return Err(Error::TooManyDamagedShards);
    }

    let mut out = Vec::with_capacity(data_shards.len());
    let mut missing = Vec::with_capacity(missing_count);
    for (index, shard) in data_shards.iter().enumerate() {
        let mut padded = vec![0; shard_len];
        if let Some(shard) = shard {
            if shard.len() > shard_len {
                return Err(Error::ShardSizeMismatch);
            }
            padded[..shard.len()].copy_from_slice(shard);
        } else {
            missing.push(index);
        }
        out.push(padded);
    }
    if missing.is_empty() {
        return Ok(out);
    }
    recover_damaged_shards(&mut out, &missing, &distinct_rows[..missing.len()])?;
    Ok(out)
}

/// `hashed` accumulates the bytes this scan has CRC64'd, so the caller can
/// stop a hostile file from driving quadratic hashing (see
/// `find_inline_recovery_chunks`).
fn parse_inline_recovery_chunk(input: &[u8], hashed: &mut u64) -> Result<InlineRecoveryChunk> {
    if input.len() < 0x48 || &input[..4] != b"{RB}" {
        return Err(Error::BadRecoveryChunk);
    }
    let total_size = read_u32(input, 0x0c)? as u64;
    let header_size = read_u32(input, 0x10)? as u64;
    if header_size < RAR5_RECOVERY_CHUNK_FIXED_HEADER_SIZE || header_size > total_size {
        return Err(Error::BadRecoveryChunk);
    }
    let total_size_usize = usize::try_from(total_size).map_err(|_| Error::PlanOverflow)?;
    let header_size_usize = usize::try_from(header_size).map_err(|_| Error::PlanOverflow)?;
    if input.len() < total_size_usize {
        return Err(Error::BadRecoveryChunk);
    }
    let expected_crc = read_u64(input, 0x04)?;
    *hashed = hashed.saturating_add((total_size_usize - 0x0c) as u64);
    // Same sum the caller's anti-quadratic budget bounds, charged where it
    // is incurred so a test can assert the budget instead of a stopwatch.
    crate::recovery::workgauge::charge_scanned_bytes((total_size_usize - 0x0c) as u64);
    let actual_crc = crc64_xz(&input[0x0c..total_size_usize]);
    if actual_crc != expected_crc {
        return Err(Error::BadRecoveryChunk);
    }
    if input[0x14] != 1 || input[0x15] != 1 {
        return Err(Error::BadRecoveryChunk);
    }

    let protected_size = read_u64(input, 0x22)?;
    let group_count = read_u64(input, 0x2a)?;
    let shard_size = read_u64(input, 0x32)?;
    let data_shards = u16::from_le_bytes(input[0x3a..0x3c].try_into().unwrap()) as u64;
    let recovery_shards = u16::from_le_bytes(input[0x3c..0x3e].try_into().unwrap()) as u64;
    let shard_index = u16::from_le_bytes(input[0x3e..0x40].try_into().unwrap()) as usize;
    let plan = InlineRecoveryPlan {
        data_shards,
        recovery_shards,
        group_count,
        header_size,
        shard_size,
    };
    if shard_index >= recovery_shards as usize
        || header_size_usize != 0x48 + data_shards as usize * 8
        || total_size_usize < header_size_usize
    {
        return Err(Error::BadRecoveryChunk);
    }
    // Shard counts past the reconstruction cap describe a grid no plan can
    // ever act on, so the record dies here at parse time - the same rule the
    // streaming scanner's `read_chunk_at` applies. Real WinRAR writes at most
    // 200 data shards; only a crafted record asks for more, and letting one
    // through meant `solve_damaged_group_shards` sized a multi-GiB encoder
    // matrix from a ~262 KB file on the in-memory repair path.
    if data_shards > MAX_RECONSTRUCTION_SHARDS as u64
        || recovery_shards > MAX_RECONSTRUCTION_SHARDS as u64
    {
        return Err(Error::BadRecoveryChunk);
    }

    // One slot per DECLARED data shard, so the shard-count refusal above
    // has to come first. That ordering is what
    // `rar5_inline_parse_rejects_a_wire_scale_grid` asserts, by requiring
    // this charge to be zero on a refused record.
    crate::recovery::workgauge::charge_sized_cells(data_shards);
    let mut data_shard_states = Vec::with_capacity(data_shards as usize);
    let mut pos = 0x40;
    for _ in 0..data_shards {
        data_shard_states.push(read_u64(input, pos)?);
        pos += 8;
    }
    let _final_state = read_u64(input, pos)?;
    let parity = input[header_size_usize..total_size_usize].to_vec();
    // Everything above proves the record is self-consistent; this proves the
    // PLAN it declares is one we can afford to act on. `split_prefix_shards`
    // allocates data_shards * group_count bytes, and both fields come off the
    // wire - data_shards is a u16 and group_count only had to match this
    // record's own parity length, so a ~16 MiB crafted volume can ask for
    // ~1 TB. Rust's allocation failure is an abort, so that is the whole
    // daemon, reached by downloading a file.
    //
    // A real plan (see `plan_inline_recovery`) sets
    // group_count = ceil(protected/data_shards) rounded up to even, whose
    // capacity is therefore always inside protected_size + 2*data_shards.
    // Holding the record to its own format's arithmetic ties capacity to
    // protected_size - but NOT to any length this parser holds, because
    // protected_size is itself a wire field. The two callers that own a
    // buffer are where that bound lands: `repair_inline_recovery_archive`
    // refuses protected_size > input.len(), and the prefix entry points
    // require it to equal the prefix they were handed. So nothing here may
    // size an allocation from these fields, which is why
    // `shard_record_span` below is pure arithmetic.
    //
    // The even-group_count half also closes the GF16 indexing hole: the
    // recovery kernel walks 2-byte symbols, so an odd shard length reads one
    // past the end. `repair_inline_recovery_prefix_shards` checked for that,
    // but `repair_inline_recovery_archive` (the raw-scan path a damaged
    // download actually takes) went through `repair_inline_recovery_prefix`,
    // which did not - an odd group_count there was a panic.
    if data_shards == 0 || group_count == 0 || !group_count.is_multiple_of(2) {
        return Err(Error::BadRecoveryChunk);
    }
    let capacity = data_shards
        .checked_mul(group_count)
        .ok_or(Error::PlanOverflow)?;
    let max_capacity = protected_size
        .checked_add(data_shards.saturating_mul(2))
        .ok_or(Error::PlanOverflow)?;
    if capacity < protected_size || capacity > max_capacity {
        return Err(Error::BadRecoveryChunk);
    }

    // This record holds one group's parity, not the whole row: the row is
    // `group_count` bytes and a record stores at most 64 KiB of it. What ties
    // the record to the layout is the declared `shard_size`, which must span
    // exactly one header per group plus the whole row - so a record cannot
    // claim a group geometry the rest of the set does not share.
    //
    // The parity length itself is checked against the specific group the
    // record lands in (`group_records`), which needs its file offset and so
    // cannot happen here. Bounding it now keeps a crafted header from
    // declaring a record larger than any group could ever be.
    let parity_len = parity.len() as u64;
    if parity_len == 0
        || parity_len > RAR5_RECOVERY_PARITY_PER_RECORD_MAX
        || parity_len > group_count
        || shard_size != shard_record_span(plan)?
    {
        return Err(Error::BadRecoveryChunk);
    }

    Ok(InlineRecoveryChunk {
        plan,
        record_size: total_size,
        protected_size,
        shard_index,
        data_shard_states,
        parity,
    })
}

fn recover_damaged_shards(
    data_shards: &mut [Vec<u8>],
    damaged: &[usize],
    recovery_shards: &[(usize, &[u8])],
) -> Result<()> {
    // Defence in depth for the GF16 symbol walk below, which reads
    // parity[w], parity[w + 1] and shard[w], shard[w + 1] for even w. Every
    // caller is supposed to have validated the plan, but one of them did not
    // and a malformed download turned into a panic, so the kernel now refuses
    // rather than trusting its callers.
    let shard_len = data_shards.first().ok_or(Error::TooManyShards)?.len();
    if shard_len == 0 || !shard_len.is_multiple_of(2) {
        return Err(Error::OddShardSize);
    }
    if data_shards.iter().any(|shard| shard.len() != shard_len)
        || recovery_shards
            .iter()
            .any(|(_, parity)| parity.len() < shard_len)
    {
        return Err(Error::ShardSizeMismatch);
    }

    let data_count = data_shards.len();
    let mut damaged_lookup = vec![false; data_count];
    for &data_index in damaged {
        if data_index >= data_count {
            return Err(Error::TooManyDamagedShards);
        }
        damaged_lookup[data_index] = true;
    }

    let recovery_count = recovery_shards
        .iter()
        .map(|(row, _)| row + 1)
        .max()
        .ok_or(Error::TooManyDamagedShards)?;
    let matrix = make_encoder_matrix(data_count, recovery_count)?;
    let gf = shared_gf16();
    let equations: Vec<Vec<u16>> = recovery_shards
        .iter()
        .map(|&(row_index, _)| {
            damaged
                .iter()
                .map(|&data_index| matrix[row_index][data_index])
                .collect()
        })
        .collect();
    let inverse = invert_linear_system_matrix(gf, &equations)?;

    // The per-word solve is linear in the codeword, so it collapses to one
    // fixed coefficient per (rebuilt shard, surviving source):
    //
    //   rebuilt_i = XOR_j inverse[i][j] * parity_j
    //             ^ XOR_k (XOR_j inverse[i][j] * matrix[row_j][k]) * shard_k
    //
    // which turns the kernel from two heap allocations and a strided
    // column-major walk per 2-byte symbol into a table-driven row-major fold
    // (the same shape `recovery/rar3.rs` uses, lifted to GF(2^16)).
    let sources: Vec<&[u8]> = recovery_shards
        .iter()
        .map(|&(_, parity)| &parity[..shard_len])
        .chain(
            data_shards
                .iter()
                .enumerate()
                .filter(|&(data_index, _)| !damaged_lookup[data_index])
                .map(|(_, shard)| shard.as_slice()),
        )
        .collect();
    let intact: Vec<usize> = (0..data_count)
        .filter(|&data_index| !damaged_lookup[data_index])
        .collect();

    let mut rebuilt = vec![vec![0u8; shard_len]; damaged.len()];
    for (inverse_row, rebuilt_row) in inverse.iter().zip(rebuilt.iter_mut()) {
        // Combined coefficient per source, tables built per output row so the
        // resident table set stays bounded by the source count, not the grid.
        let tables: Vec<Option<Gf16MulTable>> = sources
            .iter()
            .enumerate()
            .map(|(slot, _)| {
                let coefficient = if slot < recovery_shards.len() {
                    inverse_row[slot]
                } else {
                    let data_index = intact[slot - recovery_shards.len()];
                    recovery_shards
                        .iter()
                        .zip(inverse_row)
                        .fold(0u16, |sum, (&(row_index, _), &weight)| {
                            sum ^ gf.mul(weight, matrix[row_index][data_index])
                        })
                };
                (coefficient != 0).then(|| Gf16MulTable::new(coefficient))
            })
            .collect();

        let fold_chunk = |destination: &mut [u8], start: usize| {
            for (source, table) in sources.iter().zip(&tables) {
                let Some(table) = table else {
                    continue;
                };
                table.fold_into(destination, &source[start..start + destination.len()]);
            }
        };

        #[cfg(feature = "parallel")]
        if whole_grid_fold_on_team(shard_len, tables.iter().flatten().count()) {
            use rayon::prelude::*;
            rebuilt_row
                .par_chunks_mut(RECOVER_FOLD_CHUNK)
                .enumerate()
                .for_each(|(index, destination)| {
                    fold_chunk(destination, index * RECOVER_FOLD_CHUNK);
                });
            continue;
        }
        for (index, destination) in rebuilt_row.chunks_mut(RECOVER_FOLD_CHUNK).enumerate() {
            fold_chunk(destination, index * RECOVER_FOLD_CHUNK);
        }
    }

    for (&data_index, rebuilt_row) in damaged.iter().zip(rebuilt) {
        data_shards[data_index] = rebuilt_row;
    }
    Ok(())
}

/// Threads a repair fold assumes its rayon team would spread over.
///
/// `available_parallelism`, NOT `rayon::current_num_threads`, which BUILDS
/// the global pool on first call: asking that question on a fold the gate is
/// about to run serially would pay the very cost the gate exists to avoid.
/// rarfast sizes its own pool from the same call, so the two agree unless a
/// host narrows the pool by hand. Cached: the answer costs a syscall.
#[cfg(feature = "parallel")]
pub(crate) fn fold_team_threads() -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CACHED: AtomicUsize = AtomicUsize::new(0);

    #[cfg(test)]
    {
        let forced = fold_team_threads_override().load(Ordering::Relaxed);
        if forced != 0 {
            return forced;
        }
    }
    let cached = CACHED.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    CACHED.store(threads, Ordering::Relaxed);
    threads
}

/// The one cell `with_fold_team_threads` writes and `fold_team_threads`
/// reads. A `static` declared inside each of them would be a SEPARATE cell,
/// so the override would write one and the gate read another: one function
/// owns it, both go through here. 0 means "ask the host".
#[cfg(all(test, feature = "parallel"))]
fn fold_team_threads_override() -> &'static std::sync::atomic::AtomicUsize {
    use std::sync::atomic::AtomicUsize;
    static OVERRIDE: AtomicUsize = AtomicUsize::new(0);
    &OVERRIDE
}

/// Runs `body` with the fold gates believing the host has `threads` threads,
/// so a test can reach BOTH arms of a gate on any box. Serialised against
/// itself; the gates only choose an arm, never a result, so a concurrent
/// test reading the forced width is unaffected in what it computes.
#[cfg(all(test, feature = "parallel"))]
pub(crate) fn with_fold_team_threads<T>(threads: usize, body: impl FnOnce() -> T) -> T {
    use std::sync::atomic::Ordering;
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    fold_team_threads_override().store(threads, Ordering::Relaxed);
    let out = body();
    fold_team_threads_override().store(0, Ordering::Relaxed);
    out
}

/// Fold work - destination bytes times the sources folded into them - below
/// which one rebuilt row of the whole-grid repair stays on the calling
/// thread, for a host of `threads` threads.
///
/// The team is paid for ONCE PER ROW here, so the work has to cover one
/// dispatch across the whole pool. Measured 15 Sep 2026, serial build against
/// parallel, cold process and warm pool. On an M1 Ultra (20 threads) 8 MiB
/// of work was 0.97-1.10x the serial time, 12 MiB 0.87-0.96x and 64 MiB
/// 0.63-0.68x; on an M3 Ultra (32 threads) the same 12 MiB was a LOSS at
/// 1.01-1.23x, 24 MiB 0.93-0.97x and 32 MiB 0.72-0.85x. So the threshold is
/// work PER THREAD, not a byte count: 1 MiB a thread wins on both (20
/// threads 0.87x at 20 MiB, 32 threads 0.72-0.85x at 32 MiB), floored at the
/// 12 MiB the 20-thread box measured so a small host keeps a real floor.
/// See the host repo's `research/RARFAST-BENCH-2026-09-14.md` section 14
/// (nzbfast-local change, 15 Sep 2026; see VENDORING.md).
#[cfg(feature = "parallel")]
fn whole_grid_team_min_work_for(threads: usize) -> usize {
    const FLOOR: usize = 12 << 20;
    const PER_THREAD: usize = 1 << 20;
    FLOOR.max(threads.saturating_mul(PER_THREAD))
}

/// Whether one rebuilt row of `shard_len` bytes, folded from `sources` live
/// tables, is enough work to repay a rayon team on this host.
#[cfg(feature = "parallel")]
fn whole_grid_fold_on_team(shard_len: usize, sources: usize) -> bool {
    shard_len.saturating_mul(sources) >= whole_grid_team_min_work_for(fold_team_threads())
}

/// Source-window bytes below which the striped repair folds a window into a
/// rebuilt row on the calling thread, for a host of `threads` threads.
///
/// This fold dispatches once per (source, damaged row) per stripe, so its
/// team is woken and parked once per SOURCE - a 17-volume set is 17
/// dispatches a stripe - and it pays per WINDOW, never per repair. Measured
/// 15 Sep 2026, serial build against parallel, cold process and warm pool.
/// On an M1 Ultra (20 threads) a 1 MiB window was 2.0-2.6x the serial time,
/// 4 MiB (a one-volume repair of 4 MiB volumes, rarfast `rc`'s case)
/// 1.14-1.23x, 8 MiB 1.02-1.10x, 12 MiB 0.91-0.94x and 64 MiB 0.55-0.66x;
/// on an M3 Ultra (32 threads) every one of those was worse - 16 MiB still
/// 1.30-1.34x, 24 MiB 1.14-1.15x, 32 MiB 0.96x, 64 MiB 0.72-0.81x - and a
/// 16 MiB window cost 12% END TO END in `rarfast rc`, which is the defect
/// this gate's first form shipped. Coarser tasks (1 and 4 MiB) only brought
/// small windows back to even, never ahead. So: 2 MiB of window a thread,
/// which wins on both (20 threads 0.64-0.69x, 32 threads 0.72-0.81x),
/// floored at the 12 MiB the 20-thread box measured.
///
/// `rarfast rc` cannot reach this: `REV_REBUILD_BUDGET` is 64 MiB and a
/// one-volume repair divides it three ways, so its stripe caps near 21 MiB
/// and the fold stays serial on any host of 11 threads or more - which is
/// what every end-to-end measurement of `rc` says it should do. nzbfast's
/// `repair_cap()` reaches 512 MiB, so a daemon-side repair still gets the
/// team. See the host repo's `research/RARFAST-BENCH-2026-09-14.md` section
/// 14 (nzbfast-local change, 15 Sep 2026; see VENDORING.md).
#[cfg(feature = "parallel")]
fn striped_team_min_window_for(threads: usize) -> usize {
    const FLOOR: usize = 12 << 20;
    const PER_THREAD: usize = 2 << 20;
    FLOOR.max(threads.saturating_mul(PER_THREAD))
}

/// Probe-only override of the striped fold's gate, in BYTES, read once from
/// `RARS_STRIPED_FOLD_MIN_WINDOW`.
///
/// Behind a NON-DEFAULT feature and absent from every shipped build: the
/// gate below cannot be answered from outside the crate, because the gate is
/// precisely what stops the team starting, so a measurement of "would the
/// team win at a window the gate refuses?" has to be able to move it. `0`
/// forces the team ON at every window and a value past any window forces it
/// OFF, so ONE binary serves both arms of an A/B at the SAME memory budget -
/// which the budget-driven arm pair of
/// `research/NZBFAST-REPAIR-SCAN-THREADING-2026-09-16.md` section 7.4 could
/// not do, and its section 7.8 lists as a limit. Unset leaves the shipped
/// rule untouched.
///
/// Cached, because this is read inside the fold's own inner loop and a
/// `getenv` there would be the thing being measured.
#[cfg(all(feature = "parallel", feature = "fold-team-probe"))]
fn striped_team_min_window_probe() -> Option<usize> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // `usize::MAX` is "not looked up yet"; `usize::MAX - 1` is "looked up,
    // unset". A window can never reach either, so no real threshold collides.
    const UNREAD: usize = usize::MAX;
    const ABSENT: usize = usize::MAX - 1;
    static CACHED: AtomicUsize = AtomicUsize::new(UNREAD);

    let cached = CACHED.load(Ordering::Relaxed);
    if cached == ABSENT {
        return None;
    }
    if cached != UNREAD {
        return Some(cached);
    }
    let read = std::env::var("RARS_STRIPED_FOLD_MIN_WINDOW")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok());
    CACHED.store(read.unwrap_or(ABSENT), Ordering::Relaxed);
    read
}

/// Probe-only: the fold's task length, so a bench can bound the team's WIDTH
/// rather than only its existence.
///
/// `RARS_STRIPED_FOLD_TEAM_WIDTH=N` cuts the window into at most `N` pieces
/// instead of fixed `RECOVER_FOLD_CHUNK` ones, which caps the concurrency at
/// `N` with no second pool and no change to the process's shared rayon pool -
/// the implementation route
/// `research/NZBFAST-REPAIR-FOLD-GATE-SMALL-VOLUME-2026-09-16.md` section 8
/// recommends costing. Its section 6 measured the same axis through
/// `RAYON_NUM_THREADS`, which narrows the WHOLE pool and so is a proxy; this
/// is the thing itself, and section 9 lists the difference as a limit.
///
/// Even, because a chunk start off a 2-byte symbol boundary would corrupt the
/// fold - the same constraint `RECOVER_FOLD_CHUNK` satisfies by being 64 KiB.
#[cfg(all(feature = "parallel", feature = "fold-team-probe"))]
fn striped_fold_chunk_len(window: usize) -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const UNREAD: usize = usize::MAX;
    const ABSENT: usize = usize::MAX - 1;
    static CACHED: AtomicUsize = AtomicUsize::new(UNREAD);

    let mut width = CACHED.load(Ordering::Relaxed);
    if width == UNREAD {
        width = std::env::var("RARS_STRIPED_FOLD_TEAM_WIDTH")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&w| w > 0)
            .unwrap_or(ABSENT);
        CACHED.store(width, Ordering::Relaxed);
    }
    if width == ABSENT {
        return RECOVER_FOLD_CHUNK;
    }
    // Ceiling division, so `width` pieces cover the window, then rounded UP to
    // an even length. Never below 2, and never past the window itself.
    let per = window.div_ceil(width).max(2);
    let per = per.next_multiple_of(2);
    per.min(window.max(2))
}

/// The fold's task length. Fixed at `RECOVER_FOLD_CHUNK` in every shipped
/// build; only the probe feature can move it.
#[cfg(feature = "parallel")]
fn striped_fold_chunk(window: usize) -> usize {
    #[cfg(feature = "fold-team-probe")]
    return striped_fold_chunk_len(window);
    #[cfg(not(feature = "fold-team-probe"))]
    {
        let _ = window;
        RECOVER_FOLD_CHUNK
    }
}

/// Whether folding one `window` of bytes into a rebuilt row is enough work
/// to repay a rayon team on this host.
#[cfg(feature = "parallel")]
fn striped_fold_on_team(window: usize) -> bool {
    #[cfg(feature = "fold-team-probe")]
    if let Some(forced) = striped_team_min_window_probe() {
        return window >= forced;
    }
    window >= striped_team_min_window_for(fold_team_threads())
}

/// Whether the streamed record's fold runs its pieces on the pool. Read
/// only inside `fold_symbols`'s `parallel`-gated arm.
#[cfg(feature = "parallel")]
const STREAMED_FOLD_PARALLEL: bool = true;

/// Whether a striped repair reads its sources on the calling thread while a
/// second thread folds them (see `overlapped_stripe_loop`).
///
/// The whole cost of the split is one thread spawn per repair - tens of
/// microseconds - plus one channel send and one receive per source window.
/// There is no barrier and no pool, so nothing here scales with the host's
/// thread count, and the only question is whether the repair is big enough
/// for a spawn to disappear into. A repair that folds less than this reads
/// its sources in line, exactly as before: the unit tests' toy stripes, an
/// inline-recovery prefix of a few hundred KiB, and anything else where the
/// whole job is shorter than the thread that would serve it.
///
/// 4 MiB of total window is about 600 microseconds of fold at the 6.8 GB/s
/// section 16 measured in `rc`, which is an order past the spawn. `rc` itself
/// is far above it in every shape the round measured: 272 MiB on the 256 MiB
/// sets, 68 MiB on the 64 MiB one.
fn read_fold_overlap(stripe_len: usize, sources: usize) -> bool {
    const MIN_TOTAL_WINDOW: usize = 4 << 20;
    #[cfg(test)]
    match read_fold_overlap_override().load(std::sync::atomic::Ordering::Relaxed) {
        1 => return true,
        2 => return false,
        _ => {}
    }
    stripe_len.saturating_mul(sources) >= MIN_TOTAL_WINDOW
}

/// The one cell `with_read_fold_overlap` writes and `read_fold_overlap`
/// reads - the same single-cell rule as `fold_team_threads_override`, for the
/// same reason: a `static` inside each would be two cells. 0 asks the size,
/// 1 forces the overlapped arm, 2 forces the serial one.
#[cfg(test)]
fn read_fold_overlap_override() -> &'static std::sync::atomic::AtomicUsize {
    use std::sync::atomic::AtomicUsize;
    static OVERRIDE: AtomicUsize = AtomicUsize::new(0);
    &OVERRIDE
}

/// The window length at which the overlapped arm's fold worker panics, 0 for
/// never - the one way a test can kill that thread mid-repair, which no input
/// can. A LENGTH rather than a flag so a concurrent test folding any other
/// window is untouched.
#[cfg(test)]
fn fold_worker_panics_override() -> &'static std::sync::atomic::AtomicUsize {
    use std::sync::atomic::AtomicUsize;
    static PANICS_AT: AtomicUsize = AtomicUsize::new(0);
    &PANICS_AT
}

/// Runs `body` with the read/fold split forced on or off, so a test reaches
/// BOTH arms without building a repair large enough to clear the gate - which
/// no unit test can afford. Serialised against itself; the gate chooses an
/// arm and never a result, so what a concurrent test computes is unaffected.
#[cfg(test)]
pub(crate) fn with_read_fold_overlap<T>(on: bool, body: impl FnOnce() -> T) -> T {
    use std::sync::atomic::Ordering;
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    read_fold_overlap_override().store(if on { 1 } else { 2 }, Ordering::Relaxed);
    let out = body();
    read_fold_overlap_override().store(0, Ordering::Relaxed);
    out
}

/// One chunk of a table-driven fold; even so chunk starts stay on symbol
/// boundaries. 64 KiB keeps the destination L2-resident while sources stream.
const RECOVER_FOLD_CHUNK: usize = 64 * 1024;

/// Multiply-by-constant over GF(2^16), split into low-byte and high-byte
/// halves: `c * x == lo[x & 0xff] ^ hi[x >> 8]`, since multiplication
/// distributes over XOR and `x = (x & 0xff) ^ ((x >> 8) << 8)`. 1 KiB per
/// coefficient, so a fold reads two small tables instead of the log/exp
/// tables' three dependent loads and a branch per symbol.
struct Gf16MulTable {
    lo: [u16; 256],
    hi: [u16; 256],
    /// The SIMD form of the same multiply (see `gf16_fold`); the scalar
    /// tables above fold whatever the kernels leave (nzbfast-local change,
    /// 6 Sep 2026; see VENDORING.md).
    simd: super::gf16_fold::FoldTables,
}

/// `c * x^k` in GF(2^16) for `k` in 0..16 - the products of `c` by the
/// sixteen powers of two, off one xtime chain (shift, reduce by the
/// field's own `PRIMITIVE_POLYNOMIAL`). Sixteen shifts and at most
/// sixteen XORs, reading no table at all.
fn power_chain(coefficient: u16) -> [u16; 16] {
    let mut powers = [0u16; 16];
    let mut value = u32::from(coefficient);
    for slot in powers.iter_mut() {
        *slot = value as u16;
        value <<= 1;
        if value > FIELD_MASK {
            value ^= PRIMITIVE_POLYNOMIAL;
        }
    }
    powers
}

/// The split byte tables for multiply-by-`c`: `lo[b] = c * b` and
/// `hi[b] = c * (b << 8)`, the pair a scalar word product reads as
/// `lo[w & 0xff] ^ hi[w >> 8]`.
///
/// Built by the subset walk over `power_chain` rather than by 512 calls
/// to `Gf16::mul`: multiplication by a fixed `c` is GF(2)-linear in its
/// other operand, so every entry is the XOR of the chain elements its
/// index has bits set for. Some 16 shifts and 510 XORs over a 1 KiB
/// working set, where the log/antilog form is 512 branchy round trips
/// through a 768 KiB table pair. Identical output, pinned over all
/// 65,536 coefficients by `split_tables_match_mul`
/// (nzbfast-local change, 11 Sep 2026; see VENDORING.md).
fn split_tables(coefficient: u16) -> ([u16; 256], [u16; 256]) {
    let powers = power_chain(coefficient);
    let mut lo = [0u16; 256];
    let mut hi = [0u16; 256];
    for bit in 0..8 {
        let (low_basis, high_basis) = (powers[bit], powers[bit + 8]);
        for index in 0..(1usize << bit) {
            lo[index | (1 << bit)] = lo[index] ^ low_basis;
            hi[index | (1 << bit)] = hi[index] ^ high_basis;
        }
    }
    (lo, hi)
}

impl Gf16MulTable {
    fn new(coefficient: u16) -> Self {
        let (lo, hi) = split_tables(coefficient);
        Self {
            lo,
            hi,
            simd: super::gf16_fold::FoldTables::new(coefficient),
        }
    }

    /// XORs `coefficient * source` into `destination`, both little-endian
    /// 2-byte symbol streams of equal, even length.
    fn fold_into(&self, destination: &mut [u8], source: &[u8]) {
        let done = super::gf16_fold::fold_simd(&self.simd, destination, source);
        let (destination, source) = (&mut destination[done..], &source[done..]);
        for (destination, source) in destination.chunks_exact_mut(2).zip(source.chunks_exact(2)) {
            let product =
                self.lo[usize::from(source[0])] ^ self.hi[usize::from(source[1])];
            destination[0] ^= (product & 0xff) as u8;
            destination[1] ^= (product >> 8) as u8;
        }
    }
}

fn invert_linear_system_matrix(gf: &Gf16, matrix: &[Vec<u16>]) -> Result<Vec<Vec<u16>>> {
    let n = matrix.len();
    if matrix.len() != n || matrix.iter().any(|row| row.len() != n) {
        return Err(Error::BadRecoveryChunk);
    }
    let mut matrix = matrix.to_vec();
    let mut inverse = vec![vec![0u16; n]; n];
    for (row, inverse_row) in inverse.iter_mut().enumerate() {
        inverse_row[row] = 1;
    }

    for col in 0..n {
        let pivot = (col..n)
            .find(|&row| matrix[row][col] != 0)
            .ok_or(Error::SingularElement)?;
        matrix.swap(col, pivot);
        inverse.swap(col, pivot);
        let inv = gf.inv(matrix[col][col])?;
        for value in &mut matrix[col] {
            *value = gf.mul(*value, inv);
        }
        for value in &mut inverse[col] {
            *value = gf.mul(*value, inv);
        }

        let pivot_matrix_row = matrix[col].clone();
        let pivot_inverse_row = inverse[col].clone();
        for row in 0..n {
            if row == col {
                continue;
            }
            let factor = matrix[row][col];
            if factor == 0 {
                continue;
            }
            for (value, pivot) in matrix[row]
                .iter_mut()
                .zip(pivot_matrix_row.iter().copied())
                .skip(col)
            {
                *value ^= gf.mul(factor, pivot);
            }
            for (value, pivot) in inverse[row]
                .iter_mut()
                .zip(pivot_inverse_row.iter().copied())
            {
                *value ^= gf.mul(factor, pivot);
            }
        }
    }
    Ok(inverse)
}

fn apply_inverse_matrix(gf: &Gf16, inverse: &[Vec<u16>], rhs: &[u16]) -> Result<Vec<u16>> {
    if inverse.len() != rhs.len() || inverse.iter().any(|row| row.len() != rhs.len()) {
        return Err(Error::BadRecoveryChunk);
    }
    Ok(inverse
        .iter()
        .map(|row| {
            row.iter()
                .zip(rhs)
                .fold(0u16, |sum, (&coefficient, &value)| {
                    sum ^ gf.mul(coefficient, value)
                })
        })
        .collect())
}

fn read_u32(input: &[u8], offset: usize) -> Result<u32> {
    input
        .get(offset..offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(Error::BadRecoveryChunk)
}

fn read_u64(input: &[u8], offset: usize) -> Result<u64> {
    input
        .get(offset..offset + 8)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or(Error::BadRecoveryChunk)
}

/// Entries in the GF(2^16) exponent table: 2^17.
///
/// `mul` indexes it with the sum of two logarithms, each at most 65534, so at
/// most 131068; `inv` with `65535 - log`, at most 65535. The period stored
/// twice, 131070 entries, covers both. 2^17 is two entries more because two
/// `u16` logarithms widened and summed are at most 131070, which the compiler
/// can prove is inside 2^17 entries, so neither lookup carries a bounds check.
const GF16_EXP_LEN: usize = 1 << 17;

/// `a^(i mod 65535)` for the primitive element `a = 2`, for every index below
/// `GF16_EXP_LEN`.
static GF16_EXP: [u16; GF16_EXP_LEN] = gf16_exp_table();

/// The discrete logarithm base `a` of every nonzero element. Entry 0 is never
/// read: `mul` and `inv` handle a zero operand before they index it.
static GF16_LOG: [u16; FIELD_SIZE + 1] = gf16_log_table(&GF16_EXP);

const fn gf16_exp_table() -> [u16; GF16_EXP_LEN] {
    // What a bit shifted out of the top of a word folds back in as.
    let reduction = (PRIMITIVE_POLYNOMIAL & FIELD_MASK) as u16;
    let mut table = [0u16; GF16_EXP_LEN];
    let mut value: u16 = 1;
    let mut index = 0;
    while index < FIELD_SIZE {
        table[index] = value;
        let carry = value & 0x8000 != 0;
        value <<= 1;
        if carry {
            value ^= reduction;
        }
        index += 1;
    }
    while index < GF16_EXP_LEN {
        table[index] = table[index - FIELD_SIZE];
        index += 1;
    }
    table
}

const fn gf16_log_table(exp: &[u16; GF16_EXP_LEN]) -> [u16; FIELD_SIZE + 1] {
    let mut table = [0u16; FIELD_SIZE + 1];
    let mut index = 0;
    while index < FIELD_SIZE {
        table[exp[index] as usize] = index as u16;
        index += 1;
    }
    table
}

/// GF(2^16) over `x^16 + x^12 + x^3 + x + 1`. The tables are compile-time
/// data, so a value of this type carries nothing.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Gf16 {}

impl Gf16 {
    pub fn new() -> Self {
        Self {}
    }
    pub fn add(&self, left: u16, right: u16) -> u16 {
        left ^ right
    }

    pub fn mul(&self, left: u16, right: u16) -> u16 {
        if left == 0 || right == 0 {
            return 0;
        }
        GF16_EXP
            [usize::from(GF16_LOG[usize::from(left)]) + usize::from(GF16_LOG[usize::from(right)])]
    }

    pub fn inv(&self, value: u16) -> Result<u16> {
        if value == 0 {
            return Err(Error::SingularElement);
        }
        Ok(GF16_EXP[FIELD_SIZE - usize::from(GF16_LOG[usize::from(value)])])
    }

    pub fn div(&self, numerator: u16, denominator: u16) -> Result<u16> {
        Ok(self.mul(numerator, self.inv(denominator)?))
    }
}

impl Default for Gf16 {
    fn default() -> Self {
        Self::new()
    }
}

pub fn make_encoder_matrix(data_shards: usize, recovery_shards: usize) -> Result<Vec<Vec<u16>>> {
    if data_shards == 0 || recovery_shards == 0 || data_shards + recovery_shards > FIELD_SIZE {
        return Err(Error::TooManyShards);
    }
    let gf = shared_gf16();
    // The whole grid, sized from counts that reached here off the wire.
    // Every caller that refuses a wire-scale plan must do so before this
    // line; `rar5_group_solver_refuses_a_wire_scale_grid` pins that by
    // requiring the charge to stay at zero.
    crate::recovery::workgauge::charge_sized_cells((data_shards as u64) * (recovery_shards as u64));
    let mut matrix = vec![vec![0u16; data_shards]; recovery_shards];
    for (i, row) in matrix.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            let denominator = ((i + data_shards) ^ j) as u16;
            *cell = gf.inv(denominator)?;
        }
    }
    Ok(matrix)
}

pub fn encode_parity_shards(data: &[&[u8]], recovery_shards: usize) -> Result<Vec<Vec<u8>>> {
    encode_parity_shards_with_progress(data, recovery_shards, |_| {})
}

fn encode_parity_shards_with_progress(
    data: &[&[u8]],
    recovery_shards: usize,
    mut progress: impl FnMut(u64),
) -> Result<Vec<Vec<u8>>> {
    let Some(first) = data.first() else {
        return Err(Error::TooManyShards);
    };
    if !first.len().is_multiple_of(2) {
        return Err(Error::OddShardSize);
    }
    if data.iter().any(|shard| shard.len() != first.len()) {
        return Err(Error::ShardSizeMismatch);
    }

    let matrix = make_encoder_matrix(data.len(), recovery_shards)?;
    let mut parity = vec![vec![0u8; first.len()]; recovery_shards];
    for (recovery_index, row) in matrix.iter().enumerate() {
        // Same table-driven fold as `recover_damaged_shards`: one
        // multiply-by-constant table per data shard, row-major accumulation.
        let tables: Vec<Option<Gf16MulTable>> = row
            .iter()
            .map(|&coefficient| (coefficient != 0).then(|| Gf16MulTable::new(coefficient)))
            .collect();
        let parity_row = &mut parity[recovery_index];

        let fold_chunk = |destination: &mut [u8], start: usize| {
            for (shard, table) in data.iter().zip(&tables) {
                let Some(table) = table else {
                    continue;
                };
                table.fold_into(destination, &shard[start..start + destination.len()]);
            }
        };

        // One dispatch per parity row over every data shard - the same shape
        // and the same work product as the whole-grid repair's rebuilt row,
        // so it takes that fold's gate rather than a second one of its own.
        // This fold was the one left ungated on 15 Sep 2026, and it IS
        // reached in production: the in-memory RAR 5 writer's recovery record
        // goes `recovery_record_data` -> `build_structural_inline_recovery_data`
        // -> `encode_inline_recovery_parity` -> here. (The STREAMED writer's
        // fold is `InlineRecoveryFolder::fold_symbols`, behind
        // `fold_team::MIN_PREFIX`; rarfast's `.rev` writer is
        // `fold_stripe_into_parity`, which is serial.) Measured 16 Sep 2026
        // on both boxes the repair gates were derived on, serial build
        // against parallel, cold process and warm pool: the encode's curve
        // sits within the repair's - an M1 Ultra (20 threads) 2.31x at 1 MiB
        // of work, 1.06-1.08x cold at 4 MiB, 0.97x at 6, 0.74x at 12 and
        // 0.27x at 64; an M3 Ultra (32 threads) 3.62x at 1 MiB, 1.38x at 4,
        // 1.11x at 6, 1.07x at 12, 0.97x at 16 and 0.40x at 64. Both boxes
        // are a cold LOSS exactly where `whole_grid_team_min_work_for` keeps
        // the fold serial and a win where it does not, so a second constant
        // would be two numbers for one curve - and minting one from a single
        // box's figures is the defect 6ebda29 removed. See the host repo's
        // `research/RARFAST-BENCH-2026-09-14.md` section 15 (nzbfast-local
        // change, 16 Sep 2026; see VENDORING.md).
        #[cfg(feature = "parallel")]
        if whole_grid_fold_on_team(first.len(), data.len()) {
            use rayon::prelude::*;
            parity_row
                .par_chunks_mut(RECOVER_FOLD_CHUNK)
                .enumerate()
                .for_each(|(index, destination)| {
                    fold_chunk(destination, index * RECOVER_FOLD_CHUNK);
                });
            progress(((recovery_index + 1) * first.len()) as u64);
            continue;
        }
        for (index, destination) in parity_row.chunks_mut(RECOVER_FOLD_CHUNK).enumerate() {
            fold_chunk(destination, index * RECOVER_FOLD_CHUNK);
        }
        progress(((recovery_index + 1) * first.len()) as u64);
    }
    Ok(parity)
}

/// Folds one data shard's stripe into a batch of parity rows, in place.
///
/// This is [`encode_parity_shards`] taken apart so a caller can encode a
/// code word it cannot hold: `matrix` is the rows of the encoder matrix
/// this batch covers, `data_index` says which column `stripe` is, and
/// `parity` accumulates across calls. The caller zeroes `parity` at the
/// start of a stripe and folds every data shard into it before writing.
///
/// `len` is how much of each buffer this stripe uses, so the last stripe
/// of a code word can be shorter than the buffers. It must be even: a
/// stripe boundary inside a 2-byte symbol would corrupt the fold, and
/// the writer's window is chosen even for exactly that reason.
///
/// The multiply tables are built per call rather than cached. Caching
/// them would make the working set scale with the data volume count,
/// which is the thing the striping exists to avoid - so the build stays
/// per call, and what changed is its price. This said the build "costs
/// 512 field multiplies per row and is nothing beside folding the
/// stripe itself" until 11 Sep 2026, which was written before the SIMD
/// fold kernels landed in `05930d7d5d` and a faster fold makes the
/// build a LARGER share of the call, not a smaller one. `split_tables`
/// now builds the pair by the subset walk, ~616 -> ~147 ns per table
/// measured on an M-series Mac, and at this function's window
/// (`REV_MIN_WINDOW`..`REV_MAX_WINDOW`, so 64 KiB at worst) the
/// original sentence is true again with room to spare: the build is
/// ~0.3% of a 1 MiB window's fold. It is the STRIPED REPAIR that the
/// old form actually cost, because its tables are rebuilt per (source,
/// damaged row) per STRIPE and a memory-tight budget makes a stripe
/// tens of KiB - 30% of the whole repair at a 20,900-byte stripe. See the
/// host repo's `research/JOINT-STAGE2-DEPTH-GATE-2026-09-11.md`
/// section 7.2 (nzbfast-local change, 11 Sep 2026; see VENDORING.md).
pub fn fold_stripe_into_parity(
    matrix: &[Vec<u16>],
    data_index: usize,
    stripe: &[u8],
    parity: &mut [Vec<u8>],
    len: usize,
) -> Result<()> {
    if matrix.len() != parity.len() {
        return Err(Error::BadRecoveryChunk);
    }
    if !len.is_multiple_of(2) {
        return Err(Error::OddShardSize);
    }
    if stripe.len() < len || parity.iter().any(|row| row.len() < len) {
        return Err(Error::ShardSizeMismatch);
    }
    for (row, destination) in matrix.iter().zip(parity.iter_mut()) {
        let Some(&coefficient) = row.get(data_index) else {
            return Err(Error::BadRecoveryChunk);
        };
        if coefficient == 0 {
            continue;
        }
        let table = Gf16MulTable::new(coefficient);
        for (offset, chunk) in destination[..len]
            .chunks_mut(RECOVER_FOLD_CHUNK)
            .enumerate()
        {
            let start = offset * RECOVER_FOLD_CHUNK;
            table.fold_into(chunk, &stripe[start..start + chunk.len()]);
        }
    }
    Ok(())
}

/// The original per-symbol encode, kept as the differential reference for the
/// table-driven fold.
#[cfg(test)]
fn encode_parity_shards_reference(data: &[&[u8]], recovery_shards: usize) -> Result<Vec<Vec<u8>>> {
    let first = data.first().ok_or(Error::TooManyShards)?;
    let matrix = make_encoder_matrix(data.len(), recovery_shards)?;
    let gf = shared_gf16();
    let mut parity = vec![vec![0u8; first.len()]; recovery_shards];
    for (recovery_index, row) in matrix.iter().enumerate() {
        for word_offset in (0..first.len()).step_by(2) {
            let mut symbol = 0u16;
            for (data_index, shard) in data.iter().enumerate() {
                let data_symbol = u16::from_le_bytes([shard[word_offset], shard[word_offset + 1]]);
                symbol ^= gf.mul(row[data_index], data_symbol);
            }
            parity[recovery_index][word_offset..word_offset + 2]
                .copy_from_slice(&symbol.to_le_bytes());
        }
    }
    Ok(parity)
}

/// The original per-word solve, kept as the differential reference for the
/// table-driven `recover_damaged_shards`.
#[cfg(test)]
fn recover_damaged_shards_reference(
    data_shards: &mut [Vec<u8>],
    damaged: &[usize],
    recovery_shards: &[(usize, &[u8])],
) -> Result<()> {
    let shard_len = data_shards.first().ok_or(Error::TooManyShards)?.len();
    let data_count = data_shards.len();
    let mut damaged_lookup = vec![false; data_count];
    for &data_index in damaged {
        damaged_lookup[data_index] = true;
    }
    let recovery_count = recovery_shards
        .iter()
        .map(|(row, _)| row + 1)
        .max()
        .ok_or(Error::TooManyDamagedShards)?;
    let matrix = make_encoder_matrix(data_count, recovery_count)?;
    let gf = shared_gf16();
    let equations: Vec<Vec<u16>> = recovery_shards
        .iter()
        .map(|&(row_index, _)| {
            damaged
                .iter()
                .map(|&data_index| matrix[row_index][data_index])
                .collect()
        })
        .collect();
    let inverse = invert_linear_system_matrix(gf, &equations)?;

    for word_offset in (0..shard_len).step_by(2) {
        let mut rhs = Vec::with_capacity(recovery_shards.len());
        for &(row_index, parity) in recovery_shards {
            let mut value = u16::from_le_bytes([parity[word_offset], parity[word_offset + 1]]);
            for (data_index, shard) in data_shards.iter().enumerate() {
                if damaged_lookup[data_index] {
                    continue;
                }
                let data_symbol = u16::from_le_bytes([shard[word_offset], shard[word_offset + 1]]);
                value ^= gf.mul(matrix[row_index][data_index], data_symbol);
            }
            rhs.push(value);
        }
        let solved = apply_inverse_matrix(gf, &inverse, &rhs)?;
        for (&data_index, &symbol) in damaged.iter().zip(&solved) {
            data_shards[data_index][word_offset..word_offset + 2]
                .copy_from_slice(&symbol.to_le_bytes());
        }
    }
    Ok(())
}

/// Smallest stripe worth running: below this the per-stripe seek and
/// matrix-solve overhead dominates, and a budget that cannot afford even
/// this much is better reported than crawled through.
///
/// Deliberately low. The working set scales with the DAMAGE count, so a
/// badly damaged set (100 missing shards out of 200) divides the budget a
/// hundred ways; a higher floor here would refuse repairs that are perfectly
/// affordable, just fine-grained. 8 KiB still amortizes the per-stripe solve
/// and keeps each pass over the set sequential enough for the page cache.
pub const MIN_STRIPE_LEN: usize = 8 * 1024;

/// A validated plan for reconstructing damaged shards a stripe at a time.
///
/// The whole-grid APIs ([`reconstruct_data_shards`],
/// [`repair_inline_recovery_prefix_shards`]) hold every shard resident: their
/// working set is `data_count * shard_len` regardless of how little is
/// actually damaged, which for a 60x1 GB volume set with one missing volume
/// is over 120 GB. Reed-Solomon over GF(2^16) solves each 2-byte symbol
/// column independently, so the same reconstruction can run over a bounded
/// window of every shard at once. Working memory then depends on the stripe
/// and the DAMAGE count, never on the size of the set:
///
/// `(2 * damaged + 1) * stripe_len` - one right-hand-side row and one output
/// row per damaged shard, plus a single read buffer.
///
/// The plan itself (the selected encoder rows and the system's inverse) is
/// `O(damaged * data_count)` 16-bit cells and is built once, outside the
/// stripe loop.
#[derive(Debug, Clone)]
pub struct StripeRepairPlan {
    data_count: usize,
    shard_len: usize,
    damaged: Vec<usize>,
    damaged_lookup: Vec<bool>,
    // One encoder row per selected recovery equation, in `rows` order -
    // indexed by SLOT, not by recovery-row number. Only these rows are ever
    // read back, so the full recovery_count x data_count grid is never
    // materialized (see `new`).
    matrix: Vec<Vec<u16>>,
    inverse: Vec<Vec<u16>>,
}

impl StripeRepairPlan {
    /// Validates the geometry and inverts the linear system.
    ///
    /// `damaged` lists the data-shard indices to rebuild; `rows` lists the
    /// recovery-row index backing each equation, in the order the recovery
    /// sources will be read. Exactly one row per damaged shard is required -
    /// a square system - and both lists must be free of duplicates, since a
    /// repeated row is one equation counted twice and makes the system
    /// singular.
    pub fn new(
        data_count: usize,
        recovery_count: usize,
        shard_len: usize,
        damaged: &[usize],
        rows: &[usize],
    ) -> Result<Self> {
        if data_count == 0 {
            return Err(Error::TooManyShards);
        }
        // Both counts come raw off the wire, and what is sized from them must
        // be refused before anything is reserved - but they no longer cost
        // the same thing. Since the rows-only rewrite the matrix is
        // `damaged * data_count` cells and the inversion is
        // `O(damaged^3)`, so the hard cap belongs on `recovery_count` (which
        // bounds `rows`, and through the square-system requirement `damaged`
        // too), NOT on `data_count`: a legitimate `.rev` set over a 100 GB
        // release in 15 MB volumes declares ~6,800 data volumes, and capping
        // the slot count refused repairs this crate used to perform. The
        // slot count is bounded only by the field itself, exactly as
        // `make_encoder_matrix` bounds it; what a wide-and-damaged crafted
        // header can still ask for is policed by the cell budget below.
        if recovery_count > MAX_RECONSTRUCTION_SHARDS {
            return Err(Error::ReconstructionTooLarge);
        }
        if data_count
            .checked_add(recovery_count)
            .is_none_or(|total| total > FIELD_SIZE)
        {
            return Err(Error::TooManyShards);
        }
        if shard_len == 0 || !shard_len.is_multiple_of(2) {
            return Err(Error::OddShardSize);
        }
        if damaged.is_empty() || damaged.len() != rows.len() {
            return Err(Error::TooManyDamagedShards);
        }
        if damaged.len() > data_count {
            return Err(Error::TooManyDamagedShards);
        }
        let damaged_lookup = damaged_lookup(data_count, damaged)?;
        if damaged_lookup.iter().filter(|hit| **hit).count() != damaged.len() {
            return Err(Error::TooManyDamagedShards);
        }
        let mut seen = rows.to_vec();
        seen.sort_unstable();
        seen.dedup();
        if seen.len() != rows.len() {
            return Err(Error::TooManyDamagedShards);
        }
        if rows.iter().any(|row| *row >= recovery_count) {
            return Err(Error::TooManyShards);
        }
        // What the plan actually allocates is `damaged * data_count` matrix
        // cells (`damaged` itself is already <= MAX_RECONSTRUCTION_SHARDS via
        // the recovery cap, which also bounds the O(damaged^3) inversion), so
        // that product is what gets a budget. Only a crafted header pairing
        // thousands of damaged shards with a u16-scale slot count reaches it.
        if damaged
            .len()
            .checked_mul(data_count)
            .is_none_or(|cells| cells > MAX_STRIPE_PLAN_CELLS)
        {
            return Err(Error::ReconstructionTooLarge);
        }

        // Only the selected rows, never the whole grid: the stripe loop reads
        // the matrix per equation and nowhere else, so building the full
        // recovery_count x data_count Cauchy matrix cost recovery_count /
        // rows.len() times the memory the repair uses. Each cell is exactly
        // what `make_encoder_matrix` computes for that (row, column).
        let gf = shared_gf16();
        // `rows.len() * data_count` cells, both terms off the wire. Every
        // refusal above is the claim that a rejected grid never reaches
        // here, and `rar5_striped_plan_refuses_a_wire_scale_grid` asserts
        // exactly that by requiring this charge to be zero.
        crate::recovery::workgauge::charge_sized_cells((rows.len() as u64) * (data_count as u64));
        let mut matrix = Vec::with_capacity(rows.len());
        for &row in rows {
            let mut cells = vec![0u16; data_count];
            for (column, cell) in cells.iter_mut().enumerate() {
                let denominator = ((row + data_count) ^ column) as u16;
                *cell = gf.inv(denominator)?;
            }
            matrix.push(cells);
        }
        let equations: Vec<Vec<u16>> = matrix
            .iter()
            .map(|cells| damaged.iter().map(|&data| cells[data]).collect())
            .collect();
        let inverse = invert_linear_system_matrix(gf, &equations)?;
        Ok(Self {
            data_count,
            shard_len,
            damaged: damaged.to_vec(),
            damaged_lookup,
            matrix,
            inverse,
        })
    }

    /// Data-shard indices this plan rebuilds, in output-slot order.
    pub fn damaged(&self) -> &[usize] {
        &self.damaged
    }

    /// Padded shard length every source and sink is addressed against.
    pub fn shard_len(&self) -> usize {
        self.shard_len
    }

    /// Bytes [`repair_shards_striped`] reserves for a given stripe: one
    /// right-hand-side row and one output row per damaged shard, plus TWO
    /// read buffers - the overlapped arm holds the window being folded and
    /// the one being read at the same time, and the serial arm is charged the
    /// same so the bound is one number rather than a mode. Independent of
    /// `data_count` and `shard_len`, which is the whole point of the striped
    /// path.
    pub fn working_bytes(&self, stripe_len: usize) -> u64 {
        (2 * self.damaged.len() as u64 + 2) * stripe_len as u64
    }

    /// Largest stripe whose working set fits `budget` bytes, rounded to an
    /// even length and never longer than a whole shard.
    ///
    /// `RepairTooLarge` when the budget cannot even hold [`MIN_STRIPE_LEN`]
    /// per row - the caller's cue to report an unsupported repair rather
    /// than grind through 2-byte stripes.
    pub fn stripe_len_for_budget(&self, budget: u64) -> Result<usize> {
        let rows = (2 * self.damaged.len() + 2) as u64;
        let stripe = budget / rows;
        let stripe = usize::try_from(stripe).unwrap_or(usize::MAX);
        if stripe < MIN_STRIPE_LEN.min(self.shard_len) {
            return Err(Error::RepairTooLarge);
        }
        Ok((stripe & !1).min(self.shard_len).max(2))
    }
}

/// Reconstructs the planned damaged shards in bounded stripes.
///
/// - `read_data(index, offset, buf)` fills `buf` with data shard `index`
///   starting at `offset`, ZERO-PADDING any part of the window that lies
///   past the shard's real content (short trailing shards are padded to
///   `shard_len` in the code word, exactly as the whole-grid path pads them).
/// - `read_recovery(slot, offset, buf)` fills `buf` from the recovery source
///   backing equation `slot` - the same order as the `rows` given to
///   [`StripeRepairPlan::new`].
/// - `write_damaged(slot, offset, bytes)` receives each rebuilt stripe for
///   damaged shard `plan.damaged()[slot]`, in ascending offset order, so a
///   sink can append straight to a file without buffering the shard.
///
/// Never allocates per stripe: all buffers are reserved once up front.
pub fn repair_shards_striped<D, R, W>(
    plan: &StripeRepairPlan,
    stripe_len: usize,
    mut read_data: D,
    mut read_recovery: R,
    mut write_damaged: W,
) -> Result<()>
where
    D: FnMut(usize, usize, &mut [u8]) -> Result<()>,
    R: FnMut(usize, usize, &mut [u8]) -> Result<()>,
    W: FnMut(usize, usize, &[u8]) -> Result<()>,
{
    if stripe_len == 0 || !stripe_len.is_multiple_of(2) {
        return Err(Error::OddShardSize);
    }
    let gf = shared_gf16();
    let damaged_count = plan.damaged.len();

    // The per-word solve is linear in the codeword, so it collapses to one
    // fixed coefficient per (rebuilt shard, surviving source), exactly as
    // `recover_damaged_shards` derives:
    //
    //   rebuilt_i = XOR_j inverse[i][j] * parity_j
    //             ^ XOR_k (XOR_j inverse[i][j] * matrix[j][k]) * shard_k
    //
    // The previous shape here - a scalar `gf.mul` per 2-byte symbol to
    // subtract every intact shard into an rhs, then a column-major inverse
    // solve per word - ran the `.rev` rebuild at ~48 MB/s where the inline
    // recovery path's table fold does 6x that before parallelism. Combined
    // data coefficients first; damaged columns stay zero because those
    // shards are never read.
    let mut combined = vec![vec![0u16; plan.data_count]; damaged_count];
    for (inverse_row, combined_row) in plan.inverse.iter().zip(combined.iter_mut()) {
        for (&weight, matrix_row) in inverse_row.iter().zip(&plan.matrix) {
            if weight == 0 {
                continue;
            }
            for (cell, &coeff) in combined_row.iter_mut().zip(matrix_row.iter()) {
                *cell ^= gf.mul(weight, coeff);
            }
        }
    }

    // One source window resident at a time, folded into every output row
    // through that source's per-output tables. Chunked so the destination
    // stays L2-resident; parallel per chunk when the feature allows, because
    // with a single damaged shard the chunk axis is the only parallelism
    // there is.
    fn fold_source_into(out: &mut [Vec<u8>], tables: &[Option<Gf16MulTable>], window: &[u8]) {
        for (destination, table) in out.iter_mut().zip(tables) {
            let Some(table) = table else {
                continue;
            };
            let destination = &mut destination[..window.len()];
            #[cfg(feature = "parallel")]
            if striped_fold_on_team(window.len()) {
                use rayon::prelude::*;
                // One length for both halves, so the zip stays aligned.
                let chunk = striped_fold_chunk(window.len());
                destination
                    .par_chunks_mut(chunk)
                    .zip(window.par_chunks(chunk))
                    .for_each(|(destination, source)| table.fold_into(destination, source));
                continue;
            }
            for (destination, source) in destination
                .chunks_mut(RECOVER_FOLD_CHUNK)
                .zip(window.chunks(RECOVER_FOLD_CHUNK))
            {
                table.fold_into(destination, source);
            }
        }
    }

    /// The same stripe loop with the reads and the fold on different threads.
    ///
    /// `rc` rebuilding one volume is single-threaded, and a profile of it (the
    /// host repo's `research/RARFAST-BENCH-2026-09-14.md` section 16) put
    /// `pread` at 29% of the process beside the fold's 55%, on the one thread
    /// there is. Warm, that `pread` is a page copy; cold it is the disk. Either
    /// way it is time the fold could have been running.
    ///
    /// ONE extra thread, spawned once per repair, not a pool. 14.6 gates a
    /// rayon TEAM off this shape because every dispatch wakes and parks the
    /// whole pool per window; this hands one source window to one thread that
    /// is already running and is never joined per stripe, so the cost it has to
    /// repay is a channel send, not a barrier. The fold is the side that moves,
    /// because it touches only plain data: the caller's read and write closures
    /// stay on the calling thread and need no `Send`.
    ///
    /// The buffers ping-pong by ownership rather than by lock: the main thread
    /// reads into whichever of the two it holds, sends it, and takes the other
    /// back when the worker is done with it. Two windows are resident instead
    /// of one, which `StripeRepairPlan::working_bytes` reserves for.
    #[allow(clippy::too_many_arguments)]
    fn overlapped_stripe_loop<D, R, W, F>(
        plan: &StripeRepairPlan,
        stripe_len: usize,
        visits: &[Visit],
        fill_tables: F,
        out: Vec<Vec<u8>>,
        mut read_data: D,
        mut read_recovery: R,
        mut write_damaged: W,
    ) -> Result<()>
    where
        D: FnMut(usize, usize, &mut [u8]) -> Result<()>,
        R: FnMut(usize, usize, &mut [u8]) -> Result<()>,
        W: FnMut(usize, usize, &[u8]) -> Result<()>,
        F: Fn(&Visit, &mut Vec<Option<Gf16MulTable>>),
    {
        use std::sync::mpsc;

        enum Job {
            /// Take the output rows for the stripe about to start.
            Rows(Vec<Vec<u8>>),
            /// Fold `len` bytes of this window into them, then give it back.
            Fold(Vec<u8>, usize, Vec<Option<Gf16MulTable>>),
            /// The stripe is complete: hand the rows back to be written.
            Flush,
        }
        enum Back {
            Spare(Vec<u8>, Vec<Option<Gf16MulTable>>),
            Rows(Vec<Vec<u8>>),
        }

        let damaged_count = out.len();
        std::thread::scope(|scope| -> Result<()> {
            let (job_tx, job_rx) = mpsc::channel::<Job>();
            let (back_tx, back_rx) = mpsc::channel::<Back>();
            // The worker holds the ONLY sender, so the moment it is gone every
            // `back_rx.recv()` below answers `Err` instead of waiting. This used
            // to be a clone, with the original alive on this thread for the
            // whole scope: a worker that died mid-fold left the main thread
            // parked in `recv` forever, at no CPU, on a sender only it held -
            // and since `thread::scope` joins on exit, nothing above could
            // ever notice. (nzbfast issue 115: an unrepairable job stuck in
            // Repairing for 14 hours inside the RR pass.)
            let worker_back = back_tx;
            scope.spawn(move || {
                // And a panic ENDS the worker rather than escaping the scope:
                // `thread::scope` re-raises a spawned thread's panic in the
                // caller, which would turn one bad repair into an unwind
                // through the host's post-processing. Caught, the worker just
                // stops, `worker_back` drops with it, and the main thread
                // fails the repair with `BadRecoveryChunk` like any other
                // stranded stripe.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let mut rows: Option<Vec<Vec<u8>>> = None;
                    while let Ok(job) = job_rx.recv() {
                        let reply = match job {
                            Job::Rows(taken) => {
                                rows = Some(taken);
                                continue;
                            }
                            Job::Fold(window, len, tables) => {
                                #[cfg(test)]
                                if fold_worker_panics_override()
                                    .load(std::sync::atomic::Ordering::Relaxed)
                                    == len
                                {
                                    panic!("injected fold-worker panic");
                                }
                                if let Some(rows) = rows.as_mut() {
                                    fold_source_into(rows, &tables, &window[..len]);
                                }
                                Back::Spare(window, tables)
                            }
                            // `rows` is always present here: the main thread
                            // sends `Rows` at the head of every stripe and
                            // `Flush` only at its tail. An empty send would
                            // strand it, so send whatever is held rather than
                            // panicking on a worker.
                            Job::Flush => Back::Rows(rows.take().unwrap_or_default()),
                        };
                        if worker_back.send(reply).is_err() {
                            return;
                        }
                    }
                }));
            });

            let mut spare: Vec<(Vec<u8>, Vec<Option<Gf16MulTable>>)> = (0..2)
                .map(|_| (vec![0u8; stripe_len], Vec::with_capacity(damaged_count)))
                .collect();
            let mut out = out;
            let mut offset = 0usize;
            while offset < plan.shard_len {
                let len = stripe_len.min(plan.shard_len - offset);
                for row in out.iter_mut() {
                    row[..len].fill(0);
                }
                let _ = job_tx.send(Job::Rows(out));

                for visit in visits {
                    let (mut window, mut tables) = match spare.pop() {
                        Some(pair) => pair,
                        None => match back_rx.recv() {
                            Ok(Back::Spare(window, tables)) => (window, tables),
                            // The worker is gone, or sent rows nobody asked
                            // for. Neither can happen while it is folding; if
                            // it somehow does, fail the repair rather than
                            // writing a shard that was never folded.
                            _ => return Err(Error::BadRecoveryChunk),
                        },
                    };
                    let read = match *visit {
                        Visit::Recovery(slot) => read_recovery(slot, offset, &mut window[..len]),
                        Visit::Data(index) => read_data(index, offset, &mut window[..len]),
                    };
                    // A read error still has to leave the worker unstuck: the
                    // scope joins it, and it exits when `job_tx` drops with
                    // this return.
                    read?;
                    fill_tables(visit, &mut tables);
                    let _ = job_tx.send(Job::Fold(window, len, tables));
                }

                let _ = job_tx.send(Job::Flush);
                out = loop {
                    match back_rx.recv() {
                        Ok(Back::Spare(window, tables)) => spare.push((window, tables)),
                        Ok(Back::Rows(rows)) => break rows,
                        Err(_) => return Err(Error::BadRecoveryChunk),
                    }
                };
                if out.len() != damaged_count {
                    return Err(Error::BadRecoveryChunk);
                }

                for (slot, shard) in out.iter().enumerate() {
                    write_damaged(slot, offset, &shard[..len])?;
                }
                offset += len;
            }
            Ok(())
        })
    }

    // The sources a stripe folds, in the order the serial loop read them:
    // every recovery row first, then every intact data shard whose combined
    // coefficient is non-zero. Named once, so the overlapped arm below cannot
    // drift from the serial one.
    enum Visit {
        Recovery(usize),
        Data(usize),
    }
    let mut visits: Vec<Visit> = (0..damaged_count).map(Visit::Recovery).collect();
    for data_index in 0..plan.data_count {
        if plan.damaged_lookup[data_index] {
            continue;
        }
        if combined.iter().all(|row| row[data_index] == 0) {
            continue;
        }
        visits.push(Visit::Data(data_index));
    }

    // Tables live inline in the Vec (1 KiB each), so clearing and refilling
    // per source allocates nothing after the first stripe.
    let fill_tables = |visit: &Visit, tables: &mut Vec<Option<Gf16MulTable>>| {
        tables.clear();
        match *visit {
            // Each recovery row's parity enters through the inverse directly.
            Visit::Recovery(slot) => tables.extend(plan.inverse.iter().map(|row| {
                let coeff = row[slot];
                (coeff != 0).then(|| Gf16MulTable::new(coeff))
            })),
            // Every intact shard enters through its combined coefficient. One
            // pass over the set per stripe: the same total I/O the whole-grid
            // path does, spread so that only one shard's window is resident at
            // a time.
            Visit::Data(index) => tables.extend(combined.iter().map(|row| {
                let coeff = row[index];
                (coeff != 0).then(|| Gf16MulTable::new(coeff))
            })),
        }
    };

    let mut out = vec![vec![0u8; stripe_len]; damaged_count];

    if read_fold_overlap(stripe_len, visits.len()) {
        return overlapped_stripe_loop(
            plan,
            stripe_len,
            &visits,
            fill_tables,
            out,
            read_data,
            read_recovery,
            write_damaged,
        );
    }

    let mut scratch = vec![0u8; stripe_len];
    let mut tables: Vec<Option<Gf16MulTable>> = Vec::with_capacity(damaged_count);

    let mut offset = 0usize;
    while offset < plan.shard_len {
        let len = stripe_len.min(plan.shard_len - offset);
        for row in out.iter_mut() {
            row[..len].fill(0);
        }

        for visit in &visits {
            match *visit {
                Visit::Recovery(slot) => read_recovery(slot, offset, &mut scratch[..len])?,
                Visit::Data(index) => read_data(index, offset, &mut scratch[..len])?,
            }
            fill_tables(visit, &mut tables);
            fold_source_into(&mut out, &tables, &scratch[..len]);
        }

        for (slot, shard) in out.iter().enumerate() {
            write_damaged(slot, offset, &shard[..len])?;
        }
        offset += len;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        apply_inverse_matrix, assign_recovery_groups, build_structural_inline_recovery_data,
        crc64_rar_state, RAR5_RECOVERY_PARITY_PER_RECORD_MAX,
        crc64_update, crc64_update_bitwise, crc64_xz, CRC64_XZ_SEED,
        encode_inline_recovery_parity, encode_parity_shards, invert_linear_system_matrix,
        find_inline_recovery_chunks, make_encoder_matrix, parse_inline_recovery_chunk,
        plan_inline_recovery,
        reconstruct_data_shards, recover_damaged_shards, recover_damaged_shards_reference,
        recovery_groups,
        repair_inline_recovery_archive,
        repair_inline_recovery_prefix, repair_inline_recovery_prefix_shards,
        repair_shards_striped, shared_gf16, shard_record_span, solve_damaged_group_shards,
        split_prefix_shard_ranges, split_prefix_shards, split_tables,
        Error, Gf16, InlineRecoveryPlan, StripeRepairPlan, FIELD_SIZE, GF16_EXP, GF16_LOG,
        MAX_RECONSTRUCTION_SHARDS, MAX_WINRAR602_DATA_SHARDS,
    };

    /// `split_tables` is the subset walk over the field's xtime chain
    /// where the old form was 512 calls to `Gf16::mul`, so nothing but
    /// this test says the two agree - and they must agree for EVERY
    /// coefficient, because these tables are the scalar half of every
    /// `Gf16MulTable` on every arch and the WHOLE fold on one with no
    /// SIMD kernel. The chain is derived from this module's own
    /// `PRIMITIVE_POLYNOMIAL` rather than copied from the PAR2 engine's
    /// gf16, and a wrong reduction is exactly what a sampled pin would
    /// miss, so this is exhaustive over all 65,536: 33.5 M comparisons,
    /// well under a second natively
    /// (nzbfast-local change, 11 Sep 2026; see VENDORING.md).
    #[test]
    fn split_tables_match_mul() {
        let gf = shared_gf16();
        let mut cases = 0u64;
        for coefficient in 0..=u16::MAX {
            let (lo, hi) = split_tables(coefficient);
            for byte in 0..256u16 {
                assert_eq!(
                    lo[byte as usize],
                    gf.mul(coefficient, byte),
                    "coefficient={coefficient:04x} lo[{byte}]"
                );
                assert_eq!(
                    hi[byte as usize],
                    gf.mul(coefficient, byte << 8),
                    "coefficient={coefficient:04x} hi[{byte}]"
                );
                cases += 2;
            }
        }
        assert_eq!(cases, 2 * 65_536 * 256);
    }

    #[test]
    fn rar5_inline_recovery_plan_matches_fixture_formula_examples() {
        assert_eq!(
            plan_inline_recovery(65_681, 5).unwrap(),
            InlineRecoveryPlan {
                data_shards: 65,
                recovery_shards: 3,
                group_count: 1012,
                header_size: 592,
                shard_size: 1604,
            }
        );
        assert_eq!(
            plan_inline_recovery(65_681, 20).unwrap(),
            InlineRecoveryPlan {
                data_shards: 65,
                recovery_shards: 13,
                group_count: 1012,
                header_size: 592,
                shard_size: 1604,
            }
        );
    }

    #[test]
    fn rar5_inline_recovery_plan_handles_clamps_and_large_prefixes() {
        assert_eq!(
            plan_inline_recovery(0, 0).unwrap(),
            InlineRecoveryPlan {
                data_shards: 1,
                recovery_shards: 1,
                group_count: 0,
                header_size: 80,
                shard_size: 80,
            }
        );
        assert_eq!(
            plan_inline_recovery(200 * 1024, 1000).unwrap(),
            InlineRecoveryPlan {
                data_shards: 200,
                recovery_shards: 200,
                group_count: 1024,
                header_size: 1672,
                shard_size: 2696,
            }
        );
    }

    #[test]
    fn rar5_inline_recovery_plan_keeps_fixed_header_above_64k_groups() {
        let boundary = MAX_WINRAR602_DATA_SHARDS * 0x10000;
        assert_eq!(
            plan_inline_recovery(boundary, 1).unwrap(),
            InlineRecoveryPlan {
                data_shards: 200,
                recovery_shards: 2,
                group_count: 65_536,
                header_size: 1672,
                shard_size: 67_208,
            }
        );
        // One byte past the boundary is the first archive whose parity row no
        // longer fits a single 64 KiB record, so the shard's span gains a
        // second header: 2 * 1672 + 65_538. The old expectation here (67_210,
        // one header) is what the format ceiling was made of - WinRAR's own
        // 16 MB archives declare 2 * 1672 + 83_888 = 87_232 for the same
        // reason, which is what pins this number.
        assert_eq!(
            plan_inline_recovery(boundary + 1, 1).unwrap(),
            InlineRecoveryPlan {
                data_shards: 200,
                recovery_shards: 2,
                group_count: 65_538,
                header_size: 1672,
                shard_size: 68_882,
            }
        );
    }

    /// The folder's record over a prefix pushed in odd chunks is the
    /// whole-prefix builder's record, byte for byte - including a prefix
    /// of odd length (a half symbol at the end), several groups and a last
    /// shard shorter than the others.
    #[test]
    fn inline_recovery_folder_matches_the_whole_prefix_builder() {
        for (len, percent) in [(3_000_001usize, 5u64), (150_001, 10), (20 << 20, 3)] {
            let prefix: Vec<u8> = (0..len)
                .map(|i| ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8)
                .collect();
            let expected = build_structural_inline_recovery_data(&prefix, percent).unwrap();
            let mut folder = super::InlineRecoveryFolder::new(len as u64, percent).unwrap();
            assert_eq!(folder.record_len().unwrap(), expected.len() as u64);
            let mut at = 0usize;
            let mut step = 1usize;
            while at < len {
                let take = step.min(len - at);
                folder.push(&prefix[at..at + take]).unwrap();
                at += take;
                step = (step * 7 + 3) % 200_003 + 1;
            }
            let record = folder.finish().unwrap();
            assert_eq!(record.len(), expected.len(), "len {len} pct {percent}");
            assert!(record == expected, "len {len} pct {percent}: record differs");
        }
    }

    /// The worker team writes the same record as the whole-prefix builder.
    /// Batches here are smaller than a slice, cut mid-slice and mid-shard,
    /// and rounded down from odd; there are more workers than rows and
    /// than a batch has slices; and the prefix ends inside a symbol.
    #[cfg(feature = "parallel")]
    #[test]
    fn inline_recovery_folder_team_matches_the_whole_prefix_builder() {
        let cases = [
            (3_000_001usize, 5u64, 2usize, 100_003usize),
            (3_000_001, 5, 7, 1 << 20),
            (150_001, 10, 3, 4_096),
            (20 << 20, 3, 5, 3 << 20),
            (20 << 20, 100, 12, 8 << 20),
            (13_000_000, 1, 16, 70_000),
        ];
        for (len, percent, workers, batch) in cases {
            let prefix: Vec<u8> = (0..len)
                .map(|i| ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8)
                .collect();
            let expected = build_structural_inline_recovery_data(&prefix, percent).unwrap();
            let mut folder =
                super::InlineRecoveryFolder::with_team(len as u64, percent, workers, batch)
                    .unwrap();
            let mut at = 0usize;
            let mut step = 1usize;
            while at < len {
                let take = step.min(len - at);
                folder.push(&prefix[at..at + take]).unwrap();
                at += take;
                step = (step * 7 + 3) % 2_000_003 + 1;
            }
            let record = folder.finish().unwrap();
            assert!(
                record == expected,
                "len {len} pct {percent} workers {workers} batch {batch}: record differs"
            );
        }
    }

    /// A team refuses bytes past the plan and a short prefix, and a folder
    /// dropped with batches out still stops its threads.
    #[cfg(feature = "parallel")]
    #[test]
    fn inline_recovery_folder_team_refuses_a_wrong_length_and_stops_when_dropped() {
        let mut long = super::InlineRecoveryFolder::with_team(1_000_000, 5, 4, 65_536).unwrap();
        long.push(&vec![7u8; 999_999]).unwrap();
        assert_eq!(long.push(&[1, 2]), Err(super::Error::PrefixExceedsPlan));

        let mut short = super::InlineRecoveryFolder::with_team(1_000_000, 5, 4, 65_536).unwrap();
        short.push(&vec![7u8; 500_000]).unwrap();
        assert_eq!(short.finish(), Err(super::Error::PrefixExceedsPlan));

        let mut dropped = super::InlineRecoveryFolder::with_team(1_000_000, 5, 4, 65_536).unwrap();
        dropped.push(&vec![7u8; 300_000]).unwrap();
        drop(dropped);
    }

    /// `new` starts the team from `MIN_PREFIX` up on a multi-core box, and
    /// folds inline below it.
    #[cfg(feature = "parallel")]
    #[test]
    fn inline_recovery_folder_starts_its_team_from_the_minimum_prefix() {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let big = super::InlineRecoveryFolder::new(super::fold_team::MIN_PREFIX, 5).unwrap();
        assert_eq!(big.team.is_some(), cores >= 2);
        let small = super::InlineRecoveryFolder::new(super::fold_team::MIN_PREFIX - 2, 5).unwrap();
        assert!(small.team.is_none());
    }

    /// The width a caller was asked for reaches the fold team: exactly that
    /// many threads, still capped at `MAX_WORKERS` and still floored at the
    /// team's own two, and one thread means no team at all - which is what
    /// `rarfast -mt1` asks for. Below `MIN_PREFIX` nothing starts whatever
    /// is asked, because the serial fold is tens of milliseconds there.
    ///
    /// It moves no byte: every width writes the same record, which
    /// `inline_recovery_folder_team_matches_the_whole_prefix_builder` holds
    /// over 2 to 16 workers against the whole-prefix builder.
    #[cfg(feature = "parallel")]
    #[test]
    fn inline_recovery_folder_takes_the_asked_thread_cap() {
        let cap = |threads: Option<usize>| {
            super::InlineRecoveryFolder::with_thread_cap(super::fold_team::MIN_PREFIX, 5, threads)
                .unwrap()
        };
        let width = |folder: &super::InlineRecoveryFolder| {
            folder.team.as_ref().map(super::fold_team::FoldTeam::width)
        };

        // One thread is a serial fold, as asked.
        assert!(width(&cap(Some(1))).is_none());
        // Two and up are exactly what was asked for, to the cap.
        for asked in 2..=super::fold_team::MAX_WORKERS {
            assert_eq!(width(&cap(Some(asked))), Some(asked), "asked {asked}");
        }
        // Past the cap, the cap - `-mt64` is a legal spelling.
        for asked in [super::fold_team::MAX_WORKERS + 1, 64] {
            assert_eq!(
                width(&cap(Some(asked))),
                Some(super::fold_team::MAX_WORKERS),
                "asked {asked}"
            );
        }
        // Asked for nothing, the host's core count under the same cap -
        // the behaviour every caller had before there was a parameter.
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let host = if cores >= 2 {
            Some(cores.min(super::fold_team::MAX_WORKERS))
        } else {
            None
        };
        assert_eq!(width(&cap(None)), host);
        // And a short prefix starts nothing, however wide the ask.
        let short = super::InlineRecoveryFolder::with_thread_cap(
            super::fold_team::MIN_PREFIX - 2,
            5,
            Some(super::fold_team::MAX_WORKERS),
        )
        .unwrap();
        assert!(short.team.is_none());
    }

    /// The repair folds' team gates are work PER THREAD, floored at what the
    /// 20-thread box measured - the first form of this gate was a flat
    /// 12 MiB and cost 12% end to end on a 32-thread box at a 16 MiB window
    /// (VENDORING.md, bench note section 14).
    #[cfg(feature = "parallel")]
    #[test]
    fn repair_folds_start_a_team_only_from_the_measured_crossover() {
        // The formula at the widths it was measured on, and where the floor
        // still rules.
        for (threads, window, work) in [
            (1usize, 12 << 20, 12 << 20),
            (2, 12 << 20, 12 << 20),
            (6, 12 << 20, 12 << 20),
            (20, 40 << 20, 20 << 20),
            (32, 64 << 20, 32 << 20),
            (64, 128 << 20, 64 << 20),
        ] {
            assert_eq!(
                super::striped_team_min_window_for(threads),
                window,
                "striped gate at {threads} threads"
            );
            assert_eq!(
                super::whole_grid_team_min_work_for(threads),
                work,
                "whole-grid gate at {threads} threads"
            );
        }

        super::with_fold_team_threads(32, || {
            // rarfast `rc`'s own window, and the 16 MiB window that the flat
            // gate let through and lost 12% on.
            assert!(!super::striped_fold_on_team(4 << 20));
            assert!(!super::striped_fold_on_team(16 << 20));
            assert!(!super::striped_fold_on_team((64 << 20) - 2));
            assert!(super::striped_fold_on_team(64 << 20));

            assert!(!super::whole_grid_fold_on_team(1 << 20, 16));
            assert!(super::whole_grid_fold_on_team(4 << 20, 8));
            assert!(super::whole_grid_fold_on_team(usize::MAX, 2));
        });

        super::with_fold_team_threads(2, || {
            assert!(!super::striped_fold_on_team(4 << 20));
            assert!(super::striped_fold_on_team(12 << 20));
            assert!(!super::whole_grid_fold_on_team(1 << 20, 4));
            assert!(super::whole_grid_fold_on_team(12 << 20, 1));
        });
    }

    /// The parity ENCODE takes the whole-grid repair's gate rather than one
    /// of its own, because 16 Sep 2026 measured its curve inside that one on
    /// BOTH boxes (VENDORING.md, bench note section 15): a cold loss at 12
    /// MiB of work on the 32-thread box, where the gate keeps it serial, and
    /// 0.27-0.40x at 64 MiB, where the gate lets it through. It was the one
    /// repair-shaped fold left ungated by the 15 Sep lane, and it has a
    /// production caller - the in-memory RAR 5 writer's recovery record.
    #[cfg(feature = "parallel")]
    #[test]
    fn the_parity_encode_takes_the_whole_grid_gate() {
        super::with_fold_team_threads(32, || {
            // 12 and 16 MiB of work: a cold loss on this width, held serial.
            assert!(!super::whole_grid_fold_on_team(768 << 10, 16));
            assert!(!super::whole_grid_fold_on_team(1 << 20, 16));
            // 64 MiB, where it measured 0.40x cold.
            assert!(super::whole_grid_fold_on_team(4 << 20, 16));
        });
        super::with_fold_team_threads(20, || {
            assert!(!super::whole_grid_fold_on_team(768 << 10, 16));
            assert!(super::whole_grid_fold_on_team(4 << 20, 16));
        });
    }

    /// Both sides of that gate write the same parity, against the per-symbol
    /// reference encoder.
    #[test]
    fn the_parity_encode_writes_the_same_rows_on_both_sides_of_its_team_gate() {
        // Two threads puts the gate at its 12 MiB floor, so the second cell
        // below reaches the TEAM arm on any host.
        #[cfg(feature = "parallel")]
        return super::with_fold_team_threads(2, both_sides_of_the_encode_gate);
        #[cfg(not(feature = "parallel"))]
        both_sides_of_the_encode_gate();
    }

    fn both_sides_of_the_encode_gate() {
        for (shard_len, count) in [(64 * 1024usize, 4usize), ((12 << 20) / 4 + 2, 4)] {
            let data: Vec<Vec<u8>> = (0..count)
                .map(|index| {
                    (0..shard_len)
                        .map(|at| (at as u32).wrapping_mul(40_503 + index as u32) as u8)
                        .collect()
                })
                .collect();
            let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
            assert_eq!(
                encode_parity_shards(&refs, 2).unwrap(),
                super::encode_parity_shards_reference(&refs, 2).unwrap(),
                "shard_len {shard_len}, data {count}"
            );
        }
    }

    /// Both sides of each gate rebuild the same bytes: the striped repair
    /// with a window under and over `STRIPED_TEAM_MIN_WINDOW`, and the
    /// whole-grid repair under and over `WHOLE_GRID_TEAM_MIN_WORK`, against
    /// the per-symbol reference.
    #[test]
    fn repair_folds_rebuild_the_same_bytes_on_both_sides_of_the_team_gate() {
        // Two threads puts both gates at their 12 MiB floor, so a 12 MiB code
        // word reaches the TEAM arm on any box; without this the gates on a
        // wide host would put every affordable test size on the serial arm
        // and the parallel one would never run here.
        #[cfg(feature = "parallel")]
        return super::with_fold_team_threads(2, both_sides_of_the_team_gate);
        #[cfg(not(feature = "parallel"))]
        both_sides_of_the_team_gate();
    }

    fn both_sides_of_the_team_gate() {
        let data_count = 3;
        let shard_len = (12 << 20) + 64;
        let data: Vec<Vec<u8>> = (0..data_count)
            .map(|index| {
                (0..shard_len)
                    .map(|at| {
                        (at as u32).wrapping_mul(2_654_435_761 + index as u32) as u8
                            ^ (at >> 11) as u8
                    })
                    .collect()
            })
            .collect();
        let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let parity = encode_parity_shards(&refs, 2).unwrap();
        let victim = 1;

        let plan = StripeRepairPlan::new(data_count, 2, shard_len, &[victim], &[1]).unwrap();
        for stripe in [(12 << 20) - 2, shard_len] {
            let mut rebuilt = vec![0u8; shard_len];
            repair_shards_striped(
                &plan,
                stripe,
                |index, offset, buf| {
                    buf.copy_from_slice(&data[index][offset..offset + buf.len()]);
                    Ok(())
                },
                |_, offset, buf| {
                    buf.copy_from_slice(&parity[1][offset..offset + buf.len()]);
                    Ok(())
                },
                |_, offset, bytes| {
                    rebuilt[offset..offset + bytes.len()].copy_from_slice(bytes);
                    Ok(())
                },
            )
            .unwrap();
            assert!(
                rebuilt == data[victim],
                "striped rebuild at stripe {stripe}"
            );
        }

        // Three sources of 12 MiB is over the whole-grid gate; a 1 MiB prefix
        // of the same code word's shards is under it.
        for len in [1 << 20, shard_len] {
            let cut: Vec<Vec<u8>> = data.iter().map(|shard| shard[..len].to_vec()).collect();
            let cut_refs: Vec<&[u8]> = cut.iter().map(Vec::as_slice).collect();
            let cut_parity = encode_parity_shards(&cut_refs, 2).unwrap();
            let present: Vec<Option<&[u8]>> = cut
                .iter()
                .enumerate()
                .map(|(index, shard)| (index != victim).then_some(shard.as_slice()))
                .collect();
            let rebuilt = reconstruct_data_shards(&present, &[(0, &cut_parity[0])]).unwrap();
            assert!(
                rebuilt[victim] == cut[victim],
                "whole-grid rebuild at {len} bytes"
            );
        }
    }

    #[test]
    fn gf16_matches_rar5_polynomial_wrap() {
        let gf = Gf16::new();

        assert_eq!(gf.mul(0x8000, 2), 0x100b);
        assert_eq!(gf.mul(0, 0x1234), 0);
        assert_eq!(gf.mul(0x1234, 0), 0);
        assert_eq!(gf.mul(0, 0), 0);
        assert_eq!(gf.mul(1, 0x1234), 0x1234);
    }

    #[test]
    fn shared_gf16_reuses_field_tables() {
        let first = shared_gf16() as *const Gf16;
        let second = shared_gf16() as *const Gf16;

        assert_eq!(first, second);
        assert_eq!(shared_gf16().mul(0x8000, 2), 0x100b);
    }

    #[test]
    fn crc64_xz_matches_reference_vectors() {
        assert_eq!(crc64_xz(b""), 0);
        assert_eq!(crc64_xz(b"123456789"), 0x995d_c9bb_df19_39fa);
        assert_eq!(crc64_xz(b"testtesttest"), 0x7b1c_2d23_0ede_b436);
    }

    #[test]
    fn raw_crc64_state_matches_reference_vector() {
        assert_eq!(crc64_rar_state(b""), 0);
        assert_eq!(crc64_rar_state(b"te\x80st"), 0xb5db_f958_3a6e_ed4a);
    }

    /// The table-driven fold must reproduce the per-word solve exactly:
    /// across damage patterns, non-contiguous recovery rows, shard lengths
    /// that straddle the fold-chunk boundary, and all-zero coefficients.
    #[test]
    fn bulk_recover_matches_per_word_reference() {
        let chunk = super::RECOVER_FOLD_CHUNK;
        let cases: &[(usize, &[usize], &[usize], usize)] = &[
            // (data shards, damaged indices, recovery rows, shard length)
            (4, &[1], &[0], 8),
            (4, &[0, 3], &[0, 1], 500),
            (10, &[2, 5, 9], &[1, 3, 7], 1024),
            (1, &[0], &[0], 2),
            (30, &[0, 15, 29], &[0, 1, 2], chunk - 2),
            (30, &[7], &[4], chunk),
            (30, &[7, 8], &[2, 6], chunk + 38),
            (30, &[7, 8, 9], &[0, 5, 11], 2 * chunk + 66),
        ];
        for &(data_count, damaged, rows, shard_len) in cases {
            let originals: Vec<Vec<u8>> = (0..data_count)
                .map(|index| {
                    (0..shard_len)
                        .map(|offset| {
                            ((offset as u64)
                                .wrapping_mul(0x9E3779B97F4A7C15)
                                .wrapping_add(index as u64 * 0x1234567)
                                >> 29) as u8
                        })
                        .collect()
                })
                .collect();
            let data_refs: Vec<&[u8]> = originals.iter().map(Vec::as_slice).collect();
            let recovery_count = rows.iter().max().unwrap() + 1;
            let parity = encode_parity_shards(&data_refs, recovery_count).unwrap();
            let recovery: Vec<(usize, &[u8])> =
                rows.iter().map(|&row| (row, parity[row].as_slice())).collect();

            let damage = |shards: &mut [Vec<u8>]| {
                for &index in damaged {
                    shards[index].fill(0xAA);
                }
            };
            let mut fast = originals.clone();
            damage(&mut fast);
            let mut reference = originals.clone();
            damage(&mut reference);

            let fast_result = recover_damaged_shards(&mut fast, damaged, &recovery);
            let reference_result =
                recover_damaged_shards_reference(&mut reference, damaged, &recovery);
            assert_eq!(fast_result.is_ok(), reference_result.is_ok());
            assert_eq!(
                fast, reference,
                "kernels diverged: {data_count} shards, {damaged:?} damaged, rows {rows:?}, len {shard_len}"
            );
            if fast_result.is_ok() {
                assert_eq!(fast, originals, "repair did not restore the originals");
            }
        }
    }

    /// The table-driven encoder must match the per-symbol encoder bit for bit.
    #[test]
    fn bulk_encode_matches_per_symbol_reference() {
        for &(data_count, recovery_count, shard_len) in
            &[(1usize, 1usize, 2usize), (5, 3, 998), (12, 7, 70_000)]
        {
            let shards: Vec<Vec<u8>> = (0..data_count)
                .map(|index| {
                    (0..shard_len)
                        .map(|offset| (offset.wrapping_mul(31).wrapping_add(index * 97) >> 3) as u8)
                        .collect()
                })
                .collect();
            let refs: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
            assert_eq!(
                encode_parity_shards(&refs, recovery_count).unwrap(),
                super::encode_parity_shards_reference(&refs, recovery_count).unwrap(),
                "{data_count}+{recovery_count} at {shard_len} B"
            );
        }
    }

    /// The slice-by-8 tables must match the bit-serial fold at every length
    /// around the 8-byte chunk boundary and from any running state.
    #[test]
    fn crc64_table_fold_matches_bitwise_reference() {
        let data: Vec<u8> = (0u32..4096).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        for len in [0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 255, 256, 1024, 4096] {
            for seed in [0u64, CRC64_XZ_SEED, 0x0123_4567_89ab_cdef] {
                assert_eq!(
                    crc64_update(&data[..len], seed),
                    crc64_update_bitwise(&data[..len], seed),
                    "diverged at len {len}, seed {seed:#x}"
                );
            }
        }
        // Incremental folding across an arbitrary split must equal one pass.
        let split = crc64_update(&data[1000..], crc64_update(&data[..1000], CRC64_XZ_SEED));
        assert_eq!(split, crc64_update(&data, CRC64_XZ_SEED));
    }

    #[test]
    fn rar5_prefix_split_produces_even_padded_data_shards() {
        let plan = InlineRecoveryPlan {
            data_shards: 3,
            recovery_shards: 1,
            group_count: 4,
            header_size: 96,
            shard_size: 100,
        };
        let shards = split_prefix_shards(b"abcdefghij", plan).unwrap();

        assert_eq!(
            shards,
            vec![b"abcd".to_vec(), b"efgh".to_vec(), b"ij\0\0".to_vec()]
        );
    }

    #[test]
    fn rar5_prefix_split_rejects_prefix_larger_than_plan_capacity() {
        let plan = InlineRecoveryPlan {
            data_shards: 2,
            recovery_shards: 1,
            group_count: 2,
            header_size: 88,
            shard_size: 90,
        };

        assert_eq!(
            split_prefix_shards(b"abcde", plan),
            Err(Error::PrefixExceedsPlan)
        );
    }

    #[test]
    fn gf16_inverse_round_trips_nonzero_elements() {
        let gf = Gf16::new();

        for value in [1, 2, 3, 0x100b, 0x8000, 0xffff] {
            let inverse = gf.inv(value).unwrap();
            assert_eq!(gf.mul(value, inverse), 1);
        }
        assert_eq!(gf.inv(0), Err(Error::SingularElement));
    }
    /// The tables against the field definition, exhaustively: each exponent
    /// entry is its predecessor times `x` reduced by `0x1100B`, the period is
    /// exactly 65535, every nonzero element's logarithm round-trips, and every
    /// nonzero element has an inverse.
    #[test]
    fn gf16_tables_match_the_field_definition_exhaustively() {
        assert_eq!(GF16_EXP[0], 1);
        for index in 1..GF16_EXP.len() {
            let shifted = u32::from(GF16_EXP[index - 1]) << 1;
            let expected = if shifted > 0xffff {
                shifted ^ 0x1100b
            } else {
                shifted
            };
            assert_eq!(u32::from(GF16_EXP[index]), expected, "exponent {index}");
        }
        assert_eq!(GF16_EXP[FIELD_SIZE], 1, "a^65535 is a^0");
        for power in 0..FIELD_SIZE {
            assert_eq!(usize::from(GF16_LOG[usize::from(GF16_EXP[power])]), power);
        }
        let gf = Gf16::new();
        for value in 1..=u16::MAX {
            assert_eq!(
                gf.mul(value, gf.inv(value).unwrap()),
                1,
                "inverse of {value:#x}"
            );
        }
        assert_eq!(gf.mul(0x8000, 2), 0x100b);

        // And the multiply against a bitwise one that shares nothing with it.
        let bitwise = |mut left: u32, mut right: u32| {
            let mut product = 0;
            while right != 0 {
                if right & 1 != 0 {
                    product ^= left;
                }
                left <<= 1;
                if left > 0xffff {
                    left ^= 0x1100b;
                }
                right >>= 1;
            }
            product as u16
        };
        for left in (0..=u16::MAX).step_by(251) {
            for right in (0..=u16::MAX).step_by(257) {
                assert_eq!(gf.mul(left, right), bitwise(left.into(), right.into()));
            }
        }
    }

    #[test]
    fn rar5_cauchy_encoder_matrix_uses_inverse_xor_denominators() {
        let gf = Gf16::new();
        let matrix = make_encoder_matrix(3, 2).unwrap();

        assert_eq!(matrix.len(), 2);
        assert_eq!(matrix[0].len(), 3);
        for (i, row) in matrix.iter().enumerate() {
            for (j, &cell) in row.iter().enumerate() {
                let denominator = ((i + 3) ^ j) as u16;
                assert_eq!(gf.mul(cell, denominator), 1);
            }
        }
    }

    #[test]
    fn rar5_cauchy_encoder_matrix_rejects_impossible_shard_counts() {
        assert_eq!(make_encoder_matrix(0, 1), Err(Error::TooManyShards));
        assert_eq!(make_encoder_matrix(1, 0), Err(Error::TooManyShards));
        assert_eq!(make_encoder_matrix(65535, 1), Err(Error::TooManyShards));
    }

    #[test]
    fn rar5_recovery_inverse_matrix_solves_reused_equations() {
        let gf = shared_gf16();
        let equations = vec![vec![3, 5], vec![7, 11]];
        let expected = [0x1234, 0xabcd];
        let rhs = equations
            .iter()
            .map(|row| gf.mul(row[0], expected[0]) ^ gf.mul(row[1], expected[1]))
            .collect::<Vec<_>>();

        let inverse = invert_linear_system_matrix(gf, &equations).unwrap();
        let solved = apply_inverse_matrix(gf, &inverse, &rhs).unwrap();

        assert_eq!(solved, expected);
    }

    #[test]
    fn rar5_parity_encoder_generates_systematic_recovery_shards() {
        let first = [1, 0, 2, 0, 3, 0, 4, 0];
        let parity = encode_parity_shards(&[&first], 1).unwrap();

        assert_eq!(parity, [first.to_vec()]);
    }

    #[test]
    fn rar5_parity_encoder_applies_cauchy_matrix_coefficients() {
        let gf = Gf16::new();
        let first = [1, 0, 2, 0];
        let second = [3, 0, 4, 0];
        let matrix = make_encoder_matrix(2, 2).unwrap();
        let parity = encode_parity_shards(&[&first, &second], 2).unwrap();

        for recovery_index in 0..2 {
            for word_index in 0..2 {
                let offset = word_index * 2;
                let left = u16::from_le_bytes([first[offset], first[offset + 1]]);
                let right = u16::from_le_bytes([second[offset], second[offset + 1]]);
                let expected = gf.mul(matrix[recovery_index][0], left)
                    ^ gf.mul(matrix[recovery_index][1], right);
                assert_eq!(
                    u16::from_le_bytes([
                        parity[recovery_index][offset],
                        parity[recovery_index][offset + 1],
                    ]),
                    expected
                );
            }
        }
    }

    #[test]
    fn rar5_inline_recovery_parity_splits_and_encodes_prefix() {
        let prefix = b"RAR5 inline recovery parity payload input";
        let (plan, parity) = encode_inline_recovery_parity(prefix, 10).unwrap();

        assert_eq!(plan, plan_inline_recovery(prefix.len() as u64, 10).unwrap());
        assert_eq!(parity.len(), plan.recovery_shards as usize);
        assert!(parity
            .iter()
            .all(|shard| shard.len() == plan.group_count as usize));

        let data_shards = split_prefix_shards(prefix, plan).unwrap();
        let shard_refs: Vec<&[u8]> = data_shards.iter().map(Vec::as_slice).collect();
        assert_eq!(
            parity,
            encode_parity_shards(&shard_refs, plan.recovery_shards as usize).unwrap()
        );
    }

    #[test]
    fn rar5_structural_inline_recovery_data_writes_chunks_and_crc64() {
        let prefix = b"RAR5 structural inline recovery data";
        let (plan, parity) = encode_inline_recovery_parity(prefix, 10).unwrap();
        let data = build_structural_inline_recovery_data(prefix, 10).unwrap();

        assert_eq!(data.len(), plan.payload_size().unwrap() as usize);
        for (shard_index, payload) in parity.iter().enumerate() {
            let chunk_start = shard_index * plan.shard_size as usize;
            let chunk = &data[chunk_start..chunk_start + plan.shard_size as usize];
            assert_eq!(&chunk[..4], b"{RB}");
            assert_eq!(
                u64::from_le_bytes(chunk[4..12].try_into().unwrap()),
                crc64_xz(&chunk[0x0c..])
            );
            assert_eq!(
                u32::from_le_bytes(chunk[0x0c..0x10].try_into().unwrap()) as u64,
                plan.shard_size
            );
            assert_eq!(
                u32::from_le_bytes(chunk[0x10..0x14].try_into().unwrap()) as u64,
                plan.header_size
            );
            assert_eq!(chunk[0x14], 1);
            assert_eq!(chunk[0x15], 1);
            assert_eq!(
                u64::from_le_bytes(chunk[0x22..0x2a].try_into().unwrap()),
                prefix.len() as u64
            );
            assert_eq!(
                u16::from_le_bytes(chunk[0x3e..0x40].try_into().unwrap()) as usize,
                shard_index
            );
            let shard_ranges = split_prefix_shard_ranges(prefix.len(), plan).unwrap();
            assert_eq!(
                u32::from_le_bytes(chunk[0x1e..0x22].try_into().unwrap()) as usize,
                shard_ranges.last().unwrap().len()
            );
            for (data_index, range) in shard_ranges.iter().enumerate() {
                let state_offset = 0x40 + data_index * 8;
                assert_eq!(
                    u64::from_le_bytes(chunk[state_offset..state_offset + 8].try_into().unwrap()),
                    crc64_rar_state(&prefix[range.clone()])
                );
            }
            assert_eq!(&chunk[plan.header_size as usize..], payload);
        }
    }

    #[test]
    fn rar5_structural_inline_recovery_round_trips_above_64k_groups() {
        let prefix_len = (MAX_WINRAR602_DATA_SHARDS * 0x10000 + 1) as usize;
        let prefix: Vec<u8> = (0..prefix_len).map(|index| index as u8).collect();
        let plan = plan_inline_recovery(prefix.len() as u64, 1).unwrap();
        let recovery_data = build_structural_inline_recovery_data(&prefix, 1).unwrap();

        assert_eq!(plan.header_size, 1672);
        assert_eq!(plan.group_count, 65_538);
        assert_eq!(recovery_data.len(), plan.payload_size().unwrap() as usize);

        // Two groups here (65_536 + 2), so a shard is TWO records, not one.
        let groups = recovery_groups(plan).unwrap();
        assert_eq!(
            groups.iter().map(|group| group.len).collect::<Vec<_>>(),
            vec![65_536, 2]
        );
        for shard_index in 0..plan.recovery_shards as usize {
            let mut cursor = shard_index * plan.shard_size as usize;
            for group in &groups {
                let record_size = plan.header_size as usize + group.len as usize;
                let chunk = &recovery_data[cursor..cursor + record_size];
                assert_eq!(
                    u32::from_le_bytes(chunk[0x0c..0x10].try_into().unwrap()) as usize,
                    record_size,
                    "a record declares its own size, not the shard's span"
                );
                assert_eq!(
                    u32::from_le_bytes(chunk[0x10..0x14].try_into().unwrap()) as u64,
                    plan.header_size
                );
                assert_eq!(
                    u64::from_le_bytes(chunk[0x32..0x3a].try_into().unwrap()),
                    plan.shard_size,
                    "every record still declares the shard's whole span"
                );
                assert_eq!(
                    u16::from_le_bytes(chunk[0x3e..0x40].try_into().unwrap()) as usize,
                    shard_index
                );
                assert_eq!(
                    u64::from_le_bytes(chunk[0x04..0x0c].try_into().unwrap()),
                    crc64_xz(&chunk[0x0c..])
                );
                cursor += record_size;
            }
            assert_eq!(cursor, (shard_index + 1) * plan.shard_size as usize);
        }

        assert_eq!(
            repair_inline_recovery_prefix(&prefix, &recovery_data).unwrap(),
            prefix
        );
        let mut damaged = prefix.clone();
        damaged[0] ^= 0xff;
        assert_eq!(
            repair_inline_recovery_prefix(&damaged, &recovery_data).unwrap(),
            prefix
        );
    }

    #[test]
    fn rar5_structural_inline_recovery_uses_shared_final_state() {
        let prefix: Vec<u8> = (0..(256 * 1024)).map(|index| index as u8).collect();
        let (plan, parity) = encode_inline_recovery_parity(&prefix, 20).unwrap();
        assert!(plan.recovery_shards > 1);
        let data = build_structural_inline_recovery_data(&prefix, 20).unwrap();
        let expected = crc64_rar_state(&parity[0]);

        for shard_index in 0..plan.recovery_shards as usize {
            let chunk_start = shard_index * plan.shard_size as usize;
            let final_state_offset = chunk_start + 0x40 + plan.data_shards as usize * 8;
            assert_eq!(
                u64::from_le_bytes(
                    data[final_state_offset..final_state_offset + 8]
                        .try_into()
                        .unwrap()
                ),
                expected
            );
        }
    }

    #[test]
    fn rar5_parity_encoder_rejects_invalid_shard_shapes() {
        assert_eq!(encode_parity_shards(&[], 1), Err(Error::TooManyShards));
        assert_eq!(
            encode_parity_shards(&[&[1, 2, 3]], 1),
            Err(Error::OddShardSize)
        );
        assert_eq!(
            encode_parity_shards(&[&[1, 2], &[3, 4, 5, 6]], 1),
            Err(Error::ShardSizeMismatch)
        );
    }

    #[test]
    fn rar5_inline_recovery_repairs_single_damaged_data_shard() {
        let prefix: Vec<u8> = (0..32_000).map(|index| (index * 17) as u8).collect();
        let recovery_data = build_structural_inline_recovery_data(&prefix, 20).unwrap();
        let mut damaged = prefix.clone();
        damaged[1500..1537].fill(0xa5);

        let repaired = repair_inline_recovery_prefix(&damaged, &recovery_data).unwrap();

        assert_eq!(repaired, prefix);
    }

    #[test]
    fn rar5_inline_recovery_skips_damaged_recovery_chunks_if_enough_survive() {
        let prefix: Vec<u8> = (0..32_000).map(|index| (index * 13) as u8).collect();
        let mut recovery_data = build_structural_inline_recovery_data(&prefix, 20).unwrap();
        recovery_data[0x48] ^= 0xff;
        let mut damaged = prefix.clone();
        damaged[1024..1300].fill(0xa5);

        let repaired = repair_inline_recovery_prefix(&damaged, &recovery_data).unwrap();

        assert_eq!(repaired, prefix);
    }

    #[test]
    fn rar5_inline_recovery_repairs_multiple_damaged_data_shards() {
        let prefix: Vec<u8> = (0..128_000).map(|index| (index * 31) as u8).collect();
        let recovery_data = build_structural_inline_recovery_data(&prefix, 20).unwrap();
        let mut damaged = prefix.clone();
        damaged[100..500].fill(0x11);
        damaged[4_000..4_400].fill(0x22);
        damaged[9_000..9_400].fill(0x33);

        let repaired = repair_inline_recovery_prefix(&damaged, &recovery_data).unwrap();

        assert_eq!(repaired, prefix);
    }

    #[test]
    fn rar5_inline_recovery_returns_only_repaired_shard_ranges() {
        let prefix: Vec<u8> = (0..128_000).map(|index| (index * 29) as u8).collect();
        let recovery_data = build_structural_inline_recovery_data(&prefix, 20).unwrap();
        let mut damaged = prefix.clone();
        damaged[100..500].fill(0x11);
        damaged[9_000..9_400].fill(0x33);

        let repaired_shards =
            repair_inline_recovery_prefix_shards(prefix.len(), &recovery_data, |range| {
                Ok(damaged[range].to_vec())
            })
            .unwrap();
        assert!(!repaired_shards.is_empty());

        let mut repaired = damaged;
        for (range, data) in repaired_shards {
            assert_eq!(range.len(), data.len());
            repaired[range].copy_from_slice(&data);
        }

        assert_eq!(repaired, prefix);
    }

    /// The buffered shard api ACROSS GROUPS, damaged outside the first one.
    ///
    /// A group is at most 200 x 64 KiB, so anything under ~13 MB has exactly
    /// one and every earlier test of this api sat inside it. With two groups
    /// the second one's CRC table is a different table: taking the first
    /// record's for the whole set called all 200 shards damaged and the repair
    /// failed for want of parity it did not need.
    #[test]
    fn rar5_inline_recovery_shards_repair_damage_in_a_later_group() {
        // 200 * 64 KiB is exactly one group, so a little past it is two.
        let prefix_len = (MAX_WINRAR602_DATA_SHARDS * 0x10000) as usize + 300_000;
        let prefix: Vec<u8> = (0..prefix_len).map(|index| (index * 7) as u8).collect();
        let recovery_data = build_structural_inline_recovery_data(&prefix, 10).unwrap();

        let plan = plan_inline_recovery(prefix.len() as u64, 10).unwrap();
        let groups = recovery_groups(plan).unwrap();
        assert!(
            groups.len() >= 2,
            "this test is pointless with a single group"
        );
        assert!(prefix.len() as u64 > 13_107_200, "must exceed one group");

        // One shard in the LAST group and, on a different shard, one in the
        // first: the two groups have to be solved independently for both to
        // come back.
        let last = *groups.last().unwrap();
        let late_hit = 3 * plan.group_count as usize + last.offset as usize + 128;
        let early_hit = 11 * plan.group_count as usize + 64;
        assert!(late_hit < prefix.len() && early_hit < prefix.len());
        let mut damaged = prefix.clone();
        damaged[late_hit..late_hit + 512].fill(0x5a);
        damaged[early_hit..early_hit + 512].fill(0xa5);

        let patches = repair_inline_recovery_prefix_shards(prefix.len(), &recovery_data, |range| {
            Ok(damaged[range].to_vec())
        })
        .unwrap();
        assert!(!patches.is_empty(), "the damage must be found at all");

        // The caller streams these out in one forward pass, so they must be
        // ascending and disjoint.
        let mut cursor = 0usize;
        for (range, data) in &patches {
            assert_eq!(range.len(), data.len());
            assert!(
                range.start >= cursor,
                "patches must be ascending and disjoint: {range:?} after {cursor}"
            );
            cursor = range.end;
        }

        let mut repaired = damaged;
        for (range, data) in patches {
            repaired[range].copy_from_slice(&data);
        }
        assert_eq!(
            repaired, prefix,
            "a multi-group buffered repair must be byte-exact"
        );
    }

    /// The same shape with NO damage: a multi-group archive must come back
    /// with nothing to patch. Before the per-group fix this reported every
    /// shard of every group past the first as damaged.
    #[test]
    fn rar5_inline_recovery_shards_report_a_clean_multi_group_prefix_as_clean() {
        let prefix_len = (MAX_WINRAR602_DATA_SHARDS * 0x10000) as usize + 300_000;
        let prefix: Vec<u8> = (0..prefix_len).map(|index| (index * 7) as u8).collect();
        let recovery_data = build_structural_inline_recovery_data(&prefix, 10).unwrap();
        assert!(recovery_groups(plan_inline_recovery(prefix.len() as u64, 10).unwrap())
            .unwrap()
            .len()
            >= 2);

        let patches = repair_inline_recovery_prefix_shards(prefix.len(), &recovery_data, |range| {
            Ok(prefix[range].to_vec())
        })
        .unwrap();

        assert!(patches.is_empty(), "an intact prefix needs no patches");
    }

    #[test]
    fn rar5_inline_recovery_archive_scans_chunks_and_repairs_prefix() {
        let prefix: Vec<u8> = (0..32_000).map(|index| (index * 13) as u8).collect();
        let recovery_data = build_structural_inline_recovery_data(&prefix, 20).unwrap();
        let mut archive = prefix.clone();
        archive.extend_from_slice(b"service header bytes before chunks");
        archive.extend_from_slice(&recovery_data);
        archive.extend_from_slice(b"end bytes");
        let mut damaged = archive.clone();
        damaged[256..320].fill(0x5a);

        let repaired = repair_inline_recovery_archive(&damaged).unwrap();

        assert_eq!(repaired, archive);
    }

    #[test]
    fn rar5_inline_recovery_archive_accepts_healthy_archive() {
        let prefix: Vec<u8> = (0..32_000).map(|index| (index * 17) as u8).collect();
        let recovery_data = build_structural_inline_recovery_data(&prefix, 20).unwrap();
        let mut archive = prefix.clone();
        archive.extend_from_slice(b"service header bytes before chunks");
        archive.extend_from_slice(&recovery_data);
        archive.extend_from_slice(b"end bytes");

        let repaired = repair_inline_recovery_archive(&archive).unwrap();

        assert_eq!(repaired, archive);
    }

    #[test]
    fn rar5_inline_recovery_rejects_unrepairable_damage_count() {
        let prefix = b"small prefix with only one parity shard".repeat(100);
        let recovery_data = build_structural_inline_recovery_data(&prefix, 1).unwrap();
        let mut damaged = prefix.clone();
        damaged[0] ^= 0xff;
        damaged[1024] ^= 0xff;

        assert_eq!(
            repair_inline_recovery_prefix(&damaged, &recovery_data),
            Err(Error::TooManyDamagedShards)
        );
    }

    /// Build a CRC-valid `{RB}` record with arbitrary plan fields, so the
    /// hostile-input tests below never have to construct (or allocate) the
    /// enormous thing the record merely *claims*.
    fn forged_record(
        protected_size: u64,
        group_count: u64,
        data_shards: u16,
        parity_len: usize,
    ) -> Vec<u8> {
        let header_size = 0x48usize + data_shards as usize * 8;
        let total_size = header_size + parity_len;
        let mut rec = vec![0u8; total_size];
        rec[..4].copy_from_slice(b"{RB}");
        rec[0x0c..0x10].copy_from_slice(&(total_size as u32).to_le_bytes());
        rec[0x10..0x14].copy_from_slice(&(header_size as u32).to_le_bytes());
        rec[0x14] = 1;
        rec[0x15] = 1;
        rec[0x22..0x2a].copy_from_slice(&protected_size.to_le_bytes());
        rec[0x2a..0x32].copy_from_slice(&group_count.to_le_bytes());
        rec[0x32..0x3a].copy_from_slice(&(total_size as u64).to_le_bytes());
        rec[0x3a..0x3c].copy_from_slice(&data_shards.to_le_bytes());
        rec[0x3c..0x3e].copy_from_slice(&1u16.to_le_bytes());
        rec[0x3e..0x40].copy_from_slice(&0u16.to_le_bytes());
        let crc = crc64_xz(&rec[0x0c..]);
        rec[0x04..0x0c].copy_from_slice(&crc.to_le_bytes());
        rec
    }

    /// A record's plan sizes an allocation, so it has to be affordable before
    /// anything acts on it. data_shards is a u16 and group_count only had to
    /// match this record's own parity length, so a ~590 KB file could declare
    /// a 4.29 GB shard grid; Rust answers allocation failure with abort, so
    /// that is the daemon killed by a downloaded file.
    #[test]
    fn rar5_inline_recovery_rejects_a_plan_larger_than_the_file() {
        let record = forged_record(4096, 65_536, 65_535, 65_536);
        assert_eq!(65_535u64 * 65_536, 4_294_901_760, "the plan claims 4.29 GB");
        assert!(record.len() < 700 * 1024, "but the fixture stays tiny");

        let mut archive = b"Rar!\x1a\x07\x01\x00".to_vec();
        archive.extend_from_slice(&record);

        assert_eq!(
            repair_inline_recovery_archive(&archive),
            Err(Error::BadRecoveryChunk)
        );
    }

    /// Geometry read off real WinRAR 7.23 output (`rar a -ma5 -m0 -rr5p`).
    ///
    /// These are the numbers the format ceiling was hiding: below one group
    /// the old single-record arithmetic agreed with RARLab by accident, and
    /// above it every field but `group_count` disagreed. Pinning measured
    /// archives here is what stops the layout drifting back to a guess -
    /// every recovery test besides this one round-trips our own writer, so
    /// nothing else in the suite would notice.
    #[test]
    fn rar5_plan_matches_real_winrar_geometry() {
        // 16 MB archive: two groups, 65_536 + 18_352.
        let plan = plan_inline_recovery(16_777_374, 5).unwrap();
        assert_eq!(plan.data_shards, 200);
        assert_eq!(plan.recovery_shards, 10);
        assert_eq!(plan.group_count, 83_888);
        assert_eq!(plan.header_size, 1_672);
        assert_eq!(plan.shard_size, 87_232);
        assert_eq!(
            recovery_groups(plan)
                .unwrap()
                .iter()
                .map(|group| group.len)
                .collect::<Vec<_>>(),
            vec![65_536, 18_352]
        );

        // 128 MB archive: eleven groups, ten full and a short tail.
        let plan = plan_inline_recovery(134_217_886, 5).unwrap();
        assert_eq!(plan.group_count, 671_090);
        assert_eq!(plan.shard_size, 689_482);
        let groups = recovery_groups(plan).unwrap();
        assert_eq!(groups.len(), 11);
        assert!(groups[..10].iter().all(|group| group.len == 65_536));
        assert_eq!(groups[10].len, 671_090 - 10 * 65_536);
        assert_eq!(
            groups.iter().map(|group| group.len).sum::<u64>(),
            plan.group_count,
            "a shard's groups must tile its whole parity row"
        );
    }

    /// A two-full-group plan: both groups carry 64 KiB of parity, so parity
    /// length cannot tell one from the other.
    fn two_full_group_plan() -> InlineRecoveryPlan {
        let plan = InlineRecoveryPlan {
            data_shards: 4,
            recovery_shards: 4,
            group_count: 2 * RAR5_RECOVERY_PARITY_PER_RECORD_MAX,
            header_size: 0x48 + 4 * 8,
            shard_size: 0,
        };
        let plan = InlineRecoveryPlan {
            shard_size: shard_record_span(plan).unwrap(),
            ..plan
        };
        assert_eq!(recovery_groups(plan).unwrap().len(), 2);
        plan
    }

    /// Records as they sit in the file: shard-index-major, every group of
    /// shard 0, then every group of shard 1, starting at `base`.
    fn laid_out_records(plan: InlineRecoveryPlan, base: u64) -> Vec<(u64, usize, u64)> {
        let groups = recovery_groups(plan).unwrap();
        let span = shard_record_span(plan).unwrap();
        let mut records = Vec::new();
        for shard in 0..plan.recovery_shards as usize {
            let mut cursor = base + shard as u64 * span;
            for group in &groups {
                records.push((cursor, shard, group.len));
                cursor += plan.header_size + group.len;
            }
        }
        records
    }

    /// The recovery-area base is inferred from the earliest SURVIVING record.
    /// Lose every group-0 record to CRC damage and the group-1 records look
    /// exactly like group-0 records one boundary further on - same offset
    /// arithmetic, same parity length. Assigning them to group 0 would repair
    /// group 0's ranges out of group 1's parity and return success, so an
    /// undecidable layout has to fail closed instead.
    #[test]
    fn rar5_recovery_base_refuses_an_ambiguous_layout() {
        let plan = two_full_group_plan();
        // Far enough in that an earlier base is arithmetically possible -
        // otherwise the guard has nothing to weigh.
        let base = 200_000;
        let all = laid_out_records(plan, base);

        // Healthy: every record present, every group correctly identified.
        let assigned = assign_recovery_groups(plan, &all, 0).unwrap();
        assert_eq!(
            assigned,
            (0..plan.recovery_shards as usize)
                .flat_map(|_| [Some(0), Some(1)])
                .collect::<Vec<_>>()
        );

        // Every group-0 record CRC-damaged (so absent), every group-1 record
        // intact: the base is no longer decidable from what survived.
        let survivors: Vec<_> = all.iter().copied().skip(1).step_by(2).collect();
        assert_eq!(survivors.len(), plan.recovery_shards as usize);
        assert_eq!(
            assign_recovery_groups(plan, &survivors, 0),
            Err(Error::BadRecoveryChunk),
            "assigning the survivors to group 0 would rebuild it from the wrong parity"
        );

        // The floor settles it when the caller knows one: with no room for a
        // record before them, the survivors can only BE group 0 - which is
        // also the ordinary healthy case, where the recovery area starts
        // immediately after the data it protects.
        let assigned = assign_recovery_groups(plan, &survivors, base + 1).unwrap();
        assert!(assigned.iter().all(|group| *group == Some(0)));

        // Losing only SOME group-0 records leaves the base pinned, and every
        // survivor keeps its true group.
        let mut partial = all.clone();
        partial.remove(2); // shard 1's group-0 record
        let assigned = assign_recovery_groups(plan, &partial, 0).unwrap();
        assert_eq!(assigned[0], Some(0));
        assert_eq!(assigned[1], Some(1));
        assert_eq!(assigned[2], Some(1));
    }

    /// The guard must stay silent on healthy sets, including the ordinary
    /// shape: several full groups and a short tail.
    #[test]
    fn rar5_recovery_base_accepts_a_healthy_three_group_set() {
        let plan = InlineRecoveryPlan {
            data_shards: 4,
            recovery_shards: 4,
            group_count: 2 * RAR5_RECOVERY_PARITY_PER_RECORD_MAX + 4096,
            header_size: 0x48 + 4 * 8,
            shard_size: 0,
        };
        let plan = InlineRecoveryPlan {
            shard_size: shard_record_span(plan).unwrap(),
            ..plan
        };
        assert_eq!(recovery_groups(plan).unwrap().len(), 3);
        let all = laid_out_records(plan, 200_000);
        let assigned = assign_recovery_groups(plan, &all, 0).unwrap();
        assert!(assigned.chunks(3).all(|shard| shard == [Some(0), Some(1), Some(2)]));

        // Damage that takes out records WITHIN a group leaves the base pinned
        // by the survivors of the others.
        let survivors: Vec<_> = all
            .iter()
            .copied()
            .enumerate()
            .filter(|(index, _)| *index != 4 && *index != 8)
            .map(|(_, record)| record)
            .collect();
        let assigned = assign_recovery_groups(plan, &survivors, 0).unwrap();
        assert_eq!(assigned[..3], [Some(0), Some(1), Some(2)]);
    }

    /// Damage in a group OTHER than the first, which is the case the old
    /// single-group reader could not even see.
    #[test]
    fn rar5_repairs_damage_in_a_later_group() {
        // Three groups: 65_536 * 2 + a tail.
        let prefix_len = (MAX_WINRAR602_DATA_SHARDS * 0x10000 * 2 + 4096) as usize;
        let prefix: Vec<u8> = (0..prefix_len).map(|index| (index * 7) as u8).collect();
        let plan = plan_inline_recovery(prefix.len() as u64, 5).unwrap();
        let groups = recovery_groups(plan).unwrap();
        assert!(groups.len() >= 3, "need a multi-group archive to mean anything");

        let recovery_data = build_structural_inline_recovery_data(&prefix, 5).unwrap();
        assert_eq!(
            repair_inline_recovery_prefix(&prefix, &recovery_data).unwrap(),
            prefix,
            "an undamaged prefix must come back untouched"
        );

        // One byte inside the LAST group of data shard 3.
        let last = *groups.last().unwrap();
        let hit = (3 * plan.group_count + last.offset) as usize + 5;
        assert!(hit < prefix.len());
        let mut damaged = prefix.clone();
        damaged[hit] ^= 0xff;
        assert_eq!(
            repair_inline_recovery_prefix(&damaged, &recovery_data).unwrap(),
            prefix
        );

        // And damage in two different groups at once, which only works
        // because each group is solved against its own parity.
        let mut damaged = prefix.clone();
        damaged[hit] ^= 0xff;
        // Shard 1, written as a named index rather than `1 *
        // plan.group_count` so it still reads as the parallel of the
        // shard-3 line above without tripping `identity_op`.
        let shard = 1u64;
        damaged[(shard * plan.group_count + groups[1].offset) as usize + 9] ^= 0xff;
        assert_eq!(
            repair_inline_recovery_prefix(&damaged, &recovery_data).unwrap(),
            prefix
        );
    }

    /// The plan bound is derived from the format's own arithmetic, so it must
    /// not creep down onto legitimate archives: this is the widest real plan
    /// (group_count rounded up to even is what makes capacity exceed the
    /// protected size at all).
    #[test]
    fn rar5_inline_recovery_plan_bound_accepts_the_widest_real_archive() {
        let prefix_len = (MAX_WINRAR602_DATA_SHARDS * 0x10000 + 1) as usize;
        let prefix: Vec<u8> = (0..prefix_len).map(|index| index as u8).collect();
        let plan = plan_inline_recovery(prefix.len() as u64, 1).unwrap();
        let capacity = plan.data_shards * plan.group_count;
        assert!(
            capacity > prefix.len() as u64,
            "the even-rounding overshoot is what the bound has to allow"
        );
        assert!(capacity <= prefix.len() as u64 + 2 * plan.data_shards);

        let recovery_data = build_structural_inline_recovery_data(&prefix, 1).unwrap();
        assert!(find_inline_recovery_chunks(&recovery_data).is_ok());
    }

    /// The GF16 kernel walks two-byte symbols, so an odd shard length reads
    /// one past the end. `repair_inline_recovery_prefix_shards` guarded that,
    /// but the raw-scan path a damaged download actually takes goes through
    /// `repair_inline_recovery_prefix`, which did not: a downloaded file could
    /// panic the process.
    #[test]
    fn rar5_inline_recovery_rejects_odd_group_count_without_panicking() {
        for group_count in [1u64, 3, 5, 65_535] {
            let record = forged_record(group_count * 2, group_count, 2, group_count as usize);
            let mut archive = b"Rar!\x1a\x07\x01\x00".to_vec();
            archive.extend_from_slice(&record);
            assert_eq!(
                repair_inline_recovery_archive(&archive),
                Err(Error::BadRecoveryChunk),
                "odd group_count {group_count} must be refused, not indexed past"
            );
        }
    }

    /// Even with every caller validated, the kernel refuses odd/short input
    /// itself - the panic above happened because one caller was trusted.
    #[test]
    fn rar5_recover_damaged_shards_refuses_odd_and_short_rows() {
        let mut odd = vec![vec![0u8; 3], vec![0u8; 3]];
        let parity = vec![0u8; 3];
        assert_eq!(
            recover_damaged_shards(&mut odd, &[0], &[(0, parity.as_slice())]),
            Err(Error::OddShardSize)
        );

        let mut ragged = vec![vec![0u8; 4], vec![0u8; 6]];
        let parity = vec![0u8; 4];
        assert_eq!(
            recover_damaged_shards(&mut ragged, &[0], &[(0, parity.as_slice())]),
            Err(Error::ShardSizeMismatch)
        );

        let mut even = vec![vec![0u8; 4], vec![0u8; 4]];
        let short = vec![0u8; 2];
        assert_eq!(
            recover_damaged_shards(&mut even, &[0], &[(0, short.as_slice())]),
            Err(Error::ShardSizeMismatch)
        );
    }

    /// Rejected candidates resume at start + 1 and each one CRC64s to its
    /// declared end, so overlapping markers re-hash almost the same span every
    /// byte. Without a budget a 4 MiB volume is ~110 GB of bitwise CRC - an
    /// unkillable job from a file that arrived off the wire.
    #[test]
    fn rar5_inline_recovery_scan_is_not_quadratic_on_dense_markers() {
        let len = 4 * 1024 * 1024;
        let mut hostile = vec![0x41u8; len];
        hostile[..8].copy_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut planted = 0;
        let mut pos = 8;
        while pos + 0x48 < len {
            hostile[pos..pos + 4].copy_from_slice(b"{RB}");
            // Reach to EOF so each candidate asks for a full-suffix hash, and
            // leave the stored CRC as junk so it is always rejected.
            hostile[pos + 0x0c..pos + 0x10]
                .copy_from_slice(&((len - pos) as u32).to_le_bytes());
            hostile[pos + 0x10..pos + 0x14].copy_from_slice(&0x48u32.to_le_bytes());
            planted += 1;
            pos += 80;
        }
        assert!(planted > 50_000, "{planted} markers is not a dense fixture");

        let probe = crate::recovery::workgauge::probe();
        let result = repair_inline_recovery_archive(&hostile);
        let hashed = probe.scanned_bytes();

        assert!(result.is_err(), "junk must not repair");
        // The claim is about the WORK, not the clock. `find_inline_recovery_chunks`
        // budgets `4 * len` (floor 16 MiB) bytes of CRC64 and tests that
        // budget BEFORE each candidate, so the sum can overshoot by at most
        // one whole-input hash: `5 * len` is the arithmetic ceiling, and an
        // unbudgeted scan of this fixture is ~110 GB, four orders past it.
        // This was `elapsed.as_secs() < 5` until 16 Sep 2026, which measured
        // the box: nightly's `one-process-loaded` runs this suite under
        // deliberate load, and a mutation census was told this test had
        // "caught" a mutation it had not.
        let ceiling = 5 * len as u64;
        assert!(
            hashed <= ceiling,
            "scan hashed {hashed} bytes of a {len}-byte input, past the {ceiling} \
             the budget allows - the hash budget is not bounding it"
        );
        // ...and it must still have DONE the work: a scan that refused
        // everything up front would satisfy the ceiling above while testing
        // nothing. The first candidate alone declares a record reaching EOF.
        assert!(
            hashed > len as u64 / 2,
            "scan hashed only {hashed} bytes - it never validated a candidate, \
             so the ceiling above proves nothing"
        );
    }

    #[test]
    fn rar5_reconstruct_data_shards_repairs_missing_shards_from_parity() {
        let first = b"abcdefgh".to_vec();
        let second = b"ijklmnop".to_vec();
        let third = b"qrstuvwx".to_vec();
        let refs = [first.as_slice(), second.as_slice(), third.as_slice()];
        let parity = encode_parity_shards(&refs, 2).unwrap();

        let reconstructed = reconstruct_data_shards(
            &[Some(&first), None, Some(&third)],
            &[(0, parity[0].as_slice())],
        )
        .unwrap();

        assert_eq!(reconstructed[0], first);
        assert_eq!(reconstructed[1], second);
        assert_eq!(reconstructed[2], third);
    }

    #[test]
    fn rar5_reconstruct_data_shards_repairs_multiple_missing_shards() {
        let first = b"abcdefgh".to_vec();
        let second = b"ijklmnop".to_vec();
        let third = b"qrstuvwx".to_vec();
        let refs = [first.as_slice(), second.as_slice(), third.as_slice()];
        let parity = encode_parity_shards(&refs, 2).unwrap();

        let reconstructed = reconstruct_data_shards(
            &[None, Some(&second), None],
            &[(0, parity[0].as_slice()), (1, parity[1].as_slice())],
        )
        .unwrap();

        assert_eq!(reconstructed[0], first);
        assert_eq!(reconstructed[1], second);
        assert_eq!(reconstructed[2], third);
    }

    /// One buffer is padded per declared slot, so feasibility has to be settled
    /// before the padding starts: a slot is only recoverable from an
    /// independent recovery row, and reserving the grid to discover there are
    /// not enough rows is exactly the allocation a hostile volume wants.
    #[test]
    fn rar5_reconstruct_refuses_more_missing_slots_than_recovery_rows() {
        let parity = vec![0u8; 8];
        assert_eq!(
            reconstruct_data_shards(&[None, None], &[(0, parity.as_slice())]),
            Err(Error::TooManyDamagedShards)
        );

        // Two copies of one row restate one equation - no extra repair
        // capacity, so they must not license a second missing slot.
        assert_eq!(
            reconstruct_data_shards(
                &[None, None],
                &[(0, parity.as_slice()), (0, parity.as_slice())]
            ),
            Err(Error::TooManyDamagedShards)
        );
    }

    /// The slot count comes from a `u16` in a header that costs 12 bytes per
    /// slot to declare, so it is never a safe multiplier for a payload-sized
    /// allocation. Both bounds are checked while the grid is still notional.
    #[test]
    fn rar5_reconstruct_refuses_a_grid_beyond_the_allocation_bounds() {
        let parity = vec![0u8; 2];
        let too_many: Vec<Option<&[u8]>> = vec![None; MAX_RECONSTRUCTION_SHARDS + 1];
        assert_eq!(
            reconstruct_data_shards(&too_many, &[(0, parity.as_slice())]),
            Err(Error::ReconstructionTooLarge)
        );

        // Within the slot bound, but the payload size puts the grid just over
        // the byte bound.
        let wide_parity = vec![0u8; 2 * 1024 * 1024 + 2];
        let slots: Vec<Option<&[u8]>> = vec![None; MAX_RECONSTRUCTION_SHARDS];
        assert_eq!(
            reconstruct_data_shards(&slots, &[(0, wide_parity.as_slice())]),
            Err(Error::ReconstructionTooLarge)
        );

        // A row numbered near the u16 ceiling sizes the encoder matrix, which
        // is (highest row + 1) x slots even when only one row was supplied.
        assert_eq!(
            reconstruct_data_shards(
                &[None, Some(parity.as_slice())],
                &[(MAX_RECONSTRUCTION_SHARDS, parity.as_slice())]
            ),
            Err(Error::ReconstructionTooLarge)
        );
    }

    /// Shard bytes generated on demand instead of stored, so a test can
    /// address a volume far larger than it could hold. Every shard is a
    /// single repeated 16-bit symbol, which makes each recovery row a single
    /// repeated symbol too - the GF math stays real while both sides of it
    /// remain computable in O(data_count) rather than O(shard_len).
    struct ConstantShards {
        symbols: Vec<u16>,
        /// Largest single window any callback was asked for.
        peak_window: std::cell::Cell<usize>,
    }

    impl ConstantShards {
        fn new(data_count: usize) -> Self {
            Self {
                // Distinct non-zero symbols: an all-zero set would make the
                // parity trivially zero and prove nothing about the solve.
                symbols: (0..data_count).map(|i| (i as u16) * 7 + 3).collect(),
                peak_window: std::cell::Cell::new(0),
            }
        }

        fn parity_symbol(&self, row: usize) -> u16 {
            let gf = shared_gf16();
            let matrix = make_encoder_matrix(self.symbols.len(), row + 1).unwrap();
            self.symbols
                .iter()
                .enumerate()
                .fold(0u16, |sum, (index, &symbol)| {
                    sum ^ gf.mul(matrix[row][index], symbol)
                })
        }

        fn fill(&self, symbol: u16, buf: &mut [u8]) {
            self.peak_window.set(self.peak_window.get().max(buf.len()));
            for word in buf.chunks_exact_mut(2) {
                word.copy_from_slice(&symbol.to_le_bytes());
            }
        }
    }

    #[test]
    fn rar5_striped_repair_matches_the_whole_grid_result() {
        // Same inputs through both kernels: the striped path must be a
        // memory shape change, not a different reconstruction.
        let shards: Vec<Vec<u8>> = (0..6)
            .map(|i| (0..64).map(|b| (i * 31 + b * 7) as u8).collect())
            .collect();
        let refs: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
        let parity = encode_parity_shards(&refs, 3).unwrap();

        for damaged in [vec![2usize], vec![0, 5], vec![1, 3, 4]] {
            let rows: Vec<usize> = (0..damaged.len()).collect();
            let mut available: Vec<Option<&[u8]>> =
                refs.iter().map(|shard| Some(*shard)).collect();
            for &index in &damaged {
                available[index] = None;
            }
            let recovery: Vec<(usize, &[u8])> =
                rows.iter().map(|&r| (r, parity[r].as_slice())).collect();
            let expected = reconstruct_data_shards(&available, &recovery).unwrap();

            let plan = StripeRepairPlan::new(shards.len(), 3, 64, &damaged, &rows).unwrap();
            let mut rebuilt = vec![vec![0u8; 64]; damaged.len()];
            // A stripe that does not divide the shard exercises the short
            // trailing window.
            repair_shards_striped(
                &plan,
                20,
                |index, offset, buf| {
                    buf.copy_from_slice(&shards[index][offset..offset + buf.len()]);
                    Ok(())
                },
                |slot, offset, buf| {
                    buf.copy_from_slice(&parity[rows[slot]][offset..offset + buf.len()]);
                    Ok(())
                },
                |slot, offset, bytes| {
                    rebuilt[slot][offset..offset + bytes.len()].copy_from_slice(bytes);
                    Ok(())
                },
            )
            .unwrap();

            for (slot, &index) in plan.damaged().iter().enumerate() {
                assert_eq!(rebuilt[slot], shards[index], "damaged set {damaged:?}");
                assert_eq!(rebuilt[slot], expected[index]);
            }
        }
    }

    #[test]
    fn rar5_striped_repair_reads_overlapped_match_the_serial_arm_byte_for_byte() {
        // The read/fold split is a SCHEDULING change: the same sources, in the
        // same order, into the same rows. So the only thing worth asserting is
        // that it is invisible in the output - and the arm a unit test would
        // otherwise never reach, because `read_fold_overlap`'s gate wants more
        // window than a test can afford to build, is forced here. Stripe
        // lengths that do not divide the shard, one larger than it, and the
        // 2-byte minimum, so the short trailing window and the per-stripe rhs
        // reset are both crossed on the overlapped arm.
        for &shard_len in &[2usize, 64, 66, 250] {
            let shards: Vec<Vec<u8>> = (0..5)
                .map(|i| (0..shard_len).map(|b| (i * 97 + b * 31 + 5) as u8).collect())
                .collect();
            let refs: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
            let parity = encode_parity_shards(&refs, 2).unwrap();

            for damaged in [vec![0usize], vec![2], vec![1, 4]] {
                let rows: Vec<usize> = (0..damaged.len()).collect();
                let plan =
                    StripeRepairPlan::new(shards.len(), 2, shard_len, &damaged, &rows).unwrap();
                for &stripe in &[2usize, 4, 64, shard_len, shard_len + 2] {
                    if stripe == 0 || !stripe.is_multiple_of(2) {
                        continue;
                    }
                    let run = |overlap: bool| {
                        let mut rebuilt = vec![vec![0u8; shard_len]; damaged.len()];
                        super::with_read_fold_overlap(overlap, || {
                            repair_shards_striped(
                                &plan,
                                stripe,
                                |index, offset, buf| {
                                    buf.copy_from_slice(
                                        &shards[index][offset..offset + buf.len()],
                                    );
                                    Ok(())
                                },
                                |slot, offset, buf| {
                                    buf.copy_from_slice(
                                        &parity[rows[slot]][offset..offset + buf.len()],
                                    );
                                    Ok(())
                                },
                                |slot, offset, bytes| {
                                    rebuilt[slot][offset..offset + bytes.len()]
                                        .copy_from_slice(bytes);
                                    Ok(())
                                },
                            )
                        })
                        .unwrap();
                        rebuilt
                    };
                    let serial = run(false);
                    let overlapped = run(true);
                    assert_eq!(
                        serial, overlapped,
                        "shard_len={shard_len} stripe={stripe} damaged={damaged:?}"
                    );
                    for (slot, &index) in plan.damaged().iter().enumerate() {
                        assert_eq!(overlapped[slot], shards[index], "overlapped arm rebuild");
                    }
                }
            }
        }
    }

    #[test]
    fn rar5_striped_repair_fails_rather_than_hangs_when_its_fold_worker_dies() {
        // nzbfast issue 115. The overlapped arm's main thread waits on the
        // fold worker's replies; it used to hold a sender of that channel
        // itself, so a worker that died left the wait with nothing to end it
        // and the repair parked forever at no CPU. Kill the worker at its
        // first window and the repair must come back with an error - on a
        // thread of its own with `recv_timeout`, because a regression here is
        // a hang, and a hang must fail this test rather than the suite.
        const STRIPE: usize = 18; // no other test folds an 18-byte window
        let shard_len = 250usize;
        let shards: Vec<Vec<u8>> = (0..5)
            .map(|i| (0..shard_len).map(|b| (i * 97 + b * 31 + 5) as u8).collect())
            .collect();
        let refs: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
        let parity = encode_parity_shards(&refs, 2).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let damaged = [1usize];
            let rows = [0usize];
            let plan = StripeRepairPlan::new(shards.len(), 2, shard_len, &damaged, &rows).unwrap();
            let result = super::with_read_fold_overlap(true, || {
                super::fold_worker_panics_override()
                    .store(STRIPE, std::sync::atomic::Ordering::Relaxed);
                let result = repair_shards_striped(
                    &plan,
                    STRIPE,
                    |index, offset, buf| {
                        buf.copy_from_slice(&shards[index][offset..offset + buf.len()]);
                        Ok(())
                    },
                    |slot, offset, buf| {
                        buf.copy_from_slice(&parity[rows[slot]][offset..offset + buf.len()]);
                        Ok(())
                    },
                    |_, _, _| Ok(()),
                );
                super::fold_worker_panics_override()
                    .store(0, std::sync::atomic::Ordering::Relaxed);
                result
            });
            let _ = done_tx.send(result.is_err());
        });
        let failed = done_rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the repair hung on a dead fold worker instead of failing");
        assert!(failed, "a repair whose fold never ran must not report success");
    }

    #[test]
    fn rar5_striped_repair_read_overlap_gate_matches_the_measured_threshold() {
        // The gate is a size, not a thread count: nothing about it scales with
        // the host, which is the whole difference from the fold-team gates
        // beside it. Pin both sides of 4 MiB of total window, and that the
        // shape of the split - a few big windows or many small ones - does not
        // matter, only their product.
        assert!(!super::read_fold_overlap(64 << 10, 16));
        assert!(!super::read_fold_overlap((4 << 20) - 2, 1));
        assert!(super::read_fold_overlap(4 << 20, 1));
        assert!(super::read_fold_overlap(64 << 10, 64));
        assert!(super::read_fold_overlap(21 << 20, 17), "rarfast rc's own shape");
        // A degenerate repair must not multiply its way into the arm.
        assert!(!super::read_fold_overlap(0, usize::MAX));
        assert!(!super::read_fold_overlap(2, 0));
    }

    #[test]
    fn rar5_striped_repair_working_bytes_reserve_both_read_windows() {
        // The overlapped arm holds the window it is folding and the window it
        // is reading at once, and the budget has to have been told: a caller
        // sizing a stripe from `stripe_len_for_budget` must not then allocate
        // past the budget it asked about.
        let plan = StripeRepairPlan::new(6, 3, 1 << 20, &[2], &[0]).unwrap();
        assert_eq!(plan.working_bytes(1000), 4000);
        let budget = 40_000u64;
        let stripe = plan.stripe_len_for_budget(budget).unwrap();
        assert!(
            plan.working_bytes(stripe) <= budget,
            "stripe {stripe} needs {} of a {budget} budget",
            plan.working_bytes(stripe)
        );
    }

    #[test]
    fn rar5_striped_repair_agrees_with_the_whole_grid_at_every_stripe_size() {
        // The stripe length is the parameter most likely to hide an off-by-one:
        // it interacts with the short trailing stripe, the 2-byte symbol walk,
        // and the per-stripe rhs reset. Sweep it against the whole-grid oracle
        // rather than trusting one hand-picked value - including a stripe
        // larger than the shard, one exactly equal to it, the 2-byte minimum,
        // and several that do not divide it.
        for &shard_len in &[2usize, 8, 64, 66, 128, 250] {
            let shards: Vec<Vec<u8>> = (0..5)
                .map(|i| {
                    (0..shard_len)
                        .map(|b| (i * 97 + b * 31 + 5) as u8)
                        .collect()
                })
                .collect();
            let refs: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
            let parity = encode_parity_shards(&refs, 2).unwrap();

            for &damaged_index in &[0usize, 2, 4] {
                let damaged = vec![damaged_index];
                let rows = vec![0usize];
                let mut available: Vec<Option<&[u8]>> =
                    refs.iter().map(|s| Some(*s)).collect();
                available[damaged_index] = None;
                let expected = reconstruct_data_shards(
                    &available,
                    &[(0, parity[0].as_slice())],
                )
                .unwrap();

                let plan =
                    StripeRepairPlan::new(shards.len(), 2, shard_len, &damaged, &rows).unwrap();
                for &stripe in &[2usize, 4, 6, 64, shard_len, shard_len + 2, shard_len * 3] {
                    if stripe == 0 || !stripe.is_multiple_of(2) {
                        continue;
                    }
                    let mut rebuilt = vec![0u8; shard_len];
                    repair_shards_striped(
                        &plan,
                        stripe,
                        |index, offset, buf| {
                            buf.copy_from_slice(&shards[index][offset..offset + buf.len()]);
                            Ok(())
                        },
                        |_, offset, buf| {
                            buf.copy_from_slice(&parity[0][offset..offset + buf.len()]);
                            Ok(())
                        },
                        |_, offset, bytes| {
                            rebuilt[offset..offset + bytes.len()].copy_from_slice(bytes);
                            Ok(())
                        },
                    )
                    .unwrap();
                    assert_eq!(
                        rebuilt, shards[damaged_index],
                        "shard_len {shard_len}, damaged {damaged_index}, stripe {stripe}"
                    );
                    assert_eq!(rebuilt, expected[damaged_index]);
                }
            }
        }
    }

    #[test]
    fn rar5_striped_repair_holds_its_window_inside_a_small_ceiling() {
        // 4 MiB shards repaired inside a 128 KiB ceiling: the point is that
        // no callback is ever handed more than one stripe, and that the
        // reserved working set matches the documented formula rather than
        // scaling with the set.
        const SHARD_LEN: usize = 4 << 20;
        const BUDGET: u64 = 128 << 10;
        let source = ConstantShards::new(8);
        let damaged = vec![3usize];
        let rows = vec![0usize];
        let plan = StripeRepairPlan::new(8, 1, SHARD_LEN, &damaged, &rows).unwrap();
        let stripe = plan.stripe_len_for_budget(BUDGET).unwrap();
        assert!(plan.working_bytes(stripe) <= BUDGET);
        assert!(stripe < SHARD_LEN, "a 4 MiB shard must take several stripes");

        let parity = source.parity_symbol(0);
        let expected = source.symbols[3];
        let mut written = 0usize;
        repair_shards_striped(
            &plan,
            stripe,
            |index, _, buf| {
                assert!(buf.len() <= stripe);
                source.fill(source.symbols[index], buf);
                Ok(())
            },
            |_, _, buf| {
                source.fill(parity, buf);
                Ok(())
            },
            |_, offset, bytes| {
                assert_eq!(offset, written, "stripes arrive in ascending order");
                assert!(bytes.len() <= stripe);
                assert!(
                    bytes
                        .chunks_exact(2)
                        .all(|w| u16::from_le_bytes([w[0], w[1]]) == expected),
                    "rebuilt stripe at {offset} does not match the missing shard"
                );
                written += bytes.len();
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(written, SHARD_LEN, "the whole shard was rebuilt");
        assert!(source.peak_window.get() <= stripe);
    }

    // 64-bit only, and the reason is the property under test rather than
    // the test's convenience: `StripeRepairPlan` measures a shard in
    // `usize`, so on a 32-bit host (armv7) a 20 GiB shard is not a plan
    // that comes out badly sized - it is a plan that cannot be built.
    // Both production callers already refuse it there, at
    // `usize::try_from(shard_len) -> RecoveryError::PlanOverflow`
    // (rar50.rs `repair_volume_set`, recovery/stream.rs `repair_stream`),
    // so the 32-bit answer is a clean decline. Written as `20 << 30` in a
    // 32-bit `usize` the constant is silently ZERO, which is how this
    // read as an `OddShardSize` failure rather than as "not applicable".
    // The striping arithmetic itself is pinned for 32-bit by
    // `rar5_striped_plan_budgets_the_largest_shard_a_32_bit_host_can_hold`.
    #[cfg(not(target_pointer_width = "32"))]
    #[test]
    fn rar5_striped_plan_budgets_a_multi_gigabyte_volume_without_allocating_it() {
        // A 20 GiB declared volume: planning and budgeting must depend on
        // the damage count alone, never on the size of the set. Nothing here
        // touches a byte of shard data, which is exactly why a volume this
        // size can be planned at all.
        const SHARD_LEN: usize = 20 << 30;
        let damaged = vec![11usize];
        let rows = vec![0usize];
        let plan = StripeRepairPlan::new(60, 1, SHARD_LEN, &damaged, &rows).unwrap();

        let stripe = plan.stripe_len_for_budget(64 << 20).unwrap();
        assert!(plan.working_bytes(stripe) <= 64 << 20);
        assert!(
            stripe <= 64 << 20,
            "the stripe is bounded by the budget, not by the 20 GiB shard"
        );
        // A 60x1 GB set with one missing volume - finding 10's own example -
        // now needs a stripe, not the >120 GB the whole-grid path wanted.
        let small = StripeRepairPlan::new(60, 1, 1 << 30, &damaged, &rows).unwrap();
        assert!(small.working_bytes(small.stripe_len_for_budget(8 << 20).unwrap()) <= 8 << 20);

        // A budget too small to run on is a clean refusal, not a crawl.
        assert_eq!(
            plan.stripe_len_for_budget(1024),
            Err(Error::RepairTooLarge)
        );
    }

    /// The 32-bit twin of the test above: the same "the stripe is bounded
    /// by the budget, not by the shard" property, at the largest shard a
    /// 32-bit host can actually express. Without this, armv7 would carry
    /// no coverage of the striping arithmetic at scale at all.
    #[cfg(target_pointer_width = "32")]
    #[test]
    fn rar5_striped_plan_budgets_the_largest_shard_a_32_bit_host_can_hold() {
        const SHARD_LEN: usize = 3 << 30; // 3 GiB, and it fits
        let damaged = vec![11usize];
        let rows = vec![0usize];
        let plan = StripeRepairPlan::new(60, 1, SHARD_LEN, &damaged, &rows).unwrap();

        let stripe = plan.stripe_len_for_budget(64 << 20).unwrap();
        assert!(plan.working_bytes(stripe) <= 64 << 20);
        assert!(
            stripe <= 64 << 20,
            "the stripe is bounded by the budget, not by the 3 GiB shard"
        );
        assert_eq!(
            plan.stripe_len_for_budget(1024),
            Err(Error::RepairTooLarge)
        );
    }

    #[test]
    fn rar5_striped_plan_rejects_a_system_it_cannot_solve() {
        // Two missing shards backed by the same recovery row is one equation
        // counted twice - singular, and refused at plan time rather than
        // producing confident garbage.
        let err = |damaged: &[usize], rows: &[usize], shard_len: usize, recovery: usize| {
            StripeRepairPlan::new(6, recovery, shard_len, damaged, rows).unwrap_err()
        };
        assert_eq!(err(&[1, 2], &[0, 0], 64, 3), Error::TooManyDamagedShards);
        // More damage than equations.
        assert_eq!(err(&[1, 2], &[0], 64, 3), Error::TooManyDamagedShards);
        // A duplicated damaged index would silently shrink the system.
        assert_eq!(err(&[1, 1], &[0, 1], 64, 3), Error::TooManyDamagedShards);
        // An odd shard length would walk a 2-byte symbol off the end.
        assert_eq!(err(&[1], &[0], 63, 3), Error::OddShardSize);
        // A row beyond the declared recovery count.
        assert_eq!(err(&[1], &[3], 64, 1), Error::TooManyShards);
    }

    #[test]
    fn rar5_striped_plan_refuses_a_wire_scale_grid() {
        // Hostile declarations arrive raw off the wire as u16s. Every one of
        // these refusals must come before anything is sized from the
        // declaration - and "sized" is the assertion, not "fast". The plan's
        // one wire-scaled allocation is its `rows.len() * data_count` matrix,
        // which charges the work gauge, so a refusal that reached it is a
        // non-zero cell count whatever the box was doing. This was
        // `started.elapsed().as_millis() < 500` until 16 Sep 2026; a 500 ms
        // budget on a box running nightly's `one-process-loaded` campaign is
        // not a measurement.
        let probe = crate::recovery::workgauge::probe();
        // 32768 recovery shards is past the hard recovery cap.
        assert_eq!(
            StripeRepairPlan::new(32_767, 32_768, 4096, &[7], &[0]).unwrap_err(),
            Error::ReconstructionTooLarge
        );
        assert_eq!(
            StripeRepairPlan::new(8, MAX_RECONSTRUCTION_SHARDS + 1, 4096, &[7], &[0])
                .unwrap_err(),
            Error::ReconstructionTooLarge
        );
        // The two counts together cannot exceed the GF(2^16) code word.
        assert_eq!(
            StripeRepairPlan::new(FIELD_SIZE, 4096, 4096, &[7], &[0]).unwrap_err(),
            Error::TooManyShards
        );
        // A wide slot count paired with a huge damage list blows the cell
        // budget: 4096 damaged rows x 61439 slots is ~252M matrix cells.
        let damaged: Vec<usize> = (0..MAX_RECONSTRUCTION_SHARDS).collect();
        let rows: Vec<usize> = (0..MAX_RECONSTRUCTION_SHARDS).collect();
        assert_eq!(
            StripeRepairPlan::new(
                FIELD_SIZE - MAX_RECONSTRUCTION_SHARDS,
                MAX_RECONSTRUCTION_SHARDS,
                4096,
                &damaged,
                &rows
            )
            .unwrap_err(),
            Error::ReconstructionTooLarge
        );
        assert_eq!(
            probe.sized_cells(),
            0,
            "a refused grid must not be built first - the plan sized \
             {} matrix cells before refusing",
            probe.sized_cells()
        );
        // The caps sit far above anything real. WinRAR tops out at 200 data
        // shards per inline record, and a plan that size must still build -
        // as must the `.rev` shape the old data_count cap wrongly refused: a
        // 100 GB release in 15 MB volumes is ~6,800 data volumes, more than
        // MAX_RECONSTRUCTION_SHARDS, and it repaired before that cap landed.
        StripeRepairPlan::new(200, 10, 4096, &[7], &[0]).unwrap();
        StripeRepairPlan::new(6_800, 5, 4096, &[7, 11], &[0, 3]).unwrap();
    }

    /// Builds the ~262 KB record that used to sail through the in-memory
    /// parser: internally consistent in every field the parser checks -
    /// sizes, version bytes, CRC64, capacity arithmetic, record span - while
    /// declaring a 32767 x 32768 grid, which is ~2 GiB of encoder matrix the
    /// moment `solve_damaged_group_shards` acts on it.
    fn wire_scale_consistent_record() -> Vec<u8> {
        let data_shards: u64 = 32_767;
        let recovery_shards: u64 = 32_768;
        let group_count: u64 = 2;
        let header_size = 0x48 + data_shards * 8;
        let total_size = header_size + group_count;
        let protected_size = data_shards * group_count;
        let plan = InlineRecoveryPlan {
            data_shards,
            recovery_shards,
            group_count,
            header_size,
            shard_size: 0,
        };
        let shard_size = shard_record_span(plan).unwrap();

        let mut record = vec![0u8; total_size as usize];
        record[..4].copy_from_slice(b"{RB}");
        record[0x0c..0x10].copy_from_slice(&(total_size as u32).to_le_bytes());
        record[0x10..0x14].copy_from_slice(&(header_size as u32).to_le_bytes());
        record[0x14] = 1;
        record[0x15] = 1;
        record[0x22..0x2a].copy_from_slice(&protected_size.to_le_bytes());
        record[0x2a..0x32].copy_from_slice(&group_count.to_le_bytes());
        record[0x32..0x3a].copy_from_slice(&shard_size.to_le_bytes());
        record[0x3a..0x3c].copy_from_slice(&(data_shards as u16).to_le_bytes());
        record[0x3c..0x3e].copy_from_slice(&(recovery_shards as u16).to_le_bytes());
        let crc = crc64_xz(&record[0x0c..]);
        record[0x04..0x0c].copy_from_slice(&crc.to_le_bytes());
        record
    }

    /// The in-memory scan's twin of the streaming scanner's shard-count cap.
    /// `read_chunk_at` gained the cap; `parse_inline_recovery_chunk` - the
    /// parser behind `ArchiveReader::repair_recovery()` - did not, so the
    /// public in-memory repair path still accepted the grid the streaming
    /// path refused.
    #[test]
    fn rar5_inline_parse_rejects_a_wire_scale_grid() {
        let record = wire_scale_consistent_record();
        assert!(record.len() < 300 * 1024, "the fixture stays tiny");
        let probe = crate::recovery::workgauge::probe();
        let mut hashed = 0u64;
        assert_eq!(
            parse_inline_recovery_chunk(&record, &mut hashed).unwrap_err(),
            Error::BadRecoveryChunk
        );
        // The refusal must land BEFORE the per-declared-shard state vector,
        // which is the only thing this parser sizes from the record's own
        // numbers. Asserted on that allocation rather than on a 500 ms clock,
        // which said nothing about ordering and red under load.
        assert_eq!(
            probe.sized_cells(),
            0,
            "the refusal must not size anything first - the parser reserved \
             {} shard slots from a record it then rejected",
            probe.sized_cells()
        );
        // The hash is not the thing under test here, but it bounds the whole
        // refusal: a 262 KB record can cost at most one CRC64 over itself.
        assert!(hashed <= record.len() as u64, "hashed {hashed} over a {}-byte record", record.len());
    }

    /// A ~90-byte record must not be able to make the parser reserve a
    /// group layout, and `group_count` is the field that used to let it.
    ///
    /// `parse_inline_recovery_chunk` reads `protected_size` and
    /// `group_count` off the wire and checks only that they agree with each
    /// other (`capacity` inside `[protected_size, protected_size + 2 *
    /// data_shards]`), never against any buffer it holds - it cannot, since
    /// the prefix entry points hand it the RECOVERY AREA and the protected
    /// data is not in it. So the one plan figure it reads before that bound
    /// lands, `shard_record_span`, has to cost the same whatever the record
    /// declares. It did not: it built one `RecoveryGroup` per group, so
    /// `group_count = 2^60` asked for a 281 TB vector from this fixture.
    #[test]
    fn rar5_inline_parse_refuses_a_wire_scale_group_count_without_sizing_it() {
        let data_shards: u64 = 1;
        let recovery_shards: u64 = 1;
        // Even, so the GF16 gate passes; equal to protected_size, so the
        // capacity relation is satisfied exactly.
        let group_count: u64 = 1 << 60;
        let protected_size: u64 = group_count;
        let header_size = 0x48 + data_shards * 8;
        let total_size = header_size + 2;
        let plan = InlineRecoveryPlan {
            data_shards,
            recovery_shards,
            group_count,
            header_size,
            shard_size: 0,
        };

        // The pin itself: the span is arithmetic, not a materialised layout.
        // Reverting `shard_record_span` to `recovery_groups(plan)?.len()`
        // makes this line allocate 2^44 sixteen-byte groups.
        let count = group_count.div_ceil(RAR5_RECOVERY_PARITY_PER_RECORD_MAX);
        assert_eq!(
            shard_record_span(plan).unwrap(),
            count * header_size + group_count
        );

        let mut record = vec![0u8; total_size as usize];
        record[..4].copy_from_slice(b"{RB}");
        record[0x0c..0x10].copy_from_slice(&(total_size as u32).to_le_bytes());
        record[0x10..0x14].copy_from_slice(&(header_size as u32).to_le_bytes());
        record[0x14] = 1;
        record[0x15] = 1;
        record[0x22..0x2a].copy_from_slice(&protected_size.to_le_bytes());
        record[0x2a..0x32].copy_from_slice(&group_count.to_le_bytes());
        // A shard_size that does NOT span the declared layout, which is what
        // the record is refused for - after the span is computed, which is
        // the point.
        record[0x32..0x3a].copy_from_slice(&1u64.to_le_bytes());
        record[0x3a..0x3c].copy_from_slice(&(data_shards as u16).to_le_bytes());
        record[0x3c..0x3e].copy_from_slice(&(recovery_shards as u16).to_le_bytes());
        let crc = crc64_xz(&record[0x0c..]);
        record[0x04..0x0c].copy_from_slice(&crc.to_le_bytes());

        assert!(record.len() < 128, "the fixture stays tiny");
        let mut hashed = 0u64;
        assert_eq!(
            parse_inline_recovery_chunk(&record, &mut hashed).unwrap_err(),
            Error::BadRecoveryChunk
        );
        assert!(
            hashed <= record.len() as u64,
            "hashed {hashed} over a {}-byte record",
            record.len()
        );
    }

    /// Defence in depth for the same grid: even handed a pre-parsed plan,
    /// the group solver must refuse to size the encoder matrix from it.
    #[test]
    fn rar5_group_solver_refuses_a_wire_scale_grid() {
        let plan = InlineRecoveryPlan {
            data_shards: 32_767,
            recovery_shards: 32_768,
            group_count: 2,
            header_size: 0x48 + 32_767 * 8,
            shard_size: 0,
        };
        let ranges = vec![0..0usize; 32_767];
        let parity = [0u8; 2];
        let rows = [(0usize, &parity[..])];
        let probe = crate::recovery::workgauge::probe();
        let result = solve_damaged_group_shards(plan, &ranges, 2, &[0], &rows, &mut |_| {
            Ok(Vec::new())
        });
        assert_eq!(result.unwrap_err(), Error::ReconstructionTooLarge);
        // 32_767 x 32_768 is ~2 GiB of encoder matrix, and `make_encoder_matrix`
        // charges every cell it sizes. Zero is the whole claim: the solver
        // refused from the declaration and never reached the grid. A 500 ms
        // clock said the same thing only on an idle box.
        assert_eq!(
            probe.sized_cells(),
            0,
            "the refusal must not size anything first - the solver sized \
             {} encoder cells from a grid it then refused",
            probe.sized_cells()
        );
    }
}
