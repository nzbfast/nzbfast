use crate::crc32::crc32;
use crate::crypto::rar50::{Rar50Cipher, Rar50Keys};
use crate::detect::{find_archive_start, ArchiveSignature, RAR50_SIGNATURE, SFX_SCAN_LIMIT};
use crate::error::{Error, Result};
use crate::io_util::{align16 as checked_align16, read_exact_at, read_u32};
pub(crate) use crate::source::ArchiveSource;
use crate::version::ArchiveFamily;
use std::fs::File;
use std::io::{Read, Write};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;

mod blake2sp;
mod extract;
mod write;

pub use extract::{
    extract_volume_sequence_to, extract_volume_sequence_to_with_progress,
    extract_volume_sequence_to_with_progress_and_redirections, extract_volumes_to,
    extract_volumes_to_concurrent, extract_volumes_to_with_progress,
    extract_volumes_to_with_redirections, ConcurrentOpen,
};
pub use write::reference::{
    assemble, assemble_streamed, assemble_with_recovery, comment_header, member_header,
    write_reference_stored, write_reference_stored_streamed, write_reference_stored_volumes,
    ReferenceBlock, ReferenceFragment, ReferenceHash, ReferenceLayout, ReferenceMember,
    ReferenceQuickOpen, ReferenceStreamedMember, ReferenceVolumeSet, RAR5_SIGNATURE,
};
pub use write::rev::{
    data_volume_matches, data_volumes_match, default_recovery_volume_count,
    max_recovery_volume_count, payload_matches, percent_recovery_volume_count, sources_match,
    write_rev_volumes, RevSet, VerifyTarget,
};
pub use write::stream::{
    crc32_of_reader, write_compressed_archive_streamed, write_compressed_member_volumes_streamed,
    write_compressed_members_streamed, write_compressed_volumes_streamed,
    write_encrypted_stored_archive_streamed, write_encrypted_stored_volumes_streamed,
    write_stored_archive_streamed, write_stored_archive_streamed_with_recovery,
    write_stored_volumes_streamed, write_stored_volumes_streamed_with_recovery,
    StreamedDirectoryEntry, StreamedMember, StreamedStoredEntry,
};
pub use write::{
    ArchiveMetadataEntry, CompressedEntry, EncryptedArchiveCommentEntry, EncryptedCompressedEntry,
    EncryptedStoredEntry, EncryptedStoredEntryWithServices, EncryptedStoredServiceEntry,
    FilterKind, FilterPolicy, HashRecord, Rar50VolumeWriter, Rar50Writer, StoredEntry,
    StoredEntryWithServices, StoredServiceEntry, WriterOptions,
};

const BLOCK_TYPE_MAIN: u64 = 1;
const BLOCK_TYPE_FILE: u64 = 2;
const BLOCK_TYPE_SERVICE: u64 = 3;
const BLOCK_TYPE_ENCRYPTION: u64 = 4;
const BLOCK_TYPE_END_OF_ARCHIVE: u64 = 5;
/// END-of-archive flag 0x0001: this archive is a volume and another
/// volume of the same set follows it. Mirrors the writer's constant of
/// the same name in `rar50/write/volume.rs`.
const END_OF_ARCHIVE_NOT_LAST_VOLUME: u64 = 0x0001;
const REV5_SIGNATURE: &[u8] = b"Rar!\x1aRev";

const BLOCK_HAS_EXTRA_AREA: u64 = 0x0001;
const BLOCK_HAS_DATA_AREA: u64 = 0x0002;
const BLOCK_CONTINUED_FROM_PREVIOUS_VOLUME: u64 = 0x0008;
const BLOCK_CONTINUES_IN_NEXT_VOLUME: u64 = 0x0010;

const ARCHIVE_IS_VOLUME: u64 = 0x0001;
const ARCHIVE_HAS_VOLUME_NUMBER: u64 = 0x0002;
const ARCHIVE_IS_SOLID: u64 = 0x0004;
const ARCHIVE_HAS_RECOVERY_RECORD: u64 = 0x0008;
const ARCHIVE_IS_LOCKED: u64 = 0x0010;

const FILE_IS_DIRECTORY: u64 = 0x0001;
const FILE_HAS_UNIX_MTIME: u64 = 0x0002;
const FILE_HAS_CRC32: u64 = 0x0004;

const MAIN_EXTRA_LOCATOR: u64 = 0x01;
const LOCATOR_HAS_QUICK_OPEN_OFFSET: u64 = 0x0001;
const LOCATOR_HAS_RECOVERY_RECORD_OFFSET: u64 = 0x0002;

const FILE_EXTRA_ENCRYPTION: u64 = 0x01;
const FILE_EXTRA_HASH: u64 = 0x02;
const FILE_EXTRA_TIME: u64 = 0x03;
const FILE_EXTRA_REDIRECTION: u64 = 0x05;
const FILE_EXTRA_SERVICE_DATA: u64 = 0x07;
const MAIN_EXTRA_METADATA: u64 = 0x02;
const METADATA_HAS_ARCHIVE_NAME: u64 = 0x0001;
const METADATA_HAS_CREATION_TIME: u64 = 0x0002;

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Archive {
    pub sfx_offset: usize,
    pub main: MainHeader,
    pub blocks: Vec<Block>,
    source: ArchiveSource,
    /// Where the header walk stopped because the next block header sat
    /// beyond the bytes that had arrived, or `None` when `blocks` is the
    /// whole archive. Only [`Archive::parse_stream_incremental`] ever
    /// sets it; [`Archive::enumerate_rest`] clears it.
    pending: Option<PendingWalk>,
    /// What the walk did with a data area running past the end of the
    /// file, kept so a resumed walk uses the policy the parse was opened
    /// with rather than the default.
    tail: TailPolicy,
    /// The walk ended at the end of the FILE rather than at an END
    /// record: the archive was cut short. Only a tolerant parse can
    /// report this - a strict one refuses the archive instead. See
    /// [`Archive::has_truncated_tail`].
    truncated_tail: bool,
}

/// A header walk stopped at the arrival frontier, with what resuming it
/// needs. The walk RESUMES at `from` rather than starting over: on a
/// chased volume the caller has, by the time the rest is wanted, released
/// every byte behind the engine's watermark (that release is the whole
/// point of the incremental parse), so a re-walk from the signature reads
/// into bytes that are gone - measured 23 Aug 2026 as `chase source read
/// 8 behind the trim point` on every leg of the set the parse was built
/// for, 2.002x -> 3.001x. The stop offset is the end of the last block's
/// data area, which is at or above any watermark the engine can have
/// published for that block, so a resumed read never crosses the trim.
/// The header-encryption keys are the one piece of walk state a resume
/// cannot re-derive, because the BLOCK_TYPE_ENCRYPTION block that carries their salt
/// sits at offset 8 - behind the trim. Boxed for the reason the key cache
/// gives: moving the archive must not memcpy AES keys around the heap.
/// The walk's two budgets ride here too, so a resume continues them
/// rather than refilling them: the key cache (B162's `MAX_DISTINCT_KDF`,
/// and the derivations it saves) and the unknown-block count (B159's
/// `MAX_UNKNOWN_BLOCKS`). Until 19 Nov 2026 each resume started both from
/// zero, so a chased volume bought fresh budgets at every frontier
/// advance. (nzbfast-local change, Neon sweep N-UNP-20; see VENDORING.md.)
#[derive(Debug, Clone)]
struct PendingWalk {
    from: usize,
    header_keys: Option<Box<Rar50Keys>>,
    key_cache: Rar50KeyCache,
    unknown: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MainHeader {
    pub block: BlockHeader,
    pub archive_flags: u64,
    pub volume_number: Option<u64>,
    pub extras: Vec<MainExtraRecord>,
}

impl MainHeader {
    pub fn is_volume(&self) -> bool {
        self.archive_flags & ARCHIVE_IS_VOLUME != 0
    }

    pub fn is_solid(&self) -> bool {
        self.archive_flags & ARCHIVE_IS_SOLID != 0
    }

    pub fn has_recovery_record(&self) -> bool {
        self.archive_flags & ARCHIVE_HAS_RECOVERY_RECORD != 0
    }

    pub fn is_locked(&self) -> bool {
        self.archive_flags & ARCHIVE_IS_LOCKED != 0
    }

    pub fn locator(&self) -> Option<&LocatorRecord> {
        self.extras.iter().find_map(|record| match record {
            MainExtraRecord::Locator(locator) => Some(locator),
            _ => None,
        })
    }

    pub fn archive_metadata(&self) -> Option<&ArchiveMetadataRecord> {
        self.extras.iter().find_map(|record| match record {
            MainExtraRecord::ArchiveMetadata(metadata) => Some(metadata),
            _ => None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MainExtraRecord {
    Locator(LocatorRecord),
    ArchiveMetadata(ArchiveMetadataRecord),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LocatorRecord {
    pub flags: u64,
    pub quick_open_offset: Option<u64>,
    pub recovery_record_offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArchiveMetadataRecord {
    pub flags: u64,
    pub name: Option<Vec<u8>>,
    pub creation_time: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Block {
    File(FileHeader),
    Service(FileHeader),
    End(BlockHeader),
    Unknown(BlockHeader),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlockHeader {
    pub header_crc: u32,
    pub header_size: u64,
    pub header_type: u64,
    pub flags: u64,
    pub extra_area_size: Option<u64>,
    pub data_size: Option<u64>,
    pub offset: usize,
    // Type-specific header bytes are archive-relative. Payload bytes are
    // source-absolute so SFX-prefixed archives can be read directly.
    //
    // ENCRYPTED HEADERS ARE THE EXCEPTION, and a caller that seeks with
    // this must know it: the offsets are taken in the DECRYPTED
    // plaintext, which the 16-byte IV precedes on disk, so the range
    // runs 16 bytes short of the archive bytes it names (and the
    // plaintext is padded to the AES block size besides). It indexes the
    // buffer the parse worked on, not the file. `offset` above is
    // unaffected; it is the block's real position either way.
    pub header_range: Range<usize>,
    pub data_range: Range<usize>,
    /// The END-of-archive block's OWN type-specific flags, decoded.
    ///
    /// `Some` only on the [`Block::End`] record and only when its flags
    /// vint decodes; `None` on every other block, and on an END record
    /// whose body is malformed. Bit `0x0001` is the RAR5
    /// "archive is a volume and the NEXT volume follows" flag - the one
    /// piece of continuity a volume carries that is not a split member,
    /// and the only thing that can tell a set whose volume boundary
    /// falls BETWEEN members that it is not finished. See
    /// [`Archive::next_volume_follows`].
    pub end_flags: Option<u64>,
}

impl BlockHeader {
    /// Whether this block's data area was cut short by the end of the
    /// file.
    ///
    /// `data_size` is what the header DECLARES; `data_range` is what the
    /// file actually holds, and a tolerant-tail parse
    /// (`ArchiveReadOptions::rar50_tolerant_tail`) clamps the second to
    /// the first when an archive stops mid-member. Every other parse
    /// refuses such an archive, so this is false everywhere else.
    pub fn data_is_truncated(&self) -> bool {
        self.data_size.unwrap_or(0) > (self.data_range.end - self.data_range.start) as u64
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileHeader {
    pub block: BlockHeader,
    pub file_flags: u64,
    pub unpacked_size: u64,
    pub attributes: u64,
    pub mtime: Option<u32>,
    pub data_crc32: Option<u32>,
    pub compression_info: u64,
    pub host_os: u64,
    pub name: Vec<u8>,
    pub hash: Option<FileHash>,
    pub redirection: Option<FileRedirection>,
    pub service_data: Option<Vec<u8>>,
    pub encrypted: bool,
    pub encryption: Option<FileEncryption>,
    crypto: Option<FileCryptoState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileRedirection {
    pub redirection_type: u64,
    pub flags: u64,
    pub target_name: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileHash {
    pub hash_type: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecoveryRecord {
    pub percent: u64,
    pub payload_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileEncryption {
    pub version: u64,
    pub flags: u64,
    pub kdf_count: u8,
    pub salt: [u8; 16],
    pub iv: [u8; 16],
    pub check_value: Option<[u8; 12]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileCryptoState {
    keys: Rar50Keys,
    iv: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rev5Volume {
    pub version: u8,
    pub data_count: u16,
    pub recovery_count: u16,
    pub recovery_number: u16,
    pub payload_crc32: u32,
    pub payload_size: u64,
    pub payload: Vec<u8>,
    pub data_volumes: Vec<Rev5DataVolume>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rev5VolumeMeta {
    pub version: u8,
    pub data_count: u16,
    pub recovery_count: u16,
    pub recovery_number: u16,
    pub payload_crc32: u32,
    pub payload_size: u64,
    pub data_volumes: Vec<Rev5DataVolume>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rev5DataVolume {
    pub file_size: u64,
    pub crc32: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompressionInfo {
    pub algorithm_version: u8,
    pub solid: bool,
    pub method: u8,
    pub dictionary_power: u8,
    pub dictionary_fraction: u8,
    pub rar5_compat: bool,
    pub dictionary_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtractedEntryMeta {
    pub name: Vec<u8>,
    pub file_time: u32,
    pub attr: u64,
    pub host_os: u64,
    pub is_directory: bool,
    /// The entry's declared unpacked size, 0 for a directory. Every
    /// fragment of a split member repeats the member's total, so a
    /// caller that opens the sink at the Start fragment still learns the
    /// whole size.
    ///
    /// Carried here rather than left to the caller to read off the parsed
    /// headers, because a chasing caller may not have it to read: a
    /// volume parsed by [`Archive::parse_stream_incremental`] enumerates
    /// only as far as its bytes had arrived, so the entry the engine asks
    /// to open can be one that caller has never seen.
    pub unpacked_size: u64,
}

impl FileHeader {
    pub fn name_bytes(&self) -> &[u8] {
        &self.name
    }

    /// Returns the file name with invalid UTF-8 replaced for display only.
    ///
    /// Use [`Self::name_bytes`] when exact archive bytes matter.
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    pub fn is_split_before(&self) -> bool {
        self.block.flags & BLOCK_CONTINUED_FROM_PREVIOUS_VOLUME != 0
    }

    pub fn is_split_after(&self) -> bool {
        self.block.flags & BLOCK_CONTINUES_IN_NEXT_VOLUME != 0
    }

    pub fn is_directory(&self) -> bool {
        self.file_flags & FILE_IS_DIRECTORY != 0
    }

    pub fn is_stored(&self) -> bool {
        compression_method(self.compression_info) == 0
    }

    pub fn is_redirection(&self) -> bool {
        self.redirection.is_some()
    }

    pub fn decoded_compression_info(&self) -> Result<CompressionInfo> {
        decode_compression_info(self.compression_info)
    }

    pub fn packed_size(&self) -> u64 {
        self.block.data_size.unwrap_or(0)
    }

    pub fn packed_data(&self, archive: &Archive) -> Result<Vec<u8>> {
        archive.read_range(self.block.data_range.clone())
    }

    pub fn verify_crc32(&self, data: &[u8]) -> Result<()> {
        let Some(expected) = self.data_crc32 else {
            return Ok(());
        };
        if self.uses_hash_mac() {
            return Err(Error::InvalidHeader(
                "RAR 5 encrypted CRC32 verification needs encryption keys",
            ));
        }
        let actual = crc32(data);
        if actual == expected {
            Ok(())
        } else {
            Err(Error::Crc32Mismatch { expected, actual })
        }
    }

    pub fn verify_hash(&self, data: &[u8]) -> Result<()> {
        let Some(hash) = &self.hash else {
            return Ok(());
        };
        if self.uses_hash_mac() {
            return Err(Error::InvalidHeader(
                "RAR 5 encrypted hash verification needs encryption keys",
            ));
        }
        match hash.hash_type {
            0 if hash.data.len() == 32 => {
                let actual = blake2sp::hash(data);
                if hash.data == actual {
                    Ok(())
                } else {
                    Err(Error::HashMismatch { hash_type: 0 })
                }
            }
            0 => Err(Error::InvalidHeader(
                "RAR 5 BLAKE2sp hash record has invalid length",
            )),
            _ => Err(Error::UnsupportedFeature {
                version: crate::version::ArchiveVersion::Rar50,
                feature: "RAR 5 unknown file hash type",
            }),
        }
    }

    pub fn verify_integrity(&self, data: &[u8]) -> Result<()> {
        self.verify_crc32(data)?;
        self.verify_hash(data)
    }

    fn uses_hash_mac(&self) -> bool {
        self.encryption
            .as_ref()
            .is_some_and(|encryption| encryption.flags & 0x0002 != 0)
    }

    pub fn recovery_record(&self) -> Result<Option<RecoveryRecord>> {
        if self.name != b"RR" {
            return Ok(None);
        }
        let Some(data) = &self.service_data else {
            return Err(Error::InvalidHeader(
                "RAR 5 recovery service is missing service data",
            ));
        };
        let (percent, len) = read_vint_at(data, 0, data.len())?;
        if len != data.len() {
            return Err(Error::InvalidHeader(
                "RAR 5 recovery service data has trailing bytes",
            ));
        }
        Ok(Some(RecoveryRecord {
            percent,
            payload_size: self.packed_size(),
        }))
    }
}

impl Archive {
    pub fn parse(input: &[u8]) -> Result<Self> {
        Self::parse_with_options(input, crate::ArchiveReadOptions::default())
    }

    pub fn parse_owned(input: Vec<u8>) -> Result<Self> {
        Self::parse_owned_with_options(input, crate::ArchiveReadOptions::default())
    }

    pub fn parse_with_options(
        input: &[u8],
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        let data: Arc<[u8]> = Arc::from(input.to_vec().into_boxed_slice());
        Self::parse_shared(data, options.password, TailPolicy::from_options(&options))
    }

    pub fn parse_owned_with_options(
        input: Vec<u8>,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        Self::parse_shared(
            Arc::from(input.into_boxed_slice()),
            options.password,
            TailPolicy::from_options(&options),
        )
    }

    pub fn parse_with_password(input: &[u8], password: Option<&[u8]>) -> Result<Self> {
        Self::parse_with_options(
            input,
            crate::ArchiveReadOptions::with_optional_password(password),
        )
    }

    pub fn parse_owned_with_password(input: Vec<u8>, password: Option<&[u8]>) -> Result<Self> {
        Self::parse_owned_with_options(
            input,
            crate::ArchiveReadOptions::with_optional_password(password),
        )
    }

    pub fn parse_path(path: impl AsRef<Path>) -> Result<Self> {
        Self::parse_path_with_options(path, crate::ArchiveReadOptions::default())
    }

    pub fn parse_path_with_options(
        path: impl AsRef<Path>,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        Self::parse_path_inner(path, options.password, TailPolicy::from_options(&options))
    }

    pub fn parse_path_with_password(
        path: impl AsRef<Path>,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        Self::parse_path_inner(path, password, TailPolicy::Strict)
    }

    fn parse_path_inner(
        path: impl AsRef<Path>,
        password: Option<&[u8]>,
        tail: TailPolicy,
    ) -> Result<Self> {
        let path = Arc::new(path.as_ref().to_path_buf());
        let mut file = File::open(path.as_ref())?;
        let len = file.metadata()?.len();
        let scan_len = len.min(crate::detect::SFX_SCAN_READ_LEN as u64) as usize;
        let mut scan = vec![0; scan_len];
        file.read_exact(&mut scan)?;
        let sig = find_archive_start(&scan, SFX_SCAN_LIMIT).ok_or(Error::UnsupportedSignature)?;
        if sig.family != ArchiveFamily::Rar50Plus {
            return Err(Error::UnsupportedSignature);
        }
        let archive_len = usize::try_from(len)
            .map_err(|_| Error::InvalidHeader("RAR 5 archive size overflows usize"))?
            .checked_sub(sig.offset)
            .ok_or(Error::TooShort)?;
        Self::parse_file_backed(
            &mut file,
            archive_len,
            sig.offset,
            ArchiveSource::File(path),
            password,
            &mut Rar50KeyCache::default(),
            tail,
        )
    }

    pub fn parse_path_with_signature(
        path: impl AsRef<Path>,
        signature: ArchiveSignature,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        Self::parse_path_with_signature_in_session(
            path,
            signature,
            options,
            &mut Rar50KeyCache::default(),
        )
    }

    pub fn parse_path_with_signature_and_password(
        path: impl AsRef<Path>,
        signature: ArchiveSignature,
        password: Option<&[u8]>,
    ) -> Result<Self> {
        Self::parse_path_with_signature_in_session(
            path,
            signature,
            crate::ArchiveReadOptions::with_optional_password(password),
            &mut Rar50KeyCache::default(),
        )
    }

    /// Like [`Self::parse_path_with_signature_and_password`], with the key
    /// derivation cache supplied by the caller - a multi-volume set parsed
    /// through one session derives each (salt, kdf count) once instead of
    /// once per volume (the PBKDF2 ladder dwarfs the parse itself on
    /// 500-volume encrypted sets).
    pub(crate) fn parse_path_with_signature_in_session(
        path: impl AsRef<Path>,
        signature: ArchiveSignature,
        options: crate::ArchiveReadOptions<'_>,
        key_cache: &mut Rar50KeyCache,
    ) -> Result<Self> {
        let password = options.password;
        let tail = TailPolicy::from_options(&options);
        if signature.family != ArchiveFamily::Rar50Plus {
            return Err(Error::UnsupportedSignature);
        }
        let path = Arc::new(path.as_ref().to_path_buf());
        let mut file = File::open(path.as_ref())?;
        let len = file.metadata()?.len();
        let archive_len = usize::try_from(len)
            .map_err(|_| Error::InvalidHeader("RAR 5 archive size overflows usize"))?
            .checked_sub(signature.offset)
            .ok_or(Error::TooShort)?;
        Self::parse_file_backed(
            &mut file,
            archive_len,
            signature.offset,
            ArchiveSource::File(path),
            password,
            key_cache,
            tail,
        )
    }

    fn parse_shared(input: Arc<[u8]>, password: Option<&[u8]>, tail: TailPolicy) -> Result<Self> {
        let sig = find_archive_start(&input, SFX_SCAN_LIMIT).ok_or(Error::UnsupportedSignature)?;
        if sig.family != ArchiveFamily::Rar50Plus {
            return Err(Error::UnsupportedSignature);
        }
        let archive = input.get(sig.offset..).ok_or(Error::TooShort)?;
        let mut parsed = Self::parse_seekable(
            archive,
            sig.offset,
            ArchiveSource::Memory(Arc::clone(&input)),
            password,
            tail,
        )?;
        parsed.sfx_offset = sig.offset;
        Ok(parsed)
    }

    fn parse_seekable(
        input: &[u8],
        sfx_offset: usize,
        source: ArchiveSource,
        password: Option<&[u8]>,
        tail: TailPolicy,
    ) -> Result<Self> {
        if !input.starts_with(RAR50_SIGNATURE) {
            return Err(Error::UnsupportedSignature);
        }

        let archive_len = input.len();
        let mut key_cache = Rar50KeyCache::default();
        let mut truncated_tail = false;
        let (main, blocks, _) = parse_archive_blocks(
            &|| archive_len,
            password,
            &mut key_cache,
            |offset| parse_block_header_bytes(input, offset, archive_len, sfx_offset, tail),
            |offset, keys| {
                parse_encrypted_block_header_bytes(
                    input,
                    offset,
                    archive_len,
                    sfx_offset,
                    keys,
                    tail,
                )
            },
            None,
            tail,
            &mut truncated_tail,
        )?;

        Ok(Self {
            sfx_offset,
            main,
            blocks,
            source,
            pending: None,
            tail,
            truncated_tail,
        })
    }

    /// Parses an archive whose bytes are still arriving.
    ///
    /// `expected_len` is the archive's final size (the caller knows it up
    /// front, e.g. from an enclosing container's headers) and bounds every
    /// read; the source only needs to deliver bytes toward it. Reads BLOCK
    /// at the data frontier, so this call, and any later extraction from
    /// the returned archive, waits for missing bytes instead of failing.
    ///
    /// Parse strategy: header enumeration runs as one blocking forward walk
    /// over the same source ("blocking parse") rather than as a resumable
    /// incremental parser. Each member's header precedes its data and the
    /// walk skips data areas arithmetically, so the parse cursor trails the
    /// arrival frontier by design and completes once the end header (at the
    /// archive tail) is readable - i.e. when this volume has fully arrived.
    ///
    /// Concurrency story: `parse_stream` therefore returns when THIS volume
    /// is complete, and chasing happens at volume granularity. A caller
    /// feeding a multivolume set parses volume k+1 (blocking on its arrival)
    /// while members of volumes 1..=k, already parsed, extract through the
    /// same blocking sources - see `extract_volume_sequence_to`. **A caller
    /// that holds the arrivals in memory should not use this**: waiting for
    /// the tail pins the whole volume before the engine reads a byte, which
    /// is a hard floor on retention of one volume and was measured costing a
    /// chase its whole set. [`Self::parse_stream_incremental`] is that
    /// caller's entry point. Sources
    /// that expose header ranges ahead of a not-yet-complete data area
    /// (e.g. a hole awaiting repair) additionally block the member DATA
    /// reads at the hole while parse and other members proceed.
    ///
    /// The archive signature must sit at offset 0: streaming sources carry
    /// payloads whose start is already known, so no SFX stub scan is done.
    pub fn parse_stream(
        source: std::sync::Arc<dyn crate::source::BlockingRangeSource>,
        expected_len: u64,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        Self::parse_stream_impl(source, expected_len, options, false)
    }

    /// [`Self::parse_stream`] that does NOT wait for the volume's tail.
    ///
    /// The blocking parse above completes only once the END header at the
    /// archive tail is readable, because the walk skips each member's data
    /// area arithmetically and the next header therefore sits a whole
    /// member ahead. On a volume still arriving that means the WHOLE
    /// volume: a caller holding the arrivals in RAM pins every byte of it
    /// before the engine reads one. Measured 22 Aug 2026 on a compressed
    /// set whose volumes were larger than the caller's retention budget,
    /// the budget broke during that wait, with no packed byte read and so
    /// no consumption watermark published at all - the set could not be
    /// chased at any budget under the volume size, at any arrival rate,
    /// and quartering the line rate changed nothing.
    ///
    /// So this stops the header walk where the arrived bytes stop and
    /// reports the archive PARTIALLY ENUMERATED
    /// ([`Self::is_partially_enumerated`]). What comes back is every
    /// entry that could be read without waiting - on a chased volume,
    /// the split fragment the engine is about to decode.
    /// [`Self::enumerate_rest`] finishes the walk, blocking, and is what
    /// a caller must call before treating `files()` as the whole volume.
    /// [`extract_volume_sequence_to_with_progress`] does exactly that, at
    /// the point its walk runs past the entries it has - by which time
    /// the fragment has decoded and the caller has released its bytes, so
    /// the deferred wait costs no retention.
    ///
    /// [`extract_volume_sequence_to_with_progress`]: crate::rar50::extract_volume_sequence_to_with_progress
    pub fn parse_stream_incremental(
        source: std::sync::Arc<dyn crate::source::BlockingRangeSource>,
        expected_len: u64,
        options: crate::ArchiveReadOptions<'_>,
    ) -> Result<Self> {
        Self::parse_stream_impl(source, expected_len, options, true)
    }

    fn parse_stream_impl(
        source: std::sync::Arc<dyn crate::source::BlockingRangeSource>,
        expected_len: u64,
        options: crate::ArchiveReadOptions<'_>,
        incremental: bool,
    ) -> Result<Self> {
        let archive_len = usize::try_from(expected_len)
            .map_err(|_| Error::InvalidHeader("RAR 5 archive size overflows host address size"))?;
        let frontier = source.clone();
        let source = ArchiveSource::Stream {
            source,
            len: archive_len,
        };
        let signature = source.read_range(0..RAR50_SIGNATURE.len())?;
        if signature != *RAR50_SIGNATURE {
            return Err(Error::UnsupportedSignature);
        }
        let password = options.password;
        let tail = TailPolicy::from_options(&options);
        let mut key_cache = Rar50KeyCache::default();
        // Clamped to the declared length: a source reporting more arrived
        // than the volume holds must not lift the stop above the walk's
        // own bound.
        let arrived = move || frontier.known_len().min(expected_len) as usize;
        // Read at every use, not captured: a caller that does not yet
        // know the volume's length passes an unbounded `expected_len` and
        // the source narrows it once it does (`ArchiveSource::stream_len`).
        // (nzbfast-local change, 21 Sep 2026; see VENDORING.md.)
        let live_len = || source.stream_len().unwrap_or(archive_len);
        let mut truncated_tail = false;
        let (main, blocks, mut pending) = parse_archive_blocks(
            &live_len,
            password,
            &mut key_cache,
            |offset| read_block_header_from_source(&source, offset, live_len(), 0, tail),
            |offset, keys| {
                read_encrypted_block_header_from_source(&source, offset, live_len(), 0, keys, tail)
            },
            incremental.then_some(&arrived as &dyn Fn() -> usize),
            tail,
            &mut truncated_tail,
        )?;
        // What this walk derived serves the resume (Neon sweep N-UNP-20).
        if let Some(pending) = pending.as_mut() {
            pending.key_cache = key_cache;
        }

        Ok(Self {
            sfx_offset: 0,
            main,
            blocks,
            source,
            pending,
            tail,
            // An incremental walk stops at the arrival frontier, which is
            // not a truncation: it reports itself through `pending` and
            // `is_partially_enumerated`, and the walk never reaches the
            // no-END-record arm while it is pending.
            truncated_tail,
        })
    }

    /// Has the header walk stopped short of the archive's end because the
    /// bytes it would have to read had not arrived? See
    /// [`Self::parse_stream_incremental`]; false for every other parse.
    pub fn is_partially_enumerated(&self) -> bool {
        self.pending.is_some()
    }

    /// Did the archive END before its END record - a partial download, a
    /// half-copied file, a member whose data area runs past the last
    /// byte?
    ///
    /// Always false unless the parse was opened with
    /// `ArchiveReadOptions::rar50_tolerant_tail`, because without it such
    /// an archive is refused rather than enumerated. When it is true the
    /// blocks before the cut are complete and usable; the last one may be
    /// short, which [`BlockHeader::data_is_truncated`] answers per block.
    pub fn has_truncated_tail(&self) -> bool {
        self.truncated_tail
    }

    /// Does this volume's END record say another volume of the same set
    /// follows it?
    ///
    /// `None` when the archive carries no END record at all (a truncated
    /// or still-arriving volume, or a walk stopped at the arrival
    /// frontier) or when the record's flags did not decode, so a caller
    /// can tell "says no" from "does not say".
    ///
    /// This is the ONLY continuity a volume carries across a boundary
    /// that falls BETWEEN whole members: the split flags on the members
    /// themselves say nothing when the archiver ended the volume on a
    /// complete file.
    pub fn next_volume_follows(&self) -> Option<bool> {
        self.blocks.iter().rev().find_map(|block| match block {
            Block::End(header) => header
                .end_flags
                .map(|flags| flags & END_OF_ARCHIVE_NOT_LAST_VOLUME != 0),
            _ => None,
        })
    }

    /// Finish a walk [`Self::parse_stream_incremental`] stopped early,
    /// BLOCKING on the bytes it needs, and leave the archive fully
    /// enumerated. A no-op on any other archive.
    ///
    /// Resumes at the stop offset and APPENDS to `blocks`, so the entries
    /// already enumerated keep their indices and a caller's
    /// `(volume, file_index)` pairs stay valid - and nothing behind the
    /// stop is read again, which is what lets a caller that has released
    /// those bytes call this at all (see [`PendingWalk`]).
    pub fn enumerate_rest(&mut self, password: Option<&[u8]>) -> Result<()> {
        self.resume_walk(password, None)
    }

    /// Walk ONE step past the stop: read the header at the stop offset,
    /// blocking on it, then carry on up to the arrival frontier exactly
    /// as the incremental parse does. For a caller that needs the NEXT
    /// entry of a still-arriving volume (a split continuation) without
    /// waiting for the volume's tail - which [`Self::enumerate_rest`]
    /// would, pinning the whole volume, the wait the incremental parse
    /// exists to avoid. A no-op on a fully enumerated archive.
    pub fn enumerate_next(&mut self, password: Option<&[u8]>) -> Result<()> {
        let frontier = match &self.source {
            ArchiveSource::Stream { source, len } => {
                let len = *len;
                let source = source.clone();
                move || (source.known_len() as usize).min(len)
            }
            // Unreachable: only the streaming parse stops early.
            _ => return Ok(()),
        };
        self.resume_walk(password, Some(&frontier as &dyn Fn() -> usize))
    }

    fn resume_walk(
        &mut self,
        password: Option<&[u8]>,
        arrived: Option<&dyn Fn() -> usize>,
    ) -> Result<()> {
        let Some(PendingWalk {
            from,
            header_keys,
            mut key_cache,
            mut unknown,
        }) = self.pending.take()
        else {
            return Ok(());
        };
        let archive_len = match &self.source {
            ArchiveSource::Stream { len, .. } => *len,
            // Unreachable: only the streaming parse stops early.
            _ => return Ok(()),
        };
        let source = &self.source;
        // Live, as in `parse_stream_impl` (nzbfast-local change, 21 Sep
        // 2026; see VENDORING.md).
        let live_len = || source.stream_len().unwrap_or(archive_len);
        let tail = self.tail;
        let mut truncated_tail = self.truncated_tail;
        // The key cache and unknown count come from the pending walk rather
        // than starting afresh (nzbfast-local change, 19 Nov 2026, Neon
        // sweep N-UNP-20; see VENDORING.md).
        let mut blocks = std::mem::take(&mut self.blocks);
        let walked = walk_archive_blocks(
            from,
            &live_len,
            password,
            &mut key_cache,
            header_keys.as_deref(),
            |offset| read_block_header_from_source(source, offset, live_len(), 0, tail),
            |offset, keys| {
                read_encrypted_block_header_from_source(source, offset, live_len(), 0, keys, tail)
            },
            arrived,
            &mut blocks,
            // The header at the stop offset is what the caller came for:
            // a bounded resume reads it unconditionally and lets the
            // frontier stop the walk only after it.
            arrived.is_some(),
            tail,
            &mut truncated_tail,
            &mut unknown,
        );
        self.blocks = blocks;
        self.truncated_tail = truncated_tail;
        let stopped = walked?;
        debug_assert!(
            arrived.is_some() || stopped.is_none(),
            "an unbounded walk cannot stop short"
        );
        self.pending = stopped.map(|from| PendingWalk {
            from,
            header_keys,
            key_cache,
            unknown,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_file_backed(
        file: &mut File,
        archive_len: usize,
        sfx_offset: usize,
        source: ArchiveSource,
        password: Option<&[u8]>,
        key_cache: &mut Rar50KeyCache,
        tail: TailPolicy,
    ) -> Result<Self> {
        let signature = read_exact_at(file, sfx_offset, RAR50_SIGNATURE.len())?;
        if signature != *RAR50_SIGNATURE {
            return Err(Error::UnsupportedSignature);
        }

        let file_cell = std::cell::RefCell::new(file);
        let mut truncated_tail = false;
        let (main, blocks, _) = parse_archive_blocks(
            &|| archive_len,
            password,
            key_cache,
            |offset| {
                read_block_header_at(
                    &mut file_cell.borrow_mut(),
                    offset,
                    archive_len,
                    sfx_offset,
                    tail,
                )
            },
            |offset, keys| {
                read_encrypted_block_header_at(
                    &mut file_cell.borrow_mut(),
                    offset,
                    archive_len,
                    sfx_offset,
                    keys,
                    tail,
                )
            },
            None,
            tail,
            &mut truncated_tail,
        )?;

        Ok(Self {
            sfx_offset,
            main,
            blocks,
            source,
            pending: None,
            tail,
            truncated_tail,
        })
    }

    fn read_range(&self, range: Range<usize>) -> Result<Vec<u8>> {
        self.source.read_range(range)
    }

    fn source_len(&self) -> Result<usize> {
        self.source.len()
    }

    fn range_reader(&self, range: Range<usize>) -> Result<Box<dyn Read + Send + '_>> {
        self.source.range_reader(range)
    }

    fn range_reader_cached(
        &self,
        range: Range<usize>,
        cache: &mut crate::source::RangeReaderCache,
    ) -> Result<Box<dyn Read + Send + '_>> {
        self.source.range_reader_cached(range, cache)
    }

    fn small_range_view_cached<'a>(
        &'a self,
        range: Range<usize>,
        cache: &mut crate::source::RangeReaderCache,
    ) -> Result<Option<crate::source::SmallRangeView<'a>>> {
        // nzbfast-local change, 3 Sep 2026 - re-apply on the next rars
        // re-sync; see vendor/rars/VENDORING.md.
        self.source.small_range_view_cached(range, cache)
    }

    /// [`Self::range_reader`] with no borrow of this archive - the growing
    /// split chain needs a cursor that outlives a `Vec<Archive>` push.
    pub(crate) fn owned_range_reader(
        &self,
        range: Range<usize>,
    ) -> Result<crate::source::OwnedRangeReader> {
        self.source.owned_range_reader(range)
    }

    fn copy_range_to(&self, range: Range<usize>, writer: &mut dyn Write) -> Result<()> {
        let source_len = self.source_len()?;
        if range.start > range.end || range.end > source_len {
            return Err(Error::InvalidHeader("RAR 5 repair range is out of bounds"));
        }
        let mut reader = self.range_reader(range)?;
        std::io::copy(&mut reader, writer)?;
        Ok(())
    }

    pub fn files(&self) -> impl Iterator<Item = &FileHeader> {
        self.blocks.iter().filter_map(|block| match block {
            Block::File(file) => Some(file),
            _ => None,
        })
    }

    pub fn services(&self) -> impl Iterator<Item = &FileHeader> {
        self.blocks.iter().filter_map(|block| match block {
            Block::Service(service) => Some(service),
            _ => None,
        })
    }

    /// Decodes the archive-level `CMT` service payload, if any.
    ///
    /// RAR 5 stores comments as `Service` blocks named `CMT`. Archive-level
    /// comments appear before any `File` block; service blocks attached to a
    /// specific file follow that file. This returns only the former.
    pub fn archive_comment(&self) -> Result<Option<Vec<u8>>> {
        self.archive_comment_with_password(None)
    }

    /// Same as [`Self::archive_comment`] but supplies a password for
    /// individually-encrypted comment services.
    pub fn archive_comment_with_password(
        &self,
        password: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        for block in &self.blocks {
            match block {
                Block::File(_) => return Ok(None),
                Block::Service(service) if service.name == b"CMT" => {
                    // nzbfast: BOUNDED, for the same reason the RR
                    // service below is (see `repair_recovery_to_within`).
                    // `decoded_data_unverified` buffers the whole packed
                    // member and grows its output to the service's OWN
                    // declared `unpacked_size`, consulting neither the
                    // buffered-decode limit nor the window limit, and
                    // never reaching `BombGuardWriter` - so a small
                    // parseable archive whose comment claims gigabytes
                    // aborts the process.
                    //
                    // The archive's own length is the ceiling, which is
                    // what the RR twin uses: an archive comment cannot
                    // honestly decode to more than the file it lives in
                    // without being a bomb, and the bounded call refuses
                    // the packed input by the same number.
                    let limit = self.source_len()? as u64;
                    return service
                        .decoded_data_unverified_bounded(self, password, limit)
                        .map(Some);
                }
                _ => {}
            }
        }
        Ok(None)
    }

    pub fn repair_recovery(&self) -> Result<Vec<u8>> {
        let mut repaired = Vec::new();
        self.repair_recovery_to(&mut repaired)?;
        Ok(repaired)
    }

    pub fn repair_recovery_to(&self, writer: &mut dyn Write) -> Result<()> {
        // No caller budget: the archive's own size remains the only bound on
        // the recovery-record decode, which is what this API has always done.
        self.repair_recovery_to_within(writer, None, u64::MAX)
    }

    /// [`Self::repair_recovery_to`] held to a working-memory budget.
    ///
    /// This form still materializes each repaired shard, so its working set
    /// is `damaged * group_count` - for a 20 GB volume split 200 ways that
    /// is 100 MB per damaged shard. It is kept for callers that only have a
    /// `Write` sink; anything volume-sized should use
    /// [`Self::repair_recovery_to_file`], which patches a seekable
    /// destination in place and needs only a stripe.
    pub fn repair_recovery_to_within(
        &self,
        writer: &mut dyn Write,
        password: Option<&[u8]>,
        budget: u64,
    ) -> Result<()> {
        let recovery = self
            .services()
            .find(|service| matches!(service.recovery_record(), Ok(Some(_))))
            .ok_or(Error::InvalidHeader(
                "RAR 5 archive does not contain an inline recovery record",
            ))?;
        let prefix_start = self.sfx_offset;
        let prefix_end = recovery
            .block
            .offset
            .checked_sub(prefix_start)
            .and_then(|relative| prefix_start.checked_add(relative))
            .ok_or(Error::InvalidHeader(
                "RAR 5 recovery prefix range overflows archive bounds",
            ))?;
        let source_len = self.source_len()?;
        if prefix_end > source_len {
            return Err(Error::InvalidHeader(
                "RAR 5 recovery prefix is out of bounds",
            ));
        }
        // A recovery record protects a prefix of THIS archive, so its decoded
        // size cannot legitimately exceed the archive holding it - a bound we
        // already have on hand, and one no real record comes close to (parity
        // is a percentage of the protected prefix, not a multiple of it).
        //
        // Without it this decode is unbounded: `decoded_data_unverified`
        // buffers the whole packed member and grows its output to the
        // service's own declared `unpacked_size`, consulting neither the
        // buffered-decode limit nor the window limit that ordinary extraction
        // applies, and never reaching `BombGuardWriter` at all. A small
        // parseable archive carrying a compressible `RR` service that claims
        // gigabytes therefore aborts the process - reached automatically,
        // because RR repair is what runs after an extraction failure.
        let recovery_data = recovery
            .decoded_data_unverified_bounded(self, password, (source_len as u64).min(budget))
            .map_err(|error| error.at_entry(recovery.name.clone(), "reading recovery data"))?;
        let prefix_len = prefix_end
            .checked_sub(prefix_start)
            .ok_or(Error::InvalidHeader(
                "RAR 5 recovery prefix range overflows archive bounds",
            ))?;
        let repaired_shards = crate::recovery::rar5::repair_inline_recovery_prefix_shards(
            prefix_len,
            &recovery_data,
            |range| {
                let start = prefix_start
                    .checked_add(range.start)
                    .ok_or(crate::recovery::rar5::Error::PlanOverflow)?;
                let end = prefix_start
                    .checked_add(range.end)
                    .ok_or(crate::recovery::rar5::Error::PlanOverflow)?;
                self.read_range(start..end)
                    .map_err(|_| crate::recovery::rar5::Error::BadRecoveryChunk)
            },
        )?;

        self.copy_range_to(0..prefix_start, writer)?;
        let mut cursor = 0usize;
        for (range, data) in repaired_shards {
            if range.start < cursor || range.end > prefix_len || range.len() != data.len() {
                return Err(Error::InvalidHeader(
                    "RAR 5 recovery shard range is invalid",
                ));
            }
            self.copy_range_to(prefix_start + cursor..prefix_start + range.start, writer)?;
            writer.write_all(&data)?;
            cursor = range.end;
        }
        self.copy_range_to(prefix_start + cursor..prefix_end, writer)?;
        self.copy_range_to(prefix_end..source_len, writer)?;
        Ok(())
    }

    /// Repairs this archive's protected prefix into `dest`, streaming.
    ///
    /// `dest` receives a full copy of the archive and is then patched in
    /// place over the damaged shard ranges, so peak memory is a stripe of
    /// the caller's choosing rather than the volume. Nothing is written back
    /// to the archive itself - publishing the result is the caller's job,
    /// after whatever verification it wants.
    ///
    /// Returns the data-shard indices that were rebuilt (empty when the
    /// recovery record says the prefix is already intact).
    ///
    /// `RepairTooLarge` when `budget` cannot fund even a minimum stripe -
    /// the signal to report an unsupported repair rather than attempt one
    /// that would have to be unbounded.
    pub fn repair_recovery_to_file(
        &self,
        dest: &mut std::fs::File,
        password: Option<&[u8]>,
        budget: u64,
    ) -> Result<Vec<usize>> {
        self.repair_recovery_impl(dest, password, budget, false)
    }

    /// [`Self::repair_recovery_to_file`] for a caller that owns the
    /// destination PATH rather than an open handle.
    ///
    /// When the archive itself was opened from a file, the initial
    /// whole-volume copy becomes a filesystem clone where the platform
    /// supports one (APFS, btrfs/XFS reflink) - near-free instead of a
    /// full read+write. Any other source shape, and any box where the
    /// clone is unavailable, takes the same streaming copy as the file
    /// form.
    pub fn repair_recovery_to_path(
        &self,
        dest: &std::path::Path,
        password: Option<&[u8]>,
        budget: u64,
    ) -> Result<Vec<usize>> {
        use crate::recovery::stream;

        let prefilled = match &self.source {
            ArchiveSource::File(path) => stream::clone_prefill(path, dest)?,
            _ => false,
        };
        // O_NOFOLLOW (sweep 8, M10): a prefill that DECLINED leaves
        // whatever is at `dest` alone, so a plain open would hand the
        // streaming path the symlink escape the clone no longer has.
        let mut out = stream::open_repair_dest(dest)?;
        if !prefilled {
            out.set_len(0)?;
        }
        self.repair_recovery_impl(&mut out, password, budget, prefilled)
    }

    fn repair_recovery_impl(
        &self,
        dest: &mut std::fs::File,
        password: Option<&[u8]>,
        budget: u64,
        dest_prefilled: bool,
    ) -> Result<Vec<usize>> {
        use crate::recovery::stream;

        let recovery = self
            .services()
            .find(|service| matches!(service.recovery_record(), Ok(Some(_))))
            .ok_or(Error::InvalidHeader(
                "RAR 5 archive does not contain an inline recovery record",
            ))?;
        let prefix_start = self.sfx_offset as u64;
        let prefix_end = recovery.block.offset as u64;
        let source_len = self.source_len()? as u64;
        if prefix_end < prefix_start || prefix_end > source_len {
            return Err(Error::InvalidHeader(
                "RAR 5 recovery prefix is out of bounds",
            ));
        }
        // ONE handle for the whole repair, not one per read - see
        // `RepairRangeSource`. Non-file shapes are unchanged.
        let archive = crate::source::RepairRangeSource::new(&self.source, source_len);

        // The recovery data is normally STORED, which means it is already
        // sitting in this file and can be read by range - no decode, no
        // buffer, no ceiling to trip. Only a compressed or encrypted record
        // has to be materialized, and that path is the bounded one.
        let (recovery_source, scan) = if recovery.is_stored() && !recovery.encrypted {
            let range =
                recovery.block.data_range.start as u64..recovery.block.data_range.end as u64;
            let scan = stream::scan_inline_recovery_chunks_in(&archive, range, budget)?;
            (None, scan)
        } else {
            // Two independent ceilings, and the tighter one wins. The
            // archive's own length is a CORRECTNESS bound - a recovery record
            // cannot legitimately be larger than the archive carrying it - and
            // it is what bounds the buffered path. The budget is an
            // affordability bound. Passing only the budget here would accept a
            // 2 MB archive declaring a 400 MB recovery service on any box
            // whose repair slice is that wide, which is exactly the ceiling
            // the buffered path already refuses.
            let data = recovery
                .decoded_data_unverified_bounded(self, password, source_len.min(budget))
                .map_err(|error| error.at_entry(recovery.name.clone(), "reading recovery data"))?;
            let source = stream::MemorySource(data);
            let scan = stream::scan_inline_recovery_chunks(&source, budget)?;
            (Some(source), scan)
        };

        let protected = scan
            .protected_size()
            .ok_or(Error::InvalidHeader("RAR 5 recovery record is unusable"))?;
        if protected != prefix_end - prefix_start {
            return Err(Error::InvalidHeader(
                "RAR 5 recovery record protects a different prefix than this archive has",
            ));
        }

        let parity: &dyn stream::RangeSource = match &recovery_source {
            Some(source) => source,
            None => &archive,
        };
        if dest_prefilled {
            stream::repair_prefix_streaming_prefilled(
                &archive,
                prefix_start,
                &scan,
                parity,
                dest,
                budget,
            )
        } else {
            stream::repair_prefix_streaming(&archive, prefix_start, &scan, parity, dest, budget)
        }
    }
}

impl Rev5Volume {
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (meta, payload_range) = Rev5VolumeMeta::parse_with_payload_range(input)?;
        let payload = &input[payload_range];
        let actual_payload_crc = crc32(payload);
        if actual_payload_crc != meta.payload_crc32 {
            return Err(Error::Crc32Mismatch {
                expected: meta.payload_crc32,
                actual: actual_payload_crc,
            });
        }

        Ok(Self {
            version: meta.version,
            data_count: meta.data_count,
            recovery_count: meta.recovery_count,
            recovery_number: meta.recovery_number,
            payload_crc32: meta.payload_crc32,
            payload_size: meta.payload_size,
            payload: payload.to_vec(),
            data_volumes: meta.data_volumes,
        })
    }
}

impl Rev5VolumeMeta {
    pub fn parse(input: &[u8]) -> Result<Self> {
        Self::parse_with_payload_range(input).map(|(meta, _)| meta)
    }

    fn parse_with_payload_range(input: &[u8]) -> Result<(Self, Range<usize>)> {
        if !input.starts_with(REV5_SIGNATURE) {
            return Err(Error::UnsupportedSignature);
        }
        if input.len() < 16 {
            return Err(Error::TooShort);
        }
        let header_crc = read_u32(input, 8)?;
        let header_size = read_u32(input, 12)? as usize;
        if header_size <= 5 || header_size > 0x100000 {
            return Err(Error::InvalidHeader("RAR 5 REV header size is invalid"));
        }
        let header_end = 16usize
            .checked_add(header_size)
            .ok_or(Error::InvalidHeader("RAR 5 REV header size overflows"))?;
        if header_end > input.len() {
            return Err(Error::TooShort);
        }
        let actual_header_crc = crc32(&input[12..header_end]);
        if actual_header_crc != header_crc {
            return Err(Error::Crc32Mismatch {
                expected: header_crc,
                actual: actual_header_crc,
            });
        }

        let body = &input[16..header_end];
        if body.len() < 11 {
            return Err(Error::TooShort);
        }
        let mut reader = SliceReader::new(body, 0, body.len());
        let version = reader.read_byte()?;
        if version != 1 {
            return Err(Error::UnsupportedFeature {
                version: crate::version::ArchiveVersion::Rar50,
                feature: "RAR 5 REV version",
            });
        }
        let data_count = reader.read_u16()?;
        let recovery_count = reader.read_u16()?;
        let recovery_number = reader.read_u16()?;
        let payload_crc32 = reader.read_u32()?;
        let first_recovery_number = u32::from(data_count);
        let recovery_end = first_recovery_number + u32::from(recovery_count);
        let recovery_number = u32::from(recovery_number);
        if recovery_count == 0
            || recovery_number < first_recovery_number
            || recovery_number >= recovery_end
        {
            return Err(Error::InvalidHeader("RAR 5 REV volume number is invalid"));
        }
        // The same rules `StripeRepairPlan::new` enforces, applied where the
        // counts come off the wire so a hostile header dies at parse time.
        // `data_count` is deliberately NOT capped on its own: a large release
        // legitimately spans thousands of data volumes, and the repair cost
        // scales with the recovery/damage side, not the slot count. The two
        // together must still fit the GF(2^16) code word, which is the bound
        // no REV set - real or forged - can escape.
        if usize::from(recovery_count) > crate::recovery::rar5::MAX_RECONSTRUCTION_SHARDS {
            return Err(Error::InvalidHeader(
                "RAR 5 REV recovery volume count is implausibly large",
            ));
        }
        if usize::from(data_count) + usize::from(recovery_count) > crate::recovery::rar5::FIELD_SIZE
        {
            return Err(Error::InvalidHeader(
                "RAR 5 REV volume counts exceed the recovery field",
            ));
        }

        let expected_table_len = data_count as usize * 12;
        let expected_table_end =
            11usize
                .checked_add(expected_table_len)
                .ok_or(Error::InvalidHeader(
                    "RAR 5 REV metadata table size overflows",
                ))?;
        if body.len() < expected_table_end {
            return Err(Error::InvalidHeader(
                "RAR 5 REV metadata table size is invalid",
            ));
        }
        let mut data_volumes = Vec::with_capacity(data_count as usize);
        for _ in 0..data_count {
            let file_size = reader.read_u64()?;
            let crc = reader.read_u32()?;
            data_volumes.push(Rev5DataVolume {
                file_size,
                crc32: crc,
            });
        }

        Ok((
            Self {
                version,
                data_count,
                recovery_count,
                recovery_number: recovery_number as u16,
                payload_crc32,
                payload_size: (input.len() - header_end) as u64,
                data_volumes,
            },
            header_end..input.len(),
        ))
    }
}

impl From<&Rev5Volume> for Rev5VolumeMeta {
    fn from(volume: &Rev5Volume) -> Self {
        Self {
            version: volume.version,
            data_count: volume.data_count,
            recovery_count: volume.recovery_count,
            recovery_number: volume.recovery_number,
            payload_crc32: volume.payload_crc32,
            payload_size: volume.payload_size,
            data_volumes: volume.data_volumes.clone(),
        }
    }
}

impl From<Rev5Volume> for Rev5VolumeMeta {
    fn from(volume: Rev5Volume) -> Self {
        Self {
            version: volume.version,
            data_count: volume.data_count,
            recovery_count: volume.recovery_count,
            recovery_number: volume.recovery_number,
            payload_crc32: volume.payload_crc32,
            payload_size: volume.payload_size,
            data_volumes: volume.data_volumes,
        }
    }
}

pub fn repair_rev5_volumes_to<F>(
    data_volumes: &[Option<&[u8]>],
    recovery_volumes: &[Rev5Volume],
    mut write: F,
) -> Result<()>
where
    F: FnMut(usize, &[u8]) -> Result<()>,
{
    let first = recovery_volumes.first().ok_or(Error::InvalidHeader(
        "RAR 5 REV recovery volume set is empty",
    ))?;
    let data_count = usize::from(first.data_count);
    if data_volumes.len() != data_count {
        return Err(Error::InvalidHeader(
            "RAR 5 REV data volume count does not match metadata",
        ));
    }
    if recovery_volumes.iter().any(|rev| {
        rev.version != first.version
            || rev.data_count != first.data_count
            || rev.recovery_count != first.recovery_count
            || rev.data_volumes != first.data_volumes
            || rev.payload.len() != first.payload.len()
    }) {
        return Err(Error::InvalidHeader(
            "RAR 5 REV recovery volume metadata differs across files",
        ));
    }

    let mut shards = Vec::with_capacity(data_count);
    for (index, data) in data_volumes.iter().enumerate() {
        let Some(data) = data else {
            shards.push(None);
            continue;
        };
        let meta = &first.data_volumes[index];
        if data.len() as u64 != meta.file_size || crc32(data) != meta.crc32 {
            shards.push(None);
        } else {
            shards.push(Some(*data));
        }
    }

    let recovery_rows: Vec<_> = recovery_volumes
        .iter()
        .map(|rev| {
            let row = usize::from(rev.recovery_number)
                .checked_sub(data_count)
                .ok_or(Error::InvalidHeader("RAR 5 REV recovery number is invalid"))?;
            Ok((row, rev.payload.as_slice()))
        })
        .collect::<Result<_>>()?;
    let mut seen_recovery_rows = std::collections::HashSet::with_capacity(recovery_rows.len());
    if recovery_rows
        .iter()
        .any(|(row, _)| !seen_recovery_rows.insert(*row))
    {
        return Err(Error::InvalidHeader(
            "RAR 5 REV recovery volume set contains duplicate recovery rows",
        ));
    }
    let repaired = crate::recovery::rar5::reconstruct_data_shards(&shards, &recovery_rows)?;

    for (index, (mut shard, meta)) in repaired.into_iter().zip(&first.data_volumes).enumerate() {
        let file_size = usize::try_from(meta.file_size)
            .map_err(|_| Error::InvalidHeader("RAR 5 REV data volume size overflows usize"))?;
        if shard.len() < file_size {
            return Err(Error::InvalidHeader(
                "RAR 5 REV repaired shard is shorter than data volume size",
            ));
        }
        shard.truncate(file_size);
        let actual = crc32(&shard);
        if actual != meta.crc32 {
            return Err(Error::Crc32Mismatch {
                expected: meta.crc32,
                actual,
            });
        }
        write(index, &shard)?;
    }
    Ok(())
}

/// A `.rev` recovery volume located on disk: its metadata, and where its
/// payload lives - not the payload itself.
///
/// [`Rev5Volume`] carries `payload: Vec<u8>`, so reading a REV set meant
/// holding every recovery volume in RAM before a single byte was repaired.
/// A payload is one padded data-volume's worth, which for a 60x1 GB set is
/// 1 GB per `.rev`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Rev5VolumeRef {
    pub meta: Rev5VolumeMeta,
    pub payload: Range<u64>,
}

impl Rev5VolumeRef {
    /// The recovery row this volume supplies, i.e. its index among the
    /// parity shards rather than among all shards.
    pub fn row(&self) -> Result<usize> {
        usize::from(self.meta.recovery_number)
            .checked_sub(usize::from(self.meta.data_count))
            .ok_or(Error::InvalidHeader("RAR 5 REV recovery number is invalid"))
    }
}

/// Reads a `.rev`'s metadata from a bounded prefix of the file.
///
/// The REV header is capped at 1 MiB by the format, so locating the payload
/// costs that at most - no matter how large the payload is.
pub fn read_rev5_meta(src: &dyn crate::recovery::stream::RangeSource) -> Result<Rev5VolumeRef> {
    let len = src.len();
    if len < 16 {
        return Err(Error::TooShort);
    }
    let mut head = [0u8; 16];
    src.read_at(0, &mut head)?;
    let header_size = read_u32(&head, 12)? as usize;
    if header_size <= 5 || header_size > 0x100000 {
        return Err(Error::InvalidHeader("RAR 5 REV header size is invalid"));
    }
    let header_end = 16usize
        .checked_add(header_size)
        .ok_or(Error::InvalidHeader("RAR 5 REV header size overflows"))?;
    if header_end as u64 > len {
        return Err(Error::TooShort);
    }
    // Parse the header exactly as the whole-file path does, by handing it a
    // buffer that ends where the payload begins. `parse_with_payload_range`
    // derives `payload_size` from the input length, so it is corrected below
    // against the file's real length.
    let mut header = vec![0u8; header_end];
    src.read_at(0, &mut header)?;
    let (mut meta, range) = Rev5VolumeMeta::parse_with_payload_range(&header)?;
    meta.payload_size = len - range.start as u64;
    Ok(Rev5VolumeRef {
        meta,
        payload: range.start as u64..len,
    })
}

/// Streams a `.rev`'s payload to confirm it matches the CRC32 its header
/// declares. A recovery volume that fails this cannot be trusted as an
/// equation and must be dropped before planning.
pub fn verify_rev5_payload(
    src: &dyn crate::recovery::stream::RangeSource,
    volume: &Rev5VolumeRef,
) -> Result<bool> {
    // One payload at a time, on this thread. A caller with several of them -
    // `rc` has one per recovery row - should hand them all to
    // [`sources_match`] instead, which reads them while a worker CRCs.
    payload_matches(src, &volume.payload, volume.meta.payload_crc32)
}

/// The on-disk data volumes feeding a REV reconstruction: one entry per
/// declared slot, `None` where that volume is missing or failed the checksum
/// its metadata declares.
pub type Rev5DataSources<'a> = [Option<&'a dyn crate::recovery::stream::RangeSource>];

/// Receives rebuilt volume bytes as `(rebuilt, offset, bytes)`, in
/// ascending offset order per volume, clipped to that volume's real file
/// size.
///
/// **`rebuilt` is a position in the returned `Vec<usize>`, not a slot
/// index.** It counts the MISSING volumes in slot order, so a set whose
/// slots 1 and 3 are gone reports 0 and 1 here and `[1, 3]` on return.
/// The two coincide only when slot 0 is the first one missing, which is
/// exactly often enough to hide the difference in a test.
pub type Rev5RebuildSink<'a> = dyn FnMut(usize, u64, &[u8]) -> Result<()> + 'a;

/// One recovery volume feeding a streaming REV reconstruction.
pub struct Rev5RecoverySource<'a> {
    pub row: usize,
    pub source: &'a dyn crate::recovery::stream::RangeSource,
    pub payload: Range<u64>,
}

/// Rebuilds missing data volumes from `.rev` recovery volumes in bounded
/// stripes.
///
/// `intact[i]` is the on-disk volume already verified against slot `i`, or
/// `None` when that slot must be rebuilt. Rebuilt bytes arrive through
/// `write(rebuilt, offset, bytes)` in ascending offset order, clipped to
/// the volume's real file size so the code word's zero padding is not
/// written out - and `rebuilt` indexes the RETURNED vector rather than
/// the slots, per [`Rev5RebuildSink`]. Nothing is retained between
/// stripes.
///
/// Returns the slot indices that were rebuilt. The caller must CRC-verify
/// each one against its metadata before publishing it.
pub fn repair_rev5_volumes_streaming(
    slots: &[Rev5DataVolume],
    intact: &Rev5DataSources<'_>,
    recovery: &[Rev5RecoverySource<'_>],
    recovery_count: usize,
    budget: u64,
    write: &mut Rev5RebuildSink<'_>,
) -> Result<Vec<usize>> {
    use crate::recovery::rar5::{repair_shards_striped, StripeRepairPlan};

    if intact.len() != slots.len() {
        return Err(Error::InvalidHeader(
            "RAR 5 REV data volume count does not match metadata",
        ));
    }
    let missing: Vec<usize> = (0..slots.len()).filter(|&i| intact[i].is_none()).collect();
    if missing.is_empty() {
        return Ok(Vec::new());
    }

    // Feasibility before anything is planned or read: one distinct recovery
    // row rebuilds one missing volume, so more damage than equations is
    // unrepairable arithmetic. Duplicate rows collapse - the same .rev twice
    // is one equation - and would otherwise produce a singular system.
    let mut rows: Vec<usize> = recovery.iter().map(|source| source.row).collect();
    rows.sort_unstable();
    rows.dedup();
    if missing.len() > rows.len() {
        return Err(crate::recovery::rar5::Error::TooManyDamagedShards.into());
    }

    // Every payload is one padded shard; they must agree or the code word is
    // not well formed.
    let shard_len = recovery
        .first()
        .map(|source| source.payload.end - source.payload.start)
        .ok_or(crate::recovery::rar5::Error::TooManyDamagedShards)?;
    if recovery
        .iter()
        .any(|source| source.payload.end - source.payload.start != shard_len)
    {
        return Err(crate::recovery::rar5::Error::ShardSizeMismatch.into());
    }
    let shard_len_usize =
        usize::try_from(shard_len).map_err(|_| crate::recovery::rar5::Error::PlanOverflow)?;
    if slots.iter().any(|slot| slot.file_size > shard_len) {
        return Err(crate::recovery::rar5::Error::ShardSizeMismatch.into());
    }

    // One equation per missing volume, lowest rows first so the choice is
    // deterministic across runs.
    let mut chosen: Vec<usize> = Vec::with_capacity(missing.len());
    let mut used = std::collections::HashSet::new();
    let mut order: Vec<usize> = (0..recovery.len()).collect();
    order.sort_by_key(|&index| recovery[index].row);
    for index in order {
        if used.insert(recovery[index].row) {
            chosen.push(index);
            if chosen.len() == missing.len() {
                break;
            }
        }
    }
    let row_indices: Vec<usize> = chosen.iter().map(|&i| recovery[i].row).collect();

    let plan = StripeRepairPlan::new(
        slots.len(),
        recovery_count,
        shard_len_usize,
        &missing,
        &row_indices,
    )?;
    let stripe = plan.stripe_len_for_budget(budget)?;

    let mut error: Option<Error> = None;
    let result = repair_shards_striped(
        &plan,
        stripe,
        |index, offset, buf| {
            // Past a volume's real length is the code word's zero padding,
            // not file content: volumes in a set need not be equal length.
            let source = intact[index].expect("intact source for an undamaged slot");
            let available = slots[index]
                .file_size
                .saturating_sub(offset as u64)
                .min(buf.len() as u64) as usize;
            if available > 0 {
                source
                    .read_at(offset as u64, &mut buf[..available])
                    .map_err(|_| crate::recovery::rar5::Error::BadRecoveryChunk)?;
            }
            buf[available..].fill(0);
            Ok(())
        },
        |slot, offset, buf| {
            let source = &recovery[chosen[slot]];
            source
                .source
                .read_at(source.payload.start + offset as u64, buf)
                .map_err(|_| crate::recovery::rar5::Error::BadRecoveryChunk)
        },
        |slot, offset, bytes| {
            let index = missing[slot];
            let offset = offset as u64;
            if offset >= slots[index].file_size {
                return Ok(());
            }
            let take = (slots[index].file_size - offset).min(bytes.len() as u64) as usize;
            if let Err(failed) = write(slot, offset, &bytes[..take]) {
                error = Some(failed);
                return Err(crate::recovery::rar5::Error::BadRecoveryChunk);
            }
            Ok(())
        },
    );
    if let Some(failed) = error {
        return Err(failed);
    }
    result?;
    Ok(missing)
}

pub fn repair_inline_recovery_bytes(input: &[u8]) -> Result<Vec<u8>> {
    repair_inline_recovery_bytes_with_options(input, crate::ArchiveReadOptions::default())
}

/// Raw byte-level RR repair, validated with the caller's read options.
///
/// The options matter because this is the last-chance path: headers were too
/// damaged for a normal parse, so the caller falls back to scanning for
/// recovery records. Validating the reconstruction with a PASSWORDLESS parse
/// meant a header-encrypted (`-hp`) archive - whose recovery data is
/// plaintext and whose reconstruction may well have succeeded - came back
/// `NeedPassword` and was reported as unrepairable, discarding a good repair
/// for want of the password the caller already had.
pub fn repair_inline_recovery_bytes_with_options(
    input: &[u8],
    options: crate::ArchiveReadOptions<'_>,
) -> Result<Vec<u8>> {
    if !input.starts_with(RAR50_SIGNATURE) {
        return Err(Error::UnsupportedSignature);
    }
    let repaired =
        crate::recovery::rar5::repair_inline_recovery_archive(input).map_err(Error::from)?;
    let parse_target = if repaired == input { input } else { &repaired };
    let _ = Archive::parse_with_options(parse_target, options)?;
    Ok(repaired)
}

/// Raw RR repair over a FILE, for volumes too large to hold.
///
/// Same last-chance role as [`repair_inline_recovery_bytes_with_options`] -
/// headers too damaged to parse, so the recovery records are found by
/// scanning - but nothing is read whole. The byte-based form needed the
/// volume resident, a clone of it to repair into, and a third copy for the
/// caller to write out; at 8-20 GB per volume that is over twice the
/// volume's size in RAM, none of it inside the daemon's memory budget.
///
/// `dest` receives the repaired volume and is verified by re-parsing it with
/// `options` before this returns, so a caller can publish it as-is. The
/// source file is never written to.
///
/// Returns the data-shard indices that were rebuilt.
pub fn repair_inline_recovery_path(
    src: &std::path::Path,
    dest: &std::path::Path,
    options: crate::ArchiveReadOptions<'_>,
    budget: u64,
) -> Result<Vec<usize>> {
    use crate::recovery::stream;
    use crate::recovery::stream::RangeSource as _;

    let source = stream::FileSource::open(src)?;
    let mut signature = [0u8; 8];
    if source.len() < signature.len() as u64 {
        return Err(Error::TooShort);
    }
    source.read_at(0, &mut signature)?;
    if signature != *RAR50_SIGNATURE {
        return Err(Error::UnsupportedSignature);
    }

    let scan = stream::scan_inline_recovery_chunks(&source, budget)?;
    let repaired = {
        let prefilled = stream::clone_prefill(src, dest)?;
        // O_NOFOLLOW - see `repair_recovery_to_path`.
        let mut out = stream::open_repair_dest(dest)?;
        let repaired = if prefilled {
            stream::repair_prefix_streaming_prefilled(&source, 0, &scan, &source, &mut out, budget)?
        } else {
            out.set_len(0)?;
            stream::repair_prefix_streaming(&source, 0, &scan, &source, &mut out, budget)?
        };
        out.sync_all()?;
        repaired
    };

    if std::fs::metadata(dest)?.len() != source.len() {
        return Err(Error::InvalidHeader("RAR 5 repaired volume changed length"));
    }
    // Validate the reconstruction the same way the byte path does: by
    // parsing it. The caller's options carry the password, because a
    // header-encrypted archive's recovery data is plaintext - its repair may
    // well have succeeded, and a passwordless check would report
    // `NeedPassword` and throw that repair away.
    let _ = crate::ArchiveReader::read_path_with_options(dest, options)?;
    Ok(repaired)
}

fn parse_main_header_bytes(parsed: &ParsedBlockHeader) -> Result<MainHeader> {
    let mut reader = HeaderReader::new(&parsed.header, parsed.type_specific_range.clone())?;
    let archive_flags = reader.read_vint()?;
    let volume_number = if archive_flags & ARCHIVE_HAS_VOLUME_NUMBER != 0 {
        Some(reader.read_vint()?)
    } else {
        None
    };
    let extras = parse_main_extra_area(&parsed.header, parsed.extra_range.clone())?;
    Ok(MainHeader {
        block: parsed.block.clone(),
        archive_flags,
        volume_number,
        extras,
    })
}

fn parse_main_extra_area(input: &[u8], range: Range<usize>) -> Result<Vec<MainExtraRecord>> {
    let mut records = Vec::new();
    parse_extra_records(input, range, |record_type, data| match record_type {
        MAIN_EXTRA_LOCATOR => {
            let mut reader = SliceReader::new(input, data.start, data.end);
            let flags = reader.read_vint()?;
            let quick_open_offset = if flags & LOCATOR_HAS_QUICK_OPEN_OFFSET != 0 {
                Some(reader.read_vint()?)
            } else {
                None
            };
            let recovery_record_offset = if flags & LOCATOR_HAS_RECOVERY_RECORD_OFFSET != 0 {
                Some(reader.read_vint()?)
            } else {
                None
            };
            // LOCATOR records are intentionally forward-compatible: known
            // offsets are parsed and any trailing bytes remain reserved for
            // future flags.
            records.push(MainExtraRecord::Locator(LocatorRecord {
                flags,
                quick_open_offset,
                recovery_record_offset,
            }));
            Ok(())
        }
        MAIN_EXTRA_METADATA => {
            let mut reader = SliceReader::new(input, data.start, data.end);
            let flags = reader.read_vint()?;
            let name = if flags & METADATA_HAS_ARCHIVE_NAME != 0 {
                let name_len = usize_from_u64(
                    reader.read_vint()?,
                    "RAR 5 archive metadata name length overflows usize",
                )?;
                Some(reader.read_bytes(name_len)?.to_vec())
            } else {
                None
            };
            let creation_time = if flags & METADATA_HAS_CREATION_TIME != 0 {
                Some(reader.read_u64()?)
            } else {
                None
            };
            if reader.pos != reader.end {
                return Err(Error::InvalidHeader(
                    "RAR 5 archive metadata record has trailing bytes",
                ));
            }
            records.push(MainExtraRecord::ArchiveMetadata(ArchiveMetadataRecord {
                flags,
                name,
                creation_time,
            }));
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(records)
}

fn parse_file_header_bytes(parsed: &ParsedBlockHeader) -> Result<FileHeader> {
    let mut reader = HeaderReader::new(&parsed.header, parsed.type_specific_range.clone())?;
    let file_flags = reader.read_vint()?;
    let unpacked_size = reader.read_vint()?;
    let attributes = reader.read_vint()?;
    let mtime = if file_flags & FILE_HAS_UNIX_MTIME != 0 {
        Some(reader.read_u32()?)
    } else {
        None
    };
    let data_crc32 = if file_flags & FILE_HAS_CRC32 != 0 {
        Some(reader.read_u32()?)
    } else {
        None
    };
    let compression_info = reader.read_vint()?;
    let host_os = reader.read_vint()?;
    let name_len = usize_from_u64(
        reader.read_vint()?,
        "RAR 5 file name length overflows usize",
    )?;
    let name = reader.read_bytes(name_len)?.to_vec();
    let mut file = FileHeader {
        block: parsed.block.clone(),
        file_flags,
        unpacked_size,
        attributes,
        mtime,
        data_crc32,
        compression_info,
        host_os,
        name,
        hash: None,
        redirection: None,
        service_data: None,
        encrypted: false,
        encryption: None,
        crypto: None,
    };
    parse_file_extra_area(&parsed.header, parsed.extra_range.clone(), &mut file)?;
    Ok(file)
}

fn parse_file_extra_area(input: &[u8], range: Range<usize>, file: &mut FileHeader) -> Result<()> {
    if file.block.extra_area_size.is_none() {
        return Ok(());
    }
    parse_extra_records(input, range, |record_type, data| {
        match record_type {
            FILE_EXTRA_ENCRYPTION => {
                file.encrypted = true;
                file.encryption = Some(parse_file_encryption_record(input, data)?);
            }
            FILE_EXTRA_HASH => {
                let (hash_type, hash_type_len) = read_vint_at(input, data.start, data.end)?;
                file.hash = Some(FileHash {
                    hash_type,
                    data: input[data.start + hash_type_len..data.end].to_vec(),
                });
            }
            FILE_EXTRA_TIME => {
                // The header's own `mtime` field is only ever written by
                // a Unix `rar`; WinRAR puts the times in THIS record as
                // Windows FILETIMEs and leaves the flag clear, so an
                // archive made on Windows had no modification time at
                // all here until 3 Sep 2026. Found by the rarfast unrar
                // conformance leg, whose Windows listings came back with
                // an empty date column; it also means a file extracted
                // from such an archive had no timestamp to restore.
                //
                // Filled only when the header field was absent, so an
                // archive that carries both keeps the value every
                // existing caller already saw.
                if file.mtime.is_none() {
                    file.mtime = parse_file_time_record(input, data)?;
                }
            }
            FILE_EXTRA_REDIRECTION => {
                file.redirection = Some(parse_file_redirection_record(input, data)?);
            }
            FILE_EXTRA_SERVICE_DATA => {
                file.service_data = Some(input[data].to_vec());
            }
            _ => {}
        }
        Ok(())
    })
}

/// Reads the modification time out of a RAR 5 file-time extra record.
///
/// The record is a flags vint and then the times that are present, in
/// the order modification, creation, access. `flags & 1` selects the
/// format: set means Unix seconds in a `u32` each, clear means a Windows
/// `FILETIME` in a `u64` each. `flags & 0x10` adds a `u32` of
/// nanoseconds per Unix-format time AFTER the seconds, which is skipped
/// here because the field this fills is whole seconds.
///
/// Returns `None` rather than an error when the record carries no
/// modification time: the other two clocks are legal on their own, and a
/// record we cannot use is not a malformed archive.
fn parse_file_time_record(input: &[u8], range: Range<usize>) -> Result<Option<u32>> {
    const TIME_UNIX_FORMAT: u64 = 0x0001;
    const TIME_HAS_MTIME: u64 = 0x0002;

    let (flags, flags_len) = read_vint_at(input, range.start, range.end)?;
    if flags & TIME_HAS_MTIME == 0 {
        return Ok(None);
    }
    let start = range.start + flags_len;
    if flags & TIME_UNIX_FORMAT != 0 {
        let end = start.checked_add(4).ok_or(Error::TooShort)?;
        if end > range.end {
            return Err(Error::TooShort);
        }
        return Ok(Some(read_u32_at(input, start)?));
    }
    let end = start.checked_add(8).ok_or(Error::TooShort)?;
    if end > range.end {
        return Err(Error::TooShort);
    }
    Ok(filetime_to_unix_seconds(read_u64_le_at(input, start)?))
}

/// A Windows `FILETIME` - 100-nanosecond ticks since 1601-01-01 UTC - as
/// Unix seconds, or `None` when it falls outside the `u32` range the
/// RAR 5 header field uses.
fn filetime_to_unix_seconds(filetime: u64) -> Option<u32> {
    /// Seconds between the FILETIME epoch and the Unix epoch.
    const FILETIME_UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;
    const TICKS_PER_SECOND: u64 = 10_000_000;
    u32::try_from((filetime / TICKS_PER_SECOND).checked_sub(FILETIME_UNIX_EPOCH_SECONDS)?).ok()
}

fn read_u32_at(input: &[u8], at: usize) -> Result<u32> {
    let bytes = input.get(at..at + 4).ok_or(Error::TooShort)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64_le_at(input: &[u8], at: usize) -> Result<u64> {
    let bytes = input.get(at..at + 8).ok_or(Error::TooShort)?;
    let mut value = [0_u8; 8];
    value.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(value))
}

fn parse_file_redirection_record(input: &[u8], range: Range<usize>) -> Result<FileRedirection> {
    let (redirection_type, type_len) = read_vint_at(input, range.start, range.end)?;
    let flags_start = range.start + type_len;
    let (flags, flags_len) = read_vint_at(input, flags_start, range.end)?;
    let name_len_start = flags_start + flags_len;
    let (name_len, name_len_len) = read_vint_at(input, name_len_start, range.end)?;
    let name_start = name_len_start + name_len_len;
    let name_len = usize::try_from(name_len).map_err(|_| {
        Error::InvalidHeader("RAR 5 file redirection target length overflows host address size")
    })?;
    let name_end = name_start
        .checked_add(name_len)
        .ok_or(Error::InvalidHeader(
            "RAR 5 file redirection target length overflows",
        ))?;
    if name_end != range.end {
        return Err(Error::InvalidHeader(
            "RAR 5 file redirection record has trailing bytes",
        ));
    }
    Ok(FileRedirection {
        redirection_type,
        flags,
        target_name: input[name_start..name_end].to_vec(),
    })
}

fn parse_file_encryption_record(input: &[u8], range: Range<usize>) -> Result<FileEncryption> {
    let (version, version_len) = read_vint_at(input, range.start, range.end)?;
    let flags_pos = range.start + version_len;
    let (flags, flags_len) = read_vint_at(input, flags_pos, range.end)?;
    let mut pos = flags_pos + flags_len;
    if pos >= range.end {
        return Err(Error::TooShort);
    }
    let kdf_count = input[pos];
    pos += 1;
    let salt = read_array_at::<16>(input, &mut pos, range.end)?;
    let iv = read_array_at::<16>(input, &mut pos, range.end)?;
    let check_value = if flags & 0x0001 != 0 {
        Some(read_array_at::<12>(input, &mut pos, range.end)?)
    } else {
        None
    };
    if pos != range.end {
        return Err(Error::InvalidHeader(
            "RAR 5 file encryption record has trailing bytes",
        ));
    }
    Ok(FileEncryption {
        version,
        flags,
        kdf_count,
        salt,
        iv,
        check_value,
    })
}

fn parse_archive_encryption_header(
    parsed: &ParsedBlockHeader,
    password: Option<&[u8]>,
    key_cache: &mut Rar50KeyCache,
) -> Result<Rar50Keys> {
    let password = password.ok_or(Error::NeedPassword)?;
    let mut reader = HeaderReader::new(&parsed.header, parsed.type_specific_range.clone())?;
    let version = reader.read_vint()?;
    if version != 0 {
        return Err(Error::UnsupportedFeature {
            version: crate::version::ArchiveVersion::Rar50,
            feature: "RAR 5 unknown header encryption version",
        });
    }
    let flags = reader.read_vint()?;
    let kdf_count = reader.read_byte()?;
    let salt = reader.read_array::<16>()?;
    let check_value = if flags & 0x0001 != 0 {
        Some(reader.read_array::<12>()?)
    } else {
        None
    };
    if reader.pos != reader.range.end {
        return Err(Error::InvalidHeader(
            "RAR 5 archive encryption header has trailing bytes",
        ));
    }
    let keys = key_cache.get_or_derive(password, salt, kdf_count)?;
    if let Some(check_value) = check_value {
        keys.check_password(&check_value)
            .map_err(map_rar50_crypto_error)?;
    }
    Ok(keys)
}

/// Parse-scoped memo for derived file keys. Every member of an archive
/// normally shares one (salt, kdf count), yet the PBKDF2 ladder ran once per
/// encrypted member; a thousand-member encrypted archive paid a thousand
/// 2^15-iteration derivations for one key. The cache lives for a single
/// `parse_blocks` walk, so keys never outlive the parse that needed them.
/// Per-member password checks still run against each member's own
/// check value.
#[derive(Default, Clone)]
pub(crate) struct Rar50KeyCache {
    /// SHA-256 of the password every entry below was derived under. The
    /// entries are keyed by (salt, kdf_count) alone, which was safe while
    /// a cache lived for one walk under one password; carried across a
    /// resume (`PendingWalk`, N-UNP-20) a caller could pass another, so a
    /// different password clears the entries rather than serving keys it
    /// did not derive. (nzbfast-local change, 19 Nov 2026; see
    /// VENDORING.md.)
    password_digest: Option<[u8; 32]>,
    /// Keys are BOXED, not stored inline. `Rar50Keys` is ZeroizeOnDrop, but
    /// that only clears the live value: growing a Vec of them memcpys the
    /// AES-256 file and MAC keys into a new allocation and frees the old one
    /// with the key material intact. A session that derives two or more
    /// distinct (salt, kdf_count) pairs - scanning a directory holding two
    /// different encrypted sets - reallocates and leaves the first set's keys
    /// in freed heap. Boxing moves only the pointer, so the keys never move.
    entries: Vec<([u8; 16], u8, Box<Rar50Keys>)>,
    /// Actual PBKDF2 runs (cache misses) - the session tests assert a
    /// multi-volume set derives once, by count rather than by timing.
    #[cfg(test)]
    pub(crate) derives: usize,
}

/// Most distinct (salt, kdf_count) derivations one read session may run
/// (nzbfast-local, sweep 18 Nov 2026 B162). Keys are derived eagerly at
/// parse, for every encrypted header, and nothing else bounds how many
/// distinct salts an archive declares: 20,000 tiny headers at kdf_count
/// 24 were hours of uncancellable PBKDF2 inside one parse call. One
/// archiver run uses one salt; a directory of a handful of encrypted sets
/// parsed in one session uses a handful.
pub(crate) const MAX_DISTINCT_KDF: usize = 64;

/// Redacted: the entries are key material, so only their count is shown.
impl std::fmt::Debug for Rar50KeyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rar50KeyCache")
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl Rar50KeyCache {
    pub(crate) fn get_or_derive(
        &mut self,
        password: &[u8],
        salt: [u8; 16],
        kdf_count: u8,
    ) -> Result<Rar50Keys> {
        use sha2::Digest;
        let digest: [u8; 32] = sha2::Sha256::digest(password).into();
        if self.password_digest != Some(digest) {
            self.entries.clear();
            self.password_digest = Some(digest);
        }
        if let Some((_, _, keys)) = self
            .entries
            .iter()
            .find(|&&(cached_salt, cached_count, _)| {
                cached_salt == salt && cached_count == kdf_count
            })
        {
            return Ok((**keys).clone());
        }
        if self.entries.len() >= MAX_DISTINCT_KDF {
            return Err(Error::UnsupportedFeature {
                version: crate::version::ArchiveVersion::Rar50,
                feature: "RAR 5 archive with too many distinct encryption salts",
            });
        }
        #[cfg(test)]
        {
            self.derives += 1;
        }
        let keys = Rar50Keys::derive(password, salt, kdf_count).map_err(map_rar50_crypto_error)?;
        self.entries.push((salt, kdf_count, Box::new(keys.clone())));
        Ok(keys)
    }
}

fn attach_file_crypto(
    file: &mut FileHeader,
    password: Option<&[u8]>,
    key_cache: &mut Rar50KeyCache,
) -> Result<()> {
    if !file.encrypted || file.crypto.is_some() {
        return Ok(());
    }
    let Some(password) = password else {
        return Ok(());
    };
    let encryption = file.encryption.as_ref().ok_or(Error::InvalidHeader(
        "RAR 5 encrypted file is missing encryption record",
    ))?;
    if encryption.version != 0 {
        return Err(Error::UnsupportedFeature {
            version: crate::version::ArchiveVersion::Rar50,
            feature: "RAR 5 unknown file encryption version",
        });
    }
    let keys = key_cache.get_or_derive(password, encryption.salt, encryption.kdf_count)?;
    if let Some(check_value) = encryption.check_value {
        keys.check_password(&check_value)
            .map_err(map_rar50_crypto_error)?;
    }
    file.crypto = Some(FileCryptoState {
        keys,
        iv: encryption.iv,
    });
    Ok(())
}

fn attach_service_crypto(
    service: &mut FileHeader,
    password: Option<&[u8]>,
    key_cache: &mut Rar50KeyCache,
) -> Result<()> {
    // WinRAR can emit encrypted QO metadata whose service-local password
    // check does not validate with the archive password. QuickOpen is an
    // optional cache, so keep archive parsing and file extraction independent
    // from that service.
    if service.name == b"QO" {
        return Ok(());
    }
    attach_file_crypto(service, password, key_cache)
}

fn map_rar50_crypto_error(error: crate::crypto::rar50::Error) -> Error {
    match error {
        crate::crypto::rar50::Error::KdfCountTooLarge => Error::UnsupportedFeature {
            version: crate::version::ArchiveVersion::Rar50,
            feature: "RAR 5 KDF count",
        },
        crate::crypto::rar50::Error::BadPassword => Error::WrongPasswordOrCorruptData,
        crate::crypto::rar50::Error::UnalignedInput => {
            Error::InvalidHeader("RAR 5 AES input is not block aligned")
        }
    }
}

fn read_array_at<const N: usize>(input: &[u8], pos: &mut usize, end: usize) -> Result<[u8; N]> {
    if pos.checked_add(N).is_none_or(|next| next > end) {
        return Err(Error::TooShort);
    }
    let mut out = [0; N];
    out.copy_from_slice(&input[*pos..*pos + N]);
    *pos += N;
    Ok(out)
}

/// Walks an archive's header chain.
///
/// `arrived`, when given, is the source's contiguous arrival frontier,
/// re-read before every block header: a walk that would have to read
/// past it STOPS and hands the offset back as the third return value,
/// instead of blocking there. That is the whole of what makes a chase
/// over a volume larger than its retention budget possible - see
/// [`Archive::parse_stream_incremental`], the only caller that passes it.
#[allow(clippy::too_many_arguments)]
fn parse_archive_blocks<F, G>(
    archive_len: &dyn Fn() -> usize,
    password: Option<&[u8]>,
    key_cache: &mut Rar50KeyCache,
    mut read_block: F,
    mut read_encrypted_block: G,
    arrived: Option<&dyn Fn() -> usize>,
    tail: TailPolicy,
    truncated: &mut bool,
) -> Result<(MainHeader, Vec<Block>, Option<PendingWalk>)>
where
    F: FnMut(usize) -> Result<ParsedBlockHeader>,
    G: FnMut(usize, &Rar50Keys) -> Result<ParsedBlockHeader>,
{
    let mut pos = RAR50_SIGNATURE.len();
    let first = read_block(pos).map_err(|error| error.at_archive_offset(pos))?;
    let header_keys = if first.block.header_type == BLOCK_TYPE_ENCRYPTION {
        pos = first.next_offset;
        Some(parse_archive_encryption_header(
            &first, password, key_cache,
        )?)
    } else {
        None
    };

    let main_pos = pos;
    let main_block;
    let first = if let Some(keys) = &header_keys {
        main_block =
            read_encrypted_block(pos, keys).map_err(|error| error.at_archive_offset(pos))?;
        &main_block
    } else {
        &first
    };
    if first.block.header_type != BLOCK_TYPE_MAIN {
        return Err(Error::InvalidHeader("RAR 5 main header is missing"));
    }
    let main = parse_main_header_bytes(first).map_err(|error| error.at_archive_offset(main_pos))?;
    pos = first.next_offset;

    let mut blocks = Vec::new();
    let mut unknown = 0usize;
    let stopped = walk_archive_blocks(
        pos,
        archive_len,
        password,
        key_cache,
        header_keys.as_ref(),
        read_block,
        read_encrypted_block,
        arrived,
        &mut blocks,
        false,
        tail,
        truncated,
        &mut unknown,
    )?;
    // The key cache is the caller's; `parse_stream_impl` moves it into
    // the pending walk once this returns (Neon sweep N-UNP-20).
    let pending = stopped.map(|from| PendingWalk {
        from,
        header_keys: header_keys.map(Box::new),
        key_cache: Rar50KeyCache::default(),
        unknown,
    });
    Ok((main, blocks, pending))
}

/// The block walk behind [`parse_archive_blocks`], from `pos` (the first
/// block after the main header, or wherever an earlier walk stopped) to
/// the END record, appending to `blocks`. With `arrived` it stops short
/// at the first header the source has not delivered and returns that
/// offset; `read_first` makes it read the header at `pos` regardless, so
/// a resumed walk can be asked for one more entry without waiting for
/// the volume's tail.
#[allow(clippy::too_many_arguments)]
fn walk_archive_blocks<F, G>(
    mut pos: usize,
    // A closure rather than a figure: a streaming parse may learn the
    // archive's length mid-walk (nzbfast-local change, 21 Sep 2026; see
    // VENDORING.md).
    archive_len: &dyn Fn() -> usize,
    password: Option<&[u8]>,
    key_cache: &mut Rar50KeyCache,
    header_keys: Option<&Rar50Keys>,
    mut read_block: F,
    mut read_encrypted_block: G,
    arrived: Option<&dyn Fn() -> usize>,
    blocks: &mut Vec<Block>,
    read_first: bool,
    tail: TailPolicy,
    truncated: &mut bool,
    // Carried by `PendingWalk` across resumes (Neon sweep N-UNP-20).
    unknown: &mut usize,
) -> Result<Option<usize>>
where
    F: FnMut(usize) -> Result<ParsedBlockHeader>,
    G: FnMut(usize, &Rar50Keys) -> Result<ParsedBlockHeader>,
{
    let mut first = read_first;
    while pos < archive_len() {
        crate::admit_block(blocks.len(), *unknown)?;
        // The header at `pos` has not arrived: stop rather than block on
        // it. A file block's data area is skipped arithmetically, so the
        // next header sits a whole member's packed length ahead - on a
        // chased volume that is the rest of the volume, which is exactly
        // the wait this exists to avoid.
        if let Some(arrived) = arrived {
            if !first && pos >= arrived() {
                return Ok(Some(pos));
            }
        }
        first = false;
        let read = if let Some(keys) = header_keys {
            read_encrypted_block(pos, keys)
        } else {
            read_block(pos)
        };
        let parsed = match read {
            Ok(parsed) => parsed,
            // A header the file no longer holds in full ends a tolerant
            // walk where the bytes end, rather than failing the archive:
            // the members already enumerated are what the caller came
            // for. Only a short read is forgiven - a bad CRC or a
            // malformed field still refuses, on either policy.
            Err(error) if tail == TailPolicy::Tolerant && error.is_short_read() => {
                *truncated = true;
                return Ok(None);
            }
            Err(error) => return Err(error.at_archive_offset(pos)),
        };
        if parsed.tail_clamped {
            *truncated = true;
        }
        let next = parsed.next_offset;
        match parsed.block.header_type {
            BLOCK_TYPE_FILE => {
                let mut file = parse_file_header_bytes(&parsed)
                    .map_err(|error| error.at_archive_offset(pos))?;
                attach_file_crypto(&mut file, password, key_cache)
                    .map_err(|error| error.at_archive_offset(pos))?;
                blocks.push(Block::File(file));
            }
            BLOCK_TYPE_SERVICE => {
                let mut service = parse_file_header_bytes(&parsed)
                    .map_err(|error| error.at_archive_offset(pos))?;
                attach_service_crypto(&mut service, password, key_cache)
                    .map_err(|error| error.at_archive_offset(pos))?;
                blocks.push(Block::Service(service));
            }
            BLOCK_TYPE_ENCRYPTION => {
                return Err(Error::UnsupportedFeature {
                    version: crate::version::ArchiveVersion::Rar50,
                    feature: "RAR 5 encrypted headers",
                });
            }
            BLOCK_TYPE_END_OF_ARCHIVE => {
                // Decode the END record's own flags vint. Nothing else in
                // the parse reads the type-specific area of an END block,
                // and without it bit 0x0001 - "another volume of this set
                // follows" - is the one continuity signal a reader cannot
                // see. A malformed body leaves it `None` rather than
                // refusing the archive: the walk is over either way, and a
                // caller that cannot read the flag falls back to the
                // split-member evidence it had before.
                let mut block = parsed.block;
                block.end_flags = read_vint_at(
                    &parsed.header,
                    parsed.type_specific_range.start,
                    parsed.type_specific_range.end,
                )
                .ok()
                .map(|(flags, _)| flags);
                blocks.push(Block::End(block));
                return Ok(None);
            }
            _ => {
                *unknown += 1;
                crate::admit_block(blocks.len(), *unknown)?;
                blocks.push(Block::Unknown(parsed.block));
            }
        }
        pos = next;
    }

    // Off the end with no END record: the archive stops mid-set even
    // when the last data area happened to land exactly on the last byte,
    // which is the same truncation as a clamped range and the reference
    // reports it the same way.
    if tail == TailPolicy::Tolerant {
        *truncated = true;
    }
    Ok(None)
}

fn parse_extra_records<F>(input: &[u8], range: Range<usize>, mut handle: F) -> Result<()>
where
    F: FnMut(u64, Range<usize>) -> Result<()>,
{
    let mut pos = range.start;
    while pos < range.end {
        let record_start = pos;
        let (record_size, size_len) = read_vint_at(input, pos, range.end)?;
        pos += size_len;
        let record_payload_len =
            usize_from_u64(record_size, "RAR 5 extra record size overflows usize")?;
        let record_end = pos
            .checked_add(record_payload_len)
            .ok_or(Error::InvalidHeader(
                "RAR 5 extra record size overflows usize",
            ))?;
        if record_end > range.end {
            return Err(Error::TooShort);
        }
        let (record_type, type_len) = read_vint_at(input, pos, record_end)?;
        let data_start = pos + type_len;
        handle(record_type, data_start..record_end)?;
        if record_end <= record_start {
            return Err(Error::InvalidHeader("RAR 5 extra record does not advance"));
        }
        pos = record_end;
    }
    Ok(())
}

/// What the header walk does with a block whose declared data area runs
/// past the end of the archive.
///
/// `Strict` is the default and the only policy any caller had before
/// `ArchiveReadOptions::rar50_tolerant_tail`: the block is refused, and
/// because the refusal is attributed to that block's own header offset
/// the whole archive reads as not-RAR. `Tolerant` clamps the data range
/// to the bytes the file holds and ends the walk there. Both keep every
/// range the parse hands out inside the file, which is what the check
/// exists for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TailPolicy {
    Strict,
    Tolerant,
}

impl TailPolicy {
    fn from_options(options: &crate::ArchiveReadOptions<'_>) -> Self {
        if options.rar50_tolerant_tail {
            Self::Tolerant
        } else {
            Self::Strict
        }
    }
}

struct ParsedBlockHeader {
    block: BlockHeader,
    header: Vec<u8>,
    type_specific_range: Range<usize>,
    extra_range: Range<usize>,
    next_offset: usize,
    /// The declared data area ran past the end of the archive and
    /// `data_range` was clamped to what the file holds. Only ever true
    /// under [`TailPolicy::Tolerant`].
    tail_clamped: bool,
}

fn parse_block_header_bytes(
    input: &[u8],
    offset: usize,
    archive_len: usize,
    sfx_offset: usize,
    tail: TailPolicy,
) -> Result<ParsedBlockHeader> {
    let remaining = archive_len.checked_sub(offset).ok_or(Error::TooShort)?;
    if remaining < 5 {
        return Err(Error::TooShort);
    }
    let header_crc = read_u32(input, offset)?;
    let after_crc = offset
        .checked_add(4)
        .ok_or(Error::InvalidHeader("RAR 5 header offset overflows usize"))?;
    let (header_size, header_size_len) = read_vint_at(input, after_crc, archive_len)?;
    let header_body_len = header_body_len(header_size)?;
    let header_total = 4usize
        .checked_add(header_size_len)
        .and_then(|size| size.checked_add(header_body_len))
        .ok_or(Error::InvalidHeader("RAR 5 header size overflows usize"))?;
    if header_total > remaining {
        return Err(Error::TooShort);
    }
    let header_end = offset
        .checked_add(header_total)
        .ok_or(Error::InvalidHeader("RAR 5 header size overflows usize"))?;
    let header = input
        .get(offset..header_end)
        .ok_or(Error::TooShort)?
        .to_vec();
    parse_block_header_image(
        header,
        offset,
        archive_len,
        sfx_offset,
        header_crc,
        header_total,
        tail,
    )
}

fn parse_encrypted_block_header_bytes(
    input: &[u8],
    offset: usize,
    archive_len: usize,
    sfx_offset: usize,
    keys: &Rar50Keys,
    tail: TailPolicy,
) -> Result<ParsedBlockHeader> {
    let remaining = archive_len.checked_sub(offset).ok_or(Error::TooShort)?;
    if remaining < 32 {
        return Err(Error::TooShort);
    }
    let first = input.get(offset..offset + 32).ok_or(Error::TooShort)?;
    let mut iv = [0; 16];
    iv.copy_from_slice(&first[..16]);
    let mut first_plain = first[16..32].to_vec();
    Rar50Cipher::new(keys.key, iv)
        .decrypt_in_place(&mut first_plain)
        .map_err(map_rar50_crypto_error)?;
    let header_crc = read_u32(&first_plain, 0)?;
    let (header_size, header_size_len) = read_vint_at(&first_plain, 4, first_plain.len())?;
    let header_body_len = header_body_len(header_size)?;
    let header_total = 4usize
        .checked_add(header_size_len)
        .and_then(|size| size.checked_add(header_body_len))
        .ok_or(Error::InvalidHeader("RAR 5 header size overflows usize"))?;
    let encrypted_len = checked_align16(header_total, "RAR 5 encrypted header size overflows")?;
    let disk_header_len = 16usize
        .checked_add(encrypted_len)
        .ok_or(Error::InvalidHeader(
            "RAR 5 encrypted header size overflows",
        ))?;
    if disk_header_len > remaining {
        return Err(Error::TooShort);
    }
    let encrypted = input
        .get(offset + 16..offset + disk_header_len)
        .ok_or(Error::TooShort)?;
    let mut header = encrypted.to_vec();
    Rar50Cipher::new(keys.key, iv)
        .decrypt_in_place(&mut header)
        .map_err(map_rar50_crypto_error)?;
    header.truncate(header_total);

    parse_block_header_image(
        header,
        offset,
        archive_len,
        sfx_offset,
        header_crc,
        disk_header_len,
        tail,
    )
}

fn read_block_header_at(
    file: &mut File,
    offset: usize,
    archive_len: usize,
    sfx_offset: usize,
    tail: TailPolicy,
) -> Result<ParsedBlockHeader> {
    let remaining = archive_len.checked_sub(offset).ok_or(Error::TooShort)?;
    if remaining < 5 {
        return Err(Error::TooShort);
    }
    let prefix_len = remaining.min(14);
    let prefix = read_exact_at(file, sfx_offset + offset, prefix_len)?;
    let header_crc = read_u32(&prefix, 0)?;
    let (header_size, header_size_len) = read_vint_at(&prefix, 4, prefix.len())?;
    let header_body_len = header_body_len(header_size)?;
    let header_total = 4usize
        .checked_add(header_size_len)
        .and_then(|size| size.checked_add(header_body_len))
        .ok_or(Error::InvalidHeader("RAR 5 header size overflows usize"))?;
    if header_total > remaining {
        return Err(Error::TooShort);
    }

    let header = read_exact_at(file, sfx_offset + offset, header_total)?;
    parse_block_header_image(
        header,
        offset,
        archive_len,
        sfx_offset,
        header_crc,
        header_total,
        tail,
    )
}

fn read_encrypted_block_header_at(
    file: &mut File,
    offset: usize,
    archive_len: usize,
    sfx_offset: usize,
    keys: &Rar50Keys,
    tail: TailPolicy,
) -> Result<ParsedBlockHeader> {
    let remaining = archive_len.checked_sub(offset).ok_or(Error::TooShort)?;
    if remaining < 32 {
        return Err(Error::TooShort);
    }
    let first = read_exact_at(file, sfx_offset + offset, 32)?;
    let mut iv = [0; 16];
    iv.copy_from_slice(&first[..16]);
    let mut first_plain = first[16..32].to_vec();
    Rar50Cipher::new(keys.key, iv)
        .decrypt_in_place(&mut first_plain)
        .map_err(map_rar50_crypto_error)?;
    let header_crc = read_u32(&first_plain, 0)?;
    let (header_size, header_size_len) = read_vint_at(&first_plain, 4, first_plain.len())?;
    let header_body_len = header_body_len(header_size)?;
    let header_total = 4usize
        .checked_add(header_size_len)
        .and_then(|size| size.checked_add(header_body_len))
        .ok_or(Error::InvalidHeader("RAR 5 header size overflows usize"))?;
    let encrypted_len = checked_align16(header_total, "RAR 5 encrypted header size overflows")?;
    let disk_header_len = 16usize
        .checked_add(encrypted_len)
        .ok_or(Error::InvalidHeader(
            "RAR 5 encrypted header size overflows",
        ))?;
    if disk_header_len > remaining {
        return Err(Error::TooShort);
    }
    let encrypted = read_exact_at(file, sfx_offset + offset + 16, encrypted_len)?;
    let mut header = encrypted;
    Rar50Cipher::new(keys.key, iv)
        .decrypt_in_place(&mut header)
        .map_err(map_rar50_crypto_error)?;
    header.truncate(header_total);

    parse_block_header_image(
        header,
        offset,
        archive_len,
        sfx_offset,
        header_crc,
        disk_header_len,
        tail,
    )
}

// Source-backed twins of read_block_header_at / read_encrypted_block_header_at
// used by the streaming parse path. Reads go through ArchiveSource, so on a
// Stream source each header fetch blocks until those bytes have arrived; the
// existing memory and file paths keep their direct readers untouched.
fn read_block_header_from_source(
    source: &ArchiveSource,
    offset: usize,
    archive_len: usize,
    sfx_offset: usize,
    tail: TailPolicy,
) -> Result<ParsedBlockHeader> {
    let remaining = archive_len.checked_sub(offset).ok_or(Error::TooShort)?;
    if remaining < 5 {
        return Err(Error::TooShort);
    }
    // Byte-exact on the header-size vint, NOT a speculative 14-byte
    // prefix clamped at `archive_len`. On a stream whose length is not
    // yet known (nzbfast TODO 118.2 (b): a chased volume with an
    // untrusted `size=`) `archive_len` is unbounded, and a 14-byte read
    // over the 8-byte END block asks the source for six bytes past the
    // volume - which a frontier that cannot tell "end" from "hole"
    // parks on until the download is over. Reading the CRC and one vint
    // byte, then one byte more while the continuation bit is set, only
    // ever asks for bytes a well-formed header has; at most 14, as
    // before. (nzbfast-local change, 21 Sep 2026; see VENDORING.md.)
    let prefix_len = remaining.min(14);
    let start = sfx_offset + offset;
    let mut prefix = source.read_range(start..start + 5)?;
    while prefix.len() < prefix_len && prefix[prefix.len() - 1] & 0x80 != 0 {
        let at = start + prefix.len();
        let byte = source.read_range(at..at + 1)?;
        prefix.push(byte[0]);
    }
    let header_crc = read_u32(&prefix, 0)?;
    let (header_size, header_size_len) = read_vint_at(&prefix, 4, prefix.len())?;
    let header_body_len = header_body_len(header_size)?;
    let header_total = 4usize
        .checked_add(header_size_len)
        .and_then(|size| size.checked_add(header_body_len))
        .ok_or(Error::InvalidHeader("RAR 5 header size overflows usize"))?;
    if header_total > remaining {
        return Err(Error::TooShort);
    }

    let header = source.read_range(sfx_offset + offset..sfx_offset + offset + header_total)?;
    parse_block_header_image(
        header,
        offset,
        archive_len,
        sfx_offset,
        header_crc,
        header_total,
        tail,
    )
}

fn read_encrypted_block_header_from_source(
    source: &ArchiveSource,
    offset: usize,
    archive_len: usize,
    sfx_offset: usize,
    keys: &Rar50Keys,
    tail: TailPolicy,
) -> Result<ParsedBlockHeader> {
    let remaining = archive_len.checked_sub(offset).ok_or(Error::TooShort)?;
    if remaining < 32 {
        return Err(Error::TooShort);
    }
    let first = source.read_range(sfx_offset + offset..sfx_offset + offset + 32)?;
    let mut iv = [0; 16];
    iv.copy_from_slice(&first[..16]);
    let mut first_plain = first[16..32].to_vec();
    Rar50Cipher::new(keys.key, iv)
        .decrypt_in_place(&mut first_plain)
        .map_err(map_rar50_crypto_error)?;
    let header_crc = read_u32(&first_plain, 0)?;
    let (header_size, header_size_len) = read_vint_at(&first_plain, 4, first_plain.len())?;
    let header_body_len = header_body_len(header_size)?;
    let header_total = 4usize
        .checked_add(header_size_len)
        .and_then(|size| size.checked_add(header_body_len))
        .ok_or(Error::InvalidHeader("RAR 5 header size overflows usize"))?;
    let encrypted_len = checked_align16(header_total, "RAR 5 encrypted header size overflows")?;
    let disk_header_len = 16usize
        .checked_add(encrypted_len)
        .ok_or(Error::InvalidHeader(
            "RAR 5 encrypted header size overflows",
        ))?;
    if disk_header_len > remaining {
        return Err(Error::TooShort);
    }
    let start = sfx_offset + offset + 16;
    let mut header = source.read_range(start..start + encrypted_len)?;
    Rar50Cipher::new(keys.key, iv)
        .decrypt_in_place(&mut header)
        .map_err(map_rar50_crypto_error)?;
    header.truncate(header_total);

    parse_block_header_image(
        header,
        offset,
        archive_len,
        sfx_offset,
        header_crc,
        disk_header_len,
        tail,
    )
}

fn parse_block_header_image(
    header: Vec<u8>,
    offset: usize,
    archive_len: usize,
    sfx_offset: usize,
    header_crc: u32,
    disk_header_len: usize,
    tail: TailPolicy,
) -> Result<ParsedBlockHeader> {
    let header_total = header.len();
    let (decoded_header_size, header_size_len) = read_vint_at(&header, 4, header_total)?;
    validate_block_header_crc(&header, header_crc)?;
    let type_start = 4 + header_size_len;
    let mut reader = SliceReader::new(&header, type_start, header_total);
    let header_type = reader.read_vint()?;
    let flags = reader.read_vint()?;
    let extra_area_size = if flags & BLOCK_HAS_EXTRA_AREA != 0 {
        Some(reader.read_vint()?)
    } else {
        None
    };
    let data_size = if flags & BLOCK_HAS_DATA_AREA != 0 {
        Some(reader.read_vint()?)
    } else {
        None
    };
    let extra_len = extra_area_size
        .map(|size| usize_from_u64(size, "RAR 5 extra area size overflows usize"))
        .transpose()?
        .unwrap_or(0);
    if extra_len > header_total.saturating_sub(reader.pos) {
        return Err(Error::TooShort);
    }
    let type_specific_end = header_total - extra_len;
    let data_len = data_size
        .map(|size| usize_from_u64(size, "RAR 5 data size overflows usize"))
        .transpose()?
        .unwrap_or(0);
    let declared_next = offset
        .checked_add(disk_header_len)
        .and_then(|pos| pos.checked_add(data_len))
        .ok_or(Error::InvalidHeader("RAR 5 data size overflows usize"))?;
    // A data area running past the end of the file is a truncated
    // archive under one policy and a hostile length under the other, and
    // the bytes look identical, so the CALLER decides. Strict refuses,
    // which is every caller that has not asked otherwise; tolerant
    // clamps to the file and lets the walk end here. Neither ever hands
    // out a range the file does not hold.
    let tail_clamped = declared_next > archive_len;
    if tail_clamped && tail == TailPolicy::Strict {
        return Err(Error::TooShort);
    }
    let next_offset = declared_next.min(archive_len);
    let type_specific_start = reader.pos;
    let data_start = sfx_offset
        .checked_add(offset)
        .and_then(|pos| pos.checked_add(disk_header_len))
        .ok_or(Error::InvalidHeader("RAR 5 data offset overflows usize"))?;
    let data_end = data_start
        .checked_add(data_len)
        .ok_or(Error::InvalidHeader("RAR 5 data size overflows usize"))?;
    // The header itself was already proved to fit, so `data_start` is
    // inside the file and the clamp cannot invert the range. `data_size`
    // keeps the DECLARED length - a listing prints what the archive says
    // the member is, and the gap between the two is what
    // `BlockHeader::data_is_truncated` reads.
    let data_end = data_end
        .min(sfx_offset.saturating_add(archive_len))
        .max(data_start);

    Ok(ParsedBlockHeader {
        block: BlockHeader {
            header_crc,
            header_size: decoded_header_size,
            header_type,
            flags,
            extra_area_size,
            data_size,
            offset: sfx_offset + offset,
            header_range: (offset + type_specific_start)..(offset + type_specific_end),
            data_range: data_start..data_end,
            end_flags: None,
        },
        header,
        type_specific_range: type_specific_start..type_specific_end,
        extra_range: type_specific_end..header_total,
        next_offset,
        tail_clamped,
    })
}

fn validate_block_header_crc(header: &[u8], expected: u32) -> Result<()> {
    let actual = crc32(header.get(4..).ok_or(Error::TooShort)?);
    if actual != expected {
        return Err(Error::Crc32Mismatch { expected, actual });
    }
    Ok(())
}

struct HeaderReader<'a> {
    input: &'a [u8],
    range: Range<usize>,
    pos: usize,
}

impl<'a> HeaderReader<'a> {
    fn new(input: &'a [u8], range: Range<usize>) -> Result<Self> {
        if range.end > input.len() {
            return Err(Error::TooShort);
        }
        Ok(Self {
            input,
            pos: range.start,
            range,
        })
    }

    fn read_vint(&mut self) -> Result<u64> {
        let (value, len) = read_vint_at(self.input, self.pos, self.range.end)?;
        self.pos += len;
        Ok(value)
    }

    fn read_u32(&mut self) -> Result<u32> {
        let value = read_u32(self.input, self.pos)?;
        self.pos += 4;
        Ok(value)
    }

    fn read_byte(&mut self) -> Result<u8> {
        if self.pos >= self.range.end {
            return Err(Error::TooShort);
        }
        let value = self.input[self.pos];
        self.pos += 1;
        Ok(value)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        read_array_at::<N>(self.input, &mut self.pos, self.range.end)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(Error::InvalidHeader("RAR 5 field size overflows usize"))?;
        if end > self.range.end {
            return Err(Error::TooShort);
        }
        let bytes = &self.input[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }
}

struct SliceReader<'a> {
    input: &'a [u8],
    end: usize,
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(input: &'a [u8], pos: usize, end: usize) -> Self {
        Self { input, pos, end }
    }

    fn read_vint(&mut self) -> Result<u64> {
        let (value, len) = read_vint_at(self.input, self.pos, self.end)?;
        self.pos += len;
        Ok(value)
    }

    fn read_byte(&mut self) -> Result<u8> {
        let bytes = self.read_bytes(1)?;
        Ok(bytes[0])
    }

    fn read_u16(&mut self) -> Result<u16> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let bytes = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(Error::InvalidHeader("RAR 5 field size overflows usize"))?;
        if end > self.end {
            return Err(Error::TooShort);
        }
        let bytes = &self.input[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }
}

fn read_vint_at(input: &[u8], offset: usize, end: usize) -> Result<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for i in 0..10 {
        let pos = offset.checked_add(i).ok_or(Error::TooShort)?;
        if pos >= end {
            return Err(Error::TooShort);
        }
        let byte = *input.get(pos).ok_or(Error::TooShort)?;
        if shift == 63 && byte & 0x7e != 0 {
            return Err(Error::InvalidHeader("RAR 5 vint overflows u64"));
        }
        value = value
            .checked_add(((byte & 0x7f) as u64) << shift)
            .ok_or(Error::InvalidHeader("RAR 5 vint overflows u64"))?;
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
    }
    Err(Error::InvalidHeader("RAR 5 vint is too long"))
}

/// The largest RAR 5 block header body this reader accepts. The format
/// limits the header-size field to a three-byte vint, so no conforming
/// header body exceeds 2^21 - 1 bytes (the writer's `block_header_image`
/// refuses to produce one). The six header readers above used to check the
/// field only against the bytes remaining, and on a stream source whose
/// length is still open (nzbfast TODO 118.2 (b): `expected_len` is
/// unbounded) that bound is no bound at all, so `ArchiveSource::read_range`
/// zero-filled an attacker-chosen length before the CRC could reject it -
/// an allocation failure aborts the process. The memory and file paths were
/// bounded by the input's length, which is still far larger than any header.
/// (nzbfast-local change, 9 Nov 2026; see vendor/rars/VENDORING.md.)
pub(crate) const RAR5_MAX_HEADER_BODY: u64 = (1 << 21) - 1;

fn header_body_len(header_size: u64) -> Result<usize> {
    if header_size > RAR5_MAX_HEADER_BODY {
        return Err(Error::InvalidHeader(
            "RAR 5 header size exceeds the format's three-byte limit",
        ));
    }
    usize_from_u64(header_size, "RAR 5 header size overflows usize")
}

fn usize_from_u64(value: u64, message: &'static str) -> Result<usize> {
    usize::try_from(value).map_err(|_| Error::InvalidHeader(message))
}

fn compression_method(compression_info: u64) -> u64 {
    (compression_info >> 7) & 0x07
}

fn decode_compression_info(raw: u64) -> Result<CompressionInfo> {
    let algorithm_version = (raw & 0x3f) as u8;
    if algorithm_version > 1 {
        return Err(Error::UnsupportedFeature {
            version: crate::version::ArchiveVersion::Rar50,
            feature: "RAR 5 unknown compression algorithm version",
        });
    }

    let dictionary_power = ((raw >> 10) & 0x1f) as u8;
    let dictionary_fraction = ((raw >> 15) & 0x1f) as u8;
    let rar5_compat = raw & 0x100000 != 0;
    if algorithm_version == 0 && (dictionary_fraction != 0 || rar5_compat) {
        return Err(Error::InvalidHeader(
            "RAR 5 v0 compression info uses v1 dictionary fields",
        ));
    }
    if algorithm_version == 0 && dictionary_power > 15 {
        return Err(Error::InvalidHeader(
            "RAR 5 v0 dictionary power exceeds 4 GiB limit",
        ));
    }

    let dictionary_size = if algorithm_version == 1 {
        u64::from(dictionary_fraction + 32)
            .checked_shl(u32::from(dictionary_power) + 12)
            .ok_or(Error::InvalidHeader("RAR 5 dictionary size overflows u64"))?
    } else {
        (128 * 1024_u64)
            .checked_shl(u32::from(dictionary_power))
            .ok_or(Error::InvalidHeader("RAR 5 dictionary size overflows u64"))?
    };

    Ok(CompressionInfo {
        algorithm_version,
        solid: raw & 0x40 != 0,
        method: ((raw >> 7) & 0x07) as u8,
        dictionary_power,
        dictionary_fraction,
        rar5_compat,
        dictionary_size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// nzbfast-local, sweep 18 Nov 2026 B159: the header walk retained
    /// one `Block` per header with no bound, and an unknown 7-byte block
    /// costs hundreds of bytes of heap each. Past `MAX_UNKNOWN_BLOCKS`
    /// the parse refuses rather than enumerating them all; at the cap it
    /// still parses.
    #[test]
    fn a_volume_of_unknown_blocks_is_refused_past_the_cap() {
        fn block(body: &[u8]) -> Vec<u8> {
            let mut data = vec![u8::try_from(body.len()).unwrap()];
            data.extend_from_slice(body);
            let mut out = crc32(&data).to_le_bytes().to_vec();
            out.extend(data);
            out
        }
        let archive = |unknown: usize| {
            let mut a = b"Rar!\x1a\x07\x01\x00".to_vec();
            a.extend(block(&[1, 0, 0]));
            for _ in 0..unknown {
                a.extend(block(&[6, 0]));
            }
            a.extend(block(&[5, 0, 0]));
            a
        };
        let at_cap = Archive::parse(&archive(crate::MAX_UNKNOWN_BLOCKS));
        assert!(at_cap.is_ok(), "{:?}", at_cap.err());
        let err = Archive::parse(&archive(crate::MAX_UNKNOWN_BLOCKS + 1))
            .err()
            .expect("past the cap the parse refuses");
        assert!(err.to_string().contains("too many unknown"), "{err}");
    }

    /// A RAR 5 file-time extra record written by WinRAR: a Windows
    /// FILETIME, not Unix seconds, and the header's own mtime flag left
    /// clear beside it. Reading only the header field is what left every
    /// archive made on Windows with no modification time at all, so this
    /// pins the format that fills it.
    #[test]
    fn a_windows_filetime_record_reads_back_as_unix_seconds() {
        // 2001-09-09 01:46:40 UTC, the fixture instant, as a FILETIME.
        let filetime: u64 = (1_000_000_000 + 11_644_473_600) * 10_000_000;
        let mut record = vec![0x02]; // flags: mtime present, FILETIME format
        record.extend_from_slice(&filetime.to_le_bytes());
        let end = record.len();
        assert_eq!(
            parse_file_time_record(&record, 0..end).expect("parsed"),
            Some(1_000_000_000)
        );
    }

    /// The Unix half of the same record, which a `rar` built for Linux or
    /// macOS writes when it writes the record at all.
    #[test]
    fn a_unix_seconds_record_reads_back_unchanged() {
        let mut record = vec![0x03]; // flags: mtime present, Unix format
        record.extend_from_slice(&1_000_000_000_u32.to_le_bytes());
        let end = record.len();
        assert_eq!(
            parse_file_time_record(&record, 0..end).expect("parsed"),
            Some(1_000_000_000)
        );
    }

    /// A record carrying only the creation and access times is legal and
    /// is not an error: it simply has no modification time to give.
    #[test]
    fn a_record_without_a_modification_time_is_none_rather_than_an_error() {
        let record = vec![0x0c]; // ctime and atime present, mtime absent
        assert_eq!(parse_file_time_record(&record, 0..1).expect("parsed"), None);
    }

    /// A truncated record is refused rather than read past its end.
    #[test]
    fn a_short_time_record_is_refused() {
        let record = vec![0x02, 0x00, 0x00];
        assert!(parse_file_time_record(&record, 0..record.len()).is_err());
    }

    /// A two-member stored archive, and the byte length at which the
    /// second member's data area has begun but not ended - the shape a
    /// partially downloaded RAR has, and the one the reference `unrar`
    /// lists while this engine refused the whole file.
    fn archive_cut_inside_its_last_member() -> (Vec<u8>, usize) {
        let first = vec![b'a'; 64];
        let second = vec![b'b'; 4096];
        let entries = [
            crate::rar50::write::StoredEntry {
                name: b"first.txt",
                data: &first,
                mtime: Some(1_000_000_000),
                attributes: 0,
                host_os: 0,
            },
            crate::rar50::write::StoredEntry {
                name: b"second.bin",
                data: &second,
                mtime: Some(1_000_000_000),
                attributes: 0,
                host_os: 0,
            },
        ];
        let whole =
            crate::rar50::write::Rar50Writer::new(crate::rar50::write::WriterOptions::default())
                .stored_entries(&entries)
                .finish()
                .expect("wrote the fixture archive");
        // Half of the second member's payload: past its header, short of
        // its end, so the END record is gone with it.
        let cut = whole.len() - second.len() / 2;
        (whole[..cut].to_vec(), cut)
    }

    /// The default is unchanged, and deliberately so: the bound that
    /// refuses a data area running past the end of the file is what stops
    /// a hostile length driving a read past the end of a mapping, and the
    /// fuzz corpus exercises it.
    /// The END record's "another volume follows" flag round-trips: the
    /// writer stamps it on every volume but the last, and
    /// `next_volume_follows` reads it back.
    ///
    /// It is the only continuity a volume carries when its boundary
    /// falls BETWEEN whole members, which is what a multi-member stored
    /// set produces whenever the next file header will not fit - so a
    /// reader that cannot see this flag cannot tell such a set from a
    /// finished one. (nzbfast-local change, 16 Sep 2026; see
    /// vendor/rars/VENDORING.md.)
    #[test]
    fn end_of_archive_records_whether_another_volume_follows() {
        let a: Vec<u8> = (0..30_000u32).map(|i| i as u8).collect();
        let b: Vec<u8> = (0..30_000u32).map(|i| (i as u8) ^ 0x5a).collect();
        let entries = [
            crate::rar50::write::StoredEntry {
                name: b"a.bin",
                data: &a,
                mtime: None,
                attributes: 0,
                host_os: 0,
            },
            crate::rar50::write::StoredEntry {
                name: b"b.bin",
                data: &b,
                mtime: None,
                attributes: 0,
                host_os: 0,
            },
        ];
        let volumes = crate::rar50::write::Rar50VolumeWriter::new(
            crate::rar50::write::WriterOptions::default(),
        )
        .stored_entries(&entries)
        .max_payload_per_volume(20_000)
        .finish()
        .expect("volume set written");
        assert!(volumes.len() >= 3, "want a multi-volume set");

        for (index, bytes) in volumes.iter().enumerate() {
            let archive = Archive::parse(bytes).expect("volume parses");
            let last = index + 1 == volumes.len();
            assert_eq!(
                archive.next_volume_follows(),
                Some(!last),
                "volume {index} of {} reports the wrong continuation",
                volumes.len()
            );
        }
    }

    #[test]
    fn a_cut_archive_is_still_refused_without_the_option() {
        let (cut, _) = archive_cut_inside_its_last_member();
        let error = Archive::parse(&cut).expect_err("refused");
        assert!(
            error.is_short_read(),
            "expected a short-read refusal, got {error}"
        );
    }

    /// With the option on, the members that DID arrive are enumerated,
    /// the archive says its tail was cut, and the short member says so
    /// too. This is the whole user-visible point: a partially downloaded
    /// RAR lists what it has instead of reading as not-RAR.
    #[test]
    fn a_cut_archive_lists_its_surviving_members_under_the_option() {
        let (cut, cut_len) = archive_cut_inside_its_last_member();
        let archive = Archive::parse_with_options(
            &cut,
            crate::ArchiveReadOptions::new().with_rar50_tolerant_tail(true),
        )
        .expect("enumerated");
        assert!(archive.has_truncated_tail());
        let names: Vec<Vec<u8>> = archive.files().map(|f| f.name.clone()).collect();
        assert_eq!(names, vec![b"first.txt".to_vec(), b"second.bin".to_vec()]);
        let files: Vec<&FileHeader> = archive.files().collect();
        // The member that arrived whole is untouched, and reports itself
        // that way - a caller must be able to tell the two apart.
        assert!(!files[0].block.data_is_truncated());
        assert_eq!(files[0].unpacked_size, 64);
        // The short one keeps its DECLARED size (a listing prints what
        // the archive claims the member is) and a data range clamped to
        // the bytes the file holds.
        assert!(files[1].block.data_is_truncated());
        assert_eq!(files[1].unpacked_size, 4096);
        assert!(files[1].block.data_range.end <= cut_len);
        assert!(files[1].block.data_range.start < files[1].block.data_range.end);
        // No END record survived the cut, and none is invented.
        assert!(!archive
            .blocks
            .iter()
            .any(|block| matches!(block, Block::End(_))));
    }

    /// Every range a tolerant parse hands out lies inside the file. This
    /// is the property the strict check exists for, and keeping it is why
    /// the option is a CLAMP rather than a removal of the bound.
    #[test]
    fn a_tolerant_parse_never_hands_out_a_range_past_the_end() {
        let (cut, cut_len) = archive_cut_inside_its_last_member();
        for len in (16..cut.len()).step_by(97).chain([cut_len - 1, cut_len]) {
            let Ok(archive) = Archive::parse_with_options(
                &cut[..len],
                crate::ArchiveReadOptions::new().with_rar50_tolerant_tail(true),
            ) else {
                continue;
            };
            for block in &archive.blocks {
                let header = match block {
                    Block::File(file) | Block::Service(file) => &file.block,
                    Block::End(block) | Block::Unknown(block) => block,
                };
                assert!(
                    header.data_range.end <= len
                        && header.data_range.start <= header.data_range.end,
                    "block data range {:?} escapes a {len}-byte archive",
                    header.data_range
                );
                assert!(header.header_range.end <= len);
            }
        }
    }

    /// A cut that lands INSIDE a header, rather than inside a data area,
    /// ends the walk the same way: the members behind it are kept.
    #[test]
    fn a_cut_inside_a_header_keeps_the_members_behind_it() {
        let (cut, _) = archive_cut_inside_its_last_member();
        // The first member's data ends well before the second member's
        // header does, so a cut a few bytes into that header leaves one
        // whole member and half a header.
        let first_end = Archive::parse_with_options(
            &cut,
            crate::ArchiveReadOptions::new().with_rar50_tolerant_tail(true),
        )
        .expect("enumerated")
        .files()
        .next()
        .expect("a first member")
        .block
        .data_range
        .end;
        let archive = Archive::parse_with_options(
            &cut[..first_end + 4],
            crate::ArchiveReadOptions::new().with_rar50_tolerant_tail(true),
        )
        .expect("enumerated");
        assert!(archive.has_truncated_tail());
        assert_eq!(archive.files().count(), 1);
    }

    /// A whole, well-formed archive reads identically under both
    /// policies, and does NOT claim a truncated tail. Without this the
    /// option could be "always report truncation" and every test above
    /// would still pass.
    #[test]
    fn a_whole_archive_is_unchanged_by_the_option() {
        let data = vec![b'a'; 512];
        let entries = [crate::rar50::write::StoredEntry {
            name: b"whole.bin",
            data: &data,
            mtime: Some(1_000_000_000),
            attributes: 0,
            host_os: 0,
        }];
        let whole =
            crate::rar50::write::Rar50Writer::new(crate::rar50::write::WriterOptions::default())
                .stored_entries(&entries)
                .finish()
                .expect("wrote the fixture archive");
        let strict = Archive::parse(&whole).expect("parsed");
        let tolerant = Archive::parse_with_options(
            &whole,
            crate::ArchiveReadOptions::new().with_rar50_tolerant_tail(true),
        )
        .expect("parsed");
        assert!(!tolerant.has_truncated_tail());
        assert_eq!(strict.blocks, tolerant.blocks);
        assert!(tolerant
            .blocks
            .iter()
            .any(|block| matches!(block, Block::End(_))));
    }

    /// The parse-scoped key cache must hand back the same keys `derive` would
    /// have produced, hit on a repeated (salt, kdf count), and keep distinct
    /// salts or counts on distinct derivations.
    #[test]
    fn key_cache_matches_direct_derivation_and_discriminates_inputs() {
        let mut cache = Rar50KeyCache::default();
        let password = b"hunter2";
        let salt_a = [0x11; 16];
        let salt_b = [0x22; 16];

        let first = cache.get_or_derive(password, salt_a, 4).unwrap();
        assert_eq!(first, Rar50Keys::derive(password, salt_a, 4).unwrap());
        assert_eq!(cache.entries.len(), 1);

        // Same salt and count: served from the cache, identical keys.
        let repeat = cache.get_or_derive(password, salt_a, 4).unwrap();
        assert_eq!(repeat, first);
        assert_eq!(cache.entries.len(), 1);

        // A different salt or a different count is a different derivation.
        let other_salt = cache.get_or_derive(password, salt_b, 4).unwrap();
        assert_ne!(other_salt, first);
        let other_count = cache.get_or_derive(password, salt_a, 5).unwrap();
        assert_ne!(other_count, first);
        assert_eq!(cache.entries.len(), 3);
    }

    /// Neon sweep 19 Nov 2026 N-UNP-20: `resume_walk` built a fresh key
    /// cache and `walk_archive_blocks` a fresh unknown-block count on every
    /// resume, so an incrementally parsed (chased) volume refilled the B159
    /// and B162 budgets at every frontier advance. Both ride `PendingWalk`
    /// now: unknown blocks split across a resume are counted together.
    #[test]
    fn an_incremental_walk_counts_unknown_blocks_across_resumes() {
        fn block(body: &[u8]) -> Vec<u8> {
            let mut data = vec![u8::try_from(body.len()).unwrap()];
            data.extend_from_slice(body);
            let mut out = crc32(&data).to_le_bytes().to_vec();
            out.extend(data);
            out
        }
        let half = crate::MAX_UNKNOWN_BLOCKS / 2 + 10;
        let mut a = b"Rar!\x1a\x07\x01\x00".to_vec();
        a.extend(block(&[1, 0, 0]));
        for _ in 0..half {
            a.extend(block(&[6, 0]));
        }
        let head = a.len();
        for _ in 0..half {
            a.extend(block(&[6, 0]));
        }
        a.extend(block(&[5, 0, 0]));
        assert!(
            Archive::parse(&a).is_err(),
            "the whole volume is past the cap in one walk"
        );
        let trickle = std::sync::Arc::new(crate::source::GrowableBuffer::with_total_len(
            a.len() as u64,
        ));
        trickle.append(&a[..head]);
        let mut partial = Archive::parse_stream_incremental(
            std::sync::Arc::clone(&trickle) as _,
            a.len() as u64,
            crate::ArchiveReadOptions::default(),
        )
        .unwrap();
        assert!(partial.is_partially_enumerated());
        // The key cache rides the pending walk too: what the first walk
        // derived is still held after a resume that stops short again.
        partial
            .pending
            .as_mut()
            .unwrap()
            .key_cache
            .get_or_derive(b"pw", [3; 16], 0)
            .unwrap();
        // `enumerate_next` BLOCKS on the header at the stop, so deliver a
        // few blocks past it (each unknown block is 7 bytes), not all.
        let more = head + 7 * 16;
        trickle.append(&a[head..more]);
        partial.enumerate_next(None).unwrap();
        let pending = partial.pending.as_ref().expect("still short of the frontier");
        assert_eq!(pending.key_cache.derives, 1, "the resume dropped the key cache");
        trickle.append(&a[more..]);
        let err = partial
            .enumerate_rest(None)
            .err()
            .expect("the resumed walk refuses past the cap");
        assert!(err.to_string().contains("too many unknown"), "{err}");
    }

    /// A cache carried across a resume must not serve keys derived under
    /// another password for the same salt (N-UNP-20's carried cache).
    #[test]
    fn key_cache_does_not_serve_another_passwords_keys() {
        let mut cache = Rar50KeyCache::default();
        let first = cache.get_or_derive(b"one", [9; 16], 0).unwrap();
        let second = cache.get_or_derive(b"two", [9; 16], 0).unwrap();
        assert_eq!(cache.derives, 2);
        assert!(first.password_check_record() != second.password_check_record());
        assert!(cache.get_or_derive(b"two", [9; 16], 0).is_ok());
        assert_eq!(cache.derives, 2, "the held password is still a hit");
    }

    /// nzbfast-local, sweep 18 Nov 2026 B162: past `MAX_DISTINCT_KDF`
    /// distinct salts the cache refuses instead of deriving, while a salt
    /// it already holds is still served.
    #[test]
    fn key_cache_refuses_past_the_distinct_salt_cap() {
        let mut cache = Rar50KeyCache::default();
        let password = b"hunter2";
        for n in 0..MAX_DISTINCT_KDF {
            let mut salt = [0u8; 16];
            salt[..8].copy_from_slice(&(n as u64).to_le_bytes());
            cache.get_or_derive(password, salt, 0).unwrap();
        }
        assert_eq!(cache.derives, MAX_DISTINCT_KDF);
        let err = cache
            .get_or_derive(password, [0xff; 16], 0)
            .err()
            .expect("one more distinct salt is refused");
        assert!(err.to_string().contains("too many distinct"), "{err}");
        assert_eq!(cache.derives, MAX_DISTINCT_KDF, "no derivation past the cap");
        // A held salt is still a hit.
        assert!(cache.get_or_derive(password, [0u8; 16], 0).is_ok());
    }

    /// A8 of the 9 Nov 2026 sweep: on a stream whose length is
    /// still open, a block header's size field was checked against nothing
    /// before `read_range` zero-filled a buffer of that size. The source
    /// below reports no total and records the largest read it is asked
    /// for; a 1 GiB header size must be refused from the size field alone.
    #[test]
    fn oversized_header_size_on_open_stream_is_refused_before_reading() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        #[derive(Debug)]
        struct OpenEnded {
            bytes: Vec<u8>,
            largest_read: AtomicUsize,
        }
        impl crate::source::BlockingRangeSource for OpenEnded {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                self.largest_read.fetch_max(buf.len(), Ordering::Relaxed);
                let start = (offset as usize).min(self.bytes.len());
                let n = buf.len().min(self.bytes.len() - start);
                buf[..n].copy_from_slice(&self.bytes[start..start + n]);
                Ok(n)
            }
            fn known_len(&self) -> u64 {
                self.bytes.len() as u64
            }
            fn total_len(&self) -> Option<u64> {
                None
            }
        }
        let mut bytes = RAR50_SIGNATURE.to_vec();
        bytes.extend_from_slice(&0u32.to_le_bytes()); // CRC, never reached
        bytes.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x04]); // 1 << 30
        bytes.extend_from_slice(&[0; 32]);
        let source = std::sync::Arc::new(OpenEnded {
            bytes,
            largest_read: AtomicUsize::new(0),
        });
        // nzbfast: the largest size this HOST can address, not `u64::MAX`.
        // On a 32-bit target `u64::MAX` is refused up front by the
        // archive-size check ("overflows host address size"), which is
        // correct and is not the refusal this test is about - nightly's
        // armv7-cross went red on exactly that (10 Nov 2026). `usize::MAX`
        // is still an end nothing will reach, on every pointer width.
        let result = Archive::parse_stream(
            source.clone(),
            usize::MAX as u64,
            crate::ArchiveReadOptions::default(),
        );
        assert_eq!(
            result.err(),
            Some(Error::AtArchiveOffset {
                offset: 8,
                source: Box::new(Error::InvalidHeader(
                    "RAR 5 header size exceeds the format's three-byte limit"
                )),
            })
        );
        assert!(source.largest_read.load(Ordering::Relaxed) <= 14);
        // The memory path refuses the same field by the same rule rather
        // than by running out of input.
        assert!(header_body_len(RAR5_MAX_HEADER_BODY).is_ok());
        assert!(header_body_len(RAR5_MAX_HEADER_BODY + 1).is_err());
    }

    #[test]
    fn read_vint_at_honors_logical_end_before_decoding() {
        assert_eq!(read_vint_at(&[0x01], 0, 0), Err(Error::TooShort));
        assert_eq!(read_vint_at(&[0x81, 0x01], 0, 1), Err(Error::TooShort));
        assert_eq!(read_vint_at(&[0x81, 0x01], 0, 2).unwrap(), (129, 2));
    }

    #[test]
    fn read_vint_at_rejects_values_wider_than_u64() {
        let max = [0xff; 9].into_iter().chain([0x01]).collect::<Vec<_>>();
        assert_eq!(read_vint_at(&max, 0, max.len()).unwrap(), (u64::MAX, 10));

        let overflow = [0xff; 9].into_iter().chain([0x02]).collect::<Vec<_>>();
        assert_eq!(
            read_vint_at(&overflow, 0, overflow.len()),
            Err(Error::InvalidHeader("RAR 5 vint overflows u64"))
        );
    }

    #[test]
    fn parses_file_redirection_extra_record() {
        let input = [1, 1, 6, b't', b'a', b'r', b'g', b'e', b't'];
        let record = parse_file_redirection_record(&input, 0..input.len()).unwrap();

        assert_eq!(record.redirection_type, 1);
        assert_eq!(record.flags, 1);
        assert_eq!(record.target_name, b"target");
    }

    #[test]
    fn rejects_file_redirection_record_with_trailing_bytes() {
        let input = [1, 0, 3, b'f', b'o', b'o', 0];

        assert!(matches!(
            parse_file_redirection_record(&input, 0..input.len()),
            Err(Error::InvalidHeader(
                "RAR 5 file redirection record has trailing bytes"
            ))
        ));
    }

    #[test]
    fn file_header_name_bytes_preserve_non_utf8_names() {
        let file = FileHeader {
            block: BlockHeader {
                header_crc: 0,
                header_size: 0,
                header_type: BLOCK_TYPE_FILE,
                flags: 0,
                extra_area_size: None,
                data_size: Some(0),
                offset: 0,
                header_range: 0..0,
                data_range: 0..0,
                end_flags: None,
            },
            file_flags: 0,
            unpacked_size: 0,
            attributes: 0,
            mtime: None,
            data_crc32: None,
            compression_info: 0,
            host_os: 0,
            name: vec![0xff, b'.', b'b', b'i', b'n'],
            hash: None,
            redirection: None,
            service_data: None,
            encrypted: false,
            encryption: None,
            crypto: None,
        };

        assert_eq!(file.name_bytes(), [0xff, b'.', b'b', b'i', b'n']);
        assert_eq!(file.name_lossy(), "\u{fffd}.bin");
    }

    fn build_archive_with_optional_comment(comment: Option<&[u8]>) -> Archive {
        use crate::FeatureSet;
        let mut features = FeatureSet::store_only();
        features.archive_comment = comment.is_some();
        let entries = [crate::rar50::StoredEntry {
            name: b"payload.txt",
            data: b"payload bytes",
            mtime: None,
            attributes: 0x20,
            host_os: 3,
        }];
        let bytes = crate::rar50::Rar50Writer::new(crate::rar50::WriterOptions::new(
            crate::version::ArchiveVersion::Rar50,
            features,
        ))
        .stored_entries(&entries)
        .archive_comment(comment)
        .finish()
        .unwrap();
        Archive::parse(&bytes).unwrap()
    }

    #[test]
    fn archive_comment_returns_none_for_archive_without_a_cmt_service() {
        let archive = build_archive_with_optional_comment(None);
        assert!(archive.archive_comment().unwrap().is_none());
    }

    #[test]
    fn archive_comment_decodes_the_cmt_service_payload_text() {
        let comment_text = b"archive comment from rars unit test\n";
        let archive = build_archive_with_optional_comment(Some(comment_text));
        let comment = archive.archive_comment().unwrap();
        assert_eq!(comment.as_deref(), Some(&comment_text[..]));
    }

    #[test]
    fn archive_comment_ignores_cmt_services_attached_to_files() {
        // Service blocks that follow a File block belong to that file, not the
        // archive — archive_comment should not surface them.
        use crate::FeatureSet;
        let services = [crate::rar50::StoredServiceEntry {
            name: b"CMT",
            data: b"per-file comment",
        }];
        let entry = crate::rar50::StoredEntryWithServices {
            entry: crate::rar50::StoredEntry {
                name: b"payload.txt",
                data: b"payload bytes",
                mtime: None,
                attributes: 0x20,
                host_os: 3,
            },
            services: &services,
        };
        let mut features = FeatureSet::store_only();
        features.file_comment = true;
        let bytes = crate::rar50::Rar50Writer::new(crate::rar50::WriterOptions::new(
            crate::version::ArchiveVersion::Rar50,
            features,
        ))
        .stored_entries_with_services(std::slice::from_ref(&entry))
        .finish()
        .unwrap();
        let archive = Archive::parse(&bytes).unwrap();

        assert!(archive.archive_comment().unwrap().is_none());
    }

    /// Build a CRC-valid `.rev` with arbitrary counts, so the hostile-input
    /// test below never has to construct (or allocate) the volume set the file
    /// merely *declares*. Every slot is described as `payload.len()` bytes.
    fn forged_rev(
        data_count: u16,
        recovery_count: u16,
        recovery_number: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut body = Vec::with_capacity(11 + usize::from(data_count) * 12);
        body.push(1); // format version
        body.extend_from_slice(&data_count.to_le_bytes());
        body.extend_from_slice(&recovery_count.to_le_bytes());
        body.extend_from_slice(&recovery_number.to_le_bytes());
        body.extend_from_slice(&crc32(payload).to_le_bytes());
        for _ in 0..data_count {
            body.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
        }

        let mut out = REV5_SIGNATURE.to_vec();
        out.extend_from_slice(&[0; 4]); // header CRC, filled in below
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        let header_crc = crc32(&out[12..]);
        out[8..12].copy_from_slice(&header_crc.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Resident bytes for this process, or `None` where we cannot ask cheaply.
    /// A regression that reserves the grid instead of refusing it shows up here
    /// even on an allocator that hands back address space without aborting.
    #[cfg(unix)]
    fn resident_bytes() -> Option<u64> {
        let output = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .ok()?;
        let kib: u64 = String::from_utf8(output.stdout).ok()?.trim().parse().ok()?;
        Some(kib * 1024)
    }

    #[cfg(not(unix))]
    fn resident_bytes() -> Option<u64> {
        None
    }

    /// A REV volume declares its data-volume count in a `u16`, and the metadata
    /// table for the maximum 65,535 slots is 786,420 bytes - under the 1 MiB
    /// header cap. Reconstruction pads one payload-sized buffer per slot, so a
    /// CRC-valid 1.8 MiB file used to ask for ~64 GiB before checking whether a
    /// single recovery row could repair 65,535 missing volumes. Rust answers
    /// allocation failure with abort, and this path runs by itself once
    /// extraction fails, so that was the daemon killed by a downloaded file.
    #[test]
    fn rev5_reconstruction_refuses_a_slot_count_nothing_backs() {
        let payload = vec![0x5a; 1024 * 1024];
        // 65_535 data volumes plus even one recovery volume cannot fit the
        // GF(2^16) code word, so that shape now dies at parse time.
        assert!(
            Rev5Volume::parse(&forged_rev(65_535, 1, 65_535, &payload)).is_err(),
            "a REV set wider than the recovery field must not parse"
        );

        // The widest declaration the field admits still claims a grid no
        // whole-set reconstruction can afford.
        let rev = forged_rev(65_534, 1, 65_534, &payload);
        assert_eq!(
            65_534u64 * payload.len() as u64,
            68_717_379_584,
            "the file claims a 64 GiB grid"
        );
        assert!(
            rev.len() < 2 * 1024 * 1024,
            "but the fixture stays under 2 MiB ({} bytes)",
            rev.len()
        );

        let volume = Rev5Volume::parse(&rev).unwrap();
        assert_eq!(volume.data_volumes.len(), 65_534);
        let slots: Vec<Option<&[u8]>> = vec![None; 65_534];

        let before = resident_bytes();
        let result = repair_rev5_volumes_to(&slots, &[volume], |_, _| Ok(()));
        let after = resident_bytes();

        assert!(
            matches!(
                result,
                Err(Error::Rar5Recovery(
                    crate::recovery::rar5::Error::ReconstructionTooLarge
                ))
            ),
            "expected a bounded refusal, got {result:?}"
        );
        if let (Some(before), Some(after)) = (before, after) {
            let grew = after.saturating_sub(before);
            assert!(
                grew < 256 * 1024 * 1024,
                "refusing the grid grew RSS by {grew} bytes - it was reserved, not refused"
            );
        }
    }
}

#[cfg(test)]
mod rev_stream_tests {
    use super::*;
    use crate::crc32::crc32;
    use crate::recovery::rar5::encode_parity_shards;
    use crate::recovery::stream::MemorySource;

    /// Builds a synthetic REV set: `sizes` data volumes and `recovery_count`
    /// `.rev` volumes over them. Returns the data volumes and the `.rev`
    /// files, both as raw bytes.
    fn build_rev_set(sizes: &[usize], recovery_count: usize) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let data: Vec<Vec<u8>> = sizes
            .iter()
            .enumerate()
            .map(|(index, &len)| {
                (0..len)
                    .map(|byte| (byte * 7 + index * 29 + 11) as u8)
                    .collect()
            })
            .collect();

        // One code word: every volume padded to the longest, rounded up to
        // an even length so the GF16 symbol walk stays in bounds.
        let mut shard_len = *sizes.iter().max().unwrap();
        shard_len += shard_len & 1;
        let padded: Vec<Vec<u8>> = data
            .iter()
            .map(|volume| {
                let mut shard = vec![0u8; shard_len];
                shard[..volume.len()].copy_from_slice(volume);
                shard
            })
            .collect();
        let refs: Vec<&[u8]> = padded.iter().map(Vec::as_slice).collect();
        let parity = encode_parity_shards(&refs, recovery_count).unwrap();

        let data_count = data.len() as u16;
        let revs = (0..recovery_count)
            .map(|row| {
                let payload = &parity[row];
                let mut body = Vec::new();
                body.push(1u8); // version
                body.extend_from_slice(&data_count.to_le_bytes());
                body.extend_from_slice(&(recovery_count as u16).to_le_bytes());
                body.extend_from_slice(&(data_count as usize + row).to_le_bytes()[..2]);
                body.extend_from_slice(&crc32(payload).to_le_bytes());
                for volume in &data {
                    body.extend_from_slice(&(volume.len() as u64).to_le_bytes());
                    body.extend_from_slice(&crc32(volume).to_le_bytes());
                }

                let mut rev = Vec::new();
                rev.extend_from_slice(REV5_SIGNATURE);
                rev.extend_from_slice(&[0u8; 4]); // header crc, filled below
                rev.extend_from_slice(&(body.len() as u32).to_le_bytes());
                rev.extend_from_slice(&body);
                let header_crc = crc32(&rev[12..16 + body.len()]);
                rev[8..12].copy_from_slice(&header_crc.to_le_bytes());
                rev.extend_from_slice(payload);
                rev
            })
            .collect();
        (data, revs)
    }

    #[test]
    fn rev_metadata_is_read_without_the_payload() {
        let (data, revs) = build_rev_set(&[600, 512, 480], 2);
        let source = MemorySource(revs[0].clone());
        let volume = read_rev5_meta(&source).unwrap();

        assert_eq!(volume.meta.data_count, 3);
        assert_eq!(volume.meta.recovery_count, 2);
        assert_eq!(volume.row().unwrap(), 0);
        assert_eq!(volume.meta.data_volumes.len(), 3);
        for (slot, volume_bytes) in volume.meta.data_volumes.iter().zip(&data) {
            assert_eq!(slot.file_size, volume_bytes.len() as u64);
            assert_eq!(slot.crc32, crc32(volume_bytes));
        }
        // The payload was located, not loaded.
        assert_eq!(volume.payload.end, revs[0].len() as u64);
        assert!(verify_rev5_payload(&source, &volume).unwrap());
    }

    #[test]
    fn rev_payload_crc_rejects_a_corrupt_recovery_volume() {
        let (_, mut revs) = build_rev_set(&[600, 512, 480], 2);
        let last = revs[0].len() - 1;
        revs[0][last] ^= 0xff;
        let source = MemorySource(revs[0].clone());
        let volume = read_rev5_meta(&source).unwrap();
        assert!(!verify_rev5_payload(&source, &volume).unwrap());
    }

    #[test]
    fn streaming_rev_rebuilds_missing_volumes_byte_for_byte() {
        // Uneven sizes on purpose: REV pads every volume to the longest, and
        // the padding must never reach the rebuilt file.
        let (data, revs) = build_rev_set(&[600, 512, 480, 640], 2);
        let rev_sources: Vec<MemorySource> = revs
            .iter()
            .map(|bytes| MemorySource(bytes.clone()))
            .collect();
        let metas: Vec<Rev5VolumeRef> = rev_sources
            .iter()
            .map(|source| read_rev5_meta(source).unwrap())
            .collect();
        let slots = metas[0].meta.data_volumes.clone();

        for missing in [vec![1usize], vec![0, 3], vec![2, 3]] {
            let sources: Vec<MemorySource> = data
                .iter()
                .map(|bytes| MemorySource(bytes.clone()))
                .collect();
            let intact: Vec<Option<&dyn crate::recovery::stream::RangeSource>> = (0..data.len())
                .map(|index| {
                    if missing.contains(&index) {
                        None
                    } else {
                        Some(&sources[index] as &dyn crate::recovery::stream::RangeSource)
                    }
                })
                .collect();
            let recovery: Vec<Rev5RecoverySource<'_>> = rev_sources
                .iter()
                .zip(&metas)
                .take(missing.len())
                .map(|(source, meta)| Rev5RecoverySource {
                    row: meta.row().unwrap(),
                    source,
                    payload: meta.payload.clone(),
                })
                .collect();

            let mut rebuilt: Vec<Vec<u8>> = missing
                .iter()
                .map(|&index| vec![0u8; data[index].len()])
                .collect();
            let indices = repair_rev5_volumes_streaming(
                &slots,
                &intact,
                &recovery,
                metas[0].meta.recovery_count as usize,
                64 << 10,
                &mut |slot, offset, bytes| {
                    let start = offset as usize;
                    rebuilt[slot][start..start + bytes.len()].copy_from_slice(bytes);
                    Ok(())
                },
            )
            .unwrap();

            assert_eq!(indices, missing);
            for (slot, &index) in missing.iter().enumerate() {
                assert_eq!(rebuilt[slot], data[index], "missing set {missing:?}");
                assert_eq!(crc32(&rebuilt[slot]), slots[index].crc32);
            }
        }
    }

    /// A REV set the size real releases actually reach: a 100 GB release cut
    /// into 15 MB volumes is ~6,800 data volumes, well past
    /// MAX_RECONSTRUCTION_SHARDS. The striped planner's first cap refused
    /// the slot count outright (`ReconstructionTooLarge`), turning a repair
    /// this crate used to perform into a hard failure - the matrix only ever
    /// costs `damaged * data_count`, so the slot count alone must never be
    /// the reason a repair is refused. Volumes are tiny here so only the
    /// GEOMETRY is large; the repair math is identical.
    #[test]
    fn streaming_rev_repairs_a_set_with_thousands_of_data_volumes() {
        let sizes: Vec<usize> = (0..6_800).map(|index| 24 + (index % 3) * 2).collect();
        let (data, revs) = build_rev_set(&sizes, 2);
        let rev_sources: Vec<MemorySource> = revs
            .iter()
            .map(|bytes| MemorySource(bytes.clone()))
            .collect();
        let metas: Vec<Rev5VolumeRef> = rev_sources
            .iter()
            .map(|source| read_rev5_meta(source).unwrap())
            .collect();
        assert_eq!(metas[0].meta.data_count, 6_800);
        let slots = metas[0].meta.data_volumes.clone();

        let missing = vec![13usize, 5_431];
        let sources: Vec<MemorySource> = data
            .iter()
            .map(|bytes| MemorySource(bytes.clone()))
            .collect();
        let intact: Vec<Option<&dyn crate::recovery::stream::RangeSource>> = (0..data.len())
            .map(|index| {
                (!missing.contains(&index))
                    .then_some(&sources[index] as &dyn crate::recovery::stream::RangeSource)
            })
            .collect();
        let recovery: Vec<Rev5RecoverySource<'_>> = rev_sources
            .iter()
            .zip(&metas)
            .map(|(source, meta)| Rev5RecoverySource {
                row: meta.row().unwrap(),
                source,
                payload: meta.payload.clone(),
            })
            .collect();

        let mut rebuilt: Vec<Vec<u8>> = missing
            .iter()
            .map(|&index| vec![0u8; data[index].len()])
            .collect();
        let indices = repair_rev5_volumes_streaming(
            &slots,
            &intact,
            &recovery,
            metas[0].meta.recovery_count as usize,
            64 << 10,
            &mut |slot, offset, bytes| {
                let start = offset as usize;
                rebuilt[slot][start..start + bytes.len()].copy_from_slice(bytes);
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(indices, missing);
        for (slot, &index) in missing.iter().enumerate() {
            assert_eq!(rebuilt[slot], data[index], "volume {index} not rebuilt");
            assert_eq!(crc32(&rebuilt[slot]), slots[index].crc32);
        }
    }

    /// The hostile counterpart: headers wider than the GF(2^16) code word,
    /// or dragging a reconstruction-cap recovery count, must die at parse
    /// time - and die on the COUNT CHECK, before anything is sized from
    /// them.
    ///
    /// The instrument is the error each forged header earns, not a clock.
    /// This test carried `started.elapsed().as_millis() < 500` until
    /// 16 Sep 2026, which was reaching for "the refusal came before the
    /// sizing" and measured how busy the box was instead - and nightly's
    /// `one-process-loaded` campaign runs this suite under deliberate
    /// load. **A work counter is the right instrument where there is work
    /// to count, and here there is none to count**: this path's only
    /// allocation is the header buffer, already bounded to 1 MiB by the
    /// `header_size` check that precedes every line below, so the counter
    /// would read zero whatever the count checks did. Naming the exact
    /// refusal is the stronger assertion available: it pins WHICH check
    /// fired, so moving a refusal later - past the metadata table, past a
    /// sizing - changes the message and reds here.
    #[test]
    fn rev_parse_rejects_wire_scale_volume_counts() {
        let (_, revs) = build_rev_set(&[600, 512, 480], 2);

        // 65_535 data + 1 recovery volumes cannot fit the field.
        let mut over_field = revs[0].clone();
        forge_counts(&mut over_field, 65_535, 1, 65_535);
        assert_eq!(
            read_rev5_meta(&MemorySource(over_field)).unwrap_err(),
            Error::InvalidHeader("RAR 5 REV volume counts exceed the recovery field"),
            "the field check must be what refuses this, not a later length test"
        );

        // A recovery volume count past the reconstruction cap.
        let mut over_cap = revs[0].clone();
        forge_counts(&mut over_cap, 3, 60_000, 3);
        assert_eq!(
            read_rev5_meta(&MemorySource(over_cap)).unwrap_err(),
            Error::InvalidHeader("RAR 5 REV recovery volume count is implausibly large"),
            "the reconstruction cap must be what refuses this"
        );
    }

    /// Rewrites a built `.rev`'s count fields and re-CRCs the header, so the
    /// hostile-header tests never build the set the header merely declares.
    fn forge_counts(rev: &mut [u8], data_count: u16, recovery_count: u16, recovery_number: u16) {
        // Header body starts at 16; version byte, then the three u16s.
        rev[17..19].copy_from_slice(&data_count.to_le_bytes());
        rev[19..21].copy_from_slice(&recovery_count.to_le_bytes());
        rev[21..23].copy_from_slice(&recovery_number.to_le_bytes());
        let header_size = u32::from_le_bytes(rev[12..16].try_into().unwrap()) as usize;
        let header_crc = crc32(&rev[12..16 + header_size]);
        rev[8..12].copy_from_slice(&header_crc.to_le_bytes());
    }

    /// The 5-volume RAR5 set and its 2 recovery volumes that WinRAR itself
    /// produced (`rar rv`), in `tests/fixtures/rar50`.
    fn winrar_fixture_set() -> (Vec<Vec<u8>>, Vec<std::path::PathBuf>) {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rar50");
        let volumes = (1..=5)
            .map(|n| std::fs::read(dir.join(format!("multivol_rev.part{n}.rar"))).unwrap())
            .collect();
        let revs = (1..=2)
            .map(|n| dir.join(format!("multivol_rev.part{n}.rev")))
            .collect();
        (volumes, revs)
    }

    #[test]
    fn streaming_rev_rebuilds_real_winrar_volumes_byte_for_byte() {
        // Ground truth. Every other REV test here builds its own fixture with
        // this crate's own encoder, so a misunderstanding of the format would
        // be shared by the builder and the parser and pass unnoticed. These
        // files came out of WinRAR: if our Cauchy matrix, row numbering, shard
        // padding or symbol order disagreed with it in any way, this fails.
        let (volumes, rev_paths) = winrar_fixture_set();
        let rev_sources: Vec<crate::recovery::stream::FileSource> = rev_paths
            .iter()
            .map(|path| crate::recovery::stream::FileSource::open(path).unwrap())
            .collect();
        let metas: Vec<Rev5VolumeRef> = rev_sources
            .iter()
            .map(|source| read_rev5_meta(source).unwrap())
            .collect();

        // The metadata must describe the set WinRAR actually wrote.
        assert_eq!(metas[0].meta.data_count, 5);
        assert_eq!(metas[0].meta.recovery_count, 2);
        assert_eq!(metas[0].row().unwrap(), 0);
        assert_eq!(metas[1].row().unwrap(), 1);
        let slots = metas[0].meta.data_volumes.clone();
        for (slot, volume) in slots.iter().zip(&volumes) {
            assert_eq!(slot.file_size, volume.len() as u64);
            assert_eq!(slot.crc32, crc32(volume));
        }
        for (source, meta) in rev_sources.iter().zip(&metas) {
            assert!(verify_rev5_payload(source, meta).unwrap());
        }

        // Slot 4 is the short trailing volume (1032 bytes against a 4096-byte
        // code word), so these cases also pin that the padding WinRAR encoded
        // over never reaches the rebuilt file.
        for missing in [vec![1usize], vec![0, 4], vec![3, 4]] {
            let sources: Vec<MemorySource> =
                volumes.iter().map(|v| MemorySource(v.clone())).collect();
            let intact: Vec<Option<&dyn crate::recovery::stream::RangeSource>> = (0..volumes.len())
                .map(|index| {
                    (!missing.contains(&index))
                        .then_some(&sources[index] as &dyn crate::recovery::stream::RangeSource)
                })
                .collect();
            let recovery: Vec<Rev5RecoverySource<'_>> = rev_sources
                .iter()
                .zip(&metas)
                .take(missing.len())
                .map(|(source, meta)| Rev5RecoverySource {
                    row: meta.row().unwrap(),
                    source,
                    payload: meta.payload.clone(),
                })
                .collect();

            let mut rebuilt: Vec<Vec<u8>> = missing
                .iter()
                .map(|&i| vec![0u8; volumes[i].len()])
                .collect();
            let indices = repair_rev5_volumes_streaming(
                &slots,
                &intact,
                &recovery,
                metas[0].meta.recovery_count as usize,
                64 << 10,
                &mut |slot, offset, bytes| {
                    let start = offset as usize;
                    rebuilt[slot][start..start + bytes.len()].copy_from_slice(bytes);
                    Ok(())
                },
            )
            .unwrap();

            assert_eq!(indices, missing);
            for (slot, &index) in missing.iter().enumerate() {
                assert_eq!(
                    rebuilt[slot],
                    volumes[index],
                    "WinRAR volume {} was not rebuilt byte for byte (missing {missing:?})",
                    index + 1
                );
            }
        }
    }

    #[test]
    fn rev_metadata_of_a_multi_gigabyte_volume_is_read_from_its_header_alone() {
        // A genuine multi-gigabyte declared volume, on disk, parsed inside a
        // tiny ceiling. Only the header is ever written, and only the header
        // is ever read - which is the whole claim. The old path called
        // Rev5Volume::parse on std::fs::read of this file, so the declared
        // size IS the assertion: shrink it and a regression to reading the
        // whole volume passes unnoticed.
        //
        // The extension below is sparse on APFS and ext4 but NOT on NTFS,
        // which reserves the clusters unless the file is flagged sparse
        // first (see the fsutil call). That flag is best-effort, so budget
        // for the 8 GB landing on the Windows CI runner's temp volume for
        // real: it fits alone, it is not budget for a second test of this
        // shape. Filling that disk is os error 112 (StorageFull), which is
        // what nzbname_tests.rs once did.
        let (_, revs) = build_rev_set(&[600, 512, 480], 2);
        let header_end = {
            let source = MemorySource(revs[0].clone());
            read_rev5_meta(&source).unwrap().payload.start
        };

        let mut path = std::env::temp_dir();
        path.push(format!("rars-sparse-rev-{}", std::process::id()));
        let declared = 8u64 << 30;
        {
            let mut file = std::fs::File::create(&path).unwrap();
            // "Sparse" is a POSIX assumption. APFS and ext4 give a hole
            // away for free, but NTFS RESERVES every cluster a declared
            // length covers unless the file carries the sparse
            // attribute - so `set_len` below answered ERROR_DISK_FULL
            // (os error 112) on the Windows CI runner, where this test
            // shares a temp volume with the rest of the suite. The
            // attribute is only settable through FSCTL_SET_SPARSE, and
            // this crate forbids `unsafe_code`, so it goes via fsutil
            // rather than DeviceIoControl. Best-effort by design, and
            // silent: a filesystem or a box that refuses just keeps the
            // reserving behaviour, which is still correct wherever the
            // 8 GB is there. Must run before `set_len`, on the created
            // file.
            #[cfg(windows)]
            {
                let _ = std::process::Command::new("fsutil")
                    .args(["sparse", "setflag"])
                    .arg(&path)
                    .output();
            }
            std::io::Write::write_all(&mut file, &revs[0][..header_end as usize]).unwrap();
            // Only the header is ever written; the declared payload is a hole.
            file.set_len(declared).unwrap();
            file.sync_all().unwrap();
        }

        let source = crate::recovery::stream::FileSource::open(&path).unwrap();
        let volume = read_rev5_meta(&source).unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(volume.meta.data_count, 3);
        assert_eq!(volume.payload.start, header_end);
        assert_eq!(volume.payload.end, declared);
        assert_eq!(volume.meta.payload_size, declared - header_end);
        assert_eq!(volume.meta.data_volumes.len(), 3);
    }

    #[test]
    fn streaming_rev_refuses_more_missing_volumes_than_recovery_rows() {
        let (data, revs) = build_rev_set(&[600, 512, 480, 640], 2);
        let rev_source = MemorySource(revs[0].clone());
        let meta = read_rev5_meta(&rev_source).unwrap();
        let slots = meta.meta.data_volumes.clone();
        let sources: Vec<MemorySource> = data
            .iter()
            .map(|bytes| MemorySource(bytes.clone()))
            .collect();

        // Three gone, one equation.
        let intact: Vec<Option<&dyn crate::recovery::stream::RangeSource>> = vec![
            None,
            None,
            None,
            Some(&sources[3] as &dyn crate::recovery::stream::RangeSource),
        ];
        let recovery = vec![Rev5RecoverySource {
            row: meta.row().unwrap(),
            source: &rev_source,
            payload: meta.payload.clone(),
        }];
        let error = repair_rev5_volumes_streaming(
            &slots,
            &intact,
            &recovery,
            meta.meta.recovery_count as usize,
            64 << 10,
            &mut |_, _, _| Ok(()),
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                Error::Rar5Recovery(crate::recovery::rar5::Error::TooManyDamagedShards)
            ),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn streaming_rev_reports_a_budget_it_cannot_run_in() {
        let (data, revs) = build_rev_set(&[600, 512, 480, 640], 2);
        let rev_source = MemorySource(revs[0].clone());
        let meta = read_rev5_meta(&rev_source).unwrap();
        let slots = meta.meta.data_volumes.clone();
        let sources: Vec<MemorySource> = data
            .iter()
            .map(|bytes| MemorySource(bytes.clone()))
            .collect();
        let intact: Vec<Option<&dyn crate::recovery::stream::RangeSource>> = (0..4)
            .map(|index| {
                (index != 1).then_some(&sources[index] as &dyn crate::recovery::stream::RangeSource)
            })
            .collect();
        let recovery = vec![Rev5RecoverySource {
            row: meta.row().unwrap(),
            source: &rev_source,
            payload: meta.payload.clone(),
        }];

        // A budget under one minimum stripe is a clean refusal, never an
        // attempt that would have to be unbounded.
        let error = repair_rev5_volumes_streaming(
            &slots,
            &intact,
            &recovery,
            meta.meta.recovery_count as usize,
            16,
            &mut |_, _, _| Ok(()),
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                Error::Rar5Recovery(crate::recovery::rar5::Error::RepairTooLarge)
            ),
            "unexpected error: {error}"
        );
    }
}
