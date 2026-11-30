import Foundation

// The FFI contract, plan section 4.5, as Swift types.
//
// These shapes are the DECOUPLING POINT of the whole GUI plan: chip A
// implements them in crates/parfast-ffi, this app codes against them before
// that crate exists. Chip A may ADD a field or an enum case and never rename
// or remove one, so every enum here decodes an unknown case rather than
// throwing - a core built tomorrow must not make this app refuse to run.
//
// Units, from the plan: every string UTF-8, every path absolute, every size
// bytes, every duration milliseconds, every JSON an object at the top level.

// MARK: - Enumerations that must survive an unknown case

/// An enum that decodes an unknown wire value into `.unknown(raw)` instead of
/// throwing. The UI treats an unknown the way it treats the least surprising
/// neighbour, and the raw string stays available for the log.
public protocol LenientRawEnum: RawRepresentable, Codable, Hashable where RawValue == String {
    static var unknownFallback: Self { get }
}

extension LenientRawEnum {
    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: raw) ?? Self.unknownFallback
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(rawValue)
    }
}

public enum JobKind: String, LenientRawEnum, CaseIterable {
    case create
    case verify
    case repairSet = "repair"
    case checksumCreate = "checksum_create"
    case checksumVerify = "checksum_verify"
    /// ADDED 25 Oct 2026 (plan B1): a RAR 5 archive or volume set plus a
    /// PAR2 set over it, as one job.
    case postingSet = "posting_set"
    public static var unknownFallback: JobKind { .verify }
}

public enum JobState: String, LenientRawEnum {
    case queued, running, paused, done, failed, cancelled
    /// `interrupted` is the app's own state for a job that was running when
    /// the app quit (plan 5.5). The core never sends it.
    case interrupted
    public static var unknownFallback: JobState { .queued }

    public var isFinished: Bool {
        switch self {
        case .done, .failed, .cancelled, .interrupted: return true
        case .queued, .running, .paused: return false
        }
    }
}

public enum JobPhase: String, LenientRawEnum {
    case scanning, hashing, solving, writing, finishing
    public static var unknownFallback: JobPhase { .scanning }
}

public enum SurveyVerdict: String, LenientRawEnum {
    case verifying, complete, repairable, unrepairable, repaired, failed
    public static var unknownFallback: SurveyVerdict { .verifying }
}

public enum FileStatus: String, LenientRawEnum {
    case complete, damaged, missing, misnamed, extra, hashing, pending
    public static var unknownFallback: FileStatus { .pending }
}

public enum PostAction: String, LenientRawEnum, CaseIterable {
    case none, notify, sleep, shutdown
    public static var unknownFallback: PostAction { .none }
}

public enum PathMode: String, LenientRawEnum, CaseIterable {
    case basename, relative
    public static var unknownFallback: PathMode { .basename }
}

public enum UnicodePolicy: String, LenientRawEnum, CaseIterable {
    case auto, never, always
    public static var unknownFallback: UnicodePolicy { .auto }
}

public enum ChecksumFormat: String, LenientRawEnum, CaseIterable, Identifiable {
    public var id: String { rawValue }

    case sfv, md5, sha1, sha256
    public static var unknownFallback: ChecksumFormat { .sfv }

    public var display: String {
        switch self {
        case .sfv: return "SFV"
        case .md5: return "MD5"
        case .sha1: return "SHA-1"
        case .sha256: return "SHA-256"
        }
    }

    public var fileExtension: String { rawValue }
}

/// Block-map cell states. The numbers are the wire codes in
/// `survey.block_runs` and the indices into `T.blockPalette` - one order,
/// generated from the token file, so a palette edit cannot desynchronise
/// from the wire.
public enum BlockState: UInt8, Codable, CaseIterable {
    case pending = 0
    case present = 1
    case damaged = 2
    case missing = 3
    case misnamed = 4
    case hashing = 5
}

// MARK: - Job specifications

public struct SourceItem: Codable, Hashable, Identifiable {
    public var path: String
    public var recursive: Bool?

    public var id: String { path }

    public init(path: String, recursive: Bool? = nil) {
        self.path = path
        self.recursive = recursive
    }
}

/// `{"size":N}` or `{"count":N}` on the wire; one or the other, never both.
public enum BlockChoice: Codable, Hashable {
    case size(Int64)
    case count(Int)

    private enum Key: String, CodingKey { case size, count }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Key.self)
        if let s = try c.decodeIfPresent(Int64.self, forKey: .size) {
            self = .size(s)
        } else if let n = try c.decodeIfPresent(Int.self, forKey: .count) {
            self = .count(n)
        } else {
            throw DecodingError.dataCorruptedError(
                forKey: .size, in: c, debugDescription: "block needs size or count")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: Key.self)
        switch self {
        case .size(let s): try c.encode(s, forKey: .size)
        case .count(let n): try c.encode(n, forKey: .count)
        }
    }
}

/// `{"percent":P}`, `{"count":N}` or `{"size":B}`.
public enum RecoveryChoice: Codable, Hashable {
    case percent(Double)
    case count(Int)
    case size(Int64)

    private enum Key: String, CodingKey { case percent, count, size }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Key.self)
        if let p = try c.decodeIfPresent(Double.self, forKey: .percent) {
            self = .percent(p)
        } else if let n = try c.decodeIfPresent(Int.self, forKey: .count) {
            self = .count(n)
        } else if let b = try c.decodeIfPresent(Int64.self, forKey: .size) {
            self = .size(b)
        } else {
            throw DecodingError.dataCorruptedError(
                forKey: .percent, in: c, debugDescription: "recovery needs percent, count or size")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: Key.self)
        switch self {
        case .percent(let p): try c.encode(p, forKey: .percent)
        case .count(let n): try c.encode(n, forKey: .count)
        case .size(let b): try c.encode(b, forKey: .size)
        }
    }
}

/// The volume scheme union from 4.5. `pow2_limit`'s `limit` is either the
/// string "largest_source" or an object with `blocks` or `size`, which is why
/// this is hand-coded rather than derived.
public enum VolumeScheme: Codable, Hashable {
    case none
    case uniformFiles(Int)
    case uniformBlocksPerFile(Int)
    case uniformFileSize(Int64)
    case pow2
    case pow2LimitLargestSource
    case pow2LimitBlocks(Int)
    case pow2LimitSize(Int64)

    private enum Key: String, CodingKey {
        case scheme, files, blocks_per_file, file_size, limit
    }

    private enum LimitKey: String, CodingKey { case blocks, size }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Key.self)
        let scheme = try c.decode(String.self, forKey: .scheme)
        switch scheme {
        case "none":
            self = .none
        case "uniform":
            if let f = try c.decodeIfPresent(Int.self, forKey: .files) {
                self = .uniformFiles(f)
            } else if let b = try c.decodeIfPresent(Int.self, forKey: .blocks_per_file) {
                self = .uniformBlocksPerFile(b)
            } else if let s = try c.decodeIfPresent(Int64.self, forKey: .file_size) {
                self = .uniformFileSize(s)
            } else {
                self = .uniformFiles(1)
            }
        case "pow2":
            self = .pow2
        case "pow2_limit":
            if let s = try? c.decode(String.self, forKey: .limit), s == "largest_source" {
                self = .pow2LimitLargestSource
            } else {
                let l = try c.nestedContainer(keyedBy: LimitKey.self, forKey: .limit)
                if let b = try l.decodeIfPresent(Int.self, forKey: .blocks) {
                    self = .pow2LimitBlocks(b)
                } else {
                    self = .pow2LimitSize(try l.decode(Int64.self, forKey: .size))
                }
            }
        default:
            self = .none
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: Key.self)
        switch self {
        case .none:
            try c.encode("none", forKey: .scheme)
        case .uniformFiles(let f):
            try c.encode("uniform", forKey: .scheme); try c.encode(f, forKey: .files)
        case .uniformBlocksPerFile(let b):
            try c.encode("uniform", forKey: .scheme); try c.encode(b, forKey: .blocks_per_file)
        case .uniformFileSize(let s):
            try c.encode("uniform", forKey: .scheme); try c.encode(s, forKey: .file_size)
        case .pow2:
            try c.encode("pow2", forKey: .scheme)
        case .pow2LimitLargestSource:
            try c.encode("pow2_limit", forKey: .scheme)
            try c.encode("largest_source", forKey: .limit)
        case .pow2LimitBlocks(let b):
            try c.encode("pow2_limit", forKey: .scheme)
            var l = c.nestedContainer(keyedBy: LimitKey.self, forKey: .limit)
            try l.encode(b, forKey: .blocks)
        case .pow2LimitSize(let s):
            try c.encode("pow2_limit", forKey: .scheme)
            var l = c.nestedContainer(keyedBy: LimitKey.self, forKey: .limit)
            try l.encode(s, forKey: .size)
        }
    }

    /// Which of the four popup rows this scheme sits on, so the UI can keep
    /// the sub-panel and the popup in step without a second enum.
    public enum Family: String, CaseIterable, Hashable { case none, uniform, pow2, pow2Limit }

    public var family: Family {
        switch self {
        case .none: return .none
        case .uniformFiles, .uniformBlocksPerFile, .uniformFileSize: return .uniform
        case .pow2: return .pow2
        case .pow2LimitLargestSource, .pow2LimitBlocks, .pow2LimitSize: return .pow2Limit
        }
    }
}

public struct PerfSpec: Codable, Hashable {
    public var threads: Int?
    public var memory_mb: Int?
    public var low_priority: Bool

    public init(threads: Int? = nil, memory_mb: Int? = nil, low_priority: Bool = false) {
        self.threads = threads
        self.memory_mb = memory_mb
        self.low_priority = low_priority
    }
}

public struct CreateSpec: Codable, Hashable {
    public var sources: [SourceItem]
    public var path_mode: PathMode
    public var base_path: String?
    public var block: BlockChoice
    public var recovery: RecoveryChoice
    public var output: String
    public var volumes: VolumeScheme
    public var first_recovery_block: Int
    public var comment: String
    public var overwrite: Bool
    public var std_naming: Bool
    public var unicode: UnicodePolicy
    public var perf: PerfSpec

    public init(
        sources: [SourceItem] = [],
        path_mode: PathMode = .basename,
        base_path: String? = nil,
        block: BlockChoice = .count(2000),
        recovery: RecoveryChoice = .percent(10),
        output: String = "",
        volumes: VolumeScheme = .pow2,
        first_recovery_block: Int = 0,
        comment: String = "",
        overwrite: Bool = false,
        std_naming: Bool = false,
        unicode: UnicodePolicy = .auto,
        perf: PerfSpec = PerfSpec()
    ) {
        self.sources = sources
        self.path_mode = path_mode
        self.base_path = base_path
        self.block = block
        self.recovery = recovery
        self.output = output
        self.volumes = volumes
        self.first_recovery_block = first_recovery_block
        self.comment = comment
        self.overwrite = overwrite
        self.std_naming = std_naming
        self.unicode = unicode
        self.perf = perf
    }
}

public struct VerifyOptions: Codable, Hashable {
    public var rename_only: Bool
    public var data_skipping: Bool
    public var skip_leaway: Int
    public var fast_solver: Bool?
    public var threads: Int?

    public init(
        rename_only: Bool = false,
        data_skipping: Bool = false,
        skip_leaway: Int = 64,
        fast_solver: Bool? = nil,
        threads: Int? = nil
    ) {
        self.rename_only = rename_only
        self.data_skipping = data_skipping
        self.skip_leaway = skip_leaway
        self.fast_solver = fast_solver
        self.threads = threads
    }
}

public struct VerifySpec: Codable, Hashable {
    public var par2: String
    public var extra_dirs: [String]
    public var options: VerifyOptions

    public init(par2: String, extra_dirs: [String] = [], options: VerifyOptions = VerifyOptions()) {
        self.par2 = par2
        self.extra_dirs = extra_dirs
        self.options = options
    }
}

public struct RepairSpec: Codable, Hashable {
    public var par2: String
    public var extra_dirs: [String]
    public var options: VerifyOptions
    public var purge: Bool
    public var keep_damaged: Bool
    /// Files the user excluded from repair by the row context menu (5.2).
    public var exclude: [String]

    public init(
        par2: String,
        extra_dirs: [String] = [],
        options: VerifyOptions = VerifyOptions(),
        purge: Bool = false,
        keep_damaged: Bool = false,
        exclude: [String] = []
    ) {
        self.par2 = par2
        self.extra_dirs = extra_dirs
        self.options = options
        self.purge = purge
        self.keep_damaged = keep_damaged
        self.exclude = exclude
    }
}

public struct ChecksumCreateSpec: Codable, Hashable {
    public var sources: [SourceItem]
    public var format: ChecksumFormat
    public var output: String
    public var relative: Bool

    public init(sources: [SourceItem] = [], format: ChecksumFormat = .sfv,
                output: String = "", relative: Bool = true) {
        self.sources = sources
        self.format = format
        self.output = output
        self.relative = relative
    }
}

public struct ChecksumVerifySpec: Codable, Hashable {
    public var file: String
    public init(file: String) { self.file = file }
}

// MARK: - Posting set (plan B1, API.md `posting_set`, ADDED 25 Oct 2026)

/// How a posting set's RAR is split: `{"split":"none"}`, `{"split":"size",
/// "size":N}` (the volume FILE size, rar's `-v`) or `{"split":"count",
/// "count":N}` (about that many volumes).
public enum RarVolumes: Codable, Hashable {
    case none
    case size(Int64)
    case count(Int)

    private enum Key: String, CodingKey { case split, size, count }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Key.self)
        switch try c.decodeIfPresent(String.self, forKey: .split) ?? "none" {
        case "size": self = .size(try c.decode(Int64.self, forKey: .size))
        case "count": self = .count(try c.decode(Int.self, forKey: .count))
        default: self = .none
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: Key.self)
        switch self {
        case .none: try c.encode("none", forKey: .split)
        case .size(let n):
            try c.encode("size", forKey: .split)
            try c.encode(n, forKey: .size)
        case .count(let n):
            try c.encode("count", forKey: .split)
            try c.encode(n, forKey: .count)
        }
    }
}

/// A RAR password: a string on the way IN, and `{"withheld":true}` on every
/// way back (snapshots, the persisted queue). Its `description` never carries
/// the bytes, so a stray `print` or string interpolation cannot leak one into
/// a log.
public enum RarPassword: Codable, Hashable, CustomStringConvertible, CustomDebugStringConvertible {
    case given(String)
    case withheld

    private enum Key: String, CodingKey { case withheld }

    public init(from decoder: Decoder) throws {
        if let s = try? decoder.singleValueContainer().decode(String.self) {
            self = .given(s)
        } else {
            self = .withheld
        }
    }

    public func encode(to encoder: Encoder) throws {
        switch self {
        case .given(let s):
            var c = encoder.singleValueContainer()
            try c.encode(s)
        case .withheld:
            var c = encoder.container(keyedBy: Key.self)
            try c.encode(true, forKey: .withheld)
        }
    }

    public var description: String { "RarPassword(withheld)" }
    public var debugDescription: String { description }
}

/// The RAR half. Every default is the posting default: stored, not solid, no
/// password, no recovery record. `encrypt_headers` is only read when there is
/// a password, and is ON there by the core's own default.
public struct RarOptions: Codable, Hashable {
    public var volumes: RarVolumes
    /// 0 is store; 1 to 5 compress, fastest to smallest.
    public var compression: Int
    public var solid: Bool
    public var password: RarPassword?
    public var encrypt_headers: Bool
    public var recovery_percent: Int

    public init(volumes: RarVolumes = .none, compression: Int = 0, solid: Bool = false,
                password: RarPassword? = nil, encrypt_headers: Bool = true,
                recovery_percent: Int = 0) {
        self.volumes = volumes
        self.compression = compression
        self.solid = solid
        self.password = password
        self.encrypt_headers = encrypt_headers
        self.recovery_percent = recovery_percent
    }

    /// The route the core will take, by the rule API.md states: ONE archive,
    /// stored, no RAR recovery record is one pass; anything else is two. The
    /// screen shows this before the job and the core's `result.posting.route`
    /// after it, and the second is the one that is true.
    public var expectsOnePass: Bool {
        volumes == .none && compression == 0 && recovery_percent == 0
    }

    private enum CodingKeys: String, CodingKey {
        case volumes, compression, solid, password, encrypt_headers, recovery_percent
    }

    /// Every key is optional on the wire, with the core's serde defaults (a
    /// recorded spec carries only what was asked), so a missing one decodes to
    /// the posting default rather than refusing the whole snapshot.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        volumes = try c.decodeIfPresent(RarVolumes.self, forKey: .volumes) ?? .none
        compression = try c.decodeIfPresent(Int.self, forKey: .compression) ?? 0
        solid = try c.decodeIfPresent(Bool.self, forKey: .solid) ?? false
        password = try c.decodeIfPresent(RarPassword.self, forKey: .password)
        encrypt_headers = try c.decodeIfPresent(Bool.self, forKey: .encrypt_headers) ?? true
        recovery_percent = try c.decodeIfPresent(Int.self, forKey: .recovery_percent) ?? 0
    }
}

/// The PAR2 half. Every field left nil takes the Settings pane's Create
/// default in the core, exactly as a fresh Create pane would.
public struct PostingPar2: Codable, Hashable {
    public var block: BlockChoice?
    public var recovery: RecoveryChoice?
    public var volumes: VolumeScheme?
    public var first_recovery_block: Int
    public var comment: String
    public var std_naming: Bool?

    public init(block: BlockChoice? = nil, recovery: RecoveryChoice? = nil,
                volumes: VolumeScheme? = nil, first_recovery_block: Int = 0,
                comment: String = "", std_naming: Bool? = nil) {
        self.block = block
        self.recovery = recovery
        self.volumes = volumes
        self.first_recovery_block = first_recovery_block
        self.comment = comment
        self.std_naming = std_naming
    }

    private enum CodingKeys: String, CodingKey {
        case block, recovery, volumes, first_recovery_block, comment, std_naming
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        block = try c.decodeIfPresent(BlockChoice.self, forKey: .block)
        recovery = try c.decodeIfPresent(RecoveryChoice.self, forKey: .recovery)
        volumes = try c.decodeIfPresent(VolumeScheme.self, forKey: .volumes)
        first_recovery_block = try c.decodeIfPresent(Int.self, forKey: .first_recovery_block) ?? 0
        comment = try c.decodeIfPresent(String.self, forKey: .comment) ?? ""
        std_naming = try c.decodeIfPresent(Bool.self, forKey: .std_naming)
    }
}

public struct PostingSetSpec: Codable, Hashable {
    public var sources: [SourceItem]
    public var path_mode: PathMode
    public var base_path: String?
    public var output_dir: String
    /// One path component: `<name>.rar` or `<name>.partN.rar`, and
    /// `<name>.par2` beside it.
    public var name: String
    public var rar: RarOptions
    public var par2: PostingPar2
    public var overwrite: Bool
    public var perf: PerfSpec

    public init(sources: [SourceItem] = [], path_mode: PathMode = .basename,
                base_path: String? = nil, output_dir: String = "", name: String = "",
                rar: RarOptions = RarOptions(), par2: PostingPar2 = PostingPar2(),
                overwrite: Bool = false, perf: PerfSpec = PerfSpec()) {
        self.sources = sources
        self.path_mode = path_mode
        self.base_path = base_path
        self.output_dir = output_dir
        self.name = name
        self.rar = rar
        self.par2 = par2
        self.overwrite = overwrite
        self.perf = perf
    }

    private enum CodingKeys: String, CodingKey {
        case sources, path_mode, base_path, output_dir, name, rar, par2, overwrite, perf
    }

    /// Only `output_dir` and `name` are required (API.md); the rest take the
    /// core's defaults.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        sources = try c.decodeIfPresent([SourceItem].self, forKey: .sources) ?? []
        path_mode = try c.decodeIfPresent(PathMode.self, forKey: .path_mode) ?? .basename
        base_path = try c.decodeIfPresent(String.self, forKey: .base_path)
        output_dir = try c.decode(String.self, forKey: .output_dir)
        name = try c.decode(String.self, forKey: .name)
        rar = try c.decodeIfPresent(RarOptions.self, forKey: .rar) ?? RarOptions()
        par2 = try c.decodeIfPresent(PostingPar2.self, forKey: .par2) ?? PostingPar2()
        overwrite = try c.decodeIfPresent(Bool.self, forKey: .overwrite) ?? false
        perf = try c.decodeIfPresent(PerfSpec.self, forKey: .perf) ?? PerfSpec()
    }
}

/// `result.posting`: the route a posting set took and its two halves' files.
public struct PostingResult: Codable, Hashable {
    public enum Route: String, LenientRawEnum {
        case onePass = "one_pass"
        case twoPass = "two_pass"
        public static var unknownFallback: Route { .twoPass }
    }

    public var route: Route
    /// Why a set took two passes, in a sentence a host can show. Absent for
    /// one pass.
    public var route_reason: String?
    public var rar: [WrittenFile]
    public var par2: [WrittenFile]
    public var source_bytes: Int64
    public var source_files: Int

    public init(route: Route, route_reason: String? = nil, rar: [WrittenFile] = [],
                par2: [WrittenFile] = [], source_bytes: Int64 = 0, source_files: Int = 0) {
        self.route = route
        self.route_reason = route_reason
        self.rar = rar
        self.par2 = par2
        self.source_bytes = source_bytes
        self.source_files = source_files
    }
}

/// The tagged union `pf_job_submit` takes. Encoded exactly as 4.5 shows it:
/// a `kind` plus ONE payload key named for that kind.
public enum JobSpec: Codable, Hashable {
    case create(CreateSpec)
    case verify(VerifySpec)
    case repairSet(RepairSpec)
    case checksumCreate(ChecksumCreateSpec)
    case checksumVerify(ChecksumVerifySpec)
    case postingSet(PostingSetSpec)

    private enum Key: String, CodingKey {
        case kind, create, verify
        case repairSet = "repair"
        case checksumCreate = "checksum_create"
        case checksumVerify = "checksum_verify"
        case postingSet = "posting_set"
    }

    public var kind: JobKind {
        switch self {
        case .create: return .create
        case .verify: return .verify
        case .repairSet: return .repairSet
        case .checksumCreate: return .checksumCreate
        case .checksumVerify: return .checksumVerify
        case .postingSet: return .postingSet
        }
    }

    /// The set or output name a queue row, a progress title and a notification
    /// use, without its folder. The Windows app's `JobSpec.DisplayName()`, the
    /// same rule arm for arm, so the two hosts name a job alike. Empty when the
    /// spec names nothing.
    public var displayName: String {
        let path: String
        switch self {
        case .create(let s): path = s.output
        case .verify(let s): path = s.par2
        case .repairSet(let s): path = s.par2
        case .checksumCreate(let s): path = s.output
        case .checksumVerify(let s): path = s.file
        // A posting set's name is already one path component, not a path.
        case .postingSet(let s): return s.name
        }
        return path.isEmpty ? "" : (path as NSString).lastPathComponent
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: Key.self)
        switch try c.decode(JobKind.self, forKey: .kind) {
        case .create: self = .create(try c.decode(CreateSpec.self, forKey: .create))
        case .verify: self = .verify(try c.decode(VerifySpec.self, forKey: .verify))
        case .repairSet: self = .repairSet(try c.decode(RepairSpec.self, forKey: .repairSet))
        case .checksumCreate:
            self = .checksumCreate(try c.decode(ChecksumCreateSpec.self, forKey: .checksumCreate))
        case .checksumVerify:
            self = .checksumVerify(try c.decode(ChecksumVerifySpec.self, forKey: .checksumVerify))
        case .postingSet:
            self = .postingSet(try c.decode(PostingSetSpec.self, forKey: .postingSet))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: Key.self)
        try c.encode(kind, forKey: .kind)
        switch self {
        case .create(let s): try c.encode(s, forKey: .create)
        case .verify(let s): try c.encode(s, forKey: .verify)
        case .repairSet(let s): try c.encode(s, forKey: .repairSet)
        case .checksumCreate(let s): try c.encode(s, forKey: .checksumCreate)
        case .checksumVerify(let s): try c.encode(s, forKey: .checksumVerify)
        case .postingSet(let s): try c.encode(s, forKey: .postingSet)
        }
    }
}

// MARK: - Snapshots

public struct SurveyFile: Codable, Hashable, Identifiable {
    public var name: String
    public var size: Int64
    public var status: FileStatus
    public var blocks_ok: Int
    public var blocks_total: Int
    public var found_as: String?
    public var progress: Double?
    /// The member's 0-based position in the set: the row's identity. Two
    /// members of one set may share a FileDesc name, so `name` is not a key
    /// (Gemini 4 sweep PF-14; API.md "A file row's identity is its slot").
    /// Optional because a mock row, or a row saved before the core sent it,
    /// carries none - and then the name is all there is.
    public var slot: Int?

    public var id: String { slot.map { "#\($0)" } ?? name }

    public init(name: String, size: Int64, status: FileStatus, blocks_ok: Int,
                blocks_total: Int, found_as: String? = nil, progress: Double? = nil,
                slot: Int? = nil) {
        self.name = name
        self.size = size
        self.status = status
        self.blocks_ok = blocks_ok
        self.blocks_total = blocks_total
        self.found_as = found_as
        self.progress = progress
        self.slot = slot
    }
}

public struct Survey: Codable, Hashable {
    public var set_name: String
    public var folder: String
    public var block_size: Int64
    public var source_blocks: Int
    public var recovery_available: Int
    public var recovery_needed: Int
    public var verdict: SurveyVerdict
    public var files: [SurveyFile]
    /// ADDED by the core: the padding percentage is unreadable without them.
    public var source_bytes: Int64?
    public var source_files: Int?
    /// Run-length encoded over source blocks in set order: pairs of
    /// [state code, run length]. The block map draws this and nothing else.
    public var block_runs: [[Int]]

    public init(set_name: String, folder: String, block_size: Int64, source_blocks: Int,
                recovery_available: Int, recovery_needed: Int, verdict: SurveyVerdict,
                files: [SurveyFile], block_runs: [[Int]],
                source_bytes: Int64? = nil, source_files: Int? = nil) {
        self.set_name = set_name
        self.folder = folder
        self.block_size = block_size
        self.source_blocks = source_blocks
        self.recovery_available = recovery_available
        self.recovery_needed = recovery_needed
        self.verdict = verdict
        self.files = files
        self.block_runs = block_runs
        self.source_bytes = source_bytes
        self.source_files = source_files
    }

    /// The run-length array expanded, capped so a ten-million-block set
    /// cannot allocate the app to death. The map merges above
    /// `T.sizeBlockMergeThreshold` anyway, so the cap is never reached by a
    /// drawing path - it is here for the text summary and the tests.
    public func expandedStates(cap: Int = 2_000_000) -> [BlockState] {
        var out: [BlockState] = []
        out.reserveCapacity(min(source_blocks, cap))
        for run in block_runs where run.count == 2 {
            let state = BlockState(rawValue: UInt8(clamping: run[0])) ?? .pending
            let length = min(max(run[1], 0), cap - out.count)
            if length <= 0 { break }
            out.append(contentsOf: repeatElement(state, count: length))
        }
        return out
    }

    /// Files the set describes that are sitting under a different name.
    ///
    /// Kept as a plain accessor. It was briefly load-bearing: between
    /// 12 Sep 06:20Z and the fix later that morning the core returned
    /// `verdict: complete` alongside `exit_code: 1` on a renamed member, and
    /// the pill read "Complete - no repair needed" over a set `parfast v`
    /// said needed repairing. The workaround read THESE rows rather than
    /// re-deriving the verdict, which API.md forbids and which would have
    /// hidden the defect. The core now books a misnamed member's blocks as
    /// owed, so that state is unreachable and the workaround is gone.
    public var misnamedFiles: [SurveyFile] {
        files.filter { $0.status == .misnamed }
    }

    public func counts() -> [BlockState: Int] {
        var out: [BlockState: Int] = [:]
        for run in block_runs where run.count == 2 {
            guard let state = BlockState(rawValue: UInt8(clamping: run[0])) else { continue }
            // Saturating: a run's length is wire data, and a checked `+=` traps
            // (PF-12). The core bounds the strip; this does not trust it to.
            let (sum, overflow) = out[state, default: 0].addingReportingOverflow(max(run[1], 0))
            out[state] = overflow ? Int.max : sum
        }
        return out
    }
}

public struct WrittenFile: Codable, Hashable, Identifiable {
    public var name: String
    public var size: Int64
    public var id: String { name }
    public init(name: String, size: Int64) {
        self.name = name
        self.size = size
    }
}

public struct ChecksumResult: Codable, Hashable {
    public var ok: Int
    public var mismatch: Int
    public var missing: Int
    /// One row per entry, in the file's own order. Landed 12 Sep 2026
    /// (`7fdfcece16`) NESTED inside the checksum result, not beside it - the
    /// Windows lane guessed `result.checksum_entries` at the result level and
    /// was wrong, so the nesting is worth stating.
    ///
    /// Empty for a checksum CREATE, which has nothing to compare, and empty
    /// while a verify is still running. The screen says so rather than
    /// drawing a blank table.
    public var entries: [ChecksumEntry]?
    /// How many rows are NOT in `entries`: a verify keeps at most 10,000, every
    /// non-OK row ahead of any OK one (API.md, 18 Nov 2026). Omitted, so nil, when
    /// none were. The three counts are always over the whole manifest.
    public var entries_omitted: Int?

    public init(ok: Int, mismatch: Int, missing: Int, entries: [ChecksumEntry]? = nil,
                entries_omitted: Int? = nil) {
        self.ok = ok
        self.mismatch = mismatch
        self.missing = missing
        self.entries = entries
        self.entries_omitted = entries_omitted
    }
}

/// One row of the Checksums verify table: `parfast_session::checksum::Row`.
public struct ChecksumEntry: Codable, Hashable, Identifiable {
    public enum Status: String, LenientRawEnum {
        case ok, mismatch, missing
        /// The core has no `pending`; it is this app's own state for a row it
        /// has not been told about yet, which is every row while a verify is
        /// still running.
        case pending
        public static var unknownFallback: Status { .pending }
    }

    public var name: String
    public var expected: String
    /// What the file on disk actually came to. Empty when it is not there.
    public var actual: String
    public var status: Status
    public var id: String { name }

    public init(name: String, expected: String, actual: String = "", status: Status) {
        self.name = name
        self.expected = expected
        self.actual = actual
        self.status = status
    }
}

public struct JobResult: Codable, Hashable {
    public var repaired_files: Int?
    public var purged: Bool?
    public var written: [WrittenFile]?
    public var checksum: ChecksumResult?
    /// ADDED by the core: the exit code the equivalent `parfast` line would
    /// have returned. The CLI's dialect is the one thing a script user already
    /// knows, so hiding it makes the GUI unreproducible from a terminal.
    public var exit_code: Int?
    /// ADDED 25 Oct 2026: a posting set's route and its two halves' files.
    /// Absent for every other kind.
    public var posting: PostingResult?
    /// ADDED 17 Sep 2026 (API.md, `result.warnings`): what the job could not
    /// take in - a folder it could not read, a link it did not follow, an item
    /// that is not an ordinary file. Omitted when empty. Never an error, but a
    /// Done with these beside it is not a plain Done: on a checksum create
    /// what is left out is never checked, and the verify that reads the file
    /// back reports clean over the gap. This app decoded none of it until the
    /// 9 Nov 2026 sweep (A36), so a create that left files out read as Done.
    public var warnings: [String]?

    public init(repaired_files: Int? = nil, purged: Bool? = nil,
                written: [WrittenFile]? = nil, checksum: ChecksumResult? = nil,
                posting: PostingResult? = nil, warnings: [String]? = nil) {
        self.repaired_files = repaired_files
        self.purged = purged
        self.written = written
        self.checksum = checksum
        self.posting = posting
        self.warnings = warnings
    }

    /// The warnings, or none. The one question the views ask.
    public var leftOut: [String] { warnings ?? [] }
}

public struct CoreError: Codable, Hashable, Error {
    /// A plain String, deliberately not an enum: the core adds codes
    /// (`internal`, `not_utf8`, `output_is_a_source`, `duplicate_name` on
    /// 9 Nov 2026), and an unknown one must still decode so its `message`,
    /// which is what the user is shown, gets through.
    public var code: String
    public var message: String
    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

public struct JobSnapshot: Codable, Hashable, Identifiable {
    public var id: Int64
    public var kind: JobKind
    public var state: JobState
    public var phase: JobPhase?
    public var phase_text: String
    public var progress: Double
    public var elapsed_ms: Int64
    public var eta_ms: Int64?
    public var rate_bytes_per_s: Int64?
    public var low_priority: Bool
    public var added_at: String
    public var log_tail: [String]
    public var survey: Survey?
    public var result: JobResult?
    public var error: CoreError?
    /// ADDED by the core: the `parfast` command line equivalent to this job,
    /// for the Advanced pane's "show the equivalent command". Empty for the
    /// two checksum kinds, which have no CLI equivalent.
    public var command: String?
    /// The title the UI puts on the job: a set name, an output name, a file.
    ///
    /// The core has SENT this since 9 Nov 2026, always, possibly empty for a
    /// job restored from an old store. Before that it had no such field, so
    /// against the engine it decoded as nil and only `MockCore` filled it -
    /// the queue's Name column and every notification body were blank on a
    /// real build (sweep finding A37). The core's value wins when it is not
    /// empty; otherwise `AppModel.refresh` fills it from the spec the app
    /// submitted (`JobSpec.displayName`) or the survey's set name, so a view
    /// can keep reading this one field against an older core too.
    public var title: String?

    public init(id: Int64, kind: JobKind, state: JobState, phase: JobPhase? = nil,
                phase_text: String = "", progress: Double = 0, elapsed_ms: Int64 = 0,
                eta_ms: Int64? = nil, rate_bytes_per_s: Int64? = nil,
                low_priority: Bool = false, added_at: String = "",
                log_tail: [String] = [], survey: Survey? = nil, result: JobResult? = nil,
                error: CoreError? = nil, command: String? = nil, title: String? = nil) {
        self.id = id
        self.kind = kind
        self.state = state
        self.phase = phase
        self.phase_text = phase_text
        self.progress = progress
        self.elapsed_ms = elapsed_ms
        self.eta_ms = eta_ms
        self.rate_bytes_per_s = rate_bytes_per_s
        self.low_priority = low_priority
        self.added_at = added_at
        self.log_tail = log_tail
        self.survey = survey
        self.result = result
        self.error = error
        self.command = command
        self.title = title
    }

    /// The synthesized decoder's rules, field for field, except that the three
    /// u64 COUNTERS SATURATE at `Int64.max` instead of throwing.
    ///
    /// The core sends `elapsed_ms`, `eta_ms` and `rate_bytes_per_s` as u64, and
    /// the 18 Nov 2026 Mythos sweep (M17) showed a hostile .par2 declaring a
    /// 2^62-byte member drives the rate to u64::MAX. Swift answers a number that
    /// does not fit `Int64` with `dataCorrupted`, which failed the whole queue
    /// snapshot; `AppModel.refresh` then kept the last picture for good, with
    /// nothing said, and the persisted store brought it back on every launch.
    /// Bounding the field is the core's half (lane L5); this is the app's, as
    /// Windows' SaturatingInt64Converter is.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(Int64.self, forKey: .id)
        kind = try c.decode(JobKind.self, forKey: .kind)
        state = try c.decode(JobState.self, forKey: .state)
        phase = try c.decodeIfPresent(JobPhase.self, forKey: .phase)
        phase_text = try c.decode(String.self, forKey: .phase_text)
        progress = try c.decode(Double.self, forKey: .progress)
        // Required, as synthesized: absent or null falls through to the plain
        // decode, which throws the error the synthesized decoder would have.
        elapsed_ms = try c.decodeSaturating(forKey: .elapsed_ms) ?? c.decode(Int64.self, forKey: .elapsed_ms)
        eta_ms = try c.decodeSaturating(forKey: .eta_ms)
        rate_bytes_per_s = try c.decodeSaturating(forKey: .rate_bytes_per_s)
        low_priority = try c.decode(Bool.self, forKey: .low_priority)
        added_at = try c.decode(String.self, forKey: .added_at)
        log_tail = try c.decode([String].self, forKey: .log_tail)
        survey = try c.decodeIfPresent(Survey.self, forKey: .survey)
        result = try c.decodeIfPresent(JobResult.self, forKey: .result)
        error = try c.decodeIfPresent(CoreError.self, forKey: .error)
        command = try c.decodeIfPresent(String.self, forKey: .command)
        title = try c.decodeIfPresent(String.self, forKey: .title)
    }
}

extension KeyedDecodingContainer {
    /// An integer counter read SATURATING: anything past `Int64.max` (a u64, or
    /// a float) reads as `Int64.max`, a negative float as `Int64.min`; nil when
    /// the key is absent or null.
    func decodeSaturating(forKey key: Key) throws -> Int64? {
        guard contains(key), try !decodeNil(forKey: key) else { return nil }
        if let exact = try? decode(Int64.self, forKey: key) { return exact }
        if (try? decode(UInt64.self, forKey: key)) != nil { return .max }
        let wide = try decode(Double.self, forKey: key)
        if wide.isNaN { return 0 }
        return wide >= Double(Int64.max) ? .max : wide <= Double(Int64.min) ? .min : Int64(wide)
    }
}

public struct QueueSnapshot: Codable, Hashable {
    public var paused: Bool
    public var concurrency: Int
    public var post_action: PostAction
    /// ADDED by the core: the queue has drained and the action has not been
    /// carried out. The session REPORTS it; the HOST performs it, because
    /// sleeping a machine is a platform call and a decision a human must be
    /// able to stop. Clear it with `clearQueuePostAction()`.
    public var post_action_due: Bool
    public var jobs: [JobSnapshot]
    /// One line per job the decoder had to LEAVE OUT, for the host to say so.
    /// Not on the wire: it is what this build could not read of the wire.
    public var unreadableJobs: [String] = []

    public init(paused: Bool = false, concurrency: Int = 1,
                post_action: PostAction = .none, post_action_due: Bool = false,
                jobs: [JobSnapshot] = []) {
        self.paused = paused
        self.concurrency = concurrency
        self.post_action = post_action
        self.post_action_due = post_action_due
        self.jobs = jobs
    }

    private enum CodingKeys: String, CodingKey {
        case paused, concurrency, post_action, post_action_due, jobs
    }

    /// The queue's own fields as the synthesized decoder read them, and the
    /// jobs ONE AT A TIME: a job this build cannot decode is left out and named
    /// in `unreadableJobs`, and every other job still arrives.
    ///
    /// It was one synthesized decode of the whole document until the 18 Nov
    /// 2026 Mythos sweep (M17), so one field of one job that would not decode
    /// failed the queue, and `AppModel.refresh` froze on its last picture with
    /// nothing logged. A job is left out WHOLE rather than field by field (the
    /// Windows app drops only the field): the synthesized job decoder needs
    /// every non-optional key, so there is no partial job to show.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        paused = try c.decode(Bool.self, forKey: .paused)
        concurrency = try c.decode(Int.self, forKey: .concurrency)
        post_action = try c.decode(PostAction.self, forKey: .post_action)
        post_action_due = try c.decode(Bool.self, forKey: .post_action_due)
        var list = try c.nestedUnkeyedContainer(forKey: .jobs)
        var read: [JobSnapshot] = []
        var unreadable: [String] = []
        while !list.isAtEnd {
            let index = list.currentIndex
            do {
                read.append(try list.decode(JobSnapshot.self))
            } catch {
                // A failed decode does not move an unkeyed container on, so the
                // element is consumed explicitly or this loop would never end.
                let id = (try? list.decode(JobIdOnly.self))?.id
                unreadable.append("job \(id.map(String.init) ?? "#\(index)"): \(Self.describe(error))")
            }
        }
        jobs = read
        unreadableJobs = unreadable
    }

    /// Reads only an `id`, if there is one, and consumes the element either way.
    private struct JobIdOnly: Decodable {
        let id: Int64?
        private enum K: String, CodingKey { case id }
        init(from decoder: Decoder) throws {
            id = try? decoder.container(keyedBy: K.self).decodeIfPresent(Int64.self, forKey: .id)
        }
    }

    private static func describe(_ error: Error) -> String {
        guard let error = error as? DecodingError else { return error.localizedDescription }
        let context: DecodingError.Context
        switch error {
        case .dataCorrupted(let c), .keyNotFound(_, let c), .typeMismatch(_, let c), .valueNotFound(_, let c):
            context = c
        @unknown default:
            return error.localizedDescription
        }
        let path = context.codingPath.map { $0.intValue.map(String.init) ?? $0.stringValue }
            .joined(separator: ".")
        if case .keyNotFound(let key, _) = error {
            return "missing \(path.isEmpty ? key.stringValue : path + "." + key.stringValue)"
        }
        return "\(path): \(context.debugDescription)"
    }

    public var running: Int { jobs.filter { $0.state == .running }.count }
    public var waiting: Int { jobs.filter { $0.state == .queued || $0.state == .paused }.count }
}

// MARK: - Plan preview, capabilities, settings

public struct PreviewFile: Codable, Hashable, Identifiable {
    public var name: String
    public var size: Int64
    public var blocks: Int
    public var efficiency_pct: Double
    public var id: String { name }

    public init(name: String, size: Int64, blocks: Int, efficiency_pct: Double) {
        self.name = name
        self.size = size
        self.blocks = blocks
        self.efficiency_pct = efficiency_pct
    }

    /// Integers read SATURATING, as `JobSnapshot`'s counters are. A plan for an
    /// absurd block size or recovery can put a u64 past Int64.max on the wire,
    /// and a strict decode then fails the whole preview with dataCorrupted
    /// (19 Nov 2026 sweep, N-APP-04). The core bounds these itself now; this is
    /// the host's half, so an older core cannot take the pane down either.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        size = try c.decodeSaturating(forKey: .size) ?? c.decode(Int64.self, forKey: .size)
        blocks = Int(try c.decodeSaturating(forKey: .blocks) ?? c.decode(Int64.self, forKey: .blocks))
        efficiency_pct = try c.decode(Double.self, forKey: .efficiency_pct)
    }
}

public struct PlanPreview: Codable, Hashable {
    public var block_size: Int64
    public var block_count: Int
    public var padding_bytes: Int64
    public var padding_pct: Double
    public var efficiency_pct: Double
    public var recovery_blocks: Int
    public var recovery_percent: Double
    public var recovery_bytes: Int64
    public var total_bytes: Int64
    public var files: [PreviewFile]
    public var command: String
    public var warnings: [String]
    /// ADDED by the core, for the same reason as the survey's pair.
    public var source_bytes: Int64?
    public var source_files: Int?

    public init(block_size: Int64, block_count: Int, padding_bytes: Int64, padding_pct: Double,
                efficiency_pct: Double, recovery_blocks: Int, recovery_percent: Double,
                recovery_bytes: Int64, total_bytes: Int64, files: [PreviewFile],
                command: String, warnings: [String],
                source_bytes: Int64? = nil, source_files: Int? = nil) {
        self.block_size = block_size
        self.block_count = block_count
        self.padding_bytes = padding_bytes
        self.padding_pct = padding_pct
        self.efficiency_pct = efficiency_pct
        self.recovery_blocks = recovery_blocks
        self.recovery_percent = recovery_percent
        self.recovery_bytes = recovery_bytes
        self.total_bytes = total_bytes
        self.files = files
        self.command = command
        self.warnings = warnings
        self.source_bytes = source_bytes
        self.source_files = source_files
    }

    /// Integers read SATURATING, for the reason `PreviewFile`'s decoder gives.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func int64(_ key: CodingKeys) throws -> Int64 {
            try c.decodeSaturating(forKey: key) ?? c.decode(Int64.self, forKey: key)
        }
        block_size = try int64(.block_size)
        block_count = Int(try int64(.block_count))
        padding_bytes = try int64(.padding_bytes)
        padding_pct = try c.decode(Double.self, forKey: .padding_pct)
        efficiency_pct = try c.decode(Double.self, forKey: .efficiency_pct)
        recovery_blocks = Int(try int64(.recovery_blocks))
        recovery_percent = try c.decode(Double.self, forKey: .recovery_percent)
        recovery_bytes = try int64(.recovery_bytes)
        total_bytes = try int64(.total_bytes)
        files = try c.decode([PreviewFile].self, forKey: .files)
        command = try c.decode(String.self, forKey: .command)
        warnings = try c.decode([String].self, forKey: .warnings)
        source_bytes = try c.decodeSaturating(forKey: .source_bytes)
        source_files = try c.decodeSaturating(forKey: .source_files).map { Int($0) }
    }
}

/// What this build of the core can do. A UI HIDES any control whose
/// capability is false - that is the mechanism that lets this app ship
/// against a core whose engine switches are not all built yet (4.5).
public struct Capabilities: Codable, Hashable {
    public var version: String
    public var engine: String
    public var cpu: String
    public var kernel: String
    public var std_naming: Bool
    public var unicode_policy: Bool
    public var data_skipping: Bool
    public var fast_solver: Bool
    public var pause: Bool
    public var low_priority: Bool
    /// ADDED by the core, and TRUE in the engine since 12 Sep 2026: par2gen
    /// writes the spec's comment packet, so the Comment field is live rather
    /// than hidden. The `false` here is the MEMBERWISE default only, never a
    /// statement about today's engine, and NOT what a missing key decodes to:
    /// this type has the synthesized decoder, which ignores initialisers and
    /// throws on any absent non-optional key, so an older core that does not
    /// send it fails the whole decode and `AppModel.init` falls back to
    /// all-false capabilities (18 Nov 2026 Mythos sweep, M62). Unreachable while
    /// the app and its core ship together.
    public var comment: Bool = false
    /// ADDED by the core, TRUE since 12 Sep 2026: an explicit per-volume
    /// ceiling in blocks or bytes reaches the engine through parfast's own
    /// `--volume-blocks=N`. Against a core that answers false, only
    /// `limit: "largest_source"` is offered. Memberwise default, as above: a
    /// missing key fails the decode.
    public var volume_limit_explicit: Bool = false
    /// ADDED by the core, ALL THREE TRUE since 12 Sep 2026 - the repair half
    /// first, then the create's in `b33b56199b`. They are not per-job-kind
    /// keys; `apps/parfast/crates/parfast-ffi/API.md`'s per-kind table is what
    /// says where each control actually lands, and it is the thing to read.
    ///
    /// `pause_in_fold` is known to OVER-CLAIM for the create kind, measured
    /// rather than reasoned: the first run of the mac app against this engine
    /// took a create to Paused and it ran to completion anyway, writing the
    /// whole set, because the shipped `stripe_first` fold holds no park point
    /// at all. The finding and its CPU accounting are in
    /// the maintainer notes. The fix
    /// belongs in the engine's park sites or in the capability's honesty -
    /// NEVER in a host hard-coding the job kind again, which is the thing
    /// `ProgressSheet.canPause` had just stopped doing.
    ///
    /// Memberwise defaults, as above. A core that does not send these is an OLD
    /// core, and a host must then not promise that Cancel is instant; it gets
    /// that through the failed decode's all-false fallback, not through these.
    public var pause_in_fold: Bool = false
    public var cancel_in_fold: Bool = false
    public var progress_in_fold: Bool = false
    /// ADDED 25 Oct 2026: `{"kind":"posting_set"}` is accepted. OPTIONAL
    /// rather than defaulted, so a core that predates it decodes as nil and
    /// the posting-set pane stays hidden: that core would refuse the job.
    public var posting_set: Bool?
    /// Informational (API.md): `result.posting.route` reports what each job
    /// actually did, and nothing is gated on this.
    public var posting_one_pass: Bool?

    /// The one question the app asks of the pair above.
    public var hasPostingSet: Bool { posting_set == true }

    public init(version: String, engine: String, cpu: String, kernel: String,
                std_naming: Bool, unicode_policy: Bool, data_skipping: Bool,
                fast_solver: Bool, pause: Bool, low_priority: Bool,
                comment: Bool = false, volume_limit_explicit: Bool = false,
                pause_in_fold: Bool = false, cancel_in_fold: Bool = false,
                progress_in_fold: Bool = false,
                posting_set: Bool? = nil, posting_one_pass: Bool? = nil) {
        self.version = version
        self.engine = engine
        self.cpu = cpu
        self.kernel = kernel
        self.std_naming = std_naming
        self.unicode_policy = unicode_policy
        self.data_skipping = data_skipping
        self.fast_solver = fast_solver
        self.pause = pause
        self.low_priority = low_priority
        self.comment = comment
        self.volume_limit_explicit = volume_limit_explicit
        self.pause_in_fold = pause_in_fold
        self.cancel_in_fold = cancel_in_fold
        self.progress_in_fold = progress_in_fold
        self.posting_set = posting_set
        self.posting_one_pass = posting_one_pass
    }
}

/// Section 5.6 and `parfast_session::settings`. GROUPED, not flat: the plan
/// sketched one object and the core landed five groups plus three scalars, so
/// this follows the core. Defaults are the CORE's (`pf_settings_get` on a
/// fresh session, `CoreClient.settingsDefaults`). The initialisers here are
/// PLACEHOLDERS for the memberwise init, and they are not the core's (recovery
/// 10 against 5, among others; see `MockCore.coreDefaults`), which is why Reset
/// asks the core and never sends them (M58). Nor are they what a missing key
/// decodes to: the decoders are synthesized, so a missing non-optional key
/// throws and the whole object fails to decode (M62). The tolerance runs the
/// other way: every group is `#[serde(default)]` in the core and unknown keys
/// are ignored there, so the CORE never refuses an object this app sends.
public struct CoreSettings: Codable, Hashable {

    public enum OpenAction: String, LenientRawEnum, CaseIterable {
        case verify
        case verifyThenRepair = "verify_then_repair"
        public static var unknownFallback: OpenAction { .verify }
    }

    public enum BlockAllocation: String, LenientRawEnum, CaseIterable {
        case size, count
        public static var unknownFallback: BlockAllocation { .count }
    }

    public enum RecoveryAllocation: String, LenientRawEnum, CaseIterable {
        case percent, count, size
        public static var unknownFallback: RecoveryAllocation { .percent }
    }

    public struct General: Codable, Hashable {
        public var open_par2: OpenAction = .verify
        public var purge_after_repair = false
        /// ON by the core's default, and deliberately: the `.1` copy is the
        /// only thing between a wrong repair and a lost file.
        public var keep_damaged_copies = true
        public var notifications = true
        public var auto_close_progress = false
        public var language = "en"
        public init() {}
    }

    public struct CreateDefaults: Codable, Hashable {
        public var block_allocation: BlockAllocation = .count
        public var block_count: Int = 2000
        public var block_size: Int64 = 1_048_576
        public var recovery_allocation: RecoveryAllocation = .percent
        public var recovery_percent: Double = 10
        public var recovery_count: Int = 200
        public var recovery_size: Int64 = 104_857_600
        public var scheme = "pow2"
        public var std_naming = false
        public var unicode = "auto"
        public var overwrite = false
        public init() {}
    }

    public struct Performance: Codable, Hashable {
        public var threads: Int?
        public var memory_mb: Int?
        public var fast_solver = true
        public var low_priority = false
        /// "Remember checksums of large files" (the CLI's --digest-cache).
        /// Off: the core only uses a stored checksum after re-checking the
        /// file's contents, and only when this is on.
        public var digest_cache = false
        /// Start a second large single-file create beside a running one when
        /// the machine has room (`parfast_session::pairing`). ON, as the core
        /// has it: a queue of them finishes sooner, no single job is faster.
        public var pair_large_creates = true
        public init() {}
    }

    public struct Integration: Codable, Hashable {
        public var handle_par2 = true
        public var handle_sfv = false
        public var handle_md5 = false
        public var handle_sha256 = false
        public var shell_menu = true
        public init() {}
    }

    public struct Advanced: Codable, Hashable {
        public var show_command = true
        /// `verbose - quiet`, exactly as the two counters are seen on the
        /// command line: 0 is the reference's default, -2 is silence.
        public var log_level: Int = 0
        public var log_folder: String?
        public init() {}
    }

    public var general = General()
    public var create = CreateDefaults()
    public var performance = Performance()
    public var integration = Integration()
    public var advanced = Advanced()
    public var concurrency: Int = 1
    public var post_queue_action: PostAction = .none
    public var log_tail_lines: Int = 500

    public init() {}

    /// `self` (the core's settings as they stand NOW) with exactly the fields
    /// that differ between `old` and `new` taken from `new`, and every other
    /// field left as the core has it.
    ///
    /// WHY A FIELD DIFF AND NOT A WHOLE-STRUCT WRITE (sweep finding A30).
    /// `pf_settings_set` is a plain REPLACE (`Session::set_settings`), and two
    /// fields of this struct are changed behind the Settings pane's back:
    /// `concurrency` by the queue's stepper (`pf_queue_set_concurrency`) and
    /// `post_queue_action` by "When finished" (`pf_queue_set_post_action`),
    /// both of which write the core's settings in place. This app read the
    /// struct ONCE at launch and wrote that copy back whole on every toggle,
    /// so changing any setting put the concurrency back to its launch value
    /// and brought back a "Shut down when finished" the user had cleared, or
    /// dropped one they had set. A field-level diff also keeps two editors
    /// of the SAME group apart: the progress sheet's "Notify me" and the
    /// Settings window's purge default are both in `general`, and a
    /// group-level merge would let one window's stale copy of the other's
    /// field win.
    ///
    /// Done over the encoded JSON so a field added to the core and to this
    /// struct tomorrow is covered with no edit here. A key present in `old`
    /// and absent in `new` is an optional set back to nil, and is removed.
    ///
    /// If the diff cannot be computed the answer is `self` - the core's
    /// settings unchanged, so the edit is lost and nothing is written - and
    /// never `new`, which would be the whole stale struct this exists to stop.
    public func applyingChanges(from old: CoreSettings, to new: CoreSettings) -> CoreSettings {
        guard old != new else { return self }
        guard var base = Self.jsonObject(self),
              let before = Self.jsonObject(old),
              let after = Self.jsonObject(new) else { return self }
        Self.merge(into: &base, old: before, new: after)
        guard let data = try? JSONSerialization.data(withJSONObject: base),
              let merged = try? CoreJSON.decoder.decode(CoreSettings.self, from: data)
        else { return self }
        return merged
    }

    private static func jsonObject(_ value: CoreSettings) -> [String: Any]? {
        guard let data = try? CoreJSON.encoder.encode(value) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private static func merge(into base: inout [String: Any],
                              old: [String: Any], new: [String: Any]) {
        for key in Set(old.keys).union(new.keys) {
            let before = old[key], after = new[key]
            if let beforeGroup = before as? [String: Any],
               let afterGroup = after as? [String: Any] {
                var group = base[key] as? [String: Any] ?? [:]
                merge(into: &group, old: beforeGroup, new: afterGroup)
                base[key] = group
            } else if !same(before, after) {
                base[key] = after
            }
        }
    }

    private static func same(_ a: Any?, _ b: Any?) -> Bool {
        switch (a, b) {
        case (nil, nil): return true
        case (let a as NSObject, let b as NSObject): return a.isEqual(b)
        default: return false
        }
    }
}
