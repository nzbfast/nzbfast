import Foundation

/// The create planner the mock answers `planPreview` with.
///
/// The REAL planner is `parfast-session`'s (`crates/parfast-session/src/planner.rs`),
/// and this one exists so the Create screen has live numbers before the engine is
/// linked in - the demo, the screenshot set and every preview on a build without the
/// staticlib are drawn from here. So it is deliberately the same arithmetic, and
/// "deliberately" now means MEASURED: every number below was compared against
/// `pf_plan_preview` over real files on 12 September 2026, and the differences the
/// comparison found are written up at the site that had them.
///
/// # What that comparison found here
///
/// This file was the half that had not been swept. `source_bytes` and `source_files`
/// were never passed to `PlanPreview` at all, so they were nil - and the create
/// screen's cost bar divides by `source_bytes`, which is how the Windows lane drew a
/// two gigabyte source protected at ten per cent as ONE HUNDRED PER CENT RECOVERY.
/// The block size was DIVIDED out of a block count rather than searched for, the
/// "none" scheme merged the index and the recovery into one file the engine writes as
/// two, the volume names used a fixed three-digit width where par2cmdline measures
/// two, every size was a placeholder rather than the packets the writer writes, and
/// `maxRecoveryFiles` read 32,768 where the CLI's cap is 31.
///
/// # The flags
///
/// `crates/parfast/src/cli.rs`'s own, compared switch for switch against
/// `planner::command_args`: a line the Copy command button pastes has to build the set
/// this pane just drew. The two long options - `--volume-blocks=N` and `--std-naming` -
/// are parfast's rather than the reference's, and both are real: `pf_capabilities`
/// `volume_limit_explicit` has been true since 12 September 2026, so an explicit volume
/// ceiling is carried rather than apologised for.
public enum MockPlanner {

    public struct Source: Hashable {
        public var name: String
        public var size: Int64
        public var path: String

        public init(name: String, size: Int64, path: String) {
            self.name = name
            self.size = size
            self.path = path
        }
    }

    /// PAR2's ceiling on source blocks (`par2gen::MAX_INPUT_SLICES`). The engine
    /// ENFORCES it by raising the block size; see `legalBlockSize`.
    public static let maxSourceBlocks = 32768

    /// The CLI's cap on recovery files (`parfast::help::MAX_RECOVERY_FILES`).
    /// THIRTY-ONE. This read 32,768 until 12 September 2026 - three orders out, which
    /// made the clamp unreachable and let the Create screen's uniform-files field offer
    /// a number the engine would quietly reduce.
    public static let maxRecoveryFiles = 31

    /// The engine's redundancy when a spec names none (`help::DEFAULT_REDUNDANCY_PCT`).
    public static let defaultRedundancyPct = 5

    /// A recovery slice on disk carries a packet header of this size.
    static let slicePacketOverhead: Int64 = 68

    /// The creator packet: a 64-byte header and `"nzbfast " + version`, padded to a
    /// multiple of four - 16 bytes for every version this project can plausibly reach.
    /// The one quantity here read off the engine rather than derived.
    static let creatorPacketBytes: Int64 = 64 + 16

    public static func plan(spec: CreateSpec, sources given: [Source]) -> PlanPreview {
        // Each member under the name the create will STORE, which is what the
        // description packets are sized from - `planner::par2_members`.
        let sources = storedSources(spec: spec, sources: given)
        let totalBytes = sources.reduce(Int64(0)) { $0 + $1.size }
        var warnings: [String] = []

        // --- block size and count ---------------------------------------
        let blockSize = resolveBlockSize(spec.block, sources: sources, warnings: &warnings)
        var blockCount = sliceTotal(sources, blockSize)
        if blockCount == 0 && !sources.isEmpty { blockCount = sources.count }

        let occupied = mul(Int64(blockCount), blockSize)
        let padding = max(0, occupied - totalBytes)
        // Both percentages are of the PADDED GRID, so they are complements and sum to a
        // hundred: `pct(padding_bytes, padded)` beside `pct(source_bytes, padded)`.
        let paddingPct = occupied == 0 ? 0 : Double(padding) / Double(occupied) * 100
        let efficiency = occupied == 0 ? 0 : Double(totalBytes) / Double(occupied) * 100

        // --- recovery -----------------------------------------------------
        noteFractionalPercent(spec.recovery, warnings: &warnings)
        let settled = settleRecovery(spec, blockCount: blockCount, blockSize: blockSize,
                                     largestMember: sources.map(\.size).max() ?? 0,
                                     warnings: &warnings)
        let recoveryBlocks = settled.blocks
        let recoveryPercent = blockCount == 0 ? 0 : Double(recoveryBlocks) / Double(blockCount) * 100
        let recoveryBytes = mul(Int64(recoveryBlocks), blockSize)

        if recoveryBlocks == 0 {
            warnings.append("No recovery blocks. The set can detect damage but not repair it.")
        }
        // THE EXPONENT CEILING IS THIS MOCK'S OWN WARNING and the engine has none: a
        // create whose recovery exponents pass 65,535 is REFUSED by
        // `par2gen::check_create_inputs`, but `planner::preview` does not look, so the
        // engine's own pane can draw a set the create will then refuse. Reported rather
        // than worked around - and this no longer CLAMPS the count, because a clamp
        // makes the preview disagree with the engine about a number as well.
        if recoveryBlocks > 65535 - spec.first_recovery_block {
            warnings.append("A PAR2 set's recovery blocks are numbered up to 65,535, and this set would "
                            + "run past that. Lower the recovery or the first block number.")
        }

        // --- volume layout -------------------------------------------------
        let stem = outputStem(spec.output, sources: sources)
        // `-l` is a ceiling in BYTES - no volume larger than the largest input file -
        // and it FLOOR-divides into slices: a twenty-and-a-half block member caps a
        // volume at twenty, because a ceiling that rounds up is not a ceiling.
        let largestSource = sources.map(\.size).max() ?? 0
        // A COUNT THE CREATE WOULD REFUSE LAYS OUT THE INDEX ALONE, as the
        // engine's `layout_recovery` does: one volume entry per pow2 step of a
        // count that a huge percentage or size resolves to was millions of
        // entries built on the UI thread, and the app ran out of memory (19 Nov
        // 2026 sweep, N-APP-04).
        let refused = recoveryBlocks > maxSourceBlocks
        if refused {
            warnings.append("the create will refuse this set, so no recovery files are listed: "
                            + "\(recoveryBlocks) recovery slices exceeds the PAR2 limit of "
                            + "\(maxSourceBlocks) - lower the redundancy or raise the block size")
        }
        let layoutBlocks = refused ? 0 : recoveryBlocks
        var layout = volumeLayout(
            scheme: settled.layout,
            recoveryBlocks: layoutBlocks,
            blockSize: blockSize,
            largestSource: largestSource,
            warnings: &warnings)
        if layout.count > maxRecoveryFiles * 2 && spec.volumes.family == .uniform {
            // Unreachable through `uniformVolumeCount`, which clamps; kept as a floor
            // under a caller that builds a layout some other way.
            layout = Array(layout.prefix(maxRecoveryFiles))
        }

        // --- the files ------------------------------------------------------
        // The index is the whole critical block; a volume is its slices plus
        // `copies` repeats of that block, `copies` being the BIT LENGTH of the slice
        // count. `nzbkit::par2gen::plan_files_with_comment` is the authority and these
        // are its bytes exactly, over every fixture the parity sweep compared.
        let indexSize = criticalBlockBytes(sources, blockSize: blockSize)
        var files: [PreviewFile] = [
            PreviewFile(name: "\(stem).par2", size: indexSize, blocks: 0, efficiency_pct: 0)
        ]
        // Under `-l` with whole-size volumes the first field is as wide as the LAST
        // volume's first exponent, not one past the set (`par2gen::layout_names`, M40).
        var widthSpan = layoutBlocks
        if settled.layout == .pow2LimitLargestSource {
            let per = limitPer(largestSource, blockSize: blockSize)
            if layoutBlocks / per >= 2 { widthSpan = layoutBlocks - per }
        }
        let names = volumeNames(stem: stem, layout: layout, firstBlock: spec.first_recovery_block,
                                recovery: widthSpan, stdNaming: spec.std_naming)
        for (i, blocks) in layout.enumerated() {
            let size = volumeSize(sources, blockSize: blockSize, blocks: blocks)
            let payload = mul(Int64(blocks), blockSize)
            files.append(PreviewFile(
                name: names[i], size: size, blocks: blocks,
                efficiency_pct: size == 0 ? 0 : Double(payload) / Double(size) * 100))
        }

        let total = files.reduce(Int64(0)) { add($0, $1.size) }
        return PlanPreview(
            block_size: blockSize,
            block_count: blockCount,
            padding_bytes: padding,
            padding_pct: paddingPct,
            efficiency_pct: efficiency,
            recovery_blocks: recoveryBlocks,
            recovery_percent: recoveryPercent,
            recovery_bytes: recoveryBytes,
            total_bytes: total,
            files: files,
            command: command(spec: spec, sources: sources, blockSize: blockSize,
                             recoveryBlocks: recoveryBlocks, settled: settled),
            warnings: warnings,
            // THE TWO FIELDS API.md MARKS ADDED, AND THEY WERE NEVER SET.
            // The real planner fills both; this one took the nil default, and
            // nothing in the mac tree read either - so the omission was
            // invisible until the create cost bar arrived and made the whole
            // of its part-to-whole bar `source + total`. With `source_bytes`
            // nil that whole IS the PAR2 set, and a 2 GiB source protected at
            // ten per cent draws as ONE HUNDRED PER CENT RECOVERY,
            // confidently, on the mock-driven demo and the whole screenshot
            // set. Found by the Windows lane's own cost-bar test (chart (a) of
            // the 12 Sep 2026 prettiness review) and mirrored here.
            //
            // `padding_pct` above is NOT the Windows defect's twin and must
            // not be "fixed" to match it: this one already divides by
            // `occupied`, the PADDED GRID, which is what the engine does and
            // what makes padding and efficiency complements summing to a
            // hundred. Checked 12 Sep 2026 before this edit.
            //
            // The remaining PlanPreview fields WERE claim
            // `parfast-planpreview-field-parity`'s sweep, and it landed the
            // same day: twenty-three disagreements across the two mocks, the
            // rest of this file's rewrite, and a `PlannerParityTests` on each
            // side that compares every field against the real engine rather
            // than against a number somebody measured once.
            source_bytes: totalBytes,
            source_files: sources.count)
    }

    // MARK: - Pieces

    static func roundUpTo4(_ n: Int64) -> Int64 { max(4, (n + 3) / 4 * 4) }

    /// Saturating Int64 arithmetic. The pane's recovery field is a free number
    /// and a block size can be anything a multiple of 4, so a product here can
    /// pass Int64.max, and an unchecked one traps the app (N-APP-04). The
    /// engine saturates the same quantities.
    static func mul(_ a: Int64, _ b: Int64) -> Int64 {
        let (r, o) = a.multipliedReportingOverflow(by: b)
        return o ? ((a < 0) != (b < 0) ? .min : .max) : r
    }

    /// `a / b` rounded up, without the `a + b - 1` that overflows on a huge `b`.
    static func ceilDiv(_ a: Int64, _ b: Int64) -> Int64 {
        a / b + (a % b > 0 ? 1 : 0)
    }

    static func add(_ a: Int64, _ b: Int64) -> Int64 {
        let (r, o) = a.addingReportingOverflow(b)
        return o ? (b < 0 ? .min : .max) : r
    }

    /// A percentage as the whole number the CLI's `-r` carries: rounded,
    /// clamped to its u32, and zero for a value that is not a number. `Int(_:)`
    /// of a Double past Int.max (a typed `1e19`) traps.
    static func wholePercent(_ p: Double) -> Int {
        guard p.isFinite, p > 0 else { return 0 }
        return Int(min(p, Double(UInt32.max)).rounded())
    }

    /// Slices this grid costs: per FILE, never over the pooled total.
    static func sliceTotal(_ sources: [Source], _ blockSize: Int64) -> Int {
        guard blockSize > 0 else { return 0 }
        return sources.reduce(0) { $0 + Int(ceilDiv($1.size, blockSize)) }
    }

    /// The block size the spec resolves to (`parfast::create::block_size`).
    ///
    /// A COUNT IS A SEARCH AND NOT A DIVISION, and this file divided until
    /// 12 September 2026. A slice never spans a file boundary, so the count is the sum
    /// of per-file ceilings and the remainders do not pool: over 40,000 and 17,000 bytes
    /// at `-b64` the division gives 892, which slices into 45 + 20 = 65 - one MORE than
    /// was asked for - where the reference answers 896 and gets 45 + 19 = 64. Asking for
    /// more slices than the tool will accept is not cosmetic, because 32,768 is a hard
    /// ceiling other PAR2 tools refuse above.
    ///
    /// A count below the FILE count is unreachable at any size, and since the 18 Nov 2026
    /// Mythos sweep the engine REFUSES it (`block_count_below_files`, see `refusal`), so
    /// `plan` is not asked. Called directly, the search still lands on the payload itself
    /// - one slice per member - with a warning. The DEFAULT count, 2000, is not searched
    /// at all: it is a goal (`parfast::create::default_block_size`).
    static func resolveBlockSize(_ block: BlockChoice, sources: [Source],
                                 warnings: inout [String]) -> Int64 {
        let total = sources.reduce(Int64(0)) { $0 + $1.size }
        switch block {
        case .size(let s):
            let rounded = roundUpTo4(s)
            if rounded != s {
                warnings.append("The block size was rounded up to \(rounded) bytes, a multiple of 4.")
            }
            return legalBlockSize(sources, asked: rounded, warnings: &warnings)
        // THE DEFAULT COUNT IS A GOAL AND NOT A SEARCH (`parfast::create::default_block_size`):
        // the payload over 2000, rounded up to 4, then the slice ceiling. The engine's
        // planner sends no `-b` for exactly 2000 since the 18 Nov 2026 Mythos sweep, so the
        // create sizes it that way; only an explicit `-b` searches.
        case .count(let n) where n == defaultBlockCount:
            let goal = roundUpTo4((total + Int64(defaultBlockCount) - 1) / Int64(defaultBlockCount))
            return legalBlockSize(sources, asked: goal, warnings: &warnings)
        case .count(let n):
            let wanted = max(1, n)
            var bs = roundUpTo4(total / Int64(wanted) + (total % Int64(wanted) == 0 ? 0 : 1))
            let ceilingSize = max(total, 4)
            while bs < ceilingSize && sliceTotal(sources, bs) > wanted {
                bs += 4
            }
            if sliceTotal(sources, bs) > wanted {
                bs = roundUpTo4(total)
            }
            if wanted < sources.count {
                warnings.append("\(formatted(wanted)) blocks is fewer than the \(formatted(sources.count)) "
                                + "files in the set, and every file needs at least one block, so the set "
                                + "has \(formatted(sliceTotal(sources, bs))).")
            }
            return legalBlockSize(sources, asked: bs, warnings: &warnings)
        }
    }

    /// Raises a slice size until the set fits `maxSourceBlocks`, and says so
    /// (`parfast::create::legal_block_size`).
    ///
    /// THE ENGINE ENFORCES THE CEILING; this file only warned about it and kept the
    /// illegal size, so the pane drew a block size and a count the create would never
    /// use. The raise is to a MULTIPLE of what was asked for rather than to the first
    /// size that fits: Usenet loses whole articles, and a block size that is an exact
    /// multiple of the article size never lets an article straddle two blocks.
    static func legalBlockSize(_ sources: [Source], asked: Int64,
                               warnings: inout [String]) -> Int64 {
        guard asked > 0, sliceTotal(sources, asked) > maxSourceBlocks else { return asked }
        let total = sources.reduce(Int64(0)) { $0 + $1.size }
        var mult: Int64 = 2
        while asked * mult <= max(total, 4) {
            let candidate = asked * mult
            if sliceTotal(sources, candidate) <= maxSourceBlocks {
                warnings.append("A block size of \(formatted64(asked)) would put the set over the spec's "
                                + "\(formatted(maxSourceBlocks)) input slices, so "
                                + "\(formatted64(candidate)) is used.")
                return candidate
            }
            mult += 1
        }
        var bs = max(asked, roundUpTo4(total / Int64(maxSourceBlocks)))
        while bs < max(total, 4) && sliceTotal(sources, bs) > maxSourceBlocks {
            bs += 4
        }
        warnings.append("A block size of \(formatted64(asked)) would put the set over the spec's "
                        + "\(formatted(maxSourceBlocks)) input slices, so \(formatted64(bs)) is used.")
        return bs
    }

    /// The reference's default block count (`parfast::help::DEFAULT_BLOCK_COUNT`). A count
    /// of exactly this is "the default" to the engine, and is never spelt as `-b`.
    public static let defaultBlockCount = 2000

    /// `-r` is an INTEGER percent in the reference's dialect, so a fractional ask is
    /// rounded and said out loud rather than quietly taken as something else.
    static func noteFractionalPercent(_ recovery: RecoveryChoice, warnings: inout [String]) {
        guard case .percent(let p) = recovery else { return }
        let whole = max(0, p).rounded()
        if abs(whole - max(0, p)) > .ulpOfOne {
            warnings.append("The reference takes whole percents, so \(trim(p))% was taken as "
                            + "\(trim(whole))%. Use a recovery block count for finer control.")
        }
    }

    /// How many recovery slices the spec asks for (`parfast::create::recovery_blocks_for`).
    ///
    /// A PERCENTAGE is round-to-nearest with a FLOOR OF ONE BLOCK - measured against
    /// par2cmdline-turbo 1.5.0 over 32 blocks, `-r49 -r50 -r51` all give 16 and `-r52`
    /// gives 17. A SIZE is priced by the reference's accounting (`targetBytesBlocks`),
    /// which needs the recovery FILE count, so it takes the settled `-n` and, under
    /// `-l`, the largest member.
    static func resolveRecoveryBlocks(_ recovery: RecoveryChoice, blockCount: Int,
                                      blockSize: Int64, files: Int? = nil,
                                      limitLargest: Int64? = nil) -> Int {
        switch recovery {
        case .percent(let p):
            return percentBlocks(blockCount, wholePercent(p))
        case .count(let n):
            return max(0, n)
        case .size(let b):
            // A ZERO-BYTE target is no recovery, `-c0` (the engine's planner, 18 Nov 2026):
            // priced by the reference's accounting it would buy ONE block.
            guard b > 0 else { return 0 }
            return targetBytesBlocks(b, sourceBlocks: blockCount, blockSize: blockSize,
                                     files: files, limitLargest: limitLargest)
        }
    }

    /// A byte target's recovery block count by the reference's accounting
    /// (`parfast::create::target_bytes_blocks`).
    ///
    /// IT WAS A CEILING DIVISION, `(bytes + block - 1) / block`, until the 18 Nov 2026
    /// Mythos sweep, which the engine had stopped being: par2cmdline charges every
    /// recovery FILE the critical packets it repeats, 21 bytes a source block, and every
    /// recovery block its 70-byte packet past the block itself, and rounds DOWN. So
    /// 100 MiB + 1 byte over a 1,000-block set at a 1 MiB block buys 99 blocks, not 101
    /// (the engine was checked against par2cmdline 1.3.0: 100 MiB at -s1048576 -rm10 is
    /// 9 blocks in 4 files both ways). The file count follows the block count, so the
    /// blocks are first estimated at 15 files, the files that estimate would split into
    /// are counted, and the target is priced again over that count. An overhead larger
    /// than the target answers ONE block, as the reference does.
    public static func targetBytesBlocks(_ target: Int64, sourceBlocks: Int, blockSize: Int64,
                                         files: Int?, limitLargest: Int64?) -> Int {
        guard blockSize > 0 else { return 0 }
        let perFile = Int64(sourceBlocks) * 21
        let packet = add(blockSize, 70)
        func fit(_ files: Int64) -> Int64 {
            let overhead = mul(files, perFile)
            return overhead > target ? 1 : (target - overhead) / packet
        }
        let n = files.map(Int64.init)
            ?? referenceFileCount(fit(15), blockSize: blockSize, limitLargest: limitLargest)
        return Int(min(Int64(Int.max), fit(n)))
    }

    /// The reference's recovery-file count for a block count, as its byte-target pricing
    /// uses it (`parfast::create::reference_file_count`): the bit length of the count,
    /// or, under `-l`, whole files of the largest member's block count with the remainder
    /// split exponentially.
    static func referenceFileCount(_ blocks: Int64, blockSize: Int64, limitLargest: Int64?) -> Int64 {
        func bitLength(_ n: Int64) -> Int64 { n <= 0 ? 0 : Int64(64 - n.leadingZeroBitCount) }
        guard blocks > 0 else { return 0 }
        if let largest = limitLargest, blockSize > 0 {
            let per = max(1, ceilDiv(largest, blockSize))
            let whole = max(0, blocks / per - 1)
            return whole + bitLength(blocks - whole * per)
        }
        return bitLength(blocks)
    }

    /// What the recovery comes to once the volume scheme has had its say, and the `-n`
    /// the create is handed for it.
    public struct SettledRecovery: Hashable {
        /// The recovery block count the create writes.
        public var blocks: Int
        /// The `-n` on the line, or nil for none.
        public var files: Int?
        /// True when the line carries `-u` alone.
        public var bareUniform: Bool
        /// The scheme the layout follows.
        public var layout: VolumeScheme
    }

    /// The planner's whole recovery resolution, in its order (`planner::options_for`
    /// into `apply_scheme` and `settle_target_files`, then `preview`'s final pricing).
    ///
    /// The scheme is resolved against a FIRST pricing that knows neither the volume count
    /// nor `-l`, exactly as the engine does: `-n1` for scheme none unless that comes to
    /// nothing, a uniform count clamped to the CLI's 31 and then to the recovery block
    /// count (the create refuses more files than blocks). A byte target then LOWERS a
    /// uniform count until it buys at least that many blocks, because each file repeats
    /// the critical packets out of the same size, and drops `-n` altogether when even one
    /// file buys none. Only then is the recovery priced for real.
    public static func settleRecovery(_ spec: CreateSpec, blockCount: Int, blockSize: Int64,
                                      largestMember: Int64,
                                      warnings: inout [String]) -> SettledRecovery {
        let first = resolveRecoveryBlocks(spec.recovery, blockCount: blockCount, blockSize: blockSize)
        var files: Int?
        var bareUniform = false
        let perBlock = add(blockSize, slicePacketOverhead)
        var named: Int64?
        switch spec.volumes {
        case .none where first > 0:
            files = 1
        case .uniformFiles(let f): named = Int64(f)
        case .uniformBlocksPerFile(let b):
            named = (Int64(first) + Int64(max(1, b)) - 1) / Int64(max(1, b))
        case .uniformFileSize(let s):
            let per = max(1, s / max(1, perBlock))
            named = (Int64(first) + per - 1) / per
        default: break
        }
        if let asked = named {
            if asked <= 0 || first == 0 {
                bareUniform = true
            } else {
                var n = min(max(1, asked), Int64(maxRecoveryFiles))
                if n > Int64(first) {
                    warnings.append("\(formatted(Int(n))) recovery files were asked for and the set has "
                                    + "\(formatted(first)) recovery block(s), so it gets "
                                    + "\(formatted(first)) file(s) of one block each.")
                    n = Int64(first)
                }
                files = Int(n)
            }
        }
        let limit: Int64? = spec.volumes == .pow2LimitLargestSource ? largestMember : nil

        if case .size(let target) = spec.recovery, target > 0, let asked = files {
            func buys(_ n: Int) -> Int {
                resolveRecoveryBlocks(spec.recovery, blockCount: blockCount, blockSize: blockSize,
                                      files: n, limitLargest: limit)
            }
            var n = asked
            while n > 1 && n > buys(n) { n -= 1 }
            let blocks = buys(n)
            if blocks == 0 {
                files = nil
            } else {
                if n != asked {
                    warnings.append("\(formatted(asked)) recovery files were asked for, and each one repeats "
                                    + "the set's critical packets out of the recovery size, which leaves room "
                                    + "for fewer blocks than files; \(formatted(n)) file(s) holding "
                                    + "\(formatted(blocks)) recovery block(s) is the most that size carries.")
                }
                files = n
            }
        }

        let blocks = resolveRecoveryBlocks(spec.recovery, blockCount: blockCount, blockSize: blockSize,
                                           files: files, limitLargest: limit)
        let layout: VolumeScheme
        switch spec.volumes {
        case .uniformFiles, .uniformBlocksPerFile, .uniformFileSize:
            layout = files.map { .uniformFiles($0) } ?? (bareUniform ? spec.volumes : .pow2)
        default:
            layout = spec.volumes
        }
        return SettledRecovery(blocks: blocks, files: files, bareUniform: bareUniform, layout: layout)
    }

    /// The two block settings the engine's planner REFUSES rather than draws, because the
    /// create would refuse them (`planner::options_for`): a block size that is not a
    /// positive multiple of 4 (`bad_block_size`), and an explicit block count below the
    /// non-empty member count (`block_count_below_files`). The default count, 2000, is a
    /// goal and never a `-b`, so it is not refused however many files there are.
    public static func refusal(spec: CreateSpec, sources: [Source]) -> CoreError? {
        switch spec.block {
        case .size(let size) where size <= 0 || size % 4 != 0:
            return CoreError(code: "bad_block_size",
                             message: "a block size of \(size) bytes cannot be used: PAR2 needs a block "
                                 + "size that is a positive multiple of 4")
        case .count(let count) where count != defaultBlockCount:
            let members = sources.filter { $0.size > 0 }.count
            guard count < members else { break }
            return CoreError(code: "block_count_below_files",
                             message: "a block count of \(count) is fewer than the \(members) files in the "
                                 + "set, and every file needs at least one block, so the create would refuse "
                                 + "it: ask for at least \(members) blocks, or use the default")
        default:
            break
        }
        // ANYTHING ELSE THE CLI'S PARSER REFUSES on the line is `bad_plan` in its words,
        // since the engine's planner runs that parser over the line (18 Nov 2026). The one
        // this pane can reach is `-f` past 32768.
        if spec.first_recovery_block > maxFirstRecoveryBlock {
            return CoreError(code: "bad_plan",
                             message: "Invalid first block option: -f\(spec.first_recovery_block)")
        }
        return nil
    }

    /// The CLI parser's ceiling for `-f` (`cli::MAX_SWITCH_COUNT`).
    public static let maxFirstRecoveryBlock = 32768

    /// The reference's percentage rule: round to nearest, halves up, never fewer than
    /// one block for a non-zero ask (`parfast::create::percent_blocks`).
    public static func percentBlocks(_ blockCount: Int, _ pct: Int) -> Int {
        guard pct > 0, blockCount > 0 else { return 0 }
        let (scaled, over) = blockCount.multipliedReportingOverflow(by: pct)
        return over ? Int.max / 100 : max(1, (scaled + 50) / 100)
    }

    /// Blocks per recovery volume, in order. Empty only when the set has no recovery.
    ///
    /// THE "NONE" SCHEME IS NOT ONE MERGED FILE. A `-n1` create writes the critical
    /// packets to `set.par2` and every recovery slice to ONE volume beside it, so the
    /// preview lists two files - this file merged them and listed one. The uniform arms
    /// resolve a volume COUNT and then split EVENLY, which gives the remainder to the
    /// FIRST volumes: 100 slices over 7 files are 15 15 14 14 14 14 14.
    static func volumeLayout(scheme: VolumeScheme, recoveryBlocks: Int, blockSize: Int64,
                             largestSource: Int64, warnings: inout [String]) -> [Int] {
        guard recoveryBlocks > 0 else { return [] }
        switch scheme {
        case .none:
            return evenSplit(recoveryBlocks, volumes: 1)
        case .uniformFiles, .uniformBlocksPerFile, .uniformFileSize:
            return evenSplit(recoveryBlocks,
                             volumes: uniformVolumeCount(scheme, recoveryBlocks: recoveryBlocks,
                                                         blockSize: blockSize))
        case .pow2:
            return pow2(recoveryBlocks, cap: Int.max)
        case .pow2LimitLargestSource:
            return limitedLayout(recoveryBlocks, per: limitPer(largestSource, blockSize: blockSize))
        case .pow2LimitBlocks(let b):
            return pow2(recoveryBlocks, cap: max(1, b))
        case .pow2LimitSize(let s):
            // A ceiling in bytes is one in slices at this block size, and a slice costs
            // its own bytes PLUS the writer's 68: at a 1 MiB block a 10 MiB volume holds
            // nine slices, not ten. The engine says which number the bytes became.
            let cap = max(1, Int(s / max(1, add(blockSize, slicePacketOverhead))))
            warnings.append("A ceiling of \(formatted64(s)) bytes per volume is \(formatted(cap)) recovery "
                            + "block(s) at this block size. Each volume also carries a copy of the set's "
                            + "critical packets, so a file is a little larger than that.")
            return pow2(recoveryBlocks, cap: cap)
        }
    }

    /// The `-l` ceiling: the largest member's block count ROUNDED UP
    /// (`parfast::create::volume_ceiling`, the reference's
    /// `(largestfilesize + blocksize-1) / blocksize`).
    static func limitPer(_ largest: Int64, blockSize: Int64) -> Int {
        guard blockSize > 0 else { return 1 }
        return max(1, Int(ceilDiv(largest, blockSize)))
    }

    /// par2cmdline's `-l` layout (`par2gen::VolumePlan::Limited`): with
    /// `whole = n / per - 1` (none when `n < 2 * per`), `whole` volumes of exactly `per`
    /// slices at the TOP and the rest split exponentially below them.
    ///
    /// It was the exponential split CAPPED at a FLOORED per-volume count here, which
    /// was the engine's rule too until the 18 Nov 2026 Mythos sweep (M40) measured the
    /// reference: 100 slices under a 20.5-block largest member are `1 2 4 8 16 6 21 21
    /// 21`, not `1 2 4 8 16 20 20 20 9`.
    static func limitedLayout(_ recoveryBlocks: Int, per: Int) -> [Int] {
        let per = max(1, per)
        let whole = max(0, recoveryBlocks / per - 1)
        let extra = recoveryBlocks - whole * per
        var out = pow2(extra, cap: Int.max)
        out += Array(repeating: per, count: whole)
        return out
    }

    /// `par2gen::VolumePlan::Even`: `k` volumes of `n/k`, remainder to the FIRST ones.
    public static func evenSplit(_ recoveryBlocks: Int, volumes: Int) -> [Int] {
        let k = min(max(1, volumes), max(1, recoveryBlocks))
        let (base, remainder) = (recoveryBlocks / k, recoveryBlocks % k)
        return (0..<k).map { base + ($0 < remainder ? 1 : 0) }
    }

    /// How many volumes the uniform scheme's three spellings mean, which is also the
    /// number `-n` carries (`parfast::create::recovery_file_count` and the planner's own
    /// translation - both clamp to `maxRecoveryFiles`).
    ///
    /// The `-n` the LINE spells is no longer this function's answer but
    /// `settleRecovery`'s, which also clamps to the recovery block count (the create
    /// refuses more files than blocks, so four slices asked for seven volumes spell
    /// `-n4`) and lowers a byte target's count to what it buys. This said the line
    /// pasted `-n7` until the 18 Nov 2026 Mythos sweep's parity case showed the engine
    /// spells the clamped count.
    public static func uniformVolumeCount(_ scheme: VolumeScheme, recoveryBlocks: Int,
                                          blockSize: Int64) -> Int {
        func clamp(_ n: Int) -> Int { min(max(1, n), maxRecoveryFiles) }
        switch scheme {
        case .uniformFiles(let f):
            return clamp(f)
        case .uniformBlocksPerFile(let b):
            let per = max(1, b)
            return clamp((recoveryBlocks + per - 1) / per)
        case .uniformFileSize(let s):
            let per = max(1, Int(s / max(1, add(blockSize, slicePacketOverhead))))
            return clamp((recoveryBlocks + per - 1) / per)
        case .none:
            return 1
        default:
            return 0
        }
    }

    /// 1, 2, 4, 8 ... capped, then the remainder, which is what "variable" recovery
    /// file sizing means in every tool in this family.
    static func pow2(_ total: Int, cap: Int) -> [Int] {
        var out: [Int] = []
        var size = 1
        var left = total
        while left > 0 {
            let take = min(min(size, cap), left)
            out.append(take)
            left -= take
            if size < cap && size <= Int.max / 2 { size *= 2 }
        }
        return out
    }

    static func outputStem(_ output: String, sources: [Source]) -> String {
        if !output.isEmpty {
            var name = (output as NSString).lastPathComponent
            if name.lowercased().hasSuffix(".par2") { name = String(name.dropLast(5)) }
            if !name.isEmpty { return name }
        }
        if sources.count == 1 {
            return ((sources[0].name as NSString).deletingPathExtension)
        }
        return sources.first.map { ($0.name as NSString).deletingPathExtension } ?? "recovery"
    }

    /// The whole set's volume names (`parfast::create::final_volume_names`).
    ///
    /// THE TWO FIELDS HAVE DIFFERENT WIDTHS AND NEITHER IS THREE. This file padded both
    /// to `%03d`, so it drew `vol000+016` where par2cmdline writes `vol00+1` for the same
    /// set - and the next tool along finds a set's volumes by that pattern. The first
    /// field is as wide as `first + recovery`, the exponent one PAST the last written;
    /// the second is as wide as the largest COUNT that appears; and under `--std-naming`
    /// both fields are exponents, so both take the first field's width. Hence a function
    /// over the LIST: one volume's name depends on the whole set.
    public static func volumeNames(stem: String, layout: [Int], firstBlock: Int,
                                   recovery: Int, stdNaming: Bool) -> [String] {
        let firstWidth = digits(firstBlock + recovery)
        let countWidth = layout.map(digits).max() ?? 1
        var out: [String] = []
        var first = firstBlock
        for blocks in layout {
            out.append(volumeName(stem: stem, first: first, blocks: blocks, stdNaming: stdNaming,
                                  firstWidth: firstWidth, countWidth: countWidth))
            first += blocks
        }
        return out
    }

    /// One volume's name at the widths `volumeNames` measured for the set:
    /// `name.vol00+10.par2`, or the spec's own `name.vol00-09.par2` under `--std-naming`.
    public static func volumeName(stem: String, first: Int, blocks: Int, stdNaming: Bool,
                                  firstWidth: Int, countWidth: Int) -> String {
        let a = pad(first, firstWidth)
        if stdNaming {
            return "\(stem).vol\(a)-\(pad(first + max(0, blocks - 1), firstWidth)).par2"
        }
        return "\(stem).vol\(a)+\(pad(blocks, countWidth)).par2"
    }

    static func pad(_ n: Int, _ width: Int) -> String {
        let s = String(max(0, n))
        return s.count >= width ? s : String(repeating: "0", count: width - s.count) + s
    }

    static func digits(_ n: Int) -> Int { String(max(0, n)).count }

    /// The index file: the whole critical block, and no recovery data.
    ///
    /// `nzbkit::par2gen::critical_packets` is what this models - a main packet naming
    /// every file, then per member a description packet and an input file slice checksum
    /// packet (16 bytes of MD5 and 4 of CRC32 per block), then the creator packet. This
    /// file used `1024 + 512 * files` until 12 September 2026, which is the right order
    /// of magnitude and the wrong number for every set.
    static func criticalBlockBytes(_ sources: [Source], blockSize: Int64) -> Int64 {
        let header: Int64 = 64
        var total = header + 12 + 16 * Int64(sources.count)
        for s in sources {
            let nameBytes = Int64(s.name.utf8.count)
            let blocks = blockSize > 0 ? ceilDiv(s.size, blockSize) : 0
            total += header + 56 + (nameBytes + 3) / 4 * 4 + header + 16 + 20 * blocks
        }
        return total + creatorPacketBytes
    }

    /// One recovery volume's size on disk (`par2gen::plan_files_with_comment`).
    ///
    /// THE CRITICAL BLOCK IS REPEATED, LOGARITHMICALLY: the writer interleaves `copies`
    /// whole copies of everything but the creator packet, where `copies` is the BIT
    /// LENGTH of the volume's slice count - one slice gets one copy, sixteen get five.
    /// So a volume is logarithmically more redundant and not proportionally so.
    static func volumeSize(_ sources: [Source], blockSize: Int64, blocks: Int) -> Int64 {
        let cycle = criticalBlockBytes(sources, blockSize: blockSize) - creatorPacketBytes
        var copies: Int64 = 0
        var n = blocks
        while n > 0 {
            copies += 1
            n >>= 1
        }
        return add(add(mul(Int64(blocks), add(blockSize, slicePacketOverhead)), mul(copies, cycle)),
                   creatorPacketBytes)
    }

    /// The equivalent `parfast c` line, for the Copy command button.
    ///
    /// Measured switch for switch against `planner::command_args`, which the engine
    /// asserts parses BACK into the same options it was built from. Five things here were
    /// lines that would not have built the set the pane drew:
    ///
    /// - `-B` was emitted as two arguments. The reference's short options take an
    ///   ATTACHED value, so `-B /abs` is an empty base path and `/abs` becomes the first
    ///   bare argument - which is the OUTPUT path. The whole line shifted by one.
    /// - a recovery SIZE pasted `-rm<MB>` off a truncating division, so a target that was
    ///   not a whole number of mebibytes asked for a different amount. `-r` takes a k, m
    ///   or g multiple and nothing else, so a size no unit divides is spelled as the exact
    ///   `-c` count it resolves to anyway.
    /// - a block or byte volume ceiling carried no switch and a warning saying the CLI
    ///   could not express it. It can: `--volume-blocks=N`.
    /// - `--std-naming` was not on the line at all.
    /// - the member list was TRUNCATED at twelve with "... N more" in it, which is not a
    ///   command. The engine lists every member, so this does.
    ///
    /// `-R` is not on the line either: the engine expands a directory source itself and
    /// names the members, which is what the sources handed to this function already are.
    public static func command(spec: CreateSpec, sources: [Source], blockSize: Int64,
                              recoveryBlocks: Int, settled: SettledRecovery) -> String {
        var parts = ["parfast", "c"]
        switch spec.block {
        // THE SIZE THAT WAS ASKED FOR, not the one the rules resolved: the CLI applies
        // the rounding and the slice-ceiling raise itself.
        case .size(let s): parts.append("-s\(s)")
        // The DEFAULT count is not a `-b`: the engine leaves 2000 off the line, as
        // par2cmdline's own default is (Mythos sweep 18 Nov 2026).
        case .count(let n) where n == defaultBlockCount: break
        case .count(let n): parts.append("-b\(n)")
        }
        switch spec.recovery {
        // NO RECOVERY IS `-c0`, never `-r0` or `-rk0`: the create refuses those with no
        // `-c` ("Redundancy and Redundancysize not set.", exit 3, as par2cmdline) since the
        // 18 Nov 2026 Mythos sweep's M41, and the engine's planner spells an index-only set
        // `-c0`. A percentage that ROUNDS to zero is the same ask.
        case .percent(let p) where wholePercent(p) <= 0:
            parts.append("-c0")
        case .percent(let p):
            parts.append("-r\(wholePercent(p))")
        case .count(let n):
            parts.append("-c\(n)")
        case .size(let b) where b <= 0:
            parts.append("-c0")
        case .size(let b):
            parts.append(scaled(b).map { "-r\($0)" } ?? "-c\(recoveryBlocks)")
        }
        // `-n` is the SETTLED count, as the engine spells `o.recovery_files`: scheme
        // none's `-n1` (absent when there is no recovery), a uniform count clamped to the
        // blocks and, under a byte target, lowered to what the size buys.
        switch spec.volumes {
        case .none:
            if let n = settled.files { parts.append("-n\(n)") }
        case .uniformFiles, .uniformBlocksPerFile, .uniformFileSize:
            if let n = settled.files {
                parts.append("-n\(n)")
            } else if settled.bareUniform {
                parts.append("-u")
            }
        case .pow2:
            break                                  // variable is the CLI default
        case .pow2LimitLargestSource:
            parts.append("-l")
        case .pow2LimitBlocks(let b):
            parts.append("--volume-blocks=\(max(1, b))")
        case .pow2LimitSize(let s):
            parts.append("--volume-blocks=\(max(1, Int(s / max(1, add(blockSize, slicePacketOverhead)))))")
        }
        if spec.std_naming { parts.append("--std-naming") }
        // The pane's Overwrite tick, inverted, in `command_args`'s own position - after
        // `--std-naming` and before `-f`. The engine's line has carried it since
        // 17 September 2026 and this one did not, which is the same defect that commit
        // fixed pointing the other way: a pane that protects the set and hands the user a
        // line that would destroy it. It matters MORE here than there, because the mock
        // is what draws the pane on a box with no library.
        if !spec.overwrite { parts.append("--no-clobber") }
        if spec.first_recovery_block != 0 { parts.append("-f\(spec.first_recovery_block)") }
        // A 0 knob is UNSET, as the engine reads it: `-t0` / `-m0` are refused by the
        // create's parser since the 18 Nov 2026 Mythos sweep's M41.
        if let threads = spec.perf.threads, threads > 0 { parts.append("-t\(threads)") }
        if let mb = spec.perf.memory_mb, mb > 0 { parts.append("-m\(mb)") }
        if spec.path_mode == .relative, let base = spec.base_path, !base.isEmpty {
            parts.append("-B" + quote(base))
        } else if spec.path_mode == .basename,
                  let base = basenameBase(output: spec.output, paths: sources.map(\.path)) {
            parts.append("-B" + quote(base))
        }
        if !spec.comment.isEmpty { parts.append("--comment=" + quote(spec.comment)) }
        parts.append(quote(spec.output.isEmpty
            ? "\(outputStem(spec.output, sources: sources)).par2" : spec.output))
        for s in sources { parts.append(quote(s.path)) }
        return parts.joined(separator: " ")
    }

    // MARK: - Stored names (`planner::basename_base`, `planner::stored_name`)

    /// The `-B` Basename mode gives the run: the sources' one folder, or their
    /// nearest common folder when there are several - and NONE when every
    /// member already sits under the output folder, where the create names
    /// them relative to the `.par2` (so `sub/a.bin`, not `a.bin`). The 9 Nov
    /// 2026 sweep (A6) moved the engine to this rule and this mock kept naming
    /// every member by its basename, so the preview's description packets came
    /// out 8 bytes short per member per file for a set beside a subfolder -
    /// `PlannerParityTests` caught it the first time it ran against the engine.
    static func basenameBase(output: String, paths: [String]) -> String? {
        let outDir = components((output as NSString).deletingLastPathComponent)
        let parents = paths.map { components(($0 as NSString).deletingLastPathComponent) }
        guard let first = parents.first else { return nil }
        var common = first
        var several = false
        for p in parents.dropFirst() {
            if p != first { several = true }
            while !p.starts(with: common) {
                if common.isEmpty { return nil }
                common.removeLast()
            }
        }
        if paths.allSatisfy({ components($0).starts(with: outDir) }) { return nil }
        if !several { return joined(first) }
        if common.isEmpty { return nil }
        return joined(common)
    }

    /// The name the create stores: the path below the base, or with none below
    /// the output folder, `/`-joined; the basename when neither strips.
    static func storedName(output: String, base: String?, path: String) -> String {
        let anchor = components(base ?? (output as NSString).deletingLastPathComponent)
        let parts = components(path)
        if parts.starts(with: anchor) && parts.count > anchor.count {
            return parts.dropFirst(anchor.count).joined(separator: "/")
        }
        return (path as NSString).lastPathComponent
    }

    /// The sources renamed as the run stores them. Relative mode with a base
    /// keeps the names the caller gave (that strip is the caller's).
    static func storedSources(spec: CreateSpec, sources: [Source]) -> [Source] {
        if spec.path_mode == .relative, let b = spec.base_path, !b.isEmpty { return sources }
        // A mock scenario's synthetic paths have no folder to speak of.
        guard sources.allSatisfy({ $0.path.hasPrefix("/") }) else { return sources }
        let base = spec.path_mode == .basename
            ? basenameBase(output: spec.output, paths: sources.map(\.path)) : nil
        return sources.map {
            var s = $0
            s.name = storedName(output: spec.output, base: base, path: $0.path)
            return s
        }
    }

    /// Path components the way `Path::components` compares them: the root as
    /// one component, empty and `.` components dropped.
    private static func components(_ path: String) -> [String] {
        var out: [String] = path.hasPrefix("/") ? ["/"] : []
        out += path.split(separator: "/").map(String.init).filter { $0 != "." }
        return out
    }

    private static func joined(_ parts: [String]) -> String {
        guard let first = parts.first else { return "" }
        if first == "/" { return "/" + parts.dropFirst().joined(separator: "/") }
        return parts.joined(separator: "/")
    }

    /// `-r`'s scaled spelling for a byte count, largest unit first, or nil for a count
    /// no unit divides exactly (`planner::scaled`).
    static func scaled(_ bytes: Int64) -> String? {
        for (letter, unit) in [("g", Int64(1) << 30), ("m", Int64(1) << 20), ("k", Int64(1) << 10)] {
            if bytes >= unit && bytes % unit == 0 { return "\(letter)\(bytes / unit)" }
        }
        return nil
    }

    static func quote(_ s: String) -> String {
        s.rangeOfCharacter(from: CharacterSet(charactersIn: " \t'\"\\")) == nil
            ? s : "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func trim(_ value: Double) -> String {
        value == value.rounded(.down) ? "\(Int(value))" : String(format: "%g", value)
    }

    static func formatted(_ n: Int) -> String {
        let f = NumberFormatter()
        f.numberStyle = .decimal
        return f.string(from: NSNumber(value: n)) ?? "\(n)"
    }

    static func formatted64(_ n: Int64) -> String {
        let f = NumberFormatter()
        f.numberStyle = .decimal
        return f.string(from: NSNumber(value: n)) ?? "\(n)"
    }
}
