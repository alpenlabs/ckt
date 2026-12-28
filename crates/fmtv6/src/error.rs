//! Typed error definitions for CKT v6 container encoding, decoding, and validation.

use std::fmt;

use thiserror::Error;

/// Formats a 4-byte FourCC tag as printable ASCII or hex bytes for error display.
fn fmt_fourcc(tag: &[u8; 4]) -> String {
    if tag.iter().all(|b| b.is_ascii_graphic()) {
        format!("\"{}\"", std::str::from_utf8(tag).unwrap_or("????"))
    } else {
        format!("{tag:02x?}")
    }
}

/// Wrapper for rendering a FourCC tag inside error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FourCcDisplay(pub [u8; 4]);

impl fmt::Display for FourCcDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&fmt_fourcc(&self.0))
    }
}

/// Error returned by CKT v6 container writers, readers, codecs, and validators.
#[derive(Debug, Error)]
pub enum V6Error {
    /// Underlying operating-system I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// File header magic did not match `"ckt-Zk2u"`.
    #[error("invalid header magic: expected {expected:?}, found {found:?}")]
    InvalidMagic {
        /// Expected magic bytes.
        expected: [u8; 8],
        /// Actual magic bytes observed.
        found: [u8; 8],
    },

    /// File footer magic did not match `"CKT6END!"`.
    #[error("invalid footer magic: expected {expected:?}, found {found:?}")]
    InvalidFooterMagic {
        /// Expected footer magic bytes.
        expected: [u8; 8],
        /// Actual footer magic bytes observed.
        found: [u8; 8],
    },

    /// Container format version is not supported by this reader.
    #[error("unsupported format version: expected {expected}, found {found}")]
    UnsupportedVersion {
        /// Expected version number.
        expected: u16,
        /// Observed version number.
        found: u16,
    },

    /// Header declared an unexpected byte length.
    #[error("invalid header length: expected {expected}, found {found}")]
    InvalidHeaderLen {
        /// Expected header length in bytes.
        expected: u16,
        /// Observed header length in bytes.
        found: u16,
    },

    /// Reserved header, metadata, or flags bytes were non-zero.
    #[error("non-zero reserved bytes in {context} at offset {offset}")]
    NonZeroReservedBytes {
        /// Structure containing the reserved field.
        context: &'static str,
        /// Byte offset within that structure.
        offset: usize,
    },

    /// Header declared an invalid `CHKS` section offset.
    #[error("invalid CHKS offset: expected {expected}, found {found}")]
    InvalidChksOffset {
        /// Expected `CHKS` section offset.
        expected: u64,
        /// Observed `CHKS` section offset.
        found: u64,
    },

    /// File length is smaller than the minimum valid container size.
    #[error("file too small: {file_len} bytes (minimum {min_len})")]
    FileTooSmall {
        /// Observed file size in bytes.
        file_len: u64,
        /// Minimum valid file size in bytes.
        min_len: u64,
    },

    /// Footer `file_len` field did not match actual OS file length.
    #[error("file length mismatch: footer claims {footer_len}, actual {actual_len}")]
    FileLenMismatch {
        /// File length stored in the footer.
        footer_len: u64,
        /// Actual OS file length.
        actual_len: u64,
    },

    /// Offset or size violated a required alignment invariant.
    #[error("unaligned offset in {context}: {offset} is not a multiple of {alignment}")]
    UnalignedOffset {
        /// Location where alignment failed.
        context: &'static str,
        /// Unaligned byte offset or size.
        offset: u64,
        /// Required alignment in bytes.
        alignment: u64,
    },

    /// A structural or DoS cap was exceeded.
    #[error("{what} exceeded limit: {actual} > {limit}")]
    LimitExceeded {
        /// Name of the bounded field or allocation.
        what: &'static str,
        /// Observed value.
        actual: u64,
        /// Hard upper bound.
        limit: u64,
    },

    /// Checked integer arithmetic overflowed.
    #[error("integer arithmetic overflow in {context}")]
    ArithmeticOverflow {
        /// Operation that overflowed.
        context: &'static str,
    },

    /// Section directory (`SDIR`) violated a structural invariant.
    #[error("invalid section directory: {reason}")]
    InvalidSectionDirectory {
        /// Specific invariant violated.
        reason: &'static str,
    },

    /// Two `SDIR` entries shared the same FourCC tag.
    #[error("duplicate section {0}")]
    DuplicateSection(FourCcDisplay),

    /// A mandatory container section was absent from `SDIR`.
    #[error("missing required section {0}")]
    MissingRequiredSection(FourCcDisplay),

    /// A required or critical section omitted `SEC_FLAG_CRITICAL`.
    #[error("section {0} is missing SEC_FLAG_CRITICAL")]
    MissingCriticalFlag(FourCcDisplay),

    /// An unrecognized section had `SEC_FLAG_CRITICAL` set.
    #[error("unknown critical section {0}")]
    UnknownCriticalSection(FourCcDisplay),

    /// File requires reader features unsupported by this implementation.
    #[error("unsupported reader features: required 0x{required:04x}, supported 0x{supported:04x}")]
    UnsupportedFeatures {
        /// Feature bitmask required by the file.
        required: u16,
        /// Feature bitmask supported by this reader.
        supported: u16,
    },

    /// `META.mode_flags` contained unsupported or invalid mode bits.
    #[error("invalid or unsupported mode flags: 0x{flags:04x}")]
    InvalidModeFlags {
        /// Observed `mode_flags` bitmask.
        flags: u16,
    },

    /// Section byte range extended past its allowed upper bound.
    #[error("section {fourcc} range [{offset}, +{len}) exceeds bound {limit}")]
    SectionOutOfBounds {
        /// Section FourCC tag.
        fourcc: FourCcDisplay,
        /// Section starting offset.
        offset: u64,
        /// Section length in bytes.
        len: u64,
        /// Exclusive upper bound.
        limit: u64,
    },

    /// Two adjacent sections overlapped or were out of ascending offset order.
    #[error(
        "overlapping or unsorted sections: {prev_fourcc} ends at {prev_end}, {next_fourcc} starts at {next_offset}"
    )]
    OverlappingSections {
        /// Preceding section FourCC.
        prev_fourcc: FourCcDisplay,
        /// End offset of the preceding section.
        prev_end: u64,
        /// Following section FourCC.
        next_fourcc: FourCcDisplay,
        /// Start offset of the following section.
        next_offset: u64,
    },

    /// Padding bytes between sections, chunks, or superblock tail were non-zero.
    #[error("non-zero padding byte in {context} at offset {offset}")]
    NonZeroPadding {
        /// Region where non-zero padding was observed.
        context: &'static str,
        /// Byte offset of the first non-zero padding byte.
        offset: u64,
    },

    /// `META` section failed semantic validation.
    #[error("invalid META section: {reason}")]
    InvalidMeta {
        /// Description of the invalid metadata invariant.
        reason: &'static str,
    },

    /// An entry in `OUTS` was out of bounds or targeted the sink slot.
    #[error(
        "invalid output wire at index {index}: wire {wire} (scratch_space={scratch_space}, sink_slot={sink_slot})"
    )]
    InvalidOutputWire {
        /// Index into the `OUTS` array.
        index: usize,
        /// Invalid wire address.
        wire: u32,
        /// Circuit `scratch_space`.
        scratch_space: u64,
        /// Circuit `sink_slot`.
        sink_slot: u32,
    },

    /// A `CIDX` entry violated index consistency invariants.
    #[error("invalid CIDX entry {chunk_idx}: {reason}")]
    InvalidChunkIndex {
        /// Zero-based chunk index in `CIDX`.
        chunk_idx: usize,
        /// Description of the violated invariant.
        reason: &'static str,
    },

    /// A chunk declared an unrecognized kind or non-zero reserved kind flags.
    #[error("unknown chunk kind flags: 0x{raw:08x}")]
    UnknownChunkKind {
        /// Raw `chunk_kind_flags` value.
        raw: u32,
    },

    /// `CIDX` referenced a `GadgetCalls` chunk when no `GDGT` section was present.
    #[error("chunk {chunk_idx} has GadgetCalls kind without a GDGT section")]
    UnexpectedGadgetCallsWithoutGdgt {
        /// Zero-based chunk index in `CIDX`.
        chunk_idx: usize,
    },

    /// `FooterV6::container_checksum` did not match the recomputed BLAKE3 digest.
    #[error("container BLAKE3 checksum mismatch")]
    ContainerChecksumMismatch,

    /// A chunk payload's 128-bit BLAKE3 digest did not match its `CIDX` entry.
    #[error("chunk {chunk_idx} BLAKE3-128 checksum mismatch")]
    ChunkChecksumMismatch {
        /// Zero-based chunk index in `CIDX`.
        chunk_idx: usize,
    },

    /// Zstd compression failed.
    #[error("zstd compression failed: {0}")]
    ZstdCompress(#[source] std::io::Error),

    /// Zstd decompression failed.
    #[error("zstd decompression failed: {0}")]
    ZstdDecompress(#[source] std::io::Error),

    /// Zstd frame header or framing was invalid or truncated.
    #[error("invalid zstd frame in {context}: {reason}")]
    InvalidZstdFrame {
        /// Decoder stage reporting the malformed frame.
        context: &'static str,
        /// Reason the Zstd frame was rejected.
        reason: &'static str,
    },

    /// Zstd frame omitted its mandatory content size field.
    #[error("zstd frame in {context} is missing frame content size")]
    MissingZstdContentSize {
        /// Decoder stage reporting the missing content size.
        context: &'static str,
    },

    /// Zstd payload contained a forbidden skippable frame.
    #[error("forbidden skippable zstd frame in {context}")]
    SkippableZstdFrame {
        /// Decoder stage reporting the skippable frame.
        context: &'static str,
    },

    /// Payload contained unexpected trailing bytes after decoding.
    #[error("unexpected {remaining} trailing bytes in {context}")]
    UnexpectedTrailingBytes {
        /// Decoder stage reporting trailing bytes.
        context: &'static str,
        /// Number of unconsumed bytes.
        remaining: usize,
    },

    /// Payload ended prematurely before all expected fields were decoded.
    #[error("truncated payload in {context}")]
    TruncatedPayload {
        /// Decoder stage reporting truncation.
        context: &'static str,
    },

    /// A varint used more bytes than permitted or a non-canonical encoding.
    #[error("overlong or non-canonical varint in {context}")]
    OverlongVarint {
        /// Decoder stage reporting the malformed varint.
        context: &'static str,
    },

    /// A decoded gate failed [`ValidatedChunk`](crate::ValidatedChunk) invariant validation.
    #[error("chunk validation failed at gate {gate_index}: {reason}")]
    ChunkValidation {
        /// Zero-based gate index within the chunk.
        gate_index: usize,
        /// Specific invariant violated.
        reason: &'static str,
    },

    /// Decoded chunk gate or AND counts did not match the `CIDX` header.
    #[error(
        "chunk count mismatch: gates expected {expected_gates} got {actual_gates}, ANDs expected {expected_ands} got {actual_ands}"
    )]
    ChunkCountMismatch {
        /// Expected gate count.
        expected_gates: u32,
        /// Actual gate count.
        actual_gates: usize,
        /// Expected AND gate count.
        expected_ands: u32,
        /// Actual AND gate count.
        actual_ands: u32,
    },

    /// A gadget definition in `GDGT` violated a structural or safety invariant.
    #[error("invalid gadget {gadget_idx}: {reason}")]
    InvalidGadget {
        /// Zero-based index of the gadget in `GDGT`.
        gadget_idx: u32,
        /// Description of the violated invariant.
        reason: &'static str,
    },

    /// A gadget's stored BLAKE3 `id` did not match its recomputed digest.
    #[error("gadget {gadget_idx} content-addressed BLAKE3 digest mismatch")]
    GadgetDigestMismatch {
        /// Zero-based index of the gadget in `GDGT`.
        gadget_idx: u32,
    },

    /// A `GadgetCall` violated arity, range, or slot-mapping invariants.
    #[error("invalid GadgetCall {call_index}: {reason}")]
    InvalidGadgetCall {
        /// Zero-based call index within the `GadgetCalls` chunk.
        call_index: usize,
        /// Description of the violated invariant.
        reason: &'static str,
    },

    /// A `WireBinding::Span` overflowed `u32` or exceeded `scratch_space`.
    #[error("wire range [{base}, +{len}) overflowed address space")]
    WireRangeOverflow {
        /// Starting global wire index.
        base: u32,
        /// Span length.
        len: u16,
    },

    /// A background reader or decode worker terminated unexpectedly.
    #[error("reader pipeline worker terminated unexpectedly")]
    ReaderWorkerPanicked,

    /// Writer API was invoked in an invalid state or with invalid parameters.
    #[error("invalid writer state: {reason}")]
    WriterStateError {
        /// Description of the writer precondition failure.
        reason: &'static str,
    },
}
