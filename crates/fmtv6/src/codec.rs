//! Flat chunk SoA encoding, Zstd compression, recycled buffer pooling, and sealed
//! [`ValidatedChunk`] verification.

use kanal::{Receiver, Sender, bounded};

use crate::constants::{MAX_CHUNK_GATES, MAX_CHUNK_PAYLOAD_BYTES, NO_SINK_SLOT};
use crate::error::V6Error;
use crate::format::ChunkKind;

/// Fixed capacity of the recycled [`ValidatedChunk`] SoA buffer pool (~9 MiB max for 32K slices).
pub(crate) const SLICE_BUFFER_POOL_CAPACITY: usize = 24;

/// Minimum slice gate count eligible to borrow a recycled pool buffer; smaller slices use
/// exact-fit allocations so adversarial tiny-chunk streams cannot amplify heap usage.
pub(crate) const MIN_POOLED_SLICE_GATES: usize = 4_096;

/// Recycled Structure-of-Arrays backing buffers owned by a [`ValidatedChunk`].
#[derive(Debug)]
pub(crate) struct PooledSliceBuffers {
    pub(crate) in1: Vec<u32>,
    pub(crate) in2: Vec<u32>,
    pub(crate) out: Vec<u32>,
    pub(crate) types: Vec<u8>,
}

impl PooledSliceBuffers {
    pub(crate) fn with_capacity(gate_cap: usize) -> Self {
        Self {
            in1: Vec::with_capacity(gate_cap),
            in2: Vec::with_capacity(gate_cap),
            out: Vec::with_capacity(gate_cap),
            types: Vec::with_capacity(gate_cap.div_ceil(8)),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.in1.clear();
        self.in2.clear();
        self.out.clear();
        self.types.clear();
    }
}

/// Non-blocking bounded pool of pre-allocated SoA slice buffers shared across decode/expander
/// workers and recycled automatically when [`ValidatedChunk`] drops.
#[derive(Clone)]
pub(crate) struct SliceBufferPool {
    tx: Sender<PooledSliceBuffers>,
    rx: Receiver<PooledSliceBuffers>,
    buf_cap: usize,
    min_pooled_gates: usize,
}

impl std::fmt::Debug for SliceBufferPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SliceBufferPool")
            .field("buf_cap", &self.buf_cap)
            .field("min_pooled_gates", &self.min_pooled_gates)
            .finish()
    }
}

impl SliceBufferPool {
    /// Creates a bounded buffer pool whose buffers are sized for up to `buf_cap` gates.
    pub(crate) fn new(buf_cap: usize) -> Self {
        let cap = buf_cap.clamp(64, MAX_CHUNK_GATES as usize);
        let min_pooled_gates = MIN_POOLED_SLICE_GATES.min(cap);
        let (tx, rx) = bounded(SLICE_BUFFER_POOL_CAPACITY);
        Self {
            tx,
            rx,
            buf_cap: cap,
            min_pooled_gates,
        }
    }

    /// Checks out a buffer and optional pool-return handle for a slice of `slice_gates` gates.
    ///
    /// Slices smaller than `min_pooled_gates` or larger than `buf_cap` receive exact-fit,
    /// non-pooled allocations so tiny slices never trigger pool over-allocation and oversized
    /// buffers are never recycled into the pool.
    #[inline]
    pub(crate) fn checkout_for_slice(
        &self,
        slice_gates: usize,
    ) -> (PooledSliceBuffers, Option<Sender<PooledSliceBuffers>>) {
        if slice_gates < self.min_pooled_gates || slice_gates > self.buf_cap {
            return (PooledSliceBuffers::with_capacity(slice_gates), None);
        }
        let buf = if let Ok(Some(mut buf)) = self.rx.try_recv() {
            buf.clear();
            buf
        } else {
            PooledSliceBuffers::with_capacity(self.buf_cap)
        };
        (buf, Some(self.tx.clone()))
    }
}

/// Validates that `payload` contains exactly one standard Zstd frame with an explicit content size
/// `<= max_decompressed` and zero trailing bytes (no concatenated or skippable frames).
pub(crate) fn validate_single_standard_zstd_frame(
    payload: &[u8],
    max_decompressed: u64,
    context: &'static str,
) -> Result<u64, V6Error> {
    if payload.is_empty() {
        return Err(V6Error::InvalidZstdFrame {
            context,
            reason: "empty zstd payload",
        });
    }

    let hdr = match zstd::zstd_safe::get_frame_header(payload) {
        Ok(zstd::zstd_safe::FrameHeaderStatus::Complete(hdr)) => hdr,
        Ok(zstd::zstd_safe::FrameHeaderStatus::Incomplete { .. }) => {
            return Err(V6Error::InvalidZstdFrame {
                context,
                reason: "truncated zstd frame header",
            });
        }
        Err(_) => {
            return Err(V6Error::InvalidZstdFrame {
                context,
                reason: "corrupt or non-zstd frame header",
            });
        }
    };

    if hdr.frameType != zstd::zstd_safe::FrameType::ZSTD_frame {
        return Err(V6Error::SkippableZstdFrame { context });
    }

    let declared_size = hdr.frameContentSize as u64;
    if declared_size == zstd::zstd_safe::CONTENTSIZE_UNKNOWN {
        return Err(V6Error::MissingZstdContentSize { context });
    }
    if declared_size > max_decompressed {
        return Err(V6Error::LimitExceeded {
            what: context,
            actual: declared_size,
            limit: max_decompressed,
        });
    }

    let frame_compressed_len =
        zstd::zstd_safe::find_frame_compressed_size(payload).map_err(|_| {
            V6Error::InvalidZstdFrame {
                context,
                reason: "truncated or corrupt zstd frame body",
            }
        })?;

    if frame_compressed_len < payload.len() {
        return Err(V6Error::UnexpectedTrailingBytes {
            context,
            remaining: payload.len() - frame_compressed_len,
        });
    }
    if frame_compressed_len > payload.len() {
        return Err(V6Error::InvalidZstdFrame {
            context,
            reason: "zstd frame extends past payload length",
        });
    }

    Ok(declared_size)
}

/// Sealed, validated Structure-of-Arrays (SoA) gate chunk ready for execution or garbling.
///
/// Instances can only be minted through [`ValidatedChunk::validate_and_new`] or a mathematically
/// verified [`GadgetCallExpander`](crate::GadgetCallExpander) expansion, guaranteeing every wire
/// index is in bounds (`< scratch_space`), constant and primary-input wires are never overwritten,
/// `sink_slot` is never read, `types` has zero trailing padding bits, and `and_count` is exact.
pub struct ValidatedChunk {
    gate_ctr_start: u64,
    in1: Vec<u32>,
    in2: Vec<u32>,
    out: Vec<u32>,
    types: Vec<u8>,
    gate_count: u32,
    and_count: u32,
    scratch_space: u32,
    pool_return: Option<Sender<PooledSliceBuffers>>,
}

impl std::fmt::Debug for ValidatedChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedChunk")
            .field("gate_ctr_start", &self.gate_ctr_start)
            .field("gate_count", &self.gate_count)
            .field("and_count", &self.and_count)
            .field("scratch_space", &self.scratch_space)
            .field("pooled", &self.pool_return.is_some())
            .finish()
    }
}

impl Clone for ValidatedChunk {
    fn clone(&self) -> Self {
        Self {
            gate_ctr_start: self.gate_ctr_start,
            in1: self.in1.clone(),
            in2: self.in2.clone(),
            out: self.out.clone(),
            types: self.types.clone(),
            gate_count: self.gate_count,
            and_count: self.and_count,
            scratch_space: self.scratch_space,
            pool_return: None,
        }
    }
}

impl PartialEq for ValidatedChunk {
    fn eq(&self, other: &Self) -> bool {
        self.gate_ctr_start == other.gate_ctr_start
            && self.gate_count == other.gate_count
            && self.and_count == other.and_count
            && self.scratch_space == other.scratch_space
            && self.in1 == other.in1
            && self.in2 == other.in2
            && self.out == other.out
            && self.types == other.types
    }
}

impl Eq for ValidatedChunk {}

impl Drop for ValidatedChunk {
    fn drop(&mut self) {
        if let Some(tx) = self.pool_return.take() {
            let mut in1 = std::mem::take(&mut self.in1);
            let mut in2 = std::mem::take(&mut self.in2);
            let mut out = std::mem::take(&mut self.out);
            let mut types = std::mem::take(&mut self.types);
            in1.clear();
            in2.clear();
            out.clear();
            types.clear();
            let _ = tx.try_send(PooledSliceBuffers {
                in1,
                in2,
                out,
                types,
            });
        }
    }
}

impl ValidatedChunk {
    /// Validates all wire-safety and count invariants before minting a [`ValidatedChunk`].
    #[allow(clippy::too_many_arguments)]
    pub fn validate_and_new(
        in1: Vec<u32>,
        in2: Vec<u32>,
        out: Vec<u32>,
        types: Vec<u8>,
        gate_ctr_start: u64,
        expected_gate_count: u32,
        expected_and_count: u32,
        scratch_space: u64,
        primary_inputs: u64,
        sink_slot: u32,
    ) -> Result<Self, V6Error> {
        Self::validate_and_new_pooled(
            in1,
            in2,
            out,
            types,
            gate_ctr_start,
            expected_gate_count,
            expected_and_count,
            scratch_space,
            primary_inputs,
            sink_slot,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn validate_and_new_pooled(
        in1: Vec<u32>,
        in2: Vec<u32>,
        out: Vec<u32>,
        types: Vec<u8>,
        gate_ctr_start: u64,
        expected_gate_count: u32,
        expected_and_count: u32,
        scratch_space: u64,
        primary_inputs: u64,
        sink_slot: u32,
        pool_return: Option<Sender<PooledSliceBuffers>>,
    ) -> Result<Self, V6Error> {
        if expected_gate_count == 0 {
            return Err(V6Error::ChunkValidation {
                gate_index: 0,
                reason: "chunk must contain at least one gate",
            });
        }
        if expected_gate_count > MAX_CHUNK_GATES {
            return Err(V6Error::LimitExceeded {
                what: "ValidatedChunk.gate_count",
                actual: expected_gate_count as u64,
                limit: MAX_CHUNK_GATES as u64,
            });
        }

        let n = expected_gate_count as usize;
        if in1.len() != n || in2.len() != n || out.len() != n {
            return Err(V6Error::ChunkCountMismatch {
                expected_gates: expected_gate_count,
                actual_gates: in1.len().min(in2.len()).min(out.len()),
                expected_ands: expected_and_count,
                actual_ands: 0,
            });
        }

        let expected_types_len = n.div_ceil(8);
        if types.len() != expected_types_len {
            return Err(V6Error::ChunkValidation {
                gate_index: 0,
                reason: "types bitmap length does not match gate_count",
            });
        }

        let rem = n & 7;
        if rem != 0 {
            let unused_mask = !((1u8 << rem) - 1);
            if (types[expected_types_len - 1] & unused_mask) != 0 {
                return Err(V6Error::ChunkValidation {
                    gate_index: n - 1,
                    reason: "types bitmap contains non-zero trailing unused bits",
                });
            }
        }

        let actual_and_count: u32 = popcount_bytes(&types);
        if actual_and_count != expected_and_count {
            return Err(V6Error::ChunkCountMismatch {
                expected_gates: expected_gate_count,
                actual_gates: n,
                expected_ands: expected_and_count,
                actual_ands: actual_and_count,
            });
        }

        let min_writable_out =
            primary_inputs
                .checked_add(2)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "ValidatedChunk primary_inputs + 2",
                })?;

        if scratch_space > u32::MAX as u64 || scratch_space < min_writable_out {
            return Err(V6Error::InvalidMeta {
                reason: "scratch_space outside valid wire address bounds",
            });
        }

        if sink_slot != NO_SINK_SLOT {
            let sink = sink_slot as u64;
            if sink < min_writable_out || sink >= scratch_space {
                return Err(V6Error::InvalidMeta {
                    reason: "sink_slot must lie in [2 + primary_inputs, scratch_space)",
                });
            }
        }

        // Validate every wire address once at decode time so execution loops need no bounds checks.
        for i in 0..n {
            let a = in1[i];
            let b = in2[i];
            let o = out[i];

            if (a as u64) >= scratch_space {
                return Err(V6Error::ChunkValidation {
                    gate_index: i,
                    reason: "in1 wire address exceeds scratch_space",
                });
            }
            if a == sink_slot {
                return Err(V6Error::ChunkValidation {
                    gate_index: i,
                    reason: "in1 wire reads reserved sink_slot",
                });
            }
            if (b as u64) >= scratch_space {
                return Err(V6Error::ChunkValidation {
                    gate_index: i,
                    reason: "in2 wire address exceeds scratch_space",
                });
            }
            if b == sink_slot {
                return Err(V6Error::ChunkValidation {
                    gate_index: i,
                    reason: "in2 wire reads reserved sink_slot",
                });
            }
            if (o as u64) >= scratch_space {
                return Err(V6Error::ChunkValidation {
                    gate_index: i,
                    reason: "out wire address exceeds scratch_space",
                });
            }
            if (o as u64) < min_writable_out {
                return Err(V6Error::ChunkValidation {
                    gate_index: i,
                    reason: "out wire overwrites constant or primary-input slot",
                });
            }
        }

        Ok(Self {
            gate_ctr_start,
            in1,
            in2,
            out,
            types,
            gate_count: expected_gate_count,
            and_count: expected_and_count,
            scratch_space: scratch_space as u32,
            pool_return,
        })
    }

    /// Mints a [`ValidatedChunk`] directly from a [`GadgetCallExpander`](crate::GadgetCallExpander)
    /// slice whose wire safety has already been proven by [`GadgetDef::validate`](crate::GadgetDef::validate)
    /// and slot-map validation, avoiding redundant O(N) per-gate re-validation on the expansion hot path.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_verified_gadget_expansion(
        in1: Vec<u32>,
        in2: Vec<u32>,
        out: Vec<u32>,
        types: Vec<u8>,
        gate_ctr_start: u64,
        gate_count: u32,
        and_count: u32,
        scratch_space: u32,
        pool_return: Option<Sender<PooledSliceBuffers>>,
    ) -> Self {
        debug_assert!((1..=MAX_CHUNK_GATES).contains(&gate_count));
        debug_assert_eq!(in1.len(), gate_count as usize);
        debug_assert_eq!(in2.len(), gate_count as usize);
        debug_assert_eq!(out.len(), gate_count as usize);
        debug_assert_eq!(types.len(), (gate_count as usize).div_ceil(8));
        debug_assert_eq!(popcount_bytes(&types), and_count);
        debug_assert!(
            (gate_count & 7) == 0
                || (types[types.len() - 1] & !((1u8 << (gate_count & 7)) - 1)) == 0
        );
        Self {
            gate_ctr_start,
            in1,
            in2,
            out,
            types,
            gate_count,
            and_count,
            scratch_space,
            pool_return,
        }
    }

    /// Returns the first input wire address array (`len == gate_count`).
    #[inline]
    pub fn in1(&self) -> &[u32] {
        &self.in1
    }

    /// Returns the second input wire address array (`len == gate_count`).
    #[inline]
    pub fn in2(&self) -> &[u32] {
        &self.in2
    }

    /// Returns the output wire address array (`len == gate_count`).
    #[inline]
    pub fn out(&self) -> &[u32] {
        &self.out
    }

    /// Returns the packed gate-type bitmap (`0 = XOR`, `1 = AND`, LSB-first per byte).
    #[inline]
    pub fn types(&self) -> &[u8] {
        &self.types
    }

    /// Returns the number of gates in this chunk.
    #[inline]
    pub fn gate_count(&self) -> u32 {
        self.gate_count
    }

    /// Returns the number of AND gates in this chunk.
    #[inline]
    pub fn and_count(&self) -> u32 {
        self.and_count
    }

    /// Returns the validated exclusive upper bound (`scratch_space`) on all wire addresses.
    #[inline]
    pub fn scratch_space(&self) -> u32 {
        self.scratch_space
    }

    /// Returns the starting global gate counter (`gate_ctr`) for gate `0` of this chunk.
    #[inline]
    pub fn gate_ctr_start(&self) -> u64 {
        self.gate_ctr_start
    }

    /// Returns `true` if gate `idx` is an AND gate, or `false` for XOR.
    ///
    /// # Panics
    ///
    /// Panics if `idx >= self.gate_count() as usize`.
    #[inline]
    pub fn is_and(&self, idx: usize) -> bool {
        debug_assert!(idx < self.gate_count as usize);
        ((self.types[idx >> 3] >> (idx & 7)) & 1) != 0
    }
}

/// Fast word-level popcount over a byte slice using `u64::count_ones`.
#[inline]
pub(crate) fn popcount_bytes(bytes: &[u8]) -> u32 {
    let (chunks, rem) = bytes.as_chunks::<8>();
    let mut total: u32 = 0;
    for &word in chunks {
        total += u64::from_ne_bytes(word).count_ones();
    }
    for &b in rem {
        total += b.count_ones();
    }
    total
}

/// Encodes a signed 33-bit wire delta (`-u32::MAX..=u32::MAX`) into zigzag `u64`.
#[inline]
fn zigzag_encode(delta: i64) -> u64 {
    ((delta << 1) ^ (delta >> 63)) as u64
}

/// Decodes a zigzag `u64` back into a signed `i64` delta.
#[inline]
fn zigzag_decode(zz: u64) -> i64 {
    ((zz >> 1) as i64) ^ (-((zz & 1) as i64))
}

/// Appends an unsigned LEB128 varint (at most 5 bytes for 33-bit zigzag wire deltas).
#[inline]
fn write_varint(mut v: u64, dst: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            dst.push(byte);
        } else {
            dst.push(byte);
            break;
        }
    }
}

/// Reads a canonical unsigned LEB128 varint up to 5 bytes, rejecting truncated or overlong forms.
#[inline]
fn read_varint(src: &[u8], cursor: &mut usize, context: &'static str) -> Result<u64, V6Error> {
    let mut acc: u64 = 0;
    for byte_idx in 0..5usize {
        let Some(&b) = src.get(*cursor) else {
            return Err(V6Error::TruncatedPayload { context });
        };
        *cursor += 1;

        if byte_idx == 4 {
            // Maximum zigzag delta for u32 is 2 * u32::MAX = 0x1_FFFF_FFFE (33 bits),
            // so the 5th byte may only carry bits [28..33] (value 1..=0x1F) with no continuation bit.
            if (b & 0x80) != 0 || b > 0x1F {
                return Err(V6Error::OverlongVarint { context });
            }
        }
        // Reject non-canonical trailing zero bytes in multi-byte encodings.
        if byte_idx > 0 && b == 0 {
            return Err(V6Error::OverlongVarint { context });
        }

        acc |= ((b & 0x7F) as u64) << (byte_idx * 7);
        if (b & 0x80) == 0 {
            return Ok(acc);
        }
    }
    Err(V6Error::OverlongVarint { context })
}

/// Encodes one SoA wire lane using sequential delta + zigzag varint coding.
fn encode_delta_lane(lane: &[u32], dst: &mut Vec<u8>) {
    let mut prev: i64 = 0;
    for &w in lane {
        let cur = w as i64;
        let delta = cur - prev;
        write_varint(zigzag_encode(delta), dst);
        prev = cur;
    }
}

/// Decodes `n` wire addresses from a delta + zigzag varint lane into `out` fail-closed.
fn decode_delta_lane_into(
    src: &[u8],
    cursor: &mut usize,
    n: usize,
    out: &mut Vec<u32>,
    context: &'static str,
) -> Result<(), V6Error> {
    out.clear();
    out.reserve(n);
    let mut prev: i64 = 0;
    for _ in 0..n {
        let zz = read_varint(src, cursor, context)?;
        let delta = zigzag_decode(zz);
        let cur = prev
            .checked_add(delta)
            .ok_or(V6Error::ArithmeticOverflow { context })?;
        if !(0..=(u32::MAX as i64)).contains(&cur) {
            return Err(V6Error::OverlongVarint { context });
        }
        out.push(cur as u32);
        prev = cur;
    }
    Ok(())
}

/// Encodes a flat SoA gate chunk, automatically selecting `SoaDeltaZstd` or `RawFlatSoA`.
///
/// Delta-codes `in1`, `in2`, and `out` as zigzag varints, appends `types`, and compresses with
/// Zstd. Falls back to uncompressed [`ChunkKind::RawFlatSoA`] whenever Zstd does not shrink the
/// payload below the raw SoA size.
pub fn encode_flat_chunk(
    in1: &[u32],
    in2: &[u32],
    out: &[u32],
    types: &[u8],
    zstd_level: i32,
) -> Result<(ChunkKind, Vec<u8>), V6Error> {
    let n = in1.len();
    if n == 0 {
        return Err(V6Error::WriterStateError {
            reason: "cannot encode an empty flat chunk",
        });
    }
    if n > MAX_CHUNK_GATES as usize {
        return Err(V6Error::LimitExceeded {
            what: "flat chunk gate_count",
            actual: n as u64,
            limit: MAX_CHUNK_GATES as u64,
        });
    }
    if in2.len() != n || out.len() != n {
        return Err(V6Error::WriterStateError {
            reason: "SoA lane lengths do not match",
        });
    }
    let expected_types_len = n.div_ceil(8);
    if types.len() != expected_types_len {
        return Err(V6Error::WriterStateError {
            reason: "types bitmap length does not match gate_count",
        });
    }
    let rem = n & 7;
    if rem != 0 {
        let unused_mask = !((1u8 << rem) - 1);
        if (types[expected_types_len - 1] & unused_mask) != 0 {
            return Err(V6Error::WriterStateError {
                reason: "types bitmap contains non-zero trailing unused bits",
            });
        }
    }

    let raw_len = n
        .checked_mul(12)
        .and_then(|v| v.checked_add(expected_types_len))
        .ok_or(V6Error::ArithmeticOverflow {
            context: "encode_flat_chunk raw_len",
        })?;

    // Encode delta zigzag varints + types bitmap.
    let mut delta_buf = Vec::with_capacity(n.saturating_mul(4).saturating_add(expected_types_len));
    encode_delta_lane(in1, &mut delta_buf);
    encode_delta_lane(in2, &mut delta_buf);
    encode_delta_lane(out, &mut delta_buf);
    delta_buf.extend_from_slice(types);

    let compressed = zstd::bulk::compress(&delta_buf, zstd_level).map_err(V6Error::ZstdCompress)?;

    if compressed.len() < raw_len {
        Ok((ChunkKind::SoaDeltaZstd, compressed))
    } else {
        let mut raw = Vec::with_capacity(raw_len);
        for &w in in1 {
            raw.extend_from_slice(&w.to_le_bytes());
        }
        for &w in in2 {
            raw.extend_from_slice(&w.to_le_bytes());
        }
        for &w in out {
            raw.extend_from_slice(&w.to_le_bytes());
        }
        raw.extend_from_slice(types);
        Ok((ChunkKind::RawFlatSoA, raw))
    }
}

/// Decodes and validates a flat SoA chunk (`RawFlatSoA` or `SoaDeltaZstd`) into [`ValidatedChunk`].
#[allow(clippy::too_many_arguments)]
pub fn decode_flat_chunk(
    kind: ChunkKind,
    payload: &[u8],
    gate_count: u32,
    expected_and_count: u32,
    gate_ctr_start: u64,
    scratch_space: u64,
    primary_inputs: u64,
    sink_slot: u32,
) -> Result<ValidatedChunk, V6Error> {
    let mut decompressor = zstd::bulk::Decompressor::new().map_err(V6Error::ZstdDecompress)?;
    decode_flat_chunk_with_decompressor(
        &mut decompressor,
        None,
        kind,
        payload,
        gate_count,
        expected_and_count,
        gate_ctr_start,
        scratch_space,
        primary_inputs,
        sink_slot,
    )
}

/// Decodes a flat chunk reusing a caller-owned `zstd::bulk::Decompressor` and optional buffer pool.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_flat_chunk_with_decompressor(
    decompressor: &mut zstd::bulk::Decompressor<'_>,
    pool: Option<&SliceBufferPool>,
    kind: ChunkKind,
    payload: &[u8],
    gate_count: u32,
    expected_and_count: u32,
    gate_ctr_start: u64,
    scratch_space: u64,
    primary_inputs: u64,
    sink_slot: u32,
) -> Result<ValidatedChunk, V6Error> {
    if gate_count == 0 {
        return Err(V6Error::ChunkValidation {
            gate_index: 0,
            reason: "chunk gate_count must be >= 1",
        });
    }
    if gate_count > MAX_CHUNK_GATES {
        return Err(V6Error::LimitExceeded {
            what: "flat chunk gate_count",
            actual: gate_count as u64,
            limit: MAX_CHUNK_GATES as u64,
        });
    }
    if payload.len() > MAX_CHUNK_PAYLOAD_BYTES {
        return Err(V6Error::LimitExceeded {
            what: "flat chunk payload bytes",
            actual: payload.len() as u64,
            limit: MAX_CHUNK_PAYLOAD_BYTES as u64,
        });
    }

    let n = gate_count as usize;
    let types_len = n.div_ceil(8);
    let (mut bufs, pool_return) = match pool {
        Some(p) => p.checkout_for_slice(n),
        None => (PooledSliceBuffers::with_capacity(n), None),
    };

    match kind {
        ChunkKind::RawFlatSoA => {
            let expected_len = n
                .checked_mul(12)
                .and_then(|v| v.checked_add(types_len))
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "RawFlatSoA expected_len",
                })?;
            if payload.len() < expected_len {
                return Err(V6Error::TruncatedPayload {
                    context: "RawFlatSoA",
                });
            }
            if payload.len() > expected_len {
                return Err(V6Error::UnexpectedTrailingBytes {
                    context: "RawFlatSoA",
                    remaining: payload.len() - expected_len,
                });
            }

            let lane_bytes = n * 4;
            bufs.in1.reserve(n);
            bufs.in2.reserve(n);
            bufs.out.reserve(n);
            bufs.types.reserve(types_len);

            for &chunk in payload[0..lane_bytes].as_chunks::<4>().0 {
                bufs.in1.push(u32::from_le_bytes(chunk));
            }
            for &chunk in payload[lane_bytes..lane_bytes * 2].as_chunks::<4>().0 {
                bufs.in2.push(u32::from_le_bytes(chunk));
            }
            for &chunk in payload[lane_bytes * 2..lane_bytes * 3].as_chunks::<4>().0 {
                bufs.out.push(u32::from_le_bytes(chunk));
            }
            bufs.types
                .extend_from_slice(&payload[lane_bytes * 3..expected_len]);

            ValidatedChunk::validate_and_new_pooled(
                bufs.in1,
                bufs.in2,
                bufs.out,
                bufs.types,
                gate_ctr_start,
                gate_count,
                expected_and_count,
                scratch_space,
                primary_inputs,
                sink_slot,
                pool_return,
            )
        }
        ChunkKind::SoaDeltaZstd => {
            // Maximum possible uncompressed size: 3 lanes * 5 bytes/varint + types bitmap.
            let max_uncompressed = n
                .checked_mul(15)
                .and_then(|v| v.checked_add(types_len))
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "SoaDeltaZstd max_uncompressed",
                })?;

            let declared_size = validate_single_standard_zstd_frame(
                payload,
                max_uncompressed as u64,
                "SoaDeltaZstd",
            )?;

            let decompressed = decompressor
                .decompress(payload, declared_size as usize)
                .map_err(V6Error::ZstdDecompress)?;
            if decompressed.len() as u64 != declared_size {
                return Err(V6Error::TruncatedPayload {
                    context: "SoaDeltaZstd frame length",
                });
            }

            let mut cursor = 0usize;
            decode_delta_lane_into(
                &decompressed,
                &mut cursor,
                n,
                &mut bufs.in1,
                "SoaDeltaZstd.in1",
            )?;
            decode_delta_lane_into(
                &decompressed,
                &mut cursor,
                n,
                &mut bufs.in2,
                "SoaDeltaZstd.in2",
            )?;
            decode_delta_lane_into(
                &decompressed,
                &mut cursor,
                n,
                &mut bufs.out,
                "SoaDeltaZstd.out",
            )?;

            let remaining = decompressed.len() - cursor;
            if remaining < types_len {
                return Err(V6Error::TruncatedPayload {
                    context: "SoaDeltaZstd.types",
                });
            }
            if remaining > types_len {
                return Err(V6Error::UnexpectedTrailingBytes {
                    context: "SoaDeltaZstd",
                    remaining: remaining - types_len,
                });
            }
            bufs.types
                .extend_from_slice(&decompressed[cursor..cursor + types_len]);

            ValidatedChunk::validate_and_new_pooled(
                bufs.in1,
                bufs.in2,
                bufs.out,
                bufs.types,
                gate_ctr_start,
                gate_count,
                expected_and_count,
                scratch_space,
                primary_inputs,
                sink_slot,
                pool_return,
            )
        }
        ChunkKind::GadgetCalls => Err(V6Error::UnknownChunkKind {
            raw: kind.to_flags(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{DEFAULT_ZSTD_LEVEL, NO_SINK_SLOT};

    #[test]
    fn zigzag_varint_extremes_roundtrip() {
        let cases: &[u32] = &[0, 1, 2, 127, 128, 65_535, 1_000_000, u32::MAX - 1, u32::MAX];
        let mut buf = Vec::new();
        encode_delta_lane(cases, &mut buf);
        let mut cursor = 0;
        let mut decoded = Vec::new();
        decode_delta_lane_into(&buf, &mut cursor, cases.len(), &mut decoded, "test").unwrap();
        assert_eq!(decoded, cases);
        assert_eq!(cursor, buf.len());

        // Worst-case swing: 0 -> u32::MAX -> 0
        let swing = [0u32, u32::MAX, 0u32, u32::MAX];
        let mut buf2 = Vec::new();
        encode_delta_lane(&swing, &mut buf2);
        let mut cursor2 = 0;
        let mut decoded2 = Vec::new();
        decode_delta_lane_into(&buf2, &mut cursor2, swing.len(), &mut decoded2, "swing").unwrap();
        assert_eq!(decoded2, swing);
        assert_eq!(cursor2, buf2.len());
    }

    #[test]
    fn rejects_overlong_and_truncated_varints() {
        // Non-canonical trailing 0 byte: [0x80, 0x00] encodes 0 in 2 bytes.
        let mut c = 0;
        assert!(matches!(
            read_varint(&[0x80, 0x00], &mut c, "t"),
            Err(V6Error::OverlongVarint { .. })
        ));
        // Overlong 5th byte with continuation bit.
        c = 0;
        assert!(matches!(
            read_varint(&[0x81, 0x81, 0x81, 0x81, 0x81], &mut c, "t"),
            Err(V6Error::OverlongVarint { .. })
        ));
        // Truncated varint.
        c = 0;
        assert!(matches!(
            read_varint(&[0x81], &mut c, "t"),
            Err(V6Error::TruncatedPayload { .. })
        ));
    }

    #[test]
    fn validated_chunk_enforces_all_safety_invariants() {
        // Valid 2-gate chunk: primary_inputs = 2 -> inputs at 2, 3; writable starts at 4; sink = 9; scratch = 10.
        let ok = ValidatedChunk::validate_and_new(
            vec![2, 4],
            vec![3, 1],
            vec![4, 9],
            vec![0b01],
            0,
            2,
            1,
            10,
            2,
            9,
        );
        assert!(ok.is_ok());
        assert_eq!(ok.unwrap().scratch_space(), 10);

        // Rejects reading sink_slot.
        let err =
            ValidatedChunk::validate_and_new(vec![9], vec![3], vec![4], vec![0], 0, 1, 0, 10, 2, 9);
        assert!(matches!(err, Err(V6Error::ChunkValidation { .. })));

        // Rejects overwriting constant 0/1 or primary input.
        for bad_out in [0u32, 1, 2, 3] {
            let err = ValidatedChunk::validate_and_new(
                vec![2],
                vec![3],
                vec![bad_out],
                vec![0],
                0,
                1,
                0,
                10,
                2,
                NO_SINK_SLOT,
            );
            assert!(matches!(err, Err(V6Error::ChunkValidation { .. })));
        }

        // Rejects non-zero trailing unused bits in types bitmap.
        let err = ValidatedChunk::validate_and_new(
            vec![2],
            vec![3],
            vec![4],
            vec![0b10],
            0,
            1,
            0,
            10,
            2,
            NO_SINK_SLOT,
        );
        assert!(matches!(err, Err(V6Error::ChunkValidation { .. })));
    }

    #[test]
    fn encode_falls_back_to_raw_on_tiny_incompressible_chunk() {
        // 1 gate has raw size 13 bytes; zstd frame header alone is larger.
        let (kind, payload) =
            encode_flat_chunk(&[2], &[3], &[4], &[1], DEFAULT_ZSTD_LEVEL).unwrap();
        assert_eq!(kind, ChunkKind::RawFlatSoA);
        let decoded = decode_flat_chunk(kind, &payload, 1, 1, 42, 10, 2, NO_SINK_SLOT).unwrap();
        assert_eq!(decoded.gate_ctr_start(), 42);
        assert_eq!(decoded.in1(), &[2]);
        assert_eq!(decoded.in2(), &[3]);
        assert_eq!(decoded.out(), &[4]);
        assert_eq!(decoded.and_count(), 1);
    }

    #[test]
    fn slice_buffer_pool_recycles_on_drop_and_uses_exact_fit_for_tiny_slices() {
        let pool = SliceBufferPool::new(128);
        let (mut b, ret) = pool.checkout_for_slice(128);
        assert!(b.in1.capacity() >= 128);
        assert!(ret.is_some());
        b.in1.extend_from_slice(&[2, 2, 2, 2]);
        b.in2.extend_from_slice(&[3, 3, 3, 3]);
        b.out.extend_from_slice(&[4, 4, 4, 4]);
        b.types.push(0b0101);
        let chunk = ValidatedChunk::from_verified_gadget_expansion(
            b.in1, b.in2, b.out, b.types, 0, 4, 2, 10, ret,
        );
        drop(chunk);
        // Returned buffer is now available in the pool without re-allocating.
        let recycled = pool.rx.try_recv().unwrap();
        assert!(recycled.is_some());

        // Adversarial tiny slices under a 32K pool must NOT over-allocate or pool-recycle.
        let big_pool = SliceBufferPool::new(32_768);
        let (tiny, tiny_ret) = big_pool.checkout_for_slice(1);
        assert!(tiny_ret.is_none());
        assert!(tiny.in1.capacity() < 64);
    }
}
