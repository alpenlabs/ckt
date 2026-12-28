//! Mode-A AND-neutral gadget table (`GDGT`) and lazy zero-revalidation expansion (`GadgetCalls`).
//!
//! Gadgets use a bounded local `u16` address space (`<= MAX_GADGET_LOCAL_SLOTS`) partitioned as:
//! - `0`: constant false (maps to global `0`)
//! - `1`: constant true (maps to global `1`)
//! - `2 .. 2 + num_inputs`: gadget inputs (mapped to [`GadgetCall::inputs`])
//! - `2 + num_inputs .. 2 + num_inputs + num_outputs`: gadget outputs (mapped to [`GadgetCall::outputs`])
//! - `2 + num_inputs + num_outputs .. local_scratch_space`: internal temporaries (mapped linearly
//!   to `[GadgetCall::local_scratch_base .. local_scratch_base + local_internal_slots)`)
//! - [`LOCAL_SINK_SLOT`] (`u16::MAX`): optional dead-gate sink (maps to global `sink_slot`, never read)

use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;

use crate::codec::{
    PooledSliceBuffers, SliceBufferPool, ValidatedChunk, popcount_bytes,
    validate_single_standard_zstd_frame,
};
use crate::constants::{
    DEFAULT_CHUNK_GATES, DEFAULT_ZSTD_LEVEL, LOCAL_SINK_SLOT, MAX_CHUNK_PAYLOAD_BYTES,
    MAX_GADGET_CALLS_DECOMPRESSED_BYTES, MAX_GADGET_CHUNK_GATES, MAX_GADGET_DECOMPRESSED_BYTES,
    MAX_GADGET_GATES, MAX_GADGET_LOCAL_SLOTS, MAX_GADGET_SECTION_BYTES, NO_SINK_SLOT,
};
use crate::error::V6Error;

const DOMAIN_GADGET_ID: &[u8] = b"CKT6\x00GADGET\x01";
const BINDING_TAG_SPAN: u8 = 0;
const BINDING_TAG_SCATTER: u8 = 1;
const BINDING_TAG_CONST_BITS: u8 = 3;
const GADGET_CALLS_ENCODING_RAW: u8 = 0;
const GADGET_CALLS_ENCODING_ZSTD: u8 = 1;
const GADGET_CALLS_ENVELOPE_LEN: usize = 5;

/// Content-addressed leaf subcircuit gadget stored inside the `GDGT` section.
///
/// Gadgets are strictly 1-level acyclic leaf circuits (no nested `GadgetCall`s), with validated
/// write-before-read local slots and immutable constant/input slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GadgetDef {
    /// Content-addressed BLAKE3 digest of canonical local bytecode and I/O arity.
    pub id: [u8; 32],
    /// Number of gadget input wires (`2 .. 2 + num_inputs`).
    pub num_inputs: u16,
    /// Number of gadget output wires (`2 + num_inputs .. 2 + num_inputs + num_outputs`).
    pub num_outputs: u16,
    /// Total local slot count (`<= MAX_GADGET_LOCAL_SLOTS`).
    pub local_scratch_space: u16,
    /// First local input wire address for each gate.
    pub in1: Vec<u16>,
    /// Second local input wire address for each gate.
    pub in2: Vec<u16>,
    /// Output local wire address for each gate (or [`LOCAL_SINK_SLOT`]).
    pub out: Vec<u16>,
    /// Packed gate-type bitmap (`0 = XOR`, `1 = AND`, LSB-first per byte).
    pub types: Vec<u8>,
    /// Total number of AND gates inside this gadget.
    pub and_count: u32,
    /// Per-output flag indicating whether a later gate inside this gadget reads that output.
    output_is_read: Vec<bool>,
    /// Cached flag indicating whether any gate in this gadget targets [`LOCAL_SINK_SLOT`].
    uses_local_sink: bool,
}

impl GadgetDef {
    /// Constructs, validates, and content-addresses a new [`GadgetDef`].
    pub fn new(
        num_inputs: u16,
        num_outputs: u16,
        local_scratch_space: u16,
        in1: Vec<u16>,
        in2: Vec<u16>,
        out: Vec<u16>,
        types: Vec<u8>,
    ) -> Result<Self, V6Error> {
        let and_count: u32 = popcount_bytes(&types);
        let id = Self::compute_id(
            num_inputs,
            num_outputs,
            local_scratch_space,
            &in1,
            &in2,
            &out,
            &types,
        );
        let mut gadget = Self {
            id,
            num_inputs,
            num_outputs,
            local_scratch_space,
            in1,
            in2,
            out,
            types,
            and_count,
            output_is_read: Vec::new(),
            uses_local_sink: false,
        };
        let (output_is_read, uses_local_sink) = gadget.validate_and_compute_metadata(0)?;
        gadget.output_is_read = output_is_read;
        gadget.uses_local_sink = uses_local_sink;
        Ok(gadget)
    }

    /// Computes the canonical content-addressed BLAKE3 digest for a gadget definition.
    pub fn compute_id(
        num_inputs: u16,
        num_outputs: u16,
        local_scratch_space: u16,
        in1: &[u16],
        in2: &[u16],
        out: &[u16],
        types: &[u8],
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_GADGET_ID);
        hasher.update(&num_inputs.to_le_bytes());
        hasher.update(&num_outputs.to_le_bytes());
        hasher.update(&local_scratch_space.to_le_bytes());
        hasher.update(&(in1.len() as u32).to_le_bytes());
        for &w in in1 {
            hasher.update(&w.to_le_bytes());
        }
        for &w in in2 {
            hasher.update(&w.to_le_bytes());
        }
        for &w in out {
            hasher.update(&w.to_le_bytes());
        }
        hasher.update(types);
        *hasher.finalize().as_bytes()
    }

    /// Returns the number of gates in this gadget.
    #[inline]
    pub fn gate_count(&self) -> u32 {
        self.in1.len() as u32
    }

    /// Returns the number of internal temporary local slots beyond constants, inputs, and outputs.
    #[inline]
    pub fn local_internal_slots(&self) -> u16 {
        let fixed = 2u16 + self.num_inputs + self.num_outputs;
        self.local_scratch_space - fixed
    }

    /// Returns `true` if any gate in this gadget targets [`LOCAL_SINK_SLOT`].
    #[inline]
    pub fn uses_local_sink(&self) -> bool {
        self.uses_local_sink
    }

    /// Returns a per-output slice indicating which gadget outputs are read by later gates.
    #[inline]
    pub fn output_is_read(&self) -> &[bool] {
        &self.output_is_read
    }

    /// Validates every structural, write-before-read, immutability, and digest invariant.
    pub fn validate(&self, gadget_idx: u32) -> Result<(), V6Error> {
        let _ = self.validate_and_compute_metadata(gadget_idx)?;
        Ok(())
    }

    fn validate_and_compute_metadata(&self, gadget_idx: u32) -> Result<(Vec<bool>, bool), V6Error> {
        if self.local_scratch_space > MAX_GADGET_LOCAL_SLOTS {
            return Err(V6Error::LimitExceeded {
                what: "GadgetDef.local_scratch_space",
                actual: self.local_scratch_space as u64,
                limit: MAX_GADGET_LOCAL_SLOTS as u64,
            });
        }

        let input_end = 2u16
            .checked_add(self.num_inputs)
            .ok_or(V6Error::InvalidGadget {
                gadget_idx,
                reason: "2 + num_inputs overflowed u16",
            })?;
        let output_end = input_end
            .checked_add(self.num_outputs)
            .ok_or(V6Error::InvalidGadget {
                gadget_idx,
                reason: "2 + num_inputs + num_outputs overflowed u16",
            })?;
        if self.local_scratch_space < output_end {
            return Err(V6Error::InvalidGadget {
                gadget_idx,
                reason: "local_scratch_space smaller than 2 + num_inputs + num_outputs",
            });
        }

        let n = self.in1.len();
        if n == 0 {
            return Err(V6Error::InvalidGadget {
                gadget_idx,
                reason: "gadget must contain at least one gate",
            });
        }
        if n > MAX_GADGET_GATES as usize {
            return Err(V6Error::LimitExceeded {
                what: "GadgetDef.gate_count",
                actual: n as u64,
                limit: MAX_GADGET_GATES as u64,
            });
        }
        if self.in2.len() != n || self.out.len() != n {
            return Err(V6Error::InvalidGadget {
                gadget_idx,
                reason: "local SoA lane lengths do not match",
            });
        }

        let expected_types_len = n.div_ceil(8);
        if self.types.len() != expected_types_len {
            return Err(V6Error::InvalidGadget {
                gadget_idx,
                reason: "types bitmap length does not match gate_count",
            });
        }
        let rem = n & 7;
        if rem != 0 {
            let unused_mask = !((1u8 << rem) - 1);
            if (self.types[expected_types_len - 1] & unused_mask) != 0 {
                return Err(V6Error::InvalidGadget {
                    gadget_idx,
                    reason: "types bitmap has non-zero trailing unused bits",
                });
            }
        }

        let actual_ands: u32 = popcount_bytes(&self.types);
        if actual_ands != self.and_count {
            return Err(V6Error::InvalidGadget {
                gadget_idx,
                reason: "and_count does not match types bitmap popcount",
            });
        }

        // Enforce write-before-read and constant/input immutability over local slots.
        let mut initialized = vec![false; self.local_scratch_space as usize];
        initialized[0] = true;
        initialized[1] = true;
        for slot in initialized.iter_mut().take(input_end as usize).skip(2) {
            *slot = true;
        }
        let mut output_is_read = vec![false; self.num_outputs as usize];
        let mut uses_local_sink = false;

        for i in 0..n {
            let a = self.in1[i];
            let b = self.in2[i];
            let o = self.out[i];

            if a >= self.local_scratch_space || !initialized[a as usize] {
                return Err(V6Error::InvalidGadget {
                    gadget_idx,
                    reason: "in1 reads out-of-bounds or uninitialized local wire",
                });
            }
            if b >= self.local_scratch_space || !initialized[b as usize] {
                return Err(V6Error::InvalidGadget {
                    gadget_idx,
                    reason: "in2 reads out-of-bounds or uninitialized local wire",
                });
            }
            if a >= input_end && a < output_end {
                output_is_read[(a - input_end) as usize] = true;
            }
            if b >= input_end && b < output_end {
                output_is_read[(b - input_end) as usize] = true;
            }

            if o == LOCAL_SINK_SLOT {
                uses_local_sink = true;
            } else {
                if o < input_end {
                    return Err(V6Error::InvalidGadget {
                        gadget_idx,
                        reason: "out overwrites constant or gadget input slot",
                    });
                }
                if o >= self.local_scratch_space {
                    return Err(V6Error::InvalidGadget {
                        gadget_idx,
                        reason: "out exceeds local_scratch_space",
                    });
                }
                initialized[o as usize] = true;
            }
        }

        // Verify every declared gadget output slot was written before return.
        for slot in initialized
            .iter()
            .take(output_end as usize)
            .skip(input_end as usize)
        {
            if !*slot {
                return Err(V6Error::InvalidGadget {
                    gadget_idx,
                    reason: "gadget leaves a declared output slot uninitialized",
                });
            }
        }

        let expected_id = Self::compute_id(
            self.num_inputs,
            self.num_outputs,
            self.local_scratch_space,
            &self.in1,
            &self.in2,
            &self.out,
            &self.types,
        );
        if self.id != expected_id {
            return Err(V6Error::GadgetDigestMismatch { gadget_idx });
        }

        Ok((output_is_read, uses_local_sink))
    }
}

/// Content-addressed table of validated leaf gadgets serialized into `GDGT`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GadgetTable {
    gadgets: Vec<GadgetDef>,
    id_to_index: HashMap<[u8; 32], u32>,
}

impl GadgetTable {
    /// Creates an empty gadget table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of registered gadgets.
    #[inline]
    pub fn len(&self) -> usize {
        self.gadgets.len()
    }

    /// Returns `true` if no gadgets have been registered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.gadgets.is_empty()
    }

    /// Returns the gadget at `index`, if present.
    #[inline]
    pub fn get(&self, index: u32) -> Option<&GadgetDef> {
        self.gadgets.get(index as usize)
    }

    /// Returns all registered gadgets in table index order.
    #[inline]
    pub fn gadgets(&self) -> &[GadgetDef] {
        &self.gadgets
    }

    /// Registers a gadget, deduplicating by content-addressed `id`.
    pub fn register(&mut self, mut gadget: GadgetDef) -> Result<u32, V6Error> {
        let next_idx = u32::try_from(self.gadgets.len()).map_err(|_| V6Error::LimitExceeded {
            what: "GadgetTable.len",
            actual: self.gadgets.len() as u64,
            limit: u32::MAX as u64,
        })?;
        let (output_is_read, uses_local_sink) = gadget.validate_and_compute_metadata(next_idx)?;
        gadget.output_is_read = output_is_read;
        gadget.uses_local_sink = uses_local_sink;

        if let Some(&existing) = self.id_to_index.get(&gadget.id) {
            return Ok(existing);
        }

        self.id_to_index.insert(gadget.id, next_idx);
        self.gadgets.push(gadget);
        Ok(next_idx)
    }

    /// Serializes and Zstd-compresses this table for storage in the `GDGT` section.
    pub fn to_section_bytes(&self, zstd_level: i32) -> Result<Vec<u8>, V6Error> {
        let mut raw = Vec::new();
        let count = u32::try_from(self.gadgets.len()).map_err(|_| V6Error::LimitExceeded {
            what: "GadgetTable.len",
            actual: self.gadgets.len() as u64,
            limit: u32::MAX as u64,
        })?;
        raw.extend_from_slice(&count.to_le_bytes());

        for gadget in &self.gadgets {
            let gate_count = gadget.gate_count();
            raw.extend_from_slice(&gadget.id);
            raw.extend_from_slice(&gadget.num_inputs.to_le_bytes());
            raw.extend_from_slice(&gadget.num_outputs.to_le_bytes());
            raw.extend_from_slice(&gadget.local_scratch_space.to_le_bytes());
            raw.extend_from_slice(&gate_count.to_le_bytes());
            raw.extend_from_slice(&gadget.and_count.to_le_bytes());
            for &w in &gadget.in1 {
                raw.extend_from_slice(&w.to_le_bytes());
            }
            for &w in &gadget.in2 {
                raw.extend_from_slice(&w.to_le_bytes());
            }
            for &w in &gadget.out {
                raw.extend_from_slice(&w.to_le_bytes());
            }
            raw.extend_from_slice(&gadget.types);

            if raw.len() > MAX_GADGET_DECOMPRESSED_BYTES {
                return Err(V6Error::LimitExceeded {
                    what: "GDGT decompressed bytes",
                    actual: raw.len() as u64,
                    limit: MAX_GADGET_DECOMPRESSED_BYTES as u64,
                });
            }
        }

        let compressed = zstd::bulk::compress(&raw, zstd_level).map_err(V6Error::ZstdCompress)?;
        let total_len = compressed
            .len()
            .checked_add(8)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "GDGT section len",
            })?;
        if total_len > MAX_GADGET_SECTION_BYTES {
            return Err(V6Error::LimitExceeded {
                what: "GDGT compressed section bytes",
                actual: total_len as u64,
                limit: MAX_GADGET_SECTION_BYTES as u64,
            });
        }

        let mut section = Vec::with_capacity(total_len);
        section.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        section.extend_from_slice(&compressed);
        Ok(section)
    }

    /// Deserializes and validates every gadget in a `GDGT` section fail-closed.
    ///
    /// Stream-decodes the validated single Zstd frame incrementally without upfront allocation of
    /// `uncompressed_len`, preventing OOM from truncated frames claiming a large content size.
    pub fn from_section_bytes(bytes: &[u8]) -> Result<Self, V6Error> {
        if bytes.len() > MAX_GADGET_SECTION_BYTES {
            return Err(V6Error::LimitExceeded {
                what: "GDGT section bytes",
                actual: bytes.len() as u64,
                limit: MAX_GADGET_SECTION_BYTES as u64,
            });
        }
        if bytes.len() < 8 {
            return Err(V6Error::TruncatedPayload {
                context: "GDGT section header",
            });
        }

        let uncompressed_len = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        if uncompressed_len > MAX_GADGET_DECOMPRESSED_BYTES as u64 {
            return Err(V6Error::LimitExceeded {
                what: "GDGT decompressed bytes",
                actual: uncompressed_len,
                limit: MAX_GADGET_DECOMPRESSED_BYTES as u64,
            });
        }

        let zstd_payload = &bytes[8..];
        let frame_size = validate_single_standard_zstd_frame(
            zstd_payload,
            MAX_GADGET_DECOMPRESSED_BYTES as u64,
            "GDGT",
        )?;
        if frame_size != uncompressed_len {
            return Err(V6Error::InvalidGadget {
                gadget_idx: 0,
                reason: "GDGT header uncompressed_len does not match zstd frame content size",
            });
        }

        let decoder =
            zstd::stream::read::Decoder::new(zstd_payload).map_err(V6Error::ZstdDecompress)?;
        let mut reader =
            BoundedStreamReader::new(decoder.take(uncompressed_len + 1), uncompressed_len);

        let gadget_count = reader.read_u32("GDGT.gadget_count")?;
        if gadget_count == 0 {
            return Err(V6Error::InvalidGadget {
                gadget_idx: 0,
                reason: "GDGT section must contain at least one gadget",
            });
        }

        // Each gadget requires at least 46 header bytes + 7 body bytes (1 gate) = 53 bytes.
        let min_gadget_bytes =
            (gadget_count as u64)
                .checked_mul(53)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "GDGT min_gadget_bytes",
                })?;
        if min_gadget_bytes > reader.remaining_budget() {
            return Err(V6Error::TruncatedPayload {
                context: "GDGT.gadget_count",
            });
        }

        let mut table = Self::new();
        for gadget_idx in 0..gadget_count {
            let id = reader.read_bytes_32("GadgetDef.id")?;
            let num_inputs = reader.read_u16("GadgetDef.num_inputs")?;
            let num_outputs = reader.read_u16("GadgetDef.num_outputs")?;
            let local_scratch_space = reader.read_u16("GadgetDef.local_scratch_space")?;
            let gate_count = reader.read_u32("GadgetDef.gate_count")?;
            let and_count = reader.read_u32("GadgetDef.and_count")?;

            if local_scratch_space > MAX_GADGET_LOCAL_SLOTS {
                return Err(V6Error::LimitExceeded {
                    what: "GadgetDef.local_scratch_space",
                    actual: local_scratch_space as u64,
                    limit: MAX_GADGET_LOCAL_SLOTS as u64,
                });
            }
            if gate_count == 0 {
                return Err(V6Error::InvalidGadget {
                    gadget_idx,
                    reason: "gadget must contain at least one gate",
                });
            }
            if gate_count > MAX_GADGET_GATES {
                return Err(V6Error::LimitExceeded {
                    what: "GadgetDef.gate_count",
                    actual: gate_count as u64,
                    limit: MAX_GADGET_GATES as u64,
                });
            }

            let n = gate_count as usize;
            let types_len = n.div_ceil(8);
            let lane_bytes = n.checked_mul(2).ok_or(V6Error::ArithmeticOverflow {
                context: "GadgetDef lane_bytes",
            })?;
            let body_bytes = lane_bytes
                .checked_mul(3)
                .and_then(|v| v.checked_add(types_len))
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "GadgetDef body_bytes",
                })?;
            if (body_bytes as u64) > reader.remaining_budget() {
                return Err(V6Error::TruncatedPayload {
                    context: "GadgetDef gate body",
                });
            }

            let in1 = reader.read_u16_vec(n, "GadgetDef.in1")?;
            let in2 = reader.read_u16_vec(n, "GadgetDef.in2")?;
            let out = reader.read_u16_vec(n, "GadgetDef.out")?;
            let types = reader.read_exact_vec(types_len, "GadgetDef.types")?;

            let mut gadget = GadgetDef {
                id,
                num_inputs,
                num_outputs,
                local_scratch_space,
                in1,
                in2,
                out,
                types,
                and_count,
                output_is_read: Vec::new(),
                uses_local_sink: false,
            };
            let (output_is_read, uses_local_sink) =
                gadget.validate_and_compute_metadata(gadget_idx)?;
            gadget.output_is_read = output_is_read;
            gadget.uses_local_sink = uses_local_sink;
            if table.id_to_index.insert(gadget.id, gadget_idx).is_some() {
                return Err(V6Error::InvalidGadget {
                    gadget_idx,
                    reason: "duplicate gadget content ID in GDGT section",
                });
            }
            table.gadgets.push(gadget);
        }

        reader.finish("GDGT section")?;
        Ok(table)
    }
}

/// Compact binding mapping a contiguous span, scattered list, or bit-packed constant wire run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireBinding {
    /// Contiguous range `[start, start + len)`.
    Span {
        /// Starting global wire index.
        start: u32,
        /// Number of consecutive wires (`>= 1`).
        len: u16,
    },
    /// Arbitrary list of global wire indices (`len >= 1`).
    Scatter(Vec<u32>),
    /// Packed run of `bit_len` (`1..=65535`) global constant wires (`0` = false, `1` = true),
    /// stored LSB-first at 1 bit per wire (`bits.len() == (bit_len as usize).div_ceil(8)`).
    ConstBits {
        /// Number of constant wires encoded (`>= 1`).
        bit_len: u16,
        /// LSB-first bit-packed constant bits with zero-padded trailing unused bits.
        bits: Vec<u8>,
    },
}

impl WireBinding {
    /// Returns the number of bound wires.
    #[inline]
    pub fn wire_count(&self) -> usize {
        match self {
            Self::Span { len, .. } => *len as usize,
            Self::Scatter(v) => v.len(),
            Self::ConstBits { bit_len, .. } => usize::from(*bit_len),
        }
    }

    /// Returns the exact serialized byte size of this binding inside a `GadgetCalls` payload.
    #[inline]
    pub(crate) fn encoded_size(&self) -> usize {
        match self {
            Self::Span { .. } => 1 + 4 + 2,
            Self::Scatter(v) => 1 + 2 + v.len() * 4,
            Self::ConstBits { bits, .. } => 1 + 2 + bits.len(),
        }
    }

    /// Appends every bound global wire address to `dst`, checking address-space bounds.
    fn flatten_into(
        &self,
        dst: &mut Vec<u32>,
        scratch_space: u64,
        call_index: usize,
    ) -> Result<(), V6Error> {
        match self {
            Self::Span { start, len } => {
                if *len == 0 {
                    return Err(V6Error::WireRangeOverflow {
                        base: *start,
                        len: 0,
                    });
                }
                let end =
                    (*start as u64)
                        .checked_add(*len as u64)
                        .ok_or(V6Error::WireRangeOverflow {
                            base: *start,
                            len: *len,
                        })?;
                if end > scratch_space {
                    return Err(V6Error::WireRangeOverflow {
                        base: *start,
                        len: *len,
                    });
                }
                for offset in 0..(*len as u32) {
                    dst.push(*start + offset);
                }
            }
            Self::Scatter(wires) => {
                if wires.is_empty() {
                    return Err(V6Error::WireRangeOverflow { base: 0, len: 0 });
                }
                for &w in wires {
                    if (w as u64) >= scratch_space {
                        return Err(V6Error::WireRangeOverflow { base: w, len: 1 });
                    }
                    dst.push(w);
                }
            }
            Self::ConstBits { bit_len, bits } => {
                validate_const_bits(*bit_len, bits, call_index)?;
                if scratch_space < 2 {
                    return Err(V6Error::WireRangeOverflow { base: 1, len: 1 });
                }
                let n = usize::from(*bit_len);
                dst.reserve(n);
                for i in 0..n {
                    let bit = (bits[i >> 3] >> (i & 7)) & 1;
                    dst.push(u32::from(bit));
                }
            }
        }
        Ok(())
    }
}

/// Validates a [`WireBinding::ConstBits`] payload fail-closed.
fn validate_const_bits(bit_len: u16, bits: &[u8], call_index: usize) -> Result<(), V6Error> {
    if bit_len == 0 {
        return Err(V6Error::InvalidGadgetCall {
            call_index,
            reason: "WireBinding::ConstBits bit_len must be >= 1",
        });
    }
    let expected_bytes = usize::from(bit_len).div_ceil(8);
    if bits.len() != expected_bytes {
        return Err(V6Error::InvalidGadgetCall {
            call_index,
            reason: "WireBinding::ConstBits byte length does not match bit_len",
        });
    }
    let rem = usize::from(bit_len) & 7;
    if rem != 0 {
        let unused_mask = !((1u8 << rem) - 1);
        if (bits[expected_bytes - 1] & unused_mask) != 0 {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "WireBinding::ConstBits has non-zero trailing padding bits",
            });
        }
    }
    Ok(())
}

/// Compresses a slice of global wire addresses into compact [`WireBinding`]s.
///
/// Emits [`WireBinding::ConstBits`] for runs of `>= 4` constant `0`/`1` wires (1 bit/wire),
/// [`WireBinding::Span`] for contiguous ascending runs of `>= 2` wires, and
/// [`WireBinding::Scatter`] for remaining isolated wires.
pub fn compress_wire_bindings(wires: &[u32]) -> Vec<WireBinding> {
    let mut out = Vec::new();
    let mut scatter: Vec<u32> = Vec::new();
    let mut i = 0usize;
    let n = wires.len();

    let flush_scatter = |scatter: &mut Vec<u32>, out: &mut Vec<WireBinding>| {
        if !scatter.is_empty() {
            out.push(WireBinding::Scatter(std::mem::take(scatter)));
        }
    };

    while i < n {
        // 1. Prefer ConstBits for runs of >= 4 constant (0 or 1) wires.
        if wires[i] <= 1 {
            let max_run = (n - i).min(usize::from(u16::MAX));
            let mut run = 0usize;
            while run < max_run && wires[i + run] <= 1 {
                run += 1;
            }
            if run >= 4 {
                flush_scatter(&mut scatter, &mut out);
                let mut bits = vec![0u8; run.div_ceil(8)];
                for bit_idx in 0..run {
                    if wires[i + bit_idx] != 0 {
                        bits[bit_idx >> 3] |= 1u8 << (bit_idx & 7);
                    }
                }
                out.push(WireBinding::ConstBits {
                    bit_len: run as u16,
                    bits,
                });
                i += run;
                continue;
            }
        }

        // 2. Prefer Span for contiguous ascending runs of >= 2 wires.
        let start = wires[i];
        let max_run = (n - i).min(usize::from(u16::MAX));
        let mut span_len = 1usize;
        while span_len < max_run {
            let Some(expected) = start.checked_add(span_len as u32) else {
                break;
            };
            if wires[i + span_len] == expected {
                span_len += 1;
            } else {
                break;
            }
        }
        if span_len >= 2 {
            flush_scatter(&mut scatter, &mut out);
            out.push(WireBinding::Span {
                start,
                len: span_len as u16,
            });
            i += span_len;
            continue;
        }

        // 3. Accumulate isolated wire into Scatter (capped at u16::MAX wires per binding).
        scatter.push(start);
        if scatter.len() == usize::from(u16::MAX) {
            flush_scatter(&mut scatter, &mut out);
        }
        i += 1;
    }

    flush_scatter(&mut scatter, &mut out);
    out
}

/// Single Mode-A gadget instantiation call inside a `GadgetCalls` chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GadgetCall {
    /// Zero-based index into the container's [`GadgetTable`].
    pub gadget_idx: u32,
    /// Base global wire address for the gadget's internal temporary slots.
    ///
    /// Must point to a valid free range `[local_scratch_base, local_scratch_base + internal_slots)`
    /// inside `[2 + primary_inputs, scratch_space)` not containing `sink_slot`.
    pub local_scratch_base: u32,
    /// Global wire bindings for the gadget's inputs.
    pub inputs: Vec<WireBinding>,
    /// Global wire bindings for the gadget's outputs.
    pub outputs: Vec<WireBinding>,
}

impl GadgetCall {
    /// Returns the exact uncompressed serialized byte length of this call.
    pub(crate) fn encoded_size(&self) -> usize {
        let in_bytes: usize = self.inputs.iter().map(WireBinding::encoded_size).sum();
        let out_bytes: usize = self.outputs.iter().map(WireBinding::encoded_size).sum();
        4 + 4 + 2 + in_bytes + 2 + out_bytes
    }
}

/// Serializes a non-empty slice of [`GadgetCall`]s into a Zstd-or-Raw enveloped chunk payload
/// using [`DEFAULT_ZSTD_LEVEL`].
pub fn encode_gadget_calls(calls: &[GadgetCall]) -> Result<Vec<u8>, V6Error> {
    encode_gadget_calls_with_zstd(calls, DEFAULT_ZSTD_LEVEL)
}

/// Serializes a non-empty slice of [`GadgetCall`]s with an explicit Zstd compression level.
///
/// Emits `[encoding_flag (1 B), uncompressed_len (4 B LE), body]` where `encoding_flag` is
/// `1` (single standard Zstd frame) when Zstd shrinks the payload, or `0` (raw LE) otherwise.
pub fn encode_gadget_calls_with_zstd(
    calls: &[GadgetCall],
    zstd_level: i32,
) -> Result<Vec<u8>, V6Error> {
    if calls.is_empty() {
        return Err(V6Error::WriterStateError {
            reason: "cannot encode an empty GadgetCalls chunk",
        });
    }

    let mut raw = Vec::new();
    let call_count = u32::try_from(calls.len()).map_err(|_| V6Error::LimitExceeded {
        what: "GadgetCalls.call_count",
        actual: calls.len() as u64,
        limit: u32::MAX as u64,
    })?;
    raw.extend_from_slice(&call_count.to_le_bytes());

    for (call_index, call) in calls.iter().enumerate() {
        raw.extend_from_slice(&call.gadget_idx.to_le_bytes());
        raw.extend_from_slice(&call.local_scratch_base.to_le_bytes());
        encode_bindings(&call.inputs, call_index, &mut raw)?;
        encode_bindings(&call.outputs, call_index, &mut raw)?;
        if raw.len() > MAX_GADGET_CALLS_DECOMPRESSED_BYTES {
            return Err(V6Error::LimitExceeded {
                what: "GadgetCalls decompressed payload bytes",
                actual: raw.len() as u64,
                limit: MAX_GADGET_CALLS_DECOMPRESSED_BYTES as u64,
            });
        }
    }

    let uncompressed_len = u32::try_from(raw.len()).map_err(|_| V6Error::LimitExceeded {
        what: "GadgetCalls decompressed payload bytes",
        actual: raw.len() as u64,
        limit: MAX_GADGET_CALLS_DECOMPRESSED_BYTES as u64,
    })?;

    let compressed = zstd::bulk::compress(&raw, zstd_level).map_err(V6Error::ZstdCompress)?;
    let (flag, body): (u8, &[u8]) = if compressed.len() < raw.len() {
        (GADGET_CALLS_ENCODING_ZSTD, &compressed)
    } else {
        (GADGET_CALLS_ENCODING_RAW, &raw)
    };

    let total_len =
        GADGET_CALLS_ENVELOPE_LEN
            .checked_add(body.len())
            .ok_or(V6Error::ArithmeticOverflow {
                context: "GadgetCalls envelope len",
            })?;
    if total_len > MAX_CHUNK_PAYLOAD_BYTES {
        return Err(V6Error::LimitExceeded {
            what: "GadgetCalls chunk payload bytes",
            actual: total_len as u64,
            limit: MAX_CHUNK_PAYLOAD_BYTES as u64,
        });
    }

    let mut payload = Vec::with_capacity(total_len);
    payload.push(flag);
    payload.extend_from_slice(&uncompressed_len.to_le_bytes());
    payload.extend_from_slice(body);
    Ok(payload)
}

fn encode_bindings(
    bindings: &[WireBinding],
    call_index: usize,
    dst: &mut Vec<u8>,
) -> Result<(), V6Error> {
    let count = u16::try_from(bindings.len()).map_err(|_| V6Error::InvalidGadgetCall {
        call_index,
        reason: "wire binding count exceeds u16::MAX",
    })?;
    dst.extend_from_slice(&count.to_le_bytes());
    for binding in bindings {
        match binding {
            WireBinding::Span { start, len } => {
                if *len == 0 {
                    return Err(V6Error::InvalidGadgetCall {
                        call_index,
                        reason: "WireBinding::Span length must be >= 1",
                    });
                }
                dst.push(BINDING_TAG_SPAN);
                dst.extend_from_slice(&start.to_le_bytes());
                dst.extend_from_slice(&len.to_le_bytes());
            }
            WireBinding::Scatter(wires) => {
                if wires.is_empty() {
                    return Err(V6Error::InvalidGadgetCall {
                        call_index,
                        reason: "WireBinding::Scatter must not be empty",
                    });
                }
                let len = u16::try_from(wires.len()).map_err(|_| V6Error::InvalidGadgetCall {
                    call_index,
                    reason: "WireBinding::Scatter length exceeds u16::MAX",
                })?;
                dst.push(BINDING_TAG_SCATTER);
                dst.extend_from_slice(&len.to_le_bytes());
                for &w in wires {
                    dst.extend_from_slice(&w.to_le_bytes());
                }
            }
            WireBinding::ConstBits { bit_len, bits } => {
                validate_const_bits(*bit_len, bits, call_index)?;
                dst.push(BINDING_TAG_CONST_BITS);
                dst.extend_from_slice(&bit_len.to_le_bytes());
                dst.extend_from_slice(bits);
            }
        }
    }
    Ok(())
}

/// Decodes a sequence of [`GadgetCall`]s from a `GadgetCalls` chunk payload fail-closed.
pub fn decode_gadget_calls(payload: &[u8]) -> Result<Vec<GadgetCall>, V6Error> {
    let mut decompressor = zstd::bulk::Decompressor::new().map_err(V6Error::ZstdDecompress)?;
    decode_gadget_calls_with_decompressor(&mut decompressor, payload)
}

/// Decodes a `GadgetCalls` chunk payload reusing a caller-owned `zstd::bulk::Decompressor`.
pub(crate) fn decode_gadget_calls_with_decompressor(
    decompressor: &mut zstd::bulk::Decompressor<'_>,
    payload: &[u8],
) -> Result<Vec<GadgetCall>, V6Error> {
    if payload.len() > MAX_CHUNK_PAYLOAD_BYTES {
        return Err(V6Error::LimitExceeded {
            what: "GadgetCalls chunk payload bytes",
            actual: payload.len() as u64,
            limit: MAX_CHUNK_PAYLOAD_BYTES as u64,
        });
    }
    if payload.len() < GADGET_CALLS_ENVELOPE_LEN {
        return Err(V6Error::TruncatedPayload {
            context: "GadgetCalls envelope",
        });
    }

    let encoding_flag = payload[0];
    let uncompressed_len = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
    if uncompressed_len == 0 {
        return Err(V6Error::InvalidGadgetCall {
            call_index: 0,
            reason: "GadgetCalls uncompressed_len must be >= 1",
        });
    }
    if (uncompressed_len as usize) > MAX_GADGET_CALLS_DECOMPRESSED_BYTES {
        return Err(V6Error::LimitExceeded {
            what: "GadgetCalls decompressed payload bytes",
            actual: uncompressed_len as u64,
            limit: MAX_GADGET_CALLS_DECOMPRESSED_BYTES as u64,
        });
    }

    let body = &payload[GADGET_CALLS_ENVELOPE_LEN..];
    let owned_decompressed: Vec<u8>;
    let raw: &[u8] = match encoding_flag {
        GADGET_CALLS_ENCODING_RAW => {
            if body.len() < uncompressed_len as usize {
                return Err(V6Error::TruncatedPayload {
                    context: "GadgetCalls raw body",
                });
            }
            if body.len() > uncompressed_len as usize {
                return Err(V6Error::UnexpectedTrailingBytes {
                    context: "GadgetCalls raw body",
                    remaining: body.len() - uncompressed_len as usize,
                });
            }
            body
        }
        GADGET_CALLS_ENCODING_ZSTD => {
            let frame_size = validate_single_standard_zstd_frame(
                body,
                MAX_GADGET_CALLS_DECOMPRESSED_BYTES as u64,
                "GadgetCalls",
            )?;
            if frame_size != uncompressed_len as u64 {
                return Err(V6Error::InvalidGadgetCall {
                    call_index: 0,
                    reason: "GadgetCalls header uncompressed_len does not match zstd frame content size",
                });
            }
            owned_decompressed = decompressor
                .decompress(body, uncompressed_len as usize)
                .map_err(V6Error::ZstdDecompress)?;
            if owned_decompressed.len() != uncompressed_len as usize {
                return Err(V6Error::TruncatedPayload {
                    context: "GadgetCalls decompressed body",
                });
            }
            &owned_decompressed
        }
        _ => {
            return Err(V6Error::InvalidGadgetCall {
                call_index: 0,
                reason: "unknown GadgetCalls encoding flag",
            });
        }
    };

    let mut cursor = 0usize;
    let call_count = read_u32(raw, &mut cursor, "GadgetCalls.call_count")?;
    if call_count == 0 {
        return Err(V6Error::InvalidGadgetCall {
            call_index: 0,
            reason: "GadgetCalls chunk must contain at least one call",
        });
    }

    // Minimum size of one GadgetCall is 12 bytes (gadget_idx + base + 2 binding counts).
    let max_possible_calls = (raw.len() - cursor) / 12;
    if (call_count as usize) > max_possible_calls {
        return Err(V6Error::TruncatedPayload {
            context: "GadgetCalls.calls",
        });
    }

    let mut calls = Vec::with_capacity(call_count as usize);
    for call_index in 0..(call_count as usize) {
        let gadget_idx = read_u32(raw, &mut cursor, "GadgetCall.gadget_idx")?;
        let local_scratch_base = read_u32(raw, &mut cursor, "GadgetCall.local_scratch_base")?;
        let inputs = decode_bindings(raw, &mut cursor, call_index)?;
        let outputs = decode_bindings(raw, &mut cursor, call_index)?;
        calls.push(GadgetCall {
            gadget_idx,
            local_scratch_base,
            inputs,
            outputs,
        });
    }

    if cursor != raw.len() {
        return Err(V6Error::UnexpectedTrailingBytes {
            context: "GadgetCalls chunk",
            remaining: raw.len() - cursor,
        });
    }

    Ok(calls)
}

fn decode_bindings(
    src: &[u8],
    cursor: &mut usize,
    call_index: usize,
) -> Result<Vec<WireBinding>, V6Error> {
    let count = read_u16(src, cursor, "GadgetCall.binding_count")? as usize;
    let mut bindings = Vec::with_capacity(count.min((src.len() - *cursor) / 3));
    for _ in 0..count {
        let Some(&tag) = src.get(*cursor) else {
            return Err(V6Error::TruncatedPayload {
                context: "WireBinding.tag",
            });
        };
        *cursor += 1;
        match tag {
            BINDING_TAG_SPAN => {
                let start = read_u32(src, cursor, "WireBinding::Span.start")?;
                let len = read_u16(src, cursor, "WireBinding::Span.len")?;
                if len == 0 {
                    return Err(V6Error::InvalidGadgetCall {
                        call_index,
                        reason: "WireBinding::Span length must be >= 1",
                    });
                }
                bindings.push(WireBinding::Span { start, len });
            }
            BINDING_TAG_SCATTER => {
                let len = read_u16(src, cursor, "WireBinding::Scatter.len")? as usize;
                if len == 0 {
                    return Err(V6Error::InvalidGadgetCall {
                        call_index,
                        reason: "WireBinding::Scatter must not be empty",
                    });
                }
                let needed = len.checked_mul(4).ok_or(V6Error::ArithmeticOverflow {
                    context: "WireBinding::Scatter bytes",
                })?;
                if src.len() - *cursor < needed {
                    return Err(V6Error::TruncatedPayload {
                        context: "WireBinding::Scatter.wires",
                    });
                }
                let mut wires = Vec::with_capacity(len);
                for &chunk in src[*cursor..*cursor + needed].as_chunks::<4>().0 {
                    wires.push(u32::from_le_bytes(chunk));
                }
                *cursor += needed;
                bindings.push(WireBinding::Scatter(wires));
            }
            BINDING_TAG_CONST_BITS => {
                let bit_len = read_u16(src, cursor, "WireBinding::ConstBits.bit_len")?;
                if bit_len == 0 {
                    return Err(V6Error::InvalidGadgetCall {
                        call_index,
                        reason: "WireBinding::ConstBits bit_len must be >= 1",
                    });
                }
                let byte_len = usize::from(bit_len).div_ceil(8);
                if src.len() - *cursor < byte_len {
                    return Err(V6Error::TruncatedPayload {
                        context: "WireBinding::ConstBits.bits",
                    });
                }
                let bits = src[*cursor..*cursor + byte_len].to_vec();
                *cursor += byte_len;
                validate_const_bits(bit_len, &bits, call_index)?;
                bindings.push(WireBinding::ConstBits { bit_len, bits });
            }
            _ => {
                return Err(V6Error::InvalidGadgetCall {
                    call_index,
                    reason: "unknown WireBinding tag",
                });
            }
        }
    }
    Ok(bindings)
}

/// Builds the local-to-global wire mapping for one [`GadgetCall`], validating all slot bounds.
pub(crate) fn build_call_slot_map(
    gadget: &GadgetDef,
    call: &GadgetCall,
    call_index: usize,
    scratch_space: u64,
    primary_inputs: u64,
    sink_slot: u32,
) -> Result<Vec<u32>, V6Error> {
    let min_writable_out = primary_inputs
        .checked_add(2)
        .ok_or(V6Error::ArithmeticOverflow {
            context: "GadgetCall primary_inputs + 2",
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

    if gadget.uses_local_sink() && sink_slot == NO_SINK_SLOT {
        return Err(V6Error::InvalidGadgetCall {
            call_index,
            reason: "gadget writes LOCAL_SINK_SLOT but container has no sink_slot",
        });
    }

    // Pre-validate exact input and output arities BEFORE allocating or flattening spans
    // to prevent OOM DoS from crafted huge `WireBinding::Span` lists.
    let mut pre_inputs: usize = 0;
    for binding in &call.inputs {
        let count = binding.wire_count();
        if count == 0 {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "wire binding must contain at least one wire",
            });
        }
        pre_inputs = pre_inputs
            .checked_add(count)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "GadgetCall input wire count",
            })?;
        if pre_inputs > gadget.num_inputs as usize {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "input binding count does not match gadget num_inputs",
            });
        }
    }
    if pre_inputs != gadget.num_inputs as usize {
        return Err(V6Error::InvalidGadgetCall {
            call_index,
            reason: "input binding count does not match gadget num_inputs",
        });
    }

    let mut pre_outputs: usize = 0;
    for binding in &call.outputs {
        if matches!(binding, WireBinding::ConstBits { .. }) {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "WireBinding::ConstBits is forbidden in gadget outputs",
            });
        }
        let count = binding.wire_count();
        if count == 0 {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "wire binding must contain at least one wire",
            });
        }
        pre_outputs = pre_outputs
            .checked_add(count)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "GadgetCall output wire count",
            })?;
        if pre_outputs > gadget.num_outputs as usize {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "output binding count does not match gadget num_outputs",
            });
        }
    }
    if pre_outputs != gadget.num_outputs as usize {
        return Err(V6Error::InvalidGadgetCall {
            call_index,
            reason: "output binding count does not match gadget num_outputs",
        });
    }

    let mut local_to_global = Vec::with_capacity(gadget.local_scratch_space as usize);
    local_to_global.push(0);
    local_to_global.push(1);

    let input_start_idx = local_to_global.len();
    for binding in &call.inputs {
        binding.flatten_into(&mut local_to_global, scratch_space, call_index)?;
    }
    for &w in &local_to_global[input_start_idx..] {
        if w == sink_slot {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "input binding references sink_slot",
            });
        }
    }

    let output_start_idx = local_to_global.len();
    for binding in &call.outputs {
        binding.flatten_into(&mut local_to_global, scratch_space, call_index)?;
    }
    for (out_idx, &w) in local_to_global[output_start_idx..].iter().enumerate() {
        if (w as u64) < min_writable_out {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "output binding overwrites constant or primary input",
            });
        }
        if w == sink_slot && gadget.output_is_read()[out_idx] {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "cannot bind gadget output that is read internally to sink_slot",
            });
        }
    }

    let internal_slots = gadget.local_internal_slots();
    if internal_slots > 0 {
        let base = call.local_scratch_base as u64;
        if base < min_writable_out {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "local_scratch_base overlaps constant or primary inputs",
            });
        }
        let end = base
            .checked_add(internal_slots as u64)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "GadgetCall local_scratch_base + internal_slots",
            })?;
        if end > scratch_space {
            return Err(V6Error::InvalidGadgetCall {
                call_index,
                reason: "local scratch range exceeds scratch_space",
            });
        }
        if sink_slot != NO_SINK_SLOT {
            let sink = sink_slot as u64;
            if sink >= base && sink < end {
                return Err(V6Error::InvalidGadgetCall {
                    call_index,
                    reason: "local scratch range overlaps sink_slot",
                });
            }
        }
        for offset in 0..(internal_slots as u32) {
            local_to_global.push(call.local_scratch_base + offset);
        }
    }

    debug_assert_eq!(local_to_global.len(), gadget.local_scratch_space as usize);
    Ok(local_to_global)
}

/// Validates decoded [`GadgetCall`]s against `gadget_table` and `CIDX` totals without expanding gates.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_gadget_calls_against_table(
    gadget_table: &GadgetTable,
    calls: &[GadgetCall],
    expected_gate_count: u32,
    expected_and_count: u32,
    scratch_space: u64,
    primary_inputs: u64,
    sink_slot: u32,
) -> Result<(), V6Error> {
    if expected_gate_count == 0 {
        return Err(V6Error::ChunkValidation {
            gate_index: 0,
            reason: "GadgetCalls chunk gate_count must be >= 1",
        });
    }
    if expected_gate_count > MAX_GADGET_CHUNK_GATES {
        return Err(V6Error::LimitExceeded {
            what: "GadgetCalls chunk gate_count",
            actual: expected_gate_count as u64,
            limit: MAX_GADGET_CHUNK_GATES as u64,
        });
    }
    if expected_and_count > expected_gate_count {
        return Err(V6Error::ChunkValidation {
            gate_index: 0,
            reason: "GadgetCalls chunk and_count exceeds gate_count",
        });
    }
    if calls.is_empty() {
        return Err(V6Error::InvalidGadgetCall {
            call_index: 0,
            reason: "GadgetCalls chunk must contain at least one call",
        });
    }

    let mut total_gates: u64 = 0;
    let mut total_ands: u64 = 0;
    for (call_index, call) in calls.iter().enumerate() {
        let gadget = gadget_table
            .get(call.gadget_idx)
            .ok_or(V6Error::InvalidGadgetCall {
                call_index,
                reason: "gadget_idx out of bounds of GadgetTable",
            })?;
        let _ = build_call_slot_map(
            gadget,
            call,
            call_index,
            scratch_space,
            primary_inputs,
            sink_slot,
        )?;
        total_gates = total_gates.checked_add(gadget.gate_count() as u64).ok_or(
            V6Error::ArithmeticOverflow {
                context: "GadgetCalls total_gates",
            },
        )?;
        total_ands =
            total_ands
                .checked_add(gadget.and_count as u64)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "GadgetCalls total_ands",
                })?;
        if total_gates > expected_gate_count as u64 {
            return Err(V6Error::ChunkCountMismatch {
                expected_gates: expected_gate_count,
                actual_gates: total_gates as usize,
                expected_ands: expected_and_count,
                actual_ands: total_ands as u32,
            });
        }
    }

    if total_gates != expected_gate_count as u64 || total_ands != expected_and_count as u64 {
        return Err(V6Error::ChunkCountMismatch {
            expected_gates: expected_gate_count,
            actual_gates: total_gates as usize,
            expected_ands: expected_and_count,
            actual_ands: total_ands as u32,
        });
    }

    Ok(())
}

/// Lazy streaming expander yielding bounded [`ValidatedChunk`] slices from a `GadgetCalls` chunk.
///
/// Memory usage stays strictly bounded to a single Tier-2/Tier-4 slice (`<= DEFAULT_CHUNK_GATES`
/// gates and `<= TIER4_MAX_SLICE_ANDS` AND gates), even when expanding `MAX_GADGET_GATES` calls.
/// Remapped gates bypass redundant per-gate re-validation because [`GadgetDef::validate`] and
/// slot-map validation mathematically prove every emitted wire is in bounds and safe.
#[derive(Debug)]
pub struct GadgetCallExpander {
    gadget_table: Arc<GadgetTable>,
    calls: Vec<GadgetCall>,
    call_idx: usize,
    gate_idx: usize,
    cur_slot_map: Vec<u32>,
    cur_gate_ctr: u64,
    expected_gate_count: u32,
    expected_and_count: u32,
    emitted_gates: u64,
    emitted_ands: u64,
    scratch_space: u64,
    primary_inputs: u64,
    sink_slot: u32,
    pool: Option<SliceBufferPool>,
    done: bool,
}

impl GadgetCallExpander {
    /// Creates a new lazy expander after validating call arities, slot maps, and total counts.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        gadget_table: Arc<GadgetTable>,
        calls: Vec<GadgetCall>,
        expected_gate_count: u32,
        expected_and_count: u32,
        gate_ctr_start: u64,
        scratch_space: u64,
        primary_inputs: u64,
        sink_slot: u32,
    ) -> Result<Self, V6Error> {
        Self::new_with_pool(
            gadget_table,
            calls,
            expected_gate_count,
            expected_and_count,
            gate_ctr_start,
            scratch_space,
            primary_inputs,
            sink_slot,
            None,
        )
    }

    /// Creates a new lazy expander backed by a recycled [`SliceBufferPool`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_pool(
        gadget_table: Arc<GadgetTable>,
        calls: Vec<GadgetCall>,
        expected_gate_count: u32,
        expected_and_count: u32,
        gate_ctr_start: u64,
        scratch_space: u64,
        primary_inputs: u64,
        sink_slot: u32,
        pool: Option<SliceBufferPool>,
    ) -> Result<Self, V6Error> {
        validate_gadget_calls_against_table(
            &gadget_table,
            &calls,
            expected_gate_count,
            expected_and_count,
            scratch_space,
            primary_inputs,
            sink_slot,
        )?;
        Ok(Self {
            gadget_table,
            calls,
            call_idx: 0,
            gate_idx: 0,
            cur_slot_map: Vec::new(),
            cur_gate_ctr: gate_ctr_start,
            expected_gate_count,
            expected_and_count,
            emitted_gates: 0,
            emitted_ands: 0,
            scratch_space,
            primary_inputs,
            sink_slot,
            pool,
            done: false,
        })
    }

    /// Expands the next bounded [`ValidatedChunk`] slice, or returns `Ok(None)` at completion.
    pub fn next_slice(&mut self) -> Result<Option<ValidatedChunk>, V6Error> {
        if self.done {
            return Ok(None);
        }

        // DEFAULT_CHUNK_GATES (32,768) <= TIER4_MAX_SLICE_ANDS (65,536), so any slice of up to
        // DEFAULT_CHUNK_GATES automatically satisfies both Tier-2 gate and Tier-4 AND bounds.
        let max_slice_gates = DEFAULT_CHUNK_GATES as usize;
        let remaining_est = (self.expected_gate_count as u64)
            .saturating_sub(self.emitted_gates)
            .min(max_slice_gates as u64) as usize;
        if remaining_est == 0 {
            self.done = true;
            return Ok(None);
        }

        let (mut bufs, pool_return) = match self.pool.as_ref() {
            Some(p) => p.checkout_for_slice(remaining_est),
            None => (PooledSliceBuffers::with_capacity(remaining_est), None),
        };
        let mut cur_and_count: u32 = 0;

        while self.call_idx < self.calls.len() && bufs.in1.len() < max_slice_gates {
            let call = &self.calls[self.call_idx];
            let gadget =
                self.gadget_table
                    .get(call.gadget_idx)
                    .ok_or(V6Error::InvalidGadgetCall {
                        call_index: self.call_idx,
                        reason: "gadget_idx out of bounds of GadgetTable",
                    })?;

            if self.gate_idx == 0 {
                self.cur_slot_map = build_call_slot_map(
                    gadget,
                    call,
                    self.call_idx,
                    self.scratch_space,
                    self.primary_inputs,
                    self.sink_slot,
                )?;
            }

            let start = self.gate_idx;
            let n = gadget.in1.len();
            let take = (n - start).min(max_slice_gates - bufs.in1.len());
            let end = start + take;

            let map: &[u32] = &self.cur_slot_map;
            let src_in1 = &gadget.in1[start..end];
            let src_in2 = &gadget.in2[start..end];
            let src_out = &gadget.out[start..end];

            let dst_bit_offset = bufs.in1.len();
            bufs.in1.reserve(take);
            bufs.in2.reserve(take);
            bufs.out.reserve(take);

            for &w in src_in1 {
                bufs.in1.push(map[w as usize]);
            }
            for &w in src_in2 {
                bufs.in2.push(map[w as usize]);
            }
            if gadget.uses_local_sink() {
                let sink = self.sink_slot;
                for &w in src_out {
                    bufs.out.push(if w == LOCAL_SINK_SLOT {
                        sink
                    } else {
                        map[w as usize]
                    });
                }
            } else {
                for &w in src_out {
                    bufs.out.push(map[w as usize]);
                }
            }

            cur_and_count +=
                append_types_slice(&mut bufs.types, dst_bit_offset, &gadget.types, start, take);

            self.gate_idx = end;
            if self.gate_idx >= n {
                self.call_idx += 1;
                self.gate_idx = 0;
                self.cur_slot_map.clear();
            }
        }

        let count = bufs.in1.len();
        if count == 0 {
            self.done = true;
            if self.emitted_gates != self.expected_gate_count as u64
                || self.emitted_ands != self.expected_and_count as u64
            {
                return Err(V6Error::ChunkCountMismatch {
                    expected_gates: self.expected_gate_count,
                    actual_gates: self.emitted_gates as usize,
                    expected_ands: self.expected_and_count,
                    actual_ands: self.emitted_ands as u32,
                });
            }
            return Ok(None);
        }

        let validated = ValidatedChunk::from_verified_gadget_expansion(
            bufs.in1,
            bufs.in2,
            bufs.out,
            bufs.types,
            self.cur_gate_ctr,
            count as u32,
            cur_and_count,
            self.scratch_space as u32,
            pool_return,
        );
        self.cur_gate_ctr =
            self.cur_gate_ctr
                .checked_add(count as u64)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "GadgetCallExpander gate_ctr",
                })?;
        self.emitted_gates += count as u64;
        self.emitted_ands += cur_and_count as u64;

        if self.call_idx >= self.calls.len() {
            self.done = true;
            if self.emitted_gates != self.expected_gate_count as u64
                || self.emitted_ands != self.expected_and_count as u64
            {
                return Err(V6Error::ChunkCountMismatch {
                    expected_gates: self.expected_gate_count,
                    actual_gates: self.emitted_gates as usize,
                    expected_ands: self.expected_and_count,
                    actual_ands: self.emitted_ands as u32,
                });
            }
        }

        Ok(Some(validated))
    }
}

/// Appends `bit_count` bits from `src[src_bit_start..src_bit_start + bit_count]` onto `dst`
/// starting at `dst_bit_offset`, keeping trailing unused bits strictly zero and returning the
/// count of set bits appended.
#[inline]
fn append_types_slice(
    dst: &mut Vec<u8>,
    dst_bit_offset: usize,
    src: &[u8],
    src_bit_start: usize,
    bit_count: usize,
) -> u32 {
    if bit_count == 0 {
        return 0;
    }

    // Fast path: both source and destination are byte-aligned (always true for full 32K slices
    // and byte-aligned gadget runs).
    if (dst_bit_offset & 7) == 0 && (src_bit_start & 7) == 0 {
        let src_byte_start = src_bit_start >> 3;
        let whole_bytes = bit_count >> 3;
        let rem_bits = bit_count & 7;

        let whole_slice = &src[src_byte_start..src_byte_start + whole_bytes];
        dst.extend_from_slice(whole_slice);
        let mut ands = popcount_bytes(whole_slice);

        if rem_bits != 0 {
            let mask = (1u8 << rem_bits) - 1;
            let tail = src[src_byte_start + whole_bytes] & mask;
            dst.push(tail);
            ands += tail.count_ones();
        }
        return ands;
    }

    // General path for unaligned bit boundaries (small gadgets whose gate_count % 8 != 0).
    let mut ands = 0u32;
    for offset in 0..bit_count {
        let s = src_bit_start + offset;
        let d = dst_bit_offset + offset;
        if (d & 7) == 0 {
            dst.push(0);
        }
        if ((src[s >> 3] >> (s & 7)) & 1) != 0 {
            dst[d >> 3] |= 1u8 << (d & 7);
            ands += 1;
        }
    }
    ands
}

/// Expands a `GadgetCalls` chunk payload into bounded [`ValidatedChunk`] slices.
///
/// Enforces `expected_gate_count <= MAX_GADGET_CHUNK_GATES`; prefer [`GadgetCallExpander`] for
/// constant-memory streaming over large gadget invocations.
#[allow(clippy::too_many_arguments)]
pub fn expand_gadget_calls(
    gadget_table: &GadgetTable,
    payload: &[u8],
    expected_gate_count: u32,
    expected_and_count: u32,
    gate_ctr_start: u64,
    scratch_space: u64,
    primary_inputs: u64,
    sink_slot: u32,
) -> Result<Vec<ValidatedChunk>, V6Error> {
    let calls = decode_gadget_calls(payload)?;
    let mut expander = GadgetCallExpander::new(
        Arc::new(gadget_table.clone()),
        calls,
        expected_gate_count,
        expected_and_count,
        gate_ctr_start,
        scratch_space,
        primary_inputs,
        sink_slot,
    )?;
    let mut slices = Vec::new();
    while let Some(slice) = expander.next_slice()? {
        slices.push(slice);
    }
    Ok(slices)
}

fn read_u16(src: &[u8], cursor: &mut usize, context: &'static str) -> Result<u16, V6Error> {
    if src.len() - *cursor < 2 {
        return Err(V6Error::TruncatedPayload { context });
    }
    let val = u16::from_le_bytes([src[*cursor], src[*cursor + 1]]);
    *cursor += 2;
    Ok(val)
}

fn read_u32(src: &[u8], cursor: &mut usize, context: &'static str) -> Result<u32, V6Error> {
    if src.len() - *cursor < 4 {
        return Err(V6Error::TruncatedPayload { context });
    }
    let val = u32::from_le_bytes([
        src[*cursor],
        src[*cursor + 1],
        src[*cursor + 2],
        src[*cursor + 3],
    ]);
    *cursor += 4;
    Ok(val)
}

/// Incremental streaming reader over a bounded Zstd decoder preventing upfront OOM allocations.
struct BoundedStreamReader<R> {
    inner: R,
    expected_total: u64,
    bytes_read: u64,
}

impl<R: Read> BoundedStreamReader<R> {
    fn new(inner: R, expected_total: u64) -> Self {
        Self {
            inner,
            expected_total,
            bytes_read: 0,
        }
    }

    #[inline]
    fn remaining_budget(&self) -> u64 {
        self.expected_total.saturating_sub(self.bytes_read)
    }

    fn read_exact_buf(&mut self, buf: &mut [u8], context: &'static str) -> Result<(), V6Error> {
        if (buf.len() as u64) > self.remaining_budget() {
            return Err(V6Error::TruncatedPayload { context });
        }
        self.inner.read_exact(buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                V6Error::TruncatedPayload { context }
            } else {
                V6Error::ZstdDecompress(e)
            }
        })?;
        self.bytes_read += buf.len() as u64;
        Ok(())
    }

    fn read_u16(&mut self, context: &'static str) -> Result<u16, V6Error> {
        let mut buf = [0u8; 2];
        self.read_exact_buf(&mut buf, context)?;
        Ok(u16::from_le_bytes(buf))
    }

    fn read_u32(&mut self, context: &'static str) -> Result<u32, V6Error> {
        let mut buf = [0u8; 4];
        self.read_exact_buf(&mut buf, context)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn read_bytes_32(&mut self, context: &'static str) -> Result<[u8; 32], V6Error> {
        let mut buf = [0u8; 32];
        self.read_exact_buf(&mut buf, context)?;
        Ok(buf)
    }

    /// Reads `count` little-endian `u16`s incrementally in 16 KiB chunks so truncated streams
    /// fail fast without upfront large `Vec` allocations.
    fn read_u16_vec(&mut self, count: usize, context: &'static str) -> Result<Vec<u16>, V6Error> {
        const CHUNK_ELEMS: usize = 8192;
        let mut out = Vec::with_capacity(count.min(CHUNK_ELEMS));
        let mut scratch = [0u8; CHUNK_ELEMS * 2];
        let mut left = count;
        while left > 0 {
            let step = left.min(CHUNK_ELEMS);
            let byte_len = step * 2;
            self.read_exact_buf(&mut scratch[..byte_len], context)?;
            out.reserve(step);
            for &pair in scratch[..byte_len].as_chunks::<2>().0 {
                out.push(u16::from_le_bytes(pair));
            }
            left -= step;
        }
        Ok(out)
    }

    /// Reads `len` raw bytes incrementally in 16 KiB chunks without upfront large allocation.
    fn read_exact_vec(&mut self, len: usize, context: &'static str) -> Result<Vec<u8>, V6Error> {
        const CHUNK_BYTES: usize = 16_384;
        let mut out = Vec::with_capacity(len.min(CHUNK_BYTES));
        let mut scratch = [0u8; CHUNK_BYTES];
        let mut left = len;
        while left > 0 {
            let step = left.min(CHUNK_BYTES);
            self.read_exact_buf(&mut scratch[..step], context)?;
            out.extend_from_slice(&scratch[..step]);
            left -= step;
        }
        Ok(out)
    }

    /// Verifies exact byte count consumption and absence of trailing decompressed bytes.
    fn finish(mut self, context: &'static str) -> Result<(), V6Error> {
        if self.bytes_read < self.expected_total {
            return Err(V6Error::UnexpectedTrailingBytes {
                context,
                remaining: (self.expected_total - self.bytes_read) as usize,
            });
        }
        let mut probe = [0u8; 1];
        match self.inner.read(&mut probe) {
            Ok(0) => Ok(()),
            Ok(n) => Err(V6Error::UnexpectedTrailingBytes {
                context,
                remaining: n,
            }),
            Err(e) => Err(V6Error::ZstdDecompress(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::DEFAULT_ZSTD_LEVEL;

    /// Builds a 1-bit full adder gadget:
    /// inputs: a=2, b=3, cin=4; outputs: sum=5, cout=6; temporaries: t1=7, t2=8, t3=9.
    fn full_adder_gadget() -> GadgetDef {
        GadgetDef::new(
            3,
            2,
            10,
            vec![2, 7, 2, 7, 8],
            vec![3, 4, 3, 4, 9],
            vec![7, 5, 8, 9, 6],
            vec![0b01100],
        )
        .unwrap()
    }

    #[test]
    fn gadget_table_deduplicates_and_roundtrips() {
        let mut table = GadgetTable::new();
        let g1 = full_adder_gadget();
        let g2 = full_adder_gadget();
        let idx1 = table.register(g1).unwrap();
        let idx2 = table.register(g2).unwrap();
        assert_eq!(idx1, 0);
        assert_eq!(idx2, 0);
        assert_eq!(table.len(), 1);

        let bytes = table.to_section_bytes(DEFAULT_ZSTD_LEVEL).unwrap();
        let decoded = GadgetTable::from_section_bytes(&bytes).unwrap();
        assert_eq!(decoded, table);
    }

    #[test]
    fn rejects_uninitialized_read_and_constant_overwrite() {
        // Reading slot 6 before it is written.
        let err = GadgetDef::new(2, 1, 7, vec![6], vec![2], vec![4], vec![0]);
        assert!(matches!(err, Err(V6Error::InvalidGadget { .. })));

        // Overwriting constant wire 1.
        let err = GadgetDef::new(2, 1, 6, vec![2, 2], vec![3, 3], vec![1, 4], vec![0]);
        assert!(matches!(err, Err(V6Error::InvalidGadget { .. })));

        // Leaving declared output wire 4 unwritten.
        let err = GadgetDef::new(2, 1, 6, vec![2], vec![3], vec![5], vec![0]);
        assert!(matches!(err, Err(V6Error::InvalidGadget { .. })));
    }

    #[test]
    fn rejects_tampered_gadget_digest() {
        let mut g = full_adder_gadget();
        g.id[0] ^= 0xFF;
        assert!(matches!(
            g.validate(0),
            Err(V6Error::GadgetDigestMismatch { gadget_idx: 0 })
        ));
    }

    #[test]
    fn expands_gadget_call_to_exact_global_wires() {
        let mut table = GadgetTable::new();
        let fa = table.register(full_adder_gadget()).unwrap();

        let call = GadgetCall {
            gadget_idx: fa,
            local_scratch_base: 20,
            inputs: vec![WireBinding::Span { start: 2, len: 3 }],
            outputs: vec![WireBinding::Span { start: 10, len: 2 }],
        };
        let payload = encode_gadget_calls(&[call]).unwrap();
        let slices = expand_gadget_calls(&table, &payload, 5, 2, 100, 32, 3, NO_SINK_SLOT).unwrap();
        assert_eq!(slices.len(), 1);
        let c = &slices[0];
        assert_eq!(c.gate_ctr_start(), 100);
        assert_eq!(c.in1(), &[2, 20, 2, 20, 21]);
        assert_eq!(c.in2(), &[3, 4, 3, 4, 22]);
        assert_eq!(c.out(), &[20, 10, 21, 22, 11]);
        assert_eq!(c.types(), &[0b01100]);
    }

    #[test]
    fn gadget_table_register_refreshes_metadata_after_public_mutation() {
        let mut g = GadgetDef::new(2, 1, 5, vec![2], vec![3], vec![4], vec![0b1]).unwrap();
        assert!(!g.uses_local_sink());
        assert!(!g.output_is_read()[0]);

        // Mutate public fields to add a second gate reading output slot 4 and writing
        // LOCAL_SINK_SLOT, then recompute the canonical ID.
        g.in1 = vec![2, 4];
        g.in2 = vec![3, 2];
        g.out = vec![4, LOCAL_SINK_SLOT];
        g.types = vec![0b11];
        g.and_count = 2;
        g.id = GadgetDef::compute_id(
            g.num_inputs,
            g.num_outputs,
            g.local_scratch_space,
            &g.in1,
            &g.in2,
            &g.out,
            &g.types,
        );

        let mut table = GadgetTable::new();
        let idx = table.register(g).unwrap();
        let registered = table.get(idx).unwrap();
        assert!(registered.uses_local_sink());
        assert!(registered.output_is_read()[0]);

        // Expanding with NO_SINK_SLOT must fail closed rather than panicking OOB on map[65535].
        let call = GadgetCall {
            gadget_idx: idx,
            local_scratch_base: 5,
            inputs: vec![WireBinding::Span { start: 2, len: 2 }],
            outputs: vec![WireBinding::Span { start: 4, len: 1 }],
        };
        let payload = encode_gadget_calls(&[call]).unwrap();
        assert!(matches!(
            expand_gadget_calls(&table, &payload, 2, 2, 0, 16, 2, NO_SINK_SLOT),
            Err(V6Error::InvalidGadgetCall { .. })
        ));
    }
}
