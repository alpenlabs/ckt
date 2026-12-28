//! On-disk little-endian wire structures, checksums, and semantic ID hashing for CKT v6.

use std::collections::HashMap;

use crate::constants::{
    CHUNK_INDEX_ENTRY_LEN, CIPHER_SUITE_PFHG_CCRND_AES128, FOOTER_LEN, FOOTER_MAGIC,
    FORMAT_VERSION, HEADER_LEN, HEADER_PADDED_LEN, MAGIC, META_LEN, MODE_FLAG_MODE_A_COMPAT,
    MODE_FLAG_MODE_B_POLARIZED, NO_SINK_SLOT, SECTION_ENTRY_LEN, SUPPORTED_READER_FEATURES,
};
use crate::error::V6Error;

const DOMAIN_CONTAINER_CHECKSUM: &[u8] = b"CKT6\x00CONTAINER\x01";
const DOMAIN_CHUNK_CHECKSUM: &[u8] = b"CKT6\x00CHUNK\x01";
const DOMAIN_SEMANTIC_ID: &[u8] = b"CKT6-SEMANTIC-ID-V1\0";
const SEMANTIC_TAG_GATE: u8 = 0x01;
const SEMANTIC_TAG_OUTPUTS: u8 = 0x02;
const SEMANTIC_TAG_FOOTER: u8 = 0x03;
const SEMANTIC_DENSE_SLOT_LIMIT: usize = 4 * 1024 * 1024;
const SSA_UNSET: u64 = u64::MAX;

/// Logical encoding kind of a chunk stored in `CHKS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ChunkKind {
    /// Uncompressed little-endian Structure-of-Arrays flat gate chunk.
    RawFlatSoA = 0,
    /// Zstd-compressed SoA delta zigzag-varint flat gate chunk.
    SoaDeltaZstd = 1,
    /// Sequence of Mode-A gadget instantiation calls referencing `GDGT`.
    GadgetCalls = 2,
}

impl ChunkKind {
    /// Parses a `ChunkKind` from raw `chunk_kind_flags`, rejecting unknown kinds or flags.
    pub fn from_flags(raw: u32) -> Result<Self, V6Error> {
        match raw {
            0 => Ok(Self::RawFlatSoA),
            1 => Ok(Self::SoaDeltaZstd),
            2 => Ok(Self::GadgetCalls),
            other => Err(V6Error::UnknownChunkKind { raw: other }),
        }
    }

    /// Returns the raw `u32` representation for `chunk_kind_flags`.
    #[inline]
    pub const fn to_flags(self) -> u32 {
        self as u32
    }
}

/// Immutable 128-byte container header written once at offset `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderV6 {
    /// Format magic (`"ckt-Zk2u"`).
    pub magic: [u8; 8],
    /// Container format version (`6`).
    pub format_version: u16,
    /// Serialized header length (`128`).
    pub header_len: u16,
    /// Header flags (`0` in v6).
    pub header_flags: u32,
    /// Byte offset where the `CHKS` section starts (`4096`).
    pub chks_offset: u64,
}

impl HeaderV6 {
    /// Creates a canonical v6 header with `magic = "ckt-Zk2u"`, `version = 6`, and
    /// `chks_offset = 4096`.
    pub const fn new_canonical() -> Self {
        Self {
            magic: MAGIC,
            format_version: FORMAT_VERSION,
            header_len: HEADER_LEN as u16,
            header_flags: 0,
            chks_offset: HEADER_PADDED_LEN as u64,
        }
    }

    /// Serializes this header into its canonical 128-byte little-endian layout.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..10].copy_from_slice(&self.format_version.to_le_bytes());
        buf[10..12].copy_from_slice(&self.header_len.to_le_bytes());
        buf[12..16].copy_from_slice(&self.header_flags.to_le_bytes());
        buf[16..24].copy_from_slice(&self.chks_offset.to_le_bytes());
        // Bytes [24..128] remain zeroed reserved bytes.
        buf
    }

    /// Serializes this header followed by zero padding to `4,096` bytes.
    pub fn to_padded_bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; HEADER_PADDED_LEN];
        buf[..HEADER_LEN].copy_from_slice(&self.to_bytes());
        buf
    }

    /// Parses and validates a 128-byte little-endian header.
    pub fn from_bytes(bytes: &[u8; HEADER_LEN]) -> Result<Self, V6Error> {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != MAGIC {
            return Err(V6Error::InvalidMagic {
                expected: MAGIC,
                found: magic,
            });
        }

        let format_version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if format_version != FORMAT_VERSION {
            return Err(V6Error::UnsupportedVersion {
                expected: FORMAT_VERSION,
                found: format_version,
            });
        }

        let header_len = u16::from_le_bytes([bytes[10], bytes[11]]);
        if header_len != HEADER_LEN as u16 {
            return Err(V6Error::InvalidHeaderLen {
                expected: HEADER_LEN as u16,
                found: header_len,
            });
        }

        let header_flags = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if header_flags != 0 {
            return Err(V6Error::NonZeroReservedBytes {
                context: "HeaderV6.header_flags",
                offset: 12,
            });
        }

        let chks_offset = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        if chks_offset != HEADER_PADDED_LEN as u64 {
            return Err(V6Error::InvalidChksOffset {
                expected: HEADER_PADDED_LEN as u64,
                found: chks_offset,
            });
        }

        if let Some(pos) = bytes[24..HEADER_LEN].iter().position(|&b| b != 0) {
            return Err(V6Error::NonZeroReservedBytes {
                context: "HeaderV6.reserved",
                offset: 24 + pos,
            });
        }

        Ok(Self {
            magic,
            format_version,
            header_len,
            header_flags,
            chks_offset,
        })
    }
}

/// 32-byte section directory (`SDIR`) entry describing one container section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionEntry {
    /// FourCC identifier of this section (e.g. `CHKS`, `GDGT`, `OUTS`, `META`, `CIDX`).
    pub fourcc: [u8; 4],
    /// Section format version (`1`).
    pub version: u16,
    /// Section flags (bit 0 is `SEC_FLAG_CRITICAL`).
    pub flags: u16,
    /// 4 KiB-aligned byte offset from start of file.
    pub offset: u64,
    /// Exact payload length of this section in bytes.
    pub len: u64,
    /// Section-specific auxiliary metadata (e.g. entry count or superblock size).
    pub aux: u64,
}

impl SectionEntry {
    /// Serializes this entry into its canonical 32-byte little-endian layout.
    pub fn to_bytes(&self) -> [u8; SECTION_ENTRY_LEN] {
        let mut buf = [0u8; SECTION_ENTRY_LEN];
        buf[0..4].copy_from_slice(&self.fourcc);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..16].copy_from_slice(&self.offset.to_le_bytes());
        buf[16..24].copy_from_slice(&self.len.to_le_bytes());
        buf[24..32].copy_from_slice(&self.aux.to_le_bytes());
        buf
    }

    /// Parses a 32-byte little-endian section directory entry.
    pub fn from_bytes(bytes: &[u8; SECTION_ENTRY_LEN]) -> Self {
        Self {
            fourcc: [bytes[0], bytes[1], bytes[2], bytes[3]],
            version: u16::from_le_bytes([bytes[4], bytes[5]]),
            flags: u16::from_le_bytes([bytes[6], bytes[7]]),
            offset: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            len: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            aux: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
        }
    }
}

/// 48-byte chunk index (`CIDX`) entry authenticating one logical chunk in `CHKS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkIndexEntry {
    /// 16-byte aligned byte offset relative to the start of `CHKS`.
    pub byte_offset: u64,
    /// Starting global gate counter (`gate_ctr`) of the first gate in this chunk.
    pub gate_ctr_start: u64,
    /// Encoded payload byte length on disk (excluding 16-byte alignment padding).
    pub byte_len: u32,
    /// Total logical gates produced by this chunk.
    pub gate_count: u32,
    /// Total AND gates produced by this chunk.
    pub and_count: u32,
    /// Encoded [`ChunkKind`] and reserved flag bits.
    pub chunk_kind_flags: u32,
    /// Truncated 128-bit BLAKE3 digest authenticating the chunk payload bytes.
    pub chunk_blake3_128: [u8; 16],
}

impl ChunkIndexEntry {
    /// Serializes this entry into its canonical 48-byte little-endian layout.
    pub fn to_bytes(&self) -> [u8; CHUNK_INDEX_ENTRY_LEN] {
        let mut buf = [0u8; CHUNK_INDEX_ENTRY_LEN];
        buf[0..8].copy_from_slice(&self.byte_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&self.gate_ctr_start.to_le_bytes());
        buf[16..20].copy_from_slice(&self.byte_len.to_le_bytes());
        buf[20..24].copy_from_slice(&self.gate_count.to_le_bytes());
        buf[24..28].copy_from_slice(&self.and_count.to_le_bytes());
        buf[28..32].copy_from_slice(&self.chunk_kind_flags.to_le_bytes());
        buf[32..48].copy_from_slice(&self.chunk_blake3_128);
        buf
    }

    /// Parses a 48-byte little-endian chunk index entry.
    pub fn from_bytes(bytes: &[u8; CHUNK_INDEX_ENTRY_LEN]) -> Self {
        let mut chunk_blake3_128 = [0u8; 16];
        chunk_blake3_128.copy_from_slice(&bytes[32..48]);
        Self {
            byte_offset: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            gate_ctr_start: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            byte_len: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            gate_count: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            and_count: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            chunk_kind_flags: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
            chunk_blake3_128,
        }
    }

    /// Returns the parsed [`ChunkKind`] for this entry.
    pub fn kind(&self) -> Result<ChunkKind, V6Error> {
        ChunkKind::from_flags(self.chunk_kind_flags)
    }
}

/// Fixed 128-byte circuit metadata stored in the `META` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaV6 {
    /// 32-byte verifying-key hash or caller-defined circuit memo.
    pub vk_hash: [u8; 32],
    /// Garbling cipher suite identifier (`1` = ZRE15 PFHG + AES-128 CCRND).
    pub cipher_suite_id: u8,
    /// Execution mode bitmask (`MODE_FLAG_MODE_A_COMPAT`, etc.).
    pub mode_flags: u16,
    /// Minimum reader feature bitmask required to decode this file.
    pub min_reader_features: u16,
    /// Number of primary input wires (`2 .. 2 + primary_inputs`).
    pub primary_inputs: u64,
    /// Number of circuit output wires listed in `OUTS`.
    pub num_outputs: u64,
    /// Total wire address space size required by execution/garbling engines.
    pub scratch_space: u64,
    /// Total XOR gate count across the circuit.
    pub xor_gates: u64,
    /// Total AND gate count across the circuit.
    pub and_gates: u64,
    /// Reserved sink slot for Mode A dead gates, or [`NO_SINK_SLOT`] if unused.
    pub sink_slot: u32,
    /// Representation-invariant BLAKE3 digest of canonical circuit semantics.
    pub circuit_semantic_id: [u8; 32],
}

impl MetaV6 {
    /// Returns the total gate count (`xor_gates + and_gates`) with overflow checking.
    pub fn total_gates(&self) -> Result<u64, V6Error> {
        self.xor_gates
            .checked_add(self.and_gates)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "MetaV6::total_gates",
            })
    }

    /// Validates all semantic invariants of `META`.
    pub fn validate(&self) -> Result<(), V6Error> {
        if self.cipher_suite_id != CIPHER_SUITE_PFHG_CCRND_AES128 {
            return Err(V6Error::InvalidMeta {
                reason: "unsupported cipher_suite_id",
            });
        }

        let allowed_modes = MODE_FLAG_MODE_A_COMPAT | MODE_FLAG_MODE_B_POLARIZED;
        if (self.mode_flags & !allowed_modes) != 0
            || self.mode_flags == 0
            || (self.mode_flags & MODE_FLAG_MODE_B_POLARIZED) != 0
        {
            return Err(V6Error::InvalidModeFlags {
                flags: self.mode_flags,
            });
        }

        if (self.min_reader_features & !SUPPORTED_READER_FEATURES) != 0 {
            return Err(V6Error::UnsupportedFeatures {
                required: self.min_reader_features,
                supported: SUPPORTED_READER_FEATURES,
            });
        }

        let min_scratch =
            self.primary_inputs
                .checked_add(2)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "MetaV6.primary_inputs + 2",
                })?;

        if self.scratch_space > u32::MAX as u64 {
            return Err(V6Error::LimitExceeded {
                what: "MetaV6.scratch_space",
                actual: self.scratch_space,
                limit: u32::MAX as u64,
            });
        }

        if self.scratch_space < min_scratch {
            return Err(V6Error::InvalidMeta {
                reason: "scratch_space is smaller than 2 + primary_inputs",
            });
        }

        if self.sink_slot != NO_SINK_SLOT {
            let sink = self.sink_slot as u64;
            if sink < min_scratch || sink >= self.scratch_space {
                return Err(V6Error::InvalidMeta {
                    reason: "sink_slot must lie in [2 + primary_inputs, scratch_space)",
                });
            }
        }

        let _ = self.total_gates()?;
        Ok(())
    }

    /// Serializes this metadata record into its canonical 128-byte little-endian layout.
    pub fn to_bytes(&self) -> [u8; META_LEN] {
        let mut buf = [0u8; META_LEN];
        buf[0..32].copy_from_slice(&self.vk_hash);
        buf[32] = self.cipher_suite_id;
        // buf[33] reserved = 0
        buf[34..36].copy_from_slice(&self.mode_flags.to_le_bytes());
        buf[36..38].copy_from_slice(&self.min_reader_features.to_le_bytes());
        // buf[38..40] reserved = 0
        buf[40..48].copy_from_slice(&self.primary_inputs.to_le_bytes());
        buf[48..56].copy_from_slice(&self.num_outputs.to_le_bytes());
        buf[56..64].copy_from_slice(&self.scratch_space.to_le_bytes());
        buf[64..72].copy_from_slice(&self.xor_gates.to_le_bytes());
        buf[72..80].copy_from_slice(&self.and_gates.to_le_bytes());
        buf[80..84].copy_from_slice(&self.sink_slot.to_le_bytes());
        // buf[84..88] reserved = 0
        buf[88..120].copy_from_slice(&self.circuit_semantic_id);
        // buf[120..128] reserved = 0
        buf
    }

    /// Parses and validates a 128-byte little-endian `META` section payload.
    pub fn from_bytes(bytes: &[u8; META_LEN]) -> Result<Self, V6Error> {
        if bytes[33] != 0 {
            return Err(V6Error::NonZeroReservedBytes {
                context: "MetaV6.reserved_0",
                offset: 33,
            });
        }
        if bytes[38] != 0 || bytes[39] != 0 {
            return Err(V6Error::NonZeroReservedBytes {
                context: "MetaV6.reserved_1",
                offset: if bytes[38] != 0 { 38 } else { 39 },
            });
        }
        if let Some(pos) = bytes[84..88].iter().position(|&b| b != 0) {
            return Err(V6Error::NonZeroReservedBytes {
                context: "MetaV6.reserved_2",
                offset: 84 + pos,
            });
        }
        if let Some(pos) = bytes[120..128].iter().position(|&b| b != 0) {
            return Err(V6Error::NonZeroReservedBytes {
                context: "MetaV6.reserved_3",
                offset: 120 + pos,
            });
        }

        let mut vk_hash = [0u8; 32];
        vk_hash.copy_from_slice(&bytes[0..32]);
        let mut circuit_semantic_id = [0u8; 32];
        circuit_semantic_id.copy_from_slice(&bytes[88..120]);

        let meta = Self {
            vk_hash,
            cipher_suite_id: bytes[32],
            mode_flags: u16::from_le_bytes([bytes[34], bytes[35]]),
            min_reader_features: u16::from_le_bytes([bytes[36], bytes[37]]),
            primary_inputs: u64::from_le_bytes([
                bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46],
                bytes[47],
            ]),
            num_outputs: u64::from_le_bytes([
                bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54],
                bytes[55],
            ]),
            scratch_space: u64::from_le_bytes([
                bytes[56], bytes[57], bytes[58], bytes[59], bytes[60], bytes[61], bytes[62],
                bytes[63],
            ]),
            xor_gates: u64::from_le_bytes([
                bytes[64], bytes[65], bytes[66], bytes[67], bytes[68], bytes[69], bytes[70],
                bytes[71],
            ]),
            and_gates: u64::from_le_bytes([
                bytes[72], bytes[73], bytes[74], bytes[75], bytes[76], bytes[77], bytes[78],
                bytes[79],
            ]),
            sink_slot: u32::from_le_bytes([bytes[80], bytes[81], bytes[82], bytes[83]]),
            circuit_semantic_id,
        };
        meta.validate()?;
        Ok(meta)
    }
}

/// Fixed 64-byte trailing footer located at `file_len - 64..file_len`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FooterV6 {
    /// Footer magic (`"CKT6END!"`).
    pub footer_magic: [u8; 8],
    /// 4 KiB-aligned byte offset of `SDIR`.
    pub sdir_offset: u64,
    /// Byte length of `SDIR` (`sdir_count * 32`).
    pub sdir_len: u32,
    /// Number of [`SectionEntry`] records in `SDIR`.
    pub sdir_count: u32,
    /// Exact total file length in bytes.
    pub file_len: u64,
    /// BLAKE3 digest authenticating Header, `SDIR`, `META`, `OUTS`, `[GDGT]`, `CIDX`, and `Footer[0..32]`.
    pub container_checksum: [u8; 32],
}

impl FooterV6 {
    /// Returns the first 32 bytes of this footer (all fields except `container_checksum`).
    pub fn non_checksum_bytes(&self) -> [u8; 32] {
        let mut buf = [0u8; 32];
        buf[0..8].copy_from_slice(&self.footer_magic);
        buf[8..16].copy_from_slice(&self.sdir_offset.to_le_bytes());
        buf[16..20].copy_from_slice(&self.sdir_len.to_le_bytes());
        buf[20..24].copy_from_slice(&self.sdir_count.to_le_bytes());
        buf[24..32].copy_from_slice(&self.file_len.to_le_bytes());
        buf
    }

    /// Serializes this footer into its canonical 64-byte little-endian layout.
    pub fn to_bytes(&self) -> [u8; FOOTER_LEN] {
        let mut buf = [0u8; FOOTER_LEN];
        buf[0..32].copy_from_slice(&self.non_checksum_bytes());
        buf[32..64].copy_from_slice(&self.container_checksum);
        buf
    }

    /// Parses and validates a 64-byte little-endian footer.
    pub fn from_bytes(bytes: &[u8; FOOTER_LEN]) -> Result<Self, V6Error> {
        let mut footer_magic = [0u8; 8];
        footer_magic.copy_from_slice(&bytes[0..8]);
        if footer_magic != FOOTER_MAGIC {
            return Err(V6Error::InvalidFooterMagic {
                expected: FOOTER_MAGIC,
                found: footer_magic,
            });
        }

        let mut container_checksum = [0u8; 32];
        container_checksum.copy_from_slice(&bytes[32..64]);

        Ok(Self {
            footer_magic,
            sdir_offset: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            sdir_len: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            sdir_count: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            file_len: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            container_checksum,
        })
    }
}

/// Computes the canonical 128-bit BLAKE3 digest authenticating one chunk's on-disk payload.
pub fn compute_chunk_blake3_128(payload: &[u8]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_CHUNK_CHECKSUM);
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
    let hash = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    out
}

/// Computes the canonical BLAKE3 `container_checksum` authenticating all container metadata.
///
/// Authenticates the full 4 KiB padded header, `SDIR`, `META`, `OUTS`, optional `GDGT`, `CIDX`,
/// and `Footer[0..32]` with explicit length framing to prevent cross-section boundary ambiguity.
pub fn compute_container_checksum(
    header_padded_bytes: &[u8],
    sdir_bytes: &[u8],
    meta_bytes: &[u8],
    outs_bytes: &[u8],
    gdgt_bytes: Option<&[u8]>,
    cidx_bytes: &[u8],
    footer_non_checksum: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_CONTAINER_CHECKSUM);

    fn feed(hasher: &mut blake3::Hasher, slice: &[u8]) {
        hasher.update(&(slice.len() as u64).to_le_bytes());
        hasher.update(slice);
    }

    feed(&mut hasher, header_padded_bytes);
    feed(&mut hasher, sdir_bytes);
    feed(&mut hasher, meta_bytes);
    feed(&mut hasher, outs_bytes);
    match gdgt_bytes {
        Some(gdgt) => {
            hasher.update(&[1u8]);
            feed(&mut hasher, gdgt);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    feed(&mut hasher, cidx_bytes);
    hasher.update(footer_non_checksum);

    *hasher.finalize().as_bytes()
}

/// Incremental hasher computing the allocator- and representation-invariant `circuit_semantic_id`.
///
/// Maps physical wire slots to canonical SSA wire IDs (`0` = false, `1` = true,
/// `2..2 + primary_inputs` = primary inputs, `2 + primary_inputs + g` = gate `g` output) and uses
/// injective tagged framing (`0x01` gate records, `0x02` outputs, `0x03` counts footer).
#[derive(Clone)]
pub struct SemanticIdHasher {
    hasher: blake3::Hasher,
    primary_inputs: u64,
    gate_count: u64,
    sink_slot: u32,
    dense: Vec<u64>,
    sparse: HashMap<u32, u64>,
}

impl std::fmt::Debug for SemanticIdHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SemanticIdHasher")
            .field("primary_inputs", &self.primary_inputs)
            .field("gate_count", &self.gate_count)
            .field("sink_slot", &self.sink_slot)
            .finish()
    }
}

impl SemanticIdHasher {
    /// Initializes a new semantic ID hasher for a circuit with `primary_inputs` input wires.
    pub fn new(primary_inputs: u64) -> Self {
        Self::with_sink_slot(primary_inputs, NO_SINK_SLOT)
    }

    /// Initializes a new semantic ID hasher with an explicit `sink_slot`.
    pub fn with_sink_slot(primary_inputs: u64, sink_slot: u32) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_SEMANTIC_ID);
        hasher.update(&primary_inputs.to_le_bytes());

        let permanent = primary_inputs.saturating_add(2);
        let init_len = permanent.min(SEMANTIC_DENSE_SLOT_LIMIT as u64) as usize;
        let dense: Vec<u64> = (0..init_len as u64).collect();

        Self {
            hasher,
            primary_inputs,
            gate_count: 0,
            sink_slot,
            dense,
            sparse: HashMap::new(),
        }
    }

    /// Configures the reserved `sink_slot` whose writes do not update the SSA slot map.
    #[inline]
    pub fn set_sink_slot(&mut self, sink_slot: u32) {
        self.sink_slot = sink_slot;
    }

    #[inline]
    fn get_ssa(&self, slot: u32) -> u64 {
        let idx = slot as usize;
        if idx < self.dense.len() {
            let v = self.dense[idx];
            if v != SSA_UNSET {
                return v;
            }
        } else if let Some(&v) = self.sparse.get(&slot) {
            return v;
        }
        let permanent = self.primary_inputs.saturating_add(2);
        if (slot as u64) < permanent {
            slot as u64
        } else {
            SSA_UNSET
        }
    }

    #[inline]
    fn set_ssa(&mut self, slot: u32, ssa: u64) {
        let idx = slot as usize;
        if idx < SEMANTIC_DENSE_SLOT_LIMIT {
            if idx >= self.dense.len() {
                let target = (idx + 1)
                    .checked_next_power_of_two()
                    .unwrap_or(SEMANTIC_DENSE_SLOT_LIMIT)
                    .min(SEMANTIC_DENSE_SLOT_LIMIT);
                self.dense.resize(target, SSA_UNSET);
            }
            self.dense[idx] = ssa;
        } else {
            self.sparse.insert(slot, ssa);
        }
    }

    /// Feeds one canonical Mode-A gate `(in1, in2, out, is_and)` into the digest.
    #[inline]
    pub fn update_gate(&mut self, in1: u32, in2: u32, out: u32, is_and: bool) {
        let ssa_in1 = self.get_ssa(in1);
        let ssa_in2 = self.get_ssa(in2);

        let mut rec = [0u8; 18];
        rec[0] = SEMANTIC_TAG_GATE;
        rec[1..9].copy_from_slice(&ssa_in1.to_le_bytes());
        rec[9..17].copy_from_slice(&ssa_in2.to_le_bytes());
        rec[17] = u8::from(is_and);
        self.hasher.update(&rec);

        let ssa_out = 2u64
            .saturating_add(self.primary_inputs)
            .saturating_add(self.gate_count);
        if out != self.sink_slot {
            self.set_ssa(out, ssa_out);
        }
        self.gate_count += 1;
    }

    /// Feeds a Structure-of-Arrays slice of gates into the digest.
    pub fn update_soa(&mut self, in1: &[u32], in2: &[u32], out: &[u32], types: &[u8]) {
        debug_assert_eq!(in1.len(), in2.len());
        debug_assert_eq!(in1.len(), out.len());
        for i in 0..in1.len() {
            let is_and = ((types[i >> 3] >> (i & 7)) & 1) != 0;
            self.update_gate(in1[i], in2[i], out[i], is_and);
        }
    }

    /// Finalizes the semantic ID after binding canonical output SSA wires and exact counts.
    pub fn finalize(mut self, outputs: &[u32]) -> [u8; 32] {
        self.hasher.update(&[SEMANTIC_TAG_OUTPUTS]);
        for &w in outputs {
            self.hasher.update(&self.get_ssa(w).to_le_bytes());
        }
        self.hasher.update(&[SEMANTIC_TAG_FOOTER]);
        self.hasher.update(&self.gate_count.to_le_bytes());
        self.hasher.update(&(outputs.len() as u64).to_le_bytes());
        *self.hasher.finalize().as_bytes()
    }
}

/// Rounds `value` up to the nearest multiple of power-of-two `align`, returning overflow errors.
pub(crate) fn align_up_u64(value: u64, align: u64, context: &'static str) -> Result<u64, V6Error> {
    debug_assert!(align.is_power_of_two());
    let mask = align - 1;
    let sum = value
        .checked_add(mask)
        .ok_or(V6Error::ArithmeticOverflow { context })?;
    Ok(sum & !mask)
}

/// Rounds `value` up to the nearest multiple of power-of-two `align`, returning overflow errors.
pub(crate) fn align_up_usize(
    value: usize,
    align: usize,
    context: &'static str,
) -> Result<usize, V6Error> {
    debug_assert!(align.is_power_of_two());
    let mask = align - 1;
    let sum = value
        .checked_add(mask)
        .ok_or(V6Error::ArithmeticOverflow { context })?;
    Ok(sum & !mask)
}
