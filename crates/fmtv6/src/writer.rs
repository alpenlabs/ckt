//! Single-pass zero-backpatch writer for CKT v6 (`ckt-Zk2u`) containers.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::codec::encode_flat_chunk;
use crate::constants::{
    CHUNK_ALIGNMENT, CIPHER_SUITE_PFHG_CCRND_AES128, DEFAULT_CHUNK_GATES, DEFAULT_SUPERBLOCK_BYTES,
    FEATURE_FLAT_ZSTD, FEATURE_GADGETS, FOURCC_CHKS, FOURCC_CIDX, FOURCC_GDGT, FOURCC_META,
    FOURCC_OUTS, HEADER_PADDED_LEN, MAX_CHUNK_GATES, MAX_CHUNK_PAYLOAD_BYTES,
    MAX_GADGET_CALLS_DECOMPRESSED_BYTES, MAX_GADGET_CHUNK_GATES, MAX_SUPERBLOCK_BYTES,
    MODE_FLAG_MODE_A_COMPAT, NO_SINK_SLOT, SEC_FLAG_CRITICAL, SECTION_ALIGNMENT,
    TIER3_MAX_BATCH_GATES,
};
use crate::error::V6Error;
use crate::format::{
    ChunkIndexEntry, ChunkKind, FooterV6, HeaderV6, MetaV6, SectionEntry, SemanticIdHasher,
    align_up_u64, align_up_usize, compute_chunk_blake3_128, compute_container_checksum,
};
use crate::gadget::{
    GadgetCall, GadgetDef, GadgetTable, build_call_slot_map, encode_gadget_calls_with_zstd,
};

const ZERO_PAGE: [u8; 4096] = [0u8; 4096];
/// Target uncompressed byte window for batching `GadgetCall`s per Zstd-compressed chunk (`256 KiB`).
const GADGET_CALLS_TARGET_RAW_BYTES: usize = 256 * 1024;
/// Target expanded gate window per `GadgetCalls` chunk (`2,097,152` gates = 4 Tier-3 batches).
const GADGET_CALLS_TARGET_GATES: u64 = 4 * TIER3_MAX_BATCH_GATES as u64;

/// Single-pass zero-backpatch streaming writer for CKT v6 files.
///
/// Physical layout written sequentially without seeking or backpatching:
/// `Header (4 KiB) -> CHKS -> [GDGT] -> OUTS -> META -> CIDX -> SDIR -> Footer (64 B)`.
pub struct WriterV6 {
    writer: BufWriter<File>,
    header_padded: Vec<u8>,
    primary_inputs: u64,
    vk_hash: [u8; 32],
    zstd_level: i32,
    chunk_gates: u32,
    superblock_bytes: usize,
    configured_sink_slot: Option<u32>,

    // CHKS stream position & superblock packing state
    chks_pos: u64,
    superblock_pos: usize,

    // Running global gate & feature stats
    gate_ctr: u64,
    xor_gates: u64,
    and_gates: u64,
    max_wire_exclusive: u64,
    used_zstd_flat: bool,

    // Flat gate staging buffer
    flat_in1: Vec<u32>,
    flat_in2: Vec<u32>,
    flat_out: Vec<u32>,
    flat_types: Vec<u8>,
    flat_and_count: u32,

    // Gadget table & GadgetCalls staging buffer
    gadget_table: GadgetTable,
    pending_gadget_calls: Vec<GadgetCall>,
    pending_gadget_gates: u64,
    pending_gadget_ands: u64,
    pending_gadget_raw_bytes: usize,

    // Chunk index & representation-invariant semantic hasher
    cidx: Vec<ChunkIndexEntry>,
    semantic_hasher: SemanticIdHasher,
}

impl std::fmt::Debug for WriterV6 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriterV6")
            .field("primary_inputs", &self.primary_inputs)
            .field("zstd_level", &self.zstd_level)
            .field("chunk_gates", &self.chunk_gates)
            .field("superblock_bytes", &self.superblock_bytes)
            .field("gate_ctr", &self.gate_ctr)
            .field("xor_gates", &self.xor_gates)
            .field("and_gates", &self.and_gates)
            .field("chunks_written", &self.cidx.len())
            .field("gadgets", &self.gadget_table.len())
            .finish()
    }
}

impl WriterV6 {
    /// Creates a new CKT v6 file at `path` and writes the immutable 4 KiB-padded header.
    pub fn create(
        path: impl AsRef<Path>,
        primary_inputs: u64,
        vk_hash: [u8; 32],
        zstd_level: i32,
    ) -> Result<Self, V6Error> {
        let min_scratch = primary_inputs
            .checked_add(2)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "WriterV6 primary_inputs + 2",
            })?;
        if min_scratch > u32::MAX as u64 {
            return Err(V6Error::LimitExceeded {
                what: "primary_inputs",
                actual: primary_inputs,
                limit: (u32::MAX as u64) - 2,
            });
        }

        let file = File::create(path)?;
        let mut writer = BufWriter::with_capacity(1024 * 1024, file);
        let header = HeaderV6::new_canonical();
        let header_padded = header.to_padded_bytes();
        debug_assert_eq!(header_padded.len(), HEADER_PADDED_LEN);
        writer.write_all(&header_padded)?;

        let cap = DEFAULT_CHUNK_GATES as usize;
        Ok(Self {
            writer,
            header_padded,
            primary_inputs,
            vk_hash,
            zstd_level,
            chunk_gates: DEFAULT_CHUNK_GATES,
            superblock_bytes: DEFAULT_SUPERBLOCK_BYTES,
            configured_sink_slot: None,
            chks_pos: 0,
            superblock_pos: 0,
            gate_ctr: 0,
            xor_gates: 0,
            and_gates: 0,
            max_wire_exclusive: min_scratch,
            used_zstd_flat: false,
            flat_in1: Vec::with_capacity(cap),
            flat_in2: Vec::with_capacity(cap),
            flat_out: Vec::with_capacity(cap),
            flat_types: Vec::with_capacity(cap.div_ceil(8)),
            flat_and_count: 0,
            gadget_table: GadgetTable::new(),
            pending_gadget_calls: Vec::new(),
            pending_gadget_gates: 0,
            pending_gadget_ands: 0,
            pending_gadget_raw_bytes: 4,
            cidx: Vec::new(),
            semantic_hasher: SemanticIdHasher::new(primary_inputs),
        })
    }

    /// Overrides the logical flat chunk size (`1..=MAX_CHUNK_GATES`).
    ///
    /// Must be called before writing any gates or `GadgetCall`s.
    pub fn set_chunk_gates(&mut self, chunk_gates: u32) -> Result<(), V6Error> {
        if self.gate_ctr != 0 || !self.flat_in1.is_empty() || !self.pending_gadget_calls.is_empty()
        {
            return Err(V6Error::WriterStateError {
                reason: "set_chunk_gates must be called before writing gates",
            });
        }
        if chunk_gates == 0 || chunk_gates > MAX_CHUNK_GATES {
            return Err(V6Error::LimitExceeded {
                what: "chunk_gates",
                actual: chunk_gates as u64,
                limit: MAX_CHUNK_GATES as u64,
            });
        }
        self.chunk_gates = chunk_gates;
        Ok(())
    }

    /// Overrides the `CHKS` superblock size (4 KiB-aligned, `4096..=MAX_SUPERBLOCK_BYTES`).
    ///
    /// Must be called before writing any gates or `GadgetCall`s.
    pub fn set_superblock_bytes(&mut self, superblock_bytes: usize) -> Result<(), V6Error> {
        if self.gate_ctr != 0 || !self.flat_in1.is_empty() || !self.pending_gadget_calls.is_empty()
        {
            return Err(V6Error::WriterStateError {
                reason: "set_superblock_bytes must be called before writing gates",
            });
        }
        if superblock_bytes < SECTION_ALIGNMENT as usize
            || superblock_bytes > MAX_SUPERBLOCK_BYTES
            || !(superblock_bytes as u64).is_multiple_of(SECTION_ALIGNMENT)
        {
            return Err(V6Error::UnalignedOffset {
                context: "superblock_bytes",
                offset: superblock_bytes as u64,
                alignment: SECTION_ALIGNMENT,
            });
        }
        self.superblock_bytes = superblock_bytes;
        Ok(())
    }

    /// Pre-declares the circuit's global `sink_slot` before writing any gates or `GadgetCall`s.
    ///
    /// Must be called before writing gates whenever [`Self::finalize`] will receive a `sink_slot`
    /// other than [`NO_SINK_SLOT`], and the same `sink_slot` must be passed to [`Self::finalize`].
    pub fn set_sink_slot(&mut self, sink_slot: u32) -> Result<(), V6Error> {
        if self.gate_ctr != 0 || !self.flat_in1.is_empty() || !self.pending_gadget_calls.is_empty()
        {
            return Err(V6Error::WriterStateError {
                reason: "set_sink_slot must be called before writing gates",
            });
        }
        if sink_slot != NO_SINK_SLOT && (sink_slot as u64) < self.primary_inputs + 2 {
            return Err(V6Error::WriterStateError {
                reason: "sink_slot overlaps constants or primary inputs",
            });
        }
        self.configured_sink_slot = Some(sink_slot);
        self.semantic_hasher.set_sink_slot(sink_slot);
        Ok(())
    }

    /// Appends a single Mode-A gate `(in1, in2, out, is_and)` to the stream.
    pub fn write_gate(
        &mut self,
        in1: u32,
        in2: u32,
        out: u32,
        is_and: bool,
    ) -> Result<(), V6Error> {
        if (out as u64) < self.primary_inputs + 2 {
            return Err(V6Error::WriterStateError {
                reason: "gate output overwrites constant or primary-input wire",
            });
        }
        if let Some(sink) = self.configured_sink_slot
            && sink != NO_SINK_SLOT
            && (in1 == sink || in2 == sink)
        {
            return Err(V6Error::WriterStateError {
                reason: "gate input reads reserved sink_slot",
            });
        }

        if !self.pending_gadget_calls.is_empty() {
            self.flush_gadget_chunk()?;
        }

        let idx = self.flat_in1.len();
        if (idx & 7) == 0 {
            self.flat_types.push(0);
        }
        if is_and {
            self.flat_types[idx >> 3] |= 1u8 << (idx & 7);
            self.flat_and_count += 1;
        }
        self.flat_in1.push(in1);
        self.flat_in2.push(in2);
        self.flat_out.push(out);
        self.max_wire_exclusive = self
            .max_wire_exclusive
            .max((in1 as u64) + 1)
            .max((in2 as u64) + 1)
            .max((out as u64) + 1);
        self.semantic_hasher.update_gate(in1, in2, out, is_and);

        if self.flat_in1.len() >= self.chunk_gates as usize {
            self.flush_flat_chunk()?;
        }
        Ok(())
    }

    /// Registers a validated leaf [`GadgetDef`] in the `GDGT` table (deduplicated by content ID).
    pub fn register_gadget(&mut self, gadget: GadgetDef) -> Result<u32, V6Error> {
        self.gadget_table.register(gadget)
    }

    /// Appends a Mode-A gadget instantiation call, preserving exact global gate ordering.
    pub fn write_gadget_call(&mut self, call: GadgetCall) -> Result<(), V6Error> {
        if !self.flat_in1.is_empty() {
            self.flush_flat_chunk()?;
        }

        let gadget = self
            .gadget_table
            .get(call.gadget_idx)
            .ok_or(V6Error::InvalidGadgetCall {
                call_index: self.pending_gadget_calls.len(),
                reason: "gadget_idx not registered in GadgetTable",
            })?;

        let sink_slot = self.configured_sink_slot.unwrap_or(NO_SINK_SLOT);
        let slot_map = build_call_slot_map(
            gadget,
            &call,
            self.pending_gadget_calls.len(),
            u32::MAX as u64,
            self.primary_inputs,
            sink_slot,
        )?;

        // Update semantic ID and track highest global wire address used by this call.
        for &w in &slot_map {
            self.max_wire_exclusive = self.max_wire_exclusive.max((w as u64) + 1);
        }
        for i in 0..gadget.in1.len() {
            let g_in1 = slot_map[gadget.in1[i] as usize];
            let g_in2 = slot_map[gadget.in2[i] as usize];
            let raw_out = gadget.out[i];
            let g_out = if raw_out == crate::constants::LOCAL_SINK_SLOT {
                sink_slot
            } else {
                slot_map[raw_out as usize]
            };
            let is_and = ((gadget.types[i >> 3] >> (i & 7)) & 1) != 0;
            self.semantic_hasher
                .update_gate(g_in1, g_in2, g_out, is_and);
        }

        let call_gates = gadget.gate_count() as u64;
        let call_ands = gadget.and_count as u64;
        let call_raw_bytes = call.encoded_size();
        let target_raw_limit = GADGET_CALLS_TARGET_RAW_BYTES
            .min(MAX_GADGET_CALLS_DECOMPRESSED_BYTES)
            .min(self.superblock_bytes.saturating_sub(16));

        // Flush existing buffered GadgetCalls if adding this one would exceed chunk gate or
        // target Zstd window caps.
        if !self.pending_gadget_calls.is_empty() {
            let next_gates = self.pending_gadget_gates.saturating_add(call_gates);
            let next_raw = self.pending_gadget_raw_bytes.saturating_add(call_raw_bytes);
            if next_gates > MAX_GADGET_CHUNK_GATES as u64
                || next_gates > GADGET_CALLS_TARGET_GATES
                || next_raw > target_raw_limit
            {
                self.flush_gadget_chunk()?;
            }
        }

        self.pending_gadget_calls.push(call);
        self.pending_gadget_gates += call_gates;
        self.pending_gadget_ands += call_ands;
        self.pending_gadget_raw_bytes =
            self.pending_gadget_raw_bytes.saturating_add(call_raw_bytes);

        if self.pending_gadget_gates >= GADGET_CALLS_TARGET_GATES
            || self.pending_gadget_raw_bytes >= target_raw_limit
        {
            self.flush_gadget_chunk()?;
        }

        Ok(())
    }

    /// Finalizes the `CHKS` stream, writes `[GDGT]`, `OUTS`, `META`, `CIDX`, `SDIR`, and `Footer`.
    pub fn finalize(
        mut self,
        scratch_space: u64,
        sink_slot: u32,
        outputs: &[u32],
    ) -> Result<MetaV6, V6Error> {
        let total_gates = self
            .gate_ctr
            .saturating_add(self.flat_in1.len() as u64)
            .saturating_add(self.pending_gadget_gates);
        match self.configured_sink_slot {
            Some(configured) if configured != sink_slot => {
                return Err(V6Error::WriterStateError {
                    reason: "finalize sink_slot does not match configured sink_slot",
                });
            }
            None if sink_slot != NO_SINK_SLOT && total_gates > 0 => {
                return Err(V6Error::WriterStateError {
                    reason: "set_sink_slot must be called before writing gates when using a sink_slot",
                });
            }
            _ => {}
        }

        if !self.flat_in1.is_empty() {
            self.flush_flat_chunk()?;
        }
        if !self.pending_gadget_calls.is_empty() {
            self.flush_gadget_chunk()?;
        }

        let min_scratch =
            self.primary_inputs
                .checked_add(2)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "finalize primary_inputs + 2",
                })?;
        if scratch_space > u32::MAX as u64 || scratch_space < min_scratch {
            return Err(V6Error::InvalidMeta {
                reason: "scratch_space outside valid wire address bounds",
            });
        }
        if scratch_space < self.max_wire_exclusive {
            return Err(V6Error::InvalidMeta {
                reason: "scratch_space is smaller than highest wire index written",
            });
        }
        if sink_slot != NO_SINK_SLOT
            && ((sink_slot as u64) < min_scratch || (sink_slot as u64) >= scratch_space)
        {
            return Err(V6Error::InvalidMeta {
                reason: "sink_slot must lie in [2 + primary_inputs, scratch_space)",
            });
        }

        for (index, &wire) in outputs.iter().enumerate() {
            if (wire as u64) >= scratch_space || wire == sink_slot {
                return Err(V6Error::InvalidOutputWire {
                    index,
                    wire,
                    scratch_space,
                    sink_slot,
                });
            }
        }

        // Pad CHKS tail to 4 KiB alignment so O_DIRECT reads cover the final superblock cleanly.
        let chks_aligned_len = align_up_u64(self.chks_pos, SECTION_ALIGNMENT, "CHKS aligned len")?;
        let chks_tail_pad = (chks_aligned_len - self.chks_pos) as usize;
        write_zeros(&mut self.writer, chks_tail_pad)?;
        self.chks_pos = chks_aligned_len;

        let mut file_pos = (HEADER_PADDED_LEN as u64)
            .checked_add(chks_aligned_len)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "CHKS end offset",
            })?;

        let mut sections: Vec<SectionEntry> = Vec::with_capacity(5);
        sections.push(SectionEntry {
            fourcc: FOURCC_CHKS,
            version: 1,
            flags: SEC_FLAG_CRITICAL,
            offset: HEADER_PADDED_LEN as u64,
            len: chks_aligned_len,
            aux: self.superblock_bytes as u64,
        });

        // 1. Optional GDGT section.
        let gdgt_bytes = if !self.gadget_table.is_empty() {
            let bytes = self.gadget_table.to_section_bytes(self.zstd_level)?;
            let offset = file_pos;
            self.writer.write_all(&bytes)?;
            let padded_len =
                align_up_u64(bytes.len() as u64, SECTION_ALIGNMENT, "GDGT padded len")?;
            write_zeros(&mut self.writer, (padded_len - bytes.len() as u64) as usize)?;
            file_pos = file_pos
                .checked_add(padded_len)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "GDGT end offset",
                })?;
            sections.push(SectionEntry {
                fourcc: FOURCC_GDGT,
                version: 1,
                flags: SEC_FLAG_CRITICAL,
                offset,
                len: bytes.len() as u64,
                aux: self.gadget_table.len() as u64,
            });
            Some(bytes)
        } else {
            None
        };

        // 2. OUTS section.
        let outs_byte_len = outputs
            .len()
            .checked_mul(4)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "OUTS byte len",
            })?;
        let mut outs_bytes = Vec::with_capacity(outs_byte_len);
        for &w in outputs {
            outs_bytes.extend_from_slice(&w.to_le_bytes());
        }
        let outs_offset = file_pos;
        self.writer.write_all(&outs_bytes)?;
        let outs_padded = align_up_u64(
            outs_bytes.len() as u64,
            SECTION_ALIGNMENT,
            "OUTS padded len",
        )?;
        write_zeros(
            &mut self.writer,
            (outs_padded - outs_bytes.len() as u64) as usize,
        )?;
        file_pos = file_pos
            .checked_add(outs_padded)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "OUTS end offset",
            })?;
        sections.push(SectionEntry {
            fourcc: FOURCC_OUTS,
            version: 1,
            flags: SEC_FLAG_CRITICAL,
            offset: outs_offset,
            len: outs_bytes.len() as u64,
            aux: outputs.len() as u64,
        });

        // 3. META section.
        let mut min_reader_features: u16 = 0;
        if self.used_zstd_flat {
            min_reader_features |= FEATURE_FLAT_ZSTD;
        }
        if gdgt_bytes.is_some() {
            min_reader_features |= FEATURE_GADGETS;
        }

        let circuit_semantic_id = self.semantic_hasher.finalize(outputs);
        let meta = MetaV6 {
            vk_hash: self.vk_hash,
            cipher_suite_id: CIPHER_SUITE_PFHG_CCRND_AES128,
            mode_flags: MODE_FLAG_MODE_A_COMPAT,
            min_reader_features,
            primary_inputs: self.primary_inputs,
            num_outputs: outputs.len() as u64,
            scratch_space,
            xor_gates: self.xor_gates,
            and_gates: self.and_gates,
            sink_slot,
            circuit_semantic_id,
        };
        meta.validate()?;
        let meta_bytes = meta.to_bytes();
        let meta_offset = file_pos;
        self.writer.write_all(&meta_bytes)?;
        let meta_padded = align_up_u64(
            meta_bytes.len() as u64,
            SECTION_ALIGNMENT,
            "META padded len",
        )?;
        write_zeros(
            &mut self.writer,
            (meta_padded - meta_bytes.len() as u64) as usize,
        )?;
        file_pos = file_pos
            .checked_add(meta_padded)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "META end offset",
            })?;
        sections.push(SectionEntry {
            fourcc: FOURCC_META,
            version: 1,
            flags: SEC_FLAG_CRITICAL,
            offset: meta_offset,
            len: meta_bytes.len() as u64,
            aux: 0,
        });

        // 4. CIDX section.
        let cidx_byte_len = self
            .cidx
            .len()
            .checked_mul(crate::constants::CHUNK_INDEX_ENTRY_LEN)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "CIDX byte len",
            })?;
        let mut cidx_bytes = Vec::with_capacity(cidx_byte_len);
        for entry in &self.cidx {
            cidx_bytes.extend_from_slice(&entry.to_bytes());
        }
        let cidx_offset = file_pos;
        self.writer.write_all(&cidx_bytes)?;
        let cidx_padded = align_up_u64(
            cidx_bytes.len() as u64,
            SECTION_ALIGNMENT,
            "CIDX padded len",
        )?;
        write_zeros(
            &mut self.writer,
            (cidx_padded - cidx_bytes.len() as u64) as usize,
        )?;
        file_pos = file_pos
            .checked_add(cidx_padded)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "CIDX end offset",
            })?;
        sections.push(SectionEntry {
            fourcc: FOURCC_CIDX,
            version: 1,
            flags: SEC_FLAG_CRITICAL,
            offset: cidx_offset,
            len: cidx_bytes.len() as u64,
            aux: self.cidx.len() as u64,
        });

        // 5. SDIR section (4 KiB-aligned).
        let sdir_offset = file_pos;
        let sdir_count = u32::try_from(sections.len()).map_err(|_| V6Error::LimitExceeded {
            what: "SDIR entries",
            actual: sections.len() as u64,
            limit: u32::MAX as u64,
        })?;
        let mut sdir_bytes =
            Vec::with_capacity(sections.len() * crate::constants::SECTION_ENTRY_LEN);
        for s in &sections {
            sdir_bytes.extend_from_slice(&s.to_bytes());
        }
        let sdir_len = u32::try_from(sdir_bytes.len()).map_err(|_| V6Error::LimitExceeded {
            what: "SDIR bytes",
            actual: sdir_bytes.len() as u64,
            limit: u32::MAX as u64,
        })?;
        self.writer.write_all(&sdir_bytes)?;
        file_pos = file_pos
            .checked_add(sdir_len as u64)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "SDIR end offset",
            })?;

        // 6. Fixed 64-byte trailing Footer.
        let file_len = file_pos
            .checked_add(crate::constants::FOOTER_LEN as u64)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "file_len",
            })?;
        let mut footer = FooterV6 {
            footer_magic: crate::constants::FOOTER_MAGIC,
            sdir_offset,
            sdir_len,
            sdir_count,
            file_len,
            container_checksum: [0u8; 32],
        };
        let non_checksum = footer.non_checksum_bytes();
        footer.container_checksum = compute_container_checksum(
            &self.header_padded,
            &sdir_bytes,
            &meta_bytes,
            &outs_bytes,
            gdgt_bytes.as_deref(),
            &cidx_bytes,
            &non_checksum,
        );
        self.writer.write_all(&footer.to_bytes())?;
        self.writer.flush()?;

        Ok(meta)
    }

    fn flush_flat_chunk(&mut self) -> Result<(), V6Error> {
        let gate_count = self.flat_in1.len() as u32;
        if gate_count == 0 {
            return Ok(());
        }
        let and_count = self.flat_and_count;
        let (kind, payload) = encode_flat_chunk(
            &self.flat_in1,
            &self.flat_in2,
            &self.flat_out,
            &self.flat_types,
            self.zstd_level,
        )?;
        if kind == ChunkKind::SoaDeltaZstd {
            self.used_zstd_flat = true;
        }

        self.flat_in1.clear();
        self.flat_in2.clear();
        self.flat_out.clear();
        self.flat_types.clear();
        self.flat_and_count = 0;

        self.write_chks_chunk(kind, &payload, gate_count, and_count)
    }

    fn flush_gadget_chunk(&mut self) -> Result<(), V6Error> {
        if self.pending_gadget_calls.is_empty() {
            return Ok(());
        }
        let payload = encode_gadget_calls_with_zstd(&self.pending_gadget_calls, self.zstd_level)?;
        let gate_count =
            u32::try_from(self.pending_gadget_gates).map_err(|_| V6Error::LimitExceeded {
                what: "GadgetCalls chunk gate_count",
                actual: self.pending_gadget_gates,
                limit: u32::MAX as u64,
            })?;
        let and_count =
            u32::try_from(self.pending_gadget_ands).map_err(|_| V6Error::LimitExceeded {
                what: "GadgetCalls chunk and_count",
                actual: self.pending_gadget_ands,
                limit: u32::MAX as u64,
            })?;

        self.pending_gadget_calls.clear();
        self.pending_gadget_gates = 0;
        self.pending_gadget_ands = 0;
        self.pending_gadget_raw_bytes = 4;

        self.write_chks_chunk(ChunkKind::GadgetCalls, &payload, gate_count, and_count)
    }

    /// Writes a 16-byte aligned logical chunk into `CHKS` without straddling a superblock boundary.
    fn write_chks_chunk(
        &mut self,
        kind: ChunkKind,
        payload: &[u8],
        gate_count: u32,
        and_count: u32,
    ) -> Result<(), V6Error> {
        if payload.is_empty() {
            return Err(V6Error::WriterStateError {
                reason: "chunk payload must be non-empty",
            });
        }
        let max_len = self.superblock_bytes.min(MAX_CHUNK_PAYLOAD_BYTES);
        if payload.len() > max_len {
            return Err(V6Error::LimitExceeded {
                what: "chunk payload bytes",
                actual: payload.len() as u64,
                limit: max_len as u64,
            });
        }

        let aligned_len =
            align_up_usize(payload.len(), CHUNK_ALIGNMENT as usize, "chunk aligned_len")?;
        if aligned_len > self.superblock_bytes {
            return Err(V6Error::LimitExceeded {
                what: "aligned chunk bytes",
                actual: aligned_len as u64,
                limit: self.superblock_bytes as u64,
            });
        }

        // If this chunk would straddle the current superblock boundary, zero-pad the superblock tail.
        if self.superblock_pos > 0 && self.superblock_pos + aligned_len > self.superblock_bytes {
            let pad = self.superblock_bytes - self.superblock_pos;
            write_zeros(&mut self.writer, pad)?;
            self.chks_pos =
                self.chks_pos
                    .checked_add(pad as u64)
                    .ok_or(V6Error::ArithmeticOverflow {
                        context: "CHKS superblock pad",
                    })?;
            self.superblock_pos = 0;
        }

        let byte_offset = self.chks_pos;
        let chunk_blake3_128 = compute_chunk_blake3_128(payload);
        let entry = ChunkIndexEntry {
            byte_offset,
            gate_ctr_start: self.gate_ctr,
            byte_len: payload.len() as u32,
            gate_count,
            and_count,
            chunk_kind_flags: kind.to_flags(),
            chunk_blake3_128,
        };
        self.cidx.push(entry);

        self.writer.write_all(payload)?;
        let chunk_pad = aligned_len - payload.len();
        if chunk_pad > 0 {
            self.writer.write_all(&ZERO_PAGE[..chunk_pad])?;
        }

        self.chks_pos =
            self.chks_pos
                .checked_add(aligned_len as u64)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "CHKS chunk advance",
                })?;
        self.superblock_pos += aligned_len;
        if self.superblock_pos == self.superblock_bytes {
            self.superblock_pos = 0;
        }

        self.gate_ctr =
            self.gate_ctr
                .checked_add(gate_count as u64)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "WriterV6 gate_ctr",
                })?;
        self.and_gates =
            self.and_gates
                .checked_add(and_count as u64)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "WriterV6 and_gates",
                })?;
        self.xor_gates = self
            .xor_gates
            .checked_add((gate_count - and_count) as u64)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "WriterV6 xor_gates",
            })?;

        Ok(())
    }
}

fn write_zeros(writer: &mut impl Write, mut count: usize) -> Result<(), V6Error> {
    while count > 0 {
        let step = count.min(ZERO_PAGE.len());
        writer.write_all(&ZERO_PAGE[..step])?;
        count -= step;
    }
    Ok(())
}
