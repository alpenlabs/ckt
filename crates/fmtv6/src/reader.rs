//! Fail-closed metadata loader and `cynosure`-pipelined fixed-buffer parallel reader for CKT v6.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use cynosure::site_d::ringbuf::{Consumer, Producer, RingBuf};
use kanal::{AsyncReceiver, Receiver, Sender, bounded, bounded_async};
use monoio::buf::{IoBuf, IoBufMut, SliceMut};
use monoio::{FusionDriver, select};

use crate::codec::{SliceBufferPool, ValidatedChunk, decode_flat_chunk_with_decompressor};
use crate::constants::{
    CHUNK_ALIGNMENT, CHUNK_INDEX_ENTRY_LEN, DEFAULT_CHUNK_GATES, FOOTER_LEN, FOURCC_CHKS,
    FOURCC_CIDX, FOURCC_GDGT, FOURCC_META, FOURCC_OUTS, HEADER_LEN, HEADER_PADDED_LEN,
    MAX_CHUNK_GATES, MAX_CHUNK_PAYLOAD_BYTES, MAX_CIDX_BYTES, MAX_GADGET_CHUNK_GATES,
    MAX_GADGET_SECTION_BYTES, MAX_OUTS_BYTES, MAX_SDIR_ENTRIES, MAX_SUPERBLOCK_BYTES, META_LEN,
    SEC_FLAG_CRITICAL, SECTION_ALIGNMENT, SECTION_ENTRY_LEN, TIER3_MAX_BATCH_ANDS,
    TIER3_MAX_BATCH_CHUNKS, TIER3_MAX_BATCH_GATES,
};
use crate::error::{FourCcDisplay, V6Error};
use crate::format::{
    ChunkIndexEntry, ChunkKind, FooterV6, HeaderV6, MetaV6, SectionEntry, align_up_u64,
    compute_chunk_blake3_128, compute_container_checksum,
};
use crate::gadget::{
    GadgetCall, GadgetCallExpander, GadgetTable, decode_gadget_calls_with_decompressor,
    validate_gadget_calls_against_table,
};

/// Power-of-two capacity of the lock-free `cynosure` batch ring buffer between expander and consumer.
const BATCH_RINGBUF_CAPACITY: usize = 8;

/// Validated, thread-free metadata and index view of a CKT v6 container.
///
/// Opening a [`CircuitMetadataV6`] performs full fail-closed structural, alignment, disjointness,
/// padding, `CIDX` cross-validation, optional `GDGT` validation, and `container_checksum`
/// authentication without spawning background threads.
#[derive(Debug, Clone)]
pub struct CircuitMetadataV6 {
    header: HeaderV6,
    meta: MetaV6,
    footer: FooterV6,
    outputs: Vec<u32>,
    gadget_table: Option<Arc<GadgetTable>>,
    chunk_index: Vec<ChunkIndexEntry>,
    chks_offset: u64,
    chks_len: u64,
    superblock_bytes: usize,
}

impl CircuitMetadataV6 {
    /// Opens `path` and performs complete fail-closed structural and checksum validation.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, V6Error> {
        let mut file = File::open(path.as_ref())?;
        let file_len = file.metadata()?.len();

        let min_len = (HEADER_PADDED_LEN + FOOTER_LEN) as u64;
        if file_len < min_len {
            return Err(V6Error::FileTooSmall { file_len, min_len });
        }

        // 1. Read and validate 4 KiB padded header.
        let mut header_padded = vec![0u8; HEADER_PADDED_LEN];
        file.read_exact(&mut header_padded)?;
        let header_arr: [u8; HEADER_LEN] = header_padded[..HEADER_LEN]
            .try_into()
            .expect("header_padded is HEADER_PADDED_LEN >= HEADER_LEN");
        let header = HeaderV6::from_bytes(&header_arr)?;
        if let Some(pos) = header_padded[HEADER_LEN..].iter().position(|&b| b != 0) {
            return Err(V6Error::NonZeroPadding {
                context: "Header padding",
                offset: (HEADER_LEN + pos) as u64,
            });
        }

        // 2. Read and validate trailing 64-byte footer.
        let footer_offset = file_len - FOOTER_LEN as u64;
        file.seek(SeekFrom::Start(footer_offset))?;
        let mut footer_bytes = [0u8; FOOTER_LEN];
        file.read_exact(&mut footer_bytes)?;
        let footer = FooterV6::from_bytes(&footer_bytes)?;
        if footer.file_len != file_len {
            return Err(V6Error::FileLenMismatch {
                footer_len: footer.file_len,
                actual_len: file_len,
            });
        }

        // 3. Validate SDIR bounds, alignment, entry cap, and zero trailing gap to Footer.
        if footer.sdir_offset < HEADER_PADDED_LEN as u64 {
            return Err(V6Error::InvalidSectionDirectory {
                reason: "sdir_offset overlaps padded header",
            });
        }
        if !footer.sdir_offset.is_multiple_of(SECTION_ALIGNMENT) {
            return Err(V6Error::UnalignedOffset {
                context: "FooterV6.sdir_offset",
                offset: footer.sdir_offset,
                alignment: SECTION_ALIGNMENT,
            });
        }
        if footer.sdir_count as usize > MAX_SDIR_ENTRIES {
            return Err(V6Error::LimitExceeded {
                what: "SDIR entry count",
                actual: footer.sdir_count as u64,
                limit: MAX_SDIR_ENTRIES as u64,
            });
        }
        let expected_sdir_len = (footer.sdir_count as u64)
            .checked_mul(SECTION_ENTRY_LEN as u64)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "sdir_len",
            })?;
        if footer.sdir_len as u64 != expected_sdir_len {
            return Err(V6Error::InvalidSectionDirectory {
                reason: "sdir_len != sdir_count * 32",
            });
        }
        let sdir_end = footer
            .sdir_offset
            .checked_add(footer.sdir_len as u64)
            .ok_or(V6Error::ArithmeticOverflow {
                context: "sdir_end",
            })?;
        if sdir_end > footer_offset {
            return Err(V6Error::InvalidSectionDirectory {
                reason: "SDIR extends past footer_offset",
            });
        }
        let sdir_footer_gap = footer_offset - sdir_end;
        if sdir_footer_gap >= SECTION_ALIGNMENT {
            return Err(V6Error::InvalidSectionDirectory {
                reason: "excessive gap between SDIR and Footer",
            });
        }
        if sdir_footer_gap > 0 {
            verify_zero_range(
                &mut file,
                sdir_end,
                sdir_footer_gap as usize,
                "SDIR-Footer gap",
            )?;
        }

        // 4. Read and validate SDIR entries (sorted, disjoint, 4 KiB-aligned, zero inter-section pad).
        file.seek(SeekFrom::Start(footer.sdir_offset))?;
        let mut sdir_bytes = vec![0u8; footer.sdir_len as usize];
        file.read_exact(&mut sdir_bytes)?;

        let mut seen_fourcc = HashSet::with_capacity(footer.sdir_count as usize);
        let mut entries = Vec::with_capacity(footer.sdir_count as usize);
        let mut prev_end: u64 = HEADER_PADDED_LEN as u64;
        let mut prev_fourcc: Option<[u8; 4]> = None;

        for raw in sdir_bytes.as_chunks::<SECTION_ENTRY_LEN>().0 {
            let entry = SectionEntry::from_bytes(raw);

            if !seen_fourcc.insert(entry.fourcc) {
                return Err(V6Error::DuplicateSection(FourCcDisplay(entry.fourcc)));
            }
            if !entry.offset.is_multiple_of(SECTION_ALIGNMENT) {
                return Err(V6Error::UnalignedOffset {
                    context: "SectionEntry.offset",
                    offset: entry.offset,
                    alignment: SECTION_ALIGNMENT,
                });
            }
            let end = entry
                .offset
                .checked_add(entry.len)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "SectionEntry end",
                })?;
            if end > footer.sdir_offset {
                return Err(V6Error::SectionOutOfBounds {
                    fourcc: FourCcDisplay(entry.fourcc),
                    offset: entry.offset,
                    len: entry.len,
                    limit: footer.sdir_offset,
                });
            }

            if let Some(prev_tag) = prev_fourcc {
                if entry.offset < prev_end {
                    return Err(V6Error::OverlappingSections {
                        prev_fourcc: FourCcDisplay(prev_tag),
                        prev_end,
                        next_fourcc: FourCcDisplay(entry.fourcc),
                        next_offset: entry.offset,
                    });
                }
                let expected_next =
                    align_up_u64(prev_end, SECTION_ALIGNMENT, "inter-section alignment")?;
                if entry.offset != expected_next {
                    return Err(V6Error::InvalidSectionDirectory {
                        reason: "inter-section gap exceeds 4 KiB alignment padding",
                    });
                }
                let pad_len = (entry.offset - prev_end) as usize;
                if pad_len > 0 {
                    verify_zero_range(&mut file, prev_end, pad_len, "inter-section padding")?;
                }
            } else if entry.offset != HEADER_PADDED_LEN as u64 {
                return Err(V6Error::InvalidSectionDirectory {
                    reason: "first section must start immediately after padded header at 4096",
                });
            }

            // Validate critical flags on known and unknown sections.
            let is_known = matches!(
                entry.fourcc,
                FOURCC_CHKS | FOURCC_GDGT | FOURCC_OUTS | FOURCC_META | FOURCC_CIDX
            );
            let is_critical = (entry.flags & SEC_FLAG_CRITICAL) != 0;
            if is_known {
                if !is_critical {
                    return Err(V6Error::MissingCriticalFlag(FourCcDisplay(entry.fourcc)));
                }
                if entry.flags != SEC_FLAG_CRITICAL {
                    return Err(V6Error::InvalidSectionDirectory {
                        reason: "unknown section flag bit set on known section",
                    });
                }
                if entry.version != 1 {
                    return Err(V6Error::UnsupportedVersion {
                        expected: 1,
                        found: entry.version,
                    });
                }
            } else if is_critical {
                return Err(V6Error::UnknownCriticalSection(FourCcDisplay(entry.fourcc)));
            }

            prev_end = end;
            prev_fourcc = Some(entry.fourcc);
            entries.push(entry);
        }

        // Verify zero padding between last section and SDIR.
        if prev_fourcc.is_some() {
            let expected_sdir = align_up_u64(
                prev_end,
                SECTION_ALIGNMENT,
                "last section to SDIR alignment",
            )?;
            if footer.sdir_offset != expected_sdir {
                return Err(V6Error::InvalidSectionDirectory {
                    reason: "gap between last section and SDIR exceeds 4 KiB alignment padding",
                });
            }
            let pad_len = (footer.sdir_offset - prev_end) as usize;
            if pad_len > 0 {
                verify_zero_range(
                    &mut file,
                    prev_end,
                    pad_len,
                    "final section to SDIR padding",
                )?;
            }
        }

        // Locate required sections and optional GDGT.
        let find_sec = |tag: [u8; 4]| entries.iter().copied().find(|e| e.fourcc == tag);
        let chks_sec = find_sec(FOURCC_CHKS)
            .ok_or(V6Error::MissingRequiredSection(FourCcDisplay(FOURCC_CHKS)))?;
        let outs_sec = find_sec(FOURCC_OUTS)
            .ok_or(V6Error::MissingRequiredSection(FourCcDisplay(FOURCC_OUTS)))?;
        let meta_sec = find_sec(FOURCC_META)
            .ok_or(V6Error::MissingRequiredSection(FourCcDisplay(FOURCC_META)))?;
        let cidx_sec = find_sec(FOURCC_CIDX)
            .ok_or(V6Error::MissingRequiredSection(FourCcDisplay(FOURCC_CIDX)))?;
        let gdgt_sec = find_sec(FOURCC_GDGT);

        if chks_sec.offset != header.chks_offset {
            return Err(V6Error::InvalidChksOffset {
                expected: header.chks_offset,
                found: chks_sec.offset,
            });
        }
        if !chks_sec.len.is_multiple_of(SECTION_ALIGNMENT) {
            return Err(V6Error::UnalignedOffset {
                context: "CHKS.len",
                offset: chks_sec.len,
                alignment: SECTION_ALIGNMENT,
            });
        }
        let superblock_bytes =
            usize::try_from(chks_sec.aux).map_err(|_| V6Error::LimitExceeded {
                what: "CHKS.aux superblock_bytes",
                actual: chks_sec.aux,
                limit: MAX_SUPERBLOCK_BYTES as u64,
            })?;
        if superblock_bytes < SECTION_ALIGNMENT as usize
            || superblock_bytes > MAX_SUPERBLOCK_BYTES
            || !(superblock_bytes as u64).is_multiple_of(SECTION_ALIGNMENT)
        {
            return Err(V6Error::UnalignedOffset {
                context: "CHKS superblock_bytes",
                offset: chks_sec.aux,
                alignment: SECTION_ALIGNMENT,
            });
        }

        // 5. Enforce hard OOM caps before allocating tail section buffers.
        if meta_sec.len != META_LEN as u64 {
            return Err(V6Error::InvalidMeta {
                reason: "META section length does not equal 128 bytes",
            });
        }
        if outs_sec.len > MAX_OUTS_BYTES as u64 {
            return Err(V6Error::LimitExceeded {
                what: "OUTS section bytes",
                actual: outs_sec.len,
                limit: MAX_OUTS_BYTES as u64,
            });
        }
        if cidx_sec.len > MAX_CIDX_BYTES as u64 {
            return Err(V6Error::LimitExceeded {
                what: "CIDX section bytes",
                actual: cidx_sec.len,
                limit: MAX_CIDX_BYTES as u64,
            });
        }
        if let Some(g) = gdgt_sec
            && g.len > MAX_GADGET_SECTION_BYTES as u64
        {
            return Err(V6Error::LimitExceeded {
                what: "GDGT section bytes",
                actual: g.len,
                limit: MAX_GADGET_SECTION_BYTES as u64,
            });
        }

        // 6. Read tail sections and verify container_checksum FIRST (fail-closed authentication).
        let meta_bytes = read_section_bytes(&mut file, meta_sec)?;
        let outs_bytes = read_section_bytes(&mut file, outs_sec)?;
        let gdgt_bytes = match gdgt_sec {
            Some(g) => Some(read_section_bytes(&mut file, g)?),
            None => None,
        };
        let cidx_bytes = read_section_bytes(&mut file, cidx_sec)?;

        let expected_checksum = compute_container_checksum(
            &header_padded,
            &sdir_bytes,
            &meta_bytes,
            &outs_bytes,
            gdgt_bytes.as_deref(),
            &cidx_bytes,
            &footer.non_checksum_bytes(),
        );
        if expected_checksum != footer.container_checksum {
            return Err(V6Error::ContainerChecksumMismatch);
        }

        // 7. Parse and validate META.
        let meta_arr: [u8; META_LEN] = meta_bytes
            .try_into()
            .expect("meta_sec.len was checked == META_LEN");
        let meta = MetaV6::from_bytes(&meta_arr)?;
        let total_gates = meta.total_gates()?;

        // 8. Parse and validate OUTS.
        let expected_outs_bytes =
            meta.num_outputs
                .checked_mul(4)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "OUTS num_outputs * 4",
                })?;
        if outs_sec.len != expected_outs_bytes || outs_sec.aux != meta.num_outputs {
            return Err(V6Error::InvalidMeta {
                reason: "OUTS section size or aux does not match META.num_outputs",
            });
        }
        let mut outputs = Vec::with_capacity(meta.num_outputs as usize);
        for (index, &chunk) in outs_bytes.as_chunks::<4>().0.iter().enumerate() {
            let wire = u32::from_le_bytes(chunk);
            if (wire as u64) >= meta.scratch_space || wire == meta.sink_slot {
                return Err(V6Error::InvalidOutputWire {
                    index,
                    wire,
                    scratch_space: meta.scratch_space,
                    sink_slot: meta.sink_slot,
                });
            }
            outputs.push(wire);
        }

        // 9. Parse and validate optional GDGT section.
        let gadget_table = match (gdgt_sec, gdgt_bytes) {
            (Some(sec), Some(bytes)) => {
                let table = GadgetTable::from_section_bytes(&bytes)?;
                if table.len() as u64 != sec.aux {
                    return Err(V6Error::InvalidGadget {
                        gadget_idx: 0,
                        reason: "GDGT.aux does not match decoded gadget count",
                    });
                }
                Some(Arc::new(table))
            }
            _ => None,
        };

        // 10. Parse and cross-validate CIDX.
        if !cidx_sec.len.is_multiple_of(CHUNK_INDEX_ENTRY_LEN as u64) {
            return Err(V6Error::InvalidChunkIndex {
                chunk_idx: 0,
                reason: "CIDX byte length is not a multiple of 48",
            });
        }
        let num_chunks = (cidx_sec.len / CHUNK_INDEX_ENTRY_LEN as u64) as usize;
        if cidx_sec.aux != num_chunks as u64 {
            return Err(V6Error::InvalidChunkIndex {
                chunk_idx: 0,
                reason: "CIDX.aux does not match entry count",
            });
        }

        let mut chunk_index = Vec::with_capacity(num_chunks);
        let mut prev_chunk_end: u64 = 0;
        let mut running_gate_ctr: u64 = 0;
        let mut running_and_gates: u64 = 0;
        let sb_u64 = superblock_bytes as u64;

        for (chunk_idx, raw) in cidx_bytes
            .as_chunks::<CHUNK_INDEX_ENTRY_LEN>()
            .0
            .iter()
            .enumerate()
        {
            let entry = ChunkIndexEntry::from_bytes(raw);

            if !entry.byte_offset.is_multiple_of(CHUNK_ALIGNMENT) {
                return Err(V6Error::UnalignedOffset {
                    context: "ChunkIndexEntry.byte_offset",
                    offset: entry.byte_offset,
                    alignment: CHUNK_ALIGNMENT,
                });
            }
            if entry.byte_len == 0 {
                return Err(V6Error::InvalidChunkIndex {
                    chunk_idx,
                    reason: "chunk byte_len must be >= 1",
                });
            }
            if (entry.byte_len as usize) > MAX_CHUNK_PAYLOAD_BYTES
                || (entry.byte_len as usize) > superblock_bytes
            {
                return Err(V6Error::LimitExceeded {
                    what: "ChunkIndexEntry.byte_len",
                    actual: entry.byte_len as u64,
                    limit: MAX_CHUNK_PAYLOAD_BYTES.min(superblock_bytes) as u64,
                });
            }
            if entry.byte_offset < prev_chunk_end {
                return Err(V6Error::InvalidChunkIndex {
                    chunk_idx,
                    reason: "chunk byte ranges overlap or are unsorted",
                });
            }
            let entry_end = entry.byte_offset.checked_add(entry.byte_len as u64).ok_or(
                V6Error::ArithmeticOverflow {
                    context: "ChunkIndexEntry end",
                },
            )?;
            if entry_end > chks_sec.len {
                return Err(V6Error::InvalidChunkIndex {
                    chunk_idx,
                    reason: "chunk extends beyond CHKS section",
                });
            }

            // Ensure no chunk straddles a superblock boundary.
            if (entry.byte_offset / sb_u64) != ((entry_end - 1) / sb_u64) {
                return Err(V6Error::InvalidChunkIndex {
                    chunk_idx,
                    reason: "chunk straddles CHKS superblock boundary",
                });
            }

            if entry.gate_count == 0 {
                return Err(V6Error::InvalidChunkIndex {
                    chunk_idx,
                    reason: "chunk gate_count must be >= 1",
                });
            }
            if entry.and_count > entry.gate_count {
                return Err(V6Error::InvalidChunkIndex {
                    chunk_idx,
                    reason: "chunk and_count exceeds gate_count",
                });
            }
            if entry.gate_ctr_start != running_gate_ctr {
                return Err(V6Error::InvalidChunkIndex {
                    chunk_idx,
                    reason: "gate_ctr_start is not contiguous with previous chunk",
                });
            }

            let kind = entry.kind()?;
            match kind {
                ChunkKind::RawFlatSoA | ChunkKind::SoaDeltaZstd => {
                    if entry.gate_count > MAX_CHUNK_GATES {
                        return Err(V6Error::LimitExceeded {
                            what: "flat chunk gate_count",
                            actual: entry.gate_count as u64,
                            limit: MAX_CHUNK_GATES as u64,
                        });
                    }
                }
                ChunkKind::GadgetCalls => {
                    if gadget_table.is_none() {
                        return Err(V6Error::UnexpectedGadgetCallsWithoutGdgt { chunk_idx });
                    }
                    if entry.gate_count > MAX_GADGET_CHUNK_GATES {
                        return Err(V6Error::LimitExceeded {
                            what: "GadgetCalls chunk gate_count",
                            actual: entry.gate_count as u64,
                            limit: MAX_GADGET_CHUNK_GATES as u64,
                        });
                    }
                }
            }

            running_gate_ctr = running_gate_ctr
                .checked_add(entry.gate_count as u64)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "CIDX sum(gate_count)",
                })?;
            running_and_gates = running_and_gates
                .checked_add(entry.and_count as u64)
                .ok_or(V6Error::ArithmeticOverflow {
                    context: "CIDX sum(and_count)",
                })?;
            prev_chunk_end = align_up_u64(entry_end, CHUNK_ALIGNMENT, "chunk aligned end")?;
            chunk_index.push(entry);
        }

        if running_gate_ctr != total_gates {
            return Err(V6Error::InvalidChunkIndex {
                chunk_idx: chunk_index.len(),
                reason: "sum(CIDX.gate_count) does not equal META.xor_gates + META.and_gates",
            });
        }
        if running_and_gates != meta.and_gates {
            return Err(V6Error::InvalidChunkIndex {
                chunk_idx: chunk_index.len(),
                reason: "sum(CIDX.and_count) does not equal META.and_gates",
            });
        }

        let expected_chks_len = if num_chunks == 0 {
            0
        } else {
            align_up_u64(
                prev_chunk_end,
                SECTION_ALIGNMENT,
                "CHKS expected aligned len",
            )?
        };
        if chks_sec.len != expected_chks_len {
            return Err(V6Error::InvalidChunkIndex {
                chunk_idx: num_chunks,
                reason: "CHKS section length does not match aligned end of last chunk",
            });
        }

        Ok(Self {
            header,
            meta,
            footer,
            outputs,
            gadget_table,
            chunk_index,
            chks_offset: chks_sec.offset,
            chks_len: chks_sec.len,
            superblock_bytes,
        })
    }

    /// Returns the validated container header.
    #[inline]
    pub fn header(&self) -> &HeaderV6 {
        &self.header
    }

    /// Returns the validated circuit metadata (`META`).
    #[inline]
    pub fn meta(&self) -> &MetaV6 {
        &self.meta
    }

    /// Returns the validated trailing footer (`FooterV6`).
    #[inline]
    pub fn footer(&self) -> &FooterV6 {
        &self.footer
    }

    /// Returns the validated circuit output wire indices (`OUTS`).
    #[inline]
    pub fn outputs(&self) -> &[u32] {
        &self.outputs
    }

    /// Returns the optional validated gadget table (`GDGT`), if present.
    #[inline]
    pub fn gadget_table(&self) -> Option<&Arc<GadgetTable>> {
        self.gadget_table.as_ref()
    }

    /// Returns the validated chunk index (`CIDX`).
    #[inline]
    pub fn chunk_index(&self) -> &[ChunkIndexEntry] {
        &self.chunk_index
    }

    /// Returns the file offset where `CHKS` begins (`4096`).
    #[inline]
    pub fn chks_offset(&self) -> u64 {
        self.chks_offset
    }

    /// Returns the 4 KiB-aligned byte length of `CHKS`.
    #[inline]
    pub fn chks_len(&self) -> u64 {
        self.chks_len
    }

    /// Returns the on-disk superblock size in bytes.
    #[inline]
    pub fn superblock_bytes(&self) -> usize {
        self.superblock_bytes
    }
}

/// Tier-3 compression-invariant batch of decoded, validated chunks.
///
/// Always bounded by [`TIER3_MAX_BATCH_GATES`] (`<= 524,288` gates) and [`TIER3_MAX_BATCH_ANDS`]
/// (`<= 196,608` AND gates = `<= 3.0 MiB` ciphertext).
#[derive(Debug, Clone)]
pub struct DecodedBatch {
    /// Ordered list of validated SoA chunks.
    pub chunks: Vec<ValidatedChunk>,
    /// Total gates across `chunks`.
    pub total_gates: usize,
    /// Total AND gates across `chunks`.
    pub total_and_gates: usize,
}

/// 4 KiB-aligned owned buffer suitable for `O_DIRECT` / `monoio` superblock reads.
struct AlignedSuperblock {
    ptr: NonNull<u8>,
    len: usize,
    cap: usize,
    layout: Layout,
}

// SAFETY: `AlignedSuperblock` uniquely owns its heap allocation; once wrapped in `Arc` it is
// immutable and safely shared across I/O and decode worker threads.
unsafe impl Send for AlignedSuperblock {}
unsafe impl Sync for AlignedSuperblock {}

impl AlignedSuperblock {
    fn new(cap: usize) -> Result<Self, V6Error> {
        let layout = Layout::from_size_align(cap, SECTION_ALIGNMENT as usize).map_err(|_| {
            V6Error::UnalignedOffset {
                context: "AlignedSuperblock layout",
                offset: cap as u64,
                alignment: SECTION_ALIGNMENT,
            }
        })?;
        // SAFETY: `cap >= SECTION_ALIGNMENT > 0` and alignment is a valid power of two.
        let raw = unsafe { alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            std::alloc::handle_alloc_error(layout);
        };
        Ok(Self {
            ptr,
            len: cap,
            cap,
            layout,
        })
    }

    #[inline]
    fn truncate(&mut self, new_len: usize) {
        assert!(
            new_len <= self.cap,
            "AlignedSuperblock truncate out of bounds"
        );
        self.len = new_len;
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` is valid for `self.len <= self.cap` initialized bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for AlignedSuperblock {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `self.layout` in `AlignedSuperblock::new`.
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

// SAFETY: `ptr` points to a heap allocation that stays pinned in memory for the lifetime of `Self`.
unsafe impl IoBuf for AlignedSuperblock {
    fn read_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    fn bytes_init(&self) -> usize {
        self.len
    }
}

// SAFETY: `ptr` points to `self.cap` uniquely-owned writable bytes that never relocate.
unsafe impl IoBufMut for AlignedSuperblock {
    fn write_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    fn bytes_total(&mut self) -> usize {
        self.cap
    }

    unsafe fn set_init(&mut self, pos: usize) {
        debug_assert!(pos <= self.cap);
        self.len = pos;
    }
}

/// Drop guard that reports a fatal panic error to the pipeline if a worker thread unwinds.
struct WorkerPanicGuard {
    result_tx: Sender<DecodeResult>,
}

impl Drop for WorkerPanicGuard {
    fn drop(&mut self) {
        if thread::panicking() {
            let _ = self
                .result_tx
                .send(DecodeResult::Error(V6Error::ReaderWorkerPanicked));
        }
    }
}

/// Drop guard ensuring `expander_done` is always signaled when the expander thread exits.
struct ExpanderDoneGuard {
    done: Arc<AtomicBool>,
}

impl Drop for ExpanderDoneGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
    }
}

enum DecodeJob {
    Chunk {
        chunk_idx: usize,
        entry: ChunkIndexEntry,
        superblock: Arc<AlignedSuperblock>,
        rel_offset: usize,
    },
}

/// Compact decoded representation stored in the bounded reorder buffer.
///
/// `GadgetCalls` chunks remain as compact decoded [`GadgetCall`] lists until lazily expanded
/// slice-by-slice in the background expander thread, keeping memory strictly O(Tier-3 batch).
#[derive(Debug)]
enum DecodedItem {
    Flat(ValidatedChunk),
    Gadgets {
        calls: Vec<GadgetCall>,
        entry: ChunkIndexEntry,
    },
}

#[derive(Debug)]
enum DecodeResult {
    Decoded { chunk_idx: usize, item: DecodedItem },
    IoFinished,
    Error(V6Error),
}

/// Lock-free message transferred from the background expander thread to [`ReaderV6`].
#[derive(Debug)]
enum BatchMsg {
    Batch(Arc<DecodedBatch>),
    Eof,
    Error(V6Error),
}

/// 4-tier `cynosure`-pipelined parallel reader for CKT v6 files.
///
/// Spawns one `monoio` superblock I/O thread, a configurable pool of parallel chunk
/// verification/decode workers, and one dedicated off-thread assembler/expander stage connected
/// to the consumer via a lock-free `cynosure::site_d::ringbuf` backed by recycled SoA buffers.
/// Yields strictly in-order Tier-3 `Arc<DecodedBatch>` batches and propagates every I/O, checksum,
/// decode, or worker-panic error fail-closed.
pub struct ReaderV6 {
    metadata: CircuitMetadataV6,
    batch_consumer: Option<Consumer<BatchMsg>>,
    stop_flag: Arc<AtomicBool>,
    io_stop_tx: Option<kanal::AsyncSender<()>>,
    expander_done: Arc<AtomicBool>,
    io_handle: Option<JoinHandle<()>>,
    worker_handles: Vec<JoinHandle<()>>,
    expander_handle: Option<JoinHandle<()>>,
    eof: bool,
    failed: bool,
}

impl std::fmt::Debug for ReaderV6 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReaderV6")
            .field("meta", self.metadata.meta())
            .field("total_chunks", &self.metadata.chunk_index().len())
            .field("decode_workers", &self.worker_handles.len())
            .field("eof", &self.eof)
            .field("failed", &self.failed)
            .finish()
    }
}

impl ReaderV6 {
    /// Opens `path` using the default parallel decode thread count (`min(4, max(2, cores / 2))`).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, V6Error> {
        let cores = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let default_threads = (cores / 2).clamp(2, 4);
        Self::open_with_threads(path, default_threads)
    }

    /// Opens `path` with an explicit number of parallel decode worker threads (`>= 1`).
    pub fn open_with_threads(
        path: impl AsRef<Path>,
        decode_threads: usize,
    ) -> Result<Self, V6Error> {
        let metadata = CircuitMetadataV6::open(path.as_ref())?;
        let decode_threads = decode_threads.max(1);
        let num_chunks = metadata.chunk_index().len();

        let stop_flag = Arc::new(AtomicBool::new(false));
        let expander_done = Arc::new(AtomicBool::new(false));
        if num_chunks == 0 {
            expander_done.store(true, Ordering::Release);
            return Ok(Self {
                metadata,
                batch_consumer: None,
                stop_flag,
                io_stop_tx: None,
                expander_done,
                io_handle: None,
                worker_handles: Vec::new(),
                expander_handle: None,
                eof: true,
                failed: false,
            });
        }

        let total_gates = metadata.meta().total_gates()?;
        let pool_buf_cap = total_gates.min(DEFAULT_CHUNK_GATES as u64) as usize;
        let buffer_pool = SliceBufferPool::new(pool_buf_cap);

        let window_size = decode_threads * 4;
        let (window_tx, window_rx) = bounded::<()>(window_size);
        for _ in 0..window_size {
            let _ = window_tx.try_send(());
        }

        let (job_tx, job_rx) = bounded::<DecodeJob>(window_size);
        // Reserve extra slots for IoFinished and panic/error notifications so threads never block.
        let (result_tx, result_rx) = bounded::<DecodeResult>(window_size + decode_threads + 2);
        let (batch_producer, batch_consumer) =
            RingBuf::<BatchMsg>::new(BATCH_RINGBUF_CAPACITY).split();

        // Spawn dedicated decode worker pool.
        let mut worker_handles = Vec::with_capacity(decode_threads);
        let meta_copy = *metadata.meta();
        let gadget_table = metadata.gadget_table().cloned();

        for _ in 0..decode_threads {
            let rx = job_rx.clone();
            let tx = result_tx.clone();
            let stop = Arc::clone(&stop_flag);
            let gadgets = gadget_table.clone();
            let pool = buffer_pool.clone();

            let jh = thread::spawn(move || {
                decode_worker_loop(rx, tx, stop, meta_copy, gadgets, pool);
            });
            worker_handles.push(jh);
        }
        // Drop parent copy of `job_rx` so channel closes cleanly once workers exit.
        drop(job_rx);

        // Spawn single superblock I/O thread running monoio.
        let io_path = path.as_ref().to_path_buf();
        let io_cidx = metadata.chunk_index().to_vec();
        let chks_offset = metadata.chks_offset();
        let chks_len = metadata.chks_len();
        let superblock_bytes = metadata.superblock_bytes();
        let io_stop = Arc::clone(&stop_flag);
        let io_result_tx = result_tx;

        let (io_stop_tx, io_stop_rx) = bounded_async::<()>(1);
        let io_handle = thread::spawn(move || {
            io_thread_run(
                io_path,
                io_cidx,
                chks_offset,
                chks_len,
                superblock_bytes,
                window_rx,
                job_tx,
                io_result_tx,
                io_stop,
                io_stop_rx,
            );
        });

        // Spawn dedicated off-thread assembler/expander stage feeding the lock-free ringbuf.
        let exp_stop = Arc::clone(&stop_flag);
        let exp_done = Arc::clone(&expander_done);
        let exp_gadgets = gadget_table;
        let exp_pool = buffer_pool;
        let expander_handle = thread::spawn(move || {
            expander_thread_run(
                num_chunks,
                meta_copy,
                exp_gadgets,
                exp_pool,
                result_rx,
                window_tx,
                batch_producer,
                exp_stop,
                exp_done,
            );
        });

        Ok(Self {
            metadata,
            batch_consumer: Some(batch_consumer),
            stop_flag,
            io_stop_tx: Some(io_stop_tx),
            expander_done,
            io_handle: Some(io_handle),
            worker_handles,
            expander_handle: Some(expander_handle),
            eof: false,
            failed: false,
        })
    }

    /// Returns the validated container metadata.
    #[inline]
    pub fn metadata(&self) -> &CircuitMetadataV6 {
        &self.metadata
    }

    /// Returns the validated `META` section.
    #[inline]
    pub fn meta(&self) -> &MetaV6 {
        self.metadata.meta()
    }

    /// Returns the validated output wire indices (`OUTS`).
    #[inline]
    pub fn outputs(&self) -> &[u32] {
        self.metadata.outputs()
    }

    /// Synchronously retrieves the next strictly in-order Tier-3 `Arc<DecodedBatch>` from the
    /// lock-free `cynosure` ring buffer.
    ///
    /// Returns `Ok(None)` at clean EOF and propagates any I/O, checksum, decode, or worker-panic
    /// failure fail-closed.
    pub fn next_batch(&mut self) -> Result<Option<Arc<DecodedBatch>>, V6Error> {
        if self.failed {
            return Err(V6Error::ReaderWorkerPanicked);
        }
        if self.eof {
            return Ok(None);
        }
        let consumer = self
            .batch_consumer
            .as_mut()
            .ok_or(V6Error::ReaderWorkerPanicked)?;

        match consumer.pop_blocking() {
            BatchMsg::Batch(batch) => Ok(Some(batch)),
            BatchMsg::Eof => {
                self.eof = true;
                Ok(None)
            }
            BatchMsg::Error(err) => {
                self.failed = true;
                self.stop_flag.store(true, Ordering::Release);
                Err(err)
            }
        }
    }

    /// Asynchronously retrieves the next strictly in-order Tier-3 `Arc<DecodedBatch>` from the
    /// lock-free `cynosure` ring buffer.
    pub async fn next_batch_async(&mut self) -> Result<Option<Arc<DecodedBatch>>, V6Error> {
        if self.failed {
            return Err(V6Error::ReaderWorkerPanicked);
        }
        if self.eof {
            return Ok(None);
        }
        let consumer = self
            .batch_consumer
            .as_mut()
            .ok_or(V6Error::ReaderWorkerPanicked)?;

        match consumer.pop().await {
            BatchMsg::Batch(batch) => Ok(Some(batch)),
            BatchMsg::Eof => {
                self.eof = true;
                Ok(None)
            }
            BatchMsg::Error(err) => {
                self.failed = true;
                self.stop_flag.store(true, Ordering::Release);
                Err(err)
            }
        }
    }
}

impl Drop for ReaderV6 {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // Closing `io_stop_tx` immediately wakes `io_thread_run` if waiting on a sliding-window
        // permit, breaking any circular wait between `io_thread_run` and `expander_thread_run`.
        drop(self.io_stop_tx.take());

        // Drain the lock-free `cynosure` ringbuf while the expander thread winds down so it can
        // never stay parked inside `Producer::push_blocking` on early drop. Once the expander
        // exits, it drops `window_tx` and `result_rx`, waking any remaining decode workers.
        if let Some(consumer) = self.batch_consumer.as_mut() {
            while !self.expander_done.load(Ordering::Acquire) {
                let mut drained = false;
                while consumer.try_pop().is_some() {
                    drained = true;
                }
                if !drained {
                    thread::yield_now();
                }
            }
            while consumer.try_pop().is_some() {}
        }
        drop(self.batch_consumer.take());

        if let Some(jh) = self.expander_handle.take() {
            let _ = jh.join();
        }
        for jh in self.worker_handles.drain(..) {
            let _ = jh.join();
        }
        if let Some(jh) = self.io_handle.take() {
            let _ = jh.join();
        }
    }
}

/// Dedicated background assembler/expander thread feeding Tier-3 batches into the lock-free ringbuf.
#[allow(clippy::too_many_arguments)]
fn expander_thread_run(
    num_chunks: usize,
    meta: MetaV6,
    gadget_table: Option<Arc<GadgetTable>>,
    pool: SliceBufferPool,
    result_rx: Receiver<DecodeResult>,
    window_tx: Sender<()>,
    mut producer: Producer<BatchMsg>,
    stop_flag: Arc<AtomicBool>,
    expander_done: Arc<AtomicBool>,
) {
    let _done_guard = ExpanderDoneGuard {
        done: expander_done,
    };

    let outcome = catch_unwind(AssertUnwindSafe(|| {
        expander_loop(
            num_chunks,
            meta,
            gadget_table,
            pool,
            &result_rx,
            &window_tx,
            &mut producer,
            &stop_flag,
        )
    }));

    match outcome {
        Ok(Ok(())) => {
            if !stop_flag.load(Ordering::Acquire) {
                producer.push_blocking(BatchMsg::Eof);
            }
        }
        Ok(Err(err)) => {
            stop_flag.store(true, Ordering::Release);
            producer.push_blocking(BatchMsg::Error(err));
        }
        Err(_) => {
            let already_stopping = stop_flag.swap(true, Ordering::SeqCst);
            if !already_stopping {
                producer.push_blocking(BatchMsg::Error(V6Error::ReaderWorkerPanicked));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn expander_loop(
    num_chunks: usize,
    meta: MetaV6,
    gadget_table: Option<Arc<GadgetTable>>,
    pool: SliceBufferPool,
    result_rx: &Receiver<DecodeResult>,
    window_tx: &Sender<()>,
    producer: &mut Producer<BatchMsg>,
    stop_flag: &AtomicBool,
) -> Result<(), V6Error> {
    let mut next_chunk_idx = 0usize;
    let mut reorder_buf: BTreeMap<usize, DecodedItem> = BTreeMap::new();
    let mut active_expander: Option<GadgetCallExpander> = None;
    let mut pending_slices: VecDeque<ValidatedChunk> = VecDeque::new();
    let mut io_finished = false;

    loop {
        if stop_flag.load(Ordering::Acquire) {
            return Ok(());
        }

        let mut batch = DecodedBatch {
            chunks: Vec::new(),
            total_gates: 0,
            total_and_gates: 0,
        };

        loop {
            if stop_flag.load(Ordering::Acquire) {
                return Ok(());
            }

            if pack_pending_into_batch(&mut pending_slices, &mut batch) {
                producer.push_blocking(BatchMsg::Batch(Arc::new(batch)));
                break;
            }

            // Lazily expand one bounded slice at a time from an active GadgetCallExpander.
            if let Some(expander) = active_expander.as_mut() {
                match expander.next_slice()? {
                    Some(slice) => {
                        pending_slices.push_back(slice);
                        continue;
                    }
                    None => {
                        active_expander = None;
                        let _ = window_tx.try_send(());
                        continue;
                    }
                }
            }

            if next_chunk_idx >= num_chunks {
                if !batch.chunks.is_empty() {
                    producer.push_blocking(BatchMsg::Batch(Arc::new(batch)));
                    break;
                }
                // Verify the I/O thread finished cleanly before reporting EOF.
                if !io_finished {
                    match result_rx.recv() {
                        Ok(DecodeResult::IoFinished) => {}
                        Ok(DecodeResult::Error(err)) => return Err(err),
                        Ok(DecodeResult::Decoded { .. }) | Err(_) => {
                            return Err(V6Error::ReaderWorkerPanicked);
                        }
                    }
                }
                return Ok(());
            }

            // Fetch next in-order chunk from reorder buffer or worker result channel.
            let item = if let Some(item) = reorder_buf.remove(&next_chunk_idx) {
                item
            } else {
                loop {
                    if stop_flag.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    match result_rx.recv() {
                        Ok(DecodeResult::Decoded { chunk_idx, item }) => {
                            if chunk_idx == next_chunk_idx {
                                break item;
                            }
                            reorder_buf.insert(chunk_idx, item);
                        }
                        Ok(DecodeResult::IoFinished) => {
                            io_finished = true;
                        }
                        Ok(DecodeResult::Error(err)) => return Err(err),
                        Err(_) => {
                            if stop_flag.load(Ordering::Acquire) {
                                return Ok(());
                            }
                            return Err(V6Error::ReaderWorkerPanicked);
                        }
                    }
                }
            };

            next_chunk_idx += 1;
            match item {
                DecodedItem::Flat(chunk) => {
                    pending_slices.push_back(chunk);
                    let _ = window_tx.try_send(());
                }
                DecodedItem::Gadgets { calls, entry } => {
                    let table =
                        gadget_table
                            .clone()
                            .ok_or(V6Error::UnexpectedGadgetCallsWithoutGdgt {
                                chunk_idx: next_chunk_idx - 1,
                            })?;
                    let expander = GadgetCallExpander::new_with_pool(
                        table,
                        calls,
                        entry.gate_count,
                        entry.and_count,
                        entry.gate_ctr_start,
                        meta.scratch_space,
                        meta.primary_inputs,
                        meta.sink_slot,
                        Some(pool.clone()),
                    )?;
                    // Permit for this GadgetCalls chunk is released once `active_expander` finishes.
                    active_expander = Some(expander);
                }
            }
        }
    }
}

/// Packs queued in-order `ValidatedChunk` slices into `batch` without exceeding Tier-3 caps.
///
/// Returns `true` when `batch` is full and ready to publish to the consumer.
fn pack_pending_into_batch(
    pending_slices: &mut VecDeque<ValidatedChunk>,
    batch: &mut DecodedBatch,
) -> bool {
    while let Some(front) = pending_slices.front() {
        let next_gates = batch.total_gates + front.gate_count() as usize;
        let next_ands = batch.total_and_gates + front.and_count() as usize;
        if !batch.chunks.is_empty()
            && (batch.chunks.len() >= TIER3_MAX_BATCH_CHUNKS
                || next_gates > TIER3_MAX_BATCH_GATES
                || next_ands > TIER3_MAX_BATCH_ANDS)
        {
            return true;
        }
        let slice = pending_slices
            .pop_front()
            .expect("front() just returned Some");
        batch.total_gates += slice.gate_count() as usize;
        batch.total_and_gates += slice.and_count() as usize;
        batch.chunks.push(slice);
    }
    false
}

fn decode_worker_loop(
    job_rx: Receiver<DecodeJob>,
    result_tx: Sender<DecodeResult>,
    stop_flag: Arc<AtomicBool>,
    meta: MetaV6,
    gadget_table: Option<Arc<GadgetTable>>,
    pool: SliceBufferPool,
) {
    let _panic_guard = WorkerPanicGuard {
        result_tx: result_tx.clone(),
    };

    let mut decompressor = match zstd::bulk::Decompressor::new() {
        Ok(d) => d,
        Err(e) => {
            let _ = result_tx.send(DecodeResult::Error(V6Error::ZstdDecompress(e)));
            return;
        }
    };

    while let Ok(job) = job_rx.recv() {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }

        let DecodeJob::Chunk {
            chunk_idx,
            entry,
            superblock,
            rel_offset,
        } = job;

        let end = rel_offset + entry.byte_len as usize;
        let payload = &superblock.as_slice()[rel_offset..end];

        // Authenticate chunk payload BEFORE decoding or allocating output buffers.
        let actual_digest = compute_chunk_blake3_128(payload);
        let msg = if actual_digest != entry.chunk_blake3_128 {
            DecodeResult::Error(V6Error::ChunkChecksumMismatch { chunk_idx })
        } else {
            match entry.kind() {
                Ok(kind @ (ChunkKind::RawFlatSoA | ChunkKind::SoaDeltaZstd)) => {
                    match decode_flat_chunk_with_decompressor(
                        &mut decompressor,
                        Some(&pool),
                        kind,
                        payload,
                        entry.gate_count,
                        entry.and_count,
                        entry.gate_ctr_start,
                        meta.scratch_space,
                        meta.primary_inputs,
                        meta.sink_slot,
                    ) {
                        Ok(validated) => DecodeResult::Decoded {
                            chunk_idx,
                            item: DecodedItem::Flat(validated),
                        },
                        Err(err) => DecodeResult::Error(err),
                    }
                }
                Ok(ChunkKind::GadgetCalls) => match gadget_table.as_deref() {
                    Some(table) => {
                        match decode_gadget_calls_with_decompressor(&mut decompressor, payload)
                            .and_then(|calls| {
                                validate_gadget_calls_against_table(
                                    table,
                                    &calls,
                                    entry.gate_count,
                                    entry.and_count,
                                    meta.scratch_space,
                                    meta.primary_inputs,
                                    meta.sink_slot,
                                )?;
                                Ok(calls)
                            }) {
                            Ok(calls) => DecodeResult::Decoded {
                                chunk_idx,
                                item: DecodedItem::Gadgets { calls, entry },
                            },
                            Err(err) => DecodeResult::Error(err),
                        }
                    }
                    None => {
                        DecodeResult::Error(V6Error::UnexpectedGadgetCallsWithoutGdgt { chunk_idx })
                    }
                },
                Err(err) => DecodeResult::Error(err),
            }
        };

        let is_err = matches!(msg, DecodeResult::Error(_));
        if result_tx.send(msg).is_err() || is_err {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn io_thread_run(
    path: PathBuf,
    cidx: Vec<ChunkIndexEntry>,
    chks_offset: u64,
    chks_len: u64,
    superblock_bytes: usize,
    window_rx: Receiver<()>,
    job_tx: Sender<DecodeJob>,
    result_tx: Sender<DecodeResult>,
    stop_flag: Arc<AtomicBool>,
    io_stop_rx: AsyncReceiver<()>,
) {
    let _panic_guard = WorkerPanicGuard {
        result_tx: result_tx.clone(),
    };

    let mut runtime = match monoio::RuntimeBuilder::<FusionDriver>::new().build() {
        Ok(rt) => rt,
        Err(e) => {
            let _ = result_tx.send(DecodeResult::Error(V6Error::Io(e)));
            return;
        }
    };

    runtime.block_on(async move {
        let io_stop_rx = pin!(io_stop_rx);
        let (file, is_direct) = match open_direct_or_buffered(&path).await {
            Ok(pair) => pair,
            Err(e) => {
                let _ = result_tx.send(DecodeResult::Error(V6Error::Io(e)));
                return;
            }
        };
        let mut buffered_fallback: Option<monoio::fs::File> = None;
        let window_rx = window_rx.to_async();

        let sb_u64 = superblock_bytes as u64;
        let mut sb_rel_offset: u64 = 0;
        let mut cidx_cursor: usize = 0;

        while sb_rel_offset < chks_len && cidx_cursor < cidx.len() {
            if stop_flag.load(Ordering::Acquire) {
                return;
            }

            let target_len = (chks_len - sb_rel_offset).min(sb_u64) as usize;
            let buf = match AlignedSuperblock::new(superblock_bytes) {
                Ok(b) => b,
                Err(err) => {
                    let _ = result_tx.send(DecodeResult::Error(err));
                    return;
                }
            };

            let filled = match read_exact_superblock(
                &path,
                &file,
                is_direct,
                &mut buffered_fallback,
                buf,
                chks_offset + sb_rel_offset,
                target_len,
                &stop_flag,
            )
            .await
            {
                Ok(Some(b)) => Arc::new(b),
                Ok(None) => return, // Stop requested cleanly between reads.
                Err(e) => {
                    let _ = result_tx.send(DecodeResult::Error(V6Error::Io(e)));
                    return;
                }
            };

            // Validate ALL inter-chunk AND superblock-tail zero padding across the entire
            // superblock BEFORE dispatching ANY chunk from this superblock.
            let sb_slice = filled.as_slice();
            let sb_end_rel = sb_rel_offset + target_len as u64;
            let sb_start_cidx = cidx_cursor;
            let mut pad_check_pos: usize = 0;

            while cidx_cursor < cidx.len() && cidx[cidx_cursor].byte_offset < sb_end_rel {
                let entry = cidx[cidx_cursor];
                let rel_offset = (entry.byte_offset - sb_rel_offset) as usize;

                if let Some(pos) = sb_slice[pad_check_pos..rel_offset]
                    .iter()
                    .position(|&b| b != 0)
                {
                    let _ = result_tx.send(DecodeResult::Error(V6Error::NonZeroPadding {
                        context: "CHKS inter-chunk padding",
                        offset: chks_offset + sb_rel_offset + (pad_check_pos + pos) as u64,
                    }));
                    return;
                }

                pad_check_pos = rel_offset + entry.byte_len as usize;
                cidx_cursor += 1;
            }

            if let Some(pos) = sb_slice[pad_check_pos..target_len]
                .iter()
                .position(|&b| b != 0)
            {
                let _ = result_tx.send(DecodeResult::Error(V6Error::NonZeroPadding {
                    context: "CHKS superblock tail padding",
                    offset: chks_offset + sb_rel_offset + (pad_check_pos + pos) as u64,
                }));
                return;
            }

            // Now dispatch validated superblock chunks respecting the bounded sliding window.
            for (chunk_idx, &entry) in cidx[sb_start_cidx..cidx_cursor]
                .iter()
                .enumerate()
                .map(|(i, e)| (sb_start_cidx + i, e))
            {
                if stop_flag.load(Ordering::Acquire) {
                    return;
                }
                let got_permit = select! {
                    _ = io_stop_rx.recv() => false,
                    res = window_rx.recv() => res.is_ok(),
                };
                if !got_permit {
                    return;
                }
                let rel_offset = (entry.byte_offset - sb_rel_offset) as usize;
                if job_tx
                    .send(DecodeJob::Chunk {
                        chunk_idx,
                        entry,
                        superblock: Arc::clone(&filled),
                        rel_offset,
                    })
                    .is_err()
                {
                    return;
                }
            }

            sb_rel_offset = sb_end_rel;
        }

        if !stop_flag.load(Ordering::Acquire) {
            let _ = result_tx.send(DecodeResult::IoFinished);
        }
    });
}

/// Opens `path` with uncached/direct I/O when supported, returning `(file, is_direct)`.
async fn open_direct_or_buffered(path: &Path) -> std::io::Result<(monoio::fs::File, bool)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = monoio::fs::OpenOptions::new();
        opts.read(true).custom_flags(libc::O_DIRECT);
        if let Ok(file) = opts.open(path).await {
            return Ok((file, true));
        }
    }

    let mut opts = monoio::fs::OpenOptions::new();
    opts.read(true);
    let file = opts.open(path).await?;

    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // Best-effort uncached I/O hint on macOS; ignore failure on virtual filesystems.
        // SAFETY: `file.as_raw_fd()` is a valid open descriptor and `F_NOCACHE` takes an int flag.
        let _ = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1) };
    }

    Ok((file, false))
}

/// Exact-read loop handling short reads, `EINTR`, and Linux `O_DIRECT` misaligned fallbacks
/// without `unsafe` or dropping in-flight buffers.
#[allow(clippy::too_many_arguments)]
async fn read_exact_superblock(
    path: &Path,
    file: &monoio::fs::File,
    is_direct: bool,
    buffered_fallback: &mut Option<monoio::fs::File>,
    mut buf: AlignedSuperblock,
    offset: u64,
    target_len: usize,
    stop_flag: &AtomicBool,
) -> std::io::Result<Option<AlignedSuperblock>> {
    let mut filled = 0usize;
    while filled < target_len {
        if stop_flag.load(Ordering::Acquire) {
            return Ok(None);
        }

        let cur_offset = offset + filled as u64;
        let remaining = target_len - filled;

        // If Linux O_DIRECT produced an unaligned short read, switch cleanly to buffered I/O.
        let use_buffered = if is_direct {
            buffered_fallback.is_some()
                || !cur_offset.is_multiple_of(SECTION_ALIGNMENT)
                || !remaining.is_multiple_of(SECTION_ALIGNMENT as usize)
        } else {
            false
        };

        let active_file = if use_buffered {
            if buffered_fallback.is_none() {
                let mut opts = monoio::fs::OpenOptions::new();
                opts.read(true);
                *buffered_fallback = Some(opts.open(path).await?);
            }
            buffered_fallback
                .as_ref()
                .expect("buffered_fallback just initialized")
        } else {
            file
        };

        let slice = SliceMut::new(buf, filled, target_len);
        let (res, slice) = active_file.read_at(slice, cur_offset).await;
        buf = slice.into_inner();

        match res {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading CHKS superblock",
                ));
            }
            Ok(n) => {
                if n > remaining {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "read_at returned more bytes than requested",
                    ));
                }
                filled += n;
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            #[cfg(target_os = "linux")]
            Err(ref e)
                if is_direct
                    && buffered_fallback.is_none()
                    && e.raw_os_error() == Some(libc::EINVAL) =>
            {
                let mut opts = monoio::fs::OpenOptions::new();
                opts.read(true);
                *buffered_fallback = Some(opts.open(path).await?);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(Some(buf))
}

fn read_section_bytes(file: &mut File, sec: SectionEntry) -> Result<Vec<u8>, V6Error> {
    let len = usize::try_from(sec.len).map_err(|_| V6Error::LimitExceeded {
        what: "section length",
        actual: sec.len,
        limit: usize::MAX as u64,
    })?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        file.seek(SeekFrom::Start(sec.offset))?;
        file.read_exact(&mut buf)?;
    }
    Ok(buf)
}

fn verify_zero_range(
    file: &mut File,
    offset: u64,
    len: usize,
    context: &'static str,
) -> Result<(), V6Error> {
    let mut buf = vec![0u8; len];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut buf)?;
    if let Some(pos) = buf.iter().position(|&b| b != 0) {
        return Err(V6Error::NonZeroPadding {
            context,
            offset: offset + pos as u64,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_panic_guard_notifies_reader_fail_closed() {
        let (tx, rx) = bounded::<DecodeResult>(4);
        let jh = thread::spawn(move || {
            let _guard = WorkerPanicGuard { result_tx: tx };
            panic!("simulated decode worker panic");
        });
        assert!(jh.join().is_err());
        match rx.recv() {
            Ok(DecodeResult::Error(V6Error::ReaderWorkerPanicked)) => {}
            other => panic!("expected ReaderWorkerPanicked error, got {other:?}"),
        }
    }

    #[test]
    fn worker_panic_guard_is_silent_on_normal_exit() {
        let (tx, rx) = bounded::<DecodeResult>(4);
        let jh = thread::spawn(move || {
            let _guard = WorkerPanicGuard { result_tx: tx };
        });
        jh.join().unwrap();
        assert!(rx.recv().is_err());
    }

    #[test]
    fn expander_panic_notifies_cynosure_consumer_fail_closed() {
        let (mut producer, mut consumer) = RingBuf::<BatchMsg>::new(BATCH_RINGBUF_CAPACITY).split();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let expander_done = Arc::new(AtomicBool::new(false));

        let done_clone = Arc::clone(&expander_done);
        let stop_clone = Arc::clone(&stop_flag);
        let jh = thread::spawn(move || {
            let _done_guard = ExpanderDoneGuard { done: done_clone };
            let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), V6Error> {
                panic!("simulated expander panic");
            }));
            if res.is_err() && !stop_clone.swap(true, Ordering::SeqCst) {
                producer.push_blocking(BatchMsg::Error(V6Error::ReaderWorkerPanicked));
            }
        });

        match consumer.pop_blocking() {
            BatchMsg::Error(V6Error::ReaderWorkerPanicked) => {}
            other => panic!("expected ReaderWorkerPanicked, got {other:?}"),
        }
        jh.join().unwrap();
        assert!(expander_done.load(Ordering::Acquire));
    }

    #[test]
    fn pack_pending_into_batch_enforces_chunk_count_cap() {
        let mut pending = VecDeque::new();
        for i in 0..(TIER3_MAX_BATCH_CHUNKS + 5) {
            pending.push_back(ValidatedChunk::from_verified_gadget_expansion(
                vec![2],
                vec![3],
                vec![4],
                vec![1],
                i as u64,
                1,
                1,
                10,
                None,
            ));
        }
        let mut batch = DecodedBatch {
            chunks: Vec::new(),
            total_gates: 0,
            total_and_gates: 0,
        };
        let full = pack_pending_into_batch(&mut pending, &mut batch);
        assert!(full);
        assert_eq!(batch.chunks.len(), TIER3_MAX_BATCH_CHUNKS);
        assert_eq!(pending.len(), 5);
    }
}
