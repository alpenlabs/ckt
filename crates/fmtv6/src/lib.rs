//! CKT Format v6 (`ckt-Zk2u`) single-pass streaming circuit container, flat SoA+Zstd codec,
//! optional Mode-A `GDGT` gadget instancing, and `cynosure`-pipelined fixed-buffer parallel reader.

pub mod codec;
pub mod constants;
pub mod error;
pub mod format;
pub mod gadget;
pub mod reader;
pub mod writer;

pub use codec::{ValidatedChunk, decode_flat_chunk, encode_flat_chunk};
pub use constants::{
    CHUNK_ALIGNMENT, CHUNK_INDEX_ENTRY_LEN, CIPHER_SUITE_PFHG_CCRND_AES128, DEFAULT_CHUNK_GATES,
    DEFAULT_SUPERBLOCK_BYTES, DEFAULT_ZSTD_LEVEL, FEATURE_FLAT_ZSTD, FEATURE_GADGETS, FOOTER_LEN,
    FOOTER_MAGIC, FORMAT_VERSION, FOURCC_CHKS, FOURCC_CIDX, FOURCC_GDGT, FOURCC_META, FOURCC_OUTS,
    HEADER_LEN, HEADER_PADDED_LEN, LOCAL_SINK_SLOT, MAGIC, MAX_CHUNK_GATES,
    MAX_CHUNK_PAYLOAD_BYTES, MAX_CIDX_BYTES, MAX_GADGET_CALLS_DECOMPRESSED_BYTES,
    MAX_GADGET_CHUNK_GATES, MAX_GADGET_DECOMPRESSED_BYTES, MAX_GADGET_GATES,
    MAX_GADGET_LOCAL_SLOTS, MAX_GADGET_SECTION_BYTES, MAX_OUTS_BYTES, MAX_SDIR_ENTRIES,
    MAX_SUPERBLOCK_BYTES, META_LEN, MODE_FLAG_MODE_A_COMPAT, MODE_FLAG_MODE_B_POLARIZED,
    NO_SINK_SLOT, SEC_FLAG_CRITICAL, SECTION_ALIGNMENT, SECTION_ENTRY_LEN,
    SUPPORTED_READER_FEATURES, TIER3_MAX_BATCH_ANDS, TIER3_MAX_BATCH_CHUNKS, TIER3_MAX_BATCH_GATES,
    TIER4_MAX_SLICE_ANDS,
};
pub use error::{FourCcDisplay, V6Error};
pub use format::{
    ChunkIndexEntry, ChunkKind, FooterV6, HeaderV6, MetaV6, SectionEntry, SemanticIdHasher,
    compute_chunk_blake3_128, compute_container_checksum,
};
pub use gadget::{
    GadgetCall, GadgetCallExpander, GadgetDef, GadgetTable, WireBinding, compress_wire_bindings,
    decode_gadget_calls, encode_gadget_calls, encode_gadget_calls_with_zstd, expand_gadget_calls,
};
pub use reader::{CircuitMetadataV6, DecodedBatch, ReaderV6};
pub use writer::WriterV6;
