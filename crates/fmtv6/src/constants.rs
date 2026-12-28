//! Wire-format constants, FourCC tags, feature flags, and DoS limits for CKT v6.

/// Immutable 8-byte file header magic (`"ckt-Zk2u"`).
pub const MAGIC: [u8; 8] = *b"ckt-Zk2u";

/// Current container format version (`6`).
pub const FORMAT_VERSION: u16 = 6;

/// Exact byte length of the serialized [`HeaderV6`](crate::HeaderV6) record.
pub const HEADER_LEN: usize = 128;

/// Byte length of the header region including mandatory zero padding (`4 KiB`).
pub const HEADER_PADDED_LEN: usize = 4096;

/// Exact byte length of the trailing [`FooterV6`](crate::FooterV6) record.
pub const FOOTER_LEN: usize = 64;

/// Immutable 8-byte file footer magic (`"CKT6END!"`).
pub const FOOTER_MAGIC: [u8; 8] = *b"CKT6END!";

/// Exact byte length of a [`SectionEntry`](crate::SectionEntry) record in `SDIR`.
pub const SECTION_ENTRY_LEN: usize = 32;

/// Exact byte length of a [`ChunkIndexEntry`](crate::ChunkIndexEntry) record in `CIDX`.
pub const CHUNK_INDEX_ENTRY_LEN: usize = 48;

/// Exact byte length of a serialized [`MetaV6`](crate::MetaV6) record in `META`.
pub const META_LEN: usize = 128;

/// Required byte alignment for every section and `SDIR` (`4 KiB`).
pub const SECTION_ALIGNMENT: u64 = 4096;

/// Required byte alignment for every logical chunk inside `CHKS` (`16 B`).
pub const CHUNK_ALIGNMENT: u64 = 16;

/// Default on-disk `O_DIRECT` superblock size (`2 MiB`).
pub const DEFAULT_SUPERBLOCK_BYTES: usize = 2 * 1024 * 1024;

/// Maximum permitted on-disk superblock size (`4 MiB`).
pub const MAX_SUPERBLOCK_BYTES: usize = 4 * 1024 * 1024;

/// FourCC tag for the streamed chunk payload section (`"CHKS"`).
pub const FOURCC_CHKS: [u8; 4] = *b"CHKS";

/// FourCC tag for the optional gadget table section (`"GDGT"`).
pub const FOURCC_GDGT: [u8; 4] = *b"GDGT";

/// FourCC tag for the circuit output wire index section (`"OUTS"`).
pub const FOURCC_OUTS: [u8; 4] = *b"OUTS";

/// FourCC tag for the circuit metadata section (`"META"`).
pub const FOURCC_META: [u8; 4] = *b"META";

/// FourCC tag for the chunk index section (`"CIDX"`).
pub const FOURCC_CIDX: [u8; 4] = *b"CIDX";

/// Section flag marking a section as critical; unknown critical sections fail closed.
pub const SEC_FLAG_CRITICAL: u16 = 1 << 0;

/// Mode flag indicating Mode A wire-compatible 2-op (XOR/AND) execution semantics.
pub const MODE_FLAG_MODE_A_COMPAT: u16 = 1 << 0;

/// Mode flag reserved for Mode B polarized 11-op gates (rejected by v6 Mode-A readers).
pub const MODE_FLAG_MODE_B_POLARIZED: u16 = 1 << 1;

/// Reader feature bit indicating Zstd-compressed SoA delta flat chunks.
pub const FEATURE_FLAT_ZSTD: u16 = 1 << 0;

/// Reader feature bit indicating Mode-A `GDGT` gadget instancing.
pub const FEATURE_GADGETS: u16 = 1 << 1;

/// Bitmask of all reader features supported by this implementation.
pub const SUPPORTED_READER_FEATURES: u16 = FEATURE_FLAT_ZSTD | FEATURE_GADGETS;

/// Default cipher suite ID: ZRE15 PFHG + Free-XOR + GKWY19 AES-128 CCRND.
pub const CIPHER_SUITE_PFHG_CCRND_AES128: u8 = 1;

/// Default Zstd compression level for flat chunks and `GDGT`.
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

/// Sentinel value for [`MetaV6::sink_slot`](crate::MetaV6::sink_slot) when no sink slot is reserved.
pub const NO_SINK_SLOT: u32 = u32::MAX;

/// Sentinel local wire index inside a [`GadgetDef`](crate::GadgetDef) that maps to the global sink slot.
pub const LOCAL_SINK_SLOT: u16 = u16::MAX;

/// Default logical gate count per flat chunk (`32,768`).
pub const DEFAULT_CHUNK_GATES: u32 = 32_768;

/// Maximum permitted logical gate count per flat chunk (`65,536`).
pub const MAX_CHUNK_GATES: u32 = 65_536;

/// Tier-3 coordinator batch cap on total decoded gates (`524,288`).
pub const TIER3_MAX_BATCH_GATES: usize = 524_288;

/// Tier-3 coordinator batch cap on total AND gates (`196,608`, `<= 3.0 MiB` ciphertext).
pub const TIER3_MAX_BATCH_ANDS: usize = 196_608;

/// Tier-3 coordinator batch cap on number of [`ValidatedChunk`](crate::ValidatedChunk) slices
/// (`64`), preventing memory amplification from adversarial streams of tiny chunks.
pub const TIER3_MAX_BATCH_CHUNKS: usize = 64;

/// Tier-4 slice cap on AND gates (`65,536`, `<= 1.0 MiB` ciphertext).
pub const TIER4_MAX_SLICE_ANDS: usize = 65_536;

/// Maximum local scratchpad slot count per gadget (`8,192`).
pub const MAX_GADGET_LOCAL_SLOTS: u16 = 8_192;

/// Maximum gate count permitted in a single [`GadgetDef`](crate::GadgetDef) (`16,777,216`).
pub const MAX_GADGET_GATES: u32 = 16_777_216;

/// Maximum expanded gate count permitted in a single `GadgetCalls` chunk (`16,777,216`).
pub const MAX_GADGET_CHUNK_GATES: u32 = MAX_GADGET_GATES;

/// Maximum on-disk byte size of the compressed `GDGT` section (`256 MiB`).
pub const MAX_GADGET_SECTION_BYTES: usize = 256 * 1024 * 1024;

/// Maximum decompressed byte size of the `GDGT` section (`512 MiB`).
pub const MAX_GADGET_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;

/// Maximum on-disk byte size of the `CIDX` section (`512 MiB`).
pub const MAX_CIDX_BYTES: usize = 512 * 1024 * 1024;

/// Maximum on-disk byte size of the `OUTS` section (`256 MiB`).
pub const MAX_OUTS_BYTES: usize = 256 * 1024 * 1024;

/// Maximum number of entries permitted in `SDIR` (`64`).
pub const MAX_SDIR_ENTRIES: usize = 64;

/// Maximum on-disk payload size for any single logical chunk (`2 MiB`).
pub const MAX_CHUNK_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// Maximum decompressed byte size of a single `GadgetCalls` chunk payload (`8 MiB`).
pub const MAX_GADGET_CALLS_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;
