//! CKT Format v5 - Fixed-width encoding with Structure-of-Arrays layout
//!
//! This module implements the v5 format specification with two variants:
//! - v5a: Intermediate format with 34-bit wire IDs and 24-bit credits
//! - v5c: Flat production format with 32-bit memory addresses (execution order)
//!
//! All formats use fixed-width encoding for optimal performance with
//! AVX-512 SIMD processing and io_uring I/O.

pub mod a;
pub mod c;
pub mod scalar;

// Decoder module is private - callers use dispatch functions
#[cfg(target_arch = "x86_64")]
mod avx512;

/// Magic bytes for v5 format: "Zk2u" in ASCII
pub const MAGIC: [u8; 4] = [0x5A, 0x6B, 0x32, 0x75];

/// Version number for v5c format
pub const VERSION: u8 = 0x06;

/// Format type identifiers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FormatType {
    /// Type A: Intermediate format with wire IDs and credits
    TypeA = 0x00,
    /// Type C: Flat production format with memory addresses (execution order)
    TypeC = 0x02,
}

impl FormatType {
    /// Create from byte value
    pub fn from_byte(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(FormatType::TypeA),
            0x02 => Some(FormatType::TypeC),
            _ => None,
        }
    }

    /// Convert to byte value
    pub fn to_byte(self) -> u8 {
        self as u8
    }
}

/// Statistics about a written circuit
#[derive(Debug, Clone)]
pub struct CircuitStats {
    pub total_gates: u64,
    pub xor_gates: u64,
    pub and_gates: u64,
    pub primary_inputs: u64,
    pub num_outputs: u64,
    pub bytes_written: u64,
    pub checksum: [u8; 32],
}

impl CircuitStats {
    /// Calculate the average gates per block
    pub fn avg_gates_per_block(&self) -> f64 {
        let blocks = (self.total_gates as f64 / 256.0).ceil();
        if blocks > 0.0 {
            self.total_gates as f64 / blocks
        } else {
            0.0
        }
    }

    /// Calculate the file size in bytes
    pub fn file_size(&self) -> u64 {
        self.bytes_written
    }

    /// Get the compression ratio compared to a naive encoding
    pub fn compression_ratio(&self) -> f64 {
        // Naive encoding: 3 × 8 bytes per wire ID + 4 bytes credits = 28 bytes/gate
        let naive_size = self.total_gates * 28;
        if naive_size > 0 {
            self.bytes_written as f64 / naive_size as f64
        } else {
            0.0
        }
    }
}

/// Dispatch to AVX-512 or scalar implementation for v5a block decoding
///
/// This function automatically selects the best available implementation:
/// - On x86_64 with AVX-512F support: uses SIMD acceleration
/// - Otherwise: uses portable scalar code
///
/// The caller doesn't need to know which path is taken or manage any scratch space.
///
/// Only the first `num_gates` entries of each output slice are written.
///
/// # Panics
///
/// Panics if `block_bytes` is shorter than [`a::BLOCK_SIZE_BYTES`], if
/// `num_gates` is greater than [`a::GATES_PER_BLOCK`], or if any output slice
/// is shorter than [`a::GATES_PER_BLOCK`]. These checks are enforced in all
/// build profiles because both decode paths rely on them for memory safety.
#[inline]
pub fn decode_block_v5a(
    block_bytes: &[u8],
    num_gates: usize,
    in1_out: &mut [u64],
    in2_out: &mut [u64],
    out_out: &mut [u64],
    credits_out: &mut [u32],
    gate_types_out: &mut [bool],
) {
    use a::{BLOCK_SIZE_BYTES, GATES_PER_BLOCK};

    assert!(
        block_bytes.len() >= BLOCK_SIZE_BYTES,
        "decode_block_v5a: block_bytes has {} bytes, need at least {BLOCK_SIZE_BYTES}",
        block_bytes.len(),
    );
    assert!(
        num_gates <= GATES_PER_BLOCK,
        "decode_block_v5a: num_gates is {num_gates}, at most {GATES_PER_BLOCK} allowed",
    );
    let block_bytes = &block_bytes[..BLOCK_SIZE_BYTES];
    let in1_arr = block_output(in1_out, "in1_out");
    let in2_arr = block_output(in2_out, "in2_out");
    let out_arr = block_output(out_out, "out_out");
    let credits_arr = block_output(credits_out, "credits_out");
    let gate_types_arr = block_output(gate_types_out, "gate_types_out");

    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx512f") {
            use a::{
                CREDITS_OFFSET, CREDITS_SIZE, IN_STREAM_SIZE, IN1_OFFSET, IN2_OFFSET, OUT_OFFSET,
                TYPES_OFFSET,
            };

            // Create AVX block on-stack (only when AVX path is taken)
            let mut avx_block = avx512::BlockV5a::new();

            avx_block
                .in1_packed
                .copy_from_slice(&block_bytes[IN1_OFFSET..IN1_OFFSET + IN_STREAM_SIZE]);
            avx_block
                .in2_packed
                .copy_from_slice(&block_bytes[IN2_OFFSET..IN2_OFFSET + IN_STREAM_SIZE]);
            avx_block
                .out_packed
                .copy_from_slice(&block_bytes[OUT_OFFSET..OUT_OFFSET + IN_STREAM_SIZE]);
            avx_block
                .credits_packed
                .copy_from_slice(&block_bytes[CREDITS_OFFSET..CREDITS_OFFSET + CREDITS_SIZE]);
            avx_block
                .gate_types
                .copy_from_slice(&block_bytes[TYPES_OFFSET..TYPES_OFFSET + 32]);

            // SAFETY: AVX-512F support was detected at runtime above. The
            // output lengths are also checked inside the AVX-512 decoder.
            unsafe {
                avx512::decode_block_v5a_avx512(
                    &avx_block,
                    num_gates,
                    in1_arr,
                    in2_arr,
                    out_arr,
                    credits_arr,
                    gate_types_arr,
                );
            }
            return;
        }
    }

    // Fallback to scalar on all platforms
    scalar::decode_block_v5a_scalar(
        block_bytes,
        num_gates,
        in1_arr,
        in2_arr,
        out_arr,
        credits_arr,
        gate_types_arr,
    );
}

/// Returns the first [`a::GATES_PER_BLOCK`] elements of `out` as an array
/// reference, panicking with a descriptive message if `out` is too short.
#[track_caller]
fn block_output<'s, T>(out: &'s mut [T], name: &str) -> &'s mut [T; a::GATES_PER_BLOCK] {
    let len = out.len();
    out.first_chunk_mut().unwrap_or_else(|| {
        panic!(
            "decode_block_v5a: {name} has {len} elements, need at least {}",
            a::GATES_PER_BLOCK
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_type() {
        assert_eq!(FormatType::TypeA.to_byte(), 0x00);
        assert_eq!(FormatType::TypeC.to_byte(), 0x02);

        assert_eq!(FormatType::from_byte(0x00), Some(FormatType::TypeA));
        assert_eq!(FormatType::from_byte(0x01), None); // v5b removed
        assert_eq!(FormatType::from_byte(0x02), Some(FormatType::TypeC));
        assert_eq!(FormatType::from_byte(0xFF), None);
    }

    #[test]
    fn test_magic_bytes() {
        assert_eq!(MAGIC, [0x5A, 0x6B, 0x32, 0x75]);
        // Verify it spells "Zk2u"
        assert_eq!(MAGIC[0] as char, 'Z');
        assert_eq!(MAGIC[1] as char, 'k');
        assert_eq!(MAGIC[2] as char, '2');
        assert_eq!(MAGIC[3] as char, 'u');
    }

    #[test]
    fn test_circuit_stats() {
        let stats = CircuitStats {
            total_gates: 1000,
            xor_gates: 600,
            and_gates: 400,
            primary_inputs: 100,
            num_outputs: 10,
            bytes_written: 15875, // 1000 gates × 15.875 bytes/gate
            checksum: [0; 32],
        };

        // Test average gates per block (256 gates per block)
        let blocks = (1000.0_f64 / 256.0_f64).ceil(); // 4 blocks
        assert_eq!(stats.avg_gates_per_block(), 1000.0 / blocks);

        // Test compression ratio
        let naive_size = 1000 * 28; // 28 bytes per gate naive encoding
        let expected_ratio = 15875.0 / naive_size as f64;
        assert!((stats.compression_ratio() - expected_ratio).abs() < 0.001);
    }

    // ---- decode_block_v5a bounds checks ----

    use a::{BLOCK_SIZE_BYTES, GATES_PER_BLOCK};

    /// Deterministic non-trivial block contents.
    fn sample_block(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i.wrapping_mul(131) ^ (i >> 5)) as u8)
            .collect()
    }

    struct Decoded {
        in1: Vec<u64>,
        in2: Vec<u64>,
        out: Vec<u64>,
        credits: Vec<u32>,
        types: Vec<bool>,
    }

    impl Decoded {
        fn with_len(len: usize) -> Self {
            Self {
                in1: vec![0; len],
                in2: vec![0; len],
                out: vec![0; len],
                credits: vec![0; len],
                types: vec![false; len],
            }
        }

        fn decode(&mut self, block: &[u8], num_gates: usize) {
            decode_block_v5a(
                block,
                num_gates,
                &mut self.in1,
                &mut self.in2,
                &mut self.out,
                &mut self.credits,
                &mut self.types,
            );
        }
    }

    #[test]
    fn decode_block_v5a_matches_scalar_and_accepts_larger_buffers() {
        let block = sample_block(BLOCK_SIZE_BYTES);

        let mut in1 = [0u64; GATES_PER_BLOCK];
        let mut in2 = [0u64; GATES_PER_BLOCK];
        let mut out = [0u64; GATES_PER_BLOCK];
        let mut credits = [0u32; GATES_PER_BLOCK];
        let mut types = [false; GATES_PER_BLOCK];
        scalar::decode_block_v5a_scalar(
            &block,
            GATES_PER_BLOCK,
            &mut in1,
            &mut in2,
            &mut out,
            &mut credits,
            &mut types,
        );

        let mut exact = Decoded::with_len(GATES_PER_BLOCK);
        exact.decode(&block, GATES_PER_BLOCK);

        // Longer outputs and trailing bytes after the block are allowed.
        let mut longer_block = block.clone();
        longer_block.extend_from_slice(&[0xAB; 64]);
        let mut larger = Decoded::with_len(GATES_PER_BLOCK + 40);
        larger.decode(&longer_block, GATES_PER_BLOCK);

        for d in [&exact, &larger] {
            assert_eq!(&d.in1[..GATES_PER_BLOCK], &in1[..]);
            assert_eq!(&d.in2[..GATES_PER_BLOCK], &in2[..]);
            assert_eq!(&d.out[..GATES_PER_BLOCK], &out[..]);
            assert_eq!(&d.credits[..GATES_PER_BLOCK], &credits[..]);
            assert_eq!(&d.types[..GATES_PER_BLOCK], &types[..]);
        }
        assert!(larger.in1[GATES_PER_BLOCK..].iter().all(|&v| v == 0));
    }

    #[test]
    fn decode_block_v5a_partial_block_leaves_tail_untouched() {
        let block = sample_block(BLOCK_SIZE_BYTES);
        let mut d = Decoded::with_len(GATES_PER_BLOCK);
        d.in1.fill(u64::MAX);
        d.credits.fill(u32::MAX);
        d.decode(&block, 13);
        assert!(d.in1[13..].iter().all(|&v| v == u64::MAX));
        assert!(d.credits[13..].iter().all(|&v| v == u32::MAX));
    }

    #[test]
    #[should_panic(expected = "in1_out has 255 elements")]
    fn decode_block_v5a_rejects_short_wire_output() {
        let block = sample_block(BLOCK_SIZE_BYTES);
        let mut d = Decoded::with_len(GATES_PER_BLOCK);
        d.in1.truncate(GATES_PER_BLOCK - 1);
        d.decode(&block, 1);
    }

    #[test]
    #[should_panic(expected = "credits_out has 8 elements")]
    fn decode_block_v5a_rejects_short_credits_output() {
        let block = sample_block(BLOCK_SIZE_BYTES);
        let mut d = Decoded::with_len(GATES_PER_BLOCK);
        d.credits.truncate(8);
        d.decode(&block, GATES_PER_BLOCK);
    }

    #[test]
    #[should_panic(expected = "gate_types_out has 0 elements")]
    fn decode_block_v5a_rejects_empty_gate_types_output() {
        let block = sample_block(BLOCK_SIZE_BYTES);
        let mut d = Decoded::with_len(GATES_PER_BLOCK);
        d.types.clear();
        d.decode(&block, 0);
    }

    #[test]
    #[should_panic(expected = "block_bytes has 4063 bytes")]
    fn decode_block_v5a_rejects_short_block() {
        let block = sample_block(BLOCK_SIZE_BYTES - 1);
        let mut d = Decoded::with_len(GATES_PER_BLOCK);
        d.decode(&block, 1);
    }

    #[test]
    #[should_panic(expected = "num_gates is 257")]
    fn decode_block_v5a_rejects_too_many_gates() {
        let block = sample_block(BLOCK_SIZE_BYTES);
        let mut d = Decoded::with_len(2 * GATES_PER_BLOCK);
        d.decode(&block, GATES_PER_BLOCK + 1);
    }
}
