//! Unified evaluation implementation with runtime CPU dispatch and block-level fast kernels.

use bitvec::vec::BitVec;

use crate::scalar;
use crate::traits::{EvaluationInstance, EvaluationInstanceConfig};
use crate::types::{
    AesBackend, BlockExecError, Ciphertext, Inner, Label, validate_soa_block,
    validate_soa_block_prevalidated, validate_v5c_block, xor_bytes, xor_label,
};

const WORD_BITS: usize = usize::BITS as usize;

/// Evaluation instance for evaluating a garbled circuit.
#[derive(Debug)]
pub struct EvaluationInstanceImpl {
    /// Counter for the number of gates evaluated.
    gate_ctr: u64,
    /// Counter for the number of AND gates evaluated.
    and_ctr: u64,
    /// Working/scratch space for wire labels.
    working_space: Vec<Label>,
    /// Working/scratch space for wire values.
    working_space_bits: BitVec,
    backend: AesBackend,
    public_s: Inner,
}

impl EvaluationInstanceImpl {
    /// Initializes a new evaluation instance with the given configuration.
    ///
    /// Automatically detects hardware AES support at runtime and falls back to
    /// the portable scalar AES-128 implementation when unavailable.
    pub fn new(config: EvaluationInstanceConfig<'_>) -> Self {
        let backend = AesBackend::detect(&config.aes128_key);
        Self::with_backend(config, backend)
    }

    /// Creates an evaluation instance forced onto the portable scalar backend for testing.
    #[cfg(test)]
    pub(crate) fn new_scalar(config: EvaluationInstanceConfig<'_>) -> Self {
        let backend = AesBackend::scalar(&config.aes128_key);
        Self::with_backend(config, backend)
    }

    fn with_backend(config: EvaluationInstanceConfig<'_>, backend: AesBackend) -> Self {
        let empty_label = Label::default();
        let mut working_space = vec![empty_label; config.scratch_space as usize];

        // Wire 0 is constant false label, wire 1 is constant true label.
        working_space[0] = Label::from(config.constant_zero_label);
        working_space[1] = Label::from(config.constant_one_label);

        // Set primary input labels starting at position 2.
        for (label, i) in config.selected_primary_input_labels.iter().zip(2..) {
            working_space[i] = Label::from(*label);
        }

        // Initialize working space bits.
        let mut working_space_bits = BitVec::repeat(false, config.scratch_space as usize);
        working_space_bits.set(0, false);
        working_space_bits.set(1, true);
        for (value, i) in config.selected_primary_input_values.iter().zip(2..) {
            working_space_bits.set(i, *value);
        }

        EvaluationInstanceImpl {
            gate_ctr: 0,
            and_ctr: 0,
            working_space,
            working_space_bits,
            backend,
            public_s: Label::from(config.public_s).0,
        }
    }

    /// Evaluates a v5c gate block with a single hoisted runtime dispatch and up-front validation.
    ///
    /// Each entry in `gates` is `[in1, in2, out]` (matching `GateV5c` layout), and bit `i` of
    /// `types` (`(types[i / 8] >> (i % 8)) & 1`) selects `0 = XOR`, `1 = AND`.
    /// Consumes `and_count` ciphertexts from `ciphertexts[..and_count]` and returns `and_count`.
    ///
    /// On error, the instance state (`gate_ctr`, `and_ctr`, wire labels, and wire bits) is untouched.
    ///
    /// # Errors
    ///
    /// Returns [`BlockExecError`] if `types` or `ciphertexts` is too short or any gate
    /// references an address outside `working_space`.
    pub fn eval_block_v5c(
        &mut self,
        gates: &[[u32; 3]],
        types: &[u8],
        ciphertexts: &[[u8; 16]],
    ) -> Result<usize, BlockExecError> {
        let ws_len = self.working_space.len();
        let and_count = validate_v5c_block(gates, types, ws_len, ciphertexts.len())?;

        assert_eq!(
            self.working_space_bits.len(),
            ws_len,
            "working_space_bits length must match working_space length"
        );
        let bits_raw = self.working_space_bits.as_raw_mut_slice();
        assert!(
            bits_raw.len().saturating_mul(WORD_BITS) >= ws_len,
            "BitVec raw backing slice must cover working_space"
        );

        match &self.backend {
            #[cfg(target_arch = "x86_64")]
            AesBackend::AesNi(round_keys) => {
                // SAFETY: `AesBackend::AesNi` proves `aes` + `sse2` CPU support, and
                // `validate_v5c_block` + assertions above prove all indices are in bounds.
                unsafe {
                    eval_block_v5c_aesni(
                        &mut self.working_space,
                        bits_raw,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        round_keys,
                        self.public_s,
                        gates,
                        types,
                        ciphertexts,
                    );
                }
            }
            #[cfg(target_arch = "aarch64")]
            AesBackend::Aarch64Aes(round_keys) => {
                // SAFETY: `AesBackend::Aarch64Aes` proves `aes` + `neon` CPU support, and
                // `validate_v5c_block` + assertions above prove all indices are in bounds.
                unsafe {
                    eval_block_v5c_aarch64(
                        &mut self.working_space,
                        bits_raw,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        round_keys,
                        self.public_s,
                        gates,
                        types,
                        ciphertexts,
                    );
                }
            }
            AesBackend::Scalar(round_keys) => {
                // SAFETY: `validate_v5c_block` + assertions above prove all indices are in bounds.
                unsafe {
                    eval_block_v5c_scalar(
                        &mut self.working_space,
                        bits_raw,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        round_keys,
                        Label(self.public_s).into(),
                        gates,
                        types,
                        ciphertexts,
                    );
                }
            }
        }

        Ok(and_count)
    }

    /// Evaluates a Structure-of-Arrays (SoA) gate block with a single hoisted runtime dispatch
    /// and up-front validation, consuming `and_count * 16` bytes from `ciphertexts`.
    ///
    /// Bit `i` of `types` (`(types[i / 8] >> (i % 8)) & 1`) selects `0 = XOR`, `1 = AND`.
    /// Returns the number of AND gates evaluated (`and_count`).
    ///
    /// On error, the instance state (`gate_ctr`, `and_ctr`, wire labels, and wire bits) is
    /// completely untouched.
    ///
    /// # Errors
    ///
    /// Returns [`BlockExecError`] if `in1`/`in2`/`out` lengths differ, `types` or
    /// `ciphertexts` is too short, or any gate references an address outside `working_space`.
    pub fn eval_soa_block(
        &mut self,
        in1: &[u32],
        in2: &[u32],
        out: &[u32],
        types: &[u8],
        ciphertexts: &[u8],
    ) -> Result<usize, BlockExecError> {
        let ws_len = self.working_space.len();
        let and_count = validate_soa_block(in1, in2, out, types, ws_len, Some(ciphertexts.len()))?;
        // SAFETY: `validate_soa_block` proved all wire addresses `< ws_len` and `ciphertexts.len() >= and_count * 16`.
        unsafe {
            self.eval_soa_block_unchecked(in1, in2, out, types, and_count, ws_len, ciphertexts);
        }
        Ok(and_count)
    }

    /// Evaluates a pre-validated Structure-of-Arrays (SoA) gate block using a SIMD-vectorized
    /// up-front address max check and zero per-gate bounds checks inside the hot loop,
    /// consuming `and_count * 16` bytes from `ciphertexts`.
    ///
    /// Verifies `in1.len() == in2.len() == out.len()`, `types.len() >= in1.len().div_ceil(8)`,
    /// `(scratch_space as usize) <= working_space.len()`, `ciphertexts.len() >= max(expected_and_count, actual_and_count) * 16`,
    /// and proves every wire address is `< scratch_space` via auto-vectorized `.fold(0, u32::max)`
    /// before entering the unchecked AES/XOR kernel — preserving 100% memory safety with zero
    /// per-gate branches.
    ///
    /// On error, the instance state (`gate_ctr`, `and_ctr`, wire labels, and wire bits) is
    /// completely untouched.
    ///
    /// # Errors
    ///
    /// Returns [`BlockExecError`] if slice lengths mismatch, `types` or `ciphertexts` is too
    /// short, `scratch_space` exceeds `working_space.len()`, or any wire address is `>= scratch_space`.
    #[allow(clippy::too_many_arguments)]
    pub fn eval_soa_block_prevalidated(
        &mut self,
        in1: &[u32],
        in2: &[u32],
        out: &[u32],
        types: &[u8],
        expected_and_count: usize,
        scratch_space: u32,
        ciphertexts: &[u8],
    ) -> Result<usize, BlockExecError> {
        let (scratch_len, and_count) = validate_soa_block_prevalidated(
            in1,
            in2,
            out,
            types,
            expected_and_count,
            scratch_space,
            self.working_space.len(),
            Some(ciphertexts.len()),
        )?;
        // SAFETY: `validate_soa_block_prevalidated` proved every wire address `< scratch_len <= working_space.len()`
        // and `ciphertexts.len() >= and_count * 16`.
        unsafe {
            self.eval_soa_block_unchecked(
                in1,
                in2,
                out,
                types,
                and_count,
                scratch_len,
                ciphertexts,
            );
        }
        Ok(and_count)
    }

    /// Dispatches a validated SoA block with zero per-gate bounds checks to the active backend.
    #[allow(clippy::too_many_arguments)]
    unsafe fn eval_soa_block_unchecked(
        &mut self,
        in1: &[u32],
        in2: &[u32],
        out: &[u32],
        types: &[u8],
        and_count: usize,
        scratch_len: usize,
        ciphertexts: &[u8],
    ) {
        assert_eq!(
            self.working_space_bits.len(),
            self.working_space.len(),
            "working_space_bits length must match working_space length"
        );
        let bits_raw = self.working_space_bits.as_raw_mut_slice();
        assert!(
            bits_raw.len().saturating_mul(WORD_BITS) >= scratch_len,
            "BitVec raw backing slice must cover scratch_len"
        );

        let ws = &mut self.working_space[..scratch_len];
        let ct_chunks = &ciphertexts.as_chunks::<16>().0[..and_count];

        match &self.backend {
            #[cfg(target_arch = "x86_64")]
            AesBackend::AesNi(round_keys) => {
                // SAFETY: `AesBackend::AesNi` proves `aes` + `sse2` CPU support, and caller
                // proved all wire addresses, `types` bytes, and `ct_chunks` are in bounds.
                unsafe {
                    eval_soa_block_aesni(
                        ws,
                        bits_raw,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        round_keys,
                        self.public_s,
                        in1,
                        in2,
                        out,
                        types,
                        ct_chunks,
                    );
                }
            }
            #[cfg(target_arch = "aarch64")]
            AesBackend::Aarch64Aes(round_keys) => {
                // SAFETY: `AesBackend::Aarch64Aes` proves `aes` + `neon` CPU support, and caller
                // proved all wire addresses, `types` bytes, and `ct_chunks` are in bounds.
                unsafe {
                    eval_soa_block_aarch64(
                        ws,
                        bits_raw,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        round_keys,
                        self.public_s,
                        in1,
                        in2,
                        out,
                        types,
                        ct_chunks,
                    );
                }
            }
            AesBackend::Scalar(round_keys) => {
                // SAFETY: caller proved all wire addresses, `types` bytes, and `ct_chunks` are in bounds.
                unsafe {
                    eval_soa_block_scalar(
                        ws,
                        bits_raw,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        round_keys,
                        Label(self.public_s).into(),
                        in1,
                        in2,
                        out,
                        types,
                        ct_chunks,
                    );
                }
            }
        }
    }
}

/// Implements the EvaluationInstance trait using the privacy-free half-gates
/// construction from ZRE15 <https://eprint.iacr.org/2014/756>.
impl EvaluationInstance for EvaluationInstanceImpl {
    type Ciphertext = Ciphertext;

    fn feed_xor_gate(&mut self, in1_addr: usize, in2_addr: usize, out_addr: usize) {
        let in1 = self.working_space[in1_addr];
        let in2 = self.working_space[in2_addr];
        self.working_space[out_addr] = xor_label(in1, in2);
        let value = self.working_space_bits[in1_addr] ^ self.working_space_bits[in2_addr];
        self.working_space_bits.set(out_addr, value);
        self.gate_ctr += 1;
    }

    fn feed_and_gate(
        &mut self,
        in1_addr: usize,
        in2_addr: usize,
        out_addr: usize,
        ciphertext: Ciphertext,
    ) {
        let in1 = self.working_space[in1_addr];
        let in2 = self.working_space[in2_addr];
        let permute_bit = self.working_space_bits[in1_addr];

        // PFHG evaluation: out = H(in1, t) ⊕ permute_bit * (in2 ⊕ ciphertext)
        let out_label = match &self.backend {
            #[cfg(target_arch = "x86_64")]
            AesBackend::AesNi(round_keys) => {
                // SAFETY: `AesBackend::AesNi` proves `aes` + `sse2` CPU support.
                unsafe {
                    eval_and_aesni(
                        in1.0,
                        in2.0,
                        ciphertext.0,
                        permute_bit,
                        self.gate_ctr,
                        round_keys,
                        self.public_s,
                    )
                }
            }
            #[cfg(target_arch = "aarch64")]
            AesBackend::Aarch64Aes(round_keys) => {
                // SAFETY: `AesBackend::Aarch64Aes` proves `aes` + `neon` CPU support.
                unsafe {
                    eval_and_aarch64(
                        in1.0,
                        in2.0,
                        ciphertext.0,
                        permute_bit,
                        self.gate_ctr,
                        round_keys,
                        self.public_s,
                    )
                }
            }
            AesBackend::Scalar(round_keys) => eval_and_scalar(
                in1.into(),
                in2.into(),
                ciphertext.into(),
                permute_bit,
                self.gate_ctr,
                round_keys,
                Label(self.public_s).into(),
            ),
        };

        self.working_space[out_addr] = out_label;
        let value = permute_bit & self.working_space_bits[in2_addr];
        self.working_space_bits.set(out_addr, value);

        self.gate_ctr += 1;
        self.and_ctr += 1;
    }

    fn get_labels(&self, wires: &[u64], labels: &mut [[u8; 16]]) {
        for (i, wire_id) in wires.iter().enumerate() {
            let wire_id = *wire_id as usize;
            labels[i] = self.working_space[wire_id].into();
        }
    }

    fn get_values(&self, wires: &[u64], values: &mut [bool]) {
        for (i, wire_id) in wires.iter().enumerate() {
            values[i] = self.working_space_bits[*wire_id as usize];
        }
    }
}

/// Reads bit `idx` from a `BitVec<usize, Lsb0>` raw backing slice without bounds checks.
#[inline(always)]
unsafe fn get_bit_unchecked(raw: &[usize], idx: usize) -> bool {
    let word = unsafe { *raw.get_unchecked(idx / WORD_BITS) };
    ((word >> (idx % WORD_BITS)) & 1) != 0
}

/// Branchlessly sets bit `idx` in a `BitVec<usize, Lsb0>` raw backing slice without bounds checks.
#[inline(always)]
unsafe fn set_bit_unchecked(raw: &mut [usize], idx: usize, val: bool) {
    let word = unsafe { raw.get_unchecked_mut(idx / WORD_BITS) };
    let shift = idx % WORD_BITS;
    let mask = 1usize << shift;
    *word = (*word & !mask) | (usize::from(val) << shift);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
unsafe fn eval_and_aesni(
    in1: Inner,
    in2: Inner,
    ciphertext: Inner,
    permute_bit: bool,
    gate_ctr: u64,
    round_keys: &crate::x86_64::Aes128RoundKeys,
    public_s: Inner,
) -> Label {
    use std::arch::x86_64::_mm_xor_si128;

    let t = unsafe { crate::x86_64::index_to_tweak(gate_ctr) };
    let h = unsafe { crate::x86_64::ccrnd_with_round_keys(in1, t, round_keys, public_s) };
    let ct_xor_in2 = _mm_xor_si128(ciphertext, in2);
    Label(unsafe { crate::x86_64::select_xor(h, ct_xor_in2, permute_bit) })
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
#[allow(clippy::too_many_arguments)]
unsafe fn eval_block_v5c_aesni(
    working_space: &mut [Label],
    bits_raw: &mut [usize],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    round_keys: &crate::x86_64::Aes128RoundKeys,
    public_s: Inner,
    gates: &[[u32; 3]],
    types: &[u8],
    ciphertexts: &[[u8; 16]],
) {
    use std::arch::x86_64::{_mm_loadu_si128, _mm_xor_si128};

    let [rk0, rk1, rk2, rk3, rk4, rk5, rk6, rk7, rk8, rk9, rk10] = *round_keys;
    let sigma_public_s = unsafe { crate::x86_64::sigma(public_s) };

    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    for (i, &[in1_u32, in2_u32, out_u32]) in gates.iter().enumerate() {
        let in1_addr = in1_u32 as usize;
        let in2_addr = in2_u32 as usize;
        let out_addr = out_u32 as usize;

        let in1 = unsafe { working_space.get_unchecked(in1_addr).0 };
        let in2 = unsafe { working_space.get_unchecked(in2_addr).0 };
        let v1 = unsafe { get_bit_unchecked(bits_raw, in1_addr) };
        let v2 = unsafe { get_bit_unchecked(bits_raw, in2_addr) };
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };

        if is_and {
            let ct = unsafe { _mm_loadu_si128(ciphertexts.get_unchecked(ct_idx).as_ptr().cast()) };
            let sigma_tweak = unsafe { crate::x86_64::sigma_index_to_tweak(base_g_ctr + i as u64) };
            let lin = _mm_xor_si128(
                unsafe { crate::x86_64::sigma(in1) },
                _mm_xor_si128(sigma_public_s, sigma_tweak),
            );
            let enc = unsafe {
                crate::x86_64::aes_encrypt_single_unrolled(
                    lin, rk0, rk1, rk2, rk3, rk4, rk5, rk6, rk7, rk8, rk9, rk10,
                )
            };
            let h = _mm_xor_si128(enc, lin);
            let out_label = unsafe { crate::x86_64::select_xor(h, _mm_xor_si128(ct, in2), v1) };
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = Label(out_label);
                set_bit_unchecked(bits_raw, out_addr, v1 & v2);
            }
            ct_idx += 1;
        } else {
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = Label(_mm_xor_si128(in1, in2));
                set_bit_unchecked(bits_raw, out_addr, v1 ^ v2);
            }
        }
    }

    *gate_ctr = base_g_ctr + gates.len() as u64;
    *and_ctr += ct_idx as u64;
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
#[allow(clippy::too_many_arguments)]
unsafe fn eval_soa_block_aesni(
    working_space: &mut [Label],
    bits_raw: &mut [usize],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    round_keys: &crate::x86_64::Aes128RoundKeys,
    public_s: Inner,
    in1_slice: &[u32],
    in2_slice: &[u32],
    out_slice: &[u32],
    types: &[u8],
    ct_chunks: &[[u8; 16]],
) {
    use std::arch::x86_64::{_mm_loadu_si128, _mm_xor_si128};

    let [rk0, rk1, rk2, rk3, rk4, rk5, rk6, rk7, rk8, rk9, rk10] = *round_keys;
    let sigma_public_s = unsafe { crate::x86_64::sigma(public_s) };

    let num_gates = in1_slice.len();
    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    macro_rules! step_gate {
        ($i:expr, $is_and:expr) => {{
            let in1_addr = unsafe { *in1_slice.get_unchecked($i) as usize };
            let in2_addr = unsafe { *in2_slice.get_unchecked($i) as usize };
            let out_addr = unsafe { *out_slice.get_unchecked($i) as usize };
            let in1 = unsafe { working_space.get_unchecked(in1_addr).0 };
            let v1 = unsafe { get_bit_unchecked(bits_raw, in1_addr) };

            if $is_and {
                let sigma_tweak =
                    unsafe { crate::x86_64::sigma_index_to_tweak(base_g_ctr + $i as u64) };
                let lin = _mm_xor_si128(
                    unsafe { crate::x86_64::sigma(in1) },
                    _mm_xor_si128(sigma_public_s, sigma_tweak),
                );
                let enc = unsafe {
                    crate::x86_64::aes_encrypt_single_unrolled(
                        lin, rk0, rk1, rk2, rk3, rk4, rk5, rk6, rk7, rk8, rk9, rk10,
                    )
                };
                let h = _mm_xor_si128(enc, lin);
                let ct =
                    unsafe { _mm_loadu_si128(ct_chunks.get_unchecked(ct_idx).as_ptr().cast()) };
                let in2 = unsafe { working_space.get_unchecked(in2_addr).0 };
                let out_label = unsafe { crate::x86_64::select_xor(h, _mm_xor_si128(ct, in2), v1) };
                let v2 = unsafe { get_bit_unchecked(bits_raw, in2_addr) };
                unsafe {
                    *working_space.get_unchecked_mut(out_addr) = Label(out_label);
                    set_bit_unchecked(bits_raw, out_addr, v1 & v2);
                }
                ct_idx += 1;
            } else {
                let in2 = unsafe { working_space.get_unchecked(in2_addr).0 };
                let v2 = unsafe { get_bit_unchecked(bits_raw, in2_addr) };
                unsafe {
                    *working_space.get_unchecked_mut(out_addr) = Label(_mm_xor_si128(in1, in2));
                    set_bit_unchecked(bits_raw, out_addr, v1 ^ v2);
                }
            }
        }};
    }

    let full_words = num_gates / 64;
    let mut i = 0usize;
    for w in 0..full_words {
        // SAFETY: `full_words * 8 <= num_gates.div_ceil(8) <= types.len()`.
        let mut word = unsafe {
            u64::from_le_bytes(types.as_ptr().add(w * 8).cast::<[u8; 8]>().read_unaligned())
        };
        for _ in 0..64 {
            let is_and = (word & 1) != 0;
            word >>= 1;
            step_gate!(i, is_and);
            i += 1;
        }
    }
    while i < num_gates {
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };
        step_gate!(i, is_and);
        i += 1;
    }

    *gate_ctr = base_g_ctr + num_gates as u64;
    *and_ctr += ct_idx as u64;
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
unsafe fn eval_and_aarch64(
    in1: Inner,
    in2: Inner,
    ciphertext: Inner,
    permute_bit: bool,
    gate_ctr: u64,
    round_keys: &crate::aarch64::Aes128RoundKeys,
    public_s: Inner,
) -> Label {
    use std::arch::aarch64::veorq_u8;

    let t = unsafe { crate::aarch64::index_to_tweak(gate_ctr) };
    let h = unsafe { crate::aarch64::ccrnd_with_round_keys(in1, t, round_keys, public_s) };
    let ct_xor_in2 = veorq_u8(ciphertext, in2);
    Label(unsafe { crate::aarch64::select_xor(h, ct_xor_in2, permute_bit) })
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
#[allow(clippy::too_many_arguments)]
unsafe fn eval_block_v5c_aarch64(
    working_space: &mut [Label],
    bits_raw: &mut [usize],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    round_keys: &crate::aarch64::Aes128RoundKeys,
    public_s: Inner,
    gates: &[[u32; 3]],
    types: &[u8],
    ciphertexts: &[[u8; 16]],
) {
    use std::arch::aarch64::{veorq_u8, vld1q_u8};

    let [rk0, rk1, rk2, rk3, rk4, rk5, rk6, rk7, rk8, rk9, rk10] = *round_keys;
    let sigma_public_s = unsafe { crate::aarch64::sigma(public_s) };

    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    for (i, &[in1_u32, in2_u32, out_u32]) in gates.iter().enumerate() {
        let in1_addr = in1_u32 as usize;
        let in2_addr = in2_u32 as usize;
        let out_addr = out_u32 as usize;

        let in1 = unsafe { working_space.get_unchecked(in1_addr).0 };
        let in2 = unsafe { working_space.get_unchecked(in2_addr).0 };
        let v1 = unsafe { get_bit_unchecked(bits_raw, in1_addr) };
        let v2 = unsafe { get_bit_unchecked(bits_raw, in2_addr) };
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };

        if is_and {
            let ct = unsafe { vld1q_u8(ciphertexts.get_unchecked(ct_idx).as_ptr()) };
            let sigma_tweak =
                unsafe { crate::aarch64::sigma_index_to_tweak(base_g_ctr + i as u64) };
            let lin = veorq_u8(
                unsafe { crate::aarch64::sigma(in1) },
                veorq_u8(sigma_public_s, sigma_tweak),
            );
            let enc = unsafe {
                crate::aarch64::aes_encrypt_single_unrolled(
                    lin, rk0, rk1, rk2, rk3, rk4, rk5, rk6, rk7, rk8, rk9, rk10,
                )
            };
            let h = veorq_u8(enc, lin);
            let out_label = unsafe { crate::aarch64::select_xor(h, veorq_u8(ct, in2), v1) };
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = Label(out_label);
                set_bit_unchecked(bits_raw, out_addr, v1 & v2);
            }
            ct_idx += 1;
        } else {
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = Label(veorq_u8(in1, in2));
                set_bit_unchecked(bits_raw, out_addr, v1 ^ v2);
            }
        }
    }

    *gate_ctr = base_g_ctr + gates.len() as u64;
    *and_ctr += ct_idx as u64;
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
#[allow(clippy::too_many_arguments)]
unsafe fn eval_soa_block_aarch64(
    working_space: &mut [Label],
    bits_raw: &mut [usize],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    round_keys: &crate::aarch64::Aes128RoundKeys,
    public_s: Inner,
    in1_slice: &[u32],
    in2_slice: &[u32],
    out_slice: &[u32],
    types: &[u8],
    ct_chunks: &[[u8; 16]],
) {
    use std::arch::aarch64::{veorq_u8, vld1q_u8};

    let [rk0, rk1, rk2, rk3, rk4, rk5, rk6, rk7, rk8, rk9, rk10] = *round_keys;
    let sigma_public_s = unsafe { crate::aarch64::sigma(public_s) };

    let num_gates = in1_slice.len();
    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    macro_rules! step_gate {
        ($i:expr, $is_and:expr) => {{
            let in1_addr = unsafe { *in1_slice.get_unchecked($i) as usize };
            let in2_addr = unsafe { *in2_slice.get_unchecked($i) as usize };
            let out_addr = unsafe { *out_slice.get_unchecked($i) as usize };
            let in1 = unsafe { working_space.get_unchecked(in1_addr).0 };
            let v1 = unsafe { get_bit_unchecked(bits_raw, in1_addr) };

            if $is_and {
                let sigma_tweak =
                    unsafe { crate::aarch64::sigma_index_to_tweak(base_g_ctr + $i as u64) };
                let lin = veorq_u8(
                    unsafe { crate::aarch64::sigma(in1) },
                    veorq_u8(sigma_public_s, sigma_tweak),
                );
                let enc = unsafe {
                    crate::aarch64::aes_encrypt_single_unrolled(
                        lin, rk0, rk1, rk2, rk3, rk4, rk5, rk6, rk7, rk8, rk9, rk10,
                    )
                };
                let h = veorq_u8(enc, lin);
                let ct = unsafe { vld1q_u8(ct_chunks.get_unchecked(ct_idx).as_ptr()) };
                let in2 = unsafe { working_space.get_unchecked(in2_addr).0 };
                let out_label = unsafe { crate::aarch64::select_xor(h, veorq_u8(ct, in2), v1) };
                let v2 = unsafe { get_bit_unchecked(bits_raw, in2_addr) };
                unsafe {
                    *working_space.get_unchecked_mut(out_addr) = Label(out_label);
                    set_bit_unchecked(bits_raw, out_addr, v1 & v2);
                }
                ct_idx += 1;
            } else {
                let in2 = unsafe { working_space.get_unchecked(in2_addr).0 };
                let v2 = unsafe { get_bit_unchecked(bits_raw, in2_addr) };
                unsafe {
                    *working_space.get_unchecked_mut(out_addr) = Label(veorq_u8(in1, in2));
                    set_bit_unchecked(bits_raw, out_addr, v1 ^ v2);
                }
            }
        }};
    }

    let full_words = num_gates / 64;
    let mut i = 0usize;
    for w in 0..full_words {
        // SAFETY: `full_words * 8 <= num_gates.div_ceil(8) <= types.len()`.
        let mut word = unsafe {
            u64::from_le_bytes(types.as_ptr().add(w * 8).cast::<[u8; 8]>().read_unaligned())
        };
        for _ in 0..64 {
            let is_and = (word & 1) != 0;
            word >>= 1;
            step_gate!(i, is_and);
            i += 1;
        }
    }
    while i < num_gates {
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };
        step_gate!(i, is_and);
        i += 1;
    }

    *gate_ctr = base_g_ctr + num_gates as u64;
    *and_ctr += ct_idx as u64;
}

#[inline]
fn eval_and_scalar(
    in1: [u8; 16],
    in2: [u8; 16],
    ciphertext: [u8; 16],
    permute_bit: bool,
    gate_ctr: u64,
    round_keys: &scalar::Aes128RoundKeys,
    public_s: [u8; 16],
) -> Label {
    let t = scalar::index_to_tweak(gate_ctr);
    let h = scalar::ccrnd_with_round_keys(in1, t, round_keys, public_s);
    let out = scalar::select_xor(h, xor_bytes(ciphertext, in2), permute_bit);
    Label::from(out)
}

#[allow(clippy::too_many_arguments)]
unsafe fn eval_block_v5c_scalar(
    working_space: &mut [Label],
    bits_raw: &mut [usize],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    round_keys: &scalar::Aes128RoundKeys,
    public_s: [u8; 16],
    gates: &[[u32; 3]],
    types: &[u8],
    ciphertexts: &[[u8; 16]],
) {
    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    for (i, &[in1_u32, in2_u32, out_u32]) in gates.iter().enumerate() {
        let in1_addr = in1_u32 as usize;
        let in2_addr = in2_u32 as usize;
        let out_addr = out_u32 as usize;

        let in1 = unsafe { *working_space.get_unchecked(in1_addr) };
        let in2 = unsafe { *working_space.get_unchecked(in2_addr) };
        let v1 = unsafe { get_bit_unchecked(bits_raw, in1_addr) };
        let v2 = unsafe { get_bit_unchecked(bits_raw, in2_addr) };
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };

        if is_and {
            let ct = unsafe { *ciphertexts.get_unchecked(ct_idx) };
            let out_label = eval_and_scalar(
                in1.into(),
                in2.into(),
                ct,
                v1,
                base_g_ctr + i as u64,
                round_keys,
                public_s,
            );
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = out_label;
                set_bit_unchecked(bits_raw, out_addr, v1 & v2);
            }
            ct_idx += 1;
        } else {
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = xor_label(in1, in2);
                set_bit_unchecked(bits_raw, out_addr, v1 ^ v2);
            }
        }
    }

    *gate_ctr = base_g_ctr + gates.len() as u64;
    *and_ctr += ct_idx as u64;
}

#[allow(clippy::too_many_arguments)]
unsafe fn eval_soa_block_scalar(
    working_space: &mut [Label],
    bits_raw: &mut [usize],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    round_keys: &scalar::Aes128RoundKeys,
    public_s: [u8; 16],
    in1_slice: &[u32],
    in2_slice: &[u32],
    out_slice: &[u32],
    types: &[u8],
    ct_chunks: &[[u8; 16]],
) {
    let num_gates = in1_slice.len();
    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    for i in 0..num_gates {
        let in1_addr = unsafe { *in1_slice.get_unchecked(i) as usize };
        let in2_addr = unsafe { *in2_slice.get_unchecked(i) as usize };
        let out_addr = unsafe { *out_slice.get_unchecked(i) as usize };

        let in1 = unsafe { *working_space.get_unchecked(in1_addr) };
        let in2 = unsafe { *working_space.get_unchecked(in2_addr) };
        let v1 = unsafe { get_bit_unchecked(bits_raw, in1_addr) };
        let v2 = unsafe { get_bit_unchecked(bits_raw, in2_addr) };
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };

        if is_and {
            let ct = unsafe { *ct_chunks.get_unchecked(ct_idx) };
            let out_label = eval_and_scalar(
                in1.into(),
                in2.into(),
                ct,
                v1,
                base_g_ctr + i as u64,
                round_keys,
                public_s,
            );
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = out_label;
                set_bit_unchecked(bits_raw, out_addr, v1 & v2);
            }
            ct_idx += 1;
        } else {
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = xor_label(in1, in2);
                set_bit_unchecked(bits_raw, out_addr, v1 ^ v2);
            }
        }
    }

    *gate_ctr = base_g_ctr + num_gates as u64;
    *and_ctr += ct_idx as u64;
}
