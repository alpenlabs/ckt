//! Unified garbling implementation with runtime CPU dispatch and block-level fast kernels.

use std::fmt;
use std::mem::MaybeUninit;

use bitvec::vec::BitVec;

use crate::scalar;
use crate::traits::{GarblingInstance, GarblingInstanceConfig};
use crate::types::{
    AesBackend, BlockExecError, Ciphertext, Inner, Label, validate_soa_block,
    validate_soa_block_prevalidated, validate_v5c_block, xor_bytes, xor_label,
};

/// Garbling instance that produces a garbled circuit.
pub struct GarblingInstanceImpl {
    gate_ctr: u64,
    and_ctr: u64,
    working_space: Vec<Label>,
    delta: Inner,
    backend: AesBackend,
    public_s: Inner,
}

impl fmt::Debug for GarblingInstanceImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GarblingInstanceImpl(<redacted>)")
    }
}

impl GarblingInstanceImpl {
    /// Creates a new garbling instance with the given configuration.
    ///
    /// Automatically detects hardware AES support at runtime and falls back to
    /// the portable scalar AES-128 implementation when unavailable.
    pub fn new(config: GarblingInstanceConfig<'_>) -> Self {
        let backend = AesBackend::detect(&config.aes128_key);
        Self::with_backend(config, backend)
    }

    /// Creates a garbling instance forced onto the portable scalar backend for testing.
    #[cfg(test)]
    pub(crate) fn new_scalar(config: GarblingInstanceConfig<'_>) -> Self {
        let backend = AesBackend::scalar(&config.aes128_key);
        Self::with_backend(config, backend)
    }

    fn with_backend(config: GarblingInstanceConfig<'_>, backend: AesBackend) -> Self {
        let empty_label = Label::default();
        let mut working_space = vec![empty_label; config.scratch_space as usize];

        // Wire 0 is constant false label, wire 1 is constant true label.
        // The garbler stores the false label for each wire internally (Free-XOR invariant).
        // For wire 1, false_label = constant_one_label XOR delta (so true_label = constant_one_label).
        working_space[0] = Label::from(config.constant_zero_label);
        working_space[1] = Label::from(xor_bytes(config.constant_one_label, config.delta));

        // Set primary input labels starting at position 2.
        for (label, i) in config.primary_input_false_labels.iter().zip(2..) {
            working_space[i] = Label::from(*label);
        }

        GarblingInstanceImpl {
            gate_ctr: 0,
            and_ctr: 0,
            working_space,
            delta: Label::from(config.delta).0,
            backend,
            public_s: Label::from(config.public_s).0,
        }
    }

    /// Garbles a v5c gate block with a single hoisted runtime dispatch and up-front validation.
    ///
    /// Each entry in `gates` is `[in1, in2, out]` (matching `GateV5c` layout), and bit `i` of
    /// `types` (`(types[i / 8] >> (i % 8)) & 1`) selects `0 = XOR`, `1 = AND`.
    /// Produced AND ciphertexts are written sequentially into `ciphertexts[..and_count]`.
    ///
    /// On error, the instance state (`gate_ctr`, `and_ctr`, and wire labels) is untouched.
    ///
    /// # Errors
    ///
    /// Returns [`BlockExecError`] if `types` or `ciphertexts` is too short or any gate
    /// references an address outside `working_space`.
    pub fn garble_block_v5c(
        &mut self,
        gates: &[[u32; 3]],
        types: &[u8],
        ciphertexts: &mut [[u8; 16]],
    ) -> Result<usize, BlockExecError> {
        let and_count =
            validate_v5c_block(gates, types, self.working_space.len(), ciphertexts.len())?;

        match &self.backend {
            #[cfg(target_arch = "x86_64")]
            AesBackend::AesNi(round_keys) => {
                // SAFETY: `AesBackend::AesNi` is only constructed after verifying
                // `aes` + `sse2` CPU support, and `validate_v5c_block` proved all
                // gate addresses, `types` bytes, and `ciphertexts` slots are in bounds.
                unsafe {
                    garble_block_v5c_aesni(
                        &mut self.working_space,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        self.delta,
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
                // SAFETY: `AesBackend::Aarch64Aes` is only constructed after verifying
                // `aes` + `neon` CPU support, and `validate_v5c_block` proved all
                // gate addresses, `types` bytes, and `ciphertexts` slots are in bounds.
                unsafe {
                    garble_block_v5c_aarch64(
                        &mut self.working_space,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        self.delta,
                        round_keys,
                        self.public_s,
                        gates,
                        types,
                        ciphertexts,
                    );
                }
            }
            AesBackend::Scalar(round_keys) => {
                // SAFETY: `validate_v5c_block` proved all gate addresses, `types` bytes,
                // and `ciphertexts` slots are in bounds.
                unsafe {
                    garble_block_v5c_scalar(
                        &mut self.working_space,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        Label(self.delta).into(),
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

    /// Garbles a Structure-of-Arrays (SoA) gate block with a single hoisted runtime dispatch
    /// and up-front validation, appending `and_count * 16` ciphertext bytes to `ct_out`.
    ///
    /// Bit `i` of `types` (`(types[i / 8] >> (i % 8)) & 1`) selects `0 = XOR`, `1 = AND`.
    /// Returns the number of AND gates garbled (`and_count`); exactly `and_count * 16` bytes
    /// are appended to `ct_out`.
    ///
    /// On error, the instance state (`gate_ctr`, `and_ctr`, wire labels) and `ct_out` are
    /// completely untouched.
    ///
    /// # Errors
    ///
    /// Returns [`BlockExecError`] if `in1`/`in2`/`out` lengths differ, `types` is too short,
    /// or any gate references an address outside `working_space`.
    pub fn garble_soa_block(
        &mut self,
        in1: &[u32],
        in2: &[u32],
        out: &[u32],
        types: &[u8],
        ct_out: &mut Vec<u8>,
    ) -> Result<usize, BlockExecError> {
        let and_count = validate_soa_block(in1, in2, out, types, self.working_space.len(), None)?;
        let ws_len = self.working_space.len();
        // SAFETY: `validate_soa_block` proved all wire addresses `< ws_len` and exact `and_count`.
        unsafe {
            self.garble_soa_block_unchecked(in1, in2, out, types, and_count, ws_len, ct_out);
        }
        Ok(and_count)
    }

    /// Garbles a pre-validated Structure-of-Arrays (SoA) gate block using a SIMD-vectorized
    /// up-front address max check and zero per-gate bounds checks inside the hot loop,
    /// appending `and_count * 16` ciphertext bytes to `ct_out`.
    ///
    /// Verifies `in1.len() == in2.len() == out.len()`, `types.len() >= in1.len().div_ceil(8)`,
    /// `(scratch_space as usize) <= working_space.len()`, and proves every wire address is
    /// `< scratch_space` via auto-vectorized `.fold(0, u32::max)` before entering the unchecked
    /// AES/XOR kernel — preserving 100% memory safety with zero per-gate branches.
    ///
    /// On error, the instance state (`gate_ctr`, `and_ctr`, wire labels) and `ct_out` are
    /// completely untouched.
    ///
    /// # Errors
    ///
    /// Returns [`BlockExecError`] if slice lengths mismatch, `types` is too short,
    /// `scratch_space` exceeds `working_space.len()`, or any wire address is `>= scratch_space`.
    #[allow(clippy::too_many_arguments)]
    pub fn garble_soa_block_prevalidated(
        &mut self,
        in1: &[u32],
        in2: &[u32],
        out: &[u32],
        types: &[u8],
        expected_and_count: usize,
        scratch_space: u32,
        ct_out: &mut Vec<u8>,
    ) -> Result<usize, BlockExecError> {
        let (scratch_len, and_count) = validate_soa_block_prevalidated(
            in1,
            in2,
            out,
            types,
            expected_and_count,
            scratch_space,
            self.working_space.len(),
            None,
        )?;
        // SAFETY: `validate_soa_block_prevalidated` proved every wire address `< scratch_len <= working_space.len()`
        // and exact `and_count` set bits in `types[..in1.len()]`.
        unsafe {
            self.garble_soa_block_unchecked(in1, in2, out, types, and_count, scratch_len, ct_out);
        }
        Ok(and_count)
    }

    /// Dispatches a validated SoA block with zero per-gate bounds checks to the active backend.
    ///
    /// # Safety
    ///
    /// - `in1.len() == in2.len() == out.len()` and `types.len() >= in1.len().div_ceil(8)`.
    /// - `scratch_len <= self.working_space.len()`.
    /// - Every address in `in1`, `in2`, and `out` is `< scratch_len`.
    /// - The first `in1.len()` bits of `types` contain exactly `and_count` set bits.
    #[allow(clippy::too_many_arguments)]
    unsafe fn garble_soa_block_unchecked(
        &mut self,
        in1: &[u32],
        in2: &[u32],
        out: &[u32],
        types: &[u8],
        and_count: usize,
        scratch_len: usize,
        ct_out: &mut Vec<u8>,
    ) {
        let added_bytes = and_count
            .checked_mul(16)
            .expect("ciphertext byte length overflow");
        let start_len = ct_out.len();
        ct_out.reserve(added_bytes);
        let (ct_slots, _) = ct_out.spare_capacity_mut()[..added_bytes].as_chunks_mut::<16>();
        let ws = &mut self.working_space[..scratch_len];

        match &self.backend {
            #[cfg(target_arch = "x86_64")]
            AesBackend::AesNi(round_keys) => {
                // SAFETY: `AesBackend::AesNi` proves `aes` + `sse2` CPU support, and
                // caller proved all wire addresses, `types` bytes, and `ct_slots` are in bounds.
                unsafe {
                    garble_soa_block_aesni(
                        ws,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        self.delta,
                        round_keys,
                        self.public_s,
                        in1,
                        in2,
                        out,
                        types,
                        ct_slots,
                    );
                }
            }
            #[cfg(target_arch = "aarch64")]
            AesBackend::Aarch64Aes(round_keys) => {
                // SAFETY: `AesBackend::Aarch64Aes` proves `aes` + `neon` CPU support, and
                // caller proved all wire addresses, `types` bytes, and `ct_slots` are in bounds.
                unsafe {
                    garble_soa_block_aarch64(
                        ws,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        self.delta,
                        round_keys,
                        self.public_s,
                        in1,
                        in2,
                        out,
                        types,
                        ct_slots,
                    );
                }
            }
            AesBackend::Scalar(round_keys) => {
                // SAFETY: caller proved all wire addresses, `types` bytes, and `ct_slots` are in bounds.
                unsafe {
                    garble_soa_block_scalar(
                        ws,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        Label(self.delta).into(),
                        round_keys,
                        Label(self.public_s).into(),
                        in1,
                        in2,
                        out,
                        types,
                        ct_slots,
                    );
                }
            }
        }

        // SAFETY: The kernel initialized all `and_count` contiguous 16-byte slots (`added_bytes`).
        unsafe {
            ct_out.set_len(start_len + added_bytes);
        }
    }
}

/// Implements the GarblingInstance trait using the privacy-free half-gates
/// construction from ZRE15 <https://eprint.iacr.org/2014/756>.
impl GarblingInstance for GarblingInstanceImpl {
    type Ciphertext = Ciphertext;

    fn feed_xor_gate(&mut self, in1_addr: usize, in2_addr: usize, out_addr: usize) {
        let in1 = self.working_space[in1_addr];
        let in2 = self.working_space[in2_addr];
        self.working_space[out_addr] = xor_label(in1, in2);
        self.gate_ctr += 1;
    }

    fn feed_and_gate(
        &mut self,
        in1_addr: usize,
        in2_addr: usize,
        out_addr: usize,
    ) -> Self::Ciphertext {
        let in1 = self.working_space[in1_addr];
        let in2 = self.working_space[in2_addr];

        // PFHG garbling: ciphertext = H(in1, t) ⊕ H(in1 ⊕ delta, t) ⊕ in2, out = H(in1, t)
        let (out_label, ciphertext) = match &self.backend {
            #[cfg(target_arch = "x86_64")]
            AesBackend::AesNi(round_keys) => {
                // SAFETY: `AesBackend::AesNi` proves `aes` + `sse2` CPU support.
                unsafe {
                    garble_and_aesni(
                        in1.0,
                        in2.0,
                        self.delta,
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
                    garble_and_aarch64(
                        in1.0,
                        in2.0,
                        self.delta,
                        self.gate_ctr,
                        round_keys,
                        self.public_s,
                    )
                }
            }
            AesBackend::Scalar(round_keys) => garble_and_scalar(
                in1.into(),
                in2.into(),
                Label(self.delta).into(),
                self.gate_ctr,
                round_keys,
                Label(self.public_s).into(),
            ),
        };

        self.working_space[out_addr] = out_label;
        self.gate_ctr += 1;
        self.and_ctr += 1;
        ciphertext
    }

    fn get_selected_labels(&self, wires: &[u64], values: &BitVec, labels: &mut [[u8; 16]]) {
        let delta = Label(self.delta);
        for (i, wire_id) in wires.iter().enumerate() {
            let wire_id = *wire_id as usize;
            let false_label = self.working_space[wire_id];
            let value = values[i];

            let selected_label = if value {
                xor_label(false_label, delta)
            } else {
                false_label
            };

            labels[i] = selected_label.into();
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
unsafe fn garble_and_aesni(
    in1: Inner,
    in2: Inner,
    delta: Inner,
    gate_ctr: u64,
    round_keys: &crate::x86_64::Aes128RoundKeys,
    public_s: Inner,
) -> (Label, Ciphertext) {
    use std::arch::x86_64::_mm_xor_si128;

    let t = unsafe { crate::x86_64::index_to_tweak(gate_ctr) };
    let in1_xor_delta = _mm_xor_si128(in1, delta);
    let (h0, h1) = unsafe {
        crate::x86_64::ccrnd_pair_with_round_keys(in1, in1_xor_delta, t, round_keys, public_s)
    };
    let ct = _mm_xor_si128(_mm_xor_si128(h0, h1), in2);
    (Label(h0), Ciphertext(ct))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
#[allow(clippy::too_many_arguments)]
unsafe fn garble_block_v5c_aesni(
    working_space: &mut [Label],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    delta: Inner,
    round_keys: &crate::x86_64::Aes128RoundKeys,
    public_s: Inner,
    gates: &[[u32; 3]],
    types: &[u8],
    ciphertexts: &mut [[u8; 16]],
) {
    use std::arch::x86_64::_mm_xor_si128;

    let sigma_delta = unsafe { crate::x86_64::sigma(delta) };
    let sigma_public_s = unsafe { crate::x86_64::sigma(public_s) };

    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    for (i, &[in1_u32, in2_u32, out_u32]) in gates.iter().enumerate() {
        let in1 = unsafe { working_space.get_unchecked(in1_u32 as usize).0 };
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };

        if is_and {
            let sigma_tweak = unsafe { crate::x86_64::sigma_index_to_tweak(base_g_ctr + i as u64) };
            let sigma_in1 = unsafe { crate::x86_64::sigma(in1) };
            let lin0 = _mm_xor_si128(sigma_in1, _mm_xor_si128(sigma_public_s, sigma_tweak));
            let (enc0, enc1) =
                unsafe { crate::x86_64::aes_encrypt_pair_garble(lin0, sigma_delta, round_keys) };
            let h0 = _mm_xor_si128(enc0, lin0);
            let in2 = unsafe { working_space.get_unchecked(in2_u32 as usize).0 };
            let ct = _mm_xor_si128(_mm_xor_si128(enc0, enc1), _mm_xor_si128(in2, sigma_delta));
            unsafe {
                *working_space.get_unchecked_mut(out_u32 as usize) = Label(h0);
                *ciphertexts.get_unchecked_mut(ct_idx) = Ciphertext(ct).into();
            }
            ct_idx += 1;
        } else {
            let in2 = unsafe { working_space.get_unchecked(in2_u32 as usize).0 };
            unsafe {
                *working_space.get_unchecked_mut(out_u32 as usize) = Label(_mm_xor_si128(in1, in2));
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
unsafe fn garble_soa_block_aesni(
    working_space: &mut [Label],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    delta: Inner,
    round_keys: &crate::x86_64::Aes128RoundKeys,
    public_s: Inner,
    in1_slice: &[u32],
    in2_slice: &[u32],
    out_slice: &[u32],
    types: &[u8],
    ct_slots: &mut [[MaybeUninit<u8>; 16]],
) {
    use std::arch::x86_64::{_mm_storeu_si128, _mm_xor_si128};

    let sigma_delta = unsafe { crate::x86_64::sigma(delta) };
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
            if $is_and {
                let sigma_tweak =
                    unsafe { crate::x86_64::sigma_index_to_tweak(base_g_ctr + $i as u64) };
                let sigma_in1 = unsafe { crate::x86_64::sigma(in1) };
                let lin0 = _mm_xor_si128(sigma_in1, _mm_xor_si128(sigma_public_s, sigma_tweak));
                let (enc0, enc1) = unsafe {
                    crate::x86_64::aes_encrypt_pair_garble(lin0, sigma_delta, round_keys)
                };
                let h0 = _mm_xor_si128(enc0, lin0);
                let in2 = unsafe { working_space.get_unchecked(in2_addr).0 };
                let ct = _mm_xor_si128(_mm_xor_si128(enc0, enc1), _mm_xor_si128(in2, sigma_delta));
                unsafe {
                    *working_space.get_unchecked_mut(out_addr) = Label(h0);
                    let slot = ct_slots.get_unchecked_mut(ct_idx);
                    _mm_storeu_si128(slot.as_mut_ptr().cast(), ct);
                }
                ct_idx += 1;
            } else {
                let in2 = unsafe { working_space.get_unchecked(in2_addr).0 };
                unsafe {
                    *working_space.get_unchecked_mut(out_addr) = Label(_mm_xor_si128(in1, in2));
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
unsafe fn garble_and_aarch64(
    in1: Inner,
    in2: Inner,
    delta: Inner,
    gate_ctr: u64,
    round_keys: &crate::aarch64::Aes128RoundKeys,
    public_s: Inner,
) -> (Label, Ciphertext) {
    use std::arch::aarch64::veorq_u8;

    let t = unsafe { crate::aarch64::index_to_tweak(gate_ctr) };
    let in1_xor_delta = veorq_u8(in1, delta);
    let (h0, h1) = unsafe {
        crate::aarch64::ccrnd_pair_with_round_keys(in1, in1_xor_delta, t, round_keys, public_s)
    };
    let ct = veorq_u8(veorq_u8(h0, h1), in2);
    (Label(h0), Ciphertext(ct))
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
#[allow(clippy::too_many_arguments)]
unsafe fn garble_block_v5c_aarch64(
    working_space: &mut [Label],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    delta: Inner,
    round_keys: &crate::aarch64::Aes128RoundKeys,
    public_s: Inner,
    gates: &[[u32; 3]],
    types: &[u8],
    ciphertexts: &mut [[u8; 16]],
) {
    use std::arch::aarch64::veorq_u8;

    let rk10 = round_keys[10];
    let sigma_delta = unsafe { crate::aarch64::sigma(delta) };
    let sigma_public_s = unsafe { crate::aarch64::sigma(public_s) };

    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    for (i, &[in1_u32, in2_u32, out_u32]) in gates.iter().enumerate() {
        let in1 = unsafe { working_space.get_unchecked(in1_u32 as usize).0 };
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };

        if is_and {
            let sigma_tweak =
                unsafe { crate::aarch64::sigma_index_to_tweak(base_g_ctr + i as u64) };
            let sigma_in1 = unsafe { crate::aarch64::sigma(in1) };
            let lin0 = veorq_u8(sigma_in1, veorq_u8(sigma_public_s, sigma_tweak));
            let (s0_r9, s1_r9) = unsafe {
                crate::aarch64::aes_encrypt_pair_garble_r9(lin0, sigma_delta, round_keys)
            };
            let h0 = veorq_u8(veorq_u8(s0_r9, rk10), lin0);
            let in2 = unsafe { working_space.get_unchecked(in2_u32 as usize).0 };
            let ct = veorq_u8(veorq_u8(s0_r9, s1_r9), veorq_u8(in2, sigma_delta));
            unsafe {
                *working_space.get_unchecked_mut(out_u32 as usize) = Label(h0);
                *ciphertexts.get_unchecked_mut(ct_idx) = Ciphertext(ct).into();
            }
            ct_idx += 1;
        } else {
            let in2 = unsafe { working_space.get_unchecked(in2_u32 as usize).0 };
            unsafe {
                *working_space.get_unchecked_mut(out_u32 as usize) = Label(veorq_u8(in1, in2));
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
unsafe fn garble_soa_block_aarch64(
    working_space: &mut [Label],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    delta: Inner,
    round_keys: &crate::aarch64::Aes128RoundKeys,
    public_s: Inner,
    in1_slice: &[u32],
    in2_slice: &[u32],
    out_slice: &[u32],
    types: &[u8],
    ct_slots: &mut [[MaybeUninit<u8>; 16]],
) {
    use std::arch::aarch64::{veorq_u8, vst1q_u8};

    let rk10 = round_keys[10];
    let sigma_delta = unsafe { crate::aarch64::sigma(delta) };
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
            if $is_and {
                let sigma_tweak =
                    unsafe { crate::aarch64::sigma_index_to_tweak(base_g_ctr + $i as u64) };
                let sigma_in1 = unsafe { crate::aarch64::sigma(in1) };
                let lin0 = veorq_u8(sigma_in1, veorq_u8(sigma_public_s, sigma_tweak));
                let (s0_r9, s1_r9) = unsafe {
                    crate::aarch64::aes_encrypt_pair_garble_r9(lin0, sigma_delta, round_keys)
                };
                let h0 = veorq_u8(veorq_u8(s0_r9, rk10), lin0);
                let in2 = unsafe { working_space.get_unchecked(in2_addr).0 };
                let ct = veorq_u8(veorq_u8(s0_r9, s1_r9), veorq_u8(in2, sigma_delta));
                unsafe {
                    *working_space.get_unchecked_mut(out_addr) = Label(h0);
                    let slot = ct_slots.get_unchecked_mut(ct_idx);
                    vst1q_u8(slot.as_mut_ptr().cast(), ct);
                }
                ct_idx += 1;
            } else {
                let in2 = unsafe { working_space.get_unchecked(in2_addr).0 };
                unsafe {
                    *working_space.get_unchecked_mut(out_addr) = Label(veorq_u8(in1, in2));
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
fn garble_and_scalar(
    in1: [u8; 16],
    in2: [u8; 16],
    delta: [u8; 16],
    gate_ctr: u64,
    round_keys: &scalar::Aes128RoundKeys,
    public_s: [u8; 16],
) -> (Label, Ciphertext) {
    let t = scalar::index_to_tweak(gate_ctr);
    let in1_xor_delta = xor_bytes(in1, delta);
    let (h0, h1) = scalar::ccrnd_pair_with_round_keys(in1, in1_xor_delta, t, round_keys, public_s);
    let ct = xor_bytes(xor_bytes(h0, h1), in2);
    (Label::from(h0), Ciphertext::from(ct))
}

#[allow(clippy::too_many_arguments)]
unsafe fn garble_block_v5c_scalar(
    working_space: &mut [Label],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    delta: [u8; 16],
    round_keys: &scalar::Aes128RoundKeys,
    public_s: [u8; 16],
    gates: &[[u32; 3]],
    types: &[u8],
    ciphertexts: &mut [[u8; 16]],
) {
    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    for (i, &[in1_u32, in2_u32, out_u32]) in gates.iter().enumerate() {
        let in1 = unsafe { *working_space.get_unchecked(in1_u32 as usize) };
        let in2 = unsafe { *working_space.get_unchecked(in2_u32 as usize) };
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };

        if is_and {
            let (out_label, ct) = garble_and_scalar(
                in1.into(),
                in2.into(),
                delta,
                base_g_ctr + i as u64,
                round_keys,
                public_s,
            );
            unsafe {
                *working_space.get_unchecked_mut(out_u32 as usize) = out_label;
                *ciphertexts.get_unchecked_mut(ct_idx) = ct.into();
            }
            ct_idx += 1;
        } else {
            unsafe {
                *working_space.get_unchecked_mut(out_u32 as usize) = xor_label(in1, in2);
            }
        }
    }

    *gate_ctr = base_g_ctr + gates.len() as u64;
    *and_ctr += ct_idx as u64;
}

#[allow(clippy::too_many_arguments)]
unsafe fn garble_soa_block_scalar(
    working_space: &mut [Label],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    delta: [u8; 16],
    round_keys: &scalar::Aes128RoundKeys,
    public_s: [u8; 16],
    in1_slice: &[u32],
    in2_slice: &[u32],
    out_slice: &[u32],
    types: &[u8],
    ct_slots: &mut [[MaybeUninit<u8>; 16]],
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
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };

        if is_and {
            let (out_label, ct) = garble_and_scalar(
                in1.into(),
                in2.into(),
                delta,
                base_g_ctr + i as u64,
                round_keys,
                public_s,
            );
            let ct_bytes: [u8; 16] = ct.into();
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = out_label;
                let slot = ct_slots.get_unchecked_mut(ct_idx);
                std::ptr::copy_nonoverlapping(ct_bytes.as_ptr(), slot.as_mut_ptr().cast(), 16);
            }
            ct_idx += 1;
        } else {
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = xor_label(in1, in2);
            }
        }
    }

    *gate_ctr = base_g_ctr + num_gates as u64;
    *and_ctr += ct_idx as u64;
}
