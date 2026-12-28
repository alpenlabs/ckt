//! Compute-only lockstep SIMD garbling across `N` independent sessions.
//!
//! [`LockstepGarbler`] executes `N` independent garbling instances (`N = 2`, `N = 4`, or `N = 8`)
//! over the same decoded Structure-of-Arrays (SoA) gate stream in lockstep:
//! - Interleaved `Vec<[Label; N]>` working space eliminates L1/L2 set-aliasing across sessions.
//! - Each AND gate interleaves all `2 * N` AES-128 evaluations round-by-round across all 10 rounds.
//! - Output ciphertexts and wire labels are bit-exact with `N` independent
//!   [`crate::GarblingInstance`] runs on hardware AES (`x86_64` AVX-512 VAES / AES-NI,
//!   `aarch64` ARMv8 AES) and the portable scalar fallback.

use std::fmt;
use std::mem::MaybeUninit;

use bitvec::vec::BitVec;

use crate::scalar;
use crate::traits::GarblingInstanceConfig;
use crate::types::{
    BlockExecError, Inner, Label, validate_soa_block, validate_soa_block_prevalidated, xor_bytes,
    xor_label,
};

/// Runtime-selected AES-128 round-key bundle shared across `N` lockstep lanes.
///
/// Hardware variants store round keys in round-major order `[[Inner; N]; 11]` so all `N`
/// lanes' keys for a given round reside contiguously in L1D cache lines, alongside
/// precomputed `sigma(delta)`, `sigma(public_s)`, and `rk0 ^ sigma(delta)`.
#[derive(Clone, Copy)]
enum LockstepAesBackend<const N: usize> {
    #[cfg(target_arch = "x86_64")]
    Vaes512 {
        round_keys_t: [[Inner; N]; 11],
        sigma_deltas: [Inner; N],
        sigma_public_s: [Inner; N],
        rk0_xor_sigma_delta: [Inner; N],
    },
    #[cfg(target_arch = "x86_64")]
    AesNi {
        round_keys_t: [[Inner; N]; 11],
        sigma_deltas: [Inner; N],
        sigma_public_s: [Inner; N],
        rk0_xor_sigma_delta: [Inner; N],
    },
    #[cfg(target_arch = "aarch64")]
    Aarch64Aes {
        round_keys_t: [[Inner; N]; 11],
        sigma_deltas: [Inner; N],
        sigma_public_s: [Inner; N],
        rk0_xor_sigma_delta: [Inner; N],
    },
    Scalar([scalar::Aes128RoundKeys; N]),
}

impl<const N: usize> LockstepAesBackend<N> {
    fn detect(configs: &[GarblingInstanceConfig<'_>; N]) -> Self {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("sse2")
        {
            // SAFETY: CPU support for `aes` and `sse2` was just verified above.
            let per_lane = std::array::from_fn::<_, N, _>(|l| unsafe {
                crate::x86_64::expand_aes128_key(&configs[l].aes128_key)
            });
            let round_keys_t = std::array::from_fn(|r| std::array::from_fn(|l| per_lane[l][r]));
            let sigma_deltas = std::array::from_fn(|l| unsafe {
                crate::x86_64::sigma(Label::from(configs[l].delta).0)
            });
            let sigma_public_s = std::array::from_fn(|l| unsafe {
                crate::x86_64::sigma(Label::from(configs[l].public_s).0)
            });
            let rk0_xor_sigma_delta = std::array::from_fn(|l| unsafe {
                crate::x86_64::xor128(round_keys_t[0][l], sigma_deltas[l])
            });
            if N.is_multiple_of(4)
                && N <= 16
                && std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("vaes")
            {
                return Self::Vaes512 {
                    round_keys_t,
                    sigma_deltas,
                    sigma_public_s,
                    rk0_xor_sigma_delta,
                };
            }
            return Self::AesNi {
                round_keys_t,
                sigma_deltas,
                sigma_public_s,
                rk0_xor_sigma_delta,
            };
        }

        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("neon")
        {
            // SAFETY: CPU support for `aes` and `neon` was just verified above.
            let per_lane = std::array::from_fn::<_, N, _>(|l| unsafe {
                crate::aarch64::expand_aes128_key(&configs[l].aes128_key)
            });
            let round_keys_t = std::array::from_fn(|r| std::array::from_fn(|l| per_lane[l][r]));
            let sigma_deltas = std::array::from_fn(|l| unsafe {
                crate::aarch64::sigma(Label::from(configs[l].delta).0)
            });
            let sigma_public_s = std::array::from_fn(|l| unsafe {
                crate::aarch64::sigma(Label::from(configs[l].public_s).0)
            });
            let rk0_xor_sigma_delta = std::array::from_fn(|l| unsafe {
                crate::aarch64::xor128(round_keys_t[0][l], sigma_deltas[l])
            });
            return Self::Aarch64Aes {
                round_keys_t,
                sigma_deltas,
                sigma_public_s,
                rk0_xor_sigma_delta,
            };
        }

        Self::scalar(configs)
    }

    fn scalar(configs: &[GarblingInstanceConfig<'_>; N]) -> Self {
        let round_keys = std::array::from_fn(|l| scalar::expand_aes128_key(&configs[l].aes128_key));
        Self::Scalar(round_keys)
    }
}

/// Returns the preferred lockstep garbling width `N` for the current host CPU.
///
/// Selects the conservative default width that best matches modern host vector register files,
/// cache lines, and hardware AES throughput:
/// - `aarch64` with `aes` + `neon` (64 B per 4-lane wire; saturates ARMv8 crypto pipes at
///   8 interleaved AES chains without spilling L2): `4`
/// - `x86_64` with `aes` + `sse2` (including `avx512f` + `vaes` conservatively until measured
///   on real AVX-512 silicon; `LockstepGarbler<8>` remains available for explicit opt-in): `4`
/// - Portable scalar fallback (no hardware AES): `2`
pub fn preferred_lockstep_width() -> usize {
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("neon")
    {
        return 4;
    }

    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("sse2") {
        return 4;
    }

    2
}

/// Lockstep garbler executing `N` independent sessions (`N = 2`, `N = 4`, or `N = 8`) in tandem.
///
/// Uses an interleaved `Vec<[Label; N]>` working space so all `N` lanes for a given wire
/// reside contiguously in memory, eliminating L1/L2 set-aliasing across sessions.
pub struct LockstepGarbler<const N: usize> {
    gate_ctr: u64,
    and_ctr: u64,
    working_space: Vec<[Label; N]>,
    deltas: [Inner; N],
    public_s: [Inner; N],
    backend: LockstepAesBackend<N>,
}

impl<const N: usize> fmt::Debug for LockstepGarbler<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LockstepGarbler(<redacted>)")
    }
}

impl<const N: usize> LockstepGarbler<N> {
    /// Creates a new lockstep garbler for `N` independent sessions sharing one circuit layout.
    ///
    /// Automatically detects hardware AES support at runtime and falls back to the portable
    /// scalar AES-128 implementation when unavailable.
    ///
    /// # Panics
    ///
    /// Panics if `N == 0` or if the `N` configurations do not share an identical `scratch_space`.
    pub fn new(configs: &[GarblingInstanceConfig<'_>; N]) -> Self {
        let backend = LockstepAesBackend::detect(configs);
        Self::with_backend(configs, backend)
    }

    /// Creates a lockstep garbler forced onto the portable scalar backend for testing.
    #[cfg(test)]
    pub(crate) fn new_scalar(configs: &[GarblingInstanceConfig<'_>; N]) -> Self {
        let backend = LockstepAesBackend::scalar(configs);
        Self::with_backend(configs, backend)
    }

    fn with_backend(
        configs: &[GarblingInstanceConfig<'_>; N],
        backend: LockstepAesBackend<N>,
    ) -> Self {
        assert!(N > 0, "lockstep lane count N must be non-zero");

        let scratch_space = configs[0].scratch_space;
        for (lane, cfg) in configs.iter().enumerate() {
            assert_eq!(
                cfg.scratch_space, scratch_space,
                "lane {lane} scratch_space {} does not match lane 0 scratch_space {scratch_space}",
                cfg.scratch_space
            );
        }

        let mut working_space = vec![[Label::default(); N]; scratch_space as usize];

        for (lane, cfg) in configs.iter().enumerate() {
            // Wire 0 is constant false, wire 1 is constant true (stored as false_label = true_label XOR delta).
            working_space[0][lane] = Label::from(cfg.constant_zero_label);
            working_space[1][lane] = Label::from(xor_bytes(cfg.constant_one_label, cfg.delta));
            for (label, wire_idx) in cfg.primary_input_false_labels.iter().zip(2..) {
                working_space[wire_idx][lane] = Label::from(*label);
            }
        }

        let deltas = std::array::from_fn(|l| Label::from(configs[l].delta).0);
        let public_s = std::array::from_fn(|l| Label::from(configs[l].public_s).0);

        Self {
            gate_ctr: 0,
            and_ctr: 0,
            working_space,
            deltas,
            public_s,
            backend,
        }
    }

    /// Garbles a Structure-of-Arrays (SoA) gate block across all `N` lanes in lockstep.
    ///
    /// Bit `i` of `types` (`(types[i / 8] >> (i % 8)) & 1`) selects `0 = XOR`, `1 = AND`.
    /// Appends `and_count * 16` ciphertext bytes to each lane's buffer `ct_outs[lane]` and
    /// returns `and_count`.
    ///
    /// On error, the instance state (`gate_ctr`, `and_ctr`, wire labels) and all `ct_outs`
    /// buffers are completely untouched.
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
        ct_outs: &mut [Vec<u8>; N],
    ) -> Result<usize, BlockExecError> {
        let and_count = validate_soa_block(in1, in2, out, types, self.working_space.len(), None)?;
        let ws_len = self.working_space.len();
        // SAFETY: `validate_soa_block` proved all wire addresses `< ws_len` and exact `and_count`.
        unsafe {
            self.garble_soa_block_unchecked(in1, in2, out, types, and_count, ws_len, ct_outs);
        }
        Ok(and_count)
    }

    /// Garbles a pre-validated Structure-of-Arrays (SoA) gate block across all `N` lanes
    /// using a SIMD-vectorized up-front address max check and zero per-gate bounds checks
    /// inside the hot loop.
    ///
    /// On error, the instance state (`gate_ctr`, `and_ctr`, wire labels) and all `ct_outs`
    /// buffers are completely untouched.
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
        ct_outs: &mut [Vec<u8>; N],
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
            self.garble_soa_block_unchecked(in1, in2, out, types, and_count, scratch_len, ct_outs);
        }
        Ok(and_count)
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn garble_soa_block_unchecked(
        &mut self,
        in1: &[u32],
        in2: &[u32],
        out: &[u32],
        types: &[u8],
        and_count: usize,
        scratch_len: usize,
        ct_outs: &mut [Vec<u8>; N],
    ) {
        let added_bytes = and_count
            .checked_mul(16)
            .expect("ciphertext byte length overflow");

        let start_lens: [usize; N] = std::array::from_fn(|l| ct_outs[l].len());
        for buf in ct_outs.iter_mut() {
            buf.reserve(added_bytes);
        }
        let mut ct_slots: [&mut [[MaybeUninit<u8>; 16]]; N] = ct_outs.each_mut().map(|buf| {
            buf.spare_capacity_mut()[..added_bytes]
                .as_chunks_mut::<16>()
                .0
        });
        let ws = &mut self.working_space[..scratch_len];

        match &self.backend {
            #[cfg(target_arch = "x86_64")]
            LockstepAesBackend::Vaes512 {
                round_keys_t,
                sigma_deltas,
                sigma_public_s,
                rk0_xor_sigma_delta,
            } => {
                // SAFETY: `LockstepAesBackend::Vaes512` proves `avx512f` + `vaes` + `aes` + `sse2`
                // CPU support and `N % 4 == 0`, and caller proved all bounds.
                unsafe {
                    garble_soa_block_lockstep_vaes512::<N>(
                        ws,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        round_keys_t,
                        sigma_deltas,
                        sigma_public_s,
                        rk0_xor_sigma_delta,
                        in1,
                        in2,
                        out,
                        types,
                        &mut ct_slots,
                    );
                }
            }
            #[cfg(target_arch = "x86_64")]
            LockstepAesBackend::AesNi {
                round_keys_t,
                sigma_deltas,
                sigma_public_s,
                rk0_xor_sigma_delta,
            } => {
                // SAFETY: `LockstepAesBackend::AesNi` proves `aes` + `sse2` CPU support, and
                // caller proved all wire addresses, `types` bytes, and `ct_slots` are in bounds.
                unsafe {
                    garble_soa_block_lockstep_aesni::<N>(
                        ws,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        round_keys_t,
                        sigma_deltas,
                        sigma_public_s,
                        rk0_xor_sigma_delta,
                        in1,
                        in2,
                        out,
                        types,
                        &mut ct_slots,
                    );
                }
            }
            #[cfg(target_arch = "aarch64")]
            LockstepAesBackend::Aarch64Aes {
                round_keys_t,
                sigma_deltas,
                sigma_public_s,
                rk0_xor_sigma_delta,
            } => {
                // SAFETY: `LockstepAesBackend::Aarch64Aes` proves `aes` + `neon` CPU support,
                // and caller proved all wire addresses, `types` bytes, and `ct_slots` are in bounds.
                unsafe {
                    garble_soa_block_lockstep_aarch64::<N>(
                        ws,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        round_keys_t,
                        sigma_deltas,
                        sigma_public_s,
                        rk0_xor_sigma_delta,
                        in1,
                        in2,
                        out,
                        types,
                        &mut ct_slots,
                    );
                }
            }
            LockstepAesBackend::Scalar(round_keys) => {
                let deltas_bytes: [[u8; 16]; N] =
                    std::array::from_fn(|l| Label(self.deltas[l]).into());
                let public_s_bytes: [[u8; 16]; N] =
                    std::array::from_fn(|l| Label(self.public_s[l]).into());
                // SAFETY: caller proved all wire addresses, `types` bytes, and `ct_slots` are in bounds.
                unsafe {
                    garble_soa_block_lockstep_scalar::<N>(
                        ws,
                        &mut self.gate_ctr,
                        &mut self.and_ctr,
                        &deltas_bytes,
                        round_keys,
                        &public_s_bytes,
                        in1,
                        in2,
                        out,
                        types,
                        &mut ct_slots,
                    );
                }
            }
        }

        // SAFETY: The kernel initialized all `and_count` contiguous 16-byte slots in every lane.
        for (l, buf) in ct_outs.iter_mut().enumerate() {
            unsafe {
                buf.set_len(start_lens[l] + added_bytes);
            }
        }
    }

    /// Extracts selected wire labels for `lane` matching the cleartext `values`.
    ///
    /// # Panics
    ///
    /// Panics if `lane >= N`, any wire index exceeds `working_space`, or `values`/`labels`
    /// is shorter than `wires`.
    pub fn get_selected_labels(
        &self,
        lane: usize,
        wires: &[u64],
        values: &BitVec,
        labels: &mut [[u8; 16]],
    ) {
        let delta = Label(self.deltas[lane]);
        for (i, &wire_id) in wires.iter().enumerate() {
            let false_label = self.working_space[wire_id as usize][lane];
            let selected = if values[i] {
                xor_label(false_label, delta)
            } else {
                false_label
            };
            labels[i] = selected.into();
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
#[target_feature(enable = "vaes")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
#[allow(clippy::too_many_arguments)]
unsafe fn garble_soa_block_lockstep_vaes512<const N: usize>(
    working_space: &mut [[Label; N]],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    round_keys_t: &[[Inner; N]; 11],
    sigma_deltas: &[Inner; N],
    sigma_public_s: &[Inner; N],
    rk0_xor_sigma_delta: &[Inner; N],
    in1_slice: &[u32],
    in2_slice: &[u32],
    out_slice: &[u32],
    types: &[u8],
    ct_slots: &mut [&mut [[MaybeUninit<u8>; 16]]; N],
) {
    use std::arch::x86_64::{
        __m512i, _mm_storeu_si128, _mm512_aesenc_epi128, _mm512_aesenclast_epi128,
        _mm512_extracti32x4_epi32, _mm512_loadu_si512, _mm512_set_epi64, _mm512_set1_epi64,
        _mm512_storeu_si512, _mm512_xor_si512,
    };

    debug_assert!(N.is_multiple_of(4));
    let groups = N / 4;
    let mask_lo64 = _mm512_set_epi64(0, -1, 0, -1, 0, -1, 0, -1);

    let num_gates = in1_slice.len();
    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    macro_rules! step_gate {
        ($i:expr, $is_and:expr) => {{
            let in1_addr = unsafe { *in1_slice.get_unchecked($i) as usize };
            let in2_addr = unsafe { *in2_slice.get_unchecked($i) as usize };
            let out_addr = unsafe { *out_slice.get_unchecked($i) as usize };

            if $is_and {
                let in1_lanes = unsafe { *working_space.get_unchecked(in1_addr) };
                let sigma_tweak = _mm512_set1_epi64((base_g_ctr + $i as u64) as i64);

                let mut lin0_g: [__m512i; 4] = [sigma_tweak; 4];
                let mut s0_g: [__m512i; 4] = [sigma_tweak; 4];
                let mut s1_g: [__m512i; 4] = [sigma_tweak; 4];
                debug_assert!(groups <= 4);

                for g in 0..groups {
                    let off = g * 4;
                    unsafe {
                        let x0 = _mm512_loadu_si512(in1_lanes.as_ptr().add(off).cast());
                        let sp = _mm512_loadu_si512(sigma_public_s.as_ptr().add(off).cast());
                        let rk0 = _mm512_loadu_si512(round_keys_t[0].as_ptr().add(off).cast());
                        let rk0_d =
                            _mm512_loadu_si512(rk0_xor_sigma_delta.as_ptr().add(off).cast());
                        let l0 = _mm512_xor_si512(
                            crate::x86_64::sigma_512(x0, mask_lo64),
                            _mm512_xor_si512(sp, sigma_tweak),
                        );
                        lin0_g[g] = l0;
                        s0_g[g] = _mm512_xor_si512(l0, rk0);
                        s1_g[g] = _mm512_xor_si512(l0, rk0_d);
                    }
                }

                for rks in &round_keys_t[1..10] {
                    for g in 0..groups {
                        let off = g * 4;
                        let rk = unsafe { _mm512_loadu_si512(rks.as_ptr().add(off).cast()) };
                        s0_g[g] = _mm512_aesenc_epi128(s0_g[g], rk);
                        s1_g[g] = _mm512_aesenc_epi128(s1_g[g], rk);
                    }
                }

                for g in 0..groups {
                    let off = g * 4;
                    let rk10 =
                        unsafe { _mm512_loadu_si512(round_keys_t[10].as_ptr().add(off).cast()) };
                    s0_g[g] = _mm512_aesenclast_epi128(s0_g[g], rk10);
                    s1_g[g] = _mm512_aesenclast_epi128(s1_g[g], rk10);
                }

                let in2_lanes = unsafe { *working_space.get_unchecked(in2_addr) };
                let out_slot = unsafe { working_space.get_unchecked_mut(out_addr) };
                for g in 0..groups {
                    let off = g * 4;
                    unsafe {
                        let h0 = _mm512_xor_si512(s0_g[g], lin0_g[g]);
                        _mm512_storeu_si512(out_slot.as_mut_ptr().add(off).cast(), h0);
                    }
                }
                for g in 0..groups {
                    let off = g * 4;
                    unsafe {
                        let in2_v = _mm512_loadu_si512(in2_lanes.as_ptr().add(off).cast());
                        let sd = _mm512_loadu_si512(sigma_deltas.as_ptr().add(off).cast());
                        let ct = _mm512_xor_si512(
                            _mm512_xor_si512(s0_g[g], s1_g[g]),
                            _mm512_xor_si512(in2_v, sd),
                        );
                        let c0 = _mm512_extracti32x4_epi32(ct, 0);
                        let c1 = _mm512_extracti32x4_epi32(ct, 1);
                        let c2 = _mm512_extracti32x4_epi32(ct, 2);
                        let c3 = _mm512_extracti32x4_epi32(ct, 3);
                        for (sub, c) in [c0, c1, c2, c3].into_iter().enumerate() {
                            let slot = ct_slots[off + sub].get_unchecked_mut(ct_idx);
                            _mm_storeu_si128(slot.as_mut_ptr().cast(), c);
                        }
                    }
                }
                ct_idx += 1;
            } else {
                let in1_lanes = unsafe { *working_space.get_unchecked(in1_addr) };
                let in2_lanes = unsafe { *working_space.get_unchecked(in2_addr) };
                let out_slot = unsafe { working_space.get_unchecked_mut(out_addr) };
                for g in 0..groups {
                    let off = g * 4;
                    unsafe {
                        let a = _mm512_loadu_si512(in1_lanes.as_ptr().add(off).cast());
                        let b = _mm512_loadu_si512(in2_lanes.as_ptr().add(off).cast());
                        _mm512_storeu_si512(
                            out_slot.as_mut_ptr().add(off).cast(),
                            _mm512_xor_si512(a, b),
                        );
                    }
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

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
#[allow(clippy::too_many_arguments)]
unsafe fn garble_soa_block_lockstep_aesni<const N: usize>(
    working_space: &mut [[Label; N]],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    round_keys_t: &[[Inner; N]; 11],
    sigma_deltas: &[Inner; N],
    sigma_public_s: &[Inner; N],
    rk0_xor_sigma_delta: &[Inner; N],
    in1_slice: &[u32],
    in2_slice: &[u32],
    out_slice: &[u32],
    types: &[u8],
    ct_slots: &mut [&mut [[MaybeUninit<u8>; 16]]; N],
) {
    use std::arch::x86_64::{_mm_storeu_si128, _mm_xor_si128};

    let num_gates = in1_slice.len();
    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    macro_rules! step_gate {
        ($i:expr, $is_and:expr) => {{
            let in1_addr = unsafe { *in1_slice.get_unchecked($i) as usize };
            let in2_addr = unsafe { *in2_slice.get_unchecked($i) as usize };
            let out_addr = unsafe { *out_slice.get_unchecked($i) as usize };
            let in1_lanes = unsafe { *working_space.get_unchecked(in1_addr) };

            if $is_and {
                let sigma_tweak =
                    unsafe { crate::x86_64::sigma_index_to_tweak(base_g_ctr + $i as u64) };
                if N > 4 && N.is_multiple_of(4) {
                    let mut out_lanes = [Label::default(); N];
                    let in2_lanes = unsafe { *working_space.get_unchecked(in2_addr) };
                    let mut g = 0usize;
                    while g < N {
                        let mut lin0 = [sigma_tweak; 4];
                        for k in 0..4 {
                            let l = g + k;
                            let sigma_in1 = unsafe { crate::x86_64::sigma(in1_lanes[l].0) };
                            lin0[k] = _mm_xor_si128(
                                sigma_in1,
                                _mm_xor_si128(sigma_public_s[l], sigma_tweak),
                            );
                        }
                        let (enc0, enc1) = unsafe {
                            crate::x86_64::aes_encrypt_lockstep_garble_4slice(
                                lin0,
                                round_keys_t,
                                rk0_xor_sigma_delta,
                                g,
                            )
                        };
                        for k in 0..4 {
                            let l = g + k;
                            let h0 = _mm_xor_si128(enc0[k], lin0[k]);
                            let ct = _mm_xor_si128(
                                _mm_xor_si128(enc0[k], enc1[k]),
                                _mm_xor_si128(in2_lanes[l].0, sigma_deltas[l]),
                            );
                            out_lanes[l] = Label(h0);
                            unsafe {
                                let slot = ct_slots[l].get_unchecked_mut(ct_idx);
                                _mm_storeu_si128(slot.as_mut_ptr().cast(), ct);
                            }
                        }
                        g += 4;
                    }
                    unsafe {
                        *working_space.get_unchecked_mut(out_addr) = out_lanes;
                    }
                } else {
                    let mut lin0 = [sigma_tweak; N];
                    for l in 0..N {
                        let sigma_in1 = unsafe { crate::x86_64::sigma(in1_lanes[l].0) };
                        lin0[l] =
                            _mm_xor_si128(sigma_in1, _mm_xor_si128(sigma_public_s[l], sigma_tweak));
                    }
                    let (enc0, enc1) = unsafe {
                        crate::x86_64::aes_encrypt_lockstep_garble(
                            lin0,
                            round_keys_t,
                            rk0_xor_sigma_delta,
                        )
                    };
                    let mut out_lanes = [Label::default(); N];
                    for l in 0..N {
                        out_lanes[l] = Label(_mm_xor_si128(enc0[l], lin0[l]));
                    }
                    let in2_lanes = unsafe { *working_space.get_unchecked(in2_addr) };
                    unsafe {
                        *working_space.get_unchecked_mut(out_addr) = out_lanes;
                    }
                    for l in 0..N {
                        let ct = _mm_xor_si128(
                            _mm_xor_si128(enc0[l], enc1[l]),
                            _mm_xor_si128(in2_lanes[l].0, sigma_deltas[l]),
                        );
                        unsafe {
                            let slot = ct_slots[l].get_unchecked_mut(ct_idx);
                            _mm_storeu_si128(slot.as_mut_ptr().cast(), ct);
                        }
                    }
                }
                ct_idx += 1;
            } else {
                let in2_lanes = unsafe { *working_space.get_unchecked(in2_addr) };
                let mut out_lanes = [Label::default(); N];
                for l in 0..N {
                    out_lanes[l] = Label(_mm_xor_si128(in1_lanes[l].0, in2_lanes[l].0));
                }
                unsafe {
                    *working_space.get_unchecked_mut(out_addr) = out_lanes;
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
#[allow(clippy::too_many_arguments)]
unsafe fn garble_soa_block_lockstep_aarch64<const N: usize>(
    working_space: &mut [[Label; N]],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    round_keys_t: &[[Inner; N]; 11],
    sigma_deltas: &[Inner; N],
    sigma_public_s: &[Inner; N],
    rk0_xor_sigma_delta: &[Inner; N],
    in1_slice: &[u32],
    in2_slice: &[u32],
    out_slice: &[u32],
    types: &[u8],
    ct_slots: &mut [&mut [[MaybeUninit<u8>; 16]]; N],
) {
    use std::arch::aarch64::{veorq_u8, vst1q_u8};

    let num_gates = in1_slice.len();
    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    macro_rules! step_gate {
        ($i:expr, $is_and:expr) => {{
            let in1_addr = unsafe { *in1_slice.get_unchecked($i) as usize };
            let in2_addr = unsafe { *in2_slice.get_unchecked($i) as usize };
            let out_addr = unsafe { *out_slice.get_unchecked($i) as usize };
            let in1_lanes = unsafe { *working_space.get_unchecked(in1_addr) };

            if $is_and {
                let sigma_tweak =
                    unsafe { crate::aarch64::sigma_index_to_tweak(base_g_ctr + $i as u64) };
                if N > 4 && N.is_multiple_of(4) {
                    let mut out_lanes = [Label::default(); N];
                    let in2_lanes = unsafe { *working_space.get_unchecked(in2_addr) };
                    let rk10 = &round_keys_t[10];
                    let mut g = 0usize;
                    while g < N {
                        let mut lin0 = [sigma_tweak; 4];
                        for k in 0..4 {
                            let l = g + k;
                            let sigma_in1 = unsafe { crate::aarch64::sigma(in1_lanes[l].0) };
                            lin0[k] = veorq_u8(sigma_in1, veorq_u8(sigma_public_s[l], sigma_tweak));
                        }
                        let (s0_r9, s1_r9) = unsafe {
                            crate::aarch64::aes_encrypt_lockstep_garble_4slice_r9(
                                lin0,
                                round_keys_t,
                                rk0_xor_sigma_delta,
                                g,
                            )
                        };
                        for k in 0..4 {
                            let l = g + k;
                            let h0 = veorq_u8(veorq_u8(s0_r9[k], rk10[l]), lin0[k]);
                            let ct = veorq_u8(
                                veorq_u8(s0_r9[k], s1_r9[k]),
                                veorq_u8(in2_lanes[l].0, sigma_deltas[l]),
                            );
                            out_lanes[l] = Label(h0);
                            unsafe {
                                let slot = ct_slots[l].get_unchecked_mut(ct_idx);
                                vst1q_u8(slot.as_mut_ptr().cast(), ct);
                            }
                        }
                        g += 4;
                    }
                    unsafe {
                        *working_space.get_unchecked_mut(out_addr) = out_lanes;
                    }
                } else {
                    let mut lin0 = [sigma_tweak; N];
                    for l in 0..N {
                        let sigma_in1 = unsafe { crate::aarch64::sigma(in1_lanes[l].0) };
                        lin0[l] = veorq_u8(sigma_in1, veorq_u8(sigma_public_s[l], sigma_tweak));
                    }
                    let (s0_r9, s1_r9) = unsafe {
                        crate::aarch64::aes_encrypt_lockstep_garble_r9(
                            lin0,
                            round_keys_t,
                            rk0_xor_sigma_delta,
                        )
                    };
                    let rk10 = &round_keys_t[10];
                    let mut out_lanes = [Label::default(); N];
                    for l in 0..N {
                        out_lanes[l] = Label(veorq_u8(veorq_u8(s0_r9[l], rk10[l]), lin0[l]));
                    }
                    let in2_lanes = unsafe { *working_space.get_unchecked(in2_addr) };
                    unsafe {
                        *working_space.get_unchecked_mut(out_addr) = out_lanes;
                    }
                    for l in 0..N {
                        let ct = veorq_u8(
                            veorq_u8(s0_r9[l], s1_r9[l]),
                            veorq_u8(in2_lanes[l].0, sigma_deltas[l]),
                        );
                        unsafe {
                            let slot = ct_slots[l].get_unchecked_mut(ct_idx);
                            vst1q_u8(slot.as_mut_ptr().cast(), ct);
                        }
                    }
                }
                ct_idx += 1;
            } else {
                let in2_lanes = unsafe { *working_space.get_unchecked(in2_addr) };
                let mut out_lanes = [Label::default(); N];
                for l in 0..N {
                    out_lanes[l] = Label(veorq_u8(in1_lanes[l].0, in2_lanes[l].0));
                }
                unsafe {
                    *working_space.get_unchecked_mut(out_addr) = out_lanes;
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

#[allow(clippy::too_many_arguments)]
unsafe fn garble_soa_block_lockstep_scalar<const N: usize>(
    working_space: &mut [[Label; N]],
    gate_ctr: &mut u64,
    and_ctr: &mut u64,
    deltas: &[[u8; 16]; N],
    round_keys: &[scalar::Aes128RoundKeys; N],
    public_s: &[[u8; 16]; N],
    in1_slice: &[u32],
    in2_slice: &[u32],
    out_slice: &[u32],
    types: &[u8],
    ct_slots: &mut [&mut [[MaybeUninit<u8>; 16]]; N],
) {
    let num_gates = in1_slice.len();
    let base_g_ctr = *gate_ctr;
    let mut ct_idx = 0usize;

    for i in 0..num_gates {
        let in1_addr = unsafe { *in1_slice.get_unchecked(i) as usize };
        let in2_addr = unsafe { *in2_slice.get_unchecked(i) as usize };
        let out_addr = unsafe { *out_slice.get_unchecked(i) as usize };
        let in1_lanes = unsafe { *working_space.get_unchecked(in1_addr) };
        let in2_lanes = unsafe { *working_space.get_unchecked(in2_addr) };
        let is_and = unsafe { ((*types.get_unchecked(i >> 3) >> (i & 7)) & 1) != 0 };

        if is_and {
            let t = scalar::index_to_tweak(base_g_ctr + i as u64);
            let mut out_lanes = [Label::default(); N];
            for l in 0..N {
                let x0: [u8; 16] = in1_lanes[l].into();
                let x1 = xor_bytes(x0, deltas[l]);
                let in2_bytes: [u8; 16] = in2_lanes[l].into();
                let (h0, h1) =
                    scalar::ccrnd_pair_with_round_keys(x0, x1, t, &round_keys[l], public_s[l]);
                let ct = xor_bytes(xor_bytes(h0, h1), in2_bytes);
                out_lanes[l] = Label::from(h0);
                unsafe {
                    let slot = ct_slots[l].get_unchecked_mut(ct_idx);
                    std::ptr::copy_nonoverlapping(ct.as_ptr(), slot.as_mut_ptr().cast(), 16);
                }
            }
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = out_lanes;
            }
            ct_idx += 1;
        } else {
            let mut out_lanes = [Label::default(); N];
            for l in 0..N {
                out_lanes[l] = xor_label(in1_lanes[l], in2_lanes[l]);
            }
            unsafe {
                *working_space.get_unchecked_mut(out_addr) = out_lanes;
            }
        }
    }

    *gate_ctr = base_g_ctr + num_gates as u64;
    *and_ctr += ct_idx as u64;
}

#[cfg(test)]
mod tests {
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::{Rng, SeedableRng};

    use super::*;
    use crate::eval::EvaluationInstanceImpl;
    use crate::exec::CleartextExecutionInstance;
    use crate::garb::GarblingInstanceImpl;
    use crate::traits::{
        EvaluationInstance, EvaluationInstanceConfig, ExecutionInstance, ExecutionInstanceConfig,
        GarblingInstance,
    };
    use crate::types::expand_seed;

    struct OwnedSessionParams {
        delta: [u8; 16],
        aes128_key: [u8; 16],
        public_s: [u8; 16],
        constant_zero_label: [u8; 16],
        constant_one_label: [u8; 16],
        primary_input_false_labels: Vec<[u8; 16]>,
    }

    impl OwnedSessionParams {
        fn deterministic(seed_tag: u8, num_inputs: usize) -> Self {
            let mut seed = [0u8; 32];
            seed[0] = seed_tag;
            seed[31] = seed_tag.wrapping_mul(37);
            let (labels, delta) = expand_seed(seed, num_inputs as u32);

            let mut rng = ChaCha20Rng::from_seed([seed_tag.wrapping_add(0x55); 32]);
            let mut aes128_key = [0u8; 16];
            let mut public_s = [0u8; 16];
            let mut constant_zero_label = [0u8; 16];
            let mut constant_one_label = [0u8; 16];
            rng.fill_bytes(&mut aes128_key);
            rng.fill_bytes(&mut public_s);
            rng.fill_bytes(&mut constant_zero_label);
            rng.fill_bytes(&mut constant_one_label);

            Self {
                delta: delta.into(),
                aes128_key,
                public_s,
                constant_zero_label,
                constant_one_label,
                primary_input_false_labels: labels.into_iter().map(Into::into).collect(),
            }
        }

        fn as_config(&self, scratch_space: u32) -> GarblingInstanceConfig<'_> {
            GarblingInstanceConfig {
                scratch_space,
                delta: self.delta,
                primary_input_false_labels: &self.primary_input_false_labels,
                aes128_key: self.aes128_key,
                public_s: self.public_s,
                constant_zero_label: self.constant_zero_label,
                constant_one_label: self.constant_one_label,
            }
        }
    }

    struct SoaTestCircuit {
        in1: Vec<u32>,
        in2: Vec<u32>,
        out: Vec<u32>,
        types: Vec<u8>,
        outputs: Vec<u64>,
    }

    fn build_soa_circuit(
        scratch_space: u32,
        num_inputs: usize,
        num_gates: usize,
        seed: u64,
    ) -> SoaTestCircuit {
        let mut rng_seed = [0u8; 32];
        rng_seed[0..8].copy_from_slice(&seed.to_le_bytes());
        let mut rng = ChaCha20Rng::from_seed(rng_seed);

        let first_scratch = (2 + num_inputs) as u32;
        assert!(scratch_space > first_scratch + 16);

        let mut in1 = Vec::with_capacity(num_gates);
        let mut in2 = Vec::with_capacity(num_gates);
        let mut out = Vec::with_capacity(num_gates);
        let mut types = vec![0u8; num_gates.div_ceil(8)];
        let mut live_limit = first_scratch;

        for i in 0..num_gates {
            let mut r = [0u8; 16];
            rng.fill_bytes(&mut r);
            let r0 = u32::from_le_bytes(r[0..4].try_into().unwrap());
            let r1 = u32::from_le_bytes(r[4..8].try_into().unwrap());
            let r2 = u32::from_le_bytes(r[8..12].try_into().unwrap());

            let a = r0 % live_limit;
            let b = if i % 13 == 0 { a } else { r1 % live_limit };
            let c = if live_limit < scratch_space {
                let slot = live_limit;
                live_limit += 1;
                slot
            } else if i % 11 == 0 && a >= first_scratch {
                a
            } else if i % 17 == 0 && b >= first_scratch {
                b
            } else {
                first_scratch + (r2 % (scratch_space - first_scratch))
            };

            // Include pure-XOR 64-gate word (0..64), pure-AND 64-gate word (64..128), and mixed tail.
            let is_and = if i < 64 {
                false
            } else if i < 128 {
                true
            } else {
                (r[12] & 1) == 1
            };
            if is_and {
                types[i / 8] |= 1 << (i % 8);
            }
            in1.push(a);
            in2.push(b);
            out.push(c);
        }

        let outputs: Vec<u64> = (first_scratch..live_limit).map(u64::from).collect();
        SoaTestCircuit {
            in1,
            in2,
            out,
            types,
            outputs,
        }
    }

    fn slice_types(types: &[u8], start: usize, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len.div_ceil(8)];
        for j in 0..len {
            let i = start + j;
            if ((types[i / 8] >> (i % 8)) & 1) != 0 {
                out[j / 8] |= 1 << (j % 8);
            }
        }
        out
    }

    fn count_bits(types: &[u8], len: usize) -> usize {
        (0..len)
            .filter(|&i| ((types[i / 8] >> (i % 8)) & 1) != 0)
            .count()
    }

    fn verify_lockstep_parity<const N: usize>() {
        let scratch_space = 136u32;
        let num_inputs = 20usize;
        let num_gates = 309usize;
        let SoaTestCircuit {
            in1,
            in2,
            out,
            types,
            outputs,
        } = build_soa_circuit(scratch_space, num_inputs, num_gates, 0xC0DE_0000 + N as u64);

        let params: [OwnedSessionParams; N] =
            std::array::from_fn(|l| OwnedSessionParams::deterministic((l + 1) as u8, num_inputs));
        let configs: [GarblingInstanceConfig<'_>; N] =
            std::array::from_fn(|l| params[l].as_config(scratch_space));

        // Independent single-session references (both validated and scalar).
        let mut ref_hw_cts: [Vec<u8>; N] = std::array::from_fn(|_| Vec::new());
        let mut ref_hw_insts: [GarblingInstanceImpl; N] =
            std::array::from_fn(|l| GarblingInstanceImpl::new(configs[l]));
        let mut ref_sc_cts: [Vec<u8>; N] = std::array::from_fn(|_| Vec::new());
        let mut ref_sc_insts: [GarblingInstanceImpl; N] =
            std::array::from_fn(|l| GarblingInstanceImpl::new_scalar(configs[l]));

        let mut expected_and_count = 0usize;
        for l in 0..N {
            let n_hw = ref_hw_insts[l]
                .garble_soa_block(&in1, &in2, &out, &types, &mut ref_hw_cts[l])
                .expect("ref hw soa");
            let n_sc = ref_sc_insts[l]
                .garble_soa_block(&in1, &in2, &out, &types, &mut ref_sc_cts[l])
                .expect("ref sc soa");
            assert_eq!(n_hw, n_sc);
            assert_eq!(ref_hw_cts[l], ref_sc_cts[l]);
            expected_and_count = n_hw;
        }

        // Split across 3 uneven blocks (including non-byte-aligned splits and an unaligned pre-populated prefix).
        let splits = [(0, 137), (137, 233), (233, num_gates)];
        let prefix = [0xDEu8, 0xAD, 0xBE];

        let mut lock_hw = LockstepGarbler::<N>::new(&configs);
        let mut lock_hw_cts: [Vec<u8>; N] = std::array::from_fn(|_| prefix.to_vec());
        let mut lock_pre = LockstepGarbler::<N>::new(&configs);
        let mut lock_pre_cts: [Vec<u8>; N] = std::array::from_fn(|_| prefix.to_vec());
        let mut lock_sc = LockstepGarbler::<N>::new_scalar(&configs);
        let mut lock_sc_cts: [Vec<u8>; N] = std::array::from_fn(|_| Vec::new());

        let mut hw_total_ands = 0usize;
        let mut pre_total_ands = 0usize;
        let mut sc_total_ands = 0usize;
        for &(start, end) in &splits {
            let len = end - start;
            let mut chunk_types = slice_types(&types, start, len);
            let chunk_ands = count_bits(&chunk_types, len);
            // Set dirty trailing padding bits in the final byte to verify they are ignored.
            if !len.is_multiple_of(8) {
                let last = chunk_types.last_mut().unwrap();
                *last |= !((1u8 << (len % 8)) - 1);
            }
            hw_total_ands += lock_hw
                .garble_soa_block(
                    &in1[start..end],
                    &in2[start..end],
                    &out[start..end],
                    &chunk_types,
                    &mut lock_hw_cts,
                )
                .expect("lockstep hw block");
            pre_total_ands += lock_pre
                .garble_soa_block_prevalidated(
                    &in1[start..end],
                    &in2[start..end],
                    &out[start..end],
                    &chunk_types,
                    chunk_ands,
                    scratch_space,
                    &mut lock_pre_cts,
                )
                .expect("lockstep prevalidated block");
            sc_total_ands += lock_sc
                .garble_soa_block_prevalidated(
                    &in1[start..end],
                    &in2[start..end],
                    &out[start..end],
                    &chunk_types,
                    chunk_ands,
                    scratch_space,
                    &mut lock_sc_cts,
                )
                .expect("lockstep scalar prevalidated block");
        }

        assert_eq!(hw_total_ands, expected_and_count);
        assert_eq!(pre_total_ands, expected_and_count);
        assert_eq!(sc_total_ands, expected_and_count);

        // Verify bit-exact ciphertext parity across all lanes and backends.
        for l in 0..N {
            assert_eq!(&lock_hw_cts[l][..prefix.len()], &prefix);
            assert_eq!(
                &lock_hw_cts[l][prefix.len()..],
                ref_hw_cts[l].as_slice(),
                "lane {l} hw lockstep ciphertexts mismatch"
            );
            assert_eq!(
                lock_pre_cts[l], lock_hw_cts[l],
                "lane {l} prevalidated lockstep ciphertexts mismatch"
            );
            assert_eq!(
                lock_sc_cts[l], ref_sc_cts[l],
                "lane {l} scalar lockstep ciphertexts mismatch"
            );
        }

        // Verify bit-exact output labels and full evaluator round-trip on every lane.
        let mut input_bits = BitVec::with_capacity(num_inputs);
        for bit_i in 0..num_inputs {
            input_bits.push((bit_i * 7 + 3) % 3 == 0);
        }

        let mut exec = CleartextExecutionInstance::new(ExecutionInstanceConfig {
            scratch_space,
            input_values: &input_bits,
        });
        for i in 0..num_gates {
            if ((types[i / 8] >> (i % 8)) & 1) != 0 {
                exec.feed_and_gate(in1[i] as usize, in2[i] as usize, out[i] as usize);
            } else {
                exec.feed_xor_gate(in1[i] as usize, in2[i] as usize, out[i] as usize);
            }
        }
        let mut expected_vals = vec![false; outputs.len()];
        exec.get_values(&outputs, &mut expected_vals);
        let mut expected_vals_bv = BitVec::with_capacity(outputs.len());
        for &v in &expected_vals {
            expected_vals_bv.push(v);
        }

        for l in 0..N {
            let mut ref_labels = vec![[0u8; 16]; outputs.len()];
            let mut lock_hw_labels = vec![[0u8; 16]; outputs.len()];
            let mut lock_pre_labels = vec![[0u8; 16]; outputs.len()];
            let mut lock_sc_labels = vec![[0u8; 16]; outputs.len()];

            ref_hw_insts[l].get_selected_labels(&outputs, &expected_vals_bv, &mut ref_labels);
            lock_hw.get_selected_labels(l, &outputs, &expected_vals_bv, &mut lock_hw_labels);
            lock_pre.get_selected_labels(l, &outputs, &expected_vals_bv, &mut lock_pre_labels);
            lock_sc.get_selected_labels(l, &outputs, &expected_vals_bv, &mut lock_sc_labels);

            assert_eq!(lock_hw_labels, ref_labels, "lane {l} hw labels mismatch");
            assert_eq!(
                lock_pre_labels, ref_labels,
                "lane {l} prevalidated labels mismatch"
            );
            assert_eq!(
                lock_sc_labels, ref_labels,
                "lane {l} scalar labels mismatch"
            );

            // Evaluate the lockstep-produced ciphertext slice directly (from unaligned offset `prefix.len()`).
            let selected_input_labels: Vec<[u8; 16]> = params[l]
                .primary_input_false_labels
                .iter()
                .zip(input_bits.iter())
                .map(|(&fl, bit)| {
                    if *bit {
                        xor_bytes(fl, params[l].delta)
                    } else {
                        fl
                    }
                })
                .collect();

            let mut eval = EvaluationInstanceImpl::new(EvaluationInstanceConfig {
                scratch_space,
                selected_primary_input_labels: &selected_input_labels,
                selected_primary_input_values: &input_bits,
                aes128_key: params[l].aes128_key,
                public_s: params[l].public_s,
                constant_zero_label: params[l].constant_zero_label,
                constant_one_label: params[l].constant_one_label,
            });
            let consumed = eval
                .eval_soa_block_prevalidated(
                    &in1,
                    &in2,
                    &out,
                    &types,
                    expected_and_count,
                    scratch_space,
                    &lock_hw_cts[l][prefix.len()..],
                )
                .expect("eval soa block prevalidated");
            assert_eq!(consumed, expected_and_count);

            let mut eval_vals = vec![false; outputs.len()];
            let mut eval_labels = vec![[0u8; 16]; outputs.len()];
            eval.get_values(&outputs, &mut eval_vals);
            eval.get_labels(&outputs, &mut eval_labels);

            assert_eq!(eval_vals, expected_vals, "lane {l} eval values mismatch");
            assert_eq!(eval_labels, ref_labels, "lane {l} eval labels mismatch");
        }
    }

    #[test]
    fn test_lockstep_n2_bit_exact_parity() {
        verify_lockstep_parity::<2>();
    }

    #[test]
    fn test_lockstep_n4_bit_exact_parity() {
        verify_lockstep_parity::<4>();
    }

    #[test]
    fn test_lockstep_n8_bit_exact_parity() {
        verify_lockstep_parity::<8>();
    }

    #[test]
    fn test_preferred_lockstep_width_valid() {
        let w = preferred_lockstep_width();
        assert!(matches!(w, 2 | 4 | 8), "unexpected preferred width {w}");
    }

    #[test]
    fn test_lockstep_cross_arch_kat() {
        // Fixed circuit & session parameters verified bit-for-bit across scalar, ARMv8 AES, and x86_64 AES-NI.
        let scratch_space = 8u32;
        let in1 = [2u32, 3, 4, 5, 6];
        let in2 = [3u32, 1, 5, 2, 4];
        let out = [4u32, 5, 6, 7, 7];
        let types = [0b0001_0101u8]; // gates 0, 2, 4 are AND; 1, 3 are XOR
        let outputs = [4u64, 5, 6, 7];
        let out_vals = BitVec::repeat(true, outputs.len());

        let params: [OwnedSessionParams; 4] =
            std::array::from_fn(|l| OwnedSessionParams::deterministic(0xA0 + l as u8, 2));
        let configs4: [GarblingInstanceConfig<'_>; 4] =
            std::array::from_fn(|l| params[l].as_config(scratch_space));

        let mut lock4_hw = LockstepGarbler::<4>::new(&configs4);
        let mut lock4_sc = LockstepGarbler::<4>::new_scalar(&configs4);
        let mut cts4_hw: [Vec<u8>; 4] = std::array::from_fn(|_| Vec::new());
        let mut cts4_sc: [Vec<u8>; 4] = std::array::from_fn(|_| Vec::new());

        assert_eq!(
            lock4_hw
                .garble_soa_block(&in1, &in2, &out, &types, &mut cts4_hw)
                .unwrap(),
            3
        );
        assert_eq!(
            lock4_sc
                .garble_soa_block(&in1, &in2, &out, &types, &mut cts4_sc)
                .unwrap(),
            3
        );

        let configs2 = [configs4[0], configs4[1]];
        let mut lock2_hw = LockstepGarbler::<2>::new(&configs2);
        let mut cts2_hw: [Vec<u8>; 2] = std::array::from_fn(|_| Vec::new());
        assert_eq!(
            lock2_hw
                .garble_soa_block(&in1, &in2, &out, &types, &mut cts2_hw)
                .unwrap(),
            3
        );

        let mut hasher_hw = blake3::Hasher::new();
        let mut hasher_sc = blake3::Hasher::new();
        for l in 0..4 {
            assert_eq!(cts4_hw[l], cts4_sc[l]);
            if l < 2 {
                assert_eq!(cts2_hw[l], cts4_hw[l]);
            }
            let mut lbl_hw = vec![[0u8; 16]; outputs.len()];
            let mut lbl_sc = vec![[0u8; 16]; outputs.len()];
            lock4_hw.get_selected_labels(l, &outputs, &out_vals, &mut lbl_hw);
            lock4_sc.get_selected_labels(l, &outputs, &out_vals, &mut lbl_sc);
            assert_eq!(lbl_hw, lbl_sc);

            // Also verify against independent single-session scalar reference.
            let mut single = GarblingInstanceImpl::new_scalar(configs4[l]);
            let mut single_cts = Vec::new();
            assert_eq!(
                single
                    .garble_soa_block(&in1, &in2, &out, &types, &mut single_cts)
                    .unwrap(),
                3
            );
            assert_eq!(cts4_hw[l], single_cts);
            let mut single_lbl = vec![[0u8; 16]; outputs.len()];
            single.get_selected_labels(&outputs, &out_vals, &mut single_lbl);
            assert_eq!(lbl_hw, single_lbl);

            hasher_hw.update(&cts4_hw[l]);
            for x in &lbl_hw {
                hasher_hw.update(x);
            }
            hasher_sc.update(&cts4_sc[l]);
            for x in &lbl_sc {
                hasher_sc.update(x);
            }
        }
        assert_eq!(hasher_hw.finalize(), hasher_sc.finalize());
    }

    #[test]
    fn test_lockstep_validation_errors_preserve_state_and_buffers() {
        let scratch_space = 6u32;
        let params: [OwnedSessionParams; 2] =
            std::array::from_fn(|l| OwnedSessionParams::deterministic(0x30 + l as u8, 2));
        let configs: [GarblingInstanceConfig<'_>; 2] =
            std::array::from_fn(|l| params[l].as_config(scratch_space));

        let mut lock = LockstepGarbler::<2>::new(&configs);
        let sentinel0 = vec![0xA5u8; 7];
        let sentinel1 = vec![0x5Au8; 11];
        let mut ct_outs = [sentinel0.clone(), sentinel1.clone()];

        // Mismatched SoA lengths (validated & prevalidated).
        assert_eq!(
            lock.garble_soa_block(&[2, 3], &[3], &[4, 5], &[0b11], &mut ct_outs),
            Err(BlockExecError::MismatchedSoaLengths {
                in1_len: 2,
                in2_len: 1,
                out_len: 2,
            })
        );
        assert_eq!(
            lock.garble_soa_block_prevalidated(&[2, 3], &[3], &[4, 5], &[0b11], 2, 6, &mut ct_outs),
            Err(BlockExecError::MismatchedSoaLengths {
                in1_len: 2,
                in2_len: 1,
                out_len: 2,
            })
        );
        assert_eq!(ct_outs[0], sentinel0);
        assert_eq!(ct_outs[1], sentinel1);

        // Types too short (validated & prevalidated).
        assert_eq!(
            lock.garble_soa_block(&[2], &[3], &[4], &[], &mut ct_outs),
            Err(BlockExecError::TypesTooShort {
                required: 1,
                actual: 0,
            })
        );
        assert_eq!(
            lock.garble_soa_block_prevalidated(&[2], &[3], &[4], &[], 1, 6, &mut ct_outs),
            Err(BlockExecError::TypesTooShort {
                required: 1,
                actual: 0,
            })
        );

        // scratch_space > working_space.len() on prevalidated path.
        assert_eq!(
            lock.garble_soa_block_prevalidated(&[2], &[3], &[4], &[0b1], 1, 7, &mut ct_outs),
            Err(BlockExecError::ScratchSpaceTooLarge {
                requested: 7,
                working_space_len: 6,
            })
        );
        assert_eq!(ct_outs[0], sentinel0);
        assert_eq!(ct_outs[1], sentinel1);

        // OOB addresses on in1, in2, out, and u32::MAX after a valid gate 0 (both validated and prevalidated).
        for (bad_in1, bad_in2, bad_out, expected_addr) in [
            ([2, 6], [3, 3], [4, 5], 6u32),
            ([2, 2], [3, 6], [4, 5], 6u32),
            ([2, 2], [3, 3], [4, 6], 6u32),
            ([2, u32::MAX], [3, 3], [4, 5], u32::MAX),
        ] {
            let expected = Err(BlockExecError::AddressOutOfBounds {
                gate_index: 1,
                address: expected_addr,
                working_space_len: 6,
            });
            assert_eq!(
                lock.garble_soa_block(&bad_in1, &bad_in2, &bad_out, &[0b11], &mut ct_outs),
                expected
            );
            assert_eq!(
                lock.garble_soa_block_prevalidated(
                    &bad_in1,
                    &bad_in2,
                    &bad_out,
                    &[0b11],
                    2,
                    6,
                    &mut ct_outs
                ),
                expected
            );
            assert_eq!(ct_outs[0], sentinel0);
            assert_eq!(ct_outs[1], sentinel1);
        }

        // State must still be identical to a fresh instance (gate_ctr == 0, wire 4 still default).
        let mut fresh = LockstepGarbler::<2>::new(&configs);
        let mut fresh_cts = [Vec::new(), Vec::new()];
        let mut after_cts = [Vec::new(), Vec::new()];
        assert_eq!(
            lock.garble_soa_block(&[2], &[3], &[4], &[0b1], &mut after_cts)
                .unwrap(),
            1
        );
        assert_eq!(
            fresh
                .garble_soa_block(&[2], &[3], &[4], &[0b1], &mut fresh_cts)
                .unwrap(),
            1
        );
        assert_eq!(after_cts, fresh_cts);
    }
}
