//! x86_64-specific intrinsics and AES implementation.
//!
//! This module contains architecture-specific low-level operations.

use std::arch::x86_64::*;
use std::mem::transmute;

mod expand;

use expand::aes128 as expand_aes128;

/// AES-128 round keys type.
pub type Aes128RoundKeys = expand::Aes128RoundKeys;

// Re-export the unified types
pub use crate::types::{Ciphertext, Label};

/// AES-128 key expansion using AES-NI instructions.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn expand_aes128_key(key: &[u8; 16]) -> Aes128RoundKeys {
    unsafe { expand_aes128::expand_key(key) }
}

/// Extract the point-and-permute bit (LSB) from a label.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `sse2` target feature.
/// - The `label` parameter contains initialized data (not uninitialized memory).
#[inline]
pub unsafe fn get_permute_bit(label: __m128i) -> bool {
    let bytes: [u8; 16] = unsafe { transmute(label) };
    (bytes[0] & 1) == 1
}

/// XOR two 128-bit values.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `sse2` target feature.
/// - The `a` and `b` parameters contain initialized data (not uninitialized memory).
#[inline]
pub unsafe fn xor128(a: __m128i, b: __m128i) -> __m128i {
    unsafe { _mm_xor_si128(a, b) }
}

/// Returns `base ^ (rhs if bit else 0)` without data-dependent branching.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `sse2` target feature.
#[inline]
#[target_feature(enable = "sse2")]
pub unsafe fn select_xor(base: __m128i, rhs: __m128i, bit: bool) -> __m128i {
    let mask = _mm_set1_epi64x(0i64.wrapping_sub(i64::from(bit)));
    _mm_xor_si128(base, _mm_and_si128(rhs, mask))
}

/// Convert gate index to tweak value.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `sse2` target feature.
#[inline]
#[target_feature(enable = "sse2")]
pub unsafe fn index_to_tweak(index: u64) -> __m128i {
    _mm_cvtsi64_si128(index as i64)
}

/// Evaluates `sigma(index_to_tweak(index))` directly as `index || index`.
///
/// Since `index_to_tweak(index) = index || 0`, `sigma(index || 0) = (index ^ 0) || index`.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `sse2` target feature.
#[inline]
#[target_feature(enable = "sse2")]
pub(crate) unsafe fn sigma_index_to_tweak(index: u64) -> __m128i {
    _mm_set1_epi64x(index as i64)
}

/// AES-128 encryption using caller-provided round keys.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` and `sse2` target features.
/// - The `block` parameter contains initialized data (not uninitialized memory).
/// - The `round_keys` are a valid AES-128 key schedule.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
pub unsafe fn aes_encrypt_with_round_keys(block: __m128i, round_keys: &Aes128RoundKeys) -> __m128i {
    // Initial whitening: XOR with first round key
    let mut state = _mm_xor_si128(block, round_keys[0]);

    // Rounds 1-9: Full rounds with MixColumns
    for &key in &round_keys[1..10] {
        state = _mm_aesenc_si128(state, key);
    }

    // Round 10: Final round without MixColumns
    state = _mm_aesenclast_si128(state, round_keys[10]);

    state
}

/// Interleaved 2-block AES-128 encryption using caller-provided round keys.
///
/// Interleaves all 10 AES-NI rounds of both blocks back-to-back to hide AES
/// pipeline latency.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` and `sse2` target features.
/// - `block0` and `block1` contain initialized data.
/// - `round_keys` is a valid AES-128 key schedule.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
pub unsafe fn aes_encrypt_pair_with_round_keys(
    block0: __m128i,
    block1: __m128i,
    round_keys: &Aes128RoundKeys,
) -> (__m128i, __m128i) {
    let rk0 = round_keys[0];
    let mut s0 = _mm_xor_si128(block0, rk0);
    let mut s1 = _mm_xor_si128(block1, rk0);

    for &rk in &round_keys[1..10] {
        s0 = _mm_aesenc_si128(s0, rk);
        s1 = _mm_aesenc_si128(s1, rk);
    }

    let rk10 = round_keys[10];
    s0 = _mm_aesenclast_si128(s0, rk10);
    s1 = _mm_aesenclast_si128(s1, rk10);

    (s0, s1)
}

/// Fully unrolled single-block AES-128 encryption using pre-loaded register round keys.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `aes` and `sse2` target features.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn aes_encrypt_single_unrolled(
    block: __m128i,
    rk0: __m128i,
    rk1: __m128i,
    rk2: __m128i,
    rk3: __m128i,
    rk4: __m128i,
    rk5: __m128i,
    rk6: __m128i,
    rk7: __m128i,
    rk8: __m128i,
    rk9: __m128i,
    rk10: __m128i,
) -> __m128i {
    let mut s = _mm_xor_si128(block, rk0);
    s = _mm_aesenc_si128(s, rk1);
    s = _mm_aesenc_si128(s, rk2);
    s = _mm_aesenc_si128(s, rk3);
    s = _mm_aesenc_si128(s, rk4);
    s = _mm_aesenc_si128(s, rk5);
    s = _mm_aesenc_si128(s, rk6);
    s = _mm_aesenc_si128(s, rk7);
    s = _mm_aesenc_si128(s, rk8);
    s = _mm_aesenc_si128(s, rk9);
    _mm_aesenclast_si128(s, rk10)
}

/// Interleaved 2-block AES-128 encryption for PFHG AND garbling.
///
/// Encrypts `(lin0, lin0 ^ sigma(delta))` with a shared `round_keys[1..10]` loop so LLVM
/// keeps both AES-NI chains interleaved round-by-round to hide AES pipeline latency.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `aes` and `sse2` target features.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
pub(crate) unsafe fn aes_encrypt_pair_garble(
    lin0: __m128i,
    sigma_delta: __m128i,
    round_keys: &Aes128RoundKeys,
) -> (__m128i, __m128i) {
    let rk0 = round_keys[0];
    let mut s0 = _mm_xor_si128(lin0, rk0);
    let mut s1 = _mm_xor_si128(_mm_xor_si128(lin0, sigma_delta), rk0);
    for &rk in &round_keys[1..10] {
        s0 = _mm_aesenc_si128(s0, rk);
        s1 = _mm_aesenc_si128(s1, rk);
    }
    let rk10 = round_keys[10];
    (
        _mm_aesenclast_si128(s0, rk10),
        _mm_aesenclast_si128(s1, rk10),
    )
}

/// Interleaved `2 * N`-block AES-128 encryption for lockstep PFHG AND garbling.
///
/// Expects round-major transposed round keys `round_keys_t[round][lane]` (one cache line per
/// round for `N = 4`) and precomputed `rk0_xor_sigma_delta[lane] = round_keys_t[0][lane] ^ sigma(delta[lane])`.
/// Keeps rounds `1..10` as a non-unrolled loop so LLVM does not hoist all `11 * N` round keys
/// into the 16-register XMM file (avoiding stack spills) and preserves round-by-round
/// interleaving across all `2 * N` chains.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `aes` and `sse2` target features.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
pub(crate) unsafe fn aes_encrypt_lockstep_garble<const N: usize>(
    lin0: [__m128i; N],
    round_keys_t: &[[__m128i; N]; 11],
    rk0_xor_sigma_delta: &[__m128i; N],
) -> ([__m128i; N], [__m128i; N]) {
    let rk_base = round_keys_t.as_ptr();
    let mut s0 = lin0;
    let mut s1 = lin0;
    let rk0 = unsafe { &*rk_base };
    for l in 0..N {
        s0[l] = _mm_xor_si128(lin0[l], rk0[l]);
        s1[l] = _mm_xor_si128(lin0[l], rk0_xor_sigma_delta[l]);
    }

    let mut r = std::hint::black_box(1usize);
    while r < 10 {
        let rks = unsafe { &*rk_base.add(r) };
        for l in 0..N {
            let rk = rks[l];
            s0[l] = _mm_aesenc_si128(s0[l], rk);
            s1[l] = _mm_aesenc_si128(s1[l], rk);
        }
        r += 1;
    }

    let rk10 = unsafe { &*rk_base.add(10) };
    for l in 0..N {
        let rk = rk10[l];
        s0[l] = _mm_aesenclast_si128(s0[l], rk);
        s1[l] = _mm_aesenclast_si128(s1[l], rk);
    }

    (s0, s1)
}

/// Interleaved 8-block (4-lane) AES-128 encryption for a 4-lane slice starting at `offset`
/// within an `N`-lane lockstep round-key table (`round_keys_t[round][lane]`).
///
/// Avoids copying round keys to the stack when `N > 4` (e.g. `N = 8`).
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` and `sse2` target features.
/// - `offset + 4 <= N`.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
pub(crate) unsafe fn aes_encrypt_lockstep_garble_4slice<const N: usize>(
    lin0: [__m128i; 4],
    round_keys_t: &[[__m128i; N]; 11],
    rk0_xor_sigma_delta: &[__m128i; N],
    offset: usize,
) -> ([__m128i; 4], [__m128i; 4]) {
    let rk_base = round_keys_t.as_ptr();
    let mut s0 = lin0;
    let mut s1 = lin0;
    let rk0 = unsafe { &*rk_base };
    for k in 0..4 {
        let l = offset + k;
        s0[k] = _mm_xor_si128(lin0[k], rk0[l]);
        s1[k] = _mm_xor_si128(lin0[k], rk0_xor_sigma_delta[l]);
    }

    let mut r = std::hint::black_box(1usize);
    while r < 10 {
        let rks = unsafe { &*rk_base.add(r) };
        for k in 0..4 {
            let rk = rks[offset + k];
            s0[k] = _mm_aesenc_si128(s0[k], rk);
            s1[k] = _mm_aesenc_si128(s1[k], rk);
        }
        r += 1;
    }

    let rk10 = unsafe { &*rk_base.add(10) };
    for k in 0..4 {
        let rk = rk10[offset + k];
        s0[k] = _mm_aesenclast_si128(s0[k], rk);
        s1[k] = _mm_aesenclast_si128(s1[k], rk);
    }

    (s0, s1)
}

/// Evaluates `sigma` across four 128-bit lanes packed in a 512-bit ZMM vector.
///
/// `mask_lo64` must be `_mm512_set_epi64(0, -1, 0, -1, 0, -1, 0, -1)`.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `avx512f` target feature.
#[inline]
#[target_feature(enable = "avx512f")]
pub(crate) unsafe fn sigma_512(x: __m512i, mask_lo64: __m512i) -> __m512i {
    let shuffled = _mm512_shuffle_epi32(x, 0x4E);
    _mm512_xor_si512(shuffled, _mm512_and_si512(x, mask_lo64))
}

/// Linear orthomorphism: `lo || hi -> (lo ⊕ hi) || lo`, taken from <https://eprint.iacr.org/2019/074.pdf> Section 7.3.
///
/// Uses `_mm_shuffle_epi32(x, 0x4E)` (word order `[2, 3, 0, 1]`, swapping the two 64-bit halves)
/// XORed with the zero-extended lower 64 bits (`_mm_move_epi64`).
///
/// # Safety
/// - The caller must ensure that the CPU supports the `sse2` target feature
/// - `x` must be a valid 128-bit value
#[inline]
#[target_feature(enable = "sse2")]
pub unsafe fn sigma(x: __m128i) -> __m128i {
    // Shuffle with 78 (0x4E): selects words [2, 3, 0, 1], producing `hi || lo`.
    // `_mm_move_epi64(x)` produces `lo || 0`; XOR yields `(lo ^ hi) || lo`.
    _mm_xor_si128(_mm_shuffle_epi32(x, 0x4E), _mm_move_epi64(x))
}

/// CCRND hash function using caller-provided round keys and public S.
///
/// This is the CCRND hash function from Section 5 of <https://eprint.iacr.org/2019/074.pdf>,
/// using one AES call and one linear orthomorphism.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` and `sse2` target features.
/// - `x`, `tweak`, and `public_s` are valid 128-bit values.
/// - The `round_keys` are a valid AES-128 key schedule.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
pub unsafe fn ccrnd_with_round_keys(
    x: __m128i,
    tweak: __m128i,
    round_keys: &Aes128RoundKeys,
    public_s: __m128i,
) -> __m128i {
    let input = _mm_xor_si128(_mm_xor_si128(x, public_s), tweak);
    let lin_orth_input = unsafe { sigma(input) };
    _mm_xor_si128(
        unsafe { aes_encrypt_with_round_keys(lin_orth_input, round_keys) },
        lin_orth_input,
    )
}

/// Interleaved 2-block CCRND hash function sharing `tweak`, `round_keys`, and `public_s`.
///
/// Evaluates `H(x0, tweak)` and `H(x1, tweak)` with all 10 AES-NI rounds interleaved
/// back-to-back.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` and `sse2` target features.
/// - `x0`, `x1`, `tweak`, and `public_s` are valid 128-bit values.
/// - The `round_keys` are a valid AES-128 key schedule.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "sse2")]
pub unsafe fn ccrnd_pair_with_round_keys(
    x0: __m128i,
    x1: __m128i,
    tweak: __m128i,
    round_keys: &Aes128RoundKeys,
    public_s: __m128i,
) -> (__m128i, __m128i) {
    let ps_tweak = _mm_xor_si128(public_s, tweak);
    let lin0 = unsafe { sigma(_mm_xor_si128(x0, ps_tweak)) };
    let lin1 = unsafe { sigma(_mm_xor_si128(x1, ps_tweak)) };
    let (enc0, enc1) = unsafe { aes_encrypt_pair_with_round_keys(lin0, lin1, round_keys) };
    (_mm_xor_si128(enc0, lin0), _mm_xor_si128(enc1, lin1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kat_vectors::{KAT_CASES, KAT_KEY, KAT_PUBLIC_S, reference_ccrnd};
    use crate::scalar;
    use crate::types::xor_bytes;
    use aes::Aes128;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use rand::Rng;

    #[test]
    fn test_aes_encrypt_with_round_keys() {
        if !(std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("sse2"))
        {
            return;
        }
        let num_tests = 1000;
        let mut rng = rand::rng();
        for i in 0..num_tests {
            let mut key_bytes = [0u8; 16];
            let mut plaintext = [0u8; 16];
            rng.fill_bytes(&mut key_bytes);
            rng.fill_bytes(&mut plaintext);

            let round_keys = unsafe { expand_aes128_key(&key_bytes) };
            let ciphertext: [u8; 16] = unsafe {
                transmute(aes_encrypt_with_round_keys(
                    transmute::<[u8; 16], __m128i>(plaintext),
                    &round_keys,
                ))
            };

            let cipher = Aes128::new(&key_bytes.into());
            let mut expected_ciphertext = plaintext.into();
            cipher.encrypt_block(&mut expected_ciphertext);

            assert_eq!(ciphertext, &expected_ciphertext[..], "failed at test {i}");
        }
    }

    #[test]
    fn test_ccrnd_golden_kats() {
        if !(std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("sse2"))
        {
            return;
        }

        let public_s = unsafe { transmute::<[u8; 16], __m128i>(KAT_PUBLIC_S) };
        let round_keys = unsafe { expand_aes128_key(&KAT_KEY) };
        let scalar_rk = scalar::expand_aes128_key(&KAT_KEY);

        for (i, &(x_bytes, tweak_bytes, expected)) in KAT_CASES.iter().enumerate() {
            let x = unsafe { transmute::<[u8; 16], __m128i>(x_bytes) };
            let tweak = unsafe { transmute::<[u8; 16], __m128i>(tweak_bytes) };

            let result = unsafe { ccrnd_with_round_keys(x, tweak, &round_keys, public_s) };
            let result_bytes: [u8; 16] = unsafe { transmute(result) };

            let scalar_bytes =
                scalar::ccrnd_with_round_keys(x_bytes, tweak_bytes, &scalar_rk, KAT_PUBLIC_S);
            let ref_bytes = reference_ccrnd(x_bytes, tweak_bytes, &KAT_KEY, KAT_PUBLIC_S);

            assert_eq!(
                result_bytes, expected,
                "x86_64 CCRND KAT mismatch at case {i}"
            );
            assert_eq!(
                result_bytes, scalar_bytes,
                "x86_64 vs scalar CCRND mismatch at case {i}"
            );
            assert_eq!(
                result_bytes, ref_bytes,
                "x86_64 vs aes-crate reference mismatch at case {i}"
            );
        }
    }

    #[test]
    fn test_ccrnd_pair_parity() {
        if !(std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("sse2"))
        {
            return;
        }

        let mut rng = rand::rng();
        let mut key_bytes = [0u8; 16];
        let mut public_s_bytes = [0u8; 16];
        rng.fill_bytes(&mut key_bytes);
        rng.fill_bytes(&mut public_s_bytes);

        let round_keys = unsafe { expand_aes128_key(&key_bytes) };
        let scalar_rk = scalar::expand_aes128_key(&key_bytes);
        let public_s = unsafe { transmute::<[u8; 16], __m128i>(public_s_bytes) };

        for i in 0..256 {
            let mut x0_bytes = [0u8; 16];
            let mut x1_bytes = [0u8; 16];
            let mut tweak_bytes = [0u8; 16];
            rng.fill_bytes(&mut x0_bytes);
            rng.fill_bytes(&mut x1_bytes);
            rng.fill_bytes(&mut tweak_bytes);

            let x0 = unsafe { transmute::<[u8; 16], __m128i>(x0_bytes) };
            let x1 = unsafe { transmute::<[u8; 16], __m128i>(x1_bytes) };
            let tweak = unsafe { transmute::<[u8; 16], __m128i>(tweak_bytes) };

            let (p0, p1) =
                unsafe { ccrnd_pair_with_round_keys(x0, x1, tweak, &round_keys, public_s) };
            let s0 = unsafe { ccrnd_with_round_keys(x0, tweak, &round_keys, public_s) };
            let s1 = unsafe { ccrnd_with_round_keys(x1, tweak, &round_keys, public_s) };

            let p0_bytes: [u8; 16] = unsafe { transmute(p0) };
            let p1_bytes: [u8; 16] = unsafe { transmute(p1) };
            let s0_bytes: [u8; 16] = unsafe { transmute(s0) };
            let s1_bytes: [u8; 16] = unsafe { transmute(s1) };
            let (sc0, sc1) = scalar::ccrnd_pair_with_round_keys(
                x0_bytes,
                x1_bytes,
                tweak_bytes,
                &scalar_rk,
                public_s_bytes,
            );

            assert_eq!(p0_bytes, s0_bytes, "pair0 vs single0 mismatch at {i}");
            assert_eq!(p1_bytes, s1_bytes, "pair1 vs single1 mismatch at {i}");
            assert_eq!(p0_bytes, sc0, "pair0 vs scalar0 mismatch at {i}");
            assert_eq!(p1_bytes, sc1, "pair1 vs scalar1 mismatch at {i}");
        }
    }

    #[test]
    fn test_index_to_tweak_and_select_xor() {
        if !std::arch::is_x86_feature_detected!("sse2") {
            return;
        }
        for idx in [0u64, 1, 42, u64::MAX, 0x0123_4567_89AB_CDEF] {
            let hw: [u8; 16] = unsafe { transmute(index_to_tweak(idx)) };
            assert_eq!(hw, scalar::index_to_tweak(idx));
        }

        let base_bytes = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let rhs_bytes = [0xA5u8; 16];
        let base = unsafe { transmute::<[u8; 16], __m128i>(base_bytes) };
        let rhs = unsafe { transmute::<[u8; 16], __m128i>(rhs_bytes) };

        let out_false: [u8; 16] = unsafe { transmute(select_xor(base, rhs, false)) };
        let out_true: [u8; 16] = unsafe { transmute(select_xor(base, rhs, true)) };
        assert_eq!(out_false, base_bytes);
        assert_eq!(out_true, xor_bytes(base_bytes, rhs_bytes));
    }
}
