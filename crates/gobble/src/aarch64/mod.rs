//! Aarch64-specific intrinsics and AES implementation.
//!
//! This module contains architecture-specific low-level operations.

use std::arch::aarch64::*;
use std::mem::transmute;

mod expand;

use expand::expand_key;

/// AES-128 round keys type.
pub type Aes128RoundKeys = expand::Aes128RoundKeys;

// Re-export the unified types
pub use crate::types::{Ciphertext, Label};

/// AES-128 key expansion using ARM AES instructions.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn expand_aes128_key(key: &[u8; 16]) -> Aes128RoundKeys {
    unsafe { expand_key::<16, 11>(key) }
}

/// Extract the point-and-permute bit (LSB) from a label.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `neon` target feature.
/// - The `label` parameter contains initialized data (not uninitialized memory).
#[inline]
pub unsafe fn get_permute_bit(label: uint8x16_t) -> bool {
    let bytes: [u8; 16] = unsafe { transmute(label) };
    (bytes[0] & 1) == 1
}

/// XOR two 128-bit values.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `neon` target feature.
/// - The `a` and `b` parameters contain initialized data (not uninitialized memory).
#[inline]
pub unsafe fn xor128(a: uint8x16_t, b: uint8x16_t) -> uint8x16_t {
    unsafe { veorq_u8(a, b) }
}

/// Returns `base ^ (rhs if bit else 0)` without data-dependent branching.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `neon` target feature.
#[inline]
#[target_feature(enable = "neon")]
pub unsafe fn select_xor(base: uint8x16_t, rhs: uint8x16_t, bit: bool) -> uint8x16_t {
    let mask = vreinterpretq_u8_u64(vdupq_n_u64(0u64.wrapping_sub(u64::from(bit))));
    veorq_u8(base, vandq_u8(rhs, mask))
}

/// Convert gate index to tweak value.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `neon` target feature.
#[inline]
#[target_feature(enable = "neon")]
pub unsafe fn index_to_tweak(index: u64) -> uint8x16_t {
    vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(index), vcreate_u64(0)))
}

/// Evaluates `sigma(index_to_tweak(index))` directly as `index || index`.
///
/// Since `index_to_tweak(index) = index || 0`, `sigma(index || 0) = (index ^ 0) || index`.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `neon` target feature.
#[inline]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn sigma_index_to_tweak(index: u64) -> uint8x16_t {
    vreinterpretq_u8_u64(vdupq_n_u64(index))
}

/// AES-128 encryption using caller-provided round keys.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` and `neon` target features.
/// - The `block` parameter contains initialized data (not uninitialized memory).
/// - The `round_keys` are a valid AES-128 key schedule.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
pub unsafe fn aes_encrypt_with_round_keys(
    block: uint8x16_t,
    round_keys: &Aes128RoundKeys,
) -> uint8x16_t {
    let mut state = block;

    // Rounds 0-8: AES single round encryption + Mix columns
    for key in round_keys.iter().take(9) {
        state = vaeseq_u8(state, *key);
        state = vaesmcq_u8(state);
    }

    // Round 9: AES single round encryption (no MixColumns)
    let key9: uint8x16_t = round_keys[9];
    state = vaeseq_u8(state, key9);

    // Round 10: Final add (bitwise XOR with last round key)
    let key10: uint8x16_t = round_keys[10];
    state = veorq_u8(state, key10);

    state
}

/// Interleaved 2-block AES-128 encryption using caller-provided round keys.
///
/// Keeps each block's `vaeseq_u8` + `vaesmcq_u8` adjacent to preserve ARMv8
/// crypto macro-op fusion while interleaving the two independent chains across
/// all 10 rounds.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` and `neon` target features.
/// - `block0` and `block1` contain initialized data.
/// - `round_keys` is a valid AES-128 key schedule.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
pub unsafe fn aes_encrypt_pair_with_round_keys(
    block0: uint8x16_t,
    block1: uint8x16_t,
    round_keys: &Aes128RoundKeys,
) -> (uint8x16_t, uint8x16_t) {
    let mut s0 = block0;
    let mut s1 = block1;

    // Rounds 0-8: adjacent AESE + AESMC per lane preserves ARMv8 fusion
    for &rk in &round_keys[..9] {
        s0 = vaesmcq_u8(vaeseq_u8(s0, rk));
        s1 = vaesmcq_u8(vaeseq_u8(s1, rk));
    }

    // Round 9: final SubBytes + ShiftRows (no MixColumns)
    let rk9 = round_keys[9];
    s0 = vaeseq_u8(s0, rk9);
    s1 = vaeseq_u8(s1, rk9);

    // Round 10: final AddRoundKey
    let rk10 = round_keys[10];
    s0 = veorq_u8(s0, rk10);
    s1 = veorq_u8(s1, rk10);

    (s0, s1)
}

/// Fully unrolled single-block AES-128 encryption using pre-loaded register round keys.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `aes` and `neon` target features.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn aes_encrypt_single_unrolled(
    block: uint8x16_t,
    rk0: uint8x16_t,
    rk1: uint8x16_t,
    rk2: uint8x16_t,
    rk3: uint8x16_t,
    rk4: uint8x16_t,
    rk5: uint8x16_t,
    rk6: uint8x16_t,
    rk7: uint8x16_t,
    rk8: uint8x16_t,
    rk9: uint8x16_t,
    rk10: uint8x16_t,
) -> uint8x16_t {
    let mut s = vaesmcq_u8(vaeseq_u8(block, rk0));
    s = vaesmcq_u8(vaeseq_u8(s, rk1));
    s = vaesmcq_u8(vaeseq_u8(s, rk2));
    s = vaesmcq_u8(vaeseq_u8(s, rk3));
    s = vaesmcq_u8(vaeseq_u8(s, rk4));
    s = vaesmcq_u8(vaeseq_u8(s, rk5));
    s = vaesmcq_u8(vaeseq_u8(s, rk6));
    s = vaesmcq_u8(vaeseq_u8(s, rk7));
    s = vaesmcq_u8(vaeseq_u8(s, rk8));
    s = vaeseq_u8(s, rk9);
    veorq_u8(s, rk10)
}

/// Interleaved 2-block AES-128 encryption through round 9 (omitting final `^ rk10`)
/// for PFHG AND garbling.
///
/// Uses `lin1 = lin0 ^ sigma(delta)` with a shared `round_keys[..9]` loop so LLVM keeps
/// both AES chains 100% interleaved across all 10 rounds while holding all 11 round keys
/// in NEON registers without stack spills. Returning the pre-`rk10` states `(s0_r9, s1_r9)`
/// lets the caller compute `h0 = (s0_r9 ^ rk10) ^ lin0` and `ct = (s0_r9 ^ s1_r9) ^ in2 ^ sigma(delta)`
/// (`rk10` cancels identically out of `enc0 ^ enc1`).
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `aes` and `neon` target features.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn aes_encrypt_pair_garble_r9(
    lin0: uint8x16_t,
    sigma_delta: uint8x16_t,
    round_keys: &Aes128RoundKeys,
) -> (uint8x16_t, uint8x16_t) {
    let mut s0 = lin0;
    let mut s1 = veorq_u8(lin0, sigma_delta);
    for &rk in &round_keys[..9] {
        s0 = vaesmcq_u8(vaeseq_u8(s0, rk));
        s1 = vaesmcq_u8(vaeseq_u8(s1, rk));
    }
    let rk9 = round_keys[9];
    (vaeseq_u8(s0, rk9), vaeseq_u8(s1, rk9))
}

/// Interleaved `2 * N`-block AES-128 encryption through round 9 (omitting final `^ rk10`)
/// for lockstep PFHG AND garbling.
///
/// Expects round-major transposed round keys `round_keys_t[round][lane]` (one 64-byte cache
/// line per round for `N = 4`) and precomputed `rk0_xor_sigma_delta[lane] = round_keys_t[0][lane] ^ sigma(delta[lane])`.
/// Keeps rounds `1..9` as an actual non-unrolled loop so LLVM does not hoist all `11 * N`
/// round keys into the function prologue (avoiding stack spills) and keeps all `2 * N` AES
/// chains interleaved round-by-round across the ARMv8 crypto pipes.
///
/// # Safety
///
/// The caller must ensure that the CPU supports the `aes` and `neon` target features.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn aes_encrypt_lockstep_garble_r9<const N: usize>(
    lin0: [uint8x16_t; N],
    round_keys_t: &[[uint8x16_t; N]; 11],
    rk0_xor_sigma_delta: &[uint8x16_t; N],
) -> ([uint8x16_t; N], [uint8x16_t; N]) {
    let rk_base = round_keys_t.as_ptr();
    let mut s0 = lin0;
    let mut s1 = lin0;
    let rk0 = unsafe { &*rk_base };
    for l in 0..N {
        s0[l] = vaesmcq_u8(vaeseq_u8(lin0[l], rk0[l]));
        s1[l] = vaesmcq_u8(vaeseq_u8(lin0[l], rk0_xor_sigma_delta[l]));
    }

    // Keep the round index opaque to full unrolling so LLVM holds all `2 * N` AES states
    // live in NEON registers and streams one 64-byte round-key cache line per round from L1D.
    let mut r = std::hint::black_box(1usize);
    while r < 9 {
        let rks = unsafe { &*rk_base.add(r) };
        for l in 0..N {
            let rk = rks[l];
            s0[l] = vaesmcq_u8(vaeseq_u8(s0[l], rk));
            s1[l] = vaesmcq_u8(vaeseq_u8(s1[l], rk));
        }
        r += 1;
    }

    let rk9 = unsafe { &*rk_base.add(9) };
    for l in 0..N {
        let rk = rk9[l];
        s0[l] = vaeseq_u8(s0[l], rk);
        s1[l] = vaeseq_u8(s1[l], rk);
    }

    (s0, s1)
}

/// Interleaved 8-block (4-lane) AES-128 encryption through round 9 (omitting final `^ rk10`)
/// for a 4-lane slice starting at `offset` within an `N`-lane lockstep round-key table
/// (`round_keys_t[round][lane]`).
///
/// Avoids copying round keys to the stack when `N > 4` (e.g. `N = 8`).
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` and `neon` target features.
/// - `offset + 4 <= N`.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
pub(crate) unsafe fn aes_encrypt_lockstep_garble_4slice_r9<const N: usize>(
    lin0: [uint8x16_t; 4],
    round_keys_t: &[[uint8x16_t; N]; 11],
    rk0_xor_sigma_delta: &[uint8x16_t; N],
    offset: usize,
) -> ([uint8x16_t; 4], [uint8x16_t; 4]) {
    let rk_base = round_keys_t.as_ptr();
    let mut s0 = lin0;
    let mut s1 = lin0;
    let rk0 = unsafe { &*rk_base };
    for k in 0..4 {
        let l = offset + k;
        s0[k] = vaesmcq_u8(vaeseq_u8(lin0[k], rk0[l]));
        s1[k] = vaesmcq_u8(vaeseq_u8(lin0[k], rk0_xor_sigma_delta[l]));
    }

    let mut r = std::hint::black_box(1usize);
    while r < 9 {
        let rks = unsafe { &*rk_base.add(r) };
        for k in 0..4 {
            let rk = rks[offset + k];
            s0[k] = vaesmcq_u8(vaeseq_u8(s0[k], rk));
            s1[k] = vaesmcq_u8(vaeseq_u8(s1[k], rk));
        }
        r += 1;
    }

    let rk9 = unsafe { &*rk_base.add(9) };
    for k in 0..4 {
        let rk = rk9[offset + k];
        s0[k] = vaeseq_u8(s0[k], rk);
        s1[k] = vaeseq_u8(s1[k], rk);
    }

    (s0, s1)
}

/// Linear orthomorphism: `lo || hi -> (lo ⊕ hi) || lo`, taken from <https://eprint.iacr.org/2019/074.pdf> Section 7.3.
///
/// # Safety
/// - The caller must ensure that the CPU supports the `neon` target feature
/// - `x` must be a valid 128-bit value
#[inline]
#[target_feature(enable = "neon")]
pub unsafe fn sigma(x: uint8x16_t) -> uint8x16_t {
    let swapped = vextq_u8(x, x, 8); // swap halves: [hi|lo]
    let swapped_xor = veorq_u8(x, swapped); // (lo xor hi) || (lo xor hi)
    vextq_u8(swapped_xor, x, 8) // (lo xor hi) || lo
}

/// CCRND hash function using caller-provided round keys and public S.
///
/// This is the CCRND hash function from Section 5 of <https://eprint.iacr.org/2019/074.pdf>,
/// using one AES call and one linear orthomorphism.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` and `neon` target features.
/// - `x`, `tweak`, and `public_s` are valid 128-bit values.
/// - The `round_keys` are a valid AES-128 key schedule.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
pub unsafe fn ccrnd_with_round_keys(
    x: uint8x16_t,
    tweak: uint8x16_t,
    round_keys: &Aes128RoundKeys,
    public_s: uint8x16_t,
) -> uint8x16_t {
    let input = veorq_u8(veorq_u8(x, public_s), tweak);
    let lin_orth_input = unsafe { sigma(input) };
    veorq_u8(
        unsafe { aes_encrypt_with_round_keys(lin_orth_input, round_keys) },
        lin_orth_input,
    )
}

/// Interleaved 2-block CCRND hash function sharing `tweak`, `round_keys`, and `public_s`.
///
/// Evaluates `H(x0, tweak)` and `H(x1, tweak)` with all 10 ARMv8 AES rounds
/// interleaved back-to-back.
///
/// # Safety
///
/// The caller must ensure that:
/// - The CPU supports the `aes` and `neon` target features.
/// - `x0`, `x1`, `tweak`, and `public_s` are valid 128-bit values.
/// - The `round_keys` are a valid AES-128 key schedule.
#[inline]
#[target_feature(enable = "aes")]
#[target_feature(enable = "neon")]
pub unsafe fn ccrnd_pair_with_round_keys(
    x0: uint8x16_t,
    x1: uint8x16_t,
    tweak: uint8x16_t,
    round_keys: &Aes128RoundKeys,
    public_s: uint8x16_t,
) -> (uint8x16_t, uint8x16_t) {
    let ps_tweak = veorq_u8(public_s, tweak);
    let lin0 = unsafe { sigma(veorq_u8(x0, ps_tweak)) };
    let lin1 = unsafe { sigma(veorq_u8(x1, ps_tweak)) };
    let (enc0, enc1) = unsafe { aes_encrypt_pair_with_round_keys(lin0, lin1, round_keys) };
    (veorq_u8(enc0, lin0), veorq_u8(enc1, lin1))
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
        if !(std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("neon"))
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
                    transmute::<[u8; 16], uint8x16_t>(plaintext),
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
        if !(std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("neon"))
        {
            return;
        }

        let public_s = unsafe { transmute::<[u8; 16], uint8x16_t>(KAT_PUBLIC_S) };
        let round_keys = unsafe { expand_aes128_key(&KAT_KEY) };
        let scalar_rk = scalar::expand_aes128_key(&KAT_KEY);

        for (i, &(x_bytes, tweak_bytes, expected)) in KAT_CASES.iter().enumerate() {
            let x = unsafe { transmute::<[u8; 16], uint8x16_t>(x_bytes) };
            let tweak = unsafe { transmute::<[u8; 16], uint8x16_t>(tweak_bytes) };

            let result = unsafe { ccrnd_with_round_keys(x, tweak, &round_keys, public_s) };
            let result_bytes: [u8; 16] = unsafe { transmute(result) };

            let scalar_bytes =
                scalar::ccrnd_with_round_keys(x_bytes, tweak_bytes, &scalar_rk, KAT_PUBLIC_S);
            let ref_bytes = reference_ccrnd(x_bytes, tweak_bytes, &KAT_KEY, KAT_PUBLIC_S);

            assert_eq!(
                result_bytes, expected,
                "aarch64 CCRND KAT mismatch at case {i}"
            );
            assert_eq!(
                result_bytes, scalar_bytes,
                "aarch64 vs scalar CCRND mismatch at case {i}"
            );
            assert_eq!(
                result_bytes, ref_bytes,
                "aarch64 vs aes-crate reference mismatch at case {i}"
            );
        }
    }

    #[test]
    fn test_ccrnd_pair_parity() {
        if !(std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("neon"))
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
        let public_s = unsafe { transmute::<[u8; 16], uint8x16_t>(public_s_bytes) };

        for i in 0..256 {
            let mut x0_bytes = [0u8; 16];
            let mut x1_bytes = [0u8; 16];
            let mut tweak_bytes = [0u8; 16];
            rng.fill_bytes(&mut x0_bytes);
            rng.fill_bytes(&mut x1_bytes);
            rng.fill_bytes(&mut tweak_bytes);

            let x0 = unsafe { transmute::<[u8; 16], uint8x16_t>(x0_bytes) };
            let x1 = unsafe { transmute::<[u8; 16], uint8x16_t>(x1_bytes) };
            let tweak = unsafe { transmute::<[u8; 16], uint8x16_t>(tweak_bytes) };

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
        if !std::arch::is_aarch64_feature_detected!("neon") {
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
        let base = unsafe { transmute::<[u8; 16], uint8x16_t>(base_bytes) };
        let rhs = unsafe { transmute::<[u8; 16], uint8x16_t>(rhs_bytes) };

        let out_false: [u8; 16] = unsafe { transmute(select_xor(base, rhs, false)) };
        let out_true: [u8; 16] = unsafe { transmute(select_xor(base, rhs, true)) };
        assert_eq!(out_false, base_bytes);
        assert_eq!(out_true, xor_bytes(base_bytes, rhs_bytes));
    }
}
