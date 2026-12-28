//! Portable pure-Rust AES-128 and CCRND fallback implementation.
//!
//! Used automatically when the host CPU lacks hardware AES support
//! (AES-NI on `x86_64` or ARMv8 AES on `aarch64`), and as a reference
//! cross-check in automated test suites.
//!
//! # Security
//!
//! This module implements AES-128 using a 256-byte lookup table (`SBOX`) that
//! is **not** hardened against cache-timing side channels. It is strictly a
//! fallback for CPUs without hardware AES instructions and for cross-backend
//! testing; production garbling and evaluation should execute on hardware
//! supporting AES-NI or ARMv8 AES.

use crate::types::xor_bytes;

/// AES-128 expanded round keys (11 × 16-byte round keys).
pub type Aes128RoundKeys = [[u8; 16]; 11];

/// Standard FIPS-197 AES forward S-box.
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// AES-128 round constants for key expansion (rounds 1..=10).
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Multiply by `x` (0x02) in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1` (0x11b).
#[inline]
const fn xtime(b: u8) -> u8 {
    let high_bit = (b >> 7) & 1;
    (b << 1) ^ (0u8.wrapping_sub(high_bit) & 0x1b)
}

/// Expands a 128-bit AES key into 11 round keys per FIPS-197 Section 5.2.
pub fn expand_aes128_key(key: &[u8; 16]) -> Aes128RoundKeys {
    let mut words = [[0u8; 4]; 44];
    for (i, &chunk) in key.as_chunks::<4>().0.iter().enumerate() {
        words[i] = chunk;
    }

    for i in 4..44 {
        let mut temp = words[i - 1];
        if i % 4 == 0 {
            // RotWord + SubWord + Rcon
            temp = [
                SBOX[temp[1] as usize] ^ RCON[i / 4 - 1],
                SBOX[temp[2] as usize],
                SBOX[temp[3] as usize],
                SBOX[temp[0] as usize],
            ];
        }
        let prev = words[i - 4];
        words[i] = [
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ];
    }

    let mut round_keys = [[0u8; 16]; 11];
    for (r, rk) in round_keys.iter_mut().enumerate() {
        for c in 0..4 {
            let w = words[r * 4 + c];
            rk[c * 4] = w[0];
            rk[c * 4 + 1] = w[1];
            rk[c * 4 + 2] = w[2];
            rk[c * 4 + 3] = w[3];
        }
    }

    round_keys
}

/// Encrypts a single 16-byte block with AES-128 using pre-expanded round keys.
pub fn aes_encrypt_with_round_keys(block: [u8; 16], round_keys: &Aes128RoundKeys) -> [u8; 16] {
    let mut s = xor_bytes(block, round_keys[0]);

    // Rounds 1..=9: SubBytes -> ShiftRows -> MixColumns -> AddRoundKey
    for rk in &round_keys[1..10] {
        // SubBytes + ShiftRows combined
        let shifted = [
            SBOX[s[0] as usize],
            SBOX[s[5] as usize],
            SBOX[s[10] as usize],
            SBOX[s[15] as usize],
            SBOX[s[4] as usize],
            SBOX[s[9] as usize],
            SBOX[s[14] as usize],
            SBOX[s[3] as usize],
            SBOX[s[8] as usize],
            SBOX[s[13] as usize],
            SBOX[s[2] as usize],
            SBOX[s[7] as usize],
            SBOX[s[12] as usize],
            SBOX[s[1] as usize],
            SBOX[s[6] as usize],
            SBOX[s[11] as usize],
        ];

        // MixColumns + AddRoundKey
        for col in 0..4 {
            let base = col * 4;
            let a0 = shifted[base];
            let a1 = shifted[base + 1];
            let a2 = shifted[base + 2];
            let a3 = shifted[base + 3];
            let t = a0 ^ a1 ^ a2 ^ a3;
            s[base] = a0 ^ t ^ xtime(a0 ^ a1) ^ rk[base];
            s[base + 1] = a1 ^ t ^ xtime(a1 ^ a2) ^ rk[base + 1];
            s[base + 2] = a2 ^ t ^ xtime(a2 ^ a3) ^ rk[base + 2];
            s[base + 3] = a3 ^ t ^ xtime(a3 ^ a0) ^ rk[base + 3];
        }
    }

    // Round 10: SubBytes -> ShiftRows -> AddRoundKey (no MixColumns)
    let rk10 = &round_keys[10];
    [
        SBOX[s[0] as usize] ^ rk10[0],
        SBOX[s[5] as usize] ^ rk10[1],
        SBOX[s[10] as usize] ^ rk10[2],
        SBOX[s[15] as usize] ^ rk10[3],
        SBOX[s[4] as usize] ^ rk10[4],
        SBOX[s[9] as usize] ^ rk10[5],
        SBOX[s[14] as usize] ^ rk10[6],
        SBOX[s[3] as usize] ^ rk10[7],
        SBOX[s[8] as usize] ^ rk10[8],
        SBOX[s[13] as usize] ^ rk10[9],
        SBOX[s[2] as usize] ^ rk10[10],
        SBOX[s[7] as usize] ^ rk10[11],
        SBOX[s[12] as usize] ^ rk10[12],
        SBOX[s[1] as usize] ^ rk10[13],
        SBOX[s[6] as usize] ^ rk10[14],
        SBOX[s[11] as usize] ^ rk10[15],
    ]
}

/// Linear orthomorphism `sigma`: maps `lo || hi` to `(lo ^ hi) || lo`.
///
/// Matches Section 7.3 of <https://eprint.iacr.org/2019/074.pdf> and is
/// bit-identical to the `x86_64` and `aarch64` SIMD implementations.
#[inline]
pub fn sigma(x: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..8 {
        out[i] = x[i] ^ x[i + 8];
        out[i + 8] = x[i];
    }
    out
}

/// Converts a 64-bit gate index into a 128-bit little-endian tweak value.
#[inline]
pub fn index_to_tweak(index: u64) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&index.to_le_bytes());
    bytes
}

/// Returns `base ^ (rhs if bit else 0)` without data-dependent branching.
#[inline]
pub fn select_xor(base: [u8; 16], rhs: [u8; 16], bit: bool) -> [u8; 16] {
    let mask = 0u8.wrapping_sub(u8::from(bit));
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = base[i] ^ (rhs[i] & mask);
    }
    out
}

/// CCRND hash function using caller-provided round keys and public `S`.
///
/// Computes `AES_128(sigma(x ^ public_s ^ tweak)) ^ sigma(x ^ public_s ^ tweak)`.
#[inline]
pub fn ccrnd_with_round_keys(
    x: [u8; 16],
    tweak: [u8; 16],
    round_keys: &Aes128RoundKeys,
    public_s: [u8; 16],
) -> [u8; 16] {
    let input = xor_bytes(xor_bytes(x, public_s), tweak);
    let lin = sigma(input);
    xor_bytes(aes_encrypt_with_round_keys(lin, round_keys), lin)
}

/// Evaluates CCRND on two inputs sharing the same `tweak`, `round_keys`, and `public_s`.
#[inline]
pub fn ccrnd_pair_with_round_keys(
    x0: [u8; 16],
    x1: [u8; 16],
    tweak: [u8; 16],
    round_keys: &Aes128RoundKeys,
    public_s: [u8; 16],
) -> ([u8; 16], [u8; 16]) {
    let ps_tweak = xor_bytes(public_s, tweak);
    let lin0 = sigma(xor_bytes(x0, ps_tweak));
    let lin1 = sigma(xor_bytes(x1, ps_tweak));
    let out0 = xor_bytes(aes_encrypt_with_round_keys(lin0, round_keys), lin0);
    let out1 = xor_bytes(aes_encrypt_with_round_keys(lin1, round_keys), lin1);
    (out0, out1)
}

#[cfg(test)]
mod tests {
    use aes::Aes128;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use rand::Rng;

    use super::*;
    use crate::kat_vectors::{KAT_CASES, KAT_KEY, KAT_PUBLIC_S, reference_ccrnd};

    #[test]
    fn test_fips197_aes128_vector() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let pt = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let expected = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];
        let rk = expand_aes128_key(&key);
        assert_eq!(aes_encrypt_with_round_keys(pt, &rk), expected);
    }

    #[test]
    fn test_scalar_aes_matches_aes_crate() {
        let mut rng = rand::rng();
        for i in 0..1000 {
            let mut key = [0u8; 16];
            let mut pt = [0u8; 16];
            rng.fill_bytes(&mut key);
            rng.fill_bytes(&mut pt);

            let rk = expand_aes128_key(&key);
            let actual = aes_encrypt_with_round_keys(pt, &rk);

            let cipher = Aes128::new(&key.into());
            let mut expected = pt.into();
            cipher.encrypt_block(&mut expected);

            assert_eq!(actual, &expected[..], "scalar AES mismatch at test {i}");
        }
    }

    #[test]
    fn test_scalar_ccrnd_golden_kats() {
        let rk = expand_aes128_key(&KAT_KEY);
        for (i, &(x, tweak, expected)) in KAT_CASES.iter().enumerate() {
            let actual = ccrnd_with_round_keys(x, tweak, &rk, KAT_PUBLIC_S);
            let reference = reference_ccrnd(x, tweak, &KAT_KEY, KAT_PUBLIC_S);
            assert_eq!(reference, expected, "reference KAT mismatch at case {i}");
            assert_eq!(actual, expected, "scalar CCRND KAT mismatch at case {i}");
        }
    }

    #[test]
    fn test_scalar_ccrnd_pair_parity() {
        let rk = expand_aes128_key(&KAT_KEY);
        for (i, &(x0, tweak, expected0)) in KAT_CASES.iter().enumerate() {
            let x1 = xor_bytes(x0, [0xA5u8; 16]);
            let expected1 = ccrnd_with_round_keys(x1, tweak, &rk, KAT_PUBLIC_S);
            let (actual0, actual1) = ccrnd_pair_with_round_keys(x0, x1, tweak, &rk, KAT_PUBLIC_S);
            assert_eq!(actual0, expected0, "pair out0 mismatch at case {i}");
            assert_eq!(actual1, expected1, "pair out1 mismatch at case {i}");
        }
    }

    #[test]
    fn test_scalar_select_xor() {
        let base = [0x12u8; 16];
        let rhs = [0x34u8; 16];
        assert_eq!(select_xor(base, rhs, false), base);
        assert_eq!(select_xor(base, rhs, true), xor_bytes(base, rhs));
    }
}
