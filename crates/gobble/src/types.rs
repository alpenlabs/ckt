//! Architecture-agnostic Label and Ciphertext types, runtime dispatch, and block validation.
//!
//! These types wrap architecture-specific SIMD types (`uint8x16_t` on ARM, `__m128i` on x86)
//! and provide a unified interface for the rest of the crate.

use std::fmt;
use std::mem::transmute;

use thiserror::Error;

// Architecture-specific inner type
#[cfg(target_arch = "aarch64")]
pub(crate) type Inner = std::arch::aarch64::uint8x16_t;

#[cfg(target_arch = "x86_64")]
pub(crate) type Inner = std::arch::x86_64::__m128i;

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) type Inner = [u8; 16];

/// A 128-bit label used in garbled circuits.
///
/// Labels are the fundamental unit of garbled circuit computation.
/// Each wire has two labels: one for the value 0 and one for the value 1.
#[derive(Debug, Clone, Copy)]
pub struct Label(pub Inner);

impl Default for Label {
    fn default() -> Self {
        Label::from([0u8; 16])
    }
}

impl From<[u8; 16]> for Label {
    fn from(bytes: [u8; 16]) -> Self {
        Label(unsafe { transmute::<[u8; 16], Inner>(bytes) })
    }
}

impl From<Label> for [u8; 16] {
    fn from(label: Label) -> Self {
        unsafe { transmute::<Inner, [u8; 16]>(label.0) }
    }
}

/// A 128-bit ciphertext produced during garbling.
///
/// Ciphertexts are produced for AND gates and stored in the garbled circuit.
#[derive(Debug, Clone, Copy)]
pub struct Ciphertext(pub Inner);

impl Default for Ciphertext {
    fn default() -> Self {
        Ciphertext::from([0u8; 16])
    }
}

impl From<[u8; 16]> for Ciphertext {
    fn from(bytes: [u8; 16]) -> Self {
        Ciphertext(unsafe { transmute::<[u8; 16], Inner>(bytes) })
    }
}

impl From<Ciphertext> for [u8; 16] {
    fn from(ciphertext: Ciphertext) -> Self {
        unsafe { transmute::<Inner, [u8; 16]>(ciphertext.0) }
    }
}

/// Errors returned by block-level garbling and evaluation operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BlockExecError {
    /// The SoA wire-address slices (`in1`, `in2`, `out`) do not all have the same length.
    #[error("mismatched SoA slice lengths: in1={in1_len}, in2={in2_len}, out={out_len}")]
    MismatchedSoaLengths {
        /// Length of the `in1` address slice.
        in1_len: usize,
        /// Length of the `in2` address slice.
        in2_len: usize,
        /// Length of the `out` address slice.
        out_len: usize,
    },

    /// The bit-packed gate-types slice is too short for the number of gates in the block.
    #[error("gate types slice too short: need at least {required} bytes, got {actual}")]
    TypesTooShort {
        /// Minimum number of bytes required (`gates.len().div_ceil(8)`).
        required: usize,
        /// Actual length of the provided `types` slice.
        actual: usize,
    },

    /// The ciphertext slice is too short for the number of AND gates in the block.
    #[error("ciphertext slice too short: need at least {required} entries, got {actual}")]
    CiphertextsTooShort {
        /// Number of AND gates in the block.
        required: usize,
        /// Actual length of the provided ciphertext slice.
        actual: usize,
    },

    /// The flat ciphertext byte slice is too short for the number of AND gates in the block.
    #[error(
        "ciphertext byte slice too short: need at least {required_bytes} bytes, got {actual_bytes}"
    )]
    CiphertextBytesTooShort {
        /// Minimum number of bytes required (`and_count * 16`).
        required_bytes: usize,
        /// Actual length of the provided byte slice.
        actual_bytes: usize,
    },

    /// The requested `scratch_space` exceeds the instance's allocated working space.
    #[error(
        "requested scratch_space {requested} exceeds instance working space of length {working_space_len}"
    )]
    ScratchSpaceTooLarge {
        /// Caller-supplied `scratch_space` bound.
        requested: u32,
        /// Length of the instance's working space.
        working_space_len: usize,
    },

    /// A gate references a wire address outside the instance's working space.
    #[error(
        "gate {gate_index} wire address {address} out of bounds for working space of length {working_space_len}"
    )]
    AddressOutOfBounds {
        /// Zero-based index of the invalid gate within the block.
        gate_index: usize,
        /// Out-of-bounds wire address.
        address: u32,
        /// Length of the instance's working space.
        working_space_len: usize,
    },
}

/// Runtime-selected AES-128 backend.
///
/// Hardware variants can only be constructed after confirming runtime CPU feature
/// support, making downstream `#[target_feature]` invocations sound.
#[derive(Clone, Copy)]
pub(crate) enum AesBackend {
    #[cfg(target_arch = "x86_64")]
    AesNi(crate::x86_64::Aes128RoundKeys),
    #[cfg(target_arch = "aarch64")]
    Aarch64Aes(crate::aarch64::Aes128RoundKeys),
    Scalar(crate::scalar::Aes128RoundKeys),
}

impl fmt::Debug for AesBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::AesNi(_) => f.write_str("AesBackend::AesNi(<redacted>)"),
            #[cfg(target_arch = "aarch64")]
            Self::Aarch64Aes(_) => f.write_str("AesBackend::Aarch64Aes(<redacted>)"),
            Self::Scalar(_) => f.write_str("AesBackend::Scalar(<redacted>)"),
        }
    }
}

impl AesBackend {
    /// Detects hardware AES support at runtime and expands `key` for the chosen backend.
    pub(crate) fn detect(key: &[u8; 16]) -> Self {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("sse2")
        {
            // SAFETY: CPU support for `aes` and `sse2` was just verified above.
            let round_keys = unsafe { crate::x86_64::expand_aes128_key(key) };
            return Self::AesNi(round_keys);
        }

        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("neon")
        {
            // SAFETY: CPU support for `aes` and `neon` was just verified above.
            let round_keys = unsafe { crate::aarch64::expand_aes128_key(key) };
            return Self::Aarch64Aes(round_keys);
        }

        Self::Scalar(crate::scalar::expand_aes128_key(key))
    }

    /// Constructs the portable scalar backend directly (used in cross-backend tests).
    #[cfg(test)]
    pub(crate) fn scalar(key: &[u8; 16]) -> Self {
        Self::Scalar(crate::scalar::expand_aes128_key(key))
    }
}

/// Validates a v5c gate block up front and returns its exact AND-gate count.
///
/// Guarantees that after returning `Ok(and_count)`:
/// - `types.len() >= gates.len().div_ceil(8)`
/// - `ciphertexts_len >= and_count`
/// - Every `in1`, `in2`, and `out` address in `gates` is `< working_space_len`.
pub(crate) fn validate_v5c_block(
    gates: &[[u32; 3]],
    types: &[u8],
    working_space_len: usize,
    ciphertexts_len: usize,
) -> Result<usize, BlockExecError> {
    let required_types = gates.len().div_ceil(8);
    if types.len() < required_types {
        return Err(BlockExecError::TypesTooShort {
            required: required_types,
            actual: types.len(),
        });
    }

    let and_count = count_and_gates(types, gates.len());
    if ciphertexts_len < and_count {
        return Err(BlockExecError::CiphertextsTooShort {
            required: and_count,
            actual: ciphertexts_len,
        });
    }

    for (gate_index, &[in1, in2, out]) in gates.iter().enumerate() {
        for addr in [in1, in2, out] {
            if !usize::try_from(addr).is_ok_and(|a| a < working_space_len) {
                return Err(BlockExecError::AddressOutOfBounds {
                    gate_index,
                    address: addr,
                    working_space_len,
                });
            }
        }
    }

    Ok(and_count)
}

/// Fast auto-vectorizable SIMD maximum over a `u32` slice.
///
/// Using `fold(0, u32::max)` instead of `Iterator::max` avoids per-element `Option`
/// branching and compiles to NEON `umax.4s` / SSE `pmaxud`.
#[inline]
fn slice_max_u32(slice: &[u32]) -> u32 {
    slice.iter().fold(0u32, |acc, &x| acc.max(x))
}

/// Validates that every address in `in1`, `in2`, and `out` is `< limit_len`,
/// returning exact `(gate_index, address)` on the cold error path.
#[inline]
fn validate_soa_addresses(
    in1: &[u32],
    in2: &[u32],
    out: &[u32],
    limit_len: usize,
) -> Result<(), BlockExecError> {
    let num_gates = in1.len();
    if num_gates == 0 {
        return Ok(());
    }
    if let Ok(limit) = u32::try_from(limit_len) {
        let max_in1 = slice_max_u32(in1);
        let max_in2 = slice_max_u32(in2);
        let max_out = slice_max_u32(out);
        if max_in1 >= limit || max_in2 >= limit || max_out >= limit {
            for gate_index in 0..num_gates {
                for addr in [in1[gate_index], in2[gate_index], out[gate_index]] {
                    if addr >= limit {
                        return Err(BlockExecError::AddressOutOfBounds {
                            gate_index,
                            address: addr,
                            working_space_len: limit_len,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

/// Validates a Structure-of-Arrays (SoA) gate block up front and returns its exact AND-gate count.
///
/// Guarantees that after returning `Ok(and_count)`:
/// - `in1.len() == in2.len() && in1.len() == out.len()`
/// - `types.len() >= in1.len().div_ceil(8)`
/// - If `ciphertext_bytes_len` is `Some(len)`, `len >= and_count * 16`
/// - Every `in1[i]`, `in2[i]`, and `out[i]` address is `< working_space_len`.
pub(crate) fn validate_soa_block(
    in1: &[u32],
    in2: &[u32],
    out: &[u32],
    types: &[u8],
    working_space_len: usize,
    ciphertext_bytes_len: Option<usize>,
) -> Result<usize, BlockExecError> {
    let num_gates = in1.len();
    if in2.len() != num_gates || out.len() != num_gates {
        return Err(BlockExecError::MismatchedSoaLengths {
            in1_len: in1.len(),
            in2_len: in2.len(),
            out_len: out.len(),
        });
    }

    let required_types = num_gates.div_ceil(8);
    if types.len() < required_types {
        return Err(BlockExecError::TypesTooShort {
            required: required_types,
            actual: types.len(),
        });
    }

    let and_count = count_and_gates(types, num_gates);
    if let Some(actual_bytes) = ciphertext_bytes_len {
        let required_bytes =
            and_count
                .checked_mul(16)
                .ok_or(BlockExecError::CiphertextBytesTooShort {
                    required_bytes: usize::MAX,
                    actual_bytes,
                })?;
        if actual_bytes < required_bytes {
            return Err(BlockExecError::CiphertextBytesTooShort {
                required_bytes,
                actual_bytes,
            });
        }
    }

    validate_soa_addresses(in1, in2, out, working_space_len)?;

    Ok(and_count)
}

/// Validates structural invariants, exact AND-gate count, and SIMD-vectorized address bounds
/// (`< scratch_space <= working_space_len`) for a pre-validated SoA block so the hot loop
/// executes with zero per-gate bounds checks while remaining 100% memory-safe even on
/// buggy inputs.
///
/// Returns `(scratch_len, actual_and_count)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_soa_block_prevalidated(
    in1: &[u32],
    in2: &[u32],
    out: &[u32],
    types: &[u8],
    expected_and_count: usize,
    scratch_space: u32,
    working_space_len: usize,
    ciphertext_bytes_len: Option<usize>,
) -> Result<(usize, usize), BlockExecError> {
    let num_gates = in1.len();
    if in2.len() != num_gates || out.len() != num_gates {
        return Err(BlockExecError::MismatchedSoaLengths {
            in1_len: in1.len(),
            in2_len: in2.len(),
            out_len: out.len(),
        });
    }

    let required_types = num_gates.div_ceil(8);
    if types.len() < required_types {
        return Err(BlockExecError::TypesTooShort {
            required: required_types,
            actual: types.len(),
        });
    }

    let scratch_len =
        usize::try_from(scratch_space).map_err(|_| BlockExecError::ScratchSpaceTooLarge {
            requested: scratch_space,
            working_space_len,
        })?;
    if scratch_len > working_space_len {
        return Err(BlockExecError::ScratchSpaceTooLarge {
            requested: scratch_space,
            working_space_len,
        });
    }

    let actual_and_count = count_and_gates(types, num_gates);
    let required_ands = actual_and_count.max(expected_and_count);
    if let Some(actual_bytes) = ciphertext_bytes_len {
        let required_bytes =
            required_ands
                .checked_mul(16)
                .ok_or(BlockExecError::CiphertextBytesTooShort {
                    required_bytes: usize::MAX,
                    actual_bytes,
                })?;
        if actual_bytes < required_bytes {
            return Err(BlockExecError::CiphertextBytesTooShort {
                required_bytes,
                actual_bytes,
            });
        }
    }

    validate_soa_addresses(in1, in2, out, scratch_len)?;

    Ok((scratch_len, actual_and_count))
}

/// Counts set bits in the first `num_gates` bits of `types`.
#[inline]
fn count_and_gates(types: &[u8], num_gates: usize) -> usize {
    let full_bytes = num_gates / 8;
    let rem_bits = num_gates % 8;
    let (chunks, tail) = types[..full_bytes].as_chunks::<8>();
    let mut count: usize = chunks
        .iter()
        .map(|&c| u64::from_le_bytes(c).count_ones() as usize)
        .sum();
    count += tail.iter().map(|&b| b.count_ones() as usize).sum::<usize>();
    if rem_bits > 0 {
        let mask = (1u8 << rem_bits) - 1;
        count += (types[full_bytes] & mask).count_ones() as usize;
    }
    count
}

/// Portable, target-feature-free 128-bit XOR on [`Label`] values.
#[inline]
pub(crate) fn xor_label(a: Label, b: Label) -> Label {
    let a_u128 = u128::from_ne_bytes(a.into());
    let b_u128 = u128::from_ne_bytes(b.into());
    Label::from((a_u128 ^ b_u128).to_ne_bytes())
}

/// XOR two byte arrays of the same length.
#[inline]
pub fn xor_bytes<const N: usize>(a: [u8; N], b: [u8; N]) -> [u8; N] {
    let mut result = [0u8; N];
    for i in 0..N {
        result[i] = a[i] ^ b[i];
    }
    result
}

/// Expand a seed into a vector of labels and a delta value.
///
/// This is useful for deterministic label generation in tests.
pub fn expand_seed(seed: [u8; 32], num_inputs: u32) -> (Vec<Label>, Label) {
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::{Rng, SeedableRng};

    let mut rng = ChaCha20Rng::from_seed(seed);
    let mut delta_bytes = [0u8; 16];
    rng.fill_bytes(&mut delta_bytes);
    let delta = Label::from(delta_bytes);

    let mut labels = Vec::with_capacity(num_inputs as usize);
    for _ in 0..num_inputs {
        let mut label_bytes = [0u8; 16];
        rng.fill_bytes(&mut label_bytes);
        labels.push(Label::from(label_bytes));
    }

    (labels, delta)
}
