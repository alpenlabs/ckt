//! Core crate for garbling, executing and evaluating garbled/boolean circuits.

pub mod traits;
pub mod types;

// Translation layers
pub mod input_translate;
pub mod output_translate;

// Portable scalar AES-128 / CCRND fallback
pub mod scalar;

// Architecture-specific intrinsics
#[cfg(target_arch = "aarch64")]
pub mod aarch64;

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

// Unified implementations (architecture-independent logic)
pub mod eval;
pub mod exec;
pub mod garb;
pub mod lockstep;

// Re-export types at crate root
pub use eval::EvaluationInstanceImpl as EvaluationInstance;
pub use exec::CleartextExecutionInstance as ExecutionInstance;
pub use garb::GarblingInstanceImpl as GarblingInstance;
pub use lockstep::{LockstepGarbler, preferred_lockstep_width};
pub use types::{BlockExecError, Ciphertext, Label, expand_seed, xor_bytes};

// Re-export input translation types and functions
pub use input_translate::{
    BitLabel, ByteLabel, InputTranslationMaterial, generate_input_translation_material,
    translate_input, wide_hash_8x,
};

// Re-export output translation types and functions
pub use output_translate::{
    OutputTranslationCiphertext, OutputTranslationError, OutputTranslationMaterial,
    generate_output_translation_material, translate_output, wide_hash_2x,
};

use traits::{
    EvaluationInstanceConfig, ExecutionInstanceConfig, GarblingInstanceConfig, GobbleEngine,
};

/// Primary engine for garbling, executing, and evaluating circuits.
///
/// This is the main entry point for using the gobble crate. It implements
/// the [`GobbleEngine`] trait and provides factory methods for creating
/// garbling, execution, and evaluation instances.
#[derive(Debug)]
pub struct Engine;

impl GobbleEngine for Engine {
    fn new() -> Self {
        Self
    }

    type GarblingInstance = GarblingInstance;
    type EvaluationInstance = EvaluationInstance;
    type ExecutionInstance = ExecutionInstance;

    fn new_garbling_instance<'labels>(
        &self,
        config: GarblingInstanceConfig<'labels>,
    ) -> Self::GarblingInstance {
        GarblingInstance::new(config)
    }

    fn new_execution_instance<'values>(
        &self,
        config: ExecutionInstanceConfig<'values>,
    ) -> Self::ExecutionInstance {
        ExecutionInstance::new(config)
    }

    fn new_evaluation_instance<'labels>(
        &self,
        config: EvaluationInstanceConfig<'labels>,
    ) -> Self::EvaluationInstance {
        EvaluationInstance::new(config)
    }
}

#[cfg(test)]
pub(crate) mod kat_vectors {
    use aes::Aes128;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};

    use crate::types::xor_bytes;

    /// Fixed AES-128 key for cross-arch CCRND golden KATs.
    pub(crate) const KAT_KEY: [u8; 16] = [0x2Bu8; 16];

    /// Fixed public `S` value for cross-arch CCRND golden KATs.
    pub(crate) const KAT_PUBLIC_S: [u8; 16] = [
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA,
        0xBE,
    ];

    /// Independent reference CCRND using the `aes` crate and explicit byte-level `sigma`.
    pub(crate) fn reference_ccrnd(
        x: [u8; 16],
        tweak: [u8; 16],
        key: &[u8; 16],
        public_s: [u8; 16],
    ) -> [u8; 16] {
        let input = xor_bytes(xor_bytes(x, public_s), tweak);
        let mut lin = [0u8; 16];
        for i in 0..8 {
            lin[i] = input[i] ^ input[i + 8];
            lin[i + 8] = input[i];
        }
        let cipher = Aes128::new(key.into());
        let mut block = lin.into();
        cipher.encrypt_block(&mut block);
        let encrypted: [u8; 16] = block.into();
        xor_bytes(encrypted, lin)
    }

    /// Cross-arch CCRND golden KATs: `(x, tweak, expected_output)`.
    ///
    /// Independently verified against OpenSSL AES-128 + `sigma`, `aes::Aes128` + `sigma`,
    /// `scalar`, `aarch64`, and `x86_64`.
    pub(crate) const KAT_CASES: [([u8; 16], [u8; 16], [u8; 16]); 5] = [
        (
            [0u8; 16],
            [0u8; 16],
            [
                0xBB, 0xC6, 0x70, 0x31, 0x00, 0x82, 0xF5, 0x04, 0x2B, 0x91, 0x4E, 0xBE, 0x72, 0x3D,
                0x36, 0x43,
            ],
        ),
        (
            [0xFFu8; 16],
            [0u8; 16],
            [
                0x1B, 0xAD, 0xB4, 0x19, 0x1E, 0xCF, 0xA4, 0x3C, 0x3E, 0x04, 0x7B, 0x03, 0x2A, 0x8F,
                0x2D, 0x48,
            ],
        ),
        (
            [0u8; 16],
            [0xFFu8; 16],
            [
                0x1B, 0xAD, 0xB4, 0x19, 0x1E, 0xCF, 0xA4, 0x3C, 0x3E, 0x04, 0x7B, 0x03, 0x2A, 0x8F,
                0x2D, 0x48,
            ],
        ),
        (
            [0x42u8; 16],
            [0x99u8; 16],
            [
                0x4B, 0x24, 0xF0, 0x3F, 0xD4, 0xBE, 0x31, 0xCF, 0x7E, 0x66, 0x04, 0x90, 0xFE, 0x12,
                0xEE, 0x6C,
            ],
        ),
        (
            [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
                0x32, 0x10,
            ],
            [
                0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45,
                0x23, 0x01,
            ],
            [
                0x29, 0x42, 0x4A, 0xFC, 0xDE, 0xB0, 0x69, 0xBB, 0x7E, 0x56, 0x70, 0x78, 0x64, 0xD7,
                0xF6, 0x57,
            ],
        ),
    ];
}

#[cfg(test)]
mod tests {
    // Fixes an unused dev-dependency warning.
    use criterion as _;

    use bitvec::vec::BitVec;
    use rand::Rng;

    use super::*;
    use crate::traits::{
        EvaluationInstance as EvaluationInstanceTrait, ExecutionInstance as ExecutionInstanceTrait,
        GarblingInstance as GarblingInstanceTrait,
    };

    /// Builds a mixed XOR/AND circuit exercising constants (0, 1), primary inputs,
    /// in-place wire overwrite (`out == in1`, `out == in2`), self-operand (`in1 == in2`),
    /// and wire addresses crossing 64-bit `BitVec` word boundaries.
    fn build_mixed_circuit(
        scratch_space: u32,
        num_inputs: usize,
        num_gates: usize,
        seed: u64,
    ) -> (Vec<[u32; 3]>, Vec<u8>, Vec<u64>) {
        use rand_chacha::ChaCha20Rng;
        use rand_chacha::rand_core::SeedableRng;

        let mut rng_seed = [0u8; 32];
        rng_seed[0..8].copy_from_slice(&seed.to_le_bytes());
        let mut rng = ChaCha20Rng::from_seed(rng_seed);

        let first_scratch = (2 + num_inputs) as u32;
        assert!(scratch_space > first_scratch + 16);

        let mut gates = Vec::with_capacity(num_gates);
        let mut types = vec![0u8; num_gates.div_ceil(8)];
        let mut live_limit = first_scratch;

        for i in 0..num_gates {
            let mut r = [0u8; 16];
            rng.fill_bytes(&mut r);
            let r0 = u32::from_le_bytes(r[0..4].try_into().unwrap());
            let r1 = u32::from_le_bytes(r[4..8].try_into().unwrap());
            let r2 = u32::from_le_bytes(r[8..12].try_into().unwrap());

            let in1 = r0 % live_limit;
            let in2 = if i % 17 == 0 { in1 } else { r1 % live_limit };
            let out = if live_limit < scratch_space {
                let slot = live_limit;
                live_limit += 1;
                slot
            } else if i % 11 == 0 && in1 >= first_scratch {
                in1
            } else if i % 13 == 0 && in2 >= first_scratch {
                in2
            } else {
                first_scratch + (r2 % (scratch_space - first_scratch))
            };

            let is_and = (r[12] & 1) == 1;
            if is_and {
                types[i / 8] |= 1 << (i % 8);
            }
            gates.push([in1, in2, out]);
        }

        let outputs: Vec<u64> = (first_scratch..live_limit).map(u64::from).collect();
        (gates, types, outputs)
    }

    fn is_and_gate(types: &[u8], idx: usize) -> bool {
        ((types[idx / 8] >> (idx % 8)) & 1) != 0
    }

    #[test]
    fn test_garble_eval_exec_parity_single_vs_block_and_hw_vs_scalar() {
        let scratch_space = 140u32; // crosses 64-bit BitVec word boundaries (0..64..128..140)
        let num_inputs = 24usize;
        let num_gates = 317usize; // intentionally not a multiple of 8
        let (gates, types, outputs) = build_mixed_circuit(scratch_space, num_inputs, num_gates, 7);

        let (input_false_labels_wrapped, delta_wrapped) =
            expand_seed([0x11u8; 32], num_inputs as u32);
        let input_false_labels: Vec<[u8; 16]> = input_false_labels_wrapped
            .into_iter()
            .map(Into::into)
            .collect();
        let delta: [u8; 16] = delta_wrapped.into();

        let aes128_key = [
            0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF,
            0x4F, 0x3C,
        ];
        let public_s = [
            0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC,
            0xBA, 0x98,
        ];
        let constant_zero_label = [0x10u8; 16];
        let constant_one_label = [0x21u8; 16];

        let garb_config = GarblingInstanceConfig {
            scratch_space,
            delta,
            primary_input_false_labels: &input_false_labels,
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
        };

        // 1. Hardware single-gate garbling
        let mut g_hw_single = GarblingInstance::new(garb_config);
        let mut cts_hw_single: Vec<[u8; 16]> = Vec::new();
        for (i, &[in1, in2, out]) in gates.iter().enumerate() {
            if is_and_gate(&types, i) {
                let ct = g_hw_single.feed_and_gate(in1 as usize, in2 as usize, out as usize);
                cts_hw_single.push(ct.into());
            } else {
                g_hw_single.feed_xor_gate(in1 as usize, in2 as usize, out as usize);
            }
        }

        // 2. Hardware block-level garbling (split across 2 uneven blocks to verify gate_ctr continuity)
        let split = 133usize;
        let mut block1_types = vec![0u8; split.div_ceil(8)];
        let mut block2_types = vec![0u8; (num_gates - split).div_ceil(8)];
        for i in 0..split {
            if is_and_gate(&types, i) {
                block1_types[i / 8] |= 1 << (i % 8);
            }
        }
        for i in split..num_gates {
            if is_and_gate(&types, i) {
                let j = i - split;
                block2_types[j / 8] |= 1 << (j % 8);
            }
        }

        let mut g_hw_block = GarblingInstance::new(garb_config);
        let mut cts_hw_block = vec![[0u8; 16]; num_gates];
        let n1 = g_hw_block
            .garble_block_v5c(&gates[..split], &block1_types, &mut cts_hw_block)
            .expect("block 1 garble");
        let n2 = g_hw_block
            .garble_block_v5c(&gates[split..], &block2_types, &mut cts_hw_block[n1..])
            .expect("block 2 garble");
        cts_hw_block.truncate(n1 + n2);

        // 3. Scalar single-gate garbling
        let mut g_sc_single = GarblingInstance::new_scalar(garb_config);
        let mut cts_sc_single: Vec<[u8; 16]> = Vec::new();
        for (i, &[in1, in2, out]) in gates.iter().enumerate() {
            if is_and_gate(&types, i) {
                let ct = g_sc_single.feed_and_gate(in1 as usize, in2 as usize, out as usize);
                cts_sc_single.push(ct.into());
            } else {
                g_sc_single.feed_xor_gate(in1 as usize, in2 as usize, out as usize);
            }
        }

        // 4. Scalar block-level garbling
        let mut g_sc_block = GarblingInstance::new_scalar(garb_config);
        let mut cts_sc_block = vec![[0u8; 16]; num_gates];
        let sn = g_sc_block
            .garble_block_v5c(&gates, &types, &mut cts_sc_block)
            .expect("scalar block garble");
        cts_sc_block.truncate(sn);

        // All four garbling paths must produce bit-identical ciphertext streams.
        assert_eq!(cts_hw_single, cts_hw_block);
        assert_eq!(cts_hw_single, cts_sc_single);
        assert_eq!(cts_hw_single, cts_sc_block);

        // Evaluate across multiple witness assignments and compare against cleartext execution.
        let mut rng = rand::rng();
        for trial in 0..8 {
            let mut input_bits = BitVec::with_capacity(num_inputs);
            for bit_i in 0..num_inputs {
                let bit = match trial {
                    0 => false,
                    1 => true,
                    2 => bit_i % 2 == 0,
                    _ => (rng.next_u32() & 1) == 1,
                };
                input_bits.push(bit);
            }

            // Cleartext execution reference
            let mut exec = ExecutionInstance::new(ExecutionInstanceConfig {
                scratch_space,
                input_values: &input_bits,
            });
            for (i, &[in1, in2, out]) in gates.iter().enumerate() {
                if is_and_gate(&types, i) {
                    exec.feed_and_gate(in1 as usize, in2 as usize, out as usize);
                } else {
                    exec.feed_xor_gate(in1 as usize, in2 as usize, out as usize);
                }
            }
            let mut expected_values = vec![false; outputs.len()];
            exec.get_values(&outputs, &mut expected_values);

            let mut expected_values_bv = BitVec::with_capacity(outputs.len());
            for &v in &expected_values {
                expected_values_bv.push(v);
            }
            let mut expected_labels = vec![[0u8; 16]; outputs.len()];
            g_hw_single.get_selected_labels(&outputs, &expected_values_bv, &mut expected_labels);

            let mut expected_labels_block = vec![[0u8; 16]; outputs.len()];
            g_hw_block.get_selected_labels(
                &outputs,
                &expected_values_bv,
                &mut expected_labels_block,
            );
            assert_eq!(expected_labels, expected_labels_block);

            // Selected primary input labels for evaluator
            let selected_input_labels: Vec<[u8; 16]> = input_false_labels
                .iter()
                .zip(input_bits.iter())
                .map(|(&fl, bit)| if *bit { xor_bytes(fl, delta) } else { fl })
                .collect();

            let eval_config = EvaluationInstanceConfig {
                scratch_space,
                selected_primary_input_labels: &selected_input_labels,
                selected_primary_input_values: &input_bits,
                aes128_key,
                public_s,
                constant_zero_label,
                constant_one_label,
            };

            // A. Hardware single-gate evaluation
            let mut e_hw_single = EvaluationInstance::new(eval_config);
            let mut ct_pos = 0usize;
            for (i, &[in1, in2, out]) in gates.iter().enumerate() {
                if is_and_gate(&types, i) {
                    e_hw_single.feed_and_gate(
                        in1 as usize,
                        in2 as usize,
                        out as usize,
                        Ciphertext::from(cts_hw_single[ct_pos]),
                    );
                    ct_pos += 1;
                } else {
                    e_hw_single.feed_xor_gate(in1 as usize, in2 as usize, out as usize);
                }
            }

            // B. Hardware block-level evaluation (2 uneven blocks)
            let mut e_hw_block = EvaluationInstance::new(eval_config);
            let en1 = e_hw_block
                .eval_block_v5c(&gates[..split], &block1_types, &cts_hw_block)
                .expect("block 1 eval");
            let en2 = e_hw_block
                .eval_block_v5c(&gates[split..], &block2_types, &cts_hw_block[en1..])
                .expect("block 2 eval");
            assert_eq!(en1 + en2, cts_hw_block.len());

            // C. Scalar single-gate evaluation
            let mut e_sc_single = EvaluationInstance::new_scalar(eval_config);
            let mut ct_pos_sc = 0usize;
            for (i, &[in1, in2, out]) in gates.iter().enumerate() {
                if is_and_gate(&types, i) {
                    e_sc_single.feed_and_gate(
                        in1 as usize,
                        in2 as usize,
                        out as usize,
                        Ciphertext::from(cts_sc_single[ct_pos_sc]),
                    );
                    ct_pos_sc += 1;
                } else {
                    e_sc_single.feed_xor_gate(in1 as usize, in2 as usize, out as usize);
                }
            }

            // D. Scalar block-level evaluation
            let mut e_sc_block = EvaluationInstance::new_scalar(eval_config);
            let en_sc = e_sc_block
                .eval_block_v5c(&gates, &types, &cts_sc_block)
                .expect("scalar block eval");
            assert_eq!(en_sc, cts_sc_block.len());

            for (name, inst) in [
                ("hw_single", &e_hw_single),
                ("hw_block", &e_hw_block),
                ("sc_single", &e_sc_single),
                ("sc_block", &e_sc_block),
            ] {
                let mut got_values = vec![false; outputs.len()];
                let mut got_labels = vec![[0u8; 16]; outputs.len()];
                inst.get_values(&outputs, &mut got_values);
                inst.get_labels(&outputs, &mut got_labels);
                assert_eq!(
                    got_values, expected_values,
                    "trial {trial} ({name}) output values mismatch"
                );
                assert_eq!(
                    got_labels, expected_labels,
                    "trial {trial} ({name}) output labels mismatch"
                );
            }
        }
    }

    #[test]
    fn test_block_v5c_validation_errors_preserve_state() {
        let garb_config = GarblingInstanceConfig {
            scratch_space: 6,
            delta: [0x5Au8; 16],
            primary_input_false_labels: &[[0x01u8; 16], [0x02u8; 16]],
            aes128_key: [0x2Bu8; 16],
            public_s: [0x3Cu8; 16],
            constant_zero_label: [0x11u8; 16],
            constant_one_label: [0x22u8; 16],
        };
        let input_bits = BitVec::repeat(false, 2);
        let eval_config = EvaluationInstanceConfig {
            scratch_space: 6,
            selected_primary_input_labels: &[[0x01u8; 16], [0x02u8; 16]],
            selected_primary_input_values: &input_bits,
            aes128_key: [0x2Bu8; 16],
            public_s: [0x3Cu8; 16],
            constant_zero_label: [0x11u8; 16],
            constant_one_label: [0x22u8; 16],
        };

        let mut g = GarblingInstance::new(garb_config);
        let mut e = EvaluationInstance::new(eval_config);
        let mut ct_buf = [[0u8; 16]; 4];

        // Empty block succeeds with 0 ciphertexts.
        assert_eq!(g.garble_block_v5c(&[], &[], &mut []).unwrap(), 0);
        assert_eq!(e.eval_block_v5c(&[], &[], &[]).unwrap(), 0);

        // Types too short.
        let gates = [[2, 3, 4]];
        assert_eq!(
            g.garble_block_v5c(&gates, &[], &mut ct_buf),
            Err(BlockExecError::TypesTooShort {
                required: 1,
                actual: 0
            })
        );
        assert_eq!(
            e.eval_block_v5c(&gates, &[], &ct_buf),
            Err(BlockExecError::TypesTooShort {
                required: 1,
                actual: 0
            })
        );

        // Ciphertexts too short for 1 AND gate.
        assert_eq!(
            g.garble_block_v5c(&gates, &[0b1], &mut []),
            Err(BlockExecError::CiphertextsTooShort {
                required: 1,
                actual: 0
            })
        );
        assert_eq!(
            e.eval_block_v5c(&gates, &[0b1], &[]),
            Err(BlockExecError::CiphertextsTooShort {
                required: 1,
                actual: 0
            })
        );

        // Out-of-bounds wire address in second gate must leave state completely unchanged.
        let bad_gates = [[2, 3, 4], [2, 6, 5]];
        assert_eq!(
            g.garble_block_v5c(&bad_gates, &[0b11], &mut ct_buf),
            Err(BlockExecError::AddressOutOfBounds {
                gate_index: 1,
                address: 6,
                working_space_len: 6,
            })
        );
        assert_eq!(
            e.eval_block_v5c(&bad_gates, &[0b11], &ct_buf),
            Err(BlockExecError::AddressOutOfBounds {
                gate_index: 1,
                address: 6,
                working_space_len: 6,
            })
        );

        // Subsequent valid gate must behave identically to a fresh instance (gate_ctr still 0).
        let mut fresh_g = GarblingInstance::new(garb_config);
        let ct_expected = fresh_g.feed_and_gate(2, 3, 4);
        let written = g.garble_block_v5c(&gates, &[0b1], &mut ct_buf).unwrap();
        assert_eq!(written, 1);
        assert_eq!(ct_buf[0], <[u8; 16]>::from(ct_expected));

        let consumed = e.eval_block_v5c(&gates, &[0b1], &ct_buf[..1]).unwrap();
        assert_eq!(consumed, 1);
        let mut g_label = [[0u8; 16]; 1];
        let mut e_label = [[0u8; 16]; 1];
        g.get_selected_labels(&[4], &BitVec::repeat(false, 1), &mut g_label);
        e.get_labels(&[4], &mut e_label);
        assert_eq!(e_label, g_label);
    }

    #[test]
    fn test_boundary_dirty_padding_bits_oob_variants_and_exact_preservation() {
        let garb_config = GarblingInstanceConfig {
            scratch_space: 6,
            delta: [0x5Au8; 16],
            primary_input_false_labels: &[[0x01u8; 16], [0x02u8; 16]],
            aes128_key: [0x2Bu8; 16],
            public_s: [0x3Cu8; 16],
            constant_zero_label: [0x11u8; 16],
            constant_one_label: [0x22u8; 16],
        };
        let mut input_bits = BitVec::with_capacity(2);
        input_bits.push(true);
        input_bits.push(false);
        let selected_inputs = [xor_bytes([0x01u8; 16], [0x5Au8; 16]), [0x02u8; 16]];
        let eval_config = EvaluationInstanceConfig {
            scratch_space: 6,
            selected_primary_input_labels: &selected_inputs,
            selected_primary_input_values: &input_bits,
            aes128_key: [0x2Bu8; 16],
            public_s: [0x3Cu8; 16],
            constant_zero_label: [0x11u8; 16],
            constant_one_label: [0x22u8; 16],
        };

        // 1. Dirty trailing padding bits in `types` (3 gates -> bits 3..7 are dirty 1s).
        // Gate 0 = AND (bit 0 = 1), Gate 1 = XOR (bit 1 = 0), Gate 2 = AND (bit 2 = 1) => 2 ANDs total.
        let dirty_types = [0b1111_1101u8];
        let v5c_gates = [[2, 3, 4], [4, 2, 5], [5, 3, 4]];
        let in1 = [2u32, 4, 5];
        let in2 = [3u32, 2, 3];
        let out = [4u32, 5, 4];

        let mut g_v5c = GarblingInstance::new(garb_config);
        let mut ct_v5c = [[0xEEu8; 16]; 2]; // exact capacity for 2 ANDs (not 7!)
        assert_eq!(
            g_v5c
                .garble_block_v5c(&v5c_gates, &dirty_types, &mut ct_v5c)
                .unwrap(),
            2
        );

        let mut g_soa = GarblingInstance::new(garb_config);
        let mut ct_soa = vec![0xABu8; 3]; // intentionally unaligned prefix
        assert_eq!(
            g_soa
                .garble_soa_block(&in1, &in2, &out, &dirty_types, &mut ct_soa)
                .unwrap(),
            2
        );
        assert_eq!(&ct_soa[..3], &[0xABu8; 3]);
        assert_eq!(ct_soa.len(), 3 + 32);
        assert_eq!(&ct_soa[3..19], &ct_v5c[0]);
        assert_eq!(&ct_soa[19..35], &ct_v5c[1]);

        let mut e_v5c = EvaluationInstance::new(eval_config);
        assert_eq!(
            e_v5c
                .eval_block_v5c(&v5c_gates, &dirty_types, &ct_v5c)
                .unwrap(),
            2
        );

        let mut e_soa = EvaluationInstance::new(eval_config);
        assert_eq!(
            e_soa
                .eval_soa_block(&in1, &in2, &out, &dirty_types, &ct_soa[3..])
                .unwrap(),
            2
        );

        let all_wires = [0u64, 1, 2, 3, 4, 5];
        let mut v5c_lbls = [[0u8; 16]; 6];
        let mut soa_lbls = [[0u8; 16]; 6];
        let mut v5c_vals = [false; 6];
        let mut soa_vals = [false; 6];
        e_v5c.get_labels(&all_wires, &mut v5c_lbls);
        e_soa.get_labels(&all_wires, &mut soa_lbls);
        e_v5c.get_values(&all_wires, &mut v5c_vals);
        e_soa.get_values(&all_wires, &mut soa_vals);
        assert_eq!(v5c_lbls, soa_lbls);
        assert_eq!(v5c_vals, soa_vals);

        // 2. OOB on in1, in2, out, and u32::MAX must preserve exact wire labels, wire values, and ct buffers.
        let mut g_err = GarblingInstance::new(garb_config);
        let mut e_err = EvaluationInstance::new(eval_config);

        let mut g_init_lbls = [[0u8; 16]; 6];
        let mut e_init_lbls = [[0u8; 16]; 6];
        let mut e_init_vals = [false; 6];
        let zeros = BitVec::repeat(false, 6);
        g_err.get_selected_labels(&all_wires, &zeros, &mut g_init_lbls);
        e_err.get_labels(&all_wires, &mut e_init_lbls);
        e_err.get_values(&all_wires, &mut e_init_vals);

        let ct_sentinel = [[0xC3u8; 16]; 2];
        let mut ct_v5c_buf = ct_sentinel;
        let ct_vec_sentinel = vec![0x77u8; 5];
        let mut ct_soa_buf = ct_vec_sentinel.clone();
        let eval_ct_bytes = [0u8; 32];

        for (bad_gate, expected_addr) in [
            ([6u32, 3, 5], 6u32),         // in1 OOB
            ([2, 6, 5], 6u32),            // in2 OOB
            ([2, 3, 6], 6u32),            // out OOB
            ([u32::MAX, 3, 5], u32::MAX), // in1 u32::MAX
            ([2, u32::MAX, 5], u32::MAX), // in2 u32::MAX
            ([2, 3, u32::MAX], u32::MAX), // out u32::MAX
        ] {
            let block = [[2, 3, 4], bad_gate];
            let s_in1 = [2, bad_gate[0]];
            let s_in2 = [3, bad_gate[1]];
            let s_out = [4, bad_gate[2]];

            let expected_err = Err(BlockExecError::AddressOutOfBounds {
                gate_index: 1,
                address: expected_addr,
                working_space_len: 6,
            });
            assert_eq!(
                g_err.garble_block_v5c(&block, &[0b11], &mut ct_v5c_buf),
                expected_err
            );
            assert_eq!(
                e_err.eval_block_v5c(&block, &[0b11], &ct_v5c_buf),
                expected_err
            );
            assert_eq!(
                g_err.garble_soa_block(&s_in1, &s_in2, &s_out, &[0b11], &mut ct_soa_buf),
                expected_err
            );
            assert_eq!(
                e_err.eval_soa_block(&s_in1, &s_in2, &s_out, &[0b11], &eval_ct_bytes),
                expected_err
            );

            // Ciphertext buffers, wire labels, and wire values must be byte-for-byte unchanged.
            assert_eq!(ct_v5c_buf, ct_sentinel);
            assert_eq!(ct_soa_buf, ct_vec_sentinel);

            let mut g_now_lbls = [[0u8; 16]; 6];
            let mut e_now_lbls = [[0u8; 16]; 6];
            let mut e_now_vals = [false; 6];
            g_err.get_selected_labels(&all_wires, &zeros, &mut g_now_lbls);
            e_err.get_labels(&all_wires, &mut e_now_lbls);
            e_err.get_values(&all_wires, &mut e_now_vals);
            assert_eq!(g_now_lbls, g_init_lbls);
            assert_eq!(e_now_lbls, e_init_lbls);
            assert_eq!(e_now_vals, e_init_vals);
        }

        // 3. Mismatched SoA lengths and short ciphertext byte slice errors.
        assert_eq!(
            g_err.garble_soa_block(&[2, 3], &[3], &[4, 5], &[0b11], &mut ct_soa_buf),
            Err(BlockExecError::MismatchedSoaLengths {
                in1_len: 2,
                in2_len: 1,
                out_len: 2,
            })
        );
        assert_eq!(
            e_err.eval_soa_block(&[2], &[3], &[4], &[0b1], &[0u8; 15]),
            Err(BlockExecError::CiphertextBytesTooShort {
                required_bytes: 16,
                actual_bytes: 15,
            })
        );
    }

    #[test]
    fn test_soa_block_hw_and_scalar_parity_against_v5c_block() {
        let scratch_space = 136u32;
        let num_inputs = 18usize;
        let num_gates = 263usize;
        let (gates, types, outputs) = build_mixed_circuit(scratch_space, num_inputs, num_gates, 99);
        let in1: Vec<u32> = gates.iter().map(|g| g[0]).collect();
        let in2: Vec<u32> = gates.iter().map(|g| g[1]).collect();
        let out: Vec<u32> = gates.iter().map(|g| g[2]).collect();

        let (input_false_labels_wrapped, delta_wrapped) =
            expand_seed([0x77u8; 32], num_inputs as u32);
        let input_false_labels: Vec<[u8; 16]> = input_false_labels_wrapped
            .into_iter()
            .map(Into::into)
            .collect();
        let delta: [u8; 16] = delta_wrapped.into();
        let aes128_key = [0x31u8; 16];
        let public_s = [0x52u8; 16];
        let constant_zero_label = [0x19u8; 16];
        let constant_one_label = [0x28u8; 16];

        let garb_config = GarblingInstanceConfig {
            scratch_space,
            delta,
            primary_input_false_labels: &input_false_labels,
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
        };

        let mut g_v5c = GarblingInstance::new(garb_config);
        let mut cts_v5c = vec![[0u8; 16]; num_gates];
        let n_v5c = g_v5c
            .garble_block_v5c(&gates, &types, &mut cts_v5c)
            .unwrap();
        cts_v5c.truncate(n_v5c);
        let expected_ct_bytes: Vec<u8> = cts_v5c.iter().flat_map(|c| c.iter().copied()).collect();

        let mut g_soa_hw = GarblingInstance::new(garb_config);
        let mut cts_soa_hw = Vec::new();
        assert_eq!(
            g_soa_hw
                .garble_soa_block(&in1, &in2, &out, &types, &mut cts_soa_hw)
                .unwrap(),
            n_v5c
        );

        let mut g_soa_sc = GarblingInstance::new_scalar(garb_config);
        let mut cts_soa_sc = Vec::new();
        assert_eq!(
            g_soa_sc
                .garble_soa_block(&in1, &in2, &out, &types, &mut cts_soa_sc)
                .unwrap(),
            n_v5c
        );

        assert_eq!(cts_soa_hw, expected_ct_bytes);
        assert_eq!(cts_soa_sc, expected_ct_bytes);

        let mut input_bits = BitVec::with_capacity(num_inputs);
        for i in 0..num_inputs {
            input_bits.push(i % 3 == 1);
        }
        let selected_input_labels: Vec<[u8; 16]> = input_false_labels
            .iter()
            .zip(input_bits.iter())
            .map(|(&fl, bit)| if *bit { xor_bytes(fl, delta) } else { fl })
            .collect();

        let eval_config = EvaluationInstanceConfig {
            scratch_space,
            selected_primary_input_labels: &selected_input_labels,
            selected_primary_input_values: &input_bits,
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
        };

        let mut e_v5c = EvaluationInstance::new(eval_config);
        assert_eq!(
            e_v5c.eval_block_v5c(&gates, &types, &cts_v5c).unwrap(),
            n_v5c
        );

        let mut e_soa_hw = EvaluationInstance::new(eval_config);
        assert_eq!(
            e_soa_hw
                .eval_soa_block(&in1, &in2, &out, &types, &cts_soa_hw)
                .unwrap(),
            n_v5c
        );

        let mut e_soa_sc = EvaluationInstance::new_scalar(eval_config);
        assert_eq!(
            e_soa_sc
                .eval_soa_block(&in1, &in2, &out, &types, &cts_soa_sc)
                .unwrap(),
            n_v5c
        );

        let mut v5c_vals = vec![false; outputs.len()];
        let mut hw_vals = vec![false; outputs.len()];
        let mut sc_vals = vec![false; outputs.len()];
        let mut v5c_lbls = vec![[0u8; 16]; outputs.len()];
        let mut hw_lbls = vec![[0u8; 16]; outputs.len()];
        let mut sc_lbls = vec![[0u8; 16]; outputs.len()];

        e_v5c.get_values(&outputs, &mut v5c_vals);
        e_soa_hw.get_values(&outputs, &mut hw_vals);
        e_soa_sc.get_values(&outputs, &mut sc_vals);
        e_v5c.get_labels(&outputs, &mut v5c_lbls);
        e_soa_hw.get_labels(&outputs, &mut hw_lbls);
        e_soa_sc.get_labels(&outputs, &mut sc_lbls);

        assert_eq!(hw_vals, v5c_vals);
        assert_eq!(sc_vals, v5c_vals);
        assert_eq!(hw_lbls, v5c_lbls);
        assert_eq!(sc_lbls, v5c_lbls);
    }

    #[test]
    fn test_prevalidated_soa_block_parity_and_validation() {
        let scratch_space = 140u32;
        let num_inputs = 20usize;
        let num_gates = 325usize; // 5 full 64-gate words + 5-gate tail
        let (gates, mut types, outputs) =
            build_mixed_circuit(scratch_space, num_inputs, num_gates, 4242);
        // Word 0 (gates 0..64): pure XOR; Word 1 (gates 64..128): pure AND; Words 2..5: mixed.
        for b in &mut types[0..8] {
            *b = 0x00;
        }
        for b in &mut types[8..16] {
            *b = 0xFF;
        }
        // Set dirty trailing padding bits in final byte (bits 5..7) to verify they are ignored.
        *types.last_mut().unwrap() |= 0b1110_0000;

        let in1: Vec<u32> = gates.iter().map(|g| g[0]).collect();
        let in2: Vec<u32> = gates.iter().map(|g| g[1]).collect();
        let out: Vec<u32> = gates.iter().map(|g| g[2]).collect();
        let expected_and_count: usize = (0..num_gates)
            .filter(|&i| ((types[i / 8] >> (i % 8)) & 1) != 0)
            .count();

        let (input_false_labels_wrapped, delta_wrapped) =
            expand_seed([0x88u8; 32], num_inputs as u32);
        let input_false_labels: Vec<[u8; 16]> = input_false_labels_wrapped
            .into_iter()
            .map(Into::into)
            .collect();
        let delta: [u8; 16] = delta_wrapped.into();
        let aes128_key = [0x41u8; 16];
        let public_s = [0x62u8; 16];
        let constant_zero_label = [0x15u8; 16];
        let constant_one_label = [0x26u8; 16];

        let garb_config = GarblingInstanceConfig {
            scratch_space,
            delta,
            primary_input_false_labels: &input_false_labels,
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
        };

        let mut g_ref = GarblingInstance::new(garb_config);
        let mut cts_ref = Vec::new();
        let n_ref = g_ref
            .garble_soa_block(&in1, &in2, &out, &types, &mut cts_ref)
            .unwrap();
        assert_eq!(n_ref, expected_and_count);

        // Prevalidated hardware (with unaligned prefix + generous expected_and_count slack)
        let prefix = [0xCCu8; 5];
        let mut g_pre_hw = GarblingInstance::new(garb_config);
        let mut cts_pre_hw = prefix.to_vec();
        let n_pre_hw = g_pre_hw
            .garble_soa_block_prevalidated(
                &in1,
                &in2,
                &out,
                &types,
                expected_and_count + 7,
                scratch_space,
                &mut cts_pre_hw,
            )
            .unwrap();
        assert_eq!(n_pre_hw, expected_and_count);
        assert_eq!(&cts_pre_hw[..prefix.len()], &prefix);
        assert_eq!(&cts_pre_hw[prefix.len()..], cts_ref.as_slice());

        // Prevalidated scalar
        let mut g_pre_sc = GarblingInstance::new_scalar(garb_config);
        let mut cts_pre_sc = Vec::new();
        let n_pre_sc = g_pre_sc
            .garble_soa_block_prevalidated(
                &in1,
                &in2,
                &out,
                &types,
                expected_and_count,
                scratch_space,
                &mut cts_pre_sc,
            )
            .unwrap();
        assert_eq!(n_pre_sc, expected_and_count);
        assert_eq!(cts_pre_sc, cts_ref);

        // Evaluate via both validated and prevalidated (hardware + scalar)
        let mut input_bits = BitVec::with_capacity(num_inputs);
        for i in 0..num_inputs {
            input_bits.push(i % 2 == 1);
        }
        let selected_input_labels: Vec<[u8; 16]> = input_false_labels
            .iter()
            .zip(input_bits.iter())
            .map(|(&fl, bit)| if *bit { xor_bytes(fl, delta) } else { fl })
            .collect();
        let eval_config = EvaluationInstanceConfig {
            scratch_space,
            selected_primary_input_labels: &selected_input_labels,
            selected_primary_input_values: &input_bits,
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
        };

        let mut e_ref = EvaluationInstance::new(eval_config);
        assert_eq!(
            e_ref
                .eval_soa_block(&in1, &in2, &out, &types, &cts_ref)
                .unwrap(),
            expected_and_count
        );

        let mut e_pre_hw = EvaluationInstance::new(eval_config);
        assert_eq!(
            e_pre_hw
                .eval_soa_block_prevalidated(
                    &in1,
                    &in2,
                    &out,
                    &types,
                    expected_and_count,
                    scratch_space,
                    &cts_pre_hw[prefix.len()..],
                )
                .unwrap(),
            expected_and_count
        );

        let mut e_pre_sc = EvaluationInstance::new_scalar(eval_config);
        assert_eq!(
            e_pre_sc
                .eval_soa_block_prevalidated(
                    &in1,
                    &in2,
                    &out,
                    &types,
                    expected_and_count,
                    scratch_space,
                    &cts_pre_sc,
                )
                .unwrap(),
            expected_and_count
        );

        let mut ref_vals = vec![false; outputs.len()];
        let mut hw_vals = vec![false; outputs.len()];
        let mut sc_vals = vec![false; outputs.len()];
        let mut ref_lbls = vec![[0u8; 16]; outputs.len()];
        let mut hw_lbls = vec![[0u8; 16]; outputs.len()];
        let mut sc_lbls = vec![[0u8; 16]; outputs.len()];

        e_ref.get_values(&outputs, &mut ref_vals);
        e_pre_hw.get_values(&outputs, &mut hw_vals);
        e_pre_sc.get_values(&outputs, &mut sc_vals);
        e_ref.get_labels(&outputs, &mut ref_lbls);
        e_pre_hw.get_labels(&outputs, &mut hw_lbls);
        e_pre_sc.get_labels(&outputs, &mut sc_lbls);

        assert_eq!(hw_vals, ref_vals);
        assert_eq!(sc_vals, ref_vals);
        assert_eq!(hw_lbls, ref_lbls);
        assert_eq!(sc_lbls, ref_lbls);

        // O(1) validation errors on prevalidated paths must reject cleanly without mutating state.
        let mut g_err = GarblingInstance::new(garb_config);
        let mut e_err = EvaluationInstance::new(eval_config);
        let sentinel = vec![0x99u8; 9];
        let mut ct_buf = sentinel.clone();

        assert_eq!(
            g_err.garble_soa_block_prevalidated(
                &[2, 3],
                &[3],
                &[4, 5],
                &[0b11],
                2,
                scratch_space,
                &mut ct_buf
            ),
            Err(BlockExecError::MismatchedSoaLengths {
                in1_len: 2,
                in2_len: 1,
                out_len: 2,
            })
        );
        assert_eq!(
            e_err.eval_soa_block_prevalidated(
                &[2, 3],
                &[3],
                &[4, 5],
                &[0b11],
                2,
                scratch_space,
                &[0u8; 32]
            ),
            Err(BlockExecError::MismatchedSoaLengths {
                in1_len: 2,
                in2_len: 1,
                out_len: 2,
            })
        );
        assert_eq!(
            g_err.garble_soa_block_prevalidated(
                &[2],
                &[3],
                &[4],
                &[],
                1,
                scratch_space,
                &mut ct_buf
            ),
            Err(BlockExecError::TypesTooShort {
                required: 1,
                actual: 0,
            })
        );
        assert_eq!(
            g_err.garble_soa_block_prevalidated(
                &[2],
                &[3],
                &[4],
                &[0b1],
                1,
                scratch_space + 1,
                &mut ct_buf
            ),
            Err(BlockExecError::ScratchSpaceTooLarge {
                requested: scratch_space + 1,
                working_space_len: scratch_space as usize,
            })
        );
        assert_eq!(
            e_err.eval_soa_block_prevalidated(
                &[2],
                &[3],
                &[4],
                &[0b1],
                1,
                scratch_space + 1,
                &[0u8; 16]
            ),
            Err(BlockExecError::ScratchSpaceTooLarge {
                requested: scratch_space + 1,
                working_space_len: scratch_space as usize,
            })
        );
        assert_eq!(
            e_err.eval_soa_block_prevalidated(
                &[2],
                &[3],
                &[4],
                &[0b1],
                1,
                scratch_space,
                &[0u8; 15]
            ),
            Err(BlockExecError::CiphertextBytesTooShort {
                required_bytes: 16,
                actual_bytes: 15,
            })
        );
        assert_eq!(ct_buf, sentinel);
    }
}
