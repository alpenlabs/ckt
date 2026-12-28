//! Integration, compression, Mode-A `ckt-gobble` parity, and fail-closed adversarial tests for `ckt-fmtv6`.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use bitvec::vec::BitVec;
use ckt_fmtv5_types::GateType;
use ckt_fmtv6::{
    CHUNK_INDEX_ENTRY_LEN, ChunkIndexEntry, ChunkKind, CircuitMetadataV6, DEFAULT_CHUNK_GATES,
    DEFAULT_ZSTD_LEVEL, FOOTER_LEN, FORMAT_VERSION, FOURCC_CIDX, FOURCC_GDGT, FOURCC_META,
    FOURCC_OUTS, FooterV6, GadgetCall, GadgetCallExpander, GadgetDef, GadgetTable, HEADER_LEN,
    HEADER_PADDED_LEN, LOCAL_SINK_SLOT, MAGIC, MAX_GADGET_CALLS_DECOMPRESSED_BYTES,
    MAX_GADGET_CHUNK_GATES, NO_SINK_SLOT, ReaderV6, SEC_FLAG_CRITICAL, SECTION_ENTRY_LEN,
    SectionEntry, SemanticIdHasher, TIER3_MAX_BATCH_ANDS, TIER3_MAX_BATCH_GATES,
    TIER4_MAX_SLICE_ANDS, V6Error, ValidatedChunk, WireBinding, WriterV6, compress_wire_bindings,
    compute_container_checksum, decode_flat_chunk, decode_gadget_calls, encode_flat_chunk,
    encode_gadget_calls, encode_gadget_calls_with_zstd, expand_gadget_calls,
};
use ckt_gobble::Engine;
use ckt_gobble::traits::{
    EvaluationInstance, EvaluationInstanceConfig, ExecutionInstance, ExecutionInstanceConfig,
    GarblingInstance, GarblingInstanceConfig, GobbleEngine,
};
use rand::RngExt;
use tempfile::NamedTempFile;

/// Gate triple plus type used as a golden reference stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RefGate {
    in1: u32,
    in2: u32,
    out: u32,
    kind: GateType,
}

/// Builds a 64-bit ripple-carry adder circuit over primary inputs:
/// - `a`: wires `2..66`
/// - `b`: wires `66..130`
/// - `outputs`: 64 sum wires + 1 carry-out wire (`65` outputs)
/// - Includes periodic Mode A dead gates writing to `sink_slot` to validate Mode A parity.
fn build_ripple_adder_64(include_dead_gates: bool) -> (Vec<RefGate>, u64, u32, Vec<u32>) {
    let primary_inputs = 128u64;
    let mut next_wire = (2 + primary_inputs) as u32;
    let sink_slot = next_wire;
    next_wire += 1;

    let mut gates = Vec::new();
    let mut carry = 0u32; // constant false wire 0
    let mut outputs = Vec::with_capacity(65);

    for bit in 0..64u32 {
        let a = 2 + bit;
        let b = 66 + bit;
        let t1 = next_wire;
        let sum = next_wire + 1;
        let t2 = next_wire + 2;
        let t3 = next_wire + 3;
        let cout = next_wire + 4;
        next_wire += 5;

        gates.push(RefGate {
            in1: a,
            in2: b,
            out: t1,
            kind: GateType::XOR,
        });
        gates.push(RefGate {
            in1: t1,
            in2: carry,
            out: sum,
            kind: GateType::XOR,
        });
        gates.push(RefGate {
            in1: a,
            in2: b,
            out: t2,
            kind: GateType::AND,
        });
        gates.push(RefGate {
            in1: t1,
            in2: carry,
            out: t3,
            kind: GateType::AND,
        });
        gates.push(RefGate {
            in1: t2,
            in2: t3,
            out: cout,
            kind: GateType::XOR,
        });

        if include_dead_gates && (bit % 8 == 0) {
            gates.push(RefGate {
                in1: t1,
                in2: cout,
                out: sink_slot,
                kind: GateType::AND,
            });
        }

        outputs.push(sum);
        carry = cout;
    }
    outputs.push(carry);

    (gates, next_wire as u64, sink_slot, outputs)
}

/// Builds a 1-bit full adder `GadgetDef`:
/// local inputs `2=a, 3=b, 4=cin`; outputs `5=sum, 6=cout`; temps `7=t1, 8=t2, 9=t3`.
fn full_adder_gadget(with_dead_gate: bool) -> GadgetDef {
    let mut in1 = vec![2, 7, 2, 7, 8];
    let mut in2 = vec![3, 4, 3, 4, 9];
    let mut out = vec![7, 5, 8, 9, 6];
    let mut types = vec![0b01100u8];
    if with_dead_gate {
        in1.push(7);
        in2.push(6);
        out.push(LOCAL_SINK_SLOT);
        types[0] |= 1 << 5;
    }
    GadgetDef::new(3, 2, 10, in1, in2, out, types).unwrap()
}

/// Collects all gates yielded by `ReaderV6` and verifies monotonic `gate_ctr` and Tier-3/4 bounds.
fn drain_all_gates(reader: &mut ReaderV6) -> Result<Vec<RefGate>, V6Error> {
    let mut out = Vec::new();
    let mut expected_ctr = 0u64;

    while let Some(batch) = reader.next_batch()? {
        assert!(batch.total_gates <= TIER3_MAX_BATCH_GATES);
        assert!(batch.total_and_gates <= TIER3_MAX_BATCH_ANDS);

        let mut batch_gates = 0usize;
        let mut batch_ands = 0usize;
        for chunk in &batch.chunks {
            assert_eq!(chunk.gate_ctr_start(), expected_ctr);
            assert!(chunk.gate_count() <= DEFAULT_CHUNK_GATES.max(65_536));
            assert!((chunk.and_count() as usize) <= TIER4_MAX_SLICE_ANDS);

            let n = chunk.gate_count() as usize;
            batch_gates += n;
            batch_ands += chunk.and_count() as usize;
            expected_ctr += n as u64;

            for i in 0..n {
                out.push(RefGate {
                    in1: chunk.in1()[i],
                    in2: chunk.in2()[i],
                    out: chunk.out()[i],
                    kind: GateType::from_bit(chunk.is_and(i)),
                });
            }
        }
        assert_eq!(batch_gates, batch.total_gates);
        assert_eq!(batch_ands, batch.total_and_gates);
    }

    Ok(out)
}

#[test]
fn mode_a_bit_exact_parity_across_flat_gdgt_and_gobble() {
    let (ref_gates, scratch_space, sink_slot, outputs) = build_ripple_adder_64(true);
    let vk_hash = [0xABu8; 32];

    // 1. Write Flat v6 (default chunk size).
    let flat_file = NamedTempFile::new().unwrap();
    let mut flat_writer =
        WriterV6::create(flat_file.path(), 128, vk_hash, DEFAULT_ZSTD_LEVEL).unwrap();
    flat_writer.set_sink_slot(sink_slot).unwrap();
    for g in &ref_gates {
        flat_writer
            .write_gate(g.in1, g.in2, g.out, g.kind.to_bit())
            .unwrap();
    }
    let flat_meta = flat_writer
        .finalize(scratch_space, sink_slot, &outputs)
        .unwrap();

    // 2. Write Flat v6 with tiny chunks (37 gates) and tiny superblocks (4 KiB) to test boundaries.
    let small_file = NamedTempFile::new().unwrap();
    let mut small_writer =
        WriterV6::create(small_file.path(), 128, vk_hash, DEFAULT_ZSTD_LEVEL).unwrap();
    small_writer.set_chunk_gates(37).unwrap();
    small_writer.set_superblock_bytes(4096).unwrap();
    small_writer.set_sink_slot(sink_slot).unwrap();
    for g in &ref_gates {
        small_writer
            .write_gate(g.in1, g.in2, g.out, g.kind.to_bit())
            .unwrap();
    }
    let small_meta = small_writer
        .finalize(scratch_space, sink_slot, &outputs)
        .unwrap();

    // 3. Write GDGT + GadgetCalls v6 expanding to the EXACT same global gate stream!
    let gdgt_file = NamedTempFile::new().unwrap();
    let mut gdgt_writer =
        WriterV6::create(gdgt_file.path(), 128, vk_hash, DEFAULT_ZSTD_LEVEL).unwrap();
    gdgt_writer.set_sink_slot(sink_slot).unwrap();
    let fa_plain = gdgt_writer
        .register_gadget(full_adder_gadget(false))
        .unwrap();
    let fa_dead = gdgt_writer
        .register_gadget(full_adder_gadget(true))
        .unwrap();
    // Register duplicate to confirm content-addressed deduplication.
    assert_eq!(
        gdgt_writer
            .register_gadget(full_adder_gadget(false))
            .unwrap(),
        fa_plain
    );

    // Build a contiguous-temp 64-bit ripple-carry adder for exact flat vs GDGT identity.
    let mut gdgt_ref_gates = Vec::new();
    let mut next_w = 131u32;
    let mut c_in = 0u32;
    let mut gdgt_outputs = Vec::with_capacity(65);
    for bit in 0..64u32 {
        let a = 2 + bit;
        let b = 66 + bit;
        let sum = next_w;
        let cout = next_w + 1;
        let base = next_w + 2; // t1=base, t2=base+1, t3=base+2
        next_w += 5;

        let with_dead = bit % 8 == 0;
        let gadget_idx = if with_dead { fa_dead } else { fa_plain };

        gdgt_writer
            .write_gadget_call(GadgetCall {
                gadget_idx,
                local_scratch_base: base,
                inputs: vec![WireBinding::Scatter(vec![a, b, c_in])],
                outputs: vec![WireBinding::Span { start: sum, len: 2 }],
            })
            .unwrap();

        gdgt_ref_gates.push(RefGate {
            in1: a,
            in2: b,
            out: base,
            kind: GateType::XOR,
        });
        gdgt_ref_gates.push(RefGate {
            in1: base,
            in2: c_in,
            out: sum,
            kind: GateType::XOR,
        });
        gdgt_ref_gates.push(RefGate {
            in1: a,
            in2: b,
            out: base + 1,
            kind: GateType::AND,
        });
        gdgt_ref_gates.push(RefGate {
            in1: base,
            in2: c_in,
            out: base + 2,
            kind: GateType::AND,
        });
        gdgt_ref_gates.push(RefGate {
            in1: base + 1,
            in2: base + 2,
            out: cout,
            kind: GateType::XOR,
        });
        if with_dead {
            gdgt_ref_gates.push(RefGate {
                in1: base,
                in2: cout,
                out: sink_slot,
                kind: GateType::AND,
            });
        }

        gdgt_outputs.push(sum);
        c_in = cout;
    }
    gdgt_outputs.push(c_in);
    let gdgt_scratch = next_w as u64;
    let gdgt_meta = gdgt_writer
        .finalize(gdgt_scratch, sink_slot, &gdgt_outputs)
        .unwrap();

    // Write matching flat file for `gdgt_ref_gates`.
    let gdgt_flat_file = NamedTempFile::new().unwrap();
    let mut gdgt_flat_writer =
        WriterV6::create(gdgt_flat_file.path(), 128, vk_hash, DEFAULT_ZSTD_LEVEL).unwrap();
    gdgt_flat_writer.set_sink_slot(sink_slot).unwrap();
    for g in &gdgt_ref_gates {
        gdgt_flat_writer
            .write_gate(g.in1, g.in2, g.out, g.kind.to_bit())
            .unwrap();
    }
    let gdgt_flat_meta = gdgt_flat_writer
        .finalize(gdgt_scratch, sink_slot, &gdgt_outputs)
        .unwrap();

    // Two-digest identity checks:
    // Same semantics across different chunk sizes -> identical circuit_semantic_id!
    assert_eq!(
        flat_meta.circuit_semantic_id,
        small_meta.circuit_semantic_id
    );
    // Same semantics across different wire slot allocations AND flat vs GDGT -> identical ID!
    assert_eq!(flat_meta.circuit_semantic_id, gdgt_meta.circuit_semantic_id);
    assert_eq!(
        gdgt_meta.circuit_semantic_id,
        gdgt_flat_meta.circuit_semantic_id
    );
    // Distinct physical files -> distinct container_checksum!
    let flat_md = CircuitMetadataV6::open(flat_file.path()).unwrap();
    let small_md = CircuitMetadataV6::open(small_file.path()).unwrap();
    let gdgt_md = CircuitMetadataV6::open(gdgt_file.path()).unwrap();
    let gdgt_flat_md = CircuitMetadataV6::open(gdgt_flat_file.path()).unwrap();
    assert_ne!(
        flat_md.footer().container_checksum,
        small_md.footer().container_checksum
    );
    assert_ne!(
        gdgt_md.footer().container_checksum,
        gdgt_flat_md.footer().container_checksum
    );
    assert_eq!(gdgt_md.gadget_table().unwrap().len(), 2);

    // Verify decoded gate streams match reference bit-for-bit.
    let mut r_flat = ReaderV6::open_with_threads(flat_file.path(), 2).unwrap();
    assert_eq!(drain_all_gates(&mut r_flat).unwrap(), ref_gates);

    let mut r_small = ReaderV6::open_with_threads(small_file.path(), 4).unwrap();
    assert_eq!(drain_all_gates(&mut r_small).unwrap(), ref_gates);

    let mut r_gdgt = ReaderV6::open_with_threads(gdgt_file.path(), 2).unwrap();
    let gdgt_decoded = drain_all_gates(&mut r_gdgt).unwrap();
    assert_eq!(gdgt_decoded, gdgt_ref_gates);

    // End-to-end Mode A `ckt-gobble` parity: cleartext + garble + evaluate on flat vs GDGT!
    let mut rng = rand::rng();
    let a_val: u64 = 0xDEAD_BEEF_CAFE_BABE;
    let b_val: u64 = 0x1234_5678_9ABC_DEF1;
    let expected_sum = (a_val as u128) + (b_val as u128);

    let mut input_bits = BitVec::with_capacity(128);
    for i in 0..64 {
        input_bits.push(((a_val >> i) & 1) != 0);
    }
    for i in 0..64 {
        input_bits.push(((b_val >> i) & 1) != 0);
    }

    let delta: [u8; 16] = rng.random();
    let aes128_key: [u8; 16] = rng.random();
    let public_s: [u8; 16] = rng.random();
    let constant_zero_label: [u8; 16] = rng.random();
    let constant_one_label: [u8; 16] = rng.random();
    let primary_input_false_labels: Vec<[u8; 16]> = (0..128).map(|_| rng.random()).collect();

    let selected_labels: Vec<[u8; 16]> = primary_input_false_labels
        .iter()
        .enumerate()
        .map(|(i, false_lbl)| {
            if input_bits[i] {
                let mut t = *false_lbl;
                for (x, d) in t.iter_mut().zip(delta.iter()) {
                    *x ^= *d;
                }
                t
            } else {
                *false_lbl
            }
        })
        .collect();

    let engine = Engine::new();
    let out_wires_u64: Vec<u64> = gdgt_outputs.iter().map(|&w| w as u64).collect();

    struct GobbleRunOutput {
        ciphertexts: Vec<[u8; 16]>,
        eval_labels: Vec<[u8; 16]>,
        exec_vals: Vec<bool>,
        eval_vals: Vec<bool>,
    }

    let run_gobble = |path: &std::path::Path| -> GobbleRunOutput {
        let mut reader = ReaderV6::open_with_threads(path, 2).unwrap();
        let scratch = reader.meta().scratch_space as u32;

        let mut exec = engine.new_execution_instance(ExecutionInstanceConfig {
            scratch_space: scratch,
            input_values: &input_bits,
        });
        let mut garb = engine.new_garbling_instance(GarblingInstanceConfig {
            scratch_space: scratch,
            delta,
            primary_input_false_labels: &primary_input_false_labels,
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
        });
        let mut eval = engine.new_evaluation_instance(EvaluationInstanceConfig {
            scratch_space: scratch,
            selected_primary_input_labels: &selected_labels,
            selected_primary_input_values: &input_bits,
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
        });

        let mut ciphertexts = Vec::new();
        while let Some(batch) = reader.next_batch().unwrap() {
            for chunk in &batch.chunks {
                for i in 0..(chunk.gate_count() as usize) {
                    let a = chunk.in1()[i] as usize;
                    let b = chunk.in2()[i] as usize;
                    let o = chunk.out()[i] as usize;
                    if chunk.is_and(i) {
                        exec.feed_and_gate(a, b, o);
                        let ct = garb.feed_and_gate(a, b, o);
                        ciphertexts.push(ct.into());
                        eval.feed_and_gate(a, b, o, ct);
                    } else {
                        exec.feed_xor_gate(a, b, o);
                        garb.feed_xor_gate(a, b, o);
                        eval.feed_xor_gate(a, b, o);
                    }
                }
            }
        }

        let mut exec_vals = vec![false; out_wires_u64.len()];
        exec.get_values(&out_wires_u64, &mut exec_vals);

        let mut eval_vals = vec![false; out_wires_u64.len()];
        eval.get_values(&out_wires_u64, &mut eval_vals);

        let mut eval_labels = vec![[0u8; 16]; out_wires_u64.len()];
        eval.get_labels(&out_wires_u64, &mut eval_labels);

        let eval_bits: BitVec = eval_vals.iter().copied().collect();
        let mut garb_selected = vec![[0u8; 16]; out_wires_u64.len()];
        garb.get_selected_labels(&out_wires_u64, &eval_bits, &mut garb_selected);
        assert_eq!(eval_labels, garb_selected);

        GobbleRunOutput {
            ciphertexts,
            eval_labels,
            exec_vals,
            eval_vals,
        }
    };

    let flat_run = run_gobble(gdgt_flat_file.path());
    let gdgt_run = run_gobble(gdgt_file.path());

    // 100% bit-exact Mode A parity!
    assert_eq!(flat_run.ciphertexts, gdgt_run.ciphertexts);
    assert_eq!(flat_run.eval_labels, gdgt_run.eval_labels);
    assert_eq!(flat_run.exec_vals, flat_run.eval_vals);
    assert_eq!(flat_run.exec_vals, gdgt_run.exec_vals);
    assert_eq!(flat_run.eval_vals, gdgt_run.eval_vals);

    let mut actual_sum = 0u128;
    for (i, &bit) in gdgt_run.eval_vals.iter().enumerate() {
        if bit {
            actual_sum |= 1u128 << i;
        }
    }
    assert_eq!(actual_sum, expected_sum);
}

#[test]
fn structured_arithmetic_compression_ratio() {
    // Emit 262,144 gates of repeated 256-bit ripple-carry adders (mimicking BigInt arithmetic
    // loops with stride-preserving wire allocation) and measure real file compression vs raw v5c.
    let limbs = 256u32;
    let primary_inputs = (limbs * 2) as u64; // a: [2..258), b: [258..514)
    let sink_slot = 514u32;
    let scratch_base = 515u32;
    let scratch_slots_per_add = limbs * 5;
    let scratch_space = (scratch_base + scratch_slots_per_add) as u64;
    let num_iters = 205u32; // 205 * 256 * 5 = 262,400 gates (~8 full 32K chunks)

    let file = NamedTempFile::new().unwrap();
    let mut writer =
        WriterV6::create(file.path(), primary_inputs, [0u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
    writer.set_sink_slot(sink_slot).unwrap();

    let mut last_outputs = Vec::new();
    for _ in 0..num_iters {
        let mut next_w = scratch_base;
        let mut carry = 0u32;
        last_outputs.clear();
        for bit in 0..limbs {
            let a = 2 + bit;
            let b = 2 + limbs + bit;
            let t1 = next_w;
            let sum = next_w + 1;
            let t2 = next_w + 2;
            let t3 = next_w + 3;
            let cout = next_w + 4;
            next_w += 5;

            writer.write_gate(a, b, t1, false).unwrap();
            writer.write_gate(t1, carry, sum, false).unwrap();
            writer.write_gate(a, b, t2, true).unwrap();
            writer.write_gate(t1, carry, t3, true).unwrap();
            writer.write_gate(t2, t3, cout, false).unwrap();
            last_outputs.push(sum);
            carry = cout;
        }
        last_outputs.push(carry);
    }

    let meta = writer
        .finalize(scratch_space, sink_slot, &last_outputs)
        .unwrap();
    let total_gates = meta.total_gates().unwrap();
    let md = CircuitMetadataV6::open(file.path()).unwrap();

    let compressed_payload_bytes: u64 = md
        .chunk_index()
        .iter()
        .map(|e| {
            assert_eq!(e.kind().unwrap(), ChunkKind::SoaDeltaZstd);
            e.byte_len as u64
        })
        .sum();
    let raw_v5c_gate_bytes = total_gates * 12 + total_gates.div_ceil(8);
    let ratio = raw_v5c_gate_bytes as f64 / compressed_payload_bytes as f64;
    let bytes_per_gate = compressed_payload_bytes as f64 / total_gates as f64;

    eprintln!(
        "Structured arithmetic compression: {total_gates} gates, raw={raw_v5c_gate_bytes} B, \
         v6_payload={compressed_payload_bytes} B ({bytes_per_gate:.4} B/gate, {ratio:.1}x)"
    );
    assert!(
        ratio >= 10.0,
        "expected >= 10x compression on structured arithmetic gates, got {ratio:.2}x"
    );

    // Round-trip verify through parallel reader.
    let mut reader = ReaderV6::open_with_threads(file.path(), 4).unwrap();
    let mut read_gates = 0usize;
    let mut read_ands = 0usize;
    while let Some(batch) = reader.next_batch().unwrap() {
        read_gates += batch.total_gates;
        read_ands += batch.total_and_gates;
    }
    assert_eq!(read_gates as u64, total_gates);
    assert_eq!(read_ands as u64, meta.and_gates);
}

#[test]
fn large_gadget_slices_respect_tier3_and_tier4_bounds() {
    // Build a gadget with 80,000 AND gates (> TIER4_MAX_SLICE_ANDS = 65,536 and > DEFAULT_CHUNK_GATES = 32,768)
    // and call it 8 times (640,000 AND gates > TIER3_MAX_BATCH_GATES = 524,288 and > TIER3_MAX_BATCH_ANDS = 196,608).
    let gadget_gates = 80_000usize;
    let mut in1 = Vec::with_capacity(gadget_gates);
    let mut in2 = Vec::with_capacity(gadget_gates);
    let mut out = Vec::with_capacity(gadget_gates);
    let types = vec![0xFFu8; gadget_gates / 8]; // 100% AND gates

    // Local inputs: 2, 3; local output: 4; local temps: 5.
    for i in 0..gadget_gates {
        in1.push(if i == 0 { 2 } else { 5 });
        in2.push(3);
        out.push(if i == gadget_gates - 1 { 4 } else { 5 });
    }
    let gadget = GadgetDef::new(2, 1, 6, in1, in2, out, types).unwrap();

    let file = NamedTempFile::new().unwrap();
    let mut writer = WriterV6::create(file.path(), 2, [7u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
    let g_idx = writer.register_gadget(gadget).unwrap();
    for call_i in 0..8u32 {
        writer
            .write_gadget_call(GadgetCall {
                gadget_idx: g_idx,
                local_scratch_base: 100 + call_i,
                inputs: vec![WireBinding::Span { start: 2, len: 2 }],
                outputs: vec![WireBinding::Span {
                    start: 10 + call_i,
                    len: 1,
                }],
            })
            .unwrap();
    }
    let meta = writer.finalize(200, NO_SINK_SLOT, &[17]).unwrap();
    assert_eq!(meta.and_gates, 640_000);
    assert_eq!(meta.xor_gates, 0);

    let mut reader = ReaderV6::open_with_threads(file.path(), 4).unwrap();
    let mut batches = 0usize;
    let mut total_gates = 0usize;
    let mut total_ands = 0usize;
    let mut expected_ctr = 0u64;

    while let Some(batch) = reader.next_batch().unwrap() {
        batches += 1;
        assert!(batch.total_gates <= TIER3_MAX_BATCH_GATES);
        assert!(batch.total_and_gates <= TIER3_MAX_BATCH_ANDS);
        for chunk in &batch.chunks {
            assert_eq!(chunk.gate_ctr_start(), expected_ctr);
            assert!(chunk.gate_count() <= DEFAULT_CHUNK_GATES);
            assert!((chunk.and_count() as usize) <= TIER4_MAX_SLICE_ANDS);
            expected_ctr += chunk.gate_count() as u64;
        }
        total_gates += batch.total_gates;
        total_ands += batch.total_and_gates;
    }

    assert!(
        batches >= 4,
        "640K ANDs must split across >= 4 Tier-3 batches"
    );
    assert_eq!(total_gates, 640_000);
    assert_eq!(total_ands, 640_000);
}

#[test]
fn zero_gate_circuit_roundtrips_cleanly() {
    let file = NamedTempFile::new().unwrap();
    let writer = WriterV6::create(file.path(), 4, [0x11u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
    let meta = writer.finalize(6, NO_SINK_SLOT, &[2, 5]).unwrap();
    assert_eq!(meta.total_gates().unwrap(), 0);

    let mut reader = ReaderV6::open(file.path()).unwrap();
    assert_eq!(reader.outputs(), &[2, 5]);
    assert!(reader.next_batch().unwrap().is_none());
}

#[test]
fn early_drop_mid_stream_tears_down_cleanly() {
    let file = NamedTempFile::new().unwrap();
    let mut writer = WriterV6::create(file.path(), 4, [0x22u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
    writer.set_chunk_gates(1024).unwrap();
    writer.set_superblock_bytes(4096).unwrap();
    // Write 100 chunks across many superblocks.
    for i in 0..102_400u32 {
        writer
            .write_gate(2 + (i % 4), 3, 6 + (i % 32), (i & 1) == 1)
            .unwrap();
    }
    writer.finalize(64, NO_SINK_SLOT, &[6]).unwrap();

    // Open reader, take just 1 batch (leaving dozens of chunks in flight), then drop immediately.
    let mut reader = ReaderV6::open_with_threads(file.path(), 4).unwrap();
    let first = reader.next_batch().unwrap();
    assert!(first.is_some());
    drop(reader);
}

#[monoio::test]
async fn async_reader_yields_exact_gates() {
    let (ref_gates, scratch_space, sink_slot, outputs) = build_ripple_adder_64(true);
    let file = NamedTempFile::new().unwrap();
    let mut writer = WriterV6::create(file.path(), 128, [0x33u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
    writer.set_chunk_gates(64).unwrap();
    writer.set_sink_slot(sink_slot).unwrap();
    for g in &ref_gates {
        writer
            .write_gate(g.in1, g.in2, g.out, g.kind.to_bit())
            .unwrap();
    }
    writer.finalize(scratch_space, sink_slot, &outputs).unwrap();

    let mut reader = ReaderV6::open_with_threads(file.path(), 2).unwrap();
    let mut got = Vec::new();
    while let Some(batch) = reader.next_batch_async().await.unwrap() {
        for chunk in &batch.chunks {
            for i in 0..(chunk.gate_count() as usize) {
                got.push(RefGate {
                    in1: chunk.in1()[i],
                    in2: chunk.in2()[i],
                    out: chunk.out()[i],
                    kind: GateType::from_bit(chunk.is_and(i)),
                });
            }
        }
    }
    assert_eq!(got, ref_gates);
}

#[test]
fn fail_closed_adversarial_mutations() {
    let (ref_gates, scratch_space, sink_slot, outputs) = build_ripple_adder_64(false);

    let make_valid = || {
        let f = NamedTempFile::new().unwrap();
        let mut w = WriterV6::create(f.path(), 128, [0x44u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
        w.set_chunk_gates(64).unwrap();
        w.set_sink_slot(sink_slot).unwrap();
        for g in &ref_gates {
            w.write_gate(g.in1, g.in2, g.out, g.kind.to_bit()).unwrap();
        }
        w.finalize(scratch_space, sink_slot, &outputs).unwrap();
        f
    };

    // 1. Corrupt magic -> InvalidMagic.
    {
        let f = make_valid();
        let mut file = OpenOptions::new().write(true).open(f.path()).unwrap();
        file.write_all(b"XXXX").unwrap();
        assert!(matches!(
            CircuitMetadataV6::open(f.path()),
            Err(V6Error::InvalidMagic { .. })
        ));
    }

    // 2. Non-zero header padding -> NonZeroPadding.
    {
        let f = make_valid();
        let mut file = OpenOptions::new().write(true).open(f.path()).unwrap();
        file.seek(SeekFrom::Start(HEADER_LEN as u64 + 10)).unwrap();
        file.write_all(&[1u8]).unwrap();
        assert!(matches!(
            CircuitMetadataV6::open(f.path()),
            Err(V6Error::NonZeroPadding { .. })
        ));
    }

    // 3. Truncated file -> FileTooSmall or FileLenMismatch.
    {
        let f = make_valid();
        let file = OpenOptions::new().write(true).open(f.path()).unwrap();
        file.set_len(100).unwrap();
        assert!(matches!(
            CircuitMetadataV6::open(f.path()),
            Err(V6Error::FileTooSmall { .. })
        ));
    }

    // 4. Bit-flip in META section -> ContainerChecksumMismatch.
    {
        let f = make_valid();
        let md = CircuitMetadataV6::open(f.path()).unwrap();
        let footer = *md.footer();
        let mut raw = std::fs::read(f.path()).unwrap();
        // Locate META entry in SDIR.
        let sdir_start = footer.sdir_offset as usize;
        let mut meta_off = None;
        for chunk in raw[sdir_start..sdir_start + footer.sdir_len as usize]
            .as_chunks::<SECTION_ENTRY_LEN>()
            .0
        {
            let e = SectionEntry::from_bytes(chunk);
            if e.fourcc == FOURCC_META {
                meta_off = Some(e.offset as usize);
            }
        }
        let meta_off = meta_off.unwrap();
        raw[meta_off] ^= 0x01; // Flip bit in vk_hash inside META.
        std::fs::write(f.path(), &raw).unwrap();
        assert!(matches!(
            CircuitMetadataV6::open(f.path()),
            Err(V6Error::ContainerChecksumMismatch)
        ));
    }

    // 5. Bit-flip inside CHKS payload -> open() succeeds (fast index auth), streaming next_batch()
    //    MUST fail-closed with ChunkChecksumMismatch before yielding unverified chunk!
    {
        let f = make_valid();
        let mut raw = std::fs::read(f.path()).unwrap();
        raw[HEADER_PADDED_LEN] ^= 0x80;
        std::fs::write(f.path(), &raw).unwrap();

        let mut reader = ReaderV6::open_with_threads(f.path(), 2).unwrap();
        let res = drain_all_gates(&mut reader);
        assert!(matches!(
            res,
            Err(V6Error::ChunkChecksumMismatch { chunk_idx: 0 })
        ));
    }

    // 6. Non-zero inter-chunk / superblock tail padding inside CHKS -> NonZeroPadding during read!
    {
        let f = make_valid();
        let md = CircuitMetadataV6::open(f.path()).unwrap();
        let last_chunk = md.chunk_index().last().unwrap();
        let tail_pad_off =
            (md.chks_offset() + last_chunk.byte_offset + last_chunk.byte_len as u64) as usize;
        let mut raw = std::fs::read(f.path()).unwrap();
        raw[tail_pad_off] = 0x55;
        std::fs::write(f.path(), &raw).unwrap();

        let mut reader = ReaderV6::open_with_threads(f.path(), 2).unwrap();
        let res = drain_all_gates(&mut reader);
        assert!(matches!(res, Err(V6Error::NonZeroPadding { .. })));
    }

    // 7. GadgetCalls chunk in CIDX without GDGT section (even with valid recomputed container_checksum!)
    //    -> UnexpectedGadgetCallsWithoutGdgt at open time!
    {
        let f = make_valid();
        let mut raw = std::fs::read(f.path()).unwrap();
        let file_len = raw.len();
        let footer_off = file_len - FOOTER_LEN;
        let mut footer = FooterV6::from_bytes(raw[footer_off..].try_into().unwrap()).unwrap();
        let sdir_start = footer.sdir_offset as usize;
        let sdir_end = sdir_start + footer.sdir_len as usize;

        let mut cidx_sec = None;
        let mut meta_sec = None;
        let mut outs_sec = None;
        for chunk in raw[sdir_start..sdir_end].as_chunks::<SECTION_ENTRY_LEN>().0 {
            let e = SectionEntry::from_bytes(chunk);
            if e.fourcc == FOURCC_CIDX {
                cidx_sec = Some(e);
            } else if e.fourcc == FOURCC_META {
                meta_sec = Some(e);
            } else if e.fourcc == FOURCC_OUTS {
                outs_sec = Some(e);
            }
        }
        let cidx_sec = cidx_sec.unwrap();
        let meta_sec = meta_sec.unwrap();
        let outs_sec = outs_sec.unwrap();

        // Rewrite chunk 0 kind to GadgetCalls and recompute container_checksum.
        let c0_off = cidx_sec.offset as usize;
        let mut c0 = ChunkIndexEntry::from_bytes(
            raw[c0_off..c0_off + CHUNK_INDEX_ENTRY_LEN]
                .try_into()
                .unwrap(),
        );
        c0.chunk_kind_flags = ChunkKind::GadgetCalls.to_flags();
        raw[c0_off..c0_off + CHUNK_INDEX_ENTRY_LEN].copy_from_slice(&c0.to_bytes());

        footer.container_checksum = compute_container_checksum(
            &raw[0..HEADER_PADDED_LEN],
            &raw[sdir_start..sdir_end],
            &raw[meta_sec.offset as usize..(meta_sec.offset + meta_sec.len) as usize],
            &raw[outs_sec.offset as usize..(outs_sec.offset + outs_sec.len) as usize],
            None,
            &raw[cidx_sec.offset as usize..(cidx_sec.offset + cidx_sec.len) as usize],
            &footer.non_checksum_bytes(),
        );
        raw[footer_off..].copy_from_slice(&footer.to_bytes());
        std::fs::write(f.path(), &raw).unwrap();

        assert!(matches!(
            CircuitMetadataV6::open(f.path()),
            Err(V6Error::UnexpectedGadgetCallsWithoutGdgt { chunk_idx: 0 })
        ));
    }

    // 8. Unknown SEC_FLAG_CRITICAL section -> UnknownCriticalSection!
    {
        let f = make_valid();
        let mut raw = std::fs::read(f.path()).unwrap();
        let file_len = raw.len();
        let footer_off = file_len - FOOTER_LEN;
        let footer = FooterV6::from_bytes(raw[footer_off..].try_into().unwrap()).unwrap();
        let sdir_start = footer.sdir_offset as usize;
        // Rename META's FourCC in SDIR to an unknown critical tag `"XUNK"`.
        let sdir_end = sdir_start + footer.sdir_len as usize;
        let mut patched = false;
        for chunk in raw[sdir_start..sdir_end]
            .as_chunks_mut::<SECTION_ENTRY_LEN>()
            .0
        {
            let mut e = SectionEntry::from_bytes(chunk);
            if e.fourcc == FOURCC_META {
                e.fourcc = *b"XUNK";
                e.flags = SEC_FLAG_CRITICAL;
                chunk.copy_from_slice(&e.to_bytes());
                patched = true;
            }
        }
        assert!(patched);
        std::fs::write(f.path(), &raw).unwrap();
        assert!(matches!(
            CircuitMetadataV6::open(f.path()),
            Err(V6Error::UnknownCriticalSection(_))
        ));
    }

    // 9. Verify 8-byte `"ckt-Zk2u"` magic and `FORMAT_VERSION = 6` written cleanly on disk.
    {
        let f = make_valid();
        let mut file = std::fs::File::open(f.path()).unwrap();
        let mut prefix = [0u8; 12];
        file.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix[0..8], &MAGIC);
        assert_eq!(&prefix[0..8], b"ckt-Zk2u");
        assert_eq!(u16::from_le_bytes([prefix[8], prefix[9]]), FORMAT_VERSION);
        assert_eq!(u16::from_le_bytes([prefix[8], prefix[9]]), 6);
        assert_eq!(
            u16::from_le_bytes([prefix[10], prefix[11]]),
            HEADER_LEN as u16
        );
    }
}

#[test]
fn non_repeating_schoolbook_mul_compression_and_random_dag_raw_fallback() {
    // 1. Non-repeating 128x128-bit schoolbook binary multiplier (~98K gates, unique forward-growing
    //    wire addresses with realistic partial-product + ripple-adder strides).
    let bits = 128u32;
    let primary_inputs = (bits * 2) as u64; // a: [2..130), b: [130..258)
    let mut next_w = (2 + primary_inputs) as u32;

    let mul_file = NamedTempFile::new().unwrap();
    let mut w = WriterV6::create(
        mul_file.path(),
        primary_inputs,
        [0x55u8; 32],
        DEFAULT_ZSTD_LEVEL,
    )
    .unwrap();

    // Initialize accumulator with partial product row 0: a[i] & b[0].
    let mut acc = vec![0u32; (bits * 2) as usize];
    for i in 0..bits {
        let out = next_w;
        next_w += 1;
        w.write_gate(2 + i, 2 + bits, out, true).unwrap();
        acc[i as usize] = out;
    }

    // Add shifted partial products for rows 1..bits using full adders.
    for j in 1..bits {
        let mut carry = 0u32;
        for i in 0..bits {
            let pp = next_w;
            next_w += 1;
            w.write_gate(2 + i, 2 + bits + j, pp, true).unwrap();

            let idx = (i + j) as usize;
            let a_wire = acc[idx];
            let t1 = next_w;
            let sum = next_w + 1;
            let t2 = next_w + 2;
            let t3 = next_w + 3;
            let cout = next_w + 4;
            next_w += 5;

            w.write_gate(a_wire, pp, t1, false).unwrap();
            w.write_gate(t1, carry, sum, false).unwrap();
            w.write_gate(a_wire, pp, t2, true).unwrap();
            w.write_gate(t1, carry, t3, true).unwrap();
            w.write_gate(t2, t3, cout, false).unwrap();

            acc[idx] = sum;
            carry = cout;
        }
        acc[(bits + j) as usize] = carry;
    }

    let mul_meta = w.finalize(next_w as u64, NO_SINK_SLOT, &acc).unwrap();
    let mul_gates = mul_meta.total_gates().unwrap();
    let mul_md = CircuitMetadataV6::open(mul_file.path()).unwrap();
    let mul_payload: u64 = mul_md.chunk_index().iter().map(|e| e.byte_len as u64).sum();
    let mul_raw = mul_gates * 12 + mul_gates.div_ceil(8);
    let mul_ratio = mul_raw as f64 / mul_payload as f64;
    let mul_bpg = mul_payload as f64 / mul_gates as f64;
    eprintln!(
        "128x128 schoolbook mul compression: {mul_gates} gates, raw={mul_raw} B, \
         v6_payload={mul_payload} B ({mul_bpg:.4} B/gate, {mul_ratio:.1}x)"
    );
    assert!(
        mul_ratio >= 8.0,
        "expected >= 8x on schoolbook mul, got {mul_ratio:.2}x"
    );

    // 2. Adversarial random DAG (S5): incompressible full-32-bit uniform random wire addresses ->
    //    codec must automatically fall back to RawFlatSoA without error.
    let mut rng = rand::rng();
    let rand_file = NamedTempFile::new().unwrap();
    let mut rw = WriterV6::create(rand_file.path(), 64, [0x66u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
    rw.set_chunk_gates(4096).unwrap();
    let rand_scratch = (u32::MAX - 1) as u64;
    let mut expected_rand = Vec::with_capacity(4096);
    for _ in 0..4096 {
        let in1 = rng.random_range(0..rand_scratch as u32);
        let in2 = rng.random_range(0..rand_scratch as u32);
        let out = rng.random_range(66..rand_scratch as u32);
        let is_and: bool = rng.random();
        rw.write_gate(in1, in2, out, is_and).unwrap();
        expected_rand.push(RefGate {
            in1,
            in2,
            out,
            kind: GateType::from_bit(is_and),
        });
    }
    rw.finalize(rand_scratch, NO_SINK_SLOT, &[66]).unwrap();

    let rand_md = CircuitMetadataV6::open(rand_file.path()).unwrap();
    assert_eq!(
        rand_md.chunk_index()[0].kind().unwrap(),
        ChunkKind::RawFlatSoA,
        "incompressible random DAG must fall back to RawFlatSoA"
    );
    let mut rand_reader = ReaderV6::open_with_threads(rand_file.path(), 2).unwrap();
    assert_eq!(drain_all_gates(&mut rand_reader).unwrap(), expected_rand);
}

#[test]
fn regression_112_gadget_calls_cap_and_lazy_streaming_expander() {
    // 1. Build a valid GDGT+GadgetCalls file, then tamper CIDX/META so the GadgetCalls chunk claims
    //    `MAX_GADGET_CHUNK_GATES + 1` gates with a valid recomputed container_checksum.
    //    `CircuitMetadataV6::open` MUST reject it immediately with `LimitExceeded`.
    let gadget = full_adder_gadget(false);
    let f = NamedTempFile::new().unwrap();
    let mut w = WriterV6::create(f.path(), 3, [0x99u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
    let g_idx = w.register_gadget(gadget.clone()).unwrap();
    w.write_gadget_call(GadgetCall {
        gadget_idx: g_idx,
        local_scratch_base: 10,
        inputs: vec![WireBinding::Span { start: 2, len: 3 }],
        outputs: vec![WireBinding::Span { start: 5, len: 2 }],
    })
    .unwrap();
    w.finalize(32, NO_SINK_SLOT, &[5, 6]).unwrap();

    let mut raw = std::fs::read(f.path()).unwrap();
    let file_len = raw.len();
    let footer_off = file_len - FOOTER_LEN;
    let mut footer = FooterV6::from_bytes(raw[footer_off..].try_into().unwrap()).unwrap();
    let sdir_start = footer.sdir_offset as usize;
    let sdir_end = sdir_start + footer.sdir_len as usize;

    let mut cidx_sec = None;
    let mut meta_sec = None;
    let mut outs_sec = None;
    let mut gdgt_sec = None;
    for chunk in raw[sdir_start..sdir_end].as_chunks::<SECTION_ENTRY_LEN>().0 {
        let e = SectionEntry::from_bytes(chunk);
        match e.fourcc {
            FOURCC_CIDX => cidx_sec = Some(e),
            FOURCC_META => meta_sec = Some(e),
            FOURCC_OUTS => outs_sec = Some(e),
            FOURCC_GDGT => gdgt_sec = Some(e),
            _ => {}
        }
    }
    let cidx_sec = cidx_sec.unwrap();
    let meta_sec = meta_sec.unwrap();
    let outs_sec = outs_sec.unwrap();
    let gdgt_sec = gdgt_sec.unwrap();

    let bomb_gates = MAX_GADGET_CHUNK_GATES + 1;
    let c0_off = cidx_sec.offset as usize;
    let mut c0 = ChunkIndexEntry::from_bytes(
        raw[c0_off..c0_off + CHUNK_INDEX_ENTRY_LEN]
            .try_into()
            .unwrap(),
    );
    c0.gate_count = bomb_gates;
    c0.and_count = 0;
    raw[c0_off..c0_off + CHUNK_INDEX_ENTRY_LEN].copy_from_slice(&c0.to_bytes());

    let m_off = meta_sec.offset as usize;
    let mut meta =
        ckt_fmtv6::MetaV6::from_bytes(raw[m_off..m_off + ckt_fmtv6::META_LEN].try_into().unwrap())
            .unwrap();
    meta.xor_gates = bomb_gates as u64;
    meta.and_gates = 0;
    raw[m_off..m_off + ckt_fmtv6::META_LEN].copy_from_slice(&meta.to_bytes());

    footer.container_checksum = compute_container_checksum(
        &raw[0..HEADER_PADDED_LEN],
        &raw[sdir_start..sdir_end],
        &raw[meta_sec.offset as usize..(meta_sec.offset + meta_sec.len) as usize],
        &raw[outs_sec.offset as usize..(outs_sec.offset + outs_sec.len) as usize],
        Some(&raw[gdgt_sec.offset as usize..(gdgt_sec.offset + gdgt_sec.len) as usize]),
        &raw[cidx_sec.offset as usize..(cidx_sec.offset + cidx_sec.len) as usize],
        &footer.non_checksum_bytes(),
    );
    raw[footer_off..].copy_from_slice(&footer.to_bytes());
    std::fs::write(f.path(), &raw).unwrap();

    assert!(matches!(
        CircuitMetadataV6::open(f.path()),
        Err(V6Error::LimitExceeded {
            what: "GadgetCalls chunk gate_count",
            ..
        })
    ));

    // 2. Direct lazy streaming check on `GadgetCallExpander`: yields bounded slices one at a time
    //    without eager full-chunk expansion (including unaligned 5-gate bitset boundaries!).
    let mut table = GadgetTable::new();
    let idx = table.register(gadget).unwrap();
    let table = Arc::new(table);
    let calls: Vec<GadgetCall> = (0..10_000)
        .map(|_| GadgetCall {
            gadget_idx: idx,
            local_scratch_base: 10,
            inputs: vec![WireBinding::Span { start: 2, len: 3 }],
            outputs: vec![WireBinding::Span { start: 5, len: 2 }],
        })
        .collect();
    let mut expander =
        GadgetCallExpander::new(table, calls, 50_000, 20_000, 0, 32, 3, NO_SINK_SLOT).unwrap();
    let mut slices_seen = 0usize;
    let mut total_gates = 0u64;
    let mut expected_ctr = 0u64;
    while let Some(slice) = expander.next_slice().unwrap() {
        slices_seen += 1;
        assert_eq!(slice.gate_ctr_start(), expected_ctr);
        assert!(slice.gate_count() <= DEFAULT_CHUNK_GATES);
        assert!((slice.and_count() as usize) <= TIER4_MAX_SLICE_ANDS);
        assert_eq!(slice.scratch_space(), 32);
        expected_ctr += slice.gate_count() as u64;
        total_gates += slice.gate_count() as u64;
    }
    assert_eq!(slices_seen, 2);
    assert_eq!(total_gates, 50_000);
}

#[test]
fn regression_122_final_superblock_tail_padding_rejected_for_1_and_4_threads() {
    let (ref_gates, scratch_space, sink_slot, outputs) = build_ripple_adder_64(false);
    let f = NamedTempFile::new().unwrap();
    let mut w = WriterV6::create(f.path(), 128, [0xA1u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
    w.set_chunk_gates(64).unwrap();
    w.set_superblock_bytes(4096).unwrap();
    w.set_sink_slot(sink_slot).unwrap();
    for g in &ref_gates {
        w.write_gate(g.in1, g.in2, g.out, g.kind.to_bit()).unwrap();
    }
    w.finalize(scratch_space, sink_slot, &outputs).unwrap();

    // Flip the very last byte of the final CHKS superblock tail padding.
    let md = CircuitMetadataV6::open(f.path()).unwrap();
    let last_chks_byte = (md.chks_offset() + md.chks_len() - 1) as usize;
    let mut raw = std::fs::read(f.path()).unwrap();
    raw[last_chks_byte] = 0xFF;
    std::fs::write(f.path(), &raw).unwrap();

    for threads in [1usize, 4usize] {
        let mut reader = ReaderV6::open_with_threads(f.path(), threads).unwrap();
        let res = drain_all_gates(&mut reader);
        assert!(
            matches!(res, Err(V6Error::NonZeroPadding { .. })),
            "decode_threads={threads} must reject final superblock tail padding, got {res:?}"
        );
    }
}

#[test]
fn regression_138_139_zstd_single_frame_and_gdgt_oom_defense() {
    // 1. 21-byte truncated Zstd frame claiming FCS = 512 MiB in GDGT -> rejected without OOM!
    //    Standard Zstd frame magic (0xFD2FB528 LE) + FHD byte 0xE0 (FCS_Flag=3 -> 8-byte FCS,
    //    Single_Segment=1) + 8-byte FCS (512 MiB) + 8 bytes of truncated garbage = 21 bytes.
    let claimed_512_mib: u64 = 512 * 1024 * 1024;
    let mut fake_gdgt = Vec::new();
    fake_gdgt.extend_from_slice(&claimed_512_mib.to_le_bytes());
    fake_gdgt.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
    fake_gdgt.push(0xE0); // FCS_Flag = 3 (8-byte FCS), Single_Segment = 1
    fake_gdgt.extend_from_slice(&claimed_512_mib.to_le_bytes());
    fake_gdgt.extend_from_slice(&[0xAAu8; 8]);
    assert_eq!(fake_gdgt.len() - 8, 21);
    let err = GadgetTable::from_section_bytes(&fake_gdgt).unwrap_err();
    assert!(
        matches!(err, V6Error::InvalidZstdFrame { .. }),
        "expected InvalidZstdFrame for 21-byte truncated 512 MiB GDGT frame, got {err:?}"
    );

    // 2. Smuggled trailing skippable Zstd frame (0x184D2A50, len=4, payload="EVIL") appended to
    //    both SoaDeltaZstd chunk and GDGT section -> rejected with UnexpectedTrailingBytes!
    let mut skippable = Vec::new();
    skippable.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    skippable.extend_from_slice(&4u32.to_le_bytes());
    skippable.extend_from_slice(b"EVIL");

    // 2a. Leading skippable frame on SoaDeltaZstd -> SkippableZstdFrame.
    assert!(matches!(
        decode_flat_chunk(
            ChunkKind::SoaDeltaZstd,
            &skippable,
            1,
            0,
            0,
            16,
            2,
            NO_SINK_SLOT
        ),
        Err(V6Error::SkippableZstdFrame { .. })
    ));

    // 2b. Trailing skippable frame appended to valid SoaDeltaZstd payload -> UnexpectedTrailingBytes.
    let in1: Vec<u32> = (0..64).map(|i| 2 + (i % 2)).collect();
    let in2: Vec<u32> = (0..64).map(|_| 3).collect();
    let out: Vec<u32> = (0..64).map(|i| 4 + i).collect();
    let types = vec![0u8; 8];
    let (kind, mut zstd_chunk) =
        encode_flat_chunk(&in1, &in2, &out, &types, DEFAULT_ZSTD_LEVEL).unwrap();
    assert_eq!(kind, ChunkKind::SoaDeltaZstd);
    zstd_chunk.extend_from_slice(&skippable);
    assert!(matches!(
        decode_flat_chunk(
            ChunkKind::SoaDeltaZstd,
            &zstd_chunk,
            64,
            0,
            0,
            128,
            2,
            NO_SINK_SLOT
        ),
        Err(V6Error::UnexpectedTrailingBytes { remaining: 12, .. })
    ));

    // 2c. Trailing skippable frame appended to valid GDGT section -> UnexpectedTrailingBytes.
    let mut table = GadgetTable::new();
    table.register(full_adder_gadget(false)).unwrap();
    let mut gdgt_bytes = table.to_section_bytes(DEFAULT_ZSTD_LEVEL).unwrap();
    gdgt_bytes.extend_from_slice(&skippable);
    assert!(matches!(
        GadgetTable::from_section_bytes(&gdgt_bytes),
        Err(V6Error::UnexpectedTrailingBytes { remaining: 12, .. })
    ));

    // 3. Valid Zstd frame WITHOUT frame content size -> MissingZstdContentSize (typed error!).
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), DEFAULT_ZSTD_LEVEL).unwrap();
    enc.write_all(&[0u8; 16]).unwrap();
    let no_fcs_frame = enc.finish().unwrap();
    assert!(matches!(
        decode_flat_chunk(
            ChunkKind::SoaDeltaZstd,
            &no_fcs_frame,
            1,
            0,
            0,
            16,
            2,
            NO_SINK_SLOT
        ),
        Err(V6Error::MissingZstdContentSize { .. })
    ));
}

#[test]
fn regression_160_huge_wire_binding_span_rejected_without_oom() {
    let mut table = GadgetTable::new();
    let g_idx = table.register(full_adder_gadget(false)).unwrap();

    // Craft a GadgetCall with hundreds of maximum-length Spans (65,535 wires each = > 6M wires)
    // targeting a 3-input gadget. Pre-sum validation must reject immediately before allocating.
    let huge_inputs: Vec<WireBinding> = (0..100)
        .map(|_| WireBinding::Span {
            start: 2,
            len: u16::MAX,
        })
        .collect();
    let bad_call = GadgetCall {
        gadget_idx: g_idx,
        local_scratch_base: 10,
        inputs: huge_inputs,
        outputs: vec![WireBinding::Span { start: 5, len: 2 }],
    };
    let payload = encode_gadget_calls(&[bad_call]).unwrap();
    let err = expand_gadget_calls(&table, &payload, 5, 2, 0, 32, 3, NO_SINK_SLOT).unwrap_err();
    assert!(matches!(err, V6Error::InvalidGadgetCall { .. }));
}

#[test]
fn regression_163_176_177_sink_slot_and_writer_immutability() {
    // 1. ValidatedChunk::validate_and_new rejects sink_slot < 2 + primary_inputs or >= scratch_space.
    for bad_sink in [0u32, 1, 2, 3, 10, 100] {
        let err = ValidatedChunk::validate_and_new(
            vec![2],
            vec![3],
            vec![4],
            vec![0],
            0,
            1,
            0,
            10,
            2,
            bad_sink,
        );
        assert!(
            matches!(err, Err(V6Error::InvalidMeta { .. })),
            "expected InvalidMeta for bad sink_slot={bad_sink}, got {err:?}"
        );
    }

    // 2. WriterV6 rejects overwriting constants 0/1 or primary inputs 2..2+primary_inputs.
    {
        let f = NamedTempFile::new().unwrap();
        let mut w = WriterV6::create(f.path(), 2, [0u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
        for bad_out in [0u32, 1, 2, 3] {
            assert!(matches!(
                w.write_gate(2, 3, bad_out, false),
                Err(V6Error::WriterStateError { .. })
            ));
        }
    }

    // 3. WriterV6 rejects reading configured sink_slot.
    {
        let f = NamedTempFile::new().unwrap();
        let mut w = WriterV6::create(f.path(), 2, [0u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
        w.set_sink_slot(4).unwrap();
        assert!(matches!(
            w.write_gate(4, 3, 5, false),
            Err(V6Error::WriterStateError { .. })
        ));
        assert!(matches!(
            w.write_gate(2, 4, 5, false),
            Err(V6Error::WriterStateError { .. })
        ));
    }

    // 4. WriterV6 rejects late set_sink_slot after writing a gate.
    {
        let f = NamedTempFile::new().unwrap();
        let mut w = WriterV6::create(f.path(), 2, [0u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
        w.write_gate(2, 3, 5, false).unwrap();
        assert!(matches!(
            w.set_sink_slot(4),
            Err(V6Error::WriterStateError { .. })
        ));
    }

    // 5. WriterV6 rejects finalize with sink_slot != NO_SINK_SLOT when set_sink_slot was not called.
    {
        let f = NamedTempFile::new().unwrap();
        let mut w = WriterV6::create(f.path(), 2, [0u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
        w.write_gate(2, 3, 5, false).unwrap();
        assert!(matches!(
            w.finalize(10, 4, &[5]),
            Err(V6Error::WriterStateError { .. })
        ));
    }

    // 6. Binding a gadget output that is read internally to sink_slot MUST be rejected.
    {
        // Gadget: inputs 2, 3; outputs 4, 5.
        // Gate 0: out 4 = in1(2) ^ in2(3)
        // Gate 1: out 5 = in1(4) & in2(3)  <-- reads output 0 (local wire 4)!
        let gadget =
            GadgetDef::new(2, 2, 6, vec![2, 4], vec![3, 3], vec![4, 5], vec![0b10]).unwrap();
        assert_eq!(gadget.output_is_read(), &[true, false]);

        let mut table = GadgetTable::new();
        let idx = table.register(gadget).unwrap();

        // Binding output 0 (which is read internally) to sink_slot=9 must fail!
        let bad_call = GadgetCall {
            gadget_idx: idx,
            local_scratch_base: 6,
            inputs: vec![WireBinding::Span { start: 2, len: 2 }],
            outputs: vec![WireBinding::Scatter(vec![9, 6])],
        };
        let payload = encode_gadget_calls(&[bad_call]).unwrap();
        assert!(matches!(
            expand_gadget_calls(&table, &payload, 2, 1, 0, 16, 2, 9),
            Err(V6Error::InvalidGadgetCall { .. })
        ));

        // Binding output 1 (never read internally) to sink_slot=9 is valid!
        let ok_call = GadgetCall {
            gadget_idx: idx,
            local_scratch_base: 6,
            inputs: vec![WireBinding::Span { start: 2, len: 2 }],
            outputs: vec![WireBinding::Scatter(vec![6, 9])],
        };
        let payload_ok = encode_gadget_calls(&[ok_call]).unwrap();
        assert!(expand_gadget_calls(&table, &payload_ok, 2, 1, 0, 16, 2, 9).is_ok());
    }
}

#[test]
fn regression_118_182_allocator_invariant_and_injective_semantic_id() {
    // Same 3-gate circuit allocated with two completely different slot maps:
    //   Allocator A: compact dense slots [4, 5, 6]
    //   Allocator B: sparse high slots > 4M [5_000_000, 9_000_001, 4_200_000] + slot reuse
    let mut h_dense = SemanticIdHasher::with_sink_slot(3, 100);
    h_dense.update_gate(2, 3, 4, false); // g0: a ^ b
    h_dense.update_gate(4, 4, 100, true); // g1: dead gate -> sink
    h_dense.update_gate(4, 0, 5, true); // g2: g0 & 0
    h_dense.update_gate(5, 1, 4, false); // g3: reuse slot 4 for final output
    let id_dense = h_dense.finalize(&[4]);

    let mut h_sparse = SemanticIdHasher::with_sink_slot(3, 7_777_777);
    h_sparse.update_gate(2, 3, 5_000_000, false); // g0
    h_sparse.update_gate(5_000_000, 5_000_000, 7_777_777, true); // g1 -> sink
    h_sparse.update_gate(5_000_000, 0, 9_000_001, true); // g2
    h_sparse.update_gate(9_000_001, 1, 4_200_000, false); // g3 -> different final slot
    let id_sparse = h_sparse.finalize(&[4_200_000]);

    assert_eq!(
        id_dense, id_sparse,
        "circuit_semantic_id must be invariant to physical slot allocation and sink_slot"
    );

    // Injective framing: distinct gate counts or output lists must produce distinct IDs.
    let mut h_extra_out = SemanticIdHasher::with_sink_slot(3, 100);
    h_extra_out.update_gate(2, 3, 4, false);
    h_extra_out.update_gate(4, 4, 100, true);
    h_extra_out.update_gate(4, 0, 5, true);
    h_extra_out.update_gate(5, 1, 4, false);
    let id_extra_out = h_extra_out.finalize(&[4, 5]);
    assert_ne!(id_dense, id_extra_out);

    let mut h_diff_pi = SemanticIdHasher::with_sink_slot(4, 100);
    h_diff_pi.update_gate(2, 3, 4, false);
    h_diff_pi.update_gate(4, 4, 100, true);
    h_diff_pi.update_gate(4, 0, 5, true);
    h_diff_pi.update_gate(5, 1, 4, false);
    let id_diff_pi = h_diff_pi.finalize(&[4]);
    assert_ne!(id_dense, id_diff_pi);
}

#[test]
fn const_bits_binding_compression_validation_and_oom_defense() {
    // 1. compress_wire_bindings packs a 381-bit constant (0/1) run into 1 ConstBits binding
    //    (1 tag + 2 len + 48 bytes = 51 bytes vs 1,524+ bytes for Scatter!).
    let const_381: Vec<u32> = (0..381u32)
        .map(|i| (i.wrapping_mul(7) ^ (i >> 2)) & 1)
        .collect();
    let bindings = compress_wire_bindings(&const_381);
    assert_eq!(bindings.len(), 1);
    match &bindings[0] {
        WireBinding::ConstBits { bit_len, bits } => {
            assert_eq!(*bit_len, 381);
            assert_eq!(bits.len(), 48); // ceil(381 / 8)
            assert_eq!(1 + 2 + bits.len(), 51);
        }
        other => panic!("expected 1 ConstBits binding, got {other:?}"),
    }

    // Mixed wire sequence: Span(>=2), ConstBits(>=4), isolated Scatter, Span(>=2).
    let mut mixed = vec![10u32, 11, 12, 13];
    mixed.extend_from_slice(&const_381);
    mixed.extend_from_slice(&[99, 50, 200, 201, 202]);
    let mixed_bindings = compress_wire_bindings(&mixed);
    assert!(matches!(
        mixed_bindings[0],
        WireBinding::Span { start: 10, len: 4 }
    ));
    assert!(matches!(
        mixed_bindings[1],
        WireBinding::ConstBits { bit_len: 381, .. }
    ));
    assert!(matches!(mixed_bindings[2], WireBinding::Scatter(_)));
    assert!(matches!(
        mixed_bindings[3],
        WireBinding::Span { start: 200, len: 3 }
    ));

    // Round-trip encode/decode + full expansion through GadgetCallExpander & WriterV6/ReaderV6.
    // Build a 381-input XOR-accumulate gadget: outputs[0] = XOR of all 381 inputs.
    let mut in1 = Vec::with_capacity(380);
    let mut in2 = Vec::with_capacity(380);
    let mut out = Vec::with_capacity(380);
    let types = vec![0u8; 380usize.div_ceil(8)];
    // Local inputs: 2..383; local output: 383; local temp: 384.
    for i in 0..380u16 {
        in1.push(if i == 0 { 2 } else { 384 });
        in2.push(3 + i);
        out.push(if i == 379 { 383 } else { 384 });
    }
    let xor381 = GadgetDef::new(381, 1, 385, in1, in2, out, types).unwrap();
    let f = NamedTempFile::new().unwrap();
    let mut w = WriterV6::create(f.path(), 4, [0x77u8; 32], DEFAULT_ZSTD_LEVEL).unwrap();
    let g_idx = w.register_gadget(xor381.clone()).unwrap();
    w.write_gadget_call(GadgetCall {
        gadget_idx: g_idx,
        local_scratch_base: 100,
        inputs: bindings.clone(),
        outputs: vec![WireBinding::Span { start: 10, len: 1 }],
    })
    .unwrap();
    w.finalize(128, NO_SINK_SLOT, &[10]).unwrap();

    let mut r = ReaderV6::open_with_threads(f.path(), 2).unwrap();
    let expanded = drain_all_gates(&mut r).unwrap();
    assert_eq!(expanded.len(), 380);
    assert_eq!(expanded[0].in1, const_381[0]);
    for i in 0..380 {
        assert_eq!(expanded[i].in2, const_381[i + 1]);
    }

    // 2. Dirty trailing padding bit in ConstBits MUST fail closed on encode AND decode!
    let mut dirty_bits = vec![0u8; 48];
    dirty_bits[47] = 0b1000_0000; // bit 383 is unused for bit_len=381!
    let dirty_call = GadgetCall {
        gadget_idx: 0,
        local_scratch_base: 100,
        inputs: vec![WireBinding::ConstBits {
            bit_len: 381,
            bits: dirty_bits.clone(),
        }],
        outputs: vec![WireBinding::Span { start: 10, len: 1 }],
    };
    assert!(matches!(
        encode_gadget_calls(&[dirty_call]),
        Err(V6Error::InvalidGadgetCall { .. })
    ));

    // Craft raw envelope payload with dirty trailing bit directly on wire -> decode fails closed!
    let mut raw_body = Vec::new();
    raw_body.extend_from_slice(&1u32.to_le_bytes()); // call_count = 1
    raw_body.extend_from_slice(&0u32.to_le_bytes()); // gadget_idx = 0
    raw_body.extend_from_slice(&100u32.to_le_bytes()); // local_scratch_base = 100
    raw_body.extend_from_slice(&1u16.to_le_bytes()); // 1 input binding
    raw_body.push(3u8); // BINDING_TAG_CONST_BITS
    raw_body.extend_from_slice(&381u16.to_le_bytes());
    raw_body.extend_from_slice(&dirty_bits);
    raw_body.extend_from_slice(&1u16.to_le_bytes()); // 1 output binding
    raw_body.push(0u8); // Span
    raw_body.extend_from_slice(&10u32.to_le_bytes());
    raw_body.extend_from_slice(&1u16.to_le_bytes());
    let mut wire = Vec::with_capacity(5 + raw_body.len());
    wire.push(0u8); // Raw encoding
    wire.extend_from_slice(&(raw_body.len() as u32).to_le_bytes());
    wire.extend_from_slice(&raw_body);
    assert!(matches!(
        decode_gadget_calls(&wire),
        Err(V6Error::InvalidGadgetCall { .. })
    ));

    // 3. ConstBits MUST be rejected in call.outputs!
    let mut table = GadgetTable::new();
    let fa = table.register(full_adder_gadget(false)).unwrap();
    let bad_out_call = GadgetCall {
        gadget_idx: fa,
        local_scratch_base: 20,
        inputs: vec![WireBinding::Span { start: 2, len: 3 }],
        outputs: vec![WireBinding::ConstBits {
            bit_len: 2,
            bits: vec![0b01],
        }],
    };
    let bad_out_payload = encode_gadget_calls(&[bad_out_call]).unwrap();
    assert!(matches!(
        expand_gadget_calls(&table, &bad_out_payload, 5, 2, 0, 32, 3, NO_SINK_SLOT),
        Err(V6Error::InvalidGadgetCall { .. })
    ));

    // 4. #160 OOM defense: huge ConstBits sum exceeding gadget.num_inputs rejected immediately!
    let huge_const_inputs: Vec<WireBinding> = (0..100)
        .map(|_| WireBinding::ConstBits {
            bit_len: 1000,
            bits: vec![0u8; 125],
        })
        .collect();
    let oom_call = GadgetCall {
        gadget_idx: fa,
        local_scratch_base: 20,
        inputs: huge_const_inputs,
        outputs: vec![WireBinding::Span { start: 5, len: 2 }],
    };
    let oom_payload = encode_gadget_calls(&[oom_call]).unwrap();
    assert!(matches!(
        expand_gadget_calls(&table, &oom_payload, 5, 2, 0, 32, 3, NO_SINK_SLOT),
        Err(V6Error::InvalidGadgetCall { .. })
    ));
}

#[test]
fn gadget_calls_zstd_envelope_compression_fallback_and_adversarial_checks() {
    let const_381: Vec<u32> = (0..381u32).map(|i| (i ^ (i >> 3)) & 1).collect();
    let const_binding = compress_wire_bindings(&const_381);

    // 1. Many repeating GadgetCalls -> selects Zstd (encoding_flag = 1) and compresses strongly!
    let many_calls: Vec<GadgetCall> = (0..500u32)
        .map(|i| GadgetCall {
            gadget_idx: 0,
            local_scratch_base: 1000 + (i % 16) * 16,
            inputs: const_binding.clone(),
            outputs: vec![WireBinding::Span {
                start: 500 + (i % 16),
                len: 1,
            }],
        })
        .collect();
    let compressed_payload =
        encode_gadget_calls_with_zstd(&many_calls, DEFAULT_ZSTD_LEVEL).unwrap();
    assert_eq!(compressed_payload[0], 1u8, "expected Zstd envelope flag=1");
    let raw_len = u32::from_le_bytes(compressed_payload[1..5].try_into().unwrap()) as usize;
    assert!(
        compressed_payload.len() < raw_len / 5,
        "expected >= 5x Zstd compression on repeating GadgetCalls, raw={raw_len}, payload={}",
        compressed_payload.len()
    );
    let decoded = decode_gadget_calls(&compressed_payload).unwrap();
    assert_eq!(decoded, many_calls);

    // 2. Tiny 1-call chunk -> automatically falls back to Raw (encoding_flag = 0) and round-trips.
    let single_call = vec![GadgetCall {
        gadget_idx: 0,
        local_scratch_base: 10,
        inputs: vec![WireBinding::Span { start: 2, len: 3 }],
        outputs: vec![WireBinding::Span { start: 5, len: 2 }],
    }];
    let raw_payload = encode_gadget_calls(&single_call).unwrap();
    assert_eq!(
        raw_payload[0], 0u8,
        "tiny 1-call GadgetCalls chunk should fall back to Raw flag=0"
    );
    assert_eq!(decode_gadget_calls(&raw_payload).unwrap(), single_call);

    // 3. Smuggled trailing skippable Zstd frame appended to Zstd GadgetCalls payload -> rejected!
    let mut skippable = Vec::new();
    skippable.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    skippable.extend_from_slice(&4u32.to_le_bytes());
    skippable.extend_from_slice(b"EVIL");
    let mut smuggled = compressed_payload.clone();
    smuggled.extend_from_slice(&skippable);
    assert!(matches!(
        decode_gadget_calls(&smuggled),
        Err(V6Error::UnexpectedTrailingBytes { remaining: 12, .. })
    ));

    // Leading skippable Zstd frame inside GadgetCalls envelope -> SkippableZstdFrame!
    let mut lead_skip = Vec::new();
    lead_skip.push(1u8); // Zstd flag
    lead_skip.extend_from_slice(&64u32.to_le_bytes());
    lead_skip.extend_from_slice(&skippable);
    assert!(matches!(
        decode_gadget_calls(&lead_skip),
        Err(V6Error::SkippableZstdFrame { .. })
    ));

    // 4. Oversized uncompressed_len > MAX_GADGET_CALLS_DECOMPRESSED_BYTES -> LimitExceeded!
    let mut oversized = Vec::new();
    oversized.push(1u8);
    oversized.extend_from_slice(&((MAX_GADGET_CALLS_DECOMPRESSED_BYTES as u32) + 1).to_le_bytes());
    oversized.extend_from_slice(&[0u8; 16]);
    assert!(matches!(
        decode_gadget_calls(&oversized),
        Err(V6Error::LimitExceeded {
            what: "GadgetCalls decompressed payload bytes",
            ..
        })
    ));
}
