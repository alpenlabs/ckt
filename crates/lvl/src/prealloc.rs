use std::collections::hash_map::Entry;
use std::io;
use std::path::Path;

use ahash::{HashMap, HashMapExt, HashSet};
use ckt_fmtv5_types::v5::{
    a::{reader::CircuitReaderV5a, CREDITS_CONSTANT, CREDITS_OUTPUT},
    c::*,
};
use ckt_fmtv6::{MetaV6, V6Error, WriterV6, NO_SINK_SLOT};
use indicatif::ProgressBar;
use thiserror::Error;

use crate::slab::FakeSlabAllocator;

/// Errors returned while preallocating wire addresses from a v5a circuit into v5c or v6 format.
#[derive(Debug, Error)]
pub enum PreallocError {
    /// Failed to open or parse the input v5a circuit file.
    #[error("failed to open v5a input circuit: {0}")]
    OpenInput(#[source] io::Error),

    /// Failed to create or initialize the output v5c circuit file.
    #[error("failed to create v5c output circuit: {0}")]
    CreateOutput(#[source] io::Error),

    /// Failed to read a gate block from the input v5a circuit.
    #[error("failed to read v5a gate block: {0}")]
    ReadBlock(#[source] io::Error),

    /// Failed to write a preallocated gate to the output v5c circuit.
    #[error("failed to write v5c gate: {0}")]
    WriteGate(#[source] io::Error),

    /// Failed to finalize the output v5c circuit.
    #[error("failed to finalize v5c output circuit: {0}")]
    FinalizeOutput(#[source] io::Error),

    /// CKT v6 container encoding, validation, or I/O failed.
    #[error("v6 output error: {0}")]
    V6(#[from] V6Error),

    /// The primary input count leaves no room for constants and the reserved sink slot in 32-bit address space.
    #[error("primary input count {primary_inputs} exceeds 32-bit wire address space")]
    PrimaryInputsOverflow {
        /// Primary input count declared in the v5a header.
        primary_inputs: u64,
    },

    /// Dynamic wire allocation exhausted the 32-bit v5c address space.
    #[error("allocated wire slots exceed 32-bit address space while allocating wire {wire}")]
    AddressSpaceOverflow {
        /// Absolute v5a wire identifier that could not be assigned a 32-bit slot.
        wire: u64,
    },

    /// A gate attempted to write to a reserved constant or primary input wire identifier.
    #[error(
        "gate output wire {wire} collides with reserved permanent wires (< {permanent_wires})"
    )]
    ReservedWireOutput {
        /// Gate output wire identifier from the v5a stream.
        wire: u64,
        /// Number of permanent wire identifiers (`2 + primary_inputs`).
        permanent_wires: u64,
    },

    /// A gate defined a wire identifier that is already live in the wire map.
    #[error("duplicate live definition for wire {wire}")]
    DuplicateWireDefinition {
        /// Conflicting absolute v5a wire identifier.
        wire: u64,
    },

    /// A gate referenced an input wire that is undefined, dead, or already deallocated.
    #[error("input wire {wire} is undefined or already deallocated")]
    UnknownInputWire {
        /// Referenced absolute v5a wire identifier.
        wire: u64,
    },

    /// A gate consumed a live wire whose remaining credit count was already zero.
    #[error("credits underflow while consuming wire {wire}")]
    CreditsUnderflow {
        /// Absolute v5a wire identifier whose credits underflowed.
        wire: u64,
    },

    /// A circuit output declared in the v5a header was never produced by any gate.
    #[error("output wire {wire} was not produced by any gate")]
    MissingOutputWire {
        /// Missing output wire identifier.
        wire: u64,
    },
}

/// Converts the v5a circuit at `input` into a v5c circuit at `output`, assigning
/// each wire a 32-bit memory slot while preserving exact gate order.
///
/// Slot layout:
/// - `0`, `1`: constant false and constant true wires
/// - `2..2 + primary_inputs`: primary input wires
/// - `2 + primary_inputs`: dedicated sink slot written by dead (`credits == 0`, non-output)
///   gates and never read by any gate or circuit output
/// - `3 + primary_inputs..`: dynamically allocated and recycled live wire slots
///
/// # Errors
///
/// Returns [`PreallocError`] if file I/O fails, wire addresses overflow the 32-bit
/// v5c address space, a gate overwrites a reserved or already-live wire, a gate
/// consumes an unknown or zero-credit wire, or a declared output wire is missing.
pub async fn try_prealloc(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
) -> Result<(), PreallocError> {
    let mut reader = CircuitReaderV5a::open(input).map_err(PreallocError::OpenInput)?;
    let header = reader.header();
    let mut alloc = Preallocator::new_v5c(header.primary_inputs, reader.outputs())?;

    let mut writer = WriterV5c::new(
        output,
        header.primary_inputs,
        header.num_outputs,
        header.memo,
    )
    .await
    .map_err(PreallocError::CreateOutput)?;

    let pb = ProgressBar::new(header.total_gates());
    let mut temp_count: usize = 0;

    while let Some(block) = reader
        .next_block_soa()
        .await
        .map_err(PreallocError::ReadBlock)?
    {
        for i in 0..block.gates_in_block {
            let (in1, in2, out_slot) =
                alloc.allocate_gate(block.in1[i], block.in2[i], block.out[i], block.credits[i])?;

            writer
                .write_gate(
                    GateV5c {
                        in1,
                        in2,
                        out: out_slot,
                    },
                    block.gate_types[i],
                )
                .await
                .map_err(PreallocError::WriteGate)?;
        }

        temp_count += block.gates_in_block;
        if temp_count > 1_000_000 {
            pb.inc(temp_count as u64);
            temp_count = 0;
        }
    }
    if temp_count > 0 {
        pb.inc(temp_count as u64);
    }
    pb.finish();

    let outputs = alloc.resolve_outputs(reader.outputs())?;

    writer
        .finalize(alloc.scratch_space(), outputs)
        .await
        .map_err(PreallocError::FinalizeOutput)?;

    Ok(())
}

/// Converts the v5a circuit at `input` into a v6 (`CKT6`) circuit at `output`,
/// assigning each wire a 32-bit memory slot while preserving exact gate order.
///
/// Uses the same slot layout, `SINK_SLOT` dead-gate handling, credit-sentinel
/// rules, duplicate-wire checks, and slab recycling as [`try_prealloc`],
/// streaming gates directly into [`WriterV6`] with the requested Zstd level.
///
/// # Errors
///
/// Returns [`PreallocError`] if file I/O or v6 container encoding fails, wire
/// addresses overflow the 32-bit address space, a gate overwrites a reserved or
/// already-live wire, a gate consumes an unknown or zero-credit wire, or a
/// declared output wire is missing.
pub async fn try_prealloc_v6(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    zstd_level: i32,
) -> Result<MetaV6, PreallocError> {
    let mut reader = CircuitReaderV5a::open(input).map_err(PreallocError::OpenInput)?;
    let header = reader.header();
    let mut alloc = Preallocator::new_v6(header.primary_inputs, reader.outputs())?;

    let mut writer = WriterV6::create(output, header.primary_inputs, header.memo, zstd_level)?;
    writer.set_sink_slot(alloc.sink_slot())?;

    let pb = ProgressBar::new(header.total_gates());
    let mut temp_count: usize = 0;

    while let Some(block) = reader
        .next_block_soa()
        .await
        .map_err(PreallocError::ReadBlock)?
    {
        for i in 0..block.gates_in_block {
            let (in1, in2, out_slot) =
                alloc.allocate_gate(block.in1[i], block.in2[i], block.out[i], block.credits[i])?;
            writer.write_gate(in1, in2, out_slot, block.gate_types[i].to_bit())?;
        }

        temp_count += block.gates_in_block;
        if temp_count > 1_000_000 {
            pb.inc(temp_count as u64);
            temp_count = 0;
        }
    }
    if temp_count > 0 {
        pb.inc(temp_count as u64);
    }
    pb.finish();

    let outputs = alloc.resolve_outputs(reader.outputs())?;
    let meta = writer.finalize(alloc.scratch_space(), alloc.sink_slot(), &outputs)?;
    Ok(meta)
}

type AbsoluteWireId = u64;

#[derive(Debug)]
struct Preallocator {
    permanent_wires: u64,
    sink_slot: u32,
    max_slot_exclusive: Option<u32>,
    output_set: HashSet<AbsoluteWireId>,
    slab: FakeSlabAllocator,
    wire_map: WireMap,
}

impl Preallocator {
    fn new_v5c(primary_inputs: u64, outputs: &[AbsoluteWireId]) -> Result<Self, PreallocError> {
        Self::new_with_limit(primary_inputs, outputs, None)
    }

    fn new_v6(primary_inputs: u64, outputs: &[AbsoluteWireId]) -> Result<Self, PreallocError> {
        // v6 reserves `NO_SINK_SLOT` (`u32::MAX`) and requires `scratch_space <= u32::MAX`,
        // so both `sink_slot` and every dynamically allocated wire slot must stay `< u32::MAX`.
        Self::new_with_limit(primary_inputs, outputs, Some(NO_SINK_SLOT))
    }

    fn new_with_limit(
        primary_inputs: u64,
        outputs: &[AbsoluteWireId],
        max_slot_exclusive: Option<u32>,
    ) -> Result<Self, PreallocError> {
        let permanent_wires = primary_inputs
            .checked_add(2)
            .ok_or(PreallocError::PrimaryInputsOverflow { primary_inputs })?;
        let sink_slot = u32::try_from(permanent_wires)
            .map_err(|_| PreallocError::PrimaryInputsOverflow { primary_inputs })?;
        if max_slot_exclusive.is_some_and(|limit| sink_slot >= limit) {
            return Err(PreallocError::PrimaryInputsOverflow { primary_inputs });
        }
        let reserved_slots = permanent_wires
            .checked_add(1)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(PreallocError::PrimaryInputsOverflow { primary_inputs })?;

        let output_set: HashSet<AbsoluteWireId> = outputs.iter().copied().collect();
        let slab = FakeSlabAllocator::with_starting_index(reserved_slots);
        let wire_map = WireMap::new();

        Ok(Self {
            permanent_wires,
            sink_slot,
            max_slot_exclusive,
            output_set,
            slab,
            wire_map,
        })
    }

    #[inline]
    fn sink_slot(&self) -> u32 {
        self.sink_slot
    }

    #[inline]
    fn scratch_space(&self) -> u64 {
        self.slab.total_allocated() as u64
    }

    fn allocate_gate(
        &mut self,
        in1_wire: AbsoluteWireId,
        in2_wire: AbsoluteWireId,
        out_wire: AbsoluteWireId,
        credits: u32,
    ) -> Result<(u32, u32, u32), PreallocError> {
        let in1 = lookup_wire(
            &mut self.wire_map,
            &mut self.slab,
            in1_wire,
            self.permanent_wires,
        )?;
        let in2 = lookup_wire(
            &mut self.wire_map,
            &mut self.slab,
            in2_wire,
            self.permanent_wires,
        )?;
        debug_assert_ne!(in1, self.sink_slot);
        debug_assert_ne!(in2, self.sink_slot);

        if out_wire < self.permanent_wires {
            return Err(PreallocError::ReservedWireOutput {
                wire: out_wire,
                permanent_wires: self.permanent_wires,
            });
        }

        let is_output = self.output_set.contains(&out_wire);

        let out_slot = if !is_output && credits == CREDITS_OUTPUT {
            if self.wire_map.contains_key(&out_wire) {
                return Err(PreallocError::DuplicateWireDefinition { wire: out_wire });
            }
            // Dead non-output gate: emit into the reserved sink slot so gate
            // order and downstream gate counters stay identical without
            // allocating a slab slot or growing `wire_map`.
            self.sink_slot
        } else {
            let Entry::Vacant(vacant) = self.wire_map.entry(out_wire) else {
                return Err(PreallocError::DuplicateWireDefinition { wire: out_wire });
            };
            let slot = match self.max_slot_exclusive {
                Some(limit) => self.slab.try_allocate_below(limit),
                None => self.slab.try_allocate_u32(),
            }
            .ok_or(PreallocError::AddressSpaceOverflow { wire: out_wire })?;
            debug_assert_ne!(slot, self.sink_slot);
            let pinned_unlimited =
                credits == CREDITS_CONSTANT || (is_output && credits == CREDITS_OUTPUT);
            vacant.insert(WireEntry {
                slab_idx: slot,
                credits_remaining: credits,
                is_output,
                pinned_unlimited,
            });
            slot
        };

        Ok((in1, in2, out_slot))
    }

    fn resolve_outputs(&self, outputs: &[AbsoluteWireId]) -> Result<Vec<u32>, PreallocError> {
        outputs
            .iter()
            .map(|&o| {
                let slot = resolve_output(&self.wire_map, o, self.permanent_wires)?;
                debug_assert_ne!(slot, self.sink_slot);
                Ok(slot)
            })
            .collect()
    }
}

#[derive(Debug)]
struct WireEntry {
    slab_idx: u32,
    credits_remaining: u32,
    is_output: bool,
    pinned_unlimited: bool,
}

type WireMap = HashMap<AbsoluteWireId, WireEntry>;

fn lookup_wire(
    map: &mut WireMap,
    slab: &mut FakeSlabAllocator,
    wire: AbsoluteWireId,
    permanent_wires: u64,
) -> Result<u32, PreallocError> {
    if wire < permanent_wires {
        return u32::try_from(wire).map_err(|_| PreallocError::PrimaryInputsOverflow {
            primary_inputs: permanent_wires.saturating_sub(2),
        });
    }

    let Entry::Occupied(mut entry) = map.entry(wire) else {
        return Err(PreallocError::UnknownInputWire { wire });
    };

    let idx = entry.get().slab_idx;
    if entry.get().pinned_unlimited {
        return Ok(idx);
    }

    let Some(remaining) = entry.get().credits_remaining.checked_sub(1) else {
        return Err(PreallocError::CreditsUnderflow { wire });
    };

    if remaining == 0 && !entry.get().is_output {
        entry.remove();
        slab.deallocate(idx as usize);
    } else {
        entry.get_mut().credits_remaining = remaining;
    }

    Ok(idx)
}

fn resolve_output(
    map: &WireMap,
    wire: AbsoluteWireId,
    permanent_wires: u64,
) -> Result<u32, PreallocError> {
    if wire < permanent_wires {
        u32::try_from(wire).map_err(|_| PreallocError::PrimaryInputsOverflow {
            primary_inputs: permanent_wires.saturating_sub(2),
        })
    } else {
        Ok(map
            .get(&wire)
            .ok_or(PreallocError::MissingOutputWire { wire })?
            .slab_idx)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use bitvec::vec::BitVec;
    use ckt_fmtv5_types::v5::a::{writer::CircuitWriterV5a, GateV5a};
    use ckt_fmtv5_types::v5::c::{
        get_block_num_gates, verify_v5c_checksum, GateV5c, HeaderV5c, ReaderV5c,
    };
    use ckt_fmtv5_types::GateType;
    use ckt_fmtv6::{ReaderV6, DEFAULT_ZSTD_LEVEL};
    use ckt_gobble::eval::EvaluationInstanceImpl;
    use ckt_gobble::exec::CleartextExecutionInstance;
    use ckt_gobble::garb::GarblingInstanceImpl;
    use ckt_gobble::traits::{
        EvaluationInstance, EvaluationInstanceConfig, ExecutionInstance, ExecutionInstanceConfig,
        GarblingInstance, GarblingInstanceConfig,
    };
    use ckt_gobble::LockstepGarbler;
    use tempfile::tempdir;

    use super::*;

    async fn write_v5a(path: &Path, primary_inputs: u64, outputs: Vec<u64>, gates: &[GateV5a]) {
        let mut writer = CircuitWriterV5a::new(path, primary_inputs, outputs, [0x42u8; 32])
            .await
            .expect("create v5a writer");
        writer.write_gates(gates).await.expect("write v5a gates");
        writer.finalize().await.expect("finalize v5a");
    }

    async fn read_all_v5c(path: &Path) -> (HeaderV5c, Vec<u32>, Vec<(GateV5c, GateType)>) {
        let mut reader = ReaderV5c::open(path).expect("open v5c reader");
        let header = *reader.header();
        let outputs = reader.outputs().to_vec();
        let total_gates = header.total_gates();

        let mut gates = Vec::with_capacity(total_gates as usize);
        let mut block_idx = 0usize;

        while let Some(chunk) = reader
            .next_blocks_chunk()
            .await
            .expect("read v5c blocks chunk")
        {
            for block in chunk.blocks_iter() {
                let num_gates = get_block_num_gates(total_gates, block_idx);
                for i in 0..num_gates {
                    gates.push((block.gates[i], block.gate_type(i)));
                }
                block_idx += 1;
            }
        }

        assert_eq!(gates.len() as u64, total_gates);
        (header, outputs, gates)
    }

    fn execute_v5c_cleartext(
        scratch_space: u64,
        gates: &[(GateV5c, GateType)],
        outputs: &[u32],
        inputs: &[bool],
    ) -> Vec<bool> {
        let mut input_bits = BitVec::with_capacity(inputs.len());
        for &b in inputs {
            input_bits.push(b);
        }
        let mut exec = CleartextExecutionInstance::new(ExecutionInstanceConfig {
            input_values: &input_bits,
            scratch_space: u32::try_from(scratch_space).expect("scratch_space fits u32"),
        });
        for &(gate, gty) in gates {
            match gty {
                GateType::XOR => {
                    exec.feed_xor_gate(gate.in1 as usize, gate.in2 as usize, gate.out as usize)
                }
                GateType::AND => {
                    exec.feed_and_gate(gate.in1 as usize, gate.in2 as usize, gate.out as usize)
                }
            }
        }
        let out_u64: Vec<u64> = outputs.iter().map(|&o| o as u64).collect();
        let mut values = vec![false; outputs.len()];
        exec.get_values(&out_u64, &mut values);
        values
    }

    struct GarbleEvalResult {
        ciphertexts: Vec<[u8; 16]>,
        garbler_labels: Vec<[u8; 16]>,
        evaluator_labels: Vec<[u8; 16]>,
        evaluator_values: Vec<bool>,
    }

    fn garble_and_evaluate(
        scratch_space: u64,
        gates: &[(GateV5c, GateType)],
        outputs: &[u32],
        inputs: &[bool],
    ) -> GarbleEvalResult {
        let delta = [0x11u8; 16];
        let aes128_key = [0x22u8; 16];
        let public_s = [0x33u8; 16];
        let constant_zero_label = [0x44u8; 16];
        let constant_one_label = [0x55u8; 16];

        let primary_input_false_labels: Vec<[u8; 16]> = (0..inputs.len())
            .map(|i| [0x60u8.wrapping_add(i as u8); 16])
            .collect();
        let selected_primary_input_labels: Vec<[u8; 16]> = inputs
            .iter()
            .zip(&primary_input_false_labels)
            .map(|(&bit, &false_lbl)| {
                if bit {
                    let mut out = [0u8; 16];
                    for j in 0..16 {
                        out[j] = false_lbl[j] ^ delta[j];
                    }
                    out
                } else {
                    false_lbl
                }
            })
            .collect();

        let mut input_bits = BitVec::with_capacity(inputs.len());
        for &b in inputs {
            input_bits.push(b);
        }

        let scratch_space_u32 = u32::try_from(scratch_space).expect("scratch_space fits u32");
        let mut garbler = GarblingInstanceImpl::new(GarblingInstanceConfig {
            delta,
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
            primary_input_false_labels: &primary_input_false_labels,
            scratch_space: scratch_space_u32,
        });
        let mut evaluator = EvaluationInstanceImpl::new(EvaluationInstanceConfig {
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
            selected_primary_input_labels: &selected_primary_input_labels,
            selected_primary_input_values: &input_bits,
            scratch_space: scratch_space_u32,
        });

        let mut ciphertexts = Vec::new();
        for &(gate, gty) in gates {
            match gty {
                GateType::XOR => {
                    garbler.feed_xor_gate(gate.in1 as usize, gate.in2 as usize, gate.out as usize);
                    evaluator.feed_xor_gate(
                        gate.in1 as usize,
                        gate.in2 as usize,
                        gate.out as usize,
                    );
                }
                GateType::AND => {
                    let ct = garbler.feed_and_gate(
                        gate.in1 as usize,
                        gate.in2 as usize,
                        gate.out as usize,
                    );
                    let ct_bytes: [u8; 16] = <[u8; 16]>::from(ct);
                    ciphertexts.push(ct_bytes);
                    evaluator.feed_and_gate(
                        gate.in1 as usize,
                        gate.in2 as usize,
                        gate.out as usize,
                        ct,
                    );
                }
            }
        }

        let out_u64: Vec<u64> = outputs.iter().map(|&o| o as u64).collect();
        let mut eval_values = vec![false; outputs.len()];
        evaluator.get_values(&out_u64, &mut eval_values);

        let mut eval_labels = vec![[0u8; 16]; outputs.len()];
        evaluator.get_labels(&out_u64, &mut eval_labels);

        let mut out_bits = BitVec::with_capacity(outputs.len());
        for &v in &eval_values {
            out_bits.push(v);
        }
        let mut garb_labels = vec![[0u8; 16]; outputs.len()];
        garbler.get_selected_labels(&out_u64, &out_bits, &mut garb_labels);

        GarbleEvalResult {
            ciphertexts,
            garbler_labels: garb_labels,
            evaluator_labels: eval_labels,
            evaluator_values: eval_values,
        }
    }

    #[monoio::test]
    async fn test_dead_wire_sink_slot_reclamation_and_mode_a_bit_exact() {
        let dir = tempdir().expect("tempdir");
        let v5a_path = dir.path().join("dead_wires.v5a");
        let v5c_path = dir.path().join("dead_wires.v5c");

        // 3 primary inputs: wires 2 (a), 3 (b), 4 (c).
        // Permanent wires = 5 (0..=4); SINK_SLOT = 5.
        let primary_inputs = 3u64;
        let sink_slot = (primary_inputs + 2) as u32;

        let mut gates = Vec::with_capacity(10_010);
        let mut next_wire = primary_inputs + 2;

        // Live wire w5 = a XOR b (used by live gate AND one dead gate -> credits = 2)
        let w_ab_xor = next_wire;
        next_wire += 1;
        gates.push(GateV5a {
            in1: 2,
            in2: 3,
            out: w_ab_xor,
            credits: 2,
            gate_type: GateType::XOR,
        });

        // Live wire w6 = b AND c (consumed only by a dead gate -> credits = 1)
        let w_only_for_dead = next_wire;
        next_wire += 1;
        gates.push(GateV5a {
            in1: 3,
            in2: 4,
            out: w_only_for_dead,
            credits: 1,
            gate_type: GateType::AND,
        });

        // 10,000 dead non-output gates (credits == 0), alternating XOR and AND.
        let mut dead_indices = Vec::with_capacity(10_000);
        for d in 0..10_000u64 {
            let out = next_wire;
            next_wire += 1;
            let (in1, in2) = if d == 0 {
                (w_ab_xor, w_only_for_dead)
            } else {
                (2 + (d % 3), 2 + ((d + 1) % 3))
            };
            dead_indices.push(gates.len());
            gates.push(GateV5a {
                in1,
                in2,
                out,
                credits: 0,
                gate_type: if d % 2 == 0 {
                    GateType::XOR
                } else {
                    GateType::AND
                },
            });
        }

        // Final live output wires:
        // out0 = (a XOR b) AND c
        let w_out0 = next_wire;
        next_wire += 1;
        gates.push(GateV5a {
            in1: w_ab_xor,
            in2: 4,
            out: w_out0,
            credits: 0,
            gate_type: GateType::AND,
        });

        // out1 = a XOR c
        let w_out1 = next_wire;
        gates.push(GateV5a {
            in1: 2,
            in2: 4,
            out: w_out1,
            credits: 0,
            gate_type: GateType::XOR,
        });

        let v5a_outputs = vec![w_out0, w_out1];
        write_v5a(&v5a_path, primary_inputs, v5a_outputs.clone(), &gates).await;

        try_prealloc(v5a_path.to_str().unwrap(), v5c_path.to_str().unwrap())
            .await
            .expect("try_prealloc should succeed");

        assert!(verify_v5c_checksum(&v5c_path)
            .await
            .expect("checksum verification"));

        let (header, v5c_outputs, v5c_gates) = read_all_v5c(&v5c_path).await;

        // Gate count and gate-type order must be unchanged.
        assert_eq!(header.total_gates(), gates.len() as u64);
        assert_eq!(v5c_gates.len(), gates.len());
        for (idx, ((_, v5c_ty), v5a_g)) in v5c_gates.iter().zip(&gates).enumerate() {
            assert_eq!(*v5c_ty, v5a_g.gate_type, "gate type mismatch at {idx}");
        }

        // Every dead gate targets SINK_SLOT, and scratch_space stays O(1).
        for &idx in &dead_indices {
            assert_eq!(
                v5c_gates[idx].0.out, sink_slot,
                "dead gate {idx} must write to SINK_SLOT"
            );
        }
        assert!(
            header.scratch_space <= 10,
            "scratch_space should stay O(1), got {}",
            header.scratch_space
        );

        // No gate input or circuit output may ever reference SINK_SLOT, and all addresses < scratch_space.
        let mut max_addr = 0u32;
        for &(g, _) in &v5c_gates {
            assert_ne!(g.in1, sink_slot);
            assert_ne!(g.in2, sink_slot);
            max_addr = max_addr.max(g.in1).max(g.in2).max(g.out);
        }
        for &o in &v5c_outputs {
            assert_ne!(o, sink_slot);
            max_addr = max_addr.max(o);
        }
        assert!((max_addr as u64) < header.scratch_space);

        // Reference un-reclaimed SSA circuit (direct wire IDs as addresses) to prove Mode-A bit-exactness.
        let ref_gates: Vec<(GateV5c, GateType)> = gates
            .iter()
            .map(|g| {
                (
                    GateV5c::new(g.in1 as u32, g.in2 as u32, g.out as u32),
                    g.gate_type,
                )
            })
            .collect();
        let ref_outputs: Vec<u32> = v5a_outputs.iter().map(|&o| o as u32).collect();
        let ref_scratch = next_wire + 1;

        for mask in 0..8u8 {
            let a = (mask & 1) != 0;
            let b = (mask & 2) != 0;
            let c = (mask & 4) != 0;
            let inputs = [a, b, c];
            let expected = vec![(a ^ b) & c, a ^ c];

            let actual_clear =
                execute_v5c_cleartext(header.scratch_space, &v5c_gates, &v5c_outputs, &inputs);
            assert_eq!(actual_clear, expected);

            let res_v5c =
                garble_and_evaluate(header.scratch_space, &v5c_gates, &v5c_outputs, &inputs);
            let res_ref = garble_and_evaluate(ref_scratch, &ref_gates, &ref_outputs, &inputs);

            assert_eq!(res_v5c.evaluator_values, expected);
            assert_eq!(res_v5c.evaluator_values, res_ref.evaluator_values);
            assert_eq!(res_v5c.garbler_labels, res_v5c.evaluator_labels);
            assert_eq!(res_v5c.garbler_labels, res_ref.garbler_labels);
            assert_eq!(res_v5c.evaluator_labels, res_ref.evaluator_labels);
            assert_eq!(
                res_v5c.ciphertexts, res_ref.ciphertexts,
                "AND ciphertexts must be bit-exact"
            );
        }
    }

    #[monoio::test]
    async fn test_multi_use_output_wire_credits_preserved() {
        let dir = tempdir().expect("tempdir");
        let v5a_path = dir.path().join("multi_use_output.v5a");
        let v5c_path = dir.path().join("multi_use_output.v5c");

        // Primary inputs: wire 2 (a), wire 3 (b).
        let primary_inputs = 2u64;
        // Wire 4 = a XOR b, both an output AND consumed twice (credits = 2).
        // Wire 5 = w4 AND a (output, credits = 0).
        // Wire 6 = w4 XOR b (output, credits = 0).
        // Followed by temporary live gates that allocate and free slots to ensure wire 4's slot is never recycled.
        let gates = vec![
            GateV5a {
                in1: 2,
                in2: 3,
                out: 4,
                credits: 2,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 4,
                in2: 2,
                out: 5,
                credits: 0,
                gate_type: GateType::AND,
            },
            GateV5a {
                in1: 4,
                in2: 3,
                out: 6,
                credits: 0,
                gate_type: GateType::XOR,
            },
            // Churn temporary slots after wire 4's credits hit zero.
            GateV5a {
                in1: 2,
                in2: 1,
                out: 7,
                credits: 1,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 7,
                in2: 3,
                out: 8,
                credits: 1,
                gate_type: GateType::AND,
            },
            GateV5a {
                in1: 8,
                in2: 1,
                out: 9,
                credits: 0,
                gate_type: GateType::XOR,
            },
        ];

        write_v5a(&v5a_path, primary_inputs, vec![4, 5, 6], &gates).await;

        try_prealloc(v5a_path.to_str().unwrap(), v5c_path.to_str().unwrap())
            .await
            .expect("multi-use output wire should preallocate cleanly");

        let (header, outputs, v5c_gates) = read_all_v5c(&v5c_path).await;
        let w4_slot = outputs[0];
        // No subsequent gate may overwrite w4_slot after its credits reach 0.
        for &(g, _) in &v5c_gates[1..] {
            assert_ne!(
                g.out, w4_slot,
                "multi-use output slot must never be overwritten"
            );
        }

        for a in [false, true] {
            for b in [false, true] {
                let w4 = a ^ b;
                let expected = vec![w4, w4 & a, w4 ^ b];
                let actual =
                    execute_v5c_cleartext(header.scratch_space, &v5c_gates, &outputs, &[a, b]);
                assert_eq!(actual, expected);
            }
        }
    }

    #[monoio::test]
    async fn test_pure_output_wire_zero_credits_preserved() {
        let dir = tempdir().expect("tempdir");
        let v5a_path = dir.path().join("pure_output.v5a");
        let v5c_path = dir.path().join("pure_output.v5c");

        let primary_inputs = 2u64;
        let sink_slot = (primary_inputs + 2) as u32;

        let gates = vec![
            // Pure output wire (credits == 0, is_output == true)
            GateV5a {
                in1: 2,
                in2: 3,
                out: 4,
                credits: 0,
                gate_type: GateType::AND,
            },
            // Dead gate afterwards
            GateV5a {
                in1: 2,
                in2: 1,
                out: 5,
                credits: 0,
                gate_type: GateType::XOR,
            },
            // Another pure output wire
            GateV5a {
                in1: 2,
                in2: 3,
                out: 6,
                credits: 0,
                gate_type: GateType::XOR,
            },
        ];

        // Include duplicate output wire IDs and pass-through constant/primary-input outputs
        // while respecting v5c's `num_outputs <= total_gates + primary_inputs` bound.
        write_v5a(&v5a_path, primary_inputs, vec![4, 4, 6, 1, 2], &gates).await;

        try_prealloc(v5a_path.to_str().unwrap(), v5c_path.to_str().unwrap())
            .await
            .expect("pure outputs should preallocate cleanly");

        let (header, outputs, v5c_gates) = read_all_v5c(&v5c_path).await;
        assert_ne!(outputs[0], sink_slot);
        assert_eq!(outputs[0], outputs[1]);
        assert_ne!(outputs[2], sink_slot);
        assert_eq!(v5c_gates[1].0.out, sink_slot);

        for a in [false, true] {
            for b in [false, true] {
                let expected = vec![a & b, a & b, a ^ b, true, a];
                let actual =
                    execute_v5c_cleartext(header.scratch_space, &v5c_gates, &outputs, &[a, b]);
                assert_eq!(actual, expected);
            }
        }
    }

    #[monoio::test]
    async fn test_credits_underflow_returns_typed_error() {
        let dir = tempdir().expect("tempdir");

        // Case 1: multi-use output wire with credits == 2 consumed 3 times -> CreditsUnderflow.
        let v5a_multi = dir.path().join("underflow_multi_output.v5a");
        let v5c_multi = dir.path().join("underflow_multi_output.v5c");
        let gates_multi = vec![
            GateV5a {
                in1: 2,
                in2: 3,
                out: 4,
                credits: 2,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 4,
                in2: 2,
                out: 5,
                credits: 0,
                gate_type: GateType::AND,
            },
            GateV5a {
                in1: 4,
                in2: 3,
                out: 6,
                credits: 0,
                gate_type: GateType::XOR,
            },
            // Third consumer exceeds declared credits == 2.
            GateV5a {
                in1: 4,
                in2: 1,
                out: 7,
                credits: 0,
                gate_type: GateType::XOR,
            },
        ];
        write_v5a(&v5a_multi, 2, vec![4], &gates_multi).await;
        let err = try_prealloc(v5a_multi.to_str().unwrap(), v5c_multi.to_str().unwrap())
            .await
            .expect_err("3rd consume of 2-credit output wire must fail");
        assert!(matches!(err, PreallocError::CreditsUnderflow { wire: 4 }));

        // Case 2: non-output wire with credits == 1 consumed twice -> UnknownInputWire.
        let v5a_non_out = dir.path().join("underflow_non_output.v5a");
        let v5c_non_out = dir.path().join("underflow_non_output.v5c");
        let gates_non_out = vec![
            GateV5a {
                in1: 2,
                in2: 3,
                out: 4,
                credits: 1,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 4,
                in2: 2,
                out: 5,
                credits: 0,
                gate_type: GateType::AND,
            },
            GateV5a {
                in1: 4,
                in2: 3,
                out: 6,
                credits: 0,
                gate_type: GateType::XOR,
            },
        ];
        write_v5a(&v5a_non_out, 2, vec![5], &gates_non_out).await;
        let err = try_prealloc(&v5a_non_out, &v5c_non_out)
            .await
            .expect_err("2nd consume of 1-credit non-output wire must fail");
        assert!(matches!(err, PreallocError::UnknownInputWire { wire: 4 }));

        // Case 3: dead non-output wire (credits == 0) consumed -> UnknownInputWire.
        let v5a_dead = dir.path().join("consume_dead_wire.v5a");
        let v5c_dead = dir.path().join("consume_dead_wire.v5c");
        let gates_dead = vec![
            GateV5a {
                in1: 2,
                in2: 3,
                out: 4,
                credits: 0,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 4,
                in2: 2,
                out: 5,
                credits: 0,
                gate_type: GateType::AND,
            },
        ];
        write_v5a(&v5a_dead, 2, vec![5], &gates_dead).await;
        let err = try_prealloc(&v5a_dead, &v5c_dead)
            .await
            .expect_err("consuming a dead wire must fail");
        assert!(matches!(err, PreallocError::UnknownInputWire { wire: 4 }));
    }

    #[monoio::test]
    async fn test_malformed_circuit_errors() {
        let dir = tempdir().expect("tempdir");

        // Reserved wire overwrite (out < primary_inputs + 2).
        let v5a_res = dir.path().join("reserved_out.v5a");
        let v5c_res = dir.path().join("reserved_out.v5c");
        write_v5a(
            &v5a_res,
            2,
            vec![2],
            &[GateV5a {
                in1: 2,
                in2: 3,
                out: 2,
                credits: 0,
                gate_type: GateType::XOR,
            }],
        )
        .await;
        let err = try_prealloc(v5a_res.to_str().unwrap(), v5c_res.to_str().unwrap())
            .await
            .expect_err("writing to a primary input wire must fail");
        assert!(matches!(
            err,
            PreallocError::ReservedWireOutput {
                wire: 2,
                permanent_wires: 4
            }
        ));

        // Duplicate live wire definition.
        let v5a_dup = dir.path().join("duplicate_wire.v5a");
        let v5c_dup = dir.path().join("duplicate_wire.v5c");
        write_v5a(
            &v5a_dup,
            2,
            vec![4],
            &[
                GateV5a {
                    in1: 2,
                    in2: 3,
                    out: 4,
                    credits: 1,
                    gate_type: GateType::XOR,
                },
                GateV5a {
                    in1: 2,
                    in2: 1,
                    out: 4,
                    credits: 0,
                    gate_type: GateType::AND,
                },
            ],
        )
        .await;
        let err = try_prealloc(v5a_dup.to_str().unwrap(), v5c_dup.to_str().unwrap())
            .await
            .expect_err("duplicate live wire definition must fail");
        assert!(matches!(
            err,
            PreallocError::DuplicateWireDefinition { wire: 4 }
        ));

        // Missing output wire.
        let v5a_miss = dir.path().join("missing_output.v5a");
        let v5c_miss = dir.path().join("missing_output.v5c");
        write_v5a(&v5a_miss, 2, vec![99], &[]).await;
        let err = try_prealloc(v5a_miss.to_str().unwrap(), v5c_miss.to_str().unwrap())
            .await
            .expect_err("missing output wire must fail");
        assert!(matches!(err, PreallocError::MissingOutputWire { wire: 99 }));

        // Primary inputs overflow (primary_inputs + 2 > u32::MAX).
        let v5a_ovf = dir.path().join("primary_overflow.v5a");
        let v5c_ovf = dir.path().join("primary_overflow.v5c");
        write_v5a(&v5a_ovf, u32::MAX as u64, vec![], &[]).await;
        let err = try_prealloc(v5a_ovf.to_str().unwrap(), v5c_ovf.to_str().unwrap())
            .await
            .expect_err("primary inputs overflow must fail");
        assert!(matches!(
            err,
            PreallocError::PrimaryInputsOverflow { primary_inputs }
                if primary_inputs == u32::MAX as u64
        ));
    }

    #[monoio::test]
    async fn test_scratch_space_equals_high_water_mark() {
        let dir = tempdir().expect("tempdir");

        // Circuit with 2 primary inputs (reserved = 5: 0, 1, 2, 3, sink=4).
        // Allocate 8 concurrent live wires (slots 5..=12 -> total_allocated = 13),
        // then reduce them down to 1 output wire.
        let v5a_path = dir.path().join("hwm.v5a");
        let v5c_path = dir.path().join("hwm.v5c");

        let mut gates = Vec::new();
        for k in 0..8u64 {
            gates.push(GateV5a {
                in1: 2,
                in2: 3,
                out: 4 + k,
                credits: 1,
                gate_type: if k % 2 == 0 {
                    GateType::XOR
                } else {
                    GateType::AND
                },
            });
        }
        // Reduce wires 4..=11 pairwise into wire 18.
        let mut acc = 4u64;
        for (out, k) in (12u64..).zip(5..12u64) {
            let is_last = k == 11;
            gates.push(GateV5a {
                in1: acc,
                in2: k,
                out,
                credits: if is_last { 0 } else { 1 },
                gate_type: GateType::XOR,
            });
            acc = out;
        }

        write_v5a(&v5a_path, 2, vec![acc], &gates).await;
        try_prealloc(v5a_path.to_str().unwrap(), v5c_path.to_str().unwrap())
            .await
            .expect("hwm prealloc");

        let (header, outputs, v5c_gates) = read_all_v5c(&v5c_path).await;
        // Reserved slots (5) + 8 concurrent live wires = 13 high-water mark.
        assert_eq!(header.scratch_space, 13);

        let mut max_addr = 0u32;
        for &(g, _) in &v5c_gates {
            max_addr = max_addr.max(g.in1).max(g.in2).max(g.out);
        }
        for &o in &outputs {
            max_addr = max_addr.max(o);
        }
        assert_eq!(max_addr as u64 + 1, header.scratch_space);

        // Empty-gates circuit: scratch_space == primary_inputs + 3, exceeding all outputs and sink_slot.
        let v5a_empty = dir.path().join("empty.v5a");
        let v5c_empty = dir.path().join("empty.v5c");
        write_v5a(&v5a_empty, 2, vec![2, 3], &[]).await;
        try_prealloc(v5a_empty.to_str().unwrap(), v5c_empty.to_str().unwrap())
            .await
            .expect("empty prealloc");
        let (empty_hdr, empty_outs, empty_gates) = read_all_v5c(&v5c_empty).await;
        assert!(empty_gates.is_empty());
        assert_eq!(empty_hdr.scratch_space, 5);
        for &o in &empty_outs {
            assert!((o as u64) < empty_hdr.scratch_space);
        }
    }

    #[monoio::test]
    async fn test_self_referencing_gates() {
        let dir = tempdir().expect("tempdir");

        // Case 1: in1 == in2 with credits == 2 succeeds and evaluates cleanly.
        let v5a_ok = dir.path().join("self_ref_ok.v5a");
        let v5c_ok = dir.path().join("self_ref_ok.v5c");
        let gates_ok = vec![
            // w4 = a XOR b, consumed twice by the next gate (in1 == in2 == 4)
            GateV5a {
                in1: 2,
                in2: 3,
                out: 4,
                credits: 2,
                gate_type: GateType::XOR,
            },
            // w5 = w4 AND w4 (equals w4)
            GateV5a {
                in1: 4,
                in2: 4,
                out: 5,
                credits: 2,
                gate_type: GateType::AND,
            },
            // w6 = w5 XOR w5 (always false)
            GateV5a {
                in1: 5,
                in2: 5,
                out: 6,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::XOR,
            },
        ];
        write_v5a(&v5a_ok, 2, vec![6], &gates_ok).await;
        try_prealloc(&v5a_ok, &v5c_ok)
            .await
            .expect("self-referencing gate with credits == 2 must succeed");

        let (header, outputs, v5c_gates) = read_all_v5c(&v5c_ok).await;
        for a in [false, true] {
            for b in [false, true] {
                let clear =
                    execute_v5c_cleartext(header.scratch_space, &v5c_gates, &outputs, &[a, b]);
                assert_eq!(clear, vec![false]);
                let ge = garble_and_evaluate(header.scratch_space, &v5c_gates, &outputs, &[a, b]);
                assert_eq!(ge.evaluator_values, vec![false]);
                assert_eq!(ge.garbler_labels, ge.evaluator_labels);
            }
        }

        // Case 2: in1 == in2 with credits == 1 on non-output wire -> UnknownInputWire on 2nd read.
        let v5a_non_out = dir.path().join("self_ref_credits1_non_out.v5a");
        let v5c_non_out = dir.path().join("self_ref_credits1_non_out.v5c");
        let gates_non_out = vec![
            GateV5a {
                in1: 2,
                in2: 3,
                out: 4,
                credits: 1,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 4,
                in2: 4,
                out: 5,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::AND,
            },
        ];
        write_v5a(&v5a_non_out, 2, vec![5], &gates_non_out).await;
        let err = try_prealloc(&v5a_non_out, &v5c_non_out)
            .await
            .expect_err("self-referencing gate with credits == 1 non-output must fail");
        assert!(matches!(err, PreallocError::UnknownInputWire { wire: 4 }));

        // Case 3: in1 == in2 with credits == 1 on output wire -> CreditsUnderflow on 2nd read.
        let v5a_out = dir.path().join("self_ref_credits1_out.v5a");
        let v5c_out = dir.path().join("self_ref_credits1_out.v5c");
        write_v5a(&v5a_out, 2, vec![4, 5], &gates_non_out).await;
        let err = try_prealloc(&v5a_out, &v5c_out)
            .await
            .expect_err("self-referencing gate with credits == 1 output must fail");
        assert!(matches!(err, PreallocError::CreditsUnderflow { wire: 4 }));
    }

    #[monoio::test]
    async fn test_multi_use_output_wire_credits_output_sentinel() {
        let dir = tempdir().expect("tempdir");
        let v5a_path = dir.path().join("output_sentinel.v5a");
        let v5c_path = dir.path().join("output_sentinel.v5c");

        // Wire 4 is an output encoded with CREDITS_OUTPUT (0) and also consumed by 3 downstream gates.
        let gates = vec![
            GateV5a {
                in1: 2,
                in2: 3,
                out: 4,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 4,
                in2: 2,
                out: 5,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::AND,
            },
            GateV5a {
                in1: 4,
                in2: 3,
                out: 6,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 4,
                in2: 4,
                out: 7,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::AND,
            },
            // Allocate/free temporary live wires to ensure wire 4's slot is never recycled.
            GateV5a {
                in1: 2,
                in2: 1,
                out: 8,
                credits: 1,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 8,
                in2: 3,
                out: 9,
                credits: 0,
                gate_type: GateType::XOR,
            },
        ];

        write_v5a(&v5a_path, 2, vec![4, 5, 6, 7], &gates).await;
        try_prealloc(&v5a_path, &v5c_path)
            .await
            .expect("CREDITS_OUTPUT sentinel output wire consumed downstream must succeed");

        let (header, outputs, v5c_gates) = read_all_v5c(&v5c_path).await;
        let w4_slot = outputs[0];
        for &(g, _) in &v5c_gates[1..] {
            assert_ne!(g.out, w4_slot, "pinned output slot must never be recycled");
        }

        for a in [false, true] {
            for b in [false, true] {
                let w4 = a ^ b;
                let expected = vec![w4, w4 & a, w4 ^ b, w4];
                let clear =
                    execute_v5c_cleartext(header.scratch_space, &v5c_gates, &outputs, &[a, b]);
                assert_eq!(clear, expected);
                let ge = garble_and_evaluate(header.scratch_space, &v5c_gates, &outputs, &[a, b]);
                assert_eq!(ge.evaluator_values, expected);
                assert_eq!(ge.garbler_labels, ge.evaluator_labels);
            }
        }
    }

    #[monoio::test]
    async fn test_credits_constant_sentinel_pinned_unlimited() {
        let dir = tempdir().expect("tempdir");
        let v5a_path = dir.path().join("credits_constant.v5a");
        let v5c_path = dir.path().join("credits_constant.v5c");

        // Wire 4 is NOT an output, encoded with CREDITS_CONSTANT = 0x00FF_FFFF, and consumed 5 times.
        let gates = vec![
            GateV5a {
                in1: 2,
                in2: 3,
                out: 4,
                credits: CREDITS_CONSTANT,
                gate_type: GateType::AND,
            },
            GateV5a {
                in1: 4,
                in2: 2,
                out: 5,
                credits: 1,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 4,
                in2: 3,
                out: 6,
                credits: 1,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 5,
                in2: 6,
                out: 7,
                credits: 1,
                gate_type: GateType::XOR,
            },
            // Consume wire 4 again (both operands) after slot churn.
            GateV5a {
                in1: 4,
                in2: 4,
                out: 8,
                credits: 1,
                gate_type: GateType::AND,
            },
            GateV5a {
                in1: 7,
                in2: 8,
                out: 9,
                credits: CREDITS_CONSTANT,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 4,
                in2: 9,
                out: 10,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::AND,
            },
        ];

        write_v5a(&v5a_path, 2, vec![9, 10], &gates).await;
        try_prealloc(&v5a_path, &v5c_path)
            .await
            .expect("CREDITS_CONSTANT sentinel must stay pinned across arbitrary reads");

        let (header, outputs, v5c_gates) = read_all_v5c(&v5c_path).await;
        let w4_slot = v5c_gates[0].0.out;
        for &(g, _) in &v5c_gates[1..] {
            assert_ne!(
                g.out, w4_slot,
                "CREDITS_CONSTANT wire slot must never be recycled"
            );
        }

        for a in [false, true] {
            for b in [false, true] {
                let w4 = a & b;
                let w7 = (w4 ^ a) ^ (w4 ^ b);
                let w9 = w7 ^ w4;
                let w10 = w4 & w9;
                let expected = vec![w9, w10];
                let clear =
                    execute_v5c_cleartext(header.scratch_space, &v5c_gates, &outputs, &[a, b]);
                assert_eq!(clear, expected);
                let ge = garble_and_evaluate(header.scratch_space, &v5c_gates, &outputs, &[a, b]);
                assert_eq!(ge.evaluator_values, expected);
                assert_eq!(ge.garbler_labels, ge.evaluator_labels);
            }
        }
    }

    #[monoio::test]
    async fn test_dead_wire_duplicate_definition_rejected() {
        let dir = tempdir().expect("tempdir");
        let v5a_path = dir.path().join("dead_dup.v5a");
        let v5c_path = dir.path().join("dead_dup.v5c");

        // Wire 4 is live (credits == 1, non-output), then redefined by a dead non-output gate (credits == 0).
        let gates = vec![
            GateV5a {
                in1: 2,
                in2: 3,
                out: 4,
                credits: 1,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 2,
                in2: 1,
                out: 4,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::AND,
            },
            GateV5a {
                in1: 4,
                in2: 3,
                out: 5,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::XOR,
            },
        ];

        write_v5a(&v5a_path, 2, vec![5], &gates).await;
        let err = try_prealloc(&v5a_path, &v5c_path)
            .await
            .expect_err("dead-wire redefinition of a live wire must fail");
        assert!(matches!(
            err,
            PreallocError::DuplicateWireDefinition { wire: 4 }
        ));
    }

    #[monoio::test]
    async fn test_constant_wires_zero_and_one_preserved() {
        let dir = tempdir().expect("tempdir");

        // Reading constant wires 0 (false) and 1 (true) across multiple gates and outputs.
        let v5a_ok = dir.path().join("const_ok.v5a");
        let v5c_ok = dir.path().join("const_ok.v5c");
        let gates_ok = vec![
            GateV5a {
                in1: 2,
                in2: 1,
                out: 4,
                credits: 1,
                gate_type: GateType::XOR,
            }, // !a
            GateV5a {
                in1: 4,
                in2: 0,
                out: 5,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::XOR,
            }, // !a ^ false = !a
            GateV5a {
                in1: 1,
                in2: 0,
                out: 6,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::AND,
            }, // true & false = false
        ];
        write_v5a(&v5a_ok, 2, vec![0, 1, 5, 6], &gates_ok).await;
        try_prealloc(&v5a_ok, &v5c_ok)
            .await
            .expect("constant wires 0 and 1 must be preserved");

        let (header, outputs, v5c_gates) = read_all_v5c(&v5c_ok).await;
        assert_eq!(outputs[0], 0);
        assert_eq!(outputs[1], 1);
        for &(g, _) in &v5c_gates {
            assert_ne!(g.out, 0);
            assert_ne!(g.out, 1);
        }

        for a in [false, true] {
            let expected = vec![false, true, !a, false];
            let clear =
                execute_v5c_cleartext(header.scratch_space, &v5c_gates, &outputs, &[a, false]);
            assert_eq!(clear, expected);
            let ge = garble_and_evaluate(header.scratch_space, &v5c_gates, &outputs, &[a, false]);
            assert_eq!(ge.evaluator_values, expected);
            assert_eq!(ge.garbler_labels, ge.evaluator_labels);
        }

        // Writing to constant wire 0 or 1 must return ReservedWireOutput.
        for const_wire in [0u64, 1u64] {
            let v5a_bad = dir.path().join(format!("const_bad_{const_wire}.v5a"));
            let v5c_bad = dir.path().join(format!("const_bad_{const_wire}.v5c"));
            write_v5a(
                &v5a_bad,
                2,
                vec![],
                &[GateV5a {
                    in1: 2,
                    in2: 3,
                    out: const_wire,
                    credits: 0,
                    gate_type: GateType::XOR,
                }],
            )
            .await;
            let err = try_prealloc(&v5a_bad, &v5c_bad)
                .await
                .expect_err("writing to constant wire must fail");
            assert!(matches!(
                err,
                PreallocError::ReservedWireOutput {
                    wire,
                    permanent_wires: 4
                } if wire == const_wire
            ));
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[monoio::test]
    async fn test_address_space_overflow() {
        let dir = tempdir().expect("tempdir");
        let v5a_path = dir.path().join("addr_overflow.v5a");
        let v5c_path = dir.path().join("addr_overflow.v5c");

        // permanent_wires = u32::MAX - 1, sink_slot = u32::MAX - 1, reserved_slots = u32::MAX.
        // First live allocation gets slot u32::MAX; second concurrent live allocation overflows u32.
        let primary_inputs = u32::MAX as u64 - 3;
        let permanent_wires = primary_inputs + 2;
        let w1 = permanent_wires;
        let w2 = permanent_wires + 1;

        let gates = vec![
            GateV5a {
                in1: 0,
                in2: 1,
                out: w1,
                credits: 1,
                gate_type: GateType::XOR,
            },
            GateV5a {
                in1: 0,
                in2: 1,
                out: w2,
                credits: 1,
                gate_type: GateType::AND,
            },
        ];

        write_v5a(&v5a_path, primary_inputs, vec![], &gates).await;
        let err = try_prealloc(&v5a_path, &v5c_path)
            .await
            .expect_err("exceeding u32::MAX wire slots must return AddressSpaceOverflow");
        assert!(matches!(
            err,
            PreallocError::AddressSpaceOverflow { wire } if wire == w2
        ));
    }

    struct SessionKeys {
        delta: [u8; 16],
        aes128_key: [u8; 16],
        public_s: [u8; 16],
        constant_zero_label: [u8; 16],
        constant_one_label: [u8; 16],
        primary_input_false_labels: Vec<[u8; 16]>,
        selected_primary_input_labels: Vec<[u8; 16]>,
        input_bits: BitVec,
    }

    impl SessionKeys {
        fn new(seed: u8, inputs: &[bool]) -> Self {
            let fill = |tag: u8| {
                std::array::from_fn(|j| {
                    seed.wrapping_mul(31)
                        .wrapping_add(tag)
                        .wrapping_add(j as u8)
                })
            };
            let delta = fill(0x11);
            let aes128_key = fill(0x22);
            let public_s = fill(0x33);
            let constant_zero_label = fill(0x44);
            let constant_one_label = fill(0x55);

            let primary_input_false_labels: Vec<[u8; 16]> = (0..inputs.len())
                .map(|i| fill(0x60u8.wrapping_add(i as u8)))
                .collect();
            let selected_primary_input_labels: Vec<[u8; 16]> = inputs
                .iter()
                .zip(&primary_input_false_labels)
                .map(|(&bit, &false_lbl)| {
                    if bit {
                        std::array::from_fn(|j| false_lbl[j] ^ delta[j])
                    } else {
                        false_lbl
                    }
                })
                .collect();

            let mut input_bits = BitVec::with_capacity(inputs.len());
            for &b in inputs {
                input_bits.push(b);
            }

            Self {
                delta,
                aes128_key,
                public_s,
                constant_zero_label,
                constant_one_label,
                primary_input_false_labels,
                selected_primary_input_labels,
                input_bits,
            }
        }

        fn garble_config(&self, scratch_space: u32) -> GarblingInstanceConfig<'_> {
            GarblingInstanceConfig {
                delta: self.delta,
                aes128_key: self.aes128_key,
                public_s: self.public_s,
                constant_zero_label: self.constant_zero_label,
                constant_one_label: self.constant_one_label,
                primary_input_false_labels: &self.primary_input_false_labels,
                scratch_space,
            }
        }

        fn eval_config(&self, scratch_space: u32) -> EvaluationInstanceConfig<'_> {
            EvaluationInstanceConfig {
                aes128_key: self.aes128_key,
                public_s: self.public_s,
                constant_zero_label: self.constant_zero_label,
                constant_one_label: self.constant_one_label,
                selected_primary_input_labels: &self.selected_primary_input_labels,
                selected_primary_input_values: &self.input_bits,
                scratch_space,
            }
        }
    }

    #[monoio::test]
    async fn test_v5c_and_v6_end_to_end_bit_exact_garble_eval_and_lockstep() {
        let dir = tempdir().expect("tempdir");
        let v5a_path = dir.path().join("e2e_v5a.ckt");
        let v5c_path = dir.path().join("e2e_v5c.ckt");
        let v6_path = dir.path().join("e2e_v6.ckt");

        // 4 primary inputs: wires 2 (a), 3 (b), 4 (c), 5 (d).
        // Permanent wires = 6 (0..=5); SINK_SLOT = 6.
        let primary_inputs = 4u64;
        let sink_slot = (primary_inputs + 2) as u32;
        let mut next_wire = primary_inputs + 2;
        let mut gates = Vec::with_capacity(35_020);

        let mut alloc_wire = || {
            let w = next_wire;
            next_wire += 1;
            w
        };

        // w6 = a XOR b (non-output, credits = 3: consumed by w9, w10, and dead gate d == 0)
        let w6 = alloc_wire();
        gates.push(GateV5a {
            in1: 2,
            in2: 3,
            out: w6,
            credits: 3,
            gate_type: GateType::XOR,
        });

        // w7 = c AND d (multi-use output wire with explicit positive credits = 2)
        let w7 = alloc_wire();
        gates.push(GateV5a {
            in1: 4,
            in2: 5,
            out: w7,
            credits: 2,
            gate_type: GateType::AND,
        });

        // w8 = b XOR c (multi-use output wire encoded with CREDITS_OUTPUT sentinel)
        let w8 = alloc_wire();
        gates.push(GateV5a {
            in1: 3,
            in2: 4,
            out: w8,
            credits: CREDITS_OUTPUT,
            gate_type: GateType::XOR,
        });

        // w9 = w6 AND w7 (non-output wire pinned via CREDITS_CONSTANT sentinel)
        let w9 = alloc_wire();
        gates.push(GateV5a {
            in1: w6,
            in2: w7,
            out: w9,
            credits: CREDITS_CONSTANT,
            gate_type: GateType::AND,
        });

        // w10 = w6 XOR w8 (consumed twice by self-referencing AND gate w14)
        let w10 = alloc_wire();
        gates.push(GateV5a {
            in1: w6,
            in2: w8,
            out: w10,
            credits: 2,
            gate_type: GateType::XOR,
        });

        // w11 = w7 AND w8 (final explicit-credit consumption of w7)
        let w11 = alloc_wire();
        gates.push(GateV5a {
            in1: w7,
            in2: w8,
            out: w11,
            credits: 1,
            gate_type: GateType::AND,
        });

        // w12 = w8 XOR w9
        let w12 = alloc_wire();
        gates.push(GateV5a {
            in1: w8,
            in2: w9,
            out: w12,
            credits: 1,
            gate_type: GateType::XOR,
        });

        // w13 = w9 AND w11
        let w13 = alloc_wire();
        gates.push(GateV5a {
            in1: w9,
            in2: w11,
            out: w13,
            credits: 1,
            gate_type: GateType::AND,
        });

        // w14 = w10 AND w10 (self-referencing gate)
        let w14 = alloc_wire();
        gates.push(GateV5a {
            in1: w10,
            in2: w10,
            out: w14,
            credits: 1,
            gate_type: GateType::AND,
        });

        // 35,000 dead non-output gates (spanning >1 v5c 21,620-gate block and >1 v6 32,768-gate chunk)
        // plus live slot churn after w7's explicit credits hit 0.
        for d in 0..35_000u64 {
            let out = alloc_wire();
            let (in1, in2) = match d {
                0 => (w6, 2),
                1 => (w9, 3),
                _ => (2 + (d % 4), 2 + ((d + 1) % 4)),
            };
            gates.push(GateV5a {
                in1,
                in2,
                out,
                credits: 0,
                gate_type: if d % 2 == 0 {
                    GateType::XOR
                } else {
                    GateType::AND
                },
            });

            if d == 100 {
                let w_churn1 = alloc_wire();
                gates.push(GateV5a {
                    in1: 2,
                    in2: 1,
                    out: w_churn1,
                    credits: 1,
                    gate_type: GateType::XOR,
                });
                let w_churn2 = alloc_wire();
                gates.push(GateV5a {
                    in1: w_churn1,
                    in2: 5,
                    out: w_churn2,
                    credits: 0,
                    gate_type: GateType::AND,
                });
            }
        }

        // Pure output wires after all dead gates
        let w15 = alloc_wire();
        gates.push(GateV5a {
            in1: w12,
            in2: w13,
            out: w15,
            credits: CREDITS_OUTPUT,
            gate_type: GateType::XOR,
        });

        let w16 = alloc_wire();
        gates.push(GateV5a {
            in1: w14,
            in2: 5,
            out: w16,
            credits: CREDITS_OUTPUT,
            gate_type: GateType::AND,
        });

        // Outputs exercise explicit-credit multi-use, CREDITS_OUTPUT multi-use, pure outputs,
        // duplicate output IDs, and constant/primary-input pass-through outputs.
        let v5a_outputs = vec![w7, w8, w15, w16, w7, 0, 1, 2];
        write_v5a(&v5a_path, primary_inputs, v5a_outputs, &gates).await;

        try_prealloc(&v5a_path, &v5c_path)
            .await
            .expect("v5a -> v5c prealloc must succeed");
        let meta = try_prealloc_v6(&v5a_path, &v6_path, DEFAULT_ZSTD_LEVEL)
            .await
            .expect("v5a -> v6 prealloc must succeed");

        assert!(verify_v5c_checksum(&v5c_path)
            .await
            .expect("v5c checksum verification"));

        let mut v5c_reader = ReaderV5c::open(&v5c_path).expect("open v5c");
        let v5c_header = *v5c_reader.header();
        let v5c_outputs = v5c_reader.outputs().to_vec();

        let mut v6_reader = ReaderV6::open(&v6_path).expect("open v6");
        assert_eq!(*v6_reader.meta(), meta);
        assert_eq!(meta.primary_inputs, v5c_header.primary_inputs);
        assert_eq!(meta.num_outputs, v5c_header.num_outputs);
        assert_eq!(meta.scratch_space, v5c_header.scratch_space);
        assert_eq!(meta.xor_gates, v5c_header.xor_gates);
        assert_eq!(meta.and_gates, v5c_header.and_gates);
        assert_eq!(meta.total_gates().expect("total_gates"), gates.len() as u64);
        assert_eq!(meta.sink_slot, sink_slot);
        assert_eq!(meta.vk_hash, v5c_header.memo);
        assert_eq!(v6_reader.outputs(), v5c_outputs.as_slice());
        assert!(
            meta.scratch_space <= 20,
            "scratch_space should stay O(1) despite 35k dead gates, got {}",
            meta.scratch_space
        );
        assert!(
            v6_reader.metadata().chunk_index().len() >= 2,
            "test circuit should span multiple v6 chunks"
        );

        let input_sets: [[bool; 4]; 4] = [
            [false, false, false, false],
            [true, false, true, false],
            [false, true, false, true],
            [true, true, true, true],
        ];
        let expected_outputs: [Vec<bool>; 4] = std::array::from_fn(|l| {
            let [a, b, c, d] = input_sets[l];
            let v6 = a ^ b;
            let v7 = c & d;
            let v8 = b ^ c;
            let v9 = v6 & v7;
            let v10 = v6 ^ v8;
            let v11 = v7 & v8;
            let v12 = v8 ^ v9;
            let v13 = v9 & v11;
            let v14 = v10;
            let v15 = v12 ^ v13;
            let v16 = v14 & d;
            vec![v7, v8, v15, v16, v7, false, true, a]
        });

        let sessions: [SessionKeys; 4] =
            std::array::from_fn(|l| SessionKeys::new(0x10 + l as u8, &input_sets[l]));
        let scratch_u32 = u32::try_from(meta.scratch_space).expect("scratch_space fits u32");
        let out_u64: Vec<u64> = v5c_outputs.iter().map(|&o| o as u64).collect();

        // 1. Stream v5c blocks through GarblingInstanceImpl::garble_block_v5c & eval_block_v5c.
        let mut v5c_garblers: [GarblingInstanceImpl; 4] = std::array::from_fn(|l| {
            GarblingInstanceImpl::new(sessions[l].garble_config(scratch_u32))
        });
        let mut v5c_evaluators: [EvaluationInstanceImpl; 4] = std::array::from_fn(|l| {
            EvaluationInstanceImpl::new(sessions[l].eval_config(scratch_u32))
        });
        let mut v5c_cts: [Vec<u8>; 4] = std::array::from_fn(|_| Vec::new());

        let total_gates = v5c_header.total_gates();
        let mut block_idx = 0usize;
        let mut v5c_total_ands = 0usize;
        while let Some(chunk) = v5c_reader
            .next_blocks_chunk()
            .await
            .expect("read v5c blocks chunk")
        {
            for block in chunk.blocks_iter() {
                let num_gates = get_block_num_gates(total_gates, block_idx);
                let gate_triples: Vec<[u32; 3]> = block.gates[..num_gates]
                    .iter()
                    .map(|g| [g.in1, g.in2, g.out])
                    .collect();
                let types_slice = &block.types[..num_gates.div_ceil(8)];
                let mut block_cts = vec![[0u8; 16]; num_gates];

                for l in 0..4 {
                    let and_count = v5c_garblers[l]
                        .garble_block_v5c(&gate_triples, types_slice, &mut block_cts)
                        .expect("garble_block_v5c");
                    let eval_ands = v5c_evaluators[l]
                        .eval_block_v5c(&gate_triples, types_slice, &block_cts[..and_count])
                        .expect("eval_block_v5c");
                    assert_eq!(eval_ands, and_count);
                    for ct in &block_cts[..and_count] {
                        v5c_cts[l].extend_from_slice(ct);
                    }
                    if l == 0 {
                        v5c_total_ands += and_count;
                    }
                }
                block_idx += 1;
            }
        }
        assert!(
            block_idx >= 2,
            "test circuit should span multiple v5c blocks"
        );
        assert_eq!(v5c_total_ands as u64, meta.and_gates);

        // 2. Stream v6 batches through GarblingInstanceImpl::garble_soa_block,
        //    EvaluationInstanceImpl::eval_soa_block, and LockstepGarbler<4>::garble_soa_block.
        let mut v6_garblers: [GarblingInstanceImpl; 4] = std::array::from_fn(|l| {
            GarblingInstanceImpl::new(sessions[l].garble_config(scratch_u32))
        });
        let mut v6_evaluators: [EvaluationInstanceImpl; 4] = std::array::from_fn(|l| {
            EvaluationInstanceImpl::new(sessions[l].eval_config(scratch_u32))
        });
        let mut v6_cts: [Vec<u8>; 4] = std::array::from_fn(|_| Vec::new());

        let lockstep_configs: [GarblingInstanceConfig<'_>; 4] =
            std::array::from_fn(|l| sessions[l].garble_config(scratch_u32));
        let mut lockstep = LockstepGarbler::<4>::new(&lockstep_configs);
        let mut lockstep_cts: [Vec<u8>; 4] = std::array::from_fn(|_| Vec::new());
        let mut lockstep_evaluators: [EvaluationInstanceImpl; 4] = std::array::from_fn(|l| {
            EvaluationInstanceImpl::new(sessions[l].eval_config(scratch_u32))
        });

        let mut v6_total_gates = 0usize;
        let mut v6_total_ands = 0usize;
        while let Some(batch) = v6_reader.next_batch().expect("read v6 batch") {
            for chunk in &batch.chunks {
                v6_total_gates += chunk.gate_count() as usize;

                let ls_ct_starts: [usize; 4] = std::array::from_fn(|l| lockstep_cts[l].len());
                let ls_ands = lockstep
                    .garble_soa_block(
                        chunk.in1(),
                        chunk.in2(),
                        chunk.out(),
                        chunk.types(),
                        &mut lockstep_cts,
                    )
                    .expect("lockstep garble_soa_block");
                assert_eq!(ls_ands, chunk.and_count() as usize);
                v6_total_ands += ls_ands;

                for l in 0..4 {
                    let ct_start = v6_cts[l].len();
                    let g_ands = v6_garblers[l]
                        .garble_soa_block(
                            chunk.in1(),
                            chunk.in2(),
                            chunk.out(),
                            chunk.types(),
                            &mut v6_cts[l],
                        )
                        .expect("garble_soa_block");
                    assert_eq!(g_ands, ls_ands);

                    let e_ands = v6_evaluators[l]
                        .eval_soa_block(
                            chunk.in1(),
                            chunk.in2(),
                            chunk.out(),
                            chunk.types(),
                            &v6_cts[l][ct_start..],
                        )
                        .expect("eval_soa_block");
                    assert_eq!(e_ands, ls_ands);

                    let ls_eval_ands = lockstep_evaluators[l]
                        .eval_soa_block(
                            chunk.in1(),
                            chunk.in2(),
                            chunk.out(),
                            chunk.types(),
                            &lockstep_cts[l][ls_ct_starts[l]..],
                        )
                        .expect("eval_soa_block on lockstep ciphertexts");
                    assert_eq!(ls_eval_ands, ls_ands);
                }
            }
        }
        assert_eq!(v6_total_gates as u64, total_gates);
        assert_eq!(v6_total_ands as u64, meta.and_gates);

        // 3. Assert 100% bit-exact ciphertexts and output labels across all 4 sessions.
        for l in 0..4 {
            assert_eq!(v5c_cts[l].len(), (meta.and_gates as usize) * 16);
            assert_eq!(
                v6_cts[l], v5c_cts[l],
                "lane {l}: garble_soa_block (v6) ciphertexts must be bit-exact with garble_block_v5c (v5c)"
            );
            assert_eq!(
                lockstep_cts[l], v5c_cts[l],
                "lane {l}: LockstepGarbler<4> (v6) ciphertexts must be bit-exact with garble_block_v5c (v5c)"
            );

            let mut v5c_eval_vals = vec![false; out_u64.len()];
            let mut v6_eval_vals = vec![false; out_u64.len()];
            let mut ls_eval_vals = vec![false; out_u64.len()];
            v5c_evaluators[l].get_values(&out_u64, &mut v5c_eval_vals);
            v6_evaluators[l].get_values(&out_u64, &mut v6_eval_vals);
            lockstep_evaluators[l].get_values(&out_u64, &mut ls_eval_vals);
            assert_eq!(v5c_eval_vals, expected_outputs[l]);
            assert_eq!(v6_eval_vals, expected_outputs[l]);
            assert_eq!(ls_eval_vals, expected_outputs[l]);

            let mut out_bits = BitVec::with_capacity(out_u64.len());
            for &v in &expected_outputs[l] {
                out_bits.push(v);
            }

            let mut v5c_garb_labels = vec![[0u8; 16]; out_u64.len()];
            let mut v5c_eval_labels = vec![[0u8; 16]; out_u64.len()];
            let mut v6_garb_labels = vec![[0u8; 16]; out_u64.len()];
            let mut v6_eval_labels = vec![[0u8; 16]; out_u64.len()];
            let mut ls_garb_labels = vec![[0u8; 16]; out_u64.len()];
            let mut ls_eval_labels = vec![[0u8; 16]; out_u64.len()];

            v5c_garblers[l].get_selected_labels(&out_u64, &out_bits, &mut v5c_garb_labels);
            v5c_evaluators[l].get_labels(&out_u64, &mut v5c_eval_labels);
            v6_garblers[l].get_selected_labels(&out_u64, &out_bits, &mut v6_garb_labels);
            v6_evaluators[l].get_labels(&out_u64, &mut v6_eval_labels);
            lockstep.get_selected_labels(l, &out_u64, &out_bits, &mut ls_garb_labels);
            lockstep_evaluators[l].get_labels(&out_u64, &mut ls_eval_labels);

            assert_eq!(v5c_garb_labels, v5c_eval_labels);
            assert_eq!(v6_garb_labels, v5c_garb_labels);
            assert_eq!(v6_eval_labels, v5c_eval_labels);
            assert_eq!(ls_garb_labels, v5c_garb_labels);
            assert_eq!(ls_eval_labels, v5c_eval_labels);
        }
    }

    #[monoio::test]
    async fn test_try_prealloc_v6_error_parity_and_empty_circuit() {
        let dir = tempdir().expect("tempdir");

        // Empty-gates circuit with pass-through outputs.
        let v5a_empty = dir.path().join("v6_empty.v5a");
        let v6_empty = dir.path().join("v6_empty.v6");
        write_v5a(&v5a_empty, 2, vec![0, 1, 2, 3], &[]).await;
        let meta = try_prealloc_v6(&v5a_empty, &v6_empty, DEFAULT_ZSTD_LEVEL)
            .await
            .expect("empty v6 prealloc must succeed");
        assert_eq!(meta.primary_inputs, 2);
        assert_eq!(meta.num_outputs, 4);
        assert_eq!(meta.scratch_space, 5);
        assert_eq!(meta.sink_slot, 4);
        assert_eq!(meta.xor_gates, 0);
        assert_eq!(meta.and_gates, 0);
        let mut reader = ReaderV6::open(&v6_empty).expect("open empty v6");
        assert_eq!(reader.outputs(), &[0, 1, 2, 3]);
        assert!(reader.next_batch().expect("next_batch").is_none());

        // Duplicate live wire definition via dead gate -> DuplicateWireDefinition.
        let v5a_dup = dir.path().join("v6_dup.v5a");
        let v6_dup = dir.path().join("v6_dup.v6");
        write_v5a(
            &v5a_dup,
            2,
            vec![5],
            &[
                GateV5a {
                    in1: 2,
                    in2: 3,
                    out: 4,
                    credits: 1,
                    gate_type: GateType::XOR,
                },
                GateV5a {
                    in1: 2,
                    in2: 1,
                    out: 4,
                    credits: CREDITS_OUTPUT,
                    gate_type: GateType::AND,
                },
                GateV5a {
                    in1: 4,
                    in2: 3,
                    out: 5,
                    credits: CREDITS_OUTPUT,
                    gate_type: GateType::XOR,
                },
            ],
        )
        .await;
        let err = try_prealloc_v6(&v5a_dup, &v6_dup, DEFAULT_ZSTD_LEVEL)
            .await
            .expect_err("duplicate wire definition must fail in v6");
        assert!(matches!(
            err,
            PreallocError::DuplicateWireDefinition { wire: 4 }
        ));

        // Credits underflow on multi-use output -> CreditsUnderflow.
        let v5a_under = dir.path().join("v6_underflow.v5a");
        let v6_under = dir.path().join("v6_underflow.v6");
        write_v5a(
            &v5a_under,
            2,
            vec![4],
            &[
                GateV5a {
                    in1: 2,
                    in2: 3,
                    out: 4,
                    credits: 1,
                    gate_type: GateType::XOR,
                },
                GateV5a {
                    in1: 4,
                    in2: 2,
                    out: 5,
                    credits: 0,
                    gate_type: GateType::AND,
                },
                GateV5a {
                    in1: 4,
                    in2: 3,
                    out: 6,
                    credits: 0,
                    gate_type: GateType::XOR,
                },
            ],
        )
        .await;
        let err = try_prealloc_v6(&v5a_under, &v6_under, DEFAULT_ZSTD_LEVEL)
            .await
            .expect_err("credits underflow must fail in v6");
        assert!(matches!(err, PreallocError::CreditsUnderflow { wire: 4 }));

        // primary_inputs == u32::MAX - 2 leaves sink_slot == NO_SINK_SLOT -> PrimaryInputsOverflow.
        let v5a_ovf = dir.path().join("v6_sink_ovf.v5a");
        let v6_ovf = dir.path().join("v6_sink_ovf.v6");
        let border_inputs = u32::MAX as u64 - 2;
        write_v5a(&v5a_ovf, border_inputs, vec![], &[]).await;
        let err = try_prealloc_v6(&v5a_ovf, &v6_ovf, DEFAULT_ZSTD_LEVEL)
            .await
            .expect_err("primary_inputs colliding with NO_SINK_SLOT must fail in v6");
        assert!(matches!(
            err,
            PreallocError::PrimaryInputsOverflow { primary_inputs }
                if primary_inputs == border_inputs
        ));
        assert!(
            !v6_ovf.exists(),
            "failed preflight overflow check should not create output file"
        );
    }

    #[monoio::test]
    async fn test_v6_address_space_overflow_at_u32_max_boundary() {
        let dir = tempdir().expect("tempdir");

        // primary_inputs = u32::MAX - 3 => permanent_wires = u32::MAX - 1,
        // sink_slot = u32::MAX - 1, reserved_slots = u32::MAX.
        // Zero dynamic slots remain below u32::MAX (NO_SINK_SLOT).
        let primary_inputs = u32::MAX as u64 - 3;
        let permanent_wires = primary_inputs + 2;
        let sink_slot = u32::MAX - 1;

        // 1. A single live dynamic gate must immediately return AddressSpaceOverflow
        //    (never emitting slot u32::MAX into WriterV6 or failing later in finalize).
        let v5a_live = dir.path().join("v6_u32_max_live.v5a");
        let v6_live = dir.path().join("v6_u32_max_live.v6");
        write_v5a(
            &v5a_live,
            primary_inputs,
            vec![],
            &[GateV5a {
                in1: 0,
                in2: 1,
                out: permanent_wires,
                credits: 1,
                gate_type: GateType::XOR,
            }],
        )
        .await;
        let err = try_prealloc_v6(&v5a_live, &v6_live, DEFAULT_ZSTD_LEVEL)
            .await
            .expect_err("live gate at slot u32::MAX must return AddressSpaceOverflow");
        assert!(matches!(
            err,
            PreallocError::AddressSpaceOverflow { wire } if wire == permanent_wires
        ));

        // 2. Dead gates only (no dynamic slot allocated) succeed with scratch_space == u32::MAX.
        let v5a_dead = dir.path().join("v6_u32_max_dead.v5a");
        let v6_dead = dir.path().join("v6_u32_max_dead.v6");
        write_v5a(
            &v5a_dead,
            primary_inputs,
            vec![0, 1],
            &[GateV5a {
                in1: 0,
                in2: 1,
                out: permanent_wires,
                credits: CREDITS_OUTPUT,
                gate_type: GateType::AND,
            }],
        )
        .await;
        let meta = try_prealloc_v6(&v5a_dead, &v6_dead, DEFAULT_ZSTD_LEVEL)
            .await
            .expect("dead-only gate at primary_inputs = u32::MAX - 3 must succeed");
        assert_eq!(meta.scratch_space, u32::MAX as u64);
        assert_eq!(meta.sink_slot, sink_slot);
        assert_eq!(meta.and_gates, 1);

        let mut reader = ReaderV6::open(&v6_dead).expect("open boundary v6");
        assert_eq!(reader.outputs(), &[0, 1]);
        let batch = reader.next_batch().expect("batch").expect("1 gate batch");
        assert_eq!(batch.total_gates, 1);
        assert_eq!(batch.chunks[0].out(), &[sink_slot]);
        assert!(reader.next_batch().expect("eof").is_none());
    }
}
