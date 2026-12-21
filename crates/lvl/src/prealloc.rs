use std::collections::hash_map::Entry;

use ahash::{HashMap, HashMapExt};
use ckt_fmtv5_types::v5::{a::reader::CircuitReaderV5a, c::*};
use indicatif::ProgressBar;

use crate::slab::FakeSlabAllocator;

/// Converts the v5a circuit at `input` into a v5c circuit at `output`, assigning
/// each wire a memory address.
pub async fn prealloc(input: &str, output: &str) {
    let mut slab = FakeSlabAllocator::new();

    let mut reader = CircuitReaderV5a::open(input).unwrap();
    let header = reader.header();
    let mut writer = WriterV5c::new(
        output,
        header.primary_inputs,
        header.num_outputs,
        header.memo,
    )
    .await
    .unwrap();
    let mut wire_map = WireMap::new();

    for _ in 0..header.primary_inputs + 2 {
        slab.allocate();
    }

    dbg!(reader.outputs());

    let pb = ProgressBar::new(header.total_gates());

    let mut temp_count = 0;

    while let Some(block) = reader.next_block_soa().await.unwrap() {
        for i in 0..block.gates_in_block {
            let in1 = lookup_wire::<false>(
                &mut wire_map,
                &mut slab,
                block.in1[i],
                header.primary_inputs,
            )
            .unwrap();
            let in2 = lookup_wire::<false>(
                &mut wire_map,
                &mut slab,
                block.in2[i],
                header.primary_inputs,
            )
            .unwrap();

            let out_wire_id = slab.allocate();
            wire_map.insert(
                block.out[i],
                WireEntry {
                    slab_idx: out_wire_id,
                    credits_remaining: block.credits[i],
                },
            );
            writer
                .write_gate(
                    GateV5c {
                        in1: in1 as u32,
                        in2: in2 as u32,
                        out: out_wire_id as u32,
                    },
                    block.gate_types[i],
                )
                .await
                .unwrap();
        }
        temp_count += block.gates_in_block;
        if temp_count > 1_000_000 {
            pb.inc(temp_count as u64);
            temp_count = 0;
        }
    }
    pb.finish();

    let outputs = reader
        .outputs()
        .iter()
        .map(|o| {
            lookup_wire::<true>(&mut wire_map, &mut slab, *o, header.primary_inputs)
                .expect("output wire to be produced by a gate or passed from inputs")
                as u32
        })
        .collect();

    writer
        .finalize(slab.max_allocated_concurrently() as u64, outputs)
        .await
        .unwrap();
}

type AbsoluteWireId = u64;

#[derive(Debug)]
struct WireEntry {
    slab_idx: usize,
    credits_remaining: u32,
}

type WireMap = HashMap<AbsoluteWireId, WireEntry>;

fn lookup_wire<const IGNORE_CREDS: bool>(
    map: &mut WireMap,
    slab: &mut FakeSlabAllocator,
    wire: AbsoluteWireId,
    primary_inputs: u64,
) -> Option<usize> {
    if wire < primary_inputs + 2 {
        return Some(wire as usize);
    }
    let Entry::Occupied(mut entry) = map.entry(wire) else {
        dbg!(wire);
        return None;
    };

    let idx = entry.get().slab_idx;
    if !IGNORE_CREDS {
        match entry.get().credits_remaining {
            1 => {
                entry.remove();
                slab.deallocate(idx);
            }
            _ => entry.get_mut().credits_remaining -= 1,
        }
    }
    Some(idx)
}

#[cfg(test)]
mod tests {
    use super::prealloc;
    use ckt_fmtv5_types::{
        v5::{
            a::{
                reader::{verify_v5a_checksum, CircuitReaderV5a},
                writer::CircuitWriterV5a,
                GateV5a,
            },
            c::{verify_v5c_checksum, GateV5c, ReaderV5c},
        },
        GateType::{AND, XOR},
    };

    #[monoio::test]
    async fn prealloc_keeps_wide_wires_distinct() {
        let dir = std::env::temp_dir().join(format!("ckt-lvl-wide-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let input = dir.join("wide.v5a");
        let output = dir.join("flat.v5c");
        let memo = [0x5a; 32];
        // Both wires must stay live despite sharing all 34 low bits.
        // (a XOR b) XOR (a AND b) computes a OR b.
        let low = 4;
        let high = (1 << 34) + low;
        let result = (1 << 35) + 5;
        let mut writer = CircuitWriterV5a::new(&input, 2, vec![result], memo)
            .await
            .unwrap();
        let gate = |in1, in2, out, credits, gate_type| GateV5a {
            in1,
            in2,
            out,
            credits,
            gate_type,
        };
        writer
            .write_gates(&[
                gate(2, 3, low, 1, XOR),
                gate(2, 3, high, 1, AND),
                gate(low, high, result, 0, XOR),
            ])
            .await
            .unwrap();
        writer.finalize().await.unwrap();
        assert!(verify_v5a_checksum(&input).await.unwrap());
        assert_eq!(CircuitReaderV5a::open(&input).unwrap().outputs(), &[result]);

        prealloc(input.to_str().unwrap(), output.to_str().unwrap()).await;

        assert!(verify_v5c_checksum(&output).await.unwrap());
        let mut reader = ReaderV5c::open(output).unwrap();
        let header = reader.header();
        assert_eq!(header.memo, memo);
        assert_eq!(header.primary_inputs, 2);
        assert_eq!((header.xor_gates, header.and_gates), (2, 1));
        assert_eq!(header.scratch_space, 6);
        assert_eq!(reader.outputs(), &[4]);
        let chunk = reader.next_blocks_chunk().await.unwrap().unwrap();
        let block = chunk.blocks_iter().next().unwrap();
        assert_eq!(block.gates[0], GateV5c::new(2, 3, 4));
        assert_eq!(block.gates[1], GateV5c::new(2, 3, 5));
        // The final gate reuses the first slot after both operands' last use.
        assert_eq!(block.gates[2], GateV5c::new(4, 5, 4));
        assert_eq!(
            [block.gate_type(0), block.gate_type(1), block.gate_type(2)],
            [XOR, AND, XOR]
        );
        drop(reader);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
