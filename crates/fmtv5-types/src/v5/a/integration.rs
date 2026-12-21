use crate::v5::a::reader::{CircuitReaderV5a, verify_v5a_checksum};
use crate::v5::a::writer::CircuitWriterV5a;
use tempfile::tempdir;

use crate::{
    GateType,
    v5::a::{BLOCK_SIZE_BYTES, GATES_PER_BLOCK, GateV5a, MAX_CREDITS, MAX_WIRE_ID},
};

fn mk_gate(i: u64) -> GateV5a {
    GateV5a {
        in1: ((1 << 34) + i * 7 + 1) & MAX_WIRE_ID,
        in2: ((1 << 35) + i * 11 + 2) & MAX_WIRE_ID,
        out: (MAX_WIRE_ID - i * 13) & MAX_WIRE_ID,
        credits: (((i as u32) * 5 + 1) & MAX_CREDITS),
        gate_type: if i.is_multiple_of(3) {
            GateType::AND
        } else {
            GateType::XOR
        },
    }
}

async fn write_file(
    path: &std::path::Path,
    primary_inputs: u64,
    outputs: Vec<u64>,
    memo: [u8; 32],
    gates: &[GateV5a],
) {
    let mut w = CircuitWriterV5a::new(path, primary_inputs, outputs, memo)
        .await
        .unwrap();
    w.write_gates(gates).await.unwrap();
    w.finalize().await.unwrap();
}

#[monoio::test]
async fn round_trip_small() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("rt_small.v5a");
    let memo = [1u8; 32];

    let outputs = vec![2, (1 << 34) - 1, 1 << 34, 1 << 35, MAX_WIRE_ID];
    let gates: Vec<_> = (0..123u64).map(mk_gate).collect();
    write_file(&path, 42, outputs.clone(), memo, &gates).await;

    let mut r = CircuitReaderV5a::open(&path).unwrap();
    assert_eq!(r.header().primary_inputs, 42);
    assert_eq!(r.header().memo, memo);
    assert_eq!(r.outputs(), &outputs[..]);

    // Accumulate all gates back
    let mut acc: Vec<GateV5a> = Vec::new();
    while let Some(v) = r.next_block().await.unwrap() {
        acc.extend(v);
    }

    assert_eq!(acc.len(), gates.len());
    for (i, (g0, g1)) in gates.iter().zip(&acc).enumerate() {
        assert_eq!(g0.in1, g1.in1, "in1 mismatch at {}", i);
        assert_eq!(g0.in2, g1.in2, "in2 mismatch at {}", i);
        assert_eq!(g0.out, g1.out, "out mismatch at {}", i);
        assert_eq!(g0.credits, g1.credits, "credits mismatch at {}", i);
        assert_eq!(g0.gate_type, g1.gate_type, "type mismatch at {}", i);
    }

    assert!(verify_v5a_checksum(path).await.unwrap());
}

#[monoio::test]
async fn round_trip_cross_triplebuffer_chunk_boundary() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("rt_big.v5a");

    // Enough blocks to exceed one 4 MiB triple-buffer chunk.
    const BUFFER_SIZE: usize = 4 * 1024 * 1024;
    let blocks_needed = BUFFER_SIZE / BLOCK_SIZE_BYTES + 5;
    let total_gates = (blocks_needed * GATES_PER_BLOCK + 17) as u64;

    let outputs = vec![9, 10, 11];
    let gates: Vec<_> = (0..total_gates).map(mk_gate).collect();

    write_file(&path, 7, outputs.clone(), [0u8; 32], &gates).await;

    let mut r = CircuitReaderV5a::open(&path).unwrap();
    assert_eq!(r.outputs(), &outputs[..]);

    // Stream all blocks via SoA, count and validate a few positions
    let mut seen = 0usize;
    let mut probe_positions = [
        0usize,
        GATES_PER_BLOCK - 1,
        GATES_PER_BLOCK + 13,
        gates.len() - 1,
    ];
    probe_positions.sort_unstable();
    let mut next_probe = 0usize;

    while let Some(blk) = r.next_block_soa().await.unwrap() {
        for i in 0..blk.gates_in_block {
            let idx = seen + i;
            if next_probe < probe_positions.len() && idx == probe_positions[next_probe] {
                // Compare with original
                let g = mk_gate(idx as u64);
                assert_eq!(blk.in1[i], g.in1);
                assert_eq!(blk.in2[i], g.in2);
                assert_eq!(blk.out[i], g.out);
                assert_eq!(blk.credits[i], g.credits);
                assert_eq!(blk.gate_types[i], g.gate_type);
                next_probe += 1;
            }
        }
        seen += blk.gates_in_block;
    }
    assert_eq!(seen, gates.len());
    assert!(verify_v5a_checksum(path).await.unwrap());
}

#[monoio::test]
async fn v5a_layout_preserves_all_36_bits() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("layout.v5a");
    let gate = GateV5a {
        in1: 1 << 34,
        in2: 1 << 35,
        out: (1 << 36) - 1,
        credits: 0xFF_FFFF,
        gate_type: GateType::AND,
    };
    let mut gates = vec![gate; 257];
    gates[1].in1 = (1 << 36) - 1;
    write_file(&path, 2, vec![gate.out], [7; 32], &gates).await;
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(&bytes[..8], b"Zk2u\x07\0\0\0");
    assert_eq!(&bytes[104..109], &[255, 255, 255, 255, 15]);
    assert_eq!(bytes.len(), 109 + 2 * 4256);
    let block = &bytes[109..];
    // Two IDs share a byte. The first occupies its low nibble.
    assert_eq!(&block[..9], &[0, 0, 0, 0, 0xf4, 255, 255, 255, 255]);
    assert_eq!(block[1152 + 4], 8);
    assert_eq!(&block[2304..2313], &[255; 9]);
    assert_eq!(&block[3456..3459], &[255; 3]);
    assert_eq!(block[4224], 255);
    assert_eq!(block[4256 + 4], 4); // Unused high nibble stays zero.
    assert!(verify_v5a_checksum(&path).await.unwrap());
    let mut reader = CircuitReaderV5a::open(&path).unwrap();
    for expected in gates.chunks(256) {
        let block = reader.next_block().await.unwrap().unwrap();
        assert_eq!(block.len(), expected.len());
        for (actual, want) in block.iter().zip(expected) {
            assert_eq!(
                (actual.in1, actual.in2, actual.out),
                (want.in1, want.in2, want.out)
            );
            assert_eq!(
                (actual.credits, actual.gate_type),
                (want.credits, want.gate_type)
            );
        }
    }
    assert!(reader.next_block().await.unwrap().is_none());
}

#[monoio::test]
async fn rejects_oversized_inputs_gates_and_outputs() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("limits.v5a");
    let limit = 1 << 36;
    // Two reserved IDs, so at most 2^36 - 2 primaries.
    assert!(
        CircuitWriterV5a::new(&path, limit - 1, vec![], [0; 32])
            .await
            .is_err()
    );
    let mut writer = CircuitWriterV5a::new(&path, limit - 2, vec![limit - 1], [0; 32])
        .await
        .unwrap();
    for gate in [
        GateV5a {
            in1: limit,
            ..mk_gate(0)
        },
        GateV5a {
            in2: limit,
            ..mk_gate(0)
        },
        GateV5a {
            out: limit,
            ..mk_gate(0)
        },
        GateV5a {
            credits: 1 << 24,
            ..mk_gate(0)
        },
    ] {
        assert!(writer.write_gate(gate).await.is_err());
    }
    assert_eq!(writer.finalize().await.unwrap().total_gates, 0);
    assert!(verify_v5a_checksum(&path).await.unwrap());
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[108] |= 0x10;
    std::fs::write(&path, bytes).unwrap();
    assert!(CircuitReaderV5a::open(&path).is_err());
}

#[monoio::test]
async fn rejects_incompatible_versions_and_bad_lengths() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bad.v5a");
    write_file(&path, 2, vec![3], [0; 32], &[mk_gate(0)]).await;
    let original = std::fs::read(&path).unwrap();
    // A previous v5a version, v5c format type and nonzero flags are all invalid.
    for (offset, value) in [(4, 0x06), (5, 2), (6, 1), (7, 1)] {
        let mut bytes = original.clone();
        bytes[offset] = value;
        std::fs::write(&path, bytes).unwrap();
        assert!(CircuitReaderV5a::open(&path).is_err());
        assert!(verify_v5a_checksum(&path).await.is_err());
    }
    for offset in [72, 80, 88, 96] {
        let mut bytes = original.clone();
        bytes[offset..offset + 8].fill(0xff);
        std::fs::write(&path, bytes).unwrap();
        assert!(CircuitReaderV5a::open(&path).is_err());
        assert!(verify_v5a_checksum(&path).await.is_err());
    }
    for len in [original.len() - 1, original.len() + 1] {
        let mut bytes = original.clone();
        bytes.resize(len, 0);
        std::fs::write(&path, bytes).unwrap();
        assert!(CircuitReaderV5a::open(&path).is_err());
        assert!(verify_v5a_checksum(&path).await.is_err());
    }
}
