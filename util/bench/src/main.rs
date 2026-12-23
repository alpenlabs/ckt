//! Circuit level size histogram analyzer

use std::collections::hash_map::Entry;
use std::path::PathBuf;

use ahash::{HashMap, HashMapExt};
use ckt_fmtv5_types::v5::a::reader::CircuitReaderV5a;
use ckt_lvl::slab::FakeSlabAllocator;
use clap::Parser;
use indicatif::ProgressBar;

/// Analyze maximum concurrent slab allocations for a v5a circuit file.
#[derive(Parser, Debug)]
#[command(name = "bench", author, version, about, long_about = None)]
struct Cli {
    /// Input v5a circuit file path
    #[arg(value_name = "INPUT")]
    input: PathBuf,
}

#[monoio::main]
async fn main() {
    let cli = Cli::parse();
    let mut reader = CircuitReaderV5a::open(&cli.input).unwrap_or_else(|e| {
        eprintln!("Error opening {}: {e}", cli.input.display());
        std::process::exit(1);
    });
    let pb = ProgressBar::new(reader.header().total_gates());

    let perma_wires = reader.header().primary_inputs + 2;

    let mut slab = FakeSlabAllocator::new();
    let mut creds: HashMap<u64, (usize, u32)> = HashMap::new();
    for _ in 0..perma_wires {
        slab.allocate();
    }

    while let Some(block) = reader.next_block_soa().await.unwrap() {
        for i in 0..block.gates_in_block {
            lookup_wire(perma_wires, &mut creds, &mut slab, block.in1[i]);
            lookup_wire(perma_wires, &mut creds, &mut slab, block.in2[i]);
            let out_slab_idx = slab.allocate();
            creds.insert(block.out[i], (out_slab_idx, block.credits[i]));
        }

        pb.inc(block.gates_in_block as u64);
        pb.println(format!("{}", slab.max_allocated_concurrently()));
    }
    pb.finish();
    dbg!(slab.max_allocated_concurrently());
}

fn lookup_wire(
    perma_wires: u64,
    creds: &mut HashMap<u64, (usize, u32)>,
    slab: &mut FakeSlabAllocator,
    wire_id: u64,
) {
    if wire_id <= perma_wires {
        return;
    }
    let Entry::Occupied(mut entry) = creds.entry(wire_id) else {
        panic!("unavailable wire");
    };

    let (slab_idx, creds_remaining) = entry.get_mut();
    match creds_remaining {
        1 => {
            slab.deallocate(*slab_idx);
            entry.remove();
        }
        _ => {
            *creds_remaining -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_input_path() {
        let cli = Cli::try_parse_from(["bench", "/tmp/circuit.v5a"]).unwrap();
        assert_eq!(cli.input, PathBuf::from("/tmp/circuit.v5a"));
    }

    #[test]
    fn cli_requires_input_path() {
        assert!(Cli::try_parse_from(["bench"]).is_err());
    }
}
