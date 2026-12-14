//! Check claimed wire credits against actual usage in a v5a circuit file

use std::path::PathBuf;

use ckt_fmtv5_types::v5::a::reader::CircuitReaderV5a;
use clap::Parser;
use indicatif::ProgressBar;
// use roaring::{RoaringBitmap, RoaringTreemap};

/// Verify claimed wire credits against actual wire usage for a v5a circuit file.
#[derive(Parser, Debug)]
#[command(name = "dupecheck", author, version, about, long_about = None)]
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

    const START: u64 = 0;
    const NUM: usize = 100000;
    let range = START..START + NUM as u64;
    let mut claimed: Vec<u32> = vec![0; NUM];
    let mut actual: Vec<u32> = vec![0; NUM];

    let mut max_creds = 0;

    let pb = ProgressBar::new(reader.header().total_gates());
    loop {
        let block = match reader.next_block_soa().await.unwrap() {
            Some(block) => block,
            None => break,
        };
        for i in 0..block.gates_in_block {
            if range.contains(&block.out[i]) {
                let idx = block.out[i] as usize % NUM;
                claimed[idx] = block.credits[i];
            }

            if range.contains(&block.in1[i]) {
                let idx = block.in1[i] as usize % NUM;
                actual[idx] += 1;
            }

            if range.contains(&block.in2[i]) {
                let idx = block.in2[i] as usize % NUM;
                actual[idx] += 1;
            }
            max_creds = max_creds.max(block.credits[i]);
        }
        pb.inc(block.gates_in_block as u64);
    }
    pb.finish();

    dbg!(max_creds);

    let mut mismatches = Vec::new();
    for i in 0..NUM {
        if claimed[i] != actual[i] {
            let wire_id = START + i as u64;
            mismatches.push((wire_id, claimed[i], actual[i]));
        }
    }

    if mismatches.is_empty() {
        println!("✓ All gates match! Claimed credits equal actual usage.");
    } else {
        println!("\n✗ Found {} mismatches:\n", mismatches.len());
        println!(
            "{:<12} {:<12} {:<12} {:<12}",
            "Wire ID", "Claimed", "Actual", "Difference"
        );
        println!("{}", "-".repeat(52));
        for (wire_id, claimed_val, actual_val) in &mismatches {
            let diff = *actual_val as i64 - *claimed_val as i64;
            println!(
                "{:<12} {:<12} {:<12} {:+<12}",
                wire_id, claimed_val, actual_val, diff
            );
        }
        println!("\nTotal mismatches: {}/{}", mismatches.len(), NUM);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_input_path() {
        let cli = Cli::try_parse_from(["dupecheck", "/tmp/circuit.v5a"]).unwrap();
        assert_eq!(cli.input, PathBuf::from("/tmp/circuit.v5a"));
    }

    #[test]
    fn cli_requires_input_path() {
        assert!(Cli::try_parse_from(["dupecheck"]).is_err());
    }
}
