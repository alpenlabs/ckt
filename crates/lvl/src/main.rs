//! `lvl` CLI: circuit transformation tools for the CKT format.

mod cli;

use ckt_lvl::prealloc;
use cli::{Cli, Command, OutputFormat};

use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[monoio::main(timer_enabled = true)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Cli::parse_args();

    match args.command {
        Command::Prealloc(prealloc_args) => run_prealloc(prealloc_args).await,
    }
}

async fn run_prealloc(args: cli::PreallocCommand) -> Result<(), Box<dyn std::error::Error>> {
    match args.format {
        OutputFormat::V5c => {
            println!("Circuit Preallocation - v5a to v5c Converter");
            println!("=============================================");
            println!("Input:  {}", args.input.display());
            println!("Output: {}", args.output.display());
            println!();

            prealloc::try_prealloc(&args.input, &args.output).await?;
        }
        OutputFormat::V6 => {
            println!("Circuit Preallocation - v5a to v6 Converter");
            println!("=============================================");
            println!("Input:      {}", args.input.display());
            println!("Output:     {}", args.output.display());
            println!("Zstd level: {}", args.zstd_level);
            println!();

            let meta =
                prealloc::try_prealloc_v6(&args.input, &args.output, args.zstd_level).await?;
            println!(
                "Written v6: {} gates ({} XOR, {} AND), scratch_space={}, sink_slot={}",
                meta.total_gates()?,
                meta.xor_gates,
                meta.and_gates,
                meta.scratch_space,
                meta.sink_slot,
            );
        }
    }

    println!();
    println!("Conversion complete!");
    Ok(())
}
