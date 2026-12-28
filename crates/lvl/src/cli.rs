use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// Output circuit container format for preallocation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputFormat {
    /// CKT v5c flat 256 KiB-block format.
    #[default]
    #[value(name = "v5c")]
    V5c,
    /// CKT v6 (`CKT6`) streaming SoA+Zstd container format.
    #[value(name = "v6")]
    V6,
}

/// Circuit Level Organizer - Tools for circuit transformation
#[derive(Parser, Debug)]
#[command(name = "lvl")]
#[command(author, version, about, long_about = None)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Command {
    /// Preallocate wires and convert v5a to v5c or v6 format
    Prealloc(PreallocCommand),
}

#[derive(Parser, Debug)]
pub(crate) struct PreallocCommand {
    /// Input v5a CKT file path
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,

    /// Output CKT file path
    #[arg(value_name = "OUTPUT")]
    pub(crate) output: PathBuf,

    /// Output circuit container format
    #[arg(long, value_enum, default_value_t = OutputFormat::V5c)]
    pub(crate) format: OutputFormat,

    /// Zstd compression level for v6 output
    #[arg(
        long,
        default_value_t = ckt_fmtv6::DEFAULT_ZSTD_LEVEL,
        allow_hyphen_values = true
    )]
    pub(crate) zstd_level: i32,
}

impl Cli {
    /// Parse command line arguments
    pub(crate) fn parse_args() -> Self {
        Cli::parse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prealloc_defaults_to_v5c_and_zstd_level_3() {
        let cli = Cli::try_parse_from(["lvl", "prealloc", "in.v5a", "out.v5c"])
            .expect("parse default prealloc args");
        let Command::Prealloc(cmd) = cli.command;
        assert_eq!(cmd.input, PathBuf::from("in.v5a"));
        assert_eq!(cmd.output, PathBuf::from("out.v5c"));
        assert_eq!(cmd.format, OutputFormat::V5c);
        assert_eq!(cmd.zstd_level, 3);
    }

    #[test]
    fn prealloc_parses_v6_and_custom_zstd_level() {
        let cli = Cli::try_parse_from([
            "lvl",
            "prealloc",
            "in.v5a",
            "out.v6",
            "--format",
            "v6",
            "--zstd-level",
            "7",
        ])
        .expect("parse v6 args");
        let Command::Prealloc(cmd) = cli.command;
        assert_eq!(cmd.format, OutputFormat::V6);
        assert_eq!(cmd.zstd_level, 7);

        let cli_neg = Cli::try_parse_from([
            "lvl",
            "prealloc",
            "in.v5a",
            "out.v6",
            "--format",
            "v6",
            "--zstd-level",
            "-1",
        ])
        .expect("parse negative zstd level");
        let Command::Prealloc(cmd_neg) = cli_neg.command;
        assert_eq!(cmd_neg.format, OutputFormat::V6);
        assert_eq!(cmd_neg.zstd_level, -1);
    }

    #[test]
    fn prealloc_rejects_unknown_format() {
        let err = Cli::try_parse_from(["lvl", "prealloc", "in.v5a", "out.bin", "--format", "v7"]);
        assert!(err.is_err());
    }
}
