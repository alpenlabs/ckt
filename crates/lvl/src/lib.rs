//! Circuit transformation utilities for CKT format conversion.
//!
//! This crate provides tools for converting v5a circuits to v5c flat format
//! or v6 (`CKT6`) streaming SoA+Zstd format with wire address preallocation.
//!
//! # Key Features
//! - **Preallocation**: Convert v5a (wire IDs + credits) to v5c or v6 (memory addresses)
//! - **Memory efficient**: Uses slab allocation for minimal memory footprint
//!
//! # Example
//! ```no_run
//! # async fn run() -> Result<(), ckt_lvl::prealloc::PreallocError> {
//! use ckt_lvl::prealloc;
//!
//! prealloc::try_prealloc("input.v5a", "output.v5c").await?;
//! prealloc::try_prealloc_v6("input.v5a", "output.v6", ckt_fmtv6::DEFAULT_ZSTD_LEVEL).await?;
//! # Ok(())
//! # }
//! ```

/// Wire address preallocation (v5a to v5c and v6 conversion).
pub mod prealloc;
/// Slab-style allocator for wire memory addresses.
pub mod slab;
/// Compact wire identifier types.
pub mod types;

// Dependencies of the `lvl` binary only.
use clap as _;
use mimalloc as _;
use monoio as _;
