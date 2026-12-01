//! Measures checked selective-stage decompression pages at rank 14 with
//! 19 header fields.
//!
//! `cargo run --profile fast-test -p ragu_pcd --features baked,test-utils --example decompression_paging`

use ragu_core::Result;
use ragu_pcd::{pasta, profile::paging::monolithic::decompression};

fn main() -> Result<()> {
    for report in decompression::<19>(pasta::baked())? {
        println!(
            "{}: {} → {} pages, {} → {} carry slots, peak {} gates",
            report.side,
            report.original_pages,
            report.candidate_pages,
            report.original_carry_slots,
            report.candidate_carry_slots,
            report.peak_gates,
        );
        println!(
            "  Largest component without carry: {} local gates",
            report.largest_component,
        );
    }
    Ok(())
}
