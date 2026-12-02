//! Emits the test tier cfgs, as `ragu_pcd`'s build script does.

#[path = "../../../crates/ragu_pcd/tiers.rs"]
mod tiers;

fn main() {
    println!("cargo:rerun-if-changed=../../../crates/ragu_pcd/tiers.rs");
    tiers::emit();
}
