//! The test tiers, for the build scripts of crates whose tests declare one:
//! `ragu_pcd`'s, and `lean_extraction`'s, which includes this file. See the
//! justfile's header.

use std::env;

/// Emits the cfgs of the tier `RAGU_TEST_TIER` names. The tiers each include
/// the one before: `fast` (`just test`), `ci` (PR CI, and the default) and
/// `full` (scheduled CI). `ci` sets `ragu_tier_ci`, and `full` sets it and
/// `ragu_tier_full`.
pub fn emit() {
    println!("cargo:rerun-if-env-changed=RAGU_TEST_TIER");
    println!("cargo:rustc-check-cfg=cfg(ragu_tier_ci)");
    println!("cargo:rustc-check-cfg=cfg(ragu_tier_full)");
    match env::var("RAGU_TEST_TIER").as_deref() {
        Ok("fast") => {}
        Err(env::VarError::NotPresent) | Ok("" | "ci") => {
            println!("cargo:rustc-cfg=ragu_tier_ci");
        }
        Ok("full") => {
            println!("cargo:rustc-cfg=ragu_tier_ci");
            println!("cargo:rustc-cfg=ragu_tier_full");
        }
        tier => panic!("RAGU_TEST_TIER is `fast`, `ci` or `full`, not {tier:?}"),
    }
}
