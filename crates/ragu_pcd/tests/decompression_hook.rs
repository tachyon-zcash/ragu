//! The decompression prover's test hook. It is compiled into every test
//! build, so the prover calls it whichever test tier is built; the tests
//! that drive it are in `decompression.rs`.

use udon::field::Field;

std::thread_local! {
    // The hook's site runs on the thread invoking fuse, outside its
    // parallel jobs. Other tests and worker threads always see false.
    static OTHER_NESTED_IPA_POLYNOMIAL: core::cell::Cell<bool> =
        const { core::cell::Cell::new(false) };
}

/// Runs `f` with an aggregator prover that commits, in its nested batch,
/// the challenge polynomial of other round challenges than the nested
/// IPA's, and restores the honest prover on unwind.
pub(crate) fn with_other_nested_ipa_polynomial<T>(f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            OTHER_NESTED_IPA_POLYNOMIAL.set(false);
        }
    }
    assert!(!OTHER_NESTED_IPA_POLYNOMIAL.get());
    let _reset = Reset;
    OTHER_NESTED_IPA_POLYNOMIAL.set(true);
    f()
}

/// Test hook: changes the round challenges the prover builds the nested
/// IPA's challenge polynomial from, when
/// [`with_other_nested_ipa_polynomial`] asks.
pub(crate) fn mutate_nested_ipa_rounds<F: Field>(rounds: &mut [F]) {
    if OTHER_NESTED_IPA_POLYNOMIAL.get() {
        rounds[0] += F::ONE;
    }
}
