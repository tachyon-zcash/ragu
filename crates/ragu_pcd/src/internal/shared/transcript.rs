//! Transcript abstraction for Fiat-Shamir transforms.
//!
//! Wraps a Poseidon [`Sponge`] to provide domain-separated challenge generation
//! for the PCD protocol. Domain separation is mandatory at construction.
//!
//! ### Usage
//!
//! ```rust,ignore
//! // Initialize transcript with mandatory domain separation
//! let mut transcript = Transcript::new(dr, params, b"ragu-pcd-v1")?;
//!
//! // Absorb a single field element via Buffer trait
//! value.write(dr, &mut transcript)?;
//!
//! // Squeeze a single field element challenge
//! let w = transcript.challenge(dr)?;
//!
//! ```
//!
//! ### Safety
//!
//! The underlying [`Sponge`] uses additive absorption: absorbing a zero field
//! element is identical to not absorbing it, so `absorb([v])` and
//! `absorb([v, 0])` produce the same sponge state. General-purpose transcript
//! libraries (e.g. Merlin) defend against this by length-prefixing every
//! absorbed message. This transcript does not for efficiency reasons.
//!
//! In our PCD protocol, the message sequence between prover and verifier is
//! fixed by the circuit code, so a prover cannot inject extra zero elements
//! into the transcript without being rejected by the verifier.
//! Transcripts of protocols with different interaction sequences are
//! domain-separated by protocol tags during construction [`Transcript::new`].

use ragu_core::{PoseidonPermutation, Result, drivers::Driver};
use ragu_primitives::{Element, io::Buffer, poseidon::Sponge};
use udon::field::Field;

/// Transcript wrapper around Poseidon [`Sponge`] for Fiat-Shamir transforms.
pub struct Transcript<'dr, D: Driver<'dr>, P: PoseidonPermutation<D::F>> {
    sponge: Sponge<'dr, D, P>,
}

impl<'dr, D: Driver<'dr>, P: PoseidonPermutation<D::F>> Clone for Transcript<'dr, D, P> {
    fn clone(&self) -> Self {
        Transcript {
            sponge: self.sponge.clone(),
        }
    }
}

impl<'dr, D: Driver<'dr>, P: PoseidonPermutation<D::F>> Transcript<'dr, D, P> {
    /// Creates a new transcript with mandatory domain separation.
    ///
    /// The `tag` is absorbed as field elements (length-prefixed, 16 bytes per
    /// element via u128 conversion) to bind the transcript to a protocol context.
    ///
    /// # Field size constraint
    ///
    /// Assumes the field modulus exceeds 128 bits so that each 16-byte chunk
    /// maps to a unique field element. See [#51] and [#1] for the broader
    /// effort to decouple Ragu from Pasta-specific field assumptions.
    ///
    /// [#51]: https://github.com/tachyon-zcash/ragu/issues/51
    /// [#1]: https://github.com/tachyon-zcash/ragu/issues/1
    pub fn new(dr: &mut D, params: &'dr P, tag: &[u8]) -> Result<Self> {
        let mut sponge = Sponge::new(dr, params);

        // prefix with the tag length
        let len_elem = Element::constant(dr, D::F::from(tag.len() as u64));
        sponge.absorb(dr, &len_elem)?;

        // Then absorb the tag content in 16-byte chunks as u128
        for chunk in tag.chunks(16) {
            let bytes: [u8; 16] = core::array::from_fn(|i| chunk.get(i).copied().unwrap_or(0));
            let elem = Element::constant(dr, D::F::from_u128(u128::from_le_bytes(bytes)));
            sponge.absorb(dr, &elem)?;
        }

        Ok(Transcript { sponge })
    }

    /// Squeezes a single field element challenge from the transcript.
    pub fn challenge(&mut self, dr: &mut D) -> Result<Element<'dr, D>> {
        self.sponge.squeeze(dr)
    }
}

impl<'dr, D: Driver<'dr>, P: PoseidonPermutation<D::F>> Buffer<'dr, D> for Transcript<'dr, D, P> {
    fn write(&mut self, dr: &mut D, value: &Element<'dr, D>) -> Result<()> {
        self.sponge.absorb(dr, value)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use proptest::prelude::*;
    use ragu_core::{
        Cycle,
        maybe::Maybe,
        pasta::{Fp, Pasta},
    };
    use ragu_primitives::{GadgetExt, Simulator};
    use ragu_testing::strategies;

    use super::*;

    type Sim = Simulator<Fp>;

    fn arb_tag() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(any::<u8>(), 1..=32)
    }

    fn arb_values(n: impl Into<prop::collection::SizeRange>) -> impl Strategy<Value = Vec<Fp>> {
        prop::collection::vec(strategies::prime_field_element::<Fp>(), n)
    }

    proptest! {
        #[test]
        fn proptest_domain_separation(v in strategies::prime_field_element::<Fp>(), t1 in arb_tag(), t2 in arb_tag()) {
            prop_assume!(t1 != t2);
            let params = crate::pasta::baked();
            let mut dr = Sim::new();
            let poseidon = Pasta::circuit_poseidon(params);

            let mut tr1 = Transcript::new(&mut dr, poseidon, &t1).unwrap();
            let mut tr2 = Transcript::new(&mut dr, poseidon, &t2).unwrap();

            let elem = Element::constant(&mut dr, v);
            elem.write(&mut dr, &mut tr1).unwrap();
            elem.write(&mut dr, &mut tr2).unwrap();

            let c1 = *tr1.challenge(&mut dr).unwrap().value().take();
            let c2 = *tr2.challenge(&mut dr).unwrap().value().take();
            prop_assert_ne!(c1, c2);
        }

        #[test]
        fn proptest_determinism(vs in arb_values(1..=8)) {
            let params = crate::pasta::baked();
            let poseidon = Pasta::circuit_poseidon(params);

            let squeeze = |vs: &[Fp]| {
                let mut dr = Sim::new();
                let mut t = Transcript::new(&mut dr, poseidon, b"determinism").unwrap();
                for &v in vs {
                    let e = Element::constant(&mut dr, v);
                    e.write(&mut dr, &mut t).unwrap();
                }
                *t.challenge(&mut dr).unwrap().value().take()
            };

            prop_assert_eq!(squeeze(&vs), squeeze(&vs));
        }

        #[test]
        fn proptest_squeezes_distinct(v in strategies::prime_field_element::<Fp>()) {
            let params = crate::pasta::baked();
            let mut dr = Sim::new();

            let mut t = Transcript::new(&mut dr, Pasta::circuit_poseidon(params), b"distinct").unwrap();
            let e = Element::constant(&mut dr, v);
            e.write(&mut dr, &mut t).unwrap();

            let c0 = *t.challenge(&mut dr).unwrap().value().take();
            let c1 = *t.challenge(&mut dr).unwrap().value().take();
            let c2 = *t.challenge(&mut dr).unwrap().value().take();
            let c3 = *t.challenge(&mut dr).unwrap().value().take();

            for c in [c0, c1, c2, c3] {
                prop_assert_ne!(c, Fp::ZERO);
            }
            prop_assert_ne!(c0, c1);
            prop_assert_ne!(c1, c2);
            prop_assert_ne!(c2, c3);
        }

    }
}
