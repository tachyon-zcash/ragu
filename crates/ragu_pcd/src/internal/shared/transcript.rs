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
//! // Squeeze a challenge, tagged with its role in the fuse's schedule
//! let w: ChallengeW<_> = transcript.challenge(dr)?;
//!
//! ```
//!
//! ### Typed challenges
//!
//! As in halo2, a squeeze returns a [`Challenge`] tagged with a
//! zero-sized marker naming the challenge it is in the fuse's schedule,
//! [`W`] through [`PreBeta`], and each marker has an alias, [`ChallengeW`]
//! through [`ChallengePreBeta`], that code names challenges by. Distinct
//! markers make distinct types, so a function, field or slot that takes one
//! challenge refuses another at compile time. The tag names the role only: it
//! places no restriction on the value, which can be zero like any squeeze.
//! The markers are a sealed set, [`Marker`]: a squeeze takes no other type
//! for its tag.
//!
//! The tag follows the challenge into the circuits that check the fuse. The
//! `transcript` circuit provides each squeeze to the unified instance's slot of
//! the same tag, a circuit that reads a slot gets the challenge back tagged,
//! and the routines it hands the challenge to take it tagged: the $k(y)$
//! evaluations, the revdot folds, and the quotient denominators. The nested
//! side's challenges are lifts of these, and its challenge stage hands each
//! lift out under the tag of the challenge it lifts. A tag is dropped only
//! where the value is consumed whole, such as an endoscalar decomposition,
//! or becomes a wire of a public instance.
//!
//! Name the tag at the squeeze, in the binding's type
//! (`let x: ChallengeX<_> = transcript.challenge(dr)?`). A tag left to
//! inference takes whatever the challenge's first use expects, so two
//! squeezes passed in the wrong order would still compile. A squeeze that
//! names no challenge of the schedule, such as the compression's transcript,
//! whose challenges its own protocols name, uses
//! [`squeeze`](Transcript::squeeze), which returns the bare element.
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

use core::{marker::PhantomData, ops::Deref};

use ragu_core::{
    PoseidonPermutation, Result,
    drivers::{Driver, DriverValue},
    maybe::Maybe,
};
use ragu_primitives::{Element, GadgetExt, allocator::Allocator, io::Buffer, poseidon::Sponge};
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

    /// Squeezes the challenge `T` from the transcript.
    pub fn challenge<T: Marker>(&mut self, dr: &mut D) -> Result<Challenge<Element<'dr, D>, T>> {
        Ok(Challenge::new(self.squeeze(dr)?))
    }

    /// Squeezes a bare element: a squeeze that names no challenge of the
    /// fuse's schedule, such as one of the compression's transcript, whose
    /// challenges its own protocols name.
    pub fn squeeze(&mut self, dr: &mut D) -> Result<Element<'dr, D>> {
        self.sponge.squeeze(dr)
    }
}

impl<'dr, D: Driver<'dr>, P: PoseidonPermutation<D::F>> Buffer<'dr, D> for Transcript<'dr, D, P> {
    fn write(&mut self, dr: &mut D, value: &Element<'dr, D>) -> Result<()> {
        self.sponge.absorb(dr, value)
    }
}

/// A Fiat–Shamir challenge's value, tagged with the marker `T` naming which
/// challenge of the fuse's schedule it is.
///
/// The tag is a phantom type, so a tagged value costs what the value does.
/// [`Deref`] reads the value for arithmetic, [`try_map`](Self::try_map)
/// carries the tag through a step that keeps the challenge's role, and
/// [`into_inner`](Self::into_inner) discards the tag where the value is
/// consumed.
#[derive(Clone, Copy)]
pub struct Challenge<F, T> {
    value: F,
    _marker: PhantomData<T>,
}

impl<F, T: Marker> Challenge<F, T> {
    /// Tags `value` as the challenge `T`.
    ///
    /// The transcript's squeezes tag their own output, and so do the unified
    /// instance's slots and the nested challenge stage when read. Use this
    /// where a challenge was derived some other way: read back from a proof,
    /// squeezed by the compression, which replays the fuse's schedule over
    /// its own transcript, or chosen by a verifier that checks the claims
    /// at a point of its own in the challenge's role.
    pub fn new(value: F) -> Self {
        Challenge {
            value,
            _marker: PhantomData,
        }
    }

    /// Unwraps the value, discarding its tag.
    pub fn into_inner(self) -> F {
        self.value
    }

    /// Applies `f` to the value, keeping the tag: for a step that leaves the
    /// challenge's role unchanged, such as enforcing it invertible or lifting
    /// it to the nested field.
    ///
    /// # Errors
    ///
    /// Propagates the error from `f`.
    pub fn try_map<G>(self, f: impl FnOnce(F) -> Result<G>) -> Result<Challenge<G, T>> {
        Ok(Challenge::new(f(self.value)?))
    }
}

impl<F, T> Deref for Challenge<F, T> {
    type Target = F;

    fn deref(&self) -> &F {
        &self.value
    }
}

impl<'dr, D: Driver<'dr>, T: Marker> Challenge<Element<'dr, D>, T> {
    /// Allocates the challenge `value` as a wire, keeping its tag.
    ///
    /// # Errors
    ///
    /// Propagates an allocation error.
    pub fn alloc<A: Allocator<'dr, D>>(
        dr: &mut D,
        allocator: &mut A,
        value: DriverValue<D, Challenge<D::F, T>>,
    ) -> Result<Self>
    where
        T: Send,
    {
        Element::alloc(dr, allocator, value.map(Challenge::into_inner)).map(Challenge::new)
    }

    /// The challenge's value, still tagged. Like [`Maybe::take`], this is
    /// for a driver that holds witness values, such as the prover's emulator,
    /// and fails to compile on one that does not.
    pub fn take(&self) -> Challenge<D::F, T> {
        Challenge::new(*self.value().take())
    }

    /// Enforces this challenge equal to `other`, the same challenge by its
    /// tag.
    ///
    /// # Errors
    ///
    /// Propagates a constraint error.
    pub fn enforce_equal(&self, dr: &mut D, other: &Self) -> Result<()> {
        self.value.enforce_equal(dr, &other.value)
    }
}

mod sealed {
    /// Seals [`Marker`](super::Marker) to the markers of this module.
    pub trait Sealed {}
}

/// A marker naming a challenge of the fuse's schedule, [`W`] through
/// [`PreBeta`].
///
/// The trait is sealed, so these are the only tags a [`Challenge`] is
/// made under.
pub trait Marker: sealed::Sealed + Copy {}

impl<T: sealed::Sealed + Copy> Marker for T {}

impl sealed::Sealed for W {}
impl sealed::Sealed for Y {}
impl sealed::Sealed for Z {}
impl sealed::Sealed for Mu {}
impl sealed::Sealed for MuPrime {}
impl sealed::Sealed for X {}
impl sealed::Sealed for Alpha {}
impl sealed::Sealed for U {}
impl sealed::Sealed for PreBeta {}

/// Marks $w$, squeezed after the `preamble` bridge: the registry's $W$ point
/// and the application step's $\zeta$.
#[derive(Clone, Copy, Debug)]
pub struct W {}
/// The challenge $w$.
pub type ChallengeW<F> = Challenge<F, W>;

/// Marks $y$, the first challenge squeezed after the `s_prime` bridge.
#[derive(Clone, Copy, Debug)]
pub struct Y {}
/// The challenge $y$.
pub type ChallengeY<F> = Challenge<F, Y>;

/// Marks $z$, the second challenge squeezed after the `s_prime` bridge.
#[derive(Clone, Copy, Debug)]
pub struct Z {}
/// The challenge $z$.
pub type ChallengeZ<F> = Challenge<F, Z>;

/// Marks $\mu$, the first folding layer's challenge, squeezed after the
/// `inner_error` bridge.
#[derive(Clone, Copy, Debug)]
pub struct Mu {}
/// The challenge $\mu$.
pub type ChallengeMu<F> = Challenge<F, Mu>;

/// Marks $\mu'$, the second folding layer's challenge, squeezed after the
/// `outer_error` bridge.
#[derive(Clone, Copy, Debug)]
pub struct MuPrime {}
/// The challenge $\mu'$.
pub type ChallengeMuPrime<F> = Challenge<F, MuPrime>;

/// Marks $x$, squeezed after the `ab` bridge.
#[derive(Clone, Copy, Debug)]
pub struct X {}
/// The challenge $x$.
pub type ChallengeX<F> = Challenge<F, X>;

/// Marks $\alpha$, squeezed after the `query` bridge.
#[derive(Clone, Copy, Debug)]
pub struct Alpha {}
/// The challenge $\alpha$.
pub type ChallengeAlpha<F> = Challenge<F, Alpha>;

/// Marks $u$, squeezed after the `f` bridge: the point the batch opens at.
#[derive(Clone, Copy, Debug)]
pub struct U {}
/// The challenge $u$.
pub type ChallengeU<F> = Challenge<F, U>;

/// Marks `pre_beta`, squeezed after the `eval` bridge, whose endoscalar is
/// $\beta$.
#[derive(Clone, Copy, Debug)]
pub struct PreBeta {}
/// The challenge `pre_beta`.
pub type ChallengePreBeta<F> = Challenge<F, PreBeta>;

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

            let c1 = *tr1.squeeze(&mut dr).unwrap().value().take();
            let c2 = *tr2.squeeze(&mut dr).unwrap().value().take();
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
                *t.squeeze(&mut dr).unwrap().value().take()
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

            let c0 = *t.squeeze(&mut dr).unwrap().value().take();
            let c1 = *t.squeeze(&mut dr).unwrap().value().take();
            let c2 = *t.squeeze(&mut dr).unwrap().value().take();
            let c3 = *t.squeeze(&mut dr).unwrap().value().take();

            for c in [c0, c1, c2, c3] {
                prop_assert_ne!(c, Fp::ZERO);
            }
            prop_assert_ne!(c0, c1);
            prop_assert_ne!(c1, c2);
            prop_assert_ne!(c2, c3);
        }

    }

    #[test]
    fn challenge_costs_its_value() {
        use core::mem::{align_of, size_of};

        assert_eq!(size_of::<ChallengeW<Fp>>(), size_of::<Fp>());
        assert_eq!(align_of::<ChallengeW<Fp>>(), align_of::<Fp>());
        assert_eq!(
            size_of::<ChallengeX<Element<'static, Sim>>>(),
            size_of::<Element<'static, Sim>>()
        );
    }

    /// The tag is a type only: it is not absorbed, so a tagged squeeze
    /// returns the same value as a bare one.
    #[test]
    fn tag_leaves_the_squeeze_unchanged() {
        let params = crate::pasta::baked();
        let mut dr = Sim::new();

        let mut t = Transcript::new(&mut dr, Pasta::circuit_poseidon(params), b"tags").unwrap();
        let e = Element::constant(&mut dr, Fp::from(7u64));
        e.write(&mut dr, &mut t).unwrap();
        let mut untagged = t.clone();

        let w: ChallengeW<_> = t.challenge(&mut dr).unwrap();
        let raw = untagged.squeeze(&mut dr).unwrap();
        assert_eq!(*w.value().take(), *raw.value().take());
    }
}
