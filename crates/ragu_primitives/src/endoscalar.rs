//! Implements logic for endoscaling, as introduced in
//! [Halo](https://eprint.iacr.org/2019/1021).
//!
//! An endoscalar is the catchy name for a small binary string that is used to
//! perform elliptic curve scalar multiplication on curves that have an
//! efficient endomorphism attached. By producing endoscalars as challenges and
//! applying an appropriate algorithm, points on an elliptic curve can be
//! multiplied by equally "random" challenge scalars more efficiently within a
//! circuit than an arbitrary scalar.
//!
//! This module provides an implementation of the scaling operation for curves
//! which support the endomorphism, and an implementation of the algorithm for
//! recovering the effective scalar that an endoscalar maps to for a particular
//! prime field.
//!
//! The scaling walks the endoscalar in radix 3 rather than Halo's radix 2:
//! after two initial bits, every three bits select one of the eight digits
//! $\pm 1, \pm \lambda, \pm \lambda^2, \pm (1 - \lambda)$, where $\lambda$
//! is the scalar the endomorphism acts by, and the accumulator is tripled
//! before the digit's multiple of the base point is added. Those digits are
//! the nonzero residues of $\mathbb{Z}[\lambda]$ modulo $3$, so the encoding
//! stays injective, and a tripling costs fewer gates per bit than a doubling.
//! See [`Endoscalar::group_scale`] for the layout and the scalar it maps to.
//!
//! # Protocol requirements
//!
//! Use endoscalars for public transcript challenges. Do not use them for
//! blinding factors or other scalars whose secrecy is required: the radix
//! decomposition permits a meet-in-the-middle search for a secret scalar
//! from its group multiple in roughly the square root of the encoding space.
//!
//! The base point must be a valid nonidentity point on the supported curve.
//! Normalization needs nonzero x and y coordinates; Pasta has neither
//! nontrivial 2-torsion nor 3-torsion, and every affine point has both
//! coordinates nonzero. The scalar field's `ZETA` must be the eigenvalue of
//! the base field's coordinate endomorphism, with the matching choice of
//! cube root. The Pasta parameter proofs and the two-curve consistency test
//! check this pairing.

use alloc::{boxed::Box, vec::Vec};
use core::marker::PhantomData;

use ragu_core::{
    Coeff, Error, Result,
    drivers::{Driver, DriverValue, emulator::Emulator},
    gadgets::{Bound, Gadget, Kind},
    maybe::Maybe,
    routines::{Prediction, Routine},
};
use udon::{
    curve::{EndomorphismAffine as Affine, EndomorphismProjective, Projective},
    field::Field,
};

use crate::{
    Boolean, Element, Nonzero, NonzeroBank, Point,
    boolean::decompose,
    consistent::Consistent,
    promotion::Demoted,
    vec::{CollectFixed, ConstLen, FixedVec},
};

/// The width of an endoscalar in bits.
///
/// An endoscalar is the low `ENDOSCALAR_BITS` bits of a transcript challenge
/// (see [`EndoscalarChallenge`]), so the field must have at least this much
/// capacity, which the Pasta fields do.
pub const ENDOSCALAR_BITS: usize = 143;

/// The radix-3 digits an endoscalar carries after its two initial bits.
///
/// An endoscalar's [`ENDOSCALAR_BITS`] bits are consumed as two initial
/// bits, which sign and twist the doubled base point, and then this many
/// three-bit digits; see [`Endoscalar::group_scale`].
pub const ENDOSCALAR_DIGITS: usize = 47;

/// The product wires a [`HoistedEndoscalar`] carries beside its bits: two per
/// digit, $e_1 e_2$ and $e_1 e_2 s$.
pub const ENDOSCALAR_PRODUCTS: usize = 2 * ENDOSCALAR_DIGITS;

const _: () = assert!(2 + 3 * ENDOSCALAR_DIGITS == ENDOSCALAR_BITS);
const _: () = assert!(
    ENDOSCALAR_BITS >= u128::BITS as usize,
    "Uendo's conversion from u128 must be lossless"
);

/// The value of an endoscalar: an [`ENDOSCALAR_BITS`]-bit string, read as
/// an unsigned integer with its least significant bit first.
///
/// The compact witness of the [`Endoscalar`] gadget, what
/// [`extract_endoscalar`] produces and what [`lift_endoscalar`] consumes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Uendo([u64; Uendo::LIMBS]);

impl Uendo {
    /// The number of bits.
    pub const BITS: usize = ENDOSCALAR_BITS;

    const LIMBS: usize = ENDOSCALAR_BITS.div_ceil(64);

    /// The all-zero endoscalar.
    pub const ZERO: Self = Self([0; Self::LIMBS]);

    /// Bit `i`, least significant first.
    ///
    /// # Panics
    ///
    /// Panics if `i` is not below [`Self::BITS`].
    pub fn bit(&self, i: usize) -> bool {
        assert!(i < Self::BITS, "bit {i} exceeds the endoscalar width");
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    /// Builds an endoscalar from its bits, least significant first.
    ///
    /// # Panics
    ///
    /// Panics unless exactly [`Self::BITS`] bits are given.
    pub fn from_le_bits(bits: impl IntoIterator<Item = bool>) -> Self {
        let mut limbs = [0u64; Self::LIMBS];
        let mut count = 0;
        for (i, bit) in bits.into_iter().enumerate() {
            assert!(i < Self::BITS, "more than {} bits", Self::BITS);
            if bit {
                limbs[i / 64] |= 1 << (i % 64);
            }
            count += 1;
        }
        assert_eq!(count, Self::BITS, "fewer than {} bits", Self::BITS);
        Self(limbs)
    }

    /// Returns this endoscalar with bit `i` flipped. A test helper, for
    /// constructing malformed witnesses.
    ///
    /// # Panics
    ///
    /// Panics if `i` is not below [`Self::BITS`].
    #[doc(hidden)]
    pub fn flip_bit(mut self, i: usize) -> Self {
        assert!(i < Self::BITS, "bit {i} exceeds the endoscalar width");
        self.0[i / 64] ^= 1 << (i % 64);
        self
    }

    /// Draws an endoscalar from the limbs `fill` produces, discarding the
    /// bits beyond the width. A test and benchmark helper: production
    /// endoscalars are extracted from transcript challenges.
    #[doc(hidden)]
    pub fn random(mut fill: impl FnMut() -> u64) -> Self {
        let mut limbs = [0u64; Self::LIMBS];
        for limb in &mut limbs {
            *limb = fill();
        }
        let unused = Self::LIMBS * 64 - Self::BITS;
        if unused > 0 {
            limbs[Self::LIMBS - 1] &= u64::MAX >> unused;
        }
        Self(limbs)
    }
}

impl From<u128> for Uendo {
    /// Zero-extends `value`; the width is at least 128 bits.
    fn from(value: u128) -> Self {
        let mut limbs = [0u64; Self::LIMBS];
        limbs[0] = value as u64;
        limbs[1] = (value >> 64) as u64;
        Self(limbs)
    }
}

/// An error indicating that an element is out of range for an endoscalar
/// challenge.
///
/// [`EndoscalarChallenge::from_element`] boxes this type as the source of
/// [`Error::InvalidWitness`] when the element's canonical representative is
/// not below $2^{\mathtt{CAPACITY}}$. A caller that grinds candidate
/// challenges detects this condition with [`Error::invalid_witness_source`],
/// resamples, and retries; every other error reports a distinct failure.
///
/// # Examples
///
/// ```
/// use ragu_core::Error;
/// use ragu_primitives::EndoscalarRangeError;
///
/// let err = Error::InvalidWitness(Box::new(EndoscalarRangeError));
/// assert!(err.invalid_witness_source::<EndoscalarRangeError>().is_some());
/// ```
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("endoscalar challenge must satisfy value < 2^CAPACITY")]
pub struct EndoscalarRangeError;

/// A transcript challenge constrained for endoscalar extraction.
///
/// Carries the precondition required by [`Endoscalar::extract`]: the element's
/// canonical representative is below $2^{\mathtt{CAPACITY}}$, so it admits a
/// canonical $\mathtt{CAPACITY}$-bit decomposition with no separate in-circuit
/// canonicity check.
///
/// Construction decomposes the element and constrains the decomposition to it,
/// so every satisfying assignment places the element below
/// $2^{\mathtt{CAPACITY}}$.
///
/// Deliberately not a [`Gadget`]: this type certifies that an [`Element`] has a
/// particular quality, and a gadget must never carry a contract over its
/// witness. It is a plain wrapper holding that element alongside the
/// decomposition wires constraining it, so it cannot be remapped into another
/// circuit without re-emitting those constraints through [`from_element`].
///
/// # Field requirements
///
/// The field must have at least [`ENDOSCALAR_BITS`] bits of capacity; Ragu's
/// supported Pasta fields satisfy this.
///
/// [`from_element`]: EndoscalarChallenge::from_element
pub struct EndoscalarChallenge<'dr, D: Driver<'dr>> {
    elem: Element<'dr, D>,

    endoscalar: Endoscalar<'dr, D>,
}

impl<'dr, D: Driver<'dr>> EndoscalarChallenge<'dr, D> {
    /// Validates an in-range element as an endoscalar challenge.
    ///
    /// The single-attempt constructor. It emits the binding decomposition
    /// inside the extraction routine, which allocates with its own allocator,
    /// so its constraints do not depend on the caller's allocator.
    ///
    /// Circuit callers use this after the prover has sampled an in-range
    /// challenge. In fuse, `transcript` derives `pre_beta` from the transcript,
    /// and `batch_eval` reads it from the unified instance and decomposes it.
    /// Native provers use [`Uendo::sample`] to sample fresh challenges.
    ///
    /// # Soundness
    ///
    /// Any satisfying assignment makes the represented element equal the
    /// returned challenge's canonical $\mathtt{CAPACITY}$-bit decomposition,
    /// and so places it below $2^{\mathtt{CAPACITY}}$.
    ///
    /// # Completeness
    ///
    /// Honest proving succeeds only when `elem` is in range. The extraction
    /// routine's prediction also checks the witness value, so the emulators —
    /// which compute witness data without evaluating constraints — reject an
    /// out-of-range element rather than returning a truncated endoscalar.
    ///
    /// # Errors
    ///
    /// Witness generation fails with [`Error::InvalidWitness`] when `elem` is
    /// out of range ($\mathtt{elem} \geq 2^{\mathtt{CAPACITY}}$). The boxed
    /// source is an [`EndoscalarRangeError`] value, which callers that grind
    /// candidate challenges can detect with
    /// [`Error::invalid_witness_source`]. Any other error propagates
    /// unchanged.
    pub fn from_element(dr: &mut D, elem: Element<'dr, D>) -> Result<Self> {
        let endoscalar = dr.routine(Extract, elem.clone())?;

        Ok(Self { elem, endoscalar })
    }

    /// Returns the underlying field element.
    ///
    /// Construction of this challenge constrains the element in range.
    pub fn element(&self) -> &Element<'dr, D> {
        &self.elem
    }
}

impl Uendo {
    /// Samples a transcript challenge in endoscalar range, retrying until one
    /// is accepted, and returns it with its endoscalar.
    ///
    /// `produce` draws fresh randomness and returns a candidate challenge with
    /// a `payload` of side state derived from it. A candidate in range (below
    /// $2^{\mathtt{CAPACITY}}$) is returned with its endoscalar and payload.
    /// For an out-of-range candidate, `produce` is called again.
    ///
    /// Each retry reruns `produce`, which must redraw the randomness the
    /// candidate depends on. This happens during native witness generation.
    ///
    /// Validation goes through [`extract_endoscalar`], which emulates
    /// [`EndoscalarChallenge::from_element`]. This check serves completeness
    /// only: it keeps an honest prover from storing a challenge the circuits
    /// cannot decompose. [`EndoscalarChallenge::from_element`] constrains the
    /// decomposition of the transcript-bound challenge in circuit.
    ///
    /// # Completeness
    ///
    /// With uniformly random field elements each attempt succeeds with
    /// overwhelming probability (about $1 - 2^{-129}$ over the Pasta fields),
    /// so the loop terminates after a handful of iterations in expectation.
    ///
    /// # Errors
    ///
    /// An error from `produce`, or from validating an in-range candidate,
    /// propagates immediately. The loop retries only on an out-of-range
    /// candidate, so it cannot spin on a real error.
    pub fn sample<F: Field, T>(
        mut produce: impl FnMut() -> Result<(F, T)>,
    ) -> Result<(F, Self, T)> {
        loop {
            let (value, payload) = produce()?;
            if let Some(endo) = Self::try_extract(value)? {
                return Ok((value, endo, payload));
            }
        }
    }

    /// Extracts the endoscalar of `value`, reporting an out-of-range value as
    /// `Ok(None)` rather than an error.
    ///
    /// The rejection-sampling primitive behind [`sample`]. It translates the
    /// typed range failure ([`EndoscalarRangeError`]) of
    /// [`extract_endoscalar`] into `Ok(None)`, the retry signal. Every other
    /// failure is a genuine error, to propagate, not retry.
    ///
    /// [`sample`]: Uendo::sample
    fn try_extract<F: Field>(value: F) -> Result<Option<Self>> {
        match extract_endoscalar(value) {
            Ok(endo) => Ok(Some(endo)),
            Err(err)
                if err
                    .invalid_witness_source::<EndoscalarRangeError>()
                    .is_some() =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }
}

/// Reports whether `value` lies in the range admitted by an endoscalar
/// challenge (canonical representative below $2^{\mathtt{CAPACITY}}$).
///
/// A pure, wireless mirror of the canonical bit decomposition enforced in
/// circuit by [`EndoscalarChallenge::from_element`]: it checks that no bit at
/// index $\geq \mathtt{CAPACITY}$ of the canonical little-endian bit
/// decomposition is set, so it is `true` exactly when that in-circuit
/// decomposition is satisfiable.
///
/// An implementation detail of the extraction routine's prediction, which
/// reports an out-of-range value as a typed [`EndoscalarRangeError`] failure
/// that rejection-sampling callers detect with
/// [`Error::invalid_witness_source`].
fn endoscalar_in_range<F: Field>(value: F) -> bool {
    !Field::to_le_bits(&value).as_ref()[F::CAPACITY as usize..]
        .iter()
        .any(|bit| *bit)
}

/// Represents a challenge used to scale elliptic curve points.
#[derive(Gadget)]
pub struct Endoscalar<'dr, D: Driver<'dr>> {
    /// The bits of this endoscalar in little-endian order.
    #[ragu(gadget)]
    bits: FixedVec<Demoted<'dr, D, Boolean<'dr, D>>, ConstLen<ENDOSCALAR_BITS>>,

    /// Witness data for the represented endoscalar in compact representation.
    #[ragu(value)]
    value: DriverValue<D, Uendo>,
}

impl<'dr, D: Driver<'dr>> Endoscalar<'dr, D> {
    /// Allocates an endoscalar with the provided witness input value.
    ///
    /// # Soundness
    ///
    /// Any satisfying assignment makes each stored bit represent `0` or `1`.
    /// Nothing ties those bits to `value`, which is witness input: witness
    /// generation decomposes it in little-endian order, but callers needing the
    /// endoscalar bound to a specific field element must enforce that relation
    /// themselves (see [`extract`](Self::extract)).
    pub fn alloc(dr: &mut D, value: DriverValue<D, Uendo>) -> Result<Self> {
        let bits = (0..ENDOSCALAR_BITS)
            .map(|i| {
                let bit = Boolean::alloc(dr, &mut (), value.as_ref().map(|v| v.bit(i)))?;
                Demoted::new(&bit)
            })
            .try_collect_fixed()?;

        Ok(Endoscalar { bits, value })
    }

    /// Returns an iterator over the bits in this endoscalar, little endian order.
    pub fn bits(&self) -> impl Iterator<Item = Boolean<'dr, D>> {
        let mut bits = self
            .value
            .as_ref()
            .map(|v| (0..ENDOSCALAR_BITS).map(move |i| v.bit(i)));

        self.bits.iter().map(move |demoted_bit| {
            demoted_bit.promote(bits.as_mut().map(|bits| bits.next().unwrap()))
        })
    }

    /// Returns the endoscalar constrained during challenge construction.
    ///
    /// The endoscalar is the low [`ENDOSCALAR_BITS`] bits of the challenge's
    /// canonical bit decomposition. [`EndoscalarChallenge::from_element`] already emitted the
    /// binding decomposition and range constraint, so extraction emits no
    /// additional constraints.
    pub fn extract(challenge: EndoscalarChallenge<'dr, D>) -> Self {
        challenge.endoscalar
    }

    /// Scale a point by the endoscalar.
    ///
    /// The bits are read least significant first as two initial bits
    /// $(s_0, e_0)$ and then [`ENDOSCALAR_DIGITS`] three-bit digits
    /// $(s_i, e_{1,i}, e_{2,i})$. Writing $\phi$ for the endomorphism
    /// $(x, y) \mapsto (\zeta x, y)$, which acts on the group as the scalar
    /// $\lambda$ with $\lambda^2 + \lambda + 1 = 0$, the walk starts from
    /// $A_0 = \[2\] (-1)^{s_0} \phi^{e_0}(P)$ and performs
    /// $A_{i+1} = \[3\] A_i + \[d_i\] P$ with the digit
    /// $d_i = (-1)^{s_i} v_i$. The pair $(e_{1,i}, e_{2,i})$ selects $v_i$
    /// as $(0,0) \mapsto 1$, $(1,0) \mapsto \lambda$,
    /// $(0,1) \mapsto \lambda^2$, and $(1,1) \mapsto 1-\lambda$.
    /// With $n = \mathtt{ENDOSCALAR\_DIGITS}$ the result is $\[k\] P$ for
    ///
    /// $$k = 2 \cdot 3^{n} (-1)^{s_0} \lambda^{e_0} + \sum_{i} 3^{n - 1 - i} d_i,$$
    ///
    /// the scalar [`lift`](Self::lift) computes.
    ///
    /// The eight digits are the eight nonzero residues of $\mathbb{Z}[\lambda]$
    /// modulo $3$, so a radix-3 expansion decodes uniquely from its residues
    /// and the map from bit strings to $k \in \mathbb{Z}[\lambda]$ is
    /// injective. Lean's `endoscaleCharacteristicBound` bounds the norm of
    /// the difference between two encodings by $3 (5 \cdot 3^{n} - 1)^2$,
    /// which is below $75 \cdot 9^{n}$, about $2^{155.2}$ here. No prime
    /// above that bound divides a nonzero difference norm, so distinct
    /// encodings stay distinct in the scalar fields of the Pasta curves.
    ///
    /// The point is first moved to the isomorphic curve on which it has
    /// coordinates $(r, r)$, by $(x, y) \mapsto (c^2 x, c^3 y)$ for
    /// $c = x / y$. There every digit multiple of the base point has
    /// coordinates affine in $r$, which lets the eight-way selection cost
    /// three gates; the result is moved back at the end. The intermediate
    /// points lie on the isomorphic curve, whose equation differs from this
    /// curve's only in its constant term, and the addition formulas never
    /// read that term.
    ///
    /// This costs $3 + 4 + 10 n + 3$ gates, $480$ here, in one routine
    /// invocation.
    ///
    /// # Exceptional Cases
    ///
    /// The incomplete additions used by this method require distinct
    /// x-coordinates at every addition. The method uses an unchecked
    /// [`NonzeroBank`] and relies on the magnitudes of the coefficients
    /// involved: every accumulator is $\[a\] P$ for an $a \in \mathbb{Z}[\lambda]$
    /// with $|a| \geq 2$, every digit has $|d| \leq \sqrt{3}$, and
    /// $|3a + d| \geq 3|a| - \sqrt{3} > |a|$, so none of $d = \pm a$,
    /// $d = -2a$, $a + d = 0$ or $3a + d = 0$ holds in $\mathbb{Z}[\lambda]$.
    /// All of these have norm far below the group order, so none holds
    /// modulo it either.
    /// Lean's `WalkPasta` proves that every affine on-curve Pasta input
    /// admits the complete walk: the integer norm bounds exclude the
    /// exceptional group combinations, and `WalkGroup.accAfter_exists`
    /// connects each affine accumulator to that group argument.
    ///
    /// # Soundness
    ///
    /// Under the argument above, any satisfying assignment makes the returned
    /// point represent `p` scaled by this endoscalar.
    ///
    /// # Errors
    ///
    /// Returns a witness-generation error if the witness value of `p` is not
    /// a point on the curve, or if witness input falls into an
    /// incomplete-addition exceptional case.
    pub fn group_scale<C: Affine<Base = D::F>>(
        &self,
        dr: &mut D,
        p: &Point<'dr, D, C>,
    ) -> Result<Point<'dr, D, C>> {
        dr.routine(GroupScale::new(), (self.clone(), p.clone()))
    }

    /// Scales a point while allowing a page cut within the scaling.
    ///
    /// This emits the same constraints as [`Self::group_scale`] without
    /// grouping the walk into a single routine. Use it when the circuit's
    /// page layout needs to cut between digits of the walk.
    ///
    /// # Errors
    ///
    /// Returns a witness-generation error if the walk encounters an
    /// incomplete-addition exceptional case.
    pub fn group_scale_inline<C: Affine<Base = D::F>>(
        &self,
        dr: &mut D,
        p: &Point<'dr, D, C>,
    ) -> Result<Point<'dr, D, C>> {
        GroupScale::new().execute(dr, (self.clone(), p.clone()), D::unit())
    }

    /// Scales a constant base by this endoscalar.
    ///
    /// Each digit selects a signed multiple of its radix-3 power of the base.
    /// The resulting sum is the same scalar multiplication as
    /// [`Self::group_scale`], with the powers of three computed outside the
    /// circuit. The base must be an affine nonidentity point.
    ///
    /// # Soundness
    ///
    /// The bit selectors give the exact digit points. Immediately before a
    /// digit of weight $3^j$, the accumulator is $3^{j+1}$ times the
    /// corresponding accumulator of [`Self::group_scale`]. Its coefficient
    /// has larger norm than the digit's, so the same Pasta norm bounds rule
    /// out equal or opposite input points at every incomplete addition.
    ///
    /// # Errors
    ///
    /// Returns an initialization error if a constant table point is the
    /// identity, or a witness error if an addition fails.
    pub fn group_scale_fixed<C: Affine<Base = D::F>>(
        &self,
        dr: &mut D,
        base: C,
    ) -> Result<Point<'dr, D, C>> {
        let mut power = base.to_projective();
        let mut table = Vec::with_capacity(2 * ENDOSCALAR_DIGITS + 1);
        for _ in 0..ENDOSCALAR_DIGITS {
            table.push(power);
            table.push(power - power.endomorphism());
            power = power.double() + power;
        }
        table.push(power.double());
        let mut points = alloc::vec![C::identity(); table.len()];
        C::batch_to_affine(&table, &mut points);

        let coordinates = |point: &C| {
            point.coordinates().ok_or_else(|| {
                Error::Initialization("fixed endoscalar table contains the identity".into())
            })
        };
        let (initial, digits) = points.split_last().expect("the table has an initial point");
        let mut bits = self.bits();
        let one = Element::one();
        let signed = |dr: &mut D, s: Element<'dr, D>| {
            one.add_coeff(dr, &s, Coeff::NegativeArbitrary(D::F::from(2)))
        };
        let point =
            |x, y| Point::new_unchecked(Nonzero::new_unchecked(x), Nonzero::new_unchecked(y));
        let (x, y) = coordinates(initial)?;
        let s = bits.next().unwrap().element();
        let e = bits.next().unwrap().element();
        let x = Element::constant(dr, x).add_coeff(
            dr,
            &e,
            Coeff::Arbitrary(x * (D::F::ZETA - D::F::ONE)),
        );
        let y = signed(dr, s).scale(dr, Coeff::Arbitrary(y));
        let mut acc = point(x, y);
        let mut bank = NonzeroBank::new_unchecked();

        for pair in digits.rchunks_exact(2) {
            let (x, y) = coordinates(&pair[0])?;
            let (x_both, y_both) = coordinates(&pair[1])?;
            let s = bits.next().unwrap().element();
            let e1 = bits.next().unwrap().element();
            let e2 = bits.next().unwrap().element();
            let dx1 = x * (D::F::ZETA - D::F::ONE);
            let dx2 = x * (D::F::ZETA.square() - D::F::ONE);
            let both = e1.mul(dr, &e2)?;
            let xd = Element::constant(dr, x)
                .add_coeff(dr, &e1, Coeff::Arbitrary(dx1))
                .add_coeff(dr, &e2, Coeff::Arbitrary(dx2))
                .add_coeff(dr, &both, Coeff::Arbitrary(x_both - x - dx1 - dx2));
            let yd = Element::constant(dr, y).add_coeff(dr, &both, Coeff::Arbitrary(y_both - y));
            let yd = signed(dr, s).mul(dr, &yd)?;
            acc = acc.add_incomplete(dr, &point(xd, yd), &mut bank)?;
        }
        assert!(bits.next().is_none());
        Ok(acc)
    }

    /// Lifts this endoscalar to a field element (scales $1$ by the endoscalar).
    ///
    /// Computes the scalar $k$ of [`group_scale`](Self::group_scale) by
    /// Horner's rule in radix 3, with $\lambda$ the field's cube root of
    /// unity. Each digit costs two gates: the product of its two twist bits,
    /// and the product of its sign with the digit's unsigned value.
    ///
    /// # Soundness
    ///
    /// Any satisfying assignment makes the returned element represent the
    /// effective scalar for this endoscalar.
    pub fn lift(&self, dr: &mut D) -> Result<Element<'dr, D>> {
        let mut bits = self.bits();
        let s0 = bits.next().unwrap();
        let e0 = bits.next().unwrap();
        let acc = lift_init(dr, &s0, &e0)?;

        let acc = lift_digits(dr, acc, |dr| {
            let s = bits.next().unwrap();
            let e1 = bits.next().unwrap();
            let e2 = bits.next().unwrap();
            let e1e2 = e1.and(dr, &e2)?;
            Ok((s, e1, e2, e1e2))
        })?;
        assert!(bits.next().is_none());

        Ok(acc)
    }
}

/// An endoscalar whose per-digit bit products are carried as wires, so that
/// scaling selects each digit's point in two gates instead of three and
/// lifting costs one gate per digit instead of two.
///
/// The products are $e_1 e_2$ and $e_1 e_2 s$ for every digit
/// $(s, e_1, e_2)$, derived from the bits by [`Boolean::and`] when the gadget
/// is built. The wire contract is therefore the bits' booleanity together
/// with each product wire being the product of its bits. Nothing ties the
/// bits to the compact witness, exactly as for [`Endoscalar`].
///
/// This pays off when many circuits scale by the same endoscalar: the
/// products live in the stage the circuits share, and the circuit that owns
/// the stage's contracts re-emits them once through [`Consistent`].
#[derive(Gadget)]
pub struct HoistedEndoscalar<'dr, D: Driver<'dr>> {
    /// The bits.
    #[ragu(gadget)]
    endoscalar: Endoscalar<'dr, D>,

    /// Per digit, in digit order: the demoted products $e_1 e_2$ and
    /// $e_1 e_2 s$ of the bits.
    #[ragu(gadget)]
    products: FixedVec<Demoted<'dr, D, Boolean<'dr, D>>, ConstLen<ENDOSCALAR_PRODUCTS>>,
}

impl<'dr, D: Driver<'dr>> HoistedEndoscalar<'dr, D> {
    /// The two products of digit `i` of `value`.
    fn digit_products(value: &Uendo, i: usize) -> (bool, bool) {
        let base = 2 + 3 * i;
        let p = value.bit(base + 1) && value.bit(base + 2);
        (p, p && value.bit(base))
    }

    /// Allocates an endoscalar with the provided witness input value and
    /// hoists its products.
    ///
    /// This costs one gate per bit and one gate per product.
    ///
    /// # Soundness
    ///
    /// Any satisfying assignment makes each bit represent `0` or `1` and each
    /// product wire represent the product of the bits it stands for. Nothing
    /// ties the bits to `value`; see [`Endoscalar::alloc`].
    pub fn alloc(dr: &mut D, value: DriverValue<D, Uendo>) -> Result<Self> {
        let endoscalar = Endoscalar::alloc(dr, value)?;
        Self::hoist(dr, endoscalar)
    }

    /// Hoists an endoscalar's per-digit bit products into wires, two gates
    /// per digit.
    ///
    /// # Soundness
    ///
    /// Any satisfying assignment makes each digit's product wires represent
    /// $e_1 e_2$ and $e_1 e_2 s$ of its bit wires.
    pub fn hoist(dr: &mut D, endoscalar: Endoscalar<'dr, D>) -> Result<Self> {
        let products = {
            let mut bits = endoscalar.bits().skip(2);
            let mut products = Vec::with_capacity(ENDOSCALAR_PRODUCTS);
            for _ in 0..ENDOSCALAR_DIGITS {
                let s = bits.next().unwrap();
                let e1 = bits.next().unwrap();
                let e2 = bits.next().unwrap();
                let p = e1.and(dr, &e2)?;
                let q = p.and(dr, &s)?;
                products.push(Demoted::new(&p)?);
                products.push(Demoted::new(&q)?);
            }
            assert!(bits.next().is_none());
            products.into_iter().collect_fixed()?
        };

        Ok(HoistedEndoscalar {
            endoscalar,
            products,
        })
    }

    /// Returns an iterator over the bits in this endoscalar, little endian
    /// order.
    pub fn bits(&self) -> impl Iterator<Item = Boolean<'dr, D>> {
        self.endoscalar.bits()
    }

    /// Returns an iterator over the digits' product pairs $(e_1 e_2,
    /// e_1 e_2 s)$, in digit order.
    pub fn products(&self) -> impl Iterator<Item = (Boolean<'dr, D>, Boolean<'dr, D>)> {
        let mut values = self
            .endoscalar
            .value
            .as_ref()
            .map(|v| (0..ENDOSCALAR_DIGITS).map(move |i| Self::digit_products(v, i)));

        self.products.chunks_exact(2).map(move |pair| {
            let value = values.as_mut().map(|values| values.next().unwrap());
            (
                pair[0].promote(value.as_ref().map(|(p, _)| *p)),
                pair[1].promote(value.as_ref().map(|(_, q)| *q)),
            )
        })
    }

    /// Scale a point by the endoscalar, selecting each digit's point in two
    /// gates from the hoisted products.
    ///
    /// Computes the same $\[k\] P$ as [`Endoscalar::group_scale`], whose
    /// exceptional-case argument applies unchanged, for $3 + 4 + 9 n + 3$
    /// gates.
    ///
    /// # Soundness
    ///
    /// Under the exceptional-case argument of [`Endoscalar::group_scale`],
    /// any satisfying assignment makes the returned point represent `p`
    /// scaled by this endoscalar.
    ///
    /// # Errors
    ///
    /// Returns a witness-generation error if witness input falls into an
    /// incomplete-addition exceptional case.
    pub fn group_scale<C: Affine<Base = D::F>>(
        &self,
        dr: &mut D,
        p: &Point<'dr, D, C>,
    ) -> Result<Point<'dr, D, C>> {
        let zeta = D::F::ZETA;
        let zeta2 = zeta.square();
        let one = Element::one();
        let two = D::F::from(2);
        let third = D::F::from(3)
            .invert()
            .expect("3 is invertible in a field of large characteristic");
        let zm1 = zeta - D::F::ONE;
        let z2m1 = zeta2 - D::F::ONE;
        let one_minus_zeta = D::F::ONE - zeta;
        // P - φP is (ζ² (r - 4/3), (1 + 2ζ)(r - 8/9)) on the normalized curve.
        let xq0 = -(zeta2 * third.double().double());
        let c1 = D::F::ONE + zeta.double();
        let yq0 = -(c1 * third.square().double().double().double());
        let c1m1 = c1 - D::F::ONE;

        let mut bits = self.bits();
        let s0 = bits.next().unwrap().element();
        let e0 = bits.next().unwrap().element();
        let mut products = self.products();

        // With the products p = e₁e₂ and q = p s as wires, both coordinates
        // of D are r times a linear form plus a linear form:
        // x_D = r (1 + (ζ-1) e₁ + (ζ²-1) e₂ + (1-ζ) p) + xq0 p,
        // y_D = r ((1 - 2s) + (c₁-1)(p - 2q)) + yq0 (p - 2q).
        let point = walk(dr, p, (s0, e0), |dr, r| {
            let s = bits.next().unwrap().element();
            let e1 = bits.next().unwrap().element();
            let e2 = bits.next().unwrap().element();
            let (p, q) = products.next().unwrap();
            let (p, q) = (p.element(), q.element());

            let lx = one
                .add_coeff(dr, &e1, Coeff::Arbitrary(zm1))
                .add_coeff(dr, &e2, Coeff::Arbitrary(z2m1))
                .add_coeff(dr, &p, Coeff::Arbitrary(one_minus_zeta));
            let xd = r.mul(dr, &lx)?.add_coeff(dr, &p, Coeff::Arbitrary(xq0));

            let p_minus_2q = p.add_coeff(dr, &q, Coeff::NegativeArbitrary(two));
            let ly = one
                .add_coeff(dr, &s, Coeff::NegativeArbitrary(two))
                .add_coeff(dr, &p_minus_2q, Coeff::Arbitrary(c1m1));
            let yd = r
                .mul(dr, &ly)?
                .add_coeff(dr, &p_minus_2q, Coeff::Arbitrary(yq0));
            Ok((xd, yd))
        })?;
        assert!(bits.next().is_none());
        assert!(products.next().is_none());

        Ok(point)
    }

    /// Lifts this endoscalar to a field element, reading each digit's
    /// $e_1 e_2$ from the hoisted products so that a digit costs one gate.
    /// The sign times the unsigned digit still needs a multiplication:
    /// $e_1 e_2$ and $e_1 e_2 s$ do not supply $s e_1$ or $s e_2$.
    /// Including the initial accumulator, this costs $1 + n = 48$ gates.
    ///
    /// # Soundness
    ///
    /// Any satisfying assignment makes the returned element represent the
    /// effective scalar for this endoscalar.
    pub fn lift(&self, dr: &mut D) -> Result<Element<'dr, D>> {
        let mut bits = self.bits();
        let s0 = bits.next().unwrap();
        let e0 = bits.next().unwrap();
        let acc = lift_init(dr, &s0, &e0)?;

        let mut products = self.products();
        let acc = lift_digits(dr, acc, |_| {
            let s = bits.next().unwrap();
            let e1 = bits.next().unwrap();
            let e2 = bits.next().unwrap();
            let (e1e2, _) = products.next().unwrap();
            Ok((s, e1, e2, e1e2))
        })?;
        assert!(bits.next().is_none());
        assert!(products.next().is_none());

        Ok(acc)
    }
}

impl<'dr, D: Driver<'dr>> Consistent<'dr, D> for HoistedEndoscalar<'dr, D> {
    fn enforce_consistent(&self, dr: &mut D) -> Result<()> {
        Self::alloc(dr, self.endoscalar.value.clone())?.enforce_conservative_equal(dr, self)
    }
}

/// A staged endoscalar with each digit's products packed into a gate.
///
/// Its output wires are the 47 rows `(p, s, q, !e1)`, where
/// `p = e1 * e2` and `q = p * s`, followed by the `e2` bits and the two
/// initial bits. Each row satisfies `p * s = q` and `q * !e1 = 0`.
#[derive(Gadget)]
pub struct PackedEndoscalar<'dr, D: Driver<'dr>> {
    #[ragu(gadget)]
    rows: FixedVec<PackedDigit<'dr, D>, ConstLen<ENDOSCALAR_DIGITS>>,
    #[ragu(gadget)]
    e2: FixedVec<Boolean<'dr, D>, ConstLen<ENDOSCALAR_DIGITS>>,
    #[ragu(gadget)]
    initial: FixedVec<Boolean<'dr, D>, ConstLen<2>>,
    #[ragu(value)]
    value: DriverValue<D, Uendo>,
}

#[derive(Gadget)]
struct PackedDigit<'dr, D: Driver<'dr>> {
    #[ragu(gadget)]
    p: Boolean<'dr, D>,
    #[ragu(gadget)]
    sign: Boolean<'dr, D>,
    #[ragu(gadget)]
    q: Boolean<'dr, D>,
    #[ragu(gadget)]
    not_e1: Boolean<'dr, D>,
}

impl<'dr, D: Driver<'dr>> PackedEndoscalar<'dr, D> {
    /// Builds the gadget emitted by an endoscalar stage's witness method.
    ///
    /// # Errors
    /// Propagates any wire allocation error.
    pub fn alloc(dr: &mut D, value: DriverValue<D, Uendo>) -> Result<Self> {
        let rows = FixedVec::try_from_fn(|i| {
            let base = 2 + 3 * i;
            let input = value.as_ref();
            Ok(PackedDigit {
                p: Boolean::alloc(
                    dr,
                    &mut (),
                    input.map(|v| v.bit(base + 1) && v.bit(base + 2)),
                )?,
                sign: Boolean::alloc(dr, &mut (), value.as_ref().map(|v| v.bit(base)))?,
                q: Boolean::alloc(
                    dr,
                    &mut (),
                    value
                        .as_ref()
                        .map(|v| v.bit(base) && v.bit(base + 1) && v.bit(base + 2)),
                )?,
                not_e1: Boolean::alloc(dr, &mut (), value.as_ref().map(|v| !v.bit(base + 1)))?,
            })
        })?;
        let e2 = FixedVec::try_from_fn(|i| {
            Boolean::alloc(dr, &mut (), value.as_ref().map(|v| v.bit(4 + 3 * i)))
        })?;
        let initial = FixedVec::try_from_fn(|i| {
            Boolean::alloc(dr, &mut (), value.as_ref().map(|v| v.bit(i)))
        })?;
        Ok(Self {
            rows,
            e2,
            initial,
            value,
        })
    }

    /// Reconstructs the walk gadget. The circuit owning its wire contracts
    /// must enforce consistency on the result.
    ///
    /// # Errors
    /// Propagates errors from remapping the wires.
    pub fn unpack(&self, dr: &mut D) -> Result<HoistedEndoscalar<'dr, D>> {
        let mut bits = Vec::with_capacity(ENDOSCALAR_BITS);
        let mut products = Vec::with_capacity(ENDOSCALAR_PRODUCTS);
        for initial in self.initial.iter() {
            bits.push(Demoted::new(initial)?);
        }
        for (row, e2) in self.rows.iter().zip(self.e2.iter()) {
            bits.push(Demoted::new(&row.sign)?);
            bits.push(Demoted::new(&row.not_e1.not(dr))?);
            bits.push(Demoted::new(e2)?);
            products.push(Demoted::new(&row.p)?);
            products.push(Demoted::new(&row.q)?);
        }
        Ok(HoistedEndoscalar {
            endoscalar: Endoscalar {
                bits: bits.into_iter().collect_fixed()?,
                value: self.value.clone(),
            },
            products: products.into_iter().collect_fixed()?,
        })
    }
}

/// [`Routine`] behind [`EndoscalarChallenge::from_element`]: constrains an
/// element to its canonical decomposition and returns its low
/// [`ENDOSCALAR_BITS`] bits as an endoscalar.
///
/// The body allocates the bits with the stateless allocator. A caller's
/// allocator would make the emitted gates depend on its pool, and the
/// spare wires the bits donate would leave the routine.
///
/// The prediction is the low bits of the witness value. It rejects an
/// out-of-range value, for which the body's constraints are unsatisfiable.
#[derive(Clone)]
struct Extract;

impl<F: Field> Routine<F> for Extract {
    type Input = Kind![F; Element<'_, _>];
    type Output = Kind![F; Endoscalar<'_, _>];
    type Aux<'dr> = ();

    fn execute<'dr, D: Driver<'dr, F = F>>(
        &self,
        dr: &mut D,
        elem: Bound<'dr, D, Self::Input>,
        _: DriverValue<D, Self::Aux<'dr>>,
    ) -> Result<Bound<'dr, D, Self::Output>> {
        let bits = decompose(dr, &mut (), &elem)?;
        let value = elem.value().map(|v| low_bits(*v));
        let bits = bits
            .iter()
            .take(ENDOSCALAR_BITS)
            .map(|bit| Demoted::new(bit))
            .try_collect_fixed()?;

        Ok(Endoscalar { bits, value })
    }

    fn predict<'dr, D: Driver<'dr, F = F, Wire = ()>>(
        &self,
        dr: &mut D,
        elem: &Bound<'dr, D, Self::Input>,
    ) -> Result<Prediction<Bound<'dr, D, Self::Output>, DriverValue<D, Self::Aux<'dr>>>> {
        let value = D::try_just(|| {
            let value = *elem.value().take();
            if !endoscalar_in_range(value) {
                return Err(Error::InvalidWitness(Box::new(EndoscalarRangeError)));
            }

            Ok(low_bits(value))
        })?;

        Ok(Prediction::Known(Endoscalar::alloc(dr, value)?, D::unit()))
    }
}

/// The low [`ENDOSCALAR_BITS`] bits of the canonical decomposition of
/// `value`.
fn low_bits<F: Field>(value: F) -> Uendo {
    let le_bits = Field::to_le_bits(&value);
    Uendo::from_le_bits(le_bits.as_ref().iter().take(ENDOSCALAR_BITS).copied())
}

/// [`Routine`] behind [`Endoscalar::group_scale`]: scales a point on the
/// curve `C` by an endoscalar.
///
/// The routine carries no state, so its constraints depend only on `C`.
///
/// The prediction is the native walk of [`group_scale_native`] on the
/// witness values. The walk has no exceptional case for an on-curve input
/// (see [`Endoscalar::group_scale`]), so the prediction agrees with every
/// satisfying execution.
struct GroupScale<C> {
    _marker: PhantomData<fn() -> C>,
}

impl<C> GroupScale<C> {
    fn new() -> Self {
        Self {
            _marker: PhantomData,
        }
    }
}

impl<C> Clone for GroupScale<C> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<C: Affine> Routine<C::Base> for GroupScale<C> {
    type Input = Kind![C::Base; (Endoscalar<'_, _>, Point<'_, _, C>)];
    type Output = Kind![C::Base; Point<'_, _, C>];
    type Aux<'dr> = ();

    fn execute<'dr, D: Driver<'dr, F = C::Base>>(
        &self,
        dr: &mut D,
        (endoscalar, p): Bound<'dr, D, Self::Input>,
        _: DriverValue<D, Self::Aux<'dr>>,
    ) -> Result<Bound<'dr, D, Self::Output>> {
        let zeta = D::F::ZETA;
        let one = Element::one();
        let two = D::F::from(2);
        let third = D::F::from(3)
            .invert()
            .expect("3 is invertible in a field of large characteristic");
        let zm1 = zeta - D::F::ONE;
        let z2m1 = zeta.square() - D::F::ONE;
        let four_ninths_zm1 = zm1 * third.square().double().double();
        let zm1_third = zm1 * third;
        let four_zeta_third = zeta * third.double().double();
        let neg_two_zeta_third = -(zeta * third.double());

        let mut bits = endoscalar.bits();
        let s0 = bits.next().unwrap().element();
        let e0 = bits.next().unwrap().element();

        // D = (-1)^s {P, φP, φ²P, P - φP}[u, v], in three gates: with
        // h = (r + (4/9)(ζ-1) u) ((ζ-1) u + (ζ²-1) v) and j = (u + v - 1) h,
        // x_D = r + h + ((ζ-1)/3) j + (4ζ/3) u and
        // y_D = (1 - 2s) (r - (2ζ/3) j).
        let point = walk(dr, &p, (s0, e0), |dr, r| {
            let s = bits.next().unwrap().element();
            let u = bits.next().unwrap().element();
            let v = bits.next().unwrap().element();

            let lhs = r.add_coeff(dr, &u, Coeff::Arbitrary(four_ninths_zm1));
            let rhs = u
                .scale(dr, Coeff::Arbitrary(zm1))
                .add_coeff(dr, &v, Coeff::Arbitrary(z2m1));
            let h = lhs.mul(dr, &rhs)?;
            let j = u.add(dr, &v).sub(dr, &one).mul(dr, &h)?;
            let xd = r
                .add(dr, &h)
                .add_coeff(dr, &j, Coeff::Arbitrary(zm1_third))
                .add_coeff(dr, &u, Coeff::Arbitrary(four_zeta_third));
            let sign = one.add_coeff(dr, &s, Coeff::NegativeArbitrary(two));
            let yd_unsigned = r.add_coeff(dr, &j, Coeff::Arbitrary(neg_two_zeta_third));
            let yd = sign.mul(dr, &yd_unsigned)?;
            Ok((xd, yd))
        })?;
        assert!(bits.next().is_none());

        Ok(point)
    }

    fn predict<'dr, D: Driver<'dr, F = C::Base, Wire = ()>>(
        &self,
        dr: &mut D,
        (endoscalar, p): &Bound<'dr, D, Self::Input>,
    ) -> Result<Prediction<Bound<'dr, D, Self::Output>, DriverValue<D, Self::Aux<'dr>>>> {
        let scaled = D::try_just(|| {
            let x = *p.x.value().take();
            let y = *p.y.value().take();
            let p = C::from_xy(x, y).ok_or_else(|| {
                Error::InvalidWitness("endoscaling base point is not on the curve".into())
            })?;

            Ok(group_scale_native(endoscalar.value.snag(), &p))
        })?;

        Ok(Prediction::Known(Point::alloc(dr, scaled)?, D::unit()))
    }
}

/// The native counterpart to [`Endoscalar::group_scale`]: the same radix-3
/// walk in projective coordinates, with the digit multiples of `p` formed by
/// the endomorphism.
fn group_scale_native<C: Affine>(endo: &Uendo, p: &C) -> C {
    let bit = |i: usize| endo.bit(i);
    let p = p.to_projective();

    let mut acc = if bit(1) { p.endomorphism() } else { p };
    if bit(0) {
        acc = -acc;
    }
    acc = acc.double();

    for i in 0..ENDOSCALAR_DIGITS {
        let base = 2 + 3 * i;
        let mut d = match (bit(base + 1), bit(base + 2)) {
            (false, false) => p,
            (true, false) => p.endomorphism(),
            (false, true) => p.endomorphism().endomorphism(),
            (true, true) => p + (-p.endomorphism()),
        };
        if bit(base) {
            d = -d;
        }
        acc = acc.double() + acc + d;
    }
    acc.into()
}

/// The radix-3 walk shared by [`Endoscalar::group_scale`] and
/// [`HoistedEndoscalar::group_scale`]: normalizes `p` to $(r, r)$, forms the
/// initial point from the two initial bits, then for each digit adds the
/// point `select` returns to the tripled accumulator, and moves the result
/// back. `select` is called once per digit with $r$ and returns the digit
/// point's coordinates on the normalized curve.
///
/// Costs $3 + 4 + 7 n + 3$ gates plus what `select` emits.
fn walk<'dr, D: Driver<'dr>, C: Affine<Base = D::F>>(
    dr: &mut D,
    p: &Point<'dr, D, C>,
    (s0, e0): (Element<'dr, D>, Element<'dr, D>),
    mut select: impl FnMut(&mut D, &Element<'dr, D>) -> Result<(Element<'dr, D>, Element<'dr, D>)>,
) -> Result<Point<'dr, D, C>> {
    // Soundness: every `fold` below guards a division whose denominator the
    // magnitude argument in `Endoscalar::group_scale` keeps nonzero, so the
    // bank is created in unchecked mode and the folds emit nothing.
    //
    // TODO(ebfull): The no-collision argument is a property of the curve /
    // endoscalar interaction that the `Cycle` API should attest to at compile
    // time, so callers can verify it holds for their choice of curve rather
    // than relying on this ad-hoc local justification.
    let mut bank = NonzeroBank::new_unchecked();

    let zeta = D::F::ZETA;
    let one = Element::one();
    let two = D::F::from(2);
    let zm1 = zeta - D::F::ONE;
    let three_halves = D::F::from(3) * D::F::TWO_INVERSE;

    // Normalize: c = x / y and r = c² x move p to (r, r) on y² = x³ + c⁶ b.
    let c = p.x.divide(dr, &p.y)?;
    let c2 = c.square(dr)?;
    let r = c2.mul(dr, &p.x)?.into_inner();

    // A₀ = [2] (-1)^{s₀} φ^{e₀} (r, r); the tangent at (r, r) has the linear
    // slope 3r / 2.
    let t = r.scale(dr, Coeff::Arbitrary(three_halves));
    let two_r = r.double(dr);
    let x2 = t.square(dr)?.sub(dr, &two_r);
    let r_minus_x2 = r.sub(dr, &x2);
    let y2 = t.mul(dr, &r_minus_x2)?.sub(dr, &r);
    let twist = one.add_coeff(dr, &e0, Coeff::Arbitrary(zm1));
    let sign = one.add_coeff(dr, &s0, Coeff::NegativeArbitrary(two));
    let mut x = x2.mul(dr, &twist)?;
    let mut y = y2.mul(dr, &sign)?;

    for _ in 0..ENDOSCALAR_DIGITS {
        let (xd, yd) = select(dr, &r)?;

        // [3] A + D = ((A + D) + A) + A in seven gates: the intermediate
        // y-coordinates cancel out of the slope equations
        // (t₁ + t₂)(x₁ - x) = -2y and (t₂ + t₃)(x₂ - x) = -2y.
        let neg_2y = y.scale(dr, Coeff::NegativeArbitrary(two));
        let diff = xd.sub(dr, &x);
        let den = bank.fold(dr, diff)?;
        let t1 = yd.sub(dr, &y).divide(dr, &den)?;
        let x1 = t1.square(dr)?.sub(dr, &x).sub(dr, &xd);
        let diff = x1.sub(dr, &x);
        let den = bank.fold(dr, diff)?;
        let t2 = neg_2y.divide(dr, &den)?.sub(dr, &t1);
        let x2 = t2.square(dr)?.sub(dr, &x1).sub(dr, &x);
        let diff = x2.sub(dr, &x);
        let den = bank.fold(dr, diff)?;
        let t3 = neg_2y.divide(dr, &den)?.sub(dr, &t2);
        let x3 = t3.square(dr)?.sub(dr, &x2).sub(dr, &x);
        let x_minus_x3 = x.sub(dr, &x3);
        let y3 = t3.mul(dr, &x_minus_x3)?.sub(dr, &y);
        x = x3;
        y = y3;
    }

    // Move the result back: x = X / c², y = Y / c³. The result is a nonzero
    // multiple of p, so its coordinates are nonzero.
    let c3 = c2.mul(dr, &c)?;
    let x = x.divide(dr, &c2)?;
    let y = y.divide(dr, &c3)?;

    Ok(Point::new_unchecked(
        Nonzero::new_unchecked(x),
        Nonzero::new_unchecked(y),
    ))
}

/// The lift's initial accumulator
/// $2 (1 - 2 s_0)(1 + (\lambda - 1) e_0)$, in one gate for $s_0 e_0$.
fn lift_init<'dr, D: Driver<'dr>>(
    dr: &mut D,
    s0: &Boolean<'dr, D>,
    e0: &Boolean<'dr, D>,
) -> Result<Element<'dr, D>> {
    let lm1 = D::F::ZETA - D::F::ONE;
    let two = D::F::from(2);

    // 2 (1 - 2 s₀) (1 + (λ - 1) e₀) = 2 + 2 (λ - 1) e₀ - 4 s₀ - 4 (λ - 1) s₀ e₀.
    let s0e0 = s0.and(dr, e0)?;
    Ok(Element::constant(dr, two)
        .add_coeff(dr, &e0.element(), Coeff::Arbitrary(lm1.double()))
        .add_coeff(dr, &s0.element(), Coeff::NegativeArbitrary(two.double()))
        .add_coeff(
            dr,
            &s0e0.element(),
            Coeff::NegativeArbitrary(lm1.double().double()),
        ))
}

/// Folds the digits into the lift's accumulator by Horner's rule in radix 3.
/// `digit` yields each digit's $(s, e_1, e_2, e_1 e_2)$ in turn; a digit
/// then costs one gate, for its sign times its unsigned value.
fn lift_digits<'dr, D: Driver<'dr>>(
    dr: &mut D,
    mut acc: Element<'dr, D>,
    mut digit: impl FnMut(
        &mut D,
    ) -> Result<(
        Boolean<'dr, D>,
        Boolean<'dr, D>,
        Boolean<'dr, D>,
        Boolean<'dr, D>,
    )>,
) -> Result<Element<'dr, D>> {
    let lambda = D::F::ZETA;
    let lm1 = lambda - D::F::ONE;
    let l2m1 = lambda.square() - D::F::ONE;
    let three_minus_lambda = D::F::from(3) - lambda;
    let two = D::F::from(2);
    let one = Element::one();

    for _ in 0..ENDOSCALAR_DIGITS {
        let (s, e1, e2, e1e2) = digit(dr)?;

        // v = {1, λ, λ², 1 - λ}[e₁, e₂]
        //   = 1 + (λ - 1) e₁ + (λ² - 1) e₂ + (3 - λ) e₁ e₂.
        let v = one
            .add_coeff(dr, &e1.element(), Coeff::Arbitrary(lm1))
            .add_coeff(dr, &e2.element(), Coeff::Arbitrary(l2m1))
            .add_coeff(dr, &e1e2.element(), Coeff::Arbitrary(three_minus_lambda));
        let sign = one.add_coeff(dr, &s.element(), Coeff::NegativeArbitrary(two));
        let d = sign.mul(dr, &v)?;

        // acc = 3 acc + d.
        acc = acc.scale(dr, Coeff::Arbitrary(D::F::from(3))).add(dr, &d);
    }

    Ok(acc)
}

/// Lifts an endoscalar to a field element (computes the effective scalar).
///
/// The native counterpart to [`Endoscalar::lift`]: the scalar $k$ of
/// [`Endoscalar::group_scale`], with $\lambda$ the field's cube root of unity.
pub fn lift_endoscalar<F: Field>(endo: Uendo) -> F {
    let bit = |i: usize| endo.bit(i);
    let lambda = F::ZETA;
    let lambda2 = lambda.square();

    let mut acc = if bit(1) { lambda } else { F::ONE };
    if bit(0) {
        acc = -acc;
    }
    acc = acc.double();

    for i in 0..ENDOSCALAR_DIGITS {
        let base = 2 + 3 * i;
        let mut d = match (bit(base + 1), bit(base + 2)) {
            (false, false) => F::ONE,
            (true, false) => lambda,
            (false, true) => lambda2,
            (true, true) => F::ONE - lambda,
        };
        if bit(base) {
            d = -d;
        }
        acc = acc + acc.double() + d;
    }
    acc
}

/// Extracts an endoscalar from a validated field element.
///
/// Returns the low [`ENDOSCALAR_BITS`] bits of the element's canonical bit
/// decomposition, the native counterpart to [`Endoscalar::extract`].
///
/// A low-level helper: a prover sampling a fresh challenge uses
/// [`Uendo::sample`], which owns the rejection-sampling loop. This function is
/// for native paths that check a given value instead (e.g. verifiers, and the
/// dummy proof construction over a constant that is in range by inspection).
///
/// # Completeness
///
/// Infallible when `value` has already passed rejection sampling
/// ($\mathtt{value} < 2^{\mathtt{CAPACITY}}$). An out-of-range value is
/// rejected by the [`EndoscalarChallenge`] construction it delegates to,
/// matching the in-circuit path that becomes unsatisfiable before
/// [`Endoscalar::extract`] is reachable.
///
/// # Field requirements
///
/// The field must have at least [`ENDOSCALAR_BITS`] bits of capacity; Ragu's
/// supported Pasta fields satisfy this.
///
/// # Errors
///
/// Fails with [`Error::InvalidWitness`] when `value` is out of range
/// ($\mathtt{value} \geq 2^{\mathtt{CAPACITY}}$); the boxed source is an
/// [`EndoscalarRangeError`], so callers modeling transcript rejection can
/// detect the condition with [`Error::invalid_witness_source`].
pub fn extract_endoscalar<F: Field>(value: F) -> Result<Uendo> {
    Emulator::emulate_wireless(value, |dr, witness| {
        let elem = Element::alloc(dr, &mut (), witness)?;
        let challenge = EndoscalarChallenge::from_element(dr, elem)?;
        let endo = Endoscalar::extract(challenge);
        Ok(*endo.value.snag())
    })
}

#[cfg(test)]
mod tests {
    use ragu_core::{
        Result,
        drivers::emulator::Wireless,
        maybe::Always,
        pasta::{EpAffine, Fp},
    };
    use rand::{Rng, RngExt};
    use udon::{
        curve::{Affine as _, EndomorphismAffine as Affine},
        field::Field,
    };

    use super::{
        Boolean, Consistent, Demoted, Element, Emulator, Endoscalar, EndoscalarChallenge,
        EndoscalarRangeError, HoistedEndoscalar, Maybe, Point, Uendo,
    };
    use crate::{Simulator, allocator::Standard, vec::CollectFixed};

    pub struct EndoscalarTest {
        pub value: Uendo,
    }

    /// A uniformly random endoscalar.
    pub fn random_endoscalar() -> Uendo {
        Uendo::random(|| rand::rng().random())
    }

    impl EndoscalarTest {
        /// The radix-3 walk of [`Endoscalar::group_scale`], from
        /// [`super::group_scale_native`].
        pub fn scale<C: Affine>(&self, p: &C) -> C {
            super::group_scale_native(&self.value, p)
        }

        /// The scalar of the walk above, from [`super::lift_endoscalar`].
        pub fn lift<F: Field>(&self) -> F {
            super::lift_endoscalar(self.value)
        }
    }

    pub fn extract<F: Field>(value: F) -> EndoscalarTest {
        EndoscalarTest {
            value: super::extract_endoscalar(value)
                .expect("test challenge should satisfy value < 2^CAPACITY"),
        }
    }

    /// The reference walk scales by the lifted scalar on both curves of the
    /// cycle, so the endomorphism's $\zeta$ and the scalar field's $\lambda$
    /// pair up correctly.
    #[test]
    #[allow(clippy::useless_conversion)]
    fn test_endoscaling_consistency() {
        use ragu_core::pasta::{EpAffine, EqAffine, Fq};

        let mut values = alloc::vec![
            Uendo::ZERO,
            Uendo::from_le_bits((0..Uendo::BITS).map(|_| true)),
            Uendo::from(206786806484900909362154774549736492353u128),
        ];
        values.extend((0..16).map(|_| random_endoscalar()));

        for value in values {
            let e = EndoscalarTest { value };

            let p = EpAffine::generator();
            let expected: EpAffine = (p * e.lift::<Fq>()).into();
            assert_eq!(e.scale(&p), expected);

            let q = EqAffine::generator();
            let expected: EqAffine = (q * e.lift::<Fp>()).into();
            assert_eq!(e.scale(&q), expected);
        }
    }

    #[test]
    fn test_extract() -> Result<()> {
        let p = EpAffine::generator();
        let r = loop {
            let r = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
            if super::endoscalar_in_range(r) {
                break r;
            }
        };
        let extracted = extract(r).value;

        Simulator::<Fp>::simulate((r, extracted, p), |dr, witness| {
            let (r, extracted, p) = witness.cast();
            let p = Point::alloc(dr, p)?;
            let allocator = &mut Standard::new();
            let r = Element::alloc(dr, allocator, r)?;
            let constraints_before_challenge = dr.num_constraints();
            let r = EndoscalarChallenge::from_element(dr, r)?;
            let constraints_after_challenge = dr.num_constraints();
            assert!(constraints_after_challenge > constraints_before_challenge);
            let my_extracted = Endoscalar::extract(r);
            assert_eq!(dr.num_constraints(), constraints_after_challenge);
            let allocated = Endoscalar::alloc(dr, extracted)?;

            assert_eq!(my_extracted.value.snag(), allocated.value.snag());

            let a = my_extracted.group_scale(dr, &p)?;
            let b = allocated.group_scale(dr, &p)?;
            assert_eq!(a.value().take(), b.value().take());
            let fixed = my_extracted.group_scale_fixed(dr, EpAffine::generator())?;
            assert_eq!(fixed.value().take(), a.value().take());

            Ok(())
        })?;

        Ok(())
    }

    /// Out-of-range rejection fails with the typed [`EndoscalarRangeError`]
    /// source, so grinding callers can detect the condition programmatically.
    #[test]
    fn test_endoscalar_challenge_rejects_out_of_range() {
        let err = super::extract_endoscalar(-Fp::ONE)
            .expect_err("out-of-range challenge must not extract");
        assert_eq!(
            err.invalid_witness_source::<EndoscalarRangeError>(),
            Some(&EndoscalarRangeError)
        );

        let result = Simulator::<Fp>::simulate(-Fp::ONE, |dr, witness| {
            let elem = Element::alloc(dr, &mut (), witness)?;
            EndoscalarChallenge::from_element(dr, elem)?;
            Ok(())
        });

        let Err(err) = result else {
            panic!("out-of-range challenge must be rejected");
        };
        assert_eq!(
            err.invalid_witness_source::<EndoscalarRangeError>(),
            Some(&EndoscalarRangeError)
        );
    }

    /// `from_element` rejects an out-of-range witness value even on drivers
    /// that do not evaluate constraints (the wireless emulator), so the range
    /// contract cannot be bypassed by driver choice.
    #[test]
    fn test_from_element_rejects_out_of_range_wireless() {
        let result =
            Emulator::<Wireless<Always<()>, Fp>>::emulate_wireless(-Fp::ONE, |dr, value| {
                let elem = Element::alloc(dr, &mut (), value)?;
                EndoscalarChallenge::from_element(dr, elem)?;
                Ok(())
            });

        let err = result.expect_err("out-of-range challenge must be rejected");
        assert_eq!(
            err.invalid_witness_source::<EndoscalarRangeError>(),
            Some(&EndoscalarRangeError)
        );
    }

    /// The pure-value range predicate must agree with the simulator-based
    /// decomposition check for every value, so that rejection sampling using
    /// `endoscalar_in_range` never disagrees with what the circuit enforces.
    ///
    /// Exercises `decompose` directly rather than `from_element`, whose native
    /// witness check would reject an out-of-range value before the emitted
    /// constraints are ever evaluated.
    #[test]
    fn test_in_range_matches_constraints() {
        let largest_in_range = {
            let mut acc = Fp::ZERO;
            for _ in 0..(Fp::CAPACITY as usize) {
                acc = acc.double() + Fp::ONE;
            }
            acc
        };

        let cases = [
            Fp::ZERO,
            Fp::ONE,
            Fp::from(0x0123_4567_89ab_cdefu64),
            largest_in_range,
            largest_in_range + Fp::ONE, // first out-of-range value
            -Fp::ONE,                   // p - 1, out of range
        ];

        let constraints_accept = |value| {
            Simulator::<Fp>::simulate(value, |dr, witness| {
                let elem = Element::alloc(dr, &mut (), witness)?;
                crate::boolean::decompose(dr, &mut (), &elem)?;
                Ok(())
            })
            .is_ok()
        };

        for value in cases {
            assert_eq!(
                super::endoscalar_in_range(value),
                constraints_accept(value),
                "in-range predicate disagreed with circuit constraints",
            );
        }

        // Random sampling: the predicate must match validation on fresh draws,
        // exercising the overwhelmingly-in-range path.
        for _ in 0..32 {
            let value = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
            assert_eq!(super::endoscalar_in_range(value), constraints_accept(value));
        }
    }

    /// `sample` grinds an out-of-range candidate away and returns the accepted
    /// candidate together with its payload; its endoscalar matches the
    /// in-circuit extraction.
    #[test]
    fn test_sample_grinds_until_in_range() -> Result<()> {
        // Feed one out-of-range candidate followed by an in-range one. `sample`
        // must reject the first, accept the second, and thread the payload
        // through unchanged.
        let in_range = Fp::from(0x0123_4567_89ab_cdefu64);
        let candidates = [(-Fp::ONE, 7u32), (in_range, 9u32)];
        let mut attempt = 0usize;

        let (value, endo, payload) = Uendo::sample(|| {
            let candidate = candidates[attempt];
            attempt += 1;
            Ok(candidate)
        })?;

        assert_eq!(attempt, 2, "expected exactly one rejection");
        assert_eq!(value, in_range);
        assert_eq!(endo, super::extract_endoscalar(in_range)?);
        assert_eq!(payload, 9, "accepted candidate's payload must be returned");

        Ok(())
    }

    /// A genuine error from `produce` propagates immediately instead of being
    /// retried: the rejection loop retries only on the expected out-of-range
    /// outcome, never on a real error.
    #[test]
    fn test_sample_propagates_produce_error() -> Result<()> {
        let mut calls = 0usize;
        let outcome = Uendo::sample(|| {
            calls += 1;
            Result::<(Fp, ())>::Err(ragu_core::Error::InvalidWitness("produce failure".into()))
        });

        assert!(outcome.is_err(), "produce error must surface as Err");
        assert_eq!(calls, 1, "produce error must not be retried");

        Ok(())
    }

    /// `try_extract` classifies an out-of-range value as `Ok(None)` (the retry
    /// signal) and an in-range value as `Ok(Some(_))`, pinning the acceptance
    /// boundary at `2^CAPACITY`.
    #[test]
    fn test_try_extract_classifies_range() -> Result<()> {
        let largest_in_range = {
            let mut acc = Fp::ZERO;
            for _ in 0..(Fp::CAPACITY as usize) {
                acc = acc.double() + Fp::ONE;
            }
            acc
        };

        let check = |value: Fp, expect_in_range: bool| -> Result<()> {
            assert_eq!(Uendo::try_extract(value)?.is_some(), expect_in_range);
            Ok(())
        };

        check(Fp::ZERO, true)?;
        check(largest_in_range, true)?; // 2^CAPACITY - 1, the largest in range
        check(largest_in_range + Fp::ONE, false)?; // 2^CAPACITY, first out of range
        check(-Fp::ONE, false)?; // p - 1, out of range

        Ok(())
    }

    #[test]
    fn test_endoscaling() -> Result<()> {
        let p = EpAffine::generator();
        let r = random_endoscalar();
        let expected = EndoscalarTest { value: r }.scale(&p);

        Simulator::simulate((p, r), |dr, witness| {
            let (p, r) = witness.cast();
            let p = Point::alloc(dr, p.clone())?;
            let r = Endoscalar::alloc(dr, r.clone())?;

            dr.reset();
            assert_eq!(r.group_scale(dr, &p)?.value().take(), expected);
            assert_eq!(dr.num_gates(), 3 + 4 + 10 * super::ENDOSCALAR_DIGITS + 3);

            Ok(())
        })?;

        Ok(())
    }

    /// The extraction routine's prediction, which the wireless emulator
    /// returns without executing the body, equals the bits the body
    /// constrains, in both fields of the cycle: at the edges of the range and
    /// of the endoscalar's bits, and at random in-range values.
    #[test]
    fn test_extract_prediction_matches_execution() -> Result<()> {
        use ragu_core::pasta::Fq;

        fn check<F: Field>() -> Result<()> {
            let pow2 = |k: usize| (0..k).fold(F::ONE, |acc, _| acc.double());
            let mut values = alloc::vec![
                F::ZERO,
                F::ONE,
                pow2(super::ENDOSCALAR_BITS) - F::ONE,
                pow2(super::ENDOSCALAR_BITS),
                pow2(F::CAPACITY as usize) - F::ONE,
            ];
            while values.len() < 13 {
                let value = F::random(|bytes| rand::rng().fill_bytes(bytes));
                if super::endoscalar_in_range(value) {
                    values.push(value);
                }
            }

            for value in values {
                let predicted = super::extract_endoscalar(value)?;
                Simulator::<F>::simulate(value, |dr, witness| {
                    let elem = Element::alloc(dr, &mut (), witness)?;
                    let endoscalar =
                        Endoscalar::extract(EndoscalarChallenge::from_element(dr, elem)?);
                    let executed =
                        Uendo::from_le_bits(endoscalar.bits().map(|bit| *bit.wire() == F::ONE));
                    assert_eq!(executed, predicted);

                    Ok(())
                })?;
            }

            Ok(())
        }

        check::<Fp>()?;
        check::<Fq>()
    }

    /// The scaling routine's prediction, which the wireless emulator returns
    /// without executing the body, equals the point the body constrains, on
    /// both curves of the cycle: for the generator and a random point, each
    /// scaled by the all-zero and all-one endoscalars, by those with one bit
    /// flipped at either end, and by random ones.
    #[test]
    fn test_group_scale_prediction_matches_execution() -> Result<()> {
        use ragu_core::pasta::{EqAffine, Fq};

        fn check<C: Affine>(p: C, r: Uendo) -> Result<()> {
            let predicted = Emulator::emulate_wireless((p, r), |dr, witness| {
                let (p, r) = witness.cast();
                let p = Point::alloc(dr, p)?;
                let r = Endoscalar::alloc(dr, r)?;
                Ok(r.group_scale(dr, &p)?.value().take())
            })?;
            assert_eq!(predicted, EndoscalarTest { value: r }.scale(&p));

            Simulator::simulate((p, r), |dr, witness| {
                let (p, r) = witness.cast();
                let p = Point::alloc(dr, p)?;
                let r = Endoscalar::alloc(dr, r)?;
                let scaled = r.group_scale(dr, &p)?;
                let executed = C::from_xy(*scaled.x.wire(), *scaled.y.wire())
                    .expect("the scaled point is on the curve");
                assert_eq!(executed, predicted);

                Ok(())
            })?;

            Ok(())
        }

        let ones = Uendo::from_le_bits((0..Uendo::BITS).map(|_| true));
        let mut endoscalars = alloc::vec![Uendo::ZERO, ones];
        for i in [0, 1, 2, Uendo::BITS - 3, Uendo::BITS - 2, Uendo::BITS - 1] {
            endoscalars.push(Uendo::ZERO.flip_bit(i));
            endoscalars.push(ones.flip_bit(i));
        }
        endoscalars.extend((0..4).map(|_| random_endoscalar()));

        let ep = EpAffine::generator();
        let ep_random: EpAffine = (ep * Fq::random(|bytes| rand::rng().fill_bytes(bytes))).into();
        let eq = EqAffine::generator();
        let eq_random: EqAffine = (eq * Fp::random(|bytes| rand::rng().fill_bytes(bytes))).into();
        for r in endoscalars {
            check(ep, r)?;
            check(ep_random, r)?;
            check(eq, r)?;
            check(eq_random, r)?;
        }

        Ok(())
    }

    /// The hoisted gadget scales and lifts exactly as the plain one, at its
    /// pinned gate counts; allocating it and re-emitting its contracts each
    /// cost one gate per wire.
    #[test]
    fn test_hoisted_endoscalar() -> Result<()> {
        let p = EpAffine::generator();
        let r = random_endoscalar();
        let expected = EndoscalarTest { value: r }.scale(&p);
        let expected_lift: Fp = EndoscalarTest { value: r }.lift();
        let wires = super::ENDOSCALAR_BITS + super::ENDOSCALAR_PRODUCTS;

        Simulator::simulate((p, r), |dr, witness| {
            let (p, r) = witness.cast();
            let p = Point::alloc(dr, p.clone())?;

            dr.reset();
            let r = HoistedEndoscalar::alloc(dr, r.clone())?;
            assert_eq!(dr.num_gates(), wires);

            dr.reset();
            assert_eq!(r.group_scale(dr, &p)?.value().take(), expected);
            assert_eq!(dr.num_gates(), 3 + 4 + 9 * super::ENDOSCALAR_DIGITS + 3);

            dr.reset();
            assert_eq!(*r.lift(dr)?.value().take(), expected_lift);
            assert_eq!(dr.num_gates(), 1 + super::ENDOSCALAR_DIGITS);

            dr.reset();
            r.enforce_consistent(dr)?;
            assert_eq!(dr.num_gates(), wires);

            Ok(())
        })?;

        Ok(())
    }

    /// A product wire that is not the product of its bits changes the
    /// scaled point and the lift, and fails `enforce_consistent`: the
    /// products are a contract, not a convenience, and re-emitting the
    /// contracts of a gadget whose wires violate them is unsatisfiable.
    #[test]
    fn test_hoisted_endoscalar_products_are_binding() -> Result<()> {
        let p = EpAffine::generator();
        let r = random_endoscalar();
        let honest = EndoscalarTest { value: r }.scale(&p);
        let honest_lift: Fp = EndoscalarTest { value: r }.lift();

        // Corrupt the first digit's `e₁ e₂` wire whichever way flips it.
        let corrupt =
            |dr: &mut Simulator<Fp>, r: &Uendo| -> Result<HoistedEndoscalar<'_, Simulator<Fp>>> {
                let (p0, _) = HoistedEndoscalar::<Simulator<Fp>>::digit_products(r, 0);
                let endoscalar = Endoscalar::alloc(dr, Always::<Uendo>::just(|| *r))?;
                let products = (0..super::ENDOSCALAR_PRODUCTS)
                    .map(|k| {
                        let (p, q) = HoistedEndoscalar::<Simulator<Fp>>::digit_products(r, k / 2);
                        let value = if k == 0 {
                            !p0
                        } else if k % 2 == 0 {
                            p
                        } else {
                            q
                        };
                        let bit = Boolean::alloc(dr, &mut (), Always::<bool>::just(|| value))?;
                        Demoted::new(&bit)
                    })
                    .try_collect_fixed()?;
                Ok(HoistedEndoscalar {
                    endoscalar,
                    products,
                })
            };

        let outcome = Simulator::simulate((p, r), |dr, witness| {
            let (p, r) = witness.cast();
            let p = Point::alloc(dr, p.clone())?;
            let r = corrupt(dr, &r.take())?;
            assert_ne!(r.group_scale(dr, &p)?.value().take(), honest);
            assert_ne!(*r.lift(dr)?.value().take(), honest_lift);
            r.enforce_consistent(dr)
        });
        assert!(
            outcome.is_err(),
            "a corrupted product must fail the contract"
        );

        Ok(())
    }

    #[test]
    fn test_endoscalar_lift() -> Result<()> {
        let r = random_endoscalar();
        let expected: Fp = EndoscalarTest { value: r }.lift();

        Simulator::<Fp>::simulate(r, |dr, witness| {
            let r = Endoscalar::alloc(dr, witness)?;
            let s = r.lift(dr)?;

            assert_eq!(*s.value().take(), expected);

            Ok(())
        })?;

        Ok(())
    }

    /// Pin the encoding independently of the implementation's Horner walk:
    /// changing one digit adds `(digit - 1) * 3^(n - 1 - i)` to the all-zero
    /// encoding. Check every position and selector on both Pasta fields,
    /// including the joint selector that uses the hoisted product.
    #[test]
    fn test_endoscalar_lift_encoding() -> Result<()> {
        fn check<F: Field>() -> Result<()> {
            let n = super::ENDOSCALAR_DIGITS;
            let mut powers = [F::ONE; super::ENDOSCALAR_DIGITS + 1];
            for i in 1..=n {
                powers[i] = powers[i - 1] * F::from(3);
            }
            let tail = (powers[n] - F::ONE) * F::TWO_INVERSE;
            let baseline = powers[n].double() + tail;
            let check_lifts = |value: Uendo, expected: F| -> Result<()> {
                assert_eq!(super::lift_endoscalar::<F>(value), expected);
                Simulator::<F>::simulate(value, |dr, witness| {
                    let plain = Endoscalar::alloc(dr, witness)?;
                    assert_eq!(*plain.lift(dr)?.value().take(), expected);
                    let hoisted = HoistedEndoscalar::hoist(dr, plain)?;
                    assert_eq!(*hoisted.lift(dr)?.value().take(), expected);
                    Ok(())
                })?;
                Ok(())
            };

            for (e0, initial) in [(false, F::ONE), (true, F::ZETA)] {
                for s0 in [false, true] {
                    let mut bits = [false; Uendo::BITS];
                    bits[0] = s0;
                    bits[1] = e0;
                    let signed = if s0 { -initial } else { initial };
                    check_lifts(
                        Uendo::from_le_bits(bits),
                        signed.double() * powers[n] + tail,
                    )?;
                }
            }

            for i in 0..n {
                for (e1, e2, digit) in [
                    (false, false, F::ONE),
                    (true, false, F::ZETA),
                    (false, true, F::ZETA.square()),
                    (true, true, F::ONE - F::ZETA),
                ] {
                    for sign in [false, true] {
                        let mut bits = [false; Uendo::BITS];
                        bits[2 + 3 * i] = sign;
                        bits[3 + 3 * i] = e1;
                        bits[4 + 3 * i] = e2;
                        let signed = if sign { -digit } else { digit };
                        let expected = baseline + (signed - F::ONE) * powers[n - 1 - i];
                        check_lifts(Uendo::from_le_bits(bits), expected)?;
                    }
                }
            }
            Ok(())
        }

        check::<Fp>()?;
        check::<ragu_core::pasta::Fq>()
    }
}
