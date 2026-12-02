//! Binds the nested challenges and base-case sign to a partial commitment.
//!
//! ## Constraints
//!
//! The nested side reads its challenges from the nested challenge stage,
//! whose commitment, with a zero alpha, is the linear combination
//! $C_s = \sum_i \mathrm{lift}(\mathrm{ch}_i) \cdot G_{\mathrm{idx}(i)}$ of
//! the nested-curve generators (see [`challenges`]). The native batch
//! evaluation binds the first term to the partial in the [`eval`] stage.
//! This circuit decomposes the other seven challenges
//! ([`EndoscalarChallenge`]), scales their fixed generators, and adds
//! those terms to the first partial. It derives the base-case sign from
//! the child headers in [`preamble`] and adds the signed generator. The
//! unified instance exports the resulting [`nested_challenges_binding`].
//! The parent's [`revdot_fold`](super::revdot_fold) adds the beta term and
//! compares the full commitment with the one in its walk.
//!
//! ## Staging
//!
//! Reserves the binding stage, [`preamble`], [`query`], and [`eval`].
//! Its inputs come from [`preamble`] and [`eval`], both loaded unenforced.
//!
//! ## Instance
//!
//! Uses [`unified::Output`] via [`unified::InternalOutputKind`]. The circuit
//! reads challenges and covers [`nested_challenges_binding`].
//!
//! [`nested_challenges_binding`]: unified::Output::nested_challenges_binding
//!
//! [`challenges`]: crate::internal::nested::stages::challenges
//! [`eval`]: super::super::stages::eval
//! [`preamble`]: super::super::stages::preamble
//! [`query`]: super::super::stages::query

use core::marker::PhantomData;

use ragu_circuits::{
    WithAux,
    polynomials::Rank,
    staging::{MultiStage, MultiStageCircuit, StageBuilder},
};
use ragu_core::{
    Cycle, FixedGenerators, Result,
    drivers::{Driver, DriverValue},
    gadgets::Bound,
    maybe::Maybe,
};
use ragu_primitives::{
    Element, Endoscalar, EndoscalarChallenge, GadgetExt, NonzeroBank, Point,
    allocator::{Allocator, Standard},
};

use super::super::{
    stages::{
        eval as native_eval, points::BindingStage, preamble as native_preamble,
        query as native_query,
    },
    unified::{self, OutputBuilder},
};
use crate::{internal::nested, profile::ProfiledCycle};

/// The challenges the binders cover, in challenge-stage order.
pub const NUM_BOUND: usize = nested::stages::challenges::NUM;

/// The two groups of terms, with one intermediate commitment.
pub const NUM_CHALLENGE_GROUPS: usize = 2;

/// One challenge term is checked in the native batch evaluation.
pub const FIRST_GROUP_LEN: usize = 1;

/// Reads the challenge at challenge-stage position `i` from the unified
/// instance, as the element the binder decomposes.
///
/// The stage's positions name the slots, so each challenge is read from its
/// own slot whatever order the stage holds them in.
///
/// # Panics
///
/// Panics if `i` is not the position of one of the [`NUM_BOUND`] challenges
/// bound here.
fn read_challenge<'dr, D: Driver<'dr>, A: Allocator<'dr, D>, C: Cycle<CircuitField = D::F>>(
    unified: &mut OutputBuilder<'dr, D, A, C>,
    dr: &mut D,
    allocator: &mut A,
    i: usize,
) -> Result<Element<'dr, D>> {
    use nested::stages::challenges::{ALPHA, MU, MU_PRIME, U, W, X, Y, Z};

    Ok(match i {
        W => unified.w.read(dr, allocator)?.into_inner(),
        Y => unified.y.read(dr, allocator)?.into_inner(),
        Z => unified.z.read(dr, allocator)?.into_inner(),
        MU => unified.mu.read(dr, allocator)?.into_inner(),
        MU_PRIME => unified.mu_prime.read(dr, allocator)?.into_inner(),
        X => unified.x.read(dr, allocator)?.into_inner(),
        ALPHA => unified.alpha.read(dr, allocator)?.into_inner(),
        U => unified.u.read(dr, allocator)?.into_inner(),
        _ => panic!("challenge-stage position {i} holds no bound challenge"),
    })
}

/// Checks the first group's partial commitment, as part of the native
/// evaluation circuit.
pub(super) fn enforce_first_group<'dr, C, R, D>(
    dr: &mut D,
    params: &C::Params,
    partial: &Point<'dr, D, C::NestedCurve>,
    challenge: Element<'dr, D>,
) -> Result<()>
where
    C: ProfiledCycle<CircuitField = D::F>,
    R: Rank,
    D: Driver<'dr>,
{
    challenge_term::<C, R, D>(dr, params, 0, challenge)?.enforce_equal(dr, partial)
}

fn challenge_term<'dr, C, R, D>(
    dr: &mut D,
    params: &C::Params,
    i: usize,
    challenge: Element<'dr, D>,
) -> Result<Point<'dr, D, C::NestedCurve>>
where
    C: ProfiledCycle<CircuitField = D::F>,
    R: Rank,
    D: Driver<'dr>,
{
    let challenge = EndoscalarChallenge::from_element(dr, challenge)?;
    let bits = Endoscalar::extract(challenge);
    let generator = C::nested_generators(params).g()[native_eval::generator_index::<C, R>(i)];
    bits.group_scale_fixed(dr, generator)
}

/// Circuit that completes the partial nested challenge binding.
///
/// See the [module-level documentation] for details.
///
/// [module-level documentation]: self
pub struct Circuit<'params, C: Cycle, R, const HEADER_SIZE: usize> {
    params: &'params C::Params,
    _marker: PhantomData<R>,
}

impl<'params, C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize>
    Circuit<'params, C, R, HEADER_SIZE>
{
    /// Creates a new multi-stage circuit.
    ///
    /// `params` provides the nested-curve generators the challenge stage is
    /// committed with.
    pub fn new(params: &'params C::Params) -> MultiStage<C::CircuitField, R, Self> {
        MultiStage::new(Circuit {
            params,
            _marker: PhantomData,
        })
    }
}

/// Witness for a binding circuit.
pub struct Witness<'a, C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize> {
    /// The unified instance containing the challenges and accumulated
    /// coverage.
    pub unified: unified::Instance<C>,
    /// Witness for the preamble stage, used by the binding circuit to
    /// derive the base-case condition from the child headers.
    pub preamble_witness: &'a native_preamble::Witness<'a, C, R, HEADER_SIZE>,
    /// Witness for the query stage (reserved, unused).
    pub query_witness: &'a native_query::Witness<C>,
    /// Witness for the eval stage (provides the binding partials).
    pub eval_witness: &'a native_eval::Witness<C>,
}

impl<C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize> MultiStageCircuit<C::CircuitField, R>
    for Circuit<'_, C, R, HEADER_SIZE>
{
    type Last = native_eval::Stage<C, R, HEADER_SIZE>;

    type Instance<'source> = &'source unified::Instance<C>;
    type Witness<'source> = Witness<'source, C, R, HEADER_SIZE>;
    type Output = unified::InternalOutputKind<C>;
    type Aux<'source> = unified::Instance<C>;

    fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = C::CircuitField>>(
        &self,
        _: &mut D,
        _: DriverValue<D, Self::Instance<'source>>,
    ) -> Result<Bound<'dr, D, Self::Output>>
    where
        Self: 'dr,
    {
        unreachable!("instance for internal circuits is not invoked")
    }

    fn witness<'a, 'dr, 'source: 'dr, D: Driver<'dr, F = C::CircuitField>>(
        &self,
        builder: StageBuilder<'a, 'dr, D, R, (), Self::Last>,
        witness: DriverValue<D, Self::Witness<'source>>,
    ) -> Result<WithAux<Bound<'dr, D, Self::Output>, DriverValue<D, Self::Aux<'source>>>>
    where
        Self: 'dr,
    {
        let builder = builder.skip_stage::<BindingStage<C::NestedCurve, C::Profile>>()?;
        let (preamble, builder) =
            builder.add_stage::<native_preamble::Stage<C, R, HEADER_SIZE>>()?;
        let (query, builder) = builder.add_stage::<native_query::Stage<C, R, HEADER_SIZE>>()?;
        let (eval, builder) = builder.add_stage::<native_eval::Stage<C, R, HEADER_SIZE>>()?;
        let dr = builder.finish();

        let preamble = preamble.unenforced(dr, witness.as_ref().map(|w| w.preamble_witness))?;
        let _ = query.unenforced(dr, witness.as_ref().map(|w| w.query_witness))?;
        let eval = eval.unenforced(dr, witness.as_ref().map(|w| w.eval_witness))?;

        let allocator = &mut Standard::new();
        let mut unified_output = OutputBuilder::new(witness.map(|w| w.unified));
        let generators = C::nested_generators(self.params);

        let mut acc = eval.partials[0].clone();
        for i in FIRST_GROUP_LEN..NUM_BOUND {
            let challenge = read_challenge(&mut unified_output, dr, allocator, i)?;
            let term = challenge_term::<C, R, D>(dr, self.params, i, challenge)?;
            acc = NonzeroBank::scope(dr, |dr, bank| acc.add_incomplete(dr, &term, bank))?;
        }
        // Add the base-case sign and bind the partial commitment. The
        // parent's fold adds the beta term.
        let is_base_case = preamble.is_base_case(dr, allocator)?;
        let generator = generators.g()
            [native_eval::generator_index::<C, R>(nested::stages::challenges::SIGN_INDEX)];
        let generator = Point::constant(dr, generator)?;
        let negate = is_base_case.not(dr);
        let term = generator.conditional_negate(dr, &negate)?;
        acc = NonzeroBank::scope(dr, |dr, bank| acc.add_incomplete(dr, &term, bank))?;
        unified_output.nested_challenges_binding.provide(acc);

        let (output, aux) = unified_output.finish(dr, allocator)?;
        Ok(WithAux::new(output, aux))
    }
}

/// Invokes `$body` with the standalone challenge binder.
#[macro_export]
macro_rules! with_binder {
    ($k:expr, $C:ty, $R:ty, $H:expr, $params:expr, |$circuit:ident| $body:expr) => {{
        assert_eq!($k, 0, "there is one standalone challenge binder");
        let $circuit =
            $crate::internal::native::circuits::bind_challenges::Circuit::<$C, $R, $H>::new(
                $params,
            );
        $body
    }};
}
