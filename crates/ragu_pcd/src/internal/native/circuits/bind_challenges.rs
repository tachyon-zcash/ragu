//! Native circuits binding the nested challenge stage's commitment.
//!
//! ## Operations
//!
//! The nested side reads its challenges from the nested challenge stage,
//! whose commitment, with a zero alpha, is the linear combination
//! $C_s = \sum_i \mathrm{lift}(\mathrm{ch}_i) \cdot G_{\mathrm{idx}(i)}$ of
//! the nested-curve generators (see [`challenges`]). These native circuits
//! decompose the unified instance's challenges into bits
//! ([`EndoscalarChallenge`]) and endoscale the matching generators.
//! The first group checks its sum against the partial in the [`eval`] stage.
//! The second group continues from that partial and adds the sign, reading the
//! base case off the [`preamble`] as the native circuits do. In Standard the
//! final binder adds the $\beta$ term from the unified instance and pins
//! the full commitment to [`nested_challenges_binding`]. The parent's
//! [`collapse`](super::collapse) compares it with the walked commitment.
//! Profiles with separate hashes and collapse bind the sum through the
//! sign here and add the $\beta$ term in the parent's collapse circuit.
//! The `eval` stage holds the first group's sum and precedes $\beta$.
//!
////! ## Staging
//!
//! Chained through [`eval`] for its partials. The last binding circuit reads
//! [`preamble`] for base-case detection; the binding stage at the root and
//! [`query`] are reserved but unused.
//!
//! ## Instance
//!
//! Uses [`unified::Output`] via [`unified::InternalOutputKind`]. The circuits
//! read challenges; the last covers [`nested_challenges_binding`].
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
use crate::{
    internal::nested,
    profile::{Profile, ProfiledCycle},
};

/// The challenges the binders cover, in challenge-stage order.
pub const NUM_BOUND: usize = nested::stages::challenges::NUM;

/// The two groups of terms, with one intermediate commitment.
pub const NUM_CHALLENGE_GROUPS: usize = 2;

/// Where the first group ends in challenge-stage order.
pub const fn first_group_len<P: Profile>() -> usize {
    if P::NATIVE_COMPUTE_V_CHALLENGES == 0 {
        4
    } else {
        P::NATIVE_COMPUTE_V_CHALLENGES
    }
}

/// Reads the `i`-th challenge, in challenge-stage order, from the unified
/// instance.
///
/// Only the first [`NUM_BOUND`] challenges are bound here; a larger `i`
/// panics.
fn read_challenge<'dr, D: Driver<'dr>, A: Allocator<'dr, D>, C: Cycle<CircuitField = D::F>>(
    unified: &mut OutputBuilder<'dr, D, A, C>,
    dr: &mut D,
    allocator: &mut A,
    i: usize,
) -> Result<Element<'dr, D>> {
    let slots: [_; NUM_BOUND] = [
        &mut unified.w,
        &mut unified.y,
        &mut unified.z,
        &mut unified.mu,
        &mut unified.mu_prime,
        &mut unified.x,
        &mut unified.alpha,
        &mut unified.u,
    ];
    slots[i].read(dr, allocator)
}

/// Checks the first group's partial commitment, as part of the native
/// evaluation circuit when the profile combines them.
pub(super) fn enforce_first_group<'dr, C, R, D, A>(
    dr: &mut D,
    allocator: &mut A,
    params: &C::Params,
    partial: &Point<'dr, D, C::NestedCurve>,
    read: impl FnMut(&mut D, &mut A, usize) -> Result<Element<'dr, D>>,
) -> Result<()>
where
    C: ProfiledCycle<CircuitField = D::F>,
    R: Rank,
    D: Driver<'dr>,
    A: Allocator<'dr, D>,
{
    bind_terms::<C, R, _, _>(
        dr,
        allocator,
        params,
        0..first_group_len::<C::Profile>(),
        None,
        read,
    )?
    .enforce_equal(dr, partial)
}

/// Adds a group's challenge terms to its incoming partial commitment.
fn bind_terms<'dr, C, R, D, A>(
    dr: &mut D,
    allocator: &mut A,
    params: &C::Params,
    range: core::ops::Range<usize>,
    mut acc: Option<Point<'dr, D, C::NestedCurve>>,
    mut read: impl FnMut(&mut D, &mut A, usize) -> Result<Element<'dr, D>>,
) -> Result<Point<'dr, D, C::NestedCurve>>
where
    C: ProfiledCycle<CircuitField = D::F>,
    R: Rank,
    D: Driver<'dr>,
    A: Allocator<'dr, D>,
{
    let generators = C::nested_generators(params);
    for i in range {
        let challenge = read(dr, allocator, i)?;
        let challenge = EndoscalarChallenge::from_element(dr, allocator, challenge)?;
        let bits = Endoscalar::extract(challenge);
        let generator = generators.g()[native_eval::generator_index::<C, R>(i)];
        let term = if C::Profile::NATIVE_COMPUTE_V_CHALLENGES != 0 {
            bits.group_scale_fixed(dr, generator)?
        } else {
            let generator = Point::constant(dr, generator)?;
            bits.group_scale(dr, &generator)?
        };
        acc = Some(match acc {
            None => term,
            Some(sum) => NonzeroBank::scope(dr, |dr, bank| sum.add_incomplete(dr, &term, bank))?,
        });
    }
    Ok(acc.expect("each group adds challenge terms"))
}

/// Circuit `K` of the nested challenge binding.
///
/// See the [module-level documentation] for details.
///
/// [module-level documentation]: self
pub struct Circuit<'params, C: Cycle, R, const HEADER_SIZE: usize, const K: usize> {
    params: &'params C::Params,
    _marker: PhantomData<R>,
}

impl<'params, C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, const K: usize>
    Circuit<'params, C, R, HEADER_SIZE, K>
{
    /// Creates a new multi-stage circuit.
    ///
    /// `params` provides the nested-curve generators the challenge stage is
    /// committed with.
    pub fn new(params: &'params C::Params) -> MultiStage<C::CircuitField, R, Self> {
        assert!(K < super::super::num_binders::<C::Profile>());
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
    /// Witness for the preamble stage, used by the last binding circuit to
    /// derive the base-case condition from the child headers.
    pub preamble_witness: &'a native_preamble::Witness<'a, C, R, HEADER_SIZE>,
    /// Witness for the query stage (reserved, unused).
    pub query_witness: &'a native_query::Witness<C>,
    /// Witness for the eval stage (provides the binding partials).
    pub eval_witness: &'a native_eval::Witness<C>,
}

impl<C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, const K: usize>
    MultiStageCircuit<C::CircuitField, R> for Circuit<'_, C, R, HEADER_SIZE, K>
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

        let group = K + (C::Profile::NATIVE_COMPUTE_V_CHALLENGES != 0) as usize;
        let mut read = |dr: &mut D, allocator: &mut _, i| {
            read_challenge(&mut unified_output, dr, allocator, i)
        };
        if group == 0 {
            enforce_first_group::<C, R, _, _>(
                dr,
                allocator,
                self.params,
                &eval.partials[0],
                &mut read,
            )?;
        } else {
            let mut acc = bind_terms::<C, R, _, _>(
                dr,
                allocator,
                self.params,
                first_group_len::<C::Profile>()..NUM_BOUND,
                Some(eval.partials[0].clone()),
                &mut read,
            )?;
            // The last group adds the base-case sign's term and checks the
            // commitment the instance exports.
            let is_base_case = preamble.is_base_case(dr, allocator)?;
            let generator = generators.g()
                [native_eval::generator_index::<C, R>(nested::stages::challenges::SIGN_INDEX)];
            let generator = Point::constant(dr, generator)?;
            let negate = is_base_case.not(dr);
            let term = generator.conditional_negate(dr, &negate)?;
            acc = NonzeroBank::scope(dr, |dr, bank| acc.add_incomplete(dr, &term, bank))?;
            if C::Profile::MERGE_NATIVE_HASHES_COLLAPSE {
                let pre_beta = unified_output.pre_beta.read(dr, allocator)?;
                let pre_beta = EndoscalarChallenge::from_element(dr, allocator, pre_beta)?;
                let bits = Endoscalar::extract(pre_beta);
                let base = generators.g()
                    [native_eval::generator_index::<C, R>(nested::stages::challenges::BETA_INDEX)];
                let beta_term = bits.group_scale_fixed(dr, base)?;
                acc = NonzeroBank::scope(dr, |dr, bank| acc.add_incomplete(dr, &beta_term, bank))?;
            }
            let binding = unified_output
                .nested_challenges_binding
                .receive(dr, allocator)?;
            acc.enforce_equal(dr, &binding)?;
        }

        let (output, aux) = unified_output.finish(dr, allocator)?;
        Ok(WithAux::new(output, aux))
    }
}

/// Invokes `$body` with `$circuit` bound to the binding circuit numbered by
/// the runtime index `$k`.
#[macro_export]
macro_rules! with_binder {
    ($k:expr, $C:ty, $R:ty, $H:expr, $params:expr, |$circuit:ident| $body:expr) => {{
        use $crate::internal::native::circuits::bind_challenges::Circuit;
        match $k {
            0 => {
                let $circuit = Circuit::<$C, $R, $H, 0>::new($params);
                $body
            }
            1 => {
                let $circuit = Circuit::<$C, $R, $H, 1>::new($params);
                $body
            }
            _ => panic!("no binding circuit {}", $k),
        }
    }};
}
