//! Verifies both layers of the native quotient fold.
//!
//! The circuit computes the step's own application k(y) from its preamble:
//! the children's output headers as its inputs, its own output header and
//! its online openings, with its $w$ and bridge-hash commitment from the
//! unified instance. For each group of the claims, it enforces that folding
//! the group's k(y) targets with the [`inner_error`] stage's quotient under mu
//! gives the collapsed value the [`outer_error`] stage witnessed. Outside the
//! base case, it enforces that folding the collapsed values with the outer
//! quotient under mu' gives the unified instance's c. The unified k(y) values
//! are enforced by [`super::hashes`], which Standard runs in this circuit
//! on the same inner-error chain.
//!
//! A profile's statement targets come from its headers; its binding targets
//! come from the extension commitments in the points binding stage. That
//! stage also holds the child commitments this circuit binds to their
//! unified instance slots.
//! Its point contracts remain the responsibility of [`super::bind_endoscalar`].
//!
//! The inner quotient is fixed before mu is derived, and the outer quotient
//! before mu'.
//!
//! ## Staging
//!
//! This circuit uses [`inner_error`] as its final stage, which inherits in the
//! following chain:
//! - [`points::BindingStage`] (its curve checks are handled by the walk)
//! - [`preamble`] (unenforced; the circuits that own its fields enforce its
//!   contracts)
//! - [`outer_error`] (enforced)
//! - [`inner_error`] (enforced)
//!
//! ## Base case
//!
//! When both input headers in the preamble carry the [`Dummy`] suffix, the
//! prover may witness any $c$ value without constraint. Only the internal
//! [`Bootstrap`] step declares such inputs, but the preamble's headers are
//! the prover's witness, so the pin below is what holds such a step to be
//! that one. This is what lets [`finalize`] fold two
//! synthesized dummy proofs, which carry no meaningful revdot claim, into the
//! bootstrap proof that verifies. The constraint is enforced whenever
//! [`is_base_case`] returns false.
//!
//! For every application step the suffix read here is a constant that
//! [`padded::for_header`] bakes into the step's application circuit, and the
//! internal [`Rerandomize`] step holds its witnessed suffix away from
//! `Dummy` and from zero (see [`is_dummy_input`]). But that is a property of the step's own
//! application claim, which this step folds into the very $c$ the base case
//! leaves free. So the base case also pins, here, the step's own circuit id to
//! [`Bootstrap`]'s, its own output header to the unit header and its output
//! slots to padding (see [`enforce_base_case_is_bootstrap`]). This circuit's
//! claim is enforced by the parent or the decider, outside this step's $c$,
//! so a proof taking the base case is a bootstrap proof with the unit output
//! header and padding slots whatever its $c$, and attests nothing, as
//! before. Conversely, a proof of the bootstrap
//! step not taking the base case has its own application claim enforced,
//! and that claim requires `Dummy` inputs, so the circuit id alone decides
//! the base case.
//!
//! [`Dummy`]: crate::header::Dummy
//! [`Bootstrap`]: crate::step::internal::bootstrap::Bootstrap
//! [`Rerandomize`]: crate::step::internal::rerandomize::Rerandomize
//! [`finalize`]: crate::ApplicationBuilder::finalize
//! [`padded::for_header`]: crate::step::internal::padded::for_header
//! [`is_dummy_input`]: super::super::stages::preamble::ProofInputs::is_dummy_input
//! [`enforce_base_case_is_bootstrap`]: super::super::stages::preamble::Output::enforce_base_case_is_bootstrap
//!
//! [`is_base_case`]: super::super::stages::preamble::Output::is_base_case
//! [`inner_error`]: super::super::stages::inner_error
//! [`outer_error`]: super::super::stages::outer_error
//! [`preamble`]: super::super::stages::preamble
//! [`points::BindingStage`]: super::super::stages::points::BindingStage

use alloc::vec::Vec;
use core::marker::PhantomData;

use ragu_circuits::{
    WithAux,
    polynomials::Rank,
    staging::{MultiStage, MultiStageCircuit, StageBuilder},
};
use ragu_core::{
    Cycle, FixedGenerators, Result,
    drivers::{Driver, DriverValue},
    gadgets::{Bound, Kind},
    maybe::Maybe,
};
use ragu_primitives::{
    Element, Endoscalar, EndoscalarChallenge, GadgetExt, NonzeroBank, Point, WithSuffix,
    allocator::Standard, vec::FixedVec,
};

use super::super::{
    claims::{TwoProofKySource, ky_values},
    stages::{
        inner_error as native_inner_error, outer_error as native_outer_error,
        preamble as native_preamble,
    },
    unified::{self, OutputBuilder},
};
use super::hashes;
use crate::{
    internal::{ky, nested, revdot},
    profile::{Profile, ProfiledCycle},
};

/// Circuit that verifies both layers of the revdot reduction and binds the walked child commitments.
///
/// See the [module-level documentation] for details on the operations
/// performed by this circuit.
///
/// [module-level documentation]: self
pub struct Circuit<'params, C: Cycle, R, const HEADER_SIZE: usize, FP: revdot::Parameters> {
    params: &'params C::Params,
    _marker: PhantomData<(C, R, FP)>,
}

impl<'params, C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, FP: revdot::Parameters>
    Circuit<'params, C, R, HEADER_SIZE, FP>
{
    /// Creates the multi-stage circuit for both revdot folding layers.
    pub fn new(params: &'params C::Params) -> MultiStage<C::CircuitField, R, Self> {
        MultiStage::new(Circuit {
            params,
            _marker: PhantomData,
        })
    }
}

/// Witness for the native collapse circuit.
pub struct Witness<'a, C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, FP: revdot::Parameters>
{
    /// The binding stage: the children's walked commitments, for the
    /// beta and persistent commitment checks and extension targets.
    pub binding: &'a super::super::stages::points::BindingWitness<C::NestedCurve, C::Profile>,
    /// Witness for the preamble stage (contains child unified instances with c values).
    pub preamble_witness: &'a native_preamble::Witness<'a, C, R, HEADER_SIZE>,
    /// The unified instance containing challenges and accumulated coverage.
    pub unified: unified::Instance<C>,
    /// Witness for the inner error stage (layer 1 error terms).
    pub inner_error_witness: &'a native_inner_error::Witness<C, FP>,
    /// Witness for the outer error stage (layer 2 error terms + collapsed values).
    pub outer_error_witness: &'a native_outer_error::Witness<C, FP>,
}

impl<C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, FP: revdot::Parameters>
    MultiStageCircuit<C::CircuitField, R> for Circuit<'_, C, R, HEADER_SIZE, FP>
{
    type Last = native_inner_error::Stage<C, R, HEADER_SIZE, FP>;

    type Instance<'source> = &'source unified::Instance<C>;
    type Witness<'source> = Witness<'source, C, R, HEADER_SIZE, FP>;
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
        let (output, zero, aux) = self.synthesize(builder, witness, None)?;
        Ok(WithAux::new(WithSuffix::new(output.unified, zero), aux))
    }
}

impl<C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, FP: revdot::Parameters>
    Circuit<'_, C, R, HEADER_SIZE, FP>
{
    fn synthesize<'a, 'dr, 'source: 'dr, D: Driver<'dr, F = C::CircuitField>>(
        &self,
        builder: StageBuilder<'a, 'dr, D, R, (), native_inner_error::Stage<C, R, HEADER_SIZE, FP>>,
        witness: DriverValue<D, Witness<'source, C, R, HEADER_SIZE, FP>>,
        hashes_domain: Option<u32>,
    ) -> Result<(
        hashes::Output<'dr, D, C, HEADER_SIZE>,
        Element<'dr, D>,
        DriverValue<D, unified::Instance<C>>,
    )>
    where
        Self: 'dr,
    {
        type Binding<C, P> = super::super::stages::points::BindingStage<C, P>;
        let extension = crate::profile::native_extension::<C::Profile>();
        let (binding, builder) = builder.add_stage::<Binding<C::NestedCurve, C::Profile>>()?;
        let (preamble, builder) =
            builder.add_stage::<native_preamble::Stage<C, R, HEADER_SIZE>>()?;
        let (outer_error, builder) =
            builder.add_stage::<native_outer_error::Stage<C, R, HEADER_SIZE, FP>>()?;
        let (inner_error, builder) =
            builder.add_stage::<native_inner_error::Stage<C, R, HEADER_SIZE, FP>>()?;
        let dr = builder.finish();
        let binding = binding.unenforced(dr, witness.as_ref().map(|w| w.binding))?;
        let preamble = preamble.unenforced(dr, witness.as_ref().map(|w| w.preamble_witness))?;
        let outer_error =
            outer_error.enforced(dr, witness.as_ref().map(|w| w.outer_error_witness))?;
        let inner_error =
            inner_error.enforced(dr, witness.as_ref().map(|w| w.inner_error_witness))?;

        let allocator = &mut Standard::new();
        let mut unified_output = OutputBuilder::new(witness.map(|w| w.unified));

        // Compute the step's own application k(y) over values fixed by
        // BridgeSPrime before y. The unified bridge-hash commitment must
        // equal the preamble's copy. The parent binds that unified point to
        // the BridgeHash stage it folds, or the terminal verifier does at
        // the root. The y challenge is
        // derived in hashes and read here, since hashes owns coverage.
        let derived = if let Some(log2_circuits) = hashes_domain {
            Some(hashes::enforce(
                dr,
                allocator,
                self.params,
                log2_circuits,
                &preamble,
                &outer_error,
                &mut unified_output,
                true,
            )?)
        } else {
            None
        };
        let (y, zeta, bridge_hash) = if let Some(derived) = &derived {
            (
                derived.y.clone(),
                derived.w.clone(),
                derived.bridge_hash.clone(),
            )
        } else {
            (
                unified_output.y.read(dr, allocator)?,
                unified_output.w.read(dr, allocator)?,
                unified_output.bridge_hash_commitment.read(dr, allocator)?,
            )
        };
        let mut bridge_hash_coordinates = Vec::with_capacity(2);
        bridge_hash.write(dr, &mut bridge_hash_coordinates)?;
        for (staged, unified) in preamble
            .bridge_hash_commitment
            .iter()
            .zip(&bridge_hash_coordinates)
        {
            staged.enforce_equal(dr, unified)?;
        }
        let application_ky = preamble.application_ky_with_headers(
            dr,
            &y,
            &zeta,
            &bridge_hash,
            derived
                .as_ref()
                .and_then(|derived| derived.headers.as_ref()),
        )?;

        // The compute_v bridge k(y) values: the children's unified
        // instances followed by what each child's compute_v exported for
        // the profile's online batches.
        let (left_online, right_online) = if C::Profile::NESTED_ONLINE.is_empty() {
            (&[][..], &[][..])
        } else {
            (&binding.left.extension[..3], &binding.right.extension[..3])
        };
        let left_compute_v_ky =
            preamble
                .left
                .compute_v_bridge_ky(dr, &y, left_online, &outer_error.left.unified)?;
        let right_compute_v_ky =
            preamble
                .right
                .compute_v_bridge_ky(dr, &y, right_online, &outer_error.right.unified)?;
        left_compute_v_ky.enforce_equal(dr, &outer_error.left.compute_v_bridge)?;
        right_compute_v_ky.enforce_equal(dr, &outer_error.right.compute_v_bridge)?;

        // The base case leaves the folded c free below, so pin it to the
        // bootstrap step with the unit output header and padding output
        // slots here.
        let is_base_case = preamble.is_base_case(dr, allocator)?;
        preamble.enforce_base_case_is_bootstrap::<C::Profile>(
            dr,
            allocator,
            &is_base_case,
            &zeta,
        )?;

        // Get layer 1 folding challenges from the unified instance.
        let mu = match &derived {
            Some(derived) => derived.mu.clone(),
            None => unified_output.mu.read(dr, allocator)?,
        };
        let fold_products = revdot::ClaimFolder::new(&mu);

        // Assemble k(y) values from multiple sources. The ordering must match
        // claims's iteration order for correct folding correspondence.
        // Sources include:
        // - Child c values from preamble (the children's final revdot claims)
        // - The step's own application k(y), computed above
        // - Unified k(y) evaluations from outer_error
        // The statement circuit's k(y) values come straight from the
        // preamble, as the application ones are above, and the
        // binding circuit's from the children's nested extension stage
        // commitments the binding stage walks. Reuse the same y wire for
        // these targets: each unified slot may be read only once.
        let (left_statement, right_statement) = if extension.statement.is_some() {
            (
                preamble.left.statement_ky::<C::Profile>(dr, &y)?,
                preamble.right.statement_ky::<C::Profile>(dr, &y)?,
            )
        } else {
            (None, None)
        };
        let (left_binding, right_binding) = match &extension.binding {
            Some(_) => {
                // The children's nested extension stages the binding
                // names, then the commitments of their nested batch it
                // names. The last are the preamble's copies, which the
                // child's `bind_endoscalar` claim below holds to the
                // points its walk folded.
                let bound = |child: &super::super::stages::points::ChildBinding<
                    'dr,
                    D,
                    C::NestedCurve,
                    C::Profile,
                >,
                             inputs: &native_preamble::ProofInputs<'dr, D, C, HEADER_SIZE>| {
                    ky::native_bound::<C::Profile, _>(
                        |index| match index {
                            crate::internal::nested::RxIndex::ExtensionStage(j) => {
                                child.extension[j as usize].clone()
                            }
                            _ => unreachable!("a binding names extension stages"),
                        },
                        |slot| inputs.online_points[slot].clone(),
                    )
                };
                (
                    ky::binding_ky(dr, &y, &bound(&binding.left, &preamble.left))?,
                    ky::binding_ky(dr, &y, &bound(&binding.right, &preamble.right))?,
                )
            }
            None => (None, None),
        };
        // The children's `bind_endoscalar` claims take their actual nested
        // online walk points after the unified instance, so a point a
        // child's binding circuit exposes is the one its walk folded. A
        // profile without a nested online batch keeps the unified k(y)
        // for them.
        let left_bind_endoscalar =
            preamble
                .left
                .bind_endoscalar_ky(dr, &y, &outer_error.left.unified)?;
        let right_bind_endoscalar =
            preamble
                .right
                .bind_endoscalar_ky(dr, &y, &outer_error.right.unified)?;
        let left_online_helper = preamble.left.online_helper_ky(dr, &y)?;
        let right_online_helper = preamble.right.online_helper_ky(dr, &y)?;
        let ky = TwoProofKySource::new(
            dr,
            preamble.left.unified.c.clone(),
            preamble.right.unified.c.clone(),
            application_ky,
            &outer_error.left,
            &outer_error.right,
            left_statement,
            right_statement,
            left_binding,
            right_binding,
            left_bind_endoscalar,
            right_bind_endoscalar,
            left_online_helper,
            right_online_helper,
        );
        // The grid holds the claims' targets with the fold randomizer's: the
        // target the inner error stage witnessed at the last node of each
        // group, and zeros in the last group, whose claim holds for any
        // randomizer.
        let zero = Element::zero(dr);
        let mut ky = revdot::randomized::<_, FP>(
            ky_values::<C::Profile, _>(&ky),
            zero.clone(),
            inner_error.randomizer_c.clone(),
            zero,
        );

        // Verify each group's layer 1 reduction. For each group, fold the
        // inner error terms with the corresponding k(y) values and enforce the
        // result matches the collapsed value witnessed in outer error.
        for (i, error_terms) in inner_error.error_terms.iter().enumerate() {
            let ky = FixedVec::from_fn(|_| ky.next().unwrap());

            fold_products
                .fold_inner::<FP>(dr, error_terms, &ky)?
                .enforce_equal(dr, &outer_error.collapsed[i])?;
        }

        // The second folding layer uses its own challenge.
        let mu_prime = match &derived {
            Some(derived) => derived.mu_prime.clone(),
            None => unified_output.mu_prime.read(dr, allocator)?,
        };

        // Compute the final folded revdot claim c via layer 2 reduction.
        // The collapsed values checked above are this layer's k(y) inputs.
        {
            let fold_products = revdot::ClaimFolder::new(&mu_prime);
            let computed_c = fold_products.fold_outer::<FP>(
                dr,
                &outer_error.error_terms,
                &outer_error.collapsed,
            )?;

            // Retrieve the witnessed c from the unified instance and mark it
            // as covered by this circuit.
            let witnessed_c = unified_output.c.receive(dr, allocator)?;

            // Enforce witnessed_c == computed_c, except in the base case: the
            // internal bootstrap step, the only step declaring `Dummy`
            // inputs. There the prover may witness any c, which is what lets it
            // fuse two synthesized proofs that do not verify; the resulting
            // proof attests nothing in return.
            is_base_case.not(dr).conditional_enforce_equal(
                dr,
                allocator,
                &witnessed_c,
                &computed_c,
            )?;
        }

        // Bind the walked child commitments to the child's instance. The
        // challenge-stage commitment includes the child's lifted pre_beta
        // term. Standard checks it in the child's final challenge binder.
        let generator = C::nested_generators(self.params).g()
            [super::super::stages::eval::generator_index::<C, R>(
                nested::stages::challenges::BETA_INDEX,
            )];
        for (child, bound) in [
            (&preamble.left, &binding.left),
            (&preamble.right, &binding.right),
        ] {
            // Same order as nested::RxIndex::BRIDGES. These are the points
            // the child's hash circuit absorbed before its challenges and
            // the bridge hash that it exposes.
            let absorbed: [_; nested::RxIndex::BRIDGES.len()] = [
                &child.unified.bridge_preamble_commitment,
                &child.unified.bridge_hash_commitment,
                &child.unified.bridge_s_prime_commitment,
                &child.unified.bridge_inner_error_commitment,
                &child.unified.bridge_outer_error_commitment,
                &child.unified.bridge_ab_commitment,
                &child.unified.bridge_query_commitment,
                &child.unified.bridge_f_commitment,
                &child.unified.bridge_eval_commitment,
            ];
            for (walked, absorbed) in bound.bridges.iter().zip(absorbed) {
                walked.enforce_equal(dr, absorbed)?;
            }

            if C::Profile::MERGE_NATIVE_HASHES_COLLAPSE {
                bound
                    .challenges
                    .enforce_equal(dr, &child.unified.nested_challenges_binding)?;
            } else {
                let pre_beta = EndoscalarChallenge::from_element(
                    dr,
                    allocator,
                    child.unified.pre_beta.clone(),
                )?;
                let bits = Endoscalar::extract(pre_beta);
                let generator = Point::constant(dr, generator)?;
                let beta_term = bits.group_scale(dr, &generator)?;
                let expected = NonzeroBank::scope(dr, |dr, bank| {
                    child
                        .unified
                        .nested_challenges_binding
                        .add_incomplete(dr, &beta_term, bank)
                })?;
                bound.challenges.enforce_equal(dr, &expected)?;
            }

            // The child's P_n as walked is the one its own bind_endoscalar
            // pinned to its instance.
            bound
                .p
                .enforce_equal(dr, &child.unified.nested_p_commitment)?;
            bound
                .a
                .enforce_equal(dr, &child.unified.nested_a_commitment)?;
            bound
                .b
                .enforce_equal(dr, &child.unified.nested_b_commitment)?;
            bound
                .registry_xy
                .enforce_equal(dr, &child.unified.nested_registry_xy_commitment)?;
        }

        let (unified, aux) = unified_output.finish_no_suffix(dr, allocator)?;
        let output = hashes::Output {
            unified,
            step_binding: super::super::online::step_binding_wires::<_, C::Profile>(
                &preamble.own.online,
            ),
            output_header: preamble.own.output_header,
            circuit_id: preamble.own.circuit_id,
        };
        Ok((output, Element::zero(dr), aux))
    }
}

/// The native hashes claim extended with collapse on the inner-error chain.
pub struct WithHashes<'params, C: Cycle, R, const HEADER_SIZE: usize, FP: revdot::Parameters> {
    collapse: Circuit<'params, C, R, HEADER_SIZE, FP>,
    log2_circuits: u32,
}

impl<'params, C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, FP: revdot::Parameters>
    WithHashes<'params, C, R, HEADER_SIZE, FP>
{
    /// Creates the merged circuit with the native registry domain size.
    pub fn new(
        params: &'params C::Params,
        log2_circuits: u32,
    ) -> MultiStage<C::CircuitField, R, Self> {
        MultiStage::new(Self {
            collapse: Circuit {
                params,
                _marker: PhantomData,
            },
            log2_circuits,
        })
    }
}

impl<C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, FP: revdot::Parameters>
    MultiStageCircuit<C::CircuitField, R> for WithHashes<'_, C, R, HEADER_SIZE, FP>
{
    type Last = native_inner_error::Stage<C, R, HEADER_SIZE, FP>;
    type Instance<'source> = &'source unified::Instance<C>;
    type Witness<'source> = Witness<'source, C, R, HEADER_SIZE, FP>;
    type Output = Kind![C::CircuitField; WithSuffix<'_, _, hashes::Output<'_, _, C, HEADER_SIZE>>];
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
        let (output, zero, aux) =
            self.collapse
                .synthesize(builder, witness, Some(self.log2_circuits))?;
        Ok(WithAux::new(WithSuffix::new(output, zero), aux))
    }
}
