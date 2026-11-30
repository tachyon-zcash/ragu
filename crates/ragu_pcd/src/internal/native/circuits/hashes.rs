//! Replay of the native Fiat–Shamir transcript.
//!
//! The circuit derives the challenges from $w$ through $\text{pre\_beta}$
//! in transcript order. After deriving $y$, it checks both children's unified
//! $k(y)$ values against the `outer_error` stage. After absorbing the
//! inner-error commitment it squeezes $\mu$ from the same transcript.
//!
//! ### Valid circuit ID
//!
//! The step's own circuit ID in the [`preamble`][super::super::stages::preamble]
//! is enforced to be a valid root of unity in the registry domain (the domain
//! over which circuits are indexed). Other circuits can thus assume this check
//! has been performed. A child's circuit ID is its own step's, checked by that
//! step and bound to this step's preamble through the child's exported
//! instance.
//!
//! ## Staging
//!
//! This circuit is a multi-stage circuit based on the
//! [`outer_error`][super::super::stages::outer_error] stage, which inherits in the
//! following chain:
//! - [`preamble`][super::super::stages::preamble] (unenforced)
//! - [`outer_error`][super::super::stages::outer_error] (unenforced)
//!
//! ## Instance
//!
//! The instance is special for this internal circuit: it contains a
//! concatenation of the unified instance and the step's own output header and
//! circuit ID from the [`preamble`][super::super::stages::preamble] stage. The
//! step folds its own application claim against those wires, so its output
//! header is bound inside the step; the parent, which reads this proof's
//! output header and circuit ID as one of its children's, binds its preamble
//! copies to this instance when it folds this circuit's claim. That is the
//! header-carry check: each edge's header is checked once by the step that
//! produced it and once by the step that consumes it, and this instance
//! bridges the two. The other internal circuits mainly use the unified
//! instance only, to avoid the overhead of witnessing the header in circuits
//! that do not use the preamble stage.
//!
//! [`WithSuffix`] appends the zero suffix that `unified_bridge_ky` uses
//! when evaluating the full output at $y$.

use core::marker::PhantomData;

use ragu_circuits::{
    WithAux,
    polynomials::Rank,
    staging::{MultiStage, MultiStageCircuit, StageBuilder},
};
use ragu_core::{
    Cycle, Result,
    drivers::{Driver, DriverValue},
    gadgets::{Bound, Gadget, Kind},
    maybe::Maybe,
};
use ragu_primitives::{
    Element, GadgetExt, Point, WithSuffix,
    allocator::Standard,
    io::Write,
    vec::{ConstLen, FixedVec},
};

use super::super::{
    online,
    stages::{outer_error as native_outer_error, preamble as native_preamble},
    unified::{self, OutputBuilder},
};
use crate::{
    RAGU_TAG,
    internal::{revdot, transcript::Transcript},
    profile::ProfiledCycle,
};

/// Public output of the transcript circuit.
///
/// This circuit uniquely includes the step's own output header and circuit
/// ID alongside the unified instance. They are needed as instance data so
/// the step that consumes this proof can check its copies of them against
/// the ones this step's application claim was folded with.
///
/// In a profile with a statement circuit the instance ends with the step
/// binding's openings: what the step's parent needs of the step's online
/// openings for that circuit's claim, which the step, folding its own
/// application claim, otherwise keeps to itself (see
/// [`StepBindingLen`](online::StepBindingLen)). They are the preamble's
/// wires, the ones the application claim and `compute_v` take.
///
/// Other internal circuits use only the [`unified::Output`] to avoid the
/// overhead of witnessing headers in circuits that do not require them.
#[derive(Gadget, Write)]
pub struct Output<
    'dr,
    D: Driver<'dr>,
    C: ProfiledCycle<CircuitField = D::F>,
    const HEADER_SIZE: usize,
> {
    /// The unified instance shared across internal circuits.
    #[ragu(gadget)]
    pub unified: unified::Output<'dr, D, C>,
    /// The step's own output header.
    #[ragu(gadget)]
    pub output_header: FixedVec<Element<'dr, D>, ConstLen<HEADER_SIZE>>,
    /// The step's own circuit ID, as its domain point.
    #[ragu(gadget)]
    pub circuit_id: Element<'dr, D>,
    /// The step binding's openings, empty in a profile without a statement
    /// circuit.
    #[ragu(gadget)]
    pub step_binding: FixedVec<Element<'dr, D>, online::StepBindingLen<C::Profile>>,
}

/// Native circuit for Fiat–Shamir challenge derivation.
///
/// The [module-level documentation] describes the operations performed by this
/// circuit.
///
/// [module-level documentation]: self
pub struct Circuit<'params, C: Cycle, R, const HEADER_SIZE: usize, FP: revdot::Parameters> {
    params: &'params C::Params,
    log2_circuits: u32,
    _marker: PhantomData<(R, FP)>,
}

impl<'params, C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, FP: revdot::Parameters>
    Circuit<'params, C, R, HEADER_SIZE, FP>
{
    /// Creates a new multi-stage circuit.
    ///
    /// # Parameters
    ///
    /// - `params`: Curve cycle parameters providing Poseidon configuration.
    /// - `log2_circuits`: Log₂ of the registry domain size (number of circuits).
    ///   Used to verify circuit IDs are valid roots of unity.
    pub fn new(
        params: &'params C::Params,
        log2_circuits: u32,
    ) -> MultiStage<C::CircuitField, R, Self> {
        MultiStage::new(Circuit {
            params,
            log2_circuits,
            _marker: PhantomData,
        })
    }
}

/// Witness data for the transcript circuit.
///
/// Combines the unified instance with stage witnesses needed to perform the
/// Fiat–Shamir derivations and the child instance checks.
pub struct Witness<'a, C: Cycle, R: Rank, const HEADER_SIZE: usize, FP: revdot::Parameters> {
    /// The unified instance containing expected challenge values and
    /// accumulated coverage from prior circuits.
    pub unified: unified::Instance<C>,

    /// Witness for the [`preamble`](super::super::stages::preamble) stage
    /// (unenforced).
    ///
    /// Provides the step's own output header and circuit ID (included in
    /// this circuit's instance, the circuit ID also for the root-of-unity
    /// check).
    pub preamble_witness: &'a native_preamble::Witness<'a, C, R, HEADER_SIZE>,

    /// Witness for the [`outer_error`](super::super::stages::outer_error) stage
    /// (unenforced).
    ///
    /// Provides the children's unified $k(y)$ values.
    pub outer_error_witness: &'a native_outer_error::Witness<C, FP>,
}

impl<C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, FP: revdot::Parameters>
    MultiStageCircuit<C::CircuitField, R> for Circuit<'_, C, R, HEADER_SIZE, FP>
{
    type Last = native_outer_error::Stage<C, R, HEADER_SIZE, FP>;

    type Instance<'source> = &'source unified::Instance<C>;
    type Witness<'source> = Witness<'source, C, R, HEADER_SIZE, FP>;
    type Output = Kind![C::CircuitField; WithSuffix<'_, _, Output<'_, _, C, HEADER_SIZE>>];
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
        let builder = builder
            .skip_stage::<super::super::stages::points::BindingStage<C::NestedCurve, C::Profile>>(
            )?;
        let (preamble, builder) =
            builder.add_stage::<native_preamble::Stage<C, R, HEADER_SIZE>>()?;
        let (outer_error, builder) =
            builder.add_stage::<native_outer_error::Stage<C, R, HEADER_SIZE, FP>>()?;
        let dr = builder.finish();

        let preamble = preamble.unenforced(dr, witness.as_ref().map(|w| w.preamble_witness))?;
        let outer_error =
            outer_error.unenforced(dr, witness.as_ref().map(|w| w.outer_error_witness))?;

        let allocator = &mut Standard::new();
        let mut unified_output = OutputBuilder::new(witness.map(|w| w.unified));
        enforce(
            dr,
            allocator,
            self.params,
            self.log2_circuits,
            &preamble,
            &outer_error,
            &mut unified_output,
            false,
        )?;

        // The step's own output header and circuit ID from the preamble +
        // unified instance. The parent's `unified_bridge_ky` for this proof
        // holds its preamble copies to these wires.
        let (unified, updated) = unified_output.finish_no_suffix(dr, allocator)?;
        let output = Output {
            unified,
            step_binding: online::step_binding_wires::<_, C::Profile>(&preamble.own.online),
            output_header: preamble.own.output_header,
            circuit_id: preamble.own.circuit_id,
        };

        let zero = Element::zero(dr);
        Ok(WithAux::new(WithSuffix::new(output, zero), updated))
    }
}

/// Transcript values consumed by the native collapse checks.
pub(super) struct FoldInputs<'dr, D: Driver<'dr>, C: Cycle<CircuitField = D::F>> {
    pub y: Element<'dr, D>,
    pub w: Element<'dr, D>,
    pub mu: Element<'dr, D>,
    pub mu_prime: Element<'dr, D>,
    pub bridge_hash: Point<'dr, D, C::NestedCurve>,
    pub headers: Option<native_preamble::HeaderEvaluations<'dr, D>>,
}

/// Checks the transcript and child targets on already loaded stages.
#[allow(clippy::too_many_arguments)]
pub(super) fn enforce<'dr, D, C, const HEADER_SIZE: usize, FP>(
    dr: &mut D,
    allocator: &mut Standard<D::Extra>,
    params: &'dr C::Params,
    log2_circuits: u32,
    preamble: &native_preamble::Output<'dr, D, C, HEADER_SIZE>,
    outer_error: &native_outer_error::Output<'dr, D, FP>,
    unified_output: &mut OutputBuilder<'dr, D, Standard<D::Extra>, C>,
    share_headers: bool,
) -> Result<FoldInputs<'dr, D, C>>
where
    D: Driver<'dr, F = C::CircuitField>,
    C: ProfiledCycle,
    FP: revdot::Parameters,
{
    // Verify the step's circuit ID is a valid root of unity in the
    // registry domain.
    preamble
        .own
        .circuit_id
        .enforce_root_of_unity(dr, log2_circuits)?;

    // Create a transcript for all challenge derivations
    let mut transcript = Transcript::new(dr, C::circuit_poseidon(params), RAGU_TAG)?;

    // Derive w by absorbing bridge_preamble_commitment and squeezing
    let w = {
        let bridge_preamble_commitment = unified_output
            .bridge_preamble_commitment
            .receive(dr, allocator)?;
        bridge_preamble_commitment.write(dr, &mut transcript)?;
        transcript.challenge(dr)?
    };
    unified_output.w.provide(w.clone());

    // Expose the bridge-hash commitment without absorbing it into the
    // transcript. The parent binds it to the bridge-hash stage it folds
    // (see native `collapse`), or the terminal verifier binds it at the root.
    let bridge_hash = unified_output
        .bridge_hash_commitment
        .receive(dr, allocator)?;

    // Derive (y, z) by absorbing bridge_s_prime_commitment and squeezing twice
    let (y, z) = {
        let bridge_s_prime_commitment = unified_output
            .bridge_s_prime_commitment
            .receive(dr, allocator)?;
        bridge_s_prime_commitment.write(dr, &mut transcript)?;
        // The digest that fixes the step's own nested commitments of this
        // round, which `bind_endoscalar` computes.
        let digest = unified_output.points_digest_y.read(dr, allocator)?;
        super::super::digest::absorb::<_, _, C::Profile>(dr, &mut transcript, &digest)?;
        let y = transcript.challenge(dr)?;
        let z = transcript.challenge(dr)?;
        (y, z)
    };
    unified_output.y.provide(y.clone());
    unified_output.z.provide(z);

    let headers = if share_headers && HEADER_SIZE > 2 {
        Some(preamble.header_evaluations(dr, &y)?)
    } else {
        None
    };
    for (i, (child, staged)) in [
        (&preamble.left, &outer_error.left),
        (&preamble.right, &outer_error.right),
    ]
    .into_iter()
    .enumerate()
    {
        let header = headers.as_ref().map(|h| (&h.power, &h.children[i]));
        let (unified_ky, unified_bridge_ky) =
            child.unified_ky_values_with_header(dr, &y, header)?;
        unified_ky.enforce_equal(dr, &staged.unified)?;
        unified_bridge_ky.enforce_equal(dr, &staged.unified_bridge)?;
    }

    let bridge_inner_error_commitment = unified_output
        .bridge_inner_error_commitment
        .receive(dr, allocator)?;
    bridge_inner_error_commitment.write(dr, &mut transcript)?;
    let mu = transcript.challenge(dr)?;
    unified_output.mu.provide(mu.clone());

    // Derive the second-layer challenge after the outer-error commitment.
    let bridge_outer_error_commitment = unified_output
        .bridge_outer_error_commitment
        .receive(dr, allocator)?;
    bridge_outer_error_commitment.write(dr, &mut transcript)?;
    let mu_prime = transcript.challenge(dr)?;
    unified_output.mu_prime.provide(mu_prime.clone());

    // Derive x by absorbing bridge_ab_commitment and squeezing
    let x = {
        let bridge_ab_commitment = unified_output.bridge_ab_commitment.receive(dr, allocator)?;
        bridge_ab_commitment.write(dr, &mut transcript)?;
        let digest = unified_output.points_digest_x.read(dr, allocator)?;
        super::super::digest::absorb::<_, _, C::Profile>(dr, &mut transcript, &digest)?;
        transcript.challenge(dr)?
    };
    unified_output.x.provide(x);

    // Derive alpha by absorbing bridge_query_commitment and squeezing
    let alpha = {
        let bridge_query_commitment = unified_output
            .bridge_query_commitment
            .receive(dr, allocator)?;
        bridge_query_commitment.write(dr, &mut transcript)?;
        transcript.challenge(dr)?
    };
    unified_output.alpha.provide(alpha.clone());

    // Derive u by absorbing bridge_f_commitment and squeezing
    let u = {
        let bridge_f_commitment = unified_output.bridge_f_commitment.receive(dr, allocator)?;
        bridge_f_commitment.write(dr, &mut transcript)?;
        let digest = unified_output.points_digest_u.read(dr, allocator)?;
        super::super::digest::absorb::<_, _, C::Profile>(dr, &mut transcript, &digest)?;
        transcript.challenge(dr)?
    };
    unified_output.u.provide(u);

    // Derive pre_beta by absorbing bridge_eval_commitment and squeezing
    let pre_beta = {
        let bridge_eval_commitment = unified_output
            .bridge_eval_commitment
            .receive(dr, allocator)?;
        bridge_eval_commitment.write(dr, &mut transcript)?;
        transcript.challenge(dr)?
    };
    unified_output.pre_beta.provide(pre_beta);

    Ok(FoldInputs {
        y,
        w,
        mu,
        mu_prime,
        bridge_hash,
        headers,
    })
}
