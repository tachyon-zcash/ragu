//! The native Horner walk over nested-curve commitments, ending at $P_n$.
//!
//! Both variants load the same chain unenforced in this order:
//! [`BindingStage`], [`PreambleStage`], [`RegistryWxStage`], [`AbStage`],
//! [`FStage`], and [`WalkStage`]. Point inputs come from the stages that
//! committed them. The scalar and interstitials come from the common walk
//! stage.
//!
//! Each step starts at $F_n$ for step zero or the previous interstitial
//! for a later step. It scales the accumulator by the walk endoscalar and
//! adds the next point for each input in its batch. It equates the result
//! with its own interstitial. The profile fixes the
//! [batch width](crate::profile::Profile::NATIVE_ENDOSCALINGS_PER_STEP), and
//! the last batch consumes the remaining inputs.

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
    Element, Endoscalar, EndoscalarChallenge, GadgetExt, HoistedEndoscalar, NonzeroBank, Point,
    WithSuffix,
    allocator::Standard,
    consistent::Consistent,
    io::Write,
    vec::{CollectFixed, FixedVec, Len},
};
use udon::curve::EndomorphismAffine;

use super::super::{
    NumStepCircuits,
    stages::points::{
        AbStage, BindingStage, FStage, Inputs, NumInputs, PreambleStage, RegistryWxStage, Walk,
        WalkInputs, WalkStage, WalkWitness,
    },
    unified::{self, OutputBuilder},
};
use crate::{
    internal::endoscalar::input_range,
    profile::{
        Profile, ProfiledCycle,
        online::stages::{Nested, PolynomialsLen},
    },
};

/// Checks the recurrence for one nonfinal batch.
///
/// Its index fixes which committed interstitial starts the batch and which
/// interstitial must equal its result. [`Final`] checks the curve membership
/// of the shared point inputs and binds the shared endoscalar to the transcript.
///
/// The public output is the zero suffix. It distinguishes this circuit's
/// instance from an application instance even when an application selects
/// this circuit's registry slot.
#[derive(Clone)]
pub struct Circuit<C: Cycle, R: Rank> {
    step: usize,
    _marker: PhantomData<(C, R)>,
}

impl<C: ProfiledCycle, R: Rank> Circuit<C, R> {
    /// Creates step `step`.
    ///
    /// # Panics
    ///
    /// Panics if `step` is outside the nonfinal batches.
    pub fn new(step: usize) -> MultiStage<C::CircuitField, R, Self> {
        let num_steps = NumStepCircuits::<C::Profile>::len();
        assert!(
            step < num_steps,
            "step {step} exceeds available steps ({num_steps})"
        );
        MultiStage::new(Self {
            step,
            _marker: PhantomData,
        })
    }

    /// The step of the walk this is.
    pub(crate) fn step(&self) -> usize {
        self.step
    }
}

/// Witness for one step: every points stage.
pub struct Witness<'a, C: ProfiledCycle> {
    pub inputs: &'a Inputs<C::NestedCurve, C::Profile>,
    pub walk: &'a WalkWitness<C::NestedCurve, C::Profile>,
}

impl<C: ProfiledCycle, R: Rank> MultiStageCircuit<C::CircuitField, R> for Circuit<C, R> {
    type Last = WalkStage<C::NestedCurve, C::Profile>;
    type Instance<'source> = ();
    type Witness<'source> = Witness<'source, C>;
    type Output = Kind![C::CircuitField; WithSuffix<'_, _, ()>];
    type Aux<'source> = ();

    fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = C::CircuitField>>(
        &self,
        dr: &mut D,
        _: DriverValue<D, ()>,
    ) -> Result<Bound<'dr, D, Self::Output>> {
        Ok(WithSuffix::new((), Element::zero(dr)))
    }

    fn witness<'a, 'dr, 'source: 'dr, D: Driver<'dr, F = C::CircuitField>>(
        &self,
        dr: StageBuilder<'a, 'dr, D, R, (), Self::Last>,
        witness: DriverValue<D, Self::Witness<'source>>,
    ) -> Result<WithAux<Bound<'dr, D, Self::Output>, DriverValue<D, Self::Aux<'source>>>> {
        let (binding, dr) = dr.add_stage::<BindingStage<C::NestedCurve, C::Profile>>()?;
        let (preamble, dr) = dr.add_stage::<PreambleStage<C::NestedCurve, C::Profile>>()?;
        let (registry_wx, dr) = dr.add_stage::<RegistryWxStage<C::NestedCurve, C::Profile>>()?;
        let (ab, dr) = dr.add_stage::<AbStage<C::NestedCurve, C::Profile>>()?;
        let (f, dr) = dr.add_stage::<FStage<C::NestedCurve, C::Profile>>()?;
        let (walk, dr) = dr.add_stage::<WalkStage<C::NestedCurve, C::Profile>>()?;
        let dr = dr.finish();

        let inputs = witness.as_ref().map(|w| w.inputs);
        let binding = binding.unenforced(dr, inputs.as_ref().map(|i| &i.binding))?;
        let preamble = preamble.unenforced(dr, inputs.as_ref().map(|i| &i.preamble))?;
        let registry_wx = registry_wx.unenforced(dr, inputs.as_ref().map(|i| &i.registry_wx))?;
        let ab = ab.unenforced(dr, inputs.as_ref().map(|i| &i.ab))?;
        let f = f.unenforced(dr, inputs.as_ref().map(|i| &i.f))?;
        let walked = walk.unenforced(dr, witness.as_ref().map(|w| w.walk))?;
        let walk = WalkInputs {
            binding: &binding,
            preamble: &preamble,
            registry_wx: &registry_wx,
            ab: &ab,
            f: &f,
        };

        let endoscalar = walked.endoscalar.unpack(dr)?;
        enforce_step(dr, self.step, &walk, &walked, &endoscalar)?;

        Ok(WithAux::new(
            WithSuffix::new((), Element::zero(dr)),
            D::unit(),
        ))
    }
}

/// The circuit's public output: the unified instance, then the actual
/// nested online walk points.
#[derive(Gadget, Write)]
pub struct FinalOutput<'dr, D: Driver<'dr>, C: ProfiledCycle<CircuitField = D::F>> {
    #[ragu(gadget)]
    pub unified: unified::Output<'dr, D, C>,
    #[ragu(gadget)]
    pub online_points: FixedVec<Point<'dr, D, C::NestedCurve>, PolynomialsLen<C::Profile, Nested>>,
}

/// Checks the final batch and binds the walk to the unified instance.
///
/// - Enforces curve membership for the initial point, all walk inputs, and
///   the nested online input-stage commitment when present.
/// - Checks the shared Horner recurrence for the final batch, equating the
///   result with the last interstitial $P_n$.
/// - Equates the walk stage's endoscalar bits and products to the values
///   derived from `pre_beta`, which [`super::transcript`] checks.
/// - Equates the unified instance's `nested_p_commitment` to $P_n$,
///   `nested_a_commitment` and `nested_b_commitment` to the commitments
///   in [`AbStage`], and `nested_registry_xy_commitment` to its copy in
///   [`FStage`]. The parent's [`super::revdot_fold`] checks its copies against
///   these slots.
///
/// With a [nested online batch](crate::profile::Profile::NESTED_ONLINE), the
/// output also exposes the online polynomial commitments from the points
/// stages. The parent uses the same points for this claim and the native
/// binding circuit's [`Binding::batch`](crate::profile::Binding::batch).
pub struct Final<C: Cycle, R> {
    _marker: PhantomData<(C, R)>,
}

impl<C: ProfiledCycle, R: Rank> Final<C, R> {
    /// Creates the walk's final step, with its index derived from the profile.
    pub fn new() -> MultiStage<C::CircuitField, R, Self> {
        MultiStage::new(Self {
            _marker: PhantomData,
        })
    }
}

/// Witness for the final step and its bindings.
pub struct FinalWitness<'a, C: ProfiledCycle> {
    /// The unified instance, for `pre_beta`.
    pub unified: unified::Instance<C>,
    /// The points stages' values.
    pub inputs: &'a Inputs<C::NestedCurve, C::Profile>,
    /// The walk stage's value.
    pub walk: &'a WalkWitness<C::NestedCurve, C::Profile>,
}

impl<C: ProfiledCycle, R: Rank> MultiStageCircuit<C::CircuitField, R> for Final<C, R> {
    type Last = WalkStage<C::NestedCurve, C::Profile>;
    type Instance<'source> = &'source unified::Instance<C>;
    type Witness<'source> = FinalWitness<'source, C>;
    type Output = Kind![C::CircuitField; WithSuffix<'_, _, FinalOutput<'_, _, C>>];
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
        let (binding, builder) = builder.add_stage::<BindingStage<C::NestedCurve, C::Profile>>()?;
        let (preamble, builder) =
            builder.add_stage::<PreambleStage<C::NestedCurve, C::Profile>>()?;
        let (registry_wx, builder) =
            builder.add_stage::<RegistryWxStage<C::NestedCurve, C::Profile>>()?;
        let (ab, builder) = builder.add_stage::<AbStage<C::NestedCurve, C::Profile>>()?;
        let (f, builder) = builder.add_stage::<FStage<C::NestedCurve, C::Profile>>()?;
        let (walk, builder) = builder.add_stage::<WalkStage<C::NestedCurve, C::Profile>>()?;
        let dr = builder.finish();

        let inputs = witness.as_ref().map(|w| w.inputs);
        let binding = binding.unenforced(dr, inputs.as_ref().map(|i| &i.binding))?;
        let preamble = preamble.unenforced(dr, inputs.as_ref().map(|i| &i.preamble))?;
        let registry_wx = registry_wx.unenforced(dr, inputs.as_ref().map(|i| &i.registry_wx))?;
        let ab = ab.unenforced(dr, inputs.as_ref().map(|i| &i.ab))?;
        let f = f.unenforced(dr, inputs.as_ref().map(|i| &i.f))?;
        let walk = walk.unenforced(dr, witness.as_ref().map(|w| w.walk))?;
        let endoscalar = walk.endoscalar.unpack(dr)?;

        binding.online_input.enforce_consistent(dr)?;
        let inputs = WalkInputs {
            binding: &binding,
            preamble: &preamble,
            registry_wx: &registry_wx,
            ab: &ab,
            f: &f,
        };
        // Every step reads these committed coordinates. Check their
        // curve membership here for the whole walk.
        inputs.initial().enforce_consistent(dr)?;
        for i in 0..NumInputs::<C::Profile>::len() {
            inputs.input(i).enforce_consistent(dr)?;
        }
        enforce_step(
            dr,
            NumStepCircuits::<C::Profile>::len(),
            &inputs,
            &walk,
            &endoscalar,
        )?;

        let allocator = &mut Standard::new();
        let mut unified_output = OutputBuilder::new(witness.map(|w| w.unified));

        // The walk stage's contracts: its bits are the canonical extraction
        // of `pre_beta` and its products are the products of those bits.
        // Hoisting the extracted endoscalar derives the products, and the
        // conservative equality transfers both to the stage's wires.
        let pre_beta = unified_output.pre_beta.read(dr, allocator)?;
        let pre_beta = EndoscalarChallenge::from_element(dr, pre_beta.into_inner())?;
        let extracted = HoistedEndoscalar::hoist(dr, Endoscalar::extract(pre_beta))?;
        extracted.enforce_conservative_equal(dr, &endoscalar)?;

        // The walk's last interstitial is P_n: pin it to the instance, where
        // a parent reads it.
        let p = unified_output.nested_p_commitment.receive(dr, allocator)?;
        walk.p().enforce_equal(dr, &p)?;

        let a = unified_output.nested_a_commitment.receive(dr, allocator)?;
        ab.a.enforce_equal(dr, &a)?;
        let b = unified_output.nested_b_commitment.receive(dr, allocator)?;
        ab.b.enforce_equal(dr, &b)?;
        let registry_xy = unified_output
            .nested_registry_xy_commitment
            .receive(dr, allocator)?;
        f.registry_xy.enforce_equal(dr, &registry_xy)?;

        // The nested online commitments, as the walk takes them.
        let online_points = preamble
            .online_points
            .iter()
            .chain(registry_wx.online_points.iter())
            .chain(ab.online_points.iter())
            .chain(f.online_points.iter())
            .cloned()
            .collect_fixed()?;
        let (output, aux) = unified_output.finish_with(dr, allocator, |unified| FinalOutput {
            unified,
            online_points,
        })?;
        Ok(WithAux::new(output, aux))
    }
}

/// Checks one Horner batch and binds its endpoint to the walk stage.
///
/// The nonzero bank checks the denominators of the incomplete additions
/// by constraining their product to be nonzero.
fn enforce_step<'dr, D, C, P>(
    dr: &mut D,
    step: usize,
    inputs: &WalkInputs<'_, 'dr, D, C, P>,
    walk: &Walk<'dr, D, C, P>,
    endoscalar: &HoistedEndoscalar<'dr, D>,
) -> Result<()>
where
    D: Driver<'dr>,
    C: EndomorphismAffine<Base = D::F>,
    P: Profile,
{
    let initial = if let Some(previous) = step.checked_sub(1) {
        &walk.interstitials[previous]
    } else {
        inputs.initial()
    };
    let range = input_range(P::NATIVE_ENDOSCALINGS_PER_STEP, step, NumInputs::<P>::len());
    assert!(!range.is_empty());

    let acc = NonzeroBank::scope(dr, |dr, bank| {
        let mut acc = initial.clone();
        for idx in range {
            let point = inputs.input(idx);
            let scaled = endoscalar.group_scale(dr, &acc)?;
            acc = scaled.add_incomplete(dr, point, bank)?;
        }
        Ok(acc)
    })?;
    acc.enforce_equal(dr, &walk.interstitials[step])
}
