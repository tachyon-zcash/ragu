//! The final step of the native endoscaling walk. It also binds the walk
//! stage's endoscalar bits to `pre_beta` and the persistent polynomial
//! commitments to the unified instance.
//!
//! The endoscaling steps walk the nested batch's commitments with the bits
//! and hoisted bit products the [`WalkStage`] holds. This circuit reads
//! `pre_beta` from the unified instance, extracts the endoscalar from it
//! exactly as `compute_v` does, hoists its products, and enforces the stage's
//! gadget equal to that wire by wire, so that the walk is by the transcript's
//! $\beta$. Like the preceding steps, it checks curve membership of the
//! points it consumes. It also checks the nested online input-stage
//! commitment, which is outside the walk. It covers the
//! [`nested_p_commitment`] slot, enforcing it equal to the walk's last
//! interstitial: a parent walks the cached $P_n$ and holds that copy against
//! this slot in its native `collapse`, which is what makes the nested batch's
//! commitment the walk's result rather than the prover's choice. `pre_beta`
//! itself is `hashes`'s.
//!
//! The same export binds the walked $A_n$, $B_n$ and `registry_xy` to the
//! polynomials retained by the decider and copied by the next parent. The
//! parent's native `collapse` compares its walked copies against these slots.
//!
//! In a profile with a nested online batch
//! ([`NESTED_ONLINE`](crate::profile::Profile::NESTED_ONLINE)), the
//! circuit's instance ends with the commitments of the batch's
//! polynomials, read off the stages the walk takes them from. The
//! parent holds them once, for this claim and for
//! the native binding circuit's
//! ([`Binding::batch`](crate::profile::Binding::batch)), so a point the
//! binding circuit exposes is the one the step committed and its walk
//! folded. Any other profile's instance is the unified instance alone.
//!
//! [`nested_p_commitment`]: unified::Output::nested_p_commitment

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
    Endoscalar, EndoscalarChallenge, GadgetExt as _, HoistedEndoscalar, Point, WithSuffix,
    allocator::Standard,
    consistent::Consistent,
    io::Write,
    vec::{CollectFixed, FixedVec, Len},
};

use super::{
    super::{
        NumStepCircuits,
        stages::points::{
            AbStage, BindingStage, FStage, Inputs, NumInputs, PreambleStage, RegistryWxStage,
            WalkInputs, WalkStage, WalkWitness,
        },
        unified::{self, OutputBuilder},
    },
    endoscaling_step::enforce_step,
};
use crate::profile::{
    Profile, ProfiledCycle,
    online::stages::{Nested, PolynomialsLen},
};

/// The circuit's public output: the unified instance, then the actual
/// nested online walk points.
#[derive(Gadget, Write)]
pub struct Output<'dr, D: Driver<'dr>, C: ProfiledCycle<CircuitField = D::F>> {
    #[ragu(gadget)]
    pub unified: unified::Output<'dr, D, C>,
    #[ragu(gadget)]
    pub online_points: FixedVec<Point<'dr, D, C::NestedCurve>, PolynomialsLen<C::Profile, Nested>>,
}

/// Circuit checking the final walk step and binding its bits and outputs
/// to the unified instance.
pub struct Circuit<C: Cycle, R> {
    _marker: PhantomData<(C, R)>,
}

impl<C: ProfiledCycle, R: Rank> Circuit<C, R> {
    pub fn new() -> MultiStage<C::CircuitField, R, Self> {
        MultiStage::new(Circuit {
            _marker: PhantomData,
        })
    }
}

/// Witness for the binding circuit.
pub struct Witness<'a, C: ProfiledCycle> {
    /// The unified instance, for `pre_beta`.
    pub unified: unified::Instance<C>,
    /// The points stages' values.
    pub inputs: &'a Inputs<C::NestedCurve, C::Profile>,
    /// The walk stage's value.
    pub walk: &'a WalkWitness<C::NestedCurve, C::Profile>,
}

impl<C: ProfiledCycle, R: Rank> MultiStageCircuit<C::CircuitField, R> for Circuit<C, R> {
    type Last = WalkStage<C::NestedCurve, C::Profile>;
    type Instance<'source> = &'source unified::Instance<C>;
    type Witness<'source> = Witness<'source, C>;
    type Output = Kind![C::CircuitField; WithSuffix<'_, _, Output<'_, _, C>>];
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
        // Every step reads these committed coordinates. Standard checks their
        // curve membership here for the whole walk.
        if C::Profile::NATIVE_WALK_CHECKS_IN_BINDER {
            inputs.initial().enforce_consistent(dr)?;
            for i in 0..NumInputs::<C::Profile>::len() {
                inputs.input(i).enforce_consistent(dr)?;
            }
        }
        // The walk's final step, unless it is long enough to be a walk
        // circuit of its own.
        if super::super::tail_in_binder::<C::Profile>() {
            enforce_step(
                dr,
                NumStepCircuits::<C::Profile>::len(),
                &inputs,
                &walk,
                &endoscalar,
            )?;
        }

        let allocator = &mut Standard::new();
        let mut unified_output = OutputBuilder::new(witness.map(|w| w.unified));

        // The walk stage's contracts: its bits are the canonical extraction
        // of `pre_beta` and its products are the products of those bits.
        // Hoisting the extracted endoscalar derives the products, and the
        // conservative equality transfers both to the stage's wires.
        let pre_beta = unified_output.pre_beta.read(dr, allocator)?;
        let pre_beta = EndoscalarChallenge::from_element(dr, pre_beta)?;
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
        // Those fixed before $w$ are in the stage that holds them.
        let online_points = binding
            .online_points
            .iter()
            .chain(preamble.online_points.iter())
            .chain(registry_wx.online_points.iter())
            .chain(ab.online_points.iter())
            .chain(f.online_points.iter())
            .cloned()
            .collect_fixed()?;
        let (output, aux) = unified_output.finish_with(dr, allocator, |unified| Output {
            unified,
            online_points,
        })?;
        Ok(WithAux::new(output, aux))
    }
}
