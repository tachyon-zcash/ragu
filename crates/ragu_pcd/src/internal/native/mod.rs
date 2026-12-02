//! Native curve circuits for recursive verification.
//!
//! Besides the circuits that verify the native fold and batch, the native
//! side walks the nested batch's commitments: the endoscaling steps of
//! [`circuits::walk_step`] fold the [`NUM_ENDOSCALING_POINTS`]
//! nested-curve points of [`stages::points`] into $P_n$ by Horner's rule
//! under $\beta$'s endoscalar, which [`circuits::walk_step::Final`] ties to
//! `pre_beta`. The points are committed in stages the transcript absorbs
//! before the challenges the nested openings are at (see
//! [`stages::points`]). This mirrors the nested side's walk over the native
//! batch.
//!
//! [`circuits::walk_step::Final`] emits the bit and curve contracts the steps
//! share, and pins the walk's endpoint and this step's persistent points to
//! the unified instance. [`circuits::revdot_fold`] holds the children's walked
//! points against the children's unified instances.

use alloc::vec::Vec;
use core::marker::PhantomData;

use ragu_circuits::{
    polynomials::Rank,
    registry::{CircuitIndex, RegistryBuilder},
    staging::StageExt,
};
use ragu_core::Result;
use ragu_primitives::vec::{ConstLen, FixedVec, Len};

use crate::{
    internal::{endoscalar, nested, revdot::Parameters},
    profile::{CircuitSlot, MaskSlot, Profile, ProfiledCycle, Shape},
    step,
};

/// The nested-curve points the native endoscaling walks into $P_n$ in the
/// standard profile: the nested batch's commitments, in
/// [`nested::pcs::Batch::evaluated`] order after $f_n$'s.
pub const NUM_ENDOSCALING_POINTS: usize = nested::pcs::NUM_BATCHED_POINTS;

/// Length type for the nested-curve points the native endoscaling walks into
/// $P_n$ in profile `P`: the profile's
/// [`native_points`](Shape::native_points), which the standard profile has as
/// [`NUM_ENDOSCALING_POINTS`].
pub struct NumPoints<P: Profile>(PhantomData<P>);

impl<P: Profile> NumPoints<P> {
    /// The count, evaluated once per profile.
    pub const LEN: usize = Shape::of::<P>().native_points;
}

impl<P: Profile> Len for NumPoints<P> {
    fn len() -> usize {
        Self::LEN
    }
}

/// The endoscalings a native step performs in the standard profile: what
/// fits a step beside the stages it reserves at the wallet rank. A
/// profile sets its own ([`Profile::NATIVE_ENDOSCALINGS_PER_STEP`]).
pub const ENDOSCALINGS_PER_STEP: usize = 9;

/// Length type for the endoscalings a native step performs in profile `P`.
pub struct Endoscalings<P: Profile>(PhantomData<P>);

impl<P: Profile> Len for Endoscalings<P> {
    fn len() -> usize {
        P::NATIVE_ENDOSCALINGS_PER_STEP
    }
}

/// The number of native endoscaling steps: the standard profile's pin.
///
/// Pinned rather than derived: each side's step polynomials are opened by
/// the other side's batch, so the two step counts determine each other's
/// batch sizes, and one of them has to be fixed to break the cycle. The
/// assertion below checks the pin is the fixed point, so a change to either
/// batch that moves it fails to build here. The profile's shape rederives
/// the whole cycle (see [`Shape`]).
pub const NUM_ENDOSCALING_STEPS: usize = 7;

const _: () = assert!(
    endoscalar::num_steps(ENDOSCALINGS_PER_STEP, NUM_ENDOSCALING_POINTS) == NUM_ENDOSCALING_STEPS,
    "NUM_ENDOSCALING_STEPS is not the number of steps over the nested batch; re-pin it"
);

/// Length type for the native endoscaling steps in profile `P`.
///
/// Each side's step polynomials are opened by the other side's batch, so the
/// two step counts determine each other's batch sizes; the profile's
/// [`Shape`] solves that cycle to its fixed point, and this is the walk over
/// the batch that fixed point gives. The standard profile's is
/// [`NUM_ENDOSCALING_STEPS`].
pub type NumSteps<P> = endoscalar::NumStepsLen<NumPoints<P>, Endoscalings<P>>;

/// Number of standalone native walk circuits for a walk of `steps` steps.
/// The final step runs in [`circuits::walk_step::Final`].
pub(crate) const fn num_step_circuits(steps: usize) -> usize {
    steps - 1
}

/// The standard profile's standalone native walk circuits.
pub(crate) const NUM_ENDOSCALING_STEP_CIRCUITS: usize = num_step_circuits(NUM_ENDOSCALING_STEPS);

/// Length type for the standalone native walk circuits of profile `P`.
pub struct NumStepCircuits<P: Profile>(PhantomData<P>);

impl<P: Profile> Len for NumStepCircuits<P> {
    fn len() -> usize {
        num_step_circuits(NumSteps::<P>::len())
    }
}

/// Length type for the circuits of the profile's native extension.
pub struct NumExtensionCircuits<P: Profile>(core::marker::PhantomData<P>);

impl<P: Profile> Len for NumExtensionCircuits<P> {
    fn len() -> usize {
        crate::profile::extension_lengths::<P>(false).circuits
    }
}

/// Length type for the stages of the profile's native extension.
pub struct NumExtensionStages<P: Profile>(core::marker::PhantomData<P>);

impl<P: Profile> Len for NumExtensionStages<P> {
    fn len() -> usize {
        crate::profile::extension_lengths::<P>(false).stages
    }
}

/// Length type for the masks of the profile's native extension.
pub struct NumExtensionMasks<P: Profile>(PhantomData<P>);

impl<P: Profile> Len for NumExtensionMasks<P> {
    fn len() -> usize {
        crate::profile::extension_lengths::<P>(false).masks
    }
}

// Unlike `FixedVec::try_from_fn`, these value containers also propagate errors
// other than `ragu_core::Error`. The index range fixes the length before `f` runs.
fn try_fixed_vec<T, L: Len, E>(
    f: impl FnMut(usize) -> core::result::Result<T, E>,
) -> core::result::Result<FixedVec<T, L>, E> {
    let values = L::range()
        .map(f)
        .collect::<core::result::Result<Vec<_>, _>>()?;
    Ok(FixedVec::new(values).expect("the index range fixes the vector length"))
}

/// The native rx polynomials that are not standalone walk steps: the
/// `transcript`, `revdot_fold` and `batch_eval` circuits', the binder's, the
/// final walk step's and the eleven stages'.
///
/// The application's rx and its stage's are not among them: a step folds
/// its own application claim and opens both polynomials itself, so a proof
/// does not carry them to its parent.
pub const NUM_FIXED_RX: usize = 15 + NUM_BINDERS;

/// The standalone binder completes the partial checked by batch_eval.
pub const NUM_BINDERS: usize = 1;

/// The length of the standalone binder list.
pub type NumBinders = ConstLen<NUM_BINDERS>;

/// The native internal circuits that are not standalone walk steps: the rx
/// polynomials' circuits and stages, the four final stage masks, and the
/// application stage's mask and final mask.
pub const NUM_FIXED_INTERNAL: usize = NUM_FIXED_RX + 6;

/// Length type for the native `revdot_fold` circuit's polynomials: one.
pub type NumCollapse = ConstLen<1>;

/// The minimum groups for the native quotient fold: fourteen groups with
/// seven claims each provide room for 98 claims, and the fifteenth holds the
/// randomizer's half-claim (see
/// [`revdot`](crate::internal::revdot#the-randomizer)). Larger
/// profiles grow the group count.
pub const NUM_FOLD_GROUPS: usize = 15;

/// The nodes of a native fold group: seven claims and the randomizer's.
pub const FOLD_GROUP_SIZE: usize = 8;

/// The native revdot claims of profile `P` the fuse folds: the two
/// children's raw claims, the step's own application claim, each internal
/// circuit's claim per child, and each mask's claim across both.
pub fn num_claims<P: Profile>() -> usize {
    let extension = crate::profile::extension_lengths::<P>(false);
    let circuits = 4 + NUM_BINDERS + NumStepCircuits::<P>::len() + extension.circuits;
    let masks = 17 + extension.masks;
    2 + 1 + 2 * circuits + masks
}

/// Length type for the native fold's groups in profile `P`: the standard
/// profile's [`NUM_FOLD_GROUPS`], or as many groups of [`FOLD_GROUP_SIZE`]
/// as the profile's [`num_claims`] need beside the randomizer's (see
/// [`revdot::num_groups`](crate::internal::revdot::num_groups)),
/// whichever is more.
pub struct NumFoldGroups<P: Profile>(core::marker::PhantomData<P>);

impl<P: Profile> Len for NumFoldGroups<P> {
    fn len() -> usize {
        NUM_FOLD_GROUPS.max(crate::internal::revdot::num_groups(
            num_claims::<P>(),
            FOLD_GROUP_SIZE,
        ))
    }
}

/// Parameters for folding the children's native revdot claims in profile
/// `P`: [`NumFoldGroups`] groups of [`FOLD_GROUP_SIZE`] nodes.
pub struct RevdotParameters<P: Profile>(core::marker::PhantomData<P>);

impl<P: Profile> Clone for RevdotParameters<P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: Profile> Copy for RevdotParameters<P> {}

impl<P: Profile> Default for RevdotParameters<P> {
    fn default() -> Self {
        Self(core::marker::PhantomData)
    }
}

impl<P: Profile> Parameters for RevdotParameters<P> {
    type NumGroups = NumFoldGroups<P>;
    type GroupSize = ConstLen<FOLD_GROUP_SIZE>;
}

pub mod stages {
    pub mod eval;
    pub mod inner_error;
    pub mod outer_error;
    pub mod points;
    pub mod preamble;
    pub mod query;
}

pub mod circuits {
    pub mod batch_eval;
    pub mod bind_challenges;
    pub mod revdot_fold;
    pub mod transcript;
    pub mod walk_step;
}

pub mod claims;
pub mod online;
pub mod pcs;
pub mod unified;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InternalCircuitIndex {
    // Native circuits
    TranscriptCircuit,
    RevdotFoldCircuit,
    BatchEvalCircuit,
    /// Nested challenge binding circuit at the given index (see
    /// [`bind_challenges`](circuits::bind_challenges)).
    BindChallengesCircuit(u32),
    /// The [final native walk step](circuits::walk_step::Final).
    FinalWalkStepCircuit,
    /// A native endoscaling step (see
    /// [`walk_step`](circuits::walk_step)).
    WalkStep(u32),
    /// A circuit of the profile's native extension (see
    /// [`Extension`](crate::profile::Extension)).
    ExtensionCircuit(u32),
    // Native stages
    PreambleStage,
    InnerErrorStage,
    OuterErrorStage,
    QueryStage,
    EvalStage,
    PointsBindingStage,
    PointsPreambleStage,
    PointsRegistryWxStage,
    PointsAbStage,
    PointsFStage,
    PointsWalkStage,
    // Final stage masks
    InnerErrorFinalStaged,
    OuterErrorFinalStaged,
    EvalFinalStaged,
    PointsWalkFinalStaged,
    // Application masks
    /// The mask of the application stage, which every step circuit reserves
    /// after its SYSTEM gate.
    ApplicationStage,
    /// The final mask of the step circuits, whose only stage is the
    /// application stage.
    ApplicationFinalStaged,
    /// A mask of the profile's native extension, a stage mask or a final
    /// mask, in [`Extension::masks`](crate::profile::Extension::masks)
    /// order.
    ExtensionMask(u32),
}

/// Compute the total circuit count and log2 domain size from the number of
/// application-defined steps, in profile `P`.
pub fn total_circuit_counts<P: Profile>(num_application_steps: usize) -> (usize, u32) {
    let total_circuits =
        num_application_steps + step::num_internal_steps::<P>() + InternalCircuitIndex::num::<P>();
    let log2_circuits = total_circuits.next_power_of_two().trailing_zeros();
    (total_circuits, log2_circuits)
}

impl InternalCircuitIndex {
    /// The number of internal circuits registered by [`register_all`],
    /// equal to the number of variants in [`InternalCircuitIndex`].
    pub const NUM: usize = NUM_FIXED_INTERNAL + NUM_ENDOSCALING_STEP_CIRCUITS;

    /// All variants in canonical iteration order.
    ///
    /// This order must match the registry finalization concatenation order
    /// in [`RegistryBuilder::finalize()`](ragu_circuits::registry::RegistryBuilder::finalize)
    /// (circuits before masks), since [`circuit_index()`](Self::circuit_index)
    /// derives indices from position in this array. This is the standard
    /// profile's list; [`all`](Self::all) resizes its walk and adds the
    /// extension for any other.
    pub const ALL: [Self; Self::NUM] = super::const_fns::unwrap_all(Self::all_slots());

    const fn all_slots() -> [Option<Self>; Self::NUM] {
        use super::const_fns::push;

        let mut slots = [None; Self::NUM];
        let mut c = 0;
        push(&mut slots, &mut c, Self::TranscriptCircuit);
        push(&mut slots, &mut c, Self::RevdotFoldCircuit);
        push(&mut slots, &mut c, Self::BatchEvalCircuit);
        {
            let mut k = 0;
            while k < NUM_BINDERS {
                push(&mut slots, &mut c, Self::BindChallengesCircuit(k as u32));
                k += 1;
            }
        }
        push(&mut slots, &mut c, Self::FinalWalkStepCircuit);
        {
            let mut step = 0;
            while step < NUM_ENDOSCALING_STEP_CIRCUITS {
                push(&mut slots, &mut c, Self::WalkStep(step as u32));
                step += 1;
            }
        }
        push(&mut slots, &mut c, Self::PreambleStage);
        push(&mut slots, &mut c, Self::InnerErrorStage);
        push(&mut slots, &mut c, Self::OuterErrorStage);
        push(&mut slots, &mut c, Self::QueryStage);
        push(&mut slots, &mut c, Self::EvalStage);
        push(&mut slots, &mut c, Self::PointsBindingStage);
        push(&mut slots, &mut c, Self::PointsPreambleStage);
        push(&mut slots, &mut c, Self::PointsRegistryWxStage);
        push(&mut slots, &mut c, Self::PointsAbStage);
        push(&mut slots, &mut c, Self::PointsFStage);
        push(&mut slots, &mut c, Self::PointsWalkStage);
        push(&mut slots, &mut c, Self::InnerErrorFinalStaged);
        push(&mut slots, &mut c, Self::OuterErrorFinalStaged);
        push(&mut slots, &mut c, Self::EvalFinalStaged);
        push(&mut slots, &mut c, Self::PointsWalkFinalStaged);
        push(&mut slots, &mut c, Self::ApplicationStage);
        push(&mut slots, &mut c, Self::ApplicationFinalStaged);
        assert!(c == Self::NUM);
        slots
    }

    /// The number of internal circuits registered by [`register_all`] in
    /// profile `P`, equal to the length of [`all`](Self::all).
    pub fn num<P: Profile>() -> usize {
        NUM_FIXED_INTERNAL
            + NumStepCircuits::<P>::len()
            + crate::profile::native_extension::<P>().internal()
    }

    /// All variants in canonical iteration order, for profile `P`:
    /// [`ALL`](Self::ALL) with the profile's walk count,
    /// its extension circuits after the walk and its masks last.
    /// The index tests compare this order with [`Self::circuit_index`].
    pub fn all<P: Profile>() -> Vec<Self> {
        let extension = crate::profile::native_extension::<P>();
        let all = Self::all_with(
            NumStepCircuits::<P>::len(),
            extension.circuits.len(),
            extension.masks(),
        );
        assert_eq!(all.len(), Self::num::<P>());
        all
    }

    /// [`ALL`](Self::ALL) with `num_steps` walk steps, `circuits` extension circuits after the walk and `masks` extension
    /// masks after the fuse's masks.
    pub(crate) fn all_with(num_steps: usize, circuits: usize, masks: usize) -> Vec<Self> {
        let mut all = Vec::with_capacity(NUM_FIXED_INTERNAL + num_steps + circuits + masks);
        for &id in &Self::ALL {
            match id {
                Self::WalkStep(0) => {
                    all.extend((0..num_steps as u32).map(Self::WalkStep));
                    all.extend((0..circuits as u32).map(Self::ExtensionCircuit));
                }
                Self::WalkStep(_) => {}
                id => all.push(id),
            }
        }
        all.extend((0..masks as u32).map(Self::ExtensionMask));
        all
    }

    /// The registry index of `self` in profile `P`.
    pub fn circuit_index<P: Profile>(self) -> CircuitIndex {
        use InternalCircuitIndex::*;
        let steps = NumStepCircuits::<P>::len();
        let extension = crate::profile::extension_lengths::<P>(false);
        let endoscaling = 4 + NUM_BINDERS;
        let mask = endoscaling + steps + extension.circuits;
        let pos = match self {
            TranscriptCircuit => 0,
            RevdotFoldCircuit => 1,
            BatchEvalCircuit => 2,
            BindChallengesCircuit(i) => 3 + super::checked_index(i, NUM_BINDERS),
            FinalWalkStepCircuit => endoscaling - 1,
            WalkStep(i) => endoscaling + super::checked_index(i, steps),
            ExtensionCircuit(i) => {
                endoscaling + steps + super::checked_index(i, extension.circuits)
            }
            PreambleStage => mask,
            InnerErrorStage => mask + 1,
            OuterErrorStage => mask + 2,
            QueryStage => mask + 3,
            EvalStage => mask + 4,
            PointsBindingStage => mask + 5,
            PointsPreambleStage => mask + 6,
            PointsRegistryWxStage => mask + 7,
            PointsAbStage => mask + 8,
            PointsFStage => mask + 9,
            PointsWalkStage => mask + 10,
            InnerErrorFinalStaged => mask + 11,
            OuterErrorFinalStaged => mask + 12,
            EvalFinalStaged => mask + 13,
            PointsWalkFinalStaged => mask + 14,
            ApplicationStage => mask + 15,
            ApplicationFinalStaged => mask + 16,
            ExtensionMask(i) => mask + 17 + super::checked_index(i, extension.masks),
        };
        CircuitIndex::new(pos)
    }

    /// Whether `self` is registered as a mask, a stage mask or a final
    /// mask, rather than as a circuit.
    #[cfg(test)]
    pub fn is_mask(self) -> bool {
        use InternalCircuitIndex::*;
        match self {
            TranscriptCircuit
            | RevdotFoldCircuit
            | BatchEvalCircuit
            | BindChallengesCircuit(_)
            | FinalWalkStepCircuit
            | WalkStep(_)
            | ExtensionCircuit(_) => false,
            PreambleStage
            | InnerErrorStage
            | OuterErrorStage
            | QueryStage
            | EvalStage
            | PointsBindingStage
            | PointsPreambleStage
            | PointsRegistryWxStage
            | PointsAbStage
            | PointsFStage
            | PointsWalkStage
            | InnerErrorFinalStaged
            | OuterErrorFinalStaged
            | EvalFinalStaged
            | PointsWalkFinalStaged
            | ApplicationStage
            | ApplicationFinalStaged
            | ExtensionMask(_) => true,
        }
    }
}

/// Per-internal-circuit storage indexed by [`InternalCircuitIndex`].
///
/// Each field corresponds 1:1 to a variant of [`InternalCircuitIndex`].
/// Use [`get`](Self::get) to look up by variant, and
/// [`from_fn`](Self::from_fn) / [`try_from_fn`](Self::try_from_fn) to
/// construct from a closure.
#[derive(Clone)]
pub struct InternalCircuitValues<T, P: Profile> {
    pub hashes_circuit: T,
    pub collapse_circuit: FixedVec<T, NumCollapse>,
    pub compute_v_circuit: T,
    pub bind_challenges_circuits: FixedVec<T, NumBinders>,
    pub bind_endoscalar_circuit: T,
    /// One per standalone endoscaling step of the profile.
    pub endoscaling_step_circuits: FixedVec<T, NumStepCircuits<P>>,
    /// One per circuit of the profile's native extension.
    pub extension_circuits: FixedVec<T, NumExtensionCircuits<P>>,
    pub preamble_stage: T,
    pub inner_error_stage: T,
    pub outer_error_stage: T,
    pub query_stage: T,
    pub eval_stage: T,
    pub points_binding_stage: T,
    pub points_preamble_stage: T,
    pub points_registry_wx_stage: T,
    pub points_ab_stage: T,
    pub points_f_stage: T,
    pub points_walk_stage: T,
    pub inner_error_final_staged: T,
    pub outer_error_final_staged: FixedVec<T, NumCollapse>,
    pub eval_final_staged: T,
    pub points_walk_final_staged: T,
    pub application_stage: T,
    pub application_final_staged: T,
    /// One per mask of the profile's native extension.
    pub extension_masks: FixedVec<T, NumExtensionMasks<P>>,
}

impl<T, P: Profile> InternalCircuitValues<T, P> {
    /// Every value with its index, in [`all`](InternalCircuitIndex::all)
    /// order.
    pub fn iter(&self) -> impl Iterator<Item = (InternalCircuitIndex, &T)> {
        InternalCircuitIndex::all::<P>()
            .into_iter()
            .map(move |id| (id, self.get(id)))
    }

    /// Maps every value, in [`all`](InternalCircuitIndex::all) order.
    pub fn try_map<U, E>(
        &self,
        mut f: impl FnMut(InternalCircuitIndex, &T) -> core::result::Result<U, E>,
    ) -> core::result::Result<InternalCircuitValues<U, P>, E> {
        InternalCircuitValues::try_from_fn(|id| f(id, self.get(id)))
    }

    /// Look up the value for the given internal circuit index.
    pub fn get(&self, id: InternalCircuitIndex) -> &T {
        use InternalCircuitIndex::*;
        match id {
            TranscriptCircuit => &self.hashes_circuit,
            RevdotFoldCircuit => &self.collapse_circuit[0],
            BatchEvalCircuit => &self.compute_v_circuit,
            BindChallengesCircuit(k) => &self.bind_challenges_circuits[k as usize],
            FinalWalkStepCircuit => &self.bind_endoscalar_circuit,
            WalkStep(step) => &self.endoscaling_step_circuits[step as usize],
            ExtensionCircuit(k) => &self.extension_circuits[k as usize],
            PreambleStage => &self.preamble_stage,
            InnerErrorStage => &self.inner_error_stage,
            OuterErrorStage => &self.outer_error_stage,
            QueryStage => &self.query_stage,
            EvalStage => &self.eval_stage,
            PointsBindingStage => &self.points_binding_stage,
            PointsPreambleStage => &self.points_preamble_stage,
            PointsRegistryWxStage => &self.points_registry_wx_stage,
            PointsAbStage => &self.points_ab_stage,
            PointsFStage => &self.points_f_stage,
            PointsWalkStage => &self.points_walk_stage,
            InnerErrorFinalStaged => &self.inner_error_final_staged,
            OuterErrorFinalStaged => &self.outer_error_final_staged[0],
            EvalFinalStaged => &self.eval_final_staged,
            PointsWalkFinalStaged => &self.points_walk_final_staged,
            ApplicationStage => &self.application_stage,
            ApplicationFinalStaged => &self.application_final_staged,
            ExtensionMask(j) => &self.extension_masks[j as usize],
        }
    }

    /// Construct from a closure called once per variant in
    /// [`all`](InternalCircuitIndex::all) order, for profile `P`.
    pub fn from_fn(mut f: impl FnMut(InternalCircuitIndex) -> T) -> Self {
        match Self::try_from_fn(|id| Ok::<_, core::convert::Infallible>(f(id))) {
            Ok(v) => v,
            Err(e) => match e {},
        }
    }

    /// Fallible construction from a closure called once per variant.
    ///
    /// The closure is called in [`all`](InternalCircuitIndex::all) order, for
    /// profile `P`.
    pub fn try_from_fn<E>(
        mut f: impl FnMut(InternalCircuitIndex) -> core::result::Result<T, E>,
    ) -> core::result::Result<Self, E> {
        use InternalCircuitIndex::*;
        Ok(InternalCircuitValues {
            hashes_circuit: f(TranscriptCircuit)?,
            collapse_circuit: try_fixed_vec(|_| f(RevdotFoldCircuit))?,
            compute_v_circuit: f(BatchEvalCircuit)?,
            bind_challenges_circuits: try_fixed_vec(|k| f(BindChallengesCircuit(k as u32)))?,
            bind_endoscalar_circuit: f(FinalWalkStepCircuit)?,
            endoscaling_step_circuits: try_fixed_vec(|step| f(WalkStep(step as u32)))?,
            extension_circuits: try_fixed_vec(|k| f(ExtensionCircuit(k as u32)))?,
            preamble_stage: f(PreambleStage)?,
            inner_error_stage: f(InnerErrorStage)?,
            outer_error_stage: f(OuterErrorStage)?,
            query_stage: f(QueryStage)?,
            eval_stage: f(EvalStage)?,
            points_binding_stage: f(PointsBindingStage)?,
            points_preamble_stage: f(PointsPreambleStage)?,
            points_registry_wx_stage: f(PointsRegistryWxStage)?,
            points_ab_stage: f(PointsAbStage)?,
            points_f_stage: f(PointsFStage)?,
            points_walk_stage: f(PointsWalkStage)?,
            inner_error_final_staged: f(InnerErrorFinalStaged)?,
            outer_error_final_staged: try_fixed_vec(|_| f(OuterErrorFinalStaged))?,
            eval_final_staged: f(EvalFinalStaged)?,
            points_walk_final_staged: f(PointsWalkFinalStaged)?,
            application_stage: f(ApplicationStage)?,
            application_final_staged: f(ApplicationFinalStaged)?,
            extension_masks: try_fixed_vec(|j| f(ExtensionMask(j as u32)))?,
        })
    }
}

/// Enum identifying which rx polynomial component to index within [`RxValues`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxIndex {
    // Circuits
    Transcript,
    RevdotFold,
    BatchEval,
    /// A nested challenge binding circuit's rx polynomial.
    BindChallenges(u32),
    /// The final walk step's rx polynomial.
    FinalWalkStep,
    /// A standalone native walk step's rx polynomial.
    WalkStep(u32),
    /// The rx polynomial of a circuit of the profile's native extension.
    ExtensionCircuit(u32),
    // Stages
    Preamble,
    InnerError,
    OuterError,
    Query,
    Eval,
    /// The points stage holding the children's commitments that must match
    /// their native unified instances (see [`stages::points`]).
    PointsBinding,
    /// The points stage holding the rest of the children's commitments and
    /// the commitments of the step's nested online polynomials fixed
    /// before $w$.
    PointsPreamble,
    /// The points stage holding the nested `registry_wx` commitments.
    PointsRegistryWx,
    /// The points stage holding the nested `registry_wy` commitment, $A_n$
    /// and $B_n$.
    PointsAb,
    /// The points stage holding the nested `registry_xy` commitment and
    /// $F_n$.
    PointsF,
    /// The walk's stage: the endoscalar's bits and the interstitials.
    PointsWalk,
    /// The rx polynomial of a stage of the profile's native extension.
    ExtensionStage(u32),
}

impl RxIndex {
    /// The number of rx polynomial components.
    pub const NUM: usize = NUM_FIXED_RX + NUM_ENDOSCALING_STEP_CIRCUITS;

    /// All variants in canonical order.
    ///
    /// This order matches the evaluation order in `poly_queries` (batch_eval.rs)
    /// and `_08_f.rs`, and drives the `Write` impl for `RxValues`. This is the
    /// standard profile's list; [`all`](Self::all) resizes its walk and adds
    /// the extension for any other.
    pub const ALL: [Self; Self::NUM] = super::const_fns::unwrap_all(Self::all_slots());

    const fn all_slots() -> [Option<Self>; Self::NUM] {
        use super::const_fns::push;

        let mut slots = [None; Self::NUM];
        let mut c = 0;
        push(&mut slots, &mut c, Self::Transcript);
        push(&mut slots, &mut c, Self::RevdotFold);
        push(&mut slots, &mut c, Self::BatchEval);
        {
            let mut k = 0;
            while k < NUM_BINDERS {
                push(&mut slots, &mut c, Self::BindChallenges(k as u32));
                k += 1;
            }
        }
        push(&mut slots, &mut c, Self::FinalWalkStep);
        {
            let mut step = 0;
            while step < NUM_ENDOSCALING_STEP_CIRCUITS {
                push(&mut slots, &mut c, Self::WalkStep(step as u32));
                step += 1;
            }
        }
        push(&mut slots, &mut c, Self::Preamble);
        push(&mut slots, &mut c, Self::InnerError);
        push(&mut slots, &mut c, Self::OuterError);
        push(&mut slots, &mut c, Self::Query);
        push(&mut slots, &mut c, Self::Eval);
        push(&mut slots, &mut c, Self::PointsBinding);
        push(&mut slots, &mut c, Self::PointsPreamble);
        push(&mut slots, &mut c, Self::PointsRegistryWx);
        push(&mut slots, &mut c, Self::PointsAb);
        push(&mut slots, &mut c, Self::PointsF);
        push(&mut slots, &mut c, Self::PointsWalk);
        assert!(c == Self::NUM);
        slots
    }

    /// The number of rx polynomial components in profile `P`.
    pub fn num<P: Profile>() -> usize {
        Shape::of::<P>().native_rx
    }

    /// All variants in canonical order, for profile `P`: [`ALL`](Self::ALL)
    /// with the profile's walk count, then the profile's
    /// extension circuits' and stages' polynomials.
    /// The index tests compare this order with [`Self::position`].
    pub fn all<P: Profile>() -> Vec<Self> {
        let extension = crate::profile::native_extension::<P>();
        let all = Self::all_with(
            NumStepCircuits::<P>::len(),
            extension.circuits.len(),
            extension.stages,
        );
        assert_eq!(all.len(), Self::num::<P>());
        all
    }

    /// [`ALL`](Self::ALL) with `num_steps` walk steps, then
    /// `circuits` extension circuits' and `stages` extension stages'
    /// polynomials.
    pub(crate) fn all_with(num_steps: usize, circuits: usize, stages: usize) -> Vec<Self> {
        let mut all = Vec::with_capacity(NUM_FIXED_RX + num_steps + circuits + stages);
        for &id in &Self::ALL {
            match id {
                Self::WalkStep(0) => all.extend((0..num_steps as u32).map(Self::WalkStep)),
                Self::WalkStep(_) => {}
                id => all.push(id),
            }
        }
        all.extend((0..circuits as u32).map(Self::ExtensionCircuit));
        all.extend((0..stages as u32).map(Self::ExtensionStage));
        all
    }
}

impl RxIndex {
    /// The position of `self` in [`all`](Self::all), for profile `P`.
    pub fn position<P: Profile>(self) -> usize {
        use RxIndex::*;
        let steps = NumStepCircuits::<P>::len();
        let endoscaling = 4 + NUM_BINDERS;
        let stages = endoscaling + steps;
        match self {
            Transcript => 0,
            RevdotFold => 1,
            BatchEval => 2,
            BindChallenges(i) => 3 + super::checked_index(i, NUM_BINDERS),
            FinalWalkStep => endoscaling - 1,
            WalkStep(i) => endoscaling + super::checked_index(i, steps),
            Preamble => stages,
            InnerError => stages + 1,
            OuterError => stages + 2,
            Query => stages + 3,
            Eval => stages + 4,
            PointsBinding => stages + 5,
            PointsPreamble => stages + 6,
            PointsRegistryWx => stages + 7,
            PointsAb => stages + 8,
            PointsF => stages + 9,
            PointsWalk => stages + 10,
            ExtensionCircuit(i) => {
                stages
                    + 11
                    + super::checked_index(
                        i,
                        crate::profile::extension_lengths::<P>(false).circuits,
                    )
            }
            ExtensionStage(i) => {
                stages
                    + 11
                    + crate::profile::extension_lengths::<P>(false).circuits
                    + super::checked_index(i, crate::profile::extension_lengths::<P>(false).stages)
            }
        }
    }
}

/// Per-rx-component storage indexed by [`RxIndex`].
///
/// Each field corresponds 1:1 to a variant of [`RxIndex`].
/// Use [`get`](Self::get) to look up by variant, and
/// [`try_from_fn`](Self::try_from_fn) to construct from a closure.
#[derive(Clone)]
pub struct RxValues<T, P: Profile> {
    pub hashes: T,
    pub collapse: FixedVec<T, NumCollapse>,
    pub compute_v: T,
    pub bind_challenges: FixedVec<T, NumBinders>,
    pub bind_endoscalar: T,
    /// One per standalone endoscaling step of the profile.
    pub endoscaling_steps: FixedVec<T, NumStepCircuits<P>>,
    pub preamble: T,
    pub inner_error: T,
    pub outer_error: T,
    pub query: T,
    pub eval: T,
    pub points_binding: T,
    pub points_preamble: T,
    pub points_registry_wx: T,
    pub points_ab: T,
    pub points_f: T,
    pub points_walk: T,
    /// One per circuit of the profile's native extension.
    pub extension_circuits: FixedVec<T, NumExtensionCircuits<P>>,
    /// One per stage of the profile's native extension.
    pub extension_stages: FixedVec<T, NumExtensionStages<P>>,
}

impl<T, P: Profile> RxValues<T, P> {
    /// Every value with its index, in [`all`](RxIndex::all) order.
    pub fn iter(&self) -> impl Iterator<Item = (RxIndex, &T)> {
        RxIndex::all::<P>()
            .into_iter()
            .map(move |id| (id, self.get(id)))
    }

    /// Maps every value, in [`all`](RxIndex::all) order.
    pub fn try_map<U, E>(
        &self,
        mut f: impl FnMut(RxIndex, &T) -> core::result::Result<U, E>,
    ) -> core::result::Result<RxValues<U, P>, E> {
        RxValues::try_from_fn(|id| f(id, self.get(id)))
    }

    /// Look up the value for the given rx index.
    pub fn get(&self, id: RxIndex) -> &T {
        use RxIndex::*;
        match id {
            Transcript => &self.hashes,
            RevdotFold => &self.collapse[0],
            BatchEval => &self.compute_v,
            BindChallenges(k) => &self.bind_challenges[k as usize],
            FinalWalkStep => &self.bind_endoscalar,
            WalkStep(step) => &self.endoscaling_steps[step as usize],
            Preamble => &self.preamble,
            InnerError => &self.inner_error,
            OuterError => &self.outer_error,
            Query => &self.query,
            Eval => &self.eval,
            PointsBinding => &self.points_binding,
            PointsPreamble => &self.points_preamble,
            PointsRegistryWx => &self.points_registry_wx,
            PointsAb => &self.points_ab,
            PointsF => &self.points_f,
            PointsWalk => &self.points_walk,
            ExtensionCircuit(k) => &self.extension_circuits[k as usize],
            ExtensionStage(k) => &self.extension_stages[k as usize],
        }
    }

    /// Construct from a closure called once per variant in
    /// [`all`](RxIndex::all) order, for profile `P`.
    pub fn from_fn(mut f: impl FnMut(RxIndex) -> T) -> Self {
        match Self::try_from_fn(|id| Ok::<_, core::convert::Infallible>(f(id))) {
            Ok(v) => v,
            Err(e) => match e {},
        }
    }

    /// Fallible construction from a closure called once per variant.
    ///
    /// The closure is called in [`all`](RxIndex::all) order, for profile `P`.
    pub fn try_from_fn<E>(
        mut f: impl FnMut(RxIndex) -> core::result::Result<T, E>,
    ) -> core::result::Result<Self, E> {
        use RxIndex::*;
        Ok(RxValues {
            hashes: f(Transcript)?,
            collapse: try_fixed_vec(|_| f(RevdotFold))?,
            compute_v: f(BatchEval)?,
            bind_challenges: try_fixed_vec(|k| f(BindChallenges(k as u32)))?,
            bind_endoscalar: f(FinalWalkStep)?,
            endoscaling_steps: try_fixed_vec(|step| f(WalkStep(step as u32)))?,
            preamble: f(Preamble)?,
            inner_error: f(InnerError)?,
            outer_error: f(OuterError)?,
            query: f(Query)?,
            eval: f(Eval)?,
            points_binding: f(PointsBinding)?,
            points_preamble: f(PointsPreamble)?,
            points_registry_wx: f(PointsRegistryWx)?,
            points_ab: f(PointsAb)?,
            points_f: f(PointsF)?,
            points_walk: f(PointsWalk)?,
            extension_circuits: try_fixed_vec(|k| f(ExtensionCircuit(k as u32)))?,
            extension_stages: try_fixed_vec(|k| f(ExtensionStage(k as u32)))?,
        })
    }
}

/// Identifies a native-field polynomial within a proof — either one of the
/// two AB polynomials (which are not rx polynomials) or one of the rx
/// polynomials addressed by [`RxIndex`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxComponent {
    /// The `a` polynomial from the AB proof (revdot claim).
    AbA,
    /// The `b` polynomial from the AB proof (revdot claim).
    AbB,
    /// An rx polynomial component indexed by [`RxIndex`].
    Rx(RxIndex),
}

/// Registers internal native circuits and masks into the provided registry.
///
/// Does not register internal steps (rerandomize, bootstrap); those are
/// registered by the caller after this function returns.
///
/// `stage_size` is the application stage's size in values, the largest any
/// registered step stages, which fixes the layout of the application masks.
pub fn register_all<'params, C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize>(
    mut registry: RegistryBuilder<'params, C::CircuitField, R>,
    params: &'params C::Params,
    log2_circuits: u32,
    stage_size: usize,
    source_tag: Option<C::CircuitField>,
    source_domain: Option<u32>,
) -> Result<(
    RegistryBuilder<'params, C::CircuitField, R>,
    crate::profile::paging::Plans<C::CircuitField>,
)> {
    C::Profile::check()?;
    let initial_internal_circuits = registry.num_internal_circuits();
    // The application stage follows the SYSTEM gate in every step circuit.
    let stage_gates = ragu_circuits::staging::stage_gates(stage_size);

    let extension = crate::profile::native_extension::<C::Profile>();
    let mut extension_circuits = alloc::vec::Vec::with_capacity(extension.circuits.len());
    let mut extension_masks = alloc::vec::Vec::with_capacity(extension.masks());
    // Every circuit goes through the registrar, which registers it whole
    // or, for a profile that pages it, its last page here and its other
    // pages and their masks in the extension's slots.
    use crate::profile::paging;
    type Revdot<C> = RevdotParameters<<C as ProfiledCycle>::Profile>;
    let mut pages = paging::Registrar::new::<C::Profile>(false);
    // The profile's extension circuits in pages are cut and held to their
    // unpaged circuits here, once, and each page registered at its slot.
    pages.declare(C::Profile::native_extension_pages::<C::Base, R, HEADER_SIZE>(params)?)?;
    // The walk's steps are each a circuit of its own to page: they are
    // cut together here, and found cut where they are registered.
    pages.warm(
        InternalCircuitIndex::all::<C::Profile>()
            .into_iter()
            .filter_map(|id| match id {
                InternalCircuitIndex::WalkStep(step) => {
                    Some(circuits::walk_step::Circuit::<C, R>::new(step as usize))
                }
                _ => None,
            })
            .collect(),
    );
    for id in InternalCircuitIndex::all::<C::Profile>() {
        use InternalCircuitIndex::*;
        registry = match id {
            ExtensionCircuit(k) => {
                use crate::profile::online::stages::{self as extension, Native};
                let (registry, registration) = if pages.is_page(k) {
                    pages.page(registry, k)?
                } else {
                    let slot = CircuitSlot::new(registry);
                    if Some(k) == extension::helper::<C::Profile, Native>() {
                        extension::register_circuit::<_, R, C::Profile, Native>(
                            slot,
                            source_tag,
                            source_domain,
                        )?
                    } else {
                        C::Profile::register_native_circuit::<C::Base, R, HEADER_SIZE>(
                            k as usize, slot, params,
                        )?
                    }
                    .into_parts()
                };
                extension_circuits.push(registration);
                registry
            }
            ExtensionMask(j) => {
                use crate::profile::online::stages::{self as extension, Native};
                let (registry, registration) = match pages.mask(registry, j as usize)? {
                    paging::Slotted::Paged(registry, registration) => (registry, registration),
                    paging::Slotted::Other(registry, index) => {
                        let slot = MaskSlot::new(registry);
                        match extension::mask::<C::Profile, Native>(index)? {
                            extension::Mask::Online(mask) => {
                                mask.register::<_, R, C::Profile, Native>(slot)?
                            }
                            extension::Mask::User(index) => {
                                C::Profile::register_native_mask::<C::Base, R, HEADER_SIZE>(
                                    index, slot, params,
                                )?
                            }
                        }
                        .into_parts()
                    }
                };
                extension_masks.push(registration);
                registry
            }
            PreambleStage => {
                registry.register_mask(stages::preamble::Stage::<C, R, HEADER_SIZE>::stage_mask()?)
            }
            ApplicationStage => {
                registry.register_mask(ragu_circuits::staging::stage_mask(1, stage_gates)?)
            }
            ApplicationFinalStaged => {
                registry.register_mask(ragu_circuits::staging::final_mask(1 + stage_gates)?)
            }
            InnerErrorStage => registry.register_mask(stages::inner_error::Stage::<
                C,
                R,
                HEADER_SIZE,
                RevdotParameters<C::Profile>,
            >::stage_mask()?),
            OuterErrorStage => registry.register_mask(stages::outer_error::Stage::<
                C,
                R,
                HEADER_SIZE,
                RevdotParameters<C::Profile>,
            >::stage_mask()?),
            QueryStage => {
                registry.register_mask(stages::query::Stage::<C, R, HEADER_SIZE>::stage_mask()?)
            }
            EvalStage => {
                registry.register_mask(stages::eval::Stage::<C, R, HEADER_SIZE>::stage_mask()?)
            }
            InnerErrorFinalStaged => registry.register_mask(stages::inner_error::Stage::<
                C,
                R,
                HEADER_SIZE,
                RevdotParameters<C::Profile>,
            >::final_mask()?),
            OuterErrorFinalStaged => registry.register_mask(stages::outer_error::Stage::<
                C,
                R,
                HEADER_SIZE,
                RevdotParameters<C::Profile>,
            >::final_mask()?),
            EvalFinalStaged => {
                registry.register_mask(stages::eval::Stage::<C, R, HEADER_SIZE>::final_mask()?)
            }
            PointsBindingStage => registry.register_mask(<stages::points::BindingStage<
                C::NestedCurve,
                C::Profile,
            > as StageExt<C::CircuitField, R>>::stage_mask(
            )?),
            PointsPreambleStage => registry.register_mask(<stages::points::PreambleStage<
                C::NestedCurve,
                C::Profile,
            > as StageExt<C::CircuitField, R>>::stage_mask(
            )?),
            PointsRegistryWxStage => registry.register_mask(<stages::points::RegistryWxStage<
                C::NestedCurve,
                C::Profile,
            > as StageExt<C::CircuitField, R>>::stage_mask(
            )?),
            PointsAbStage => registry.register_mask(<stages::points::AbStage<
                C::NestedCurve,
                C::Profile,
            > as StageExt<C::CircuitField, R>>::stage_mask(
            )?),
            PointsFStage => registry.register_mask(<stages::points::FStage<
                C::NestedCurve,
                C::Profile,
            > as StageExt<C::CircuitField, R>>::stage_mask(
            )?),
            PointsWalkStage => registry.register_mask(<stages::points::WalkStage<
                C::NestedCurve,
                C::Profile,
            > as StageExt<C::CircuitField, R>>::stage_mask(
            )?),
            PointsWalkFinalStaged => registry.register_mask(<stages::points::WalkStage<
                C::NestedCurve,
                C::Profile,
            > as StageExt<C::CircuitField, R>>::final_mask(
            )?),
            FinalWalkStepCircuit => {
                pages.circuit(registry, circuits::walk_step::Final::<C, R>::new())?
            }
            WalkStep(step) => pages.circuit(
                registry,
                circuits::walk_step::Circuit::<C, R>::new(step as usize),
            )?,
            TranscriptCircuit => pages.circuit(
                registry,
                circuits::transcript::Circuit::<C, R, HEADER_SIZE, Revdot<C>>::new(
                    params,
                    log2_circuits,
                ),
            )?,
            RevdotFoldCircuit => pages.circuit(
                registry,
                circuits::revdot_fold::Circuit::<C, R, HEADER_SIZE, Revdot<C>>::new(params),
            )?,
            BatchEvalCircuit => pages.circuit(
                registry,
                circuits::batch_eval::Circuit::<C, R, HEADER_SIZE>::new(params),
            )?,
            BindChallengesCircuit(k) => {
                crate::with_binder!(k, C, R, HEADER_SIZE, params, |circuit| {
                    pages.circuit(registry, circuit)?
                })
            }
        };
    }
    extension.check_registered("native", &extension_circuits, &extension_masks)?;

    assert_eq!(
        registry.num_internal_circuits(),
        initial_internal_circuits + InternalCircuitIndex::num::<C::Profile>(),
        "internal circuit count mismatch"
    );

    Ok((registry, pages.finish()?))
}

#[cfg(test)]
mod index_positions {
    use super::*;
    use crate::profile::Standard;

    fn check<P: Profile>() {
        let all = InternalCircuitIndex::all::<P>();
        let circuits = all.iter().filter(|id| !id.is_mask()).count();
        assert_eq!(
            num_claims::<P>(),
            2 + 1 + 2 * circuits + all.len() - circuits
        );
        for (expected, id) in InternalCircuitIndex::all::<P>().into_iter().enumerate() {
            assert_eq!(usize::from(id.circuit_index::<P>()), expected, "{id:?}");
        }
        for (expected, id) in RxIndex::all::<P>().into_iter().enumerate() {
            assert_eq!(id.position::<P>(), expected, "{id:?}");
        }
    }

    #[test]
    fn arithmetic_positions_match_canonical_lists() {
        check::<Standard>();
        check::<crate::profile::testing::Wider>();
        check::<crate::profile::Aggregator<4>>();
    }
}
