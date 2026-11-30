//! Native curve circuits for recursive verification.
//!
//! Besides the circuits that verify the native fold and batch, the native
//! side walks the nested batch's commitments: the endoscaling steps of
//! [`circuits::endoscaling_step`] fold the [`NUM_ENDOSCALING_POINTS`]
//! nested-curve points of [`stages::points`] into $P_n$ by Horner's rule
//! under $\beta$'s endoscalar, which [`circuits::bind_endoscalar`] ties to
//! `pre_beta`. The points are committed in stages the transcript absorbs
//! before the challenges the nested openings are at (see
//! [`stages::points`]). This mirrors the nested side's walk over the native
//! batch.
//!
//! [`circuits::bind_endoscalar`] emits the bit and curve contracts the steps
//! share, and pins the walk's endpoint and this step's persistent points to
//! the unified instance. [`circuits::collapse`] holds the children's walked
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
pub const NUM_ENDOSCALING_STEPS: usize = 6;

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

/// The most endoscalings of the native walk's final step that
/// `bind_endoscalar` checks in profile `P`
/// ([`Profile::NATIVE_TAIL_LIMIT`]).
pub(crate) const fn tail_limit<P: Profile>() -> Option<usize> {
    Some(P::NATIVE_TAIL_LIMIT)
}

/// The standard profile's standalone native walk circuits: every step, or
/// every step but the final one when `bind_endoscalar` checks it.
///
/// Pinned like [`NUM_ENDOSCALING_STEPS`], and for the same reason: the
/// nested batch's size depends on it.
pub(crate) const NUM_ENDOSCALING_STEP_CIRCUITS: usize = 6;

const _: () = assert!(
    endoscalar::num_step_circuits(
        ENDOSCALINGS_PER_STEP,
        NUM_ENDOSCALING_POINTS,
        tail_limit::<crate::profile::Standard>(),
    ) == NUM_ENDOSCALING_STEP_CIRCUITS,
    "NUM_ENDOSCALING_STEP_CIRCUITS is not the walk circuits over the nested batch; re-pin it"
);

/// Length type for the standalone native walk circuits of profile `P`.
pub struct NumStepCircuits<P: Profile>(PhantomData<P>);

impl<P: Profile> NumStepCircuits<P> {
    /// The count, evaluated once per profile.
    pub const LEN: usize = Shape::of::<P>().native_step_circuits;
}

impl<P: Profile> Len for NumStepCircuits<P> {
    fn len() -> usize {
        Self::LEN
    }
}

/// Whether `bind_endoscalar` checks the native walk's final step in profile
/// `P`: whether that step is not a circuit of its own.
pub(crate) fn tail_in_binder<P: Profile>() -> bool {
    NumStepCircuits::<P>::len() < NumSteps::<P>::len()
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

/// The native rx polynomials that are not endoscaling steps: the hash,
/// collapse and compute-v circuits', the binders', bind-endoscalar's and
/// the eleven stages'.
///
/// The application's rx and its stage's are not among them: a step folds
/// its own application claim and opens both polynomials itself, so a proof
/// does not carry them to its parent.
pub const NUM_FIXED_RX: usize = num_fixed_rx::<crate::profile::Standard>();

const FIXED_RX_WITHOUT_BINDERS: usize = 15;

/// The count of fixed native polynomials for this profile: without the
/// points preamble stage's when the binding stage holds its points.
pub(crate) const fn num_fixed_rx<P: Profile>() -> usize {
    FIXED_RX_WITHOUT_BINDERS + num_binders::<P>() - P::MERGE_NATIVE_HASHES_COLLAPSE as usize
        + num_points_preamble::<P>()
        + 3 * num_points_rounds::<P>()
        - 4
}

/// The polynomials of each of the three points stages committed between
/// the challenges (`registry_wx`, `ab` and `f`) in profile `P`: one, or
/// none when digests bind their points
/// ([`Profile::NATIVE_POINTS_DIGESTED`]).
pub(crate) const fn num_points_rounds<P: Profile>() -> usize {
    !P::NATIVE_POINTS_DIGESTED as usize
}

/// Length type for the polynomial of one of the points stages committed
/// between the challenges, present only when no digest binds its points.
pub struct NumPointsRounds<P: Profile>(PhantomData<P>);

impl<P: Profile> Len for NumPointsRounds<P> {
    fn len() -> usize {
        num_points_rounds::<P>()
    }
}

/// Length type that is one when digests bind the step's own nested
/// commitments ([`Profile::NATIVE_POINTS_DIGESTED`]) and zero otherwise:
/// the complement of [`NumPointsRounds`].
pub struct NumPointsDigested<P: Profile>(PhantomData<P>);

impl<P: Profile> Len for NumPointsDigested<P> {
    fn len() -> usize {
        1 - num_points_rounds::<P>()
    }
}

/// The points preamble stage's polynomials in profile `P`: one, or none
/// when the binding stage holds its points
/// ([`Profile::NATIVE_POINTS_PREAMBLE_IN_BINDING`]).
pub(crate) const fn num_points_preamble<P: Profile>() -> usize {
    !P::NATIVE_POINTS_PREAMBLE_IN_BINDING as usize
}

/// Length type for the points preamble stage's polynomial, present only
/// when the binding stage does not hold its points.
pub struct NumPointsPreamble<P: Profile>(PhantomData<P>);

impl<P: Profile> Len for NumPointsPreamble<P> {
    fn len() -> usize {
        num_points_preamble::<P>()
    }
}

/// Standalone binders in the standard profile.
pub const NUM_BINDERS: usize = num_binders::<crate::profile::Standard>();

/// Standalone native challenge binders.
pub(crate) const fn num_binders<P: Profile>() -> usize {
    circuits::bind_challenges::NUM_CHALLENGE_GROUPS - (P::NATIVE_COMPUTE_V_CHALLENGES != 0) as usize
}

/// The default fixed native polynomial count for a profile with two
/// standalone challenge binders.
pub(crate) const DEFAULT_FIXED_RX: usize =
    FIXED_RX_WITHOUT_BINDERS + circuits::bind_challenges::NUM_CHALLENGE_GROUPS;

/// The length of a profile's standalone binder list.
pub struct NumBinders<P: Profile>(PhantomData<P>);
impl<P: Profile> Len for NumBinders<P> {
    fn len() -> usize {
        num_binders::<P>()
    }
}

/// The native internal circuits that are not endoscaling steps: the rx
/// polynomials' circuits and stages, the four final stage masks, and the
/// application stage's mask and final mask.
pub const NUM_FIXED_INTERNAL: usize = num_fixed_internal::<crate::profile::Standard>();

const fn num_fixed_internal<P: Profile>() -> usize {
    num_fixed_rx::<P>() + 6 - P::MERGE_NATIVE_HASHES_COLLAPSE as usize
}

/// The standalone collapse trace, present only when hashes and collapse are separate.
pub struct NumCollapse<P: Profile>(PhantomData<P>);

impl<P: Profile> Len for NumCollapse<P> {
    fn len() -> usize {
        usize::from(!P::MERGE_NATIVE_HASHES_COLLAPSE)
    }
}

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
    let circuits = 4 + num_binders::<P>() - P::MERGE_NATIVE_HASHES_COLLAPSE as usize
        + NumStepCircuits::<P>::len()
        + extension.circuits;
    let masks = 13 - P::MERGE_NATIVE_HASHES_COLLAPSE as usize
        + num_points_preamble::<P>()
        + 3 * num_points_rounds::<P>()
        + extension.masks;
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
    pub mod bind_challenges;
    pub mod bind_endoscalar;
    pub mod collapse;
    pub mod compute_v;
    pub mod endoscaling_step;
    pub mod hashes;
}

pub mod claims;
pub mod digest;
pub mod online;
pub mod pcs;
pub mod unified;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InternalCircuitIndex {
    // Native circuits
    HashesCircuit,
    CollapseCircuit,
    ComputeVCircuit,
    /// Nested challenge binding circuit at the given index (see
    /// [`bind_challenges`](circuits::bind_challenges)).
    BindChallengesCircuit(u32),
    /// The walk stage binding circuit (see
    /// [`bind_endoscalar`](circuits::bind_endoscalar)).
    BindEndoscalarCircuit,
    /// A native endoscaling step (see
    /// [`endoscaling_step`](circuits::endoscaling_step)).
    EndoscalingStep(u32),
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
        push(&mut slots, &mut c, Self::HashesCircuit);
        if !<crate::profile::Standard as Profile>::MERGE_NATIVE_HASHES_COLLAPSE {
            push(&mut slots, &mut c, Self::CollapseCircuit);
        }
        push(&mut slots, &mut c, Self::ComputeVCircuit);
        {
            let mut k = 0;
            while k < NUM_BINDERS {
                push(&mut slots, &mut c, Self::BindChallengesCircuit(k as u32));
                k += 1;
            }
        }
        push(&mut slots, &mut c, Self::BindEndoscalarCircuit);
        {
            let mut step = 0;
            while step < NUM_ENDOSCALING_STEP_CIRCUITS {
                push(&mut slots, &mut c, Self::EndoscalingStep(step as u32));
                step += 1;
            }
        }
        push(&mut slots, &mut c, Self::PreambleStage);
        push(&mut slots, &mut c, Self::InnerErrorStage);
        push(&mut slots, &mut c, Self::OuterErrorStage);
        push(&mut slots, &mut c, Self::QueryStage);
        push(&mut slots, &mut c, Self::EvalStage);
        push(&mut slots, &mut c, Self::PointsBindingStage);
        if num_points_preamble::<crate::profile::Standard>() == 1 {
            push(&mut slots, &mut c, Self::PointsPreambleStage);
        }
        if num_points_rounds::<crate::profile::Standard>() == 1 {
            push(&mut slots, &mut c, Self::PointsRegistryWxStage);
            push(&mut slots, &mut c, Self::PointsAbStage);
            push(&mut slots, &mut c, Self::PointsFStage);
        }
        push(&mut slots, &mut c, Self::PointsWalkStage);
        push(&mut slots, &mut c, Self::InnerErrorFinalStaged);
        if !<crate::profile::Standard as Profile>::MERGE_NATIVE_HASHES_COLLAPSE {
            push(&mut slots, &mut c, Self::OuterErrorFinalStaged);
        }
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
        num_fixed_internal::<P>()
            + NumStepCircuits::<P>::len()
            + crate::profile::native_extension::<P>().internal()
    }

    /// All variants in canonical iteration order, for profile `P`:
    /// [`ALL`](Self::ALL) with the profile's binder and walk counts,
    /// its extension circuits after the walk and its masks last.
    /// The index tests compare this order with [`Self::circuit_index`].
    pub fn all<P: Profile>() -> Vec<Self> {
        let extension = crate::profile::native_extension::<P>();
        let all = Self::all_with(
            P::MERGE_NATIVE_HASHES_COLLAPSE,
            num_points_preamble::<P>() == 1,
            num_points_rounds::<P>() == 1,
            num_binders::<P>(),
            NumStepCircuits::<P>::len(),
            extension.circuits.len(),
            extension.masks(),
        );
        assert_eq!(all.len(), Self::num::<P>());
        all
    }

    /// [`ALL`](Self::ALL) with `binders` standalone binders, `num_steps` walk
    /// steps, `circuits` extension circuits after the walk and `masks` extension
    /// masks after the fuse's masks; with the points preamble stage's mask
    /// when `points_preamble` is set, and the masks of the three points
    /// stages committed between the challenges when `points_rounds` is.
    pub(crate) fn all_with(
        merged: bool,
        points_preamble: bool,
        points_rounds: bool,
        binders: usize,
        num_steps: usize,
        circuits: usize,
        masks: usize,
    ) -> Vec<Self> {
        let mut all = Vec::with_capacity(
            FIXED_RX_WITHOUT_BINDERS + binders + 6 + num_steps + circuits + masks,
        );
        for &id in &Self::ALL {
            match id {
                Self::HashesCircuit => {
                    all.push(id);
                    if !merged {
                        all.push(Self::CollapseCircuit);
                    }
                }
                Self::InnerErrorFinalStaged => {
                    all.push(id);
                    if !merged {
                        all.push(Self::OuterErrorFinalStaged);
                    }
                }
                Self::CollapseCircuit | Self::OuterErrorFinalStaged => {}
                Self::PointsBindingStage => {
                    all.push(id);
                    if points_preamble {
                        all.push(Self::PointsPreambleStage);
                    }
                    if points_rounds {
                        all.extend([
                            Self::PointsRegistryWxStage,
                            Self::PointsAbStage,
                            Self::PointsFStage,
                        ]);
                    }
                }
                Self::PointsPreambleStage
                | Self::PointsRegistryWxStage
                | Self::PointsAbStage
                | Self::PointsFStage => {}
                Self::BindChallengesCircuit(0) => {
                    all.extend((0..binders as u32).map(Self::BindChallengesCircuit));
                }
                Self::BindChallengesCircuit(_) => {}
                Self::EndoscalingStep(0) => {
                    all.extend((0..num_steps as u32).map(Self::EndoscalingStep));
                    all.extend((0..circuits as u32).map(Self::ExtensionCircuit));
                }
                Self::EndoscalingStep(_) => {}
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
        let merged = P::MERGE_NATIVE_HASHES_COLLAPSE as usize;
        let endoscaling = 4 + num_binders::<P>() - merged;
        let mask = endoscaling + steps + extension.circuits;
        // The masks after the points preamble stage's sit one earlier in a
        // profile that has no such stage.
        let preamble = num_points_preamble::<P>();
        let rounds = num_points_rounds::<P>();
        let after = mask + preamble - 1;
        // The masks after the three points stages committed between the
        // challenges sit three earlier in a profile that has none of them.
        let later = after + 3 * rounds - 3;
        let pos = match self {
            HashesCircuit => 0,
            CollapseCircuit => {
                assert_eq!(merged, 0);
                1
            }
            ComputeVCircuit => 2 - merged,
            BindChallengesCircuit(i) => 3 - merged + super::checked_index(i, num_binders::<P>()),
            BindEndoscalarCircuit => endoscaling - 1,
            EndoscalingStep(i) => endoscaling + super::checked_index(i, steps),
            ExtensionCircuit(i) => {
                endoscaling + steps + super::checked_index(i, extension.circuits)
            }
            PreambleStage => mask,
            InnerErrorStage => mask + 1,
            OuterErrorStage => mask + 2,
            QueryStage => mask + 3,
            EvalStage => mask + 4,
            PointsBindingStage => mask + 5,
            PointsPreambleStage => {
                assert_eq!(preamble, 1);
                mask + 6
            }
            PointsRegistryWxStage => {
                assert_eq!(rounds, 1);
                after + 7
            }
            PointsAbStage => {
                assert_eq!(rounds, 1);
                after + 8
            }
            PointsFStage => {
                assert_eq!(rounds, 1);
                after + 9
            }
            PointsWalkStage => later + 10,
            InnerErrorFinalStaged => later + 11,
            OuterErrorFinalStaged => {
                assert_eq!(merged, 0);
                later + 12
            }
            EvalFinalStaged => later + 13 - merged,
            PointsWalkFinalStaged => later + 14 - merged,
            ApplicationStage => later + 15 - merged,
            ApplicationFinalStaged => later + 16 - merged,
            ExtensionMask(i) => later + 17 - merged + super::checked_index(i, extension.masks),
        };
        CircuitIndex::new(pos)
    }

    /// Whether `self` is registered as a mask, a stage mask or a final
    /// mask, rather than as a circuit.
    #[cfg(test)]
    pub fn is_mask(self) -> bool {
        use InternalCircuitIndex::*;
        match self {
            HashesCircuit
            | CollapseCircuit
            | ComputeVCircuit
            | BindChallengesCircuit(_)
            | BindEndoscalarCircuit
            | EndoscalingStep(_)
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
    pub collapse_circuit: FixedVec<T, NumCollapse<P>>,
    pub compute_v_circuit: T,
    pub bind_challenges_circuits: FixedVec<T, NumBinders<P>>,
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
    pub points_preamble_stage: FixedVec<T, NumPointsPreamble<P>>,
    pub points_registry_wx_stage: FixedVec<T, NumPointsRounds<P>>,
    pub points_ab_stage: FixedVec<T, NumPointsRounds<P>>,
    pub points_f_stage: FixedVec<T, NumPointsRounds<P>>,
    pub points_walk_stage: T,
    pub inner_error_final_staged: T,
    pub outer_error_final_staged: FixedVec<T, NumCollapse<P>>,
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
            HashesCircuit => &self.hashes_circuit,
            CollapseCircuit => &self.collapse_circuit[0],
            ComputeVCircuit => &self.compute_v_circuit,
            BindChallengesCircuit(k) => &self.bind_challenges_circuits[k as usize],
            BindEndoscalarCircuit => &self.bind_endoscalar_circuit,
            EndoscalingStep(step) => &self.endoscaling_step_circuits[step as usize],
            ExtensionCircuit(k) => &self.extension_circuits[k as usize],
            PreambleStage => &self.preamble_stage,
            InnerErrorStage => &self.inner_error_stage,
            OuterErrorStage => &self.outer_error_stage,
            QueryStage => &self.query_stage,
            EvalStage => &self.eval_stage,
            PointsBindingStage => &self.points_binding_stage,
            PointsPreambleStage => &self.points_preamble_stage[0],
            PointsRegistryWxStage => &self.points_registry_wx_stage[0],
            PointsAbStage => &self.points_ab_stage[0],
            PointsFStage => &self.points_f_stage[0],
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
            hashes_circuit: f(HashesCircuit)?,
            collapse_circuit: try_fixed_vec(|_| f(CollapseCircuit))?,
            compute_v_circuit: f(ComputeVCircuit)?,
            bind_challenges_circuits: try_fixed_vec(|k| f(BindChallengesCircuit(k as u32)))?,
            bind_endoscalar_circuit: f(BindEndoscalarCircuit)?,
            endoscaling_step_circuits: try_fixed_vec(|step| f(EndoscalingStep(step as u32)))?,
            extension_circuits: try_fixed_vec(|k| f(ExtensionCircuit(k as u32)))?,
            preamble_stage: f(PreambleStage)?,
            inner_error_stage: f(InnerErrorStage)?,
            outer_error_stage: f(OuterErrorStage)?,
            query_stage: f(QueryStage)?,
            eval_stage: f(EvalStage)?,
            points_binding_stage: f(PointsBindingStage)?,
            points_preamble_stage: try_fixed_vec(|_| f(PointsPreambleStage))?,
            points_registry_wx_stage: try_fixed_vec(|_| f(PointsRegistryWxStage))?,
            points_ab_stage: try_fixed_vec(|_| f(PointsAbStage))?,
            points_f_stage: try_fixed_vec(|_| f(PointsFStage))?,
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
    Hashes,
    Collapse,
    ComputeV,
    /// A nested challenge binding circuit's rx polynomial.
    BindChallenges(u32),
    /// The endoscalar binding circuit's rx polynomial.
    BindEndoscalar,
    /// A native endoscaling step's rx polynomial.
    EndoscalingStep(u32),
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
    /// This order matches the evaluation order in `poly_queries` (compute_v.rs)
    /// and `_08_f.rs`, and drives the `Write` impl for `RxValues`. This is the
    /// standard profile's list; [`all`](Self::all) resizes its walk and adds
    /// the extension for any other.
    pub const ALL: [Self; Self::NUM] = super::const_fns::unwrap_all(Self::all_slots());

    const fn all_slots() -> [Option<Self>; Self::NUM] {
        use super::const_fns::push;

        let mut slots = [None; Self::NUM];
        let mut c = 0;
        push(&mut slots, &mut c, Self::Hashes);
        if !<crate::profile::Standard as Profile>::MERGE_NATIVE_HASHES_COLLAPSE {
            push(&mut slots, &mut c, Self::Collapse);
        }
        push(&mut slots, &mut c, Self::ComputeV);
        {
            let mut k = 0;
            while k < NUM_BINDERS {
                push(&mut slots, &mut c, Self::BindChallenges(k as u32));
                k += 1;
            }
        }
        push(&mut slots, &mut c, Self::BindEndoscalar);
        {
            let mut step = 0;
            while step < NUM_ENDOSCALING_STEP_CIRCUITS {
                push(&mut slots, &mut c, Self::EndoscalingStep(step as u32));
                step += 1;
            }
        }
        push(&mut slots, &mut c, Self::Preamble);
        push(&mut slots, &mut c, Self::InnerError);
        push(&mut slots, &mut c, Self::OuterError);
        push(&mut slots, &mut c, Self::Query);
        push(&mut slots, &mut c, Self::Eval);
        push(&mut slots, &mut c, Self::PointsBinding);
        if num_points_preamble::<crate::profile::Standard>() == 1 {
            push(&mut slots, &mut c, Self::PointsPreamble);
        }
        if num_points_rounds::<crate::profile::Standard>() == 1 {
            push(&mut slots, &mut c, Self::PointsRegistryWx);
            push(&mut slots, &mut c, Self::PointsAb);
            push(&mut slots, &mut c, Self::PointsF);
        }
        push(&mut slots, &mut c, Self::PointsWalk);
        assert!(c == Self::NUM);
        slots
    }

    /// The number of rx polynomial components in profile `P`.
    pub fn num<P: Profile>() -> usize {
        Shape::of::<P>().native_rx
    }

    /// All variants in canonical order, for profile `P`: [`ALL`](Self::ALL)
    /// with the profile's binder and walk counts, then the profile's
    /// extension circuits' and stages' polynomials.
    /// The index tests compare this order with [`Self::position`].
    pub fn all<P: Profile>() -> Vec<Self> {
        let extension = crate::profile::native_extension::<P>();
        let all = Self::all_with(
            P::MERGE_NATIVE_HASHES_COLLAPSE,
            num_points_preamble::<P>() == 1,
            num_points_rounds::<P>() == 1,
            num_binders::<P>(),
            NumStepCircuits::<P>::len(),
            extension.circuits.len(),
            extension.stages,
        );
        assert_eq!(all.len(), Self::num::<P>());
        all
    }

    /// [`ALL`](Self::ALL) with `binders` binders and `num_steps` walk steps, then
    /// `circuits` extension circuits' and `stages` extension stages'
    /// polynomials; with the points preamble stage's when `points_preamble`
    /// is set, and those of the three points stages committed between the
    /// challenges when `points_rounds` is.
    pub(crate) fn all_with(
        merged: bool,
        points_preamble: bool,
        points_rounds: bool,
        binders: usize,
        num_steps: usize,
        circuits: usize,
        stages: usize,
    ) -> Vec<Self> {
        let mut all =
            Vec::with_capacity(FIXED_RX_WITHOUT_BINDERS + binders + num_steps + circuits + stages);
        for &id in &Self::ALL {
            match id {
                Self::Hashes => {
                    all.push(id);
                    if !merged {
                        all.push(Self::Collapse);
                    }
                }
                Self::Collapse => {}
                Self::PointsBinding => {
                    all.push(id);
                    if points_preamble {
                        all.push(Self::PointsPreamble);
                    }
                    if points_rounds {
                        all.extend([Self::PointsRegistryWx, Self::PointsAb, Self::PointsF]);
                    }
                }
                Self::PointsPreamble | Self::PointsRegistryWx | Self::PointsAb | Self::PointsF => {}
                Self::BindChallenges(0) => {
                    all.extend((0..binders as u32).map(Self::BindChallenges));
                }
                Self::BindChallenges(_) => {}
                Self::EndoscalingStep(0) => {
                    all.extend((0..num_steps as u32).map(Self::EndoscalingStep))
                }
                Self::EndoscalingStep(_) => {}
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
        let merged = P::MERGE_NATIVE_HASHES_COLLAPSE as usize;
        let endoscaling = 4 + num_binders::<P>() - merged;
        let stages = endoscaling + steps;
        let preamble = num_points_preamble::<P>();
        let rounds = num_points_rounds::<P>();
        // The points stages a profile commits beside the binding and walk
        // stages.
        let points = preamble + 3 * rounds;
        match self {
            Hashes => 0,
            Collapse => {
                assert_eq!(merged, 0);
                1
            }
            ComputeV => 2 - merged,
            BindChallenges(i) => 3 - merged + super::checked_index(i, num_binders::<P>()),
            BindEndoscalar => endoscaling - 1,
            EndoscalingStep(i) => endoscaling + super::checked_index(i, steps),
            Preamble => stages,
            InnerError => stages + 1,
            OuterError => stages + 2,
            Query => stages + 3,
            Eval => stages + 4,
            PointsBinding => stages + 5,
            PointsPreamble => {
                assert_eq!(preamble, 1);
                stages + 6
            }
            PointsRegistryWx => {
                assert_eq!(rounds, 1);
                stages + 6 + preamble
            }
            PointsAb => {
                assert_eq!(rounds, 1);
                stages + 7 + preamble
            }
            PointsF => {
                assert_eq!(rounds, 1);
                stages + 8 + preamble
            }
            PointsWalk => stages + 6 + points,
            ExtensionCircuit(i) => {
                stages
                    + 7
                    + points
                    + super::checked_index(
                        i,
                        crate::profile::extension_lengths::<P>(false).circuits,
                    )
            }
            ExtensionStage(i) => {
                stages
                    + 7
                    + points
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
    pub collapse: FixedVec<T, NumCollapse<P>>,
    pub compute_v: T,
    pub bind_challenges: FixedVec<T, NumBinders<P>>,
    pub bind_endoscalar: T,
    /// One per standalone endoscaling step of the profile.
    pub endoscaling_steps: FixedVec<T, NumStepCircuits<P>>,
    pub preamble: T,
    pub inner_error: T,
    pub outer_error: T,
    pub query: T,
    pub eval: T,
    pub points_binding: T,
    pub points_preamble: FixedVec<T, NumPointsPreamble<P>>,
    pub points_registry_wx: FixedVec<T, NumPointsRounds<P>>,
    pub points_ab: FixedVec<T, NumPointsRounds<P>>,
    pub points_f: FixedVec<T, NumPointsRounds<P>>,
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
            Hashes => &self.hashes,
            Collapse => &self.collapse[0],
            ComputeV => &self.compute_v,
            BindChallenges(k) => &self.bind_challenges[k as usize],
            BindEndoscalar => &self.bind_endoscalar,
            EndoscalingStep(step) => &self.endoscaling_steps[step as usize],
            Preamble => &self.preamble,
            InnerError => &self.inner_error,
            OuterError => &self.outer_error,
            Query => &self.query,
            Eval => &self.eval,
            PointsBinding => &self.points_binding,
            PointsPreamble => &self.points_preamble[0],
            PointsRegistryWx => &self.points_registry_wx[0],
            PointsAb => &self.points_ab[0],
            PointsF => &self.points_f[0],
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
            hashes: f(Hashes)?,
            collapse: try_fixed_vec(|_| f(Collapse))?,
            compute_v: f(ComputeV)?,
            bind_challenges: try_fixed_vec(|k| f(BindChallenges(k as u32)))?,
            bind_endoscalar: f(BindEndoscalar)?,
            endoscaling_steps: try_fixed_vec(|step| f(EndoscalingStep(step as u32)))?,
            preamble: f(Preamble)?,
            inner_error: f(InnerError)?,
            outer_error: f(OuterError)?,
            query: f(Query)?,
            eval: f(Eval)?,
            points_binding: f(PointsBinding)?,
            points_preamble: try_fixed_vec(|_| f(PointsPreamble))?,
            points_registry_wx: try_fixed_vec(|_| f(PointsRegistryWx))?,
            points_ab: try_fixed_vec(|_| f(PointsAb))?,
            points_f: try_fixed_vec(|_| f(PointsF))?,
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
                InternalCircuitIndex::EndoscalingStep(step) => Some(
                    circuits::endoscaling_step::Circuit::<C, R>::new(step as usize),
                ),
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
            BindEndoscalarCircuit => pages.circuit(
                registry,
                circuits::bind_endoscalar::Circuit::<C, R>::new(params),
            )?,
            EndoscalingStep(step) => pages.circuit(
                registry,
                circuits::endoscaling_step::Circuit::<C, R>::new(step as usize),
            )?,
            HashesCircuit if C::Profile::MERGE_NATIVE_HASHES_COLLAPSE => pages.circuit(
                registry,
                circuits::collapse::WithHashes::<C, R, HEADER_SIZE, RevdotParameters<C::Profile>>::new(
                    params, log2_circuits,
                ),
            )?,
            HashesCircuit => pages.circuit(
                registry,
                circuits::hashes::Circuit::<C, R, HEADER_SIZE, RevdotParameters<C::Profile>>::new(
                    params,
                    log2_circuits,
                ),
            )?,
            CollapseCircuit => pages.circuit(
                registry,
                circuits::collapse::Circuit::<C, R, HEADER_SIZE, RevdotParameters<C::Profile>>::new(
                    params,
                ),
            )?,
            ComputeVCircuit => pages.circuit(
                registry,
                circuits::compute_v::Circuit::<C, R, HEADER_SIZE>::new(params),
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
