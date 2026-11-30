//! The native points stages: the nested-curve commitments the nested batch
//! folds into $P_n$, split by the challenge each must be fixed before, and
//! the walk's endoscalar and interstitials.
//!
//! The nested side keeps its points in one stage committed after $\beta$ and
//! binds that stage to the transcript-absorbed bridge stages in its collapse
//! circuit. Here the points *are* the transcript-bound stages: each input
//! stage is committed at the point of the fuse where its points exist, its
//! host-curve commitment rides in the bridge stage absorbed next, and the
//! endoscaling steps read the points where they were committed. So the
//! nested batch's commitments are fixed before the challenges the nested
//! openings are at, exactly as the native batch's are:
//!
//! - [`BindingStage`] holds the children's bridge and challenge-stage
//!   commitments, $A_n$, $B_n$, `registry_xy`, $P_n$ and the nested
//!   extension stages, fixed before $w$ and carried by the `preamble`
//!   bridge.
//! - [`PreambleStage`] holds the rest of the children's nested commitments,
//!   fixed before $w$ and carried by the `preamble` bridge. A profile can
//!   hold these in [`BindingStage`] instead
//!   ([`Profile::NATIVE_POINTS_PREAMBLE_IN_BINDING`]): both are fixed
//!   before $w$, so one commitment then serves, and the preamble stage is
//!   empty.
//! - [`RegistryWxStage`] holds $m_n(w_n, x_{i,n}, Y)$, fixed before $y$ and
//!   carried by the `s_prime` bridge.
//! - [`AbStage`] holds $m_n(w_n, X, y_n)$, $A_n$ and $B_n$, fixed before $x$
//!   and carried by the `ab` bridge.
//! - [`FStage`] holds $m_n(W, x_n, y_n)$ and $F_n$, fixed before $u$ and
//!   carried by the `f` bridge.
//!
//! Every point is fixed before the random point it is opened at: the
//! `registry_wy` restriction is opened at $x_n$, and the `registry_xy`
//! restriction is pinned to the registry by the parent's opening at its own
//! $w$, so neither needs a stage of its own before the batching challenge.
//!
//! The last four stages also hold the commitments of the profile's nested
//! online batch ([`Profile::NESTED_ONLINE`]), each in the stage of its
//! [`Phase`]: the polynomials fixed before $w$ in [`PreambleStage`], before
//! $y$ in [`RegistryWxStage`], before $x$ in [`AbStage`] and before $\alpha$
//! in [`FStage`]. A polynomial of the batch is so committed before the
//! challenge its phase names, which a profile that opens it at that
//! challenge relies on.
//!
//! [`BindingStage`] is the root of the whole native stage tree, so the
//! circuits on the preamble chain reserve it too: that is what lets
//! [`collapse`](super::super::circuits::collapse) hold the points it
//! walks against what the children exported through their unified
//! instances: their bridge commitments, completed challenge bindings and
//! persistent polynomial commitments; and what lets
//! [`collapse`](super::super::circuits::collapse) take the
//! children's nested extension stage commitments, which it holds the
//! children's binding circuits to through their claims' $k(y)$ (see
//! [`Binding`](crate::profile::Binding)). [`WalkStage`], committed after
//! $\beta$, holds the endoscalar's
//! bits and the walk's interstitials and closes the steps' chain; its last
//! interstitial is this step's $P_n$, which
//! [`bind_endoscalar`](super::super::circuits::bind_endoscalar) pins to the
//! step's own [`nested_p_commitment`] slot. That circuit also exports the
//! $A_n$, $B_n$ and `registry_xy` points for the next parent and the decider.
//! In Standard the final circuit checks curve membership for all inputs.
//! Other profiles can check membership in each walk circuit. The final
//! circuit also checks the nested online input-stage commitment.
//!
//! [`nested_p_commitment`]: super::super::unified::Output::nested_p_commitment

use alloc::vec::Vec;
use core::marker::PhantomData;

use ragu_circuits::{polynomials::Rank, staging};
use ragu_core::{
    Result,
    drivers::{Driver, DriverValue},
    gadgets::{Bound, Gadget, Kind},
    maybe::Maybe,
};
use ragu_primitives::{
    ENDOSCALAR_BITS, ENDOSCALAR_DIGITS, ENDOSCALAR_PRODUCTS, PackedEndoscalar, Point, Uendo,
    consistent::Consistent,
    vec::{ConstLen, FixedVec, Len},
};
use udon::curve::EndomorphismAffine as Affine;

pub use super::super::NumSteps;
use super::super::{NumPoints, NumPointsDigested, NumPointsRounds};
use crate::{
    internal::{
        Side,
        endoscalar::{InputsLen, PointsWitness},
        nested::{self, pcs::NUM_CURRENT_POINTS},
    },
    profile::{
        Profile,
        online::{
            Phase,
            stages::{Nested, PhaseLen, PolynomialsLen, Present, phase_points},
        },
    },
};

/// Length type for the walk's inputs, the initial point aside.
pub type NumInputs<P> = InputsLen<NumPoints<P>>;

/// The number of points a child contributes to the walk in profile `P`:
/// every nested rx commitment, then $a_n$, $b_n$, `registry_xy` and $P_n$.
pub fn num_child_points<P: Profile>() -> usize {
    nested::pcs::num_child_points(nested::RxIndex::num::<P>())
}

/// Length type for a child's bridge commitments, in transcript order.
pub type BridgesLen = ConstLen<{ nested::RxIndex::BRIDGES.len() }>;

/// The points of [`BindingStage`] per child in profile `P`: its bridge and
/// challenge commitments and its four persistent polynomial commitments,
/// tied to its unified instance, and its nested extension stages, tied to
/// its binding circuit.
pub fn num_child_bindings<P: Profile>() -> usize {
    nested::RxIndex::BRIDGES.len() + 5 + nested::NumExtensionStages::<P>::len()
}

/// The child points of [`PreambleStage`] in profile `P`: each child's points in
/// walk order, except the ones [`BindingStage`] holds.
pub fn num_children_points<P: Profile>() -> usize {
    2 * (num_child_points::<P>() - num_child_bindings::<P>())
}

/// Length type for the child points in [`PreambleStage`].
pub struct ChildrenLen<P: Profile>(PhantomData<P>);

impl<P: Profile> Len for ChildrenLen<P> {
    fn len() -> usize {
        num_children_points::<P>()
    }
}

/// Length `L` in a profile whose [`PreambleStage`] holds its own points,
/// and zero in one whose [`BindingStage`] holds them
/// ([`Profile::NATIVE_POINTS_PREAMBLE_IN_BINDING`]).
pub struct InPreamble<P: Profile, L: Len>(PhantomData<(P, L)>);

impl<P: Profile, L: Len> Len for InPreamble<P, L> {
    fn len() -> usize {
        if P::NATIVE_POINTS_PREAMBLE_IN_BINDING {
            0
        } else {
            L::len()
        }
    }
}

/// Length `L` in a profile whose [`BindingStage`] holds the points of
/// [`PreambleStage`], and zero otherwise: the complement of [`InPreamble`].
pub struct InBinding<P: Profile, L: Len>(PhantomData<(P, L)>);

impl<P: Profile, L: Len> Len for InBinding<P, L> {
    fn len() -> usize {
        if P::NATIVE_POINTS_PREAMBLE_IN_BINDING {
            L::len()
        } else {
            0
        }
    }
}

/// The position of a child's $P_n$ among its points: the last, as
/// [`nested::pcs::child_commitments`] orders them.
fn child_p<P: Profile>() -> usize {
    num_child_points::<P>() - 1
}

/// The position of a child's challenge-stage commitment among its points.
fn child_challenges<P: Profile>() -> usize {
    nested::RxIndex::ChallengeStage.position::<P>()
}

/// Where an input of the walk lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputSource {
    /// A child's bridge commitment, in transcript absorption order.
    Bridge(Side, usize),
    /// A child's challenge-stage commitment, in [`BindingStage`].
    Challenges(Side),
    /// A child's $P_n$, in [`BindingStage`].
    P(Side),
    /// A child's persistent $A_n$ commitment.
    ChildA(Side),
    /// A child's persistent $B_n$ commitment.
    ChildB(Side),
    /// A child's persistent registry restriction commitment.
    ChildRegistryXy(Side),
    /// A child's nested extension stage commitment, by stage, in
    /// [`BindingStage`].
    Extension(Side, usize),
    /// A child commitment in [`PreambleStage`], by position.
    Children(usize),
    /// One of the two points of [`RegistryWxStage`].
    RegistryWx(usize),
    /// The `registry_wy` point of [`AbStage`].
    RegistryWy,
    /// $A_n$, in [`AbStage`].
    AbA,
    /// $B_n$, in [`AbStage`].
    AbB,
    /// The `registry_xy` point of [`FStage`].
    RegistryXy,
    /// The step's own nested fold randomizer $a_r$, in [`RegistryWxStage`].
    RandomizerA,
    /// The step's own nested fold randomizer $b_r$, in [`RegistryWxStage`].
    RandomizerB,
    /// The step's own nested batch randomizer, in [`FStage`].
    Mask,
    /// The commitment of one of the step's nested online polynomials fixed
    /// before $w$, by index, in [`PreambleStage`].
    Online(usize),
    /// An online auxiliary in its later commitment phase, at a phase-local index.
    Auxiliary(Phase, usize),
}

/// The source of the walk's `i`-th input (the initial $F_n$ aside), in the
/// order [`nested::pcs::Batch::commitments`] fixes: for each child its
/// nested rx commitments in [`nested::RxIndex::all`] order, then its $a_n$,
/// $b_n$, `registry_xy` and $P_n$; then the current step's two
/// `registry_wx`, `registry_wy`, $A_n$, $B_n$, `registry_xy`, its two fold
/// randomizers and its batch randomizer; then the commitments of the
/// step's nested online polynomials (see
/// [`online`](crate::internal::nested::online)).
///
/// # Panics
///
/// Panics if `i` is not an input index.
pub fn input_source<P: Profile>(i: usize) -> InputSource {
    let num_child_points = num_child_points::<P>();
    if i < 2 * num_child_points {
        let side = if i < num_child_points {
            Side::Left
        } else {
            Side::Right
        };
        let k = i % num_child_points;
        let challenges = child_challenges::<P>();
        if k == challenges {
            return InputSource::Challenges(side);
        }
        if k == child_p::<P>() {
            return InputSource::P(side);
        }
        let nested_rx = nested::RxIndex::num::<P>();
        if k >= nested_rx {
            return match k - nested_rx {
                0 => InputSource::ChildA(side),
                1 => InputSource::ChildB(side),
                2 => InputSource::ChildRegistryXy(side),
                _ => unreachable!("P_n was handled above"),
            };
        }
        let all = nested::RxIndex::all::<P>();
        let id = all[k];
        if let Some(i) = nested::RxIndex::BRIDGES
            .iter()
            .position(|&bridge| bridge == id)
        {
            return InputSource::Bridge(side, i);
        }
        if let nested::RxIndex::ExtensionStage(j) = id {
            return InputSource::Extension(side, j as usize);
        }
        let bound = |id: nested::RxIndex| {
            id == nested::RxIndex::ChallengeStage
                || nested::RxIndex::BRIDGES.contains(&id)
                || matches!(id, nested::RxIndex::ExtensionStage(_))
        };
        let offset = all[..k].iter().filter(|&&id| !bound(id)).count();
        let base = match side {
            Side::Left => 0,
            Side::Right => num_child_points - num_child_bindings::<P>(),
        };
        return InputSource::Children(base + offset);
    }
    // The current step's points, in the order of
    // `nested::pcs::CurrentCommitments::into_array`.
    const CURRENT: [InputSource; NUM_CURRENT_POINTS] = [
        InputSource::RegistryWx(0),
        InputSource::RegistryWx(1),
        InputSource::RegistryWy,
        InputSource::AbA,
        InputSource::AbB,
        InputSource::RegistryXy,
        InputSource::RandomizerA,
        InputSource::RandomizerB,
        InputSource::Mask,
    ];
    match i - 2 * num_child_points {
        j if j < NUM_CURRENT_POINTS => CURRENT[j],
        j if j - NUM_CURRENT_POINTS < PolynomialsLen::<P, Nested>::len() => {
            let index = j - NUM_CURRENT_POINTS;
            if index < PhaseLen::<P, Nested, 0>::len() {
                InputSource::Online(index)
            } else {
                let phase = P::NESTED_ONLINE.polynomials[index];
                InputSource::Auxiliary(phase, index - P::NESTED_ONLINE.phase_range(phase).start)
            }
        }
        _ => panic!("input {i} is past the walk"),
    }
}

/// A child's points tied to its native unified instance, and its nested
/// extension stages, tied to its binding circuit.
#[derive(Clone)]
pub struct ChildBindingWitness<C: Affine, P: Profile> {
    pub bridges: [C; nested::RxIndex::BRIDGES.len()],
    pub challenges: C,
    pub a: C,
    pub b: C,
    pub registry_xy: C,
    pub p: C,
    /// The child's nested extension stage commitments, by stage.
    pub extension: FixedVec<C, nested::NumExtensionStages<P>>,
}

/// Witness of [`BindingStage`]: the points tied to each child's instance
/// and binding circuit.
#[derive(Clone)]
pub struct BindingWitness<C: Affine, P: Profile> {
    /// This step's nested online input stage, committed before w.
    pub online_input: FixedVec<C, Present<P, Nested, 1>>,
    pub left: ChildBindingWitness<C, P>,
    pub right: ChildBindingWitness<C, P>,
    /// The points of [`PreambleWitness`], in a profile that holds them
    /// here.
    pub points: FixedVec<C, InBinding<P, ChildrenLen<P>>>,
    /// The online points of [`PreambleWitness`], likewise.
    pub online_points: FixedVec<C, InBinding<P, PhaseLen<P, Nested, 0>>>,
}

/// Witness of [`PreambleStage`].
#[derive(Clone)]
pub struct PreambleWitness<C: Affine, P: Profile> {
    pub points: FixedVec<C, InPreamble<P, ChildrenLen<P>>>,
    /// The commitments of the step's nested online polynomials fixed
    /// before $w$.
    pub online_points: FixedVec<C, InPreamble<P, PhaseLen<P, Nested, 0>>>,
}

/// Witness of [`RegistryWxStage`].
#[derive(Clone)]
pub struct RegistryWxWitness<C: Affine, P: Profile> {
    /// Nested online auxiliaries fixed at this boundary.
    pub online_points: FixedVec<C, PhaseLen<P, Nested, 1>>,
    pub registry_wx0: C,
    pub registry_wx1: C,
    /// The step's own nested fold randomizers, fixed here with the
    /// restrictions, before the fold's challenges.
    pub randomizer_a: C,
    pub randomizer_b: C,
}

/// Witness of [`AbStage`].
#[derive(Clone)]
pub struct AbWitness<C: Affine, P: Profile> {
    /// Nested online auxiliaries fixed at this boundary.
    pub online_points: FixedVec<C, PhaseLen<P, Nested, 2>>,
    pub registry_wy: C,
    pub a: C,
    pub b: C,
}

/// Witness of [`FStage`].
#[derive(Clone)]
pub struct FWitness<C: Affine, P: Profile> {
    /// Nested online auxiliaries fixed at this boundary.
    pub online_points: FixedVec<C, PhaseLen<P, Nested, 3>>,
    pub registry_xy: C,
    pub f: C,
    /// The step's own nested batch randomizer, fixed here with $F_n$.
    pub mask: C,
}

/// The step's own nested commitments, by the challenge each group is fixed
/// before: what the three stages committed between the challenges hold, or
/// what [`WalkStage`] holds in a profile that binds them by digests
/// ([`Profile::NATIVE_POINTS_DIGESTED`]).
#[derive(Clone)]
pub struct OwnWitness<C: Affine, P: Profile> {
    pub registry_wx: RegistryWxWitness<C, P>,
    pub ab: AbWitness<C, P>,
    pub f: FWitness<C, P>,
}

/// Witness of [`WalkStage`]: the endoscalar and the walk's outputs, one per
/// step, and the step's own nested commitments in a profile that binds
/// them by digests.
#[derive(Clone)]
pub struct WalkWitness<C: Affine, P: Profile> {
    pub endoscalar: Uendo,
    pub interstitials: FixedVec<C, NumSteps<P>>,
    pub own: FixedVec<OwnWitness<C, P>, NumPointsDigested<P>>,
}

impl<C: Affine, P: Profile> WalkWitness<C, P> {
    /// The walk's outputs under `endoscalar`, from a simulated walk over
    /// `inputs`.
    pub fn new(
        endoscalar: Uendo,
        walk: PointsWitness<C, NumPoints<P>, super::super::Endoscalings<P>>,
        inputs: &Inputs<C, P>,
    ) -> Self {
        Self {
            endoscalar,
            interstitials: walk.interstitials,
            own: FixedVec::from_fn(|_| OwnWitness {
                registry_wx: inputs.registry_wx.clone(),
                ab: inputs.ab.clone(),
                f: inputs.f.clone(),
            }),
        }
    }

    /// The walk's last interstitial: $P_n$.
    pub fn p(&self) -> C {
        *self
            .interstitials
            .last()
            .expect("every walk has at least one interstitial")
    }
}

/// Splits the two children's points, each in the order
/// [`nested::pcs::child_commitments`] fixes, into the binding and preamble
/// stages' witnesses. The preamble stage also holds `online_points`, the
/// commitments of the step's nested online polynomials fixed before $w$.
///
/// # Panics
///
/// Panics if either child has other than [`num_child_points`] points, or
/// if `online_points` has other than one point per such polynomial.
pub fn preamble_witnesses<C: Affine, P: Profile>(
    left: &[C],
    right: &[C],
    online_points: &[C],
    online_input: FixedVec<C, Present<P, Nested, 1>>,
) -> (BindingWitness<C, P>, PreambleWitness<C, P>) {
    let num_child_points = num_child_points::<P>();
    let nested_rx = nested::RxIndex::num::<P>();
    assert_eq!(left.len(), num_child_points);
    assert_eq!(right.len(), num_child_points);
    let bound = |points: &[C]| ChildBindingWitness {
        bridges: core::array::from_fn(|i| points[nested::RxIndex::BRIDGES[i].position::<P>()]),
        challenges: points[child_challenges::<P>()],
        a: points[nested_rx],
        b: points[nested_rx + 1],
        registry_xy: points[nested_rx + 2],
        p: points[child_p::<P>()],
        extension: FixedVec::from_fn(|j| {
            points[nested::RxIndex::ExtensionStage(j as u32).position::<P>()]
        }),
    };
    let rest = |points: &[C]| {
        points
            .iter()
            .enumerate()
            .filter(|&(k, _)| matches!(input_source::<P>(k), InputSource::Children(_)))
            .map(|(_, &point)| point)
            .collect::<Vec<_>>()
    };
    let mut points = rest(left);
    points.extend(rest(right));
    let online_points = online_points.to_vec();
    assert_eq!(points.len(), num_children_points::<P>());
    assert_eq!(online_points.len(), PhaseLen::<P, Nested, 0>::len());
    // The stage that holds these points takes them all, and the other none.
    let (in_binding, in_preamble) = if P::NATIVE_POINTS_PREAMBLE_IN_BINDING {
        ((points, online_points), (Vec::new(), Vec::new()))
    } else {
        ((Vec::new(), Vec::new()), (points, online_points))
    };
    (
        BindingWitness {
            online_input,
            left: bound(left),
            right: bound(right),
            points: FixedVec::new(in_binding.0).expect("the binding stage's child points"),
            online_points: FixedVec::new(in_binding.1)
                .expect("the binding stage's nested online commitments"),
        },
        PreambleWitness {
            points: FixedVec::new(in_preamble.0).expect("the preamble stage's child points"),
            online_points: FixedVec::new(in_preamble.1)
                .expect("the preamble stage's nested online commitments"),
        },
    )
}

/// The witnesses of every input stage: the walk's inputs, in the stages
/// that commit them.
#[derive(Clone)]
pub struct Inputs<C: Affine, P: Profile> {
    pub binding: BindingWitness<C, P>,
    pub preamble: PreambleWitness<C, P>,
    pub registry_wx: RegistryWxWitness<C, P>,
    pub ab: AbWitness<C, P>,
    pub f: FWitness<C, P>,
}

impl<C: Affine, P: Profile> Inputs<C, P> {
    /// Splits the walk's points, the initial $F_n$ first, into the stages.
    ///
    /// # Panics
    ///
    /// Panics if `points.len() != NumPoints::<P>::len()`.
    pub fn from_walk(points: &[C], online_input: FixedVec<C, Present<P, Nested, 1>>) -> Self {
        let num_child_points = num_child_points::<P>();
        assert_eq!(points.len(), NumPoints::<P>::len());
        let current = &points[1 + 2 * num_child_points..];
        let (binding, preamble) = preamble_witnesses::<C, P>(
            &points[1..1 + num_child_points],
            &points[1 + num_child_points..1 + 2 * num_child_points],
            &current[NUM_CURRENT_POINTS..NUM_CURRENT_POINTS + PhaseLen::<P, Nested, 0>::len()],
            online_input,
        );
        Self {
            binding,
            preamble,
            registry_wx: RegistryWxWitness {
                online_points: phase_points::<P, Nested, 1, _>(&current[NUM_CURRENT_POINTS..]),
                registry_wx0: current[0],
                registry_wx1: current[1],
                randomizer_a: current[6],
                randomizer_b: current[7],
            },
            ab: AbWitness {
                online_points: phase_points::<P, Nested, 2, _>(&current[NUM_CURRENT_POINTS..]),
                registry_wy: current[2],
                a: current[3],
                b: current[4],
            },
            f: FWitness {
                online_points: phase_points::<P, Nested, 3, _>(&current[NUM_CURRENT_POINTS..]),
                registry_xy: current[5],
                f: points[0],
                mask: current[8],
            },
        }
    }

    /// The walk's `i`-th input.
    pub fn input(&self, i: usize) -> C {
        let child = |side| match side {
            Side::Left => &self.binding.left,
            Side::Right => &self.binding.right,
        };
        match input_source::<P>(i) {
            InputSource::Bridge(side, i) => child(side).bridges[i],
            InputSource::Challenges(side) => child(side).challenges,
            InputSource::P(side) => child(side).p,
            InputSource::ChildA(side) => child(side).a,
            InputSource::ChildB(side) => child(side).b,
            InputSource::ChildRegistryXy(side) => child(side).registry_xy,
            InputSource::Extension(side, j) => child(side).extension[j],
            InputSource::Children(k) if P::NATIVE_POINTS_PREAMBLE_IN_BINDING => {
                self.binding.points[k]
            }
            InputSource::Children(k) => self.preamble.points[k],
            InputSource::RegistryWx(0) => self.registry_wx.registry_wx0,
            InputSource::RegistryWx(_) => self.registry_wx.registry_wx1,
            InputSource::RegistryWy => self.ab.registry_wy,
            InputSource::AbA => self.ab.a,
            InputSource::AbB => self.ab.b,
            InputSource::RegistryXy => self.f.registry_xy,
            InputSource::RandomizerA => self.registry_wx.randomizer_a,
            InputSource::RandomizerB => self.registry_wx.randomizer_b,
            InputSource::Mask => self.f.mask,
            InputSource::Online(j) if P::NATIVE_POINTS_PREAMBLE_IN_BINDING => {
                self.binding.online_points[j]
            }
            InputSource::Online(j) => self.preamble.online_points[j],
            InputSource::Auxiliary(phase, j) => match phase {
                Phase::BeforeW => unreachable!("early points use Online"),
                Phase::BeforeY => self.registry_wx.online_points[j],
                Phase::BeforeX => self.ab.online_points[j],
                Phase::BeforeAlpha => self.f.online_points[j],
            },
        }
    }

    /// The walk's points, the initial $F_n$ first.
    pub fn walk(&self) -> Vec<C> {
        core::iter::once(self.f.f)
            .chain((0..NumInputs::<P>::len()).map(|i| self.input(i)))
            .collect()
    }
}

/// A child's walked points that must match its native unified instance,
/// and its nested extension stages, which must match its binding circuit's
/// output.
#[derive(Gadget, Consistent)]
pub struct ChildBinding<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> {
    #[ragu(gadget)]
    pub bridges: FixedVec<Point<'dr, D, C>, BridgesLen>,
    #[ragu(gadget)]
    pub challenges: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub a: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub b: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub registry_xy: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub p: Point<'dr, D, C>,
    /// The child's nested extension stage commitments, by stage.
    #[ragu(gadget)]
    pub extension: FixedVec<Point<'dr, D, C>, nested::NumExtensionStages<P>>,
}

impl<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> ChildBinding<'dr, D, C, P> {
    fn alloc(dr: &mut D, witness: DriverValue<D, &ChildBindingWitness<C, P>>) -> Result<Self> {
        Ok(Self {
            bridges: FixedVec::try_from_fn(|i| {
                Point::alloc(dr, witness.as_ref().map(|w| w.bridges[i]))
            })?,
            challenges: Point::alloc(dr, witness.as_ref().map(|w| w.challenges))?,
            a: Point::alloc(dr, witness.as_ref().map(|w| w.a))?,
            b: Point::alloc(dr, witness.as_ref().map(|w| w.b))?,
            registry_xy: Point::alloc(dr, witness.as_ref().map(|w| w.registry_xy))?,
            p: Point::alloc(dr, witness.as_ref().map(|w| w.p))?,
            extension: FixedVec::try_from_fn(|j| {
                Point::alloc(dr, witness.as_ref().map(|w| w.extension[j]))
            })?,
        })
    }
}

/// Output gadget of [`BindingStage`].
#[derive(Gadget, Consistent)]
pub struct Binding<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> {
    /// The nested online input-stage commitment absorbed before w.
    #[ragu(gadget)]
    pub online_input: FixedVec<Point<'dr, D, C>, Present<P, Nested, 1>>,
    #[ragu(gadget)]
    pub left: ChildBinding<'dr, D, C, P>,
    #[ragu(gadget)]
    pub right: ChildBinding<'dr, D, C, P>,
    /// The points of [`Preamble`], in a profile that holds them here.
    #[ragu(gadget)]
    pub points: FixedVec<Point<'dr, D, C>, InBinding<P, ChildrenLen<P>>>,
    /// The online points of [`Preamble`], likewise.
    #[ragu(gadget)]
    pub online_points: FixedVec<Point<'dr, D, C>, InBinding<P, PhaseLen<P, Nested, 0>>>,
}

/// Output gadget of [`PreambleStage`].
#[derive(Gadget, Consistent)]
pub struct Preamble<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> {
    #[ragu(gadget)]
    pub points: FixedVec<Point<'dr, D, C>, InPreamble<P, ChildrenLen<P>>>,
    /// The commitments of the step's nested online polynomials fixed
    /// before $w$.
    #[ragu(gadget)]
    pub online_points: FixedVec<Point<'dr, D, C>, InPreamble<P, PhaseLen<P, Nested, 0>>>,
}

/// Output gadget of [`RegistryWxStage`].
#[derive(Gadget, Consistent)]
pub struct RegistryWx<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> {
    /// Nested online auxiliaries fixed at this boundary.
    #[ragu(gadget)]
    pub online_points: FixedVec<Point<'dr, D, C>, PhaseLen<P, Nested, 1>>,
    #[ragu(gadget)]
    pub registry_wx0: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub registry_wx1: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub randomizer_a: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub randomizer_b: Point<'dr, D, C>,
}

/// Output gadget of [`AbStage`].
#[derive(Gadget, Consistent)]
pub struct Ab<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> {
    /// Nested online auxiliaries fixed at this boundary.
    #[ragu(gadget)]
    pub online_points: FixedVec<Point<'dr, D, C>, PhaseLen<P, Nested, 2>>,
    #[ragu(gadget)]
    pub registry_wy: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub a: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub b: Point<'dr, D, C>,
}

/// Output gadget of [`FStage`].
#[derive(Gadget, Consistent)]
pub struct F<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> {
    /// Nested online auxiliaries fixed at this boundary.
    #[ragu(gadget)]
    pub online_points: FixedVec<Point<'dr, D, C>, PhaseLen<P, Nested, 3>>,
    #[ragu(gadget)]
    pub registry_xy: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub f: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub mask: Point<'dr, D, C>,
}

/// Output gadget of [`WalkStage`].
#[derive(Gadget)]
pub struct Walk<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> {
    #[ragu(gadget)]
    pub endoscalar: PackedEndoscalar<'dr, D>,
    #[ragu(gadget)]
    pub interstitials: FixedVec<Point<'dr, D, C>, NumSteps<P>>,
    /// The step's own nested commitments, in a profile that binds them by
    /// digests.
    #[ragu(gadget)]
    pub own: FixedVec<Own<'dr, D, C, P>, NumPointsDigested<P>>,
}

/// The step's own nested commitments: the output gadgets of the three
/// stages committed between the challenges, held together.
#[derive(Gadget, Consistent)]
pub struct Own<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> {
    #[ragu(gadget)]
    pub registry_wx: RegistryWx<'dr, D, C, P>,
    #[ragu(gadget)]
    pub ab: Ab<'dr, D, C, P>,
    #[ragu(gadget)]
    pub f: F<'dr, D, C, P>,
}

impl<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> Walk<'dr, D, C, P> {
    /// The walk's last interstitial: $P_n$.
    pub fn p(&self) -> &Point<'dr, D, C> {
        self.interstitials
            .last()
            .expect("every walk has at least one interstitial")
    }
}

/// The loaded input stages, viewed as the walk's inputs.
pub struct WalkInputs<'a, 'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> {
    pub binding: &'a Binding<'dr, D, C, P>,
    pub preamble: &'a Preamble<'dr, D, C, P>,
    pub registry_wx: &'a RegistryWx<'dr, D, C, P>,
    pub ab: &'a Ab<'dr, D, C, P>,
    pub f: &'a F<'dr, D, C, P>,
}

impl<'a, 'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> WalkInputs<'a, 'dr, D, C, P> {
    /// Views the loaded stages as the walk's inputs. The step's own nested
    /// commitments are read from their three stages, or from the walk stage
    /// in a profile that binds them by digests.
    pub fn new(
        binding: &'a Binding<'dr, D, C, P>,
        preamble: &'a Preamble<'dr, D, C, P>,
        registry_wx: &'a FixedVec<RegistryWx<'dr, D, C, P>, NumPointsRounds<P>>,
        ab: &'a FixedVec<Ab<'dr, D, C, P>, NumPointsRounds<P>>,
        f: &'a FixedVec<F<'dr, D, C, P>, NumPointsRounds<P>>,
        walk: &'a Walk<'dr, D, C, P>,
    ) -> Self {
        if P::NATIVE_POINTS_DIGESTED {
            let own = &walk.own[0];
            Self {
                binding,
                preamble,
                registry_wx: &own.registry_wx,
                ab: &own.ab,
                f: &own.f,
            }
        } else {
            Self {
                binding,
                preamble,
                registry_wx: &registry_wx[0],
                ab: &ab[0],
                f: &f[0],
            }
        }
    }

    /// The walk's initial point, $F_n$.
    pub fn initial(&self) -> &'a Point<'dr, D, C> {
        &self.f.f
    }

    /// The walk's `i`-th input.
    pub fn input(&self, i: usize) -> &'a Point<'dr, D, C> {
        let child = |side| match side {
            Side::Left => &self.binding.left,
            Side::Right => &self.binding.right,
        };
        match input_source::<P>(i) {
            InputSource::Bridge(side, i) => &child(side).bridges[i],
            InputSource::Challenges(side) => &child(side).challenges,
            InputSource::P(side) => &child(side).p,
            InputSource::ChildA(side) => &child(side).a,
            InputSource::ChildB(side) => &child(side).b,
            InputSource::ChildRegistryXy(side) => &child(side).registry_xy,
            InputSource::Extension(side, j) => &child(side).extension[j],
            InputSource::Children(k) if P::NATIVE_POINTS_PREAMBLE_IN_BINDING => {
                &self.binding.points[k]
            }
            InputSource::Children(k) => &self.preamble.points[k],
            InputSource::RegistryWx(0) => &self.registry_wx.registry_wx0,
            InputSource::RegistryWx(_) => &self.registry_wx.registry_wx1,
            InputSource::RegistryWy => &self.ab.registry_wy,
            InputSource::AbA => &self.ab.a,
            InputSource::AbB => &self.ab.b,
            InputSource::RegistryXy => &self.f.registry_xy,
            InputSource::RandomizerA => &self.registry_wx.randomizer_a,
            InputSource::RandomizerB => &self.registry_wx.randomizer_b,
            InputSource::Mask => &self.f.mask,
            InputSource::Online(j) if P::NATIVE_POINTS_PREAMBLE_IN_BINDING => {
                &self.binding.online_points[j]
            }
            InputSource::Online(j) => &self.preamble.online_points[j],
            InputSource::Auxiliary(phase, j) => match phase {
                Phase::BeforeW => unreachable!("early points use Online"),
                Phase::BeforeY => &self.registry_wx.online_points[j],
                Phase::BeforeX => &self.ab.online_points[j],
                Phase::BeforeAlpha => &self.f.online_points[j],
            },
        }
    }
}

/// Where a proof holds two groups of the step's persistent nested points:
/// the rx polynomial and the stage wires of $A_n$ then $B_n$, and those of
/// the `registry_xy` restriction.
pub struct PersistentWires {
    /// The polynomial holding $A_n$ and $B_n$, and their coordinates'
    /// stage wires, $x$ then $y$ of each.
    pub ab: (super::super::RxIndex, Vec<usize>),
    /// The polynomial holding `registry_xy`, and its coordinates' stage
    /// wires.
    pub registry_xy: (super::super::RxIndex, Vec<usize>),
}

/// The stage wires of the persistent nested points in profile `P` at rank
/// `R`: in the `ab` and `f` points stages, or in the walk stage in a
/// profile that binds the step's own commitments by digests.
///
/// # Errors
///
/// Fails only if a stage does not fit the rank.
pub fn persistent_wires<C: Affine, R: Rank, P: Profile>() -> Result<PersistentWires> {
    use staging::{stage_wire_indices, wires_of};

    use super::super::RxIndex;
    if P::NATIVE_POINTS_DIGESTED {
        let ab = stage_wire_indices::<C::Base, R, WalkStage<C, P>>(|walk| {
            let mut wires = wires_of(&walk.own[0].ab.a)?;
            wires.extend(wires_of(&walk.own[0].ab.b)?);
            Ok(wires)
        })?;
        let registry_xy = stage_wire_indices::<C::Base, R, WalkStage<C, P>>(|walk| {
            wires_of(&walk.own[0].f.registry_xy)
        })?;
        Ok(PersistentWires {
            ab: (RxIndex::PointsWalk, ab),
            registry_xy: (RxIndex::PointsWalk, registry_xy),
        })
    } else {
        let ab = stage_wire_indices::<C::Base, R, AbStage<C, P>>(|stage| {
            let mut wires = wires_of(&stage[0].a)?;
            wires.extend(wires_of(&stage[0].b)?);
            Ok(wires)
        })?;
        let registry_xy = stage_wire_indices::<C::Base, R, FStage<C, P>>(|stage| {
            wires_of(&stage[0].registry_xy)
        })?;
        Ok(PersistentWires {
            ab: (RxIndex::PointsAb, ab),
            registry_xy: (RxIndex::PointsF, registry_xy),
        })
    }
}

/// Defines a stage holding curve points, with a `Point` output field per
/// witness field.
macro_rules! points_stage {
    (
        $(#[$meta:meta])*
        $Stage:ident, parent = $Parent:ty, witness = $Witness:ident, output = $Output:ident, phase = $phase:literal,
        { $($field:ident),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Default)]
        pub struct $Stage<C: Affine, P: Profile>(PhantomData<(C, P)>);

        impl<C: Affine, P: Profile> $Stage<C, P> {
            /// The values of the stage's points: (x, y) per point. The stage
            /// holds them, or the walk stage does in a profile that binds
            /// them by digests.
            pub fn point_values() -> usize {
                2 * ([$(stringify!($field)),+].len() + PhaseLen::<P,Nested,$phase>::len())
            }
        }

        impl<C: Affine, P: Profile> $Witness<C, P> {
            /// The points, in the order the stage holds them: the digest
            /// of the group absorbs them in this order.
            pub fn points(&self) -> Vec<C> {
                let mut points = self.online_points.to_vec();
                points.extend([$(self.$field),+]);
                points
            }
        }

        impl<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> $Output<'dr, D, C, P> {
            /// The points, in the order the stage holds them.
            pub fn points(&self) -> Vec<Point<'dr, D, C>> {
                let mut points = self.online_points.to_vec();
                points.extend([$(self.$field.clone()),+]);
                points
            }

            /// Allocates the points.
            fn alloc(dr: &mut D, witness: DriverValue<D, &$Witness<C, P>>) -> Result<Self> {
                Ok($Output {
                    online_points: FixedVec::try_from_fn(|i| Point::alloc(dr,witness.as_ref().map(|w|w.online_points[i])))?,
                    $( $field: Point::alloc(dr, witness.as_ref().map(|w| w.$field))?, )+
                })
            }
        }

        impl<C: Affine, R: Rank, P: Profile> staging::Stage<C::Base, R> for $Stage<C, P> {
            type Parent = $Parent;
            type Witness<'source> = &'source $Witness<C,P>;
            type OutputKind = Kind![C::Base; FixedVec<$Output<'_, _, C,P>, NumPointsRounds<P>>];

            fn values() -> usize {
                NumPointsRounds::<P>::len() * Self::point_values()
            }

            fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = C::Base>>(
                &self,
                dr: &mut D,
                witness: DriverValue<D, Self::Witness<'source>>,
            ) -> Result<Bound<'dr, D, Self::OutputKind>>
            where
                Self: 'dr,
            {
                FixedVec::try_from_fn(|_| $Output::alloc(dr, witness.as_ref().map(|w| *w)))
            }
        }
    };
}

/// The root of the native stage tree: the children's walked commitments
/// tied to their native unified instances and to their binding circuits,
/// committed before $w$.
#[derive(Default)]
pub struct BindingStage<C: Affine, P: Profile>(PhantomData<(C, P)>);

impl<C: Affine, R: Rank, P: Profile> staging::Stage<C::Base, R> for BindingStage<C, P> {
    type Parent = ();
    type Witness<'source> = &'source BindingWitness<C, P>;
    type OutputKind = Kind![C::Base; Binding<'_, _, C, P>];

    fn values() -> usize {
        // (x, y) per point, of each child's walked points; then this
        // step's nested online input stage; then the preamble stage's
        // points, in a profile that holds them here.
        4 * num_child_bindings::<P>()
            + 2 * Present::<P, Nested, 1>::len()
            + 2 * InBinding::<P, ChildrenLen<P>>::len()
            + 2 * InBinding::<P, PhaseLen<P, Nested, 0>>::len()
    }

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = C::Base>>(
        &self,
        dr: &mut D,
        witness: DriverValue<D, Self::Witness<'source>>,
    ) -> Result<Bound<'dr, D, Self::OutputKind>>
    where
        Self: 'dr,
    {
        Ok(Binding {
            online_input: FixedVec::try_from_fn(|i| {
                Point::alloc(dr, witness.as_ref().map(|w| w.online_input[i]))
            })?,
            left: ChildBinding::alloc(dr, witness.as_ref().map(|w| &w.left))?,
            right: ChildBinding::alloc(dr, witness.as_ref().map(|w| &w.right))?,
            points: FixedVec::try_from_fn(|i| {
                Point::alloc(dr, witness.as_ref().map(|w| w.points[i]))
            })?,
            online_points: FixedVec::try_from_fn(|i| {
                Point::alloc(dr, witness.as_ref().map(|w| w.online_points[i]))
            })?,
        })
    }
}

/// The rest of the children's nested commitments and the commitments of
/// the step's nested online polynomials fixed before $w$, committed before
/// $w$.
#[derive(Default)]
pub struct PreambleStage<C: Affine, P: Profile>(PhantomData<(C, P)>);

impl<C: Affine, R: Rank, P: Profile> staging::Stage<C::Base, R> for PreambleStage<C, P> {
    type Parent = BindingStage<C, P>;
    type Witness<'source> = &'source PreambleWitness<C, P>;
    type OutputKind = Kind![C::Base; Preamble<'_, _, C, P>];

    fn values() -> usize {
        2 * (InPreamble::<P, ChildrenLen<P>>::len()
            + InPreamble::<P, PhaseLen<P, Nested, 0>>::len())
    }

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = C::Base>>(
        &self,
        dr: &mut D,
        witness: DriverValue<D, Self::Witness<'source>>,
    ) -> Result<Bound<'dr, D, Self::OutputKind>>
    where
        Self: 'dr,
    {
        Ok(Preamble {
            points: FixedVec::try_from_fn(|i| {
                Point::alloc(dr, witness.as_ref().map(|w| w.points[i]))
            })?,
            online_points: FixedVec::try_from_fn(|i| {
                Point::alloc(dr, witness.as_ref().map(|w| w.online_points[i]))
            })?,
        })
    }
}

points_stage!(
    /// The nested registry's $m_n(w_n, x_{i,n}, Y)$ commitments and the
    /// step's own nested fold randomizers, committed before $y$.
    RegistryWxStage, parent = PreambleStage<C, P>, witness = RegistryWxWitness, output = RegistryWx, phase = 1,
    { registry_wx0, registry_wx1, randomizer_a, randomizer_b }
);

points_stage!(
    /// The nested registry's $m_n(w_n, X, y_n)$ commitment and the nested
    /// accumulator's $A_n$ and $B_n$, committed before $x$.
    AbStage, parent = RegistryWxStage<C, P>, witness = AbWitness, output = Ab, phase = 2,
    { registry_wy, a, b }
);

points_stage!(
    /// The nested registry's $m_n(W, x_n, y_n)$ commitment, the nested
    /// quotient's $F_n$, the walk's initial point, and the step's own nested
    /// batch randomizer, committed before $u$.
    FStage, parent = AbStage<C, P>, witness = FWitness, output = F, phase = 3,
    { registry_xy, f, mask }
);

/// The walk's stage: $\beta$'s bits, bound to `pre_beta` by
/// `bind_endoscalar`, and the walk's outputs, one per step, the last of
/// which is $P_n$; committed after $\beta$.
#[derive(Default)]
pub struct WalkStage<C: Affine, P: Profile>(PhantomData<(C, P)>);

impl<C: Affine, R: Rank, P: Profile> staging::Stage<C::Base, R> for WalkStage<C, P> {
    type Parent = FStage<C, P>;
    type Witness<'source> = &'source WalkWitness<C, P>;
    type OutputKind = Kind![C::Base; Walk<'_, _, C, P>];

    fn values() -> usize {
        // The endoscalar's bits and hoisted products, then (x, y) of one
        // interstitial per step, then the step's own nested commitments in
        // a profile that binds them by digests.
        ENDOSCALAR_BITS
            + ENDOSCALAR_PRODUCTS
            + 2 * NumSteps::<P>::len()
            + NumPointsDigested::<P>::len()
                * (RegistryWxStage::<C, P>::point_values()
                    + AbStage::<C, P>::point_values()
                    + FStage::<C, P>::point_values())
    }

    fn packed_gates() -> usize {
        ENDOSCALAR_DIGITS
    }

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = C::Base>>(
        &self,
        dr: &mut D,
        witness: DriverValue<D, Self::Witness<'source>>,
    ) -> Result<Bound<'dr, D, Self::OutputKind>>
    where
        Self: 'dr,
    {
        Ok(Walk {
            endoscalar: PackedEndoscalar::alloc(dr, witness.as_ref().map(|w| w.endoscalar))?,
            interstitials: FixedVec::try_from_fn(|i| {
                Point::alloc(dr, witness.as_ref().map(|w| w.interstitials[i]))
            })?,
            own: FixedVec::try_from_fn(|i| {
                Ok(Own {
                    registry_wx: RegistryWx::alloc(
                        dr,
                        witness.as_ref().map(|w| &w.own[i].registry_wx),
                    )?,
                    ab: Ab::alloc(dr, witness.as_ref().map(|w| &w.own[i].ab))?,
                    f: F::alloc(dr, witness.as_ref().map(|w| &w.own[i].f))?,
                })
            })?,
        })
    }
}

#[cfg(test)]
mod tests {
    use ragu_core::pasta::{EpAffine, Pasta};

    use super::*;
    use crate::{
        internal::tests::{R, assert_stage_values},
        profile::{Aggregator, Standard, testing::Proving},
    };

    type C = <Pasta as ragu_core::Cycle>::NestedCurve;

    /// A profile whose nested online batch has polynomials at every
    /// commitment phase, which puts points in every stage's tail.
    type Batched = Aggregator<4>;

    /// Each stage's declared values are its wires, in profile `P`.
    fn stage_values_match_wire_counts_in<P: Profile>() {
        assert_stage_values::<_, R, _>(&BindingStage::<C, P>::default());
        assert_stage_values::<_, R, _>(&PreambleStage::<C, P>::default());
        assert_stage_values::<_, R, _>(&RegistryWxStage::<C, P>::default());
        assert_stage_values::<_, R, _>(&AbStage::<C, P>::default());
        assert_stage_values::<_, R, _>(&FStage::<C, P>::default());
        assert_stage_values::<_, R, _>(&WalkStage::<C, P>::default());
    }

    #[test]
    fn stage_values_match_wire_counts() {
        let _: PhantomData<EpAffine> = PhantomData::<C>;
        stage_values_match_wire_counts_in::<Standard>();
        // Beside an extension.
        stage_values_match_wire_counts_in::<Proving>();
        // With the nested online batch's commitments in every stage.
        stage_values_match_wire_counts_in::<Batched>();
    }

    /// Every input has exactly one source, and splitting the walk into the
    /// stages and reading it back is the identity, in profile `P`. The
    /// commitments of the step's nested online polynomials are the walk's
    /// last inputs, in slot order, each read from the stage of its phase
    /// at its index among that phase's polynomials.
    fn walk_round_trips_through_the_stages_in<P: Profile>() {
        use rand::{Rng, SeedableRng, rngs::StdRng};
        use udon::{curve::Projective, field::Field};
        let mut rng = StdRng::seed_from_u64(7);
        let points: Vec<C> = (0..NumPoints::<P>::len())
            .map(|_| {
                (ragu_core::pasta::Ep::generator()
                    * ragu_core::pasta::Fq::random(|bytes| rng.fill_bytes(bytes)))
                .to_affine()
            })
            .collect();
        let inputs = Inputs::<C, P>::from_walk(&points, FixedVec::from_fn(|_| points[0]));
        assert_eq!(inputs.walk(), points);

        let num_inputs = NumInputs::<P>::len();
        let mut children = alloc::vec![false; num_children_points::<P>()];
        let mut sources = Vec::new();
        let mut bindings = 0;
        // The batch's slots seen so far: slot `online` is input
        // `first_online + online`.
        let mut online = 0;
        let first_online = num_inputs - PolynomialsLen::<P, Nested>::len();
        for i in 0..num_inputs {
            let source = input_source::<P>(i);
            assert!(
                !sources.contains(&source),
                "input source {source:?} used twice"
            );
            sources.push(source);
            match source {
                InputSource::Bridge(..)
                | InputSource::Challenges(_)
                | InputSource::P(_)
                | InputSource::ChildA(_)
                | InputSource::ChildB(_)
                | InputSource::ChildRegistryXy(_)
                | InputSource::Extension(..) => bindings += 1,
                InputSource::Children(k) => {
                    assert!(!children[k], "child point {k} sourced twice");
                    children[k] = true;
                }
                InputSource::Online(j) => {
                    assert_eq!(j, online, "a commitment out of slot order");
                    assert_eq!(i, first_online + j);
                    assert_eq!(P::NESTED_ONLINE.polynomials[j], Phase::BeforeW);
                    // Input `i` is point `1 + i`: the initial point is first.
                    let staged = if P::NATIVE_POINTS_PREAMBLE_IN_BINDING {
                        inputs.binding.online_points[j]
                    } else {
                        inputs.preamble.online_points[j]
                    };
                    assert_eq!(staged, points[1 + i]);
                    online += 1;
                }
                InputSource::Auxiliary(phase, j) => {
                    let slot = P::NESTED_ONLINE.phase_range(phase).start + j;
                    assert_eq!(slot, online, "a commitment out of slot order");
                    assert_eq!(i, first_online + slot);
                    assert_eq!(P::NESTED_ONLINE.polynomials[slot], phase);
                    let staged = match phase {
                        Phase::BeforeW => unreachable!("an early point is no auxiliary"),
                        Phase::BeforeY => inputs.registry_wx.online_points[j],
                        Phase::BeforeX => inputs.ab.online_points[j],
                        Phase::BeforeAlpha => inputs.f.online_points[j],
                    };
                    assert_eq!(staged, points[1 + i]);
                    online += 1;
                }
                _ => {}
            }
        }
        assert_eq!(bindings, 2 * num_child_bindings::<P>());
        assert!(children.iter().all(|&c| c));
        assert_eq!(online, PolynomialsLen::<P, Nested>::len());
    }

    #[test]
    fn walk_round_trips_through_the_stages() {
        walk_round_trips_through_the_stages_in::<Standard>();
        // Beside an extension.
        walk_round_trips_through_the_stages_in::<Proving>();
        // With the nested online batch's commitments at the walk's tail.
        walk_round_trips_through_the_stages_in::<Batched>();
        // The batch has a polynomial at every phase, so the round trip
        // above read a point of every stage.
        for phase in Phase::ALL {
            assert!(!Batched::NESTED_ONLINE.phase_range(phase).is_empty());
        }
    }

    /// A child's $P_n$ is the last of its points, where
    /// [`nested::pcs::child_commitments`] puts it.
    #[test]
    fn child_p_is_the_last_child_point() {
        let child_p = child_p::<Standard>();
        assert_eq!(
            input_source::<Standard>(child_p),
            InputSource::P(Side::Left)
        );
        assert_eq!(
            input_source::<Standard>(num_child_points::<Standard>() + child_p),
            InputSource::P(Side::Right)
        );
        assert!(child_challenges::<Standard>() < child_p);
    }
}
