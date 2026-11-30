//! The compressed proof's instance: everything the verifier reads about a
//! proof besides polynomials, and the decider's remaining checks restated
//! over it.
//!
//! The decider holds the polynomials and reads three kinds of things off
//! them that a compressed verifier cannot: the accumulator values $c$ and
//! $v$ on each curve, which it derives; the challenges, which it rederives
//! from the transcript and compares; and stage wires, which it compares to
//! the registry, to the nested commitments and to its own evaluations. Here
//! the values are supplied and bound: $c$, $v$, $c_n$ and $v_n$ enter the
//! $k(y)$ targets the revdot claims must hit, the challenges are rederived
//! from the bridge commitments on the fuse's transcript, which is separate
//! from the compression's own, and the wires become [`Masked`] claims that
//! pin them to the stage commitments, with the evaluations among them also
//! opened.

use alloc::{vec, vec::Vec};

use ragu_backend::Backend;
use ragu_circuits::{
    polynomials::{Rank, sparse},
    registry::{CircuitIndex, Registry},
    staging::{StageExt, StageReader, stage_wire_degree, stage_wire_indices, wires_of},
};
use ragu_core::{Cycle, Error, Result};
use ragu_primitives::extract_endoscalar;
use udon::{curve::Affine, fft::bit_reverse, field::Field};

use super::revdot::{
    OpeningClaim, claims::Masked, native_components, native_position, nested_components,
    nested_position,
};
use crate::{
    Proof, SelectableBackend,
    header::NUM_ONLINE_FP_POLYS,
    internal::{
        ky::{self, NativeKy, NestedKy},
        native::{self, stages as native_stages, unified as native_unified},
        nested::{
            self, challenge as nested_challenge, stages as nested_stages, unified as nested_unified,
        },
    },
    ipa::{CycleTranscript, IpaTranscript},
    profile::ProfiledCycle,
};

/// A child's values the current step's query and eval stages are checked
/// against: its $x$ and $y$ as the preamble stage holds them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Child<F> {
    pub x: F,
    pub y: F,
}

/// A child's nested $x$ and $y$ as the preamble bridge stage holds them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NestedChild<F> {
    pub x: F,
    pub y: F,
}

/// How many polynomials [`Instance::native_openings`] and
/// [`Instance::nested_openings`] open beyond the reduction's.
pub(crate) const OPENED: usize = 4;

/// A curve's wire bindings and the registry restriction shared by those
/// bindings and the opening at the fresh compression challenge.
pub(crate) struct Bindings<Id, F: Field, R: Rank> {
    pub(crate) masked: Vec<Masked<Id, F>>,
    pub(crate) registry_xy: sparse::Polynomial<F, R>,
}

/// The instance of a proof: its circuit id, its commitments and the scalars
/// the decider would derive or read off polynomials. Like a proof, it
/// carries no header: the output header is encoded from the data it
/// carries.
#[derive(Clone, Debug)]
pub(crate) struct Instance<C: Cycle> {
    pub circuit_id: CircuitIndex,

    /// The native commitments in [`native_components`] order.
    pub native: Vec<C::HostCurve>,
    pub native_registry_xy: C::HostCurve,
    pub native_p: C::HostCurve,
    /// The commitments of the step's own online polynomials, which its
    /// nested instance exports.
    pub online_commitments: [C::HostCurve; NUM_ONLINE_FP_POLYS],
    /// What the step exposed of its online openings for the statement
    /// claim's step binding, which its `hashes` claim takes after the
    /// output header and the circuit id; none for a profile without a
    /// statement circuit.
    pub step_binding: Vec<C::CircuitField>,

    /// The nested commitments in [`nested_components`] order, the bridge
    /// stages and the challenge stage among them.
    pub nested: Vec<C::NestedCurve>,
    pub nested_registry_xy: C::NestedCurve,
    pub nested_p: C::NestedCurve,
    /// The nested challenge binding checked by the native challenge binder.
    pub nested_challenges_binding: C::NestedCurve,
    /// The source of the `ab` bridge stage's alpha.
    pub bridge_alpha: C::ScalarField,

    /// The accumulator values the decider derives.
    pub c: C::CircuitField,
    pub v: C::CircuitField,
    pub nested_c: C::ScalarField,
    pub nested_v: C::ScalarField,
    /// The nested source mesh's coordinates and shared intersection values,
    /// empty without a nested mesh.
    pub nested_mesh_claims: Vec<C::ScalarField>,
    /// The nested helper's quotient and evaluation sums, empty when the
    /// nested online batch is inactive.
    pub nested_online_fold: Vec<C::ScalarField>,
    /// The native source mesh's coordinates and shared intersection values,
    /// empty without a native mesh.
    pub native_mesh_claims: Vec<C::CircuitField>,
    /// The native helper's quotient and evaluation sums, empty when the
    /// native online batch is inactive.
    pub native_online_fold: Vec<C::CircuitField>,
    /// The online points, initial and auxiliary, exported by bind_endoscalar.
    pub nested_online_commitments: Vec<C::NestedCurve>,
    /// Common claim targets for the actual native online walk points.
    pub native_online_commitments: Vec<C::HostCurve>,

    /// The wires the decider reads off the preamble and eval stages.
    pub left: Child<C::CircuitField>,
    pub right: Child<C::CircuitField>,
    pub a_at_u: C::CircuitField,
    pub b_at_u: C::CircuitField,
    /// The digests of the step's own nested commitments, which the fuse's
    /// transcript absorbs in a profile that binds those commitments by
    /// digests; zero otherwise.
    pub points_digests: Vec<C::CircuitField>,
    pub nested_left: NestedChild<C::ScalarField>,
    pub nested_right: NestedChild<C::ScalarField>,
    pub nested_a_at_u: C::ScalarField,
    pub nested_b_at_u: C::ScalarField,
}

pub(crate) type NativePreamble<C, R, const H: usize> = native_stages::preamble::Stage<C, R, H>;
pub(crate) type NativeQuery<C, R, const H: usize> = native_stages::query::Stage<C, R, H>;
pub(crate) type NativeEval<C, R, const H: usize> = native_stages::eval::Stage<C, R, H>;
pub(crate) type NestedPreamble<C, R> =
    nested_stages::preamble::Stage<<C as Cycle>::HostCurve, R, <C as ProfiledCycle>::Profile>;
pub(crate) type NestedQuery<C, R> =
    nested_stages::query::Stage<<C as Cycle>::HostCurve, R, <C as ProfiledCycle>::Profile>;
pub(crate) type NestedEval<C, R> =
    nested_stages::eval::Stage<<C as Cycle>::HostCurve, R, <C as ProfiledCycle>::Profile>;

/// The coefficient degrees of the wires `select` picks from stage `S`.
pub(crate) fn degrees<F: Field, R: Rank, S: ragu_circuits::staging::Stage<F, R> + Default>(
    select: impl for<'dst> FnOnce(
        ragu_core::gadgets::Bound<'dst, ragu_circuits::staging::Indexed<F>, S::OutputKind>,
    ) -> Result<Vec<usize>>,
) -> Result<Vec<usize>> {
    Ok(stage_wire_indices::<F, R, S>(select)?
        .into_iter()
        .map(stage_wire_degree::<R>)
        .collect())
}

/// The coordinates of a commitment, which is never the identity.
fn coordinates<P: Affine>(point: P) -> Result<[P::Base; 2]> {
    let (x, y) = point
        .coordinates()
        .ok_or_else(|| Error::InvalidWitness("a commitment is the identity".into()))?;
    Ok([x, y])
}

impl<C: ProfiledCycle> Instance<C> {
    /// The instance of `proof`, with the values the decider derives computed
    /// from its polynomials and the wires read off its stages.
    pub(crate) fn of<R: Rank, const HEADER_SIZE: usize>(proof: &Proof<C, R>) -> Result<Self> {
        let preamble = StageReader::<C::CircuitField, R>::new(&proof[native::RxIndex::Preamble]);
        let child = stage_wire_indices::<_, R, NativePreamble<C, R, HEADER_SIZE>>(|out| {
            let mut wires = Vec::new();
            for child in [&out.left, &out.right] {
                wires.extend(wires_of(&child.unified.x)?);
                wires.extend(wires_of(&child.unified.y)?);
            }
            Ok(wires)
        })?;
        let child: Vec<_> = child.iter().map(|&i| preamble.read(i)).collect();
        let [lx, ly, rx, ry] = child.try_into().expect("four child values");

        let eval = StageReader::<C::CircuitField, R>::new(&proof[native::RxIndex::Eval]);
        let ab = stage_wire_indices::<_, R, NativeEval<C, R, HEADER_SIZE>>(|out| {
            let mut wires = wires_of(&out.evaluations.a_poly)?;
            wires.extend(wires_of(&out.evaluations.b_poly)?);
            Ok(wires)
        })?;
        let [a_at_u, b_at_u] = [eval.read(ab[0]), eval.read(ab[1])];

        let bridge_preamble =
            StageReader::<C::ScalarField, R>::new(&proof[nested::RxIndex::BridgePreamble]);
        let nested_child = stage_wire_indices::<_, R, NestedPreamble<C, R>>(|out| {
            let mut wires = Vec::new();
            for child in [&out.left, &out.right] {
                wires.extend(wires_of(&child.nested.x)?);
                wires.extend(wires_of(&child.nested.y)?);
            }
            Ok(wires)
        })?;
        let nested_child: Vec<_> = nested_child
            .iter()
            .map(|&i| bridge_preamble.read(i))
            .collect();
        let [left_x, left_y, right_x, right_y] =
            nested_child.try_into().expect("four child values");

        let bridge_eval =
            StageReader::<C::ScalarField, R>::new(&proof[nested::RxIndex::BridgeEval]);
        let nested_ab = stage_wire_indices::<_, R, NestedEval<C, R>>(|out| {
            let mut wires = wires_of(&out.nested.a_poly)?;
            wires.extend(wires_of(&out.nested.b_poly)?);
            Ok(wires)
        })?;
        let [nested_a_at_u, nested_b_at_u] = [
            bridge_eval.read(nested_ab[0]),
            bridge_eval.read(nested_ab[1]),
        ];

        Ok(Instance {
            circuit_id: proof.circuit_id(),
            native: native_components::<C::Profile>()
                .map(|component| proof.native_commitment(component))
                .collect(),
            native_registry_xy: proof.native_registry_xy_commitment(),
            native_p: proof.native_p_commitment(),
            online_commitments: proof.online_commitments(),
            step_binding: proof.step_binding.clone(),
            nested: nested_components::<C::Profile>()
                .map(|component| match component {
                    nested::RxComponent::AbA => proof.nested_a_commitment(),
                    nested::RxComponent::AbB => proof.nested_b_commitment(),
                    nested::RxComponent::Rx(index) => proof.nested_rx_commitment(index),
                })
                .collect(),
            nested_registry_xy: proof.nested_registry_xy_commitment(),
            nested_p: proof.nested_p_commitment(),
            nested_challenges_binding: proof.nested_challenges_binding(),
            bridge_alpha: proof.bridge_alpha,
            c: proof.native_c(),
            v: proof.v(),
            nested_c: proof.nested_c(),
            nested_v: proof.nested_v()?,
            nested_mesh_claims: proof.nested_mesh_claims.clone(),
            nested_online_fold: proof.nested_online_fold.clone(),
            native_mesh_claims: proof.native_mesh_claims.clone(),
            native_online_fold: proof.native_online_fold.clone(),
            nested_online_commitments: proof.nested_online_commitments.clone(),
            native_online_commitments: proof.native_online_commitments.clone(),
            left: Child { x: lx, y: ly },
            right: Child { x: rx, y: ry },
            a_at_u,
            b_at_u,
            points_digests: proof.points_digests().to_vec(),
            nested_left: NestedChild {
                x: left_x,
                y: left_y,
            },
            nested_right: NestedChild {
                x: right_x,
                y: right_y,
            },
            nested_a_at_u,
            nested_b_at_u,
        })
    }

    /// A native component's commitment.
    pub(crate) fn native_commitment(&self, component: native::RxComponent) -> C::HostCurve {
        self.native[native_position::<C::Profile>(component)]
    }

    /// A nested component's commitment.
    pub(crate) fn nested_commitment(&self, component: nested::RxComponent) -> C::NestedCurve {
        self.nested[nested_position::<C::Profile>(component)]
    }

    /// A bridge stage's commitment.
    fn bridge(&self, index: nested::RxIndex) -> C::NestedCurve {
        self.nested_commitment(nested::RxComponent::Rx(index))
    }

    /// Absorbs the instance into `transcript`: the circuit id and the step
    /// binding's openings, then every commitment and scalar of each curve,
    /// so that every challenge squeezed afterwards depends on all of it.
    pub(crate) fn absorb<B: SelectableBackend>(
        &self,
        transcript: &mut CycleTranscript<'_, C, B>,
    ) -> Result<()> {
        let mut host = transcript.host();
        for &sum in self
            .native_mesh_claims
            .iter()
            .chain(&self.native_online_fold)
        {
            host.write_scalar(sum)?;
        }
        host.write_scalar(self.circuit_id.omega_j())?;
        for &value in &self.step_binding {
            host.write_scalar(value)?;
        }
        for &point in self
            .native
            .iter()
            .chain([&self.native_registry_xy, &self.native_p])
            .chain(&self.online_commitments)
        {
            host.write_point(point)?;
        }
        let (l, r) = (self.left, self.right);
        for scalar in [self.c, self.v, l.x, l.y, r.x, r.y, self.a_at_u, self.b_at_u]
            .into_iter()
            .chain(self.points_digests.iter().copied())
        {
            host.write_scalar(scalar)?;
        }

        // These coordinates are also the bind_endoscalar common claim target.
        for &point in &self.nested_online_commitments {
            for coordinate in coordinates(point)? {
                host.write_scalar(coordinate)?;
            }
        }
        let mut nested = transcript.nested();
        for &point in self.nested.iter().chain([
            &self.nested_registry_xy,
            &self.nested_p,
            &self.nested_challenges_binding,
        ]) {
            nested.write_point(point)?;
        }
        let (l, r) = (self.nested_left, self.nested_right);
        for scalar in [
            self.bridge_alpha,
            self.nested_c,
            self.nested_v,
            l.x,
            l.y,
            r.x,
            r.y,
            self.nested_a_at_u,
            self.nested_b_at_u,
        ] {
            nested.write_scalar(scalar)?;
        }
        // The same coordinates form the nested collapse target and the
        // nested helper's foreign commitment exports.
        for &point in &self.native_online_commitments {
            for coordinate in coordinates(point)? {
                transcript.write_scalar_limbs(coordinate)?;
            }
        }
        for &scalar in self
            .nested_mesh_claims
            .iter()
            .chain(&self.nested_online_fold)
        {
            transcript.write_scalar_limbs(scalar)?;
        }
        Ok(())
    }

    /// Rederives the fuse's challenges from the bridge commitments on
    /// `transcript`, which must be fresh under the fuse's tag, in the fuse's
    /// schedule. Returns `None` if `pre_beta` lies outside the endoscalar
    /// range.
    pub(crate) fn challenges<B: SelectableBackend>(
        &self,
        transcript: &mut CycleTranscript<'_, C, B>,
    ) -> Result<Option<nested::Challenges<C::CircuitField>>> {
        use nested::RxIndex::*;
        macro_rules! absorb {
            ($bridge:expr) => {
                transcript.nested().write_point(self.bridge($bridge))?
            };
        }
        macro_rules! squeeze {
            () => {
                transcript.host().squeeze_challenge()?
            };
        }
        // The digest of a group of the step's own nested commitments,
        // absorbed as the fuse does (see `native::digest::absorb`).
        macro_rules! digest {
            ($group:expr) => {
                if <C::Profile as crate::profile::Profile>::NATIVE_POINTS_DIGESTED {
                    transcript
                        .host()
                        .write_scalar(self.points_digests[$group])?;
                }
            };
        }
        absorb!(BridgePreamble);
        let w = squeeze!();
        absorb!(BridgeSPrime);
        digest!(0);
        let y = squeeze!();
        let z = squeeze!();
        absorb!(BridgeInnerError);
        let mu = squeeze!();
        absorb!(BridgeOuterError);
        let mu_prime = squeeze!();
        absorb!(BridgeAB);
        digest!(1);
        let x = squeeze!();
        absorb!(BridgeQuery);
        let alpha = squeeze!();
        absorb!(BridgeF);
        digest!(2);
        let u = squeeze!();
        absorb!(BridgeEval);
        let pre_beta = squeeze!();

        if extract_endoscalar(pre_beta).is_err() {
            return Ok(None);
        }
        Ok(Some(nested::Challenges {
            w,
            y,
            z,
            mu,
            mu_prime,
            x,
            alpha,
            u,
            pre_beta,
        }))
    }

    /// The native unified instance under `challenges`.
    pub(crate) fn unified(
        &self,
        challenges: &nested::Challenges<C::CircuitField>,
    ) -> native_unified::Instance<C> {
        use nested::RxIndex::*;
        native_unified::Instance {
            bridge_preamble_commitment: self.bridge(BridgePreamble),
            bridge_hash_commitment: self.bridge(BridgeHash),
            w: challenges.w,
            bridge_s_prime_commitment: self.bridge(BridgeSPrime),
            y: challenges.y,
            z: challenges.z,
            bridge_inner_error_commitment: self.bridge(BridgeInnerError),
            mu: challenges.mu,
            bridge_outer_error_commitment: self.bridge(BridgeOuterError),
            mu_prime: challenges.mu_prime,
            c: self.c,
            bridge_ab_commitment: self.bridge(BridgeAB),
            x: challenges.x,
            bridge_query_commitment: self.bridge(BridgeQuery),
            alpha: challenges.alpha,
            bridge_f_commitment: self.bridge(BridgeF),
            u: challenges.u,
            bridge_eval_commitment: self.bridge(BridgeEval),
            pre_beta: challenges.pre_beta,
            v: self.v,
            nested_challenges_binding: self.nested_challenges_binding,
            nested_p_commitment: self.nested_p,
            nested_a_commitment: self.nested_commitment(nested::RxComponent::AbA),
            nested_b_commitment: self.nested_commitment(nested::RxComponent::AbB),
            nested_registry_xy_commitment: self.nested_registry_xy,
            points_digest_y: self.points_digests[0],
            points_digest_x: self.points_digests[1],
            points_digest_u: self.points_digests[2],
            coverage: Default::default(),
        }
    }

    /// The nested unified instance under `challenges`, as the collapse circuit
    /// serializes it.
    pub(crate) fn nested_unified(
        &self,
        challenges: &nested::Challenges<C::CircuitField>,
    ) -> Result<nested_unified::Instance<C::HostCurve, C::Profile>> {
        use native::RxComponent::*;
        use nested_unified::Exported;
        let exported = nested_unified::exported::<C::Profile>()
            .into_iter()
            .map(|slot| match slot {
                Exported::Rx(rx) => self.native_commitment(Rx(rx)),
                Exported::AbA => self.native_commitment(AbA),
                Exported::AbB => self.native_commitment(AbB),
                Exported::RegistryXy => self.native_registry_xy,
                Exported::P => self.native_p,
                Exported::Online(slot) => self.online_commitments[slot],
            })
            .collect();
        Ok(nested_unified::Instance {
            c: self.nested_c,
            v: self.nested_v,
            x: nested_challenge::<C>(challenges.x)?,
            y: nested_challenge::<C>(challenges.y)?,
            u: nested_challenge::<C>(challenges.u)?,
            exported: ragu_primitives::vec::FixedVec::new(exported)
                .expect("the profile's exported commitments"),
            coverage: Default::default(),
        })
    }

    /// The claims' targets at `y` and the nested `nested_y`, for the step's
    /// encoded `output_header`.
    pub(crate) fn targets<const HEADER_SIZE: usize>(
        &self,
        challenges: &nested::Challenges<C::CircuitField>,
        output_header: &[C::CircuitField],
        y: C::CircuitField,
        nested_y: C::ScalarField,
    ) -> Result<(NativeKy<C::CircuitField>, NestedKy<C::ScalarField>)> {
        let unified = self.unified(challenges);
        let nested_bound = ky::native_bound::<C::Profile, _>(
            |index| self.nested_commitment(nested::RxComponent::Rx(index)),
            |slot| self.nested_online_commitments[slot],
        );
        let nested_online_stages = ky::nested_online_stages::<C::Profile, _>(|index| {
            self.nested_commitment(nested::RxComponent::Rx(index))
        });
        let native = NativeKy {
            c: Some(self.c),
            ..ky::native_ky_of::<C, HEADER_SIZE>(
                ky::NativeParts {
                    output_header,
                    circuit_id: self.circuit_id,
                    step_binding: &self.step_binding,
                    unified: &unified,
                    nested_bound: &nested_bound,
                    nested_online_stages: &nested_online_stages,
                    nested_online_commitments: &self.nested_online_commitments,
                    native_online_fold: &self.native_online_fold,
                    native_mesh_claims: &self.native_mesh_claims,
                },
                y,
            )?
        };
        let native_bound = ky::nested_bound::<C::Profile, _>(
            |index| self.native_commitment(native::RxComponent::Rx(index)),
            |slot| self.online_commitments[slot],
            |slot| self.native_online_commitments[slot],
        );
        let (compute_v, online_helper) = ky::nested_online_ky_of::<C>(
            &self.nested_unified(challenges)?,
            &ky::nested_online_values::<C>(challenges, &self.nested_online_fold)?,
            &ky::native_online_stages::<C::Profile, _>(|index| {
                self.native_commitment(native::RxComponent::Rx(index))
            }),
            &self.native_online_commitments,
            &self.nested_mesh_claims,
            nested_y,
        )?;
        let nested = NestedKy {
            collapse: compute_v,
            online_helper,
            c: self.nested_c,
            binding: ky::binding_ky_of(&native_bound, nested_y)?,
        };
        Ok((native, nested))
    }

    /// Whether the two nested stages the decider recomputes from public data
    /// commit as the instance claims: the challenge stage from the
    /// challenges' lifts and the circuit id, and the `ab` bridge stage from the
    /// native $a$, $b$ and points commitments under `bridge_alpha`.
    pub(crate) fn stages_match<R: Rank, B: Backend>(
        &self,
        challenges: &nested::Challenges<C::CircuitField>,
        generators: &C::NestedGenerators,
    ) -> Result<bool> {
        let Ok(lifts) = challenges.lifts::<C>() else {
            return Ok(false);
        };
        let (challenge_lifts, beta_lift) = lifts.split_at(nested_stages::challenges::NUM);
        let challenge_stage = nested_stages::challenges::Stage::<C::HostCurve, R, C::Profile>::rx(
            C::ScalarField::ZERO,
            &nested_stages::challenges::Witness::new(
                challenge_lifts.try_into().expect("NUM challenge lifts"),
                nested_stages::challenges::is_bootstrap::<C::Profile>(self.circuit_id)?,
                beta_lift[0],
            ),
        )?;
        let ab_bridge = nested_stages::ab::Stage::<C::HostCurve, R, C::Profile>::rx(
            crate::proof::bridge_alpha_power(self.bridge_alpha, nested::RxIndex::BridgeAB),
            &nested_stages::ab::Witness {
                online_points: crate::profile::online::stages::phase_points::<
                    C::Profile,
                    crate::profile::online::stages::Native,
                    2,
                    _,
                >(&self.native_online_commitments),
                a: self.native_commitment(native::RxComponent::AbA),
                b: self.native_commitment(native::RxComponent::AbB),
                native_points_ab: ragu_primitives::vec::FixedVec::from_fn(|_| {
                    self.native_commitment(native::RxComponent::Rx(native::RxIndex::PointsAb))
                }),
            },
        )?;

        // Both stage polynomials are fixed before either commitment is
        // checked. Commit to them together, keeping the two equality checks
        // separate.
        let [challenge_commitment, ab_commitment] =
            B::sparse_commit_batch([&challenge_stage, &ab_bridge], generators)
                .map(C::NestedCurve::from);
        Ok(
            challenge_commitment == self.bridge(nested::RxIndex::ChallengeStage)
                && ab_commitment == self.bridge(nested::RxIndex::BridgeAB),
        )
    }

    /// The native wire claims under `sigma`: the preamble stage holds the
    /// children's values, the query stage the registry's, the eval stage
    /// the registry's and the accumulator's evaluations at $u$, and the
    /// points stages the nested commitments' coordinates.
    pub(crate) fn native_bindings<R: Rank, B: Backend, const HEADER_SIZE: usize>(
        &self,
        challenges: &nested::Challenges<C::CircuitField>,
        registry: &Registry<'_, C::CircuitField, R>,
        sigma: C::CircuitField,
    ) -> Result<Bindings<native::RxComponent, C::CircuitField, R>> {
        use native::{RxComponent::Rx, RxIndex::*};
        type F<C> = <C as Cycle>::CircuitField;
        let (w, x, y, u) = (challenges.w, challenges.x, challenges.y, challenges.u);
        let m = |w, x, y| B::registry_wxy(registry, w, x, y);
        let (l, r) = (self.left, self.right);
        let claim = |poly, degrees: Vec<usize>, values: Vec<F<C>>| {
            Masked::new(poly, degrees, values, sigma)
        };

        let preamble = degrees::<_, R, NativePreamble<C, R, HEADER_SIZE>>(|out| {
            let mut wires = Vec::new();
            for child in [&out.left, &out.right] {
                wires.extend(wires_of(&child.unified.x)?);
                wires.extend(wires_of(&child.unified.y)?);
            }
            Ok(wires)
        })?;
        let preamble = claim(Rx(Preamble), preamble, vec![l.x, l.y, r.x, r.y]);

        let query = degrees::<_, R, NativeQuery<C, R, HEADER_SIZE>>(|out| {
            let mut wires = wires_of(&out.fixed_registry)?;
            wires.extend(wires_of(&out.registry_wxy)?);
            wires.extend(wires_of(&out.registry_xy_at_circuit_id)?);
            for child in [&out.left, &out.right] {
                wires.extend(wires_of(&child.child_registry_xy_at_current_w)?);
                wires.extend(wires_of(&child.current_registry_wy_at_child_x)?);
            }
            Ok(wires)
        })?;
        let evals = B::registry_wxy_over_domain(registry, x, y);
        let log2_n = registry.log2_domain();
        let mut values: Vec<_> = native::InternalCircuitIndex::all::<C::Profile>()
            .into_iter()
            .map(|id| {
                let j = usize::from(id.circuit_index::<C::Profile>()) as u32;
                evals[bit_reverse(j as usize, log2_n)]
            })
            .collect();
        let registry_xy = B::registry_interpolate_xy(registry, evals);
        values.extend([
            B::sparse_eval(&registry_xy, w),
            B::sparse_eval(&registry_xy, self.circuit_id.omega_j()),
            m(w, l.x, l.y),
            m(w, l.x, y),
            m(w, r.x, r.y),
            m(w, r.x, y),
        ]);
        let query = claim(Rx(Query), query, values);

        let eval = degrees::<_, R, NativeEval<C, R, HEADER_SIZE>>(|out| {
            let e = &out.evaluations;
            let mut wires = Vec::new();
            for element in [
                &e.registry_wx0,
                &e.registry_wx1,
                &e.registry_wy,
                &e.a_poly,
                &e.b_poly,
                &e.registry_xy,
            ] {
                wires.extend(wires_of(element)?);
            }
            Ok(wires)
        })?;
        let eval = claim(
            Rx(Eval),
            eval,
            vec![
                m(w, l.x, u),
                m(w, r.x, u),
                m(w, u, y),
                self.a_at_u,
                self.b_at_u,
                B::sparse_eval(&registry_xy, u),
            ],
        );

        // The stage that holds these points is the profile's: the `ab` and
        // `f` points stages, or the walk stage.
        let persistent =
            native_stages::points::persistent_wires::<C::NestedCurve, R, C::Profile>()?;
        let degrees_of = |wires: &[usize]| {
            wires
                .iter()
                .map(|&wire| stage_wire_degree::<R>(wire))
                .collect()
        };
        let [ax, ay] = coordinates(self.nested_commitment(nested::RxComponent::AbA))?;
        let [bx, by] = coordinates(self.nested_commitment(nested::RxComponent::AbB))?;
        let points_ab = claim(
            Rx(persistent.ab.0),
            degrees_of(&persistent.ab.1),
            vec![ax, ay, bx, by],
        );

        let [gx, gy] = coordinates(self.nested_registry_xy)?;
        let points_f = claim(
            Rx(persistent.registry_xy.0),
            degrees_of(&persistent.registry_xy.1),
            vec![gx, gy],
        );

        let masked: [_; super::revdot::claims::NATIVE_BINDINGS] =
            [preamble, query, eval, points_ab, points_f];
        Ok(Bindings {
            masked: masked.into(),
            registry_xy,
        })
    }

    /// The nested wire claims under `sigma`, over the preamble, query and
    /// eval bridge stages.
    pub(crate) fn nested_bindings<R: Rank, B: Backend>(
        &self,
        challenges: &nested::Challenges<C::CircuitField>,
        registry: &Registry<'_, C::ScalarField, R>,
        sigma: C::ScalarField,
    ) -> Result<Bindings<nested::RxComponent, C::ScalarField, R>> {
        use nested::{RxComponent::Rx, RxIndex::*};
        type F<C> = <C as Cycle>::ScalarField;
        let w = nested_challenge::<C>(challenges.w)?;
        let x = nested_challenge::<C>(challenges.x)?;
        let y = nested_challenge::<C>(challenges.y)?;
        let u = nested_challenge::<C>(challenges.u)?;
        let m = |w, x, y| B::registry_wxy(registry, w, x, y);
        let (l, r) = (self.nested_left, self.nested_right);
        let claim = |poly, degrees: Vec<usize>, values: Vec<F<C>>| {
            Masked::new(poly, degrees, values, sigma)
        };

        let preamble = degrees::<_, R, NestedPreamble<C, R>>(|out| {
            let mut wires = Vec::new();
            for child in [&out.left, &out.right] {
                wires.extend(wires_of(&child.nested.x)?);
                wires.extend(wires_of(&child.nested.y)?);
            }
            Ok(wires)
        })?;
        let preamble = claim(Rx(BridgePreamble), preamble, vec![l.x, l.y, r.x, r.y]);

        let query = degrees::<_, R, NestedQuery<C, R>>(|out| {
            let q = &out.nested;
            let mut wires = wires_of(&q.fixed_registry)?;
            wires.extend(wires_of(&q.registry_wxy)?);
            for child in [&q.left, &q.right] {
                wires.extend(wires_of(&child.child_registry_xy_at_current_w)?);
                wires.extend(wires_of(&child.current_registry_wy_at_child_x)?);
            }
            Ok(wires)
        })?;
        let evals = B::registry_wxy_over_domain(registry, x, y);
        let log2_n = registry.log2_domain();
        let mut values: Vec<_> = nested::InternalCircuitIndex::all::<C::Profile>()
            .into_iter()
            .map(|id| {
                let j = usize::from(id.circuit_index::<C::Profile>()) as u32;
                evals[bit_reverse(j as usize, log2_n)]
            })
            .collect();
        let registry_xy = B::registry_interpolate_xy(registry, evals);
        values.extend([
            B::sparse_eval(&registry_xy, w),
            m(w, l.x, l.y),
            m(w, l.x, y),
            m(w, r.x, r.y),
            m(w, r.x, y),
        ]);
        let query = claim(Rx(BridgeQuery), query, values);

        let eval = degrees::<_, R, NestedEval<C, R>>(|out| {
            let e = &out.nested;
            let mut wires = Vec::new();
            for element in [
                &e.registry_wx0,
                &e.registry_wx1,
                &e.registry_wy,
                &e.a_poly,
                &e.b_poly,
                &e.registry_xy,
            ] {
                wires.extend(wires_of(element)?);
            }
            Ok(wires)
        })?;
        let eval = claim(
            Rx(BridgeEval),
            eval,
            vec![
                m(w, l.x, u),
                m(w, r.x, u),
                m(w, u, y),
                self.nested_a_at_u,
                self.nested_b_at_u,
                B::sparse_eval(&registry_xy, u),
            ],
        );

        let masked: [_; super::revdot::claims::NESTED_BINDINGS] = [preamble, query, eval];
        Ok(Bindings {
            masked: masked.into(),
            registry_xy,
        })
    }

    /// The native openings beyond the revdot reduction's, over [`OPENED`]
    /// more polynomials appended at `base`: the registry restriction at a
    /// fresh `w`, where it must equal $m(w, x, y)$, the accumulator's batch
    /// polynomial at $u$, where it must equal $v$, and the accumulator's
    /// $a$ and $b$ at $u$, where they must equal the eval stage's wires.
    pub(crate) fn native_openings<R: Rank, B: Backend>(
        &self,
        challenges: &nested::Challenges<C::CircuitField>,
        registry_xy: &sparse::Polynomial<C::CircuitField, R>,
        w: C::CircuitField,
        base: usize,
    ) -> ([C::HostCurve; OPENED], Vec<OpeningClaim<C::CircuitField>>) {
        let u = challenges.u;
        let claim = |poly, point, value| OpeningClaim { poly, point, value };
        (
            [
                self.native_registry_xy,
                self.native_p,
                self.native_commitment(native::RxComponent::AbA),
                self.native_commitment(native::RxComponent::AbB),
            ],
            vec![
                claim(base, w, B::sparse_eval(registry_xy, w)),
                claim(base + 1, u, self.v),
                claim(base + 2, u, self.a_at_u),
                claim(base + 3, u, self.b_at_u),
            ],
        )
    }

    /// The nested counterpart of [`native_openings`](Self::native_openings),
    /// at the nested $u$ and a fresh nested `w`.
    pub(crate) fn nested_openings<R: Rank, B: Backend>(
        &self,
        challenges: &nested::Challenges<C::CircuitField>,
        registry_xy: &sparse::Polynomial<C::ScalarField, R>,
        w: C::ScalarField,
        base: usize,
    ) -> Result<([C::NestedCurve; OPENED], Vec<OpeningClaim<C::ScalarField>>)> {
        let u = nested_challenge::<C>(challenges.u)?;
        let claim = |poly, point, value| OpeningClaim { poly, point, value };
        Ok((
            [
                self.nested_registry_xy,
                self.nested_p,
                self.nested_commitment(nested::RxComponent::AbA),
                self.nested_commitment(nested::RxComponent::AbB),
            ],
            vec![
                claim(base, w, B::sparse_eval(registry_xy, w)),
                claim(base + 1, u, self.nested_v),
                claim(base + 2, u, self.nested_a_at_u),
                claim(base + 3, u, self.nested_b_at_u),
            ],
        ))
    }
}

#[cfg(test)]
#[path = "../../tests/compression/instance.rs"]
mod tests;
