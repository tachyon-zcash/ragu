//! Repaired substitutions at the recursive proof bindings.
//!
//! Each mutation states which local relation it preserves before checking the
//! production verifier and two generations of production fusion. Rejection is
//! required to be `Ok(false)`; construction errors and panics fail the test.
//! These are current-implementation regressions, not historical exploit replays.

use alloc::{sync::Arc, vec::Vec};

use proptest::prelude::*;
use ragu_backend::{Backend, ReferenceBackend};
use ragu_circuits::{
    Blind, CircuitExt,
    polynomials::{Rank, sparse},
    registry::CircuitIndex,
    staging::{StageExt, StageReader, stage_wire_indices, wires_of},
};
use ragu_core::{
    Cycle, FixedGenerators, Result,
    pasta::{Ep, EpAffine, EqAffine, Fp, Fq},
};
use ragu_primitives::{ENDOSCALAR_BITS, extract_endoscalar};
use ragu_testing::strategies;
use rand::{SeedableRng, rngs::StdRng};
use udon::{
    curve::{Affine, Projective},
    field::Field,
};

use super::recursive_propagation_tests::support::{self, C, HEADER_SIZE, R, Value};
use crate::{
    Proof,
    internal::{
        Side,
        endoscalar::PointsWitness,
        native::{self, stages::points},
        nested::{self, stages::challenges},
    },
};

#[test]
fn persisted_regressions_are_loaded() {
    support::assert_regression_seeds(
        support::config(),
        file!(),
        include_str!("recursive_bindings.proptest-regressions"),
    );
}

fn native_commit(app: &support::App, poly: &sparse::Polynomial<Fp, R>) -> EqAffine {
    ReferenceBackend::sparse_commit_to_affine(poly, C::host_generators(app.params))
}

fn nested_commit(app: &support::App, poly: &sparse::Polynomial<Fq, R>) -> EpAffine {
    ReferenceBackend::sparse_commit_to_affine(poly, C::nested_generators(app.params))
}

/// Check both child slots and every grandparent slot. Rerandomization is checked
/// at the child and at each descendant, with unchanged application data. The
/// generated flag also puts the rerandomized child through the recursive path.
fn check_descendants(
    app: &support::App,
    inputs: &support::Inputs,
    child: &support::TestPcd,
    sibling: &support::TestPcd,
    expected: bool,
    reblind_first: bool,
    label: &str,
) -> Result<()> {
    let mut rng = StdRng::seed_from_u64(inputs.proof_seed.wrapping_add(0x873));
    let verify = |pcd: &support::TestPcd, seed, position: &str| -> Result<()> {
        assert_eq!(
            app.verify_differential(pcd, StdRng::seed_from_u64(seed))?,
            expected,
            "{label}: {position}"
        );
        Ok(())
    };
    verify(child, inputs.verifier_seed, "child")?;
    let reblinded = app.rerandomize(child.clone(), &mut rng)?;
    assert_eq!(reblinded.data(), child.data());
    verify(
        &reblinded,
        inputs.verifier_seed.wrapping_add(1),
        "rerandomized child",
    )?;
    let child = if reblind_first { &reblinded } else { child };
    for (i, (position, descendant)) in support::descendants(app, child, sibling, &mut rng)?
        .into_iter()
        .enumerate()
    {
        let seed = inputs.verifier_seed.wrapping_add(2 + 2 * i as u64);
        verify(&descendant, seed, &position)?;
        let data = *descendant.data();
        let reblinded = app.rerandomize(descendant, &mut rng)?;
        assert_eq!(*reblinded.data(), data);
        verify(&reblinded, seed.wrapping_add(1), &position)?;
    }
    Ok(())
}

mod challenge_binding {
    use super::*;

    fn witness(proof: &Proof<C, R>) -> Result<challenges::Witness<Fq>> {
        let lifts = proof.challenges().lifts::<C>()?;
        Ok(challenges::Witness::new(
            lifts[..challenges::NUM].try_into().unwrap(),
            challenges::is_bootstrap::<crate::profile::Standard>(proof.circuit_id())?,
            lifts[challenges::NUM],
        ))
    }

    /// Whether the challenge binder adds the beta term itself, so that the
    /// proof's binding is the challenge stage's whole commitment rather than
    /// the commitment without its beta term.
    const BINDER_ADDS_BETA: bool =
        <crate::profile::Standard as crate::profile::Profile>::MERGE_NATIVE_HASHES_COLLAPSE;

    fn beta_generator(app: &support::App) -> EpAffine {
        C::nested_generators(app.params).g()[crate::internal::native::stages::eval::generator_index::<
            C,
            R,
        >(
            crate::internal::nested::stages::challenges::BETA_INDEX,
        )]
    }

    /// Repair the stage, its cache, every running binder partial, the exported
    /// binding, and the eval bridge's copy of the changed native eval
    /// commitment. The native transcript challenges deliberately remain the
    /// original ones.
    fn install_lifts(
        app: &support::App,
        proof: &mut Proof<C, R>,
        changed: &challenges::Witness<Fq>,
    ) -> Result<()> {
        let partials = native::stages::eval::BindingPartials::compute::<C, R, ReferenceBackend>(
            app.params, changed,
        );
        proof.nested_challenges_rx =
            challenges::Stage::<EqAffine, R, crate::profile::Standard>::rx(Fq::ZERO, changed)?;
        proof.nested_challenges_commitment.0 = nested_commit(app, &proof.nested_challenges_rx);
        proof.nested_challenges_binding = if BINDER_ADDS_BETA {
            (partials.binding.to_projective() + beta_generator(app) * changed.beta).to_affine()
        } else {
            partials.binding
        };
        let wires =
            stage_wire_indices::<_, R, native::stages::eval::Stage<C, R, HEADER_SIZE>>(|stage| {
                wires_of(&stage.partials)
            })?;
        let values: Vec<_> = partials
            .partials
            .iter()
            .flat_map(|&point| support::coordinates(point))
            .collect();
        support::set_wires(&mut proof.native_eval_rx, &wires, &values);
        proof.native_eval_commitment.0 = native_commit(app, &proof.native_eval_rx);
        let copy = stage_wire_indices::<
            _,
            R,
            nested::stages::eval::Stage<EqAffine, R, crate::profile::Standard>,
        >(|stage| wires_of(&stage.native_eval))?;
        support::set_wires(
            Arc::make_mut(&mut proof.bridge_eval_rx),
            &copy,
            &support::coordinates(proof.native_eval_commitment.0),
        );
        proof.bridge_eval_commitment = nested_commit(app, &proof.bridge_eval_rx);
        assert_complete_binding(app, proof)?;
        Ok(())
    }

    /// This is precisely the equality the parent checks: the binding,
    /// completed with pre_beta unless the binder already added it, is the
    /// challenge stage's commitment.
    fn assert_complete_binding(app: &support::App, proof: &Proof<C, R>) -> Result<()> {
        let beta_term = if BINDER_ADDS_BETA {
            Ep::identity()
        } else {
            beta_generator(app) * nested::challenge::<C>(proof.pre_beta())?
        };
        assert_eq!(
            (proof.nested_challenges_binding.to_projective() + beta_term).to_affine(),
            proof.nested_challenges_commitment(),
            "the repaired parent beta-binding relation must hold"
        );
        Ok(())
    }

    /// The decider's check of a root: its challenge stage is the stage of its
    /// own lifts and headers.
    fn stage_matches(proof: &Proof<C, R>) -> Result<bool> {
        crate::proof::uncompressed::verifier::nested_challenges_match::<C, R>(
            proof,
            &proof.challenges().lifts::<C>()?,
        )
    }

    /// Changes one lift and repairs every cache `install_lifts` lists, so
    /// the parent's beta binding still holds.
    ///
    /// The changed child breaks the decider's challenge-stage equality, which
    /// is asserted on its own here because it is not the only relation to
    /// reject the child: the repaired partials change the eval stage, which
    /// the child's binders and transcript check, and nested circuits read
    /// every lift. Descendants reject the child through their revdot claims.
    /// The pad edit in `pcs_tests::challenge_stage` is the substitution that
    /// only this equality rejects at the root.
    fn check_lifts(
        app: &support::App,
        inputs: &support::Inputs,
        slot: usize,
        delta: Fq,
        reblind_first: bool,
    ) -> Result<()> {
        let (honest, _, _) = support::fused(app, inputs)?;
        let mut rng = inputs.prover_rng();
        let sibling = support::sibling(app, &honest, &mut rng)?;
        assert!(app.verify_differential(&sibling, inputs.verifier_rng())?);
        let (mut control, data) = honest.clone().into_parts();
        install_lifts(app, &mut control, &witness(honest.proof())?)?;
        assert!(stage_matches(&control)?);
        check_descendants(
            app,
            inputs,
            &control.carry::<Value>(data),
            &sibling,
            true,
            reblind_first,
            "unchanged lifts with repaired caches",
        )?;

        let (mut proof, data) = honest.clone().into_parts();
        let original = witness(&proof)?;
        let mut changed = original.clone();
        changed.lifts[slot] += delta;
        install_lifts(app, &mut proof, &changed)?;
        assert_eq!(
            proof.challenges().in_order(),
            honest.proof().challenges().in_order()
        );
        assert_ne!(changed.lifts[slot], original.lifts[slot]);
        assert_ne!(
            proof.nested_challenges_commitment(),
            honest.proof().nested_challenges_commitment()
        );
        assert!(crate::proof::uncompressed::verifier::nested_points_match(
            &proof
        )?);
        assert!(
            !stage_matches(&proof)?,
            "lift {slot}: the changed stage must break the root's equality"
        );
        check_descendants(
            app,
            inputs,
            &proof.carry::<Value>(data),
            &sibling,
            false,
            reblind_first,
            &alloc::format!("lift {slot}"),
        )
    }

    fn check_partials(
        app: &support::App,
        inputs: &support::Inputs,
        bit: u32,
        delta: Fq,
        reblind_first: bool,
    ) -> Result<()> {
        let (honest, _, _) = support::fused(app, inputs)?;
        let mut rng = inputs.prover_rng();
        let sibling = support::sibling(app, &honest, &mut rng)?;
        assert!(app.verify_differential(&sibling, inputs.verifier_rng())?);
        check_descendants(
            app,
            inputs,
            &honest,
            &sibling,
            true,
            reblind_first,
            "honest",
        )?;
        let beta_generator = beta_generator(app);
        let mut mutations = Vec::new();
        for case in ["partial", "pre_beta", "pre_beta_with_compensating_partial"] {
            let (mut proof, data) = honest.clone().into_parts();
            if case == "partial" {
                proof.nested_challenges_binding = (proof.nested_challenges_binding.to_projective()
                    + Ep::generator() * delta)
                    .to_affine();
            } else {
                let old_beta = nested::challenge::<C>(proof.pre_beta())?;
                let old_bits = extract_endoscalar(proof.pre_beta())?;
                // Flip one bit of pre_beta itself, keeping its upper bits. A
                // challenge sits below 2^254 < p, so adding or subtracting the
                // bit's power of two never wraps.
                let flip = Fp::from(2).pow_u64(u64::from(bit));
                proof.pre_beta = if !old_bits.bit(bit as usize) {
                    proof.pre_beta + flip
                } else {
                    proof.pre_beta - flip
                };
                assert_eq!(
                    extract_endoscalar(proof.pre_beta())?,
                    old_bits.flip_bit(bit as usize)
                );
                let new_beta = nested::challenge::<C>(proof.pre_beta())?;
                assert_ne!(new_beta, old_beta);
                if case == "pre_beta_with_compensating_partial" {
                    // A binding without the beta term absorbs the change;
                    // a binding that holds it already agrees unchanged.
                    if !BINDER_ADDS_BETA {
                        proof.nested_challenges_binding =
                            (proof.nested_challenges_binding.to_projective()
                                + beta_generator * (old_beta - new_beta))
                                .to_affine();
                    }
                    // The entire parent binding still agrees, even though the
                    // binding or pre_beta differs from the child's trace.
                    assert_complete_binding(app, &proof)?;
                }
            }
            // The challenge polynomial and every polynomial commitment remain
            // untouched. This is not a stale commitment-cache rejection.
            assert_eq!(
                proof.nested_challenges_commitment(),
                honest.proof().nested_challenges_commitment()
            );
            assert!(
                proof
                    .nested_challenges_rx
                    .iter_coeffs()
                    .eq(honest.proof().nested_challenges_rx.iter_coeffs())
            );
            mutations.push((case, proof.carry::<Value>(data)));
        }
        support::for_each_case(app, mutations, |app, (case, proof)| {
            // Compression holds the stored challenges to the transcript, so a
            // child that differs from the honest proof in its stored `pre_beta`
            // alone is rejected by both verification paths, as are the
            // descendants a parent builds on the stale value.
            check_descendants(app, inputs, &proof, &sibling, false, reblind_first, case)
        })
    }

    proptest! {
        #![proptest_config(support::config())]

        #[test]
        #[ignore = "recursion regression suite: run by the scheduled heavy-tests workflow"]
        fn repaired_lifts_reject_through_parent_and_grandparent(
            inputs in support::inputs(),
            slot in 0usize..challenges::NUM,
            delta in strategies::nonzero_prime_field_element::<Fq>(),
            reblind_first in any::<bool>(),
        ) {
            support::with_app(|app| check_lifts(app, &inputs, slot, delta, reblind_first)).unwrap();
        }

        #[test]
        #[ignore = "recursion regression suite: run by the scheduled heavy-tests workflow"]
        fn partial_and_pre_beta_substitutions_reject_through_two_generations(
            inputs in support::inputs(),
            bit in 0u32..ENDOSCALAR_BITS as u32,
            delta in strategies::nonzero_prime_field_element::<Fq>(),
            reblind_first in any::<bool>(),
        ) {
            support::with_app(|app| check_partials(app, &inputs, bit, delta, reblind_first)).unwrap();
        }
    }
}

type Walk = points::WalkStage<EpAffine, crate::profile::Standard>;

/// The step's own nested commitments as the native walk stage holds them,
/// by the challenge each group is fixed before: the digests' groups.
fn own_groups(proof: &Proof<C, R>) -> Result<[Vec<EpAffine>; 3]> {
    let reader = StageReader::new(&proof.native_points_walk_rx);
    let read = |wires: Vec<usize>| -> Vec<EpAffine> {
        assert!(wires.len().is_multiple_of(2));
        wires
            .chunks_exact(2)
            .map(|pair| {
                EpAffine::from_xy(reader.read(pair[0]), reader.read(pair[1]))
                    .expect("the fixture's staged point must be on curve")
            })
            .collect()
    };
    Ok([
        read(stage_wire_indices::<_, R, Walk>(|stage| {
            wires_of(&stage.own[0].registry_wx)
        })?),
        read(stage_wire_indices::<_, R, Walk>(|stage| {
            wires_of(&stage.own[0].ab)
        })?),
        read(stage_wire_indices::<_, R, Walk>(|stage| {
            wires_of(&stage.own[0].f)
        })?),
    ])
}

/// Recompute the three digests from the walk stage's own points, as a
/// prover that changed one of them would: the digests stand where the
/// three points stages' commitments stood.
fn repair_digests(app: &support::App, proof: &mut Proof<C, R>) -> Result<()> {
    let digests = native::digest::digests_of::<C>(app.params, &own_groups(proof)?)?;
    proof.points_digest_y = digests[0];
    proof.points_digest_x = digests[1];
    proof.points_digest_u = digests[2];
    Ok(())
}

fn walk_inputs(
    proof: &Proof<C, R>,
    left: &Proof<C, R>,
    right: &Proof<C, R>,
) -> Result<points::Inputs<EpAffine, crate::profile::Standard>> {
    let [wx, ab, f] = own_groups(proof)?;
    let mut points = alloc::vec![f[1]];
    points.extend(nested::pcs::child_commitments(left));
    points.extend(nested::pcs::child_commitments(right));
    // The step's own points, in the walk's order: the restrictions and the
    // accumulator, then the fold randomizers and the batch randomizer.
    points.extend([wx[0], wx[1], ab[0], ab[1], ab[2], f[0], wx[2], wx[3], f[2]]);
    let inputs = points::Inputs::from_walk(
        &points,
        ragu_primitives::vec::FixedVec::from_fn(|_| {
            unreachable!("Standard has no online input stage")
        }),
    );
    assert_eq!(
        horner(&points, nested::challenge::<C>(proof.pre_beta())?),
        proof.nested_p_commitment()
    );
    Ok(inputs)
}

fn horner(points: &[EpAffine], beta: Fq) -> EpAffine {
    points
        .iter()
        .fold(Ep::identity(), |acc, point| (acc * beta).add_mixed(point))
        .to_affine()
}

fn native_instance(proof: &Proof<C, R>) -> native::unified::Instance<C> {
    native::unified::Instance {
        bridge_preamble_commitment: proof.bridge_preamble_commitment(),
        bridge_hash_commitment: proof.bridge_hash_commitment(),
        w: proof.w(),
        bridge_s_prime_commitment: proof.bridge_s_prime_commitment(),
        y: proof.y(),
        z: proof.z(),
        bridge_inner_error_commitment: proof.bridge_inner_error_commitment(),
        mu: proof.mu(),
        bridge_outer_error_commitment: proof.bridge_outer_error_commitment(),
        mu_prime: proof.mu_prime(),
        c: proof.native_c(),
        bridge_ab_commitment: proof.bridge_ab_commitment(),
        x: proof.x(),
        bridge_query_commitment: proof.bridge_query_commitment(),
        alpha: proof.alpha(),
        bridge_f_commitment: proof.bridge_f_commitment(),
        u: proof.u(),
        bridge_eval_commitment: proof.bridge_eval_commitment(),
        pre_beta: proof.pre_beta(),
        v: proof.v(),
        nested_challenges_binding: proof.nested_challenges_binding(),
        nested_p_commitment: proof.nested_p_commitment(),
        nested_a_commitment: proof.nested_a_commitment(),
        nested_b_commitment: proof.nested_b_commitment(),
        nested_registry_xy_commitment: proof.nested_registry_xy_commitment(),
        points_digest_y: proof.points_digest_y,
        points_digest_x: proof.points_digest_x,
        points_digest_u: proof.points_digest_u,
        coverage: native::unified::Coverage::default(),
    }
}

/// Preserve each stage's free coefficients while rebuilding the walk and its
/// real circuit traces. Merely changing input coordinates would leave stale arithmetic in the
/// endoscaling steps and would not exercise a Horner-preserving substitution.
/// The endpoint the proof's native walk stage ends at, read from the stage
/// polynomial itself rather than from the cached `P_n` commitment, which no
/// mutation here writes.
fn walked_endpoint(proof: &Proof<C, R>) -> Result<Vec<Fp>> {
    let wires = stage_wire_indices::<_, R, points::WalkStage<EpAffine, crate::profile::Standard>>(
        |stage| wires_of(stage.p()),
    )?;
    let reader = StageReader::new(&proof.native_points_walk_rx);
    Ok(wires.iter().map(|&wire| reader.read(wire)).collect())
}

fn install_walk(
    app: &support::App,
    proof: &mut Proof<C, R>,
    inputs: &points::Inputs<EpAffine, crate::profile::Standard>,
    rng: &mut StdRng,
) -> Result<()> {
    fn blind(poly: &sparse::Polynomial<Fp, R>) -> Blind<Fp> {
        let coeffs: Vec<Fp> = poly.iter_coeffs().collect();
        let n = R::n();
        Blind {
            alpha: coeffs[2 * n - 1],
            gate: [coeffs[n], coeffs[3 * n]],
        }
    }
    proof.native_points_binding_rx =
        <points::BindingStage<EpAffine, crate::profile::Standard> as StageExt<Fp, R>>::rx(
            blind(&proof.native_points_binding_rx),
            &inputs.binding,
        )?;
    proof.native_points_binding_commitment.0 = native_commit(app, &proof.native_points_binding_rx);
    let binding_copy = stage_wire_indices::<
        _,
        R,
        nested::stages::preamble::Stage<EqAffine, R, crate::profile::Standard>,
    >(|stage| wires_of(&stage.native_points_binding))?;
    support::set_wires(
        Arc::make_mut(&mut proof.bridge_preamble_rx),
        &binding_copy,
        &support::coordinates(proof.native_points_binding_commitment.0),
    );
    proof.bridge_preamble_commitment = nested_commit(app, &proof.bridge_preamble_rx);
    let bits = extract_endoscalar(proof.pre_beta())?;
    let walked = inputs.walk();
    let walk = points::WalkWitness::new(
        bits,
        PointsWitness::<
            EpAffine,
            native::NumPoints<crate::profile::Standard>,
            native::Endoscalings<crate::profile::Standard>,
        >::new(bits, &walked),
        inputs,
    );
    assert_eq!(walk.p(), proof.nested_p_commitment());
    assert_eq!(
        horner(&walked, nested::challenge::<C>(proof.pre_beta())?),
        walk.p()
    );
    proof.native_points_walk_rx =
        <points::WalkStage<EpAffine, crate::profile::Standard> as StageExt<Fp, R>>::rx(
            blind(&proof.native_points_walk_rx),
            &walk,
        )?;
    proof.native_points_walk_commitment.0 = native_commit(app, &proof.native_points_walk_rx);
    repair_digests(app, proof)?;
    for step in 0..native::NUM_ENDOSCALING_STEP_CIRCUITS {
        let trace = native::circuits::endoscaling_step::Circuit::<C, R>::new(step)
            .trace(native::circuits::endoscaling_step::Witness {
                inputs,
                walk: &walk,
            })?
            .into_output();
        proof.native_endoscaling_step_rxs[step] = app.native_registry.assemble(
            &trace,
            native::InternalCircuitIndex::EndoscalingStep(step as u32)
                .circuit_index::<crate::profile::Standard>(),
            &mut *rng,
        )?;
        proof.native_endoscaling_step_commitments[step].0 =
            native_commit(app, &proof.native_endoscaling_step_rxs[step]);
    }
    let trace = native::circuits::bind_endoscalar::Circuit::<C, R>::new(app.params)
        .trace(native::circuits::bind_endoscalar::Witness {
            unified: native_instance(proof),
            inputs,
            walk: &walk,
        })?
        .into_output();
    proof.native_bind_endoscalar_rx = app.native_registry.assemble(
        &trace,
        native::InternalCircuitIndex::BindEndoscalarCircuit
            .circuit_index::<crate::profile::Standard>(),
        rng,
    )?;
    proof.native_bind_endoscalar_commitment.0 =
        native_commit(app, &proof.native_bind_endoscalar_rx);
    assert!(crate::proof::uncompressed::verifier::nested_points_match(
        proof
    )?);
    Ok(())
}

mod walk_binding {
    use super::*;

    fn check_input_substitutions(
        app: &support::App,
        inputs: &support::Inputs,
        bridge: usize,
        right_side: bool,
        delta: Fq,
        reblind_first: bool,
    ) -> Result<()> {
        let (honest, left, right) = support::fused(app, inputs)?;
        let mut rng = inputs.prover_rng();
        let sibling = support::sibling(app, &honest, &mut rng)?;
        assert!(app.verify_differential(&sibling, inputs.verifier_rng())?);
        let original_inputs = walk_inputs(honest.proof(), left.proof(), right.proof())?;
        let (mut control, data) = honest.clone().into_parts();
        install_walk(app, &mut control, &original_inputs, &mut rng)?;
        check_descendants(
            app,
            inputs,
            &control.carry::<Value>(data),
            &sibling,
            true,
            reblind_first,
            "unchanged walk with rebuilt traces",
        )?;
        let original = original_inputs.walk();
        let beta = nested::challenge::<C>(honest.proof().pre_beta())?;
        let change = Ep::generator() * delta;
        let num_child_points = points::num_child_points::<crate::profile::Standard>();
        let offset = 1 + usize::from(right_side) * num_child_points;
        // The step's own randomizers follow its six other points.
        let own = 1 + 2 * num_child_points + 6;
        let cases = [
            (
                "bridge",
                offset + nested::RxIndex::BRIDGES[bridge].position::<crate::profile::Standard>(),
            ),
            (
                "challenge",
                offset + nested::RxIndex::ChallengeStage.position::<crate::profile::Standard>(),
            ),
            ("A_n", offset + nested::RxIndex::NUM),
            ("B_n", offset + nested::RxIndex::NUM + 1),
            ("registry_xy", offset + nested::RxIndex::NUM + 2),
            ("P_n", offset + nested::RxIndex::NUM + 3),
            ("the fold randomizer a_r", own),
            ("the fold randomizer b_r", own + 1),
            ("the batch randomizer", own + 2),
        ];
        assert_eq!(own + 3, original.len());
        let mut mutations = Vec::new();
        for (name, index) in cases {
            let mut points = original.clone();
            points[index] = (points[index].to_projective() + change).to_affine();
            // beta^(N-1-index) * change is canceled by the initial
            // point's beta^(N-1) weight. Every other input stays fixed.
            points[0] = (points[0].to_projective()
                - change * beta.invert().unwrap().pow_u64(index as u64))
            .to_affine();
            assert_ne!(points[index], original[index]);
            assert_ne!(points[0], original[0]);
            assert_eq!(horner(&points, beta), honest.proof().nested_p_commitment());
            let changed_inputs = points::Inputs::from_walk(
                &points,
                ragu_primitives::vec::FixedVec::from_fn(|_| {
                    unreachable!("Standard has no online input stage")
                }),
            );
            let (mut proof, data) = honest.clone().into_parts();
            install_walk(app, &mut proof, &changed_inputs, &mut rng)?;
            assert_eq!(proof.nested_v()?, honest.proof().nested_v()?);
            assert_eq!(
                walked_endpoint(&proof)?,
                support::coordinates(honest.proof().nested_p_commitment()),
                "{name}: the rebuilt walk must still end at the committed P_n"
            );
            mutations.push((name, proof.carry::<Value>(data)));
        }
        support::for_each_case(app, mutations, |app, (name, proof)| {
            check_descendants(app, inputs, &proof, &sibling, false, reblind_first, name)
        })
    }

    fn check_registry(
        app: &support::App,
        inputs: &support::Inputs,
        offset: usize,
        delta: Fq,
        reblind_first: bool,
    ) -> Result<()> {
        let (honest, left, right) = support::fused(app, inputs)?;
        let mut rng = inputs.prover_rng();
        let sibling = support::sibling(app, &honest, &mut rng)?;
        assert!(app.verify_differential(&sibling, inputs.verifier_rng())?);
        let original_inputs = walk_inputs(honest.proof(), left.proof(), right.proof())?;
        let (mut control, data) = honest.clone().into_parts();
        install_walk(app, &mut control, &original_inputs, &mut rng)?;
        check_descendants(
            app,
            inputs,
            &control.carry::<Value>(data),
            &sibling,
            true,
            reblind_first,
            "unchanged registry with rebuilt traces",
        )?;
        let (mut proof, data) = honest.clone().into_parts();
        let mut points = original_inputs.walk();
        let w = nested::challenge::<C>(proof.w())?;
        let u = nested::challenge::<C>(proof.u())?;
        let beta = nested::challenge::<C>(proof.pre_beta())?;
        let domain_size = 1usize << app.nested_registry.log2_domain();
        let offset = offset % (R::num_coeffs() - domain_size - 2);
        let queries: Vec<_> = (0..domain_size)
            .map(|i| CircuitIndex::new(i).omega_j())
            .chain([w, u])
            .collect();
        // Vanish at every old opening, including the whole registry domain.
        // The independent expected polynomial remains the fixed registry's
        // restriction at the unchanged x/y, not this edited polynomial.
        let expected = ReferenceBackend::registry_xy(
            &app.nested_registry,
            nested::challenge::<C>(proof.x())?,
            nested::challenge::<C>(proof.y())?,
        );
        assert!(
            expected
                .iter_coeffs()
                .eq(proof.nested_registry_xy_poly.iter_coeffs())
        );
        support::edit(&mut proof.nested_registry_xy_poly, |coefficients| {
            for (degree, value) in [(0, u * w), (1, -u - w), (2, Fq::ONE)] {
                coefficients[offset + degree] -= delta * value;
                coefficients[offset + domain_size + degree] += delta * value;
            }
        });
        assert!(
            !expected
                .iter_coeffs()
                .eq(proof.nested_registry_xy_poly.iter_coeffs())
        );
        for query in queries {
            assert_eq!(
                proof.nested_registry_xy_poly.eval(query),
                expected.eval(query)
            );
        }
        proof.nested_registry_xy_commitment.0 = nested_commit(app, &proof.nested_registry_xy_poly);
        // The restriction is the last of the step's own points before its
        // two fold randomizers and its batch randomizer.
        let registry = points.len() - 4;
        let difference = proof.nested_registry_xy_commitment().to_projective()
            - points[registry].to_projective();
        assert!(!difference.is_identity());
        points[registry] = proof.nested_registry_xy_commitment();
        points[0] = (points[0].to_projective()
            - difference * beta.invert().unwrap().pow_u64(registry as u64))
        .to_affine();
        install_walk(
            app,
            &mut proof,
            &points::Inputs::from_walk(
                &points,
                ragu_primitives::vec::FixedVec::from_fn(|_| {
                    unreachable!("Standard has no online input stage")
                }),
            ),
            &mut rng,
        )?;
        assert_eq!(proof.nested_v()?, honest.proof().nested_v()?);
        assert_eq!(
            walked_endpoint(&proof)?,
            support::coordinates(honest.proof().nested_p_commitment()),
            "the rebuilt walk must still end at the committed P_n"
        );
        check_descendants(
            app,
            inputs,
            &proof.carry::<Value>(data),
            &sibling,
            false,
            reblind_first,
            "late registry with compensated F_n",
        )
    }

    proptest! {
        #![proptest_config(support::config())]

        #[test]
        #[ignore = "recursion regression suite: run by the scheduled heavy-tests workflow"]
        fn substituted_walk_inputs_reject_with_the_same_horner_endpoint(
            inputs in support::inputs(),
            bridge in 0usize..nested::RxIndex::BRIDGES.len(),
            right_side in any::<bool>(),
            delta in strategies::nonzero_prime_field_element::<Fq>(),
            reblind_first in any::<bool>(),
        ) {
            support::with_app(|app| check_input_substitutions(app, &inputs, bridge, right_side, delta, reblind_first)).unwrap();
        }

        #[test]
        #[ignore = "recursion regression suite: run by the scheduled heavy-tests workflow"]
        fn late_registry_substitution_rejects_with_openings_and_endpoint_preserved(
            inputs in support::inputs(),
            offset in any::<usize>(),
            delta in strategies::nonzero_prime_field_element::<Fq>(),
            reblind_first in any::<bool>(),
        ) {
            support::with_app(|app| check_registry(app, &inputs, offset, delta, reblind_first)).unwrap();
        }
    }
}

mod claim_values {
    use super::*;

    /// Move c by an independently chosen delta, rather than rescale A/B while
    /// preserving c. The untouched circuit traces still claim the original fold.
    fn change_c<F: Field>(
        a: &mut sparse::Polynomial<F, R>,
        b: &sparse::Polynomial<F, R>,
        delta: F,
        selector: usize,
    ) {
        let expected = a.revdot(b) + delta;
        let coefficients: Vec<_> = b.iter_coeffs().collect();
        let nonzero: Vec<_> = coefficients
            .iter()
            .enumerate()
            .filter(|(_, value)| **value != F::ZERO)
            .collect();
        let (degree, &value) = nonzero[selector % nonzero.len()];
        support::edit(a, |coefficients| {
            coefficients[R::num_coeffs() - 1 - degree] += delta * value.invert().unwrap();
        });
        assert_eq!(a.revdot(b), expected);
    }

    fn changed(
        app: &support::App,
        original: &Proof<C, R>,
        native_delta: Option<Fp>,
        nested_delta: Option<Fq>,
        selector: usize,
    ) -> Result<Proof<C, R>> {
        let mut proof = original.clone();
        if let Some(delta) = native_delta {
            change_c(
                &mut proof.native_a_poly,
                &proof.native_b_poly,
                delta,
                selector,
            );
            proof.native_a_commitment.0 = native_commit(app, &proof.native_a_poly);
        }
        if let Some(delta) = nested_delta {
            change_c(
                &mut proof.nested_a_poly,
                &proof.nested_b_poly,
                delta,
                selector,
            );
            proof.nested_a_commitment.0 = nested_commit(app, &proof.nested_a_poly);
            let wires = stage_wire_indices::<_, R, Walk>(|stage| wires_of(&stage.own[0].ab.a))?;
            support::set_wires(
                &mut proof.native_points_walk_rx,
                &wires,
                &support::coordinates(proof.nested_a_commitment.0),
            );
            proof.native_points_walk_commitment.0 =
                native_commit(app, &proof.native_points_walk_rx);
            repair_digests(app, &mut proof)?;
        }
        // Repair the deterministic AB bridge too, so this is not a mismatch
        // between a newly committed A and an old cached AB bridge.
        let bridge = nested::stages::ab::Stage::<EqAffine, R, crate::profile::Standard>::rx(
            crate::proof::bridge_alpha_power(proof.bridge_alpha, nested::RxIndex::BridgeAB),
            &nested::stages::ab::Witness {
                online_points: ragu_primitives::vec::FixedVec::from_fn(|_| {
                    unreachable!("Standard has no online auxiliaries")
                }),
                a: proof.native_a_commitment.0,
                b: proof.native_b_commitment.0,
                native_points_ab: ragu_primitives::vec::FixedVec::from_fn(|_| {
                    unreachable!("Standard binds its own points by digests")
                }),
            },
        )?;
        proof.bridge_ab_commitment.0 = nested_commit(app, &bridge);
        proof.bridge_ab_rx.0 = Arc::new(bridge);
        assert_eq!(
            proof.native_c(),
            original.native_c() + native_delta.unwrap_or(Fp::ZERO)
        );
        assert_eq!(
            proof.nested_c(),
            original.nested_c() + nested_delta.unwrap_or(Fq::ZERO)
        );
        assert!(crate::proof::uncompressed::verifier::nested_points_match(
            &proof
        )?);
        Ok(proof)
    }

    /// Bootstrap's own sign is +1, but its unit output is an ordinary child of
    /// the next application step. Changing its accumulator must not evade that
    /// step's claim checks. The permitted local c exemption is tested separately
    /// by base_case_combinations::both_collapse_guards_confine_the_base_case_to_bootstrap.
    fn check_bootstrap(
        app: &support::App,
        inputs: &support::Inputs,
        child: support::UnitPcd,
        sibling: &support::TestPcd,
        expected: bool,
        reblind_first: bool,
        label: &str,
    ) -> Result<()> {
        let mut rng = inputs.prover_rng();
        assert_eq!(
            app.verify_differential(&child, inputs.verifier_rng())?,
            expected,
            "{label}: bootstrap"
        );
        let reblinded = app.rerandomize(child.clone(), &mut rng)?;
        assert_eq!(
            app.verify_differential(&reblinded, inputs.verifier_rng())?,
            expected,
            "{label}: rerandomized bootstrap"
        );
        let child = if reblind_first { reblinded } else { child };
        for side in [Side::Left, Side::Right] {
            let parent = match side {
                Side::Left => {
                    app.fuse(
                        &mut rng,
                        support::UnitLeft::new(),
                        inputs.salt,
                        child.clone(),
                        sibling.clone(),
                    )?
                    .0
                }
                Side::Right => {
                    app.fuse(
                        &mut rng,
                        support::UnitRight::new(),
                        inputs.salt,
                        sibling.clone(),
                        child.clone(),
                    )?
                    .0
                }
            };
            support::assert_copied_endpoints(parent.proof(), child.proof(), side)?;
            assert_eq!(
                app.verify_differential(&parent, inputs.verifier_rng())?,
                expected,
                "{label}: bootstrap parent {side:?}"
            );
            let reblinded = app.rerandomize(parent.clone(), &mut rng)?;
            assert_eq!(
                app.verify_differential(&reblinded, inputs.verifier_rng())?,
                expected,
                "{label}: rerandomized bootstrap parent {side:?}"
            );
            for grandparent_side in [Side::Left, Side::Right] {
                let (left, right) = match grandparent_side {
                    Side::Left => (parent.clone(), sibling.clone()),
                    Side::Right => (sibling.clone(), parent.clone()),
                };
                let grandparent = app
                    .fuse(&mut rng, support::Merge::new(), inputs.salt, left, right)?
                    .0;
                support::assert_copied_endpoints(
                    grandparent.proof(),
                    parent.proof(),
                    grandparent_side,
                )?;
                assert_eq!(
                    app.verify_differential(&grandparent, inputs.verifier_rng())?,
                    expected,
                    "{label}: bootstrap grandparent {grandparent_side:?} / parent {side:?}"
                );
                let reblinded = app.rerandomize(grandparent, &mut rng)?;
                assert_eq!(
                    app.verify_differential(&reblinded, inputs.verifier_rng())?,
                    expected,
                    "{label}: rerandomized bootstrap grandparent {grandparent_side:?} / parent {side:?}"
                );
            }
        }
        Ok(())
    }

    fn check_claims(
        app: &support::App,
        inputs: &support::Inputs,
        native_delta: Fp,
        nested_delta: Fq,
        selector: usize,
        reblind_first: bool,
    ) -> Result<()> {
        let (honest, _, _) = support::fused(app, inputs)?;
        let bootstrap = app.bootstrap_pcd();
        let mut rng = inputs.prover_rng();
        let sibling = support::sibling(app, &honest, &mut rng)?;
        assert!(app.verify_differential(&sibling, inputs.verifier_rng())?);
        let sign =
            stage_wire_indices::<_, R, challenges::Stage<EqAffine, R, crate::profile::Standard>>(
                |stage| wires_of(&stage.base_case.lift),
            )?[0];
        assert_eq!(
            StageReader::new(&honest.proof().nested_challenges_rx).read(sign),
            -Fq::ONE
        );
        assert_eq!(
            StageReader::new(&bootstrap.proof().nested_challenges_rx).read(sign),
            Fq::ONE
        );
        check_descendants(
            app,
            inputs,
            &honest,
            &sibling,
            true,
            reblind_first,
            "honest",
        )?;
        enum ChildKind {
            Fused,
            Bootstrap,
        }

        let mutations = [
            ("c", Some(native_delta), None),
            ("c_n", None, Some(nested_delta)),
            ("c and c_n", Some(native_delta), Some(nested_delta)),
        ]
        .into_iter()
        .flat_map(|case| [(ChildKind::Fused, case), (ChildKind::Bootstrap, case)]);

        // The fused honest control has initialized the neutral proof. Each
        // remaining chain starts its own RNG and can share that cache, so the
        // two child kinds need not run consecutively on the same worker.
        let cases = core::iter::once((ChildKind::Bootstrap, ("honest", None, None)))
            .chain(mutations)
            .collect::<Vec<_>>();
        support::for_each_case(
            app,
            cases,
            |app, (kind, (label, native, nested))| match kind {
                ChildKind::Fused => {
                    let proof = changed(app, honest.proof(), native, nested, selector)?;
                    check_descendants(
                        app,
                        inputs,
                        &proof.carry::<Value>(*honest.data()),
                        &sibling,
                        false,
                        reblind_first,
                        label,
                    )
                }
                ChildKind::Bootstrap => {
                    let expected = native.is_none() && nested.is_none();
                    let child = if expected {
                        bootstrap.clone()
                    } else {
                        changed(app, bootstrap.proof(), native, nested, selector)?.carry::<()>(())
                    };
                    check_bootstrap(app, inputs, child, &sibling, expected, reblind_first, label)
                }
            },
        )
    }

    proptest! {
        #![proptest_config(support::config())]

        #[test]
        #[ignore = "recursion regression suite: run by the scheduled heavy-tests workflow"]
        fn independent_c_and_c_n_substitutions_reject_with_both_base_case_signs(
            inputs in support::inputs(),
            native_delta in strategies::nonzero_prime_field_element::<Fp>(),
            nested_delta in strategies::nonzero_prime_field_element::<Fq>(),
            selector in any::<usize>(),
            reblind_first in any::<bool>(),
        ) {
            support::with_app(|app| check_claims(app, &inputs, native_delta, nested_delta, selector, reblind_first)).unwrap();
        }
    }
}
