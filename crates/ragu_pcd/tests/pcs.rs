//! Check the production nested PCS batch against independently constructed expectations.
//!
//! Proofs are built by `Application::fuse`. The tests compare the production batch
//! iterators and proof outputs with explicit expected query lists and batching
//! arithmetic, so a shared ordering bug cannot change both sides of an assertion.
//! The proof-producing properties run in the full test tier; the
//! denominator gadget property stays in the ci tier.

use alloc::{format, string::String, vec, vec::Vec};

use proptest::prelude::*;
use ragu_backend::{Backend, ReferenceBackend};
use ragu_circuits::{
    polynomials::{Rank, sparse},
    registry::CircuitIndex,
    staging::Stage,
};
use ragu_core::{
    Cycle, Result,
    pasta::{Fp, Fq},
};
use ragu_primitives::vec::Len;
use udon::field::Field;

use super::randomizer::{NestedRandomizer, observed};
use crate::{
    Pcd,
    header::Header,
    internal::nested::{self, InternalCircuitIndex, RxIndex, pcs},
    profile::ProfiledCycle,
    proof::recursive_propagation_tests::support::{self, C, R},
};

type Poly = sparse::Polynomial<Fq, R>;
type Commitment = <C as Cycle>::NestedCurve;
type Query<'a> = (String, &'a Poly, Fq);
type Evaluation<'a> = (String, &'a Poly, Commitment);

fn expected_rx_order() -> Vec<RxIndex> {
    use RxIndex::*;

    (0..nested::NumSteps::<crate::profile::Standard>::len())
        .map(|step| EndoscalingStep(step.try_into().unwrap()))
        .chain([
            Collapse,
            ComputeV,
            EndoscalarStage,
            PointsStage,
            BridgePreamble,
            BridgeHash,
            BridgeSPrime,
            BridgeInnerError,
            BridgeOuterError,
            BridgeAB,
            BridgeQuery,
            BridgeF,
            BridgeEval,
            ChallengeStage,
        ])
        .collect()
}

fn expected_circuit_order() -> Vec<InternalCircuitIndex> {
    use InternalCircuitIndex::*;

    (0..nested::NumSteps::<crate::profile::Standard>::len())
        .map(|step| EndoscalingStep(step.try_into().unwrap()))
        .chain([
            Collapse,
            ComputeV,
            EndoscalarStage,
            PointsStage,
            PointsFinalStaged,
            BridgePreamble,
            BridgeHash,
            BridgeSPrime,
            BridgeInnerError,
            BridgeOuterError,
            BridgeAB,
            BridgeQuery,
            BridgeF,
            BridgeEval,
            ChallengeStage,
            ChallengeFinalStaged,
        ])
        .collect()
}

fn check_batch<H: Header<Fp>>(
    app: &support::App,
    parent_pcd: &Pcd<C, R, H>,
    left_pcd: &Pcd<C, R, H>,
    right_pcd: &Pcd<C, R, H>,
    randomizer: &NestedRandomizer<C, R>,
    inputs: &support::Inputs,
) -> Result<()> {
    let (parent, left, right) = (parent_pcd.proof(), left_pcd.proof(), right_pcd.proof());
    let ch = pcs::Challenges {
        w: nested::challenge::<C>(parent.w())?,
        x: nested::challenge::<C>(parent.x())?,
        y: nested::challenge::<C>(parent.y())?,
        z: nested::challenge::<C>(parent.z())?,
        left: pcs::ChildChallenges::of(left)?,
        right: pcs::ChildChallenges::of(right)?,
    };
    let alpha = nested::challenge::<C>(parent.alpha())?;
    let beta = nested::challenge::<C>(parent.pre_beta())?;
    let u = nested::challenge::<C>(parent.u())?;
    let xz = ch.x * ch.z;

    let registry = app.nested_registry.at(ch.w);
    let registry_wx0 = ReferenceBackend::registry_at_x(&registry, ch.left.x);
    let registry_wx1 = ReferenceBackend::registry_at_x(&registry, ch.right.x);
    let registry_wy = ReferenceBackend::registry_at_y(&registry, ch.y);
    let registry_xy = ReferenceBackend::registry_xy(&app.nested_registry, ch.x, ch.y);
    assert!(
        registry_xy
            .iter_coeffs()
            .eq(parent.nested_registry_xy_poly().iter_coeffs()),
        "nested registry_xy is not m_n(W, x_n, y_n)"
    );
    let batch = pcs::Batch {
        left,
        right,
        registry_wx0: &registry_wx0,
        registry_wx1: &registry_wx1,
        registry_wy: &registry_wy,
        registry_xy: parent.nested_registry_xy_poly(),
        a: &parent.nested_a_poly,
        b: &parent.nested_b_poly,
        // The parent's fuse drew these and did not keep them.
        randomizer_a: &randomizer.a,
        randomizer_b: &randomizer.b,
        mask: &randomizer.mask,
    };
    let commit = |poly: &Poly| {
        ReferenceBackend::sparse_commit_to_affine(poly, C::nested_generators(app.params))
    };
    let current = pcs::CurrentCommitments {
        registry_wx0: commit(batch.registry_wx0),
        registry_wx1: commit(batch.registry_wx1),
        registry_wy: commit(batch.registry_wy),
        a: commit(batch.a),
        b: commit(batch.b),
        registry_xy: commit(batch.registry_xy),
        randomizer_a: commit(batch.randomizer_a),
        randomizer_b: commit(batch.randomizer_b),
        mask: commit(batch.mask),
    };
    assert_eq!(current.randomizer_a, randomizer.a_commitment);
    assert_eq!(current.randomizer_b, randomizer.b_commitment);
    assert_eq!(current.mask, randomizer.mask_commitment);

    // Name occurrences, not just polynomials: wx0, wx1, wy and xy each
    // occur at several different points, with different alpha weights.
    let mut queries: Vec<Query<'_>> = [
        ("left.p@left.u", left.nested_p_poly(), ch.left.u),
        ("right.p@right.u", right.nested_p_poly(), ch.right.u),
        ("left.xy@w", left.nested_registry_xy_poly(), ch.w),
        ("right.xy@w", right.nested_registry_xy_poly(), ch.w),
        ("wx0@left.y", batch.registry_wx0, ch.left.y),
        ("wx1@right.y", batch.registry_wx1, ch.right.y),
        ("wx0@y", batch.registry_wx0, ch.y),
        ("wx1@y", batch.registry_wx1, ch.y),
        ("wy@left.x", batch.registry_wy, ch.left.x),
        ("wy@right.x", batch.registry_wy, ch.right.x),
        ("wy@x", batch.registry_wy, ch.x),
        ("xy@w", batch.registry_xy, ch.w),
        ("left.a@xz", &left.nested_a_poly, xz),
        ("left.b@x", &left.nested_b_poly, ch.x),
        ("right.a@xz", &right.nested_a_poly, xz),
        ("right.b@x", &right.nested_b_poly, ch.x),
        ("a@xz", batch.a, xz),
        ("b@x", batch.b, ch.x),
        ("randomizer_a@xz", batch.randomizer_a, xz),
        ("randomizer_b@x", batch.randomizer_b, ch.x),
    ]
    .into_iter()
    .map(|(tag, poly, point)| (tag.into(), poly, point))
    .collect();

    let rx = expected_rx_order();
    let circuits = expected_circuit_order();
    assert_eq!(rx.len(), RxIndex::NUM);
    assert_eq!(circuits.len(), InternalCircuitIndex::NUM);
    let mut evaluated: Vec<Evaluation<'_>> = Vec::new();
    for (side, child) in [("left", left), ("right", right)] {
        for &id in &rx {
            queries.push((format!("{side}.{id:?}@xz"), &child[id], xz));
            evaluated.push((
                format!("{side}.{id:?}"),
                &child[id],
                child.nested_rx_commitment(id),
            ));
        }
        for (tag, poly, commitment) in [
            ("a", &child.nested_a_poly, child.nested_a_commitment()),
            ("b", &child.nested_b_poly, child.nested_b_commitment()),
            (
                "xy",
                child.nested_registry_xy_poly(),
                child.nested_registry_xy_commitment(),
            ),
            ("p", child.nested_p_poly(), child.nested_p_commitment()),
        ] {
            evaluated.push((format!("{side}.{tag}"), poly, commitment));
        }
    }
    for (index, id) in circuits.into_iter().enumerate() {
        // Derive each expected domain point from its position in the test's
        // circuit list, so a reordered production table cannot relabel it.
        assert_eq!(
            usize::from(id.circuit_index::<crate::profile::Standard>()),
            index,
            "{id:?}"
        );
        queries.push((
            format!("xy@{id:?}"),
            batch.registry_xy,
            CircuitIndex::new(index).omega_j(),
        ));
    }
    for (tag, poly, commitment) in [
        ("wx0", batch.registry_wx0, current.registry_wx0),
        ("wx1", batch.registry_wx1, current.registry_wx1),
        ("wy", batch.registry_wy, current.registry_wy),
        ("a", batch.a, current.a),
        ("b", batch.b, current.b),
        ("xy", batch.registry_xy, current.registry_xy),
        ("randomizer_a", batch.randomizer_a, current.randomizer_a),
        ("randomizer_b", batch.randomizer_b, current.randomizer_b),
        ("mask", batch.mask, current.mask),
    ] {
        evaluated.push((format!("current.{tag}"), poly, commitment));
    }

    let actual_queries: Vec<_> = batch.queries(ch).collect();
    assert_eq!(actual_queries.len(), queries.len());
    for ((poly, point), (tag, expected_poly, expected_point)) in
        actual_queries.into_iter().zip(&queries)
    {
        assert!(
            core::ptr::eq(poly, *expected_poly),
            "query polynomial: {tag}"
        );
        assert_eq!(point, *expected_point, "query point: {tag}");
    }
    let actual_evaluated: Vec<_> = batch.evaluated().collect();
    let actual_commitments: Vec<_> = batch.commitments(current).collect();
    assert_eq!(actual_evaluated.len(), evaluated.len());
    assert_eq!(actual_commitments.len(), evaluated.len());
    assert_eq!(1 + evaluated.len(), pcs::NUM_BATCHED_POINTS);
    for ((poly, commitment), (tag, expected_poly, expected_commitment)) in actual_evaluated
        .into_iter()
        .zip(actual_commitments)
        .zip(&evaluated)
    {
        assert!(
            core::ptr::eq(poly, *expected_poly),
            "evaluated polynomial: {tag}"
        );
        assert_eq!(commitment, *expected_commitment, "commitment: {tag}");
    }

    // Check the production eval bridge's stored wires against direct
    // polynomial evaluations. The first two values hold native_eval.
    let values = stage_values::<
        nested::stages::eval::Stage<<C as Cycle>::HostCurve, R, <C as ProfiledCycle>::Profile>,
    >(&parent.bridge_eval_rx);
    assert_eq!(values.len(), 2 + evaluated.len());
    for (value, (tag, poly, _)) in values[2..].iter().zip(&evaluated) {
        assert_eq!(*value, poly.eval(u), "eval bridge: {tag}");
    }

    // Compute the expected f by synthetic division of each p(X) - p(point)
    // by X - point, weighted by alpha^(queries.len() - 1 - i).
    // Application::fuse exercises the production quotient-batching helper;
    // reusing it for this expectation would reproduce its bugs here.
    let mut f = vec![Fq::ZERO; R::num_coeffs()];
    let mut weight = Fq::ONE;
    for (_, poly, point) in queries.iter().rev() {
        let coefficients: Vec<_> = poly.iter_coeffs().collect();
        let mut quotient = Fq::ZERO;
        for degree in (1..coefficients.len()).rev() {
            quotient = coefficients[degree] + *point * quotient;
            f[degree - 1] += weight * quotient;
        }
        weight *= alpha;
    }

    // Compute the expected p_n(X) = beta^m f_n(X) + sum_i beta^(m - 1 - i) p_i(X).
    // Compare it with the production proof's coefficients, evaluation, and
    // walked commitment.
    let mut p = vec![Fq::ZERO; R::num_coeffs()];
    let mut weight = Fq::ONE;
    for (_, poly, _) in evaluated.iter().rev() {
        for (coefficient, value) in p.iter_mut().zip(poly.iter_coeffs()) {
            *coefficient += weight * value;
        }
        weight *= beta;
    }
    for (coefficient, value) in p.iter_mut().zip(f) {
        *coefficient += weight * value;
    }
    let expected_p = Poly::from_coeffs(p);
    assert!(
        expected_p
            .iter_coeffs()
            .eq(parent.nested_p_poly().iter_coeffs()),
        "nested p differs from the expected PCS batch polynomial"
    );
    assert_eq!(expected_p.eval(u), parent.nested_v()?);
    assert_eq!(commit(&expected_p), parent.nested_p_commitment());
    assert!(app.verify_uncompressed(parent_pcd, inputs.verifier_rng())?);

    Ok(())
}

fn check_dummy(app: &support::App) {
    let proof = app.dummy_proof();

    assert_eq!(
        ReferenceBackend::sparse_commit_to_affine(
            proof.nested_p_poly(),
            C::nested_generators(app.params),
        ),
        proof.nested_p_commitment(),
        "a dummy child's nested batch polynomial must match its walked commitment"
    );
}

/// Read the production stage's stored values directly from its polynomial.
/// Stage values occupy successive a/d wires after the ancestor stages; the
/// random alpha is at the system gate.
fn stage_values<S: Stage<Fq, R>>(rx: &sparse::Polynomial<Fq, R>) -> Vec<Fq> {
    let coefficients: Vec<_> = rx.iter_coeffs().collect();
    (0..S::values())
        .map(|i| {
            let gate = S::skip_gates() + i / 2;
            let degree = if i % 2 == 0 {
                2 * R::n() - 1 - gate
            } else {
                4 * R::n() - 1 - gate
            };
            coefficients[degree]
        })
        .collect()
}

mod folding {
    //! Check the production nested accumulator and bridge payloads against child claims.
    //!
    //! Reuse the production claim and folding helpers, then compare their results
    //! with the accumulator and bridge polynomials stored by `Application::fuse`.
    //! The parent's fold uses copied child instances to bind the children's claims.

    use alloc::{borrow::Cow, vec::Vec};

    use ragu_backend::{Backend, ReferenceBackend};
    use ragu_circuits::polynomials::sparse;
    use ragu_core::{Cycle, Result, maybe::Maybe, pasta::Fq};
    use ragu_primitives::{Element, vec::FixedVec};
    use support::{C, R};
    use udon::field::Field;

    use super::{
        super::{
            _05_outer_error::NestedFuseEmulator, claims::NestedFuseProofSource,
            randomizer::NestedRandomizer,
        },
        stage_values, support,
    };
    use crate::{
        Proof,
        internal::{
            nested::{self, claims::KySource},
            revdot::{self, ClaimFolder},
            transcript::{ChallengeMu, ChallengeMuPrime, ChallengeY},
        },
        profile::ProfiledCycle,
    };

    type P = nested::RevdotParameters<crate::profile::Standard>;

    /// The two children's `k(y)` values as plain scalars.
    struct ChildValues {
        left_c: Fq,
        right_c: Fq,
        left_unified: Fq,
        right_unified: Fq,
    }

    impl KySource for ChildValues {
        type Ky = Fq;

        fn raw_c(&self) -> impl Iterator<Item = Fq> {
            [self.left_c, self.right_c].into_iter()
        }

        fn ones(&self) -> impl Iterator<Item = Fq> + Clone {
            [Fq::ONE, Fq::ONE].into_iter()
        }

        fn unified_ky(&self) -> impl Iterator<Item = Fq> + Clone {
            [self.left_unified, self.right_unified].into_iter()
        }

        fn compute_v_ky(&self) -> impl Iterator<Item = Fq> {
            self.unified_ky()
        }
        fn online_helper_ky(&self) -> impl Iterator<Item = Fq> {
            core::iter::empty()
        }

        fn binding_ky(&self) -> impl Iterator<Item = Fq> + Clone {
            core::iter::empty()
        }

        fn zero(&self) -> Fq {
            Fq::ZERO
        }
    }

    type Claims<'a> = revdot::Claims<'a, Cow<'a, sparse::Polynomial<Fq, R>>, Fq, R>;

    /// The children's nested claims at `y` and `z`, in the order
    /// [`build`](nested::claims::build) emits them, with their $k(y)$ values.
    fn child_claims<'a>(
        app: &'a support::App,
        left: &'a Proof<C, R>,
        right: &'a Proof<C, R>,
        y: Fq,
        z: Fq,
    ) -> Result<(Claims<'a>, ChildValues)> {
        let mut nested_claims =
            revdot::Builder::<_, _, _, ReferenceBackend>::new(&app.nested_registry, y, z);
        nested::claims::build::<crate::profile::Standard, _, _>(
            &NestedFuseProofSource { left, right },
            &mut nested_claims,
        )?;
        let unified_ky = |proof: &Proof<C, R>| -> Result<Fq> {
            NestedFuseEmulator::<C>::emulate_wireless(
                (proof.nested_instance()?, y),
                |dr, witness| {
                    let (instance, y) = witness.cast();
                    let y = ChallengeY::new(Element::alloc(dr, &mut (), y)?);
                    let output = nested::unified::Output::<_, ragu_core::pasta::EqAffine>::alloc(
                        dr,
                        &mut (),
                        instance.as_ref(),
                    )?;
                    Ok(*output.ky(dr, &y)?.value().take())
                },
            )
        };
        let children = ChildValues {
            left_c: left.nested_c(),
            right_c: right.nested_c(),
            left_unified: unified_ky(left)?,
            right_unified: unified_ky(right)?,
        };
        Ok((nested_claims.finish(), children))
    }

    /// Whether every nested claim of the two children holds at `y` and `z`.
    pub(super) fn claims_hold(
        app: &support::App,
        left: &Proof<C, R>,
        right: &Proof<C, R>,
        y: Fq,
        z: Fq,
    ) -> Result<bool> {
        let (nested_claims, children) = child_claims(app, left, right, y, z)?;
        Ok(
            nested::claims::ky_values::<crate::profile::Standard, _>(&children)
                .zip(nested_claims.a.iter().zip(nested_claims.b.iter()))
                .all(|(ky, (a, b))| a.revdot(b) == ky),
        )
    }

    pub(super) fn check(
        app: &support::App,
        parent: &Proof<C, R>,
        left: &Proof<C, R>,
        right: &Proof<C, R>,
        randomizer: &NestedRandomizer<C, R>,
    ) -> Result<()> {
        use ragu_primitives::vec::Len;

        let y = nested::challenge::<C>(parent.y())?;
        let z = nested::challenge::<C>(parent.z())?;
        let mu = nested::challenge::<C>(parent.mu())?;
        let mu_prime = nested::challenge::<C>(parent.mu_prime())?;

        let (mut nested_claims, children) = child_claims(app, left, right, y, z)?;

        // Two raw claims, one circuit claim per endoscaling step and per
        // instance circuit per child, and one mask claim per mask
        // folded across both children.
        let steps = crate::internal::endoscalar::num_steps(
            nested::ENDOSCALINGS_PER_STEP,
            nested::NUM_ENDOSCALING_POINTS,
        );
        let circuits = steps + nested::NUM_INSTANCE_CIRCUITS;
        let mask_kinds = nested::InternalCircuitIndex::NUM - circuits;
        assert_eq!(nested_claims.a.len(), 2 + 2 * circuits + mask_kinds);

        // 1. Every nested claim of the children holds at the derived challenges.
        for (i, (ky, (a, b))) in nested::claims::ky_values::<crate::profile::Standard, _>(&children)
            .zip(nested_claims.a.iter().zip(nested_claims.b.iter()))
            .enumerate()
        {
            assert_eq!(a.revdot(b), ky, "nested claim {i} does not hold");
        }

        // The parent folded its randomizer with those claims: the whole
        // claim at the last node of every group but the last, and its a
        // side against zero alone in the last group. Lay the grid out here
        // from that description, apart from the production layout.
        let groups = <P as revdot::Parameters>::NumGroups::len();
        let size = <P as revdot::Parameters>::GroupSize::len();
        assert_eq!(randomizer.c, randomizer.a.revdot(&randomizer.b));
        let zero = sparse::Polynomial::<Fq, R>::default();
        let lay_out = |real: &[Cow<'_, sparse::Polynomial<Fq, R>>],
                       full: &sparse::Polynomial<Fq, R>,
                       half: &sparse::Polynomial<Fq, R>| {
            assert!(real.len() <= (groups - 1) * (size - 1));
            let mut grid = Vec::with_capacity(groups * size);
            for group in real.chunks(size - 1) {
                grid.extend(group.iter().map(|poly| poly.as_ref().clone()));
                grid.resize(grid.len().next_multiple_of(size) - 1, zero.clone());
                grid.push(full.clone());
            }
            while grid.len() < (groups - 1) * size {
                grid.resize(grid.len() + size - 1, zero.clone());
                grid.push(full.clone());
            }
            grid.push(half.clone());
            grid.resize(groups * size, zero.clone());
            grid
        };
        let grid_a = lay_out(&nested_claims.a, &randomizer.a, &randomizer.a);
        let grid_b = lay_out(&nested_claims.b, &randomizer.b, &zero);
        nested_claims.randomize::<P>(Cow::Borrowed(&randomizer.a), &randomizer.b);
        assert_eq!(nested_claims.a.len(), grid_a.len());
        for (i, ((a, b), (expected_a, expected_b))) in nested_claims
            .a
            .iter()
            .zip(nested_claims.b.iter())
            .zip(grid_a.iter().zip(grid_b.iter()))
            .enumerate()
        {
            assert!(a.iter_coeffs().eq(expected_a.iter_coeffs()), "grid a {i}");
            assert!(b.iter_coeffs().eq(expected_b.iter_coeffs()), "grid b {i}");
        }

        // 2. The accumulator is the two-layer fold of those claims.
        let inner_errors = revdot::inner_error_terms::<_, R, P>(&nested_claims.a, &nested_claims.b);
        let a_folded = revdot::fold_inner::<sparse::Polynomial<Fq, R>, _, P>(&nested_claims.a, mu);
        let b_folded = revdot::fold_inner::<sparse::Polynomial<Fq, R>, _, P>(&nested_claims.b, mu);
        let outer_errors = revdot::outer_error_terms::<_, R, P>(&a_folded, &b_folded);
        let collapsed: Vec<_> = a_folded
            .iter()
            .zip(b_folded.iter())
            .map(|(a, b)| a.revdot(b))
            .collect();

        // Check the bridge payloads as well as the fold arithmetic. Reading the
        // stored coefficients catches omitted, reordered or corrupted witness
        // fields even when the accumulator itself is computed correctly.
        assert!(
            inner_errors
                .iter()
                .flat_map(|group| group.iter())
                .any(|v| *v != Fq::ZERO),
            "the fixture must exercise nonzero inner errors"
        );
        assert!(
            outer_errors.iter().any(|v| *v != Fq::ZERO),
            "the fixture must exercise nonzero outer errors"
        );
        assert!(
            collapsed.iter().any(|v| *v != Fq::ZERO),
            "the fixture must exercise nonzero collapsed values"
        );

        // The inner stage starts with two curve points (four coordinates),
        // followed by the error terms in group-major order and then the
        // randomizer's target.
        let inner_values = stage_values::<
            nested::stages::inner_error::Stage<
                <C as Cycle>::HostCurve,
                R,
                <C as ProfiledCycle>::Profile,
            >,
        >(&parent.bridge_inner_error_rx);
        let (stored_inner_errors, stored_c) = inner_values[4..].split_at(inner_values.len() - 5);
        assert!(
            stored_inner_errors
                .iter()
                .eq(inner_errors.iter().flat_map(|group| group.iter())),
            "the inner bridge does not store the fold's error terms"
        );
        assert_eq!(
            stored_c,
            &[randomizer.c],
            "the inner bridge does not store the randomizer's target"
        );

        // The outer stage starts with one curve point, followed by the outer
        // error terms and then one collapsed value per group.
        let outer_values = stage_values::<
            nested::stages::outer_error::Stage<
                <C as Cycle>::HostCurve,
                R,
                <C as ProfiledCycle>::Profile,
            >,
        >(&parent.bridge_outer_error_rx);
        let (stored_outer_errors, stored_collapsed) =
            outer_values[2..].split_at(outer_errors.len());
        assert_eq!(
            stored_outer_errors,
            &outer_errors[..],
            "the outer bridge does not store the fold's error terms"
        );
        assert_eq!(
            stored_collapsed,
            collapsed.as_slice(),
            "the outer bridge does not store the first layer's revdot values"
        );

        for (name, rx, commitment) in [
            (
                "inner",
                parent.bridge_inner_error_rx.as_ref(),
                parent.bridge_inner_error_commitment,
            ),
            (
                "outer",
                parent.bridge_outer_error_rx.as_ref(),
                parent.bridge_outer_error_commitment,
            ),
        ] {
            assert_eq!(
                ReferenceBackend::sparse_commit_to_affine(rx, C::nested_generators(app.params)),
                commitment,
                "the {name} bridge commitment does not match its stored polynomial"
            );
        }

        let a_final = revdot::fold_outer::<_, _, P>(a_folded, mu_prime);
        let b_final = revdot::fold_outer::<_, _, P>(b_folded, mu_prime);
        assert!(
            a_final.iter_coeffs().eq(parent.nested_a_poly.iter_coeffs()),
            "nested a is not the fold of the children's claims"
        );
        assert!(
            b_final.iter_coeffs().eq(parent.nested_b_poly.iter_coeffs()),
            "nested b is not the fold of the children's claims"
        );

        // 3. Its revdot value is what a nested collapse circuit computes from the
        //    error terms and the children's values, layer by layer.
        let expected_c = NestedFuseEmulator::<C>::emulate_wireless(
            (
                (&inner_errors, &outer_errors),
                (mu, mu_prime),
                (
                    (children.left_c, children.right_c),
                    (children.left_unified, children.right_unified),
                ),
            ),
            |dr, witness| {
                let randomizer_c = Element::constant(dr, randomizer.c);
                let (errors, layers, kys) = witness.cast();
                let (inner_errors, outer_errors) = errors.cast();
                let (mu, mu_prime) = layers.cast();
                let (cs, unifieds) = kys.cast();
                let (left_c, right_c) = cs.cast();
                let (left_unified, right_unified) = unifieds.cast();
                let allocator = &mut ();

                let mu = ChallengeMu::new(Element::alloc(dr, allocator, mu)?);
                let mu_prime = ChallengeMuPrime::new(Element::alloc(dr, allocator, mu_prime)?);
                let left_c = Element::alloc(dr, allocator, left_c)?;
                let right_c = Element::alloc(dr, allocator, right_c)?;

                let left_unified = Element::alloc(dr, allocator, left_unified)?;
                let right_unified = Element::alloc(dr, allocator, right_unified)?;
                let ky_source = nested::claims::TwoProofKySource::new(
                    dr,
                    left_c,
                    right_c,
                    left_unified.clone(),
                    right_unified.clone(),
                    left_unified,
                    right_unified,
                    None,
                    None,
                    None,
                    None,
                );
                let mut ky = nested::claims::ky_values::<crate::profile::Standard, _>(&ky_source);

                // The targets over the grid: each group's claims', then the
                // randomizer's, and zeros in the last group.
                let layer1 = ClaimFolder::new(&mu);
                let collapsed = FixedVec::try_from_fn(|i| {
                    let errors = FixedVec::try_from_fn(|j| {
                        Element::alloc(dr, allocator, inner_errors.as_ref().map(|et| et[i][j]))
                    })?;
                    let ky = FixedVec::from_fn(|j| {
                        if i + 1 == groups {
                            Element::zero(dr)
                        } else if j + 1 == size {
                            randomizer_c.clone()
                        } else {
                            ky.next().unwrap()
                        }
                    });
                    layer1.fold_inner::<P>(dr, &errors, &ky)
                })?;

                let outer_errors = FixedVec::try_from_fn(|i| {
                    Element::alloc(dr, allocator, outer_errors.as_ref().map(|et| et[i]))
                })?;
                let layer2 = ClaimFolder::new(&mu_prime);
                let c = layer2.fold_outer::<P>(dr, &outer_errors, &collapsed)?;
                Ok(*c.value().take())
            },
        )?;
        assert_eq!(
            parent.nested_c(),
            expected_c,
            "nested c is not the collapse of the children's claims"
        );

        Ok(())
    }
}

mod denominators {
    //! Exercise the PCD quotient denominator constraints on both Pasta fields.
    //!
    //! These are checking-driver tests at the inversion gadget boundary. They do
    //! not force the production Fiat-Shamir transcript to emit chosen challenges.

    use alloc::vec::Vec;

    use proptest::prelude::*;
    use ragu_circuits::registry::CircuitIndex;
    use ragu_core::{
        Error, Result,
        drivers::Driver,
        maybe::Maybe,
        pasta::{Fp, Fq},
    };
    use ragu_primitives::{Element, Simulator, allocator::Standard};
    use ragu_testing::strategies;
    use udon::field::Field;

    use crate::internal::inverter::Inverter;

    #[derive(Clone, Copy)]
    enum Zero {
        Variable(usize),
        Constant(usize),
    }

    fn batch<F: Field>(
        base: F,
        differences: &[F],
        circuit: CircuitIndex,
        zero: Option<Zero>,
    ) -> Result<()> {
        Simulator::<F>::simulate(base, |dr, witness| {
            let allocator = &mut Standard::new();
            let base_element = Element::alloc(dr, allocator, witness)?;
            let mut inverter = Inverter::with_base(base_element);
            let mut expected = Vec::new();
            for (i, &difference) in differences.iter().enumerate() {
                let value = match zero {
                    Some(Zero::Variable(position) | Zero::Constant(position)) if position == i => {
                        base
                    }
                    _ => base - difference,
                };
                let constant = match zero {
                    Some(Zero::Variable(position)) if position == i => false,
                    Some(Zero::Constant(position)) if position == i => true,
                    _ => i.is_multiple_of(2),
                };
                let index = if constant {
                    inverter.add_constant(dr, value)?
                } else {
                    let value = Element::alloc(dr, allocator, Simulator::<F>::just(|| value))?;
                    inverter.add(dr, &value)?
                };
                assert_eq!(index, expected.len());
                expected.push(base - value);
            }
            let index = inverter.add_circuit(dr, circuit)?;
            assert_eq!(index, expected.len());
            expected.push(base - circuit.omega_j::<F>());
            let inverses = inverter.invert(dr)?;
            assert_eq!(inverses.len(), expected.len());
            for (inverse, difference) in inverses.iter().zip(expected) {
                assert_eq!(**inverse.value().snag() * difference, F::ONE);
            }
            Ok(())
        })?;
        Ok(())
    }

    fn check<F: Field>(differences: &[F], circuit: CircuitIndex, position: usize) -> Result<()> {
        assert!(!differences.is_empty());
        assert!(differences.iter().all(|difference| *difference != F::ZERO));
        Simulator::<F>::simulate(F::ZERO, |dr, witness| {
            let base = Element::alloc(dr, &mut Standard::new(), witness)?;
            assert!(Inverter::with_base(base).invert(dr)?.is_empty());
            Ok(())
        })?;

        let position = position % differences.len();
        let omega = circuit.omega_j::<F>();
        // Zero is a valid base when no denominator vanishes. The second base
        // gives the registry denominator a generated nonzero difference.
        for base in [F::ZERO, omega + differences[0]] {
            batch(base, differences, circuit, None)?;
            for zero in [Zero::Variable(position), Zero::Constant(position)] {
                assert!(matches!(
                    batch(base, differences, circuit, Some(zero)),
                    Err(Error::InvalidWitness(_))
                ));
            }
        }
        // All variable/constant differences remain nonzero; only u - omega_j
        // vanishes. The batch inversion's zero advice must still be constrained.
        assert!(matches!(
            batch(omega, differences, circuit, None),
            Err(Error::InvalidWitness(_))
        ));
        Ok(())
    }

    proptest! {
        #[test]
        fn quotient_inversion_rejects_each_kind_of_zero_denominator(
            native in proptest::collection::vec(strategies::nonzero_prime_field_element::<Fp>(), 1..=32),
            nested in proptest::collection::vec(strategies::nonzero_prime_field_element::<Fq>(), 1..=32),
            circuit in 0u32..=u16::MAX.into(),
            position in any::<usize>(),
        ) {
            let circuit = CircuitIndex::from_u32(circuit);
            check(&native, circuit, position).unwrap();
            check(&nested, circuit, position).unwrap();
        }
    }
}

mod child_openings {
    //! The folded child PCS claims of a terminal proof are bound.
    //!
    //! A root's native `compute_v` reads each child's claimed opening
    //! $p_c(u_c) = v_c$ off the preamble stage and $p_c(u)$ off the eval
    //! stage, and the decider never reads those wires directly. They are
    //! bound all the same: each stage reaches the transcript through its
    //! bridge before the next challenge is squeezed, the preamble before $w$
    //! and the eval stage before $\beta$, and $P$ is the walk over the
    //! constituent commitments, so opening the root's $p$ pins every eval
    //! wire to the real evaluation of its committed polynomial, the
    //! children's included.
    //!
    //! Each wire is edited twice. Recommitting only its stage leaves the
    //! bridge's copy of that commitment stale, which is rejected on its own.
    //! Repairing the bridge copy too leaves no cache or copy stale, only the
    //! transcript that absorbed the old bridge, so that rejection comes from
    //! the binding rather than from a stale commitment. A child that never
    //! ran, presented as an application child, is the forgery those wires
    //! would have to cover; the honest pipeline sets them for it and the root
    //! is still rejected.

    use proptest::prelude::*;
    use ragu_core::{Result, pasta::Fp};
    use ragu_testing::strategies;
    use rand::{SeedableRng, rngs::StdRng};

    use super::support::{self, C, ChildWire, R, Value, dummy_as_value};
    use crate::Proof;

    fn check(app: &support::App, inputs: &support::Inputs, delta: Fp) -> Result<()> {
        let (parent, _, right) = support::fused(app, inputs)?;
        assert!(
            app.verify_uncompressed(&parent, inputs.verifier_rng())?,
            "the honest root verifies"
        );
        let data = *parent.data();
        let rejected = |proof: Proof<C, R>| -> Result<bool> {
            Ok(!app.verify_uncompressed(&proof.carry::<Value>(data), inputs.verifier_rng())?)
        };

        for wire in ChildWire::ALL {
            let mut proof = parent.proof().clone();
            wire.bump(app, &mut proof, delta, true)?;
            assert!(
                rejected(proof.clone())?,
                "{wire:?}: an edited child opening wire must be rejected"
            );
            wire.repair_bridge(app, &mut proof)?;
            assert!(
                rejected(proof)?,
                "{wire:?}: the stage is transcript-bound once its bridge copy is repaired"
            );
        }

        let mut rng = StdRng::seed_from_u64(inputs.proof_seed.wrapping_add(2));
        let root = app
            .fuse(
                &mut rng,
                support::Merge::new(),
                inputs.salt,
                dummy_as_value(app),
                right,
            )?
            .0;
        assert!(
            !app.verify_uncompressed(&root, inputs.verifier_rng())?,
            "a child that never ran must be rejected"
        );
        Ok(())
    }

    #[cfg(ragu_tier_full)]
    mod full {
        use super::*;

        proptest! {
            #![proptest_config(support::config())]

            #[test]
            fn edited_child_openings_reject(
                inputs in support::inputs(),
                delta in strategies::nonzero_prime_field_element::<Fp>(),
            ) {
                support::with_app(|app| check(app, &inputs, delta)).unwrap();
            }
        }
    }
}

mod challenge_stage {
    //! A parent binds the challenge stage its child's nested claims consume.
    //!
    //! No nested circuit constrains a step's challenge stage, which carries
    //! the base-case sign beside the lifts. The step's parent binds it twice:
    //! `bind_beta` holds the commitment the parent walks against the point
    //! the step's native binders exported, and the nested batch opens the
    //! stage polynomial against that walked commitment.
    //!
    //! The edit here isolates those two checks. The stage pads every value
    //! with a $d$-wire that no nested circuit reads, and that the gate leaves
    //! free while its $c$-wire is zero. A child with an edited pad keeps every
    //! nested claim true, which the property asserts, and its native side is
    //! untouched, so only the binding can reject it: `bind_beta` once the
    //! commitment is recomputed, the batch opening while it is left stale.
    //! At the root, which has no parent, the recomputed edit is left to the
    //! decider's challenge-stage equality alone.

    use proptest::prelude::*;
    use ragu_circuits::staging::{StageReader, stage_wire_indices, wires_of};
    use ragu_core::{
        Error, Result,
        pasta::{EqAffine, Fq},
    };
    use ragu_testing::strategies;
    use rand::{SeedableRng, rngs::StdRng};
    use udon::field::Field;

    use super::{
        folding,
        support::{self, C, Cache, R, Value},
    };
    use crate::internal::nested::stages::challenges;

    fn check(app: &support::App, inputs: &support::Inputs, delta: Fq, y: Fq, z: Fq) -> Result<()> {
        let (child, _, _) = support::fused(app, inputs)?;
        let mut rng = StdRng::seed_from_u64(inputs.proof_seed.wrapping_add(3));
        let sibling = support::sibling(app, &child, &mut rng)?;
        for (label, honest) in [("child", &child), ("sibling", &sibling)] {
            assert!(
                app.verify_uncompressed(honest, inputs.verifier_rng())?,
                "the honest {label} verifies"
            );
        }

        let pad =
            stage_wire_indices::<_, R, challenges::Stage<EqAffine, R, crate::profile::Standard>>(
                |stage| wires_of(&stage.base_case.zero),
            )?[0];
        let mut stale = child.proof().clone();
        assert_eq!(
            StageReader::new(&stale.nested_challenges_rx).read(pad),
            Fq::ZERO
        );
        support::set_wires(&mut stale.nested_challenges_rx, &[pad], &[delta]);
        let mut recommitted = stale.clone();
        support::recommit(app, &mut recommitted, Cache::NestedChallenges);

        for (case, forged) in [("recommitted", recommitted), ("stale", stale)] {
            assert!(
                folding::claims_hold(app, &forged, sibling.proof(), y, z)?,
                "{case}: the edit must leave the child's nested claims true"
            );
            assert!(
                !crate::proof::uncompressed::verifier::nested_challenges_match::<C, R>(
                    &forged,
                    &forged.challenges().lifts::<C>()?,
                )?,
                "{case}: the edit must break the root's challenge-stage equality"
            );
            let forged = forged.carry::<Value>(*child.data());
            assert!(
                !app.verify_uncompressed(&forged, inputs.verifier_rng())?,
                "{case}: root"
            );

            // Debug builds return a prover error when the accumulated nested
            // polynomial disagrees with the walk over the cached points.
            if case == "stale" && cfg!(debug_assertions) {
                assert!(matches!(
                    support::descendants(app, &forged, &sibling, &mut rng),
                    Err(Error::InvalidWitness(_))
                ));
                continue;
            }
            for (position, descendant) in support::descendants(app, &forged, &sibling, &mut rng)? {
                assert!(
                    !app.verify_uncompressed(&descendant, inputs.verifier_rng())?,
                    "{case}: {position}"
                );
            }
        }
        Ok(())
    }

    #[cfg(ragu_tier_full)]
    mod full {
        use super::*;

        proptest! {
            #![proptest_config(support::config())]

            #[test]
            fn edited_challenge_stage_rejects_in_descendants(
                inputs in support::inputs(),
                delta in strategies::nonzero_prime_field_element::<Fq>(),
                y in strategies::nonzero_prime_field_element::<Fq>(),
                z in strategies::nonzero_prime_field_element::<Fq>(),
            ) {
                support::with_app(|app| check(app, &inputs, delta, y, z)).unwrap();
            }
        }
    }
}

#[cfg(ragu_tier_full)]
mod full {
    use super::*;

    proptest! {
        #![proptest_config(support::config())]

        #[test]
        fn nested_batch_opens_what_it_claims(inputs in support::inputs()) {
            support::with_app(|app| {
                // The parent's fuse is the last one each helper runs, so the
                // randomizers this thread last drew are the parent's.
                let (parent, left, right) = support::fused(app, &inputs)?;
                let randomizer = observed::last::<C, R>().nested;
                check_batch(app, &parent, &left, &right, &randomizer, &inputs)?;
                folding::check(app, parent.proof(), left.proof(), right.proof(), &randomizer)?;
                let (parent, left, right) = support::unit_fused(app, &inputs)?;
                let randomizer = observed::last::<C, R>().nested;
                check_batch(app, &parent, &left, &right, &randomizer, &inputs)?;
                folding::check(app, parent.proof(), left.proof(), right.proof(), &randomizer)?;
                check_dummy(app);
                Ok::<_, ragu_core::Error>(())
            }).unwrap();
        }
    }
}
