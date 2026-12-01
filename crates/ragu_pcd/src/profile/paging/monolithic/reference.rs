//! Check the page prover and claims using traces from a Standard wallet proof.

use alloc::{collections::BTreeMap, format, vec, vec::Vec};

use ragu_circuits::{
    CircuitExt,
    polynomials::{Rank, WalletRank, sparse},
    registry::CircuitIndex,
};
use ragu_core::{
    Error, Result,
    pasta::{Fp, Fq, Pasta},
};
use rand::CryptoRng;
use udon::field::Field;

use super::{Fuse, Plan, Section, native, nested};
use crate::Proof;

/// Replays a complete wallet Fuse assignment through selective-stage pages.
/// The proof supplies the original traces and the original walk shape. The
/// caller can verify the source proof with its application before replaying it.
/// # Errors
/// Propagates synthesis errors and any mismatch in a page claim or mask.
pub fn check_reference(
    fuse: &Fuse,
    native: &Plan<Fp>,
    nested: &Plan<Fq>,
    proof: &Proof<Pasta, WalletRank>,
    rng: &mut impl CryptoRng,
) -> Result<()> {
    use native::RxIndex as N;
    use nested::RxIndex as Q;

    let native_bodies = [
        N::Transcript,
        N::Fold,
        N::BatchEval,
        N::FinalWalkStep,
        N::BindChallenges(0),
    ]
    .into_iter()
    .chain((0..native::NUM_ENDOSCALING_STEP_CIRCUITS as u32).map(N::WalkStep));
    let native_stages = [
        ("binding", N::PointsBinding),
        ("preamble", N::Preamble),
        ("outer_error", N::OuterError),
        ("inner_error", N::InnerError),
        ("query", N::Query),
        ("eval", N::Eval),
        ("points_preamble", N::PointsPreamble),
        ("points_registry_wx", N::PointsRegistryWx),
        ("points_ab", N::PointsAb),
        ("points_f", N::PointsF),
        ("points_walk", N::PointsWalk),
    ];
    let nested_bodies = [Q::Fold]
        .into_iter()
        .chain((0..nested::NUM_ENDOSCALING_STEP_CIRCUITS as u32).map(Q::WalkStep));
    let nested_stages = [
        ("endoscalar", Q::EndoscalarStage),
        ("bridge_hash", Q::BridgeHash),
        ("points", Q::PointsStage),
        ("preamble", Q::BridgePreamble),
        ("s_prime", Q::BridgeSPrime),
        ("inner_error", Q::BridgeInnerError),
        ("outer_error", Q::BridgeOuterError),
        ("ab", Q::BridgeAB),
        ("query", Q::BridgeQuery),
        ("f", Q::BridgeF),
        ("eval", Q::BridgeEval),
        ("challenges", Q::ChallengeStage),
    ];
    check(
        native,
        &fuse.native,
        native_bodies.map(|id| &proof[id]),
        native_stages.map(|(name, id)| (name, &proof[id])),
        rng,
    )?;
    check(
        nested,
        &fuse.nested,
        nested_bodies.map(|id| &proof[id]),
        nested_stages.map(|(name, id)| (name, &proof[id])),
        rng,
    )?;
    Ok(())
}

fn rows<F: Field>(rx: &sparse::Polynomial<F, WalletRank>) -> impl Fn(usize) -> [F; 4] {
    let coeffs: Vec<_> = rx.iter_coeffs().collect();
    let n = WalletRank::n();
    move |gate| {
        [
            coeffs[2 * n - 1 - gate],
            coeffs[2 * n + gate],
            coeffs[gate],
            coeffs[4 * n - 1 - gate],
        ]
    }
}

fn stage_at<F: Field>(
    start: usize,
    rows: impl IntoIterator<Item = [F; 4]>,
) -> sparse::Polynomial<F, WalletRank> {
    let mut view = sparse::View::trace();
    view.a.resize(start, F::ZERO);
    view.b.resize(start, F::ZERO);
    view.c.resize(start, F::ZERO);
    view.d.resize(start, F::ZERO);
    for [a, b, c, d] in rows {
        view.a.push(a);
        view.b.push(b);
        view.c.push(c);
        view.d.push(d);
    }
    view.build()
}

fn claim<F: Field>(
    rx: &sparse::Polynomial<F, WalletRank>,
    wiring: &sparse::Polynomial<F, WalletRank>,
    z: F,
) -> F {
    let mut rhs = rx.clone();
    rhs.dilate(z);
    rhs += wiring;
    rhs += &WalletRank::tz(z);
    rx.revdot(&rhs)
}

fn check<'a, F: Field>(
    plan: &Plan<F>,
    sections: &[Section<F>],
    traces: impl Iterator<Item = &'a sparse::Polynomial<F, WalletRank>>,
    polys: impl IntoIterator<Item = (&'static str, &'a sparse::Polynomial<F, WalletRank>)>,
    rng: &mut impl CryptoRng,
) -> Result<()> {
    const OUTPUTS: usize = 384;
    let stages: BTreeMap<_, _> = polys
        .into_iter()
        .map(|(name, rx)| (name, rows(rx)))
        .collect();
    let inputs = sections
        .iter()
        .zip(traces)
        .map(|(section, trace)| {
            let first = 1 + section
                .stages
                .iter()
                .map(|(_, span)| span.len())
                .sum::<usize>();
            let order = &section.relation.trace_order;
            let mut assignment = vec![[F::ZERO; 4]; first + order.len()];
            assignment[0][3] = F::ONE;
            for (name, span) in &section.stages {
                for gate in span.clone() {
                    assignment[gate] = stages[name](gate);
                }
            }
            let read = rows(trace);
            for (i, &gate) in order.iter().enumerate() {
                assignment[gate] = read(first + i);
            }
            assignment
        })
        .collect::<Vec<_>>();
    assert_eq!(inputs.len(), sections.len());

    let registry = plan.registry::<OUTPUTS>()?;
    let y = F::random(|bytes| rng.fill_bytes(bytes));
    let z = F::random(|bytes| rng.fill_bytes(bytes));
    let mut stage_rxs = BTreeMap::new();
    for (i, (&name, new_span)) in plan.stages.iter().enumerate() {
        let old_span = sections
            .iter()
            .flat_map(|section| &section.stages)
            .find(|(stage, _)| *stage == name)
            .expect("stage in a source section")
            .1
            .clone();
        let rx = stage_at(new_span.start, old_span.map(&stages[name]));
        let mask = CircuitIndex::new(2 * plan.pages.len() + i);
        if rx.revdot(&registry.circuit_y(mask, y)) != F::ZERO {
            return Err(Error::InvalidWitness(
                format!("monolithic stage {name} failed its mask").into(),
            ));
        }
        stage_rxs.insert(name, rx);
    }

    let mut checked_stage_binding = false;
    for (i, page) in plan.pages.iter().enumerate() {
        let circuit = page.circuit::<OUTPUTS>()?;
        let mut assignment = vec![[F::ZERO; 4]; circuit.rows()];
        let mut loaded = sparse::Polynomial::default();
        for (name, span) in &page.stages {
            let rx = &stage_rxs[name];
            let read = rows(rx);
            loaded += rx;
            for gate in span.clone() {
                assignment[gate] = read(gate);
            }
        }
        for (&(section, gate), &placed) in &page.gates {
            assignment[placed] = inputs[section][gate];
        }
        let public = page
            .outputs
            .keys()
            .map(|&(section, output)| {
                sections[section].relation.outputs[output]
                    .iter()
                    .map(|&(wire, coeff)| {
                        let wire = wire as usize;
                        coeff * inputs[section][wire / 4][wire % 4]
                    })
                    .sum()
            })
            .collect::<Vec<_>>();
        let id = CircuitIndex::new(i);
        let trace = circuit.trace(&assignment)?.into_output();
        let local = registry.assemble(&trace, id, rng)?;
        let mask = registry.circuit_y(CircuitIndex::new(plan.pages.len() + i), y);
        if local.revdot(&mask) != F::ZERO {
            return Err(Error::InvalidWitness(
                format!("monolithic page {i} failed its local mask").into(),
            ));
        }
        let mut combined = local;
        combined += &loaded;
        let wiring = registry.circuit_y(id, y);
        let expected = circuit.ky(&public, y)?;
        if claim(&combined, &wiring, z) != expected {
            return Err(Error::InvalidWitness(
                format!("monolithic page {i} failed its circuit claim").into(),
            ));
        }
        if !checked_stage_binding {
            let staged_wire = page.constraints.values().flatten().find_map(|&(wire, _)| {
                let gate = (wire / 4) as usize;
                // Exercise a wire from the new packed endoscalar gates.
                (matches!(wire % 4, 1 | 2)
                    && page.stages.iter().any(|(_, span)| span.contains(&gate)))
                .then_some((gate, wire as usize % 4))
            });
            if let Some((gate, wire)) = staged_wire {
                let mut row = [F::ZERO; 4];
                row[wire] = F::ONE;
                let delta = stage_at(gate, [row]);
                // A changed stage value breaks the page claim. The page's
                // own mask prevents canceling it with a local assignment.
                combined += &delta;
                if claim(&combined, &wiring, z) == expected || delta.revdot(&mask) == F::ZERO {
                    return Err(Error::InvalidWitness(
                        "monolithic page accepted a changed stage wire".into(),
                    ));
                }
                checked_stage_binding = true;
            }
        }
    }
    if !checked_stage_binding {
        return Err(Error::InvalidWitness(
            "reference did not read a packed stage wire".into(),
        ));
    }
    Ok(())
}
