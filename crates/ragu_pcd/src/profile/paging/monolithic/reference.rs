//! Check the page prover and claims using traces from a Standard wallet proof.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec,
    vec::Vec,
};

use ragu_circuits::{
    CircuitExt,
    polynomials::{Rank, WalletRank, sparse},
    registry::{CircuitIndex, Registry},
};
use ragu_core::{
    Error, Result,
    pasta::{Fp, Fq, Pasta},
};
use rand::CryptoRng;
use udon::field::Field;

use super::{Fuse, Plan, Section, native, nested};
use crate::{Application, Proof, SelectableBackend, profile::ProfiledCycle};

/// One side of the proof and of the application it was made for.
struct Source<'a, F: Field> {
    /// The registry holding the source circuits.
    registry: &'a Registry<'a, F, WalletRank>,
    /// Each section's own polynomial and its circuit in the registry, in
    /// section order.
    bodies: Vec<(&'a sparse::Polynomial<F, WalletRank>, CircuitIndex)>,
    /// Each stage's polynomial.
    stages: Vec<(&'static str, &'a sparse::Polynomial<F, WalletRank>)>,
}

/// Replays a complete wallet Fuse assignment through selective-stage pages.
/// The proof supplies the original traces and the original walk shape, and
/// the application it was made with supplies the source circuits.
///
/// `fuse` has to be recorded with the application's header size and number
/// of steps.
///
/// A passing check says three things about the proof:
///
/// - Its assignment satisfies every page's claim and mask and every stage's
///   mask. A stage the plan left in place is the proof's own polynomial.
/// - The pages' public outputs are the source circuits'. Each source
///   circuit's own claim holds with them on the proof's polynomials.
/// - A page's claim fails when a wire it reads changes, in each stage it
///   loads and in its own gates, and no mask frees a gate beside the ones
///   it is for.
///
/// It does not say that a Fuse on these pages is sound. The `revdot_fold`,
/// `batch_eval` and `transcript` sections are the source circuits', and
/// they verify children laid out as the source circuits. A Fuse on the
/// pages also has to compute each page's $k(y)$ and fold a claim for each
/// page's mask. No section recorded here does that, so the page counts are
/// for the relation without it.
/// # Errors
/// Propagates synthesis errors and any mismatch in a claim, a mask or a
/// probe.
pub fn check_reference<const HEADER_SIZE: usize, B: SelectableBackend>(
    application: &Application<'_, Pasta, WalletRank, HEADER_SIZE, B>,
    fuse: &Fuse,
    native: &Plan<Fp>,
    nested: &Plan<Fq>,
    proof: &Proof<Pasta, WalletRank>,
    rng: &mut impl CryptoRng,
) -> Result<()> {
    use native::{InternalCircuitIndex as NC, RxIndex as N};
    use nested::{InternalCircuitIndex as QC, RxIndex as Q};
    type P = <Pasta as ProfiledCycle>::Profile;

    let native_bodies = [
        (N::Transcript, NC::TranscriptCircuit),
        (N::RevdotFold, NC::RevdotFoldCircuit),
        (N::BatchEval, NC::BatchEvalCircuit),
        (N::FinalWalkStep, NC::FinalWalkStepCircuit),
        (N::BindChallenges(0), NC::BindChallengesCircuit(0)),
    ]
    .into_iter()
    .chain(
        (0..native::NUM_ENDOSCALING_STEP_CIRCUITS as u32)
            .map(|step| (N::WalkStep(step), NC::WalkStep(step))),
    );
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
    let nested_bodies = [(Q::RevdotFold, QC::RevdotFold)].into_iter().chain(
        (0..nested::NUM_ENDOSCALING_STEP_CIRCUITS as u32)
            .map(|step| (Q::WalkStep(step), QC::WalkStep(step))),
    );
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
        &Source {
            registry: &application.native_registry,
            bodies: native_bodies
                .map(|(rx, circuit)| (&proof[rx], circuit.circuit_index::<P>()))
                .collect(),
            stages: native_stages.map(|(name, rx)| (name, &proof[rx])).into(),
        },
        rng,
    )?;
    check(
        nested,
        &fuse.nested,
        &Source {
            registry: &application.nested_registry,
            bodies: nested_bodies
                .map(|(rx, circuit)| (&proof[rx], circuit.circuit_index::<P>()))
                .collect(),
            stages: nested_stages.map(|(name, rx)| (name, &proof[rx])).into(),
        },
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

/// The polynomial holding a one on a single wire.
fn unit<F: Field>(gate: usize, wire: usize) -> sparse::Polynomial<F, WalletRank> {
    let mut row = [F::ZERO; 4];
    row[wire] = F::ONE;
    stage_at(gate, [row])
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

fn failed(what: String) -> Error {
    Error::InvalidWitness(what.into())
}

fn check<F: Field>(
    plan: &Plan<F>,
    sections: &[Section<F>],
    source: &Source<'_, F>,
    rng: &mut impl CryptoRng,
) -> Result<()> {
    const OUTPUTS: usize = 384;
    // A wire the masks hold to zero wherever a gate is not free: the `b`
    // wire, which unlike `a` and `d` is not free on the blind gate.
    const HELD: usize = 1;
    if source.bodies.len() != sections.len() {
        return Err(Error::Initialization(
            "the proof and the sections differ in their circuits".into(),
        ));
    }
    let stages: BTreeMap<_, _> = source
        .stages
        .iter()
        .map(|&(name, rx)| (name, (rx, rows(rx))))
        .collect();
    let inputs = sections
        .iter()
        .zip(&source.bodies)
        .map(|(section, &(trace, _))| {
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
                    assignment[gate] = stages[name].1(gate);
                }
            }
            let read = rows(trace);
            for (i, &gate) in order.iter().enumerate() {
                assignment[gate] = read(first + i);
            }
            assignment
        })
        .collect::<Vec<_>>();

    let registry = plan.registry::<OUTPUTS>()?;
    let pages = plan.pages();
    let y = F::random(|bytes| rng.fill_bytes(bytes));
    let z = F::random(|bytes| rng.fill_bytes(bytes));
    let mut stage_rxs = BTreeMap::new();
    for (i, (&name, span)) in plan.stages().iter().enumerate() {
        // A stage that stays is the proof's own polynomial, with the
        // commitment the proof has. One that moves is its rows again at the
        // plan's gates, which is a different commitment.
        let rx = match plan.moved().get(name) {
            Some(from) => stage_at(span.start, from.clone().map(&stages[name].1)),
            None => stages[name].0.clone(),
        };
        let mask = registry.circuit_y(CircuitIndex::new(2 * pages.len() + i), y);
        if rx.revdot(&mask) != F::ZERO {
            return Err(failed(format!("monolithic stage {name} failed its mask")));
        }
        // The mask frees the stage's gates and holds the ones beside them.
        // The SYSTEM gate is free in every mask.
        let edges = [span.start - 1, span.start, span.end - 1, span.end];
        for gate in edges.into_iter().filter(|&gate| gate != 0) {
            let free = unit::<F>(gate, HELD).revdot(&mask) == F::ZERO;
            if free != span.contains(&gate) {
                return Err(failed(format!(
                    "monolithic stage {name}'s mask does not match its gates"
                )));
            }
        }
        stage_rxs.insert(name, rx);
    }

    let mut outputs: Vec<_> = sections
        .iter()
        .map(|section| vec![F::ZERO; section.relation.outputs.len()])
        .collect();
    let mut read_packed_wire = false;
    for (i, page) in pages.iter().enumerate() {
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
        for (&(section, output), &value) in page.outputs.keys().zip(&public) {
            outputs[section][output] = value;
        }
        let id = CircuitIndex::new(i);
        let trace = circuit.trace(&assignment)?.into_output();
        let local = registry.assemble(&trace, id, rng)?;
        let mask = registry.circuit_y(CircuitIndex::new(pages.len() + i), y);
        if local.revdot(&mask) != F::ZERO {
            return Err(failed(format!("monolithic page {i} failed its local mask")));
        }
        let mut combined = local;
        combined += &loaded;
        let wiring = registry.circuit_y(id, y);
        let expected = circuit.ky(&public, y)?;
        if claim(&combined, &wiring, z) != expected {
            return Err(failed(format!(
                "monolithic page {i} failed its circuit claim"
            )));
        }

        // The page's claim binds a wire it reads: changing the wire breaks
        // the claim. Stage wires `b` and `c` are the packed gates', so those
        // are tried first.
        let binds = |gate: usize, wire: usize| {
            let mut changed = combined.clone();
            changed += &unit(gate, wire);
            claim(&changed, &wiring, z) != expected
        };
        let forms = || page.constraints.values().chain(page.outputs.values());
        let read_in = |holds: &dyn Fn(usize) -> bool| {
            forms()
                .flatten()
                .filter(|(_, coeff)| *coeff != F::ZERO)
                .map(|&(wire, _)| (wire as usize / 4, wire as usize % 4))
                .filter(|&(gate, _)| holds(gate))
                .min_by_key(|&(_, wire)| !matches!(wire, 1 | 2))
        };
        for (name, span) in &page.stages {
            // The page's own polynomial cannot hold a stage's value, so
            // it cannot cancel a change to the stage's polynomial.
            if unit::<F>(span.start, HELD).revdot(&mask) == F::ZERO {
                return Err(failed(format!(
                    "monolithic page {i}'s mask frees the gates of stage {name}"
                )));
            }
            let Some((gate, wire)) = read_in(&|gate| span.contains(&gate)) else {
                return Err(failed(format!(
                    "monolithic page {i} loads stage {name} and reads none of it"
                )));
            };
            if !binds(gate, wire) {
                return Err(failed(format!(
                    "monolithic page {i} accepted a changed wire of stage {name}"
                )));
            }
            read_packed_wire |= matches!(wire, 1 | 2);
        }
        let local_gates: BTreeSet<_> = page.gates.values().copied().collect();
        if let Some((gate, wire)) = read_in(&|gate| local_gates.contains(&gate))
            && !binds(gate, wire)
        {
            return Err(failed(format!(
                "monolithic page {i} accepted a changed local wire"
            )));
        }
        // Nor can its own polynomial reach past its rows.
        if unit::<F>(circuit.rows(), HELD).revdot(&mask) == F::ZERO {
            return Err(failed(format!(
                "monolithic page {i}'s mask frees a gate after its rows"
            )));
        }
    }
    if !read_packed_wire {
        return Err(failed("reference did not read a packed stage wire".into()));
    }

    // The pages' public outputs are the source circuits'. Each source
    // circuit's claim, on the proof's own polynomials and the registry the
    // proof was made for, holds with the outputs the pages gave it.
    for ((section, &(body, circuit)), outputs) in sections.iter().zip(&source.bodies).zip(&outputs)
    {
        let mut rx = body.clone();
        for (name, _) in &section.stages {
            rx += stages[name].0;
        }
        // As `CircuitExt::ky` evaluates it: the outputs in order from the
        // highest power of $y$, then a constant one.
        let ky = outputs.iter().fold(F::ZERO, |ky, &value| ky * y + value) * y + F::ONE;
        if claim(&rx, &source.registry.circuit_y(circuit, y), z) != ky {
            return Err(failed(format!(
                "the pages' outputs are not those of the source circuit {}",
                section.name
            )));
        }
    }
    Ok(())
}
