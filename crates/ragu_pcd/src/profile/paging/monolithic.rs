//! Selective-stage paging of the shared Fuse circuits at rank 14.

use alloc::vec::Vec;
use core::ops::Range;

use ragu_circuits::{
    WithAux,
    paging::{StageComposer, StageRecording},
    polynomials::WalletRank,
    staging::{MultiStage, MultiStageCircuit, Stage},
};
use ragu_core::{
    Cycle, Result,
    maybe::Empty,
    pasta::{Fp, Fq, Pasta},
};
use ragu_primitives::vec::Len;
use udon::field::Field;

use super::{native, nested};
use crate::profile::{Profile, Profiled};

mod placement;
mod reference;
mod replay;
pub use placement::{Page, Plan};
pub use reference::check_reference;
pub use replay::PageCircuit;

const ERROR: &[&str] = &["binding", "preamble", "outer_error", "inner_error"];
const EVAL: &[&str] = &["binding", "preamble", "query", "eval"];
const NATIVE_WALK: &[&str] = &[
    "binding",
    "points_preamble",
    "points_registry_wx",
    "points_ab",
    "points_f",
    "points_walk",
];
const NESTED: &[&str] = &[
    "endoscalar",
    "bridge_hash",
    "points",
    "preamble",
    "s_prime",
    "inner_error",
    "outer_error",
    "ab",
    "query",
    "f",
    "eval",
    "challenges",
];
/// Nested stages that code outside the nested sections finds by their gates,
/// so a plan has to leave them where the source circuits have them.
///
/// The native `batch_eval`, `bind_challenges` and `revdot_fold` sections
/// recompute the `challenges` commitment from the generators at its gates
/// (see [`native::stages::eval::generator_index`]), and those generators
/// are constants of the recorded native relation. An application
/// recomputes the `bridge_hash` commitment at its gates outside any
/// circuit (see [`nested::stages::bridge_hash::digest`]).
const NESTED_PINNED: &[&str] = &["bridge_hash", "challenges"];

/// A recorded section of one side's Fuse relation.
pub struct Section<F> {
    /// The check that emits this section.
    pub name: &'static str,
    /// The walk checkpoint, when this section checks a standalone step.
    pub step: Option<usize>,
    /// The stage identities and gate ranges of the source circuit.
    pub stages: Vec<(&'static str, Range<usize>)>,
    /// The stages among them that a plan must leave at those gates.
    pub pinned: Vec<&'static str>,
    /// The original constraints and outputs, grouped by shared dependencies.
    pub relation: StageRecording<F>,
}

/// The native and nested Fuse relations for a fixed setup.
pub struct Fuse {
    /// Native sections.
    pub native: Vec<Section<Fp>>,
    /// Nested sections.
    pub nested: Vec<Section<Fq>>,
}

fn emit<F, S>(
    composer: &mut StageComposer<F>,
    name: &'static str,
    step: Option<usize>,
    names: &[&'static str],
    pinned: &[&'static str],
    circuit: MultiStage<F, WalletRank, S>,
) -> Result<Section<F>>
where
    F: Field,
    S: MultiStageCircuit<F, WalletRank>,
{
    let relation = composer.emit(names, |dr| {
        circuit.inner().witness(dr, Empty).map(WithAux::into_output)
    })?;
    Ok(Section {
        name,
        step,
        stages: names.iter().copied().zip(S::Last::gate_ranges()).collect(),
        pinned: names
            .iter()
            .copied()
            .filter(|name| pinned.contains(name))
            .collect(),
        relation,
    })
}

/// Records the ordinary rank-14 Fuse circuits with the supplied profile's
/// dimensions. Every section calls that circuit's usual witness synthesis.
/// # Errors
/// Propagates synthesis and stage-recording errors.
pub fn fuse<P: Profile, const H: usize>(
    params: &<Pasta as Cycle>::Params,
    num_application_steps: usize,
) -> Result<Fuse> {
    type C<P> = Profiled<Pasta, P>;
    type Host = <Pasta as Cycle>::HostCurve;
    use native::{RevdotParameters, circuits::*};

    let mut composer = StageComposer::new()?;
    let log2_circuits = native::total_circuit_counts::<P>(num_application_steps).1;
    let mut native = alloc::vec![
        emit(
            &mut composer,
            "transcript",
            None,
            &ERROR[..3],
            &[],
            transcript::Circuit::<C<P>, WalletRank, H, RevdotParameters<P>>::new(
                params,
                log2_circuits
            ),
        )?,
        emit(
            &mut composer,
            "revdot_fold",
            None,
            ERROR,
            &[],
            revdot_fold::Circuit::<C<P>, WalletRank, H, RevdotParameters<P>>::new(params),
        )?,
        emit(
            &mut composer,
            "batch_eval",
            None,
            EVAL,
            &[],
            batch_eval::Circuit::<C<P>, WalletRank, H>::new(params),
        )?,
        emit(
            &mut composer,
            "walk_step.final",
            None,
            NATIVE_WALK,
            &[],
            walk_step::Final::<C<P>, WalletRank>::new(),
        )?,
        emit(
            &mut composer,
            "bind_challenges",
            None,
            EVAL,
            &[],
            bind_challenges::Circuit::<C<P>, WalletRank, H>::new(params),
        )?,
    ];
    for step in 0..native::NumStepCircuits::<P>::len() {
        native.push(emit(
            &mut composer,
            "walk_step",
            Some(step),
            NATIVE_WALK,
            &[],
            walk_step::Circuit::<C<P>, WalletRank>::new(step),
        )?);
    }

    let mut composer = StageComposer::new()?;
    let mut nested = alloc::vec![emit(
        &mut composer,
        "revdot_fold",
        None,
        NESTED,
        NESTED_PINNED,
        MultiStage::new(nested::circuits::revdot_fold::Circuit::<Host, WalletRank, P>::new()),
    )?];
    for step in 0..nested::NumStepCircuits::<P>::len() {
        nested.push(emit(
            &mut composer,
            "walk_step",
            Some(step),
            &NESTED[..3],
            NESTED_PINNED,
            MultiStage::new(nested::circuits::walk_step::Circuit::<Host, WalletRank, P>::new(step)),
        )?);
    }
    Ok(Fuse { native, nested })
}
