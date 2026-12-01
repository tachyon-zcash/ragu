//! Measure selective stage loading on the two decompression circuits.

use alloc::{format, vec::Vec};

use ragu_circuits::{
    Circuit,
    paging::{Pages, Stages, stage_components},
    polynomials::{Rank, WalletRank},
};
use ragu_core::{Cycle, Error, Result, pasta::Pasta};
use udon::field::Field;

use super::{Page, Plan, Section};
use crate::decompress::{
    common::{SideCircuit, tables},
    native::Native,
    nested::Nested,
};

const NATIVE: &[&str] = &[
    "online_input",
    "online_query",
    "instance",
    "messages",
    "lifts",
    "digits",
];
const NESTED: &[&str] = &[
    "online_input",
    "online_query",
    "run_0",
    "run_1",
    "run_2",
    "run_3",
    "run_4",
    "run_5",
    "run_6",
    "run_7",
    "run_8",
    "run_9",
    "run_10",
    "run_11",
    "run_12",
    "run_13",
    "run_14",
    "run_15",
    "run_16",
    "run_17",
    "run_18",
    "run_19",
    "run_20",
    "run_21",
    "run_22",
    "run_23",
    "trailing",
    "lifts",
    "digits",
];

/// Page counts and carry requirements for one side of decompression.
pub struct DecompressionReport {
    /// The native or nested side.
    pub side: &'static str,
    /// The number of pages in the existing registry layout.
    pub original_pages: usize,
    /// The number of pages registered by the experimental layout.
    pub candidate_pages: usize,
    /// Local gates in the largest connected component before introducing carry.
    pub largest_component: usize,
    /// Values carried by the existing checked cuts.
    pub original_carry_slots: usize,
    /// Values carried by the candidate layout.
    pub candidate_carry_slots: usize,
    /// The most gates occupied by a candidate page, including its loaded stages.
    pub peak_gates: usize,
}

/// Records both decompression circuits at wallet rank and tries to repack
/// them over their existing stages. If the original components cannot be
/// placed whole, repacks the checked page circuits, sharing their carry
/// polynomial as another stage. Registers the candidate circuits to check
/// their replay and masks.
///
/// # Errors
///
/// Propagates recording and registration errors, or reports a side for which
/// the greedy packer could not find a layout within the original page count.
pub fn decompression<const H: usize>(
    params: &<Pasta as Cycle>::Params,
) -> Result<[DecompressionReport; 2]> {
    Ok([
        report::<Native, H>("native", NATIVE, params)?,
        report::<Nested, H>("nested", NESTED, params)?,
    ])
}

fn section<F: Field>(
    side: &'static str,
    circuit: &impl Circuit<F>,
    stages: &Stages,
    names: &[&'static str],
) -> Result<Section<F>> {
    if names.len() != stages.spans.len() {
        return Err(Error::Initialization(
            format!("{side} decompression stage names do not match its chain").into(),
        ));
    }
    Ok(Section {
        name: side,
        step: None,
        stages: names.iter().copied().zip(stages.spans.clone()).collect(),
        relation: stage_components(circuit, stages)?,
    })
}

fn pack<F: Field>(sections: &[Section<F>], limit: usize) -> Option<Plan<F>> {
    let gates = sections
        .iter()
        .flat_map(|section| &section.relation.components)
        .map(|component| component.gates.len())
        .sum::<usize>();
    let minimum = gates.div_ceil(WalletRank::blind_gate() - 1).max(1);
    (minimum..=limit).find_map(|pages| Plan::pack_greedily(sections, pages).ok())
}

fn report<S: SideCircuit<Pasta, WalletRank, WalletRank, H>, const H: usize>(
    side: &'static str,
    names: &[&'static str],
    params: &<Pasta as Cycle>::Params,
) -> Result<DecompressionReport> {
    let circuit = S::circuit(tables::<Pasta, S, WalletRank, WalletRank, H>()?, params);
    let original_pages = S::pages::<H>().num_pages();
    let stages = Stages::of::<S::F, WalletRank, S::Circuit<'_>>();
    let whole = section(side, &circuit, &stages, names)?;
    let largest_component = whole
        .relation
        .components
        .iter()
        .map(|component| component.gates.len())
        .max()
        .unwrap_or(0);
    let no_carry = (largest_component < WalletRank::blind_gate())
        .then(|| pack(core::slice::from_ref(&whole), original_pages))
        .flatten();
    drop(whole);
    let checked = Pages::cut(circuit, original_pages)?.check()?;
    let original_carry_slots = checked.pages().report().slots;
    let (plan, candidate_carry_slots) = if let Some(plan) = no_carry {
        (plan, 0)
    } else {
        let mut stages = checked.pages().stages().clone();
        stages.spans.push(stages.carry_gates());
        stages.carry = 0;
        let mut names = names.to_vec();
        names.push("carry");
        let mut sections = Vec::with_capacity(original_pages);
        for index in 0..original_pages - 1 {
            sections.push(section(side, &checked.page(index), &stages, &names)?);
        }
        sections.push(section(side, &checked.last(), &stages, &names)?);
        let plan = pack(&sections, original_pages).ok_or_else(|| {
            Error::Initialization(format!("{side} decompression repacking did not fit").into())
        })?;
        (plan, original_carry_slots)
    };
    plan.registry::<384>()?;
    Ok(DecompressionReport {
        side,
        original_pages,
        candidate_pages: plan.pages.len(),
        largest_component,
        original_carry_slots,
        candidate_carry_slots,
        peak_gates: plan.pages.iter().map(Page::occupied).max().unwrap_or(0),
    })
}
