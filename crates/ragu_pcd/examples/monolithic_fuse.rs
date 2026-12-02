//! Checks selective-stage Fuse pages against a wallet proof at rank 14 with
//! 19 header fields. Run with:
//!
//! `cargo run --profile fast-test -p ragu_pcd --features baked,test-utils --example monolithic_fuse`
//!
//! The experiment replays page claims with the existing wallet proof shape.
//! `check_reference` documents what a passing run shows and what it leaves
//! out. Pass `--aggregator` after `--` to size and register candidate
//! Aggregator pages.

use ragu_circuits::polynomials::{Rank, WalletRank};
use ragu_core::{
    Cycle, Result,
    pasta::{Fp, Pasta},
};
use ragu_pcd::{
    ApplicationBuilder, pasta,
    profile::{
        Aggregator, Standard,
        paging::monolithic::{self, Plan, Section},
    },
};
use ragu_testing::pcd::nontrivial::{Hash2, Merge2, WitnessLeaf};
use rand::{SeedableRng, rngs::StdRng};
use udon::field::Field;

fn report<F>(side: &str, plan: &Plan<F>) {
    println!(
        "{} {side} pages using {} existing stages",
        plan.pages().len(),
        plan.stages().len()
    );
    for (name, from) in plan.moved() {
        let to = &plan.stages()[name];
        println!(
            "  moved {name}: gates {}..{} to {}..{}",
            from.start, from.end, to.start, to.end
        );
    }
    for (index, page) in plan.pages().iter().enumerate() {
        let stages: Vec<_> = page.stages.iter().map(|(name, _)| *name).collect();
        println!(
            "  {:2}  {:4} gates  {:4} local  {:4} constraints  {:3} outputs  {stages:?}",
            index,
            page.occupied(),
            page.gates.len(),
            page.constraints.len(),
            page.outputs.len(),
        );
    }
}

fn pack<F: Field>(sections: &[Section<F>]) -> Result<Plan<F>> {
    let baseline = sections.len();
    let local_gates = sections
        .iter()
        .flat_map(|section| &section.relation.components)
        .map(|component| component.gates.len())
        .sum::<usize>();
    let walks = sections
        .iter()
        .filter(|section| section.step.is_some())
        .count();
    let lower_bound = local_gates
        .div_ceil(WalletRank::blind_gate() - 1)
        .max(walks);
    for count in lower_bound..=baseline + 2 {
        match Plan::build(sections, count) {
            Ok(plan) => return Ok(plan),
            Err(error) => println!("  {count} pages: {error}"),
        }
    }
    Plan::build(sections, baseline + 3)
}

fn main() -> Result<()> {
    let params = pasta::baked();
    if std::env::args().any(|arg| arg == "--aggregator") {
        let source = monolithic::fuse::<Aggregator<19>, 19>(params, 3)?;
        println!(
            "Aggregator Fuse source: {} native + {} nested circuits before paging",
            source.native.len(),
            source.nested.len(),
        );
        let native = pack(&source.native)?;
        let nested = pack(&source.nested)?;
        native.registry::<384>()?;
        nested.registry::<384>()?;
        report("native", &native);
        report("nested", &nested);
        return Ok(());
    }
    let source = monolithic::fuse::<Standard, 19>(params, 3)?;
    println!(
        "Wallet Fuse source: {} native + {} nested circuits",
        source.native.len(),
        source.nested.len(),
    );
    let native = pack(&source.native)?;
    let nested = pack(&source.nested)?;
    report("native", &native);
    report("nested", &nested);

    let poseidon_params = Pasta::circuit_poseidon(params);
    let app = ApplicationBuilder::<Pasta, WalletRank, 19>::new()
        .register(WitnessLeaf { poseidon_params })?
        .register(Hash2 { poseidon_params })?
        .register(Merge2 { poseidon_params })?
        .finalize(params)?;
    let mut rng = StdRng::seed_from_u64(1045);
    let (leaf, _) = app.seed(&mut rng, WitnessLeaf { poseidon_params }, Fp::from(42))?;
    let (node, _) = app.fuse(&mut rng, Hash2 { poseidon_params }, (), leaf.clone(), leaf)?;
    assert!(app.verify_uncompressed(&node, &mut rng)?);
    monolithic::check_reference(&app, &source, &native, &nested, node.proof(), &mut rng)?;
    println!(
        "Checked a reference Fuse assignment on {} native and {} nested pages",
        native.pages().len(),
        nested.pages().len(),
    );
    Ok(())
}
