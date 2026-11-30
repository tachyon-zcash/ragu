//! Paging: one circuit proven as several.
//!
//! An *unpaged circuit* is a multi-stage circuit that is written once,
//! whole, and needs more gates than a polynomial holds ([`Pageable`]). It
//! loads its stages, allocates gates of its own, enforces linear
//! constraints over the stages' wires and its own, and returns its public
//! output. Paging cuts it into *paged circuits*, or *pages*: ordinary
//! multi-stage circuits ([`PagedCircuit`], and [`LastPagedCircuit`] for
//! the one that returns the public output) that each hold some of its
//! gates and enforce some of its constraints. A page has its own trace polynomial,
//! wiring polynomial and revdot claim, and nothing downstream needs to
//! know it is a piece of something larger.
//!
//! Every page loads the stages the unpaged circuit loads, and then one
//! more: the *carry stage* ([`CarryStage`]), the memory the pages share. A
//! value that one page holds and another reads is copied to a slot of it.
//!
//! The *pager* (the `pager` module) chooses the page of each gate and of
//! each constraint, and with them what the carry stage holds. It places
//! the circuit's gates in an order, that in which the circuit allocates
//! them or one that puts a gate allocated long before its use beside the
//! gates it feeds, and gives each page a run of them. It gives the same
//! pages each time it runs on a circuit, and none of its choices is
//! trusted: [`Pages::check`] holds its pages to the unpaged circuit (see
//! [Invariants](#invariants)).
//!
//! It weighs a cut by what the cut would carry were it the only one: the
//! distinct linear combinations, up to scale, that the constraints past it
//! name of the gates before it, the public output's among them, which the
//! last page holds. A carry slot holds one such combination, however many
//! wires it is of, so the weight follows the slots a cut takes and not the
//! wires named across it. It cuts the gates in the order the circuit
//! allocates them first, and takes that cut if the slots its pages
//! actually take fit the carry stage. Only where they do not does it look
//! for a cut in the orders that put a gate beside the gates it feeds, and
//! take the one whose pages take the fewest slots, if those fit.
//!
//! The pager runs twice on a circuit. A *census pass*, offline, cuts the
//! circuit to find how many pages it takes and how many values its pages
//! carry; the two numbers are then written in code. *Registration-time
//! paging* cuts the circuit again with those numbers, each time a registry
//! is built, checks the pages and registers them. So the cut itself is
//! written nowhere.
//!
//! # Layout
//!
//! A page's polynomial holds, in gate order ([`Layout`]):
//!
//! ```text
//! gate 0   | the circuit's stages | carry stage   | the page's own gates
//! SYSTEM   | the same gates as    | same gates    | up to the last gate a
//!          | in the circuit       | on every page | polynomial holds
//! ```
//!
//! The circuit's stages are polynomials of their own, each holding its
//! values at fixed gates, one stage after another ([`Stages::spans`]).
//! Every page loads every one of them, where the circuit has them. The
//! carry stage is one more stage, which paging adds after the circuit's
//! last and every page loads. A page is a multi-stage
//! circuit whose last stage it is, so a page's own gates start where it
//! ends.
//!
//! Of a page's own gates, those no routine allocates come first: with the
//! stages' gates they are the page's root segment. The gates of each
//! routine the page calls are a segment of their own, which a floor
//! planner places after it, as it does for any circuit that calls
//! routines.
//!
//! The carry stage's size is the unpaged circuit's to state
//! ([`Pageable::Carry`]): a circuit that carries more values between its
//! pages than the stage holds is not cut.
//!
//! # Carrying
//!
//! A constraint is *homed* on the last page it names a wire of. What it
//! names on an earlier page is a linear combination of that page's wires:
//! that page holds a slot of the carry stage equal to the combination, and
//! the home page reads the slot in its place. Every page loads the same
//! carry polynomial, so the two agree. A stage's wires are on every page
//! and are never carried, and a constraint that names the wires of stages
//! alone is homed on the page the circuit's gates had reached. A plan,
//! made by walking the circuit once on a driver that follows every wire
//! back to its gates, fixes each constraint's home and slots.
//!
//! # Replaying
//!
//! The plan is then compiled into what each page allocates and enforces:
//! its gates, the linear combinations the circuit makes as far as they are
//! of the page's wires, its constraints over them, and the routines it
//! calls. A page is a circuit that replays that, on any driver, without
//! walking the circuit it is a page of; its witness is the values of its
//! gates, which one walk of the circuit gives every page
//! ([`Pages::capture`]). The last page alone walks the circuit, on a
//! driver that only counts what it emits, for the public output's shape
//! and its witness.
//!
//! The `ONE` wire is on every page and is never carried.
//!
//! # Routines
//!
//! A routine the circuit calls is called by one page, as a routine of that
//! page's driver. No cut falls within one: its gates are on one page,
//! together and in the order the circuit allocates them, and so are the
//! gates of the routines it calls. That page enforces every constraint the
//! routine does, those that name none of the routine's gates included.
//!
//! A page does not have the circuit's code, so it does not have the
//! routine the circuit calls. It calls one that replays what a walk of the
//! circuit recorded of the call: the gates, the constraints and the calls
//! within, in the order the routine emits them, over the wires the routine
//! takes. That is the same routine to a driver, which tells
//! routines apart by what they emit and not by their types, so a page's
//! routine has the segment and the fingerprint the circuit's has.
//!
//! What a routine emits names its inputs, its own gates and what the
//! routines it calls give, and no other wire, so nothing in it reads a
//! carry slot. The page that calls it makes each wire of its input in
//! full first, as the last page does each wire of the public output: what
//! the page holds of the wire, and a slot for what each other page does.
//! A wire the routine gives is then the page's to name, as a gate's is.
//!
//! # Not yet
//!
//! - TODO: the last page walks the circuit each time it is synthesized, on
//!   a driver that only counts, to build the public output's gadget. A
//!   page that carried the output as the elements the circuit writes would
//!   not, and every page would then be of one type.
//!
//! # Invariants
//!
//! [`Pages::check`] holds the pager's pages to these, where the unpaged
//! circuit is registered:
//!
//! - **Gates once.** Each gate of the unpaged circuit's own is on exactly
//!   one page.
//! - **Constraints once.** Each linear constraint of the unpaged circuit
//!   is on exactly one page. Where it names wires that page does not hold,
//!   the page names carry slots in their place.
//! - **Carry slots are copies.** A slot that is read has a writer: a page
//!   that enforces the slot equal to a linear combination of wires it
//!   holds. The check replaces each slot with what its writer holds it to
//!   and compares the pages' constraints with the unpaged circuit's, form
//!   for form. A constraint that names a slot without a writer is then
//!   none of the unpaged circuit's.
//! - **Outputs once.** The public output is written once, in the unpaged
//!   circuit's order, on one page: the last. Every other page has an empty
//!   output, so its $k(Y)$ is constant.
//! - **Preserve routines.** The gates of a routine the unpaged circuit
//!   calls are on one page, together and in the order the circuit
//!   allocates them, and the routines the pages call are the circuit's:
//!   routines with the same fingerprints, each as many times. A
//!   fingerprint is of a routine's gates and constraints, of the wires it
//!   gives and of the routines it calls, so a page that emits a routine's
//!   constraints outside the routine has not called it. This one is not
//!   what holds the pages to the circuit's relation. It holds their
//!   segments to the circuit's.
//! - **Deterministic pager.** [`Pages::cut`] refuses an unpaged circuit
//!   that does not cut into the pages it is told, over the carry stage its
//!   type states ([`Pageable::Carry`]).
//!
//! Two more are for whoever builds the revdot claims:
//!
//! - **Every page's revdot claim is checked.**
//! - **Same stage ancestry.** A page's revdot claim is on the sum of the
//!   page's own polynomial, the polynomials of the unpaged circuit's
//!   stages and the carry polynomial: the same stage polynomials for every
//!   page. A page is a multi-stage circuit whose last stage is the carry
//!   stage ([`Carry`]). So the carry stage's stage mask holds the carry
//!   polynomial to the stage's gates ([`Pages::carry_mask`]), and its
//!   final mask holds a page's own polynomial off the gates of every stage
//!   ([`Pages::page_mask`]), as any multi-stage circuit's is held.
//!
//! The order of the gates and of the constraints is not held, and neither
//! is the page that returns the output: those are the pager's to choose.
//!
//! # Cutting
//!
//! A circuit is cut when it is registered, in every process that builds
//! the registry: the cuts are not stored. They are a function of the
//! unpaged circuit, of the number of its pages, of its carry stage's size,
//! of the gates a polynomial holds and of the pager. Each page is a
//! registered circuit, so a change to the pager that moves a cut changes
//! the registry as a change to the circuit would, and a proof made before
//! it no longer verifies. [`Pages::check`] does not tell the two cuts
//! apart: the pages are the circuit's either way.
//!
//! A circuit is taken to emit the same gates and constraints on every
//! walk, whatever its witness, as any circuit is. One whose walk with a
//! witness allocates or enforces other counts than the walk it was cut
//! from is refused where it shows: its pages are given no values to trace
//! ([`Pages::capture`]). One that keeps the counts and changes what it
//! enforces is not told apart, but its pages are still the relation the
//! check held to the circuit: a proof of it may fail to verify, and none
//! verifies what the pages do not hold.
//!
//! # The code
//!
//! The `pager` module is the pager: it chooses the cuts and compiles them.
//! Nothing in it is trusted, since [`Pages::check`] holds its pages to the
//! unpaged circuit. What the check rests on is the rest. The `record`
//! module walks a circuit for the gates and constraints it emits; the
//! `check` module compares that recording of the unpaged circuit with
//! those of its pages; and the `page` module is what is registered and
//! proven: the pages. This module holds what they share: the carry stage,
//! the stages, the layout, and the plan between them.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{marker::PhantomData, ops::Range};

use ragu_core::{
    Coeff, Error, Result,
    drivers::{Driver, DriverValue},
    gadgets::{Bound, Kind},
    maybe::Maybe,
};
use ragu_primitives::{
    Element,
    vec::{FixedVec, Len},
};
use udon::field::Field;

use crate::{
    polynomials::Rank,
    staging::{MultiStage, MultiStageCircuit, Stage},
};

mod check;
mod page;
mod pager;
mod record;
#[cfg(test)]
mod tests;
mod wire_stream;

#[cfg(any(test, feature = "test-utils"))]
pub use self::pager::reads;
pub use self::{
    page::{LastPagedCircuit, PagedCircuit},
    pager::size,
};

/// The flag of a planning wire that names a linear combination rather than
/// the wire of a gate.
const DERIVED: u32 = 1 << 31;

/// The planning `ONE` wire: the $d$ wire of the SYSTEM gate.
const ONE: u32 = 3;

fn refuse<T>(what: String) -> Result<T> {
    Err(Error::Initialization(what.into()))
}

/// An unpaged circuit: a multi-stage circuit that can be cut into pages.
pub trait Pageable<F: Field, R: Rank>: MultiStageCircuit<F, R> {
    /// The values the circuit's carry stage holds: at least as many as
    /// the circuit's pages pass to one another. A census pass finds how
    /// many they pass. The size is stated and not found where the circuit
    /// is cut, since it sizes a stage every page loads.
    type Carry: Len;
}

/// The carry stage of a circuit in pages: the values its pages pass to one
/// another, after `Parent`, the circuit's last stage.
///
/// Each value is a slot. A page that has the wires a slot stands for holds
/// the slot to them, and the pages that read them read the slot.
pub struct CarryStage<F, R, Parent, L>(PhantomData<fn() -> (F, R, Parent, L)>);

impl<F, R, Parent, L> Default for CarryStage<F, R, Parent, L> {
    fn default() -> Self {
        CarryStage(PhantomData)
    }
}

impl<F: Field, R: Rank, Parent: Stage<F, R>, L: Len> Stage<F, R> for CarryStage<F, R, Parent, L> {
    type Parent = Parent;
    type Witness<'source> = &'source [F];
    type OutputKind = Kind![F; FixedVec<Element<'_, _>, L>];

    fn values() -> usize {
        L::len()
    }

    /// Allocates the slots, with the values given and zero past them.
    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = F>>(
        &self,
        dr: &mut D,
        witness: DriverValue<D, &'source [F]>,
    ) -> Result<Bound<'dr, D, Self::OutputKind>>
    where
        Self: 'dr,
    {
        FixedVec::try_from_fn(|slot| {
            let value = witness
                .as_ref()
                .map(|values| values.get(slot).copied().unwrap_or(F::ZERO));
            Element::alloc(dr, &mut (), value)
        })
    }
}

/// The carry stage of circuit `S`.
pub type Carry<F, R, S> =
    CarryStage<F, R, <S as MultiStageCircuit<F, R>>::Last, <S as Pageable<F, R>>::Carry>;

/// What a circuit is cut over: its stages, as its pages see them, the
/// values its carry stage holds, and the pages it is cut into.
///
/// The circuit reserves its stages one after another from the SYSTEM gate,
/// and every page loads every one of them at the same gates, then the
/// carry stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stages {
    /// Each stage's gates in a polynomial, in the order the circuit
    /// reserves the stages: each starts where the one before it ends.
    pub spans: Vec<Range<usize>>,
    /// The values the carry stage holds.
    pub carry: usize,
    /// The pages the circuit is cut into.
    pub pages: usize,
}

impl Stages {
    /// A pageable circuit's stages, where their polynomials hold them, and
    /// its carry stage's size, for one page.
    pub fn of<F: Field, R: Rank, S: Pageable<F, R>>() -> Self {
        Stages {
            spans: <S::Last as Stage<F, R>>::gate_ranges(),
            carry: S::Carry::len(),
            pages: 1,
        }
    }

    /// The same stages, for `pages` pages.
    pub fn pages(mut self, pages: usize) -> Self {
        self.pages = pages;
        self
    }

    /// The pages.
    pub fn num_pages(&self) -> usize {
        self.pages
    }

    /// The first gate of the circuit's own in the circuit's polynomial,
    /// and the carry stage's first gate in a page's: past the SYSTEM gate
    /// and every stage's gates.
    pub fn own_start(&self) -> usize {
        1 + self.spans.iter().map(Range::len).sum::<usize>()
    }

    /// The carry stage's gates in a page's polynomial: two values a gate,
    /// after the circuit's stages.
    pub fn carry_gates(&self) -> Range<usize> {
        let start = self.own_start();
        start..start + self.carry.div_ceil(2)
    }

    /// The stage of a gate, and the gate's place in it.
    #[cfg(any(test, feature = "test-utils"))]
    fn stage_of(&self, gate: usize) -> Option<(usize, usize)> {
        self.spans
            .iter()
            .enumerate()
            .find(|(_, span)| span.contains(&gate))
            .map(|(stage, span)| (stage, gate - span.start))
    }

    /// Refuses a circuit without a page, and stages that do not follow one
    /// another from the SYSTEM gate.
    fn check(&self) -> Result<()> {
        if self.pages == 0 {
            return refuse("a circuit takes a page".into());
        }
        let mut next = 1;
        for (stage, span) in self.spans.iter().enumerate() {
            if span.start != next || span.end < span.start {
                return refuse(format!(
                    "stage {stage} holds gates {span:?}, which do not start at gate {next}, \
                     where the stage before it ends"
                ));
            }
            next = span.end;
        }
        Ok(())
    }
}

/// Where a paged circuit's gates sit in its pages' polynomials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The first gate of the circuit's own, counted over the unpaged
    /// circuit: past the SYSTEM gate and every stage's gates (see
    /// [`Stages::own_start`]).
    pub own_start: usize,
    /// The carry stage's gates, the same in every page's polynomial:
    /// after the circuit's stages, where the circuit's own gates start in
    /// its own polynomial. It holds two values per gate.
    pub carry: Range<usize>,
    /// The gates a page's polynomial holds: a page's own gates end before
    /// this one.
    pub limit: usize,
    /// For each page, the first gate of the circuit's own it holds, counted
    /// from [`own_start`](Self::own_start) in the order the plan places
    /// the gates in: the order the circuit allocates them in, or one that
    /// puts a gate allocated long before it is used beside the gates it
    /// feeds. A page ends where the next starts, and the last holds the
    /// rest. A page's polynomial holds them past the carry stage: those no
    /// routine allocates from the gate the carry stage ends at, and each
    /// routine's where the page's floor plan places its segment.
    pub starts: Vec<usize>,
}

impl Layout {
    /// Where the pages of `plan` lie over `stages`: the carry stage after
    /// the stages, and each page's run of the circuit's gates after the
    /// page before it.
    fn of<F: Field>(stages: &Stages, plan: &Plan<F>) -> Self {
        let mut next = stages.own_start();
        let starts = plan
            .held
            .iter()
            .map(|held| {
                let start = next;
                next = next.saturating_add(held.len());
                start
            })
            .collect();
        Layout {
            own_start: stages.own_start(),
            carry: stages.carry_gates(),
            limit: plan.limit,
            starts,
        }
    }

    /// The pages.
    pub fn num_pages(&self) -> usize {
        self.starts.len()
    }

    /// The gates of the circuit's own that a page's polynomial has room
    /// for.
    pub fn room(&self) -> usize {
        self.window().len()
    }

    /// The gates of a page's polynomial that hold the page's own: from
    /// past the carry stage on, the same on every page.
    pub fn window(&self) -> Range<usize> {
        self.carry.end..self.limit.max(self.carry.end)
    }

    /// The page of the gate at place `place` among the circuit's own, in
    /// the order they are placed in, from [`own_start`](Self::own_start).
    fn page_of(&self, place: usize) -> Option<usize> {
        (place >= self.own_start)
            .then(|| self.starts.partition_point(|&start| start <= place))
            .and_then(|pages| pages.checked_sub(1))
    }
}

/// One page of a [`PagingReport`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PageReport {
    /// The circuit's own gates on the page.
    pub gates: usize,
    /// The constraints homed on the page, the public output's wires
    /// included.
    pub constraints: usize,
    /// The distinct wires of other pages that its constraints name.
    pub imported_wires: usize,
    /// The distinct carry slots its constraints read.
    pub imported_slots: usize,
    /// The distinct wires it holds slots to for other pages.
    pub exported_wires: usize,
    /// The distinct stage wires its constraints name.
    pub stage_wires: usize,
    /// The distinct gates of the stages those wires are at, counted over
    /// the unpaged circuit, in order.
    pub stage_gates: Vec<usize>,
}

/// How a circuit spreads over pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PagingReport {
    /// The circuit's gates, the SYSTEM gate and the stages' included.
    pub num_gates: usize,
    /// The circuit's constraints and its public output's wires.
    pub num_constraints: usize,
    /// The pages, in order.
    pub pages: Vec<PageReport>,
    /// The constraints that name wires off their home page.
    pub cross_constraints: usize,
    /// The distinct wires a constraint names off its home page.
    pub carried_wires: usize,
    /// The carry slots: the distinct linear combinations of one page's
    /// wires a constraint homed elsewhere names, up to scaling.
    pub slots: usize,
    /// For each boundary between two pages, the distinct carried wires of
    /// the circuit's own that are allocated before it and named after it.
    pub cuts: Vec<usize>,
}

/// What the pager hands over, and all it hands over: what each page holds
/// and runs. Nothing of it is trusted, and [`Pages::check`] holds it to
/// the circuit. Where the stages and the carry stage lie, where a gate of
/// the circuit's is placed and how many gates the circuit has are not the
/// pager's to say: they follow from the circuit's type and from `held`.
#[derive(Clone, Debug)]
struct Plan<F: Field> {
    /// The gates a page's polynomial holds: a page's own gates end before
    /// this one.
    limit: usize,
    /// For each page, the gates of the circuit's own it holds, counted
    /// over the unpaged circuit, in the order the page allocates them:
    /// those no routine allocates, then those of each routine it calls.
    held: Vec<Vec<u32>>,
    /// Each slot's combination, over wires named `4 * gate + kind` with
    /// the gate counted over the unpaged circuit.
    slots: Vec<Vec<(u32, F)>>,
    /// What each page allocates and enforces.
    programs: Vec<Program<F>>,
    /// The linear combinations and the constraints the circuit makes: with
    /// its gates, what a walk of it is counted against.
    sums: usize,
    constraints: usize,
}

/// The wires a step names, each with its coefficient.
type Terms<F> = Vec<(u32, Coeff<F>)>;

/// One thing a page does, or a routine it calls.
///
/// A step names wires of what runs it. For a page: [`ONE`]; the $a$ and
/// $d$ wires of a gate of the stages or of the carry stage, and the wires
/// of a gate of the page's own that a step before it allocated, each
/// `4 * gate + kind` with the gate counted as the page's steps allocate
/// them, after the SYSTEM gate and the stages'; and what a step before it
/// made, by [`DERIVED`] and its place among what the steps make. For a
/// routine ([`Body`]) likewise, without the stages: its own gates are
/// counted from one, and its inputs are the first of what is made.
///
/// The gates a routine allocates are not the caller's to name: the caller
/// names the routine's outputs, which a call makes.
#[derive(Clone, Debug)]
enum Step<F: Field> {
    /// Allocates this many gates of the page's own, or of the routine's,
    /// the next ones.
    Gates(usize),
    /// Makes a linear combination. For a page, it is what the circuit's
    /// own combinations have of the page's wires, or of the page's own
    /// gates' among them, or a wire a routine takes.
    Sum(Terms<F>),
    /// Enforces a constraint.
    Enforce(Terms<F>),
    /// Calls a routine on the wires named, as a routine of the driver's,
    /// and makes each wire of its output.
    Call(Arc<Body<F>>, Vec<u32>),
}

/// A routine the circuit calls, as the page that holds it calls it: what
/// the routine allocates and enforces, taken off a walk of the circuit and
/// apart from where the circuit calls it.
///
/// A page calls it through [`Driver::routine`], so that the routine is a
/// segment of the page as it is of the circuit: the same gates, the same
/// constraints and the same calls within, in the same order, over the same
/// inputs.
#[derive(Clone, Debug)]
struct Body<F: Field> {
    /// The wires of its input.
    inputs: usize,
    /// What it does, in order.
    steps: Vec<Step<F>>,
    /// The wires of its output, each named as a step names a wire.
    outputs: Vec<u32>,
    /// The gates it allocates, those of the routines it calls included.
    gates: usize,
    /// The constraints it enforces, likewise.
    constraints: usize,
}

impl<F: Field> Body<F> {
    /// A routine that takes `inputs` wires, runs `steps` and gives
    /// `outputs`.
    fn new(inputs: usize, steps: Vec<Step<F>>, outputs: Vec<u32>) -> Self {
        let (gates, constraints) = counts(&steps);
        Body {
            inputs,
            steps,
            outputs,
            gates,
            constraints,
        }
    }
}

/// The gates `steps` allocate and the constraints they enforce, those of
/// the routines they call included.
fn counts<F: Field>(steps: &[Step<F>]) -> (usize, usize) {
    steps
        .iter()
        .fold((0, 0), |(gates, constraints), step| match step {
            Step::Gates(own) => (gates + own, constraints),
            Step::Sum(_) => (gates, constraints),
            Step::Enforce(_) => (gates, constraints + 1),
            Step::Call(body, _) => (gates + body.gates, constraints + body.constraints),
        })
}

/// What one page allocates and enforces, taken off the plan and a walk of
/// the circuit: the page replays it on any driver, and walks no part of the
/// circuit that another page holds.
#[derive(Clone, Debug)]
struct Program<F: Field> {
    /// What the page does, in order. Its first step allocates the gates
    /// of its own that no routine it calls allocates.
    steps: Vec<Step<F>>,
    /// What the steps make, counted: the next step that makes a wire names
    /// it by this.
    made: u32,
    /// The wires of the public output, on the last page: each a
    /// combination of the page's wires, made after its steps.
    outputs: Vec<Terms<F>>,
}

impl<F: Field> Program<F> {
    /// A page that allocates `own` gates outside any routine, and does
    /// nothing yet.
    fn new(own: usize) -> Self {
        Program {
            steps: alloc::vec![Step::Gates(own)],
            made: 0,
            outputs: Vec::new(),
        }
    }

    /// Makes a linear combination, and gives the wire that names it.
    fn sum(&mut self, terms: Terms<F>) -> u32 {
        self.steps.push(Step::Sum(terms));
        self.made += 1;
        DERIVED | (self.made - 1)
    }

    /// Enforces a constraint.
    fn enforce(&mut self, terms: Terms<F>) {
        self.steps.push(Step::Enforce(terms));
    }

    /// Calls a routine on the wires `inputs` name, and gives the wire that
    /// names the first wire of its output: the others follow it.
    fn call(&mut self, body: Arc<Body<F>>, inputs: Vec<u32>) -> u32 {
        let first = self.made;
        self.made += u32::try_from(body.outputs.len()).expect("outputs fit a wire");
        self.steps.push(Step::Call(body, inputs));
        DERIVED | first
    }

    /// The gates of its own the page allocates, past the carry stage:
    /// those of the routines it calls included.
    fn gates(&self) -> usize {
        counts(&self.steps).0
    }

    /// The constraints the page enforces, before those of its output:
    /// those of the routines it calls included.
    fn constraints(&self) -> usize {
        counts(&self.steps).1
    }
}

#[cfg(test)]
impl<F: Field> Program<F> {
    /// The gates the page's first step allocates, for a test to change.
    fn own_mut(&mut self) -> &mut usize {
        match &mut self.steps[0] {
            Step::Gates(gates) => gates,
            _ => panic!("a page allocates its gates first"),
        }
    }

    /// The place among the steps of each constraint the page enforces.
    fn enforced(&self) -> Vec<usize> {
        (0..self.steps.len())
            .filter(|&step| matches!(self.steps[step], Step::Enforce(_)))
            .collect()
    }

    /// The page's `index`-th constraint.
    fn constraint(&mut self, index: usize) -> &mut Terms<F> {
        let step = self.enforced()[index];
        match &mut self.steps[step] {
            Step::Enforce(terms) => terms,
            _ => unreachable!("a constraint"),
        }
    }

    /// Takes the page's `index`-th constraint off it.
    fn drop_constraint(&mut self, index: usize) -> Terms<F> {
        let step = self.enforced()[index];
        match self.steps.remove(step) {
            Step::Enforce(terms) => terms,
            _ => unreachable!("a constraint"),
        }
    }

    /// The first combination the page makes.
    fn first_sum(&mut self) -> &mut Terms<F> {
        self.steps
            .iter_mut()
            .find_map(|step| match step {
                Step::Sum(terms) => Some(terms),
                _ => None,
            })
            .expect("the page makes a combination")
    }
}

impl<F: Field> Plan<F> {
    fn pages(&self) -> usize {
        self.held.len()
    }

    /// The gates of the circuit's own the pages hold between them.
    fn own(&self) -> usize {
        self.held.iter().map(Vec::len).sum()
    }
}

fn diverged(what: &str) -> Error {
    Error::Initialization(format!("a paged circuit diverged from its plan: {what}").into())
}

/// The paged circuits of one unpaged circuit: the circuit, and the plan
/// the pager cut it by.
pub struct Pages<F: Field, R: Rank, S: Pageable<F, R>> {
    circuit: Arc<MultiStage<F, R, S>>,
    plan: Arc<Plan<F>>,
    report: PagingReport,
    /// What the circuit is cut over, as its type says, and where its
    /// pages' gates then lie: neither is the plan's to say.
    stages: Stages,
    layout: Layout,
}

impl<F: Field, R: Rank, S: Pageable<F, R>> Pages<F, R, S> {
    /// `circuit` in the pages of `plan`, over the stages its type states.
    fn over(circuit: Arc<MultiStage<F, R, S>>, plan: Arc<Plan<F>>, report: PagingReport) -> Self {
        let stages = Stages::of::<F, R, S>().pages(plan.pages());
        let layout = Layout::of(&stages, &plan);
        Pages {
            circuit,
            plan,
            report,
            stages,
            layout,
        }
    }

    /// The gates the circuit allocates, the SYSTEM gate included, as the
    /// pages hold them.
    fn num_gates(&self) -> usize {
        self.stages.own_start() + self.plan.own()
    }
}

/// Pages that [`Pages::check`] held to their unpaged circuit: the only
/// ones that hand out circuits to register.
///
/// The pager, and whatever kept its plan, is not trusted. A registry
/// takes a page only through this type, so no page is registered that the
/// check did not hold to the circuit.
pub struct Checked<F: Field, R: Rank, S: Pageable<F, R>> {
    pages: Pages<F, R, S>,
    /// Whether the circuit ends its public output with a constant zero,
    /// as the check's walk of the circuit found.
    ends_in_zero: bool,
}

/// The pages a circuit was cut into, apart from the circuit: what
/// [`Pages::planned`] takes to page the same circuit again without cutting
/// it again.
#[derive(Clone, Debug)]
pub struct Planned<F: Field> {
    plan: Arc<Plan<F>>,
    report: PagingReport,
    /// Where the pages lay for the circuit they were cut from, to report:
    /// [`Pages::planned`] derives them again for the circuit it is given.
    stages: Stages,
    layout: Layout,
}

/// What one walk of a circuit with a witness gives its pages
/// ([`Pages::capture`]).
#[derive(Clone, Debug)]
pub struct Captured<F> {
    /// For each page before the last, the values of the gates it holds, in
    /// the order it allocates them: the page's witness.
    pub pages: Vec<Vec<[F; 4]>>,
    /// The carry stage's values: its witness.
    pub carry: Vec<F>,
}
