//! Recording a circuit: one walk of it on a driver that keeps what it
//! emits, the gates it allocates, the virtual wires it makes and the
//! constraints it enforces, each over the gates' wires.
//!
//! [`Pages::check`](super::Pages::check) rests on this module: it compares
//! the recording of a circuit with the recordings of its pages, so a
//! constraint this driver did not keep is one the check does not hold the
//! pages to, and it holds the pages to the routines this driver noted
//! ([`Recording::split_routine`]). The pager reads the same recording to
//! choose its cuts, and takes nothing else of the circuit: the routines the
//! circuit calls, each with what it emits ([`Invocation`]), are for the
//! pager to compile what a page runs.

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::ops::Range;

use ragu_core::{
    Coeff, Result,
    convert::WireMap,
    drivers::{Driver, DriverTypes, LinearExpression, emulator::Emulator},
    gadgets::{Bound, Gadget, GadgetKind},
    maybe::Empty,
    routines::Routine,
};
use udon::field::Field;

use super::{ONE, VIRTUAL};
use crate::{
    Circuit,
    raw::{self, CircuitAdapterRef, RawCircuit},
};

/// A recording names fewer virtual wires than this: the two wires past them
/// are left to whoever reads it to mark with.
pub(super) const VIRTUAL_LIMIT: u32 = VIRTUAL - 2;

/// A planning linear expression: its raw terms.
struct Terms<F> {
    terms: Vec<(u32, F)>,
    gain: F,
}

impl<F: Field> Terms<F> {
    fn new() -> Self {
        Terms {
            terms: Vec::new(),
            gain: F::ONE,
        }
    }
}

impl<F: Field> LinearExpression<u32, F> for Terms<F> {
    fn add_term(mut self, wire: &u32, coeff: Coeff<F>) -> Self {
        if !coeff.is_zero() {
            self.terms.push((*wire, coeff.value() * self.gain));
        }
        self
    }

    fn gain(mut self, coeff: Coeff<F>) -> Self {
        self.gain *= coeff.value();
        self
    }
}

/// One invocation of a routine by the circuit, as the walk passes through
/// it.
///
/// The walk replaces a routine's interface wires at the boundary
/// ([`Renamer`]): its input wires as it enters the routine, and its output
/// wires as it leaves. Each new name is a virtual wire that holds the one
/// wire it stands for. What the routine emits then names its inputs by
/// names that are its own, and what its caller emits names the routine's
/// outputs likewise, whatever wires they are. So what a routine emits is
/// over its own gates' wires, its own virtual wires, its inputs, the
/// outputs of the routines it calls, and `ONE`: it names nothing else, and
/// nothing outside it names what is within.
///
/// The names are virtual wires ([`Recording::virtuals`]), in the order the
/// walk makes them: the invocation's inputs, then its internal ones, then
/// its outputs.
///
/// TODO: Support replaying a local segment shared by routines with the
/// same [`BaseFingerprint`](crate::metrics::BaseFingerprint). The recorder
/// keeps the entire invocation subtree and replay follows its recorded
/// child calls. The paging check compares each invocation's
/// [`DeepFingerprint`](crate::metrics::DeepFingerprint). Reusing the
/// base segment across different subtrees would require the recorder
/// to track more routine-local context so the segment's wire bindings
/// can be reconstructed with the surrounding invocation's child calls.
#[derive(Clone, Debug)]
pub(super) struct Invocation {
    /// The gates the invocation allocates, those of the invocations
    /// within it included.
    pub(super) gates: Range<usize>,
    /// The invocation's name for each wire of its input, in the order the
    /// input gadget gives its wires: each a virtual wire that holds the
    /// caller's wire alone.
    pub(super) inputs: Range<usize>,
    /// The virtual wires made within the invocation, the names of the
    /// invocations within it included.
    pub(super) internal: Range<usize>,
    /// The caller's name for each wire of the invocation's output, in the
    /// order the output gadget gives its wires: each a virtual wire that
    /// holds the wire within the invocation alone.
    pub(super) outputs: Range<usize>,
    /// The constraints emitted within the invocation, those of the
    /// invocations within it included, by their place among the
    /// recording's.
    pub(super) constraints: Range<usize>,
    /// The invocations made within this one, in order.
    pub(super) invocations: Vec<Invocation>,
}

/// Work emitted directly by an invocation between two child calls.
pub(super) struct LocalSpan {
    pub(super) gates: Range<usize>,
    pub(super) adds: Range<usize>,
    pub(super) constraints: Range<usize>,
}

impl Invocation {
    /// Each run of local work and the child called immediately after it.
    /// Empty runs preserve adjacent calls, including calls that allocate no gates.
    pub(super) fn local_spans(&self) -> impl Iterator<Item = (LocalSpan, Option<&Self>)> {
        let mut gates = self.gates.start;
        let mut adds = self.internal.start;
        let mut constraints = self.constraints.start;
        self.invocations
            .iter()
            .map(Some)
            .chain([None])
            .map(move |child| {
                let span = LocalSpan {
                    gates: gates..child.map_or(self.gates.end, |c| c.gates.start),
                    adds: adds..child.map_or(self.internal.end, |c| c.inputs.start),
                    constraints: constraints
                        ..child.map_or(self.constraints.end, |c| c.constraints.start),
                };
                if let Some(child) = child {
                    gates = child.gates.end;
                    adds = child.outputs.end;
                    constraints = child.constraints.end;
                }
                (span, child)
            })
    }

    /// The gate whose page replays this call. A call with no gates uses
    /// the page reached just before the call, or the first page.
    pub(super) fn caller_gate(&self) -> Option<usize> {
        if self.gates.is_empty() {
            self.gates.start.checked_sub(1)
        } else {
            Some(self.gates.start)
        }
    }
}

/// A constraint or routine call emitted by the root of the circuit.
pub(super) enum Root<'a> {
    Constraint(usize),
    Invocation(usize, &'a Invocation),
}

/// What one walk of a circuit emits: as emitted, over the gates' wires and
/// the virtual wires the circuit makes of them, and with every wire
/// followed back to the gates' wires.
pub(super) struct Recording<F> {
    /// The gates the circuit allocates, the SYSTEM gate included.
    pub(super) num_gates: usize,
    /// The virtual wires: those [`Driver::add`] made, and the names the
    /// walk gave the inputs and the outputs of each routine
    /// ([`Invocation`]). Each is a linear combination of gates' wires and
    /// of the virtual wires made before it, which a wire names by
    /// [`VIRTUAL`] and an index here.
    pub(super) virtuals: Vec<Vec<(u32, F)>>,
    /// How many of them [`Driver::add`] made: what a walk that only counts
    /// its calls counts.
    pub(super) adds: usize,
    /// Each constraint as emitted, with the gates allocated by then.
    pub(super) raw: Vec<(usize, Vec<(u32, F)>)>,
    /// Each wire of the public output as emitted, in traversal order.
    pub(super) raw_outputs: Vec<u32>,
    /// The routines the circuit calls, in the order it calls them, each
    /// with the invocations made within it.
    pub(super) invocations: Vec<Invocation>,
    /// Each constraint over the gates' wires, with the gates allocated
    /// when it was emitted: empty until the recording is
    /// [expanded](Self::expanded).
    pub(super) constraints: Vec<(usize, Vec<(u32, F)>)>,
    /// The input wires of each root invocation, expanded over the gates.
    /// Filled by the planning walk ([`Self::of`]).
    pub(super) invocation_inputs: Vec<Vec<Vec<(u32, F)>>>,
    /// Each wire of the public output over the gates' wires, likewise.
    pub(super) outputs: Vec<Vec<(u32, F)>>,
}

impl<F: Field> Recording<F> {
    /// Walks `circuit` whole: every constraint it emits, those made while
    /// writing its public output and the final `ONE` constraint included,
    /// followed back to the gates' wires. Unlike the pager's recording,
    /// this walk follows the complete relation that a registered circuit
    /// enforces.
    pub(super) fn whole_of<C: Circuit<F>>(circuit: &C) -> Result<Self> {
        let mut dr = Prober::new();
        raw::orchestrate(&mut dr, &CircuitAdapterRef(circuit), Empty)?;
        Ok(dr.recording.expanded())
    }

    /// The root constraints and routine calls in emission order. Calls
    /// with no constraints still appear at their recorded positions.
    pub(super) fn root(&self) -> impl Iterator<Item = Root<'_>> {
        let mut start = 0;
        self.invocations
            .iter()
            .map(Some)
            .chain(core::iter::once(None))
            .enumerate()
            .flat_map(move |(index, invocation)| {
                let end = invocation.map_or(self.raw.len(), |call| call.constraints.start);
                let constraints = (start..end).map(Root::Constraint);
                let call = invocation.map(|call| {
                    start = call.constraints.end;
                    Root::Invocation(index, call)
                });
                constraints.chain(call)
            })
    }

    /// The gates each routine the circuit calls allocates, in the order
    /// of the calls. Those of a routine called within another are among
    /// the outer one's, and a routine that allocates none is not given:
    /// it has no gate to place.
    pub(super) fn routines(&self) -> impl Iterator<Item = &Range<usize>> {
        self.invocations
            .iter()
            .map(|invocation| &invocation.gates)
            .filter(|gates| !gates.is_empty())
    }

    /// The first routine the circuit calls that `place` does not keep
    /// whole, by its gates. `place` gives a gate of the circuit's its page
    /// and its place there, and a routine is whole where its gates are on
    /// one page, next to one another in the order the circuit allocates
    /// them: what a page needs to call it as a routine of its own.
    ///
    /// The pager refuses a layout by this, and the check a plan.
    pub(super) fn split_routine(
        &self,
        place: impl Fn(usize) -> Option<(usize, usize)>,
    ) -> Option<Range<usize>> {
        self.routines()
            .find(|routine| {
                let mut places = (routine.start..routine.end).map(&place);
                let Some(Some((page, first))) = places.next() else {
                    return true;
                };
                !places
                    .enumerate()
                    .all(|(gate, at)| at == Some((page, first + gate + 1)))
            })
            .cloned()
    }

    /// Walks `circuit` for what it emits, as emitted.
    pub(super) fn raw_of<C: Circuit<F>>(circuit: &C) -> Result<Self> {
        let mut dr = Prober::new();
        walk(&mut dr, &CircuitAdapterRef(circuit))?;
        Ok(dr.recording)
    }

    /// Walks `circuit`, and follows every wire back to the gates' wires.
    pub(super) fn of<C: Circuit<F>>(circuit: &C) -> Result<Self> {
        use maybe_rayon::prelude::*;

        let mut recording = Self::raw_of(circuit)?.expanded();
        recording.invocation_inputs = (0..recording.invocations.len())
            .into_par_iter()
            .map(|index| {
                recording.invocations[index]
                    .inputs
                    .clone()
                    .map(|name| recording.expand(vec![(VIRTUAL | name as u32, F::ONE)]))
                    .collect()
            })
            .collect();
        Ok(recording)
    }

    /// The recording with constraints and public output wires followed
    /// back to the gates.
    fn expanded(mut self) -> Self {
        use maybe_rayon::prelude::*;

        // Each is followed back on its own.
        let constraints = (0..self.raw.len())
            .into_par_iter()
            .map(|index| {
                let (at, terms) = &self.raw[index];
                (*at, self.expand(terms.clone()))
            })
            .collect();
        let outputs = self
            .raw_outputs
            .iter()
            .map(|&wire| self.expand(vec![(wire, F::ONE)]))
            .collect();
        self.constraints = constraints;
        self.outputs = outputs;
        self
    }

    /// Expands raw terms into a linear combination of gates' wires, in
    /// wire order and without zero terms.
    ///
    /// A virtual wire names only virtual wires made before it, so the ones
    /// the terms reach are taken latest first, each once with all it
    /// counts for: a sum built one term at a time expands in one pass
    /// over its terms, and a virtual wire that several others name is not
    /// walked again for each.
    pub(super) fn expand(&self, terms: Vec<(u32, F)>) -> Vec<(u32, F)> {
        self.expand_to(terms, &(0..0))
    }

    /// As [`expand`](Self::expand), and no further than the virtual wires
    /// of `kept`, which are left as the terms name them: with an
    /// invocation's inputs kept, what it makes is over its own gates'
    /// wires, its inputs and `ONE`.
    pub(super) fn expand_to(&self, terms: Vec<(u32, F)>, kept: &Range<usize>) -> Vec<(u32, F)> {
        let mut sum: BTreeMap<u32, F> = BTreeMap::new();
        let mut pending: BTreeMap<u32, F> = BTreeMap::new();
        let mut take = |pending: &mut BTreeMap<u32, F>, wire: u32, coeff: F| {
            let (into, key) = if wire & VIRTUAL == 0 || kept.contains(&((wire ^ VIRTUAL) as usize))
            {
                (&mut sum, wire)
            } else {
                (pending, wire ^ VIRTUAL)
            };
            *into.entry(key).or_insert(F::ZERO) += coeff;
        };
        for (wire, coeff) in terms {
            take(&mut pending, wire, coeff);
        }
        while let Some((index, coeff)) = pending.pop_last() {
            for &(inner, scale) in &self.virtuals[index as usize] {
                take(&mut pending, inner, scale * coeff);
            }
        }
        sum.into_iter()
            .filter(|(_, coeff)| !coeff.is_zero())
            .collect()
    }
}

/// The planning driver: its wires are the gates' wires or the virtual
/// wires the circuit makes of them, each kept as made.
struct Prober<F> {
    recording: Recording<F>,
    /// For each routine the walk is within, outermost first, the
    /// invocations made within it so far.
    open: Vec<Vec<Invocation>>,
}

impl<F: Field> Prober<F> {
    fn new() -> Self {
        Prober {
            recording: Recording {
                num_gates: 0,
                virtuals: Vec::new(),
                adds: 0,
                raw: Vec::new(),
                raw_outputs: Vec::new(),
                invocations: Vec::new(),
                constraints: Vec::new(),
                invocation_inputs: Vec::new(),
                outputs: Vec::new(),
            },
            open: Vec::new(),
        }
    }
}

/// Replaces the interface wires of a routine at its boundary: each wire of
/// the input gadget on entry, and each wire of the output gadget on exit,
/// by a new virtual wire that holds that wire alone.
///
/// `ReinitWires` in [`metrics`](crate::metrics) does the same at the same
/// two places for a routine's fingerprint, so the recording and the
/// fingerprint treat the boundary alike: what a routine emits is over
/// names of its own, whatever wires its caller gives it.
struct Renamer<'a, F>(&'a mut Vec<Vec<(u32, F)>>);

impl<F: Field> WireMap<F> for Renamer<'_, F> {
    type Src = Prober<F>;
    type Dst = Prober<F>;

    fn convert_wire(&mut self, wire: &u32) -> Result<u32> {
        let index = u32::try_from(self.0.len()).expect("virtual wires fit a wire name");
        assert!(index < VIRTUAL_LIMIT, "virtual wires fit a wire name");
        self.0.push(vec![(*wire, F::ONE)]);
        Ok(VIRTUAL | index)
    }
}

impl<F: Field> DriverTypes for Prober<F> {
    type ImplField = F;
    type ImplWire = u32;
    type MaybeKind = Empty;
    type LCadd = Terms<F>;
    type LCenforce = Terms<F>;
    type Extra = u32;

    fn gate(
        &mut self,
        _: impl Fn() -> Result<(Coeff<F>, Coeff<F>, Coeff<F>)>,
    ) -> Result<(u32, u32, u32, u32)> {
        let gate = u32::try_from(self.recording.num_gates).expect("gate indices fit a wire");
        assert!(gate < VIRTUAL / 4, "gate indices fit a wire");
        self.recording.num_gates += 1;
        Ok((4 * gate, 4 * gate + 1, 4 * gate + 2, 4 * gate + 3))
    }

    fn assign_extra(&mut self, extra: u32, _: impl Fn() -> Result<Coeff<F>>) -> Result<u32> {
        Ok(extra)
    }
}

impl<'dr, F: Field> Driver<'dr> for Prober<F> {
    type F = F;
    type Wire = u32;
    const ONE: u32 = ONE;

    fn add(&mut self, lc: impl Fn(Self::LCadd) -> Self::LCadd) -> u32 {
        // Every call makes a virtual wire, so that a walk which only
        // counts the calls names the same ones.
        let virtuals = &mut self.recording.virtuals;
        let index = u32::try_from(virtuals.len()).expect("virtual wires fit a wire name");
        assert!(index < VIRTUAL_LIMIT, "virtual wires fit a wire name");
        virtuals.push(lc(Terms::new()).terms);
        self.recording.adds += 1;
        VIRTUAL | index
    }

    fn enforce_zero(&mut self, lc: impl Fn(Self::LCenforce) -> Self::LCenforce) -> Result<()> {
        let at = self.recording.num_gates;
        self.recording.raw.push((at, lc(Terms::new()).terms));
        Ok(())
    }

    fn routine<Ro: Routine<F> + 'dr>(
        &mut self,
        routine: Ro,
        input: Bound<'dr, Self, Ro::Input>,
    ) -> Result<Bound<'dr, Self, Ro::Output>> {
        // Run where it is called, as a driver that knows no routines
        // runs it, and noted for what it emits: a page holds all of its
        // gates or none. Its interface wires are replaced as the walk
        // enters it, and again as the walk leaves.
        let recording = &mut self.recording;
        let gates = recording.num_gates;
        let inputs = recording.virtuals.len();
        let input = Ro::Input::map_gadget(&input, &mut Renamer(&mut recording.virtuals))?;
        let internal = recording.virtuals.len();
        let constraints = recording.raw.len();

        self.open.push(Vec::new());
        let output = Emulator::predict(&routine, &input)
            .and_then(|predicted| routine.execute(self, input, predicted.into_aux()));
        let invocations = self.open.pop().expect("the invocation was opened");
        let output = output?;

        let recording = &mut self.recording;
        let outputs = recording.virtuals.len();
        let output = Ro::Output::map_gadget(&output, &mut Renamer(&mut recording.virtuals))?;
        let invocation = Invocation {
            gates: gates..recording.num_gates,
            inputs: inputs..internal,
            internal: internal..outputs,
            outputs: outputs..recording.virtuals.len(),
            constraints: constraints..recording.raw.len(),
            invocations,
        };
        match self.open.last_mut() {
            Some(within) => within.push(invocation),
            None => recording.invocations.push(invocation),
        }
        Ok(output)
    }
}

/// Records each wire of the public output.
struct Recorder<'a, F: Field>(&'a mut Prober<F>);

impl<F: Field> WireMap<F> for Recorder<'_, F> {
    type Src = Prober<F>;
    type Dst = Prober<F>;

    fn convert_wire(&mut self, wire: &u32) -> Result<u32> {
        self.0.recording.raw_outputs.push(*wire);
        Ok(*wire)
    }
}

/// Walks `circuit` on the planning driver.
fn walk<'dr, F: Field, RC: RawCircuit<F> + 'dr>(dr: &mut Prober<F>, circuit: &RC) -> Result<()> {
    // The SYSTEM gate, which a page's driver has already allocated.
    let (_, _, _, extra) = dr.gate(|| Ok((Coeff::Zero, Coeff::Zero, Coeff::Zero)))?;
    dr.assign_extra(extra, || Ok(Coeff::Zero))?;

    let output = circuit.witness(dr, Empty)?.into_output();
    output.map(&mut Recorder(dr))?;
    Ok(())
}
