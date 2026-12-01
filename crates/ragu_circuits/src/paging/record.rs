//! Recording a circuit: one walk of it on a driver that keeps what it
//! emits, the gates it allocates, the linear combinations it makes and the
//! constraints it enforces, each over the gates' wires.
//!
//! [`Pages::check`](super::Pages::check) rests on this module: it compares
//! the recording of a circuit with the recordings of its pages, so a
//! constraint this driver did not keep is one the check does not hold the
//! pages to, and it holds the pages to the routines this driver noted
//! ([`Recording::split_routine`]). The pager reads the same recording to
//! choose its cuts, and takes nothing else of the circuit.

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::ops::Range;

use ragu_core::{
    Coeff, Result,
    convert::WireMap,
    drivers::{Driver, DriverTypes, LinearExpression, emulator::Emulator},
    gadgets::{Bound, Gadget},
    maybe::Empty,
    routines::Routine,
};
use udon::field::Field;

use super::{DERIVED, ONE};
use crate::{
    Circuit,
    raw::{self, CircuitAdapterRef, RawCircuit},
};

/// A recording names fewer combinations than this: the two wires past them
/// are left to whoever reads it to mark with.
pub(super) const DERIVED_LIMIT: u32 = DERIVED - 2;

/// A planning linear expression: its raw terms.
pub struct Terms<F> {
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

/// What one walk of a circuit emits: as emitted, over the gates' wires and
/// the linear combinations the circuit makes of them, and with every wire
/// followed back to the gates' wires.
pub(super) struct Recording<F> {
    /// The gates the circuit allocates, the SYSTEM gate included.
    pub(super) num_gates: usize,
    /// The enclosing trace segment for each emitted gate, in DFS order.
    #[cfg(feature = "test-utils")]
    pub(super) segments: Vec<usize>,
    /// The linear combinations [`Driver::add`] made, each over gates'
    /// wires and the combinations made before it, which a wire names by
    /// [`DERIVED`] and an index here.
    pub(super) derived: Vec<Vec<(u32, F)>>,
    /// Each constraint as emitted, with the gates allocated by then.
    pub(super) raw: Vec<(usize, Vec<(u32, F)>)>,
    /// Each wire of the public output as emitted, in traversal order.
    pub(super) raw_outputs: Vec<u32>,
    /// The gates each routine the circuit calls allocates, in the order
    /// of the calls: those of a routine called within another are among
    /// the outer one's.
    pub(super) routines: Vec<Range<usize>>,
    /// Each constraint over the gates' wires, with the gates allocated
    /// when it was emitted: empty until the recording is
    /// [expanded](Self::expanded).
    pub(super) constraints: Vec<(usize, Vec<(u32, F)>)>,
    /// Each wire of the public output over the gates' wires, likewise.
    pub(super) outputs: Vec<Vec<(u32, F)>>,
}

impl<F: Field> Recording<F> {
    /// Every constraint emitted by `circuit`, including those made while
    /// writing its public output and the final `ONE` constraint, expanded to
    /// gate wires. Unlike the pager's recording, this walk follows the
    /// complete relation that a registered circuit enforces.
    pub(super) fn all_of<C: Circuit<F>>(circuit: &C) -> Result<(usize, Vec<Vec<(u32, F)>>)> {
        let mut dr = Prober::new();
        raw::orchestrate(&mut dr, &CircuitAdapterRef(circuit), Empty)?;
        let recording = dr.recording.expanded();
        Ok((
            recording.num_gates,
            recording
                .constraints
                .into_iter()
                .map(|(_, terms)| terms)
                .collect(),
        ))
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
        self.routines
            .iter()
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
        Ok(Self::raw_of(circuit)?.expanded())
    }

    /// Records the complete body and serialized public outputs.
    #[cfg(feature = "test-utils")]
    pub(super) fn with_serialized_outputs<C: Circuit<F>>(circuit: &C) -> Result<Self> {
        use ragu_primitives::GadgetExt as _;

        let mut dr = Prober::new();
        allocate_system(&mut dr)?;
        let output = circuit.witness(&mut dr, Empty)?.into_output();
        let mut written = Vec::new();
        output.write(&mut dr, &mut written)?;
        dr.recording.raw_outputs = written.iter().map(|output| *output.wire()).collect();
        Ok(dr.recording.expanded())
    }

    /// The recording with every constraint and every wire of the public
    /// output followed back to the gates' wires.
    pub(super) fn expanded(mut self) -> Self {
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

    /// Expands raw terms into a combination of gates' wires, in wire order
    /// and without zero terms.
    ///
    /// A combination names only combinations made before it, so the ones
    /// the terms reach are taken latest first, each once with all it
    /// counts for: a sum built one term at a time expands in one pass
    /// over its terms, and a combination that several others name is not
    /// walked again for each.
    pub(super) fn expand(&self, terms: Vec<(u32, F)>) -> Vec<(u32, F)> {
        let mut sum: BTreeMap<u32, F> = BTreeMap::new();
        let mut pending: BTreeMap<u32, F> = BTreeMap::new();
        let mut take = |pending: &mut BTreeMap<u32, F>, wire: u32, coeff: F| {
            let (into, key) = if wire & DERIVED == 0 {
                (&mut sum, wire)
            } else {
                (pending, wire ^ DERIVED)
            };
            *into.entry(key).or_insert(F::ZERO) += coeff;
        };
        for (wire, coeff) in terms {
            take(&mut pending, wire, coeff);
        }
        while let Some((index, coeff)) = pending.pop_last() {
            for &(inner, scale) in &self.derived[index as usize] {
                take(&mut pending, inner, scale * coeff);
            }
        }
        sum.into_iter()
            .filter(|(_, coeff)| !coeff.is_zero())
            .collect()
    }
}

/// The planning driver: its wires are the gates' wires or the linear
/// combinations the circuit makes of them, each kept as made.
pub struct Prober<F> {
    pub(super) recording: Recording<F>,
    /// The routines the walk is within.
    depth: usize,
    #[cfg(feature = "test-utils")]
    segment: usize,
    #[cfg(feature = "test-utils")]
    next_segment: usize,
}

impl<F: Field> Prober<F> {
    pub(super) fn new() -> Self {
        Self {
            recording: Recording {
                num_gates: 0,
                #[cfg(feature = "test-utils")]
                segments: Vec::new(),
                derived: Vec::new(),
                raw: Vec::new(),
                raw_outputs: Vec::new(),
                routines: Vec::new(),
                constraints: Vec::new(),
                outputs: Vec::new(),
            },
            depth: 0,
            #[cfg(feature = "test-utils")]
            segment: 0,
            #[cfg(feature = "test-utils")]
            next_segment: 1,
        }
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
        assert!(gate < DERIVED / 4, "gate indices fit a wire");
        #[cfg(feature = "test-utils")]
        self.recording.segments.push(self.segment);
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
        // Every call makes a combination, so that a walk which only
        // counts the calls names the same ones.
        let derived = &mut self.recording.derived;
        let index = u32::try_from(derived.len()).expect("combinations fit a wire");
        assert!(index < DERIVED_LIMIT, "combinations fit a wire");
        derived.push(lc(Terms::new()).terms);
        DERIVED | index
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
        // runs it, and noted for the gates it allocates: a page holds
        // all of them or none.
        let start = self.recording.num_gates;
        #[cfg(feature = "test-utils")]
        let parent = {
            let parent = core::mem::replace(&mut self.segment, self.next_segment);
            self.next_segment += 1;
            parent
        };
        self.depth += 1;
        let output = Emulator::predict(&routine, &input)
            .and_then(|predicted| routine.execute(self, input, predicted.into_aux()));
        self.depth -= 1;
        #[cfg(feature = "test-utils")]
        {
            self.segment = parent;
        }
        let gates = start..self.recording.num_gates;
        if self.depth == 0 && !gates.is_empty() {
            self.recording.routines.push(gates);
        }
        output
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

pub(super) fn allocate_system<F: Field>(dr: &mut Prober<F>) -> Result<()> {
    let (_, _, _, extra) = dr.gate(|| Ok((Coeff::Zero, Coeff::Zero, Coeff::Zero)))?;
    dr.assign_extra(extra, || Ok(Coeff::Zero))?;
    Ok(())
}

/// Walks `circuit` on the planning driver.
fn walk<'dr, F: Field, RC: RawCircuit<F> + 'dr>(dr: &mut Prober<F>, circuit: &RC) -> Result<()> {
    allocate_system(dr)?;

    let output = circuit.witness(dr, Empty)?.into_output();
    output.map(&mut Recorder(dr))?;
    Ok(())
}
