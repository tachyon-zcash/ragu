//! Inspect the parts of a circuit that can be placed apart using only its stages.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};
use core::ops::Range;

use ragu_core::{Coeff, Error, Result, drivers::DriverTypes, gadgets::Gadget};
use ragu_primitives::{GadgetExt as _, io::Write};
use udon::field::Field;

use super::{
    Stages,
    record::{Prober, Recording, allocate_system},
};
use crate::{
    Circuit,
    polynomials::Rank,
    staging::{Stage, StageBuilder},
};

/// A group of gates and constraints that communicates with other groups
/// through the original stages. Gates of a routine stay together.
#[derive(Debug)]
pub struct StageComponent {
    /// The local gates in this group, in their original order.
    pub gates: Vec<usize>,
    /// Original spans that must be placed contiguously and in order.
    pub routines: Vec<Range<usize>>,
    /// The source constraint indices assigned here.
    pub constraints: Vec<usize>,
    /// The source public-output indices assigned here.
    pub outputs: Vec<usize>,
    /// The indices in [`Stages::spans`] of the stages these constraints or
    /// public outputs read.
    pub stages: BTreeSet<usize>,
}

/// A linear combination of gate wires, numbered four wires per gate.
pub type LinearForm<F> = Vec<(u32, F)>;

/// The complete emitted relation divided into components that can share
/// the original stages across pages.
pub struct StageRecording<F> {
    /// Independent groups of local gates.
    pub components: Vec<StageComponent>,
    /// Linear constraints over the original gate wires.
    pub constraints: Vec<LinearForm<F>>,
    /// The serialized public outputs in their original order.
    pub outputs: Vec<LinearForm<F>>,
    /// Logical local gate IDs in the order of their rows in a traced
    /// polynomial. The floor planner places all root gates before routines.
    pub trace_order: Vec<usize>,
}

/// Emits parts of one relation on a single driver with shared stage wires.
///
/// Each part can use an existing stage chain. Its names identify the stage
/// commitments in the combined relation. Only the part's own gates are new
/// each time. The returned recording uses the part's original numbering for
/// the pager's gate and output map.
pub struct StageComposer<F> {
    driver: Prober<F>,
    stages: BTreeMap<&'static str, Range<usize>>,
}

impl<F: Field> StageComposer<F> {
    /// Starts a new relation with its system gate.
    ///
    /// # Errors
    /// Propagates an error allocating the system gate.
    pub fn new() -> Result<Self> {
        let mut driver = Prober::new();
        allocate_system(&mut driver)?;
        Ok(Self {
            driver,
            stages: BTreeMap::new(),
        })
    }

    /// Emits a body using the named shared stages in its chain order.
    ///
    /// # Errors
    /// Propagates synthesis errors or refuses a body that refers to a wire
    /// outside its stages and local gates.
    pub fn emit<'dr, R: Rank, L: Stage<F, R>, G>(
        &mut self,
        names: &[&'static str],
        check: impl FnOnce(StageBuilder<'_, 'dr, Prober<F>, R, (), L>) -> Result<G>,
    ) -> Result<StageRecording<F>>
    where
        G: Gadget<'dr, Prober<F>>,
        G::Kind: Write<F>,
    {
        let spans = L::gate_ranges();
        if names.len() != spans.len() || names.iter().collect::<BTreeSet<_>>().len() != names.len()
        {
            return Err(Error::Initialization("invalid stage names for body".into()));
        }

        let mut shared = Vec::with_capacity(spans.len());
        let mut reserved = Vec::new();
        for (&name, span) in names.iter().zip(&spans) {
            let range = match self.stages.entry(name) {
                alloc::collections::btree_map::Entry::Occupied(entry) => entry.get().clone(),
                alloc::collections::btree_map::Entry::Vacant(entry) => {
                    let start = self.driver.recording.num_gates;
                    for _ in span.clone() {
                        let (_, _, _, extra) = self
                            .driver
                            .gate(|| Ok((Coeff::Zero, Coeff::Zero, Coeff::Zero)))?;
                        self.driver.assign_extra(extra, || Ok(Coeff::Zero))?;
                    }
                    entry.insert(start..self.driver.recording.num_gates).clone()
                }
            };
            if range.len() != span.len() {
                return Err(Error::Initialization("incompatible shared stage".into()));
            }
            reserved.extend(range.clone().map(|gate| {
                let gate = 4 * gate as u32;
                [gate, gate + 1, gate + 2, gate + 3]
            }));
            shared.push(range);
        }

        let start = self.driver.recording.num_gates;
        let raw_start = self.driver.recording.raw.len();
        let routine_start = self.driver.recording.routines.len();
        let output = check(StageBuilder::over_reserved(&mut self.driver, &reserved))?;
        let mut written = Vec::new();
        output.write(&mut self.driver, &mut written)?;
        let recording = &self.driver.recording;
        let body = start..recording.num_gates;

        let own_start = 1 + reserved.len();
        let local_gate = |gate| {
            if gate == 0 {
                Some(0)
            } else if body.contains(&gate) {
                Some(own_start + gate - start)
            } else {
                shared.iter().zip(&spans).find_map(|(stage, span)| {
                    stage
                        .contains(&gate)
                        .then(|| span.start + gate - stage.start)
                })
            }
        };
        let form = |terms| {
            let mut form = recording.expand(terms);
            for (wire, _) in &mut form {
                let gate = local_gate((*wire / 4) as usize).ok_or_else(|| {
                    Error::Initialization("a body reads another body's local wire".into())
                })?;
                *wire = 4 * gate as u32 + *wire % 4;
            }
            form.sort_unstable_by_key(|&(wire, _)| wire);
            Ok(form)
        };
        let constraints = recording.raw[raw_start..]
            .iter()
            .map(|(_, terms)| form(terms.clone()))
            .collect::<Result<Vec<_>>>()?;
        let outputs = written
            .iter()
            .map(|element| form(vec![(*element.wire(), F::ONE)]))
            .collect::<Result<Vec<_>>>()?;
        let routines = recording.routines[routine_start..]
            .iter()
            .map(|span| own_start + span.start - start..own_start + span.end - start)
            .collect();
        let stages = Stages {
            spans,
            carry: 0,
            pages: 1,
        };
        Ok(components(
            &stages,
            &recording.segments[body],
            routines,
            constraints,
            outputs,
        ))
    }
}

fn root(parents: &mut [usize], mut index: usize) -> usize {
    while parents[index] != index {
        parents[index] = parents[parents[index]];
        index = parents[index];
    }
    index
}

fn join(parents: &mut [usize], first: usize, second: usize) {
    let first = root(parents, first);
    let second = root(parents, second);
    // The earliest gate identifies the component for deterministic results.
    parents[first.max(second)] = first.min(second);
}

/// Finds components of the expanded circuit constraints and public outputs.
///
/// Each linear form that names several local gates ties those gates to the
/// same component. A wire of a stage names the same committed value in
/// every component. Forms over stages alone can be placed separately.
///
/// # Errors
///
/// Propagates an error walking the circuit.
pub fn stage_components<F: Field, C: Circuit<F>>(
    circuit: &C,
    stages: &Stages,
) -> Result<StageRecording<F>> {
    let recording = Recording::with_serialized_outputs(circuit)?;
    let segments = recording
        .segments
        .get(stages.own_start()..)
        .ok_or_else(|| Error::Initialization("stage spans extend past the circuit trace".into()))?;
    Ok(components(
        stages,
        segments,
        recording.routines,
        recording
            .constraints
            .into_iter()
            .map(|(_, terms)| terms)
            .collect(),
        recording.outputs,
    ))
}

fn components<F: Field>(
    stages: &Stages,
    segments: &[usize],
    routines: Vec<Range<usize>>,
    constraints: Vec<LinearForm<F>>,
    outputs: Vec<LinearForm<F>>,
) -> StageRecording<F> {
    let first = stages.own_start();
    let size = segments.len();
    let forms = constraints.iter().chain(&outputs);
    let local = |wire: u32| ((wire / 4) as usize).checked_sub(first);

    let mut parents: Vec<_> = (0..size).collect();
    for terms in forms.clone() {
        let mut gates = terms.iter().filter_map(|&(wire, _)| local(wire));
        if let Some(first) = gates.next() {
            for gate in gates {
                join(&mut parents, first, gate);
            }
        }
    }
    for routine in &routines {
        assert!(
            routine.start >= first,
            "the recorded routine belongs to the body"
        );
        for gate in routine.start + 1..routine.end {
            join(&mut parents, routine.start - first, gate - first);
        }
    }

    let mut component_of = vec![usize::MAX; size];
    let mut components: Vec<StageComponent> = Vec::new();
    for gate in 0..size {
        let owner = root(&mut parents, gate);
        if owner == gate {
            component_of[owner] = components.len();
            components.push(StageComponent {
                gates: Vec::new(),
                routines: Vec::new(),
                constraints: Vec::new(),
                outputs: Vec::new(),
                stages: BTreeSet::new(),
            });
        }
        component_of[gate] = component_of[owner];
        components[component_of[gate]].gates.push(first + gate);
    }
    for routine in routines {
        components[component_of[routine.start - first]]
            .routines
            .push(routine);
    }
    let mut stage_only = BTreeMap::new();
    for (index, terms) in forms.enumerate() {
        let locations = terms
            .iter()
            .filter_map(|&(wire, _)| stages.stage_of((wire / 4) as usize).map(|(stage, _)| stage));
        let mut owners = terms.iter().filter_map(|&(wire, _)| local(wire));
        let owner = if let Some(gate) = owners.next() {
            let owner = component_of[gate];
            assert!(owners.all(|gate| component_of[gate] == owner));
            components[owner].stages.extend(locations);
            owner
        } else {
            let locations: BTreeSet<_> = locations.collect();
            *stage_only.entry(locations.clone()).or_insert_with(|| {
                let owner = components.len();
                components.push(StageComponent {
                    gates: Vec::new(),
                    routines: Vec::new(),
                    constraints: Vec::new(),
                    outputs: Vec::new(),
                    stages: locations,
                });
                owner
            })
        };
        if index < constraints.len() {
            components[owner].constraints.push(index);
        } else {
            components[owner].outputs.push(index - constraints.len());
        }
    }
    let mut trace_order: Vec<_> = (first..first + size).collect();
    trace_order.sort_unstable_by_key(|&gate| (segments[gate - first], gate));
    StageRecording {
        components,
        constraints,
        outputs,
        trace_order,
    }
}
