//! Executable circuits for pages with selectively loaded stages.

use alloc::{vec, vec::Vec};
use core::marker::PhantomData;

use ragu_circuits::{
    Circuit, MaskObject, WithAux,
    paging::{LinearForm, Stages, stage_components},
    polynomials::{Rank, WalletRank},
    registry::{Registry, RegistryBuilder},
    staging::{page_mask, stage_mask},
};
use ragu_core::{
    Coeff, Error, Result,
    drivers::{Driver, DriverValue, LinearExpression},
    gadgets::{Bound, Kind},
    maybe::Maybe,
};
use ragu_primitives::{
    Element, WithSuffix,
    vec::{ConstLen, FixedVec},
};
use udon::field::Field;

use super::{Page, Plan};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    Unused,
    Stage,
    Local,
}

type OutputValues<F, const N: usize> = FixedVec<PhantomData<Kind![F; Element<'_, _>]>, ConstLen<N>>;

/// Replays a page at its assigned gate positions. The trace holds the local
/// assignment. A claim loads the stage polynomials listed in the page, at
/// the same positions, and evaluates the sum against the page's wiring.
///
/// `OUTPUTS` fixes the serialized output width of the circuit type. Positions
/// after the page's own outputs are padded with zeroes.
#[derive(Clone)]
pub struct PageCircuit<'plan, F, const OUTPUTS: usize> {
    page: &'plan Page<F>,
    gates: Vec<Gate>,
}

fn invalid(message: &'static str) -> Error {
    Error::Initialization(message.into())
}

impl<F: Field> Plan<F> {
    /// Registers the checked pages, their local masks, and the shared stage
    /// masks in that order. Each stage has one mask for the whole plan.
    /// # Errors
    /// Propagates errors checking and registering the circuits and masks.
    pub fn registry<const OUTPUTS: usize>(&self) -> Result<Registry<'_, F, WalletRank>> {
        let mut registry = RegistryBuilder::new();
        for page in self.pages() {
            if page
                .stages
                .iter()
                .any(|(name, span)| self.stages().get(name) != Some(span))
            {
                return Err(invalid("page stage differs from the shared layout"));
            }
            let circuit = page.circuit::<OUTPUTS>()?;
            circuit.check()?;
            let mask = circuit.final_mask()?;
            registry = registry
                .register_internal_circuit(circuit)?
                .register_mask(mask);
        }
        for span in self.stages().values() {
            registry = registry.register_mask(stage_mask(span.start, span.len())?);
        }
        registry.finalize()
    }
}

impl<F: Field> Page<F> {
    /// Checks that the page can replay at wallet rank and constructs its
    /// circuit, with outputs in (section, original output index) order.
    /// # Errors
    /// Refuses a layout that overlaps, exceeds the rank or output width, or
    /// has a form referring to a wire outside its local gates and stages.
    pub fn circuit<const OUTPUTS: usize>(&self) -> Result<PageCircuit<'_, F, OUTPUTS>> {
        if self.outputs.len() > OUTPUTS
            || self.constraints.len() + OUTPUTS + 2 >= WalletRank::num_coeffs()
        {
            return Err(invalid(
                "page exceeds its public output or constraint capacity",
            ));
        }
        let mut gates = vec![Gate::Unused; WalletRank::blind_gate()];
        for (_, span) in &self.stages {
            if span.start == 0 || span.end > gates.len() || span.is_empty() {
                return Err(invalid("stage outside page capacity"));
            }
            for slot in &mut gates[span.clone()] {
                if core::mem::replace(slot, Gate::Stage) != Gate::Unused {
                    return Err(invalid("overlapping page stages"));
                }
            }
        }
        for &gate in self.gates.values() {
            if gate == 0 || gate >= gates.len() || gates[gate] != Gate::Unused {
                return Err(invalid("overlapping or out-of-bounds local gate"));
            }
            gates[gate] = Gate::Local;
        }
        let end = gates
            .iter()
            .rposition(|gate| *gate != Gate::Unused)
            .unwrap_or(0)
            + 1;
        gates.truncate(end);
        for &(wire, _) in self
            .constraints
            .values()
            .chain(self.outputs.values())
            .flatten()
        {
            let wire = wire as usize;
            let valid = match gates.get(wire / 4) {
                Some(Gate::Local | Gate::Stage) => true,
                _ => wire == 3,
            };
            if !valid {
                return Err(invalid("page form refers to a wire the page does not load"));
            }
        }
        Ok(PageCircuit { page: self, gates })
    }
}

impl<F: Field, const OUTPUTS: usize> PageCircuit<'_, F, OUTPUTS> {
    /// Gate rows through the final loaded stage or local gate, including
    /// the system gate and any unused rows between them.
    pub fn rows(&self) -> usize {
        self.gates.len()
    }

    /// Mask for the page's own trace polynomial. All of the loaded stages'
    /// slots are zero in this polynomial.
    /// # Errors
    /// Propagates an error constructing the mask at wallet rank.
    pub fn final_mask(&self) -> Result<MaskObject<WalletRank>> {
        let mut spans = Vec::new();
        for (gate, &kind) in self.gates.iter().enumerate() {
            if kind == Gate::Local {
                match spans.last_mut() {
                    Some(core::ops::Range { end, .. }) if *end == gate => *end += 1,
                    _ => spans.push(gate..gate + 1),
                }
            }
        }
        page_mask(&spans)
    }

    /// Checks the executable circuit's emitted forms against the plan.
    /// # Errors
    /// Returns an error if the replay changes a gate position, constraint,
    /// or serialized output.
    pub fn check(&self) -> Result<()> {
        let recording = stage_components(
            self,
            &Stages {
                spans: Vec::new(),
                carry: 0,
                pages: 1,
            },
        )?;
        let allocated = recording
            .components
            .iter()
            .map(|part| part.gates.len())
            .sum::<usize>();
        let Some((outputs, padding)) = recording.outputs.split_at_checked(self.page.outputs.len())
        else {
            return Err(invalid("page replay emitted too few outputs"));
        };
        let ordered = |form: &LinearForm<F>| {
            let mut terms = form.clone();
            terms.sort_unstable_by_key(|&(wire, _)| wire);
            terms
        };
        if allocated + 1 != self.rows()
            || !recording
                .constraints
                .into_iter()
                .eq(self.page.constraints.values().map(ordered))
            || !outputs
                .iter()
                .cloned()
                .eq(self.page.outputs.values().map(ordered))
            || padding.len() != OUTPUTS + 1 - outputs.len()
            || padding.iter().any(|form| !form.is_empty())
        {
            return Err(invalid("page replay does not match its plan"));
        }
        Ok(())
    }
}

impl<F: Field, const OUTPUTS: usize> Circuit<F> for PageCircuit<'_, F, OUTPUTS> {
    type Instance<'source> = &'source [F];
    // The combined assignment, including the inputs from the loaded stages.
    type Witness<'source> = &'source [[F; 4]];
    type Output = Kind![F; WithSuffix<'_, _, OutputValues<F, OUTPUTS>>];
    type Aux<'source> = ();

    fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = F>>(
        &self,
        dr: &mut D,
        instance: DriverValue<D, Self::Instance<'source>>,
    ) -> Result<Bound<'dr, D, Self::Output>>
    where
        Self: 'dr,
    {
        D::try_just(|| {
            if instance.snag().len() != self.page.outputs.len() {
                return Err(Error::InvalidWitness(
                    "wrong number of page instance values".into(),
                ));
            }
            Ok(())
        })?;
        let values = FixedVec::try_from_fn(|i| {
            if i < self.page.outputs.len() {
                Element::alloc(dr, &mut (), D::just(|| instance.snag()[i]))
            } else {
                Ok(Element::zero(dr))
            }
        })?;
        Ok(WithSuffix::new(values, Element::zero(dr)))
    }

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = F>>(
        &self,
        dr: &mut D,
        assignment: DriverValue<D, Self::Witness<'source>>,
    ) -> Result<WithAux<Bound<'dr, D, Self::Output>, DriverValue<D, Self::Aux<'source>>>>
    where
        Self: 'dr,
    {
        D::try_just(|| {
            if assignment.snag().len() != self.rows() {
                return Err(Error::InvalidWitness(
                    "wrong number of page gate rows".into(),
                ));
            }
            Ok(())
        })?;
        let mut wires = Vec::with_capacity(self.rows());
        wires.push(core::array::from_fn(|_| D::ONE));
        for (gate, kind) in self.gates.iter().enumerate().skip(1) {
            let coeff = |wire| match kind {
                Gate::Local => Coeff::Arbitrary(assignment.snag()[gate][wire]),
                _ => Coeff::Zero,
            };
            let (a, b, c, extra) = dr.gate(|| Ok((coeff(0), coeff(1), coeff(2))))?;
            let d = dr.assign_extra(extra, || Ok(coeff(3)))?;
            wires.push([a, b, c, d]);
        }
        fn combine<W: Clone, F: Field, L: LinearExpression<W, F>>(
            lc: L,
            form: &LinearForm<F>,
            wires: &[[W; 4]],
        ) -> L {
            form.iter().fold(lc, |lc, &(wire, coeff)| {
                let wire = wire as usize;
                lc.add_term(&wires[wire / 4][wire % 4], Coeff::Arbitrary(coeff))
            })
        }
        for form in self.page.constraints.values() {
            dr.enforce_zero(|lc| combine(lc, form, &wires))?;
        }
        let mut outputs = self.page.outputs.values();
        let output = FixedVec::from_fn(|_| {
            let Some(form) = outputs.next() else {
                return Element::zero(dr);
            };
            let wire = dr.add(|lc| combine(lc, form, &wires));
            let value = D::just(|| {
                form.iter()
                    .map(|&(wire, coeff)| {
                        let wire = wire as usize;
                        let value = if wire == 3 {
                            F::ONE
                        } else {
                            assignment.snag()[wire / 4][wire % 4]
                        };
                        value * coeff
                    })
                    .sum()
            });
            Element::promote(wire, value)
        });
        Ok(WithAux::new(
            WithSuffix::new(output, Element::zero(dr)),
            D::unit(),
        ))
    }
}
