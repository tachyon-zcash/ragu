//! Stage wire layouts and their locations in rx polynomials.
//!
//! A layout maps stage outputs in gadget traversal order onto physical
//! wires. Circuit synthesis and [`StageExt::rx`](super::StageExt::rx) use the
//! same map to reserve wires and assign polynomial coefficients.

use alloc::vec::Vec;
use core::{iter, marker::PhantomData};

use ragu_core::{
    Coeff, Error, Result,
    convert::WireMap,
    drivers::{
        Driver, DriverTypes,
        emulator::{Emulator, Wireless},
    },
    gadgets::{Bound, Gadget},
    maybe::Empty,
};
use udon::field::Field;

use super::{Stage, check_stage_bounds};
use crate::polynomials::{Rank, sparse};

/// The physical columns used by a row of stage outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageRow {
    /// One value on A.
    A,
    /// Two values, on A and D.
    Ad,
    /// Four values on A, B, C, and D, held to both gate equations.
    Abcd,
}

impl StageRow {
    fn slots(self) -> &'static [usize] {
        match self {
            Self::A => &[0],
            Self::Ad => &[0, 3],
            Self::Abcd => &[0, 1, 2, 3],
        }
    }
}

/// Fixed row groups followed by an optional repeating row pattern.
///
/// Gadget outputs fill the rows in traversal order. Fixed rows must receive
/// all of their values and fit within [`Stage::values`]. A layout with a
/// repeating pattern uses it for the remaining capacity. A layout made
/// entirely of fixed rows covers the capacity exactly. Polynomial
/// extraction fills unused slots with zeros. Packed rows always take four
/// values.
///
/// One packed row followed by A/D pairs uses three gates for a capacity
/// of seven values. The last gate holds one value on A.
///
/// ```
/// use ragu_circuits::staging::{StageLayout, StageRow};
///
/// let layout = StageLayout::rows(1, StageRow::Abcd).then_repeat(StageRow::Ad);
/// let slots: Vec<_> = layout.row_slots(7).unwrap().collect();
/// assert_eq!(slots, [&[0, 1, 2, 3][..], &[0, 3], &[0]]);
/// ```
#[derive(Clone, Debug)]
pub struct StageLayout {
    fixed: Vec<(usize, StageRow)>,
    tail: Option<StageRow>,
}

/// A layout resolved against the stage's declared output capacity.
pub(super) struct ResolvedLayout<'a> {
    layout: &'a StageLayout,
    capacity: usize,
    tail_values: usize,
    required_values: usize,
    pub(super) gates: usize,
}

impl<'a> ResolvedLayout<'a> {
    pub(super) fn check_output(&self, values: usize) -> Result<()> {
        if values > self.capacity {
            return Err(Error::GateBoundExceeded { limit: self.gates });
        }
        if values < self.required_values {
            return Err(Error::InvalidWitness(
                "stage output does not fill its required rows".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn row_slots(self) -> impl Iterator<Item = &'static [usize]> + 'a {
        let fixed = self
            .layout
            .fixed
            .iter()
            .flat_map(|&(rows, pattern)| iter::repeat_n(pattern.slots(), rows));
        let tail_values = self.tail_values;
        let tail = self.layout.tail.into_iter().flat_map(move |pattern| {
            let slots = pattern.slots();
            let width = slots.len();
            let leftover = tail_values % width;
            iter::repeat_n(slots, tail_values / width)
                .chain((leftover != 0).then_some(&slots[..leftover]))
        });
        fixed.chain(tail)
    }
}

impl StageLayout {
    /// Repeats a row pattern for the stage's full declared capacity.
    pub const fn repeat(pattern: StageRow) -> Self {
        Self {
            fixed: Vec::new(),
            tail: Some(pattern),
        }
    }

    /// Declares a fixed number of full rows with the given pattern.
    pub fn rows(count: usize, pattern: StageRow) -> Self {
        Self {
            fixed: Vec::new(),
            tail: None,
        }
        .then_rows(count, pattern)
    }

    /// Appends full rows to the fixed prefix.
    pub fn then_rows(mut self, count: usize, pattern: StageRow) -> Self {
        if count != 0 {
            self.fixed.push((count, pattern));
        }
        self
    }

    /// Sets the row pattern for the capacity left after the fixed rows.
    pub fn then_repeat(mut self, pattern: StageRow) -> Self {
        self.tail = Some(pattern);
        self
    }

    /// Whether the layout has any packed rows. A proven circuit must load
    /// a stage with packed rows to enforce their gate equations.
    ///
    /// # Errors
    /// Returns an error if the layout is incompatible with the capacity.
    pub fn has_packed_rows(&self, capacity: usize) -> Result<bool> {
        let resolved = self.resolve(capacity)?;
        Ok(self
            .fixed
            .iter()
            .any(|&(_, pattern)| pattern == StageRow::Abcd)
            || (self.tail == Some(StageRow::Abcd) && resolved.tail_values != 0))
    }

    pub(super) fn resolve(&self, capacity: usize) -> Result<ResolvedLayout<'_>> {
        let overflow = || Error::Initialization("stage layout size overflows usize".into());
        let mut fixed_values = 0usize;
        let mut fixed_gates = 0usize;
        for &(gates, pattern) in &self.fixed {
            let values = gates
                .checked_mul(pattern.slots().len())
                .ok_or_else(overflow)?;
            fixed_values = fixed_values.checked_add(values).ok_or_else(overflow)?;
            // Each row has at least one slot, so fixed_gates fits if fixed_values fits.
            fixed_gates += gates;
        }
        let tail_values = capacity.checked_sub(fixed_values).ok_or_else(|| {
            Error::Initialization("fixed stage rows exceed the declared capacity".into())
        })?;
        let tail_gates = match self.tail {
            Some(pattern) => {
                let width = pattern.slots().len();
                if pattern == StageRow::Abcd && !tail_values.is_multiple_of(width) {
                    return Err(Error::Initialization(
                        "a packed tail must reserve four values per row".into(),
                    ));
                }
                tail_values.div_ceil(width)
            }
            None if tail_values == 0 => 0,
            None => {
                return Err(Error::Initialization(
                    "fixed stage rows do not cover the declared capacity".into(),
                ));
            }
        };
        let required_values = if self.tail == Some(StageRow::Abcd) {
            capacity
        } else {
            fixed_values
        };
        Ok(ResolvedLayout {
            layout: self,
            capacity,
            tail_values,
            required_values,
            gates: fixed_gates + tail_gates,
        })
    }

    /// The output slots in each row. Slot numbers 0 through 3 represent A
    /// through D. Padding has no output slot.
    ///
    /// # Errors
    /// Returns an error if the layout is incompatible with the capacity.
    pub fn row_slots(
        &self,
        capacity: usize,
    ) -> Result<impl Iterator<Item = &'static [usize]> + '_> {
        Ok(self.resolve(capacity)?.row_slots())
    }
}

/// A driver that is never driven: its `usize` wires let a stage gadget be
/// rebound onto physical wire indices, exactly as [`StageGuard`](super::StageGuard)
/// rebinds it onto the reserved wires, so a stage field can be named by index.
pub struct Indexed<F>(PhantomData<F>);

impl<F: Field> DriverTypes for Indexed<F> {
    type ImplField = F;
    type ImplWire = usize;
    type MaybeKind = Empty;
    type LCadd = ();
    type LCenforce = ();
    type Extra = ();

    fn gate(
        &mut self,
        _: impl Fn() -> Result<(Coeff<F>, Coeff<F>, Coeff<F>)>,
    ) -> Result<(usize, usize, usize, ())> {
        unreachable!("`Indexed` only rebinds wires; it is never driven")
    }

    fn assign_extra(&mut self, _: (), _: impl Fn() -> Result<Coeff<F>>) -> Result<usize> {
        unreachable!("`Indexed` only rebinds wires; it is never driven")
    }
}

impl<'dr, F: Field> Driver<'dr> for Indexed<F> {
    type F = F;
    type Wire = usize;
    const ONE: usize = usize::MAX;

    fn add(&mut self, _: impl Fn(())) -> usize {
        unreachable!("`Indexed` only rebinds wires; it is never driven")
    }

    fn enforce_zero(&mut self, _: impl Fn(())) -> Result<()> {
        unreachable!("`Indexed` only rebinds wires; it is never driven")
    }
}

/// Hands out a stage's physical wire indices in the order `StageWireInjector`
/// hands out its reserved wires.
struct Indexer<F> {
    indices: alloc::vec::IntoIter<usize>,
    _marker: PhantomData<F>,
}

impl<F: Field> WireMap<F> for Indexer<F> {
    type Src = Emulator<Wireless<Empty, F>>;
    type Dst = Indexed<F>;

    fn convert_wire(&mut self, _: &()) -> Result<usize> {
        self.indices.next().ok_or_else(|| {
            ragu_core::Error::InvalidWitness("stage output exceeds its wire layout".into())
        })
    }
}

/// Collects the wires of a gadget already bound to [`Indexed`], in
/// traversal order — the same order the stage injector assigns them.
struct WireCollector<F> {
    wires: Vec<usize>,
    _marker: PhantomData<F>,
}

impl<F: Field> WireMap<F> for WireCollector<F> {
    type Src = Indexed<F>;
    type Dst = Indexed<F>;

    fn convert_wire(&mut self, wire: &usize) -> Result<usize> {
        self.wires.push(*wire);
        Ok(*wire)
    }
}

/// The physical wire indices of a sub-gadget of a stage output rebound by
/// [`physical_stage_wire_indices`] (a `Point` yields its two coordinates).
pub fn wires_of<'dr, F: Field, G: Gadget<'dr, Indexed<F>>>(gadget: &G) -> Result<Vec<usize>> {
    let mut collector = WireCollector::<F> {
        wires: Vec::new(),
        _marker: PhantomData,
    };
    gadget.map(&mut collector)?;
    Ok(collector.wires)
}

/// The physical wire indices of the wires `select` picks from stage `S`'s
/// output gadget. An index counts all four wires of each reserved gate in
/// `(a, b, c, d)` order, starting immediately after SYSTEM: a packed gate's
/// values take all four, and a linear gate's its $a$ and $d$.
///
/// # Errors
///
/// Returns an error if the stage layout exceeds the rank, the output gadget
/// exceeds its declared value count or does not fill its packed gates, or the
/// stage witness or `select` fails.
pub fn physical_stage_wire_indices<F: Field, R: Rank, S: Stage<F, R> + Default>(
    select: impl for<'dst> FnOnce(Bound<'dst, Indexed<F>, S::OutputKind>) -> Result<Vec<usize>>,
) -> Result<Vec<usize>> {
    let layout = S::layout();
    let layout = layout.resolve(S::values())?;
    let skip = S::skip_gates();
    check_stage_bounds::<R>(skip, layout.gates)?;
    let mut counter = Emulator::counter();
    let stage = S::default();
    let gadget = stage.witness(&mut counter, Empty)?;
    let num_wires = gadget.num_wires()?;
    layout.check_output(num_wires)?;
    let indices: Vec<_> = layout
        .row_slots()
        .enumerate()
        .flat_map(|(row, slots)| slots.iter().map(move |slot| 4 * (skip - 1 + row) + slot))
        .take(num_wires)
        .collect();
    let mut indexer = Indexer::<F> {
        indices: indices.into_iter(),
        _marker: PhantomData,
    };
    let rebound = gadget.map(&mut indexer)?;
    select(rebound)
}

/// The degree at which a two-wire stage layout carries the value at
/// allocation ordinal `index`: the $a$ wire of its gate for an even index,
/// the $d$ wire for an odd one, in the trace layout (`a[g]` at
/// $2n - 1 - g$, `d[g]` at $4n - 1 - g$), the SYSTEM gate being gate zero.
///
/// This is for two-wire layouts addressed by allocation ordinal, not physical
/// wire indices from [`physical_stage_wire_indices`].
/// `index` must be an allocation ordinal within the rank's gate capacity.
pub fn two_wire_degree<R: Rank>(index: usize) -> usize {
    let gate = 1 + index / 2;
    if index.is_multiple_of(2) {
        2 * R::n() - 1 - gate
    } else {
        4 * R::n() - 1 - gate
    }
}

/// The degree of a physical wire index from [`physical_stage_wire_indices`].
pub fn stage_wire_degree<R: Rank>(index: usize) -> usize {
    let gate = 1 + index / 4;
    match index % 4 {
        0 => 2 * R::n() - 1 - gate,
        1 => 2 * R::n() + gate,
        2 => gate,
        _ => 4 * R::n() - 1 - gate,
    }
}

/// Reads a stage's values off its rx polynomial by physical wire index.
pub struct StageReader<F, R> {
    coeffs: Vec<F>,
    _marker: PhantomData<R>,
}

impl<F: Field, R: Rank> StageReader<F, R> {
    /// Takes the polynomial's coefficients, densely.
    pub fn new(rx: &sparse::Polynomial<F, R>) -> Self {
        Self {
            coeffs: rx.iter_coeffs().collect(),
            _marker: PhantomData,
        }
    }

    /// The value at physical index `index` from [`physical_stage_wire_indices`].
    ///
    /// `index` must name a reserved stage wire within the rank's gate capacity.
    pub fn read_physical(&self, index: usize) -> F {
        self.coeffs[stage_wire_degree::<R>(index)]
    }
}
