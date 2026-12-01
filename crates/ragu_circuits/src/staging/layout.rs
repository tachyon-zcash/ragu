//! Stage wire indices and their locations in rx polynomials.
//!
//! [`StageExt::rx`](super::StageExt::rx) writes packed multiplication rows
//! followed by the linear allocations. These helpers identify the physical
//! wire of each stage field and read its value from the polynomial.

use alloc::vec::Vec;
use core::marker::PhantomData;

use ragu_core::{
    Coeff, Result,
    convert::WireMap,
    drivers::{
        Driver, DriverTypes,
        emulator::{Emulator, Wireless},
    },
    gadgets::{Bound, Gadget},
    maybe::Empty,
};
use udon::field::Field;

use super::{Stage, check_stage_bounds, stage_dimensions};
use crate::polynomials::{Rank, sparse};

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
    let packed = S::packed_gates();
    let values = S::values();
    let (packed_values, num_gates) = stage_dimensions(values, packed)?;
    check_stage_bounds::<R>(S::skip_gates(), num_gates)?;
    let mut counter = Emulator::counter();
    let stage = S::default();
    let gadget = stage.witness(&mut counter, Empty)?;
    let num_wires = gadget.num_wires()?;
    if num_wires > values {
        return Err(ragu_core::Error::GateBoundExceeded { limit: num_gates });
    }
    if num_wires < packed_values {
        return Err(ragu_core::Error::InvalidWitness(
            "stage output does not fill its packed gates".into(),
        ));
    }
    let start = S::skip_gates() - 1;
    let packed_end = start + packed;
    let mut indices: Vec<_> = (4 * start..4 * packed_end).collect();
    for gate in packed_end..start + num_gates {
        indices.extend([4 * gate, 4 * gate + 3]);
    }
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
