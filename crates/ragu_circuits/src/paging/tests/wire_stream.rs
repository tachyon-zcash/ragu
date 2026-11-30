//! A routine over a [`WireStream`] of `N` wires and the same routine over
//! `[Element; N]` give the same segments, fingerprints, wiring polynomial
//! and trace.
//!
//! The fingerprint also distinguishes streams of different lengths.

use alloc::vec::Vec;
use core::{any::TypeId, marker::PhantomData};

use proptest::prelude::*;
use ragu_core::{
    Coeff, Result,
    drivers::{Driver, DriverTypes, DriverValue, emulator::Emulator},
    gadgets::{Bound, Gadget, Kind},
    maybe::{Empty, Maybe},
    pasta::Fp,
    routines::{Prediction, Routine},
};
use ragu_primitives::{Element, allocator::Standard};

use super::{Flat, R};
use crate::{
    Circuit, CircuitExt, WithAux, floor_planner, into_wiring_object,
    metrics::{self, DeepFingerprint, RoutineIdentity},
    paging::{Pages, wire_stream::WireStream},
    polynomials::TestRank,
    raw::{self, CircuitAdapterRef},
    staging::MultiStage,
};

/// What both routines run: the square of each element, each plus the sum
/// of the elements before it and tied to the next element by a constraint.
fn body<'dr, D: Driver<'dr, F = Fp>>(
    dr: &mut D,
    input: &[Element<'dr, D>],
) -> Result<Vec<Element<'dr, D>>> {
    let mut sum = Element::zero(dr);
    let mut output = Vec::with_capacity(input.len());
    for (index, element) in input.iter().enumerate() {
        let square = element.square(dr)?;
        output.push(square.add(dr, &sum));
        sum = sum.add(dr, element);
        if let Some(next) = input.get(index + 1) {
            square.sub(dr, next).sub(dr, &sum).enforce_zero(dr)?;
        }
    }
    Ok(output)
}

/// The routine over an array of `N` elements.
#[derive(Clone)]
struct OverArray<const N: usize>;

impl<const N: usize> Routine<Fp> for OverArray<N> {
    type Input = [PhantomData<Kind![Fp; Element<'_, _>]>; N];
    type Output = [PhantomData<Kind![Fp; Element<'_, _>]>; N];
    type Aux<'dr> = ();

    fn execute<'dr, D: Driver<'dr, F = Fp>>(
        &self,
        dr: &mut D,
        input: Bound<'dr, D, Self::Input>,
        _: DriverValue<D, ()>,
    ) -> Result<Bound<'dr, D, Self::Output>> {
        Ok(body(dr, &input)?
            .try_into()
            .unwrap_or_else(|_| unreachable!("one output for each input")))
    }

    fn predict<'dr, D: Driver<'dr, F = Fp>>(
        &self,
        _: &mut D,
        _: &Bound<'dr, D, Self::Input>,
    ) -> Result<Prediction<Bound<'dr, D, Self::Output>, DriverValue<D, ()>>> {
        Ok(Prediction::Unknown(D::unit()))
    }
}

/// Elements whose number is known only at run time: their wires as the
/// one stream of the gadget, and their values beside it, since a stream's
/// wires carry none.
#[derive(Gadget)]
struct Elements<'dr, D: Driver<'dr>> {
    #[ragu(gadget)]
    wires: WireStream<'dr, D>,
    #[ragu(value)]
    values: DriverValue<D, Vec<D::F>>,
}

impl<'dr, D: Driver<'dr>> Elements<'dr, D> {
    fn of(elements: &[Element<'dr, D>]) -> Self {
        Elements {
            wires: elements
                .iter()
                .map(|element| element.wire().clone())
                .collect(),
            values: D::just(|| {
                elements
                    .iter()
                    .map(|element| *element.value().take())
                    .collect()
            }),
        }
    }

    fn elements(&self) -> Vec<Element<'dr, D>> {
        self.wires
            .as_slice()
            .iter()
            .enumerate()
            .map(|(index, wire)| {
                let value = self.values.as_ref().map(|values| values[index]);
                Element::promote(wire.clone(), value)
            })
            .collect()
    }
}

/// The routine over a stream of wires, of whatever length it is given.
#[derive(Clone)]
struct OverStream;

impl Routine<Fp> for OverStream {
    type Input = Kind![Fp; Elements<'_, _>];
    type Output = Kind![Fp; Elements<'_, _>];
    type Aux<'dr> = ();

    fn execute<'dr, D: Driver<'dr, F = Fp>>(
        &self,
        dr: &mut D,
        input: Bound<'dr, D, Self::Input>,
        _: DriverValue<D, ()>,
    ) -> Result<Bound<'dr, D, Self::Output>> {
        Ok(Elements::of(&body(dr, &input.elements())?))
    }

    fn predict<'dr, D: Driver<'dr, F = Fp>>(
        &self,
        _: &mut D,
        _: &Bound<'dr, D, Self::Input>,
    ) -> Result<Prediction<Bound<'dr, D, Self::Output>, DriverValue<D, ()>>> {
        Ok(Prediction::Unknown(D::unit()))
    }
}

/// A circuit that allocates `N` elements, calls one of the two routines on
/// them twice, the second time on what the first gave, and ties the last
/// output to the first input.
struct Calls<const N: usize> {
    stream: bool,
}

impl<const N: usize> Circuit<Fp> for Calls<N> {
    type Instance<'source> = ();
    type Witness<'source> = [Fp; N];
    type Output = ();
    type Aux<'source> = ();

    fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
        &self,
        _: &mut D,
        _: DriverValue<D, ()>,
    ) -> Result<()>
    where
        Self: 'dr,
    {
        Ok(())
    }

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
        &self,
        dr: &mut D,
        witness: DriverValue<D, [Fp; N]>,
    ) -> Result<WithAux<(), DriverValue<D, ()>>>
    where
        Self: 'dr,
    {
        let allocator = &mut Standard::new();
        let input = (0..N)
            .map(|index| Element::alloc(dr, allocator, witness.as_ref().map(|w| w[index])))
            .collect::<Result<Vec<_>>>()?;
        let output = if self.stream {
            let first = dr.routine(OverStream, Elements::of(&input))?;
            dr.routine(OverStream, first)?.elements()
        } else {
            let array = |elements: Vec<Element<'dr, D>>| -> [Element<'dr, D>; N] {
                elements
                    .try_into()
                    .unwrap_or_else(|_| unreachable!("N elements"))
            };
            let first = dr.routine(OverArray::<N>, array(input.clone()))?;
            dr.routine(OverArray::<N>, first)?.to_vec()
        };
        if let (Some(last), Some(first)) = (output.last(), input.first()) {
            last.sub(dr, first).enforce_zero(dr)?;
        }
        Ok(WithAux::new((), D::unit()))
    }
}

/// Each segment's gates, constraints and, for a routine, fingerprint.
fn segments<C: Circuit<Fp>>(circuit: &C) -> Result<Vec<(usize, usize, Option<DeepFingerprint>)>> {
    Ok(metrics::eval(circuit)?
        .segments
        .iter()
        .map(|segment| {
            let fingerprint = match segment.identity() {
                RoutineIdentity::Routine(fingerprint) => Some(*fingerprint),
                RoutineIdentity::Root => None,
            };
            (segment.num_gates(), segment.num_constraints(), fingerprint)
        })
        .collect())
}

/// Compare the polynomial digest and the three independent evaluation paths.
fn compare_wiring<const N: usize>(array: Calls<N>, stream: Calls<N>) -> Result<()> {
    let array = into_wiring_object::<Fp, _, TestRank>(array)?;
    let stream = into_wiring_object::<Fp, _, TestRank>(stream)?;
    let array_plan = floor_planner::floor_plan(array.segment_records());
    let stream_plan = floor_planner::floor_plan(stream.segment_records());
    let digest = |object: &dyn crate::WiringObject<Fp, TestRank>, plan: &[_]| {
        let mut state = blake2b_simd::Params::new().to_state();
        object.monomials(plan).hash_into(&mut state);
        state.finalize()
    };
    assert_eq!(digest(&*array, &array_plan), digest(&*stream, &stream_plan));

    let (x, y) = (Fp::from(5), Fp::from(17));
    assert_eq!(array.sxy(x, y, &array_plan), stream.sxy(x, y, &stream_plan));
    assert!(
        array
            .sx(x, &array_plan)
            .iter_coeffs()
            .eq(stream.sx(x, &stream_plan).iter_coeffs())
    );
    assert!(
        array
            .sy(y, &array_plan)
            .iter_coeffs()
            .eq(stream.sy(y, &stream_plan).iter_coeffs())
    );
    Ok(())
}

/// The values of each segment's gates.
fn trace<const N: usize>(circuit: &Calls<N>, witness: [Fp; N]) -> Result<Vec<[Vec<Fp>; 4]>> {
    Ok(circuit
        .trace(witness)?
        .into_output()
        .segments
        .iter()
        .map(|segment| {
            [
                segment.a.clone(),
                segment.b.clone(),
                segment.c.clone(),
                segment.d.clone(),
            ]
        })
        .collect())
}

/// Compares routines over a stream of `N` wires and an array of `N` elements.
fn a_stream_is_an_array<const N: usize>(witness: [Fp; N]) -> Result<()> {
    let (array, stream) = (Calls::<N> { stream: false }, Calls::<N> { stream: true });
    let found = segments(&stream)?;
    assert_eq!(found, segments(&array)?);
    // The root and the two calls, which are one routine: at one length, the
    // second call has the fingerprint of the first.
    assert_eq!(found.len(), 3);
    assert_eq!(found[1], found[2]);
    compare_wiring(array, Calls::<N> { stream: true })?;
    assert_eq!(
        trace(&stream, witness)?,
        trace(&Calls::<N> { stream: false }, witness)?
    );
    Ok(())
}

/// The fingerprint of the routine over a stream of `N` wires.
fn fingerprint<const N: usize>() -> Result<DeepFingerprint> {
    Ok(segments(&Calls::<N> { stream: true })?[1]
        .2
        .expect("a routine's segment"))
}

#[test]
fn a_stream_without_wires_is_an_empty_array() -> Result<()> {
    a_stream_is_an_array::<0>([])
}

/// One Rust type, one fingerprint for each length the routine reads: a
/// memo that keys on the fingerprint never takes what the routine emits
/// over a stream of one length for what it emits over another.
///
/// The fingerprint is of what a routine emits and of the wires it gives,
/// not of the wires it takes. The routine here reads every wire. One that
/// reads only some of them emits the same over inputs of two lengths
/// and has one fingerprint for both, which a memo may share.
#[test]
fn the_fingerprint_tells_lengths_apart() -> Result<()> {
    let fingerprints = [
        fingerprint::<0>()?,
        fingerprint::<1>()?,
        fingerprint::<2>()?,
        fingerprint::<3>()?,
        fingerprint::<8>()?,
        fingerprint::<9>()?,
    ];
    for (index, a) in fingerprints.iter().enumerate() {
        for b in &fingerprints[index + 1..] {
            assert_ne!(a, b);
        }
    }
    Ok(())
}

fn fp() -> impl Strategy<Value = Fp> {
    any::<u64>().prop_map(Fp::from)
}

proptest! {
    #[test]
    fn proptest_a_stream_of_one_is_an_array(witness in proptest::array::uniform1(fp())) {
        a_stream_is_an_array(witness).unwrap();
    }

    #[test]
    fn proptest_a_stream_of_two_is_an_array(witness in proptest::array::uniform2(fp())) {
        a_stream_is_an_array(witness).unwrap();
    }

    #[test]
    fn proptest_a_stream_of_five_is_an_array(witness in proptest::array::uniform5(fp())) {
        a_stream_is_an_array(witness).unwrap();
    }

    #[test]
    fn proptest_a_stream_of_twelve_is_an_array(witness in proptest::array::uniform12(fp())) {
        a_stream_is_an_array(witness).unwrap();
    }
}

/// The routine interface a driver sees when it runs a circuit or one of
/// its pages. Counts are read from the actual gadgets.
#[derive(Default)]
struct ArityRecorder {
    calls: Vec<[(TypeId, usize); 2]>,
}

impl DriverTypes for ArityRecorder {
    type ImplField = Fp;
    type ImplWire = ();
    type MaybeKind = Empty;
    type LCadd = ();
    type LCenforce = ();
    type Extra = ();

    fn gate(
        &mut self,
        _: impl Fn() -> Result<(Coeff<Fp>, Coeff<Fp>, Coeff<Fp>)>,
    ) -> Result<((), (), (), ())> {
        Ok(((), (), (), ()))
    }

    fn assign_extra(&mut self, _: (), _: impl Fn() -> Result<Coeff<Fp>>) -> Result<()> {
        Ok(())
    }
}

impl<'dr> Driver<'dr> for ArityRecorder {
    type F = Fp;
    type Wire = ();
    const ONE: () = ();

    fn add(&mut self, _: impl Fn(()) -> ()) {}

    fn enforce_zero(&mut self, _: impl Fn(()) -> ()) -> Result<()> {
        Ok(())
    }

    fn routine<Rt: Routine<Fp> + 'dr>(
        &mut self,
        routine: Rt,
        input: Bound<'dr, Self, Rt::Input>,
    ) -> Result<Bound<'dr, Self, Rt::Output>> {
        let inputs = input.num_wires()?;
        let aux = Emulator::predict(&routine, &input)?.into_aux();
        let output = routine.execute(self, input, aux)?;
        self.calls.push([
            (TypeId::of::<Rt::Input>(), inputs),
            (TypeId::of::<Rt::Output>(), output.num_wires()?),
        ]);
        Ok(output)
    }
}

struct CallsTwoArities;

impl Circuit<Fp> for CallsTwoArities {
    type Instance<'source> = ();
    type Witness<'source> = ();
    type Output = ();
    type Aux<'source> = ();

    fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
        &self,
        _: &mut D,
        _: DriverValue<D, ()>,
    ) -> Result<()> {
        Ok(())
    }

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
        &self,
        dr: &mut D,
        _: DriverValue<D, ()>,
    ) -> Result<WithAux<(), DriverValue<D, ()>>> {
        let zero = Element::zero(dr);
        dr.routine(OverArray::<2>, [zero.clone(), zero.clone()])?;
        dr.routine(OverArray::<3>, [zero.clone(), zero.clone(), zero])?;
        Ok(WithAux::new((), D::unit()))
    }
}

#[test]
fn page_drivers_see_variable_arity_for_the_same_gadget_kind() -> Result<()> {
    let mut original = ArityRecorder::default();
    raw::orchestrate(&mut original, &CircuitAdapterRef(&CallsTwoArities), Empty)?;

    let pages = Pages::cut_within(
        MultiStage::<Fp, R, _>::new(Flat::<_, 0>(CallsTwoArities)),
        2,
        4,
    )?;
    super::check::check(&pages)?;

    let mut replay = ArityRecorder::default();
    raw::orchestrate(&mut replay, &CircuitAdapterRef(&pages.page(0)), Empty)?;
    raw::orchestrate(&mut replay, &CircuitAdapterRef(&pages.last()), Empty)?;

    let [original_two, original_three]: [_; 2] = original.calls.try_into().unwrap();
    let [replay_two, replay_three]: [_; 2] = replay.calls.try_into().unwrap();
    for i in 0..2 {
        assert_eq!((original_two[i].1, original_three[i].1), (2, 3));
        assert_ne!(original_two[i].0, original_three[i].0);
        assert_eq!((replay_two[i].1, replay_three[i].1), (2, 3));
        assert_eq!(replay_two[i].0, replay_three[i].0);
    }
    Ok(())
}
