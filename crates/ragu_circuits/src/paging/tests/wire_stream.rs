//! The wire counts a driver observes through the public page interface.

use alloc::vec::Vec;
use core::{any::TypeId, marker::PhantomData};

use ragu_core::{
    Coeff, Result,
    drivers::{Driver, DriverTypes, DriverValue, emulator::Emulator},
    gadgets::{Bound, Gadget, Kind},
    maybe::Empty,
    pasta::Fp,
    routines::{Prediction, Routine},
};
use ragu_primitives::Element;

use super::{Flat, R};
use crate::{
    Circuit, WithAux,
    paging::Pages,
    raw::{self, CircuitAdapterRef},
    staging::MultiStage,
};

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
        let squared = input
            .iter()
            .map(|element| element.square(dr))
            .collect::<Result<Vec<_>>>()?;
        Ok(squared
            .try_into()
            .unwrap_or_else(|_| unreachable!("one output per input")))
    }

    fn predict<'dr, D: Driver<'dr, F = Fp>>(
        &self,
        _: &mut D,
        _: &Bound<'dr, D, Self::Input>,
    ) -> Result<Prediction<Bound<'dr, D, Self::Output>, DriverValue<D, ()>>> {
        Ok(Prediction::Unknown(D::unit()))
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

    fn add(&mut self, _: impl Fn(())) {}

    fn enforce_zero(&mut self, _: impl Fn(())) -> Result<()> {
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
