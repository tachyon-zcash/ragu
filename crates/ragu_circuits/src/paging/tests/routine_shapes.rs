//! Exercise compiled pages with varied routine interfaces and nesting.

use core::marker::PhantomData;

use proptest::prelude::*;

use super::*;

#[derive(Clone, Copy, Debug)]
enum Shape {
    PassThrough,
    Duplicate,
    Constant,
    ConstraintOnly,
    GateOnly,
    Square,
}

type Pair = [PhantomData<Kind![Fp; Element<'_, _>]>; 2];

#[derive(Clone, Debug)]
struct Call {
    shape: Shape,
    children: [Option<Shape>; 2],
}

impl Routine<Fp> for Call {
    type Input = Pair;
    type Output = Pair;
    type Aux<'dr> = ();

    fn execute<'dr, D: Driver<'dr, F = Fp>>(
        &self,
        dr: &mut D,
        input: Bound<'dr, D, Pair>,
        _: DriverValue<D, ()>,
    ) -> Result<Bound<'dr, D, Pair>> {
        let [a, b] = if let Some(shape) = self.children[0] {
            dr.routine(
                Call {
                    shape,
                    children: [self.children[1], None],
                },
                input,
            )?
        } else {
            input
        };
        Ok(match self.shape {
            Shape::PassThrough => [a, b],
            Shape::Duplicate => [a.clone(), a],
            Shape::Constant => [Element::one(), Element::zero(dr)],
            Shape::ConstraintOnly => {
                let sum = a.add(dr, &b);
                let reversed = b.add(dr, &a);
                sum.sub(dr, &reversed).enforce_zero(dr)?;
                [sum, a]
            }
            Shape::GateOnly => {
                let (_, _, product) = dr.mul(|| Ok((Coeff::One, Coeff::One, Coeff::One)))?;
                [Element::promote(product, D::just(|| Fp::ONE)), b]
            }
            Shape::Square => [a.square(dr)?, b],
        })
    }

    fn predict<'dr, D: Driver<'dr, F = Fp, Wire = ()>>(
        &self,
        _: &mut D,
        _: &Bound<'dr, D, Pair>,
    ) -> Result<Prediction<Bound<'dr, D, Pair>, DriverValue<D, ()>>> {
        Ok(Prediction::Unknown(D::unit()))
    }
}

/// Root gates between calls use both outputs. The second input may refer
/// to the first gate, duplicate the first input, or name a constant.
#[derive(Clone, Debug)]
struct CircuitOfCalls(Vec<(Call, u8)>);

impl Circuit<Fp> for CircuitOfCalls {
    type Instance<'source> = ();
    type Witness<'source> = Fp;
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
        witness: DriverValue<D, Fp>,
    ) -> Result<WithAux<(), DriverValue<D, ()>>> {
        let first = Element::alloc(dr, &mut Standard::new(), witness)?.square(dr)?;
        let mut acc = first.clone();
        for (call, input) in &self.0 {
            let other = match input {
                0 => first.clone(),
                1 => acc.clone(),
                2 => Element::one(),
                _ => Element::zero(dr),
            };
            let [a, b] = dr.routine(call.clone(), [acc, other])?;
            acc = a.add(dr, &b).square(dr)?;
        }
        Ok(WithAux::new((), D::unit()))
    }
}

fn shape() -> impl Strategy<Value = Shape> {
    prop_oneof![
        Just(Shape::PassThrough),
        Just(Shape::Duplicate),
        Just(Shape::Constant),
        Just(Shape::ConstraintOnly),
        Just(Shape::GateOnly),
        Just(Shape::Square),
    ]
}

fn calls() -> impl Strategy<Value = CircuitOfCalls> {
    let call = (
        shape(),
        proptest::option::of(shape()),
        proptest::option::of(shape()),
        0u8..4,
    )
        .prop_map(|(shape, child, grandchild, input)| {
            (
                Call {
                    shape,
                    children: [child, grandchild],
                },
                input,
            )
        });
    proptest::collection::vec(call, 2..10).prop_map(CircuitOfCalls)
}

fn check_claims<const CARRY: usize>(
    pages: &Pages<Fp, R, Flat<CircuitOfCalls, CARRY>>,
    witness: Fp,
) -> Result<()> {
    pages_hold(
        pages,
        &pages.capture(witness)?,
        |loaded| page_claim_holds(pages.last(), witness, (), loaded),
        None,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn proptest_nested_routine_shapes_hold_after_paging(circuit in calls(), witness in any::<u64>()) {
        let witness = Fp::from(witness);
        let cases = || -> Result<()> {
            for room in [4, 9] {
                let wide = fitted(flat(circuit.clone()), room)?;
                check_claims(&wide, witness)?;
                let stages = Stages::of::<Fp, R, Flat<CircuitOfCalls, 6>>();
                let narrow = Pages::cut_within(
                    MultiStage::new(Flat::<_, 6>(circuit.clone())),
                    wide.num_pages(),
                    stages.carry_gates().end + room,
                );
                match narrow {
                    Ok(pages) => check_claims(&pages, witness)?,
                    Err(Error::Initialization(reason))
                        if reason.to_string().contains("more than the 6 their carry stage holds") => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        };
        cases().map_err(|error| TestCaseError::fail(error.to_string()))?;
    }
}
