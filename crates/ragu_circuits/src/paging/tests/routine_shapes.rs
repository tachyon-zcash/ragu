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
    ConstraintOnlyInline,
    GateOnly,
    Square,
    /// Offset the first argument before the child call and express its
    /// first output through a different chain of adds before squaring.
    SquareViaSum,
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
        let input = if matches!(self.shape, Shape::SquareViaSum) {
            let [a, b] = input;
            [a.add(dr, &b), b]
        } else {
            input
        };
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
            Shape::ConstraintOnly | Shape::ConstraintOnlyInline => {
                let sum = a.add(dr, &b);
                let reversed = b.add(dr, &a);
                if matches!(self.shape, Shape::ConstraintOnlyInline) {
                    dr.enforce_equal(sum.wire(), reversed.wire())?;
                } else {
                    sum.sub(dr, &reversed).enforce_zero(dr)?;
                }
                [sum, a]
            }
            Shape::GateOnly => {
                let (_, _, product) = dr.mul(|| Ok((Coeff::One, Coeff::One, Coeff::One)))?;
                [Element::promote(product, D::just(|| Fp::ONE)), b]
            }
            Shape::Square => [a.square(dr)?, b],
            Shape::SquareViaSum => [a.add(dr, &b).sub(dr, &b).square(dr)?, b],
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
        Just(Shape::ConstraintOnlyInline),
        Just(Shape::GateOnly),
        Just(Shape::Square),
        Just(Shape::SquareViaSum),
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

    /// Equal bases across child schedules share compact constraints. When two
    /// spellings enforce different numbers of terms, the unmatched one stays inline.
    #[test]
    fn proptest_equivalent_bases_share_compact_constraints_across_pages(
        different_spelling in any::<bool>(),
        first_child in prop_oneof![Just(Shape::Square), Just(Shape::GateOnly)],
        child in shape(),
        grandchild in shape(),
        inputs in proptest::array::uniform2(0u8..4),
        witness in any::<u64>(),
    ) {
        let (first_shape, second_shape) = if different_spelling {
            (Shape::ConstraintOnly, Shape::ConstraintOnlyInline)
        } else {
            (Shape::Square, Shape::SquareViaSum)
        };
        let circuit = CircuitOfCalls(vec![
            (Call { shape: first_shape, children: [Some(first_child), None] }, inputs[0]),
            (Call { shape: second_shape, children: [Some(child), Some(grandchild)] }, inputs[1]),
        ]);
        let pages = fitted(flat(circuit), 3)?;
        let segments = routine_segments(&*pages.circuit)?;
        let [(_, _, first), _, (_, _, second), _, _] = &segments[..] else {
            panic!("two parents, with one and two descendants")
        };
        prop_assert_eq!(first.base(), second.base());
        prop_assert_ne!(first, second);
        let parents: Vec<_> = pages.plan.programs.iter().enumerate()
            .flat_map(|(page, program)| program.steps.iter().filter_map(move |step| match step {
                Step::Routine(body, _) => Some((page, body)),
                _ => None,
            }))
            .collect();
        let [(first_page, first_body), (second_page, second_body)] = &parents[..] else {
            panic!("two parent calls")
        };
        prop_assert!(Arc::ptr_eq(&first_body.base, &second_body.base));
        let enforced = |body: &Body<Fp>| body.steps.iter().filter_map(|step| match step {
            Step::EnforceZero(Constraint::Base(i)) => Some((true, body.base[*i].len())),
            Step::EnforceZero(Constraint::Inline(terms)) => Some((false, terms.len())),
            _ => None,
        }).collect::<Vec<_>>();
        let (first, second) = (enforced(first_body), enforced(second_body));
        if different_spelling {
            prop_assert_eq!((first.len(), second.len()), (1, 1));
            prop_assert_ne!(first[0].0, second[0].0);
            prop_assert_eq!((first[0].1, second[0].1), (1, 2));
        } else {
            prop_assert_ne!(first_page, second_page);
            prop_assert_eq!(&first[..], &[(true, 2); 2]);
            prop_assert_eq!(first, second);
        }
        check_claims(&pages, Fp::from(witness))?;
    }

    #[test]
    fn proptest_unbound_base_constraints_and_slots_are_refused(
        child in shape(),
        input in 0u8..4,
        constraint in any::<proptest::sample::Index>(),
        excess in prop_oneof![Just(0u32), 1..=VIRTUAL_LIMIT - 1],
    ) {
        let parent = Call { shape: Shape::Square, children: [Some(child), None] };
        let pages = fitted(flat(CircuitOfCalls(vec![(parent, input)])), 9)?;
        let wrong = compiled(&pages, |plan| {
            let call = first_routine(plan);
            let index = constraint.index(call.base.len());
            let missing = call.base.len() + excess as usize;
            *call = Arc::new(call.changed(|steps| {
                let step = steps.iter_mut()
                    .find(|s| matches!(s, Step::EnforceZero(Constraint::Base(i)) if *i == index))
                    .expect("the parent enforces each base constraint");
                *step = Step::EnforceZero(Constraint::Base(missing));
            }));
        });
        prop_assert!(refused(&wrong, "missing base constraint"));

        let wrong = compiled(&pages, |plan| {
            let body = Arc::make_mut(first_routine(plan));
            let base = Arc::make_mut(&mut body.base);
            // Both square constraints read the same virtual wire in slot zero.
            let index = constraint.index(base.len());
            base[index].push((VIRTUAL | (1 + excess), Coeff::One));
        });
        prop_assert!(refused(&wrong, "a page names a wire it does not hold"));
    }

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
