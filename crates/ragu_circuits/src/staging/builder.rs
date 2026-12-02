//! Multi-stage circuit witness generation with staged wire allocation.
//!
//! The staging system separates witness generation into explicit **stage
//! polynomials** ($a(X)$, $b(X)$, ...) that can be committed independently,
//! and an implicit **final trace** ($r'(X)$) that consumes their outputs.
//! Together these form the full trace polynomial:
//!
//! $$
//! r(X) = r'(X) + a(X) + b(X) + \cdots
//! $$
//!
//!
//! Staged polynomials enable the prover to commit to portions of the witness
//! before computing the full circuit.
//!
//! ## Two-Phase Builder Pattern
//!
//! The [`StageBuilder`] uses a two-phase protocol:
//!
//! 1. **Wire reservation** — Call [`configure_stage`](StageBuilder::configure_stage)
//!    (or [`add_stage`](StageBuilder::add_stage) for stages implementing
//!    [`Default`]) for each stage polynomial. This reserves non-overlapping
//!    wire positions without computing values yet, ensuring all provers agree
//!    on wire layout.
//!
//! 2. **Witness generation** — Call [`finish`](StageBuilder::finish) to get the
//!    driver, then populate each stage via [`StageGuard::enforced`] or
//!    [`StageGuard::unenforced`]. The remaining code computes $r'(X)$.
//!
//! After phase 1, the trace polynomial has a fixed structure:
//!
//! $$
//! r(X) = \underbrace{a(X)}\_{\text{wires 0--99}} + \underbrace{b(X)}\_{\text{wires 100--101}} + \underbrace{r'(X)}\_{\text{wires 102+}}
//! $$
//!
//! ## Example
//!
//! See the `batch_eval` module in `ragu_pcd` crate for a real-world multi-stage
//! circuit, or the [staging chapter] in the book.
//!
//! See the parent module's [stage output contracts] section for what
//! [`Stage::witness`] does and does not guarantee about the wires inside the
//! gadget it returns, and how [`StageGuard::enforced`]/[`unenforced`] differ in
//! how they treat those wires.
//!
//! [staging chapter]: https://tachyon.z.cash/ragu/implementation/staging
//! [stage output contracts]: super#stage-output-contracts
//! [`unenforced`]: StageGuard::unenforced

use alloc::vec::Vec;
use core::marker::PhantomData;

use ragu_core::{
    Coeff, Result,
    convert::WireMap,
    drivers::{
        Driver, DriverValue,
        emulator::{Emulator, Wireless},
    },
    gadgets::{Bound, Gadget},
    maybe::Empty,
};
use ragu_primitives::{
    allocator::{Allocator, Standard},
    consistent::Consistent,
};

use super::{Stage, check_stage_bounds, stage_dimensions};
use crate::polynomials::Rank;

/// Builder object for executing a multi-stage circuit witness.
pub struct StageBuilder<
    'a,
    'dr,
    D: Driver<'dr>,
    R: Rank,
    Current: Stage<D::F, R>,
    Target: Stage<D::F, R>,
> {
    driver: &'a mut D,
    on_finish: fn(&mut D),
    #[cfg(feature = "test-utils")]
    reserved: Option<&'a [[D::Wire; 4]]>,
    _marker: PhantomData<(&'dr (), R, Current, Target)>,
}

impl<'a, 'dr, D: Driver<'dr>, R: Rank, Target: Stage<D::F, R>>
    StageBuilder<'a, 'dr, D, R, (), Target>
{
    /// Creates a new [`StageBuilder`] with the given [`Driver`].
    pub(crate) fn new(driver: &'a mut D, on_finish: fn(&mut D)) -> Self {
        StageBuilder {
            driver,
            on_finish,
            #[cfg(feature = "test-utils")]
            reserved: None,
            _marker: PhantomData,
        }
    }

    /// Binds the chain to gate rows already allocated by the composer.
    #[cfg(feature = "test-utils")]
    pub(crate) fn over_reserved(driver: &'a mut D, reserved: &'a [[D::Wire; 4]]) -> Self {
        Self {
            reserved: Some(reserved),
            ..Self::new(driver, |_| {})
        }
    }

    /// Reserves the gates of the circuit's whole chain, its last stage and
    /// every stage before it, as [`skip_stage`](Self::skip_stage) does for
    /// each in turn, and returns all four wires of each gate after SYSTEM.
    ///
    /// This is for a [page](crate::paging), which reads the stages of its
    /// chain by gate rather than as each stage's gadget. No stage is
    /// loaded, so no stage's output contract is emitted, and the wires
    /// include a stage's padding: it is not for a circuit to call, and it
    /// is the crate's alone.
    ///
    /// # Errors
    ///
    /// Returns a capacity error if the chain exceeds the rank, an
    /// initialization error for a malformed packed stage layout, or an error
    /// from allocating the gates.
    pub(crate) fn reserve_chain(
        self,
    ) -> Result<(
        Vec<[D::Wire; 4]>,
        StageBuilder<'a, 'dr, D, R, Target, Target>,
    )> {
        let (_, num_gates) = stage_dimensions(Target::values(), Target::packed_gates())?;
        let skip_gates = Target::skip_gates();
        check_stage_bounds::<R>(skip_gates, num_gates)?;
        let gates = skip_gates + num_gates - 1;
        let mut wires = Vec::with_capacity(gates);
        for _ in 0..gates {
            wires.push(reserve_gate(self.driver)?);
        }
        Ok((
            wires,
            StageBuilder {
                driver: self.driver,
                on_finish: self.on_finish,
                #[cfg(feature = "test-utils")]
                reserved: self.reserved,
                _marker: PhantomData,
            },
        ))
    }
}

fn reserve_gate<'dr, D: Driver<'dr>>(dr: &mut D) -> Result<[D::Wire; 4]> {
    let (a, b, c, extra) = dr.gate(|| Ok((Coeff::Zero, Coeff::Zero, Coeff::Zero)))?;
    let d = dr.assign_extra(extra, || Ok(Coeff::Zero))?;
    Ok([a, b, c, d])
}

/// Injects pre-allocated stage wires into a gadget, without enforcing
/// constraints.
struct StageWireInjector<'a, 'dr, D: Driver<'dr>> {
    stage_wires: core::slice::Iter<'a, D::Wire>,
    _marker: PhantomData<&'dr ()>,
}

impl<'dr, D: Driver<'dr>> WireMap<D::F> for StageWireInjector<'_, 'dr, D> {
    type Src = Emulator<Wireless<D::MaybeKind, D::F>>;
    type Dst = D;

    fn convert_wire(&mut self, _: &()) -> Result<D::Wire> {
        self.stage_wires
            .next()
            .cloned()
            .ok_or_else(|| ragu_core::Error::InvalidWitness("not enough stage wires".into()))
    }
}

/// A guard type returned by [`add_stage`](StageBuilder::add_stage) that holds
/// pre-allocated stage wires.
///
/// The stage wires are allocated at the correct positions, but the actual
/// witness generation is deferred until one of the consuming methods is called:
///
/// - [`enforced`](Self::enforced) - run the stage witness body and re-emit
///   covered wire contracts
/// - [`unenforced`](Self::unenforced) - run the stage witness body without
///   re-emitting wire contracts
///
/// To skip a stage without producing a gadget, use [`StageBuilder::skip_stage`]
/// instead of [`add_stage`](StageBuilder::add_stage).
#[must_use = "StageGuard must be consumed via `enforced` or `unenforced`"]
pub struct StageGuard<'dr, D: Driver<'dr>, R: Rank, S: Stage<D::F, R>> {
    stage: S,
    stage_wires: Vec<D::Wire>,
    _marker: PhantomData<(&'dr (), R, S)>,
}

impl<'dr, D: Driver<'dr>, R: Rank, S: Stage<D::F, R> + 'dr> StageGuard<'dr, D, R, S> {
    /// Injects pre-allocated stage wires into the gadget produced by
    /// [`Stage::witness`], then enforces the wire contracts covered by
    /// [`Consistent`] in the consuming circuit.
    ///
    /// See the parent module's [stage output contracts](super#stage-output-contracts)
    /// section for what this guarantee does and does not cover.
    ///
    /// # Errors
    ///
    /// Returns a witness-generation error if the stage witness body cannot
    /// produce its output, a structural error if the output gadget contains more
    /// wires than were reserved, or a local-check error if `Consistent`
    /// enforcement fails under a checking driver.
    pub fn enforced<'source: 'dr>(
        self,
        dr: &mut D,
        witness: DriverValue<D, S::Witness<'source>>,
    ) -> Result<Bound<'dr, D, S::OutputKind>>
    where
        Bound<'dr, D, S::OutputKind>: Consistent<'dr, D>,
    {
        let output = self.unenforced_inner(witness)?;
        output.enforce_consistent(dr)?;
        Ok(output)
    }

    /// Internal helper that injects stage wires without re-emitting wire
    /// contracts.
    fn unenforced_inner<'source: 'dr>(
        self,
        witness: DriverValue<D, S::Witness<'source>>,
    ) -> Result<Bound<'dr, D, S::OutputKind>> {
        let mut emulator: Emulator<Wireless<D::MaybeKind, D::F>> = Emulator::wireless();
        let computed_gadget = self.stage.witness(&mut emulator, witness)?;

        let mut injector = StageWireInjector::<D> {
            stage_wires: self.stage_wires.iter(),
            _marker: PhantomData,
        };

        computed_gadget.map(&mut injector)
    }

    /// Injects pre-allocated stage wires into the gadget produced by
    /// [`Stage::witness`] without re-emitting output wire contracts in this
    /// circuit.
    ///
    /// # Preconditions
    ///
    /// Callers must use this only when the output wire contracts are enforced
    /// elsewhere or are not needed by later circuit code. See the parent
    /// module's [stage output contracts](super#stage-output-contracts) section.
    ///
    /// # Errors
    ///
    /// Returns a witness-generation error if the stage witness body cannot
    /// produce its output, or a structural error if the output gadget contains
    /// more wires than were reserved.
    pub fn unenforced<'source: 'dr>(
        self,
        _dr: &mut D,
        witness: DriverValue<D, S::Witness<'source>>,
    ) -> Result<Bound<'dr, D, S::OutputKind>> {
        self.unenforced_inner(witness)
    }
}

impl<'a, 'dr, D: Driver<'dr>, R: Rank, Current: Stage<D::F, R>, Target: Stage<D::F, R>>
    StageBuilder<'a, 'dr, D, R, Current, Target>
{
    /// Adds the next stage to the builder, allocating stage wire positions.
    ///
    /// This method allocates the stage wires at the correct positions but does
    /// not run the stage witness body. Call [`StageGuard::unenforced`] or
    /// [`StageGuard::enforced`] on the returned guard to provide the witness
    /// and obtain the output gadget.
    ///
    /// # Errors
    ///
    /// Returns a capacity error if the stage exceeds the rank or its output
    /// uses more wires than declared, or an initialization error for a
    /// malformed packed stage layout.
    pub fn configure_stage<Next: Stage<D::F, R, Parent = Current> + 'dr>(
        mut self,
        stage: Next,
    ) -> Result<(
        StageGuard<'dr, D, R, Next>,
        StageBuilder<'a, 'dr, D, R, Next, Target>,
    )> {
        let packed = Next::packed_gates();
        let (packed_values, num_gates) = stage_dimensions(Next::values(), packed)?;
        check_stage_bounds::<R>(Next::skip_gates(), num_gates)?;

        // Invoke wireless emulator with dummy witness to get gadget structure.
        // The emulator never actually reads witness input.
        let mut emulator = Emulator::counter();
        let num_wires = stage.witness(&mut emulator, Empty)?.num_wires()?;

        // Check bounds
        if num_wires > Next::values() {
            return Err(ragu_core::Error::GateBoundExceeded { limit: num_gates });
        }
        if num_wires < packed_values {
            return Err(ragu_core::Error::InvalidWitness(
                "stage output does not fill its packed gates".into(),
            ));
        }

        let wires = self.stage_wires(num_wires, packed, packed_values, num_gates)?;

        Ok((
            StageGuard {
                stage,
                stage_wires: wires,
                _marker: PhantomData,
            },
            StageBuilder {
                driver: self.driver,
                on_finish: self.on_finish,
                #[cfg(feature = "test-utils")]
                reserved: self.reserved,
                _marker: PhantomData,
            },
        ))
    }

    /// The wires of the next stage's `num_gates` gates: freshly allocated,
    /// or the next reserved rows when the chain is bound to a composer's.
    fn stage_wires(
        &mut self,
        num_wires: usize,
        packed: usize,
        packed_values: usize,
        num_gates: usize,
    ) -> Result<Vec<D::Wire>> {
        let mut wires = Vec::with_capacity(num_wires);
        #[cfg(feature = "test-utils")]
        if let Some(reserved) = self.reserved {
            // A chain's stages are configured in order, so each takes the
            // rows after its parent's, as it does when allocating them.
            let (gates, rest) = reserved.split_at_checked(num_gates).ok_or_else(|| {
                ragu_core::Error::InvalidWitness("stage exceeds its reserved wires".into())
            })?;
            self.reserved = Some(rest);
            let (packed, linear) = gates.split_at(packed);
            wires.extend(packed.iter().flatten().cloned());
            wires.extend(
                linear
                    .iter()
                    .flat_map(|[a, _, _, d]| [a.clone(), d.clone()]),
            );
            wires.truncate(num_wires);
            return Ok(wires);
        }

        for _ in 0..packed {
            wires.extend(reserve_gate(self.driver)?);
        }
        let allocator = &mut Standard::new();
        // Reserve the whole linear tail, taking only the gadget's wires.
        let tail_end = packed_values + 2 * (num_gates - packed);
        for i in packed_values..tail_end {
            let wire = allocator.alloc(self.driver, || Ok(Coeff::Zero))?;
            if i < num_wires {
                wires.push(wire);
            }
        }
        Ok(wires)
    }

    /// Adds the next stage to the builder using [`Self::configure_stage`],
    /// assuming the stage implements [`Default`].
    pub fn add_stage<Next>(
        self,
    ) -> Result<(
        StageGuard<'dr, D, R, Next>,
        StageBuilder<'a, 'dr, D, R, Next, Target>,
    )>
    where
        Next: Stage<D::F, R, Parent = Current> + Default + 'dr,
    {
        self.configure_stage(Next::default())
    }

    /// Skips the next stage without producing a gadget.
    ///
    /// This allocates the stage wire positions but does not return a guard,
    /// so it's used when you need to reserve the wire positions for a stage
    /// but don't need to run its witness body or produce its output gadget.
    pub fn skip_stage<Next: Stage<D::F, R, Parent = Current> + Default + 'dr>(
        self,
    ) -> Result<StageBuilder<'a, 'dr, D, R, Next, Target>> {
        let (_, builder) = self.add_stage::<Next>()?;
        Ok(builder)
    }
}

impl<'a, 'dr, D: Driver<'dr>, R: Rank, Finished: Stage<D::F, R>>
    StageBuilder<'a, 'dr, D, R, Finished, Finished>
{
    /// Obtains the underlying driver after finishing the last stage.
    ///
    /// If the builder was constructed with an `on_finish` hook, the hook
    /// is called on the driver before it is returned.
    pub fn finish(self) -> &'a mut D {
        (self.on_finish)(self.driver);
        self.driver
    }
}

#[cfg(test)]
mod tests {
    use core::marker::PhantomData;

    use ragu_core::{
        Error, Result,
        drivers::{Driver, DriverValue},
        gadgets::{Bound, Kind},
        maybe::Maybe,
        pasta::Fp,
    };
    use ragu_primitives::{
        Element,
        allocator::Standard,
        vec::{ConstLen, FixedVec},
    };
    use rand::Rng;
    use udon::field::Field;

    use super::StageBuilder;
    use crate::{
        Blind, Circuit, CircuitExt, MaskObject, WiringObject, WithAux, floor_planner,
        into_wiring_object,
        polynomials::{Rank, TestRank, sparse},
        staging::{
            MultiStage, MultiStageCircuit, Stage, StageExt, StageReader, mask::global_project,
            physical_stage_wire_indices, stage_wire_degree, two_wire_degree, wires_of,
        },
    };

    type R = TestRank;

    /// `N` values, the first `4 P` in packed gates, of which the output
    /// gadget allocates `W`.
    #[derive(Default)]
    struct Values<const N: usize, const P: usize, const W: usize = N>;

    impl<const N: usize, const P: usize, const W: usize> Stage<Fp, R> for Values<N, P, W> {
        type Parent = ();
        type Witness<'source> = [Fp; W];
        type OutputKind = Kind![Fp; FixedVec<Element<'_, _>, ConstLen<W>>];

        fn values() -> usize {
            N
        }

        fn packed_gates() -> usize {
            P
        }

        fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            dr: &mut D,
            witness: DriverValue<D, [Fp; W]>,
        ) -> Result<Bound<'dr, D, Self::OutputKind>>
        where
            Self: 'dr,
        {
            FixedVec::try_from_fn(|i| {
                Element::alloc(dr, &mut (), witness.as_ref().map(|values| values[i]))
            })
        }
    }

    /// Four values in one packed gate.
    type First = Values<4, 1>;

    /// Two packed gates, then three values two to a gate.
    type Packed = Values<11, 2>;

    /// `(2, 3, 6, 0)` and `(5, 0, 0, 7)`, then 11, 13 and 17: each of $a$,
    /// $b$, $c$ and $d$ holds a nonzero value in some gate, and no two
    /// nonzero values are equal.
    fn packed() -> [Fp; 11] {
        [2u64, 3, 6, 0, 5, 0, 0, 7, 11, 13, 17].map(Fp::from)
    }

    /// A packed stage's polynomial holds `alpha` at `a[0]` and each value at
    /// the degree of its physical wire, and nothing else.
    #[test]
    fn a_packed_stage_holds_each_value_at_its_wire_alone() -> Result<()> {
        let alpha = Fp::from(1009u64);
        let rx = Packed::rx(alpha, packed())?;
        let indices = physical_stage_wire_indices::<Fp, R, Packed>(|output| wires_of(&output))?;
        // Both packed gates whole, then the $a$ and $d$ wires of the linear
        // gates, all but the last gate's padding.
        assert_eq!(indices, [0, 1, 2, 3, 4, 5, 6, 7, 8, 11, 12]);

        let reader = StageReader::<_, R>::new(&rx);
        assert!(
            indices
                .iter()
                .map(|&index| reader.read_physical(index))
                .eq(packed())
        );

        let mut expected = alloc::vec![Fp::ZERO; R::num_coeffs()];
        expected[2 * R::n() - 1] = alpha;
        for (&index, value) in indices.iter().zip(packed()) {
            expected[stage_wire_degree::<R>(index)] = value;
        }
        assert!(rx.iter_coeffs().eq(expected));
        Ok(())
    }

    /// A stage without packed gates keeps the two-wire layout: its physical
    /// wires are the $a$ and $d$ wires that `two_wire_degree` numbers.
    #[test]
    fn a_stage_without_packed_gates_keeps_the_two_wire_layout() -> Result<()> {
        let indices = physical_stage_wire_indices::<Fp, R, Second>(|output| wires_of(&output))?;
        // Past the SYSTEM gate and the one packed gate of `First`.
        assert_eq!(indices, [4, 7, 8]);
        let first = 2 * (<Second as Stage<Fp, R>>::skip_gates() - 1);
        for (ordinal, index) in (first..).zip(indices) {
            assert_eq!(stage_wire_degree::<R>(index), two_wire_degree::<R>(ordinal));
        }
        Ok(())
    }

    /// `rx` refuses a packed gate whose values break `a b = c` or `c d = 0`.
    #[test]
    fn rx_refuses_a_packed_gate_that_breaks_its_equations() {
        let mut product = packed();
        product[2] = Fp::from(7u64);
        let mut annihilated = packed();
        annihilated[3] = Fp::ONE;
        for values in [product, annihilated] {
            assert!(matches!(
                Packed::rx(Fp::ZERO, values),
                Err(Error::InvalidWitness(_))
            ));
        }
    }

    /// Malformed declarations and stages larger than the rank fail before
    /// trying to allocate their declared rows or physical wire indices.
    #[test]
    fn stage_layout_preflight_rejects_overflow_and_excessive_capacity() {
        type Overflow = Values<0, { usize::MAX }, 0>;
        assert!(matches!(
            Overflow::default().stage_rows([]),
            Err(Error::Initialization(_))
        ));
        assert!(matches!(
            physical_stage_wire_indices::<Fp, R, Overflow>(|output| wires_of(&output)),
            Err(Error::Initialization(_))
        ));
        assert!(matches!(
            into_wiring_object::<Fp, _, R>(MultiStage::new(Loads::<Overflow>(PhantomData))),
            Err(Error::Initialization(_))
        ));

        type Oversized = Values<{ usize::MAX }, 0, 0>;
        assert!(matches!(
            Oversized::default().stage_rows([]),
            Err(Error::GateBoundExceeded { .. })
        ));
        assert!(matches!(
            physical_stage_wire_indices::<Fp, R, Oversized>(|output| wires_of(&output)),
            Err(Error::GateBoundExceeded { .. })
        ));
        assert!(matches!(
            into_wiring_object::<Fp, _, R>(MultiStage::new(Loads::<Oversized>(PhantomData))),
            Err(Error::GateBoundExceeded { .. })
        ));
    }

    /// Index lookup rejects output shapes that circuit construction and
    /// polynomial extraction cannot use, including a value in tail padding.
    #[test]
    fn physical_indices_reject_invalid_stage_output_lengths() {
        type Short = Values<6, 1, 3>;
        assert!(matches!(
            physical_stage_wire_indices::<Fp, R, Short>(|output| wires_of(&output)),
            Err(Error::InvalidWitness(_))
        ));

        // Five declared values occupy one packed gate and one half-filled
        // linear gate. A sixth output would otherwise map to its padding d.
        type Long = Values<5, 1, 6>;
        assert!(matches!(
            physical_stage_wire_indices::<Fp, R, Long>(|output| wires_of(&output)),
            Err(Error::GateBoundExceeded { .. })
        ));
    }

    /// Three values after [`First`]: two gates, the second half filled.
    #[derive(Default)]
    struct Second;

    impl Stage<Fp, R> for Second {
        type Parent = First;
        type Witness<'source> = [Fp; 3];
        type OutputKind = Kind![Fp; FixedVec<Element<'_, _>, ConstLen<3>>];

        fn values() -> usize {
            3
        }

        fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            dr: &mut D,
            witness: DriverValue<D, [Fp; 3]>,
        ) -> Result<Bound<'dr, D, Self::OutputKind>>
        where
            Self: 'dr,
        {
            FixedVec::try_from_fn(|i| {
                Element::alloc(dr, &mut (), witness.as_ref().map(|values| values[i]))
            })
        }
    }

    /// The product of a value of each stage, with the stages loaded as
    /// gadgets or their gates reserved and read by wire.
    struct Product {
        reserved: bool,
    }

    impl MultiStageCircuit<Fp, R> for Product {
        type Last = Second;
        type Instance<'source> = Fp;
        type Witness<'source> = ([Fp; 4], [Fp; 3]);
        type Output = Kind![Fp; Element<'_, _>];
        type Aux<'source> = ();

        fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            dr: &mut D,
            instance: DriverValue<D, Fp>,
        ) -> Result<Bound<'dr, D, Self::Output>> {
            Element::alloc(dr, &mut Standard::new(), instance)
        }

        fn witness<'a, 'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            builder: StageBuilder<'a, 'dr, D, R, (), Self::Last>,
            witness: DriverValue<D, ([Fp; 4], [Fp; 3])>,
        ) -> Result<WithAux<Bound<'dr, D, Self::Output>, DriverValue<D, ()>>>
        where
            Self: 'dr,
        {
            let first = witness.as_ref().map(|witness| witness.0);
            let second = witness.as_ref().map(|witness| witness.1);
            let (dr, left, right) = if self.reserved {
                let (wires, builder) = builder.reserve_chain()?;
                let dr = builder.finish();
                // The second value of the first stage is the $b$ wire of
                // gate 1, and the third of the second the $a$ wire of gate 3.
                (
                    dr,
                    Element::promote(wires[0][1].clone(), first.map(|values| values[1])),
                    Element::promote(wires[2][0].clone(), second.map(|values| values[2])),
                )
            } else {
                let (first_stage, builder) = builder.add_stage::<First>()?;
                let (second_stage, builder) = builder.add_stage::<Second>()?;
                let dr = builder.finish();
                let first = first_stage.unenforced(dr, first)?;
                let second = second_stage.unenforced(dr, second)?;
                (dr, first[1].clone(), second[2].clone())
            };
            let product = left.mul(dr, &right)?;
            Ok(WithAux::new(product, D::unit()))
        }
    }

    #[test]
    fn reserving_a_chain_is_loading_each_of_its_stages() -> Result<()> {
        let registered = |reserved: bool| -> Result<_> {
            let object = into_wiring_object::<Fp, _, R>(MultiStage::new(Product { reserved }))?;
            let plan = floor_planner::floor_plan(object.segment_records());
            Ok(object.monomials(&plan))
        };
        assert_eq!(registered(true)?, registered(false)?);
        Ok(())
    }

    /// Loads stage `S` and outputs a zero.
    struct Loads<S>(PhantomData<fn() -> S>);

    impl<S: Stage<Fp, R, Parent = ()> + Default + 'static> MultiStageCircuit<Fp, R> for Loads<S> {
        type Last = S;
        type Instance<'source> = ();
        type Witness<'source> = ();
        type Output = Kind![Fp; Element<'_, _>];
        type Aux<'source> = ();

        fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            dr: &mut D,
            _: DriverValue<D, ()>,
        ) -> Result<Bound<'dr, D, Self::Output>> {
            Ok(Element::zero(dr))
        }

        fn witness<'a, 'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            builder: StageBuilder<'a, 'dr, D, R, (), Self::Last>,
            _: DriverValue<D, ()>,
        ) -> Result<WithAux<Bound<'dr, D, Self::Output>, DriverValue<D, ()>>>
        where
            Self: 'dr,
        {
            let dr = builder.skip_stage::<S>()?.finish();
            Ok(WithAux::new(Element::zero(dr), D::unit()))
        }
    }

    /// A stage whose output does not fill its packed gates is refused where
    /// a circuit lays it out and where its polynomial is computed.
    #[test]
    fn a_stage_that_does_not_fill_its_packed_gates_is_refused() {
        type Short = Values<6, 1, 3>;
        assert!(matches!(
            into_wiring_object::<Fp, _, R>(MultiStage::new(Loads::<Short>(PhantomData))),
            Err(Error::InvalidWitness(_))
        ));
        assert!(matches!(
            Short::rx(Fp::ZERO, [Fp::ONE; 3]),
            Err(Error::InvalidWitness(_))
        ));
    }

    /// A stage that declares fewer values than its packed gates hold has its
    /// polynomial refused, and no gate count.
    #[test]
    #[should_panic(expected = "fewer values than its packed gates hold")]
    fn a_stage_with_fewer_values_than_its_packed_gates_is_refused() {
        type Misdeclared = Values<3, 1>;
        assert!(matches!(
            Misdeclared::rx(Fp::ZERO, [Fp::ONE; 3]),
            Err(Error::Initialization(_))
        ));
        <Misdeclared as StageExt<Fp, R>>::num_gates();
    }

    /// The values of [`Packed`] that [`ReadsPacked`] reads: the $a$ wires of
    /// both packed gates, the second's $d$, and the linear values. It reads
    /// no $b$ or $c$, nor the first packed gate's $d$.
    const READ: [usize; 6] = [0, 4, 7, 8, 9, 10];

    /// Outputs the sum of the values of [`Packed`] in [`READ`].
    struct ReadsPacked;

    impl MultiStageCircuit<Fp, R> for ReadsPacked {
        type Last = Packed;
        type Instance<'source> = Fp;
        type Witness<'source> = [Fp; 11];
        type Output = Kind![Fp; Element<'_, _>];
        type Aux<'source> = ();

        fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            dr: &mut D,
            instance: DriverValue<D, Fp>,
        ) -> Result<Bound<'dr, D, Self::Output>> {
            Element::alloc(dr, &mut Standard::new(), instance)
        }

        fn witness<'a, 'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            builder: StageBuilder<'a, 'dr, D, R, (), Self::Last>,
            witness: DriverValue<D, [Fp; 11]>,
        ) -> Result<WithAux<Bound<'dr, D, Self::Output>, DriverValue<D, ()>>>
        where
            Self: 'dr,
        {
            let (stage, builder) = builder.add_stage::<Packed>()?;
            let dr = builder.finish();
            let values = stage.unenforced(dr, witness)?;
            let mut sum = values[READ[0]].clone();
            for &value in &READ[1..] {
                sum = sum.add(dr, &values[value]);
            }
            Ok(WithAux::new(sum, D::unit()))
        }
    }

    /// Whether the revdot claim of `circuit` holds on its own polynomial plus
    /// `stage`, for random challenges.
    fn claim_holds<C: Circuit<Fp>>(
        circuit: C,
        witness: C::Witness<'_>,
        instance: C::Instance<'_>,
        stage: &sparse::Polynomial<Fp, R>,
    ) -> Result<bool> {
        let mut rng = rand::rng();
        let trace = circuit.trace(witness)?.into_output();
        let y = Fp::random(|bytes| rng.fill_bytes(bytes));
        let z = Fp::random(|bytes| rng.fill_bytes(bytes));
        let expected = circuit.ky(instance, y)?;
        let object = into_wiring_object::<_, _, R>(circuit)?;
        let plan = floor_planner::floor_plan(object.segment_records());
        let mut a = trace.assemble::<R>(&plan, Blind::<Fp>::random(&mut rng))?;
        a.add_assign(stage);
        let mut b = a.clone();
        b.dilate(z);
        b.add_assign(&object.sy(y, &plan));
        b.add_assign(&R::tz(z));
        Ok(expected == a.revdot(&b))
    }

    /// A circuit that loads a packed stage holds each packed gate to
    /// `a b = c` and `c d = 0`, the wires it never reads among them.
    #[test]
    fn loading_a_packed_stage_holds_its_gate_equations() -> Result<()> {
        let values = packed();
        let instance = READ
            .iter()
            .fold(Fp::ZERO, |sum, &value| sum + values[value]);
        let stage = Packed::rx(Blind::<Fp>::random(&mut rand::rng()), values)?;
        let holds = |stage: &sparse::Polynomial<Fp, R>| {
            claim_holds(MultiStage::new(ReadsPacked), values, instance, stage)
        };
        assert!(holds(&stage)?);
        assert!(!holds(&sparse::Polynomial::new())?);

        let indices = physical_stage_wire_indices::<Fp, R, Packed>(|output| wires_of(&output))?;
        let moved = |changes: &[(usize, u64)]| {
            let mut coeffs: alloc::vec::Vec<Fp> = stage.iter_coeffs().collect();
            for &(value, to) in changes {
                coeffs[stage_wire_degree::<R>(indices[value])] = Fp::from(to);
            }
            sparse::Polynomial::<Fp, R>::from_coeffs(coeffs)
        };
        // Each wire of a packed gate that the circuit does not read, moved
        // alone, breaks an equation: `b` and `c` of either gate, and the
        // first gate's `d` against its nonzero `c`.
        for (value, to) in [(1, 4), (2, 7), (3, 1), (5, 1), (6, 1)] {
            assert!(!holds(&moved(&[(value, to)]))?, "value {value}");
        }
        // Moved together to keep both equations, `b` and `c` of the first
        // gate pass: the equations alone held them above.
        assert!(holds(&moved(&[(1, 4), (2, 8)]))?);
        Ok(())
    }

    /// The stage mask leaves all four wires of each of a packed stage's gates
    /// to the stage, and the final mask holds a circuit's own polynomial off
    /// them.
    #[test]
    fn the_masks_cover_all_four_wires_of_a_packed_gate() -> Result<()> {
        let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
        let full = |mask: MaskObject<R>| {
            let mut sy = global_project::<Fp, R>(y);
            sy += &mask.into_inner().sy(y, &[]);
            sy
        };
        let stage = full(Packed::stage_mask()?);
        let last = full(Packed::final_mask()?);
        let rx = Packed::rx(Blind::<Fp>::random(&mut rand::rng()), packed())?;
        assert_eq!(rx.revdot(&stage), Fp::ZERO);

        // The stage's four gates, then the first gate past them.
        let gates = <Packed as StageExt<Fp, R>>::num_gates();
        assert_eq!(gates, 4);
        for index in 0..4 * (gates + 1) {
            let mut coeffs = alloc::vec![Fp::ZERO; R::num_coeffs()];
            coeffs[stage_wire_degree::<R>(index)] = Fp::ONE;
            let unit = sparse::Polynomial::<Fp, R>::from_coeffs(coeffs);
            let staged = index < 4 * gates;
            assert_eq!(unit.revdot(&stage) == Fp::ZERO, staged, "{index}");
            assert_eq!(unit.revdot(&last) == Fp::ZERO, !staged, "{index}");
        }
        Ok(())
    }
}
