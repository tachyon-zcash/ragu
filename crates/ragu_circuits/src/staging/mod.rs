//! Staging circuits for multi-stage witness generation.
//!
//! ## Background
//!
//! Circuits are evaluated over witnesses in Ragu by having the prover commit to
//! some polynomial $r(X)$ which [encodes the trace](crate::CircuitExt::trace),
//! and then checking to see if it satisfies the identity
//!
//! $$ \langle \kern-0.5em \langle \kern0.1em \mathbf{r}, \mathbf{r} \circ
//! \mathbf{z^{4n}} + \mathbf{s} + \mathbf{t} \kern0.1em \rangle \kern-0.5em
//! \rangle $$
//!
//! where $\mathbf{r}$ is the coefficient vector for $r(X)$, and $\mathbf{s},
//! \mathbf{t}$ are determined by $y$ and $z$ (respectively) to enforce the
//! constraints and gates (respectively) of the particular
//! circuit. We say that $\mathbf{s}$ is the coefficient vector for $s(X, Y)$ at
//! the restriction $Y = y$.
//!
//! ### Staging
//!
//! However, there are some situations where the prover would like to commit to
//! parts of their witness in one or more **stages**, and _then_ enforce the
//! combination of the stages in the above equation:
//!
//! * The prover may wish to commit to part of their witness first (which may
//!   include hundreds of allocated wires), receive a cryptographic commitment
//!   to that stage, and then apply a hash function to this succinct value to
//!   obtain a challenge value that reduces a claim about the partial trace to
//!   something that can be checked in fewer constraints.
//! * The prover may wish to have multiple circuits contain the same data (but
//!   perform different operations over it) but does not want to pay the cost of
//!   checking equivalence through instance wires.
//!
//! The solution is to decompose $r(X)$ like so:
//!
//! $$ r(X) = a(X) + b(X) + \cdots + f(X) $$
//!
//! where $a(X), b(X), \cdots$ are called _staging polynomials_ (corresponding
//! to a _stage_ of the trace) and $f(X)$ is a special "final" staging
//! polynomial that encodes the "remainder" of the wire assignment for
//! $r(X)$. The prover will commit to $a(X), b(X), \cdots$ independently, and
//! _then_ may commit to $f(X)$ and use instance wires to obtain cryptographic
//! commitments to $a(X), b(X)$ for the purpose of evaluating hash functions
//! that produce digests that are cryptographically bound to their contents.
//!
//! In order for this to work, each of the individual stages (including the
//! final stage) of the trace must be constrained to be well-formed, meaning
//! that their wire assignments cannot overlap. These well-formedness checks
//! use [mask polynomials](crate::MaskObject), whose traces can be folded and
//! checked in a single batched revdot claim.
//!
//! ## Usage
//!
//! The [`Stage`] trait allows you to define a **stage** for your multi-stage
//! wiring polynomial. Stages are (currently) designed so that they must be
//! built on top of previous stages, with the trivial `()` implementation for a
//! root stage provided by Ragu.
//!
//! [`physical_stage_wire_indices`] numbers four positions per reserved gate in
//! `(a, b, c, d)` order. Pass those indices to [`StageReader::read_physical`]
//! or [`stage_wire_degree`]. [`two_wire_degree`] instead takes an allocation
//! ordinal in a stage that uses only the ordinary `(a, d)` layout.
//!
//! ### Normal Stages
//!
//! [`StageExt::rx`] produces a staging polynomial for a given stage, given a
//! witness. The well-formedness check can be performed by applying a revdot
//! claim between the resulting [`Polynomial`](sparse::Polynomial) and the
//! stage's [stage mask](StageExt::stage_mask).
//!
//! ```rust,ignore
//! use ragu_circuits::registry::{CircuitIndex, RegistryBuilder};
//! use rand::Rng;
//!
//! let a = MyStage::rx(alpha, my_stage_witness)?;
//!
//! // Register the mask alone, so its circuit index is zero.
//! let registry = RegistryBuilder::<Fp, R>::new()
//!     .register_mask(MyStage::stage_mask()?)
//!     .finalize()?;
//! let mask_index = CircuitIndex::new(0);
//!
//! let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
//! assert_eq!(a.revdot(&registry.circuit_y(mask_index, y)), Fp::ZERO);
//! ```
//!
//! If two or more stage polynomials must satisfy the same well-formedness
//! check, they can be combined using a random challenge $z$:
//!
//! ```rust,ignore
//! use ragu_circuits::registry::{CircuitIndex, RegistryBuilder};
//! use rand::Rng;
//!
//! let a = MyStage::rx(alpha_a, my_stage_witness)?;
//! let b = MyStage::rx(alpha_b, my_stage_witness)?;
//!
//! // Sample random challenge z after committing to `a` and `b`
//! let z = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
//!
//! let mut combined = a.clone();
//! combined.scale(z);
//! combined.add_assign(&b);
//!
//! let registry = RegistryBuilder::<Fp, R>::new()
//!     .register_mask(MyStage::stage_mask()?)
//!     .finalize()?;
//! let mask_index = CircuitIndex::new(0);
//!
//! let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
//! assert_eq!(combined.revdot(&registry.circuit_y(mask_index, y)), Fp::ZERO);
//! ```
//!
//! ### Final Stage
//!
//! The [`MultiStageCircuit`] trait implements the overall circuit witness
//! (combining all stages), which is similar to the [`Circuit`] trait. The
//! notable difference is that during witness generation the circuit has access
//! to a [`StageBuilder`] which is used to load stages into the circuit according
//! to the implementation's hierarchy.
//!
//! Any implementation of [`MultiStageCircuit`] can be transformed into an
//! implementation of [`Circuit`] using the [`MultiStage`] adaptor. The resulting
//! [`StageExt::rx`] output contains the final trace polynomial $f(X)$, which
//! must be similarly checked to be well-formed using the
//! [`StageExt::final_mask`] method's staging mask (obtained from the
//! [`MultiStageCircuit::Last`] implementation).
//!
//! ### Combining the Stages
//!
//! Assuming stages are well-formed, they can be combined by merely adding them
//! together with the final staging polynomial, producing the desired $r(X)$.
//!
//! ## Stage Output Contracts
//!
//! Stage outputs are gadgets rebound onto pre-allocated stage wires.
//! [`Stage::witness`] determines the canonical wire layout for the stage output,
//! but the stage constraints themselves are not emitted into the consuming
//! circuit. [`unenforced`](StageGuard::unenforced) therefore delegates the
//! output gadget's wire contracts to some other circuit or external argument.
//! [`enforced`](StageGuard::enforced) calls
//! [`Consistent`](ragu_primitives::consistent::Consistent) to re-emit the wire
//! contracts that `Consistent` covers in the consuming circuit.
//!
//! When called through [`StageBuilder`] (wire reservation and witness
//! computation), `Stage::witness` runs on a wireless emulator where
//! `gate`, `add`, and `enforce_zero` are all no-ops, so anything the
//! body writes to the provided driver is discarded. During polynomial
//! extraction in [`StageExt::rx`], `Stage::witness` instead runs on a
//! wired emulator where `gate` and `add` execute to collect values;
//! `enforce_zero` is still a no-op, so any constraints the body emits
//! are still discarded.
//!
//! For the book-length version of this story, see the
//! [staging implementation chapter].
//!
//! [staging implementation chapter]: https://tachyon.z.cash/ragu/implementation/staging

mod builder;
mod layout;
pub(crate) mod mask;
mod rx_driver;

pub use builder::{StageBuilder, StageGuard};
pub use layout::{
    Indexed, StageReader, physical_stage_wire_indices, stage_wire_degree, two_wire_degree, wires_of,
};
use ragu_core::{
    Coeff, Result,
    drivers::{Driver, DriverTypes, DriverValue, emulator::Emulator},
    gadgets::{Bound, GadgetKind},
    maybe::{Always, MaybeKind},
};
use ragu_primitives::io::Write;
use rx_driver::RxDriver;
use udon::field::Field;

use crate::{
    Blind, Circuit, MaskObject, WithAux,
    polynomials::{Rank, sparse},
};

/// A partial trace component for a multi-stage circuit, producing a gadget of
/// type [`OutputKind`](Self::OutputKind) over the wires it commits to.
///
/// See the module-level [stage output contracts](self#stage-output-contracts)
/// section for what `Stage` and its consumers do and do not guarantee about
/// the wires inside the produced gadget.
pub trait Stage<F: Field, R: Rank> {
    /// The parent stage for this stage. This is set to `()` for the base stage.
    type Parent: Stage<F, R>;

    /// The data needed to compute the assignment of this partial trace.
    type Witness<'source>: Send;

    /// The kind of gadget that this stage produces as output.
    ///
    /// Stage outputs are prover-internal: they carry data between stages but are
    /// not part of the circuit's public instance. The verifier never sees them.
    /// Contrast with [`MultiStageCircuit::Output`], which is the verifier-visible
    /// instance encoded into $k(Y)$.
    type OutputKind: GadgetKind<F>;

    /// Returns the number of values that are allocated in this stage.
    fn values() -> usize;

    /// The number of leading gates that take four output wires each in
    /// `(a, b, c, d)` order. The stage must declare and supply at least four
    /// values per packed gate. Honest stage extraction checks `a * b = c` and
    /// `c * d = 0` for these rows. The stage mask only confines their wires to
    /// this stage; a circuit claim that loads the stage enforces the gate
    /// equations in the proof. The remaining values use the ordinary two-wire
    /// layout.
    fn packed_gates() -> usize {
        0
    }

    /// Produce the stage's [`OutputKind`](Self::OutputKind) gadget and the
    /// wire values it commits to.
    ///
    /// This method determines the output gadget's wire layout — see the
    /// module-level [stage output contracts](self#stage-output-contracts)
    /// section. The framework invokes this method only on stub drivers: a
    /// wireless emulator inside [`StageBuilder`] (where `gate`, `add`, and
    /// `enforce_zero` are all no-ops) or a wired emulator inside
    /// [`StageExt::rx`] (where `gate` and `add` execute to collect values, but
    /// `enforce_zero` remains a no-op). Either way, constraints the body emits
    /// via `enforce_zero` are discarded.
    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = F>>(
        &self,
        dr: &mut D,
        witness: DriverValue<D, Self::Witness<'source>>,
    ) -> Result<Bound<'dr, D, Self::OutputKind>>
    where
        Self: 'dr;

    /// Returns the number of gates to skip before starting this
    /// stage. The count includes the SYSTEM gate (gate 0), so the base
    /// case `()` returns 1. **This should not be overridden by
    /// implementations except by the base implementation for `()`**.
    fn skip_gates() -> usize {
        Self::Parent::skip_gates() + Self::Parent::num_gates()
    }

    /// The gates of this stage and of every stage before it, in gate
    /// order: each stage's `skip_gates()..skip_gates() + num_gates()`, the
    /// base case `()` contributing none. What a circuit with this stage as
    /// its [`Last`](MultiStageCircuit::Last) loads, for a registry to check
    /// a declaration of the circuit's stages against. **This should not be
    /// overridden by implementations except by the base implementation for
    /// `()`**.
    fn gate_ranges() -> alloc::vec::Vec<core::ops::Range<usize>>
    where
        Self: Sized,
    {
        let mut ranges = Self::Parent::gate_ranges();
        let start = Self::skip_gates();
        ranges.push(start..start + <Self as StageExt<F, R>>::num_gates());
        ranges
    }

    /// The packed gates of this stage and of every stage before it, in gate
    /// order: each stage's `skip_gates()..skip_gates() + packed_gates()`,
    /// the base case `()` contributing none. A gate of the chain holds
    /// values on all four of its wires if it is in one of these, and on its
    /// $a$ and $d$ alone otherwise. **This should not be overridden by
    /// implementations except by the base implementation for `()`**.
    fn packed_ranges() -> alloc::vec::Vec<core::ops::Range<usize>>
    where
        Self: Sized,
    {
        let mut ranges = Self::Parent::packed_ranges();
        let start = Self::skip_gates();
        ranges.push(start..start + Self::packed_gates());
        ranges
    }
}

impl<F: Field, R: Rank> Stage<F, R> for () {
    type Parent = ();
    type Witness<'source> = ();
    type OutputKind = ();

    fn values() -> usize {
        0
    }

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = F>>(
        &self,
        _: &mut D,
        _: DriverValue<D, Self::Witness<'source>>,
    ) -> Result<Bound<'dr, D, Self::OutputKind>>
    where
        Self: 'dr,
    {
        Ok(())
    }

    fn skip_gates() -> usize {
        1
    }

    fn gate_ranges() -> alloc::vec::Vec<core::ops::Range<usize>>
    where
        Self: Sized,
    {
        alloc::vec::Vec::new()
    }

    fn packed_ranges() -> alloc::vec::Vec<core::ops::Range<usize>>
    where
        Self: Sized,
    {
        alloc::vec::Vec::new()
    }
}

/// Represents an actual circuit (much like a [`Circuit`]) with portions of its
/// witness computed in stages.
pub trait MultiStageCircuit<F: Field, R: Rank>: Sized + Send + Sync {
    /// The last explicitly defined stage of this multi-stage circuit.
    ///
    /// The trace polynomial has the form `r(X) = r'(X) + a(X) + b(X) + ...`
    /// where `a(X), b(X), ...` are stage polynomials (defined via [`Stage`],
    /// independently committable) and `r'(X)` is the "final" witness.
    ///
    /// `Last` is the final polynomial in the `a(X), b(X), ...` sequence. The "final"
    /// witness `r'(X)` is computed implicitly in [`witness`](Self::witness), which
    /// consumes outputs from all stage polynomials.
    type Last: Stage<F, R>;

    /// The type of data that is needed to construct the expected output of this
    /// circuit.
    type Instance<'source>: Send;

    /// The type of data that is needed to compute a satisfying witness for this
    /// circuit.
    type Witness<'source>: Send;

    /// The circuit's public instance, serialized into the $k(Y)$ instance
    /// polynomial that the verifier checks.
    ///
    /// Contrast with [`Stage::OutputKind`], which carries prover-internal data
    /// between stages.
    type Output: Write<F>;

    /// Auxiliary data produced during the computation of the
    /// [`witness`](MultiStageCircuit::witness) method that may be useful, such
    /// as interstitial witness data needed by later computations.
    type Aux<'source>: Send;

    /// Given public instance data for this circuit, uses the provided
    /// [`Driver`] to return the verifier-visible `Self::Output` gadget.
    fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = F>>(
        &self,
        dr: &mut D,
        instance: DriverValue<D, Self::Instance<'source>>,
    ) -> Result<Bound<'dr, D, Self::Output>>
    where
        Self: 'dr;

    /// Given witness input for this circuit, emits constraints using the
    /// provided [`StageBuilder`] and returns the verifier-visible `Self::Output`
    /// gadget plus auxiliary witness data.
    fn witness<'a, 'dr, 'source: 'dr, D: Driver<'dr, F = F>>(
        &self,
        dr: StageBuilder<'a, 'dr, D, R, (), Self::Last>,
        witness: DriverValue<D, Self::Witness<'source>>,
    ) -> Result<WithAux<Bound<'dr, D, Self::Output>, DriverValue<D, Self::Aux<'source>>>>
    where
        Self: 'dr;
}

/// Wrapper type that implements [`Circuit`] for a given [`MultiStageCircuit`].
pub struct MultiStage<F: Field, R: Rank, S: MultiStageCircuit<F, R>> {
    circuit: S,
    _marker: core::marker::PhantomData<(F, R)>,
}

impl<F: Field, R: Rank, S: MultiStageCircuit<F, R> + Clone> Clone for MultiStage<F, R, S> {
    fn clone(&self) -> Self {
        MultiStage {
            circuit: self.circuit.clone(),
            _marker: core::marker::PhantomData,
        }
    }
}

impl<F: Field, R: Rank, S: MultiStageCircuit<F, R>> MultiStage<F, R, S> {
    /// Creates a new [`Circuit`] implementation from the given staged
    /// `circuit`.
    pub fn new(circuit: S) -> Self {
        MultiStage {
            circuit,
            _marker: core::marker::PhantomData,
        }
    }

    /// The staged circuit.
    pub fn inner(&self) -> &S {
        &self.circuit
    }

    /// Proxy for [`S::Last::final_mask`](StageExt::final_mask).
    ///
    /// # Errors
    ///
    /// Propagates any error from [`StageExt::final_mask`].
    pub fn final_mask(&self) -> Result<MaskObject<R>> {
        S::Last::final_mask()
    }
}

impl<F: Field, R: Rank, S: MultiStageCircuit<F, R>> Circuit<F> for MultiStage<F, R, S> {
    type Instance<'source> = S::Instance<'source>;
    type Witness<'source> = S::Witness<'source>;
    type Output = S::Output;
    type Aux<'source> = S::Aux<'source>;

    fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = F>>(
        &self,
        dr: &mut D,
        instance: DriverValue<D, S::Instance<'source>>,
    ) -> Result<Bound<'dr, D, Self::Output>>
    where
        Self: 'dr,
    {
        self.circuit.instance(dr, instance)
    }

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = F>>(
        &self,
        dr: &mut D,
        witness: DriverValue<D, S::Witness<'source>>,
    ) -> Result<WithAux<Bound<'dr, D, Self::Output>, DriverValue<D, S::Aux<'source>>>>
    where
        Self: 'dr,
    {
        self.circuit.witness(StageBuilder::new(dr, |_| {}), witness)
    }
}

/// Extension trait blanket-implemented for all [`Stage<F, R>`](Stage) types.
pub trait StageExt<F: Field, R: Rank>: Stage<F, R> {
    /// Returns the number of gates used for allocations.
    ///
    /// # Panics
    ///
    /// Panics if the packed gate value count overflows `usize` or exceeds the
    /// stage's declared value count.
    fn num_gates() -> usize {
        stage_dimensions(Self::values(), Self::packed_gates())
            .expect("invalid packed stage layout")
            .1
    }

    /// Extracts the stage's assigned gates, including padding, without blinding.
    ///
    /// # Errors
    /// Returns an error if the stage's layout is malformed or exceeds the
    /// rank, the stage witness fails, its output exceeds its declared capacity
    /// or does not fill its packed gates, or a packed gate's assignment is
    /// invalid.
    fn stage_rows(&self, witness: Self::Witness<'_>) -> Result<alloc::vec::Vec<[F; 4]>> {
        let (_, num_gates) = stage_dimensions(Self::values(), Self::packed_gates())?;
        check_stage_bounds::<R>(Self::skip_gates(), num_gates)?;
        let mut dr = Emulator::extractor();
        let out = self.witness(&mut dr, Always::maybe_just(|| witness))?;
        let values = dr.wires(&out)?;
        stage_rows(Self::values(), Self::packed_gates(), &values)
    }

    /// Compute the (partial) $r(X)$ polynomial for this stage.
    ///
    /// `blind` holds the stage polynomial's three free coefficients (see
    /// [`Blind`]). Its `alpha` is an arbitrary value placed at `a[0]` of the
    /// resulting polynomial. Stages have no ONE wire, so without alpha a
    /// stage trace could be all-zero; and any predictable wire slot can
    /// cancel in linear combinations of stage polynomials — either case
    /// produces a point-at-infinity commitment. A random alpha at `a[0]`
    /// prevents both. Its other two values are placed at the blind gate.
    ///
    /// Pass [`Blind::random`] in production. A field element is taken as
    /// `alpha` with the blind gate left zero, which is what a stage whose
    /// commitment is recomputed from its values needs; `F::ZERO` is
    /// acceptable in tests.
    ///
    /// # Errors
    ///
    /// Returns a capacity error if the stage emits more wires than its
    /// configured value count. Returns a witness-generation error if the
    /// stage witness body cannot produce its output from witness input, if
    /// the output does not fill the stage's packed gates, or if a packed
    /// gate's values break `a * b = c` or `c * d = 0`. Returns an
    /// initialization error if the stage declares fewer values than its
    /// packed gates hold.
    fn rx_configured(
        &self,
        blind: impl Into<Blind<F>>,
        witness: Self::Witness<'_>,
    ) -> Result<sparse::Polynomial<F, R>> {
        stage_rx_rows(blind.into(), Self::skip_gates(), &self.stage_rows(witness)?)
    }

    /// Compute the (partial) $r(X)$ polynomial for this stage, using a
    /// default implementation. See [`rx_configured`](Self::rx_configured)
    /// for details on the `blind` parameter.
    fn rx(
        blind: impl Into<Blind<F>>,
        witness: Self::Witness<'_>,
    ) -> Result<sparse::Polynomial<F, R>>
    where
        Self: Default,
    {
        Self::default().rx_configured(blind, witness)
    }

    /// Creates a mask polynomial that confines nonzero wires to this stage's
    /// gates. The mask does not enforce the gate equations inside those gates;
    /// a checked circuit claim loading the stage does that.
    ///
    /// Staging circuits do not behave like normal circuits because their
    /// SYSTEM gate carries only an alpha value in `a[0]` (no `d[0] = 1`
    /// ONE wire) and they are used solely for partial trace commitments.
    /// As a result, their mask must be computed differently.
    ///
    /// # Errors
    ///
    /// Returns a capacity error if the mask cannot be represented at rank `R`,
    /// or an initialization error for a malformed packed stage layout.
    fn stage_mask() -> Result<MaskObject<R>> {
        let (_, num_gates) = stage_dimensions(Self::values(), Self::packed_gates())?;
        stage_mask(Self::skip_gates(), num_gates)
    }

    /// Creates a mask polynomial that can be used to enforce well-formedness
    /// checks on any final trace (stage) that has this stage as its
    /// [`MultiStageCircuit::Last`] stage.
    ///
    /// # Errors
    ///
    /// Returns a capacity error if the mask cannot be represented at rank `R`,
    /// or an initialization error for a malformed packed stage layout.
    fn final_mask() -> Result<MaskObject<R>> {
        let (_, num_gates) = stage_dimensions(Self::values(), Self::packed_gates())?;
        let skip_gates = Self::skip_gates();
        check_stage_bounds::<R>(skip_gates, num_gates)?;
        final_mask(skip_gates + num_gates)
    }

    /// Returns the generator index for the i-th first-value coefficient of
    /// this stage's alloc gates.
    ///
    /// With the `(a, 0, 0, d)` gate layout, the first allocated value occupies
    /// the $a$-wire position at degree
    /// $2n - 1 - \text{skip\_gates} - \text{coefficient\_index}$.
    fn generator_index_for_a(coefficient_index: usize) -> usize {
        assert!(
            coefficient_index < Self::num_gates(),
            "coefficient_index {} exceeds num_gates {}",
            coefficient_index,
            Self::num_gates()
        );

        2 * R::n() - 1 - Self::skip_gates() - coefficient_index
    }
}

impl<F: Field, R: Rank, S: Stage<F, R>> StageExt<F, R> for S {}

/// The number of gates a stage of `values` values occupies: two values per
/// gate, in the `(a, 0, 0, d)` layout.
pub fn stage_gates(values: usize) -> usize {
    values.div_ceil(2)
}

/// Returns the wires occupied by packed gates and the total gate count.
fn stage_dimensions(values: usize, packed: usize) -> Result<(usize, usize)> {
    let packed_values = packed.checked_mul(4).ok_or_else(|| {
        ragu_core::Error::Initialization("a stage's packed gate value count overflows usize".into())
    })?;
    let linear = values.checked_sub(packed_values).ok_or_else(|| {
        ragu_core::Error::Initialization(
            "a stage declares fewer values than its packed gates hold".into(),
        )
    })?;
    let gates = packed.checked_add(stage_gates(linear)).ok_or_else(|| {
        ragu_core::Error::Initialization("a stage's gate count overflows usize".into())
    })?;
    Ok((packed_values, gates))
}

/// Checks that a stage of `num_gates` gates from gate `skip_gates` fits the
/// rank: `skip_gates` includes the SYSTEM gate, so it is at least 1, and the
/// stage ends at or before the blind gate, which no stage may hold.
fn check_stage_bounds<R: Rank>(skip_gates: usize, num_gates: usize) -> Result<()> {
    if skip_gates == 0 {
        return Err(ragu_core::Error::Initialization(
            "a stage's skip_gates must include the SYSTEM gate".into(),
        ));
    }
    if skip_gates
        .checked_add(num_gates)
        .is_none_or(|end| end > R::blind_gate())
    {
        return Err(ragu_core::Error::GateBoundExceeded {
            limit: R::blind_gate(),
        });
    }
    Ok(())
}

/// The (partial) $r(X)$ polynomial of a stage laid out at runtime: `values`
/// placed from gate `skip_gates`, in a stage of `capacity` values, with
/// `blind` at `a[0]` and the blind gate. This is [`StageExt::rx_configured`]
/// for a stage whose size is not a type-level constant; see that method for
/// `blind`.
///
/// # Errors
///
/// Returns a capacity error if `values` exceeds the stage's `capacity`, or if
/// the stage does not fit the rank's gates; an initialization error if
/// `skip_gates` is zero.
pub fn stage_rx<F: Field, R: Rank>(
    blind: impl Into<Blind<F>>,
    skip_gates: usize,
    capacity: usize,
    values: &[F],
) -> Result<sparse::Polynomial<F, R>> {
    check_stage_bounds::<R>(skip_gates, stage_gates(capacity))?;
    stage_rx_rows(blind.into(), skip_gates, &stage_rows(capacity, 0, values)?)
}

fn stage_rows<F: Field>(
    capacity: usize,
    packed: usize,
    values: &[F],
) -> Result<alloc::vec::Vec<[F; 4]>> {
    let (packed_values, num_gates) = stage_dimensions(capacity, packed)?;
    if values.len() > capacity {
        return Err(ragu_core::Error::GateBoundExceeded { limit: num_gates });
    }
    if values.len() < packed_values {
        return Err(ragu_core::Error::InvalidWitness(
            "stage output does not fill its packed gates".into(),
        ));
    }
    let (packed, remaining) = values.split_at(packed_values);
    let mut rows = alloc::vec::Vec::with_capacity(num_gates);
    for row in packed.chunks_exact(4) {
        let [a, b, c, d] = <[F; 4]>::try_from(row).expect("four packed wires");
        if a * b != c || c * d != F::ZERO {
            return Err(ragu_core::Error::InvalidWitness(
                "invalid packed stage gate assignment".into(),
            ));
        }
        rows.push([a, b, c, d]);
    }
    rows.extend(remaining.chunks(2).map(|values| {
        [
            values[0],
            F::ZERO,
            F::ZERO,
            values.get(1).copied().unwrap_or(F::ZERO),
        ]
    }));
    rows.resize(num_gates, [F::ZERO; 4]);
    Ok(rows)
}

fn stage_rx_rows<F: Field, R: Rank>(
    blind: Blind<F>,
    skip_gates: usize,
    rows: &[[F; 4]],
) -> Result<sparse::Polynomial<F, R>> {
    check_stage_bounds::<R>(skip_gates, rows.len())?;
    let mut dr = RxDriver::<F, R>::with_capacity(skip_gates + rows.len());
    dr.gate(|| Ok((Coeff::Arbitrary(blind.alpha), Coeff::Zero, Coeff::Zero)))?;
    for _ in 1..skip_gates {
        dr.gate(|| Ok((Coeff::Zero, Coeff::Zero, Coeff::Zero)))?;
    }
    for &[a, b, c, d] in rows {
        let (_, _, _, extra) = dr.gate(|| {
            Ok((
                Coeff::Arbitrary(a),
                Coeff::Arbitrary(b),
                Coeff::Arbitrary(c),
            ))
        })?;
        dr.assign_extra(extra, || Ok(Coeff::Arbitrary(d)))?;
    }

    Ok(dr.build(blind.gate))
}

/// The well-formedness mask of a stage laid out at runtime over `num_gates`
/// gates from gate `skip_gates`: [`StageExt::stage_mask`] for a stage whose size
/// is not a type-level constant.
///
/// # Errors
///
/// Returns a capacity error if the stage does not fit the rank's gates, or an
/// initialization error if `skip_gates` is zero.
pub fn stage_mask<R: Rank>(skip_gates: usize, num_gates: usize) -> Result<MaskObject<R>> {
    check_stage_bounds::<R>(skip_gates, num_gates)?;
    Ok(MaskObject::new(mask::StageMask::new(
        skip_gates, num_gates,
    )?))
}

/// The well-formedness mask of a final trace whose stages end at gate
/// `skip_gates`: [`StageExt::final_mask`] for a stage whose size is not a
/// type-level constant.
///
/// # Errors
///
/// Returns a capacity error if `skip_gates` is past the blind gate, or an
/// initialization error if it is zero.
pub fn final_mask<R: Rank>(skip_gates: usize) -> Result<MaskObject<R>> {
    check_stage_bounds::<R>(skip_gates, 0)?;
    Ok(MaskObject::new(mask::StageMask::new_final(skip_gates)?))
}

/// A mask for a page's local gates, which can occupy several disjoint spans.
/// # Errors
/// Returns an error if the spans are out of order, overlap, or exceed the
/// usable gates at this rank.
#[cfg(feature = "test-utils")]
pub fn page_mask<R: Rank>(ranges: &[core::ops::Range<usize>]) -> Result<MaskObject<R>> {
    Ok(MaskObject::new(mask::StageMask::for_ranges(ranges)?))
}

#[cfg(test)]
mod runtime_tests {
    use ragu_core::{Error, pasta::Fp};
    use udon::field::Field;

    use super::*;
    use crate::polynomials::TestRank;

    type R = TestRank;

    #[test]
    fn runtime_stage_helpers_reject_stages_outside_the_rank() {
        // The blind gate ends the gates a stage may hold.
        let n = R::blind_gate();
        // The gate before the blind gate is the stage's last gate: still in range.
        assert!(stage_rx::<Fp, R>(Fp::ZERO, n - 1, 2, &[Fp::ONE, Fp::ONE]).is_ok());
        assert!(stage_mask::<R>(n - 1, 1).is_ok());
        assert!(final_mask::<R>(n).is_ok());

        // The blind gate itself, and ranges whose end overflows `usize`.
        for (skip, capacity) in [(n, 1), (1, 2 * n), (usize::MAX, 1), (2, usize::MAX)] {
            assert!(matches!(
                stage_rx::<Fp, R>(Fp::ZERO, skip, capacity, &[]),
                Err(Error::GateBoundExceeded { .. })
            ));
            assert!(matches!(
                stage_mask::<R>(skip, stage_gates(capacity)),
                Err(Error::GateBoundExceeded { .. })
            ));
        }
        assert!(matches!(
            final_mask::<R>(n + 1),
            Err(Error::GateBoundExceeded { .. })
        ));

        // The SYSTEM gate is never part of a stage.
        assert!(matches!(
            stage_rx::<Fp, R>(Fp::ZERO, 0, 2, &[]),
            Err(Error::Initialization(_))
        ));
        assert!(matches!(
            stage_mask::<R>(0, 1),
            Err(Error::Initialization(_))
        ));
        assert!(matches!(final_mask::<R>(0), Err(Error::Initialization(_))));

        // Too many values for the stage's capacity.
        assert!(matches!(
            stage_rx::<Fp, R>(Fp::ZERO, 1, 1, &[Fp::ONE, Fp::ONE]),
            Err(Error::GateBoundExceeded { .. })
        ));
    }
}
