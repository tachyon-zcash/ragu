//! Confine the production base-case sign and both collapse exceptions to bootstrap.
//! Ordinary unit headers must still enforce child claims in every combination.

use alloc::{vec, vec::Vec};

use proptest::prelude::*;
use ragu_backend::{Backend, ReferenceBackend};
use ragu_circuits::{
    Circuit,
    polynomials::{Rank, sparse},
    staging::{
        MultiStage, Stage, StageExt, StageReader, physical_stage_wire_indices, stage_wire_degree,
        wires_of,
    },
};
use ragu_core::{
    Coeff, Cycle, FixedGenerators, Result,
    drivers::{Driver, DriverTypes, DriverValue, LinearExpression},
    gadgets::Bound,
    maybe::Empty,
    pasta::{EqAffine, Fp, Fq},
    routines::Routine,
};
use ragu_primitives::{GadgetExt, allocator::Standard, io::Write};
use ragu_testing::strategies;
use rand::{Rng, SeedableRng, rngs::StdRng};
use udon::{
    curve::{Affine as _, Projective},
    field::Field,
};

use super::recursive_propagation_tests::support::{
    self, C, HEADER_SIZE, Merge, R, Seed, UnitLeft, UnitRight, Value,
};
use crate::{
    ApplicationBuilder, Proof,
    header::{Dummy, Header},
    internal::{
        Side, native,
        nested::{self, stages::challenges},
    },
    step::{Encoded, Index, InternalStepIndex, Oracles, Step},
};

/// Preserve ordinary unit headers through successive fuses.
struct UnitStep;

impl Step<C> for UnitStep {
    const INDEX: Index = Index::new(0);

    type Witness<'source> = ();
    type Aux<'source> = ();
    type Left = ();
    type Right = ();
    type Output = ();

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>, const N: usize>(
        &self,
        dr: &mut D,
        _: &mut Oracles<'_, 'dr, D, C, Self>,
        _: DriverValue<D, ()>,
        left: DriverValue<D, ()>,
        right: DriverValue<D, ()>,
    ) -> Result<(
        (
            Encoded<'dr, D, Self::Left, N>,
            Encoded<'dr, D, Self::Right, N>,
            Encoded<'dr, D, Self::Output, N>,
        ),
        DriverValue<D, ()>,
        DriverValue<D, ()>,
    )>
    where
        Self: 'dr,
    {
        let allocator = &mut Standard::new();
        Ok((
            (
                Encoded::new(dr, allocator, left)?,
                Encoded::new(dr, allocator, right)?,
                Encoded::from_gadget(()),
            ),
            D::unit(),
            D::unit(),
        ))
    }
}

/// Flip the sign and repair its stage commitment and exported partial. The
/// native binder must still derive the original sign from the input headers.
fn flipped_sign(
    app: &support::App,
    proof: &Proof<C, R>,
    sign_wire: usize,
    sign: Fq,
) -> Proof<C, R> {
    let mut changed = proof.clone();
    assert_eq!(
        StageReader::new(&changed.nested_challenges_rx).read_physical(sign_wire),
        sign
    );
    support::set_wires(&mut changed.nested_challenges_rx, &[sign_wire], &[-sign]);
    changed.nested_challenges_commitment.0 = ReferenceBackend::sparse_commit_to_affine(
        &changed.nested_challenges_rx,
        C::nested_generators(app.params),
    );
    let delta = -sign - sign;
    let generator = C::nested_generators(app.params).g()[stage_wire_degree::<R>(sign_wire)];
    changed.nested_challenges_binding =
        (changed.nested_challenges_binding.to_projective() + generator * delta).to_affine();
    changed
}

fn check_signs(app: &support::App, inputs: &support::Inputs) -> Result<()> {
    let mut rng = inputs.prover_rng();
    let unit = app.bootstrap_pcd();
    let left = app.seed(&mut rng, Seed::new(), inputs.left)?.0;
    let right = app.seed(&mut rng, Seed::new(), inputs.right)?.0;
    assert_ne!(left.data(), right.data());
    let cases = [
        (
            "both_unit",
            false,
            app.fuse(
                &mut rng,
                Seed::new(),
                inputs.salt,
                unit.clone(),
                unit.clone(),
            )?
            .0,
        ),
        (
            "left_unit",
            false,
            app.fuse(
                &mut rng,
                UnitLeft::new(),
                inputs.salt + Fp::ONE,
                unit.clone(),
                right.clone(),
            )?
            .0,
        ),
        (
            "right_unit",
            false,
            app.fuse(
                &mut rng,
                UnitRight::new(),
                inputs.salt + Fp::from(2),
                left.clone(),
                unit,
            )?
            .0,
        ),
        (
            "neither_unit",
            false,
            app.fuse(
                &mut rng,
                Merge::new(),
                inputs.salt + Fp::from(3),
                left.clone(),
                right,
            )?
            .0,
        ),
    ];
    let sign_wire = physical_stage_wire_indices::<
        _,
        R,
        challenges::Stage<EqAffine, R, crate::profile::Standard>,
    >(|stage| wires_of(&stage.base_case.lift))?[0];
    // Only Dummy x Dummy selects +1. In particular, one Dummy input or
    // ordinary unit headers must not select the exception.
    let suffixes = [
        (<Dummy as Header<Fp>>::SUFFIX.get(), true),
        (<() as Header<Fp>>::SUFFIX.get(), false),
        (<Value as Header<Fp>>::SUFFIX.get(), false),
    ];
    for &(left_suffix, left_dummy) in &suffixes {
        for &(right_suffix, right_dummy) in &suffixes {
            let mut left_header = vec![inputs.left; HEADER_SIZE];
            let mut right_header = vec![inputs.right; HEADER_SIZE];
            left_header[HEADER_SIZE - 1] = Fp::from(left_suffix);
            right_header[HEADER_SIZE - 1] = Fp::from(right_suffix);
            let witness = challenges::Witness::new(
                [Fq::ZERO; challenges::NUM],
                challenges::takes_base_case::<_, HEADER_SIZE>(&left_header, &right_header),
                Fq::ZERO,
            );
            assert_eq!(
                witness.base_case_sign,
                if left_dummy && right_dummy {
                    Fq::ONE
                } else {
                    -Fq::ONE
                },
                "left suffix={left_suffix}, right suffix={right_suffix}"
            );
        }
    }
    for (case, base_case, honest) in cases {
        assert!(
            app.verify_uncompressed(&honest, inputs.verifier_rng())?,
            "{case}: honest proof"
        );
        let sign = if base_case { Fq::ONE } else { -Fq::ONE };
        let forged =
            flipped_sign(app, honest.proof(), sign_wire, sign).carry::<Value>(*honest.data());
        assert!(
            !app.verify_uncompressed(&forged, inputs.verifier_rng())?,
            "{case}: forged sign"
        );
        for (label, child, expected) in [("honest", &honest, true), ("forged", &forged, false)] {
            for (position, descendant) in support::descendants(app, child, &left, &mut rng)? {
                assert_eq!(
                    app.verify_uncompressed(&descendant, inputs.verifier_rng())?,
                    expected,
                    "{case}/{label}: {position}"
                );
            }
        }
    }

    // Bootstrap is the one legitimate exception. A forged bootstrap sign must
    // still be rejected when an application step consumes its unit output.
    let bootstrap = app.bootstrap_pcd();
    let forged = flipped_sign(app, bootstrap.proof(), sign_wire, Fq::ONE).carry::<()>(());
    for (label, child, expected) in [("honest", &bootstrap, true), ("forged", &forged, false)] {
        assert_eq!(
            app.verify_uncompressed(child, inputs.verifier_rng())?,
            expected,
            "bootstrap/{label}"
        );
        for parent_side in [Side::Left, Side::Right] {
            let salt = Fp::random(|bytes| rng.fill_bytes(bytes));
            let parent = match parent_side {
                Side::Left => {
                    app.fuse(&mut rng, UnitLeft::new(), salt, child.clone(), left.clone())?
                        .0
                }
                Side::Right => {
                    app.fuse(
                        &mut rng,
                        UnitRight::new(),
                        salt,
                        left.clone(),
                        child.clone(),
                    )?
                    .0
                }
            };
            support::assert_copied_endpoints(parent.proof(), child.proof(), parent_side)?;
            assert_eq!(
                app.verify_uncompressed(&parent, inputs.verifier_rng())?,
                expected,
                "bootstrap/{label}: parent {parent_side:?}"
            );
            for grandparent_side in [Side::Left, Side::Right] {
                let (l, r) = match grandparent_side {
                    Side::Left => (parent.clone(), left.clone()),
                    Side::Right => (left.clone(), parent.clone()),
                };
                let salt = Fp::random(|bytes| rng.fill_bytes(bytes));
                let grandparent = app.fuse(&mut rng, Merge::new(), salt, l, r)?.0;
                support::assert_copied_endpoints(
                    grandparent.proof(),
                    parent.proof(),
                    grandparent_side,
                )?;
                assert_eq!(
                    app.verify_uncompressed(&grandparent, inputs.verifier_rng())?,
                    expected,
                    "bootstrap/{label}: parent {parent_side:?}, grandparent {grandparent_side:?}"
                );
            }
        }
    }
    Ok(())
}

fn native_c_position() -> usize {
    let mut position = 0;
    let mut found = None;
    native::unified::Coverage::default().for_each_slot(|name, _, wires| {
        if name == "c" {
            assert!(found.is_none());
            found = Some(position);
        }
        position += wires;
    });
    found.expect("the native unified instance has a c slot")
}

/// Linear combinations of polynomial coefficients, used only to check the
/// stored fold traces and locate the guard's `difference = c - computed_c`.
#[derive(Clone)]
struct Expression<F: Field> {
    constant: F,
    terms: Vec<(usize, F)>,
    gain: F,
}

impl<F: Field> Expression<F> {
    fn zero() -> Self {
        Self {
            constant: F::ZERO,
            terms: Vec::new(),
            gain: F::ONE,
        }
    }

    fn wire(degree: usize) -> Self {
        Self {
            terms: vec![(degree, F::ONE)],
            ..Self::zero()
        }
    }

    fn coefficient(&self, degree: usize) -> F {
        self.terms
            .iter()
            .filter(|(i, _)| *i == degree)
            .map(|(_, c)| c)
            .sum()
    }

    /// Merges the terms of each wire and drops the ones that cancel. A
    /// wire built from wires built from it, as a walk's accumulator is,
    /// otherwise repeats its terms at every use.
    fn merged(mut self) -> Self {
        self.terms.sort_unstable_by_key(|&(wire, _)| wire);
        let mut merged: Vec<(usize, F)> = Vec::with_capacity(self.terms.len());
        for (wire, coefficient) in self.terms.drain(..) {
            match merged.last_mut() {
                Some((last, sum)) if *last == wire => *sum += coefficient,
                _ => merged.push((wire, coefficient)),
            }
        }
        merged.retain(|&(_, coefficient)| coefficient != F::ZERO);
        self.terms = merged;
        self
    }

    fn evaluate(&self, coefficients: &[F]) -> F {
        self.constant
            + self
                .terms
                .iter()
                .map(|&(i, c)| coefficients[i] * c)
                .sum::<F>()
    }
}

impl<F: Field> LinearExpression<Self, F> for Expression<F> {
    fn add_term(mut self, wire: &Self, coefficient: Coeff<F>) -> Self {
        let scale = self.gain * coefficient.value();
        self.constant += wire.constant * scale;
        self.terms
            .extend(wire.terms.iter().map(|&(i, c)| (i, c * scale)));
        self
    }

    fn gain(mut self, coefficient: Coeff<F>) -> Self {
        self.gain *= coefficient.value();
        self
    }
}

/// Marks a wire recorded by its segment, so that one read as a coefficient
/// degree before [`TraceConstraints::place`] is out of every trace's range.
const UNPLACED: usize = 1 << (usize::BITS - 1);

/// The low bits of an unplaced wire: its gate within its segment, then which
/// of the gate's four wires it is. The segment is above them.
const GATE_BITS: u32 = 24;

/// The wire `wire` ($a$, $b$, $c$, $d$) of gate `gate` of segment `segment`.
fn unplaced(segment: usize, gate: usize, wire: usize) -> usize {
    assert!(gate < 1 << (GATE_BITS - 2));
    assert!(segment < 1 << (usize::BITS - 1 - GATE_BITS));
    UNPLACED | segment << GATE_BITS | gate << 2 | wire
}

/// Evaluate constraints emitted by the production `revdot_fold` circuits
/// against their stored trace coefficients. The tests supply any coefficient
/// edits.
///
/// A routine call opens a gate segment of its own, and a trace lays its
/// segments out one after another in the order their routines are entered,
/// the root first (`ragu_circuits::floor_planner`). A wire's coefficient
/// degree is therefore known only once every segment's size is: wires are
/// recorded by segment, and [`place`](Self::place) rewrites them to degrees
/// after the circuit has run.
struct TraceConstraints<F: Field> {
    /// The gates of the whole trace, once placed.
    gates: usize,
    /// Each equation, with the gate allocated before it in its segment.
    linear: Vec<(usize, Expression<F>)>,
    /// The gates allocated in each segment, in the order the segments were
    /// opened. The root's count includes the SYSTEM gate.
    segments: Vec<usize>,
    /// The segment being emitted.
    current: usize,
    /// Each segment's first gate, once placed.
    starts: Vec<usize>,
}

impl<F: Field> TraceConstraints<F> {
    fn new() -> Self {
        Self {
            gates: 0,
            linear: Vec::new(),
            segments: vec![1],
            current: 0,
            starts: Vec::new(),
        }
    }

    /// Places the segments and rewrites every recorded wire to its
    /// coefficient degree.
    fn place(&mut self) {
        assert!(self.starts.is_empty(), "the segments are placed once");
        let mut next = 0;
        self.starts = self
            .segments
            .iter()
            .map(|&gates| {
                let start = next;
                next += gates;
                start
            })
            .collect();
        assert!(next <= R::n());
        self.gates = next;
        let mut linear = core::mem::take(&mut self.linear);
        for (gate, equation) in &mut linear {
            if *gate != usize::MAX {
                *gate = self.gate_of(*gate);
            }
            *equation = self.placed(equation);
        }
        self.linear = linear;
    }

    /// The gate of the trace an unplaced wire is a wire of.
    fn gate_of(&self, wire: usize) -> usize {
        assert!(wire & UNPLACED != 0, "a wire is placed once");
        let wire = wire & !UNPLACED;
        self.starts[wire >> GATE_BITS] + ((wire & ((1 << GATE_BITS) - 1)) >> 2)
    }

    /// `expression` over coefficient degrees. What a test reads off a
    /// gadget after the circuit has run is still over unplaced wires.
    fn placed(&self, expression: &Expression<F>) -> Expression<F> {
        let n = R::n();
        let mut placed = expression.clone();
        for (wire, _) in &mut placed.terms {
            let gate = self.gate_of(*wire);
            *wire = match *wire & 3 {
                0 => 2 * n - 1 - gate,
                1 => 2 * n + gate,
                2 => gate,
                _ => 4 * n - 1 - gate,
            };
        }
        placed
    }

    fn hold(&self, coefficients: &[F]) -> bool {
        assert!(!self.starts.is_empty(), "the segments are placed first");
        let n = R::n();
        coefficients[4 * n - 1] == F::ONE
            && (1..self.gates).all(|i| {
                let [a, b, c, d] =
                    [2 * n - 1 - i, 2 * n + i, i, 4 * n - 1 - i].map(|degree| coefficients[degree]);
                a * b == c && c * d == F::ZERO
            })
            && self
                .linear
                .iter()
                .all(|(_, equation)| equation.evaluate(coefficients) == F::ZERO)
    }
}

impl<F: Field> DriverTypes for TraceConstraints<F> {
    type ImplField = F;
    type ImplWire = Expression<F>;
    type MaybeKind = Empty;
    type LCadd = Expression<F>;
    type LCenforce = Expression<F>;
    type Extra = usize;

    fn gate(
        &mut self,
        _: impl Fn() -> Result<(Coeff<F>, Coeff<F>, Coeff<F>)>,
    ) -> Result<(Self::ImplWire, Self::ImplWire, Self::ImplWire, usize)> {
        let segment = self.current;
        let gate = self.segments[segment];
        self.segments[segment] += 1;
        Ok((
            Expression::wire(unplaced(segment, gate, 0)),
            Expression::wire(unplaced(segment, gate, 1)),
            Expression::wire(unplaced(segment, gate, 2)),
            unplaced(segment, gate, 3),
        ))
    }

    fn assign_extra(
        &mut self,
        wire: usize,
        _: impl Fn() -> Result<Coeff<F>>,
    ) -> Result<Self::ImplWire> {
        Ok(Expression::wire(wire))
    }
}

impl<'dr, F: Field> Driver<'dr> for TraceConstraints<F> {
    type F = F;
    type Wire = Expression<F>;
    const ONE: Self::Wire = Expression {
        constant: F::ONE,
        terms: Vec::new(),
        gain: F::ONE,
    };

    fn add(&mut self, expression: impl Fn(Self::LCadd) -> Self::LCadd) -> Self::Wire {
        expression(Expression::zero()).merged()
    }

    fn enforce_zero(
        &mut self,
        expression: impl Fn(Self::LCenforce) -> Self::LCenforce,
    ) -> Result<()> {
        let segment = self.current;
        let before = match self.segments[segment].checked_sub(1) {
            Some(gate) => unplaced(segment, gate, 0),
            None => usize::MAX,
        };
        self.linear
            .push((before, expression(Expression::zero()).merged()));
        Ok(())
    }

    fn routine<Ro: Routine<F> + 'dr>(
        &mut self,
        routine: Ro,
        input: Bound<'dr, Self, Ro::Input>,
    ) -> Result<Bound<'dr, Self, Ro::Output>> {
        // The routine's gates are a segment of their own, opened here: the
        // segments are placed in this order.
        let parent = self.current;
        self.segments.push(0);
        self.current = self.segments.len() - 1;
        let output = routine.execute(self, input, Empty);
        self.current = parent;
        output
    }
}

fn accepts_wrong_c<F: Field, Cir: Circuit<F>>(
    circuit: Cir,
    trace: &sparse::Polynomial<F, R>,
    c_position: usize,
    expected_c: F,
    delta: F,
) -> Result<bool>
where
    Cir::Output: Write<F>,
{
    let mut constraints = TraceConstraints::new();
    let (output, _) = circuit.witness(&mut constraints, Empty)?.into_parts();
    let mut instance = Vec::new();
    output.write(&mut constraints, &mut instance)?;
    constraints.place();
    let c = constraints.placed(instance[c_position].wire());
    assert_eq!(c.constant, F::ZERO);
    assert_eq!(c.terms.len(), 1, "c must be a single allocated wire");
    let (c_degree, coefficient) = c.terms[0];
    assert_eq!(coefficient, F::ONE);

    let mut coefficients: Vec<_> = trace.iter_coeffs().collect();
    assert_eq!(coefficients[c_degree], expected_c);
    assert!(
        constraints.hold(&coefficients),
        "honest trace must satisfy the circuit"
    );

    // Locate the one equation that binds c to the guard's B wire. Requiring
    // these coefficients makes a removed guard or changed layout fail loudly.
    let equations: Vec<_> = constraints
        .linear
        .iter()
        .filter(|(_, equation)| equation.coefficient(c_degree) != F::ZERO)
        .collect();
    assert_eq!(equations.len(), 1, "one collapse guard must consume c");
    let (gate, equation) = equations[0];
    let difference = 2 * R::n() + gate;
    assert_eq!(equation.coefficient(c_degree), -F::ONE);
    assert_eq!(equation.coefficient(difference), F::ONE);

    assert_ne!(delta, F::ZERO);
    coefficients[c_degree] += delta;
    assert!(
        !constraints.hold(&coefficients),
        "an unrepaired guard input must fail"
    );
    // Repair only difference = c - computed_c. Every other coefficient stays
    // honest; the remaining condition * difference = 0 must enforce the guard.
    coefficients[difference] += delta;
    Ok(constraints.hold(&coefficients))
}

fn nested_collapse_trace(proof: &Proof<C, R>) -> sparse::Polynomial<Fq, R> {
    let mut nested_trace = proof.nested_collapse_rx.clone();
    for stage in nested::RxIndex::STAGES {
        nested_trace.add_assign(&proof[stage]);
    }
    nested_trace
}

fn check_proof_guards(
    proof: &Proof<C, R>,
    case: &str,
    exempt: bool,
    native_delta: Fp,
    nested_delta: Fq,
) -> Result<()> {
    let mut native_trace = proof.native_collapse_rx[0].clone();
    native_trace.add_assign(&proof.native_points_binding_rx);
    native_trace.add_assign(&proof.native_preamble_rx);
    native_trace.add_assign(&proof.native_outer_error_rx);
    native_trace.add_assign(&proof.native_inner_error_rx);
    assert_eq!(
        accepts_wrong_c(
            native::circuits::revdot_fold::Circuit::<
                C,
                R,
                HEADER_SIZE,
                native::RevdotParameters<crate::profile::Standard>,
            >::new(crate::pasta::baked()),
            &native_trace,
            native_c_position(),
            proof.native_c(),
            native_delta,
        )?,
        exempt,
        "{case}: native c guard"
    );

    assert_eq!(
        accepts_wrong_c(
            MultiStage::new(nested::circuits::revdot_fold::Circuit::<
                EqAffine,
                R,
                crate::profile::Standard,
            >::new()),
            &nested_collapse_trace(proof),
            0, // c_n is the first slot in the nested unified instance.
            proof.nested_c(),
            nested_delta,
        )?,
        exempt,
        "{case}: nested c guard"
    );
    Ok(())
}

#[test]
fn nested_collapse_uses_challenge_stage_y_even_in_bootstrap() -> Result<()> {
    support::with_app(|app| {
        let bootstrap = app.bootstrap_pcd();
        let mut rng = StdRng::seed_from_u64(873008);
        let (ordinary, _) = app.fuse(
            &mut rng,
            Seed::new(),
            Fp::from(7),
            bootstrap.clone(),
            bootstrap.clone(),
        )?;
        assert!(app.verify_uncompressed(&bootstrap, StdRng::seed_from_u64(873009))?);
        assert!(app.verify_uncompressed(&ordinary, StdRng::seed_from_u64(873010))?);

        let stage_wires = physical_stage_wire_indices::<
            _,
            R,
            challenges::Stage<EqAffine, R, crate::profile::Standard>,
        >(|stage| {
            Ok(vec![
                *stage.pairs[challenges::Y].lift.wire(),
                *stage.base_case.lift.wire(),
            ])
        })?;
        let y_degree = stage_wire_degree::<R>(stage_wires[0]);
        let sign_degree = stage_wire_degree::<R>(stage_wires[1]);

        for (case, proof, sign) in [
            ("bootstrap", bootstrap.proof(), Fq::ONE),
            ("non-base", ordinary.proof(), -Fq::ONE),
        ] {
            let mut constraints = TraceConstraints::new();
            let circuit = MultiStage::new(nested::circuits::revdot_fold::Circuit::<
                EqAffine,
                R,
                crate::profile::Standard,
            >::new());
            let (output, _) = circuit.witness(&mut constraints, Empty)?.into_parts();
            constraints.place();
            let instance_y = constraints.placed(output.unified.y.wire());
            assert_eq!(instance_y.constant, Fq::ZERO);
            assert_eq!(instance_y.terms.len(), 1);
            let (instance_y_degree, coefficient) = instance_y.terms[0];
            assert_eq!(coefficient, Fq::ONE);
            assert_ne!(instance_y_degree, y_degree);

            let trace = nested_collapse_trace(proof);
            let coefficients: Vec<_> = trace.iter_coeffs().collect();
            assert!(constraints.hold(&coefficients), "{case}: honest trace");
            assert_eq!(coefficients[sign_degree], sign);
            assert_eq!(coefficients[y_degree], proof.nested_instance()?.y);
            assert_eq!(coefficients[instance_y_degree], coefficients[y_degree]);

            // Change only the supported challenge-stage coefficient. The
            // layer-one equalities must reject even when the final c_n
            // comparison is waived.
            let mut changed = coefficients.clone();
            changed[y_degree] += Fq::ONE;
            assert!(!constraints.hold(&changed), "{case}: substituted stage y");

            // The combined circuit must also reject a divergent public copy.
            let mut changed = coefficients;
            changed[instance_y_degree] += Fq::ONE;
            assert!(
                !constraints.hold(&changed),
                "{case}: substituted instance y"
            );
        }
        Ok(())
    })
}

/// Nested collapse equates each walked point with a wire of another stage.
///
/// The walked points are the points stage's initial point and its inputs.
/// For each of their coordinates, exactly one constraint is the difference
/// of that wire and one other wire among the stages' gates, and the other
/// wire lies outside the points stage. An interstitial has no such
/// constraint: no stage holds a copy of it. Changing any one walked
/// coordinate of an honest trace leaves the circuit unsatisfied.
#[test]
fn nested_collapse_holds_every_walked_point_to_another_stage() -> Result<()> {
    type Points = nested::PointsStage<EqAffine, crate::profile::Standard>;
    type Challenges = challenges::Stage<EqAffine, R, crate::profile::Standard>;

    let n = R::n();
    let degrees = |wires: Vec<usize>| {
        wires
            .into_iter()
            .map(stage_wire_degree::<R>)
            .collect::<Vec<_>>()
    };
    let walked = degrees(physical_stage_wire_indices::<Fq, R, Points>(|points| {
        let mut wires = wires_of(&points.initial)?;
        for input in points.inputs.iter() {
            wires.extend(wires_of(input)?);
        }
        Ok(wires)
    })?);
    let interstitials = degrees(physical_stage_wire_indices::<Fq, R, Points>(|points| {
        let mut wires = Vec::new();
        for interstitial in points.interstitials.iter() {
            wires.extend(wires_of(interstitial)?);
        }
        Ok(wires)
    })?);
    assert_eq!(walked.len(), 2 * nested::NUM_ENDOSCALING_POINTS);
    assert_eq!(interstitials.len(), 2 * nested::NUM_ENDOSCALING_STEPS);

    // The gate of a stage value's wire, which is an a wire or a d wire.
    let stage_gate = |degree: usize| match degree / n {
        1 => Some(2 * n - 1 - degree),
        3 => Some(4 * n - 1 - degree),
        _ => None,
    };
    let points_gates = <Points as Stage<Fq, R>>::skip_gates()
        ..<Points as Stage<Fq, R>>::skip_gates() + <Points as StageExt<Fq, R>>::num_gates();
    let stages_end =
        <Challenges as Stage<Fq, R>>::skip_gates() + <Challenges as StageExt<Fq, R>>::num_gates();

    let mut constraints = TraceConstraints::new();
    MultiStage::new(nested::circuits::revdot_fold::Circuit::<
        EqAffine,
        R,
        crate::profile::Standard,
    >::new())
    .witness(&mut constraints, Empty)?;
    constraints.place();

    // The stage wires each constraint equates `degree` with: the other wire
    // of every constraint that is the difference of the two.
    let equated = |degree: usize| {
        constraints
            .linear
            .iter()
            .filter_map(|(_, equation)| {
                let mut wires: Vec<usize> = equation.terms.iter().map(|&(i, _)| i).collect();
                wires.sort_unstable();
                wires.dedup();
                wires.retain(|&i| equation.coefficient(i) != Fq::ZERO);
                let [first, second] = wires[..] else {
                    return None;
                };
                let other = if first == degree { second } else { first };
                let difference = equation.constant == Fq::ZERO
                    && (first == degree || second == degree)
                    && equation.coefficient(first) + equation.coefficient(second) == Fq::ZERO;
                (difference && stage_gate(other).is_some_and(|gate| gate < stages_end))
                    .then_some(other)
            })
            .collect::<Vec<_>>()
    };
    let mut copies = Vec::with_capacity(walked.len());
    for &degree in &walked {
        let others = equated(degree);
        assert_eq!(others.len(), 1, "a walked coordinate has one held copy");
        let gate = stage_gate(others[0]).expect("a stage value's wire");
        assert!(gate >= 1 && !points_gates.contains(&gate));
        copies.push(others[0]);
    }
    for &degree in &interstitials {
        assert!(
            equated(degree).is_empty(),
            "no stage copies an interstitial"
        );
    }

    support::with_app(|app| {
        let bootstrap = app.bootstrap_pcd();
        let mut rng = StdRng::seed_from_u64(873011);
        let (ordinary, _) = app.fuse(
            &mut rng,
            Seed::new(),
            Fp::from(7),
            bootstrap.clone(),
            bootstrap.clone(),
        )?;
        for (case, proof) in [
            ("bootstrap", bootstrap.proof()),
            ("non-base", ordinary.proof()),
        ] {
            let trace = nested_collapse_trace(proof);
            let coefficients: Vec<_> = trace.iter_coeffs().collect();
            assert!(constraints.hold(&coefficients), "{case}: honest trace");
            for (&degree, &copy) in walked.iter().zip(&copies) {
                assert_eq!(coefficients[degree], coefficients[copy]);
                let mut changed = coefficients.clone();
                changed[degree] += Fq::ONE;
                assert!(
                    !constraints.hold(&changed),
                    "{case}: a changed walked point"
                );
            }
        }
        Ok(())
    })
}

fn check_guards(
    app: &support::App,
    inputs: &support::Inputs,
    native_delta: Fp,
    nested_delta: Fq,
) -> Result<()> {
    let mut rng = inputs.prover_rng();
    let unit = app.bootstrap_pcd();
    let left = app.seed(&mut rng, Seed::new(), inputs.left)?.0;
    let right = app.seed(&mut rng, Seed::new(), inputs.right)?.0;
    let cases = [
        (
            "both_unit",
            false,
            app.fuse(
                &mut rng,
                Seed::new(),
                inputs.salt,
                unit.clone(),
                unit.clone(),
            )?
            .0,
        ),
        (
            "left_unit",
            false,
            app.fuse(
                &mut rng,
                UnitLeft::new(),
                inputs.salt + Fp::ONE,
                unit.clone(),
                right.clone(),
            )?
            .0,
        ),
        (
            "right_unit",
            false,
            app.fuse(
                &mut rng,
                UnitRight::new(),
                inputs.salt + Fp::from(2),
                left.clone(),
                unit,
            )?
            .0,
        ),
        (
            "neither_unit",
            false,
            app.fuse(
                &mut rng,
                Merge::new(),
                inputs.salt + Fp::from(3),
                left,
                right,
            )?
            .0,
        ),
    ];
    let bootstrap = app.bootstrap_pcd();
    assert!(app.verify_uncompressed(&bootstrap, inputs.verifier_rng())?);
    check_proof_guards(
        bootstrap.proof(),
        "bootstrap",
        true,
        native_delta,
        nested_delta,
    )?;
    for (case, exempt, pcd) in cases {
        assert!(
            app.verify_uncompressed(&pcd, inputs.verifier_rng())?,
            "{case}: honest proof"
        );
        check_proof_guards(pcd.proof(), case, exempt, native_delta, nested_delta)?;
    }
    Ok(())
}

fn check_noncanonical_unit_children<const CHECK_GRANDPARENTS: bool>() {
    let app = ApplicationBuilder::<C, R, HEADER_SIZE>::new()
        .register(UnitStep)
        .expect("register unit step")
        .finalize(crate::pasta::baked())
        .expect("build unit application");
    let mut rng = StdRng::seed_from_u64(873003);
    let honest = app.bootstrap_pcd();
    let (control, ()) = app
        .fuse(&mut rng, UnitStep, (), honest.clone(), honest.clone())
        .expect("honest unit parent");
    assert!(
        app.verify_uncompressed(&control, StdRng::seed_from_u64(873004))
            .unwrap()
    );

    for (origin, original) in [
        ("raw dummy retyped as unit", app.dummy_proof()),
        ("valid bootstrap unit", honest.into_parts().0),
    ] {
        for (nested, mutation) in [(true, "nested p"), (false, "hashes trace")] {
            let mut proof = original.clone();
            // Repair the changed polynomial's commitment so rejection must
            // enforce the child's claim beyond checking its cached commitment.
            if nested {
                proof
                    .nested_p_poly
                    .add_assign(&sparse::Polynomial::from_coeffs(vec![Fq::ONE]));
                proof.nested_p_commitment.0 = ReferenceBackend::sparse_commit_to_affine(
                    &proof.nested_p_poly,
                    C::nested_generators(app.params),
                );
            } else {
                proof
                    .native_hashes_rx
                    .add_assign(&sparse::Polynomial::from_coeffs(vec![Fp::ONE]));
                proof.native_hashes_commitment.0 = ReferenceBackend::sparse_commit_to_affine(
                    &proof.native_hashes_rx,
                    C::host_generators(app.params),
                );
            }
            let child = proof.carry::<()>(());
            assert!(
                !app.verify_uncompressed(&child, StdRng::seed_from_u64(873005))
                    .unwrap(),
                "{origin}/{mutation}: invalid child must reject after cache repair",
            );
            let (parent, ()) = app
                .fuse(&mut rng, UnitStep, (), child.clone(), child)
                .expect("assemble parent");
            assert!(
                !app.verify_uncompressed(&parent, StdRng::seed_from_u64(873006))
                    .unwrap(),
                "{origin}/{mutation}: parent must reject",
            );
            #[cfg(ragu_pcd_nightly_tests)]
            if CHECK_GRANDPARENTS {
                let (grandparent, ()) = app
                    .fuse(&mut rng, UnitStep, (), parent.clone(), parent)
                    .expect("assemble grandparent");
                assert!(
                    !app.verify_uncompressed(&grandparent, StdRng::seed_from_u64(873007))
                        .unwrap(),
                    "{origin}/{mutation}: grandparent must reject",
                );
            }
        }
    }
}

#[test]
fn noncanonical_unit_children_reject_through_parent() {
    check_noncanonical_unit_children::<false>();
}

#[cfg(ragu_pcd_nightly_tests)]
#[test]
#[ignore = "proof regressions run in the scheduled Heavy tests workflow"]
fn noncanonical_unit_children_reject_through_two_generations() {
    check_noncanonical_unit_children::<true>();
}

proptest! {
    #![proptest_config(support::config())]

    #[test]
    #[ignore = "recursion regression suite: run by the scheduled heavy-tests workflow"]
    fn mixed_headers_bind_the_base_case_sign(inputs in support::inputs()) {
        support::with_app(|app| check_signs(app, &inputs)).unwrap();
    }

    #[test]
    #[ignore = "recursion regression suite: run by the scheduled heavy-tests workflow"]
    fn both_collapse_guards_confine_the_base_case_to_bootstrap(
        inputs in support::inputs(),
        native_delta in strategies::nonzero_prime_field_element::<Fp>(),
        nested_delta in strategies::nonzero_prime_field_element::<Fq>(),
    ) {
        support::with_app(|app| check_guards(app, &inputs, native_delta, nested_delta)).unwrap();
    }
}

/// A prover who witnesses `Dummy` input headers its application circuit did
/// not produce takes the base case, which leaves the step's folded claim, its
/// own application claim among them, unconstrained. The base-case pin in
/// `revdot_fold` must then reject the proof unless it is what a bootstrap proof
/// is: the bootstrap step's circuit id with the unit output header.
///
/// The parent is the case that matters. At the root, the decider reads the
/// base-case sign of the challenge stage off the circuit id, which a forged
/// proof with its own id contradicts; a parent takes the child's stage from
/// the child's own binders, so without the pin it accepts the forgery.
#[test]
fn forged_base_case_must_be_a_bootstrap_proof() {
    let bootstrap = InternalStepIndex::Bootstrap
        .circuit_index::<<C as crate::profile::ProfiledCycle>::Profile>()
        .expect("the bootstrap step is registered in every profile");

    support::with_app(|app| {
        let mut rng = StdRng::seed_from_u64(943);
        let unit = app.bootstrap_pcd();
        let (honest, ()) = app
            .fuse(
                &mut rng,
                Seed::new(),
                Fp::from(7),
                unit.clone(),
                unit.clone(),
            )
            .expect("honest seed");
        assert!(
            app.verify_uncompressed(&honest, StdRng::seed_from_u64(1))
                .unwrap(),
            "the honest control verifies"
        );

        // A seed step's output header is a value, not the unit header, so
        // neither its own circuit id nor the bootstrap step's lets it take
        // the base case.
        for (case, circuit_id) in [
            ("own circuit id", None),
            ("bootstrap circuit id", Some(bootstrap)),
        ] {
            let (forged, ()) = app
                .fuse_forging_dummy_inputs(
                    &mut rng,
                    Seed::new(),
                    Fp::from(7),
                    unit.clone(),
                    unit.clone(),
                    circuit_id,
                )
                .expect("the forging prover assembles a proof");
            assert!(
                !app.verify_uncompressed(&forged, StdRng::seed_from_u64(2))
                    .unwrap(),
                "{case}: a forged base case must not verify"
            );
            assert!(
                !verifies_compressed(app, &forged, &mut rng),
                "{case}: a forged base case must not verify compressed"
            );
            let (parent, ()) = app
                .fuse(&mut rng, Merge::new(), Fp::from(8), forged, honest.clone())
                .expect("fuse assembles a parent regardless of satisfiability");
            assert!(
                !app.verify_uncompressed(&parent, StdRng::seed_from_u64(3))
                    .unwrap(),
                "{case}: the parent of a forged base case must not verify"
            );
        }
    });

    // What the pin admits is a bootstrap proof, which any prover can mint
    // and which attests nothing: a unit step forging `Dummy` inputs and the
    // bootstrap circuit id verifies as the unit `Pcd` a bootstrap proof is.
    let app = ApplicationBuilder::<C, R, HEADER_SIZE>::new()
        .register(UnitStep)
        .expect("register unit step")
        .finalize(crate::pasta::baked())
        .expect("build unit application");
    let mut rng = StdRng::seed_from_u64(944);
    let unit = app.bootstrap_pcd();
    let (minted, ()) = app
        .fuse_forging_dummy_inputs(&mut rng, UnitStep, (), unit.clone(), unit, Some(bootstrap))
        .expect("the forging prover assembles a proof");
    assert!(
        app.verify_uncompressed(&minted, StdRng::seed_from_u64(4))
            .unwrap(),
        "a forged base case that is a bootstrap proof verifies, as any bootstrap proof does"
    );
    assert!(verifies_compressed(&app, &minted, &mut rng));
}

/// Whether `pcd` compresses and its compressed proof verifies.
fn verifies_compressed<H: Header<Fp>>(
    app: &crate::Application<'_, C, R, HEADER_SIZE>,
    pcd: &crate::Pcd<C, R, H>,
    rng: &mut StdRng,
) -> bool {
    app.compress(pcd, rng)
        .and_then(|compressed| app.verify_compressed(&compressed))
        .unwrap_or(false)
}

/// A unit-to-unit step whose prover commits non-padding output polynomials.
/// Its circuit opens them and holds them to nothing, so the adapter does not
/// hold them to padding either.
struct ChosenSlots;

impl Step<C> for ChosenSlots {
    const INDEX: Index = Index::new(0);
    type Witness<'source> = ();
    type Aux<'source> = ();
    type Left = ();
    type Right = ();
    type Output = ();

    fn prepare<'source>(
        &self,
        _: &(),
        _: crate::step::HeaderInput<'_, Fp, ()>,
        _: crate::step::HeaderInput<'_, Fp, ()>,
    ) -> Result<crate::step::Prepared<Fp, ()>> {
        Ok(crate::step::Prepared::from_polynomials([
            vec![Fp::from(5), Fp::ONE],
            vec![Fp::from(3), Fp::ONE],
        ]))
    }

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>, const N: usize>(
        &self,
        dr: &mut D,
        oracles: &mut Oracles<'_, 'dr, D, C, Self>,
        _: DriverValue<D, ()>,
        left: DriverValue<D, ()>,
        right: DriverValue<D, ()>,
    ) -> Result<(
        (
            Encoded<'dr, D, Self::Left, N>,
            Encoded<'dr, D, Self::Right, N>,
            Encoded<'dr, D, Self::Output, N>,
        ),
        DriverValue<D, ()>,
        DriverValue<D, ()>,
    )>
    where
        Self: 'dr,
    {
        let zeta = oracles.zeta().clone();
        for index in 0..crate::header::NUM_ONLINE_FP_POLYS {
            oracles.output_at(index).open(dr, &zeta)?;
        }
        let allocator = &mut Standard::new();
        Ok((
            (
                Encoded::new(dr, allocator, left)?,
                Encoded::new(dr, allocator, right)?,
                Encoded::from_gadget(()),
            ),
            D::unit(),
            D::unit(),
        ))
    }
}

/// A consumer of a unit left input that holds the input's slot 0, at
/// $\zeta$, to `X + offset`, or to the padding one for `None`. It opens no
/// output slot, so the adapter holds its own output slots to padding.
struct ReadLeftSlot(Option<u64>);

impl Step<C> for ReadLeftSlot {
    const INDEX: Index = Index::new(1);
    type Witness<'source> = ();
    type Aux<'source> = ();
    type Left = ();
    type Right = ();
    type Output = ();

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>, const N: usize>(
        &self,
        dr: &mut D,
        oracles: &mut Oracles<'_, 'dr, D, C, Self>,
        _: DriverValue<D, ()>,
        left: DriverValue<D, ()>,
        right: DriverValue<D, ()>,
    ) -> Result<(
        (
            Encoded<'dr, D, Self::Left, N>,
            Encoded<'dr, D, Self::Right, N>,
            Encoded<'dr, D, Self::Output, N>,
        ),
        DriverValue<D, ()>,
        DriverValue<D, ()>,
    )>
    where
        Self: 'dr,
    {
        use ragu_primitives::Element;
        let zeta = oracles.zeta().clone();
        let value = oracles.left_at(0).open(dr, &zeta)?;
        let expected = match self.0 {
            Some(offset) => {
                let offset = Element::constant(dr, Fp::from(offset));
                zeta.add(dr, &offset)
            }
            None => Element::one(),
        };
        value.enforce_equal(dr, &expected)?;
        let allocator = &mut Standard::new();
        Ok((
            (
                Encoded::new(dr, allocator, left)?,
                Encoded::new(dr, allocator, right)?,
                Encoded::from_gadget(()),
            ),
            D::unit(),
            D::unit(),
        ))
    }
}

/// The base-case pin holds a minted bootstrap proof's output slots to
/// padding. The bootstrap circuit's own slot check is in its application
/// claim, which the base case leaves free, so without the pin a prover
/// mints a unit proof that carries polynomials of its choosing: both
/// verifiers accept it, and so does a parent that reads the slots. A proof
/// supplied through `with_bootstrap` is the same case.
#[test]
fn forged_base_case_carries_padding_slots() {
    let bootstrap = InternalStepIndex::Bootstrap
        .circuit_index::<<C as crate::profile::ProfiledCycle>::Profile>()
        .expect("the bootstrap step is registered in every profile");
    let build = |expected| {
        ApplicationBuilder::<C, R, HEADER_SIZE>::new()
            .register(ChosenSlots)
            .expect("register the minting step")
            .register(ReadLeftSlot(expected))
            .expect("register the reading step")
    };

    // The reader that expects the minted polynomial is the attack; the
    // reader that expects padding is the honest control.
    for expected in [Some(5), None] {
        let app = build(expected)
            .finalize(crate::pasta::baked())
            .expect("build application");
        let mut rng = StdRng::seed_from_u64(946);
        let unit = app.bootstrap_pcd();

        let (minted, ()) = app
            .fuse_forging_dummy_inputs(
                &mut rng,
                ChosenSlots,
                (),
                unit.clone(),
                unit.clone(),
                Some(bootstrap),
            )
            .expect("the forging prover assembles a proof");
        assert_eq!(minted.proof().circuit_id(), bootstrap);
        assert!(
            !verifies(&app, &minted, &mut rng),
            "a minted bootstrap proof with chosen slots must not verify"
        );

        for (child, honest) in [(unit.clone(), true), (minted.clone(), false)] {
            let accepted = app
                .fuse(&mut rng, ReadLeftSlot(expected), (), child, unit.clone())
                .is_ok_and(|(parent, ())| verifies(&app, &parent, &mut rng));
            assert_eq!(
                accepted,
                honest && expected.is_none(),
                "expected {expected:?}, honest child {honest}"
            );
        }

        // The same proof, installed as the bootstrap proof: every seed then
        // reads it as its unit inputs.
        let installed = build(expected)
            .with_bootstrap(minted.proof().clone())
            .expect("a proof of the bootstrap step with this shape is installed")
            .finalize(crate::pasta::baked())
            .expect("build application");
        let accepted = installed
            .seed(&mut rng, ReadLeftSlot(expected), ())
            .is_ok_and(|(seeded, ())| verifies(&installed, &seeded, &mut rng));
        assert!(
            !accepted,
            "expected {expected:?}: a seed over an installed minted proof must not verify"
        );
    }
}

/// Whether both verifiers accept `pcd`; they must agree.
fn verifies<H: Header<Fp>>(
    app: &crate::Application<'_, C, R, HEADER_SIZE>,
    pcd: &crate::Pcd<C, R, H>,
    rng: &mut StdRng,
) -> bool {
    let uncompressed = app
        .verify_uncompressed(pcd, StdRng::seed_from_u64(5))
        .unwrap();
    assert_eq!(
        uncompressed,
        verifies_compressed(app, pcd, rng),
        "the verifiers agree"
    );
    uncompressed
}

/// The native preamble is committed after $w$, so a prover can choose a
/// child's values in it with $w$ in hand. The child's committed traces fix
/// those values, and the step folds the child's claims at $y$ over the
/// preamble's wires: a preamble that witnesses another input header than
/// the child exported is rejected, at the step and through its parent.
#[test]
fn input_header_edited_after_w_is_rejected() {
    support::with_app(|app| {
        let mut rng = StdRng::seed_from_u64(9461);
        let unit = app.bootstrap_pcd();
        let seed = |rng: &mut StdRng, value: u64| {
            app.fuse(
                rng,
                Seed::new(),
                Fp::from(value),
                unit.clone(),
                unit.clone(),
            )
            .expect("honest seed")
            .0
        };
        let (left, right) = (seed(&mut rng, 7), seed(&mut rng, 8));
        let (honest, ()) = app
            .fuse(
                &mut rng,
                Merge::new(),
                Fp::from(9),
                left.clone(),
                right.clone(),
            )
            .expect("honest merge");
        assert!(
            verifies(app, &honest, &mut rng),
            "the honest control verifies"
        );

        let (edited, ()) = app
            .fuse_editing_left_header(&mut rng, Merge::new(), Fp::from(9), left, right, Fp::ONE)
            .expect("the editing prover assembles a proof");
        assert!(
            !verifies(app, &edited, &mut rng),
            "a preamble with another input header must not verify"
        );
        let (parent, ()) = app
            .fuse(&mut rng, Merge::new(), Fp::from(10), edited, honest)
            .expect("fuse assembles a parent regardless of satisfiability");
        assert!(
            !verifies(app, &parent, &mut rng),
            "the parent of such a proof must not verify"
        );
    });
}

/// A step folds its own application claim, so the decider has none to
/// check: an application trace that does not satisfy the step's circuit is
/// rejected through the root's own accumulator.
#[test]
fn unsatisfied_root_application_trace_is_rejected() {
    support::with_app(|app| {
        let mut rng = StdRng::seed_from_u64(9462);
        let unit = app.bootstrap_pcd();
        let (root, ()) = app
            .fuse_editing_application(
                &mut rng,
                Seed::new(),
                Fp::from(7),
                unit.clone(),
                unit,
                |application| {
                    application.rx.scale(Fp::from(2));
                    application.commitment = ReferenceBackend::sparse_commit_to_affine(
                        &application.rx,
                        C::host_generators(app.params),
                    );
                },
            )
            .expect("the editing prover assembles a proof");
        assert!(
            !verifies(app, &root, &mut rng),
            "a root whose application trace is unsatisfied must not verify"
        );
    });
}

/// A proof carries no header: the decider encodes the output header from
/// the data the `Pcd` carries and holds it to the one the proof's
/// `transcript` exported.
#[test]
fn data_other_than_the_exported_header_is_rejected() {
    support::with_app(|app| {
        let mut rng = StdRng::seed_from_u64(9463);
        let unit = app.bootstrap_pcd();
        let (honest, ()) = app
            .fuse(&mut rng, Seed::new(), Fp::from(7), unit.clone(), unit)
            .expect("honest seed");
        assert!(
            verifies(app, &honest, &mut rng),
            "the honest control verifies"
        );
        let (proof, data) = honest.into_parts();
        let relabelled = proof.carry::<Value>(data + Fp::ONE);
        assert!(
            !verifies(app, &relabelled, &mut rng),
            "a proof carried with other data must not verify"
        );
    });
}

/// A proof of the bootstrap step with a non-unit output header passes
/// `with_bootstrap`'s shape check, but no seed built on it verifies. A seed
/// reads the installed proof as a unit input, and the proof's `transcript`
/// exported another header, so the seed's fold rejects it whether or not
/// the proof itself verifies. The base-case pin is what rejects the proof
/// itself, which `forged_base_case_must_be_a_bootstrap_proof` checks.
#[test]
fn installed_non_unit_bootstrap_proof_is_rejected() {
    let bootstrap = InternalStepIndex::Bootstrap
        .circuit_index::<<C as crate::profile::ProfiledCycle>::Profile>()
        .expect("the bootstrap step is registered in every profile");
    let build = || {
        ApplicationBuilder::<C, R, HEADER_SIZE>::new()
            .register(Seed::new())
            .expect("register seed")
    };
    let app = build()
        .finalize(crate::pasta::baked())
        .expect("build application");
    let mut rng = StdRng::seed_from_u64(9464);
    let unit = app.bootstrap_pcd();
    let (forged, ()) = app
        .fuse_forging_dummy_inputs(
            &mut rng,
            Seed::new(),
            Fp::from(7),
            unit.clone(),
            unit,
            Some(bootstrap),
        )
        .expect("the forging prover assembles a proof");

    let installed = build()
        .with_bootstrap(forged.proof().clone())
        .expect("a proof of the bootstrap step with this shape is installed")
        .finalize(crate::pasta::baked())
        .expect("build application");
    let (seeded, ()) = installed
        .seed(&mut rng, Seed::new(), Fp::from(8))
        .expect("seed assembles a proof regardless of satisfiability");
    assert!(
        !verifies(&installed, &seeded, &mut rng),
        "a seed over an installed non-unit bootstrap proof must not verify"
    );
}

/// The rerandomization circuit holds its witnessed input suffix away from
/// `Dummy`, but that is its application claim, which the base case leaves
/// free. A rerandomizing prover that witnesses `Dummy` inputs is rejected
/// by the base-case pin instead.
#[test]
fn rerandomize_forging_dummy_inputs_is_rejected() {
    support::with_app(|app| {
        let mut rng = StdRng::seed_from_u64(9465);
        let unit = app.bootstrap_pcd();
        let (honest, ()) = app
            .fuse(&mut rng, Seed::new(), Fp::from(7), unit.clone(), unit)
            .expect("honest seed");
        let unit = app.bootstrap_pcd();
        let (forged, ()) = app
            .fuse_forging_dummy_inputs(
                &mut rng,
                crate::step::internal::rerandomize::Rerandomize::new(),
                (),
                honest.clone(),
                unit,
                None,
            )
            .expect("the forging prover assembles a proof");
        assert!(
            !verifies(app, &forged, &mut rng),
            "a rerandomization that takes the base case must not verify"
        );
        let (parent, ()) = app
            .fuse(&mut rng, Merge::new(), Fp::from(8), forged, honest)
            .expect("fuse assembles a parent regardless of satisfiability");
        assert!(
            !verifies(app, &parent, &mut rng),
            "the parent of such a rerandomization must not verify"
        );
    });
}

/// The base case pins the step's circuit id to the bootstrap step's. A unit
/// step that forges `Dummy` inputs already has the unit output header and
/// padding output slots, so under its own circuit id only the id pin can
/// reject it through a parent. Under the bootstrap step's id the same proof
/// is the bootstrap proof any prover can mint, and its parent verifies.
#[test]
fn forged_base_case_under_another_circuit_id_is_rejected() {
    let bootstrap = InternalStepIndex::Bootstrap
        .circuit_index::<<C as crate::profile::ProfiledCycle>::Profile>()
        .expect("the bootstrap step is registered in every profile");
    let app = ApplicationBuilder::<C, R, HEADER_SIZE>::new()
        .register(UnitStep)
        .expect("register unit step")
        .finalize(crate::pasta::baked())
        .expect("build unit application");
    let mut rng = StdRng::seed_from_u64(9466);
    let unit = app.bootstrap_pcd();

    for (case, circuit_id, accepted) in [
        ("bootstrap circuit id", Some(bootstrap), true),
        ("own circuit id", None, false),
    ] {
        let (forged, ()) = app
            .fuse_forging_dummy_inputs(
                &mut rng,
                UnitStep,
                (),
                unit.clone(),
                unit.clone(),
                circuit_id,
            )
            .expect("the forging prover assembles a proof");
        assert_eq!(
            verifies(&app, &forged, &mut rng),
            accepted,
            "{case}: the forged base case"
        );
        let (parent, ()) = app
            .fuse(&mut rng, UnitStep, (), forged, unit.clone())
            .expect("fuse assembles a parent regardless of satisfiability");
        assert_eq!(
            verifies(&app, &parent, &mut rng),
            accepted,
            "{case}: the parent of the forged base case"
        );
    }
}

/// The `s_prime` bridge carries the commitment of the step's own
/// application trace, so the trace is fixed before the $y$ its claim is
/// folded at. A prover that swaps in the same trace under another alpha
/// after $y$ is squeezed is rejected. The swapped trace satisfies the
/// step's circuit as the committed one does, which the same edit made
/// before the trace is committed shows, so only the nested `revdot_fold`
/// circuit's hold of the walked commitment to the bridge's copy can reject it.
#[test]
fn application_trace_swapped_after_y_is_rejected() {
    support::with_app(|app| {
        let mut rng = StdRng::seed_from_u64(9467);
        let unit = app.bootstrap_pcd();
        let (honest, ()) = app
            .fuse(
                &mut rng,
                Seed::new(),
                Fp::from(8),
                unit.clone(),
                unit.clone(),
            )
            .expect("honest seed");

        // The alpha of a trace sits at the `a` wire of its SYSTEM gate,
        // which no constraint reads.
        let delta = ragu_circuits::staging::stage_rx::<_, R>(Fp::from(5), 1, 1, &[])
            .expect("an alpha-only polynomial");
        let shift_alpha = |application: &mut crate::fuse::NativeApplication<C, R>| {
            application.rx.add_assign(&delta);
            application.commitment = ReferenceBackend::sparse_commit_to_affine(
                &application.rx,
                C::host_generators(app.params),
            );
        };

        let (control, ()) = app
            .fuse_editing_application(
                &mut rng,
                Seed::new(),
                Fp::from(7),
                unit.clone(),
                unit.clone(),
                shift_alpha,
            )
            .expect("the control assembles a proof");
        assert!(
            verifies(app, &control, &mut rng),
            "the same alpha committed before y verifies"
        );

        let (swapped, ()) = app
            .fuse_swapping_after_y(
                &mut rng,
                Seed::new(),
                Fp::from(7),
                unit.clone(),
                unit,
                |_, application| shift_alpha(application),
            )
            .expect("the swapping prover assembles a proof");
        assert!(
            !verifies(app, &swapped, &mut rng),
            "an application trace swapped in after y must not verify"
        );
        let (parent, ()) = app
            .fuse(&mut rng, Merge::new(), Fp::from(9), swapped, honest)
            .expect("fuse assembles a parent regardless of satisfiability");
        assert!(
            !verifies(app, &parent, &mut rng),
            "the parent of such a proof must not verify"
        );
    });
}

/// The `s_prime` bridge carries the native preamble's commitment too: the
/// stage is committed after $w$, but it is fixed before the $y$ the
/// children's claims are folded at over its wires. A prover that swaps in
/// the same stage under another alpha after $y$ is squeezed changes no
/// value a circuit reads, so only the nested `revdot_fold` circuit's hold of
/// the exported commitment to the bridge's copy can reject it.
#[test]
fn native_preamble_swapped_after_y_is_rejected() {
    support::with_app(|app| {
        let mut rng = StdRng::seed_from_u64(9468);
        let unit = app.bootstrap_pcd();
        let (honest, ()) = app
            .fuse(
                &mut rng,
                Seed::new(),
                Fp::from(8),
                unit.clone(),
                unit.clone(),
            )
            .expect("honest seed");
        assert!(
            verifies(app, &honest, &mut rng),
            "the honest control verifies"
        );

        // The alpha of a stage sits at the `a` wire of the SYSTEM gate,
        // outside the stage's values.
        let delta = ragu_circuits::staging::stage_rx::<_, R>(Fp::from(5), 1, 1, &[])
            .expect("an alpha-only polynomial");
        let (swapped, ()) = app
            .fuse_swapping_after_y(
                &mut rng,
                Seed::new(),
                Fp::from(7),
                unit.clone(),
                unit,
                |builder, _| builder.shift_native_preamble(&delta),
            )
            .expect("the swapping prover assembles a proof");
        assert!(
            !verifies(app, &swapped, &mut rng),
            "a native preamble swapped in after y must not verify"
        );
        let (parent, ()) = app
            .fuse(&mut rng, Merge::new(), Fp::from(9), swapped, honest)
            .expect("fuse assembles a parent regardless of satisfiability");
        assert!(
            !verifies(app, &parent, &mut rng),
            "the parent of such a proof must not verify"
        );
    });
}

/// The preamble's bridge-hash coordinates are fixed before y by
/// BridgeSPrime. The native collapse circuit must hold each coordinate to
/// the unified point used in the step's application claim. Change one
/// preamble coefficient in an otherwise honest trace: with the equality
/// removed, these stage wires are unused and the forged trace would satisfy
/// this circuit.
#[test]
fn preamble_bridge_hash_must_match_unified_bridge_hash() -> Result<()> {
    support::with_app(|app| {
        let mut rng = StdRng::seed_from_u64(9470);
        let unit = app.bootstrap_pcd();
        let (honest, ()) = app
            .fuse(&mut rng, Seed::new(), Fp::from(8), unit.clone(), unit)
            .expect("the honest seed assembles a proof");

        let mut constraints = TraceConstraints::new();
        let circuit = native::circuits::revdot_fold::Circuit::<
            C,
            R,
            HEADER_SIZE,
            native::RevdotParameters<crate::profile::Standard>,
        >::new(app.params);
        circuit.witness(&mut constraints, Empty)?;
        constraints.place();

        let proof = honest.proof();
        let mut trace = proof.native_collapse_rx[0].clone();
        trace.add_assign(&proof.native_points_binding_rx);
        trace.add_assign(&proof.native_preamble_rx);
        trace.add_assign(&proof.native_outer_error_rx);
        trace.add_assign(&proof.native_inner_error_rx);
        let coefficients: Vec<_> = trace.iter_coeffs().collect();
        assert!(constraints.hold(&coefficients), "honest collapse trace");

        let point_wires = physical_stage_wire_indices::<
            _,
            R,
            native::stages::preamble::Stage<C, R, HEADER_SIZE>,
        >(|stage| wires_of(&stage.bridge_hash_commitment))?;
        assert_eq!(point_wires.len(), 2);
        for (coordinate, wire) in point_wires.into_iter().enumerate() {
            let degree = stage_wire_degree::<R>(wire);
            assert_eq!(
                constraints
                    .linear
                    .iter()
                    .filter(|(_, equation)| equation.coefficient(degree) != Fp::ZERO)
                    .count(),
                1,
                "only the bridge-hash equality must constrain coordinate {coordinate}"
            );
            let mut forged = coefficients.clone();
            forged[degree] += Fp::ONE;
            assert!(
                !constraints.hold(&forged),
                "collapse must reject changed bridge-hash coordinate {coordinate}"
            );
        }
        Ok(())
    })
}

/// A step's input headers are its children's exported ones. A prover that
/// lies about a child's data runs its own circuit on the lie, so its own
/// application claim holds over the header its preamble witnesses, and the
/// child's `transcript` claim, which exported another header, rejects it. A
/// prover that also stages that claim's true target has a fold that agrees
/// with the child's committed traces. It is rejected by `transcript`'s
/// equality between the staged target and the one over the preamble's
/// copy, the one check then left.
#[test]
fn input_header_the_child_did_not_export_is_rejected() {
    support::with_app(|app| {
        let mut rng = StdRng::seed_from_u64(9469);
        let unit = app.bootstrap_pcd();
        let seed = |rng: &mut StdRng, value: u64| {
            app.fuse(
                rng,
                Seed::new(),
                Fp::from(value),
                unit.clone(),
                unit.clone(),
            )
            .expect("honest seed")
            .0
        };
        let (left, right) = (seed(&mut rng, 7), seed(&mut rng, 8));
        let (honest, ()) = app
            .fuse(
                &mut rng,
                Merge::new(),
                Fp::from(9),
                left.clone(),
                right.clone(),
            )
            .expect("honest merge");
        assert!(
            verifies(app, &honest, &mut rng),
            "the honest control verifies"
        );

        let exported = crate::internal::ky::output_header::<C, Value, HEADER_SIZE>(*left.data())
            .expect("the left child's exported header");
        let (proof, data) = left.into_parts();
        let lying = || proof.clone().carry::<Value>(data + Fp::ONE);

        let (lied, ()) = app
            .fuse(&mut rng, Merge::new(), Fp::from(9), lying(), right.clone())
            .expect("the lying prover assembles a proof");
        let (staged, ()) = app
            .fuse_staging_left_bridge(
                &mut rng,
                Merge::new(),
                Fp::from(9),
                lying(),
                right,
                exported,
            )
            .expect("the lying prover assembles a proof");
        for (case, forged) in [
            ("the preamble's bridge target", lied),
            ("the child's true bridge target", staged),
        ] {
            assert!(
                !verifies(app, &forged, &mut rng),
                "{case}: a step run on other data than its child's must not verify"
            );
            let (parent, ()) = app
                .fuse(&mut rng, Merge::new(), Fp::from(10), forged, honest.clone())
                .expect("fuse assembles a parent regardless of satisfiability");
            assert!(
                !verifies(app, &parent, &mut rng),
                "{case}: the parent of such a proof must not verify"
            );
        }
    });
}
