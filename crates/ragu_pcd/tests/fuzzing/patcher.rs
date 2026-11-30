#![cfg(feature = "unstable-fuzzing")]
//! Handing the internal recursion circuits, their honest witnesses and their
//! oracle specifications to a patcher harness (issue #793).
//!
//! The engine's under-constraint machinery (`ragu_testing::patcher`) runs
//! against any [`Circuit`] through its public API, but two things it needs
//! exist only here.
//!
//! The internal circuits' honest witnesses exist only mid-fuse — they depend
//! on every interstitial witness and on the shared instance. A finished
//! [`Proof`](crate::Proof) does not carry them, so there is no post-hoc seam
//! the way there is for proof corruption in [`corrupt`](crate::fuzzing::corrupt).
//!
//! And the *specification* the pinned-input oracle judges against — which
//! wires each circuit is responsible for — is knowledge of the circuits, not
//! of their constraint graphs. A graph cannot tell a received input from an
//! output that was left unconstrained: both are wires nothing derives, and
//! the second is exactly the bug the oracle hunts. So the declaration has to
//! come from the side that knows what each circuit promises.
//!
//! [`capture_internal_circuits`] is
//! that seam: it reproduces the fuse witness-generation (calling the same
//! private helpers `fuse` does) and, instead of tracing each internal
//! circuit into a proof, hands it, its honest witness and its
//! [`CircuitSpec`] to an [`InternalCircuitVisitor`]. A patcher harness
//! supplies a visitor that captures each circuit and hunts
//! under-constraints; this module itself depends on nothing in
//! `ragu_testing`, exactly like `fuzzing::corrupt`.
//!
//! # What a circuit is responsible for
//!
//! Every internal circuit is a [`MultiStage`] circuit over the shared
//! `unified` instance. Its outputs under the oracle are the wires its
//! constraints must determine once everything it merely *reads* is held
//! fixed:
//!
//! * the unified slots it covers — `provide`s, or `receive`s and checks —
//!   read off the `Coverage` it reports; and
//! * the stage values it checks against an in-circuit computation: the
//!   collapsed claims `collapse` folds to, the step's own output header
//!   and circuit id `collapse` pins in the base case, the $k(y)$ evaluations
//!   `hashes` recomputes, the `compute_v` bridge $k(y)$ evaluations
//!   `collapse` checks, the sponge state `hashes` saves. These are
//!   reserved stage wires, committed outside the circuit, and the circuit
//!   that checks them is the one that binds them.
//!
//! Everything else — the remaining instance wires and the remaining stage
//! wires — is an input the oracle pins. A covered slot a circuit reads
//! straight from a stage (the first-layer folding challenges are the resumed sponge
//! state) resolves to a stage wire and is demoted to an input by
//! [`CircuitSpec::resolve`]: the circuit derives nothing there, and the
//! binding lives with `hashes`, which checks that state.
//!
//! The nested (scalar-field) endoscaling step circuits follow the same
//! pattern — each checks one interstitial of the points stage against its
//! Horner accumulation — and are handed to
//! [`InternalCircuitVisitor::visit_nested`], as are the nested instance
//! circuits: `collapse`, which pins the exported slots to stage wires,
//! holds the walked points to their bridge-stage copies, forces the
//! `outer_error` stage's collapsed values and, outside the base case, the
//! instance's $c_n$; and `compute_v`, which derives $v_n$.
//!
//! Like the rest of the fuzzing surface it is gated behind `unstable-fuzzing`
//! — by the inner attribute at the top of this file, so the pipeline modules
//! carry none — and is **not** part of the stable API. The source lives in
//! `tests/fuzzing/` with the rest of that surface, but the module is mounted
//! under `fuse` (see `fuse/mod.rs`) because it calls the pipeline's
//! `pub(super)` steps; harnesses reach it through
//! [`fuzzing::patcher`](crate::fuzzing::patcher). It deliberately mirrors
//! [`fuse`](Application::fuse) rather than hooking into it, so the production
//! proving path is untouched; a change to `fuse` that this mirror does not
//! track will surface as a failing patcher test.

use alloc::{format, string::String, vec::Vec};

use ragu_circuits::{
    Circuit,
    polynomials::Rank,
    staging::{MultiStage, Stage, StageExt, stage_wire_indices, wires_of},
};
use ragu_core::{
    Cycle, Result,
    drivers::emulator::Emulator,
    maybe::{Always, Maybe, MaybeKind},
};
use ragu_primitives::{GadgetExt, Point, Uendo, extract_endoscalar, vec::Len};
use rand::CryptoRng;
use udon::field::Field;

use super::claims::{NativeFuseProofSource, NestedFuseProofSource};
use crate::{
    Application, Pcd, RAGU_TAG,
    internal::{
        native::{self, online, stages::points as native_points, total_circuit_counts},
        nested::{self, EndoscalingStep, EndoscalingStepWitness, NumStepCircuits, PointsStage},
        transcript::Transcript,
    },
    profile::{Profile, ProfiledCycle},
    proof::ProofBuilder,
    step::Step,
};

/// A wire an internal circuit is responsible for, named the way a capture
/// exposes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputRef {
    /// The `n`-th wire of the circuit's public instance, in $k(Y)$ order.
    Instance(usize),
    /// The `n`-th physical stage wire in `(a, b, c, d)` order across the chain.
    Stage(usize),
}

/// What a patcher harness must know about an internal circuit beyond its
/// [`Circuit`] impl: which wires its constraints are responsible for
/// determining.
#[derive(Clone, Debug)]
pub struct CircuitSpec {
    /// The circuit's name, for diagnostics (the endoscaling steps are
    /// numbered).
    pub name: String,
    /// The wires it is responsible for: its outputs under the pinned-input
    /// oracle (see the `fuse::patcher` module docs).
    pub outputs: Vec<OutputRef>,
}

/// A [`CircuitSpec`] resolved against one capture's wires.
#[derive(Clone, Debug)]
pub struct Resolution {
    /// Every instance and stage wire that is not an output — what the oracle
    /// pins.
    pub inputs: Vec<usize>,
    /// The declared outputs — what the oracle watches.
    pub outputs: Vec<usize>,
    /// Declared instance outputs that resolved to reserved stage wires and
    /// were therefore counted among the inputs instead.
    pub demoted: Vec<usize>,
}

impl CircuitSpec {
    /// Resolves the declared outputs against a capture's instance wires (in
    /// $k(Y)$ order) and reserved stage wires (in reservation order).
    ///
    /// A declared instance output that is itself a reserved stage wire is
    /// demoted to an input: the circuit reads it from a stage rather than
    /// deriving it, so its binding is another circuit's responsibility.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidWitness`](ragu_core::Error::InvalidWitness) if a
    /// declared position lies beyond the capture's instance or stage wires.
    pub fn resolve(&self, instance: &[usize], stage_wires: &[usize]) -> Result<Resolution> {
        let n = instance
            .iter()
            .chain(stage_wires)
            .copied()
            .max()
            .map_or(0, |w| w + 1);
        let mut is_stage = alloc::vec![false; n];
        for &w in stage_wires {
            is_stage[w] = true;
        }

        let mut is_output = alloc::vec![false; n];
        let mut outputs = Vec::new();
        let mut demoted = Vec::new();
        for output in &self.outputs {
            let wire = match *output {
                OutputRef::Instance(i) => *instance.get(i).ok_or_else(|| {
                    ragu_core::Error::InvalidWitness(
                        format!(
                            "{}: declared instance output {i} is beyond the {}-wire instance",
                            self.name,
                            instance.len()
                        )
                        .into(),
                    )
                })?,
                OutputRef::Stage(i) => *stage_wires.get(i).ok_or_else(|| {
                    ragu_core::Error::InvalidWitness(
                        format!(
                            "{}: declared stage output {i} is beyond the {} reserved wires",
                            self.name,
                            stage_wires.len()
                        )
                        .into(),
                    )
                })?,
            };
            if matches!(output, OutputRef::Instance(_)) && is_stage[wire] {
                if !demoted.contains(&wire) {
                    demoted.push(wire);
                }
            } else if !is_output[wire] {
                is_output[wire] = true;
                outputs.push(wire);
            }
        }

        let mut seen = alloc::vec![false; n];
        let inputs = instance
            .iter()
            .chain(stage_wires)
            .copied()
            .filter(|&w| !is_output[w] && !core::mem::replace(&mut seen[w], true))
            .collect();

        Ok(Resolution {
            inputs,
            outputs,
            demoted,
        })
    }
}

/// Receives each native internal recursion circuit, its specification and
/// its honest witness during
/// [`capture_internal_circuits`].
///
/// `make_witness` builds the circuit's honest witness on demand; it is a
/// builder rather than a value so the visitor can run the circuit through
/// more than one driver (e.g. capture *and* an independent playback), which
/// consuming a single witness would not allow.
pub trait InternalCircuitVisitor<C: Cycle> {
    /// Visit the native (circuit-field) `circuit`, described by `spec`,
    /// whose honest witness is `make_witness()` and whose reserved stage
    /// wires honestly hold `stage_values` (four per reserved gate, in
    /// reservation order — see `capture_with_stage_rows` in
    /// `ragu_testing::patcher`).
    ///
    /// # Errors
    ///
    /// Propagates any error the visitor raises, or from `make_witness`.
    fn visit<'w, Cir: Circuit<C::CircuitField>>(
        &mut self,
        spec: &CircuitSpec,
        circuit: &Cir,
        stage_values: &[[C::CircuitField; 4]],
        make_witness: impl Fn() -> Result<Cir::Witness<'w>>,
    ) -> Result<()>;

    /// Visit a nested (scalar-field) `circuit` — an endoscaling step or one
    /// of the instance circuits — described by `spec`, with its honest
    /// witness and stage values as for [`visit`](Self::visit). Skipped by
    /// default.
    ///
    /// # Errors
    ///
    /// Propagates any error the visitor raises, or from `make_witness`.
    fn visit_nested<'w, Cir: Circuit<C::ScalarField>>(
        &mut self,
        spec: &CircuitSpec,
        circuit: &Cir,
        stage_values: &[[C::ScalarField; 4]],
        make_witness: impl Fn() -> Result<Cir::Witness<'w>>,
    ) -> Result<()> {
        let _ = (spec, circuit, stage_values, make_witness);
        Ok(())
    }
}

/// The honest gate assignments of a stage, in trace order.
fn stage_values<'source, F: Field, R: Rank, S: Stage<F, R> + Default>(
    witness: S::Witness<'source>,
) -> Result<Vec<[F; 4]>> {
    S::default().stage_rows(witness)
}

/// The unified slots a circuit covers, as instance positions, read off the
/// `Coverage` the circuit reports after one execution of its witness on a
/// wireless emulator; `coverage` turns that report into positions (see
/// [`covered_positions`]).
fn covered_outputs<'w, F: Field, Cir: Circuit<F>>(
    circuit: &Cir,
    witness: Cir::Witness<'w>,
    coverage: impl FnOnce(Cir::Aux<'w>) -> Vec<usize>,
) -> Result<Vec<usize>> {
    let aux = circuit
        .witness(&mut Emulator::execute(), Always::maybe_just(|| witness))?
        .into_aux();
    Ok(coverage(aux.take()))
}

/// The positions, in a unified output's $k(Y)$ order, of every wire of the
/// slots `slots` reports covered, less the `absorbed` slots.
///
/// A covered slot is one the circuit derives (`Slot::provide`) or receives
/// and checks (`Slot::receive`), so every wire it writes is an output under
/// the pinned-input oracle: an element one wire, a point both coordinates.
/// The exception is a received commitment the circuit only absorbs into its
/// transcript. Nothing determines that point from the circuit's other wires,
/// so it is an input, and the caller names it in `absorbed`; naming a slot
/// the circuit does not cover, or one that is not a slot, is a stale list
/// and panics.
///
/// Both unified instances report their slots through this, so a circuit that
/// receives a point slot and pins it to a stage is declared without a
/// hand-written list, and one that only absorbs a point fails the harness's
/// forcing check loudly until it is named here.
fn covered_positions(
    slots: impl FnOnce(&mut dyn FnMut(&'static str, bool, usize)),
    absorbed: &[&str],
) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut position = 0;
    let mut seen = alloc::vec![false; absorbed.len()];
    slots(&mut |name, covered, wires| {
        if let Some(i) = absorbed.iter().position(|&a| a == name) {
            assert!(
                covered,
                "absorbed slot `{name}` is not covered by this circuit"
            );
            seen[i] = true;
        } else if covered {
            positions.extend(position..position + wires);
        }
        position += wires;
    });
    for (name, seen) in absorbed.iter().zip(seen) {
        assert!(seen, "no unified slot named `{name}`");
    }
    positions
}

/// Runs the fuse witness-generation for `step` over `left` and `right` and
/// hands each native internal recursion circuit, its [`CircuitSpec`] and its
/// honest witness to `visitor`, in place of tracing them into a proof.
///
/// This mirrors [`fuse`](Application::fuse) up to the internal-circuit step;
/// the challenges, interstitial witnesses, and shared instance are computed
/// exactly as the prover computes them. The `unified` instance is rebuilt
/// fresh for each circuit from the finished builder (its coverage
/// bookkeeping does not affect the emitted constraints), so no proof is
/// produced and the children's proofs are not consumed for one. That fresh
/// coverage is also what makes each circuit's reported `Coverage` *its own*
/// contribution, which the spec reads as the unified slots it is responsible
/// for.
///
/// # Errors
///
/// Propagates any error from witness generation, from laying out a stage, or
/// from the visitor.
pub fn capture_internal_circuits<'source, C, R, const HEADER_SIZE: usize, B, RNG, S, V>(
    app: &Application<'_, C, R, HEADER_SIZE, B>,
    rng: &mut RNG,
    step: S,
    witness: S::Witness<'source>,
    left: Pcd<C, R, S::Left>,
    right: Pcd<C, R, S::Right>,
    visitor: &mut V,
) -> Result<()>
where
    C: ProfiledCycle,
    R: Rank,
    B: crate::SelectableBackend,
    RNG: CryptoRng,
    S: Step<C>,
    V: InternalCircuitVisitor<C>,
{
    app.capture_internal_circuits_at(rng, step, witness, left, right, false, visitor)
}

/// [`capture_internal_circuits`] at the base case — the internal bootstrap
/// fuse [`ApplicationBuilder::finalize`](crate::ApplicationBuilder::finalize)
/// performs over two synthesized dummy children.
///
/// `collapse` deliberately leaves the final claim `c` unconstrained
/// there (the prover may witness any `c` to start the recursion), so its
/// spec drops `c` at this point; its checks on the children's $k(y)$ values
/// stay.
///
/// # Errors
///
/// As [`capture_internal_circuits`].
pub fn capture_internal_circuits_bootstrap<C, R, const HEADER_SIZE: usize, B, RNG, V>(
    app: &Application<'_, C, R, HEADER_SIZE, B>,
    rng: &mut RNG,
    visitor: &mut V,
) -> Result<()>
where
    C: ProfiledCycle,
    R: Rank,
    B: crate::SelectableBackend,
    RNG: CryptoRng,
    V: InternalCircuitVisitor<C>,
{
    app.capture_internal_circuits_at(
        rng,
        crate::step::internal::bootstrap::Bootstrap::new(),
        (),
        app.dummy_pcd(),
        app.dummy_pcd(),
        true,
        visitor,
    )
}

impl<C: ProfiledCycle, R: Rank, const HEADER_SIZE: usize, B: crate::SelectableBackend>
    Application<'_, C, R, HEADER_SIZE, B>
{
    #[allow(clippy::too_many_arguments)]
    fn capture_internal_circuits_at<'source, RNG, S, V>(
        &self,
        rng: &mut RNG,
        step: S,
        witness: S::Witness<'source>,
        left: Pcd<C, R, S::Left>,
        right: Pcd<C, R, S::Right>,
        base_case: bool,
        visitor: &mut V,
    ) -> Result<()>
    where
        RNG: CryptoRng,
        S: Step<C>,
        V: InternalCircuitVisitor<C>,
    {
        let mut builder = ProofBuilder::new(
            self.params,
            self.host(),
            self.nested(),
            C::ScalarField::random(|bytes| rng.fill_bytes(bytes)),
        );
        // The step's own randomizers, as `fuse` draws them.
        let randomizers = self.sample_randomizers(rng);

        let (left, left_data) = left.into_parts();
        let (right, right_data) = right.into_parts();
        let (prepared, application_stage) = self.begin_application_proof(
            rng,
            &step,
            &witness,
            (&left, &left_data),
            (&right, &right_data),
            &mut builder,
        )?;

        let mut dr = Emulator::execute();
        let mut transcript = Transcript::new(&mut dr, C::circuit_poseidon(self.params), RAGU_TAG)?;

        // Each field's input stage holds the other field's commitments fixed
        // before w, so both batches supply theirs before either commits.
        self.begin_native_online([&left, &right], None, &mut builder)?;
        self.begin_nested_online([&left, &right], None, &mut builder)?;
        self.commit_native_online_inputs(rng, &mut builder)?;
        self.commit_nested_online_inputs(rng, &mut builder)?;
        let nested_preamble =
            self.compute_preamble(rng, &left, &right, &application_stage, &mut builder)?;
        let bridge_preamble_commitment =
            Point::constant(&mut dr, builder.bridge_preamble_commitment())?;
        bridge_preamble_commitment.write(&mut dr, &mut transcript)?;
        let w = transcript.challenge(&mut dr)?;
        let (_application_data, _application_aux, application) = self.compute_application_proof(
            rng,
            step,
            witness,
            (&left, left_data),
            (&right, right_data),
            *w.value().take(),
            prepared,
            application_stage,
            &mut builder,
        )?;
        let preamble_witness = self.compute_native_preamble(rng, &left, &right, &mut builder)?;
        let native_registry = self.native_registry.at(*w.value().take());
        let nested_registry = self
            .nested_registry
            .at(nested::challenge::<C>(*w.value().take())?);

        use crate::profile::online::{Phase, PreparationChallenges, circuit::Challenges};
        let mut preparation = PreparationChallenges {
            w: Some(*w.value().take()),
            y: None,
            x: None,
        };
        self.prepare_native_online(Phase::BeforeY, preparation, None, &mut builder)?;
        self.prepare_nested_online(Phase::BeforeY, preparation, None, &mut builder)?;
        let (native_s_prime, nested_s_prime) = self.compute_s_prime(
            rng,
            &native_registry,
            &nested_registry,
            &left,
            &right,
            &application,
            &randomizers,
            &mut builder,
        )?;
        let bridge_s_prime_commitment =
            Point::constant(&mut dr, builder.bridge_s_prime_commitment())?;
        bridge_s_prime_commitment.write(&mut dr, &mut transcript)?;
        let digest = ragu_primitives::Element::constant(&mut dr, builder.points_digest(0));
        native::digest::absorb::<_, _, C::Profile>(&mut dr, &mut transcript, &digest)?;
        let y = transcript.challenge(&mut dr)?;
        let z = transcript.challenge(&mut dr)?;

        let native_source = NativeFuseProofSource {
            left: &left,
            right: &right,
            application: &application,
            randomizer: &randomizers.native,
        };
        let nested_source = NestedFuseProofSource {
            left: &left,
            right: &right,
        };

        let (
            native_inner_error_witness,
            native_claims,
            registry_wy,
            nested_inner_error_witness,
            nested_claims,
            nested_registry_wy,
        ) = self.inner_error_terms(
            rng,
            &native_registry,
            &nested_registry,
            &y,
            &z,
            &native_source,
            &nested_source,
            &randomizers,
            &mut builder,
        )?;
        let bridge_inner_error_commitment =
            Point::constant(&mut dr, builder.bridge_inner_error_commitment())?;
        bridge_inner_error_commitment.write(&mut dr, &mut transcript)?;

        let mu = transcript.challenge(&mut dr)?;

        let (
            native_outer_error_witness,
            native_a,
            native_b,
            nested_outer_error_witness,
            nested_a,
            nested_b,
        ) = self.outer_error_terms(
            rng,
            &preamble_witness,
            &native_inner_error_witness,
            native_claims,
            &nested_inner_error_witness,
            nested_claims,
            &nested_source,
            &nested_preamble,
            &w,
            &y,
            &mu,
            &mut builder,
        )?;
        let bridge_outer_error_commitment =
            Point::constant(&mut dr, builder.bridge_outer_error_commitment())?;
        bridge_outer_error_commitment.write(&mut dr, &mut transcript)?;
        let mu_prime = transcript.challenge(&mut dr)?;

        preparation.y = Some(*y.value().take());
        self.prepare_native_online(Phase::BeforeX, preparation, None, &mut builder)?;
        self.prepare_nested_online(Phase::BeforeX, preparation, None, &mut builder)?;
        self.compute_ab(
            rng,
            native_a,
            native_b,
            nested_a,
            nested_b,
            &nested_registry_wy,
            &native_source,
            &mu_prime,
            &mut builder,
        )?;
        let bridge_ab_commitment = Point::constant(&mut dr, builder.bridge_ab_commitment()?)?;
        bridge_ab_commitment.write(&mut dr, &mut transcript)?;
        let digest = ragu_primitives::Element::constant(&mut dr, builder.points_digest(1));
        native::digest::absorb::<_, _, C::Profile>(&mut dr, &mut transcript, &digest)?;
        let x = transcript.challenge(&mut dr)?;

        preparation.x = Some(*x.value().take());
        self.prepare_native_online(Phase::BeforeAlpha, preparation, None, &mut builder)?;
        self.prepare_nested_online(Phase::BeforeAlpha, preparation, None, &mut builder)?;
        self.commit_native_online_query(preparation, rng, &mut builder)?;
        self.commit_nested_online_query(preparation, rng, &mut builder)?;
        let (query_witness, nested_query) = self.compute_query(
            rng,
            &w,
            &x,
            &y,
            &z,
            &registry_wy,
            &nested_registry_wy,
            &left,
            &right,
            &application,
            &randomizers,
            &mut builder,
        )?;
        let bridge_query_commitment = Point::constant(&mut dr, builder.bridge_query_commitment())?;
        bridge_query_commitment.write(&mut dr, &mut transcript)?;
        let alpha = transcript.challenge(&mut dr)?;

        let (native_f, nested_f) = self.compute_f(
            rng,
            &w,
            &y,
            &z,
            &x,
            &alpha,
            &native_s_prime,
            &registry_wy,
            &nested_s_prime,
            &nested_registry_wy,
            &mut builder,
            &left,
            &right,
            &application,
            &randomizers,
        )?;
        let bridge_f_commitment = Point::constant(&mut dr, builder.bridge_f_commitment())?;
        bridge_f_commitment.write(&mut dr, &mut transcript)?;
        let digest = ragu_primitives::Element::constant(&mut dr, builder.points_digest(2));
        native::digest::absorb::<_, _, C::Profile>(&mut dr, &mut transcript, &digest)?;
        let u = transcript.challenge(&mut dr)?;

        self.commit_native_online_eval(*u.value().take(), rng, &mut builder)?;
        self.commit_nested_online_eval(*u.value().take(), rng, &mut builder)?;
        let bound_challenges =
            [&w, &y, &z, &mu, &mu_prime, &x, &alpha, &u].map(|challenge| *challenge.value().take());
        let (eval_witness, nested_eval, nested_challenges_witness) = self.compute_eval(
            &bound_challenges,
            &left,
            &right,
            &application,
            &native_s_prime,
            &registry_wy,
            &nested_s_prime,
            &nested_registry_wy,
            &randomizers,
            &builder,
        )?;
        if !C::Profile::MERGE_NATIVE_HASHES_COLLAPSE {
            builder.set_nested_challenges_binding(eval_witness.partials.binding);
        }

        // Mirrors `fuse`: `pre_beta` is ground rather than squeezed once, so
        // each attempt redraws the eval stages' alphas and re-derives it from a
        // fresh transcript clone until it lands in endoscalar range.
        let (pre_beta, beta_endo, (eval_rx, bridge_eval_rx, bridge_eval_commitment)) =
            Uendo::sample(|| {
                let (eval_rx, bridge_eval_rx, bridge_eval_commitment) = self
                    .sample_eval_commitment(
                        rng,
                        &eval_witness,
                        &nested_eval,
                        ragu_primitives::vec::FixedVec::from_fn(|_| {
                            builder.native_online_stage_commitment(2)
                        }),
                    )?;

                let mut transcript = transcript.clone();
                let bridge_eval_commitment_point =
                    Point::constant(&mut dr, bridge_eval_commitment)?;
                bridge_eval_commitment_point.write(&mut dr, &mut transcript)?;
                let pre_beta = transcript.challenge(&mut dr)?;

                Ok((
                    *pre_beta.value().take(),
                    (eval_rx, bridge_eval_rx, bridge_eval_commitment),
                ))
            })?;
        builder.set_native_eval_rx(eval_rx);
        builder.set_bridge_eval_rx(bridge_eval_rx, bridge_eval_commitment);

        let nested_challenges =
            self.commit_nested_challenges(nested_challenges_witness, pre_beta, &mut builder)?;

        if C::Profile::MERGE_NATIVE_HASHES_COLLAPSE {
            builder.set_nested_challenges_binding(builder.nested_challenges_commitment());
        }

        let (points_witness, native_points, native_walk) = self.compute_p(
            rng,
            beta_endo,
            &left,
            &right,
            &application,
            &native_s_prime,
            &registry_wy,
            &native_f,
            &nested_s_prime,
            &nested_registry_wy,
            &nested_f,
            &randomizers,
            &mut builder,
        )?;

        builder.set_w(*w.value().take());
        builder.set_y(*y.value().take());
        builder.set_z(*z.value().take());
        builder.set_mu(*mu.value().take());
        builder.set_mu_prime(*mu_prime.value().take());
        builder.set_x(*x.value().take());
        builder.set_alpha(*alpha.value().take());
        builder.set_u(*u.value().take());
        builder.set_pre_beta(pre_beta);

        // Compute-v consumes the same helper sums as the real prover. Keep
        // the committed stages in state for capture; no extension rx needs
        // to be assembled for this visitor-only execution.
        let challenges = Challenges {
            w: builder.w(),
            y: builder.y(),
            x: builder.x(),
            alpha: builder.alpha(),
            u: builder.u(),
            beta: builder.pre_beta(),
        };
        let native_online_fold = builder.native_online_mut().trace_fold(challenges)?;
        let challenges = Challenges {
            w: nested::challenge::<C>(builder.w())?,
            y: nested::challenge::<C>(builder.y())?,
            x: nested::challenge::<C>(builder.x())?,
            alpha: nested::challenge::<C>(builder.alpha())?,
            u: nested::challenge::<C>(builder.u())?,
            beta: nested::challenge::<C>(builder.pre_beta())?,
        };
        let nested_online_fold = builder.nested_online_mut().trace_fold(challenges)?;

        // Rebuild the shared instance from the finished builder for each
        // circuit. Threading the accumulated coverage (as the prover does) is
        // unnecessary here: coverage is prover bookkeeping and does not affect
        // the constraints a circuit emits, so a fresh instance yields the same
        // capture — and reports each circuit's own coverage.
        let make_unified =
            |builder: &ProofBuilder<'_, C, R, B>| -> Result<native::unified::Instance<C>> {
                Ok(native::unified::Instance {
                    bridge_preamble_commitment: builder.bridge_preamble_commitment(),
                    bridge_hash_commitment: builder.bridge_hash_commitment(),
                    w: builder.w(),
                    bridge_s_prime_commitment: builder.bridge_s_prime_commitment(),
                    y: builder.y(),
                    z: builder.z(),
                    bridge_inner_error_commitment: builder.bridge_inner_error_commitment(),
                    mu: builder.mu(),
                    bridge_outer_error_commitment: builder.bridge_outer_error_commitment(),
                    mu_prime: builder.mu_prime(),
                    c: builder.native_c(),
                    bridge_ab_commitment: builder.bridge_ab_commitment()?,
                    x: builder.x(),
                    bridge_query_commitment: builder.bridge_query_commitment(),
                    alpha: builder.alpha(),
                    bridge_f_commitment: builder.bridge_f_commitment(),
                    u: builder.u(),
                    bridge_eval_commitment: builder.bridge_eval_commitment(),
                    pre_beta: builder.pre_beta(),
                    v: builder.v(),
                    nested_challenges_binding: builder.nested_challenges_binding(),
                    nested_p_commitment: builder.nested_p_commitment(),
                    nested_a_commitment: builder.nested_a_commitment(),
                    nested_b_commitment: builder.nested_b_commitment(),
                    nested_registry_xy_commitment: builder.nested_registry_xy_commitment(),
                    points_digest_y: builder.points_digest(0),
                    points_digest_x: builder.points_digest(1),
                    points_digest_u: builder.points_digest(2),
                    coverage: Default::default(),
                })
            };
        // The hash circuits receive the bridge commitments only to absorb
        // them, so those are inputs; every other covered slot is an output.
        let coverage = |absorbed: &'static [&'static str]| {
            move |unified: native::unified::Instance<C>| -> Vec<usize> {
                covered_positions(|f| unified.coverage.for_each_slot(f), absorbed)
            }
        };

        type OuterError<C, R, P, const HEADER_SIZE: usize> =
            native::stages::outer_error::Stage<C, R, HEADER_SIZE, native::RevdotParameters<P>>;

        // The honest stage values, per stage, for the overlay: each circuit's
        // chain is the concatenation in `add_stage` order (a skipped stage is
        // reserved all the same, so it is included). The binding stage roots
        // every chain.
        let binding_values =
            stage_values::<_, R, native_points::BindingStage<C::NestedCurve, C::Profile>>(
                &native_points.binding,
            )?;
        let preamble_values = [
            binding_values.as_slice(),
            &stage_values::<_, R, native::stages::preamble::Stage<C, R, HEADER_SIZE>>(
                &preamble_witness,
            )?,
        ]
        .concat();
        let outer_error_values = stage_values::<_, R, OuterError<C, R, C::Profile, HEADER_SIZE>>(
            &native_outer_error_witness,
        )?;
        let inner_error_values = stage_values::<
            _,
            R,
            native::stages::inner_error::Stage<
                C,
                R,
                HEADER_SIZE,
                native::RevdotParameters<C::Profile>,
            >,
        >(&native_inner_error_witness)?;
        let query_values =
            stage_values::<_, R, native::stages::query::Stage<C, R, HEADER_SIZE>>(&query_witness)?;
        let eval_values =
            stage_values::<_, R, native::stages::eval::Stage<C, R, HEADER_SIZE>>(&eval_witness)?;
        let chain = |stages: &[&[[C::CircuitField; 4]]]| stages.concat();
        let preamble_outer_error = chain(&[&preamble_values, &outer_error_values]);

        // Replay the transcript and check the child instance evaluations.
        let hashes = native::circuits::hashes::Circuit::<
            C,
            R,
            HEADER_SIZE,
            native::RevdotParameters<C::Profile>,
        >::new(
            self.params,
            total_circuit_counts::<C::Profile>(self.num_application_steps).1,
        );
        let hashes_witness = || {
            Ok(native::circuits::hashes::Witness {
                unified: make_unified(&builder)?,
                preamble_witness: &preamble_witness,
                outer_error_witness: &native_outer_error_witness,
            })
        };
        let absorbed = &[
            "bridge_preamble_commitment",
            // Exposed, not computed: the parent binds it to the
            // bridge-hash stage it folds.
            "bridge_hash_commitment",
            "bridge_s_prime_commitment",
            "bridge_inner_error_commitment",
            "bridge_outer_error_commitment",
            "bridge_ab_commitment",
            "bridge_query_commitment",
            "bridge_f_commitment",
            "bridge_eval_commitment",
        ];
        let hashes_stage_outputs =
            stage_wire_indices::<_, R, OuterError<C, R, C::Profile, HEADER_SIZE>>(|stage| {
                let mut wires = Vec::new();
                for child in [&stage.left, &stage.right] {
                    wires.extend(wires_of(&child.unified)?);
                    wires.extend(wires_of(&child.unified_bridge)?);
                }
                Ok(wires)
            })?
            .into_iter()
            .map(OutputRef::Stage)
            .collect::<Vec<_>>();
        // collapse checks both fold layers and the children's compute_v
        // bridge k(y) values, computing the step's own application k(y)
        // itself. Only the final c comparison is waived at bootstrap, where
        // it instead pins the step's own output header and circuit id to the
        // bootstrap step's.
        let collapse = native::circuits::collapse::Circuit::<
            C,
            R,
            HEADER_SIZE,
            native::RevdotParameters<C::Profile>,
        >::new(self.params);
        let collapse_witness = || {
            Ok(native::circuits::collapse::Witness {
                binding: &native_points.binding,
                preamble_witness: &preamble_witness,
                unified: make_unified(&builder)?,
                outer_error_witness: &native_outer_error_witness,
                inner_error_witness: &native_inner_error_witness,
            })
        };
        // At the base case the covered slot, c, is left free by design; the
        // base-case pin forces the own output header, circuit id and output
        // openings instead.
        let collapse_covered = if base_case || C::Profile::MERGE_NATIVE_HASHES_COLLAPSE {
            Vec::new()
        } else {
            covered_outputs(&collapse, collapse_witness()?, coverage(&[]))?
        };
        let collapse_pinned = if base_case {
            stage_wire_indices::<_, R, native::stages::preamble::Stage<C, R, HEADER_SIZE>>(
                |stage| {
                    let mut wires = wires_of(&stage.own.output_header)?;
                    wires.extend(wires_of(&stage.own.circuit_id)?);
                    for slot in online::OUTPUT_SLOTS {
                        wires.extend(wires_of(&stage.own.online[slot])?);
                    }
                    Ok(wires)
                },
            )?
        } else {
            Vec::new()
        };
        let collapse_spec = CircuitSpec {
            name: "collapse".into(),
            outputs: collapse_covered
                .into_iter()
                .map(OutputRef::Instance)
                .chain(
                    stage_wire_indices::<_, R, OuterError<C, R, C::Profile, HEADER_SIZE>>(
                        |stage| {
                            Ok(stage
                                .collapsed
                                .iter()
                                .chain([
                                    &stage.left.compute_v_bridge,
                                    &stage.right.compute_v_bridge,
                                ])
                                .map(|e| *e.wire())
                                .collect())
                        },
                    )?
                    .into_iter()
                    .chain(collapse_pinned)
                    .map(OutputRef::Stage),
                )
                .chain(
                    // The children's bindings, which collapse pins; not the
                    // other points the stage holds in a profile that keeps
                    // the points preamble there.
                    stage_wire_indices::<
                        _,
                        R,
                        native_points::BindingStage<C::NestedCurve, C::Profile>,
                    >(|stage| {
                        let mut wires = wires_of(&stage.online_input)?;
                        wires.extend(wires_of(&stage.left)?);
                        wires.extend(wires_of(&stage.right)?);
                        Ok(wires)
                    })?
                    .into_iter()
                    .map(OutputRef::Stage),
                )
                .collect(),
        };
        let collapse_chain = chain(&[&preamble_values, &outer_error_values, &inner_error_values]);
        if C::Profile::MERGE_NATIVE_HASHES_COLLAPSE {
            let merged = native::circuits::collapse::WithHashes::<
                C,
                R,
                HEADER_SIZE,
                native::RevdotParameters<C::Profile>,
            >::new(
                self.params,
                total_circuit_counts::<C::Profile>(self.num_application_steps).1,
            );
            let absorbed = if base_case {
                // The bootstrap's collapse leaves c free.
                const BOOTSTRAP_INPUTS: &[&str] = &[
                    "bridge_preamble_commitment",
                    "bridge_hash_commitment",
                    "bridge_s_prime_commitment",
                    "bridge_inner_error_commitment",
                    "bridge_outer_error_commitment",
                    "bridge_ab_commitment",
                    "bridge_query_commitment",
                    "bridge_f_commitment",
                    "bridge_eval_commitment",
                    "c",
                ];
                BOOTSTRAP_INPUTS
            } else {
                absorbed.as_slice()
            };
            let covered = covered_outputs(&merged, collapse_witness()?, coverage(absorbed))?;
            let outputs = covered
                .into_iter()
                .map(OutputRef::Instance)
                .chain(hashes_stage_outputs)
                .chain(
                    collapse_spec
                        .outputs
                        .into_iter()
                        .filter(|output| matches!(output, OutputRef::Stage(_))),
                )
                .collect();
            visitor.visit(
                &CircuitSpec {
                    name: "hashes".into(),
                    outputs,
                },
                &merged,
                &collapse_chain,
                collapse_witness,
            )?;
        } else {
            let outputs = covered_outputs(&hashes, hashes_witness()?, coverage(absorbed))?
                .into_iter()
                .map(OutputRef::Instance)
                .chain(hashes_stage_outputs)
                .collect();
            visitor.visit(
                &CircuitSpec {
                    name: "hashes".into(),
                    outputs,
                },
                &hashes,
                &preamble_outer_error,
                hashes_witness,
            )?;
            visitor.visit(&collapse_spec, &collapse, &collapse_chain, collapse_witness)?;
        }

        type Eval<C, R, const HEADER_SIZE: usize> = native::stages::eval::Stage<C, R, HEADER_SIZE>;
        // compute_v derives v and, when the profile combines them, checks
        // the first group's partial in the eval stage.
        let compute_v = native::circuits::compute_v::Circuit::<C, R, HEADER_SIZE>::new(self.params);
        let compute_v_witness = || {
            Ok(native::circuits::compute_v::Witness {
                online_fold: native_online_fold.clone(),
                binding: &native_points.binding,
                unified: make_unified(&builder)?,
                preamble_witness: &preamble_witness,
                query_witness: &query_witness,
                eval_witness: &eval_witness,
            })
        };
        let mut compute_v_outputs: Vec<_> =
            covered_outputs(&compute_v, compute_v_witness()?, coverage(&[]))?
                .into_iter()
                .map(OutputRef::Instance)
                .collect();
        if C::Profile::NATIVE_COMPUTE_V_CHALLENGES != 0 {
            compute_v_outputs.extend(
                stage_wire_indices::<_, R, Eval<C, R, HEADER_SIZE>>(|stage| {
                    wires_of(&stage.partials[0])
                })?
                .into_iter()
                .map(OutputRef::Stage),
            );
        }
        let compute_v_spec = CircuitSpec {
            name: "compute_v".into(),
            outputs: compute_v_outputs,
        };
        visitor.visit(
            &compute_v_spec,
            &compute_v,
            &chain(&[&preamble_values, &query_values, &eval_values]),
            compute_v_witness,
        )?;

        // A standalone binder checks the running sum against
        // the k-th partial the eval stage witnessed, which is its output; the
        // last one checks it against the instance's partial binding instead.
        for k in 0..native::num_binders::<C::Profile>() {
            let bind_witness = || {
                Ok(native::circuits::bind_challenges::Witness {
                    unified: make_unified(&builder)?,
                    preamble_witness: &preamble_witness,
                    query_witness: &query_witness,
                    eval_witness: &eval_witness,
                })
            };
            // The partial the circuit checks, for all but the last: that one
            // covers the instance's partial binding, which its coverage
            // declares.
            let partial: Vec<OutputRef> = if k + 1 == native::num_binders::<C::Profile>() {
                Vec::new()
            } else {
                stage_wire_indices::<_, R, Eval<C, R, HEADER_SIZE>>(|stage| {
                    wires_of(&stage.partials[k])
                })?
                .into_iter()
                .map(OutputRef::Stage)
                .collect()
            };
            crate::with_binder!(k, C, R, HEADER_SIZE, self.params, |circuit| {
                let bind_spec = CircuitSpec {
                    name: format!("bind_challenges_{k}"),
                    outputs: covered_outputs(&circuit, bind_witness()?, coverage(&[]))?
                        .into_iter()
                        .map(OutputRef::Instance)
                        .chain(partial.iter().copied())
                        .collect(),
                };
                visitor.visit(
                    &bind_spec,
                    &circuit,
                    &chain(&[&preamble_values, &query_values, &eval_values]),
                    bind_witness,
                )?
            });
        }

        // The native endoscaling walk over the nested batch's commitments.
        // bind_endoscalar forces the walk stage's endoscalar bits from
        // pre_beta and the instance's persistent commitments from the
        // walked points (including P_n at the last interstitial);
        // each step forces its interstitial from those bits, the previous
        // interstitial and its inputs. The walk's chain is every points
        // stage, then the walk stage.
        let beta_endo = extract_endoscalar(builder.pre_beta())?;
        type Nested<C> = <C as Cycle>::NestedCurve;
        let native_walk_values: Vec<[C::CircuitField; 4]> = [
            binding_values.clone(),
            stage_values::<_, R, native_points::PreambleStage<Nested<C>, C::Profile>>(
                &native_points.preamble,
            )?,
            stage_values::<_, R, native_points::RegistryWxStage<Nested<C>, C::Profile>>(
                &native_points.registry_wx,
            )?,
            stage_values::<_, R, native_points::AbStage<Nested<C>, C::Profile>>(&native_points.ab)?,
            stage_values::<_, R, native_points::FStage<Nested<C>, C::Profile>>(&native_points.f)?,
            stage_values::<_, R, native_points::WalkStage<Nested<C>, C::Profile>>(&native_walk)?,
        ]
        .concat();

        let bind_endoscalar = native::circuits::bind_endoscalar::Circuit::<C, R>::new(self.params);
        let bind_endoscalar_witness = || {
            Ok(native::circuits::bind_endoscalar::Witness {
                unified: make_unified(&builder)?,
                inputs: &native_points,
                walk: &native_walk,
            })
        };
        let bind_endoscalar_spec = CircuitSpec {
            name: "bind_endoscalar".into(),
            outputs: stage_wire_indices::<
                C::CircuitField,
                R,
                native_points::WalkStage<Nested<C>, C::Profile>,
            >(|walk| {
                let mut wires = wires_of(&walk.endoscalar)?;
                // P_n, which the circuit derives when it runs the walk's
                // final step; otherwise that step's walk circuit does.
                if crate::internal::native::tail_in_binder::<C::Profile>() {
                    wires.extend(wires_of(walk.p())?);
                }
                Ok(wires)
            })?
            .into_iter()
            .map(OutputRef::Stage)
            .chain(
                covered_outputs(&bind_endoscalar, bind_endoscalar_witness()?, coverage(&[]))?
                    .into_iter()
                    .map(OutputRef::Instance),
            )
            .collect(),
        };
        visitor.visit(
            &bind_endoscalar_spec,
            &bind_endoscalar,
            &native_walk_values,
            bind_endoscalar_witness,
        )?;

        for step in 0..native::NumStepCircuits::<C::Profile>::len() {
            let circuit = native::circuits::endoscaling_step::Circuit::<C, R>::new(step);
            let spec = CircuitSpec {
                name: format!("native_endoscaling_step_{step}"),
                outputs: stage_wire_indices::<
                    C::CircuitField,
                    R,
                    native_points::WalkStage<Nested<C>, C::Profile>,
                >(|walk| wires_of(&walk.interstitials[step]))?
                .into_iter()
                .map(OutputRef::Stage)
                .collect(),
            };
            visitor.visit(&spec, &circuit, &native_walk_values, || {
                Ok(native::circuits::endoscaling_step::Witness {
                    inputs: &native_points,
                    walk: &native_walk,
                })
            })?;
        }

        // The nested endoscaling steps, on the scalar field. Each one
        // Horner-accumulates a few of the host-curve commitments `compute_p`
        // folds into p(X), under the endoscalar extracted from pre_beta, and
        // checks the result against the interstitial the points stage
        // witnessed: that interstitial is its output; the endoscalar bits and
        // every other point are inputs. The points are the prover's own
        // witness, from `compute_p`.
        let own_o1 = builder.online_commitments()[crate::header::NUM_ONLINE_FP_POLYS - 1];
        let endoscaling_values: Vec<[C::ScalarField; 4]> = [
            stage_values::<_, R, nested::stages::bridge_hash::Stage<C::HostCurve>>(own_o1)?,
            stage_values::<_, R, PointsStage<C::HostCurve, C::Profile>>(EndoscalingStepWitness {
                endoscalar: beta_endo,
                points: &points_witness,
            })?,
        ]
        .concat();

        for step in 0..NumStepCircuits::<C::Profile>::len() {
            let circuit =
                MultiStage::new(EndoscalingStep::<C::HostCurve, R, C::Profile>::new(step));
            let spec = CircuitSpec {
                name: format!("endoscaling_step_{step}"),
                outputs: stage_wire_indices::<
                    C::ScalarField,
                    R,
                    PointsStage<C::HostCurve, C::Profile>,
                >(|walk| wires_of(&walk.points.interstitials[step]))?
                .into_iter()
                .map(OutputRef::Stage)
                .collect(),
            };
            visitor.visit_nested(&spec, &circuit, &endoscaling_values, || {
                Ok(EndoscalingStepWitness {
                    endoscalar: beta_endo,
                    points: &points_witness,
                })
            })?;
        }

        // The nested instance circuits, which reserve the whole nested stage
        // chain. Their stage witnesses are the ones the prover commits, and
        // the instance is rebuilt fresh per circuit as `make_unified` does
        // for the native one.
        let nested_s_prime_witness = nested::stages::s_prime::Witness {
            online_points: builder.native_online_phase::<1>(),
            registry_wx0: native_s_prime.registry_wx0_commitment,
            registry_wx1: native_s_prime.registry_wx1_commitment,
            native_preamble: builder.native_preamble_commitment(),
            native_application: application.commitment,
            native_points_registry_wx: ragu_primitives::vec::FixedVec::from_fn(|_| {
                builder.native_points_registry_wx_commitment()
            }),
            randomizer_a: randomizers.native.a_commitment,
            randomizer_b: randomizers.native.b_commitment,
        };
        let nested_ab_witness = nested::stages::ab::Witness {
            online_points: builder.native_online_phase::<2>(),
            a: builder.native_a_commitment(),
            b: builder.native_b_commitment(),
            native_points_ab: builder.native_points_ab_bridged(),
        };
        let nested_query_witness = nested::stages::query::Witness {
            online_points: builder.native_online_phase::<3>(),
            online_stage: ragu_primitives::vec::FixedVec::from_fn(|_| {
                builder.native_online_stage_commitment(1)
            }),
            native_query: builder.native_query_commitment(),
            registry_xy: builder.native_registry_xy_commitment(),
            nested: nested_query,
        };
        let nested_f_witness = nested::stages::f::Witness {
            native_f: native_f.commitment,
            native_points_f: ragu_primitives::vec::FixedVec::from_fn(|_| {
                builder.native_points_f_commitment()
            }),
            native_mask: randomizers.native.mask_commitment,
        };
        let nested_eval_witness = nested::stages::eval::Witness {
            online_stage: ragu_primitives::vec::FixedVec::from_fn(|_| {
                builder.native_online_stage_commitment(2)
            }),
            native_eval: builder.native_eval_commitment(),
            nested: nested_eval,
        };
        let nested_values: Vec<[C::ScalarField; 4]> = [
            endoscaling_values,
            stage_values::<_, R, nested::stages::preamble::Stage<C::HostCurve, R, C::Profile>>(
                &nested_preamble,
            )?,
            stage_values::<_, R, nested::stages::s_prime::Stage<C::HostCurve, R, C::Profile>>(
                &nested_s_prime_witness,
            )?,
            stage_values::<_, R, nested::stages::inner_error::Stage<C::HostCurve, R, C::Profile>>(
                &nested_inner_error_witness,
            )?,
            stage_values::<_, R, nested::stages::outer_error::Stage<C::HostCurve, R, C::Profile>>(
                &nested_outer_error_witness,
            )?,
            stage_values::<_, R, nested::stages::ab::Stage<C::HostCurve, R, C::Profile>>(
                &nested_ab_witness,
            )?,
            stage_values::<_, R, nested::stages::query::Stage<C::HostCurve, R, C::Profile>>(
                &nested_query_witness,
            )?,
            stage_values::<_, R, nested::stages::f::Stage<C::HostCurve, R, C::Profile>>(
                &nested_f_witness,
            )?,
            stage_values::<_, R, nested::stages::eval::Stage<C::HostCurve, R, C::Profile>>(
                &nested_eval_witness,
            )?,
            stage_values::<_, R, nested::stages::challenges::Stage<C::HostCurve, R, C::Profile>>(
                &nested_challenges,
            )?,
        ]
        .concat();
        let nested_witness = || {
            Ok(nested::circuits::common::Witness {
                online_fold: nested_online_fold.clone(),
                instance: nested::unified::Instance {
                    c: builder.nested_c(),
                    v: builder.nested_v()?,
                    x: nested::challenge::<C>(builder.x())?,
                    y: nested::challenge::<C>(builder.y())?,
                    u: nested::challenge::<C>(builder.u())?,
                    exported: builder.nested_exported(),
                    coverage: Default::default(),
                },
                endoscalar: beta_endo,
                bridge_hash: own_o1,
                points: &points_witness,
                preamble: &nested_preamble,
                s_prime: &nested_s_prime_witness,
                inner_error: &nested_inner_error_witness,
                outer_error: &nested_outer_error_witness,
                ab: &nested_ab_witness,
                query: &nested_query_witness,
                f: &nested_f_witness,
                eval: &nested_eval_witness,
                challenges: &nested_challenges,
            })
        };
        // collapse also pins the exported challenges and commitments. These
        // remain outputs at bootstrap; only c_n is left free there.
        let collapse = MultiStage::new(nested::circuits::collapse::Circuit::<
            C::HostCurve,
            R,
            C::Profile,
        >::new());
        let collapse_covered = covered_outputs(&collapse, nested_witness()?, |instance| {
            covered_positions(
                |f| {
                    instance
                        .coverage
                        .for_each_slot(nested::unified::num_exported::<C::Profile>(), f)
                },
                if base_case { &["c"] } else { &[] },
            )
        })?;
        let final_interstitial = if nested::tail_in_collapse::<C::Profile>() {
            stage_wire_indices::<C::ScalarField, R, PointsStage<C::HostCurve, C::Profile>>(
                |walk| {
                    wires_of(
                        walk.points
                            .interstitials
                            .last()
                            .expect("the walk has a final step"),
                    )
                },
            )?
        } else {
            Vec::new()
        };
        let collapse_spec = CircuitSpec {
            name: "nested_collapse".into(),
            outputs: collapse_covered
                .into_iter()
                .map(OutputRef::Instance)
                .chain(final_interstitial.into_iter().map(OutputRef::Stage))
                .chain(
                    stage_wire_indices::<
                        C::ScalarField,
                        R,
                        nested::stages::outer_error::Stage<C::HostCurve, R, C::Profile>,
                    >(|stage| {
                        Ok(stage.collapsed.iter().map(|e| *e.wire()).collect())
                    })?
                    .into_iter()
                    .map(OutputRef::Stage),
                )
                .collect(),
        };
        visitor.visit_nested(&collapse_spec, &collapse, &nested_values, nested_witness)?;

        Ok(())
    }
}
