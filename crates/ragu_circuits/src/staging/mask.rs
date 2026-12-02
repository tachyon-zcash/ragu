use ragu_core::Result;
use udon::{field::Field, polynomial::geometric_sum};

use crate::{
    WiringObject,
    polynomials::{Rank, sparse},
    wiring::monomials::Monomials,
};

/// Evaluates the global stage mask polynomial $S\_{\text{global}}(X, Y)$ at
/// the point $(x, y)$.
///
/// The global mask enforces all $4n$ wire slots to zero except the four wires
/// of the SYSTEM gate (gate 0) and the $a$ and $d$ wires of the blind gate
/// (gate $n - 1$), which every trace and stage polynomial may fill (see
/// [`Blind`](crate::Blind)):
///
/// $$S_{\text{global}}(x, y) = \sum_{i=0}^{4n-1} (xy)^i
///     - \bigl((xy)^{2n} + 1\bigr)\bigl((xy)^{2n-1} + 1\bigr)
///     - (xy)^{n-1} - (xy)^{3n-1}$$
///
/// The polynomial depends only on the product $XY$, so both variables
/// enter only through $xy = x \cdot y$.
///
/// This term is invariant across all [`StageMask`] instances for a given
/// `(R, F)` — it depends only on `R::n()`. The [`Registry`] computes it once
/// and scales by the sum of Lagrange coefficients for all masking polynomials,
/// rather than letting each mask evaluate it redundantly.
///
/// Returns [`Field::ZERO`] when `x == 0` or `y == 0` (mask polynomials
/// have zero constant term in $Y$).
///
/// [`Registry`]: crate::registry::Registry
pub(crate) fn global_mask<F: Field, R: Rank>(x: F, y: F) -> F {
    if x == F::ZERO || y == F::ZERO {
        return F::ZERO;
    }

    let xy = x * y;
    let xy_2n = xy.pow_u64(2 * R::n() as u64);
    let xy_inv = xy.invert().expect("xy is not zero");

    geometric_sum(xy, R::n() << 2)
        - (xy_2n + F::ONE) * (xy_2n * xy_inv + F::ONE)
        - blind_wires::<F, R>(xy)
}

/// The terms of the blind gate's $a$ and $d$ wires in a diagonal wiring
/// polynomial, at $XY = xy$: $(xy)^{n-1} + (xy)^{3n-1}$.
fn blind_wires<F: Field, R: Rank>(xy: F) -> F {
    let d = xy.pow_u64(R::blind_gate() as u64);
    d + d * xy.pow_u64(2 * R::n() as u64)
}

/// Computes the polynomial restriction $S\_{\text{global}}(p, Y)$ (equivalently
/// $S\_{\text{global}}(X, p)$ by symmetry) as a sparse univariate polynomial.
/// Populates `4(n - 1) - 2` wire positions — all except the four wires of the
/// SYSTEM gate (gate 0) and the $a$ and $d$ wires of the blind gate.
///
/// Used by [`Registry`](crate::registry::Registry) to add the shared global
/// contribution once, scaled by the sum of masking circuit Lagrange coefficients.
pub(crate) fn global_project<F: Field, R: Rank>(p: F) -> sparse::Polynomial<F, R> {
    if p == F::ZERO {
        return sparse::Polynomial::default();
    }
    let n = R::n();
    let mut view = sparse::View::<F, R, _>::wiring();
    view.d.resize(n, F::ZERO);
    view.a.resize(n, F::ZERO);
    view.b.resize(n, F::ZERO);
    view.c.resize(n, F::ZERO);

    let mut cur = F::ONE;
    for j in 0..n {
        view.d[j] = cur;
        cur *= p;
    }
    for j in (0..n).rev() {
        view.b[j] = cur;
        cur *= p;
    }
    for j in 0..n {
        view.a[j] = cur;
        cur *= p;
    }
    for j in (0..n).rev() {
        view.c[j] = cur;
        cur *= p;
    }

    // The SYSTEM gate wires are always zero in the global mask.
    view.a[0] = F::ZERO;
    view.b[0] = F::ZERO;
    view.c[0] = F::ZERO;
    view.d[0] = F::ZERO;

    // So are the blind gate's two free wires.
    view.a[R::blind_gate()] = F::ZERO;
    view.d[R::blind_gate()] = F::ZERO;

    view.build()
}

#[derive(Clone)]
pub struct StageMask<R: Rank> {
    skip_gates: usize,
    num_gates: usize,
    #[cfg(feature = "test-utils")]
    other_spans: alloc::vec::Vec<(usize, usize)>,
    _marker: core::marker::PhantomData<R>,
}

impl<R: Rank> StageMask<R> {
    /// Creates a new staging wiring polynomial with the given
    /// `skip_gates` and `num_gates` values. `skip_gates` includes
    /// the SYSTEM gate (gate 0) and must be at least 1. Gate wires are
    /// enforced to zero for gates `1..skip_gates` and
    /// `(skip_gates + num_gates)..n`. The SYSTEM gate is not constrained
    /// here because `a[0]` carries the arbitrary `alpha` value and
    /// `d[0]` may or may not be set to 1; `b[0]` and `c[0]` are
    /// zero in all cases. The blind gate's `a` and `d` wires are not
    /// constrained either, and its `b` and `c` wires are enforced to zero:
    /// the stage must end at or before it.
    ///
    /// # Errors
    ///
    /// Returns a capacity error if `skip_gates + num_gates` reaches past the
    /// blind gate.
    pub fn new(skip_gates: usize, num_gates: usize) -> Result<Self> {
        assert!(skip_gates > 0, "skip_gates must include the SYSTEM gate");
        if skip_gates
            .checked_add(num_gates)
            .is_none_or(|end| end > R::blind_gate())
        {
            return Err(ragu_core::Error::GateBoundExceeded {
                limit: R::blind_gate(),
            });
        }
        Ok(Self {
            skip_gates,
            num_gates,
            #[cfg(feature = "test-utils")]
            other_spans: alloc::vec::Vec::new(),
            _marker: core::marker::PhantomData,
        })
    }

    /// Creates the final staging wiring polynomial with the given
    /// `skip_gates` and maximum possible gates. `skip_gates` must
    /// be at least 1 (it includes the SYSTEM gate). The number
    /// of gates will be `R::n() - skip_gates`, which is every gate from
    /// `skip_gates` on, the blind gate included.
    ///
    /// # Errors
    ///
    /// Returns a capacity error if `skip_gates` is past the blind gate.
    pub fn new_final(skip_gates: usize) -> Result<Self> {
        assert!(skip_gates > 0, "skip_gates must include the SYSTEM gate");
        if skip_gates > R::blind_gate() {
            return Err(ragu_core::Error::GateBoundExceeded {
                limit: R::blind_gate(),
            });
        }

        let num_gates = R::n() - skip_gates;

        Ok(Self {
            skip_gates,
            num_gates,
            #[cfg(feature = "test-utils")]
            other_spans: alloc::vec::Vec::new(),
            _marker: core::marker::PhantomData,
        })
    }

    #[cfg(feature = "test-utils")]
    pub(super) fn for_ranges(ranges: &[core::ops::Range<usize>]) -> Result<Self> {
        let mut mask = Self::new(1, 0)?;
        let mut end = 1;
        for range in ranges {
            if range.start < end || range.start > range.end || range.end > R::blind_gate() {
                return Err(ragu_core::Error::Initialization(
                    "invalid mask spans".into(),
                ));
            }
            mask.other_spans.push((range.start, range.len()));
            end = range.end;
        }
        Ok(mask)
    }

    /// Returns a sparse polynomial containing the negated notch entries for
    /// the active-stage gate wires at positions `skip_gates..skip_gates + num_gates`.
    /// The SYSTEM gate is excluded (it is already zero in the global mask),
    /// and so are the blind gate's `a` and `d` wires when a final mask's
    /// gates reach it.
    ///
    /// The result has `4 × num_gates` non-zero entries, two fewer for a
    /// final mask (vs `4(n - 1) - 2` for the full mask projection).
    fn project_span<F: Field>(p: F, g: usize, m: usize) -> sparse::Polynomial<F, R> {
        if m == 0 || p == F::ZERO {
            return sparse::Polynomial::default();
        }
        let n = R::n();
        let mut view = sparse::View::<F, R, _>::wiring();
        view.d.resize(g + m, F::ZERO);
        view.a.resize(g + m, F::ZERO);
        view.b.resize(g + m, F::ZERO);
        view.c.resize(g + m, F::ZERO);

        let p_inv = p.invert().expect("p is not zero");
        let mut d = -p.pow_u64(g as u64);
        let mut a = -p.pow_u64((2 * n + g) as u64);
        let mut b = -p.pow_u64((2 * n - 1 - g) as u64);
        let mut c = -p.pow_u64((4 * n - 1 - g) as u64);

        for j in g..g + m {
            view.d[j] = d;
            view.a[j] = a;
            view.b[j] = b;
            view.c[j] = c;
            d *= p;
            a *= p;
            b *= p_inv;
            c *= p_inv;
        }

        // The global mask already leaves these two wires out.
        if g + m == R::n() {
            view.a[R::blind_gate()] = F::ZERO;
            view.d[R::blind_gate()] = F::ZERO;
        }

        view.build()
    }

    fn notch_project<F: Field>(&self, p: F) -> sparse::Polynomial<F, R> {
        let result = Self::project_span(p, self.skip_gates, self.num_gates);
        #[cfg(feature = "test-utils")]
        let result = self.other_spans.iter().fold(result, |mut result, &(g, m)| {
            result += &Self::project_span(p, g, m);
            result
        });
        result
    }
}

impl<F: Field, R: Rank> WiringObject<F, R> for StageMask<R> {
    /// Evaluates the per-instance notch term $-\text{notch}(x, y)$.
    ///
    /// The full stage mask is $S\_{\text{global}} - \text{notch}$, but
    /// the invariant $S\_{\text{global}}$ term is factored out and applied
    /// once by the [`Registry`](crate::registry::Registry). This method
    /// returns only $-\text{notch}$, where
    ///
    /// $$\text{notch}(x, y) = (1 + (xy)^{2n})\bigl((xy)^g + (xy)^{2n-g-m}\bigr)
    ///     \cdot \sum_{i=0}^{m-1} (xy)^i$$
    ///
    /// with $g = \text{skip\_gates}$ and $m = \text{num\_gates}$, less the
    /// blind gate's two free wires $(xy)^{n-1} + (xy)^{3n-1}$ when the gates
    /// reach it.
    fn sxy(&self, x: F, y: F, _floor_plan: &[crate::floor_planner::ConstraintSegment]) -> F {
        if x == F::ZERO || y == F::ZERO {
            return F::ZERO;
        }

        let xy = x * y;
        let xy_2n = xy.pow_u64(2 * R::n() as u64);

        let span = |g, m| {
            let gsum = geometric_sum(xy, m);
            let skip = xy.pow_u64(g as u64);
            let tail = xy.pow_u64((2 * R::n() - g - m) as u64);
            let notch = (F::ONE + xy_2n) * (skip + tail) * gsum;
            if m > 0 && g + m == R::n() {
                blind_wires::<F, R>(xy) - notch
            } else {
                -notch
            }
        };
        let result = span(self.skip_gates, self.num_gates);
        #[cfg(feature = "test-utils")]
        let result = result + self.other_spans.iter().map(|&(g, m)| span(g, m)).sum::<F>();
        result
    }

    fn sx(
        &self,
        x: F,
        _floor_plan: &[crate::floor_planner::ConstraintSegment],
    ) -> sparse::Polynomial<F, R> {
        self.notch_project(x)
    }

    fn sy(
        &self,
        y: F,
        _floor_plan: &[crate::floor_planner::ConstraintSegment],
    ) -> sparse::Polynomial<F, R> {
        self.notch_project(y)
    }

    /// Writes down the complete mask, $S\_{\text{global}} - \text{notch}$.
    /// The mask is diagonal, each term being $c_k (XY)^k$, so its restriction
    /// to $X = 1$ lists the coefficients $c_k$.
    fn monomials(&self, _floor_plan: &[crate::floor_planner::ConstraintSegment]) -> Monomials<F> {
        let mut restriction = global_project::<F, R>(F::ONE);
        restriction += &self.notch_project(F::ONE);
        Monomials::diagonal(restriction.iter_coeffs())
    }

    fn segment_records(&self) -> &[crate::SegmentRecord] {
        &[]
    }
}

#[cfg(test)]
mod tests {
    use core::marker::PhantomData;

    use proptest::prelude::*;
    use ragu_core::{
        Cycle, FixedGenerators, Result,
        drivers::{Driver, DriverValue, LinearExpression, emulator::Emulator},
        gadgets::{Bound, Gadget},
        maybe::Maybe,
        pasta::{EpAffine, EqAffine, Fp, Fq, Pasta},
        routines::{Prediction, Routine},
    };
    use ragu_primitives::{Element, Endoscalar, Point, consistent::Consistent, io::Write};
    use rand::{Rng, RngExt};
    use udon::{
        curve::{Affine, Projective},
        field::Field,
    };

    use super::{
        super::{Stage, StageExt},
        StageMask,
    };
    use crate::{
        WiringObject, WithAux, floor_planner, into_raw_wiring_object, into_wiring_object, metrics,
        polynomials::{Rank, sparse},
        staging::StageBuilder,
        tests::SquareCircuit,
        wiring::monomials::Monomials,
    };

    /// Local wrapper that names the four wire handles of one gate. Used by
    /// the [`StageMask`] test impl below to make the four-block iterator
    /// chain readable (`&g.a`, `&g.b`, ...).
    struct Gate<W> {
        a: W,
        b: W,
        c: W,
        d: W,
    }

    impl<F: Field, R: Rank> crate::raw::RawCircuit<F> for StageMask<R> {
        type Witness<'source> = ();
        type Output = ();
        type Aux<'source> = ();

        fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = F>>(
            &self,
            dr: &mut D,
            _: DriverValue<D, Self::Witness<'source>>,
        ) -> Result<WithAux<Bound<'dr, D, Self::Output>, DriverValue<D, Self::Aux<'source>>>>
        where
            Self: 'dr,
        {
            assert!(self.skip_gates + self.num_gates <= R::n());

            // Allocate gates 1..n locally; gate 0 (the SYSTEM gate) is
            // allocated by `orchestrate` and is not referenced here. Vec
            // offset `i` corresponds to actual gate index `i + 1`.
            let mut gates: alloc::vec::Vec<Gate<D::Wire>> =
                alloc::vec::Vec::with_capacity(R::n() - 1);
            for _ in 1..R::n() {
                let (a, b, c, extra) = dr.gate(|| unimplemented!())?;
                let d = dr.assign_extra(extra, || unimplemented!())?;
                gates.push(Gate { a, b, c, d });
            }

            let is_active =
                |j: usize| j == 0 || (j >= self.skip_gates && j < self.skip_gates + self.num_gates);
            // The blind gate's a and d wires are free in every mask.
            let is_free = |j: usize| is_active(j) || j == R::blind_gate();

            // Issue 4n-2 enforce_zero in decreasing degree order so that the
            // driver assigns y^k to the constraint at degree k. Dummy (empty
            // LC) constraints fill gaps for active gates.
            //
            // c[j] at degree 4n-1-j (j=1..n-1), a[j] at degree 2n+j (j=n-1 down to 0),
            // b[j] at degree 2n-1-j (j=0..n-1), d[j] at degree j (j=n-1 down to 1).
            // d[0] at degree 0 is the ONE wire slot, not issued here:
            // orchestrate issues it, and `WithoutOne` removes it again.
            // c[0] is the registry tag slot at degree 4n-1 — not emitted here.
            //
            // The a[j=0] and b[j=0] slots are dummy constraints (the SYSTEM
            // gate is always "active" so its wires are not masked); we
            // reproduce those slots with `iter::once(None)` since gate 0 is
            // not in `gates`.
            let wires = gates
                .iter()
                .enumerate()
                .map(|(i, g)| (!is_active(i + 1)).then_some(&g.c))
                .chain(
                    gates
                        .iter()
                        .enumerate()
                        .rev()
                        .map(|(i, g)| (!is_free(i + 1)).then_some(&g.a))
                        .chain(core::iter::once(None)),
                )
                .chain(
                    core::iter::once(None).chain(
                        gates
                            .iter()
                            .enumerate()
                            .map(|(i, g)| (!is_active(i + 1)).then_some(&g.b)),
                    ),
                )
                .chain(
                    gates
                        .iter()
                        .enumerate()
                        .rev()
                        .map(|(i, g)| (!is_free(i + 1)).then_some(&g.d)),
                );

            for wire in wires {
                match wire {
                    Some(w) => dr.enforce_zero(|lc| lc.add(w))?,
                    None => dr.enforce_zero(|lc| lc)?,
                }
            }

            Ok(WithAux::new((), D::unit()))
        }
    }

    /// Creates a [`WiringObject`] from a [`StageMask`] via its [`RawCircuit`]
    /// impl.
    fn mask_wiring_object(
        mask: StageMask<R>,
    ) -> alloc::boxed::Box<dyn WiringObject<Fp, R> + 'static> {
        let metrics = metrics::eval_raw::<Fp, _>(&mask).unwrap();
        into_raw_wiring_object::<Fp, _, R>(mask, metrics).unwrap()
    }

    /// A circuit's wiring polynomial without its `ONE` constraint.
    ///
    /// Every circuit's wiring polynomial has the term $X^0 Y^0$, which
    /// `orchestrate` emits to hold the `ONE` wire. A mask has no such term:
    /// its constant term in $Y$ is zero. This wrapper removes the term from
    /// the generic circuit above, for comparison with the [`StageMask`]
    /// evaluators.
    struct WithoutOne(alloc::boxed::Box<dyn WiringObject<Fp, R>>);

    impl WithoutOne {
        fn sxy(&self, x: Fp, y: Fp, floor_plan: &[floor_planner::ConstraintSegment]) -> Fp {
            self.0.sxy(x, y, floor_plan) - Fp::ONE
        }

        fn sx(
            &self,
            x: Fp,
            floor_plan: &[floor_planner::ConstraintSegment],
        ) -> sparse::Polynomial<Fp, R> {
            let mut poly = self.0.sx(x, floor_plan);
            // The `ONE` constraint is the last one, at $Y^0$.
            let constant = poly.iter_coeffs().next().unwrap();
            poly.sub_assign(&sparse::Polynomial::from_coeffs(alloc::vec![constant]));
            poly
        }

        fn sy(
            &self,
            y: Fp,
            floor_plan: &[floor_planner::ConstraintSegment],
        ) -> sparse::Polynomial<Fp, R> {
            let mut poly = self.0.sy(y, floor_plan);
            // The SYSTEM gate's d wire is the `ONE` wire, at $X^0$.
            let mut one = sparse::View::<_, R, _>::wiring();
            one.d.push(Fp::ONE);
            poly.sub_assign(&one.build());
            poly
        }

        fn monomials(&self, floor_plan: &[floor_planner::ConstraintSegment]) -> Monomials<Fp> {
            let monomials = self.0.monomials(floor_plan);
            let mut terms = monomials.iter().copied();
            let one = terms.next().expect("the ONE constraint is present");
            assert_eq!((one.y, one.x, one.coeff), (0, 0, Fp::ONE));
            Monomials::new(terms.collect())
        }
    }

    impl<R: Rank> StageMask<R> {
        /// Returns the generator point for the `coefficient_index`-th $a$-wire
        /// coefficient of this stage.
        ///
        /// The $a$-wire at gate $j$ occupies degree $2n - 1 - j$ in the
        /// witness polynomial. The SYSTEM gate is included in `skip_gates`, so the
        /// first active gate is at index `skip_gates` and the formula
        /// becomes $2n - 1 - \text{skip\_gates} - \text{coefficient\_index}$.
        fn generator_for_a_coefficient<C: Affine>(
            &self,
            generators: &impl FixedGenerators<C>,
            coefficient_index: usize,
        ) -> C {
            assert!(
                coefficient_index < self.num_gates,
                "coefficient_index {} exceeds num_gates {}",
                coefficient_index,
                self.num_gates
            );

            let idx = 2 * R::n() - 1 - self.skip_gates - coefficient_index;
            generators.g()[idx]
        }
    }

    type R = crate::polynomials::WalletRank;

    #[test]
    fn test_staging_valid() -> Result<()> {
        #[derive(Default)]
        struct MyStage1;
        #[derive(Default)]
        struct MyStage2;

        impl Stage<Fp, R> for MyStage1 {
            type Parent = ();

            fn values() -> usize {
                ragu_primitives::ENDOSCALAR_BITS
            }

            type Witness<'source> = ragu_primitives::Uendo;
            type OutputKind = Endoscalar<'static, core::marker::PhantomData<Fp>>;

            fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
                &self,
                dr: &mut D,
                witness: DriverValue<D, Self::Witness<'source>>,
            ) -> Result<Bound<'dr, D, Self::OutputKind>>
            where
                Self: 'dr,
            {
                Endoscalar::alloc(dr, witness)
            }
        }

        impl Stage<Fp, R> for MyStage2 {
            type Parent = MyStage1;

            fn values() -> usize {
                4
            }

            type Witness<'source> = (EpAffine, EpAffine);
            type OutputKind = (
                core::marker::PhantomData<Point<'static, core::marker::PhantomData<Fp>, EpAffine>>,
                core::marker::PhantomData<Point<'static, core::marker::PhantomData<Fp>, EpAffine>>,
            );

            fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
                &self,
                dr: &mut D,
                witness: DriverValue<D, Self::Witness<'source>>,
            ) -> Result<Bound<'dr, D, Self::OutputKind>>
            where
                Self: 'dr,
            {
                let a = Point::alloc(dr, witness.as_ref().map(|w| w.0))?;
                let b = Point::alloc(dr, witness.as_ref().map(|w| w.1))?;

                Ok((a, b))
            }
        }

        let endoscalar_a = ragu_primitives::Uendo::random(|| rand::rng().random());
        let endoscalar_b = ragu_primitives::Uendo::random(|| rand::rng().random());
        let p1 = (EpAffine::generator() * Fq::random(|bytes| rand::rng().fill_bytes(bytes))).into();
        let p2 = (EpAffine::generator() * Fq::random(|bytes| rand::rng().fill_bytes(bytes))).into();

        let rx1_a = MyStage1::rx(Fp::ZERO, endoscalar_a)?;
        let rx1_b = MyStage1::rx(Fp::ZERO, endoscalar_b)?;
        let rx2 = MyStage2::rx(Fp::ZERO, (p1, p2))?;

        let circ1 = MyStage1::stage_mask()?.into_inner();
        let circ2 = MyStage2::stage_mask()?.into_inner();

        let z = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
        let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));

        // sy() now returns -notch; add global_project to recover the full mask.
        let full_sy = |circ: &dyn WiringObject<Fp, R>, y| {
            let mut poly = super::global_project::<Fp, R>(y);
            poly += &circ.sy(y, &[]);
            poly
        };

        {
            let rhs = full_sy(&circ1, y);
            assert_eq!(rx1_a.revdot(&rhs), Fp::ZERO);
            assert_eq!(rx1_b.revdot(&rhs), Fp::ZERO);

            // It is safe to combine an arbitrary number of these into a single
            // revdot claim (separating each stage polynomial by a power of z)
            // because the right hand side is the same for each, and the result
            // must be zero in both cases.
            let mut combined = rx1_a.clone();
            combined.scale(z);
            combined.add_assign(&rx1_b);
            assert_eq!(combined.revdot(&rhs), Fp::ZERO);
        }

        assert_eq!(rx1_a.revdot(&full_sy(&circ1, y)), Fp::ZERO);
        assert_eq!(rx2.revdot(&full_sy(&circ2, y)), Fp::ZERO);
        assert!(rx1_a.revdot(&full_sy(&circ2, y)) != Fp::ZERO);
        assert!(rx2.revdot(&full_sy(&circ1, y)) != Fp::ZERO);

        Ok(())
    }

    #[test]
    fn test_skip_gates_one() {
        let stage_mask = StageMask::<R>::new(1, 5).unwrap();

        let x = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
        let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));

        // All three return -notch (the global term is factored out by Registry).
        let sxy = stage_mask.sxy(x, y, &[]);
        let sx = stage_mask.sx(x, &[]);
        let sy = stage_mask.sy(y, &[]);

        assert_eq!(sxy, sx.eval(y));
        assert_eq!(sxy, sy.eval(x));

        // Cross-check: global + notch reconstructs the full mask.
        let global_xy = super::global_mask::<Fp, R>(x, y);
        let mut full_sx = super::global_project::<Fp, R>(x);
        full_sx += &sx;
        assert_eq!(full_sx.eval(y), sxy + global_xy);
    }

    #[test]
    fn test_stage_mask_all_gates() {
        // Edge case: skip = 1, num = R::n() - 1, reserved = 0.
        let stage = StageMask::<R>::new_final(1).unwrap();
        let x = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
        let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));

        let generic = mask_wiring_object(stage.clone());
        let plan = floor_planner::floor_plan(generic.segment_records());
        let reference = WithoutOne(generic);
        let corrected_sxy = reference.sxy(x, y, &plan);

        // StageMask returns -notch; add global to get the full mask.
        let full_sxy = stage.sxy(x, y, &[]) + super::global_mask::<Fp, R>(x, y);
        assert_eq!(full_sxy, corrected_sxy);
        assert_eq!(corrected_sxy, reference.sx(x, &plan).eval(y));
        assert_eq!(corrected_sxy, reference.sy(y, &plan).eval(x));
    }

    #[test]
    fn test_root_routine_has_at_least_one_constraint() {
        // The root segment always gets the ONE constraint from
        // metrics::eval(), so its num_constraints must be at least 1.
        // This invariant prevents the `- 1` underflow in sy::eval's initial
        // y-power computation.
        let circuit = into_wiring_object::<_, _, R>(SquareCircuit { times: 0 }).unwrap();
        let floor_plan = floor_planner::floor_plan(circuit.segment_records());
        assert!(
            floor_plan[0].num_constraints >= 1,
            "root segment must have at least 1 constraint (ONE), got {}",
            floor_plan[0].num_constraints,
        );
    }

    #[test]
    fn test_stage_mask_exact_boundary() {
        let result = StageMask::<R>::new(R::blind_gate() - 1, 1);
        assert!(
            result.is_ok(),
            "Should accept a stage ending at the blind gate"
        );

        let result = StageMask::<R>::new(R::blind_gate(), 1);
        assert!(
            result.is_err(),
            "Should reject a stage holding the blind gate"
        );

        let result = StageMask::<R>::new_final(R::blind_gate());
        assert!(result.is_ok(), "A final mask may start at the blind gate");

        let result = StageMask::<R>::new_final(R::n());
        assert!(result.is_err(), "A final mask must hold the blind gate");
    }

    #[test]
    fn test_stage_mask_rejects_out_of_bounds_ranges() {
        for (skip, num) in [
            (1, usize::MAX),
            (usize::MAX, 1),
            (usize::MAX, 2),
            (R::n(), 1),
            (R::n() + 1, 0),
            (R::blind_gate(), 1),
        ] {
            assert!(
                matches!(
                    StageMask::<R>::new(skip, num),
                    Err(ragu_core::Error::GateBoundExceeded { limit }) if limit == R::blind_gate()
                ),
                "should reject out-of-bounds range: skip={skip}, num={num}"
            );
        }
    }

    #[test]
    fn test_stage_mask_reserved_zero() {
        // When reserved = 0, all gates except the SYSTEM gate are active.
        let stage = StageMask::<R>::new_final(1).expect("valid stage mask");

        let x = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
        let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));

        // All three return -notch (the global term is factored out by Registry).
        let sxy = stage.sxy(x, y, &[]);
        let sx = stage.sx(x, &[]);
        let sy = stage.sy(y, &[]);

        assert_eq!(sxy, sx.eval(y));
        assert_eq!(sxy, sy.eval(x));
    }

    #[test]
    fn test_stage_mask_reserved_computation() {
        // Check we're computing reserved correctly.
        for skip in 1..10 {
            for num in 0..(R::blind_gate() - skip) {
                let _ = StageMask::<R>::new(skip, num).expect("valid stage mask");

                // The Circuit impl always issues 4n-2 enforce_zero
                // (with dummies for active gates and the SYSTEM gate).
                let num_constraints_from_gates = 4 * R::n() - 2;
                assert!(
                    num_constraints_from_gates < R::num_coeffs(),
                    "Reserved computation should not cause overflow"
                );
            }
        }
    }

    proptest! {
        #[test]
        fn test_exy_proptest(skip in 1..R::n(), num in 0..R::n()) {
            prop_assume!(skip + num <= R::n());

            // A mask whose gates reach the blind gate is a final mask.
            let make = || if skip + num == R::n() {
                StageMask::<R>::new_final(skip).unwrap()
            } else {
                StageMask::<R>::new(skip, num).unwrap()
            };
            let stage_mask = make();

            let generic = mask_wiring_object(make());
            let plan = floor_planner::floor_plan(generic.segment_records());

            let reference = WithoutOne(generic);

            let check = |x: Fp, y: Fp| {
                let sxy = reference.sxy(x, y, &plan);
                let sx_eval = reference.sx(x, &plan).eval(y);
                let sy_eval = reference.sy(y, &plan).eval(x);

                // Internal consistency of the RawCircuit impl (with correction)
                prop_assert_eq!(sy_eval, sxy);
                prop_assert_eq!(sx_eval, sxy);
                // StageMask returns -notch from all three methods.
                let notch_sxy = stage_mask.sxy(x, y, &[]);
                let global_xy = super::global_mask::<Fp, R>(x, y);
                prop_assert_eq!(notch_sxy + global_xy, sxy);
                prop_assert_eq!(stage_mask.sx(x, &[]).eval(y), notch_sxy);
                prop_assert_eq!(stage_mask.sy(y, &[]).eval(x), notch_sxy);

                // Polynomial decomposition: global_project + notch_project == full project.
                let mut reconstructed = super::global_project::<Fp, R>(x);
                reconstructed += &stage_mask.notch_project(x);
                prop_assert_eq!(reconstructed.eval(y), sxy);

                // The monomials read off the restriction to X = 1 are the ones
                // the generic path writes down.
                prop_assert_eq!(
                    WiringObject::<Fp, R>::monomials(&stage_mask, &[]),
                    reference.monomials(&plan)
                );

                Ok(())
            };

            let x = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
            let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
            check(x, y)?;
            check(Fp::ZERO, y)?;
            check(x, Fp::ZERO)?;
            check(Fp::ZERO, Fp::ZERO)?;

        }

        /// Two adjacent `StageMask`s that partition gates `1..n` must have
        /// notch projections that sum to the global projection (negated),
        /// and notch scalars that sum to the global scalar (negated).
        #[test]
        fn test_notch_partition_proptest(split in 1..R::n()) {
            let mask_a = StageMask::<R>::new(1, split - 1).unwrap();
            let mask_b = StageMask::<R>::new_final(split).unwrap();

            let p = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
            let x = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
            let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));

            // Polynomial-level: (-notch_a(p) + -notch_b(p)).eval(q) == -global_project(p).eval(q)
            let q = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
            let mut sum_poly = mask_a.notch_project(p);
            sum_poly += &mask_b.notch_project(p);
            let mut neg_global = super::global_project::<Fp, R>(p);
            neg_global.scale(-Fp::ONE);
            prop_assert_eq!(sum_poly.eval(q), neg_global.eval(q));

            // Scalar-level: -notch_a(x,y) + -notch_b(x,y) == -global_mask(x,y)
            let sxy_a = mask_a.sxy(x, y, &[]);
            let sxy_b = mask_b.sxy(x, y, &[]);
            let global_xy = super::global_mask::<Fp, R>(x, y);
            prop_assert_eq!(sxy_a + sxy_b, -global_xy);
        }
    }

    #[derive(Default)]
    struct ConstrainedStage;

    #[derive(Gadget, Write)]
    struct TwoElements<'dr, #[ragu(driver)] D: Driver<'dr>> {
        #[ragu(gadget)]
        a: Element<'dr, D>,
        #[ragu(gadget)]
        b: Element<'dr, D>,
    }

    // Hand-written because the derive only re-emits each field's own
    // wire contracts, dropping the cross-field `a == b` constraint that
    // `ConstrainedStage::witness` imposes.
    impl<'dr, D: Driver<'dr>> Consistent<'dr, D> for TwoElements<'dr, D> {
        fn enforce_consistent(&self, dr: &mut D) -> Result<()> {
            self.a.enforce_consistent(dr)?;
            self.b.enforce_consistent(dr)?;
            dr.enforce_zero(|lc| lc.add(self.a.wire()).sub(self.b.wire()))?;
            Ok(())
        }
    }

    impl Stage<Fp, R> for ConstrainedStage {
        type Parent = ();
        type Witness<'source> = (Fp, Fp);
        type OutputKind =
            <TwoElements<'static, PhantomData<Fp>> as Gadget<'static, PhantomData<Fp>>>::Kind;

        fn values() -> usize {
            2
        }

        fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            dr: &mut D,
            witness: DriverValue<D, Self::Witness<'source>>,
        ) -> Result<Bound<'dr, D, Self::OutputKind>>
        where
            Self: 'dr,
        {
            let witness_a = witness.as_ref().map(|w| w.0);
            let witness_b = witness.as_ref().map(|w| w.1);

            let a = Element::alloc(dr, &mut (), witness_a)?;
            let b = Element::alloc(dr, &mut (), witness_b)?;

            dr.enforce_zero(|lc| lc.add(a.wire()).sub(b.wire()))?;

            Ok(TwoElements { a, b })
        }
    }

    #[test]
    fn test_enforce_stage_works() {
        let result =
            Emulator::emulate_wireless((Fp::from(42u64), Fp::from(42u64)), |dr, witness| {
                let builder = StageBuilder::<_, R, (), ConstrainedStage>::new(dr, |_| {});
                let (guard, builder) = builder.add_stage::<ConstrainedStage>()?;
                let _gagdet = guard.enforced(builder.finish(), witness)?;
                Ok(())
            });

        assert!(result.is_ok(), "enforce_stage should succeed");
    }

    #[test]
    fn test_stage_well_formedness_with_valid_witness() {
        let valid_witness = (Fp::from(7u64), Fp::from(7u64));

        let rx = ConstrainedStage::rx(Fp::ZERO, valid_witness).unwrap();

        let stage_mask = <ConstrainedStage as StageExt<Fp, R>>::stage_mask()
            .unwrap()
            .into_inner();

        // sy() returns -notch; add global_project to recover the full mask.
        let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
        let mut sy = super::global_project::<Fp, R>(y);
        sy += &stage_mask.sy(y, &[]);

        let check = rx.revdot(&sy);
        assert_eq!(
            check,
            Fp::ZERO,
            "valid witness should produce well-formed stage polynomial"
        );
    }

    /// A stage polynomial may hold anything at `a[0]` and at the `a` and `d`
    /// wires of the blind gate; the mask still holds the blind gate's other
    /// two wires, and every wire outside the stage, to zero.
    #[test]
    fn test_stage_mask_frees_the_blind_wires_alone() {
        let blind = crate::Blind::<Fp>::random(&mut rand::rng());
        let rx = ConstrainedStage::rx(blind, (Fp::from(7u64), Fp::from(7u64))).unwrap();
        let coeffs: alloc::vec::Vec<Fp> = rx.iter_coeffs().collect();
        assert_eq!(coeffs[2 * R::n() - 1], blind.alpha);
        assert_eq!(coeffs[R::n()], blind.gate[0]);
        assert_eq!(coeffs[3 * R::n()], blind.gate[1]);

        let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
        let full_mask = |mask: &dyn WiringObject<Fp, R>| {
            let mut sy = super::global_project::<Fp, R>(y);
            sy += &mask.sy(y, &[]);
            sy
        };
        let stage = full_mask(
            &<ConstrainedStage as StageExt<Fp, R>>::stage_mask()
                .unwrap()
                .into_inner(),
        );
        assert_eq!(rx.revdot(&stage), Fp::ZERO);

        // The final mask of a circuit that reserves this stage frees every
        // wire from the stage's end on, the blind gate's four among them.
        let last = full_mask(
            &<ConstrainedStage as StageExt<Fp, R>>::final_mask()
                .unwrap()
                .into_inner(),
        );

        // The trace positions of the blind gate's wires: a, b, c, d.
        let gate = R::blind_gate();
        let wires = [
            2 * R::n() - 1 - gate,
            2 * R::n() + gate,
            gate,
            4 * R::n() - 1 - gate,
        ];
        for (wire, (stage_frees, final_frees)) in
            wires
                .into_iter()
                .zip([(true, true), (false, true), (false, true), (true, true)])
        {
            let mut coeffs = alloc::vec![Fp::ZERO; R::num_coeffs()];
            coeffs[wire] = Fp::ONE;
            let unit = sparse::Polynomial::<Fp, R>::from_coeffs(coeffs);
            assert_eq!(unit.revdot(&stage) == Fp::ZERO, stage_frees, "{wire}");
            assert_eq!(unit.revdot(&last) == Fp::ZERO, final_frees, "{wire}");
        }

        // A wire of an ordinary gate past the stage is held to zero by the
        // stage's mask and freed by the final mask.
        let mut coeffs = alloc::vec![Fp::ZERO; R::num_coeffs()];
        coeffs[2 * R::n() - 1 - (gate - 1)] = Fp::ONE;
        let unit = sparse::Polynomial::<Fp, R>::from_coeffs(coeffs);
        assert_ne!(unit.revdot(&stage), Fp::ZERO);
        assert_eq!(unit.revdot(&last), Fp::ZERO);
    }

    #[test]
    fn test_child_routine_zero_constraints() {
        // A routine that only uses a gate and no constraints.
        // This exercises the `.saturating_sub(1)` path in
        // sy::eval's sub-routine y-power initialisation.
        #[derive(Clone)]
        struct MulOnlyRoutine;

        impl Routine<Fp> for MulOnlyRoutine {
            type Input = ();
            type Output = ();
            type Aux<'dr> = ();

            fn execute<'dr, D: Driver<'dr, F = Fp>>(
                &self,
                dr: &mut D,
                _input: Bound<'dr, D, Self::Input>,
                _aux: DriverValue<D, Self::Aux<'dr>>,
            ) -> Result<Bound<'dr, D, Self::Output>> {
                dr.mul(|| unreachable!())?;
                Ok(())
            }

            fn predict<'dr, D: Driver<'dr, F = Fp>>(
                &self,
                _dr: &mut D,
                _input: &Bound<'dr, D, Self::Input>,
            ) -> Result<Prediction<Bound<'dr, D, Self::Output>, DriverValue<D, Self::Aux<'dr>>>>
            {
                Ok(Prediction::Unknown(D::unit()))
            }
        }

        struct TestCircuit;

        impl crate::Circuit<Fp> for TestCircuit {
            type Instance<'source> = ();
            type Witness<'source> = ();
            type Output = ();
            type Aux<'source> = ();

            fn instance<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
                &self,
                _dr: &mut D,
                _instance: DriverValue<D, Self::Instance<'source>>,
            ) -> Result<Bound<'dr, D, Self::Output>> {
                Ok(())
            }

            fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
                &self,
                dr: &mut D,
                _witness: DriverValue<D, Self::Witness<'source>>,
            ) -> Result<WithAux<Bound<'dr, D, Self::Output>, DriverValue<D, Self::Aux<'source>>>>
            {
                dr.routine(MulOnlyRoutine, ())?;
                Ok(WithAux::new((), D::unit()))
            }
        }

        let circuit = into_wiring_object::<_, _, R>(TestCircuit).unwrap();
        let floor_plan = floor_planner::floor_plan(circuit.segment_records());

        // The child routine (index 1) should have zero constraints.
        assert_eq!(
            floor_plan[1].num_constraints, 0,
            "MulOnlyRoutine should have 0 constraints"
        );

        let x = Fp::random(|bytes| rand::rng().fill_bytes(bytes));
        let y = Fp::random(|bytes| rand::rng().fill_bytes(bytes));

        // None of these must panic — previously sy would underflow on `- 1`.
        let sxy = circuit.sxy(x, y, &floor_plan);
        let sx = circuit.sx(x, &floor_plan);
        let sy = circuit.sy(y, &floor_plan);

        assert_eq!(sxy, sx.eval(y));
        assert_eq!(sxy, sy.eval(x));
    }

    /// A stage that allocates values only in a-positions (d = 0) for challenge smuggling.
    ///
    /// Each value is paired with a zero to ensure it lands in an a-coefficient position
    /// when the polynomial is built. This mimics the pattern used for smuggling challenges.
    #[derive(Default)]
    struct ParentAOnlyStage;

    #[derive(ragu_core::gadgets::Gadget, ragu_primitives::io::Write)]
    struct ThreeAOnlyElements<'dr, #[ragu(driver)] D: Driver<'dr>> {
        #[ragu(gadget)]
        a0: Element<'dr, D>,
        #[ragu(gadget)]
        b0: Element<'dr, D>,
        #[ragu(gadget)]
        a1: Element<'dr, D>,
        #[ragu(gadget)]
        b1: Element<'dr, D>,
        #[ragu(gadget)]
        a2: Element<'dr, D>,
        #[ragu(gadget)]
        b2: Element<'dr, D>,
    }

    impl Stage<Fp, R> for ParentAOnlyStage {
        type Parent = ();
        type Witness<'source> = [Fp; 3];
        type OutputKind = <ThreeAOnlyElements<'static, PhantomData<Fp>> as Gadget<
            'static,
            PhantomData<Fp>,
        >>::Kind;

        fn values() -> usize {
            6 // 3 multiplication gates
        }

        fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            dr: &mut D,
            witness: DriverValue<D, Self::Witness<'source>>,
        ) -> Result<Bound<'dr, D, Self::OutputKind>>
        where
            Self: 'dr,
        {
            // Allocate each challenge value followed by zero, which
            // ensures challenges land in a-positions, zeros in d-positions.
            let a0 = Element::alloc(dr, &mut (), witness.as_ref().map(|w| w[0]))?;
            let b0 = Element::zero(dr);
            let a1 = Element::alloc(dr, &mut (), witness.as_ref().map(|w| w[1]))?;
            let b1 = Element::zero(dr);
            let a2 = Element::alloc(dr, &mut (), witness.as_ref().map(|w| w[2]))?;
            let b2 = Element::zero(dr);

            Ok(ThreeAOnlyElements {
                a0,
                b0,
                a1,
                b1,
                a2,
                b2,
            })
        }
    }

    #[derive(Default)]
    struct ChildOfParentAOnlyStage;

    impl Stage<Fp, R> for ChildOfParentAOnlyStage {
        type Parent = ParentAOnlyStage;
        type Witness<'source> = [Fp; 3];
        type OutputKind = <ThreeAOnlyElements<'static, PhantomData<Fp>> as Gadget<
            'static,
            PhantomData<Fp>,
        >>::Kind;

        fn values() -> usize {
            6 // 3 multiplication gates
        }

        fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>>(
            &self,
            dr: &mut D,
            witness: DriverValue<D, Self::Witness<'source>>,
        ) -> Result<Bound<'dr, D, Self::OutputKind>>
        where
            Self: 'dr,
        {
            let a0 = Element::alloc(dr, &mut (), witness.as_ref().map(|w| w[0]))?;
            let b0 = Element::zero(dr);
            let a1 = Element::alloc(dr, &mut (), witness.as_ref().map(|w| w[1]))?;
            let b1 = Element::zero(dr);
            let a2 = Element::alloc(dr, &mut (), witness.as_ref().map(|w| w[2]))?;
            let b2 = Element::zero(dr);

            Ok(ThreeAOnlyElements {
                a0,
                b0,
                a1,
                b1,
                a2,
                b2,
            })
        }
    }

    /// Tests that `StageMask::generator_for_a_coefficient` returns the generator
    /// at the index computed by `StageExt::generator_index_for_a`.
    #[test]
    fn test_generator_for_a_coefficient() {
        let pasta = ragu_pcd::pasta::baked();
        let generators = Pasta::host_generators(pasta);

        // Test via StageMask directly
        let parent_mask = StageMask::<R>::new(
            ParentAOnlyStage::skip_gates(),
            ParentAOnlyStage::num_gates(),
        )
        .unwrap();

        for i in 0..3 {
            let gen_idx = <ParentAOnlyStage as StageExt<Fp, R>>::generator_index_for_a(i);
            let expected_gen = generators.g()[gen_idx];
            let actual_gen = parent_mask.generator_for_a_coefficient(generators, i);
            assert_eq!(actual_gen, expected_gen);
        }

        let child_mask = StageMask::<R>::new(
            ChildOfParentAOnlyStage::skip_gates(),
            ChildOfParentAOnlyStage::num_gates(),
        )
        .unwrap();

        for i in 0..3 {
            let gen_idx = <ChildOfParentAOnlyStage as StageExt<Fp, R>>::generator_index_for_a(i);
            let expected_gen = generators.g()[gen_idx];
            let actual_gen = child_mask.generator_for_a_coefficient(generators, i);
            assert_eq!(actual_gen, expected_gen);
        }
    }

    /// Tests the generator index formula `2n - 1 - skip - i` for both a root
    /// stage and a child stage with non-zero skip.
    #[test]
    fn test_generator_index_edge_cases() {
        assert_eq!(
            <ParentAOnlyStage as StageExt<Fp, R>>::generator_index_for_a(0),
            2 * R::n() - 2
        );
        assert_eq!(
            <ParentAOnlyStage as StageExt<Fp, R>>::generator_index_for_a(2),
            2 * R::n() - 4
        );
        assert_eq!(
            <ChildOfParentAOnlyStage as StageExt<Fp, R>>::generator_index_for_a(0),
            2 * R::n() - 5
        );
        assert_eq!(
            <ChildOfParentAOnlyStage as StageExt<Fp, R>>::generator_index_for_a(2),
            2 * R::n() - 7
        );
    }

    /// Tests that committing to an rx polynomial with values only in a-positions
    /// matches a manual MSM using generators from `generator_index_for_a`.
    #[test]
    fn test_a_wire_commitment_for_challenge_smuggling() {
        let pasta = ragu_pcd::pasta::baked();
        let generators = Pasta::host_generators(pasta);

        let challenges = [Fp::from(42u64), Fp::from(123u64), Fp::from(456u64)];

        let rx: sparse::Polynomial<Fp, R> =
            ChildOfParentAOnlyStage::rx(Fp::ZERO, challenges).unwrap();
        let poly_commitment: EqAffine = rx.commit_to_affine(generators);

        let mut manual_commitment = EqAffine::identity();
        for (i, &challenge) in challenges.iter().enumerate() {
            let idx = <ChildOfParentAOnlyStage as StageExt<Fp, R>>::generator_index_for_a(i);
            let a_gen = generators.g()[idx];
            let contrib = a_gen * challenge;
            manual_commitment = (manual_commitment.to_projective() + contrib).to_affine();
        }

        assert_eq!(
            poly_commitment, manual_commitment,
            "A-wire commitment should match manual computation"
        );
    }

    /// Same as above but for a root stage (no parent, zero skip).
    #[test]
    fn test_a_wire_commitment_via_staging_mechanism() {
        let pasta = ragu_pcd::pasta::baked();
        let generators = Pasta::host_generators(pasta);

        let challenges = [Fp::from(42u64), Fp::from(123u64), Fp::from(456u64)];

        let rx: sparse::Polynomial<Fp, R> = ParentAOnlyStage::rx(Fp::ZERO, challenges).unwrap();
        let poly_commitment: EqAffine = rx.commit_to_affine(generators);

        // Manually compute expected commitment using StageExt::generator_index_for_a.
        let mut manual_commitment = EqAffine::identity();
        for (i, &challenge) in challenges.iter().enumerate() {
            let idx = <ParentAOnlyStage as StageExt<Fp, R>>::generator_index_for_a(i);
            let a_gen = generators.g()[idx];
            manual_commitment = (manual_commitment.to_projective() + a_gen * challenge).to_affine();
        }

        assert_eq!(
            poly_commitment, manual_commitment,
            "Commitment via staging mechanism should match manual computation"
        );
    }
}
