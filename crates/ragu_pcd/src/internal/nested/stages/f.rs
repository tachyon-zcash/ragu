//! F stage for nested fuse operations: the native $f$ commitment, the
//! commitment of the step's own native batch randomizer, and the commitment
//! of the native points stage holding $F_n$.

use core::marker::PhantomData;

use ragu_circuits::polynomials::Rank;
use ragu_core::{
    Result,
    drivers::{Driver, DriverValue},
    gadgets::{Bound, Gadget, Kind},
    maybe::Maybe,
};
use ragu_primitives::{Point, io::Write, vec::FixedVec};
use udon::curve::EndomorphismAffine as Affine;

use crate::profile::Profile;

/// Number of curve points in this stage.
const NUM: usize = 3;

/// Witness data for this bridge stage.
pub struct Witness<C: Affine, P: Profile> {
    pub native_f: C,
    /// Commitment of the native points stage holding the nested
    /// `registry_xy` commitment and $F_n$, fixed here before $u$ is
    /// squeezed, in a profile that commits the stage.
    pub native_points_f: FixedVec<C, crate::internal::native::NumPointsRounds<P>>,
    /// Commitment of the step's own native batch randomizer, a polynomial
    /// with uniformly random coefficients that the batch folds into $p$
    /// after $f$.
    pub native_mask: C,
}

/// Prover-internal output gadget for this bridge stage.
///
/// This is stage communication data, not part of the circuit's
/// public instance.
#[derive(Gadget, Write)]
pub struct Output<'dr, D: Driver<'dr>, C: Affine<Base = D::F>, P: Profile> {
    #[ragu(gadget)]
    pub native_f: Point<'dr, D, C>,
    #[ragu(gadget)]
    pub native_points_f: FixedVec<Point<'dr, D, C>, crate::internal::native::NumPointsRounds<P>>,
    #[ragu(gadget)]
    pub native_mask: Point<'dr, D, C>,
}

#[derive(Default)]
pub struct Stage<C: Affine, R, P> {
    _marker: PhantomData<(C, R, P)>,
}

impl<C: Affine, R: Rank, P: Profile> ragu_circuits::staging::Stage<C::Base, R> for Stage<C, R, P> {
    type Parent = super::query::Stage<C, R, P>;
    type Witness<'source> = &'source Witness<C, P>;
    type OutputKind = Kind![C::Base; Output<'_, _, C, P>];

    fn values() -> usize {
        (NUM - 1
            + <crate::internal::native::NumPointsRounds<P> as ragu_primitives::vec::Len>::len())
            * 2
    }

    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = C::Base>>(
        &self,
        dr: &mut D,
        witness: DriverValue<D, Self::Witness<'source>>,
    ) -> Result<Bound<'dr, D, Self::OutputKind>>
    where
        Self: 'dr,
    {
        Ok(Output {
            native_f: Point::alloc(dr, witness.as_ref().map(|w| w.native_f))?,
            native_points_f: FixedVec::try_from_fn(|i| {
                Point::alloc(dr, witness.as_ref().map(|w| w.native_points_f[i]))
            })?,
            native_mask: Point::alloc(dr, witness.as_ref().map(|w| w.native_mask))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use ragu_core::pasta::EqAffine;

    use super::*;
    use crate::{
        internal::tests::{R, assert_stage_values},
        profile::Standard,
    };

    #[test]
    fn stage_values_matches_wire_count() {
        assert_stage_values(&Stage::<EqAffine, R, Standard>::default());
    }
}
