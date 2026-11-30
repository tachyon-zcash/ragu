//! Digests of the step's own nested commitments.
//!
//! A step commits ten nested polynomials of its own between the challenges:
//! the registry's restrictions, the fold and batch randomizers, the nested
//! accumulator's $A_n$ and $B_n$ and the nested quotient. Each must be fixed
//! before a challenge: the first group before $y$, the second before $x$ and
//! the third before $u$ (see [`points`]).
//!
//! A profile can fix each group with a stage of its own, whose commitment
//! the next bridge stage carries into the transcript. A profile that sets
//! [`Profile::NATIVE_POINTS_DIGESTED`] holds all three groups in the walk
//! stage, which is committed after the last challenge, and fixes each group
//! by a **digest** instead: a Poseidon hash of the group's points, which the
//! transcript absorbs before the challenge. The points are coordinates in
//! the circuit field, so the hash is native arithmetic.
//!
//! One sponge under [`TAG`] absorbs the groups in order and is squeezed
//! after each, so a digest also depends on the groups before it. The
//! `bind_endoscalar` circuit, which loads the walk stage, computes the three
//! digests from the stage's wires and provides them as the
//! [`points_digest_y`], [`points_digest_x`] and [`points_digest_u`] slots of
//! the unified instance. The circuits that replay the transcript read those
//! slots and absorb them.
//!
//! [`points`]: super::stages::points
//! [`Profile::NATIVE_POINTS_DIGESTED`]: crate::profile::Profile::NATIVE_POINTS_DIGESTED
//! [`points_digest_y`]: super::unified::Output::points_digest_y
//! [`points_digest_x`]: super::unified::Output::points_digest_x
//! [`points_digest_u`]: super::unified::Output::points_digest_u

use alloc::vec::Vec;

use ragu_core::{
    Cycle, PoseidonPermutation, Result,
    drivers::{Driver, emulator::Emulator},
    maybe::Maybe,
};
use ragu_primitives::{Element, GadgetExt, Point};
use udon::curve::EndomorphismAffine as Affine;

use crate::{internal::transcript::Transcript, profile::Profile};

/// The domain tag of the digests' sponge.
pub const TAG: &[u8] = b"ragu-points-v1";

/// The number of digests: one per group of points, in the order of the
/// challenges the groups are fixed before, $y$, $x$ and $u$.
pub const NUM: usize = 3;

/// The digests of `groups`, one per group: the sponge absorbs each group's
/// points, $x$ coordinate then $y$, and is squeezed after the group.
pub fn digests<'dr, D: Driver<'dr>, P: PoseidonPermutation<D::F>, C: Affine<Base = D::F>>(
    dr: &mut D,
    params: &'dr P,
    groups: &[Vec<Point<'dr, D, C>>],
) -> Result<Vec<Element<'dr, D>>> {
    let mut transcript = Transcript::new(dr, params, TAG)?;
    groups
        .iter()
        .map(|group| {
            for point in group {
                point.write(dr, &mut transcript)?;
            }
            transcript.challenge(dr)
        })
        .collect()
}

/// Absorbs `digest` into the fuse's `transcript`, in a profile that binds
/// the step's own nested commitments by digests; a no-op otherwise. Every
/// replay of the transcript calls this after it absorbs the bridge
/// commitment of the digest's round and before it squeezes the challenge.
pub fn absorb<'dr, D: Driver<'dr>, P: PoseidonPermutation<D::F>, Pr: Profile>(
    dr: &mut D,
    transcript: &mut Transcript<'dr, D, P>,
    digest: &Element<'dr, D>,
) -> Result<()> {
    if Pr::NATIVE_POINTS_DIGESTED {
        digest.write(dr, transcript)?;
    }
    Ok(())
}

/// The digests of `groups` as field elements, computed outside a circuit:
/// what the prover and the verifiers absorb. A prover that has only the
/// first groups so far gets their digests, which later groups do not
/// change.
pub fn digests_of<C: Cycle>(
    params: &C::Params,
    groups: &[Vec<C::NestedCurve>],
) -> Result<Vec<C::CircuitField>> {
    let mut dr = Emulator::execute();
    let groups = groups
        .iter()
        .map(|group| {
            group
                .iter()
                .map(|&point| Point::constant(&mut dr, point))
                .collect::<Result<Vec<_>>>()
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(digests(&mut dr, C::circuit_poseidon(params), &groups)?
        .into_iter()
        .map(|digest| *digest.value().take())
        .collect())
}
