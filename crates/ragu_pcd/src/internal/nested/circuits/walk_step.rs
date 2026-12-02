//! Checks one batch of the nested Horner walk over native commitments.
//!
//! Each circuit loads the endoscalar and points stages unenforced and
//! reserves the intervening bridge hash stage. The index selects a batch
//! of the profile's [configured width](crate::profile::Profile::NESTED_ENDOSCALINGS_PER_STEP).
//! The last batch consumes the remaining inputs.
//!
//! The first batch starts at the committed initial point. Each later
//! batch starts at the previous interstitial. The circuit repeatedly
//! scales the accumulator by the staged endoscalar and adds the next
//! point, checks the incomplete additions' denominators are nonzero,
//! and equates the result to the interstitial for this batch.
//!
//! The circuit has an empty public instance. The nested
//! [`revdot_fold`](super::revdot_fold) checks the shared point and
//! endoscalar contracts and binds those values to the bridge stages and
//! challenge.

use super::super::{Endoscalings, NumPoints, stages::bridge_hash};
use crate::internal::endoscalar;

/// A circuit checking one step of the nested walk.
pub type Circuit<C, R, P> =
    endoscalar::EndoscalingStep<C, R, NumPoints<P>, Endoscalings<P>, bridge_hash::Stage<C>>;

/// The witness for a nested walk step.
pub type Witness<'source, C, P> =
    endoscalar::EndoscalingStepWitness<'source, C, NumPoints<P>, Endoscalings<P>>;
