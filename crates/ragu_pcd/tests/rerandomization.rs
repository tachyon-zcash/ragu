#![cfg(not(ragu_pcd_fast_tests))]

use ragu_circuits::polynomials::WalletRank;
use ragu_core::{
    Cycle, Result,
    drivers::{Driver, DriverValue},
    gadgets::{Bound, Kind},
    maybe::Maybe,
    pasta::{Fp, Pasta},
};
use ragu_pcd::{
    ApplicationBuilder,
    header::{Header, Padding, Suffix},
    step::{Encoded, Index, Oracles, Step},
};
use ragu_primitives::{
    Element,
    allocator::{Allocator, Standard},
};
use rand::{SeedableRng, rngs::StdRng};
use udon::field::Field;

// Header A (suffix 0) - unit data
struct HeaderA;

impl<F: Field> Header<F> for HeaderA {
    const SUFFIX: Suffix = Suffix::new(0);
    type OnlinePolyCommit = (Padding, Padding);
    type Data = ();
    type Output = ();
    fn encode<'dr, D: Driver<'dr, F = F>, A: Allocator<'dr, D>>(
        _: &mut D,
        _: &mut A,
        _: DriverValue<D, Self::Data>,
    ) -> Result<Bound<'dr, D, Self::Output>> {
        Ok(())
    }
}

// Header with real data (suffix 2) - carries a field element
struct HeaderWithData;

impl Header<Fp> for HeaderWithData {
    const SUFFIX: Suffix = Suffix::new(2);
    type OnlinePolyCommit = (Padding, Padding);
    type Data = Fp;
    type Output = Kind![Fp; Element<'_, _>];
    fn encode<'dr, D: Driver<'dr, F = Fp>, A: Allocator<'dr, D>>(
        dr: &mut D,
        allocator: &mut A,
        witness: DriverValue<D, Self::Data>,
    ) -> Result<Bound<'dr, D, Self::Output>> {
        Element::alloc(dr, allocator, witness)
    }
}

// Step that produces HeaderWithData from trivial inputs
struct StepWithData;
impl Step<Pasta> for StepWithData {
    const INDEX: Index = Index::new(0);
    type Witness<'source> = Fp;
    type Aux<'source> = ();
    type Left = ();
    type Right = ();
    type Output = HeaderWithData;
    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = Fp>, const HEADER_SIZE: usize>(
        &self,
        dr: &mut D,
        _: &mut Oracles<'_, 'dr, D, Pasta, Self>,
        witness: DriverValue<D, Self::Witness<'source>>,
        left: DriverValue<D, ()>,
        right: DriverValue<D, ()>,
    ) -> Result<(
        (
            Encoded<'dr, D, Self::Left, HEADER_SIZE>,
            Encoded<'dr, D, Self::Right, HEADER_SIZE>,
            Encoded<'dr, D, Self::Output, HEADER_SIZE>,
        ),
        DriverValue<D, <Self::Output as Header<Fp>>::Data>,
        DriverValue<D, Self::Aux<'source>>,
    )> {
        let allocator = &mut Standard::new();
        let left = Encoded::new(dr, allocator, left)?;
        let right = Encoded::new(dr, allocator, right)?;
        let output = Encoded::new(dr, allocator, witness.clone())?;
        Ok(((left, right, output), witness, D::unit()))
    }
}

// Step0: () , ()  -> HeaderA
struct Step0;
impl<C: Cycle> Step<C> for Step0 {
    const INDEX: Index = Index::new(0);
    type Witness<'source> = ();
    type Aux<'source> = ();
    type Left = ();
    type Right = ();
    type Output = HeaderA;
    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = C::CircuitField>, const HEADER_SIZE: usize>(
        &self,
        dr: &mut D,
        _: &mut Oracles<'_, 'dr, D, C, Self>,
        _: DriverValue<D, Self::Witness<'source>>,
        left: DriverValue<D, ()>,
        right: DriverValue<D, ()>,
    ) -> Result<(
        (
            Encoded<'dr, D, Self::Left, HEADER_SIZE>,
            Encoded<'dr, D, Self::Right, HEADER_SIZE>,
            Encoded<'dr, D, Self::Output, HEADER_SIZE>,
        ),
        DriverValue<D, <Self::Output as Header<C::CircuitField>>::Data>,
        DriverValue<D, Self::Aux<'source>>,
    )> {
        let allocator = &mut Standard::new();
        let left = Encoded::new(dr, allocator, left)?;
        let right = Encoded::new(dr, allocator, right)?;
        let output = Encoded::from_gadget(());
        Ok(((left, right, output), D::unit(), D::unit()))
    }
}

struct Step1;
impl<C: Cycle> Step<C> for Step1 {
    const INDEX: Index = Index::new(1);
    type Witness<'source> = ();
    type Aux<'source> = ();
    type Left = HeaderA;
    type Right = HeaderA;
    type Output = HeaderA;
    fn witness<'dr, 'source: 'dr, D: Driver<'dr, F = C::CircuitField>, const HEADER_SIZE: usize>(
        &self,
        dr: &mut D,
        _: &mut Oracles<'_, 'dr, D, C, Self>,
        _: DriverValue<D, Self::Witness<'source>>,
        left: DriverValue<D, ()>,
        right: DriverValue<D, ()>,
    ) -> Result<(
        (
            Encoded<'dr, D, Self::Left, HEADER_SIZE>,
            Encoded<'dr, D, Self::Right, HEADER_SIZE>,
            Encoded<'dr, D, Self::Output, HEADER_SIZE>,
        ),
        DriverValue<D, <Self::Output as Header<C::CircuitField>>::Data>,
        DriverValue<D, Self::Aux<'source>>,
    )> {
        let allocator = &mut Standard::new();
        let left = Encoded::new(dr, allocator, left)?;
        let right = Encoded::new(dr, allocator, right)?;
        let output = Encoded::from_gadget(());
        Ok(((left, right, output), D::unit(), D::unit()))
    }
}

#[test]
fn rerandomization_flow() {
    let pasta = ragu_pcd::pasta::baked_aggregator();
    let app = ApplicationBuilder::<Pasta, WalletRank, 4>::new()
        .register(Step0)
        .unwrap()
        .register(Step1)
        .unwrap()
        .finalize(pasta)
        .unwrap();

    let mut rng = StdRng::seed_from_u64(1234);

    let (seeded, _) = app.seed(&mut rng, Step0, ()).unwrap();
    assert!(app.verify_differential(&seeded, &mut rng).unwrap());

    // Rerandomize
    let seeded = app.rerandomize(seeded, &mut rng).unwrap();
    assert!(app.verify_differential(&seeded, &mut rng).unwrap());

    let (fused, _) = app
        .fuse(&mut rng, Step1, (), seeded.clone(), seeded)
        .unwrap();
    assert!(app.verify_differential(&fused, &mut rng).unwrap());

    let fused = app.rerandomize(fused, &mut rng).unwrap();
    assert!(app.verify_differential(&fused, &mut rng).unwrap());
}

#[test]
fn multiple_rerandomizations_all_verify() {
    let pasta = ragu_pcd::pasta::baked_aggregator();
    let app = ApplicationBuilder::<Pasta, WalletRank, 4>::new()
        .register(Step0)
        .unwrap()
        .finalize(pasta)
        .unwrap();

    let mut rng = StdRng::seed_from_u64(9999);

    let (original, _) = app.seed(&mut rng, Step0, ()).unwrap();
    assert!(app.verify_differential(&original, &mut rng).unwrap());

    // Rerandomize multiple times - each should verify
    let rerand1 = app.rerandomize(original.clone(), &mut rng).unwrap();
    assert!(app.verify_differential(&rerand1, &mut rng).unwrap());

    let rerand2 = app.rerandomize(original.clone(), &mut rng).unwrap();
    assert!(app.verify_differential(&rerand2, &mut rng).unwrap());

    // Rerandomize an already rerandomized proof
    let rerand3 = app.rerandomize(rerand1, &mut rng).unwrap();
    assert!(app.verify_differential(&rerand3, &mut rng).unwrap());
}

#[test]
fn rerandomization_preserves_header_data() {
    let pasta = ragu_pcd::pasta::baked_aggregator();
    let app = ApplicationBuilder::<Pasta, WalletRank, 4>::new()
        .register(StepWithData)
        .unwrap()
        .finalize(pasta)
        .unwrap();

    let mut rng = StdRng::seed_from_u64(4321);

    // Use a non-trivial data value
    let test_data = Fp::from(123456789u64);

    let (original, _) = app.seed(&mut rng, StepWithData, test_data).unwrap();
    assert!(app.verify_differential(&original, &mut rng).unwrap());

    let rerandomized = app.rerandomize(original.clone(), &mut rng).unwrap();
    assert!(app.verify_differential(&rerandomized, &mut rng).unwrap());

    // Header data should be preserved (non-unit comparison)
    assert_eq!(
        *original.data(),
        *rerandomized.data(),
        "rerandomization should preserve header data"
    );
    assert_eq!(
        *rerandomized.data(),
        Fp::from(123456789u64),
        "header data should match original value"
    );
}

#[test]
fn rerandomized_fused_proof_verifies() {
    let pasta = ragu_pcd::pasta::baked_aggregator();
    let app = ApplicationBuilder::<Pasta, WalletRank, 4>::new()
        .register(Step0)
        .unwrap()
        .register(Step1)
        .unwrap()
        .finalize(pasta)
        .unwrap();

    let mut rng = StdRng::seed_from_u64(7777);

    // Create two seeded proofs
    let (left, _) = app.seed(&mut rng, Step0, ()).unwrap();
    let (right, _) = app.seed(&mut rng, Step0, ()).unwrap();

    // Fuse them
    let (fused, _) = app.fuse(&mut rng, Step1, (), left, right).unwrap();
    assert!(app.verify_differential(&fused, &mut rng).unwrap());

    // Rerandomize the fused proof
    let rerandomized = app.rerandomize(fused, &mut rng).unwrap();
    assert!(
        app.verify_differential(&rerandomized, &mut rng).unwrap(),
        "rerandomized fused proof should verify"
    );
}
