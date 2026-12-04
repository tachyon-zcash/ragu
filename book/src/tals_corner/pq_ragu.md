# PQ Ragu

## Quantum-vulnerable components

1. **Commitments**: Pedersen vector commitments on the Pallas/Vesta curves.
2. **Openings**: Bulletproofs-style IPA.
3. **Accumulation**: split accumulation folds claims about those commitments.
4. **Curve cycle**: nested commitments and endoscalars.

## PQ Ragu

Some design considerations to keep in mind:

- **Field**: The Goldilocks field $2^{64} - 2^{32} + 1$ fits into a machine
  word and supports large radix-2 FFTs for WHIR and FRI.
- **Extension Field**: Size the extension field we sample challenges from
  depending on the soundness target.
- **Arithmetization**: If we keep the trace and wiring arithmetization, we'd be
  able to keep per-circuit floor planning and routine memoization within a
  circuit.
- **PCS**: An open question (WHIR, Akita). Ragu combines a circuit's
  multiplication-gate and linear wiring constraints into a single revdot claim.
  We reduce that claim to a few polynomial evaluation claims and prove the
  openings with some PCS.
- **Accumulation Scheme**: A hash-based backend also needs a recursion protocol
  that accumulates child proofs.

## Lattices versus hashes

We may want to stay with **lattices** to keep most of our design, primarily the
Halo 2-style accumulation that was designed with homomorphism in mind.

The alternative in the **hash** setting would be a multivariate sum-check
prover over binary fields. For witness commitment, maybe we'd consider
"one-shot commit-and-prove" in place of partial trace commitments (stages): a
step's whole witness is committed once up front and constraints are proved
through multivariate sum-check arguments. Anything computed from a challenge
would be checked in the next step, since a step's single commitment must exist
before its challenge does.
