# Kishu

[Kishu](https://zcash.github.io/pqzcash/) is a draft post-quantum PCD scheme
modelled on Ragu, from the pqzcash study. It keeps Ragu's PCD arrangement and
split accumulation, and replaces the arithmetization
([BitZ](https://eprint.iacr.org/2026/2141)-style) and the commitment scheme
([Akita](https://layerzero.network/blog/introducing-akita)). It accumulates
with Akita's own fold, which is Ragu-style split accumulation carried over to
lattice commitments.

- $2^{64} - 59$ prime field, with a quadratic extension for sum-checks.
- **BitZ**: a PCS with Ligerito as the underlying commitment scheme. BitZ packs
  the witness bits into elements of $\F_{2^{128}}$, commits to them with
  hash-based Ligerito, and turns each evaluation claim about the original
  polynomial into a claim about those committed bits.
- **Akita**: a lattice-based PCS from LayerZero, resting on Module-SIS.
  LayerZero reports proofs of 65–80 KB, against 200 KB or more for hash-based
  schemes.

## Performance

- **Kishu**: ~75 KB proof size and ~100 ms for a Tachyon transaction with one
  spend and one output. It packs the transaction's six proof-tree nodes into
  one step, and gets zero knowledge from a masking fold paid once per
  transaction.
- **BitZ + ARC**: ~550 KB proof and ~1.2 s, since it pays for hashing in the
  circuit to verify Merkle paths.
- **Flock + ARC**: there is an inverse relationship where, as proof size
  decreases, the prover time increases.

For Flock + ARC, the [PCS frontier] models this trade-off per merge, on one
core at its default 147-bit floor:

| Code rate | Proof size | Prover |
| --------- | ---------- | ------ |
| $1/2$     | 620 KB     | 0.42 s |
| $1/4$     | 332 KB     | 0.31 s |
| $1/8$     | 240 KB     | 0.35 s |
| $1/16$    | 195 KB     | 0.47 s |
| $1/32$    | 171 KB     | 0.74 s |
| $1/64$    | 148 KB     | 1.24 s |

## Code rate and quantum security bits

Code rate $1/x$ means the Reed–Solomon codeword is $x$ times the polynomial's
coefficient capacity. At rate $1/8$, for example, a polynomial with room for
$2^{13} = 8192$ coefficients is encoded as $2^{16} = 65{,}536$ evaluations. The
extra redundancy lets WHIR use fewer queries, at the cost of more encoding and
hashing work for the prover.

In the lattice setting, 147 quantum security bits in Akita translates to ~162
classical bits. In the hash setting, classical bits roughly translate to
quantum bits.

[PCS frontier]: https://zcash.github.io/pqzcash/proof-systems/pcs-frontier.html
