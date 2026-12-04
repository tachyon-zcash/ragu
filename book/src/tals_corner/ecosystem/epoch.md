# Epoch

Hash-based STARK over binary fields (arithmetization similar to Binius64),
using multi-chiplet R1CS with cross-chiplet communication, Flock's batch R1CS
proving, and a WHIR PCS. It is intended either as an Ironwood PQ variant in a
new pool, or as an in-place replacement within the existing Ironwood pool.

- A single witness is committed up front entirely, and constraints are proved
  through multivariate sum-check arguments.
- Circuits already built include hash chiplets, lattice chiplets, low-level
  bitwise components, and auxiliary chiplets for arithmetic.
- Proof size is less than 100 KB with 128-bit security.
