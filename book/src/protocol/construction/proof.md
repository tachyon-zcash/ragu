# Proof {#proof}

An uncompressed proof stores its polynomials in full, so that a parent can fold
and open them and the decider can check them directly. Its contents are an
accumulator, a frontier and auxiliary data.

## Accumulator {#accumulator}

Each side of the cycle has an [accumulator](index.md#accumulator-frontier) with
three components.

| Component | Native | Nested |
|---|---|---|
| revdot claim | $A, B \in \F_p[X]$ with $[A], [B] \in \E_q$ | $A_q, B_q \in \F_q[X]$ with $[A_q], [B_q] \in \E_p$ |
| batched opening | $p \in \F_p[X]$ with $P \in \E_q$, opened at $u$ | $p_q \in \F_q[X]$ with $P_q \in \E_p$, opened at $u_q$ |
| registry restriction | $m(W, x, y)$ and its commitment | $m_q(W, x_q, y_q)$ and its commitment |

The third component is stored as a polynomial. The fuse that made the proof
does not establish that it is the registry's restriction, so until a parent or
the decider tests it, it is a [candidate](batch.md#registry-candidates) for
that restriction.

The values that the accumulator claims are derived from the polynomials and are
not stored:

$$c = \revdot{A}{B}, \qquad v = p(u), \qquad c_q = \revdot{A_q}{B_q}, \qquad v_q = p_q(u_q).$$

The two online polynomials $o_0, o_1$ and their commitments $O_0, O_1$ are
stored with the accumulator. A parent opens them as its left or right slots, and
they are part of no revdot claim.

## Frontier {#frontier}

The [frontier](index.md#accumulator-frontier) holds circuit polynomials and
stage polynomials.

| Side | Circuit Polynomials | Stage Polynomials |
|---|---|---|
| native, 17 | `Hashes`, `ComputeV`, `BindChallenges(0)`, `BindEndoscalar`, `EndoscalingStep(0..=5)` | `Preamble`, `InnerError`, `OuterError`, `Query`, `Eval`, `PointsBinding`, `PointsWalk` |
| nested, 18 | `EndoscalingStep(0..=5)`, `Collapse` | `PointsStage`, `BridgePreamble`, `BridgeHash`, `BridgeSPrime`, `BridgeInnerError`, `BridgeOuterError`, `BridgeAB`, `BridgeQuery`, `BridgeF`, `BridgeEval`, `ChallengeStage` |

Each polynomial is stored with its commitment, $R[\cdot] \in \E_q$ for a native
one and $R_q[\cdot] \in \E_p$ for a nested one. A fuse draws the
[free coefficients](wiring.md#blind-gate) of each uniformly at random, except
those of the three nested stages that the
[stage table](stage_contents.md#nested-stages) lists with fixed ones. A profile
that commits the native stages `points::PreambleStage`,
`points::RegistryWxStage`, `points::AbStage` and `points::FStage` also stores
their polynomials, `PointsPreamble`, `PointsRegistryWx`, `PointsAb` and
`PointsF`.

The [step circuit](setup.md#step-circuit) is not in the frontier. Its trace
depends on no challenge of the fuse after $w$, so the fuse folds the claim about
it into its own accumulator, and the proof keeps neither of the two polynomials
of that trace.

## Auxiliary Data {#auxiliary}

| Field | Content |
|---|---|
| `circuit_id` | native registry index of the step's circuit |
| challenges | $w, y, z, \mu, \mu', x, \alpha, u, \text{pre\_beta} \in \F_p$ |
| `nested_challenges_binding` | a point of $\E_p$, defined with the [challenge stage](stage_contents.md#challenge-stage) |
| digests | `points_digest_y`, `points_digest_x`, `points_digest_u` $\in \F_p$, the [digests](walks.md#fixing-order) of the step's own nested commitments |
| `bridge_alpha` | an element of $\F_q$ whose square is the $\v{a}_0$ of the `BridgeAB` stage |

The proof has no field for a header. Its output header is recomputed from the
data that a `Pcd` carries beside the proof, and its input headers and online
openings entered the claim about its step circuit, which its own fuse folded.
The [`preamble`](stage_contents.md#native-preamble) stage, which the frontier
keeps, still holds a copy of all three headers and of the openings.

## Stored and Derived {#stored-derived}

Every commitment in the proof is redundant with its polynomial, and the
[decider](decider.md#decider-checks) checks it against that polynomial. In
practice, the prover forms some of the commitments without committing.

- $[A]$ is formed as a linear combination of the children's commitments and of
  $R[\texttt{Application}]$, $R[\texttt{ApplicationStage}]$ and
  $[a_\star]$, and $[B]$ by committing $B$.
- $P$ and $P_q$ are the outputs of the two [walks](walks.md), not commitments
  computed from $p$ and $p_q$.

One polynomial is derived: $r_q[\texttt{BridgeAB}]$ is the
[stage polynomial](staging.md#stage-polynomial) over $[A]$ and $[B]$ with
$\v{a}_0 = \texttt{bridge\_alpha}^2$.[^whysquared] In a profile that commits
`points::AbStage`, the stage also holds $R[\texttt{PointsAb}]$.
The stage holds nothing but commitments that the proof already has, so storing
`bridge_alpha` is enough to rebuild its polynomial.

[^whysquared]: The code gives each derived bridge stage a distinct power of
    `bridge_alpha`. `BridgeAB` is the only such stage, and takes the second
    power.

The proof does not store the quotient polynomials $f$ and $f_q$ of the
[batched openings](batch.md#batch-structure), or the
[restrictions](batch.md#registry-chain) `registry_wx0`, `registry_wx1` and
`registry_wy` of either side, or the two polynomials of the step circuit's
trace, or the fuse's [randomizers](claims.md#randomizer). Those exist only
during the fuse.

A Standard proof holds one `BindChallenges` polynomial, six native and six
nested `EndoscalingStep` polynomials, with matching commitments.

## Native Unified Instance {#native-unified}

The native internal circuits share one public instance, the native **unified
instance**, of $28$ **slots** and $42$ wires $U_1, \dots, U_{42}$. A point takes
two wires. Each slot is covered by exactly one circuit, which computes or
receives it. Coverage alone does not constrain a received value to the
commitment it names.

| Slot | Wires | Value | Covered By |
|---|---|---|---|
| `bridge_preamble_commitment` | 1, 2 | $R_q[\texttt{BridgePreamble}]$ | `hashes` |
| `bridge_hash_commitment` | 3, 4 | $R_q[\texttt{BridgeHash}]$ | `hashes` |
| `w` | 5 | $w$ | `hashes` |
| `bridge_s_prime_commitment` | 6, 7 | $R_q[\texttt{BridgeSPrime}]$ | `hashes` |
| `y`, `z` | 8, 9 | $y$, $z$ | `hashes` |
| `bridge_inner_error_commitment` | 10, 11 | $R_q[\texttt{BridgeInnerError}]$ | `hashes` |
| `mu` | 12 | $\mu$ | `hashes` |
| `bridge_outer_error_commitment` | 13, 14 | $R_q[\texttt{BridgeOuterError}]$ | `hashes` |
| `mu_prime` | 15 | $\mu'$ | `hashes` |
| `c` | 16 | $c$ | `hashes` |
| `bridge_ab_commitment` | 17, 18 | $R_q[\texttt{BridgeAB}]$ | `hashes` |
| `x` | 19 | $x$ | `hashes` |
| `bridge_query_commitment` | 20, 21 | $R_q[\texttt{BridgeQuery}]$ | `hashes` |
| `alpha` | 22 | $\alpha$ | `hashes` |
| `bridge_f_commitment` | 23, 24 | $R_q[\texttt{BridgeF}]$ | `hashes` |
| `u` | 25 | $u$ | `hashes` |
| `bridge_eval_commitment` | 26, 27 | $R_q[\texttt{BridgeEval}]$ | `hashes` |
| `pre_beta` | 28 | $\text{pre\_beta}$ | `hashes` |
| `v` | 29 | $v$ | `compute_v` |
| `nested_challenges_binding` | 30, 31 | see [challenge stage](stage_contents.md#challenge-stage) | `bind_challenges[0]` |
| `nested_p_commitment` | 32, 33 | $P_q$ | `bind_endoscalar` |
| `nested_a_commitment` | 34, 35 | $[A_q]$ | `bind_endoscalar` |
| `nested_b_commitment` | 36, 37 | $[B_q]$ | `bind_endoscalar` |
| `nested_registry_xy_commitment` | 38, 39 | $[m_q(W, x_q, y_q)]$ | `bind_endoscalar` |
| `points_digest_y` | 40 | the [digest](walks.md#fixing-order) of the points fixed before $y$ | `bind_endoscalar` |
| `points_digest_x` | 41 | the digest of the points fixed before $x$ | `bind_endoscalar` |
| `points_digest_u` | 42 | the digest of the points fixed before $u$ | `bind_endoscalar` |

In particular, `hashes` exposes `bridge_hash_commitment` without absorbing
it. Before $y$, `BridgeSPrime` fixes the native preamble's copy of its
coordinates. Native `collapse` equates that copy with the unified point. A
parent's native `collapse`, or the terminal verifier for a root, binds that point to
the `BridgeHash` stage commitment.

`hashes` reads the three digests and absorbs each of them into its transcript.
A profile that does not set `NATIVE_POINTS_DIGESTED` sets the digests to zero
and does not absorb them.

The instance polynomial of a circuit whose public output is this instance alone
is

$$k_{\text{uni}}(Y) = \text{Horner}_Y[U_1, \dots, U_{42}, 0, 1].$$

The zero before the trailing one is a suffix. It distinguishes an internal
circuit from a step circuit, in which the coefficient of $Y^1$ is a header
suffix and is never zero.

One circuit writes more than the instance. The public output of `hashes` also
carries the output header of its fuse and the domain point
$\omega_{\text{id}}$ of the fuse's `circuit_id`:

$$k_{\text{bridge}}(Y) = \text{Horner}_Y[U_1, \dots, U_{42}, \text{hdr}_O, \omega_{\text{id}}, 0, 1].$$

These are the header and the index that the fuse's own
[application claim](claims.md#native-targets) was folded with. A parent has its
own copies of them, as an input header of its step and as the child's index,
and binds the copies to this instance when it folds the child's `hashes`
claim. Each header is thus checked once by the fuse that produced it and once
by the fuse that consumes it.

The target of a `compute_v` claim is carried separately, as $k_{\text{cv}}$,
because a profile can add to that circuit's public output. The standard profile
adds nothing, so that

$$k_{\text{cv}}(Y) = k_{\text{uni}}(Y).$$

A parent holds each child's instance in its `preamble` stage. We write $U^{(i)}$
for the wires of child $i$'s instance and give the slots of that instance the
same superscript, as in $w^{(i)}$, $c^{(i)}$ and $v^{(i)}$.

## Nested Unified Instance {#nested-unified}

The nested `Collapse` circuit uses the nested
unified instance, of five scalars and $12$ points of $\E_q$.

| Slot | Value | Constrained By |
|---|---|---|
| `c` | $c_q$ | `Collapse` |
| `v` | $v_q$ | `Collapse` |
| `x`, `y`, `u` | $x_q$, $y_q$, $u_q$ | `Collapse` |
| `exported` | $E_0, \dots, E_{11}$ | `Collapse` |

The exported points are the native commitments that a parent's nested walk
consumes. The bridge stages of this fuse hold each of them except $P$, which is
the output of this fuse's own nested walk.

| $j$ | $E_j$ | Bound Stage Value |
|---|---|---|
| 0 | $R[\texttt{Preamble}]$ | `BridgeSPrime.native_preamble` |
| 1 | $R[\texttt{InnerError}]$ | `BridgeInnerError.native_inner_error` |
| 2 | $R[\texttt{OuterError}]$ | `BridgeOuterError.native_outer_error` |
| 3 | $R[\texttt{Query}]$ | `BridgeQuery.native_query` |
| 4 | $R[\texttt{Eval}]$ | `BridgeEval.native_eval` |
| 5 | $[A]$ | `BridgeAB.a` |
| 6 | $[B]$ | `BridgeAB.b` |
| 7 | $[m(W, x, y)]$ | `BridgeQuery.registry_xy` |
| 8 | $P$ | the last interstitial of `PointsStage` |
| 9 | $R[\texttt{PointsBinding}]$ | `BridgePreamble.native_points_binding` |
| 10, 11 | $O_0$, $O_1$ | `BridgePreamble.online_commitments` |

A profile that commits more native points stages exports their commitments
after $R[\texttt{PointsBinding}]$, in [rx order](setup.md#rx-order), and
before $O_0$ and $O_1$.

With each point written as its two coordinates,

$$k_q(Y) = \text{Horner}_Y[c_q, v_q, x_q, y_q, u_q, E_0, \dots, E_{11}, 1].$$

There is no zero suffix, because the nested registry holds no step circuit.

A parent holds each child's nested instance in its `BridgePreamble` stage, as
$c_q^{(i)}, v_q^{(i)}, x_q^{(i)}, y_q^{(i)}, u_q^{(i)}$ and
$E^{(i)}_0, \dots, E^{(i)}_{11}$.
