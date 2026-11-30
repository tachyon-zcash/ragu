# Fuse {#fuse}

The procedure of [`Application::fuse`](ragu_pcd::Application::fuse) follows the
[rounds](protocol.md#rounds) of the protocol.

The inputs are a registered step with its witness, two children
$(\pi^{(0)}, \delta^{(0)})$ and $(\pi^{(1)}, \delta^{(1)})$, each a proof with
the data of its output header, and a source of randomness. The output is a proof
$\pi$ with the data of the step's output header.

The **stage of** a list of contents is the
[stage polynomial](staging.md#stage-polynomial) over those contents with fresh
uniformly random [free coefficients](wiring.md#blind-gate). When a value of
$\v{a}_0$ is given instead, the other two free coefficients are zero. The
**trace of** a circuit is its assembled polynomial, which also takes fresh
random free coefficients. A commitment is computed from its polynomial unless
stated otherwise.

## Procedure {#procedure}

For the prover's messages, transcript challenges, and verifier checks on both
curves, see the [detailed Fuse PIOP](../iop.md).

### Before the First Round {#fuse-start}

1. Reject unless both children are [well formed](proof.md#stored-derived).
2. Sample `bridge_alpha` from $\F_q$. Sample the
   [fold randomizers](claims.md#randomizer) $a_\star$, $b_\star$, $a_{q,\star}$,
   $b_{q,\star}$ and the [batch randomizers](batch.md#batch-randomizer)
   $p_\star$, $p_{q,\star}$, every coefficient uniformly at random, with their
   commitments and the targets $c_\star = \revdot{a_\star}{b_\star}$ and
   $c_{q,\star} = \revdot{a_{q,\star}}{b_{q,\star}}$. Start the
   [transcript](cycle.md#transcript).

### Round 1 {#fuse-round-1}

3. Set `circuit_id` to the step's registry index, $\text{hdr}_L$ to
   $\text{hdr}(\delta^{(0)})$ and $\text{hdr}_R$ to $\text{hdr}(\delta^{(1)})$.
4. Run the step's first phase to obtain $o_0$, $o_1$ and the staged values.
   Reject if either online polynomial is zero or has more than $4n$
   coefficients, or if the step stages other than the number of values it
   declares. Set $r[\texttt{ApplicationStage}]$ to the stage of the staged
   values.
5. Set $r[\texttt{PointsBinding}]$ to the stage of the children's nested
   commitments, $22$ per child. A profile that commits `points::PreambleStage`
   places $14$ per child in $r[\texttt{PointsBinding}]$ and the rest in
   $r[\texttt{PointsPreamble}]$.
6. Set $r_q[\texttt{BridgePreamble}]$ to the
   [stage](stage_contents.md#bridge-preamble) of this fuse's native commitments
   so far and of the two children. Set $r_q[\texttt{BridgeHash}]$ to the stage
   of $O_1$ with $\v{a}_0 = 0$.
7. Absorb $R_q[\texttt{BridgePreamble}]$ and squeeze $w$.

### Round 2 {#fuse-round-2}

8. Run the step circuit with $\zeta = w$. Set $r[\texttt{Application}]$ to its
   trace and record $\text{hdr}_O$ and the six openings. Reject if the circuit
   encodes input headers other than $\text{hdr}_L$ and $\text{hdr}_R$.
9. Set $r[\texttt{Preamble}]$ to the [stage](stage_contents.md#native-preamble)
   of the two children and of the fuse's own $\text{hdr}_O$, `circuit_id`,
   openings and `BridgeHash` commitment coordinates.
10. Compute $m(w, x^{(i)}, Y)$ and $m_q(w_q, x_q^{(i)}, Y)$ for both children,
    with their commitments.
11. Compute `points_digest_y`, the [digest](walks.md#fixing-order) of the two
    nested commitments, $[a_{q,\star}]$ and $[b_{q,\star}]$. Set
    $r_q[\texttt{BridgeSPrime}]$ to the stage of the two native commitments,
    $R[\texttt{Preamble}]$, $R[\texttt{Application}]$, $[a_\star]$ and
    $[b_\star]$.
12. Absorb $R_q[\texttt{BridgeSPrime}]$ and `points_digest_y`, and squeeze $y$,
    then $z$.

A profile that does not set `NATIVE_POINTS_DIGESTED` computes no digests in
items 11, 25 and 32. It sets $r[\texttt{PointsRegistryWx}]$,
$r[\texttt{PointsAb}]$ and $r[\texttt{PointsF}]$ to the stages of those
nested commitments, and the bridge stage of the item holds the commitment.

### Round 3 {#fuse-round-3}

13. Build the $35$ [native claims](claims.md#native-claims) at $(y, z)$ and the
    $29$ [nested claims](claims.md#nested-claims) at $(y_q, z_q)$, and lay each
    list out over its [grid](claims.md#randomizer) with the randomizer claim
    and the half-claim.
14. Compute the [first-layer quotients](claims.md#fold-layer-1)
    $\text{quo}_{g,k}$ and $\text{quo}_{q,g,k}$.
15. Compute $m(w, X, y)$ and $m_q(w_q, X, y_q)$, with their commitments.
16. Set $r[\texttt{InnerError}]$ to the stage of the $\text{quo}_{g,k}$ and
    $c_\star$. Set $r_q[\texttt{BridgeInnerError}]$ to the stage of
    $R[\texttt{InnerError}]$, $[m(w, X, y)]$, the $\text{quo}_{q,g,k}$ and
    $c_{q,\star}$.
17. Absorb $R_q[\texttt{BridgeInnerError}]$. Save the transcript state. Squeeze
    $\mu$.

### Round 4 {#fuse-round-4}

18. Fold each group on both sides to $a'_g$, $b'_g$.
19. Compute the six child [targets](claims.md#native-targets), the target
    $k_{\text{app}}(y)$ of the step circuit's claim and the collapsed values
    $\text{col}_g$, and the nested collapsed values $\text{col}_{q,g}$.
20. Compute the [second-layer quotients](claims.md#fold-layer-2) $\text{quo}'_k$
    and $\text{quo}'_{q,k}$.
21. Set $r[\texttt{OuterError}]$ to the stage of the $\text{quo}'_k$, the
    $\text{col}_g$, the six child targets and the saved transcript state. Set
    $r_q[\texttt{BridgeOuterError}]$ to the stage of $R[\texttt{OuterError}]$,
    the $\text{quo}'_{q,k}$ and the $\text{col}_{q,g}$.
22. Absorb $R_q[\texttt{BridgeOuterError}]$ and squeeze $\mu'$.

### Round 5 {#fuse-round-5}

23. Compute $A$ and $B$. Form $[A]$ as the
    [linear combination](claims.md#fold-schedule) of the children's commitments,
    $R[\texttt{Application}]$, $R[\texttt{ApplicationStage}]$ and
    $[a_\star]$.
24. Compute $A_q$ and $B_q$.
25. Compute `points_digest_x`, the digest of $[m_q(w_q, X, y_q)]$, $[A_q]$ and
    $[B_q]$. Set $r_q[\texttt{BridgeAB}]$ to the stage of $[A]$ and $[B]$ with
    $\v{a}_0 = \texttt{bridge\_alpha}^2$.
26. Absorb $R_q[\texttt{BridgeAB}]$ and `points_digest_x`, and squeeze $x$.

### Round 6 {#fuse-round-6}

27. Evaluate $m(\omega_j, x, y)$ over the native registry domain and interpolate
    $m(W, x, y)$. Compute the remaining claimed values of the
    [`query` stage](stage_contents.md#native-query).
28. Do the same on the nested side for the
    [`BridgeQuery` stage](stage_contents.md#bridge-query), obtaining
    $m_q(W, x_q, y_q)$.
29. Set $r[\texttt{Query}]$ to the stage of the native claimed values. Set
    $r_q[\texttt{BridgeQuery}]$ to the stage of $R[\texttt{Query}]$,
    $[m(W, x, y)]$ and the nested claimed values.
30. Absorb $R_q[\texttt{BridgeQuery}]$ and squeeze $\alpha$.

### Round 7 {#fuse-round-7}

31. Compute $f$ over the $85$ [native openings](batch.md#native-openings) and
    $f_q$ over the $76$ [nested openings](batch.md#nested-openings), with $[f]$
    and $[f_q]$.
32. Compute `points_digest_u`, the digest of $[m_q(W, x_q, y_q)]$, $[f_q]$ and
    $[p_{q,\star}]$. Set $r_q[\texttt{BridgeF}]$ to the stage of $[f]$ and
    $[p_\star]$.
33. Absorb $R_q[\texttt{BridgeF}]$ and `points_digest_u`, and squeeze $u$.

### Round 8 {#fuse-round-8}

34. Lift the eight challenges so far. Compute the sign $\sigma$ from
    $\text{hdr}_L$ and $\text{hdr}_R$. Compute the first group’s partial sum for the
    [challenge stage commitment](stage_contents.md#challenge-stage).
35. Evaluate the $59$ native batched polynomials at $u$ and the $53$ nested
    ones at $u_q$.
36. Repeat until $\text{pre\_beta} < 2^{254}$: set $r[\texttt{Eval}]$ to the
    stage of the native evaluations and the partial sums; set
    $r_q[\texttt{BridgeEval}]$ to the stage of $R[\texttt{Eval}]$ and the nested
    evaluations; on a copy of the transcript, absorb $R_q[\texttt{BridgeEval}]$
    and squeeze $\text{pre\_beta}$.
37. Set $r_q[\texttt{ChallengeStage}]$ to the stage of the eight lifts, $\sigma$
    and $\beta_q$ with $\v{a}_0 = 0$. Standard stores its full commitment as
    `nested_challenges_binding`.

### Final Message {#fuse-final}

38. Compute $p$. Run the [nested walk](walks.md#nested-walk) over the $60$
    native commitments: set $r_q[\texttt{PointsStage}]$ to the stage of the
    endoscalar and the walk's points, and
    $r_q[\texttt{EndoscalingStep}(s)]$ to the trace of each standalone step. Nested `Collapse` checks the final step.
    Set $P$ to the last interstitial.
39. Compute $p_q$. Run the [native walk](walks.md#native-walk) over the $54$
    nested commitments: set $r[\texttt{PointsWalk}]$ to its stage, which also
    holds the ten nested commitments of items 11, 25 and 32, and
    $r[\texttt{EndoscalingStep}(s)]$ to the trace of each standalone step. Set $P_q$ to the last
    interstitial, which `bind_endoscalar` checks.
40. Assemble the [native unified instance](proof.md#native-unified) with
    $c = \revdot{A}{B}$ and $v = p(u)$. Compute the traces of `hashes` with the collapse checks,
    `compute_v`, `bind_challenges`, and `bind_endoscalar`.
41. Assemble the [nested unified instance](proof.md#nested-unified) with
    $c_q = \revdot{A_q}{B_q}$ and $v_q = p_q(u_q)$. Compute the trace of `Collapse`.
42. Compute every commitment not yet computed and output $\pi$. The proof keeps
    the accumulator, the frontier and the auxiliary data of the
    [proof page](proof.md). It does not keep $r[\texttt{Application}]$,
    $r[\texttt{ApplicationStage}]$ or the six randomizers, and it has no field
    for the three headers or the openings, which remain only as values of the
    `preamble` stage.

## Inputs of the Step Circuit {#step-circuit-inputs}

Item 8 is the only place where the step's own logic runs after a challenge.
Of what the step circuit reads, the staged values and the six online slot
polynomials are fixed before item 7 draws $w$. The staged values are committed
in item 6, with the application stage. The six online slot polynomials are the
children's four and the step's own two, and `BridgePreamble` holds all six
commitments.

The step's witness is not fixed. A value that the circuit takes from it after
$\zeta$ is drawn is the prover's choice given $\zeta$. A step therefore has to
[stage](setup.md#application-stage) every value that its checks at $\zeta$
read, other than the openings and the fields of its input headers.

The bridge hash is the commitment of a stage that holds $O_1$. Item 6 fixes
$O_1$, but the transcript does not absorb the commitment of that stage, so the
[free coefficients of the stage](stage_contents.md#bridge-hash), and with them
the bridge hash, are not fixed before $w$. The honest prover sets them to zero.
The native `preamble` then carries the bridge-hash point into `BridgeSPrime`,
which the transcript absorbs before the step's $y$.

The input headers are committed only in item 9, with the `preamble` stage, but
[$w$ already fixes them](stage_contents.md#native-preamble): each is the output
header that a child's committed `hashes` trace exports.

## Code Map {#code-map}

The table gives the code that implements each part of a fuse. The items of
`ragu_circuits` are public. The modules of `ragu_pcd` are private to the crate,
and the table names them by path inside it.

| Subject | Described In | Code |
|---|---|---|
| revdot product, dilation and $t(X, z)$ | [Arithmetization](arithmetization.md) | `sparse::Polynomial::revdot` and `dilate`, and `Rank::tz`, in `ragu_circuits::polynomials` |
| registry, its restrictions and its capacity | [Registry](registry.md), [Registry Chain](batch.md#registry-chain) | `ragu_circuits::registry`: `Registry::xy` gives $m(W, x, y)$, and `Registry::at` fixes $w$, after which `RegistryAt::x` gives $m(w, x, Y)$ and `RegistryAt::y` gives $m(w, X, y)$; `RegistryBuilder::finalize` |
| stages and masks | [Stages and Masks](staging.md) | `ragu_circuits::staging` |
| claim lists and targets | [Claims and Fold](claims.md#native-claims) | `internal::native::claims`, `internal::nested::claims`, the shared `internal::revdot::Builder`, and `internal::ky` for the targets |
| fold, quotients and grid | [Fold](claims.md#fold), [Randomizer](claims.md#randomizer) | `internal::revdot`: `randomized`, `fold_inner`, `fold_outer`, and the in-circuit `ClaimFolder` and `EvaluationFolder`; `fuse::randomizer` |
| opening lists and batch | [Batched Opening](batch.md) | `internal::native::circuits::compute_v`, `internal::nested::pcs`, `fuse::_08_f` |
| walks | [Walks](walks.md) | `internal::endoscalar`, `internal::native::circuits::endoscaling_step` and `bind_endoscalar`, `internal::native::digest`, `fuse::_10_p` |
| stages of a fuse | [Stage Contents](stage_contents.md) | `internal::native::stages`, `internal::nested::stages` |
| transcript and challenge binding | [Transcript](cycle.md#transcript), [Challenge Stage Commitment](stage_contents.md#challenge-stage) | `internal::transcript`, and `hashes`, `bind_challenges` and `collapse` in `internal::native::circuits` |
| procedure | [Procedure](#procedure) | `fuse`, one file per phase from `_01_application` to `_11_circuits` |
| decider | [Decider](decider.md) | `verify`, as `Application::verify_uncompressed` |
