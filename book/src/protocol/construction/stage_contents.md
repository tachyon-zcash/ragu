# Stage Contents {#stage-contents}

A fuse commits most of its data in [stages](staging.md#stages): whatever several
of its circuits read, and whatever must be fixed before a challenge is drawn.
The contents of each stage are listed in wire order. **Fields that only a
profile hook fills are omitted from the tables on this page.**

A field of type point is a curve point and takes two values, its $x$ coordinate
and then its $y$ coordinate. A count is in units of the field's type, so a point
counts once. Native stages hold points of $\E_p$, and nested stages hold points
of $\E_q$.

The challenges in the tables are those that a proof
[stores](proof.md#auxiliary). The [protocol](protocol.md#challenge-roles) gives
the role of each.

## Native Stages {#native-stages}

The native stages form a tree rooted at `points::BindingStage`, with three
chains from the root to a leaf. On the gate axis the chains are as follows,
where $h = \lceil (3H + 101) / 2 \rceil$ is the number of gates of the
`preamble` stage. Under each stage is the [round](protocol.md#rounds) in which
the fuse commits it.

```text
gate   0       1..44                 45..44+h  45+h..62+h   63+h..115+h
       SYSTEM  points::BindingStage  preamble  outer_error  inner_error
round          1                     2         4            3

gate   0       1..44                 45..44+h  45+h..79+h   80+h..110+h
       SYSTEM  points::BindingStage  preamble  query        eval
round          1                     2         6            8

gate   0       1..44                 45..132
       SYSTEM  points::BindingStage  points::WalkStage
round          1                     final
```

A circuit reserves the gates of one chain, as far as its last stage, and its own
polynomial begins at the next gate. Two stages that no chain shares, such as
`preamble` and `points::WalkStage`, are never reserved by the same circuit,
so they may occupy the same gates.

The third chain passes through four more stages before `points::WalkStage`:
`points::PreambleStage`, `points::RegistryWxStage`, `points::AbStage` and
`points::FStage`. In Standard they hold no values, and a proof carries no
polynomial for them. A profile without the flags
`NATIVE_POINTS_PREAMBLE_IN_BINDING` and `NATIVE_POINTS_DIGESTED` commits them
in rounds 1, 2, 5 and 7.

The order of the gates is the order of the [parents](staging.md#stages), and it
is not the order of commitment. `points::WalkStage` is committed with the final
message, after $\text{pre\_beta}$ is drawn.

| Stage | Parent Stage | Values | First Gate |
|---|---|---|---|
| `points::BindingStage` | none | 88 | 1 |
| `preamble` | `points::BindingStage` | $3H + 101$ | 45 |
| `outer_error` | `preamble` | 35 | $45 + h$ |
| `inner_error` | `outer_error` | 106 | $63 + h$ |
| `query` | `preamble` | 70 | $45 + h$ |
| `eval` | `query` | 61 | $80 + h$ |
| `points::WalkStage` | `points::FStage` | 269 | 45 |

In gate order, `outer_error` precedes `inner_error`, although it is committed
later. A circuit whose last stage is `outer_error` therefore does not reserve
the gates of `inner_error`.

Every native stage polynomial has uniformly random
[free coefficients](wiring.md#blind-gate). Those of `eval` are drawn again on
each attempt at $\text{pre\_beta}$, since new values change the commitment that
the transcript absorbs, and with it the challenge.

### `points::BindingStage` {#points-binding}

The stage holds, for child $0$ and then child $1$, the $14$ points of the child
that the parent must check against the child's
[native unified instance](proof.md#native-unified).

| Field | Type | Count | Value |
|---|---|---|---|
| `bridges` | point | 9 | $R_q^{(i)}[\cdot]$ of `BridgePreamble`, `BridgeHash`, `BridgeSPrime`, `BridgeInnerError`, `BridgeOuterError`, `BridgeAB`, `BridgeQuery`, `BridgeF`, `BridgeEval` |
| `challenges` | point | 1 | $R_q^{(i)}[\texttt{ChallengeStage}]$ |
| `a`, `b` | point | 2 | $[A_q^{(i)}]$, $[B_q^{(i)}]$ |
| `registry_xy` | point | 1 | $[m_q(W, x_q^{(i)}, y_q^{(i)})]$ |
| `p` | point | 1 | $P_q^{(i)}$ |

It then holds the children's other nested commitments, in the field `points`:
for child $0$ and then child $1$, the $8$ points $R_q^{(i)}[\cdot]$ of
`EndoscalingStep(0..=5)`, `Collapse` and `PointsStage`. A profile that does
not set `NATIVE_POINTS_PREAMBLE_IN_BINDING` holds these points in
`points::PreambleStage`.

### `preamble` {#native-preamble}

The stage holds what each child exposes to the fuse that consumes it, for
child $0$ and then for child $1$.

| Field | Type | Count | Value |
|---|---|---|---|
| `output_header` | element | $H$ | the child's output header $\text{hdr}^{(i)}_O$; for child $0$ this is $\text{hdr}_L$, for child $1$ it is $\text{hdr}_R$ |
| `circuit_id` | element | 1 | $\omega^{(i)}_{\text{id}}$, the domain point of the child's `circuit_id` |
| `unified` | 14 points, 14 elements | 42 values | $U^{(i)}$ |

It then holds the fuse's own step values in the field `own`, followed by its
bridge-hash commitment.

| Field | Type | Count | Value |
|---|---|---|---|
| `output_header` | element | $H$ | $\text{hdr}_O$ |
| `circuit_id` | element | 1 | $\omega_{\text{id}}$, the domain point of the fuse's `circuit_id` |
| `online` | element | 12 | the fuse's six openings $(\xi_s, \eta_s)$ |
| `bridge_hash_commitment` | element | 2 | coordinates of $R_q[\texttt{BridgeHash}]$, the application's public digest |

The stage is committed after $w$, because the output header and the openings
are what the step circuit produces at $\zeta = w$. The `BridgeSPrime` stage
carries its commitment, so the stage is fixed before $y$. The step's own
application claim is folded at $y$ and uses the bridge-hash point as public
coefficients. `collapse` enforces that the point in this stage equals the
unified point that the parent binds to `BridgeHash`.

The children's values are needed sooner: the
[registry chain](batch.md#registry-chain) at $w$ reads a child's $x^{(i)}$ and
$y^{(i)}$, and a step circuit can read an input header at $\zeta$. These wires
are committed after $w$, yet $w$ already fixes them. The commitments of each
child's traces are in `BridgePreamble`, which $w$ absorbs, and a committed trace
determines its instance polynomial. The fuse folds the children's claims at
$y$ with [targets](claims.md#native-targets) computed from these wires. A wire
that differs from the value that the child's traces fix therefore makes a
target the value of another polynomial, and the fold fails except with
probability at most the degree of that polynomial over $|\F_p|$. The
[base case](base_case.md#waived) does not enforce the children's claims, and
there no later check relies on these values.

### `outer_error` {#native-outer-error}

| Field | Type | Count | Value |
|---|---|---|---|
| `error_terms` | element | 14 | $\text{quo}'_0, \dots, \text{quo}'_{13}$, the layer-2 quotient coefficients |
| `collapsed` | element | 15 | $\text{col}_0, \dots, \text{col}_{14}$ |
| `left`, `right` | element | 6 | per child: the `unified`, `unified_bridge` and `compute_v_bridge` [targets](claims.md#native-targets) |

The target of the step circuit's claim is not held here. The
[`collapse`](internal_circuits.md#native-collapse) circuit computes it from the
`preamble` stage and uses it directly.

### `inner_error` {#native-inner-error}

| Field | Type | Count | Value |
|---|---|---|---|
| `error_terms` | element | $15 \cdot 7$ | $\text{quo}_{g,k}$ for $g < 15$ and $k < 7$, the layer-1 quotient coefficients |
| `randomizer_c` | element | 1 | $c_\star$, the target of the [randomizer claim](claims.md#randomizer) |

The quotients and collapsed values are defined with the
[fold](claims.md#fold).

### `query` {#native-query}

| Field | Type | Count | Value |
|---|---|---|---|
| `fixed_registry` | element | 22 | $m(\omega_j, x, y)$ for $j = 0, \dots, 21$ |
| `registry_wxy` | element | 1 | $m(w, x, y)$ |
| `registry_xy_at_circuit_id` | element | 1 | $m(\omega_{\text{id}}, x, y)$ |
| `application_at_xz`, `application_stage_at_xz` | element | 2 | $r{[\texttt{Application}]}(xz)$, $r{[\texttt{ApplicationStage}]}(xz)$ |
| `randomizer_a_at_xz`, `randomizer_b_at_x` | element | 2 | $a_\star(xz)$, $b_\star(x)$ |
| `left.rx`, `right.rx` | element | $2 \cdot 17$ | $r^{(i)}{[\cdot]}(xz)$ in native [rx order](setup.md#rx-order) |
| `a_poly_at_xz` | element | 2 | $A^{(i)}(xz)$ |
| `b_poly_at_x` | element | 2 | $B^{(i)}(x)$ |
| `child_registry_xy_at_current_w` | element | 2 | $m(w, x^{(i)}, y^{(i)})$ |
| `current_registry_wy_at_child_x` | element | 2 | $m(w, x^{(i)}, y)$ |

The fields of each child are consecutive, with its $17$ `rx` values first. All
$21$ values of child $0$ precede the $21$ values of child $1$.

### `eval` {#native-eval}

Every evaluation is at $u$. The first $59$ values are the evaluations of the
polynomials [folded into $p$](batch.md#native-p), in the same order.

| Field | Type | Count | Value |
|---|---|---|---|
| `left`, `right` | element | $2 \cdot 21$ | per child: $r^{(i)}{[\cdot]}(u)$ in rx order, then $A^{(i)}(u)$, $B^{(i)}(u)$, $m(u, x^{(i)}, y^{(i)})$, $p^{(i)}(u)$ |
| `registry_wx0`, `registry_wx1` | element | 2 | $m(w, x^{(0)}, u)$, $m(w, x^{(1)}, u)$ |
| `application`, `application_stage` | element | 2 | $r{[\texttt{Application}]}(u)$, $r{[\texttt{ApplicationStage}]}(u)$ |
| `registry_wy` | element | 1 | $m(w, u, y)$ |
| `a_poly`, `b_poly` | element | 2 | $A(u)$, $B(u)$ |
| `registry_xy` | element | 1 | $m(u, x, y)$ |
| `randomizer_a`, `randomizer_b` | element | 2 | $a_\star(u)$, $b_\star(u)$ |
| `mask` | element | 1 | $p_\star(u)$ |
| `online` | element | 6 | the six slot polynomials at $u$ |
| `partials` | point | 1 | the partial sum of the [challenge stage](#challenge-stage) commitment |

### Points Stages {#points-stages}

The [native walk](walks.md#native-walk) folds $54$ points.
`points::BindingStage` holds $44$ of them, and `points::WalkStage` holds the
other $10$ in its field `own`. `points::WalkStage` also holds the walk's
endoscalar and its interstitials.

| Stage | Field | Value |
|---|---|---|
| `points::WalkStage` | `endoscalar` | the $143$ bits and $94$ products of $\text{endo}(\text{pre\_beta})$ |
| | `interstitials` | $I_{q,0}, \dots, I_{q,5}$, the walk's $6$ intermediate points |
| | `own.registry_wx` | `registry_wx0`, `registry_wx1`, `randomizer_a`, `randomizer_b`: $[m_q(w_q, x_q^{(0)}, Y)]$, $[m_q(w_q, x_q^{(1)}, Y)]$, $[a_{q,\star}]$, $[b_{q,\star}]$ |
| | `own.ab` | `registry_wy`, `a`, `b`: $[m_q(w_q, X, y_q)]$, $[A_q]$, $[B_q]$ |
| | `own.f` | `registry_xy`, `f`, `mask`: $[m_q(W, x_q, y_q)]$, $[f_q]$, $[p_{q,\star}]$ |

The three groups of `own` are fixed before $y$, $x$ and $u$ by their
[digests](walks.md#fixing-order). A profile that does not set
`NATIVE_POINTS_DIGESTED` holds each group in a stage of its own:
`points::RegistryWxStage`, `points::AbStage` and `points::FStage`.

## Nested Stages {#nested-stages}

The nested stages form one chain.

| Stage | Values | First Gate | Committed In | Free Coefficients |
|---|---|---|---|---|
| `BridgeHash` | 2 | 1 | round 1, not absorbed | zero |
| `PointsStage` | 371 | 2 | final message | random |
| `BridgePreamble` | 110 | 141 | round 1 | random |
| `BridgeSPrime` | 12 | 196 | round 2 | random |
| `BridgeInnerError` | 101 | 202 | round 3 | random |
| `BridgeOuterError` | 25 | 253 | round 4 | random |
| `BridgeAB` | 4 | 266 | round 5 | $\v{a}_0 = \texttt{bridge\_alpha}^2$, the blind gate zero |
| `BridgeQuery` | 71 | 268 | round 6 | random |
| `BridgeF` | 4 | 304 | round 7 | random |
| `BridgeEval` | 55 | 306 | round 8 | random, drawn again on each attempt at $\text{pre\_beta}$ |
| `ChallengeStage` | 20 | 334 | final message | zero |

The parent of each stage is the stage above it in the table. The nine stages
named `Bridge...` are the **bridge stages**. They hold native commitments, and
the transcript absorbs the commitment of each of them except `BridgeHash`.
The native `preamble` carries a copy of the `BridgeHash` point, so the
`BridgeSPrime` absorption fixes that point before the step's $y$.

Here too the gates do not follow the order of commitment. The stage of the
nested walk, `PointsStage`, has the gates after `BridgeHash` and is committed
last, with the `ChallengeStage`, after $\text{pre\_beta}$ is drawn.

### `PointsStage` {#nested-points}

| Field | Value |
|---|---|
| `endoscalar` | the $143$ bits and $94$ products of $\text{endo}(\text{pre\_beta})$ |
| `initial` | $C_0 = [f]$ |
| `inputs` | $C_1, \dots, C_{59}$ |
| `interstitials` | $I_0, \dots, I_6$ |

Both `PointsStage` and `points::WalkStage` lay out the endoscalar in their
first gates, using 47 multiplication gates with wires
$(p, s, q, 1-e_1)$, where $p=e_1 e_2$ and $q=p s$. The $e_2$ bit of each digit
and the two initial bits occupy 25 linear allocation gates.
The reader reconstructs $e_1$ by subtracting its stored complement from one.

The points $C_k$ and $I_s$ belong to the [nested walk](walks.md#nested-walk).

### `BridgeHash` {#bridge-hash}

A step circuit is over $\F_p$, and the coordinates of $O_1$, the commitment of
the step's own second online polynomial, lie in $\F_q$. The `BridgeHash` stage
gives the step a digest of $O_1$ in its own field. The stage holds $O_1$ and
nothing else: the $x$ coordinate of $O_1$ is the wire $\v{a}_1$, at degree
$2n - 2$, and its $y$ coordinate is the wire $\v{d}_1$, at degree
$4n - 2$. The honest prover commits the stage with its free coefficients
zero, so that its commitment is a function of $O_1$ alone,

$$R_q[\texttt{BridgeHash}] = \v{a}_1 \cdot G_{2n - 2} + \v{d}_1 \cdot G_{4n - 2},$$

with $G$ the generators of $\E_p$. This commitment, a point of $\E_p$, is the
**bridge hash** of $O_1$, and its two coordinates are the wires $(h_x, h_y)$ of
the [step circuit](setup.md#step-circuit).[^whysecond]

[^whysecond]: The stage is the first of the chain, so that its gates, and
    with them the two generators, do not move when the walk or the preamble
    grows.

The stage mask does not force the free coefficients to zero, so an accepted
commitment binds $O_1$ without having to be this canonical one.

### `BridgePreamble` {#bridge-preamble}

| Field | Type | Count | Value |
|---|---|---|---|
| `native_points_binding` | point | 1 | $R[\texttt{PointsBinding}]$ |
| `online_commitments` | point | 2 | $O_0$, $O_1$ |
| `application_stage` | point | 1 | $R[\texttt{ApplicationStage}]$ |
| `left`, `right` | 23 points, 5 elements each | 2 | the two children, below |

For child $i$:

| Field | Type | Count | Value |
|---|---|---|---|
| `hashes`, `compute_v` | point | 2 | $R^{(i)}[\cdot]$ of the circuit of that name |
| `bind_challenges` | point | 1 | $R^{(i)}[\texttt{BindChallenges}(0)]$ |
| `bind_endoscalar` | point | 1 | $R^{(i)}[\texttt{BindEndoscalar}]$ |
| `endoscaling_steps` | point | 6 | $R^{(i)}[\texttt{EndoscalingStep}(s)]$ |
| `points_walk` | point | 1 | $R^{(i)}[\texttt{PointsWalk}]$ |
| `stashed_preamble` to `stashed_online_commitments` | point | 12 | $E^{(i)}_0, \dots, E^{(i)}_{11}$ in the order `preamble`, `inner_error`, `outer_error`, `query`, `eval`, `ab_a`, `ab_b`, `registry_xy`, `p`, `points_binding`, `online_commitments` |
| `nested` | element | 5 | $c_q^{(i)}, v_q^{(i)}, x_q^{(i)}, y_q^{(i)}, u_q^{(i)}$ |

The $12$ stashed points and the five scalars are the child's
[nested unified instance](proof.md#nested-unified). Together, the other $11$
points and the $12$ stashed ones are the child's $17$ native rx commitments,
$[A^{(i)}]$, $[B^{(i)}]$, $[m(W, x^{(i)}, y^{(i)})]$, $P^{(i)}$, $O^{(i)}_0$ and
$O^{(i)}_1$.

The stage holds the commitment of the fuse's application stage and not that of
the native `preamble` stage, which does not exist until the step circuit has
run.

### Later Bridge Stages {#bridge-stages}

| Stage | Field | Type | Count | Value |
|---|---|---|---|---|
| `BridgeSPrime` | `registry_wx0`, `registry_wx1` | point | 2 | $[m(w, x^{(0)}, Y)]$, $[m(w, x^{(1)}, Y)]$ |
| | `native_preamble` | point | 1 | $R[\texttt{Preamble}]$ |
| | `native_application` | point | 1 | $R[\texttt{Application}]$ |
| | `randomizer_a`, `randomizer_b` | point | 2 | $[a_\star]$, $[b_\star]$ |
| `BridgeInnerError` | `native_inner_error` | point | 1 | $R[\texttt{InnerError}]$ |
| | `registry_wy` | point | 1 | $[m(w, X, y)]$ |
| | `error_terms` | element | $12 \cdot 8$ | $\text{quo}_{q,g,k}$, the nested layer-1 quotient coefficients |
| | `randomizer_c` | element | 1 | $c_{q,\star}$ |
| `BridgeOuterError` | `native_outer_error` | point | 1 | $R[\texttt{OuterError}]$ |
| | `error_terms` | element | 11 | $\text{quo}'_{q,k}$, the nested layer-2 quotient coefficients |
| | `collapsed` | element | 12 | $\text{col}_{q,g}$ |
| `BridgeAB` | `a`, `b` | point | 2 | $[A]$, $[B]$ |
| `BridgeF` | `native_f` | point | 1 | $[f]$ |
| | `native_mask` | point | 1 | $[p_\star]$ |

`BridgeSPrime` carries the two commitments that the step circuit's run
produces: that of the circuit's own polynomial, and that of the native
`preamble` stage. The transcript absorbs the stage before $y$ and $z$, the
challenges at which the claim of the step circuit is folded.

After `BridgeSPrime`, `BridgeAB` and `BridgeF`, the transcript also absorbs a
[digest](walks.md#fixing-order) of the step's own nested commitments. A
profile that does not set `NATIVE_POINTS_DIGESTED` has no digests. Its
`BridgeSPrime`, `BridgeAB` and `BridgeF` stages each hold one more point:
$R[\texttt{PointsRegistryWx}]$, $R[\texttt{PointsAb}]$ and
$R[\texttt{PointsF}]$. A profile that does not set
`NATIVE_POINTS_PREAMBLE_IN_BINDING` holds $R[\texttt{PointsPreamble}]$ in
`BridgePreamble`, after $R[\texttt{PointsBinding}]$.

### `BridgeQuery` {#bridge-query}

| Field | Type | Count | Value |
|---|---|---|---|
| `native_query` | point | 1 | $R[\texttt{Query}]$ |
| `registry_xy` | point | 1 | $[m(W, x, y)]$ |
| `fixed_registry` | element | 20 | $m_q(\omega_{q,j}, x_q, y_q)$ for $j = 0, \dots, 19$ |
| `registry_wxy` | element | 1 | $m_q(w_q, x_q, y_q)$ |
| `randomizer_a_at_xz`, `randomizer_b_at_x` | element | 2 | $a_{q,\star}(x_q z_q)$, $b_{q,\star}(x_q)$ |
| `left.rx`, `right.rx` | element | $2 \cdot 18$ | $r_q^{(i)}{[\cdot]}(x_q z_q)$ in nested rx order |
| `a_poly_at_xz` | element | 2 | $A_q^{(i)}(x_q z_q)$ |
| `b_poly_at_x` | element | 2 | $B_q^{(i)}(x_q)$ |
| `child_registry_xy_at_current_w` | element | 2 | $m_q(w_q, x_q^{(i)}, y_q^{(i)})$ |
| `current_registry_wy_at_child_x` | element | 2 | $m_q(w_q, x_q^{(i)}, y_q)$ |

As on the native side, the fields of each child are consecutive, with its `rx`
values first.

### `BridgeEval` {#bridge-eval}

Every evaluation is at $u_q$. The $53$ values after the first field are the
evaluations of the polynomials [folded into $p_q$](batch.md#nested-p), in the
same order.

| Field | Type | Count | Value |
|---|---|---|---|
| `native_eval` | point | 1 | $R[\texttt{Eval}]$ |
| `left`, `right` | element | $2 \cdot 22$ | per child: $r_q^{(i)}{[\cdot]}(u_q)$ in rx order, then $A_q^{(i)}(u_q)$, $B_q^{(i)}(u_q)$, $m_q(u_q, x_q^{(i)}, y_q^{(i)})$, $p_q^{(i)}(u_q)$ |
| `registry_wx0`, `registry_wx1` | element | 2 | $m_q(w_q, x_q^{(0)}, u_q)$, $m_q(w_q, x_q^{(1)}, u_q)$ |
| `registry_wy` | element | 1 | $m_q(w_q, u_q, y_q)$ |
| `a_poly`, `b_poly` | element | 2 | $A_q(u_q)$, $B_q(u_q)$ |
| `registry_xy` | element | 1 | $m_q(u_q, x_q, y_q)$ |
| `randomizer_a`, `randomizer_b` | element | 2 | $a_{q,\star}(u_q)$, $b_{q,\star}(u_q)$ |
| `mask` | element | 1 | $p_{q,\star}(u_q)$ |

### `ChallengeStage` {#challenge-stage-layout}

The stage holds ten scalars, each on the wire $\v{a}$ of its own gate. The zero
on each wire $\v{d}$ brings the stage to twenty values.

| Position | Value |
|---|---|
| 0 to 7 | $w_q, y_q, z_q, \mu_q, \mu'_q, x_q, \alpha_q, u_q$ |
| 8 | the base-case sign $\sigma$: $+1$ in the [base case](base_case.md), $-1$ otherwise |
| 9 | $\beta_q$ |

### Challenge Stage Commitment {#challenge-stage}

The nested circuits do not replay the transcript. They read their challenges
from the `ChallengeStage`, and the native side forces that stage to hold the
lifts of the transcript's challenges by recomputing its commitment.

The stage is committed with its free coefficients zero, so that its commitment
is a function of its ten values alone and a native circuit can recompute it.
The value at [position](#challenge-stage-layout) $\iota$ of the stage is the
wire $\v{a}_{334 + \iota}$, at the coefficient of degree
$2n - 1 - (334 + \iota) = 2n - 335 - \iota$. With $G$ the generators of $\E_p$,
we write $\Gamma_\iota = G_{2n - 335 - \iota}$ for the generator of position
$\iota$. Then, with
$(\chi_0, \dots, \chi_7) = (w, y, z, \mu, \mu', x, \alpha, u)$,

$$R_q[\texttt{ChallengeStage}] = \sum_{\iota=0}^{7} \chi_{\iota,q} \cdot \Gamma_\iota + \sigma \cdot \Gamma_8 + \beta_q \cdot \Gamma_9.$$

The native `compute_v` circuit checks the first three terms against the
running sum in the `eval` stage. Standard's `bind_challenges` circuit reads
that partial sum and adds the five remaining challenges, the sign and the
term for $\beta_q$ from the unified instance. The `eval` stage is committed
before $\text{pre\_beta}$ is drawn.

$$\text{partial}_0 = \sum_{\iota=0}^{2} \chi_{\iota,q} \cdot \Gamma_\iota.$$

The partial sum is in the `eval` stage. Standard's unified instance slot
`nested_challenges_binding` holds the full challenge stage commitment.
Profiles with separate hashes and collapse store the sum through the sign
in this slot. The parent's collapse adds the term for $\beta_q$.

The figure shows which fuse does each part. The box with a dashed border is
the stage itself, which a fuse commits after $\text{pre\_beta}$ is drawn, when
no challenge is left to depend on it.

```mermaid
flowchart TB
    accTitle: Binding of the challenge stage across generations
    accDescr: This fuse's compute_v circuit checks a partial sum of three lifts held in its eval stage. The bind_challenges circuit adds five lifts, the sign and the beta term to it and binds the result to nested_challenges_binding. The parent holds this fuse's unified instance in its preamble stage. The parent's native collapse equates that commitment with a point of its points binding stage. The parent's native walk folds that point into its nested batched commitment, the parent's nested batch opens this fuse's challenge stage polynomial against it, and the opened value enters this fuse's Collapse claim in the parent's fold. At the root, the decider or the compressed verifier rebuilds the challenge stage polynomial.
    subgraph F["This fuse"]
        CH["challenges w, y, z, mu,<br/>mu', x, alpha, u<br/>in the unified instance"]
        CV["compute_v<br/>checks the first three lifts"]
        EV["eval stage<br/>partial sum after<br/>3 lifts"]
        BC["bind_challenges<br/>adds five lifts,<br/>the sign and beta"]
        NP["nested_challenges_binding<br/>8 lifts, the sign<br/>and the beta term"]
        CS["ChallengeStage<br/>8 lifts, the sign and<br/>the lift of pre_beta"]
        NC["Collapse<br/>reads its challenges<br/>from ChallengeStage"]
    end
    subgraph P["Parent fuse"]
        PR["preamble stage<br/>holds this fuse's<br/>unified instance"]
        BB["native collapse<br/>equates the full commitment<br/>with a point of points::BindingStage"]
        WK["native walk<br/>folds that point into<br/>the parent's P_q"]
        NB["nested batch<br/>opens ChallengeStage's<br/>polynomial against P_q"]
        FD["fold<br/>the opened value enters<br/>this fuse's Collapse claim"]
    end
    RT["Root, in place of a parent<br/>the decider or the compressed<br/>verifier rebuilds ChallengeStage<br/>and compares"]
    CH --> CV
    CH --> BC
    CV --> EV
    EV --> BC
    BC --> NP
    CH -.->|"lifts"| CS
    CS --> NC
    NP -->|"bound by the targets of<br/>this fuse's native claims"| PR
    PR --> BB
    BB --> WK
    WK --> NB
    CS --> NB
    NB --> FD
    NC --> FD
    CH --> RT
    CS --> RT
    style CS stroke-dasharray: 6 4
```

No circuit of a fuse uses that fuse's own $\beta_q$ to bind the stage. The
term of $\beta_q$ is added one level up, from the $\text{pre\_beta}$ that the
parent reads in this fuse's unified instance.

The stage's contents are bound by the following chain.

1. This fuse's `compute_v` and `bind_challenges` circuits recompute
   `nested_challenges_binding` from the challenges in the native unified
   instance, endoscaling each constant generator by the challenge's bits. The
   last of them takes the sign $\sigma$ from the headers.
2. The parent holds this fuse's native unified instance in its `preamble` stage,
   bound by the targets of this fuse's native claims.
3. The parent's native `collapse` adds
   $\text{lift}_q(\text{endo}(\text{pre\_beta}^{(i)})) \cdot \Gamma_9$ to the
   partial and equates the sum with the point `challenges` of its
   `points::BindingStage`.
4. The parent's native walk folds that same point into its $P_q$.
5. The parent's nested batch opens $r_q^{(i)}[\texttt{ChallengeStage}]$ against
   $P_q$.
6. The opened value enters the $a$ sides of this fuse's `Collapse` claim in the parent's fold.

The stage's free coefficients are zero in the recomputed commitment, and the
commitment scheme is binding, so those claims are about the polynomial that
holds the transcript's lifts and the header's sign. The root has no parent: the
[decider](decider.md) recomputes the root's challenge stage polynomial, with
the sign that the root's `circuit_id` [determines](base_case.md#confinement),
and compares coefficients.
