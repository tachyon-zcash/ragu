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
where $h = \lceil (3H + 95) / 2 \rceil$ is the number of gates of the
`preamble` stage. Under each stage is the [round](protocol.md#rounds) in which
the fuse commits it.

```text
gate   0       1..28                 29..28+h  29+h..46+h   47+h..99+h
       SYSTEM  points::BindingStage  preamble  outer_error  inner_error
round          1                     2         4            3

gate   0       1..28                 29..28+h  29+h..71+h   72+h..107+h
       SYSTEM  points::BindingStage  preamble  query        eval
round          1                     2         6            8

gate   0       1..28                 29..50                 51..54           55..57    58..60    61..139
       SYSTEM  points::BindingStage  points::PreambleStage  RegistryWxStage  AbStage   FStage    WalkStage
round          1                     1                      2                5         7         final
```

A circuit reserves the gates of one chain, as far as its last stage, and its own
polynomial begins at the next gate. Two stages that no chain shares, such as
`preamble` and `points::PreambleStage`, are never reserved by the same circuit,
so they may occupy the same gates.

The order of the gates is the order of the [parents](staging.md#stages), and it
is not the order of commitment. `points::WalkStage` is committed with the final
message, after $\text{pre\_beta}$ is drawn.

| Stage | Parent Stage | Values | First Gate |
|---|---|---|---|
| `points::BindingStage` | none | 56 | 1 |
| `preamble` | `points::BindingStage` | $3H + 95$ | 29 |
| `outer_error` | `preamble` | 35 | $29 + h$ |
| `inner_error` | `outer_error` | 106 | $47 + h$ |
| `query` | `preamble` | 86 | $29 + h$ |
| `eval` | `query` | 71 | $72 + h$ |
| `points::PreambleStage` | `points::BindingStage` | 44 | 29 |
| `points::RegistryWxStage` | `points::PreambleStage` | 8 | 51 |
| `points::AbStage` | `points::RegistryWxStage` | 6 | 55 |
| `points::FStage` | `points::AbStage` | 6 | 58 |
| `points::WalkStage` | `points::FStage` | 251 | 61 |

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

### `preamble` {#native-preamble}

The stage holds what each child exposes to the fuse that consumes it, for
child $0$ and then for child $1$.

| Field | Type | Count | Value |
|---|---|---|---|
| `output_header` | element | $H$ | the child's output header $\text{hdr}^{(i)}_O$; for child $0$ this is $\text{hdr}_L$, for child $1$ it is $\text{hdr}_R$ |
| `circuit_id` | element | 1 | $\omega^{(i)}_{\text{id}}$, the domain point of the child's `circuit_id` |
| `unified` | 14 points, 11 elements | 39 values | $U^{(i)}$ |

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
| `fixed_registry` | element | 28 | $m(\omega_j, x, y)$ for $j = 0, \dots, 27$ |
| `registry_wxy` | element | 1 | $m(w, x, y)$ |
| `registry_xy_at_circuit_id` | element | 1 | $m(\omega_{\text{id}}, x, y)$ |
| `application_at_xz`, `application_stage_at_xz` | element | 2 | $r{[\texttt{Application}]}(xz)$, $r{[\texttt{ApplicationStage}]}(xz)$ |
| `randomizer_a_at_xz`, `randomizer_b_at_x` | element | 2 | $a_\star(xz)$, $b_\star(x)$ |
| `left.rx`, `right.rx` | element | $2 \cdot 22$ | $r^{(i)}{[\cdot]}(xz)$ in native [rx order](setup.md#rx-order) |
| `a_poly_at_xz` | element | 2 | $A^{(i)}(xz)$ |
| `b_poly_at_x` | element | 2 | $B^{(i)}(x)$ |
| `child_registry_xy_at_current_w` | element | 2 | $m(w, x^{(i)}, y^{(i)})$ |
| `current_registry_wy_at_child_x` | element | 2 | $m(w, x^{(i)}, y)$ |

The fields of each child are consecutive, with its $22$ `rx` values first. All
$26$ values of child $0$ precede the $26$ values of child $1$.

### `eval` {#native-eval}

Every evaluation is at $u$. The first $69$ values are the evaluations of the
polynomials [folded into $p$](batch.md#native-p), in the same order.

| Field | Type | Count | Value |
|---|---|---|---|
| `left`, `right` | element | $2 \cdot 26$ | per child: $r^{(i)}{[\cdot]}(u)$ in rx order, then $A^{(i)}(u)$, $B^{(i)}(u)$, $m(u, x^{(i)}, y^{(i)})$, $p^{(i)}(u)$ |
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

The [native walk](walks.md#native-walk) folds $60$ points.
`points::BindingStage` holds $28$ of them, and the first four stages of the
table below hold the other $32$. `points::WalkStage` holds the walk's endoscalar
and its interstitials.

| Stage | Field | Value |
|---|---|---|
| `points::PreambleStage` | `points` | per child, $11$ points: $R_q^{(i)}[\cdot]$ of `EndoscalingStep(0..=7)`, `Collapse`, `EndoscalarStage`, `PointsStage` |
| `points::RegistryWxStage` | `registry_wx0`, `registry_wx1` | $[m_q(w_q, x_q^{(0)}, Y)]$, $[m_q(w_q, x_q^{(1)}, Y)]$ |
| | `randomizer_a`, `randomizer_b` | $[a_{q,\star}]$, $[b_{q,\star}]$ |
| `points::AbStage` | `registry_wy`, `a`, `b` | $[m_q(w_q, X, y_q)]$, $[A_q]$, $[B_q]$ |
| `points::FStage` | `registry_xy`, `f`, `mask` | $[m_q(W, x_q, y_q)]$, $[f_q]$, $[p_{q,\star}]$ |
| `points::WalkStage` | `endoscalar` | the $143$ bits and $94$ products of $\text{endo}(\text{pre\_beta})$ |
| | `interstitials` | $I_{q,0}, \dots, I_{q,6}$, the walk's $7$ intermediate points |

## Nested Stages {#nested-stages}

The nested stages form one chain.

| Stage | Values | First Gate | Committed In | Free Coefficients |
|---|---|---|---|---|
| `EndoscalarStage` | 237 | 1 | final message | random |
| `BridgeHash` | 2 | 73 | round 1, not absorbed | zero |
| `PointsStage` | 152 | 74 | final message | random |
| `BridgePreamble` | 128 | 150 | round 1 | random |
| `BridgeSPrime` | 14 | 214 | round 2 | random |
| `BridgeInnerError` | 101 | 221 | round 3 | random |
| `BridgeOuterError` | 25 | 272 | round 4 | random |
| `BridgeAB` | 6 | 285 | round 5 | $\v{a}_0 = \texttt{bridge\_alpha}^2$, the blind gate zero |
| `BridgeQuery` | 80 | 288 | round 6 | random |
| `BridgeF` | 6 | 328 | round 7 | random |
| `BridgeEval` | 61 | 331 | round 8 | random, drawn again on each attempt at $\text{pre\_beta}$ |
| `ChallengeStage` | 20 | 362 | final message | zero |

The parent of each stage is the stage above it in the table. The nine stages
named `Bridge...` are the **bridge stages**. They hold native commitments, and
the transcript absorbs the commitment of each of them except `BridgeHash`.
The native `preamble` carries a copy of the `BridgeHash` point, so the
`BridgeSPrime` absorption fixes that point before the step's $y$.

Here too the gates do not follow the order of commitment. The two stages of the
nested walk have the first gates of the chain and are committed last, with the
`ChallengeStage`, after $\text{pre\_beta}$ is drawn.

### `EndoscalarStage` and `PointsStage` {#nested-points}

| Stage | Field | Value |
|---|---|---|
| `EndoscalarStage` | `endoscalar` | the $143$ bits and $94$ products of $\text{endo}(\text{pre\_beta})$ |
| `PointsStage` | `initial` | $C_0 = [f]$ |
| | `inputs` | $C_1, \dots, C_{69}$ |
| | `interstitials` | $I_0, \dots, I_7$ |

Both `EndoscalarStage` and `points::WalkStage` lay out the endoscalar
using 47 multiplication gates with wires
$(p, s, q, 1-e_1)$, where $p=e_1 e_2$ and $q=p s$. The $e_2$ bit of each digit
and the two initial bits occupy 25 linear allocation gates.
The reader reconstructs $e_1$ by subtracting its stored complement from one.

The points $C_k$ and $I_s$ belong to the [nested walk](walks.md#nested-walk).

### `BridgeHash` {#bridge-hash}

A step circuit is over $\F_p$, and the coordinates of $O_1$, the commitment of
the step's own second online polynomial, lie in $\F_q$. The `BridgeHash` stage
gives the step a digest of $O_1$ in its own field. The stage holds $O_1$ and
nothing else: the $x$ coordinate of $O_1$ is the wire $\v{a}_{73}$, at degree
$2n - 74$, and its $y$ coordinate is the wire $\v{d}_{73}$, at degree
$4n - 74$. The honest prover commits the stage with its free coefficients
zero, so that its commitment is a function of $O_1$ alone,

$$R_q[\texttt{BridgeHash}] = \v{a}_{73} \cdot G_{2n - 74} + \v{d}_{73} \cdot G_{4n - 74},$$

with $G$ the generators of $\E_p$. This commitment, a point of $\E_p$, is the
**bridge hash** of $O_1$, and its two coordinates are the wires $(h_x, h_y)$ of
the [step circuit](setup.md#step-circuit).[^whysecond]

[^whysecond]: The stage sits between the `EndoscalarStage`, whose size the
    endoscalar encoding fixes, and the `PointsStage`, so that its gates, and
    with them the two generators, do not move when the walk or the preamble
    grows.

The stage mask does not force the free coefficients to zero, so an accepted
commitment binds $O_1$ without having to be this canonical one.

### `BridgePreamble` {#bridge-preamble}

| Field | Type | Count | Value |
|---|---|---|---|
| `native_points_binding` | point | 1 | $R[\texttt{PointsBinding}]$ |
| `native_points_preamble` | point | 1 | $R[\texttt{PointsPreamble}]$ |
| `online_commitments` | point | 2 | $O_0$, $O_1$ |
| `application_stage` | point | 1 | $R[\texttt{ApplicationStage}]$ |
| `left`, `right` | 28 points, 5 elements each | 2 | the two children, below |

For child $i$:

| Field | Type | Count | Value |
|---|---|---|---|
| `hashes`, `collapse`, `compute_v` | point | 3 | $R^{(i)}[\cdot]$ of the circuit of that name |
| `bind_challenges` | point | 1 | $R^{(i)}[\texttt{BindChallenges}(0)]$ |
| `bind_endoscalar` | point | 1 | $R^{(i)}[\texttt{BindEndoscalar}]$ |
| `endoscaling_steps` | point | 6 | $R^{(i)}[\texttt{EndoscalingStep}(s)]$ |
| `points_walk` | point | 1 | $R^{(i)}[\texttt{PointsWalk}]$ |
| `stashed_preamble` to `stashed_online_commitments` | point | 16 | $E^{(i)}_0, \dots, E^{(i)}_{15}$ in the order `preamble`, `inner_error`, `outer_error`, `query`, `eval`, `ab_a`, `ab_b`, `registry_xy`, `p`, `points_binding`, `points_preamble`, `points_registry_wx`, `points_ab`, `points_f`, `online_commitments` |
| `nested` | element | 5 | $c_q^{(i)}, v_q^{(i)}, x_q^{(i)}, y_q^{(i)}, u_q^{(i)}$ |

The $16$ stashed points and the five scalars are the child's
[nested unified instance](proof.md#nested-unified). Together, the other $12$
points and the $16$ stashed ones are the child's $22$ native rx commitments,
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
| | `native_points_registry_wx` | point | 1 | $R[\texttt{PointsRegistryWx}]$ |
| | `randomizer_a`, `randomizer_b` | point | 2 | $[a_\star]$, $[b_\star]$ |
| `BridgeInnerError` | `native_inner_error` | point | 1 | $R[\texttt{InnerError}]$ |
| | `registry_wy` | point | 1 | $[m(w, X, y)]$ |
| | `error_terms` | element | $12 \cdot 8$ | $\text{quo}_{q,g,k}$, the nested layer-1 quotient coefficients |
| | `randomizer_c` | element | 1 | $c_{q,\star}$ |
| `BridgeOuterError` | `native_outer_error` | point | 1 | $R[\texttt{OuterError}]$ |
| | `error_terms` | element | 11 | $\text{quo}'_{q,k}$, the nested layer-2 quotient coefficients |
| | `collapsed` | element | 12 | $\text{col}_{q,g}$ |
| `BridgeAB` | `a`, `b` | point | 2 | $[A]$, $[B]$ |
| | `native_points_ab` | point | 1 | $R[\texttt{PointsAb}]$ |
| `BridgeF` | `native_f` | point | 1 | $[f]$ |
| | `native_points_f` | point | 1 | $R[\texttt{PointsF}]$ |
| | `native_mask` | point | 1 | $[p_\star]$ |

`BridgeSPrime` carries the two commitments that the step circuit's run
produces: that of the circuit's own polynomial, and that of the native
`preamble` stage. The transcript absorbs the stage before $y$ and $z$, the
challenges at which the claim of the step circuit is folded.

### `BridgeQuery` {#bridge-query}

| Field | Type | Count | Value |
|---|---|---|---|
| `native_query` | point | 1 | $R[\texttt{Query}]$ |
| `registry_xy` | point | 1 | $[m(W, x, y)]$ |
| `fixed_registry` | element | 23 | $m_q(\omega_{q,j}, x_q, y_q)$ for $j = 0, \dots, 22$ |
| `registry_wxy` | element | 1 | $m_q(w_q, x_q, y_q)$ |
| `randomizer_a_at_xz`, `randomizer_b_at_x` | element | 2 | $a_{q,\star}(x_q z_q)$, $b_{q,\star}(x_q)$ |
| `left.rx`, `right.rx` | element | $2 \cdot 21$ | $r_q^{(i)}{[\cdot]}(x_q z_q)$ in nested rx order |
| `a_poly_at_xz` | element | 2 | $A_q^{(i)}(x_q z_q)$ |
| `b_poly_at_x` | element | 2 | $B_q^{(i)}(x_q)$ |
| `child_registry_xy_at_current_w` | element | 2 | $m_q(w_q, x_q^{(i)}, y_q^{(i)})$ |
| `current_registry_wy_at_child_x` | element | 2 | $m_q(w_q, x_q^{(i)}, y_q)$ |

As on the native side, the fields of each child are consecutive, with its `rx`
values first.

### `BridgeEval` {#bridge-eval}

Every evaluation is at $u_q$. The $59$ values after the first field are the
evaluations of the polynomials [folded into $p_q$](batch.md#nested-p), in the
same order.

| Field | Type | Count | Value |
|---|---|---|---|
| `native_eval` | point | 1 | $R[\texttt{Eval}]$ |
| `left`, `right` | element | $2 \cdot 25$ | per child: $r_q^{(i)}{[\cdot]}(u_q)$ in rx order, then $A_q^{(i)}(u_q)$, $B_q^{(i)}(u_q)$, $m_q(u_q, x_q^{(i)}, y_q^{(i)})$, $p_q^{(i)}(u_q)$ |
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
wire $\v{a}_{362 + \iota}$, at the coefficient of degree
$2n - 1 - (362 + \iota) = 2n - 363 - \iota$. With $G$ the generators of $\E_p$,
we write $\Gamma_\iota = G_{2n - 363 - \iota}$ for the generator of position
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
