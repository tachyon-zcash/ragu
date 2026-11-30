# Walks {#walks}

The commitment $P$ of a [batched polynomial](batch.md) is a linear combination
of other commitments, with powers of $\beta$ as scalars. Computing it takes
group arithmetic on one curve, which is native arithmetic for circuits over the
other field. Each side therefore computes the other side's $P$, by an
**endoscaling walk**. The one other place where a commitment is recomputed
across the cycle is the [challenge stage](stage_contents.md#challenge-stage).

Let $e = \text{endo}(\text{pre\_beta})$ be the
[endoscalar](cycle.md#endoscalars) of the last challenge, so that
$\beta = \text{lift}_p(e)$ and $\beta_q = \text{lift}_q(e)$.

A walk is Horner's rule over its points, with one endoscaling by $e$ for each
point after the first, and it is divided among circuits that perform
up to nine endoscalings on either side in Standard at rank 14.

## Nested Walk {#nested-walk}

The nested walk runs in circuits over $\F_q$ and folds $60$ points of $\E_q$
into $P$. The points are $C_0 = [f]$ and $C_{j+1} = [\psi_j]$ for the
[native batched polynomials](batch.md#native-p) $\psi_0, \dots, \psi_{58}$.

$$I_{-1} = C_0, \qquad I_s = \beta^9 \cdot I_{s-1} + \sum_{t=0}^{8} \beta^{8-t} \cdot C_{9s+t+1} \quad (s = 0, \dots, 5),$$

$$I_6 = \beta^5 \cdot I_5 + \sum_{t=0}^{4} \beta^{4-t} C_{55+t}, \qquad P = I_6 = \sum_{k=0}^{59} \beta^{59-k} \cdot C_k.$$

The last line takes in the five points that remain after six lines of nine.

The `PointsStage` holds $e$, every $C_k$ and every **interstitial** $I_s$. It
is committed after $\text{pre\_beta}$ is drawn, so [`Collapse`](internal_circuits.md#nested-collapse) binds the walk's
inputs to earlier commitments: each $C_k$ must equal a field of a bridge stage
that the transcript absorbed.

| Point $k$ | $C_k$ | Bridge-Stage Field |
|---|---|---|
| 0 | $[f]$ | `BridgeF.native_f` |
| $1 + 21i + t$, $t < 17$ | $R^{(i)}[\cdot]$ in [rx order](setup.md#rx-order) | the child's field of that name in `BridgePreamble` |
| $18 + 21i$, $19 + 21i$ | $[A^{(i)}]$, $[B^{(i)}]$ | `stashed_ab_a`, `stashed_ab_b` |
| $20 + 21i$ | $[m(W, x^{(i)}, y^{(i)})]$ | `stashed_registry_xy` |
| $21 + 21i$ | $P^{(i)}$ | `stashed_p` |
| 43, 44 | $[m(w, x^{(0)}, Y)]$, $[m(w, x^{(1)}, Y)]$ | `BridgeSPrime.registry_wx0`, `.registry_wx1` |
| 45 | $R[\texttt{Application}]$ | `BridgeSPrime.native_application` |
| 46 | $R[\texttt{ApplicationStage}]$ | `BridgePreamble.application_stage` |
| 47 | $[m(w, X, y)]$ | `BridgeInnerError.registry_wy` |
| 48, 49 | $[A]$, $[B]$ | `BridgeAB.a`, `.b` |
| 50 | $[m(W, x, y)]$ | `BridgeQuery.registry_xy` |
| 51, 52 | $[a_\star]$, $[b_\star]$ | `BridgeSPrime.randomizer_a`, `.randomizer_b` |
| 53 | $[p_\star]$ | `BridgeF.native_mask` |
| 54 to 57 | $O^{(0)}_0, O^{(0)}_1, O^{(1)}_0, O^{(1)}_1$ | the children's `stashed_online_commitments` |
| 58, 59 | $O_0$, $O_1$ | `BridgePreamble.online_commitments` |

Two kinds of circuit check the walk.

- The six standalone `EndoscalingStep(s)` circuits check the first six lines.
- `Collapse` checks the five updates in the final line. It also checks that every point of the `PointsStage` is on the curve, that
  every $C_k$ equals its bridge-stage field in the table above, that the
  `PointsStage` holds bits and their products, and that the exported $E_8$
  equals $I_6$. It checks that the lift of the `PointsStage` endoscalar equals the
  $\beta_q$ of the challenge stage.

`Collapse` checks the final line only if the line has at most
`NESTED_TAIL_LIMIT` updates, which is five in Standard. A longer final line is
an `EndoscalingStep` circuit of its own.

## Native Walk {#native-walk}

The native walk runs in circuits over $\F_p$ and folds $54$ points of $\E_p$
into $P_q$. The points are $C_{q,0} = [f_q]$ and $C_{q,j+1} = [\psi_{q,j}]$ for
the [nested batched polynomials](batch.md#nested-p).

$$I_{q,-1} = C_{q,0}, \qquad I_{q,s} = \beta_q^9 \cdot I_{q,s-1} + \sum_{t=0}^{8} \beta_q^{8-t} \cdot C_{q,9s+t+1} \quad (s = 0, \dots, 4),$$

$$I_{q,5} = \beta_q^8 \cdot I_{q,4} + \sum_{t=0}^{7} \beta_q^{7-t} \cdot C_{q,46+t}, \qquad P_q = I_{q,5} = \sum_{k=0}^{53} \beta_q^{53-k} \cdot C_{q,k}.$$

The last line takes in the eight points that remain after five lines of nine.

Unlike the nested walk, the native walk reads its points from the stages that
hold them, so it has no second copy to compare. Each point is fixed before the
challenges of this fuse at which it is opened, by its stage or by a
[digest](#fixing-order), with one exception: $[m_q(W, x_q, y_q)]$ is fixed after $w_q$ and is
opened at $w_q$. A parent opens that commitment at its own $w_q$ instead.

| Point $k$ | $C_{q,k}$ | Held In |
|---|---|---|
| 0 | $[f_q]$ | `points::WalkStage` |
| $1 + 22i + t$, $t < 8$ | $R_q^{(i)}[\cdot]$ of `EndoscalingStep(0..=5)`, `Collapse`, `PointsStage` | `points::BindingStage` |
| $9 + 22i + t$, $t < 9$ | $R_q^{(i)}[\cdot]$ of the nine bridge stages | `points::BindingStage` |
| $18 + 22i$ | $R_q^{(i)}[\texttt{ChallengeStage}]$ | `points::BindingStage` |
| $19 + 22i$, $20 + 22i$ | $[A_q^{(i)}]$, $[B_q^{(i)}]$ | `points::BindingStage` |
| $21 + 22i$ | $[m_q(W, x_q^{(i)}, y_q^{(i)})]$ | `points::BindingStage` |
| $22 + 22i$ | $P_q^{(i)}$ | `points::BindingStage` |
| 45, 46 | $[m_q(w_q, x_q^{(0)}, Y)]$, $[m_q(w_q, x_q^{(1)}, Y)]$ | `points::WalkStage` |
| 47 | $[m_q(w_q, X, y_q)]$ | `points::WalkStage` |
| 48, 49 | $[A_q]$, $[B_q]$ | `points::WalkStage` |
| 50 | $[m_q(W, x_q, y_q)]$ | `points::WalkStage` |
| 51, 52 | $[a_{q,\star}]$, $[b_{q,\star}]$ | `points::WalkStage` |
| 53 | $[p_{q,\star}]$ | `points::WalkStage` |

The `points::WalkStage` also holds $e$ with its products and the
interstitials $I_{q,s}$. Three kinds of circuit check the walk.

- Each `endoscaling_step[s]` checks one line of the recurrence. In Standard
  there are six, one for each line.
- `bind_endoscalar` checks curve membership of $[f_q]$ and every input in the
  table. It checks that the `WalkStage` holds the hoisted $\text{endo}(\text{pre\_beta})$, and that
  $I_{q,5}$, $[A_q]$, $[B_q]$ and $[m_q(W, x_q, y_q)]$ equal their slots of the
  [native unified instance](proof.md#native-unified). It computes the digests
  of the points that the `WalkStage` holds in its field `own`.
- Native `collapse` checks each child's $14$ points in `points::BindingStage` against
  that child's native unified instance.

`bind_endoscalar` checks the final line only if the line has at most
`NATIVE_TAIL_LIMIT` updates, which is three in Standard. The final line of
eight updates is therefore an `endoscaling_step` circuit of its own.

### Fixing Order {#fixing-order}

A native points stage is committed as soon as its points exist, and its
commitment is placed in the next bridge stage that the transcript absorbs.

The step's own nested commitments are made in three groups, between the
challenges. `points::WalkStage` holds them, and it is committed after
$\text{pre\_beta}$. Each group is therefore fixed by a **digest**. The
`bind_endoscalar` circuit hashes the three groups with one Poseidon sponge
under the tag `ragu-points-v1`. The sponge absorbs the points of a group, each
$x$ coordinate then $y$, and is squeezed after the group. The three outputs are
the scalars `points_digest_y`, `points_digest_x` and `points_digest_u` of the
[native unified instance](proof.md#native-unified). Every replay of the
transcript absorbs a digest right after the bridge stage of its round.

| Points | Native Stage | Carried By | Fixed Before |
|---|---|---|---|
| every nested commitment of both children | `points::BindingStage` | `BridgePreamble` | $w$ |
| $[m_q(w_q, x_q^{(i)}, Y)]$, $[a_{q,\star}]$, $[b_{q,\star}]$ | `points::WalkStage` | `points_digest_y`, after `BridgeSPrime` | $y$ |
| $[m_q(w_q, X, y_q)]$, $[A_q]$, $[B_q]$ | `points::WalkStage` | `points_digest_x`, after `BridgeAB` | $x$ |
| $[m_q(W, x_q, y_q)]$, $[f_q]$, $[p_{q,\star}]$ | `points::WalkStage` | `points_digest_u`, after `BridgeF` | $u$ |
| $e$, $I_{q,0}, \dots, I_{q,5}$ | `points::WalkStage` | none in this fuse | committed after $\text{pre\_beta}$ |

A profile that does not set `NATIVE_POINTS_DIGESTED` commits each group in a
stage of its own, `points::RegistryWxStage`, `points::AbStage` and
`points::FStage`, carried by `BridgeSPrime`, `BridgeAB` and `BridgeF`. A
profile that does not set `NATIVE_POINTS_PREAMBLE_IN_BINDING` holds the
children's points $1 + 22i + t$ in `points::PreambleStage`, which
`BridgePreamble` also carries.

The commitment of the `WalkStage` and the commitments of this fuse's own nested
polynomials are fixed one level up. A parent places $R[\texttt{PointsWalk}]$ in
its `BridgePreamble` stage, as the child's `points_walk`, and the nested
commitments in its own `points::BindingStage`.
