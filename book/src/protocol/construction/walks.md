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

The nested walk runs in circuits over $\F_q$ and folds $68$ points of $\E_q$
into $P$. The points are $C_0 = [f]$ and $C_{j+1} = [\psi_j]$ for the
[native batched polynomials](batch.md#native-p) $\psi_0, \dots, \psi_{66}$.

$$I_{-1} = C_0, \qquad I_s = \beta^9 \cdot I_{s-1} + \sum_{t=0}^{8} \beta^{8-t} \cdot C_{9s+t+1} \quad (s = 0, \dots, 6),$$

$$I_7 = \beta^4 \cdot I_6 + \sum_{t=0}^{3} \beta^{3-t} C_{64+t}, \qquad P = I_7 = \sum_{k=0}^{67} \beta^{67-k} \cdot C_k.$$

The last line takes in the four points that remain after seven lines of nine.

The `EndoscalarStage` holds $e$, and the `PointsStage` holds every $C_k$ and
every **interstitial** $I_s$. Both are committed after $\text{pre\_beta}$ is
drawn, so [`Collapse`](internal_circuits.md#nested-collapse) binds the walk's
inputs to earlier commitments: each $C_k$ must equal a field of a bridge stage
that the transcript absorbed.

| Point $k$ | $C_k$ | Bridge-Stage Field |
|---|---|---|
| 0 | $[f]$ | `BridgeF.native_f` |
| $1 + 25i + t$, $t < 21$ | $R^{(i)}[\cdot]$ in [rx order](setup.md#rx-order) | the child's field of that name in `BridgePreamble` |
| $22 + 25i$, $23 + 25i$ | $[A^{(i)}]$, $[B^{(i)}]$ | `stashed_ab_a`, `stashed_ab_b` |
| $24 + 25i$ | $[m(W, x^{(i)}, y^{(i)})]$ | `stashed_registry_xy` |
| $25 + 25i$ | $P^{(i)}$ | `stashed_p` |
| 51, 52 | $[m(w, x^{(0)}, Y)]$, $[m(w, x^{(1)}, Y)]$ | `BridgeSPrime.registry_wx0`, `.registry_wx1` |
| 53 | $R[\texttt{Application}]$ | `BridgeSPrime.native_application` |
| 54 | $R[\texttt{ApplicationStage}]$ | `BridgePreamble.application_stage` |
| 55 | $[m(w, X, y)]$ | `BridgeInnerError.registry_wy` |
| 56, 57 | $[A]$, $[B]$ | `BridgeAB.a`, `.b` |
| 58 | $[m(W, x, y)]$ | `BridgeQuery.registry_xy` |
| 59, 60 | $[a_\star]$, $[b_\star]$ | `BridgeSPrime.randomizer_a`, `.randomizer_b` |
| 61 | $[p_\star]$ | `BridgeF.native_mask` |
| 62 to 65 | $O^{(0)}_0, O^{(0)}_1, O^{(1)}_0, O^{(1)}_1$ | the children's `stashed_online_commitments` |
| 66, 67 | $O_0$, $O_1$ | `BridgePreamble.online_commitments` |

Two kinds of circuit check the walk.

- The seven standalone `EndoscalingStep(s)` circuits check the first seven lines.
- `Collapse` checks the four updates in the final line. It also checks that every point of the `PointsStage` is on the curve, that
  every $C_k$ equals its bridge-stage field in the table above, that the
  `EndoscalarStage` holds bits and their products, and that the exported $E_8$
  equals $I_7$. It checks that the lift of the `EndoscalarStage` endoscalar equals the
  $\beta_q$ of the challenge stage.

## Native Walk {#native-walk}

The native walk runs in circuits over $\F_p$ and folds $58$ points of $\E_p$
into $P_q$. The points are $C_{q,0} = [f_q]$ and $C_{q,j+1} = [\psi_{q,j}]$ for
the [nested batched polynomials](batch.md#nested-p).

$$I_{q,-1} = C_{q,0}, \qquad I_{q,s} = \beta_q^9 \cdot I_{q,s-1} + \sum_{t=0}^{8} \beta_q^{8-t} \cdot C_{q,9s+t+1} \quad (s = 0, \dots, 5),$$

$$I_{q,6} = \beta_q^3 \cdot I_{q,5} + \sum_{t=0}^{2} \beta_q^{2-t} \cdot C_{q,55+t}, \qquad P_q = I_{q,6} = \sum_{k=0}^{57} \beta_q^{57-k} \cdot C_{q,k}.$$

The last line takes in the three points that remain after six lines of nine.

Unlike the nested walk, the native walk reads its points from the stages in
which they were first committed, so it has no second copy to compare. Each of
those stages is fixed before the challenges of this fuse at which its points
are opened, with one exception: $[m_q(W, x_q, y_q)]$ is fixed after $w_q$ and is
opened at $w_q$. A parent opens that commitment at its own $w_q$ instead.

| Point $k$ | $C_{q,k}$ | Held In |
|---|---|---|
| 0 | $[f_q]$ | `points::FStage` |
| $1 + 24i + t$, $t < 10$ | $R_q^{(i)}[\cdot]$ of `EndoscalingStep(0..=6)`, `Collapse`, `EndoscalarStage`, `PointsStage` | `points::PreambleStage` |
| $11 + 24i + t$, $t < 9$ | $R_q^{(i)}[\cdot]$ of the nine bridge stages | `points::BindingStage` |
| $20 + 24i$ | $R_q^{(i)}[\texttt{ChallengeStage}]$ | `points::BindingStage` |
| $21 + 24i$, $22 + 24i$ | $[A_q^{(i)}]$, $[B_q^{(i)}]$ | `points::BindingStage` |
| $23 + 24i$ | $[m_q(W, x_q^{(i)}, y_q^{(i)})]$ | `points::BindingStage` |
| $24 + 24i$ | $P_q^{(i)}$ | `points::BindingStage` |
| 49, 50 | $[m_q(w_q, x_q^{(0)}, Y)]$, $[m_q(w_q, x_q^{(1)}, Y)]$ | `points::RegistryWxStage` |
| 51 | $[m_q(w_q, X, y_q)]$ | `points::AbStage` |
| 52, 53 | $[A_q]$, $[B_q]$ | `points::AbStage` |
| 54 | $[m_q(W, x_q, y_q)]$ | `points::FStage` |
| 55, 56 | $[a_{q,\star}]$, $[b_{q,\star}]$ | `points::RegistryWxStage` |
| 57 | $[p_{q,\star}]$ | `points::FStage` |

The `points::WalkStage` holds $e$ with its products and the interstitials
$I_{q,s}$. Three kinds of circuit check the walk.

- Each `endoscaling_step[s]` checks one line of the recurrence.
- `bind_endoscalar` checks the final update and curve membership of $[f_q]$
  and every input in the table. It checks that the `WalkStage` holds the hoisted $\text{endo}(\text{pre\_beta})$, and that
  $I_{q,6}$, $[A_q]$, $[B_q]$ and $[m_q(W, x_q, y_q)]$ equal their slots of the
  [native unified instance](proof.md#native-unified).
- Native `collapse` checks each child's $14$ points in `points::BindingStage` against
  that child's native unified instance.

### Fixing Order {#fixing-order}

A native points stage is committed as soon as its points exist, and its
commitment is placed in the next bridge stage that the transcript absorbs.

| Points | Native Stage | Carried By | Fixed Before |
|---|---|---|---|
| every nested commitment of both children | `points::BindingStage`, `points::PreambleStage` | `BridgePreamble` | $w$ |
| $[m_q(w_q, x_q^{(i)}, Y)]$, $[a_{q,\star}]$, $[b_{q,\star}]$ | `points::RegistryWxStage` | `BridgeSPrime` | $y$ |
| $[m_q(w_q, X, y_q)]$, $[A_q]$, $[B_q]$ | `points::AbStage` | `BridgeAB` | $x$ |
| $[m_q(W, x_q, y_q)]$, $[f_q]$, $[p_{q,\star}]$ | `points::FStage` | `BridgeF` | $u$ |
| $e$, $I_{q,0}, \dots, I_{q,6}$ | `points::WalkStage` | none in this fuse | committed after $\text{pre\_beta}$ |

The commitment of the `WalkStage` and the commitments of this fuse's own nested
polynomials are fixed one level up. A parent places $R[\texttt{PointsWalk}]$ in
its `BridgePreamble` stage, as the child's `points_walk`, and the nested
commitments in its own `points::BindingStage` and `points::PreambleStage`.
