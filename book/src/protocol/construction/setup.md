# Setup {#setup}

An application determines two registries, a header size and a set of steps
before it makes any proof.

## Parameters {#parameters}

| Parameter | Content |
|---|---|
| generators | $4n$ points of $\E_q$ and $4n$ points of $\E_p$ |
| Poseidon | the permutation over $\F_p$ used by the [transcript](cycle.md#transcript) |
| $n$ | gates per circuit, from the rank |
| $H$ | `HEADER_SIZE`, the length of an encoded header |
| $K$ | the number of registered application steps |
| `stage_size` | the largest number of staged values any registered step declares |
| native [registry](registry.md), tag $\kappa$ | $57 + K$ wiring polynomials over $\F_p$ |
| nested registry, tag $\kappa_q$ | $47$ wiring polynomials over $\F_q$ |
| bootstrap proof | built at finalization; see [the base case](base_case.md) |

## Headers {#headers}

A [header](../../concepts/pcd.md#headers) type has a **suffix**, a data type and
an encoding of its data as a gadget. The encoded header is a vector of $H$ field
elements,

$$\text{hdr}(\delta) = (h_0, h_1, \dots, 0, \dots, 0, \text{suffix}),$$

where $h_0, h_1, \dots$ are the elements that the gadget writes, at most $H - 1$
of them. The suffix is the last element. The scheme binds a proof to this
vector and not to the data $\delta$, so the application must make the encoding
[injective](../../guide/writing_circuits.md#injective-encodings): two values
of the data with one encoding share every proof.

| Suffix | Header |
|---|---|
| 0 | none; the trailing zero of every native internal circuit's public output |
| 1 | the unit header `()`, which carries no data |
| 2 | `Dummy`, the input header of `Bootstrap` and of no other step |
| 3 and above | application headers |

Every proof stores two **online polynomials** $o_0, o_1 \in \F_p[X]$ for its
output header, with commitments $O_0, O_1$. A header type names the kind of
polynomial in each of the two slots, or marks a slot as padding. The padding
polynomial is the constant one.

A step has six online slots, numbered $0$ to $5$ in the fixed order

$$o^{(0)}_0, \quad o^{(0)}_1, \quad o^{(1)}_0, \quad o^{(1)}_1, \quad o_0, \quad o_1.$$

The first four are its input slots, which hold the online polynomials of its two
children, and the last two are its output slots.

## Steps {#steps}

A [`Step`](ragu_pcd::step::Step) declares a left, a right and an output header
type, a number of staged values, and two phases. Its challenge is $\zeta = w$,
the first challenge of the fuse.

The first phase runs before $w$ and determines:

- the registry index of the step's circuit, stored as `circuit_id`;
- $\text{hdr}_L$ and $\text{hdr}_R$, the encodings of the children's header
  data;
- the step's own online polynomials $o_0, o_1$, each nonzero with at most $4n$
  coefficients;
- the staged values $\nu_0, \nu_1, \dots$, exactly as many as the step declares.

Of these, the fuse commits the online polynomials and the staged values before
$w$ is drawn. The registry index and the two headers are committed later, with
the native [`preamble`](stage_contents.md#native-preamble) stage.

The second phase runs after $w$. It synthesizes the step circuit with
$\zeta = w$ and yields the output header's data and the six online openings. We
write $\text{hdr}_O$ for the encoding of the output header's data.

### Application Stage {#application-stage}

The staged values are committed in their own [stage](staging.md#stages), with
$(g, m) = (1, \lceil \texttt{stage\_size} / 2 \rceil)$. The stage has this one
size in every step circuit of the application, and a step that stages fewer
values leaves the rest of the stage unused.

$$r[\texttt{ApplicationStage}] = \textcolor{#dc2626}{\v{a}_0} \, X^{2n-1} + \sum_{k \text{ even}} \nu_k \, X^{2n-2-k/2} + \sum_{k \text{ odd}} \nu_k \, X^{4n-2-(k-1)/2} + \textcolor{#dc2626}{\v{a}_{n-1}} \, X^{n} + \textcolor{#dc2626}{\v{d}_{n-1}} \, X^{3n}$$

The three [free coefficients](wiring.md#blind-gate) are uniformly random. The
stage mask at [native index](#native-registry) $53$ confines this polynomial to
the gates of the stage, and the final mask at index $54$ forces the step
circuit's own polynomial to zero on those gates.

### Step Circuit {#step-circuit}

The step circuit reserves the application stage, allocates each staged value and
equates it with its stage wire, runs the step, and then closes the online
openings.

A step may open each of the six slots at most once, at any wire. Opening slot
$s$ at $\xi_s$ allocates a wire $\eta_s$ for the claimed value. The circuit does
not check that $\eta_s$ is the slot polynomial's value at $\xi_s$; the
[batched opening](batch.md) does. After the step runs:

1. each output slot that the step left unopened is opened at $\zeta$, and its
   value is constrained to equal one;
2. each input slot that the step left unopened is opened at $\zeta$ with no
   constraint on its value.

Every slot therefore has exactly one opening $(\xi_s, \eta_s)$ per step.

The circuit also allocates two wires $(h_x, h_y)$ for the
[bridge hash](stage_contents.md#bridge-hash). They are the coordinates of the
commitment of the stage that holds $O_1$, and a step that hashes its own second
online commitment reads them.

The public output is $\zeta$, the six openings, the two wires of the bridge hash
and the three headers, which is $1 + 12 + 2 + 3H = 15 + 3H$ elements, so

$$k_{\text{app}}(Y) = \text{Horner}_Y[\zeta, \xi_0, \eta_0, \dots, \xi_5, \eta_5, h_x, h_y, \text{hdr}_L, \text{hdr}_R, \text{hdr}_O, 1].$$

The coefficient of $Y^1$ is the suffix of the output header. For a step whose
headers are encoded as gadgets, each suffix is a circuit constant.

We write $r[\texttt{Application}]$ for the step circuit's own polynomial. The
claim about a step uses the trace
$r[\texttt{Application}] + r[\texttt{ApplicationStage}]$, at the registry index
`circuit_id`, and the fuse that runs the step
[folds that claim itself](claims.md#native-claims). The trace depends on no
challenge after $w$, so both polynomials are committed before $y$ is drawn.
They exist only during the fuse: a proof does not store them, and they are not
among the polynomials of the [orders](#rx-order) below.

## Registration and Finalization {#finalization}

Registering a step with
[`ApplicationBuilder::register`](ragu_pcd::ApplicationBuilder::register) checks
the following and defers the construction of the step's circuit.

1. Neither input header of the step has the `Dummy` suffix, which is reserved
   for the [base case](base_case.md#confinement).
2. The step's index is the next unused one.
3. No header of the step names the same online polynomial kind in both slots.
4. Each header suffix maps to one header type, and only the unit header uses a
   reserved suffix.
5. `stage_size` is raised to the step's staged value count. One plus the gates
   of that stage must be below $n - 1$, the one being the
   [`SYSTEM` gate](wiring.md#system-gate) and gate $n - 1$ the
   [blind gate](wiring.md#blind-gate).

Finalizing with
[`ApplicationBuilder::finalize_with`](ragu_pcd::ApplicationBuilder::finalize_with)
then runs in this order.

1. Construct every application step circuit with the final `stage_size`.
2. Register the native internal circuits and masks. The `hashes`
   circuit takes the base-two logarithm of the native domain size as a
   parameter, which its [domain check](internal_circuits.md#hashes) uses.
3. Register the internal steps `Rerandomize` and `Bootstrap`.[^rerandomize]
4. Register the nested internal circuits and masks.
5. Finalize both registries, which derives the [tags](registry.md#tag) $\kappa$
   and $\kappa_q$.
6. Unless a bootstrap proof was supplied, fuse two dummy proofs through
   `Bootstrap` with a fixed random seed and keep the result.

[^rerandomize]: `Rerandomize` is registered with the other steps, but
    rerandomization is out of scope for this section.

## Polynomial Orders {#rx-order}

Many lists in this section run over the [rx polynomials](cycle.md#notation) of
one side in the order of `RxIndex::ALL`.

| Rx Position | Native `RxIndex` | Rx Position | Nested `RxIndex` |
|---|---|---|---|
| 0 | `Hashes` | 0 to 9 | `EndoscalingStep(0..=9)` |
| 1 | `Collapse` | 10 | `Collapse` |
| 2 | `ComputeV` | 11 | `ComputeV` |
| 3 to 4 | `BindChallenges(0..=1)` | 12 | `EndoscalarStage` |
| 5 | `BindEndoscalar` | 13 | `PointsStage` |
| 6 to 14 | `EndoscalingStep(0..=8)` | 14 | `BridgePreamble` |
| 15 | `Preamble` | 15 | `BridgeHash` |
| 16 | `InnerError` | 16 | `BridgeSPrime` |
| 17 | `OuterError` | 17 | `BridgeInnerError` |
| 18 | `Query` | 18 | `BridgeOuterError` |
| 19 | `Eval` | 19 | `BridgeAB` |
| 20 | `PointsBinding` | 20 | `BridgeQuery` |
| 21 | `PointsPreamble` | 21 | `BridgeF` |
| 22 | `PointsRegistryWx` | 22 | `BridgeEval` |
| 23 | `PointsAb` | 23 | `ChallengeStage` |
| 24 | `PointsF` |  |  |
| 25 | `PointsWalk` |  |  |

A position in these orders is not a registry index. The two numberings agree on
the native side, where the mask of each stage has the
[index](#native-registry) that the stage's polynomial has here. They part on
the nested side: `BridgePreamble` is at position $14$, and its mask is at index
$15$ of the [nested registry](#nested-registry), behind the final mask of the
`PointsStage`.

A native circuit or stage appears under three names. A circuit is named after
its module and a polynomial after its `RxIndex` variant. The registry entry of a
stage is the entry of its mask.

| Object | Name | Polynomial | Registry Entry |
|---|---|---|---|
| native circuit | `hashes`, `bind_challenges[k]` | `Hashes`, `BindChallenges(k)` | `HashesCircuit`, `BindChallengesCircuit(k)` |
| native stage | `preamble`, `points::BindingStage` | `Preamble`, `PointsBinding` | `PreambleStage`, `PointsBindingStage` |

The nested circuits are written `EndoscalingStep(s)`, `Collapse` and `ComputeV`
on every page, and a nested stage has one name.

## Native Registry {#native-registry}

Each entry is a circuit or a [mask](registry.md#registry-kinds), and the steps
are circuits. Each [mask](staging.md#masks) belongs to the
[stage](stage_contents.md) that it is named after.

| Registry Index | Entry | Kind |
|---|---|---|
| 0 | `HashesCircuit` | circuit |
| 1 | `CollapseCircuit` | circuit |
| 2 | `ComputeVCircuit` | circuit |
| 3 to 4 | `BindChallengesCircuit(0..=1)` | circuit |
| 5 | `BindEndoscalarCircuit` | circuit |
| 6 to 14 | `EndoscalingStep(0..=8)` | circuit |
| 15 | `PreambleStage` | stage mask |
| 16 | `InnerErrorStage` | stage mask |
| 17 | `OuterErrorStage` | stage mask |
| 18 | `QueryStage` | stage mask |
| 19 | `EvalStage` | stage mask |
| 20 | `PointsBindingStage` | stage mask |
| 21 | `PointsPreambleStage` | stage mask |
| 22 | `PointsRegistryWxStage` | stage mask |
| 23 | `PointsAbStage` | stage mask |
| 24 | `PointsFStage` | stage mask |
| 25 | `PointsWalkStage` | stage mask |
| 26 | `InnerErrorFinalStaged` | final mask |
| 27 | `OuterErrorFinalStaged` | final mask |
| 28 | `EvalFinalStaged` | final mask |
| 29 | `PointsWalkFinalStaged` | final mask |
| 30 | `ApplicationStage` | stage mask |
| 31 | `ApplicationFinalStaged` | final mask |
| 32 | `Rerandomize` | internal step |
| 33 | `Bootstrap` | internal step |
| $34 + i$ | application step $i$, for $i < K$ | application step |

The domain has $64$ points for $K \le 30$ and $128$ points for $31 \le K \le 94$.
A registry holds [at most $4n$ polynomials](registry.md#registry-domain), so
$34 + K \le 4n$, and a standard-profile application can register at most
$4n - 34$ steps.

## Nested Registry {#nested-registry}

| Registry Index | Entry | Kind |
|---|---|---|
| 0 to 9 | `EndoscalingStep(0..=9)` | circuit |
| 10 | `Collapse` | circuit |
| 11 | `ComputeV` | circuit |
| 12 | `EndoscalarStage` | stage mask |
| 13 | `PointsStage` | stage mask |
| 14 | `PointsFinalStaged` | final mask |
| 15 | `BridgePreamble` | stage mask |
| 16 | `BridgeHash` | stage mask |
| 17 | `BridgeSPrime` | stage mask |
| 18 | `BridgeInnerError` | stage mask |
| 19 | `BridgeOuterError` | stage mask |
| 20 | `BridgeAB` | stage mask |
| 21 | `BridgeQuery` | stage mask |
| 22 | `BridgeF` | stage mask |
| 23 | `BridgeEval` | stage mask |
| 24 | `ChallengeStage` | stage mask |
| 25 | `ChallengeFinalStaged` | final mask |

The standard profile's nested registry has a domain of $32$ points.

## Shape {#shape}

The size of each side depends on the size of the other. The nested
[walk](walks.md) folds a point for every native rx polynomial, and its
endoscaling steps are nested rx polynomials. The native walk folds a point for
every nested rx polynomial, and its endoscaling steps are native rx polynomials.
With eight endoscalings per endoscaling step, the standard profile has these
counts.

| Quantity | Arithmetic | Value |
|---|---|---|
| native rx polynomials | $17 + 9$ | 26 |
| points of the nested walk | $1 + 2 (26 + 4) + 11 + 6$ | 78 |
| nested walk steps | $\lceil 77 / 8 \rceil$ | 10 |
| nested rx polynomials | $10 + 14$ | 24 |
| points of the native walk | $1 + 2 (24 + 4) + 9$ | 66 |
| native walk steps | $\lceil 65 / 8 \rceil$ | 9 |
| native claims, of $14 \cdot 7$ places | $2 + 1 + 2 \cdot 15 + 17$ | 50 |
| nested claims, of $11 \cdot 8$ places | $2 + 2 \cdot 12 + 14$ | 40 |
| native openings | $23 + 2 \cdot 26 + 32 + 6$ | 113 |
| nested openings | $20 + 2 \cdot 24 + 26$ | 94 |

The [walks](walks.md), [claim lists](claims.md), and [opening lists](batch.md)
describe the items in these counts. The places for claims are those that the
[fold's grid](claims.md#randomizer) leaves beside the fuse's own randomizer.

The nested walk has $78$ points because the native batch has $77$ polynomials
beside $f$. The native walk has $66$ points because the nested batch has $65$
beside $f_q$.

In the code these standard-profile counts are constants of the
`internal::native` and `internal::nested` modules of `ragu_pcd`. A compile-time
assertion holds the native step count to the size of the native walk. The nested
counts are derived from the native ones. The `internal` tests assert the claim
counts, the index orders and the stage positions.
