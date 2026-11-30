# Decompression

Decompression takes a [compressed rank-14 wallet proof](compression.md) and
produces a rank-14 aggregator [Fuse proof](../iop.md) with the same output
header and online commitments. The result can be used as a child in another
aggregator Fuse.

## Preliminaries {#decompression-preliminaries}

- The wallet and aggregator have separate registries. The aggregator
  registers every wallet application step, next to any steps of its own.
  Registration is manual: a finalized `Application` does not keep its steps,
  so the application registers the wallet's steps with both builders.
  `finalize_with` checks headers, not steps: it refuses an aggregator that
  does not register the wallet's header type at every suffix the wallet's
  steps output, so a missing wallet step whose output header another
  registered step also outputs is not caught. Step indices are local to each
  application.
  Ragu registers the internal `Decompress` step and its circuits in the
  aggregator. These circuits verify the incoming proof using the native and
  nested registries of the wallet application supplied to `Decompression::new`.
  The resulting proof uses the aggregator's registries.
- Both applications use the same header size and share one parameter
  instance. The aggregator supports sizes from 1 through 195 field elements,
  including the suffix. The Standard wallet's
  [gate budget](../../guide/configuration.md#header-size-trade-offs)
  limits a wallet and aggregator pair to at most 194. On each curve the
  wallet's generators are a prefix of the aggregator's.
- Registering a step records the header type and suffix of its `Left`,
  `Right`, and `Output`. For every header the wallet's steps output, one of
  the aggregator's registered steps must declare the same type and suffix,
  whether or not the header carries online polynomials. Setup refuses an
  aggregator that misses one.
- For an output with online polynomial slots, the prover supplies their
  coefficients to `Application::decompress_with_polynomials`.
  `Application::decompress` supplies the padding polynomials for padding-only
  outputs.
  The decompression proof binds both output commitments to the wallet
  proof's commitments.
- The aggregator runs the wallet verifier's arithmetic in two circuits, one
  for each field of the cycle: the *native circuit* over the circuit field
  $\F_p$ and the *nested circuit* over the scalar field $\F_q$. Each is
  larger than a polynomial at the aggregator rank holds, and is cut into
  *pages*: internal circuits at the aggregator rank.
  The diagrams show the stage commitments carried by the aggregator proof.
  The two circuits draw no challenges of their own.
- Four protocol runs meet in a decompression, and a subscript names the run
  that a challenge belongs to. The field side, native or nested, is a
  separate matter, marked by $q$ as elsewhere.

  | Run | Subscript | Its Challenges in This Chapter |
  |---|---|---|
  | the Fuse that produced the wallet proof | $F$ | replayed by the circuits: raw squeezes on the native side, their lifts on the nested side and for both $\beta$ |
  | the compression of the wallet proof | $C$ | replayed by the circuits: each is the lift of a squeeze, with squeezes of its own for each curve |
  | the Fuse of the aggregator step that carries the circuits | $\text{step}$ | fresh: application slots open at $w_{\rm step}$ and the host IPA helper opens at $y_{\rm step}$ |
  | a Fuse that takes the result as a child | $\text{parent}$ | fresh: its $y$ is the point at which the claim targets are evaluated |

  The sequence diagrams below show what the prover commits and what the
  circuits check, phase by phase. They are views of one construction, and the
  decompression's circuits exchange no messages and draw no challenges.

## Protocol in Detail {#decompression-protocol}

The prover $\mathcal P$ has a compressed wallet proof $\pi$ and its output
header data. The decompression API first runs the wallet verifier on
$\pi$ while preparing the witness, then checks that the supplied
coefficients commit to $\pi$'s two online commitments. If both succeed,
the decompression step fuses two bootstrap proofs with unit input
headers. The step encodes the
wallet proof's output header data and constrains the encoded header's
type suffix to differ from `Dummy` and zero.

Every aggregator proof carries both sides' pages and the statement circuit.
The last page of a side is its binding circuit.
For the decompression step the prover supplies $\pi$ to these circuits.
For any other step the prover reuses witnesses prepared at setup from the
wallet application's compressed bootstrap proof. The
[statement check](#4-claims) gives the required header and openings.

The native circuit replays the wallet's Fuse and compression transcripts.
The aggregator step's own Fuse supplies $w_{\rm step}$ for its openings.
When another Fuse consumes the result, it evaluates the native claim
targets at its fresh $y$ and the nested targets at the lift $y_q$.

```mermaid
flowchart TB
    accTitle: Boundaries of a decompression
    accDescr: The compressed wallet proof supplies its circuit-field parts to the native circuit and its scalar-field parts to the nested circuit. The native circuit replays the wallet proof's Fuse and compression transcripts. The two sides exchange challenge bits, run commitments and the digits of full-width scalars, and each recomputes the commitments of the other's stages. The enclosing aggregator Fuse supplies the registry and IPA polynomial evaluations through its own online batches. The openings are batched into the step's accumulator with an outgoing source restriction, and the claims of the pages and of the statement circuit join the step's frontier. A consumer folds those claims at a fresh challenge of its own and inherits the restriction, or checks both at a root.
    W["Compressed wallet proof<br/>instance and messages;<br/>its Fuse and compression<br/>challenges are replayed"]
    ON["Online batches of the step<br/>wallet registry restrictions,<br/>s(X) of each IPA,<br/>opened at y_step"]
    NA["Native circuit<br/>replay both transcripts,<br/>host scalar equations,<br/>nested point arithmetic"]
    NE["Nested circuit<br/>lift the same bits,<br/>nested scalar equations,<br/>host point arithmetic"]
    FR["Frontier of the step<br/>claims of the pages,<br/>each side's last binding,<br/>and of the statement circuit"]
    AC["Accumulator of the step<br/>online openings, batched;<br/>outgoing source restriction"]
    CO["Consumer<br/>a parent Fuse, or the<br/>compressed verifier<br/>at a root"]
    W -->|"circuit-field parts"| NA
    W -->|"scalar-field parts"| NE
    NA <-->|"challenge bits,<br/>run commitments,<br/>digits of scalars"| NE
    ON -->|"registry values,<br/>s at y_step"| NA
    ON -->|"registry values,<br/>s at the lift of y_step"| NE
    ON --> AC
    NA --> FR
    NE --> FR
    FR -->|"folded at the<br/>consumer's fresh y"| CO
    AC -->|"restriction inherited,<br/>or checked against<br/>the wallet registry"| CO
```

The figure has four parts: the wallet proof with the two transcripts that
it fixes, the circuit of each side, and the enclosing step with its consumer.
Neither side's circuit verifies the wallet proof alone. Each side does the scalar
arithmetic of its own field and the group arithmetic on the other side's
points, and what one side takes from the other is held by the binding
claims. What leaves the step is of two kinds. The online openings, the
registry values among them, are batched into the step's accumulator, and the
outgoing source restriction is an obligation that a parent inherits. The
pages and the statement circuit are internal circuits of the profile,
so the claims that they are satisfied are in the step's frontier.

### Phase 1. Commit the wallet proof in stages {#1-compressed-proof--stages}

```mermaid
sequenceDiagram
    participant P as Prover
    participant V as Verifier
    Note over P: Native side<br/>The parts of π in the circuit field,<br/>the instance and then the messages
    P->>V: [instance], [messages]
    Note over P: Nested side<br/>The parts of π in the scalar field,<br/>one stage per run,<br/>and the nested IPA c on its own
    P->>V: [run₁], …, [runₘ], [trailing]
    Note over V: Masks hold each stage to its positions
```

Stage masks specify where the circuits read each field of $\pi$.
$\mathcal P$ commits to those stages and keeps the field values as witnesses.
A mask confines a stage to its gates and does nothing else. It does not make
an accepted stage the encoding of $\pi$ that the honest prover commits, which
has zeros in every unused coefficient.
[Phase 2](#2-transcript--challenges) says where the difference matters.

1. **Native.** The host commitments $[\mathrm{instance}]$ and
   $[\mathrm{messages}]$ hold the circuit-field parts of the instance and
   the compression messages, respectively. The instance stage also holds
   the wallet proof's encoded output header, followed by the flag and staged digest
   for the enclosing step's statement claim.
2. **Nested.** Each scalar-field run of the compression transcript has its
   own nested stage commitment $[\mathrm{run}_i]$. The nested IPA's final
   scalar $c$ is checked after the last squeeze and occupies a separate
   $[\mathrm{trailing}]$ stage.

### Phase 2. Replay the wallet transcripts {#2-transcript--challenges}

```mermaid
sequenceDiagram
    participant P as Prover
    participant V as Verifier
    Note over P: Native side<br/>Squeeze each challenge and keep its 143 bits<br/>For the host curve's compression challenges,<br/>also their scalar in the circuit field, the lift
    P->>V: [lifts]
    Note over V: Replay Fuse and compression using the staged fields<br/>Absorb each [runᵢ] at its position in the transcript<br/>Range-check each raw squeeze and extract its low 143 bits<br/>Hold each lift to [lifts]
    Note over P: Nested side<br/>Take the same 143 bits and their scalar<br/>in the scalar field, the lift
    P->>V: [lifts] (free coefficients zero)
    Note over V: Hold each lift to [lifts]<br/>Native side recomputes this [lifts]<br/>from the squeezed bits
```

1. **Native replay.** Replay wallet Fuse over its eight bridge commitments,
   with each of the instance's three
   [digests](../construction/walks.md#fixing-order) absorbed after the bridge
   commitment of its round.
   For [wallet compression](compression.md#compression-protocol), read the
   instance fields, the encoded output header and the compression messages
   in that order.
   Skip the four enclosing-step fields. Absorb each $[\mathrm{run}_i]$ at
   its position in the transcript.
2. **Challenge extraction.** Range-check each raw squeeze against $2^{254}$
   and extract its low 143 bits. Both curves use lifts of the compression
   challenges. Fuse uses the first eight raw squeezes on the native side,
   their lifts on the nested side, and a lift of the ninth for each $\beta$.
   The native $[\mathrm{lifts}]$ stage holds the host compression lifts.
3. **Nested lifts.** The nested circuit receives the challenge bits as
   witnesses. In order, their $[\mathrm{lifts}]$ stage, whose free
   coefficients are zero, holds the nested compression lifts, the wallet Fuse
   lifts of $x_F,y_F,u_F,w_F$, then the host compression lifts into $\F_q$.
   Wherever it scales by the bits, it constrains their lift to the matching
   stage wire. The native circuit
   recomputes the commitment with the bits from replay. The native binding
   claim checks it against the nested stage.

The honest prover zeroes unused run coefficients, reproducing the points
`verify_compressed` absorbs. The stage masks permit other values there.
The circuit absorbs the full stage commitment, so the same wallet proof
fields can produce different challenges across attempts. Each commitment
binds the run's used wires before the next challenge.
[Compression's single-challenge bound](compression.md#compression-verifier)
applies to a fixed false identity. A bound for adaptive queries across all
rounds of this circuit transcript remains open.

### Phase 3. Check the wallet verifier's equations {#3-challenges--the-verifiers-checks}

```mermaid
sequenceDiagram
    participant P as Prover
    participant V as Verifier
    Note over P: Both sides<br/>Run the verifier's arithmetic in the side's field<br/>and derive its commitments over the points it holds
    P->>V: [digits] (free coefficients zero), [carry]
    Note over V: Field identities, in the side's field<br/>Derived commitments, as endoscalar chains<br/>Full-width scalings, by the other side's digits<br/>Equalities with the instance and the IPA final check
    Note over V: Each side recomputes the other side's [digits]
```

Each side's checks run in one circuit, so an intermediate value is a wire
that a later check reads directly. Where the two fall on different pages,
the value passes through the committed $[\mathrm{carry}]$ stage, which every
page of the side loads. The page that holds the wire constrains a slot of
the stage to it, and the page that reads it names the slot in the wire's
place. Every page's claim sums the same stage commitments and the one
$[\mathrm{carry}]$ commitment, each held to its own gates by its mask, so
the reader sees the value the holder constrained. Before any page is
registered, the cut is checked against the side's whole circuit: each gate
and each constraint on one page, each slot a page reads held to a wire by
another, and the output on the last page.

1. **Field equations.** The native circuit checks the host scalar equations
   over $\F_p$ and the nested circuit the nested scalar equations over $\F_q$.
   Each recomputes the claim targets, fold, split, opening batch and IPA
   scalars. Inverse checks require the compression challenges $r_C,z_C$,
   every batch denominator $u_C-x_j$ and every IPA round challenge $u_j$ to be
   nonzero.
2. **Curve equations.** The native circuit checks nested points. The nested
   circuit checks host points. Each side checks curve membership for every supplied
   point, derives the folded commitments and $[H]$, and checks that the
   IPA's final multiscalar multiplication equals the identity. For each
   round $\mathcal P$ supplies a point $Q_j$. The circuit checks
   $u_j Q_j=L_j$ before using it as $u_j^{-1}L_j$.
3. **Scalars used on the other side.** Challenge bits drive endoscaling.
   For the full-width IPA scalars $v,c,c\,b\,z_{\rm IPA}$, each side writes
   signed digits to its $[\mathrm{digits}]$ stage, whose free coefficients
   are zero. The other
   side uses the digits for its point scalings and recomputes the stage
   commitment. Native digits also carry the decompression flag. Nested
   digits also carry both coordinates of $[A]$ and $[B]$, and
   $\texttt{bridge\_alpha}^2$. The native circuit uses these five values to
   rebuild `BridgeAB` and check both `BridgeAB` and
   `ChallengeStage` against the wallet instance.

#### Registry evaluations {#registry-evaluations-and-g}

The standalone wallet verifier evaluates $m(W,X,Y)$ itself. For the same
values, the circuits use openings of nine restrictions $m(W,a,b)$ per field.
In slot order their $(a,b)$ are
$$
(r_C,y_C),\ (x_F,y_F),\ (x^{(0)},y^{(0)}),\ (x^{(1)},y^{(1)}),\ (u_F,y_F),\
(x^{(0)},y_F),\ (x^{(1)},y_F),\ (x^{(0)},u_F),\ (x^{(1)},u_F).
$$
Here $r_C,y_C$ are challenges of the wallet compression,
$w_F,x_F,y_F,u_F$ are challenges of the wallet Fuse, and
$x^{(i)},y^{(i)}$ are those of the wallet proof's child $i$. The polynomial
$m$ of this section is the wallet's registry, and not the aggregator's own.

Open each of the first two restrictions at every internal registry point
$\omega_j$, including the masks' points. Also open
$m(W,x_F,y_F)$ at $w_F$, the wallet proof's own circuit point (native only),
$u_F$, and the wallet compression's $w_C$. Open each of the other seven
restrictions at $w_F$.

1. Before $w_{\rm step}$, the step commits to the two restrictions inherited
   from its aggregator children, then the nine above. The online input
   stage fixes their coordinates and nonfixed opening points.
   Each opening value has a wire in the online query stage. Every extension
   circuit, including the statement and binding circuits, loads these two
   stages first, as does the Fuse helper.
2. The circuits match the coordinates and opening points to the wallet Fuse
   and compression challenges and the children's values. They bind the
   evaluations they read, which the prover supplies, to their query wires.
   The native side
   also binds the wallet proof's own circuit domain point, which the helper
   checks belongs to the wallet registry domain.
3. The step's Fuse batches the openings and both ends of each
   [mesh intersection](../poly-oracle.md#v6-registry). Seven helper
   restrictions are fixed before $y_{\rm step}$, one before $x_{\rm step}$
   and the outgoing restriction before $\alpha_{\rm step}$. The helpers fix
   the wallet registries' tags. A parent inherits the outgoing restriction.
   At the root the [compressed verifier](../poly-oracle.md#v6-terminal) checks
   it against the wallet registry once per field.

#### IPA generators {#decompression-ipa-generators}

For each wallet IPA, the folded generator is $G'=[s]$, where
$s(X)=\prod_{i=0}^{k-1}(1+u_{k-1-i}X^{2^i})$ over that IPA's round challenges
$u_i$. The decompression step binds the two supplied $G'$ points with one
profile polynomial on each curve: the host $s$ in the native online batch,
the nested $s$ in the nested online batch.

1. **Fix the round challenges.** Before $w_{\rm step}$ the decompression
   step stages the raw squeeze for the nested IPA's last round challenge.
   This is the wallet compression transcript's final squeeze, after both
   IPAs' round messages. The step opens its left input's first slot at
   that digest.
   Under the decompression flag the native circuit equates the opening point
   with the last squeeze it replayed. This fixes both IPAs' round
   challenges before $w_{\rm step}$ under the sponge's collision and
   preimage resistance.
2. **Host IPA.** The decompression step commits $s$ in the native online
   batch before $y_{\rm step}$ and opens it at $y_{\rm step}$. Under
   the flag, the native circuit checks the opening against $s(y_{\rm step})$
   and the nested circuit holds the host $G'$ to that batch commitment.
3. **Nested IPA.** Every step commits the nested $s$ in the nested online
   batch before $y_{\rm step}$ and opens it at the lift
   $y_{{\rm step},q}$. The nested circuit checks the opening against
   $s(y_{{\rm step},q})$, and the native circuit's $G'$ must equal that
   batch commitment. Neither check is under the flag.

For a decompression step, both polynomials in each equality are fixed
before its opening challenge. If they differ, they agree only at a root of their
difference. At aggregator rank a uniform nested lift hits such a root with
probability at most $2^{15}/2^{143}=2^{-128}$. The host check uses the
larger range of the raw challenge.

In an ordinary step the flag disables the host IPA helper check. The nested
opening check still runs, but the wallet IPA challenges can depend on
$y_{\rm step}$ because the step stages no digest. The wallet statement in
this case is the unit header.

### Verifier checks {#4-claims}

```mermaid
sequenceDiagram
    participant P as Prover
    participant V as Verifier
    P->>V: Decompression proof
    Note over V: Statement claim<br/>The step outputs the header the circuits verified
    Note over V: Binding claims<br/>Each side exposes the other side's stage commitments
    Note over V: Accumulate the pages<br/>as internal circuits
```

Accumulation enforces the pages. A consuming Fuse folds the three
claims below. At a root, the decider checks them at its own challenges.
For each target $k(y)$, Horner-evaluate the listed fields in order at the
consumer's challenge for that side, $y_{\rm parent}$ or its lift, followed
by $0,1$. A point contributes its affine $x$
then $y$ coordinate.

1. **Native statement.** The circuit index determines the flag. For the
   decompression step, the claim takes the encoded output header, then $1$
   and the digest exposed as the left input's first opening point.
   For an ordinary step the claim targets the canonical wallet proof's
   unit header and two zeros. The application step has its own output header.
2. **Native binding.** Match the run commitments absorbed in replay and the
   recomputed nested $[\mathrm{lifts}]$ and $[\mathrm{digits}]$ commitments
   against the nested stages. Match the nested IPA's $G'$ against the
   commitment of the nested $s$ in the step's nested batch.
3. **Nested binding.** Match the recomputed native $[\mathrm{digits}]$
   commitment against its stage. Match the next three points against the
   two application output commitments and the host IPA batch commitment.
   Under the flag the nested circuit equates the two application commitments with
   the wallet proof's slots and the batch commitment with the host $G'$.

### Output {#decompression-output}

The decompression API returns an aggregator-rank proof with the wallet
proof's output header and commitments, and the supplied polynomial
coefficients. The decompression step folds the output opening claims into
its PCS accumulator. A later Fuse can open those polynomials through the
usual oracle API. The same proof can be compressed at the aggregator rank.
See the [Tachyon Stamp handoff](../poly-oracle.md#stamp-handoff) for an
application example.

In the code, decompression is implemented in `ragu_pcd`'s private
`decompress` module. Its
`verifier` module has each side's verifier as straight-line code, `whole`
runs it as the side's circuit and cuts that into pages, `circuits` has the
statement circuit, `stages` has their stages, `aggregator` registers them as
the aggregator profile's extension, and `prover` fills their polynomials.

## Privacy {#privacy}

A decompressed proof carries the wallet proof's online commitments
unchanged, and its full form exposes the supplied coefficients, so it links
to the compressed wallet proof.

Compressing a decompressed proof publishes its run commitments. The first
binds the wallet instance's host commitment coordinates and the second
binds its nested scalars, both with free coefficients zero. These points stay
the same across fresh compressions of the same underlying wallet proof, so
observers can link the published proofs.

When an ordinary Fuse consumes the decompressed proof, the parent's run
stages use the canonical wallet bootstrap proof. Compressing the parent
publishes those run commitments and uses Ragu's non-hiding
[compression](compression.md).
