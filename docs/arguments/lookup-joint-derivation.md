# Joint lookup transcript derivation

This supplement maps the lookup part of the algebraic simulator to the current
native prover and independent verifier. It uses ideal independent uniform
algebraic mask cells. Replacing the implementation's generator by those cells,
and hiding or simulating commitments, are separate composition steps.

## Source map and notation

Paths below are relative to `prover/src/` unless a
verifier path is given. Function names, rather than moving line numbers, identify
the implementation contract.

| Observable or derived object | Implementation |
|---|---|
| Two roots, layer messages, child evaluations, final `h1` | `gkr.rs::prove_tree` |
| Product leaves, including the single delta leaf on each side | `lookup.rs::Leaves::fill` |
| Bottom `1+u*v` combine and all higher products | `gkr.rs::Tree::streamed`, `layer_chunk`, `combine_down` |
| Staircase sum and transmitted coefficients | `sumcheck.rs::prove`, `Mask::{sum,round}` |
| Each unmasked layer polynomial | `gkr.rs::LayerProver::round` and `Pairs::add` |
| Layer deferred terms and target | `gkr.rs::layer_claim` |
| Bottom deferred terms and target | `lookup.rs::leaf_claim` |
| Verifier roots, omitted coefficients, layer claims and `h_cw` | `verifier/src/tree.rs::verify_tree`, `sumcheck.rs::verify` |
| Disjoint cells across repeated lookup executions | `relation.rs::lookup_cells`, `gkr.rs::Cells::{new,count}` |
| Jointly squeezed fingerprint challenges | `relation.rs::prove_subprotocols` (the `joint` branch) |

Write `N = placement.n + 1` for tree depth, `j=0,...,N-1` for a layer
reduction, `m_j=j+1` for its cube-coordinate count and `v_0=1`, `v_j=j+2`
for `j>0` for its total sumcheck variable count. Layer `j` binds cube
coordinates `x^(j)` and, when `j>0`, an additional `w` coordinate. Define
`z_j=prod_i x_i^(j)(1+x_i^(j))` over the cube coordinates only. The final
post-child blending challenge is `u`; this is not the sumcheck's `w` challenge.
For each `k=1,...,N`, the four committed cells are
`R_k(t,w)=a_k+b_k*t+c_k*w+d_k*t*w`. They are independent of delta and of
all staircase cells. The source uses `cells.r[0]=usize::MAX` as an unused
sentinel and never accesses a layer-zero R mask.

All statements below fix the complete verifier challenge schedule, so points
can be used in a distributional factorization before their physical wire
position. This is an interactive algebraic law. Identification with a buffered
Fiat–Shamir challenger requires the separate oracle argument.

## Root law, including the zero cases

The last leaf on each side is `(1+delta,1)`, whose bottom combination is
`1+(1+delta)*1=delta`. Every other active leaf is an honest tuple fingerprint
or its power; inactive and padding leaves contribute one. Consequently

```
root_0 = delta * Pi_0,
root_1 = delta * Pi_1,
Pi_0 = F_public * Pi_1.
```

The last identity uses the valid integer lookup identity. The verifier checks
`root_0 == root_1*F_public` and then `root_0 != 0`. It does not reject
`root_1` independently; under the equality check, nonzero `root_0` implies
both nonzero `root_1` and nonzero `F_public`.

If `Pi_1 != 0`, then for uniform delta, `root_1` is uniform on all of L,
including zero, and the other root is its public multiple. This is a bijection
on delta, not two independently hidden roots. The inverse, used only in the
proof, is `delta=root_1/Pi_1`; the simulator never computes it. The full-law
sampler does not condition on successful verification. A sampler restricted
to accepting roots additionally requires nonzero `F_public` and conditions
delta to be nonzero, giving a uniform root on `L*`.

The exceptional and fatal cases are explicit:

* `Pi_1 != 0`, `delta=0`: both roots are zero, and the root check rejects.
  The full-law sampler already reproduces this branch with probability
  `1/|L|`; it need not be charged as an algebraic exception.
* `Pi_1=0`: both roots are zero for every delta; the root check rejects.
* `Pi_1!=0`, `F_public=0`: the first root is zero and the second is uniform
  on L before delta conditioning; the root check still rejects.

The `Pi_1=0` case is contained in `Pi_0=0`. Conditional on any alpha, each
active query tuple fingerprint is monic linear in gamma. If the query-side
tuple capacity is `L_i`, then `Pr[Pi_0=0] <= L_i/|L|`. An active Frobenius power
has the same zero set as its base fingerprint. A valid integer multiset
identity ensures that an active private-table or public factor vanishing also
makes `Pi_0` vanish. Thus tuple width and multiplicity exponents need not
multiply this hiding bound. The actual zero set can depend on the witness.
There is no exact unconditional witness-free root-law assertion on the
`Pi_1=0` schedules; they contribute exceptional probability to the statistical theorem.
Conditioning on successful verification without accounting for that mass would
be incorrect.

`prove_tree`, `prove_lookup` and their layer and leaf claim builders neither
invert delta nor reject a zero root. They generate the complete algebraic
prefix in those cases. The CLI's `run` generates the complete proof, calls
`relation::verify_salted_timed` before `publish_outputs`, and propagates a root
rejection without publishing proof or trace bytes. `with_rank_retries` retries
only a typed `pad_guard::Failure`. A rank-guard failure occurs inside proof
generation and therefore takes precedence if it co-occurs with a zero root;
the simulator must retain this order. On guard success, zero-root fatal
behavior is a deterministic function of the already sampled roots, not a new
exception or a reason to condition the mask distribution.

## One joint block for bottom reuse

Let `A_j,B_j` be the two unmasked child multilinear evaluations at
`x^(j)`. They may depend on the witness and delta but never on any R or
staircase cells: the tree tables themselves are unmasked. `prove_tree` sends

```
e_(j,0) = A_j + z_j*c_(j+1),
e_(j,1) = B_j + z_j*(c_(j+1)+d_(j+1)).
```

For `j<N-1`, this pair is an affine bijection of `(c_(j+1),d_(j+1))`
when `z_j!=0`, with matrix `z_j*[[1,0],[1,1]]`. Its determinant is `z_j^2`.
The coordinates `a_(j+1),b_(j+1)` are nuisance coordinates at this stage.

The final child pair and `h1` reuse `c_N,d_N`. They must be analyzed together.
The point assigned after the last layer is `(x^(N-1),u)`, so the source's
`zn=z_factor(&point[..N])` equals the same `z=z_(N-1)` as the last child pair.
The source sends

```
e0 = A + z*c,
e1 = B + z*(c+d),
h1 = z*(a+b*u+c+d*u).
```

Their linear part on `(a,b,c,d)` is

```
z * [ 0  0  1  0
      0  0  1  1
      1  u  1  u ].
```

Fixing `b` and taking columns `(c,d,a)` leaves
`z*[[1,0,0],[1,1,0],[1,u,1]]`, determinant `z^3`. For every requested
triple `(e0,e1,h1)` and every `b`, the unique inverse is

```
c = (e0+A)/z,
d = (e0+e1+A+B)/z,
a = h1/z + b*u + c + d*u.
```

Thus the entire triple is uniform on `L^3`, with exactly `|L|` preimages
among the four bottom cells, for every fixed witness, delta and `u`, provided
`z!=0`. This includes `u=0` and `u=1`: neither is an exceptional case.
The remaining coordinate `b` is uniform conditional on the triple under the
displayed parameterization. The conditional values of `a,c,d` can depend on
the witness; the proof does not require the oracle cells themselves to be
witness independent.

When `z=0`, the matrix has rank zero and the triple is exactly `(A,B,0)`.
It need not be witness independent. No inverse or independent-uniform sampler
is valid in that case. The nonbottom pairs have the corresponding rank-zero
exception `(A_j,B_j)`. Since a product in a field vanishes exactly when one
factor vanishes, these failures occur precisely when a bound cube coordinate
is zero or one. Their union is at most `2*sum_j m_j/|L|`. The existing bound
using `2*sum_j v_j/|L|` is conservative. The extra `w` coordinates and the
post-pair interpolation coordinates need not be excluded for this rank claim.

## The staircase messages remain jointly fresh

For a staircase with `v` variables and degree five, the wire contains its cube
sum G and five coefficients per round: degrees `0,2,3,4,5`. Fix the entire
witness, delta and R-cell assignment. `LayerProver` reads those values, its
challenge points and tree tables, but never its own staircase cells (nor any
other staircase). Its unmasked round polynomials `s_i` are now fixed.

Fix each nuisance coordinate `g_(i,1)` arbitrarily. For nonzero rho, every
requested message vector has exactly one assignment of the active coordinates
`c,g_(i,0),g_(i,2..5)`, given by

```
g_(i,d) = (sent_(i,d)+s_(i,d))/rho                 (d=2,...,5),
g_(i,0) = (sent_(i,0)+s_(i,0))/rho
           + sum_(d=1,...,5) g_(i+1,d),
c = G + sum_(d=1,...,5) g_(0,d).
```

The second formula uses a zero tail in the last round. Hence the `1+5v`
messages are uniform for every fixed R-cell assignment, and the fiber size is
`|L|^v`. Conditioning first on the child/bottom reveal block and then mixing
its R-cell fibers preserves this same uniform law. Staircase messages from
distinct layers are independent, because their cells are disjoint. The reuse
of `R_j` in the next layer's summand changes only the fixed offsets `s_i`.

At `rho=0` the transmitted round coefficients are unmasked and the argument
does not apply. G remains random, but that marginal fact cannot hide the other
messages. This exception costs `1/|L|` per layer.

## All remaining lookup algebraic values are derived

The simulator samples one root uniformly on all of L, each nonbottom child pair, the one
bottom triple, and each staircase message vector as described above. It then
replays the verifier on that complete sampled wire sequence and fixed coins:

1. Set the initial running claim to `root_0+r0*(root_0+root_1)`.
2. Before the lowest reduction, add one to account for the `1+u*v` combine;
   higher reductions add nothing. The prover's `LayerProver` sums the product
   `u*v`, so this adjustment is required even with perfect masks.
3. For every sumcheck, add `rho*G` to its input claim. In each round reconstruct
   the omitted degree-one coefficient as the current claim plus the sum of
   the sent degrees two through five, then evaluate the whole polynomial at
   the round challenge. This gives `final_value` without the witness.
4. Form each layer claim exactly as `layer_claim`: its staircase coefficients
   are `rho*Mask::weights(bound,5)`. When `j>=1`, append R-cell coefficients
   `f*(1,u,w,u*w)`, where
   `f=prod_i(1+x_i^(j))*Z_j(parent_point)` and `u=parent_point[j]`.
   The target is `final_value+eq(parent_point,x)*e0*e1`, with the product term
   additionally multiplied by `1+w` when `j>=1`.
5. After a child pair, set `claim=e0+r*(e0+e1)` and the next point to the cube
   coordinates followed by r. After the bottom `h1`, set `h0=claim+h1` and
   `h_cw=h0+cw*(h0+h1)`. All of these are public deterministic functions.
6. Run `lookup.rs::leaf_claim` (or the independent verifier's matching builder)
   on the public relation, gamma, alpha and the derived `TreeEnd`. This
   constructs the exact terms on column bits, delta and `R_N`, moves public
   constants to the target, and introduces no extra revealed evaluation.

The final mask evaluation `g_j(bound)` is not separately sent. Its value is
determined by the wire only after fixing the unmasked summand; it should not
be sampled as another independent observable. The public deferred claim is a
linear combination of that evaluation and R-cell values, with the public
target from step 4. The later batch proves that claim against the commitment.

The complete lookup prefix therefore has, conditional on the stated good
schedule, exactly the sampler's law. More explicitly, for each admissible
sampled wire vector there are
`|L|^(2N-1+sum_j v_j)` compatible mask assignments: `2N-1` nuisance R
coordinates and one nuisance coordinate per
staircase variable. This fiber count is independent of the witness and of
every sampled wire value. It proves a joint distribution, not a collection of
individual-value hiding claims. Distinct r8 lookup executions use distinct
delta, R and staircase cells, so the same proof applies jointly to the repeated
fingerprints even though they share witness columns.

The distributional order is roots, R reveals, then staircases; the wire order
interleaves each staircase and its child pair. The equality is for the whole
fixed-schedule distribution, not a causal online sampler in that reordered
sequence. Lower-cell assignments compatible with this prefix can later be
conditioned on and integrated out in the pad/batch/opening argument; they must
not be fixed before the prefix's active masks are sampled.

## Corrections to previous formulations

* The bottom pair and `h1` do not use disjoint active cells. The rank-three
  calculation above replaces the separate coverage assertions in
  `research/echo-simulator-proof.md` and the paper's lookup coverage paragraph.
* A nonzero `Pi_1` alone is insufficient for an accepting root law when the
  public factor can vanish. It is sufficient for the full-law sampler on L,
  which derives zero-root rejection from the sampled roots. An accepting-only
  sampler additionally needs nonzero public factor and delta.
* Nonzero root sampling is a conditional law, not the real unconditional law;
  delta is sampled on all of L by the implementation. Simulating its zero case
  exactly removes its `1/|L|` exceptional term.
* Staircase rows determine the mask only after fixing the unmasked summand.
  A deferred mask evaluation is not an extra independently uniform reveal.
* Boolean final interpolation challenges and `w` challenges are harmless for
  the lookup reveal rank. Boolean cube-binding coordinates are the actual
  rank-zero exceptional cases.
