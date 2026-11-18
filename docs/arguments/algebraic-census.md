# r8 algebraic observations and the AND/chain prefix

This source audit supplements [the joint derivation](joint-algebraic.md). It
covers the salted low-memory path of `relation::prove_with_oracle_lowmem`,
`relation::prove_subprotocols`, `batch::prove_claims_lowmem`, and
`lowmem::Channel::finish`, with the independent verifier in
`verifier`. The exact source hashes for the finite controls
are in `spec/ietf/vectors/joint-algebraic-r8.json`. This is an algebraic audit;
the hash/challenger programming and pseudorandom-generator replacements are
separate parts of `privacy.md`.

## Observable values, in wire order

In this table a staircase with `m` variables and degree `D` sends `G` and,
per round, coefficients `c0,c2,...,cD`. It sends `1+mD` fields, not the
coefficient `c1`. `sumcheck::verify` reconstructs `c1` from its running claim.

| Source | Values on the wire | Witness-free derivation |
|---|---|---|
| `lowmem::Channel::commit` | Initial commitment root | Hash-layer coupling, outside the algebraic sampler |
| `andcheck::prove_with` | 64 values `R(e)+M(e)`; degree-5 staircase with `log_n` variables; three operand evaluations | Uniform direct masks, then the conditional staircase bijection below |
| `keccak::prove_with` | One top value | Witness-dependent scalar plus its own uniform top cell |
| `keccak::prove_layer`, each of twelve layers | 128 values `R(i)+M(i)` on `D union E`; degree-5 staircase with `11+lb` variables; three operand evaluations | Uniform direct masks, then the same staircase bijection |
| `gkr::prove_tree`, called by `lookup::prove_lookup` | Two roots; each layer's degree-5 staircase and `e0,e1`; final `h1` | Coupled root pair and coupled bottom-mask map in `lookup-joint-derivation.md` |
| `batch::prove_claims_lowmem` | Degree-2 staircase with `l+7` variables; **beta before the ring switch** | Conditional slice argument; beta derived from final claim and ring values, not sampled separately |
| `lowmem::Channel::ring_switch` | 128 values `s_hat_v` | Joint pad image with distinct initial-tree openings; transpose and ring claim are derived |
| `lowmem::Channel::finish` | `sigma`; two coefficients per Phase-A round; explicit `alpha`; one coefficient per Phase-B round; interleaved commitment roots | Sample the full masked message `U` on its required hyperplane, then execute the actual computations from `U` |
| `finish`, initial-tree advice | Message opening, opening-mask opening, and two salt fields per query occurrence | One `Y_p` per distinct position; mask opening from `Enc(U)_p`, `Y_p` and `psi`; repeated occurrences reuse values and salts |
| `finish`, later-tree advice | All fields in each requested folded leaf | Encode and fold the same `U`; preserve overlapping leaves and repeated positions |
| `finish`, final advice | Entire terminal codeword, including both rate-1/2 cosets | Encode the actual last folded table; it is not an independent vector or merely the queried coordinates |

The `alpha` emitted after Phase A is the evaluation of the masked message at
the Phase-A point. The verifier calls it `v`. `sigma` is the opening-mask
inner product with the combined transparent. The code's `gamma` at this
point is the proof's `psi`; it is unrelated to lookup fingerprint `gamma`.
`finish` takes the final query positions only after all the Phase-B messages.
The joint guard runs immediately after those positions and before first-tree
advice is serialized.

There are no prover fields for ordinary wiring claims, chain `d_claim`, chain
`next_claim`, chain bottom claims, row-zero claims, or lookup leaf claims.
They are publicly reconstructed `Claim { terms, value }` objects. In
particular, `relation::prove_subprotocols`'s row-zero branch only samples a
challenge. Any diagnostic copy of `sent0`, `evals[0]`, or a running sumcheck
claim repeats a field already on the wire or a public function thereof.
Private trace outputs and the private oracle-query log are excluded from
the cryptographic view as specified in `privacy.md`.

## Exact staircase inverse

Write the cells as `c` and `g[i][0..D]`. With all challenges fixed and an
arbitrary summand that does not read these cells, write its round polynomial
as `s_i`. The code sends

```
G       = c + sum_(d=1..D) g[0][d]
C[i,0] = s_i[0] + rho * (g[i][0] + sum_(d=1..D) g[i+1][d])
C[i,d] = s_i[d] + rho * g[i][d],                     d >= 2
```

The tail sum is zero in the last round. Fix the `m` nuisance coordinates
`g[i][1]`. For `rho != 0`, invert high coefficients by
`g[i][d]=(C[i,d]+s_i[d])/rho`. Going from the last round backwards, invert
each constant using its already known tail. Finally recover `c` from `G`.
Thus every message vector has exactly `|L|^m` preimages under the full cell
map, for every fixed summand. This remains true if the summand depends
nonlinearly on other masks.

This does **not** say that the sent masked coefficients identify `g` without
knowing `s_i`. It says that they identify its effective coordinates once
the summand is fixed. The redundancy can be eliminated by replacing
`c` with `c+g[0][1]`, replacing `g[i][0]` with
`g[i][0]+g[i+1][1]` for `i<m-1`, and then deleting all `g[i][1]`.
Consequently the mask evaluation is not another independent random scalar.
In particular, the batching beta requires the ring-switch dependency in
the main derivation.

Given a public initial claim `a`, the verifier starts at `a+rho*G`; at each
round it reconstructs `c1=current+sum_(d=2..D) C[i,d]` and evaluates the
resulting polynomial at the next challenge. All running values and the
last value therefore follow from the sampled messages and public coins.

## AND-check joint law

`AndCells` allocates 64 `M` cells, three operand masks, and the staircase
in distinct positions. For fixed witness and coins, the direct reveal map is

```
U_e = R_e(witness) + M_e                         (64 fields)
E_o = Op_o(witness; p) + p0*(1+p0)*r_o          (3 fields).
```

The first block is an affine bijection in `M`. The second is an affine
bijection in `(r_A,r_B,r_C)` if `p0` is not Boolean. Neither reads the
staircase cells. The direct maps also do not read each other's masks.
Condition on these two reveal blocks, the witness and coins: their mask
cells are now fixed. The summand
`eq(r,y)*(A*(y) B*(y)+C*(y)) + mu*prod(y)` is fixed even though its dependence
on operand masks is quadratic. The staircase inverse therefore gives a
uniform independent message block on every such fiber.

The public initial claim is `skip_domain().extrapolate([0;64] || U,z)`.
`andcheck::final_claim` derives its target from the final masked sumcheck
value and the three sent operands; its coefficients are public functions
of `z`, the zerocheck point, the round point and `rho`. The later wiring
claim similarly uses those reveals and its new challenge `lambda`. Neither
requires a simulator to evaluate the unmasked operands.

Hence the **entire** AND block can be sampled by independent uniform `U`,
`E`, and staircase effective messages, and then computing all derived
claims. This is a distributional factorization for a fixed coin schedule;
the actual wire order remains `U`, staircase, `E`.

At `rho=0` the staircase cannot hide the summand; at `p0` in `{0,1}` the
operand mask vanishes. The resulting real values are the exact equations
above, not independent uniform replacements. These schedules belong in the
exceptional mass. `z` lying on the univariate interpolation domain, zero
wiring challenges, and a zero zerocheck weight do not invalidate these
mask bijections. Public invalid shapes that would instantiate a zero-round
staircase are not part of the valid production relation family.

## Chain joint law, including the top value

`keccak::top_cell` is separate from every `LayerCells` range. Its sent
top value is `v=R_top(witness;z,p,kappa)+top_mask`, hence exactly uniform.
For each layer, `LayerCells` assigns 128 `M` cells, three `r` cells and a
staircase. The direct reveal maps are

```
U_i = R_i(witness; incoming p,kappa) + M_i       (128 fields)
E_o = Op_o(witness; z,q) + q0*(1+q0)*r_o       (3 fields).
```

The top mask affects only the top value and deferred claim data. The
incoming `p,kappa` used by the next layer depend on previous challenge
points and `nu`, not on previous mask values. `next_claim` does carry
previous `r` cells, but only as symbolic `corr` terms; `prove_layer` never
reads those cells to compute `rd`, `re` or the current operand tables.
The incoming `v` also appears only in deferred `d_claim`, not as a hidden
input to the next layer's summand.

Consequently all top/direct reveal masks remain disjoint across twelve
layers. For fixed coins, sample the top value and all layer direct reveals
uniformly. Conditional on them and the fixed witness, all corresponding
`M,r` masks are determined; apply the staircase inverse separately to each
layer. This yields the whole chain's joint law. The chain does not need
fresh masking for `corr` because that is not a newly disclosed evaluation.

For a layer, the public initial sumcheck claim is
`skip_domain().extrapolate(U,z)`. Its `d_claim` target is
`sum_(i in D) bit_weights(incoming_z)[i]*U_i + incoming_v`.
Its final target is
`final_value + w(q)*(E_L+E_A*E_B)`.
`next_claim` then forms
`E_L+nu*E_A+nu^2*E_B` plus the known iota/complement constants and retains
the symbolic mask correction. The bottom input claim contains this derived
value and public linear weights. The simulator computes each of these in
the exact verifier order.

There is no exceptional condition on the top `lambda` or the layer `nu`:
zero is harmless to hiding. Each layer only requires `rho != 0` and
`q0` outside `{0,1}` for the stated uniform factorization.

## Opening exceptional branches

The Phase-B code computes
`y0=(claim-y1*a_r)*(1+a_r).invert_or_zero()`. At `a_r=1` this gives zero,
even when the actual low-half contribution is nonzero. The resulting
emitted slope and verifier continuation can disagree with the true folded
table. This is a possible completeness failure. It introduces no additional
witness dependence after the full `U` law has been established: run this
exact deterministic code on sampled `U`, preserving its verifier outcome.
Do not silently replace it with division by a presumed nonzero value.

Likewise if the combined transparent `Q` is zero, the real `sigma` is zero
and the honest target `S=<M,Q>` is zero. For nonzero `psi`, `U` is uniform
without a hyperplane constraint. A uniform `sigma` sampler is wrong on
this branch. At `psi=0`, `U=M`, and the proposed uniform masked-message
simulation is invalid; that schedule is an exceptional event.

## Finite validation

`uv run --no-project python spec/ietf/check-joint-algebraic.py --out
spec/ietf/vectors/joint-algebraic-r8.json` passes. It checks 1,440 exact
staircase inversions over GF(16), two exhaustive nonlinear prefix laws with
65,536 tapes each over GF(4), 192 parameter settings of the actual bottom
triple map with all 256 four-mask tapes, root exceptional branches, and the
existing downstream complete-view control from `check-composition-lemmas.py`.
The downstream control includes `V,Y,batch,beta,sigma`, the **entire** `U`,
and the corresponding mask opening. Negative controls retain rank failure,
independent beta, zero rho, Boolean reveal points, zero bottom factor, zero
opening challenge, zero transparent, duplicate positions and the Phase-B
inverse-zero branch. These finite checks support the equations; the proof
does not infer production security from toy distribution equality.
