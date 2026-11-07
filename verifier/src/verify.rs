//! The verifier of a packed relation proof, in the draft's message order.

use anyhow::{anyhow, ensure, Result};
use binius_field::{arithmetic_traits::InvertOrZero, Field};
use binius_hash::{StdDigest, StdHashSuite};
use binius_iop::channel::IOPVerifierChannel;
use binius_ip::channel::IPVerifierChannel;
use binius_transcript::{fiat_shamir::HasherChallenger, VerifierTranscript};
use binius_verifier::ring_switch as rs_verify;

use std::rc::Rc;

use crate::andcheck;
use crate::chain;
use crate::claims::{batched_weight, Claim, Columns};
use crate::device;
use crate::export::Relation;
use crate::layout::{and_cells, log_constraints, place, tree_cells};
use crate::lookup;
use crate::public::RowPoint;
use crate::statement::{description_bytes, statement_bytes};
use crate::sumcheck;
use crate::tree::{verify_tree, TreeCells};
use crate::{eq_index, mask_weights, B128, DEGREE_2, LOG_PACKING, LOG_PAD};
use sha2::{Digest, Sha256};

type Challenger = HasherChallenger<StdDigest>;

pub struct Report {
    pub log_elems: usize,
    pub statement_len: usize,
    pub n_claims: usize,
    pub description: [u8; 32],
    /// Checkpoints whose signatures were verified (step 1).
    pub checkpoints: usize,
}

/// The row-0 claim: `sum_e lambda^e (XOR of equation e's bits + k_e) = 0`, the committed bits
/// read at row 0, the public bits and constants evaluated.
fn row0_claim(cols: &Columns, lambda: B128) -> Claim {
    let rel = cols.rel;
    let n_eq = rel
        .row0
        .terms
        .iter()
        .map(|t| t.2)
        .chain(rel.row0.konst.iter().copied())
        .max()
        .map_or(0, |m| m as usize + 1);
    let mut pows = Vec::with_capacity(n_eq);
    let mut x = B128::ONE;
    for _ in 0..n_eq {
        pows.push(x);
        x *= lambda;
    }
    let mut coeff: Vec<Vec<B128>> = rel
        .domains
        .iter()
        .map(|d| vec![B128::ZERO; d.n_cols])
        .collect();
    for &(d, c, e) in &rel.row0.terms {
        coeff[d][c] += pows[e as usize];
    }
    let mut claim = Claim::new(rel.row0.konst.iter().map(|&e| pows[e as usize]).sum());
    let mut bits = [B128::ZERO; 64];
    bits[0] = B128::ONE;
    for (di, d) in rel.domains.iter().enumerate() {
        let point = Rc::new(RowPoint {
            bits,
            blocks: vec![B128::ZERO; d.lb],
        });
        for (c, &w) in coeff[di].iter().enumerate() {
            cols.read(&mut claim, di, c, 0, w, &point);
        }
    }
    claim
}

/// Commitment-order coordinates of an element-index point: `z[k] = e[l-1-k]`, plus one for the
/// index bits at and above `LOG_PAD` (draft, "Oracle Layout").
fn committed_coords(elems: &[B128]) -> Vec<B128> {
    let l = elems.len();
    (0..l)
        .map(|k| flip_high(elems[l - 1 - k], l - 1 - k))
        .collect()
}

/// The element-index point of commitment-order coordinates (the inverse map).
fn logical_coords(z: &[B128]) -> Vec<B128> {
    let l = z.len();
    (0..l).map(|j| flip_high(z[l - 1 - j], j)).collect()
}

fn flip_high(x: B128, logical_bit: usize) -> B128 {
    if logical_bit >= LOG_PAD {
        B128::ONE + x
    } else {
        x
    }
}

pub fn verify(rel: &Relation, proof: Vec<u8>) -> Result<Report> {
    // step 1: the device's checkpoint signatures
    let checkpoints = device::verify(rel)?;
    // extra cells: each lookup's tree, then each constrained domain's AND-check, then each chain
    let placements: Vec<lookup::Placement> = rel
        .lookups
        .iter()
        .map(|lk| lookup::placement(lk, rel))
        .collect();
    let extra = placements
        .iter()
        .map(|pl| tree_cells(pl.n + 1))
        .sum::<usize>()
        + rel
            .domains
            .iter()
            .filter(|d| !d.rels.is_empty())
            .map(|d| and_cells(log_constraints(d)))
            .sum::<usize>()
        + rel
            .domains
            .iter()
            .filter(|d| d.chain.is_some())
            .map(|d| chain::chain_cells(d.lb))
            .sum::<usize>();
    let place = place(rel, extra)?;
    let layout = place.layout;
    let mut base = layout.extra_offset();
    let tree_cells: Vec<TreeCells> = placements
        .iter()
        .map(|pl| {
            let c = TreeCells::new(base, pl.n + 1);
            base += tree_cells(pl.n + 1);
            c
        })
        .collect();
    let and_bases: Vec<Option<usize>> = rel
        .domains
        .iter()
        .map(|d| {
            (!d.rels.is_empty()).then(|| {
                let at = base;
                base += and_cells(log_constraints(d));
                at
            })
        })
        .collect();
    let chain_bases: Vec<Option<usize>> = rel
        .domains
        .iter()
        .map(|d| {
            d.chain.as_ref().map(|_| {
                let at = base;
                base += chain::chain_cells(d.lb);
                at
            })
        })
        .collect();
    ensure!(
        base == layout.extra_offset() + extra,
        "extra cells do not add up"
    );

    let statement = statement_bytes(&layout, rel);
    let description: [u8; 32] = Sha256::digest(description_bytes(rel)).into();
    let mut transcript = VerifierTranscript::new(Challenger::default(), proof);
    transcript.observe().write_bytes(&statement);
    let compiler = layout.compiler();
    let cols = Columns::new(rel, &place);
    {
        let mut channel =
            compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
        let handle = channel
            .recv_oracle(1 << layout.log_elems, true)
            .map_err(|e| anyhow!("oracle: {e}"))?;
        let mut claims: Vec<Claim> = Vec::new();
        for (di, d) in rel.domains.iter().enumerate() {
            let Some(base) = and_bases[di] else { continue };
            let end = andcheck::verify(&mut channel, base, log_constraints(d))
                .map_err(|e| anyhow!("{}: {e}", d.name))?;
            let lambda = IPVerifierChannel::sample(&mut channel);
            claims.push(andcheck::wiring_claim(&cols, di, base, &end, lambda)?);
            claims.push(end.claim);
        }
        let wiring = chain::Wiring::new();
        for (di, d) in rel.domains.iter().enumerate() {
            let (Some(ch), Some(base)) = (&d.chain, chain_bases[di]) else {
                continue;
            };
            let cl = chain::verify(&mut channel, &wiring, &cols, di, ch, base)
                .map_err(|e| anyhow!("{}: chain: {e}", d.name))?;
            claims.extend(cl);
        }
        if !rel.row0.terms.is_empty() {
            let lambda = IPVerifierChannel::sample(&mut channel);
            claims.push(row0_claim(&cols, lambda));
        }
        for ((lk, pl), cells) in rel.lookups.iter().zip(&placements).zip(&tree_cells) {
            let gamma = IPVerifierChannel::sample(&mut channel);
            let alpha = IPVerifierChannel::sample(&mut channel);
            let width = lk.sets[0].1.len();
            let factor = lookup::public_factor(&lk.public, width, gamma, alpha);
            let end = verify_tree(&mut channel, cells, pl.n + 1, factor)
                .map_err(|e| anyhow!("lookup {}: {e}", lk.name))?;
            let leaf = lookup::leaf_claim(&cols, lk, pl, cells, gamma, alpha, &end)?;
            claims.extend(end.claims);
            claims.push(leaf);
        }
        ensure!(!claims.is_empty(), "nothing to batch");
        // batching
        let mu = IPVerifierChannel::sample(&mut channel);
        let mut weight = B128::ONE;
        let mut batched = B128::ZERO;
        for c in &claims {
            batched += weight * c.value;
            weight *= mu;
        }
        let n_vars = layout.n_bit_vars();
        let (point, rho, current) = sumcheck::verify(&mut channel, n_vars, DEGREE_2, batched)?;
        let beta = channel
            .recv_one()
            .map_err(|e| anyhow!("mask evaluation: {e}"))?;
        let w = batched_weight(&claims, mu, &point, &cols);
        ensure!(w != B128::ZERO, "the batched weight vanishes at the point");
        let t_at_point = (current + rho * beta) * w.invert_or_zero();
        // ring switch and the two oracle relations
        let (bits, elems) = point.split_at(LOG_PACKING);
        let point_c: Vec<B128> = bits
            .iter()
            .copied()
            .chain(committed_coords(elems))
            .collect();
        let rs_verify::RingSwitchVerifyOutput {
            eq_r_double_prime,
            sumcheck_claim,
        } = rs_verify::verify(t_at_point, &point_c, &mut channel)
            .map_err(|e| anyhow!("ring switch: {e}"))?;
        let point_high = point_c[LOG_PACKING..].to_vec();
        channel
            .verify_oracle_relation(
                handle.clone(),
                Box::new(move |x: &[B128]| {
                    rs_verify::eval_rs_eq(&point_high, x, eq_r_double_prime.as_ref())
                }),
                sumcheck_claim,
            )
            .map_err(|e| anyhow!("ring-switch relation: {e}"))?;
        let log_block = layout.log_mask_block();
        let block = (layout.mask_offset() >> log_block) as u64;
        let weights = mask_weights(&point, DEGREE_2);
        channel
            .verify_oracle_relation(
                handle,
                Box::new(move |z: &[B128]| {
                    let x = logical_coords(z);
                    let (lo, hi) = x.split_at(log_block);
                    let inner: B128 = weights
                        .iter()
                        .enumerate()
                        .map(|(j, &w)| w * eq_index(lo, j as u64))
                        .sum();
                    inner * eq_index(hi, block)
                }),
                beta,
            )
            .map_err(|e| anyhow!("mask relation: {e}"))?;
        channel.finish().map_err(|e| anyhow!("opening: {e}"))?;
        transcript
            .finalize()
            .map_err(|e| anyhow!("transcript: {e}"))?;
        Ok(Report {
            log_elems: layout.log_elems,
            statement_len: statement.len(),
            n_claims: claims.len(),
            description,
            checkpoints,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commitment_order_coordinates_invert() {
        let e: Vec<B128> = (0..15).map(|k| B128::new(10 + k as u128)).collect();
        let z = committed_coords(&e);
        assert_eq!(logical_coords(&z), e);
        // low index bits are reversed unchanged, the pad bits are flipped
        assert_eq!(z[14], e[0]);
        assert_eq!(z[0], B128::ONE + e[14]);
    }
}
