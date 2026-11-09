//! The verifier of one domain's masked AND-check and its wiring claim (draft, "Masked
//! AND-check").

use std::rc::Rc;

use anyhow::{Result, anyhow, ensure};
use binius_field::{Field, Rijndael8b};
use binius_ip::channel::IPVerifierChannel;
use binius_math::{BinarySubspace, univariate::EvaluationDomain};
use binius_verifier::config::PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES;

use crate::claims::{Claim, Columns};
use crate::public::RowPoint;
use crate::sumcheck;
use crate::{B128, DEGREE_5, eq, eq_index, mask_weights};

/// The 128-point domain `D || E`: the image of the 7-dimensional `Rijndael8b` subspace.
fn skip_domain() -> BinarySubspace<B128> {
    BinarySubspace::<Rijndael8b>::with_dim(7).isomorphic::<B128>()
}

pub struct AndEnd {
    /// The bound constraint point, `w_0` first.
    pub point: Vec<B128>,
    /// The Lagrange basis of `D` at `z`: the bit-axis weights of every read.
    pub lag: [B128; 64],
    /// `A*(z, p), B*(z, p), C*(z, p)`.
    pub evals: [B128; 3],
    /// The final check on the mask cells.
    pub claim: Claim,
}

/// Verifies the AND-check of `2^log_n` constraint words whose mask cells start at `base`.
pub fn verify<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    base: usize,
    log_n: usize,
) -> Result<AndEnd> {
    let err =
        |what: &'static str| move |e: binius_ip::channel::Error| anyhow!("AND-check {what}: {e}");
    let n_fixed = log_n.min(PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES.len());
    let sampled = channel.sample_many(log_n - n_fixed);
    let r: Vec<B128> = PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES[..n_fixed]
        .iter()
        .map(|&b| B128::from(b))
        .chain(sampled)
        .collect();
    let mut values = vec![B128::ZERO; 64];
    values.extend(channel.recv_many(64).map_err(err("univariate"))?);
    let z = channel.sample();
    let domain = skip_domain();
    let claim = domain.extrapolate(&values, &z);
    let (point, rho, final_value) = sumcheck::verify(channel, log_n, DEGREE_5, claim)?;
    let e = channel.recv_many(3).map_err(err("operands"))?;
    let evals = [e[0], e[1], e[2]];
    let lag128 = domain.lagrange_evals(&z);
    let lag: [B128; 64] = domain
        .reduce_dim(6)
        .lagrange_evals(&z)
        .try_into()
        .map_err(|_| anyhow!("64 Lagrange weights"))?;
    let prod: B128 = point.iter().copied().product();
    let mut cells = Claim::new(final_value + eq(&r, &point) * (evals[0] * evals[1] + evals[2]));
    for (k, &w) in lag128[64..].iter().enumerate() {
        cells.cell(base + k, prod * w);
    }
    for (k, w) in mask_weights(&point, DEGREE_5).into_iter().enumerate() {
        cells.cell(base + 67 + k, rho * w);
    }
    Ok(AndEnd {
        point,
        lag,
        evals,
        claim: cells,
    })
}

/// The lambda-combined wiring claim of domain `di`.
pub fn wiring_claim(
    cols: &Columns,
    di: usize,
    base: usize,
    end: &AndEnd,
    lambda: B128,
) -> Result<Claim> {
    let d = &cols.rel.domains[di];
    let lb = d.lb;
    let p = &end.point;
    ensure!(
        p.len() >= lb,
        "{}: constraint point shorter than lb",
        d.name
    );
    let (p_lo, p_hi) = p.split_at(lb);
    let pows = [B128::ONE, lambda, lambda * lambda];
    let mut alpha = vec![[B128::ZERO; 2]; d.n_cols];
    let mut konst = B128::ZERO;
    for (j, rel) in d.rels.iter().enumerate() {
        let eq_j = eq_index(p_hi, j as u64);
        for (o, (reads, k)) in rel.iter().enumerate() {
            let w = eq_j * pows[o];
            if *k {
                konst += w;
            }
            for &(c, s) in reads {
                alpha[c][s as usize] += w;
            }
        }
    }
    let value: B128 = (0..3).map(|o| pows[o] * end.evals[o]).sum::<B128>() + konst;
    let mut claim = Claim::new(value);
    let point = Rc::new(RowPoint {
        bits: end.lag,
        blocks: p_lo.to_vec(),
    });
    for (c, a) in alpha.iter().enumerate() {
        for s in 0..2u8 {
            cols.read(&mut claim, di, c, s, a[s as usize], &point);
        }
    }
    let q = p[0] * (B128::ONE + p[0]);
    for (o, pow) in pows.iter().enumerate() {
        claim.cell(base + 64 + o, *pow * q);
    }
    Ok(claim)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_skip_domain_splits_into_64_and_64_points() {
        let d = skip_domain();
        let z = B128::new(0x1234_5678_9abc_def0_1122_3344_5566_7788);
        let full = d.lagrange_evals(&z);
        assert_eq!(full.len(), 128);
        assert_eq!(d.reduce_dim(6).lagrange_evals(&z).len(), 64);
        // Lagrange weights sum to one
        assert_eq!(full.iter().copied().sum::<B128>(), B128::ONE);
        // extrapolating a constant gives the constant
        assert_eq!(d.extrapolate(&vec![B128::new(5); 128], &z), B128::new(5));
    }

    #[test]
    fn the_fixed_challenges_are_the_three_rfc_constants() {
        let fixed: Vec<u8> = PROVER_SMALL_FIELD_ZEROCHECK_CHALLENGES
            .iter()
            .map(|&b| u8::from(b))
            .collect();
        assert_eq!(fixed, [0x02, 0x04, 0x10]);
    }
}
