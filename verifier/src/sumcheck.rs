//! The verifier of a masked sumcheck (draft, "Masked Sumcheck").

use anyhow::{anyhow, Result};
use binius_field::Field;
use binius_ip::channel::IPVerifierChannel;

use crate::B128;

/// Runs the rounds from `claim`: `G`, `rho`, then per variable `c_0, c_2 .. c_d` and a challenge.
/// Returns the bound point (low variable first), `rho`, and the final value, which must equal
/// `summand(point) + rho g(point)`.
pub fn verify<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    n_vars: usize,
    degree: usize,
    claim: B128,
) -> Result<(Vec<B128>, B128, B128)> {
    let err = |e: binius_ip::channel::Error| anyhow!("sumcheck: {e}");
    let g_sum = channel.recv_one().map_err(err)?;
    let rho = channel.sample();
    let mut current = claim + rho * g_sum;
    let mut point = Vec::with_capacity(n_vars);
    for _ in 0..n_vars {
        let c0 = channel.recv_one().map_err(err)?;
        let high = channel.recv_many(degree - 1).map_err(err)?;
        // s(0) + s(1) = current, and in characteristic 2 c_0 cancels
        let c1 = current + high.iter().copied().sum::<B128>();
        let r = channel.sample();
        let coeffs: Vec<B128> = [c0, c1].into_iter().chain(high).collect();
        current = coeffs.iter().rev().fold(B128::ZERO, |acc, &c| acc * r + c);
        point.push(r);
    }
    Ok((point, rho, current))
}
