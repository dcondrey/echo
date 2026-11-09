//! The verifier of a masked product tree's layers (draft, "Masked Lookup Tree" and "Masked
//! Product GKR").

use anyhow::{Result, anyhow, ensure};
use binius_field::Field;
use binius_ip::channel::IPVerifierChannel;

use crate::claims::Claim;
use crate::layout::{layer_vars, mask_cells_of_layer};
use crate::sumcheck;
use crate::{B128, DEGREE_5, eq, mask_weights};

/// A tree's mask cells: `delta`, the staircases `g_j`, then `R_j` (`r[0]` unused).
pub struct TreeCells {
    pub delta: usize,
    pub g: Vec<usize>,
    pub r: Vec<usize>,
}

impl TreeCells {
    pub fn new(base: usize, depth: usize) -> Self {
        let mut next = base + 1;
        let g = (0..depth)
            .map(|j| {
                let at = next;
                next += mask_cells_of_layer(j);
                at
            })
            .collect();
        let r = (0..=depth)
            .map(|j| {
                if j == 0 {
                    usize::MAX
                } else {
                    next + 4 * (j - 1)
                }
            })
            .collect();
        Self { delta: base, g, r }
    }
}

pub struct TreeEnd {
    pub claims: Vec<Claim>,
    /// The bottom point, `depth + 1` coordinates.
    pub point: Vec<B128>,
    pub cw: B128,
    pub h_cw: B128,
}

/// `Z(coords) = prod t (1 + t)`.
pub fn z_factor(coords: &[B128]) -> B128 {
    coords.iter().map(|&t| t * (B128::ONE + t)).product()
}

/// Verifies a tree of `depth` layers whose lowest combine is `1 + u v`, with
/// `root_0 = root_1 * side1_factor`.
pub fn verify_tree<C: IPVerifierChannel<B128, Elem = B128>>(
    channel: &mut C,
    cells: &TreeCells,
    depth: usize,
    side1_factor: B128,
) -> Result<TreeEnd> {
    let err = |what: &'static str| move |e: binius_ip::channel::Error| anyhow!("tree {what}: {e}");
    let roots = channel.recv_many(2).map_err(err("roots"))?;
    ensure!(roots[0] == roots[1] * side1_factor, "unequal roots");
    ensure!(roots[0] != B128::ZERO, "zero root");
    let r0 = channel.sample();
    let mut claim = roots[0] + r0 * (roots[0] + roots[1]);
    let mut point = vec![r0];
    let mut claims = Vec::with_capacity(depth);
    for j in 0..depth {
        let m = j + 1;
        if j == depth - 1 {
            claim += B128::ONE;
        }
        let (bound, rho, final_value) = sumcheck::verify(channel, layer_vars(j), DEGREE_5, claim)?;
        let e = channel.recv_many(2).map_err(err("layer values"))?;
        let c = &bound[..m];
        let mut main = eq(&point, c) * e[0] * e[1];
        let mut layer = Claim::new(B128::ZERO);
        for (k, w) in mask_weights(&bound, DEGREE_5).into_iter().enumerate() {
            layer.cell(cells.g[j] + k, rho * w);
        }
        if j >= 1 {
            let cw = bound[m];
            main *= B128::ONE + cw;
            let f = c.iter().map(|&t| B128::ONE + t).product::<B128>() * z_factor(&point[..j]);
            let u = point[j];
            for (k, w) in [B128::ONE, u, cw, u * cw].into_iter().enumerate() {
                layer.cell(cells.r[j] + k, f * w);
            }
        }
        layer.value = final_value + main;
        claims.push(layer);
        let r = channel.sample();
        claim = e[0] + r * (e[0] + e[1]);
        point = c.to_vec();
        point.push(r);
    }
    let h1 = channel.recv_one().map_err(err("leaf"))?;
    let cw = channel.sample();
    let h0 = claim + h1;
    Ok(TreeEnd {
        claims,
        point,
        cw,
        h_cw: h0 + cw * (h0 + h1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::tree_cells;

    #[test]
    fn the_cells_are_laid_out_back_to_back() {
        let c = TreeCells::new(100, 3);
        assert_eq!(c.delta, 100);
        assert_eq!(c.g[0], 101);
        assert_eq!(c.g[1], 101 + mask_cells_of_layer(0));
        assert_eq!(c.r[1], c.g[2] + mask_cells_of_layer(2));
        assert_eq!(c.r[3] + 4, 100 + tree_cells(3));
    }
}
