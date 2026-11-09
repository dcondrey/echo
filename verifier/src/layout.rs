//! The oracle layout and the placement of committed columns (draft, "Oracle Layout" and
//! "Domains, Columns and Forms").

use anyhow::{Result, ensure};
use binius_hash::StdHashSuite;
use binius_iop::{
    basefold::compiler::BaseFoldVerifierCompiler,
    channel::{OracleSchedule, OracleSpec},
    fri::{ConstantArityStrategy, calculate_n_test_queries},
    merkle_tree::BinaryMerkleTreeScheme,
};

use crate::export::{Domain, Relation};
use crate::{B128, DEGREE_2, DEGREE_5, LOG_PACKING, LOG_PAD, LOG_SLICE, SECURITY_BITS, mask_cells};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub log_elems: usize,
    pub log_inv_rate: usize,
    /// Mask cells of the sub-protocols, in the mask block below the top slice.
    pub extra_cells: usize,
}

impl Layout {
    /// Variables of T's bit multilinear: 7 bit coordinates, then the element index.
    pub const fn n_bit_vars(&self) -> usize {
        self.log_elems + LOG_PACKING
    }

    /// The batching mask's cells, at the start of the batch block.
    pub const fn n_batch(&self) -> usize {
        mask_cells(self.n_bit_vars(), DEGREE_2)
    }

    pub const fn pad_offset(&self) -> usize {
        (1 << self.log_elems) - (1 << LOG_PAD)
    }

    /// The batch block: the aligned `2^LOG_PAD` block right below the pad.
    pub const fn batch_offset(&self) -> usize {
        (1 << self.log_elems) - (1 << LOG_SLICE)
    }

    /// The mask block is the aligned power-of-two block that holds the extra cells.
    pub const fn log_mask_block(&self) -> usize {
        if self.extra_cells <= 1 {
            0
        } else {
            (usize::BITS - (self.extra_cells - 1).leading_zeros()) as usize
        }
    }

    /// The highest aligned mask block below the batch slice (the slice itself without extra cells).
    pub const fn mask_offset(&self) -> usize {
        if self.extra_cells == 0 {
            self.batch_offset()
        } else {
            ((self.batch_offset() >> self.log_mask_block()) - 1) << self.log_mask_block()
        }
    }

    pub const fn extra_offset(&self) -> usize {
        self.mask_offset()
    }

    pub fn compiler(&self) -> BaseFoldVerifierCompiler<B128> {
        let merkle = BinaryMerkleTreeScheme::<B128, StdHashSuite>::new();
        let log_code_len = self.log_elems + self.log_inv_rate;
        let arity =
            ConstantArityStrategy::with_optimal_arity::<B128, _>(&merkle, log_code_len).arity;
        BaseFoldVerifierCompiler::new(
            &merkle,
            OracleSchedule::from_rounds([[OracleSpec::new_zk(1 << self.log_elems)]]),
            self.log_inv_rate,
            calculate_n_test_queries(SECURITY_BITS, self.log_inv_rate),
            &ConstantArityStrategy::new(arity),
        )
    }

    /// Whether the layout is valid: the pad covers every opened position plus the 128 ring-switch
    /// values, and the mask block takes at most a quarter of T.
    fn valid(&self) -> bool {
        if self.log_elems <= LOG_SLICE || self.log_elems > 26 {
            return false;
        }
        let compiler = self.compiler();
        let opened = calculate_n_test_queries(SECURITY_BITS, self.log_inv_rate)
            << compiler.fri_params().fold_arities()[0];
        opened + 128 <= 1 << LOG_PAD && self.extra_cells <= 1 << (self.log_elems - 2)
    }
}

/// `log2` of a domain's constraint words.
pub const fn log_constraints(d: &Domain) -> usize {
    (d.rels.len() << d.lb).next_power_of_two().trailing_zeros() as usize
}

/// Cells of one AND-check: `M` (64), `r_A, r_B, r_C`, the staircase.
pub const fn and_cells(log_n: usize) -> usize {
    64 + 3 + mask_cells(log_n, DEGREE_5)
}

/// Variables of tree layer `j`'s sumcheck: the `j + 1` child coordinates and, from layer 1, `w`.
pub const fn layer_vars(j: usize) -> usize {
    j + 1 + if j >= 1 { 1 } else { 0 }
}

/// Cells of layer `j`'s staircase mask.
pub const fn mask_cells_of_layer(j: usize) -> usize {
    mask_cells(layer_vars(j), DEGREE_5)
}

/// Cells of a tree of depth `n`: `delta`, the staircases `g_0 .. g_(n-1)`, `R_1 .. R_n`.
pub fn tree_cells(n: usize) -> usize {
    1 + (0..n).map(mask_cells_of_layer).sum::<usize>() + 4 * n
}

pub struct Placement {
    pub layout: Layout,
    /// Per domain and column, the element offset of a committed column.
    pub offsets: Vec<Vec<Option<usize>>>,
    pub witness_len: usize,
}

/// Committed columns largest `lb` first (ties in domain order), within a domain in column order,
/// back to back from element 0; the layout is the least `l` whose mask block lies above them.
pub fn place(rel: &Relation, extra_cells: usize) -> Result<Placement> {
    let mut order: Vec<usize> = (0..rel.domains.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(rel.domains[i].lb));
    let mut offsets = vec![Vec::new(); rel.domains.len()];
    let mut next = 0usize;
    for &i in &order {
        let d = &rel.domains[i];
        let size = 1usize << (d.lb - 1);
        offsets[i] = d
            .transparent
            .iter()
            .map(|t| {
                t.is_none().then(|| {
                    let at = next;
                    next += size;
                    at
                })
            })
            .collect();
    }
    let mut log_elems = LOG_SLICE + 1;
    let layout = loop {
        let layout = Layout {
            log_elems,
            log_inv_rate: 1,
            extra_cells,
        };
        if layout.valid() && layout.mask_offset() >= next {
            break layout;
        }
        ensure!(log_elems < 26, "no layout holds {next} witness elements");
        log_elems += 1;
    };
    Ok(Placement {
        layout,
        offsets,
        witness_len: next,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mask_block_sits_right_below_the_batch_slice() {
        let layout = Layout {
            log_elems: 16,
            log_inv_rate: 1,
            extra_cells: 500,
        };
        let n = layout.extra_cells;
        assert!(1 << layout.log_mask_block() >= n && 1 << (layout.log_mask_block() - 1) < n);
        assert_eq!(
            layout.mask_offset() + (1 << layout.log_mask_block()),
            layout.batch_offset()
        );
        assert_eq!(layout.batch_offset(), (1 << 16) - (1 << 13));
        assert_eq!(layout.pad_offset(), (1 << 16) - (1 << 12));
        assert_eq!(layout.n_batch(), 1 + 3 * (16 + 7));
    }

    #[test]
    fn tree_cells_count_every_layer() {
        // depth 2: delta, g_0 over 1 variable, g_1 over 3 variables, R_1, R_2
        assert_eq!(tree_cells(2), 1 + (1 + 6) + (1 + 18) + 8);
        assert_eq!(and_cells(3), 64 + 3 + 1 + 18);
    }
}
