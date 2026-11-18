//! Separate verifier of the packed relation protocol (draft, "Packed Relation Protocol").
//!
//! The field, transcript, ring switch and BaseFold opening implement the draft directly.
//! No Binius crate is used. The portable field kernel credits its shared upstream sources.

pub mod andcheck;
pub mod api;
pub mod chain;
pub mod claims;
pub mod derive;
pub mod device;
pub mod export;
pub mod layout;
pub mod lookup;
pub mod pad_guard;
pub mod public;
pub mod statement;
pub mod sumcheck;
pub mod tree;
pub mod verify;
#[cfg(all(target_arch = "wasm32", feature = "wasm"))]
mod wasm;

/// GF(2^128) with the GHASH polynomial, as upstream encodes it.
pub use field::B128;
pub mod field;
pub mod opening;
pub mod transcript;

/// The pad is the top aligned `2^LOG_PAD` elements of T.
pub const LOG_PAD: usize = 12;
/// The top aligned `2^LOG_SLICE` elements of T: the batch block (the batching mask, then zeros)
/// below the pad. No claim reads the slice.
pub const LOG_SLICE: usize = LOG_PAD + 1;
/// 128 bits per element.
pub const LOG_PACKING: usize = 7;
/// Upstream's security target for the query count.
pub const SECURITY_BITS: usize = 96;
/// The AND-check's and the tree layers' sumcheck degree.
pub const DEGREE_5: usize = 5;
/// The batching sumcheck's degree.
pub const DEGREE_2: usize = 2;

/// `eq` of one coordinate against a bit.
pub fn eq1(a: B128, bit: bool) -> B128 {
    if bit { a } else { B128::ONE + a }
}

/// `eq(point, bits(index))`, bit `j` of `index` against `point[j]`.
pub fn eq_index(point: &[B128], index: u64) -> B128 {
    point
        .iter()
        .enumerate()
        .map(|(j, &r)| eq1(r, index >> j & 1 == 1))
        .product()
}

/// `eq(a, b) = prod_j (a_j b_j + (1 + a_j)(1 + b_j))`.
pub fn eq(a: &[B128], b: &[B128]) -> B128 {
    assert_eq!(a.len(), b.len(), "eq over points of different lengths");
    a.iter()
        .zip(b)
        .map(|(&x, &y)| x * y + (B128::ONE + x) * (B128::ONE + y))
        .product()
}

/// `eq(point, x)` for every `x` of the cube, bit `i` of `x` against `point[i]`.
pub fn eq_scalars(point: &[B128]) -> Vec<B128> {
    let mut out = vec![B128::ONE];
    for &r in point {
        let ones: Vec<B128> = out.iter().map(|&v| v * r).collect();
        out.iter_mut().for_each(|v| *v *= B128::ONE + r);
        out.extend(ones);
    }
    out
}

/// Cells of a staircase mask over `n_vars` variables of degree `degree`: `c`, then each
/// `g_i` with its `degree + 1` coefficients (draft, "Masked Sumcheck").
pub const fn mask_cells(n_vars: usize, degree: usize) -> usize {
    1 + n_vars * (degree + 1)
}

/// The weights of `g(point)` on the mask cells in cell order:
/// `c -> prod_j r_j`, `g_(k,d) -> r_k^d prod_(j>k) r_j`.
pub fn mask_weights(point: &[B128], degree: usize) -> Vec<B128> {
    let v = point.len();
    let mut suffix = vec![B128::ONE; v + 1];
    for k in (0..v).rev() {
        suffix[k] = suffix[k + 1] * point[k];
    }
    let mut w = Vec::with_capacity(mask_cells(v, degree));
    w.push(suffix[0]);
    for k in 0..v {
        let mut pow = suffix[k + 1];
        for _ in 0..=degree {
            w.push(pow);
            pow *= point[k];
        }
    }
    w
}
