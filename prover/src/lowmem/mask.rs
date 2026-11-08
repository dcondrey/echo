//! The ZK mask `omega`, never stored: regenerated per chunk from a 32-byte seed.
//!
//! Positions are indexed in the encoder's input space `w` (see [`super::geom`]): position `w`
//! holds the mask cell of commitment-order index `rev_l(w)`.

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use binius_field::{PackedField, Random};
use rand::{rngs::StdRng, Rng, SeedableRng};

use crate::{B128, P};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskKind {
    /// Upstream's `par_rand`: cell `i` is `P::random` of `StdRng` seeded with the base seed XOR
    /// the little-endian index. Reproduces upstream masks exactly; slow, for paired tests.
    ParRand,
    /// AES-256 in counter mode keyed by the base seed: cell `w` is the encryption of the
    /// little-endian 128-bit counter `w`, read little endian (RustCrypto `aes`, on the ARMv8
    /// AES instructions when the CPU has them, its constant-time software backend otherwise).
    ///
    /// Generator model: upstream draws every cell from a ChaCha12 instance keyed by fresh secret
    /// randomness (the per-index child seeds are the base seed XOR the index, a PRF of that
    /// secret). Here AES-256 in counter mode is keyed directly by the 32 secret bytes drawn from
    /// the channel generator at the same point, so the cells are the cipher's output under a
    /// uniform key, indistinguishable from uniform independent cells under AES's PRP/PRF
    /// security (at most `2^l` blocks per key, far below the birthday bound). The seed is fresh
    /// per proof and the same cell is returned on every regeneration within a proof.
    Stream,
}

#[derive(Clone)]
pub struct MaskSource {
    kind: MaskKind,
    seed: [u8; 32],
    log_elems: usize,
    aes: Option<std::sync::Arc<aes::Aes256>>,
}

impl MaskSource {
    /// Draws the base seed from the channel generator exactly as upstream's `par_rand` does.
    pub fn draw(kind: MaskKind, rng: &mut StdRng, log_elems: usize) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self {
            kind,
            seed,
            log_elems,
            aes: (kind == MaskKind::Stream)
                .then(|| std::sync::Arc::new(aes::Aes256::new(&seed.into()))),
        }
    }

    pub fn kind(&self) -> MaskKind {
        self.kind
    }

    /// The cells at positions `w0 .. w0 + out.len()`.
    pub fn fill(&self, w0: usize, out: &mut [B128]) {
        match self.kind {
            MaskKind::Stream => {
                let aes = self.aes.as_ref().expect("a Stream source holds its cipher");
                let mut blocks = [GenericArray::default(); 256];
                for (i, run) in out.chunks_mut(256).enumerate() {
                    let blocks = &mut blocks[..run.len()];
                    for (j, blk) in blocks.iter_mut().enumerate() {
                        *blk = GenericArray::from(((w0 + i * 256 + j) as u128).to_le_bytes());
                    }
                    aes.encrypt_blocks(blocks);
                    for (o, blk) in run.iter_mut().zip(blocks.iter()) {
                        *o = B128::from(u128::from_le_bytes((*blk).into()));
                    }
                }
            }
            MaskKind::ParRand => {
                let shift = usize::BITS as usize - self.log_elems;
                for (u, o) in out.iter_mut().enumerate() {
                    let i = ((w0 + u).reverse_bits()) >> shift;
                    let mut seed = self.seed;
                    let packed = i >> P::LOG_WIDTH;
                    for (s, b) in seed.iter_mut().zip(packed.to_le_bytes()) {
                        *s ^= b;
                    }
                    let v = P::random(StdRng::from_seed(seed));
                    *o = P::iter_slice(&[v]).nth(i & (P::WIDTH - 1)).unwrap();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Stream cell is AES-256 of its position as a little-endian counter, at any offset and
    /// across the 256-cell batches.
    #[test]
    fn stream_cell_is_aes256_of_its_position() {
        let src = MaskSource::draw(MaskKind::Stream, &mut StdRng::seed_from_u64(7), 10);
        let cipher = aes::Aes256::new(&src.seed.into());
        let mut cells = vec![<B128 as binius_field::Field>::ZERO; 600];
        src.fill(5, &mut cells);
        for (u, c) in cells.iter().enumerate() {
            let mut blk = GenericArray::from(((5 + u) as u128).to_le_bytes());
            cipher.encrypt_block(&mut blk);
            assert_eq!(*c, B128::from(u128::from_le_bytes(blk.into())));
        }
    }
}
