//! The ZK mask `omega`, never stored: regenerated per chunk from a 32-byte seed.
//!
//! Positions are indexed in the encoder's input space `w` (see [`super::geom`]): position `w`
//! holds the mask cell of commitment-order index `rev_l(w)`.

use binius_field::{PackedField, Random};
use chacha20::ChaCha12Rng;
use rand::{rngs::StdRng, Rng, SeedableRng};

use crate::{B128, P};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskKind {
    /// Upstream's `par_rand`: cell `i` is `P::random` of `StdRng` seeded with the base seed XOR
    /// the little-endian index. Reproduces upstream masks exactly; slow, for paired tests.
    ParRand,
    /// A ChaCha12 keystream keyed by the base seed. Cell `w` is bytes `16w..16w+16` of the
    /// stream, little endian.
    ///
    /// Generator model: upstream draws every cell from a ChaCha12 instance keyed by fresh secret
    /// randomness (the per-index child seeds are the base seed XOR the index, a PRF of that
    /// secret). Here ChaCha12 is keyed directly by the 32 secret bytes drawn from the channel
    /// generator at the same point, so the cells are the ChaCha12 output under a uniform key,
    /// indistinguishable from uniform independent cells under the same assumption. The seed is
    /// fresh per proof and the same cell is returned on every regeneration within a proof.
    Stream,
}

#[derive(Clone)]
pub struct MaskSource {
    kind: MaskKind,
    seed: [u8; 32],
    log_elems: usize,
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
        }
    }

    pub fn kind(&self) -> MaskKind {
        self.kind
    }

    /// The cells at positions `w0 .. w0 + out.len()`.
    pub fn fill(&self, w0: usize, out: &mut [B128]) {
        match self.kind {
            MaskKind::Stream => {
                let mut rng = ChaCha12Rng::from_seed(self.seed);
                rng.set_word_pos(4 * w0 as u128);
                let mut bytes = [0u8; 16 * 256];
                for run in out.chunks_mut(256) {
                    let bytes = &mut bytes[..16 * run.len()];
                    rng.fill_bytes(bytes);
                    for (o, b) in run.iter_mut().zip(bytes.chunks_exact(16)) {
                        *o = B128::from(u128::from_le_bytes(b.try_into().unwrap()));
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
