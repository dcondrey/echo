//! The composite protocol: one committed `T`, then one masked product GKR per multiset instance
//! (each with its own `gamma`, `alpha` and `delta`), one zerocheck per row domain, and one batch
//! over every claim. One allocator places the instances' mask cells after the batching mask, in
//! statement order, so no two instances share a cell.
//!
//! Transcript: statement bytes, the oracle root, then per multiset `gamma, alpha` and its GKR
//! messages, then per zerocheck its messages, then the batch and the opening.

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::*;
use crate::{
    gkr::{Cells, Column, Shape, place_column},
    zerocheck::{Constraint, NOT_LAST, ZCells, ZeroShape},
};

const DOMAIN: &[u8] = b"ECHO-wave61-composite";

pub struct Statement {
    pub multisets: Vec<Shape>,
    pub zerochecks: Vec<ZeroShape>,
}

pub struct Regions {
    pub multisets: Vec<Cells>,
    pub zerochecks: Vec<ZCells>,
    /// One past the last allocated cell.
    pub end: usize,
}

impl Statement {
    pub fn extra_cells(&self) -> usize {
        self.multisets
            .iter()
            .map(|s| Cells::count(s.n))
            .sum::<usize>()
            + self.zerochecks.iter().map(ZCells::count).sum::<usize>()
    }

    pub fn regions(&self, layout: &Layout) -> Regions {
        let mut next = layout.extra_offset();
        let multisets = self
            .multisets
            .iter()
            .map(|s| {
                let c = Cells::new(next, s.n);
                next += Cells::count(s.n);
                c
            })
            .collect();
        let zerochecks = self
            .zerochecks
            .iter()
            .map(|z| {
                let c = ZCells::new(next, z);
                next += ZCells::count(z);
                c
            })
            .collect();
        Regions {
            multisets,
            zerochecks,
            end: next,
        }
    }

    pub fn check(&self, layout: &Layout) -> Result<()> {
        ensure!(
            !self.multisets.is_empty() || !self.zerochecks.is_empty(),
            "empty statement"
        );
        for s in &self.multisets {
            s.check(layout)?;
        }
        for z in &self.zerochecks {
            z.check(layout)?;
        }
        ensure!(
            layout.extra_cells >= self.extra_cells(),
            "layout lacks the composite mask cells"
        );
        Ok(())
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        let mut put = |x: Vec<u8>| {
            b.extend_from_slice(&(x.len() as u64).to_le_bytes());
            b.extend_from_slice(&x);
        };
        put((self.multisets.len() as u64).to_le_bytes().to_vec());
        self.multisets.iter().for_each(|s| put(s.bytes()));
        put((self.zerochecks.len() as u64).to_le_bytes().to_vec());
        self.zerochecks.iter().for_each(|z| put(z.bytes()));
        b
    }
}

pub fn observe_statement(layout: &Layout, st: &Statement) -> Vec<u8> {
    [layout.statement_bytes(), DOMAIN.to_vec(), st.bytes()].concat()
}

pub fn prove(
    layout: &Layout,
    oracle: &FieldBuffer<P>,
    st: &Statement,
    rng: impl CryptoRng,
) -> Result<Vec<u8>> {
    st.check(layout)?;
    ensure!(
        oracle.log_len() == layout.log_elems,
        "oracle length does not match the layout"
    );
    let regions = st.regions(layout);
    let compiler = layout.compiler();
    let ntt =
        NeighborsLastSingleThread::new(GaoMateerOnTheFly::generate(compiler.max_log_domain_size()));
    let prover_compiler = BaseFoldProverCompiler::<P, _>::from_verifier_compiler(&compiler, ntt);
    let mut transcript = ProverTranscript::new(Challenger::default());
    transcript
        .observe()
        .write_bytes(&observe_statement(layout, st));
    let mut channel = prover_compiler
        .create_channel_from_transcript::<StdHashSuite, Challenger, _, _>(
            &mut transcript,
            rng,
            GlobalAllocator,
        );
    let handle = channel.send_oracle(commit_order(oracle).as_view());
    let mut claims = Vec::new();
    for (s, cells) in st.multisets.iter().zip(&regions.multisets) {
        let gamma = channel.sample();
        let alpha = channel.sample();
        claims.extend(gkr::prove_gkr(&mut channel, oracle, s, cells, gamma, alpha));
    }
    for (z, cells) in st.zerochecks.iter().zip(&regions.zerochecks) {
        claims.extend(zerocheck::prove_zerocheck(&mut channel, oracle, z, cells));
    }
    batch::prove_claims(&mut channel, handle, layout, oracle, &claims)?;
    channel.finish();
    Ok(transcript.finalize())
}

pub fn verify(layout: &Layout, st: &Statement, proof: Vec<u8>) -> Result<()> {
    st.check(layout)?;
    let regions = st.regions(layout);
    let compiler = layout.compiler();
    let mut transcript = VerifierTranscript::new(Challenger::default(), proof);
    transcript
        .observe()
        .write_bytes(&observe_statement(layout, st));
    {
        let mut channel =
            compiler.create_channel_from_transcript::<StdHashSuite, Challenger, _>(&mut transcript);
        let handle = channel
            .recv_oracle(1 << layout.log_elems, true)
            .map_err(|e| anyhow!("oracle: {e}"))?;
        let mut claims = Vec::new();
        for (s, cells) in st.multisets.iter().zip(&regions.multisets) {
            let gamma = channel.sample();
            let alpha = channel.sample();
            claims.extend(gkr::verify_gkr(&mut channel, s, cells, gamma, alpha)?);
        }
        for (z, cells) in st.zerochecks.iter().zip(&regions.zerochecks) {
            claims.extend(zerocheck::verify_zerocheck(&mut channel, z, cells)?);
        }
        batch::verify_claims(&mut channel, handle, layout, &claims)?;
        channel.finish().map_err(|e| anyhow!("opening: {e}"))?;
    }
    transcript
        .finalize()
        .map_err(|e| anyhow!("transcript: {e}"))?;
    Ok(())
}

/// The toy statement behind the composite vectors, over `2^TOY_N` rows of four full-element
/// columns `A, B` (block indices 0, 1) and `C, D` (2, 3):
/// - zerocheck: `B = A^2` on every row and `A(z+1) = B(z)` on all but the last;
/// - multiset: rows `1..` of `(A, B)` equal rows `1..` of `(C, D)`.
pub const TOY_N: usize = 8;

pub fn toy_statement() -> Statement {
    let col = |index| Column {
        index,
        log_bits: LOG_PACKING,
    };
    Statement {
        multisets: vec![Shape {
            n: TOY_N,
            sides: [vec![col(0), col(1)], vec![col(2), col(3)]],
        }],
        zerochecks: vec![ZeroShape {
            n: TOY_N,
            columns: vec![col(0), col(1)],
            shifted: vec![0],
            transparent: vec![NOT_LAST],
            constraints: vec![
                Constraint {
                    degree: 2,
                    eval: |v| v[1] + v[0] * v[0],
                },
                Constraint {
                    degree: 2,
                    eval: |v| v[3] * (v[2] + v[1]),
                },
            ],
        }],
    }
}

pub fn toy_layout() -> Result<Layout> {
    Layout::with_extra_cells(LOG_SLICE + 1, 1, toy_statement().extra_cells())
}

/// What a toy witness breaks, if anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    None,
    /// `D` differs at one row: the multisets differ.
    Multiset,
    /// `B` differs at one row on both sides: the multisets agree but `B = A^2` fails.
    Constraint,
}

pub fn toy_oracle(layout: &Layout, seed: u64, fault: Fault) -> Result<FieldBuffer<P>> {
    let st = toy_statement();
    let shape = &st.multisets[0];
    let mut rng = StdRng::seed_from_u64(seed);
    let rows = 1usize << TOY_N;
    let mut a = vec![B128::random(&mut rng)];
    for z in 1..rows {
        a.push(a[z - 1] * a[z - 1]);
    }
    let a: Vec<u128> = a.into_iter().map(u128::from).collect();
    let mut b: Vec<u128> = a
        .iter()
        .map(|&x| u128::from(B128::new(x) * B128::new(x)))
        .collect();
    let mut perm: Vec<usize> = (1..rows).collect();
    for i in (1..perm.len()).rev() {
        perm.swap(i, rng.random_range(0..=i));
    }
    let row = 77;
    if fault == Fault::Constraint {
        b[row] ^= 1;
    }
    let mut c = vec![0u128; rows];
    let mut d = vec![0u128; rows];
    for (z, &src) in perm.iter().enumerate() {
        c[z + 1] = a[src];
        d[z + 1] = b[src];
    }
    if fault == Fault::Multiset {
        d[5] ^= 1;
    }
    let mut elems = vec![B128::ZERO; layout.witness_capacity()];
    for (col, vals) in shape.sides.iter().flatten().zip([&a, &b, &c, &d]) {
        place_column(&mut elems, shape, col, vals);
    }
    build_oracle(layout, &elems, &mut rng)
}

#[cfg(test)]
mod tests;
