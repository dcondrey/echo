use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};

use crate::B128;

pub trait IPVerifierChannel {
    fn recv_one(&mut self) -> Result<B128>;
    fn recv_many(&mut self, count: usize) -> Result<Vec<B128>>;
    fn sample(&mut self) -> B128;
    fn sample_many(&mut self, count: usize) -> Vec<B128> {
        (0..count).map(|_| self.sample()).collect()
    }
}

pub struct Challenger {
    buffer: [u8; 32],
    hash: Sha256,
    used: usize,
    sampling: bool,
}

impl Default for Challenger {
    fn default() -> Self {
        let buffer = Sha256::digest([]).into();
        Self {
            buffer,
            hash: Sha256::new_with_prefix(buffer),
            used: 0,
            sampling: true,
        }
    }
}

impl Challenger {
    pub fn absorb(&mut self, bytes: &[u8]) {
        if self.sampling {
            self.hash.update((self.used as u64).to_le_bytes());
            self.sampling = false;
        }
        self.hash.update(bytes);
    }

    pub fn squeeze<const N: usize>(&mut self) -> [u8; N] {
        if !self.sampling {
            self.sampling = true;
            self.used = 32;
        }
        let mut out = [0; N];
        for byte in &mut out {
            if self.used == 32 {
                self.buffer = self.hash.clone().finalize().into();
                self.hash = Sha256::new_with_prefix(self.buffer);
                self.used = 0;
            }
            *byte = self.buffer[self.used];
            self.used += 1;
        }
        out
    }
}

pub struct Reader {
    proof: Vec<u8>,
    offset: usize,
    pub challenger: Challenger,
}

impl Reader {
    pub fn new(proof: Vec<u8>, statement: &[u8]) -> Self {
        let mut challenger = Challenger::default();
        challenger.absorb(statement);
        Self {
            proof,
            offset: 0,
            challenger,
        }
    }

    pub fn read(&mut self, count: usize) -> Result<&[u8]> {
        ensure!(
            count <= self.proof.len() - self.offset,
            "short proof at {}",
            self.offset
        );
        let start = self.offset;
        self.offset += count;
        Ok(&self.proof[start..self.offset])
    }

    pub fn root(&mut self) -> Result<[u8; 32]> {
        let root: [u8; 32] = self.read(32)?.try_into()?;
        self.challenger.absorb(&root);
        Ok(root)
    }

    pub fn query(&mut self, bits: usize) -> usize {
        assert!(bits < 32);
        (u32::from_le_bytes(self.challenger.squeeze()) as usize) & ((1 << bits) - 1)
    }

    pub fn finalize(&self) -> Result<()> {
        ensure!(self.offset == self.proof.len(), "unconsumed proof bytes");
        Ok(())
    }
}

impl IPVerifierChannel for Reader {
    fn recv_one(&mut self) -> Result<B128> {
        let bytes: [u8; 16] = self.read(16)?.try_into()?;
        self.challenger.absorb(&bytes);
        Ok(B128::new(u128::from_le_bytes(bytes)))
    }

    fn recv_many(&mut self, count: usize) -> Result<Vec<B128>> {
        ensure!(
            count <= (self.proof.len() - self.offset) / 16,
            "short field message"
        );
        (0..count).map(|_| self.recv_one()).collect()
    }

    fn sample(&mut self) -> B128 {
        B128::new(u128::from_le_bytes(self.challenger.squeeze()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers_and_absorption_boundaries() {
        let mut c = Challenger::default();
        assert_eq!(
            c.squeeze::<8>(),
            [0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14]
        );
        c.squeeze::<24>();
        c.absorb(&[0x48, 0x55]);
        assert_eq!(
            c.squeeze::<16>(),
            [
                0x2e, 0x37, 0xd2, 0x71, 0x23, 0x25, 0x70, 0xe6, 0x11, 0x8e, 0xf9, 0xdc, 0x0b, 0xd2,
                0x2b, 0x1a
            ]
        );
        for n in [15, 16, 17, 31, 32, 33, 63, 64, 65] {
            let (mut a, mut b) = (Challenger::default(), Challenger::default());
            a.absorb(b"statement");
            b.absorb(b"state");
            b.absorb(b"ment");
            for _ in 0..n {
                assert_eq!(a.squeeze::<1>(), b.squeeze::<1>());
            }
            a.absorb(b"root");
            b.absorb(b"root");
            assert_eq!(a.squeeze::<32>(), b.squeeze::<32>());
        }
    }

    #[test]
    fn proof_length_boundaries() {
        for n in [15, 16, 17] {
            let mut reader = Reader::new(vec![0; n], b"");
            assert_eq!(reader.recv_one().is_ok(), n >= 16);
            assert_eq!(reader.finalize().is_ok(), n == 16);
        }
    }
}
