use std::iter::{Product, Sum};
use std::ops::{Add, AddAssign, Mul, MulAssign};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct B128(pub u128);

impl B128 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    pub const fn new(value: u128) -> Self {
        Self(value)
    }

    pub fn square(self) -> Self {
        self * self
    }

    pub fn invert_or_zero(self) -> Self {
        let mut out = self;
        for _ in 1..127 {
            out = out.square() * self;
        }
        out.square()
    }
}

impl From<B128> for u128 {
    fn from(value: B128) -> Self {
        value.0
    }
}

impl From<u128> for B128 {
    fn from(value: u128) -> Self {
        Self(value)
    }
}

impl Add for B128 {
    type Output = Self;
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl AddAssign for B128 {
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Mul for B128 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("neon")
        {
            // SAFETY: both instruction-set requirements are checked above.
            return Self(unsafe { multiply_arm(self.0, rhs.0) });
        }
        Self(multiply_portable(self.0, rhs.0))
    }
}

// Adapted from binius64's portable GHASH and its BearSSL/RustCrypto carryless multiply.
// Copyright (c) 2019-2025 The RustCrypto Project Developers
// Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>
// Copyright 2023-2025 Irreducible Inc.
// Copyright 2026 The Binius Developers
// Copyright (c) 2025 The Binius Developers
// Copyright (c) 2025 Irreducible, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
fn carryless_low(x: u64, y: u64) -> u64 {
    const HOLES: u64 = 0x1111_1111_1111_1111;
    let [a0, a1, a2, a3] = std::array::from_fn(|i| (x >> i) & HOLES);
    let [b0, b1, b2, b3] = std::array::from_fn(|i| (y >> i) & HOLES);
    let mul = |a: u64, b: u64| a.wrapping_mul(b) & HOLES;
    let p00 = mul(a0, b0);
    let p11 = mul(a1, b1);
    let p22 = mul(a2, b2);
    let p33 = mul(a3, b3);
    let s01 = mul(a0 ^ a1, b0 ^ b1);
    let s23 = mul(a2 ^ a3, b2 ^ b3);
    let p01 = s01 ^ p00 ^ p11;
    let p23 = s23 ^ p22 ^ p33;
    let p02 = mul(a0 ^ a2, b0 ^ b2) ^ p00 ^ p22;
    let p13 = mul(a1 ^ a3, b1 ^ b3) ^ p11 ^ p33;
    let middle = mul(a0 ^ a1 ^ a2 ^ a3, b0 ^ b1 ^ b2 ^ b3) ^ s01 ^ s23 ^ p02 ^ p13;
    p00 ^ (p01 << 1)
        ^ ((p11 ^ p02) << 2)
        ^ (middle << 3)
        ^ ((p22 ^ p13) << 4)
        ^ (p23 << 5)
        ^ (p33 << 6)
}

fn multiply_portable(a: u128, b: u128) -> u128 {
    let (a0, a1) = (a as u64, (a >> 64) as u64);
    let (b0, b1) = (b as u64, (b >> 64) as u64);
    let (a0r, a1r) = (a0.reverse_bits(), a1.reverse_bits());
    let (b0r, b1r) = (b0.reverse_bits(), b1.reverse_bits());
    let z0 = carryless_low(a0, b0);
    let z1 = carryless_low(a1, b1);
    let z2 = carryless_low(a0 ^ a1, b0 ^ b1) ^ z0 ^ z1;
    let z0r = carryless_low(a0r, b0r);
    let z1r = carryless_low(a1r, b1r);
    let z2r = carryless_low(a0r ^ a1r, b0r ^ b1r) ^ z0r ^ z1r;
    let z0h = z0r.reverse_bits() >> 1;
    let z1h = z1r.reverse_bits() >> 1;
    let z2h = z2r.reverse_bits() >> 1;
    let mut v0 = z0;
    let mut v1 = z0h ^ z2;
    let mut v2 = z1 ^ z2h;
    let v3 = z1h;
    v1 ^= v3 ^ (v3 << 1) ^ (v3 << 2) ^ (v3 << 7);
    v2 ^= (v3 >> 63) ^ (v3 >> 62) ^ (v3 >> 57);
    v0 ^= v2 ^ (v2 << 1) ^ (v2 << 2) ^ (v2 << 7);
    v1 ^= (v2 >> 63) ^ (v2 >> 62) ^ (v2 >> 57);
    u128::from(v0) | (u128::from(v1) << 64)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes,neon")]
unsafe fn multiply_arm(a: u128, b: u128) -> u128 {
    use std::arch::aarch64::vmull_p64;
    let (a0, a1, b0, b1) = (a as u64, (a >> 64) as u64, b as u64, (b >> 64) as u64);
    let low = vmull_p64(a0, b0);
    let high = vmull_p64(a1, b1);
    let middle = vmull_p64(a0 ^ a1, b0 ^ b1) ^ low ^ high;
    let (low, high) = (low ^ (middle << 64), high ^ (middle >> 64));
    let carry = (high >> 127) ^ (high >> 126) ^ (high >> 121);
    low ^ high
        ^ (high << 1)
        ^ (high << 2)
        ^ (high << 7)
        ^ carry
        ^ (carry << 1)
        ^ (carry << 2)
        ^ (carry << 7)
}

impl MulAssign for B128 {
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl Sum for B128 {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, |a, b| a + b)
    }
}

impl Product for B128 {
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ONE, |a, b| a * b)
    }
}

pub const EMBED: B128 = B128(0x0dcb364640a222fe6b8330483c2e9849);

pub fn fixed_challenges() -> [B128; 3] {
    [EMBED, EMBED.square(), EMBED.square().square()]
}

pub struct SkipDomain(usize);

impl SkipDomain {
    pub const fn new() -> Self {
        Self(7)
    }

    pub const fn reduce_dim(&self, dim: usize) -> Self {
        assert!(dim <= self.0);
        Self(dim)
    }

    pub fn points(&self) -> Vec<B128> {
        let mut powers = vec![B128::ONE];
        for i in 1..self.0 {
            powers.push(powers[i - 1] * EMBED);
        }
        (0..1 << self.0)
            .map(|i| {
                powers
                    .iter()
                    .enumerate()
                    .filter_map(|(j, &p)| (i >> j & 1 != 0).then_some(p))
                    .sum()
            })
            .collect()
    }

    pub fn lagrange_evals(&self, z: &B128) -> Vec<B128> {
        let points = self.points();
        if let Some(at) = points.iter().position(|x| x == z) {
            let mut out = vec![B128::ZERO; points.len()];
            out[at] = B128::ONE;
            return out;
        }
        let denominator: B128 = points[1..].iter().copied().product();
        let scale = denominator.invert_or_zero();
        let mut prefixes = Vec::with_capacity(points.len());
        let mut product = B128::ONE;
        for &x in &points {
            prefixes.push(product);
            product *= x + *z;
        }
        let mut suffix = B128::ONE;
        for (weight, &x) in prefixes.iter_mut().zip(&points).rev() {
            *weight *= suffix * scale;
            suffix *= x + *z;
        }
        prefixes
    }

    pub fn extrapolate(&self, values: &[B128], z: &B128) -> B128 {
        assert_eq!(values.len(), 1 << self.0);
        self.lagrange_evals(z)
            .iter()
            .zip(values)
            .map(|(&w, &v)| w * v)
            .sum()
    }
}

impl Default for SkipDomain {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn multiply_bit_serial(mut a: u128, mut b: u128) -> u128 {
        let mut out = 0;
        for _ in 0..128 {
            out ^= a & 0u128.wrapping_sub(b & 1);
            let carry = a >> 127;
            a = (a << 1) ^ (0x87 & 0u128.wrapping_sub(carry));
            b >>= 1;
        }
        out
    }

    #[test]
    fn selected_backend_matches_portable_polynomial_multiplication() {
        for i in 0..128 {
            for j in 0..128 {
                let (a, b) = (1u128 << i, 1u128 << j);
                assert_eq!(multiply_portable(a, b), multiply_bit_serial(a, b));
                assert_eq!((B128(a) * B128(b)).0, multiply_bit_serial(a, b));
            }
        }
        let mut x = 0x1347_afe3_81bc_1675_e231_9e12_34b8_8029u128;
        for _ in 0..1000 {
            x ^= x << 23;
            x ^= x >> 29;
            let y = x.rotate_left(79) ^ u128::MAX;
            assert_eq!(multiply_portable(x, y), multiply_bit_serial(x, y));
            assert_eq!((B128(x) * B128(y)).0, multiply_bit_serial(x, y));
        }
    }

    #[test]
    fn portable_product_matches_bit_serial_at_boundaries() {
        let values = [0, 1, 2, 15, 16, 1 << 63, 1 << 64, 1 << 127, u128::MAX];
        for a in values {
            for b in values {
                assert_eq!(multiply_portable(a, b), multiply_bit_serial(a, b));
            }
        }
    }

    #[test]
    fn polynomial_encoding_and_inverses() {
        assert_eq!(B128(1 << 127) * B128(2), B128(0x87));
        assert_eq!(B128(3).square(), B128(5));
        let a2 = EMBED.square();
        let a4 = a2.square();
        assert_eq!(
            a4.square() + a4 + a2 * EMBED + EMBED + B128::ONE,
            B128::ZERO
        );
        for x in [1, 2, 3, EMBED.0, 1 << 127, u128::MAX] {
            assert_eq!(B128(x) * B128(x).invert_or_zero(), B128::ONE);
        }
        assert_eq!(B128::ZERO.invert_or_zero(), B128::ZERO);
    }

    #[test]
    fn interpolation_weights_match_inverse_formula_at_each_dimension() {
        for dim in [0, 1, 6, 7] {
            let domain = SkipDomain::new().reduce_dim(dim);
            let points = domain.points();
            for i in [0, points.len() - 1] {
                let weights = domain.lagrange_evals(&points[i]);
                assert_eq!(weights.iter().filter(|&&x| x == B128::ONE).count(), 1);
                assert_eq!(weights[i], B128::ONE);
            }
            for z in [B128(0x123456789), B128(u128::MAX), B128(1 << 127)] {
                assert!(!points.contains(&z));
                let denominator: B128 = points[1..].iter().copied().product();
                let numerator =
                    points.iter().map(|&x| x + z).product::<B128>() * denominator.invert_or_zero();
                let expected: Vec<_> = points
                    .iter()
                    .map(|&x| numerator * (x + z).invert_or_zero())
                    .collect();
                assert_eq!(domain.lagrange_evals(&z), expected);
            }
        }
    }

    #[test]
    fn interpolation_at_domain_points_and_outside() {
        let domain = SkipDomain::new();
        for i in [0, 63, 64, 127] {
            let weights = domain.lagrange_evals(&domain.points()[i]);
            assert_eq!(weights.iter().filter(|&&x| x == B128::ONE).count(), 1);
            assert_eq!(weights[i], B128::ONE);
        }
        let z = B128(0x123456789);
        let values: Vec<_> = domain
            .points()
            .iter()
            .map(|&x| x.square() + B128(7) * x + B128(5))
            .collect();
        assert_eq!(
            domain.extrapolate(&values, &z),
            z.square() + B128(7) * z + B128(5)
        );
    }
}
