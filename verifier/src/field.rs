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

fn multiply_portable(mut a: u128, mut b: u128) -> u128 {
    let mut out = 0;
    for _ in 0..128 {
        out ^= a & 0u128.wrapping_sub(b & 1);
        let carry = a >> 127;
        a = (a << 1) ^ (0x87 & 0u128.wrapping_sub(carry));
        b >>= 1;
    }
    out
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
        let numerator =
            points.iter().map(|&x| x + *z).product::<B128>() * denominator.invert_or_zero();
        points
            .iter()
            .map(|&x| numerator * (x + *z).invert_or_zero())
            .collect()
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

    #[test]
    fn selected_backend_matches_portable_polynomial_multiplication() {
        for i in 0..128 {
            for j in 0..128 {
                let (a, b) = (1u128 << i, 1u128 << j);
                assert_eq!((B128(a) * B128(b)).0, multiply_portable(a, b));
            }
        }
        let mut x = 0x1347_afe3_81bc_1675_e231_9e12_34b8_8029u128;
        for _ in 0..1000 {
            x ^= x << 23;
            x ^= x >> 29;
            let y = x.rotate_left(79) ^ u128::MAX;
            assert_eq!((B128(x) * B128(y)).0, multiply_portable(x, y));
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
