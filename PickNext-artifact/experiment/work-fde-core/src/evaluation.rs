//! Fast evaluation at the paper's INTEGER points, never roots-of-unity data.
//! A subproduct/remainder tree costs O(M(n) log n); FFT is used only internally
//! to multiply coefficient polynomials. Small problems use direct Horner work.
use crate::{kzg::Polynomial381, pairing::Scalar};
use ark_ff::{Field, One, Zero};
use ark_poly::{DenseUVPolynomial, EvaluationDomain, GeneralEvaluationDomain, Polynomial};
#[cfg(feature = "parallel")]
use rayon::prelude::*;

/// Convert an explicitly typed array index into the field without a narrowing
/// usize->u64 cast. On Rust's supported targets usize fits in u128, and 2^128<q.
fn integer_point(index: usize) -> Scalar {
    Scalar::from(index as u128)
}

/// Evaluate phi(0),...,phi(n-1). Low degree/small n avoids tree overhead;
/// large, high-degree inputs use fast polynomial remainders rather than O(n²).
pub(crate) fn consecutive(phi: &Polynomial381, n: usize) -> Vec<Scalar> {
    if n < 128 || phi.degree() < 64 {
        #[cfg(feature = "parallel")]
        if n >= 64 {
            return (0..n)
                .into_par_iter()
                .map(|i| phi.evaluate(&integer_point(i)))
                .collect();
        }
        return (0..n).map(|i| phi.evaluate(&integer_point(i))).collect();
    }
    let tree = Node::build(0, n);
    let mut out = vec![Scalar::zero(); n];
    tree.evaluate(phi, &mut out);
    out
}

/// Interpolate actual data values at 0,...,n-1, not at FFT roots. For
/// V(X)=prod_i(X-i), phi=sum_i values[i]/V'(i) * V(X)/(X-i), with
/// V'(i)=(-1)^(n-1-i)i!(n-1-i)!. The product tree combines these fractions
/// using FFT polynomial multiplication; this is one-time dataset registration.
pub(crate) fn interpolate_consecutive(values: &[Scalar]) -> Polynomial381 {
    assert!(!values.is_empty(), "empty interpolation domain");
    let n = values.len();
    let mut factorial = vec![Scalar::one(); n];
    for i in 1..n {
        factorial[i] = factorial[i - 1] * integer_point(i);
    }
    let mut inverse_factorial = vec![Scalar::one(); n];
    inverse_factorial[n - 1] = factorial[n - 1].inverse().unwrap();
    for i in (1..n).rev() {
        inverse_factorial[i - 1] = inverse_factorial[i] * integer_point(i);
    }
    let weights: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(i, value)| {
            let w = *value * inverse_factorial[i] * inverse_factorial[n - 1 - i];
            if (n - 1 - i) % 2 == 1 { -w } else { w }
        })
        .collect();
    Polynomial381::from_coefficients_vec(Node::build(0, n).interpolate(&weights))
}

/// Product prod_{i=start}^{start+len-1}(X-i) and its two child products.
struct Node {
    start: usize,
    len: usize,
    product: Vec<Scalar>,
    children: Option<(Box<Node>, Box<Node>)>,
}
impl Node {
    /// Combine sum_i w_i/(X-i) by a balanced tree. Leaves divide their monic
    /// product by each known linear factor using exact synthetic division.
    fn interpolate(&self, weights: &[Scalar]) -> Vec<Scalar> {
        if let Some((left, right)) = &self.children {
            let a = left.interpolate(&weights[..left.len]);
            let b = right.interpolate(&weights[left.len..]);
            let mut result = multiply(&a, &right.product);
            let extra = multiply(&b, &left.product);
            result.resize(self.len, Scalar::zero());
            for (i, coefficient) in extra.iter().enumerate() {
                result[i] += coefficient;
            }
            result
        } else {
            let mut result = vec![Scalar::zero(); self.len];
            for (i, weight) in weights.iter().enumerate() {
                let root = integer_point(self.start + i);
                let mut quotient = self.product[self.len];
                for j in (0..self.len).rev() {
                    result[j] += quotient * weight;
                    quotient = self.product[j] + root * quotient;
                }
                debug_assert!(quotient.is_zero());
            }
            result
        }
    }
    /// Balanced tree with short leaves to limit tiny FFTs and allocations.
    fn build(start: usize, len: usize) -> Self {
        if len <= 32 {
            let mut product = vec![Scalar::one()];
            for i in start..start + len {
                let z = integer_point(i);
                let mut next = vec![Scalar::zero(); product.len() + 1];
                for (j, c) in product.iter().enumerate() {
                    next[j] -= z * c;
                    next[j + 1] += c;
                }
                product = next;
            }
            Self {
                start,
                len,
                product,
                children: None,
            }
        } else {
            let mid = len / 2;
            let left = Box::new(Self::build(start, mid));
            let right = Box::new(Self::build(start + mid, len - mid));
            let product = multiply(&left.product, &right.product);
            Self {
                start,
                len,
                product,
                children: Some((left, right)),
            }
        }
    }
    /// phi mod child product agrees with phi at every root in that child.
    /// Leaves use Horner on degree<=31 remainders, preserving integer coordinates.
    fn evaluate(&self, phi: &Polynomial381, out: &mut [Scalar]) {
        if let Some((left, right)) = &self.children {
            let lp = Polynomial381::from_coefficients_vec(remainder(&phi.coeffs, &left.product));
            let rp = Polynomial381::from_coefficients_vec(remainder(&phi.coeffs, &right.product));
            let (lo, ro) = out.split_at_mut(left.len);
            left.evaluate(&lp, lo);
            right.evaluate(&rp, ro);
        } else {
            for (i, value) in out.iter_mut().enumerate() {
                *value = phi.evaluate(&integer_point(self.start + i));
            }
        }
    }
}

/// Small schoolbook products and large Arkworks FFT products on COEFFICIENTS.
/// Pad for len(a)+len(b)-1 coefficients, not len(a)+len(b): the latter doubles
/// a radix-2 domain when the exact output length is already a power of two.
fn multiply(a: &[Scalar], b: &[Scalar]) -> Vec<Scalar> {
    let mut a = Polynomial381::from_coefficients_slice(a);
    let mut b = Polynomial381::from_coefficients_slice(b);
    if a.coeffs.len().saturating_mul(b.coeffs.len()) <= 1024 {
        a.naive_mul(&b).coeffs
    } else {
        let length = a.coeffs.len() + b.coeffs.len() - 1;
        // Same field-domain requirement as Arkworks' polynomial multiplication.
        let domain = GeneralEvaluationDomain::<Scalar>::new(length)
            .expect("polynomial product exceeds the field's FFT domain capacity");
        domain.fft_in_place(&mut a.coeffs);
        domain.fft_in_place(&mut b.coeffs);
        for (a_i, b_i) in a.coeffs.iter_mut().zip(&b.coeffs) {
            *a_i *= b_i;
        }
        domain.ifft_in_place(&mut a.coeffs);
        a.coeffs.truncate(length);
        a.coeffs
    }
}

/// Newton's series inversion: g <- g*(2-f*g) mod X^m doubles precision.
/// The divisor is reversed monic, hence f(0)=1; no secret-dependent inversion.
fn inverse_series(f: &[Scalar], k: usize) -> Vec<Scalar> {
    debug_assert_eq!(f[0], Scalar::one());
    let mut g = vec![Scalar::one()];
    while g.len() < k {
        let size = (2 * g.len()).min(k);
        let mut correction = multiply(&f[..f.len().min(size)], &g);
        correction.resize(size, Scalar::zero());
        for c in &mut correction {
            *c = -*c;
        }
        correction[0] += Scalar::from(2u64);
        g = multiply(&g, &correction);
        g.resize(size, Scalar::zero());
    }
    g
}

/// Fast monic division via reversed series:
/// rev(Q)=rev(f)/rev(divisor) mod X^(deg(f)-deg(divisor)+1).
fn remainder(f: &[Scalar], divisor: &[Scalar]) -> Vec<Scalar> {
    if f.len() < divisor.len() {
        return f.to_vec();
    }
    let qlen = f.len() - divisor.len() + 1;
    let rev_f: Vec<_> = f.iter().rev().take(qlen).copied().collect();
    let rev_d: Vec<_> = divisor.iter().rev().take(qlen).copied().collect();
    let inverse = inverse_series(&rev_d, qlen);
    let mut q = multiply(&rev_f, &inverse);
    q.resize(qlen, Scalar::zero());
    q.reverse();
    let product = multiply(&q, divisor);
    let mut r = f[..divisor.len() - 1].to_vec();
    for (i, v) in r.iter_mut().enumerate() {
        *v -= product.get(i).copied().unwrap_or_else(Scalar::zero);
    }
    while r.last().is_some_and(Zero::is_zero) {
        r.pop();
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Integer-domain interpolation recovers the unique original polynomial,
    /// including zero input and non-power-of-two FFT-tree sizes.
    #[test]
    fn consecutive_interpolation_roundtrips() {
        let mut rng = crate::test_rng();
        for n in [1usize, 2, 17, 32, 33, 64, 129, 257, 1024, 4096] {
            let phi = Polynomial381::rand(n - 1, &mut rng);
            let values = consecutive(&phi, n);
            assert_eq!(interpolate_consecutive(&values), phi);
            assert!(interpolate_consecutive(&vec![Scalar::zero(); n]).is_zero());
        }
    }
    /// Non-power-of-two sizes, zero/constant/sparse/dense inputs agree with Horner.
    /// No SRS is needed: this tests the scalar polynomial algorithm itself.
    #[test]
    fn remainder_tree_matches_integer_horner() {
        let mut rng = crate::test_rng();
        for n in [1usize, 3, 32, 64, 127, 128, 129, 257, 512, 1025] {
            for degree in [0, 3, n.saturating_sub(1)] {
                let phi = Polynomial381::rand(degree, &mut rng);
                let actual = consecutive(&phi, n);
                let expected: Vec<_> = (0..n)
                    .map(|i| phi.evaluate(&Scalar::from(u64::try_from(i).unwrap())))
                    .collect();
                assert_eq!(actual, expected);
            }
        }
        assert_eq!(
            consecutive(&Polynomial381::zero(), 128),
            vec![Scalar::zero(); 128]
        );
        let mut coefficients = vec![Scalar::zero(); 128];
        coefficients[127] = Scalar::one();
        let phi = Polynomial381::from_coefficients_vec(coefficients);
        assert_eq!(
            consecutive(&phi, 129),
            (0u64..129)
                .map(|i| phi.evaluate(&Scalar::from(i)))
                .collect::<Vec<_>>()
        );
    }

    /// Exercise both convolution paths, including exact-power-of-two output
    /// lengths and trailing zero input; compare against independent schoolbook work.
    #[test]
    fn fft_products_match_schoolbook() {
        let mut rng = crate::test_rng();
        for (a_len, b_len) in [(1usize, 65), (32, 32), (33, 33), (64, 65), (129, 128)] {
            let a = Polynomial381::rand(a_len - 1, &mut rng);
            let b = Polynomial381::rand(b_len - 1, &mut rng);
            let expected = a.naive_mul(&b).coeffs;
            assert_eq!(multiply(&a.coeffs, &b.coeffs), expected);
            let mut padded = a.coeffs;
            padded.extend_from_slice(&[Scalar::zero(); 3]);
            assert_eq!(multiply(&padded, &b.coeffs), expected);
        }
        assert!(multiply(&[], &[Scalar::one(); 65]).is_empty());
        assert!(multiply(&[Scalar::zero(); 65], &[Scalar::one(); 65]).is_empty());
    }

    /// Explicit index typing covers the full machine index range without loss.
    #[test]
    fn integer_coordinates_are_lossless() {
        assert_eq!(integer_point(0), Scalar::zero());
        assert_eq!(integer_point(129), Scalar::from(129u64));
        assert_eq!(
            integer_point(usize::MAX),
            Scalar::from(u64::try_from(usize::MAX).unwrap())
        );
    }
}
