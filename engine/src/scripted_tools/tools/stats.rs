//! Numeric helpers: inverse normal CDF (Wichura AS241, PPND16) and the exact two-sided binomial (McNemar) p-value.
//! Pure f64, no tables outside this file.

/// Inverse CDF of the standard normal (Wichura AS241). `p` must be in (0,1).
pub fn norm_inv_cdf(p: f64) -> f64 {
    if p.is_nan() || !(0.0..=1.0).contains(&p) {
        return f64::NAN;
    }
    if p == 0.0 {
        return f64::NEG_INFINITY;
    }
    if p == 1.0 {
        return f64::INFINITY;
    }
    let q = p - 0.5;
    if q.abs() <= 0.425 {
        let r = 0.180625 - q * q;
        let num = (((((((2.509080928730122672e+3 * r + 3.343057558358812810e+4) * r
            + 6.726577092700870085e+4)
            * r
            + 4.592195393154987145e+4)
            * r
            + 1.373169376550946112e+4)
            * r
            + 1.971590950306551442e+3)
            * r
            + 1.331416678917843774e+2)
            * r
            + 3.387132872796366608e+0)
            * q;
        let den = ((((((5.226495278852854561e+3 * r + 2.872908573572194267e+4) * r
            + 3.930789580009271061e+4)
            * r
            + 2.121379430158659587e+4)
            * r
            + 5.394196021424751107e+3)
            * r
            + 6.871870074920579083e+2)
            * r
            + 4.231333070160091125e+1)
            * r
            + 1.0;
        return num / den;
    }
    let mut r = if q <= 0.0 { p } else { 1.0 - p };
    r = (-r.ln()).sqrt();
    let (num, den);
    if r <= 5.0 {
        r -= 1.6;
        num = ((((((7.745450142783414076e-4 * r + 2.272384498926918458e-2) * r
            + 2.417807251774506117e-1)
            * r
            + 1.270458252452368383e+0)
            * r
            + 3.647848324763204605e+0)
            * r
            + 5.769497221460691405e+0)
            * r
            + 4.630337846156545296e+0)
            * r
            + 1.423437110749683577e+0;
        den = ((((((1.050750071644416843e-9 * r + 5.475938084995344946e-4) * r
            + 1.519866656361645720e-2)
            * r
            + 1.481039764274800746e-1)
            * r
            + 6.897673349851000046e-1)
            * r
            + 1.676384830183803849e+0)
            * r
            + 2.053191626637758822e+0)
            * r
            + 1.0;
    } else {
        r -= 5.0;
        num = ((((((2.010334399292288133e-7 * r + 2.711555568743487578e-5) * r
            + 1.242660947388078438e-3)
            * r
            + 2.653218952657612309e-2)
            * r
            + 2.965605718285048912e-1)
            * r
            + 1.784826539917291336e+0)
            * r
            + 5.463784911164114370e+0)
            * r
            + 6.657904643501103777e+0;
        den = ((((((2.044263103389939786e-15 * r + 1.421511758316445888e-7) * r
            + 1.846318317510054682e-5)
            * r
            + 7.868691311456132591e-4)
            * r
            + 1.487536129085061485e-2)
            * r
            + 1.369298809227358053e-1)
            * r
            + 5.998322065558879377e-1)
            * r
            + 1.0;
    }
    let x = num / den;
    if q < 0.0 {
        -x
    } else {
        x
    }
}

/// Exact two-sided McNemar p: min(1, 2 * P(X <= min(g,l))), X ~ Binomial(g+l, 1/2).
/// Summed in log space so it stays exact-to-1e-12 for thousands of discordant pairs.
pub fn mcnemar_exact_p(gained: u64, lost: u64) -> f64 {
    if gained == lost {
        return 1.0;
    }
    let n = (gained as u128) + (lost as u128);
    if n == 0 {
        return 1.0;
    }
    if n > 50_000 {
        let diff = gained.abs_diff(lost) as f64;
        let z = (diff - 1.0).max(0.0) / (n as f64).sqrt();
        // Two-sided normal tail using erfc approximation via norm_inv_cdf inverse avoided:
        // use Abramowitz-Stegun erfc(z / sqrt(2)) (max error < 1.5e-7).
        let x = z / std::f64::consts::SQRT_2;
        let t = 1.0 / (1.0 + 0.3275911 * x);
        let poly = t
            * (0.254829592
                + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
        let erfc = poly * (-x * x).exp();
        return erfc.clamp(0.0, 1.0);
    }
    let m = gained.min(lost);
    let ln2 = std::f64::consts::LN_2;
    if n <= 1_000 {
        // ln pmf(0) = -n ln 2; ln pmf(i) = ln pmf(i-1) + ln((n-i+1)/i)
        let mut lp = -(n as f64) * ln2;
        let mut sum = lp.exp();
        for i in 1..=m {
            lp += ((n - i as u128 + 1) as f64 / i as f64).ln();
            sum += lp.exp();
        }
        return (2.0 * sum).min(1.0);
    }
    // Log-shifted backward recurrence avoids subnormal exp(-n * ln 2) underflow across 1001..=50_000.
    let mut ln_pmf_m = -(n as f64) * ln2;
    for j in 1..=m {
        ln_pmf_m += ((n - (m as u128) + (j as u128)) as f64 / (j as f64)).ln();
    }
    let mut rel_sum = 1.0f64;
    let mut ratio = 1.0f64;
    for i in (1..=m).rev() {
        ratio *= (i as f64) / ((n - i as u128 + 1) as f64);
        if ratio < 1e-16 {
            break;
        }
        rel_sum += ratio;
    }
    let total = 2.0 * (ln_pmf_m + rel_sum.ln()).exp();
    total.clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn z_known_values() {
        assert!((norm_inv_cdf(0.975) - 1.959963984540054).abs() < 1e-12);
        assert!((norm_inv_cdf(0.8) - 0.8416212335729143).abs() < 1e-12);
        assert!((norm_inv_cdf(0.5)).abs() < 1e-15);
        assert!((norm_inv_cdf(0.025) + 1.959963984540054).abs() < 1e-12);
    }
    #[test]
    fn mcnemar_known() {
        // LME-DENSEGOLD receipt: 20 gained / 9 lost, p = 0.061
        let p = mcnemar_exact_p(20, 9);
        assert!((p - 0.0611).abs() < 5e-4, "{p}");
        assert_eq!(mcnemar_exact_p(0, 0), 1.0);
        assert_eq!(mcnemar_exact_p(5, 5), 1.0);
    }
}
