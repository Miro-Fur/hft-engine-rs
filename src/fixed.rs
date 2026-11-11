//! Fixed-point decimals: a value is an `i64` count of `10^-scale` units, with the scale fixed per
//! instrument (from its tick or step size) at setup.
//!
//! Parsing is exact. A digit that the scale cannot hold fails the parse instead of being rounded
//! away, so a wrong scale shows up at once rather than as a silently wrong price. Products and
//! quotients go through `i128` and round in an explicit direction.

/// Largest supported scale: `10^18` still fits an `i64`.
pub const MAX_SCALE: u8 = 18;

const POW10: [i64; 19] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
];

/// `10^scale`.
#[inline]
pub fn pow10(scale: u8) -> i64 {
    POW10[scale as usize]
}

/// Parses an ASCII decimal (`"-12.3400"`, `"0.001"`, `"7"`) into units of `10^-scale`.
///
/// `None` if the input is not a plain decimal (no exponent, at least one integer digit), if it has
/// a non-zero digit beyond `scale`, or if it overflows `i64`.
#[inline]
pub fn parse(bytes: &[u8], scale: u8) -> Option<i64> {
    debug_assert!(scale <= MAX_SCALE);
    let (negative, digits) = match bytes.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, bytes),
    };
    let mut value: i64 = 0;
    let mut i = 0;
    while i < digits.len() && digits[i].is_ascii_digit() {
        value = value.checked_mul(10)?.checked_add((digits[i] - b'0') as i64)?;
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let mut frac_digits: u8 = 0;
    if i < digits.len() {
        if digits[i] != b'.' {
            return None;
        }
        i += 1;
        while i < digits.len() {
            let d = digits[i];
            if !d.is_ascii_digit() {
                return None;
            }
            if frac_digits < scale {
                value = value.checked_mul(10)?.checked_add((d - b'0') as i64)?;
                frac_digits += 1;
            } else if d != b'0' {
                return None;
            }
            i += 1;
        }
    }
    value = value.checked_mul(pow10(scale - frac_digits))?;
    Some(if negative { -value } else { value })
}

/// Writes `value` (units of `10^-scale`) as its shortest decimal (`"12.34"`, `"7"`, `"-0.5"`) to the
/// start of `out`. Returns the number of bytes written, or `None` if `out` is too small.
#[inline]
pub fn write(out: &mut [u8], value: i64, scale: u8) -> Option<usize> {
    debug_assert!(scale <= MAX_SCALE);
    // i64::MIN has no positive counterpart; widen first.
    let magnitude = (value as i128).unsigned_abs();
    let unit = pow10(scale) as u128;
    let int_part = magnitude / unit;
    let mut frac_part = magnitude % unit;
    let mut frac_len = scale as usize;
    while frac_len > 0 && frac_part.is_multiple_of(10) {
        frac_part /= 10;
        frac_len -= 1;
    }

    // Digits are produced right to left into a scratch buffer: 20 integer digits, a point, 18
    // fraction digits and a sign fit in 40 bytes.
    let mut tmp = [0u8; 40];
    let mut pos = tmp.len();
    for _ in 0..frac_len {
        pos -= 1;
        tmp[pos] = b'0' + (frac_part % 10) as u8;
        frac_part /= 10;
    }
    if frac_len > 0 {
        pos -= 1;
        tmp[pos] = b'.';
    }
    let mut n = int_part;
    loop {
        pos -= 1;
        tmp[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if value < 0 {
        pos -= 1;
        tmp[pos] = b'-';
    }
    let len = tmp.len() - pos;
    out.get_mut(..len)?.copy_from_slice(&tmp[pos..]);
    Some(len)
}

/// Writes an unsigned integer in decimal to the start of `out`. Returns the bytes written, or
/// `None` if `out` is too small.
#[inline]
pub fn write_u64(out: &mut [u8], mut n: u64) -> Option<usize> {
    let mut tmp = [0u8; 20];
    let mut pos = tmp.len();
    loop {
        pos -= 1;
        tmp[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let len = tmp.len() - pos;
    out.get_mut(..len)?.copy_from_slice(&tmp[pos..]);
    Some(len)
}

/// Parses an unsigned ASCII integer. `None` on anything else or overflow.
#[inline]
pub fn parse_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut n: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(n)
}

/// `a * b / d`, rounded towards negative infinity. `None` if `d` is 0 or the result overflows `i64`.
#[inline]
pub fn mul_div_floor(a: i64, b: i64, d: i64) -> Option<i64> {
    if d == 0 {
        return None;
    }
    let n = a as i128 * b as i128;
    let d = d as i128;
    let q = n.div_euclid(d);
    // div_euclid rounds so the remainder is non-negative: that is a floor for d > 0 and a ceiling
    // for d < 0.
    let q = if d < 0 && n.rem_euclid(d) != 0 { q - 1 } else { q };
    i64::try_from(q).ok()
}

/// `a * b / d`, rounded towards positive infinity. `None` if `d` is 0 or the result overflows `i64`.
#[inline]
pub fn mul_div_ceil(a: i64, b: i64, d: i64) -> Option<i64> {
    mul_div_floor(-a, b, d).and_then(i64::checked_neg)
}

/// Rounds `value` down to a multiple of `step` (`step` > 0).
#[inline]
pub fn floor_to(value: i64, step: i64) -> i64 {
    debug_assert!(step > 0);
    value - value.rem_euclid(step)
}

/// Rounds `value` up to a multiple of `step` (`step` > 0). Saturates at the largest multiple.
#[inline]
pub fn ceil_to(value: i64, step: i64) -> i64 {
    debug_assert!(step > 0);
    let floor = floor_to(value, step);
    if floor == value { value } else { floor.saturating_add(step) }
}

/// Converts a value from one scale to another, rounding down. `None` on overflow.
#[inline]
pub fn rescale_floor(value: i64, from: u8, to: u8) -> Option<i64> {
    if to >= from { value.checked_mul(pow10(to - from)) } else { Some(value.div_euclid(pow10(from - to))) }
}

/// The scale of a tick or step size written as a decimal: `"0.001"` → 3, `"1"` → 0, `"0.50"` → 1.
/// `None` for anything that is not a plain positive decimal.
pub fn scale_of(bytes: &[u8]) -> Option<u8> {
    let frac = bytes.iter().position(|b| *b == b'.').map_or(&[][..], |dot| &bytes[dot + 1..]);
    let significant = u8::try_from(frac.len() - frac.iter().rev().take_while(|b| **b == b'0').count()).ok()?;
    if significant > MAX_SCALE {
        return None;
    }
    parse(bytes, significant).filter(|v| *v > 0)?;
    Some(significant)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(value: i64, scale: u8) -> String {
        let mut buf = [0u8; 48];
        let n = write(&mut buf, value, scale).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    #[test]
    fn parse_plain_decimals() {
        assert_eq!(parse(b"12.34", 2), Some(1234));
        assert_eq!(parse(b"12.34", 4), Some(123_400));
        assert_eq!(parse(b"7", 3), Some(7000));
        assert_eq!(parse(b"0.001", 3), Some(1));
        assert_eq!(parse(b"-0.5", 1), Some(-5));
        assert_eq!(parse(b"25.35190000", 4), Some(253_519));
        assert_eq!(parse(b"1.", 2), Some(100));
    }

    #[test]
    fn parse_refuses_lost_precision_and_garbage() {
        assert_eq!(parse(b"0.0015", 3), None);
        assert_eq!(parse(b"", 2), None);
        assert_eq!(parse(b"-", 2), None);
        assert_eq!(parse(b".5", 2), None);
        assert_eq!(parse(b"1e5", 2), None);
        assert_eq!(parse(b"1.2.3", 2), None);
        assert_eq!(parse(b"99999999999999999999", 0), None);
        assert_eq!(parse(b"9223372036854775807", 1), None);
    }

    #[test]
    fn write_shortest_form() {
        assert_eq!(w(1234, 2), "12.34");
        assert_eq!(w(1200, 2), "12");
        assert_eq!(w(1, 3), "0.001");
        assert_eq!(w(-5, 1), "-0.5");
        assert_eq!(w(0, 4), "0");
        assert_eq!(w(7, 0), "7");
        assert_eq!(w(i64::MIN, 0), "-9223372036854775808");
        assert_eq!(w(i64::MAX, 18), "9.223372036854775807");
    }

    #[test]
    fn write_into_short_buffer_fails() {
        let mut buf = [0u8; 3];
        assert_eq!(write(&mut buf, 12_345, 2), None);
        assert_eq!(write(&mut buf, 123, 2), None); // "1.23"
        assert_eq!(write(&mut buf, 123, 0), Some(3));
        assert_eq!(write(&mut buf, 15, 1), Some(3)); // "1.5"
    }

    #[test]
    fn parse_write_round_trip() {
        for (s, scale) in [("0.00001234", 8), ("123456.789", 3), ("-1.5", 4), ("42", 0)] {
            let v = parse(s.as_bytes(), scale).unwrap();
            assert_eq!(w(v, scale), s);
        }
    }

    #[test]
    fn integers() {
        let mut buf = [0u8; 20];
        let n = write_u64(&mut buf, 1_746_789_296_789).unwrap();
        assert_eq!(&buf[..n], b"1746789296789");
        assert_eq!(parse_u64(b"400900217"), Some(400_900_217));
        assert_eq!(parse_u64(b"12a"), None);
        assert_eq!(parse_u64(b""), None);
    }

    #[test]
    fn mul_div_rounding() {
        assert_eq!(mul_div_floor(7, 3, 2), Some(10));
        assert_eq!(mul_div_ceil(7, 3, 2), Some(11));
        assert_eq!(mul_div_floor(-7, 3, 2), Some(-11));
        assert_eq!(mul_div_ceil(-7, 3, 2), Some(-10));
        assert_eq!(mul_div_floor(7, 3, -2), Some(-11));
        assert_eq!(mul_div_ceil(7, 3, -2), Some(-10));
        assert_eq!(mul_div_floor(6, 2, 3), Some(4));
        assert_eq!(mul_div_ceil(6, 2, 3), Some(4));
        assert_eq!(mul_div_floor(1, 1, 0), None);
        assert_eq!(mul_div_floor(i64::MAX, i64::MAX, 1), None);
        // The i128 intermediate keeps a large product exact.
        assert_eq!(mul_div_floor(i64::MAX, 4, 4), Some(i64::MAX));
    }

    #[test]
    fn step_rounding() {
        assert_eq!(floor_to(1234, 5), 1230);
        assert_eq!(ceil_to(1234, 5), 1235);
        assert_eq!(ceil_to(1235, 5), 1235);
        assert_eq!(floor_to(-3, 5), -5);
        assert_eq!(ceil_to(-3, 5), 0);
    }

    #[test]
    fn rescaling() {
        assert_eq!(rescale_floor(1234, 2, 4), Some(123_400));
        assert_eq!(rescale_floor(1239, 3, 1), Some(12));
        assert_eq!(rescale_floor(-1239, 3, 1), Some(-13));
    }

    #[test]
    fn scale_of_tick_sizes() {
        assert_eq!(scale_of(b"0.001"), Some(3));
        assert_eq!(scale_of(b"0.0010"), Some(3));
        assert_eq!(scale_of(b"1"), Some(0));
        assert_eq!(scale_of(b"0.5"), Some(1));
        assert_eq!(scale_of(b"10.00"), Some(0));
        assert_eq!(scale_of(b"0"), None);
        assert_eq!(scale_of(b"abc"), None);
    }
}
