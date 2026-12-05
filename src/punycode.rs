//! RFC 3492 Punycode encoder.
//!
//! The original Python tool validates domains by trying `domain.encode("idna")`
//! first (Python's bundled IDNA2003 codec: nameprep + Punycode per label),
//! falling back to the raw string if that fails, then checking the result
//! against a plain ASCII domain-label regex. Rust's standard library has no
//! IDNA/Punycode support and no crate is available offline here.
//!
//! This module implements the Punycode half of that (RFC 3492, the textbook
//! bootstring algorithm) but does NOT implement IDNA2003 "nameprep" (Unicode
//! case-folding/normalization tables). In practice every domain this project
//! validates has already been lowercased by `clean_domain`/`urlsplit`, so the
//! main thing nameprep would add on top - case folding - is a non-issue here.
//! Pure-ASCII domains (the overwhelming majority of real input) never touch
//! this module at all: `to_ascii_domain` returns them unchanged immediately.

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

fn adapt(delta_in: u32, num_points: u32, first_time: bool) -> u32 {
    let mut delta = if first_time { delta_in / DAMP } else { delta_in / 2 };
    delta += delta / num_points;
    let mut k: u32 = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
}

fn encode_digit(d: u32) -> u8 {
    if d < 26 {
        b'a' + d as u8
    } else {
        b'0' + (d - 26) as u8
    }
}

/// Encode one DNS label with Punycode. Returns `None` if the label is
/// already pure ASCII (the caller should leave it untouched in that case).
pub fn encode_label(label: &str) -> Option<String> {
    if label.is_ascii() {
        return None;
    }
    let input: Vec<u32> = label.chars().map(|c| c as u32).collect();
    let mut output: Vec<u8> = input.iter().filter(|&&c| c < 128).map(|&c| c as u8).collect();
    let basic_len = output.len() as u32;
    let n_total = input.len() as u32;

    if !output.is_empty() {
        output.push(b'-');
    }

    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut h = basic_len;

    while h < n_total {
        let m = *input.iter().filter(|&&c| c >= n).min()?;
        delta = delta.checked_add(m.checked_sub(n)?.checked_mul(h + 1)?)?;
        n = m;
        for &c in &input {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    output.push(encode_digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(encode_digit(q));
                bias = adapt(delta, h + 1, h == basic_len);
                delta = 0;
                h += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    String::from_utf8(output).ok()
}

/// ASCII-compatible form of a whole domain: each label containing non-ASCII
/// characters becomes `"xn--" + punycode`; already-ASCII labels (the common
/// case) are left untouched. Returns the input unchanged (not an Option) when
/// the whole domain is already ASCII, and falls back to the original label
/// text if a single label somehow fails to encode (mirroring the Python
/// code's `except Exception: ascii_d = d` fallback).
pub fn to_ascii_domain(domain: &str) -> String {
    if domain.is_ascii() {
        return domain.to_string();
    }
    domain
        .split('.')
        .map(|label| match encode_label(label) {
            Some(enc) => format!("xn--{}", enc),
            None => label.to_string(),
        })
        .collect::<Vec<_>>()
        .join(".")
}
