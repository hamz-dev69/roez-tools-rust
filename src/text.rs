//! Text utilities ported from the Python tool's TEXT UTILITIES section.

use crate::punycode;
use crate::urlsplit;
use std::net::IpAddr;
use std::str::FromStr;

/// Python's `str.center(width)`, verified empirically against CPython
/// (the extra space on an odd margin is NOT always on one fixed side - it
/// depends on `marg & width & 1`, per CPython's actual C implementation).
pub fn center(s: &str, width: usize) -> String {
    let len = s.chars().count();
    if width <= len {
        return s.to_string();
    }
    let marg = width - len;
    let left = marg / 2 + ((marg as u64) & (width as u64) & 1) as usize;
    let right = marg - left;
    format!("{}{}{}", " ".repeat(left), s, " ".repeat(right))
}

/// Python's `str.ljust(width)`.
pub fn ljust(s: &str, width: usize) -> String {
    let len = s.chars().count();
    if len >= width {
        return s.to_string();
    }
    format!("{}{}", s, " ".repeat(width - len))
}

/// Strip ANSI CSI sequences (`ESC [ <params> <letter>`), byte-safe for UTF-8
/// (passthrough bytes are copied verbatim, never reinterpreted as chars).
pub fn strip_ansi(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            while j < bytes.len() && matches!(bytes[j], b'0'..=b'9' | b';' | b'?') {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                i = j + 1;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Line splitter covering `\n`, `\r\n`, `\r` (the realistic set for process
/// output / pty output with stray carriage returns).
pub fn split_lines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                out.push(&s[start..i]);
                i += 1;
                start = i;
            }
            b'\r' => {
                out.push(&s[start..i]);
                i += 1;
                if i < bytes.len() && bytes[i] == b'\n' {
                    i += 1;
                }
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// Last `n` non-empty, non-progress-bar lines of `text` (ANSI stripped).
pub fn tail_lines(text: &str, n: usize) -> Vec<String> {
    let cleaned = strip_ansi(text);
    let mut out = Vec::new();
    for raw in split_lines(&cleaned) {
        let line = raw.trim();
        if line.is_empty() || line.contains("%|") || line.contains("it/s]") {
            continue;
        }
        out.push(line.to_string());
    }
    let len = out.len();
    if len > n {
        out.split_off(len - n)
    } else {
        out
    }
}

pub fn fmt_duration(seconds: u64) -> String {
    if seconds >= 60 && seconds % 60 == 0 {
        format!("{} minutes", seconds / 60)
    } else {
        format!("{} seconds", seconds)
    }
}

pub fn clean_domain(raw: &str) -> String {
    let mut d = raw.trim().to_lowercase();
    while d.ends_with('.') {
        d.pop();
    }
    if let Some(pos) = d.find("://") {
        let prefix = &d[..pos];
        if !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_lowercase()) {
            d = d[pos + 3..].to_string();
        }
    }
    d = d.split('/').next().unwrap_or("").to_string();
    d = d.split(':').next().unwrap_or("").to_string();
    if let Some(at_pos) = d.rfind('@') {
        d = d[at_pos + 1..].to_string();
    }
    d
}

fn is_valid_label(label: &str) -> bool {
    let chars: Vec<char> = label.chars().collect();
    let n = chars.len();
    if n == 0 || n > 63 {
        return false;
    }
    let is_alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    if !is_alnum(chars[0]) || !is_alnum(chars[n - 1]) {
        return false;
    }
    chars[1..n.saturating_sub(1)].iter().all(|&c| is_alnum(c) || c == '-')
}

fn is_domain_pattern(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let (tld, rest) = labels.split_last().unwrap();
    if tld.chars().count() < 2 || !tld.chars().all(|c| c.is_ascii_lowercase()) {
        return false;
    }
    if rest.is_empty() {
        return false;
    }
    rest.iter().all(|label| is_valid_label(label))
}

pub fn valid_domain(d: &str) -> bool {
    if d.is_empty() {
        return false;
    }
    let ascii_d = punycode::to_ascii_domain(d);
    is_domain_pattern(&ascii_d)
}

/// `http(s)` URL with a usable host: a domain, "localhost", a bare IPv4, or
/// a bracketed IPv6. Rejects missing host, spaces in netloc, bad ports.
pub fn valid_url(u: &str) -> bool {
    if u.trim().is_empty() {
        return false;
    }
    let parts = match urlsplit::urlsplit(u.trim()) {
        Some(p) => p,
        None => return false,
    };
    if (parts.scheme != "http" && parts.scheme != "https") || parts.netloc.is_empty() {
        return false;
    }
    if parts.netloc.contains(' ') {
        return false;
    }
    if let Some(Err(())) = parts.port {
        return false;
    }
    let host = match parts.hostname {
        Some(h) if !h.is_empty() => h,
        _ => return false,
    };
    if host == "localhost" {
        return true;
    }
    if IpAddr::from_str(&host).is_ok() {
        return true;
    }
    valid_domain(&host)
}

/// True if `host` is clearly local/private: localhost, loopback, or
/// RFC1918/link-local - used to skip the "no internet" gate for lab targets.
pub fn is_local_target(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match IpAddr::from_str(host) {
        Ok(IpAddr::V4(ip)) => {
            ip.is_loopback() || ip.is_private() || ip.is_link_local()
        }
        Ok(IpAddr::V6(ip)) => ip.is_loopback() || is_v6_link_local(&ip) || is_v6_unique_local(&ip),
        Err(_) => false,
    }
}

fn is_v6_link_local(ip: &std::net::Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_v6_unique_local(ip: &std::net::Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}
