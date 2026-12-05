//! Minimal stand-in for Python's `urllib.parse.urlsplit()`, scoped to
//! exactly what `valid_url()` needs: scheme, netloc (for the "has a space"
//! check), lowercased hostname, and port (None = absent, Some(Err) = present
//! but invalid, matching Python's `.port` raising ValueError).

pub struct UrlParts {
    pub scheme: String,
    pub netloc: String,
    pub hostname: Option<String>,
    pub port: Option<Result<u16, ()>>,
}

pub fn urlsplit(u: &str) -> Option<UrlParts> {
    let colon = u.find(':')?;
    let scheme_raw = &u[..colon];
    if scheme_raw.is_empty() {
        return None;
    }
    let mut chars = scheme_raw.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.') {
        return None;
    }
    let scheme = scheme_raw.to_lowercase();
    let rest = &u[colon + 1..];

    let netloc = if let Some(stripped) = rest.strip_prefix("//") {
        let end = stripped.find(['/', '?', '#']).unwrap_or(stripped.len());
        &stripped[..end]
    } else {
        ""
    };

    let (hostname, port) = parse_authority(netloc);

    Some(UrlParts { scheme, netloc: netloc.to_string(), hostname, port })
}

fn parse_authority(netloc: &str) -> (Option<String>, Option<Result<u16, ()>>) {
    let host_port = match netloc.rfind('@') {
        Some(pos) => &netloc[pos + 1..],
        None => netloc,
    };

    if let Some(rest) = host_port.strip_prefix('[') {
        return match rest.find(']') {
            Some(end) => {
                let host = rest[..end].to_lowercase();
                let after = &rest[end + 1..];
                let port_str = after.strip_prefix(':').unwrap_or("");
                let port = if port_str.is_empty() { None } else { Some(parse_port_field(port_str)) };
                (Some(host), port)
            }
            None => (None, None),
        };
    }

    match host_port.rfind(':') {
        Some(pos) => {
            let host = &host_port[..pos];
            let port_str = &host_port[pos + 1..];
            let host_opt = if host.is_empty() { None } else { Some(host.to_lowercase()) };
            let port = if port_str.is_empty() { None } else { Some(parse_port_field(port_str)) };
            (host_opt, port)
        }
        None => {
            let host_opt = if host_port.is_empty() { None } else { Some(host_port.to_lowercase()) };
            (host_opt, None)
        }
    }
}

/// Only called by callers after confirming `s` is non-empty (empty port text
/// after a colon, e.g. "host:/path", is None in Python, not an error -
/// verified against the real interpreter before writing this).
fn parse_port_field(s: &str) -> Result<u16, ()> {
    s.parse::<u32>().ok().filter(|&p| p <= 65535).map(|p| p as u16).ok_or(())
}
