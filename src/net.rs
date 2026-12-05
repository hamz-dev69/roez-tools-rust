//! PATH extension, `has_cmd`, and the outbound-internet connectivity check.

use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

/// Append bin folders that are often missing from PATH (~/.local/bin, ~/go/bin, ...).
pub fn extend_path() {
    let home = std::env::var("HOME").unwrap_or_default();
    if home.is_empty() {
        return;
    }
    let mut extra = vec![
        format!("{}/.local/bin", home),
        format!("{}/go/bin", home),
        "/usr/local/go/bin".to_string(),
        "/snap/bin".to_string(),
        "/usr/local/bin".to_string(),
        "/usr/local/sbin".to_string(),
        "/usr/sbin".to_string(),
        "/sbin".to_string(),
    ];
    if let Ok(gopath) = std::env::var("GOPATH") {
        if !gopath.is_empty() {
            extra.push(format!("{}/bin", gopath));
        }
    }
    let current_path = std::env::var("PATH").unwrap_or_default();
    let current: Vec<&str> = current_path.split(':').filter(|p| !p.is_empty()).collect();
    let add: Vec<String> = extra
        .into_iter()
        .filter(|p| Path::new(p).is_dir() && !current.contains(&p.as_str()))
        .collect();
    if !add.is_empty() {
        let mut parts: Vec<String> = current.iter().map(|s| s.to_string()).collect();
        parts.extend(add);
        std::env::set_var("PATH", parts.join(":"));
    }
}

/// True if `cmd` resolves to an executable somewhere on PATH.
pub fn has_cmd(cmd: &str) -> bool {
    which(cmd).is_some()
}

/// Full path to `cmd` if it resolves on PATH, else `None` (equivalent of
/// `shutil.which`).
pub fn which(cmd: &str) -> Option<String> {
    if cmd.contains('/') {
        return if is_executable(Path::new(cmd)) { Some(cmd.to_string()) } else { None };
    }
    let path = std::env::var("PATH").unwrap_or_default();
    for dir in path.split(':') {
        if dir.is_empty() {
            continue;
        }
        let candidate = Path::new(dir).join(cmd);
        if is_executable(&candidate) {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111) != 0,
        Err(_) => false,
    }
}

/// True if *outbound internet* connectivity works (tests well-known public
/// hosts). Says nothing about whether a specific scan target is reachable -
/// callers pointed at a local/lab target should check `is_local_target()`
/// first and skip this entirely. Skipped (returns true) when a proxy is
/// configured, matching the original Python behavior.
pub fn check_internet(timeout: Duration) -> bool {
    for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        if std::env::var(k).map(|v| !v.is_empty()).unwrap_or(false) {
            return true;
        }
    }
    for (host, port) in [("1.1.1.1", 443u16), ("8.8.8.8", 53), ("github.com", 443)] {
        if try_connect(host, port, timeout) {
            return true;
        }
    }
    false
}

fn try_connect(host: &str, port: u16, timeout: Duration) -> bool {
    let addrs = match (host, port).to_socket_addrs() {
        Ok(a) => a,
        Err(_) => return false,
    };
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}
