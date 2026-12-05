//! Features 1-3: Check Your IP, Search Locate with IP, Check System.

use crate::json_lite;
use crate::net;
use crate::proc::{self, no_on_line};
use crate::text;
use crate::ui::{pause, screen, GREEN, RED, RESET, WHITE};
use std::time::Duration;

fn curl_get(url: &str, timeout_secs: u64) -> Result<String, &'static str> {
    let cmd = vec!["curl".to_string(), "-s".to_string(), "--max-time".to_string(), timeout_secs.to_string(), url.to_string()];
    let r = proc::run_command(&cmd, Duration::from_secs(timeout_secs + 2), None, &mut no_on_line);
    if r.rc == 127 {
        return Err("curl not found. Install: sudo apt install curl");
    }
    if r.rc != 0 {
        return Err("request failed");
    }
    Ok(r.out)
}

fn local_ip_via_udp_trick() -> String {
    // Same trick as the Python version: connect a UDP socket to a public IP
    // (no packet actually sent) just to let the OS pick our outbound local
    // address.
    use std::net::UdpSocket;
    match UdpSocket::bind("0.0.0.0:0") {
        Ok(sock) => {
            if sock.connect(("8.8.8.8", 80)).is_ok() {
                sock.local_addr().map(|a| a.ip().to_string()).unwrap_or_else(|_| "Unavailable".to_string())
            } else {
                "Unavailable".to_string()
            }
        }
        Err(_) => "Unavailable".to_string(),
    }
}

pub fn check_ip() {
    screen("CHECK YOUR IP");
    let local_ip = local_ip_via_udp_trick();
    let public_ip = curl_get("https://api.ipify.org", 5).unwrap_or_else(|_| "Unavailable (check your connection)".to_string());
    println!("{}  Hostname   : {}{}{}", GREEN, WHITE, crate::ffi::hostname(), RESET);
    println!("{}  Local IP   : {}{}{}", GREEN, WHITE, local_ip.trim(), RESET);
    println!("{}  Public IP  : {}{}{}", GREEN, WHITE, public_ip.trim(), RESET);
    pause();
}

/// Normalized IP/domain for ip-api, `Some("")` for "use my own IP", `None`
/// if invalid.
fn parse_locate_target(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Some(String::new());
    }
    if raw.parse::<std::net::IpAddr>().is_ok() {
        return Some(raw.to_string());
    }
    let d = text::clean_domain(raw);
    if text::valid_domain(&d) {
        Some(d)
    } else {
        None
    }
}

pub fn search_locate() {
    screen("SEARCH LOCATE WITH IP");
    let raw = match crate::ui::prompt(&format!("{}  Enter IP (leave empty = your own public IP): {}", GREEN, WHITE)) {
        Some(r) => r,
        None => return, // Ctrl+C or EOF: abandon this feature (matches every other prompt call site)
    };
    println!("{}", RESET);

    let query = match parse_locate_target(&raw) {
        Some(q) => q,
        None => {
            println!("{}  ✘ Invalid input (enter an IP address or a domain).{}", RED, RESET);
            pause();
            return;
        }
    };
    println!("{}  Fetching information...{}", crate::ui::CYAN, RESET);
    println!();

    let url = format!(
        "http://ip-api.com/json/{}?fields=status,message,country,regionName,city,zip,isp,org,as,mobile,proxy,hosting,query",
        query
    );
    match curl_get(&url, 8) {
        Err(msg) if msg.starts_with("curl not found") => println!("{}  ✘ {}{}", RED, msg, RESET),
        Err(_) => println!("{}  ✘ Error fetching data.{}", RED, RESET),
        Ok(body) => match json_lite::parse_flat_object(body.trim()) {
            None => println!("{}  ✘ Error: could not parse response.{}", RED, RESET),
            Some(data) => {
                let get_s = |k: &str| data.get(k).and_then(|v| v.as_str()).unwrap_or("-").to_string();
                let status = data.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if status == "fail" {
                    let msg = get_s("message");
                    let msg = if msg == "-" { "Unknown error".to_string() } else { msg };
                    println!("{}  ✘ Failed: {}{}", RED, msg, RESET);
                } else {
                    let yn = |k: &str| if data.get(k).map(|v| v.as_bool()).unwrap_or(false) { "Yes" } else { "No" };
                    let fields: [(&str, String); 11] = [
                        ("IP", get_s("query")),
                        ("Country", get_s("country")),
                        ("Region", get_s("regionName")),
                        ("City", get_s("city")),
                        ("Postal Code", get_s("zip")),
                        ("ISP", get_s("isp")),
                        ("Organization", get_s("org")),
                        ("AS", get_s("as")),
                        ("Mobile/Data", yn("mobile").to_string()),
                        ("Proxy/VPN", yn("proxy").to_string()),
                        ("Hosting", yn("hosting").to_string()),
                    ];
                    for (label, value) in fields {
                        println!("{}  {:<13}: {}{}{}", GREEN, label, WHITE, value, RESET);
                    }
                }
            }
        },
    }
    pause();
}

pub fn check_system() {
    screen("CHECK SYSTEM");
    for cmd_name in ["neofetch", "fastfetch"] {
        if net::has_cmd(cmd_name) {
            // Direct terminal inheritance (Stdio::inherit()), matching the
            // original Python's `subprocess.call([cmd])` EXACTLY - no pty,
            // no capturing. neofetch/fastfetch are known for shelling out to
            // many small helper utilities internally; the earlier pty-based
            // version here could hang waiting for EOF if any lingering child
            // held the pty's slave fd open after the visible output had
            // already finished printing. Direct inheritance has no such
            // risk (no fd to wait on beyond the direct child itself) and
            // gets real colors for free since it's talking to the actual
            // terminal, not a synthetic one.
            let status = std::process::Command::new(cmd_name)
                .stdin(std::process::Stdio::inherit())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit())
                .status();
            if status.is_err() {
                println!("{}  ✘ Failed to run {}.{}", RED, cmd_name, RESET);
            }
            pause();
            return;
        }
    }

    let distro = std::fs::read_to_string("/etc/os-release").ok().and_then(|content| {
        content.lines().find_map(|line| {
            line.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_string())
        })
    }).unwrap_or_else(|| proc::run_text(&["uname".to_string(), "-v".to_string()], Duration::from_secs(5)).trim().to_string());

    let os_name = proc::run_text(&["uname".to_string(), "-s".to_string()], Duration::from_secs(5));
    let os_rel = proc::run_text(&["uname".to_string(), "-r".to_string()], Duration::from_secs(5));
    let arch = proc::run_text(&["uname".to_string(), "-m".to_string()], Duration::from_secs(5));
    let proc_name = proc::run_text(&["uname".to_string(), "-p".to_string()], Duration::from_secs(5));
    let proc_name = proc_name.trim();
    let proc_name = if proc_name.is_empty() || proc_name == "unknown" { "N/A".to_string() } else { proc_name.to_string() };

    let info: [(&str, String); 6] = [
        ("OS", format!("{} {}", os_name.trim(), os_rel.trim())),
        ("Distro", distro),
        ("Hostname", crate::ffi::hostname()),
        ("Architecture", arch.trim().to_string()),
        ("Processor", proc_name),
        ("Rust", env!("CARGO_PKG_VERSION").to_string()),
    ];
    for (label, value) in info {
        println!("{}  {:<13}: {}{}{}", GREEN, label, WHITE, value, RESET);
    }
    pause();
}
