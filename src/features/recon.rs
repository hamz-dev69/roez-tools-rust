//! Features 7-10: ExifTool Metadata, Subdomain Finder, Security Headers +
//! SSL, Whois + DNS Lookup.
//!
//! SSL certificate adaptation: the original uses Python's `ssl` module
//! directly (a raw TLS handshake via sockets). Rust's std has no TLS and no
//! crate is available offline, so this shells out to `openssl s_client` /
//! `openssl x509` - already a ubiquitous Linux tool, consistent with this
//! project's "wrap established tools" philosophy (same as whois/dig/curl).

use crate::net;
use crate::proc::{self, run_with_spinner, SpinnerRunError};
use crate::text;
use crate::ui::{get_terminal_width, pause, prompt_domain, screen, BOLD, CYAN, GREEN, RED, RESET, WHITE, YELLOW};
use std::collections::HashMap;
use std::io::Write;
use std::time::Duration;

fn report_spinner_error(e: SpinnerRunError) {
    match e {
        SpinnerRunError::Interrupted => println!("{}  ⚠ Canceled (Ctrl+C).{}", YELLOW, RESET),
        SpinnerRunError::TimedOut => println!("{}  ✘ Timed out without a response.{}", RED, RESET),
        SpinnerRunError::Failed(msg) => println!("{}  ✘ Error: {}{}", RED, msg, RESET),
    }
}

// ---- Feature 7: exiftool ----

pub fn exif_check() {
    screen("EXIFTOOL - METADATA READER");
    if !net::has_cmd("exiftool") {
        println!("{}  ✘ exiftool not found!{}", RED, RESET);
        println!("{}  Install it with:{}", WHITE, RESET);
        println!("{}    sudo apt install libimage-exiftool-perl{}", CYAN, RESET);
        pause();
        return;
    }

    let path_raw = match crate::ui::prompt(&format!("{}  Enter file path: {}", GREEN, WHITE)) {
        Some(p) => p,
        None => return,
    };
    let path = path_raw.trim().trim_matches(['\'', '"']);
    println!("{}", RESET);

    let expanded = shellexpand_home(path);
    if expanded.is_empty() || !std::path::Path::new(&expanded).is_file() {
        println!("{}  ✘ File not found!{}", RED, RESET);
        pause();
        return;
    }
    let abs_path = std::fs::canonicalize(&expanded).map(|p| p.to_string_lossy().into_owned()).unwrap_or(expanded);

    let width = get_terminal_width();
    let sep = "─".repeat(width);
    println!("{}{}{}", CYAN, sep, RESET);

    match run_with_spinner(&["exiftool".to_string(), abs_path], "Reading metadata", Duration::from_secs(60)) {
        Err(e) => report_spinner_error(e),
        Ok(result) => {
            let lines: Vec<&str> = result.lines().filter(|l| l.contains(':')).collect();
            if lines.is_empty() {
                println!("{}  ⚠ No metadata found.{}", YELLOW, RESET);
            } else {
                println!("{}{}  ✔ {} metadata fields found:{}", GREEN, BOLD, lines.len(), RESET);
                println!();
                let mut has_gps = false;
                for line in &lines {
                    if let Some((key, val)) = line.split_once(':') {
                        let key = key.trim();
                        let val = val.trim();
                        let key_disp: String = key.chars().take(28).collect();
                        if key.contains("GPS") {
                            has_gps = true;
                            println!("{}  {:<28}: {}{}", YELLOW, key_disp, val, RESET);
                        } else {
                            println!("{}  {:<28}: {}{}{}", GREEN, key_disp, WHITE, val, RESET);
                        }
                    }
                }
                if has_gps {
                    println!();
                    println!("{}  ⚠ This file contains GPS location data.{}", YELLOW, RESET);
                }
            }
        }
    }
    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    pause();
}

fn shellexpand_home(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{}/{}", home, rest);
        }
    } else if path == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return home;
        }
    }
    path.to_string()
}

// ---- Feature 8: subfinder ----

pub fn subfinder_check() {
    screen("SUBFINDER - SUBDOMAIN FINDER");
    if !net::has_cmd("subfinder") {
        println!("{}  ✘ subfinder not found!{}", RED, RESET);
        println!("{}  Install it with:{}", WHITE, RESET);
        println!("{}    sudo apt install subfinder{}", CYAN, RESET);
        println!("{}  or:{}", WHITE, RESET);
        println!("{}    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest{}", CYAN, RESET);
        pause();
        return;
    }

    let domain = match prompt_domain("  Enter target domain (e.g. example.com): ") {
        Some(d) => d,
        None => return,
    };

    println!("{}  Scanning domain: {}{}{}", CYAN, WHITE, domain, RESET);
    println!();
    let width = get_terminal_width();
    let sep = "─".repeat(width);
    println!("{}{}{}", CYAN, sep, RESET);

    match run_with_spinner(&["subfinder".to_string(), "-d".to_string(), domain.clone(), "-silent".to_string()], "Finding subdomains", Duration::from_secs(300)) {
        Err(e) => report_spinner_error(e),
        Ok(result) => {
            let mut found: Vec<String> = result.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
            found.sort();
            found.dedup();
            if !found.is_empty() {
                let plural = if found.len() == 1 { "" } else { "s" };
                println!("{}{}  ✔ Found {} subdomain{} for [{}]:{}", GREEN, BOLD, found.len(), plural, domain, RESET);
                println!();
                for (i, s) in found.iter().enumerate() {
                    println!("{}  [{:02}] {}{}{}", GREEN, i + 1, WHITE, s, RESET);
                }
            } else {
                println!("{}  ⚠ No subdomains found for: {}{}", YELLOW, domain, RESET);
            }
        }
    }
    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    pause();
}

// ---- Feature 9: security headers + SSL ----

pub fn headers_ssl_check() {
    screen("SECURITY HEADERS + SSL CHECKER");
    let host = match prompt_domain("  Enter domain (e.g. example.com): ") {
        Some(h) => h,
        None => return,
    };

    let width = get_terminal_width();
    let sep = "─".repeat(width);

    println!("{}{}{}", CYAN, sep, RESET);
    println!("{}{}  SECURITY HEADERS{}", YELLOW, BOLD, RESET);
    println!();
    check_headers(&host);

    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    println!("{}{}  SSL CERTIFICATE{}", YELLOW, BOLD, RESET);
    println!();
    check_ssl(&host);

    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    pause();
}

fn check_headers(host: &str) {
    let url = format!("https://{}", host);
    let cmd = vec![
        "curl".to_string(), "-sL".to_string(), "-A".to_string(), "Mozilla/5.0 (X11; Linux x86_64) roez-tools".to_string(),
        "--max-time".to_string(), "10".to_string(), "-D".to_string(), "-".to_string(), "-o".to_string(), "/dev/null".to_string(), url,
    ];
    let raw = match run_with_spinner(&cmd, "Fetching headers", Duration::from_secs(30)) {
        Ok(r) => r,
        Err(e) => {
            report_spinner_error(e);
            return;
        }
    };

    let cleaned = raw.replace('\r', "");
    let blocks: Vec<&str> = cleaned.split("\n\n").filter(|b| !b.trim().is_empty()).collect();
    let last = match blocks.last() {
        Some(b) => *b,
        None => {
            println!("{}  ✘ Error: No response from server.{}", RED, RESET);
            return;
        }
    };

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in last.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }

    fn header_ok(key: &str, val: &str) -> bool {
        match key {
            "x-content-type-options" => val.to_lowercase().contains("nosniff"),
            "strict-transport-security" => {
                if let Some(pos) = val.to_lowercase().find("max-age=") {
                    let digits: String = val[pos + 8..].chars().take_while(|c| c.is_ascii_digit()).collect();
                    digits.parse::<u64>().map(|n| n > 0).unwrap_or(false)
                } else {
                    false
                }
            }
            "x-frame-options" => matches!(val.trim().to_uppercase().as_str(), "DENY" | "SAMEORIGIN"),
            _ => true,
        }
    }

    let checks: [(&str, &str); 6] = [
        ("Strict-Transport-Security", "strict-transport-security"),
        ("Content-Security-Policy  ", "content-security-policy"),
        ("X-Frame-Options          ", "x-frame-options"),
        ("X-Content-Type-Options   ", "x-content-type-options"),
        ("Referrer-Policy          ", "referrer-policy"),
        ("Permissions-Policy       ", "permissions-policy"),
    ];
    let mut score = 0u32;
    for (label, key) in checks {
        let val = headers.get(key);
        if val.is_none() && key == "x-frame-options" && headers.get("content-security-policy").map(|v| v.to_lowercase().contains("frame-ancestors")).unwrap_or(false) {
            println!("{}  ✔ {}: {}via CSP frame-ancestors{}", GREEN, label, WHITE, RESET);
            score += 1;
            continue;
        }
        let val = match val {
            Some(v) => v,
            None => {
                println!("{}  ✘ {}: {}missing{}", RED, label, YELLOW, RESET);
                continue;
            }
        };
        let disp: String = if val.chars().count() <= 40 { val.clone() } else { format!("{}...", val.chars().take(37).collect::<String>()) };
        if header_ok(key, val) {
            score += 1;
            println!("{}  ✔ {}: {}{}{}", GREEN, label, WHITE, disp, RESET);
        } else {
            println!("{}  ⚠ {}: {}{} (weak value){}", YELLOW, label, WHITE, disp, RESET);
        }
    }
    println!();
    let color = if score >= 5 { GREEN } else if score >= 3 { YELLOW } else { RED };
    println!("{}{}  Score: {}/{} security headers enabled{}", color, BOLD, score, checks.len(), RESET);
    if let Some(server) = headers.get("server") {
        println!("{}  Server: {}{}{}", GREEN, WHITE, server, RESET);
    }
}

fn extract_verify_error(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("verify error:") {
            let rest = rest.trim();
            if let Some(colon) = rest.find(':') {
                return Some(rest[colon + 1..].trim().to_string());
            }
            return Some(rest.to_string());
        }
    }
    None
}

fn extract_pem_block(text: &str) -> Option<String> {
    let marker_begin = "-----BEGIN CERTIFICATE-----";
    let marker_end = "-----END CERTIFICATE-----";
    let start = text.find(marker_begin)?;
    let end_rel = text[start..].find(marker_end)?;
    Some(text[start..start + end_rel + marker_end.len()].to_string())
}

fn extract_tls_version(text: &str) -> Option<String> {
    for token in ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3"] {
        if text.contains(token) {
            return Some(token.to_string());
        }
    }
    None
}

fn extract_rdn_field(line_value: &str, field: &str) -> Option<String> {
    let sep: char = if line_value.contains(',') { ',' } else { '/' };
    for part in line_value.split(sep) {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == field {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn openssl_x509_fields(pem: &str) -> Option<String> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("openssl")
        .args(["x509", "-noout", "-subject", "-issuer", "-dates", "-ext", "subjectAltName"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.as_mut()?.write_all(pem.as_bytes()).ok()?;
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn epoch_from_date_str(s: &str) -> Option<i64> {
    let out = proc::run_text(&["date".to_string(), "-u".to_string(), "-d".to_string(), s.to_string(), "+%s".to_string()], Duration::from_secs(5));
    out.trim().parse().ok()
}

fn check_ssl(host: &str) {
    if !net::has_cmd("openssl") {
        println!("{}  ✘ openssl not found!{}", RED, RESET);
        println!("{}    Install: sudo apt install openssl{}", CYAN, RESET);
        return;
    }
    let cmd = vec![
        "openssl".to_string(), "s_client".to_string(), "-connect".to_string(), format!("{}:443", host),
        "-servername".to_string(), host.to_string(), "-verify_return_error".to_string(),
    ];
    let res = proc::run_command(&cmd, Duration::from_secs(12), None, &mut proc::no_on_line);
    let combined = format!("{}\n{}", res.out, res.err);

    if res.timed_out {
        println!("{}  ✘ Timed out connecting for the TLS handshake.{}", RED, RESET);
        return;
    }
    if let Some(msg) = extract_verify_error(&combined) {
        if msg.to_lowercase().contains("expired") {
            println!("{}{}  ✘ Certificate has EXPIRED.{}", RED, BOLD, RESET);
        } else {
            println!("{}  ✘ Invalid certificate: {}{}", RED, msg, RESET);
        }
        return;
    }

    let pem = match extract_pem_block(&combined) {
        Some(p) => p,
        None => {
            println!("{}  ✘ Error: no certificate received from server.{}", RED, RESET);
            return;
        }
    };
    let x509_text = match openssl_x509_fields(&pem) {
        Some(t) => t,
        None => {
            println!("{}  ✘ Error: could not parse the certificate.{}", RED, RESET);
            return;
        }
    };

    let mut subject_cn = "-".to_string();
    let mut issuer_disp = "-".to_string();
    let mut not_before = "-".to_string();
    let mut not_after = "-".to_string();
    let mut san_count = 0usize;
    let mut in_san = false;

    for line in x509_text.lines() {
        if let Some(rest) = line.strip_prefix("subject=") {
            subject_cn = extract_rdn_field(rest, "CN").unwrap_or_else(|| "-".to_string());
        } else if let Some(rest) = line.strip_prefix("issuer=") {
            issuer_disp = extract_rdn_field(rest, "O").or_else(|| extract_rdn_field(rest, "CN")).unwrap_or_else(|| "-".to_string());
        } else if let Some(rest) = line.strip_prefix("notBefore=") {
            not_before = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("notAfter=") {
            not_after = rest.trim().to_string();
        } else if line.contains("Subject Alternative Name") {
            in_san = true;
        } else if in_san {
            san_count += line.matches("DNS:").count();
            in_san = false;
        }
    }

    let tls_version = extract_tls_version(&combined).unwrap_or_else(|| "unknown".to_string());

    println!("{}  {:<12}: {}{}{}", GREEN, "Common Name", WHITE, subject_cn, RESET);
    println!("{}  {:<12}: {}{}{}", GREEN, "Issuer", WHITE, issuer_disp, RESET);
    println!("{}  {:<12}: {}{}{}", GREEN, "Valid from", WHITE, not_before, RESET);
    println!("{}  {:<12}: {}{}{}", GREEN, "Valid until", WHITE, not_after, RESET);
    println!("{}  {:<12}: {}{}{}", GREEN, "TLS Version", WHITE, tls_version, RESET);
    println!("{}  {:<12}: {}{} domains{}", GREEN, "SAN", WHITE, san_count, RESET);
    println!();

    match epoch_from_date_str(&not_after) {
        Some(expire_ts) => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
            let days_left = (expire_ts - now) / 86400;
            if days_left < 30 {
                println!("{}{}  ⚠ Certificate expires in {} days{}", YELLOW, BOLD, days_left, RESET);
            } else {
                println!("{}{}  ✔ Certificate is valid, {} days left{}", GREEN, BOLD, days_left, RESET);
            }
        }
        None => println!("{}  ⚠ Could not compute days until expiry.{}", YELLOW, RESET),
    }
}

// ---- Feature 10: whois + dns ----

pub fn whois_dns_check() {
    screen("WHOIS + DNS LOOKUP");
    let domain = match prompt_domain("  Enter domain (e.g. example.com): ") {
        Some(d) => d,
        None => return,
    };

    let width = get_terminal_width();
    let sep = "─".repeat(width);

    println!("{}{}{}", CYAN, sep, RESET);
    println!("{}{}  WHOIS{}", YELLOW, BOLD, RESET);
    println!();
    if !net::has_cmd("whois") {
        println!("{}  ✘ whois not found!{}", RED, RESET);
        println!("{}    Install: sudo apt install whois{}", CYAN, RESET);
    } else {
        match run_with_spinner(&["whois".to_string(), domain.clone()], "Fetching whois data", Duration::from_secs(30)) {
            Err(e) => report_spinner_error(e),
            Ok(result) => print_whois_fields(&result),
        }
    }

    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    println!("{}{}  DNS RECORDS{}", YELLOW, BOLD, RESET);
    println!();
    if !net::has_cmd("dig") {
        println!("{}  ✘ dig not found!{}", RED, RESET);
        println!("{}    Install: sudo apt install dnsutils{}", CYAN, RESET);
    } else {
        for rtype in ["A", "AAAA", "MX", "NS", "TXT"] {
            let out = proc::run_text(&["dig".to_string(), "+time=3".to_string(), "+tries=1".to_string(), "+short".to_string(), rtype.to_string(), domain.clone()], Duration::from_secs(8));
            let records: Vec<&str> = out.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
            if !records.is_empty() {
                println!("{}{}  {}{}", GREEN, BOLD, rtype, RESET);
                for r in records {
                    let shown: String = if r.chars().count() <= width.saturating_sub(8) {
                        r.to_string()
                    } else {
                        format!("{}...", r.chars().take(width.saturating_sub(11)).collect::<String>())
                    };
                    println!("{}    {}{}", WHITE, shown, RESET);
                }
            } else {
                println!("{}  {}: no records{}", YELLOW, rtype, RESET);
            }
            println!();
        }
    }
    println!("{}{}{}", CYAN, sep, RESET);
    pause();
}

fn print_whois_fields(result: &str) {
    let wanted: [(&str, &str); 10] = [
        ("domain name", "Domain"),
        ("registrar:", "Registrar"),
        ("creation date", "Created"),
        ("updated date", "Updated"),
        ("registry expiry date", "Expires"),
        ("expiry date", "Expires"),
        ("registrant organization", "Organization"),
        ("registrant country", "Country"),
        ("domain status", "Status"),
        ("name server", "Nameserver"),
    ];
    let label_cap = |label: &str| -> u32 {
        match label {
            "Nameserver" => 8,
            "Status" => 6,
            _ => 1,
        }
    };
    let mut counts: HashMap<&str, u32> = HashMap::new();
    let mut shown: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut total = 0u32;

    for line in result.lines() {
        let low = line.trim().to_lowercase();
        for (key, label) in wanted {
            if low.starts_with(key) && line.contains(':') {
                let val = line.splitn(2, ':').nth(1).unwrap_or("").trim().to_string();
                let tag = (label.to_string(), val.clone());
                let cap = label_cap(label);
                let count = counts.entry(label).or_insert(0);
                if !val.is_empty() && !shown.contains(&tag) && *count < cap {
                    shown.insert(tag);
                    *count += 1;
                    total += 1;
                    println!("{}  {:<12}: {}{}{}", GREEN, label, WHITE, val, RESET);
                }
                break;
            }
        }
    }
    if total == 0 {
        println!("{}  ⚠ Whois data not found or hidden.{}", YELLOW, RESET);
    }
}
