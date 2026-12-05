//! Features 11-12: SQL Injection Scanner (sqlmap), XSS Scanner (XSStrike).
//!
//! No regex crate is available offline, so every pattern from the Python
//! classifiers is hand-converted to explicit, panic-safe (char-vector based,
//! never byte-slicing) string matching below. This is the highest-risk
//! fidelity area in the whole port - flagged clearly in the final summary.

use crate::net;
use crate::proc;
use crate::text;
use crate::ui::{get_terminal_width, pause, prompt_authorized_target_url, screen, BOLD, CYAN, GREEN, RED, RESET, WHITE, YELLOW};
use std::time::Duration;

const SQLMAP_TIMEOUT: Duration = Duration::from_secs(600);
const XSSTRIKE_TIMEOUT: Duration = Duration::from_secs(300);

// ---- shared pattern-matching helpers (regex-free) ----

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn ci_contains(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

fn ci_contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| ci_contains(haystack, n))
}

/// Equivalent of a regex like `"first.*(?:second_a|second_b)"` WITHOUT
/// DOTALL: Python's `.` never crosses a newline, so this checks line by
/// line, requiring `second` to appear anywhere after `first` on the SAME line.
fn line_restricted_then(text: &str, first: &str, seconds: &[&str]) -> bool {
    for line in text.lines() {
        let low = line.to_lowercase();
        if let Some(pos) = low.find(&first.to_lowercase()) {
            let rest = &low[pos..];
            if seconds.iter().any(|s| rest.contains(&s.to_lowercase())) {
                return true;
            }
        }
    }
    false
}

/// Case-insensitive whole-word search within a char slice starting at `from`;
/// returns the (start, end) char-index range of the first match, if any.
/// Works on `Vec<char>`, never byte-indexes a `&str` - panic-safe by
/// construction regardless of what the scanned tool output contains.
fn find_whole_word_chars(chars: &[char], word: &str, from: usize) -> Option<(usize, usize)> {
    let word_chars: Vec<char> = word.to_lowercase().chars().collect();
    let wl = word_chars.len();
    if wl == 0 || from >= chars.len() {
        return None;
    }
    let mut i = from;
    while i + wl <= chars.len() {
        if chars[i..i + wl].iter().zip(word_chars.iter()).all(|(a, b)| a.to_ascii_lowercase() == *b) {
            let before_ok = i == 0 || !is_word_char(chars[i - 1]);
            let after_ok = i + wl >= chars.len() || !is_word_char(chars[i + wl]);
            if before_ok && after_ok {
                return Some((i, i + wl));
            }
        }
        i += 1;
    }
    None
}

fn line_has_vulnerable_word(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    find_whole_word_chars(&chars, "vulnerable", 0).is_some()
}

fn line_starts_with_vector_for(line_trimmed: &str) -> bool {
    let low = line_trimmed.to_lowercase();
    if !low.starts_with("vector for") {
        return false;
    }
    low.chars().nth("vector for".chars().count()).map(|c| !is_word_char(c)).unwrap_or(true)
}

/// Equivalent of `\b(no|not|n't|zero|0)\b[^.\n]{0,20}\bvulnerable\b` checked
/// against one already-trimmed line (no embedded newlines, so the `\n`
/// exclusion in the original is moot here).
fn line_has_negated_vulnerable(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    for neg in ["no", "not", "n't", "n\u{2019}t", "zero", "0"] {
        let mut from = 0;
        while let Some((_, end)) = find_whole_word_chars(&chars, neg, from) {
            let window_end = (end + 20).min(chars.len());
            let mut stop = window_end;
            for (j, &c) in chars.iter().enumerate().take(window_end).skip(end) {
                if c == '.' {
                    stop = j;
                    break;
                }
            }
            if end < stop && find_whole_word_chars(&chars[end..stop], "vulnerable", 0).is_some() {
                return true;
            }
            from = end + 1;
        }
    }
    false
}

fn extract_parameter_name(line_trimmed: &str) -> Option<String> {
    let rest = line_trimmed.strip_prefix("Parameter:")?;
    let rest = rest.trim_start();
    let paren_pos = rest.find('(')?;
    let name = rest[..paren_pos].trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn report_scan_outcome(res: &proc::RunResult, status: &str, reason: &str, items: &[String], label_singular: &str, timeout: Duration, tail_n: usize) {
    if status == "vulnerable" {
        let plural = if items.len() == 1 { "" } else { "s" };
        if label_singular == "parameter" {
            println!("{}{}  ✘ {} vulnerable parameter{} found:{}", RED, BOLD, items.len(), plural, RESET);
        } else {
            println!("{}{}  ✘ {} finding(s):{}", RED, BOLD, items.len(), RESET);
        }
        println!();
        for (i, p) in items.iter().enumerate() {
            println!("{}  [{:02}] {}{}{}", RED, i + 1, WHITE, p, RESET);
        }
    } else if status == "not_vulnerable" {
        if label_singular == "parameter" {
            println!("{}  ✔ No injectable parameters found (reported by sqlmap).{}", GREEN, RESET);
        } else {
            println!("{}  ✔ No XSS findings reported by XSStrike.{}", GREEN, RESET);
        }
    } else {
        if res.timed_out {
            println!("{}  ✘ Timed out after {} - result is inconclusive.{}", RED, text::fmt_duration(timeout.as_secs()), RESET);
        } else {
            println!("{}  ⚠ Inconclusive: {}.{}", YELLOW, reason, RESET);
        }
        let src = if !res.err.trim().is_empty() { &res.err } else { &res.out };
        let tail = text::tail_lines(src, tail_n);
        if !tail.is_empty() {
            println!();
            for line in tail {
                println!("{}    {}{}", WHITE, line, RESET);
            }
        }
    }
    if res.timed_out && !res.interrupted && status != "inconclusive" {
        println!();
        println!("{}  ⚠ Scan stopped after {} - partial result.{}", YELLOW, text::fmt_duration(timeout.as_secs()), RESET);
    }
}

// ---- Feature 11: sqlmap ----

struct SqlmapResult {
    status: &'static str, // "vulnerable" | "not_vulnerable" | "inconclusive"
    parameters: Vec<String>,
    reason: String,
}

fn parse_sqlmap_output(text_in: &str) -> SqlmapResult {
    let clean = text::strip_ansi(text_in);
    if clean.trim().is_empty() {
        return SqlmapResult { status: "inconclusive", parameters: vec![], reason: "sqlmap produced no output".to_string() };
    }

    let mut vulnerable: Vec<String> = Vec::new();
    for line in clean.lines() {
        if let Some(name) = extract_parameter_name(line.trim()) {
            if !vulnerable.contains(&name) {
                vulnerable.push(name);
            }
        }
    }
    if !vulnerable.is_empty() {
        return SqlmapResult { status: "vulnerable", parameters: vulnerable, reason: String::new() };
    }

    if ci_contains(&clean, "unable to connect to the target url") {
        return SqlmapResult { status: "inconclusive", parameters: vec![], reason: "could not connect to the target URL".to_string() };
    }
    if ci_contains(&clean, "[CRITICAL]") {
        return SqlmapResult { status: "inconclusive", parameters: vec![], reason: "sqlmap reported a critical error".to_string() };
    }
    if ci_contains(&clean, "WAF/IPS") {
        return SqlmapResult { status: "inconclusive", parameters: vec![], reason: "a WAF/IPS was detected and may have blocked testing".to_string() };
    }
    if line_restricted_then(&clean, "all testable parameters", &["skip", "excluded"]) {
        return SqlmapResult { status: "inconclusive", parameters: vec![], reason: "sqlmap skipped the parameters".to_string() };
    }
    if ci_contains_any(&clean, &["no parameter(s) found", "no parameter(s) to test"]) {
        return SqlmapResult { status: "inconclusive", parameters: vec![], reason: "sqlmap found no testable parameter in the URL".to_string() };
    }
    if ci_contains_any(&clean, &["connection timed out", "connection refused", "connection reset"]) {
        return SqlmapResult { status: "inconclusive", parameters: vec![], reason: "a connection error occurred during the scan".to_string() };
    }

    if ci_contains(&clean, "does not seem to be injectable")
        || ci_contains(&clean, "all tested parameters do not appear to be injectable")
        || line_restricted_then(&clean, "parameter", &["is not injectable", "appears not injectable"])
    {
        return SqlmapResult { status: "not_vulnerable", parameters: vec![], reason: String::new() };
    }

    SqlmapResult { status: "inconclusive", parameters: vec![], reason: "sqlmap's verdict could not be determined from its output".to_string() }
}

pub fn sqlmap_check() {
    screen("SQLMAP - SQL INJECTION SCANNER");
    if !net::has_cmd("sqlmap") {
        println!("{}  ✘ sqlmap not found!{}", RED, RESET);
        println!("{}  Install it with:{}", WHITE, RESET);
        println!("{}    sudo apt install sqlmap{}", CYAN, RESET);
        println!("{}    or: git clone https://github.com/sqlmapproject/sqlmap.git{}", CYAN, RESET);
        pause();
        return;
    }

    let url = match prompt_authorized_target_url("  Enter target URL with a parameter (e.g. http://example.com/page.php?id=1): ") {
        Some(u) => u,
        None => return,
    };

    let width = get_terminal_width();
    let sep = "─".repeat(width);
    println!("{}  Scanning: {}{}{}", CYAN, WHITE, url, RESET);
    println!();
    println!("{}{}{}", CYAN, sep, RESET);

    let mut on_line = |line: &str| {
        if !line.trim().is_empty() {
            println!("  {}{}", line, RESET);
        }
    };

    let cmd = vec!["sqlmap".to_string(), "-u".to_string(), url, "--batch".to_string(), "--random-agent".to_string(), "--level=5".to_string(), "--risk=1".to_string()];
    let res = proc::run_command_pty(&cmd, SQLMAP_TIMEOUT, &mut on_line);

    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    if res.interrupted {
        println!("{}  ⚠ Scan canceled (Ctrl+C) - result is incomplete.{}", YELLOW, RESET);
    } else {
        let result = parse_sqlmap_output(&res.out);
        report_scan_outcome(&res, result.status, &result.reason, &result.parameters, "parameter", SQLMAP_TIMEOUT, 5);
    }
    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    pause();
}

// ---- Feature 12: XSStrike ----

struct XsResult {
    status: &'static str,
    findings: Vec<String>,
    reason: String,
}

fn parse_xsstrike_output(text_in: &str) -> XsResult {
    let clean = text::strip_ansi(text_in);
    if clean.trim().is_empty() {
        return XsResult { status: "inconclusive", findings: vec![], reason: "XSStrike produced no output".to_string() };
    }

    let mut findings: Vec<String> = Vec::new();
    for raw in clean.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line_starts_with_vector_for(line) {
            if !findings.iter().any(|f| f == line) {
                findings.push(line.to_string());
            }
        } else if line_has_vulnerable_word(line) && !line_has_negated_vulnerable(line) && !findings.iter().any(|f| f == line) {
            findings.push(line.to_string());
        }
    }
    if !findings.is_empty() {
        return XsResult { status: "vulnerable", findings, reason: String::new() };
    }

    if ci_contains(&clean, "traceback (most recent call last)")
        || ci_contains_any(&clean, &["connectionerror", "max retries exceeded"])
        || ci_contains_any(&clean, &["connection refused", "connection timed out", "connection reset"])
        || ci_contains_any(&clean, &["no parameter to test", "no parameters to test"])
        || ci_contains(&clean, "waf detected")
        || ci_contains_any(&clean, &["unable to connect", "unable to fetch"])
    {
        return XsResult { status: "inconclusive", findings: vec![], reason: "XSStrike reported a connection/environment problem".to_string() };
    }

    if ci_contains_any(&clean, &["no reflection found", "no reflections found"])
        || ci_contains(&clean.to_lowercase(), "0 reflections")
        || ci_contains_any(&clean, &["no vulnerability found", "no vulnerabilities found"])
    {
        return XsResult { status: "not_vulnerable", findings: vec![], reason: String::new() };
    }

    XsResult { status: "inconclusive", findings: vec![], reason: "XSStrike's verdict could not be determined from its output".to_string() }
}

pub fn xsstrike_check() {
    screen("XSSTRIKE - XSS SCANNER");
    if !net::has_cmd("xsstrike") {
        println!("{}  ✘ xsstrike not found!{}", RED, RESET);
        println!("{}  Install it with:{}", WHITE, RESET);
        println!("{}    git clone https://github.com/s0md3v/XSStrike.git{}", CYAN, RESET);
        println!("{}    cd XSStrike && pip install -r requirements.txt --break-system-packages{}", CYAN, RESET);
        println!("{}    sudo ln -s \"$(pwd)/xsstrike.py\" /usr/local/bin/xsstrike{}", CYAN, RESET);
        println!("{}    sudo chmod +x /usr/local/bin/xsstrike{}", CYAN, RESET);
        pause();
        return;
    }

    let url = match prompt_authorized_target_url("  Enter target URL with a parameter (e.g. http://example.com/search?q=test): ") {
        Some(u) => u,
        None => return,
    };

    let width = get_terminal_width();
    let sep = "─".repeat(width);
    println!("{}  Scanning: {}{}{}", CYAN, WHITE, url, RESET);
    println!();
    println!("{}{}{}", CYAN, sep, RESET);

    let mut on_line = |line: &str| {
        if !line.trim().is_empty() {
            println!("  {}{}", line, RESET);
        }
    };

    let cmd = vec!["xsstrike".to_string(), "-u".to_string(), url, "--skip".to_string()];
    let res = proc::run_command_pty(&cmd, XSSTRIKE_TIMEOUT, &mut on_line);

    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    if res.interrupted {
        println!("{}  ⚠ Scan canceled (Ctrl+C) - result is incomplete.{}", YELLOW, RESET);
    } else {
        let result = parse_xsstrike_output(&res.out);
        report_scan_outcome(&res, result.status, &result.reason, &result.findings, "finding", XSSTRIKE_TIMEOUT, 4);
    }
    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    pause();
}
