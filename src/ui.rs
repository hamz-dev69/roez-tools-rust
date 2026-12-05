//! UI section: colors, logo, menu box, screen/pause/confirm helpers.

use crate::ffi;
use crate::net;
use crate::text::{self, center, ljust};
use crate::urlsplit;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Set when stdin hits true EOF (zero bytes read, nothing typed) at any
/// prompt. Mirrors Python's `EOFError` propagating all the way out of a
/// feature and being caught by `main()`'s loop as "exit the whole program" -
/// distinct from Ctrl+C, which only cancels that one feature. Every prompt
/// call site already returns early (back to the menu) on `None` from
/// `prompt()`; `main()` additionally checks this flag after each feature
/// call to decide whether to exit entirely instead of redrawing the menu.
static STDIN_EOF: AtomicBool = AtomicBool::new(false);

pub fn stdin_eof_requested() -> bool {
    STDIN_EOF.load(Ordering::SeqCst)
}

pub const RED: &str = "\x1b[1;31m";
pub const GREEN: &str = "\x1b[1;32m";
pub const YELLOW: &str = "\x1b[1;33m";
pub const CYAN: &str = "\x1b[1;36m";
pub const WHITE: &str = "\x1b[1;37m";
pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";

const LOGO: [&str; 7] = [
    r"██████╗  ██████╗ ███████╗███████╗  ████████╗ ██████╗  ██████╗ ██╗     ███████╗",
    r"██╔══██╗██╔═══██╗██╔════╝╚══███╔╝  ╚══██╔══╝██╔═══██╗██╔═══██╗██║     ██╔════╝",
    r"██████╔╝██║   ██║█████╗    ███╔╝      ██║   ██║   ██║██║   ██║██║     ███████╗",
    r"██╔══██╗██║   ██║██╔══╝   ███╔╝       ██║   ██║   ██║██║   ██║██║     ╚════██║",
    r"██║  ██║╚██████╔╝███████╗███████╗     ██║   ╚██████╔╝╚██████╔╝███████╗███████║",
    r"╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚══════╝     ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝╚══════╝",
    "",
];

/// Blue (21) -> cyan (51), 6-step xterm-256 gradient.
const GRADIENT: [u8; 6] = [21, 27, 33, 39, 45, 51];

pub fn clear() {
    print!("\x1b[H\x1b[2J\x1b[3J");
    let _ = io::stdout().flush();
}

pub fn get_terminal_width() -> usize {
    ffi::terminal_width().map(|w| w as usize).unwrap_or(100)
}

pub fn print_header() {
    let width = get_terminal_width();
    for (i, line) in LOGO.iter().enumerate() {
        let c = GRADIENT[i.min(GRADIENT.len() - 1)];
        println!("\x1b[1;38;5;{}m{}{}", c, center(line, width), RESET);
    }
    let tagline = "OSINT  •  NETWORK  •  SYSTEM";
    println!("{}{}{}", CYAN, center(tagline, width), RESET);
    println!();
}

pub fn print_menu() {
    let items: [(&str, &str); 13] = [
        ("1 ", "Check Your IP"),
        ("2 ", "Search Locate with IP"),
        ("3 ", "Check System"),
        ("4 ", "Search Email"),
        ("5 ", "Search Username"),
        ("6 ", "Phone Number OSINT"),
        ("7 ", "ExifTool Metadata"),
        ("8 ", "Subdomain Finder"),
        ("9 ", "Security Headers + SSL"),
        ("10", "Whois + DNS Lookup"),
        ("11", "SQL Injection (sqlmap)"),
        ("12", "XSS Scanner (XSStrike)"),
        ("0 ", "Exit"),
    ];
    let inner = 40usize;
    let pad_n = (get_terminal_width() as isize - inner as isize - 2).max(0) / 2;
    let pad = " ".repeat(pad_n.max(0) as usize);

    println!("{pad}{CYAN}╔{}╗{RESET}", "═".repeat(inner));
    println!("{pad}{CYAN}║{GREEN}{BOLD}{}{CYAN}║{RESET}", center("MENU", inner));
    println!("{pad}{CYAN}╠{}╣{RESET}", "═".repeat(inner));
    for (k, name) in items {
        let color = if k.trim() == "0" { RED } else { WHITE };
        let row = ljust(&format!("  [{:>2}]  {}", k, name), inner);
        println!("{pad}{CYAN}║{color}{row}{CYAN}║{RESET}");
    }
    println!("{pad}{CYAN}╚{}╝{RESET}", "═".repeat(inner));
    println!("{pad}{GREEN}{BOLD}{}{RESET}", center("Made by github@hamz-dev69", inner + 2));
    println!();
}

/// Read a line from stdin, byte by byte via the EINTR-aware raw reader -
/// NOT std's buffered stdin, which silently auto-retries on EINTR and would
/// make Ctrl+C invisible at a plain prompt (it would only work during a
/// subprocess scan, not while typing an email/domain/etc.). Reading one byte
/// at a time is irrelevant for human-typed input and sidesteps any risk of
/// over-reading past the newline (which would require stateful leftover-byte
/// buffering to handle correctly for piped/non-tty stdin).
///
/// Returns `None` on EOF (empty input) or Ctrl+C (prints "Canceled." first,
/// matching every prompt's original per-feature KeyboardInterrupt handling).
fn read_line() -> Option<String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match ffi::read_interruptible(0, &mut byte) {
            Ok(Some(0)) => {
                if buf.is_empty() {
                    STDIN_EOF.store(true, Ordering::SeqCst);
                    return None;
                }
                return Some(finish_line(buf));
            }
            Ok(Some(_)) => {
                if byte[0] == b'\n' {
                    return Some(finish_line(buf));
                }
                buf.push(byte[0]);
            }
            Ok(None) => {
                ffi::clear_interrupted();
                println!();
                println!("{}  ⚠ Canceled.{}", YELLOW, RESET);
                std::thread::sleep(Duration::from_millis(800));
                return None;
            }
            Err(_) => return None,
        }
    }
}

fn finish_line(mut buf: Vec<u8>) -> String {
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Print a prompt with no trailing newline, then read a line. `None` means
/// the caller should abandon this input (EOF or Ctrl+C) - every call site in
/// this project already treats that as "cancel this feature, back to menu".
pub fn prompt(text: &str) -> Option<String> {
    print!("{}", text);
    let _ = io::stdout().flush();
    read_line()
}

pub fn pause() {
    println!();
    let _ = prompt(&format!("{}  Press Enter to return to the menu...{}", CYAN, RESET));
}

pub fn screen(title: &str) {
    clear();
    print_header();
    let width = get_terminal_width();
    println!("{}{}{}{}", YELLOW, BOLD, center(&format!("  {}", title), width), RESET);
    println!();
}

/// Ask a yes/no question. Without an interactive terminal, returns `default`.
pub fn confirm(prompt_text: &str, default: bool) -> bool {
    if !ffi::stdin_is_tty() {
        return default;
    }
    let ans = prompt(&format!("{}{}{}", CYAN, prompt_text, WHITE))
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    print!("{}", RESET);
    let _ = io::stdout().flush();
    if ans.is_empty() {
        return default;
    }
    ans == "y" || ans == "yes"
}

/// Prompt for a domain, normalize + validate it. On invalid input, prints
/// the error and pauses, returning `None` so the caller can just `return`.
pub fn prompt_domain(prompt_text: &str) -> Option<String> {
    let raw = prompt(&format!("{}{}{}", GREEN, prompt_text, WHITE)).unwrap_or_default();
    let domain = text::clean_domain(&raw);
    println!("{}", RESET);
    if !text::valid_domain(&domain) {
        println!("{}  ✘ Invalid domain!{}", RED, RESET);
        pause();
        return None;
    }
    Some(domain)
}

/// Prompt for a target URL for an active scan (sqlmap/XSStrike-style tool):
/// validates the URL, then requires outbound internet UNLESS the target is
/// local (so local lab environments are never blocked).
pub fn prompt_authorized_target_url(prompt_text: &str) -> Option<String> {
    let url = prompt(&format!("{}{}{}", GREEN, prompt_text, WHITE))
        .unwrap_or_default()
        .trim()
        .to_string();
    println!("{}", RESET);
    if !text::valid_url(&url) {
        println!("{}  ✘ Invalid URL (must be http:// or https://, with a valid host).{}", RED, RESET);
        pause();
        return None;
    }
    let host = urlsplit::urlsplit(&url).and_then(|p| p.hostname).unwrap_or_default();
    if !text::is_local_target(&host) && !net::check_internet(Duration::from_secs(2)) {
        println!("{}  ✘ No internet connection.{}", RED, RESET);
        pause();
        return None;
    }
    Some(url)
}
