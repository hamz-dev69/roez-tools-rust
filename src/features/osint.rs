//! Features 4-6: Email (holehe), Username (sherlock), Phone Number OSINT.
//!
//! Phone OSINT adaptation: the original imports Python's `phonenumbers`
//! library in-process. Rust has no equivalent offline, so this shells out to
//! the same managed venv with a small probe script (PHONE_PROBE below) that
//! prints the same 8 fields in the same order - same data source, same
//! output, just invoked as a subprocess instead of an in-process import.

use crate::deps;
use crate::proc::{self, Spinner};
use crate::text;
use crate::ui::{get_terminal_width, pause, screen, BOLD, CYAN, GREEN, RED, RESET, WHITE, YELLOW};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const HOLEHE_TIMEOUT: Duration = Duration::from_secs(300);
const SHERLOCK_REQ_TIMEOUT: u64 = 15;
const SHERLOCK_TOTAL_TIMEOUT: Duration = Duration::from_secs(900);

const HOLEHE_BOOT: &str = "import holehe.core as c\nif hasattr(c, 'check_update'):\n    c.check_update = lambda *a, **k: None\nc.main()\n";

fn is_valid_email(s: &str) -> bool {
    if s.is_empty() || s.starts_with('-') {
        return false;
    }
    let at = match s.find('@') {
        Some(i) => i,
        None => return false,
    };
    let (local, domain) = (&s[..at], &s[at + 1..]);
    if local.is_empty() || !local.chars().all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c)) {
        return false;
    }
    if domain.is_empty() {
        return false;
    }
    let last_dot = match domain.rfind('.') {
        Some(i) => i,
        None => return false,
    };
    let (dom_rest, tld) = (&domain[..last_dot], &domain[last_dot + 1..]);
    if dom_rest.is_empty() || !dom_rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return false;
    }
    tld.chars().count() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
}

fn is_valid_username(s: &str) -> bool {
    let n = s.chars().count();
    n >= 1 && n <= 64 && !s.starts_with('-') && !s.chars().any(|c| c.is_whitespace())
}

/// `None` means Ctrl+C or EOF - caller should `return` immediately (matches
/// every other prompt call site in this project; see ui::read_line's doc
/// comment for why EOF vs Ctrl+C are handled differently at the main-loop level).
fn read_prompt(label: &str) -> Option<String> {
    crate::ui::prompt(label)
}

struct HoleheParsed {
    found: Vec<String>,
}

/// Parse holehe's stdout. The legend line ("[+] Email used, [-] Email not
/// used, ...") also starts with [+], so it must be dropped (it matches
/// "[+] Email used" exactly) or it would count as a fake platform. Returns
/// None if there is no sign holehe ran normally.
fn parse_holehe_output(text_in: &str) -> Option<HoleheParsed> {
    let mut found: Vec<String> = Vec::new();
    let mut notused = 0u32;
    let mut limited = 0u32;
    let mut marker = false;
    let cleaned = text::strip_ansi(text_in);
    for raw in cleaned.split(['\r', '\n']) {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("[+] Email used") {
            marker = true;
            continue;
        }
        if let Some(rest) = line.strip_suffix("websites checked") {
            if rest.trim().chars().all(|c| c.is_ascii_digit()) && !rest.trim().is_empty() {
                marker = true;
                continue;
            }
        }
        if let Some(item) = line.strip_prefix("[+]") {
            let item = item.trim();
            if !item.is_empty() && !found.iter().any(|f| f == item) {
                found.push(item.to_string());
            }
        } else if line.starts_with("[-]") {
            notused += 1;
        } else if line.starts_with("[x]") {
            limited += 1;
        }
    }
    if !(marker || !found.is_empty() || notused > 0 || limited > 0) {
        return None;
    }
    Some(HoleheParsed { found })
}

pub fn holehe_check() {
    screen("HOLEHE - EMAIL OSINT");
    if !deps::ensure_dep("holehe") {
        pause();
        return;
    }
    let py = match deps::dep_status("holehe", true).1 {
        Some(p) => p,
        None => {
            pause();
            return;
        }
    };

    let email = match read_prompt(&format!("{}  Enter target email: {}", GREEN, WHITE)) {
        Some(e) => e,
        None => return,
    };
    println!("{}", RESET);
    if !is_valid_email(&email) {
        println!("{}  ✘ Invalid email address!{}", RED, RESET);
        pause();
        return;
    }
    if !crate::net::check_internet(Duration::from_secs(2)) {
        println!("{}  ✘ No internet connection.{}", RED, RESET);
        pause();
        return;
    }

    let width = get_terminal_width();
    let sep = "─".repeat(width);
    println!("{}  Scanning email: {}{}{}", CYAN, WHITE, email, RESET);
    println!();
    println!("{}{}{}", CYAN, sep, RESET);

    let cmd = vec![py, "-c".to_string(), HOLEHE_BOOT.to_string(), "--no-color".to_string(), "--no-clear".to_string(), "--".to_string(), email.clone()];
    let spinner = Spinner::start(|| "Scanning email".to_string());
    let res = proc::run_command(&cmd, HOLEHE_TIMEOUT, None, &mut proc::no_on_line);
    spinner.finish();

    let parsed = parse_holehe_output(&res.out);
    if res.interrupted {
        println!("{}  ⚠ Scan canceled (Ctrl+C).{}", YELLOW, RESET);
    } else if parsed.is_none() {
        if res.timed_out {
            println!("{}  ✘ Timed out after {} without results.{}", RED, text::fmt_duration(HOLEHE_TIMEOUT.as_secs()), RESET);
        } else {
            println!("{}  ✘ holehe failed to run:{}", RED, RESET);
            let src = if !res.err.trim().is_empty() { &res.err } else { &res.out };
            for line in text::tail_lines(src, 4) {
                println!("{}    {}{}", WHITE, line, RESET);
            }
        }
    } else {
        let found = parsed.unwrap().found;
        if !found.is_empty() {
            let plural = if found.len() == 1 { "" } else { "s" };
            println!("{}{}  ✔ Email [{}] is registered on {} platform{}:{}", GREEN, BOLD, email, found.len(), plural, RESET);
            println!();
            for (i, p) in found.iter().enumerate() {
                println!("{}  [{:02}] {}{}{}", GREEN, i + 1, WHITE, p, RESET);
            }
        } else {
            println!("{}  ⚠ No platforms found for: {}{}", YELLOW, email, RESET);
        }
    }
    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    pause();
}

// ---- Feature 5: username (sherlock) ----

fn parse_sherlock_line(line: &str) -> Option<(String, String)> {
    let cleaned = text::strip_ansi(line);
    let line = cleaned.trim();
    if !line.starts_with("[+]") {
        return None;
    }
    let marker_pos = line.rfind(": http://").or_else(|| line.rfind(": https://"));
    if let Some(pos) = marker_pos {
        let name = line[3..pos].trim().to_string();
        let url = line[pos + 2..].trim().to_string();
        return Some((name, url));
    }
    let rest = line[3..].trim();
    if rest.is_empty() {
        None
    } else {
        Some((rest.to_string(), String::new()))
    }
}

fn mkdtemp(prefix: &str) -> std::io::Result<std::path::PathBuf> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let path = std::env::temp_dir().join(format!("{}{}-{}", prefix, std::process::id(), nanos));
    std::fs::create_dir_all(&path)?;
    Ok(path)
}

pub fn sherlock_check() {
    screen("SHERLOCK - USERNAME OSINT");
    if !deps::ensure_dep("sherlock") {
        pause();
        return;
    }
    let py = match deps::dep_status("sherlock", true).1 {
        Some(p) => p,
        None => {
            pause();
            return;
        }
    };

    let username = match read_prompt(&format!("{}  Enter target username: {}", GREEN, WHITE)) {
        Some(u) => u,
        None => return,
    };
    let username = username.trim_start_matches('@').to_string();
    println!("{}", RESET);
    if username.is_empty() {
        println!("{}  ✘ Username cannot be empty!{}", RED, RESET);
        pause();
        return;
    }
    if !is_valid_username(&username) {
        println!("{}  ✘ Invalid username (no spaces, max 64 characters, cannot start with '-').{}", RED, RESET);
        pause();
        return;
    }
    if !crate::net::check_internet(Duration::from_secs(2)) {
        println!("{}  ✘ No internet connection.{}", RED, RESET);
        pause();
        return;
    }

    let width = get_terminal_width();
    let sep = "─".repeat(width);
    println!("{}  Scanning username: {}{}{}", CYAN, WHITE, username, RESET);
    println!();
    println!("{}{}{}", CYAN, sep, RESET);

    let found: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen: Arc<Mutex<std::collections::HashSet<String>>> = Arc::new(Mutex::new(std::collections::HashSet::new()));

    let workdir = match mkdtemp("roez-sherlock-") {
        Ok(p) => p,
        Err(_) => {
            println!("{}  ✘ Could not create a temporary working directory.{}", RED, RESET);
            pause();
            return;
        }
    };

    let cmd = vec![
        py,
        "-m".to_string(),
        "sherlock_project".to_string(),
        "--no-color".to_string(),
        "--timeout".to_string(),
        SHERLOCK_REQ_TIMEOUT.to_string(),
        "--".to_string(),
        username.clone(),
    ];

    let found_for_label = Arc::clone(&found);
    let spinner = Spinner::start(move || format!("Scanning username ({} found)", found_for_label.lock().unwrap().len()));

    let found_for_cb = Arc::clone(&found);
    let seen_for_cb = Arc::clone(&seen);
    let mut on_line = move |line: &str| {
        if let Some((name, url)) = parse_sherlock_line(line) {
            let key = format!("{}{}", url, name);
            let mut seen_g = seen_for_cb.lock().unwrap();
            if seen_g.insert(key) {
                found_for_cb.lock().unwrap().push((name, url));
            }
        }
    };

    let res = proc::run_command(&cmd, SHERLOCK_TOTAL_TIMEOUT, Some(workdir.to_string_lossy().as_ref()), &mut on_line);
    spinner.finish();
    let _ = std::fs::remove_dir_all(&workdir);

    let found = found.lock().unwrap().clone();
    let started = text::strip_ansi(&res.out).lines().any(|l| l.trim().starts_with("[*]"));

    if found.is_empty() && !started && !res.interrupted {
        if res.timed_out {
            println!("{}  ✘ Timed out after {} without results.{}", RED, text::fmt_duration(SHERLOCK_TOTAL_TIMEOUT.as_secs()), RESET);
        } else {
            println!("{}  ✘ sherlock failed to run:{}", RED, RESET);
            let src = if !res.err.trim().is_empty() { &res.err } else { &res.out };
            for line in text::tail_lines(src, 4) {
                println!("{}    {}{}", WHITE, line, RESET);
            }
        }
    } else {
        if !found.is_empty() {
            let plural = if found.len() == 1 { "" } else { "s" };
            println!("{}{}  ✔ Username [{}] found on {} platform{}:{}", GREEN, BOLD, username, found.len(), plural, RESET);
            println!();
            for (i, (name, url)) in found.iter().enumerate() {
                let line = if !url.is_empty() { format!("{}: {}", name, url) } else { name.clone() };
                println!("{}  [{:02}] {}{}{}", GREEN, i + 1, WHITE, line, RESET);
            }
        } else {
            println!("{}  ⚠ Username [{}] was not found on any platform.{}", YELLOW, username, RESET);
        }
        if res.interrupted {
            println!();
            println!("{}  ⚠ Scan canceled (Ctrl+C) - partial results.{}", YELLOW, RESET);
        } else if res.timed_out {
            println!();
            println!("{}  ⚠ Scan stopped after {} - partial results.{}", YELLOW, text::fmt_duration(SHERLOCK_TOTAL_TIMEOUT.as_secs()), RESET);
        }
    }
    println!();
    println!("{}{}{}", CYAN, sep, RESET);
    pause();
}

// ---- Feature 6: phone number OSINT ----

const PHONE_PROBE: &str = r#"
import sys
import phonenumbers
from phonenumbers import geocoder, carrier, timezone

import re
raw = sys.argv[1]
# Keep only digits and a leading '+' - mobile keyboards/autocorrect/paste can
# slip in invisible or non-ASCII characters that make phonenumbers reject an
# otherwise valid number with the generic "did not seem to be a phone number"
# error. See the matching fix/comment in the Python original's phone_osint().
clean = re.sub(r"[^\d+]", "", raw)
if not clean:
    sys.stdout.write("ERROR\x01Number cannot be empty\n")
    sys.exit(1)
try:
    num = phonenumbers.parse(clean, "ID")
except Exception as e:
    sys.stdout.write("ERROR\x01" + str(e) + "\n")
    sys.exit(1)

T = phonenumbers.PhoneNumberType
names = {
    "MOBILE": "Mobile", "FIXED_LINE": "Fixed Line", "FIXED_LINE_OR_MOBILE": "Fixed Line / Mobile",
    "TOLL_FREE": "Toll Free", "PREMIUM_RATE": "Premium Rate", "SHARED_COST": "Shared Cost",
    "VOIP": "VoIP", "PERSONAL_NUMBER": "Personal Number", "PAGER": "Pager", "UAN": "UAN",
    "VOICEMAIL": "Voicemail", "UNKNOWN": "Unknown",
}
types = {}
for k, v in names.items():
    if hasattr(T, k):
        types[getattr(T, k)] = v
ntype = phonenumbers.number_type(num)
tz = ", ".join(timezone.time_zones_for_number(num)) or "-"
fields = [
    ("Valid", "Yes" if phonenumbers.is_valid_number(num) else "No"),
    ("International", phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)),
    ("National", phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)),
    ("Country Code", "+" + str(num.country_code)),
    ("Location", geocoder.description_for_number(num, "en") or geocoder.description_for_number(num, "id") or "-"),
    ("Carrier", carrier.name_for_number(num, "en") or carrier.name_for_number(num, "id") or "-"),
    ("Type", types.get(ntype, "Other")),
    ("Time Zone", tz),
]
for label, value in fields:
    sys.stdout.write(label + "\x01" + str(value) + "\n")
"#;

pub fn phone_osint() {
    screen("PHONE NUMBER OSINT");
    if !deps::ensure_dep("phonenumbers") {
        pause();
        return;
    }
    let py = match deps::dep_status("phonenumbers", true).1 {
        Some(p) => p,
        None => {
            pause();
            return;
        }
    };

    let raw = match read_prompt(&format!("{}  Enter number (e.g. +6281234567890 / 081234567890): {}", GREEN, WHITE)) {
        Some(r) => r,
        None => return,
    };
    println!("{}", RESET);
    if raw.is_empty() {
        println!("{}  ✘ Number cannot be empty!{}", RED, RESET);
        pause();
        return;
    }

    let cmd = vec![py, "-c".to_string(), PHONE_PROBE.to_string(), "--".to_string(), raw.clone()];
    let res = proc::run_command(&cmd, Duration::from_secs(30), None, &mut proc::no_on_line);

    if res.rc != 0 {
        let first_line = res.out.lines().next().unwrap_or("");
        if let Some(msg) = first_line.strip_prefix("ERROR\u{1}") {
            println!("{}  ✘ Invalid number format: {}{}", RED, msg, RESET);
        } else {
            println!("{}  ✘ Could not evaluate the number.{}", RED, RESET);
            let src = if !res.err.trim().is_empty() { &res.err } else { &res.out };
            for line in text::tail_lines(src, 3) {
                println!("{}    {}{}", WHITE, line, RESET);
            }
        }
        pause();
        return;
    }

    let mut fields: Vec<(String, String)> = Vec::new();
    for line in res.out.lines() {
        if let Some((label, value)) = line.split_once('\u{1}') {
            fields.push((label.to_string(), value.to_string()));
        }
    }
    for (label, value) in fields {
        println!("{}  {:<14}: {}{}{}", GREEN, label, WHITE, value, RESET);
    }
    pause();
}
