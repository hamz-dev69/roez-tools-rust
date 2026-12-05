//! ROEZ TOOLS - Rust port.
//!
//! See the module-level doc comments in ffi.rs, proc.rs, deps.rs, and
//! features/*.rs for the specific adaptations this port had to make versus
//! the original Python tool (phone OSINT via subprocess instead of in-process
//! import, SSL check via `openssl` instead of Python's `ssl` module, no
//! regex/libc/tempfile crates - only std + hand-written POSIX FFI).

mod deps;
mod ffi;
mod json_lite;
mod net;
mod proc;
mod punycode;
mod text;
mod ui;
mod urlsplit;
mod features;

use ui::{clear, pause, print_header, print_menu, screen, CYAN, GREEN, RED, RESET, WHITE, YELLOW};

fn print_usage() {
    println!("roez-tools - a menu-driven terminal toolkit for OSINT, network, and system checks.");
    println!();
    println!("Usage:");
    println!("  roez-tools            open the menu");
    println!("  roez-tools --setup    install the OSINT dependencies (phonenumbers, holehe, sherlock) in an isolated environment");
    println!("  roez-tools --repair   force a clean reinstall of the OSINT dependencies");
    println!("  roez-tools --doctor   diagnose the environment: Python, dependencies, external tools, connectivity");
    println!("  roez-tools --help     show this message");
}

struct Args {
    setup: bool,
    repair: bool,
    doctor: bool,
}

fn parse_args() -> Args {
    let mut a = Args { setup: false, repair: false, doctor: false };
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--setup" => a.setup = true,
            "--repair" => a.repair = true,
            "--doctor" => a.doctor = true,
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => {
                eprintln!("roez-tools: unrecognized argument '{}'", other);
                print_usage();
                std::process::exit(2);
            }
        }
    }
    a
}

fn run_feature(choice: &str) {
    match choice {
        "1" => features::basic::check_ip(),
        "2" => features::basic::search_locate(),
        "3" => features::basic::check_system(),
        "4" => features::osint::holehe_check(),
        "5" => features::osint::sherlock_check(),
        "6" => features::osint::phone_osint(),
        "7" => features::recon::exif_check(),
        "8" => features::recon::subfinder_check(),
        "9" => features::recon::headers_ssl_check(),
        "10" => features::recon::whois_dns_check(),
        "11" => features::active::sqlmap_check(),
        "12" => features::active::xsstrike_check(),
        _ => unreachable!(),
    }
}

fn main() {
    ffi::install_sigint_handler();
    let args = parse_args();
    net::extend_path();

    if args.doctor {
        deps::doctor();
        return;
    }
    if args.setup || args.repair {
        screen("OSINT DEPENDENCY SETUP");
        let keys: Vec<&str> = deps::DEPS.iter().map(|d| d.key).collect();
        deps::setup_environment(&keys, args.repair);
        pause();
        return;
    }

    deps::startup_check();

    let valid_choices: [&str; 12] = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12"];

    loop {
        clear();
        print_header();
        print_menu();

        let prompt_text = format!("{}  roez{}@{}tools{} ❯ {}", CYAN, WHITE, GREEN, CYAN, WHITE);
        let choice = match ui::prompt(&prompt_text) {
            Some(c) => c.trim().to_string(),
            None => "0".to_string(), // Ctrl+C or EOF at the menu prompt itself -> exit
        };
        println!("{}", RESET);

        if valid_choices.contains(&choice.as_str()) {
            run_feature(&choice);
            if ui::stdin_eof_requested() {
                // A prompt inside the feature hit true EOF (piped stdin ran
                // dry) - matches Python's EOFError propagating out of the
                // feature and being caught by main() as "exit entirely",
                // distinct from Ctrl+C which only cancels that one feature.
                break;
            }
        } else if choice != "0" {
            println!("{}  ✘ Invalid choice. Press Enter to try again...{}", RED, RESET);
            if ui::prompt("").is_none() {
                break;
            }
        }

        if choice == "0" {
            break;
        }
    }

    clear();
    println!();
    println!("{}  Thank you for using ROEZ TOOLS. Goodbye!{}", CYAN, RESET);
    println!();
}
