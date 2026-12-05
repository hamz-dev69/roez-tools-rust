//! Dependency manager, ported from the Python tool's DEPENDENCY MANAGER
//! section.
//!
//! One real adaptation: the original special-cased `phonenumbers` to import
//! it in-process (it's a pure Python library, not a CLI tool). Rust cannot
//! import a Python module in-process, so here ALL THREE deps (phonenumbers,
//! holehe, sherlock) go through the same subprocess probe
//! (`module_present`/`import_probe`) that holehe/sherlock already used. The
//! venv/pip install flow itself is otherwise unchanged.

use crate::proc::{self, no_on_line};
use crate::ui::{confirm, pause, screen, BOLD, CYAN, GREEN, RED, RESET, WHITE, YELLOW};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub struct DepSpec {
    pub key: &'static str,
    pub pip: &'static str,
    pub module: &'static str,
    pub probe: &'static str,
    pub script: Option<&'static str>,
    pub min_py: Option<(u32, u32)>,
}

pub const DEPS: [DepSpec; 3] = [
    DepSpec { key: "phonenumbers", pip: "phonenumbers", module: "phonenumbers", probe: "import phonenumbers", script: None, min_py: None },
    DepSpec { key: "holehe", pip: "holehe", module: "holehe", probe: "import holehe.core", script: Some("holehe"), min_py: None },
    DepSpec { key: "sherlock", pip: "sherlock-project", module: "sherlock_project", probe: "import sherlock_project.sherlock", script: Some("sherlock"), min_py: Some((3, 9)) },
];

pub fn dep_by_key(key: &str) -> &'static DepSpec {
    DEPS.iter().find(|d| d.key == key).expect("unknown dep key")
}

pub fn app_dir() -> PathBuf {
    let base = std::env::var("XDG_DATA_HOME").ok().filter(|s| !s.is_empty()).map(PathBuf::from).unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_default();
        Path::new(&home).join(".local").join("share")
    });
    base.join("roez-tools")
}

pub fn venv_dir() -> PathBuf {
    app_dir().join("venv")
}

pub fn venv_py() -> PathBuf {
    venv_dir().join("bin").join("python")
}

pub fn log_file() -> PathBuf {
    app_dir().join("install.log")
}

fn skip_file() -> PathBuf {
    app_dir().join("skip_setup")
}

/// Append a line to the install/diagnostic log (rotated at 1 MB). Callers
/// must not pass raw user input here (emails, usernames, phone numbers,
/// domains/URLs, credentials) - command names and exception types only.
pub fn log(msg: &str) {
    let dir = app_dir();
    let file = log_file();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(meta) = std::fs::metadata(&file) {
        if meta.len() > 1024 * 1024 {
            let _ = std::fs::remove_file(&file);
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&file) {
        use std::io::Write;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let _ = writeln!(f, "[{}] {}", now.as_secs(), msg);
    }
}

/// Log a failure without its own message (which may embed a raw target).
pub fn log_exception(context: &str, err: &std::io::Error) {
    log(&format!("{}: {:?}", context, err.kind()));
}

// ---- status cache: (key, deep) -> (ok, python_path, error_text) ----
type StatusCache = HashMap<(String, bool), (bool, Option<String>, String)>;
static STATUS_CACHE: OnceLock<Mutex<StatusCache>> = OnceLock::new();

fn cache() -> &'static Mutex<StatusCache> {
    STATUS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn reset_status_cache() {
    cache().lock().unwrap().clear();
}

/// Equivalent of `sys.executable`: the system's default python3.
pub fn system_python() -> Option<String> {
    crate::net::which("python3").or_else(|| crate::net::which("python"))
}

fn shebang_python(path: &str) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    let head = &data[..data.len().min(512)];
    let first_line = String::from_utf8_lossy(head);
    let first_line = first_line.lines().next()?.trim();
    if !first_line.starts_with("#!") {
        return None;
    }
    let parts: Vec<&str> = first_line[2..].split_whitespace().collect();
    let first = *parts.first()?;
    if Path::new(first).file_name().map(|n| n == "env").unwrap_or(false) {
        for tok in &parts[1..] {
            if !tok.starts_with('-') {
                return crate::net::which(tok);
            }
        }
        return None;
    }
    if Path::new(first).exists() {
        Some(first.to_string())
    } else {
        None
    }
}

fn candidate_pythons(dep: &DepSpec) -> Vec<String> {
    let mut out = Vec::new();
    let mut add = |p: Option<String>| {
        if let Some(p) = p {
            if Path::new(&p).exists() && !out.contains(&p) {
                out.push(p);
            }
        }
    };
    add(system_python());
    let vpy = venv_py();
    if vpy.exists() {
        add(Some(vpy.to_string_lossy().into_owned()));
    }
    if let Some(script) = dep.script {
        if let Some(exe) = crate::net::which(script) {
            add(shebang_python(&exe));
        }
    }
    out
}

fn module_present(py: &str, module: &str) -> bool {
    let cmd = vec![
        py.to_string(),
        "-c".to_string(),
        "import importlib.util as u, sys; sys.exit(0 if u.find_spec(sys.argv[1]) else 1)".to_string(),
        module.to_string(),
    ];
    proc::run_command(&cmd, Duration::from_secs(30), None, &mut no_on_line).rc == 0
}

fn import_probe(py: &str, probe: &str) -> (bool, String) {
    let cmd = vec![py.to_string(), "-c".to_string(), probe.to_string()];
    let r = proc::run_command(&cmd, Duration::from_secs(90), None, &mut no_on_line);
    if r.rc == 0 {
        (true, String::new())
    } else {
        let tail = crate::text::tail_lines(if !r.err.trim().is_empty() { &r.err } else { &r.out }, 3);
        let msg = if tail.is_empty() { format!("import failed (code {})", r.rc) } else { tail.join(" | ") };
        (false, msg)
    }
}

/// `(ok, python_path, error_text)`. `deep=false` = quick module-presence
/// check; `deep=true` = actually run the import (proven to work).
pub fn dep_status(key: &str, deep: bool) -> (bool, Option<String>, String) {
    let ck = (key.to_string(), deep);
    if let Some(v) = cache().lock().unwrap().get(&ck) {
        return v.clone();
    }
    let dep = dep_by_key(key);
    let mut result = (false, None, String::new());
    let mut first_err = String::new();
    for py in candidate_pythons(dep) {
        if !module_present(&py, dep.module) {
            continue;
        }
        if !deep {
            result = (true, Some(py), String::new());
            break;
        }
        let (ok, err) = import_probe(&py, dep.probe);
        if ok {
            result = (true, Some(py), String::new());
            break;
        }
        if first_err.is_empty() {
            first_err = err;
        }
    }
    if !result.0 {
        result.2 = first_err;
    }
    cache().lock().unwrap().insert(ck, result.clone());
    result
}

pub fn venv_healthy() -> bool {
    let vpy = venv_py();
    if !vpy.is_file() {
        return false;
    }
    let cmd = vec![vpy.to_string_lossy().into_owned(), "-m".to_string(), "pip".to_string(), "--version".to_string()];
    proc::run_command(&cmd, Duration::from_secs(60), None, &mut no_on_line).rc == 0
}

pub fn ensure_venv() -> bool {
    if venv_healthy() {
        return true;
    }
    let vdir = venv_dir();
    if vdir.is_dir() && vdir.file_name().map(|n| n == "venv").unwrap_or(false) {
        let _ = std::fs::remove_dir_all(&vdir);
    }
    if let Err(e) = std::fs::create_dir_all(app_dir()) {
        println!("{}  ✘ Cannot create folder {}: {}{}", RED, app_dir().display(), e, RESET);
        return false;
    }
    let py = match system_python() {
        Some(p) => p,
        None => {
            println!("{}  ✘ No python3 found on PATH.{}", RED, RESET);
            return false;
        }
    };
    let spinner = proc::Spinner::start(|| "Creating isolated environment".to_string());
    let cmd = vec![py, "-m".to_string(), "venv".to_string(), vdir.to_string_lossy().into_owned()];
    let r = proc::run_command(&cmd, Duration::from_secs(180), None, &mut no_on_line);
    spinner.finish();
    log(&format!("venv create rc={}\n{}\n{}", r.rc, r.out, r.err));
    if r.rc == 0 && venv_healthy() {
        return true;
    }
    if vdir.is_dir() && vdir.file_name().map(|n| n == "venv").unwrap_or(false) {
        let _ = std::fs::remove_dir_all(&vdir);
    }
    let low = format!("{}{}", r.out, r.err).to_lowercase();
    if low.contains("ensurepip") || low.contains("python3-venv") || low.contains("-venv") {
        println!("{}  ⚠ The venv module is not installed. Install it first:{}", YELLOW, RESET);
        println!("{}    sudo apt install python3-venv python3-pip{}", CYAN, RESET);
    } else {
        for line in crate::text::tail_lines(&format!("{}\n{}", r.out, r.err), 3) {
            println!("{}    {}{}", RED, line, RESET);
        }
    }
    false
}

fn pip_hint(text: &str, pkg: &str) -> String {
    let low = text.to_lowercase();
    if low.contains("externally-managed-environment") {
        return "Global pip is blocked (PEP 668). Fix: sudo apt install python3-venv, then run python3 roez-tools --setup".to_string();
    }
    if low.contains("no matching distribution") || low.contains("requires a different python") || low.contains("requires-python") {
        return format!("Your Python version is not supported by {}.", pkg);
    }
    if low.contains("failed building wheel") || low.contains("python.h") || low.contains("gcc") {
        return "Build failed. Try: sudo apt install build-essential python3-dev".to_string();
    }
    if low.contains("name resolution") || low.contains("connection") || low.contains("timed out") || low.contains("network is unreachable") || low.contains("ssl") {
        return "Network or DNS problem while downloading packages.".to_string();
    }
    if low.contains("permission denied") {
        return "Permission denied. Do not mix sudo and non-sudo for the same folder.".to_string();
    }
    String::new()
}

fn pip_install(py: &str, pkg: &str, repair: bool, user: bool, break_system: bool) -> proc::RunResult {
    let mut cmd = vec![py.to_string(), "-m".to_string(), "pip".to_string(), "install".to_string(),
        "--disable-pip-version-check".to_string(), "--no-input".to_string(), "--upgrade".to_string()];
    if repair {
        cmd.push("--force-reinstall".to_string());
    }
    if user {
        cmd.push("--user".to_string());
    }
    if break_system {
        cmd.push("--break-system-packages".to_string());
    }
    cmd.push(pkg.to_string());
    let spinner = proc::Spinner::start({
        let pkg = pkg.to_string();
        move || format!("Installing {}", pkg)
    });
    let r = proc::run_command(&cmd, Duration::from_secs(900), None, &mut no_on_line);
    spinner.finish();
    log(&format!("pip install {} rc={} timed_out={}\n{}\n{}", pkg, r.rc, r.timed_out, r.out, r.err));
    r
}

fn user_install(pkg: &str, repair: bool) -> proc::RunResult {
    let py = system_python().unwrap_or_else(|| "python3".to_string());
    let r = pip_install(&py, pkg, repair, true, false);
    let text = format!("{}\n{}", r.out, r.err).to_lowercase();
    if r.rc != 0 && text.contains("externally-managed-environment") {
        println!("{}  ⚠ The system blocks global pip (PEP 668).{}", YELLOW, RESET);
        if confirm("  Continue with --user --break-system-packages? [y/N]: ", false) {
            return pip_install(&py, pkg, repair, true, true);
        }
        return r;
    }
    if r.rc != 0 && text.contains("no module named pip") {
        println!("{}  ⚠ pip is not installed: sudo apt install python3-pip{}", YELLOW, RESET);
    }
    r
}

/// Install the OSINT dependencies one by one. Returns key -> ok.
pub fn setup_environment(keys: &[&str], repair: bool) -> HashMap<String, bool> {
    let mut results: HashMap<String, bool> = HashMap::new();
    let mut todo: Vec<&str> = Vec::new();
    for &k in keys {
        let dep = dep_by_key(k);
        if let Some(mp) = dep.min_py {
            if let Some(v) = system_python_version() {
                if v < mp {
                    println!("{}  ⚠ {} requires Python {}.{}+  (system python is {}.{}) - skipped.{}", YELLOW, dep.pip, mp.0, mp.1, v.0, v.1, RESET);
                    results.insert(k.to_string(), false);
                    continue;
                }
            }
        }
        todo.push(k);
    }
    if todo.is_empty() {
        return results;
    }

    if !crate::net::check_internet(Duration::from_secs(2)) {
        println!("{}  ✘ No internet connection. Installation canceled.{}", RED, RESET);
        for k in todo {
            results.insert(k.to_string(), false);
        }
        return results;
    }

    let use_venv = ensure_venv();
    let vpy_string = venv_py().to_string_lossy().into_owned();

    for k in todo.clone() {
        let dep = dep_by_key(k);
        let r = if use_venv { pip_install(&vpy_string, dep.pip, repair, false, false) } else { user_install(dep.pip, repair) };
        reset_status_cache();
        let (ok, _, err) = dep_status(k, true);
        if ok {
            println!("{}  ✔ {} is ready{}", GREEN, dep.pip, RESET);
        } else {
            println!("{}  ✘ {} failed{}", RED, dep.pip, RESET);
            let hint = pip_hint(&format!("{}\n{}", r.out, r.err), dep.pip);
            if !hint.is_empty() {
                println!("{}    {}{}", YELLOW, hint, RESET);
            }
            let lines = if !err.is_empty() {
                crate::text::tail_lines(&err, 2)
            } else {
                crate::text::tail_lines(if !r.err.trim().is_empty() { &r.err } else { &r.out }, 3)
            };
            for line in lines {
                println!("{}    {}{}", WHITE, line, RESET);
            }
            println!("{}    Full log: {}{}", CYAN, log_file().display(), RESET);
        }
        results.insert(k.to_string(), ok);
    }

    if todo.iter().all(|k| *results.get(*k).unwrap_or(&false)) {
        let _ = std::fs::remove_file(skip_file());
    }
    results
}

fn system_python_version() -> Option<(u32, u32)> {
    let py = system_python()?;
    let cmd = vec![py, "-c".to_string(), "import sys; print('%d.%d' % sys.version_info[:2])".to_string()];
    let out = proc::run_text(&cmd, Duration::from_secs(10));
    let out = out.trim();
    let (maj, min) = out.split_once('.')?;
    Some((maj.parse().ok()?, min.parse().ok()?))
}

/// Make sure a dependency is usable; offer to install it if not.
pub fn ensure_dep(key: &str) -> bool {
    let (ok, _, err) = dep_status(key, true);
    if ok {
        return true;
    }
    let dep = dep_by_key(key);
    let name = dep.pip;
    if !err.is_empty() {
        println!("{}  ✘ {} is installed but fails to run:{}", RED, name, RESET);
        println!("{}    {}{}", WHITE, err, RESET);
    } else {
        println!("{}  ✘ {} not found!{}", RED, name, RESET);
    }

    if let Some(mp) = dep.min_py {
        if let Some(v) = system_python_version() {
            if v < mp {
                println!("{}  ⚠ {} requires Python {}.{}+ (system python is {}.{}). Please upgrade Python.{}", YELLOW, name, mp.0, mp.1, v.0, v.1, RESET);
                return false;
            }
        }
    }

    let manual = format!("python3 roez-tools --setup{}", if !err.is_empty() { " --repair" } else { "" });
    if !crate::ffi::stdin_is_tty() {
        println!("{}  Install it with:{}", WHITE, RESET);
        println!("{}    {}{}", CYAN, manual, RESET);
        return false;
    }
    if !confirm("  Install it now in an isolated environment? [Y/n]: ", true) {
        println!("{}  Install it later with:{}", WHITE, RESET);
        println!("{}    {}{}", CYAN, manual, RESET);
        return false;
    }
    println!();
    *setup_environment(&[key], !err.is_empty()).get(key).unwrap_or(&false)
}

/// Quick check at startup. If something is missing, offer to install it.
pub fn startup_check() {
    if skip_file().exists() || !crate::ffi::stdin_is_tty() {
        return;
    }
    let mut missing: Vec<&str> = Vec::new();
    for dep in DEPS.iter() {
        if let Some(mp) = dep.min_py {
            if let Some(v) = system_python_version() {
                if v < mp {
                    continue;
                }
            }
        }
        if !dep_status(dep.key, false).0 {
            missing.push(dep.key);
        }
    }
    if missing.is_empty() {
        return;
    }
    screen("OSINT DEPENDENCY SETUP");
    let names: Vec<&str> = missing.iter().map(|k| dep_by_key(k).pip).collect();
    println!("{}  Missing components: {}{}{}", WHITE, YELLOW, names.join(", "), RESET);
    println!("{}  They will be installed in an isolated environment:{}", WHITE, RESET);
    println!("{}    {}{}", CYAN, venv_dir().display(), RESET);
    println!();
    if confirm("  Install now? [Y/n]: ", true) {
        println!();
        setup_environment(&missing, false);
        pause();
    } else {
        let _ = std::fs::create_dir_all(app_dir());
        let _ = std::fs::File::create(skip_file());
    }
}

pub fn doctor() {
    screen("DOCTOR - ENVIRONMENT DIAGNOSTICS");

    fn row(label: &str, value: &str, ok: Option<bool>) {
        let mark = match ok {
            None => String::new(),
            Some(true) => format!("{}✔ ", GREEN),
            Some(false) => format!("{}✘ ", RED),
        };
        println!("{}  {:<16}: {}{}{}{}", GREEN, label, mark, WHITE, value, RESET);
    }

    let py = system_python().unwrap_or_else(|| "(none found)".to_string());
    let py_ver = system_python_version().map(|(a, b)| format!("{}.{}", a, b)).unwrap_or_else(|| "unknown".to_string());
    row("Python", &format!("{} ({})", py_ver, py), None);

    let os_name = proc::run_text(&["uname".to_string(), "-s".to_string()], Duration::from_secs(5));
    let os_rel = proc::run_text(&["uname".to_string(), "-r".to_string()], Duration::from_secs(5));
    row("System", &format!("{} {}", os_name.trim(), os_rel.trim()), None);

    let pep668 = if let Some(sp) = system_python() {
        let cmd = vec![sp, "-c".to_string(),
            "import os,sysconfig; print(os.path.exists(os.path.join(sysconfig.get_path('stdlib'),'EXTERNALLY-MANAGED')))".to_string()];
        proc::run_text(&cmd, Duration::from_secs(10)).trim() == "True"
    } else {
        false
    };
    row("Global pip", if pep668 { "blocked by PEP 668" } else { "unrestricted" }, None);

    let healthy = venv_healthy();
    row("Private venv", &(if healthy { venv_dir().display().to_string() } else { format!("missing or broken ({})", venv_dir().display()) }), Some(healthy));

    println!();
    println!("{}{}  PYTHON DEPENDENCIES{}", YELLOW, BOLD, RESET);
    for dep in DEPS.iter() {
        if let Some(mp) = dep.min_py {
            if let Some(v) = system_python_version() {
                if v < mp {
                    row(dep.pip, &format!("requires Python {}.{}+", mp.0, mp.1), Some(false));
                    continue;
                }
            }
        }
        let (ok, py, err) = dep_status(dep.key, true);
        row(dep.pip, if ok { py.unwrap_or_default() } else if !err.is_empty() { err } else { "not found".to_string() }.as_str(), Some(ok));
    }

    println!();
    println!("{}{}  EXTERNAL TOOLS{}", YELLOW, BOLD, RESET);
    for c in ["curl", "whois", "dig", "exiftool", "subfinder", "neofetch", "fastfetch", "sqlmap", "xsstrike"] {
        let p = crate::net::which(c);
        row(c, p.as_deref().unwrap_or("not found"), Some(p.is_some()));
    }

    println!();
    let net = crate::net::check_internet(Duration::from_secs(2));
    row("Internet", if net { "connected" } else { "not detected" }, Some(net));
    row("Install log", &log_file().display().to_string(), None);
    pause();
}
