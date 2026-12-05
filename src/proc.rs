//! Process runner, ported from the Python tool's PROCESS RUNNER section.
//!
//! Both `run_command` and `run_command_pty` use `ffi::read_interruptible`
//! (raw `read(2)`) instead of std's buffered readers, specifically so that
//! Ctrl+C (our SIGINT handler) can interrupt a blocking read - std's own
//! Unix fd reads silently retry on EINTR internally, which would make a
//! signal-based flag invisible to a loop built on top of them.
//!
//! The `on_line` callback is NOT `Option<&mut dyn FnMut>` - reborrowing a
//! boxed/trait-object callback through an Option repeatedly is exactly the
//! kind of thing that's easy to get subtly wrong without a compiler to check
//! it. Callers that don't need a callback just pass a no-op closure instead.

use crate::ffi;
use crate::text;
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub struct RunResult {
    pub out: String,
    pub err: String,
    pub rc: i32,
    pub timed_out: bool,
    pub interrupted: bool,
}

/// No-op callback for call sites that don't care about live output.
pub fn no_on_line(_line: &str) {}

/// Accumulates raw bytes into complete lines (splitting on `\n`, trimming a
/// trailing `\r`), mirroring how both Python runners deliver lines.
struct LineSplitter {
    buf: Vec<u8>,
}

impl LineSplitter {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Returns every complete line finished by this chunk of data, in order.
    fn feed(&mut self, data: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            let pos = match self.buf.iter().position(|&b| b == b'\n') {
                Some(p) => p,
                None => break,
            };
            let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
            line.pop(); // drop the '\n'
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            out.push(String::from_utf8_lossy(&line).into_owned());
        }
        out
    }

    /// A final partial line with no trailing `\n`, if any remains buffered.
    fn flush(&mut self) -> Option<String> {
        if self.buf.is_empty() {
            return None;
        }
        let mut line = std::mem::take(&mut self.buf);
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Some(String::from_utf8_lossy(&line).into_owned())
    }
}

fn build_command(cmd: &[String], cwd: Option<&str>, want_term: bool) -> Command {
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..]);
    if let Some(dir) = cwd {
        c.current_dir(dir);
    }
    c.env("PYTHONUNBUFFERED", "1");
    c.env("PYTHONIOENCODING", "utf-8");
    c.env("PYTHONWARNINGS", "ignore");
    if want_term && std::env::var("TERM").is_err() {
        c.env("TERM", "xterm-256color");
    }
    unsafe {
        // Two separate unsafe contracts here: pre_exec() itself is unsafe to
        // call (this outer block), and the closure's OWN body calling the
        // unsafe ffi::pre_exec_setsid() needs its own inner unsafe block -
        // an enclosing unsafe block does not extend into a nested closure.
        c.pre_exec(|| unsafe { ffi::pre_exec_setsid() });
    }
    c
}

/// Anonymous temp file (created then immediately unlinked, POSIX-style):
/// same trick as Python's `tempfile.TemporaryFile()` - no visible name, no
/// cleanup needed, reclaimed automatically once the last fd closes.
fn anon_temp_file() -> std::io::Result<std::fs::File> {
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!("roez-tools-{}-{}-{}.tmp", std::process::id(), n, nanos));
    let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path)?;
    let _ = std::fs::remove_file(&path);
    Ok(file)
}

/// SIGTERM the whole process group; SIGKILL it if still alive after 3s.
fn terminate(child: &Arc<Mutex<Child>>, pid: i32) {
    {
        let mut c = child.lock().unwrap();
        if let Ok(Some(_)) = c.try_wait() {
            return; // already exited
        }
    }
    ffi::kill_group(pid, ffi::SIGTERM);
    let child = Arc::clone(child);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        let mut c = child.lock().unwrap();
        if matches!(c.try_wait(), Ok(None)) {
            ffi::kill_group(pid, ffi::SIGKILL);
        }
    });
}

/// Timeout watchdog. Returns the done/Condvar pair used to cancel it early
/// (mirrors Python's `threading.Timer` + `.cancel()`).
fn start_timeout_thread(child: Arc<Mutex<Child>>, pid: i32, timeout: Duration, timed_out: Arc<AtomicBool>) -> Arc<(Mutex<bool>, Condvar)> {
    let done_pair = Arc::new((Mutex::new(false), Condvar::new()));
    let dp = Arc::clone(&done_pair);
    std::thread::spawn(move || {
        let (lock, cvar) = &*dp;
        let guard = lock.lock().unwrap();
        let (guard, _) = cvar.wait_timeout(guard, timeout).unwrap();
        if !*guard {
            timed_out.store(true, Ordering::SeqCst);
            terminate(&child, pid);
        }
    });
    done_pair
}

fn cancel_timeout(done_pair: &Arc<(Mutex<bool>, Condvar)>) {
    let (lock, cvar) = &**done_pair;
    {
        let mut done = lock.lock().unwrap();
        *done = true;
    }
    cvar.notify_all();
}

/// Final wait with the same 10s-then-SIGKILL fallback as the Python version.
fn final_wait(child: &Arc<Mutex<Child>>, pid: i32) -> i32 {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        {
            let mut c = child.lock().unwrap();
            if let Ok(Some(status)) = c.try_wait() {
                return status.code().unwrap_or(-1);
            }
        }
        if std::time::Instant::now() >= deadline {
            ffi::kill_group(pid, ffi::SIGKILL);
            let mut c = child.lock().unwrap();
            return match c.wait() {
                Ok(status) => status.code().unwrap_or(-1),
                Err(_) => -1,
            };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Run a command and read its stdout line by line (live), with a time
/// limit. A non-zero exit code is not an error. Ctrl+C kills the child
/// process group and is reported through `interrupted`.
pub fn run_command(cmd: &[String], timeout: Duration, cwd: Option<&str>, on_line: &mut dyn FnMut(&str)) -> RunResult {
    let mut command = build_command(cmd, cwd, false);

    let errf = anon_temp_file().ok();
    let errf_clone = match &errf {
        Some(f) => f.try_clone().ok(),
        None => None,
    };

    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    match errf_clone {
        Some(f) => {
            command.stderr(Stdio::from(f));
        }
        None => {
            command.stderr(Stdio::null());
        }
    }

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            crate::deps::log_exception(&format!("run_command exec failed ({})", cmd.first().map(|s| s.as_str()).unwrap_or("?")), &e);
            return RunResult { out: String::new(), err: e.to_string(), rc: 127, timed_out: false, interrupted: false };
        }
    };
    let pid = child.id() as i32;
    let stdout = child.stdout.take().unwrap();
    let stdout_fd = stdout.as_raw_fd();

    let child = Arc::new(Mutex::new(child));
    let timed_out = Arc::new(AtomicBool::new(false));
    let timer = start_timeout_thread(Arc::clone(&child), pid, timeout, Arc::clone(&timed_out));

    let mut lines: Vec<String> = Vec::new();
    let mut splitter = LineSplitter::new();
    let mut buf = [0u8; 4096];
    let mut interrupted = false;

    loop {
        match ffi::read_interruptible(stdout_fd, &mut buf) {
            Ok(Some(0)) => break, // EOF
            Ok(Some(n)) => {
                for line in splitter.feed(&buf[..n]) {
                    on_line(&line);
                    lines.push(line);
                }
            }
            Ok(None) => {
                interrupted = true;
                ffi::clear_interrupted();
                terminate(&child, pid);
                break;
            }
            Err(_) => break,
        }
    }
    if let Some(line) = splitter.flush() {
        on_line(&line);
        lines.push(line);
    }

    cancel_timeout(&timer);
    drop(stdout);
    let rc = final_wait(&child, pid);

    let err = match errf {
        Some(mut f) => {
            use std::io::{Seek, SeekFrom};
            let mut s = String::new();
            let _ = f.seek(SeekFrom::Start(0));
            let _ = f.read_to_string(&mut s);
            s
        }
        None => String::new(),
    };

    RunResult { out: lines.join("\n"), err, rc, timed_out: timed_out.load(Ordering::SeqCst), interrupted }
}

/// Like `run_command`, but gives the child a pseudo-terminal instead of a
/// plain pipe, so tools like sqlmap/XSStrike emit their own native ANSI
/// colors (they only do so when `isatty()` is true). stdout and stderr
/// share the pty, so `err` is always empty; `out` holds everything raw,
/// including ANSI escape codes.
pub fn run_command_pty(cmd: &[String], timeout: Duration, on_line: &mut dyn FnMut(&str)) -> RunResult {
    let pty = match ffi::open_pty() {
        Ok(p) => p,
        Err(e) => return RunResult { out: String::new(), err: e.to_string(), rc: 127, timed_out: false, interrupted: false },
    };

    let slave = match std::fs::OpenOptions::new().read(true).write(true).open(&pty.slave_path) {
        Ok(f) => f,
        Err(e) => {
            ffi::libc_close(pty.master_fd);
            return RunResult { out: String::new(), err: e.to_string(), rc: 127, timed_out: false, interrupted: false };
        }
    };
    let slave_out = match slave.try_clone() {
        Ok(f) => f,
        Err(e) => {
            ffi::libc_close(pty.master_fd);
            return RunResult { out: String::new(), err: e.to_string(), rc: 127, timed_out: false, interrupted: false };
        }
    };
    let slave_err = match slave.try_clone() {
        Ok(f) => f,
        Err(e) => {
            ffi::libc_close(pty.master_fd);
            return RunResult { out: String::new(), err: e.to_string(), rc: 127, timed_out: false, interrupted: false };
        }
    };

    let mut command = build_command(cmd, None, true);
    command.stdin(Stdio::null());
    command.stdout(Stdio::from(slave_out));
    command.stderr(Stdio::from(slave_err));

    let spawned = command.spawn();
    drop(slave); // parent's own reference: must close so master read() sees EOF
    // `command` itself still internally owns the duplicated slave_out/slave_err
    // file descriptors it was given (Command::spawn takes &mut self, so it
    // does NOT consume/release them) - those stay open as long as `command`
    // is alive, which is a real bug: the read loop below needs EVERY copy of
    // the slave fd closed to ever see EOF, and `command` would otherwise
    // live until the end of this function (i.e. until the read loop already
    // returned), guaranteeing read() never naturally unblocks. Drop it now,
    // immediately after spawn, the same way `slave` is dropped above.
    drop(command);

    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            crate::deps::log_exception(&format!("run_command_pty exec failed ({})", cmd.first().map(|s| s.as_str()).unwrap_or("?")), &e);
            ffi::libc_close(pty.master_fd);
            return RunResult { out: String::new(), err: e.to_string(), rc: 127, timed_out: false, interrupted: false };
        }
    };
    let pid = child.id() as i32;

    let child = Arc::new(Mutex::new(child));
    let timed_out = Arc::new(AtomicBool::new(false));
    let timer = start_timeout_thread(Arc::clone(&child), pid, timeout, Arc::clone(&timed_out));

    let mut out_bytes: Vec<u8> = Vec::new();
    let mut splitter = LineSplitter::new();
    let mut buf = [0u8; 4096];
    let mut interrupted = false;

    loop {
        match ffi::read_interruptible(pty.master_fd, &mut buf) {
            Ok(Some(0)) => break,
            Ok(Some(n)) => {
                out_bytes.extend_from_slice(&buf[..n]);
                for line in splitter.feed(&buf[..n]) {
                    on_line(&line);
                }
            }
            Ok(None) => {
                interrupted = true;
                ffi::clear_interrupted();
                terminate(&child, pid);
                break;
            }
            Err(_) => break, // child exited and closed its end (EIO is typical here)
        }
    }
    if let Some(line) = splitter.flush() {
        on_line(&line);
    }

    cancel_timeout(&timer);
    ffi::libc_close(pty.master_fd);
    let rc = final_wait(&child, pid);

    RunResult { out: String::from_utf8_lossy(&out_bytes).into_owned(), err: String::new(), rc, timed_out: timed_out.load(Ordering::SeqCst), interrupted }
}

// ---- Spinner ----

const SPINNER_FRAMES: &[char] = &['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

pub struct Spinner {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    tty: bool,
}

impl Spinner {
    /// `label` is recomputed on every frame (so a live count like Sherlock's
    /// "found" tally can be reflected), matching Python's callable-or-str label.
    pub fn start(label: impl Fn() -> String + Send + 'static) -> Self {
        let tty = ffi::stdin_is_tty();
        let stop = Arc::new(AtomicBool::new(false));
        let handle = if tty {
            let stop2 = Arc::clone(&stop);
            Some(std::thread::spawn(move || {
                let t0 = std::time::Instant::now();
                let mut i = 0usize;
                while !stop2.load(Ordering::SeqCst) {
                    let ch = SPINNER_FRAMES[i % SPINNER_FRAMES.len()];
                    i += 1;
                    let elapsed = t0.elapsed().as_secs();
                    let text = format!("{}... {:02}:{:02}", label(), elapsed / 60, elapsed % 60);
                    print!("\r\x1b[K{}  {} {}{}", crate::ui::CYAN, ch, text, crate::ui::RESET);
                    let _ = std::io::stdout().flush();
                    std::thread::sleep(Duration::from_millis(80));
                }
            }))
        } else {
            None
        };
        Spinner { stop, handle, tty }
    }

    pub fn finish(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if self.tty {
            print!("\r\x1b[K");
            let _ = std::io::stdout().flush();
        }
    }
}

pub enum SpinnerRunError {
    Interrupted,
    TimedOut,
    Failed(String),
}

/// Simple variant: returns stdout as a String. `Err` only when there is no
/// output at all (timeout with nothing, or non-zero exit with nothing).
pub fn run_with_spinner(cmd: &[String], label: &'static str, timeout: Duration) -> Result<String, SpinnerRunError> {
    let spinner = Spinner::start(move || label.to_string());
    let res = run_command(cmd, timeout, None, &mut no_on_line);
    spinner.finish();

    if res.interrupted {
        return Err(SpinnerRunError::Interrupted);
    }
    let has_out = !res.out.trim().is_empty();
    if res.timed_out {
        if !has_out {
            return Err(SpinnerRunError::TimedOut);
        }
        println!("{}  ⚠ Timed out after {} seconds - results may be incomplete.{}", crate::ui::YELLOW, timeout.as_secs(), crate::ui::RESET);
    } else if res.rc != 0 && !has_out {
        let tail = text::tail_lines(&res.err, 3);
        let msg = if tail.is_empty() {
            format!("process exited with code {}", res.rc)
        } else {
            tail.join(" | ")
        };
        return Err(SpinnerRunError::Failed(msg));
    }
    Ok(res.out)
}

/// Run a short-lived command and return its stdout as text. A non-zero
/// exit code is not an error (e.g. `dig` legitimately exits non-zero for
/// "no records"). A missing executable or a timeout returns "" and is
/// logged (command name only).
pub fn run_text(cmd: &[String], timeout: Duration) -> String {
    let name = cmd.first().map(|s| s.as_str()).unwrap_or("?");
    let mut command = Command::new(&cmd[0]);
    command.args(&cmd[1..]);
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::null());

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            crate::deps::log_exception(&format!("run_text exec not found ({})", name), &e);
            return String::new();
        }
    };
    let pid = child.id() as i32;
    let stdout = child.stdout.take().unwrap();
    let fd = stdout.as_raw_fd();

    let child = Arc::new(Mutex::new(child));
    let timed_out = Arc::new(AtomicBool::new(false));
    let timer = start_timeout_thread(Arc::clone(&child), pid, timeout, Arc::clone(&timed_out));

    let mut data: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match ffi::read_interruptible(fd, &mut buf) {
            Ok(Some(0)) => break,
            Ok(Some(n)) => data.extend_from_slice(&buf[..n]),
            Ok(None) => {
                ffi::clear_interrupted();
                terminate(&child, pid);
                break;
            }
            Err(_) => break,
        }
    }
    cancel_timeout(&timer);
    drop(stdout);
    let _ = final_wait(&child, pid);

    if timed_out.load(Ordering::SeqCst) {
        crate::deps::log(&format!("run_text timed out ({})", name));
    }
    String::from_utf8_lossy(&data).into_owned()
}
