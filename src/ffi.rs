//! Minimal, hand-written POSIX bindings for the handful of things the Rust
//! standard library does not expose: allocating a pseudo-terminal, sending a
//! signal to a whole process group, and installing a SIGINT handler that
//! interrupts a blocking read() instead of killing the whole program.
//!
//! This project intentionally has zero crates.io dependencies (not even the
//! `libc` crate) so it builds with nothing but a stock `cargo build`. Every
//! constant below is the stable, well-known Linux value (this project
//! targets Linux only, same as the original Python tool).

use std::ffi::CStr;
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicBool, Ordering};

// ---- libc functions not wrapped by std ----
extern "C" {
    fn posix_openpt(flags: c_int) -> c_int;
    fn grantpt(fd: c_int) -> c_int;
    fn unlockpt(fd: c_int) -> c_int;
    fn ptsname(fd: c_int) -> *mut c_char;
    fn setsid() -> i32;
    fn kill(pid: i32, sig: c_int) -> c_int;
    fn sigaction(signum: c_int, act: *const SigAction, oldact: *mut SigAction) -> c_int;
}

// ---- stable Linux constants (no libc crate available) ----
pub const O_RDWR: c_int = 2;
pub const O_NOCTTY: c_int = 0o400; // 256
pub const SIGINT: c_int = 2;
pub const SIGTERM: c_int = 15;
pub const SIGKILL: c_int = 9;
#[allow(dead_code)] // documents the flag we deliberately never set; see sa_flags below
const SA_RESTART: c_int = 0x1000_0000;

/// Mirrors the kernel's `struct sigaction` layout on x86_64/aarch64 Linux
/// glibc closely enough for our single use (installing a plain handler with
/// no extra flags, no mask bits set beyond zero-initialized).
#[repr(C)]
struct SigAction {
    sa_handler: extern "C" fn(c_int),
    sa_mask: [u64; 16], // sigset_t is 128 bytes on Linux x86_64/aarch64 glibc
    sa_flags: c_int,
    sa_restorer: usize,
}

static SIGINT_RECEIVED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigint(_sig: c_int) {
    // Only an async-signal-safe operation is allowed in here: a relaxed
    // atomic store is safe. Nothing else happens in this handler.
    SIGINT_RECEIVED.store(true, Ordering::SeqCst);
}

/// Install one global SIGINT handler for the whole program's lifetime. Unlike
/// Python (where Ctrl+C always raises a catchable KeyboardInterrupt), Rust's
/// default SIGINT disposition just kills the process - so without this, Ctrl+C
/// during a scan would exit roez-tools entirely instead of just canceling that
/// one scan. SA_RESTART is deliberately left OFF so a blocking read() is
/// interrupted (returns EINTR) instead of silently resuming.
pub fn install_sigint_handler() {
    let action = SigAction {
        sa_handler: on_sigint,
        sa_mask: [0; 16],
        sa_flags: 0, // SA_RESTART deliberately NOT set: a blocking read() must return EINTR, not auto-resume
        sa_restorer: 0,
    };
    unsafe {
        sigaction(SIGINT, &action, std::ptr::null_mut());
    }
}

/// True if Ctrl+C was pressed since the last `clear_interrupted()` call.
pub fn was_interrupted() -> bool {
    SIGINT_RECEIVED.load(Ordering::SeqCst)
}

/// Reset the interrupt flag after handling it, so the NEXT command/feature
/// starts clean (mirrors how a Python KeyboardInterrupt is "consumed" by
/// whichever except block catches it, rather than lingering).
pub fn clear_interrupted() {
    SIGINT_RECEIVED.store(false, Ordering::SeqCst);
}

/// Send `sig` to the whole process group led by `pid` (equivalent to
/// `os.killpg(pid, sig)` in Python). `pid` must be a process-group leader,
/// which every child spawned via `pre_exec(setsid)` in this project is.
pub fn kill_group(pid: i32, sig: c_int) {
    unsafe {
        kill(-pid, sig);
    }
}

/// True if a process with this pid still exists (best-effort liveness check;
/// `kill(pid, 0)` sends no signal, just checks existence/permission).
pub fn process_alive(pid: i32) -> bool {
    unsafe { kill(pid, 0) == 0 }
}

/// Call `setsid()` in the child right before exec, so it becomes its own
/// session and process-group leader (pid == pgid), which is what lets
/// `kill_group` target the whole group with a single negative-pid signal.
/// Must only be invoked from inside `Command::pre_exec`.
///
/// # Safety
/// Only async-signal-safe operations are allowed between fork and exec in a
/// multithreaded program; `setsid()` is async-signal-safe and performs no
/// allocation, which is why this is sound to call from `pre_exec`.
pub unsafe fn pre_exec_setsid() -> std::io::Result<()> {
    if setsid() == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A pseudo-terminal pair: `master` is kept by the parent for reading the
/// child's colored output; `slave_path` is opened (twice, for stdout+stderr)
/// and handed to the child so it detects a real terminal (`isatty()` true).
pub struct PtyPair {
    pub master_fd: c_int,
    pub slave_path: String,
}

/// Allocate a UNIX98-style pseudo-terminal (`posix_openpt` + `grantpt` +
/// `unlockpt` + `ptsname`), the modern portable alternative to the BSD-style
/// `openpty()` (which historically needed linking against `-lutil` and isn't
/// guaranteed present as a bare libc symbol on every Linux). This sequence is
/// plain glibc/libc, no extra linking required.
pub fn open_pty() -> std::io::Result<PtyPair> {
    unsafe {
        let master_fd = posix_openpt(O_RDWR | O_NOCTTY);
        if master_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if grantpt(master_fd) != 0 {
            let e = std::io::Error::last_os_error();
            libc_close(master_fd);
            return Err(e);
        }
        if unlockpt(master_fd) != 0 {
            let e = std::io::Error::last_os_error();
            libc_close(master_fd);
            return Err(e);
        }
        let name_ptr = ptsname(master_fd);
        if name_ptr.is_null() {
            let e = std::io::Error::last_os_error();
            libc_close(master_fd);
            return Err(e);
        }
        let slave_path = CStr::from_ptr(name_ptr).to_string_lossy().into_owned();
        Ok(PtyPair { master_fd, slave_path })
    }
}

extern "C" {
    fn close(fd: c_int) -> c_int;
    fn ioctl(fd: c_int, request: u64, ...) -> c_int;
    fn isatty(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut u8, count: usize) -> isize;
}

const EINTR: i32 = 4; // stable Linux errno value

/// Read directly via the raw `read(2)` syscall, bypassing std's internal
/// EINTR auto-retry (std::io::Read on Unix fds silently retries on EINTR,
/// which would make our SIGINT handler invisible to a blocking read loop -
/// this function is what makes Ctrl+C actually interruptible).
///
/// Returns `Ok(Some(n))` for n bytes read (0 = EOF), `Ok(None)` if the read
/// was interrupted specifically by our SIGINT handler (caller should treat
/// this as Ctrl+C), or `Err` for any other I/O error.
pub fn read_interruptible(fd: c_int, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr(), buf.len()) };
        if n >= 0 {
            return Ok(Some(n as usize));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            if was_interrupted() {
                return Ok(None);
            }
            continue; // spurious/unrelated EINTR - just retry the read
        }
        return Err(err);
    }
}

/// True if stdin (fd 0) is a real terminal, not a pipe/redirect.
pub fn stdin_is_tty() -> bool {
    unsafe { isatty(0) == 1 }
}

extern "C" {
    fn gethostname(name: *mut c_char, len: usize) -> c_int;
}

/// Equivalent of Python's `socket.gethostname()`.
pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { gethostname(buf.as_mut_ptr() as *mut c_char, buf.len()) };
    if rc != 0 {
        return "unknown".to_string();
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// Thin wrapper so call sites don't need an `unsafe` block just to close a
/// raw fd on an early-return error path.
pub fn libc_close(fd: c_int) {
    unsafe {
        close(fd);
    }
}

#[repr(C)]
struct WinSize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

const TIOCGWINSZ: u64 = 0x5413; // stable Linux ioctl request number

/// Terminal column width via `ioctl(STDOUT_FILENO, TIOCGWINSZ)` - the same
/// syscall Python's `os.get_terminal_size()` uses. Returns `None` when stdout
/// isn't a terminal (piped output, no controlling tty, etc.), matching
/// Python's behavior of raising (which the Python code catches and falls
/// back to 100 columns).
pub fn terminal_width() -> Option<u16> {
    let mut ws = WinSize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    let rc = unsafe { ioctl(1 /* STDOUT_FILENO */, TIOCGWINSZ, &mut ws as *mut WinSize) };
    if rc == 0 && ws.ws_col > 0 {
        Some(ws.ws_col)
    } else {
        None
    }
}
