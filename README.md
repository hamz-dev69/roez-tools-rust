# ROEZ TOOLS (Rust port)

A line-for-line-where-possible Rust rewrite of the original Python
`roez-tools.py`. Same menu, same colors, same 12 features, same external
tools wrapped (holehe, sherlock, subfinder, exiftool, whois, dig, curl,
sqlmap, XSStrike). The logo gradient was changed from orange/red to
blue→cyan per request; nothing else in the UI/CLI was intentionally changed.

**Zero crates.io dependencies.** Everything is std library plus a small,
hand-written set of POSIX FFI bindings in `src/ffi.rs` (pty allocation,
process-group signaling, a SIGINT handler, `ioctl(TIOCGWINSZ)`). This was
deliberate: build and run this entirely offline with nothing but
`cargo build`.

## Build & run

```
cargo build --release
./target/release/roez-tools
./target/release/roez-tools --setup     # install phonenumbers/holehe/sherlock into a private venv
./target/release/roez-tools --repair    # force clean reinstall
./target/release/roez-tools --doctor    # diagnose environment/dependencies/tools
```

Targets Linux only (same as the original). Needs a reasonably modern stable
Rust (uses `OnceLock`, stabilized in 1.70) - anything from the last few years
should be fine.

## ⚠️ This has not been compiled

I built this inside a sandbox with **no Rust toolchain and no network
access** (confirmed: no `rustc`/`cargo` present, `apt-get update` can't
reach anything). I verified it as carefully as I could without a compiler -
line-by-line porting against the original, manual cross-checking of every
function signature against every call site, and tracing through every
`unsafe` block by hand - and caught and fixed two real bugs that way
(an `Option<&mut dyn FnMut>` reborrow redesign, and a missing nested
`unsafe` block for calling an unsafe fn from inside a closure passed to
`pre_exec`). But none of that is a substitute for an actual compile.

**Please run `cargo build` and send me the first error if there is one** -
I'll fix it immediately. Given the scope (process management, raw pty
handling, hand-rolled URL/Punycode parsing), I'd be surprised if there's
*nothing* to fix on the first pass, even though I was careful.

## Real adaptations (not bugs - necessary changes given the language switch)

- **Phone Number OSINT**: the original imports Python's `phonenumbers`
  library in-process. Rust can't do that. This port shells out to the exact
  same managed venv with a small embedded probe script
  (`features/osint.rs::PHONE_PROBE`) that prints the same 8 fields in the
  same order - same data source (the same installed `phonenumbers` package,
  geocoder/carrier databases included), just invoked as a subprocess.

- **SSL certificate check**: the original uses Python's `ssl` module
  directly (a raw socket TLS handshake). Rust's std has no TLS and no crate
  is available offline, so this shells out to `openssl s_client` /
  `openssl x509` - already a dependency class this project embraces
  (whois, dig, curl are all wrapped the same way).

- **Dependency manager**: unified so all three Python deps (phonenumbers,
  holehe, sherlock) go through the same subprocess presence/import check,
  instead of phonenumbers being special-cased for in-process import.

- **"Python" info row** in Check System became "Rust" (shows this binary's
  own version) - showing a Python interpreter version made no sense once the
  thing running isn't Python anymore.

- The Windows/`os.name != "posix"` guard was dropped - a compiled Linux ELF
  binary can't run on Windows regardless, so the check has nothing to catch.

## Known lower-confidence areas (flagging honestly, not burying this)

- **sqlmap/XSStrike output classification** (`features/active.rs`): the
  original's regex patterns (`.*`, `\b` word boundaries, alternation) were
  hand-converted to explicit char-based matching since no regex crate is
  available. I verified the logic by hand against Python's actual `re`
  semantics (including the "`.` doesn't cross newlines without DOTALL"
  nuance), but this is inherently the riskiest fidelity area in the port -
  worth testing against real sqlmap/XSStrike output specifically.
- **IDNA/Punycode domain validation** (`src/punycode.rs`): implements RFC
  3492 Punycode but not full IDNA2003 "nameprep" Unicode normalization.
  Only matters for non-ASCII domain names; plain ASCII domains (the
  overwhelming majority) are entirely unaffected.
- **`openssl` output parsing**: handles both the old slash-separated
  subject/issuer format (OpenSSL 1.1.1) and the newer comma-separated one
  (OpenSSL 3.x). Still text-parsing a human-readable CLI tool's output,
  which is inherently a little more fragile than a structured API.

## Author

Made by [hamz-dev69](https://github.com/hamz-dev69)

## Project layout

```
src/
  main.rs           entry point, arg parsing, menu loop
  ui.rs              colors, logo, menu box, prompts (Ctrl+C-aware)
  ffi.rs             hand-written POSIX bindings (pty, signals, ioctl)
  proc.rs            process runner: run_command, run_command_pty, Spinner
  deps.rs            venv/pip manager, doctor, logging
  net.rs             PATH/which, outbound-internet check
  text.rs            strip_ansi, domain/URL validation, text utilities
  urlsplit.rs        minimal urlsplit() stand-in
  punycode.rs        RFC 3492 Punycode encoder
  json_lite.rs       minimal flat-JSON reader (for ip-api.com)
  features/
    basic.rs         1-3: Check IP, Locate IP, Check System
    osint.rs         4-6: Email (holehe), Username (sherlock), Phone
    recon.rs         7-10: ExifTool, Subfinder, Headers+SSL, Whois+DNS
    active.rs        11-12: sqlmap, XSStrike
```
