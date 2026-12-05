# ROEZ TOOLS (Rust)

A Linux command-line toolkit rewritten in Rust from the original Python
`roez-tools.py` project. It keeps the original menu, color scheme, and 12
features as closely as possible. The logo gradient has been changed from
orange/red to blue-to-cyan.

The project wraps external utilities including `holehe`, `sherlock`,
`subfinder`, `exiftool`, `whois`, `dig`, `curl`, `sqlmap`, and `XSStrike`.

## Features

The 12 menu features are grouped in the source as follows:

| Group | Features |
|---|---|
| Basic | Check IP, Locate IP, Check System |
| OSINT | Email lookup (`holehe`), username lookup (`sherlock`), phone number lookup |
| Recon | ExifTool, Subfinder, HTTP headers and SSL, Whois and DNS |
| Active testing | `sqlmap`, `XSStrike` |

Only use security-testing features against systems you own or have explicit
permission to test.

## Requirements

- Linux (including WSL distributions such as Kali or Ubuntu)
- Rust and Cargo (Rust 1.70 or newer)
- The external utilities required by the features you want to use
- `openssl` for SSL certificate checks
- Python and `pip` for the managed virtual environment used by
  `phonenumbers`, `holehe`, and `sherlock`

There are **no crates.io dependencies**. The Rust code uses the standard
library and hand-written POSIX FFI bindings in `src/ffi.rs`.

## Install Rust

If Rust and Cargo are not installed yet, install them with `rustup`:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

Check the installation:

```bash
rustc --version
cargo --version
```

## Build

Clone the repository and compile the release binary:

```bash
git clone https://github.com/hamz-dev69/roez-tools-rust.git
cd roez-tools-rust
cargo build --release
```

The build output is:

```text
target/release/roez-tools-rust
```

## Run

From the repository directory:

```bash
./target/release/roez-tools-rust
```

The binary also supports these command-line options:

```bash
./target/release/roez-tools-rust --setup
./target/release/roez-tools-rust --repair
./target/release/roez-tools-rust --doctor
```

- `--setup` installs the managed Python dependencies (`phonenumbers`,
  `holehe`, and `sherlock`) into the project's private virtual environment.
- `--repair` forces a clean reinstall of those managed dependencies.
- `--doctor` checks the environment, dependencies, and external tools.

## Install globally (optional)

To run the program from any directory:

```bash
sudo install -m 755 target/release/roez-tools /usr/local/bin/roez-tools-rust
```

Then launch it with:

```bash
roez-tools-rust
```

## Build status

The project has been successfully compiled with `cargo build --release` in
Kali Linux on WSL. The build completed and produced `target/release/roez-tools`.
The compiler reported 8 warnings; these did not prevent the release binary
from being generated. The warnings should still be reviewed and addressed.

## Implementation notes

Some features required adaptations for the language change:

- **Phone number OSINT:** the original Python version imports `phonenumbers`
  in-process. The Rust version invokes the same package through a small
  embedded probe script in `features/osint.rs`.
- **SSL certificate check:** Rust's standard library does not provide a TLS
  client API. The Rust version calls `openssl s_client` and `openssl x509`
  to perform and inspect the certificate connection.
- **Dependency manager:** `phonenumbers`, `holehe`, and `sherlock` are checked
  and managed through the same subprocess-based virtual-environment workflow.
- **System information:** the Check System menu displays the Rust binary's
  version instead of a Python interpreter version.
- **Platform:** this is a Linux-targeted program. The original Python
  POSIX-platform guard is unnecessary for the compiled Linux executable.

## Known limitations and areas to test

- **`sqlmap`/`XSStrike` output classification:** the original regular
  expressions were converted to character-based matching without adding a
  regex crate. Test this against representative output from both tools.
- **IDNA/Punycode:** `src/punycode.rs` implements RFC 3492 Punycode encoding,
  but not the full IDNA2003 name-preparation and Unicode-normalization process.
  Plain ASCII domain names are unaffected by this limitation.
- **OpenSSL output parsing:** certificate subject and issuer parsing supports
  common OpenSSL 1.1.1 and OpenSSL 3.x output formats, but parsing human-readable
  command output can be more fragile than using a structured API.

## Project structure

```text
src/
  main.rs           entry point, argument parsing, menu loop
  ui.rs             colors, logo, menu box, prompts (Ctrl+C-aware)
  ffi.rs            POSIX bindings (pty, signals, ioctl)
  proc.rs           process runner and spinner
  deps.rs           virtual-environment/dependency manager, doctor, logging
  net.rs             PATH lookup and outbound-internet check
  text.rs            ANSI stripping, domain/URL validation, text utilities
  urlsplit.rs        minimal urlsplit() implementation
  punycode.rs        RFC 3492 Punycode encoder
  json_lite.rs       minimal flat-JSON reader
  features/
    basic.rs         Check IP, Locate IP, Check System
    osint.rs         Email, username, and phone number OSINT
    recon.rs         ExifTool, Subfinder, headers/SSL, Whois/DNS
    active.rs        sqlmap and XSStrike integrations
```
