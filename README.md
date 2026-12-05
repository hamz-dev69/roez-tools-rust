# ROEZ TOOLS (Rust)

ROEZ TOOLS is a command-line toolkit for Linux. It is written in Rust and is
based on the original Python project, `roez-tools.py`.

It includes 12 tools for system information, OSINT, and network/security
checks. It can also work with external programs such as `holehe`, `sherlock`,
`subfinder`, `exiftool`, `whois`, `dig`, `curl`, `sqlmap`, and `XSStrike`.

The terminal menu and colors are based on the original project. The logo uses
a blue-to-cyan gradient.

> **Use responsibly:** Only run security and scanning tools on systems you own
> or have clear permission to test.

## Features

| Section | Features |
|---|---|
| Basic | Check IP, Locate IP, Check System |
| OSINT | Email lookup, username lookup, phone number information |
| Recon | ExifTool, Subfinder, HTTP headers and SSL, Whois and DNS |
| Security testing | sqlmap and XSStrike |

Some features need extra programs or Python packages. See the setup section
below.

## Requirements

You need:

- Linux, such as Kali Linux or Ubuntu. WSL is supported when running a Linux
  distribution.
- Rust 1.70 or newer, including Cargo.
- Git.
- Python 3 and pip for the managed Python packages.
- External tools required by the features you plan to use.
- OpenSSL for SSL certificate checks.

This project does not use third-party Rust crates. It uses Rust's standard
library and a small amount of Linux system interface code.

## 1. Install Rust

If Rust and Cargo are not installed, run:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

When the installer is finished, load Cargo into your terminal:

```bash
source "$HOME/.cargo/env"
```

Check the installation:

```bash
rustc --version
cargo --version
```

## 2. Download the project

```bash
git clone https://github.com/hamz-dev69/roez-tools-rust.git
cd roez-tools-rust
```

## 3. Build the project

Run:

```bash
cargo build --release
```

When the build succeeds, the program will be created here:

```text
target/release/roez-tools
```

## 4. Set up the Python packages

ROEZ TOOLS uses a private Python environment for these packages:

- `phonenumbers`
- `holehe`
- `sherlock`

Install them by running:

```bash
./target/release/roez-tools --setup
```

To remove and reinstall those managed packages, run:

```bash
./target/release/roez-tools --repair
```

## 5. Check your setup

To check your environment and find missing dependencies or external tools, run:

```bash
./target/release/roez-tools --doctor
```

Some features also need external programs, including ExifTool, Subfinder,
OpenSSL, Whois, dig, sqlmap, and XSStrike. Install the tools you need for your
Linux distribution. The `--doctor` command can help show which ones are
missing.

## 6. Run ROEZ TOOLS

Start the program with:

```bash
./target/release/roez-tools
```

### Optional: Run it from any folder

You can copy the program into `/usr/local/bin`:

```bash
sudo install -m 755 target/release/roez-tools /usr/local/bin/roez-tools
```

After that, you can start it from any folder by typing:

```bash
roez-tools
```

## Build status

ROEZ TOOLS has successfully built in Kali Linux on WSL using
`cargo build --release`. The release binary was created successfully.
The compiler reported 8 warnings. They did not stop the build, but they may
need attention in a future update.

## Notes about this Rust version

Some parts work differently from the original Python project because Rust
and Python handle certain tasks in different ways:

- **Phone number information:** The original version uses Python's
  `phonenumbers` package directly. This version runs a small Python helper
  that uses the same package.
- **SSL checks:** This version uses OpenSSL to connect to a server and read
  its certificate information.
- **Python packages:** `phonenumbers`, `holehe`, and `sherlock` are managed
  through the project's private Python environment.
- **System information:** The Check System feature shows the ROEZ TOOLS
  program version instead of a Python version.
- **Operating system:** This project is made for Linux. It is not a native
  Windows application.

## Known limitations

These parts may need more testing:

- **sqlmap and XSStrike output:** The program reads their text output using
  custom matching code. Different output formats may need extra testing.
- **International domain names:** The Punycode code supports encoding, but it
  does not handle every part of the full IDNA standard. Regular ASCII domain
  names are not affected by this limitation.
- **OpenSSL output:** The program reads text printed by OpenSSL. The format
  can differ between OpenSSL versions.

## Project structure

```text
src/
  main.rs           Program entry point and menu
  ui.rs             Colors, logo, menu, and prompts
  ffi.rs            Linux system interface code
  proc.rs           Runs external programs and shows progress
  deps.rs           Dependency setup and system checks
  net.rs            PATH lookup and internet connection check
  text.rs           Text, domain, and URL helper functions
  urlsplit.rs        URL parsing helper
  punycode.rs        Punycode encoder
  json_lite.rs       Simple JSON reader
  features/
    basic.rs         Check IP, Locate IP, Check System
    osint.rs         Email, username, and phone number tools
    recon.rs         ExifTool, Subfinder, headers/SSL, Whois/DNS
    active.rs        sqlmap and XSStrike integrations
```

## Author

Created by [hamz-dev69](https://github.com/hamz-dev69).

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE)
file for the full license text.
