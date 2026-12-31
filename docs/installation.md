# Installation

CodeForge is a single program without run-time dependencies. The server also needs `git` 2.37 or
newer to clone repositories.

| System | Tested |
|---|---|
| Windows 10 and 11, x86-64 | Developed on Windows 10. CI runs all tests on Windows Server. |
| Ubuntu, x86-64 | CI runs all tests on the current LTS. |
| Debian 12 and 13, Fedora, Arch Linux, x86-64 | CI runs a scan with the release build in a container. |
| ARM64 | Not tested. Building from source should work. |

## Release binaries

Download the archive for your system from the [latest release](https://github.com/Ztxkk/CodeForge/releases/latest) and check it:

```sh
sha256sum --check codeforge-linux-x86_64.sha256
tar xzf codeforge-linux-x86_64.tar.gz
sudo install codeforge-linux-x86_64/codeforge /usr/local/bin/
codeforge --version
```

On Windows, unpack `codeforge-windows-x86_64.zip` and add its directory to `PATH`. In PowerShell,
`Get-FileHash` prints the checksum to compare.

The Linux binary is built on Ubuntu 22.04 and needs glibc 2.35 or newer.

## From source

You need [Rust](https://rustup.rs) 1.94 or newer, a C compiler, Node.js 22.18 or newer, and git.

| System | Packages |
|---|---|
| Arch Linux | `sudo pacman -S --needed base-devel git nodejs npm rustup` |
| Ubuntu, Debian | `sudo apt install build-essential git`, then Rust from rustup.rs and Node.js from nodejs.org. The packaged versions are too old on some releases. |
| Fedora | `sudo dnf install gcc git nodejs rustup` |
| Windows | Rust from rustup.rs with the Visual Studio Build Tools or a MinGW-w64 toolchain, Node.js, git |

```sh
git clone https://github.com/Ztxkk/CodeForge
cd CodeForge/dashboard
npm ci
npm run build
cd ..
cargo install --locked --path cli
```

The dashboard is embedded in the program, so it has to be built first. Without it, everything else works
and the server explains what is missing.

## Shell

CodeForge prints colors only to a terminal and respects `NO_COLOR`. It never asks questions, so it can run
in scripts.

## Where data goes

| Path | Content |
|---|---|
| `<project>/.codeforge/cache/` | Results of unchanged files. Safe to delete. |
| `<project>/.codeforge/codeforge.db` | Earlier results for `report`, `history` and `dashboard`. |

The directory ignores itself in git. `--no-cache` and `--no-history` avoid it.
