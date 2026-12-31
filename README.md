# CodeForge

**Analyze. Secure. Improve.**

CodeForge is a static analysis and security platform for 13 languages. It parses source code, resolves
symbols, builds control-flow graphs and follows data through functions and files. It reports security
holes, bugs and maintainability problems, each with a rule, a severity, the evidence and a remediation.

One program contains everything: the engine, the command line, a server with a REST API, and the dashboard.

## What it finds

- **Security:** SQL, command, code, path, LDAP and template injection, cross-site scripting, unsafe
  deserialization, server-side request forgery, open redirects, hardcoded credentials, weak cryptography,
  insecure configuration, missing validation, authentication and authorization, and dependencies with
  known vulnerabilities (on request, through [OSV](https://osv.dev)).
- **Reliability:** resource leaks, use after free, unreachable code, dead stores, swallowed exceptions,
  conditions that are always the same, and similar mistakes.
- **Maintainability:** complexity, long functions and files, duplicated code, unused variables and imports,
  circular dependencies.

`codeforge rules list` shows all [built-in rules](docs/rule-reference.md). You can
[add your own](docs/rules.md) in YAML.

## Languages

Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua and SQL.

They are not supported equally well. SQL, for example, is only checked on its syntax tree.
[The support matrix](docs/languages.md) shows what works for each language and what does not.

## Install

You need 64-bit Windows or Linux and nothing else.

### Windows

1. Download `codeforge-windows-x86_64.zip` from the [latest release](https://github.com/Ztxkk/CodeForge/releases/latest) and unpack it, for example
   to `C:\Tools`.
2. Open PowerShell in the unpacked folder: hold Shift, right-click the folder, *Open PowerShell window here*.
3. Try it:

```powershell
.\codeforge.exe --version
.\codeforge.exe scan C:\path\to\your\project
.\codeforge.exe dashboard C:\path\to\your\project
```

Windows may warn because the program is not signed. *More info*, *Run anyway* starts it. To use `codeforge` everywhere,
add the folder to `PATH`:

```powershell
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$PWD", "User")
```

### Linux

```sh
curl -LO https://github.com/Ztxkk/CodeForge/releases/latest/download/codeforge-linux-x86_64.tar.gz
curl -LO https://github.com/Ztxkk/CodeForge/releases/latest/download/codeforge-linux-x86_64.sha256
sha256sum --check codeforge-linux-x86_64.sha256
tar xzf codeforge-linux-x86_64.tar.gz
sudo install codeforge-linux-x86_64/codeforge /usr/local/bin/

codeforge scan ./project
codeforge dashboard ./project
```

[Installation](docs/installation.md) lists the tested systems and explains how to build CodeForge yourself.

## Analyze your own projects

Any folder with source code works: an app, a website, a game script, or a Minecraft plugin. CodeForge only reads the files.
It never runs them, and it is not a virus scanner. It needs source code, so it cannot analyze a finished `.jar` or `.exe`.

**On your computer.** Nothing leaves it.

```sh
codeforge scan ./project                     # analyze, result in the terminal
codeforge scan ./project --security          # security rules only
codeforge scan ./project --language java     # one language
codeforge report ./project --format html -o report.html
codeforge dashboard ./project                # explore the result in the browser
codeforge config init                        # write a commented codeforge.toml
```

**On a CodeForge server.** Sign in, choose *Add project*, then a public Git repository or a folder on your computer.
The browser sends the source files and lists of dependencies, and leaves everything else where it is.

A finding looks like this:

```text
app.py
  3:1       critical OS command injection  CF-S0102
            Untrusted data (HTTP request data) reaches the command executed by `os.system`. ...
```

| Exit code | Meaning |
|---:|---|
| 0 | The quality gate passed |
| 1 | The quality gate failed |
| 2 | The command line, the configuration or a rule is wrong |
| 3 | The analysis could not be completed |

Reports are available as JSON, SARIF 2.1.0, HTML, CSV and Markdown.

## In a build

```yaml
- uses: Ztxkk/CodeForge@v0.1.0
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: codeforge.sarif
```

See [GitHub Actions](docs/github-actions.md) for the details, baselines and other build systems.

## Your own server

`codeforge serve` hosts the dashboard with accounts, analyzes public repositories and uploaded folders, and receives
reports from builds. Everybody can register if you allow it. It keeps its data in SQLite or PostgreSQL. [The deployment guide](docs/deployment.md) describes a
server with Docker Compose and https.

## Limits

- CodeForge reads source code. It does not run or compile it, does not expand C macros, and does not see
  what frameworks do at run time. It misses problems, and some of its findings are wrong. Findings are
  marked as *confirmed* or *potential* and carry a confidence.
- It does not measure test coverage.
- The release binaries are for x86-64 Windows and Linux. Nothing in the code depends on the processor,
  but ARM64 has not been tested.
- Projects belong to one member or to all administrators. They cannot be shared with single users.
- The server clones public repositories only. Upload private code as a folder, or analyze it in your build.

## Documentation

| | |
|---|---|
| [Installation](docs/installation.md) | [Configuration](docs/configuration.md) |
| [Languages](docs/languages.md) | [Built-in rules](docs/rule-reference.md) |
| [Writing rules](docs/rules.md) | [GitHub Actions](docs/github-actions.md) |
| [Deployment](docs/deployment.md) | [REST API](docs/api.md) |
| [Architecture](ARCHITECTURE.md) | [Development](docs/development.md) |
| [Pterodactyl](docs/pterodactyl.md) | [Changelog](CHANGELOG.md) |
| [Benchmarks](docs/benchmarks.md) | [Decisions](docs/adr/README.md) |
| [Security](SECURITY.md) | [Contributing](CONTRIBUTING.md) |

## License

Copyright 2026 ZTXk. CodeForge is open source under the [Apache License 2.0](LICENSE): you may use, change and share it,
also commercially, if you keep the license and the copyright notice. It comes without warranty.

The licenses of the libraries inside of it are in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
