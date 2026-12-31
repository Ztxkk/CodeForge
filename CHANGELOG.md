# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com). Versions follow
[Semantic Versioning](https://semver.org); before 1.0, minor versions may break compatibility.

## 0.1.2 - 2026-12-31

- The Windows program starts without the Visual C++ Redistributable
- Clients that the server refuses always see the reason

## 0.1.0 - 2026-12-31

First version.

- Engine with syntax, symbols, control flow and data flow for Java, Kotlin, Python, JavaScript, TypeScript, C,
  C++, C#, Go, Rust, PHP and Lua, and syntax rules for SQL
- 86 built-in rules, own rules in YAML packs
- Cache for unchanged files
- Reports as JSON, SARIF, HTML, CSV and Markdown, baselines and quality gate
- Known vulnerabilities of dependencies through OSV, on request
- Command line, local dashboard, and a server with accounts, REST API, SQLite and PostgreSQL
- Folders of a computer can be analyzed in the browser. Their files are read, never run
- Open registration with own projects for members, privacy policy, terms, and an administration that finds, blocks
  and deletes users
- Input of players in Minecraft plugins (Bukkit, Spigot, Paper, BungeeCord) counts as untrusted
- GitHub Action, container image, Compose file and Pterodactyl egg
