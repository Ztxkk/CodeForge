# Security

## Reporting a vulnerability

Please do not open a public issue. Use [*Report a vulnerability*](https://github.com/Ztxkk/CodeForge/security/advisories/new).
Describe how to reproduce the problem and which version you use.

Only the latest release receives fixes.

A security problem in *your* code that CodeForge misses is not a vulnerability of CodeForge, but a report with an
example is welcome as an issue.

## What CodeForge does with your code

- It reads files and never executes, compiles or imports anything from the analyzed project.
- The command line makes network connections only in two cases: `--audit-dependencies` sends names and versions
  of packages to `api.osv.dev`, and `--upload` sends the report to the server you name.
- Credentials that a rule detects are blanked out in every report and in uploaded source code. Credentials that
  no rule recognizes are not.
- The project configuration can name rule packs. Their paths are read with the rights of the user who runs the
  scan. A server refuses packs from outside of the repository.

## The server

Untrusted input reaches the server as requests, uploaded reports and repositories.

- **Sign-in:** passwords are hashed with Argon2id. Failed attempts are limited per address and per
  account, passwords that are easy to guess are refused, and answers do not tell whether an account exists.
  Sessions end after 14 days, and when the password changes. Cookies are `HttpOnly`, `Secure` and `SameSite=Strict`, and
  changing requests from other sites are refused.
- **Accounts:** members reach their own projects only. Everything else looks as if it did not exist. Administrators
  can block accounts and IP addresses.
- **Folders:** uploaded files are only read, never run, and deleted after the analysis. Malicious code in them is just
  text. A path that leads out of the folder, or a configuration that names files of the server, is an attack: the
  server stops and says so.
- **Repositories:** only public ones over https. Addresses in private networks are refused, and the connection
  is pinned to the checked address. No submodules, no hooks. Size and time are limited.
- **Pages:** a strict Content-Security-Policy allows scripts and styles from the server itself only.
- **Resources:** one analysis at a time, with limits for file size, request size and waiting analyses. Projects of
  members have lower limits, also for time and storage.

Known limits:

- Viewers and administrators see every project, also those of members.
- Registration tells whether a user name is taken. Email addresses are not verified.
- There is no second factor and no single sign-on.
- Many attackers with many addresses can still keep the server busy. There is no captcha.
- Parsers are C code from the tree-sitter project. A bug in them could be exploited with a crafted file. The
  container therefore runs without privileges, and you should not run the server as root.
