# Contributing

Bug reports, rules, languages and corrections of the documentation are welcome.

## Reporting a wrong or missing finding

Open an issue with the smallest piece of code that shows it, the id of the rule, and the output of
`codeforge --version`. For vulnerabilities in CodeForge itself, see [SECURITY.md](SECURITY.md).

## Changing something

1. For larger changes, open an issue first, so that the direction is clear before you invest time.
2. [Set up the project](docs/development.md) and run its checks before you open a pull request. CI runs the
   same ones on Windows and Linux.
3. Every change of behavior needs a test that fails without it. A rule needs an example that is reported and a
   similar one that is not.
4. Add an entry to [CHANGELOG.md](CHANGELOG.md) if users notice the change.

## Principles

- **No claims without proof.** Documentation, capabilities and figures describe what has been tested.
- **No silent failures.** What could not be analyzed appears in the report.
- **A false alarm costs trust.** If a rule is right only sometimes, it is `potential` and has a lower confidence.
- **The same input gives the same output.** Nothing may depend on threads, time or the order in a hash map.
- **Little code, few dependencies.** A new dependency needs a reason that is worth its maintenance.

Contributions are published under the [Apache License 2.0](LICENSE).
