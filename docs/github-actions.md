# GitHub Actions and other build systems

## GitHub Actions

```yaml
name: CodeForge
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write              # to upload the SARIF report

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: Ztxkk/CodeForge@v0.1.2
        with:
          path: .
          arguments: --fail-on high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: codeforge.sarif
```

The findings appear in the tab *Security* and in pull requests. For private repositories, GitHub requires
its Code Security product for that. The job log shows the findings in any case.

The action downloads a release of the repository it belongs to, so it works from the first release on.

| Input | Default | |
|---|---|---|
| `path` | `.` | Directory to analyze |
| `version` | `latest` | Release, for example `v0.1.0` |
| `sarif` | `codeforge.sarif` | Report to write |
| `arguments` | | Further arguments of `codeforge scan` |

## Any other build system

`codeforge scan` asks no questions and tells the result through its exit code: 0 passed, 1 quality gate failed,
2 wrong usage, 3 analysis failed.

```sh
codeforge scan . --no-history -o codeforge.json -o codeforge.html
```

## Only new findings

Keep the JSON report of the main branch, for example as an artifact, and compare with it:

```sh
codeforge scan . --baseline main.json
```

With `new_findings_only = true` in `[gate]`, only findings that are not in the baseline can fail the build.

## Sending reports to a server

Create a token in the settings of the project on your server and store it as a secret:

```yaml
      - run: codeforge scan . --upload https://codeforge.example.com --project shop --with-source
        env:
          CODEFORGE_TOKEN: ${{ secrets.CODEFORGE_TOKEN }}
```

Without `--with-source`, the server gets the report with the code excerpts of the findings, but not the files.
Detected credentials are blanked out in both cases. The commit is taken from the build environment or git.
