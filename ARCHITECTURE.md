# Architecture

CodeForge is a Rust workspace that builds one program, and a React application embedded in it.

```text
                 cli ──────────────┐
                  │                │
                 api ── dashboard  │        dashboard: only talks to the REST API
                  │                │
     storage ─────┤                │
        │         │                │
     reporting    │                │
        └──── engine/analyzer ─────┘
                  │
     rules ── flow ── semantic ── languages ── ir ── core
     dependencies
```

| Part | Task |
|---|---|
| `engine/core` | Languages, positions, findings, configuration, finding source files |
| `engine/ir` | Intermediate representation that all languages share |
| `engine/languages` | One frontend per language: tree-sitter grammar and lowering to the IR |
| `engine/semantic` | Scopes, symbols, names of calls, imports, index of the project, dependency graph |
| `engine/flow` | Control-flow graphs, liveness, taint inside and between functions, resources |
| `engine/rules` | Rule packs: format, validation, matching |
| `engine/dependencies` | Manifests, lock files, and the query to OSV |
| `engine/analyzer` | Pipeline, cache, native checks, metrics, duplicates, quality gate, report |
| `reporting` | Report formats |
| `storage` | Projects, analyses, findings, users in SQLite or PostgreSQL |
| `api` | REST API, sessions, background analyses, delivery of the dashboard |
| `cli` | Command line |

Each part has its own tests and depends only on parts below it. The engine knows nothing about databases, the
network (except for the query to OSV, on request) or the dashboard.

## An analysis

1. **Discovery** lists source files and manifests, and respects `.gitignore` and the exclusions.
2. **Each file by itself**, in parallel. The source is parsed and lowered to the IR. Names are resolved,
   control-flow graphs are built, and the rules and native checks run. For taint analysis, this step
   produces no findings but *facts* about each function: which parameter reaches which call, what is returned.
3. **The project as a whole.** An index connects imports, types and calls. Facts are combined along the calls,
   and each source is followed to the sinks it reaches. Dependencies, cycles and duplicated code are
   determined here too.
4. **Findings** get their position, excerpt, evidence and fingerprint. Exclusions, ratings and the quality gate
   are applied.

The result of step 2 is small and does not refer to other files. It is cached with a hash of the content, the
rules, the thresholds and the version of the engine. When one file changes, only this file is analyzed again,
and the steps 3 and 4 run for the whole project.

## The intermediate representation

The IR is a tree of functions, statements and expressions that stays close to the source. A construct without a
counterpart in the IR becomes an expression that keeps its operands, so that data still flows through it. SQL
has no IR. Its rules work on the syntax tree and the text.

Flow analyses exist once, for all languages. A new language needs a frontend and rules, but no analysis of its
own.

## Precision

- Inside a function, the taint analysis respects the order of statements and joins branches. Between functions,
  it uses summaries and does not distinguish calling contexts beyond parameters.
- Calls are resolved by name, imports, declared types and number of arguments. If more than eight functions are
  possible, the call counts as unknown.
- Unknown calls pass taint from their arguments to their result. Known sanitizers and conversions stop it.
- Fields are tracked by class and name, not by object.
- Every bound that keeps the analysis finite is a constant with an explanation in the code.

## Same input, same output

The report does not depend on the number of threads or the cache. Collections with a random order are sorted
before they influence a result. Tests and the benchmark compare runs. Only the time of the analysis and its
duration differ.

A fingerprint identifies a finding by its rule, its file and the code at its position, but not by the line
number. That is how a finding is recognized in a baseline and in the next analysis. If the file is renamed or the
code itself changes, it counts as a new finding.

## Errors

A file that cannot be read or parsed completely becomes a diagnostic in the report, and the analysis goes on.
Errors in the configuration or in rules stop it before anything is analyzed. The exit codes distinguish a
failed quality gate from a failed analysis.

## The server

- Every user, session, token and project is stored in the database. Passwords are stored as Argon2 hashes,
  tokens and session keys only as hashes.
- Analyses run one after the other in the background. If the server is stopped during an analysis, that
  analysis is marked as failed at the next start.
- A repository is fetched with git into a working directory. [SECURITY.md](SECURITY.md) describes the limits.
- The dashboard has no privileged access. It uses the same API as everybody else.

## Extending it

| What | How |
|---|---|
| Rules, sources, sanitizers | YAML packs, without a new build: [docs/rules.md](docs/rules.md) |
| Languages | A `Frontend` in `engine/languages` |
| Report formats | A function in `reporting` that turns a `Report` into text |
| Other tools | The JSON report and the REST API |

Decisions and their reasons are in [docs/adr](docs/adr/README.md).
