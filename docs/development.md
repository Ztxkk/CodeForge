# Development

## Setup

You need [Rust](https://rustup.rs) 1.94 or newer, a C compiler, Node.js 22.18 or newer, git, and Python 3.11 or
newer for the scripts in `tools` and `benchmarks`.

```sh
(cd dashboard && npm ci && npm run build)
cargo build
cargo test --workspace
```

Without a built dashboard, the program still compiles and the server shows a hint instead.

## Dashboard

```sh
cargo run -p codeforge-cli -- user add admin --role admin
cargo run -p codeforge-cli -- serve           # http://127.0.0.1:8080
cd dashboard && npm run dev                   # http://127.0.0.1:5173, passes /api on to the server
```

`CODEFORGE_URL` makes the development server use another CodeForge server.

## Checks

| Command | |
|---|---|
| `cargo test --workspace` | All Rust tests |
| `cargo clippy --workspace --all-targets -- -D warnings` | Lint |
| `cargo fmt --all --check` | Format |
| `npm test` and `npm run check` in `dashboard` | Logic and types of the dashboard |
| `cargo run -p codeforge-cli -- rules validate` | The examples of all built-in rules |
| `python tools/generate_docs.py --check target/debug/codeforge` | Generated documents are up to date |
| `python benchmarks/run.py run target/release/codeforge` | Speed, memory, and stable results |

The storage tests use SQLite. To run them against PostgreSQL, with a database that may be overwritten:

```sh
CODEFORGE_TEST_DATABASE=postgres://postgres:test@localhost:5432/postgres \
    cargo test -p codeforge-storage -- --test-threads=1
```

## Where the tests are

| What | Where |
|---|---|
| Parsing and lowering of each language | `engine/languages/src/tests.rs` |
| Symbols, calls across files, cycles | `engine/semantic/tests` |
| Control flow, data flow, resources | `engine/flow/tests` |
| Security regressions: vulnerable and safe code for every rule | `tests` of each rule in `engine/rules/packs` |
| Rule format and matching | `engine/rules/src` |
| Whole analyses, cache, suppressions, gate, determinism | `engine/analyzer/tests` |
| Report formats | `reporting/src` |
| Database | `storage/src/tests.rs` |
| API over HTTP | `api/src/tests.rs` |
| Command line, including upload to a real server | `cli/tests` |

## A new language

1. Add the grammar to `engine/languages/Cargo.toml` and the language to `engine/core/src/language.rs`.
2. Implement `Frontend` in `engine/languages/src/<language>.rs`. Most constructs are lowered in `lower.rs`. A
   frontend describes what differs, and states its limits honestly in `capabilities`.
3. Add the resolution of imports in `engine/semantic/src/index.rs`.
4. Add sources, sinks and examples to the rule packs.
5. Run `python tools/generate_docs.py`.

## A new built-in rule

Add it to a pack in `engine/rules/packs` with at least one `bad` and one `good` example, and regenerate the
documents. If it needs code, implement it in `engine/analyzer/src/native.rs` and refer to it with `native`.

## A release

1. Set the version in `Cargo.toml` and `dashboard/package.json`, and complete `CHANGELOG.md`.
2. Run `python tools/third_party.py` if a dependency has changed.
3. Push a tag such as `v0.2.0`. The release workflow tests, builds and publishes the archives.
