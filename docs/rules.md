# Writing rules

Rules are data in YAML files called packs. The built-in rules use the same format, so
[`engine/rules/packs`](../engine/rules/packs) contains many examples.

## A first pack

`rules/team.yaml`:

```yaml
schema: 1
pack: { id: team, name: Team rules, version: 1.0.0 }
rules:
  - id: TEAM-0001
    title: Use the logger
    severity: low
    confidence: high
    category: style
    languages: [python]
    message: "`{callee}` bypasses the log configuration."
    remediation: "Use `logging.getLogger(__name__)`."
    match:
      - call: { callee: [print] }
    tests:
      - language: python
        bad: print("done")
        good: log.info("done")
```

```sh
codeforge rules validate rules/team.yaml
```

This checks the pack and runs its examples: `bad` has to be reported, `good` must not be. Then add the pack
to `codeforge.toml`:

```toml
[rules]
packs = ["rules/team.yaml"]
```

A directory adds all packs in it. On a server, administrators add packs in the dashboard. They apply to all
projects that the server analyzes.

## Fields of a rule

| Field | |
|---|---|
| `id` | Unique across all packs. Choose your own prefix, `CF-` belongs to the built-in rules. |
| `title`, `message`, `remediation` | What it is, what happened here, what to do. |
| `severity` | `info`, `low`, `medium`, `high` or `critical` |
| `confidence` | `low`, `medium` or `high`: how often is a finding right? |
| `assessment` | `confirmed` or `potential` (default). Use `confirmed` only if the match alone proves the problem. |
| `category` | Decides whether the rule counts for security, reliability or maintainability. `codeforge rules list` shows the categories in use. |
| `cwe` | For example `CWE-89` |
| `languages` | Languages the rule applies to |
| `effort` | Minutes to fix one finding, 15 by default |
| `tags` | Free text |
| `paths` | `include` and `exclude` with glob patterns |
| `match` | List of matchers. One of them has to match. |
| `tests` | Examples with `language`, `bad` and `good` |

`message` may contain `{callee}`, `{name}`, `{match}`, `{value}`, `{source}` and `{sink}`. A matcher fills in
the ones it knows.

## Names of functions

`callee` and similar fields contain patterns for names. CodeForge resolves imports and declared types first:
with `import subprocess as sp`, the call `sp.run()` has the name `subprocess.run`.

| Pattern | Matches |
|---|---|
| `eval` | Only the function `eval`, never a method |
| `Statement.executeQuery` | Names that end like this, for example `java.sql.Statement.executeQuery` |
| `*.execute` | `execute` on any object |
| `Files.new*` | `Files.newInputStream` and others |

## Matchers

### `call`

```yaml
match:
  - call:
      callee: [hashlib.new]
      args:
        - { index: 0, matches: "(?i)^(md5|sha1)$" }
```

All conditions of `args` have to hold. A condition selects an argument with `index` (from 0) or `name`, and
then checks one or more of these:

- `matches`: the constant value fits the regular expression.
- `constant: true` or `false`: the value is, or is not, known at compile time.
- `assembled: true`: the string is put together from constant and variable parts.
- `type: [ResponseWriter]`: the argument is a variable declared with one of these types.
- `missing: true`: the argument is not there.

`context` is a regular expression for the name of the surrounding function or the assigned variable.

### `taint`

Follows untrusted data from its source to a dangerous call, through variables, functions and files.

```yaml
match:
  - taint:
      sources: [remote]
      sinks:
        - { calls: [Report.render], args: [0] }
        - { languages: [javascript], assign: ["*.innerHTML"] }
      sanitizers: [Report.escape]
```

`sources` limits the origin: `remote` (requests), `browser` (address, messages) and `local` (arguments,
environment, files). Without it, all count. Findings from local sources are one step less severe. Without
`args`, every argument is dangerous. `names` lists dangerous named arguments, and `receiver: true` makes the
object itself dangerous.

A pack can also add sources, and functions that make data safe for every rule:

```yaml
sources:
  - label: message of the queue
    kind: remote
    languages: [java]
    calls: [QueueClient.receive]
    parameter_annotations: [QueueMessage]
sanitizers:
  - languages: [java]
    calls: [TeamValidator.clean]
```

### `assign`

`target` lists names of variables, members or keys. `matches` and `constant` check the assigned value:

```yaml
match:
  - assign: { target: ["*.verify_mode"], matches: "CERT_NONE" }
```

### `function`

Finds functions that carry an annotation but lack another one, for example routes without a permission:

```yaml
match:
  - function:
      annotated: [PostMapping, PutMapping]
      lacks: [PreAuthorize]
      used_elsewhere: true
```

With `used_elsewhere`, the rule applies only to files in which another function has one of the annotations in
`lacks`.

### `regex`

```yaml
match:
  - regex: { pattern: "INTERNAL-[0-9]{6}", target: string }
```

`target` is `line` (default), `string` or `comment`. `secret: true` keeps the matched text out of all reports.

### `query`

A [tree-sitter query](https://tree-sitter.github.io/tree-sitter/using-parsers/queries/) on the syntax tree. The
node captured as `@match` is reported. `codeforge ast file.py` prints the tree of a file.

```yaml
match:
  - query:
      query: |
        (call_expression
          function: (identifier) @name
          (#eq? @name "alert")) @match
```

Conditions such as `(#eq? …)` belong inside the parentheses of the pattern.

### `credential`

Finds constants that are stored under a name such as `password`. `names` and `except` are regular expressions
for the name.

## Versions

`schema` is the version of the format. CodeForge refuses packs with a version it does not know. `version` in
`pack` is the version of your rules and appears in the reports. A changed pack makes the cache of earlier
results invalid.

There is no plugin interface for compiled code. If a rule cannot be expressed in this format, it has to become
part of the engine; see [ARCHITECTURE.md](../ARCHITECTURE.md).
