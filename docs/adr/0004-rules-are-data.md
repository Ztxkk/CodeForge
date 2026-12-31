# 4. Rules are data

**Situation.** Users need rules of their own. Plugins as compiled code would need a stable binary interface,
and would run with all rights.

**Decision.** Rules are YAML with a fixed set of matchers: calls, taint, assignments, annotations, credentials,
regular expressions and tree-sitter queries. Built-in rules use the same format and carry examples that run as
tests. Checks that need an algorithm are implemented in the engine and are available to built-in packs only.
The format has a version.

**Consequences.** Packs are safe to load, easy to review, and can be used on a server. Some rules cannot be
expressed. A language of its own for rules was not built, because the matchers cover the known needs.
