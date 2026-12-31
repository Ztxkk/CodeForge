# 2. One intermediate representation for all languages

**Situation.** 13 languages need control-flow and data-flow analysis. A separate analysis for each would be 13
times the work and 13 times the mistakes. Using the compilers of the languages would require installing them
and being able to build each project.

**Decision.** tree-sitter grammars parse all languages. Frontends lower the syntax trees to a shared
representation, and all flow analyses work on it alone.

**Consequences.** An improvement helps all languages at once, and projects do not have to compile. The price is
precision: there is no full type information, C macros stay unexpanded, and peculiarities of a language can
get lost. The support matrix states this for each language. SQL does not fit into the representation and has
rules on the syntax tree only.
