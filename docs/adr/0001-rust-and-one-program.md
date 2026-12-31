# 1. Rust and one program

**Situation.** The engine has to be fast, use little memory, and run on Windows and Linux without installing
anything else. Command line, server and dashboard should be usable separately.

**Decision.** Everything is a Rust workspace that builds one program. The parts are libraries with one-way
dependencies. The built dashboard is embedded. `unsafe` code is forbidden in the workspace.

**Consequences.** Installing means copying one file, and all parts always fit together. The program contains
server code that many users of the command line never need. The grammars are C code, so building needs a C
compiler. Python is used only for scripts around the project.
