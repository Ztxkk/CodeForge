# 5. The API is written in Rust, not in Go

**Situation.** Go was considered for the API. The API has to run analyses, load rules, render reports and read
the report format, all of which exist in Rust.

**Decision.** The API is a crate of the workspace and calls the engine directly. There is no Go code.

**Consequences.** There is one language less, one process less, and no interface between API and engine that
could drift apart. An analysis that crashes could affect the server. Failures are therefore caught per
analysis, and memory is limited by the container.
