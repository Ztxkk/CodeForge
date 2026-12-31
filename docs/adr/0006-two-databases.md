# 6. SQLite and PostgreSQL through the same queries

**Situation.** The command line needs local storage without a server. A team server should be able to use
PostgreSQL.

**Decision.** `storage` uses one schema and one set of queries in the subset of SQL that both understand,
through the `Any` driver of sqlx. The tests run with both databases. Numbers that are filtered or sorted by are
columns, the rest of a report is stored as JSON.

**Consequences.** `codeforge dashboard` and `codeforge serve` share all code. Special features such as full-text
search of PostgreSQL are not used. Queries are checked by tests and not at compile time.
