# 3. Facts per file, findings per project

**Situation.** Vulnerabilities often span several files. Analyzing everything again after each change is too slow.

**Decision.** The expensive step looks at one file alone and produces compact facts, for example "the first
parameter reaches `os.system`". A fast second step combines the facts of all files. Only the first step is
cached, with a key made of content, rules, thresholds and engine version.

**Consequences.** No invalidation across files is necessary, so a cached result cannot be wrong because
another file has changed. The second step always runs for the whole project. Its share is small: a project with
262,000 lines takes 0.9 s without and 0.3 s with a cache. The first step cannot use knowledge from other files,
for example a type that is declared elsewhere.
