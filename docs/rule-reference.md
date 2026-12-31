# Built-in rules

This list is written by `tools/generate_docs.py`. `codeforge rules show <id>` prints the explanation, the remediation and examples of a rule.

## Security

48 rules.

| Rule | Title | Severity | Certainty | Found through | Weakness | Languages |
|---|---|---|---|---|---|---|
| CF-S0101 | SQL injection | critical | confirmed | data flow | CWE-89 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, Rust, C, C++, Lua |
| CF-S0102 | OS command injection | critical | confirmed | data flow | CWE-78 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, Rust, C, C++, Lua |
| CF-S0103 | Code injection | critical | confirmed | data flow | CWE-95 | Java, Kotlin, Python, JavaScript, TypeScript, C#, PHP, Lua |
| CF-S0104 | Path traversal | high | confirmed | data flow | CWE-22 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, Rust, C, C++ |
| CF-S0105 | Server-side request forgery | high | confirmed | data flow | CWE-918 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP |
| CF-S0106 | LDAP or XPath injection | high | confirmed | data flow | CWE-90 | Java, Kotlin, Python, C#, PHP |
| CF-S0107 | Open redirect | medium | confirmed | data flow | CWE-601 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP |
| CF-S0108 | Server-side template injection | critical | confirmed | data flow | CWE-1336 | Python, JavaScript, TypeScript, Java, Kotlin, PHP |
| CF-S0109 | Console command with untrusted input | high | confirmed | data flow | CWE-77 | Java, Kotlin |
| CF-S0110 | SQL statement assembled from variables | medium | potential | calls | CWE-89 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP |
| CF-S0111 | Shell command assembled from variables | medium | potential | calls | CWE-78 | Python, JavaScript, TypeScript, PHP, Java, Kotlin, Go, Lua, C, C++ |
| CF-S0201 | Cross-site scripting | high | confirmed | data flow | CWE-79 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP |
| CF-S0202 | HTML assembled from variables | medium | potential | calls, syntax tree | CWE-79 | JavaScript, TypeScript |
| CF-S0203 | Automatic HTML escaping disabled | medium | potential | calls | CWE-79 | Python, C#, PHP |
| CF-S0301 | Deserialization of untrusted data | critical | confirmed | data flow | CWE-502 | Java, Kotlin, Python, JavaScript, TypeScript, PHP, C# |
| CF-S0302 | Unsafe deserialization API | high | potential | calls | CWE-502 | Java, Kotlin, Python, C# |
| CF-S0401 | Weak hash algorithm | medium | confirmed | calls | CWE-328 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, Rust, C, C++ |
| CF-S0402 | Weak or misused cipher | high | confirmed | calls, assignments, calls | CWE-327 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, C, C++ |
| CF-S0403 | Predictable random numbers for a security value | high | potential | calls | CWE-338 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, C, C++ |
| CF-S0404 | TLS certificate verification disabled | high | confirmed | calls, assignments, calls, syntax tree | CWE-295 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, Rust, C, C++ |
| CF-S0405 | Constant key or initialization vector | high | confirmed | syntax tree, calls | CWE-321 | Java, Kotlin, Python, JavaScript, TypeScript, C# |
| CF-S0406 | Obsolete TLS or SSL version | medium | confirmed | calls, assignments | CWE-327 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go |
| CF-S0407 | Short asymmetric key | medium | confirmed | calls, assignments | CWE-326 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go |
| CF-S0501 | Hardcoded credential | high | potential | credential heuristics | CWE-798 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, Rust, C, C++, Lua |
| CF-S0502 | Credential of a known service | critical | confirmed | text pattern | CWE-798 | all |
| CF-S0503 | Private key in source code | critical | confirmed | text pattern | CWE-321 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, Rust, C, C++, Lua |
| CF-S0504 | Credentials in a connection string | high | potential | text pattern | CWE-798 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, Rust, Lua |
| CF-S0505 | Password in SQL statement | high | confirmed | text pattern | CWE-798 | SQL |
| CF-S0601 | Unbounded copy into a buffer | high | potential | calls | CWE-120 | C, C++ |
| CF-S0602 | Variable format string | high | potential | calls | CWE-134 | C, C++ |
| CF-S0603 | Insecure temporary file | medium | confirmed | calls | CWE-377 | C, C++, Python, PHP, Java, Kotlin |
| CF-S0605 | Class name controlled by user input | high | confirmed | data flow | CWE-470 | Java, Kotlin, C#, Python, PHP |
| CF-S0701 | Debug mode enabled | medium | potential | calls, assignments, calls | CWE-489 | Python, PHP |
| CF-S0702 | Cross-origin requests allowed from everywhere | medium | potential | calls, assignments, syntax tree, calls, syntax tree | CWE-942 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP |
| CF-S0703 | Protection against request forgery disabled | medium | potential | calls, syntax tree, declarations, assignments, declarations | CWE-352 | Java, Kotlin, Python, C# |
| CF-S0704 | Cookie without protective attributes | low | potential | calls, assignments, calls | CWE-614 | Java, Kotlin, Python, JavaScript, TypeScript, C#, PHP |
| CF-S0706 | File permissions for everyone | medium | confirmed | calls | CWE-732 | Python, JavaScript, TypeScript, Go, PHP, C, C++ |
| CF-S0708 | Excessive database privileges | medium | potential | text pattern | CWE-250 | SQL |
| CF-S0709 | XML parser resolves external entities | high | potential | engine check, calls, assignments | CWE-611 | Java, Kotlin, Python, C#, PHP |
| CF-S0801 | Dependency with a known vulnerability | high | confirmed | engine check | CWE-1395 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, Rust |
| CF-S0901 | Request body without validation | low | potential | declarations | CWE-20 | Java, Kotlin |
| CF-S0902 | Mass assignment of request data | medium | confirmed | data flow | CWE-915 | JavaScript, TypeScript, Python, PHP |
| CF-S0903 | Regular expression built from user input | medium | confirmed | data flow | CWE-1333 | Java, Kotlin, Python, JavaScript, TypeScript, C# |
| CF-S1001 | Token signature not verified | critical | confirmed | calls, syntax tree, calls | CWE-347 | Python, JavaScript, TypeScript, Java, Kotlin, Go |
| CF-S1002 | Token signed with a constant key | high | confirmed | calls | CWE-798 | Python, JavaScript, TypeScript, Java, Kotlin |
| CF-S1003 | Password compared in clear text | medium | potential | engine check | CWE-256 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP |
| CF-S1101 | State-changing endpoint without authorization | medium | potential | declarations | CWE-862 | Java, Kotlin, C#, Python |
| CF-S1102 | All requests permitted | medium | potential | calls | CWE-862 | Java, Kotlin |

## Reliability

19 rules.

| Rule | Title | Severity | Certainty | Found through | Weakness | Languages |
|---|---|---|---|---|---|---|
| CF-R0101 | Resource is not released | medium | confirmed | engine check | CWE-772 | Java, Kotlin, Python, C#, Go, C, C++, PHP, Lua |
| CF-R0102 | Memory used after it was freed | critical | confirmed | engine check | CWE-416 | C, C++ |
| CF-R0103 | Memory freed twice | high | confirmed | engine check | CWE-415 | C, C++ |
| CF-R0201 | Variable assigned to itself | medium | confirmed | engine check | CWE-480 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-R0202 | Identical operands | medium | confirmed | engine check | CWE-1025 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-R0203 | Branches with identical code | medium | confirmed | engine check |  | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-R0204 | Assignment inside a condition | medium | potential | engine check | CWE-481 | C, C++, JavaScript, TypeScript, PHP |
| CF-R0205 | Condition repeated in the same chain | medium | confirmed | engine check | CWE-561 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-R0206 | Strings compared by reference | medium | confirmed | engine check | CWE-597 | Java |
| CF-R0207 | Mutable default argument | medium | confirmed | engine check |  | Python |
| CF-R0208 | Return inside finally | medium | confirmed | engine check | CWE-584 | Java, Kotlin, Python, JavaScript, TypeScript |
| CF-R0209 | Duplicate key in literal | medium | confirmed | engine check | CWE-694 | Python, JavaScript, TypeScript, PHP, Lua |
| CF-R0210 | equals without hashCode | medium | confirmed | engine check | CWE-581 | Java |
| CF-R0211 | Function always calls itself | high | confirmed | engine check | CWE-674 | Java, Kotlin, Python, JavaScript, TypeScript, C#, Go, PHP, Lua, C |
| CF-R0212 | Comparison with NaN | medium | confirmed | engine check |  | Java, Kotlin, JavaScript, TypeScript, Python, C#, Go |
| CF-R0301 | Exception silently ignored | medium | confirmed | engine check | CWE-390 | Java, Kotlin, Python, JavaScript, TypeScript, C#, C++, PHP |
| CF-R0303 | Expected exception ignored without explanation | low | potential | engine check | CWE-390 | Java, Kotlin, Python, JavaScript, TypeScript, C#, C++, PHP |
| CF-R0302 | Overly broad exception handler | low | confirmed | engine check | CWE-396 | Python, Java, Kotlin |
| CF-R0401 | DELETE or UPDATE without WHERE | high | potential | syntax tree |  | SQL |

## Maintainability

19 rules.

| Rule | Title | Severity | Certainty | Found through | Weakness | Languages |
|---|---|---|---|---|---|---|
| CF-M0101 | Unused variable | low | confirmed | engine check | CWE-563 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0102 | Unused import | info | confirmed | engine check |  | Java, Kotlin, Python, JavaScript, TypeScript, PHP |
| CF-M0103 | Unused private function | low | confirmed | engine check | CWE-561 | Java, Kotlin, Python, JavaScript, TypeScript, C, C#, Go, PHP, Lua |
| CF-M0104 | Assigned value is never used | low | confirmed | engine check | CWE-563 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0201 | Unreachable code | medium | confirmed | engine check | CWE-561 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0301 | High cyclomatic complexity | medium | confirmed | engine check | CWE-1121 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0302 | High cognitive complexity | medium | confirmed | engine check |  | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0303 | Long function | low | confirmed | engine check | CWE-1080 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0304 | Too many parameters | low | confirmed | engine check | CWE-1064 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0305 | Deeply nested code | low | confirmed | engine check | CWE-1124 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0306 | Large file | low | confirmed | engine check | CWE-1080 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0307 | Type with too many methods | low | confirmed | engine check | CWE-1093 | Java, Kotlin, Python, JavaScript, TypeScript, C++, C#, Go, Rust, PHP |
| CF-M0401 | Duplicated code | low | confirmed | engine check | CWE-1041 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0501 | Circular dependency | medium | confirmed | engine check | CWE-1047 | Java, Kotlin, Python, JavaScript, TypeScript, C, C++, C#, Go, Rust, PHP, Lua |
| CF-M0601 | Open TODO comment | info | confirmed | text pattern | CWE-546 | all |
| CF-M0602 | Debugging statement left in the code | low | confirmed | calls | CWE-489 | JavaScript, TypeScript, Python, PHP |
| CF-M0603 | Comparison with type conversion | info | confirmed | engine check | CWE-1025 | JavaScript, TypeScript |
| CF-M0604 | Comparison with None by equality | info | confirmed | engine check |  | Python |
| CF-M0605 | SELECT of all columns | info | confirmed | syntax tree |  | SQL |
