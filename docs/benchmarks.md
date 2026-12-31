# Benchmarks

`benchmarks/run.py` analyzes real projects in fixed versions without a cache, with one thread, with a full
cache, and after changing the largest file. It also checks that all runs report the same findings.

```sh
cargo build --release -p codeforge-cli
python benchmarks/run.py fetch
python benchmarks/run.py run target/release/codeforge
```

`--path name=directory` measures your own project instead.

## Results

Version 0.1.0 on Windows 10 with 16 threads. The best of three runs, including the start of the program:

| Project | Files | Lines of code | No cache | One thread | Cached | One file changed | Lines per second | Memory |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| flask 3.1.3 | 85 | 13,648 | 0.17 s | 0.41 s | 0.06 s | 0.11 s | 79,346 | 61 MB |
| express 5.2.1 | 142 | 15,603 | 0.12 s | 0.40 s | 0.07 s | 0.12 s | 134,844 | 38 MB |
| gin 1.11.0 | 94 | 16,139 | 0.14 s | 0.39 s | 0.06 s | 0.15 s | 116,352 | 43 MB |
| Python 3.13 standard library | 697 | 262,094 | 0.86 s | 4.95 s | 0.26 s | 0.33 s | 303,128 | 125 MB |

`corpora.toml` also names gson, redis and django, which have not been measured for this table.

The figures are for comparing versions of CodeForge on the same machine. They say nothing about other tools.
