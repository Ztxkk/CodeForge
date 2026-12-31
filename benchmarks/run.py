"""Measures how long CodeForge needs for real projects, and whether its results are stable.

    python benchmarks/run.py fetch                      clone the projects of corpora.toml
    python benchmarks/run.py run target/release/codeforge
    python benchmarks/run.py run target/release/codeforge --path mine=/some/directory

Every project is analyzed without a cache, with a full cache, and after one file has changed.
The best of several runs counts: everything slower was slowed down by something else.
"""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS = HERE / "corpus"
RESULTS = HERE / "results"


def fetch(only):
    for entry in tomllib.loads((HERE / "corpora.toml").read_text(encoding="utf-8"))["corpus"]:
        target = CORPUS / entry["name"]
        if (only and entry["name"] not in only) or target.exists():
            continue
        clone = ["git", "-c", "advice.detachedHead=false", "clone", "--quiet", "--depth", "1"]
        subprocess.run([*clone, "--branch", entry["tag"], entry["url"], target], check=True)
        print(f"{entry['name']} {entry['tag']}")


def peak_memory(process):
    """Highest memory use of a finished process in bytes."""
    if sys.platform != "win32":
        _, _, usage = os.wait4(process.pid, 0)
        return usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
            (name, ctypes.c_size_t)
            for name in ("peak", "current", "peak_paged", "paged", "peak_nonpaged", "nonpaged", "pagefile", "peak_pagefile")
        ]

    process.wait()
    counters = Counters(cb=ctypes.sizeof(Counters))
    query = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
    query.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    if not query(int(process._handle), ctypes.byref(counters), counters.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    return counters.peak


def scan(binary, code, report, arguments=()):
    command = [binary, "scan", code, "--no-history", "--quiet", "--fail-on", "none", "--output", report, *arguments]
    started = time.perf_counter()
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL)
    memory = peak_memory(process)
    seconds = time.perf_counter() - started
    result = json.loads(Path(report).read_text(encoding="utf-8"))
    return seconds, memory, result


def fingerprints(result):
    return [(f["fingerprint"], f["location"]["path"], f["location"]["start_line"]) for f in result["findings"]]


def measure(binary, name, source, repeat):
    with tempfile.TemporaryDirectory(prefix="codeforge-benchmark-") as directory:
        # A copy, because the incremental run changes a file. The cache is kept inside of it as well.
        code, report = Path(directory) / name, Path(directory) / "report.json"
        shutil.copytree(source, code, ignore=shutil.ignore_patterns(".git", ".codeforge"))

        cold = [scan(binary, code, report, ["--no-cache"]) for _ in range(repeat)]
        single = scan(binary, code, report, ["--no-cache", "--threads", "1"])
        scan(binary, code, report)
        warm = [scan(binary, code, report) for _ in range(repeat)]
        result = cold[0][2]
        expected = fingerprints(result)
        stable = all(fingerprints(run[2]) == expected for run in [*cold, single, *warm])

        largest = max(result["files"], key=lambda f: f["code_lines"])
        changed = []
        for number in range(repeat):
            with open(code / largest["path"], "a", encoding="utf-8") as file:
                file.write("\n" * (number + 1))
            changed.append(scan(binary, code, report))

        lines = result["summary"]["code_lines"]
        best = min(run[0] for run in cold)
        return {
            "name": name,
            "files": result["summary"]["files"],
            "lines": lines,
            "findings": len(expected),
            "cold_seconds": round(best, 3),
            "one_thread_seconds": round(single[0], 3),
            "cached_seconds": round(min(run[0] for run in warm), 3),
            "one_change_seconds": round(min(run[0] for run in changed), 3),
            "lines_per_second": round(lines / best),
            "memory_mb": round(max(run[1] for run in cold) / 1e6),
            "stable": stable,
        }


def table(rows):
    out = [
        "| Project | Files | Lines of code | No cache | One thread | Cached | One file changed | Lines per second | Memory |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        out.append(
            f"| {r['name']} | {r['files']:,} | {r['lines']:,} | {r['cold_seconds']:.2f} s | {r['one_thread_seconds']:.2f} s "
            f"| {r['cached_seconds']:.2f} s | {r['one_change_seconds']:.2f} s | {r['lines_per_second']:,} | {r['memory_mb']} MB |"
        )
    return "\n".join(out)


def run(arguments):
    projects = {}
    for entry in arguments.path:
        name, _, path = entry.partition("=")
        if not path or not Path(path).is_dir():
            sys.exit(f"--path expects NAME=DIRECTORY, got `{entry}`")
        projects[name] = Path(path)
    if not projects and CORPUS.is_dir():
        projects = {p.name: p for p in sorted(CORPUS.iterdir()) if p.is_dir()}
    if not projects:
        sys.exit("There is no project to analyze. Run `python benchmarks/run.py fetch` first.")
    binary = str(Path(arguments.binary).resolve())
    rows = []
    for name, path in projects.items():
        print(f"{name} ...", file=sys.stderr)
        rows.append(measure(binary, name, path, arguments.repeat))
    rows.sort(key=lambda r: r["lines"])
    version = subprocess.run([binary, "--version"], capture_output=True, text=True, check=True).stdout.strip()
    RESULTS.mkdir(exist_ok=True)
    machine = {"system": platform.platform(), "threads": os.cpu_count()}
    target = RESULTS / f"{time.strftime('%Y%m%d-%H%M%S')}.json"
    target.write_text(json.dumps({"version": version, **machine, "projects": rows}, indent=2), encoding="utf-8")
    print(f"{version}, {machine['system']}, {machine['threads']} threads\n\n{table(rows)}\n\nSaved as {target}")
    unstable = [r["name"] for r in rows if not r["stable"]]
    if unstable:
        sys.exit(f"The findings differ between runs: {', '.join(unstable)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    fetching = commands.add_parser("fetch", help="clone the projects of corpora.toml")
    fetching.add_argument("names", nargs="*", help="only these projects")
    running = commands.add_parser("run", help="measure")
    running.add_argument("binary", help="release build of codeforge")
    running.add_argument("--path", action="append", default=[], metavar="NAME=DIRECTORY", help="use this instead of the corpora")
    running.add_argument("--repeat", type=int, default=3)
    arguments = parser.parse_args()
    fetch(arguments.names) if arguments.command == "fetch" else run(arguments)


if __name__ == "__main__":
    main()
