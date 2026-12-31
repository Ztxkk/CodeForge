"""Writes THIRD-PARTY-LICENSES.txt: the licenses of all libraries inside of the release binaries.

    python tools/third_party.py

Needs the sources of the crates (`cargo fetch`) and the installed packages of the dashboard (`npm ci`).
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"]
# Only what ends up in the browser.
PACKAGES = ["react", "react-dom", "scheduler", "@fontsource-variable/archivo"]


def crates():
    """Name, version and license to directory and origin of every crate that is linked into the program."""
    found = {}
    for target in TARGETS:
        command = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target]
        data = json.loads(subprocess.run(command, capture_output=True, check=True, cwd=ROOT).stdout)
        packages = {p["id"]: p for p in data["packages"]}
        nodes = {n["id"]: n for n in data["resolve"]["nodes"]}
        waiting = [i for i, p in packages.items() if p["name"] == "codeforge-cli"]
        seen = set()
        while waiting:
            current = waiting.pop()
            if current in seen:
                continue
            seen.add(current)
            for dependency in nodes[current]["deps"]:
                if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                    waiting.append(dependency["pkg"])
        for package in (packages[i] for i in seen):
            if package["source"]:
                entry = (package["name"], package["version"], package["license"] or "see below")
                authors = ", ".join(a.split(" <")[0] for a in package["authors"])
                found[entry] = (Path(package["manifest_path"]).parent, f"by {authors or 'its contributors'}, {package['repository']}")
    return found


def npm():
    found = {}
    for name in PACKAGES:
        directory = ROOT / "dashboard/node_modules" / name
        data = json.loads((directory / "package.json").read_text("utf-8"))
        found[name, data["version"], data["license"]] = (directory, data["homepage"])
    return found


def texts(directory):
    names = ("license", "licence", "copying", "notice", "copyright", "unlicense")
    for path in sorted(directory.iterdir()):
        if path.is_file() and path.name.lower().startswith(names):
            yield "\n".join(line.rstrip() for line in path.read_text("utf-8", errors="replace").splitlines()).strip()


def main():
    owners, bare, listing = {}, [], []
    for (name, version, license_), (directory, origin) in sorted((crates() | npm()).items()):
        listing.append(f"{name} {version}: {license_}")
        own = list(texts(directory))
        if not own:
            bare.append(f"{name} {version}: {license_}, {origin}")
        for text in own:
            owners.setdefault(text, []).append(f"{name} {version}")
    if not listing:
        sys.exit("No libraries were found")
    line = "=" * 80
    parts = ["CodeForge contains the following libraries. Their licenses are below.\n\n" + "\n".join(listing)]
    if bare:
        parts.append("These packages name their license, but do not contain its text:\n\n" + "\n".join(bare))
    parts += [f"{', '.join(names)}\n\n{text}" for text, names in owners.items()]
    (ROOT / "THIRD-PARTY-LICENSES.txt").write_text(f"\n\n{line}\n\n".join(parts) + "\n", "utf-8", newline="\n")
    print(f"{len(listing)} libraries, {len(bare)} without a license text")


if __name__ == "__main__":
    main()
