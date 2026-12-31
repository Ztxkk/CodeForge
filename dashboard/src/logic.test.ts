import { isRelevant, readFolder } from "./folder.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import type { FileEntry, Graph } from "./api.ts";
import { ago, count, effort, label, quoted, short } from "./format.ts";
import { components, group, layout, only } from "./graph.ts";
import { match, safeTarget, withQuery } from "./router.ts";
import { list } from "./tree.ts";

function graph(edges: [string, string][], extra: string[] = [], language = "python"): Graph {
  const names = [...new Set([...edges.flat(), ...extra])];
  return {
    nodes: names.map((name) => ({ name, language, files: [name] })),
    edges: edges.map(([from, to]) => ({ from, to, weight: 1, deferred: false })),
    cycles: [],
    external: [],
  };
}

test("figures are written for people", () => {
  assert.deepEqual([effort(0), effort(125), effort(1000)], ["0 min", "2 h 5 min", "2 d 40 min"]);
  assert.deepEqual([short(9999), short(12_345)], ["9,999", "12.3K"]);
  assert.deepEqual([count(1, "file"), count(0, "file")], ["1 file", "0 files"]);
  assert.equal(label("cross-site-scripting"), "Cross site scripting");
  const now = Date.parse("2026-01-02T12:00:00Z");
  assert.equal(ago("2026-01-02T11:59:50Z", now), "just now");
  assert.equal(ago("2026-01-02T09:30:00Z", now), "2 hours ago");
  assert.equal(ago("2026-01-01T11:00:00Z", now), "yesterday");
});

test("quoted code is separated and unpaired backticks stay", () => {
  assert.deepEqual(quoted("use `a` or `b`"), [
    { text: "use ", code: false },
    { text: "a", code: true },
    { text: " or ", code: false },
    { text: "b", code: true },
  ]);
  assert.deepEqual(quoted("it`s"), [{ text: "it`s", code: false }]);
  assert.equal(quoted("`a` it`s").map((p) => p.text).join("|"), "a| it`s");
});

test("addresses are matched and changed", () => {
  assert.deepEqual(match("/projects/:slug/findings/:id", "/projects/a%20b/findings/1"), { slug: "a b", id: "1" });
  assert.deepEqual(match("/projects/:slug/*rest", "/projects/a/code/x"), { slug: "a", rest: "code/x" });
  assert.equal(match("/projects/:slug", "/projects/a/b"), null);
  assert.equal(match("/projects/:slug", "/projects/%E0"), null);
  assert.equal(withQuery("/f", new URLSearchParams("a=1&page=2"), { page: null, q: "x y" }), "/f?a=1&q=x+y");
  assert.equal(withQuery("/f", new URLSearchParams("a=1"), { a: "" }), "/f");
});

test("signing in never leads to another site", () => {
  assert.equal(safeTarget("/projects/a?b=c"), "/projects/a?b=c");
  for (const bad of [null, "", "//evil.example", "/\\evil.example", "https://evil.example", "javascript:alert(1)"]) {
    assert.equal(safeTarget(bad), "/");
  }
});

test("folders sum up their files", () => {
  const file = (path: string, findings: number) => ({ path, findings, code_lines: 10, cyclomatic: 1, duplicated_lines: 0 }) as FileEntry;
  const files = [file("z.py", 1), file("a/x.py", 2), file("a/b/y.py", 3), file("ab.py", 0)];
  assert.deepEqual(list(files, "").map((e) => [e.name, e.folder, e.files, e.findings]), [
    ["a", true, 2, 5],
    ["ab.py", false, 1, 0],
    ["z.py", false, 1, 1],
  ]);
  assert.deepEqual(list(files, "a").map((e) => e.path), ["a/b", "a/x.py"]);
});

test("modules are combined to a readable number of groups", () => {
  const edges: [string, string][] = [];
  for (let i = 0; i < 60; i++) edges.push([`src/app/m${i}.py`, `src/lib/n${i % 7}.py`]);
  const grouped = group(graph(edges, ["docs/conf.py"]), "", 10);
  assert.deepEqual(grouped.groups.map((g) => g.id).sort(), ["src/app", "src/lib"]);
  assert.equal(grouped.edges[0]?.weight, 60);
  assert.deepEqual(grouped.isolated.map((g) => [g.id, g.opens]), [["docs/conf.py", null]]);

  const opened = group(graph(edges), "src/lib", 10);
  assert.equal(opened.isolated.length, 7);
  assert.equal(opened.isolated[0]?.label, "n0.py");
  const crowded = group(graph(edges), "src/app", 10);
  assert.equal(crowded.isolated.length + crowded.groups.length, 10);
  assert.equal(crowded.isolated.at(-1)?.modules.length, 51);
  const packages = group(graph([["com.a.x", "com.b.y"]], [], "java"), "com", 10);
  assert.deepEqual(packages.groups.map((g) => g.label), ["a.x", "b.y"]);
});

test("cycles are found and layers follow the dependencies", () => {
  const g = graph([["a", "b"], ["b", "c"], ["c", "b"], ["a", "d"], ["d", "c"]]);
  const shown = only(g, ["a", "b", "c", "d"]);
  assert.deepEqual(shown.edges.filter((e) => e.cyclic).map((e) => e.from + e.to), ["bc", "cb"]);
  const placed = layout(shown);
  const x = (id: string) => placed.nodes.find((n) => n.id === id)?.x ?? Number.NaN;
  assert.ok(x("a") < x("b") && x("a") < x("d") && x("d") < x("c"));
  const places = new Set(placed.nodes.map((n) => `${n.x} ${n.y}`));
  assert.equal(places.size, 4);
  assert.ok(placed.nodes.every((n) => n.x + n.width <= placed.width && n.y + 30 <= placed.height));
  assert.equal(layout({ groups: [], edges: [], isolated: [] }).nodes.length, 0);
});

test("a large ring is one component", () => {
  const ids = Array.from({ length: 5000 }, (_, i) => String(i));
  const edges = ids.map((id, i) => ({ from: id, to: String((i + 1) % ids.length), weight: 1, cyclic: false }));
  assert.equal(new Set(components(ids, edges).values()).size, 1);
});

test("only files that can be analyzed leave the computer", () => {
  for (const path of ["app.py", "src/Main.JAVA", "package.json", ".gitignore", "a/b/c.d.ts", "x/App.csproj"]) assert.ok(isRelevant(path), path);
  for (const path of [".env", "photo.jpg", "node_modules/a/index.js", ".git/config", ".ssh/key.py", "notes", "a/target/x.rs", ".py"]) assert.ok(!isRelevant(path), path);
  const file = (path: string, size = 10) => ({ webkitRelativePath: path, size }) as File;
  const folder = readFolder([file("shop/app.py"), file("shop/src/a.go"), file("shop/logo.png"), file("shop/huge.js", 3e6)]);
  assert.deepEqual([folder.name, folder.files.map((f) => f.path), folder.bytes, folder.left], ["shop", ["app.py", "src/a.go"], 20, 2]);
});
