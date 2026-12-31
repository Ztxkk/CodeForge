/** Prepares the module graph for drawing: grouping, layers from left to right, positions. */
import type { Graph } from "./api.ts";

export interface Group {
  id: string;
  label: string;
  modules: string[];
  /** Folder or package that can be opened. */
  opens: string | null;
}

export interface GroupEdge {
  from: string;
  to: string;
  weight: number;
  /** Part of a cycle between the shown groups. */
  cyclic: boolean;
}

export interface Grouped {
  groups: Group[];
  edges: GroupEdge[];
  /** Modules without any connection to others that are shown. */
  isolated: Group[];
}

export interface Placed extends Group {
  x: number;
  y: number;
  width: number;
}

export interface Layout {
  nodes: Placed[];
  edges: GroupEdge[];
  width: number;
  height: number;
}

export const NODE_HEIGHT = 30;
const ROW = 42;
const COLUMN_GAP = 64;
const MARGIN = 12;

function separator(language: string): string {
  return language === "java" || language === "kotlin" || language === "csharp" ? "." : "/";
}

/** Shows the modules below a folder or package, combined so that at most `limit` groups remain. */
export function group(graph: Graph, below: string, limit = 40): Grouped {
  const modules = graph.nodes
    .map((n) => ({ name: n.name, separator: separator(n.language), parts: n.name.split(separator(n.language)) }))
    .filter((m) => below === "" || m.name.startsWith(below + m.separator));
  const start = modules[0] && below ? below.split(modules[0].separator).length : 0;
  const deepest = Math.max(0, ...modules.map((m) => m.parts.length));
  const key = (m: (typeof modules)[number], depth: number) => m.parts.slice(0, depth).join(m.separator);
  let depth = start + 1;
  // A level that adds nothing to the one before, such as `src` alone, is skipped.
  while (depth < deepest && new Set(modules.map((m) => key(m, depth + 1))).size <= limit) depth++;

  const members = new Map<string, string[]>();
  for (const m of modules) {
    const id = key(m, depth);
    members.set(id, [...(members.get(id) ?? []), m.name]);
  }
  let groups: Group[] = [...members].map(([id, names]) => ({
    id,
    label: below ? id.slice(below.length + 1) : id,
    modules: names,
    opens: names.length > 1 || names[0] !== id ? id : null,
  }));

  let owner = new Map(groups.flatMap((g) => g.modules.map((m) => [m, g.id] as const)));
  let edges = combine(graph, owner);
  if (groups.length > limit) {
    const degree = new Map<string, number>();
    for (const e of edges) {
      degree.set(e.from, (degree.get(e.from) ?? 0) + 1);
      degree.set(e.to, (degree.get(e.to) ?? 0) + 1);
    }
    const ranked = groups.toSorted((a, b) => (degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0) || a.id.localeCompare(b.id));
    const rest = ranked.slice(limit - 1);
    const other: Group = {
      id: "*",
      label: `${rest.length} less connected`,
      modules: rest.flatMap((g) => g.modules),
      opens: null,
    };
    groups = [...ranked.slice(0, limit - 1), other];
    owner = new Map(groups.flatMap((g) => g.modules.map((m) => [m, g.id] as const)));
    edges = combine(graph, owner);
  }
  const connected = new Set(edges.flatMap((e) => [e.from, e.to]));
  return {
    groups: groups.filter((g) => connected.has(g.id)),
    isolated: groups.filter((g) => !connected.has(g.id)),
    edges,
  };
}

/** Shows exactly these modules. */
export function only(graph: Graph, names: string[]): Grouped {
  const groups = names.map((name) => ({ id: name, label: name, modules: [name], opens: null }));
  return { groups, edges: combine(graph, new Map(names.map((n) => [n, n]))), isolated: [] };
}

function combine(graph: Graph, owner: Map<string, string>): GroupEdge[] {
  const edges = new Map<string, GroupEdge>();
  for (const e of graph.edges) {
    const [from, to] = [owner.get(e.from), owner.get(e.to)];
    if (from === undefined || to === undefined || from === to) continue;
    const id = JSON.stringify([from, to]);
    const known = edges.get(id);
    if (known) known.weight += e.weight;
    else edges.set(id, { from, to, weight: e.weight, cyclic: false });
  }
  const list = [...edges.values()];
  const component = components([...new Set(owner.values())], list);
  for (const e of list) e.cyclic = component.get(e.from) === component.get(e.to);
  return list;
}

function neighbours(ids: string[], edges: GroupEdge[]): Map<string, string[]> {
  const next = new Map<string, string[]>(ids.map((id) => [id, []]));
  for (const e of edges) next.get(e.from)?.push(e.to);
  return next;
}

/** Strongly connected components (Kosaraju), as a number per node. */
export function components(ids: string[], edges: GroupEdge[]): Map<string, number> {
  const next = neighbours(ids, edges);
  const back = neighbours(ids, edges.map((e) => ({ ...e, from: e.to, to: e.from })));
  const order: string[] = [];
  const seen = new Set<string>();
  const visit = (start: string, graph: Map<string, string[]>, mark: (id: string) => boolean, leave: (id: string) => void) => {
    if (!mark(start)) return;
    const stack: [string, number][] = [[start, 0]];
    while (stack.length) {
      const top = stack[stack.length - 1] as [string, number];
      const child = graph.get(top[0])?.[top[1]++];
      if (child === undefined) {
        leave(top[0]);
        stack.pop();
      } else if (mark(child)) stack.push([child, 0]);
    }
  };
  const once = (id: string) => !seen.has(id) && !!seen.add(id);
  for (const id of ids) visit(id, next, once, (id) => order.push(id));
  const component = new Map<string, number>();
  let current = 0;
  for (const id of order.reverse()) {
    if (component.has(id)) continue;
    visit(id, back, (id) => !component.has(id) && !!component.set(id, current), () => {});
    current++;
  }
  return component;
}

/** Edges that close a cycle in a depth-first walk. Layers ignore them. */
function closing(ids: string[], edges: GroupEdge[]): Set<GroupEdge> {
  const outgoing = new Map<string, GroupEdge[]>(ids.map((id) => [id, []]));
  for (const e of edges) outgoing.get(e.from)?.push(e);
  const state = new Map<string, "open" | "done">();
  const found = new Set<GroupEdge>();
  for (const start of ids) {
    if (state.has(start)) continue;
    state.set(start, "open");
    const stack: [string, number][] = [[start, 0]];
    while (stack.length) {
      const top = stack[stack.length - 1] as [string, number];
      const edge = outgoing.get(top[0])?.[top[1]++];
      if (!edge) {
        state.set(top[0], "done");
        stack.pop();
      } else if (state.get(edge.to) === "open") found.add(edge);
      else if (!state.has(edge.to)) {
        state.set(edge.to, "open");
        stack.push([edge.to, 0]);
      }
    }
  }
  return found;
}

/** Places users left of what they use. */
export function layout({ groups, edges }: Grouped): Layout {
  const ids = groups.map((g) => g.id);
  const ignored = closing(ids, edges);
  const forward = edges.filter((e) => !ignored.has(e));
  const layer = new Map<string, number>(ids.map((id) => [id, 0]));
  // Longest path. Without cycles this ends after at most one round per layer.
  for (let changed = true; changed; ) {
    changed = false;
    for (const e of forward) {
      const wanted = (layer.get(e.from) ?? 0) + 1;
      if ((layer.get(e.to) ?? 0) < wanted) {
        layer.set(e.to, wanted);
        changed = true;
      }
    }
  }
  const columns: Group[][] = [];
  for (const g of groups) (columns[layer.get(g.id) ?? 0] ??= []).push(g);

  // Moving nodes next to the average of their neighbours removes most crossings.
  const position = new Map<string, number>();
  const number = (column: Group[]) => column.forEach((g, i) => position.set(g.id, i - column.length / 2));
  columns.forEach(number);
  const around = new Map<string, string[]>(ids.map((id) => [id, []]));
  for (const e of edges) {
    around.get(e.from)?.push(e.to);
    around.get(e.to)?.push(e.from);
  }
  for (let round = 0; round < 8; round++) {
    for (const column of round % 2 ? columns.toReversed() : columns) {
      const weight = (g: Group) => {
        const near = around.get(g.id) ?? [];
        return near.reduce((sum, id) => sum + (position.get(id) ?? 0), 0) / Math.max(1, near.length);
      };
      const weights = new Map(column.map((g) => [g.id, weight(g)]));
      column.sort((a, b) => (weights.get(a.id) ?? 0) - (weights.get(b.id) ?? 0) || a.id.localeCompare(b.id));
      number(column);
    }
  }

  const tallest = Math.max(0, ...columns.map((c) => c.length));
  const nodes: Placed[] = [];
  let x = MARGIN;
  for (const column of columns) {
    const width = Math.min(240, Math.max(72, ...column.map((g) => g.label.length * 7.2 + 24)));
    const top = MARGIN + ((tallest - column.length) * ROW) / 2;
    column.forEach((g, i) => nodes.push({ ...g, x, y: top + i * ROW, width }));
    x += width + COLUMN_GAP;
  }
  return { nodes, edges, width: Math.max(0, x - COLUMN_GAP + MARGIN), height: tallest * ROW + MARGIN * 2 - (ROW - NODE_HEIGHT) };
}
