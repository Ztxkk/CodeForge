import { useMemo, useState } from "react";
import { type AnalysisView, type Graph, useApi } from "../api.ts";
import { count, number } from "../format.ts";
import { type Grouped, NODE_HEIGHT, group, layout, only } from "../graph.ts";
import { navigate, useLocation } from "../router.ts";
import { useProject } from "../session.ts";
import { Empty, Link, Loaded, Notice, Title } from "../ui.tsx";

export function Dependencies() {
  const { analysis, project } = useProject();
  const graph = useApi<Graph>(`${analysis}/graph`);
  return (
    <>
      <Title page={`Dependencies of ${project.name}`} hidden>
        Dependencies
      </Title>
      <Loaded of={graph} rows={10}>
        {(data) => <Content graph={data} />}
      </Loaded>
    </>
  );
}

function Content({ graph }: { graph: Graph }) {
  const { link } = useProject();
  const { query } = useLocation();
  const below = query.get("below") ?? "";
  const cycle = graph.cycles[Number(query.get("cycle")) - 1];
  const shown = useMemo(() => (cycle ? only(graph, cycle) : group(graph, below)), [graph, below, cycle]);
  if (!graph.edges.length) {
    return (
      <>
        <Empty title="No dependencies between modules">
          <p>The files of this project do not import each other, or in a way that CodeForge does not follow.</p>
        </Empty>
        <Packages graph={graph} />
      </>
    );
  }
  return (
    <>
      <section aria-labelledby="modules">
        <h2 id="modules">{cycle ? "Circular dependency" : below ? below : "Modules"}</h2>
        {(cycle || below) && (
          <p>
            <Link to={link("dependencies")}>Show all modules</Link>
          </p>
        )}
        {shown.groups.length ? (
          <Drawing key={`${below} ${query.get("cycle")}`} graph={graph} shown={shown} />
        ) : (
          <p className="muted">These do not depend on each other. Open one to see the modules inside.</p>
        )}
        {shown.isolated.length > 0 && (
          <details open={!shown.groups.length}>
            <summary>{shown.groups.length ? `${count(shown.isolated.length, "part")} without connection to those above` : count(shown.isolated.length, "part")}</summary>
            <ul className="plain-list">
              {shown.isolated.map((g) => (
                <li key={g.id}>{g.opens ? <Link to={link("dependencies", { below: g.opens })}>{g.label}</Link> : <code>{g.label}</code>}</li>
              ))}
            </ul>
          </details>
        )}
      </section>
      <section aria-labelledby="cycles">
        <h2 id="cycles">Circular dependencies</h2>
        {graph.cycles.length ? (
          <ol className="cycles">
            {graph.cycles.map((names, i) => (
              <li key={i}>
                <Link to={link("dependencies", { cycle: String(i + 1) })} aria-current={cycle === names || undefined}>
                  {count(names.length, "module")}
                </Link>
                <span>
                  {names.slice(0, 6).map((name, n) => (
                    <span key={n}>
                      {n > 0 && <span className="muted"> uses </span>}
                      <code>{name}</code>
                    </span>
                  ))}
                  {names.length > 6 && <span className="muted"> and {names.length - 6} more</span>}
                </span>
              </li>
            ))}
          </ol>
        ) : (
          <p className="muted">There are none.</p>
        )}
      </section>
      <Packages graph={graph} />
    </>
  );
}

function Drawing({ graph, shown }: { graph: Graph; shown: Grouped }) {
  const { link } = useProject();
  const { nodes, edges, width, height } = useMemo(() => layout(shown), [shown]);
  const [selected, setSelected] = useState<string | null>(null);
  const [hovered, setHovered] = useState<string | null>(null);
  const focus = hovered ?? selected;
  const place = new Map(nodes.map((n) => [n.id, n]));
  const near = new Set(focus ? [focus, ...edges.filter((e) => e.from === focus || e.to === focus).flatMap((e) => [e.from, e.to])] : []);
  const cyclic = edges.some((e) => e.cyclic);
  const node = selected ? place.get(selected) : undefined;
  return (
    <>
      <p className="muted">
        Modules on the left use those to the right. Choose one to see its connections.
        {cyclic && (
          <span className="legend">
            <span className="cyclic-key" /> part of a circle
          </span>
        )}
      </p>
      <div className="graph">
        <div className="scroll">
          <svg width={width} height={height} className={focus ? "focused" : undefined}>
            {edges.map((e) => {
              const [a, b] = [place.get(e.from), place.get(e.to)];
              if (!a || !b) return null;
              const y1 = a.y + NODE_HEIGHT / 2;
              const y2 = b.y + NODE_HEIGHT / 2;
              const forward = a.x < b.x;
              const x1 = forward ? a.x + a.width : a.x;
              const x2 = forward ? b.x : b.x + b.width;
              const bend = a.x === b.x ? -46 : (x2 - x1) / 2;
              const [c1, c2] = a.x === b.x ? [x1 + bend, x1 + bend] : [x1 + bend, x2 - bend];
              const end = a.x === b.x ? b.x : x2;
              const active = focus === e.from || focus === e.to;
              return (
                <path key={`${e.from} ${e.to}`} className={`edge${e.cyclic ? " cyclic" : ""}${active ? " active" : ""}`} d={`M${x1} ${y1}C${c1} ${y1} ${c2} ${y2} ${end} ${y2}`}>
                  <title>{`${e.from} uses ${e.to}, ${count(e.weight, "import")}`}</title>
                </path>
              );
            })}
            {nodes.map((n) => {
              const used = edges.filter((e) => e.to === n.id).length;
              const uses = edges.filter((e) => e.from === n.id).length;
              const choose = () => setSelected(selected === n.id ? null : n.id);
              return (
                <g
                  key={n.id}
                  className={`node${near.has(n.id) ? " near" : ""}${selected === n.id ? " selected" : ""}`}
                  transform={`translate(${n.x} ${n.y})`}
                  role="button"
                  tabIndex={0}
                  aria-pressed={selected === n.id}
                  aria-label={`${n.label}, uses ${uses}, used by ${used}`}
                  onClick={choose}
                  onDoubleClick={() => n.opens && navigate(link("dependencies", { below: n.opens }))}
                  onKeyDown={(event) => {
                    if (event.key !== "Enter" && event.key !== " ") return;
                    event.preventDefault();
                    choose();
                  }}
                  onPointerEnter={() => setHovered(n.id)}
                  onPointerLeave={() => setHovered(null)}
                >
                  <title>{n.id === "*" ? n.label : n.id}</title>
                  <rect width={n.width} height={NODE_HEIGHT} rx={4} />
                  <text x={10} y={NODE_HEIGHT / 2 + 4}>
                    {clip(n.label, n.width)}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
        {node && (
          <aside aria-live="polite">
            <h3>{node.label}</h3>
            {node.opens && (
              <p>
                <Link to={link("dependencies", { below: node.opens })}>Open {count(node.modules.length, "module")}</Link>
              </p>
            )}
            {!node.opens && node.modules.length === 1 && <Files graph={graph} module={node.modules[0] ?? ""} />}
            <Connections title="Uses" items={edges.filter((e) => e.from === node.id).map((e) => [e.to, e.weight])} choose={setSelected} />
            <Connections title="Used by" items={edges.filter((e) => e.to === node.id).map((e) => [e.from, e.weight])} choose={setSelected} />
          </aside>
        )}
      </div>
    </>
  );
}

/** The end of a path says more than its beginning. */
function clip(label: string, width: number): string {
  const room = Math.floor((width - 20) / 7.2);
  return label.length <= room + 1 ? label : `…${label.slice(-room)}`;
}

function Connections({ title, items, choose }: { title: string; items: [string, number][]; choose: (id: string) => void }) {
  return (
    <>
      <h4>{title}</h4>
      {items.length ? (
        <ul className="plain-list">
          {items
            .toSorted((a, b) => b[1] - a[1])
            .map(([id, weight]) => (
              <li key={id}>
                <button className="quiet" onClick={() => choose(id)}>
                  {id === "*" ? "Less connected modules" : id}
                </button>
                <span className="muted">{count(weight, "import")}</span>
              </li>
            ))}
        </ul>
      ) : (
        <p className="muted">Nothing shown here</p>
      )}
    </>
  );
}

function Files({ graph, module }: { graph: Graph; module: string }) {
  const { link } = useProject();
  const files = graph.nodes.find((n) => n.name === module)?.files ?? [];
  return (
    <ul className="plain-list">
      {files.slice(0, 20).map((f) => (
        <li key={f}>
          <Link to={link("code", { path: f })}>{f.split("/").pop()}</Link>
        </li>
      ))}
      {files.length > 20 && <li className="muted">and {files.length - 20} more</li>}
    </ul>
  );
}

function Packages({ graph }: { graph: Graph }) {
  const { analysis, link } = useProject();
  const view = useApi<AnalysisView>(analysis);
  const used = graph.external.toSorted((a, b) => b.uses - a.uses || a.name.localeCompare(b.name));
  return (
    <section aria-labelledby="packages">
      <h2 id="packages">External packages</h2>
      <Loaded of={view} rows={4}>
        {(data) => {
          const declared = data.report.dependencies;
          return (
            <>
              {!data.analysis.overview?.analysis.dependencies_audited && declared.length > 0 && (
                <Notice kind="info">
                  These packages were not checked for known vulnerabilities. <code>codeforge scan --audit-dependencies</code> does that and sends their names to osv.dev.
                </Notice>
              )}
              {declared.length ? (
                <div className="scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Declared package</th>
                        <th>Version</th>
                        <th>Ecosystem</th>
                        <th>Declared in</th>
                      </tr>
                    </thead>
                    <tbody>
                      {declared.slice(0, 500).map((d, i) => (
                        <tr key={i}>
                          <td>
                            <code>{d.name}</code>
                            {d.dev && <span className="tag plain">Development</span>}
                          </td>
                          <td>{d.version || <span className="muted">not fixed</span>}</td>
                          <td>{d.ecosystem}</td>
                          <td>
                            <Link to={link("findings", { path: d.manifest })} title="Findings in this file">
                              {d.manifest}
                            </Link>
                            :{d.line}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="muted">No manifest of a package manager was found.</p>
              )}
              {used.length > 0 && (
                <details>
                  <summary>{count(used.length, "imported name")} from outside the project</summary>
                  <ul className="plain-list">
                    {used.slice(0, 200).map((e) => (
                      <li key={e.name}>
                        <code>{e.name}</code> <span className="muted">{number(e.uses)}</span>
                      </li>
                    ))}
                  </ul>
                </details>
              )}
            </>
          );
        }}
      </Loaded>
    </section>
  );
}
