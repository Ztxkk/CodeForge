import { useEffect, useState } from "react";
import { type Analysis, type Overview, useApi } from "../api.ts";
import { Trend } from "../charts.tsx";
import { ago, count, date, effort, number, shortDate } from "../format.ts";
import { useProject } from "../session.ts";
import { Empty, GateMark, Link, Loaded, RatingMark, Title } from "../ui.tsx";

const METRICS: { id: string; name: string; integers: boolean; of: (o: Overview) => number; format: (n: number) => string }[] = [
  { id: "findings", name: "Findings", integers: true, of: (o) => o.summary.findings, format: (n) => count(n, "finding") },
  {
    id: "severe",
    name: "Critical and high",
    integers: true,
    of: (o) => (o.summary.by_severity.critical ?? 0) + (o.summary.by_severity.high ?? 0),
    format: (n) => count(n, "finding"),
  },
  { id: "debt", name: "Technical debt", integers: true, of: (o) => Math.round(o.summary.debt_minutes / 60), format: (n) => effort(n * 60) },
  { id: "duplication", name: "Duplication", integers: false, of: (o) => o.summary.duplication_percent, format: (n) => `${n} %` },
  { id: "lines", name: "Lines of code", integers: true, of: (o) => o.summary.code_lines, format: (n) => count(n, "line") },
];

function useHistory() {
  const { project } = useProject();
  const history = useApi<Analysis[]>(`/projects/${project.slug}/analyses`);
  const { reload } = history;
  const latest = project.latest?.id;
  useEffect(reload, [reload, latest, project.progress === null]);
  return history;
}

/** Trend of one figure at a time. */
export function History({ title }: { title: string }) {
  const history = useHistory();
  const [metric, setMetric] = useState("findings");
  const done = (history.data ?? []).filter((a) => a.overview).toReversed();
  const { of, format, name, integers } = METRICS.find((m) => m.id === metric) ?? (METRICS[0] as (typeof METRICS)[number]);
  if (history.data && done.length < 2) return null;
  return (
    <section aria-labelledby="history">
      <h2 id="history">{title}</h2>
      <div className="segments" role="group" aria-label="Figure">
        {METRICS.map((m) => (
          <button key={m.id} aria-pressed={m.id === metric} onClick={() => setMetric(m.id)}>
            {m.name}
          </button>
        ))}
      </div>
      <Loaded of={history} rows={4}>
        {() => (
          <Trend
            name={metric === "debt" ? "Technical debt in hours" : name}
            integers={integers}
            format={format}
            points={done.map((a) => ({
              label: shortDate(a.created_at),
              detail: date(a.created_at),
              value: a.overview ? of(a.overview) : 0,
            }))}
          />
        )}
      </Loaded>
      {metric === "debt" && <p className="muted">Hours it would take to resolve all maintainability findings.</p>}
    </section>
  );
}

export function Activity() {
  const history = useHistory();
  const { project } = useProject();
  return (
    <>
      <Title page={`Activity of ${project.name}`} hidden>
        Activity
      </Title>
      <History title="Trend" />
      <section>
        <h2>Analyses</h2>
        <Loaded of={history} rows={6}>
          {(all) =>
            all.length ? (
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Date</th>
                      <th>Quality gate</th>
                      <th>Ratings</th>
                      <th className="num">Findings</th>
                      <th className="num">New</th>
                      <th className="num">Fixed</th>
                      <th className="num">Debt</th>
                      <th className="num">Duplication</th>
                      <th className="num">Lines of code</th>
                      <th>Revision</th>
                    </tr>
                  </thead>
                  <tbody>
                    {all.map((a) => (
                      <Row key={a.id} analysis={a} />
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty title="Nothing has been analyzed yet" />
            )
          }
        </Loaded>
        <p className="muted">Findings and files are kept for the 10 most recent analyses, the figures for 500.</p>
      </section>
    </>
  );
}

function Row({ analysis: a }: { analysis: Analysis }) {
  const { project } = useProject();
  const when = (
    <time dateTime={a.created_at} title={ago(a.created_at)}>
      {date(a.created_at)}
    </time>
  );
  const o = a.overview;
  if (!o) {
    const state = a.status === "failed" ? `Failed. ${a.error ?? ""}` : a.status === "queued" ? "Waiting" : "Running";
    return (
      <tr>
        <td>{when}</td>
        <td colSpan={9} className="pre">
          {state}
        </td>
      </tr>
    );
  }
  const latest = project.latest?.id === a.id;
  const target = latest ? `/projects/${project.slug}` : `/projects/${project.slug}?analysis=${a.id}`;
  return (
    <tr>
      <td>{a.detailed ? <Link to={target}>{when}</Link> : when}</td>
      <td>
        <GateMark passed={o.gate.passed} />
      </td>
      <td className="ratings">
        <RatingMark value={o.ratings.security} of="Security" />
        <RatingMark value={o.ratings.reliability} of="Reliability" />
        <RatingMark value={o.ratings.maintainability} of="Maintainability" />
      </td>
      <td className="num">{number(o.summary.findings)}</td>
      <td className="num">{o.changes ? number(o.changes[0]) : "–"}</td>
      <td className="num">{o.changes ? number(o.changes[1]) : "–"}</td>
      <td className="num">{effort(o.summary.debt_minutes)}</td>
      <td className="num">{o.summary.duplication_percent} %</td>
      <td className="num">{number(o.summary.code_lines)}</td>
      <td>{a.revision && <code title={a.revision}>{a.revision.slice(0, 10)}</code>}</td>
    </tr>
  );
}
