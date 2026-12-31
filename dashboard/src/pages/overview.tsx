import { type AnalysisView, type Domain, type FindingPage, type Overview as Figures, useApi } from "../api.ts";
import { Bars } from "../charts.tsx";
import { count, date, duration, effort, languageName, number, short } from "../format.ts";
import { useProject } from "../session.ts";
import { GateMark, Link, Loaded, RatingMark, SeverityBar, Title } from "../ui.tsx";
import { History } from "./activity.tsx";

export function Overview() {
  const { analysis, project } = useProject();
  const view = useApi<AnalysisView>(analysis);
  return (
    <>
      <Title page={project.name} hidden>
        {project.name}
      </Title>
      <Loaded of={view} rows={10}>
        {(data) => data.analysis.overview && <Content view={data} figures={data.analysis.overview} />}
      </Loaded>
    </>
  );
}

const WORDS: Record<Domain, string> = { security: "Security", reliability: "Reliability", maintainability: "Maintainability" };

function Content({ view, figures }: { view: AnalysisView; figures: Figures }) {
  const { link } = useProject();
  const { summary, gate, changes } = figures;
  const failed = gate.conditions.filter((c) => !c.passed);
  return (
    <div className="columns">
      <div>
        <section className={gate.passed ? "verdict passed" : "verdict failed"} aria-labelledby="gate">
          <h2 id="gate">Quality gate</h2>
          <GateMark passed={gate.passed} />
          {gate.passed ? (
            <p>All {count(gate.conditions.length, "condition")} are met.</p>
          ) : (
            <ul>
              {failed.map((c) => (
                <li key={c.description}>
                  {c.description}: <strong>{number(c.actual)}</strong>, at most {number(c.limit)} allowed
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="domains" aria-label="Qualities">
          {(["security", "reliability", "maintainability"] as const).map((domain) => (
            <DomainRow key={domain} domain={domain} figures={figures} />
          ))}
        </section>

        {changes && (
          <p className="changes">
            Since the analysis before:{" "}
            {changes[0] > 0 ? <Link to={link("findings", { state: "new" })}>{count(changes[0], "new finding")}</Link> : "no new findings"},{" "}
            {number(changes[1])} fixed.
          </p>
        )}

        <History title="How the project develops" />

        <section aria-labelledby="complexity">
          <h2 id="complexity">Complexity</h2>
          <p className="muted">
            A function has {summary.complexity.cyclomatic_average} independent paths on average and {number(summary.complexity.cyclomatic_max)} at most.
          </p>
          <div className="pair">
            <div>
              <h3>Functions by number of paths</h3>
              <Bars
                rows={summary.complexity.distribution.map((b) => ({
                  name: b.to === null ? `${b.from} or more` : `${b.from} to ${b.to}`,
                  value: b.functions,
                  text: number(b.functions),
                }))}
              />
            </div>
            <div>
              <h3>Most complex functions</h3>
              <ol className="ranking">
                {view.report.complex_functions.slice(0, 5).map((f) => (
                  <li key={`${f.path}:${f.line}`}>
                    <Link to={link("code", { path: f.path, line: String(f.line) })} title={`${f.path}:${f.line}`}>
                      {f.name}
                    </Link>
                    <span>{number(f.cyclomatic)}</span>
                  </li>
                ))}
              </ol>
              {!view.report.complex_functions.length && <p className="muted">The project has no functions.</p>}
            </div>
          </div>
        </section>
        <Remarks view={view} />
      </div>
      <About view={view} figures={figures} />
    </div>
  );
}

function DomainRow({ domain, figures }: { domain: Domain; figures: Figures }) {
  const { analysis, link } = useProject();
  const page = useApi<FindingPage>(`${analysis}/findings?domain=${domain}&limit=1`);
  const rating = figures.ratings[domain];
  const total = figures.summary.by_domain[domain] ?? 0;
  const worst = page.data && (["critical", "high", "medium", "low"] as const).find((s) => page.data?.facets.severity[s]);
  let reason = "";
  if (rating === null) reason = "Not checked";
  else if (domain === "maintainability") reason = `Fixing all findings takes about ${effort(figures.summary.debt_minutes)}, ${figures.summary.debt_ratio_percent} % of writing the code`;
  else if (worst) reason = `The most severe finding is ${worst}`;
  else if (page.data) reason = "Nothing was found that needs attention";
  return (
    <div className="domain">
      <RatingMark value={rating} of={WORDS[domain]} />
      <div>
        <h2>{WORDS[domain]}</h2>
        <p className="muted">{reason}</p>
      </div>
      <Link to={link("findings", { domain })} className="figure">
        {short(total)}
        <span>{total === 1 ? "finding" : "findings"}</span>
      </Link>
      <SeverityBar counts={page.data?.facets.severity ?? {}} />
    </div>
  );
}

function About({ view, figures }: { view: AnalysisView; figures: Figures }) {
  const { analysis, link, project } = useProject();
  const { summary } = figures;
  const formats = [
    ["html", "HTML page"],
    ["markdown", "Markdown"],
    ["sarif", "SARIF for code scanning"],
    ["csv", "CSV table"],
    ["json", "JSON, complete"],
  ];
  return (
    <aside>
      <section>
        <h2>Size</h2>
        <p className="size">
          <strong>{number(summary.code_lines)}</strong> lines of code
        </p>
        <Bars
          rows={figures.languages.map((l) => ({
            name: languageName(l.language),
            value: l.code_lines,
            text: short(l.code_lines),
            title: `${count(l.files, "file")}, ${count(l.code_lines, "line")} of code`,
          }))}
        />
        <p className="muted">
          {count(summary.files, "file")}, {count(summary.functions, "function")}, {count(summary.comment_lines, "comment line")}
        </p>
      </section>
      <section>
        <h2>Duplication</h2>
        <p className="size">
          <strong>{summary.duplication_percent} %</strong> of all lines
        </p>
        {summary.duplication_percent > 0 && (
          <p className="muted">
            <Link to={link("findings", { category: "duplication" })}>Show the duplicated blocks</Link>
          </p>
        )}
      </section>
      <section>
        <h2>Dependencies</h2>
        <p>
          <Link to={link("dependencies")}>
            {count(view.graph_size.nodes, "module")}, {count(view.graph_size.cycles, "circular dependency", "circular dependencies")}
          </Link>
        </p>
        <p className="muted">
          {view.report.dependencies.length === 0
            ? "No external packages are declared"
            : `${count(view.report.dependencies.length, "external package")}, ${figures.analysis.dependencies_audited ? "checked" : "not checked"} for known vulnerabilities`}
        </p>
      </section>
      <section>
        <h2>This analysis</h2>
        <p className="muted">
          {date(view.analysis.created_at)}, took {duration(figures.analysis.duration_ms)}, CodeForge {view.report.tool.version}
        </p>
        <details>
          <summary>Download report</summary>
          <ul className="downloads">
            {formats.map(([id, name]) => (
              <li key={id}>
                <a href={`/api/v1${analysis}/report?format=${id}`} download={`${project.slug}.${id}`}>
                  {name}
                </a>
              </li>
            ))}
          </ul>
        </details>
      </section>
    </aside>
  );
}

function Remarks({ view }: { view: AnalysisView }) {
  const { diagnostics } = view.report;
  if (!view.diagnostics_total) return null;
  return (
    <section>
      <details className="remarks">
        <summary>{count(view.diagnostics_total, "remark")} about files that were skipped or only partly understood</summary>
        <ul>
          {diagnostics.map((d, i) => (
            <li key={i}>
              <code>
                {d.path}
                {d.line === null ? "" : `:${d.line}`}
              </code>{" "}
              {d.message}
            </li>
          ))}
        </ul>
        {view.diagnostics_total > diagnostics.length && <p className="muted">The JSON report contains all of them.</p>}
      </details>
    </section>
  );
}
