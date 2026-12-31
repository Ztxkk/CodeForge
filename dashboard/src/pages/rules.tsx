import { type Rule, useApi } from "../api.ts";
import { SEVERITIES, count, label, languageName } from "../format.ts";
import { navigate, previous, useLocation, withQuery } from "../router.ts";
import { Empty, Link, Loaded, Message, SeverityMark, Title } from "../ui.tsx";

export function Rules() {
  const rules = useApi<Rule[]>("/rules");
  const { path, query } = useLocation();
  const change = (changes: Record<string, string | null>) => navigate(withQuery(path, query, changes), { replace: true, keepScroll: true });
  const [q, domain, language, severity] = ["q", "domain", "language", "severity"].map((k) => query.get(k) ?? "") as [string, string, string, string];
  return (
    <>
      <Title page="Rules">Rules</Title>
      <Loaded of={rules} rows={12}>
        {(all) => {
          const words = q.toLowerCase().split(/\s+/).filter(Boolean);
          const shown = all.filter(
            (r) =>
              (!domain || r.domain === domain) &&
              (!language || r.languages.includes(language)) &&
              (!severity || r.severity === severity) &&
              words.every((w) => `${r.id} ${r.title} ${r.category} ${r.cwe ?? ""} ${r.pack}`.toLowerCase().includes(w)),
          );
          const languages = [...new Set(all.flatMap((r) => r.languages))].sort((a, b) => languageName(a).localeCompare(languageName(b)));
          return (
            <>
              <div className="toolbar">
                <input type="search" aria-label="Search rules" placeholder="Title, number or weakness" value={q} onChange={(e) => change({ q: e.target.value })} />
                <Choice name="Quality" value={domain} values={["security", "reliability", "maintainability"]} text={label} onChange={(v) => change({ domain: v })} />
                <Choice name="Severity" value={severity} values={SEVERITIES} text={label} onChange={(v) => change({ severity: v })} />
                <Choice name="Language" value={language} values={languages} text={languageName} onChange={(v) => change({ language: v })} />
              </div>
              <p className="muted" role="status">
                {count(shown.length, "rule")}
              </p>
              {shown.length ? (
                <ul className="findings">
                  {shown.map((r) => (
                    <li key={r.id}>
                      <SeverityMark value={r.severity} />
                      <div>
                        <Link to={`/rules/${encodeURIComponent(r.id)}`}>{r.title}</Link>
                        <p className="muted">
                          {r.id}, {label(r.category).toLowerCase()}, {r.languages.map(languageName).join(", ")}
                        </p>
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <Empty title="No rule fits these filters">
                  <button onClick={() => change({ q: null, domain: null, language: null, severity: null })}>Remove all filters</button>
                </Empty>
              )}
            </>
          );
        }}
      </Loaded>
    </>
  );
}

function Choice({ name, value, values, text, onChange }: { name: string; value: string; values: string[]; text: (id: string) => string; onChange: (value: string) => void }) {
  return (
    <label className="inline">
      {name}
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">All</option>
        {values.map((v) => (
          <option key={v} value={v}>
            {text(v)}
          </option>
        ))}
      </select>
    </label>
  );
}

export function RulePage({ id }: { id: string }) {
  const rules = useApi<Rule[]>("/rules");
  const from = previous();
  return (
    <>
      <p>
        <Link to={from?.startsWith("/rules") ? from : "/rules"}>All rules</Link>
      </p>
      <Loaded of={rules} rows={8}>
        {(all) => {
          const rule = all.find((r) => r.id === id);
          if (!rule) {
            return (
              <Empty title={`There is no rule ${id}`}>
                <p>It may belong to a rule pack that is not on this server.</p>
              </Empty>
            );
          }
          return <Detail rule={rule} />;
        }}
      </Loaded>
    </>
  );
}

function Detail({ rule: r }: { rule: Rule }) {
  return (
    <article className="finding">
      <header>
        <div>
          <Title page={r.title}>{r.title}</Title>
          <p>
            <SeverityMark value={r.severity} /> {r.id}
          </p>
        </div>
      </header>
      <div className="columns">
        <div>
          <p className="lead">
            <Message text={r.message} />
          </p>
          <h2>How to fix it</h2>
          <p>
            <Message text={r.remediation} />
          </p>
          {r.examples.length > 0 && <h2>Examples</h2>}
          {r.examples.map((e, i) => (
            <div key={i} className="example">
              {e.bad && <Example name={`Reported, ${languageName(e.language)}`} code={e.bad} />}
              {e.good && <Example name={`Not reported, ${languageName(e.language)}`} code={e.good} />}
            </div>
          ))}
        </div>
        <aside>
          <dl className="facts">
            <dt>Quality</dt>
            <dd>{label(r.domain)}</dd>
            <dt>Category</dt>
            <dd>{label(r.category)}</dd>
            <dt>Certainty</dt>
            <dd>{r.assessment === "confirmed" ? "Confirmed by the analysis" : "Potential. Needs a look at the context"}</dd>
            <dt>Confidence</dt>
            <dd>{label(r.confidence)}</dd>
            <dt>Found through</dt>
            <dd>{label(r.detection)}</dd>
            {r.cwe && (
              <>
                <dt>Weakness</dt>
                <dd>
                  <a href={`https://cwe.mitre.org/data/definitions/${r.cwe.replace(/\D/g, "")}.html`} rel="noreferrer">
                    {r.cwe}
                  </a>
                </dd>
              </>
            )}
            <dt>Languages</dt>
            <dd>{r.languages.map(languageName).join(", ")}</dd>
            <dt>Rule pack</dt>
            <dd>{r.pack}</dd>
          </dl>
        </aside>
      </div>
    </article>
  );
}

function Example({ name, code }: { name: string; code: string }) {
  return (
    <figure>
      <figcaption>{name}</figcaption>
      <pre className="code" tabIndex={0}>
        <code>{code.trimEnd()}</code>
      </pre>
    </figure>
  );
}
