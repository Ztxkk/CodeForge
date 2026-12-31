import { useEffect, useMemo, useState } from "react";
import { type Counts, type Finding, type FindingPage as Page, type FindingRow, type Rule, request, useApi } from "../api.ts";
import { SEVERITIES, count, effort, label, languageName, number } from "../format.ts";
import { navigate, previous, useLocation, withQuery } from "../router.ts";
import { useProject } from "../session.ts";
import { Dialog, Empty, Field, Link, Loaded, Message, Notice, Pages, SeverityMark, Snippet, Title, announce } from "../ui.tsx";

const SIZE = 50;
const FACETS = ["severity", "domain", "category", "language", "rule"] as const;
const PARAMETERS = [...FACETS, "state", "path", "q", "assessment", "sort"];
const STATES = [
  ["", "Open"],
  ["new", "New"],
  ["suppressed", "Accepted"],
] as const;

export function Findings() {
  const { analysis, project } = useProject();
  const { path, query } = useLocation();
  const offset = Math.max(0, Number(query.get("offset")) || 0);
  const request = new URLSearchParams([...query].filter(([key]) => PARAMETERS.includes(key)));
  request.set("offset", String(offset));
  request.set("limit", String(SIZE));
  const findings = useApi<Page>(`${analysis}/findings?${request}`);
  const change = (changes: Record<string, string | null>) =>
    navigate(withQuery(path, query, { offset: null, ...changes }), { keepScroll: true });
  const chosen = PARAMETERS.filter((p) => !["state", "sort"].includes(p) && query.get(p));
  const reset = () => change(Object.fromEntries(chosen.map((p) => [p, null])));

  return (
    <>
      <Title page={`Findings in ${project.name}`} hidden>
        Findings
      </Title>
      <div className="explorer">
        <Facets page={findings.data} query={query} change={change} />
        <section aria-label="Findings" aria-busy={findings.loading}>
          <div className="toolbar">
            <div className="segments" role="group" aria-label="State">
              {STATES.map(([id, name]) => (
                <button key={id} aria-pressed={(query.get("state") ?? "") === id} onClick={() => change({ state: id })}>
                  {name}
                </button>
              ))}
            </div>
            <Search value={query.get("q") ?? ""} onChange={(q) => change({ q })} />
            <label className="inline">
              Sort by
              <select value={query.get("sort") ?? "severity"} onChange={(e) => change({ sort: e.target.value })}>
                <option value="severity">Severity</option>
                <option value="location">Location</option>
                <option value="rule">Rule</option>
              </select>
            </label>
          </div>
          {chosen.length > 0 && (
            <p className="chosen">
              {query.get("path") && (
                <span>
                  Only in <code>{query.get("path")}</code>
                </span>
              )}
              <button onClick={reset}>Remove all filters</button>
            </p>
          )}
          <Loaded of={findings} rows={12}>
            {(data) =>
              data.total ? (
                <>
                  <p className="muted" role="status">
                    {count(data.total, "finding")}
                  </p>
                  <ul className="findings">
                    {data.findings.map((f) => (
                      <Row key={f.fingerprint} finding={f} />
                    ))}
                  </ul>
                  <Pages total={data.total} size={SIZE} offset={offset} onChange={(o) => navigate(withQuery(path, query, { offset: o ? String(o) : null }))} />
                </>
              ) : chosen.length ? (
                <Empty title="No finding fits these filters">
                  <button onClick={reset}>Remove all filters</button>
                </Empty>
              ) : (
                <Empty title={query.get("state") === "new" ? "No new findings" : query.get("state") ? "No finding was accepted" : "No open findings"}>
                  {!query.get("state") && <p>The rules found nothing to report. This does not prove that the code has no problems.</p>}
                </Empty>
              )
            }
          </Loaded>
        </section>
      </div>
    </>
  );
}

/** Waits for a pause in typing before the address changes. */
function Search({ value, onChange }: { value: string; onChange: (text: string) => void }) {
  const [text, setText] = useState(value);
  useEffect(() => setText(value), [value]);
  useEffect(() => {
    if (text === value) return;
    const timer = setTimeout(() => onChange(text), 300);
    return () => clearTimeout(timer);
  });
  return <input type="search" aria-label="Search findings" placeholder="Title, rule, path or message" value={text} onChange={(e) => setText(e.target.value)} />;
}

function Facets({ page, query, change }: { page: Page | undefined; query: URLSearchParams; change: (c: Record<string, string | null>) => void }) {
  const rules = useApi<Rule[]>("/rules");
  const titles = useMemo(() => new Map(rules.data?.map((r) => [r.id, r.title])), [rules.data]);
  const wide = window.matchMedia("(min-width: 900px)").matches;
  const name = (facet: string, value: string) => {
    if (facet === "language") return languageName(value);
    if (facet === "rule") return titles.get(value) ?? value;
    return label(value);
  };
  return (
    <details className="facets" open={wide}>
      <summary>Filters</summary>
      {FACETS.map((facet) => {
        const chosen = (query.get(facet) ?? "").split(",").filter(Boolean);
        const counts: Counts = page?.facets[facet] ?? {};
        const toggle = (value: string) => {
          const next = chosen.includes(value) ? chosen.filter((v) => v !== value) : [...chosen, value];
          change({ [facet]: next.join(",") });
        };
        return <Facet key={facet} facet={facet} counts={counts} chosen={chosen} toggle={toggle} name={(v) => name(facet, v)} />;
      })}
    </details>
  );
}

const SHOWN = 8;

function Facet({ facet, counts, chosen, toggle, name }: { facet: (typeof FACETS)[number]; counts: Counts; chosen: string[]; toggle: (value: string) => void; name: (value: string) => string }) {
  const [all, setAll] = useState(false);
  const values = [...new Set([...Object.keys(counts), ...chosen])];
  if (facet === "severity") values.sort((a, b) => SEVERITIES.indexOf(a as never) - SEVERITIES.indexOf(b as never));
  else values.sort((a, b) => (counts[b] ?? 0) - (counts[a] ?? 0) || a.localeCompare(b));
  if (!values.length) return null;
  const shown = all ? values : values.filter((v, i) => i < SHOWN || chosen.includes(v));
  return (
    <fieldset>
      <legend>{facet === "domain" ? "Quality" : label(facet)}</legend>
      {shown.map((value) => (
        <label key={value}>
          <input type="checkbox" checked={chosen.includes(value)} onChange={() => toggle(value)} />
          {facet === "severity" ? <SeverityMark value={value as never} /> : <span title={facet === "rule" ? value : undefined}>{name(value)}</span>}
          <span className="amount">{number(counts[value] ?? 0)}</span>
        </label>
      ))}
      {values.length > SHOWN && (
        <button className="quiet" onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${values.length}`}
        </button>
      )}
    </fieldset>
  );
}

function Row({ finding: f }: { finding: FindingRow }) {
  const { link } = useProject();
  return (
    <li>
      <SeverityMark value={f.severity} />
      <div>
        <Link to={link(`findings/${f.fingerprint}`)}>{f.title}</Link>
        {f.new && f.open && <span className="tag">New</span>}
        {f.assessment === "potential" && <span className="tag plain">Potential</span>}
        <p>
          <Message text={f.message} />
        </p>
        <code className="place">
          {f.path}:{f.line}
        </code>
      </div>
    </li>
  );
}

export function FindingPage({ fingerprint }: { fingerprint: string }) {
  const { analysis, link } = useProject();
  const finding = useApi<Finding>(`${analysis}/findings/${encodeURIComponent(fingerprint)}`);
  // The list as it was, with its filters.
  const from = previous();
  const list = from?.split("?")[0]?.endsWith("/findings") ? from : link("findings");
  return (
    <>
      <p>
        <Link to={list}>Back to the findings</Link>
      </p>
      <Loaded of={finding} rows={8}>
        {(f) => <Detail finding={f} reload={finding.reload} />}
      </Loaded>
    </>
  );
}

function Detail({ finding: f, reload }: { finding: Finding; reload: () => void }) {
  const { project, link, earlier, reload: reloadProject } = useProject();
  const [dialog, setDialog] = useState<"accept" | "reopen" | null>(null);
  const [reason, setReason] = useState("");
  const review = `/projects/${project.slug}/reviews/${encodeURIComponent(f.fingerprint)}`;
  const done = (text: string) => {
    announce(text);
    reload();
    reloadProject();
  };
  const place = `${f.location.path}:${f.location.start_line}`;
  return (
    <article className="finding">
      <header>
        <div>
          <Title page={f.title}>{f.title}</Title>
          <p>
            <SeverityMark value={f.severity} /> <Link to={link("code", { path: f.location.path, line: String(f.location.start_line) })}>{place}</Link>
          </p>
        </div>
        {project.can_manage && !earlier && (!f.suppression || f.suppression.kind === "review") && (
          <button onClick={() => setDialog(f.suppression ? "reopen" : "accept")}>{f.suppression ? "Reopen finding" : "Accept finding"}</button>
        )}
      </header>
      {f.suppression && (
        <Notice kind="info">
          {{ inline: "Accepted by a comment in the code", config: "Accepted in the configuration", review: "Accepted after a review" }[f.suppression.kind] ?? "Accepted"}
          : {f.suppression.reason}
        </Notice>
      )}
      <div className="columns">
        <div>
          <p className="lead">
            <Message text={f.message} />
          </p>
          {f.evidence.length > 0 && (
            <section>
              <h2>{f.evidence.length > 1 ? "How it happens" : "Evidence"}</h2>
              <ol className="trace">
                {f.evidence.map((step, i) => (
                  <li key={i}>
                    <span>
                      <Message text={step.message} />
                    </span>
                    <Link to={link("code", { path: step.location.path, line: String(step.location.start_line) })}>
                      {step.location.path}:{step.location.start_line}
                    </Link>
                    <code>{step.code}</code>
                  </li>
                ))}
              </ol>
            </section>
          )}
          {f.snippet.lines.length > 0 && (
            <section>
              <h2>Code</h2>
              <Snippet start={f.snippet.start_line} lines={f.snippet.lines} marked={(n) => n >= f.location.start_line && n <= f.location.end_line} />
            </section>
          )}
          <section>
            <h2>How to fix it</h2>
            <p>
              <Message text={f.remediation} />
            </p>
          </section>
        </div>
        <aside>
          <dl className="facts">
            <dt>Certainty</dt>
            <dd>{f.assessment === "confirmed" ? "Confirmed by the analysis" : "Potential. Check whether it applies here"}</dd>
            <dt>Confidence</dt>
            <dd>{label(f.confidence)}</dd>
            <dt>Category</dt>
            <dd>{label(f.category)}</dd>
            <dt>Rule</dt>
            <dd>
              <Link to={`/rules/${encodeURIComponent(f.rule_id)}`}>{f.rule_id}</Link>
            </dd>
            {f.cwe && (
              <>
                <dt>Weakness</dt>
                <dd>
                  <a href={`https://cwe.mitre.org/data/definitions/${f.cwe.replace(/\D/g, "")}.html`} rel="noreferrer">
                    {f.cwe}
                  </a>
                </dd>
              </>
            )}
            <dt>Effort</dt>
            <dd>About {effort(f.effort_minutes)}</dd>
          </dl>
        </aside>
      </div>
      {dialog === "accept" && (
        <Dialog
          title="Accept this finding?"
          action="Accept finding"
          onClose={() => setDialog(null)}
          onConfirm={async () => {
            await request("PUT", review, { reason });
            done("Finding accepted");
          }}
        >
          <p>It no longer counts for ratings and the quality gate, now and in later analyses. You can reopen it at any time.</p>
          <Field name="Reason" hint="Others read this when they wonder why it was accepted.">
            {(props) => <textarea {...props} required maxLength={1000} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} />}
          </Field>
        </Dialog>
      )}
      {dialog === "reopen" && (
        <Dialog
          title="Reopen this finding?"
          action="Reopen finding"
          onClose={() => setDialog(null)}
          onConfirm={async () => {
            await request("DELETE", review);
            done("Finding reopened");
          }}
        >
          <p>It counts for ratings and the quality gate again. The reason for accepting it is deleted.</p>
        </Dialog>
      )}
    </article>
  );
}
