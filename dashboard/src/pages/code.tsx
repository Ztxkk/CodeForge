import { useEffect, useMemo, useRef } from "react";
import { type FileEntry, type Finding, type SourceView, useApi } from "../api.ts";
import { count, languageName, number } from "../format.ts";
import { useLocation } from "../router.ts";
import { useProject } from "../session.ts";
import { list } from "../tree.ts";
import { Empty, Link, Loaded, Message, Notice, SeverityMark, Title } from "../ui.tsx";

export function Code() {
  const { analysis, project } = useProject();
  const { query } = useLocation();
  const path = query.get("path") ?? "";
  const files = useApi<FileEntry[]>(`${analysis}/files`);
  return (
    <>
      <Title page={path || `Code of ${project.name}`} hidden>
        Code
      </Title>
      <Crumbs path={path} />
      <Loaded of={files} rows={12}>
        {(all) => {
          const file = all.find((f) => f.path === path);
          // Findings in manifests have a place, although manifests are not analyzed as code.
          if (file || (path && !all.some((f) => f.path.startsWith(`${path}/`)))) {
            return <File path={path} entry={file} line={Number(query.get("line")) || null} />;
          }
          return <Folder files={all} path={path} />;
        }}
      </Loaded>
    </>
  );
}

function Crumbs({ path }: { path: string }) {
  const { link, project } = useProject();
  const parts = path ? path.split("/") : [];
  return (
    <nav className="crumbs" aria-label="Folder">
      <Link to={link("code")}>{project.name}</Link>
      {parts.map((part, i) => (
        <span key={i}>
          <span aria-hidden="true">/</span>
          {i === parts.length - 1 ? <strong aria-current="page">{part}</strong> : <Link to={link("code", { path: parts.slice(0, i + 1).join("/") })}>{part}</Link>}
        </span>
      ))}
    </nav>
  );
}

function Folder({ files, path }: { files: FileEntry[]; path: string }) {
  const { link } = useProject();
  const entries = useMemo(() => list(files, path), [files, path]);
  if (!entries.length) {
    return (
      <Empty title="There is no analyzed file here">
        <p>Files of other languages, and folders such as node_modules, are left out.</p>
      </Empty>
    );
  }
  return (
    <div className="scroll">
      <table className="files">
        <thead>
          <tr>
            <th>Name</th>
            <th className="num">Findings</th>
            <th className="num">Lines of code</th>
            <th className="num">Complexity</th>
            <th className="num">Duplicated lines</th>
          </tr>
        </thead>
        <tbody>
          {entries.map((e) => (
            <tr key={e.path}>
              <td>
                <span className={e.folder ? "entry folder" : "entry"}>
                  <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
                    <path d={e.folder ? "M1.500 3.500h4.500l1.500 2h7v7.500h-13z" : "M3.500 1.500h6l3 3v10h-9z"} />
                  </svg>
                  <Link to={link("code", { path: e.path })}>{e.name}</Link>
                  {e.folder && <span className="muted">{count(e.files, "file")}</span>}
                </span>
              </td>
              <td className="num">{e.findings ? <Link to={link("findings", { path: e.path })}>{number(e.findings)}</Link> : "0"}</td>
              <td className="num">{number(e.code_lines)}</td>
              <td className="num">{number(e.cyclomatic)}</td>
              <td className="num">{number(e.duplicated_lines)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function File({ path, entry, line }: { path: string; entry: FileEntry | undefined; line: number | null }) {
  const { analysis, project, link } = useProject();
  const source = useApi<SourceView>(`${analysis}/source?path=${encodeURIComponent(path)}`);
  const target = useRef<HTMLDivElement>(null);
  const loaded = source.data?.path === path;
  useEffect(() => {
    if (loaded && line) target.current?.scrollIntoView({ block: "center" });
  }, [loaded, line, path]);

  return (
    <Loaded of={source} rows={16}>
      {(view) => {
        const byLine = new Map<number, Finding[]>();
        for (const f of view.findings) byLine.set(f.location.start_line, [...(byLine.get(f.location.start_line) ?? []), f]);
        return (
          <>
            {entry && (
              <p className="muted">
                {languageName(entry.language)}, {count(entry.code_lines, "line")} of code, {count(entry.functions, "function")},{" "}
                {entry.findings ? <Link to={link("findings", { path })}>{count(entry.findings, "open finding")}</Link> : "no open findings"}
              </p>
            )}
            {view.lines === null ? (
              <>
                <Notice kind="info">
                  {project.source.kind === "upload"
                    ? "The text of this file is not on the server. Builds send it with `codeforge scan --upload … --with-source`."
                    : "The text of files is kept for the latest analysis only."}
                </Notice>
                <ul className="findings">
                  {view.findings.map((f) => (
                    <Annotation key={f.fingerprint} finding={f} />
                  ))}
                </ul>
              </>
            ) : (
              <div className="code source" tabIndex={0} role="group" aria-label={`Source of ${path}`}>
                {view.lines.map((pieces, i) => {
                  const found = byLine.get(i + 1);
                  const here = line === i + 1;
                  return (
                    <div key={i} ref={here ? target : undefined}>
                      <div className={here ? "line hit" : "line"}>
                        <Link className="number" to={link("code", { path, line: String(i + 1) })} keepScroll aria-label={`Line ${i + 1}`}>
                          {i + 1}
                        </Link>
                        <code>
                          {pieces.map(([text, kind], n) =>
                            kind ? (
                              <span key={n} className={`hl-${kind}`}>
                                {text}
                              </span>
                            ) : (
                              text
                            ),
                          )}
                        </code>
                      </div>
                      {found && (
                        <ul className="annotations">
                          {found.map((f) => (
                            <Annotation key={f.fingerprint} finding={f} />
                          ))}
                        </ul>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </>
        );
      }}
    </Loaded>
  );
}

function Annotation({ finding: f }: { finding: Finding }) {
  const { link } = useProject();
  return (
    <li className={f.suppression ? "accepted" : undefined}>
      <SeverityMark value={f.severity} />
      <div>
        <Link to={link(`findings/${f.fingerprint}`)}>{f.title}</Link>
        {f.suppression && <span className="tag plain">Accepted</span>}
        <p>
          <Message text={f.message} />
        </p>
      </div>
    </li>
  );
}
