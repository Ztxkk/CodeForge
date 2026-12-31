import { useEffect, useState } from "react";
import { type Project, useApi } from "../api.ts";
import { ago, count, date, short } from "../format.ts";
import { navigate } from "../router.ts";
import { useSession } from "../session.ts";
import { Empty, GateMark, Link, Loaded, RatingMark, SeverityBar, Title } from "../ui.tsx";

export function Projects() {
  const { adds, user, local, registration } = useSession();
  const projects = useApi<Project[]>("/projects");
  const [search, setSearch] = useState("");
  const only = local && projects.data?.length === 1 ? projects.data[0] : undefined;
  useEffect(() => {
    if (only) navigate(`/projects/${only.slug}`, { replace: true });
  }, [only]);

  return (
    <>
      <div className="page-head">
        <Title page="Projects">Projects</Title>
        {adds && !local && (projects.data?.length ?? 0) > 0 && (
          <Link to="/new" className="button primary">
            Add project
          </Link>
        )}
      </div>
      {!user && registration && (
        <div className="intro">
          <p className="lead">CodeForge finds security holes, bugs and maintenance costs in source code, and shows where the data comes from.</p>
          <p>Everybody can look at public projects. With a free account you can analyze your own folders and repositories.</p>
          <Link to="/register" className="button primary">
            Create account
          </Link>
        </div>
      )}
      <Loaded of={projects} rows={6}>
        {(all) => {
          if (!all.length) {
            return adds ? (
              <Empty title="Add your first project">
                <p>CodeForge can clone a public repository, or receive reports from your build.</p>
                <Link to="/new" className="button primary">
                  Add project
                </Link>
              </Empty>
            ) : (
              <Empty title={user ? "There are no projects yet" : "There are no public projects"}>
                <p>{user ? "An administrator can add one." : "Projects appear here when their owners make them public."}</p>
              </Empty>
            );
          }
          const wanted = search.trim().toLowerCase();
          const shown = all.filter((p) => p.name.toLowerCase().includes(wanted) || p.slug.includes(wanted));
          return (
            <>
              {all.length > 6 && (
                <input type="search" aria-label="Search projects" placeholder="Search projects" value={search} onChange={(e) => setSearch(e.target.value)} />
              )}
              {shown.length ? (
                <ul className="projects">
                  {shown.map((p) => (
                    <Row key={p.slug} project={p} />
                  ))}
                </ul>
              ) : (
                <Empty title="No project has this name">
                  <button onClick={() => setSearch("")}>Clear the search</button>
                </Empty>
              )}
            </>
          );
        }}
      </Loaded>
    </>
  );
}

function Row({ project }: { project: Project }) {
  const { user } = useSession();
  const overview = project.latest?.overview;
  return (
    <li>
      <div className="project-name">
        <h2>
          <Link to={`/projects/${project.slug}`}>{project.name}</Link>
        </h2>
        <p className="muted">
          {project.progress ? (
            project.progress
          ) : project.latest ? (
            <time dateTime={project.latest.created_at} title={date(project.latest.created_at)}>
              Analyzed {ago(project.latest.created_at)}
            </time>
          ) : (
            "Not analyzed yet"
          )}
          {project.public && <span className="tag">Public</span>}
          {project.owner && user?.name !== project.owner && <span className="tag plain">{project.owner}</span>}
        </p>
      </div>
      {overview ? (
        <>
          <GateMark passed={overview.gate.passed} />
          <div className="ratings">
            {(["security", "reliability", "maintainability"] as const).map((domain) => (
              <span key={domain} title={domain.charAt(0).toUpperCase() + domain.slice(1)}>
                <RatingMark value={overview.ratings[domain]} of={domain} />
              </span>
            ))}
          </div>
          <div className="project-findings">
            <span>{count(overview.summary.findings, "finding")}</span>
            <SeverityBar counts={overview.summary.by_severity} />
          </div>
          <div className="muted">{short(overview.summary.code_lines)} lines of code</div>
        </>
      ) : null}
    </li>
  );
}
