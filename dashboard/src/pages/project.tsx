import { useEffect, useMemo, useRef, useState } from "react";
import { type Analysis, type Project, request, useApi } from "../api.ts";
import { type Folder, contents } from "../folder.ts";
import { ago, date } from "../format.ts";
import { navigate, useLocation, withQuery } from "../router.ts";
import { ProjectContext, type ProjectState, useProject } from "../session.ts";
import { Dialog, Empty, GateMark, Link, Loaded, Notice, Title, announce, useAction } from "../ui.tsx";
import { Activity } from "./activity.tsx";
import { Code } from "./code.tsx";
import { Dependencies } from "./dependencies.tsx";
import { FindingPage, Findings } from "./findings.tsx";
import { FolderInput } from "./folder-input.tsx";
import { Overview } from "./overview.tsx";
import { Settings } from "./settings.tsx";

const TABS = [
  ["", "Overview"],
  ["findings", "Findings"],
  ["code", "Code"],
  ["dependencies", "Dependencies"],
  ["activity", "Activity"],
] as const;

export function ProjectPages({ slug, page }: { slug: string; page: string }) {
  const address = `/projects/${encodeURIComponent(slug)}`;
  const { query } = useLocation();
  // Faster while an analysis runs, slow otherwise to notice results of builds.
  const project = useApi<Project>(address, 30_000);
  const running = project.data?.progress != null;
  const { reload } = project;
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(reload, 1500);
    return () => clearInterval(timer);
  }, [running, reload]);

  const earlier = query.get("analysis");
  const latest = project.data?.latest;
  const analysis = earlier ?? latest?.id;
  const state = useMemo<ProjectState | null>(
    () =>
      project.data
        ? {
            project: project.data,
            reload,
            earlier,
            analysis: analysis === undefined ? null : `${address}/analyses/${analysis}`,
            link: (target, extra = {}) =>
              withQuery(target ? `${address}/${target}` : address, new URLSearchParams(extra), { analysis: earlier }),
          }
        : null,
    [project.data, reload, earlier, analysis, address],
  );
  return (
    <Loaded of={project} rows={8}>
      {() =>
        state && (
          <ProjectContext value={state}>
            <Head page={page} />
            <Page page={page} />
          </ProjectContext>
        )
      }
    </Loaded>
  );
}

function Head({ page }: { page: string }) {
  const { project, link, reload, earlier } = useProject();
  const { latest, progress, can_manage: manages } = project;
  const { busy, error, run } = useAction(async () => {
    await request("POST", `/projects/${project.slug}/analyses`, {});
    reload();
  });
  const [choosing, setChoosing] = useState(false);
  const analyze = () => (project.source.kind === "folder" ? setChoosing(true) : void run());
  const finished = useRef(latest?.id);
  useEffect(() => {
    if (latest && finished.current !== latest.id) {
      finished.current = latest.id;
      announce("A new analysis has finished");
    }
  }, [latest]);
  const area = page.split("/")[0];
  const tabs = manages ? [...TABS, ["settings", "Settings"] as const] : TABS;
  return (
    <>
      <div className="page-head">
        <div>
          <p className="project-title">
            <Link to={link("")}>{project.name}</Link>
          </p>
          <p className="muted">
            {latest ? (
              <>
                {latest.overview && <GateMark passed={latest.overview.gate.passed} />}
                <time dateTime={latest.created_at} title={date(latest.created_at)}>
                  Analyzed {ago(latest.created_at)}
                </time>
                {latest.revision && <code title={latest.revision}>{latest.revision.slice(0, 10)}</code>}
              </>
            ) : (
              "Not analyzed yet"
            )}
          </p>
        </div>
        {manages && project.source.kind !== "upload" && (
          <button className="primary" aria-busy={busy || progress !== null} onClick={() => progress === null && analyze()}>
            {progress !== null ? "Analyzing" : project.source.kind === "folder" ? "Upload folder" : "Analyze now"}
          </button>
        )}
      </div>
      <nav className="tabs" aria-label="Project">
        {tabs.map(([id, name]) => (
          <Link key={id} to={link(id)} aria-current={area === id ? "page" : undefined}>
            {name}
          </Link>
        ))}
      </nav>
      {choosing && <UploadFolder onClose={() => setChoosing(false)} />}
      {progress !== null && <Notice kind="info">{progress}</Notice>}
      {error && <Notice kind="error">{error}</Notice>}
      {progress === null && <LastFailure />}
      {earlier && (
        <Notice kind="info" action={<Link to={location.pathname}>Show the latest analysis</Link>}>
          You are looking at analysis {earlier}, not at the latest one.
        </Notice>
      )}
    </>
  );
}

function UploadFolder({ onClose }: { onClose: () => void }) {
  const { project, reload } = useProject();
  const [folder, setFolder] = useState<Folder | null>(null);
  return (
    <Dialog
      title={`Analyze ${project.name} again`}
      action="Upload and analyze"
      onClose={onClose}
      onConfirm={async () => {
        if (folder) await request("POST", `/projects/${project.slug}/folder`, await contents(folder));
        reload();
      }}
    >
      <p>Choose the folder with the current code. Its files are read, never run, and deleted after the analysis.</p>
      <FolderInput folder={folder} onChange={setFolder} />
    </Dialog>
  );
}

/** Tells when an analysis after the shown one has failed. */
function LastFailure() {
  const { project } = useProject();
  const history = useApi<Analysis[]>(project.source.kind === "upload" ? null : `/projects/${project.slug}/analyses`);
  const { reload } = history;
  const newest = project.latest?.id;
  useEffect(reload, [reload, newest, project.progress]);
  const last = history.data?.[0];
  if (last?.status !== "failed") return null;
  return (
    <Notice kind="error">
      The analysis of {date(last.created_at)} failed. <span className="pre">{last.error}</span>
    </Notice>
  );
}

function Page({ page }: { page: string }) {
  const { analysis, project } = useProject();
  const [area, ...rest] = page.split("/");
  if (area === "settings" && project.can_manage) return <Settings />;
  if (area === "activity") return <Activity />;
  if (analysis === null) return <FirstSteps />;
  if (area === "" && !rest.length) return <Overview />;
  if (area === "findings" && rest.length === 0) return <Findings />;
  if (area === "findings" && rest[0]) return <FindingPage fingerprint={rest[0]} />;
  if (area === "code") return <Code />;
  if (area === "dependencies") return <Dependencies />;
  return (
    <Empty title="This page does not exist">
      <button onClick={() => navigate(`/projects/${project.slug}`)}>Go to the overview</button>
    </Empty>
  );
}

function FirstSteps() {
  const { project, link } = useProject();
  const manages = project.can_manage;
  if (project.progress !== null) {
    return (
      <Empty title="The first analysis is running">
        <Title page={project.name} hidden>
          {project.name}
        </Title>
        <p>The results appear here when it is done. You can leave this page in the meantime.</p>
      </Empty>
    );
  }
  return (
    <Empty title="There are no results yet">
      <Title page={project.name} hidden>
        {project.name}
      </Title>
      {project.source.kind === "upload" ? (
        <p>
          The results appear after the first report has been sent.{" "}
          {manages && <Link to={`${link("settings")}#uploads`}>Create a token and set up the build</Link>}
        </p>
      ) : (
        <p>{manages ? "Start the first analysis with the button above." : "The owner has not started an analysis."}</p>
      )}
    </Empty>
  );
}
