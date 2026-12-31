import { type FormEvent, useEffect, useState } from "react";
import { type Source, type Token, request, useApi } from "../api.ts";
import { ago, date } from "../format.ts";
import { navigate } from "../router.ts";
import { useProject, useSession } from "../session.ts";
import { Copy, Dialog, Field, Loaded, Notice, Title, announce, useAction } from "../ui.tsx";

export function Settings() {
  const { project } = useProject();
  const { local } = useSession();
  useEffect(() => {
    if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
  }, []);
  return (
    <>
      <Title page={`Settings of ${project.name}`} hidden>
        Settings
      </Title>
      <General />
      {!local && <Uploads />}
      <Remove />
    </>
  );
}

function General() {
  const { project, reload } = useProject();
  const { local } = useSession();
  const git = project.source.kind === "git" ? project.source : null;
  const [name, setName] = useState(project.name);
  const [url, setUrl] = useState(git?.url ?? "");
  const [branch, setBranch] = useState(git?.branch ?? "");
  const [open, setOpen] = useState(project.public);
  const [config, setConfig] = useState(project.config);
  const { busy, error, run } = useAction(async () => {
    const source: Source = git ? { kind: "git", url: url.trim(), branch: branch.trim() || undefined } : project.source;
    await request("PUT", `/projects/${project.slug}`, { name, source, public: open, config });
    reload();
    announce("Settings saved");
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void run();
  };
  return (
    <form className="settings" onSubmit={submit}>
      <h2>General</h2>
      <Field name="Name">{(props) => <input {...props} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
      {git && (
        <>
          <Field name="Repository address">{(props) => <input {...props} type="url" required value={url} onChange={(e) => setUrl(e.target.value)} />}</Field>
          <Field name="Branch (optional)" hint="Leave this empty to use the default branch.">
            {(props) => <input {...props} value={branch} onChange={(e) => setBranch(e.target.value)} />}
          </Field>
        </>
      )}
      {!local && (
        <label className="choice">
          <input type="checkbox" checked={open} onChange={(e) => setOpen(e.target.checked)} />
          <span>
            <strong>Public</strong>
            <span className="hint">Everybody, also without an account, can read the results and the source code.</span>
          </span>
        </label>
      )}
      {project.source.kind !== "upload" && (
        <Field
          name="Configuration (optional)"
          hint={
            <>
              Text of a <code>codeforge.toml</code>: thresholds, excluded files, disabled rules, severities and the quality gate. It replaces the file in the
              repository and applies from the next analysis on.
            </>
          }
        >
          {(props) => (
            <textarea {...props} className="mono" rows={10} spellCheck={false} value={config} placeholder={'[gate]\nfail_on = "high"\n\n[rules]\ndisabled = ["CF-M0601"]'} onChange={(e) => setConfig(e.target.value)} />
          )}
        </Field>
      )}
      {error && (
        <Notice kind="error">
          <span className="pre">{error}</span>
        </Notice>
      )}
      <button className="primary" aria-busy={busy}>
        Save settings
      </button>
    </form>
  );
}

function Uploads() {
  const { project } = useProject();
  const tokens = useApi<Token[]>(`/projects/${project.slug}/tokens`);
  const [name, setName] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const [revoking, setRevoking] = useState<Token | null>(null);
  const { busy, error, run } = useAction(async () => {
    const created = await request<{ secret: string }>("POST", `/projects/${project.slug}/tokens`, { name });
    setSecret(created.secret);
    setName("");
    tokens.reload();
  });
  const command = `codeforge scan --upload ${location.origin} --project ${project.slug}`;
  return (
    <section id="uploads" className="settings">
      <h2>Reports from builds</h2>
      <p>
        A build sends its report with this command. It needs a token in the variable <code>CODEFORGE_TOKEN</code>. Add <code>--with-source</code> to show the
        source code here as well.
      </p>
      <p className="command">
        <code>{command}</code>
        <Copy text={command} name="command" />
      </p>
      <h3>Tokens</h3>
      <Loaded of={tokens} rows={2}>
        {(all) =>
          all.length ? (
            <ul className="rows">
              {all.map((t) => (
                <li key={t.id}>
                  <span>
                    <strong>{t.name}</strong>
                    <span className="muted">
                      Created {date(t.created_at)}, {t.last_used_at ? `last used ${ago(t.last_used_at)}` : "never used"}
                    </span>
                  </span>
                  <button onClick={() => setRevoking(t)}>Revoke</button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted">There are no tokens yet.</p>
          )
        }
      </Loaded>
      {secret && (
        <Notice kind="warning" action={<Copy text={secret} name="token" />}>
          Store this token as a secret of your build now. It is not shown again.
          <br />
          <code className="secret">{secret}</code>
        </Notice>
      )}
      {error && <Notice kind="error">{error}</Notice>}
      <form
        className="one-line"
        onSubmit={(event) => {
          event.preventDefault();
          void run();
        }}
      >
        <Field name="Name of a new token">{(props) => <input {...props} required maxLength={100} placeholder="GitHub Actions" value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <button aria-busy={busy}>Create token</button>
      </form>
      {revoking && (
        <Dialog
          title={`Revoke the token “${revoking.name}”?`}
          action="Revoke token"
          danger
          onClose={() => setRevoking(null)}
          onConfirm={async () => {
            await request("DELETE", `/projects/${project.slug}/tokens/${revoking.id}`);
            tokens.reload();
            announce("Token revoked");
          }}
        >
          <p>Builds that use it can no longer send reports.</p>
        </Dialog>
      )}
    </section>
  );
}

function Remove() {
  const { project } = useProject();
  const [asking, setAsking] = useState(false);
  return (
    <section className="settings">
      <h2>Delete project</h2>
      <p>This deletes all analyses, accepted findings and tokens of {project.name}. The code itself is not touched.</p>
      <button className="danger" onClick={() => setAsking(true)}>
        Delete project
      </button>
      {asking && (
        <Dialog
          title={`Delete ${project.name}?`}
          action="Delete project"
          danger
          onClose={() => setAsking(false)}
          onConfirm={async () => {
            await request("DELETE", `/projects/${project.slug}`);
            navigate("/");
            announce("Project deleted");
          }}
        >
          <p>All analyses, accepted findings and tokens of this project are deleted. This cannot be undone.</p>
        </Dialog>
      )}
    </section>
  );
}
