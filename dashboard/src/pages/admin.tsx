import { type FormEvent, useState } from "react";
import { request, useApi } from "../api.ts";
import { count, date } from "../format.ts";
import { useSession } from "../session.ts";
import { Dialog, Field, Loaded, Notice, Title, announce, useAction } from "../ui.tsx";
import { BlockedAddresses, Users } from "./users.tsx";

export function Admin() {
  const { local } = useSession();
  return (
    <>
      <Title page="Administration">Administration</Title>
      {!local && <Users />}
      {!local && <BlockedAddresses />}
      <Packs />
    </>
  );
}

interface Pack {
  name: string;
  content: string;
  updated_at: string;
}

const EXAMPLE = `schema: 1
pack: { id: team, name: Team rules, version: 1.0.0 }
rules:
  - id: TEAM-0001
    title: Use the logger
    severity: low
    confidence: high
    category: style
    languages: [python]
    message: "\`print\` bypasses the log configuration."
    remediation: "Use \`logging.getLogger(__name__)\`."
    match:
      - call: { callee: [print] }
    tests:
      - language: python
        bad: print("done")
        good: log.info("done")
`;

function Packs() {
  const packs = useApi<Pack[]>("/packs");
  const [name, setName] = useState("");
  const [content, setContent] = useState("");
  const [removing, setRemoving] = useState<string | null>(null);
  const { busy, error, run } = useAction(async () => {
    const saved = await request<{ rules: number; examples: number }>("PUT", `/packs/${encodeURIComponent(name.trim())}`, { content });
    announce(`Saved ${count(saved.rules, "rule")}. ${count(saved.examples, "example")} passed`);
    packs.reload();
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void run();
  };
  const edits = packs.data?.some((p) => p.name === name.trim());
  return (
    <section className="settings">
      <h2>Rule packs</h2>
      <p>Your own rules, in addition to the built-in ones. They apply to all projects that this server analyzes, from the next analysis on.</p>
      <Loaded of={packs} rows={2}>
        {(all) =>
          all.length ? (
            <ul className="rows">
              {all.map((p) => (
                <li key={p.name}>
                  <span>
                    <strong>{p.name}</strong>
                    <span className="muted">Changed {date(p.updated_at)}</span>
                  </span>
                  <button
                    onClick={() => {
                      setName(p.name);
                      setContent(p.content);
                    }}
                  >
                    Edit
                  </button>
                  <button onClick={() => setRemoving(p.name)}>Delete</button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted">There are no packs yet.</p>
          )
        }
      </Loaded>
      <h3>{edits ? `Edit ${name.trim()}` : "Add pack"}</h3>
      <form onSubmit={submit}>
        <Field name="Name" hint="Letters, digits, hyphens, underscores and dots.">
          {(props) => <input {...props} required maxLength={60} pattern="[A-Za-z0-9._\-]+" value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <Field name="Rules" hint="YAML. The examples of each rule are run before the pack is saved.">
          {(props) => <textarea {...props} className="mono" rows={16} required spellCheck={false} value={content} onChange={(e) => setContent(e.target.value)} />}
        </Field>
        {error && (
          <Notice kind="error">
            <span className="pre">{error}</span>
          </Notice>
        )}
        <div className="actions">
          <button className="primary" aria-busy={busy}>
            Check and save
          </button>
          {!content && (
            <button type="button" onClick={() => setContent(EXAMPLE)}>
              Start with an example
            </button>
          )}
        </div>
      </form>
      {removing && (
        <Dialog
          title={`Delete the pack ${removing}?`}
          action="Delete pack"
          danger
          onClose={() => setRemoving(null)}
          onConfirm={async () => {
            await request("DELETE", `/packs/${encodeURIComponent(removing)}`);
            packs.reload();
            announce("Pack deleted");
          }}
        >
          <p>Its rules no longer apply. Findings of earlier analyses stay until the next one.</p>
        </Dialog>
      )}
    </section>
  );
}
