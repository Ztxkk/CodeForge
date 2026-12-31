import { type FormEvent, useState } from "react";
import { type Project, request } from "../api.ts";
import { type Folder, contents } from "../folder.ts";
import { navigate } from "../router.ts";
import { Field, Link, Notice, Title, useAction } from "../ui.tsx";
import { FolderInput } from "./folder-input.tsx";

export function NewProject() {
  const [name, setName] = useState("");
  const [kind, setKind] = useState<"git" | "folder" | "upload">("git");
  const [url, setUrl] = useState("");
  const [branch, setBranch] = useState("");
  const [folder, setFolder] = useState<Folder | null>(null);
  const [open, setOpen] = useState(false);
  const { busy, error, run } = useAction(async () => {
    const source = kind === "git" ? { kind, url: url.trim(), branch: branch.trim() || undefined } : { kind };
    const project = await request<Project>("POST", "/projects", { name: name.trim(), source, public: open });
    const address = `/projects/${project.slug}`;
    try {
      if (kind === "git") await request("POST", `${address}/analyses`, {});
      if (kind === "folder" && folder) await request("POST", `${address}/folder`, await contents(folder));
    } catch (failure) {
      // Trying again must not leave a second, empty project behind.
      await request("DELETE", address);
      throw failure;
    }
    navigate(kind === "upload" ? `${address}/settings#uploads` : address);
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void run();
  };
  /** Most people paste the address first. */
  const suggest = () => {
    if (!name) setName(url.trim().replace(/\/+$/, "").split("/").pop()?.replace(/\.git$/, "") ?? "");
  };
  return (
    <form className="narrow wide" onSubmit={submit}>
      <Title page="Add project">Add project</Title>
      {error && <Notice kind="error">{error}</Notice>}
      <fieldset>
        <legend>Where does the code come from?</legend>
        <label className="choice">
          <input type="radio" name="kind" checked={kind === "git"} onChange={() => setKind("git")} />
          <span>
            <strong>Public repository</strong>
            <span className="hint">CodeForge clones and analyzes it whenever you ask for it.</span>
          </span>
        </label>
        <label className="choice">
          <input type="radio" name="kind" checked={kind === "folder"} onChange={() => setKind("folder")} />
          <span>
            <strong>Folder on this computer</strong>
            <span className="hint">Your browser sends the source files. They are read, never run, and deleted after the analysis.</span>
          </span>
        </label>
        <label className="choice">
          <input type="radio" name="kind" checked={kind === "upload"} onChange={() => setKind("upload")} />
          <span>
            <strong>Report of a build</strong>
            <span className="hint">Your build runs CodeForge and sends the report. Private code stays where it is.</span>
          </span>
        </label>
      </fieldset>
      {kind === "git" && (
        <>
          <Field name="Repository address" hint="For example https://github.com/owner/repository">
            {(props) => <input {...props} type="url" required value={url} onChange={(e) => setUrl(e.target.value)} onBlur={suggest} />}
          </Field>
          <Field name="Branch (optional)" hint="Leave this empty to use the default branch.">
            {(props) => <input {...props} value={branch} onChange={(e) => setBranch(e.target.value)} />}
          </Field>
        </>
      )}
      {kind === "folder" && (
        <FolderInput
          folder={folder}
          onChange={(chosen) => {
            setFolder(chosen);
            if (!name) setName(chosen.name.slice(0, 100));
          }}
        />
      )}
      <Field name="Project name">{(props) => <input {...props} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
      <label className="choice">
        <input type="checkbox" checked={open} onChange={(e) => setOpen(e.target.checked)} />
        <span>
          <strong>Public</strong>
          <span className="hint">Everybody, also without an account, can read the results and the source code.</span>
        </span>
      </label>
      <div className="actions">
        <button className="primary" aria-busy={busy}>
          {kind === "upload" ? "Add project" : "Add and analyze"}
        </button>
        <Link to="/" className="button">
          Cancel
        </Link>
      </div>
    </form>
  );
}
