import { type RefCallback, useCallback } from "react";
import { type Folder, MAX_FOLDER_BYTES, readFolder } from "../folder.ts";
import { count, number } from "../format.ts";
import { Field } from "../ui.tsx";

/** Lets the user choose a folder, and tells what is sent before anything is sent. */
export function FolderInput({ folder, onChange }: { folder: Folder | null; onChange: (folder: Folder) => void }) {
  const problem = folder && problemOf(folder);
  // Without this attribute, browsers only offer single files. React does not know it.
  const directory = useCallback<RefCallback<HTMLInputElement>>((input) => {
    input?.setAttribute("webkitdirectory", "");
    input?.setCustomValidity(problem ?? "");
  }, [problem]);
  const hint = folder
    ? `${count(folder.files.length, "file")} with ${size(folder.bytes)} will be sent. ${number(folder.left)} others stay on your computer.`
    : "CodeForge finds mistakes and security holes in the code. It is not a virus scanner.";
  return (
    <Field name="Folder" hint={hint} error={problem ?? undefined}>
      {(props) => (
        // Browsers label file inputs in their own language, so the input lies invisibly on top of this.
        <span className="picker">
          <input {...props} ref={directory} type="file" multiple required onChange={(e) => e.target.files?.length && onChange(readFolder(e.target.files))} />
          <span className="button" aria-hidden="true">
            Choose folder
          </span>
          <span aria-hidden="true">{folder?.name ?? "No folder chosen"}</span>
        </span>
      )}
    </Field>
  );
}

function problemOf(folder: Folder): string | null {
  if (!folder.files.length) return "This folder contains no source code that CodeForge knows. Finished programs such as .jar or .exe files cannot be analyzed.";
  if (folder.bytes > MAX_FOLDER_BYTES) return `The source files have ${size(folder.bytes)}. Up to ${MAX_FOLDER_BYTES / 1024 / 1024} MB are possible. Choose a smaller folder, or analyze it on your computer.`;
  return null;
}

function size(bytes: number): string {
  return bytes < 1024 * 1024 ? `${Math.ceil(bytes / 1024)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}
