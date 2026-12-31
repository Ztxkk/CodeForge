/** Folders derived from the paths of files. */
import type { FileEntry } from "./api.ts";

export interface Entry {
  name: string;
  path: string;
  folder: boolean;
  files: number;
  code_lines: number;
  findings: number;
  cyclomatic: number;
  duplicated_lines: number;
}

/** Contents of a folder: folders first, then files, each in alphabetical order. */
export function list(files: FileEntry[], folder: string): Entry[] {
  const prefix = folder ? `${folder}/` : "";
  const entries = new Map<string, Entry>();
  for (const file of files) {
    if (!file.path.startsWith(prefix)) continue;
    const rest = file.path.slice(prefix.length);
    const slash = rest.indexOf("/");
    const name = slash < 0 ? rest : rest.slice(0, slash);
    // A folder and a file cannot have the same name, so the name identifies the entry.
    const entry = entries.get(name) ?? {
      name,
      path: prefix + name,
      folder: slash >= 0,
      files: 0,
      code_lines: 0,
      findings: 0,
      cyclomatic: 0,
      duplicated_lines: 0,
    };
    entry.files += 1;
    entry.code_lines += file.code_lines;
    entry.findings += file.findings;
    entry.cyclomatic += file.cyclomatic;
    entry.duplicated_lines += file.duplicated_lines;
    entries.set(name, entry);
  }
  return [...entries.values()].sort((a, b) => Number(b.folder) - Number(a.folder) || a.name.localeCompare(b.name));
}
