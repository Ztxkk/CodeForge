/** Chooses the files of a local folder that the analyzer can use. Everything else stays on the computer. */

const EXTENSIONS =
  "java kt kts py pyi pyw js jsx mjs cjs ts tsx mts cts c h cc cpp cxx c++ hpp hh hxx ipp inl cs go rs php phtml lua sql csproj".split(" ");
const NAMES =
  "pom.xml build.gradle build.gradle.kts package.json package-lock.json requirements.txt poetry.lock Cargo.lock Cargo.toml go.mod composer.lock packages.lock.json codeforge.toml .gitignore .codeforgeignore".split(" ");
/** Third-party and generated code, as in the default settings of the analyzer. */
const FOREIGN = "node_modules bower_components vendor third_party target build dist obj venv site-packages __pycache__".split(" ");

export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_FOLDER_BYTES = 30 * 1024 * 1024;

/** Whether a path below the folder is worth sending. */
export function isRelevant(path: string): boolean {
  const parts = path.split("/");
  const name = parts.pop() ?? "";
  if (parts.some((p) => FOREIGN.includes(p) || p.startsWith("."))) return false;
  if (NAMES.includes(name)) return true;
  const dot = name.lastIndexOf(".");
  return dot > 0 && EXTENSIONS.includes(name.slice(dot + 1).toLowerCase());
}

export interface Folder {
  name: string;
  files: { path: string; file: File }[];
  bytes: number;
  /** Files of the folder that are not sent. */
  left: number;
}

/** Browsers put the name of the chosen folder in front of every path. */
export function readFolder(list: Iterable<File>): Folder {
  const folder: Folder = { name: "", files: [], bytes: 0, left: 0 };
  for (const file of list) {
    const [root = "", ...rest] = file.webkitRelativePath.split("/");
    folder.name ||= root;
    const path = rest.join("/");
    if (isRelevant(path) && file.size <= MAX_FILE_BYTES) {
      folder.files.push({ path, file });
      folder.bytes += file.size;
    } else folder.left += 1;
  }
  return folder;
}

export async function contents(folder: Folder): Promise<{ files: { path: string; content: string }[] }> {
  return { files: await Promise.all(folder.files.map(async ({ path, file }) => ({ path, content: await file.text() }))) };
}
