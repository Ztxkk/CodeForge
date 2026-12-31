import { createContext, useContext } from "react";
import type { Project, Session } from "./api.ts";

export interface SessionState extends Session {
  admin: boolean;
  /** Whether the visitor can have projects. */
  adds: boolean;
  reload: () => void;
}

export const SessionContext = createContext<SessionState | null>(null);

export function useSession(): SessionState {
  const session = useContext(SessionContext);
  if (!session) throw new Error("the session is only known inside the app");
  return session;
}

export interface ProjectState {
  project: Project;
  reload: () => void;
  /** Address of the shown analysis below `/api/v1`, or null when there is none yet. */
  analysis: string | null;
  /** Number of an earlier analysis that was chosen in the history. */
  earlier: string | null;
  /** Address of a project page that keeps the shown analysis. */
  link: (page: string, query?: Record<string, string>) => string;
}

export const ProjectContext = createContext<ProjectState | null>(null);

export function useProject(): ProjectState {
  const project = useContext(ProjectContext);
  if (!project) throw new Error("only pages of a project know their project");
  return project;
}
