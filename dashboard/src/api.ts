import { useCallback, useEffect, useRef, useState } from "react";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Domain = "security" | "reliability" | "maintainability";
export type Rating = "A" | "B" | "C" | "D" | "E" | null;
export type Counts = Record<string, number>;

export type Role = "admin" | "viewer" | "member";

export interface User {
  name: string;
  role: Role;
  created_at: string;
}

/** Everything that the server stores about a user, except for the hash of the password. */
export interface Account extends User {
  uid: number;
  email: string | null;
  created_ip: string | null;
  last_ip: string | null;
  last_sign_in_at: string | null;
  terms_accepted_at: string | null;
  blocked_at: string | null;
  block_reason: string | null;
  sessions: number;
  projects: number;
}

export interface BlockedAddress {
  address: string;
  reason: string;
  created_at: string;
}

export interface Session {
  user: User | null;
  local: boolean;
  version: string;
  registration: boolean;
  operator: string;
  contact: string;
}

export type Source =
  | { kind: "upload" }
  | { kind: "folder" }
  | { kind: "directory"; path: string }
  | { kind: "git"; url: string; branch?: string };

export interface Overview {
  analysis: { started_at: string; duration_ms: number; files_analyzed: number; files_cached: number; files_failed: number; dependencies_audited: boolean };
  summary: Summary;
  ratings: Record<Domain, Rating>;
  gate: Gate;
  languages: LanguageStats[];
  changes: [number, number] | null;
}

export interface Summary {
  files: number;
  lines: number;
  code_lines: number;
  comment_lines: number;
  functions: number;
  findings: number;
  suppressed: number;
  by_severity: Counts;
  by_domain: Counts;
  debt_minutes: number;
  debt_ratio_percent: number;
  duplicated_lines: number;
  duplication_percent: number;
  complexity: {
    cyclomatic_average: number;
    cyclomatic_max: number;
    cyclomatic_total: number;
    distribution: { from: number; to: number | null; functions: number }[];
  };
}

export interface LanguageStats {
  language: string;
  files: number;
  code_lines: number;
}

export interface Gate {
  passed: boolean;
  conditions: { description: string; actual: number; limit: number; passed: boolean }[];
}

export interface Analysis {
  id: number;
  status: "queued" | "running" | "done" | "failed";
  created_at: string;
  revision: string | null;
  error: string | null;
  overview: Overview | null;
  detailed: boolean;
}

export interface Project {
  slug: string;
  name: string;
  source: Source;
  public: boolean;
  config: string;
  created_at: string;
  latest: Analysis | null;
  progress: string | null;
  can_manage: boolean;
  owner: string | null;
}

export interface Location {
  path: string;
  start_line: number;
  start_column: number;
  end_line: number;
  end_column: number;
}

export interface Finding {
  rule_id: string;
  title: string;
  message: string;
  severity: Severity;
  confidence: "low" | "medium" | "high";
  assessment: "confirmed" | "potential";
  category: string;
  domain: Domain;
  cwe?: string;
  location: Location;
  snippet: { start_line: number; lines: string[] };
  evidence: { location: Location; message: string; code: string }[];
  remediation: string;
  effort_minutes: number;
  fingerprint: string;
  suppression?: { kind: string; reason: string };
}

export interface FindingRow {
  fingerprint: string;
  rule_id: string;
  title: string;
  message: string;
  severity: Severity;
  assessment: "confirmed" | "potential";
  category: string;
  path: string;
  line: number;
  open: boolean;
  new: boolean;
}

export interface FindingPage {
  total: number;
  findings: FindingRow[];
  facets: Record<"severity" | "domain" | "category" | "language" | "rule", Counts>;
}

export interface Report {
  tool: { version: string; rule_packs: string[] };
  complex_functions: { name: string; path: string; line: number; lines: number; cyclomatic: number; cognitive: number }[];
  dependencies: { name: string; version: string; ecosystem: string; dev: boolean; manifest: string; line: number }[];
  diagnostics: { path: string; line: number | null; kind: string; message: string }[];
  comparison?: { baseline: string; new: string[]; fixed: Finding[]; unchanged: number };
}

export interface AnalysisView {
  analysis: Analysis;
  report: Report;
  diagnostics_total: number;
  graph_size: { nodes: number; edges: number; cycles: number };
}

export interface FileEntry {
  path: string;
  language: string;
  lines: number;
  code_lines: number;
  functions: number;
  cyclomatic: number;
  duplicated_lines: number;
  findings: number;
  has_source: boolean;
}

export interface SourceView {
  path: string;
  language: string | null;
  lines: [string, string | null][][] | null;
  findings: Finding[];
}

export interface Graph {
  nodes: { name: string; language: string; files: string[] }[];
  edges: { from: string; to: string; weight: number; deferred: boolean }[];
  cycles: string[][];
  external: { name: string; uses: number }[];
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  confidence: string;
  assessment: string;
  category: string;
  domain: Domain;
  cwe: string | null;
  languages: string[];
  message: string;
  remediation: string;
  detection: string;
  pack: string;
  enabled: boolean;
  examples: { language: string; bad: string | null; good: string | null }[];
}

export interface Token {
  id: number;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      signal,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new ApiError(0, "The server cannot be reached. Check the connection and try again.");
  }
  if (response.ok) return (response.status === 204 ? undefined : await response.json()) as T;
  const answer = await response.json().catch(() => null);
  throw new ApiError(response.status, answer?.error?.message ?? `The server answered with status ${response.status}.`);
}

export interface Resource<T> {
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  reload: () => void;
}

/** Loads an address. Without one, nothing happens. Earlier data stays while new data is loading. */
export function useApi<T>(path: string | null, pollMs?: number | false): Resource<T> {
  const [state, setState] = useState<{ data?: T; error?: ApiError; loading: boolean }>({ loading: path !== null });
  const [round, setRound] = useState(0);
  const loaded = useRef<string | null>(null);

  useEffect(() => {
    if (path === null) return;
    const controller = new AbortController();
    if (loaded.current !== path) setState((s) => ({ ...s, loading: true }));
    request<T>("GET", path, undefined, controller.signal).then(
      (data) => {
        loaded.current = path;
        setState({ data, loading: false });
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        const failure = error instanceof ApiError ? error : new ApiError(0, "The answer of the server cannot be read.");
        setState((s) => ({ data: loaded.current === path ? s.data : undefined, error: failure, loading: false }));
      },
    );
    return () => controller.abort();
  }, [path, round]);

  useEffect(() => {
    if (!pollMs) return;
    const timer = setInterval(() => setRound((r) => r + 1), pollMs);
    return () => clearInterval(timer);
  }, [pollMs]);

  const reload = useCallback(() => setRound((r) => r + 1), []);
  return { data: state.data, error: state.error, loading: state.loading, reload };
}
