/** Addresses without a library: pages are few and need nothing but parameters. */
import { useSyncExternalStore } from "react";

const CHANGE = "codeforge:navigate";

export function navigate(to: string, options?: { replace?: boolean; keepScroll?: boolean }): void {
  if (options?.replace) history.replaceState(null, "", to);
  else history.pushState({ from: location.pathname + location.search }, "", to);
  if (!options?.keepScroll) window.scrollTo(0, 0);
  window.dispatchEvent(new Event(CHANGE));
}

function subscribe(listener: () => void): () => void {
  window.addEventListener("popstate", listener);
  window.addEventListener(CHANGE, listener);
  return () => {
    window.removeEventListener("popstate", listener);
    window.removeEventListener(CHANGE, listener);
  };
}

export function useLocation(): { path: string; query: URLSearchParams } {
  const address = useSyncExternalStore(subscribe, () => location.pathname + location.search);
  const url = new URL(address, "http://local");
  return { path: url.pathname, query: url.searchParams };
}

/** Address that led to this page inside the dashboard, if there was one. */
export function previous(): string | null {
  const from: unknown = history.state?.from;
  return typeof from === "string" ? from : null;
}

/** Parameters of a path that fits a pattern such as `/projects/:slug/*rest`, or null. */
export function match(pattern: string, path: string): Record<string, string> | null {
  const wanted = pattern.split("/").filter(Boolean);
  const given = path.split("/").filter(Boolean);
  const found: Record<string, string> = {};
  for (const [i, part] of wanted.entries()) {
    if (part.startsWith("*")) {
      found[part.slice(1)] = given.slice(i).join("/");
      return found;
    }
    const value = given[i];
    if (value === undefined) return null;
    if (part.startsWith(":")) {
      try {
        found[part.slice(1)] = decodeURIComponent(value);
      } catch {
        return null;
      }
    } else if (part !== value) return null;
  }
  return given.length === wanted.length ? found : null;
}

/** An address with changed parameters. Empty values are left out. */
export function withQuery(path: string, query: URLSearchParams, changes: Record<string, string | null>): string {
  const next = new URLSearchParams(query);
  for (const [key, value] of Object.entries(changes)) {
    if (value) next.set(key, value);
    else next.delete(key);
  }
  const text = next.toString();
  return text ? `${path}?${text}` : path;
}

/** Only addresses of this site are safe to go to after signing in. */
export function safeTarget(target: string | null): string {
  return target && /^\/(?![/\\])/.test(target) ? target : "/";
}
