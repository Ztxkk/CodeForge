/** Building blocks that several pages share. */
import { type AnchorHTMLAttributes, type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from "react";
import { ApiError, type Counts, type Rating, type Resource, type Severity } from "./api.ts";
import { SEVERITIES, count, number, quoted } from "./format.ts";
import { navigate, previous, useLocation } from "./router.ts";

interface LinkProps extends AnchorHTMLAttributes<HTMLAnchorElement> {
  to: string;
  keepScroll?: boolean;
}

export function Link({ to, keepScroll, onClick, ...rest }: LinkProps) {
  return (
    <a
      {...rest}
      href={to}
      onClick={(event) => {
        onClick?.(event);
        // New tabs and downloads stay with the browser.
        if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        navigate(to, { keepScroll });
      }}
    />
  );
}

/** Heading of a page. It names the page in the browser tab and receives the focus after navigation. */
export function Title({ children, page, hidden }: { children: ReactNode; page: string; hidden?: boolean }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const { path } = useLocation();
  useEffect(() => {
    document.title = `${page} | CodeForge`;
  }, [page]);
  useEffect(() => {
    // Not on the first page: there, the browser has chosen the focus.
    if (previous() !== null) heading.current?.focus({ preventScroll: true });
  }, [path]);
  return (
    <h1 ref={heading} tabIndex={-1} className={hidden ? "sr-only" : undefined}>
      {children}
    </h1>
  );
}

export function SeverityMark({ value, children }: { value: Severity; children?: ReactNode }) {
  return <span className={`severity ${value}`}>{children ?? value}</span>;
}

export function RatingMark({ value, of }: { value: Rating; of: string }) {
  if (!value) return <span className="rating none" role="img" aria-label={`${of} was not checked`}>–</span>;
  return (
    <span className={`rating rate-${value}`} role="img" aria-label={`${of} rating ${value}`}>
      {value}
    </span>
  );
}

/** Share of each severity. The numbers are next to it, so that the bar may stay silent. */
export function SeverityBar({ counts }: { counts: Counts }) {
  const parts = SEVERITIES.filter((s) => (counts[s] ?? 0) > 0);
  if (!parts.length) return null;
  const text = parts.map((s) => `${number(counts[s] ?? 0)} ${s}`).join(", ");
  return (
    <div className="split" role="img" aria-label={text} title={text}>
      {parts.map((s) => (
        <span key={s} className={s} style={{ flexGrow: counts[s] }} />
      ))}
    </div>
  );
}

export function GateMark({ passed }: { passed: boolean }) {
  return (
    <span className={passed ? "gate passed" : "gate failed"}>
      <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
        <path d={passed ? "M3 8.500l3.200 3.200L13 4.800" : "M4 4l8 8M12 4l-8 8"} />
      </svg>
      {passed ? "Passed" : "Failed"}
    </span>
  );
}

/** Text of the engine, which quotes code in backticks. */
export function Message({ text }: { text: string }) {
  return quoted(text).map((part, i) => (part.code ? <code key={i}>{part.text}</code> : part.text));
}

export function Skeleton({ rows = 3 }: { rows?: number }) {
  return (
    <div className="skeleton" role="status">
      <span className="sr-only">Loading</span>
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} style={{ width: `${92 - ((i * 17) % 40)}%` }} />
      ))}
    </div>
  );
}

export function Notice({ kind, children, action }: { kind: "error" | "warning" | "info"; children: ReactNode; action?: ReactNode }) {
  return (
    <div className={`notice ${kind}`} role={kind === "error" ? "alert" : "status"}>
      <div>{children}</div>
      {action}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <h2>{title}</h2>
      {children}
    </div>
  );
}

/** Shows a resource in each of its states. */
export function Loaded<T>({ of, rows, children }: { of: Resource<T>; rows?: number; children: (data: T) => ReactNode }) {
  if (of.data === undefined) {
    if (!of.error) return <Skeleton rows={rows} />;
    return (
      <Notice kind="error" action={of.error.status === 404 ? undefined : <button onClick={of.reload}>Try again</button>}>
        {of.error.message}
      </Notice>
    );
  }
  return (
    <>
      {of.error && <Notice kind="warning" action={<button onClick={of.reload}>Try again</button>}>This may be outdated. {of.error.message}</Notice>}
      {children(of.data)}
    </>
  );
}

export function Pages({ total, size, offset, onChange }: { total: number; size: number; offset: number; onChange: (offset: number) => void }) {
  if (total <= size) return null;
  const last = Math.min(offset + size, total);
  return (
    <nav className="pages" aria-label="Pages">
      <button disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - size))}>
        Previous
      </button>
      <span>
        {number(offset + 1)} to {number(last)} of {number(total)}
      </span>
      <button disabled={last >= total} onClick={() => onChange(offset + size)}>
        Next
      </button>
    </nav>
  );
}

export function Field({ name, hint, error, children }: { name: string; hint?: ReactNode; error?: string; children: (props: { id: string; "aria-describedby"?: string; "aria-invalid"?: true }) => ReactNode }) {
  const id = useId();
  const note = hint || error ? `${id}-note` : undefined;
  return (
    <div className="field">
      <label htmlFor={id}>{name}</label>
      {children({ id, "aria-describedby": note, "aria-invalid": error ? true : undefined })}
      {(hint || error) && (
        <div id={note} className={error ? "field-error" : "hint"}>
          {error ?? hint}
        </div>
      )}
    </div>
  );
}

/** Runs a change on the server and keeps its state for a form. */
export function useAction<A extends unknown[]>(work: (...args: A) => Promise<unknown>) {
  const [state, setState] = useState<{ busy: boolean; error?: string }>({ busy: false });
  const run = async (...args: A) => {
    if (state.busy) return;
    setState({ busy: true });
    try {
      await work(...args);
      setState({ busy: false });
    } catch (error) {
      setState({ busy: false, error: error instanceof ApiError ? error.message : "Something unexpected went wrong. Reload the page and try again." });
      if (!(error instanceof ApiError)) throw error;
    }
  };
  return { ...state, run };
}

/** Question that needs an answer before something happens. It closes itself after `onConfirm` succeeds. */
export function Dialog({ title, action, danger, onClose, onConfirm, children }: { title: string; action: string; danger?: boolean; onClose: () => void; onConfirm: () => Promise<unknown>; children: ReactNode }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const id = useId();
  // Closing gives the focus back to the button that opened the dialog.
  const { busy, error, run } = useAction(async () => {
    await onConfirm();
    dialog.current?.close();
  });
  useEffect(() => dialog.current?.showModal(), []);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void run();
  };
  return (
    <dialog ref={dialog} aria-labelledby={id} onClose={onClose}>
      <form onSubmit={submit}>
        <h2 id={id}>{title}</h2>
        {children}
        {error && <Notice kind="error">{error}</Notice>}
        <div className="actions">
          <button type="button" onClick={() => dialog.current?.close()}>
            Cancel
          </button>
          <button className={danger ? "danger" : "primary"} aria-busy={busy}>
            {action}
          </button>
        </div>
      </form>
    </dialog>
  );
}

function explain(field: HTMLInputElement, typeMismatch: boolean): string {
  if (typeMismatch && field.type === "url") return "Enter an address that starts with https://";
  if (typeMismatch && field.type === "email") return "Enter an email address, or leave this empty";
  return "This does not have the expected form";
}

/** Browsers explain mistakes in forms in their own language, but the dashboard is in English. */
export function explainMistakes() {
  const clear = (field: EventTarget | null) => (field as HTMLInputElement | null)?.setCustomValidity?.("");
  document.addEventListener("input", (event) => clear(event.target), true);
  // Pressing Enter in a field clicks the button of the form as well.
  document.addEventListener("click", (event) => [...((event.target as Element).closest("button")?.form?.elements ?? [])].forEach(clear), true);
  document.addEventListener(
    "invalid",
    (event) => {
      const field = event.target as HTMLInputElement;
      const { valueMissing, tooShort, typeMismatch } = field.validity;
      if (valueMissing) field.setCustomValidity(field.type === "checkbox" ? "Tick this box to go on" : "Fill in this field");
      else if (tooShort) field.setCustomValidity(`Use at least ${field.minLength} characters`);
      else field.setCustomValidity(explain(field, typeMismatch));
    },
    true,
  );
}

const TOAST = "codeforge:toast";

/** Confirms what has just happened, for eyes and screen readers. */
export function announce(text: string) {
  window.dispatchEvent(new CustomEvent(TOAST, { detail: text }));
}

export function Toasts() {
  const [text, setText] = useState("");
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>;
    const show = (event: Event) => {
      setText((event as CustomEvent<string>).detail);
      clearTimeout(timer);
      timer = setTimeout(() => setText(""), 6000);
    };
    window.addEventListener(TOAST, show);
    return () => {
      clearTimeout(timer);
      window.removeEventListener(TOAST, show);
    };
  }, []);
  return (
    <div className="toasts" role="status">
      {text && <div className="toast">{text}</div>}
    </div>
  );
}

/** Lines of code with their numbers; `marked` ones are highlighted. */
export function Snippet({ start, lines, marked }: { start: number; lines: string[]; marked: (line: number) => boolean }) {
  return (
    <div className="code" tabIndex={0} role="group" aria-label="Code">
      {lines.map((line, i) => (
        <div key={i} className={marked(start + i) ? "line hit" : "line"}>
          <span className="number">{start + i}</span>
          <code>{line}</code>
        </div>
      ))}
    </div>
  );
}

export function Copy({ text, name }: { text: string; name: string }) {
  const [state, setState] = useState<"" | "Copied" | "Select the text and copy it">("");
  return (
    <button
      type="button"
      onClick={() => {
        navigator.clipboard?.writeText(text).then(
          () => setState("Copied"),
          () => setState("Select the text and copy it"),
        ) ?? setState("Select the text and copy it");
      }}
    >
      {state || `Copy ${name}`}
    </button>
  );
}

export { count };
