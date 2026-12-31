import { type FormEvent, useRef, useState } from "react";
import { request } from "../api.ts";
import { navigate, safeTarget, useLocation } from "../router.ts";
import { useSession } from "../session.ts";
import { Field, Link, Notice, Title, useAction } from "../ui.tsx";

export function SignIn() {
  const { path, query } = useLocation();
  const { reload, registration } = useSession();
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const secret = useRef<HTMLInputElement>(null);
  const { busy, error, run } = useAction(async () => {
    try {
      await request("POST", "/session", { name: name.trim(), password });
    } catch (failure) {
      secret.current?.select();
      throw failure;
    }
    reload();
    // Pages that need an account show this form at their own address.
    if (path === "/sign-in") navigate(safeTarget(query.get("next")), { replace: true });
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void run();
  };
  return (
    <form className="narrow" onSubmit={submit}>
      <Title page="Sign in">Sign in</Title>
      {error && <Notice kind="error">{error}</Notice>}
      <Field name="Name">
        {(props) => <input {...props} autoComplete="username" autoCapitalize="none" required autoFocus value={name} onChange={(e) => setName(e.target.value)} />}
      </Field>
      <Field name="Password">
        {(props) => <input {...props} ref={secret} type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />}
      </Field>
      <button className="primary" aria-busy={busy}>
        Sign in
      </button>
      {registration ? (
        <p>
          New here? <Link to={`/register?next=${encodeURIComponent(path === "/sign-in" ? query.get("next") ?? "/" : path)}`}>Create an account</Link>
        </p>
      ) : (
        <p className="hint">An administrator of this server can create accounts.</p>
      )}
      <p className="hint">If you have lost your password, an administrator can set a new one.</p>
    </form>
  );
}
