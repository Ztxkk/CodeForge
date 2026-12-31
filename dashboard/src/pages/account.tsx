import { type FormEvent, useState } from "react";
import { type Account as Data, request, useApi } from "../api.ts";
import { count, date } from "../format.ts";
import { navigate, safeTarget, useLocation } from "../router.ts";
import { useSession } from "../session.ts";
import { Dialog, Empty, Field, Link, Loaded, Notice, Title, announce, useAction } from "../ui.tsx";

export function Register() {
  const { registration, reload, user } = useSession();
  const { query } = useLocation();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [agreed, setAgreed] = useState(false);
  const next = safeTarget(query.get("next"));
  const { busy, error, run } = useAction(async () => {
    await request("POST", "/account", { name: name.trim(), email: email.trim(), password, accept_terms: agreed });
    reload();
    navigate(next, { replace: true });
    announce("Your account is ready");
  });
  if (!registration || user) {
    return (
      <Empty title={user ? "You already have an account" : "Registration is closed"}>
        <Title page="Create account" hidden>
          Create account
        </Title>
        <p>{user ? `You are signed in as ${user.name}.` : "An administrator of this server can add you."}</p>
      </Empty>
    );
  }
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void run();
  };
  return (
    <form className="narrow" onSubmit={submit}>
      <Title page="Create account">Create account</Title>
      {error && <Notice kind="error">{error}</Notice>}
      <Field name="User name" hint="3 to 30 letters, digits or - _ .">
        {(props) => (
          <input {...props} autoComplete="username" autoCapitalize="none" required minLength={3} maxLength={30} pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" autoFocus value={name} onChange={(e) => setName(e.target.value)} />
        )}
      </Field>
      <Field name="Email (optional)" hint="Helps the operator to recognize you if you lose your password.">
        {(props) => <input {...props} type="email" autoComplete="email" maxLength={254} value={email} onChange={(e) => setEmail(e.target.value)} />}
      </Field>
      <Field name="Password" hint="At least 10 characters. Several words are easy to remember and hard to guess.">
        {(props) => <input {...props} type="password" autoComplete="new-password" required minLength={10} maxLength={200} value={password} onChange={(e) => setPassword(e.target.value)} />}
      </Field>
      <label className="choice">
        <input type="checkbox" required checked={agreed} onChange={(e) => setAgreed(e.target.checked)} />
        <span>
          I am at least 16 years old and accept the{" "}
          <a href="/terms" target="_blank">
            terms of use
          </a>
        </span>
      </label>
      <p className="hint">
        Your IP address is stored for 30 days to stop abuse. The{" "}
        <a href="/privacy" target="_blank">
          privacy policy
        </a>{" "}
        lists everything that is stored, and how to delete it.
      </p>
      <button className="primary" aria-busy={busy}>
        Create account
      </button>
      <p>
        Do you have an account? <Link to={`/sign-in?next=${encodeURIComponent(next)}`}>Sign in</Link>
      </p>
    </form>
  );
}

/** What is stored about a user, for the user and for administrators. */
export function Stored({ of }: { of: Data }) {
  const rows: [string, string][] = [
    ["User id", String(of.uid)],
    ["Name", of.name],
    ["Email", of.email ? `${of.email} (not verified)` : "None"],
    ["Role", ROLES[of.role]],
    ["Registered", date(of.created_at) + (of.created_ip ? ` from ${of.created_ip}` : "")],
    ["Last sign-in", of.last_sign_in_at ? date(of.last_sign_in_at) + (of.last_ip ? ` from ${of.last_ip}` : "") : "Never"],
    ["Terms accepted", of.terms_accepted_at ? date(of.terms_accepted_at) : "Not asked"],
    ["Signed in", count(of.sessions, "browser")],
    ["Projects", String(of.projects)],
  ];
  return (
    <dl className="stored">
      {rows.map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export const ROLES = { admin: "Administrator", viewer: "Viewer", member: "Member" } as const;

export function Account() {
  const { user } = useSession();
  const account = useApi<Data>("/account");
  return (
    <>
      <Title page="Your account">Your account</Title>
      <Loaded of={account} rows={6}>
        {(data) => (
          <>
            <section className="settings">
              <h2>Stored data</h2>
              <p>
                IP addresses are erased after 30 days. The <Link to="/privacy">privacy policy</Link> explains what the data is for.
              </p>
              <Stored of={data} />
              <a className="button" href="/api/v1/account/export" download>
                Download your data
              </a>
            </section>
            <Email key={data.email} current={data.email ?? ""} reload={account.reload} />
          </>
        )}
      </Loaded>
      <Password />
      <Sessions />
      {user && <Remove name={user.name} />}
    </>
  );
}

function Email({ current, reload }: { current: string; reload: () => void }) {
  const [email, setEmail] = useState(current);
  const [password, setPassword] = useState("");
  const { busy, error, run } = useAction(async () => {
    await request("PUT", "/account", { email: email.trim(), password });
    announce(email.trim() ? "Email saved" : "Email removed");
    setPassword("");
    reload();
  });
  return (
    <form
      className="settings"
      onSubmit={(event) => {
        event.preventDefault();
        void run();
      }}
    >
      <h2>Email</h2>
      {error && <Notice kind="error">{error}</Notice>}
      <Field name="Email (optional)" hint="Leave this empty to remove it.">
        {(props) => <input {...props} type="email" autoComplete="email" maxLength={254} value={email} onChange={(e) => setEmail(e.target.value)} />}
      </Field>
      <Field name="Current password">
        {(props) => <input {...props} type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />}
      </Field>
      <button className="primary" aria-busy={busy}>
        Save email
      </button>
    </form>
  );
}

function Password() {
  const { reload } = useSession();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const { busy, error, run } = useAction(async () => {
    await request("PUT", "/password", { current, new: next });
    announce("Password changed. Sign in again");
    reload();
  });
  return (
    <form
      className="settings"
      onSubmit={(event) => {
        event.preventDefault();
        void run();
      }}
    >
      <h2>Password</h2>
      <p>Changing it signs you out everywhere, also here.</p>
      {error && <Notice kind="error">{error}</Notice>}
      <Field name="Current password">
        {(props) => <input {...props} type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />}
      </Field>
      <Field name="New password" hint="At least 10 characters.">
        {(props) => <input {...props} type="password" autoComplete="new-password" required minLength={10} maxLength={200} value={next} onChange={(e) => setNext(e.target.value)} />}
      </Field>
      <button className="primary" aria-busy={busy}>
        Change password
      </button>
    </form>
  );
}

function Sessions() {
  const { reload } = useSession();
  const { busy, error, run } = useAction(async () => {
    await request("DELETE", "/account/sessions");
    announce("Signed out everywhere");
    reload();
    navigate("/");
  });
  return (
    <section className="settings">
      <h2>Sign out everywhere</h2>
      <p>Use this if you have signed in on a computer that is not yours.</p>
      {error && <Notice kind="error">{error}</Notice>}
      <button aria-busy={busy} onClick={() => void run()}>
        Sign out everywhere
      </button>
    </section>
  );
}

function Remove({ name }: { name: string }) {
  const { reload } = useSession();
  const [asking, setAsking] = useState(false);
  const [password, setPassword] = useState("");
  return (
    <section className="settings">
      <h2>Delete account</h2>
      <p>This deletes your account and all of your projects with their results. Backups are overwritten within 30 days.</p>
      <button className="danger" onClick={() => setAsking(true)}>
        Delete account
      </button>
      {asking && (
        <Dialog
          title={`Delete the account ${name}?`}
          action="Delete account"
          danger
          onClose={() => {
            setAsking(false);
            setPassword("");
          }}
          onConfirm={async () => {
            await request("DELETE", "/account", { password });
            announce("Your account was deleted");
            reload();
            navigate("/");
          }}
        >
          <p>Your account, projects, results and tokens are deleted at once. This cannot be undone.</p>
          <Field name="Password">
            {(props) => <input {...props} type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />}
          </Field>
        </Dialog>
      )}
    </section>
  );
}
