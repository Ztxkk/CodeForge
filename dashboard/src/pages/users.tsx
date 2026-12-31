import { type FormEvent, useEffect, useState } from "react";
import { type Account, type BlockedAddress, type Role, request, useApi } from "../api.ts";
import { ago, count, date } from "../format.ts";
import { navigate, useLocation, withQuery } from "../router.ts";
import { useSession } from "../session.ts";
import { Dialog, Field, Link, Loaded, Notice, Pages, Title, announce, useAction } from "../ui.tsx";
import { ROLES, Stored } from "./account.tsx";

const PAGE = 50;

export function Users() {
  const { query } = useLocation();
  const wanted = query.get("user") ?? "";
  const offset = Number(query.get("from")) || 0;
  const [text, setText] = useState(wanted);
  const found = useApi<{ total: number; users: Account[] }>(`/users?q=${encodeURIComponent(wanted)}&offset=${offset}`);
  useEffect(() => {
    if (text.trim() === wanted) return;
    const timer = setTimeout(() => navigate(withQuery("/admin", query, { user: text.trim(), from: null }), { replace: true, keepScroll: true }), 250);
    return () => clearTimeout(timer);
  }, [text, wanted, query]);
  return (
    <section className="settings">
      <h2>Users</h2>
      <p>Members have their own projects. Viewers see all projects. Administrators may change everything.</p>
      <Field name="Search users" hint="Part of the name or email, or a whole user id or IP address.">
        {(props) => <input {...props} type="search" autoComplete="off" value={text} onChange={(e) => setText(e.target.value)} />}
      </Field>
      <Loaded of={found} rows={4}>
        {({ total, users }) => (
          <>
            <p className="muted" role="status">
              {total ? count(total, "user") : "No user fits this search"}
            </p>
            <ul className="rows">
              {users.map((u) => (
                <li key={u.uid}>
                  <span>
                    <Link to={`/admin/users/${u.uid}`}>
                      <strong>{u.name}</strong>
                    </Link>
                    {u.blocked_at && <span className="tag">Blocked</span>}
                    <span className="muted">
                      Id {u.uid}
                      {u.email && `, ${u.email}`}
                    </span>
                  </span>
                  <span className="muted right">
                    {ROLES[u.role]}
                    <br />
                    {u.last_sign_in_at ? `Signed in ${ago(u.last_sign_in_at)}` : "Never signed in"}
                  </span>
                </li>
              ))}
            </ul>
            <Pages total={total} size={PAGE} offset={offset} onChange={(from) => navigate(withQuery("/admin", query, { from: from ? String(from) : null }), { keepScroll: true })} />
          </>
        )}
      </Loaded>
      <Add reload={found.reload} />
    </section>
  );
}

function RoleSelect({ value, onChange, id }: { value: Role; onChange: (role: Role) => void; id: string }) {
  return (
    <select id={id} value={value} onChange={(e) => onChange(e.target.value as Role)}>
      {(["member", "viewer", "admin"] as const).map((role) => (
        <option key={role} value={role}>
          {ROLES[role]}
        </option>
      ))}
    </select>
  );
}

function Add({ reload }: { reload: () => void }) {
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("member");
  const { busy, error, run } = useAction(async () => {
    await request("POST", "/users", { name: name.trim(), password, role });
    announce(`${name.trim()} was added`);
    setName("");
    setPassword("");
    reload();
  });
  return (
    <details>
      <summary>Add user</summary>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void run();
        }}
      >
        {error && <Notice kind="error">{error}</Notice>}
        <Field name="Name">{(props) => <input {...props} required maxLength={60} autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field name="Password" hint="At least 10 characters. The user can change it after signing in.">
          {(props) => <input {...props} type="password" autoComplete="new-password" required minLength={10} value={password} onChange={(e) => setPassword(e.target.value)} />}
        </Field>
        <Field name="Role">{({ id }) => <RoleSelect id={id} value={role} onChange={setRole} />}</Field>
        <button className="primary" aria-busy={busy}>
          Add user
        </button>
      </form>
    </details>
  );
}

type Question = "password" | "sessions" | "block" | "unblock" | "delete" | { address: string };

export function UserPage({ uid }: { uid: string }) {
  const user = useApi<Account>(`/users/${encodeURIComponent(uid)}`);
  return (
    <>
      <p className="crumbs">
        <Link to="/admin">Administration</Link>
      </p>
      <Loaded of={user} rows={8}>
        {(data) => <Details key={`${data.name} ${data.email} ${data.role}`} user={data} reload={user.reload} />}
      </Loaded>
    </>
  );
}

function Details({ user, reload }: { user: Account; reload: () => void }) {
  const { user: self, reload: reloadSession } = useSession();
  const own = self?.name === user.name;
  const path = `/users/${user.uid}`;
  const [asked, setAsked] = useState<Question | null>(null);
  const [text, setText] = useState("");
  const [name, setName] = useState(user.name);
  const [email, setEmail] = useState(user.email ?? "");
  const [role, setRole] = useState(user.role);
  const save = useAction(async () => {
    await request("PUT", path, { name: name.trim(), email: email.trim(), role });
    announce("User saved");
    reload();
    if (own) reloadSession();
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void save.run();
  };
  const addresses = [...new Set([user.last_ip, user.created_ip].filter((a) => a !== null))];
  const close = () => {
    setAsked(null);
    setText("");
  };
  const done = (message: string) => {
    announce(message);
    reload();
    if (own) reloadSession();
  };
  return (
    <>
      <Title page={user.name}>{user.name}</Title>
      {user.blocked_at && (
        <Notice kind="warning" action={<button onClick={() => setAsked("unblock")}>Unblock</button>}>
          Blocked on {date(user.blocked_at)}. Reason: {user.block_reason}
        </Notice>
      )}
      <section className="settings">
        <h2>Stored data</h2>
        <Stored of={user} />
      </section>
      <form className="settings" onSubmit={submit}>
        <h2>Edit</h2>
        {save.error && <Notice kind="error">{save.error}</Notice>}
        <Field name="Name">{(props) => <input {...props} required maxLength={60} autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field name="Email (optional)">
          {(props) => <input {...props} type="email" maxLength={254} autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} />}
        </Field>
        <Field name="Role">{({ id }) => <RoleSelect id={id} value={role} onChange={setRole} />}</Field>
        <button className="primary" aria-busy={save.busy}>
          Save user
        </button>
      </form>
      <section className="settings">
        <h2>Access</h2>
        <div className="actions">
          <button onClick={() => setAsked("password")}>Set new password</button>
          <button onClick={() => setAsked("sessions")}>Sign out everywhere</button>
          {!user.blocked_at && !own && user.role !== "admin" && (
            <button className="danger" onClick={() => setAsked("block")}>
              Block user
            </button>
          )}
          {!own &&
            addresses.map((address) => (
              <button key={address} className="danger" onClick={() => setAsked({ address })}>
                Block address {address}
              </button>
            ))}
        </div>
      </section>
      <section className="settings">
        <h2>Delete all data</h2>
        <p>
          Deletes the account and {count(user.projects, "project")} with all results. Use this when the person asks for it. Backups are overwritten within 30 days.
        </p>
        <button className="danger" onClick={() => setAsked("delete")}>
          Delete all data
        </button>
      </section>
      {asked === "password" && (
        <Dialog
          title={`New password for ${user.name}`}
          action="Set password"
          onClose={close}
          onConfirm={async () => {
            await request("PUT", path, { password: text });
            done("Password changed");
          }}
        >
          <Field name="New password" hint="At least 10 characters. The user is signed out everywhere.">
            {(props) => <input {...props} type="password" autoComplete="new-password" required minLength={10} value={text} onChange={(e) => setText(e.target.value)} />}
          </Field>
        </Dialog>
      )}
      {asked === "sessions" && (
        <Dialog
          title={`Sign ${user.name} out everywhere?`}
          action="Sign out"
          onClose={close}
          onConfirm={async () => {
            await request("DELETE", `${path}/sessions`);
            done(`${user.name} was signed out`);
          }}
        >
          <p>The user can sign in again with the same password.</p>
        </Dialog>
      )}
      {asked === "block" && (
        <Dialog
          title={`Block ${user.name}?`}
          action="Block user"
          danger
          onClose={close}
          onConfirm={async () => {
            await request("PUT", `${path}/block`, { reason: text });
            done(`${user.name} was blocked`);
          }}
        >
          <p>The user is signed out and cannot sign in or upload reports. Public projects stay visible until you delete them.</p>
          <Reason text={text} onChange={setText} />
        </Dialog>
      )}
      {asked === "unblock" && (
        <Dialog
          title={`Unblock ${user.name}?`}
          action="Unblock user"
          onClose={close}
          onConfirm={async () => {
            await request("DELETE", `${path}/block`);
            done(`${user.name} can sign in again`);
          }}
        >
          <p>Blocked IP addresses stay blocked.</p>
        </Dialog>
      )}
      {asked !== null && typeof asked === "object" && (
        <Dialog
          title={`Block the address ${asked.address}?`}
          action="Block address"
          danger
          onClose={close}
          onConfirm={async () => {
            await request("PUT", `/blocked-addresses/${encodeURIComponent(asked.address)}`, { reason: text });
            announce("Address blocked");
          }}
        >
          <p>Everybody with this address loses access, also other people in the same network. The block ends after a year.</p>
          <Reason text={text} onChange={setText} />
        </Dialog>
      )}
      {asked === "delete" && (
        <Dialog
          title={`Delete all data of ${user.name}?`}
          action="Delete all data"
          danger
          onClose={close}
          onConfirm={async () => {
            await request("DELETE", path);
            announce("All data of the user was deleted");
            if (own) reloadSession();
            navigate("/admin");
          }}
        >
          <p>The account, its projects, results and tokens are deleted at once. This cannot be undone.</p>
        </Dialog>
      )}
    </>
  );
}

function Reason({ text, onChange }: { text: string; onChange: (text: string) => void }) {
  return (
    <Field name="Reason" hint="Stored with the block. Only administrators see it.">
      {(props) => <input {...props} required maxLength={500} value={text} onChange={(e) => onChange(e.target.value)} />}
    </Field>
  );
}

export function BlockedAddresses() {
  const blocked = useApi<BlockedAddress[]>("/blocked-addresses");
  const [address, setAddress] = useState("");
  const [reason, setReason] = useState("");
  const add = useAction(async () => {
    await request("PUT", `/blocked-addresses/${encodeURIComponent(address.trim())}`, { reason });
    announce("Address blocked");
    setAddress("");
    setReason("");
    blocked.reload();
  });
  const remove = useAction(async (entry: BlockedAddress) => {
    await request("DELETE", `/blocked-addresses/${encodeURIComponent(entry.address)}`);
    announce("Address unblocked");
    blocked.reload();
  });
  return (
    <section className="settings">
      <h2>Blocked IP addresses</h2>
      <p>These addresses cannot use the server at all. A block ends after a year.</p>
      {remove.error && <Notice kind="error">{remove.error}</Notice>}
      <Loaded of={blocked} rows={2}>
        {(all) =>
          all.length ? (
            <ul className="rows">
              {all.map((b) => (
                <li key={b.address}>
                  <span>
                    <strong>{b.address}</strong>
                    <span className="muted">
                      Since {date(b.created_at)}. {b.reason}
                    </span>
                  </span>
                  <button aria-busy={remove.busy} onClick={() => void remove.run(b)}>
                    Unblock
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted">No address is blocked.</p>
          )
        }
      </Loaded>
      <details>
        <summary>Block address</summary>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void add.run();
          }}
        >
          {add.error && <Notice kind="error">{add.error}</Notice>}
          <Field name="IP address" hint="An IPv6 address stands for its whole /64 network.">
            {(props) => <input {...props} required autoComplete="off" value={address} onChange={(e) => setAddress(e.target.value)} />}
          </Field>
          <Reason text={reason} onChange={setReason} />
          <button className="danger" aria-busy={add.busy}>
            Block address
          </button>
        </form>
      </details>
    </section>
  );
}
