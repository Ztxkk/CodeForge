import { Component, type ReactNode, useEffect, useMemo, useState } from "react";
import { type Session, request, useApi } from "./api.ts";
import { Account, Register } from "./pages/account.tsx";
import { Admin } from "./pages/admin.tsx";
import { Privacy, Terms } from "./pages/legal.tsx";
import { NewProject } from "./pages/new-project.tsx";
import { ProjectPages } from "./pages/project.tsx";
import { Projects } from "./pages/projects.tsx";
import { RulePage, Rules } from "./pages/rules.tsx";
import { SignIn } from "./pages/sign-in.tsx";
import { UserPage } from "./pages/users.tsx";
import { match, navigate, useLocation } from "./router.ts";
import { SessionContext, useSession } from "./session.ts";
import { Empty, Link, Loaded, Title, Toasts } from "./ui.tsx";

export function App() {
  const session = useApi<Session>("/session");
  const { path } = useLocation();
  // Blocked visitors can still read what is stored about them.
  const legal = session.error && !session.data && { "/privacy": Privacy, "/terms": Terms }[path];
  return (
    <Boundary>
      {legal ? (
        <main id="content">{legal({ operator: "", contact: "" })}</main>
      ) : (
        <Loaded of={session}>
          {(data) => <Frame session={data} reload={session.reload} />}
        </Loaded>
      )}
      <Toasts />
    </Boundary>
  );
}

function Frame({ session, reload }: { session: Session; reload: () => void }) {
  const role = session.user?.role;
  const state = useMemo(() => ({ ...session, reload, admin: role === "admin", adds: role === "admin" || role === "member" }), [session, reload, role]);
  return (
    <SessionContext value={state}>
      <a className="skip" href="#content">
        Skip to content
      </a>
      <Header />
      <main id="content">
        <Routes />
      </main>
      <Footer />
      {!session.local && <StorageNotice />}
    </SessionContext>
  );
}

function Routes() {
  const { path } = useLocation();
  const { admin, adds, user, operator, contact } = useSession();
  let found: Record<string, string> | null;
  if (path === "/") return <Projects />;
  if ((found = match("/projects/:slug/*rest", path))) return <ProjectPages key={found.slug} slug={found.slug ?? ""} page={found.rest ?? ""} />;
  if (path === "/rules") return <Rules />;
  if ((found = match("/rules/:id", path))) return <RulePage id={found.id ?? ""} />;
  if (path === "/sign-in") return <SignIn />;
  if (path === "/register") return <Register />;
  if (path === "/privacy") return <Privacy operator={operator} contact={contact} />;
  if (path === "/terms") return <Terms operator={operator} contact={contact} />;
  if (path === "/new" && adds) return <NewProject />;
  if (path === "/admin" && admin) return <Admin />;
  if ((found = match("/admin/users/:uid", path)) && admin) return <UserPage key={found.uid} uid={found.uid ?? ""} />;
  if (path === "/account" && user) return <Account />;
  if (/^\/(new|account|admin(\/.*)?)$/.test(path) && !user) return <SignIn />;
  return (
    <Empty title="This page does not exist">
      <Title page="Not found" hidden>
        Not found
      </Title>
      <p>
        The address may be mistyped, or the page has moved. <Link to="/">Go to the projects</Link>
      </p>
    </Empty>
  );
}

function Header() {
  const { path, query } = useLocation();
  const { user, admin, local, reload, registration } = useSession();
  const current = (area: string) => (path === area || path.startsWith(`${area}/`) ? "page" : undefined);
  const signOut = async () => {
    await request("DELETE", "/session");
    reload();
    navigate("/");
  };
  const here = path === "/sign-in" || path === "/register" ? query.get("next") ?? "/" : path + (query.size ? `?${query}` : "");
  return (
    <header className="site">
      <Link to="/" className="brand">
        <svg viewBox="0 0 32 32" width="26" height="26" aria-hidden="true">
          <path d="M3 9h21a8 8 0 0 1-8 6.500v4h4.500V25H7v-5.500h4.500v-4C6.500 15 3.700 13 3 9z" />
        </svg>
        CodeForge
      </Link>
      <nav aria-label="Main">
        <Link to="/" aria-current={path === "/" || current("/projects") ? "page" : undefined}>
          Projects
        </Link>
        <Link to="/rules" aria-current={current("/rules")}>
          Rules
        </Link>
        {admin && (
          <Link to="/admin" aria-current={current("/admin")}>
            Administration
          </Link>
        )}
      </nav>
      <div className="session">
        <ThemeButton />
        {!local && user && (
          <>
            <Link to="/account" aria-current={current("/account")}>
              {user.name}
            </Link>
            <button onClick={() => void signOut()}>Sign out</button>
          </>
        )}
        {!user && <Link to={`/sign-in?next=${encodeURIComponent(here)}`}>Sign in</Link>}
        {!user && registration && <Link to={`/register?next=${encodeURIComponent(here)}`}>Create account</Link>}
      </div>
    </header>
  );
}

function Footer() {
  const { local, version, operator } = useSession();
  return (
    <footer className="foot">
      <span>
        CodeForge {version} by <a href="https://github.com/Ztxkk">ZTXk</a>
        {!local && operator && operator !== "ZTXk" && `, hosted by ${operator}`}
      </span>
      <a href="https://github.com/Ztxkk/CodeForge">Source code</a>
      {!local && <Link to="/privacy">Privacy</Link>}
      {!local && <Link to="/terms">Terms</Link>}
    </footer>
  );
}

/** Tells once what is stored. Nothing here needs consent, so there is nothing to choose. */
function StorageNotice() {
  const [open, setOpen] = useState(() => {
    try {
      return localStorage.getItem("notice") !== "closed";
    } catch {
      return true;
    }
  });
  if (!open) return null;
  const close = () => {
    setOpen(false);
    try {
      localStorage.setItem("notice", "closed");
    } catch {
      // The notice then appears again on the next visit.
    }
  };
  return (
    <aside className="storage" aria-label="Stored data">
      <p>
        This site uses one cookie to keep you signed in, and remembers your theme in this browser. When you register or sign in, your IP address is stored for 30
        days to stop abuse. No tracking, no advertising. <Link to="/privacy">Privacy policy</Link>
      </p>
      <button onClick={close}>Got it</button>
    </aside>
  );
}

function ThemeButton() {
  const system = () => (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme ?? system());
  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const follow = () => document.documentElement.dataset.theme || setTheme(system());
    media.addEventListener("change", follow);
    return () => media.removeEventListener("change", follow);
  }, []);
  const next = theme === "dark" ? "light" : "dark";
  const change = () => {
    document.documentElement.dataset.theme = next;
    setTheme(next);
    try {
      localStorage.setItem("theme", next);
    } catch {
      // The choice then lasts until the page is closed.
    }
  };
  return (
    <button className="icon" onClick={change} aria-label={`Use the ${next} theme`} title={`Use the ${next} theme`}>
      <svg viewBox="0 0 20 20" width="18" height="18" aria-hidden="true">
        {theme === "dark" ? (
          <path d="M10 6a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM10 1v2M10 17v2M1 10h2M17 10h2M3.600 3.600L5 5M15 15l1.400 1.400M3.600 16.400L5 15M15 5l1.400-1.400" />
        ) : (
          <path d="M16.500 12.500A7 7 0 0 1 7.500 3.500a7 7 0 1 0 9 9z" />
        )}
      </svg>
    </button>
  );
}

/** Keeps a mistake in one page from leaving an empty window. */
class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  override state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <Empty title="The dashboard has stopped">
        <p>An unexpected error happened. Nothing was changed on the server.</p>
        <button className="primary" onClick={() => location.reload()}>
          Reload the page
        </button>
      </Empty>
    );
  }
}
