import type { ReactNode } from "react";
import { Link, Title } from "../ui.tsx";

export interface Operator {
  operator: string;
  contact: string;
}

const CHANGED = "31 December 2026";

/** Text of the operator: an email address, a web address, or something else. */
function Contact({ of }: { of: Operator }) {
  if (!of.contact) return <>the operator of this server</>;
  const web = /^https:\/\//.test(of.contact);
  const mail = /^[^\s@]+@[^\s@]+$/.test(of.contact);
  if (!web && !mail) return <>{of.contact}</>;
  return <a href={mail ? `mailto:${of.contact}` : of.contact}>{of.contact}</a>;
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h2>{title}</h2>
      {children}
    </section>
  );
}

export function Privacy(of: Operator) {
  const name = of.operator || "the operator of this server";
  return (
    <article className="legal">
      <Title page="Privacy policy">Privacy policy</Title>
      <p className="muted">Last changed on {CHANGED}</p>
      <p>
        CodeForge stores what it needs to work and to keep accounts safe, and nothing else. There is no advertising, no tracking, no analytics, and no content
        from other sites.
      </p>
      <Part title="Who is responsible">
        <p>
          {name} runs this server and is responsible for your data. Contact: <Contact of={of} />
        </p>
      </Part>
      <Part title="What is stored">
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th scope="col">Data</th>
                <th scope="col">What for</th>
                <th scope="col">How long</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>User name, id, role, time of registration and of your agreement to the terms</td>
                <td>Your account</td>
                <td>Until the account is deleted</td>
              </tr>
              <tr>
                <td>Password, only as an Argon2id hash. Nobody can read the password from it</td>
                <td>Signing in</td>
                <td>Until the account is deleted</td>
              </tr>
              <tr>
                <td>Email address, only if you enter one</td>
                <td>Finding your account when you ask the operator for help. There are no newsletters</td>
                <td>Until you remove it or the account is deleted</td>
              </tr>
              <tr>
                <td>
                  <strong>IP address</strong> of your registration and of your last sign-in, and the time of the last sign-in
                </td>
                <td>Stopping attacks and abuse</td>
                <td>Addresses are erased after 30 days, the time with the account</td>
              </tr>
              <tr>
                <td>Your projects: settings, results, source code of the latest analysis, names of upload tokens, reasons for accepted findings</td>
                <td>Showing the results</td>
                <td>Until you delete the project or the account</td>
              </tr>
              <tr>
                <td>Blocked accounts and blocked IP addresses, with reason and time</td>
                <td>Stopping attacks and abuse</td>
                <td>Accounts: until the block is removed. IP addresses: up to one year</td>
              </tr>
              <tr>
                <td>Log files of the web server: IP address, time, requested address, browser name</td>
                <td>Finding errors and attacks</td>
                <td>At most 30 days</td>
              </tr>
              <tr>
                <td>Backups of all data above, except for the log files</td>
                <td>Recovery after a failure</td>
                <td>At most 30 days</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p>
          The server also counts requests and failed sign-ins per IP address. These counters are only kept in memory, for at most a day.
        </p>
      </Part>
      <Part title="Cookie and browser storage">
        <p>
          All of this is technically necessary or stores a choice that you make, so no consent is needed. No other site can read it. You can delete it in the
          settings of your browser at any time.
        </p>
        <ul className="bullets">
          <li>
            Cookie <code>__Host-codeforge_session</code>: keeps you signed in. It is set when you sign in, and ends after 14 days or when you sign out.
          </li>
          <li>
            Local storage <code>theme</code>: the light or dark theme, if you choose one.
          </li>
          <li>
            Local storage <code>notice</code>: that you have closed the notice about stored data.
          </li>
        </ul>
      </Part>
      <Part title="Legal basis">
        <p>
          Data of your account and your projects is needed to provide the service that you have asked for (Article 6 (1) (b) GDPR). IP addresses, log files,
          blocks and backups serve the legitimate interest in a safe and working server (Article 6 (1) (f) GDPR). A name and a password are required for an
          account. An email address is not. Without an account you can read everything that is public.
        </p>
      </Part>
      <Part title="Who can see your data">
        <ul className="bullets">
          <li>Everybody, including search engines, can see projects that you make public, with their results and source code. Your name is not shown there.</li>
          <li>Administrators of this server can see your account data and all of your projects, including those that are not public.</li>
          <li>The company that hosts the server processes the data on behalf of the operator.</li>
          <li>Your data is not sold and not passed on to anybody else, unless a law requires it.</li>
          <li>
            When you upload a folder, your browser sends the source files and lists of dependencies, and nothing else from it. The server reads them, never runs
            them, and deletes them after the analysis. The source code stays with the results until you delete the project.
          </li>
          <li>When you analyze a repository, the server downloads it from its address. The host of the repository sees the address of the server, not yours.</li>
        </ul>
      </Part>
      <Part title="Deleting your data">
        <p>
          Your <Link to="/account">account page</Link> has a button that deletes your account and all of your projects at once. You can also ask the operator to
          delete all of your data: <Contact of={of} />. State your user id, so that the operator can find the account and check that it is yours. If the contact is a public page, do not write any other personal data there. Backups
          and log files are overwritten within 30 days. A blocked IP address can stay blocked until its time is over.
        </p>
      </Part>
      <Part title="Your rights">
        <p>
          You can ask for access to your data and for its correction, deletion or restriction, receive a copy in a common format, and object to processing that is
          based on legitimate interests. Your <Link to="/account">account page</Link> shows and exports what is stored about you. For everything else, contact the
          operator. You can also complain to a data protection authority, for example the one where you live.
        </p>
        <p>There are no automated decisions with legal effects. Too many requests or failed sign-ins are refused for a limited time.</p>
      </Part>
      <Part title="Security">
        <p>
          Connections are encrypted. Passwords and tokens are only stored as hashes, sign-in attempts are limited, and credentials that CodeForge detects in source
          code are blanked out before the code is stored. No server is perfectly safe, so do not upload what must never leak.
        </p>
      </Part>
      <Part title="Changes">
        <p>If this policy changes, the new version appears here with its date.</p>
      </Part>
    </article>
  );
}

export function Terms(of: Operator) {
  const name = of.operator || "the operator of this server";
  return (
    <article className="legal">
      <Title page="Terms of use">Terms of use</Title>
      <p className="muted">Last changed on {CHANGED}</p>
      <Part title="The service">
        <p>
          {name} offers this CodeForge server free of charge. It analyzes source code and shows the results. Contact: <Contact of={of} />
        </p>
        <p>
          The software itself is open source under the Apache License 2.0. You can run it on your own computer or server, without an account here.
        </p>
      </Part>
      <Part title="Your account">
        <ul className="bullets">
          <li>You have to be at least 16 years old.</li>
          <li>Keep your password to yourself. Tell the operator if somebody else uses your account.</li>
          <li>Do not choose a name that pretends to be somebody else or insults people.</li>
          <li>You can delete your account at any time on your account page.</li>
        </ul>
      </Part>
      <Part title="What you may analyze">
        <p>
          Only analyze and publish code that you are allowed to use in this way. You keep all rights to it. You allow the operator to store and process it, and to
          show it to others if you make the project public, as far as the service needs this and until you delete it.
        </p>
      </Part>
      <Part title="What is not allowed">
        <ul className="bullets">
          <li>Attacking this server or others with it, or going around its limits, for example with several accounts</li>
          <li>Publishing illegal content, malware meant to harm others, stolen code, or personal data of other people</li>
          <li>Using findings to attack software of others. Report problems to its authors instead</li>
        </ul>
      </Part>
      <Part title="Blocking and deletion">
        <p>
          The operator can delete projects and block accounts and IP addresses that break these terms or endanger the server. The reason is given on request. If
          you think that a decision is wrong, contact the operator, and a person will look at it again.
        </p>
      </Part>
      <Part title="Reporting content">
        <p>
          If a public project here breaks the law or your rights, write to <Contact of={of} />. Include the address of the project and the reason. The operator
          checks every report and tells you the result.
        </p>
      </Part>
      <Part title="Results, availability and liability">
        <p>
          An analysis misses problems and reports some that are none. It does not replace a review by people. The server may be unavailable, and the service may
          end. Keep copies of what is important to you.
        </p>
        <p>
          The operator is liable without limit for intent and gross negligence, for injury to life, body or health, and where the law requires it. For slight
          negligence, the operator is only liable if an essential duty was broken, and only for damage that is typical and foreseeable. Everything else is excluded.
        </p>
      </Part>
      <Part title="Changes and law">
        <p>
          If these terms change, the new version appears here with its date and applies to accounts that are used after that. The law of the country where the
          operator lives applies. Rights that consumers have in their own country stay.
        </p>
      </Part>
    </article>
  );
}
